package control

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/research/anti-agentic-attack/internal/deception"
	"github.com/research/anti-agentic-attack/internal/detector"
	"github.com/research/anti-agentic-attack/internal/telemetry"
)

const maxControlBodyBytes = 4096

// LoadTokenFile reads a secret token from a restricted file (must be >= 24 chars).
func LoadTokenFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if len(tok) < 24 {
		return "", fmt.Errorf("token in %s must be at least 24 characters", path)
	}
	return tok, nil
}

// API exposes a strictly scoped, least-privilege internal control plane for shield
// (intended to bind only on 127.0.0.1 alongside /metrics and authenticated with X-Control-Token).
type API struct {
	token  []byte
	det    *detector.Engine
	dec    *deception.Engine
	logger *telemetry.Logger
	mode   string
}

// New creates a fail-closed internal control API. If token is empty, all /control/*
// endpoints reject requests with 403 Forbidden.
func New(token string, mode string, det *detector.Engine, dec *deception.Engine, logger *telemetry.Logger) *API {
	return &API{
		token:  []byte(strings.TrimSpace(token)),
		det:    det,
		dec:    dec,
		logger: logger,
		mode:   mode,
	}
}

// Register mounts the 4 least-privilege endpoints onto mux.
func (a *API) Register(mux *http.ServeMux) {
	mux.Handle("/control/status", a.requireAuth(http.HandlerFunc(a.handleStatus)))
	mux.Handle("/control/sessions", a.requireAuth(http.HandlerFunc(a.handleSessions)))
	mux.Handle("/control/sessions/release", a.requireAuth(http.HandlerFunc(a.handleRelease)))
	mux.Handle("/control/config", a.requireAuth(http.HandlerFunc(a.handleConfig)))
}

func (a *API) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		// Fail-closed if no control token was configured
		if len(a.token) == 0 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"control_api_disabled"}`))
			return
		}
		got := []byte(strings.TrimSpace(r.Header.Get("X-Control-Token")))
		if len(got) != len(a.token) || subtle.ConstantTimeCompare(got, a.token) != 1 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"forbidden"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// StatusResponse is returned by GET /control/status.
type StatusResponse struct {
	OK               bool                      `json:"ok"`
	Mode             string                    `json:"mode"`
	DeceptionProfile string                    `json:"deception_profile"`
	Runtime          detector.RuntimeSettings  `json:"runtime"`
	ShadowTwin       deception.ShadowStatus    `json:"shadow_twin"`
	Metrics          telemetry.MetricsSnapshot `json:"metrics"`
}

func (a *API) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	resp := StatusResponse{
		OK:               true,
		Mode:             a.mode,
		DeceptionProfile: string(a.dec.Profile()),
		Runtime:          a.det.RuntimeConfig(),
		ShadowTwin:       a.dec.Shadow().Status(),
		Metrics:          a.logger.Snapshot(),
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (a *API) handleSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	sessions := a.det.ListSessions(200)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":       true,
		"count":    len(sessions),
		"sessions": sessions,
	})
}

func (a *API) handleRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target string `json:"target"` // session_key ("<ip>|auto") or raw client IP
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxControlBodyBytes)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_json"}`))
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"target_required"}`))
		return
	}
	removed := a.det.ReleaseSession(req.Target)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":       true,
		"target":   req.Target,
		"released": removed,
	})
}

func (a *API) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		DeceptionProfile string `json:"deception_profile"`
		DetectionMode    string `json:"detection_mode"`
		ContainThreshold int    `json:"contain_threshold"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxControlBodyBytes)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_json"}`))
		return
	}
	if req.DeceptionProfile != "" {
		p, ok := deception.ParseProfile(req.DeceptionProfile)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_deception_profile"}`))
			return
		}
		a.dec.SetProfile(p)
	}
	if req.DetectionMode != "" || req.ContainThreshold != 0 {
		if req.DetectionMode != "" && req.DetectionMode != detector.ModeAgenticOnly && req.DetectionMode != detector.ModeClassifyAll {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_detection_mode"}`))
			return
		}
		if req.ContainThreshold < 0 || req.ContainThreshold > 100 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_contain_threshold"}`))
			return
		}
		_ = a.det.UpdateRuntimeConfig(req.DetectionMode, req.ContainThreshold)
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":                true,
		"deception_profile": string(a.dec.Profile()),
		"runtime":           a.det.RuntimeConfig(),
	})
}
