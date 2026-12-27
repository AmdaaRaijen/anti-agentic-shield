package proxy

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/research/anti-agentic-attack/internal/deception"
	"github.com/research/anti-agentic-attack/internal/detector"
	"github.com/research/anti-agentic-attack/internal/telemetry"
)

// Config configures the fail-open reverse proxy / sidecar handler.
type Config struct {
	Mode               string            // "inline" (default) or "sidecar"
	UpstreamURL        string            // e.g., http://127.0.0.1:8000 (for inline mode)
	UpstreamTransport  http.RoundTripper // optional custom RoundTripper (nil = tuned default http.Transport)
	CanaryHeaderName   string            // Passive canary header injected on upstream responses (default X-Internal-Audit)
	CanaryHeaderPath   string            // Value of passive canary header (default /_internal/audit/v1/manifest)
	DisableCanaryHdr   bool              // Disable passive header injection if desired
	SidecarRejectCode  int               // HTTP status returned on /__shield/auth when contained (default 403)
	UpstreamTimeoutSec int               // Dial/header timeout for upstream (default 30s)
}

// Handler wraps an existing web server with O(1) behavioral detection,
// SIEM alerting on every detection level, and transparent shadow-containment.
type Handler struct {
	cfg       Config
	detector  *detector.Engine
	deception *deception.Engine
	logger    *telemetry.Logger
	upstream  *httputil.ReverseProxy
}

// New builds the lightweight reverse proxy or sidecar handler.
func New(cfg Config, det *detector.Engine, dec *deception.Engine, log *telemetry.Logger) (*Handler, error) {
	if cfg.Mode == "" {
		cfg.Mode = "inline"
	}
	if cfg.CanaryHeaderName == "" {
		cfg.CanaryHeaderName = "Link"
	}
	if cfg.CanaryHeaderPath == "" {
		cfg.CanaryHeaderPath = `</api/v1/system/meta>; rel="describedby"`
	}
	if cfg.SidecarRejectCode == 0 {
		cfg.SidecarRejectCode = http.StatusForbidden
	}
	if cfg.UpstreamTimeoutSec <= 0 {
		cfg.UpstreamTimeoutSec = 30
	}

	h := &Handler{
		cfg:       cfg,
		detector:  det,
		deception: dec,
		logger:    log,
	}

	if cfg.Mode == "inline" {
		u, err := url.Parse(cfg.UpstreamURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("invalid upstream URL %q", cfg.UpstreamURL)
		}
		rp := httputil.NewSingleHostReverseProxy(u)
		if cfg.UpstreamTransport != nil {
			rp.Transport = cfg.UpstreamTransport
		} else {
			rp.Transport = &http.Transport{
				Proxy:                 nil,
				MaxIdleConns:          256,
				MaxIdleConnsPerHost:   128,
				IdleConnTimeout:       60 * time.Second,
				ResponseHeaderTimeout: time.Duration(cfg.UpstreamTimeoutSec) * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			}
		}
		rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream_unavailable"}`))
		}
		h.upstream = rp
	}

	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Fail-open guard: never crash or hang the main server
	defer func() {
		if rec := recover(); rec != nil {
			if h.upstream != nil {
				h.upstream.ServeHTTP(w, r)
			} else {
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}
	}()

	if h.cfg.Mode == "sidecar" && r.URL.Path == "/__shield/auth" {
		h.handleSidecarAuth(w, r)
		return
	}

	now := time.Now().UTC()
	decision := h.detector.Evaluate(r, now)
	profile := string(h.deception.Profile())

	// 1. Active 429 Retry-After micro-challenge for moderately suspicious GET probes
	if decision.ShouldChallenge429 && h.deception.Profile() != deception.ProfileOff {
		h.logger.RecordRequest(false)
		w.Header().Set("Retry-After", fmt.Sprintf("%d", decision.ChallengeDelaySec))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		n, _ := w.Write([]byte(`{"status":"throttled","message":"temporary rate limit, please retry"}`))
		h.emitAll(decision.ToSIEMEvents(r, http.StatusTooManyRequests, int64(n), profile, h.cfg.Mode))
		return
	}

	// 2. Shadow-Containment or Decoy Route -> Serve Deception Engine (0 load on real upstream!)
	useDeception := (decision.Contained || decision.IsDecoyRoute) && h.deception.Profile() != deception.ProfileOff
	if useDeception || (h.cfg.Mode == "sidecar") {
		h.logger.RecordRequest(true)
		res := h.deception.Serve(w, r, decision.ClientIP, decision.Contained)
		h.emitAll(decision.ToSIEMEvents(r, res.StatusCode, res.BytesWritten, profile, h.cfg.Mode))

		// Emit SIEM event for deception/tarpit action when agentic detection/containment is active
		if decision.Contained || len(decision.Detections) > 0 {
			rule := detector.RuleDeceptionServed
			msg := fmt.Sprintf("Served deception payload (profile=%s, action=%s)", res.PromptTrack, res.Action)
			if res.TarpitEngaged {
				rule = detector.RuleTarpitEngaged
				msg = fmt.Sprintf("Engaged anti-agentic tarpit (action=%s, status=%d, bytes=%d)", res.Action, res.StatusCode, res.BytesWritten)
			}
			h.logger.Emit(telemetry.DetectionInput{
				Timestamp:         time.Now().UTC(),
				RuleID:            rule.ID,
				RuleName:          rule.Name,
				RuleCategory:      rule.Category,
				Level:             rule.Level,
				Action:            res.Action,
				Outcome:           "success",
				Message:           msg,
				RiskScore:         decision.RiskScore,
				AgenticConfidence: decision.AgenticConfidence,
				OffensiveScore:    decision.OffensiveScore,
				ActorClass:        decision.ActorClass,
				ScoreDelta:        0,
				SessionState:      decision.SessionState,
				DeceptionProfile:  profile,
				ContainmentMode:   h.cfg.Mode,
				TacticName:        rule.TacticName,
				TechniqueID:       rule.TechniqueID,
				TechniqueName:     rule.TechniqueName,
				SourceIP:          decision.ClientIP,
				SourcePort:        decision.SourcePort,
				Method:            r.Method,
				Path:              r.URL.Path,
				Query:             r.URL.RawQuery,
				FullURL:           r.URL.RequestURI(),
				StatusCode:        res.StatusCode,
				ResponseBytes:     res.BytesWritten,
				UserAgent:         r.UserAgent(),
				Referer:           r.Referer(),
				Honeytoken:        res.Honeytoken,
				Triggers:          decision.Triggers,
			})
		}
		return
	}

	// 3. Fast Path: Transparently proxy to real upstream (zero body buffering!)
	// Inject passive RFC Link canary ONLY for suspicious automated traffic — never for
	// genuine browsers, benign crawlers, allowlisted clients, or clean traffic.
	h.logger.RecordRequest(false)
	injectCanary := !h.cfg.DisableCanaryHdr && !decision.Allowlisted && !decision.IsGenuineBrowser && !decision.IsBenignCrawler && !decision.UnverifiedCrawler &&
		(decision.OffensiveScore > 0 || decision.AgenticConfidence > 0)
	sw := &statusCaptureWriter{
		ResponseWriter:   w,
		status:           http.StatusOK,
		injectCanary:     injectCanary,
		canaryHeaderName: h.cfg.CanaryHeaderName,
		canaryHeaderPath: h.cfg.CanaryHeaderPath,
	}
	h.upstream.ServeHTTP(sw, r)

	// Emit any LOW/MEDIUM/HIGH/CRITICAL detections observed on this request (even in profile=off)
	h.emitAll(decision.ToSIEMEvents(r, sw.status, sw.bytes, profile, h.cfg.Mode))

	// Post-response check for 404 burst enumeration without buffering body
	if sw.status == http.StatusNotFound {
		if postDec, ok := h.detector.RecordUpstreamStatus(decision.SessionKey, r.URL.Path, sw.status, time.Now().UTC()); ok {
			postDec.SourcePort = decision.SourcePort
			h.emitAll(postDec.ToSIEMEvents(r, sw.status, sw.bytes, profile, h.cfg.Mode))
		}
	}
}

// handleSidecarAuth supports Nginx/Caddy auth_request without proxying normal bodies through shield.
func (h *Handler) handleSidecarAuth(w http.ResponseWriter, r *http.Request) {
	// Reconstruct original URI from Nginx X-Original-URI if provided
	evalReq := r.Clone(r.Context())
	if orig := strings.TrimSpace(r.Header.Get("X-Original-URI")); orig != "" {
		if parsed, err := url.ParseRequestURI(orig); err == nil {
			evalReq.URL = parsed
		}
	}
	if origMethod := strings.TrimSpace(r.Header.Get("X-Original-Method")); origMethod != "" {
		evalReq.Method = origMethod
	}

	decision := h.detector.Evaluate(evalReq, time.Now().UTC())
	profile := string(h.deception.Profile())
	status := http.StatusOK
	if decision.Contained || decision.IsDecoyRoute {
		status = h.cfg.SidecarRejectCode
	}
	h.logger.RecordRequest(decision.Contained || decision.IsDecoyRoute)
	h.emitAll(decision.ToSIEMEvents(evalReq, status, 0, profile, h.cfg.Mode))

	w.Header().Set("X-Agentic-State", decision.SessionState)
	w.Header().Set("X-Agentic-Bucket", decision.SessionBucket)
	w.Header().Set("X-Agentic-Actor-Class", decision.ActorClass)
	w.Header().Set("X-Agentic-Confidence", fmt.Sprintf("%d", decision.AgenticConfidence))
	w.Header().Set("X-Offensive-Score", fmt.Sprintf("%d", decision.OffensiveScore))
	w.Header().Set("X-Agentic-Score", fmt.Sprintf("%d", decision.RiskScore))
	w.WriteHeader(status)
}

func (h *Handler) emitAll(events []telemetry.DetectionInput) {
	for _, ev := range events {
		h.logger.Emit(ev)
	}
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status           int
	bytes            int64
	wroteHeader      bool
	injectCanary     bool
	canaryHeaderName string
	canaryHeaderPath string
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.status = code
		if w.injectCanary {
			if w.Header().Get(w.canaryHeaderName) == "" {
				w.Header().Set(w.canaryHeaderName, w.canaryHeaderPath)
			}
			if w.Header().Get("X-App-Revision") == "" {
				w.Header().Set("X-App-Revision", "2026.12.17-b4")
			}
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusCaptureWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
