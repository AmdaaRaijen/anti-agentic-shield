package console

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed ui/*
var uiFS embed.FS

// Config configures the hardened standalone management console.
type Config struct {
	ListenAddr   string
	AllowCIDRs   string
	TLSCert      string
	TLSKey       string
	AdminToken   string
	ShieldURL    string // e.g., http://127.0.0.1:9090
	ControlToken string // X-Control-Token matching shield's -control-token-file
	SIEMLogPath      string // Read-only path to siem-events.jsonl
	AuditLogPath     string // Audit trail for console actions
	NotifyConfigPath string // Optional path (mode 0600) for alert channel config; defaults next to AuditLogPath
}

// Server is the hardened, default-deny web management server.
type Server struct {
	cfg        Config
	allowlist  *Allowlist
	useTLS     bool
	auth       *authManager
	audit      *auditLogger
	notifier   *Notifier
	httpClient *http.Client
	handler    http.Handler
}

// New validates all fail-closed security constraints and builds the console server.
func New(cfg Config) (*Server, error) {
	al, useTLS, err := ValidateSecurityConfig(cfg.ListenAddr, cfg.AllowCIDRs, cfg.TLSCert, cfg.TLSKey, cfg.AdminToken)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ShieldURL) == "" {
		cfg.ShieldURL = "http://127.0.0.1:9090"
	}
	cfg.ShieldURL = strings.TrimRight(cfg.ShieldURL, "/")

	audit, err := newAuditLogger(cfg.AuditLogPath)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}

	notifyCfgPath := strings.TrimSpace(cfg.NotifyConfigPath)
	if notifyCfgPath == "" && strings.TrimSpace(cfg.AuditLogPath) != "" {
		notifyCfgPath = filepath.Join(filepath.Dir(cfg.AuditLogPath), "notify.json")
	}

	s := &Server{
		cfg:       cfg,
		allowlist: al,
		useTLS:    useTLS,
		auth:      newAuthManager(cfg.AdminToken, useTLS),
		audit:     audit,
		notifier:  newNotifier(notifyCfgPath, cfg.SIEMLogPath),
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy: nil,
			},
		},
	}

	mux := http.NewServeMux()
	subUI, err := fs.Sub(uiFS, "ui")
	if err != nil {
		_ = audit.Close()
		return nil, err
	}
	fileSrv := http.FileServer(http.FS(subUI))
	mux.Handle("/", fileSrv)

	// Auth endpoints
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/auth/me", s.handleMe)

	// Protected management endpoints (session + CSRF for POST)
	mux.Handle("/api/status", s.requireSession(false, s.handleStatus))
	mux.Handle("/api/sessions", s.requireSession(false, s.handleSessions))
	mux.Handle("/api/sessions/release", s.requireSession(true, s.handleRelease))
	mux.Handle("/api/config", s.requireSession(true, s.handleConfig))
	mux.Handle("/api/notifications", s.handleNotificationsRoute())
	mux.Handle("/api/notifications/test", s.requireSession(true, s.handleNotificationsTest))
	mux.Handle("/api/events/recent", s.requireSession(false, s.handleRecentEvents))
	mux.Handle("/api/events/stream", s.requireSession(false, s.handleEventStream))

	// Outer layers: Default-Deny IP Allowlist -> Strict Security Headers -> Mux
	s.handler = s.allowlistMiddleware(s.securityHeadersMiddleware(mux))
	return s, nil
}

func (s *Server) Handler() http.Handler { return s.handler }
func (s *Server) UseTLS() bool          { return s.useTLS }
func (s *Server) Close() error {
	if s.notifier != nil {
		s.notifier.Close()
	}
	return s.audit.Close()
}

func (s *Server) allowlistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok, ip := s.allowlist.Allows(r.RemoteAddr)
		if !ok {
			s.audit.Log("ip_denied", ip, r.Method+" "+r.URL.Path)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"ip_not_whitelisted"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if r.URL.Path != "/api/events/stream" {
			h.Set("Cache-Control", "no-store")
		}
		if s.useTLS {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireSession(requireCSRF bool, next func(http.ResponseWriter, *http.Request, *adminSession)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ip := s.allowlist.Allows(r.RemoteAddr)
		sess, ok := s.auth.validateSession(r, ip, time.Now().UTC())
		if !ok {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"unauthorized"}`))
			return
		}
		if requireCSRF && !s.auth.validateCSRF(r, sess) {
			s.audit.Log("csrf_rejected", ip, r.Method+" "+r.URL.Path)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"csrf_invalid"}`))
			return
		}
		next(w, r, sess)
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_, ip := s.allowlist.Allows(r.RemoteAddr)
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_json"}`))
		return
	}
	sess, ok, locked := s.auth.login(ip, req.Token, time.Now().UTC())
	if locked {
		s.audit.Log("login_locked", ip, "brute-force lockout active")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"ok":false,"error":"too_many_failed_attempts_locked_15m"}`))
		return
	}
	if !ok {
		s.audit.Log("login_failed", ip, "invalid admin token")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_token"}`))
		return
	}
	s.audit.Log("login_success", ip, "admin authenticated")
	s.auth.setSessionCookie(w, sess.id)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"csrf_token": sess.csrfToken,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_, ip := s.allowlist.Allows(r.RemoteAddr)
	if sess, ok := s.auth.validateSession(r, ip, time.Now().UTC()); ok {
		if !s.auth.validateCSRF(r, sess) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":"csrf_invalid"}`))
			return
		}
	}
	s.auth.logout(r)
	s.auth.clearSessionCookie(w)
	s.audit.Log("logout", ip, "admin signed out")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, ip := s.allowlist.Allows(r.RemoteAddr)
	sess, ok := s.auth.validateSession(r, ip, time.Now().UTC())
	if !ok {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "authenticated": false})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"authenticated": true,
		"csrf_token":    sess.csrfToken,
		"client_ip":     ip,
	})
}

func (s *Server) proxyControl(w http.ResponseWriter, method, path string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, s.cfg.ShieldURL+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Control-Token", s.cfg.ControlToken)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, out, err
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	code, out, err := s.proxyControl(w, http.MethodGet, "/control/status", nil)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error":"shield_control_unreachable"}`))
		return
	}
	w.WriteHeader(code)
	_, _ = w.Write(out)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	code, out, err := s.proxyControl(w, http.MethodGet, "/control/sessions", nil)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error":"shield_control_unreachable"}`))
		return
	}
	w.WriteHeader(code)
	_, _ = w.Write(out)
}

func (s *Server) handleRelease(w http.ResponseWriter, r *http.Request, sess *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.audit.Log("session_released", sess.clientIP, string(body))
	code, out, err := s.proxyControl(w, http.MethodPost, "/control/sessions/release", body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error":"shield_control_unreachable"}`))
		return
	}
	w.WriteHeader(code)
	_, _ = w.Write(out)
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request, sess *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.audit.Log("config_updated", sess.clientIP, string(body))
	code, out, err := s.proxyControl(w, http.MethodPost, "/control/config", body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error":"shield_control_unreachable"}`))
		return
	}
	w.WriteHeader(code)
	_, _ = w.Write(out)
}

func (s *Server) handleNotificationsRoute() http.Handler {
	getH := s.requireSession(false, s.handleNotificationsGet)
	postH := s.requireSession(true, s.handleNotificationsPost)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getH.ServeHTTP(w, r)
		case http.MethodPost:
			postH.ServeHTTP(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

func (s *Server) handleNotificationsGet(w http.ResponseWriter, _ *http.Request, _ *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"notifications": s.notifier.PublicView(),
	})
}

func (s *Server) handleNotificationsPost(w http.ResponseWriter, r *http.Request, sess *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	var req NotifyUpdateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_json"}`))
		return
	}
	view, err := s.notifier.Update(req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// Audit only non-secret channel flags and filter policy
	s.audit.Log("notifications_updated", sess.clientIP, fmt.Sprintf(
		"min=%s cooldown=%ds tg=%v discord=%v slack=%v webhook=%v",
		view.MinLevel, view.CooldownSec, view.Telegram.Enabled, view.Discord.Enabled, view.Slack.Enabled, view.Webhook.Enabled,
	))
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"notifications": view,
	})
}

func (s *Server) handleNotificationsTest(w http.ResponseWriter, r *http.Request, sess *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Channel string `json:"channel"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req)
	results := s.notifier.SendTest(r.Context(), req.Channel)
	s.audit.Log("notifications_tested", sess.clientIP, "channel="+req.Channel)
	allOK := len(results) > 0
	for _, res := range results {
		if !res.OK {
			allOK = false
			break
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      allOK,
		"results": results,
	})
}

func (s *Server) handleRecentEvents(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	lines := readTailLines(s.cfg.SIEMLogPath, 150)
	events := make([]json.RawMessage, 0, len(lines))
	for _, ln := range lines {
		if json.Valid([]byte(ln)) {
			events = append(events, json.RawMessage(ln))
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"count":  len(events),
		"events": events,
	})
}

// handleEventStream streams new SIEM JSONL lines in real time via Server-Sent Events (SSE),
// cleanly handling log rotation or truncation without ever writing to the SIEM log file.
func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	var offset int64
	if st, err := os.Stat(s.cfg.SIEMLogPath); err == nil {
		offset = st.Size()
	}

	_, _ = fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	ticker := time.NewTicker(750 * time.Millisecond)
	defer ticker.Stop()
	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case <-ticker.C:
			if s.cfg.SIEMLogPath == "" {
				continue
			}
			st, err := os.Stat(s.cfg.SIEMLogPath)
			if err != nil {
				continue
			}
			if st.Size() < offset {
				offset = 0 // file was truncated or rotated
			}
			if st.Size() == offset {
				continue
			}
			f, err := os.Open(s.cfg.SIEMLogPath)
			if err != nil {
				continue
			}
			_, _ = f.Seek(offset, io.SeekStart)
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line != "" && json.Valid([]byte(line)) {
					_, _ = fmt.Fprintf(w, "data: %s\n\n", line)
				}
			}
			newPos, _ := f.Seek(0, io.SeekCurrent)
			_ = f.Close()
			if newPos > offset {
				offset = newPos
				flusher.Flush()
			}
		}
	}
}

func readTailLines(path string, maxLines int) []string {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	// Read at most the last 512 KiB so large logs never spike RAM
	const maxScanBytes = 512 * 1024
	if st.Size() > maxScanBytes {
		_, _ = f.Seek(st.Size()-maxScanBytes, io.SeekStart)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
	ring := make([]string, 0, maxLines)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" {
			continue
		}
		if len(ring) < maxLines {
			ring = append(ring, ln)
		} else {
			copy(ring, ring[1:])
			ring[maxLines-1] = ln
		}
	}
	return ring
}
