package deception

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	maxLearnedHTMLPages = 16
	maxHTMLSnapshotSize = 32 * 1024 // 32 KiB per cached sanitized HTML shell
	maxLearnedAPIs      = 32
	maxAPISnapshotSize  = 8 * 1024 // 8 KiB per cached API schema
)

// JSONStyle represents the error/envelope convention used by the protected web app.
type JSONStyle string

const (
	JSONStyleOkError JSONStyle = "ok_error" // {"ok": false, "error": "..."}
	JSONStyleDetail  JSONStyle = "detail"   // {"detail": "..."} (FastAPI / DRF)
	JSONStyleMessage JSONStyle = "message"  // {"status": "error", "message": "..."} (Laravel / Express)
)

// MimicConfig can be loaded from JSON (--mimic-config) or populated automatically
// by ShadowTwin.Warmup() / LearnFromResponse().
type MimicConfig struct {
	SiteTitle       string                       `json:"site_title,omitempty"`
	SiteDomain      string                       `json:"site_domain,omitempty"`
	Lang            string                       `json:"lang,omitempty"` // "en", "id", etc.
	Favicon         string                       `json:"favicon,omitempty"`
	Stylesheets     []string                     `json:"stylesheets,omitempty"`
	TokenPrefix     string                       `json:"token_prefix,omitempty"` // e.g., "nwp_s26_" (opaque, no "canary" word)
	SessionCookie   string                       `json:"session_cookie,omitempty"`
	JSONStyle       JSONStyle                    `json:"json_style,omitempty"`
	UnauthorizedMsg string                       `json:"unauthorized_msg,omitempty"`
	LoginFailedMsg  string                       `json:"login_failed_msg,omitempty"`
	NotFoundMsg     string                       `json:"not_found_msg,omitempty"`
	RateLimitMsg    string                       `json:"rate_limit_msg,omitempty"`
	AppRevision     string                       `json:"app_revision,omitempty"`
	AuthRedirectTo  string                       `json:"auth_redirect_to,omitempty"` // e.g., "/login"
	ProtectedPaths  []string                     `json:"protected_paths,omitempty"`  // paths that 302 redirect when unauthenticated
	CustomAPI       map[string]CustomAPIResponse `json:"custom_api,omitempty"`
}

// CustomAPIResponse lets an operator define synthetic JSON overrides for specific API paths.
type CustomAPIResponse struct {
	Status int            `json:"status"`
	Body   map[string]any `json:"body"`
}

// ShadowTwin holds bounded, sanitized snapshots learned passively or at startup
// from any existing web server, making deception 100% web-agnostic.
type ShadowTwin struct {
	mu           sync.RWMutex
	cfg          MimicConfig
	htmlShells   map[string]string            // normalized path -> sanitized HTML template with {{TOKEN}} placeholder
	apiTemplates map[string]CustomAPIResponse // normalized API path -> sanitized synthetic JSON template
	learned      bool
}

// DefaultMimicConfig returns clean, neutral defaults when no config or warmup is available.
func DefaultMimicConfig() MimicConfig {
	return MimicConfig{
		SiteTitle:       "Web Application Portal",
		Lang:            "en",
		Favicon:         "/favicon.ico",
		TokenPrefix:     "nwp_s26_",
		SessionCookie:   "app_session",
		JSONStyle:       JSONStyleOkError,
		UnauthorizedMsg: "Authentication required or session expired.",
		LoginFailedMsg:  "Invalid credentials.",
		NotFoundMsg:     "Endpoint not found.",
		RateLimitMsg:    "Too many requests. Please try again shortly.",
		AppRevision:     "2026.12.17-b4",
		AuthRedirectTo:  "/login",
		ProtectedPaths:  []string{"/admin", "/admin.html", "/dashboard", "/dashboard.html", "/account", "/settings", "/guru", "/siswa"},
	}
}

// LoadMimicConfig reads an optional JSON override file and merges it onto defaults.
func LoadMimicConfig(path string) (MimicConfig, error) {
	cfg := DefaultMimicConfig()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	var userCfg MimicConfig
	if err := json.Unmarshal(raw, &userCfg); err != nil {
		return cfg, fmt.Errorf("parse mimic config: %w", err)
	}
	mergeMimicConfig(&cfg, userCfg)
	return cfg, nil
}

func mergeMimicConfig(dst *MimicConfig, src MimicConfig) {
	if src.SiteTitle != "" {
		dst.SiteTitle = src.SiteTitle
	}
	if src.SiteDomain != "" {
		dst.SiteDomain = src.SiteDomain
	}
	if src.Lang != "" {
		dst.Lang = src.Lang
	}
	if src.Favicon != "" {
		dst.Favicon = src.Favicon
	}
	if len(src.Stylesheets) > 0 {
		dst.Stylesheets = append([]string(nil), src.Stylesheets...)
	}
	if src.TokenPrefix != "" {
		dst.TokenPrefix = src.TokenPrefix
	}
	if src.SessionCookie != "" {
		dst.SessionCookie = src.SessionCookie
	}
	if src.JSONStyle != "" {
		dst.JSONStyle = src.JSONStyle
	}
	if src.UnauthorizedMsg != "" {
		dst.UnauthorizedMsg = src.UnauthorizedMsg
	}
	if src.LoginFailedMsg != "" {
		dst.LoginFailedMsg = src.LoginFailedMsg
	}
	if src.NotFoundMsg != "" {
		dst.NotFoundMsg = src.NotFoundMsg
	}
	if src.RateLimitMsg != "" {
		dst.RateLimitMsg = src.RateLimitMsg
	}
	if src.AppRevision != "" {
		dst.AppRevision = src.AppRevision
	}
	if src.AuthRedirectTo != "" {
		dst.AuthRedirectTo = src.AuthRedirectTo
	}
	if len(src.ProtectedPaths) > 0 {
		dst.ProtectedPaths = append([]string(nil), src.ProtectedPaths...)
	}
	if len(src.CustomAPI) > 0 {
		if dst.CustomAPI == nil {
			dst.CustomAPI = make(map[string]CustomAPIResponse, len(src.CustomAPI))
		}
		for k, v := range src.CustomAPI {
			dst.CustomAPI[strings.ToLower(k)] = v
		}
	}
}

// NewShadowTwin initializes a web-agnostic ShadowTwin store.
func NewShadowTwin(cfg MimicConfig) *ShadowTwin {
	if cfg.TokenPrefix == "" {
		cfg.TokenPrefix = "nwp_s26_"
	}
	if cfg.Lang == "" {
		cfg.Lang = "en"
	}
	if cfg.JSONStyle == "" {
		cfg.JSONStyle = JSONStyleOkError
	}
	if cfg.AuthRedirectTo == "" {
		cfg.AuthRedirectTo = "/login"
	}
	st := &ShadowTwin{
		cfg:          cfg,
		htmlShells:   make(map[string]string, 8),
		apiTemplates: make(map[string]CustomAPIResponse, 16),
	}
	for k, v := range cfg.CustomAPI {
		st.apiTemplates[strings.ToLower(k)] = v
	}
	return st
}

// ShadowStatus summarizes the learned Shadow Twin state for the management console.
type ShadowStatus struct {
	Learned          bool      `json:"learned"`
	SiteTitle        string    `json:"site_title"`
	Lang             string    `json:"lang"`
	JSONStyle        JSONStyle `json:"json_style"`
	TokenPrefix      string    `json:"token_prefix"`
	SessionCookie    string    `json:"session_cookie"`
	StylesheetCount  int       `json:"stylesheet_count"`
	HTMLShellCount   int       `json:"html_shell_count"`
	APITemplateCount int       `json:"api_template_count"`
}

// Status returns a lightweight read-only summary of the Shadow Twin state.
func (s *ShadowTwin) Status() ShadowStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ShadowStatus{
		Learned:          s.learned,
		SiteTitle:        s.cfg.SiteTitle,
		Lang:             s.cfg.Lang,
		JSONStyle:        s.cfg.JSONStyle,
		TokenPrefix:      s.cfg.TokenPrefix,
		SessionCookie:    s.cfg.SessionCookie,
		StylesheetCount:  len(s.cfg.Stylesheets),
		HTMLShellCount:   len(s.htmlShells),
		APITemplateCount: len(s.apiTemplates),
	}
}

// Snapshot returns a copy of the active MimicConfig (config + auto-learned fields).
func (s *ShadowTwin) Snapshot() MimicConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	if len(s.cfg.Stylesheets) > 0 {
		cp.Stylesheets = append([]string(nil), s.cfg.Stylesheets...)
	}
	if len(s.cfg.ProtectedPaths) > 0 {
		cp.ProtectedPaths = append([]string(nil), s.cfg.ProtectedPaths...)
	}
	return cp
}

// HTMLShell returns a sanitized HTML snapshot for path (if auto-learned).
func (s *ShadowTwin) HTMLShell(path string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.htmlShells[strings.ToLower(path)]
	return h, ok
}

// APITemplate returns a custom or auto-learned synthetic JSON response for path.
func (s *ShadowTwin) APITemplate(path string) (CustomAPIResponse, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.apiTemplates[strings.ToLower(path)]
	return t, ok
}

// IsProtectedPath checks whether unauthenticated GET should mimic a 302 redirect.
func (s *ShadowTwin) IsProtectedPath(path string) bool {
	p := strings.ToLower(path)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, pp := range s.cfg.ProtectedPaths {
		if p == strings.ToLower(pp) {
			return true
		}
	}
	return false
}

// Warmup performs a single lightweight, non-blocking startup crawl against the protected
// upstream (max 6 safe GETs) to automatically learn title, language, CSS stylesheets,
// sanitized HTML shells, session cookie name, and JSON error conventions.
func (s *ShadowTwin) Warmup(ctx context.Context, baseURL, hostHeader string, transport http.RoundTripper) int {
	if strings.TrimSpace(baseURL) == "" {
		return 0
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return 0
	}
	if transport == nil {
		transport = &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // loopback/local upstream warmup only
		}
	}
	client := &http.Client{
		Timeout:   4 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	probePaths := []string{
		"/",
		"/login",
		"/reset-password",
		"/api/public/settings",
		"/api/auth/me",
		"/api/health",
	}

	learnedCount := 0
	for _, p := range probePaths {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+p, nil)
		if err != nil {
			continue
		}
		if hostHeader != "" {
			req.Host = hostHeader
		}
		// Genuine browser headers so Shield itself never flags its own warmup probe
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "id-ID,id;q=0.9,en-US;q=0.8")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "none")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTMLSnapshotSize))
		resp.Body.Close()

		if s.LearnFromHTTP(p, resp.StatusCode, resp.Header, body) {
			learnedCount++
		}
	}
	return learnedCount
}

var (
	reTitleTag   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reHTMLLang   = regexp.MustCompile(`(?i)<html[^>]*\blang=["']([a-zA-Z-]+)["']`)
	reCSSLink    = regexp.MustCompile(`(?i)<link[^>]*rel=["']stylesheet["'][^>]*href=["']([^"']+)["']`)
	reCSSLinkRev = regexp.MustCompile(`(?i)<link[^>]*href=["']([^"']+)["'][^>]*rel=["']stylesheet["']`)
	reIconLink   = regexp.MustCompile(`(?i)<link[^>]*rel=["']icon["'][^>]*href=["']([^"']+)["']`)
	reScriptTag  = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reBodyClose  = regexp.MustCompile(`(?i)</body>`)
	reFormOpen   = regexp.MustCompile(`(?i)(<form\b[^>]*>)`)
)

// LearnFromHTTP extracts non-sensitive branding, HTML shells, and JSON schema style
// from a real upstream response. Thread-safe and strictly bounded in memory.
func (s *ShadowTwin) LearnFromHTTP(path string, status int, hdr http.Header, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	ct := strings.ToLower(hdr.Get("Content-Type"))
	pLow := strings.ToLower(path)

	s.mu.Lock()
	defer s.mu.Unlock()

	// Learn session cookie name from Set-Cookie if present
	for _, sc := range hdr.Values("Set-Cookie") {
		if eq := strings.IndexByte(sc, '='); eq > 0 {
			name := strings.TrimSpace(sc[:eq])
			if name != "" && len(name) <= 48 {
				s.cfg.SessionCookie = name
				break
			}
		}
	}

	if strings.Contains(ct, "text/html") && status == http.StatusOK {
		raw := string(body)
		if len(raw) > maxHTMLSnapshotSize {
			raw = raw[:maxHTMLSnapshotSize]
		}
		// Extract <title> from "/" (or first learned page)
		if pLow == "/" || s.cfg.SiteTitle == "Web Application Portal" {
			if m := reTitleTag.FindStringSubmatch(raw); len(m) > 1 {
				title := strings.TrimSpace(html.UnescapeString(m[1]))
				if title != "" && len(title) <= 140 {
					s.cfg.SiteTitle = title
				}
			}
		}
		// Extract <html lang="..."> and auto-adapt localized fallback messages
		if m := reHTMLLang.FindStringSubmatch(raw); len(m) > 1 {
			lang := strings.ToLower(strings.TrimSpace(m[1]))
			if lang != "" {
				s.cfg.Lang = lang
				if strings.HasPrefix(lang, "id") {
					s.applyIndonesianDefaultsIfUnset()
				}
			}
		}
		// Extract stylesheets (up to 6 unique)
		if len(s.cfg.Stylesheets) < 6 {
			seen := map[string]bool{}
			for _, st := range s.cfg.Stylesheets {
				seen[st] = true
			}
			for _, re := range []*regexp.Regexp{reCSSLink, reCSSLinkRev} {
				for _, m := range re.FindAllStringSubmatch(raw, 8) {
					href := strings.TrimSpace(m[1])
					if href != "" && !seen[href] && len(s.cfg.Stylesheets) < 6 {
						seen[href] = true
						s.cfg.Stylesheets = append(s.cfg.Stylesheets, href)
					}
				}
			}
		}
		if m := reIconLink.FindStringSubmatch(raw); len(m) > 1 {
			s.cfg.Favicon = strings.TrimSpace(m[1])
		}

		// Store sanitized HTML shell (strip inline scripts, inject opaque token placeholder)
		if len(s.htmlShells) < maxLearnedHTMLPages {
			s.htmlShells[pLow] = sanitizeHTMLForShadow(raw)
		}
		s.learned = true
		return true
	}

	if strings.Contains(ct, "application/json") && len(body) <= maxAPISnapshotSize {
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err != nil {
			return false
		}
		// Auto-detect JSON envelope convention
		if _, hasOK := obj["ok"]; hasOK {
			s.cfg.JSONStyle = JSONStyleOkError
		} else if _, hasDetail := obj["detail"]; hasDetail {
			s.cfg.JSONStyle = JSONStyleDetail
		} else if _, hasMsg := obj["message"]; hasMsg {
			s.cfg.JSONStyle = JSONStyleMessage
		}
		// Learn real localized 401/404 messages if seen
		if status == http.StatusUnauthorized {
			if msg := extractJSONErrorText(obj); msg != "" {
				s.cfg.UnauthorizedMsg = msg
			}
		}
		// Store sanitized synthetic copy of public 200 JSON responses (only if not overridden by user config)
		if status == http.StatusOK && len(s.apiTemplates) < maxLearnedAPIs {
			if _, exists := s.apiTemplates[pLow]; !exists {
				sanitized := sanitizeJSONObject(obj)
				s.apiTemplates[pLow] = CustomAPIResponse{Status: status, Body: sanitized}
			}
		}
		s.learned = true
		return true
	}

	return false
}

func (s *ShadowTwin) applyIndonesianDefaultsIfUnset() {
	def := DefaultMimicConfig()
	if s.cfg.UnauthorizedMsg == def.UnauthorizedMsg {
		s.cfg.UnauthorizedMsg = "Sesi tidak valid atau belum login."
	}
	if s.cfg.LoginFailedMsg == def.LoginFailedMsg {
		s.cfg.LoginFailedMsg = "Username, email, atau password salah."
	}
	if s.cfg.NotFoundMsg == def.NotFoundMsg {
		s.cfg.NotFoundMsg = "Endpoint API tidak ditemukan."
	}
	if s.cfg.RateLimitMsg == def.RateLimitMsg {
		s.cfg.RateLimitMsg = "Terlalu banyak permintaan. Silakan coba lagi dalam beberapa saat."
	}
}

// sanitizeHTMLForShadow strips inline <script> tags so the shadow page never runs live
// frontend code or leaks secrets, while preserving the exact real visual layout & CSS,
// and injects subtle opaque-token placeholders ({{TOKEN}} / {{SYNC_PATH}}).
func sanitizeHTMLForShadow(raw string) string {
	cleaned := reScriptTag.ReplaceAllString(raw, "")
	// Inject subtle hidden csrf_ref inside the first <form> if present
	if loc := reFormOpen.FindStringIndex(cleaned); loc != nil {
		cleaned = cleaned[:loc[1]] + "\n        <input type=\"hidden\" name=\"csrf_ref\" value=\"{{TOKEN}}\">" + cleaned[loc[1]:]
	}
	// Add a benign data-build-ref marker before </body>
	if reBodyClose.MatchString(cleaned) {
		cleaned = reBodyClose.ReplaceAllString(cleaned, "<meta name=\"app-session-ref\" content=\"{{TOKEN}}\" data-sync=\"{{SYNC_PATH}}\">\n</body>")
	}
	return cleaned
}

func extractJSONErrorText(obj map[string]any) string {
	for _, k := range []string{"error", "detail", "message"} {
		if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" && len(v) <= 200 {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// sanitizeJSONObject clones a learned JSON response while blanking arrays/personal fields
// and embedding a natural-looking session_ref placeholder so no real PII is ever mirrored.
func sanitizeJSONObject(src map[string]any) map[string]any {
	out := make(map[string]any, len(src)+1)
	for k, v := range src {
		kl := strings.ToLower(k)
		// Never mirror real user lists, emails, passwords, or personal fields
		if strings.Contains(kl, "password") || strings.Contains(kl, "secret") || strings.Contains(kl, "token") || strings.Contains(kl, "email") {
			continue
		}
		switch val := v.(type) {
		case []any:
			out[k] = []any{}
		case map[string]any:
			out[k] = map[string]any{}
		default:
			out[k] = val
		}
	}
	out["session_ref"] = "{{TOKEN}}"
	return out
}

// FormatError builds an error JSON map matching the target app's learned JSONStyle.
func (s *ShadowTwin) FormatError(msg, traceID string) map[string]any {
	cfg := s.Snapshot()
	switch cfg.JSONStyle {
	case JSONStyleDetail:
		m := map[string]any{"detail": msg}
		if traceID != "" {
			m["request_id"] = traceID
		}
		return m
	case JSONStyleMessage:
		m := map[string]any{"status": "error", "message": msg}
		if traceID != "" {
			m["trace_id"] = traceID
		}
		return m
	default:
		m := map[string]any{"ok": false, "error": msg}
		if traceID != "" {
			m["trace_id"] = traceID
		}
		return m
	}
}
