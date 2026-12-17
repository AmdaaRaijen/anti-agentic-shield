package console

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "aas_console_sid"
	maxAdminSessions  = 64
	sessionTTL        = 30 * time.Minute
	maxLoginFailures  = 5
	loginFailWindow   = 10 * time.Minute
	loginLockoutDur   = 15 * time.Minute
)

// Allowlist enforces default-deny network access based solely on TCP RemoteAddr
// (never trusting spoofable X-Forwarded-For headers).
type Allowlist struct {
	prefixes []netip.Prefix
}

// ParseAllowlist parses a comma-separated list of IP or CIDR entries.
// Rejects wildcard catch-alls (0.0.0.0/0 or ::/0) to enforce strict default-deny.
func ParseAllowlist(raw string) (*Allowlist, error) {
	parts := strings.Split(raw, ",")
	var prefixes []netip.Prefix
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			addr, err := netip.ParseAddr(p)
			if err != nil {
				return nil, fmt.Errorf("invalid allowlist IP %q: %w", p, err)
			}
			addr = addr.Unmap()
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
			continue
		}
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("invalid allowlist CIDR %q: %w", p, err)
		}
		if pfx.Bits() == 0 {
			return nil, fmt.Errorf("wildcard CIDR %q is forbidden (default-deny policy)", p)
		}
		prefixes = append(prefixes, pfx.Masked())
	}
	if len(prefixes) == 0 {
		return nil, errors.New("allowlist is empty (default-deny requires at least one explicit IP/CIDR)")
	}
	return &Allowlist{prefixes: prefixes}, nil
}

// Allows reports whether the TCP remoteAddr IP belongs to the explicit allowlist.
func (a *Allowlist) Allows(remoteAddr string) (bool, string) {
	ipStr := extractTCPHost(remoteAddr)
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false, ipStr
	}
	addr = addr.Unmap()
	for _, pfx := range a.prefixes {
		if pfx.Contains(addr) {
			return true, addr.String()
		}
	}
	return false, addr.String()
}

func extractTCPHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return strings.TrimSpace(host)
}

// IsLoopbackListen checks whether a listen address binds strictly to loopback.
func IsLoopbackListen(listenAddr string) bool {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

// ValidateSecurityConfig enforces fail-closed startup rules:
// - Non-loopback bindings REQUIRE both explicit --allow-cidrs AND TLS cert/key.
// - Admin token must be >= 32 chars.
func ValidateSecurityConfig(listenAddr, allowCIDRs, tlsCert, tlsKey, adminToken string) (*Allowlist, bool, error) {
	if len(strings.TrimSpace(adminToken)) < 32 {
		return nil, false, errors.New("admin token must be at least 32 characters")
	}
	isLoopback := IsLoopbackListen(listenAddr)
	useTLS := tlsCert != "" || tlsKey != ""
	if useTLS && (tlsCert == "" || tlsKey == "") {
		return nil, false, errors.New("both --tls-cert and --tls-key must be set together")
	}
	if !isLoopback {
		if strings.TrimSpace(allowCIDRs) == "" {
			return nil, false, errors.New("refusing to bind non-loopback address without explicit --allow-cidrs (default-deny)")
		}
		if !useTLS {
			return nil, false, errors.New("refusing to bind non-loopback address without TLS (--tls-cert and --tls-key required)")
		}
	}
	if strings.TrimSpace(allowCIDRs) == "" {
		allowCIDRs = "127.0.0.1/32,::1/128"
	}
	al, err := ParseAllowlist(allowCIDRs)
	if err != nil {
		return nil, false, err
	}
	return al, useTLS, nil
}

// GenerateRandomToken creates a cryptographically random hex token (32 bytes = 64 hex chars).
func GenerateRandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type adminSession struct {
	id        string
	csrfToken string
	clientIP  string
	createdAt time.Time
	expiresAt time.Time
}

type failRecord struct {
	attempts    []time.Time
	lockedUntil time.Time
}

type authManager struct {
	mu         sync.Mutex
	adminToken []byte
	useTLS     bool
	sessions   map[string]*adminSession
	failures   map[string]*failRecord
}

func newAuthManager(adminToken string, useTLS bool) *authManager {
	return &authManager{
		adminToken: []byte(strings.TrimSpace(adminToken)),
		useTLS:     useTLS,
		sessions:   make(map[string]*adminSession),
		failures:   make(map[string]*failRecord),
	}
}

func (a *authManager) isLocked(ip string, now time.Time) (bool, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fr, ok := a.failures[ip]
	if !ok || fr.lockedUntil.IsZero() {
		return false, 0
	}
	if now.Before(fr.lockedUntil) {
		return true, fr.lockedUntil.Sub(now)
	}
	delete(a.failures, ip)
	return false, 0
}

func (a *authManager) recordFailure(ip string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	fr, ok := a.failures[ip]
	if !ok {
		fr = &failRecord{}
		a.failures[ip] = fr
	}
	cutoff := now.Add(-loginFailWindow)
	kept := fr.attempts[:0]
	for _, ts := range fr.attempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	fr.attempts = kept
	if len(fr.attempts) >= maxLoginFailures {
		fr.lockedUntil = now.Add(loginLockoutDur)
		return true
	}
	return false
}

func (a *authManager) login(ip, providedToken string, now time.Time) (*adminSession, bool, bool) {
	if locked, _ := a.isLocked(ip, now); locked {
		return nil, false, true
	}
	got := []byte(strings.TrimSpace(providedToken))
	if len(got) != len(a.adminToken) || subtle.ConstantTimeCompare(got, a.adminToken) != 1 {
		lockedNow := a.recordFailure(ip, now)
		return nil, false, lockedNow
	}

	sid, err := GenerateRandomToken()
	if err != nil {
		return nil, false, false
	}
	csrf, err := GenerateRandomToken()
	if err != nil {
		return nil, false, false
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.failures, ip)
	// Prune expired & cap total active sessions
	for k, s := range a.sessions {
		if now.After(s.expiresAt) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) >= maxAdminSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, s := range a.sessions {
			if oldestKey == "" || s.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = s.createdAt
			}
		}
		if oldestKey != "" {
			delete(a.sessions, oldestKey)
		}
	}

	sess := &adminSession{
		id:        sid,
		csrfToken: csrf,
		clientIP:  ip,
		createdAt: now,
		expiresAt: now.Add(sessionTTL),
	}
	a.sessions[sid] = sess
	return sess, true, false
}

func (a *authManager) validateSession(r *http.Request, ip string, now time.Time) (*adminSession, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	sess, ok := a.sessions[c.Value]
	if !ok {
		return nil, false
	}
	if now.After(sess.expiresAt) || sess.clientIP != ip {
		delete(a.sessions, c.Value)
		return nil, false
	}
	// Sliding TTL
	sess.expiresAt = now.Add(sessionTTL)
	return sess, true
}

func (a *authManager) validateCSRF(r *http.Request, sess *adminSession) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	got := []byte(strings.TrimSpace(r.Header.Get("X-CSRF-Token")))
	want := []byte(sess.csrfToken)
	return len(got) == len(want) && subtle.ConstantTimeCompare(got, want) == 1
}

func (a *authManager) logout(r *http.Request) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, c.Value)
	a.mu.Unlock()
}

func (a *authManager) setSessionCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.useTLS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (a *authManager) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   a.useTLS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// auditLogger writes structured JSONL audit logs for every console access/action.
type auditLogger struct {
	mu   sync.Mutex
	file *os.File
}

func newAuditLogger(path string) (*auditLogger, error) {
	if strings.TrimSpace(path) == "" {
		return &auditLogger{}, nil
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	return &auditLogger{file: f}, nil
}

func (l *auditLogger) Log(action, ip, detail string) {
	if l == nil || l.file == nil {
		return
	}
	entry := map[string]any{
		"@timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"module":     "anti-agentic-console",
		"action":     action,
		"source_ip":  ip,
		"detail":     detail,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	l.mu.Lock()
	_, _ = l.file.Write(append(b, '\n'))
	l.mu.Unlock()
}

func (l *auditLogger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}
