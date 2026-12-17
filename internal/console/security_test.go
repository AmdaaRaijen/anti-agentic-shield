package console

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

const testAdminTok = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestFailClosedStartupValidation(t *testing.T) {
	// Reject non-loopback without allow-cidrs
	if _, _, err := ValidateSecurityConfig("0.0.0.0:9443", "", "cert.pem", "key.pem", testAdminTok); err == nil {
		t.Fatal("expected error for non-loopback without allow-cidrs")
	}
	// Reject non-loopback without TLS
	if _, _, err := ValidateSecurityConfig("0.0.0.0:9443", "1.2.3.4/32", "", "", testAdminTok); err == nil {
		t.Fatal("expected error for non-loopback without TLS")
	}
	// Reject wildcard CIDR 0.0.0.0/0 (violates default-deny)
	if _, _, err := ValidateSecurityConfig("0.0.0.0:9443", "0.0.0.0/0", "cert.pem", "key.pem", testAdminTok); err == nil {
		t.Fatal("expected error for wildcard CIDR 0.0.0.0/0")
	}
	// Reject short admin token
	if _, _, err := ValidateSecurityConfig("127.0.0.1:9443", "", "", "", "short"); err == nil {
		t.Fatal("expected error for short admin token")
	}
	// Accept loopback-only default
	if _, _, err := ValidateSecurityConfig("127.0.0.1:9443", "", "", "", testAdminTok); err != nil {
		t.Fatalf("expected loopback config to succeed: %v", err)
	}
}

func TestDefaultDenyAllowlistAuthLockoutAndCSRF(t *testing.T) {
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:9443",
		AllowCIDRs: "127.0.0.1/32,10.20.30.40/32",
		AdminToken: testAdminTok,
		ShieldURL:  "http://127.0.0.1:9090",
	})
	if err != nil {
		t.Fatalf("New console: %v", err)
	}
	defer srv.Close()

	h := srv.Handler()

	// 1. Non-whitelisted IP MUST be denied 403 EVEN IF it spoofs X-Forwarded-For: 127.0.0.1!
	reqDeny := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDeny.RemoteAddr = "203.0.113.9:55555"
	reqDeny.Header.Set("X-Forwarded-For", "127.0.0.1")
	recDeny := httptest.NewRecorder()
	h.ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-whitelisted IP with spoofed XFF, got %d", recDeny.Code)
	}

	// 2. Whitelisted IP gets strict security headers on "/"
	reqOK := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOK.RemoteAddr = "127.0.0.1:50001"
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on / for whitelisted IP, got %d", recOK.Code)
	}
	if recOK.Header().Get("X-Frame-Options") != "DENY" || recOK.Header().Get("X-Content-Type-Options") != "nosniff" || recOK.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing strict security headers: %+v", recOK.Header())
	}

	// 3. Brute-force lockout after 5 bad logins from whitelisted IP 10.20.30.40
	for i := 0; i < 5; i++ {
		rBad := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"token":"wrong-token"}`))
		rBad.RemoteAddr = "10.20.30.40:44444"
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, rBad)
		if i < 4 && recBad.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, recBad.Code)
		}
		if i == 4 && recBad.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt 5: expected 429 lockout, got %d", recBad.Code)
		}
	}

	// 4. Valid login from 127.0.0.1 -> sets HttpOnly SameSite=Strict cookie + CSRF token
	rLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"token":"`+testAdminTok+`"}`))
	rLogin.RemoteAddr = "127.0.0.1:50002"
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, rLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %s", recLogin.Code, recLogin.Body.String())
	}
	cookies := recLogin.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", cookies)
	}
	var loginResp struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &loginResp)
	if len(loginResp.CSRF) < 32 {
		t.Fatalf("expected strong CSRF token, got %q", loginResp.CSRF)
	}

	// 5. POST /api/config WITHOUT CSRF token MUST fail 403
	rNoCSRF := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"deception_profile":"off"}`))
	rNoCSRF.RemoteAddr = "127.0.0.1:50003"
	rNoCSRF.AddCookie(cookies[0])
	recNoCSRF := httptest.NewRecorder()
	h.ServeHTTP(recNoCSRF, rNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for POST without CSRF token, got %d", recNoCSRF.Code)
	}

	// 6. POST /api/config with cross-site Sec-Fetch-Site MUST fail 403 even with CSRF token
	rCross := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"deception_profile":"off"}`))
	rCross.RemoteAddr = "127.0.0.1:50004"
	rCross.AddCookie(cookies[0])
	rCross.Header.Set("X-CSRF-Token", loginResp.CSRF)
	rCross.Header.Set("Sec-Fetch-Site", "cross-site")
	recCross := httptest.NewRecorder()
	h.ServeHTTP(recCross, rCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", recCross.Code)
	}
}
