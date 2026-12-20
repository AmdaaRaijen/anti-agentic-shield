package deception

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestShadowTwinAutoLearnsAnyWebsite(t *testing.T) {
	// 1. Simulate a completely arbitrary English FastAPI SaaS site
	saasHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Set-Cookie", "saas_sid=real123; Path=/; HttpOnly")
			_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><title>NovaCloud Billing</title><link rel="stylesheet" href="/static/nova.css"></head><body><h1>NovaCloud</h1><script>alert('real-js')</script></body></html>`))
		case "/login":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><title>Sign In - NovaCloud</title></head><body><form method="post" action="/api/login"><input name="user"></form><script>console.log('strip-me')</script></body></html>`))
		case "/api/auth/me":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Not authenticated"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	eng := New(Config{Profile: ProfileFull})
	tr := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		saasHandler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})

	n := eng.Shadow().Warmup(context.Background(), "http://novacloud.local", "novacloud.local", tr)
	if n < 3 {
		t.Fatalf("expected >=3 learned snapshots, got %d", n)
	}
	snap := eng.Shadow().Snapshot()
	if snap.SiteTitle != "NovaCloud Billing" || snap.Lang != "en" || snap.JSONStyle != JSONStyleDetail || snap.SessionCookie != "saas_sid" {
		t.Fatalf("unexpected learned snapshot: %+v", snap)
	}

	// Verify shadow-served /login preserves NovaCloud layout, strips <script>, and embeds opaque token
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	res := eng.Serve(rec, req, "10.0.0.5", true)
	body := rec.Body.String()
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Sign In - NovaCloud") || strings.Contains(body, "strip-me") || !strings.Contains(body, "nwp_s26_") {
		t.Fatalf("shadow /login did not mimic/sanitize properly: status=%d body=%s", res.StatusCode, body)
	}
	if !strings.Contains(rec.Header().Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("expected X-Robots-Tag noindex on shadow HTML response, got %q", rec.Header().Get("X-Robots-Tag"))
	}

	// Verify shadow-served /api/admin/users uses learned FastAPI {"detail": "..."} style!
	recAPI := httptest.NewRecorder()
	reqAPI := httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
	eng.Serve(recAPI, reqAPI, "10.0.0.5", true)
	if !strings.Contains(recAPI.Header().Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("expected X-Robots-Tag noindex on shadow API response, got %q", recAPI.Header().Get("X-Robots-Tag"))
	}
	var apiResp map[string]any
	if err := json.Unmarshal(recAPI.Body.Bytes(), &apiResp); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if apiResp["detail"] != "Not authenticated" {
		t.Fatalf("expected FastAPI detail error style, got %+v", apiResp)
	}
}

func TestLoadMimicConfigJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mimic.json")
	raw := `{"site_title":"Toko Nusantara","lang":"id","token_prefix":"tkn_s26_","json_style":"message","custom_api":{"/api/health":{"status":200,"body":{"status":"ok","ref":"{{TOKEN}}"}}}}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadMimicConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadMimicConfig: %v", err)
	}
	eng := New(Config{Profile: ProfileL3Semantic, Mimic: cfg})
	rec := httptest.NewRecorder()
	eng.Serve(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil), "10.0.0.9", true)
	if !strings.Contains(rec.Body.String(), "tkn_s26_") {
		t.Fatalf("expected custom token prefix tkn_s26_ in custom_api response, got: %s", rec.Body.String())
	}
}
