package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/research/anti-agentic-attack/internal/telemetry"
)

func TestValidateOutboundWebhookURLBlocksSSRF(t *testing.T) {
	blocked := []string{
		"http://hooks.slack.com/services/T00/B00/XXX",
		"https://127.0.0.1/hook",
		"https://localhost/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.5/hook",
		"https://192.168.1.10/hook",
		"https://172.16.0.1/hook",
		"https://100.64.0.1/hook",
		"https://[::1]/hook",
		"https://metadata.google.internal/hook",
		"file:///etc/passwd",
	}
	for _, u := range blocked {
		if err := ValidateOutboundWebhookURL(u); err == nil {
			t.Fatalf("expected SSRF URL %q to be rejected", u)
		}
	}
	allowed := []string{
		"https://discord.com/api/webhooks/123/abc",
		"https://hooks.slack.com/services/T00/B00/XXX",
		"https://alerts.example.com/ingest",
	}
	for _, u := range allowed {
		if err := ValidateOutboundWebhookURL(u); err != nil {
			t.Fatalf("expected valid HTTPS URL %q to be allowed, got: %v", u, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNotifierDeliveryDedupFilterAndPersistence(t *testing.T) {
	var mu sync.Mutex
	var gotTelegramPath, gotTelegramText string
	var gotDiscordTitle, gotSlackText, gotWebhookAuth, gotWebhookSource string

	mockTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		rec := httptest.NewRecorder()
		switch r.URL.Host {
		case "api.telegram.org":
			var m map[string]any
			_ = json.Unmarshal(body, &m)
			mu.Lock()
			gotTelegramPath = r.URL.Path
			gotTelegramText, _ = m["text"].(string)
			mu.Unlock()
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.WriteString(`{"ok":true}`)
		case "discord.com":
			var m struct {
				Embeds []struct {
					Title string `json:"title"`
				} `json:"embeds"`
			}
			_ = json.Unmarshal(body, &m)
			mu.Lock()
			if len(m.Embeds) > 0 {
				gotDiscordTitle = m.Embeds[0].Title
			}
			mu.Unlock()
			rec.WriteHeader(http.StatusNoContent)
		case "hooks.slack.com":
			var m map[string]any
			_ = json.Unmarshal(body, &m)
			mu.Lock()
			gotSlackText, _ = m["text"].(string)
			mu.Unlock()
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.WriteString("ok")
		case "alerts.example.com":
			var m map[string]any
			_ = json.Unmarshal(body, &m)
			mu.Lock()
			gotWebhookAuth = r.Header.Get("Authorization")
			gotWebhookSource, _ = m["source"].(string)
			mu.Unlock()
			rec.WriteHeader(http.StatusAccepted)
		default:
			rec.WriteHeader(http.StatusNotFound)
		}
		return rec.Result(), nil
	})

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "notify.json")
	siemPath := filepath.Join(tmpDir, "siem-events.jsonl")
	if err := os.WriteFile(siemPath, nil, 0o640); err != nil {
		t.Fatal(err)
	}

	n := newNotifier(cfgPath, siemPath)
	n.client = &http.Client{Timeout: 3 * time.Second, Transport: mockTransport}
	defer n.Close()

	var upd NotifyUpdateRequest
	upd.MinLevel = telemetry.LevelHigh
	upd.CooldownSec = 120
	upd.IncludeNoisyDeception = false
	upd.Telegram.Enabled = true
	upd.Telegram.BotToken = "123456:SECRET_TELEGRAM_TOKEN"
	upd.Telegram.ChatID = "-100999888"
	upd.Discord.Enabled = true
	upd.Discord.WebhookURL = "https://discord.com/api/webhooks/123/secret-discord"
	upd.Slack.Enabled = true
	upd.Slack.WebhookURL = "https://hooks.slack.com/services/T00/B00/secret-slack"
	upd.Webhook.Enabled = true
	upd.Webhook.WebhookURL = "https://alerts.example.com/ingest"
	upd.Webhook.BearerToken = "wh-secret-bearer-token-999"

	view, err := n.Update(upd)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	// Secrets must be redacted in PublicView
	if !view.Telegram.TokenConfigured || strings.Contains(view.Telegram.TokenPreview, "SECRET_TELEGRAM_TOKEN") {
		t.Fatalf("expected masked telegram token preview, got %+v", view.Telegram)
	}
	if !view.Webhook.TokenConfigured || strings.Contains(view.Webhook.TokenPreview, "wh-secret-bearer-token-999") {
		t.Fatalf("expected masked webhook token preview, got %+v", view.Webhook)
	}

	// Partial update omitting secrets must preserve existing stored secrets
	var partial NotifyUpdateRequest
	partial.MinLevel = telemetry.LevelHigh
	partial.CooldownSec = 60
	partial.Telegram.Enabled = true
	partial.Telegram.ChatID = "-100999888"
	partial.Discord.Enabled = true
	partial.Slack.Enabled = true
	partial.Webhook.Enabled = true
	if _, err := n.Update(partial); err != nil {
		t.Fatalf("partial update should preserve stored secrets, got: %v", err)
	}

	// Test all 4 channels via SendTest
	results := n.SendTest(context.Background(), "all")
	if len(results) != 4 {
		t.Fatalf("expected 4 test results, got %+v", results)
	}
	for _, r := range results {
		if !r.OK {
			t.Fatalf("channel %s test failed: %s", r.Channel, r.Error)
		}
	}

	mu.Lock()
	if gotTelegramPath != "/bot123456:SECRET_TELEGRAM_TOKEN/sendMessage" || !strings.Contains(gotTelegramText, "TEST-001") {
		t.Fatalf("unexpected telegram request: path=%q text=%q", gotTelegramPath, gotTelegramText)
	}
	if !strings.Contains(gotDiscordTitle, "TEST-001") {
		t.Fatalf("unexpected discord title: %q", gotDiscordTitle)
	}
	if !strings.Contains(gotSlackText, "TEST-001") {
		t.Fatalf("unexpected slack text: %q", gotSlackText)
	}
	if gotWebhookAuth != "Bearer wh-secret-bearer-token-999" || gotWebhookSource != "anti-agentic-shield" {
		t.Fatalf("unexpected generic webhook request: auth=%q source=%q", gotWebhookAuth, gotWebhookSource)
	}
	mu.Unlock()

	// Filter & anti-spam checks
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	evLow := telemetry.ECSEvent{
		Rule:    telemetry.ECSRule{ID: "AG-101", Name: "enrich_probe_signature"},
		Source:  telemetry.ECSSource{IP: "198.51.100.10"},
		Agentic: telemetry.ECSAgenticMeta{Level: telemetry.LevelLow},
	}
	if n.ProcessEvent(evLow, base) {
		t.Fatal("LOW event must be filtered out when MinLevel=HIGH")
	}

	evNoisy := telemetry.ECSEvent{
		Rule:    telemetry.ECSRule{ID: "AG-303", Name: "deception_payload_served"},
		Source:  telemetry.ECSSource{IP: "198.51.100.10"},
		Agentic: telemetry.ECSAgenticMeta{Level: telemetry.LevelHigh},
	}
	if n.ProcessEvent(evNoisy, base) {
		t.Fatal("AG-303 must be suppressed when IncludeNoisyDeception=false")
	}

	evCrit := telemetry.ECSEvent{
		Rule:    telemetry.ECSRule{ID: "AG-402", Name: "shadow_containment_activated"},
		Source:  telemetry.ECSSource{IP: "198.51.100.10"},
		Agentic: telemetry.ECSAgenticMeta{Level: telemetry.LevelCritical, ActorClass: telemetry.ActorConfirmedAgentic},
	}
	if !n.ProcessEvent(evCrit, base) {
		t.Fatal("first CRITICAL AG-402 event should enqueue")
	}
	if n.ProcessEvent(evCrit, base.Add(15*time.Second)) {
		t.Fatal("duplicate (IP, rule) within 60s cooldown must be suppressed")
	}
	if !n.ProcessEvent(evCrit, base.Add(65*time.Second)) {
		t.Fatal("event after cooldown expiry should enqueue again")
	}

	// Verify config persisted on disk and reloads cleanly
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected persisted notify.json: %v", err)
	}
	n2 := newNotifier(cfgPath, siemPath)
	defer n2.Close()
	if !n2.PublicView().Telegram.TokenConfigured || n2.PublicView().CooldownSec != 60 {
		t.Fatalf("reloaded notifier lost persisted config: %+v", n2.PublicView())
	}
}

func TestConsoleNotificationsAPIAuthCSRFAndSSRF(t *testing.T) {
	tmpDir := t.TempDir()
	srv, err := New(Config{
		ListenAddr:       "127.0.0.1:9443",
		AllowCIDRs:       "127.0.0.1/32",
		AdminToken:       testAdminTok,
		ShieldURL:        "http://127.0.0.1:9090",
		AuditLogPath:     filepath.Join(tmpDir, "audit.jsonl"),
		NotifyConfigPath: filepath.Join(tmpDir, "notify.json"),
	})
	if err != nil {
		t.Fatalf("New console: %v", err)
	}
	defer srv.Close()
	h := srv.Handler()

	// Unauthenticated GET /api/notifications -> 401
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/notifications", nil)
	reqUnauth.RemoteAddr = "127.0.0.1:50010"
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", recUnauth.Code)
	}

	// Login
	rLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"token":"`+testAdminTok+`"}`))
	rLogin.RemoteAddr = "127.0.0.1:50011"
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, rLogin)
	cookie := recLogin.Result().Cookies()[0]
	var lr struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &lr)

	// POST SSRF URL via API must be rejected 400
	badBody := `{"min_level":"CRITICAL","cooldown_sec":300,"webhook":{"enabled":true,"webhook_url":"http://127.0.0.1:9090/control/status"}}`
	rBad := httptest.NewRequest(http.MethodPost, "/api/notifications", bytes.NewBufferString(badBody))
	rBad.RemoteAddr = "127.0.0.1:50012"
	rBad.AddCookie(cookie)
	rBad.Header.Set("X-CSRF-Token", lr.CSRF)
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, rBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF webhook URL, got %d: %s", recBad.Code, recBad.Body.String())
	}

	// Valid POST saving Telegram settings succeeds and masks token on GET
	goodBody := `{"min_level":"CRITICAL","cooldown_sec":180,"telegram":{"enabled":true,"bot_token":"9999:SUPER_SECRET_BOT_KEY","chat_id":"-100123"}}`
	rGood := httptest.NewRequest(http.MethodPost, "/api/notifications", bytes.NewBufferString(goodBody))
	rGood.RemoteAddr = "127.0.0.1:50013"
	rGood.AddCookie(cookie)
	rGood.Header.Set("X-CSRF-Token", lr.CSRF)
	recGood := httptest.NewRecorder()
	h.ServeHTTP(recGood, rGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 saving valid telegram config, got %d: %s", recGood.Code, recGood.Body.String())
	}
	if strings.Contains(recGood.Body.String(), "SUPER_SECRET_BOT_KEY") {
		t.Fatalf("API response must NEVER echo raw bot token: %s", recGood.Body.String())
	}
}
