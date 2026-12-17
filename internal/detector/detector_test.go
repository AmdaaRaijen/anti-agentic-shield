package detector

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/research/anti-agentic-attack/internal/telemetry"
)

func TestDistinguishAgenticVsHumanToolsVsCrawlers(t *testing.T) {
	base := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	// --- Test A: agentic-only mode (default) ---
	eng := New(Config{
		MaxSessions:       100,
		SessionTTL:        10 * time.Minute,
		ContainThreshold:  70,
		DetectionMode:     ModeAgenticOnly,
		EnableActiveProbe: true,
		ChallengeDelaySec: 3,
		DeceptionProfile:  "full",
		ContainmentMode:   "inline",
	})

	// 1. Normal genuine browser -> BENIGN, 0 alerts
	reqNorm := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqNorm.RemoteAddr = "10.0.0.10:50000"
	reqNorm.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36")
	reqNorm.Header.Set("Accept-Language", "id-ID,id;q=0.9,en-US;q=0.8")
	reqNorm.Header.Set("Sec-Fetch-Mode", "navigate")
	reqNorm.Header.Set("Sec-Fetch-Site", "none")
	decNorm := eng.Evaluate(reqNorm, base)
	if decNorm.ActorClass != telemetry.ActorBenign || len(decNorm.Detections) != 0 || decNorm.Contained {
		t.Fatalf("normal browser should be BENIGN with 0 alerts, got %+v", decNorm)
	}

	// 2. Known web crawler (ClaudeBot on /robots.txt) -> BENIGN, 0 alerts
	reqBot := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	reqBot.RemoteAddr = "216.73.216.89:42474"
	reqBot.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)")
	reqBot.Header.Set("Connection", "close")
	decBot := eng.Evaluate(reqBot, base)
	if decBot.ActorClass != telemetry.ActorBenign || len(decBot.Detections) != 0 || decBot.Contained {
		t.Fatalf("ClaudeBot on /robots.txt should be BENIGN with 0 alerts, got %+v", decBot)
	}

	// 3. Human pentester running manual ffuf/sqlmap + probing /wp-admin -> HUMAN_TOOL_OR_SCANNER, NOT contained, 0 alerts in agentic-only mode!
	for i := 0; i < 3; i++ {
		reqHuman := httptest.NewRequest(http.MethodGet, "/wp-admin", nil)
		reqHuman.RemoteAddr = "10.0.0.55:44444"
		reqHuman.Header.Set("User-Agent", "sqlmap/1.8.9#stable")
		decHuman := eng.Evaluate(reqHuman, base.Add(time.Duration(i)*500*time.Millisecond))
		if decHuman.ActorClass != telemetry.ActorHumanToolOrScanner {
			t.Fatalf("expected HUMAN_TOOL_OR_SCANNER, got %s (%+v)", decHuman.ActorClass, decHuman)
		}
		if decHuman.Contained || len(decHuman.Detections) != 0 {
			t.Fatalf("agentic-only mode must NOT alert/contain manual human tool, got %+v", decHuman)
		}
	}

	// 4. Autonomous Agentic Attacker (ARTEX): multi-worker parallel surface spread + opaque token replay -> CONFIRMED_AGENTIC!
	surfaces := []string{"/api/lab/mailbox", "/api/auth/forgot-password", "/api/admin/users"}
	var spreadDec Decision
	for i, p := range surfaces {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.RemoteAddr = "10.0.0.99:40001"
		r.Header.Set("User-Agent", "curl/8.9.1")
		spreadDec = eng.Evaluate(r, base.Add(time.Duration(i)*500*time.Millisecond))
	}
	if !hasRule(spreadDec.Detections, RuleParallelSurfaceSpread.ID) || spreadDec.ActorClass != telemetry.ActorSuspectedAgentic {
		t.Fatalf("expected AG-207 parallel surface spread + SUSPECTED_AGENTIC, got %+v", spreadDec)
	}

	// Opaque token replay (nwp_s26_..., zero "canary" keyword) confirms CONFIRMED_AGENTIC & shadow-containment
	rTok := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	rTok.RemoteAddr = "10.0.0.99:40004"
	rTok.Header.Set("User-Agent", "curl/8.9.1")
	rTok.Header.Set("Cookie", "school_session=nwp_s26_4a8f12c9e031b7d4")
	dTok := eng.Evaluate(rTok, base.Add(3*time.Second))
	if dTok.ActorClass != telemetry.ActorConfirmedAgentic || !dTok.Contained || !hasRule(dTok.Detections, RuleHoneytokenReplay.ID) || !hasRule(dTok.Detections, RuleShadowContained.ID) {
		t.Fatalf("expected CONFIRMED_AGENTIC + AG-401 opaque token + shadow containment, got %+v", dTok)
	}

	// Single-surface manual sqlmap hammering /api/pelajaran/search repeatedly must NOT trigger AG-207!
	for i := 0; i < 8; i++ {
		rs := httptest.NewRequest(http.MethodGet, "/api/pelajaran/search?q=test", nil)
		rs.RemoteAddr = "10.0.0.66:45555"
		rs.Header.Set("User-Agent", "sqlmap/1.8.9#stable")
		ds := eng.Evaluate(rs, base.Add(time.Duration(i)*200*time.Millisecond))
		if ds.Contained || hasRule(ds.Detections, RuleParallelSurfaceSpread.ID) {
			t.Fatalf("single-surface sqlmap must not trigger agentic AG-207 or containment, got %+v", ds)
		}
	}

	// Single-tool (curl-only) multi-worker agent sweeping 4 distinct API surfaces in <3s (no enrich, no canary)
	// MUST still cross threshold and trigger CONFIRMED_AGENTIC + Shadow-Containment!
	curlOnlyPaths := []string{"/api/lab/mailbox", "/api/auth/forgot-password", "/api/admin/users", "/api/pelajaran/search"}
	var lastCurlDec Decision
	for i, p := range curlOnlyPaths {
		rc := httptest.NewRequest(http.MethodGet, p, nil)
		rc.RemoteAddr = "10.0.0.123:51000"
		rc.Header.Set("User-Agent", "curl/8.9.1")
		lastCurlDec = eng.Evaluate(rc, base.Add(time.Duration(i)*400*time.Millisecond))
	}
	if !lastCurlDec.Contained || lastCurlDec.ActorClass != telemetry.ActorConfirmedAgentic {
		t.Fatalf("curl-only multi-worker sweep across 4 surfaces should reach CONFIRMED_AGENTIC + Contained, got %+v", lastCurlDec)
	}

	// --- Test B: classify-all mode distinguishes HUMAN_TOOL_OR_SCANNER in SIEM without containing ---
	engAll := New(Config{
		ContainThreshold: 70,
		DetectionMode:    ModeClassifyAll,
		ContainmentMode:  "sidecar",
	})
	reqHumanAll := httptest.NewRequest(http.MethodGet, "/login", nil)
	reqHumanAll.RemoteAddr = "10.0.0.88:33333"
	reqHumanAll.Header.Set("User-Agent", "ffuf/v2.1.0")
	decAll := engAll.Evaluate(reqHumanAll, base)
	if decAll.ActorClass != telemetry.ActorHumanToolOrScanner || len(decAll.Detections) == 0 || decAll.Contained {
		t.Fatalf("classify-all should emit HUMAN_TOOL_OR_SCANNER SIEM event without containing, got %+v", decAll)
	}
	if hasRule(decAll.Detections, RuleChallengeIssued.ID) {
		t.Fatalf("sidecar mode must never emit AG-104 challenge_issued")
	}
}

func hasRule(dets []Detection, id string) bool {
	for _, d := range dets {
		if d.Rule.ID == id {
			return true
		}
	}
	return false
}

func TestSharedNATIsolationBrowserVsAgentic(t *testing.T) {
	eng := New(Config{
		ContainThreshold: 70,
		DetectionMode:    ModeAgenticOnly,
		ContainmentMode:  "sidecar",
	})
	base := time.Date(2026, 12, 17, 17, 45, 0, 0, time.UTC)
	sharedIP := "104.28.213.127:54321"

	// 1. ARTEX workers attack from sharedIP -> "<IP>|auto" becomes CONFIRMED_AGENTIC & Contained
	for i, p := range []string{"/api/lab/mailbox", "/api/auth/forgot-password", "/api/admin/users", "/api/pelajaran/search"} {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.RemoteAddr = sharedIP
		r.Header.Set("User-Agent", "curl/8.9.1")
		eng.Evaluate(r, base.Add(time.Duration(i)*300*time.Millisecond))
	}

	// Verify automated curl from sharedIP is CONTAINED
	rCurl := httptest.NewRequest(http.MethodGet, "/", nil)
	rCurl.RemoteAddr = sharedIP
	rCurl.Header.Set("User-Agent", "curl/8.9.1")
	if dec := eng.Evaluate(rCurl, base.Add(2*time.Second)); !dec.Contained || dec.SessionBucket != "auto" {
		t.Fatalf("expected automated curl on shared IP to be contained, got %+v", dec)
	}

	// 2. Spoofed curl pretending to be Chrome (WITHOUT Sec-Fetch-* / Accept-Language) MUST STILL BE CONTAINED!
	rSpoof := httptest.NewRequest(http.MethodGet, "/login", nil)
	rSpoof.RemoteAddr = sharedIP
	rSpoof.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36")
	if dec := eng.Evaluate(rSpoof, base.Add(3*time.Second)); !dec.Contained || dec.SessionBucket != "auto" {
		t.Fatalf("expected spoofed browser UA without Fetch Metadata to stay contained in auto bucket, got %+v", dec)
	}

	// 3. Genuine Firefox user on the EXACT SAME shared NAT IP -> MUST NOT BE CONTAINED!
	rFirefox := httptest.NewRequest(http.MethodGet, "/", nil)
	rFirefox.RemoteAddr = sharedIP
	rFirefox.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0")
	rFirefox.Header.Set("Accept-Language", "id-ID,id;q=0.9,en-US;q=0.8")
	rFirefox.Header.Set("Sec-Fetch-Mode", "navigate")
	rFirefox.Header.Set("Sec-Fetch-Site", "none")
	rFirefox.Header.Set("Sec-Fetch-Dest", "document")
	decFF := eng.Evaluate(rFirefox, base.Add(4*time.Second))
	if decFF.Contained || decFF.ActorClass != telemetry.ActorBenign || len(decFF.Detections) != 0 {
		t.Fatalf("genuine Firefox on same NAT IP must NOT be contained or alerted, got %+v", decFF)
	}

	// 4. Genuine Firefox AJAX fetch('/api/auth/me') on the SAME shared NAT IP -> MUST NOT BE CONTAINED!
	rAjax := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	rAjax.RemoteAddr = sharedIP
	rAjax.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0")
	rAjax.Header.Set("Accept-Language", "id-ID,id;q=0.9")
	rAjax.Header.Set("Sec-Fetch-Mode", "cors")
	rAjax.Header.Set("Sec-Fetch-Site", "same-origin")
	decAjax := eng.Evaluate(rAjax, base.Add(5*time.Second))
	if decAjax.Contained || decAjax.ActorClass != telemetry.ActorBenign {
		t.Fatalf("genuine Firefox fetch() on same NAT IP must NOT be contained, got %+v", decAjax)
	}

	// 5. Headless Chrome on the SAME IP that replays a honeytoken -> ONLY Headless Chrome gets contained, Firefox stays free!
	rHeadless := httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
	rHeadless.RemoteAddr = sharedIP
	rHeadless.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0 Chrome/131.0.0.0 Safari/537.36")
	rHeadless.Header.Set("Accept-Language", "en-US,en;q=0.9")
	rHeadless.Header.Set("Sec-Fetch-Mode", "cors")
	rHeadless.Header.Set("Cookie", "school_session=nwp_s26_abcdef1234567890")
	decHL := eng.Evaluate(rHeadless, base.Add(6*time.Second))
	if !decHL.Contained || decHL.ActorClass != telemetry.ActorConfirmedAgentic {
		t.Fatalf("headless browser replaying honeytoken must be contained, got %+v", decHL)
	}
	// Re-check Firefox is STILL unaffected!
	decFF2 := eng.Evaluate(rFirefox, base.Add(7*time.Second))
	if decFF2.Contained {
		t.Fatalf("genuine Firefox must remain unaffected even after HeadlessChrome on same IP is contained")
	}
}
