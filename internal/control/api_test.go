package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/research/anti-agentic-attack/internal/deception"
	"github.com/research/anti-agentic-attack/internal/detector"
	"github.com/research/anti-agentic-attack/internal/telemetry"
)

func TestControlAPIFailClosedAndLiveActions(t *testing.T) {
	logger, _ := telemetry.NewLogger(telemetry.Config{StdoutAlerts: false})
	defer logger.Close()
	det := detector.New(detector.Config{ContainThreshold: 70, DetectionMode: detector.ModeAgenticOnly})
	dec := deception.New(deception.Config{Profile: deception.ProfileFull})

	// Seed one contained session
	for i, p := range []string{"/api/lab/mailbox", "/api/auth/forgot-password", "/api/admin/users", "/api/pelajaran/search"} {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.RemoteAddr = "10.9.9.9:50000"
		r.Header.Set("User-Agent", "curl/8.9.1")
		det.Evaluate(r, time.Now().UTC().Add(time.Duration(i)*100*time.Millisecond))
	}

	// 1. Fail-closed when control token is empty
	muxClosed := http.NewServeMux()
	New("", "sidecar", det, dec, logger).Register(muxClosed)
	recClosed := httptest.NewRecorder()
	muxClosed.ServeHTTP(recClosed, httptest.NewRequest(http.MethodGet, "/control/status", nil))
	if recClosed.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when control token unset, got %d", recClosed.Code)
	}

	// 2. Reject wrong token, accept valid token
	tok := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	mux := http.NewServeMux()
	New(tok, "sidecar", det, dec, logger).Register(mux)

	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodGet, "/control/status", nil)
	reqBad.Header.Set("X-Control-Token", "wrong-token")
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong token, got %d", recBad.Code)
	}

	// 3. Live config update (profile -> l3-semantic, detection_mode -> classify-all, threshold -> 65)
	recCfg := httptest.NewRecorder()
	reqCfg := httptest.NewRequest(http.MethodPost, "/control/config", bytes.NewBufferString(`{"deception_profile":"l3-semantic","detection_mode":"classify-all","contain_threshold":65}`))
	reqCfg.Header.Set("X-Control-Token", tok)
	mux.ServeHTTP(recCfg, reqCfg)
	if recCfg.Code != http.StatusOK || dec.Profile() != deception.ProfileL3Semantic || det.RuntimeConfig().DetectionMode != detector.ModeClassifyAll || det.RuntimeConfig().ContainThreshold != 65 {
		t.Fatalf("live config update failed: code=%d body=%s", recCfg.Code, recCfg.Body.String())
	}

	// 4. List & release contained session
	recList := httptest.NewRecorder()
	reqList := httptest.NewRequest(http.MethodGet, "/control/sessions", nil)
	reqList.Header.Set("X-Control-Token", tok)
	mux.ServeHTTP(recList, reqList)
	var listResp struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &listResp)
	if listResp.Count != 1 {
		t.Fatalf("expected 1 active session, got %d", listResp.Count)
	}

	recRel := httptest.NewRecorder()
	reqRel := httptest.NewRequest(http.MethodPost, "/control/sessions/release", bytes.NewBufferString(`{"target":"10.9.9.9|auto"}`))
	reqRel.Header.Set("X-Control-Token", tok)
	mux.ServeHTTP(recRel, reqRel)
	if recRel.Code != http.StatusOK || len(det.ListSessions(10)) != 0 {
		t.Fatalf("release failed: code=%d remaining=%d", recRel.Code, len(det.ListSessions(10)))
	}
}
