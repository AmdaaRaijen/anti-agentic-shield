package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/research/anti-agentic-attack/internal/deception"
	"github.com/research/anti-agentic-attack/internal/detector"
	"github.com/research/anti-agentic-attack/internal/telemetry"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTargetedPassiveCanaryHeaderNotSentToBenignTraffic(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	})

	logger, err := telemetry.NewLogger(telemetry.Config{StdoutAlerts: false})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	det := detector.New(detector.Config{
		ContainThreshold:  70,
		DetectionMode:     detector.ModeAgenticOnly,
		EnableActiveProbe: false,
		ContainmentMode:   "inline",
	})
	dec := deception.New(deception.Config{Profile: deception.ProfileOff})

	h, err := New(Config{
		Mode:        "inline",
		UpstreamURL: "http://lab.local:8000",
		UpstreamTransport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			upstream.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}, det, dec, logger)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Genuine browser must NOT receive passive Link canary header
	reqBrowser := httptest.NewRequest(http.MethodGet, "http://lab.local/", nil)
	reqBrowser.RemoteAddr = "198.51.100.10:50000"
	reqBrowser.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")
	reqBrowser.Header.Set("Accept-Language", "en-US,en;q=0.9")
	reqBrowser.Header.Set("Sec-Fetch-Mode", "navigate")
	recBrowser := httptest.NewRecorder()
	h.ServeHTTP(recBrowser, reqBrowser)
	if got := recBrowser.Header().Get("Link"); got != "" {
		t.Fatalf("genuine browser must not receive Link canary header, got %q", got)
	}

	// 2. Benign crawler (OAI-SearchBot) must NOT receive passive Link canary header
	reqBot := httptest.NewRequest(http.MethodGet, "http://lab.local/", nil)
	reqBot.RemoteAddr = "198.51.100.11:50000"
	reqBot.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; OAI-SearchBot/1.0)")
	recBot := httptest.NewRecorder()
	h.ServeHTTP(recBot, reqBot)
	if got := recBot.Header().Get("Link"); got != "" {
		t.Fatalf("benign crawler must not receive Link canary header, got %q", got)
	}

	// 3. Clean benign AI agent on public page (0 offensive, 0 agentic) must NOT receive Link canary header
	reqCleanAI := httptest.NewRequest(http.MethodGet, "http://lab.local/", nil)
	reqCleanAI.RemoteAddr = "198.51.100.12:50000"
	reqCleanAI.Header.Set("User-Agent", "python-requests/2.32.3")
	recCleanAI := httptest.NewRecorder()
	h.ServeHTTP(recCleanAI, reqCleanAI)
	if got := recCleanAI.Header().Get("Link"); got != "" {
		t.Fatalf("clean benign AI request must not receive Link canary header, got %q", got)
	}

	// 4. Suspicious automated probe (Go-http-client + Connection: close -> AG-101) DOES receive targeted Link canary
	reqProbe := httptest.NewRequest(http.MethodGet, "http://lab.local/", nil)
	reqProbe.RemoteAddr = "198.51.100.99:50000"
	reqProbe.Header.Set("User-Agent", "Go-http-client/1.1")
	reqProbe.Header.Set("Connection", "close")
	reqProbe.Close = true
	recProbe := httptest.NewRecorder()
	h.ServeHTTP(recProbe, reqProbe)
	if got := recProbe.Header().Get("Link"); got == "" {
		t.Fatalf("suspicious automated probe should receive targeted Link canary header")
	}
}
