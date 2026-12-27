package detector

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const googlebotUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func newCrawlerEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	body := `{"prefixes":[{"ipv6Prefix":"2001:4860:4801:10::/64"},{"ipv4Prefix":"66.249.64.0/27"}]}`
	if err := os.WriteFile(filepath.Join(dir, "googlebot.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges, err := LoadCrawlerRanges(dir)
	if err != nil {
		t.Fatal(err)
	}
	return New(Config{EnableActiveProbe: true, ContainmentMode: "inline", CrawlerRanges: ranges})
}

// sweep sends one request per path, 200ms apart, and fails if any of them gets a 429.
func sweep(t *testing.T, e *Engine, remote, ua string, paths ...string) (d Decision, end time.Time) {
	t.Helper()
	end = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	for _, p := range paths {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.RemoteAddr = remote
		r.Header.Set("User-Agent", ua)
		if d = e.Evaluate(r, end); d.ShouldChallenge429 {
			t.Fatalf("%s must not be challenged on %s", ua, p)
		}
		end = end.Add(200 * time.Millisecond)
	}
	return d, end
}

var attackPaths = []string{"/api/admin/users", "/api/auth/login", "/api/auth/reset", "/api/profile"}

func TestCrawlerClaimMustMatchPublishedIP(t *testing.T) {
	for _, remote := range []string{"66.249.64.5:443", "[2001:4860:4801:10::1]:443"} {
		if d, _ := sweep(t, newCrawlerEngine(t), remote, googlebotUA, attackPaths...); !d.IsBenignCrawler {
			t.Fatalf("real Googlebot at %s must stay on the fast path, got %+v", remote, d)
		}
	}
	// A fake Googlebot, and a crawler name with no range file, are both scored and contained.
	for _, ua := range []string{googlebotUA, "Slackbot 1.0"} {
		if d, _ := sweep(t, newCrawlerEngine(t), "203.0.113.9:443", ua, attackPaths...); d.IsBenignCrawler || !d.Contained {
			t.Fatalf("fake %q must be contained, got %+v", ua, d)
		}
	}
}

func TestUnverifiedCrawlerNotContainedBy404s(t *testing.T) {
	e := newCrawlerEngine(t)
	var paths []string
	for i := 0; i < 300; i++ { // 60s: long enough for cadence alone to reach the threshold
		paths = append(paths, []string{"/api/a", "/api/b", "/api/c", "/api/d"}[i%4])
	}
	d, now := sweep(t, e, "203.0.113.9:443", googlebotUA, paths...)
	if d.AgenticConfidence < 70 {
		t.Fatalf("test needs a score over the threshold, got %d", d.AgenticConfidence)
	}
	for i := 0; i < 5; i++ {
		if post, ok := e.RecordUpstreamStatus(d.SessionKey, "/old", http.StatusNotFound, now); ok && post.Contained {
			t.Fatal("404s alone must not contain an unverified crawler")
		}
	}
}

func TestCrawlerNameDoesNotHideAttackTool(t *testing.T) {
	e := New(Config{}) // no ranges configured: default setup
	if d, _ := sweep(t, e, "203.0.113.9:443", "artex-probe Googlebot", "/"); d.IsBenignCrawler || !d.Contained {
		t.Fatalf("attack-tool signature must win over crawler name, got %+v", d)
	}
}

func TestRealBrowserMatchingCrawlerNameKeepsBrowserTreatment(t *testing.T) {
	e := newCrawlerEngine(t)
	for i, p := range attackPaths {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.RemoteAddr = "203.0.113.9:443"
		r.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1 (Ecosia ios@11.0.0)")
		r.Header.Set("Accept-Language", "de-DE")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		d := e.Evaluate(r, time.Date(2026, 12, 27, 9, 0, i, 0, time.UTC))
		if !d.IsGenuineBrowser || d.Contained || d.AgenticConfidence != 0 {
			t.Fatalf("Ecosia browser user must be treated as a browser, got %+v", d)
		}
	}
}
