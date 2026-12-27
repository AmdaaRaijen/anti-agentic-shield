package detector

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// knownCrawlers are lowercase User-Agent markers of benign search/AI/preview/uptime crawlers.
// A User-Agent is only a claim: anyone can send one. See CrawlerRanges for verification.
var knownCrawlers = []string{
	"claudebot", "claude-user", "claude-searchbot",
	"googlebot", "google-inspectiontool", "storebot-google", "googleother",
	"bingbot", "duckduckbot", "applebot",
	"gptbot", "oai-searchbot", "chatgpt-user",
	"perplexitybot", "perplexity-user",
	"yandexbot", "baiduspider", "slurp", "amazonbot", "petalbot", "qwantbot", "ecosia",
	"facebookexternalhit", "twitterbot", "linkedinbot", "slackbot", "discordbot", "telegrambot", "whatsapp",
	"uptimerobot", "pingdom", "statuscake",
}

// CrawlerRanges maps a knownCrawlers marker to the IP ranges its operator publishes.
type CrawlerRanges map[string][]netip.Prefix

// LoadCrawlerRanges reads every *.json file in dir. The file name is the crawler marker
// (googlebot.json, bingbot.json, gptbot.json, ...) and the content is the operator's
// published file, unmodified: {"prefixes":[{"ipv4Prefix":"..."},{"ipv6Prefix":"..."}]}.
// It fails rather than silently distrusting a crawler because of a typo or an empty file.
func LoadCrawlerRanges(dir string) (CrawlerRanges, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no *.json crawler range files in %q", dir)
	}
	out := make(CrawlerRanges, len(files))
	for _, f := range files {
		name := strings.ToLower(strings.TrimSuffix(filepath.Base(f), ".json"))
		if !containsStr(knownCrawlers, name) {
			return nil, fmt.Errorf("%s: %q is not a known crawler name", f, name)
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Prefixes []struct {
				V4 string `json:"ipv4Prefix"`
				V6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, p := range doc.Prefixes {
			cidr := p.V4
			if cidr == "" {
				cidr = p.V6
			}
			pfx, err := netip.ParsePrefix(cidr)
			if err != nil || pfx.Bits() == 0 {
				return nil, fmt.Errorf("%s: invalid prefix %q", f, cidr)
			}
			out[name] = append(out[name], pfx.Masked())
		}
		if len(out[name]) == 0 {
			return nil, fmt.Errorf("%s: no prefixes found", f)
		}
	}
	return out, nil
}

// checkCrawler reports whether the User-Agent claims to be a known crawler, and whether that
// claim is trusted. Without configured ranges the name alone is trusted (legacy behavior).
// With ranges, the client IP must belong to the claimed crawler; crawlers without a range
// file are not trusted, otherwise an attacker would simply claim one of those instead.
func (e *Engine) checkCrawler(ua, ip string) (claimed, trusted bool) {
	u := strings.ToLower(ua)
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	addr = addr.Unmap()
	for _, name := range knownCrawlers {
		if !strings.Contains(u, name) {
			continue
		}
		claimed = true
		if len(e.cfg.CrawlerRanges) == 0 {
			return true, true
		}
		if err != nil {
			continue
		}
		for _, pfx := range e.cfg.CrawlerRanges[name] {
			if pfx.Contains(addr) {
				return true, true
			}
		}
	}
	return claimed, false
}
