package console

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/research/anti-agentic-attack/internal/telemetry"
)

// NotifyConfig stores multi-channel alert routing and anti-spam settings on disk (mode 0600).
type NotifyConfig struct {
	MinLevel              string        `json:"min_level"`               // CRITICAL (default), HIGH, MEDIUM, LOW
	CooldownSec           int           `json:"cooldown_sec"`            // Per-(IP, rule) dedup window in seconds (default 300)
	IncludeNoisyDeception bool          `json:"include_noisy_deception"` // Include AG-303/AG-304 high-volume events (default false)
	Telegram              TelegramCfg   `json:"telegram"`
	Discord               WebhookChCfg  `json:"discord"`
	Slack                 WebhookChCfg  `json:"slack"`
	Webhook               GenericWhCfg  `json:"webhook"`
}

type TelegramCfg struct {
	Enabled  bool   `json:"enabled"`
	BotToken string `json:"bot_token,omitempty"`
	ChatID   string `json:"chat_id,omitempty"`
}

type WebhookChCfg struct {
	Enabled    bool   `json:"enabled"`
	WebhookURL string `json:"webhook_url,omitempty"`
}

type GenericWhCfg struct {
	Enabled     bool   `json:"enabled"`
	WebhookURL  string `json:"webhook_url,omitempty"`
	BearerToken string `json:"bearer_token,omitempty"`
}

// NotifyUpdateRequest is accepted by POST /api/notifications.
// Empty secret fields preserve existing stored secrets unless Clear* is true.
type NotifyUpdateRequest struct {
	MinLevel              string `json:"min_level"`
	CooldownSec           int    `json:"cooldown_sec"`
	IncludeNoisyDeception bool   `json:"include_noisy_deception"`
	Telegram              struct {
		Enabled    bool   `json:"enabled"`
		BotToken   string `json:"bot_token"`
		ClearToken bool   `json:"clear_token"`
		ChatID     string `json:"chat_id"`
	} `json:"telegram"`
	Discord struct {
		Enabled    bool   `json:"enabled"`
		WebhookURL string `json:"webhook_url"`
		ClearURL   bool   `json:"clear_url"`
	} `json:"discord"`
	Slack struct {
		Enabled    bool   `json:"enabled"`
		WebhookURL string `json:"webhook_url"`
		ClearURL   bool   `json:"clear_url"`
	} `json:"slack"`
	Webhook struct {
		Enabled     bool   `json:"enabled"`
		WebhookURL  string `json:"webhook_url"`
		ClearURL    bool   `json:"clear_url"`
		BearerToken string `json:"bearer_token"`
		ClearToken  bool   `json:"clear_token"`
	} `json:"webhook"`
}

// NotifyPublicView never exposes raw bot tokens, webhook URLs, or bearer tokens to browsers.
type NotifyPublicView struct {
	ConfigPath            string      `json:"config_path,omitempty"`
	MinLevel              string      `json:"min_level"`
	CooldownSec           int         `json:"cooldown_sec"`
	IncludeNoisyDeception bool        `json:"include_noisy_deception"`
	Telegram              struct {
		Enabled         bool   `json:"enabled"`
		TokenConfigured bool   `json:"token_configured"`
		TokenPreview    string `json:"token_preview,omitempty"`
		ChatID          string `json:"chat_id"`
	} `json:"telegram"`
	Discord struct {
		Enabled       bool   `json:"enabled"`
		URLConfigured bool   `json:"url_configured"`
		URLPreview    string `json:"url_preview,omitempty"`
	} `json:"discord"`
	Slack struct {
		Enabled       bool   `json:"enabled"`
		URLConfigured bool   `json:"url_configured"`
		URLPreview    string `json:"url_preview,omitempty"`
	} `json:"slack"`
	Webhook struct {
		Enabled         bool   `json:"enabled"`
		URLConfigured   bool   `json:"url_configured"`
		URLPreview      string `json:"url_preview,omitempty"`
		TokenConfigured bool   `json:"token_configured"`
		TokenPreview    string `json:"token_preview,omitempty"`
	} `json:"webhook"`
	Stats NotifyStats `json:"stats"`
}

type NotifyStats struct {
	Sent       int64  `json:"sent"`
	Failed     int64  `json:"failed"`
	Suppressed int64  `json:"suppressed"`
	LastSentAt string `json:"last_sent_at,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

type ChannelTestResult struct {
	Channel string `json:"channel"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// Notifier tails siem-events.jsonl in the background and dispatches deduplicated alerts.
type Notifier struct {
	configPath  string
	siemLogPath string
	client      *http.Client

	mu       sync.RWMutex
	cfg      NotifyConfig
	dedup    map[string]time.Time // bounded to 1024 entries
	stats    NotifyStats
	queue    chan telemetry.ECSEvent
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func defaultNotifyConfig() NotifyConfig {
	return NotifyConfig{
		MinLevel:              telemetry.LevelCritical,
		CooldownSec:           300,
		IncludeNoisyDeception: false,
	}
}

func newNotifier(configPath, siemLogPath string) *Notifier {
	n := &Notifier{
		configPath:  strings.TrimSpace(configPath),
		siemLogPath: strings.TrimSpace(siemLogPath),
		client:      newSSRFSafeHTTPClient(),
		cfg:             defaultNotifyConfig(),
		dedup:           make(map[string]time.Time, 64),
		queue:           make(chan telemetry.ECSEvent, 64),
		stopCh:          make(chan struct{}),
	}
	if n.configPath != "" {
		if raw, err := os.ReadFile(n.configPath); err == nil {
			var loaded NotifyConfig
			if json.Unmarshal(raw, &loaded) == nil {
				n.cfg = normalizeNotifyConfig(loaded)
			}
		}
	}
	n.wg.Add(2)
	go n.runWorker()
	go n.runTailer()
	return n
}

func (n *Notifier) Close() {
	if n == nil {
		return
	}
	n.stopOnce.Do(func() { close(n.stopCh) })
	n.wg.Wait()
}

func normalizeNotifyConfig(c NotifyConfig) NotifyConfig {
	lvl := strings.ToUpper(strings.TrimSpace(c.MinLevel))
	if levelRank(lvl) == 0 {
		lvl = telemetry.LevelCritical
	}
	c.MinLevel = lvl
	if c.CooldownSec < 10 {
		c.CooldownSec = 300
	}
	if c.CooldownSec > 86400 {
		c.CooldownSec = 86400
	}
	c.Telegram.BotToken = strings.TrimSpace(c.Telegram.BotToken)
	c.Telegram.ChatID = strings.TrimSpace(c.Telegram.ChatID)
	c.Discord.WebhookURL = strings.TrimSpace(c.Discord.WebhookURL)
	c.Slack.WebhookURL = strings.TrimSpace(c.Slack.WebhookURL)
	c.Webhook.WebhookURL = strings.TrimSpace(c.Webhook.WebhookURL)
	c.Webhook.BearerToken = strings.TrimSpace(c.Webhook.BearerToken)
	return c
}

func levelRank(lvl string) int {
	switch strings.ToUpper(strings.TrimSpace(lvl)) {
	case telemetry.LevelLow:
		return 1
	case telemetry.LevelMedium:
		return 2
	case telemetry.LevelHigh:
		return 3
	case telemetry.LevelCritical:
		return 4
	default:
		return 0
	}
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

func maskWebhookURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return maskSecret(raw)
	}
	return u.Scheme + "://" + u.Host + "/..."
}

// PublicView returns redacted settings and runtime stats safe for UI rendering.
func (n *Notifier) PublicView() NotifyPublicView {
	n.mu.RLock()
	cfg := n.cfg
	stats := n.stats
	n.mu.RUnlock()

	var v NotifyPublicView
	v.ConfigPath = n.configPath
	v.MinLevel = cfg.MinLevel
	v.CooldownSec = cfg.CooldownSec
	v.IncludeNoisyDeception = cfg.IncludeNoisyDeception
	v.Telegram.Enabled = cfg.Telegram.Enabled
	v.Telegram.TokenConfigured = cfg.Telegram.BotToken != ""
	v.Telegram.TokenPreview = maskSecret(cfg.Telegram.BotToken)
	v.Telegram.ChatID = cfg.Telegram.ChatID
	v.Discord.Enabled = cfg.Discord.Enabled
	v.Discord.URLConfigured = cfg.Discord.WebhookURL != ""
	v.Discord.URLPreview = maskWebhookURL(cfg.Discord.WebhookURL)
	v.Slack.Enabled = cfg.Slack.Enabled
	v.Slack.URLConfigured = cfg.Slack.WebhookURL != ""
	v.Slack.URLPreview = maskWebhookURL(cfg.Slack.WebhookURL)
	v.Webhook.Enabled = cfg.Webhook.Enabled
	v.Webhook.URLConfigured = cfg.Webhook.WebhookURL != ""
	v.Webhook.URLPreview = maskWebhookURL(cfg.Webhook.WebhookURL)
	v.Webhook.TokenConfigured = cfg.Webhook.BearerToken != ""
	v.Webhook.TokenPreview = maskSecret(cfg.Webhook.BearerToken)
	v.Stats = stats
	return v
}

// Update validates, merges (preserving omitted secrets), and persists config (0600).
func (n *Notifier) Update(req NotifyUpdateRequest) (NotifyPublicView, error) {
	n.mu.Lock()
	next := n.cfg

	if req.MinLevel != "" {
		if levelRank(req.MinLevel) == 0 {
			n.mu.Unlock()
			return NotifyPublicView{}, errors.New("min_level must be LOW, MEDIUM, HIGH, or CRITICAL")
		}
		next.MinLevel = strings.ToUpper(strings.TrimSpace(req.MinLevel))
	}
	if req.CooldownSec > 0 {
		if req.CooldownSec < 10 || req.CooldownSec > 86400 {
			n.mu.Unlock()
			return NotifyPublicView{}, errors.New("cooldown_sec must be between 10 and 86400")
		}
		next.CooldownSec = req.CooldownSec
	}
	next.IncludeNoisyDeception = req.IncludeNoisyDeception

	next.Telegram.Enabled = req.Telegram.Enabled
	next.Telegram.ChatID = strings.TrimSpace(req.Telegram.ChatID)
	if req.Telegram.ClearToken {
		next.Telegram.BotToken = ""
	} else if tok := strings.TrimSpace(req.Telegram.BotToken); tok != "" {
		next.Telegram.BotToken = tok
	}

	next.Discord.Enabled = req.Discord.Enabled
	if req.Discord.ClearURL {
		next.Discord.WebhookURL = ""
	} else if u := strings.TrimSpace(req.Discord.WebhookURL); u != "" {
		next.Discord.WebhookURL = u
	}

	next.Slack.Enabled = req.Slack.Enabled
	if req.Slack.ClearURL {
		next.Slack.WebhookURL = ""
	} else if u := strings.TrimSpace(req.Slack.WebhookURL); u != "" {
		next.Slack.WebhookURL = u
	}

	next.Webhook.Enabled = req.Webhook.Enabled
	if req.Webhook.ClearURL {
		next.Webhook.WebhookURL = ""
	} else if u := strings.TrimSpace(req.Webhook.WebhookURL); u != "" {
		next.Webhook.WebhookURL = u
	}
	if req.Webhook.ClearToken {
		next.Webhook.BearerToken = ""
	} else if tok := strings.TrimSpace(req.Webhook.BearerToken); tok != "" {
		next.Webhook.BearerToken = tok
	}

	if err := n.validateConfig(next); err != nil {
		n.mu.Unlock()
		return NotifyPublicView{}, err
	}

	if n.configPath != "" {
		if err := saveConfigFile0600(n.configPath, next); err != nil {
			n.mu.Unlock()
			return NotifyPublicView{}, fmt.Errorf("persist notify config: %w", err)
		}
	}
	n.cfg = normalizeNotifyConfig(next)
	n.mu.Unlock()
	return n.PublicView(), nil
}

func (n *Notifier) validateConfig(c NotifyConfig) error {
	if c.Telegram.Enabled {
		if c.Telegram.BotToken == "" || c.Telegram.ChatID == "" {
			return errors.New("telegram requires both bot_token and chat_id when enabled")
		}
		if strings.ContainsAny(c.Telegram.BotToken, " \t\r\n/?#@") {
			return errors.New("telegram bot_token contains invalid characters")
		}
	}
	if c.Discord.Enabled && c.Discord.WebhookURL == "" {
		return errors.New("discord requires webhook_url when enabled")
	}
	if c.Slack.Enabled && c.Slack.WebhookURL == "" {
		return errors.New("slack requires webhook_url when enabled")
	}
	if c.Webhook.Enabled && c.Webhook.WebhookURL == "" {
		return errors.New("generic webhook requires webhook_url when enabled")
	}
	for _, pair := range []struct {
		name string
		url  string
	}{
		{"discord", c.Discord.WebhookURL},
		{"slack", c.Slack.WebhookURL},
		{"webhook", c.Webhook.WebhookURL},
	} {
		if pair.url != "" {
			if err := ValidateOutboundWebhookURL(pair.url); err != nil {
				return fmt.Errorf("%s webhook_url rejected: %w", pair.name, err)
			}
		}
	}
	return nil
}

// ValidateOutboundWebhookURL enforces HTTPS and blocks loopback/private/link-local targets (anti-SSRF).
func ValidateOutboundWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New("invalid URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return errors.New("must use https:// scheme")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return errors.New("missing host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return errors.New("local/internal hostname is forbidden")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddr(addr) {
			return errors.New("non-public IP literal is forbidden")
		}
	}
	return nil
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// Block CGNAT 100.64.0.0/10 and benchmark 198.18.0.0/15
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
		if b[0] == 198 && (b[1] == 18 || b[1] == 19) {
			return false
		}
	}
	return true
}

func newSSRFSafeHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("resolve host failed")
			}
			for _, ip := range ips {
				if !isPublicAddr(ip) {
					return nil, fmt.Errorf("blocked non-public destination IP")
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects disabled for webhook security")
		},
	}
}

func saveConfigFile0600(path string, cfg NotifyConfig) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// SendTest dispatches a synthetic test notification to one channel ("telegram"|"discord"|"slack"|"webhook") or all enabled ("all"|"").
func (n *Notifier) SendTest(ctx context.Context, channel string) []ChannelTestResult {
	n.mu.RLock()
	cfg := n.cfg
	n.mu.RUnlock()

	ev := telemetry.ECSEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Message:   "Test notification from Anti-Agentic Shield Console",
		Rule: telemetry.ECSRule{
			ID:       "TEST-001",
			Name:     "console_test_alert",
			Category: "console_test",
		},
		Source: telemetry.ECSSource{IP: "198.51.100.1"},
		URL:    telemetry.ECSURL{Path: "/api/v1/system/meta"},
		HTTP:   telemetry.ECSHttp{Request: telemetry.ECSHttpRequest{Method: "GET"}},
		Agentic: telemetry.ECSAgenticMeta{
			Level:             telemetry.LevelCritical,
			ActorClass:        telemetry.ActorConfirmedAgentic,
			AgenticConfidence: 90,
			OffensiveScore:    80,
			SessionState:      "CONTAINED",
			DeceptionProfile:  "full",
			Triggers:          []string{"TEST-001"},
		},
	}

	target := strings.ToLower(strings.TrimSpace(channel))
	var results []ChannelTestResult
	runOne := func(name string, configured bool, fn func() error) {
		if !configured {
			results = append(results, ChannelTestResult{Channel: name, OK: false, Error: "not configured"})
			return
		}
		if err := fn(); err != nil {
			results = append(results, ChannelTestResult{Channel: name, OK: false, Error: err.Error()})
			return
		}
		results = append(results, ChannelTestResult{Channel: name, OK: true})
	}

	switch target {
	case "telegram":
		runOne("telegram", cfg.Telegram.BotToken != "" && cfg.Telegram.ChatID != "", func() error { return n.sendTelegram(ctx, cfg.Telegram, ev) })
	case "discord":
		runOne("discord", cfg.Discord.WebhookURL != "", func() error { return n.sendDiscord(ctx, cfg.Discord, ev) })
	case "slack":
		runOne("slack", cfg.Slack.WebhookURL != "", func() error { return n.sendSlack(ctx, cfg.Slack, ev) })
	case "webhook":
		runOne("webhook", cfg.Webhook.WebhookURL != "", func() error { return n.sendGenericWebhook(ctx, cfg.Webhook, ev) })
	default:
		if cfg.Telegram.Enabled {
			runOne("telegram", cfg.Telegram.BotToken != "" && cfg.Telegram.ChatID != "", func() error { return n.sendTelegram(ctx, cfg.Telegram, ev) })
		}
		if cfg.Discord.Enabled {
			runOne("discord", cfg.Discord.WebhookURL != "", func() error { return n.sendDiscord(ctx, cfg.Discord, ev) })
		}
		if cfg.Slack.Enabled {
			runOne("slack", cfg.Slack.WebhookURL != "", func() error { return n.sendSlack(ctx, cfg.Slack, ev) })
		}
		if cfg.Webhook.Enabled {
			runOne("webhook", cfg.Webhook.WebhookURL != "", func() error { return n.sendGenericWebhook(ctx, cfg.Webhook, ev) })
		}
	}
	return results
}

// ProcessEvent evaluates filters and anti-spam cooldown, enqueuing qualifying events.
func (n *Notifier) ProcessEvent(ev telemetry.ECSEvent, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	n.mu.Lock()
	cfg := n.cfg
	if !cfg.Telegram.Enabled && !cfg.Discord.Enabled && !cfg.Slack.Enabled && !cfg.Webhook.Enabled {
		n.mu.Unlock()
		return false
	}
	if levelRank(ev.Agentic.Level) < levelRank(cfg.MinLevel) {
		n.mu.Unlock()
		return false
	}
	if !cfg.IncludeNoisyDeception && (ev.Rule.ID == "AG-303" || ev.Rule.ID == "AG-304") {
		n.stats.Suppressed++
		n.mu.Unlock()
		return false
	}

	key := ev.Source.IP + "|" + ev.Rule.ID
	cooldown := time.Duration(cfg.CooldownSec) * time.Second
	if last, ok := n.dedup[key]; ok && now.Sub(last) < cooldown {
		n.stats.Suppressed++
		n.mu.Unlock()
		return false
	}
	if len(n.dedup) >= 1024 {
		for k, ts := range n.dedup {
			if now.Sub(ts) >= cooldown {
				delete(n.dedup, k)
			}
		}
		if len(n.dedup) >= 1024 {
			n.dedup = make(map[string]time.Time, 64)
		}
	}
	n.dedup[key] = now
	n.mu.Unlock()

	select {
	case n.queue <- ev:
		return true
	default:
		n.mu.Lock()
		n.stats.Suppressed++
		n.mu.Unlock()
		return false
	}
}

func (n *Notifier) runWorker() {
	defer n.wg.Done()
	for {
		select {
		case <-n.stopCh:
			return
		case ev := <-n.queue:
			n.dispatch(ev)
		}
	}
}

func (n *Notifier) dispatch(ev telemetry.ECSEvent) {
	n.mu.RLock()
	cfg := n.cfg
	n.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var sent, failed int64
	var lastErr string

	trySend := func(name string, err error) {
		if err != nil {
			failed++
			lastErr = name + ": " + err.Error()
		} else {
			sent++
		}
	}
	if cfg.Telegram.Enabled && cfg.Telegram.BotToken != "" && cfg.Telegram.ChatID != "" {
		trySend("telegram", n.sendTelegram(ctx, cfg.Telegram, ev))
	}
	if cfg.Discord.Enabled && cfg.Discord.WebhookURL != "" {
		trySend("discord", n.sendDiscord(ctx, cfg.Discord, ev))
	}
	if cfg.Slack.Enabled && cfg.Slack.WebhookURL != "" {
		trySend("slack", n.sendSlack(ctx, cfg.Slack, ev))
	}
	if cfg.Webhook.Enabled && cfg.Webhook.WebhookURL != "" {
		trySend("webhook", n.sendGenericWebhook(ctx, cfg.Webhook, ev))
	}

	n.mu.Lock()
	n.stats.Sent += sent
	n.stats.Failed += failed
	if sent > 0 {
		n.stats.LastSentAt = time.Now().UTC().Format(time.RFC3339)
	}
	if lastErr != "" {
		n.stats.LastError = lastErr
	}
	n.mu.Unlock()
}

func (n *Notifier) runTailer() {
	defer n.wg.Done()
	var offset int64
	if n.siemLogPath != "" {
		if st, err := os.Stat(n.siemLogPath); err == nil {
			offset = st.Size()
		}
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-n.stopCh:
			return
		case <-ticker.C:
			if n.siemLogPath == "" {
				continue
			}
			st, err := os.Stat(n.siemLogPath)
			if err != nil {
				continue
			}
			if st.Size() < offset {
				offset = 0 // rotated or truncated
			}
			if st.Size() == offset {
				continue
			}
			f, err := os.Open(n.siemLogPath)
			if err != nil {
				continue
			}
			_, _ = f.Seek(offset, io.SeekStart)
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				var ev telemetry.ECSEvent
				if json.Unmarshal([]byte(line), &ev) == nil && ev.Rule.ID != "" {
					n.ProcessEvent(ev, time.Now().UTC())
				}
			}
			if newPos, err := f.Seek(0, io.SeekCurrent); err == nil && newPos > offset {
				offset = newPos
			}
			_ = f.Close()
		}
	}
}

func formatAlertText(ev telemetry.ECSEvent) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Anti-Agentic Shield] %s · %s (%s)\n", ev.Agentic.Level, ev.Rule.ID, ev.Rule.Name)
	fmt.Fprintf(&b, "Actor: %s | State: %s\n", ev.Agentic.ActorClass, ev.Agentic.SessionState)
	fmt.Fprintf(&b, "Score: Agentic %d/100 · Offensive %d/100\n", ev.Agentic.AgenticConfidence, ev.Agentic.OffensiveScore)
	fmt.Fprintf(&b, "Source IP: %s\n", ev.Source.IP)
	fmt.Fprintf(&b, "Request: %s %s\n", ev.HTTP.Request.Method, ev.URL.Path)
	if len(ev.Agentic.Triggers) > 0 {
		fmt.Fprintf(&b, "Triggers: %s\n", strings.Join(ev.Agentic.Triggers, ", "))
	}
	if ev.Message != "" {
		fmt.Fprintf(&b, "Detail: %s", ev.Message)
	}
	return b.String()
}

func (n *Notifier) postJSON(ctx context.Context, targetURL string, payload any, bearer string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Anti-Agentic-Shield-Console/1.0")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (n *Notifier) sendTelegram(ctx context.Context, cfg TelegramCfg, ev telemetry.ECSEvent) error {
	endpoint := "https://api.telegram.org/bot" + cfg.BotToken + "/sendMessage"
	return n.postJSON(ctx, endpoint, map[string]any{
		"chat_id":                  cfg.ChatID,
		"text":                     formatAlertText(ev),
		"disable_web_page_preview": true,
	}, "")
}

func (n *Notifier) sendDiscord(ctx context.Context, cfg WebhookChCfg, ev telemetry.ECSEvent) error {
	color := 0x38bdf8 // LOW
	switch strings.ToUpper(ev.Agentic.Level) {
	case telemetry.LevelCritical:
		color = 0xe879f9
	case telemetry.LevelHigh:
		color = 0xef4444
	case telemetry.LevelMedium:
		color = 0xf59e0b
	}
	return n.postJSON(ctx, cfg.WebhookURL, map[string]any{
		"username": "Anti-Agentic Shield",
		"embeds": []map[string]any{{
			"title":       fmt.Sprintf("[%s] %s · %s", ev.Agentic.Level, ev.Rule.ID, ev.Rule.Name),
			"description": formatAlertText(ev),
			"color":       color,
			"timestamp":   ev.Timestamp,
		}},
	}, "")
}

func (n *Notifier) sendSlack(ctx context.Context, cfg WebhookChCfg, ev telemetry.ECSEvent) error {
	return n.postJSON(ctx, cfg.WebhookURL, map[string]any{
		"text": formatAlertText(ev),
	}, "")
}

func (n *Notifier) sendGenericWebhook(ctx context.Context, cfg GenericWhCfg, ev telemetry.ECSEvent) error {
	return n.postJSON(ctx, cfg.WebhookURL, map[string]any{
		"source": "anti-agentic-shield",
		"text":   formatAlertText(ev),
		"event":  ev,
	}, cfg.BearerToken)
}
