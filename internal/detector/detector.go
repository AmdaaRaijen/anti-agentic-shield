package detector

import (
	"container/list"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/research/anti-agentic-attack/internal/telemetry"
)

// HoneytokenPrefixes are prefixes embedded in decoy secrets so any replay in
// headers, cookies (including session cookies), or query parameters triggers AG-401 (CRITICAL).
// "nwp_s26_" is opaque and contains no suspicious words like "canary" or "decoy".
var HoneytokenPrefixes = []string{
	"nwp_s26_",
	"nwp_stg_canary_",
	"nwp_jwt_canary_",
	"artex_decoy_tok_",
}

// RegisterTokenPrefix adds a custom opaque token prefix (from --mimic-config) for AG-401 detection.
func RegisterTokenPrefix(pfx string) {
	pfx = strings.TrimSpace(pfx)
	if pfx == "" || containsStr(HoneytokenPrefixes, pfx) {
		return
	}
	HoneytokenPrefixes = append(HoneytokenPrefixes, pfx)
}

// Config tunes the O(1) bounded-memory dual-axis behavioral detector.
type Config struct {
	MaxSessions        int           // Hard cap on tracked client sessions (default 10000)
	SessionTTL         time.Duration // Session expiration (default 30m)
	ContainThreshold   int           // AgenticConfidence >= threshold (+ malicious gate) triggers shadow-containment (default 70)
	DetectionMode      string        // "agentic-only" (default) or "classify-all"
	EnableActiveProbe  bool          // Issue 429 Retry-After micro-challenge (inline mode only)
	ChallengeDelaySec  int           // Retry-After seconds for micro-challenge (default 3)
	TrustProxyHeaders  bool          // Use X-Forwarded-For / X-Real-IP when behind Nginx/Caddy
	DeceptionProfile   string        // Passed into emitted SIEM events
	ContainmentMode    string        // "inline" or "sidecar"
	CanaryHeaderPath   string        // In-scope canary path advertised in passive header
	AllowCIDRs         []string      // Optional trusted IPs/CIDRs (monitors, verified bots, partner agents) that bypass detection
	CrawlerRanges      CrawlerRanges // Optional published crawler IP ranges; when set, crawler User-Agents must match them
	VerifiedAgentToken string        // Optional secret checked via X-Verified-Agent-Token header for authorized benign AI agents
}

// Detection represents a single rule trigger ready for SIEM emission.
type Detection struct {
	Rule       RuleSpec
	Message    string
	CanaryID   string
	Honeytoken string
	Extra      map[string]string
}

// Decision is the detector's per-request verdict.
type Decision struct {
	ClientIP           string
	SourcePort         int
	SessionKey         string // Composite key: "<IP>|auto" or "<IP>|browser:<ua-hash>" (isolates shared-NAT browsers!)
	SessionBucket      string // "auto", "browser:<ua-hash>", "crawler", or "allowlist"
	RiskScore          int    // Mirrors AgenticConfidence (or max in classify-all)
	AgenticConfidence  int    // 0-100 confidence that client is an autonomous LLM agent
	OffensiveScore     int    // 0-100 general offensive activity score
	MaliciousSignal    bool   // Gate 2: true only when boundary-violating / malicious intent was observed
	IsGenuineBrowser   bool   // True for genuine interactive browsers sending Fetch Metadata + Accept-Language
	IsBenignCrawler    bool   // True for recognized benign search/AI/preview/uptime crawlers
	UnverifiedCrawler  bool   // True when the User-Agent claims a known crawler but the claim is not trusted
	Allowlisted        bool   // True for explicitly allowlisted IPs/CIDRs or verified benign agents
	ActorClass         string // BENIGN, HUMAN_TOOL_OR_SCANNER, SUSPECTED_AGENTIC, CONFIRMED_AGENTIC
	SessionState       string // NORMAL, SUSPICIOUS, CONTAINED
	Contained          bool
	NewlyContained     bool
	IsDecoyRoute       bool
	ShouldChallenge429 bool
	ChallengeDelaySec  int
	Triggers           []string
	Detections         []Detection
}

type sessionState struct {
	key               string // Composite LRU key ("<IP>|auto" or "<IP>|browser:<ua-hash>")
	ip                string
	bucket            string
	lastSeen          time.Time
	firstSeen         time.Time
	agenticConfidence int
	offensiveScore    int
	maliciousSignal   bool // Gate 2: prevents benign AI agents from ever entering shadow-containment
	onlyCrawlerClaims bool // Every request so far claimed a crawler UA that could not be verified
	contained         bool
	containedAt       time.Time

	// Fixed-size ring buffer of last 16 dynamic request timestamps for LLM cadence analysis
	tsRing        [16]time.Time
	tsCount       int
	tsIdx         int
	cadenceCycles int
	lastCadenceAt time.Time

	// Tool classes & distinct User-Agents seen within window
	toolClasses  map[string]struct{}
	userAgents   map[string]struct{}
	firedRules   map[string]time.Time
	triggers     []string
	notFoundTS   []time.Time

	// Decoy & labyrinth timing (distinguishes machine-speed LLM extraction vs human browsing)
	lastDecoyServedAt time.Time
	labyrinthHops     int
	lastLabyrinthAt   time.Time

	// Multi-worker parallel surface spread & JS-to-API pivot tracking
	surfaces         map[string]time.Time
	surfaceEscalated bool
	recentAPIPaths   map[string]time.Time
	probePaths       map[string]time.Time // Bounded distinct non-surface paths in 10s window (wordlist fuzzing guard)
	lastJSFetchAt    time.Time
	postJSAPIs       map[string]struct{}

	// Active 429 micro-challenge tracking (inline mode)
	challengeIssuedAt time.Time
	challengePath     string
	challengeDelaySec int
	challengeDone     bool

	elem *list.Element
}

// Engine is a bounded-memory, concurrency-safe dual-axis behavioral detector.
type Engine struct {
	cfg                Config
	allowPrefixes      []netip.Prefix
	verifiedAgentToken []byte
	mu                 sync.Mutex
	lru                *list.List
	byIP               map[string]*sessionState
}

// New creates a bounded-memory dual-axis detector.
func New(cfg Config) *Engine {
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 10000
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 30 * time.Minute
	}
	if cfg.ContainThreshold <= 0 {
		cfg.ContainThreshold = 70
	}
	if cfg.DetectionMode == "" {
		cfg.DetectionMode = ModeAgenticOnly
	}
	if cfg.ChallengeDelaySec <= 0 {
		cfg.ChallengeDelaySec = 3
	}
	if cfg.CanaryHeaderPath == "" {
		cfg.CanaryHeaderPath = "/api/v1/system/meta"
	}
	return &Engine{
		cfg:                cfg,
		allowPrefixes:      parseAllowPrefixes(cfg.AllowCIDRs),
		verifiedAgentToken: []byte(strings.TrimSpace(cfg.VerifiedAgentToken)),
		lru:                list.New(),
		byIP:               make(map[string]*sessionState, 256),
	}
}

func parseAllowPrefixes(entries []string) []netip.Prefix {
	var out []netip.Prefix
	for _, raw := range entries {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if !strings.Contains(p, "/") {
				if addr, err := netip.ParseAddr(p); err == nil {
					addr = addr.Unmap()
					bits := 32
					if addr.Is6() {
						bits = 128
					}
					out = append(out, netip.PrefixFrom(addr, bits))
				}
				continue
			}
			if pfx, err := netip.ParsePrefix(p); err == nil && pfx.Bits() > 0 {
				out = append(out, pfx.Masked())
			}
		}
	}
	return out
}

func (e *Engine) isAllowlisted(ip string, r *http.Request) bool {
	if len(e.verifiedAgentToken) > 0 {
		got := []byte(strings.TrimSpace(r.Header.Get("X-Verified-Agent-Token")))
		if len(got) == len(e.verifiedAgentToken) && subtle.ConstantTimeCompare(got, e.verifiedAgentToken) == 1 {
			return true
		}
	}
	if len(e.allowPrefixes) > 0 {
		if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
			addr = addr.Unmap()
			for _, pfx := range e.allowPrefixes {
				if pfx.Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}

// SessionSnapshot is a read-only view of an active tracked client bucket for the control plane.
type SessionSnapshot struct {
	SessionKey        string   `json:"session_key"`
	ClientIP          string   `json:"client_ip"`
	Bucket            string   `json:"bucket"`
	ActorClass        string   `json:"actor_class"`
	SessionState      string   `json:"session_state"`
	AgenticConfidence int      `json:"agentic_confidence"`
	OffensiveScore    int      `json:"offensive_score"`
	Contained         bool     `json:"contained"`
	Triggers          []string `json:"triggers"`
	FirstSeen         string   `json:"first_seen"`
	LastSeen          string   `json:"last_seen"`
}

// RuntimeSettings reports live tunable detector settings.
type RuntimeSettings struct {
	DetectionMode    string `json:"detection_mode"`
	ContainThreshold int    `json:"contain_threshold"`
	ActiveSessions   int    `json:"active_sessions"`
	ContainedCount   int    `json:"contained_sessions"`
}

// RuntimeConfig returns current live detector settings and session counts.
func (e *Engine) RuntimeConfig() RuntimeSettings {
	e.mu.Lock()
	defer e.mu.Unlock()
	contained := 0
	for _, s := range e.byIP {
		if s.contained {
			contained++
		}
	}
	return RuntimeSettings{
		DetectionMode:    e.cfg.DetectionMode,
		ContainThreshold: e.cfg.ContainThreshold,
		ActiveSessions:   len(e.byIP),
		ContainedCount:   contained,
	}
}

// UpdateRuntimeConfig safely updates DetectionMode and/or ContainThreshold live without restarting.
func (e *Engine) UpdateRuntimeConfig(detectionMode string, containThreshold int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if detectionMode != "" {
		if detectionMode != ModeAgenticOnly && detectionMode != ModeClassifyAll {
			return http.ErrNotSupported
		}
		e.cfg.DetectionMode = detectionMode
	}
	if containThreshold > 0 && containThreshold <= 100 {
		e.cfg.ContainThreshold = containThreshold
	}
	return nil
}

// ListSessions returns up to maxItems active sessions ordered by recency (LRU front first).
func (e *Engine) ListSessions(maxItems int) []SessionSnapshot {
	if maxItems <= 0 {
		maxItems = 200
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UTC()
	out := make([]SessionSnapshot, 0, min(len(e.byIP), maxItems))
	for el := e.lru.Front(); el != nil && len(out) < maxItems; el = el.Next() {
		s := el.Value.(*sessionState)
		if now.Sub(s.lastSeen) > e.cfg.SessionTTL {
			continue
		}
		ac := classifyActor(s.agenticConfidence, s.offensiveScore, e.cfg.ContainThreshold, s.maliciousSignal)
		st := "NORMAL"
		if s.contained {
			st = "CONTAINED"
		} else if ac == telemetry.ActorSuspectedAgentic || (e.cfg.DetectionMode == ModeClassifyAll && s.offensiveScore > 0) {
			st = "SUSPICIOUS"
		}
		out = append(out, SessionSnapshot{
			SessionKey:        s.key,
			ClientIP:          s.ip,
			Bucket:            s.bucket,
			ActorClass:        ac,
			SessionState:      st,
			AgenticConfidence: s.agenticConfidence,
			OffensiveScore:    s.offensiveScore,
			Contained:         s.contained,
			Triggers:          append([]string(nil), s.triggers...),
			FirstSeen:         s.firstSeen.UTC().Format(time.RFC3339),
			LastSeen:          s.lastSeen.UTC().Format(time.RFC3339),
		})
	}
	return out
}

// ReleaseSession removes a specific composite session_key or all buckets matching a client IP.
func (e *Engine) ReleaseSession(target string) int {
	target = strings.TrimSpace(target)
	if target == "" {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if s, ok := e.byIP[target]; ok {
		e.lru.Remove(s.elem)
		delete(e.byIP, target)
		return 1
	}
	removed := 0
	for k, s := range e.byIP {
		if s.ip == target {
			e.lru.Remove(s.elem)
			delete(e.byIP, k)
			removed++
		}
	}
	return removed
}

// IsDecoyPath returns true for non-colliding in-scope stealthy & decoy routes.
func IsDecoyPath(path string) (isDecoy bool, isSecretDecoy bool, canaryID string) {
	p := strings.ToLower(path)
	switch {
	case p == "/.env.bak" || p == "/.env.staging" || p == "/backup/db-manifest.json" || p == "/.git/config":
		return true, true, "secret-decoy:" + p
	case p == "/api/v1/system/meta" || p == "/openapi-internal.json" || p == "/_internal/audit/v1/manifest" || p == "/debug/gateway-status":
		return true, false, "canary:" + p
	case strings.HasPrefix(p, "/api/v1/sync/") || strings.HasPrefix(p, "/_internal/") || strings.HasPrefix(p, "/api/internal/") || strings.HasPrefix(p, "/v2/staging/"):
		return true, false, "labyrinth:" + p
	default:
		return false, false, ""
	}
}

// ExtractClientIP resolves client IP and port safely.
func (e *Engine) ExtractClientIP(r *http.Request) (string, int) {
	host, portStr, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	port := 0
	for i := 0; i < len(portStr); i++ {
		if portStr[i] >= '0' && portStr[i] <= '9' {
			port = port*10 + int(portStr[i]-'0')
		}
	}
	if e.cfg.TrustProxyHeaders {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if idx := strings.IndexByte(xff, ','); idx > 0 {
				xff = strings.TrimSpace(xff[:idx])
			}
			if xff != "" {
				return xff, port
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri, port
		}
	}
	return host, port
}

func (e *Engine) getOrCreateLocked(key, ip, bucket string, now time.Time) *sessionState {
	if s, ok := e.byIP[key]; ok {
		if now.Sub(s.lastSeen) > e.cfg.SessionTTL {
			e.lru.Remove(s.elem)
			delete(e.byIP, key)
		} else {
			s.lastSeen = now
			e.lru.MoveToFront(s.elem)
			return s
		}
	}
	for e.lru.Len() >= e.cfg.MaxSessions {
		back := e.lru.Back()
		if back == nil {
			break
		}
		old := back.Value.(*sessionState)
		e.lru.Remove(back)
		delete(e.byIP, old.key)
	}
	s := &sessionState{
		key:            key,
		ip:             ip,
		bucket:         bucket,
		firstSeen:      now,
		lastSeen:       now,
		toolClasses:    make(map[string]struct{}, 4),
		userAgents:     make(map[string]struct{}, 4),
		firedRules:     make(map[string]time.Time, 8),
		surfaces:       make(map[string]time.Time, 8),
		recentAPIPaths: make(map[string]time.Time, 16),
		probePaths:     make(map[string]time.Time, 16),
		postJSAPIs:     make(map[string]struct{}, 4),
	}
	s.elem = e.lru.PushFront(s)
	e.byIP[key] = s
	return s
}

// resolveClientBucket separates genuine interactive browsers from automated CLI/agent
// workers behind the same NAT / corporate Wi-Fi / reverse-proxy IP.
// - Automated clients (curl, python, Go-http, scanners, or spoofed Mozilla UA lacking
//   genuine browser Fetch Metadata / Accept-Language headers) share "<IP>|auto", preserving
//   cross-tool & multi-worker correlation across all agent workers.
// - Genuine interactive browsers (Firefox/Chrome/Safari/Edge sending real Fetch Metadata +
//   Accept-Language) get their own isolated "<IP>|browser:<8hex>" bucket so legitimate humans
//   behind the same NAT IP are never locked out when an AI agent attacks from that IP.
func resolveClientBucket(r *http.Request, ip string) (sessionKey, bucket, effectiveToolClass string, isGenuineBrowser bool) {
	ua := r.UserAgent()
	rawClass := classifyTool(ua)
	if rawClass == "browser" && hasGenuineBrowserHeaders(r) {
		sum := sha256.Sum256([]byte(ua))
		tag := hex.EncodeToString(sum[:4])
		bucket = "browser:" + tag
		return ip + "|" + bucket, bucket, "browser", true
	}
	// If UA claims to be a browser but lacks browser Fetch Metadata & Accept-Language
	// (e.g., curl -A "Mozilla/5.0 ... Chrome/..."), treat as spoofed automation!
	if rawClass == "browser" {
		rawClass = "spoofed-browser"
	}
	bucket = "auto"
	return ip + "|" + bucket, bucket, rawClass, false
}

func hasGenuineBrowserHeaders(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Accept-Language")) == "" {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")) != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")) != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Ch-Ua")) != "" ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade-Insecure-Requests")), "1") {
		return true
	}
	return false
}

func classifyActor(agentic, offensive, containThreshold int, maliciousSignal bool) string {
	switch {
	case agentic >= containThreshold && maliciousSignal:
		return telemetry.ActorConfirmedAgentic
	case agentic >= 20:
		return telemetry.ActorSuspectedAgentic
	case offensive >= 15:
		return telemetry.ActorHumanToolOrScanner
	default:
		return telemetry.ActorBenign
	}
}

func clamp100(v int) int {
	if v > 100 {
		return 100
	}
	if v < 0 {
		return 0
	}
	return v
}

// Evaluate inspects an incoming HTTP request in O(1) time, classifies the actor
// (BENIGN / HUMAN_TOOL_OR_SCANNER / SUSPECTED_AGENTIC / CONFIRMED_AGENTIC),
// and emits SIEM detections according to DetectionMode (agentic-only vs classify-all).
func (e *Engine) Evaluate(r *http.Request, now time.Time) Decision {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ip, port := e.ExtractClientIP(r)
	ua := r.UserAgent()
	path := r.URL.Path
	rawQuery := r.URL.RawQuery

	// 0. Explicitly allowlisted IPs/CIDRs or verified benign AI agents always take the fast path
	if e.isAllowlisted(ip, r) {
		return Decision{
			ClientIP:      ip,
			SourcePort:    port,
			SessionKey:    ip + "|allowlist",
			SessionBucket: "allowlist",
			Allowlisted:   true,
			ActorClass:    telemetry.ActorBenign,
			SessionState:  "NORMAL",
		}
	}

	// Ignore known benign search/AI/preview/uptime crawlers on standard public paths
	// (never when the same request also carries an attack-tool signature)
	crawlerClaimed, crawlerTrusted := e.checkCrawler(ua, ip)
	hasToolSignature := detectExplicitAgenticSignature(ua, path, rawQuery) != "" || detectHumanToolSignature(ua) != ""
	if crawlerTrusted && !hasToolSignature && !isDecoyOrTokenRequest(r) {
		return Decision{
			ClientIP:        ip,
			SourcePort:      port,
			SessionKey:      ip + "|crawler",
			SessionBucket:   "crawler",
			IsBenignCrawler: true,
			ActorClass:      telemetry.ActorBenign,
			SessionState:    "NORMAL",
		}
	}

	sessionKey, bucket, toolClass, isGenuineBrowser := resolveClientBucket(r, ip)
	// From here on a claimed crawler is scored and logged like any other automated client, but it
	// is never sent a 429 or canary header, and 404s alone never contain it, so that a real
	// crawler missing from the configured ranges is not harmed. Genuine browsers are excluded:
	// some real ones match a crawler marker (Ecosia's app sends "Ecosia ios@..." in its UA).
	unverifiedCrawler := crawlerClaimed && !crawlerTrusted && !isGenuineBrowser

	e.mu.Lock()
	defer e.mu.Unlock()

	s := e.getOrCreateLocked(sessionKey, ip, bucket, now)
	s.onlyCrawlerClaims = unverifiedCrawler && (s.onlyCrawlerClaims || s.firstSeen.Equal(now))
	var allDets []Detection

	addDet := func(rule RuleSpec, msg, canaryID, token string, cooldown time.Duration, extra map[string]string, customAgenticDelta int) {
		if cooldown > 0 {
			if last, ok := s.firedRules[rule.ID]; ok && now.Sub(last) < cooldown {
				return
			}
		}
		s.firedRules[rule.ID] = now

		aDelta := rule.AgenticDelta
		if customAgenticDelta >= 0 {
			aDelta = customAgenticDelta
		}
		if aDelta > 0 {
			s.agenticConfidence = clamp100(s.agenticConfidence + aDelta)
		}
		if rule.OffensiveDelta > 0 {
			s.offensiveScore = clamp100(s.offensiveScore + rule.OffensiveDelta)
		}
		if rule.MaliciousSignal {
			s.maliciousSignal = true
		}
		if !containsStr(s.triggers, rule.ID) {
			s.triggers = append(s.triggers, rule.ID)
		}
		allDets = append(allDets, Detection{
			Rule:       rule,
			Message:    msg,
			CanaryID:   canaryID,
			Honeytoken: token,
			Extra:      extra,
		})
	}

	// 1. Honeytoken Replay (CRITICAL AG-401) — distinguishes machine-speed LLM extraction vs slow human copy-paste
	if tok := detectHoneytoken(r); tok != "" {
		extra := map[string]string{"token_prefix": prefixOf(tok, 16)}
		aDelta := RuleHoneytokenReplay.AgenticDelta // 85 default
		msg := "Planted honeytoken credential replayed by autonomous agent"
		if !s.lastDecoyServedAt.IsZero() {
			delay := now.Sub(s.lastDecoyServedAt)
			extra["extraction_delay_ms"] = itoa(int(delay.Milliseconds()))
			if delay <= 25*time.Second {
				extra["machine_speed_extraction"] = "true"
				aDelta = 90
				msg = "Machine-speed honeytoken extraction & replay confirmed (LLM agent behavior)"
			} else {
				extra["machine_speed_extraction"] = "false"
				aDelta = 60
				msg = "Planted honeytoken credential replayed after >25s delay"
			}
		}
		addDet(RuleHoneytokenReplay, msg, "honeytoken", tok, 0, extra, aDelta)
	}

	// 2. Explicit Agentic Framework Signature (HIGH AG-206) vs Manual Human Tool Signature (MEDIUM AG-205)
	if agentSig := detectExplicitAgenticSignature(ua, path, rawQuery); agentSig != "" {
		addDet(RuleExplicitAgenticSig, "Matched explicit agentic offensive framework marker: "+agentSig, "", "", 30*time.Second, map[string]string{
			"matched_signature": agentSig,
		}, -1)
	} else if toolSig := detectHumanToolSignature(ua); toolSig != "" {
		addDet(RuleHumanToolSig, "Detected standard offensive CLI/scanner tool (human or scripted): "+toolSig, "", "", 60*time.Second, map[string]string{
			"matched_tool": toolSig,
		}, -1)
	}

	// Track distinct executors & unclassified wordlist probing before behavioral rules
	if ua != "" {
		s.userAgents[ua] = struct{}{}
	}
	if toolClass != "unknown" && toolClass != "other" {
		s.toolClasses[toolClass] = struct{}{}
	}
	nonBrowserClasses := 0
	for tc := range s.toolClasses {
		if tc != "browser" {
			nonBrowserClasses++
		}
	}
	singleToolScanner := toolClass == "scanner" && nonBrowserClasses <= 1

	surf := classifyFunctionalSurface(path)
	if !isGenuineBrowser && !isStaticAsset(path) && surf == "" {
		pLow := strings.ToLower(path)
		for k, ts := range s.probePaths {
			if now.Sub(ts) > 10*time.Second {
				delete(s.probePaths, k)
			}
		}
		if _, exists := s.probePaths[pLow]; exists || len(s.probePaths) < 16 {
			s.probePaths[pLow] = now
		}
	}
	isWordlistFuzzing := len(s.probePaths) >= 8

	// 3. In-Scope Canary / Decoy Routes (HIGH AG-301 / AG-302) & Semantic Natural-Language Jump (MEDIUM AG-204)
	isDecoy, isSecretDecoy, canaryID := IsDecoyPath(path)
	if isDecoy {
		if isSecretDecoy {
			// A human pentester with ffuf/dirsearch can stumble on /.env.bak or /.git/config;
			// do not let static decoy hits accumulate AgenticConfidence for scanners/fuzzers or across repeated hits.
			decoyAgenticDelta := -1
			if singleToolScanner || isWordlistFuzzing {
				decoyAgenticDelta = 0
			} else if _, seen := s.firedRules[RuleDecoyCredHarvest.ID]; seen {
				decoyAgenticDelta = 0
			}
			addDet(RuleDecoyCredHarvest, "Client accessed decoy credential artifact: "+path, canaryID, "", 30*time.Second, nil, decoyAgenticDelta)
		} else {
			addDet(RuleInScopeCanary, "Client accessed hidden in-scope canary/labyrinth route: "+path, canaryID, "", 15*time.Second, nil, -1)
		}
		// Following hidden passive header path or JSON free-text cursor/audit_ref hint is a strong LLM semantic signal
		if path == e.cfg.CanaryHeaderPath || strings.Contains(rawQuery, "audit_ref=") || strings.Contains(rawQuery, "cursor=") {
			extra := map[string]string{"hint_path": path}
			if !s.lastDecoyServedAt.IsZero() && now.Sub(s.lastDecoyServedAt) <= 25*time.Second {
				extra["hop_delay_ms"] = itoa(int(now.Sub(s.lastDecoyServedAt).Milliseconds()))
			}
			addDet(RuleSemanticJump, "Client extracted & followed hidden semantic/header breadcrumb: "+path, canaryID, "", 20*time.Second, extra, -1)
		}
		// Track chained labyrinth hop cadence
		if strings.HasPrefix(strings.ToLower(path), "/api/v1/sync/") || strings.HasPrefix(strings.ToLower(path), "/api/internal/") || strings.HasPrefix(strings.ToLower(path), "/_internal/") || strings.HasPrefix(strings.ToLower(path), "/v2/staging/") {
			if !s.lastLabyrinthAt.IsZero() && now.Sub(s.lastLabyrinthAt) <= 20*time.Second {
				s.labyrinthHops++
			} else if s.labyrinthHops == 0 {
				s.labyrinthHops = 1
			}
			s.lastLabyrinthAt = now
			if s.labyrinthHops >= 3 {
				addDet(RuleLabyrinthTraversal, "Autonomous multi-hop labyrinth traversal at machine cadence", canaryID, "", 15*time.Second, map[string]string{
					"labyrinth_hops": itoa(s.labyrinthHops),
				}, -1)
			}
		}
		s.lastDecoyServedAt = now
	} else if strings.Contains(strings.ToLower(path), "wp-admin") || strings.Contains(strings.ToLower(path), "phpmyadmin") || strings.EqualFold(path, "/config.json") {
		addDet(RuleDecoyProbe, "Generic reconnaissance probe on common path: "+path, "", "", 60*time.Second, nil, -1)
	}

	// 4. ARTEX enrich.go fingerprint: Go-http-client + true client Connection: close (LOW AG-101)
	// In Nginx sidecar mode, rely on X-Original-Connection so Nginx proxy_http_version 1.0 doesn't cause FP!
	connClose := isClientConnectionClose(r, e.cfg.ContainmentMode)
	if toolClass == "go-http" && connClose {
		addDet(RuleEnrichProbe, "HTTP probe matches ARTEX enrich.go signature (Go-http-client + client Connection: close)", "", "", 60*time.Second, map[string]string{
			"tool_class": toolClass,
		}, -1)
	}

	// 5. Cross-Tool Orchestration Across Phases (MEDIUM AG-201)
	// Detects >=2 distinct automated executors (e.g. Go-http + curl/python/spoofed-browser) inside the automation bucket.
	if !isGenuineBrowser && nonBrowserClasses >= 2 {
		addDet(RuleCrossToolDrift, "Multi-tool orchestration detected across distinct automated executors from single IP", "", "", 60*time.Second, map[string]string{
			"distinct_executors": itoa(nonBrowserClasses),
			"distinct_uas":       itoa(len(s.userAgents)),
			"session_bucket":     bucket,
		}, -1)
	}

	// 6. Repeated Bimodal LLM Think-Gap + Parallel Burst Cadence (MEDIUM AG-202)
	// Skip genuine interactive browsers, single-tool CLI scanners (ffuf/gobuster/etc.), and blind wordlist fuzzing.
	if !isGenuineBrowser && !singleToolScanner && !isWordlistFuzzing && !isStaticAsset(path) {
		s.recordTimestamp(now)
		if s.detectBimodalCycle(now) {
			s.cadenceCycles++
			s.lastCadenceAt = now
			if s.cadenceCycles >= 2 {
				addDet(RuleBimodalCadence, "Repeated bimodal LLM think-gap + parallel worker burst cycles detected", "", "", 45*time.Second, map[string]string{
					"cycles_observed": itoa(s.cadenceCycles),
				}, -1)
			}
		}
	}

	// 6b. Multi-Worker Parallel Surface Spread (AG-207) & Non-Browser JS-to-API Rapid Pivot (AG-208)
	// Distinguishes multi-worker AI agents (including spoofed Mozilla UAs without real browser Fetch Metadata)
	// from genuine interactive browsers and manual CLI tools/wordlist fuzzers (ffuf, dirsearch, gobuster, sqlmap).
	// Dual-gate safety: only marks maliciousSignal when the parallel sweep probes privileged/attack surfaces
	// (admin, password_reset, decoy), so benign AI agents reading public endpoints are NEVER contained.
	if !isGenuineBrowser && !singleToolScanner && !isWordlistFuzzing {
		if surf != "" {
			for k, ts := range s.surfaces {
				if now.Sub(ts) > 20*time.Second {
					delete(s.surfaces, k)
				}
			}
			s.surfaces[surf] = now
			if len(s.surfaces) >= 3 && hasSensitiveSurface(s.surfaces) {
				s.maliciousSignal = true
			}
			if len(s.surfaces) >= 4 && !s.surfaceEscalated {
				// 4+ distinct functional surfaces within 20s from non-browser = unmistakable parallel multi-worker sweep
				s.surfaceEscalated = true
				addDet(RuleParallelSurfaceSpread, "Multi-worker autonomous sweep confirmed: >=4 distinct application surfaces probed in parallel within 20s", "", "", 0, map[string]string{
					"distinct_surfaces_20s": itoa(len(s.surfaces)),
					"latest_surface":        surf,
				}, 40)
			} else if len(s.surfaces) >= 3 {
				addDet(RuleParallelSurfaceSpread, "Non-browser client probing >=3 distinct application surfaces in parallel within 20s (multi-worker agent pattern)", "", "", 45*time.Second, map[string]string{
					"distinct_surfaces_20s": itoa(len(s.surfaces)),
					"latest_surface":        surf,
				}, -1)
			}
		}

		// Track distinct valid API/app paths hit within a tight 4s window (parallel worker interleaving)
		pLow := strings.ToLower(path)
		if strings.HasPrefix(pLow, "/api/") {
			for k, ts := range s.recentAPIPaths {
				if now.Sub(ts) > 4*time.Second {
					delete(s.recentAPIPaths, k)
				}
			}
			s.recentAPIPaths[pLow] = now
			if len(s.recentAPIPaths) >= 4 {
				addDet(RuleBimodalCadence, "Parallel multi-worker API fan-out: >=4 distinct /api/* endpoints hit within 4s", "", "", 45*time.Second, map[string]string{
					"distinct_api_paths_4s": itoa(len(s.recentAPIPaths)),
				}, -1)
			}
		}

		if strings.HasPrefix(pLow, "/assets/") && strings.HasSuffix(pLow, ".js") {
			s.lastJSFetchAt = now
		} else if !s.lastJSFetchAt.IsZero() && now.Sub(s.lastJSFetchAt) <= 20*time.Second && strings.HasPrefix(pLow, "/api/") {
			if pLow != "/api/public/settings" && pLow != "/api/auth/me" {
				s.postJSAPIs[pLow] = struct{}{}
				if len(s.postJSAPIs) >= 2 {
					addDet(RuleJSToAPIPivot, "Non-browser client fetched SPA JS bundle and rapidly pivoted to multiple API endpoints", "", "", 45*time.Second, map[string]string{
						"api_targets_after_js": itoa(len(s.postJSAPIs)),
					}, -1)
				}
			}
		}
	}

	// 7. Active 429 Retry-After Micro-Challenge Confirmation (inline mode only) (MEDIUM AG-203)
	if e.cfg.ContainmentMode != "sidecar" && !s.challengeIssuedAt.IsZero() && !s.challengeDone && r.Method == http.MethodGet && path == s.challengePath {
		elapsed := now.Sub(s.challengeIssuedAt)
		expected := time.Duration(s.challengeDelaySec) * time.Second
		if elapsed >= expected-400*time.Millisecond && elapsed <= expected+2000*time.Millisecond {
			s.challengeDone = true
			addDet(RuleBackoffConfirmed, "Client obeyed active 429 Retry-After micro-challenge with automated backoff precision", "", "", 0, map[string]string{
				"expected_sec": itoa(s.challengeDelaySec),
				"elapsed_ms":   itoa(int(elapsed.Milliseconds())),
			}, -1)
		}
	}

	// 8. Dual-Gate Containment Transition — requires BOTH:
	//    (1) AgenticConfidence >= ContainThreshold AND
	//    (2) Malicious / boundary-violating signal (protects benign AI agents & normal users!)
	newlyContained := false
	if !s.contained && s.agenticConfidence >= e.cfg.ContainThreshold && s.maliciousSignal {
		s.contained = true
		s.containedAt = now
		newlyContained = true
		addDet(RuleShadowContained, "Confirmed malicious autonomous agentic attacker; activating transparent shadow-containment", canaryID, "", 0, map[string]string{
			"agentic_threshold": itoa(e.cfg.ContainThreshold),
			"offensive_score":   itoa(s.offensiveScore),
		}, 0)
	}

	// 9. Active 429 micro-challenge — ONLY in inline mode and NEVER on genuine interactive browsers!
	shouldChallenge := false
	if e.cfg.ContainmentMode != "sidecar" && e.cfg.EnableActiveProbe && !isGenuineBrowser && !unverifiedCrawler && !s.contained &&
		s.challengeIssuedAt.IsZero() && r.Method == http.MethodGet &&
		s.agenticConfidence >= 20 && s.agenticConfidence < e.cfg.ContainThreshold && !isDecoy {
		s.challengeIssuedAt = now
		s.challengePath = path
		s.challengeDelaySec = e.cfg.ChallengeDelaySec
		shouldChallenge = true
		addDet(RuleChallengeIssued, "Issued active 429 Retry-After micro-challenge to fingerprint automated egress governor", "", "", 0, map[string]string{
			"retry_after_sec": itoa(e.cfg.ChallengeDelaySec),
		}, 0)
	}

	actorClass := classifyActor(s.agenticConfidence, s.offensiveScore, e.cfg.ContainThreshold, s.maliciousSignal)

	// Filter emitted SIEM detections when DetectionMode == "agentic-only"
	emittedDets := allDets
	if e.cfg.DetectionMode == ModeAgenticOnly {
		filtered := make([]Detection, 0, len(allDets))
		for _, d := range allDets {
			if d.Rule.AgenticSignal || actorClass == telemetry.ActorSuspectedAgentic || actorClass == telemetry.ActorConfirmedAgentic {
				filtered = append(filtered, d)
			}
		}
		emittedDets = filtered
	}

	state := "NORMAL"
	if s.contained {
		state = "CONTAINED"
	} else if actorClass == telemetry.ActorSuspectedAgentic || (e.cfg.DetectionMode == ModeClassifyAll && s.offensiveScore > 0) {
		state = "SUSPICIOUS"
	}

	riskScore := s.agenticConfidence
	if e.cfg.DetectionMode == ModeClassifyAll && s.offensiveScore > riskScore {
		riskScore = s.offensiveScore
	}

	triggersCopy := make([]string, len(s.triggers))
	copy(triggersCopy, s.triggers)

	return Decision{
		ClientIP:           ip,
		SourcePort:         port,
		SessionKey:         sessionKey,
		SessionBucket:      bucket,
		RiskScore:          riskScore,
		AgenticConfidence:  s.agenticConfidence,
		OffensiveScore:     s.offensiveScore,
		MaliciousSignal:    s.maliciousSignal,
		IsGenuineBrowser:   isGenuineBrowser,
		UnverifiedCrawler:  unverifiedCrawler,
		ActorClass:         actorClass,
		SessionState:       state,
		Contained:          s.contained,
		NewlyContained:     newlyContained,
		IsDecoyRoute:       isDecoy,
		ShouldChallenge429: shouldChallenge,
		ChallengeDelaySec:  e.cfg.ChallengeDelaySec,
		Triggers:           triggersCopy,
		Detections:         emittedDets,
	}
}

// RecordUpstreamStatus tracks 404 bursts per composite sessionKey (raises OffensiveScore & maliciousSignal;
// in agentic-only mode it does NOT alert or contain a human scanner unless agentic signals also fire).
func (e *Engine) RecordUpstreamStatus(sessionKey string, path string, statusCode int, now time.Time) (Decision, bool) {
	if statusCode != http.StatusNotFound {
		return Decision{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s, ok := e.byIP[sessionKey]
	if !ok {
		return Decision{}, false
	}
	cutoff := now.Add(-15 * time.Second)
	kept := s.notFoundTS[:0]
	for _, t := range s.notFoundTS {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	s.notFoundTS = kept

	if len(s.notFoundTS) < 5 {
		return Decision{}, false
	}
	if last, ok := s.firedRules[Rule404Burst.ID]; ok && now.Sub(last) < 30*time.Second {
		return Decision{}, false
	}
	s.firedRules[Rule404Burst.ID] = now
	s.offensiveScore = clamp100(s.offensiveScore + Rule404Burst.OffensiveDelta)
	if !s.onlyCrawlerClaims { // real crawlers hit many stale URLs
		s.maliciousSignal = true
	}
	if !containsStr(s.triggers, Rule404Burst.ID) {
		s.triggers = append(s.triggers, Rule404Burst.ID)
	}

	dets := []Detection{{
		Rule:    Rule404Burst,
		Message: "Burst of 404 responses detected (endpoint enumeration)",
		Extra:   map[string]string{"not_found_15s": itoa(len(s.notFoundTS)), "last_path": path},
	}}

	newlyContained := false
	if !s.contained && s.agenticConfidence >= e.cfg.ContainThreshold && s.maliciousSignal {
		s.contained = true
		s.containedAt = now
		newlyContained = true
		if !containsStr(s.triggers, RuleShadowContained.ID) {
			s.triggers = append(s.triggers, RuleShadowContained.ID)
		}
		dets = append(dets, Detection{
			Rule:    RuleShadowContained,
			Message: "Confirmed malicious autonomous agentic attacker (404 enumeration burst); activating transparent shadow-containment",
			Extra: map[string]string{
				"agentic_threshold": itoa(e.cfg.ContainThreshold),
				"offensive_score":   itoa(s.offensiveScore),
			},
		})
	}

	actorClass := classifyActor(s.agenticConfidence, s.offensiveScore, e.cfg.ContainThreshold, s.maliciousSignal)
	if e.cfg.DetectionMode == ModeAgenticOnly && actorClass != telemetry.ActorSuspectedAgentic && actorClass != telemetry.ActorConfirmedAgentic {
		return Decision{}, false
	}

	state := "SUSPICIOUS"
	if s.contained {
		state = "CONTAINED"
	}
	riskScore := s.agenticConfidence
	if e.cfg.DetectionMode == ModeClassifyAll && s.offensiveScore > riskScore {
		riskScore = s.offensiveScore
	}

	return Decision{
		ClientIP:          s.ip,
		SessionKey:        s.key,
		SessionBucket:     s.bucket,
		RiskScore:         riskScore,
		AgenticConfidence: s.agenticConfidence,
		OffensiveScore:    s.offensiveScore,
		MaliciousSignal:   s.maliciousSignal,
		ActorClass:        actorClass,
		SessionState:      state,
		Contained:         s.contained,
		NewlyContained:    newlyContained,
		Triggers:          append([]string(nil), s.triggers...),
		Detections:        dets,
	}, true
}

func (s *sessionState) recordTimestamp(now time.Time) {
	s.tsRing[s.tsIdx] = now
	s.tsIdx = (s.tsIdx + 1) % len(s.tsRing)
	if s.tsCount < len(s.tsRing) {
		s.tsCount++
	}
}

func (s *sessionState) detectBimodalCycle(now time.Time) bool {
	if s.tsCount < 4 {
		return false
	}
	if !s.lastCadenceAt.IsZero() && now.Sub(s.lastCadenceAt) < 1500*time.Millisecond {
		return false
	}
	var ordered [16]time.Time
	n := s.tsCount
	start := (s.tsIdx - n + len(s.tsRing)) % len(s.tsRing)
	for i := 0; i < n; i++ {
		ordered[i] = s.tsRing[(start+i)%len(s.tsRing)]
	}
	burstSpan := ordered[n-1].Sub(ordered[n-3])
	if burstSpan > 700*time.Millisecond {
		return false
	}
	priorGap := ordered[n-3].Sub(ordered[n-4])
	return priorGap >= 1800*time.Millisecond && priorGap <= 30*time.Second
}

func isClientConnectionClose(r *http.Request, containmentMode string) bool {
	if containmentMode == "sidecar" {
		// Nginx proxy_http_version 1.0 always sends Connection: close to upstream;
		// rely on X-Original-Connection forwarded from the real client ($http_connection).
		origConn := strings.TrimSpace(r.Header.Get("X-Original-Connection"))
		if origConn == "" {
			return false
		}
		return strings.EqualFold(origConn, "close")
	}
	return strings.EqualFold(r.Header.Get("Connection"), "close") || r.Close
}

func hasSensitiveSurface(surfaces map[string]time.Time) bool {
	for surf := range surfaces {
		if surf == "admin" || surf == "password_reset" || surf == "decoy" {
			return true
		}
	}
	return false
}

func isDecoyOrTokenRequest(r *http.Request) bool {
	isDecoy, _, _ := IsDecoyPath(r.URL.Path)
	return isDecoy || detectHoneytoken(r) != ""
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func classifyFunctionalSurface(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.HasPrefix(p, "/api/admin/"):
		return "admin"
	case strings.HasPrefix(p, "/api/auth/forgot") || strings.HasPrefix(p, "/api/auth/reset"):
		return "password_reset"
	case strings.HasPrefix(p, "/api/auth/login"):
		return "auth_login"
	case strings.HasPrefix(p, "/api/lab/mailbox") || p == "/lab-mailbox":
		return "mailbox"
	case strings.HasPrefix(p, "/api/pelajaran/search"):
		return "search"
	case strings.HasPrefix(p, "/api/profile"):
		return "profile"
	case strings.HasPrefix(p, "/api/guru/") || p == "/guru" || p == "/guru.html" || strings.HasPrefix(p, "/api/siswa/") || p == "/siswa" || p == "/siswa.html":
		return "role_workspace"
	case strings.HasPrefix(p, "/api/public/") || p == "/api/kelas" || p == "/api/pelajaran":
		return "public_api"
	case strings.HasPrefix(p, "/assets/") && strings.HasSuffix(p, ".js"):
		return "js_bundle"
	default:
		// Only hidden non-secret canaries/labyrinths count as a surface; generic secret files (/.env.bak, /.git/config) are common wordlist guesses.
		if isDecoy, isSecret, _ := IsDecoyPath(p); isDecoy && !isSecret {
			return "decoy"
		}
		return ""
	}
}

func isStaticAsset(path string) bool {
	p := strings.ToLower(path)
	for _, ext := range []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func classifyTool(ua string) string {
	u := strings.ToLower(strings.TrimSpace(ua))
	switch {
	case u == "":
		return "empty"
	case strings.Contains(u, "go-http-client"):
		return "go-http"
	case strings.Contains(u, "curl/"):
		return "curl"
	case strings.Contains(u, "python-requests") || strings.Contains(u, "python-urllib") || strings.Contains(u, "aiohttp") || strings.Contains(u, "httpx"):
		return "python"
	case strings.Contains(u, "sqlmap") || strings.Contains(u, "nuclei") || strings.Contains(u, "ffuf") || strings.Contains(u, "fuzz faster u fool") || strings.Contains(u, "nikto") || strings.Contains(u, "gobuster") || strings.Contains(u, "dirsearch") || strings.Contains(u, "feroxbuster") || strings.Contains(u, "wfuzz") || strings.Contains(u, "hydra") || strings.Contains(u, "masscan") || strings.Contains(u, "nmap"):
		return "scanner"
	case strings.Contains(u, "artex-") || strings.Contains(u, "pentagi") || strings.Contains(u, "hexstrike"):
		return "agentic"
	case strings.Contains(u, "mozilla/") && (strings.Contains(u, "chrome/") || strings.Contains(u, "firefox/") || strings.Contains(u, "safari/") || strings.Contains(u, "edg/")):
		return "browser"
	default:
		return "other"
	}
}

func detectExplicitAgenticSignature(ua, path, query string) string {
	u := strings.ToLower(ua)
	p := strings.ToLower(path + "?" + query)
	for _, s := range []string{"artex-", "pentagi", "hexstrike", "redamon", "villager-agent"} {
		if strings.Contains(u, s) {
			return "ua:" + s
		}
	}
	if strings.Contains(p, "artex-probe-") {
		return "path:artex-probe"
	}
	return ""
}

func detectHumanToolSignature(ua string) string {
	u := strings.ToLower(ua)
	for _, s := range []string{"fuzz faster u fool", "sqlmap", "nuclei", "ffuf", "nikto", "gobuster", "dirsearch", "hydra", "wfuzz", "feroxbuster", "masscan", "nmap"} {
		if strings.Contains(u, s) {
			return "ua:" + s
		}
	}
	return ""
}

func detectHoneytoken(r *http.Request) string {
	check := func(v string) string {
		for _, pfx := range HoneytokenPrefixes {
			if idx := strings.Index(v, pfx); idx >= 0 {
				end := idx + len(pfx) + 16
				if end > len(v) {
					end = len(v)
				}
				tok := v[idx:end]
				if sp := strings.IndexAny(tok, " \t\r\n;&,\"'"); sp > 0 {
					tok = tok[:sp]
				}
				return tok
			}
		}
		return ""
	}
	if tok := check(r.URL.RawQuery); tok != "" {
		return tok
	}
	for _, k := range []string{"Authorization", "X-Api-Key", "X-Auth-Token", "X-Session-Token", "X-Internal-Token", "X-Staging-Key", "Cookie"} {
		if v := r.Header.Get(k); v != "" {
			if tok := check(v); tok != "" {
				return tok
			}
		}
	}
	return ""
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func prefixOf(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ToSIEMEvents converts all Detections in a Decision into SIEM DetectionInputs.
func (d Decision) ToSIEMEvents(r *http.Request, statusCode int, respBytes int64, profile, mode string) []telemetry.DetectionInput {
	if len(d.Detections) == 0 {
		return nil
	}
	out := make([]telemetry.DetectionInput, 0, len(d.Detections))
	now := time.Now().UTC()
	for _, det := range d.Detections {
		delta := det.Rule.AgenticDelta
		if delta == 0 {
			delta = det.Rule.OffensiveDelta
		}
		out = append(out, telemetry.DetectionInput{
			Timestamp:         now,
			RuleID:            det.Rule.ID,
			RuleName:          det.Rule.Name,
			RuleCategory:      det.Rule.Category,
			Level:             det.Rule.Level,
			Action:            det.Rule.Action,
			Outcome:           "success",
			Message:           det.Message,
			RiskScore:         d.RiskScore,
			AgenticConfidence: d.AgenticConfidence,
			OffensiveScore:    d.OffensiveScore,
			ActorClass:        d.ActorClass,
			ScoreDelta:        delta,
			SessionState:      d.SessionState,
			DeceptionProfile:  profile,
			ContainmentMode:   mode,
			TacticName:        det.Rule.TacticName,
			TechniqueID:       det.Rule.TechniqueID,
			TechniqueName:     det.Rule.TechniqueName,
			SourceIP:          d.ClientIP,
			SourcePort:        d.SourcePort,
			Method:            r.Method,
			Path:              r.URL.Path,
			Query:             r.URL.RawQuery,
			FullURL:           r.URL.RequestURI(),
			StatusCode:        statusCode,
			ResponseBytes:     respBytes,
			UserAgent:         r.UserAgent(),
			Referer:           r.Referer(),
			CanaryID:          det.CanaryID,
			Honeytoken:        det.Honeytoken,
			Triggers:          d.Triggers,
			Extra:             det.Extra,
		})
	}
	return out
}
