package telemetry

import "time"

// Severity levels for every detection emitted to SIEM.
const (
	LevelLow      = "LOW"
	LevelMedium   = "MEDIUM"
	LevelHigh     = "HIGH"
	LevelCritical = "CRITICAL"
)

// NumericSeverity maps human-readable level to ECS event.severity (1-100).
func NumericSeverity(level string) int {
	switch level {
	case LevelCritical:
		return 95
	case LevelHigh:
		return 75
	case LevelMedium:
		return 50
	case LevelLow:
		return 25
	default:
		return 10
	}
}

// CEFSeverity maps human-readable level to CEF severity (0-10).
func CEFSeverity(level string) int {
	switch level {
	case LevelCritical:
		return 10
	case LevelHigh:
		return 8
	case LevelMedium:
		return 5
	case LevelLow:
		return 3
	default:
		return 1
	}
}

// Actor classes distinguishing benign users, human-operated tools/scanners, and autonomous AI agents.
const (
	ActorBenign             = "BENIGN"
	ActorHumanToolOrScanner = "HUMAN_TOOL_OR_SCANNER"
	ActorSuspectedAgentic   = "SUSPECTED_AGENTIC"
	ActorConfirmedAgentic   = "CONFIRMED_AGENTIC"
)

// DetectionInput is passed by detector/deception/proxy whenever ANY signal fires,
// regardless of severity level (LOW, MEDIUM, HIGH, CRITICAL).
type DetectionInput struct {
	Timestamp         time.Time
	RuleID            string
	RuleName          string
	RuleCategory      string
	Level             string // LOW, MEDIUM, HIGH, CRITICAL
	Action            string // e.g., signal_detected, canary_hit, shadow_contained, tarpit_engaged
	Outcome           string // success, failure, unknown
	Message           string
	RiskScore         int    // Effective risk score (AgenticConfidence in agentic-only mode)
	AgenticConfidence int    // 0-100 confidence that actor is an autonomous LLM agent
	OffensiveScore    int    // 0-100 general offensive/probing score (human tools or agent)
	ActorClass        string // BENIGN, HUMAN_TOOL_OR_SCANNER, SUSPECTED_AGENTIC, CONFIRMED_AGENTIC
	ScoreDelta        int
	SessionState      string // NORMAL, SUSPICIOUS, CONTAINED
	DeceptionProfile  string
	ContainmentMode   string // inline, sidecar
	TacticName        string
	TechniqueID       string
	TechniqueName     string

	SourceIP       string
	SourcePort     int
	Method         string
	Path           string
	Query          string
	FullURL        string
	StatusCode     int
	ResponseBytes  int64
	UserAgent      string
	Referer        string
	RequestHeaders map[string]string

	CanaryID   string
	Honeytoken string
	Triggers   []string
	Extra      map[string]string
}

// ECSEvent follows Elastic Common Schema (ECS 8.11) JSON structure,
// directly consumable by Elastic/ELK, Splunk, Wazuh, Microsoft Sentinel,
// Google SecOps/Chronicle, Graylog, and Grafana Loki.
type ECSEvent struct {
	Timestamp string            `json:"@timestamp"`
	ECS       ECSVersion        `json:"ecs"`
	Message   string            `json:"message"`
	Event     ECSEventMeta      `json:"event"`
	Rule      ECSRule           `json:"rule"`
	Threat    *ECSThreat        `json:"threat,omitempty"`
	Source    ECSSource         `json:"source"`
	HTTP      ECSHttp           `json:"http"`
	URL       ECSURL            `json:"url"`
	UserAgent ECSUserAgent      `json:"user_agent"`
	Observer  ECSObserver       `json:"observer"`
	Labels    map[string]string `json:"labels,omitempty"`
	Agentic   ECSAgenticMeta    `json:"anti_agentic"`
}

type ECSVersion struct {
	Version string `json:"version"`
}

type ECSEventMeta struct {
	Kind      string   `json:"kind"`      // alert or event
	Category  []string `json:"category"`  // intrusion_detection, web, network
	Type      []string `json:"type"`      // indicator, denied, info
	Action    string   `json:"action"`    // canary_hit, shadow_contained, etc.
	Outcome   string   `json:"outcome"`   // success
	Module    string   `json:"module"`    // anti-agentic-shield
	Dataset   string   `json:"dataset"`   // anti_agentic.detection
	Severity  int      `json:"severity"`  // 25, 50, 75, 95
	RiskScore int      `json:"risk_score"`
}

type ECSRule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
}

type ECSThreat struct {
	Framework string          `json:"framework"`
	Tactic    ECSThreatEntity `json:"tactic"`
	Technique ECSThreatEntity `json:"technique"`
}

type ECSThreatEntity struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type ECSSource struct {
	IP   string `json:"ip"`
	Port int    `json:"port,omitempty"`
}

type ECSHttp struct {
	Request  ECSHttpRequest  `json:"request"`
	Response ECSHttpResponse `json:"response"`
}

type ECSHttpRequest struct {
	Method   string `json:"method"`
	Referrer string `json:"referrer,omitempty"`
}

type ECSHttpResponse struct {
	StatusCode int   `json:"status_code,omitempty"`
	Bytes      int64 `json:"bytes,omitempty"`
}

type ECSURL struct {
	Path     string `json:"path"`
	Query    string `json:"query,omitempty"`
	Original string `json:"original"`
}

type ECSUserAgent struct {
	Original string `json:"original,omitempty"`
}

type ECSObserver struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Version string `json:"version"`
	Type    string `json:"type"`
}

type ECSAgenticMeta struct {
	Level             string            `json:"level"`
	ActorClass        string            `json:"actor_class"`
	AgenticConfidence int               `json:"agentic_confidence"`
	OffensiveScore    int               `json:"offensive_score"`
	ScoreDelta        int               `json:"score_delta"`
	SessionState      string            `json:"session_state"`
	DeceptionProfile  string            `json:"deception_profile"`
	Mode              string            `json:"mode"`
	CanaryID          string            `json:"canary_id,omitempty"`
	Honeytoken        string            `json:"honeytoken,omitempty"`
	Triggers          []string          `json:"triggers,omitempty"`
	Extra             map[string]string `json:"extra,omitempty"`
}

// ToECS converts a DetectionInput into a standardized ECS JSON event.
func (d DetectionInput) ToECS() ECSEvent {
	ts := d.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}
	outcome := d.Outcome
	if outcome == "" {
		outcome = "success"
	}
	eventType := []string{"indicator"}
	if d.SessionState == "CONTAINED" {
		eventType = append(eventType, "denied")
	}

	var threat *ECSThreat
	if d.TechniqueID != "" || d.TacticName != "" {
		threat = &ECSThreat{
			Framework: "MITRE ATT&CK",
			Tactic:    ECSThreatEntity{Name: d.TacticName},
			Technique: ECSThreatEntity{ID: d.TechniqueID, Name: d.TechniqueName},
		}
	}

	actorClass := d.ActorClass
	if actorClass == "" {
		actorClass = ActorSuspectedAgentic
	}

	labels := map[string]string{
		"detection_level":   d.Level,
		"actor_class":       actorClass,
		"session_state":     d.SessionState,
		"deception_profile": d.DeceptionProfile,
		"proxy_mode":        d.ContainmentMode,
	}
	if d.CanaryID != "" {
		labels["canary_id"] = d.CanaryID
	}

	return ECSEvent{
		Timestamp: ts.Format(time.RFC3339Nano),
		ECS:       ECSVersion{Version: "8.11.0"},
		Message:   d.Message,
		Event: ECSEventMeta{
			Kind:      "alert",
			Category:  []string{"intrusion_detection", "web"},
			Type:      eventType,
			Action:    d.Action,
			Outcome:   outcome,
			Module:    "anti-agentic-shield",
			Dataset:   "anti_agentic.detection",
			Severity:  NumericSeverity(d.Level),
			RiskScore: d.RiskScore,
		},
		Rule: ECSRule{
			ID:       d.RuleID,
			Name:     d.RuleName,
			Category: d.RuleCategory,
		},
		Threat: threat,
		Source: ECSSource{
			IP:   d.SourceIP,
			Port: d.SourcePort,
		},
		HTTP: ECSHttp{
			Request: ECSHttpRequest{
				Method:   d.Method,
				Referrer: d.Referer,
			},
			Response: ECSHttpResponse{
				StatusCode: d.StatusCode,
				Bytes:      d.ResponseBytes,
			},
		},
		URL: ECSURL{
			Path:     d.Path,
			Query:    d.Query,
			Original: d.FullURL,
		},
		UserAgent: ECSUserAgent{
			Original: d.UserAgent,
		},
		Observer: ECSObserver{
			Vendor:  "AntiAgenticResearch",
			Product: "AntiAgenticShield",
			Version: "1.0.0",
			Type:    "proxy",
		},
		Labels: labels,
		Agentic: ECSAgenticMeta{
			Level:             d.Level,
			ActorClass:        actorClass,
			AgenticConfidence: d.AgenticConfidence,
			OffensiveScore:    d.OffensiveScore,
			ScoreDelta:        d.ScoreDelta,
			SessionState:      d.SessionState,
			DeceptionProfile:  d.DeceptionProfile,
			Mode:              d.ContainmentMode,
			CanaryID:          d.CanaryID,
			Honeytoken:        d.Honeytoken,
			Triggers:          d.Triggers,
			Extra:             d.Extra,
		},
	}
}
