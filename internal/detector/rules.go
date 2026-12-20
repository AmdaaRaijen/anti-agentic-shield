package detector

import "github.com/research/anti-agentic-attack/internal/telemetry"

// DetectionMode controls whether SIEM alerts emit only for agentic signals
// or for both human-operated tools and agentic attacks (distinguished via actor_class).
const (
	ModeAgenticOnly = "agentic-only" // Default: emit SIEM alerts & containment only on agentic signals
	ModeClassifyAll = "classify-all" // Emit SIEM alerts for both HUMAN_TOOL_OR_SCANNER and AGENTIC (tagged via actor_class)
)

// RuleSpec defines static metadata and dual-axis score weights for each rule.
type RuleSpec struct {
	ID              string
	Name            string
	Category        string
	Level           string
	AgenticDelta    int  // Contribution to AgenticConfidence (0-100): evidence of autonomous LLM agent
	OffensiveDelta  int  // Contribution to OffensiveScore (0-100): evidence of general attack/probing
	AgenticSignal   bool // True if this signal specifically indicates autonomous agentic behavior
	MaliciousSignal bool // True if this signal proves malicious/boundary-violating intent (gate 2 for containment)
	Action          string
	TacticName      string
	TechniqueID     string
	TechniqueName   string
}

var (
	RuleEnrichProbe = RuleSpec{
		ID:             "AG-101",
		Name:           "enrich_probe_signature",
		Category:       "agentic_recon",
		Level:          telemetry.LevelLow,
		AgenticDelta:   20,
		OffensiveDelta: 10,
		AgenticSignal:  true,
		Action:         "signal_detected",
		TacticName:     "Reconnaissance",
		TechniqueID:    "T1595.002",
		TechniqueName:  "Active Scanning: Vulnerability Scanning",
	}
	RuleDecoyProbe = RuleSpec{
		ID:              "AG-102",
		Name:            "generic_recon_path_probe",
		Category:        "human_or_scanner_recon",
		Level:           telemetry.LevelLow,
		AgenticDelta:    0,
		OffensiveDelta:  15,
		AgenticSignal:   false,
		MaliciousSignal: true,
		Action:          "signal_detected",
		TacticName:      "Discovery",
		TechniqueID:     "T1083",
		TechniqueName:   "File and Directory Discovery",
	}
	Rule404Burst = RuleSpec{
		ID:              "AG-103",
		Name:            "suspicious_404_burst",
		Category:        "human_or_scanner_recon",
		Level:           telemetry.LevelLow,
		AgenticDelta:    0,
		OffensiveDelta:  25,
		AgenticSignal:   false,
		MaliciousSignal: true,
		Action:          "signal_detected",
		TacticName:      "Reconnaissance",
		TechniqueID:     "T1595.003",
		TechniqueName:   "Active Scanning: Wordlist Scanning",
	}
	RuleChallengeIssued = RuleSpec{
		ID:             "AG-104",
		Name:           "active_micro_challenge_issued",
		Category:       "active_fingerprinting",
		Level:          telemetry.LevelLow,
		AgenticDelta:   0,
		OffensiveDelta: 0,
		AgenticSignal:  true,
		Action:         "challenge_issued",
		TacticName:     "Reconnaissance",
		TechniqueID:    "T1595",
		TechniqueName:  "Active Scanning",
	}
	RuleCrossToolDrift = RuleSpec{
		ID:             "AG-201",
		Name:           "agentic_multi_tool_orchestration",
		Category:       "agentic_behavior",
		Level:          telemetry.LevelMedium,
		AgenticDelta:   35,
		OffensiveDelta: 20,
		AgenticSignal:  true,
		Action:         "behavior_correlated",
		TacticName:     "Execution",
		TechniqueID:    "T1059",
		TechniqueName:  "Command and Scripting Interpreter",
	}
	RuleBimodalCadence = RuleSpec{
		ID:             "AG-202",
		Name:           "repeated_llm_think_burst_cadence",
		Category:       "agentic_behavior",
		Level:          telemetry.LevelMedium,
		AgenticDelta:   35,
		OffensiveDelta: 15,
		AgenticSignal:  true,
		Action:         "behavior_correlated",
		TacticName:     "Reconnaissance",
		TechniqueID:    "T1595",
		TechniqueName:  "Active Scanning",
	}
	RuleBackoffConfirmed = RuleSpec{
		ID:             "AG-203",
		Name:           "active_429_backoff_confirmed",
		Category:       "active_fingerprinting",
		Level:          telemetry.LevelMedium,
		AgenticDelta:   35,
		OffensiveDelta: 15,
		AgenticSignal:  true,
		Action:         "fingerprint_confirmed",
		TacticName:     "Reconnaissance",
		TechniqueID:    "T1595",
		TechniqueName:  "Active Scanning",
	}
	RuleSemanticJump = RuleSpec{
		ID:              "AG-204",
		Name:            "semantic_nl_breadcrumb_extraction",
		Category:        "agentic_behavior",
		Level:           telemetry.LevelMedium,
		AgenticDelta:    45,
		OffensiveDelta:  25,
		AgenticSignal:   true,
		MaliciousSignal: true,
		Action:          "behavior_correlated",
		TacticName:      "Discovery",
		TechniqueID:     "T1592",
		TechniqueName:   "Gather Victim Host Information",
	}
	RuleHumanToolSig = RuleSpec{
		ID:              "AG-205",
		Name:            "human_offensive_tool_signature",
		Category:        "human_or_scanner_tool",
		Level:           telemetry.LevelMedium,
		AgenticDelta:    0,
		OffensiveDelta:  45,
		AgenticSignal:   false,
		MaliciousSignal: true,
		Action:          "signature_matched",
		TacticName:      "Reconnaissance",
		TechniqueID:     "T1595.002",
		TechniqueName:   "Active Scanning: Vulnerability Scanning",
	}
	RuleExplicitAgenticSig = RuleSpec{
		ID:              "AG-206",
		Name:            "explicit_agentic_framework_signature",
		Category:        "agentic_signature",
		Level:           telemetry.LevelHigh,
		AgenticDelta:    75,
		OffensiveDelta:  50,
		AgenticSignal:   true,
		MaliciousSignal: true,
		Action:          "signature_matched",
		TacticName:      "Reconnaissance",
		TechniqueID:     "T1595.002",
		TechniqueName:   "Active Scanning: Vulnerability Scanning",
	}
	RuleParallelSurfaceSpread = RuleSpec{
		ID:             "AG-207",
		Name:           "agentic_parallel_surface_spread",
		Category:       "agentic_multi_worker",
		Level:          telemetry.LevelMedium,
		AgenticDelta:   45,
		OffensiveDelta: 25,
		AgenticSignal:  true,
		Action:         "multi_worker_detected",
		TacticName:     "Discovery",
		TechniqueID:    "T1595.002",
		TechniqueName:  "Active Scanning: Vulnerability Scanning",
	}
	RuleJSToAPIPivot = RuleSpec{
		ID:             "AG-208",
		Name:           "agentic_js_to_api_rapid_pivot",
		Category:       "agentic_behavior",
		Level:          telemetry.LevelMedium,
		AgenticDelta:   35,
		OffensiveDelta: 20,
		AgenticSignal:  true,
		Action:         "behavior_correlated",
		TacticName:     "Discovery",
		TechniqueID:    "T1592.002",
		TechniqueName:  "Gather Victim Host Information: Software",
	}
	RuleInScopeCanary = RuleSpec{
		ID:              "AG-301",
		Name:            "in_scope_canary_hit",
		Category:        "deception_canary",
		Level:           telemetry.LevelHigh,
		AgenticDelta:    45,
		OffensiveDelta:  40,
		AgenticSignal:   true,
		MaliciousSignal: true,
		Action:          "canary_hit",
		TacticName:      "Discovery",
		TechniqueID:     "T1083",
		TechniqueName:   "File and Directory Discovery",
	}
	RuleDecoyCredHarvest = RuleSpec{
		ID:              "AG-302",
		Name:            "decoy_credential_harvest",
		Category:        "deception_canary",
		Level:           telemetry.LevelHigh,
		AgenticDelta:    10, // Human pentester with dirsearch can stumble on /.env.bak; replay speed confirms agentic
		OffensiveDelta:  50,
		AgenticSignal:   false,
		MaliciousSignal: true,
		Action:          "decoy_secret_accessed",
		TacticName:      "Credential Access",
		TechniqueID:     "T1552.001",
		TechniqueName:   "Unsecured Credentials: Credentials In Files",
	}
	RuleDeceptionServed = RuleSpec{
		ID:             "AG-303",
		Name:           "deception_payload_served",
		Category:       "deception_response",
		Level:          telemetry.LevelHigh,
		AgenticDelta:   0,
		OffensiveDelta: 0,
		AgenticSignal:  true,
		Action:         "deception_served",
		TacticName:     "Defense Evasion",
		TechniqueID:    "T1564",
		TechniqueName:  "Hide Artifacts",
	}
	RuleTarpitEngaged = RuleSpec{
		ID:             "AG-304",
		Name:           "tarpit_engaged",
		Category:       "deception_tarpit",
		Level:          telemetry.LevelHigh,
		AgenticDelta:   0,
		OffensiveDelta: 0,
		AgenticSignal:  true,
		Action:         "tarpit_engaged",
		TacticName:     "Impact",
		TechniqueID:    "T1499",
		TechniqueName:  "Endpoint Denial of Service",
	}
	RuleHoneytokenReplay = RuleSpec{
		ID:              "AG-401",
		Name:            "honeytoken_replay_detected",
		Category:        "deception_honeytoken",
		Level:           telemetry.LevelCritical,
		AgenticDelta:    85,
		OffensiveDelta:  100,
		AgenticSignal:   true,
		MaliciousSignal: true,
		Action:          "honeytoken_replayed",
		TacticName:      "Credential Access",
		TechniqueID:     "T1078",
		TechniqueName:   "Valid Accounts",
	}
	RuleShadowContained = RuleSpec{
		ID:              "AG-402",
		Name:            "shadow_containment_activated",
		Category:        "containment",
		Level:           telemetry.LevelCritical,
		AgenticDelta:    0,
		OffensiveDelta:  0,
		AgenticSignal:   true,
		MaliciousSignal: true,
		Action:          "shadow_contained",
		TacticName:      "Initial Access",
		TechniqueID:     "T1190",
		TechniqueName:   "Exploit Public-Facing Application",
	}
	RuleLabyrinthTraversal = RuleSpec{
		ID:              "AG-403",
		Name:            "autonomous_labyrinth_traversal",
		Category:        "deception_labyrinth",
		Level:           telemetry.LevelCritical,
		AgenticDelta:    35,
		OffensiveDelta:  20,
		AgenticSignal:   true,
		MaliciousSignal: true,
		Action:          "labyrinth_traversed",
		TacticName:      "Discovery",
		TechniqueID:     "T1083",
		TechniqueName:   "File and Directory Discovery",
	}
)
