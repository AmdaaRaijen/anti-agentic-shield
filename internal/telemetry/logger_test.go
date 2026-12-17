package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSIEMLoggerECSAndCEF(t *testing.T) {
	dir := t.TempDir()
	ecsPath := filepath.Join(dir, "siem.jsonl")
	cefPath := filepath.Join(dir, "siem.cef")

	l, err := NewLogger(Config{
		ECSLogPath:   ecsPath,
		CEFLogPath:   cefPath,
		StdoutAlerts: false,
		BufferSize:   64,
	})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	levels := []struct {
		lvl    string
		ruleID string
		score  int
	}{
		{LevelLow, "AG-101", 20},
		{LevelMedium, "AG-201", 55},
		{LevelHigh, "AG-301", 80},
		{LevelCritical, "AG-401", 100},
	}

	for _, tc := range levels {
		l.Emit(DetectionInput{
			Timestamp:        time.Now().UTC(),
			RuleID:           tc.ruleID,
			RuleName:         "test_rule_" + tc.lvl,
			RuleCategory:     "agentic_detection",
			Level:            tc.lvl,
			Action:           "signal_detected",
			Message:          "detected " + tc.lvl,
			RiskScore:        tc.score,
			ScoreDelta:       20,
			SessionState:     "SUSPICIOUS",
			DeceptionProfile: "full",
			ContainmentMode:  "inline",
			TacticName:       "Reconnaissance",
			TechniqueID:      "T1595",
			TechniqueName:    "Active Scanning",
			SourceIP:         "127.0.0.1",
			Method:           "GET",
			Path:             "/_internal/audit/v1/manifest",
			FullURL:          "/_internal/audit/v1/manifest",
			StatusCode:       200,
			UserAgent:        "Go-http-client/1.1",
		})
	}

	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	ecsRaw, err := os.ReadFile(ecsPath)
	if err != nil {
		t.Fatalf("read ecs: %v", err)
	}
	ecsLines := strings.Split(strings.TrimSpace(string(ecsRaw)), "\n")
	if len(ecsLines) != 4 {
		t.Fatalf("expected 4 ECS lines, got %d", len(ecsLines))
	}
	for i, line := range ecsLines {
		var ev ECSEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if ev.ECS.Version != "8.11.0" || ev.Rule.ID != levels[i].ruleID || ev.Agentic.Level != levels[i].lvl {
			t.Fatalf("line %d unexpected event: %+v", i, ev)
		}
	}

	cefRaw, err := os.ReadFile(cefPath)
	if err != nil {
		t.Fatalf("read cef: %v", err)
	}
	cefLines := strings.Split(strings.TrimSpace(string(cefRaw)), "\n")
	if len(cefLines) != 4 {
		t.Fatalf("expected 4 CEF lines, got %d", len(cefLines))
	}
	if !strings.HasPrefix(cefLines[0], "CEF:0|AntiAgenticResearch|AntiAgenticShield|1.0|AG-101|") {
		t.Fatalf("unexpected CEF header: %s", cefLines[0])
	}
}
