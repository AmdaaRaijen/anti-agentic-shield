package telemetry

import (
	"fmt"
	"strings"
	"time"
)

// ToCEF formats a DetectionInput as an ArcSight / QRadar / Wazuh Common Event Format string.
func (d DetectionInput) ToCEF() string {
	ts := d.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}

	header := fmt.Sprintf(
		"CEF:0|AntiAgenticResearch|AntiAgenticShield|1.0|%s|%s|%d|",
		escapeCEFHeader(d.RuleID),
		escapeCEFHeader(d.RuleName),
		CEFSeverity(d.Level),
	)

	var ext []string
	ext = append(ext, fmt.Sprintf("rt=%d", ts.UnixMilli()))
	if d.SourceIP != "" {
		ext = append(ext, "src="+escapeCEFExt(d.SourceIP))
	}
	if d.SourcePort > 0 {
		ext = append(ext, fmt.Sprintf("spt=%d", d.SourcePort))
	}
	if d.Method != "" {
		ext = append(ext, "requestMethod="+escapeCEFExt(d.Method))
	}
	if d.FullURL != "" {
		ext = append(ext, "request="+escapeCEFExt(d.FullURL))
	} else if d.Path != "" {
		ext = append(ext, "request="+escapeCEFExt(d.Path))
	}
	if d.UserAgent != "" {
		ext = append(ext, "requestClientApplication="+escapeCEFExt(d.UserAgent))
	}
	if d.Action != "" {
		ext = append(ext, "act="+escapeCEFExt(d.Action))
	}
	if d.StatusCode > 0 {
		ext = append(ext, fmt.Sprintf("cn1=%d cn1Label=HTTPStatusCode", d.StatusCode))
	}
	ext = append(ext, fmt.Sprintf("cn2=%d cn2Label=AgenticConfidence", d.AgenticConfidence))
	ext = append(ext, fmt.Sprintf("cn3=%d cn3Label=OffensiveScore", d.OffensiveScore))
	ext = append(ext, "cs1="+escapeCEFExt(d.Level)+" cs1Label=DetectionLevel")
	ext = append(ext, "cs2="+escapeCEFExt(d.SessionState)+" cs2Label=SessionState")
	ext = append(ext, "cs3="+escapeCEFExt(d.DeceptionProfile)+" cs3Label=DeceptionProfile")
	if d.ActorClass != "" {
		ext = append(ext, "cs6="+escapeCEFExt(d.ActorClass)+" cs6Label=ActorClass")
	}
	if d.TechniqueID != "" {
		ext = append(ext, "cs4="+escapeCEFExt(d.TechniqueID)+" cs4Label=MitreTechniqueID")
	}
	if d.CanaryID != "" {
		ext = append(ext, "cs5="+escapeCEFExt(d.CanaryID)+" cs5Label=CanaryID")
	}
	if d.Message != "" {
		ext = append(ext, "msg="+escapeCEFExt(d.Message))
	}

	return header + strings.Join(ext, " ")
}

// ToSyslogRFC5424 wraps payload into a standards-compliant RFC 5424 syslog frame.
func ToSyslogRFC5424(level, host, payload string, ts time.Time) string {
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}
	if host == "" {
		host = "localhost"
	}
	// Facility local0 (16) * 8 + severity
	sev := 6 // Informational
	switch level {
	case LevelCritical:
		sev = 2 // Critical
	case LevelHigh:
		sev = 3 // Error
	case LevelMedium:
		sev = 4 // Warning
	case LevelLow:
		sev = 5 // Notice
	}
	pri := 16*8 + sev
	return fmt.Sprintf("<%d>1 %s %s anti-agentic-shield - - - %s", pri, ts.Format(time.RFC3339Nano), host, payload)
}

func escapeCEFHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func escapeCEFExt(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", "")
	return s
}
