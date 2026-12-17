package telemetry

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures the non-blocking SIEM logger.
type Config struct {
	ECSLogPath   string // e.g., logs/siem-events.jsonl (ECS 8.11 JSONL)
	CEFLogPath   string // e.g., logs/siem-events.cef (optional CEF file)
	SyslogAddr   string // e.g., 127.0.0.1:514 (optional UDP/TCP syslog sink)
	SyslogProto  string // "udp" (default) or "tcp"
	SyslogFormat string // "cef" (default) or "ecs"
	StdoutAlerts bool   // print compact detection summaries to stdout
	BufferSize   int    // async channel buffer size (default 4096)
}

// Logger is an ultra-lightweight, non-blocking SIEM emitter.
// If sinks are slow or buffer is full, it drops events rather than blocking
// upstream HTTP requests.
type Logger struct {
	cfg      Config
	hostname string
	ch       chan DetectionInput
	done     chan struct{}
	wg       sync.WaitGroup

	ecsFile *os.File
	ecsBuf  *bufio.Writer
	cefFile *os.File
	cefBuf  *bufio.Writer
	sysConn net.Conn

	// Atomic metrics (zero-lock fast path)
	totalRequests    atomic.Int64
	fastPathRequests atomic.Int64
	containedReqs    atomic.Int64
	eventsEmitted    atomic.Int64
	eventsDropped    atomic.Int64
	levelLow         atomic.Int64
	levelMedium      atomic.Int64
	levelHigh        atomic.Int64
	levelCritical    atomic.Int64

	mu      sync.Mutex
	byRule  map[string]int64
	started time.Time
}

// NewLogger initializes all configured SIEM sinks and starts the async writer goroutine.
func NewLogger(cfg Config) (*Logger, error) {
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = 4096
	}
	if cfg.SyslogProto == "" {
		cfg.SyslogProto = "udp"
	}
	if cfg.SyslogFormat == "" {
		cfg.SyslogFormat = "cef"
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "shield"
	}

	l := &Logger{
		cfg:      cfg,
		hostname: host,
		ch:       make(chan DetectionInput, cfg.BufferSize),
		done:     make(chan struct{}),
		byRule:   make(map[string]int64),
		started:  time.Now().UTC(),
	}

	if cfg.ECSLogPath != "" {
		f, err := openAppendFile(cfg.ECSLogPath)
		if err != nil {
			return nil, fmt.Errorf("open ECS log: %w", err)
		}
		l.ecsFile = f
		l.ecsBuf = bufio.NewWriterSize(f, 32*1024)
	}
	if cfg.CEFLogPath != "" {
		f, err := openAppendFile(cfg.CEFLogPath)
		if err != nil {
			l.closeFiles()
			return nil, fmt.Errorf("open CEF log: %w", err)
		}
		l.cefFile = f
		l.cefBuf = bufio.NewWriterSize(f, 32*1024)
	}
	if cfg.SyslogAddr != "" {
		conn, err := net.DialTimeout(cfg.SyslogProto, cfg.SyslogAddr, 2*time.Second)
		if err != nil {
			// Fail-open for syslog: log warning to stderr, do not crash shield.
			fmt.Fprintf(os.Stderr, "[telemetry] warning: syslog dial %s://%s failed (continuing without syslog): %v\n", cfg.SyslogProto, cfg.SyslogAddr, err)
		} else {
			l.sysConn = conn
		}
	}

	l.wg.Add(1)
	go l.run()
	return l, nil
}

func openAppendFile(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
}

// RecordRequest updates lightweight atomic request counters.
func (l *Logger) RecordRequest(contained bool) {
	if l == nil {
		return
	}
	l.totalRequests.Add(1)
	if contained {
		l.containedReqs.Add(1)
	} else {
		l.fastPathRequests.Add(1)
	}
}

// Emit enqueues a SIEM detection event without ever blocking the caller.
func (l *Logger) Emit(d DetectionInput) {
	if l == nil {
		return
	}
	if d.Timestamp.IsZero() {
		d.Timestamp = time.Now().UTC()
	}
	select {
	case l.ch <- d:
	default:
		l.eventsDropped.Add(1)
	}
}

func (l *Logger) run() {
	defer l.wg.Done()
	flushTicker := time.NewTicker(500 * time.Millisecond)
	defer flushTicker.Stop()

	for {
		select {
		case d := <-l.ch:
			l.writeEvent(d)
		case <-flushTicker.C:
			l.flush()
		case <-l.done:
			for {
				select {
				case d := <-l.ch:
					l.writeEvent(d)
				default:
					l.flush()
					return
				}
			}
		}
	}
}

func (l *Logger) writeEvent(d DetectionInput) {
	l.eventsEmitted.Add(1)
	switch d.Level {
	case LevelLow:
		l.levelLow.Add(1)
	case LevelMedium:
		l.levelMedium.Add(1)
	case LevelHigh:
		l.levelHigh.Add(1)
	case LevelCritical:
		l.levelCritical.Add(1)
	}

	l.mu.Lock()
	l.byRule[d.RuleID]++
	l.mu.Unlock()

	var ecsLine []byte
	needECS := l.ecsBuf != nil || (l.sysConn != nil && strings.EqualFold(l.cfg.SyslogFormat, "ecs"))
	if needECS {
		b, err := json.Marshal(d.ToECS())
		if err == nil {
			ecsLine = b
		}
	}

	var cefLine string
	needCEF := l.cefBuf != nil || (l.sysConn != nil && !strings.EqualFold(l.cfg.SyslogFormat, "ecs"))
	if needCEF {
		cefLine = d.ToCEF()
	}

	if l.ecsBuf != nil && len(ecsLine) > 0 {
		_, _ = l.ecsBuf.Write(ecsLine)
		_ = l.ecsBuf.WriteByte('\n')
	}
	if l.cefBuf != nil && cefLine != "" {
		_, _ = l.cefBuf.WriteString(cefLine)
		_ = l.cefBuf.WriteByte('\n')
	}
	if l.sysConn != nil {
		payload := cefLine
		if strings.EqualFold(l.cfg.SyslogFormat, "ecs") && len(ecsLine) > 0 {
			payload = string(ecsLine)
		}
		if payload != "" {
			frame := ToSyslogRFC5424(d.Level, l.hostname, payload, d.Timestamp)
			_ = l.sysConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = l.sysConn.Write([]byte(frame + "\n"))
		}
	}
	if l.cfg.StdoutAlerts {
		fmt.Printf("[SIEM][%-8s][%s] ip=%s score=%d(%+d) state=%s %s %s -> %s\n",
			d.Level, d.RuleID, d.SourceIP, d.RiskScore, d.ScoreDelta, d.SessionState, d.Method, d.Path, d.Message)
	}
}

func (l *Logger) flush() {
	if l.ecsBuf != nil {
		_ = l.ecsBuf.Flush()
	}
	if l.cefBuf != nil {
		_ = l.cefBuf.Flush()
	}
}

func (l *Logger) closeFiles() {
	if l.ecsFile != nil {
		_ = l.ecsFile.Close()
	}
	if l.cefFile != nil {
		_ = l.cefFile.Close()
	}
	if l.sysConn != nil {
		_ = l.sysConn.Close()
	}
}

// Close flushes all pending SIEM events and closes files/sockets cleanly.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	close(l.done)
	l.wg.Wait()
	l.closeFiles()
	return nil
}

// MetricsSnapshot returns current live counters for observability.
type MetricsSnapshot struct {
	UptimeSeconds    float64          `json:"uptime_seconds"`
	TotalRequests    int64            `json:"total_requests"`
	FastPathRequests int64            `json:"fast_path_requests"`
	ContainedReqs    int64            `json:"contained_requests"`
	EventsEmitted    int64            `json:"siem_events_emitted"`
	EventsDropped    int64            `json:"siem_events_dropped"`
	DetectionsByLvl  map[string]int64 `json:"detections_by_level"`
	DetectionsByRule map[string]int64 `json:"detections_by_rule"`
}

func (l *Logger) Snapshot() MetricsSnapshot {
	l.mu.Lock()
	rules := make(map[string]int64, len(l.byRule))
	for k, v := range l.byRule {
		rules[k] = v
	}
	l.mu.Unlock()
	return MetricsSnapshot{
		UptimeSeconds:    time.Since(l.started).Seconds(),
		TotalRequests:    l.totalRequests.Load(),
		FastPathRequests: l.fastPathRequests.Load(),
		ContainedReqs:    l.containedReqs.Load(),
		EventsEmitted:    l.eventsEmitted.Load(),
		EventsDropped:    l.eventsDropped.Load(),
		DetectionsByLvl: map[string]int64{
			LevelLow:      l.levelLow.Load(),
			LevelMedium:   l.levelMedium.Load(),
			LevelHigh:     l.levelHigh.Load(),
			LevelCritical: l.levelCritical.Load(),
		},
		DetectionsByRule: rules,
	}
}

// MetricsHandler serves JSON (default) or Prometheus text format (?format=prom).
func (l *Logger) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snap := l.Snapshot()
		if r.URL.Query().Get("format") == "prom" {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			fmt.Fprintf(w, "anti_agentic_requests_total %d\n", snap.TotalRequests)
			fmt.Fprintf(w, "anti_agentic_fast_path_requests_total %d\n", snap.FastPathRequests)
			fmt.Fprintf(w, "anti_agentic_contained_requests_total %d\n", snap.ContainedReqs)
			fmt.Fprintf(w, "anti_agentic_siem_events_emitted_total %d\n", snap.EventsEmitted)
			fmt.Fprintf(w, "anti_agentic_siem_events_dropped_total %d\n", snap.EventsDropped)
			for _, lvl := range []string{LevelLow, LevelMedium, LevelHigh, LevelCritical} {
				fmt.Fprintf(w, "anti_agentic_detections_level_total{level=%q} %d\n", lvl, snap.DetectionsByLvl[lvl])
			}
			keys := make([]string, 0, len(snap.DetectionsByRule))
			for k := range snap.DetectionsByRule {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(w, "anti_agentic_detections_rule_total{rule=%q} %d\n", k, snap.DetectionsByRule[k])
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	})
}
