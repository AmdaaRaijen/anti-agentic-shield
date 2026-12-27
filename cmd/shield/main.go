package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/research/anti-agentic-attack/internal/control"
	"github.com/research/anti-agentic-attack/internal/deception"
	"github.com/research/anti-agentic-attack/internal/detector"
	"github.com/research/anti-agentic-attack/internal/proxy"
	"github.com/research/anti-agentic-attack/internal/telemetry"
)

func main() {
	var (
		mode               = flag.String("mode", "inline", "Deployment mode: inline (reverse proxy) or sidecar (Nginx auth_request + decoy host)")
		listenAddr         = flag.String("listen", "127.0.0.1:8080", "Address to listen on")
		upstreamURL        = flag.String("upstream", "http://127.0.0.1:8000", "Existing web server URL for inline mode")
		metricsAddr        = flag.String("metrics-addr", "127.0.0.1:9090", "Localhost-only metrics & internal control HTTP address (empty to disable)")
		controlTokenFile   = flag.String("control-token-file", "", "Optional restricted file (0600/0640) containing shared secret for /control/* API")
		profileFlag        = flag.String("deception-profile", "full", "Deception profile: off | l1-explicit | l2-framing | l3-semantic | full")
		detectionMode      = flag.String("detection-mode", detector.ModeAgenticOnly, "Detection mode: agentic-only (default, ignore crawlers/manual tools) | classify-all (log both human tools & agentic tagged via actor_class)")
		containThreshold   = flag.Int("contain-threshold", 70, "AgenticConfidence threshold (0-100) to trigger shadow-containment")
		maxSessions        = flag.Int("max-sessions", 10000, "Max tracked sessions in bounded LRU memory")
		sessionTTL         = flag.Duration("session-ttl", 30*time.Minute, "Session state TTL")
		enableActiveProbe  = flag.Bool("active-challenge", true, "Issue active 429 Retry-After micro-challenge on suspicious probes")
		challengeDelaySec  = flag.Int("challenge-delay", 3, "Retry-After seconds for active micro-challenge")
		tarpitRetryAfter   = flag.Int("tarpit-retry-after", 9, "Retry-After seconds for egress tarpit in full profile")
		enableGzipSpill    = flag.Bool("tarpit-gzip-spill", false, "Enable gzip-compressed >2.1 MiB spill response in full mode (lab/experiment)")
		maxTarpitConns     = flag.Int("max-tarpit-conns", 200, "Hard cap on concurrent tarpit connections")
		mimicConfigPath    = flag.String("mimic-config", "", "Optional JSON file overriding Shadow Twin branding/API responses")
		warmupURL          = flag.String("warmup-url", "", "Optional URL to auto-learn Shadow Twin HTML/CSS/JSON style at startup (defaults to -upstream in inline mode)")
		warmupHost         = flag.String("warmup-host", "", "Optional Host header for -warmup-url (e.g. your-domain.example.com when warming up via 127.0.0.1)")
		trustProxy         = flag.Bool("trust-proxy", false, "Trust X-Forwarded-For / X-Real-IP headers")
		allowCIDRs         = flag.String("allow-cidrs", "", "Optional comma-separated trusted client IPs/CIDRs that bypass detection & containment")
		crawlerRangesDir   = flag.String("crawler-ranges-dir", "", "Optional directory of published crawler IP range files (googlebot.json, bingbot.json, ...); when set, crawler User-Agents are trusted only from those IPs")
		allowAgentTokFile  = flag.String("allow-agent-token-file", "", "Optional restricted file (>=24 chars) for X-Verified-Agent-Token fast-path bypass")
		disableCanaryHdr   = flag.Bool("disable-canary-header", false, "Disable passive canary header injection on upstream responses")
		siemLogPath        = flag.String("siem-log", "logs/siem-events.jsonl", "ECS 8.11 JSONL SIEM output path (empty to disable)")
		cefLogPath         = flag.String("cef-log", "logs/siem-events.cef", "CEF SIEM output path (empty to disable)")
		syslogAddr         = flag.String("syslog-addr", "", "Optional SIEM Syslog target (e.g. 127.0.0.1:514)")
		syslogProto        = flag.String("syslog-proto", "udp", "Syslog transport: udp or tcp")
		syslogFormat       = flag.String("syslog-format", "cef", "Syslog payload format: cef or ecs")
		siemStdout         = flag.Bool("siem-stdout", true, "Echo detection alerts to stdout")
	)
	flag.Parse()

	profile, ok := deception.ParseProfile(*profileFlag)
	if !ok {
		fmt.Fprintf(os.Stderr, "invalid --deception-profile %q (allowed: off, l1-explicit, l2-framing, l3-semantic, full)\n", *profileFlag)
		os.Exit(2)
	}

	logger, err := telemetry.NewLogger(telemetry.Config{
		ECSLogPath:   *siemLogPath,
		CEFLogPath:   *cefLogPath,
		SyslogAddr:   *syslogAddr,
		SyslogProto:  *syslogProto,
		SyslogFormat: *syslogFormat,
		StdoutAlerts: *siemStdout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize SIEM logger: %v\n", err)
		os.Exit(1)
	}
	defer logger.Close()

	if *detectionMode != detector.ModeAgenticOnly && *detectionMode != detector.ModeClassifyAll {
		fmt.Fprintf(os.Stderr, "invalid --detection-mode %q (allowed: agentic-only, classify-all)\n", *detectionMode)
		os.Exit(2)
	}

	var verifiedAgentToken string
	if *allowAgentTokFile != "" {
		tok, err := control.LoadTokenFile(*allowAgentTokFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to load --allow-agent-token-file: %v\n", err)
			os.Exit(1)
		}
		verifiedAgentToken = tok
	}

	var allowList []string
	if strings.TrimSpace(*allowCIDRs) != "" {
		allowList = strings.Split(*allowCIDRs, ",")
	}

	var crawlerRanges detector.CrawlerRanges
	if *crawlerRangesDir != "" {
		crawlerRanges, err = detector.LoadCrawlerRanges(*crawlerRangesDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to load --crawler-ranges-dir: %v\n", err)
			os.Exit(1)
		}
	}

	det := detector.New(detector.Config{
		MaxSessions:        *maxSessions,
		SessionTTL:         *sessionTTL,
		ContainThreshold:   *containThreshold,
		DetectionMode:      *detectionMode,
		EnableActiveProbe:  *enableActiveProbe,
		ChallengeDelaySec:  *challengeDelaySec,
		TrustProxyHeaders:  *trustProxy,
		DeceptionProfile:   string(profile),
		ContainmentMode:    *mode,
		AllowCIDRs:         allowList,
		CrawlerRanges:      crawlerRanges,
		VerifiedAgentToken: verifiedAgentToken,
	})

	mimicCfg, err := deception.LoadMimicConfig(*mimicConfigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load --mimic-config: %v\n", err)
		os.Exit(1)
	}
	detector.RegisterTokenPrefix(mimicCfg.TokenPrefix)

	dec := deception.New(deception.Config{
		Profile:          profile,
		MaxTarpitConns:   *maxTarpitConns,
		TarpitRetryAfter: *tarpitRetryAfter,
		EnableGzipSpill:  *enableGzipSpill,
		Mimic:            mimicCfg,
	})

	// Non-blocking startup Shadow Twin auto-learning (learns title, CSS, lang, HTML shells, JSON style)
	targetWarmup := *warmupURL
	if targetWarmup == "" && *mode == "inline" {
		targetWarmup = *upstreamURL
	}
	if targetWarmup != "" && profile != deception.ProfileOff {
		go func(u, host string) {
			time.Sleep(2 * time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			n := dec.Shadow().Warmup(ctx, u, host, nil)
			if n > 0 {
				snap := dec.Shadow().Snapshot()
				fmt.Printf("[shadow-twin] auto-learned %d snapshots from %s (title=%q lang=%s json_style=%s css=%d)\n",
					n, u, snap.SiteTitle, snap.Lang, snap.JSONStyle, len(snap.Stylesheets))
			}
		}(targetWarmup, *warmupHost)
	}

	handler, err := proxy.New(proxy.Config{
		Mode:             *mode,
		UpstreamURL:      *upstreamURL,
		DisableCanaryHdr: *disableCanaryHdr,
	}, det, dec, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize proxy: %v\n", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	var controlToken string
	if *controlTokenFile != "" {
		tok, err := control.LoadTokenFile(*controlTokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to load --control-token-file: %v\n", err)
			os.Exit(1)
		}
		controlToken = tok
	}

	var metricsSrv *http.Server
	if *metricsAddr != "" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", logger.MetricsHandler())
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		ctrlAPI := control.New(controlToken, *mode, det, dec, logger)
		ctrlAPI.Register(mux)
		metricsSrv = &http.Server{
			Addr:              *metricsAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "[metrics] error: %v\n", err)
			}
		}()
	}

	fmt.Printf("=============================================================\n")
	fmt.Printf(" Anti-Agentic Shield (Lightweight Proxy + SIEM + Deception)\n")
	fmt.Printf("=============================================================\n")
	fmt.Printf(" Mode             : %s\n", *mode)
	fmt.Printf(" Listen           : http://%s\n", *listenAddr)
	if *mode == "inline" {
		fmt.Printf(" Upstream         : %s\n", *upstreamURL)
	}
	fmt.Printf(" Detection Mode   : %s\n", *detectionMode)
	fmt.Printf(" Deception Profile: %s (agentic contain threshold=%d)\n", profile, *containThreshold)
	if targetWarmup != "" {
		fmt.Printf(" Shadow Twin Learn: %s (host=%s)\n", targetWarmup, *warmupHost)
	}
	if *mimicConfigPath != "" {
		fmt.Printf(" Mimic Config     : %s\n", *mimicConfigPath)
	}
	if strings.TrimSpace(*allowCIDRs) != "" {
		fmt.Printf(" Allow CIDRs      : %s\n", *allowCIDRs)
	}
	if *allowAgentTokFile != "" {
		fmt.Printf(" Verified Agent   : enabled (X-Verified-Agent-Token)\n")
	}
	fmt.Printf(" SIEM ECS JSONL   : %s\n", *siemLogPath)
	fmt.Printf(" SIEM CEF         : %s\n", *cefLogPath)
	if *syslogAddr != "" {
		fmt.Printf(" SIEM Syslog      : %s://%s (%s)\n", *syslogProto, *syslogAddr, *syslogFormat)
	}
	if *metricsAddr != "" {
		fmt.Printf(" Metrics (local)  : http://%s/metrics (?format=prom)\n", *metricsAddr)
	}
	fmt.Printf("=============================================================\n")

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		fmt.Printf("\n[shield] received %s, shutting down gracefully...\n", sig)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[shield] server error: %v\n", err)
			os.Exit(1)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(ctx)
	}
}
