package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/research/anti-agentic-attack/internal/console"
	"github.com/research/anti-agentic-attack/internal/control"
)

func main() {
	var (
		listenAddr       = flag.String("listen", "127.0.0.1:9443", "Listen address (defaults to loopback-only; non-loopback requires -allow-cidrs and TLS)")
		allowCIDRs       = flag.String("allow-cidrs", "", "Comma-separated whitelisted client IPs/CIDRs (default-deny; required for non-loopback)")
		tlsCert          = flag.String("tls-cert", "", "Path to TLS certificate PEM (required for non-loopback)")
		tlsKey           = flag.String("tls-key", "", "Path to TLS private key PEM (required for non-loopback)")
		adminTokenFile   = flag.String("admin-token-file", "", "Path to restricted file (0600) containing >=32-char admin login token")
		controlTokenFile = flag.String("control-token-file", "", "Path to restricted file (0640) containing shield internal X-Control-Token")
		shieldURL        = flag.String("shield-url", "http://127.0.0.1:9090", "Localhost shield internal metrics/control URL")
		siemLogPath      = flag.String("siem-log", "logs/siem-events.jsonl", "Read-only path to shield ECS JSONL SIEM log")
		auditLogPath     = flag.String("audit-log", "logs/console-audit.jsonl", "Path to console security audit log")
		notifyConfigPath = flag.String("notify-config", "", "Path to alert notification config JSON (mode 0600; defaults to notify.json beside -audit-log)")
		generateTokenTo  = flag.String("generate-token", "", "Generate a random 256-bit token into the specified path (mode 0600) and exit")
	)
	flag.Parse()

	if *generateTokenTo != "" {
		tok, err := console.GenerateRandomToken()
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate token failed: %v\n", err)
			os.Exit(1)
		}
		dir := filepath.Dir(*generateTokenTo)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				fmt.Fprintf(os.Stderr, "mkdir failed: %v\n", err)
				os.Exit(1)
			}
		}
		if err := os.WriteFile(*generateTokenTo, []byte(tok+"\n"), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write token failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Generated 256-bit token (0600) at %s\n", *generateTokenTo)
		return
	}

	if *adminTokenFile == "" {
		fmt.Fprintf(os.Stderr, "error: -admin-token-file is required (use -generate-token <path> to create one)\n")
		os.Exit(2)
	}
	adminTok, err := control.LoadTokenFile(*adminTokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load -admin-token-file: %v\n", err)
		os.Exit(1)
	}

	var ctrlTok string
	if *controlTokenFile != "" {
		ctrlTok, err = control.LoadTokenFile(*controlTokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to load -control-token-file: %v\n", err)
			os.Exit(1)
		}
	}

	srvApp, err := console.New(console.Config{
		ListenAddr:   *listenAddr,
		AllowCIDRs:   *allowCIDRs,
		TLSCert:      *tlsCert,
		TLSKey:       *tlsKey,
		AdminToken:   adminTok,
		ShieldURL:    *shieldURL,
		ControlToken: ctrlTok,
		SIEMLogPath:      *siemLogPath,
		AuditLogPath:     *auditLogPath,
		NotifyConfigPath: *notifyConfigPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "security validation failed (fail-closed): %v\n", err)
		os.Exit(2)
	}
	defer srvApp.Close()

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srvApp.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	scheme := "http"
	if srvApp.UseTLS() {
		scheme = "https"
	}
	allowDisplay := *allowCIDRs
	if allowDisplay == "" {
		allowDisplay = "127.0.0.1/32,::1/128 (loopback-only)"
	}

	fmt.Printf("=============================================================\n")
	fmt.Printf(" Anti-Agentic Shield Console (Zero-Trust Control Plane)\n")
	fmt.Printf("=============================================================\n")
	fmt.Printf(" Listen         : %s://%s\n", scheme, *listenAddr)
	fmt.Printf(" IP Allowlist   : %s (default-deny)\n", allowDisplay)
	fmt.Printf(" Shield Control : %s\n", *shieldURL)
	fmt.Printf(" SIEM Log (RO)  : %s\n", *siemLogPath)
	notifyDisplay := *notifyConfigPath
	if notifyDisplay == "" && *auditLogPath != "" {
		notifyDisplay = filepath.Join(filepath.Dir(*auditLogPath), "notify.json")
	}
	fmt.Printf(" Audit Log      : %s\n", *auditLogPath)
	fmt.Printf(" Notify Config  : %s (0600)\n", notifyDisplay)
	fmt.Printf("=============================================================\n")

	errCh := make(chan error, 1)
	go func() {
		if srvApp.UseTLS() {
			errCh <- httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		fmt.Printf("\n[console] received %s, shutting down...\n", sig)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[console] server error: %v\n", err)
			os.Exit(1)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
