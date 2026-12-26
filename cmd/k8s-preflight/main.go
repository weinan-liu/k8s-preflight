package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/weinan-liu/k8s-preflight/internal/checker"
	"github.com/weinan-liu/k8s-preflight/internal/report"
	"github.com/weinan-liu/k8s-preflight/internal/webhook"
)

const version = "0.2.0"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			os.Exit(runServe(os.Args[2:]))
		case "scan":
			os.Exit(runScan(os.Args[2:]))
		case "version", "--version", "-version":
			fmt.Printf("k8s-preflight %s\n", version)
			return
		case "-h", "--help", "help":
			printRootUsage()
			return
		}
	}
	// Backwards-compatible default: treat top-level flags/paths as "scan".
	os.Exit(runScan(os.Args[1:]))
}

func printRootUsage() {
	fmt.Fprintf(os.Stderr, `k8s-preflight %s — OpenShift SCC (restricted-v2), K8s reliability & secrets hygiene guardrails.

Usage:
  k8s-preflight scan [flags] <file-or-dir> [...]   Static CI pre-flight scanner (table, json, markdown, sarif)
  k8s-preflight serve [flags]                      Kubernetes ValidatingAdmissionWebhook server (TLS + /metrics)
  k8s-preflight version                            Print version

Run 'k8s-preflight <subcommand> --help' for subcommand flags.
`, version)
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	format := fs.String("format", "table", "Output format: table, json, markdown, or sarif")
	strict := fs.Bool("strict", false, "Exit non-zero on warnings as well as errors")
	showVersion := fs.Bool("version", false, "Print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: k8s-preflight scan [flags] <file-or-dir> [...]\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Printf("k8s-preflight %s\n", version)
		return 0
	}

	paths := fs.Args()
	if len(paths) == 0 {
		fs.Usage()
		return 2
	}

	sum, err := checker.ScanPaths(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "k8s-preflight error: %v\n", err)
		return 2
	}
	if err := report.Write(os.Stdout, *format, sum); err != nil {
		fmt.Fprintf(os.Stderr, "report error: %v\n", err)
		return 2
	}
	if sum.Errors > 0 || (*strict && sum.Warnings > 0) {
		return 1
	}
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listenAddr := fs.String("listen-addr", ":8443", "Webhook HTTPS listen address")
	opsAddr := fs.String("ops-addr", ":8080", "Plain HTTP ops listen address (/healthz, /readyz, /metrics)")
	certFile := fs.String("tls-cert-file", "/etc/webhook/certs/tls.crt", "Path to TLS certificate file")
	keyFile := fs.String("tls-key-file", "/etc/webhook/certs/tls.key", "Path to TLS private key file")
	reloadEvery := fs.Duration("cert-reload-interval", 30*time.Second, "TLS certificate hot-reload check interval")
	insecureHTTP := fs.Bool("insecure-http", false, "Serve webhook over plain HTTP (local dev only)")
	strict := fs.Bool("strict", false, "Deny WARN findings as well as ERROR findings")
	auditOnly := fs.Bool("audit-only", false, "Shadow rollout mode: allow all requests while returning AdmissionResponse warnings")
	exemptNS := fs.String("exempt-namespaces", "kube-system,kube-public,kube-node-lease,k8s-preflight-system", "Comma-separated namespaces exempt from denial")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: k8s-preflight serve [flags]\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := webhook.Config{
		ListenAddr:       *listenAddr,
		OpsAddr:          *opsAddr,
		CertFile:         *certFile,
		KeyFile:          *keyFile,
		CertReloadEvery:  *reloadEvery,
		InsecureHTTP:     *insecureHTTP,
		Strict:           *strict,
		AuditOnly:        *auditOnly,
		ExemptNamespaces: strings.Split(*exemptNS, ","),
		Logger:           logger,
		Metrics:          webhook.NewMetrics(),
	}
	if err := webhook.Run(ctx, cfg); err != nil {
		logger.Error("webhook server exited with error", "error", err)
		return 1
	}
	return 0
}
