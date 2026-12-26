package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/weinan-liu/k8s-preflight/internal/checker"
	"github.com/weinan-liu/k8s-preflight/internal/report"
)

const version = "0.1.0"

func main() {
	format := flag.String("format", "table", "Output format: table, json, or markdown")
	strict := flag.Bool("strict", false, "Exit non-zero on warnings as well as errors")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: k8s-preflight [flags] <file-or-dir> [...]\n\n")
		fmt.Fprintf(os.Stderr, "Pre-flight OpenShift/MicroShift SCC (restricted-v2) & Kubernetes reliability checks for CI.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Printf("k8s-preflight %s\n", version)
		return
	}

	paths := flag.Args()
	if len(paths) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	sum, err := checker.ScanPaths(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "k8s-preflight error: %v\n", err)
		os.Exit(2)
	}

	if err := report.Write(os.Stdout, *format, sum); err != nil {
		fmt.Fprintf(os.Stderr, "report error: %v\n", err)
		os.Exit(2)
	}

	if sum.Errors > 0 || (*strict && sum.Warnings > 0) {
		os.Exit(1)
	}
}
