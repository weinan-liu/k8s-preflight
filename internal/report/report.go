package report

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/weinan-liu/k8s-preflight/internal/checker"
)

// Write renders the scan summary in table, json, or markdown format.
func Write(w io.Writer, format string, sum checker.Summary) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(sum)
	case "markdown", "md":
		return writeMarkdown(w, sum)
	default:
		return writeTable(w, sum)
	}
}

func writeTable(w io.Writer, sum checker.Summary) error {
	if len(sum.Findings) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "RULE\tSEV\tWORKLOAD\tCONTAINER\tMESSAGE")
		fmt.Fprintln(tw, "----\t---\t--------\t---------\t-------")
		for _, f := range sum.Findings {
			fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%s\n",
				f.RuleID, f.Severity, f.Kind, f.Workload, f.Container, f.Message)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "Scanned %d file(s), %d workload(s), %d container(s) -> %d error(s), %d warning(s)\n",
		sum.FilesScanned, sum.WorkloadsScanned, sum.ContainersScanned, sum.Errors, sum.Warnings)
	return nil
}

func writeMarkdown(w io.Writer, sum checker.Summary) error {
	fmt.Fprintf(w, "### k8s-preflight Summary\n\n")
	fmt.Fprintf(w, "- Files scanned: **%d** | Workloads: **%d** | Containers: **%d**\n",
		sum.FilesScanned, sum.WorkloadsScanned, sum.ContainersScanned)
	fmt.Fprintf(w, "- Result: **%d error(s)**, **%d warning(s)**\n\n", sum.Errors, sum.Warnings)
	if len(sum.Findings) == 0 {
		fmt.Fprintln(w, "All OpenShift SCC and Kubernetes reliability checks passed.")
		return nil
	}
	fmt.Fprintln(w, "| Rule | Severity | Workload | Container | Message |")
	fmt.Fprintln(w, "| :--- | :---: | :--- | :--- | :--- |")
	for _, f := range sum.Findings {
		fmt.Fprintf(w, "| `%s` | %s | `%s/%s` | `%s` | %s |\n",
			f.RuleID, f.Severity, f.Kind, f.Workload, f.Container, f.Message)
	}
	return nil
}
