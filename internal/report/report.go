package report

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/weinan-liu/k8s-preflight/internal/checker"
)

// Write renders the scan summary in table, json, markdown, or sarif format.
func Write(w io.Writer, format string, sum checker.Summary) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(sum)
	case "markdown", "md":
		return writeMarkdown(w, sum)
	case "sarif":
		return writeSARIF(w, sum)
	default:
		return writeTable(w, sum)
	}
}

func writeTable(w io.Writer, sum checker.Summary) error {
	if len(sum.Findings) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "RULE\tSEV\tRESOURCE\tTARGET\tMESSAGE")
		fmt.Fprintln(tw, "----\t---\t--------\t------\t-------")
		for _, f := range sum.Findings {
			fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%s\n",
				f.RuleID, f.Severity, f.Kind, f.Workload, f.Container, f.Message)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "Scanned %d file(s), %d resource(s), %d container(s) -> %d error(s), %d warning(s)\n",
		sum.FilesScanned, sum.ResourcesScanned, sum.ContainersScanned, sum.Errors, sum.Warnings)
	return nil
}

func writeMarkdown(w io.Writer, sum checker.Summary) error {
	fmt.Fprintf(w, "### k8s-preflight Summary\n\n")
	fmt.Fprintf(w, "- Files scanned: **%d** | Resources: **%d** | Containers: **%d**\n",
		sum.FilesScanned, sum.ResourcesScanned, sum.ContainersScanned)
	fmt.Fprintf(w, "- Result: **%d error(s)**, **%d warning(s)**\n\n", sum.Errors, sum.Warnings)
	if len(sum.Findings) == 0 {
		fmt.Fprintln(w, "All OpenShift SCC, Kubernetes reliability, and secrets hygiene checks passed.")
		return nil
	}
	fmt.Fprintln(w, "| Rule | Severity | Resource | Target | Message |")
	fmt.Fprintln(w, "| :--- | :---: | :--- | :--- | :--- |")
	for _, f := range sum.Findings {
		fmt.Fprintf(w, "| `%s` | %s | `%s/%s` | `%s` | %s |\n",
			f.RuleID, f.Severity, f.Kind, f.Workload, f.Container, f.Message)
	}
	return nil
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	Help             sarifMessage `json:"help"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func writeSARIF(w io.Writer, sum checker.Summary) error {
	rules := make([]sarifRule, 0, len(checker.Catalog))
	for _, r := range checker.Catalog {
		rules = append(rules, sarifRule{
			ID:               r.ID,
			ShortDescription: sarifMessage{Text: r.Short},
			Help:             sarifMessage{Text: r.Help},
		})
	}

	results := make([]sarifResult, 0, len(sum.Findings))
	for _, f := range sum.Findings {
		lvl := "warning"
		if f.Severity == checker.SeverityError {
			lvl = "error"
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   lvl,
			Message: sarifMessage{Text: fmt.Sprintf("%s/%s (%s): %s. %s", f.Kind, f.Workload, f.Container, f.Message, f.Hint)},
		}
		if f.File != "" {
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.File},
				},
			}}
		}
		results = append(results, res)
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "k8s-preflight",
					InformationURI: "https://github.com/weinan-liu/k8s-preflight",
					Version:        "0.2.0",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
