package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/weinan-liu/k8s-preflight/internal/checker"
)

func TestWriteSARIF_ValidSchemaAndResults(t *testing.T) {
	sum := checker.Summary{
		FilesScanned:     1,
		ResourcesScanned: 1,
		Errors:           1,
		Findings: []checker.Finding{{
			RuleID:    "SCC001",
			Severity:  checker.SeverityError,
			Category:  "OpenShift SCC",
			File:      "examples/bad.yaml",
			Kind:      "Deployment",
			Workload:  "default/api",
			Container: "api",
			Message:   "container may run as root",
			Hint:      "set runAsNonRoot: true",
		}},
	}

	var buf bytes.Buffer
	if err := Write(&buf, "sarif", sum); err != nil {
		t.Fatalf("Write sarif failed: %v", err)
	}

	var parsed struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []any  `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed.Version != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %q", parsed.Version)
	}
	if len(parsed.Runs) != 1 || len(parsed.Runs[0].Tool.Driver.Rules) != len(checker.Catalog) {
		t.Fatalf("unexpected rules count in SARIF output")
	}
	if len(parsed.Runs[0].Results) != 1 || parsed.Runs[0].Results[0].RuleID != "SCC001" || parsed.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected SARIF results: %+v", parsed.Runs[0].Results)
	}
}
