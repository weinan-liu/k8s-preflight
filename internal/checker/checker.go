package checker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Severity indicates how strongly a finding should gate CI pipelines.
type Severity string

const (
	SeverityError Severity = "ERROR"
	SeverityWarn  Severity = "WARN"
)

// Finding represents a single rule violation on a workload container.
type Finding struct {
	RuleID    string   `json:"rule_id"`
	Severity  Severity `json:"severity"`
	Category  string   `json:"category"`
	File      string   `json:"file"`
	Kind      string   `json:"kind"`
	Workload  string   `json:"workload"`
	Container string   `json:"container"`
	Message   string   `json:"message"`
	Hint      string   `json:"hint"`
}

// Summary holds aggregate scan metrics across one or more YAML manifests.
type Summary struct {
	FilesScanned      int       `json:"files_scanned"`
	WorkloadsScanned  int       `json:"workloads_scanned"`
	ContainersScanned int       `json:"containers_scanned"`
	Errors            int       `json:"errors"`
	Warnings          int       `json:"warnings"`
	Findings          []Finding `json:"findings"`
}

// Options configures which paths and rule thresholds apply.
type Options struct {
	Strict bool // Treat warnings as blocking failures in exit code calculation.
}

type manifest struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Metadata   metadata `yaml:"metadata"`
	Spec       anySpec  `yaml:"spec"`
}

type metadata struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
}

type anySpec struct {
	// Pod fields
	SecurityContext *podSecurityContext `yaml:"securityContext"`
	Containers      []container         `yaml:"containers"`
	InitContainers  []container         `yaml:"initContainers"`

	// Deployment / StatefulSet / DaemonSet / Job / ReplicaSet
	Template *podTemplate `yaml:"template"`

	// CronJob
	JobTemplate *jobTemplate `yaml:"jobTemplate"`
}

type jobTemplate struct {
	Spec struct {
		Template *podTemplate `yaml:"template"`
	} `yaml:"spec"`
}

type podTemplate struct {
	Spec podSpec `yaml:"spec"`
}

type podSpec struct {
	SecurityContext *podSecurityContext `yaml:"securityContext"`
	Containers      []container         `yaml:"containers"`
	InitContainers  []container         `yaml:"initContainers"`
}

type podSecurityContext struct {
	RunAsNonRoot   *bool           `yaml:"runAsNonRoot"`
	RunAsUser      *int64          `yaml:"runAsUser"`
	SeccompProfile *seccompProfile `yaml:"seccompProfile"`
}

type container struct {
	Name            string                   `yaml:"name"`
	Image           string                   `yaml:"image"`
	SecurityContext *containerSecurityContext `yaml:"securityContext"`
	Resources       *resources               `yaml:"resources"`
	ReadinessProbe  map[string]any           `yaml:"readinessProbe"`
	LivenessProbe   map[string]any           `yaml:"livenessProbe"`
}

type containerSecurityContext struct {
	RunAsNonRoot             *bool           `yaml:"runAsNonRoot"`
	RunAsUser                *int64          `yaml:"runAsUser"`
	Privileged               *bool           `yaml:"privileged"`
	AllowPrivilegeEscalation *bool           `yaml:"allowPrivilegeEscalation"`
	Capabilities             *capabilities   `yaml:"capabilities"`
	SeccompProfile           *seccompProfile `yaml:"seccompProfile"`
}

type capabilities struct {
	Drop []string `yaml:"drop"`
	Add  []string `yaml:"add"`
}

type seccompProfile struct {
	Type string `yaml:"type"`
}

type resources struct {
	Requests map[string]string `yaml:"requests"`
	Limits   map[string]string `yaml:"limits"`
}

// ScanPaths walks files or directories and evaluates all YAML manifests.
func ScanPaths(paths []string) (Summary, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Summary{}, fmt.Errorf("stat %q: %w", p, err)
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && path != p {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext == ".yaml" || ext == ".yml" {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Summary{}, err
		}
	}

	var sum Summary
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Summary{}, fmt.Errorf("read %q: %w", f, err)
		}
		fileSum, err := ScanBytes(f, data)
		if err != nil {
			return Summary{}, err
		}
		sum.FilesScanned++
		sum.WorkloadsScanned += fileSum.WorkloadsScanned
		sum.ContainersScanned += fileSum.ContainersScanned
		sum.Errors += fileSum.Errors
		sum.Warnings += fileSum.Warnings
		sum.Findings = append(sum.Findings, fileSum.Findings...)
	}
	return sum, nil
}

// ScanBytes parses a single or multi-document Kubernetes YAML manifest and runs all rules.
func ScanBytes(filename string, data []byte) (Summary, error) {
	var sum Summary
	dec := yaml.NewDecoder(bytes.NewReader(data))

	for {
		var m manifest
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Summary{}, fmt.Errorf("parse yaml %q: %w", filename, err)
		}
		ps, ok := extractPodSpec(&m)
		if !ok {
			continue
		}
		sum.WorkloadsScanned++
		workloadName := m.Metadata.Name
		if workloadName == "" {
			workloadName = "<unnamed>"
		}
		if m.Metadata.Namespace != "" {
			workloadName = m.Metadata.Namespace + "/" + workloadName
		}

		for _, c := range ps.InitContainers {
			sum.ContainersScanned++
			findings := checkContainer(filename, m.Kind, workloadName, ps.SecurityContext, c, true)
			addFindings(&sum, findings)
		}
		for _, c := range ps.Containers {
			sum.ContainersScanned++
			findings := checkContainer(filename, m.Kind, workloadName, ps.SecurityContext, c, false)
			addFindings(&sum, findings)
		}
	}
	return sum, nil
}

func addFindings(sum *Summary, findings []Finding) {
	for _, f := range findings {
		if f.Severity == SeverityError {
			sum.Errors++
		} else {
			sum.Warnings++
		}
		sum.Findings = append(sum.Findings, f)
	}
}

func extractPodSpec(m *manifest) (podSpec, bool) {
	switch m.Kind {
	case "Pod":
		return podSpec{
			SecurityContext: m.Spec.SecurityContext,
			Containers:      m.Spec.Containers,
			InitContainers:  m.Spec.InitContainers,
		}, true
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		if m.Spec.Template == nil {
			return podSpec{}, false
		}
		return m.Spec.Template.Spec, true
	case "CronJob":
		if m.Spec.JobTemplate == nil || m.Spec.JobTemplate.Spec.Template == nil {
			return podSpec{}, false
		}
		return m.Spec.JobTemplate.Spec.Template.Spec, true
	default:
		return podSpec{}, false
	}
}

func checkContainer(file, kind, workload string, podSC *podSecurityContext, c container, isInit bool) []Finding {
	var out []Finding
	add := func(id string, sev Severity, cat, msg, hint string) {
		out = append(out, Finding{
			RuleID:    id,
			Severity:  sev,
			Category:  cat,
			File:      file,
			Kind:      kind,
			Workload:  workload,
			Container: c.Name,
			Message:   msg,
			Hint:      hint,
		})
	}

	// SCC001: runAsNonRoot must be true and runAsUser must not be 0 (OpenShift restricted-v2)
	runAsNonRoot := false
	if podSC != nil && podSC.RunAsNonRoot != nil {
		runAsNonRoot = *podSC.RunAsNonRoot
	}
	if c.SecurityContext != nil && c.SecurityContext.RunAsNonRoot != nil {
		runAsNonRoot = *c.SecurityContext.RunAsNonRoot
	}
	runsAsZero := (podSC != nil && podSC.RunAsUser != nil && *podSC.RunAsUser == 0) ||
		(c.SecurityContext != nil && c.SecurityContext.RunAsUser != nil && *c.SecurityContext.RunAsUser == 0)
	if !runAsNonRoot || runsAsZero {
		add("SCC001", SeverityError, "OpenShift SCC",
			"container may run as root (missing runAsNonRoot: true or runAsUser == 0)",
			"Set securityContext.runAsNonRoot: true and avoid runAsUser: 0 to pass OpenShift restricted-v2 SCC.")
	}

	// SCC002: capabilities.drop must include ALL; only NET_BIND_SERVICE allowed in add
	droppedAll := false
	var badCaps []string
	if c.SecurityContext != nil && c.SecurityContext.Capabilities != nil {
		for _, capName := range c.SecurityContext.Capabilities.Drop {
			if strings.EqualFold(capName, "ALL") {
				droppedAll = true
			}
		}
		for _, capName := range c.SecurityContext.Capabilities.Add {
			if !strings.EqualFold(capName, "NET_BIND_SERVICE") {
				badCaps = append(badCaps, capName)
			}
		}
	}
	if !droppedAll || len(badCaps) > 0 {
		msg := "container does not drop ALL Linux capabilities"
		if len(badCaps) > 0 {
			msg = fmt.Sprintf("container adds disallowed capabilities under restricted-v2: %s", strings.Join(badCaps, ", "))
		}
		add("SCC002", SeverityError, "OpenShift SCC", msg,
			"Set securityContext.capabilities.drop: [ALL] (only NET_BIND_SERVICE is permitted in add).")
	}

	// SCC003: allowPrivilegeEscalation must be explicitly false and privileged != true
	priv := c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged
	allowEsc := true
	if c.SecurityContext != nil && c.SecurityContext.AllowPrivilegeEscalation != nil {
		allowEsc = *c.SecurityContext.AllowPrivilegeEscalation
	}
	if priv || allowEsc {
		add("SCC003", SeverityError, "OpenShift SCC",
			"privilege escalation is allowed or container is privileged",
			"Set securityContext.allowPrivilegeEscalation: false and remove privileged: true.")
	}

	// SCC004: seccompProfile should be RuntimeDefault or Localhost
	secType := ""
	if podSC != nil && podSC.SeccompProfile != nil {
		secType = podSC.SeccompProfile.Type
	}
	if c.SecurityContext != nil && c.SecurityContext.SeccompProfile != nil && c.SecurityContext.SeccompProfile.Type != "" {
		secType = c.SecurityContext.SeccompProfile.Type
	}
	if secType != "RuntimeDefault" && secType != "Localhost" {
		add("SCC004", SeverityWarn, "OpenShift SCC",
			"missing seccompProfile.type (RuntimeDefault or Localhost)",
			"Set securityContext.seccompProfile.type: RuntimeDefault for PSA restricted and OpenShift restricted-v2.")
	}

	// REL001: memory and cpu requests/limits should be set to avoid BestEffort OOMKills
	hasMemReq := c.Resources != nil && c.Resources.Requests["memory"] != ""
	hasMemLim := c.Resources != nil && c.Resources.Limits["memory"] != ""
	hasCPUReq := c.Resources != nil && c.Resources.Requests["cpu"] != ""
	if !hasMemReq || !hasMemLim || !hasCPUReq {
		add("REL001", SeverityError, "Reliability",
			"missing resource requests/limits (cpu request, memory request, or memory limit)",
			"Define resources.requests (cpu, memory) and resources.limits.memory to prevent BestEffort eviction and unexpected OOMKilled (Exit 137).")
	}

	// REL002 & REL003: readiness and liveness probes (skip for initContainers and batch Jobs)
	isBatch := kind == "Job" || kind == "CronJob"
	if !isInit && !isBatch {
		if len(c.ReadinessProbe) == 0 {
			add("REL002", SeverityWarn, "Reliability",
				"missing readinessProbe",
				"Add a readinessProbe so kubelet removes unhealthy pods from Service Endpoints before routing traffic.")
		}
		if len(c.LivenessProbe) == 0 {
			add("REL003", SeverityWarn, "Reliability",
				"missing livenessProbe",
				"Add a livenessProbe (and startupProbe for slow boots) so deadlocked containers restart automatically.")
		}
	}

	// REL004: disallow mutable :latest or untagged images
	if isMutableImage(c.Image) {
		add("REL004", SeverityWarn, "Reliability",
			fmt.Sprintf("image %q uses a mutable tag (:latest or untagged)", c.Image),
			"Pin an immutable version tag or digest (@sha256:...) for reproducible rollouts.")
	}

	return out
}

func isMutableImage(img string) bool {
	if img == "" {
		return true
	}
	if strings.Contains(img, "@sha256:") {
		return false
	}
	// Strip registry port if present (e.g., localhost:5000/app:1.0)
	lastSlash := strings.LastIndex(img, "/")
	tail := img
	if lastSlash >= 0 {
		tail = img[lastSlash+1:]
	}
	colon := strings.LastIndex(tail, ":")
	if colon < 0 {
		return true
	}
	tag := tail[colon+1:]
	return tag == "" || strings.EqualFold(tag, "latest")
}
