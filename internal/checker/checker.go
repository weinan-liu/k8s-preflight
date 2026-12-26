package checker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Severity indicates how strongly a finding should gate CI or admission control.
type Severity string

const (
	SeverityError Severity = "ERROR"
	SeverityWarn  Severity = "WARN"
)

// Finding represents a single rule violation on a Kubernetes resource or container.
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

// Summary holds aggregate scan metrics across one or more Kubernetes manifests.
type Summary struct {
	FilesScanned      int       `json:"files_scanned"`
	ResourcesScanned  int       `json:"resources_scanned"`
	WorkloadsScanned  int       `json:"workloads_scanned"`
	ContainersScanned int       `json:"containers_scanned"`
	Errors            int       `json:"errors"`
	Warnings          int       `json:"warnings"`
	Findings          []Finding `json:"findings"`
}

// Options configures scanning and admission evaluation behavior.
type Options struct {
	Strict bool
}

// RuleMetadata documents each static and admission rule (used in SARIF & docs).
type RuleMetadata struct {
	ID       string
	Category string
	Severity Severity
	Short    string
	Help     string
}

// Catalog lists all 14 built-in rules across OpenShift SCC, Reliability, and Secrets Hygiene.
var Catalog = []RuleMetadata{
	{ID: "SCC001", Category: "OpenShift SCC", Severity: SeverityError, Short: "Container must run as non-root (runAsNonRoot: true, runAsUser != 0)", Help: "Set securityContext.runAsNonRoot: true and avoid runAsUser: 0 to pass OpenShift restricted-v2 SCC and PSA restricted."},
	{ID: "SCC002", Category: "OpenShift SCC", Severity: SeverityError, Short: "Container must drop ALL Linux capabilities", Help: "Set securityContext.capabilities.drop: [ALL]; only NET_BIND_SERVICE is permitted in capabilities.add."},
	{ID: "SCC003", Category: "OpenShift SCC", Severity: SeverityError, Short: "Privilege escalation and privileged containers are forbidden", Help: "Set securityContext.allowPrivilegeEscalation: false and remove privileged: true."},
	{ID: "SCC004", Category: "OpenShift SCC", Severity: SeverityWarn, Short: "Seccomp profile should be RuntimeDefault or Localhost", Help: "Set securityContext.seccompProfile.type: RuntimeDefault for PSA restricted and OpenShift restricted-v2."},
	{ID: "REL001", Category: "Reliability", Severity: SeverityError, Short: "CPU/memory requests and memory limit must be defined", Help: "Define resources.requests (cpu, memory) and resources.limits.memory to prevent BestEffort eviction and unexpected OOMKilled (Exit 137)."},
	{ID: "REL002", Category: "Reliability", Severity: SeverityWarn, Short: "Long-running workloads should define a readinessProbe", Help: "Add a readinessProbe so kubelet removes unhealthy pods from Service Endpoints before routing traffic."},
	{ID: "REL003", Category: "Reliability", Severity: SeverityWarn, Short: "Long-running workloads should define a livenessProbe", Help: "Add a livenessProbe (and startupProbe for slow boots) so deadlocked containers restart automatically."},
	{ID: "REL004", Category: "Reliability", Severity: SeverityWarn, Short: "Container images should use immutable tags or digests", Help: "Pin a semantic version tag or immutable digest (@sha256:...) instead of :latest or untagged images."},
	{ID: "SEC001", Category: "Secrets Hygiene", Severity: SeverityError, Short: "Unencrypted Kubernetes Secret committed or submitted directly", Help: "Encrypt Secrets with SOPS+Age before Git commit, or materialize them via External Secrets Operator (ESO) with Workload Identity."},
	{ID: "SEC002", Category: "Secrets Hygiene", Severity: SeverityError, Short: "Hardcoded sensitive literal in container environment variable", Help: "Remove literal secrets from env[].value and mount rotated credentials via read-only tmpfs volumes."},
	{ID: "SEC003", Category: "Secrets Hygiene", Severity: SeverityWarn, Short: "Secret injected via environment variable instead of volume mount", Help: "Mount Secrets as read-only tmpfs volumes (0400) rather than env/envFrom to prevent leaks in crash dumps and /proc/environ."},
	{ID: "SEC004", Category: "Secrets Hygiene", Severity: SeverityError, Short: "Overly broad RBAC permissions on secrets", Help: "Avoid list/watch/* verbs on secrets; grant get restricted by explicit resourceNames in namespace-scoped Roles."},
	{ID: "SEC005", Category: "Secrets Hygiene", Severity: SeverityWarn, Short: "Default ServiceAccount token auto-mounted in Pod", Help: "Set spec.automountServiceAccountToken: false unless the workload explicitly calls the Kubernetes API."},
	{ID: "SEC006", Category: "Secrets Hygiene", Severity: SeverityWarn, Short: "ExternalSecret refreshInterval missing or exceeds 24h", Help: "Set spec.refreshInterval to 24h or less (e.g., 1h) so rotated credentials propagate promptly."},
}

var (
	sensitiveEnvRe = regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|database[_-]?url|db[_-]?pass|dsn|credential)`)
	sopsEncRe      = regexp.MustCompile(`^ENC\[[A-Za-z0-9_]+,`)
	durationRe     = regexp.MustCompile(`^(\d+)([smhd])$`)
)

type manifest struct {
	APIVersion string            `yaml:"apiVersion" json:"apiVersion"`
	Kind       string            `yaml:"kind" json:"kind"`
	Type       string            `yaml:"type" json:"type"`
	Metadata   metadata          `yaml:"metadata" json:"metadata"`
	Data       map[string]string `yaml:"data" json:"data"`
	StringData map[string]string `yaml:"stringData" json:"stringData"`
	Sops       map[string]any    `yaml:"sops" json:"sops"`
	Rules      []rbacRule        `yaml:"rules" json:"rules"`
	Spec       anySpec           `yaml:"spec" json:"spec"`
}

type metadata struct {
	Name        string            `yaml:"name" json:"name"`
	Namespace   string            `yaml:"namespace" json:"namespace"`
	Labels      map[string]string `yaml:"labels" json:"labels"`
	Annotations map[string]string `yaml:"annotations" json:"annotations"`
}

type rbacRule struct {
	APIGroups     []string `yaml:"apiGroups" json:"apiGroups"`
	Resources     []string `yaml:"resources" json:"resources"`
	ResourceNames []string `yaml:"resourceNames" json:"resourceNames"`
	Verbs         []string `yaml:"verbs" json:"verbs"`
}

type anySpec struct {
	// Pod fields
	AutomountServiceAccountToken *bool               `yaml:"automountServiceAccountToken" json:"automountServiceAccountToken"`
	SecurityContext              *podSecurityContext `yaml:"securityContext" json:"securityContext"`
	Containers                   []container         `yaml:"containers" json:"containers"`
	InitContainers               []container         `yaml:"initContainers" json:"initContainers"`

	// Deployment / StatefulSet / DaemonSet / Job / ReplicaSet
	Template *podTemplate `yaml:"template" json:"template"`

	// CronJob
	JobTemplate *jobTemplate `yaml:"jobTemplate" json:"jobTemplate"`

	// ExternalSecret
	RefreshInterval string `yaml:"refreshInterval" json:"refreshInterval"`
}

type jobTemplate struct {
	Spec struct {
		Template *podTemplate `yaml:"template" json:"template"`
	} `yaml:"spec" json:"spec"`
}

type podTemplate struct {
	Spec podSpec `yaml:"spec" json:"spec"`
}

type podSpec struct {
	AutomountServiceAccountToken *bool               `yaml:"automountServiceAccountToken" json:"automountServiceAccountToken"`
	SecurityContext              *podSecurityContext `yaml:"securityContext" json:"securityContext"`
	Containers                   []container         `yaml:"containers" json:"containers"`
	InitContainers               []container         `yaml:"initContainers" json:"initContainers"`
}

type podSecurityContext struct {
	RunAsNonRoot   *bool           `yaml:"runAsNonRoot" json:"runAsNonRoot"`
	RunAsUser      *int64          `yaml:"runAsUser" json:"runAsUser"`
	SeccompProfile *seccompProfile `yaml:"seccompProfile" json:"seccompProfile"`
}

type container struct {
	Name            string                    `yaml:"name" json:"name"`
	Image           string                    `yaml:"image" json:"image"`
	SecurityContext *containerSecurityContext `yaml:"securityContext" json:"securityContext"`
	Resources       *resources                `yaml:"resources" json:"resources"`
	ReadinessProbe  map[string]any            `yaml:"readinessProbe" json:"readinessProbe"`
	LivenessProbe   map[string]any            `yaml:"livenessProbe" json:"livenessProbe"`
	Env             []envVar                  `yaml:"env" json:"env"`
	EnvFrom         []envFromSource           `yaml:"envFrom" json:"envFrom"`
}

type envVar struct {
	Name      string        `yaml:"name" json:"name"`
	Value     string        `yaml:"value" json:"value"`
	ValueFrom *envValueFrom `yaml:"valueFrom" json:"valueFrom"`
}

type envValueFrom struct {
	SecretKeyRef *secretRef `yaml:"secretKeyRef" json:"secretKeyRef"`
}

type envFromSource struct {
	SecretRef *secretRef `yaml:"secretRef" json:"secretRef"`
}

type secretRef struct {
	Name string `yaml:"name" json:"name"`
	Key  string `yaml:"key" json:"key"`
}

type containerSecurityContext struct {
	RunAsNonRoot             *bool           `yaml:"runAsNonRoot" json:"runAsNonRoot"`
	RunAsUser                *int64          `yaml:"runAsUser" json:"runAsUser"`
	Privileged               *bool           `yaml:"privileged" json:"privileged"`
	AllowPrivilegeEscalation *bool           `yaml:"allowPrivilegeEscalation" json:"allowPrivilegeEscalation"`
	Capabilities             *capabilities   `yaml:"capabilities" json:"capabilities"`
	SeccompProfile           *seccompProfile `yaml:"seccompProfile" json:"seccompProfile"`
}

type capabilities struct {
	Drop []string `yaml:"drop" json:"drop"`
	Add  []string `yaml:"add" json:"add"`
}

type seccompProfile struct {
	Type string `yaml:"type" json:"type"`
}

type resources struct {
	Requests map[string]string `yaml:"requests" json:"requests"`
	Limits   map[string]string `yaml:"limits" json:"limits"`
}

// ScanPaths walks files or directories and evaluates all Kubernetes YAML manifests.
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
		sum.ResourcesScanned += fileSum.ResourcesScanned
		sum.WorkloadsScanned += fileSum.WorkloadsScanned
		sum.ContainersScanned += fileSum.ContainersScanned
		sum.Errors += fileSum.Errors
		sum.Warnings += fileSum.Warnings
		sum.Findings = append(sum.Findings, fileSum.Findings...)
	}
	return sum, nil
}

// ScanBytes parses a single or multi-document Kubernetes YAML or JSON manifest
// and evaluates all OpenShift SCC, Reliability, and Secrets Hygiene rules.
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
			return Summary{}, fmt.Errorf("parse manifest %q: %w", filename, err)
		}
		if m.Kind == "" {
			continue
		}
		evaluateManifest(filename, &m, &sum)
	}
	return sum, nil
}

func evaluateManifest(filename string, m *manifest, sum *Summary) {
	resName := resourceLabel(m)

	switch m.Kind {
	case "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob":
		ps, ok := extractPodSpec(m)
		if !ok {
			return
		}
		sum.ResourcesScanned++
		sum.WorkloadsScanned++

		// SEC005: automountServiceAccountToken should be explicitly false unless API access is required
		allowSAToken := m.Metadata.Annotations["k8s-preflight.dev/allow-sa-token"] == "true"
		if !allowSAToken && (ps.AutomountServiceAccountToken == nil || *ps.AutomountServiceAccountToken) {
			addFindings(sum, []Finding{{
				RuleID:    "SEC005",
				Severity:  SeverityWarn,
				Category:  "Secrets Hygiene",
				File:      filename,
				Kind:      m.Kind,
				Workload:  resName,
				Container: "pod-spec",
				Message:   "ServiceAccount token is auto-mounted into the Pod by default",
				Hint:      "Set spec.automountServiceAccountToken: false (or annotate k8s-preflight.dev/allow-sa-token: \"true\" for controllers that call the K8s API).",
			}})
		}

		for _, c := range ps.InitContainers {
			sum.ContainersScanned++
			addFindings(sum, checkContainer(filename, m.Kind, resName, ps.SecurityContext, c, true))
		}
		for _, c := range ps.Containers {
			sum.ContainersScanned++
			addFindings(sum, checkContainer(filename, m.Kind, resName, ps.SecurityContext, c, false))
		}

	case "Secret":
		sum.ResourcesScanned++
		addFindings(sum, checkSecret(filename, resName, m))

	case "Role", "ClusterRole":
		sum.ResourcesScanned++
		addFindings(sum, checkRBAC(filename, resName, m))

	case "ExternalSecret":
		sum.ResourcesScanned++
		addFindings(sum, checkExternalSecret(filename, resName, m))
	}
}

func resourceLabel(m *manifest) string {
	name := m.Metadata.Name
	if name == "" {
		name = "<unnamed>"
	}
	if m.Metadata.Namespace != "" {
		return m.Metadata.Namespace + "/" + name
	}
	return name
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
			AutomountServiceAccountToken: m.Spec.AutomountServiceAccountToken,
			SecurityContext:              m.Spec.SecurityContext,
			Containers:                   m.Spec.Containers,
			InitContainers:               m.Spec.InitContainers,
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
	cName := c.Name
	if cName == "" {
		cName = "<unnamed>"
	}
	add := func(id string, sev Severity, cat, msg, hint string) {
		out = append(out, Finding{
			RuleID:    id,
			Severity:  sev,
			Category:  cat,
			File:      file,
			Kind:      kind,
			Workload:  workload,
			Container: cName,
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

	// SEC002 & SEC003: hardcoded sensitive env literals & secret exposure via env/envFrom
	for _, ev := range c.Env {
		if ev.Value != "" && sensitiveEnvRe.MatchString(ev.Name) && !isPlaceholder(ev.Value) {
			add("SEC002", SeverityError, "Secrets Hygiene",
				fmt.Sprintf("hardcoded sensitive value in env %q", ev.Name),
				"Remove literal secrets from manifests; inject rotated credentials via External Secrets Operator and tmpfs volume mounts.")
		}
		if ev.ValueFrom != nil && ev.ValueFrom.SecretKeyRef != nil {
			add("SEC003", SeverityWarn, "Secrets Hygiene",
				fmt.Sprintf("Secret %q injected as env var %q (leaks in crash dumps and /proc/environ)", ev.ValueFrom.SecretKeyRef.Name, ev.Name),
				"Mount Secrets as read-only tmpfs volumes (0400) instead of environment variables.")
		}
	}
	for _, ef := range c.EnvFrom {
		if ef.SecretRef != nil {
			add("SEC003", SeverityWarn, "Secrets Hygiene",
				fmt.Sprintf("entire Secret %q injected via envFrom", ef.SecretRef.Name),
				"Mount only required keys as read-only tmpfs volumes instead of envFrom.secretRef.")
		}
	}

	return out
}

func checkSecret(file, resName string, m *manifest) []Finding {
	// Skip cluster-managed or SOPS-encrypted secrets
	if m.Type == "kubernetes.io/service-account-token" || m.Type == "kubernetes.io/tls" {
		return nil
	}
	if m.Metadata.Labels["app.kubernetes.io/managed-by"] == "external-secrets" ||
		m.Metadata.Annotations["k8s-preflight.dev/allow-secret"] == "true" {
		return nil
	}
	if len(m.Sops) > 0 {
		return nil
	}

	var out []Finding
	for k, v := range m.Data {
		if v == "" || sopsEncRe.MatchString(v) {
			continue
		}
		out = append(out, Finding{
			RuleID:    "SEC001",
			Severity:  SeverityError,
			Category:  "Secrets Hygiene",
			File:      file,
			Kind:      "Secret",
			Workload:  resName,
			Container: "data." + k,
			Message:   fmt.Sprintf("unencrypted Kubernetes Secret data key %q (base64 is encoding, not encryption)", k),
			Hint:      "Encrypt with SOPS+Age before committing to Git, or materialize via External Secrets Operator.",
		})
	}
	for k, v := range m.StringData {
		if v == "" || sopsEncRe.MatchString(v) {
			continue
		}
		out = append(out, Finding{
			RuleID:    "SEC001",
			Severity:  SeverityError,
			Category:  "Secrets Hygiene",
			File:      file,
			Kind:      "Secret",
			Workload:  resName,
			Container: "stringData." + k,
			Message:   fmt.Sprintf("unencrypted Kubernetes Secret stringData key %q", k),
			Hint:      "Encrypt with SOPS+Age before committing to Git, or materialize via External Secrets Operator.",
		})
	}
	return out
}

func checkRBAC(file, resName string, m *manifest) []Finding {
	var out []Finding
	for _, r := range m.Rules {
		targetsSecrets := false
		for _, res := range r.Resources {
			if res == "secrets" || res == "*" {
				targetsSecrets = true
				break
			}
		}
		if !targetsSecrets {
			continue
		}
		broad := false
		for _, v := range r.Verbs {
			if v == "list" || v == "watch" || v == "*" {
				broad = true
				break
			}
		}
		if broad && len(r.ResourceNames) == 0 {
			out = append(out, Finding{
				RuleID:    "SEC004",
				Severity:  SeverityError,
				Category:  "Secrets Hygiene",
				File:      file,
				Kind:      m.Kind,
				Workload:  resName,
				Container: "rules.secrets",
				Message:   fmt.Sprintf("overly broad RBAC access on secrets (verbs=%v, unscoped resourceNames)", r.Verbs),
				Hint:      "Avoid list/watch/* on secrets; restrict to get with explicit resourceNames in a namespace-scoped Role.",
			})
		}
	}
	return out
}

func checkExternalSecret(file, resName string, m *manifest) []Finding {
	if m.Spec.RefreshInterval == "" {
		return []Finding{{
			RuleID:    "SEC006",
			Severity:  SeverityWarn,
			Category:  "Secrets Hygiene",
			File:      file,
			Kind:      "ExternalSecret",
			Workload:  resName,
			Container: "spec.refreshInterval",
			Message:   "ExternalSecret does not set spec.refreshInterval",
			Hint:      "Set spec.refreshInterval (e.g., 1h) so rotated cloud/Vault secrets propagate automatically.",
		}}
	}
	d, ok := parseSimpleDuration(m.Spec.RefreshInterval)
	if ok && d > 24*time.Hour {
		return []Finding{{
			RuleID:    "SEC006",
			Severity:  SeverityWarn,
			Category:  "Secrets Hygiene",
			File:      file,
			Kind:      "ExternalSecret",
			Workload:  resName,
			Container: "spec.refreshInterval",
			Message:   fmt.Sprintf("ExternalSecret refreshInterval %q exceeds 24h", m.Spec.RefreshInterval),
			Hint:      "Use a refreshInterval <= 24h (1h recommended) to limit blast radius after credential rotation.",
		}}
	}
	return nil
}

func parseSimpleDuration(raw string) (time.Duration, bool) {
	if d, err := time.ParseDuration(raw); err == nil {
		return d, true
	}
	m := durationRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 3 || m[2] != "d" {
		return 0, false
	}
	var days int
	fmt.Sscanf(m[1], "%d", &days)
	return time.Duration(days) * 24 * time.Hour, true
}

func isPlaceholder(val string) bool {
	v := strings.TrimSpace(val)
	return strings.HasPrefix(v, "$(") ||
		strings.HasPrefix(v, "${") ||
		strings.HasPrefix(v, "ENC[") ||
		strings.EqualFold(v, "changeme")
}

func isMutableImage(img string) bool {
	if img == "" {
		return true
	}
	if strings.Contains(img, "@sha256:") {
		return false
	}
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
