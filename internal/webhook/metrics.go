package webhook

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
)

var latencyBuckets = []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1}

// Metrics collects thread-safe admission and TLS metrics rendered in Prometheus text exposition format.
type Metrics struct {
	mu               sync.Mutex
	requestsByKey    map[string]uint64
	violationsByKey  map[string]uint64
	durationCounts   []uint64
	durationTotal    uint64
	durationSumSecs  float64
	certReloads      atomic.Uint64
	certExpiryUnix   atomic.Int64
}

// NewMetrics initializes a Prometheus-compatible metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		requestsByKey:   make(map[string]uint64),
		violationsByKey: make(map[string]uint64),
		durationCounts:  make([]uint64, len(latencyBuckets)),
	}
}

// ObserveRequest records a completed AdmissionReview evaluation.
func (m *Metrics) ObserveRequest(decision, kind string, durationSec float64) {
	key := fmt.Sprintf(`decision=%q,kind=%q`, decision, kind)
	m.mu.Lock()
	defer m.mu.Unlock()

	m.requestsByKey[key]++
	m.durationTotal++
	m.durationSumSecs += durationSec
	for i, bound := range latencyBuckets {
		if durationSec <= bound {
			m.durationCounts[i]++
		}
	}
}

// ObserveViolation increments violation counts for a specific rule and severity.
func (m *Metrics) ObserveViolation(ruleID, severity string) {
	key := fmt.Sprintf(`rule_id=%q,severity=%q`, ruleID, severity)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.violationsByKey[key]++
}

// RecordCertReload updates TLS reload counter and leaf certificate expiry timestamp.
func (m *Metrics) RecordCertReload(expiryUnix int64) {
	m.certReloads.Add(1)
	m.certExpiryUnix.Store(expiryUnix)
}

// WritePrometheus writes all metrics in Prometheus 0.0.4 exposition format.
func (m *Metrics) WritePrometheus(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()

	fmt.Fprintln(w, "# HELP k8s_preflight_admission_requests_total Total AdmissionReview requests processed by decision and kind.")
	fmt.Fprintln(w, "# TYPE k8s_preflight_admission_requests_total counter")
	for _, k := range sortedKeys(m.requestsByKey) {
		fmt.Fprintf(w, "k8s_preflight_admission_requests_total{%s} %d\n", k, m.requestsByKey[k])
	}

	fmt.Fprintln(w, "# HELP k8s_preflight_rule_violations_total Total rule violations observed during admission.")
	fmt.Fprintln(w, "# TYPE k8s_preflight_rule_violations_total counter")
	for _, k := range sortedKeys(m.violationsByKey) {
		fmt.Fprintf(w, "k8s_preflight_rule_violations_total{%s} %d\n", k, m.violationsByKey[k])
	}

	fmt.Fprintln(w, "# HELP k8s_preflight_admission_duration_seconds AdmissionReview evaluation latency in seconds.")
	fmt.Fprintln(w, "# TYPE k8s_preflight_admission_duration_seconds histogram")
	for i, bound := range latencyBuckets {
		fmt.Fprintf(w, "k8s_preflight_admission_duration_seconds_bucket{le=\"%g\"} %d\n", bound, m.durationCounts[i])
	}
	fmt.Fprintf(w, "k8s_preflight_admission_duration_seconds_bucket{le=\"+Inf\"} %d\n", m.durationTotal)
	fmt.Fprintf(w, "k8s_preflight_admission_duration_seconds_sum %.6f\n", m.durationSumSecs)
	fmt.Fprintf(w, "k8s_preflight_admission_duration_seconds_count %d\n", m.durationTotal)

	fmt.Fprintln(w, "# HELP k8s_preflight_tls_cert_reloads_total Total successful TLS certificate reloads.")
	fmt.Fprintln(w, "# TYPE k8s_preflight_tls_cert_reloads_total counter")
	fmt.Fprintf(w, "k8s_preflight_tls_cert_reloads_total %d\n", m.certReloads.Load())

	fmt.Fprintln(w, "# HELP k8s_preflight_tls_cert_expiry_timestamp_seconds Unix timestamp when the active TLS leaf certificate expires.")
	fmt.Fprintln(w, "# TYPE k8s_preflight_tls_cert_expiry_timestamp_seconds gauge")
	fmt.Fprintf(w, "k8s_preflight_tls_cert_expiry_timestamp_seconds %d\n", m.certExpiryUnix.Load())
}

func sortedKeys(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
