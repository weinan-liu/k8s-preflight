package webhook

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const goodPodJSON = `{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {"name": "good-pod", "namespace": "app"},
  "spec": {
    "automountServiceAccountToken": false,
    "securityContext": {"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{
      "name": "api",
      "image": "ghcr.io/example/api:1.2.3",
      "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}},
      "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"memory": "256Mi"}},
      "readinessProbe": {"httpGet": {"path": "/readyz", "port": 8080}},
      "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}}
    }]
  }
}`

const warnOnlyPodJSON = `{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {"name": "warn-pod", "namespace": "app"},
  "spec": {
    "automountServiceAccountToken": false,
    "securityContext": {"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{
      "name": "api",
      "image": "ghcr.io/example/api:latest",
      "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}},
      "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"memory": "256Mi"}},
      "readinessProbe": {"httpGet": {"path": "/readyz", "port": 8080}},
      "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}}
    }]
  }
}`

const badPodJSON = `{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {"name": "bad-pod", "namespace": "app"},
  "spec": {
    "containers": [{
      "name": "app",
      "image": "nginx:latest",
      "securityContext": {"privileged": true}
    }]
  }
}`

func silentLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func makeReview(uid, ns, name, kind, op, rawObj string) []byte {
	rev := AdmissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: &AdmissionRequest{
			UID:       uid,
			Namespace: ns,
			Name:      name,
			Kind:      GroupVersionKind{Kind: kind},
			Operation: op,
			Object:    json.RawMessage(rawObj),
		},
	}
	b, _ := json.Marshal(rev)
	return b
}

func postReview(t *testing.T, h http.Handler, payload []byte) (*httptest.ResponseRecorder, AdmissionReview) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out AdmissionReview
	if rr.Code == http.StatusOK {
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode AdmissionReview response: %v", err)
		}
	}
	return rr, out
}

func TestWebhook_AllowDenyWarningsAuditAndExempt(t *testing.T) {
	metrics := NewMetrics()
	h := NewHandler(Config{
		ExemptNamespaces: []string{"kube-system"},
		Logger:           silentLogger(),
		Metrics:          metrics,
	})

	// 1. Good workload -> Allowed, 0 warnings
	rr, rev := postReview(t, h, makeReview("u-good", "app", "good-pod", "Pod", "CREATE", goodPodJSON))
	if rr.Code != http.StatusOK || !rev.Response.Allowed || len(rev.Response.Warnings) != 0 {
		t.Fatalf("expected clean allow, got code=%d resp=%+v", rr.Code, rev.Response)
	}

	// 2. Warning-only workload -> Allowed WITH native K8s Warnings
	rr, rev = postReview(t, h, makeReview("u-warn", "app", "warn-pod", "Pod", "CREATE", warnOnlyPodJSON))
	if rr.Code != http.StatusOK || !rev.Response.Allowed || len(rev.Response.Warnings) == 0 {
		t.Fatalf("expected allow with warnings, got code=%d resp=%+v", rr.Code, rev.Response)
	}

	// 3. Bad workload -> Denied with rule IDs
	rr, rev = postReview(t, h, makeReview("u-bad", "app", "bad-pod", "Pod", "CREATE", badPodJSON))
	if rr.Code != http.StatusOK || rev.Response.Allowed || rev.Response.Status == nil {
		t.Fatalf("expected deny, got code=%d resp=%+v", rr.Code, rev.Response)
	}
	if !strings.Contains(rev.Response.Status.Message, "SCC001") || !strings.Contains(rev.Response.Status.Message, "REL001") {
		t.Fatalf("expected SCC001 & REL001 in deny message, got: %s", rev.Response.Status.Message)
	}

	// 4. Bad workload in exempt kube-system -> Allowed (prevents control-plane deadlock)
	rr, rev = postReview(t, h, makeReview("u-exempt", "kube-system", "bad-pod", "Pod", "CREATE", badPodJSON))
	if rr.Code != http.StatusOK || !rev.Response.Allowed {
		t.Fatalf("expected exempt allow in kube-system, got resp=%+v", rev.Response)
	}

	// 5. Audit-only mode -> Allows bad workload while surfacing warnings
	auditHandler := NewHandler(Config{AuditOnly: true, Logger: silentLogger(), Metrics: metrics})
	rr, rev = postReview(t, auditHandler, makeReview("u-audit", "app", "bad-pod", "Pod", "CREATE", badPodJSON))
	if rr.Code != http.StatusOK || !rev.Response.Allowed || len(rev.Response.Warnings) == 0 {
		t.Fatalf("expected audit allow with warnings, got resp=%+v", rev.Response)
	}

	// 6. Prometheus metrics export contains expected counters and histogram
	var buf bytes.Buffer
	metrics.WritePrometheus(&buf)
	out := buf.String()
	for _, want := range []string{
		`k8s_preflight_admission_requests_total{decision="allow",kind="Pod"} 2`,
		`k8s_preflight_admission_requests_total{decision="deny",kind="Pod"} 1`,
		`k8s_preflight_admission_requests_total{decision="audit_allow",kind="Pod"} 1`,
		`k8s_preflight_admission_duration_seconds_count 5`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prometheus output missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestWebhook_RejectsOversizedBodyAndWrongContentType(t *testing.T) {
	h := NewHandler(Config{Logger: silentLogger()})

	req := httptest.NewRequest(http.MethodPost, "/validate", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", rr.Code)
	}

	huge := bytes.Repeat([]byte("a"), maxAdmissionBodyBytes+1024)
	req = httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(huge))
	req.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rr.Code)
	}
}

func TestWebhook_ConcurrentRequestsRaceFree(t *testing.T) {
	h := NewHandler(Config{Logger: silentLogger(), Metrics: NewMetrics()})
	payloads := [][]byte{
		makeReview("c-1", "app", "good-pod", "Pod", "CREATE", goodPodJSON),
		makeReview("c-2", "app", "bad-pod", "Pod", "CREATE", badPodJSON),
	}

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(payloads[(id+i)%2]))
				req.Header.Set("Content-Type", "application/json")
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK {
					t.Errorf("unexpected HTTP status: %d", rr.Code)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestCertReloader_HotSwapsCertificateWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	writeSelfSigned(t, certPath, keyPath, 1)
	metrics := NewMetrics()
	reloader, err := NewCertReloader(certPath, keyPath, metrics, silentLogger())
	if err != nil {
		t.Fatalf("initial cert load failed: %v", err)
	}

	c1, err := reloader.GetCertificate(nil)
	if err != nil || c1.Leaf == nil || c1.Leaf.SerialNumber.Int64() != 1 {
		t.Fatalf("expected initial serial 1, got %+v err=%v", c1, err)
	}

	// Rotate certificate with a newer mtime and serial 2
	future := time.Now().Add(2 * time.Second)
	writeSelfSigned(t, certPath, keyPath, 2)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	if err := reloader.reload(false); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	c2, err := reloader.GetCertificate(nil)
	if err != nil || c2.Leaf == nil || c2.Leaf.SerialNumber.Int64() != 2 {
		t.Fatalf("expected rotated serial 2, got %+v err=%v", c2, err)
	}
	if metrics.certReloads.Load() != 2 {
		t.Fatalf("expected 2 cert reload metrics, got %d", metrics.certReloads.Load())
	}
}

func TestCertReloader_LiveTLSServerRotatesLeafCert(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	writeSelfSigned(t, certPath, keyPath, 101)
	reloader, err := NewCertReloader(certPath, keyPath, NewMetrics(), silentLogger())
	if err != nil {
		t.Fatalf("init reloader: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.GetCertificate,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	url := "https://" + ln.Addr().String()
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		},
	}

	resp1, err := client.Get(url)
	if err != nil {
		t.Fatalf("first TLS request failed: %v", err)
	}
	_ = resp1.Body.Close()
	if len(resp1.TLS.PeerCertificates) == 0 || resp1.TLS.PeerCertificates[0].SerialNumber.Int64() != 101 {
		t.Fatalf("expected initial TLS peer serial 101, got %v", resp1.TLS.PeerCertificates[0].SerialNumber)
	}

	// Rotate certificate on disk and reload without restarting the TLS listener
	future := time.Now().Add(2 * time.Second)
	writeSelfSigned(t, certPath, keyPath, 202)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)
	if err := reloader.reload(false); err != nil {
		t.Fatalf("cert reload failed: %v", err)
	}

	resp2, err := client.Get(url)
	if err != nil {
		t.Fatalf("second TLS request after rotation failed: %v", err)
	}
	_ = resp2.Body.Close()
	if len(resp2.TLS.PeerCertificates) == 0 || resp2.TLS.PeerCertificates[0].SerialNumber.Int64() != 202 {
		t.Fatalf("expected rotated TLS peer serial 202, got %v", resp2.TLS.PeerCertificates[0].SerialNumber)
	}
}

func TestWebhook_DryRunIsolatedInMetrics(t *testing.T) {
	metrics := NewMetrics()
	h := NewHandler(Config{Logger: silentLogger(), Metrics: metrics})
	dryRun := true
	rev := AdmissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: &AdmissionRequest{
			UID:       "u-dry",
			Namespace: "app",
			Name:      "bad-pod",
			Kind:      GroupVersionKind{Kind: "Pod"},
			Operation: "CREATE",
			DryRun:    &dryRun,
			Object:    json.RawMessage(badPodJSON),
		},
	}
	payload, _ := json.Marshal(rev)
	rr, out := postReview(t, h, payload)
	if rr.Code != http.StatusOK || out.Response.Allowed {
		t.Fatalf("expected dry-run bad pod to be denied in response, got code=%d resp=%+v", rr.Code, out.Response)
	}
	var buf bytes.Buffer
	metrics.WritePrometheus(&buf)
	if !strings.Contains(buf.String(), `k8s_preflight_admission_requests_total{decision="dry_run_deny",kind="Pod"} 1`) {
		t.Fatalf("expected dry_run_deny metric label, got:\n%s", buf.String())
	}
}

func writeSelfSigned(t *testing.T, certPath, keyPath string, serial int64) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "k8s-preflight.test.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkWebhookHandler_GoodPod(b *testing.B) {
	h := NewHandler(Config{Logger: silentLogger(), Metrics: NewMetrics()})
	payload := makeReview("bench-1", "app", "good-pod", "Pod", "CREATE", goodPodJSON)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			b.Fatalf("status=%d", rr.Code)
		}
	}
}

func FuzzWebhookHandler(f *testing.F) {
	f.Add(makeReview("f-1", "app", "good-pod", "Pod", "CREATE", goodPodJSON))
	f.Add(makeReview("f-2", "app", "bad-pod", "Pod", "CREATE", badPodJSON))
	f.Add([]byte(`{"request":{"uid":"1","object":{}}}`))
	f.Add([]byte(`{not-json`))
	h := NewHandler(Config{Logger: silentLogger(), Metrics: NewMetrics()})
	f.Fuzz(func(t *testing.T, data []byte) {
		req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	})
}
