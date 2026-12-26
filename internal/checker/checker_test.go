package checker

import (
	"testing"
)

func TestScanBytes_GoodOpenShiftReadyWorkload(t *testing.T) {
	manifest := []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-api
  namespace: prod
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: ghcr.io/example/payment-api:1.4.2
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "250m"
              memory: "256Mi"
            limits:
              memory: "512Mi"
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
`)
	sum, err := ScanBytes("good.yaml", manifest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.Errors != 0 || sum.Warnings != 0 {
		t.Fatalf("expected 0 errors & 0 warnings, got %d errors, %d warnings: %+v", sum.Errors, sum.Warnings, sum.Findings)
	}
}

func TestScanBytes_CatchesAll14Rules(t *testing.T) {
	manifest := []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-api
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
            capabilities:
              add: ["SYS_ADMIN"]
          env:
            - name: PAYMENT_API_KEY
              value: "sk_live_hardcoded_secret_987654"
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: legacy-db-secret
                  key: password
---
apiVersion: v1
kind: Secret
metadata:
  name: legacy-db-secret
  namespace: default
stringData:
  password: "PlaintextPassword123!"
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: debug-all-secrets
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "watch"]
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: slow-rotation
  namespace: default
spec:
  refreshInterval: 168h
`)
	sum, err := ScanBytes("bad.yaml", manifest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	got := map[string]bool{}
	for _, f := range sum.Findings {
		got[f.RuleID] = true
	}

	expected := []string{
		"SCC001", "SCC002", "SCC003", "SCC004",
		"REL001", "REL002", "REL003", "REL004",
		"SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006",
	}
	for _, id := range expected {
		if !got[id] {
			t.Errorf("expected rule %s to fire, got rules: %+v", id, got)
		}
	}
}

func TestScanBytes_AllowsSopsEncryptedAndClusterManagedSecrets(t *testing.T) {
	manifest := []byte(`
apiVersion: v1
kind: Secret
metadata:
  name: db-creds-sops
  namespace: prod
stringData:
  password: ENC[AES256_GCM,data:abc123==,iv:xyz==,tag:123==,type:str]
sops:
  age:
    - recipient: age1examplepublickey
---
apiVersion: v1
kind: Secret
metadata:
  name: tls-cert
  namespace: prod
type: kubernetes.io/tls
data:
  tls.crt: LS0tLS1CRUdJTi0tLS0t
  tls.key: LS0tLS1CRUdJTi0tLS0t
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: fast-rotation
  namespace: prod
spec:
  refreshInterval: 1h
`)
	sum, err := ScanBytes("safe-secrets.yaml", manifest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.Errors != 0 || sum.Warnings != 0 {
		t.Fatalf("expected 0 findings for SOPS/TLS/fast ExternalSecret, got: %+v", sum.Findings)
	}
}

func TestScanBytes_SkipsProbesForCronJobAndInitContainers(t *testing.T) {
	manifest := []byte(`
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly-cleanup
  namespace: ops
spec:
  jobTemplate:
    spec:
      template:
        spec:
          automountServiceAccountToken: false
          securityContext:
            runAsNonRoot: true
            seccompProfile:
              type: RuntimeDefault
          initContainers:
            - name: migrate
              image: registry.example.com/migrate@sha256:abcdef1234567890
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop: ["ALL"]
              resources:
                requests:
                  cpu: "100m"
                  memory: "128Mi"
                limits:
                  memory: "256Mi"
          containers:
            - name: worker
              image: localhost:5000/worker:v2.1.0
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop: ["ALL"]
              resources:
                requests:
                  cpu: "100m"
                  memory: "128Mi"
                limits:
                  memory: "256Mi"
`)
	sum, err := ScanBytes("cron.yaml", manifest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.Errors != 0 || sum.Warnings != 0 {
		t.Fatalf("expected 0 findings for CronJob with digest & port-tagged image, got: %+v", sum.Findings)
	}
}

func TestScanBytes_AllowsSATokenOptOutAnnotation(t *testing.T) {
	manifest := []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: custom-operator
  namespace: ops
  annotations:
    k8s-preflight.dev/allow-sa-token: "true"
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: controller
          image: ghcr.io/example/operator:1.0.0
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              memory: "256Mi"
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8081
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8081
`)
	sum, err := ScanBytes("operator.yaml", manifest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.Errors != 0 || sum.Warnings != 0 {
		t.Fatalf("expected 0 findings with allow-sa-token annotation, got: %+v", sum.Findings)
	}
}

func BenchmarkScanBytes_GoodWorkload(b *testing.B) {
	manifest := []byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"api","namespace":"prod"},"spec":{"template":{"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"api","image":"ghcr.io/example/api:1.2.0","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},"resources":{"requests":{"cpu":"250m","memory":"256Mi"},"limits":{"memory":"512Mi"}},"readinessProbe":{"httpGet":{"path":"/readyz","port":8080}},"livenessProbe":{"httpGet":{"path":"/healthz","port":8080}}}]}}}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ScanBytes("admission.json", manifest); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzScanBytes(f *testing.F) {
	f.Add([]byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n  - name: c\n    image: busybox:1.36\n"))
	f.Add([]byte(`{"kind":"Secret","metadata":{"name":"s"},"data":{"k":"dg=="}}`))
	f.Add([]byte("not: [valid: yaml"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ScanBytes("fuzz.yaml", data)
	})
}
