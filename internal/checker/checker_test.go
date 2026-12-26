package checker

import (
	"testing"
)

func TestScanBytes_VanillaDeploymentFailsSCCAndReliability(t *testing.T) {
	manifest := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-api
  namespace: default
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: app
          image: nginx:latest
`
	sum, err := ScanBytes("bad.yaml", []byte(manifest))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.WorkloadsScanned != 1 || sum.ContainersScanned != 1 {
		t.Fatalf("expected 1 workload / 1 container, got %d / %d", sum.WorkloadsScanned, sum.ContainersScanned)
	}

	gotRules := make(map[string]bool)
	for _, f := range sum.Findings {
		gotRules[f.RuleID] = true
	}
	for _, want := range []string{"SCC001", "SCC002", "SCC003", "SCC004", "REL001", "REL002", "REL003", "REL004"} {
		if !gotRules[want] {
			t.Errorf("expected rule %s to fire, findings=%+v", want, sum.Findings)
		}
	}
}

func TestScanBytes_HardenedOpenShiftDeploymentPassesAll(t *testing.T) {
	manifest := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-api
  namespace: sre-lab
spec:
  replicas: 2
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: registry.example.com/team/web-api:1.4.2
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
              path: /healthz
              port: 8080
          livenessProbe:
            httpGet:
              path: /livez
              port: 8080
`
	sum, err := ScanBytes("good.yaml", []byte(manifest))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.Errors != 0 || sum.Warnings != 0 {
		t.Fatalf("expected 0 errors / 0 warnings, got %d / %d: %+v", sum.Errors, sum.Warnings, sum.Findings)
	}
}

func TestScanBytes_MultiDocAndBatchJobSkipsProbes(t *testing.T) {
	manifest := `
apiVersion: v1
kind: Service
metadata:
  name: web-svc
spec:
  ports:
    - port: 80
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly-cleanup
spec:
  jobTemplate:
    spec:
      template:
        spec:
          securityContext:
            runAsNonRoot: true
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: cleaner
              image: busybox@sha256:abcdef1234567890
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop: ["ALL"]
              resources:
                requests:
                  cpu: "50m"
                  memory: "64Mi"
                limits:
                  memory: "128Mi"
`
	sum, err := ScanBytes("multidoc.yaml", []byte(manifest))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.WorkloadsScanned != 1 {
		t.Fatalf("expected Service skipped and 1 CronJob scanned, got %d", sum.WorkloadsScanned)
	}
	if len(sum.Findings) != 0 {
		t.Fatalf("expected 0 findings for compliant CronJob, got %+v", sum.Findings)
	}
}

func TestIsMutableImage(t *testing.T) {
	tests := []struct {
		image string
		want  bool
	}{
		{"nginx", true},
		{"nginx:latest", true},
		{"localhost:5000/app", true},
		{"localhost:5000/app:1.2.3", false},
		{"ghcr.io/org/app:v2.0.1", false},
		{"busybox@sha256:123456", false},
		{"", true},
	}
	for _, tc := range tests {
		if got := isMutableImage(tc.image); got != tc.want {
			t.Errorf("isMutableImage(%q) = %v, want %v", tc.image, got, tc.want)
		}
	}
}
