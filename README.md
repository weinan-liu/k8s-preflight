# k8s-preflight

[![CI](https://github.com/weinan-liu/k8s-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/weinan-liu/k8s-preflight/actions/workflows/ci.yml)

Production Kubernetes **ValidatingAdmissionWebhook**, **K8s 1.30+ CEL Policy**, and **Shift-Left CI / SARIF Scanner** built in Go for OpenShift `restricted-v2` SCC compatibility, workload reliability, and secrets hygiene.

Built to share **one deterministic 14-rule Go engine** across CI pull requests and live `kube-apiserver` admission — with zero `k8s.io/client-go` dependency bloat, atomic TLS certificate hot-reload, native Prometheus `/metrics`, and automated **real `kind` Kubernetes v1.31 e2e verification** on every push.

![k8s-preflight architecture](docs/architecture.svg)

---

## Why This Exists (and Architectural Trade-offs)

Static CI linters are easy to bypass with `kubectl apply`, while heavyweight policy engines add CRD sprawl and operational overhead on lean clusters (MicroShift, k3s, edge). `k8s-preflight` enforces the exact same rule set at three layers:

1. **Shift-Left CI (`k8s-preflight scan`)**: Blocks non-compliant manifests in PRs and exports native **SARIF 2.1.0** for GitHub Code Scanning.
2. **Cluster Admission Control (`k8s-preflight serve`)**: Real `admission.k8s.io/v1` HTTPS `ValidatingAdmissionWebhook` returning structured denials for `ERROR`s and native Kubernetes `AdmissionResponse.Warnings` (rendered directly in `kubectl`) for `WARN`s.
3. **In-Process K8s 1.30+ CEL (`deploy/cel/validating-admission-policy.yaml`)**: Native `ValidatingAdmissionPolicy` for zero-network-hop enforcement of structural invariants.

Read **[ADR-001: External Validating Webhook vs. Native CEL Policy & Failure-Mode Design](docs/adr/001-webhook-vs-cel-and-failure-modes.md)** for the full trade-off analysis (`failurePolicy` rollout, `kube-system` anti-deadlock, TLS rotation, and zero-bloat wire structs).

---

## Measured Performance & Verification

Measured locally on Go 1.22+ (`go test -race -bench=. -benchmem -fuzz`) and continuously verified in GitHub Actions:

| Verification Gate | Result |
|---|---|
| `BenchmarkScanBytes_GoodWorkload` | **29.8 µs/op** (`33,500+` manifests/sec) |
| `BenchmarkWebhookHandler_GoodPod` | **36.9 µs/op** (**0.037 ms** end-to-end HTTP `AdmissionReview`) |
| `FuzzScanBytes` + `FuzzWebhookHandler` | **430,000+ fuzzed inputs**, 0 panics |
| Concurrency (`go test -race`) | 32 concurrent goroutines + live TLS `CertReloader` rotation, 0 races |
| Real Cluster E2E (`kind` v1.31) | Live `kubectl apply` rejects bad Deployment (`SCC001`/`REL001`/`SEC002`) & plaintext Secret (`SEC001`), admits compliant workload, binds CEL policy, scrapes `/metrics` |

---

## 14-Rule Policy Matrix

| Category | Rule | Sev | What It Enforces |
|---|---|---|---|
| **OpenShift SCC** | `SCC001` | `ERROR` | `runAsNonRoot: true` and `runAsUser != 0` (`restricted-v2` / PSA restricted) |
| **OpenShift SCC** | `SCC002` | `ERROR` | `capabilities.drop: [ALL]` (only `NET_BIND_SERVICE` permitted in `add`) |
| **OpenShift SCC** | `SCC003` | `ERROR` | `allowPrivilegeEscalation: false` and `privileged != true` |
| **OpenShift SCC** | `SCC004` | `WARN` | `seccompProfile.type` set to `RuntimeDefault` or `Localhost` |
| **Reliability** | `REL001` | `ERROR` | `resources.requests.{cpu,memory}` and `resources.limits.memory` defined |
| **Reliability** | `REL002` | `WARN` | `readinessProbe` defined for long-running workloads |
| **Reliability** | `REL003` | `WARN` | `livenessProbe` defined for long-running workloads |
| **Reliability** | `REL004` | `WARN` | Immutable image tag or `@sha256:` digest (blocks `:latest` / untagged) |
| **Secrets Hygiene** | `SEC001` | `ERROR` | Blocks unencrypted `Secret` `data`/`stringData` (allows SOPS `ENC[...]` & cluster TLS) |
| **Secrets Hygiene** | `SEC002` | `ERROR` | Blocks hardcoded sensitive literals in `env[].value` |
| **Secrets Hygiene** | `SEC003` | `WARN` | Flags `secretKeyRef` / `envFrom.secretRef` (prefer read-only `tmpfs` volume mounts) |
| **Secrets Hygiene** | `SEC004` | `ERROR` | Blocks broad `Role`/`ClusterRole` `list`/`watch`/`*` on `secrets` |
| **Secrets Hygiene** | `SEC005` | `WARN` | Flags missing `automountServiceAccountToken: false` |
| **Secrets Hygiene** | `SEC006` | `WARN` | Flags `ExternalSecret` missing `refreshInterval` or `> 24h` |

---

## Production Webhook Design Highlights

- **Zero-Downtime TLS Rotation (`internal/webhook/cert_reloader.go`)**: Uses `sync/atomic.Pointer[tls.Certificate]` via `tls.Config.GetCertificate` and watches file mtime so cert-manager renewals rotate without restarting Pods or dropping handshakes.
- **Anti-Deadlock Defense-in-Depth**: Exempts `kube-system`, `kube-public`, `kube-node-lease`, and `k8s-preflight-system` in **both** `ValidatingWebhookConfiguration.namespaceSelector` and in-process `--exempt-namespaces`.
- **Safe Progressive Rollout**: Run `--audit-only` to return `Allowed: true` while surfacing violations as native Kubernetes `AdmissionResponse.Warnings` and Prometheus counters before switching to enforcing mode.
- **Hardened Distroless Container**: Multi-stage `gcr.io/distroless/static-debian12:nonroot` (UID `65532`, `readOnlyRootFilesystem: true`, zero shell) — passes `k8s-preflight scan --strict deploy/k8s/webhook.yaml` itself.
- **Native Prometheus Telemetry (`:8080/metrics`)**:
  - `k8s_preflight_admission_requests_total{decision,kind}`
  - `k8s_preflight_rule_violations_total{rule_id,severity}`
  - `k8s_preflight_admission_duration_seconds` (histogram)
  - `k8s_preflight_tls_cert_reloads_total` & `k8s_preflight_tls_cert_expiry_timestamp_seconds`

---

## Quick Start

### 1. Shift-Left CLI & SARIF
```bash
make build

# Strict check on compliant manifests (exit 0)
./bin/k8s-preflight scan --strict examples/good-openshift-ready.yaml deploy/k8s/webhook.yaml

# Export SARIF 2.1.0 for GitHub Code Scanning (exit 1 on errors)
./bin/k8s-preflight scan --format sarif examples/bad-vanilla-deployment.yaml > results.sarif
```

### 2. Run Webhook Locally or in a Real `kind` Cluster
```bash
# Run unit, race, benchmark, and fuzz tests
make test
make bench
make fuzz

# End-to-end against a real local kind cluster (builds distroless image, deploys TLS webhook,
# tests live kubectl apply deny/allow, binds CEL policy, and scrapes /metrics)
kind create cluster --name k8s-preflight-e2e --image kindest/node:v1.31.2
make kind-e2e
```

---

## Repository Layout

```text
cmd/k8s-preflight/             CLI entrypoint (`scan`, `serve`, `version`)
internal/checker/              Unified 14-rule engine, benchmarks, and fuzz tests
internal/webhook/              admission.k8s.io/v1 HTTPS server, atomic TLS CertReloader, Prometheus /metrics
internal/report/               Table, JSON, Markdown, and SARIF 2.1.0 renderers
deploy/k8s/webhook.yaml        Hardened Deployment, Service, and ValidatingWebhookConfiguration
deploy/cel/                    Native Kubernetes 1.30+ CEL ValidatingAdmissionPolicy counterpart
docs/adr/                      Architecture Decision Records (Webhook vs. CEL, failure modes)
scripts/kind-e2e.sh            Automated real-cluster kind e2e verification script
Dockerfile                     Multi-stage distroless static nonroot build
```

## License

MIT
