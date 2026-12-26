# ADR-001: External Validating Webhook vs. Native CEL Policy & Failure-Mode Design

- **Status:** Accepted
- **Date:** 2026-12-26
- **Author:** Weinan Liu

## Context

Enforcing OpenShift `restricted-v2` SCC compatibility, Kubernetes reliability baselines (requests/limits, probes, immutable tags), and secrets hygiene requires choosing *where* policy runs in the delivery lifecycle:

1. **Shift-left CI only** (pre-commit / GitHub Actions): fast developer feedback, zero cluster blast radius, but trivially bypassed by `kubectl apply`, Helm hooks, or out-of-band hotfixes.
2. **In-cluster External ValidatingAdmissionWebhook**: intercepts every `kube-apiserver` write before etcd persistence, supports rich Go logic, Prometheus telemetry, and native `AdmissionResponse.Warnings`, but introduces a network hop on the API server write path.
3. **Kubernetes 1.30+ Native CEL `ValidatingAdmissionPolicy`**: executes in-process inside `kube-apiserver` with zero network hop and zero webhook Pod availability dependency, but cannot emit CI SARIF artifacts or run rich regex/SOPS heuristics cleanly across heterogeneous CRDs.
4. **Full Policy Engines (OPA Gatekeeper / Kyverno)**: feature-rich, but add CRD sprawl, memory overhead, and another platform component to patch and operate on lean/single-cluster environments (k3s, MicroShift, edge).

## Decision

`k8s-preflight` ships a **layered defense model** rather than forcing a single hammer:

1. **Same Go Rule Engine in CI and Admission (`internal/checker`)**:
   - Developers run `k8s-preflight scan --format sarif` in CI (blocking PRs with native GitHub Security annotations).
   - Clusters enforce the exact same 14 rules at admission time via `k8s-preflight serve` (`admission.k8s.io/v1`) or the bundled K8s 1.30+ CEL counterpart (`deploy/cel/validating-admission-policy.yaml`).
2. **Push Structural Rules Down to CEL Where Possible**:
   - On Kubernetes 1.30+ clusters, teams should prefer `deploy/cel/validating-admission-policy.yaml` for simple structural invariants (`runAsNonRoot`, `allowPrivilegeEscalation`, `resources`, `automountServiceAccountToken`) to eliminate webhook availability risk.
   - Reserve the Go webhook for clusters below 1.30, OpenShift/hybrid consistency, richer Secret/RBAC heuristics (`SEC001` through `SEC004`), custom Prometheus rule telemetry, and gradual `--audit-only` rollout.
3. **Zero-Bloat Wire Contract**:
   - `internal/webhook` implements the `admission.k8s.io/v1` JSON contract directly using Go standard library types instead of importing `k8s.io/api` / `k8s.io/apimachinery`.
   - Result: ~9 MB distroless static image, sub-millisecond evaluation latency, fast cold start, and minimal transitive CVE surface.

## Failure-Mode & Blast-Radius Guardrails

An external webhook on `kube-apiserver` can break cluster recovery if designed carelessly. Four guardrails are built in by default:

1. **Double Namespace Exclusion (Anti-Deadlock)**:
   - `ValidatingWebhookConfiguration` excludes `kube-system`, `kube-public`, `kube-node-lease`, and `k8s-preflight-system` via `namespaceSelector`.
   - The Go handler enforces an identical `--exempt-namespaces` check in-process as defense-in-depth, so misconfigured webhook selectors cannot block control-plane pods or the webhook's own rollout.
2. **Safe Progressive Rollout (`--audit-only` + `failurePolicy`)**:
   - Roll out initially with `--audit-only` and `failurePolicy: Ignore`. Violations surface immediately in developer terminals via native Kubernetes `AdmissionResponse.Warnings` and in Prometheus (`k8s_preflight_rule_violations_total`), without breaking deploys.
   - Switch to `failurePolicy: Fail` and remove `--audit-only` only after `audit_allow` violation rate drops to zero for the target namespaces.
3. **Zero-Downtime TLS Rotation (`CertReloader`)**:
   - `tls.Config.GetCertificate` reads from an `atomic.Pointer[tls.Certificate]` updated when mounted `tls.crt`/`tls.key` files rotate on disk (e.g., cert-manager renewal), avoiding pod restarts and handshake failures.
   - Exposes `k8s_preflight_tls_cert_expiry_timestamp_seconds` so Alertmanager fires days before certificate expiration.
4. **Bounded Latency & Memory**:
   - `timeoutSeconds: 5` on `ValidatingWebhookConfiguration`, 1 MiB `http.MaxBytesReader` cap, explicit HTTP read/write timeouts, and `SIGTERM` graceful connection draining prevent slowloris or oversized payloads from starving `kube-apiserver`.

## Consequences

- **Positive**: Parity between CI and cluster enforcement; safe rollout path; sub-millisecond webhook overhead verified by Go benchmarks and fuzzing; real `kind` cluster e2e verification on every PR.
- **Trade-off**: Manual wire structs for `AdmissionReview` cover `admission.k8s.io/v1` fields we need rather than the full upstream Kubernetes API Go types. For mutating webhooks or complex CRD schema conversions, `controller-runtime` would be preferable.
