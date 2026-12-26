# k8s-preflight

A fast, CI-ready Go CLI that catches **OpenShift / MicroShift SCC (`restricted-v2`) incompatibilities** and **Kubernetes production reliability gaps** before manifests ever reach a cluster.

![k8s-preflight Overview](docs/overview.png)

## Why I Built This

Running **MicroShift** (edge OpenShift) alongside **vanilla k3s** in my lab surfaces a classic production surprise: a manifest that runs cleanly on default k3s or Kind often fails immediately on OpenShift (`CreateContainerConfigError` / permission denied) because of **Security Context Constraints (`restricted-v2`)** — or runs without probes and memory limits until an unexpected `OOMKilled` (Exit Code 137) hits at 2 AM.

`k8s-preflight` encodes 8 high-signal checks into a single binary with `table`, `json`, and `markdown` output for local development and CI gates.

## Rules Checked

| Rule | Severity | Category | What It Catches |
| :--- | :---: | :--- | :--- |
| `SCC001` | `ERROR` | OpenShift SCC | Missing `runAsNonRoot: true` or explicit `runAsUser: 0` |
| `SCC002` | `ERROR` | OpenShift SCC | Missing `capabilities.drop: ["ALL"]` or disallowed capability adds |
| `SCC003` | `ERROR` | OpenShift SCC | `privileged: true` or missing `allowPrivilegeEscalation: false` |
| `SCC004` | `WARN` | OpenShift SCC | Missing `seccompProfile.type: RuntimeDefault` |
| `REL001` | `ERROR` | Reliability | Missing CPU request, memory request, or memory limit (prevents `BestEffort` OOMKills) |
| `REL002` | `WARN` | Reliability | Missing `readinessProbe` (skipped for `initContainers`, `Job`, `CronJob`) |
| `REL003` | `WARN` | Reliability | Missing `livenessProbe` (skipped for `initContainers`, `Job`, `CronJob`) |
| `REL004` | `WARN` | Reliability | Mutable image tag (`:latest` or untagged image) |

Supports multi-document YAML and `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, and `CronJob`.

## Quick Start

```bash
# Run unit tests
go test -race -v ./...

# Build binary
go build -o bin/k8s-preflight ./cmd/k8s-preflight

# Scan a vanilla manifest (exits 1 with findings)
./bin/k8s-preflight examples/bad-vanilla-deployment.yaml

# Scan an OpenShift-ready manifest in strict mode (exits 0)
./bin/k8s-preflight --strict examples/good-openshift-ready.yaml

# Output Markdown or JSON for CI PR comments
./bin/k8s-preflight --format markdown examples/
./bin/k8s-preflight --format json examples/
```

## Example Output

```text
RULE    SEV    WORKLOAD                     CONTAINER  MESSAGE
----    ---    --------                     ---------  -------
SCC001  ERROR  Deployment/sre-lab/demo-api  api        container may run as root (missing runAsNonRoot: true or runAsUser == 0)
SCC002  ERROR  Deployment/sre-lab/demo-api  api        container does not drop ALL Linux capabilities
SCC003  ERROR  Deployment/sre-lab/demo-api  api        privilege escalation is allowed or container is privileged
SCC004  WARN   Deployment/sre-lab/demo-api  api        missing seccompProfile.type (RuntimeDefault or Localhost)
REL001  ERROR  Deployment/sre-lab/demo-api  api        missing resource requests/limits (cpu request, memory request, or memory limit)
REL002  WARN   Deployment/sre-lab/demo-api  api        missing readinessProbe
REL003  WARN   Deployment/sre-lab/demo-api  api        missing livenessProbe
REL004  WARN   Deployment/sre-lab/demo-api  api        image "nginx:latest" uses a mutable tag (:latest or untagged)

Scanned 1 file(s), 1 workload(s), 1 container(s) -> 4 error(s), 4 warning(s)
```

## License

MIT
