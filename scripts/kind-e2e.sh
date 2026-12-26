#!/usr/bin/env bash
set -euo pipefail

# End-to-end verification of k8s-preflight ValidatingAdmissionWebhook + native CEL policy
# against a real Kubernetes (kind) API server.

CLUSTER_NAME="${KIND_CLUSTER_NAME:-k8s-preflight-e2e}"
IMAGE="k8s-preflight:0.2.0"
NS="k8s-preflight-system"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "=== 1. Generate ephemeral CA and server TLS cert for ${NS} ==="
cat > "${TMPDIR}/csr.conf" <<EOF
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name
prompt = no
[req_distinguished_name]
CN = k8s-preflight.${NS}.svc
[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = k8s-preflight
DNS.2 = k8s-preflight.${NS}
DNS.3 = k8s-preflight.${NS}.svc
DNS.4 = k8s-preflight.${NS}.svc.cluster.local
EOF

openssl genrsa -out "${TMPDIR}/ca.key" 2048 >/dev/null 2>&1
openssl req -x509 -new -nodes -key "${TMPDIR}/ca.key" -subj "/CN=k8s-preflight-ca" \
  -days 1 -out "${TMPDIR}/ca.crt" >/dev/null 2>&1
openssl genrsa -out "${TMPDIR}/tls.key" 2048 >/dev/null 2>&1
openssl req -new -key "${TMPDIR}/tls.key" -out "${TMPDIR}/server.csr" -config "${TMPDIR}/csr.conf" >/dev/null 2>&1
openssl x509 -req -in "${TMPDIR}/server.csr" -CA "${TMPDIR}/ca.crt" -CAkey "${TMPDIR}/ca.key" \
  -CAcreateserial -out "${TMPDIR}/tls.crt" -days 1 -extensions v3_req -extfile "${TMPDIR}/csr.conf" >/dev/null 2>&1

CA_BUNDLE="$(base64 < "${TMPDIR}/ca.crt" | tr -d '\n')"

echo "=== 2. Build distroless image and load into kind cluster (${CLUSTER_NAME}) ==="
docker build -t "${IMAGE}" .
kind load docker-image "${IMAGE}" --name "${CLUSTER_NAME}"

echo "=== 3. Deploy k8s-preflight webhook + TLS Secret + ValidatingWebhookConfiguration ==="
kubectl create namespace "${NS}" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "${NS}" k8s-preflight.dev/exempt=true --overwrite
kubectl -n "${NS}" create secret tls k8s-preflight-tls \
  --cert="${TMPDIR}/tls.crt" --key="${TMPDIR}/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f -

sed "s|caBundle: \"\"|caBundle: \"${CA_BUNDLE}\"|g" deploy/k8s/webhook.yaml > "${TMPDIR}/webhook-rendered.yaml"
kubectl apply -f "${TMPDIR}/webhook-rendered.yaml"
if ! kubectl -n "${NS}" rollout status deployment/k8s-preflight --timeout=90s; then
  echo "=== DIAGNOSTICS: POD DESCRIBE & LOGS ==="
  kubectl -n "${NS}" describe pod -l app.kubernetes.io/name=k8s-preflight || true
  kubectl -n "${NS}" logs -l app.kubernetes.io/name=k8s-preflight --all-containers || true
  exit 1
fi

echo "=== 4. Test 1: Real API Server MUST REJECT bad-vanilla-deployment.yaml ==="
set +e
BAD_OUT="$(kubectl apply -f examples/bad-vanilla-deployment.yaml 2>&1)"
BAD_RC=$?
set -e
echo "${BAD_OUT}"
if [[ "${BAD_RC}" -eq 0 ]]; then
  echo "FAIL: expected bad-vanilla-deployment.yaml to be denied by webhook!"
  exit 1
fi
echo "${BAD_OUT}" | grep -q "SCC001"
echo "${BAD_OUT}" | grep -q "REL001"
echo "${BAD_OUT}" | grep -q "SEC002"
echo "PASS: bad-vanilla-deployment.yaml denied with SCC001, REL001, SEC002."

echo "=== 5. Test 2: Real API Server MUST REJECT plaintext Secret (SEC001) ==="
set +e
SEC_OUT="$(kubectl apply -f examples/bad-secret-only.yaml 2>&1)"
SEC_RC=$?
set -e
echo "${SEC_OUT}"
if [[ "${SEC_RC}" -eq 0 ]]; then
  echo "FAIL: expected plaintext Secret to be denied by webhook!"
  exit 1
fi
echo "${SEC_OUT}" | grep -q "SEC001"
echo "PASS: plaintext Secret denied with SEC001."

echo "=== 6. Test 3: Real API Server MUST ALLOW good-openshift-ready.yaml ==="
kubectl apply -f examples/good-openshift-ready.yaml
kubectl get deployment payment-api -n default
echo "PASS: good-openshift-ready.yaml admitted cleanly."

echo "=== 7. Test 4: Apply native K8s 1.30+ CEL ValidatingAdmissionPolicy ==="
kubectl apply -f deploy/cel/validating-admission-policy.yaml
kubectl get validatingadmissionpolicy k8s-preflight-core-cel
kubectl get validatingadmissionpolicybinding k8s-preflight-core-cel-binding
echo "PASS: native CEL ValidatingAdmissionPolicy bound cleanly."

echo "=== 8. Scrape live Prometheus /metrics from the webhook Pod ==="
kubectl -n "${NS}" port-forward svc/k8s-preflight 18080:8080 >/dev/null 2>&1 &
PF_PID=$!
trap 'kill "${PF_PID}" 2>/dev/null || true; rm -rf "$TMPDIR"' EXIT
sleep 2
METRICS_OUT="$(curl -fsS http://127.0.0.1:18080/metrics)"
echo "${METRICS_OUT}"
echo "${METRICS_OUT}" | grep -q 'k8s_preflight_admission_requests_total{decision="deny"'
echo "${METRICS_OUT}" | grep -q 'k8s_preflight_admission_requests_total{decision="allow"'
echo "${METRICS_OUT}" | grep -q 'k8s_preflight_tls_cert_reloads_total 1'
echo "=== ALL KIND E2E ASSERTIONS PASSED ==="
