#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh

echo "=== Installing Istio Ambient Mesh ==="

ISTIO_VERSION="${ISTIO_VERSION:-1.30.1}"

# Use local kubeconfig (bypasses VIP) to avoid disruption during master-2 join
export KUBECONFIG=/home/vagrant/.kube/config-local

#=========================================
# Wait for API server
#=========================================
echo "Waiting for API server..."
for attempt in $(seq 1 30); do
  if kubectl cluster-info &>/dev/null; then
    echo "API server ready"
    break
  fi
  echo "API server not ready, attempt ${attempt}/30..."
  sleep 10
done

#=========================================
# Create namespace
#=========================================
kubectl create namespace istio-system --dry-run=client -o yaml | kubectl apply -f -

#=========================================
# Add Istio Helm repo
#=========================================

#=========================================
# 1) istio-base (CRDs)
#=========================================
echo "Installing istio-base (CRDs)..."
helm upgrade --install istio-base "$(chart base)" \
  --force-conflicts \
  --namespace istio-system \
  --version "${ISTIO_VERSION}" \
  --set global.enableReaderRBAC=false \
  --timeout 120s || echo "WARN: istio-base install issue, continuing..."

# Wait for CRDs to be established
echo "Waiting for Istio CRDs..."
for crd in peerauthentications.security.istio.io authorizationpolicies.security.istio.io; do
  for attempt in $(seq 1 20); do
    if kubectl get crd "${crd}" &>/dev/null; then
      echo "CRD ${crd} ready"
      break
    fi
    sleep 3
  done
done

#=========================================
# 2) istiod (control plane, ambient profile)
#=========================================
echo "Installing istiod (ambient profile)..."

cat > /tmp/istiod-values.yaml << 'EOF'
profile: ambient
# D-MESH-CERT-TTL (#600): workload cert TTL 24h -> 168h so a host sleep does not expire ztunnel/waypoint
# certs (VM monotonic clock stops during sleep). Source lines, cost and escape hatch: the same block in
# gitops/charts/narwhal-apps/templates/istiod.yaml. Keep in sync; pinned by R324.
env:
  DEFAULT_WORKLOAD_CERT_TTL: 168h
  MAX_WORKLOAD_CERT_TTL: 720h
meshConfig:
  defaultConfig:
    proxyMetadata:
      SECRET_TTL: 168h
replicaCount: 2
# autoscaleEnabled must be false, else the chart's HPA overrides replicaCount back to 1 (SPOF)
autoscaleEnabled: false
# D-PSA-BATCH-A (KSV030/KSV104): top-level seccompProfile reaches the discovery container; gateways.* does not.
# Same block in gitops/charts/narwhal-apps/templates/istiod.yaml; pinned by R405.
seccompProfile:
  type: RuntimeDefault
gateways:
  seccompProfile:
    type: RuntimeDefault
# native PDB disabled; an explicit PDB is applied from gitops/resources/istiod-pdb.yaml
global:
  defaultPodDisruptionBudget:
    enabled: false
  # D-ISTIO-READER (KSV041/KSV046): see the same value in gitops/charts/narwhal-apps/templates/istiod.yaml; pinned by R407.
  enableReaderRBAC: false
resources:
  requests:
    cpu: 100m
    memory: 256Mi
  limits:
    memory: 512Mi
tolerations:
  - key: node.kubernetes.io/disk-pressure
    operator: Exists
    effect: NoSchedule
  - key: node.cilium.io/agent-not-ready
    operator: Exists
    effect: NoSchedule
  - key: node-role.kubernetes.io/control-plane
    operator: Exists
    effect: NoSchedule
affinity:
  nodeAffinity:
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: 100
        preference:
          matchExpressions:
            - key: node-role.kubernetes.io/control-plane
              operator: Exists
  podAntiAffinity:
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: 100
        podAffinityTerm:
          labelSelector:
            matchExpressions:
              - key: app
                operator: In
                values:
                  - istiod
          topologyKey: kubernetes.io/hostname
EOF

if [ "${NARWHAL_TOPOLOGY:-ha}" = single ]; then
  yq -i '.replicaCount = 1' /tmp/istiod-values.yaml
fi

helm upgrade --install istiod "$(chart istiod)" \
  --force-conflicts \
  --namespace istio-system \
  --version "${ISTIO_VERSION}" \
  -f /tmp/istiod-values.yaml \
  --timeout 180s || echo "WARN: istiod install issue, continuing..."

rm /tmp/istiod-values.yaml

# Apply separate PodDisruptionBudget for extra safety
kubectl apply -f /home/vagrant/configs/gitops/resources/istiod-pdb.yaml || echo "WARN: istiod PDB apply issue, continuing..."

# Wait for istiod to be ready
echo "Waiting for istiod..."
kubectl wait --for=condition=Ready pod -l app=istiod -n istio-system --timeout=180s || true

#=========================================
# 3) istio-cni (ambient CNI node agent)
#=========================================
echo "Installing istio-cni (ambient profile)..."

cat > /tmp/istio-cni-values.yaml << 'EOF'
profile: ambient
cni:
  ambient:
    enabled: true
    # D-576-DETECTION-RETRY: keep in sync with gitops/charts/narwhal-apps/templates/istio-cni.yaml
    # (R306); retry the pod lookup so a reboot-time API blip cannot leave a pod un-enrolled (#576).
    enableAmbientDetectionRetry: true
  # D-ISTIO-CNI-APPARMOR-ACCEPT (KSV002, R435): AppArmor stays Unconfined via the chart annotation; do not set
  # useAppArmorAnnotation=false (field form is still Unconfined and only hides the Trivy finding).
  # Keep in sync with gitops/charts/narwhal-apps/templates/istio-cni.yaml.
  # D-PSA-BATCH-C (KSV030/KSV104): keep in sync with gitops/charts/narwhal-apps/templates/istio-cni.yaml (R411).
  seccompProfile:
    type: RuntimeDefault
tolerations:
  - key: node-role.kubernetes.io/control-plane
    operator: Exists
    effect: NoSchedule
  - key: node.kubernetes.io/disk-pressure
    operator: Exists
    effect: NoSchedule
  - key: node.cilium.io/agent-not-ready
    operator: Exists
    effect: NoSchedule
EOF

helm upgrade --install istio-cni "$(chart cni)" \
  --force-conflicts \
  --namespace istio-system \
  --version "${ISTIO_VERSION}" \
  -f /tmp/istio-cni-values.yaml \
  --timeout 180s || echo "WARN: istio-cni install issue, continuing..."

rm /tmp/istio-cni-values.yaml

# Wait for istio-cni DaemonSet
echo "Waiting for istio-cni DaemonSet..."
kubectl rollout status daemonset/istio-cni-node -n istio-system --timeout=180s || true

#=========================================
# 4) ztunnel (node proxy DaemonSet)
#=========================================
echo "Installing ztunnel..."

cat > /tmp/ztunnel-values.yaml << 'EOF'
# D-MESH-CERT-TTL (#600): ztunnel requests this TTL (default 24h); see istiod values above. Pinned by R324.
env:
  SECRET_TTL: 168h
resources:
  requests:
    cpu: 50m
    memory: 64Mi
  limits:
    memory: 256Mi
tolerations:
  - key: node-role.kubernetes.io/control-plane
    operator: Exists
    effect: NoSchedule
  - key: node.kubernetes.io/disk-pressure
    operator: Exists
    effect: NoSchedule
  - key: node.cilium.io/agent-not-ready
    operator: Exists
    effect: NoSchedule
EOF

helm upgrade --install ztunnel "$(chart ztunnel)" \
  --force-conflicts \
  --namespace istio-system \
  --version "${ISTIO_VERSION}" \
  -f /tmp/ztunnel-values.yaml \
  --timeout 180s || echo "WARN: ztunnel install issue, continuing..."

rm /tmp/ztunnel-values.yaml

# Wait for ztunnel DaemonSet
echo "Waiting for ztunnel DaemonSet..."
kubectl rollout status daemonset/ztunnel -n istio-system --timeout=180s || true

#=========================================
# 5) Label namespaces for ambient mesh
#=========================================
# Apply the CCNP before namespace NetworkPolicies arrive at step 14. Its ArgoCD
# Application self-heals drift after bootstrap; this apply closes the install window
# where kubelet probes would otherwise be denied.
kubectl apply -f /home/vagrant/configs/gitops/resources/ambient-kubelet-probes-ccnp.yaml

echo "Labeling namespaces for ambient mesh..."

AMBIENT_NAMESPACES=(
  platform-system
  devtools
  monitoring
  storage
  database
)
# NOTE: 'dev' excluded: gitops/resources/dev-namespace.yaml owns its label and
# opts it out (istio.io/dataplane-mode: none, SSO cookies); ArgoCD would revert
# an ambient label anyway.
# NOTE: 'iam' excluded — Keycloak in iam namespace must be reachable
# from APISIX (cross-namespace plain HTTP). ztunnel ambient intercept blocks
# inbound plain HTTP even when pods have istio.io/dataplane-mode=none label,
# causing upstream timeout from APISIX -> keycloak-service ClusterIP.

for ns in "${AMBIENT_NAMESPACES[@]}"; do
  if kubectl get namespace "${ns}" &>/dev/null; then
    kubectl label namespace "${ns}" istio.io/dataplane-mode=ambient --overwrite
    echo "  Labeled ${ns} for ambient mesh"
  else
    echo "  WARN: namespace ${ns} not found, skipping label"
  fi
done

#=========================================
# 5b) Waypoint proxies (L7 telemetry)
#=========================================
# Waypoints generate istio_requests_total (req/s, error rate, p95) used by the
# portal service map. Without them ambient mode only emits L4 TCP bytes.
# Scope: HTTP-heavy namespaces only —
#   database excluded (CNPG replication path stays L4 to avoid an Envoy hop),
#   storage  excluded (OpenBao/SeaweedFS: avoid disturbing unseal/replication),
#   dev      excluded (no steady traffic).
WAYPOINT_NAMESPACES=(
  platform-system
  devtools
  monitoring
)

echo "Deploying waypoint proxies for L7 telemetry..."
for ns in "${WAYPOINT_NAMESPACES[@]}"; do
  if kubectl get namespace "${ns}" &>/dev/null; then
    # D-CIS-E1-WAYPOINT-UID (CIS 5.7.3 KSV020/KSV021): istiod 1.30.1 files/waypoint.yaml
    # hardcodes 1337:1337 with no Helm value; use Istio Gateway parametersRef to patch
    # the generated waypoint Deployment to 10100:10100. Escape hatch: remove parametersRef.
    cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: ConfigMap
metadata:
  name: waypoint-options
  namespace: ${ns}
data:
  deployment: |
    spec:
      template:
        spec:
          securityContext:
            runAsNonRoot: true
            runAsUser: 10100
            runAsGroup: 10100
            fsGroup: 10100
          containers:
            - name: istio-proxy
              securityContext:
                runAsUser: 10100
                runAsGroup: 10100
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: waypoint
  namespace: ${ns}
  labels:
    istio.io/waypoint-for: service
spec:
  gatewayClassName: istio-waypoint
  infrastructure:
    parametersRef:
      group: ""
      kind: ConfigMap
      name: waypoint-options
  listeners:
    - name: mesh
      port: 15008
      protocol: HBONE
EOF
    kubectl label namespace "${ns}" istio.io/use-waypoint=waypoint --overwrite
    echo "  Waypoint deployed for ${ns}"
  else
    echo "  WARN: namespace ${ns} not found, skipping waypoint"
  fi
done

# Prometheus scrape for waypoint pods — the stock istio PodMonitors only cover
# ztunnel/istiod, so waypoint istio_requests_total is never collected without this.
# (prometheus-stack requires the release label to pick up monitors.)
cat <<'EOF' | kubectl apply -f -
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: istio-waypoints
  namespace: istio-system
  labels:
    release: prometheus-stack
spec:
  namespaceSelector:
    any: true
  selector:
    matchLabels:
      gateway.networking.k8s.io/gateway-class-name: istio-waypoint
  podMetricsEndpoints:
    - interval: 15s
      path: /stats/prometheus
      port: metrics
EOF
echo "  Waypoint PodMonitor applied"

#=========================================
# 6) PeerAuthentication PERMISSIVE (mesh-wide mTLS)
#=========================================
# PERMISSIVE allows non-mesh traffic (kubelet probes, MetalLB/APISIX external traffic)
# to reach mesh services. ztunnel still enforces mTLS for mesh-to-mesh communication.
echo "Applying mesh-wide PERMISSIVE mTLS..."
cat <<'EOF' | kubectl apply -f -
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: PERMISSIVE
EOF

echo ""
echo "=== Istio Ambient Mesh Installation Complete ==="
echo ""
echo "Installed components:"
echo "  - istio-base (CRDs)"
echo "  - istiod (control plane, ambient profile)"
echo "  - istio-cni (CNI node agent)"
echo "  - ztunnel (node proxy DaemonSet)"
echo ""
echo "Ambient mesh namespaces (${#AMBIENT_NAMESPACES[@]}):"
printf '  - %s\n' "${AMBIENT_NAMESPACES[@]}"
echo ""
echo "mTLS: PERMISSIVE (mesh-wide; ztunnel enforces mTLS for mesh-to-mesh)"
echo ""
