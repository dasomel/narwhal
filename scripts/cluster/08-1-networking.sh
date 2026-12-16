#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh
# shellcheck source=scripts/common/lib.sh
source /home/vagrant/scripts/common/lib.sh

echo "=== Installing Networking Apps (MetalLB, cert-manager, APISIX) ==="

export KUBECONFIG=/home/vagrant/.kube/config-local
POD_NETWORK_CIDR="${POD_NETWORK_CIDR:-10.244.0.0/16}"

#=========================================
# MetalLB (LoadBalancer for bare-metal)
# Cloud: skipped. MetalLB is L2/ARP-based and does not work on Kakao Cloud.
# Ingress is fronted by the Kakao worker LB -> node NodePort 31080/31443 (APISIX).
#=========================================
if [ "${PROVIDER:-vagrant}" = "kakao" ]; then
  echo "PROVIDER=kakao: skipping MetalLB (Kakao worker LB fronts APISIX via NodePort)"
else
echo "=== Installing MetalLB ==="

METALLB_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install metallb "$(chart metallb)" \
    --force-conflicts \
    --namespace platform-system \
    --create-namespace \
    --version 0.16.2 \
    --set frrk8s.enabled=false \
    --set speaker.tolerations[0].key=node-role.kubernetes.io/control-plane \
    --set speaker.tolerations[0].operator=Exists \
    --set speaker.tolerations[0].effect=NoSchedule \
    --set speaker.securityContext.runAsUser=0 \
    --set speaker.securityContext.runAsGroup=10100 \
    --set speaker.securityContext.seccompProfile.type=RuntimeDefault \
    --set speaker.resources.requests.cpu=50m \
    --set speaker.resources.requests.memory=64Mi \
    --set speaker.resources.limits.cpu=200m \
    --set speaker.resources.limits.memory=128Mi \
    --set controller.resources.requests.cpu=50m \
    --set controller.resources.requests.memory=64Mi \
    --set controller.resources.limits.cpu=200m \
    --set controller.resources.limits.memory=128Mi \
    --set controller.securityContext.runAsGroup=65534 \
    --set controller.securityContext.seccompProfile.type=RuntimeDefault; then
    METALLB_OK=true; break
  fi
  echo "MetalLB install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${METALLB_OK}" != true ]; then
  echo "ERROR: MetalLB install failed after 5 attempts." >&2
  exit 1
fi

# Wait for MetalLB controller to be ready
echo "Waiting for MetalLB controller..."
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/component=controller -n platform-system --timeout=120s || true

# Apply MetalLB configuration (IP pool and L2 advertisement) with retry
echo "Applying MetalLB configuration..."
METALLB_CFG_OK=false
for attempt in 1 2 3 4 5; do
  if kubectl apply -f /home/vagrant/configs/gitops/resources/metallb-config.yaml 2>&1; then
    echo "MetalLB configuration applied"
    METALLB_CFG_OK=true; break
  fi
  echo "MetalLB config apply attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
# Exhausting this silently leaves the cluster with MetalLB running and no IPAddressPool,
# so every LoadBalancer Service stays <pending> — including the APISIX gateway that
# everything else is reached through. Observed 2026-08-04: the first attempt fails while
# the validating webhook is still coming up, which is why the retries exist; what was
# missing is the failure when they run out.
if [ "${METALLB_CFG_OK}" != true ]; then
  echo "ERROR: MetalLB config (IPAddressPool/L2Advertisement) not applied after 5 attempts." >&2
  exit 1
fi

echo "MetalLB installed"
fi  # end MetalLB (Vagrant only)

#=========================================
# cert-manager (installed BEFORE APISIX so apisix-etcd and APISIX boot directly
# into HTTPS+mTLS on fresh installs — KISA-ETCD-02 Stage 2, D-ETCD-MTLS-ORDER)
#=========================================
echo "=== Installing cert-manager ==="

CERT_MANAGER_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install cert-manager "$(chart cert-manager)" \
    --force-conflicts \
    --namespace platform-system \
    --create-namespace \
    --version v1.21.3 \
    --set crds.enabled=true \
    --set securityContext.runAsUser=65532 \
    --set securityContext.runAsGroup=65532 \
    --set webhook.securityContext.runAsUser=65532 \
    --set webhook.securityContext.runAsGroup=65532 \
    --set cainjector.securityContext.runAsUser=65532 \
    --set cainjector.securityContext.runAsGroup=65532 \
    --set resources.requests.cpu=25m \
    --set resources.requests.memory=64Mi \
    --set resources.limits.cpu=200m \
    --set resources.limits.memory=256Mi \
    --set webhook.resources.requests.cpu=25m \
    --set webhook.resources.requests.memory=64Mi \
    --set webhook.resources.limits.cpu=200m \
    --set webhook.resources.limits.memory=128Mi \
    --set cainjector.resources.requests.cpu=25m \
    --set cainjector.resources.requests.memory=64Mi \
    --set cainjector.resources.limits.cpu=200m \
    --set cainjector.resources.limits.memory=256Mi; then
    CERT_MANAGER_OK=true; break
  fi
  echo "cert-manager install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${CERT_MANAGER_OK}" != true ]; then
  echo "ERROR: cert-manager install failed after 5 attempts." >&2
  exit 1
fi

# Wait for cert-manager CRDs and webhook to be usable before applying any cert-manager resources.
# Without this gate the inline ClusterIssuer/Certificate below fail with
# "no matches for kind Certificate in version cert-manager.io/v1".
echo "Waiting for cert-manager CRDs to be established..."
kubectl wait --for=condition=Established crd/certificates.cert-manager.io --timeout=120s
kubectl wait --for=condition=Established crd/clusterissuers.cert-manager.io --timeout=120s
echo "Waiting for cert-manager deployments to roll out..."
kubectl -n platform-system rollout status deploy/cert-manager --timeout=180s
kubectl -n platform-system rollout status deploy/cert-manager-cainjector --timeout=180s
kubectl -n platform-system rollout status deploy/cert-manager-webhook --timeout=180s

# D5: The kube-apiserver runs as a hostNetwork static pod (kubepods cgroup) on master nodes.
# Cilium's socketLB.hostNamespaceOnly=true excludes hostNetwork pods from socket-level BPF LB,
# and the "Host: Legacy" routing mode means no iptables DNAT rules are generated either.
# Result: kube-apiserver cannot reach any Service ClusterIP, so ALL cert-manager webhook calls
# from the API server fail with "no route to host" immediately (EHOSTUNREACH from the Cilium
# BPF cgroup/connect4 hook).  Direct nc/curl from the host DOES work because user.slice
# processes ARE covered by the socket-level BPF hook — only kubepods+hostNetwork is excluded.
#
# Fix: temporarily delete the VWC/MWC so the controller can reconcile status without the
# webhook blocking every status PATCH.  Apply all cert-manager resources in this window,
# poll for Ready, then restore the webhooks.  This is idempotent on re-runs (backup overwrites
# to the same YAML, restore is a kubectl apply).
echo "D5: Saving and temporarily removing cert-manager webhooks to unblock kube-apiserver→webhook path..."
CM_VWC_YAML=$(kubectl get validatingwebhookconfiguration cert-manager-webhook -o yaml 2>/dev/null || true)
CM_MWC_YAML=$(kubectl get mutatingwebhookconfiguration cert-manager-webhook -o yaml 2>/dev/null || true)
kubectl delete validatingwebhookconfiguration cert-manager-webhook --ignore-not-found
kubectl delete mutatingwebhookconfiguration cert-manager-webhook --ignore-not-found

# D5: Guarantee webhook restoration even if a Ready-poll below hits `exit 1`. Without this
# trap, a mid-block failure would leave cert-manager admission disabled cluster-wide until
# the next 08-1 run. The trap fires on any EXIT (success or failure); kubectl apply is
# idempotent so it composes with the explicit happy-path restore at the end of the block.
_restore_cm_webhooks() {
  [ -n "${CM_VWC_YAML:-}" ] && printf '%s' "${CM_VWC_YAML}" | kubectl apply -f - 2>/dev/null || true
  [ -n "${CM_MWC_YAML:-}" ] && printf '%s' "${CM_MWC_YAML}" | kubectl apply -f - 2>/dev/null || true
}
trap _restore_cm_webhooks EXIT

# Create self-signed ClusterIssuer (bootstrap only — do not use directly for app certs)
cat <<EOF | kubectl apply -f -
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: selfsigned-cluster-issuer
spec:
  selfSigned: {}
EOF

echo "Waiting for selfsigned-cluster-issuer to be Ready..."
for _i in $(seq 1 24); do
  _STATUS=$(kubectl get clusterissuer selfsigned-cluster-issuer \
    -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
  if [ "${_STATUS}" = "True" ]; then
    echo "selfsigned-cluster-issuer Ready"
    break
  fi
  if [ "${_i}" -eq 24 ]; then
    echo "ERROR: selfsigned-cluster-issuer not Ready after 2 minutes" >&2
    exit 1
  fi
  echo "  attempt ${_i}/24: status=${_STATUS}, waiting 5s..."
  sleep 5
done

# Create Root CA Certificate (self-signed, valid 10 years)
cat <<EOF | kubectl apply -f -
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: narwhal-root-ca
  namespace: platform-system
spec:
  isCA: true
  commonName: "Narwhal IDP Root CA"
  secretName: narwhal-root-ca-secret
  privateKey:
    algorithm: ECDSA
    size: 256
  issuerRef:
    name: selfsigned-cluster-issuer
    kind: ClusterIssuer
  duration: 87600h
  renewBefore: 8760h
EOF

echo "Waiting for Root CA certificate..."
for _i in $(seq 1 24); do
  _STATUS=$(kubectl get certificate narwhal-root-ca -n platform-system \
    -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
  if [ "${_STATUS}" = "True" ]; then
    echo "narwhal-root-ca Ready"
    break
  fi
  if [ "${_i}" -eq 24 ]; then
    echo "ERROR: narwhal-root-ca not Ready after 2 minutes" >&2
    exit 1
  fi
  echo "  attempt ${_i}/24: status=${_STATUS}, waiting 5s..."
  sleep 5
done

# Create CA ClusterIssuer (signs all application certificates)
cat <<EOF | kubectl apply -f -
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: narwhal-ca-issuer
spec:
  ca:
    secretName: narwhal-root-ca-secret
EOF

echo "Waiting for narwhal-ca-issuer to be Ready..."
for _i in $(seq 1 12); do
  _STATUS=$(kubectl get clusterissuer narwhal-ca-issuer \
    -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
  if [ "${_STATUS}" = "True" ]; then
    echo "narwhal-ca-issuer Ready"
    break
  fi
  if [ "${_i}" -eq 12 ]; then
    echo "ERROR: narwhal-ca-issuer not Ready after 1 minute" >&2
    exit 1
  fi
  echo "  attempt ${_i}/12: status=${_STATUS}, waiting 5s..."
  sleep 5
done

echo "cert-manager installed with CA issuer"

#=========================================
# APISIX (API Gateway — replaces Traefik + OAuth2-Proxy)
#=========================================
echo "=== Installing APISIX ==="

# Install APISIX CRDs with server-side apply to avoid field manager conflicts
echo "Applying APISIX CRDs (from apisix-ingress-controller chart)..."
# From the bundle, not `helm pull apisix/...`: a repo-qualified pull needs `helm repo add`
# to have run, and it never does on an airgapped node — the first offline run died here
# with "repo apisix not found". The bundle has carried this exact chart all along, and
# unpacking it locally also pins the version the way --version used to.
rm -rf /tmp/aic-chart && mkdir -p /tmp/aic-chart
tar xzf "$(chart apisix-ingress-controller)" -C /tmp/aic-chart
for f in /tmp/aic-chart/apisix-ingress-controller/crds/*.yaml; do
  kubectl apply --server-side --force-conflicts -f "${f}" 2>&1 | tail -1
done
rm -rf /tmp/aic-chart

# Deploy etcd + platform TLS Certificates (apisix-etcd-tls, apisix-etcd-client-tls,
# narwhal-wildcard-tls) while D5 cert-manager webhooks are still paused so Certificate
# CREATEs go through and apisix-etcd boots directly with HTTPS+mTLS Secrets present.
# D-ETCD-MTLS-BOOTSTRAP-RETRY: bounded retry loops around apisix-infra.yaml apply and
# deployment/apisix-etcd Available wait absorb transient bootstrap API/image-pull blips
# while failing closed (exit 1) after attempts exhaust (never || true).
# Cost: up to ~60s extra on persistent failure; escape hatch: inspect events and rerun 08-1.
echo "Deploying etcd and TLS Certificates for APISIX (webhooks still disabled)..."
APISIX_INFRA_OK=false
for attempt in 1 2 3 4 5; do
  if helm template narwhal-platform /home/vagrant/configs/gitops/charts/narwhal-platform \
    --set baseDomain="${DOMAIN}" --show-only templates/apisix-infra.yaml | kubectl apply -f -; then
    APISIX_INFRA_OK=true; break
  fi
  echo "apisix-infra.yaml apply attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${APISIX_INFRA_OK}" != true ]; then
  echo "ERROR: apisix-infra.yaml apply failed after 5 attempts." >&2
  exit 1
fi

for _cert in narwhal-wildcard-tls apisix-etcd-tls apisix-etcd-client-tls; do
  echo "Waiting for ${_cert} Certificate..."
  for _i in $(seq 1 36); do
    _STATUS=$(kubectl get certificate "${_cert}" -n platform-system \
      -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
    if [ "${_STATUS}" = "True" ]; then
      echo "${_cert} Ready"
      break
    fi
    if [ "${_i}" -eq 36 ]; then
      echo "ERROR: ${_cert} Certificate not Ready after 3 minutes" >&2
      exit 1
    fi
    echo "  attempt ${_i}/36: ${_cert} status=${_STATUS}, waiting 5s..."
    sleep 5
  done
done

# D5: Restore cert-manager webhook configurations now that all bootstrap Certificates are Ready.
# The webhooks protect ongoing cert lifecycle; restoring them ensures future Certificate
# renewals and GitOps-managed certs are properly validated.
echo "D5: Restoring cert-manager webhook configurations..."
_restore_cm_webhooks
trap - EXIT
echo "cert-manager webhook configurations restored"

# Wait for etcd to be ready (HTTPS+mTLS readinessProbe) with bounded retry
echo "Waiting for etcd..."
ETCD_WAIT_OK=false
for attempt in 1 2 3; do
  if kubectl wait --for=condition=Available deployment/apisix-etcd -n platform-system --timeout=180s; then
    ETCD_WAIT_OK=true; break
  fi
  echo "apisix-etcd Available wait attempt ${attempt}/3 failed, waiting 15s..."
  sleep 15
done
if [ "${ETCD_WAIT_OK}" != true ]; then
  echo "ERROR: deployment/apisix-etcd not Available after 3 attempts." >&2
  exit 1
fi

# Install APISIX + Ingress Controller (etcd.enabled=false → uses external etcd above)
# APISIX Admin API keys (D-apisix-key). Generated once, stored only in the apisix-admin-key
# Secret and consumed from it by APISIX (admin.credentials) and the ingress controller
# (existingSecret) -- no key literal lives in git or in Helm values. The public upstream
# default keys are never reused (resolve_apisix_keys replaces them), so re-running this script
# on a cluster that still holds the default is the rotation path; see
# scripts/cluster/rotate-apisix-admin-key.sh for the verified live rotation.
resolve_apisix_keys || { echo "ERROR: cannot resolve the APISIX admin keys (Secret read failed)." >&2; exit 1; }
echo "Creating apisix-admin-key secret..."
# Keys go through 0600 files, not --from-literal, so they never appear in argv / ps.
APISIX_KEY_DIR=$(mktemp -d)
( umask 077
  printf '%s' "${APISIX_ADMIN_KEY}" > "${APISIX_KEY_DIR}/key"
  printf '%s' "${APISIX_VIEWER_KEY}" > "${APISIX_KEY_DIR}/viewer" )
kubectl create secret generic apisix-admin-key \
  --namespace platform-system \
  --from-file=key="${APISIX_KEY_DIR}/key" \
  --from-file=viewer="${APISIX_KEY_DIR}/viewer" \
  --dry-run=client -o yaml | kubectl apply -f -
rm -rf "${APISIX_KEY_DIR}"

cat > /tmp/apisix-values.yaml << 'EOF'
apisix:
  enabled: true
  # D2: chart v3.1.0 defaults apisix.ssl.enabled=false; without this the rendered
  # config.yaml has no ssl block → 443/TLS never listens → Harbor push EOF, OIDC unreachable.
  ssl:
    enabled: true
    containerPort: 9443
  nginx:
    configurationSnippet:
      httpStart: |
        proxy_buffer_size 16k;
        proxy_buffers 8 16k;
        proxy_busy_buffers_size 32k;
  # D3: chart v3.1.0 has no top-level `admin:` key — Helm silently drops unknown keys,
  # so a sibling `admin:` block (as this file had) never reaches the chart at all; the
  # schema is `apisix.admin.{enabled,type,port,allow.ipList}` (verified via the pinned
  # chart values and template). `enabled`/`type`/`port` are explicit defaults
  # (ClusterIP/9180); `allow.ipList` is the operative restriction.
  admin:
    enabled: true
    type: ClusterIP
    port: 9180
    allow:
      ipList:
        - 127.0.0.1/32
        - "${POD_NETWORK_CIDR}"
    # Chart 3.1.0 defaults enable_admin_ui to true; the GitOps config.yaml does not enable it,
    # so keep the bootstrap render identical until Argo syncs.
    enable_admin_ui: false
    # Keys come from the apisix-admin-key Secret (env APISIX_ADMIN_KEY / APISIX_VIEWER_KEY);
    # the rendered config holds only the env placeholders.
    credentials:
      secretName: apisix-admin-key
      secretAdminKey: key
      secretViewerKey: viewer
# Top-level securityContext, init-conf & writable emptyDirs for APISIX container
# (chart v3.1.0 reads .Values.resources, .Values.securityContext, .Values.extraInitContainers,
# .Values.extraVolumes, .Values.extraVolumeMounts at top-level; D-NETWORKING-HARDENING, D-apisix-rofs).
# D-apisix-rofs (#726): readOnlyRootFilesystem=true requires writable emptyDirs for
# /usr/local/apisix/conf (populated at startup via init-conf cp -R, not cp -a which fails on
# /conf-rw/. times), /usr/local/apisix/logs, /tmp, and Nginx *_temp dirs. Chart renders
# extraVolumeMounts after its subPath config.yaml mount, and kubelet applies mounts by path
# depth so subPath config.yaml overlays on top of the /usr/local/apisix/conf emptyDir.
# Init container image pins apache/apisix:3.21.0-ubuntu (the actual top-level chart default
# rendered by deployment.yaml and mirrored in scripts/airgap/images.txt).
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  runAsNonRoot: true
  runAsUser: 636
  capabilities:
    drop:
      - ALL
  seccompProfile:
    type: RuntimeDefault
extraInitContainers:
  - name: init-conf
    image: "apache/apisix:3.21.0-ubuntu"
    imagePullPolicy: IfNotPresent
    command:
      - sh
      - -c
      - cp -R /usr/local/apisix/conf/. /conf-rw/
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: 636
      capabilities:
        drop:
          - ALL
      seccompProfile:
        type: RuntimeDefault
    resources:
      requests:
        cpu: 10m
        memory: 16Mi
      limits:
        cpu: 100m
        memory: 64Mi
    volumeMounts:
      - name: apisix-conf
        mountPath: /conf-rw
extraVolumes:
  - name: apisix-conf
    emptyDir: {}
  - name: apisix-logs
    emptyDir: {}
  - name: tmp
    emptyDir: {}
  - name: apisix-client-body-temp
    emptyDir: {}
  - name: apisix-proxy-temp
    emptyDir: {}
  - name: apisix-fastcgi-temp
    emptyDir: {}
  - name: apisix-uwsgi-temp
    emptyDir: {}
  - name: apisix-scgi-temp
    emptyDir: {}
  - name: narwhal-root-ca
    secret:
      secretName: narwhal-root-ca-secret
      items:
        - key: tls.crt
          path: tls.crt
  - name: apisix-etcd-client-tls
    secret:
      secretName: apisix-etcd-client-tls
extraVolumeMounts:
  - name: apisix-conf
    mountPath: /usr/local/apisix/conf
  - name: narwhal-root-ca
    mountPath: /usr/local/apisix/conf/cert/narwhal
    readOnly: true
  - name: apisix-etcd-client-tls
    mountPath: /etc/apisix/etcd-tls
    readOnly: true
  - name: apisix-logs
    mountPath: /usr/local/apisix/logs
  - name: tmp
    mountPath: /tmp
  - name: apisix-client-body-temp
    mountPath: /usr/local/apisix/client_body_temp
  - name: apisix-proxy-temp
    mountPath: /usr/local/apisix/proxy_temp
  - name: apisix-fastcgi-temp
    mountPath: /usr/local/apisix/fastcgi_temp
  - name: apisix-uwsgi-temp
    mountPath: /usr/local/apisix/uwsgi_temp
  - name: apisix-scgi-temp
    mountPath: /usr/local/apisix/scgi_temp
resources:
  requests:
    cpu: 100m
    memory: 256Mi
  limits:
    cpu: 500m
    memory: 512Mi
gateway:
  type: LoadBalancer
  annotations:
    metallb.universe.tf/loadBalancerIPs: "192.168.56.200"
  http:
    enabled: true
    servicePort: 80
    containerPort: 9080
  tls:
    enabled: true
    servicePort: 443
    containerPort: 9443
etcd:
  enabled: false
  prefix: "/apisix"
  timeout: 30
externalEtcd:
  user: ""
  host:
    - "https://apisix-etcd.platform-system.svc.cluster.local:2379"
ingressController:
  enabled: true
  image:
    repository: apache/apisix-ingress-controller
    tag: "1.8.4"
  config:
    apisix:
      serviceNamespace: platform-system
      adminAPIVersion: "v3"
    kubernetes:
      watchNamespaces: []
  resources:
    requests:
      cpu: 50m
      memory: 256Mi
    limits:
      cpu: 200m
      memory: 512Mi
tolerations:
  - key: "node.kubernetes.io/disk-pressure"
    operator: "Exists"
    effect: "NoSchedule"
EOF

sed -i "s|\${POD_NETWORK_CIDR}|${POD_NETWORK_CIDR}|g" /tmp/apisix-values.yaml
if grep -Fq '${' /tmp/apisix-values.yaml; then
  echo "ERROR: APISIX values contain an unexpanded shell variable." >&2
  exit 1
fi

APISIX_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install apisix "$(chart apisix)" \
    --force-conflicts \
    --namespace platform-system \
    --create-namespace \
    --version 3.1.0 \
    --skip-crds \
    -f /tmp/apisix-values.yaml; then
    APISIX_OK=true; break
  fi
  echo "APISIX install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${APISIX_OK}" != true ]; then
  echo "ERROR: APISIX install failed after 5 attempts." >&2
  exit 1
fi

rm /tmp/apisix-values.yaml

# Patch gateway service type (chart v3.1.0 ignores gateway.type value; uses service.type).
# Vagrant: LoadBalancer via MetalLB. Cloud: NodePort fronted by the Kakao worker LB.
if [ "${PROVIDER:-vagrant}" = "kakao" ]; then
  echo "Patching APISIX gateway service to NodePort (Kakao worker LB fronts it)..."
  kubectl patch svc apisix-gateway -n platform-system \
    -p '{"spec":{"type":"NodePort"}}' || true
else
  echo "Patching APISIX gateway service to LoadBalancer..."
  kubectl patch svc apisix-gateway -n platform-system \
    -p '{"spec":{"type":"LoadBalancer"},"metadata":{"annotations":{"metallb.universe.tf/loadBalancerIPs":"192.168.56.200"}}}' || true
fi
# D2: safety net only. `helm template` of chart 2.13.0 and 3.1.0 with these bootstrap values
# both render the 443→9443 port (gateway.tls.servicePort); patch it in idempotently only if a
# partial re-run left the svc without it (duplicate ports are rejected by the API server, so
# the || true is only for the rare case the svc doesn't exist yet).
echo "Ensuring APISIX gateway service has the 443/TLS port (D2: gateway.tls.* key)..."
# Capture, then test: grep -q on a kubectl pipe can SIGPIPE the producer under pipefail.
gw_ports=$(kubectl get svc apisix-gateway -n platform-system -o jsonpath='{.spec.ports[*].port}' 2>/dev/null || true)
grep -qw 443 <<<"${gw_ports}" || \
  kubectl patch svc apisix-gateway -n platform-system --type=json \
    -p '[{"op":"add","path":"/spec/ports/-","value":{"name":"apisix-gateway-tls","port":443,"protocol":"TCP","targetPort":9443}}]' || true

# Cloud: pin the exact nodePorts the Kakao worker LB target groups forward to (80->31080, 443->31443).
# Matched by port number (index-independent). Verify live that the chart didn't reassign them.
if [ "${PROVIDER:-vagrant}" = "kakao" ]; then
  echo "Pinning APISIX gateway nodePorts to 31080/31443 for the Kakao LB..."
  for attempt in 1 2 3 4 5; do
    PORTS_JSON=$(kubectl get svc apisix-gateway -n platform-system -o json 2>/dev/null | python3 -c '
import json,sys
svc=json.load(sys.stdin)
want={80:31080,443:31443}
ports=svc["spec"]["ports"]
for p in ports:
    if p.get("port") in want: p["nodePort"]=want[p["port"]]
print(json.dumps([{"op":"replace","path":"/spec/ports","value":ports}]))
' 2>/dev/null) || true
    if [ -n "${PORTS_JSON}" ] && kubectl patch svc apisix-gateway -n platform-system --type=json -p "${PORTS_JSON}" 2>/dev/null; then
      echo "APISIX nodePorts pinned (80->31080, 443->31443)"
      break
    fi
    echo "  nodePort pin attempt ${attempt}/5 failed, retrying..."; sleep 5
  done
fi

# Patch APISIX configmap: wire Narwhal Root CA trust and etcd mTLS client cert/key
# (chart v3.1.0 mounts etcd.auth.tls without readOnly=true; we use readOnly extraVolumeMounts
# and structured yq edits so bootstrap matches GitOps apisix.yaml exactly — KISA-ETCD-02 Stage 2).
echo "Patching APISIX configmap (HTTPS mTLS etcd + Narwhal Root CA trust)..."
APISIX_CFG_TMP=$(mktemp)
kubectl get configmap apisix -n platform-system -o jsonpath='{.data.config\.yaml}' > "${APISIX_CFG_TMP}"
yq -i '
  .apisix.ssl.ssl_trusted_certificate = "/usr/local/apisix/conf/cert/narwhal/tls.crt" |
  .deployment.etcd.host = ["https://apisix-etcd.platform-system.svc.cluster.local:2379"] |
  del(.deployment.etcd.user) |
  del(.deployment.etcd.password) |
  .deployment.etcd.tls.cert = "/etc/apisix/etcd-tls/tls.crt" |
  .deployment.etcd.tls.key = "/etc/apisix/etcd-tls/tls.key" |
  .deployment.etcd.tls.verify = true |
  .deployment.etcd.tls.sni = "apisix-etcd.platform-system.svc.cluster.local"
' "${APISIX_CFG_TMP}"
# Add Kubernetes Secret Provider (for $secret://kubernetes/k8s-1/... in ApisixRoute plugins)
if ! grep -q 'secret_providers' "${APISIX_CFG_TMP}"; then
  cat >> "${APISIX_CFG_TMP}" << 'SECEOF'

# Kubernetes Secret Provider — enables $secret://kubernetes/k8s-1/<secret>/<key> in routes
secret_providers:
  - name: kubernetes
    uid: k8s-1
    auth_type: serviceaccount
    apiservers:
      - https://kubernetes.default.svc
SECEOF
fi

kubectl create configmap apisix -n platform-system \
  --from-file="config.yaml=${APISIX_CFG_TMP}" \
  --dry-run=client -o yaml | kubectl apply -f -
rm -f "${APISIX_CFG_TMP}"

# Restart APISIX to pick up configmap changes
kubectl rollout restart deployment/apisix -n platform-system

# Wait for APISIX gateway to be ready
echo "Waiting for APISIX gateway..."
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=apisix -n platform-system --timeout=180s

echo "APISIX installed"

#=========================================
# APISIX Ingress Controller
# Note: apisix/apisix chart v3.1.0 uses kebab-case ingress-controller (v2.x, 1.5.0);
# Narwhal keeps the 1.x IC line (1.8.4, chart 0.14.1; 2.x stays frozen) installed separately below.
#=========================================
echo "=== Installing APISIX Ingress Controller ==="

# D-ic-mem: 256Mi limit OOMKilled the IC at startup (full resource sync, 17 routes/14 upstreams/192 svc+ing
# objects; steady state is ~83Mi). 512Mi limit gives the sync peak headroom; request 256Mi keeps the scheduler
# honest. Escape hatch: raise both here; do not drop the limit (worker nodes are 8GB).
# D-ic-resync (#714): chart 0.14.1 defaults apisixResourceSyncInterval=1h and
# kubernetes.resyncInterval=6h (verified in apisix-ingress-controller-0.14.1.tgz values/templates),
# leaving etcd divergence unhealed for hours. 5m/15m shortens the controller's periodic resync
# with low churn (it does not bound recovery in the controller start-up deadlock documented in
# docs/common/apisix-etcd-recovery.md); escape hatch: raise either duration here if 200m CPU limit sees pressure.
APISIX_INGRESS_CONTROLLER_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install apisix-ingress-controller "$(chart apisix-ingress-controller)" \
    --force-conflicts \
    --namespace platform-system \
    --version 0.14.1 \
    --skip-crds \
    --set image.repository=apache/apisix-ingress-controller \
    --set image.tag="1.8.4" \
    --set config.apisixResourceSyncInterval=5m \
    --set config.kubernetes.resyncInterval=15m \
    --set config.apisix.serviceNamespace=platform-system \
    --set config.apisix.serviceName=apisix-admin \
    --set config.apisix.existingSecret=apisix-admin-key \
    --set config.apisix.existingSecretAdminKeyKey=key \
    --set config.apisix.adminKey= \
    --set config.apisix.adminAPIVersion=v3 \
    --set resources.requests.cpu=50m \
    --set resources.requests.memory=256Mi \
    --set resources.limits.cpu=200m \
    --set resources.limits.memory=512Mi \
    --set securityContext.allowPrivilegeEscalation=false \
    --set 'securityContext.capabilities.drop[0]=ALL' \
    --set securityContext.seccompProfile.type=RuntimeDefault \
    --set securityContext.runAsNonRoot=true \
    --set securityContext.runAsUser=65532 \
    --set securityContext.runAsGroup=65532 \
    --set securityContext.readOnlyRootFilesystem=true; then
    APISIX_INGRESS_CONTROLLER_OK=true; break
  fi
  echo "APISIX ingress controller install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${APISIX_INGRESS_CONTROLLER_OK}" != true ]; then
  echo "ERROR: APISIX ingress controller install failed after 5 attempts." >&2
  exit 1
fi

# The controller reads the key from the Secret only at start: restart it when the key changed.
if [ "${APISIX_KEYS_GENERATED}" = true ]; then
  kubectl rollout restart deployment/apisix-ingress-controller -n platform-system
fi
echo "Waiting for APISIX ingress controller..."
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=apisix-ingress-controller \
  -n platform-system --timeout=120s || true

# These charts do not expose pod-template labels in their values schemas.
echo "Opting APISIX workloads out of ambient enrollment..."
for deployment in apisix apisix-ingress-controller; do
  kubectl patch deployment "${deployment}" -n platform-system --type=merge \
    -p '{"spec":{"template":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}'
done
for deployment in apisix apisix-ingress-controller; do
  kubectl rollout status "deployment/${deployment}" -n platform-system --timeout=180s
  # Template label, not `pods ... items[0]`: during a rollout items[0] can be the old
  # terminating pod, which made this check fail on a correctly patched Deployment.
  pod_label=$(kubectl get deployment "${deployment}" -n platform-system \
    -o jsonpath='{.spec.template.metadata.labels.istio\.io/dataplane-mode}' 2>/dev/null || true)
  if [ "${pod_label}" != none ]; then
    echo "ERROR: ${deployment} pod lacks istio.io/dataplane-mode=none." >&2
    exit 1
  fi
done

echo "APISIX ingress controller installed"

# Load-bearing: this policy also governs the gateway's data-plane ports (9080/9443, see
# the file's own header comment) — an `|| true` here used to let a bad apply pass silently
# and take every cluster ingress route dark. Fail loudly instead.
if [ ! -f "/home/vagrant/configs/gitops/resources/apisix-admin-ingress-policy.yaml" ]; then
  echo "ERROR: apisix-admin-ingress-policy.yaml is missing from the staged configs." >&2
  exit 1
fi
echo "Applying APISIX Admin API ingress NetworkPolicy..."
kubectl apply -f /home/vagrant/configs/gitops/resources/apisix-admin-ingress-policy.yaml

# KISA-ETCD-02 (Stage 1): isolate apisix-etcd:2379 to APISIX gateway pods from bootstrap,
# before ArgoCD exists. Fail loudly if the staged manifest is missing or rejected.
if [ ! -f "/home/vagrant/configs/gitops/resources/apisix-etcd-ingress-policy.yaml" ]; then
  echo "ERROR: apisix-etcd-ingress-policy.yaml is missing from the staged configs." >&2
  exit 1
fi
echo "Applying APISIX etcd ingress NetworkPolicy..."
kubectl apply -f /home/vagrant/configs/gitops/resources/apisix-etcd-ingress-policy.yaml

echo "=== Networking Apps Installation Complete ==="
