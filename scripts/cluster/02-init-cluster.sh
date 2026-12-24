#!/bin/bash
set -euo pipefail

# shellcheck source=scripts/common/lib-topology.sh
source /home/vagrant/scripts/common/lib-topology.sh

VIP_ADDRESS="${VIP_ADDRESS:-192.168.56.100}"
MASTER_COUNT="${MASTER_COUNT:-3}"
MASTER_IP_BASE="${MASTER_IP_BASE:-192.168.56.1}"
POD_NETWORK_CIDR="${POD_NETWORK_CIDR:-10.244.0.0/16}"
SERVICE_CIDR="${SERVICE_CIDR:-10.96.0.0/12}"
DOMAIN="${DOMAIN:-local.narwhal.internal}"
# `kubernetesVersion: stable` made kubeadm resolve the version over the internet
# (dl.k8s.io/release/stable.txt). It fails safe — falls back to the kubeadm binary's own
# version — so offline it only printed a warning, but it meant the control plane version
# was decided by a network lookup that nothing pinned. Same value 03-k8s-install.sh pins
# the packages to, so config and binaries cannot disagree.
K8S_PATCH_VERSION="${K8S_PATCH_VERSION:-1.38.0}"

# Compute master-1's real IP
MASTER1_IP="${MASTER_IP_BASE}0"

# D-authmig: OIDC Configuration (Keycloak — migrated from Authentik)
# K8s 1.35+ requires HTTPS for --oidc-issuer-url; HTTP causes API server crash
OIDC_ISSUER_URL="${OIDC_ISSUER_URL:-https://keycloak.${DOMAIN}/realms/narwhal}"
OIDC_CLIENT_ID="${OIDC_CLIENT_ID:-kubernetes}"

echo "=== Kubernetes Cluster Initialization ==="
echo "VIP Address: ${VIP_ADDRESS}"
echo "Master-1 IP: ${MASTER1_IP}"
echo "Master Count: ${MASTER_COUNT}"
echo "OIDC Issuer: ${OIDC_ISSUER_URL}"

# Build certSANs dynamically
CERT_SANS="
    - \"${VIP_ADDRESS}\"
    - \"narwhal-vip\"
    - \"narwhal-master\"
    - \"localhost\"
    - \"127.0.0.1\""

for i in $(seq 1 "${MASTER_COUNT}"); do
  MASTER_IP="${MASTER_IP_BASE}$((i - 1))"
  MASTER_HOSTNAME="narwhal-master-${i}"
  CERT_SANS="${CERT_SANS}
    - \"${MASTER_IP}\"
    - \"${MASTER_HOSTNAME}\""
done

# ── CIS 1.2.30 / 1.2.19-22: Secret encryption-at-rest + API audit logging ──
# Write the EncryptionConfiguration + audit policy BEFORE kubeadm init (the apiServer
# extraVolumes above hostPath-mount these dirs). The AES-CBC key is generated ONCE and
# persisted — re-provisions must NOT regenerate it or existing encrypted Secrets become
# unreadable. The config is staged to /home/vagrant so joining masters fetch the SAME key.
sudo mkdir -p /etc/kubernetes/enc /etc/kubernetes/audit /var/log/kubernetes/audit
sudo install -d -o root -g root -m 700 /etc/kubernetes/admission
cat <<'ERLEOF' | sudo tee /etc/kubernetes/admission/admission-config.yaml >/dev/null
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: EventRateLimit
    configuration:
      apiVersion: eventratelimit.admission.k8s.io/v1alpha1
      kind: Configuration
      limits:
        - {type: Server, qps: 500, burst: 1000}
        - {type: Namespace, qps: 50, burst: 100, cacheSize: 2000}
ERLEOF
sudo chown root:root /etc/kubernetes/admission/admission-config.yaml
sudo chmod 600 /etc/kubernetes/admission/admission-config.yaml
if [[ ! -f /etc/kubernetes/enc/encryption-config.yaml ]]; then
  ENC_KEY=$(head -c 32 /dev/urandom | base64)
  (
    umask 077
    cat <<ENCEOF | sudo tee /etc/kubernetes/enc/encryption-config.yaml >/dev/null
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: ${ENC_KEY}
      - identity: {}
ENCEOF
  )
  sudo chmod 600 /etc/kubernetes/enc/encryption-config.yaml
fi
# Keep a separately permissioned copy of the active key for file-permission auditing and
# break-glass inventory. The EncryptionConfiguration remains the apiserver source of truth.
(
  umask 077
  sudo yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[0].secret' \
    /etc/kubernetes/enc/encryption-config.yaml | sudo tee /etc/kubernetes/enc/encryption-key >/dev/null
)
sudo chown root:root /etc/kubernetes/enc/encryption-key
sudo chmod 600 /etc/kubernetes/enc/encryption-key
# D-AUDIT-STREAM (#1147): exec/attach/port-forward over WebSocket are GET (verb get), so the pod/service/node
# stream and proxy subresources must match BEFORE the get/list/watch None rule. Cost: the command arguments
# (requestURI) are in the audit log. Change BOTH 02 scripts together (R509); existing clusters:
# docs/common/unified-observability-contract.md.
cat <<'AUDEOF' | sudo tee /etc/kubernetes/audit/audit-policy.yaml >/dev/null
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
  - level: None
    nonResourceURLs: ["/healthz*", "/livez*", "/readyz*", "/version", "/metrics", "/openapi*"]
  - level: Metadata
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "services/proxy", "nodes/proxy"]
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps", "serviceaccounts"]
      - group: "rbac.authorization.k8s.io"
        resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
  - level: None
    verbs: ["get", "list", "watch"]
  - level: Metadata
AUDEOF
# Stage the encryption config so joining control-plane nodes fetch the SAME key.
(
  umask 077
  sudo install -o vagrant -g vagrant -m 600 /etc/kubernetes/enc/encryption-config.yaml /home/vagrant/encryption-config.yaml
  sudo install -o vagrant -g vagrant -m 600 /etc/kubernetes/admission/admission-config.yaml /home/vagrant/admission-config.yaml
)

# D-CP-STATIC-POD-SC / D-CP-ETCD-OPTIN: install kubeadm v1beta4 strategic patches for the three
# API/controller/scheduler static Pods BEFORE kubeadm init; etcd is intentionally left untouched
# (2026-11-28 trial: the 2026-11-29 RCA established kube-apiserver without NET_BIND_SERVICE as the
# cause, not etcd; etcd stays opt-in because a restart takes a single-node API down).
# D-CP-READONLY-ROOTFS gap: etcd gets no readOnlyRootFilesystem on a fresh install until
# `scripts/ops/apply-control-plane-security-context.sh --component etcd` is run (KSV014 stays flagged on etcd).
KUBEADM_PATCH_SRC="${STAGE_DIR:-/home/vagrant}/scripts/ops/lib/kubeadm-patches"
if [[ ! -d "${KUBEADM_PATCH_SRC}" ]]; then
  KUBEADM_PATCH_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../ops/lib/kubeadm-patches" 2>/dev/null && pwd || true)"
fi
sudo install -d -o root -g root -m 700 /etc/kubernetes/patches
for patch_file in \
  kube-apiserver+strategic.yaml \
  kube-controller-manager+strategic.yaml \
  kube-scheduler+strategic.yaml; do
  if [[ ! -r "${KUBEADM_PATCH_SRC}/${patch_file}" ]]; then
    echo "ERROR: missing kubeadm strategic patch: ${KUBEADM_PATCH_SRC}/${patch_file}" >&2
    exit 1
  fi
  sudo install -o root -g root -m 600 "${KUBEADM_PATCH_SRC}/${patch_file}" "/etc/kubernetes/patches/${patch_file}"
done

# D-KUBELET-KERNEL-DEFAULTS (CIS 4.2.6): enforce and verify the 6 required sysctls BEFORE
# kubeadm init starts kubelet with protectKernelDefaults=true (guards nodes whose base stage
# ran an older 01-prerequisites.sh).
KUBELET_KERNEL_LIB="${STAGE_DIR:-/home/vagrant}/scripts/common/lib-kubelet-kernel-defaults.sh"
if [[ ! -r "${KUBELET_KERNEL_LIB}" ]]; then
  KUBELET_KERNEL_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")/../common" 2>/dev/null && pwd || true)/lib-kubelet-kernel-defaults.sh"
fi
if [[ ! -r "${KUBELET_KERNEL_LIB}" ]]; then
  echo "ERROR: lib-kubelet-kernel-defaults.sh not readable at ${KUBELET_KERNEL_LIB}" >&2
  exit 1
fi
# shellcheck source=scripts/common/lib-kubelet-kernel-defaults.sh
source "${KUBELET_KERNEL_LIB}"
ensure_kubelet_kernel_defaults

# Generate kubeadm config for HA setup
cat <<EOF > /tmp/kubeadm-config.yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
kubernetesVersion: v${K8S_PATCH_VERSION}
controlPlaneEndpoint: "${VIP_ADDRESS}:6443"
networking:
  podSubnet: "${POD_NETWORK_CIDR}"
  serviceSubnet: "${SERVICE_CIDR}"
apiServer:
  certSANs:${CERT_SANS}
  extraArgs:
    # D-R416-ORDER: kubelet CA trust is applied by 03-cni-install after serving
    # TLS verifies. Cost: bootstrap uses fallback TLS. Escape: stage 3 rollback.
    # CIS 1.2.18 — disable the profiling (pprof) endpoint; not needed in prod, removes a
    # debug/DoS surface. (Live cluster also patched on all masters.) NOTE: when enabling
    # the OIDC args below, merge them into THIS extraArgs list (one key only).
    - name: profiling
      value: "false"
    - name: authorization-mode
      value: "Node,RBAC"
    - name: enable-admission-plugins
      value: "NodeRestriction,EventRateLimit"
    # D-ERL: bound API event writes at server and namespace scope. Cost: excess
    # Event writes receive 429; escape hatch: tune these budgets after measuring.
    - name: admission-control-config-file
      value: /etc/kubernetes/admission/admission-config.yaml
    # CIS 1.2.30 — encrypt Secrets at rest; CIS 1.2.19-22 — API audit logging.
    # Referenced files are written below on master-1 and fetched by joining masters
    # (02-join-control-plane.sh) so all apiservers share the SAME encryption key.
    - name: encryption-provider-config
      value: /etc/kubernetes/enc/encryption-config.yaml
    - name: audit-policy-file
      value: /etc/kubernetes/audit/audit-policy.yaml
    - name: audit-log-path
      value: /var/log/kubernetes/audit/audit.log
    - name: audit-log-maxage
      value: "30"
    - name: audit-log-maxbackup
      value: "10"
    # D-1160-AUDIT-SIZE (#1160, R512): alloy-logs reads audit.log only, so a file rotated away before it is read is
    # lost (kind trial, 200 requests of 6 MB: 40 read at 100, all 200 at 1000). maxbackup stays 10 (CIS 1.2.21 needs
    # >= 10), so the directory is bounded by maxsize: 11 files (measured peak 10982 MB; allow 13 GiB). Safe: a burst
    # of up to about one file (1 GB) before Alloy catches up, at any fill; beyond that a whole file can be lost (200
    # lines from an 872 MB fill survived once, 400 lines lost 166). Existing clusters: docs/common/unified-observability-contract.md.
    - name: audit-log-maxsize
      value: "1000"
  extraVolumes:
    - name: enc
      hostPath: /etc/kubernetes/enc
      mountPath: /etc/kubernetes/enc
      readOnly: true
      pathType: DirectoryOrCreate
    - name: admission
      hostPath: /etc/kubernetes/admission
      mountPath: /etc/kubernetes/admission
      readOnly: true
      pathType: DirectoryOrCreate
    - name: audit-policy
      hostPath: /etc/kubernetes/audit
      mountPath: /etc/kubernetes/audit
      readOnly: true
      pathType: DirectoryOrCreate
    - name: audit-log
      hostPath: /var/log/kubernetes/audit
      mountPath: /var/log/kubernetes/audit
      pathType: DirectoryOrCreate
# OIDC configuration - DISABLED at init time.
# K8s 1.35+ requires HTTPS for --oidc-issuer-url. Enable after cert-manager
# provisions TLS certificates for Keycloak (see 11-keycloak.sh).
# extraArgs:
#   - name: oidc-issuer-url
#     value: "${OIDC_ISSUER_URL}"
#   - name: oidc-client-id
#     value: "${OIDC_CLIENT_ID}"
#   - name: oidc-username-claim
#     value: "preferred_username"
#   - name: oidc-username-prefix
#     value: "oidc:"
#   - name: oidc-groups-claim
#     value: "groups"
#   - name: oidc-groups-prefix
#     value: "oidc:"
# D610-3: kubeadm joins inherit this ClusterConfiguration; scrape etcd HTTP metrics,
# not the client TLS API (2379). Cost: node-network metrics exposure; firewall 2381.
# Escape: restore http://127.0.0.1:2381 and disable kubeEtcd (notification-channels runbook).
etcd:
  local:
    extraArgs:
      - name: listen-metrics-urls
        value: "http://0.0.0.0:2381"
controllerManager:
  extraArgs:
    # D-R416-ROTATE: pin the v1.35 default for CIS 1.3.6 without changing behavior.
    # Joins inherit it. Cost: revisit on gate removal. Escape: remove the pin.
    - name: feature-gates
      value: "RotateKubeletServerCertificate=true"
    # D1: CIS 1.3.1 explicit upstream default; cost: retains up to 12500 terminated
    # pods (no retention change). Escape: change after measuring API/etcd load.
    - name: terminated-pod-gc-threshold
      value: "12500"
    # bind-address 0.0.0.0 so Prometheus (running off the control-plane node) can scrape
    # /metrics. kubeadm defaults these to 127.0.0.1, which makes them unreachable and fires
    # KubeControllerManagerInstanceUnreachable / KubeSchedulerInstanceUnreachable + TargetDown.
    - name: bind-address
      value: "0.0.0.0"
    # CIS 1.3.2 — disable profiling endpoint.
    - name: profiling
      value: "false"
scheduler:
  extraArgs:
    - name: bind-address
      value: "0.0.0.0"
    # CIS 1.4.1 — disable profiling endpoint.
    - name: profiling
      value: "false"
---
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
localAPIEndpoint:
  advertiseAddress: "${MASTER1_IP}"
  bindPort: 6443
nodeRegistration:
  criSocket: "unix:///run/containerd/containerd.sock"
# D-CP-STATIC-POD-SC / D-CP-ETCD-OPTIN: apply strategic patches for allowPrivilegeEscalation: false,
# capabilities.drop: [ALL], and RuntimeDefault seccomp to kube-apiserver, kube-controller-manager,
# and kube-scheduler. etcd is deferred and rendered unmodified by kubeadm.
# Cost: KSV012/020/021 stay accepted until kubeadm RootlessControlPlane is GA; etcd KSV001/003/004 remain actionable.
# Escape: remove patches.directory or patch files.
patches:
  directory: /etc/kubernetes/patches
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
cgroupDriver: systemd
# D-KUBELET-AUTH-BASELINE (#113, R451): every kubelet authn/authz value is explicit, not a kubeadm
# default. Cost: a drift between this block and kubeadm's own default (clientCAFile) is now a
# config change, not silent. Escape: drop the line; kubeadm re-defaults it to the same CA.
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
readOnlyPort: 0
# D-KUBELET-KERNEL-DEFAULTS (CIS 4.2.6): enforce kernel sysctl defaults verified before
# kubeadm init/join via 95-kubelet-kernel-defaults.conf. Cost: kubelet refuses startup if
# any of the 6 sysctls drifts. Escape: apply-kubelet-kernel-defaults.sh --rollback.
protectKernelDefaults: true
serverTLSBootstrap: true
EOF

# D-SINGLE-NODE-PODS: all platform pods share one kubelet; default 110 is too small.
# Cost: higher pod density; escape hatch: ha retains the upstream kubelet default.
if [ "${NARWHAL_TOPOLOGY:-ha}" = single ]; then
  yq -i '(select(.kind == "KubeletConfiguration") | .maxPods) = 200' /tmp/kubeadm-config.yaml
fi

# On cloud the Kakao LB owns the VIP (no local L2 interface binding); leave empty.
if [ "${PROVIDER:-vagrant}" = "kakao" ]; then
  VIP_INTERFACE=""
else
  VIP_INTERFACE=$(ip -o addr show | grep "192\.168\.56\." | awk '{print $2}' | head -1)
fi

# D17: idempotency guard — up.sh's node-readiness loop can call `vagrant
# provision master-1` again while Cilium/CNI is still converging (kubectl
# reporting a node NotReady doesn't mean provisioning failed). `kubeadm init`
# is not idempotent and hard-fails preflight ("Port 6443 is in use", "/etc/
# kubernetes/manifests/*.yaml already exists", "/var/lib/etcd is not empty")
# on an already-initialized node. Skip straight to regenerating the join
# commands (safe/idempotent — new tokens, same cert-key) rather than the
# init phase, since a fresh reprovision may legitimately want a refreshed
# join-command.sh even though the cluster itself is already up.
if [[ -f /etc/kubernetes/admin.conf ]]; then
  echo "Cluster already initialized (admin.conf present) — skipping kubeadm init"
else
  # Temporarily bind VIP to the interface so kubeadm can use it as controlPlaneEndpoint
  # kube-vip will take over VIP management after init.
  # Cloud: the Kakao LB already answers VIP:6443 (routes to this master once the
  # apiserver is up), so no local bind is needed or allowed.
  if [ "${PROVIDER:-vagrant}" != "kakao" ]; then
    vip_if_addrs=$(ip addr show "${VIP_INTERFACE}" 2>/dev/null || true)
    if ! grep -q "${VIP_ADDRESS}" <<<"${vip_if_addrs}"; then
      echo "Adding VIP ${VIP_ADDRESS} to ${VIP_INTERFACE} for bootstrap..."
      sudo ip addr add "${VIP_ADDRESS}/32" dev "${VIP_INTERFACE}"
    fi
  fi

  # Initialize cluster (skip kube-proxy for Cilium replacement, upload certs for HA)
  # D2: the desired render above also describes post-CNI kubelets. The first
  # kubelet needs its self-signed fallback until the pod-network approver is up.
  # Cost: a second config and restart. Escape hatch: the ops script can roll back.
  install -d -m 700 /var/lib/narwhal/kubelet-serving-tls
  # D-INIT-TAINT-RERUN: keep this unconditional and before `kubeadm init`. The taint block below also reads it,
  # so an init that stops halfway still has its control plane untainted by the rerun.
  touch /var/lib/narwhal/kubelet-serving-tls/bootstrap-pending
  yq 'del(select(.kind == "KubeletConfiguration").serverTLSBootstrap)' \
    /tmp/kubeadm-config.yaml > /tmp/kubeadm-initial-config.yaml
  # D-NO-SECRET-OUTPUT (R501): kubeadm prints the bootstrap token, the upload-certs key and a ready-made
  # join command, and the host keeps this output in 0644 log files. The two --skip-*-print flags make kubeadm
  # withhold them; the sed is a second layer in case a kubeadm version still prints one of the known shapes;
  # the join material itself is still written to the join files below. pipefail keeps kubeadm's exit status.
  # Cost: the console no longer shows a ready-made join command. Escape hatch: read the live values on master-1.
  sudo kubeadm init --config=/tmp/kubeadm-initial-config.yaml --skip-phases=addon/kube-proxy \
    --skip-token-print --skip-certificate-key-print --upload-certs 2>&1 \
    | sed -u -E \
      -e 's/(Using token:)[[:space:]]*[^[:space:]]+/\1 <redacted>/' \
      -e 's/(--token|--certificate-key)([[:space:]=]+)[^[:space:]\\]+/\1\2<redacted>/g' \
      -e '/Using certificate key:[[:space:]]*$/{' -e n -e 's/^.*$/<redacted>/' -e '}' \
      -e 's/(Using certificate key:)[[:space:]]*[^[:space:]]+/\1 <redacted>/'
fi

# Bound the apiserver's heap before anything else lands on this node. kubeadm gives it no
# memory request and no ceiling, so it grows until the node is out and the kernel starts
# culling BestEffort pods instead. See the script for the measurements.
# Absolute path, like every other cross-script reference here (see the lib.sh
# sources). Vagrant copies a provisioner script to /tmp/vagrant-shell and runs it
# from there, so BASH_SOURCE resolves to /tmp and the sibling is not beside it:
# clean installs died with "/tmp/patch-apiserver-memory.sh: No such file or
# directory" right after kubeadm init, leaving no kubeconfig and no join files.
/home/vagrant/scripts/cluster/patch-apiserver-memory.sh

# Configure kubeconfig for vagrant user
mkdir -p /home/vagrant/.kube
# -f, not -i: these scripts run with no tty, so `cp -i` on an existing kubeconfig
# asks a question nobody can answer and the script dies. Both of these are
# re-runnable by design (the init guard above skips kubeadm and falls straight
# through to here), so overwriting from admin.conf is exactly what is wanted.
sudo cp -f /etc/kubernetes/admin.conf /home/vagrant/.kube/config
sudo chown vagrant:vagrant /home/vagrant/.kube/config

# Create local kubeconfig for provisioning (uses local IP, not VIP)
# When master-2 joins, kube-vip leader election can briefly disrupt the VIP.
# Provisioning scripts on master-1 must continue working during VIP transitions.
sudo cp /etc/kubernetes/admin.conf /home/vagrant/.kube/config-local
sudo sed -i "s|${VIP_ADDRESS}:6443|${MASTER1_IP}:6443|" /home/vagrant/.kube/config-local
sudo chown vagrant:vagrant /home/vagrant/.kube/config-local

# Configure kubeconfig for root
sudo mkdir -p /root/.kube
sudo cp -f /etc/kubernetes/admin.conf /root/.kube/config

# Remove control-plane NoSchedule taint so platform apps can run on master
# During initial provisioning, no workers exist yet. All pods must schedule on master.
# D-INIT-TAINT-RERUN (#1167): in HA, remove it only while bootstrap-pending exists. This script writes that
# file before `kubeadm init`, and 03-cni-install renames it once the CNI is up, before it publishes the join
# files: while it exists this is a fresh or resumed Phase 1. Afterwards the taint belongs to Phase 2 or the
# operator, and a rerun (up.sh re-provisions a NotReady master-1) leaves it as it is. single keeps this node
# schedulable on every provision. Cost: a hand-added taint is removed while the bootstrap is unfinished.
# Escape hatch: kubectl taint nodes --all node-role.kubernetes.io/control-plane-
if [ "${NARWHAL_TOPOLOGY:-ha}" = "single" ] || [[ -f /var/lib/narwhal/kubelet-serving-tls/bootstrap-pending ]]; then
  echo "Removing control-plane NoSchedule taint for dev environment..."
  kubectl taint nodes --all node-role.kubernetes.io/control-plane- 2>/dev/null || true
else
  echo "Control-plane bootstrap already finished — leaving node taints unchanged"
fi

# D-SINGLE-LB-ANNOUNCE: the sole control plane must announce MetalLB IPs to the host.
# Cost: control-plane LB traffic in single; escape hatch: use HA with worker announcers.
if [ "${NARWHAL_TOPOLOGY:-ha}" = "single" ]; then
  kubectl label nodes --all node.kubernetes.io/exclude-from-external-load-balancers-
fi

# Cloud uses the Kakao LB as the control-plane VIP; kube-vip (L2/ARP) is skipped.
# The block below (manifest + VIP-reachability wait) only applies to Vagrant.
if [ "${PROVIDER:-vagrant}" != "kakao" ]; then
# Create kube-vip manifest (deferred from 00-kube-vip.sh to avoid chicken-and-egg)
# Now that kubeadm init succeeded, API server is running and admin.conf exists
echo "Creating kube-vip manifest with full HA mode..."

# Read config saved by 00-kube-vip.sh
# shellcheck source=/dev/null
source /etc/kube-vip-bootstrap.env

# Create kube-vip kubeconfig that uses local master IP (not VIP)
# Avoids circular dependency: kube-vip needs API to bind VIP, but API uses VIP
sudo cp /etc/kubernetes/admin.conf /etc/kubernetes/kube-vip.conf
sudo sed -i "s|${VIP_ADDRESS}:6443|${MASTER1_IP}:6443|" /etc/kubernetes/kube-vip.conf

cat <<EOF | sudo tee /etc/kubernetes/manifests/kube-vip.yaml
apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  labels:
    k8s-app: kube-vip
spec:
  hostNetwork: true
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: kube-vip
    image: ${KUBE_VIP_IMAGE}
    imagePullPolicy: IfNotPresent
    args:
    - manager
    env:
    - name: vip_arp
      value: "true"
    - name: port
      value: "6443"
    - name: vip_interface
      value: "${VIP_INTERFACE}"
    - name: vip_subnet
      value: "32"
    - name: cp_enable
      value: "true"
    - name: cp_namespace
      value: kube-system
    - name: vip_ddns
      value: "false"
    - name: svc_enable
      value: "false"
    - name: svc_leasename
      value: plndr-svcs-lock
    - name: vip_leasename
      value: plndr-cp-lock
    - name: vip_leaderelection
      value: "true"
    - name: address
      value: "${VIP_ADDRESS}"
    - name: prometheus_server
      value: :2112
    # Without a resources block kube-vip lands in the BestEffort QoS class, which gives it
    # the highest oom_score_adj on the node — so the kernel kills the thing holding the
    # control-plane VIP first whenever a master runs short. Measured steady state is
    # 19-48Mi; the limit is deliberately far above that because losing kube-vip costs the
    # API endpoint, while a little unused headroom costs nothing.
    resources:
      requests:
        cpu: 25m
        memory: 64Mi
      limits:
        memory: 256Mi
    # D-PSA-BATCH-C (KSV001/003/004/030/104): the live process held the containerd default set plus
    # NET_ADMIN/NET_RAW (CapEff a80435fb); ARP and netlink need only those two. Keep in sync with
    # 02-join-control-plane.sh (R411). Escape hatch: delete drop/allowPrivilegeEscalation and the pod-level block.
    securityContext:
      allowPrivilegeEscalation: false
      # D-CP-READONLY-ROOTFS (R439, KSV014): kube-vip writes nothing locally (kubeconfig mount is read-only; leases go via the API).
      readOnlyRootFilesystem: true
      # D1 (KSV021): UID 0 owns the 0600 kubeconfig and uses its owner-read bit.
      # A separate primary GID clears the finding. Remove runAsGroup to revert the GID.
      runAsUser: 0
      runAsGroup: 10100
      capabilities:
        drop:
        - ALL
        add:
        - NET_ADMIN
        - NET_RAW
    volumeMounts:
    - name: kubeconfig
      mountPath: /.kube/config
      readOnly: true
  volumes:
  - name: kubeconfig
    hostPath:
      path: /etc/kubernetes/kube-vip.conf
      type: File
EOF

# Wait for kube-vip to start and take over VIP management.
# kube-vip briefly deletes the bootstrap VIP before re-adding it under its own
# management; on Ubuntu 26.04 (kernel 7.0) this transition can exceed a fixed sleep,
# leaving the VIP momentarily unreachable when the following kubeadm token commands
# (which talk to the VIP via admin.conf) run. Poll the VIP API until it is reachable.
echo "Waiting for kube-vip to take over VIP..."
for i in $(seq 1 30); do
  if curl -sk --max-time 3 "https://${VIP_ADDRESS}:6443/healthz" >/dev/null 2>&1; then
    echo "kube-vip VIP API reachable (attempt ${i}/30)"
    break
  fi
  echo "  VIP not ready yet, retrying... (${i}/30)"
  sleep 5
done
fi  # end kube-vip block (Vagrant only)

# Save join command for workers.
# Use the local-IP kubeconfig (not the VIP): on Ubuntu 26.04 the VIP path adds enough
# latency that kubeadm's client rate limiter hits a context deadline during the heavier
# upload-certs API calls. The local endpoint is fast and avoids the kube-vip round-trip.
LOCAL_KUBECONFIG=/home/vagrant/.kube/config-local
JOIN_SUFFIX=""
serving_state=/var/lib/narwhal/kubelet-serving-tls
if [[ -f "${serving_state}/bootstrap-pending" || -f "${serving_state}/join-pending" ]]; then
  # 03-cni-install publishes these after the first node is serving a signed cert.
  JOIN_SUFFIX=.pending
fi
# D-1142-JOIN-FILE (#1142): both join files hold secrets. They exist as 700, owner vagrant (who fetches them
# with scp), before the first byte is written; the redirect keeps mode and owner, and so does the rename in
# 03-cni-install.sh.
sudo install -o vagrant -g vagrant -m 700 /dev/null "/home/vagrant/join-command.sh${JOIN_SUFFIX}"
kubeadm token create --print-join-command --kubeconfig "${LOCAL_KUBECONFIG}" > "/home/vagrant/join-command.sh${JOIN_SUFFIX}"

# Generate join command for additional control plane nodes.
#
# --config is not optional. Without it kubeadm builds a default InitConfiguration whose
# advertiseAddress is empty and infers one from the default route; on an airgapped node
# there is no default route, so it settles on 0.0.0.0 and then rejects its own choice:
#   WARNING: could not obtain a bind address for the API Server: no default routes found
#   error: cannot use "0.0.0.0" as the bind address for the API Server
# Online this never surfaced because the inference quietly picked the NAT interface — a
# different address than the one `kubeadm init` was given, and nothing said so. Reading the
# same config the cluster was initialized with makes the phase deterministic either way.
CERT_KEY=$(sudo kubeadm init phase upload-certs --upload-certs \
  --config=/tmp/kubeadm-config.yaml --kubeconfig "${LOCAL_KUBECONFIG}" | tail -1)
JOIN_CMD=$(kubeadm token create --print-join-command --kubeconfig "${LOCAL_KUBECONFIG}")
sudo install -o vagrant -g vagrant -m 700 /dev/null "/home/vagrant/join-control-plane.sh${JOIN_SUFFIX}"
echo "${JOIN_CMD} --control-plane --certificate-key ${CERT_KEY} --ignore-preflight-errors=all" > "/home/vagrant/join-control-plane.sh${JOIN_SUFFIX}"

# Harden node file permissions (CIS 1.1.9, 1.1.12, 4.1.1, 4.1.7, 4.1.9).
# Non-fatal: failures must not block provisioning.
HARDEN_SCRIPT="${STAGE_DIR:-/home/vagrant}/scripts/cluster/harden-node-files.sh"
if [ ! -f "${HARDEN_SCRIPT}" ]; then
  HARDEN_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/harden-node-files.sh"
fi
if [ -f "${HARDEN_SCRIPT}" ]; then
  bash "${HARDEN_SCRIPT}" || echo "WARN: harden-node-files.sh reported issues, continuing..."
fi

echo "=== Cluster Initialization Done ==="
echo "Worker join command: /home/vagrant/join-command.sh${JOIN_SUFFIX}"
echo "Control plane join command: /home/vagrant/join-control-plane.sh${JOIN_SUFFIX}"
