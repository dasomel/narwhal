#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh

# Same retry() as 03-k8s-install.sh and 03-cni-install.sh. These downloads cross the
# bastion proxy to a public CDN and fail transiently; without a retry one flaky fetch
# fails the whole stage.
retry() {
  local n=1 max=5
  until "$@"; do
    if [ "$n" -ge "$max" ]; then
      echo "ERROR: command failed after ${max} attempts: $*" >&2
      return 1
    fi
    echo "  attempt ${n}/${max} failed, retrying in 15s..." >&2
    n=$((n + 1))
    sleep 15
  done
}


NFS_SERVER_IP="${NFS_SERVER_IP:-192.168.56.10}"
NFS_SHARE_PATH="${NFS_SHARE_PATH:-/srv/nfs/k8s}"

# Component versions
METRICS_SERVER_VERSION="${METRICS_SERVER_VERSION:-v0.9.1}"
CSI_DRIVER_NFS_VERSION="${CSI_DRIVER_NFS_VERSION:-4.13.6}"
echo "=== Installing Kubernetes Addons ==="

# Use local kubeconfig (bypasses VIP) to avoid disruption during master-2 join
export KUBECONFIG=/home/vagrant/.kube/config-local

# Install Helm if not installed. The version is pinned where the binary is produced
# (scripts/airgap/07-save-binaries.sh); a second literal here would only drift.
if ! command -v helm &> /dev/null; then
  install_bin helm
fi

#=========================================
# Metrics Server
#=========================================
echo "=== Installing Metrics Server ${METRICS_SERVER_VERSION} ==="

# D-NSA-112-MS-NS: NSA 1.12 (KSV037) flags every workload and Service in kube-system, so
# metrics-server runs in platform-system. The upstream manifest is rewritten on apply: all
# namespaced objects move, every subject and the APIService service ref follow, and only the
# metrics-server-auth-reader RoleBinding stays in kube-system (it grants
# extension-apiserver-authentication-reader, a kube-system Role). Cost: the checksum-pinned
# upstream file is transformed here instead of applied verbatim. Escape hatch:
# scripts/ops/move-system-addons.sh --rollback, or replace the yq filter with a plain cat.
# Refuse on a cluster that was never moved: applying here would create a second metrics-server
# in platform-system and orphan the kube-system copy. Fresh installs have no kube-system copy.
if kubectl get deployment metrics-server -n kube-system >/dev/null 2>&1; then
  echo "ERROR: Deployment metrics-server exists in kube-system; run scripts/ops/move-system-addons.sh (--apply) instead of re-running 04-addons.sh" >&2
  exit 1
fi
kubectl create namespace platform-system --dry-run=client -o yaml | kubectl apply -f -
yq '(select(.kind != "RoleBinding" and .metadata.namespace == "kube-system") | .metadata.namespace) = "platform-system"
  | (select(.subjects) | .subjects[] | select(.namespace == "kube-system") | .namespace) = "platform-system"
  | (select(.kind == "APIService") | .spec.service.namespace) = "platform-system"' \
  "$(manifest metrics-server.yaml)" | kubectl apply -f -

# D10: Apply insecure-TLS + probe-loosening in a SINGLE patch so metrics-server rolls
# out exactly ONE new ReplicaSet (two separate patches created two rollouts, leaving a
# transient not-ready new pod that Phase-2 `kubectl wait ... pod -l k8s-app=metrics-server`
# would catch and time out on — the recurring clean-install failure).
# - insecure TLS: kubelet serving certs are self-signed in this local cluster.
# - probes: default timeoutSeconds=1/failureThreshold=3 causes liveness flapping under
#   load -> restarts -> metrics.k8s.io APIService MissingEndpoints -> kubectl top & portal
#   show 0% CPU/mem. Give it more slack.
# D-CIS-E1-METRICS-SERVER-UID (CIS 5.7.3 KSV020/KSV021): move stateless metrics-server
# from upstream UID 1000 (no runAsGroup) to 10100:10100 inside the same D10 patch
# (single rollout). Secure port is 10250 (>1024); /tmp is emptyDir. Escape hatch: revert
# these three JSON ops to runAsUser 1000.
# D-NSA-112-MS-MESH: the first op below opts the pod out of the ambient mesh (platform-system
# is ambient); the API server reaches it as a host-network client and kubelet scraping is
# plain node traffic. Cost: no mTLS to the pod. Escape hatch: drop the label op.
kubectl patch deployment metrics-server -n platform-system --type='json' -p='[
  {"op": "add",     "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"},
  {"op": "add",     "path": "/spec/template/spec/securityContext", "value": {"runAsNonRoot": true, "runAsUser": 10100, "runAsGroup": 10100, "fsGroup": 10100}},
  {"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/runAsUser", "value": 10100},
  {"op": "add",     "path": "/spec/template/spec/containers/0/securityContext/runAsGroup", "value": 10100},
  {"op": "add",     "path": "/spec/template/spec/containers/0/args/-", "value": "--kubelet-insecure-tls"},
  {"op": "replace", "path": "/spec/template/spec/containers/0/livenessProbe/timeoutSeconds", "value": 5},
  {"op": "replace", "path": "/spec/template/spec/containers/0/livenessProbe/failureThreshold", "value": 5},
  {"op": "add",     "path": "/spec/template/spec/containers/0/livenessProbe/initialDelaySeconds", "value": 20},
  {"op": "replace", "path": "/spec/template/spec/containers/0/livenessProbe/periodSeconds", "value": 15},
  {"op": "replace", "path": "/spec/template/spec/containers/0/readinessProbe/timeoutSeconds", "value": 5},
  {"op": "replace", "path": "/spec/template/spec/containers/0/readinessProbe/failureThreshold", "value": 5},
  {"op": "replace", "path": "/spec/template/spec/containers/0/readinessProbe/periodSeconds", "value": 15}
]'

# D10: Wait for the rollout to fully settle (old ReplicaSet gone, new pod Ready) before
# Phase 1 completes, so downstream Phase-2 readiness waits never match a transient
# terminating/starting metrics-server pod. Non-fatal: metrics-server is not a hard
# dependency for the control plane, so a slow rollout shouldn't abort provisioning.
kubectl rollout status deployment/metrics-server -n platform-system --timeout=180s \
  || echo "WARN: metrics-server rollout not settled in 180s; continuing (non-critical addon)"

#=========================================
# CSI Driver NFS
#=========================================
echo "=== Installing CSI Driver NFS ${CSI_DRIVER_NFS_VERSION} ==="

# D-fsgroup: the intended fsGroupPolicy is "not File" (K8s default ReadWriteOnceWithFSType).
# Under a root_squash export kubelet's fsGroup chown runs as the squashed client uid and fails, or
# chowns through the share, so File would break every pod with an fsGroup. The chart default
# (feature.enableFSGroupPolicy=true) renders File, which is why a cluster installed before 7e4e6227
# (2026-09-28) keeps it: CSIDriver.spec.fsGroupPolicy is immutable and Helm upgrades do not
# recreate the object (Kakao 2026-10-16: File, 50-day-old release). Never drop the --set below.
# Chart 4.13.6 renders fsGroupPolicy (default File) only when this feature is true; false omits
# the field. Kubernetes defaults the omission to ReadWriteOnceWithFSType, which performs
# ownership changes only when a volume has an fsType and uses RWO. This NFS StorageClass
# sets no fstype parameter, so the default cannot trigger chown through root_squash.
# With this value retained, later chart manifests also omit the field; Helm's three-way
# upgrade patch leaves the API-defaulted live value alone instead of restoring File.
live_fs_group_policy="$(kubectl get csidriver nfs.csi.k8s.io -o jsonpath='{.spec.fsGroupPolicy}' 2>/dev/null || true)"
if [ "${live_fs_group_policy}" = "File" ]; then
  # D1: Delete only the incompatible immutable policy; registration metadata is recreated
  # by Helm and existing PVs/mounts are unaffected. Other policies remain untouched.
  kubectl delete csidriver nfs.csi.k8s.io
  echo "Deleted nfs.csi.k8s.io CSIDriver with immutable fsGroupPolicy=File before upgrade"
fi

# D-CSI-NFS-CPU-LIMIT: 100m limits are 10x each chart container's 10m CPU request, bounding CPU
# without changing requests; live throttling must be measured after rollout. Escape hatch:
# adjust a limit only after a live load check, keeping the per-container value explicit.
# D-CSI-NFS-POSTRENDER: Helm 4 resolves --post-renderer as an installed postrenderer/v1 plugin
# name, so install this plugin before upgrade. Cost: plugin state on the node. Escape hatch:
# remove this install block and --post-renderer flag together.
csi_nfs_plugin_dir=/home/vagrant/scripts/cluster/lib/helm-plugins/csi-nfs-postrender
csi_nfs_plugin_name=csi-nfs-postrender
csi_nfs_plugins_dir="$(helm env | sed -n 's/^HELM_PLUGINS="\(.*\)"$/\1/p')"
[ -n "${csi_nfs_plugins_dir}" ] || { echo "ERROR: could not determine Helm plugin directory" >&2; exit 1; }
csi_nfs_installed_plugin="${csi_nfs_plugins_dir}/${csi_nfs_plugin_name}"
csi_nfs_source_dir="$(cd "${csi_nfs_plugin_dir}" && pwd -P)"
if helm plugin list | awk -v name="${csi_nfs_plugin_name}" '$1 == name { found=1 } END { exit !found }'; then
  # A dev-mode install is a symlink; if its target moved, reinstall instead of failing.
  csi_nfs_installed_dir="$(cd "${csi_nfs_installed_plugin}" 2>/dev/null && pwd -P || true)"
  if [ "${csi_nfs_installed_dir}" != "${csi_nfs_source_dir}" ]; then
    helm plugin uninstall "${csi_nfs_plugin_name}"
    helm plugin install "${csi_nfs_plugin_dir}"
  fi
else
  # Helm does not list a dev-mode plugin whose symlink target is gone, but the link
  # still blocks a fresh install ("file exists"); remove only such a dangling link.
  if [ -L "${csi_nfs_installed_plugin}" ] && [ ! -e "${csi_nfs_installed_plugin}" ]; then
    rm -f "${csi_nfs_installed_plugin}"
  fi
  helm plugin install "${csi_nfs_plugin_dir}"
fi

helm upgrade --install csi-driver-nfs "$(chart csi-driver-nfs)" \
  --namespace kube-system \
  --version "${CSI_DRIVER_NFS_VERSION}" \
  --set controller.replicas=1 \
  --set feature.enableFSGroupPolicy=false \
  --set controller.resources.csiProvisioner.limits.cpu=100m \
  --set controller.resources.csiResizer.limits.cpu=100m \
  --set controller.resources.csiSnapshotter.limits.cpu=100m \
  --set controller.resources.livenessProbe.limits.cpu=100m \
  --set controller.resources.nfs.limits.cpu=100m \
  --set node.resources.livenessProbe.limits.cpu=100m \
  --set node.resources.nodeDriverRegistrar.limits.cpu=100m \
  --set node.resources.nfs.limits.cpu=100m \
  --post-renderer csi-nfs-postrender

live_fs_group_policy="$(kubectl get csidriver nfs.csi.k8s.io -o jsonpath='{.spec.fsGroupPolicy}' 2>/dev/null || true)"
if [ "${live_fs_group_policy}" = "File" ]; then
  echo "ERROR: nfs.csi.k8s.io CSIDriver still has fsGroupPolicy=File after Helm upgrade" >&2
  exit 1
fi

# Wait for CSI driver pods
echo "Waiting for CSI driver pods..."
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=csi-driver-nfs -n kube-system --timeout=120s || true

# Create StorageClass
cat <<EOF | kubectl apply -f -
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: nfs-csi
  annotations:
    storageclass.kubernetes.io/is-default-class: "true"
provisioner: nfs.csi.k8s.io
parameters:
  server: ${NFS_SERVER_IP}
  share: ${NFS_SHARE_PATH}
  subDir: \${pvc.metadata.namespace}/\${pvc.metadata.name}
reclaimPolicy: Retain
volumeBindingMode: Immediate
# NFSv3, not v4.1. v4.1 deadlocks this exact topology: the server's session teardown
# (nfsd4_destroy_session -> nfsd4_probe_callback_sync -> flush_workqueue) waits for the
# shared callback workqueue to drain, and the work item in it is an RPC to the very client
# that is itself blocked in nfs4_destroy_clientid waiting for the server's reply. Each side
# holds what the other needs, so nfsd wedges in D state and every NFS mount on every node
# queues behind it. Rebooting either side alone re-forms it within minutes.
#
# v3 is stateless: no clientid, no sessions, no callback workqueue, so the cycle cannot
# form. Its locking (NLM) does call back to clients on a separate connection, which is why
# the lockd/statd ports are pinned in 01-nfs-server.sh and opened in the security group —
# on this cloud an unlisted port is DROPPED, and a dropped callback is an indefinite hang
# rather than a fast failure.
mountOptions:
  - nfsvers=3
  - hard
  - noatime
  - rsize=65536
  - wsize=65536
EOF

# Wait for system pods
echo "Waiting for system pods to be ready..."
kubectl wait --for=condition=Ready pod --all -n kube-system --timeout=300s || true

echo "=== Addons Installation Done ==="

# Print cluster info
echo ""
echo "=========================================="
echo "Kubernetes cluster is ready!"
echo "=========================================="
kubectl get nodes
echo ""
kubectl get pods -A
echo ""
echo "=== Storage Classes ==="
# Informational listing — must not decide the script's exit status.
kubectl get storageclass || true
