#!/bin/bash
set -euo pipefail

MASTER_IP="${MASTER_IP:-192.168.56.10}"

echo "=== Joining Kubernetes Cluster ==="
echo "Master IP: ${MASTER_IP}"

# Harden node file permissions (CIS 1.1.9, 1.1.12, 4.1.1, 4.1.7, 4.1.9).
# Non-fatal: failures must not block provisioning.
harden_joined_node() {
  # Cilium creates /etc/cni/net.d/*.conflist only after its agent pod starts on this node
  # (03-cni-install.sh runs on master-1 only). Wait boundedly so CIS 1.1.9 CNI file perms
  # are hardened on join; never fatal if Cilium is still converging.
  local cni_dir="${CNI_CONF_DIR:-/etc/cni/net.d}"
  local cni_wait_timeout="${CNI_WAIT_TIMEOUT:-180}"
  local cni_wait_interval="${CNI_WAIT_INTERVAL:-5}"
  case "${cni_wait_timeout}" in ''|*[!0-9]*) cni_wait_timeout=180 ;; esac
  case "${cni_wait_interval}" in ''|0|*[!0-9]*) cni_wait_interval=5 ;; esac
  local cni_elapsed=0
  local cni_ready=false
  while :; do
    if [ -d "${cni_dir}" ] && [ -n "$(find "${cni_dir}" -maxdepth 1 -type f -print -quit 2>/dev/null || true)" ]; then
      cni_ready=true
      break
    fi
    if [ "${cni_elapsed}" -ge "${cni_wait_timeout}" ]; then
      break
    fi
    sleep "${cni_wait_interval}"
    cni_elapsed=$((cni_elapsed + cni_wait_interval))
  done
  if [ "${cni_ready}" != true ]; then
    echo "WARN: no CNI config file appeared in ${cni_dir} within ${cni_wait_timeout}s; CNI file permissions (CIS 1.1.9) remain unhardened until re-run, continuing with remaining node file hardening..."
  fi

  local HARDEN_SCRIPT="${STAGE_DIR:-/home/vagrant}/scripts/cluster/harden-node-files.sh"
  if [ ! -f "${HARDEN_SCRIPT}" ]; then
    HARDEN_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/harden-node-files.sh"
  fi
  if [ -f "${HARDEN_SCRIPT}" ]; then
    bash "${HARDEN_SCRIPT}" || echo "WARN: harden-node-files.sh reported issues, continuing..."
  fi
}

# D-HARBOR-NODE-CA (KISA-IMG-01): synchronize Harbor containerd CA trust for late-joining nodes
# via shared scripts/common/lib-harbor-ca.sh (Vagrant runs this script from /tmp/vagrant-shell,
# so resolve the guest /home/vagrant path first and fail loudly if missing).
HARBOR_CA_LIB="${STAGE_DIR:-/home/vagrant}/scripts/common/lib-harbor-ca.sh"
if [ ! -r "${HARBOR_CA_LIB}" ]; then
  HARBOR_CA_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")/../common" 2>/dev/null && pwd || true)/lib-harbor-ca.sh"
fi
if [ ! -r "${HARBOR_CA_LIB}" ]; then
  echo "ERROR: lib-harbor-ca.sh not readable at ${HARBOR_CA_LIB}" >&2
  exit 1
fi
# shellcheck source=scripts/common/lib-harbor-ca.sh
source "${HARBOR_CA_LIB}"

# D-1142-JOIN-CONFIG (#1142): the join line is turned into a `kubeadm join --config` file, not executed.
KUBEADM_JOIN_LIB="${STAGE_DIR:-/home/vagrant}/scripts/common/lib-kubeadm-join.sh"
if [[ ! -r "${KUBEADM_JOIN_LIB}" ]]; then
  KUBEADM_JOIN_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")/../common" 2>/dev/null && pwd || true)/lib-kubeadm-join.sh"
fi
if [[ ! -r "${KUBEADM_JOIN_LIB}" ]]; then
  echo "ERROR: lib-kubeadm-join.sh not readable at ${KUBEADM_JOIN_LIB}" >&2
  exit 1
fi
# shellcheck source=scripts/common/lib-kubeadm-join.sh
source "${KUBEADM_JOIN_LIB}"

# D17: idempotency guard — up.sh's node-readiness loop can call `vagrant
# provision <vm>` on a worker that already joined (e.g. if a transient
# SSH/kubectl hiccup makes k8s_ready_nodes momentarily report 0 nodes Ready,
# even though CNI is simply still converging). `kubeadm join` is not
# idempotent and hard-fails with "kubelet.conf already exists" on a node
# that's already a member. Skip straight to done if evidence of a prior
# successful join is already present.
if [[ -f /etc/kubernetes/kubelet.conf ]]; then
  echo "Node already joined (kubelet.conf present) — skipping kubeadm join"
  # D-1142-JOIN-FILE: a copy an earlier run left behind.
  sudo rm -f /tmp/join-command.sh
  harden_joined_node
  sync_harbor_containerd_ca "${MASTER_IP}"
  echo "=== Cluster Join Done (already joined) ==="
  exit 0
fi

MAX_RETRIES=30
RETRY_INTERVAL=10

# Fetch join command from master.
# Cloud has no vagrant account; the operator pre-stages /tmp/join-command.sh
# onto this node (copied off master-1 via the bastion).
if [ "${PROVIDER:-vagrant}" = "kakao" ]; then
  echo "PROVIDER=kakao: expecting pre-staged /tmp/join-command.sh (operator-supplied)"
else
  # D-1142-JOIN-FILE (#1142): the file holds the token (and on a control plane the certificate key). An
  # older copy keeps its mode under scp, so it goes first; the new one is readable by this user only.
  sudo rm -f /tmp/join-command.sh
  for i in $(seq 1 $MAX_RETRIES); do
    if (umask 077; timeout 60 sshpass -p "vagrant" scp -o StrictHostKeyChecking=no -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
      "vagrant@${MASTER_IP}:/home/vagrant/join-command.sh" /tmp/join-command.sh 2>/dev/null); then
      echo "Join command fetched successfully"
      break
    fi
    echo "Waiting for master node... (${i}/${MAX_RETRIES})"
    sleep $RETRY_INTERVAL
  done
fi

if [[ ! -f /tmp/join-command.sh ]]; then
  echo "ERROR: Failed to get join command from master"
  exit 1
fi

# Determine correct node name and IP from hostname/network.
# Cloud: NODE_NAME and NODE_IP are supplied explicitly (fixed instance name + IP),
# since the Kakao OS hostname is host-<ip> and the network is 172.16.0.x, not
# 192.168.56.x. On Vagrant these stay auto-detected.
NODE_NAME="${NODE_NAME:-$(hostname)}"
# `|| true` so a non-matching grep does not abort under pipefail. Without it the
# script died inside this assignment on a cloud node — before reaching the emptiness
# check three lines down, which is what the author clearly intended to handle it.
NODE_IP="${NODE_IP:-$(ip -4 addr show eth1 2>/dev/null | grep -oP '(?<=inet\s)[\d.]+' || \
          ip -4 addr show | grep '192\.168\.56\.' | grep -oP '(?<=inet\s)[\d.]+' | head -1 || true)}"

if [[ -z "${NODE_IP}" ]]; then
  echo "ERROR: Could not detect node private IP (set NODE_IP explicitly on cloud)"
  exit 1
fi

echo "Node name: ${NODE_NAME}, Node IP: ${NODE_IP}"

# D-KUBELET-KERNEL-DEFAULTS (CIS 4.2.6): persist and verify the 6 required sysctls BEFORE
# kubeadm join starts kubelet with protectKernelDefaults=true from kube-system/kubelet-config
# (guards Kakao nodes whose base sentinel skipped the updated 01-prerequisites.sh).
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

# Join cluster with explicit node-name to prevent VMware NAT interface hostname
kubeadm_join_from_command /tmp/join-command.sh "${NODE_NAME}"
sudo rm -f /tmp/join-command.sh # D-1142-JOIN-FILE: only after a successful join; a retry needs it

# Harden node file permissions after join (re-uses harden_joined_node above).
harden_joined_node
sync_harbor_containerd_ca "${MASTER_IP}"

echo "=== Cluster Join Done ==="
