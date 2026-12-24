#!/bin/bash
set -euo pipefail

# Bound kube-apiserver memory on this control-plane node.
#
# kubeadm renders the apiserver static pod with `requests.cpu: 250m` and nothing else, so
# the process has no memory request and no ceiling of any kind. Go only collects when the
# heap roughly doubles, which on a node with no limit means the apiserver grows until the
# node runs out: measured 2.7-4.1Gi RSS on 6GB masters carrying 167 CRDs. Everything else
# on the node is BestEffort, so the kernel culls kube-vip / metallb / cilium-operator long
# before it touches the apiserver, and the real cause stays invisible.
#
# GOMEMLIMIT is a SOFT limit: it makes Go collect harder as the heap approaches the value
# and never kills the process. A container memory limit would do the opposite - OOM-kill an
# apiserver and take a third of the control plane with it - so this is deliberately not a
# `limits.memory`. Measured effect: 2856Mi -> 914Mi immediately after restart, settling
# around 1.9Gi in steady state.
#
# requests.memory exists for the scheduler, not the kernel. Without it the node advertises
# ~14% memory requested while actually sitting at 89%, so the scheduler keeps assigning
# pods to a saturated master.
#
# Idempotent: safe to re-run, and a no-op once the env var is present.

MANIFEST="${MANIFEST:-/etc/kubernetes/manifests/kube-apiserver.yaml}"
GOMEMLIMIT_VALUE="${GOMEMLIMIT_VALUE:-2GiB}"
MEMORY_REQUEST="${MEMORY_REQUEST:-1Gi}"

if [ ! -f "${MANIFEST}" ]; then
  echo "ERROR: ${MANIFEST} not found — is this a control-plane node?" >&2
  exit 1
fi

APISERVER_ENDPOINT="${APISERVER_ENDPOINT:-https://127.0.0.1:6443/livez}"
# D-LIVEZ-WAIT (#1172): every path ends with an API server that answers, also the one that has nothing to patch:
# a rerun after a patch the server did not come back from must not report success (02-join-control-plane.sh would
# record the join as finished). Up: 200, or 401/403 where anonymous access to /livez is off. No answer and any
# other status (500: a failing check) are not up. Cost: a rerun on a node whose API server is stopped waits
# 5 minutes and fails.
wait_for_apiserver() {
  local attempt code
  for attempt in $(seq 1 60); do
    code=$(curl -sk --max-time 5 -o /dev/null -w '%{http_code}' "${APISERVER_ENDPOINT}" || true)
    case "${code}" in
      200|401|403)
        echo "kube-apiserver answers after ${attempt} check(s) (HTTP ${code})."
        return 0
        ;;
    esac
    sleep 5
  done
  echo "ERROR: kube-apiserver did not come back within 5 minutes (last HTTP status: ${code})." >&2
  echo "       Check: sudo crictl ps -a | grep apiserver; sudo journalctl -u kubelet -n 50" >&2
  return 1
}

# Capture, then test — no grep -q on a live pipe (SIGPIPE + pipefail reads as "absent").
apiserver_env=$(sudo yq '.spec.containers[] | select(.name=="kube-apiserver") | .env[]? | select(.name=="GOMEMLIMIT")' \
     "${MANIFEST}" 2>/dev/null || true)
if grep -q GOMEMLIMIT <<<"${apiserver_env}"; then
  echo "kube-apiserver already has GOMEMLIMIT — nothing to patch"
  wait_for_apiserver
  exit 0
fi

echo "Bounding kube-apiserver memory (GOMEMLIMIT=${GOMEMLIMIT_VALUE}, requests.memory=${MEMORY_REQUEST})..."

# Keep one backup of the kubeadm-rendered original; --update=none so re-runs never clobber it.
sudo cp --update=none "${MANIFEST}" /root/kube-apiserver.yaml.bak

WORK=$(mktemp)
sudo cp "${MANIFEST}" "${WORK}"
sudo chown "$(id -u):$(id -g)" "${WORK}"

yq -i "(.spec.containers[] | select(.name==\"kube-apiserver\")).env += [{\"name\":\"GOMEMLIMIT\",\"value\":\"${GOMEMLIMIT_VALUE}\"}]" "${WORK}"
yq -i "(.spec.containers[] | select(.name==\"kube-apiserver\")).resources.requests.memory = \"${MEMORY_REQUEST}\"" "${WORK}"

# Sanity-check before it goes anywhere near the manifests directory: a malformed static pod
# manifest is silently ignored by kubelet, which would leave this node with no apiserver.
yq -e '.spec.containers[] | select(.name=="kube-apiserver") | .env[] | select(.name=="GOMEMLIMIT")' \
  "${WORK}" >/dev/null

# Stage inside the manifests directory and rename, so the move is atomic on the same
# filesystem. Copying straight over the live file lets kubelet observe a half-written pod.
STAGE="$(dirname "${MANIFEST}")/.kube-apiserver.yaml.tmp"
sudo cp "${WORK}" "${STAGE}"
sudo chown root:root "${STAGE}"
sudo chmod 600 "${STAGE}"
sudo mv "${STAGE}" "${MANIFEST}"
rm -f "${WORK}"

echo "Patched. Waiting for kubelet to restart kube-apiserver..."

# Rewriting the static pod manifest makes kubelet tear the apiserver down and bring it
# back, and callers run straight into that gap: on a clean install 03-cni-install.sh
# is next, and it died on the very first kubectl with
#   dial tcp 192.168.56.10:6443: connect: connection refused
# leaving the cluster with no CNI and all six nodes NotReady. Whoever causes the
# outage waits it out.
#
# Sleep first: /livez answers until kubelet actually stops the old container, so
# polling immediately would match the process we are about to kill.
sleep 5
wait_for_apiserver
