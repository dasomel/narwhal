#!/bin/bash
set -euo pipefail

# =============================================================================
# 01-generate-image-list.sh — Produce the airgap image list (images.txt)
#
# TWO MODES:
#
#   --live [OUT]   RECOMMENDED. Extract the ACTUAL image set from a running,
#                  fully-provisioned cluster (pod snapshot) and union the
#                  transient job/init images that don't appear in a point-in-time
#                  snapshot (kaniko, alpine/git, alpine/k8s, velero-plugin), plus
#                  `kubeadm config images list` — pause and kube-proxy are invisible
#                  to a pod snapshot and the control-plane tags must match the
#                  kubeadm the nodes actually run. This
#                  is the only mode that captures Helm CHART-DEFAULT images —
#                  Cilium, Alloy, Loki, Tempo, Prometheus stack, Istio, Kyverno,
#                  cert-manager, MetalLB, ArgoCD, Keycloak, CNPG, etc. — which the
#                  static source-scan below cannot see (they have no explicit
#                  `image:` ref in our gitops). Static mode undercounts by ~60.
#
#   (default)      STATIC source-scan (legacy). Scans gitops/ + scripts/ for
#                  explicit `image:` refs, Helm repository+tag pairs, kubeadm
#                  images from the Vagrantfile, and `--set image.*` flags. Kept
#                  as an offline sanity cross-check ONLY — it is NOT complete;
#                  never ship its output as the airgap bundle list.
#
# Output format: one image reference per line (registry/repo:tag); `#` comments
# and blank lines are ignored by the consumer scripts (02-save-images.sh).
#
# Usage:
#   scripts/airgap/01-generate-image-list.sh --live images.txt   # regenerate for real
#   scripts/airgap/01-generate-image-list.sh images.txt          # static cross-check
#
# --live hard-fails (narwhal#51) if it cannot render the bundled charts to collect
# Helm hook/Job images — that gap is what silently produced an incomplete airgap bundle
# before. AIRGAP_ALLOW_INCOMPLETE=1 opts into the old soft-continue behavior for local
# iterative use ONLY; CI and any release bundle must run with it unset.
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=00-config.sh
source "${SCRIPT_DIR}/00-config.sh"

PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

MODE="static"
if [[ "${1:-}" == "--live" ]]; then
  MODE="live"
  shift
fi
OUT_FILE="${1:-/dev/stdout}"

# --- Transient job/init images: run one-off (Jobs, init containers, build) so a
#     point-in-time pod snapshot may miss them, but a from-scratch airgap install
#     needs them. Keep this list in sync with the build/hook flows. -------------
TRANSIENT_IMAGES=$(cat <<'EOF'
gcr.io/kaniko-project/executor:v1.24.0
docker.io/alpine/git:v2.56.1
docker.io/alpine/k8s:1.37.4@sha256:cab28545efcaa712d0493994d01040683f625ee4db65aa43c37d8e666a65a887
velero/velero-plugin-for-aws:v1.15.0
mirror.gcr.io/aquasec/trivy:0.77.0
ghcr.io/aquasecurity/node-collector:0.3.1
docker.io/aquasec/kube-bench:v0.17.0@sha256:6ec44f70a156bc2b622a421c6848b280bfd514fd28ae198d8e78ea1c943984ea
ghcr.io/postfinance/kubelet-csr-approver:v1.2.16@sha256:3a09df2f9e1e628863fccbe5479e63b11bbc1f411c82134ee975778e1a25b5e6
EOF
)
# D1: these build images are consumed by digest-pinned portal Jobs, so use the
# reviewed digest table to emit matching bundle refs. Cost: preserve both OCI indexes in
# the bundle. Escape hatch: update the TSV pins and portal manifest together on upgrade.
pin_transient_images() {
  while IFS= read -r ref; do
    row=$(awk -F '\t' -v ref="$ref" '$1 == ref {print $2 "\t" $4}' "${SCRIPT_DIR}/lib/image-digests.tsv")
    IFS=$'\t' read -r digest source <<< "$row"
    if [[ "$source" == portal-pin ]]; then
      [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || { echo "ERROR: missing digest pin for ${ref}" >&2; return 1; }
      printf '%s@%s\n' "$ref" "$digest"
    else
      printf '%s\n' "$ref"
    fi
  done <<< "${TRANSIENT_IMAGES}"
}
# NOTE: the trivy scanner (aquasec/trivy) is spawned by trivy-operator as a
# short-lived VulnerabilityReport scan Job, so it only appears in a live pod
# snapshot while a scan is running — pinned here so it's captured deterministically.
# Bump the tag when trivy-operator (which selects it) is upgraded.
# node-collector is the same shape: a per-node Job (InfraAssessment/CIS); missing from the
# bastion mirror it sat in ImagePullBackOff and the compliance infra/node view stayed 0 (2026-10-26).

# shellcheck source=lib/image-classes.sh
source "${SCRIPT_DIR}/lib/image-classes.sh"

emit_header() {
  cat <<HEADER
# Airgap image list — narwhal IDP cluster
#
# GROUND TRUTH: images actually running in a fully-provisioned cluster (kubectl
# pod snapshot) UNION the transient job/init images (kaniko executor, alpine/git
# for the portal build, alpine/k8s for velero/CSI hook jobs, velero-plugin-for-aws).
# Regenerate with:  scripts/airgap/01-generate-image-list.sh --live images.txt
# (static source-scan mode cannot see chart-default images and undercounts by ~60).
#
# EXCLUDED intentionally:
#   - harbor.local.narwhal.internal/library/narwhal-portal:latest — built IN-CLUSTER
#     by Kaniko; produced, not pulled, so it must not be in a pull-based bundle.
#
# :latest TAGS — deliberate vs. pinned:
#   - ghcr.io/dasomel/goharbor/* used to be an intentional :latest exception here;
#     Harbor v2.16.0 moved to the official multi-arch docker.io/goharbor images
#     pinned to immutable v2.16.0 tags for all 7 components, so there is no
#     goharbor :latest reference left to exempt.
#     Re-add this bullet only if goharbor genuinely goes back to tracking
#     :latest — do not carry it forward as boilerplate.
#   - gcr.io/kaniko-project/executor and docker.io/alpine/git are digest-pinned from
#     image-digests.tsv (narwhal#261) to match narwhal-portal's deploy Job. Update both
#     pins together when intentionally upgrading a build-helper image.
#
# Last regenerated (--live): ${LIVE_STAMP:-unknown}
HEADER
  echo ""
}

# --- kubectl runner: try host kubectl, fall back to vagrant ssh master-1 --------
kubectl_live() {
  if kubectl get nodes >/dev/null 2>&1; then
    kubectl "$@"
  else
    ( cd "${PROJECT_ROOT}" && vagrant ssh master-1 -c "kubectl $*" 2>/dev/null )
  fi
}

# The control-plane image set, straight from the tool that pulls it. A pod snapshot
# cannot produce this: pause is the sandbox image and never appears as a pod
# container, and kube-proxy never runs at all because Cilium replaces it. Both were
# absent from the bundle, and the three apiserver/controller-manager/scheduler refs
# it did contain were a patch release behind whatever kubeadm the nodes installed —
# so on Kakao Cloud 5 of the 7 refs kubeadm wanted were missing and a real airgap
# install would have died at kubeadm init.
kubeadm_live() {
  if kubeadm config images list >/dev/null 2>&1; then
    kubeadm config images list 2>/dev/null
  else
    ( cd "${PROJECT_ROOT}" && vagrant ssh master-1 -c "kubeadm config images list" 2>/dev/null | tr -d '\r' )
  fi
}

# Helm hook / Job images are invisible to a live pod snapshot BY CONSTRUCTION: a
# post-install hook Job exists only while `helm install` runs and is deleted before any
# scan can see it. That is not a sampling problem more scanning would fix. On 2026-08-05 it
# cost a full offline install — cert-manager-startupapicheck (blocked 08-1 networking) and
# kube-prometheus-stack's kube-webhook-certgen were both absent while every *other* image
# of those same charts was present, which is what makes the gap look impossible.
#
# So render the bundled charts and take images only from resources that are Jobs or carry a
# helm.sh/hook annotation. Rendering everything and taking every image would over-collect
# badly (chart defaults for components this cluster does not enable); this filter targets
# exactly the blind spot — on cert-manager it yields the one missing ref and none of the
# three the live scan already has.
CHARTS_LOCAL="${AIRGAP_BUNDLE_DIR}/charts"
hook_images_from_charts() {
  local render
  if command -v helm >/dev/null 2>&1 && [[ -d "${CHARTS_LOCAL}" ]]; then
    render=$(for t in "${CHARTS_LOCAL}"/*.tgz; do
               [[ -e "${t}" ]] || continue
               helm template x "${t}" 2>/dev/null
               echo "---"
             done)
  else
    # Same fallback the kubectl/kubeadm collectors use: the node has helm and the charts.
    render=$( cd "${PROJECT_ROOT}" && vagrant ssh master-1 -c '
      for t in /home/vagrant/charts/*.tgz; do
        [ -e "$t" ] || continue
        helm template x "$t" 2>/dev/null
        echo "---"
      done' 2>/dev/null | tr -d '\r' )
  fi
  [[ -n "${render}" ]] || return 1
  # `:latest` is dropped, not kept. Those are chart defaults the install always overrides
  # with a pinned tag, and a mutable tag is worthless in a pull-based mirror anyway — the
  # project rule about never trusting `:latest` applies with full force here. Keeping them
  # would also drag in images this cluster never runs (a Bitnami etcd default among them,
  # which is banned outright).
  printf '%s' "${render}" | python3 -c '
import sys, re
imgs = set()
for doc in sys.stdin.read().split("\n---"):
    if "helm.sh/hook" in doc or re.search(r"^kind:\s*Job\s*$", doc, re.M):
        imgs |= set(re.findall(r"^\s*-?\s*image:\s*\"?([^\"\s]+)\"?\s*$", doc, re.M))
print("\n".join(sorted(i for i in imgs if not i.endswith(":latest"))))
'
}

if [[ "${MODE}" == "live" ]]; then
  echo "Extracting image set from the running cluster..." >&2
  live=$(kubectl_live get pods -A -o jsonpath='{range .items[*]}{range .spec.initContainers[*]}{.image}{"\n"}{end}{range .spec.containers[*]}{.image}{"\n"}{end}{end}')
  if [[ -z "${live}" ]]; then
    echo "ERROR: could not read images from the cluster (host kubectl and 'vagrant ssh master-1' both failed)." >&2
    echo "       Run this from the repo root with a reachable cluster." >&2
    exit 1
  fi
  kubeadm_imgs=$(kubeadm_live | grep -E '^[a-z0-9.-]+/' || true)
  if [[ -z "${kubeadm_imgs}" ]]; then
    echo "ERROR: could not read 'kubeadm config images list'." >&2
    echo "       Without it the bundle silently omits pause and kube-proxy and pins the" >&2
    echo "       control plane to whatever was running, not what kubeadm will ask for." >&2
    exit 1
  fi
  echo "  kubeadm control-plane images: $(printf '%s\n' "${kubeadm_imgs}" | wc -l | tr -d ' ')" >&2

  # Hard-fail by default (narwhal#51): a bundle without hook images installs *most* of
  # the way and then dies mid-install on whatever hook was missing (cert-manager's
  # startupapicheck, kube-prometheus-stack's kube-webhook-certgen — see 2026-08-05
  # lessons-log) — exactly the silent gap this check exists to close. CI/release must
  # always hit this branch. AIRGAP_ALLOW_INCOMPLETE=1 is the explicit, opt-in escape
  # hatch for local iterative use on a machine with no charts staged; it must never be
  # set in CI or when regenerating the list that ships in a release bundle.
  hook_imgs=$(hook_images_from_charts || true)
  if [[ -n "${hook_imgs}" ]]; then
    echo "  helm hook/Job images from bundled charts: $(printf '%s\n' "${hook_imgs}" | wc -l | tr -d ' ')" >&2
  elif [[ "${AIRGAP_ALLOW_INCOMPLETE:-0}" == "1" ]]; then
    echo "WARN: could not render the bundled charts, so Helm hook/Job images are NOT in this" >&2
    echo "      list. They are invisible to the live scan, so the bundle will be short by" >&2
    echo "      however many there are. Stage ${CHARTS_LOCAL} or run with a reachable master-1." >&2
    echo "      Continuing ONLY because AIRGAP_ALLOW_INCOMPLETE=1 — this list must not be used" >&2
    echo "      to build a release bundle." >&2
  else
    echo "ERROR: could not render the bundled charts (${CHARTS_LOCAL} not staged and" >&2
    echo "       'vagrant ssh master-1' unreachable), so Helm hook/Job images would be silently" >&2
    echo "       missing from this list. Stage ${CHARTS_LOCAL} (scripts/airgap/03-save-helm-charts.sh)" >&2
    echo "       or run with a reachable master-1, then regenerate." >&2
    echo "       Set AIRGAP_ALLOW_INCOMPLETE=1 to proceed anyway for local iterative use only —" >&2
    echo "       never for CI or a release bundle." >&2
    exit 1
  fi

  LIVE_STAMP="$(date +%Y-%m-%d) (from live cluster)"
  pinned_transient=$(pin_transient_images) || exit 1
  {
    emit_header
    { printf '%s\n' "${live}" | sed -E 's/@sha256:[^[:space:]]+//g' | grep -v '^ghcr.io/postfinance/kubelet-csr-approver:'; \
      printf '%s\n' "${pinned_transient}"; \
      printf '%s\n' "${kubeadm_imgs}" | sed -E 's/@sha256:[^[:space:]]+//g'; \
      printf '%s\n' "${hook_imgs}" | sed -E 's/@sha256:[^[:space:]]+//g'; } \
      | grep -vE "${INCLUSTER_BUILT_RE}" \
      | grep -vE '^[[:space:]]*$' \
      | sort -u
  } > "${OUT_FILE}"
  count=$(grep -cvE '^#|^[[:space:]]*$' "${OUT_FILE}")
  echo "Collected ${count} image refs (live + transient)" >&2
  exit 0
fi

# =============================== STATIC MODE ==================================
# (legacy source-scan — incomplete, cross-check only)
tmp=$(mktemp)
trap 'rm -f "${tmp}"' EXIT

# 1) Images embedded as `image: <ref>` in YAML manifests
grep -rhE --exclude-dir=bak --exclude=images.txt '^[[:space:]]*image:[[:space:]]+' \
  "${PROJECT_ROOT}/gitops" \
  "${PROJECT_ROOT}/scripts" \
  2>/dev/null \
  | sed -E 's/^[[:space:]]*image:[[:space:]]+//; s/["'"'"']//g; s/[[:space:]]+#.*$//' \
  | grep -E '^[a-z0-9][a-z0-9._/-]+:[A-Za-z0-9._-]+$' \
  >> "${tmp}" || true

# 2) Images from `repository:` + `tag:` pairs in Helm values blocks
python3 - "${PROJECT_ROOT}/gitops" >> "${tmp}" <<'PYEOF' || true
import os, re, sys
root = sys.argv[1]
for dirpath, _, files in os.walk(root):
    for f in files:
        if not f.endswith(('.yaml', '.yml')):
            continue
        p = os.path.join(dirpath, f)
        try:
            txt = open(p).read()
        except Exception:
            continue
        # Match `repository: X` followed within 4 lines by `tag: Y`
        for m in re.finditer(r'repository:\s*([^\s#]+).{0,200}?tag:\s*["\']?([^"\'\s#]+)', txt, re.DOTALL):
            repo, tag = m.group(1).strip(), m.group(2).strip()
            if repo and tag and not repo.startswith('{{'):
                print(f"{repo}:{tag}")
PYEOF

# 3) Images from Vagrantfile K8s_VERSION → kubeadm-managed images
pin_transient_images >> "${tmp}"
# D-994-NO-FALLBACK: an unreadable K8S_PATCH_VERSION is an error, not a stale default (the old "1.35.4"
# fallback silently produced a list for a version nobody runs).
K8S_VER=$(grep -E '^K8S_PATCH_VERSION\s*=' "${PROJECT_ROOT}/Vagrantfile" | head -1 | sed -E 's/.*"([^"]+)".*/\1/' || true)
if [[ ! "${K8S_VER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "ERROR: cannot read a quoted X.Y.Z K8S_PATCH_VERSION from ${PROJECT_ROOT}/Vagrantfile (got '${K8S_VER}')" >&2
  exit 1
fi
cat >> "${tmp}" <<KUBE_IMAGES
registry.k8s.io/kube-apiserver:v${K8S_VER}
registry.k8s.io/kube-controller-manager:v${K8S_VER}
registry.k8s.io/kube-scheduler:v${K8S_VER}
registry.k8s.io/kube-proxy:v${K8S_VER}
KUBE_IMAGES
# D-994-KUBEADM-TAGS: pause/etcd/coredns tags come from lib/kubeadm-images.tsv (kubeadm's constants for
# this Kubernetes minor), never from literals here. The table must give the minor exactly one row per name
# and nothing else; a missing, duplicate, extra or malformed (not minor<TAB>ref) row is a hard failure.
if [[ ! -f "${SCRIPT_DIR}/lib/kubeadm-images.tsv" ]]; then
  echo "ERROR: ${SCRIPT_DIR}/lib/kubeadm-images.tsv is missing" >&2
  exit 1
fi
kubeadm_rows=$(tr -d '\r' < "${SCRIPT_DIR}/lib/kubeadm-images.tsv" | awk -F '\t' -v minor="${K8S_VER%.*}" '
  /^#/ || /^[[:space:]]*$/ { next }
  NF != 2 { bad = 1; next }
  $1 "" == minor "" { print $2 }
  END { exit bad ? 3 : 0 }') || {
  echo "ERROR: malformed row in ${SCRIPT_DIR}/lib/kubeadm-images.tsv (need minor<TAB>image_ref)" >&2
  exit 1
}
for kubeadm_repo in pause etcd coredns/coredns; do
  if [[ "$(grep -c "^registry\.k8s\.io/${kubeadm_repo}:" <<<"${kubeadm_rows}" || true)" != "1" ]]; then
    echo "ERROR: Kubernetes ${K8S_VER%.*} needs exactly one ${kubeadm_repo} row in ${SCRIPT_DIR}/lib/kubeadm-images.tsv" >&2
    exit 1
  fi
done
if [[ "$(grep -c . <<<"${kubeadm_rows}")" != "3" ]]; then
  echo "ERROR: Kubernetes ${K8S_VER%.*} must have exactly the pause, etcd and coredns rows in ${SCRIPT_DIR}/lib/kubeadm-images.tsv" >&2
  exit 1
fi
echo "${kubeadm_rows}" >> "${tmp}"

# 4) Images from scripts/cluster/*.sh helm install/upgrade commands with --set image.tag=
grep -rhE --exclude-dir=bak '\-\-set.*image\.' "${PROJECT_ROOT}/scripts" 2>/dev/null \
  | grep -oE '[a-z0-9][a-z0-9._/-]+:[A-Za-z0-9._-]+' \
  | grep -E '^[a-z0-9]' >> "${tmp}" || true

# Deduplicate, sort, and filter out obvious false-positives (like "runtime: systemd")
sort -u "${tmp}" \
  | grep -vE '^(runtime|cgroupDriver|tag|image|name):' \
  | grep -vE '^(quay\.io|docker\.io|ghcr\.io|registry\.k8s\.io|cr\.fluentbit\.io)/?$' \
  | grep -E '^[a-z0-9][a-z0-9._/-]+(/[a-z0-9._-]+)*:[A-Za-z0-9._+-]+(@sha256:[a-f0-9]{64})?$' \
  > "${OUT_FILE}"

count=$(wc -l < "${OUT_FILE}")
echo "Collected ${count} unique image refs (STATIC scan — INCOMPLETE, cross-check only; use --live for the real list)" >&2
