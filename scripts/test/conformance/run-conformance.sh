#!/bin/bash
set -euo pipefail

#=========================================
# Narwhal - CNCF Certified Kubernetes Conformance rehearsal runner (Sonobuoy)
#=========================================
# `dry-run` and `rehearse` are rehearsals and NOT certification evidence (see README.md); `run` is the
# submission run and `submission` assembles the cncf/k8s-conformance directory (never submits anything).
# Every version comes from pinned-versions.env (single source, checked by R496).
#
# Usage (run from a workstation with kubectl; never inside the repo's results):
#   CONFORMANCE_CONTEXT=<ctx> scripts/test/conformance/run-conformance.sh <cmd> [flags]
#
# Commands:
#   install     download pinned Sonobuoy and verify its SHA256 (idempotent)
#   preflight   context guard, node readiness, headroom, image, cleanliness, Kyverno
#   dry-run     preflight, then a certified-conformance run with E2E_DRYRUN=true (any server version)
#   rehearse    preflight, then a full e2e-plugin-only run (any server version; rehearsal, not evidence)
#   run         SUBMISSION run: refuses unless the server version == K8S_VERSION and no *.kyverno.io CRD exists,
#               then `sonobuoy run --mode=certified-conformance` with the pinned image digest and the
#               default plugins (e2e + systemd-logs); refuses a non-clean cluster unless --allow-disruptive.
#               Use a clean Phase-1-only cluster (kubeadm + Cilium + base addons; pods only in PHASE1_NAMESPACES),
#               NOT the full platform.
#   retrieve    fetch + extract results, record the environment manifest
#   submission  assemble a local cncf/k8s-conformance directory from a retrieved tarball and verify it
#               (needs --tarball <file>; PRODUCT.yaml from --product-yaml <file> or the template)
#   delete      remove the sonobuoy namespace and resources
#
# Flags: --context <ctx> (same as CONFORMANCE_CONTEXT), --allow-disruptive, --tarball <file>,
#        --product-yaml <file>
# Env:   CONFORMANCE_CONTEXT, CONFORMANCE_RESULTS_DIR (default ~/narwhal-conformance),
#        CONFORMANCE_RUN_DIR (reuse an existing run dir for retrieve),
#        SONOBUOY_CACHE_DIR (default ${XDG_CACHE_HOME:-~/.cache}/narwhal/sonobuoy/<SONOBUOY_VERSION>)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
HERE="${REPO_ROOT}/scripts/test/conformance"
# shellcheck source=pinned-versions.env
. "${HERE}/pinned-versions.env"
: "${K8S_VERSION:?pinned-versions.env}" "${SONOBUOY_VERSION:?pinned-versions.env}" "${CONFORMANCE_IMAGE:?pinned-versions.env}"
: "${CONFORMANCE_TEST_COUNT:?pinned-versions.env}" "${SUBMISSION_DIR:?pinned-versions.env}" "${RUN_MODE:?pinned-versions.env}"
: "${PHASE1_NAMESPACES:?pinned-versions.env}"
CACHE_DIR="${SONOBUOY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/narwhal/sonobuoy/${SONOBUOY_VERSION}}"
SONOBUOY="${CACHE_DIR}/sonobuoy"
RESULTS_BASE="${CONFORMANCE_RESULTS_DIR:-${HOME}/narwhal-conformance}"
CTX="${CONFORMANCE_CONTEXT:-}"
ALLOW_DISRUPTIVE=false
TARBALL=""
PRODUCT_YAML=""
CLEAN=true

log() { echo "[conformance] $*" >&2; }
warn() { echo "[conformance] WARN: $*" >&2; }
die() { echo "[conformance] ERROR: $*" >&2; exit 1; }

kc() { kubectl --context "${CTX}" "$@"; }

# One EXIT trap removes every temp dir, also when die fires inside a function (bash 3.2: empty arrays and set -u).
TMP_DIRS=()
cleanup() { local d; for d in ${TMP_DIRS[@]+"${TMP_DIRS[@]}"}; do rm -rf "${d}"; done; }
mk_tmp() { TMPD="$(mktemp -d)"; TMP_DIRS+=("${TMPD}"); }

git_sha() { git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown; }

# stdin: `kubectl get pods -A --no-headers`; prints "<namespace>=<pods> ..." for every namespace that is neither a
# Phase 1 namespace (PHASE1_NAMESPACES, pinned-versions.env) nor the sonobuoy namespace this runner creates.
pods_outside_phase1() {
  awk -v allow="${PHASE1_NAMESPACES},sonobuoy" 'BEGIN { n = split(allow, a, ","); for (i = 1; i <= n; i++) ok[a[i]] = 1 }
    !($1 in ok) { c[$1]++ } END { for (k in c) print k "=" c[k] }' | sort | tr '\n' ' '
}

# Sets KYVERNO_PRESENT from the CRD list; any *.kyverno.io CRD counts. An API/RBAC error aborts instead of
# being read as "absent" (a failed `get crd <name>` cannot tell NotFound from Forbidden).
detect_kyverno() {
  local crds
  crds="$(kc get crd -o name 2>&1)" || die "cannot list CRDs (API or RBAC error), so Kyverno presence is unknown: ${crds}"
  if grep -q '\.kyverno\.io$' <<<"${crds}"; then KYVERNO_PRESENT=true; else KYVERNO_PRESENT=false; fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

cmd_install() {
  if [ -x "${SONOBUOY}" ]; then
    local have
    have="$("${SONOBUOY}" version --short 2>/dev/null || true)"
    if grep -qF "${SONOBUOY_VERSION#v}" <<<"${have}"; then
      log "sonobuoy ${SONOBUOY_VERSION} already installed at ${SONOBUOY}"
      return 0
    fi
  fi
  local os arch asset base pinvar
  case "$(uname -s)" in Darwin) os=darwin ;; Linux) os=linux ;; *) die "unsupported OS $(uname -s)" ;; esac
  case "$(uname -m)" in arm64 | aarch64) arch=arm64 ;; x86_64 | amd64) arch=amd64 ;; *) die "unsupported arch $(uname -m)" ;; esac
  asset="sonobuoy_${SONOBUOY_VERSION#v}_${os}_${arch}.tar.gz"
  base="https://github.com/vmware-tanzu/sonobuoy/releases/download/${SONOBUOY_VERSION}"
  mk_tmp
  local tmp="${TMPD}"
  log "downloading ${asset}"
  curl -fsSL -o "${tmp}/${asset}" "${base}/${asset}"
  local want got
  pinvar="SONOBUOY_SHA256_${os}_${arch}"
  want="${!pinvar:-}" # pinned in pinned-versions.env; the release checksums file is not trusted at run time
  [ -n "${want}" ] || die "no ${pinvar} in pinned-versions.env"
  got="$(sha256_of "${tmp}/${asset}")"
  [ "${want}" = "${got}" ] || die "SHA256 mismatch for ${asset}: want ${want} got ${got}"
  log "SHA256 verified (${got})"
  mkdir -p "${CACHE_DIR}"
  tar -xzf "${tmp}/${asset}" -C "${CACHE_DIR}" sonobuoy
  chmod 0755 "${SONOBUOY}"
  log "installed $("${SONOBUOY}" version --short 2>/dev/null | head -n1 || true) -> ${SONOBUOY}"
}

need_tools() {
  command -v kubectl >/dev/null 2>&1 || die "kubectl not found"
  [ -x "${SONOBUOY}" ] || die "sonobuoy missing; run: $0 install"
}

cmd_preflight() {
  need_tools
  # (1) context guard: never run against an implicit context
  [ -n "${CTX}" ] || die "set CONFORMANCE_CONTEXT (or --context) to the intended kube context"
  local current
  current="$(kubectl config current-context 2>/dev/null || true)"
  [ "${CTX}" = "${current}" ] || die "CONFORMANCE_CONTEXT='${CTX}' != current-context '${current}'; switch with 'kubectl config use-context ${CTX}'"
  log "context OK: ${CTX}"

  # (2) all nodes Ready
  local not_ready
  not_ready="$(kc get nodes --no-headers | awk '$2 !~ /^Ready/ {print $1 " (" $2 ")"}')"
  [ -z "${not_ready}" ] || die "nodes not Ready: ${not_ready}"
  log "all nodes Ready"

  # (3) schedulable nodes
  local total sched
  total="$(kc get nodes --no-headers | wc -l | tr -d ' ')"
  sched="$(kc get nodes -o jsonpath='{range .items[*]}{.spec.unschedulable}{"|"}{range .spec.taints[*]}{.effect}{","}{end}{"\n"}{end}' |
    awk -F'|' '$1 != "true" && $2 !~ /NoSchedule|NoExecute/ {n++} END {print n+0}')"
  log "nodes: ${total} total, ${sched} schedulable for e2e workloads"
  if [ "${sched}" -lt 2 ]; then
    warn "<2 schedulable nodes: multi-node conformance tests will FAIL on this cluster"
  fi

  # (4) server version and implied conformance image
  local sv
  sv="$(kc version -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])')"
  SERVER_VERSION="${sv}"
  log "server version: ${sv} (pinned K8S_VERSION: ${K8S_VERSION})"
  log "pinned conformance image: ${CONFORMANCE_IMAGE}"
  if [ "${sv}" != "${K8S_VERSION}" ]; then
    warn "server ${sv} != pinned ${K8S_VERSION}: fine for a rehearsal, 'run' (submission) refuses this"
  fi

  # (5) cleanliness
  local extra pods
  pods="$(kc get pods -A --no-headers)"
  extra="$(pods_outside_phase1 <<<"${pods}")"
  if [ -n "${extra}" ]; then
    CLEAN=false
    echo "[conformance] ################################################################" >&2
    warn "NON-CLEAN cluster: pods outside the Phase 1 namespaces (${PHASE1_NAMESPACES}) and sonobuoy: ${extra}"
    warn "certified-conformance includes [Serial]/[Disruptive] tests (e.g. NoExecuteTaintManager taint"
    warn "tests) that cordon/taint nodes and can EVICT these workloads. Use a disposable cluster."
    echo "[conformance] ################################################################" >&2
  else
    log "cluster is clean (pods only in the Phase 1 namespaces and sonobuoy)"
  fi

  # (6) Kyverno enforce policies
  detect_kyverno
  if [ "${KYVERNO_PRESENT}" = true ]; then
    local enforce
    enforce="$(kc get clusterpolicies.kyverno.io -o jsonpath='{range .items[?(@.spec.validationFailureAction=="Enforce")]}{.metadata.name}{"\n"}{end}' 2>&1)" ||
      die "Kyverno CRDs exist but ClusterPolicies cannot be listed: ${enforce}"
    if [ -n "${enforce}" ]; then
      warn "Kyverno ClusterPolicies in Enforce mode (may reject conformance test pods):"
      while IFS= read -r line; do echo "    ${line}" >&2; done <<<"${enforce}"
    else
      log "no Kyverno ClusterPolicy in Enforce mode (spec.validationFailureAction)"
    fi
  else
    log "Kyverno CRDs not present"
  fi
}

new_run_dir() {
  RUN_DIR="${CONFORMANCE_RUN_DIR:-${RESULTS_BASE}/$(date -u +%Y%m%dT%H%M%SZ)}"
  case "${RUN_DIR}" in "${REPO_ROOT}"/*) die "results dir must be outside the repo: ${RUN_DIR}" ;; esac
  mkdir -p "${RUN_DIR}"
  log "results dir: ${RUN_DIR}"
}

sb() { "${SONOBUOY}" --context "${CTX}" "$@"; }

cmd_retrieve() {
  need_tools
  [ -n "${CTX}" ] || die "set CONFORMANCE_CONTEXT (or --context)"
  [ -n "${RUN_DIR:-}" ] || new_run_dir
  local tarball
  tarball="$(sb retrieve "${RUN_DIR}")"
  [ -f "${tarball}" ] || die "sonobuoy retrieve produced no tarball (got '${tarball}')"
  mkdir -p "${RUN_DIR}/extracted"
  tar -xzf "${tarball}" -C "${RUN_DIR}/extracted"
  local f
  for f in e2e.log junit_01.xml; do
    if [ -f "${RUN_DIR}/extracted/plugins/e2e/results/global/${f}" ]; then
      cp "${RUN_DIR}/extracted/plugins/e2e/results/global/${f}" "${RUN_DIR}/${f}"
    else
      warn "${f} not found in results tarball"
    fi
  done
  {
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "context: ${CTX}"
    echo "narwhal_git_sha: $(git_sha)"
    echo "kubectl_version:"
    kc version -o yaml
    echo "sonobuoy_version: $("${SONOBUOY}" version --short 2>/dev/null | tr '\n' ' ')"
    echo "nodes:"
    kc get nodes -o wide
  } >"${RUN_DIR}/environment.txt" 2>&1
  log "environment manifest: ${RUN_DIR}/environment.txt"
  "${SONOBUOY}" results "${tarball}" || warn "sonobuoy results failed"
}

cmd_dry_run() {
  cmd_preflight
  new_run_dir
  # D1: e2e plugin only. The default systemd-logs plugin needs a privileged DaemonSet that
  # Kyverno disallow-privileged-containers denies (measured 2026-12-08), which stalls the
  # aggregator forever. Certification artifacts (e2e.log, junit_01.xml) come from e2e only.
  sb run --mode="${RUN_MODE}" --plugin=e2e --plugin-env=e2e.E2E_DRYRUN=true --wait
  cmd_retrieve
  # A dry-run e2e.log holds only the suite summary; the test names live in junit_01.xml
  # as the non-skipped testcases (441 on v1.35.7, measured 2026-12-08).
  if [ -f "${RUN_DIR}/junit_01.xml" ]; then
    python3 -I -c '
import sys, xml.etree.ElementTree as ET
for c in ET.parse(sys.argv[1]).getroot().iter("testcase"):
    n = c.get("name", "")
    if c.find("skipped") is None and "[Conformance]" in n:
        print(n)
' "${RUN_DIR}/junit_01.xml" | sort -u >"${RUN_DIR}/tests-list.txt" || true
    log "test list ($(wc -l <"${RUN_DIR}/tests-list.txt" | tr -d ' ') lines): ${RUN_DIR}/tests-list.txt"
  fi
}

# Rehearsal run: e2e plugin only (D1), any server version, never submission evidence.
cmd_rehearse() {
  cmd_preflight
  if [ "${CLEAN}" != true ] && [ "${ALLOW_DISRUPTIVE}" != true ]; then
    die "non-clean cluster: certified-conformance runs [Serial]/[Disruptive] tests; re-run with --allow-disruptive to accept"
  fi
  new_run_dir
  # No focus/skip overrides: certification requires E2E_FOCUS=\[Conformance\] and empty E2E_SKIP.
  sb run --mode="${RUN_MODE}" --plugin=e2e --wait # D1: see cmd_dry_run
  cmd_retrieve
}

# Submission run (CNCF instructions.md: `sonobuoy run --mode=certified-conformance`). In Sonobuoy v0.57.6
# (cmd/sonobuoy/app/modes.go) this mode is focus=\[Conformance\], no skip, "the entire conformance suite, even
# disruptive tests", and runs the default plugins e2e + systemd-logs; so no --plugin override here: the
# systemd-logs DaemonSet is privileged, which is why the cluster must be Phase-1-only (no Kyverno).
cmd_run() {
  cmd_preflight
  [ "${SERVER_VERSION}" = "${K8S_VERSION}" ] ||
    die "server version ${SERVER_VERSION} != pinned K8S_VERSION ${K8S_VERSION}: a submission run needs the exact pinned version (rehearse/dry-run allow others)"
  [ "${KYVERNO_PRESENT:-false}" != true ] ||
    die "Kyverno is installed: its policies block hostPort/hostNetwork/privileged conformance pods; run on a clean Phase-1-only cluster (kubeadm + Cilium + base addons), not the full platform"
  if [ "${CLEAN}" != true ] && [ "${ALLOW_DISRUPTIVE}" != true ]; then
    die "non-clean cluster: certified-conformance runs [Serial]/[Disruptive] tests; re-run with --allow-disruptive to accept"
  fi
  new_run_dir
  # --kube-conformance-image pins the digest; --kubernetes-version is not passed with it (Sonobuoy warns about
  # the combination) because the server version was just checked to equal K8S_VERSION.
  sb run --mode="${RUN_MODE}" --kube-conformance-image "${CONFORMANCE_IMAGE}" --wait
  cmd_retrieve
  log "next: $0 submission --tarball <tarball above>"
}

# Assemble ${RESULTS_BASE}/submission/${SUBMISSION_DIR} locally and verify it. Never pushes or opens a PR.
cmd_submission() {
  [ -n "${TARBALL}" ] && [ -f "${TARBALL}" ] || die "submission needs --tarball <existing sonobuoy results tarball>"
  local out="${RESULTS_BASE}/submission/${SUBMISSION_DIR}" g="plugins/e2e/results/global" sha tmp
  case "${out}" in "${REPO_ROOT}"/*) die "submission dir must be outside the repo: ${out}" ;; esac
  mkdir -p "${out}"
  mk_tmp
  tmp="${TMPD}"
  tar -xzf "${TARBALL}" -C "${tmp}" "${g}/e2e.log" "${g}/junit_01.xml" || die "tarball lacks ${g}/e2e.log or junit_01.xml"
  cp "${tmp}/${g}/e2e.log" "${tmp}/${g}/junit_01.xml" "${out}/"
  sha="$(git_sha)"
  sed -e "s|@K8S_VERSION@|${K8S_VERSION}|g" -e "s|@SONOBUOY_VERSION@|${SONOBUOY_VERSION}|g" \
    -e "s|@RUN_MODE@|${RUN_MODE}|g" -e "s|@CONFORMANCE_IMAGE@|${CONFORMANCE_IMAGE}|g" \
    -e "s|@CONFORMANCE_TEST_COUNT@|${CONFORMANCE_TEST_COUNT}|g" -e "s|@NARWHAL_GIT_SHA@|${sha}|g" \
    "${HERE}/submission/README.md.tmpl" >"${out}/README.md"
  if [ -n "${PRODUCT_YAML}" ]; then cp "${PRODUCT_YAML}" "${out}/PRODUCT.yaml"
  elif [ ! -f "${out}/PRODUCT.yaml" ]; then cp "${HERE}/submission/PRODUCT.yaml.tmpl" "${out}/PRODUCT.yaml"; fi
  log "assembled ${out}"
  python3 -I "${HERE}/verify-submission.py" "${out}" "${CONFORMANCE_TEST_COUNT}" "${TARBALL}" "${K8S_VERSION}" "${CONFORMANCE_IMAGE}" ||
    die "submission directory NOT valid (fill PRODUCT.yaml, then re-run with --product-yaml or edit ${out}/PRODUCT.yaml)"
  log "verified; copy ${out} into a cncf/k8s-conformance fork yourself (nothing is pushed or submitted)"
}

cmd_delete() {
  need_tools
  [ -n "${CTX}" ] || die "set CONFORMANCE_CONTEXT (or --context)"
  sb delete --wait
}

main() {
  local cmd="${1:-}"
  [ -n "${cmd}" ] || { awk 'NR >= 4 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"; exit 2; }
  trap cleanup EXIT
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      --context) [ $# -ge 2 ] || die "--context needs a value"; CTX="$2"; shift ;;
      --context=*) CTX="${1#--context=}" ;;
      --allow-disruptive) ALLOW_DISRUPTIVE=true ;;
      --tarball) [ $# -ge 2 ] || die "--tarball needs a value"; TARBALL="$2"; shift ;;
      --product-yaml) [ $# -ge 2 ] || die "--product-yaml needs a value"; PRODUCT_YAML="$2"; shift ;;
      *) die "unknown flag: $1" ;;
    esac
    shift
  done
  case "${cmd}" in
    install) cmd_install ;;
    preflight) cmd_preflight ;;
    dry-run) cmd_dry_run ;;
    rehearse) cmd_rehearse ;;
    run) cmd_run ;;
    submission) cmd_submission ;;
    retrieve) cmd_retrieve ;;
    delete) cmd_delete ;;
    *) die "unknown command: ${cmd} (install|preflight|dry-run|rehearse|run|retrieve|submission|delete)" ;;
  esac
}

# Sourcing the file (R496 unit-tests pods_outside_phase1 and detect_kyverno) must not run anything.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
