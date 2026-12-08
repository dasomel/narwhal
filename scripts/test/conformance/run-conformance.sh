#!/bin/bash
set -euo pipefail

#=========================================
# Narwhal - CNCF Certified Kubernetes Conformance rehearsal runner (Sonobuoy)
#=========================================
# Rehearsal only: this is NOT certification evidence (see README.md).
#
# Usage (run from a workstation with kubectl; never inside the repo's results):
#   CONFORMANCE_CONTEXT=<ctx> scripts/test/conformance/run-conformance.sh <cmd> [flags]
#
# Commands:
#   install     download pinned Sonobuoy and verify its SHA256 (idempotent)
#   preflight   context guard, node readiness, headroom, image, cleanliness, Kyverno
#   dry-run     preflight, then a certified-conformance run with E2E_DRYRUN=true
#   run         preflight, then the full certified-conformance run
#               (refuses a non-clean cluster unless --allow-disruptive)
#   retrieve    fetch + extract results, record the environment manifest
#   delete      remove the sonobuoy namespace and resources
#
# Flags: --context <ctx> (same as CONFORMANCE_CONTEXT), --allow-disruptive
# Env:   CONFORMANCE_CONTEXT, CONFORMANCE_RESULTS_DIR (default ~/narwhal-conformance),
#        CONFORMANCE_RUN_DIR (reuse an existing run dir for retrieve),
#        SONOBUOY_CACHE_DIR (default ${XDG_CACHE_HOME:-~/.cache}/narwhal/sonobuoy/v0.57.5)

SONOBUOY_VERSION="0.57.5" # >=2 weeks old; v0.57.6 deliberately skipped
CACHE_DIR="${SONOBUOY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/narwhal/sonobuoy/v${SONOBUOY_VERSION}}"
SONOBUOY="${CACHE_DIR}/sonobuoy"
RESULTS_BASE="${CONFORMANCE_RESULTS_DIR:-${HOME}/narwhal-conformance}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CTX="${CONFORMANCE_CONTEXT:-}"
ALLOW_DISRUPTIVE=false
CLEAN=true

log() { echo "[conformance] $*" >&2; }
warn() { echo "[conformance] WARN: $*" >&2; }
die() { echo "[conformance] ERROR: $*" >&2; exit 1; }

kc() { kubectl --context "${CTX}" "$@"; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

cmd_install() {
  if [ -x "${SONOBUOY}" ] && "${SONOBUOY}" version --short 2>/dev/null | grep -q "${SONOBUOY_VERSION}"; then
    log "sonobuoy ${SONOBUOY_VERSION} already installed at ${SONOBUOY}"
    return 0
  fi
  local os arch asset base tmp
  case "$(uname -s)" in Darwin) os=darwin ;; Linux) os=linux ;; *) die "unsupported OS $(uname -s)" ;; esac
  case "$(uname -m)" in arm64 | aarch64) arch=arm64 ;; x86_64 | amd64) arch=amd64 ;; *) die "unsupported arch $(uname -m)" ;; esac
  asset="sonobuoy_${SONOBUOY_VERSION}_${os}_${arch}.tar.gz"
  base="https://github.com/vmware-tanzu/sonobuoy/releases/download/v${SONOBUOY_VERSION}"
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" RETURN
  log "downloading ${asset}"
  curl -fsSL -o "${tmp}/${asset}" "${base}/${asset}"
  curl -fsSL -o "${tmp}/checksums.txt" "${base}/sonobuoy_${SONOBUOY_VERSION}_checksums.txt"
  local want got
  want="$(awk -v a="${asset}" '$2 == a {print $1}' "${tmp}/checksums.txt")"
  [ -n "${want}" ] || die "no checksum for ${asset} in release checksums file"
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
  log "server version: ${sv}"
  log "conformance image: registry.k8s.io/conformance:${sv}"

  # (5) cleanliness
  local extra
  extra="$(kc get pods -A --no-headers | awk '$1 !~ /^(kube-system|kube-public|kube-node-lease|default|sonobuoy)$/ {print $1}' | sort | uniq -c | awk '{print $2 "=" $1}' | tr '\n' ' ')"
  if [ -n "${extra}" ]; then
    CLEAN=false
    echo "[conformance] ################################################################" >&2
    warn "NON-CLEAN cluster: pods outside kube-system/kube-public/kube-node-lease/default/sonobuoy: ${extra}"
    warn "certified-conformance includes [Serial]/[Disruptive] tests (e.g. NoExecuteTaintManager taint"
    warn "tests) that cordon/taint nodes and can EVICT these workloads. Use a disposable cluster."
    echo "[conformance] ################################################################" >&2
  else
    log "cluster is clean (no workloads outside system namespaces)"
  fi

  # (6) Kyverno enforce policies
  if kc get crd clusterpolicies.kyverno.io >/dev/null 2>&1; then
    local enforce
    enforce="$(kc get clusterpolicies.kyverno.io -o jsonpath='{range .items[?(@.spec.validationFailureAction=="Enforce")]}{.metadata.name}{"\n"}{end}')"
    if [ -n "${enforce}" ]; then
      warn "Kyverno ClusterPolicies in Enforce mode (may reject conformance test pods):"
      echo "${enforce}" | sed 's/^/    /' >&2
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
    echo "narwhal_git_sha: $(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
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
  sb run --mode=certified-conformance --plugin=e2e --plugin-env=e2e.E2E_DRYRUN=true --wait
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

cmd_run() {
  cmd_preflight
  if [ "${CLEAN}" != true ] && [ "${ALLOW_DISRUPTIVE}" != true ]; then
    die "non-clean cluster: certified-conformance runs [Serial]/[Disruptive] tests; re-run with --allow-disruptive to accept"
  fi
  new_run_dir
  # No focus/skip overrides: certification requires E2E_FOCUS=\[Conformance\] and empty E2E_SKIP.
  sb run --mode=certified-conformance --plugin=e2e --wait # D1: see cmd_dry_run
  cmd_retrieve
}

cmd_delete() {
  need_tools
  [ -n "${CTX}" ] || die "set CONFORMANCE_CONTEXT (or --context)"
  sb delete --wait
}

main() {
  local cmd="${1:-}"
  [ -n "${cmd}" ] || { sed -n '4,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      --context) [ $# -ge 2 ] || die "--context needs a value"; CTX="$2"; shift ;;
      --context=*) CTX="${1#--context=}" ;;
      --allow-disruptive) ALLOW_DISRUPTIVE=true ;;
      *) die "unknown flag: $1" ;;
    esac
    shift
  done
  case "${cmd}" in
    install) cmd_install ;;
    preflight) cmd_preflight ;;
    dry-run) cmd_dry_run ;;
    run) cmd_run ;;
    retrieve) cmd_retrieve ;;
    delete) cmd_delete ;;
    *) die "unknown command: ${cmd} (install|preflight|dry-run|run|retrieve|delete)" ;;
  esac
}

main "$@"
