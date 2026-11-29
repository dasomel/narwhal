#!/usr/bin/env bash
#=========================================================================
# apisix-etcd-tls-rollout.sh
# Executable, fail-closed rollout, verification, backup, renewal-check, and
# rollback driver for KISA-ETCD-02 Stage 2 (platform-system/apisix-etcd mTLS).
#
# Ownership & runtime facts (verified read-only against live cluster & image config 2026-11-24):
#   - ArgoCD App devtools/narwhal-platform (git path charts/narwhal-platform)
#       -> Deployment/platform-system/apisix-etcd (container: etcd,
#          registry.k8s.io/etcd:3.5.31-0 — distroless, verified via crane config/export:
#          /usr/local/bin/{etcd,etcdctl,etcdutl} ONLY; NO /bin/sh, cat, wc, stat, tar, sha256sum)
#       -> Certificate/platform-system/apisix-etcd-tls & apisix-etcd-client-tls
#   - ArgoCD App devtools/idp-apps (git path charts/narwhal-apps)
#       -> Application/devtools/apisix (Helm chart apisix 2.13.0)
#       -> Deployment/platform-system/apisix (container: apisix,
#          apache/apisix:3.15.0-ubuntu — has resty + /usr/local/apisix/deps/share/lua/5.1/resty/http.lua,
#          openssl, cat, ls, grep, sha256sum; NO curl/wget/python3)
#
# Usage:
#   scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig <path> [options] run <step1|step2|all>
#   scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig <path> [options] <building-block-subcommand>
#
# Orchestrated entrypoint (recommended — sequencing runs under internal set -euo pipefail):
#   run step1       preflight -> backup -> step1 (1A -> 1B) -> verify-step1
#   run step2       verify-step1 -> step2 -> verify-step2
#   run all         run step1 -> run step2
#
# Building-block subcommands:
#   preflight       Verify tools, ArgoCD apps, workloads, and record healthy route baseline
#   backup          Single in-PVC etcd snapshot + snapshot status (+ single-artifact stream check if cat exists) + CR export
#   step1           Requires fresh preflight+backup state; push Step 1A -> gates -> Step 1B -> verify-step1 (resumable)
#   verify-step1    Run Step 1B convergence, rendered-config, mTLS, route, divergence, and SSO gates
#   step2           Requires verify-step1 passed in state dir + live HTTPS+mTLS pre-check; push Step 2 -> verify-step2 (resumable)
#   verify-step2    Run Step 2 convergence, HTTP-fail, mTLS, restart, disposable ApisixRoute, and SSO gates
#   rollback-step2  Restore Step 1 dual-stack on apisix-etcd -> verify HTTP + HTTPS+mTLS + routes
#   rollback-step1  Restore dual-stack if needed -> revert APISIX to HTTP -> gate running APISIX HTTP config+read -> revert etcd to HTTP
#   verify-renewal  Check leaf certs Ready + notBefore vs oldest apisix pod startTime (+ optional --restart-if-stale) + mTLS probe
#=========================================================================
set -euo pipefail
umask 077

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
PUSH_SCRIPT="${PUSH_SCRIPT:-${REPO_ROOT}/scripts/gitops/push-to-gitea.sh}"
RECOVER_SCRIPT="${RECOVER_SCRIPT:-${REPO_ROOT}/scripts/cluster/lib/recover-apisix-resource-sync.sh}"
SSO_SCRIPT="${SSO_SCRIPT:-${REPO_ROOT}/scripts/test/test-sso.sh}"

NS_PLATFORM="platform-system"
NS_ARGOCD="devtools"
ETCD_HOST="apisix-etcd.platform-system.svc.cluster.local"
ETCD_HTTP_URL="http://${ETCD_HOST}:2379"
ETCD_HTTPS_URL="https://${ETCD_HOST}:2379"
ETCD_CONTAINER="etcd"
APISIX_CONTAINER="apisix"
ETCD_SNAPSHOT_IN_POD="/var/etcd/data/pre-tls-backup.db"
ETCD_SNAPSHOT_TRAILER_BYTES=32
FILE_INFRA="charts/narwhal-platform/templates/apisix-infra.yaml"
FILE_APISIX="charts/narwhal-apps/templates/apisix.yaml"
ROUTE_HOSTS=(portal keycloak gitea argocd grafana)

# Options (KUBECONFIG MUST be supplied via --kubeconfig or KUBECONFIG env; NEVER defaulted)
KC_PATH="${KUBECONFIG:-}"
DRY_RUN=0
DOMAIN="${NARWHAL_DOMAIN:-local.narwhal.internal}"
STATE_DIR="${STATE_DIR:-${TMPDIR:-/tmp}/apisix-etcd-tls-rollout}"
# D-ETCD-MTLS-REBASE-SHAS: defaults point to the rebased origin/main base and Step 1 commit
# on fix/kisa-apisix-etcd-tls so rev-parse never depends on pre-rebase orphaned SHAs.
# Cost: re-update if rebased again; escape hatch: --base-sha / --step1-sha / --step2-sha.
BASE_SHA="${BASE_SHA:-c266e85b}"
STEP1_SHA="${STEP1_SHA:-a1990e2d}"
STEP2_SHA="${STEP2_SHA:-HEAD}"
POLL_INTERVAL="${POLL_INTERVAL:-5}"
POLL_ATTEMPTS="${POLL_ATTEMPTS:-60}"
WAIT_TIMEOUT="${WAIT_TIMEOUT:-120s}"
DELETE_TIMEOUT="${DELETE_TIMEOUT:-60s}"
PREFLIGHT_MAX_AGE_SEC="${PREFLIGHT_MAX_AGE_SEC:-86400}"
GITEA_PF_PORT="${GITEA_PF_PORT:-13001}"
TARGET_REV_ARG=""
PREV_GEN_ARG=""
PREV_CHECKSUM_ARG=""
SKIP_SSO=0
RESTART_IF_STALE=0
SUBCMD=""
RUN_PHASE=""

CLEANUP_PATHS=()
CLEANUP_PIDS=()
CLEANUP_PROBE_ROUTE=""
CLEANUP_IN_PROGRESS=0
STATE_DIR_LOGGED=0
LAST_PUSH_NOOP=0

cleanup_probe_route() {
  if [[ -n "${CLEANUP_PROBE_ROUTE}" ]] && (( DRY_RUN == 0 )); then
    local route_name="${CLEANUP_PROBE_ROUTE}"
    CLEANUP_PROBE_ROUTE=""
    kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" \
      delete apisixroute "${route_name}" --ignore-not-found --wait=true --timeout="${DELETE_TIMEOUT}" \
      >/dev/null 2>&1 || true
  fi
}

cleanup() {
  if (( CLEANUP_IN_PROGRESS )); then
    return 0
  fi
  CLEANUP_IN_PROGRESS=1
  cleanup_probe_route
  local p pid
  if [[ ${#CLEANUP_PIDS[@]} -gt 0 ]]; then
    for pid in "${CLEANUP_PIDS[@]}"; do
      kill "${pid}" 2>/dev/null || true
    done
  fi
  if [[ ${#CLEANUP_PATHS[@]} -gt 0 ]]; then
    for p in "${CLEANUP_PATHS[@]}"; do
      rm -rf "${p}" 2>/dev/null || true
    done
  fi
}

register_traps() {
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM
  trap 'cleanup_probe_route' ERR
  trap cleanup EXIT
}
register_traps

log() { printf '[apisix-etcd-tls] %s\n' "$*" >&2; }
die() { printf '[apisix-etcd-tls] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF'
Usage:
  apisix-etcd-tls-rollout.sh --kubeconfig <path> [options] run <step1|step2|all>
  apisix-etcd-tls-rollout.sh --kubeconfig <path> [options] <subcommand>

Required:
  --kubeconfig <path>     Explicit kubeconfig path (or set KUBECONFIG env; never defaulted)

Options:
  --dry-run               Print every command without executing mutations or cluster queries
  --domain <domain>       Base domain (default: local.narwhal.internal)
  --state-dir <dir>       State/baseline directory (mode 0700; default: $TMPDIR/apisix-etcd-tls-rollout)
  --base-sha <sha>        Pre-Stage-2 git commit (default: c266e85b)
  --step1-sha <sha>       Step 1 dual-stack git commit (default: a1990e2d)
  --step2-sha <sha>       Step 2 HTTPS-only git commit (default: HEAD)
  --poll-interval <sec>   Seconds between poll attempts (default: 5)
  --poll-attempts <n>     Max poll attempts per gate (default: 60)
  --target-rev <sha>      Override expected ArgoCD revision for verify-step1 / verify-step2
  --prev-gen <n>          Override previous Deployment generation for verify-step1 / verify-step2
  --prev-checksum <hex>   Override previous apisix checksum/config annotation for verify-step1
  --skip-sso              Skip scripts/test/test-sso.sh in verify-step1 / verify-step2
  --restart-if-stale      In verify-renewal, rollout-restart deployment/apisix if leaf cert is newer than pod

Orchestrated subcommand:
  run step1               preflight -> backup -> step1 -> verify-step1 (internal set -euo pipefail)
  run step2               verify-step1 -> step2 -> verify-step2 (internal set -euo pipefail)
  run all                 run step1 -> run step2

Building-block subcommands:
  preflight | backup | step1 | verify-step1 | step2 | verify-step2 | rollback-step2 | rollback-step1 | verify-renewal
EOF
}

#--- argument parsing -----------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --kubeconfig)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      KC_PATH="$2"; shift 2 ;;
    --kubeconfig=*)
      KC_PATH="${1#*=}"; shift ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    --domain)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      DOMAIN="$2"; shift 2 ;;
    --state-dir)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      STATE_DIR="$2"; shift 2 ;;
    --base-sha)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      BASE_SHA="$2"; shift 2 ;;
    --step1-sha)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      STEP1_SHA="$2"; shift 2 ;;
    --step2-sha)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      STEP2_SHA="$2"; shift 2 ;;
    --poll-interval)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      POLL_INTERVAL="$2"; shift 2 ;;
    --poll-attempts)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      POLL_ATTEMPTS="$2"; shift 2 ;;
    --target-rev)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      TARGET_REV_ARG="$2"; shift 2 ;;
    --prev-gen)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      PREV_GEN_ARG="$2"; shift 2 ;;
    --prev-checksum)
      [[ $# -ge 2 ]] || { usage; exit 2; }
      PREV_CHECKSUM_ARG="$2"; shift 2 ;;
    --skip-sso)
      SKIP_SSO=1; shift ;;
    --restart-if-stale)
      RESTART_IF_STALE=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    run)
      [[ -z "${SUBCMD}" ]] || { echo "ERROR: duplicate subcommand '$1'" >&2; usage; exit 2; }
      [[ $# -ge 2 ]] || { echo "ERROR: 'run' requires a phase: step1 | step2 | all" >&2; usage; exit 2; }
      SUBCMD="run"
      RUN_PHASE="$2"
      case "${RUN_PHASE}" in
        step1|step2|all) ;;
        *) echo "ERROR: unknown 'run' phase '${RUN_PHASE}' (expected: step1 | step2 | all)" >&2; usage; exit 2 ;;
      esac
      shift 2 ;;
    preflight|backup|step1|verify-step1|step2|verify-step2|rollback-step2|rollback-step1|verify-renewal)
      [[ -z "${SUBCMD}" ]] || { echo "ERROR: duplicate subcommand '$1'" >&2; usage; exit 2; }
      SUBCMD="$1"; shift ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "${SUBCMD}" ]]; then
  echo "ERROR: subcommand is required" >&2
  usage
  exit 2
fi

if [[ -z "${KC_PATH}" ]]; then
  echo "ERROR: KUBECONFIG must be passed explicitly via --kubeconfig <path> or KUBECONFIG env (never defaulted)" >&2
  exit 2
fi

if (( DRY_RUN == 0 )) && [[ ! -r "${KC_PATH}" ]]; then
  echo "ERROR: kubeconfig is not readable: ${KC_PATH}" >&2
  exit 2
fi

export KUBECONFIG="${KC_PATH}"
STATE_FILE="${STATE_DIR}/state.env"

#--- low-level command & state helpers ------------------------------------
print_dry() {
  printf 'DRY-RUN:'
  local arg
  for arg in "$@"; do
    printf ' %q' "${arg}"
  done
  printf '\n'
}

kctl() {
  if (( DRY_RUN )); then
    print_dry kubectl --kubeconfig "${KC_PATH}" "$@"
    return 0
  fi
  kubectl --kubeconfig "${KC_PATH}" "$@"
}

local_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  else
    shasum -a 256 "${file}" | awk '{print $1}'
  fi
}

file_mode_octal() {
  local path="$1" mode=""
  if mode="$(stat -f '%Lp' "${path}" 2>/dev/null)" && [[ "${mode}" =~ ^[0-7]{3,4}$ ]]; then
    printf '%s\n' "${mode}"
    return 0
  fi
  if mode="$(stat -c '%a' "${path}" 2>/dev/null)" && [[ "${mode}" =~ ^[0-7]{3,4}$ ]]; then
    printf '%s\n' "${mode}"
    return 0
  fi
  die "unable to inspect file mode via stat for ${path}"
}

ensure_state_dir() {
  if (( DRY_RUN )); then
    if (( STATE_DIR_LOGGED == 0 )); then
      print_dry mkdir -p "${STATE_DIR}"
      print_dry chmod 0700 "${STATE_DIR}"
      STATE_DIR_LOGGED=1
    fi
    return 0
  fi
  mkdir -p "${STATE_DIR}"
  chmod 0700 "${STATE_DIR}"
  local dir_mode
  dir_mode="$(file_mode_octal "${STATE_DIR}")"
  [[ "${dir_mode}" == "700" || "${dir_mode}" == "0700" ]] \
    || die "state dir ${STATE_DIR} has unsafe permissions (${dir_mode}); expected 0700"
  if (( STATE_DIR_LOGGED == 0 )); then
    log "State directory: ${STATE_DIR} (mode ${dir_mode}, state file: ${STATE_FILE})"
    STATE_DIR_LOGGED=1
  fi
}

state_get() {
  local key="$1"
  [[ -r "${STATE_FILE}" ]] || return 0
  local line k v found=""
  while IFS= read -r line || [[ -n "${line}" ]]; do
    [[ "${line}" == *"="* ]] || continue
    k="${line%%=*}"
    v="${line#*=}"
    if [[ "${k}" == "${key}" ]]; then
      found="${v}"
    fi
  done < "${STATE_FILE}"
  printf '%s' "${found}"
}

state_set() {
  local key="$1" val="$2"
  if (( DRY_RUN )); then
    return 0
  fi
  ensure_state_dir
  local tmp_state line k
  tmp_state="$(mktemp "${STATE_DIR}/.state.env.XXXXXX")"
  CLEANUP_PATHS+=("${tmp_state}")
  if [[ -r "${STATE_FILE}" ]]; then
    while IFS= read -r line || [[ -n "${line}" ]]; do
      [[ "${line}" == *"="* ]] || continue
      k="${line%%=*}"
      if [[ "${k}" != "${key}" ]]; then
        printf '%s\n' "${line}" >> "${tmp_state}"
      fi
    done < "${STATE_FILE}"
  fi
  printf '%s=%s\n' "${key}" "${val}" >> "${tmp_state}"
  chmod 0600 "${tmp_state}"
  local st_mode
  st_mode="$(file_mode_octal "${tmp_state}")"
  [[ "${st_mode}" == "600" || "${st_mode}" == "0600" ]] \
    || die "state file ${tmp_state} has unsafe permissions (${st_mode}); expected 0600"
  mv "${tmp_state}" "${STATE_FILE}"
}

sleep_poll() {
  if [[ "${POLL_INTERVAL}" != "0" ]]; then
    sleep "${POLL_INTERVAL}"
  fi
}

require_tools() {
  local tool
  for tool in kubectl curl git python3; do
    command -v "${tool}" >/dev/null 2>&1 || die "required tool missing on PATH: ${tool}"
  done
  [[ -x "${PUSH_SCRIPT}" ]] || die "missing push-to-gitea.sh at ${PUSH_SCRIPT}"
  [[ -x "${RECOVER_SCRIPT}" ]] || die "missing recover-apisix-resource-sync.sh at ${RECOVER_SCRIPT}"
}

get_running_pod() {
  local label="$1"
  if (( DRY_RUN )); then
    printf '<pod:%s>\n' "${label}"
    return 0
  fi
  local pod
  pod="$(kctl -n "${NS_PLATFORM}" get pod -l "${label}" --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  if [[ -z "${pod}" ]]; then
    pod="$(kctl -n "${NS_PLATFORM}" get pod -l "${label}" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  fi
  [[ -n "${pod}" ]] || die "no pod found in ${NS_PLATFORM} for selector ${label}"
  printf '%s\n' "${pod}"
}

get_deploy_gen() {
  local deploy="$1"
  if (( DRY_RUN )); then
    printf '0\n'
    return 0
  fi
  local gen
  gen="$(kctl -n "${NS_PLATFORM}" get deploy "${deploy}" -o jsonpath='{.metadata.generation}')"
  [[ "${gen}" =~ ^[0-9]+$ ]] || die "unexpected generation for deploy/${deploy}: '${gen}'"
  printf '%s\n' "${gen}"
}

get_apisix_template_checksum() {
  if (( DRY_RUN )); then
    printf '<checksum/config>\n'
    return 0
  fi
  kctl -n "${NS_PLATFORM}" get deploy apisix \
    -o jsonpath='{.spec.template.metadata.annotations.checksum/config}'
}

get_argocd_rev() {
  local app="$1"
  if (( DRY_RUN )); then
    printf '<prev-rev:%s>\n' "${app}"
    return 0
  fi
  kctl -n "${NS_ARGOCD}" get application "${app}" -o jsonpath='{.status.sync.revision}' 2>/dev/null || true
}

#--- GitOps delivery & Gitea HEAD / live blob resolution ------------------
# D-ETCD-MTLS-GITEA-AUTH: pass Gitea credentials via `curl -K -` stdin header (never
# `-u user:pw` on argv / ps) and verify the port-forward TCP listener belongs to our
# kubectl PID before sending credentials. Cost: requires lsof/ss or kubectl stdout
# confirmation; escape hatch: GITEA_REMOTE_URL for offline bare-git testing.
verify_pf_listener_pid() {
  local pf_pid="$1" port="$2" pf_log="$3"
  kill -0 "${pf_pid}" 2>/dev/null || return 1
  grep -Fq "Forwarding from 127.0.0.1:${port} ->" "${pf_log}" 2>/dev/null || return 1
  if command -v lsof >/dev/null 2>&1; then
    local pids
    pids="$(lsof -nP -iTCP:"${port}" -sTCP:LISTEN -Fp 2>/dev/null || true)"
    printf '%s\n' "${pids}" | grep -qx "p${pf_pid}" || return 1
  elif command -v ss >/dev/null 2>&1; then
    local ss_out
    ss_out="$(ss -ltnp "sport = :${port}" 2>/dev/null || true)"
    printf '%s\n' "${ss_out}" | grep -Fq "pid=${pf_pid}," || return 1
  fi
  return 0
}

gitea_api_get() {
  local api_path="$1"
  local pw auth_b64 pf_log pf_pid ready=0 i resp
  pw="$(kctl -n "${NS_ARGOCD}" get secret gitea-admin -o jsonpath='{.data.admin-password}' | base64 -d)"
  [[ -n "${pw}" ]] || die "gitea-admin password empty in namespace ${NS_ARGOCD}"
  auth_b64="$(printf '%s:%s' "gitea-admin" "${pw}" | base64 | tr -d '\n')"
  unset pw

  pf_log="$(mktemp)"
  CLEANUP_PATHS+=("${pf_log}")
  kubectl --kubeconfig "${KC_PATH}" -n "${NS_ARGOCD}" port-forward --address 127.0.0.1 \
    svc/gitea-http "${GITEA_PF_PORT}:3000" >"${pf_log}" 2>&1 &
  pf_pid=$!
  CLEANUP_PIDS+=("${pf_pid}")

  for i in $(seq 1 20); do
    if ! kill -0 "${pf_pid}" 2>/dev/null; then
      rm -f "${pf_log}"
      die "port-forward to devtools/gitea-http:${GITEA_PF_PORT} exited prematurely (port conflict or API error)"
    fi
    if verify_pf_listener_pid "${pf_pid}" "${GITEA_PF_PORT}" "${pf_log}" \
       && curl -sf -m 2 "http://127.0.0.1:${GITEA_PF_PORT}/" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )) || ! verify_pf_listener_pid "${pf_pid}" "${GITEA_PF_PORT}" "${pf_log}"; then
    kill "${pf_pid}" 2>/dev/null || true
    wait "${pf_pid}" 2>/dev/null || true
    rm -f "${pf_log}"
    die "port-forward listener on 127.0.0.1:${GITEA_PF_PORT} not verified as our kubectl (pid=${pf_pid})"
  fi

  resp="$(printf 'header = "Authorization: Basic %s"\n' "${auth_b64}" | \
    curl -sf -m 15 -K - "http://127.0.0.1:${GITEA_PF_PORT}${api_path}")" || {
    kill "${pf_pid}" 2>/dev/null || true
    wait "${pf_pid}" 2>/dev/null || true
    rm -f "${pf_log}"
    die "Gitea API query failed for ${api_path}"
  }
  unset auth_b64
  kill "${pf_pid}" 2>/dev/null || true
  wait "${pf_pid}" 2>/dev/null || true
  rm -f "${pf_log}"
  printf '%s' "${resp}"
}

gitea_main_sha() {
  if (( DRY_RUN )); then
    print_dry "# resolve Gitea narwhal-gitops main HEAD SHA"
    printf '<gitea-main-sha>\n'
    return 0
  fi
  # Offline testing override matching push-to-gitea.sh (GITEA_REMOTE_URL)
  if [[ -n "${GITEA_REMOTE_URL:-}" ]]; then
    local sha
    sha="$(git ls-remote "${GITEA_REMOTE_URL}" refs/heads/main | awk '{print $1}')"
    [[ -n "${sha}" ]] || die "failed to resolve main SHA from GITEA_REMOTE_URL=${GITEA_REMOTE_URL}"
    printf '%s\n' "${sha}"
    return 0
  fi

  local resp sha
  resp="$(gitea_api_get "/api/v1/repos/gitea-admin/narwhal-gitops/branches/main")"
  sha="$(printf '%s' "${resp}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["commit"]["id"])')"
  [[ -n "${sha}" ]] || die "Gitea API returned empty commit SHA"
  printf '%s\n' "${sha}"
}

push_gitops_file() {
  local app="$1" sha="$2" rel_file="$3" commit_msg="$4"
  LAST_PUSH_NOOP=0
  local resolved_sha
  if (( DRY_RUN )); then
    resolved_sha="${sha}"
    log "PLAN: push to Gitea -> Application=${NS_ARGOCD}/${app} (source commit=${resolved_sha}) files=[${rel_file}]"
    print_dry git -C "${REPO_ROOT}" show "${resolved_sha}:gitops/${rel_file}" ">" "<temp-gitops>/${rel_file}"
    print_dry env GITOPS_DIR="<temp-gitops>" ARGOCD_APP="${app}" KUBECONFIG="${KC_PATH}" \
      "${PUSH_SCRIPT}" "${commit_msg}" "${rel_file}"
    return 0
  fi

  resolved_sha="$(git -C "${REPO_ROOT}" rev-parse --verify "${sha}^{commit}")" \
    || die "cannot resolve git commit '${sha}'"

  local stage_dir push_log
  stage_dir="$(mktemp -d)"
  push_log="$(mktemp)"
  CLEANUP_PATHS+=("${stage_dir}" "${push_log}")
  cp -R "${REPO_ROOT}/gitops/." "${stage_dir}/"
  mkdir -p "$(dirname "${stage_dir}/${rel_file}")"
  git -C "${REPO_ROOT}" show "${resolved_sha}:gitops/${rel_file}" > "${stage_dir}/${rel_file}"

  log "PUSH: Application=${NS_ARGOCD}/${app} source=${resolved_sha} files=[${rel_file}] msg='${commit_msg}'"
  if ! GITOPS_DIR="${stage_dir}" ARGOCD_APP="${app}" KUBECONFIG="${KC_PATH}" \
       "${PUSH_SCRIPT}" "${commit_msg}" "${rel_file}" >"${push_log}" 2>&1; then
    cat "${push_log}" >&2
    die "push-to-gitea.sh failed for ${rel_file}"
  fi
  cat "${push_log}" >&2
  if grep -Fq "no changes to push" "${push_log}"; then
    LAST_PUSH_NOOP=1
  fi
}

#--- Blocking Gate Functions (EVERY gate exits non-zero on failure) -------

# Gate 1: Poll until a Kubernetes object exists BEFORE calling `kubectl wait`
# (prevents immediate NotFound race right after async GitOps push).
wait_resource_exists() {
  local ns="$1" kind="$2" name="$3"
  if (( DRY_RUN )); then
    print_dry "# wait_resource_exists ${ns}/${kind}/${name} (attempts=${POLL_ATTEMPTS}, interval=${POLL_INTERVAL}s)"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${ns}" get "${kind}" "${name}"
    return 0
  fi
  local i
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    if kctl -n "${ns}" get "${kind}" "${name}" >/dev/null 2>&1; then
      log "PASS: resource exists ${ns}/${kind}/${name} (attempt ${i}/${POLL_ATTEMPTS})"
      return 0
    fi
    log "  waiting for ${ns}/${kind}/${name} to exist (${i}/${POLL_ATTEMPTS})..."
    sleep_poll
  done
  die "timeout waiting for ${ns}/${kind}/${name} to exist after ${POLL_ATTEMPTS} attempts"
}

# Gate 2: Block until Git-backed ArgoCD Application reaches expected commit SHA AND Synced/Healthy.
wait_argocd_revision() {
  local app="$1" expected_rev="$2"
  [[ -n "${expected_rev}" ]] || die "wait_argocd_revision requires non-empty expected revision for Application/${app}"
  if (( DRY_RUN )); then
    print_dry "# wait_argocd_revision ${NS_ARGOCD}/${app} == ${expected_rev} AND Synced/Healthy"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_ARGOCD}" get application "${app}" \
      -o "jsonpath={.status.sync.revision} {.status.sync.status} {.status.health.status}"
    return 0
  fi
  local i raw rev sync health
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    raw="$(kctl -n "${NS_ARGOCD}" get application "${app}" \
      -o jsonpath='{.status.sync.revision} {.status.sync.status} {.status.health.status}' 2>/dev/null || true)"
    rev=""; sync=""; health=""
    read -r rev sync health <<< "${raw}"
    if [[ "${rev}" == "${expected_rev}" && "${sync}" == "Synced" && "${health}" == "Healthy" ]]; then
      log "PASS: Application/${NS_ARGOCD}/${app} rev=${rev} Synced/Healthy"
      return 0
    fi
    log "  waiting for Application/${app} (${i}/${POLL_ATTEMPTS}): rev=${rev:-none} sync=${sync:-none} health=${health:-none} (want ${expected_rev})"
    sleep_poll
  done
  log "ERROR: Application/${NS_ARGOCD}/${app} did not converge to rev=${expected_rev} Synced/Healthy (last: rev=${rev:-none} sync=${sync:-none} health=${health:-none})"
  return 1
}

# Gate 2b: Block until Helm-backed Application/devtools/apisix is Synced/Healthy AND carries expected etcd host.
wait_argocd_apisix_app() {
  local expected_host="$1"
  if (( DRY_RUN )); then
    print_dry "# wait_argocd_apisix_app ${NS_ARGOCD}/apisix Synced/Healthy host==${expected_host}"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_ARGOCD}" get application apisix \
      -o "jsonpath={.status.sync.status} {.status.health.status} {.spec.source.helm.valuesObject.apisix.fullCustomConfig.config.deployment.etcd.host[0]}"
    return 0
  fi
  local i raw sync health host
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    raw="$(kctl -n "${NS_ARGOCD}" get application apisix \
      -o jsonpath='{.status.sync.status} {.status.health.status} {.spec.source.helm.valuesObject.apisix.fullCustomConfig.config.deployment.etcd.host[0]}' 2>/dev/null || true)"
    sync=""; health=""; host=""
    read -r sync health host <<< "${raw}"
    if [[ "${sync}" == "Synced" && "${health}" == "Healthy" && "${host}" == "${expected_host}" ]]; then
      log "PASS: Application/${NS_ARGOCD}/apisix Synced/Healthy host=${host}"
      return 0
    fi
    log "  waiting for Application/apisix (${i}/${POLL_ATTEMPTS}): sync=${sync:-none} health=${health:-none} host=${host:-none} (want ${expected_host})"
    sleep_poll
  done
  die "Application/${NS_ARGOCD}/apisix did not converge to Synced/Healthy with host=${expected_host} (last: sync=${sync:-none} health=${health:-none} host=${host:-none})"
}

# Gate 3: Block until Deployment generation > baseline AND observedGeneration == generation
# AND updatedReplicas == readyReplicas == availableReplicas == spec.replicas.
wait_rollout_new_generation() {
  local deploy="$1" prev_gen="$2"
  [[ "${prev_gen}" =~ ^[0-9]+$ ]] || die "wait_rollout_new_generation requires numeric prev_gen (got '${prev_gen}')"
  if (( DRY_RUN )); then
    print_dry "# wait_rollout_new_generation deploy/${deploy} gen>${prev_gen} obs==gen updated==ready==available==replicas"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" get deploy "${deploy}" \
      -o "jsonpath={.metadata.generation} {.status.observedGeneration} {.spec.replicas} {.status.updatedReplicas} {.status.readyReplicas} {.status.availableReplicas}"
    return 0
  fi
  local i raw gen obs rep upd rdy avail
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    raw="$(kctl -n "${NS_PLATFORM}" get deploy "${deploy}" \
      -o jsonpath='{.metadata.generation} {.status.observedGeneration} {.spec.replicas} {.status.updatedReplicas} {.status.readyReplicas} {.status.availableReplicas}' 2>/dev/null || true)"
    gen=0; obs=0; rep=0; upd=0; rdy=0; avail=0
    read -r gen obs rep upd rdy avail <<< "${raw}"
    gen="${gen:-0}"; obs="${obs:-0}"; rep="${rep:-0}"
    upd="${upd:-0}"; rdy="${rdy:-0}"; avail="${avail:-0}"
    if [[ "${gen}" =~ ^[0-9]+$ && "${obs}" =~ ^[0-9]+$ && "${rep}" =~ ^[0-9]+$ \
       && "${upd}" =~ ^[0-9]+$ && "${rdy}" =~ ^[0-9]+$ && "${avail}" =~ ^[0-9]+$ ]] \
       && (( gen > prev_gen && obs == gen && rep >= 1 && upd == rep && rdy == rep && avail == rep )); then
      log "PASS: Deployment/${NS_PLATFORM}/${deploy} gen=${gen} (prev=${prev_gen}) replicas=${upd}/${rdy}/${avail}"
      return 0
    fi
    log "  waiting for Deployment/${deploy} (${i}/${POLL_ATTEMPTS}): gen=${gen}(>${prev_gen}) obs=${obs} rep=${rep} upd=${upd} rdy=${rdy} avail=${avail}"
    sleep_poll
  done
  die "Deployment/${NS_PLATFORM}/${deploy} did not converge past generation ${prev_gen} (last: gen=${gen} obs=${obs} rep=${rep} upd=${upd} rdy=${rdy} avail=${avail})"
}

# Gate 3b: Block until Deployment is settled at its current generation (used ONLY when
# resuming an already-synced no-op push where the functional gates prove the target state).
wait_rollout_settled() {
  local deploy="$1"
  if (( DRY_RUN )); then
    print_dry "# wait_rollout_settled deploy/${deploy} obs==gen updated==ready==available==replicas"
    return 0
  fi
  local i raw gen obs rep upd rdy avail
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    raw="$(kctl -n "${NS_PLATFORM}" get deploy "${deploy}" \
      -o jsonpath='{.metadata.generation} {.status.observedGeneration} {.spec.replicas} {.status.updatedReplicas} {.status.readyReplicas} {.status.availableReplicas}' 2>/dev/null || true)"
    gen=0; obs=0; rep=0; upd=0; rdy=0; avail=0
    read -r gen obs rep upd rdy avail <<< "${raw}"
    gen="${gen:-0}"; obs="${obs:-0}"; rep="${rep:-0}"
    upd="${upd:-0}"; rdy="${rdy:-0}"; avail="${avail:-0}"
    if [[ "${gen}" =~ ^[0-9]+$ && "${obs}" =~ ^[0-9]+$ && "${rep}" =~ ^[0-9]+$ \
       && "${upd}" =~ ^[0-9]+$ && "${rdy}" =~ ^[0-9]+$ && "${avail}" =~ ^[0-9]+$ ]] \
       && (( gen >= 1 && obs == gen && rep >= 1 && upd == rep && rdy == rep && avail == rep )); then
      log "PASS: Deployment/${NS_PLATFORM}/${deploy} settled gen=${gen} replicas=${upd}/${rdy}/${avail}"
      return 0
    fi
    log "  waiting for Deployment/${deploy} to settle (${i}/${POLL_ATTEMPTS}): gen=${gen} obs=${obs} rep=${rep} upd=${upd} rdy=${rdy} avail=${avail}"
    sleep_poll
  done
  die "Deployment/${NS_PLATFORM}/${deploy} did not settle (last: gen=${gen} obs=${obs} rep=${rep} upd=${upd} rdy=${rdy} avail=${avail})"
}

# Helper: run OpenResty resty.http inside container 'apisix' (apache/apisix:3.15.0-ubuntu
# has /usr/bin/resty + /usr/local/apisix/deps/share/lua/5.1/resty/http.lua, NOT curl).
apisix_resty_etcd_request() {
  local apisix_pod="$1" mode="$2"
  local lua_code=""
  local -a extra_args=()
  case "${mode}" in
    http)
      lua_code="local http = require('resty.http'); local c = http.new(); c:set_timeout(5000); local res, err = c:request_uri('${ETCD_HTTP_URL}/version', {method='GET'}); if not res or res.status ~= 200 then io.stderr:write('ERR: ' .. tostring(err or res.status) .. '\n'); os.exit(1) end; print(res.body)"
      ;;
    https-mtls)
      extra_args=(--http-conf "lua_ssl_trusted_certificate /usr/local/apisix/conf/cert/narwhal/tls.crt; lua_ssl_verify_depth 2;")
      lua_code="local http = require('resty.http'); local c = http.new(); c:set_timeout(5000); local res, err = c:request_uri('${ETCD_HTTPS_URL}/version', {method='GET', ssl_verify=true, ssl_server_name='${ETCD_HOST}', ssl_cert_path='/etc/apisix/etcd-tls/tls.crt', ssl_key_path='/etc/apisix/etcd-tls/tls.key'}); if not res or res.status ~= 200 then io.stderr:write('ERR: ' .. tostring(err or res.status) .. '\n'); os.exit(1) end; print(res.body)"
      ;;
    https-nocert)
      extra_args=(--http-conf "lua_ssl_trusted_certificate /usr/local/apisix/conf/cert/narwhal/tls.crt; lua_ssl_verify_depth 2;")
      lua_code="local http = require('resty.http'); local c = http.new(); c:set_timeout(5000); local res, err = c:request_uri('${ETCD_HTTPS_URL}/version', {method='GET', ssl_verify=true, ssl_server_name='${ETCD_HOST}'}); if not res or res.status ~= 200 then io.stderr:write('ERR: ' .. tostring(err or res.status) .. '\n'); os.exit(1) end; print(res.body)"
      ;;
    *)
      die "internal error: unknown apisix_resty_etcd_request mode '${mode}'"
      ;;
  esac

  if [[ ${#extra_args[@]} -gt 0 ]]; then
    kctl -n "${NS_PLATFORM}" exec "${apisix_pod}" -c "${APISIX_CONTAINER}" -- \
      resty -I /usr/local/apisix/deps/share/lua/5.1 "${extra_args[@]}" -e "${lua_code}"
  else
    kctl -n "${NS_PLATFORM}" exec "${apisix_pod}" -c "${APISIX_CONTAINER}" -- \
      resty -I /usr/local/apisix/deps/share/lua/5.1 -e "${lua_code}"
  fi
}

# Gate 4: Probe plain HTTP to etcd (:2379) expecting either `pass` or `fail`.
# scope: `etcd` (etcdctl inside etcd container), `apisix` (resty inside apisix container), or `both`.
probe_etcd_http() {
  local expect="$1"
  local scope="${2:-both}"
  [[ "${expect}" == "pass" || "${expect}" == "fail" ]] || die "probe_etcd_http expect must be 'pass' or 'fail'"

  local etcd_pod="" apisix_pod="" out="" rc=0
  if [[ "${scope}" == "etcd" || "${scope}" == "both" ]]; then
    etcd_pod="$(get_running_pod "app=apisix-etcd")"
    if (( DRY_RUN )); then
      print_dry "# probe_etcd_http (expect=${expect}) inside pod/${etcd_pod} -c ${ETCD_CONTAINER}"
      kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
        etcdctl --endpoints=http://127.0.0.1:2379 --command-timeout=5s endpoint health
    else
      rc=0
      out="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
        etcdctl --endpoints=http://127.0.0.1:2379 --command-timeout=5s endpoint health 2>&1)" || rc=$?
      if [[ "${expect}" == "pass" && ${rc} -ne 0 ]]; then
        die "probe_etcd_http (etcd) expected HTTP pass, got rc=${rc}: ${out}"
      fi
      if [[ "${expect}" == "fail" && ${rc} -eq 0 ]]; then
        die "probe_etcd_http (etcd) expected HTTP failure, but plain HTTP succeeded: ${out}"
      fi
      log "PASS: probe_etcd_http (etcd, expect=${expect}, rc=${rc})"
    fi
  fi

  if [[ "${scope}" == "apisix" || "${scope}" == "both" ]]; then
    apisix_pod="$(get_running_pod "app.kubernetes.io/name=apisix")"
    if (( DRY_RUN )); then
      print_dry "# probe_etcd_http (expect=${expect}) inside pod/${apisix_pod} -c ${APISIX_CONTAINER}"
      apisix_resty_etcd_request "${apisix_pod}" http
    else
      rc=0
      out="$(apisix_resty_etcd_request "${apisix_pod}" http 2>&1)" || rc=$?
      if [[ "${expect}" == "pass" ]]; then
        if [[ ${rc} -ne 0 ]] || ! printf '%s' "${out}" | grep -q 'etcdserver'; then
          die "probe_etcd_http (apisix) expected HTTP 200 etcdserver JSON, got rc=${rc}: ${out}"
        fi
      else
        if [[ ${rc} -eq 0 ]]; then
          die "probe_etcd_http (apisix) expected HTTP failure, but plain HTTP succeeded: ${out}"
        fi
      fi
      log "PASS: probe_etcd_http (apisix, expect=${expect}, rc=${rc})"
    fi
  fi
}

# Gate 5: Probe HTTPS+mTLS: MUST succeed with client cert AND MUST fail without client cert.
# scope: `etcd` (Step 1A before APISIX mounts client cert) or `both` (Step 1B / Step 2 / renewal).
probe_etcd_mtls() {
  local scope="${1:-both}"
  local etcd_pod="" apisix_pod="" out="" rc=0

  etcd_pod="$(get_running_pod "app=apisix-etcd")"
  if (( DRY_RUN )); then
    print_dry "# probe_etcd_mtls WITH client cert inside pod/${etcd_pod} -c ${ETCD_CONTAINER} (must pass)"
    kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
      etcdctl --endpoints=https://127.0.0.1:2379 \
        --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key \
        --command-timeout=5s endpoint health
    print_dry "# probe_etcd_mtls WITHOUT client cert inside pod/${etcd_pod} -c ${ETCD_CONTAINER} (must fail)"
    kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
      etcdctl --endpoints=https://127.0.0.1:2379 \
        --cacert=/etc/etcd/tls/ca.crt --command-timeout=5s endpoint health
  else
    out="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
      etcdctl --endpoints=https://127.0.0.1:2379 \
        --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key \
        --command-timeout=5s endpoint health 2>&1)" \
      || die "probe_etcd_mtls (etcd WITH cert) failed: ${out}"

    rc=0
    out="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
      etcdctl --endpoints=https://127.0.0.1:2379 \
        --cacert=/etc/etcd/tls/ca.crt --command-timeout=5s endpoint health 2>&1)" || rc=$?
    if [[ ${rc} -eq 0 ]]; then
      die "probe_etcd_mtls (etcd WITHOUT client cert) unexpectedly succeeded: ${out}"
    fi
    log "PASS: probe_etcd_mtls (etcd: with-cert ok, without-cert rejected rc=${rc})"
  fi

  if [[ "${scope}" == "both" ]]; then
    apisix_pod="$(get_running_pod "app.kubernetes.io/name=apisix")"
    if (( DRY_RUN )); then
      print_dry "# probe_etcd_mtls WITH client cert inside pod/${apisix_pod} -c ${APISIX_CONTAINER} (must pass)"
      apisix_resty_etcd_request "${apisix_pod}" https-mtls
      print_dry "# probe_etcd_mtls WITHOUT client cert inside pod/${apisix_pod} -c ${APISIX_CONTAINER} (must fail)"
      apisix_resty_etcd_request "${apisix_pod}" https-nocert
    else
      out="$(apisix_resty_etcd_request "${apisix_pod}" https-mtls 2>&1)" \
        || die "probe_etcd_mtls (apisix WITH cert) failed: ${out}"
      if ! printf '%s' "${out}" | grep -q 'etcdserver'; then
        die "probe_etcd_mtls (apisix WITH cert) did not return etcd version JSON: ${out}"
      fi

      rc=0
      out="$(apisix_resty_etcd_request "${apisix_pod}" https-nocert 2>&1)" || rc=$?
      if [[ ${rc} -eq 0 ]]; then
        die "probe_etcd_mtls (apisix WITHOUT client cert) unexpectedly succeeded: ${out}"
      fi
      log "PASS: probe_etcd_mtls (apisix: with-cert ok, without-cert rejected rc=${rc})"
    fi
  fi
}

# Gate 6: Strict external route HTTP status code capture, baseline validation, and comparison.
# NEVER concatenate curl's -w output with a fallback; check exit code separately and require
# an exact 3-digit code other than 000 (and not 5xx).
probe_route_http_code() {
  local url="$1"
  local code="" rc=0
  code="$(curl -sk -m 10 -o /dev/null -w '%{http_code}' "${url}")" || rc=$?
  if [[ ${rc} -ne 0 ]] || ! [[ "${code}" =~ ^[0-9]{3}$ ]] || [[ "${code}" == "000" ]]; then
    printf 'FAILED(rc=%s,code=%s)\n' "${rc}" "${code:-empty}"
    return 1
  fi
  printf '%s\n' "${code}"
  return 0
}

validate_baseline_file() {
  local baseline_file="$1"
  [[ -r "${baseline_file}" ]] || die "route baseline missing at ${baseline_file}; run 'preflight' or 'run step1' first"
  local line b_host b_code seen_hosts=""
  while IFS= read -r line || [[ -n "${line}" ]]; do
    [[ -n "${line}" ]] || continue
    b_host=""; b_code=""
    read -r b_host b_code <<< "${line}"
    if [[ -z "${b_host}" ]] || ! [[ "${b_code}" =~ ^[0-9]{3}$ ]] || [[ "${b_code}" == "000" || "${b_code}" == 5* ]]; then
      die "route baseline ${baseline_file} contains failed/unhealthy entry: '${line}'"
    fi
    seen_hosts="${seen_hosts} ${b_host} "
  done < "${baseline_file}"
  local host
  for host in "${ROUTE_HOSTS[@]}"; do
    if [[ "${seen_hosts}" != *" ${host} "* ]]; then
      die "route baseline ${baseline_file} missing required host '${host}'"
    fi
  done
}

record_route_baseline() {
  local baseline_file="${STATE_DIR}/route-codes-baseline.txt"
  if (( DRY_RUN )); then
    ensure_state_dir
    local host
    for host in "${ROUTE_HOSTS[@]}"; do
      print_dry curl -sk -m 10 -o /dev/null -w "%{http_code}" "https://${host}.${DOMAIN}/"
    done
    print_dry "# write verified baseline (mode 0600) to ${baseline_file}"
    return 0
  fi
  ensure_state_dir
  local tmp_file host code rc
  tmp_file="$(mktemp "${STATE_DIR}/.baseline.XXXXXX")"
  CLEANUP_PATHS+=("${tmp_file}")
  for host in "${ROUTE_HOSTS[@]}"; do
    rc=0
    code="$(probe_route_http_code "https://${host}.${DOMAIN}/")" || rc=$?
    if [[ ${rc} -ne 0 || "${code}" == 5* ]]; then
      rm -f "${tmp_file}"
      die "ingress not healthy before change: https://${host}.${DOMAIN}/ probe failed (${code})"
    fi
    printf '%-12s %s\n' "${host}" "${code}" >> "${tmp_file}"
  done
  chmod 0600 "${tmp_file}"
  mv "${tmp_file}" "${baseline_file}"
  log "Recorded route baseline in ${baseline_file}:"
  cat "${baseline_file}" >&2
}

probe_routes() {
  local baseline_file="${STATE_DIR}/route-codes-baseline.txt"
  if (( DRY_RUN )); then
    local host
    for host in "${ROUTE_HOSTS[@]}"; do
      print_dry curl -sk -m 10 -o /dev/null -w "%{http_code}" "https://${host}.${DOMAIN}/"
    done
    print_dry diff -u "${baseline_file}" "<current-codes>"
    return 0
  fi
  validate_baseline_file "${baseline_file}"
  local tmp_file host code rc
  tmp_file="$(mktemp)"
  CLEANUP_PATHS+=("${tmp_file}")
  for host in "${ROUTE_HOSTS[@]}"; do
    rc=0
    code="$(probe_route_http_code "https://${host}.${DOMAIN}/")" || rc=$?
    if [[ ${rc} -ne 0 || "${code}" == 5* ]]; then
      die "external route probe failed for https://${host}.${DOMAIN}/ (${code})"
    fi
    printf '%-12s %s\n' "${host}" "${code}" >> "${tmp_file}"
  done
  if ! diff -u "${baseline_file}" "${tmp_file}" >&2; then
    die "external route HTTP codes diverged from baseline ${baseline_file}"
  fi
  log "PASS: probe_routes matched baseline (${baseline_file})"
}

# Gate 7: Disposable ApisixRoute propagation probe (create -> verify 200+header+body -> delete -> verify gone).
# Registers INT/TERM/ERR/EXIT traps BEFORE applying the route so mid-apply failures or signals clean it up idempotently.
probe_route_propagation() {
  local probe_name="etcd-mtls-trial-probe"
  local probe_path="/__etcd-mtls-trial-probe__"
  local probe_token
  probe_token="etcd-mtls-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  local probe_url="https://grafana.${DOMAIN}${probe_path}"

  if (( DRY_RUN )); then
    print_dry "# probe_route_propagation: register INT/TERM/ERR/EXIT cleanup trap -> check absent -> apply disposable ApisixRoute/${probe_name} -> verify 200+X-Etcd-Mtls-Probe -> bounded delete -> verify gone"
    print_dry curl -skI -m 10 "${probe_url}"
    print_dry kubectl --kubeconfig "${KC_PATH}" apply -f "<disposable ApisixRoute/${probe_name}>"
    print_dry curl -skD - -m 10 "${probe_url}"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" delete apisixroute "${probe_name}" --ignore-not-found --wait=true --timeout="${DELETE_TIMEOUT}"
    print_dry curl -skI -m 10 "${probe_url}"
    return 0
  fi

  local pre_hdr
  pre_hdr="$(curl -skI -m 10 "${probe_url}" 2>/dev/null || true)"
  if printf '%s' "${pre_hdr}" | grep -qi "X-Etcd-Mtls-Probe: ${probe_token}"; then
    die "probe header already present before creating disposable route"
  fi

  local route_yaml
  route_yaml="$(mktemp)"
  CLEANUP_PATHS+=("${route_yaml}")
  cat > "${route_yaml}" <<EOF
apiVersion: apisix.apache.org/v2
kind: ApisixRoute
metadata:
  name: ${probe_name}
  namespace: ${NS_PLATFORM}
spec:
  http:
    - name: ${probe_name}
      priority: 20
      match:
        hosts:
          - grafana.${DOMAIN}
        paths:
          - "${probe_path}"
      upstreams:
        - name: prometheus-stack-grafana
      plugins:
        - name: proxy-rewrite
          enable: true
          config:
            uri: "/api/health"
        - name: response-rewrite
          enable: true
          config:
            headers:
              set:
                X-Etcd-Mtls-Probe: "${probe_token}"
EOF

  # Register cleanup target & INT/TERM/ERR/EXIT traps BEFORE creating the ApisixRoute
  # so a server-side apply followed by client error/signal still removes the throwaway CR.
  CLEANUP_PROBE_ROUTE="${probe_name}"
  register_traps

  kctl apply -f "${route_yaml}" >&2

  local i hdr_body propagated=0
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    hdr_body="$(curl -skD - -m 10 "${probe_url}" 2>/dev/null | tr -d '\r' || true)"
    if printf '%s' "${hdr_body}" | grep -q '^HTTP/.* 200' \
       && printf '%s' "${hdr_body}" | grep -qi "^X-Etcd-Mtls-Probe: ${probe_token}$" \
       && printf '%s' "${hdr_body}" | grep -q '"database"'; then
      propagated=1
      log "PASS: disposable ApisixRoute propagated to APISIX data-plane (token=${probe_token}, attempt=${i})"
      break
    fi
    sleep_poll
  done
  if (( propagated == 0 )); then
    cleanup_probe_route
    die "disposable ApisixRoute/${probe_name} did not propagate expected 200 + marker header"
  fi

  kctl -n "${NS_PLATFORM}" delete apisixroute "${probe_name}" --ignore-not-found --wait=true --timeout="${DELETE_TIMEOUT}" >&2
  local cr_gone=0
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    if ! kctl -n "${NS_PLATFORM}" get apisixroute "${probe_name}" >/dev/null 2>&1; then
      cr_gone=1
      break
    fi
    sleep_poll
  done
  if (( cr_gone == 0 )); then
    die "disposable ApisixRoute/${probe_name} still exists in Kubernetes after delete (--timeout=${DELETE_TIMEOUT}) and ${POLL_ATTEMPTS} polls"
  fi
  CLEANUP_PROBE_ROUTE=""

  local removed=0 post_hdr
  for i in $(seq 1 "${POLL_ATTEMPTS}"); do
    post_hdr="$(curl -skI -m 10 "${probe_url}" 2>/dev/null | tr -d '\r' || true)"
    if ! printf '%s' "${post_hdr}" | grep -qi "^X-Etcd-Mtls-Probe: ${probe_token}$"; then
      removed=1
      log "PASS: disposable ApisixRoute deletion propagated (attempt=${i})"
      break
    fi
    sleep_poll
  done
  if (( removed == 0 )); then
    die "deleted ApisixRoute/${probe_name} marker header still served after ${POLL_ATTEMPTS} attempts"
  fi
}

#--- Config & Certificate inspection helpers ------------------------------

# Verify running APISIX pod config + checksum/config annotation convergence.
# mode: `https` (expects https:// + verify:true + client cert + no tls.key) or `http` (expects http://, NO https://, NO tls block).
verify_apisix_running_config() {
  local mode="$1"
  local prev_checksum="${2:-}"
  local apisix_pod
  apisix_pod="$(get_running_pod "app.kubernetes.io/name=apisix")"

  if (( DRY_RUN )); then
    print_dry "# verify_apisix_running_config (mode=${mode}, prev_checksum=${prev_checksum:-none})"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" get deploy apisix \
      -o "jsonpath={.spec.template.metadata.annotations.checksum/config}"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" get pod "${apisix_pod}" \
      -o "jsonpath={.metadata.annotations.checksum/config}"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" exec "${apisix_pod}" -c "${APISIX_CONTAINER}" -- \
      cat /usr/local/apisix/conf/config.yaml
    if [[ "${mode}" == "https" ]]; then
      print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" exec "${apisix_pod}" -c "${APISIX_CONTAINER}" -- \
        ls -1 /usr/local/apisix/conf/cert/narwhal
    fi
    return 0
  fi

  local deploy_cs pod_cs
  deploy_cs="$(get_apisix_template_checksum)"
  pod_cs="$(kctl -n "${NS_PLATFORM}" get pod "${apisix_pod}" -o jsonpath='{.metadata.annotations.checksum/config}')"
  [[ -n "${deploy_cs}" ]] || die "Deployment/apisix missing checksum/config pod template annotation"
  [[ "${pod_cs}" == "${deploy_cs}" ]] \
    || die "running pod/${apisix_pod} checksum/config (${pod_cs}) != deploy template (${deploy_cs})"
  if [[ -n "${prev_checksum}" && "${deploy_cs}" == "${prev_checksum}" ]]; then
    die "Deployment/apisix checksum/config annotation did not change (still ${deploy_cs})"
  fi

  local cfg_text cfg_file
  cfg_text="$(kctl -n "${NS_PLATFORM}" exec "${apisix_pod}" -c "${APISIX_CONTAINER}" -- cat /usr/local/apisix/conf/config.yaml)" \
    || die "failed to read /usr/local/apisix/conf/config.yaml from pod/${apisix_pod} -c ${APISIX_CONTAINER}"
  cfg_file="$(mktemp)"
  CLEANUP_PATHS+=("${cfg_file}")
  printf '%s' "${cfg_text}" > "${cfg_file}"

  python3 - "${mode}" "${ETCD_HTTPS_URL}" "${ETCD_HTTP_URL}" "${ETCD_HOST}" "${cfg_file}" <<'PY'
import sys, yaml
from pathlib import Path

mode, https_url, http_url, etcd_host, cfg_path = sys.argv[1:6]
cfg = yaml.safe_load(Path(cfg_path).read_text(encoding="utf-8"))
if not isinstance(cfg, dict):
    sys.exit("FAIL: rendered /usr/local/apisix/conf/config.yaml did not parse as YAML mapping")

etcd = ((cfg.get("deployment") or {}).get("etcd") or {})
hosts = etcd.get("host") or []
tls = etcd.get("tls") or {}

if mode == "https":
    if hosts != [https_url]:
        sys.exit(f"FAIL: running APISIX deployment.etcd.host={hosts!r}, want [{https_url!r}]")
    if tls.get("verify") is not True:
        sys.exit(f"FAIL: running APISIX deployment.etcd.tls.verify={tls.get('verify')!r}, want True")
    if tls.get("cert") != "/etc/apisix/etcd-tls/tls.crt" or tls.get("key") != "/etc/apisix/etcd-tls/tls.key":
        sys.exit(f"FAIL: running APISIX deployment.etcd.tls cert/key mismatch: {tls!r}")
    if tls.get("sni") != etcd_host:
        sys.exit(f"FAIL: running APISIX deployment.etcd.tls.sni={tls.get('sni')!r}, want {etcd_host!r}")
    ssl_ca = (((cfg.get("apisix") or {}).get("ssl") or {}).get("ssl_trusted_certificate"))
    if ssl_ca != "/usr/local/apisix/conf/cert/narwhal/tls.crt":
        sys.exit(f"FAIL: running APISIX ssl_trusted_certificate={ssl_ca!r}")
elif mode == "http":
    if hosts != [http_url]:
        sys.exit(f"FAIL: running APISIX deployment.etcd.host={hosts!r}, want [{http_url!r}] (refusing while APISIX is not on plain HTTP)")
    if tls:
        sys.exit(f"FAIL: running APISIX still configures deployment.etcd.tls={tls!r}")
else:
    sys.exit(f"FAIL: unknown mode {mode!r}")
PY

  if [[ "${mode}" == "https" ]]; then
    local vols
    vols="$(kctl -n "${NS_PLATFORM}" get pod "${apisix_pod}" -o jsonpath='{.spec.volumes[*].secret.secretName}')"
    if ! printf ' %s ' "${vols}" | grep -Fq ' apisix-etcd-client-tls '; then
      die "pod/${apisix_pod} volumes do not include Secret apisix-etcd-client-tls (got: ${vols})"
    fi
    local ca_entries
    ca_entries="$(kctl -n "${NS_PLATFORM}" exec "${apisix_pod}" -c "${APISIX_CONTAINER}" -- ls -1 /usr/local/apisix/conf/cert/narwhal)" \
      || die "failed to inspect /usr/local/apisix/conf/cert/narwhal in pod/${apisix_pod}"
    if ! printf '%s\n' "${ca_entries}" | grep -qx 'tls.crt'; then
      die "/usr/local/apisix/conf/cert/narwhal missing tls.crt in pod/${apisix_pod}"
    fi
    if printf '%s\n' "${ca_entries}" | grep -qx 'tls.key'; then
      die "SECURITY FAIL: /usr/local/apisix/conf/cert/narwhal exposes Root CA tls.key in pod/${apisix_pod}"
    fi
  fi

  log "PASS: running pod/${apisix_pod} /usr/local/apisix/conf/config.yaml verified for mode=${mode} (checksum/config=${deploy_cs})"
}

verify_etcd_deploy_mode() {
  local mode="$1"
  if (( DRY_RUN )); then
    print_dry "# verify_etcd_deploy_mode (mode=${mode})"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" get deploy apisix-etcd \
      -o "jsonpath={.spec.template.spec.containers[0].command}"
    return 0
  fi
  local cmd_json
  cmd_json="$(kctl -n "${NS_PLATFORM}" get deploy apisix-etcd -o jsonpath='{.spec.template.spec.containers[0].command}')"
  case "${mode}" in
    dual)
      printf '%s' "${cmd_json}" | grep -Fq -- '--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379' \
        || die "Deployment/apisix-etcd missing dual-stack --listen-client-urls (got: ${cmd_json})"
      printf '%s' "${cmd_json}" | grep -Fq -- '--client-cert-auth=true' \
        || die "Deployment/apisix-etcd missing --client-cert-auth=true (got: ${cmd_json})"
      ;;
    https-only)
      printf '%s' "${cmd_json}" | grep -Fq -- '--listen-client-urls=https://0.0.0.0:2379' \
        || die "Deployment/apisix-etcd missing HTTPS-only --listen-client-urls (got: ${cmd_json})"
      if printf '%s' "${cmd_json}" | grep -Fq 'http://0.0.0.0:2379'; then
        die "Deployment/apisix-etcd still listens on plain http://0.0.0.0:2379 (got: ${cmd_json})"
      fi
      if printf '%s' "${cmd_json}" | grep -Fq -- '--listen-client-http-urls'; then
        die "Deployment/apisix-etcd sets forbidden --listen-client-http-urls (got: ${cmd_json})"
      fi
      printf '%s' "${cmd_json}" | grep -Fq -- '--client-cert-auth=true' \
        || die "Deployment/apisix-etcd missing --client-cert-auth=true (got: ${cmd_json})"
      ;;
    http-only)
      printf '%s' "${cmd_json}" | grep -Fq -- '--listen-client-urls=http://0.0.0.0:2379' \
        || die "Deployment/apisix-etcd missing plain HTTP --listen-client-urls (got: ${cmd_json})"
      if printf '%s' "${cmd_json}" | grep -Fq 'https://0.0.0.0:2379'; then
        die "Deployment/apisix-etcd still listens on https://0.0.0.0:2379 (got: ${cmd_json})"
      fi
      ;;
    *)
      die "internal error: unknown verify_etcd_deploy_mode '${mode}'"
      ;;
  esac
  log "PASS: Deployment/apisix-etcd command verified for mode=${mode}"
}

run_divergence_and_sso() {
  if (( DRY_RUN )); then
    print_dry env KUBECONFIG="${KC_PATH}" "${RECOVER_SCRIPT}" "${NS_PLATFORM}" --check-divergence
    if (( SKIP_SSO == 0 )); then
      print_dry env KUBECONFIG="${KC_PATH}" bash "${SSO_SCRIPT}"
    fi
    return 0
  fi
  KUBECONFIG="${KC_PATH}" "${RECOVER_SCRIPT}" "${NS_PLATFORM}" --check-divergence >&2
  if (( SKIP_SSO == 0 )); then
    [[ -r "${SSO_SCRIPT}" ]] || die "missing SSO test script at ${SSO_SCRIPT}"
    KUBECONFIG="${KC_PATH}" bash "${SSO_SCRIPT}" >&2
  else
    log "INFO: --skip-sso specified; skipped ${SSO_SCRIPT}"
  fi
}

#--- Precondition checks for stateful subcommands -------------------------
preflight_is_fresh() {
  local pf_ok pf_at now age
  pf_ok="$(state_get PREFLIGHT_OK)"
  pf_at="$(state_get PREFLIGHT_AT)"
  [[ "${pf_ok}" == "1" && "${pf_at}" =~ ^[0-9]+$ ]] || return 1
  now="$(date +%s)"
  age=$((now - pf_at))
  (( age >= 0 && age <= PREFLIGHT_MAX_AGE_SEC )) || return 1
  [[ -r "${STATE_DIR}/route-codes-baseline.txt" ]] || return 1
  return 0
}

require_step1_preconditions() {
  if (( DRY_RUN )); then
    print_dry "# precondition: verify fresh preflight baseline + backup recorded in ${STATE_FILE}"
    return 0
  fi
  if ! preflight_is_fresh; then
    die "step1 precondition failed: fresh preflight baseline not recorded in ${STATE_FILE} (max age ${PREFLIGHT_MAX_AGE_SEC}s); run 'run step1' or 'preflight' first"
  fi
  validate_baseline_file "${STATE_DIR}/route-codes-baseline.txt"
  local bk_ok bk_at
  bk_ok="$(state_get BACKUP_OK)"
  bk_at="$(state_get BACKUP_AT)"
  if [[ "${bk_ok}" != "1" ]] || ! [[ "${bk_at}" =~ ^[0-9]+$ ]]; then
    die "step1 precondition failed: verified backup not recorded in ${STATE_FILE}; run 'run step1' or 'backup' first"
  fi
}

require_step2_preconditions() {
  if (( DRY_RUN )); then
    print_dry "# precondition: verify verify-step1 passed in ${STATE_FILE}"
    return 0
  fi
  local v1_ok
  v1_ok="$(state_get VERIFY_STEP1_OK)"
  if [[ "${v1_ok}" != "1" ]]; then
    die "step2 precondition failed: verify-step1 has not passed in ${STATE_FILE}; run 'run step1' or 'verify-step1' first"
  fi
}

#--- Subcommand implementations -------------------------------------------

cmd_preflight() {
  require_tools
  ensure_state_dir
  if (( DRY_RUN == 0 )); then
    git -C "${REPO_ROOT}" rev-parse --verify "${BASE_SHA}^{commit}" >/dev/null \
      || die "BASE_SHA '${BASE_SHA}' not found in git repo"
    git -C "${REPO_ROOT}" rev-parse --verify "${STEP1_SHA}^{commit}" >/dev/null \
      || die "STEP1_SHA '${STEP1_SHA}' not found in git repo"
    git -C "${REPO_ROOT}" rev-parse --verify "${STEP2_SHA}^{commit}" >/dev/null \
      || die "STEP2_SHA '${STEP2_SHA}' not found in git repo"
  else
    print_dry git -C "${REPO_ROOT}" rev-parse --verify "${BASE_SHA}^{commit}" "${STEP1_SHA}^{commit}" "${STEP2_SHA}^{commit}"
  fi

  local app
  for app in narwhal-platform idp-apps apisix; do
    wait_resource_exists "${NS_ARGOCD}" application "${app}"
    if (( DRY_RUN == 0 )); then
      local raw sync health
      raw="$(kctl -n "${NS_ARGOCD}" get application "${app}" -o jsonpath='{.status.sync.status} {.status.health.status}')"
      sync=""; health=""
      read -r sync health <<< "${raw}"
      [[ "${sync}" == "Synced" && "${health}" == "Healthy" ]] \
        || die "preflight: Application/${NS_ARGOCD}/${app} is not Synced/Healthy (sync=${sync:-none} health=${health:-none})"
    fi
  done

  wait_resource_exists "${NS_PLATFORM}" deployment apisix-etcd
  wait_resource_exists "${NS_PLATFORM}" deployment apisix
  wait_resource_exists "${NS_PLATFORM}" apisixupstream prometheus-stack-grafana

  record_route_baseline
  if (( DRY_RUN == 0 )); then
    state_set PREFLIGHT_OK 1
    state_set PREFLIGHT_AT "$(date +%s)"
    state_set BASELINE_FILE "${STATE_DIR}/route-codes-baseline.txt"
  fi
  log "PASS: preflight complete (state_dir=${STATE_DIR})"
}

cmd_backup() {
  require_tools
  ensure_state_dir
  local etcd_pod cmd_json
  etcd_pod="$(get_running_pod "app=apisix-etcd")"

  local -a etcd_flags=(--endpoints=http://127.0.0.1:2379)
  if (( DRY_RUN == 0 )); then
    cmd_json="$(kctl -n "${NS_PLATFORM}" get deploy apisix-etcd -o jsonpath='{.spec.template.spec.containers[0].command}')"
    if ! printf '%s' "${cmd_json}" | grep -Fq 'http://0.0.0.0:2379'; then
      etcd_flags=(
        --endpoints=https://127.0.0.1:2379
        --cacert=/etc/etcd/tls/ca.crt
        --cert=/etc/etcd/tls/tls.crt
        --key=/etc/etcd/tls/tls.key
      )
    fi
  fi

  # 1. Save ONE snapshot file on the persistent nfs-csi PVC inside container 'etcd'
  kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
    etcdctl "${etcd_flags[@]}" snapshot save "${ETCD_SNAPSHOT_IN_POD}" >&2

  # 2. Verify integrity of THAT exact snapshot file with etcdctl snapshot status
  local status_json total_size total_keys snap_hash
  if (( DRY_RUN )); then
    kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
      etcdctl snapshot status "${ETCD_SNAPSHOT_IN_POD}" --write-out=json
    kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
      etcdctl snapshot status "${ETCD_SNAPSHOT_IN_POD}" --write-out=table
    print_dry "# if container '${ETCD_CONTAINER}' has cat, stream ${ETCD_SNAPSHOT_IN_POD} to ${STATE_DIR}/apisix-etcd-pre-tls-backup.db (mode 0600, verified via stat) and verify in-pod file byte length (+ sha256 if sha256sum exists) of THAT same artifact (accounting for etcd v3.5 32-byte SHA-256 trailer)"
    kctl -n "${NS_PLATFORM}" get apisixroute,apisixupstream,apisixtls -o yaml ">" "${STATE_DIR}/apisix-crs-pre-tls.yaml"
    print_dry env KUBECONFIG="${KC_PATH}" "${RECOVER_SCRIPT}" "${NS_PLATFORM}" --check-divergence
    return 0
  fi

  status_json="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
    etcdctl snapshot status "${ETCD_SNAPSHOT_IN_POD}" --write-out=json)" \
    || die "etcdctl snapshot status failed on ${ETCD_SNAPSHOT_IN_POD}"
  kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
    etcdctl snapshot status "${ETCD_SNAPSHOT_IN_POD}" --write-out=table >&2

  read -r snap_hash total_keys total_size < <(printf '%s' "${status_json}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
h = d.get("hash", "")
k = int(d.get("totalKey", 0))
s = int(d.get("totalSize", 0))
if not h or k <= 0 or s <= 0:
    sys.exit(f"FAIL: invalid snapshot status metadata: {d!r}")
print(h, k, s)
')
  log "PASS: in-PVC snapshot verified (${ETCD_SNAPSHOT_IN_POD}: hash=${snap_hash} keys=${total_keys} db_totalSize=${total_size} bytes)"

  # 3. Single-artifact stream-out check (ONLY if container has 'cat'; live registry.k8s.io/etcd:3.5.31-0
  #    verified via crane config/export contains ONLY /usr/local/bin/{etcd,etcdctl,etcdutl} — no cat,
  #    wc, stat, tar, or sha256sum). Per etcd v3.5.31 etcdutl/snapshot/v3_snapshot.go, a saved snapshot
  #    file appends a 32-byte SHA-256 trailer after the bbolt DB (file_size = totalSize + 32), so we
  #    NEVER equate local file byte length with DB totalSize.
  local local_snap="${STATE_DIR}/apisix-etcd-pre-tls-backup.db"
  local local_snap_tmp cat_err_file recorded_local="none"
  local_snap_tmp="$(mktemp "${STATE_DIR}/.snap.XXXXXX")"
  cat_err_file="$(mktemp)"
  CLEANUP_PATHS+=("${local_snap_tmp}" "${cat_err_file}")
  chmod 0600 "${local_snap_tmp}"

  if kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
       cat "${ETCD_SNAPSHOT_IN_POD}" > "${local_snap_tmp}" 2>"${cat_err_file}"; then
    chmod 0600 "${local_snap_tmp}"
    mv "${local_snap_tmp}" "${local_snap}"
    chmod 0600 "${local_snap}"

    local snap_mode
    snap_mode="$(file_mode_octal "${local_snap}")"
    if [[ "${snap_mode}" != "600" && "${snap_mode}" != "0600" ]]; then
      rm -f "${local_snap}"
      die "local snapshot ${local_snap} has unsafe permissions (${snap_mode}); expected 0600"
    fi

    local local_size expected_min_size remote_size="" remote_size_out=""
    local_size="$(wc -c < "${local_snap}" | tr -d '[:space:]')"
    expected_min_size=$((total_size + ETCD_SNAPSHOT_TRAILER_BYTES))

    if remote_size_out="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
         wc -c "${ETCD_SNAPSHOT_IN_POD}" 2>/dev/null)"; then
      remote_size="$(printf '%s' "${remote_size_out}" | awk '{print $1}')"
    elif remote_size_out="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
         stat -c '%s' "${ETCD_SNAPSHOT_IN_POD}" 2>/dev/null)"; then
      remote_size="$(printf '%s' "${remote_size_out}" | tr -d '[:space:]')"
    fi

    if [[ -n "${remote_size}" && "${remote_size}" =~ ^[0-9]+$ ]]; then
      if [[ "${local_size}" != "${remote_size}" ]]; then
        rm -f "${local_snap}"
        die "streamed snapshot byte-length mismatch for same artifact: local=${local_size} != in-pod file=${remote_size}"
      fi
    elif (( local_size != expected_min_size )); then
      rm -f "${local_snap}"
      die "streamed snapshot byte-length mismatch vs etcd v3.5 format (db totalSize+32): local=${local_size} != expected=${expected_min_size}"
    fi

    if (( local_size < expected_min_size )); then
      rm -f "${local_snap}"
      die "streamed snapshot truncated below etcd v3.5 minimum (db totalSize+32): local=${local_size} < ${expected_min_size}"
    fi

    local local_sha remote_sha_out remote_sha
    local_sha="$(local_sha256 "${local_snap}")"
    if remote_sha_out="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
         sha256sum "${ETCD_SNAPSHOT_IN_POD}" 2>/dev/null)"; then
      remote_sha="$(printf '%s' "${remote_sha_out}" | awk '{print $1}')"
      if [[ "${local_sha}" != "${remote_sha}" ]]; then
        rm -f "${local_snap}"
        die "streamed snapshot SHA-256 mismatch for same artifact: local=${local_sha} != in-pod=${remote_sha}"
      fi
      log "PASS: streamed same snapshot to ${local_snap} (mode=${snap_mode}, file_bytes=${local_size}, db_totalSize=${total_size}, sha256=${local_sha} matched in-pod)"
    else
      log "PASS: streamed same snapshot to ${local_snap} (mode=${snap_mode}, file_bytes=${local_size} matched in-pod file length; in-pod sha256sum unavailable, local sha256=${local_sha}; optional: run etcdutl/etcdctl snapshot status on local or re-uploaded copy)"
    fi
    recorded_local="${local_snap}"
    log "SECURITY NOTICE: ${local_snap} (mode 0600) contains the APISIX wildcard TLS private key and route secrets; store encrypted/restricted and securely remove it once migration is verified."
  else
    rm -f "${local_snap_tmp}" "${local_snap}"
    log "INFO: container '${ETCD_CONTAINER}' lacks 'cat' (distroless registry.k8s.io/etcd:3.5.31-0 contains only etcd/etcdctl/etcdutl); single verified snapshot remains on persistent nfs-csi PVC at ${ETCD_SNAPSHOT_IN_POD}"
    log "SECURITY NOTICE: in-PVC snapshot ${ETCD_SNAPSHOT_IN_POD} contains the APISIX wildcard TLS private key; restrict PVC access and overwrite/clean up when no longer needed."
  fi

  # 4. Export CRs (mode 0600 under umask 077) and verify Admin API divergence is clean
  local cr_export="${STATE_DIR}/apisix-crs-pre-tls.yaml"
  kctl -n "${NS_PLATFORM}" get apisixroute,apisixupstream,apisixtls -o yaml > "${cr_export}"
  chmod 0600 "${cr_export}"
  KUBECONFIG="${KC_PATH}" "${RECOVER_SCRIPT}" "${NS_PLATFORM}" --check-divergence >&2

  state_set BACKUP_OK 1
  state_set BACKUP_AT "$(date +%s)"
  state_set BACKUP_SNAPSHOT_IN_POD "${ETCD_SNAPSHOT_IN_POD}"
  state_set BACKUP_LOCAL_FILE "${recorded_local}"
  log "PASS: backup complete (snapshot=${ETCD_SNAPSHOT_IN_POD}, local=${recorded_local}, CRs=${cr_export})"
}

verify_step1_gates() {
  local target_rev="$1" prev_gen="$2" prev_checksum="${3:-}" is_noop="${4:-0}"
  wait_argocd_revision idp-apps "${target_rev}"
  wait_argocd_apisix_app "${ETCD_HTTPS_URL}"
  if [[ "${is_noop}" == "1" ]]; then
    wait_rollout_settled apisix
    verify_apisix_running_config https ""
  else
    wait_rollout_new_generation apisix "${prev_gen}"
    verify_apisix_running_config https "${prev_checksum}"
  fi
  probe_etcd_mtls both
  probe_routes
  run_divergence_and_sso
  if (( DRY_RUN == 0 )); then
    ensure_state_dir
    printf '%s\n' "${target_rev}" > "${STATE_DIR}/step1.verified"
    chmod 0600 "${STATE_DIR}/step1.verified"
    state_set VERIFY_STEP1_OK 1
    state_set VERIFY_STEP1_REV "${target_rev}"
    state_set VERIFY_STEP1_AT "$(date +%s)"
  fi
  log "PASS: verify-step1 complete (APISIX proven on HTTPS+mTLS)"
}

cmd_step1() {
  require_tools
  ensure_state_dir
  require_step1_preconditions

  #--- Step 1A: Certificates (sync-wave -1) + dual-stack apisix-etcd ------
  log "=== Step 1A: Certificates + dual-stack apisix-etcd ==="
  local saved_1a_done="" saved_1a_rev="" saved_1a_prev_gen=""
  local prev_etcd_gen prev_plat_rev step1a_rev step1a_noop=0
  if (( DRY_RUN == 0 )); then
    saved_1a_done="$(state_get STEP1A_DONE)"
    saved_1a_rev="$(state_get STEP1A_PUSHED_REV)"
    saved_1a_prev_gen="$(state_get STEP1A_PREV_GEN)"
  fi

  if [[ "${saved_1a_done}" == "1" ]]; then
    log "INFO: Step 1A already completed in ${STATE_FILE} (rev=${saved_1a_rev:-unknown}); re-verifying dual-stack & mTLS invariants"
    verify_etcd_deploy_mode dual
    probe_etcd_http pass both
    probe_etcd_mtls etcd
    probe_routes
  else
    if [[ -n "${saved_1a_prev_gen}" ]]; then
      prev_etcd_gen="${saved_1a_prev_gen}"
      prev_plat_rev="$(state_get STEP1A_PREV_PLAT_REV)"
      log "INFO: Step 1A resuming with recorded pre-push baseline (prev_etcd_gen=${prev_etcd_gen}, prev_plat_rev=${prev_plat_rev:-none})"
    else
      prev_etcd_gen="$(get_deploy_gen apisix-etcd)"
      prev_plat_rev="$(get_argocd_rev narwhal-platform)"
      state_set STEP1A_PREV_GEN "${prev_etcd_gen}"
      state_set STEP1A_PREV_PLAT_REV "${prev_plat_rev}"
    fi

    if [[ -n "${saved_1a_rev}" ]]; then
      step1a_rev="${saved_1a_rev}"
      step1a_noop=0
      log "INFO: Step 1A already pushed (rev=${step1a_rev}); skipping push and verifying against recorded baseline gen>${prev_etcd_gen}"
    else
      push_gitops_file narwhal-platform "${STEP1_SHA}" "${FILE_INFRA}" \
        "feat(security): apisix-etcd mTLS certs + dual-stack listener (KISA-ETCD-02 step 1a)"
      step1a_rev="$(gitea_main_sha)"
      step1a_noop="${LAST_PUSH_NOOP}"
      if (( DRY_RUN == 0 && step1a_noop == 0 )) && [[ "${step1a_rev}" == "${prev_plat_rev}" ]]; then
        die "Step 1A: Gitea main SHA did not advance past ${prev_plat_rev}"
      fi
      if (( DRY_RUN == 0 )); then
        state_set STEP1A_PUSHED_REV "${step1a_rev}"
        printf '%s\n' "${step1a_rev}" > "${STATE_DIR}/step1a.rev"
        printf '%s\n' "${prev_etcd_gen}" > "${STATE_DIR}/step1a.prev_gen"
        chmod 0600 "${STATE_DIR}/step1a.rev" "${STATE_DIR}/step1a.prev_gen"
      fi
    fi

    local cert
    for cert in apisix-etcd-tls apisix-etcd-client-tls; do
      wait_resource_exists "${NS_PLATFORM}" certificate "${cert}"
      kctl -n "${NS_PLATFORM}" wait --for=condition=Ready "certificate/${cert}" --timeout="${WAIT_TIMEOUT}" >&2
    done
    wait_argocd_revision narwhal-platform "${step1a_rev}"
    if (( step1a_noop == 1 )); then
      wait_rollout_settled apisix-etcd
    else
      wait_rollout_new_generation apisix-etcd "${prev_etcd_gen}"
    fi
    verify_etcd_deploy_mode dual
    probe_etcd_http pass both
    probe_etcd_mtls etcd
    probe_routes
    state_set STEP1A_DONE 1
  fi
  log "PASS: Step 1A complete; proceeding to Step 1B"

  #--- Step 1B: Switch APISIX gateway to HTTPS+mTLS -----------------------
  log "=== Step 1B: Switch APISIX to HTTPS+mTLS ==="
  local saved_1b_rev="" saved_1b_prev_gen="" saved_1b_prev_cs=""
  local prev_apisix_gen prev_apisix_cs prev_idp_rev step1b_rev step1b_noop=0
  if (( DRY_RUN == 0 )); then
    saved_1b_rev="$(state_get STEP1B_PUSHED_REV)"
    saved_1b_prev_gen="$(state_get STEP1B_PREV_GEN)"
    saved_1b_prev_cs="$(state_get STEP1B_PREV_CHECKSUM)"
  fi

  if [[ -n "${saved_1b_prev_gen}" ]]; then
    prev_apisix_gen="${saved_1b_prev_gen}"
    prev_apisix_cs="${saved_1b_prev_cs}"
    prev_idp_rev="$(state_get STEP1B_PREV_IDP_REV)"
    log "INFO: Step 1B resuming with recorded pre-push baseline (prev_apisix_gen=${prev_apisix_gen})"
  else
    prev_apisix_gen="$(get_deploy_gen apisix)"
    prev_apisix_cs="$(get_apisix_template_checksum)"
    prev_idp_rev="$(get_argocd_rev idp-apps)"
    state_set STEP1B_PREV_GEN "${prev_apisix_gen}"
    state_set STEP1B_PREV_CHECKSUM "${prev_apisix_cs}"
    state_set STEP1B_PREV_IDP_REV "${prev_idp_rev}"
  fi

  if [[ -n "${saved_1b_rev}" ]]; then
    step1b_rev="${saved_1b_rev}"
    step1b_noop=0
    log "INFO: Step 1B already pushed (rev=${step1b_rev}); skipping push and verifying against recorded baseline gen>${prev_apisix_gen}"
  else
    push_gitops_file apisix "${STEP1_SHA}" "${FILE_APISIX}" \
      "feat(security): switch APISIX gateway to HTTPS+mTLS etcd (KISA-ETCD-02 step 1b)"
    step1b_rev="$(gitea_main_sha)"
    step1b_noop="${LAST_PUSH_NOOP}"
    if (( DRY_RUN == 0 && step1b_noop == 0 )) && [[ "${step1b_rev}" == "${prev_idp_rev}" ]]; then
      die "Step 1B: Gitea main SHA did not advance past ${prev_idp_rev}"
    fi
    if (( DRY_RUN == 0 )); then
      state_set STEP1B_PUSHED_REV "${step1b_rev}"
      printf '%s\n' "${step1b_rev}" > "${STATE_DIR}/step1b.rev"
      printf '%s\n' "${prev_apisix_gen}" > "${STATE_DIR}/step1b.prev_gen"
      printf '%s\n' "${prev_apisix_cs}" > "${STATE_DIR}/step1b.prev_checksum"
      chmod 0600 "${STATE_DIR}/step1b.rev" "${STATE_DIR}/step1b.prev_gen" "${STATE_DIR}/step1b.prev_checksum"
    fi
  fi

  verify_step1_gates "${step1b_rev}" "${prev_apisix_gen}" "${prev_apisix_cs}" "${step1b_noop}"
}

cmd_verify_step1() {
  require_tools
  local target_rev="${TARGET_REV_ARG}"
  local prev_gen="${PREV_GEN_ARG}"
  local prev_cs="${PREV_CHECKSUM_ARG}"
  if (( DRY_RUN )); then
    target_rev="${target_rev:-<step1b-rev>}"
    prev_gen="${prev_gen:-0}"
    prev_cs="${prev_cs:-<prev-checksum>}"
  else
    [[ -n "${target_rev}" ]] || target_rev="$(state_get STEP1B_PUSHED_REV)"
    [[ -n "${target_rev}" ]] || { [[ -r "${STATE_DIR}/step1b.rev" ]] && target_rev="$(cat "${STATE_DIR}/step1b.rev")"; }
    [[ -n "${prev_gen}" ]] || prev_gen="$(state_get STEP1B_PREV_GEN)"
    [[ -n "${prev_gen}" ]] || { [[ -r "${STATE_DIR}/step1b.prev_gen" ]] && prev_gen="$(cat "${STATE_DIR}/step1b.prev_gen")"; }
    [[ -n "${prev_cs}" ]] || prev_cs="$(state_get STEP1B_PREV_CHECKSUM)"
    [[ -n "${prev_cs}" ]] || { [[ -r "${STATE_DIR}/step1b.prev_checksum" ]] && prev_cs="$(cat "${STATE_DIR}/step1b.prev_checksum")"; }
    [[ -n "${target_rev}" ]] || die "verify-step1 needs --target-rev or STEP1B_PUSHED_REV in ${STATE_FILE}"
    [[ -n "${prev_gen}" ]] || die "verify-step1 needs --prev-gen or STEP1B_PREV_GEN in ${STATE_FILE}"
  fi
  verify_step1_gates "${target_rev}" "${prev_gen}" "${prev_cs}" 0
}

verify_step2_gates() {
  local target_rev="$1" prev_gen="$2" is_noop="${3:-0}"
  wait_argocd_revision narwhal-platform "${target_rev}"
  if [[ "${is_noop}" == "1" ]]; then
    wait_rollout_settled apisix-etcd
  else
    wait_rollout_new_generation apisix-etcd "${prev_gen}"
  fi
  verify_etcd_deploy_mode https-only
  probe_etcd_http fail both
  probe_etcd_mtls both
  verify_apisix_running_config https ""
  probe_routes

  # Restart APISIX under final HTTPS-only etcd and re-verify
  local prev_apisix_gen
  prev_apisix_gen="$(get_deploy_gen apisix)"
  kctl -n "${NS_PLATFORM}" rollout restart deployment/apisix >&2
  wait_rollout_new_generation apisix "${prev_apisix_gen}"
  probe_routes
  probe_route_propagation
  run_divergence_and_sso
  if (( DRY_RUN == 0 )); then
    state_set VERIFY_STEP2_OK 1
    state_set VERIFY_STEP2_REV "${target_rev}"
    state_set VERIFY_STEP2_AT "$(date +%s)"
  fi
  log "PASS: verify-step2 complete (apisix-etcd HTTPS-only + mTLS enforced)"
}

cmd_step2() {
  require_tools
  ensure_state_dir
  require_step2_preconditions

  # Hard live pre-gate: refuse to drop HTTP unless running APISIX is proven on HTTPS+mTLS right now
  log "=== Step 2 Pre-Gate: confirm running APISIX is on HTTPS+mTLS ==="
  verify_apisix_running_config https ""
  probe_etcd_mtls both

  log "=== Step 2: Drop plain HTTP listener on apisix-etcd ==="
  local saved_2_rev="" saved_2_prev_gen=""
  local prev_etcd_gen prev_plat_rev step2_rev step2_noop=0
  if (( DRY_RUN == 0 )); then
    saved_2_rev="$(state_get STEP2_PUSHED_REV)"
    saved_2_prev_gen="$(state_get STEP2_PREV_GEN)"
  fi

  if [[ -n "${saved_2_prev_gen}" ]]; then
    prev_etcd_gen="${saved_2_prev_gen}"
    prev_plat_rev="$(state_get STEP2_PREV_PLAT_REV)"
    log "INFO: Step 2 resuming with recorded pre-push baseline (prev_etcd_gen=${prev_etcd_gen})"
  else
    prev_etcd_gen="$(get_deploy_gen apisix-etcd)"
    prev_plat_rev="$(get_argocd_rev narwhal-platform)"
    state_set STEP2_PREV_GEN "${prev_etcd_gen}"
    state_set STEP2_PREV_PLAT_REV "${prev_plat_rev}"
  fi

  if [[ -n "${saved_2_rev}" ]]; then
    step2_rev="${saved_2_rev}"
    step2_noop=0
    log "INFO: Step 2 already pushed (rev=${step2_rev}); skipping push and verifying against recorded baseline gen>${prev_etcd_gen}"
  else
    push_gitops_file narwhal-platform "${STEP2_SHA}" "${FILE_INFRA}" \
      "fix(security): drop plain HTTP listener on apisix-etcd (KISA-ETCD-02 step 2)"
    step2_rev="$(gitea_main_sha)"
    step2_noop="${LAST_PUSH_NOOP}"
    if (( DRY_RUN == 0 && step2_noop == 0 )) && [[ "${step2_rev}" == "${prev_plat_rev}" ]]; then
      die "Step 2: Gitea main SHA did not advance past ${prev_plat_rev}"
    fi
    if (( DRY_RUN == 0 )); then
      state_set STEP2_PUSHED_REV "${step2_rev}"
      printf '%s\n' "${step2_rev}" > "${STATE_DIR}/step2.rev"
      printf '%s\n' "${prev_etcd_gen}" > "${STATE_DIR}/step2.prev_gen"
      chmod 0600 "${STATE_DIR}/step2.rev" "${STATE_DIR}/step2.prev_gen"
    fi
  fi

  verify_step2_gates "${step2_rev}" "${prev_etcd_gen}" "${step2_noop}"
}

cmd_verify_step2() {
  require_tools
  local target_rev="${TARGET_REV_ARG}"
  local prev_gen="${PREV_GEN_ARG}"
  if (( DRY_RUN )); then
    target_rev="${target_rev:-<step2-rev>}"
    prev_gen="${prev_gen:-0}"
  else
    [[ -n "${target_rev}" ]] || target_rev="$(state_get STEP2_PUSHED_REV)"
    [[ -n "${target_rev}" ]] || { [[ -r "${STATE_DIR}/step2.rev" ]] && target_rev="$(cat "${STATE_DIR}/step2.rev")"; }
    [[ -n "${prev_gen}" ]] || prev_gen="$(state_get STEP2_PREV_GEN)"
    [[ -n "${prev_gen}" ]] || { [[ -r "${STATE_DIR}/step2.prev_gen" ]] && prev_gen="$(cat "${STATE_DIR}/step2.prev_gen")"; }
    [[ -n "${target_rev}" ]] || die "verify-step2 needs --target-rev or STEP2_PUSHED_REV in ${STATE_FILE}"
    [[ -n "${prev_gen}" ]] || die "verify-step2 needs --prev-gen or STEP2_PREV_GEN in ${STATE_FILE}"
  fi
  verify_step2_gates "${target_rev}" "${prev_gen}" 0
}

cmd_run_step1() {
  log "=== run step1: preflight -> backup -> step1 -> verify-step1 (state_dir=${STATE_DIR}) ==="
  if (( DRY_RUN == 0 )); then
    local in_prog_1a in_prog_1b bk_ok
    in_prog_1a="$(state_get STEP1A_PUSHED_REV)"
    in_prog_1b="$(state_get STEP1B_PUSHED_REV)"
    bk_ok="$(state_get BACKUP_OK)"
    if preflight_is_fresh && [[ "${bk_ok}" == "1" ]] && [[ -n "${in_prog_1a}" || -n "${in_prog_1b}" ]]; then
      log "INFO: resuming in-progress step1 (preflight & backup already recorded in ${STATE_FILE}); jumping to step1 convergence"
      cmd_step1
      return 0
    fi
  fi
  cmd_preflight
  cmd_backup
  cmd_step1
}

cmd_run_step2() {
  log "=== run step2: verify-step1 -> step2 -> verify-step2 (state_dir=${STATE_DIR}) ==="
  cmd_verify_step1
  cmd_step2
}

cmd_run() {
  case "${RUN_PHASE}" in
    step1) cmd_run_step1 ;;
    step2) cmd_run_step2 ;;
    all)
      cmd_run_step1
      cmd_run_step2
      ;;
  esac
}

cmd_rollback_step2() {
  require_tools
  log "=== Rollback Step 2 -> Step 1 (restore dual-stack HTTP+HTTPS on apisix-etcd) ==="
  local prev_etcd_gen prev_plat_rev rb_rev
  prev_etcd_gen="$(get_deploy_gen apisix-etcd)"
  prev_plat_rev="$(get_argocd_rev narwhal-platform)"

  push_gitops_file narwhal-platform "${STEP1_SHA}" "${FILE_INFRA}" \
    "revert(security): restore dual-stack http+https on apisix-etcd"
  rb_rev="$(gitea_main_sha)"
  if (( DRY_RUN == 0 && LAST_PUSH_NOOP == 0 )) && [[ "${rb_rev}" == "${prev_plat_rev}" ]]; then
    die "rollback-step2: Gitea main SHA did not advance past ${prev_plat_rev}"
  fi

  wait_argocd_revision narwhal-platform "${rb_rev}"
  if (( LAST_PUSH_NOOP == 1 )); then
    wait_rollout_settled apisix-etcd
  else
    wait_rollout_new_generation apisix-etcd "${prev_etcd_gen}"
  fi
  verify_etcd_deploy_mode dual
  probe_etcd_http pass etcd
  probe_etcd_mtls etcd
  if (( DRY_RUN )) || [[ -r "${STATE_DIR}/route-codes-baseline.txt" ]]; then
    probe_routes
  fi
  log "PASS: rollback-step2 complete (apisix-etcd dual-stack HTTP+HTTPS active)"
}

cmd_rollback_step1() {
  require_tools
  log "=== Rollback Step 1 -> Pre-TLS plain HTTP (strict ordered gates) ==="

  # Phase 1: Ensure apisix-etcd accepts plain HTTP BEFORE moving APISIX to HTTP
  if (( DRY_RUN )); then
    print_dry "# if apisix-etcd is HTTPS-only, restore dual-stack (rollback-step2) first"
    probe_etcd_http pass etcd
  else
    local cmd_json
    cmd_json="$(kctl -n "${NS_PLATFORM}" get deploy apisix-etcd -o jsonpath='{.spec.template.spec.containers[0].command}')"
    if ! printf '%s' "${cmd_json}" | grep -Fq 'http://0.0.0.0:2379'; then
      log "apisix-etcd is currently HTTPS-only; restoring dual-stack first..."
      cmd_rollback_step2
    else
      probe_etcd_http pass etcd
    fi
  fi

  # Phase 2: Switch APISIX back to plain HTTP
  local prev_apisix_gen prev_apisix_cs prev_idp_rev rb_apisix_rev
  prev_apisix_gen="$(get_deploy_gen apisix)"
  prev_apisix_cs="$(get_apisix_template_checksum)"
  prev_idp_rev="$(get_argocd_rev idp-apps)"

  push_gitops_file apisix "${BASE_SHA}" "${FILE_APISIX}" \
    "revert(security): switch APISIX back to plain HTTP etcd"
  rb_apisix_rev="$(gitea_main_sha)"
  local check_prev_cs=""
  if (( DRY_RUN == 0 && LAST_PUSH_NOOP == 0 )) && [[ "${rb_apisix_rev}" != "${prev_idp_rev}" ]]; then
    wait_argocd_revision idp-apps "${rb_apisix_rev}"
    wait_argocd_apisix_app "${ETCD_HTTP_URL}"
    wait_rollout_new_generation apisix "${prev_apisix_gen}"
    check_prev_cs="${prev_apisix_cs}"
  elif (( DRY_RUN )); then
    wait_argocd_revision idp-apps "${rb_apisix_rev}"
    wait_argocd_apisix_app "${ETCD_HTTP_URL}"
    wait_rollout_new_generation apisix "${prev_apisix_gen}"
    check_prev_cs="${prev_apisix_cs}"
  fi

  # CRITICAL GATE: prove RUNNING APISIX config uses http:// (NOT https://)
  # AND prove APISIX container can functionally read etcd over http:// BEFORE removing HTTPS from etcd.
  verify_apisix_running_config http "${check_prev_cs}"
  probe_etcd_http pass apisix
  if (( DRY_RUN )) || [[ -r "${STATE_DIR}/route-codes-baseline.txt" ]]; then
    probe_routes
  fi

  # Phase 3: Remove HTTPS listener on apisix-etcd (ONLY reachable after APISIX HTTP gate passes)
  local prev_etcd_gen prev_plat_rev rb_etcd_rev
  prev_etcd_gen="$(get_deploy_gen apisix-etcd)"
  prev_plat_rev="$(get_argocd_rev narwhal-platform)"

  push_gitops_file narwhal-platform "${BASE_SHA}" "${FILE_INFRA}" \
    "revert(security): restore plain HTTP on apisix-etcd"
  rb_etcd_rev="$(gitea_main_sha)"
  if (( DRY_RUN == 0 && LAST_PUSH_NOOP == 0 )) && [[ "${rb_etcd_rev}" == "${prev_plat_rev}" ]]; then
    die "rollback-step1 (etcd): Gitea main SHA did not advance past ${prev_plat_rev}"
  fi

  wait_argocd_revision narwhal-platform "${rb_etcd_rev}"
  if (( LAST_PUSH_NOOP == 1 )); then
    wait_rollout_settled apisix-etcd
  else
    wait_rollout_new_generation apisix-etcd "${prev_etcd_gen}"
  fi
  verify_etcd_deploy_mode http-only
  probe_etcd_http pass both
  if (( DRY_RUN )) || [[ -r "${STATE_DIR}/route-codes-baseline.txt" ]]; then
    probe_routes
  fi
  if (( DRY_RUN )); then
    print_dry env KUBECONFIG="${KC_PATH}" "${RECOVER_SCRIPT}" "${NS_PLATFORM}" --check-divergence
  else
    KUBECONFIG="${KC_PATH}" "${RECOVER_SCRIPT}" "${NS_PLATFORM}" --check-divergence >&2
  fi
  log "PASS: rollback-step1 complete (APISIX and apisix-etcd restored to plain HTTP)"
}

cmd_verify_renewal() {
  require_tools
  local cert
  for cert in apisix-etcd-tls apisix-etcd-client-tls; do
    wait_resource_exists "${NS_PLATFORM}" certificate "${cert}"
    kctl -n "${NS_PLATFORM}" wait --for=condition=Ready "certificate/${cert}" --timeout="${WAIT_TIMEOUT}" >&2
  done

  if (( DRY_RUN )); then
    print_dry "# compare Certificate/{apisix-etcd-tls,apisix-etcd-client-tls} status.notBefore vs oldest apisix pod status.startTime"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" get pods -l app.kubernetes.io/name=apisix -o json
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" get certificate apisix-etcd-tls apisix-etcd-client-tls -o json
    if (( RESTART_IF_STALE )); then
      print_dry "# if stale: kubectl rollout restart deployment/apisix && wait_rollout_new_generation apisix"
    fi
    probe_etcd_mtls both
    return 0
  fi

  local pods_json srv_json cli_json stale_rc=0
  pods_json="$(kctl -n "${NS_PLATFORM}" get pods -l app.kubernetes.io/name=apisix -o json)"
  srv_json="$(kctl -n "${NS_PLATFORM}" get certificate apisix-etcd-tls -o json)"
  cli_json="$(kctl -n "${NS_PLATFORM}" get certificate apisix-etcd-client-tls -o json)"

  python3 - "${pods_json}" "${srv_json}" "${cli_json}" <<'PY' || stale_rc=$?
import json, sys
from datetime import datetime

def parse_ts(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

pods = json.loads(sys.argv[1]).get("items") or []
certs = [json.loads(sys.argv[2]), json.loads(sys.argv[3])]
if not pods:
    sys.exit("FAIL: no apisix pods found")
oldest = min(pods, key=lambda p: parse_ts(p["status"]["startTime"]))
pod_start = parse_ts(oldest["status"]["startTime"])
stale = []
for c in certs:
    name = c["metadata"]["name"]
    nb = (c.get("status") or {}).get("notBefore")
    if not nb:
        sys.exit(f"FAIL: Certificate/{name} missing status.notBefore")
    if parse_ts(nb) > pod_start:
        stale.append(f"{name} notBefore={nb} > pod {oldest['metadata']['name']} startTime={oldest['status']['startTime']}")
if stale:
    print("RESTART REQUIRED (deployment/apisix):\n  " + "\n  ".join(stale), file=sys.stderr)
    sys.exit(10)
print(f"OK: apisix pod {oldest['metadata']['name']} started at {oldest['status']['startTime']} (newer than both leaf certs)", file=sys.stderr)
PY

  if [[ ${stale_rc} -eq 10 ]]; then
    if (( RESTART_IF_STALE )); then
      log "Stale APISIX pod detected; restarting deployment/apisix..."
      local prev_apisix_gen
      prev_apisix_gen="$(get_deploy_gen apisix)"
      kctl -n "${NS_PLATFORM}" rollout restart deployment/apisix >&2
      wait_rollout_new_generation apisix "${prev_apisix_gen}"
    else
      die "APISIX pod started before latest leaf certificate renewal; re-run with --restart-if-stale or restart deployment/apisix"
    fi
  elif [[ ${stale_rc} -ne 0 ]]; then
    exit "${stale_rc}"
  fi

  probe_etcd_mtls both
  if [[ -r "${STATE_DIR}/route-codes-baseline.txt" ]]; then
    probe_routes
  fi
  log "PASS: verify-renewal complete"
}

case "${SUBCMD}" in
  run)            cmd_run ;;
  preflight)      cmd_preflight ;;
  backup)         cmd_backup ;;
  step1)          cmd_step1 ;;
  verify-step1)   cmd_verify_step1 ;;
  step2)          cmd_step2 ;;
  verify-step2)   cmd_verify_step2 ;;
  rollback-step2) cmd_rollback_step2 ;;
  rollback-step1) cmd_rollback_step1 ;;
  verify-renewal) cmd_verify_renewal ;;
esac
