#!/usr/bin/env bash
#=========================================================================
# apisix-etcd-tls-rollout.sh
# Executable, fail-closed rollout, verification, backup, renewal-check, and
# rollback driver for KISA-ETCD-02 Stage 2 (platform-system/apisix-etcd mTLS).
#
# Ownership & runtime facts (verified read-only against live cluster 2026-11-24):
#   - ArgoCD App devtools/narwhal-platform (git path charts/narwhal-platform)
#       -> Deployment/platform-system/apisix-etcd (container: etcd,
#          registry.k8s.io/etcd:3.5.31-0 — distroless: etcd/etcdctl only; NO /bin/sh, cat, tar, sha256sum)
#       -> Certificate/platform-system/apisix-etcd-tls & apisix-etcd-client-tls
#   - ArgoCD App devtools/idp-apps (git path charts/narwhal-apps)
#       -> Application/devtools/apisix (Helm chart apisix 2.13.0)
#       -> Deployment/platform-system/apisix (container: apisix,
#          apache/apisix:3.15.0-ubuntu — has resty + /usr/local/apisix/deps/share/lua/5.1/resty/http.lua,
#          openssl, cat, ls, grep, sha256sum; NO curl/wget/python3)
#
# Usage:
#   scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig <path> [options] <subcommand>
#
# Subcommands:
#   preflight       Verify tools, ArgoCD apps, workloads, and record route baseline
#   backup          Single in-PVC etcd snapshot + snapshot status (+ single-artifact stream check if cat exists) + CR export
#   step1           Push Step 1A (certs + dual-stack etcd) -> gates -> Step 1B (APISIX HTTPS+mTLS) -> verify-step1
#   verify-step1    Run Step 1B convergence, rendered-config, mTLS, route, divergence, and SSO gates
#   step2           Pre-check APISIX on HTTPS+mTLS -> push Step 2 (HTTPS-only etcd) -> verify-step2
#   verify-step2    Run Step 2 convergence, HTTP-fail, mTLS, restart, disposable ApisixRoute, and SSO gates
#   rollback-step2  Restore Step 1 dual-stack on apisix-etcd -> verify HTTP + HTTPS+mTLS + routes
#   rollback-step1  Restore dual-stack if needed -> revert APISIX to HTTP -> gate running APISIX HTTP config+read -> revert etcd to HTTP
#   verify-renewal  Check leaf certs Ready + notBefore vs oldest apisix pod startTime (+ optional --restart-if-stale) + mTLS probe
#=========================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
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
FILE_INFRA="charts/narwhal-platform/templates/apisix-infra.yaml"
FILE_APISIX="charts/narwhal-apps/templates/apisix.yaml"
ROUTE_HOSTS=(portal keycloak gitea argocd grafana)

# Options (KUBECONFIG MUST be supplied via --kubeconfig or KUBECONFIG env; NEVER defaulted)
KC_PATH="${KUBECONFIG:-}"
DRY_RUN=0
DOMAIN="${NARWHAL_DOMAIN:-local.narwhal.internal}"
STATE_DIR="${STATE_DIR:-${TMPDIR:-/tmp}/apisix-etcd-tls-rollout}"
BASE_SHA="${BASE_SHA:-db040920}"
STEP1_SHA="${STEP1_SHA:-c0bba40f}"
STEP2_SHA="${STEP2_SHA:-HEAD}"
POLL_INTERVAL="${POLL_INTERVAL:-5}"
POLL_ATTEMPTS="${POLL_ATTEMPTS:-60}"
WAIT_TIMEOUT="${WAIT_TIMEOUT:-120s}"
GITEA_PF_PORT="${GITEA_PF_PORT:-13001}"
TARGET_REV_ARG=""
PREV_GEN_ARG=""
PREV_CHECKSUM_ARG=""
SKIP_SSO=0
RESTART_IF_STALE=0
SUBCMD=""

CLEANUP_PATHS=()
CLEANUP_PIDS=()

cleanup() {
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
trap cleanup EXIT

log() { printf '[apisix-etcd-tls] %s\n' "$*" >&2; }
die() { printf '[apisix-etcd-tls] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF'
Usage: apisix-etcd-tls-rollout.sh --kubeconfig <path> [options] <subcommand>

Required:
  --kubeconfig <path>     Explicit kubeconfig path (or set KUBECONFIG env; never defaulted)

Options:
  --dry-run               Print every command without executing mutations or cluster queries
  --domain <domain>       Base domain (default: local.narwhal.internal)
  --state-dir <dir>       State/baseline directory (default: $TMPDIR/apisix-etcd-tls-rollout)
  --base-sha <sha>        Pre-Stage-2 git commit (default: db040920)
  --step1-sha <sha>       Step 1 dual-stack git commit (default: c0bba40f)
  --step2-sha <sha>       Step 2 HTTPS-only git commit (default: HEAD)
  --poll-interval <sec>   Seconds between poll attempts (default: 5)
  --poll-attempts <n>     Max poll attempts per gate (default: 60)
  --target-rev <sha>      Override expected ArgoCD revision for verify-step1 / verify-step2
  --prev-gen <n>          Override previous Deployment generation for verify-step1 / verify-step2
  --prev-checksum <hex>   Override previous apisix checksum/config annotation for verify-step1
  --skip-sso              Skip scripts/test/test-sso.sh in verify-step1 / verify-step2
  --restart-if-stale      In verify-renewal, rollout-restart deployment/apisix if leaf cert is newer than pod

Subcommands:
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

#--- low-level command helpers --------------------------------------------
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

run_cmd() {
  if (( DRY_RUN )); then
    print_dry "$@"
    return 0
  fi
  "$@"
}

local_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  else
    shasum -a 256 "${file}" | awk '{print $1}'
  fi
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

#--- GitOps delivery & Gitea HEAD resolution ------------------------------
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

  local pw pf_pid sha i
  pw="$(kctl -n "${NS_ARGOCD}" get secret gitea-admin -o jsonpath='{.data.admin-password}' | base64 -d)"
  [[ -n "${pw}" ]] || die "gitea-admin password empty in namespace ${NS_ARGOCD}"

  kubectl --kubeconfig "${KC_PATH}" -n "${NS_ARGOCD}" port-forward svc/gitea-http "${GITEA_PF_PORT}:3000" >/dev/null 2>&1 &
  pf_pid=$!
  CLEANUP_PIDS+=("${pf_pid}")

  local ready=0
  for i in $(seq 1 20); do
    if curl -sf -m 2 "http://127.0.0.1:${GITEA_PF_PORT}/" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    kill "${pf_pid}" 2>/dev/null || true
    die "port-forward to devtools/gitea-http:${GITEA_PF_PORT} did not become ready"
  fi

  local resp
  resp="$(curl -sf -u "gitea-admin:${pw}" \
    "http://127.0.0.1:${GITEA_PF_PORT}/api/v1/repos/gitea-admin/narwhal-gitops/branches/main")" || {
    kill "${pf_pid}" 2>/dev/null || true
    die "Gitea API query for narwhal-gitops/branches/main failed"
  }
  kill "${pf_pid}" 2>/dev/null || true

  sha="$(printf '%s' "${resp}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["commit"]["id"])')"
  [[ -n "${sha}" ]] || die "Gitea API returned empty commit SHA"
  printf '%s\n' "${sha}"
}

push_gitops_file() {
  local app="$1" sha="$2" rel_file="$3" commit_msg="$4"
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

  local stage_dir
  stage_dir="$(mktemp -d)"
  CLEANUP_PATHS+=("${stage_dir}")
  cp -R "${REPO_ROOT}/gitops/." "${stage_dir}/"
  mkdir -p "$(dirname "${stage_dir}/${rel_file}")"
  git -C "${REPO_ROOT}" show "${resolved_sha}:gitops/${rel_file}" > "${stage_dir}/${rel_file}"

  log "PUSH: Application=${NS_ARGOCD}/${app} source=${resolved_sha} files=[${rel_file}] msg='${commit_msg}'"
  GITOPS_DIR="${stage_dir}" ARGOCD_APP="${app}" KUBECONFIG="${KC_PATH}" \
    "${PUSH_SCRIPT}" "${commit_msg}" "${rel_file}" >&2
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
  die "Application/${NS_ARGOCD}/${app} did not converge to rev=${expected_rev} Synced/Healthy (last: rev=${rev:-none} sync=${sync:-none} health=${health:-none})"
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

# Gate 6: Record or compare external route HTTP status codes against baseline.
record_route_baseline() {
  local baseline_file="${STATE_DIR}/route-codes-baseline.txt"
  if (( DRY_RUN )); then
    print_dry mkdir -p "${STATE_DIR}"
    local host
    for host in "${ROUTE_HOSTS[@]}"; do
      print_dry curl -sk -m 10 -o /dev/null -w "%{http_code}" "https://${host}.${DOMAIN}/"
    done
    print_dry "# write baseline to ${baseline_file}"
    return 0
  fi
  mkdir -p "${STATE_DIR}"
  local tmp_file host code
  tmp_file="$(mktemp)"
  CLEANUP_PATHS+=("${tmp_file}")
  for host in "${ROUTE_HOSTS[@]}"; do
    code="$(curl -sk -m 10 -o /dev/null -w '%{http_code}' "https://${host}.${DOMAIN}/" || printf '000')"
    if [[ "${code}" == "000" || "${code}" == 5* ]]; then
      die "unhealthy baseline HTTP code for https://${host}.${DOMAIN}/: ${code}"
    fi
    printf '%-12s %s\n' "${host}" "${code}" >> "${tmp_file}"
  done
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
  [[ -r "${baseline_file}" ]] || die "route baseline missing at ${baseline_file}; run 'preflight' or 'backup' first"
  local tmp_file host code
  tmp_file="$(mktemp)"
  CLEANUP_PATHS+=("${tmp_file}")
  for host in "${ROUTE_HOSTS[@]}"; do
    code="$(curl -sk -m 10 -o /dev/null -w '%{http_code}' "https://${host}.${DOMAIN}/" || printf '000')"
    printf '%-12s %s\n' "${host}" "${code}" >> "${tmp_file}"
  done
  if ! diff -u "${baseline_file}" "${tmp_file}" >&2; then
    die "external route HTTP codes diverged from baseline ${baseline_file}"
  fi
  log "PASS: probe_routes matched baseline (${baseline_file})"
}

# Gate 7: Disposable ApisixRoute propagation probe (create -> verify 200+header+body -> delete -> verify gone).
probe_route_propagation() {
  local probe_name="etcd-mtls-trial-probe"
  local probe_path="/__etcd-mtls-trial-probe__"
  local probe_token
  probe_token="etcd-mtls-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  local probe_url="https://grafana.${DOMAIN}${probe_path}"

  if (( DRY_RUN )); then
    print_dry "# probe_route_propagation: check absent -> apply disposable ApisixRoute/${probe_name} -> verify 200+X-Etcd-Mtls-Probe -> delete -> verify gone"
    print_dry curl -skI -m 10 "${probe_url}"
    print_dry kubectl --kubeconfig "${KC_PATH}" apply -f "<disposable ApisixRoute/${probe_name}>"
    print_dry curl -skD - -m 10 "${probe_url}"
    print_dry kubectl --kubeconfig "${KC_PATH}" -n "${NS_PLATFORM}" delete apisixroute "${probe_name}" --wait=true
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
    kctl -n "${NS_PLATFORM}" delete apisixroute "${probe_name}" --ignore-not-found >/dev/null 2>&1 || true
    die "disposable ApisixRoute/${probe_name} did not propagate expected 200 + marker header"
  fi

  kctl -n "${NS_PLATFORM}" delete apisixroute "${probe_name}" --wait=true >&2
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

#--- Subcommand implementations -------------------------------------------

cmd_preflight() {
  require_tools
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
  log "PASS: preflight complete (state_dir=${STATE_DIR})"
}

cmd_backup() {
  require_tools
  local etcd_pod cmd_json
  etcd_pod="$(get_running_pod "app=apisix-etcd")"

  local -a etcd_flags=(--endpoints=http://127.0.0.1:2379)
  if (( DRY_RUN == 0 )); then
    mkdir -p "${STATE_DIR}"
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
    print_dry "# if container '${ETCD_CONTAINER}' has cat, stream ${ETCD_SNAPSHOT_IN_POD} to ${STATE_DIR}/apisix-etcd-pre-tls-backup.db and verify byte size + sha256 of THAT same file"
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
  log "PASS: in-PVC snapshot verified (${ETCD_SNAPSHOT_IN_POD}: hash=${snap_hash} keys=${total_keys} bytes=${total_size})"

  # 3. Single-artifact stream-out check (ONLY if container has 'cat'; live registry.k8s.io/etcd:3.5.31-0
  #    is distroless with NO /bin/sh, cat, tar, or sha256sum — never compare two separate snapshots).
  local local_snap="${STATE_DIR}/apisix-etcd-pre-tls-backup.db"
  local cat_err_file
  cat_err_file="$(mktemp)"
  CLEANUP_PATHS+=("${cat_err_file}")
  if kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
       cat "${ETCD_SNAPSHOT_IN_POD}" > "${local_snap}" 2>"${cat_err_file}"; then
    local local_size local_sha remote_sha_out remote_sha
    local_size="$(wc -c < "${local_snap}" | tr -d '[:space:]')"
    if [[ "${local_size}" != "${total_size}" ]]; then
      rm -f "${local_snap}"
      die "streamed snapshot byte-size mismatch for same artifact: local=${local_size} != in-pod totalSize=${total_size}"
    fi
    local_sha="$(local_sha256 "${local_snap}")"
    if remote_sha_out="$(kctl -n "${NS_PLATFORM}" exec "${etcd_pod}" -c "${ETCD_CONTAINER}" -- \
         sha256sum "${ETCD_SNAPSHOT_IN_POD}" 2>/dev/null)"; then
      remote_sha="$(printf '%s' "${remote_sha_out}" | awk '{print $1}')"
      if [[ "${local_sha}" != "${remote_sha}" ]]; then
        rm -f "${local_snap}"
        die "streamed snapshot SHA-256 mismatch for same artifact: local=${local_sha} != in-pod=${remote_sha}"
      fi
      log "PASS: streamed same snapshot to ${local_snap} (bytes=${local_size}, sha256=${local_sha} matched in-pod)"
    else
      log "PASS: streamed same snapshot to ${local_snap} (bytes=${local_size} matched in-pod totalSize; in-pod sha256sum unavailable, local sha256=${local_sha})"
    fi
  else
    rm -f "${local_snap}"
    log "INFO: container '${ETCD_CONTAINER}' lacks 'cat' (distroless image); single verified snapshot remains on persistent nfs-csi PVC at ${ETCD_SNAPSHOT_IN_POD}"
  fi

  # 4. Export CRs and verify Admin API divergence is clean
  kctl -n "${NS_PLATFORM}" get apisixroute,apisixupstream,apisixtls -o yaml > "${STATE_DIR}/apisix-crs-pre-tls.yaml"
  KUBECONFIG="${KC_PATH}" "${RECOVER_SCRIPT}" "${NS_PLATFORM}" --check-divergence >&2
  if [[ ! -r "${STATE_DIR}/route-codes-baseline.txt" ]]; then
    record_route_baseline
  fi
  log "PASS: backup complete (snapshot=${ETCD_SNAPSHOT_IN_POD}, CRs=${STATE_DIR}/apisix-crs-pre-tls.yaml)"
}

verify_step1_gates() {
  local target_rev="$1" prev_gen="$2" prev_checksum="${3:-}"
  wait_argocd_revision idp-apps "${target_rev}"
  wait_argocd_apisix_app "${ETCD_HTTPS_URL}"
  wait_rollout_new_generation apisix "${prev_gen}"
  verify_apisix_running_config https "${prev_checksum}"
  probe_etcd_mtls both
  probe_routes
  run_divergence_and_sso
  if (( DRY_RUN == 0 )); then
    mkdir -p "${STATE_DIR}"
    printf '%s\n' "${target_rev}" > "${STATE_DIR}/step1.verified"
  fi
  log "PASS: verify-step1 complete (APISIX proven on HTTPS+mTLS)"
}

cmd_step1() {
  require_tools
  (( DRY_RUN )) || mkdir -p "${STATE_DIR}"

  #--- Step 1A: Certificates (sync-wave -1) + dual-stack apisix-etcd ------
  log "=== Step 1A: Certificates + dual-stack apisix-etcd ==="
  local prev_etcd_gen prev_plat_rev step1a_rev
  prev_etcd_gen="$(get_deploy_gen apisix-etcd)"
  prev_plat_rev="$(get_argocd_rev narwhal-platform)"

  push_gitops_file narwhal-platform "${STEP1_SHA}" "${FILE_INFRA}" \
    "feat(security): apisix-etcd mTLS certs + dual-stack listener (KISA-ETCD-02 step 1a)"
  step1a_rev="$(gitea_main_sha)"
  if (( DRY_RUN == 0 )) && [[ "${step1a_rev}" == "${prev_plat_rev}" ]]; then
    die "Step 1A: Gitea main SHA did not advance past ${prev_plat_rev}"
  fi
  if (( DRY_RUN == 0 )); then
    printf '%s\n' "${step1a_rev}" > "${STATE_DIR}/step1a.rev"
    printf '%s\n' "${prev_etcd_gen}" > "${STATE_DIR}/step1a.prev_gen"
  fi

  local cert
  for cert in apisix-etcd-tls apisix-etcd-client-tls; do
    wait_resource_exists "${NS_PLATFORM}" certificate "${cert}"
    kctl -n "${NS_PLATFORM}" wait --for=condition=Ready "certificate/${cert}" --timeout="${WAIT_TIMEOUT}" >&2
  done
  wait_argocd_revision narwhal-platform "${step1a_rev}"
  wait_rollout_new_generation apisix-etcd "${prev_etcd_gen}"
  verify_etcd_deploy_mode dual
  probe_etcd_http pass both
  probe_etcd_mtls etcd
  probe_routes
  log "PASS: Step 1A complete; proceeding to Step 1B"

  #--- Step 1B: Switch APISIX gateway to HTTPS+mTLS -----------------------
  log "=== Step 1B: Switch APISIX to HTTPS+mTLS ==="
  local prev_apisix_gen prev_apisix_cs prev_idp_rev step1b_rev
  prev_apisix_gen="$(get_deploy_gen apisix)"
  prev_apisix_cs="$(get_apisix_template_checksum)"
  prev_idp_rev="$(get_argocd_rev idp-apps)"

  push_gitops_file apisix "${STEP1_SHA}" "${FILE_APISIX}" \
    "feat(security): switch APISIX gateway to HTTPS+mTLS etcd (KISA-ETCD-02 step 1b)"
  step1b_rev="$(gitea_main_sha)"
  if (( DRY_RUN == 0 )) && [[ "${step1b_rev}" == "${prev_idp_rev}" ]]; then
    die "Step 1B: Gitea main SHA did not advance past ${prev_idp_rev}"
  fi
  if (( DRY_RUN == 0 )); then
    printf '%s\n' "${step1b_rev}" > "${STATE_DIR}/step1b.rev"
    printf '%s\n' "${prev_apisix_gen}" > "${STATE_DIR}/step1b.prev_gen"
    printf '%s\n' "${prev_apisix_cs}" > "${STATE_DIR}/step1b.prev_checksum"
  fi

  verify_step1_gates "${step1b_rev}" "${prev_apisix_gen}" "${prev_apisix_cs}"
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
    [[ -n "${target_rev}" ]] || { [[ -r "${STATE_DIR}/step1b.rev" ]] && target_rev="$(cat "${STATE_DIR}/step1b.rev")"; }
    [[ -n "${prev_gen}" ]] || { [[ -r "${STATE_DIR}/step1b.prev_gen" ]] && prev_gen="$(cat "${STATE_DIR}/step1b.prev_gen")"; }
    [[ -n "${prev_cs}" ]] || { [[ -r "${STATE_DIR}/step1b.prev_checksum" ]] && prev_cs="$(cat "${STATE_DIR}/step1b.prev_checksum")"; }
    [[ -n "${target_rev}" ]] || die "verify-step1 needs --target-rev or ${STATE_DIR}/step1b.rev"
    [[ -n "${prev_gen}" ]] || die "verify-step1 needs --prev-gen or ${STATE_DIR}/step1b.prev_gen"
  fi
  verify_step1_gates "${target_rev}" "${prev_gen}" "${prev_cs}"
}

verify_step2_gates() {
  local target_rev="$1" prev_gen="$2"
  wait_argocd_revision narwhal-platform "${target_rev}"
  wait_rollout_new_generation apisix-etcd "${prev_gen}"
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
  log "PASS: verify-step2 complete (apisix-etcd HTTPS-only + mTLS enforced)"
}

cmd_step2() {
  require_tools
  (( DRY_RUN )) || mkdir -p "${STATE_DIR}"

  # Hard pre-gate: refuse to drop HTTP unless running APISIX is proven on HTTPS+mTLS right now
  log "=== Step 2 Pre-Gate: confirm running APISIX is on HTTPS+mTLS ==="
  verify_apisix_running_config https ""
  probe_etcd_mtls both

  log "=== Step 2: Drop plain HTTP listener on apisix-etcd ==="
  local prev_etcd_gen prev_plat_rev step2_rev
  prev_etcd_gen="$(get_deploy_gen apisix-etcd)"
  prev_plat_rev="$(get_argocd_rev narwhal-platform)"

  push_gitops_file narwhal-platform "${STEP2_SHA}" "${FILE_INFRA}" \
    "fix(security): drop plain HTTP listener on apisix-etcd (KISA-ETCD-02 step 2)"
  step2_rev="$(gitea_main_sha)"
  if (( DRY_RUN == 0 )) && [[ "${step2_rev}" == "${prev_plat_rev}" ]]; then
    die "Step 2: Gitea main SHA did not advance past ${prev_plat_rev}"
  fi
  if (( DRY_RUN == 0 )); then
    printf '%s\n' "${step2_rev}" > "${STATE_DIR}/step2.rev"
    printf '%s\n' "${prev_etcd_gen}" > "${STATE_DIR}/step2.prev_gen"
  fi

  verify_step2_gates "${step2_rev}" "${prev_etcd_gen}"
}

cmd_verify_step2() {
  require_tools
  local target_rev="${TARGET_REV_ARG}"
  local prev_gen="${PREV_GEN_ARG}"
  if (( DRY_RUN )); then
    target_rev="${target_rev:-<step2-rev>}"
    prev_gen="${prev_gen:-0}"
  else
    [[ -n "${target_rev}" ]] || { [[ -r "${STATE_DIR}/step2.rev" ]] && target_rev="$(cat "${STATE_DIR}/step2.rev")"; }
    [[ -n "${prev_gen}" ]] || { [[ -r "${STATE_DIR}/step2.prev_gen" ]] && prev_gen="$(cat "${STATE_DIR}/step2.prev_gen")"; }
    [[ -n "${target_rev}" ]] || die "verify-step2 needs --target-rev or ${STATE_DIR}/step2.rev"
    [[ -n "${prev_gen}" ]] || die "verify-step2 needs --prev-gen or ${STATE_DIR}/step2.prev_gen"
  fi
  verify_step2_gates "${target_rev}" "${prev_gen}"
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
  if (( DRY_RUN == 0 )) && [[ "${rb_rev}" == "${prev_plat_rev}" ]]; then
    die "rollback-step2: Gitea main SHA did not advance past ${prev_plat_rev}"
  fi

  wait_argocd_revision narwhal-platform "${rb_rev}"
  wait_rollout_new_generation apisix-etcd "${prev_etcd_gen}"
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
  if (( DRY_RUN == 0 )) && [[ "${rb_apisix_rev}" != "${prev_idp_rev}" ]]; then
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

  # CRITICAL GATE (fixes MAJOR finding): prove RUNNING APISIX config uses http:// (NOT https://)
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
  if (( DRY_RUN == 0 )) && [[ "${rb_etcd_rev}" == "${prev_plat_rev}" ]]; then
    die "rollback-step1 (etcd): Gitea main SHA did not advance past ${prev_plat_rev}"
  fi

  wait_argocd_revision narwhal-platform "${rb_etcd_rev}"
  wait_rollout_new_generation apisix-etcd "${prev_etcd_gen}"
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
