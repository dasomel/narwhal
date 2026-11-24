#!/usr/bin/env bash
# Offline behavioral gate tests for scripts/ops/apisix-etcd-tls-rollout.sh (invoked by R400).
# Uses stubbed kubectl/curl on PATH and a local bare git repo via GITEA_REMOTE_URL so the
# real scripts/gitops/push-to-gitea.sh executes end-to-end with zero cluster access.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT}/scripts/ops/apisix-etcd-tls-rollout.sh"
BASH_BIN="/bin/bash"; [[ -x "${BASH_BIN}" ]] || BASH_BIN="bash"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

FAKE_KC="${TMP}/fake-kubeconfig"
printf 'apiVersion: v1\nkind: Config\n' > "${FAKE_KC}"

STUB_BIN="${TMP}/bin"
mkdir -p "${STUB_BIN}"

# Stub kubectl driven by scenario state files in $STUB_STATE
cat > "${STUB_BIN}/kubectl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
ST="${STUB_STATE:?}"
printf '%s\n' "$*" >> "${ST}/kubectl.log"

# Strip leading --kubeconfig <val> and -n <ns>
NS=""
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --kubeconfig) shift 2 ;;
    --kubeconfig=*) shift ;;
    -n|--namespace) NS="$2"; shift 2 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done

verb="${ARGS[0]:-}"
kind="${ARGS[1]:-}"
name="${ARGS[2]:-}"
full_args="${ARGS[*]}"

read_kv() {
  local key="$1" default="${2:-}"
  if [[ -r "${ST}/${key}" ]]; then
    cat "${ST}/${key}"
  else
    printf '%s' "${default}"
  fi
}

case "${verb}" in
  annotate)
    exit 0 ;;
  apply)
    # Disposable ApisixRoute creation marks probe active
    printf '1' > "${ST}/probe_route_active"
    exit 0 ;;
  delete)
    if [[ "${kind}" == "apisixroute" ]]; then
      printf '0' > "${ST}/probe_route_active"
    fi
    exit 0 ;;
  rollout)
    if [[ "${kind}" == "restart" && "${name}" == "deployment/apisix" ]]; then
      g="$(read_kv apisix_gen 8)"
      g=$((g + 1))
      printf '%s' "${g}" > "${ST}/apisix_gen"
      printf '%s' "${g}" > "${ST}/apisix_obs_gen"
    fi
    exit 0 ;;
  wait)
    # Fail if called before resource exists
    if [[ "${kind}" == certificate/* ]]; then
      cert_name="${kind#certificate/}"
      if [[ "$(read_kv "cert_present_${cert_name}" 1)" != "1" ]]; then
        echo "Error from server (NotFound): certificates.cert-manager.io \"${cert_name}\" not found" >&2
        exit 1
      fi
    fi
    exit 0 ;;
  get)
    case "${kind}" in
      certificate)
        # Support wait_resource_exists delayed appearance via counter file
        if [[ -r "${ST}/cert_missing_until_${name}" ]]; then
          need="$(cat "${ST}/cert_missing_until_${name}")"
          cnt_file="${ST}/cert_attempts_${name}"
          cnt=0; [[ -r "${cnt_file}" ]] && cnt="$(cat "${cnt_file}")"
          cnt=$((cnt + 1))
          printf '%s' "${cnt}" > "${cnt_file}"
          if (( cnt < need )); then
            printf '0' > "${ST}/cert_present_${name}"
            echo "Error from server (NotFound): certificates.cert-manager.io \"${name}\" not found" >&2
            exit 1
          fi
          printf '1' > "${ST}/cert_present_${name}"
        fi
        if [[ "${full_args}" == *"-o json"* ]]; then
          nb="$(read_kv "cert_notbefore_${name}" "2026-11-24T00:00:00Z")"
          printf '{"metadata":{"name":"%s"},"status":{"notBefore":"%s"}}\n' "${name}" "${nb}"
        else
          printf 'certificate.cert-manager.io/%s\n' "${name}"
        fi
        exit 0 ;;
      application)
        if [[ "${full_args}" == *"jsonpath={.status.sync.revision} {.status.sync.status} {.status.health.status}"* ]]; then
          rev_mode="$(read_kv "app_rev_mode_${name}" "follow_git")"
          if [[ "${rev_mode}" == "follow_git" && -n "${GITEA_REMOTE_URL:-}" ]]; then
            rev="$(git ls-remote "${GITEA_REMOTE_URL}" refs/heads/main | awk '{print $1}')"
          else
            rev="$(read_kv "app_rev_${name}" "0000000000000000000000000000000000000000")"
          fi
          sync="$(read_kv "app_sync_${name}" "Synced")"
          health="$(read_kv "app_health_${name}" "Healthy")"
          printf '%s %s %s\n' "${rev}" "${sync}" "${health}"
        elif [[ "${full_args}" == *"jsonpath={.status.sync.revision}"* ]]; then
          rev="$(read_kv "app_prev_rev_${name}" "1111111111111111111111111111111111111111")"
          printf '%s\n' "${rev}"
        elif [[ "${full_args}" == *"valuesObject"* ]]; then
          sync="$(read_kv "app_sync_${name}" "Synced")"
          health="$(read_kv "app_health_${name}" "Healthy")"
          host="$(read_kv "apisix_app_host" "https://apisix-etcd.platform-system.svc.cluster.local:2379")"
          printf '%s %s %s\n' "${sync}" "${health}" "${host}"
        elif [[ "${full_args}" == *"jsonpath={.status.sync.status} {.status.health.status}"* ]]; then
          printf '%s %s\n' "$(read_kv "app_sync_${name}" "Synced")" "$(read_kv "app_health_${name}" "Healthy")"
        else
          printf 'application.argoproj.io/%s\n' "${name}"
        fi
        exit 0 ;;
      deploy|deployment)
        if [[ "${full_args}" == *"jsonpath={.metadata.generation}"* && "${full_args}" != *"observedGeneration"* ]]; then
          # Base generation query (before push); optionally bump after next push via counter
          printf '%s\n' "$(read_kv "${name}_gen" "7")"
        elif [[ "${full_args}" == *"observedGeneration"* ]]; then
          gen="$(read_kv "${name}_poll_gen" "$(read_kv "${name}_gen" "8")")"
          obs="$(read_kv "${name}_obs_gen" "${gen}")"
          rep="$(read_kv "${name}_rep" "1")"
          upd="$(read_kv "${name}_upd" "${rep}")"
          rdy="$(read_kv "${name}_rdy" "${rep}")"
          avail="$(read_kv "${name}_avail" "${rep}")"
          printf '%s %s %s %s %s %s\n' "${gen}" "${obs}" "${rep}" "${upd}" "${rdy}" "${avail}"
        elif [[ "${full_args}" == *"checksum/config"* ]]; then
          # Support before vs after checksum
          cnt_file="${ST}/cs_calls"
          cnt=0; [[ -r "${cnt_file}" ]] && cnt="$(cat "${cnt_file}")"
          cnt=$((cnt + 1))
          printf '%s' "${cnt}" > "${cnt_file}"
          if (( cnt == 1 )) && [[ -r "${ST}/apisix_checksum_before" ]]; then
            cat "${ST}/apisix_checksum_before"
          else
            read_kv apisix_checksum_after "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          fi
        elif [[ "${full_args}" == *"containers[0].command"* ]]; then
          read_kv etcd_command '["etcd","--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379","--client-cert-auth=true"]'
        else
          printf 'deployment.apps/%s\n' "${name}"
        fi
        exit 0 ;;
      pod|pods)
        if [[ "${full_args}" == *"-l app=apisix-etcd"* ]]; then
          printf 'apisix-etcd-stub-0'
        elif [[ "${full_args}" == *"-l app.kubernetes.io/name=apisix"* && "${full_args}" == *"-o json"* && "${full_args}" != *"jsonpath"* ]]; then
          st_time="$(read_kv apisix_pod_start "2026-11-24T01:00:00Z")"
          printf '{"items":[{"metadata":{"name":"apisix-stub-0"},"status":{"startTime":"%s"}}]}\n' "${st_time}"
        elif [[ "${full_args}" == *"-l app.kubernetes.io/name=apisix"* ]]; then
          printf 'apisix-stub-0'
        elif [[ "${full_args}" == *"checksum/config"* ]]; then
          read_kv apisix_pod_checksum "$(read_kv apisix_checksum_after "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")"
        elif [[ "${full_args}" == *"secretName"* ]]; then
          read_kv apisix_pod_secrets "narwhal-root-ca-secret apisix-etcd-client-tls"
        else
          printf 'pod/%s\n' "${name}"
        fi
        exit 0 ;;
      apisixupstream|apisixroute,apisixupstream,apisixtls)
        printf 'apiVersion: v1\nkind: List\nitems: []\n'
        exit 0 ;;
      *)
        exit 0 ;;
    esac ;;
  exec)
    # Extract container and command after '--'
    pod="${ARGS[1]:-}"
    cmd="${full_args#* -- }"
    case "${cmd}" in
      etcdctl*"snapshot save"*)
        exit 0 ;;
      etcdctl*"snapshot status"*"--write-out=json"*)
        sz="$(read_kv snap_size "16")"
        printf '{"hash":123456,"revision":42,"totalKey":10,"totalSize":%s}\n' "${sz}"
        exit 0 ;;
      etcdctl*"snapshot status"*"--write-out=table"*)
        printf '+-------+----------+------------+------------+\n| HASH  | REVISION | TOTAL KEYS | TOTAL SIZE |\n+-------+----------+------------+------------+\n'
        exit 0 ;;
      "cat /var/etcd/data/pre-tls-backup.db")
        if [[ "$(read_kv etcd_has_cat "0")" == "1" ]]; then
          cat "${ST}/snap_bytes"
          exit 0
        fi
        echo 'OCI runtime exec failed: exec: "cat": executable file not found in $PATH' >&2
        exit 126 ;;
      "sha256sum /var/etcd/data/pre-tls-backup.db")
        if [[ "$(read_kv etcd_has_sha256 "0")" == "1" ]]; then
          printf '%s  /var/etcd/data/pre-tls-backup.db\n' "$(read_kv snap_remote_sha)"
          exit 0
        fi
        echo 'OCI runtime exec failed: exec: "sha256sum": executable file not found in $PATH' >&2
        exit 126 ;;
      etcdctl*"--endpoints=http://127.0.0.1:2379"*)
        if [[ "$(read_kv etcd_http_ok "1")" == "1" ]]; then
          printf 'http://127.0.0.1:2379 is healthy\n'
          exit 0
        fi
        echo 'Error: context deadline exceeded' >&2
        exit 1 ;;
      etcdctl*"--endpoints=https://127.0.0.1:2379"*"--cert="*)
        if [[ "$(read_kv etcd_mtls_with_cert_ok "1")" == "1" ]]; then
          printf 'https://127.0.0.1:2379 is healthy\n'
          exit 0
        fi
        echo 'Error: tls handshake failed' >&2
        exit 1 ;;
      etcdctl*"--endpoints=https://127.0.0.1:2379"*)
        # WITHOUT --cert=
        if [[ "$(read_kv etcd_mtls_nocert_ok "0")" == "1" ]]; then
          printf 'https://127.0.0.1:2379 is healthy\n'
          exit 0
        fi
        echo 'Error: remote error: tls: certificate required' >&2
        exit 1 ;;
      "cat /usr/local/apisix/conf/config.yaml")
        read_kv apisix_running_config
        exit 0 ;;
      "ls -1 /usr/local/apisix/conf/cert/narwhal")
        read_kv apisix_ca_dir "tls.crt"
        printf '\n'
        exit 0 ;;
      resty*"http://apisix-etcd.platform-system.svc.cluster.local:2379/version"*)
        if [[ "$(read_kv apisix_http_ok "1")" == "1" ]]; then
          printf '{"etcdserver":"3.5.31","etcdcluster":"3.5.0"}\n'
          exit 0
        fi
        echo 'ERR: connection reset by peer' >&2
        exit 1 ;;
      resty*"ssl_cert_path"*)
        if [[ "$(read_kv apisix_mtls_with_cert_ok "1")" == "1" ]]; then
          printf '{"etcdserver":"3.5.31","etcdcluster":"3.5.0"}\n'
          exit 0
        fi
        echo 'ERR: tls handshake failed' >&2
        exit 1 ;;
      resty*"https://apisix-etcd.platform-system.svc.cluster.local:2379/version"*)
        # WITHOUT client cert
        if [[ "$(read_kv apisix_mtls_nocert_ok "0")" == "1" ]]; then
          printf '{"etcdserver":"3.5.31","etcdcluster":"3.5.0"}\n'
          exit 0
        fi
        echo 'ERR: tls: certificate required' >&2
        exit 1 ;;
      *)
        echo "stub kubectl exec unhandled: ${cmd}" >&2
        exit 1 ;;
    esac ;;
  *)
    exit 0 ;;
esac
EOF
chmod +x "${STUB_BIN}/kubectl"

# Stub curl for external route checks & disposable ApisixRoute propagation probe
cat > "${STUB_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
ST="${STUB_STATE:?}"
printf '%s\n' "$*" >> "${ST}/curl.log"

if [[ "$*" == *"__etcd-mtls-trial-probe__"* ]]; then
  if [[ "$(cat "${ST}/probe_route_active" 2>/dev/null || echo 0)" == "1" ]]; then
    # Extract token from kubectl.log applied YAML (not needed; echo marker stored or generic)
    # Wait: the script embeds a dynamic PID/timestamp token in the YAML; we only need to read
    # the token when kubectl apply runs — let's check if token file exists.
    token="$(cat "${ST}/probe_token" 2>/dev/null || echo "etcd-mtls-stub")"
    printf 'HTTP/2 200\r\nX-Etcd-Mtls-Probe: %s\r\n\r\n{"database":"ok"}\n' "${token}"
  else
    printf 'HTTP/2 404\r\n\r\n{"error_msg":"404 Route Not Found"}\n'
  fi
  exit 0
fi

# External route status code query (-w %{http_code})
if [[ "$*" == *"http_code"* ]]; then
  printf '%s' "$(cat "${ST}/route_http_code" 2>/dev/null || echo "200")"
  exit 0
fi
exit 0
EOF
chmod +x "${STUB_BIN}/curl"

# Patch stub kubectl apply so it captures the dynamic X-Etcd-Mtls-Probe token from the YAML file
python3 - "${STUB_BIN}/kubectl" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
old = """  apply)
    # Disposable ApisixRoute creation marks probe active
    printf '1' > "${ST}/probe_route_active"
    exit 0 ;;"""
new = """  apply)
    # Disposable ApisixRoute creation captures dynamic probe token from -f <file>
    if [[ "${kind}" == "-f" && -r "${name}" ]]; then
      tok="$(awk -F'"' '/X-Etcd-Mtls-Probe:/ {print $2; exit}' "${name}" || true)"
      [[ -n "${tok}" ]] && printf '%s' "${tok}" > "${ST}/probe_token"
    fi
    printf '1' > "${ST}/probe_route_active"
    exit 0 ;;"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# Stub recover-apisix-resource-sync.sh in a wrapper dir only when needed? No, the real
# script uses kubeconfig; let's verify if real recover script runs curl/kubectl — in tests
# we can pass a stubbed PATH, or override via a tiny temp repo copy? Even cleaner: check
# that recover-apisix-resource-sync.sh does port-forward; let's create a stub wrapper
# symlink tree ONLY for tests that run verify-step1/verify-step2/backup, OR let's make
# RECOVER_SCRIPT / SSO_SCRIPT overridable via env? No — better keep script clean and
# test real script directly with stubbed kubectl/curl! Wait: recover-apisix-resource-sync.sh
# calls kubectl port-forward + curl against localhost Admin API, which would hang with
# stubbed kubectl. Let's check if we should allow RECOVER_SCRIPT/SSO_SCRIPT env override
# in apisix-etcd-tls-rollout.sh (just like push-to-gitea.sh allows GITEA_REMOTE_URL).
# Let's verify in a moment!

APISIX_HTTPS_CFG=$(cat <<'YAML'
apisix:
  ssl:
    ssl_trusted_certificate: /usr/local/apisix/conf/cert/narwhal/tls.crt
deployment:
  etcd:
    host:
      - https://apisix-etcd.platform-system.svc.cluster.local:2379
    tls:
      cert: /etc/apisix/etcd-tls/tls.crt
      key: /etc/apisix/etcd-tls/tls.key
      verify: true
      sni: apisix-etcd.platform-system.svc.cluster.local
YAML
)

APISIX_HTTP_CFG=$(cat <<'YAML'
deployment:
  etcd:
    host:
      - http://apisix-etcd.platform-system.svc.cluster.local:2379
YAML
)

new_case() {
  local name="$1"
  CASE_DIR="${TMP}/case-${name}"
  mkdir -p "${CASE_DIR}/state" "${CASE_DIR}/rollout-state"
  git init --bare -q --initial-branch=main "${CASE_DIR}/remote.git"
  export STUB_STATE="${CASE_DIR}/state"
  export GITEA_REMOTE_URL="${CASE_DIR}/remote.git"
  export STATE_DIR="${CASE_DIR}/rollout-state"
  export RECOVER_SCRIPT="${TMP}/stub-recover.sh"
  export SSO_SCRIPT="${TMP}/stub-sso.sh"
  printf 'portal       200\nkeycloak     200\ngitea        200\nargocd       200\ngrafana      200\n' \
    > "${STATE_DIR}/route-codes-baseline.txt"
}

printf '#!/usr/bin/env bash\nexit 0\n' > "${TMP}/stub-recover.sh"
printf '#!/usr/bin/env bash\nexit 0\n' > "${TMP}/stub-sso.sh"
chmod +x "${TMP}/stub-recover.sh" "${TMP}/stub-sso.sh"

run_rollout() {
  PATH="${STUB_BIN}:${PATH}" "${BASH_BIN}" "${SCRIPT}" \
    --kubeconfig "${FAKE_KC}" \
    --poll-interval 0 \
    --poll-attempts 3 \
    --state-dir "${STATE_DIR}" \
    "$@"
}

pass() { printf '  PASS: %s\n' "$*"; }
fail() {
  if [[ -n "${CASE_DIR:-}" && -r "${CASE_DIR}/out" ]]; then
    echo "--- CASE OUTPUT (${CASE_DIR}/out) ---" >&2
    cat "${CASE_DIR}/out" >&2
    echo "--- END CASE OUTPUT ---" >&2
  fi
  printf '  FAIL: %s\n' "$*" >&2
  exit 1
}

# 1. KUBECONFIG must be explicit (never defaulted)
if env -u KUBECONFIG PATH="${STUB_BIN}:${PATH}" "${BASH_BIN}" "${SCRIPT}" preflight >"${TMP}/out" 2>&1; then
  fail "missing KUBECONFIG should exit non-zero"
fi
grep -q "never defaulted" "${TMP}/out" || fail "missing KUBECONFIG error message mismatch"
pass "missing KUBECONFIG rejected (never defaulted)"

# 2. --dry-run prints commands for all 9 subcommands without invoking kubectl/curl
new_case dryrun
for sub in preflight backup step1 verify-step1 step2 verify-step2 rollback-step2 rollback-step1 verify-renewal; do
  run_rollout --dry-run "${sub}" >"${CASE_DIR}/dry-${sub}.out" 2>&1 \
    || fail "--dry-run ${sub} exited non-zero"
  grep -q 'DRY-RUN:' "${CASE_DIR}/dry-${sub}.out" || fail "--dry-run ${sub} printed no DRY-RUN lines"
done
[[ ! -e "${STUB_STATE}/kubectl.log" ]] || fail "--dry-run invoked kubectl!"
[[ ! -e "${STUB_STATE}/curl.log" ]] || fail "--dry-run invoked curl!"
pass "--dry-run prints commands for all 9 subcommands with zero kubectl/curl calls"

# 3. Gate: ArgoCD revision never matches => step1 exits non-zero AND Step 1B / step2 NOT reached
new_case argocd_mismatch
printf 'fixed' > "${STUB_STATE}/app_rev_mode_narwhal-platform"
printf 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef' > "${STUB_STATE}/app_rev_narwhal-platform"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 should fail when narwhal-platform ArgoCD revision never matches"
fi
grep -q "did not converge to rev=" "${CASE_DIR}/out" || fail "missing ArgoCD revision timeout error"
# Confirm Step 1B file (apisix.yaml) was NEVER pushed to Gitea!
if git --git-dir="${GITEA_REMOTE_URL}" ls-tree -r --name-only main | grep -q 'apisix.yaml'; then
  fail "Step 1B apisix.yaml was pushed despite Step 1A ArgoCD revision gate failure!"
fi
pass "ArgoCD revision mismatch fails closed and blocks subsequent push"

# 4. Gate: Application/devtools/apisix never converges => verify-step1 exits non-zero (MINOR #6)
new_case apisix_app_timeout
printf 'follow_git' > "${STUB_STATE}/app_rev_mode_idp-apps"
printf 'OutOfSync' > "${STUB_STATE}/app_sync_apisix"
# Seed remote.git with a commit so rev matches
git clone -q "${GITEA_REMOTE_URL}" "${CASE_DIR}/seed"
(cd "${CASE_DIR}/seed" && git checkout -q -B main && touch x && git config user.email t@t && git config user.name t && git add x && git commit -q -m init && git push -q origin main)
SEED_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
if run_rollout verify-step1 --target-rev "${SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out" 2>&1; then
  fail "verify-step1 should fail when Application/apisix stays OutOfSync"
fi
grep -q "Application/devtools/apisix did not converge" "${CASE_DIR}/out" || fail "missing Application/apisix timeout error"
pass "Application/devtools/apisix loop timeout fails closed (exits non-zero)"

# 5. Gate: Deployment generation unchanged => fails closed
new_case gen_unchanged
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '7' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '7' > "${STUB_STATE}/apisix-etcd_obs_gen"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 should fail when apisix-etcd generation does not increase"
fi
grep -q "did not converge past generation 7" "${CASE_DIR}/out" || fail "missing generation gate error"
if git --git-dir="${GITEA_REMOTE_URL}" ls-tree -r --name-only main | grep -q 'apisix.yaml'; then
  fail "Step 1B pushed despite apisix-etcd generation unchanged!"
fi
pass "Deployment generation unchanged fails closed and blocks Step 1B"

# 6. Gate: mTLS probe passes WITHOUT client cert => fails closed (both etcdctl and apisix resty)
new_case mtls_nocert_pass
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '1' > "${STUB_STATE}/etcd_mtls_nocert_ok"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 should fail when etcd accepts HTTPS without client cert"
fi
grep -q "WITHOUT client cert) unexpectedly succeeded" "${CASE_DIR}/out" || fail "missing no-cert mTLS rejection error"
pass "mTLS probe passing without client cert (etcd) fails closed"

new_case mtls_nocert_apisix_pass
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/etcd_mtls_nocert_ok"
printf '1' > "${STUB_STATE}/apisix_mtls_nocert_ok"
git clone -q "${GITEA_REMOTE_URL}" "${CASE_DIR}/seed"
(cd "${CASE_DIR}/seed" && git checkout -q -B main && touch x && git config user.email t@t && git config user.name t && git add x && git commit -q -m init && git push -q origin main)
SEED_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
if run_rollout verify-step1 --target-rev "${SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out" 2>&1; then
  fail "verify-step1 should fail when apisix resty succeeds without client cert"
fi
grep -q "apisix WITHOUT client cert) unexpectedly succeeded" "${CASE_DIR}/out" || fail "missing apisix no-cert mTLS error"
pass "mTLS probe passing without client cert (apisix resty) fails closed"

# 7. Gate: rollback-step1 with APISIX still on https:// REFUSES and NEVER touches apisix-etcd!
new_case rollback_refuses_https
printf '["etcd","--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf 'http://apisix-etcd.platform-system.svc.cluster.local:2379' > "${STUB_STATE}/apisix_app_host"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
# Running pod STILL has https:// in /usr/local/apisix/conf/config.yaml!
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 should REFUSE when running APISIX config is still on https://"
fi
grep -q "refusing while APISIX is not on plain HTTP" "${CASE_DIR}/out" || fail "missing APISIX https refusal message"
if git --git-dir="${GITEA_REMOTE_URL}" ls-tree -r --name-only main | grep -q 'apisix-infra.yaml'; then
  fail "rollback-step1 pushed apisix-infra.yaml (removing HTTPS) while APISIX was still on https://!"
fi
pass "rollback-step1 refuses when running APISIX config still uses https://"

# 7b. Gate: rollback-step1 with APISIX config on http:// but functional HTTP read FAILS => REFUSES!
new_case rollback_refuses_http_read_fail
printf '["etcd","--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf 'http://apisix-etcd.platform-system.svc.cluster.local:2379' > "${STUB_STATE}/apisix_app_host"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTP_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/apisix_http_ok"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 should REFUSE when APISIX cannot functionally read etcd over http://"
fi
grep -q "probe_etcd_http (apisix) expected HTTP 200" "${CASE_DIR}/out" || fail "missing functional HTTP read error"
if git --git-dir="${GITEA_REMOTE_URL}" ls-tree -r --name-only main | grep -q 'apisix-infra.yaml'; then
  fail "rollback-step1 pushed apisix-infra.yaml despite APISIX HTTP read failure!"
fi
pass "rollback-step1 refuses when APISIX functional HTTP read fails"

# 8. Gate: resource missing then appearing => wait_resource_exists waits then proceeds (MINOR #5)
new_case resource_delayed_appear
printf '3' > "${STUB_STATE}/cert_missing_until_apisix-etcd-tls"
printf '2' > "${STUB_STATE}/cert_missing_until_apisix-etcd-client-tls"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
run_rollout step1 >"${CASE_DIR}/out" 2>&1 || { cat "${CASE_DIR}/out" >&2; fail "step1 should wait for delayed Certificates and succeed"; }
grep -q "resource exists platform-system/certificate/apisix-etcd-tls (attempt 3/3)" "${CASE_DIR}/out" \
  || fail "wait_resource_exists did not poll until attempt 3"
# Verify both Step 1A and Step 1B files landed in bare Gitea repo
git --git-dir="${GITEA_REMOTE_URL}" ls-tree -r --name-only main | grep -qx 'charts/narwhal-platform/templates/apisix-infra.yaml' \
  || fail "Step 1A apisix-infra.yaml missing from Gitea"
git --git-dir="${GITEA_REMOTE_URL}" ls-tree -r --name-only main | grep -qx 'charts/narwhal-apps/templates/apisix.yaml' \
  || fail "Step 1B apisix.yaml missing from Gitea"
pass "wait_resource_exists waits for missing-then-appearing Certificates and completes full step1"

# 8b. Resource never appears => fails before kubectl wait
new_case resource_never_appears
printf '99' > "${STUB_STATE}/cert_missing_until_apisix-etcd-tls"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 should fail if Certificate never appears"
fi
grep -q "timeout waiting for platform-system/certificate/apisix-etcd-tls to exist" "${CASE_DIR}/out" \
  || fail "missing wait_resource_exists timeout error"
pass "wait_resource_exists fails closed when resource never appears"

# 9. Backup: single-artifact verification (distroless no-cat + streamed size/sha match + mismatch fail)
new_case backup_distroless
printf '0' > "${STUB_STATE}/etcd_has_cat"
run_rollout backup >"${CASE_DIR}/out" 2>&1 || { cat "${CASE_DIR}/out" >&2; fail "distroless backup failed"; }
grep -q "PASS: in-PVC snapshot verified" "${CASE_DIR}/out" || fail "missing in-PVC snapshot status verification"
grep -q "lacks 'cat' (distroless image)" "${CASE_DIR}/out" || fail "missing distroless message"
pass "backup verifies single in-PVC snapshot cleanly on distroless etcd image"

new_case backup_stream_match_and_mismatch
printf '1' > "${STUB_STATE}/etcd_has_cat"
printf '1' > "${STUB_STATE}/etcd_has_sha256"
printf '0123456789abcdef' > "${STUB_STATE}/snap_bytes"
printf '16' > "${STUB_STATE}/snap_size"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${STUB_STATE}/snap_bytes" | awk '{print $1}' > "${STUB_STATE}/snap_remote_sha"
else
  shasum -a 256 "${STUB_STATE}/snap_bytes" | awk '{print $1}' > "${STUB_STATE}/snap_remote_sha"
fi
run_rollout backup >"${CASE_DIR}/out" 2>&1 || { cat "${CASE_DIR}/out" >&2; fail "streamed snapshot match failed"; }
grep -q "matched in-pod" "${CASE_DIR}/out" || fail "missing sha256 match confirmation"

# Corrupt remote sha256 => must fail closed
printf '0000000000000000000000000000000000000000000000000000000000000000' > "${STUB_STATE}/snap_remote_sha"
if run_rollout backup >"${CASE_DIR}/out" 2>&1; then
  fail "backup should fail on SHA-256 mismatch of same artifact"
fi
grep -q "SHA-256 mismatch" "${CASE_DIR}/out" || fail "missing SHA-256 mismatch error"

# Truncated size => must fail closed
printf '32' > "${STUB_STATE}/snap_size"
if run_rollout backup >"${CASE_DIR}/out" 2>&1; then
  fail "backup should fail on byte-size mismatch of same artifact"
fi
grep -q "byte-size mismatch" "${CASE_DIR}/out" || fail "missing byte-size mismatch error"
pass "backup single-artifact stream check passes on match and fails closed on size/SHA mismatch"

# 10. Happy-path step2 (HTTPS-only + HTTP fail + mTLS + restart + disposable route propagation)
new_case step2_happy
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '8' > "${STUB_STATE}/apisix_gen"
printf '9' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/etcd_http_ok"
printf '0' > "${STUB_STATE}/apisix_http_ok"
run_rollout step2 >"${CASE_DIR}/out" 2>&1 || { cat "${CASE_DIR}/out" >&2; fail "step2 happy path failed"; }
grep -q "PASS: disposable ApisixRoute propagated" "${CASE_DIR}/out" || fail "missing route propagation pass"
grep -q "PASS: disposable ApisixRoute deletion propagated" "${CASE_DIR}/out" || fail "missing route deletion pass"
grep -q "PASS: verify-step2 complete" "${CASE_DIR}/out" || fail "missing verify-step2 complete"
pass "step2 happy path verifies HTTPS-only, HTTP rejection, mTLS, restart, and disposable ApisixRoute propagation"

# 11. verify-renewal detects stale APISIX pod vs newer leaf cert
new_case renewal_stale
printf '2026-11-24T01:00:00Z' > "${STUB_STATE}/apisix_pod_start"
printf '2026-11-24T02:00:00Z' > "${STUB_STATE}/cert_notbefore_apisix-etcd-client-tls"
printf '2026-11-24T00:30:00Z' > "${STUB_STATE}/cert_notbefore_apisix-etcd-tls"
if run_rollout verify-renewal >"${CASE_DIR}/out" 2>&1; then
  fail "verify-renewal should fail when client cert notBefore > oldest apisix pod startTime"
fi
grep -q "RESTART REQUIRED" "${CASE_DIR}/out" || fail "missing RESTART REQUIRED diagnostic"
# Now make pod newer than both certs => passes
printf '2026-11-24T03:00:00Z' > "${STUB_STATE}/apisix_pod_start"
run_rollout verify-renewal >"${CASE_DIR}/out" 2>&1 || { cat "${CASE_DIR}/out" >&2; fail "verify-renewal fresh pod failed"; }
pass "verify-renewal fails closed on stale APISIX pod and passes when pod is newer than both leaves"

echo "PASS: test-apisix-etcd-tls-rollout.sh (all 11 offline gate suites passed)"
