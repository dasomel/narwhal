#!/usr/bin/env bash
# Offline behavioral gate tests for scripts/ops/apisix-etcd-tls-rollout.sh (invoked by R400).
# Runs from a clean checkout with zero network/cluster access, writing strictly under mktemp -d.
# Includes two mutation-style self-checks verifying the suite fails when wait_argocd_revision
# loses its 'return 1' or probe_etcd_mtls inverts its no-client-cert comparison.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROLLOUT_SCRIPT_UNDER_TEST:-${ROOT}/scripts/ops/apisix-etcd-tls-rollout.sh}"
BASH_BIN="/bin/bash"; [[ -x "${BASH_BIN}" ]] || BASH_BIN="bash"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

# Hermetic sandbox isolation: keep all temp files and git config strictly inside $TMP.
export TMPDIR="${TMP}"
mkdir -p "${TMP}/home"
export HOME="${TMP}/home"
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
export REPO_ROOT="${ROOT}"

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
    # Disposable ApisixRoute creation captures dynamic probe token from -f <file>
    if [[ "${kind}" == "-f" && -r "${name}" ]]; then
      tok="$(awk -F'"' '/X-Etcd-Mtls-Probe:/ {print $2; exit}' "${name}" || true)"
      [[ -n "${tok}" ]] && printf '%s' "${tok}" > "${ST}/probe_token"
    fi
    printf '1' > "${ST}/probe_route_active"
    if [[ "$(read_kv apply_fail_after_create "0")" == "1" ]]; then
      echo "Error: EOF reading response from apiserver after write" >&2
      exit 1
    fi
    exit 0 ;;
  delete)
    if [[ "${kind}" == "apisixroute" ]]; then
      if [[ "$(read_kv delete_fail "0")" == "1" ]]; then
        echo "error: timed out waiting for the condition on apisixroutes/${name}" >&2
        exit 1
      fi
      printf '0' > "${ST}/probe_route_active"
    fi
    exit 0 ;;
  rollout)
    if [[ "${kind}" == "restart" && "${name}" == "deployment/apisix" ]]; then
      g="$(read_kv apisix_gen 8)"
      g=$((g + 1))
      printf '%s' "${g}" > "${ST}/apisix_gen"
      printf '%s' "${g}" > "${ST}/apisix_poll_gen"
      printf '%s' "${g}" > "${ST}/apisix_obs_gen"
    fi
    exit 0 ;;
  wait)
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
      apisixroute)
        if [[ "$(read_kv probe_route_active "0")" == "1" ]]; then
          printf 'apisixroute.apisix.apache.org/%s\n' "${name}"
          exit 0
        fi
        echo "Error from server (NotFound): apisixroutes.apisix.apache.org \"${name}\" not found" >&2
        exit 1 ;;
      certificate)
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
        resolve_app_health() {
          local a="$1" cur_sha="" heal_after=""
          heal_after="$(read_kv "app_heal_after_sha_${a}" "")"
          if [[ -n "${heal_after}" && -n "${GITEA_REMOTE_URL:-}" ]]; then
            cur_sha="$(git ls-remote "${GITEA_REMOTE_URL}" refs/heads/main | awk '{print $1}')"
            if [[ "${cur_sha}" != "${heal_after}" ]]; then
              printf 'Healthy'
              return 0
            fi
          fi
          read_kv "app_health_${a}" "Healthy"
        }
        if [[ "${full_args}" == *"jsonpath={.status.sync.revision} {.status.sync.status} {.status.health.status}"* ]]; then
          rev_mode="$(read_kv "app_rev_mode_${name}" "follow_git")"
          if [[ "${rev_mode}" == "follow_git" && -n "${GITEA_REMOTE_URL:-}" ]]; then
            rev="$(git ls-remote "${GITEA_REMOTE_URL}" refs/heads/main | awk '{print $1}')"
          else
            rev="$(read_kv "app_rev_${name}" "0000000000000000000000000000000000000000")"
          fi
          sync="$(read_kv "app_sync_${name}" "Synced")"
          health="$(resolve_app_health "${name}")"
          printf '%s %s %s\n' "${rev}" "${sync}" "${health}"
        elif [[ "${full_args}" == *"jsonpath={.status.sync.revision}"* ]]; then
          prev_mode="$(read_kv "app_prev_rev_mode_${name}" "fixed")"
          if [[ "${prev_mode}" == "follow_git" && -n "${GITEA_REMOTE_URL:-}" ]]; then
            rev="$(git ls-remote "${GITEA_REMOTE_URL}" refs/heads/main | awk '{print $1}')"
          else
            rev="$(read_kv "app_prev_rev_${name}" "1111111111111111111111111111111111111111")"
          fi
          printf '%s\n' "${rev}"
        elif [[ "${full_args}" == *"valuesObject"* ]]; then
          sync="$(read_kv "app_sync_${name}" "Synced")"
          health="$(resolve_app_health "${name}")"
          host="$(read_kv "apisix_app_host" "https://apisix-etcd.platform-system.svc.cluster.local:2379")"
          printf '%s %s %s\n' "${sync}" "${health}" "${host}"
        elif [[ "${full_args}" == *"jsonpath={.status.sync.status} {.status.health.status}"* ]]; then
          printf '%s %s\n' "$(read_kv "app_sync_${name}" "Synced")" "$(resolve_app_health "${name}")"
        else
          printf 'application.argoproj.io/%s\n' "${name}"
        fi
        exit 0 ;;
      deploy|deployment)
        if [[ "${full_args}" == *"deployment\\.kubernetes\\.io/revision"* ]]; then
          [[ "${name}" == "apisix-etcd" ]] && printf '3' || printf '9'
        elif [[ "${full_args}" == *"jsonpath={.metadata.generation}"* && "${full_args}" != *"observedGeneration"* ]]; then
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
          if [[ "$(read_kv etcd_cmd_follow_git "0")" == "1" && -n "${GITEA_REMOTE_URL:-}" ]]; then
            live_listen="$(git --git-dir="${GITEA_REMOTE_URL}" show main:charts/narwhal-platform/templates/apisix-infra.yaml | awk -F'--listen-client-urls=' '/--listen-client-urls=/{print $2; exit}')"
            printf '["etcd","--listen-client-urls=%s","--client-cert-auth=true"]' "${live_listen}"
          else
            read_kv etcd_command '["etcd","--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379","--client-cert-auth=true"]'
          fi
        else
          printf 'deployment.apps/%s\n' "${name}"
        fi
        exit 0 ;;
      pod|pods)
        if [[ "${full_args}" == *"-l app=apisix-etcd"* ]]; then
          printf '{"items":[{"metadata":{"name":"apisix-etcd-stub-0","labels":{"pod-template-hash":"e1"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}\n'
        elif [[ "${full_args}" == *"-l app.kubernetes.io/name=apisix"* && "${full_args}" == *"-o json"* && "${full_args}" != *"jsonpath"* ]]; then
          st_time="$(read_kv apisix_pod_start "2026-11-24T01:00:00Z")"
          if [[ -r "${ST}/apisix_pods_json" ]]; then
            cat "${ST}/apisix_pods_json"
          else
            printf '{"items":[{"metadata":{"name":"apisix-stub-0","labels":{"pod-template-hash":"h2"}},"status":{"phase":"Running","startTime":"%s","conditions":[{"type":"Ready","status":"True"}]}}]}\n' "${st_time}"
          fi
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
      rs|replicaset|replicasets)
        if [[ "${full_args}" == *"-l app=apisix-etcd"* ]]; then
          printf '{"items":[{"metadata":{"name":"apisix-etcd-rs","labels":{"pod-template-hash":"e1"},"annotations":{"deployment.kubernetes.io/revision":"3"}}}]}\n'
        else
          printf '{"items":[{"metadata":{"name":"apisix-rs-old","labels":{"pod-template-hash":"h1"},"annotations":{"deployment.kubernetes.io/revision":"8"}}},{"metadata":{"name":"apisix-rs-new","labels":{"pod-template-hash":"h2"},"annotations":{"deployment.kubernetes.io/revision":"9"}}}]}\n'
        fi
        exit 0 ;;
      apisixupstream|apisixroute,apisixupstream,apisixtls)
        printf 'apiVersion: v1\nkind: List\nitems: []\n'
        exit 0 ;;
      *)
        exit 0 ;;
    esac ;;
  exec)
    pod="${ARGS[1]:-}"
    cmd="${full_args#* -- }"
    case "${cmd}" in
      etcdctl*"snapshot save"*)
        exit 0 ;;
      etcdctl*"snapshot status"*"--write-out=json"*)
        sz="$(read_kv snap_db_size "16")"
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
      "wc -c /var/etcd/data/pre-tls-backup.db")
        if [[ "$(read_kv etcd_has_wc "1")" == "1" ]]; then
          remote_sz="$(read_kv snap_remote_file_size "$(wc -c < "${ST}/snap_bytes" | tr -d '[:space:]')")"
          printf '%s /var/etcd/data/pre-tls-backup.db\n' "${remote_sz}"
          exit 0
        fi
        echo 'OCI runtime exec failed: exec: "wc": executable file not found in $PATH' >&2
        exit 126 ;;
      "stat -c %s /var/etcd/data/pre-tls-backup.db")
        if [[ "$(read_kv etcd_has_stat "0")" == "1" ]]; then
          remote_sz="$(read_kv snap_remote_file_size "$(wc -c < "${ST}/snap_bytes" | tr -d '[:space:]')")"
          printf '%s\n' "${remote_sz}"
          exit 0
        fi
        echo 'OCI runtime exec failed: exec: "stat": executable file not found in $PATH' >&2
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
    if [[ "$(cat "${ST}/probe_hold_for_signal" 2>/dev/null || echo 0)" == "1" ]]; then
      printf '1' > "${ST}/probe_ready_for_signal"
      # Return 404 while waiting for parent test to deliver SIGTERM
      printf 'HTTP/2 404\r\n\r\n{"error_msg":"waiting for signal"}\n'
      sleep 1
      exit 0
    fi
    token="$(cat "${ST}/probe_token" 2>/dev/null || echo "etcd-mtls-stub")"
    printf 'HTTP/2 200\r\nX-Etcd-Mtls-Probe: %s\r\n\r\n{"database":"ok"}\n' "${token}"
  else
    printf 'HTTP/2 404\r\n\r\n{"error_msg":"404 Route Not Found"}\n'
  fi
  exit 0
fi

# External route status code query (-w %{http_code})
if [[ "$*" == *"http_code"* ]]; then
  code="$(cat "${ST}/route_http_code" 2>/dev/null || echo "200")"
  rc="$(cat "${ST}/curl_exit_code" 2>/dev/null || echo "0")"
  printf '%s' "${code}"
  exit "${rc}"
fi
exit 0
EOF
chmod +x "${STUB_BIN}/curl"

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

# Self-contained pre-TLS fixtures (zero dependency on branch git history, survive squash-merge).
# Include unrelated main sentinels to prove hunk-patching preserves concurrent/later main edits.
FIXTURE_DIR="${TMP}/fixtures"
mkdir -p "${FIXTURE_DIR}"
cat > "${FIXTURE_DIR}/pre-infra.yaml" <<'YAML'
---
# UNRELATED-MAIN-CHANGE: keep-me-infra
apiVersion: apps/v1
kind: Deployment
metadata:
  name: apisix-etcd
  namespace: platform-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: apisix-etcd
  template:
    metadata:
      labels:
        app: apisix-etcd
    spec:
      containers:
        - name: etcd
          image: registry.k8s.io/etcd:3.5.31-0
          command:
            - etcd
            - --data-dir=/var/etcd/data
            - --listen-client-urls=http://0.0.0.0:2379
            - --advertise-client-urls=http://apisix-etcd.platform-system.svc.cluster.local:2379
            - --listen-peer-urls=http://0.0.0.0:2380
            - --initial-advertise-peer-urls=http://apisix-etcd.platform-system.svc.cluster.local:2380
            - --initial-cluster=default=http://apisix-etcd.platform-system.svc.cluster.local:2380
            - --initial-cluster-state=new
            - --auto-compaction-mode=revision
          volumeMounts:
            - name: data
              mountPath: /var/etcd/data
          readinessProbe:
            exec:
              command: ["etcdctl", "endpoint", "health"]
            initialDelaySeconds: 10
            periodSeconds: 5
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: apisix-etcd-data
---
apiVersion: v1
kind: Service
metadata:
  name: apisix-etcd
  namespace: platform-system
spec:
  ports:
    - name: client
      port: 2379
YAML

cat > "${FIXTURE_DIR}/pre-apisix.yaml" <<'YAML'
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: apisix
  namespace: devtools
spec:
  # UNRELATED-MAIN-CHANGE: keep-me-apisix
  source:
    helm:
      valuesObject:
        extraVolumes:
          - name: narwhal-root-ca
            secret:
              secretName: narwhal-root-ca-secret
              optional: true
        extraVolumeMounts:
          - name: narwhal-root-ca
            mountPath: /usr/local/apisix/conf/cert/narwhal
            readOnly: true
        apisix:
          fullCustomConfig:
            enabled: true
            config:
              apisix:
                ssl:
                  ssl_trusted_certificate: "/usr/local/apisix/conf/cert/narwhal/tls.crt"
              deployment:
                etcd:
                  host:
                    - "http://apisix-etcd.platform-system.svc.cluster.local:2379"
                  prefix: "/apisix"
                  timeout: 30
        externalEtcd:
          user: ""  # disable etcd auth
          host:
            - "http://apisix-etcd.platform-system.svc.cluster.local:2379"
YAML

CERT_SOURCE_FILE="${ROOT}/gitops/charts/narwhal-platform/templates/apisix-infra.yaml"
PATCH_HELPER_FILE="${ROOT}/scripts/ops/lib/apisix-etcd-tls-patch.py"
python3 "${PATCH_HELPER_FILE}" infra-step1 --input "${FIXTURE_DIR}/pre-infra.yaml" --cert-source "${CERT_SOURCE_FILE}" --output "${FIXTURE_DIR}/s1-infra.yaml"
python3 "${PATCH_HELPER_FILE}" infra-step2 --input "${FIXTURE_DIR}/s1-infra.yaml" --output "${FIXTURE_DIR}/s2-infra.yaml"
python3 "${PATCH_HELPER_FILE}" apisix-step1 --input "${FIXTURE_DIR}/pre-apisix.yaml" --output "${FIXTURE_DIR}/s1-apisix.yaml"

PRE_INFRA_BLOB="$(git hash-object "${FIXTURE_DIR}/pre-infra.yaml")"
PRE_APISIX_BLOB="$(git hash-object "${FIXTURE_DIR}/pre-apisix.yaml")"
S1_INFRA_BLOB="$(git hash-object "${FIXTURE_DIR}/s1-infra.yaml")"
S1_APISIX_BLOB="$(git hash-object "${FIXTURE_DIR}/s1-apisix.yaml")"
S2_INFRA_BLOB="$(git hash-object "${FIXTURE_DIR}/s2-infra.yaml")"
CERT_SRC_BLOB="$(git hash-object "${CERT_SOURCE_FILE}")"

file_mode_octal() {
  local path="$1" mode=""
  if mode="$(stat -f '%Lp' "${path}" 2>/dev/null)" && [[ "${mode}" =~ ^[0-7]{3,4}$ ]]; then
    printf '%s\n' "${mode}"
    return 0
  fi
  stat -c '%a' "${path}"
}

gitea_commit_files() {
  local remote="$1" infra_src="$2" apisix_src="$3" msg="${4:-seed}"
  local work
  work="$(mktemp -d)"
  git clone -q "${remote}" "${work}/repo" 2>/dev/null
  (
    cd "${work}/repo"
    git checkout -q -B main
    git config user.email t@t
    git config user.name t
    mkdir -p charts/narwhal-platform/templates charts/narwhal-apps/templates
    [[ -n "${infra_src}" ]] && cp "${infra_src}" charts/narwhal-platform/templates/apisix-infra.yaml
    [[ -n "${apisix_src}" ]] && cp "${apisix_src}" charts/narwhal-apps/templates/apisix.yaml
    git add -A
    if ! git diff --cached --quiet; then
      git commit -q -m "${msg}"
      git push -q origin main
    fi
  )
  rm -rf "${work}"
}

BASE_REMOTE_TEMPLATE="${TMP}/base-remote.git"
git init --bare -q --initial-branch=main "${BASE_REMOTE_TEMPLATE}"
gitea_commit_files "${BASE_REMOTE_TEMPLATE}" "${FIXTURE_DIR}/pre-infra.yaml" "${FIXTURE_DIR}/pre-apisix.yaml" "seed pre-TLS main"
BASE_GITEA_SEED_SHA="$(git --git-dir="${BASE_REMOTE_TEMPLATE}" rev-parse main)"

new_case() {
  local name="$1"
  CASE_DIR="${TMP}/case-${name}"
  mkdir -p "${CASE_DIR}/state" "${CASE_DIR}/rollout-state"
  chmod 0700 "${CASE_DIR}/rollout-state"
  cp -R "${BASE_REMOTE_TEMPLATE}" "${CASE_DIR}/remote.git"
  GITEA_SEED_SHA="${BASE_GITEA_SEED_SHA}"
  export STUB_STATE="${CASE_DIR}/state"
  export GITEA_REMOTE_URL="${CASE_DIR}/remote.git"
  export STATE_DIR="${CASE_DIR}/rollout-state"
  export RECOVER_SCRIPT="${TMP}/stub-recover.sh"
  export SSO_SCRIPT="${TMP}/stub-sso.sh"
  printf 'portal       200\nkeycloak     200\ngitea        200\nargocd       200\ngrafana      200\n' \
    > "${STATE_DIR}/route-codes-baseline.txt"
}

seed_step1_preconditions() {
  local now
  now="$(date +%s)"
  mkdir -p "${STATE_DIR}/snapshots"
  chmod 0700 "${STATE_DIR}/snapshots"
  cp "${FIXTURE_DIR}/pre-infra.yaml" "${STATE_DIR}/snapshots/pre-tls.apisix-infra.yaml"
  cp "${FIXTURE_DIR}/pre-apisix.yaml" "${STATE_DIR}/snapshots/pre-tls.apisix.yaml"
  chmod 0600 "${STATE_DIR}/snapshots/pre-tls.apisix-infra.yaml" "${STATE_DIR}/snapshots/pre-tls.apisix.yaml"
  cat > "${STATE_DIR}/state.env" <<EOF
CERT_SOURCE_PATH=${CERT_SOURCE_FILE}
CERT_SOURCE_BLOB=${CERT_SRC_BLOB}
PRE_TLS_GITEA_REV=${GITEA_SEED_SHA}
PRE_TLS_INFRA_FILE=${STATE_DIR}/snapshots/pre-tls.apisix-infra.yaml
PRE_TLS_INFRA_BLOB=${PRE_INFRA_BLOB}
PRE_TLS_APISIX_FILE=${STATE_DIR}/snapshots/pre-tls.apisix.yaml
PRE_TLS_APISIX_BLOB=${PRE_APISIX_BLOB}
PREFLIGHT_OK=1
PREFLIGHT_AT=${now}
BASELINE_FILE=${STATE_DIR}/route-codes-baseline.txt
BACKUP_OK=1
BACKUP_AT=${now}
BACKUP_SNAPSHOT_IN_POD=/var/etcd/data/pre-tls-backup.db
EOF
  chmod 0600 "${STATE_DIR}/state.env"
}

seed_step2_preconditions() {
  seed_step1_preconditions
  gitea_commit_files "${GITEA_REMOTE_URL}" "${FIXTURE_DIR}/s1-infra.yaml" "${FIXTURE_DIR}/s1-apisix.yaml" "seed step1 state"
  GITEA_SEED_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
  cp "${FIXTURE_DIR}/s1-infra.yaml" "${STATE_DIR}/snapshots/step1a.apisix-infra.yaml"
  cp "${FIXTURE_DIR}/s1-apisix.yaml" "${STATE_DIR}/snapshots/step1b.apisix.yaml"
  chmod 0600 "${STATE_DIR}/snapshots/step1a.apisix-infra.yaml" "${STATE_DIR}/snapshots/step1b.apisix.yaml"
  local now
  now="$(date +%s)"
  cat >> "${STATE_DIR}/state.env" <<EOF
STEP1A_INFRA_FILE=${STATE_DIR}/snapshots/step1a.apisix-infra.yaml
STEP1A_INFRA_BLOB=${S1_INFRA_BLOB}
STEP1B_APISIX_FILE=${STATE_DIR}/snapshots/step1b.apisix.yaml
STEP1B_APISIX_BLOB=${S1_APISIX_BLOB}
VERIFY_STEP1_OK=1
VERIFY_STEP1_REV=${GITEA_SEED_SHA}
VERIFY_STEP1_AT=${now}
EOF
  chmod 0600 "${STATE_DIR}/state.env"
}

seed_step2_complete_state() {
  seed_step2_preconditions
  gitea_commit_files "${GITEA_REMOTE_URL}" "${FIXTURE_DIR}/s2-infra.yaml" "" "seed step2 state"
  GITEA_SEED_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
  cp "${FIXTURE_DIR}/s2-infra.yaml" "${STATE_DIR}/snapshots/step2.apisix-infra.yaml"
  chmod 0600 "${STATE_DIR}/snapshots/step2.apisix-infra.yaml"
  cat >> "${STATE_DIR}/state.env" <<EOF
STEP2_INFRA_FILE=${STATE_DIR}/snapshots/step2.apisix-infra.yaml
STEP2_INFRA_BLOB=${S2_INFRA_BLOB}
EOF
  chmod 0600 "${STATE_DIR}/state.env"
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

# 2. --dry-run prints commands for run (step1/step2/all) + all 9 subcommands without invoking kubectl/curl
new_case dryrun
for phase in step1 step2 all; do
  run_rollout --dry-run run "${phase}" >"${CASE_DIR}/dry-run-${phase}.out" 2>&1 \
    || fail "--dry-run run ${phase} exited non-zero"
  grep -q 'DRY-RUN:' "${CASE_DIR}/dry-run-${phase}.out" || fail "--dry-run run ${phase} printed no DRY-RUN lines"
done
for sub in preflight backup step1 verify-step1 step2 verify-step2 rollback-step2 rollback-step1 verify-renewal; do
  run_rollout --dry-run "${sub}" >"${CASE_DIR}/dry-${sub}.out" 2>&1 \
    || fail "--dry-run ${sub} exited non-zero"
  grep -q 'DRY-RUN:' "${CASE_DIR}/dry-${sub}.out" || fail "--dry-run ${sub} printed no DRY-RUN lines"
done
[[ ! -e "${STUB_STATE}/kubectl.log" ]] || fail "--dry-run invoked kubectl!"
[[ ! -e "${STUB_STATE}/curl.log" ]] || fail "--dry-run invoked curl!"
pass "--dry-run prints commands for run (step1/step2/all) and all 9 subcommands with zero kubectl/curl calls"

# 3. Finding 1 (MAJOR :625): curl exiting 7 printing 000 must NEVER become 000000; preflight refuses & comparison fails
new_case curl_fail_000
rm -f "${STATE_DIR}/route-codes-baseline.txt"
printf '000' > "${STUB_STATE}/route_http_code"
printf '7' > "${STUB_STATE}/curl_exit_code"
if run_rollout preflight >"${CASE_DIR}/out" 2>&1; then
  fail "preflight must fail when curl exits 7 printing 000"
fi
grep -q "ingress not healthy before change" "${CASE_DIR}/out" || fail "missing 'ingress not healthy before change' error"
[[ ! -e "${STATE_DIR}/route-codes-baseline.txt" ]] || fail "preflight wrote baseline file despite failed curl probe!"
# Also verify comparison fails if baseline was forged with 000000 or 000 even when outage persists
printf 'portal       000000\nkeycloak     000000\ngitea        000000\nargocd       000000\ngrafana      000000\n' \
  > "${STATE_DIR}/route-codes-baseline.txt"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
git clone -q "${GITEA_REMOTE_URL}" "${CASE_DIR}/seed"
(cd "${CASE_DIR}/seed" && git checkout -q -B main && touch x && git config user.email t@t && git config user.name t && git add x && git commit -q -m init && git push -q origin main)
SEED_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
if run_rollout verify-step1 --target-rev "${SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out" 2>&1; then
  fail "probe_routes must reject forged 000000 baseline"
fi
grep -q "failed/unhealthy entry" "${CASE_DIR}/out" || fail "missing forged baseline rejection error"
# Valid baseline + live curl exiting 7 printing 000 => comparison must fail
printf 'portal       200\nkeycloak     200\ngitea        200\nargocd       200\ngrafana      200\n' \
  > "${STATE_DIR}/route-codes-baseline.txt"
if run_rollout verify-step1 --target-rev "${SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out" 2>&1; then
  fail "probe_routes must fail when live curl exits 7 printing 000"
fi
grep -q "external route probe failed" "${CASE_DIR}/out" || fail "missing live route probe failure error"
pass "curl exiting 7 printing 000 fails closed in preflight baseline and route comparison (never 000000)"

# 4. Finding 2 (MAJOR sequencing): run step1 halts on preflight failure; stateful preconditions enforced; run step1 + run step2 end-to-end
new_case run_sequencing_halt
rm -f "${STATE_DIR}/route-codes-baseline.txt"
printf '000' > "${STUB_STATE}/route_http_code"
printf '7' > "${STUB_STATE}/curl_exit_code"
if run_rollout run step1 >"${CASE_DIR}/out" 2>&1; then
  fail "run step1 must abort when preflight fails"
fi
if grep -q "snapshot save" "${STUB_STATE}/kubectl.log" 2>/dev/null; then
  fail "run step1 ran backup after preflight failed!"
fi
if [[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" != "${GITEA_SEED_SHA}" ]]; then
  fail "run step1 pushed to Gitea after preflight failed!"
fi
pass "run step1 stops immediately inside script on preflight failure (backup/step1 never run)"

new_case preconditions_enforced
# step1 without preflight+backup state => refused
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 must refuse without fresh preflight + backup in state dir"
fi
grep -q "step1 precondition failed" "${CASE_DIR}/out" || fail "missing step1 precondition failure message"
# step1 with stale preflight => refused
printf 'PREFLIGHT_OK=1\nPREFLIGHT_AT=100\nBACKUP_OK=1\nBACKUP_AT=100\n' > "${STATE_DIR}/state.env"
chmod 0600 "${STATE_DIR}/state.env"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 must refuse with stale preflight timestamp"
fi
grep -q "fresh preflight baseline not recorded" "${CASE_DIR}/out" || fail "missing stale preflight rejection"
# step1 with fresh preflight + recorded snapshots but no backup => refused
seed_step1_preconditions
grep -v '^BACKUP_' "${STATE_DIR}/state.env" > "${STATE_DIR}/state.env.tmp"
mv "${STATE_DIR}/state.env.tmp" "${STATE_DIR}/state.env"
chmod 0600 "${STATE_DIR}/state.env"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 must refuse without backup recorded in state dir"
fi
grep -q "verified backup not recorded" "${CASE_DIR}/out" || fail "missing backup precondition rejection"
# step2 without verify-step1 passed => refused
seed_step1_preconditions
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
if run_rollout step2 >"${CASE_DIR}/out" 2>&1; then
  fail "step2 must refuse unless verify-step1 passed in state dir"
fi
grep -q "verify-step1 has not passed" "${CASE_DIR}/out" || fail "missing step2 precondition rejection"
pass "stateful preconditions refuse step1 (missing/stale preflight or missing backup) and step2 (missing verify-step1)"

new_case run_step1_and_step2_e2e
rm -f "${STATE_DIR}/route-codes-baseline.txt"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
run_rollout run step1 >"${CASE_DIR}/out" 2>&1 || fail "run step1 end-to-end failed"
grep -q "PASS: verify-step1 complete" "${CASE_DIR}/out" || fail "run step1 did not complete verify-step1"
# Prove hunk-patching preserved unrelated main changes in BOTH files after Step 1
git --git-dir="${GITEA_REMOTE_URL}" show main:charts/narwhal-platform/templates/apisix-infra.yaml | grep -q "UNRELATED-MAIN-CHANGE: keep-me-infra" \
  || fail "Step 1A clobbered unrelated main change in apisix-infra.yaml!"
git --git-dir="${GITEA_REMOTE_URL}" show main:charts/narwhal-apps/templates/apisix.yaml | grep -q "UNRELATED-MAIN-CHANGE: keep-me-apisix" \
  || fail "Step 1B clobbered unrelated main change in apisix.yaml!"
# Now simulate Step 2 cluster state and execute run step2 (verify-step1 -> step2 -> verify-step2)
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf '8' > "${STUB_STATE}/apisix-etcd_gen"
printf '9' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '0' > "${STUB_STATE}/etcd_http_ok"
printf '0' > "${STUB_STATE}/apisix_http_ok"
# Reset checksum call counter so verify-step1 sees before->after mismatch against recorded prev_checksum
rm -f "${STUB_STATE}/cs_calls"
printf '2222' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
run_rollout run step2 >"${CASE_DIR}/out" 2>&1 || fail "run step2 end-to-end failed"
grep -q "PASS: verify-step2 complete" "${CASE_DIR}/out" || fail "run step2 did not complete verify-step2"
git --git-dir="${GITEA_REMOTE_URL}" show main:charts/narwhal-platform/templates/apisix-infra.yaml | grep -q "UNRELATED-MAIN-CHANGE: keep-me-infra" \
  || fail "Step 2 clobbered unrelated main change in apisix-infra.yaml!"
for key in CERT_SOURCE_BLOB PRE_TLS_INFRA_BLOB PRE_TLS_APISIX_BLOB STEP1A_INFRA_BLOB STEP1B_APISIX_BLOB STEP2_INFRA_BLOB; do
  grep -Eq "^${key}=[0-9a-f]{40}$" "${STATE_DIR}/state.env" || fail "state.env missing 40-hex ${key}"
done
pass "run step1 and run step2 succeed end-to-end, record all blob hashes in state.env, and preserve unrelated main edits"

# 5. Finding 3 (MAJOR :1067): Step 1A pushed & synced, script fails/killed -> re-run converges and completes Step 1B!
new_case step1a_resume_after_kill
seed_step1_preconditions
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
# Fail Step 1A AFTER push + ArgoCD sync + rollout (gen 7->8) via transient mTLS gate failure
printf '1' > "${STUB_STATE}/etcd_mtls_nocert_ok"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "first step1 run should fail at Step 1A mTLS gate"
fi
# Confirm Step 1A pushed apisix-infra.yaml (blob == S1_INFRA_BLOB), did NOT push Step 1B apisix.yaml (blob still PRE_APISIX_BLOB)
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-platform/templates/apisix-infra.yaml)" == "${S1_INFRA_BLOB}" ]] \
  || fail "Step 1A did not push dual-stack apisix-infra.yaml"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-apps/templates/apisix.yaml)" == "${PRE_APISIX_BLOB}" ]] \
  || fail "Step 1B apisix.yaml should not have been modified before resume"
STEP1A_COMMIT="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
# Now cluster ALREADY has narwhal-platform synced to STEP1A_COMMIT AND apisix-etcd ALREADY at generation 8!
printf 'follow_git' > "${STUB_STATE}/app_prev_rev_mode_narwhal-platform"
printf '8' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '0' > "${STUB_STATE}/etcd_mtls_nocert_ok"
# Re-run `run step1` (must resume, NOT die on unchanged SHA or demand gen > 8, and complete Step 1B!)
run_rollout run step1 >"${CASE_DIR}/out" 2>&1 || fail "re-run after Step 1A sync failed instead of converging to Step 1B"
grep -q "Step 1A already pushed (rev=${STEP1A_COMMIT})" "${CASE_DIR}/out" || fail "re-run did not skip already-pushed Step 1A"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-apps/templates/apisix.yaml)" == "${S1_APISIX_BLOB}" ]] \
  || fail "re-run did not complete Step 1B push of apisix.yaml"
grep -q "PASS: verify-step1 complete" "${CASE_DIR}/out" || fail "re-run did not complete verify-step1"
pass "resumability: after Step 1A push+sync failure/kill, re-run skips re-push, checks recorded baseline (gen>7), and completes Step 1B"

# 6. Finding 4 (MAJOR :1005) & Finding 7 (MINOR :1008): backup permissions (umask 077, 0700 dir, 0600 file, TLS key notice) & etcd v3.5 32-byte trailer
new_case backup_distroless
printf '0' > "${STUB_STATE}/etcd_has_cat"
run_rollout backup >"${CASE_DIR}/out" 2>&1 || fail "distroless backup failed"
grep -q "PASS: in-PVC snapshot verified" "${CASE_DIR}/out" || fail "missing in-PVC snapshot status verification"
grep -q "lacks 'cat'" "${CASE_DIR}/out" || fail "missing distroless message"
grep -q "SECURITY NOTICE:.*wildcard TLS private key" "${CASE_DIR}/out" || fail "missing wildcard TLS private key notice (distroless)"
pass "backup verifies single in-PVC snapshot on distroless etcd image and prints wildcard TLS private key notice"

new_case backup_v35_trailer_and_perms
# Realistic etcd v3.5 snapshot: DB totalSize=16 + 32-byte SHA-256 trailer = 48 bytes total on disk!
printf '1' > "${STUB_STATE}/etcd_has_cat"
printf '1' > "${STUB_STATE}/etcd_has_wc"
printf '1' > "${STUB_STATE}/etcd_has_sha256"
printf '16' > "${STUB_STATE}/snap_db_size"
python3 - "${STUB_STATE}/snap_bytes" <<'PY'
import hashlib, pathlib, sys
db = b"0123456789abcdef"
trailer = hashlib.sha256(db).digest()
assert len(db) == 16 and len(trailer) == 32
pathlib.Path(sys.argv[1]).write_bytes(db + trailer)
PY
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${STUB_STATE}/snap_bytes" | awk '{print $1}' > "${STUB_STATE}/snap_remote_sha"
else
  shasum -a 256 "${STUB_STATE}/snap_bytes" | awk '{print $1}' > "${STUB_STATE}/snap_remote_sha"
fi
# Deliberately invoke with loose caller umask 022 to prove script enforces umask 077 + 0700 dir + 0600 file!
rm -rf "${STATE_DIR}"
(umask 022 && run_rollout backup) >"${CASE_DIR}/out" 2>&1 || fail "backup failed on valid etcd v3.5 snapshot (totalSize+32 bytes)"
grep -q "matched in-pod" "${CASE_DIR}/out" || fail "missing sha256 match confirmation"
grep -q "SECURITY NOTICE:.*wildcard TLS private key" "${CASE_DIR}/out" || fail "missing wildcard TLS private key security notice"
dir_mode="$(file_mode_octal "${STATE_DIR}")"
snap_mode="$(file_mode_octal "${STATE_DIR}/apisix-etcd-pre-tls-backup.db")"
state_mode="$(file_mode_octal "${STATE_DIR}/state.env")"
[[ "${dir_mode}" == "700" || "${dir_mode}" == "0700" ]] || fail "state dir mode was ${dir_mode}, expected 0700"
[[ "${snap_mode}" == "600" || "${snap_mode}" == "0600" ]] || fail "local snapshot mode was ${snap_mode}, expected 0600"
[[ "${state_mode}" == "600" || "${state_mode}" == "0600" ]] || fail "state.env mode was ${state_mode}, expected 0600"

# Without in-pod sha256sum, byte-length match (48 == 48) still passes cleanly
printf '0' > "${STUB_STATE}/etcd_has_sha256"
run_rollout backup >"${CASE_DIR}/out" 2>&1 || fail "backup failed when sha256sum absent but file byte length matched"
grep -q "in-pod sha256sum unavailable" "${CASE_DIR}/out" || fail "missing sha256sum-unavailable note"

# Corrupt remote sha256 => must fail closed and delete local snapshot
printf '1' > "${STUB_STATE}/etcd_has_sha256"
printf '0000000000000000000000000000000000000000000000000000000000000000' > "${STUB_STATE}/snap_remote_sha"
if run_rollout backup >"${CASE_DIR}/out" 2>&1; then
  fail "backup should fail on SHA-256 mismatch of same artifact"
fi
grep -q "SHA-256 mismatch" "${CASE_DIR}/out" || fail "missing SHA-256 mismatch error"
[[ ! -e "${STATE_DIR}/apisix-etcd-pre-tls-backup.db" ]] || fail "corrupt local snapshot was not removed"

# Truncated local copy (in-pod file is 48 bytes, local receives only 16 bytes) => must fail closed
printf '0123456789abcdef' > "${STUB_STATE}/snap_bytes"
printf '48' > "${STUB_STATE}/snap_remote_file_size"
if run_rollout backup >"${CASE_DIR}/out" 2>&1; then
  fail "backup should fail when streamed local file is truncated vs in-pod file byte length"
fi
grep -q "byte-length mismatch" "${CASE_DIR}/out" || fail "missing byte-length mismatch error"
pass "backup enforces umask 077 (0700 dir / 0600 snapshot & state) + TLS key notice and verifies etcd v3.5 totalSize+32 format"

# 7. Finding 5 (MINOR :717) & Finding 6 (MINOR :736): disposable ApisixRoute trap cleanup (apply-fail + SIGTERM) & explicit --timeout on every delete/wait
new_case route_trap_apply_fail
seed_step2_preconditions
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '8' > "${STUB_STATE}/apisix_gen"
printf '9' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/etcd_http_ok"
printf '0' > "${STUB_STATE}/apisix_http_ok"
printf '1' > "${STUB_STATE}/apply_fail_after_create"
if run_rollout step2 >"${CASE_DIR}/out" 2>&1; then
  fail "step2 should fail when kubectl apply errors after creating ApisixRoute"
fi
[[ "$(cat "${STUB_STATE}/probe_route_active")" == "0" ]] || fail "disposable ApisixRoute was left behind after post-create apply failure!"
grep -Eq "delete apisixroute etcd-mtls-trial-probe .*--timeout=" "${STUB_STATE}/kubectl.log" \
  || fail "trap cleanup did not run bounded kubectl delete with --timeout="
pass "disposable ApisixRoute trap (registered before apply) cleans up route idempotently when apply fails after server write"

new_case route_trap_sigterm
seed_step2_preconditions
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '8' > "${STUB_STATE}/apisix_gen"
printf '9' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/etcd_http_ok"
printf '0' > "${STUB_STATE}/apisix_http_ok"
printf '1' > "${STUB_STATE}/probe_hold_for_signal"
PATH="${STUB_BIN}:${PATH}" "${BASH_BIN}" "${SCRIPT}" \
  --kubeconfig "${FAKE_KC}" \
  --poll-interval 1 \
  --poll-attempts 10 \
  --state-dir "${STATE_DIR}" \
  step2 >"${CASE_DIR}/out" 2>&1 &
sig_pid=$!
waited=0
while [[ ! -f "${STUB_STATE}/probe_ready_for_signal" && ${waited} -lt 50 ]]; do
  sleep 0.1
  waited=$((waited + 1))
done
[[ -f "${STUB_STATE}/probe_ready_for_signal" ]] || { kill "${sig_pid}" 2>/dev/null || true; fail "step2 did not reach probe poll before SIGTERM"; }
kill -TERM "${sig_pid}" 2>/dev/null || true
wait "${sig_pid}" 2>/dev/null || true
[[ "$(cat "${STUB_STATE}/probe_route_active")" == "0" ]] || fail "disposable ApisixRoute leaked after SIGTERM!"
grep -Eq "delete apisixroute etcd-mtls-trial-probe .*--timeout=" "${STUB_STATE}/kubectl.log" \
  || fail "SIGTERM trap did not delete disposable ApisixRoute with --timeout="
pass "disposable ApisixRoute TERM trap cleans up route on mid-probe SIGTERM"

new_case delete_timeout_fail
seed_step2_preconditions
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '8' > "${STUB_STATE}/apisix_gen"
printf '9' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/etcd_http_ok"
printf '0' > "${STUB_STATE}/apisix_http_ok"
printf '1' > "${STUB_STATE}/delete_fail"
if run_rollout step2 >"${CASE_DIR}/out" 2>&1; then
  fail "step2 must fail closed when bounded kubectl delete times out"
fi
grep -Eq "delete apisixroute etcd-mtls-trial-probe .*--wait=true --timeout=" "${STUB_STATE}/kubectl.log" \
  || fail "kubectl delete missing explicit --wait=true --timeout="
pass "kubectl delete --wait=true passes explicit --timeout and fails closed on timeout"

# 8. Gate: ArgoCD revision never matches => step1 exits non-zero AND Step 1B NOT reached
new_case argocd_mismatch
seed_step1_preconditions
printf 'fixed' > "${STUB_STATE}/app_rev_mode_narwhal-platform"
printf 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef' > "${STUB_STATE}/app_rev_narwhal-platform"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 should fail when narwhal-platform ArgoCD revision never matches"
fi
grep -q "did not converge to rev=" "${CASE_DIR}/out" || fail "missing ArgoCD revision timeout error"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-apps/templates/apisix.yaml)" == "${PRE_APISIX_BLOB}" ]] \
  || fail "Step 1B apisix.yaml was pushed despite Step 1A ArgoCD revision gate failure!"
pass "ArgoCD revision mismatch fails closed and blocks subsequent push"

# 9. Gate: Application/devtools/apisix never converges => verify-step1 exits non-zero
new_case apisix_app_timeout
printf 'follow_git' > "${STUB_STATE}/app_rev_mode_idp-apps"
printf 'OutOfSync' > "${STUB_STATE}/app_sync_apisix"
if run_rollout verify-step1 --target-rev "${GITEA_SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out" 2>&1; then
  fail "verify-step1 should fail when Application/apisix stays OutOfSync"
fi
grep -q "Application/devtools/apisix did not converge" "${CASE_DIR}/out" || fail "missing Application/apisix timeout error"
pass "Application/devtools/apisix loop timeout fails closed (exits non-zero)"

# 10. Gate: Deployment generation unchanged after fresh push => fails closed
new_case gen_unchanged
seed_step1_preconditions
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '7' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '7' > "${STUB_STATE}/apisix-etcd_obs_gen"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 should fail when apisix-etcd generation does not increase"
fi
grep -q "did not converge past generation 7" "${CASE_DIR}/out" || fail "missing generation gate error"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-apps/templates/apisix.yaml)" == "${PRE_APISIX_BLOB}" ]] \
  || fail "Step 1B pushed despite apisix-etcd generation unchanged!"
pass "Deployment generation unchanged fails closed and blocks Step 1B"

# 11. Gate: mTLS probe passes WITHOUT client cert => fails closed (both etcdctl and apisix resty)
new_case mtls_nocert_pass
seed_step1_preconditions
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
if run_rollout verify-step1 --target-rev "${GITEA_SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out" 2>&1; then
  fail "verify-step1 should fail when apisix resty succeeds without client cert"
fi
grep -q "apisix WITHOUT client cert) unexpectedly succeeded" "${CASE_DIR}/out" || fail "missing apisix no-cert mTLS error"
pass "mTLS probe passing without client cert (apisix resty) fails closed"

# 12. Gate: rollback-step1 refuses when APISIX still on https:// or functional HTTP read fails
new_case rollback_refuses_https
seed_step2_preconditions
printf '["etcd","--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf 'http://apisix-etcd.platform-system.svc.cluster.local:2379' > "${STUB_STATE}/apisix_app_host"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 should REFUSE when running APISIX config is still on https://"
fi
grep -q "refusing while APISIX is not on plain HTTP" "${CASE_DIR}/out" || fail "missing APISIX https refusal message"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-platform/templates/apisix-infra.yaml)" == "${S1_INFRA_BLOB}" ]] \
  || fail "rollback-step1 pushed apisix-infra.yaml (removing HTTPS) while APISIX was still on https://!"
pass "rollback-step1 refuses when running APISIX config still uses https://"

new_case rollback_refuses_http_read_fail
seed_step2_preconditions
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
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-platform/templates/apisix-infra.yaml)" == "${S1_INFRA_BLOB}" ]] \
  || fail "rollback-step1 pushed apisix-infra.yaml despite APISIX HTTP read failure!"
pass "rollback-step1 refuses when APISIX functional HTTP read fails"

# 13. Gate: resource missing then appearing => wait_resource_exists waits then proceeds; every wait has --timeout=
new_case resource_delayed_appear
seed_step1_preconditions
printf '3' > "${STUB_STATE}/cert_missing_until_apisix-etcd-tls"
printf '2' > "${STUB_STATE}/cert_missing_until_apisix-etcd-client-tls"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
run_rollout step1 >"${CASE_DIR}/out" 2>&1 || fail "step1 should wait for delayed Certificates and succeed"
grep -q "resource exists platform-system/certificate/apisix-etcd-tls (attempt 3/3)" "${CASE_DIR}/out" \
  || fail "wait_resource_exists did not poll until attempt 3"
if grep -E '(^| )(wait|delete) ' "${STUB_STATE}/kubectl.log" | grep -qv -- '--timeout='; then
  fail "kubectl wait/delete invoked without --timeout= in step1!"
fi
pass "wait_resource_exists waits for delayed Certificates, completes full step1, and all kubectl wait calls carry --timeout="

new_case resource_never_appears
seed_step1_preconditions
printf '99' > "${STUB_STATE}/cert_missing_until_apisix-etcd-tls"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 should fail if Certificate never appears"
fi
grep -q "timeout waiting for platform-system/certificate/apisix-etcd-tls to exist" "${CASE_DIR}/out" \
  || fail "missing wait_resource_exists timeout error"
pass "wait_resource_exists fails closed when resource never appears"

# 14. Happy-path step2 (with all kubectl delete/wait verified to include --timeout=)
new_case step2_happy
seed_step2_preconditions
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '8' > "${STUB_STATE}/apisix_gen"
printf '9' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/etcd_http_ok"
printf '0' > "${STUB_STATE}/apisix_http_ok"
run_rollout step2 >"${CASE_DIR}/out" 2>&1 || fail "step2 happy path failed"
grep -q "PASS: disposable ApisixRoute propagated" "${CASE_DIR}/out" || fail "missing route propagation pass"
grep -q "PASS: disposable ApisixRoute deletion propagated" "${CASE_DIR}/out" || fail "missing route deletion pass"
grep -q "PASS: verify-step2 complete" "${CASE_DIR}/out" || fail "missing verify-step2 complete"
if grep -E '(^| )(wait|delete) ' "${STUB_STATE}/kubectl.log" | grep -qv -- '--timeout='; then
  fail "kubectl wait/delete invoked without --timeout= in step2!"
fi
pass "step2 happy path verifies HTTPS-only, HTTP rejection, mTLS, restart, disposable ApisixRoute propagation, and bounded --timeout="

# 14b. get_running_pod must skip a terminating old-ReplicaSet pod and pick the Ready current-RS pod
new_case running_pod_old_terminating
cat > "${STUB_STATE}/apisix_pods_json" <<'JSON'
{"items":[
  {"metadata":{"name":"apisix-old-terminating","deletionTimestamp":"2026-11-30T01:00:00Z","labels":{"pod-template-hash":"h1"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}},
  {"metadata":{"name":"apisix-old-ready","labels":{"pod-template-hash":"h1"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}},
  {"metadata":{"name":"apisix-new-terminating","deletionTimestamp":"2026-11-30T01:00:00Z","labels":{"pod-template-hash":"h2"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}},
  {"metadata":{"name":"apisix-new-notready","labels":{"pod-template-hash":"h2"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}]}},
  {"metadata":{"name":"apisix-new-ready","labels":{"pod-template-hash":"h2"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}
]}
JSON
printf 'new-pod-checksum' > "${STUB_STATE}/apisix_pod_checksum"
printf 'new-pod-checksum' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
run_rollout verify-step1 --target-rev "${GITEA_SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out" 2>&1 || true
grep -q "get pod apisix-new-ready " "${STUB_STATE}/kubectl.log" || fail "verify did not select the Ready current-ReplicaSet pod"
if grep -Eq "(get pod|exec) apisix-(old-terminating|old-ready|new-terminating|new-notready)" "${STUB_STATE}/kubectl.log"; then
  fail "verify selected an old-ReplicaSet or terminating pod"
fi
# no Ready current-RS pod at all -> bounded failure, never a fallback to the old RS
cat > "${STUB_STATE}/apisix_pods_json" <<'JSON'
{"items":[{"metadata":{"name":"apisix-old-ready","labels":{"pod-template-hash":"h1"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}
JSON
if run_rollout verify-step1 --target-rev "${GITEA_SEED_SHA}" --prev-gen 7 >"${CASE_DIR}/out2" 2>&1; then
  fail "verify-step1 must fail when only an old-ReplicaSet pod exists"
fi
grep -q "current ReplicaSet" "${CASE_DIR}/out2" || fail "missing bounded current-ReplicaSet wait error"
pass "get_running_pod skips terminating/old-ReplicaSet pods, picks the Ready current-RS pod, and fails bounded otherwise"

# 15. verify-renewal detects stale APISIX pod vs newer leaf cert
new_case renewal_stale
printf '2026-11-24T01:00:00Z' > "${STUB_STATE}/apisix_pod_start"
printf '2026-11-24T02:00:00Z' > "${STUB_STATE}/cert_notbefore_apisix-etcd-client-tls"
printf '2026-11-24T00:30:00Z' > "${STUB_STATE}/cert_notbefore_apisix-etcd-tls"
if run_rollout verify-renewal >"${CASE_DIR}/out" 2>&1; then
  fail "verify-renewal should fail when client cert notBefore > oldest apisix pod startTime"
fi
grep -q "RESTART REQUIRED" "${CASE_DIR}/out" || fail "missing RESTART REQUIRED diagnostic"
printf '2026-11-24T03:00:00Z' > "${STUB_STATE}/apisix_pod_start"
run_rollout verify-renewal >"${CASE_DIR}/out" 2>&1 || fail "verify-renewal fresh pod failed"
pass "verify-renewal fails closed on stale APISIX pod and passes when pod is newer than both leaves"

# 16. Review Finding 1 (HIGH): no branch SHA defaults/flags; unreachable --cert-source fails hard
new_case no_branch_sha_defaults
for bad_flag in --base-sha --step1-sha --step2-sha; do
  if run_rollout "${bad_flag}" deadbeef preflight >"${CASE_DIR}/out" 2>&1; then
    fail "rollout script must reject removed branch SHA flag ${bad_flag}"
  fi
done
if grep -Eq '\b(BASE_SHA|STEP1_SHA|STEP2_SHA)=' "${SCRIPT}"; then
  fail "rollout script must not default BASE_SHA/STEP1_SHA/STEP2_SHA"
fi
if run_rollout --cert-source "${TMP}/does-not-exist.yaml" preflight >"${CASE_DIR}/out" 2>&1; then
  fail "preflight must fail hard when --cert-source is unreachable"
fi
pass "no branch SHA defaults or flags; unreachable --cert-source fails hard"

# 17. Review Finding 2 (HIGH): drifted Gitea blob makes step1/step2/rollback-step2/rollback-step1 refuse; rollback restores exact pre-state bytes
new_case drift_refuses_step1
seed_step1_preconditions
drifted_infra="${CASE_DIR}/drifted-infra.yaml"
cp "${FIXTURE_DIR}/pre-infra.yaml" "${drifted_infra}"
printf '# concurrent main edit\n' >> "${drifted_infra}"
gitea_commit_files "${GITEA_REMOTE_URL}" "${drifted_infra}" "" "concurrent drift on apisix-infra"
DRIFT_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 must refuse when live Gitea apisix-infra.yaml drifted since preflight"
fi
grep -q "Gitea drift detected" "${CASE_DIR}/out" || fail "missing Gitea drift refusal in step1"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${DRIFT_SHA}" ]] \
  || fail "step1 pushed despite drifted Gitea apisix-infra.yaml!"
pass "step1 refuses on drifted Gitea apisix-infra.yaml without overwriting"

new_case drift_refuses_step2
seed_step2_preconditions
drifted_s1="${CASE_DIR}/drifted-s1-infra.yaml"
cp "${FIXTURE_DIR}/s1-infra.yaml" "${drifted_s1}"
printf '# concurrent edit after step1\n' >> "${drifted_s1}"
gitea_commit_files "${GITEA_REMOTE_URL}" "${drifted_s1}" "" "concurrent drift before step2"
DRIFT_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
if run_rollout step2 >"${CASE_DIR}/out" 2>&1; then
  fail "step2 must refuse when live Gitea apisix-infra.yaml drifted since step1"
fi
grep -q "Gitea drift detected" "${CASE_DIR}/out" || fail "missing Gitea drift refusal in step2"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${DRIFT_SHA}" ]] \
  || fail "step2 pushed despite drifted Gitea apisix-infra.yaml!"
pass "step2 refuses on drifted Gitea apisix-infra.yaml without overwriting"

new_case drift_refuses_rollback_step2
seed_step2_complete_state
drifted_s2="${CASE_DIR}/drifted-s2-infra.yaml"
cp "${FIXTURE_DIR}/s2-infra.yaml" "${drifted_s2}"
printf '# concurrent edit after step2\n' >> "${drifted_s2}"
gitea_commit_files "${GITEA_REMOTE_URL}" "${drifted_s2}" "" "concurrent drift before rollback-step2"
DRIFT_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
if run_rollout rollback-step2 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step2 must refuse when live Gitea apisix-infra.yaml drifted since step2"
fi
grep -q "Gitea drift detected" "${CASE_DIR}/out" || fail "missing Gitea drift refusal in rollback-step2"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${DRIFT_SHA}" ]] \
  || fail "rollback-step2 pushed despite drifted Gitea apisix-infra.yaml!"
pass "rollback-step2 refuses on drifted Gitea apisix-infra.yaml without overwriting"

new_case drift_refuses_rollback_step1
seed_step2_preconditions
drifted_apx="${CASE_DIR}/drifted-s1-apisix.yaml"
cp "${FIXTURE_DIR}/s1-apisix.yaml" "${drifted_apx}"
printf '# concurrent edit on apisix.yaml\n' >> "${drifted_apx}"
gitea_commit_files "${GITEA_REMOTE_URL}" "" "${drifted_apx}" "concurrent drift on apisix.yaml"
DRIFT_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 must refuse when live Gitea apisix.yaml drifted"
fi
grep -q "Gitea drift detected" "${CASE_DIR}/out" || fail "missing Gitea drift refusal in rollback-step1"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${DRIFT_SHA}" ]] \
  || fail "rollback-step1 pushed despite drifted Gitea apisix.yaml!"
pass "rollback-step1 refuses on drifted Gitea apisix.yaml without overwriting"

new_case rollback_exact_prestate_restore
seed_step2_complete_state
printf '1' > "${STUB_STATE}/etcd_cmd_follow_git"
printf 'http://apisix-etcd.platform-system.svc.cluster.local:2379' > "${STUB_STATE}/apisix_app_host"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTP_CFG}" > "${STUB_STATE}/apisix_running_config"
run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1 || fail "rollback-step1 full Step 2 -> pre-TLS restore failed"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-platform/templates/apisix-infra.yaml)" == "${PRE_INFRA_BLOB}" ]] \
  || fail "rollback-step1 did not restore exact recorded PRE_TLS_INFRA_BLOB!"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-apps/templates/apisix.yaml)" == "${PRE_APISIX_BLOB}" ]] \
  || fail "rollback-step1 did not restore exact recorded PRE_TLS_APISIX_BLOB!"
git --git-dir="${GITEA_REMOTE_URL}" show main:charts/narwhal-platform/templates/apisix-infra.yaml | grep -q "UNRELATED-MAIN-CHANGE: keep-me-infra" \
  || fail "rollback-step1 lost unrelated main change in apisix-infra.yaml!"
git --git-dir="${GITEA_REMOTE_URL}" show main:charts/narwhal-apps/templates/apisix.yaml | grep -q "UNRELATED-MAIN-CHANGE: keep-me-apisix" \
  || fail "rollback-step1 lost unrelated main change in apisix.yaml!"
if grep -Eq '^(STEP1A_|STEP1B_|STEP2_|VERIFY_STEP[12]_)' "${STATE_DIR}/state.env"; then
  fail "rollback-step1 left STEP1A_/STEP1B_/STEP2_/VERIFY_STEP* keys in state.env (a later run step1 would take the resume branch)"
fi
grep -q '^PRE_TLS_INFRA_BLOB=' "${STATE_DIR}/state.env" || fail "rollback-step1 must keep the recorded PRE_TLS_* state"
pass "rollback-step1 from Step 2 restores exact recorded pre-TLS blobs byte-for-byte and clears step state; drifted post-Step-1 edits are refused, not preserved"

# 18. Review Finding 3 (MEDIUM): rollback-step1 requires ArgoCD Synced/Healthy + revision match + Deployment/Gitea blob consistency
new_case rollback_refuses_argocd_out_of_sync
seed_step2_preconditions
BEFORE_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
printf 'OutOfSync' > "${STUB_STATE}/app_sync_narwhal-platform"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 must refuse when narwhal-platform is OutOfSync"
fi
grep -q "not converged to live Gitea main" "${CASE_DIR}/out" || fail "missing ArgoCD OutOfSync refusal in rollback-step1"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${BEFORE_SHA}" ]] \
  || fail "rollback-step1 pushed while narwhal-platform was OutOfSync!"

new_case rollback_refuses_argocd_rev_lag
seed_step2_preconditions
BEFORE_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
printf 'fixed' > "${STUB_STATE}/app_rev_mode_idp-apps"
printf 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef' > "${STUB_STATE}/app_rev_idp-apps"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 must refuse when idp-apps synced revision lags live Gitea main"
fi
grep -q "not converged to live Gitea main" "${CASE_DIR}/out" || fail "missing ArgoCD revision lag refusal in rollback-step1"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${BEFORE_SHA}" ]] \
  || fail "rollback-step1 pushed while idp-apps revision lagged Gitea main!"

new_case rollback_refuses_deploy_blob_mismatch
seed_step2_preconditions
BEFORE_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
# Gitea has dual-stack S1_INFRA_BLOB, but live Deployment reports HTTPS-only -> mismatch must fail closed
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 must refuse when live Deployment mode disagrees with live Gitea blob"
fi
grep -q "rollback-step1 pre-check failed" "${CASE_DIR}/out" || fail "missing Deployment-vs-Gitea mismatch refusal"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${BEFORE_SHA}" ]] \
  || fail "rollback-step1 pushed despite Deployment-vs-Gitea blob mismatch!"
pass "rollback-step1 refuses when ArgoCD is OutOfSync, revision lags Gitea main, or live Deployment disagrees with Gitea blob"

# 18b. Round 3 N1 (HIGH): rollback proceeds when apps are Synced + Degraded/Progressing, still refuses on blob drift
new_case rollback_step2_tolerates_degraded
seed_step2_complete_state
BEFORE_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
printf '1' > "${STUB_STATE}/etcd_cmd_follow_git"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf 'Degraded' > "${STUB_STATE}/app_health_narwhal-platform"
printf '%s' "${BEFORE_SHA}" > "${STUB_STATE}/app_heal_after_sha_narwhal-platform"
run_rollout rollback-step2 >"${CASE_DIR}/out" 2>&1 || fail "rollback-step2 should proceed when narwhal-platform is Synced+Degraded"
grep -q "tolerating Application/devtools/narwhal-platform health=Degraded" "${CASE_DIR}/out" || fail "missing Degraded tolerance log in rollback-step2"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-platform/templates/apisix-infra.yaml)" == "${S1_INFRA_BLOB}" ]] \
  || fail "rollback-step2 while Degraded did not restore S1_INFRA_BLOB"

new_case rollback_step1_tolerates_degraded_progressing
seed_step2_preconditions
BEFORE_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
printf '1' > "${STUB_STATE}/etcd_cmd_follow_git"
printf 'http://apisix-etcd.platform-system.svc.cluster.local:2379' > "${STUB_STATE}/apisix_app_host"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '7' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTP_CFG}" > "${STUB_STATE}/apisix_running_config"
printf 'Degraded' > "${STUB_STATE}/app_health_narwhal-platform"
printf 'Progressing' > "${STUB_STATE}/app_health_idp-apps"
printf 'Degraded' > "${STUB_STATE}/app_health_apisix"
printf '%s' "${BEFORE_SHA}" > "${STUB_STATE}/app_heal_after_sha_narwhal-platform"
printf '%s' "${BEFORE_SHA}" > "${STUB_STATE}/app_heal_after_sha_idp-apps"
printf '%s' "${BEFORE_SHA}" > "${STUB_STATE}/app_heal_after_sha_apisix"
run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1 || fail "rollback-step1 should proceed when apps are Synced + Degraded/Progressing"
grep -q "tolerating Application/devtools/apisix health=Degraded" "${CASE_DIR}/out" || fail "missing apisix Degraded tolerance log"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-platform/templates/apisix-infra.yaml)" == "${PRE_INFRA_BLOB}" ]] \
  || fail "rollback-step1 while Degraded did not restore PRE_INFRA_BLOB"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main:charts/narwhal-apps/templates/apisix.yaml)" == "${PRE_APISIX_BLOB}" ]] \
  || fail "rollback-step1 while Degraded did not restore PRE_APISIX_BLOB"

new_case rollback_degraded_still_refuses_drift
seed_step2_preconditions
drifted_apx="${CASE_DIR}/drifted-degraded-apisix.yaml"
cp "${FIXTURE_DIR}/s1-apisix.yaml" "${drifted_apx}"
printf '# drift while degraded\n' >> "${drifted_apx}"
gitea_commit_files "${GITEA_REMOTE_URL}" "" "${drifted_apx}" "drift while degraded"
DRIFT_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
printf 'Degraded' > "${STUB_STATE}/app_health_apisix"
if run_rollout rollback-step1 >"${CASE_DIR}/out" 2>&1; then
  fail "rollback-step1 while Degraded must still refuse on Gitea blob drift"
fi
grep -q "Gitea drift detected" "${CASE_DIR}/out" || fail "missing Gitea drift refusal while Degraded"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${DRIFT_SHA}" ]] \
  || fail "rollback-step1 while Degraded pushed despite blob drift!"
pass "rollback-step2 and rollback-step1 proceed when ArgoCD apps are Synced+Degraded/Progressing, and still refuse on blob drift"

# 18c. Round 3 N3 (MEDIUM): post-push crash before *_PUSHED_REV recorded resumes on live == post-push blob (1A, 1B, Step 2)
new_case postpush_crash_resume_1a
seed_step1_preconditions
gitea_commit_files "${GITEA_REMOTE_URL}" "${FIXTURE_DIR}/s1-infra.yaml" "" "simulated step1a push before crash"
POST_1A_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
cp "${FIXTURE_DIR}/s1-infra.yaml" "${STATE_DIR}/snapshots/step1a.apisix-infra.yaml"
chmod 0600 "${STATE_DIR}/snapshots/step1a.apisix-infra.yaml"
cat >> "${STATE_DIR}/state.env" <<EOF
STEP1A_PREV_GEN=7
STEP1A_PREV_PLAT_REV=${GITEA_SEED_SHA}
STEP1A_INFRA_FILE=${STATE_DIR}/snapshots/step1a.apisix-infra.yaml
STEP1A_INFRA_BLOB=${S1_INFRA_BLOB}
EOF
printf '8' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '7' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '1111' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
run_rollout run step1 >"${CASE_DIR}/out" 2>&1 || fail "run step1 failed to resume after Step 1A post-push crash before STEP1A_PUSHED_REV"
grep -q "matches recorded STEP1A_INFRA_BLOB (${S1_INFRA_BLOB}); treating as already pushed (rev=${POST_1A_SHA})" "${CASE_DIR}/out" \
  || fail "missing Step 1A post-push blob resume log"
grep -q "PASS: verify-step1 complete" "${CASE_DIR}/out" || fail "Step 1A post-push resume did not finish Step 1B + verify-step1"

new_case postpush_crash_resume_1b
seed_step2_preconditions
# Remove VERIFY_STEP1_* and leave STEP1B_PUSHED_REV unset to simulate crash right after Step 1B push
grep -v '^VERIFY_STEP1_' "${STATE_DIR}/state.env" > "${STATE_DIR}/state.env.tmp"
mv "${STATE_DIR}/state.env.tmp" "${STATE_DIR}/state.env"
cat >> "${STATE_DIR}/state.env" <<EOF
STEP1A_DONE=1
STEP1B_PREV_GEN=7
STEP1B_PREV_CHECKSUM=1111
STEP1B_PREV_IDP_REV=${BASE_GITEA_SEED_SHA}
EOF
chmod 0600 "${STATE_DIR}/state.env"
POST_1B_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
printf '8' > "${STUB_STATE}/apisix_gen"
printf '8' > "${STUB_STATE}/apisix_poll_gen"
printf '2222' > "${STUB_STATE}/apisix_checksum_before"
printf '2222' > "${STUB_STATE}/apisix_checksum_after"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
run_rollout run step1 >"${CASE_DIR}/out" 2>&1 || fail "run step1 failed to resume after Step 1B post-push crash before STEP1B_PUSHED_REV"
grep -q "matches recorded STEP1B_APISIX_BLOB (${S1_APISIX_BLOB}); treating as already pushed (rev=${POST_1B_SHA})" "${CASE_DIR}/out" \
  || fail "missing Step 1B post-push blob resume log"
grep -q "PASS: verify-step1 complete" "${CASE_DIR}/out" || fail "Step 1B post-push resume did not finish verify-step1"

new_case postpush_crash_resume_step2
seed_step2_complete_state
POST_2_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
cat >> "${STATE_DIR}/state.env" <<EOF
STEP2_PREV_GEN=7
STEP2_PREV_PLAT_REV=${BASE_GITEA_SEED_SHA}
EOF
printf '["etcd","--listen-client-urls=https://0.0.0.0:2379","--client-cert-auth=true"]' > "${STUB_STATE}/etcd_command"
printf '8' > "${STUB_STATE}/apisix-etcd_gen"
printf '8' > "${STUB_STATE}/apisix-etcd_poll_gen"
printf '8' > "${STUB_STATE}/apisix_gen"
printf '9' > "${STUB_STATE}/apisix_poll_gen"
printf '%s' "${APISIX_HTTPS_CFG}" > "${STUB_STATE}/apisix_running_config"
printf '0' > "${STUB_STATE}/etcd_http_ok"
printf '0' > "${STUB_STATE}/apisix_http_ok"
run_rollout run step2 >"${CASE_DIR}/out" 2>&1 || fail "run step2 failed to resume after Step 2 post-push crash before STEP2_PUSHED_REV"
grep -q "matches recorded STEP2_INFRA_BLOB (${S2_INFRA_BLOB}); treating as already pushed (rev=${POST_2_SHA})" "${CASE_DIR}/out" \
  || fail "missing Step 2 post-push blob resume log"
grep -q "PASS: verify-step2 complete" "${CASE_DIR}/out" || fail "Step 2 post-push resume did not finish verify-step2"
pass "post-push crash before *_PUSHED_REV is recorded resumes cleanly via recorded post-push blob (Step 1A, 1B, Step 2)"

new_case cert_source_blob_mismatch
seed_step1_preconditions
printf 'CERT_SOURCE_BLOB=%040d\n' 0 >> "${STATE_DIR}/state.env"
BEFORE_SHA="$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)"
if run_rollout step1 >"${CASE_DIR}/out" 2>&1; then
  fail "step1 must refuse when CERT_SOURCE no longer matches recorded CERT_SOURCE_BLOB"
fi
grep -q "CERT_SOURCE .* changed since preflight" "${CASE_DIR}/out" || fail "missing CERT_SOURCE_BLOB mismatch refusal"
[[ "$(git --git-dir="${GITEA_REMOTE_URL}" rev-parse main)" == "${BEFORE_SHA}" ]] || fail "step1 pushed despite CERT_SOURCE blob mismatch!"
pass "step1 refuses to inject cert docs when CERT_SOURCE blob differs from the preflight record"

new_case pf_listener_fail_closed_without_lsof_ss
mkdir -p "${CASE_DIR}/nobin"
ln -s "$(command -v grep)" "${CASE_DIR}/nobin/grep"
printf 'Forwarding from 127.0.0.1:18080 -> 3000\n' > "${CASE_DIR}/pf.log"
pf_fn="$(sed -n '/^verify_pf_listener_pid() {/,/^}/p' "${SCRIPT}")"
if PATH="${CASE_DIR}/nobin" "${BASH_BIN}" -c "${pf_fn}; verify_pf_listener_pid \$\$ 18080 '${CASE_DIR}/pf.log'"; then
  fail "verify_pf_listener_pid must fail closed when neither lsof nor ss is available"
fi
pass "port-forward listener check fails closed when neither lsof nor ss is available"

# 19. Mutation-style self-checks (skipped on recursive sub-runs)
if [[ "${ROLLOUT_MUTATION_SUBRUN:-0}" != "1" ]]; then
  # (a) Removing 'return 1' in wait_argocd_revision MUST cause this gate suite to FAIL
  mut_a="${TMP}/mutated-wait-argocd.sh"
  sed '/^wait_argocd_revision()/,/^}/s/return 1/:/' "${SCRIPT}" > "${mut_a}"
  chmod +x "${mut_a}"
  if diff -q "${SCRIPT}" "${mut_a}" >/dev/null 2>&1; then
    fail "mutation self-check (a): sed did not mutate wait_argocd_revision"
  fi
  if ROLLOUT_MUTATION_SUBRUN=1 ROLLOUT_SCRIPT_UNDER_TEST="${mut_a}" "${BASH_BIN}" "${BASH_SOURCE[0]}" >"${TMP}/mut-a.out" 2>&1; then
    fail "mutation self-check (a) FAILED: suite passed even after removing 'return 1' in wait_argocd_revision!"
  fi
  pass "mutation self-check (a): suite fails when 'return 1' in wait_argocd_revision is removed"

  # (b) Inverting the client-cert-less mTLS comparison in probe_etcd_mtls MUST cause this gate suite to FAIL
  mut_b="${TMP}/mutated-mtls-nocert.sh"
  sed '/^probe_etcd_mtls()/,/^}/s/\[\[ \${rc} -eq 0 \]\]/[[ ${rc} -ne 0 ]]/g' "${SCRIPT}" > "${mut_b}"
  chmod +x "${mut_b}"
  if diff -q "${SCRIPT}" "${mut_b}" >/dev/null 2>&1; then
    fail "mutation self-check (b): sed did not mutate probe_etcd_mtls"
  fi
  if ROLLOUT_MUTATION_SUBRUN=1 ROLLOUT_SCRIPT_UNDER_TEST="${mut_b}" "${BASH_BIN}" "${BASH_SOURCE[0]}" >"${TMP}/mut-b.out" 2>&1; then
    fail "mutation self-check (b) FAILED: suite passed even after inverting client-cert-less mTLS probe!"
  fi
  pass "mutation self-check (b): suite fails when client-cert-less mTLS comparison is inverted"

  # (c) Bypassing Gitea blob drift refusal in push_gitops_content MUST cause this gate suite to FAIL
  mut_c="${TMP}/mutated-blob-guard.sh"
  sed '/^push_gitops_content()/,/^}/s/if \[\[ "\${live_blob}" != "\${expected_live_blob}" \]\]; then/if false; then/' "${SCRIPT}" > "${mut_c}"
  chmod +x "${mut_c}"
  if diff -q "${SCRIPT}" "${mut_c}" >/dev/null 2>&1; then
    fail "mutation self-check (c): sed did not mutate push_gitops_content"
  fi
  if ROLLOUT_MUTATION_SUBRUN=1 ROLLOUT_SCRIPT_UNDER_TEST="${mut_c}" "${BASH_BIN}" "${BASH_SOURCE[0]}" >"${TMP}/mut-c.out" 2>&1; then
    fail "mutation self-check (c) FAILED: suite passed even after bypassing Gitea blob drift check!"
  fi
  pass "mutation self-check (c): suite fails when Gitea blob drift check in push_gitops_content is bypassed"
fi

echo "PASS: test-apisix-etcd-tls-rollout.sh (all 19 offline gate suites + 3 mutation self-checks passed)"
