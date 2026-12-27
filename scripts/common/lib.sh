#!/bin/bash
set -euo pipefail
# Narwhal common library - shared utilities for cluster scripts
# Usage: source /home/vagrant/scripts/common/lib.sh

# Detect the host OS release for version-specific provisioning branches.
# os_version_id -> "24.04" | "26.04" | "unknown"; os_codename -> "noble" | "resolute" | ...
# Pattern: ver="$(os_version_id)"; case "$ver" in 24.04) ... ;; 26.04) ... ;; esac
os_version_id() {
  ( . /etc/os-release 2>/dev/null && echo "${VERSION_ID:-unknown}" )
}
os_codename() {
  ( . /etc/os-release 2>/dev/null && echo "${VERSION_CODENAME:-unknown}" )
}

# D-959-OS-GUARD: the one supported-OS definition. Provisioning is apt/.deb only (no dnf/yum/rpm
# anywhere; the air-gap bundle carries .deb files) and the code is validated on exactly these
# Ubuntu releases, so any other host is refused before the first node change instead of failing
# halfway with an unrelated error. Multi-OS support is out of scope (#299). Cost of the guard: an
# operator testing another Ubuntu point release must opt in. Escape hatch:
# NARWHAL_ALLOW_UNSUPPORTED_OS=1 prints a loud warning and continues (never silent).
# NARWHAL_OS_RELEASE_FILE swaps /etc/os-release for the regression test only.
NARWHAL_SUPPORTED_OS_ID="ubuntu"
NARWHAL_SUPPORTED_OS_VERSIONS="24.04 26.04"
require_supported_os() {
  local file="${NARWHAL_OS_RELEASE_FILE:-/etc/os-release}" id ver v ok=""
  if [ -n "${NARWHAL_OS_RELEASE_FILE:-}" ]; then
    echo "WARNING: NARWHAL_OS_RELEASE_FILE=${NARWHAL_OS_RELEASE_FILE} replaces /etc/os-release for the supported-OS check (test hook)." >&2
  fi
  # unset first: a caller-exported ID/VERSION_ID would survive a source of a file that lacks them
  # (fail-open); an unreadable or incomplete file must read as unknown.
  # shellcheck source=/dev/null
  id="$( unset ID VERSION_ID; . "${file}" 2>/dev/null && echo "${ID:-unknown}" )" || id="unknown"
  # shellcheck source=/dev/null
  ver="$( unset ID VERSION_ID; . "${file}" 2>/dev/null && echo "${VERSION_ID:-unknown}" )" || ver="unknown"
  if [ "${id}" = "${NARWHAL_SUPPORTED_OS_ID}" ]; then
    for v in ${NARWHAL_SUPPORTED_OS_VERSIONS}; do
      if [ "${ver}" = "${v}" ]; then ok=1; fi
    done
  fi
  if [ -n "${ok}" ]; then
    return 0
  fi
  if [ "${NARWHAL_ALLOW_UNSUPPORTED_OS:-}" = "1" ]; then
    echo "WARNING: ############################################################" >&2
    echo "WARNING: unsupported OS ID=${id} VERSION_ID=${ver}; continuing because NARWHAL_ALLOW_UNSUPPORTED_OS=1." >&2
    echo "WARNING: supported: ${NARWHAL_SUPPORTED_OS_ID} ${NARWHAL_SUPPORTED_OS_VERSIONS}. Provisioning may fail or leave the node half-configured." >&2
    echo "WARNING: ############################################################" >&2
    return 0
  fi
  echo "ERROR: unsupported OS: detected ID=${id} VERSION_ID=${ver}." >&2
  echo "ERROR: Narwhal provisioning supports ${NARWHAL_SUPPORTED_OS_ID} ${NARWHAL_SUPPORTED_OS_VERSIONS} only; no node was changed." >&2
  echo "ERROR: to knowingly test another Ubuntu release set NARWHAL_ALLOW_UNSUPPORTED_OS=1 (unsupported, loud warning)." >&2
  return 1
}

# Generate a 24-char URL-safe random password
generate_password() {
  openssl rand -base64 16 | tr -d '=/+' | head -c 24
}

# read_secret_field <secret> <ns> <data-key>: prints the decoded value ("" when the Secret or
# key does not exist). Fails closed: only a kubectl NotFound counts as "absent"; any other
# error (API blip, timeout, RBAC) returns 1 so the caller aborts instead of defaulting over
# real credentials. Values are never logged.
read_secret_field() {
  local out err rc=0 errf
  errf=$(mktemp) || return 1
  out=$(kubectl get secret "$1" -n "$2" -o "jsonpath={.data.$3}" 2>"${errf}") || rc=$?
  err=$(cat "${errf}" 2>/dev/null || true)
  rm -f "${errf}"
  if [ "${rc}" -ne 0 ]; then
    # Only kubectl's own server NotFound counts as absent. A bare "not found" would also
    # match the shell's "kubectl: command not found" (rc 127) and fail open.
    if [ "${rc}" -ne 127 ]; then
      case "${err}" in
        *"Error from server (NotFound)"*) return 0 ;;
      esac
    fi
    echo "ERROR: cannot read secret $2/$1 (kubectl failed, not NotFound); refusing to default credentials." >&2
    return 1
  fi
  if [ -n "${out}" ]; then
    printf '%s' "${out}" | base64 -d 2>/dev/null || { echo "ERROR: secret $2/$1 key $3 is not valid base64." >&2; return 1; }
  fi
}

# keycloak_admin_secret: name of the Secret holding the Keycloak master-realm admin that
# kcadm automation logs in with. D-KC-ADMIN-573: the permanent admin (iam/keycloak-admin,
# written by 11-1-keycloak-admin.sh) once it exists, else the operator's temporary bootstrap
# admin (iam/keycloak-initial-admin) so a cluster not yet migrated keeps working. Fails closed
# on any kubectl error other than NotFound.
keycloak_admin_secret() {
  local rc=0
  secret_exists keycloak-admin iam || rc=$?
  case "${rc}" in
    0) echo keycloak-admin ;;
    1) echo keycloak-initial-admin ;;
    *) return 1 ;;
  esac
}

# kc_exec_pw <password> <kcadm args...>: D-KC-ADMIN-ARGV (#1005). Run kcadm in the Keycloak pod without
# the password on any argv (host `ps`, container /proc/<pid>/cmdline). The password goes over
# `kubectl exec -i` stdin, the container shell reads it into KC_CLI_PASSWORD and exec's kcadm, which
# (26.x `config credentials`) logs in with it when --password is omitted (a bare stdin pipe fails with
# "Console is not active"; `set-password` takes KC_CLI_PASSWORD as the new password). Cost: the kcadm
# process environment (/proc/<pid>/environ, same uid only) holds it. Needs KUBECONFIG set by the caller.
kc_exec_pw() {
  local pw="$1"
  shift
  # With an empty password kcadm would still run, receive KC_CLI_PASSWORD="" and fail to authenticate;
  # refuse it here so the failure is explicit and no kubectl exec is spent (callers' retry loops treat
  # rc 1 like any failed login).
  if [ -z "${pw}" ]; then
    echo "kc_exec_pw: empty password" >&2
    return 1
  fi
  printf '%s\n' "${pw}" | kubectl exec -i -n iam keycloak-0 -c keycloak -- \
    sh -c 'IFS= read -r KC_CLI_PASSWORD && export KC_CLI_PASSWORD && exec /opt/keycloak/bin/kcadm.sh "$@"' sh "$@"
}

# bao_unseal <unseal key>: D-1142-BAO-STDIN (#1142). Unseal openbao-0 without the key on any argv (host `ps`).
# `bao operator unseal` takes the key only as an argument or from a terminal prompt (a piped stdin is refused),
# so this sends the same PUT sys/unseal request with `bao write`, which reads the value of `key=-` from stdin
# (verified in the v2.7.3 source). printf is a builtin, so it puts the key on no argv. Cost: the output is
# `bao write`'s key/value table of the seal status, not the `operator unseal` table. Exit codes as before
# (0 accepted, 2 refused or unreachable). Needs KUBECONFIG set by the caller.
bao_unseal() {
  printf '%s' "$1" | kubectl exec -i openbao-0 -n storage -- \
    bao write -tls-skip-verify sys/unseal key=-
}

# bao_exec <token> <pod> <command...>: D-1142-BAO-STDIN (#1142). Run a command in the OpenBao pod (bao, or
# sh -c '<script>') as that token, without the token on any argv: it goes over `kubectl exec -i` stdin and the
# pod's shell reads it into BAO_TOKEN, like kc_exec_pw. BAO_STDIN, when set, follows as the command's stdin
# (a second secret). `read` takes one byte at a time from a pipe, so the rest arrives intact. Cost: the token
# is in the process environment in the pod (/proc/<pid>/environ, same uid only), as with `env BAO_TOKEN=` before.
bao_exec() {
  local token="$1" pod="$2" rest="${BAO_STDIN-}"
  shift 2
  printf '%s\n%s' "${token}" "${rest}" | kubectl exec -i -n storage "${pod}" -- \
    env BAO_ADDR="https://127.0.0.1:8200" BAO_SKIP_VERIFY=true \
    sh -c 'IFS= read -r BAO_TOKEN && export BAO_TOKEN && exec "$@"' sh "$@"
}

# curl_config <option> <value>: D-1137-CURL-STDIN (#1137). Print one line of a curl config file for `curl -K -`, so
# a password or token reaches curl on stdin and never on its argv (host `ps`). Options used here: user (for -u),
# header (for -H) and data-raw (for -d, without its @file reading). Inside quotes curl reads \\ \" \n \r as the
# character itself, so those four are escaped and every other byte stays as it is. Builtins only. A retried curl
# needs its own curl_config pipe on every attempt. Cost: stdin of that curl is taken, and a test stub of curl must drain
# stdin, or the writer can get SIGPIPE and fail the pipeline under pipefail.
curl_config() {
  local v="$2"
  v=${v//\\/\\\\}
  v=${v//\"/\\\"}
  v=${v//$'\n'/\\n}
  v=${v//$'\r'/\\r}
  printf '%s = "%s"\n' "$1" "$v"
}

# secret_manifest [--type T] [--label k=v]... <namespace> <name> [KEY=VALUE]...: D-1006-SECRET-STDIN (#1006).
# Print a Secret manifest (JSON, which kubectl reads as YAML) on stdout so secret values never reach a
# kubectl argv (host `ps`), the way `kubectl create secret --from-literal=KEY=VALUE` puts them there.
# Every value is base64-encoded into `data:` here: the manifest then holds only [A-Za-z0-9+/=], so quotes,
# newlines, `$`, `:`, `#`, a leading `-` or any YAML/JSON special character in a value cannot break or
# inject into it (raw stringData interpolation would need per-format escaping). Names, keys, types and
# labels are script literals and are restricted to [A-Za-z0-9._/-] instead of escaped. The split is on the
# first `=` only, so a value may contain `=`. This function runs in the caller's shell and its builtins
# (printf, case) do not exec, so its arguments are not on any argv; nothing here echoes a value.
# Cost: the encoded manifest sits in shell variables/pipes of this process (same uid), like kc_exec_pw.
secret_manifest() {
  local type=Opaque labels="" ns name kv key val enc data="" sep=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --type) type="${2-}"; shift 2 || return 1 ;;
      --label)
        case "${2-}" in *=*) ;; *) echo "secret_manifest: --label needs k=v" >&2; return 1 ;; esac
        _secret_safe "${2%%=*}" && _secret_safe "${2#*=}" || return 1
        labels="${labels:+${labels},}\"${2%%=*}\":\"${2#*=}\""
        shift 2 || return 1 ;;
      *) break ;;
    esac
  done
  if [ "$#" -lt 2 ]; then
    echo "secret_manifest: usage: [--type T] [--label k=v]... <namespace> <name> [KEY=VALUE]..." >&2
    return 1
  fi
  ns="$1"; name="$2"; shift 2
  _secret_safe "${type}" && _secret_safe "${ns}" && _secret_safe "${name}" || return 1
  for kv in "$@"; do
    case "${kv}" in
      *=*) ;;
      *) echo "secret_manifest: argument is not KEY=VALUE" >&2; return 1 ;;
    esac
    key="${kv%%=*}"
    val="${kv#*=}"
    _secret_safe "${key}" || return 1
    enc="$(printf '%s' "${val}" | base64 | tr -d '\n')" || return 1
    data="${data}${sep}\"${key}\":\"${enc}\""
    sep=","
  done
  # labels only when given: an empty "labels":{} would be an apply-time no-op noise in last-applied
  printf '{"apiVersion":"v1","kind":"Secret","metadata":{"name":"%s","namespace":"%s"%s},"type":"%s","data":{%s}}\n' \
    "${name}" "${ns}" "${labels:+,\"labels\":{${labels}\}}" "${type}" "${data}"
}

# _secret_safe <text>: refuse anything outside [A-Za-z0-9._/-] and the empty string.
_secret_safe() {
  case "${1:-}" in
    ""|*[!A-Za-z0-9._/-]*) echo "secret_manifest: unsafe or empty name/key/label/type (value not shown)" >&2; return 1 ;;
  esac
}

# secret_create / secret_apply take secret_manifest's arguments. create fails when the Secret exists (the
# call sites guard it with `kubectl get secret`); apply creates or updates (replaces
# `create secret --dry-run=client -o yaml | kubectl apply -f -`). The manifest goes over kubectl stdin.
secret_create() {
  local m
  m="$(secret_manifest "$@")" || return 1
  printf '%s\n' "${m}" | kubectl create -f -
}

secret_apply() {
  local m
  m="$(secret_manifest "$@")" || return 1
  printf '%s\n' "${m}" | kubectl apply -f -
}

# secret_patch [--type merge|json] [--op add|replace] <namespace> <name> KEY=VALUE...: D-1006-SECRET-STDIN (#1006).
# Set data keys of an existing Secret without a value on any argv (`kubectl patch secret -p '{...value...}'` puts
# the base64 value on the host kubectl argv, and base64 is not protection). The patch is built here (builtins
# only) from base64 values and goes to kubectl over stdin via `--patch-file /dev/stdin` (kubectl >= 1.24; the repo
# pins v1.35.7, VERSIONS.md). --type merge (default) sends {"data":{K:b64}} (sets or adds); --type json sends one
# add or replace op per key at /data/K (add fails when /data is absent, replace when K is absent: callers that
# need both try replace, then add). Keys are [A-Za-z0-9._-] only (no `/`, so no JSON-pointer escaping); the
# value is arbitrary bytes, safe because only base64 reaches the patch. kubectl prints its usual "patched" line.
secret_patch() {
  local ptype=merge op=add ns name kv key enc body="" sep=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --type) ptype="${2-}"; shift 2 || return 1 ;;
      --op) op="${2-}"; shift 2 || return 1 ;;
      *) break ;;
    esac
  done
  case "${ptype}:${op}" in merge:add|json:add|json:replace) ;; *) echo "secret_patch: unsupported --type/--op" >&2; return 1 ;; esac
  if [ "$#" -lt 3 ]; then
    echo "secret_patch: usage: [--type merge|json] [--op add|replace] <namespace> <name> KEY=VALUE..." >&2
    return 1
  fi
  ns="$1"; name="$2"; shift 2
  _secret_safe "${ns}" && _secret_safe "${name}" || return 1
  for kv in "$@"; do
    case "${kv}" in
      *=*) ;;
      *) echo "secret_patch: argument is not KEY=VALUE" >&2; return 1 ;;
    esac
    key="${kv%%=*}"
    _secret_safe "${key}" || return 1
    case "${key}" in */*) echo "secret_patch: key must not contain /" >&2; return 1 ;; esac
    enc="$(printf '%s' "${kv#*=}" | base64 | tr -d '\n')" || return 1
    if [ "${ptype}" = json ]; then
      body="${body}${sep}{\"op\":\"${op}\",\"path\":\"/data/${key}\",\"value\":\"${enc}\"}"
    else
      body="${body}${sep}\"${key}\":\"${enc}\""
    fi
    sep=","
  done
  if [ "${ptype}" = json ]; then
    body="[${body}]"
  else
    body="{\"data\":{${body}}}"
  fi
  printf '%s\n' "${body}" | kubectl patch secret "${name}" -n "${ns}" --type "${ptype}" --patch-file /dev/stdin
}

# --- SeaweedFS S3 identities (D-s3auth, 2026-10-16) ---------------------------------------
# One identity per client (loki, tempo, velero, cnpg, etcd, gitea), each scoped to its own bucket. The
# client Secrets are the single source of truth; storage/seaweedfs-s3-config (the server JSON,
# key seaweedfs_s3_config) and the Velero `cloud` credentials file are derived from them on
# every run, so a partial earlier run converges instead of diverging. No value is ever printed.

# s3_identity_spec <name>: "<namespace> <secret> <access-field> <secret-field> <bucket>".
s3_identity_spec() {
  case "$1" in
    loki)   echo "monitoring loki-s3-credentials S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY loki" ;;
    tempo)  echo "monitoring tempo-s3-credentials S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY tempo" ;;
    velero) echo "storage velero-s3-credentials access-key secret-key velero" ;;
    cnpg)   echo "database cnpg-s3-credentials ACCESS_KEY_ID ACCESS_SECRET_KEY cnpg-backup" ;;
    etcd)   echo "storage etcd-backup-s3-credentials ACCESS_KEY_ID ACCESS_SECRET_KEY etcd-backup" ;;
    gitea)  echo "devtools gitea-backup-s3-credentials ACCESS_KEY_ID ACCESS_SECRET_KEY gitea-backup" ;;
    *) return 1 ;;
  esac
}

# db_login_ok <role> <database> <password>: D-1129-DB-LOGIN (#1129). Password login to narwhal-db over TCP
# (the -rw Service, so pg_hba asks for SCRAM; the pod's local socket would accept anything). The password goes
# over `kubectl exec -i` stdin into PGPASSWORD: not on any argv, and SCRAM never sends it to the server, so it
# cannot reach the server log. An empty password is refused. Retries DB_LOGIN_ATTEMPTS times, 6s apart.
db_login_ok() {
  local role="$1" db="$2" pw="$3" primary attempt err why attempts="${DB_LOGIN_ATTEMPTS:-10}"
  if [ -z "${pw}" ]; then
    echo "db_login_ok: empty password for role ${role}" >&2
    return 1
  fi
  for attempt in $(seq 1 "${attempts}"); do
    # Looked up on every attempt, as 07-cnpg.sh does: a switchover moves the label and removes the old pod.
    primary=$(kubectl get pod -n database -l cnpg.io/cluster=narwhal-db,role=primary \
      -o jsonpath='{.items[0].metadata.name}' 2>/dev/null) || primary=""
    if [ -z "${primary}" ]; then
      why="no primary pod for narwhal-db"
    elif err=$(printf '%s\n' "${pw}" | kubectl exec -i -n database "${primary}" -c postgres -- \
        sh -c 'echo db-login-exec >&2; IFS= read -r PGPASSWORD && export PGPASSWORD && exec psql -w -h narwhal-db-rw.database.svc.cluster.local -U "$1" -d "$2" -c "SELECT 1"' \
        sh "${role}" "${db}" 2>&1 >/dev/null); then
      return 0
    else
      # The captured stderr is only classified, never printed.
      case "${err}" in
        *"password authentication failed"*) why="login rejected" ;;
        *db-login-exec*) why="psql could not connect (not a password rejection)" ;;
        *) why="cannot exec in primary pod ${primary}" ;;
      esac
    fi
    echo "  DB login as ${role}: ${why} (attempt ${attempt}/${attempts})" >&2
    [ "${attempt}" -lt "${attempts}" ] && sleep 6
  done
  return 1
}

# harbor_jobservice_sync: D-1129-JOBSERVICE (#1129). harbor-jobservice fetches the database config from harbor-core
# when it starts and keeps its own pool, so it needs a restart after core has the new password, and nothing in the
# pod shows which password it holds. Its pod template is stamped with the resourceVersion of harbor-db-credentials:
# a changed Secret changes the template (restart), an unchanged one is a no-op patch (no restart), and a run that
# stopped half way converges. Call it only AFTER harbor-core is verified, or jobservice reads the old value again.
# Cost: one restart on the first run over an existing or fresh install; running jobs are interrupted. Argo CD does
# not render the annotation, so it leaves it alone. Escape hatch: kubectl rollout restart deployment/harbor-jobservice.
harbor_jobservice_sync() {
  local version
  version=$(kubectl get secret harbor-db-credentials -n devtools -o jsonpath='{.metadata.resourceVersion}') || return 1
  [ -n "${version}" ] || return 1
  kubectl patch deployment harbor-jobservice -n devtools \
    -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"narwhal.io/db-secret-version\":\"${version}\"}}}}}" || return 1
  kubectl rollout status deployment/harbor-jobservice -n devtools --timeout=600s
}

# pods_env_is <ns> <selector> <container> <VAR> <value>: D-1129-RUNNING-VALUE (#1129). 0 only when at least one
# Running, non-terminating pod matches and each of them holds <value> in its environment variable <VAR>. An env
# var from a Secret is fixed at container start, so this is what tells a restarted app from a stale one, also
# after a run that stopped between the Secret update and the restart. The value goes over stdin and is compared
# by the shell builtin. Anything that cannot be read counts as stale.
pods_env_is() {
  local ns="$1" selector="$2" container="$3" var="$4" value="$5" pods pod
  [ -n "${value}" ] || return 1
  pods=$(kubectl get pod -n "${ns}" -l "${selector}" --field-selector=status.phase=Running \
    -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.deletionTimestamp}{"\n"}{end}') || return 1
  pods=$(printf '%s\n' "${pods}" | awk 'NF == 1 { print $1 }')
  [ -n "${pods}" ] || return 1
  for pod in ${pods}; do
    printf '%s\n' "${value}" | kubectl exec -i -n "${ns}" "${pod}" -c "${container}" -- \
      sh -c 'IFS= read -r want && eval "have=\${$1-}" && [ "${have}" = "${want}" ]' sh "${var}" >/dev/null 2>&1 || return 1
  done
}

# secret_exists <secret> <ns>: 0 present, 1 absent (kubectl NotFound only). Any other failure
# aborts the caller (return 2): a present-but-unreadable Secret must never look absent.
secret_exists() {
  local err rc=0 errf
  errf=$(mktemp) || return 2
  kubectl get secret "$1" -n "$2" -o name >/dev/null 2>"${errf}" || rc=$?
  err=$(cat "${errf}" 2>/dev/null || true)
  rm -f "${errf}"
  [ "${rc}" -eq 0 ] && return 0
  if [ "${rc}" -ne 127 ]; then
    case "${err}" in *"Error from server (NotFound)"*) return 1 ;; esac
  fi
  echo "ERROR: cannot check secret $2/$1 (kubectl failed, not NotFound)." >&2
  return 2
}

# s3_key_state <access> <secret>: absent (both empty) | default (the historic inline
# admin/admin pair) | usable | invalid. invalid covers a half-filled pair, one default half,
# and characters that would break the JSON/INI/env projections: callers fail closed on it.
s3_key_state() {
  if [ -z "$1" ] && [ -z "$2" ]; then echo absent; return 0; fi
  if [ -z "$1" ] || [ -z "$2" ]; then echo invalid; return 0; fi
  if [ "$1" = admin ] && [ "$2" = admin ]; then echo default; return 0; fi
  if [ "$1" = admin ] || [ "$2" = admin ]; then echo invalid; return 0; fi
  case "$1$2" in *[!A-Za-z0-9+/=_.-]*) echo invalid; return 0 ;; esac
  echo usable
}

# ensure_s3_identities: sets S3_IDENTITIES_CHANGED=true when any key was generated or replaced
# (informational only: the S3 restart decision is s3_sync_server_config, which compares the
# server config with what the running pods loaded, so a repaired or earlier-written config still
# rolls the server). Existing random keys are kept. Only absent -> generate and the exact default pair ->
# replace (once: afterwards the pair is no longer the default). A half-filled/odd pair or any
# Secret read error other than NotFound returns 1 (fail closed, never regenerate over data).
# shellcheck disable=SC2034  # S3_IDENTITIES_CHANGED is read by the sourcing script
ensure_s3_identities() {
  local name spec ns secret af sf bucket ak sk state i prev rc actions json=""
  local -a names=(loki tempo velero cnpg etcd gitea) aks=() sks=() buckets=()
  S3_IDENTITIES_CHANGED=false
  for name in "${names[@]}"; do
    spec=$(s3_identity_spec "${name}") || return 1
    read -r ns secret af sf bucket <<<"${spec}"
    rc=0; secret_exists "${secret}" "${ns}" || rc=$?
    if [ "${rc}" -eq 1 ]; then
      ak=""; sk=""; state=absent
    elif [ "${rc}" -ne 0 ]; then
      return 1
    else
      ak=$(read_secret_field "${secret}" "${ns}" "${af}") || return 1
      sk=$(read_secret_field "${secret}" "${ns}" "${sf}") || return 1
      state=$(s3_key_state "${ak}" "${sk}")
      # a Secret that exists with both fields empty/missing is corrupt, not absent: fail closed
      if [ "${state}" = absent ]; then state=invalid; fi
    fi
    # SeaweedFS maps identities by access key and the later one wins, so a key shared by two
    # clients would hand one of them the other's bucket. The first holder (loki, tempo, velero,
    # cnpg, etcd, gitea order) keeps its pair; later holders are rotated like the default.
    if [ "${state}" = usable ]; then
      for prev in ${aks[@]+"${aks[@]}"}; do
        if [ "${prev}" = "${ak}" ]; then state=duplicate; break; fi
      done
    fi
    case "${state}" in
      usable) echo "  s3 identity ${name}: keeping existing keys" >&2 ;;
      absent|default|duplicate)
        ak=$(openssl rand -hex 10 | tr a-f A-F) || return 1
        sk=$(openssl rand -hex 24) || return 1
        S3_IDENTITIES_CHANGED=true
        if [ "${state}" = default ]; then
          echo "  s3 identity ${name}: replacing the default admin/admin pair with generated keys" >&2
        elif [ "${state}" = duplicate ]; then
          echo "  s3 identity ${name}: duplicate access key shared with another client, rotating it" >&2
        else
          echo "  s3 identity ${name}: generated new keys" >&2
        fi ;;
      *)
        echo "ERROR: secret ${ns}/${secret} holds a partial, empty or unsupported S3 key pair; refusing to regenerate. Fix or delete it by hand." >&2
        return 1 ;;
    esac
    aks+=("${ak}"); sks+=("${sk}"); buckets+=("${bucket}")
  done

  if [ "$(printf '%s\n' "${aks[@]}" | sort -u | wc -l | tr -d ' ')" -ne "${#names[@]}" ]; then
    echo "ERROR: S3 access keys are not unique across identities; refusing to render seaweedfs_s3_config." >&2
    return 1
  fi

  for name in "${names[@]}"; do
    spec=$(s3_identity_spec "${name}")
    kubectl create namespace "${spec%% *}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null || return 1
  done

  for i in "${!names[@]}"; do
    # D-etcd-s3 / D-gitea-s3: backup jobs only upload, list and expire; without Read they cannot fetch
    # a stored archive. SeaweedFS still allows DeleteObject under Write (#1178, #1207).
    actions="\"Write:${buckets[$i]}\",\"List:${buckets[$i]}\""
    if [ "${names[$i]}" != gitea ]; then
      [ "${names[$i]}" = etcd ] || actions="\"Read:${buckets[$i]}\",${actions},\"Tagging:${buckets[$i]}\""
    fi
    json+="${json:+,}{\"name\":\"${names[$i]}\",\"credentials\":[{\"accessKey\":\"${aks[$i]}\",\"secretKey\":\"${sks[$i]}\"}],\"actions\":[${actions}]}"
  done
  # D-s3ops-5: the key-bearing temp file is removed on success, apply failure and TERM/INT. Only
  # the write+apply section runs in a subshell (its own trap, the caller's is untouched);
  # S3_IDENTITIES_CHANGED and the arrays stay in this shell. Cost: SIGKILL still leaks the file.
  (
    tmp=$(mktemp) || exit 1
    trap 'rm -f "${tmp}"' EXIT
    trap 'exit 143' INT TERM
    for i in "${!names[@]}"; do
      name="${names[$i]}"
      read -r ns secret af sf bucket <<<"$(s3_identity_spec "${name}")"
      # D-s3apply-5: encode first and check the status; inside "$(...)" a failing base64 would leave
      # an empty value that printf happily writes and apply then wipes the live credentials with.
      b_ak=$(s3_b64 "${aks[$i]}") && b_sk=$(s3_b64 "${sks[$i]}") && b_cloud= && {
        [ "${name}" != velero ] || {
          # printf -v, not "$(...)": a command substitution would strip the final LF the old `cloud: |` block kept
          printf -v cloud_file '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n' "${aks[$i]}" "${sks[$i]}"
          b_cloud=$(s3_b64 "${cloud_file}")
        }
      } || { echo "ERROR: could not base64-encode the S3 credentials of ${name}; nothing was applied for it." >&2; exit 1; }
      {
        printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\n  namespace: %s\n' "${secret}" "${ns}"
        # D-s3apply-4: base64 `data`, not `stringData`. The API server converts stringData to data on
        # write, so under server-side apply the manager would own a field that never persists and a
        # key dropped here could linger; `data` makes the manager own exactly these keys. It also
        # keeps an all-digit or leading-zero key a string (D-s3ops-5).
        printf '  labels:\n    narwhal.io/s3-identity: %s\ntype: Opaque\ndata:\n' "${name}"
        printf '  %s: %s\n  %s: %s\n' "${af}" "${b_ak}" "${sf}" "${b_sk}"
        if [ "${name}" = velero ]; then
          # velero-plugin-for-aws reads this AWS credentials-file blob (key `cloud`)
          printf '  cloud: %s\n' "${b_cloud}"
        fi
      } >"${tmp}" || exit 1
      s3_apply_secret "${tmp}" "${ns}" "${secret}" || exit 1
    done
    b_cfg=$(s3_b64 "{\"identities\":[${json}]}") ||
      { echo "ERROR: could not base64-encode the SeaweedFS S3 server config; nothing was applied for it." >&2; exit 1; }
    {
      printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: seaweedfs-s3-config\n  namespace: storage\n'
      printf 'type: Opaque\ndata:\n'
      printf '  seaweedfs_s3_config: %s\n' "${b_cfg}"
    } >"${tmp}" || exit 1
    s3_apply_secret "${tmp}" storage seaweedfs-s3-config || exit 1
  ) || return 1
}

# s3_apply_secret <file> <namespace> <secret> -- applies a key-bearing Secret server-side so the keys are
# not copied into the kubectl.kubernetes.io/last-applied-configuration annotation (#415).
# D-s3apply-1: --force-conflicts is deliberate. This script is the only intended writer of these
#   Secrets (D-s3auth) and its values are authoritative (rotation of a default/duplicate key must win
#   over the old client-side-apply owner "kubectl-client-side-apply"); without it the first rotation
#   after the switch would fail with a field conflict. Cost: it also overrides an ad-hoc edit.
# D-s3apply-2: field manager name is fixed (narwhal-s3-identities) so ownership is stable across reruns.
# D-s3apply-3: objects created by the old client-side apply still carry the plaintext annotation;
#   it is removed after every apply (the object exists by then; `annotate key-` on an absent
#   annotation is a no-op success). A real failure fails the run (fail closed): leaving the old keys
#   in the annotation would defeat #415. The message carries no key.
s3_apply_secret() {
  kubectl apply -f "$1" --server-side --field-manager=narwhal-s3-identities --force-conflicts >/dev/null || return 1
  kubectl annotate secret "$3" -n "$2" kubectl.kubernetes.io/last-applied-configuration- >/dev/null 2>&1 || {
    echo "ERROR: could not clear the last-applied annotation of secret ${2}/${3}; it may still hold the previous keys. Remove it by hand and rerun." >&2
    return 1
  }
}

# s3_b64 <value> -- base64 on one line (GNU base64 wraps at 76 columns); fails on an encoder error or
# empty output. Callers assign the result to a variable and check the status (a command substitution
# inside printf arguments would hide the failure).
s3_b64() {
  local o
  o=$(printf '%s' "$1" | base64) && [ -n "${o}" ] || return 1
  printf '%s' "${o//$'\n'/}"
}

# is_cidr <value> -- strict IPv4 CIDR (octets <= 255, prefix 0-32).
is_cidr() {
  local ip prefix o
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || return 1
  ip="${1%/*}"; prefix="${1#*/}"
  [ "${prefix}" -le 32 ] || return 1
  for o in ${ip//./ }; do [ "$((10#${o}))" -le 255 ] || return 1; done
}

# resolve_apisix_admin_cidr -- prints the pod CIDR allowed to reach the APISIX Admin API.
# Deliberately NOT POD_NETWORK_CIDR: that value also drives pod-cidr-consistency-check, NFS
# exports and trusted proxies, and a legacy Cilium pool (Kakao: 10.0.0.0/8 pool, CiliumNodes
# 10.0.x.0/24) differs from it. Order (D1): APISIX_ADMIN_CIDR env -> cilium-config with
# ipam=cluster-pool -> cluster-pool-ipv4-cidr -> kubeadm-config podSubnet -> chart default
# 10.244.0.0/16. Defaulting happens only when a ConfigMap is NotFound; any other kubectl
# error, an unparsable value or a multi-CIDR pool returns non-zero (fail closed): silently
# defaulting on a live cluster re-creates the Admin API 403 (ResourceSyncAborted).
resolve_apisix_admin_cidr() {
  local cidr="${APISIX_ADMIN_CIDR:-}" out err ipam
  err=$(mktemp)
  if [ -z "${cidr}" ]; then
    if out=$(kubectl -n kube-system get configmap cilium-config \
        -o 'jsonpath={.data.ipam}{"\t"}{.data.cluster-pool-ipv4-cidr}' 2>"${err}"); then
      ipam="${out%%$'\t'*}"
      [ "${ipam}" = cluster-pool ] && cidr="${out#*$'\t'}"
    elif ! grep -q 'Error from server (NotFound)' "${err}"; then
      echo "ERROR: cannot read configmap/cilium-config: $(head -c 200 "${err}")" >&2
      rm -f "${err}"; return 1
    fi
  fi
  if [ -z "${cidr}" ]; then
    if out=$(kubectl -n kube-system get configmap kubeadm-config \
        -o 'jsonpath={.data.ClusterConfiguration}' 2>"${err}"); then
      cidr=$(printf '%s\n' "${out}" | awk '/^[[:space:]]*podSubnet:/ {print $2; exit}')
    elif ! grep -q 'Error from server (NotFound)' "${err}"; then
      echo "ERROR: cannot read configmap/kubeadm-config: $(head -c 200 "${err}")" >&2
      rm -f "${err}"; return 1
    fi
  fi
  rm -f "${err}"
  cidr="${cidr:-10.244.0.0/16}"
  if ! is_cidr "${cidr}"; then
    echo "ERROR: APISIX admin allowlist '${cidr}' is not a single IPv4 CIDR; set APISIX_ADMIN_CIDR" >&2
    return 1
  fi
  printf '%s\n' "${cidr}"
}

# --- APISIX Admin API keys (Secret platform-system/apisix-admin-key, fields key + viewer) ---
# The upstream APISIX/ingress-controller chart defaults are public. They are recognised by
# sha256 only (D-apisix-key: no key literal in git, not even the one to refuse) and are never
# reused: anything matching is replaced by a fresh random key, which is also the rotation path.
APISIX_DEFAULT_KEY_SHA256S="477a2767fa27931db11a3581100a4124b5720f6b6468ddd64062170cec157185 228ab1b6080ec4178302ba76f9fa4af4f2dc14fc105a364b324bdb9045af03a1"

# apisix_key_usable <value>: succeeds for a real, non-default key. Empty values, env
# placeholders (`${{APISIX_ADMIN_KEY}}`) and the public upstream defaults fail.
apisix_key_usable() {
  local h
  case "$1" in ''|*'{'*|*'$'*) return 1 ;; esac
  h=$(printf '%s' "$1" | openssl dgst -sha256 -r | cut -d' ' -f1)
  case " ${APISIX_DEFAULT_KEY_SHA256S} " in *" ${h} "*) return 1 ;; esac
  return 0
}

# apisix_cm_key <admin|viewer>: literal key of that role in configmap/apisix, "" when absent or
# on any error. Layout is a YAML list where `- key: <k>` precedes `name: <role>` (name may be
# quoted): remember the last `- key:` and print it on the matching name line.
apisix_cm_key() {
  kubectl get configmap apisix -n platform-system -o jsonpath='{.data.config\.yaml}' 2>/dev/null \
    | awk -v role="$1" '/^[[:space:]]*-[[:space:]]*key:/ {k=$3; gsub(/"/, "", k)} $0 ~ "^[[:space:]]*name:[[:space:]]*\"?" role "\"?[[:space:]]*$" && !f {print k; f=1}' || true
}

# shellcheck disable=SC2034  # outputs are read by the sourcing script
# resolve_apisix_keys: sets APISIX_ADMIN_KEY / APISIX_VIEWER_KEY and APISIX_KEYS_GENERATED
# (true when either was newly generated, i.e. consumers must restart). Per role: the existing
# Secret value, else the bootstrap configmap literal, else a new `openssl rand -hex 16`; a
# default/placeholder/empty value is skipped. A non-NotFound Secret read error returns 1
# (fail closed, never regenerate over real credentials). Never prints values.
resolve_apisix_keys() {
  local role field var v
  APISIX_KEYS_GENERATED=false
  for role in admin viewer; do
    field=key; var=APISIX_ADMIN_KEY
    if [ "${role}" = viewer ]; then field=viewer; var=APISIX_VIEWER_KEY; fi
    v=$(read_secret_field apisix-admin-key platform-system "${field}") || return 1
    apisix_key_usable "${v}" || v=$(apisix_cm_key "${role}")
    if ! apisix_key_usable "${v}"; then
      v=$(openssl rand -hex 16)
      APISIX_KEYS_GENERATED=true
    fi
    printf -v "${var}" '%s' "${v}"
  done
}

# Wait for Kubernetes API server to be reachable
wait_for_api_server() {
  local max_attempts="${1:-30}"
  echo "Waiting for API server..."
  for i in $(seq 1 "${max_attempts}"); do
    if kubectl get nodes &>/dev/null; then
      echo "API server is reachable"
      return 0
    fi
    echo "  Attempt ${i}/${max_attempts}: API server not ready, waiting 10s..."
    sleep 10
  done
  echo "ERROR: API server did not become ready after ${max_attempts} attempts"
  return 1
}

# Ensure a Kubernetes namespace exists
ensure_namespace() {
  local ns="$1"
  kubectl create namespace "${ns}" --dry-run=client -o yaml | kubectl apply -f -
}

# Ensure a secret key exists (create with random value if absent)
# Usage: ensure_secret_key <namespace> <secret-name> <key>
ensure_secret_key() {
  local ns="$1"
  local secret="$2"
  local key="$3"
  if ! kubectl get secret "${secret}" -n "${ns}" &>/dev/null; then
    return 1
  fi
  if ! kubectl get secret "${secret}" -n "${ns}" -o jsonpath="{.data.${key}}" 2>/dev/null | grep -q .; then
    local value
    value=$(generate_password)
    secret_patch --type json --op add "${ns}" "${secret}" "${key}=${value}"
  fi
}

# s3_sync_server_config: SeaweedFS reads its identities file once at start (no hot reload).
# Compare sha256 of storage/seaweedfs-s3-config with the pod-template annotation
# narwhal.io/s3-config-sha256 of Deployment seaweedfs-s3 and patch it when they differ; the
# patch changes the pod template, which is the rollout. Idempotent, independent of which run
# wrote which Secret (partial failures and 07-before-08-4 both converge). No Deployment yet
# (07, or first 08-4 run before helm) is a no-op; any other read error fails closed.
s3_sync_server_config() {
  local cfg sum cur err rc=0 errf
  cfg=$(read_secret_field seaweedfs-s3-config storage seaweedfs_s3_config) || return 1
  [ -n "${cfg}" ] || { echo "ERROR: storage/seaweedfs-s3-config is missing or empty." >&2; return 1; }
  sum=$(printf '%s' "${cfg}" | openssl dgst -sha256 -r | cut -d' ' -f1) || return 1
  errf=$(mktemp) || return 1
  cur=$(kubectl get deployment seaweedfs-s3 -n storage \
    -o 'jsonpath={.spec.template.metadata.annotations.narwhal\.io/s3-config-sha256}' 2>"${errf}") || rc=$?
  err=$(cat "${errf}" 2>/dev/null || true)
  rm -f "${errf}"
  if [ "${rc}" -ne 0 ]; then
    case "${err}" in
      *"Error from server (NotFound)"*) return 0 ;;
      *) echo "ERROR: cannot read Deployment storage/seaweedfs-s3." >&2; return 1 ;;
    esac
  fi
  if [ "${cur}" = "${sum}" ]; then return 0; fi
  echo "  seaweedfs-s3 runs a different identities file; rolling it" >&2
  kubectl patch deployment seaweedfs-s3 -n storage --type=merge \
    -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"narwhal.io/s3-config-sha256\":\"${sum}\"}}}}}" >/dev/null
}

# guard_s3_auth_cutover (D-s3ops-4, #414): read-only pre-flight for 08-4. Enabling S3 auth on a
# live anonymous seaweedfs-s3 while Loki/Tempo do not yet consume their new keys locks them out
# at the next restart. Allowed: no Deployment yet (clean install, NotFound only), a server whose
# command+args (any container) hold a non-empty -config= (re-run), or an anonymous server whose
# Loki and Tempo StatefulSets (monitoring) both reference their S3 Secret via envFrom (staged
# cutover, runbook step 2 done); a client whose StatefulSet is NotFound is not installed and
# cannot be locked out. Otherwise abort unless NARWHAL_ALLOW_S3_AUTH_CUTOVER=true, which
# bypasses ONLY that transition abort, never a kubectl/RBAC/parse error (fail closed).
# Why not Secret existence: 07's ensure_s3_identities creates both Secrets before 08-4 runs, so
# on a full Phase 2 re-run that test always passed. Cost: envFrom proves the workload is wired,
# not that its pods restarted and loaded the keys; the runbook gate owns that.
guard_s3_auth_cutover() {
  local out err errf rc=0 name refs cfg_re='-config=[^"[:space:]]' notconsuming=""
  errf=$(mktemp) || return 1
  out=$(kubectl get deployment seaweedfs-s3 -n storage -o \
    'jsonpath={range .spec.template.spec.containers[*]}{.name}{"\t"}{.command}{"\t"}{.args}{"\n"}{end}' \
    2>"${errf}") || rc=$?
  err=$(cat "${errf}" 2>/dev/null || true)
  if [ "${rc}" -ne 0 ]; then
    rm -f "${errf}"
    case "${err}" in
      *"Error from server (NotFound)"*) return 0 ;;
      *) echo "ERROR: cannot read Deployment storage/seaweedfs-s3: ${err:0:200}" >&2; return 1 ;;
    esac
  fi
  case "${out}" in
    ?*$'\t'*$'\t'*) ;;
    *) rm -f "${errf}"; echo "ERROR: cannot parse the container spec of Deployment storage/seaweedfs-s3." >&2; return 1 ;;
  esac
  if [[ "${out}" =~ ${cfg_re} ]]; then rm -f "${errf}"; return 0; fi
  for name in loki tempo; do
    rc=0
    refs=$(kubectl get statefulset "${name}" -n monitoring -o \
      'jsonpath={range .spec.template.spec.containers[*]}{range .envFrom[*]}{.secretRef.name}{"\n"}{end}{end}' \
      2>"${errf}") || rc=$?
    err=$(cat "${errf}" 2>/dev/null || true)
    if [ "${rc}" -ne 0 ]; then
      case "${err}" in
        *"Error from server (NotFound)"*) continue ;;
        *) rm -f "${errf}"; echo "ERROR: cannot read StatefulSet monitoring/${name}: ${err:0:200}" >&2; return 1 ;;
      esac
    fi
    case $'\n'"${refs}"$'\n' in
      *$'\n'"${name}-s3-credentials"$'\n'*) ;;
      *) notconsuming="${notconsuming:+${notconsuming} }${name}" ;;
    esac
  done
  rm -f "${errf}"
  [ -n "${notconsuming}" ] || return 0
  if [ "${NARWHAL_ALLOW_S3_AUTH_CUTOVER:-}" = true ]; then
    echo "WARNING: NARWHAL_ALLOW_S3_AUTH_CUTOVER=true: enabling S3 auth while ${notconsuming} do not consume their S3 credential Secrets." >&2
    return 0
  fi
  echo "ERROR: existing SeaweedFS S3 has no -config; Loki/Tempo do not consume their S3 credential Secrets yet. Follow docs/runbooks/seaweedfs-s3-auth.md before enabling auth. Approved immediate cutover only: NARWHAL_ALLOW_S3_AUTH_CUTOVER=true." >&2
  return 1
}

# gitea_upsert_keycloak_source <gitea_pod> <client_secret> <discovery_url>
# D-GITEA-OAUTH (2026-10-27, #491): Gitea browser login uses Gitea's own 'keycloak' OAuth2
# source instead of X-WEBAUTH-USER reverse-proxy auth.
# Reason: once any user links to the source, DeleteSource refuses with ErrSourceInUse (and
# `gitea admin auth delete` only accepts --id, so the old `delete --name keycloak` never ran
# and `add-oauth` failed on every re-run with ErrSourceAlreadyExist, so a later secret rotation
# or group-map change could never be applied). Look up the source ID by exact Name=='keycloak'
# and update-oauth in place (passing --skip-local-2fa on every update because runUpdateOauth
# clears TwoFactorPolicy whenever that flag is absent), or add-oauth when absent. Never logs the
# client secret or discards gitea CLI stderr. --group-team-map-removal makes the team map
# two-way: on login a user is removed from a mapped team whose group it no longer has (only the
# teams named in the map are touched), so developer -> viewer in Keycloak drops write access.
# Cost: a member added to narwhal/Developers or narwhal/Viewers by hand is removed at their next
# OAuth login unless they hold the mapped Keycloak group; grant those teams through Keycloak
# groups (Owners and every unmapped team are left alone).
# D-GITEA-OAUTH-STDIN (#1147): apiserver audit events keep the exec arguments (requestURI), so the client
# secret is not one of them. It goes over `kubectl exec -i` stdin; the pod's shell reads it and appends
# --secret. It is then on no node command line and in no request URI. Cost: the Gitea CLI takes it only as a
# flag, so it is on the process list inside the Gitea pod while the command runs. A secret with a newline
# would be cut at it, so it is refused.
# Cost: two kubectl exec calls per run (auth list + update-oauth/add-oauth); callers keep their
# existing WARN-and-continue behaviour when Gitea is not ready.
# Escape hatch: manual `gitea admin auth update-oauth --id <id> ...` inside the Gitea pod.
gitea_upsert_keycloak_source() {
  local pod="$1" secret="$2" discovery_url="$3" list_out id
  local -a common_flags=(
    --provider openidConnect
    --key gitea
    --auto-discover-url "${discovery_url}"
    --group-claim-name groups
    --admin-group cluster-admin
    --restricted-group guest
    --group-team-map '{"developer":{"narwhal":["Developers"]},"viewer":{"narwhal":["Viewers"]}}'
    --group-team-map-removal
    --skip-local-2fa
    --scopes "openid profile email groups"
  )
  if [[ "${secret}" == *$'\n'* ]]; then
    echo "WARN: the Gitea client secret holds a newline; OAuth source left unchanged" >&2
    return 1
  fi
  if ! list_out=$(kubectl exec -n devtools "${pod}" -- /app/gitea/gitea admin auth list); then
    echo "WARN: could not list Gitea auth sources in ${pod}" >&2
    return 1
  fi
  id=$(awk 'NR > 1 && $2 == "keycloak" && !found { print $1; found = 1 }' <<< "${list_out}")
  if [ -n "${id}" ]; then
    printf '%s\n' "${secret}" | kubectl exec -i -n devtools "${pod}" -- \
      sh -c 'IFS= read -r POD_OIDC_SECRET && exec "$@" --secret "$POD_OIDC_SECRET"' sh \
      /app/gitea/gitea admin auth update-oauth --id "${id}" "${common_flags[@]}" \
      && echo "Gitea OAuth source 'keycloak' updated (id=${id})"
  else
    printf '%s\n' "${secret}" | kubectl exec -i -n devtools "${pod}" -- \
      sh -c 'IFS= read -r POD_OIDC_SECRET && exec "$@" --secret "$POD_OIDC_SECRET"' sh \
      /app/gitea/gitea admin auth add-oauth --name keycloak "${common_flags[@]}" \
      && echo "Gitea OAuth source 'keycloak' created"
  fi
}
