#!/usr/bin/env bash
# pull-etcd-snapshot.sh (#1178 follow-up; checked by R519): copy the newest encrypted control-plane
# etcd snapshot (`etcd-<UTC>.snap.cms`) from SeaweedFS bucket `etcd-backup` to the operator's host.
#
# Why (owner decision 2026-12-27): CronJob `storage/etcd-snapshot` stores encrypted snapshots inside
# the cluster's own SeaweedFS; losing the cluster or its storage loses the snapshots too.
#
# Security boundaries:
# - Never needs, asks for or accepts the recipient private key: copies the CMS ciphertext as-is.
# - Read-only access through a `kubectl port-forward` to `storage/seaweedfs-filer-0` on a free local
#   port (`:8888`, runbook 5.2); never reads S3 credentials and puts no credential on a command line.
# - Verifies Content-Length, MD5 against the filer's ETag, SHA-256 against the `upload` container's
#   `snapshot OK` log line when that line is available, and CMS EnvelopedData DER framing before an
#   atomic rename into the 0700 target directory (files 0600).
#
# Exit codes:
#   0  snapshot pulled (or already up to date), `--status` fresh, or agent install/uninstall ok
#   1  fetch/verification failed, `--status` stale or missing, or foreign LaunchAgent file refused
#   2  invalid option or unexpected/missing kubectl context
#   3  cluster API unreachable (for example Vagrant VM powered off)
set -euo pipefail
umask 077

AGENT_LABEL="io.narwhal.etcd-snapshot-pull"
MANAGED_MARKER="<!-- Managed by narwhal pull-etcd-snapshot.sh -->"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/$(basename "${BASH_SOURCE[0]}")"
TEMPLATE_PATH="${SCRIPT_DIR}/launchd/${AGENT_LABEL}.plist.template"

MODE="pull"
MODE_COUNT=0
KUBECONFIG_FILE=""
CONTEXT_OPT="${CONTEXT:-}"
EXPECTED_CONTEXT_OPT="${EXPECTED_CONTEXT:-}"
TARGET_DIR="${ETCD_SNAPSHOT_DIR:-${HOME}/narwhal-backups/etcd}"
KEEP="${KEEP:-14}"
MAX_AGE_HOURS="${MAX_AGE_HOURS:-48}"

usage() {
  cat >&2 <<EOF
usage: $0 [options]
  --kubeconfig FILE     kubeconfig file (default: \$KUBECONFIG or ~/.kube/config)
  --context NAME        kubectl context (default: \$CONTEXT or current-context)
  --dir DIR             local backup directory, mode 0700 (default: ~/narwhal-backups/etcd)
  --keep N              keep newest N valid snapshots after a new good pull (default: 14)
  --max-age-hours H     staleness threshold in hours for --status and notifications (default: 48)
  --status              print newest good local copy age; exit 1 if missing or older than limit
  --install-agent       install and load macOS launchd agent in ~/Library/LaunchAgents
  --uninstall-agent     unload and remove macOS launchd agent if managed by this script
EOF
}

die_usage() {
  echo "ERROR: $*" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --kubeconfig)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die_usage "--kubeconfig requires a file path"
      KUBECONFIG_FILE="$2"
      shift 2
      ;;
    --kubeconfig=*)
      KUBECONFIG_FILE="${1#*=}"
      [ -n "${KUBECONFIG_FILE}" ] || die_usage "--kubeconfig requires a file path"
      shift
      ;;
    --context)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die_usage "--context requires a context name"
      CONTEXT_OPT="$2"
      shift 2
      ;;
    --context=*)
      CONTEXT_OPT="${1#*=}"
      [ -n "${CONTEXT_OPT}" ] || die_usage "--context requires a context name"
      shift
      ;;
    --dir)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die_usage "--dir requires a directory path"
      TARGET_DIR="$2"
      shift 2
      ;;
    --dir=*)
      TARGET_DIR="${1#*=}"
      [ -n "${TARGET_DIR}" ] || die_usage "--dir requires a directory path"
      shift
      ;;
    --keep)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die_usage "--keep requires a positive integer"
      KEEP="$2"
      shift 2
      ;;
    --keep=*)
      KEEP="${1#*=}"
      shift
      ;;
    --max-age-hours)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die_usage "--max-age-hours requires a positive integer"
      MAX_AGE_HOURS="$2"
      shift 2
      ;;
    --max-age-hours=*)
      MAX_AGE_HOURS="${1#*=}"
      shift
      ;;
    --status)
      MODE="status"
      MODE_COUNT=$((MODE_COUNT + 1))
      shift
      ;;
    --install-agent)
      MODE="install"
      MODE_COUNT=$((MODE_COUNT + 1))
      shift
      ;;
    --uninstall-agent)
      MODE="uninstall"
      MODE_COUNT=$((MODE_COUNT + 1))
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die_usage "unknown argument: $1"
      ;;
  esac
done

[ "${MODE_COUNT}" -le 1 ] || die_usage "choose at most one of --status, --install-agent, --uninstall-agent"
case "${KEEP}" in
  ""|0*|*[!0-9]*) die_usage "--keep must be a positive integer (got '${KEEP}')" ;;
esac
case "${MAX_AGE_HOURS}" in
  ""|0*|*[!0-9]*) die_usage "--max-age-hours must be a positive integer (got '${MAX_AGE_HOURS}')" ;;
esac
[ -n "${TARGET_DIR}" ] || die_usage "--dir must not be empty"
case "${TARGET_DIR}" in
  \~/*) TARGET_DIR="${HOME}/${TARGET_DIR#\~/}" ;;
  \~) TARGET_DIR="${HOME}" ;;
esac

PF_PID=""
PF_LOG=""
HDR_FILE=""
GET_HDR_FILE=""
TMP_FILE=""
cleanup() {
  if [ -n "${PF_PID}" ]; then
    kill "${PF_PID}" 2>/dev/null || true
    wait "${PF_PID}" 2>/dev/null || true
  fi
  [ -z "${PF_LOG}" ] || rm -f "${PF_LOG}"
  [ -z "${HDR_FILE}" ] || rm -f "${HDR_FILE}"
  [ -z "${GET_HDR_FILE}" ] || rm -f "${GET_HDR_FILE}"
  [ -z "${TMP_FILE}" ] || rm -f "${TMP_FILE}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

md5_hex() {
  if command -v md5sum >/dev/null 2>&1; then
    md5sum < "$1" | awk '{ print tolower($1) }'
  elif command -v md5 >/dev/null 2>&1; then
    md5 -q "$1" | tr 'A-F' 'a-f'
  else
    openssl dgst -md5 "$1" | awk '{ print tolower($NF) }'
  fi
}

sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum < "$1" | awk '{ print tolower($1) }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 < "$1" | awk '{ print tolower($1) }'
  else
    openssl dgst -sha256 "$1" | awk '{ print tolower($NF) }'
  fi
}

# D1: Validate `etcd-YYYYMMDDTHHMMSSZ.snap.cms` and convert its UTC timestamp to epoch seconds in
# pure bash arithmetic so macOS (/bin/bash 3.2, BSD date) and Linux (GNU date) behave identically
# with zero subprocess forks. Cost: 25 lines of civil-calendar math; escape hatch: python3 strptime.
SNAP_EPOCH_OUT=0
snap_stamp_epoch() {
  local name="$1" stamp y m d hh mm ss max_d cy era yoe doy doe days
  case "${name}" in
    etcd-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z.snap.cms) ;;
    *) return 1 ;;
  esac
  [ "${#name}" -eq 30 ] || return 1
  stamp="${name#etcd-}"
  stamp="${stamp%.snap.cms}"
  y=$((10#${stamp:0:4}))
  m=$((10#${stamp:4:2}))
  d=$((10#${stamp:6:2}))
  hh=$((10#${stamp:9:2}))
  mm=$((10#${stamp:11:2}))
  ss=$((10#${stamp:13:2}))
  [ "${y}" -ge 1970 ] || return 1
  [ "${m}" -ge 1 ] && [ "${m}" -le 12 ] || return 1
  case "${m}" in
    1|3|5|7|8|10|12) max_d=31 ;;
    4|6|9|11) max_d=30 ;;
    2)
      if [ $((y % 4)) -eq 0 ] && { [ $((y % 100)) -ne 0 ] || [ $((y % 400)) -eq 0 ]; }; then
        max_d=29
      else
        max_d=28
      fi
      ;;
  esac
  [ "${d}" -ge 1 ] && [ "${d}" -le "${max_d}" ] || return 1
  [ "${hh}" -le 23 ] && [ "${mm}" -le 59 ] && [ "${ss}" -le 59 ] || return 1
  cy="${y}"
  if [ "${m}" -le 2 ]; then
    cy=$((cy - 1))
  fi
  if [ "${cy}" -ge 0 ]; then
    era=$((cy / 400))
  else
    era=$(( (cy - 399) / 400 ))
  fi
  yoe=$((cy - era * 400))
  if [ "${m}" -gt 2 ]; then
    doy=$(( (153 * (m - 3) + 2) / 5 + d - 1 ))
  else
    doy=$(( (153 * (m + 9) + 2) / 5 + d - 1 ))
  fi
  doe=$((yoe * 365 + yoe / 4 - yoe / 100 + doy))
  days=$((era * 146097 + doe - 719468))
  SNAP_EPOCH_OUT=$((days * 86400 + hh * 3600 + mm * 60 + ss))
  return 0
}

# Same CMS EnvelopedData BER framing check as CronJob `storage/etcd-snapshot` (`etcd-backup.yaml`).
check_cms_framing() {
  local file="$1" size head_hex tail_hex
  [ -f "${file}" ] && [ ! -L "${file}" ] || return 1
  size="$(wc -c < "${file}" | tr -d ' ')" || return 1
  [ -n "${size}" ] && [ "${size}" -gt 15 ] || return 1
  head_hex="$(head -c 13 "${file}" | od -An -v -tx1 | tr -d ' \n')" || return 1
  tail_hex="$(tail -c 2 "${file}" | od -An -v -tx1 | tr -d ' \n')" || return 1
  [ "${head_hex}" = "308006092a864886f70d010703" ] && [ "${tail_hex}" = "0000" ]
}

NEWEST_GOOD_NAME=""
NEWEST_GOOD_EPOCH=0
find_newest_good_local() {
  local quiet="${1:-0}" entry base best_name="" best_epoch=0
  NEWEST_GOOD_NAME=""
  NEWEST_GOOD_EPOCH=0
  [ -d "${TARGET_DIR}" ] && [ ! -L "${TARGET_DIR}" ] || return 0
  for entry in "${TARGET_DIR}"/etcd-*.snap.cms; do
    [ -e "${entry}" ] || continue
    [ -f "${entry}" ] && [ ! -L "${entry}" ] || continue
    base="${entry##*/}"
    snap_stamp_epoch "${base}" || continue
    if ! check_cms_framing "${entry}"; then
      if [ "${quiet}" -eq 0 ]; then
        echo "WARN: ignoring damaged local file ${base}" >&2
      fi
      continue
    fi
    if [ -z "${best_name}" ] || [ "${SNAP_EPOCH_OUT}" -gt "${best_epoch}" ]; then
      best_name="${base}"
      best_epoch="${SNAP_EPOCH_OUT}"
    fi
  done
  NEWEST_GOOD_NAME="${best_name}"
  NEWEST_GOOD_EPOCH="${best_epoch}"
}

notify_stale() {
  local msg="$1" safe_msg
  command -v osascript >/dev/null 2>&1 || return 0
  safe_msg="$(printf '%s' "${msg}" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g')"
  osascript -e "display notification \"${safe_msg}\" with title \"Narwhal etcd snapshot backup\"" >/dev/null 2>&1 || true
}

notify_if_stale() {
  local now_epoch max_age_sec age_sec age_hours
  find_newest_good_local 1
  [ -n "${NEWEST_GOOD_NAME}" ] || return 0
  now_epoch="$(date +%s)"
  max_age_sec=$((MAX_AGE_HOURS * 3600))
  age_sec=$((now_epoch - NEWEST_GOOD_EPOCH))
  if [ "${age_sec}" -lt 0 ]; then
    age_sec=0
  fi
  if [ "${age_sec}" -gt "${max_age_sec}" ]; then
    age_hours=$((age_sec / 3600))
    notify_stale "Newest etcd snapshot ${NEWEST_GOOD_NAME} is ${age_hours}h old (limit ${MAX_AGE_HOURS}h)."
  fi
}

run_status() {
  local now_epoch max_age_sec age_sec age_hours age_mins
  find_newest_good_local 0
  if [ -z "${NEWEST_GOOD_NAME}" ]; then
    echo "STALE: no good snapshot copy in ${TARGET_DIR} (limit ${MAX_AGE_HOURS}h)"
    exit 1
  fi
  now_epoch="$(date +%s)"
  max_age_sec=$((MAX_AGE_HOURS * 3600))
  age_sec=$((now_epoch - NEWEST_GOOD_EPOCH))
  if [ "${age_sec}" -lt 0 ]; then
    age_sec=0
  fi
  age_hours=$((age_sec / 3600))
  age_mins=$(( (age_sec % 3600) / 60 ))
  if [ "${age_sec}" -gt "${max_age_sec}" ]; then
    echo "STALE: newest good copy ${NEWEST_GOOD_NAME} is ${age_hours}h ${age_mins}m old (${age_sec}s > limit ${MAX_AGE_HOURS}h)"
    notify_stale "Newest etcd snapshot ${NEWEST_GOOD_NAME} is ${age_hours}h old (limit ${MAX_AGE_HOURS}h)."
    exit 1
  fi
  echo "OK: newest good copy ${NEWEST_GOOD_NAME} is ${age_hours}h ${age_mins}m old (${age_sec}s <= limit ${MAX_AGE_HOURS}h)"
  exit 0
}

# D2: Refuse ambient non-Narwhal contexts (and an implicit switch to `narwhal-kakao`, 2026-08-02
# lessons-log) before any API call so snapshots of another cluster never enter `TARGET_DIR` and
# evict the right cluster's history. Cost: custom context names require `EXPECTED_CONTEXT=<name>`.
KUBE_BASE=(kubectl)
KUBECTL=(kubectl)
RESOLVED_CONTEXT=""
CLUSTER_NAME=""
CLUSTER_SERVER=""
resolve_cluster_context() {
  local explicit_context=0 view_out
  command -v kubectl >/dev/null 2>&1 || { echo "ERROR: kubectl is required" >&2; exit 1; }
  KUBE_BASE=(kubectl)
  if [ -n "${KUBECONFIG_FILE}" ]; then
    [ -r "${KUBECONFIG_FILE}" ] || die_usage "kubeconfig is not readable: ${KUBECONFIG_FILE}"
    KUBE_BASE+=(--kubeconfig "${KUBECONFIG_FILE}")
  fi
  if [ -n "${CONTEXT_OPT}" ]; then
    RESOLVED_CONTEXT="${CONTEXT_OPT}"
    explicit_context=1
  else
    RESOLVED_CONTEXT="$("${KUBE_BASE[@]}" config current-context 2>/dev/null || true)"
    [ -n "${RESOLVED_CONTEXT}" ] || die_usage "kubectl has no current-context; pass --context <name> or set CONTEXT"
  fi
  view_out="$("${KUBE_BASE[@]}" config view --minify --context "${RESOLVED_CONTEXT}" \
    -o jsonpath='{.clusters[0].name}|{.clusters[0].cluster.server}' 2>/dev/null || true)"
  case "${view_out}" in
    *"|"*)
      CLUSTER_NAME="${view_out%%|*}"
      CLUSTER_SERVER="${view_out#*|}"
      ;;
    *)
      CLUSTER_NAME=""
      CLUSTER_SERVER=""
      ;;
  esac
  if [ -n "${EXPECTED_CONTEXT_OPT}" ]; then
    if [ "${RESOLVED_CONTEXT}" != "${EXPECTED_CONTEXT_OPT}" ]; then
      die_usage "unexpected kubectl context '${RESOLVED_CONTEXT}' (cluster: ${CLUSTER_NAME:-unknown}, server: ${CLUSTER_SERVER:-unknown}); expected '${EXPECTED_CONTEXT_OPT}'"
    fi
  elif [ "${explicit_context}" -eq 1 ]; then
    case "${RESOLVED_CONTEXT}" in
      narwhal|narwhal-oidc|narwhal-token|narwhal-kakao|narwhal-kakao-oidc|narwhal-kakao-token) ;;
      *)
        die_usage "unexpected kubectl context '${RESOLVED_CONTEXT}' (cluster: ${CLUSTER_NAME:-unknown}, server: ${CLUSTER_SERVER:-unknown}); expected a narwhal context (or set EXPECTED_CONTEXT)"
        ;;
    esac
  else
    case "${RESOLVED_CONTEXT}" in
      narwhal|narwhal-oidc|narwhal-token) ;;
      *)
        die_usage "unexpected current kubectl context '${RESOLVED_CONTEXT}' (cluster: ${CLUSTER_NAME:-unknown}, server: ${CLUSTER_SERVER:-unknown}); pass --context explicitly or switch to 'narwhal'"
        ;;
    esac
  fi
  [ -n "${CLUSTER_SERVER}" ] || die_usage "context '${RESOLVED_CONTEXT}' has no cluster server in kubeconfig"
  KUBECTL=("${KUBE_BASE[@]}" --context "${RESOLVED_CONTEXT}")
}

abs_existing_file() {
  local p="$1" dir_part
  case "${p}" in
    \~/*) p="${HOME}/${p#\~/}" ;;
    \~) p="${HOME}" ;;
  esac
  [ -r "${p}" ] || die_usage "file is not readable: ${p}"
  dir_part="$(cd "$(dirname "${p}")" && pwd)" || return 2
  printf '%s/%s\n' "${dir_part}" "$(basename "${p}")"
}

run_install_agent() {
  local raw_kc abs_kc abs_dir agents_dir logs_dir plist_path log_path tmp_plist uid_num updating=0
  command -v launchctl >/dev/null 2>&1 || { echo "ERROR: launchctl is required for --install-agent (macOS)" >&2; exit 1; }
  command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 1; }
  [ -r "${TEMPLATE_PATH}" ] || { echo "ERROR: plist template missing: ${TEMPLATE_PATH}" >&2; exit 1; }
  case "${HOME}" in
    /*) ;;
    *) echo "ERROR: HOME must be an absolute path (got '${HOME}')" >&2; exit 1 ;;
  esac
  if [ -n "${KUBECONFIG_FILE}" ]; then
    raw_kc="${KUBECONFIG_FILE}"
  elif [ -n "${KUBECONFIG:-}" ]; then
    case "${KUBECONFIG}" in
      *:*) die_usage "pass a single --kubeconfig FILE for --install-agent (KUBECONFIG contains ':')" ;;
    esac
    raw_kc="${KUBECONFIG}"
  else
    raw_kc="${HOME}/.kube/config"
  fi
  abs_kc="$(abs_existing_file "${raw_kc}")" || exit 2
  KUBECONFIG_FILE="${abs_kc}"
  resolve_cluster_context

  agents_dir="${HOME}/Library/LaunchAgents"
  logs_dir="${HOME}/Library/Logs"
  plist_path="${agents_dir}/${AGENT_LABEL}.plist"
  log_path="${logs_dir}/${AGENT_LABEL}.log"
  if [ -e "${plist_path}" ] || [ -L "${plist_path}" ]; then
    if [ -L "${plist_path}" ] || [ ! -f "${plist_path}" ] || ! grep -Fq "${MANAGED_MARKER}" "${plist_path}"; then
      echo "ERROR: refusing to overwrite foreign file: ${plist_path}" >&2
      exit 1
    fi
    updating=1
  fi
  [ ! -L "${TARGET_DIR}" ] || { echo "ERROR: target directory must not be a symlink: ${TARGET_DIR}" >&2; exit 1; }
  mkdir -p "${TARGET_DIR}"
  chmod 0700 "${TARGET_DIR}"
  abs_dir="$(cd "${TARGET_DIR}" && pwd)"
  mkdir -p "${agents_dir}" "${logs_dir}"

  for p in "${SCRIPT_PATH}" "${abs_kc}" "${abs_dir}" "${HOME}" "${log_path}"; do
    case "${p}" in
      /*) ;;
      *) echo "ERROR: expected absolute path, got '${p}'" >&2; exit 1 ;;
    esac
  done

  tmp_plist="$(mktemp "${agents_dir}/.${AGENT_LABEL}.plist.tmp.XXXXXXXX")"
  TPL_PATH="${TEMPLATE_PATH}" OUT_PATH="${tmp_plist}" \
    V_SCRIPT_PATH="${SCRIPT_PATH}" V_KUBECONFIG_PATH="${abs_kc}" \
    V_CONTEXT="${RESOLVED_CONTEXT}" V_TARGET_DIR="${abs_dir}" \
    V_KEEP="${KEEP}" V_MAX_AGE_HOURS="${MAX_AGE_HOURS}" \
    V_HOME="${HOME}" V_LOG_PATH="${log_path}" \
    python3 -c '
import os, pathlib, sys
from xml.sax.saxutils import escape
tpl = pathlib.Path(os.environ["TPL_PATH"]).read_text(encoding="utf-8")
pairs = {
  "__SCRIPT_PATH__": os.environ["V_SCRIPT_PATH"],
  "__KUBECONFIG_PATH__": os.environ["V_KUBECONFIG_PATH"],
  "__CONTEXT__": os.environ["V_CONTEXT"],
  "__TARGET_DIR__": os.environ["V_TARGET_DIR"],
  "__KEEP__": os.environ["V_KEEP"],
  "__MAX_AGE_HOURS__": os.environ["V_MAX_AGE_HOURS"],
  "__HOME__": os.environ["V_HOME"],
  "__LOG_PATH__": os.environ["V_LOG_PATH"],
}
for k, v in pairs.items():
  if k not in tpl:
    sys.exit(f"missing placeholder {k}")
  tpl = tpl.replace(k, escape(v))
if "__" in tpl:
  sys.exit("unreplaced placeholder in rendered plist")
pathlib.Path(os.environ["OUT_PATH"]).write_text(tpl, encoding="utf-8")
' || { rm -f "${tmp_plist}"; echo "ERROR: failed to render ${plist_path}" >&2; exit 1; }
  chmod 0644 "${tmp_plist}"
  if command -v plutil >/dev/null 2>&1; then
    plutil -lint -s "${tmp_plist}" || { rm -f "${tmp_plist}"; echo "ERROR: rendered plist failed plutil -lint" >&2; exit 1; }
  fi

  uid_num="$(id -u)"
  if [ "${updating}" -eq 1 ]; then
    launchctl bootout "gui/${uid_num}" "${plist_path}" >/dev/null 2>&1 || true
  fi
  mv "${tmp_plist}" "${plist_path}"
  if ! launchctl bootstrap "gui/${uid_num}" "${plist_path}"; then
    echo "ERROR: launchctl bootstrap failed for ${plist_path}" >&2
    exit 1
  fi
  echo "Installed launchd agent ${AGENT_LABEL}: ${plist_path} (context=${RESOLVED_CONTEXT}, dir=${abs_dir}, log=${log_path}, daily + at load)"
  exit 0
}

run_uninstall_agent() {
  local plist_path="${HOME}/Library/LaunchAgents/${AGENT_LABEL}.plist" uid_num
  command -v launchctl >/dev/null 2>&1 || { echo "ERROR: launchctl is required for --uninstall-agent (macOS)" >&2; exit 1; }
  if [ ! -e "${plist_path}" ] && [ ! -L "${plist_path}" ]; then
    echo "launchd agent ${AGENT_LABEL} is not installed (${plist_path} absent)"
    exit 0
  fi
  if [ -L "${plist_path}" ] || [ ! -f "${plist_path}" ] || ! grep -Fq "${MANAGED_MARKER}" "${plist_path}"; then
    echo "ERROR: refusing to remove foreign file: ${plist_path}" >&2
    exit 1
  fi
  uid_num="$(id -u)"
  launchctl bootout "gui/${uid_num}" "${plist_path}" >/dev/null 2>&1 || true
  rm -f "${plist_path}"
  echo "Uninstalled launchd agent ${AGENT_LABEL}: removed ${plist_path} (local snapshots in ${TARGET_DIR} kept)"
  exit 0
}

case "${MODE}" in
  status) run_status ;;
  install) run_install_agent ;;
  uninstall) run_uninstall_agent ;;
esac

fail_pull() {
  echo "ERROR: $*" >&2
  notify_if_stale
  exit 1
}

command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 1; }

resolve_cluster_context

probe_err_file="$(mktemp)"
if ! "${KUBECTL[@]}" --request-timeout=10s get --raw /readyz >/dev/null 2>"${probe_err_file}"; then
  probe_err="$(cat "${probe_err_file}")"
  rm -f "${probe_err_file}"
  case "${probe_err}" in
    *Unauthorized*|*Forbidden*|*unauthorized*|*forbidden*)
      fail_pull "cluster ${CLUSTER_NAME} (context: ${RESOLVED_CONTEXT}, server: ${CLUSTER_SERVER}) rejected credentials"
      ;;
  esac
  echo "UNREACHABLE: cluster ${CLUSTER_NAME} (context: ${RESOLVED_CONTEXT}, server: ${CLUSTER_SERVER}) cannot be reached; local snapshots unchanged" >&2
  notify_if_stale
  exit 3
fi
rm -f "${probe_err_file}"
echo "Cluster: ${CLUSTER_NAME} (context: ${RESOLVED_CONTEXT}, server: ${CLUSTER_SERVER})"

PF_LOG="$(mktemp)"
"${KUBECTL[@]}" -n storage port-forward seaweedfs-filer-0 :8888 >"${PF_LOG}" 2>&1 &
PF_PID=$!
FILER_PORT=""
for _ in $(seq 1 100); do
  FILER_PORT="$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) .*/\1/p' "${PF_LOG}")"
  FILER_PORT="${FILER_PORT%%$'\n'*}"
  [ -z "${FILER_PORT}" ] || break
  if ! kill -0 "${PF_PID}" 2>/dev/null; then
    fail_pull "port-forward to storage/seaweedfs-filer-0 failed: $(tr '\n' ' ' < "${PF_LOG}")"
  fi
  sleep 0.1
done
[ -n "${FILER_PORT}" ] || fail_pull "port-forward to storage/seaweedfs-filer-0 did not start"
FILER_URL="http://127.0.0.1:${FILER_PORT}"

list_newest_remote_snapshot() {
  local last="" prev_last="" page=0 url body parsed line tag val
  local found=()
  while [ "${page}" -lt 100 ]; do
    page=$((page + 1))
    url="${FILER_URL}/buckets/etcd-backup/?limit=1000"
    if [ -n "${last}" ]; then
      local enc_last
      enc_last="$(LAST_NAME="${last}" python3 -c 'import os, urllib.parse; print(urllib.parse.quote(os.environ["LAST_NAME"], safe=""))')" || return 1
      url="${url}&lastFileName=${enc_last}"
    fi
    body="$(curl -fsS --connect-timeout 10 --max-time 30 -H 'Accept: application/json' "${url}")" || return 1
    parsed="$(printf '%s' "${body}" | python3 -c '
import datetime, json, re, sys
doc = json.load(sys.stdin)
if not isinstance(doc, dict):
  sys.exit(1)
pat = re.compile(r"^etcd-(\d{8}T\d{6}Z)\.snap\.cms$")
for item in doc.get("Entries") or []:
  if not isinstance(item, dict):
    continue
  raw = str(item.get("FullPath") or item.get("Name") or item.get("name") or "")
  base = raw.rsplit("/", 1)[-1]
  m = pat.match(base)
  if not m:
    continue
  try:
    datetime.datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ")
  except ValueError:
    continue
  print("ENTRY|" + base)
if doc.get("ShouldDisplayLoadMore") and doc.get("LastFileName"):
  print("MORE|" + str(doc["LastFileName"]))
')" || return 1
    prev_last="${last}"
    last=""
    while IFS= read -r line; do
      [ -n "${line}" ] || continue
      tag="${line%%|*}"
      val="${line#*|}"
      if [ "${tag}" = "ENTRY" ]; then
        found+=("${val}")
      elif [ "${tag}" = "MORE" ]; then
        last="${val}"
      fi
    done <<< "${parsed}"
    if [ -z "${last}" ] || [ "${last}" = "${prev_last}" ]; then
      break
    fi
  done
  [ "${#found[@]}" -gt 0 ] || return 0
  printf '%s\n' "${found[@]}" | LC_ALL=C sort | tail -n 1
}

SNAP_NAME="$(list_newest_remote_snapshot)" || fail_pull "cannot list /buckets/etcd-backup through filer port-forward"
[ -n "${SNAP_NAME}" ] || fail_pull "no valid etcd-<UTC>.snap.cms snapshot found in /buckets/etcd-backup"
snap_stamp_epoch "${SNAP_NAME}" || fail_pull "invalid snapshot name '${SNAP_NAME}'"

# Look up the upload container's `snapshot OK` checksum line when the Job pod is still retained.
LOGS_OUT="$("${KUBECTL[@]}" -n storage logs -l app.kubernetes.io/name=etcd-snapshot -c upload --tail=-1 --ignore-errors=true 2>/dev/null \
  || "${KUBECTL[@]}" -n storage logs -l app.kubernetes.io/name=etcd-snapshot -c upload --tail=-1 2>/dev/null \
  || true)"
LOG_PARSE="$(printf '%s' "${LOGS_OUT}" | SNAP_NAME="${SNAP_NAME}" python3 -c '
import os, re, sys
name = os.environ["SNAP_NAME"]
pat = re.compile(r"snapshot OK:\s+s3://[^/\s]+/" + re.escape(name) + r"(?:\s|$)")
shas = set()
sizes = set()
saw = False
for line in sys.stdin.read().splitlines():
  if not pat.search(line):
    continue
  saw = True
  m_sha = re.search(r"\bsha256=([0-9a-fA-F]+)\b", line)
  if not m_sha or len(m_sha.group(1)) != 64:
    sys.exit(2)
  shas.add(m_sha.group(1).lower())
  m_sz = re.search(r"\(([0-9]+)\s+bytes\b", line)
  if m_sz:
    sizes.add(m_sz.group(1))
if not saw:
  print("")
  sys.exit(0)
if len(shas) != 1 or len(sizes) > 1:
  sys.exit(2)
print(next(iter(shas)) + "|" + (next(iter(sizes)) if sizes else ""))
')" || fail_pull "malformed or conflicting 'snapshot OK' log line for ${SNAP_NAME}"

LOG_SHA256=""
LOG_SIZE=""
if [ -n "${LOG_PARSE}" ]; then
  LOG_SHA256="${LOG_PARSE%%|*}"
  LOG_SIZE="${LOG_PARSE#*|}"
fi

PARSED_SIZE=""
PARSED_ETAG=""
PARSED_RAW_ETAG=""
parse_filer_headers() {
  local hdr_file="$1" clean_etag
  PARSED_SIZE="$(tr -d '\r' < "${hdr_file}" | awk 'tolower($1) == "content-length:" { v = $2 } END { print v }')"
  PARSED_RAW_ETAG="$(tr -d '\r' < "${hdr_file}" | awk 'tolower($1) == "etag:" { sub(/^[^:]*:[ \t]*/, ""); sub(/[ \t]*$/, ""); v = $0 } END { print v }')"
  case "${PARSED_SIZE}" in
    ""|0*|*[!0-9]*) return 1 ;;
  esac
  clean_etag="${PARSED_RAW_ETAG}"
  case "${clean_etag}" in
    \"*\")
      clean_etag="${clean_etag#\"}"
      clean_etag="${clean_etag%\"}"
      ;;
  esac
  clean_etag="$(printf '%s' "${clean_etag}" | tr 'A-F' 'a-f')"
  case "${clean_etag}" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
      PARSED_ETAG="${clean_etag}"
      ;;
    *)
      return 1
      ;;
  esac
  return 0
}

HDR_FILE="$(mktemp)"
curl -fsSI --connect-timeout 10 --max-time 30 -o "${HDR_FILE}" \
  "${FILER_URL}/buckets/etcd-backup/${SNAP_NAME}" \
  || fail_pull "cannot read headers of ${SNAP_NAME} from filer"
parse_filer_headers "${HDR_FILE}" \
  || fail_pull "missing or invalid Content-Length / MD5 ETag on filer for ${SNAP_NAME} (size='${PARSED_SIZE}', etag='${PARSED_RAW_ETAG}')"
HEAD_SIZE="${PARSED_SIZE}"
HEAD_ETAG="${PARSED_ETAG}"
if [ -n "${LOG_SIZE}" ] && [ "${HEAD_SIZE}" != "${LOG_SIZE}" ]; then
  fail_pull "size mismatch for ${SNAP_NAME}: filer Content-Length=${HEAD_SIZE}, pod log=${LOG_SIZE}"
fi

[ ! -L "${TARGET_DIR}" ] || fail_pull "target directory must not be a symlink: ${TARGET_DIR}"
DEST_FILE="${TARGET_DIR}/${SNAP_NAME}"
if [ -e "${DEST_FILE}" ] || [ -L "${DEST_FILE}" ]; then
  if [ -L "${DEST_FILE}" ] || [ ! -f "${DEST_FILE}" ]; then
    fail_pull "refusing non-regular existing file: ${DEST_FILE}"
  fi
  LOCAL_SIZE="$(wc -c < "${DEST_FILE}" | tr -d ' ')"
  LOCAL_MD5="$(md5_hex "${DEST_FILE}")"
  LOCAL_SHA256="$(sha256_hex "${DEST_FILE}")"
  if check_cms_framing "${DEST_FILE}" \
    && [ "${LOCAL_SIZE}" = "${HEAD_SIZE}" ] \
    && [ "${LOCAL_MD5}" = "${HEAD_ETAG}" ] \
    && { [ -z "${LOG_SHA256}" ] || [ "${LOCAL_SHA256}" = "${LOG_SHA256}" ]; }; then
    chmod 0700 "${TARGET_DIR}"
    chmod 0600 "${DEST_FILE}"
    echo "up to date: ${DEST_FILE} (${LOCAL_SIZE} bytes, md5=${LOCAL_MD5}${LOG_SHA256:+, log-verified})"
    notify_if_stale
    exit 0
  fi
  if check_cms_framing "${DEST_FILE}"; then
    fail_pull "existing good snapshot ${DEST_FILE} differs from remote metadata; refusing to overwrite"
  fi
fi

mkdir -p "${TARGET_DIR}"
chmod 0700 "${TARGET_DIR}"
TMP_FILE="$(mktemp "${TARGET_DIR}/.${SNAP_NAME}.tmp.XXXXXXXX")"
chmod 0600 "${TMP_FILE}"
GET_HDR_FILE="$(mktemp)"
curl -fsS --connect-timeout 10 --max-time 600 \
  -D "${GET_HDR_FILE}" -o "${TMP_FILE}" \
  "${FILER_URL}/buckets/etcd-backup/${SNAP_NAME}" \
  || fail_pull "download of ${SNAP_NAME} failed"
parse_filer_headers "${GET_HDR_FILE}" \
  || fail_pull "missing or invalid Content-Length / MD5 ETag on GET for ${SNAP_NAME}"
[ "${PARSED_SIZE}" = "${HEAD_SIZE}" ] && [ "${PARSED_ETAG}" = "${HEAD_ETAG}" ] \
  || fail_pull "filer metadata changed during download of ${SNAP_NAME}"

GOT_SIZE="$(wc -c < "${TMP_FILE}" | tr -d ' ')"
[ "${GOT_SIZE}" = "${HEAD_SIZE}" ] \
  || fail_pull "downloaded size ${GOT_SIZE} does not match Content-Length ${HEAD_SIZE} for ${SNAP_NAME}"
GOT_MD5="$(md5_hex "${TMP_FILE}")" || fail_pull "cannot compute MD5 for ${SNAP_NAME}"
[ "${GOT_MD5}" = "${HEAD_ETAG}" ] \
  || fail_pull "MD5 ${GOT_MD5} does not match filer ETag ${HEAD_ETAG} for ${SNAP_NAME}"
GOT_SHA256="$(sha256_hex "${TMP_FILE}")" || fail_pull "cannot compute SHA-256 for ${SNAP_NAME}"
if [ -n "${LOG_SHA256}" ]; then
  [ "${GOT_SHA256}" = "${LOG_SHA256}" ] \
    || fail_pull "SHA-256 ${GOT_SHA256} does not match 'snapshot OK' log ${LOG_SHA256} for ${SNAP_NAME}"
else
  echo "NOTE: no 'snapshot OK' log line found for ${SNAP_NAME}; verified size, filer ETag MD5, and CMS framing" >&2
fi
check_cms_framing "${TMP_FILE}" \
  || fail_pull "downloaded ${SNAP_NAME} is not valid CMS EnvelopedData DER (corrupt or truncated)"

chmod 0600 "${TMP_FILE}"
mv "${TMP_FILE}" "${DEST_FILE}"
TMP_FILE=""
if [ -n "${PF_PID}" ]; then
  kill "${PF_PID}" 2>/dev/null || true
  wait "${PF_PID}" 2>/dev/null || true
  PF_PID=""
fi
echo "pulled: ${DEST_FILE} (${GOT_SIZE} bytes, md5=${GOT_MD5}, sha256=${GOT_SHA256}${LOG_SHA256:+, log-verified})"

# Retention runs ONLY after a new verified snapshot file has been moved into place.
prune_local_snapshots() {
  local new_name="$1" entry base sorted_list old_name idx=0
  local valid_names=()
  for entry in "${TARGET_DIR}"/etcd-*.snap.cms; do
    [ -e "${entry}" ] || continue
    [ -f "${entry}" ] && [ ! -L "${entry}" ] || continue
    base="${entry##*/}"
    snap_stamp_epoch "${base}" || continue
    valid_names+=("${base}")
  done
  [ "${#valid_names[@]}" -gt "${KEEP}" ] || return 0
  sorted_list="$(printf '%s\n' "${valid_names[@]}" | LC_ALL=C sort -r)"
  while IFS= read -r old_name; do
    [ -n "${old_name}" ] || continue
    idx=$((idx + 1))
    if [ "${idx}" -gt "${KEEP}" ] && [ "${old_name}" != "${new_name}" ]; then
      rm -f "${TARGET_DIR}/${old_name}"
      echo "expired: ${old_name}"
    fi
  done <<< "${sorted_list}"
}
prune_local_snapshots "${SNAP_NAME}"
notify_if_stale
