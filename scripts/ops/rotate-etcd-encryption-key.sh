#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run as root (or with sudo) on master-1. State records the completed phase and new key
# name, never key material. Re-running resumes at an interrupted phase (0-6) and starts
# a new rotation once phase 7 has completed.
DRY_RUN=0
if [[ "${1:-}" == --dry-run ]]; then DRY_RUN=1; shift; fi
if [[ $# -lt 1 ]]; then echo "usage: $0 [--dry-run] master-ip [master-ip ...]" >&2; exit 2; fi
if (( EUID != 0 )); then echo "run this script with sudo (including --dry-run) so state, config, and key bytes stay root-protected" >&2; exit 1; fi
MASTERS=("$@")
CONFIG="${CONFIG:-/etc/kubernetes/enc/encryption-config.yaml}"
KEY_FILE="${KEY_FILE:-/etc/kubernetes/enc/encryption-key}"
STAGE_CONFIG="${STAGE_CONFIG:-/home/vagrant/encryption-config.yaml}"
MANIFEST="${MANIFEST:-/etc/kubernetes/manifests/kube-apiserver.yaml}"
STATE="${STATE:-/var/lib/narwhal/etcd-encryption-rotation.state}"
LOCK_FILE="${LOCK_FILE:-$(dirname "$STATE")/etcd-encryption-rotation.lock}"
KNOWN_HOSTS="${KNOWN_HOSTS:-${HOME}/.ssh/known_hosts}"
if [[ -z "${NODE_SSH_USER:-}" ]]; then
  if [[ "${PROVIDER:-}" == kakao ]]; then NODE_SSH_USER=ubuntu; else NODE_SSH_USER=vagrant; fi
fi
VERIFY="${VERIFY:-/home/vagrant/scripts/verify/etcd-encryption-check.sh}"
if [[ -z "${KUBECONFIG:-}" && -r /etc/kubernetes/admin.conf ]]; then
  export KUBECONFIG=/etc/kubernetes/admin.conf
fi

TMP_CFG=""
TMP_KEY=""
TMP_STATE=""
TMP_ERR=""
cleanup_temps() {
  local f
  for f in "$TMP_CFG" "$TMP_KEY" "$TMP_STATE" "$TMP_ERR"; do
    [[ -n "$f" ]] && rm -f "$f" 2>/dev/null || true
  done
}
trap cleanup_temps EXIT

command -v flock >/dev/null || { echo "flock (util-linux) is required" >&2; exit 1; }
STATE_DIR="$(dirname "$STATE")"
LOCK_DIR="$(dirname "$LOCK_FILE")"
if (( DRY_RUN == 0 )); then
  sudo install -d -m 700 "$STATE_DIR"
  sudo install -d -m 700 "$LOCK_DIR"
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    echo "another etcd encryption key rotation is already running (lock held: $LOCK_FILE)" >&2
    exit 1
  fi
  for pair in "$(dirname "$CONFIG"):'.encryption-config.*'" "$(dirname "$KEY_FILE"):'.encryption-key.*'" "$STATE_DIR:'.$(basename "$STATE").*'"; do
    d="${pair%%:*}"
    pat="${pair#*:}"
    pat="${pat#\'}"
    pat="${pat%\'}"
    if [[ -d "$d" ]]; then
      find "$d" -maxdepth 1 -type f -name "$pat" -exec rm -f {} + 2>/dev/null || true
    fi
  done
else
  if [[ -e "$LOCK_FILE" ]]; then
    exec 9<"$LOCK_FILE"
    if ! flock -n 9; then
      echo "another etcd encryption key rotation is already running (lock held: $LOCK_FILE)" >&2
      exit 1
    fi
  fi
fi

if [[ -e "$STATE_DIR" && ( ! -r "$STATE_DIR" || ! -x "$STATE_DIR" ) ]]; then
  echo "cannot read rotation state directory: $STATE_DIR" >&2
  exit 1
fi

PHASE=0
NEW_KEY_NAME=""
STATE_STATUS="none"
FINISHED_KEY_NAME=""
if [[ -e "$STATE" ]]; then
  [[ -r "$STATE" ]] || { echo "cannot read rotation state file: $STATE" >&2; exit 1; }
  extra=""
  read -r PHASE NEW_KEY_NAME extra < "$STATE" || true
  [[ "$PHASE" =~ ^[0-7]$ && -z "$extra" ]] || { echo "invalid rotation state file: $STATE" >&2; exit 1; }
  if [[ "$PHASE" != 0 && -z "$NEW_KEY_NAME" ]]; then
    echo "legacy rotation state lacks a key name; refusing unsafe index-based recovery" >&2
    exit 1
  fi
  # Phase 7 means the previous rotation completed (either from an older script version
  # or a crash right before clear_state); treat it as finished and start a new rotation.
  if (( PHASE == 7 )); then
    STATE_STATUS="finished"
    FINISHED_KEY_NAME="$NEW_KEY_NAME"
    PHASE=0
    NEW_KEY_NAME=""
  else
    STATE_STATUS="interrupted"
  fi
fi

step() { printf 'STEP %s: %s\n' "$1" "$2"; }
run() { if (( DRY_RUN )); then printf 'DRY-RUN:'; printf ' %q' "$@"; printf '\n'; else "$@"; fi; }
write_state() {
  local phase="$1" key_name="$2" state_dir tmp_state
  (( DRY_RUN )) && return 0
  state_dir="$(dirname "$STATE")"
  sudo install -d -m 700 "$state_dir"
  tmp_state="$(sudo mktemp "${state_dir}/.$(basename "$STATE").XXXXXX")"
  TMP_STATE="$tmp_state"
  printf '%s %s\n' "$phase" "$key_name" | sudo tee "$tmp_state" >/dev/null
  sudo chmod 600 "$tmp_state"
  sudo mv -f "$tmp_state" "$STATE"
  TMP_STATE=""
}
save_phase() { write_state "$1" "$NEW_KEY_NAME"; PHASE="$1"; }
save_key_name() { write_state 0 "$NEW_KEY_NAME"; }
clear_state() {
  (( DRY_RUN )) && return 0
  sudo rm -f "$STATE"
}

get_local_ips() {
  # is_local_ip matches between spaces; the fallbacks print one address per line.
  { hostname -I 2>/dev/null || ip -o -4 addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || ifconfig 2>/dev/null | awk '/inet / {print $2}' || true; } | tr '\n' ' '
}

LOCAL_IPS="$(get_local_ips)"
is_local_ip() {
  local ip="$1"
  [[ " ${LOCAL_IPS} " == *" ${ip} "* ]]
}

validate_control_planes() {
  local when="$1" nodes_json expected_ips
  nodes_json="$(kubectl get nodes -l node-role.kubernetes.io/control-plane -o json)" || {
    echo "cannot list control-plane nodes ($when); refusing to proceed" >&2
    return 1
  }
  expected_ips="$(python3 -c '
import json, sys
items = json.load(sys.stdin).get("items") or []
ips = []
for node in items:
    ip = next((a["address"] for a in (node.get("status") or {}).get("addresses") or [] if a.get("type") == "InternalIP" and a.get("address")), "")
    if not ip:
        sys.stderr.write("control-plane node missing InternalIP\n")
        raise SystemExit(1)
    ips.append(ip)
if not ips:
    sys.stderr.write("no control-plane nodes found\n")
    raise SystemExit(1)
print(" ".join(ips))
' <<< "$nodes_json")" || {
    echo "cannot parse control-plane node InternalIPs ($when); refusing to proceed" >&2
    return 1
  }
  LOCAL_IPS="$(get_local_ips)"
  [[ -n "${LOCAL_IPS// /}" ]] || { echo "cannot determine local node IP ($when)" >&2; return 1; }
  if ! is_local_ip "${MASTERS[0]}"; then
    echo "local node must be in the master IP list and first ($when): got ${MASTERS[0]}, local IPs: $LOCAL_IPS" >&2
    return 1
  fi
  EXPECTED_CP_IPS="$expected_ips" python3 -c '
import os, sys
supplied = sys.argv[1:]
expected = os.environ["EXPECTED_CP_IPS"].split()
if len(supplied) != len(set(supplied)):
    sys.stderr.write(f"duplicate master IPs supplied: {supplied}\n")
    raise SystemExit(1)
if set(supplied) != set(expected):
    sys.stderr.write(f"supplied master IPs {supplied} do not match control-plane InternalIPs {expected}\n")
    raise SystemExit(1)
' "${MASTERS[@]}" || return 1
}

remote() { local ip="$1" cmd="$2"; if (( DRY_RUN )); then printf "DRY-RUN: ssh %s@%s %q\n" "$NODE_SSH_USER" "$ip" "$cmd"; else SSHPASS="${NODE_SSH_PASSWORD:-vagrant}" sshpass -e ssh -o StrictHostKeyChecking=no "${NODE_SSH_USER}@${ip}" "$cmd"; fi; }
sync_config() {
  local ip="$1" target_name="${NEW_KEY_NAME:-}"
  if is_local_ip "$ip"; then
    if (( DRY_RUN )); then
      echo "DRY-RUN: skip ssh config sync for local master ${ip}; stage ${STAGE_CONFIG}"
    else
      sudo install -o vagrant -g vagrant -m 600 "$CONFIG" "$STAGE_CONFIG"
    fi
    return 0
  fi
  if (( DRY_RUN )); then echo "DRY-RUN: stream protected config to ${NODE_SSH_USER}@${ip}:${CONFIG}"; return; fi
  [[ "$target_name" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid target key name for remote sync" >&2; return 1; }
  sudo cat "$CONFIG" | SSHPASS="${NODE_SSH_PASSWORD:-vagrant}" sshpass -e ssh -o StrictHostKeyChecking=no "${NODE_SSH_USER}@${ip}" "set -euo pipefail; sudo find '$(dirname "$CONFIG")/' -maxdepth 1 -type f -name '.encryption-config.*' -exec rm -f {} +; sudo find '$(dirname "$KEY_FILE")/' -maxdepth 1 -type f -name '.encryption-key.*' -exec rm -f {} +; tmp_cfg=\$(sudo mktemp '$(dirname "$CONFIG")/.encryption-config.XXXXXX'); tmp_key=\$(sudo mktemp '$(dirname "$KEY_FILE")/.encryption-key.XXXXXX'); cleanup_remote() { sudo rm -f \"\$tmp_cfg\" \"\$tmp_key\" 2>/dev/null || true; }; trap cleanup_remote EXIT; umask 077; sudo tee \"\$tmp_cfg\" >/dev/null; sudo chown root:root \"\$tmp_cfg\"; sudo chmod 600 \"\$tmp_cfg\"; sudo test -s \"\$tmp_cfg\"; sudo env TARGET_NAME='$target_name' yq -e '.resources[] | select(.resources | contains([\"secrets\"])) | .providers[] | select(has(\"aescbc\")) | .aescbc.keys[] | select(.name == strenv(TARGET_NAME))' \"\$tmp_cfg\" >/dev/null; sudo yq -r '.resources[] | select(.resources | contains([\"secrets\"])) | .providers[] | select(has(\"aescbc\")) | .aescbc.keys[0].secret' \"\$tmp_cfg\" | sudo tee \"\$tmp_key\" >/dev/null; sudo chown root:root \"\$tmp_key\"; sudo chmod 600 \"\$tmp_key\"; sudo test -s \"\$tmp_key\"; if sudo grep -Fxq 'null' \"\$tmp_key\"; then exit 1; fi; sudo mv -f \"\$tmp_cfg\" '$CONFIG'; sudo mv -f \"\$tmp_key\" '$KEY_FILE'; trap - EXIT"
}

restart_one() {
  local ip="$1"
  # D-ROTATE-LEFTOVER: a node that lost power between the two renames keeps `.rotation`, which the kubelet runs too.
  # Continue at the second rename; only a container newer than the one found here proves that the config was loaded.
  remote "$ip" "set -e; manifest='$MANIFEST'; before=\$(sudo crictl ps --name kube-apiserver --state Running -q) || { echo 'crictl cannot list containers; run again' >&2; exit 1; }; before=\$(printf '%s\n' \"\$before\" | head -n1); restore_manifest() { if sudo test -e \"\$manifest.rotation\" && ! sudo test -e \"\$manifest\"; then sudo mv \"\$manifest.rotation\" \"\$manifest\"; fi; }; if sudo test -e \"\$manifest\"; then if sudo test -e \"\$manifest.rotation\"; then echo \"both \$manifest and \$manifest.rotation exist and the kubelet runs both; remove the stale one, then run again\" >&2; exit 1; fi; test -n \"\$before\"; trap restore_manifest EXIT; sudo mv \"\$manifest\" \"\$manifest.rotation\"; for n in \$(seq 1 60); do if ! sudo crictl ps --name kube-apiserver --state Running 2>/dev/null | grep -q kube-apiserver; then break; fi; sleep 2; done; elif sudo test -e \"\$manifest.rotation\"; then echo \"\$manifest.rotation left by an interrupted restart; moving it back\"; trap restore_manifest EXIT; else echo \"neither \$manifest nor \$manifest.rotation exists\" >&2; exit 1; fi; sudo mv \"\$manifest.rotation\" \"\$manifest\"; after=''; for n in \$(seq 1 60); do after=\$(sudo crictl ps --name kube-apiserver --state Running -q | head -n1); if [ -n \"\$after\" ] && [ \"\$after\" != \"\$before\" ] && curl -skf https://127.0.0.1:6443/readyz >/dev/null; then exit 0; fi; sleep 5; done; echo 'no new ready kube-apiserver container within 5 minutes; check the kubelet on this node, then run again' >&2; exit 1"
}

# D-ROTATE-ENDPOINT: restart_one sees only the API server of its node. Stopping that one also makes kube-vip on the
# node lose its lease, and after a few restarts kube-vip sits in CrashLoopBackOff: on three control planes the VIP was
# gone for 27 s when phase 5 began and for 110 s while the script reported success (measured, #1196). So wait until the
# endpoint of admin.conf (the VIP) answers without a break, whatever KUBECONFIG the caller exported. Cost: at least
# 30 s per restart; API_STABLE_* and ENDPOINT_KUBECONFIG are for tests.
wait_endpoint() {
  local ok=0 tries=0 want="${API_STABLE_COUNT:-10}" pause="${API_STABLE_PAUSE:-3}" max="${API_STABLE_TRIES:-200}"
  local kubeconfig="${ENDPOINT_KUBECONFIG:-/etc/kubernetes/admin.conf}"
  (( DRY_RUN )) && return 0
  while (( tries < max )); do
    if kubectl --kubeconfig "$kubeconfig" --request-timeout=5s get --raw /readyz >/dev/null 2>&1; then ok=$((ok + 1)); else ok=0; fi
    (( ok >= want )) && return 0
    tries=$((tries + 1))
    sleep "$pause"
  done
  echo "the API endpoint of $kubeconfig did not stay ready; no key was removed by this step. Fix it (kube-vip, API server) and run the script again to resume." >&2
  return 1
}

rollout_all() {
  local ip
  for ip in "${MASTERS[@]}"; do echo "  master ${ip}: update and readiness gate"; sync_config "$ip"; restart_one "$ip"; wait_endpoint; done
}

generate_key_name() {
  local existing="$1" candidate suffix attempt=0
  while (( attempt < 32 )); do
    suffix="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
    candidate="key-$(date +%s)-${suffix}"
    if ! grep -Fqx "$candidate" <<< "$existing"; then
      printf '%s\n' "$candidate"
      return 0
    fi
    attempt=$((attempt + 1))
  done
  echo "failed to generate a unique key name" >&2
  return 1
}

mutate_config() {
  local mode="$1" new_key="$2" new_name tmp_cfg tmp_key key_count
  new_name="${NEW_KEY_NAME:-}"
  [[ -n "$new_name" ]] || { echo "NEW_KEY_NAME is required" >&2; return 1; }
  (( DRY_RUN )) && { echo "DRY-RUN: update protected config (${mode}); key bytes withheld"; return; }
  command -v yq >/dev/null || { echo "yq v4 is required" >&2; return 1; }
  tmp_cfg="$(mktemp "$(dirname "$CONFIG")/.encryption-config.XXXXXX")"
  TMP_CFG="$tmp_cfg"
  cp "$CONFIG" "$tmp_cfg"
  chmod 600 "$tmp_cfg"
  if [[ "$mode" == add ]]; then
    if ! NEW_KEY_NAME="$new_name" yq -e '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME))' "$tmp_cfg" >/dev/null 2>&1; then
      NEW_KEY="$new_key" NEW_KEY_NAME="$new_name" yq -i '(.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys) += [{"name":strenv(NEW_KEY_NAME),"secret":strenv(NEW_KEY)}]' "$tmp_cfg"
    fi
  elif [[ "$mode" == promote ]]; then
    if ! NEW_KEY_NAME="$new_name" yq -e '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME))' "$tmp_cfg" >/dev/null 2>&1; then
      rm -f "$tmp_cfg"
      TMP_CFG=""
      echo "refusing to promote: target key $new_name not found in $CONFIG" >&2
      return 1
    fi
    NEW_KEY_NAME="$new_name" yq -i '(.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys) |= (map(select(.name == strenv(NEW_KEY_NAME))) + map(select(.name != strenv(NEW_KEY_NAME))))' "$tmp_cfg"
    if ! NEW_KEY_NAME="$new_name" yq -e '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[0].name == strenv(NEW_KEY_NAME)' "$tmp_cfg" >/dev/null 2>&1; then
      rm -f "$tmp_cfg"
      TMP_CFG=""
      echo "promote did not place $new_name first in $CONFIG" >&2
      return 1
    fi
  else
    if ! NEW_KEY_NAME="$new_name" yq -e '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME))' "$tmp_cfg" >/dev/null 2>&1; then
      rm -f "$tmp_cfg"
      TMP_CFG=""
      echo "refusing to remove old keys: target key $new_name not found in $CONFIG" >&2
      return 1
    fi
    NEW_KEY_NAME="$new_name" yq -i '(.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys) |= map(select(.name == strenv(NEW_KEY_NAME)))' "$tmp_cfg"
  fi
  key_count="$(yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys | length' "$tmp_cfg")"
  [[ "$key_count" =~ ^[1-9][0-9]*$ ]] || { rm -f "$tmp_cfg"; TMP_CFG=""; echo "refusing empty aescbc key list in $CONFIG" >&2; return 1; }
  chown root:root "$tmp_cfg"; chmod 600 "$tmp_cfg"
  mv -f "$tmp_cfg" "$CONFIG"
  TMP_CFG=""
  install -o vagrant -g vagrant -m 600 "$CONFIG" "$STAGE_CONFIG"
  tmp_key="$(mktemp "$(dirname "$KEY_FILE")/.encryption-key.XXXXXX")"
  TMP_KEY="$tmp_key"
  chmod 600 "$tmp_key"
  yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[0].secret' "$CONFIG" > "$tmp_key"
  [[ -s "$tmp_key" ]] && ! grep -Fxq 'null' "$tmp_key" || { rm -f "$tmp_key"; TMP_KEY=""; echo "failed to extract active key from $CONFIG" >&2; return 1; }
  chown root:root "$tmp_key"; chmod 600 "$tmp_key"
  mv -f "$tmp_key" "$KEY_FILE"
  TMP_KEY=""
}

list_secrets() {
  # D-ROTATE-NO-PLAINTEXT: the list holds every Secret. It goes through a pipe and only namespace and name are kept;
  # bash writes a here-string to a temporary file.
  kubectl get secrets --all-namespaces -o json | python3 -c 'import json,sys; items=json.load(sys.stdin).get("items"); assert isinstance(items, list); [print(x["metadata"]["namespace"]+"\t"+x["metadata"]["name"]) for x in items]'
}

# True whenever this script stops before remove-old renamed the config of this node.
OLD_KEY_NOTE="old key remains available."

# The gate of phase 6. Arguments: the masters whose config file must equal the one of this node. The count comes from a
# list taken now, so that Secrets deleted during the rewrite are not expected; the verifier checks every key name in etcd.
verify_rotation() {
  local lines count
  lines="$(list_secrets)" || { echo "Failed to list Secrets; $OLD_KEY_NOTE" >&2; exit 1; }
  [[ -n "$lines" ]] || { echo "Secret list is empty; $OLD_KEY_NOTE" >&2; exit 1; }
  count="$(printf '%s\n' "$lines" | wc -l | tr -d ' ')"
  if ! "$VERIFY" --strict --require-key "$NEW_KEY_NAME" --min-secrets "$count" "$@"; then echo "Verification failed; $OLD_KEY_NOTE Resume after resolving the failure." >&2; exit 1; fi
}

if (( DRY_RUN == 0 )); then
  command -v yq >/dev/null || { echo "yq v4 is required" >&2; exit 1; }
  [[ -r "$CONFIG" ]] || { echo "cannot read encryption config: $CONFIG" >&2; exit 1; }
fi

validate_control_planes "before phase 1"

# A wrong etcd pod name (hostname) or an unreadable etcd would only show at phase 5, with the cluster already changed.
if (( DRY_RUN == 0 && PHASE == 0 )); then
  "$VERIFY" --preflight >/dev/null || { echo "the verifier cannot read etcd; this run changed nothing. Update both scripts together (etcd-encryption-check.sh needs --preflight)." >&2; exit 1; }
fi

EXISTING_KEYS=""
ACTIVE_KEY_NAME=""
CONFIG_READABLE=0
if command -v yq >/dev/null 2>&1 && [[ -r "$CONFIG" ]]; then
  CONFIG_READABLE=1
  EXISTING_KEYS="$(yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[].name' "$CONFIG" 2>/dev/null || true)"
  ACTIVE_KEY_NAME="${EXISTING_KEYS%%$'\n'*}"
fi

ROTATION_MODE="new"
BEFORE_KEY_NAME=""
new_key=""
if (( PHASE == 0 )); then
  recovered_key=""
  if [[ -n "$NEW_KEY_NAME" ]] && (( CONFIG_READABLE )); then
    recovered_key="$(NEW_KEY_NAME="$NEW_KEY_NAME" yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME)) | .secret' "$CONFIG" 2>/dev/null || true)"
  fi
  if [[ -n "$recovered_key" && "$recovered_key" != null ]]; then
    ROTATION_MODE="resume"
    new_key="$recovered_key"
  elif (( DRY_RUN && CONFIG_READABLE == 0 )) && [[ -n "$NEW_KEY_NAME" ]]; then
    ROTATION_MODE="resume"
    BEFORE_KEY_NAME="(unreadable without root)"
    new_key='[generated-secret-hidden]'
  else
    ROTATION_MODE="new"
    if (( DRY_RUN == 0 )); then
      [[ -n "$ACTIVE_KEY_NAME" ]] || { echo "no active aescbc key found in $CONFIG" >&2; exit 1; }
    fi
    BEFORE_KEY_NAME="${ACTIVE_KEY_NAME:-unknown}"
    NEW_KEY_NAME="$(generate_key_name "$EXISTING_KEYS")"
    if (( DRY_RUN )); then
      new_key='[generated-secret-hidden]'
    else
      new_key="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
      save_key_name
    fi
  fi
else
  ROTATION_MODE="resume"
  if (( CONFIG_READABLE )); then
    recovered_key="$(NEW_KEY_NAME="$NEW_KEY_NAME" yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME)) | .secret' "$CONFIG" 2>/dev/null || true)"
    [[ -n "$recovered_key" && "$recovered_key" != null ]] || { echo "cannot recover key named $NEW_KEY_NAME from $CONFIG; refusing to continue" >&2; exit 1; }
    new_key="$recovered_key"
  elif (( DRY_RUN )); then
    BEFORE_KEY_NAME="(unreadable without root)"
    new_key='[generated-secret-hidden]'
  else
    echo "cannot recover key named $NEW_KEY_NAME from $CONFIG; refusing to continue" >&2
    exit 1
  fi
fi

if [[ "$ROTATION_MODE" == "resume" && -z "$BEFORE_KEY_NAME" ]]; then
  while IFS= read -r kname; do
    [[ -n "$kname" && "$kname" != "$NEW_KEY_NAME" ]] || continue
    BEFORE_KEY_NAME="$kname"
    break
  done <<< "$EXISTING_KEYS"
  if [[ -z "$BEFORE_KEY_NAME" ]]; then
    if (( PHASE >= 5 )); then
      BEFORE_KEY_NAME="(already removed in phase 6)"
    else
      BEFORE_KEY_NAME="unknown"
    fi
  fi
fi

echo "Rotation phases: 1 add new key; 2 rollout; 3 promote; 4 rollout; 5 rewrite and verify; 6 remove old key; 7 rollout. State: $STATE (phase $PHASE)."
if [[ "$ROTATION_MODE" == "resume" ]]; then
  echo "Resuming interrupted rotation at phase $PHASE: before key=$BEFORE_KEY_NAME, after key=$NEW_KEY_NAME"
elif [[ "$STATE_STATUS" == "finished" ]]; then
  echo "Starting new rotation (previous rotation $FINISHED_KEY_NAME already completed phase 7): before key=$BEFORE_KEY_NAME, after key=$NEW_KEY_NAME"
else
  echo "Starting new rotation: before key=$BEFORE_KEY_NAME, after key=$NEW_KEY_NAME"
fi

if (( PHASE < 1 )); then
  step 1 'add the new key as a second aescbc key (never print key)'; mutate_config add "$new_key"; save_phase 1
fi
if (( PHASE < 2 )); then step 2 'sync and roll apiservers one at a time, wait /readyz'; rollout_all; save_phase 2; fi
if (( PHASE < 3 )); then step 3 'promote new key to first; retain old key'; mutate_config promote "$new_key"; save_phase 3; fi
if (( PHASE < 4 )); then step 4 'sync promoted config and roll apiservers one at a time'; rollout_all; save_phase 4; fi
if (( PHASE < 5 )); then
  step 5 'rewrite Secrets in namespace batches, then require zero unencrypted etcd values'
  if (( DRY_RUN )); then echo 'DRY-RUN: kubectl get secrets -A grouped by namespace | kubectl replace -f -; run verifier completeness check';
  else
    secret_lines="$(list_secrets)" || { echo "Failed to list Secrets; $OLD_KEY_NOTE" >&2; exit 1; }
    listed_count=0
    rewritten_count=0
    deleted_count=0
    failed=0
    rotation_stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    TMP_ERR="$(mktemp)"
    while IFS=$'\t' read -r ns name; do
      [[ -n "$ns" && -n "$name" ]] || continue
      listed_count=$((listed_count + 1))
      for attempt in 1 2 3 4 5; do
        if { kubectl -n "$ns" get secret "$name" -o json | python3 -c 'import json,sys; raw=sys.stdin.read(); raw or sys.exit(1); x=json.loads(raw); x.setdefault("metadata",{}).setdefault("annotations",{})["narwhal.io/encryption-rotation"]="'"$rotation_stamp"'"; json.dump(x,sys.stdout)' | kubectl replace -f -; } 2>"$TMP_ERR"; then
          rewritten_count=$((rewritten_count + 1))
          break
        fi
        # Deleted since the list: nothing left to rewrite. The key-name scan of etcd below stays the proof.
        if grep -qF 'Error from server (NotFound)' "$TMP_ERR"; then
          deleted_count=$((deleted_count + 1))
          break
        fi
        if grep -qi 'immutable' "$TMP_ERR"; then
          echo "Could not rewrite immutable Secret $ns/$name: $(cat "$TMP_ERR")" >&2
        elif grep -qi 'conflict' "$TMP_ERR" && (( attempt < 5 )); then
          sleep "$attempt"
          continue
        else
          echo "Could not rewrite Secret $ns/$name: $(cat "$TMP_ERR")" >&2
        fi
        failed=1
        break
      done
    done <<< "$secret_lines"
    rm -f "$TMP_ERR"
    TMP_ERR=""
    if (( failed != 0 || rewritten_count + deleted_count != listed_count )); then
      echo "Only $rewritten_count of $listed_count Secrets could be rewritten; $OLD_KEY_NOTE" >&2
      exit 1
    fi
    echo "  $rewritten_count Secrets rewritten, $deleted_count deleted meanwhile"
    verify_rotation "${MASTERS[@]}"
  fi
  save_phase 5
elif (( PHASE == 5 )) && (( DRY_RUN == 0 )); then
  # D-ROTATE-HALF-REMOVED: a stop after remove-old renamed the config of this node and before state 6 leaves one key
  # here and two on the other masters. Their files cannot match until phase 7 syncs them; the proof in etcd still runs.
  if [[ "$EXISTING_KEYS" == "$NEW_KEY_NAME" ]]; then
    OLD_KEY_NOTE="the old key is no longer in the encryption config of this node (any other control plane keeps it until phase 7); do not restart API servers by hand."
    verify_rotation "${MASTERS[0]}"
  else
    verify_rotation "${MASTERS[@]}"
  fi
fi
if (( PHASE < 6 )); then
  if (( DRY_RUN == 0 )); then
    validate_control_planes "before phase 6"
  fi
  step 6 'remove old key only after completeness verification passed'; mutate_config remove-old "$new_key"; save_phase 6
fi
if (( PHASE < 7 )); then
  step 7 'sync final config and roll apiservers one at a time'
  rollout_all
  save_phase 7
  clear_state
fi
if (( DRY_RUN )); then echo "DRY-RUN end: nothing was changed."; exit 0; fi
echo "Rotation phases complete. Active key: $NEW_KEY_NAME (previous: $BEFORE_KEY_NAME)."
