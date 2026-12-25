#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run as root (or with sudo) on master-1. State records the completed phase and new key
# name, never key material. Re-running resumes at an interrupted phase (0-6) and starts
# a new rotation once phase 7 has completed.
DRY_RUN=0
if [[ "${1:-}" == --dry-run ]]; then DRY_RUN=1; shift; fi
if [[ $# -lt 1 ]]; then echo "usage: $0 [--dry-run] master-ip [master-ip ...]" >&2; exit 2; fi
if (( EUID != 0 && DRY_RUN == 0 )); then echo "run this script with sudo so key bytes stay out of sudo arguments" >&2; exit 1; fi
MASTERS=("$@")
CONFIG="${CONFIG:-/etc/kubernetes/enc/encryption-config.yaml}"
KEY_FILE="${KEY_FILE:-/etc/kubernetes/enc/encryption-key}"
STAGE_CONFIG="${STAGE_CONFIG:-/home/vagrant/encryption-config.yaml}"
MANIFEST="${MANIFEST:-/etc/kubernetes/manifests/kube-apiserver.yaml}"
STATE="${STATE:-/var/lib/narwhal/etcd-encryption-rotation.state}"
KNOWN_HOSTS="${KNOWN_HOSTS:-${HOME}/.ssh/known_hosts}"
if [[ -z "${NODE_SSH_USER:-}" ]]; then
  if [[ "${PROVIDER:-}" == kakao ]]; then NODE_SSH_USER=ubuntu; else NODE_SSH_USER=vagrant; fi
fi
VERIFY="${VERIFY:-/home/vagrant/scripts/verify/etcd-encryption-check.sh}"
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
  printf '%s %s\n' "$phase" "$key_name" | sudo tee "$tmp_state" >/dev/null
  sudo chmod 600 "$tmp_state"
  sudo mv -f "$tmp_state" "$STATE"
}
save_phase() { write_state "$1" "$NEW_KEY_NAME"; PHASE="$1"; }
save_key_name() { write_state 0 "$NEW_KEY_NAME"; }
clear_state() {
  (( DRY_RUN )) && return 0
  sudo rm -f "$STATE"
}
remote() { local ip="$1" cmd="$2"; if (( DRY_RUN )); then printf "DRY-RUN: ssh %s@%s %q\n" "$NODE_SSH_USER" "$ip" "$cmd"; else SSHPASS="${NODE_SSH_PASSWORD:-vagrant}" sshpass -e ssh -o StrictHostKeyChecking=no "${NODE_SSH_USER}@${ip}" "$cmd"; fi; }
sync_config() {
  local ip="$1"
  if (( DRY_RUN )); then echo "DRY-RUN: stream protected config to ${NODE_SSH_USER}@${ip}:${CONFIG}"; return; fi
  sudo cat "$CONFIG" | SSHPASS="${NODE_SSH_PASSWORD:-vagrant}" sshpass -e ssh -o StrictHostKeyChecking=no "${NODE_SSH_USER}@${ip}" "umask 077; sudo tee '$CONFIG' >/dev/null && sudo chown root:root '$CONFIG' && sudo chmod 600 '$CONFIG' && sudo yq -r '.resources[] | select(.resources | contains([\"secrets\"])) | .providers[] | select(has(\"aescbc\")) | .aescbc.keys[0].secret' '$CONFIG' | sudo tee '$KEY_FILE' >/dev/null && sudo chown root:root '$KEY_FILE' && sudo chmod 600 '$KEY_FILE'"
  if [[ "$ip" == "${MASTERS[0]}" ]]; then
    sudo install -o vagrant -g vagrant -m 600 "$CONFIG" "$STAGE_CONFIG"
  fi
}

restart_one() {
  local ip="$1"
  remote "$ip" "set -e; manifest='$MANIFEST'; before=\$(sudo crictl ps --name kube-apiserver --state Running -q | head -n1); test -n \"\$before\"; sudo mv \"\$manifest\" \"\$manifest.rotation\"; restored=0; restore_manifest() { if [ \"\$restored\" -eq 0 ]; then sudo mv \"\$manifest.rotation\" \"\$manifest\"; fi; }; trap restore_manifest EXIT; for n in \$(seq 1 60); do if ! sudo crictl ps --name kube-apiserver --state Running 2>/dev/null | grep -q kube-apiserver; then break; fi; sleep 2; done; sudo mv \"\$manifest.rotation\" \"\$manifest\"; restored=1; after=''; for n in \$(seq 1 60); do after=\$(sudo crictl ps --name kube-apiserver --state Running -q | head -n1); if [ -n \"\$after\" ] && [ \"\$after\" != \"\$before\" ] && curl -skf https://127.0.0.1:6443/readyz >/dev/null; then exit 0; fi; sleep 5; done; exit 1"
}

rollout_all() {
  local ip
  for ip in "${MASTERS[@]}"; do echo "  master ${ip}: update and readiness gate"; sync_config "$ip"; restart_one "$ip"; done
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
  cp "$CONFIG" "$tmp_cfg"
  chmod 600 "$tmp_cfg"
  if [[ "$mode" == add ]]; then
    if ! NEW_KEY_NAME="$new_name" yq -e '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME))' "$tmp_cfg" >/dev/null 2>&1; then
      NEW_KEY="$new_key" NEW_KEY_NAME="$new_name" yq -i '(.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys) += [{"name":strenv(NEW_KEY_NAME),"secret":strenv(NEW_KEY)}]' "$tmp_cfg"
    fi
  elif [[ "$mode" == promote ]]; then
    NEW_KEY_NAME="$new_name" yq -i '(.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys) |= (map(select(.name == strenv(NEW_KEY_NAME))) + map(select(.name != strenv(NEW_KEY_NAME))))' "$tmp_cfg"
  else
    if ! NEW_KEY_NAME="$new_name" yq -e '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME))' "$tmp_cfg" >/dev/null 2>&1; then
      rm -f "$tmp_cfg"
      echo "refusing to remove old keys: target key $new_name not found in $CONFIG" >&2
      return 1
    fi
    NEW_KEY_NAME="$new_name" yq -i '(.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys) |= map(select(.name == strenv(NEW_KEY_NAME)))' "$tmp_cfg"
  fi
  key_count="$(yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys | length' "$tmp_cfg")"
  [[ "$key_count" =~ ^[1-9][0-9]*$ ]] || { rm -f "$tmp_cfg"; echo "refusing empty aescbc key list in $CONFIG" >&2; return 1; }
  chown root:root "$tmp_cfg"; chmod 600 "$tmp_cfg"
  mv -f "$tmp_cfg" "$CONFIG"
  install -o vagrant -g vagrant -m 600 "$CONFIG" "$STAGE_CONFIG"
  tmp_key="$(mktemp "$(dirname "$KEY_FILE")/.encryption-key.XXXXXX")"
  yq -r '.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[0].secret' "$CONFIG" > "$tmp_key"
  chown root:root "$tmp_key"; chmod 600 "$tmp_key"
  mv -f "$tmp_key" "$KEY_FILE"
}

if (( DRY_RUN == 0 )); then
  command -v yq >/dev/null || { echo "yq v4 is required" >&2; exit 1; }
  [[ -r "$CONFIG" ]] || { echo "cannot read encryption config: $CONFIG" >&2; exit 1; }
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
    if (( PHASE == 6 )); then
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
    failed=0
    rotation_stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    error_file="$(mktemp)"
    while IFS=$'\t' read -r ns name; do
      [[ -n "$ns" && -n "$name" ]] || continue
      for attempt in 1 2 3 4 5; do
        if kubectl -n "$ns" get secret "$name" -o json | python3 -c 'import json,sys; x=json.load(sys.stdin); x.setdefault("metadata",{}).setdefault("annotations",{})["narwhal.io/encryption-rotation"]="'"$rotation_stamp"'"; json.dump(x,sys.stdout)' | kubectl replace -f - 2>"$error_file"; then
          break
        fi
        if grep -qi 'immutable' "$error_file"; then
          echo "Could not rewrite immutable Secret $ns/$name: $(cat "$error_file")" >&2
        elif grep -qi 'conflict' "$error_file" && (( attempt < 5 )); then
          sleep "$attempt"
          continue
        else
          echo "Could not rewrite Secret $ns/$name: $(cat "$error_file")" >&2
        fi
        failed=1
        break
      done
    done < <(kubectl get secrets --all-namespaces -o json | python3 -c 'import json,sys; [print(x["metadata"]["namespace"]+"\t"+x["metadata"]["name"]) for x in json.load(sys.stdin).get("items",[])]')
    rm -f "$error_file"
    (( failed == 0 )) || { echo 'One or more Secrets could not be rewritten; old key remains available.' >&2; exit 1; }
    if ! "$VERIFY" --strict "${MASTERS[@]}"; then echo 'Verification failed; old key remains available. Resume after resolving the failure.' >&2; exit 1; fi
  fi
  save_phase 5
fi
if (( PHASE < 6 )); then step 6 'remove old key only after completeness verification passed'; mutate_config remove-old "$new_key"; save_phase 6; fi
if (( PHASE < 7 )); then
  step 7 'sync final config and roll apiservers one at a time'
  rollout_all
  save_phase 7
  clear_state
fi
echo "Rotation phases complete. Active key: $NEW_KEY_NAME (previous: $BEFORE_KEY_NAME)."
