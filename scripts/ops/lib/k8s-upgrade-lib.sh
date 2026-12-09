#!/usr/bin/env bash
# Shared operator-side helpers for scripts/ops/upgrade-k8s.sh (macOS /bin/bash 3.2 compatible).
# Sourced by upgrade-k8s.sh after CLI parsing and prerequisite checks.

kube() {
  if [[ -n "$KUBECONFIG_PATH" ]]; then
    "$KUBECTL_BIN" --kubeconfig "$KUBECONFIG_PATH" --request-timeout=15s "$@"
  else
    "$KUBECTL_BIN" --request-timeout=15s "$@"
  fi
}

kube_long() {
  # Long-running kubectl watches (wait, drain) use their own --timeout, not --request-timeout=15s.
  if [[ -n "$KUBECONFIG_PATH" ]]; then
    "$KUBECTL_BIN" --kubeconfig "$KUBECONFIG_PATH" "$@"
  else
    "$KUBECTL_BIN" "$@"
  fi
}

mapping_for_node() {
  local want="$1" m
  for m in "${NODES[@]}"; do
    if [[ "${m%%=*}" == "$want" ]]; then printf '%s\n' "$m"; return 0; fi
  done
  return 1
}

# D-K8SUP-LOCK launcher (runs on the node as root via `bash -c`): stages the node script, then runs the
# mutating action under `flock -n` (rc 75 = held) detached from the ssh session. See k8s-upgrade-node.sh.
K8S_NODE_LAUNCHER=""
read -r -d '' K8S_NODE_LAUNCHER <<'LAUNCHER_EOF' || true
set -u
umask 077
base="${NARWHAL_UPGRADE_BACKUP_BASE:-/var/lib/narwhal/k8s-upgrade}"
if [ ! -d "$base" ]; then install -d -o root -g root -m 700 "$base" || exit 1; fi
script=$(mktemp "$base/.node-script.XXXXXX") || exit 1
cat > "$script" || { rm -f "$script"; exit 1; }
envs=("HOME=${HOME:-/root}" DEBIAN_FRONTEND=noninteractive)
for v in NARWHAL_UPGRADE_BACKUP_BASE PID_CHANGE_MAX_ATTEMPTS PID_CHANGE_SLEEP READYZ_MAX_ATTEMPTS READYZ_SLEEP K8S_RETRY_WAIT_SECS; do
  [ -z "${!v:-}" ] || envs+=("$v=${!v}")
done
inner='bash "$0" "$@"; rc=$?; rm -f "$0"; exit "$rc"'
runner=(env "${envs[@]}" flock -n -E 75 "$base/.lock" bash -c "$inner" "$script" "$@")
if command -v systemd-run >/dev/null 2>&1 && [ -d "${K8S_SYSTEMD_RUN_DIR:-/run/systemd/system}" ]; then
  systemd-run --quiet --wait --pipe --collect "--unit=narwhal-k8s-upgrade-$$" "${runner[@]}"
elif command -v setsid >/dev/null 2>&1; then
  setsid -w "${runner[@]}"
else
  echo "WARNING: neither systemd-run nor setsid found; the action is not detached from this ssh session" >&2
  "${runner[@]}"
fi
rc=$?
rm -f "$script"
if [ "$rc" = 75 ]; then
  echo "ERROR: another k8s-upgrade node action holds $base/.lock on this node; wait for it to finish, then re-run" >&2
fi
exit "$rc"
LAUNCHER_EOF

node_action_mutates() {
  case "$1" in
    checkpoint|save-cluster-config|step-packages|step-kubeadm|step-kubelet|rollback-node) return 0 ;;
    *) return 1 ;;
  esac
}

run_node() {
  local mapping="$1"; shift
  local host="${mapping#*=}" launcher_b64=""
  local -a env_args=("NARWHAL_UPGRADE_BACKUP_BASE=${BACKUP_BASE}") node_cmd=(bash -s --)
  [[ -n "${PID_CHANGE_MAX_ATTEMPTS:-}" ]] && env_args+=("PID_CHANGE_MAX_ATTEMPTS=${PID_CHANGE_MAX_ATTEMPTS}")
  [[ -n "${PID_CHANGE_SLEEP:-}" ]] && env_args+=("PID_CHANGE_SLEEP=${PID_CHANGE_SLEEP}")
  [[ -n "${READYZ_MAX_ATTEMPTS:-}" ]] && env_args+=("READYZ_MAX_ATTEMPTS=${READYZ_MAX_ATTEMPTS}")
  [[ -n "${READYZ_SLEEP:-}" ]] && env_args+=("READYZ_SLEEP=${READYZ_SLEEP}")
  [[ -n "${TIMEOUT:-}" ]] && env_args+=("K8S_RETRY_WAIT_SECS=${TIMEOUT}")
  if node_action_mutates "${1:-}"; then
    if [[ "$host" == local ]]; then
      node_cmd=(bash -c "$K8S_NODE_LAUNCHER" narwhal-node)
    else
      launcher_b64=$(printf '%s' "$K8S_NODE_LAUNCHER" | base64 | tr -d '\n')
    fi
  fi
  if [[ "$host" == local ]]; then
    if ((EUID == 0)); then
      env "${env_args[@]}" "${node_cmd[@]}" "$@" < "$NODE_SCRIPT"
    else
      sudo -n env "${env_args[@]}" "${node_cmd[@]}" "$@" < "$NODE_SCRIPT"
    fi
  else
    local remote_cmd="sudo -n env" item q
    for item in "${env_args[@]}"; do
      printf -v q '%q' "$item"
      remote_cmd="${remote_cmd} ${q}"
    done
    if [[ -n "$launcher_b64" ]]; then
      remote_cmd="${remote_cmd} bash -c \"\$(printf %s ${launcher_b64} | base64 -d)\" narwhal-node"
    else
      remote_cmd="${remote_cmd} bash -s --"
    fi
    for item in "$@"; do
      printf -v q '%q' "$item"
      remote_cmd="${remote_cmd} ${q}"
    done
    "${SSH[@]}" "$host" "$remote_cmd" < "$NODE_SCRIPT"
  fi
}

topology_from_gate_out() {
  # Parses the kubelet-skew helper output (GATE_OUT) into the topology globals used by apply/rollback hints.
  local n
  CONTROL_PLANE_COUNT=$(printf '%s' "$GATE_OUT" | json_field controlPlaneCount 2>/dev/null || echo 0)
  # Read by run_apply in upgrade-k8s.sh
  # shellcheck disable=SC2034
  SCHEDULABLE_COUNT=$(printf '%s' "$GATE_OUT" | json_field schedulableCount 2>/dev/null || echo 0)
  CP_NODES=(); while IFS= read -r n; do [[ -n "$n" ]] && CP_NODES+=("$n"); done <<< "$(printf '%s' "$GATE_OUT" | json_field controlPlanes 2>/dev/null || true)"
  WORKER_NODES=(); while IFS= read -r n; do [[ -n "$n" ]] && WORKER_NODES+=("$n"); done <<< "$(printf '%s' "$GATE_OUT" | json_field workers 2>/dev/null || true)"
  return 0
}

add_gate() {
  local id="$1" res="$2" reason="$3"
  if [[ "$res" != "PASS" && "$res" != "FAIL" && "$res" != "SKIP" ]]; then
    reason="invalid gate result '${res}': ${reason}"
    res="FAIL"
  fi
  python3 -c 'import json,sys; print(json.dumps({"id":sys.argv[1],"result":sys.argv[2],"reason":sys.argv[3]}))' \
    "$id" "$res" "$reason" >> "$WORK/gates.jsonl"
  printf '[%s] %s: %s\n' "$res" "$id" "$reason"
}

record_node() {
  local name="$1" role="$2" ver="$3" step="$4" res="$5"
  python3 -c 'import json,sys; print(json.dumps({"name":sys.argv[1],"role":sys.argv[2],"kubeletVersion":sys.argv[3],"step":sys.argv[4],"result":sys.argv[5]}))' \
    "$name" "$role" "$ver" "$step" "$res" >> "$WORK/nodes.jsonl"
}

json_field() {
  python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); v=d.get(sys.argv[1],""); print("\n".join(str(x) for x in v) if isinstance(v,list) else v)' "$1"
}

run_helper() {
  # Fail-closed wrapper around k8s-upgrade.py: non-zero exit, invalid JSON, or
  # result not in {PASS,FAIL,SKIP} yields GATE_RES=FAIL and returns non-zero.
  local rc=0 parsed=""
  GATE_OUT=""
  GATE_RES="FAIL"
  GATE_REASON=""
  GATE_OUT=$(python3 "$HELPER" "$@" 2>"$WORK/helper.err") || rc=$?
  if ((rc != 0)); then
    GATE_REASON="helper ${1} failed (rc=${rc}): $(tr '\n' ' ' < "$WORK/helper.err" 2>/dev/null || true)"
    return 1
  fi
  if ! parsed=$(printf '%s' "$GATE_OUT" | python3 -c '
import json, sys
try:
    d = json.loads(sys.stdin.read())
except Exception as exc:
    print(f"FAIL\tinvalid helper JSON: {exc}")
    sys.exit(1)
if not isinstance(d, dict):
    print("FAIL\thelper JSON is not an object")
    sys.exit(1)
res = d.get("result", "")
reason = str(d.get("reason", "") or "").replace("\t", " ").replace("\n", " ")
if res not in ("PASS", "FAIL", "SKIP"):
    print(f"FAIL\tinvalid helper result: {res!r}")
    sys.exit(1)
print(f"{res}\t{reason}")
' 2>"$WORK/helper-parse.err"); then
    GATE_RES="FAIL"
    GATE_REASON="${parsed#*	}"
    [[ -n "$GATE_REASON" ]] || GATE_REASON="helper ${1} returned invalid JSON/result"
    return 1
  fi
  # Read by callers in upgrade-k8s.sh and k8s-upgrade-verify.sh
  # shellcheck disable=SC2034
  GATE_RES="${parsed%%	*}"
  GATE_REASON="${parsed#*	}"
  return 0
}

cluster_state_key() {
  local srv=""
  srv=$(kube config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)
  if [[ -z "$srv" && -n "$KUBECONFIG_PATH" ]]; then
    srv="kubeconfig:${KUBECONFIG_PATH}"
  fi
  # Set for caller upgrade-k8s.sh
  # shellcheck disable=SC2034
  CLUSTER_SERVER_URL="$srv"
  # shellcheck disable=SC2034
  CLUSTER_STATE_KEY=$(python3 "$HELPER" state cluster-key "$srv" 2>/dev/null) || CLUSTER_STATE_KEY=""
  # L5: callers run inside `if !` contexts where set -e is off, so report failure explicitly.
  [[ -n "$CLUSTER_STATE_KEY" ]]
}

print_rollback_hint() {
  local mapping="$1" bdir="$2" need_uncordon="${3:-0}"
  printf 'ROLLBACK COMMAND:' >&2
  if [[ "$BACKUP_BASE" != "/var/lib/narwhal/k8s-upgrade" ]]; then
    printf ' NARWHAL_UPGRADE_BACKUP_BASE=%q' "$BACKUP_BASE" >&2
  fi
  printf ' bash %q' "$0" >&2
  [[ -z "$KUBECONFIG_PATH" ]] || printf ' --kubeconfig %q' "$KUBECONFIG_PATH" >&2
  if [[ "${mapping#*=}" == local ]]; then
    printf ' --local %q' "${mapping%%=*}" >&2
  else
    printf ' --node %q --known-hosts %q' "$mapping" "$KNOWN_HOSTS" >&2
  fi
  [[ -z "$IDENTITY" ]] || printf ' --identity %q' "$IDENTITY" >&2
  local opt
  for opt in "${SSH_OPT_VALS[@]+"${SSH_OPT_VALS[@]}"}"; do printf ' --ssh-opt %q' "$opt" >&2; done
  printf ' --rollback %q\n' "$bdir" >&2
  if [[ "$need_uncordon" == "1" ]]; then
    printf 'UNCORDON COMMAND: %q' "$KUBECTL_BIN" >&2
    [[ -z "$KUBECONFIG_PATH" ]] || printf ' --kubeconfig %q' "$KUBECONFIG_PATH" >&2
    printf ' uncordon %q\n' "${mapping%%=*}" >&2
  fi
}

# M4/M5: nodes touched by this apply, in apply order (control planes first, then workers).
APPLIED_MAPPINGS=()

print_all_nodes_rollback_hint() {
  # D-K8SUP-FINISHED: ONE --rollback over every node always closes the run (workers first, then control planes in
  # reverse apply order, built here so the printed order is right). The per-node commands below also close it once
  # together they cover every node (the run's node set is recorded in state).
  local bdir="$1" m i order=() all=() remote=0
  for m in "${CP_NODES[@]+"${CP_NODES[@]}"}"; do all+=("$(mapping_for_node "$m")"); done
  for m in "${WORKER_NODES[@]+"${WORKER_NODES[@]}"}"; do all+=("$(mapping_for_node "$m")"); done
  if ((${#all[@]} == 0)); then all=("${NODES[@]}"); fi
  for ((i = ${#all[@]} - 1; i >= 0; i--)); do order+=("${all[$i]}"); done
  printf 'ROLLBACK ALL-NODES COMMAND:' >&2
  if [[ "$BACKUP_BASE" != "/var/lib/narwhal/k8s-upgrade" ]]; then
    printf ' NARWHAL_UPGRADE_BACKUP_BASE=%q' "$BACKUP_BASE" >&2
  fi
  printf ' bash %q' "$0" >&2
  [[ -z "$KUBECONFIG_PATH" ]] || printf ' --kubeconfig %q' "$KUBECONFIG_PATH" >&2
  for m in "${order[@]}"; do
    if [[ "${m#*=}" == local ]]; then
      printf ' --local %q' "${m%%=*}" >&2
    else
      printf ' --node %q' "$m" >&2
      remote=1
    fi
  done
  ((remote == 0)) || printf ' --known-hosts %q' "$KNOWN_HOSTS" >&2
  [[ -z "$IDENTITY" ]] || printf ' --identity %q' "$IDENTITY" >&2
  local opt
  for opt in "${SSH_OPT_VALS[@]+"${SSH_OPT_VALS[@]}"}"; do printf ' --ssh-opt %q' "$opt" >&2; done
  printf ' --rollback %q\n' "$bdir" >&2
}

print_applied_rollback_hints() {
  # Roll back workers first, then control planes in reverse apply order == reverse of the apply order.
  local bdir="$1" i
  print_all_nodes_rollback_hint "$bdir"
  for ((i = ${#APPLIED_MAPPINGS[@]} - 1; i >= 0; i--)); do
    print_rollback_hint "${APPLIED_MAPPINGS[$i]}" "$bdir" 0
  done
}

ensure_state_dir() {
  # L2: the state dir holds cluster state, reports and kube-bench baselines: owner-only, always.
  mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
}

STATE_LOCK_DIR=""
STATE_LOCK_HELD=0
SKIP_REPORT=0

acquire_state_lock() {
  local lock_dir="${STATE_DIR}/state.json.lock" holder_pid=""
  ensure_state_dir
  if mkdir "$lock_dir" 2>/dev/null; then
    chmod 700 "$lock_dir" 2>/dev/null || true
    printf '%s\n' "$$" > "${lock_dir}/pid"
    STATE_LOCK_DIR="$lock_dir"
    STATE_LOCK_HELD=1
    return 0
  fi
  if [[ -r "${lock_dir}/pid" ]]; then
    holder_pid=$(cat "${lock_dir}/pid" 2>/dev/null || true)
  fi
  if [[ -n "$holder_pid" && "$holder_pid" =~ ^[0-9]+$ ]] && kill -0 "$holder_pid" 2>/dev/null; then
    echo "ERROR: another upgrade-k8s.sh process holds state lock ${lock_dir} (pid=${holder_pid})" >&2
  else
    echo "ERROR: stale state lock ${lock_dir} held by pid=${holder_pid:-unknown} (process not running); verify no upgrade is active and remove ${lock_dir} before retrying" >&2
  fi
  return 1
}

release_state_lock() {
  if ((STATE_LOCK_HELD == 1)) && [[ -n "$STATE_LOCK_DIR" ]]; then
    rm -rf "$STATE_LOCK_DIR" 2>/dev/null || true
    STATE_LOCK_HELD=0
  fi
}

fetch_existing_report_cm() {
  local out_file="$1" err_file="$2"
  : > "$out_file"
  : > "$err_file"
  kube -n kube-system get cm narwhal-k8s-upgrade-report -o json > "$out_file" 2> "$err_file" || true
  python3 -c '
import json, sys
p = sys.argv[1]
try:
    d = json.loads(open(p, encoding="utf-8").read() or "{}")
    print((d.get("metadata") or {}).get("resourceVersion", ""))
except Exception:
    print("")
' "$out_file" 2>/dev/null || true
}

publish_report() {
  # D-K8SUP-REPORT: resourceVersion-safe ConfigMap write preserving last<Phase>; never mask real rc.
  local finished_at rv="" cm_err=""
  finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  python3 - "$WORK/gates.jsonl" "$WORK/nodes.jsonl" "$WORK/spec.json" \
    "$MODE" "$PHASE_RESULT" "$STARTED_AT" "$finished_at" "$CURRENT_VERSION" "$TARGET" "$CONTROL_PLANE_COUNT" "$BACKUP_DIR" <<'PY'
import json, sys
gates = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
nodes_map = {}
for l in open(sys.argv[2], encoding="utf-8"):
    if l.strip():
        n = json.loads(l)
        nodes_map[n["name"]] = n
spec = {
    "phase": sys.argv[4],
    "result": sys.argv[5],
    "startedAt": sys.argv[6],
    "finishedAt": sys.argv[7],
    "currentVersion": sys.argv[8],
    "targetVersion": sys.argv[9],
    "controlPlaneCount": int(sys.argv[10]),
    "nodes": list(nodes_map.values()),
    "gates": gates,
    "backupDir": sys.argv[11],
}
with open(sys.argv[3], "w", encoding="utf-8") as fh:
    json.dump(spec, fh)
PY
  rv=$(fetch_existing_report_cm "$WORK/cm-existing.json" "$WORK/cm-get.err")
  cm_err=$(cat "$WORK/cm-get.err" 2>/dev/null || true)
  python3 "$HELPER" build-report "$WORK/spec.json" "$WORK/report.json" "$WORK/cm-create.json" "$WORK/cm-patch.json" "$rv" "$WORK/cm-existing.json"
  if ensure_state_dir 2>/dev/null; then
    cp "$WORK/report.json" "$STATE_DIR/last-report.json" 2>/dev/null && chmod 600 "$STATE_DIR/last-report.json" 2>/dev/null || true
  fi
  if [[ -n "$rv" ]]; then
    if ! kube -n kube-system patch cm narwhal-k8s-upgrade-report --type merge --patch-file "$WORK/cm-patch.json" >/dev/null 2>"$WORK/cm-patch.err"; then
      rv=$(fetch_existing_report_cm "$WORK/cm-existing.json" "$WORK/cm-get.err")
      [[ -n "$rv" ]] || { cat "$WORK/cm-patch.err" >&2; return 1; }
      python3 "$HELPER" build-report "$WORK/spec.json" "$WORK/report.json" "$WORK/cm-create.json" "$WORK/cm-patch.json" "$rv" "$WORK/cm-existing.json"
      kube -n kube-system patch cm narwhal-k8s-upgrade-report --type merge --patch-file "$WORK/cm-patch.json" >/dev/null
    fi
  elif [[ "$cm_err" == *"NotFound"* || "$cm_err" == *"not found"* || -z "$cm_err" ]]; then
    if ! kube create -f "$WORK/cm-create.json" >/dev/null 2>"$WORK/cm-create.err"; then
      rv=$(fetch_existing_report_cm "$WORK/cm-existing.json" "$WORK/cm-get.err")
      [[ -n "$rv" ]] || return 1
      python3 "$HELPER" build-report "$WORK/spec.json" "$WORK/report.json" "$WORK/cm-create.json" "$WORK/cm-patch.json" "$rv" "$WORK/cm-existing.json"
      kube -n kube-system patch cm narwhal-k8s-upgrade-report --type merge --patch-file "$WORK/cm-patch.json" >/dev/null
    fi
  else
    echo "cannot read ConfigMap kube-system/narwhal-k8s-upgrade-report: ${cm_err}" >&2
    return 1
  fi
}

cleanup_and_report() {
  local real_rc=$?
  trap - EXIT INT TERM
  if ((real_rc == 0)); then PHASE_RESULT="PASS"; else PHASE_RESULT="FAIL"; fi
  if ((SKIP_REPORT == 0)); then
    if ! publish_report 2>"$WORK/report-pub.err"; then
      # kubectl stderr lands in the cm-*.err files (API down => only these carry the reason).
      local pub_reason saved=""
      pub_reason=$(cat "$WORK/report-pub.err" "$WORK/cm-get.err" "$WORK/cm-create.err" "$WORK/cm-patch.err" 2>/dev/null | tr '\n' ' ' || true)
      if [[ -s "$WORK/report.json" ]] && ensure_state_dir 2>/dev/null; then
        saved="$STATE_DIR/unpublished-report-$(date -u +%Y%m%dT%H%M%SZ)-$$.json"
        cp "$WORK/report.json" "$saved" 2>/dev/null && chmod 600 "$saved" 2>/dev/null || saved=""
      fi
      echo "WARN: failed to publish ConfigMap kube-system/narwhal-k8s-upgrade-report: ${pub_reason:-no error text captured}" >&2
      if [[ -n "$saved" ]]; then
        echo "WARN: report JSON saved locally: ${saved} (latest: ${STATE_DIR}/last-report.json)" >&2
      else
        echo "WARN: report JSON could not be saved under ${STATE_DIR}" >&2
      fi
    fi
  fi
  release_state_lock
  rm -rf "$WORK"
  exit "$real_rc"
}

load_cluster_basics() {
  if ! kube version -o json > "$WORK/version.json" 2>"$WORK/version.err"; then
    add_gate cluster_reachable FAIL "kubectl version failed: $(cat "$WORK/version.err")"
    return 1
  fi
  CURRENT_VERSION=$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("serverVersion") or {}).get("gitVersion",""))' "$WORK/version.json")
  if ! kube get nodes -o json > "$WORK/nodes.json" 2>"$WORK/nodes.err"; then
    add_gate cluster_reachable FAIL "kubectl get nodes failed: $(cat "$WORK/nodes.err")"
    return 1
  fi
  return 0
}

wait_node_ready() {
  local node="$1" expected_ver="$2" deadline=$((SECONDS + TIMEOUT))
  until kube get node "$node" -o json > "$WORK/node-check.json" 2>/dev/null \
    && python3 "$HELPER" node-ready "$WORK/node-check.json" "$expected_ver"; do
    if ((SECONDS >= deadline)); then
      echo "ERROR: timed out waiting for node ${node} Ready at ${expected_ver}" >&2
      return 1
    fi
    sleep 2
  done
}

node_completed_in_state() {
  local state_json="$1" node="$2"
  python3 -c 'import json,sys; st=json.loads(sys.argv[1]); sys.exit(0 if sys.argv[2] in st.get("completedNodes",[]) else 1)' "$state_json" "$node"
}

step_completed_in_state() {
  local state_json="$1" node="$2" step="$3"
  python3 -c 'import json,sys; st=json.loads(sys.argv[1]); comp=(st.get("nodeSteps",{}).get(sys.argv[2]) or {}).get("completed",[]); sys.exit(0 if sys.argv[3] in comp else 1)' "$state_json" "$node" "$step"
}

live_packages_satisfied() {
  local mapping="$1" target="$2"
  run_node "$mapping" check-packages-installed "$target" >/dev/null 2>&1
}

live_kubeadm_satisfied() {
  local role="$1" mapping="$2" target="$3" live_sv="" img_out="" img_res=""
  if ! kube version -o json > "$WORK/live-ver.json" 2>/dev/null; then
    return 1
  fi
  live_sv=$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("serverVersion") or {}).get("gitVersion",""))' "$WORK/live-ver.json" 2>/dev/null || true)
  if ! python3 "$HELPER" semver-ge "$live_sv" "$target" >/dev/null 2>&1; then
    return 1
  fi
  if [[ "$role" == "control-plane" ]]; then
    if ! run_node "$mapping" read-apiserver-manifest > "$WORK/live-apiserver.yaml" 2>/dev/null; then
      return 1
    fi
    img_out=$(python3 "$HELPER" apiserver-image "$WORK/live-apiserver.yaml" "$target" 2>/dev/null) || return 1
    img_res=$(printf '%s' "$img_out" | json_field result 2>/dev/null || true)
    [[ "$img_res" == "PASS" ]] || return 1
  fi
  return 0
}

live_node_ready_at_target() {
  local node="$1" target="$2"
  kube get node "$node" -o json > "$WORK/live-node.json" 2>/dev/null \
    && python3 "$HELPER" node-ready "$WORK/live-node.json" "$target" >/dev/null 2>&1
}
