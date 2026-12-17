#!/usr/bin/env bash
# Gated Kubernetes upgrade script: preflight -> per-node apply -> post verify -> rollback.
#
# D-K8SUP-NOCONTROLLER: plain operator-host script over SSH (or --local); no controller/DaemonSet/Job;
#   portal (#978) only reads the report ConfigMap and never executes upgrades.
#   Reason: host binary/static-pod upgrades conflict with CIS hardening if run as a workload.
#   Cost: operator runs this CLI from a host with SSH + kubeconfig access.
#   Escape hatch: follow docs/common/k8s-upgrade.md manual steps or run with --local per node.
# D-K8SUP-ONE-MINOR: enforced in lib/k8s-upgrade.py (same-minor patch or exact +1 minor only).
# D-K8SUP-COOLING: 7-day release cooling window (--release-date YYYY-MM-DD or matrix; --skip-cooling).
# D-K8SUP-COOLING-OWNER: compatibility-matrix.json coolingExceptions lets ONE exact version through the window with a
#   loud warning (owner decision: no cooling for OSS upgrades); any other fresh version still fails closed.
# D-K8SUP-IMAGES: read-only image check in preflight; kubeadm config images pull before upgrade apply.
# D-K8SUP-REPORT: publishes ConfigMap narwhal-k8s-upgrade-report in kube-system (label
#   narwhal.io/upgrade-report=kubernetes, key report.json, schemaVersion "1", <= 512 KiB) via
#   resourceVersion-safe create/patch preserving last<Phase> sub-objects; never masks real exit code.
#   Cost: one ConfigMap write per run. Escape hatch: local copy in STATE_DIR/last-report.json.
# D-K8SUP-DEPRECATED: reads apiserver_requested_deprecated_apis from kubectl get --raw /metrics.
# D-K8SUP-SINGLE: if control-plane node count == 1, --apply refuses without --accept-downtime.
#   Reason: single control-plane upgrade causes unavoidable API downtime.
#   Cost: explicit opt-in flag required on single-master topologies (#662).
#   Escape hatch: pass --accept-downtime during a maintenance window.
# D-K8SUP-KUBE-BENCH: post-upgrade CIS check via cis-benchmark-recorder.sh when --with-kube-bench is set.
# D-K8SUP-FINISHED: a plain --apply refuses while this cluster's state has a finished-less checkpointed run
#   (a previous --apply that did not pass post-verify): re-initialising state would take a new checkpoint of an
#   already half-upgraded node and a later rollback from it would "pass" without restoring anything.
#   The run is closed only by a passing post-verify (state `finished`) or a fully successful rollback (state cleared).
#   Cost: after an abandoned run the operator must --resume or --rollback first. Escape hatch: --rollback <dir>
#   on every node, or delete the cluster entry from STATE_DIR/state.json when the run is known to be void.
# D-K8SUP-ROLLBACK: --rollback BACKUP_DIR restores manifests (skipping etcd.yaml on etcd minor mismatch),
#   patches (content vs .absent), APT sources/keyring, kubeadm-config ClusterConfiguration, and
#   previous package versions; prints etcd snapshot restore command without running it.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
HELPER="$SCRIPT_DIR/lib/k8s-upgrade.py"
LIB_SH="$SCRIPT_DIR/lib/k8s-upgrade-lib.sh"
VERIFY_SH="$SCRIPT_DIR/lib/k8s-upgrade-verify.sh"
NODE_SCRIPT="$SCRIPT_DIR/lib/k8s-upgrade-node.sh"
COMPAT_MATRIX_PATH="${COMPAT_MATRIX_PATH:-$REPO_ROOT/docs/common/compatibility-matrix.json}"
VERIFY_CLUSTER_SCRIPT="${VERIFY_CLUSTER_SCRIPT:-$REPO_ROOT/scripts/test/verify-cluster.sh}"
CIS_RECORDER_SCRIPT="${CIS_RECORDER_SCRIPT:-$REPO_ROOT/scripts/ops/cis-benchmark-recorder.sh}"
CONFORMANCE_DIR="${CONFORMANCE_DIR:-$REPO_ROOT/scripts/test/conformance}"
CONFORMANCE_RUNNER="run-conformance.sh" # the exact #453 entry; nothing else in the dir is ever executed
STATE_DIR="${NARWHAL_UPGRADE_STATE_DIR:-$HOME/.narwhal/k8s-upgrade}"
BACKUP_BASE="${NARWHAL_UPGRADE_BACKUP_BASE:-/var/lib/narwhal/k8s-upgrade}"
ETCD_SNAPSHOT_MIN_MB="${ETCD_SNAPSHOT_MIN_MB:-512}"
AIRGAP="${AIRGAP:-0}"
KUBECTL_BIN="${KUBECTL:-kubectl}"

KUBECONFIG_PATH=""; TARGET=""; MODE=""; ROLLBACK_DIR=""
RELEASE_DATE=""; SKIP_COOLING=0; SKIP_COOLING_REASON=""
ACCEPT_DOWNTIME=0; RESUME=0; WITH_CONFORMANCE=0; WITH_KUBE_BENCH=0
TIMEOUT=300; IDENTITY=""; KNOWN_HOSTS="$HOME/.ssh/known_hosts"
NODES=(); SSH_OPTS=(); SSH_OPT_VALS=()

usage() {
  cat >&2 <<'EOF'
usage: upgrade-k8s.sh [--kubeconfig FILE] (--node NAME=USER@HOST ... | --local NAME ...)
  [--identity KEY] [--known-hosts FILE] [--ssh-opt OPT]... [--timeout SECONDS]
  (--target vX.Y.Z [--release-date YYYY-MM-DD | --skip-cooling [REASON]]
     [--preflight | --apply [--accept-downtime] [--resume]] [--with-conformance] [--with-kube-bench]
   | --verify [--target vX.Y.Z] [--with-conformance] [--with-kube-bench]
   | --rollback BACKUP_DIR)
EOF
  exit 2
}

set_mode() {
  [[ -z "$MODE" ]] || { echo "conflicting mode flags: --$MODE and --$1" >&2; usage; }
  MODE="$1"
}

while (($#)); do
  case "$1" in
    --kubeconfig) KUBECONFIG_PATH="${2:?--kubeconfig requires a file}"; shift 2 ;;
    --node) NODES+=("${2:?--node requires NAME=USER@HOST}"); shift 2 ;;
    --local) NODES+=("${2:?--local requires NAME}=local"); shift 2 ;;
    --identity) IDENTITY="${2:?--identity requires a key}"; shift 2 ;;
    --known-hosts) KNOWN_HOSTS="${2:?--known-hosts requires a file}"; shift 2 ;;
    --ssh-opt) SSH_OPTS+=(-o "${2:?--ssh-opt requires an OpenSSH option}"); SSH_OPT_VALS+=("$2"); shift 2 ;;
    --timeout) TIMEOUT="${2:?--timeout requires seconds}"; shift 2 ;;
    --target) TARGET="${2:?--target requires vX.Y.Z}"; shift 2 ;;
    --release-date) RELEASE_DATE="${2:?--release-date requires YYYY-MM-DD}"; shift 2 ;;
    --skip-cooling)
      SKIP_COOLING=1
      if (($# >= 2)) && [[ "$2" != -* ]]; then
        SKIP_COOLING_REASON="$2"
        shift 2
      else
        shift
      fi
      ;;
    --preflight) set_mode preflight; shift ;;
    --apply) set_mode apply; shift ;;
    --verify) set_mode verify; shift ;;
    --rollback) set_mode rollback; ROLLBACK_DIR="${2:?--rollback requires BACKUP_DIR}"; shift 2 ;;
    --accept-downtime) ACCEPT_DOWNTIME=1; shift ;;
    --resume) RESUME=1; shift ;;
    --with-conformance) WITH_CONFORMANCE=1; shift ;;
    --with-kube-bench) WITH_KUBE_BENCH=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$MODE" ]] || MODE="preflight"
[[ -r "$HELPER" && -r "$LIB_SH" && -r "$VERIFY_SH" && -r "$NODE_SCRIPT" && ${#NODES[@]} -gt 0 && "$TIMEOUT" =~ ^[1-9][0-9]*$ ]] || usage
[[ -z "$KUBECONFIG_PATH" || -r "$KUBECONFIG_PATH" ]] || { echo "unreadable kubeconfig: $KUBECONFIG_PATH" >&2; exit 2; }
[[ "$AIRGAP" == "0" || "$AIRGAP" == "1" ]] || { echo "invalid AIRGAP (expected 0 or 1): $AIRGAP" >&2; exit 2; }
if [[ -n "$TARGET" && ! "$TARGET" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "invalid --target (expected vX.Y.Z): $TARGET" >&2
  exit 2
fi
if [[ -n "$RELEASE_DATE" && ! "$RELEASE_DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "invalid --release-date (expected YYYY-MM-DD): $RELEASE_DATE" >&2
  exit 2
fi
need_ssh=0
for mapping in "${NODES[@]}"; do
  [[ "$mapping" =~ ^[a-z0-9][a-z0-9.-]*=(local|[a-zA-Z0-9_-]+@[a-zA-Z0-9.-]+)$ ]] || {
    echo "invalid node mapping: $mapping" >&2; exit 2
  }
  [[ "${mapping#*=}" == "local" ]] || need_ssh=1
done
if [[ "$MODE" == "preflight" || "$MODE" == "apply" ]]; then
  [[ -n "$TARGET" ]] || { echo "--target vX.Y.Z is required for --$MODE" >&2; exit 2; }
fi
if [[ "$MODE" == "rollback" ]]; then
  expected_prefix="${BACKUP_BASE%/}/run."
  rb_suffix=""
  if [[ "$ROLLBACK_DIR" == "${expected_prefix}"* ]]; then
    rb_suffix="${ROLLBACK_DIR#"${expected_prefix}"}"
  fi
  if [[ "$ROLLBACK_DIR" == *".."* || -z "$rb_suffix" || ! "$rb_suffix" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "invalid --rollback BACKUP_DIR (expected ${expected_prefix}<id>): $ROLLBACK_DIR" >&2
    exit 2
  fi
fi

# Require operator tools up front so missing yq/python3/kubectl never passes a gate silently.
for req_bin in python3 yq "$KUBECTL_BIN"; do
  if ! command -v "$req_bin" >/dev/null 2>&1; then
    echo "ERROR: required tool '$req_bin' not found on PATH" >&2
    exit 2
  fi
done
if ((need_ssh == 1)) && ! command -v ssh >/dev/null 2>&1; then
  echo "ERROR: required tool 'ssh' not found on PATH" >&2
  exit 2
fi

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KNOWN_HOSTS")
[[ -z "$IDENTITY" ]] || SSH+=(-i "$IDENTITY")
SSH+=("${SSH_OPTS[@]+"${SSH_OPTS[@]}"}")

# shellcheck source=scripts/ops/lib/k8s-upgrade-lib.sh
source "$LIB_SH"
# shellcheck source=scripts/ops/lib/k8s-upgrade-verify.sh
source "$VERIFY_SH"

WORK=$(mktemp -d); chmod 700 "$WORK"
STARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
CURRENT_VERSION=""; CONTROL_PLANE_COUNT=0; SCHEDULABLE_COUNT=0; BACKUP_DIR=""; PHASE_RESULT="FAIL"
CLUSTER_STATE_KEY=""; CLUSTER_SERVER_URL=""
ACTIVE_APPLY_MAPPING=""; ACTIVE_APPLY_NEED_UNCORDON=0
CP_NODES=(); WORKER_NODES=()
GATE_OUT=""; GATE_RES="FAIL"; GATE_REASON=""
: > "$WORK/gates.jsonl"
: > "$WORK/nodes.jsonl"

handle_signal() {
  local sig="$1" code="$2"
  echo "Interrupted by SIG${sig}" >&2
  if [[ "$MODE" == "apply" && -n "$BACKUP_DIR" ]]; then
    # M5: the node being worked on first (it is the latest touched), then every earlier touched node, workers first.
    if [[ -n "$ACTIVE_APPLY_MAPPING" ]]; then
      print_rollback_hint "$ACTIVE_APPLY_MAPPING" "$BACKUP_DIR" "$ACTIVE_APPLY_NEED_UNCORDON"
    fi
    print_applied_rollback_hints "$BACKUP_DIR"
  fi
  exit "$code"
}

trap cleanup_and_report EXIT
trap 'handle_signal INT 130' INT
trap 'handle_signal TERM 143' TERM

run_preflight() {
  local fail_count=0 cli_csv="" m
  load_cluster_basics || return 1
  if ! cluster_state_key; then
    add_gate cluster_state_key FAIL "cannot derive the cluster state key (python3 helper failed)"
    return 1
  fi
  for m in "${NODES[@]}"; do cli_csv="${cli_csv:+${cli_csv},}${m%%=*}"; done

  # 1. Version rule (D-K8SUP-ONE-MINOR)
  local skew_cur="$CURRENT_VERSION" st_json="" st_cur="" st_resumable=""
  if [[ -f "$STATE_DIR/state.json" ]]; then
    st_json=$(python3 "$HELPER" state read "$STATE_DIR/state.json" "$CLUSTER_STATE_KEY" "$TARGET" 2>/dev/null || true)
    if [[ -n "$st_json" ]]; then
      st_cur=$(printf '%s' "$st_json" | json_field currentVersion)
      st_resumable=$(printf '%s' "$st_json" | json_field resumable)
    fi
  fi
  local resuming=0
  # resuming: --resume with recorded state for this cluster+target; run_apply re-verifies every step live
  if ((RESUME == 1)) && [[ -n "$st_json" ]]; then resuming=1; fi
  if ((RESUME == 1)) && [[ -n "$st_json" && ( "$st_resumable" == "True" || "$st_resumable" == "true" ) && "$CURRENT_VERSION" == "$TARGET" && -n "$st_cur" ]]; then
    run_helper version-rule "$st_cur" "$TARGET" || true
    skew_cur="$TARGET"
  else
    run_helper version-rule "$CURRENT_VERSION" "$TARGET" || true
    if ((RESUME == 0)) && [[ "$GATE_RES" == "FAIL" && "$CURRENT_VERSION" == "$TARGET" && -n "$st_json" && ( "$st_resumable" == "True" || "$st_resumable" == "true" ) ]]; then
      GATE_REASON="${GATE_REASON} (resumable state exists for ${TARGET} — pass --resume to continue)"
    fi
  fi
  add_gate version_rule "$GATE_RES" "$GATE_REASON"
  [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))

  # 2. Kubelet skew + topology discovery (requires CLI list to cover all cluster nodes)
  if run_helper kubelet-skew "$WORK/nodes.json" "$skew_cur" "$TARGET" "$cli_csv"; then
    :
  fi
  if [[ -n "$GATE_OUT" ]]; then
    topology_from_gate_out
    python3 -c 'import json,sys; [print(json.dumps(n)) for n in json.loads(sys.stdin.read()).get("nodes",[])]' <<< "$GATE_OUT" >> "$WORK/nodes.jsonl" 2>/dev/null || true
  fi
  add_gate kubelet_skew "$GATE_RES" "$GATE_REASON"
  [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))

  # 2b. H1: no mixed-version state (a half-applied earlier run must be resumed or rolled back, not re-checkpointed)
  local vc_errs="" vc_out vc_name vc_role
  if ((resuming == 1)); then
    add_gate version_consistency SKIP "resume of a recorded run: per-node live checks decide which steps are already satisfied"
  else
    for vc_name in "${CP_NODES[@]+"${CP_NODES[@]}"}" "${WORKER_NODES[@]+"${WORKER_NODES[@]}"}"; do
      vc_role=worker
      for cp_name in "${CP_NODES[@]+"${CP_NODES[@]}"}"; do [[ "$cp_name" != "$vc_name" ]] || vc_role=control-plane; done
      if ! vc_out=$(run_node "$(mapping_for_node "$vc_name")" check-version-line "$CURRENT_VERSION" "$vc_role" 2>&1); then
        vc_errs="${vc_errs:+${vc_errs}; }${vc_name}: $(printf '%s' "$vc_out" | tr '\n' ' ')"
      fi
    done
    if kube -n kube-system get pods -l component=kube-apiserver -o json > "$WORK/pre-mirror-pods.json" 2>"$WORK/pre-mp.err"; then
      run_helper mirror-pods "$WORK/pre-mirror-pods.json" "$CONTROL_PLANE_COUNT" "$CURRENT_VERSION" || true
      [[ "$GATE_RES" == "PASS" ]] || vc_errs="${vc_errs:+${vc_errs}; }kube-apiserver mirror pods: ${GATE_REASON}"
    else
      vc_errs="${vc_errs:+${vc_errs}; }cannot list kube-apiserver mirror pods: $(cat "$WORK/pre-mp.err" 2>/dev/null || true)"
    fi
    if [[ -z "$vc_errs" ]]; then
      add_gate version_consistency PASS "every node's kubeadm package and every kube-apiserver manifest/mirror pod is at ${CURRENT_VERSION}"
    else
      add_gate version_consistency FAIL "mixed or unverifiable versions (an earlier run was not finished? --apply --resume or --rollback): ${vc_errs}"
      fail_count=$((fail_count + 1))
    fi
  fi

  # 2c. dpkg state and hardening unit on every node (read-only; a package step on a broken dpkg or without
  #     narwhal-harden-node-files.service would fail half way, after nodes were already touched)
  local nd_errs="" nd_name nd_out hu_errs=""
  for m in "${NODES[@]}"; do
    nd_name="${m%%=*}"
    if ! nd_out=$(run_node "$m" check-pkg-audit 2>&1); then
      nd_errs="${nd_errs:+${nd_errs}; }${nd_name}: $(printf '%s' "$nd_out" | tr '\n' ' ')"
    fi
    if ! nd_out=$(run_node "$m" check-harden-unit 2>&1); then
      hu_errs="${hu_errs:+${hu_errs}; }${nd_name}: $(printf '%s' "$nd_out" | tr '\n' ' ')"
    fi
  done
  if [[ -z "$nd_errs" ]]; then
    add_gate dpkg_audit PASS "package audit is clean on all ${#NODES[@]} node(s)"
  else
    add_gate dpkg_audit FAIL "$nd_errs"
    fail_count=$((fail_count + 1))
  fi
  if [[ -z "$hu_errs" ]]; then
    add_gate harden_unit PASS "narwhal-harden-node-files.service exists on all ${#NODES[@]} node(s) (D-K8SUP-HARDEN)"
  else
    add_gate harden_unit FAIL "$hu_errs"
    fail_count=$((fail_count + 1))
  fi

  # 3. Compatibility matrix
  run_helper compat-matrix "$COMPAT_MATRIX_PATH" "$TARGET" || true
  add_gate compatibility_matrix "$GATE_RES" "$GATE_REASON"
  [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))

  # 4. 7-day release cooling window (D-K8SUP-COOLING)
  run_helper cooling "$TARGET" "$RELEASE_DATE" "$COMPAT_MATRIX_PATH" "$SKIP_COOLING" "$SKIP_COOLING_REASON" || true
  add_gate cooling_window "$GATE_RES" "$GATE_REASON"
  if [[ "$GATE_RES" == "PASS" && "$GATE_REASON" == "COOLING EXCEPTION"* ]]; then
    printf 'WARNING: %s\n' "$GATE_REASON" >&2
  fi
  [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))

  # 5. Deprecated APIs (D-K8SUP-DEPRECATED)
  if kube get --raw /metrics > "$WORK/metrics.txt" 2>"$WORK/metrics.err"; then
    run_helper deprecated-apis "$WORK/metrics.txt" "$TARGET" || true
    add_gate deprecated_apis "$GATE_RES" "$GATE_REASON"
  else
    GATE_RES="FAIL"
    add_gate deprecated_apis FAIL "cannot read /metrics: $(cat "$WORK/metrics.err")"
  fi
  [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))

  # 6. Package availability (read-only; respects AIRGAP=1)
  local tgt_no_v="${TARGET#v}" tgt_minor pkg_errs="" pkg_out
  tgt_minor=$(printf '%s' "$tgt_no_v" | awk -F. '{print $1"."$2}')
  for m in "${NODES[@]}"; do
    if ! pkg_out=$(run_node "$m" check-packages "$tgt_no_v" "$tgt_minor" "$AIRGAP" 2>&1); then
      pkg_errs="${pkg_errs:+${pkg_errs}; }${m%%=*}: ${pkg_out}"
    fi
  done
  if [[ -z "$pkg_errs" ]]; then
    add_gate package_availability PASS "target ${TARGET} kubeadm/kubelet/kubectl offered for all ${#NODES[@]} node(s) (AIRGAP=${AIRGAP})"
  else
    add_gate package_availability FAIL "$pkg_errs"
    fail_count=$((fail_count + 1))
  fi

  # 7. Control-plane image availability (D-K8SUP-IMAGES; read-only)
  local img_errs="" img_out cp_name cp_map
  for cp_name in "${CP_NODES[@]+"${CP_NODES[@]}"}"; do
    cp_map=$(mapping_for_node "$cp_name")
    if ! img_out=$(run_node "$cp_map" check-images "$TARGET" "$AIRGAP" 2>&1); then
      img_errs="${img_errs:+${img_errs}; }${cp_name}: ${img_out}"
    fi
  done
  if [[ -z "$img_errs" && ${#CP_NODES[@]} -gt 0 ]]; then
    add_gate image_availability PASS "control-plane images for ${TARGET} verified read-only on ${#CP_NODES[@]} node(s) (AIRGAP=${AIRGAP}; pre-upgrade kubeadm reports etcd/coredns from its own table — apply-time pull with upgraded kubeadm is authoritative)"
  else
    add_gate image_availability FAIL "${img_errs:-no control-plane nodes provided on CLI}"
    fail_count=$((fail_count + 1))
  fi

  # 8. OIDC persistence (kubeadm-config + /etc/kubernetes/pki/oidc-ca.crt on every CP)
  local oidc_errs="" ca_out
  if kube -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' > "$WORK/cc.yaml" 2>"$WORK/cc.err" && [[ -s "$WORK/cc.yaml" ]]; then
    if run_helper oidc-config "$WORK/cc.yaml" "$TARGET"; then
      if [[ "$GATE_RES" != "PASS" ]]; then
        oidc_errs="${GATE_REASON:-oidc-config returned ${GATE_RES}}"
      fi
    else
      oidc_errs="${GATE_REASON:-oidc-config helper failed}"
    fi
  else
    oidc_errs="cannot read kube-system/kubeadm-config ClusterConfiguration: $(cat "$WORK/cc.err" 2>/dev/null || true)"
  fi
  for cp_name in "${CP_NODES[@]+"${CP_NODES[@]}"}"; do
    cp_map=$(mapping_for_node "$cp_name")
    if ! ca_out=$(run_node "$cp_map" check-oidc-ca 2>&1); then
      oidc_errs="${oidc_errs:+${oidc_errs}; }${cp_name}: ${ca_out}"
    fi
  done
  if [[ -z "$oidc_errs" && ${#CP_NODES[@]} -gt 0 ]]; then
    add_gate oidc_persistence PASS "kubeadm-config carries exact 7 oidc-* flags and oidc-ca.crt exists on all ${#CP_NODES[@]} control-plane node(s)"
  else
    add_gate oidc_persistence FAIL "${oidc_errs:-no control-plane nodes provided on CLI}"
    fail_count=$((fail_count + 1))
  fi

  # 9. Hardening persistence (live managed flags vs kubeadm-config + /etc/kubernetes/patches)
  mkdir -p "$WORK/hardening"
  local h_fetch_err="" dump_out tag rel b64
  for cp_name in "${CP_NODES[@]+"${CP_NODES[@]}"}"; do
    cp_map=$(mapping_for_node "$cp_name")
    mkdir -p "$WORK/hardening/$cp_name/manifests" "$WORK/hardening/$cp_name/patches"
    if dump_out=$(run_node "$cp_map" dump-hardening-inputs 2>&1); then
      while IFS=' ' read -r tag rel b64; do
        [[ "$tag" == FILE && -n "$rel" && -n "$b64" ]] || continue
        printf '%s' "$b64" | base64 -d > "$WORK/hardening/$cp_name/$rel"
      done <<< "$dump_out"
    else
      h_fetch_err="${h_fetch_err:+${h_fetch_err}; }${cp_name}: ${dump_out}"
    fi
  done
  if [[ -n "$h_fetch_err" ]]; then
    add_gate hardening_persistence FAIL "cannot read manifests/patches: $h_fetch_err"
    fail_count=$((fail_count + 1))
  elif [[ ! -s "$WORK/cc.yaml" ]]; then
    add_gate hardening_persistence FAIL "kubeadm-config ClusterConfiguration unreadable"
    fail_count=$((fail_count + 1))
  else
    run_helper hardening-persistence "$WORK/cc.yaml" "$WORK/hardening" || true
    add_gate hardening_persistence "$GATE_RES" "$GATE_REASON"
    [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))
  fi

  # 10. etcd snapshot free space (L1: backup target AND /var/lib/etcd staging, on every control plane)
  local sp_out sp_errs="" sp_notes=""
  if ((${#CP_NODES[@]} == 0)); then
    add_gate etcd_snapshot_space FAIL "no control-plane node provided on CLI"
    fail_count=$((fail_count + 1))
  else
    for cp_name in "${CP_NODES[@]}"; do
      cp_map=$(mapping_for_node "$cp_name")
      if sp_out=$(run_node "$cp_map" check-etcd-space "$BACKUP_BASE" "$ETCD_SNAPSHOT_MIN_MB" 2>&1); then
        sp_notes="${sp_notes:+${sp_notes}; }${cp_name}: ${sp_out}"
      else
        sp_errs="${sp_errs:+${sp_errs}; }${cp_name}: $(printf '%s' "$sp_out" | tr '\n' ' ')"
      fi
    done
    if [[ -z "$sp_errs" ]]; then
      add_gate etcd_snapshot_space PASS "$sp_notes"
    else
      add_gate etcd_snapshot_space FAIL "$sp_errs"
      fail_count=$((fail_count + 1))
    fi
  fi

  # 11. Velero backups (no stuck InProgress)
  local verr
  if kube get backups.velero.io -A -o json > "$WORK/velero.json" 2>"$WORK/velero.err"; then
    run_helper velero-backups "$WORK/velero.json" || true
    add_gate velero_backups "$GATE_RES" "$GATE_REASON"
    [[ "$GATE_RES" == "PASS" || "$GATE_RES" == "SKIP" ]] || fail_count=$((fail_count + 1))
  else
    verr=$(cat "$WORK/velero.err" 2>/dev/null || true)
    if [[ "$verr" == *"doesn't have a resource type"* || "$verr" == *"No matches for kind"* || "$verr" == *"NotFound"* ]]; then
      add_gate velero_backups SKIP "Velero backups.velero.io CRD not installed"
    else
      add_gate velero_backups FAIL "cannot query backups.velero.io: $verr"
      fail_count=$((fail_count + 1))
    fi
  fi

  # 12. Topology rule (D-K8SUP-SINGLE)
  if ((CONTROL_PLANE_COUNT < 1)); then
    add_gate topology_rule FAIL "no control-plane nodes found in cluster"
    fail_count=$((fail_count + 1))
  elif ((CONTROL_PLANE_COUNT == 1 && ACCEPT_DOWNTIME == 0)); then
    add_gate topology_rule FAIL "single control-plane cluster requires --accept-downtime (D-K8SUP-SINGLE)"
    fail_count=$((fail_count + 1))
  elif ((CONTROL_PLANE_COUNT == 1)); then
    add_gate topology_rule PASS "single control-plane downtime explicitly accepted via --accept-downtime (D-K8SUP-SINGLE)"
  else
    add_gate topology_rule PASS "HA control-plane topology (${CONTROL_PLANE_COUNT} nodes)"
  fi

  return $((fail_count > 0 ? 1 : 0))
}

run_step() {
  local state_file="$1" state_json="$2" node="$3" step="$4" can_skip="$5"
  shift 5
  if [[ "$can_skip" == "1" ]] && step_completed_in_state "$state_json" "$node" "$step"; then
    return 0
  fi
  # L4: run_step is called under `if !`, so set -e is off: a state write failure must fail the step explicitly,
  # otherwise resume state would silently lag the real node state.
  if ! python3 "$HELPER" state mark-step "$state_file" "$CLUSTER_STATE_KEY" "$node" "$step" "started"; then
    echo "ERROR: cannot record step ${step} start for ${node} in ${state_file}" >&2
    return 1
  fi
  if ! "$@"; then
    return 1
  fi
  if ! python3 "$HELPER" state mark-step "$state_file" "$CLUSTER_STATE_KEY" "$node" "$step" "done"; then
    echo "ERROR: step ${step} succeeded on ${node} but its completion could not be recorded in ${state_file}" >&2
    return 1
  fi
}

apply_single_node() {
  local node="$1" role="$2" mapping="$3" cp_role="$4" state_file="$5" state_json="$6"
  local cur_minor="$7" tgt_minor="$8"
  local need_uncordon=0 did_drain=0 fail_step=""
  ACTIVE_APPLY_MAPPING="$mapping"
  ACTIVE_APPLY_NEED_UNCORDON=0

  if ((RESUME == 1)) && step_completed_in_state "$state_json" "$node" drain; then
    if ! step_completed_in_state "$state_json" "$node" uncordon; then
      need_uncordon=1
      ACTIVE_APPLY_NEED_UNCORDON=1
    fi
  else
    local drain_chk="" can_drain="" drain_reason=""
    if ! kube get nodes -o json > "$WORK/drain-nodes.json" 2>"$WORK/drain-nodes.err"; then
      echo "ERROR: cannot query nodes before drain on ${node}: $(cat "$WORK/drain-nodes.err" 2>/dev/null || true)" >&2
      fail_step="drain"
    elif ! drain_chk=$(python3 "$HELPER" can-drain "$WORK/drain-nodes.json" "$node" 2>"$WORK/drain-chk.err"); then
      echo "ERROR: drain eligibility check failed for ${node}: $(cat "$WORK/drain-chk.err" 2>/dev/null || true)" >&2
      fail_step="drain"
    else
      can_drain=$(printf '%s' "$drain_chk" | json_field canDrain 2>/dev/null || true)
      drain_reason=$(printf '%s' "$drain_chk" | json_field reason 2>/dev/null || true)
      if [[ "$can_drain" == "True" || "$can_drain" == "true" ]]; then
        need_uncordon=1
        ACTIVE_APPLY_NEED_UNCORDON=1
        did_drain=1
        if ! run_step "$state_file" "$state_json" "$node" drain 0 \
          kube_long drain "$node" --ignore-daemonsets --delete-emptydir-data --timeout="${TIMEOUT}s"; then
          fail_step="drain"
        fi
      else
        echo "Skipping kubectl drain on ${node}: ${drain_reason}"
      fi
    fi
  fi

  local pkg_can_skip=0
  if [[ -z "$fail_step" ]]; then
    if ((RESUME == 1)) && step_completed_in_state "$state_json" "$node" packages && live_packages_satisfied "$mapping" "$TARGET"; then
      pkg_can_skip=1
    fi
    if ! run_step "$state_file" "$state_json" "$node" packages "$pkg_can_skip" \
      run_node "$mapping" step-packages "$TARGET" "$cur_minor" "$tgt_minor" "$AIRGAP"; then
      fail_step="packages"
    fi
  fi

  local kubeadm_can_skip=0
  if [[ -z "$fail_step" ]]; then
    if ((RESUME == 1)) && step_completed_in_state "$state_json" "$node" kubeadm && live_kubeadm_satisfied "$role" "$mapping" "$TARGET"; then
      kubeadm_can_skip=1
    fi
    if ! run_step "$state_file" "$state_json" "$node" kubeadm "$kubeadm_can_skip" \
      run_node "$mapping" step-kubeadm "$cp_role" "$TARGET"; then
      fail_step="kubeadm"
    fi
  fi

  local kubelet_can_skip=0
  if [[ -z "$fail_step" ]]; then
    if ((RESUME == 1)) && step_completed_in_state "$state_json" "$node" kubelet \
      && live_packages_satisfied "$mapping" "$TARGET" \
      && live_node_ready_at_target "$node" "$TARGET"; then
      kubelet_can_skip=1
    fi
    if ! run_step "$state_file" "$state_json" "$node" kubelet "$kubelet_can_skip" \
      run_node "$mapping" step-kubelet "$TARGET"; then
      fail_step="kubelet"
    fi
  fi

  if [[ -z "$fail_step" ]] && { ((did_drain == 1)) || ((need_uncordon == 1)); }; then
    local uncordon_can_skip=0
    if ((RESUME == 1)) && ((did_drain == 0)) && step_completed_in_state "$state_json" "$node" uncordon; then
      uncordon_can_skip=1
    fi
    if ! run_step "$state_file" "$state_json" "$node" uncordon "$uncordon_can_skip" kube uncordon "$node"; then
      fail_step="uncordon"
      need_uncordon=1
      ACTIVE_APPLY_NEED_UNCORDON=1
    else
      need_uncordon=0
      ACTIVE_APPLY_NEED_UNCORDON=0
    fi
  fi

  if [[ -z "$fail_step" ]] && ! run_step "$state_file" "$state_json" "$node" ready 0 \
    wait_node_ready "$node" "$TARGET"; then
    fail_step="ready"
  fi

  ACTIVE_APPLY_MAPPING=""
  ACTIVE_APPLY_NEED_UNCORDON=0

  if [[ -n "$fail_step" ]]; then
    record_node "$node" "$role" "$CURRENT_VERSION" "$fail_step" FAIL
    add_gate "apply_${node}" FAIL "step ${fail_step} failed on ${node}"
    print_rollback_hint "$mapping" "$BACKUP_DIR" "$need_uncordon"
    return 1
  fi

  if ! python3 "$HELPER" state mark-step "$state_file" "$CLUSTER_STATE_KEY" "$node" "done" "done"; then
    echo "ERROR: ${node} finished all steps but its completion could not be recorded in ${state_file}" >&2
    record_node "$node" "$role" "$TARGET" "state" FAIL
    add_gate "apply_${node}" FAIL "state write failed after ${node} completed"
    print_rollback_hint "$mapping" "$BACKUP_DIR" 0
    return 1
  fi
  record_node "$node" "$role" "$TARGET" "done" PASS
  return 0
}

refuse_unfinished_run() {
  # D-K8SUP-FINISHED: a plain --apply must not re-init state over a checkpointed run that never passed post-verify.
  local m cli_csv="" st="" ck_done="" fin="" bdir="" tgt="" cp wk
  [[ -f "$STATE_DIR/state.json" ]] || return 0
  load_cluster_basics || return 0   # an unreachable cluster fails in run_preflight with the real reason
  if ! cluster_state_key; then
    add_gate cluster_state_key FAIL "cannot derive the cluster state key (python3 helper failed)"
    return 1
  fi
  st=$(python3 "$HELPER" state read "$STATE_DIR/state.json" "$CLUSTER_STATE_KEY" 2>/dev/null || true)
  [[ -n "$st" ]] || return 0
  ck_done=$(printf '%s' "$st" | json_field checkpointDone)
  fin=$(printf '%s' "$st" | json_field finished)
  [[ ( "$ck_done" == "True" || "$ck_done" == "true" ) && "$fin" != "True" && "$fin" != "true" ]] || return 0
  bdir=$(printf '%s' "$st" | json_field backupDir)
  tgt=$(printf '%s' "$st" | json_field targetVersion)
  # D-K8SUP-FINISHED: a state entry whose checkpoint dir exists on no node is stale (e.g. a destroyed disposable VM that
  # reused this server URL). Stay fail-closed (never auto-delete state) but say so instead of offering a hopeless --resume.
  # "Stale" needs every node to answer "absent"; an unreachable node (any other rc) may still hold the checkpoint (#1056).
  local present=0 absent=0 unreachable=0 probe_rc
  for m in "${NODES[@]}"; do
    probe_rc=0
    run_node "$m" check-backup-dir "$bdir" >/dev/null 2>&1 || probe_rc=$?
    if ((probe_rc == 0)); then present=$((present + 1)); elif ((probe_rc == 3)); then absent=$((absent + 1)); else unreachable=$((unreachable + 1)); fi
  done
  if ((${#NODES[@]} > 0 && absent == ${#NODES[@]})); then
    add_gate unfinished_run FAIL "stale state: the earlier run to ${tgt} recorded checkpoint ${bdir}, which does not exist on any of the ${absent} node(s) checked; archive that cluster entry in ${STATE_DIR}/state.json (move the file aside) if the run is void, then re-run"
    echo "ERROR: refusing a fresh --apply: ${STATE_DIR}/state.json records an unfinished run to ${tgt} with checkpoint ${bdir}, but that directory is absent on all ${absent} node(s) checked." >&2
    echo "ERROR: the entry looks stale (e.g. a destroyed or rebuilt VM that reused this API server URL). Nothing was changed. If the earlier run is void, archive the state file (mv ${STATE_DIR}/state.json ${STATE_DIR}/state.json.stale-<date>) and re-run; otherwise restore the checkpoint." >&2
    return 1
  fi
  local unreach_note=""
  if ((unreachable > 0)); then unreach_note=" (checkpoint not confirmed on ${unreachable} unreachable node(s))"; fi
  add_gate unfinished_run FAIL "an earlier --apply to ${tgt} (checkpoint ${bdir}) did not pass post-verify${unreach_note}; use --apply --resume to continue or --rollback ${bdir}"
  echo "ERROR: refusing a fresh --apply: the earlier run to ${tgt} is unfinished (checkpoint ${bdir})." >&2
  if ((unreachable > 0)); then echo "ERROR: ${unreachable} node(s) were unreachable, so the checkpoint could not be confirmed on them; the entry is not treated as stale." >&2; fi
  echo "ERROR: continue it with the same command plus --resume, or restore every node first (workers first, then control planes in reverse apply order):" >&2
  for m in "${NODES[@]}"; do cli_csv="${cli_csv:+${cli_csv},}${m%%=*}"; done
  if run_helper kubelet-skew "$WORK/nodes.json" "$CURRENT_VERSION" "$CURRENT_VERSION" "$cli_csv" || [[ -n "$GATE_OUT" ]]; then
    topology_from_gate_out
  fi
  APPLIED_MAPPINGS=()
  for cp in "${CP_NODES[@]+"${CP_NODES[@]}"}"; do APPLIED_MAPPINGS+=("$(mapping_for_node "$cp")"); done
  for wk in "${WORKER_NODES[@]+"${WORKER_NODES[@]}"}"; do APPLIED_MAPPINGS+=("$(mapping_for_node "$wk")"); done
  if ((${#APPLIED_MAPPINGS[@]} == 0)); then APPLIED_MAPPINGS=("${NODES[@]}"); fi
  print_applied_rollback_hints "$bdir"
  APPLIED_MAPPINGS=()
  return 1
}

cluster_node_names_csv() {
  # D-K8SUP-FINISHED: every cluster node name (nodes.json from preflight), recorded so per-node rollbacks can close the run.
  python3 -c '
import json, sys
items = json.load(open(sys.argv[1], encoding="utf-8")).get("items") or []
print(",".join(sorted(n["metadata"]["name"] for n in items)))
' "$WORK/nodes.json" 2>/dev/null || true
}

run_apply() {
  if ((RESUME == 0)) && ! refuse_unfinished_run; then
    return 1
  fi
  if ! run_preflight; then
    echo "ERROR: preflight failed; refusing --apply" >&2
    return 1
  fi
  # Explicit D-K8SUP-SINGLE guard before any mutation.
  if ((CONTROL_PLANE_COUNT == 1 && ACCEPT_DOWNTIME == 0)); then
    echo "ERROR: single control-plane cluster requires --accept-downtime (D-K8SUP-SINGLE)" >&2
    return 1
  fi
  local state_file="$STATE_DIR/state.json" state_json="" checkpoint_done="False" run_id="" orig_cur="$CURRENT_VERSION" drain_flag="0"
  local prev_st="" prev_ck_done="" prev_bdir=""
  drain_flag=$((SCHEDULABLE_COUNT > 1 ? 1 : 0))
  if ((RESUME == 1)); then
    state_json=$(python3 "$HELPER" state read "$state_file" "$CLUSTER_STATE_KEY" "$TARGET")
    checkpoint_done=$(printf '%s' "$state_json" | json_field checkpointDone)
    orig_cur=$(printf '%s' "$state_json" | json_field currentVersion)
    [[ -n "$orig_cur" ]] || orig_cur="$CURRENT_VERSION"
    if [[ "$checkpoint_done" == "True" || "$checkpoint_done" == "true" ]]; then
      BACKUP_DIR=$(printf '%s' "$state_json" | json_field backupDir)
    else
      prev_bdir=$(printf '%s' "$state_json" | json_field backupDir)
      run_id="run.$(date -u +%Y%m%dT%H%M%SZ).$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
      BACKUP_DIR="${BACKUP_BASE%/}/${run_id}"
      [[ -z "$prev_bdir" ]] || echo "WARNING: previous checkpoint directory ${prev_bdir} was incomplete and will not be reused; creating fresh checkpoint ${BACKUP_DIR}" >&2
      python3 "$HELPER" state init "$state_file" "$CLUSTER_STATE_KEY" "$run_id" "$BACKUP_DIR" "$orig_cur" "$TARGET" "$CLUSTER_SERVER_URL" "$drain_flag" "$(cluster_node_names_csv)"
      state_json=$(python3 "$HELPER" state read "$state_file" "$CLUSTER_STATE_KEY" "$TARGET")
    fi
  else
    if [[ -f "$state_file" ]]; then
      prev_st=$(python3 "$HELPER" state read "$state_file" "$CLUSTER_STATE_KEY" 2>/dev/null || true)
      if [[ -n "$prev_st" ]]; then
        prev_ck_done=$(printf '%s' "$prev_st" | json_field checkpointDone)
        prev_bdir=$(printf '%s' "$prev_st" | json_field backupDir)
      fi
    fi
    run_id="run.$(date -u +%Y%m%dT%H%M%SZ).$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
    BACKUP_DIR="${BACKUP_BASE%/}/${run_id}"
    if [[ -n "$prev_bdir" && "$prev_ck_done" != "True" && "$prev_ck_done" != "true" ]]; then
      echo "WARNING: previous checkpoint directory ${prev_bdir} was incomplete and will not be reused; creating fresh checkpoint ${BACKUP_DIR}" >&2
    fi
    python3 "$HELPER" state init "$state_file" "$CLUSTER_STATE_KEY" "$run_id" "$BACKUP_DIR" "$CURRENT_VERSION" "$TARGET" "$CLUSTER_SERVER_URL" "$drain_flag" "$(cluster_node_names_csv)"
    state_json=$(python3 "$HELPER" state read "$state_file" "$CLUSTER_STATE_KEY" "$TARGET")
  fi
  local cur_minor tgt_minor
  cur_minor=$(printf '%s' "${orig_cur#v}" | awk -F. '{print $1"."$2}')
  tgt_minor=$(printf '%s' "${TARGET#v}" | awk -F. '{print $1"."$2}')

  if ((WITH_KUBE_BENCH == 1)) && ((RESUME == 0)); then
    snapshot_kube_bench_baseline
  fi

  # Checkpoint: etcd snapshot on CP0 + per-node backups + kubeadm-config ClusterConfiguration
  if [[ "$checkpoint_done" != "True" && "$checkpoint_done" != "true" ]]; then
    local cc_b64 idx=0 cp_name cp_map wk_name wk_map ck_out="" ck_fail_node="" ck_err="" cp0_snap_note=""
    cc_b64=$(base64 < "$WORK/cc.yaml" | tr -d '\n')
    for cp_name in "${CP_NODES[@]}"; do
      cp_map=$(mapping_for_node "$cp_name")
      if ! ck_out=$(run_node "$cp_map" checkpoint "$BACKUP_DIR" "$((idx == 0 ? 1 : 0))" "$cp_name" 2>&1); then
        ck_fail_node="$cp_name"
        ck_err="$ck_out"
        break
      fi
      printf '%s\n' "$ck_out"
      if ((idx == 0)); then
        cp0_snap_note=$(printf '%s\n' "$ck_out" | awk '!found && /^etcd snapshot saved:/ {print; found=1}')
        if ! ck_out=$(run_node "$cp_map" save-cluster-config "$BACKUP_DIR" "$cc_b64" 2>&1); then
          ck_fail_node="$cp_name"
          ck_err="save-cluster-config: $ck_out"
          break
        fi
      fi
      idx=$((idx + 1))
    done
    if [[ -z "$ck_fail_node" ]]; then
      for wk_name in "${WORKER_NODES[@]+"${WORKER_NODES[@]}"}"; do
        wk_map=$(mapping_for_node "$wk_name")
        if ! ck_out=$(run_node "$wk_map" checkpoint "$BACKUP_DIR" 0 "$wk_name" 2>&1); then
          ck_fail_node="$wk_name"
          ck_err="$ck_out"
          break
        fi
        printf '%s\n' "$ck_out"
      done
    fi
    if [[ -n "$ck_fail_node" ]]; then
      echo "ERROR: checkpoint failed on ${ck_fail_node}: ${ck_err}" >&2
      echo "ERROR: partially created checkpoint directory ${BACKUP_DIR} is incomplete and will not be reused; fix the issue and re-run --apply" >&2
      add_gate checkpoint FAIL "checkpoint failed on ${ck_fail_node} (partial run dir ${BACKUP_DIR} not reusable): $(printf '%s' "$ck_err" | tr '\n' ' ')"
      return 1
    fi
    python3 "$HELPER" state mark-checkpoint "$state_file" "$CLUSTER_STATE_KEY"
    add_gate checkpoint PASS "checkpoint saved to ${BACKUP_DIR}${cp0_snap_note:+ (${cp0_snap_note})}"
  fi

  # Per-node apply: first CP -> remaining CPs -> workers; stop on first failure.
  local idx=0 cp_name cp_map cp_role
  APPLIED_MAPPINGS=()
  for cp_name in "${CP_NODES[@]}"; do
    cp_map=$(mapping_for_node "$cp_name")
    if ((RESUME == 1)) && node_completed_in_state "$state_json" "$cp_name"; then
      if live_packages_satisfied "$cp_map" "$TARGET" \
        && live_kubeadm_satisfied control-plane "$cp_map" "$TARGET" \
        && live_node_ready_at_target "$cp_name" "$TARGET"; then
        echo "resume: skipping already-completed control-plane ${cp_name} (verified live at ${TARGET})"
        record_node "$cp_name" control-plane "$TARGET" skipped-resumed PASS
        APPLIED_MAPPINGS+=("$cp_map")
        idx=$((idx + 1))
        continue
      fi
      echo "resume: live state on control-plane ${cp_name} does not match ${TARGET}; re-verifying/re-running steps"
    fi
    cp_role=$( ((idx == 0)) && echo first || echo node )
    if ! apply_single_node "$cp_name" control-plane "$cp_map" "$cp_role" "$state_file" "$state_json" "$cur_minor" "$tgt_minor"; then
      print_applied_rollback_hints "$BACKUP_DIR"
      return 1
    fi
    APPLIED_MAPPINGS+=("$cp_map")
    idx=$((idx + 1))
  done

  local wk_name wk_map
  for wk_name in "${WORKER_NODES[@]+"${WORKER_NODES[@]}"}"; do
    wk_map=$(mapping_for_node "$wk_name")
    if ((RESUME == 1)) && node_completed_in_state "$state_json" "$wk_name"; then
      if live_packages_satisfied "$wk_map" "$TARGET" \
        && live_kubeadm_satisfied worker "$wk_map" "$TARGET" \
        && live_node_ready_at_target "$wk_name" "$TARGET"; then
        echo "resume: skipping already-completed worker ${wk_name} (verified live at ${TARGET})"
        record_node "$wk_name" worker "$TARGET" skipped-resumed PASS
        APPLIED_MAPPINGS+=("$wk_map")
        continue
      fi
      echo "resume: live state on worker ${wk_name} does not match ${TARGET}; re-verifying/re-running steps"
    fi
    if ! apply_single_node "$wk_name" worker "$wk_map" worker "$state_file" "$state_json" "$cur_minor" "$tgt_minor"; then
      print_applied_rollback_hints "$BACKUP_DIR"
      return 1
    fi
    APPLIED_MAPPINGS+=("$wk_map")
  done

  if ! run_verify_gates; then
    return 1
  fi
  # D-K8SUP-FINISHED: only a passing post-verify closes the run (a later plain --apply may then start fresh).
  if ! python3 "$HELPER" state mark-finished "$state_file" "$CLUSTER_STATE_KEY"; then
    add_gate state_finished FAIL "post-verify passed but the run could not be marked finished in ${state_file}"
    return 1
  fi
  return 0
}

if [[ "$MODE" == "apply" || "$MODE" == "rollback" ]]; then
  if ! acquire_state_lock; then
    # Used by cleanup_and_report in k8s-upgrade-lib.sh
    # shellcheck disable=SC2034
    SKIP_REPORT=1
    exit 1
  fi
fi

case "$MODE" in
  preflight) run_preflight ;;
  apply)     run_apply ;;
  verify)    run_verify_gates ;;
  rollback)  run_rollback ;;
esac
