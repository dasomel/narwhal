#!/usr/bin/env bash
# Roll out securityContext hardening (allowPrivilegeEscalation: false, capabilities.drop: [ALL],
# seccompProfile: RuntimeDefault and readOnlyRootFilesystem: true (D-CP-READONLY-ROOTFS, R439); plus capabilities.add: [NET_BIND_SERVICE] on kube-apiserver
# and [DAC_OVERRIDE] on opt-in etcd) to control-plane static Pods + /etc/kubernetes/patches.
# D-CP-ETCD-OPTIN: etcd is supported via explicit `--component etcd` (not in DEFAULT_COMPONENTS) so
# a plain `--apply` never restarts etcd (restarting etcd on a single node downs the whole API).
# Dry-run by default; pass --apply to mutate or --rollback BACKUP_DIR to restore one node.
# Node-side health check uses crictl or ctr + local HTTPS health endpoints / etcdctl endpoint health
# (no API dependency); API mirror-pod check runs only as an additional non-blocking report.
# Local python3/yq v4/kubectl; remote sudo/crictl-or-ctr/curl. No remote or cluster writes in dry-run.
set -euo pipefail

KUBECONFIG_PATH=""; TIMEOUT=180; APPLY=0; ROLLBACK=""; IDENTITY=""; KNOWN_HOSTS="$HOME/.ssh/known_hosts"
NODES=(); APPLIED_NODES=(); APPLIED_DIRS=(); SSH_OPTS=(); SSH_OPT_VALS=()
# D-CP-ETCD-OPTIN: omit etcd from DEFAULT_COMPONENTS because restarting etcd on a single-node
# cluster takes the whole API down for the restart window.
# Cost: operators must pass `--component etcd --apply` explicitly to harden etcd on each node.
# Escape hatch: `--component etcd --rollback BACKUP_DIR` (or bare `--rollback BACKUP_DIR`).
DEFAULT_COMPONENTS=(kube-scheduler kube-controller-manager kube-apiserver)
SELECTED_COMPONENTS=()
COMPONENTS=()
REVERSE_COMPONENTS=()
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HELPER="$SCRIPT_DIR/lib/control-plane-security-context.py"
PATCH_DIR="$SCRIPT_DIR/lib/kubeadm-patches"

while (($#)); do
  case "$1" in
    --kubeconfig) KUBECONFIG_PATH="$2"; shift 2 ;;
    --node) NODES+=("$2"); shift 2 ;;
    --local) NODES+=("$2=local"); shift 2 ;;
    --component) SELECTED_COMPONENTS+=("${2:?--component requires a component name}"); shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --identity) IDENTITY="$2"; shift 2 ;;
    --known-hosts) KNOWN_HOSTS="$2"; shift 2 ;;
    --ssh-opt) SSH_OPTS+=(-o "${2:?--ssh-opt requires an OpenSSH option}"); SSH_OPT_VALS+=("$2"); shift 2 ;;
    --apply) APPLY=1; shift ;;
    --rollback) ROLLBACK="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

usage() {
  echo 'usage: --kubeconfig FILE (--node NAME=USER@HOST ... | --local NAME) [--component kube-scheduler|kube-controller-manager|kube-apiserver|etcd]... [--identity KEY] [--known-hosts FILE] [--ssh-opt OPT]... [--timeout SECONDS] [--apply | --rollback BACKUP_DIR]' >&2
  exit 2
}

[[ -r "$KUBECONFIG_PATH" && -r "$HELPER" && -d "$PATCH_DIR" && ${#NODES[@]} -gt 0 && "$TIMEOUT" =~ ^[1-9][0-9]*$ ]] || usage
[[ -z "$ROLLBACK" || ( ${#NODES[@]} == 1 && "$APPLY" == 0 && "$ROLLBACK" =~ ^/var/lib/narwhal/control-plane-security-context/run\.[a-zA-Z0-9_-]+$ ) ]] || exit 2
for mapping in "${NODES[@]}"; do
  [[ "$mapping" =~ ^[a-z0-9.-]+=(local|[a-zA-Z0-9_-]+@[a-zA-Z0-9.-]+)$ ]] || exit 2
done

if ((${#SELECTED_COMPONENTS[@]} == 0)); then
  COMPONENTS=("${DEFAULT_COMPONENTS[@]}")
else
  for sel in "${SELECTED_COMPONENTS[@]}"; do
    case "$sel" in
      kube-scheduler|kube-controller-manager|kube-apiserver|etcd) ;;
      *)
        echo "unsupported --component: $sel (allowed: kube-scheduler, kube-controller-manager, kube-apiserver, etcd)" >&2
        exit 2
        ;;
    esac
    dup=0
    for existing in "${COMPONENTS[@]+"${COMPONENTS[@]}"}"; do
      if [[ "$existing" == "$sel" ]]; then dup=1; break; fi
    done
    ((dup)) || COMPONENTS+=("$sel")
  done
fi
if [[ -n "$ROLLBACK" ]] && ((${#SELECTED_COMPONENTS[@]} == 0)); then
  REVERSE_COMPONENTS=(kube-apiserver etcd kube-controller-manager kube-scheduler)
else
  for ((i=${#COMPONENTS[@]}-1; i>=0; i--)); do
    REVERSE_COMPONENTS+=("${COMPONENTS[i]}")
  done
fi

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KNOWN_HOSTS")
[[ -z "$IDENTITY" ]] || SSH+=(-i "$IDENTITY")
SSH+=("${SSH_OPTS[@]+"${SSH_OPTS[@]}"}")

kube() { kubectl --kubeconfig "$KUBECONFIG_PATH" --request-timeout=10s "$@"; }
run_root() {
  if [[ "$HOST" == local ]]; then
    if ((EUID == 0)); then "$@"; else sudo -n "$@"; fi
  else
    "${SSH[@]}" "$HOST" sudo -n "$@"
  fi
}
fetch() { run_root cat "$1"; }

remote() {
  run_root bash -s -- "$@" <<'REMOTE'
set -euo pipefail
umask 077
manifest_dir=/etc/kubernetes/manifests
patches_dir=/etc/kubernetes/patches
backup_base=/var/lib/narwhal/control-plane-security-context
tmpdir=/etc/kubernetes/.narwhal-tmp
action="$1"

# Create only absent directories (0700); never re-chmod a pre-existing one (e.g. /etc/kubernetes/patches).
# D-CP-DIR-TRUST: an existing dir must be a real root-owned dir without group/other write, else fail closed
# (a writable .narwhal-tmp would let a non-root user swap the candidate before the root mv). Escape: fix the dir by hand.
ensure_dir() {
  local d st
  for d in "$@"; do
    if [[ -e "$d" || -L "$d" ]]; then
      if [[ -L "$d" || ! -d "$d" ]]; then echo "refusing: $d is a symlink or not a directory" >&2; return 1; fi
      st=$(stat -c '%u %a' "$d")
      if [[ "${st%% *}" != 0 ]] || (( 8#${st##* } & 8#022 )); then
        echo "refusing: $d must be owned by root without group/other write (found uid/mode $st)" >&2
        return 1
      fi
    else
      install -d -o root -g root -m 700 "$d"
    fi
  done
}

# st_dev of a path, or of its parent when it does not exist yet (keeps check-rollback side-effect free).
dev_of() {
  [[ ! -L "$1" ]] || { echo "refusing: $1 is a symlink" >&2; return 1; }
  if [[ -e "$1" ]]; then stat -c %d "$1"; else stat -c %d "$(dirname "$1")"; fi
}

find_crictl() {
  local bin=""
  bin=$(command -v crictl 2>/dev/null || true)
  if [[ -z "$bin" ]]; then
    local cand
    for cand in /usr/local/bin/crictl /usr/bin/crictl; do
      if [[ -x "$cand" ]]; then bin="$cand"; break; fi
    done
  fi
  [[ -z "$bin" || ! -x "$bin" ]] || { printf '%s\n' "$bin"; return 0; }
  return 1
}

find_ctr() {
  command -v ctr 2>/dev/null || { [[ -x /usr/bin/ctr ]] && printf '%s\n' /usr/bin/ctr; }
}

# D-CP-POD-MATCH: container name alone is ambiguous (platform-system/apisix-etcd also runs a container named etcd);
# every lookup pins the kube-system namespace and the static pod name <comp>-<node>. Comma = AND in a containerd filter.
ctr_filter() { printf 'labels."io.kubernetes.container.name"==%s,labels."io.kubernetes.pod.namespace"==kube-system,labels."io.kubernetes.pod.name"==%s-%s' "$1" "$1" "$2"; }

ctr_running_cid() {
  local comp="$1" node="$2" ctr_bin cid tasks
  ctr_bin=$(find_ctr) || return 1
  tasks=$("$ctr_bin" -n k8s.io task ls)
  while IFS= read -r cid; do
    [[ -n "$cid" ]] || continue
    if awk -v id="$cid" '$1 == id && $3 == "RUNNING" {found=1} END {exit !found}' <<< "$tasks"; then
      printf '%s\n' "$cid"
      return 0
    fi
  done < <("$ctr_bin" -n k8s.io containers ls -q "$(ctr_filter "$comp" "$node")")
  return 1
}

health_url_for() {
  case "$1" in
    kube-apiserver) printf '%s\n' 'https://127.0.0.1:6443/readyz' ;;
    kube-controller-manager) printf '%s\n' 'https://127.0.0.1:10257/healthz' ;;
    kube-scheduler) printf '%s\n' 'https://127.0.0.1:10259/healthz' ;;
    *) echo "unsupported component for health endpoint: $1" >&2; return 2 ;;
  esac
}

case "$action" in
  check-prereqs)
    shift
    find_crictl >/dev/null || find_ctr >/dev/null || { echo "neither crictl nor ctr found on target node" >&2; exit 1; }
    command -v curl >/dev/null 2>&1 || { echo "curl not found on target node" >&2; exit 1; }
    command -v timeout >/dev/null 2>&1 || { echo "timeout not found on target node" >&2; exit 1; }
    for req_comp in "$@"; do
      if [[ "$req_comp" == etcd ]]; then
        for cert_path in /etc/kubernetes/pki/etcd/ca.crt /etc/kubernetes/pki/etcd/healthcheck-client.crt /etc/kubernetes/pki/etcd/healthcheck-client.key; do
          [[ -f "$cert_path" && -r "$cert_path" ]] || { echo "missing or unreadable etcd healthcheck cert: $cert_path" >&2; exit 1; }
        done
      fi
    done
    exit 0
    ;;
  init-backup)
    ensure_dir "$backup_base"
    mktemp -d "$backup_base/run.XXXXXXXX"
    exit 0
    ;;
  has-backup)
    [[ -f "$2/$3.yaml" && ! -L "$2/$3.yaml" ]]
    exit $?
    ;;
  has-patch-backup)
    [[ ( -f "$2/patches/$3" && ! -L "$2/patches/$3" ) || ( -f "$2/patches/$3.absent" && ! -L "$2/patches/$3.absent" ) ]]
    exit $?
    ;;
  manifest-matches)
    [[ -f "$3/$2.yaml" && ! -L "$3/$2.yaml" && -f "$manifest_dir/$2.yaml" ]] && cmp -s "$3/$2.yaml" "$manifest_dir/$2.yaml"
    exit $?
    ;;
  patch-matches)
    pfile="$patches_dir/$2"
    [[ -f "$pfile" && ! -L "$pfile" ]] || exit 1
    printf '%s' "$3" | base64 -d | cmp -s - "$pfile"
    exit $?
    ;;
  check-rollback)
    bdir="$2"; shift 2
    if [[ ! -d "$bdir" || -L "$bdir" ]]; then
      echo "refusing rollback: backup directory $bdir does not exist or is a symlink" >&2
      exit 1
    fi
    has_any_manifest=0
    for comp in "$@"; do
      if [[ -L "$bdir/$comp.yaml" || ( -e "$bdir/$comp.yaml" && ! -f "$bdir/$comp.yaml" ) ]]; then
        echo "refusing rollback: $bdir/$comp.yaml is not a regular file" >&2
        exit 1
      fi
      if [[ -f "$bdir/$comp.yaml" ]]; then
        has_any_manifest=1
      fi
    done
    if [[ ! -e "$bdir/patches" && ! -L "$bdir/patches" ]]; then
      if ((has_any_manifest == 0)); then
        echo "refusing rollback: no backed-up manifests or patches found in $bdir" >&2
        exit 1
      fi
      printf 'legacy-no-patches\n'
      exit 0
    fi
    if [[ ! -d "$bdir/patches" || -L "$bdir/patches" ]]; then
      echo "refusing rollback: $bdir/patches is not a directory" >&2
      exit 1
    fi
    # check-rollback is side-effect free: never create directories during preflight.
    tmp_dev=$(dev_of "$tmpdir")
    pat_dev=$(dev_of "$patches_dir")
    [[ -n "$tmp_dev" && "$tmp_dev" == "$pat_dev" ]]
    has_any_patch=0
    for comp in "$@"; do
      pname="$comp+strategic.yaml"
      pbak="$bdir/patches/$pname"
      pabs="$bdir/patches/$pname.absent"
      if [[ -L "$pbak" || ( -e "$pbak" && ! -f "$pbak" ) ]]; then
        echo "refusing rollback: $pbak is not a regular file" >&2
        exit 1
      fi
      if [[ -L "$pabs" || ( -e "$pabs" && ! -f "$pabs" ) ]]; then
        echo "refusing rollback: $pabs is not a regular file" >&2
        exit 1
      fi
      if [[ -f "$pbak" && -f "$pabs" ]]; then
        echo "refusing rollback: conflicting patch backup entries ($pbak and $pabs)" >&2
        exit 1
      fi
      if [[ -f "$pbak" || -f "$pabs" ]]; then
        has_any_patch=1
      elif [[ -f "$bdir/$comp.yaml" ]]; then
        echo "refusing rollback: missing patch backup for $comp in $bdir/patches" >&2
        exit 1
      fi
    done
    if ((has_any_manifest == 0 && has_any_patch == 0)); then
      echo "refusing rollback: no backed-up manifests or patches found in $bdir" >&2
      exit 1
    fi
    printf 'restore-patches\n'
    exit 0
    ;;
  current-cid)
    comp="$2"; node="$3"
    if crictl_bin=$(find_crictl); then
      cids=$("$crictl_bin" ps --name "^${comp}$" --label io.kubernetes.pod.namespace=kube-system --label "io.kubernetes.pod.name=${comp}-${node}" --state running -q 2>/dev/null || true)
      printf '%s\n' "${cids%%$'\n'*}"
    else
      ctr_running_cid "$comp" "$node" || true
    fi
    exit 0
    ;;
  node-health)
    comp="$2"; node="$3"
    etcd_health_cmd=(
      /usr/local/bin/etcdctl
      --endpoints=https://127.0.0.1:2379
      --cacert=/etc/kubernetes/pki/etcd/ca.crt
      --cert=/etc/kubernetes/pki/etcd/healthcheck-client.crt
      --key=/etc/kubernetes/pki/etcd/healthcheck-client.key
      endpoint health
    )
    if [[ "$comp" == etcd ]]; then
      for cert_path in /etc/kubernetes/pki/etcd/ca.crt /etc/kubernetes/pki/etcd/healthcheck-client.crt /etc/kubernetes/pki/etcd/healthcheck-client.key; do
        [[ -f "$cert_path" && -r "$cert_path" ]] || exit 1
      done
    else
      url=$(health_url_for "$comp")
      curl -skf --connect-timeout 5 --max-time 10 "$url" >/dev/null 2>&1 || exit 1
    fi
    if crictl_bin=$(find_crictl); then
      cids=$("$crictl_bin" ps --name "^${comp}$" --label io.kubernetes.pod.namespace=kube-system --label "io.kubernetes.pod.name=${comp}-${node}" --state running -q 2>/dev/null || true)
      cid="${cids%%$'\n'*}"
      [[ -n "$cid" ]] || exit 1
      if [[ "$comp" == etcd ]]; then
        timeout 15 "$crictl_bin" exec "$cid" "${etcd_health_cmd[@]}" >/dev/null 2>&1 || exit 1
      fi
      "$crictl_bin" inspect "$cid"
    else
      ctr_bin=$(find_ctr) || exit 1
      cid=$(ctr_running_cid "$comp" "$node") || exit 1
      if [[ "$comp" == etcd ]]; then
        timeout 15 "$ctr_bin" -n k8s.io task exec --exec-id "narwhal-etcd-health-$$-${RANDOM}" "$cid" "${etcd_health_cmd[@]}" >/dev/null 2>&1 || exit 1
      fi
      "$ctr_bin" -n k8s.io containers info "$cid" | python3 -c 'import json,os,sys; d=json.load(sys.stdin); d["_ctrId"]=sys.argv[1]; d["_manifestMtimeNs"]=os.stat(sys.argv[2]).st_mtime_ns; print(json.dumps(d))' "$cid" "/etc/kubernetes/manifests/$comp.yaml"
    fi
    exit 0
    ;;
  save-diagnostics)
    comp="$2"
    bdir="$3"
    node="$4"
    diag_dir="$bdir/diagnostics/$comp"
    install -d -o root -g root -m 700 "$diag_dir"
    if ! crictl_bin=$(find_crictl); then
      ctr_bin=$(find_ctr) || { echo "neither crictl nor ctr found" >&2; exit 1; }
      "$ctr_bin" -n k8s.io containers ls -q "$(ctr_filter "$comp" "$node")" > "$diag_dir/containers.txt" 2>&1 || true
      while IFS= read -r cid; do
        [[ -n "$cid" ]] || continue
        "$ctr_bin" -n k8s.io containers info "$cid" > "$diag_dir/$cid-info.json" 2>&1 || true
      done < "$diag_dir/containers.txt"
      for logfile in /var/log/pods/kube-system_${comp}-"${node}"_*/"$comp"/*.log; do
        [[ -f "$logfile" ]] || continue
        tail -n 300 "$logfile" >> "$diag_dir/container.log" 2>&1 || true
      done
      chmod 600 "$diag_dir"/* 2>/dev/null || true
      printf '%s\n' "$diag_dir"
      exit 0
    fi
    pod_labels=(--label io.kubernetes.pod.namespace=kube-system --label "io.kubernetes.pod.name=${comp}-${node}")
    "$crictl_bin" ps -a --name "^${comp}$" "${pod_labels[@]}" > "$diag_dir/ps-a.txt" 2>&1 || true
    all_cids=$("$crictl_bin" ps -a --name "^${comp}$" "${pod_labels[@]}" -q 2>/dev/null || true)
    cur_cid=""; prev_cid=""
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      if [[ -z "$cur_cid" ]]; then
        cur_cid="$line"
      elif [[ -z "$prev_cid" ]]; then
        prev_cid="$line"
        break
      fi
    done <<< "$all_cids"
    if [[ -n "$cur_cid" ]]; then
      "$crictl_bin" logs --tail 300 "$cur_cid" > "$diag_dir/current.log" 2>&1 || true
      "$crictl_bin" inspect "$cur_cid" > "$diag_dir/current-inspect.json" 2>&1 || true
    fi
    if [[ -n "$prev_cid" ]]; then
      "$crictl_bin" logs --tail 300 "$prev_cid" > "$diag_dir/previous.log" 2>&1 || true
      "$crictl_bin" inspect "$prev_cid" > "$diag_dir/previous-inspect.json" 2>&1 || true
    fi
    chmod 600 "$diag_dir"/* 2>/dev/null || true
    printf '%s\n' "$diag_dir"
    exit 0
    ;;
  install-patch)
    pname="$2"; pb64="$3"; bdir="$4"
    [[ -n "$pname" && -n "$pb64" && -n "$bdir" ]] || exit 2
    ensure_dir "$patches_dir" "$tmpdir" "$bdir" "$bdir/patches"
    # D-CP-PATCH-ROLLBACK: back up pre-existing strategic patch content (or record its absence)
    # in $bdir/patches before atomic same-filesystem install so --rollback and automatic recovery
    # restore /etc/kubernetes/patches instead of leaving patches behind for the next kubeadm upgrade.
    # Cost: per-component patch backup state in $bdir/patches; escape: manual cleanup of /etc/kubernetes/patches.
    tmp_dev=$(stat -c %d "$tmpdir")
    pat_dev=$(stat -c %d "$patches_dir")
    [[ -n "$tmp_dev" && "$tmp_dev" == "$pat_dev" ]]
    pfile="$patches_dir/$pname"
    pbak="$bdir/patches/$pname"
    pabs="$bdir/patches/$pname.absent"
    if [[ -L "$pfile" || ( -e "$pfile" && ! -f "$pfile" ) ]]; then
      echo "refusing: $pfile is not a regular file" >&2
      exit 1
    fi
    ptmp=$(mktemp "$tmpdir/patch.XXXXXXXX")
    trap 'rm -f "$ptmp"' EXIT
    printf '%s' "$pb64" | base64 -d > "$ptmp"
    chown root:root "$ptmp"
    chmod 600 "$ptmp"
    if [[ ! -e "$pbak" && ! -e "$pabs" ]]; then
      if [[ -f "$pfile" ]]; then
        install -o root -g root -m 600 "$pfile" "$pbak"
      else
        : > "$pabs"
        chown root:root "$pabs"
        chmod 600 "$pabs"
      fi
    fi
    mv -f "$ptmp" "$pfile"
    exit 0
    ;;
  restore-patch)
    pname="$2"; bdir="$3"
    [[ -n "$pname" && -n "$bdir" ]] || exit 2
    pbak="$bdir/patches/$pname"
    pabs="$bdir/patches/$pname.absent"
    pfile="$patches_dir/$pname"
    if [[ ! -d "$bdir/patches" || -L "$bdir/patches" ]]; then
      echo "refusing patch restore: $bdir/patches is not a directory" >&2
      exit 1
    fi
    if [[ -L "$pbak" || ( -e "$pbak" && ! -f "$pbak" ) || -L "$pabs" || ( -e "$pabs" && ! -f "$pabs" ) ]]; then
      echo "refusing patch restore: invalid backup entry for $pname in $bdir/patches" >&2
      exit 1
    fi
    if [[ -f "$pbak" && -f "$pabs" ]]; then
      echo "refusing patch restore: conflicting backup entries for $pname in $bdir/patches" >&2
      exit 1
    fi
    if [[ -L "$pfile" || ( -e "$pfile" && ! -f "$pfile" ) ]]; then
      echo "refusing patch restore: $pfile is not a regular file" >&2
      exit 1
    fi
    ensure_dir "$patches_dir" "$tmpdir"
    tmp_dev=$(stat -c %d "$tmpdir")
    pat_dev=$(stat -c %d "$patches_dir")
    [[ -n "$tmp_dev" && "$tmp_dev" == "$pat_dev" ]]
    if [[ -f "$pbak" ]]; then
      ptmp=$(mktemp "$tmpdir/patch-restore.XXXXXXXX")
      trap 'rm -f "$ptmp"' EXIT
      install -o root -g root -m 600 "$pbak" "$ptmp"
      chown root:root "$ptmp"
      chmod 600 "$ptmp"
      mv -f "$ptmp" "$pfile"
      printf 'restored\n'
    elif [[ -f "$pabs" ]]; then
      rm -f "$pfile"
      printf 'removed\n'
    else
      echo "refusing patch restore: no patch backup entry for $pname in $bdir/patches" >&2
      exit 1
    fi
    exit 0
    ;;
  apply|restore)
    comp="$2"
    manifest="$manifest_dir/$comp.yaml"
    ensure_dir "$tmpdir"
    # D8: rename must stay on one filesystem, outside kubelet's watched directory.
    # Cost: explicit st_dev check; escape: abort rather than fall back to copy.
    tmp_dev=$(stat -c %d "$tmpdir")
    man_dev=$(stat -c %d "$manifest_dir")
    [[ -n "$tmp_dev" && "$tmp_dev" == "$man_dev" ]]
    candidate=$(mktemp "$tmpdir/candidate.XXXXXXXX")
    trap 'rm -f "$candidate"' EXIT
    if [[ "$action" == restore ]]; then
      install -o root -g root -m 600 "$3/$comp.yaml" "$candidate"
    else
      bdir="$3"; old_b64="$4"; new_b64="$5"
      printf '%s' "$new_b64" | base64 -d > "$candidate"
      printf '%s' "$old_b64" | base64 -d | cmp -s - "$manifest"
      ensure_dir "$bdir"
      install -o root -g root -m 600 "$manifest" "$bdir/$comp.yaml"
    fi
    chown root:root "$candidate"
    chmod 600 "$candidate"
    mv -f "$candidate" "$manifest"
    ;;
  *) exit 2 ;;
esac
REMOTE
}

WORK=$(mktemp -d); chmod 700 "$WORK"
NODE=""; HOST=""; NODE_BACKUP_DIR=""; NODE_CHANGED=(); NODE_PATCH_CHANGED=()

wait_health() {
  local comp="$1" old_cid="$2" expected="$3" deadline=$((SECONDS + TIMEOUT))
  until remote node-health "$comp" "$NODE" > "$WORK/inspect.json" 2>/dev/null &&
    python3 "$HELPER" auto-health "$WORK/inspect.json" "$comp" "$old_cid" "$expected" 2>/dev/null; do
    if ((SECONDS >= deadline)); then
      echo "health timeout: $NODE/$comp (node-side crictl + local health endpoint)" >&2
      return 1
    fi
    sleep 2
  done
}

report_mirror_pod() {
  local comp="$1" old_uid="$2" expected="$3"
  if kube get --raw /readyz >/dev/null 2>&1 &&
    kube -n kube-system get pod "$comp-$NODE" -o json > "$WORK/pod.json" 2>/dev/null &&
    python3 "$HELPER" health "$WORK/pod.json" "$NODE" "$comp" "$old_uid" "$expected" >/dev/null 2>&1; then
    echo "mirror-pod report (non-blocking): ok $NODE/$comp"
  else
    echo "mirror-pod report (non-blocking): pending or API unreachable for $NODE/$comp" >&2
  fi
}

rollback_command() {
  local mapping="$1" bdir="$2"
  printf 'bash %q --kubeconfig %q' "$0" "$KUBECONFIG_PATH" >&2
  if [[ "${mapping#*=}" == local ]]; then
    printf ' --local %q' "${mapping%%=*}" >&2
  else
    printf ' --node %q --known-hosts %q' "$mapping" "$KNOWN_HOSTS" >&2
  fi
  local sel
  for sel in "${SELECTED_COMPONENTS[@]+"${SELECTED_COMPONENTS[@]}"}"; do
    printf ' --component %q' "$sel" >&2
  done
  printf ' --timeout %q' "$TIMEOUT" >&2
  [[ -z "$IDENTITY" ]] || printf ' --identity %q' "$IDENTITY" >&2
  local opt
  for opt in "${SSH_OPT_VALS[@]+"${SSH_OPT_VALS[@]}"}"; do printf ' --ssh-opt %q' "$opt" >&2; done
  printf ' --rollback %q\n' "$bdir" >&2
}

restore_node_patches() {
  local i comp patch_action failed=0
  for ((i=${#NODE_PATCH_CHANGED[@]}-1; i>=0; i--)); do
    comp="${NODE_PATCH_CHANGED[i]}"
    if patch_action=$(remote restore-patch "$comp+strategic.yaml" "$NODE_BACKUP_DIR"); then
      echo "patch $patch_action: $NODE/$comp+strategic.yaml" >&2
    else
      echo "ROLLBACK FAILED: $NODE/$comp+strategic.yaml" >&2
      failed=1
    fi
  done
  return "$failed"
}

recover() {
  local rc=$? i comp
  trap - EXIT INT TERM
  if ((rc != 0)); then
    if [[ -n "$NODE_BACKUP_DIR" && ${#NODE_CHANGED[@]} -gt 0 ]]; then
      local failing_comp="${NODE_CHANGED[${#NODE_CHANGED[@]}-1]}"
      local diag_path=""
      if diag_path=$(remote save-diagnostics "$failing_comp" "$NODE_BACKUP_DIR" "$NODE"); then
        echo "saved diagnostics before restore: $NODE/$failing_comp path=$diag_path" >&2
      else
        echo "WARNING: failed to save diagnostics for $NODE/$failing_comp into $NODE_BACKUP_DIR" >&2
      fi
      echo "restoring $NODE from $NODE_BACKUP_DIR" >&2
      local failed_restore=0 pre_restore_cid=""
      for ((i=${#NODE_CHANGED[@]}-1; i>=0; i--)); do
        comp="${NODE_CHANGED[i]}"
        fetch "$NODE_BACKUP_DIR/$comp.yaml" > "$WORK/restore-$comp.yaml" || { failed_restore=1; continue; }
        pre_restore_cid=$(remote current-cid "$comp" "$NODE" 2>/dev/null || true)
        if remote restore "$comp" "$NODE_BACKUP_DIR" && wait_health "$comp" "$pre_restore_cid" "$WORK/restore-$comp.yaml"; then
          echo "restored and healthy: $NODE/$comp" >&2
          report_mirror_pod "$comp" "" "$WORK/restore-$comp.yaml"
        else
          echo "ROLLBACK FAILED: $NODE/$comp" >&2
          failed_restore=1
        fi
      done
      restore_node_patches || failed_restore=1
      if ((failed_restore)); then rollback_command "$NODE=$HOST" "$NODE_BACKUP_DIR"; fi
    elif [[ -n "$NODE_BACKUP_DIR" && ${#NODE_PATCH_CHANGED[@]} -gt 0 ]]; then
      echo "restoring $NODE from $NODE_BACKUP_DIR" >&2
      local failed_restore=0
      restore_node_patches || failed_restore=1
      if ((failed_restore)); then rollback_command "$NODE=$HOST" "$NODE_BACKUP_DIR"; fi
    fi
    for ((i=0; i<${#APPLIED_NODES[@]}; i++)); do
      echo "EARLIER NODE STILL APPLIED: ${APPLIED_NODES[i]} backup=${APPLIED_DIRS[i]}" >&2
      rollback_command "${APPLIED_NODES[i]}" "${APPLIED_DIRS[i]}"
    done
  fi
  rm -rf "$WORK"
  exit "$rc"
}
trap recover EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Verify all selected shipped kubeadm strategic patches exist locally before touching anything.
for comp in "${COMPONENTS[@]}"; do
  [[ -r "$PATCH_DIR/$comp+strategic.yaml" ]] || { echo "missing patch file: $PATCH_DIR/$comp+strategic.yaml" >&2; exit 1; }
done

# Preflight every target node before any mutation.
for mapping in "${NODES[@]}"; do
  NODE=${mapping%%=*}; HOST=${mapping#*=}
  if [[ -n "$ROLLBACK" ]]; then
    # Treat only exit 1 as "absent"; any other code (ssh 255, sudo, ...) is a probe failure, never a skip.
    rb_probe() { local rc=0; remote "$@" || rc=$?; ((rc <= 1)) && return "$rc"; return 2; }
    prereq_comps=()
    for comp in "${REVERSE_COMPONENTS[@]}"; do
      if [[ "$comp" == etcd ]] && ((${#SELECTED_COMPONENTS[@]} == 0)); then
        has_m=0; rb_probe has-backup "$ROLLBACK" etcd || has_m=$?
        has_p=0; rb_probe has-patch-backup "$ROLLBACK" "etcd+strategic.yaml" || has_p=$?
        # No etcd backup: do not demand etcd healthcheck certs (probe failure keeps etcd, fail-safe).
        ((has_m == 1 && has_p == 1)) && continue
      fi
      prereq_comps+=("$comp")
    done
    remote check-prereqs "${prereq_comps[@]+"${prereq_comps[@]}"}"
    patch_mode=$(remote check-rollback "$ROLLBACK" "${REVERSE_COMPONENTS[@]}")
    if [[ "$patch_mode" == legacy-no-patches ]]; then
      echo "WARNING: $ROLLBACK has no patch backups (backup dir from an older run); refusing to touch /etc/kubernetes/patches" >&2
    fi
    rb_failed=0
    for comp in "${REVERSE_COMPONENTS[@]}"; do
      has_m=0; rb_probe has-backup "$ROLLBACK" "$comp" || has_m=$?
      if ((has_m == 2)); then
        echo "ROLLBACK FAILED: $NODE/$comp (backup probe failed)" >&2
        rb_failed=1
      elif ((has_m == 0)); then
        # Keep going after a failed component so every remaining manifest and patch is still restored.
        # Re-run after a partial rollback: an already-restored manifest is not rewritten, kubelet does not
        # restart it, so health must not require a new container ID (empty pre_restore_cid).
        if fetch "$ROLLBACK/$comp.yaml" > "$WORK/restore-$comp.yaml" &&
          { if remote manifest-matches "$comp" "$ROLLBACK"; then pre_restore_cid=""; restore_needed=0
            else pre_restore_cid=$(remote current-cid "$comp" "$NODE" 2>/dev/null || true); restore_needed=1; fi; } &&
          { ((restore_needed == 0)) || remote restore "$comp" "$ROLLBACK"; } &&
          wait_health "$comp" "$pre_restore_cid" "$WORK/restore-$comp.yaml"; then
          report_mirror_pod "$comp" "" "$WORK/restore-$comp.yaml"
          echo "restored and healthy: $NODE/$comp"
        else
          echo "ROLLBACK FAILED: $NODE/$comp" >&2
          rb_failed=1
        fi
      fi
      has_p=1
      if [[ "$patch_mode" == restore-patches ]]; then
        has_p=0; rb_probe has-patch-backup "$ROLLBACK" "$comp+strategic.yaml" || has_p=$?
      fi
      if ((has_p == 2)); then
        echo "ROLLBACK FAILED: $NODE/$comp+strategic.yaml (backup probe failed)" >&2
        rb_failed=1
      elif ((has_p == 0)); then
        if patch_action=$(remote restore-patch "$comp+strategic.yaml" "$ROLLBACK"); then
          echo "patch $patch_action: $NODE/$comp+strategic.yaml"
        else
          echo "ROLLBACK FAILED: $NODE/$comp+strategic.yaml" >&2
          rb_failed=1
        fi
      fi
    done
    if ((rb_failed)); then
      rollback_command "$mapping" "$ROLLBACK"
      exit 1
    fi
    exit 0
  fi
  kube get node "$NODE" -o json | python3 -c 'import json,sys; n=json.load(sys.stdin); sys.exit(0 if "node-role.kubernetes.io/control-plane" in n["metadata"].get("labels",{}) else 1)'
  remote check-prereqs "${COMPONENTS[@]}"
  mkdir -p "$WORK/$NODE"
  for comp in "${COMPONENTS[@]}"; do
    fetch "/etc/kubernetes/manifests/$comp.yaml" > "$WORK/$NODE/$comp.old"
    python3 "$HELPER" render "$WORK/$NODE/$comp.old" "$WORK/$NODE/$comp.new" "$comp"
    if ((APPLY == 0)); then
      echo "=== dry-run $NODE/$comp ($HOST) ==="
      diff -u "$WORK/$NODE/$comp.old" "$WORK/$NODE/$comp.new" || test "$?" = 1
    fi
  done
done

if ((APPLY == 0)); then
  echo "dry-run complete (no remote or cluster writes)"
  exit 0
fi

for mapping in "${NODES[@]}"; do
  NODE=${mapping%%=*}; HOST=${mapping#*=}; NODE_BACKUP_DIR=""; NODE_CHANGED=(); NODE_PATCH_CHANGED=()
  node_needs_apply=0
  for comp in "${COMPONENTS[@]}"; do
    pb64=$(base64 < "$PATCH_DIR/$comp+strategic.yaml" | tr -d '\n')
    if ! cmp -s "$WORK/$NODE/$comp.old" "$WORK/$NODE/$comp.new" || ! remote patch-matches "$comp+strategic.yaml" "$pb64"; then
      node_needs_apply=1
      break
    fi
  done
  if ((node_needs_apply)); then
    NODE_BACKUP_DIR=$(remote init-backup)
    # Install kubeadm strategic patches for future kubeadm upgrades.
    for comp in "${COMPONENTS[@]}"; do
      pb64=$(base64 < "$PATCH_DIR/$comp+strategic.yaml" | tr -d '\n')
      remote install-patch "$comp+strategic.yaml" "$pb64" "$NODE_BACKUP_DIR"
      NODE_PATCH_CHANGED+=("$comp")
    done
  fi
  for comp in "${COMPONENTS[@]}"; do
    old="$WORK/$NODE/$comp.old"
    new="$WORK/$NODE/$comp.new"
    if ! cmp -s "$old" "$new"; then
      [[ -n "$NODE_BACKUP_DIR" ]] || NODE_BACKUP_DIR=$(remote init-backup)
      old_cid=$(remote current-cid "$comp" "$NODE")
      old_uid=$(kube -n kube-system get pod "$comp-$NODE" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)
      NODE_CHANGED+=("$comp")
      remote apply "$comp" "$NODE_BACKUP_DIR" "$(base64 < "$old" | tr -d '\n')" "$(base64 < "$new" | tr -d '\n')"
      fetch "/etc/kubernetes/manifests/$comp.yaml" > "$WORK/$NODE/$comp.written"
      python3 "$HELPER" verify "$old" "$WORK/$NODE/$comp.written" "$comp"
      wait_health "$comp" "$old_cid" "$new"
      report_mirror_pod "$comp" "$old_uid" "$new"
      echo "healthy $NODE/$comp backup=$NODE_BACKUP_DIR/$comp.yaml"
    else
      wait_health "$comp" "" "$new"
      report_mirror_pod "$comp" "" "$new"
      echo "healthy $NODE/$comp backup=none"
    fi
  done
  if [[ -n "$NODE_BACKUP_DIR" ]]; then
    APPLIED_NODES+=("$mapping"); APPLIED_DIRS+=("$NODE_BACKUP_DIR")
    rollback_command "$mapping" "$NODE_BACKUP_DIR"
  fi
  NODE_BACKUP_DIR=""; NODE_CHANGED=(); NODE_PATCH_CHANGED=()
done
