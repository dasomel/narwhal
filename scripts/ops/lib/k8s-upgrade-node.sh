#!/usr/bin/env bash
# Node-local steps for scripts/ops/upgrade-k8s.sh (executed as root via sudo/ssh).
#
# D-K8SUP-NOCONTROLLER: plain node script shipped over SSH/local sudo; no DaemonSet/Job.
#   Reason: host binary/static-pod upgrades conflict with CIS hardening if run as a workload.
#   Cost: requires root sudo on each node during maintenance. Escape hatch: run manual kubeadm steps.
# D-K8SUP-IMAGES: preflight verifies control-plane images read-only (crictl inspecti / ctr images ls /
#   mirror or registry HTTP HEAD, never pulling); apply runs kubeadm config images pull before upgrade apply.
# D-K8SUP-ROLLBACK: rollback restores /etc/kubernetes/manifests (unless backup etcd minor differs
#   from live etcd), /etc/kubernetes/patches (content vs .absent), kubelet config, APT sources/keyring,
#   and recorded previous kubeadm/kubelet/kubectl package versions. etcd snapshot restore is
#   destructive: printed as an exact command, never run.
#   All target dirs and backup sources are validated first (rollback_preflight); any failure refuses
#   with the full list and mutates nothing, and a re-run after a partial rollback converges.
#   Cost: data-level etcd rollback stays an explicit manual DR step.
#   Escape hatch: run the printed manual etcd restore command during an approved DR window.
# D-K8SUP-HARDEN: a kubeadm/kubelet package (re)install unpacks kubelet.service and 10-kubeadm.conf
#   as 644, undoing CIS 4.1.1 until narwhal-harden-node-files.timer fires (once a day, #977 live).
#   After every package install/restore this script starts narwhal-harden-node-files.service and
#   waits for it; a missing unit FAILs the step (the Kakao script path is not guessable), and the
#   check-node-file-modes gate proves kubelet.service + drop-ins + kubelet config are <=600 root:root.
#   Cost: one extra oneshot unit run per package step. Escape hatch: run scripts/cluster/harden-node-files.sh
#   on the node by hand, then --apply --resume.
# D-K8SUP-KUBEADM-RETRY: kubeadm upgrade apply/node on a control plane restarts etcd/apiserver, which
#   can drop the kube-vip VIP for ~2 min (#977 live: "could not retrieve the list of etcd endpoints").
#   On failure wait (bounded by K8S_RETRY_WAIT_SECS = --timeout) for the LOCAL apiserver /readyz
#   (127.0.0.1, never the VIP), then retry the same command ONCE (documented safe to re-run). The
#   apiserver PID / manifest-hash baseline is captured once before the first attempt, so a restart
#   caused by either attempt is still detected. A second failure keeps today's FAIL; recover with --resume.
#   Cost: up to --timeout extra wait on a real failure. Escape hatch: --apply --resume after /readyz is ok.
# D-K8SUP-LOCK: every mutating action (checkpoint, step-*, rollback-node) is started by the operator-side
#   launcher (lib/k8s-upgrade-lib.sh) under a node-side `flock -n` on BACKUP_BASE/.lock, detached from the
#   ssh session (systemd-run --wait --pipe --collect, else setsid -w), so a dropped ssh connection can neither
#   kill apt/kubeadm half way nor let a second operator run packages/kubeadm concurrently. Output is still
#   streamed and the rc propagated; a held lock fails fast (rc 75). Read-only actions stay lock-free.
#   Cost: one temp copy of this script under BACKUP_BASE per mutating action. Escape hatch: wait for or
#   stop the holder (`systemctl status`/`fuser BACKUP_BASE/.lock`), then re-run the same command.
set -euo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
export PATH="${PATH}:/usr/local/bin"

MANIFEST_DIR="${K8S_MANIFEST_DIR:-/etc/kubernetes/manifests}"
PATCHES_DIR="${K8S_PATCHES_DIR:-/etc/kubernetes/patches}"
PKI_DIR="${K8S_PKI_DIR:-/etc/kubernetes/pki}"
KUBELET_CFG="${K8S_KUBELET_CONFIG:-/var/lib/kubelet/config.yaml}"
KUBELET_INSTANCE_CFG="${K8S_KUBELET_INSTANCE_CONFIG:-/var/lib/kubelet/instance-config.yaml}"
APT_SOURCES_DIR="${K8S_APT_SOURCES_DIR:-/etc/apt/sources.list.d}"
APT_KEYRINGS_DIR="${K8S_APT_KEYRINGS_DIR:-/etc/apt/keyrings}"
CONTAINERD_CERTS_DIR="${K8S_CONTAINERD_CERTS_DIR:-/etc/containerd/certs.d}"
BACKUP_BASE="${NARWHAL_UPGRADE_BACKUP_BASE:-/var/lib/narwhal/k8s-upgrade}"
TMPDIR_K8S="${K8S_TMP_DIR:-/etc/kubernetes/.narwhal-tmp}"
READYZ_URL="${READYZ_URL:-https://127.0.0.1:6443/readyz}"
PID_CHANGE_MAX_ATTEMPTS="${PID_CHANGE_MAX_ATTEMPTS:-60}"
PID_CHANGE_SLEEP="${PID_CHANGE_SLEEP:-2}"
READYZ_MAX_ATTEMPTS="${READYZ_MAX_ATTEMPTS:-60}"
READYZ_SLEEP="${READYZ_SLEEP:-5}"
RETRY_WAIT_SECS="${K8S_RETRY_WAIT_SECS:-300}"
SYSTEMD_LIB_DIR="/usr/lib/systemd/system"
SYSTEMD_ETC_DIR="/etc/systemd/system"
HARDEN_UNIT="narwhal-harden-node-files.service"
STD_PATCHES=(
  kube-apiserver+strategic.yaml
  kube-controller-manager+strategic.yaml
  kube-scheduler+strategic.yaml
  etcd+strategic.yaml
)

# D-K8SUP-DIRSAFE: a directory this script reads/writes as root must not be a symlink, must be owned
#   by uid 0, must not be other-writable, and must not be group-writable by a non-root group.
#   Reason: kubeadm/Ubuntu create root:root 775 dirs (/etc/kubernetes, manifests, /var/lib/kubelet)
#   where only root can write either way; refusing them left a live rollback half done (#977).
#   Cost: a root:root group-writable dir is trusted (gid 0 members are already root-equivalent).
#   Escape hatch: chmod g-w the directory, or restore the files by hand from the backup dir.
check_dir_safe() {
  local d="$1" st uid gid mode
  [[ -e "$d" || -L "$d" ]] || return 0
  if [[ -L "$d" || ! -d "$d" ]]; then
    echo "refusing: $d is a symlink or not a directory" >&2
    return 1
  fi
  st=$(stat -c '%u %g %a' "$d") || return 1
  read -r uid gid mode <<< "$st"
  if [[ "$uid" != 0 ]] || (( 8#$mode & 8#002 )) || { [[ "$gid" != 0 ]] && (( 8#$mode & 8#020 )); }; then
    echo "refusing: $d must be owned by root, not other-writable, and not group-writable by a non-root group (found uid/gid/mode $st)" >&2
    return 1
  fi
}

ensure_dir() {
  local d
  for d in "$@"; do
    if [[ -e "$d" || -L "$d" ]]; then
      check_dir_safe "$d" || return 1
    else
      install -d -o root -g root -m 700 "$d" || return 1
    fi
  done
}

dev_of() {
  [[ ! -L "$1" ]] || { echo "refusing: $1 is a symlink" >&2; return 1; }
  if [[ -e "$1" ]]; then
    stat -c %d "$1" || return 1
  else
    stat -c %d "$(dirname "$1")" || return 1
  fi
}

file_sha256() {
  local f="$1"
  [[ -f "$f" && ! -L "$f" ]] || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print $1}'
  else
    shasum -a 256 "$f" | awk '{print $1}'
  fi
}

etcd_image_minor() {
  local mf="$1" img last tag
  [[ -f "$mf" && ! -L "$mf" ]] || return 0
  img=$(awk '!found && /^[[:space:]]*image:[[:space:]]*/ {sub(/^[[:space:]]*image:[[:space:]]*/, ""); gsub(/["'\''[:space:]]/, ""); print; found=1}' "$mf")
  img="${img%%@*}"
  last="${img##*/}"
  [[ "$last" == *:* ]] || return 0
  tag="${last##*:}"
  tag="${tag#v}"
  printf '%s' "$tag" | awk -F. 'NF>=2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {print $1"."$2}'
}

etcd_flag_val() {
  local mf="$1" flag="$2"
  [[ -f "$mf" && ! -L "$mf" ]] || return 0
  awk -v fl="--${flag}=" '
    {
      line = $0
      gsub(/["'\'']/, "", line)
      idx = index(line, fl)
      if (idx > 0 && !found) {
        val = substr(line, idx + length(fl))
        sub(/[[:space:]].*$/, "", val)
        print val
        found = 1
      }
    }
  ' "$mf"
}

apiserver_pid() {
  local pid
  pid=$(pgrep -xo kube-apiserver 2>/dev/null | awk 'NR==1{print $1}' || true)
  printf '%s' "$pid"
}

wait_readyz() {
  local attempt body
  for attempt in $(seq 1 "${READYZ_MAX_ATTEMPTS}"); do
    body=$(curl -sk --max-time 5 "${READYZ_URL}" 2>/dev/null || true)
    if [[ "$body" == "ok" ]]; then
      echo "kube-apiserver readyz=ok (attempt ${attempt}/${READYZ_MAX_ATTEMPTS})"
      return 0
    fi
    if ((READYZ_SLEEP > 0)); then sleep "${READYZ_SLEEP}"; fi
  done
  echo "ERROR: kube-apiserver readyz did not return ok after ${READYZ_MAX_ATTEMPTS} attempts (${READYZ_URL})" >&2
  return 1
}

wait_apiserver_restart() {
  local old_pid="$1" attempt new_pid
  if [[ -z "$old_pid" ]]; then
    echo "ERROR: kube-apiserver PID was empty before upgrade; refusing to advance without restart confirmation" >&2
    return 1
  fi
  for attempt in $(seq 1 "${PID_CHANGE_MAX_ATTEMPTS}"); do
    new_pid=$(apiserver_pid)
    if [[ -n "$new_pid" && "$new_pid" != "$old_pid" ]]; then
      echo "kube-apiserver restarted (pid ${old_pid} -> ${new_pid}); waiting for /readyz..."
      wait_readyz || return 1
      return 0
    fi
    if ((PID_CHANGE_SLEEP > 0)); then sleep "${PID_CHANGE_SLEEP}"; fi
  done
  echo "ERROR: kube-apiserver PID (${old_pid}) did not change after ${PID_CHANGE_MAX_ATTEMPTS} attempts; refusing to advance" >&2
  return 1
}

dpkg_audit_problems() {
  # Non-empty output = half-configured/unpacked packages; a package step on top of them can wedge dpkg.
  command -v dpkg >/dev/null 2>&1 || { echo "dpkg not found"; return 0; }
  { dpkg --audit 2>&1 || true; } | tr '\n' ' ' | sed 's/[[:space:]]*$//'
}

harden_node_files() {
  if ! systemctl cat "$HARDEN_UNIT" >/dev/null 2>&1; then
    echo "ERROR: ${HARDEN_UNIT} is not installed on this node; the package install reset kubelet unit modes (CIS 4.1.1). Run scripts/cluster/harden-node-files.sh on the node, then re-run with --apply --resume (D-K8SUP-HARDEN)" >&2
    return 1
  fi
  if ! systemctl start "$HARDEN_UNIT"; then
    echo "ERROR: systemctl start ${HARDEN_UNIT} failed after package install (D-K8SUP-HARDEN); see journalctl -u ${HARDEN_UNIT}" >&2
    return 1
  fi
  echo "node file hardening re-applied (${HARDEN_UNIT})"
}

kubelet_hardened_files() {
  local d f
  for f in "${SYSTEMD_LIB_DIR}/kubelet.service" "${SYSTEMD_ETC_DIR}/kubelet.service"; do
    [[ -f "$f" ]] && printf '%s\n' "$f"
  done
  for d in "${SYSTEMD_LIB_DIR}/kubelet.service.d" "${SYSTEMD_ETC_DIR}/kubelet.service.d"; do
    [[ -d "$d" ]] || continue
    for f in "$d"/*; do
      [[ -f "$f" ]] && printf '%s\n' "$f"
    done
  done
  [[ -f "$KUBELET_CFG" ]] && printf '%s\n' "$KUBELET_CFG"
  return 0
}

check_node_file_modes() {
  local f st uid gid mode bad="" n=0
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    n=$((n + 1))
    st=$(stat -c '%u %g %a' "$f") || { bad="${bad} ${f}=unreadable"; continue; }
    read -r uid gid mode <<< "$st"
    if [[ "$uid" != 0 || "$gid" != 0 ]] || (( 8#$mode & 8#177 )); then
      bad="${bad} ${f}=${mode}:${uid}:${gid}"
    fi
  done < <(kubelet_hardened_files)
  if ((n == 0)); then
    echo "no kubelet systemd unit/drop-in/config files found" >&2
    return 1
  fi
  if [[ -n "$bad" ]]; then
    echo "kubelet files not <=600 root:root (CIS 4.1.1/4.1.9; ${HARDEN_UNIT} re-applies them):${bad}" >&2
    return 1
  fi
  echo "${n} kubelet unit/drop-in/config file(s) <=600 root:root"
}

wait_local_readyz_bounded() {
  local deadline=$((SECONDS + RETRY_WAIT_SECS)) body
  while true; do
    body=$(curl -sk --max-time 5 "${READYZ_URL}" 2>/dev/null || true)
    if [[ "$body" == "ok" ]]; then
      echo "local kube-apiserver readyz=ok (${READYZ_URL})"
      return 0
    fi
    if ((SECONDS >= deadline)); then return 1; fi
    if ((READYZ_SLEEP > 0)); then sleep "${READYZ_SLEEP}"; else sleep 1; fi
  done
}

kubeadm_upgrade_retry_once() {
  if "$@"; then return 0; fi
  echo "WARNING: '$*' failed; waiting up to ${RETRY_WAIT_SECS}s for local kube-apiserver /readyz, then retrying once (D-K8SUP-KUBEADM-RETRY)" >&2
  if ! wait_local_readyz_bounded; then
    echo "ERROR: local kube-apiserver did not become ready within ${RETRY_WAIT_SECS}s after kubeadm failure; once ${READYZ_URL} is ok recover with: upgrade-k8s.sh --apply --resume" >&2
    return 1
  fi
  echo "retrying once: $*"
  if "$@"; then return 0; fi
  echo "ERROR: kubeadm retry failed; once ${READYZ_URL} is ok recover with: upgrade-k8s.sh --apply --resume" >&2
  return 1
}

resolve_apt_ver() {
  local pkg="$1" target_no_v="$2"
  # Literal prefix match (index) avoids regex metacharacter expansion of version dots.
  apt-cache madison "$pkg" 2>/dev/null | awk -v v="${target_no_v}-" 'index($3, v) == 1 && !seen {print $3; seen=1}'
}

update_apt_source_online() {
  local target_minor="$1" key_tmp
  ensure_dir "$APT_KEYRINGS_DIR" "$APT_SOURCES_DIR" || return 1
  key_tmp=$(mktemp) || return 1
  if ! curl -fsSL "https://pkgs.k8s.io/core:/stable:/v${target_minor}/deb/Release.key" -o "$key_tmp" \
    || ! gpg --batch --yes --dearmor -o "${APT_KEYRINGS_DIR}/kubernetes-apt-keyring.gpg" "$key_tmp"; then
    rm -f "$key_tmp"
    return 1
  fi
  rm -f "$key_tmp"
  chmod 644 "${APT_KEYRINGS_DIR}/kubernetes-apt-keyring.gpg" || return 1
  printf 'deb [signed-by=%s/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v%s/deb/ /\n' \
    "$APT_KEYRINGS_DIR" "$target_minor" > "${APT_SOURCES_DIR}/kubernetes.list" || return 1
  chmod 644 "${APT_SOURCES_DIR}/kubernetes.list" || return 1
}

ACTIVE_TMP_SNAP=""
cleanup_node_tmp() {
  [[ -z "$ACTIVE_TMP_SNAP" ]] || rm -f "$ACTIVE_TMP_SNAP"
}
trap cleanup_node_tmp EXIT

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
  local bin=""
  bin=$(command -v ctr 2>/dev/null || true)
  if [[ -z "$bin" && -x /usr/bin/ctr ]]; then
    bin=/usr/bin/ctr
  fi
  [[ -z "$bin" || ! -x "$bin" ]] || { printf '%s\n' "$bin"; return 0; }
  return 1
}

ctr_etcd_filter() {
  local node="${1:-}"
  if [[ -n "$node" ]]; then
    printf 'labels."io.kubernetes.container.name"==etcd,labels."io.kubernetes.pod.namespace"==kube-system,labels."io.kubernetes.pod.name"==etcd-%s' "$node"
  else
    printf 'labels."io.kubernetes.container.name"==etcd,labels."io.kubernetes.pod.namespace"==kube-system'
  fi
}

ctr_running_etcd_cid() {
  local ctr_bin="$1" node="${2:-}" tasks="" cids="" cid=""
  tasks=$("$ctr_bin" -n k8s.io tasks ls 2>/dev/null) || return 1
  cids=$("$ctr_bin" -n k8s.io containers ls -q "$(ctr_etcd_filter "$node")" 2>/dev/null) || return 1
  while IFS= read -r cid; do
    [[ -n "$cid" ]] || continue
    if awk -v id="$cid" '$1 == id && $3 == "RUNNING" {found=1} END {exit !found}' <<< "$tasks"; then
      printf '%s\n' "$cid"
      return 0
    fi
  done <<< "$cids"
  return 1
}

is_status_cmd_unavailable() {
  local err_txt="$1"
  case "$err_txt" in
    *"not found"*|*"No such file"*|*"no such file"*|*"unknown command"*|*"unknown subcommand"*)
      return 0
      ;;
  esac
  return 1
}

# D-K8SUP-SNAPHASH: `snapshot status` returns 0 for cut and overwritten files (etcd 3.7.3, #1191). `snapshot save`
#   appends the SHA-256 of the database (the size is then a multiple of 512, plus 32), which `snapshot restore` verifies;
#   the same is checked after saving (before the first change) and before a rollback offers the file for a restore.
#   Cost: the file is read once more each time. Escape hatch (rollback): rename the damaged file and re-run.
check_etcd_snapshot() {
  local f="$1" size="" want="" got=""
  if [[ ! -f "$f" || -L "$f" || ! -r "$f" ]]; then
    echo "etcd snapshot ${f} is not a readable regular file" >&2
    return 1
  fi
  size=$(stat -c %s "$f") || return 1
  if ((size % 512 != 32)); then
    echo "etcd snapshot ${f} is damaged: ${size} bytes is not a multiple of 512 plus the 32-byte SHA-256 (cut short, or no hash)" >&2
    return 1
  fi
  want=$(tail -c 32 "$f" | od -An -v -tx1 | tr -d ' \n') || return 1
  got=$(head -c $((size - 32)) "$f" | sha256sum | awk '{print $1}') || return 1
  if [[ "$got" != "$want" ]]; then
    echo "etcd snapshot ${f} is damaged: its content does not match the SHA-256 at its end" >&2
    return 1
  fi
}

take_etcd_snapshot() {
  local out_file="$1" meta_file="${2:-}" node_name="${3:-}"
  local crictl_bin="" ctr_bin="" cid="" snap_token="" tmp_snap=""
  local exec_method="" verify_method="" st_out="" st_rc=0 snap_bytes=0
  snap_token="$$-${RANDOM}-$(date -u +%s)"

  if command -v etcdctl >/dev/null 2>&1; then
    exec_method="host-etcdctl"
    if ! ETCDCTL_API=3 etcdctl \
      --endpoints=https://127.0.0.1:2379 \
      --cacert="${PKI_DIR}/etcd/ca.crt" \
      --cert="${PKI_DIR}/etcd/server.crt" \
      --key="${PKI_DIR}/etcd/server.key" \
      snapshot save "${out_file}" >/dev/null; then
      rm -f "${out_file}"
      echo "ERROR: host etcdctl failed to save snapshot to ${out_file}" >&2
      return 1
    fi
    if [[ ! -f "${out_file}" || -L "${out_file}" || ! -s "${out_file}" ]]; then
      rm -f "${out_file}"
      echo "ERROR: etcd snapshot ${out_file} is missing or empty" >&2
      return 1
    fi
    if command -v etcdutl >/dev/null 2>&1; then
      st_rc=0
      st_out=$(etcdutl snapshot status "${out_file}" 2>&1) || st_rc=$?
      if ((st_rc == 0)); then
        verify_method="host-etcdutl-status"
      elif ! is_status_cmd_unavailable "$st_out"; then
        rm -f "${out_file}"
        echo "ERROR: etcdutl snapshot status rejected ${out_file}: ${st_out}" >&2
        return 1
      fi
    fi
    if [[ -z "$verify_method" ]]; then
      st_rc=0
      st_out=$(ETCDCTL_API=3 etcdctl snapshot status "${out_file}" 2>&1) || st_rc=$?
      if ((st_rc == 0)); then
        verify_method="host-etcdctl-status"
      elif ! is_status_cmd_unavailable "$st_out"; then
        rm -f "${out_file}"
        echo "ERROR: etcdctl snapshot status rejected ${out_file}: ${st_out}" >&2
        return 1
      fi
    fi
  elif crictl_bin=$(find_crictl); then
    exec_method="crictl-exec"
    local -a cri_labels=(--label io.kubernetes.pod.namespace=kube-system)
    [[ -z "$node_name" ]] || cri_labels+=(--label "io.kubernetes.pod.name=etcd-${node_name}")
    cid=$("$crictl_bin" ps --name '^etcd$' "${cri_labels[@]}" --state running -q 2>/dev/null | awk 'NR==1{print $1}' || true)
    [[ -n "$cid" ]] || { echo "ERROR: etcdctl not on host and no running kube-system etcd container via crictl" >&2; return 1; }
    tmp_snap="/var/lib/etcd/.narwhal-upgrade-snap-${snap_token}.db"
    ACTIVE_TMP_SNAP="$tmp_snap"
    if ! "$crictl_bin" exec "$cid" /usr/local/bin/etcdctl \
      --endpoints=https://127.0.0.1:2379 \
      --cacert=/etc/kubernetes/pki/etcd/ca.crt \
      --cert=/etc/kubernetes/pki/etcd/server.crt \
      --key=/etc/kubernetes/pki/etcd/server.key \
      snapshot save "${tmp_snap}" >/dev/null; then
      rm -f "${tmp_snap}" "${out_file}"
      ACTIVE_TMP_SNAP=""
      echo "ERROR: crictl exec etcdctl failed to save snapshot" >&2
      return 1
    fi
    if [[ ! -f "${tmp_snap}" || -L "${tmp_snap}" || ! -s "${tmp_snap}" ]]; then
      rm -f "${tmp_snap}" "${out_file}"
      ACTIVE_TMP_SNAP=""
      echo "ERROR: etcd snapshot ${tmp_snap} is missing or empty after crictl exec" >&2
      return 1
    fi
    st_rc=0
    st_out=$("$crictl_bin" exec "$cid" /usr/local/bin/etcdutl snapshot status "${tmp_snap}" 2>&1) || st_rc=$?
    if ((st_rc == 0)); then
      verify_method="crictl-etcdutl-status"
    elif ! is_status_cmd_unavailable "$st_out"; then
      rm -f "${tmp_snap}" "${out_file}"
      ACTIVE_TMP_SNAP=""
      echo "ERROR: crictl etcdutl snapshot status rejected ${tmp_snap}: ${st_out}" >&2
      return 1
    else
      st_rc=0
      st_out=$("$crictl_bin" exec "$cid" /usr/local/bin/etcdctl snapshot status "${tmp_snap}" 2>&1) || st_rc=$?
      if ((st_rc == 0)); then
        verify_method="crictl-etcdctl-status"
      elif ! is_status_cmd_unavailable "$st_out"; then
        rm -f "${tmp_snap}" "${out_file}"
        ACTIVE_TMP_SNAP=""
        echo "ERROR: crictl etcdctl snapshot status rejected ${tmp_snap}: ${st_out}" >&2
        return 1
      fi
    fi
  elif ctr_bin=$(find_ctr); then
    exec_method="ctr-tasks-exec"
    cid=$(ctr_running_etcd_cid "$ctr_bin" "$node_name") || {
      echo "ERROR: etcdctl/crictl not available and no RUNNING kube-system etcd task found via ctr" >&2
      return 1
    }
    tmp_snap="/var/lib/etcd/.narwhal-upgrade-snap-${snap_token}.db"
    ACTIVE_TMP_SNAP="$tmp_snap"
    if ! "$ctr_bin" -n k8s.io tasks exec --exec-id "narwhal-etcd-save-${snap_token}" "$cid" \
      /usr/local/bin/etcdctl \
      --endpoints=https://127.0.0.1:2379 \
      --cacert=/etc/kubernetes/pki/etcd/ca.crt \
      --cert=/etc/kubernetes/pki/etcd/server.crt \
      --key=/etc/kubernetes/pki/etcd/server.key \
      snapshot save "${tmp_snap}" >/dev/null; then
      rm -f "${tmp_snap}" "${out_file}"
      ACTIVE_TMP_SNAP=""
      echo "ERROR: ctr tasks exec etcdctl failed to save snapshot" >&2
      return 1
    fi
    if [[ ! -f "${tmp_snap}" || -L "${tmp_snap}" || ! -s "${tmp_snap}" ]]; then
      rm -f "${tmp_snap}" "${out_file}"
      ACTIVE_TMP_SNAP=""
      echo "ERROR: etcd snapshot ${tmp_snap} is missing or empty after ctr tasks exec" >&2
      return 1
    fi
    st_rc=0
    st_out=$("$ctr_bin" -n k8s.io tasks exec --exec-id "narwhal-etcd-utl-${snap_token}" "$cid" \
      /usr/local/bin/etcdutl snapshot status "${tmp_snap}" 2>&1) || st_rc=$?
    if ((st_rc == 0)); then
      verify_method="ctr-etcdutl-status"
    elif ! is_status_cmd_unavailable "$st_out"; then
      rm -f "${tmp_snap}" "${out_file}"
      ACTIVE_TMP_SNAP=""
      echo "ERROR: ctr etcdutl snapshot status rejected ${tmp_snap}: ${st_out}" >&2
      return 1
    else
      st_rc=0
      st_out=$("$ctr_bin" -n k8s.io tasks exec --exec-id "narwhal-etcd-ctl-${snap_token}" "$cid" \
        /usr/local/bin/etcdctl snapshot status "${tmp_snap}" 2>&1) || st_rc=$?
      if ((st_rc == 0)); then
        verify_method="ctr-etcdctl-status"
      elif ! is_status_cmd_unavailable "$st_out"; then
        rm -f "${tmp_snap}" "${out_file}"
        ACTIVE_TMP_SNAP=""
        echo "ERROR: ctr etcdctl snapshot status rejected ${tmp_snap}: ${st_out}" >&2
        return 1
      fi
    fi
  else
    echo "ERROR: none of etcdctl, crictl, or ctr available for etcd snapshot" >&2
    return 1
  fi

  if [[ -n "$tmp_snap" ]]; then
    if ! mv -f "${tmp_snap}" "${out_file}"; then
      rm -f "${tmp_snap}" "${out_file}"
      ACTIVE_TMP_SNAP=""
      echo "ERROR: failed to move etcd snapshot ${tmp_snap} to ${out_file}" >&2
      return 1
    fi
    ACTIVE_TMP_SNAP=""
  fi
  if ! chown root:root "${out_file}" || ! chmod 600 "${out_file}" || [[ ! -f "${out_file}" || -L "${out_file}" || ! -s "${out_file}" ]]; then
    rm -f "${tmp_snap}" "${out_file}"
    echo "ERROR: etcd snapshot ${out_file} missing, empty, or permission setup failed" >&2
    return 1
  fi
  snap_bytes=$(stat -c %s "${out_file}" 2>/dev/null || echo 0)
  if [[ ! "$snap_bytes" =~ ^[0-9]+$ ]] || ((snap_bytes <= 0)); then
    rm -f "${out_file}"
    echo "ERROR: etcd snapshot ${out_file} has non-positive size (${snap_bytes})" >&2
    return 1
  fi
  if ! check_etcd_snapshot "${out_file}"; then
    rm -f "${out_file}"
    echo "ERROR: the new etcd snapshot was removed and the upgrade stops before changing anything; check free space and disk errors on this node, then re-run --apply" >&2
    return 1
  fi
  [[ -n "$verify_method" ]] || verify_method="size-gt-0"
  if [[ -n "$meta_file" ]]; then
    if ! printf 'EXEC_METHOD=%q\nVERIFY_METHOD=%q\nBYTES=%q\n' "$exec_method" "$verify_method" "$snap_bytes" > "$meta_file" \
      || ! chown root:root "$meta_file" \
      || ! chmod 600 "$meta_file"; then
      rm -f "$meta_file" "${out_file}"
      return 1
    fi
  fi
  echo "etcd snapshot saved: ${out_file} (exec=${exec_method}, verify=${verify_method}, bytes=${snap_bytes})"
}

# rollback_preflight BACKUP_DIR: validate every target directory and backup source that
# rollback-node will touch; prints the full failure list and returns 1 before anything is mutated.
rollback_preflight() {
  local bdir="$1" errs=() f entry base pname d out line seen=" "
  local want_dirs=() stage_pairs=() pair sd dd tool have_m=0
  for tool in apt-get apt-mark systemctl; do
    command -v "$tool" >/dev/null 2>&1 || errs+=("required tool not found: $tool")
  done
  out=$(dpkg_audit_problems)
  [[ -z "$out" ]] || errs+=("dpkg --audit reports unfinished package state (run dpkg --configure -a): ${out}")
  if [[ -d "$bdir/manifests" && ! -L "$bdir/manifests" ]]; then
    for f in "$bdir/manifests"/*.yaml; do
      [[ -e "$f" || -L "$f" ]] || continue
      if [[ -f "$f" && ! -L "$f" && -r "$f" ]]; then have_m=1; else errs+=("backup manifest unreadable or not a regular file: $f"); fi
    done
    if [[ "$have_m" == 1 ]]; then want_dirs+=("$MANIFEST_DIR" "$TMPDIR_K8S"); stage_pairs+=("$TMPDIR_K8S|$MANIFEST_DIR"); fi
  fi
  if [[ -d "$bdir/patches" && ! -L "$bdir/patches" ]]; then
    for entry in "$bdir/patches"/*; do
      [[ -e "$entry" || -L "$entry" ]] || continue
      base=$(basename "$entry")
      if [[ "$base" == *.absent ]]; then
        pname="${base%.absent}"
        [[ -f "$entry" && ! -L "$entry" ]] || errs+=("backup patch marker is not a regular file: $entry")
        [[ ! -f "$bdir/patches/$pname" ]] || errs+=("conflicting patch backup ($pname and $base)")
        want_dirs+=("$PATCHES_DIR")
      elif [[ -f "$entry" && ! -L "$entry" && -r "$entry" ]]; then
        want_dirs+=("$PATCHES_DIR" "$TMPDIR_K8S"); stage_pairs+=("$TMPDIR_K8S|$PATCHES_DIR")
      else
        errs+=("backup patch unreadable or not a regular file: $entry")
      fi
    done
  fi
  for f in "kubelet-config.yaml|$KUBELET_CFG" "kubelet-instance-config.yaml|$KUBELET_INSTANCE_CFG"; do
    base="${f%%|*}"
    [[ -e "$bdir/$base" || -L "$bdir/$base" ]] || continue
    if [[ -f "$bdir/$base" && ! -L "$bdir/$base" && -r "$bdir/$base" ]]; then
      d=$(dirname "${f#*|}"); want_dirs+=("$d"); stage_pairs+=("$d|$d")
    else
      errs+=("backup file unreadable or not a regular file: $bdir/$base")
    fi
  done
  if [[ -d "$bdir/apt" && ! -L "$bdir/apt" ]]; then
    for f in "kubernetes.list|$APT_SOURCES_DIR" "kubernetes-apt-keyring.gpg|$APT_KEYRINGS_DIR"; do
      base="${f%%|*}"; d="${f#*|}"
      if [[ -f "$bdir/apt/${base}.absent" ]]; then
        want_dirs+=("$d")
      elif [[ -f "$bdir/apt/$base" && ! -L "$bdir/apt/$base" && -r "$bdir/apt/$base" ]]; then
        want_dirs+=("$d"); stage_pairs+=("$d|$d")
      elif [[ -e "$bdir/apt/$base" || -L "$bdir/apt/$base" ]]; then
        errs+=("backup apt file unreadable or not a regular file: $bdir/apt/$base")
      fi
    done
  fi
  if [[ -f "$bdir/packages.env" && ! -L "$bdir/packages.env" && -r "$bdir/packages.env" ]]; then
    if ! ( PREV_KUBEADM=""; PREV_KUBELET=""; PREV_KUBECTL=""
           # shellcheck source=/dev/null
           source "$bdir/packages.env" >/dev/null 2>&1 \
             && [[ -n "$PREV_KUBEADM" && -n "$PREV_KUBELET" && -n "$PREV_KUBECTL" ]] ); then
      errs+=("incomplete or unreadable packages.env in $bdir")
    fi
  else
    errs+=("missing or unreadable $bdir/packages.env")
  fi
  for d in "${want_dirs[@]+"${want_dirs[@]}"}"; do
    [[ "$seen" != *" $d "* ]] || continue
    seen+="$d "
    out=$(check_dir_safe "$d" 2>&1) || errs+=("$out")
  done
  for pair in "${stage_pairs[@]+"${stage_pairs[@]}"}"; do
    sd="${pair%%|*}"; dd="${pair#*|}"
    [[ -L "$sd" || -L "$dd" ]] && continue
    if [[ -e "$sd" && -e "$dd" && "$(stat -c %d "$sd" 2>/dev/null)" != "$(stat -c %d "$dd" 2>/dev/null)" ]]; then
      errs+=("$sd and $dd are on different filesystems")
    fi
  done
  f="$bdir/etcd-snapshot.db"
  if [[ -e "$f" || -L "$f" ]] && ! out=$(check_etcd_snapshot "$f" 2>&1); then
    errs+=("${out}. Do not restore from it, and keep /var/lib/etcd (this rollback does not touch it). To roll back manifests, patches and packages without this snapshot: mv ${f} ${f}.damaged and re-run --rollback. An etcd restore then needs another good snapshot (an earlier run.*/etcd-snapshot.db under ${BACKUP_BASE}, or a copy kept elsewhere), which loses the writes made after it")
  fi
  if ((${#errs[@]} > 0)); then
    echo "ERROR: rollback preconditions failed on this node; nothing was changed:" >&2
    for line in "${errs[@]}"; do echo "  - ${line}" >&2; done
    return 1
  fi
  return 0
}

atomic_install_file() {
  local src="$1" dst="$2" mode="${3:-600}" stage_root="${4:-$TMPDIR_K8S}"
  local dst_dir tmp_dev dst_dev staged
  dst_dir=$(dirname "$dst") || return 1
  ensure_dir "$dst_dir" "$stage_root" || return 1
  tmp_dev=$(dev_of "$stage_root") || return 1
  dst_dev=$(dev_of "$dst_dir") || return 1
  if [[ -z "$tmp_dev" || "$tmp_dev" != "$dst_dev" ]]; then
    echo "ERROR: $stage_root and $dst_dir are on different filesystems" >&2
    return 1
  fi
  staged=$(mktemp "$stage_root/.restore.XXXXXXXX") || return 1
  if ! install -o root -g root -m "$mode" "$src" "$staged" || ! mv -f "$staged" "$dst"; then
    rm -f "$staged"
    return 1
  fi
  return 0
}

check_image_pullable_ro() {
  local img="$1" airgap="$2" crictl_bin="" ctr_bin="" ctr_imgs=""
  # 1. Already present locally in containerd image store (read-only: crictl inspecti -> ctr images ls)
  if crictl_bin=$(find_crictl); then
    if "$crictl_bin" inspecti "$img" >/dev/null 2>&1; then
      return 0
    fi
  elif ctr_bin=$(find_ctr); then
    ctr_imgs=$("$ctr_bin" -n k8s.io images ls -q 2>/dev/null || true)
    if [[ -n "$ctr_imgs" ]] && awk -v want="$img" '$0 == want {found=1} END {exit !found}' <<< "$ctr_imgs"; then
      return 0
    fi
  fi
  # 2. Parse <registry>/<repo>:<tag> (or @digest) and probe mirror/registry via HTTP HEAD only.
  local no_digest="${img%%@*}"
  local reg="registry-1.docker.io" rest repo tag="latest" first
  rest="$no_digest"
  first="${no_digest%%/*}"
  if [[ "$no_digest" == */* && ( "$first" == *.* || "$first" == *:* || "$first" == "localhost" ) ]]; then
    reg="$first"
    rest="${no_digest#*/}"
  fi
  if [[ "$rest" == *:* ]]; then
    repo="${rest%:*}"
    tag="${rest##*:}"
  else
    repo="$rest"
  fi
  local accept="application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json"
  local hosts_toml="${CONTAINERD_CERTS_DIR}/${reg}/hosts.toml"
  if [[ -f "$hosts_toml" && ! -L "$hosts_toml" ]]; then
    local mirror_url override_path skip_verify ca_path
    mirror_url=$(awk '/^\[host\."/ {sub(/^\[host\."/, ""); sub(/"\].*$/, ""); print; exit}' "$hosts_toml" 2>/dev/null || true)
    override_path=$(awk '/^[[:space:]]*override_path[[:space:]]*=[[:space:]]*true/ {print "1"; exit}' "$hosts_toml" 2>/dev/null || true)
    skip_verify=$(awk '/^[[:space:]]*skip_verify[[:space:]]*=[[:space:]]*true/ {print "1"; exit}' "$hosts_toml" 2>/dev/null || true)
    ca_path=$(awk '/^[[:space:]]*ca[[:space:]]*=/ {sub(/^[^=]*=[[:space:]]*"/, ""); sub(/".*$/, ""); print; exit}' "$hosts_toml" 2>/dev/null || true)
    if [[ -n "$mirror_url" ]]; then
      local probe_url
      if [[ "$override_path" == "1" ]]; then
        probe_url="${mirror_url%/}/${repo}/manifests/${tag}"
      else
        probe_url="${mirror_url%/}/v2/${repo}/manifests/${tag}"
      fi
      local -a curl_opts=(-fsSIL --max-time 10 -H "Accept: ${accept}")
      [[ "$skip_verify" == "1" ]] && curl_opts+=(-k)
      [[ -n "$ca_path" && -r "$ca_path" ]] && curl_opts+=(--cacert "$ca_path")
      if curl "${curl_opts[@]}" "$probe_url" >/dev/null 2>&1; then
        return 0
      fi
    fi
  fi
  if [[ "$airgap" == "1" ]]; then
    return 1
  fi
  curl -fsSIL --max-time 10 -H "Accept: ${accept}" "https://${reg}/v2/${repo}/manifests/${tag}" >/dev/null 2>&1
}

action="${1:?action required}"
shift

case "$action" in
  check-pkg-audit)
    audit_out=$(dpkg_audit_problems)
    if [[ -n "$audit_out" ]]; then
      echo "dpkg --audit reports unfinished package state (run dpkg --configure -a): ${audit_out}" >&2
      exit 1
    fi
    echo "dpkg --audit clean"
    exit 0
    ;;
  check-harden-unit)
    if ! systemctl cat "$HARDEN_UNIT" >/dev/null 2>&1; then
      echo "${HARDEN_UNIT} is not installed (a package step would reset kubelet unit modes, CIS 4.1.1; run scripts/cluster/harden-node-files.sh)" >&2
      exit 1
    fi
    echo "${HARDEN_UNIT} present"
    exit 0
    ;;
  check-version-line)
    # H1: mixed state guard. The installed kubeadm package and (control plane) the static-pod apiserver
    # image must already be at the running server version line.
    want="$1" role="$2"
    want_no_v="${want#v}"
    pkg_ver=$(dpkg-query -W -f='${Version}' kubeadm 2>/dev/null || true)
    if [[ "$pkg_ver" != "${want_no_v}-"* ]]; then
      echo "kubeadm package ${pkg_ver:-<none>} != running server version ${want_no_v}" >&2
      exit 1
    fi
    if [[ "$role" == "control-plane" ]]; then
      ap="${MANIFEST_DIR}/kube-apiserver.yaml"
      [[ -f "$ap" && ! -L "$ap" ]] || { echo "missing ${ap}" >&2; exit 1; }
      ap_tag=$(awk '/^[[:space:]]*image:[[:space:]]*/ && /kube-apiserver:/ {sub(/.*kube-apiserver:/, ""); gsub(/["'"'"'[:space:]]/, ""); print; exit}' "$ap")
      if [[ "$ap_tag" != "$want" ]]; then
        echo "kube-apiserver manifest image tag ${ap_tag:-<none>} != running server version ${want}" >&2
        exit 1
      fi
    fi
    echo "kubeadm ${pkg_ver}${role:+ (${role})} at ${want}"
    exit 0
    ;;
  check-oidc-ca)
    ca="${PKI_DIR}/oidc-ca.crt"
    if [[ ! -f "$ca" || -L "$ca" || ! -s "$ca" ]]; then
      echo "missing or empty ${ca}" >&2
      exit 1
    fi
    exit 0
    ;;
  dump-hardening-inputs)
    for comp in kube-apiserver kube-controller-manager; do
      f="${MANIFEST_DIR}/${comp}.yaml"
      if [[ -f "$f" && ! -L "$f" ]]; then
        printf 'FILE manifests/%s.yaml %s\n' "$comp" "$(base64 < "$f" | tr -d '\n')"
      fi
    done
    if [[ -d "$PATCHES_DIR" && ! -L "$PATCHES_DIR" ]]; then
      for p in "$PATCHES_DIR"/*.yaml; do
        [[ -f "$p" && ! -L "$p" ]] || continue
        printf 'FILE patches/%s %s\n' "$(basename "$p")" "$(base64 < "$p" | tr -d '\n')"
      done
    fi
    exit 0
    ;;
  check-packages)
    target_no_v="$1" target_minor="$2" airgap="$3"
    missing=()
    for pkg in kubeadm kubelet kubectl; do
      ver=$(resolve_apt_ver "$pkg" "$target_no_v")
      [[ -n "$ver" ]] || missing+=("$pkg")
    done
    if ((${#missing[@]} == 0)); then
      echo "packages ${target_no_v} offered by configured APT repo"
      exit 0
    fi
    if [[ "$airgap" == "1" ]]; then
      echo "AIRGAP=1: missing ${missing[*]} ${target_no_v} in bundle APT repo" >&2
      exit 1
    fi
    # Read-only upstream check against pkgs.k8s.io v<target_minor> without modifying /etc/apt/sources.list.d.
    pkg_index=$(curl -fsSL --max-time 30 "https://pkgs.k8s.io/core:/stable:/v${target_minor}/deb/Packages" 2>/dev/null || true)
    if [[ -z "$pkg_index" ]]; then
      echo "cannot fetch pkgs.k8s.io v${target_minor} Packages index (missing locally: ${missing[*]})" >&2
      exit 1
    fi
    still_missing=()
    for pkg in kubeadm kubelet kubectl; do
      if ! awk -v p="$pkg" -v v="${target_no_v}-" '
        /^Package:[[:space:]]*/ { cur=$2 }
        /^Version:[[:space:]]*/ { if (cur == p && index($2, v) == 1) found=1 }
        END { exit !found }
      ' <<< "$pkg_index"; then
        still_missing+=("$pkg")
      fi
    done
    if ((${#still_missing[@]} > 0)); then
      echo "pkgs.k8s.io v${target_minor} does not offer ${still_missing[*]} ${target_no_v}" >&2
      exit 1
    fi
    echo "packages ${target_no_v} offered by pkgs.k8s.io v${target_minor}"
    exit 0
    ;;
  check-packages-installed)
    target="$1"
    target_no_v="${target#v}"
    for pkg in kubeadm kubelet kubectl; do
      inst_ver=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || true)
      want_ver=$(resolve_apt_ver "$pkg" "$target_no_v")
      if [[ -z "$inst_ver" || -z "$want_ver" || "$inst_ver" != "$want_ver" ]]; then
        exit 1
      fi
    done
    exit 0
    ;;
  check-images)
    target="$1" airgap="$2"
    img_err_file=$(mktemp) || exit 1
    if ! img_list=$(kubeadm config images list --kubernetes-version "${target}" 2>"$img_err_file"); then
      err_txt=$(tr '\n' ' ' < "$img_err_file" 2>/dev/null || true)
      rm -f "$img_err_file"
      echo "kubeadm config images list failed: ${err_txt:-${img_list}}" >&2
      exit 1
    fi
    img_re='^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+:[A-Za-z0-9._-]+$'
    missing_imgs=() checked=0
    while IFS= read -r img; do
      [[ "$img" =~ $img_re ]] || continue
      checked=$((checked + 1))
      if ! check_image_pullable_ro "$img" "$airgap"; then
        missing_imgs+=("$img")
      fi
    done <<< "$img_list"
    if ((checked == 0)); then
      err_txt=$(tr '\n' ' ' < "$img_err_file" 2>/dev/null || true)
      rm -f "$img_err_file"
      echo "kubeadm config images list returned 0 valid image refs for ${target}${err_txt:+ (stderr: ${err_txt})}" >&2
      exit 1
    fi
    if ((${#missing_imgs[@]} > 0)); then
      err_txt=$(tr '\n' ' ' < "$img_err_file" 2>/dev/null || true)
      rm -f "$img_err_file"
      echo "missing/unpullable control-plane image(s) for ${target} (AIRGAP=${airgap}): ${missing_imgs[*]}${err_txt:+ (stderr: ${err_txt})}" >&2
      exit 1
    fi
    rm -f "$img_err_file"
    echo "all ${checked} control-plane image(s) for ${target} present or pullable (read-only, AIRGAP=${airgap}; pre-upgrade kubeadm reports etcd/coredns tags from its own table; apply-time pull with upgraded kubeadm is authoritative)"
    exit 0
    ;;
  check-etcd-space)
    # L1: the snapshot is staged in /var/lib/etcd and then moved to BACKUP_BASE, so both filesystems need room.
    bbase="$1" min_mb="$2"
    req_mb="$min_mb"
    if [[ -f /var/lib/etcd/member/snap/db ]]; then
      db_bytes=$(stat -c %s /var/lib/etcd/member/snap/db 2>/dev/null || echo 0)
      db_req=$(( (db_bytes / 1048576) * 2 + 128 ))
      if ((db_req > req_mb)); then req_mb="$db_req"; fi
    fi
    space_msgs=()
    for target_path in "$bbase" /var/lib/etcd; do
      probe="$target_path"
      while [[ ! -e "$probe" && "$probe" != "/" ]]; do probe=$(dirname "$probe"); done
      avail_mb=$(df -Pm "$probe" | awk 'NR==2 {print $4}')
      if [[ ! "$avail_mb" =~ ^[0-9]+$ ]] || ((avail_mb < req_mb)); then
        echo "insufficient disk space on ${probe} (for ${target_path}): ${avail_mb:-0} MiB available, need >= ${req_mb} MiB" >&2
        exit 1
      fi
      space_msgs+=("${target_path} via ${probe}: ${avail_mb} MiB")
    done
    echo "etcd snapshot staging/target space ok (need >= ${req_mb} MiB): ${space_msgs[*]}"
    exit 0
    ;;
  checkpoint)
    bdir="$1" is_first_cp="$2" node_name="${3:-}"
    if [[ -e "$bdir" || -L "$bdir" ]]; then
      echo "ERROR: refusing to reuse existing checkpoint directory ${bdir}" >&2
      exit 1
    fi
    ensure_dir "$BACKUP_BASE" "$bdir" "$bdir/manifests" "$bdir/patches" "$bdir/apt"
    {
      for pkg in kubeadm kubelet kubectl; do
        v=$(dpkg-query -W -f='${Version}\n' "$pkg" 2>/dev/null || true)
        [[ -n "$v" ]] || { echo "ERROR: cannot read installed package version for $pkg" >&2; exit 1; }
        printf 'PREV_%s=%q\n' "$(printf '%s' "$pkg" | tr 'a-z' 'A-Z')" "$v"
      done
    } > "$bdir/packages.env"
    chmod 600 "$bdir/packages.env"
    if [[ -f "${APT_SOURCES_DIR}/kubernetes.list" && ! -L "${APT_SOURCES_DIR}/kubernetes.list" ]]; then
      install -o root -g root -m 600 "${APT_SOURCES_DIR}/kubernetes.list" "$bdir/apt/kubernetes.list"
    else
      : > "$bdir/apt/kubernetes.list.absent"
      chown root:root "$bdir/apt/kubernetes.list.absent"
      chmod 600 "$bdir/apt/kubernetes.list.absent"
    fi
    if [[ -f "${APT_KEYRINGS_DIR}/kubernetes-apt-keyring.gpg" && ! -L "${APT_KEYRINGS_DIR}/kubernetes-apt-keyring.gpg" ]]; then
      install -o root -g root -m 600 "${APT_KEYRINGS_DIR}/kubernetes-apt-keyring.gpg" "$bdir/apt/kubernetes-apt-keyring.gpg"
    else
      : > "$bdir/apt/kubernetes-apt-keyring.gpg.absent"
      chown root:root "$bdir/apt/kubernetes-apt-keyring.gpg.absent"
      chmod 600 "$bdir/apt/kubernetes-apt-keyring.gpg.absent"
    fi
    if [[ -d "$MANIFEST_DIR" && ! -L "$MANIFEST_DIR" ]]; then
      for f in "$MANIFEST_DIR"/*.yaml; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        install -o root -g root -m 600 "$f" "$bdir/manifests/$(basename "$f")"
      done
    fi
    if [[ -d "$PATCHES_DIR" && ! -L "$PATCHES_DIR" ]]; then
      for p in "$PATCHES_DIR"/*; do
        [[ -f "$p" && ! -L "$p" ]] || continue
        install -o root -g root -m 600 "$p" "$bdir/patches/$(basename "$p")"
      done
    fi
    for pname in "${STD_PATCHES[@]}"; do
      if [[ ! -f "$bdir/patches/$pname" ]]; then
        : > "$bdir/patches/$pname.absent"
        chown root:root "$bdir/patches/$pname.absent"
        chmod 600 "$bdir/patches/$pname.absent"
      fi
    done
    if [[ -f "$KUBELET_CFG" && ! -L "$KUBELET_CFG" ]]; then
      install -o root -g root -m 600 "$KUBELET_CFG" "$bdir/kubelet-config.yaml"
    fi
    if [[ -f "$KUBELET_INSTANCE_CFG" && ! -L "$KUBELET_INSTANCE_CFG" ]]; then
      install -o root -g root -m 600 "$KUBELET_INSTANCE_CFG" "$bdir/kubelet-instance-config.yaml"
    fi
    if [[ "$is_first_cp" == "1" ]]; then
      take_etcd_snapshot "$bdir/etcd-snapshot.db" "$bdir/etcd-snapshot.meta" "$node_name"
    fi
    echo "checkpoint saved: $bdir"
    exit 0
    ;;
  save-cluster-config)
    bdir="$1" cc_b64="$2"
    ensure_dir "$bdir"
    printf '%s' "$cc_b64" | base64 -d > "$bdir/kubeadm-config.ClusterConfiguration.yaml"
    chown root:root "$bdir/kubeadm-config.ClusterConfiguration.yaml"
    chmod 600 "$bdir/kubeadm-config.ClusterConfiguration.yaml"
    exit 0
    ;;
  step-packages)
    target="$1" cur_minor="$2" tgt_minor="$3" airgap="$4"
    target_no_v="${target#v}"
    if [[ "$airgap" != "1" && "$tgt_minor" != "$cur_minor" ]]; then
      update_apt_source_online "$tgt_minor"
    fi
    apt-mark unhold kubeadm
    apt-get update
    apt_ver=$(resolve_apt_ver kubeadm "$target_no_v")
    [[ -n "$apt_ver" ]] || { echo "ERROR: kubeadm ${target_no_v} not offered by APT repo" >&2; exit 1; }
    apt-get install -y --allow-downgrades "kubeadm=${apt_ver}"
    apt-mark hold kubeadm
    harden_node_files || exit 1
    echo "kubeadm package upgraded to ${apt_ver}"
    exit 0
    ;;
  step-kubeadm)
    role="$1" target="$2"
    # InitConfiguration.patches.directory (02-init-cluster.sh) and join --patches
    # (02-join-control-plane.sh) are not stored in kubeadm-config ClusterConfiguration,
    # so pass --patches explicitly whenever PATCHES_DIR exists.
    patch_flag=()
    if [[ -d "$PATCHES_DIR" && ! -L "$PATCHES_DIR" ]]; then
      patch_flag=(--patches "$PATCHES_DIR")
    fi
    if [[ "$role" == "first" || "$role" == "node" ]]; then
      old_pid=$(apiserver_pid)
      [[ -n "$old_pid" ]] || { echo "ERROR: kube-apiserver not running before upgrade" >&2; exit 1; }
      ap_manifest="${MANIFEST_DIR}/kube-apiserver.yaml"
      if [[ ! -f "$ap_manifest" || -L "$ap_manifest" ]]; then
        echo "ERROR: missing or invalid static-pod manifest ${ap_manifest} before kubeadm upgrade" >&2
        exit 1
      fi
      pre_hash=$(file_sha256 "$ap_manifest")
      if [[ "$role" == "first" ]]; then
        kubeadm config images pull --kubernetes-version "${target}"
        kubeadm upgrade plan "${target}"
        kubeadm_upgrade_retry_once kubeadm upgrade apply "${target}" -y "${patch_flag[@]+"${patch_flag[@]}"}"
      else
        kubeadm_upgrade_retry_once kubeadm upgrade node "${patch_flag[@]+"${patch_flag[@]}"}"
      fi
      if [[ ! -f "$ap_manifest" || -L "$ap_manifest" ]]; then
        echo "ERROR: missing or invalid static-pod manifest ${ap_manifest} after kubeadm upgrade" >&2
        exit 1
      fi
      post_hash=$(file_sha256 "$ap_manifest")
      if [[ "$pre_hash" != "$post_hash" ]]; then
        wait_apiserver_restart "$old_pid"
      else
        echo "kube-apiserver manifest unchanged on re-run; checking /readyz..."
        wait_readyz
      fi
    elif [[ "$role" == "worker" ]]; then
      kubeadm upgrade node "${patch_flag[@]+"${patch_flag[@]}"}"
    else
      echo "ERROR: invalid step-kubeadm role: ${role}" >&2
      exit 2
    fi
    echo "kubeadm upgrade (${role}) completed for ${target}"
    exit 0
    ;;
  step-kubelet)
    target="$1"
    target_no_v="${target#v}"
    kubelet_ver=$(resolve_apt_ver kubelet "$target_no_v")
    kubectl_ver=$(resolve_apt_ver kubectl "$target_no_v")
    [[ -n "$kubelet_ver" && -n "$kubectl_ver" ]] || { echo "ERROR: kubelet/kubectl ${target_no_v} not offered by APT repo" >&2; exit 1; }
    apt-mark unhold kubelet kubectl
    apt-get install -y --allow-downgrades "kubelet=${kubelet_ver}" "kubectl=${kubectl_ver}"
    apt-mark hold kubelet kubectl
    harden_node_files || exit 1
    systemctl daemon-reload
    systemctl restart kubelet
    echo "kubelet/kubectl upgraded to ${kubelet_ver}"
    exit 0
    ;;
  check-backup-dir)
    # D-K8SUP-FINISHED: read-only existence probe for a recorded checkpoint dir; rc 3 = absent (stale state entry).
    bdir="$1"
    if [[ -d "$bdir" && ! -L "$bdir" ]]; then
      echo "checkpoint ${bdir} present"
      exit 0
    fi
    echo "checkpoint ${bdir} absent" >&2
    exit 3
    ;;
  check-node-file-modes)
    check_node_file_modes || exit 1
    exit 0
    ;;
  read-apiserver-manifest)
    [[ -f "${MANIFEST_DIR}/kube-apiserver.yaml" && ! -L "${MANIFEST_DIR}/kube-apiserver.yaml" ]] || exit 1
    cat "${MANIFEST_DIR}/kube-apiserver.yaml"
    exit 0
    ;;
  read-cluster-config-backup)
    bdir="$1"
    f="$bdir/kubeadm-config.ClusterConfiguration.yaml"
    [[ -f "$f" && ! -L "$f" ]] || exit 1
    cat "$f"
    exit 0
    ;;
  rollback-node)
    bdir="$1"
    if [[ ! -d "$bdir" || -L "$bdir" ]]; then
      echo "ERROR: backup directory $bdir missing or symlink" >&2
      exit 1
    fi
    rollback_preflight "$bdir" || exit 1
    rb_failed=0
    etcd_minor_mismatch=0
    if [[ -d "$bdir/manifests" && ! -L "$bdir/manifests" ]]; then
      for f in "$bdir/manifests"/*.yaml; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        mbase=$(basename "$f")
        if [[ "$mbase" == "etcd.yaml" ]]; then
          bak_minor=$(etcd_image_minor "$f")
          live_minor=$(etcd_image_minor "${MANIFEST_DIR}/etcd.yaml")
          if [[ -z "$bak_minor" || -z "$live_minor" || "$bak_minor" != "$live_minor" ]]; then
            echo "WARNING: refusing to restore etcd.yaml because backup etcd minor (${bak_minor:-unknown}) != live etcd minor (${live_minor:-unknown}) or could not be determined; follow the manual etcd snapshot-restore procedure (D-K8SUP-ROLLBACK)" >&2
            echo "ROLLBACK_ETCD_MINOR_MISMATCH=${bak_minor:-unknown}->${live_minor:-unknown}"
            etcd_minor_mismatch=1
            continue
          fi
        fi
        atomic_install_file "$f" "${MANIFEST_DIR}/${mbase}" 600 "$TMPDIR_K8S" || rb_failed=1
      done
    fi
    if [[ -d "$bdir/patches" && ! -L "$bdir/patches" ]]; then
      for entry in "$bdir/patches"/*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        base=$(basename "$entry")
        if [[ "$base" == *.absent ]]; then
          pname="${base%.absent}"
          if [[ -f "$bdir/patches/$pname" ]]; then
            echo "ERROR: conflicting patch backup ($pname and $base)" >&2
            rb_failed=1
            continue
          fi
          if [[ -e "${PATCHES_DIR}/${pname}" || -L "${PATCHES_DIR}/${pname}" ]]; then
            rm -f "${PATCHES_DIR}/${pname}" || rb_failed=1
            echo "patch removed: ${PATCHES_DIR}/${pname}"
          else
            echo "patch absent, nothing to remove: ${PATCHES_DIR}/${pname}"
          fi
        elif [[ -f "$entry" && ! -L "$entry" ]]; then
          if [[ -f "$bdir/patches/${base}.absent" ]]; then
            echo "ERROR: conflicting patch backup ($base and ${base}.absent)" >&2
            rb_failed=1
            continue
          fi
          atomic_install_file "$entry" "${PATCHES_DIR}/${base}" 600 "$TMPDIR_K8S" || rb_failed=1
          echo "patch restored: ${PATCHES_DIR}/${base}"
        fi
      done
    fi
    if [[ -f "$bdir/kubelet-config.yaml" && ! -L "$bdir/kubelet-config.yaml" ]]; then
      atomic_install_file "$bdir/kubelet-config.yaml" "$KUBELET_CFG" 600 "$(dirname "$KUBELET_CFG")" || rb_failed=1
    fi
    if [[ -f "$bdir/kubelet-instance-config.yaml" && ! -L "$bdir/kubelet-instance-config.yaml" ]]; then
      atomic_install_file "$bdir/kubelet-instance-config.yaml" "$KUBELET_INSTANCE_CFG" 600 "$(dirname "$KUBELET_INSTANCE_CFG")" || rb_failed=1
    fi
    if [[ -d "$bdir/apt" && ! -L "$bdir/apt" ]]; then
      for apt_item in "kubernetes.list:${APT_SOURCES_DIR}/kubernetes.list" "kubernetes-apt-keyring.gpg:${APT_KEYRINGS_DIR}/kubernetes-apt-keyring.gpg"; do
        aname="${apt_item%%:*}"
        adst="${apt_item#*:}"
        adir=$(dirname "$adst")
        if [[ -f "$bdir/apt/${aname}.absent" ]]; then
          rm -f "$adst" || rb_failed=1
          echo "apt file removed: $adst"
        elif [[ -f "$bdir/apt/${aname}" && ! -L "$bdir/apt/${aname}" ]]; then
          atomic_install_file "$bdir/apt/${aname}" "$adst" 644 "$adir" || rb_failed=1
          echo "apt file restored: $adst"
        fi
      done
    fi
    if [[ -f "$bdir/packages.env" && ! -L "$bdir/packages.env" ]]; then
      PREV_KUBEADM=""; PREV_KUBELET=""; PREV_KUBECTL=""
      # shellcheck source=/dev/null
      source "$bdir/packages.env"
      if [[ -n "$PREV_KUBEADM" && -n "$PREV_KUBELET" && -n "$PREV_KUBECTL" ]]; then
        if apt-mark unhold kubeadm kubelet kubectl \
          && apt-get update \
          && apt-get install -y --allow-downgrades \
            "kubeadm=${PREV_KUBEADM}" "kubelet=${PREV_KUBELET}" "kubectl=${PREV_KUBECTL}" \
          && apt-mark hold kubeadm kubelet kubectl \
          && harden_node_files \
          && systemctl daemon-reload \
          && systemctl restart kubelet; then
          echo "packages restored: kubeadm=${PREV_KUBEADM} kubelet=${PREV_KUBELET} kubectl=${PREV_KUBECTL}"
          echo "ROLLBACK_KUBELET_VERSION=v${PREV_KUBELET%%-*}"
        else
          echo "ERROR: package downgrade failed during rollback" >&2
          rb_failed=1
        fi
      else
        echo "ERROR: incomplete packages.env in $bdir" >&2
        rb_failed=1
      fi
    else
      echo "ERROR: missing $bdir/packages.env" >&2
      rb_failed=1
    fi
    if [[ -f "$bdir/etcd-snapshot.db" || "$etcd_minor_mismatch" == "1" ]]; then
      etcd_src="${MANIFEST_DIR}/etcd.yaml"
      [[ -f "$etcd_src" && ! -L "$etcd_src" ]] || etcd_src="$bdir/manifests/etcd.yaml"
      e_name=$(etcd_flag_val "$etcd_src" name)
      [[ -n "$e_name" ]] || e_name="<node>"
      e_peer=$(etcd_flag_val "$etcd_src" initial-advertise-peer-urls)
      if [[ -z "$e_peer" ]]; then
        e_client=$(etcd_flag_val "$etcd_src" advertise-client-urls)
        if [[ -n "$e_client" ]]; then
          e_peer="${e_client%:2379}:2380"
        else
          e_peer="https://<ip>:2380"
        fi
      fi
      e_cluster=$(etcd_flag_val "$etcd_src" initial-cluster)
      [[ -n "$e_cluster" ]] || e_cluster="${e_name}=${e_peer}"
      echo "MANUAL ETCD RESTORE (destructive — NOT executed automatically, D-K8SUP-ROLLBACK):"
      if [[ -f "$bdir/etcd-snapshot.db" ]]; then
        snap_ref="${bdir}/etcd-snapshot.db"
        echo "  1. Stop kubelet (systemctl stop kubelet) and move /var/lib/etcd aside."
      else
        snap_ref="<path-to-etcd-snapshot.db>"
        echo "  1. Copy etcd-snapshot.db from the first control-plane checkpoint (${bdir} on CP0) to this node, stop kubelet (systemctl stop kubelet), and move /var/lib/etcd aside."
      fi
      echo "  2. sudo etcdutl snapshot restore ${snap_ref} --name ${e_name} --initial-cluster ${e_cluster} --initial-advertise-peer-urls ${e_peer} --data-dir /var/lib/etcd-restored"
      echo "  3. Move /var/lib/etcd-restored -> /var/lib/etcd, restore ${bdir}/manifests/etcd.yaml, and start kubelet."
    fi
    exit "$rb_failed"
    ;;
  *)
    echo "unknown node action: $action" >&2
    exit 2
    ;;
esac
