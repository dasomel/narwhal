#!/bin/bash
# Resilient vagrant up wrapper for Narwhal IDP.
#
# Handles the intermittent VMware Fusion guest-communication races:
#   1. SSH key-replacement during boot fails; `vagrant up` aborts the VM
#      mid-sequence, leaving it "running" but un-provisioned. A plain
#      `vagrant up` retry re-runs the SAME flaky boot-time SSH check and
#      aborts again — so it never reaches the later VMs (workers).
#   2. The "Configuring network adapters" race that leaves a VM "not created".
#
# Strategy — per-VM, not whole-fleet:
#   * "not created" VM   -> `vagrant up <vm>`        (boot + provision)
#   * "running" but not a Ready k8s node -> `vagrant provision <vm>`
#     (skips the flaky boot-time SSH setup; just runs the — idempotent —
#      shell provisioners, which complete whatever was left half-done).
#   * "running" AND a Ready node -> skip.
#
# The provisioning scripts are idempotent (02-init-cluster.sh skips when
# manifests exist; 02-join-{worker,control-plane}.sh skip when kubelet/admin
# conf exist), so re-provisioning converges the cluster.
#
# Usage: ./scripts/up.sh
set -euo pipefail

PROVIDER="${PROVIDER:-vmware_desktop}"

# Written by scripts/cluster/06-phase2-start.sh only after every Phase 2 script passed.
PHASE2_MARKER="/var/lib/narwhal/phase2-complete"
# D-1001-PHASE1-MARKER: written by scripts/common/07-phase1-marker.sh as the last Phase 1 provisioner
# of every node, cleared as the first. A Ready node without it ran a Phase 1 that aborted midway.
PHASE1_MARKER="/var/lib/narwhal/phase1-complete"  # keep identical to PHASE1_MARKER in 07-phase1-marker.sh

# Timestamped progress line. vagrant's own output carries no clock, which is what made the
# 2026-08-04 SSH drop uncorrelatable against the guests' journals — the drop was visible in
# this log and invisible in time. Milestones this script prints go through say() so the next
# occurrence can be lined up with `journalctl --since/--until` on the VM.
say() { echo "[$(date '+%Y-%m-%dT%H:%M:%S%z')] $*"; }

MAX_ATTEMPTS="${MAX_ATTEMPTS:-6}"
# shellcheck source=scripts/common/lib-topology.sh
source "$(dirname "$0")/common/lib-topology.sh"
EXPECTED_NODES="${EXPECTED_NODES:-${TOPOLOGY_NODES}}"
# Seconds to wait between attempts — lets the VMware Fusion SSH key-replacement
# race settle. Some VMs become SSH-able only a couple of minutes after boot;
# without this delay the retry budget burns out while they're still racing.
SETTLE_DELAY="${SETTLE_DELAY:-90}"

cd "$(dirname "$0")/.."
check_topology_machines

# D-VM-DISK-GUARD: warn-only. Sparse linked-clone vmdks never shrink, so surface a grown VM or a
# nearly full host before spending a run on it (never aborts: the check itself is advisory).
bash scripts/ops/check-vm-disk.sh || true

# D-MESH-CERT-TTL (#600): warn-only. A sleeping host freezes the VMs' monotonic clock, so ztunnel/waypoint
# workload certs can expire (CNPG down, WAL archiving failed ~20h). macOS only; never aborts.
if [ "$(uname -s)" = "Darwin" ] && command -v pmset >/dev/null 2>&1; then
  host_sleep=$(pmset -g 2>/dev/null | awk '$1 == "sleep" { print $2; exit }' || true)
  if [ -n "${host_sleep}" ] && [ "${host_sleep}" != "0" ] && ! pgrep -x caffeinate >/dev/null 2>&1; then
    say "WARN: host sleep is enabled (pmset sleep ${host_sleep}); run 'caffeinate -dimsu &' while the cluster runs (docs/vagrant/operations.md section 14)."
  fi
fi

# vm_state <name>: prints vagrant's state word for one VM (running|not_created|...).
vm_state() {
  vagrant status "$1" 2>/dev/null \
    | awk -v n="$1" '$1 == n {print $2}'
}

# recover_dpkg: a provision killed mid-install leaves dpkg "interrupted" and every later
# apt step fails with "dpkg was interrupted, you must manually run 'dpkg --configure -a'".
# dpkg keeps in-flight journal entries in /var/lib/dpkg/updates, so a non-empty directory is
# the interruption signal; a clean VM is left untouched (idempotent). Captured into a variable
# rather than piped into `grep -q`/`head -1` (SIGPIPE under pipefail). Never fatal.
recover_dpkg() {
  local vm="$1" pending
  pending=$(vagrant ssh "${vm}" -c \
    "sudo find /var/lib/dpkg/updates -type f -print -quit 2>/dev/null" </dev/null 2>/dev/null || true)
  pending="${pending//[[:space:]]/}"
  if [ -z "${pending}" ]; then
    return 0
  fi
  say "  ${vm}: interrupted dpkg detected (${pending}) -> dpkg --configure -a"
  if vagrant ssh "${vm}" -c 'sudo dpkg --configure -a' </dev/null; then
    say "  ${vm}: dpkg --configure -a done"
  else
    say "  ${vm}: WARNING dpkg --configure -a failed (apt/dpkg lock held?); continuing to provision"
  fi
}

# master1_exec: run a command on master-1 over the HOST-ONLY address, falling back to
# `vagrant ssh`.
#
# `vagrant ssh` is not a reliable way to reach a specific VM here. The VMware provider
# derives each machine's forwarded SSH port from its NAT address, and VMware's NAT DHCP
# hands the same address to two different MACs often enough to matter — measured 2026-08-05
# on a live fleet: master-2 and worker-3 both on 172.16.221.135, both forwarded from host
# port 2204; master-1 and worker-2 both on .133 / port 2203. Whichever VM wins the ARP race
# answers, so a connection meant for one lands on the other, whose key does not match. That
# is the `SSH authentication failed` that has been interrupting one machine per run.
#
# The readiness probe below is the expensive victim: it reported 0 Ready nodes for a cluster
# with 5 Ready nodes, and this script duly "recovered" a healthy master-1 with a reload.
# 192.168.56.10 is static, unique per VM and never shared, so none of that applies.
HOST_IF_IP="${HOST_IF_IP:-192.168.56.1}"
MASTER_IP_BASE="${MASTER_IP_BASE:-192.168.56.1}"
MASTER1_IP="${MASTER1_IP:-${MASTER_IP_BASE}0}"
MASTER1_KEY=".vagrant/machines/master-1/vmware_desktop/private_key"

# detect_parent_app: walks the process tree upwards with ps until reaching
# a top-level .app under /Applications/ or /System/Applications/
# (e.g. Orca.app, iTerm.app, Terminal.app).
detect_parent_app() {
  local cur="$$" ppid comm args app=""
  while [ -n "${cur}" ] && [ "${cur}" -gt 1 ]; do
    comm=$(ps -o comm= -p "${cur}" 2>/dev/null || true)
    case "${comm}" in
      *Applications/*[!.].app*)
        app=$(printf '%s\n' "${comm}" | sed -E 's|.*Applications/((Utilities/)?[^/]+)\.app.*|\1|' | sed -E 's|.*/||')
        case "${app}" in
          ""|"*") app="" ;;
          *) break ;;
        esac
        ;;
    esac
    if [ -z "${app}" ]; then
      args=$(ps -o args= -p "${cur}" 2>/dev/null || true)
      case "${args}" in
        *Applications/*[!.].app*)
          app=$(printf '%s\n' "${args}" | sed -E 's|.*Applications/((Utilities/)?[^/]+)\.app.*|\1|' | sed -E 's|.*/||')
          case "${app}" in
            ""|"*") app="" ;;
            *) break ;;
          esac
          ;;
      esac
    fi
    ppid=$(ps -o ppid= -p "${cur}" 2>/dev/null | tr -d ' ' || true)
    [ -n "${ppid}" ] || break
    [ "${ppid}" -ne "${cur}" ] || break
    cur="${ppid}"
  done
  printf '%s\n' "${app:-Terminal}"
}

# check_macos_local_network_privacy: detects macOS Local Network Privacy block.
# On macOS, Local Network Privacy can block the parent terminal application
# from reaching LAN/VM addresses (e.g. 192.168.56.x and 172.16.x) with EHOSTUNREACH
# ("no route to host"), while the host interface (192.168.56.1) and 127.0.0.1
# forwarded ports still work.
#
# Probe:
#   1. Host-only interface (192.168.56.1) responds to ping.
#   2. master-1 IP (MASTER_IP_BASE+0 = 192.168.56.10) does NOT respond to ping or TCP check.
#   3. master-1 127.0.0.1 forwarded SSH port (from vagrant port or ssh-config) DOES respond.
#
# If detected:
#   D13: Option (b) chosen over (a).
#   Reusing Vagrantfile's phase2-platform env values from bash cannot be done
#   reliably without evaluating Ruby in the Vagrant runtime (Vagrant does not expose
#   provisioner env via CLI). More fundamentally, running Phase 2 over 127.0.0.1
#   leaves all subsequent host operations (kubectl, ingress, metalLB, DNS, browser access)
#   broken because the host terminal remains blocked by macOS Local Network Privacy.
#   Exiting immediately with the exact macOS settings fix directs the user to resolve
#   the root cause in one toggle, restoring full cluster networking.
MACOS_LOCAL_NETWORK_REACHABLE=false
check_macos_local_network_privacy() {
  [ "$(uname -s)" = "Darwin" ] || return 0
  [ "${MACOS_LOCAL_NETWORK_REACHABLE}" = true ] && return 0

  local host_if_ip="${HOST_IF_IP:-192.168.56.1}"
  local master_base="${MASTER_IP_BASE:-192.168.56.1}"
  local master1_target="${MASTER1_IP:-${master_base}0}"

  # Step 1: Check host-only interface
  if ! ping -c 1 -W 500 "${host_if_ip}" >/dev/null 2>&1; then
    return 0
  fi

  # Step 2: Check master-1 IP
  if ping -c 1 -W 500 "${master1_target}" >/dev/null 2>&1 || nc -z -G 1 "${master1_target}" 22 >/dev/null 2>&1; then
    MACOS_LOCAL_NETWORK_REACHABLE=true
    return 0
  fi

  # Step 3: Check master-1 127.0.0.1 forwarded port
  local port=""
  port=$(vagrant port master-1 2>/dev/null | awk -F'=>[[:space:]]*' '$1 ~ /^[[:space:]]*22[[:space:]]*\(guest\)[[:space:]]*$/ {if ($2 ~ /^[0-9]+[[:space:]]*\(host\)/) {gsub(/[^0-9]/, "", $2); print $2; exit}}')
  if [ -z "${port}" ]; then
    port=$(vagrant ssh-config master-1 2>/dev/null | awk '$1 == "Port" {print $2}')
  fi

  if [ -n "${port}" ] && nc -z -G 1 127.0.0.1 "${port}" >/dev/null 2>&1; then
    local app
    app=$(detect_parent_app)
    echo "ERROR: macOS Local Network Privacy is blocking access to cluster VMs." >&2
    echo "       Host interface (${host_if_ip}) and 127.0.0.1 forwarded port (${port}) respond," >&2
    echo "       but master-1 IP (${master1_target}) is unreachable (EHOSTUNREACH / no route to host)." >&2
    echo "       Fix: System Settings → Privacy & Security → Local Network → enable ${app}" >&2
    exit 2
  fi

  return 0
}
master1_exec() {
  local out=""
  if [ -r "${MASTER1_KEY}" ]; then
    out=$(ssh -n -i "${MASTER1_KEY}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR -o ConnectTimeout=10 "vagrant@${MASTER1_IP}" "$1" 2>/dev/null || true)
    if [ -n "${out}" ]; then printf '%s\n' "${out}" | tr -d '\r'; return 0; fi
  fi
  vagrant ssh master-1 -c "$1" 2>/dev/null | tr -d '\r' || true
}

# k8s_ready_nodes: prints Ready node short-names (narwhal- prefix stripped),
# one per line. Empty if the API is unreachable.
k8s_ready_nodes() {
  master1_exec "kubectl get nodes --no-headers 2>/dev/null | awk '\$2==\"Ready\"{print \$1}'" \
    | sed 's/narwhal-//' || true
}

check_macos_local_network_privacy

# D-NFS-ORPHAN-DISK: the same test as the Vagrantfile "NFS data vmdk" trigger, run before any VM is
# touched. Without it only master-1's `vagrant up` aborts (|| true below) and every other VM then waits
# 5 minutes for a join command that never comes, on every attempt. Keep the size bound in sync.
nfs_vmdk=".vagrant/narwhal-nfs/narwhal-nfs.vmdk"
# Unset means 200; set-but-empty is rejected, as the Vagrantfile's Integer() does.
nfs_disk_gb="${NARWHAL_NFS_DISK_GB-200}"
# Canonical decimal only ("0" or no leading zero). Bash arithmetic reads "08"/"010" as octal ("value too
# great for base" or a different number), and Ruby's Integer() in the Vagrantfile also reads a leading
# zero as octal and accepts "1_000" or " 200"; anything the two could read differently is refused here
# by name instead of being compared with a silently different value.
case "${nfs_disk_gb}" in
  ''|*[!0-9]*|0?*) echo "ERROR: NARWHAL_NFS_DISK_GB must be a decimal integer >= 0 without leading zeros (got '${nfs_disk_gb}')" >&2; exit 1 ;;
esac
# vm_state prints the second word of `vagrant status`, so "not created" arrives as "not".
nfs_m1_state=$(vm_state master-1)
if [ "${nfs_disk_gb}" != "0" ] && [ -f "${nfs_vmdk}" ] \
   && { [ "${nfs_m1_state}" = "not" ] || [ "${nfs_m1_state}" = "not_created" ]; } \
   && [ "${NARWHAL_NFS_REUSE_DISK:-}" != "yes-reuse-previous-cluster-data" ]; then
  # wc -c, not stat: `stat -f` means "filesystem status" on GNU and would print text before failing.
  nfs_size=$(wc -c < "${nfs_vmdk}" | tr -d '[:space:]')
  # Capacity from the vmdk's embedded descriptor ("RW <sectors> SPARSE"), as in the Vagrantfile; fall back
  # to NARWHAL_NFS_DISK_GB. awk reads all input (no SIGPIPE under pipefail); no match is not an error.
  nfs_cap_gb=$(head -c 65536 "${nfs_vmdk}" | LC_ALL=C grep -a -o -E '^RW [0-9]+' \
    | awk 'NR == 1 { printf "%d", $2 * 512 / 1073741824 }' || true)
  [ -n "${nfs_cap_gb}" ] && [ "${nfs_cap_gb}" -gt 0 ] || nfs_cap_gb="${nfs_disk_gb}"
  if [ "${nfs_size}" -gt $((nfs_cap_gb * 256 * 1024 + 64 * 1024 * 1024)) ]; then
    echo "ERROR: master-1 is not created but ${nfs_vmdk} ($((nfs_size / 1024 / 1024))MiB) holds data from a previous" >&2
    echo "       master-1 removed without 'vagrant destroy'. A new cluster would mount the old PVs (OpenBao sealed" >&2
    echo "       with a lost unseal key, Gitea repo conflicts)." >&2
    echo "       Fresh cluster: rm -rf .vagrant/narwhal-nfs   (deletes the old PV data)" >&2
    echo "       Keep it on purpose: NARWHAL_NFS_REUSE_DISK=yes-reuse-previous-cluster-data ./scripts/up.sh" >&2
    echo "       See docs/vagrant/operations.md section 15." >&2
    exit 1
  fi
fi

# Re-runs on a fully Ready cluster do not need the original host-side bundle.
bundle_check_needed=false
ready_nodes=$(k8s_ready_nodes)
for vm in ${ALL_VMS}; do
  state=$(vm_state "${vm}")
  if [ "${state}" = "not_created" ] || ! grep -qx "${vm}" <<<"${ready_nodes}"; then
    bundle_check_needed=true
    break
  fi
done
if [ "${bundle_check_needed}" = true ]; then
  "${PWD}/scripts/airgap/check-bundle.sh"
else
  echo "bundle check skipped: cluster already Ready"
fi

# master1_ssh_ok: returns 0 if master-1 responds to SSH, 1 otherwise.
# No `| grep -q`: it closes the pipe early and pipefail turns the upstream's SIGPIPE into a
# false negative (see "Shell reliability" in docs/common/agent-operational-rules.md).
master1_ssh_ok() {
  case "$(master1_exec 'echo SSH_OK')" in *SSH_OK*) return 0 ;; *) return 1 ;; esac
}

# node_phase1_state <vm>: prints present | absent | unreachable. "absent" means the guest ANSWERED and
# the marker file is not there; anything else (ssh failure, no answer) is "unreachable", which says
# nothing about Phase 1 and must never trigger a re-provision or reload of a Ready node (a transient
# SSH drop would otherwise reboot a finished node). </dev/null: vagrant ssh would otherwise read the
# caller's stdin. Output captured, not piped into grep -q (SIGPIPE).
node_phase1_state() {
  local out
  out=$(vagrant ssh "$1" -c "if test -f ${PHASE1_MARKER}; then echo PHASE1_MARKER_OK; else echo PHASE1_MARKER_ABSENT; fi" </dev/null 2>/dev/null || true)
  case "${out}" in
    *PHASE1_MARKER_OK*) echo present ;;
    *PHASE1_MARKER_ABSENT*) echo absent ;;
    *) echo unreachable ;;
  esac
}

# phase1_missing_nodes: prints "<vm> <absent|unreachable>" for every VM of the topology without a
# readable Phase 1 marker, one per line. Empty output is the only state in which Phase 2 may start.
# Unreachable counts as missing here (fail closed), but is never re-provisioned by the loop below.
phase1_missing_nodes() {
  local vm st
  for vm in ${ALL_VMS}; do
    st=$(node_phase1_state "${vm}")
    [ "${st}" = present ] || echo "${vm} ${st}"
  done
}

# phase1_missing_summary <phase1_missing_nodes output>: one line per state, because the two need
# different action. absent = SSH answered and a Phase 1 provisioner failed (re-provisioned each attempt);
# unreachable = SSH did not answer, so nothing was run on the node and the VM itself needs a look.
phase1_missing_summary() {
  local vm st absent="" unreachable=""
  while read -r vm st; do
    [ -n "${vm}" ] || continue
    case "${st}" in
      absent) absent="${absent} ${vm}" ;;
      *) unreachable="${unreachable} ${vm}" ;;
    esac
  done <<<"$1"
  [ -z "${absent}" ] || echo "absent (a Phase 1 provisioner failed; re-provisioned on each attempt):${absent}"
  [ -z "${unreachable}" ] || echo "unreachable (SSH did not answer; NOT re-provisioned - check the VM, then re-run ./scripts/up.sh):${unreachable}"
}

# reprovision_running_vm <vm>: `vagrant provision` skips the flaky boot-time SSH setup; if it
# fails, `vagrant reload --provision` reboots the guest, which usually clears the key-replacement race.
reprovision_running_vm() {
  local vm="$1"
  recover_dpkg "${vm}"
  if ! vagrant provision "${vm}"; then
    echo "  ${vm}: provision failed -> vagrant reload --provision"
    # the failed provision may itself have been killed mid-install
    recover_dpkg "${vm}"
    vagrant reload "${vm}" --provision || true
  fi
}

# heal_ready_node_phase1 <vm>: for a Ready node, re-provision only when SSH answered and the marker
# is absent. present -> nothing; unreachable -> nothing (never provision/reload on an unreadable node).
heal_ready_node_phase1() {
  local vm="$1"
  case "$(node_phase1_state "${vm}")" in
    present) ;;
    absent)
      echo "  ${vm}: Ready but Phase 1 marker ${PHASE1_MARKER} missing -> vagrant provision"
      reprovision_running_vm "${vm}"
      ;;
    *) echo "  ${vm}: Ready but Phase 1 marker unreadable (SSH unreachable) -> not touched; Phase 2 stays blocked" ;;
  esac
}

# nat_ip_duplicates: prints "<ip>: vm vm" for every NAT address held by more than one VM.
# Read from vmrun rather than `vagrant ssh-config`, which reports the forwarded port and so
# inherits the very confusion being detected.
nat_ip_duplicates() {
  local vm vmx ip
  for vm in ${ALL_VMS}; do
    vmx=$(find ".vagrant/machines/${vm}" -name '*.vmx' 2>/dev/null | awk '!seen {print; seen=1}')
    [ -n "${vmx}" ] || continue
    ip=$(vmrun getGuestIPAddress "${vmx}" 2>/dev/null || true)
    case "${ip}" in [0-9]*) echo "${ip} ${vm}" ;; esac
  done | awk '{a[$1]=a[$1]" "$2; n[$1]++} END {for (k in a) if (n[k]>1) print k ":" a[k]}'
}

# repair_nat_duplicates: reboot one VM out of each colliding pair so DHCP gives it a fresh
# address. A reload is what actually moves it — an in-guest `networkctl renew` does not, the
# server just re-offers the same lease to the same MAC (measured). Reboot the worker where
# there is one, so a quorate control plane is left alone.
repair_nat_duplicates() {
  local line ip vms victim
  while IFS= read -r line; do
    [ -n "${line}" ] || continue
    ip="${line%%:*}"; vms="${line#*:}"
    victim=""
    for v in ${vms}; do case "${v}" in worker-*) victim="${v}" ;; esac; done
    [ -n "${victim}" ] || victim=$(printf '%s\n' ${vms} | awk '!seen {print; seen=1}')
    say "  duplicate NAT address ${ip} held by${vms} — reloading ${victim} to force a new lease"
    vagrant reload "${victim}" --no-provision || true
  done <<EOF
$(nat_ip_duplicates)
EOF
}

# recover_master1_ssh: two-stage recovery for master-1 SSH.
#   Stage 1 — light: poll up to ~2 min (8×15s) without reloading; the key-
#             replacement race sometimes resolves on its own within seconds.
#   Stage 2 — reload: if still unreachable, run `vagrant reload master-1`
#             (reboots the VM and re-syncs the key), then poll up to ~10 min
#             (40×15s). Safe in a 3-master HA cluster because the control plane
#             remains quorate during a single-master reboot.
# Returns 0 on success, 1 on timeout.
# ROOT CAUSE (2026-08-05): the "SSH drop" was never a drop. VMware's NAT DHCP gives the same
# address to two different MACs, and the VMware provider derives the forwarded SSH port from
# that address — so two machines end up sharing both, and `vagrant ssh <a>` reaches <b>,
# whose key does not match. Measured on a live fleet with distinct MACs: master-2 + worker-3
# on 172.16.221.135 / port 2204, master-1 + worker-2 on .133 / port 2203.
#
# That explains every earlier dead end, all of which correctly cleared their suspect on
# 2026-08-04: sshd never killed the session; no OOM; the host never suspended; and the lease
# renews without changing the address — true, and beside the point, because the failure is
# two VMs sharing one address, not one VM's address changing. It landed at a different step
# each run because it depends on which machine boots into the collision, not on what the
# provisioner was doing.
#
# nat_ip_duplicates()/repair_nat_duplicates() above now detect and clear it at the top of
# each attempt, and master1_exec() routes around it entirely for the readiness probe. This
# recovery path is kept for genuine boot-time key races.
recover_master1_ssh() {
  # Stage 1: light poll — no reboot
  say "master-1 SSH unreachable — light recovery: polling up to ~2 min before reload"
  local i=0
  while [ "${i}" -lt 8 ]; do
    i=$((i + 1))
    echo "  SSH light-poll ${i}/8 ..."
    if master1_ssh_ok; then
      echo "master-1 SSH recovered (light poll, ${i} polls)."
      return 0
    fi
    sleep 15
  done

  # Stage 2: reload fallback — reboot + re-sync key
  echo "master-1 SSH still unreachable — running vagrant reload master-1 to clear VMware key-race"
  vagrant reload master-1 || true
  i=0
  while [ "${i}" -lt 40 ]; do
    i=$((i + 1))
    echo "  SSH reload-poll ${i}/40 ..."
    if master1_ssh_ok; then
      echo "master-1 SSH recovered after reload (${i} polls)."
      return 0
    fi
    sleep 15
  done
  echo "ERROR: master-1 SSH did not recover after ~10 minutes post-reload." >&2
  return 1
}

p1_missing=""
attempt=1
while [ "${attempt}" -le "${MAX_ATTEMPTS}" ]; do
  say "=== attempt ${attempt}/${MAX_ATTEMPTS} ==="
  check_macos_local_network_privacy

  # Before touching any VM: if two of them share a NAT address, every `vagrant ssh` and
  # `vagrant provision` below is a coin flip on which machine it reaches. Fix that first,
  # otherwise the loop "repairs" whichever VM happened to answer.
  dups=$(nat_ip_duplicates || true)
  if [ -n "${dups}" ]; then
    say "duplicate NAT addresses detected — vagrant would reach the wrong VM:"
    printf '  %s\n' ${dups}
    repair_nat_duplicates
  fi

  ready_nodes=$(k8s_ready_nodes)

  for vm in ${ALL_VMS}; do
    state=$(vm_state "${vm}")
    if grep -qx "${vm}" <<<"${ready_nodes}"; then
      # D-1001-PHASE1-MARKER: Ready is not Phase 1 done. Cilium can turn Ready minutes after 03 timed
      # out while Vagrant already skipped 04-addons (no nfs-csi StorageClass) and the rest; the marker is
      # written only after every Phase 1 provisioner passed. Only a node whose SSH answered and whose
      # marker is absent is re-provisioned (the provisioners are expected to be idempotent, not verified
      # live); an unreachable node is left alone and is caught by the Phase 2 gate below. Bounded by
      # MAX_ATTEMPTS: this loop runs once per attempt.
      heal_ready_node_phase1 "${vm}"
      continue
    fi
    case "${state}" in
      running)
        echo "  ${vm}: running but not Ready -> vagrant provision"
        reprovision_running_vm "${vm}"
        ;;
      *)
        echo "  ${vm}: ${state:-absent} -> vagrant up"
        vagrant up "${vm}" --provider="${PROVIDER}" || true
        ;;
    esac
  done

  ready_count=$(k8s_ready_nodes | grep -c . || true)
  p1_missing=""
  if [ "${ready_count}" = "${EXPECTED_NODES}" ]; then
    echo "All ${EXPECTED_NODES} nodes Ready."
    vagrant ssh master-1 -c "kubectl get nodes" 2>/dev/null || true
    # D-1001-PHASE1-MARKER: never start Phase 2 on a node whose Phase 1 did not finish (measured on
    # 2026-12-09: 07-cnpg failed 5 times on a Pending PVC because 04-addons never ran). The loop above
    # re-provisioned those nodes; whatever still lacks the marker waits for the next attempt.
    p1_missing=$(phase1_missing_nodes)
  fi

  if [ "${ready_count}" = "${EXPECTED_NODES}" ] && [ -z "${p1_missing}" ]; then

    # D7: up.sh is the single authoritative Phase 2 driver.
    # The Vagrantfile worker-3 trigger.after :up that previously launched
    # phase2-platform has been removed because it fired before all nodes were
    # stably Ready, causing node flapping during 08-1's kubectl operations.
    # We always run Phase 2 here — 06-phase2-start.sh and its sub-scripts are
    # idempotent, so re-running after a partial trigger-driven attempt is safe.

    check_macos_local_network_privacy

    # Ensure master-1 SSH is healthy before attempting Phase 2. VMware's key-
    # replacement race can leave a k8s-Ready node with a broken SSH channel.
    if ! master1_ssh_ok; then
      if ! recover_master1_ssh; then
        echo "ERROR: cannot reach master-1 via SSH; aborting." >&2
        exit 1
      fi
    fi

    # phase2_complete: returns 0 only when 06-phase2-start.sh wrote its success marker
    # (/var/lib/narwhal/phase2-complete: removed on entry, written after every critical script
    # passed) AND the key namespaces exist. Namespaces alone are not a completion signal: 08-x
    # create them early, so on 2026-10-16 "Phase 2 complete" printed right after
    # 14-gitops-bootstrap.sh had failed. Namespaces stay as a sanity check on the marker.
    # Namespaces: platform-system (08-1), monitoring (08-2), security-system (08-3),
    # storage (08-4), istio-system (09), iam (11), devtools (12/13).
    # Ask master-1 for the namespace list and marker ONCE, then decide locally.
    #
    # The previous version ran `vagrant ssh -c "kubectl get ns X"` per namespace and read
    # only the exit code, so an unreachable master-1 — the normal state right after the
    # VMware SSH race that killed the attempt — was reported as "namespace 'X' not found".
    # On 2026-08-04 that message named platform-system twice while the namespace demonstrably
    # existed, and it is the first thing anyone reads when diagnosing a failed Phase 2.
    # "Could not ask" and "the answer is no" now say different things.
    phase2_complete() {
      local have ns
      if ! have=$(vagrant ssh master-1 -c \
            "kubectl get ns -o name || exit 1; if [ -f ${PHASE2_MARKER} ]; then echo PHASE2_MARKER_OK; fi" 2>/dev/null); then
        echo "  Phase 2 status unknown: master-1 unreachable (SSH or kubectl failed)."
        return 1
      fi
      if ! grep -q "^PHASE2_MARKER_OK" <<<"${have}"; then
        echo "  Phase 2 incomplete: success marker ${PHASE2_MARKER} not written (a critical script failed)."
        return 1
      fi
      for ns in platform-system monitoring security-system storage istio-system iam devtools; do
        if ! grep -qx "namespace/${ns}" <<<"${have}"; then
          echo "  Phase 2 incomplete: namespace '${ns}' not found."
          return 1
        fi
      done
      return 0
    }

    # D11: Replace single-retry with a bounded retry loop to handle the VMware
    # SSH key-replacement race that SIGHUPs the Phase 2 orchestrator mid-run.
    # phase2-platform (06-phase2-start.sh and sub-scripts) is idempotent, so
    # re-running after a partial failure safely resumes from where it stalled.
    # 5, not 3. On 2026-08-04 a clean install used all three and still needed a manual
    # `vagrant provision master-1 --provision-with phase2-platform` to finish, purely
    # because the SSH drop below is unfixed and each drop costs an attempt. Raising the
    # budget is cheap and honest here: every attempt genuinely resumes now that the
    # re-install path works (verified — attempt 2 carried on past where attempt 1 died),
    # so a spent attempt is lost wall-clock, not lost work. It does NOT make the drop
    # acceptable; see the SSH note in recover_master1_ssh.
    PHASE2_MAX_ATTEMPTS="${PHASE2_MAX_ATTEMPTS:-5}"
    p2_attempt=1
    while [ "${p2_attempt}" -le "${PHASE2_MAX_ATTEMPTS}" ]; do
      say "Running Phase 2 platform provision — attempt ${p2_attempt}/${PHASE2_MAX_ATTEMPTS} (up.sh is the sole driver)..."
      check_macos_local_network_privacy

      # Ensure SSH is healthy before each attempt; SSH failure is non-fatal
      # for the loop — recover and continue unless recovery itself gives up.
      if ! master1_ssh_ok; then
        echo "Phase 2 attempt ${p2_attempt}: master-1 SSH unreachable, attempting recovery..."
        if ! recover_master1_ssh; then
          echo "WARNING: master-1 SSH recovery failed on attempt ${p2_attempt}; continuing to next attempt." >&2
          p2_attempt=$((p2_attempt + 1))
          continue
        fi
      fi

      phase2_rc=0
      vagrant provision master-1 --provision-with phase2-platform || phase2_rc=$?
      if [ "${phase2_rc}" -ne 0 ]; then
        say "Phase 2 provision failed (rc=${phase2_rc}) on attempt ${p2_attempt}/${PHASE2_MAX_ATTEMPTS}."
      fi

      # phase2_complete is the authoritative gate regardless of provision rc.
      # A non-zero rc may reflect an SSH SIGHUP mid-run while sub-scripts
      # continued; always check namespaces.
      if phase2_complete; then
        echo "Phase 2 complete (attempt ${p2_attempt})."
        exit 0
      fi

      if [ "${p2_attempt}" -lt "${PHASE2_MAX_ATTEMPTS}" ]; then
        say "Phase 2 incomplete after attempt ${p2_attempt}/${PHASE2_MAX_ATTEMPTS} — recovering SSH and retrying..."
        if ! master1_ssh_ok; then
          recover_master1_ssh || true
        fi
      fi
      p2_attempt=$((p2_attempt + 1))
    done

    # Exhausted all attempts
    echo "ERROR: Phase 2 did not complete after ${PHASE2_MAX_ATTEMPTS} attempts." >&2
    echo "       Namespaces above were still missing — a critical script likely" >&2
    echo "       failed mid-run (DNS/transient issues are the usual cause)." >&2
    echo "       Re-run: vagrant provision master-1 --provision-with phase2-platform" >&2
    echo "Phase 2 incomplete: cluster platform provision failed after ${PHASE2_MAX_ATTEMPTS} attempts." >&2
    exit 2
  fi

  if [ -n "${p1_missing}" ]; then
    say "  Phase 1 marker ${PHASE1_MARKER} missing (Phase 2 blocked) — settle ${SETTLE_DELAY}s, then retry:"
    while IFS= read -r p1_line; do say "    ${p1_line}"; done < <(phase1_missing_summary "${p1_missing}")
  else
    say "  ${ready_count}/${EXPECTED_NODES} nodes Ready — settle ${SETTLE_DELAY}s, then retry"
  fi
  sleep "${SETTLE_DELAY}"
  attempt=$((attempt + 1))
done

if [ -n "${p1_missing}" ]; then
  echo "ERROR: Phase 1 did not complete after ${MAX_ATTEMPTS} attempts; refusing to start Phase 2." >&2
  echo "       Missing Phase 1 marker ${PHASE1_MARKER}:" >&2
  while IFS= read -r p1_line; do echo "         ${p1_line}" >&2; done < <(phase1_missing_summary "${p1_missing}")
  echo "       For absent nodes run: vagrant provision <vm> and read the first error." >&2
  vagrant status >&2 || true
  exit 1
fi
echo "ERROR: cluster did not reach ${EXPECTED_NODES} Ready nodes after ${MAX_ATTEMPTS} attempts." >&2
vagrant status >&2 || true
vagrant ssh master-1 -c "kubectl get nodes" >&2 || true
exit 1
