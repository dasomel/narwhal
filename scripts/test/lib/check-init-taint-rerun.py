#!/usr/bin/env python3
"""R511 (D-INIT-TAINT-RERUN, #1167): a rerun of 02-init-cluster.sh on a finished HA cluster keeps the taints.

Usage: check-init-taint-rerun.py [--mutation-verify]
Runs the script's init guard and taint block offline, with stubs, against a temporary state directory.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
INIT = "scripts/cluster/02-init-cluster.sh"
CNI = "scripts/cluster/03-cni-install.sh"
REG = "scripts/test/regression-check-kakao.sh"
UNTAINT = "taint nodes --all node-role.kubernetes.io/control-plane-"
STATE = "/var/lib/narwhal/kubelet-serving-tls"
# Every script that runs on a node between `kubeadm init` and Phase 2.
PHASE1 = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "scripts/cluster").glob("0[2-5]-*.sh"))
# A `kubectl taint` call with a removal argument (any key, any effect), or a node patch that writes taints.
REMOVAL = re.compile(r'''\btaint(?=\s+(?:-|nodes?\b|no\b))[^;|&]*?[^\s;|&]-["']?(?=\s|$|[;|&)])|\bpatch\s+(?:nodes?|no)\b.*taints''')
STUBS = r'''
kubectl() { echo "KUBECTL $*"; }
sudo() {
  [[ "${1:-} ${2:-}" == "kubeadm init" ]] || return 0
  if [[ -f "${PENDING}" ]]; then echo yes; else echo no; fi >"${PENDING_AT_INIT}"
}
yq() { :; }
ip() { :; }
'''
# name, admin.conf present, state file, topology, provider, untaint expected
STATES = [
    ("fresh HA init", False, None, "ha", "vagrant", True),
    ("fresh Kakao HA init", False, None, "ha", "kakao", True),
    ("HA rerun, Phase 1 stopped before the CNI finished", True, "bootstrap-pending", "ha", "vagrant", True),
    ("HA rerun, CNI done, join files not published", True, "join-pending", "ha", "vagrant", False),
    ("finished HA, or Phase 2 failed half way", True, None, "ha", "vagrant", False),
    ("finished Kakao HA", True, None, "ha", "kakao", False),
    ("fresh single init", False, None, "single", "vagrant", True),
    ("finished single", True, None, "single", "vagrant", True),
]


def blocks(src):
    guard = src[src.index("if [[ -f /etc/kubernetes/admin.conf ]]"):src.index("# Bound the apiserver's heap")]
    taint = src[src.index("# Remove control-plane NoSchedule taint"):src.index("# D-SINGLE-LB-ANNOUNCE:")]
    return guard + taint


def untaints(t):
    found = []
    for path in PHASE1:
        code = re.sub(r"(?m)^\s*#.*$", "", t[path]).replace("\\\n", " ")
        found += [path for line in code.splitlines() for _ in REMOVAL.finditer(line)]
    return found


def check(t):
    errors = []
    code = blocks(t[INIT])
    for name, initialized, state_file, topology, provider, expected in STATES:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            admin = Path(tmp) / "admin.conf"
            at_init = Path(tmp) / "pending-at-init"
            if initialized:
                admin.touch()
            if state_file:
                state.mkdir()
                (state / state_file).touch()
            # One pass: an inserted path is never rewritten (on Linux the temporary directory is under /tmp).
            paths = {"/etc/kubernetes/admin.conf": str(admin), STATE: str(state), "/tmp/": tmp + "/"}
            script = re.sub("|".join(map(re.escape, paths)), lambda m: paths[m.group(0)], code)
            env = dict(os.environ, NARWHAL_TOPOLOGY=topology, PROVIDER=provider,
                       VIP_ADDRESS="192.0.2.1", VIP_INTERFACE="test0",
                       PENDING=str(state / "bootstrap-pending"), PENDING_AT_INIT=str(at_init))
            proc = subprocess.run(["bash", "-c", "set -euo pipefail\n" + STUBS + script],
                                  env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
            if proc.returncode != 0:
                errors.append(f"{name}: exit {proc.returncode}: {proc.stderr.strip()}")
                continue
            if ("Cluster already initialized" in proc.stdout) != initialized:
                errors.append(f"{name}: the init guard did not see admin.conf as this state sets it")
            if not initialized and (not at_init.exists() or at_init.read_text().strip() != "yes"):
                errors.append(f"{name}: bootstrap-pending was not there when kubeadm init started")
            removed = f"KUBECTL {UNTAINT}" in proc.stdout.splitlines()
            if removed != expected:
                errors.append(f"{name}: taint removed={removed}, expected {expected}")
    if f"\n  touch {STATE}/bootstrap-pending\n" not in t[INIT]:
        errors.append(f"{INIT} must write bootstrap-pending unconditionally in the init branch")
    if untaints(t) != [INIT]:
        errors.append(f"exactly one untaint command is allowed in scripts 02 to 05, in {INIT}; found {untaints(t)}")
    # The rule holds only while 03 retires the file before it publishes the join files.
    rename = 'mv "${serving_state}/bootstrap-pending" "${serving_state}/join-pending"'
    publish = 'mv "${join_file}.pending" "${join_file}"'
    cni = t[CNI]
    if rename not in cni or publish not in cni or cni.index(rename) > cni.index(publish):
        errors.append(f"{CNI} must rename bootstrap-pending before it publishes the join files")
    if "check R511 " not in t[REG] or "check-init-taint-rerun.py --mutation-verify" not in t[REG]:
        errors.append(f"{REG} must register R511 with check-init-taint-rerun.py --mutation-verify")
    return errors


TOUCH = "  touch " + STATE + "/bootstrap-pending\n"
INIT_END = "      -e 's/(Using certificate key:)[[:space:]]*[^[:space:]]+/\\1 <redacted>/'\n"
END_03 = 'echo "=== CNI Plugin Installation Done ==="'
END_04 = "kubectl wait --for=condition=Ready pod --all -n kube-system"
# name, file, old, new, text the failure must contain (so that a mutation is not "caught" by an unrelated error)
MUTATIONS = [
    ("unconditional removal", INIT, '= "single" ] || [[ -f ' + STATE + '/bootstrap-pending ]]; then\n  echo "Removing',
     '!= "none" ]; then\n  echo "Removing', "finished HA, or Phase 2 failed half way: taint removed=True"),
    ("never removes", INIT, "  kubectl " + UNTAINT + " 2>/dev/null", "  true", "fresh HA init: taint removed=False"),
    ("single not kept schedulable", INIT, '"single" ] || [[ -f ' + STATE, '"never" ] || [[ -f ' + STATE,
     "finished single: taint removed=False"),
    ("join-pending counts as bootstrap", INIT, STATE + "/bootstrap-pending ]]; then",
     STATE + "/bootstrap-pending || -f " + STATE + "/join-pending ]]; then",
     "join files not published: taint removed=True"),
    ("bootstrap file ignored in HA", INIT, STATE + "/bootstrap-pending ]]; then", "/nonexistent ]]; then",
     "Phase 1 stopped before the CNI finished: taint removed=False"),
    ("init stops recording the bootstrap", INIT, TOUCH, "", "fresh HA init: bootstrap-pending was not there"),
    ("bootstrap recorded after kubeadm init", INIT, (TOUCH, INIT_END), ("", INIT_END + TOUCH),
     "fresh HA init: bootstrap-pending was not there"),
    ("bootstrap recorded on Vagrant only", INIT, TOUCH, '  [[ "${PROVIDER}" == kakao ]] || ' + TOUCH.lstrip(),
     "fresh Kakao HA init: bootstrap-pending was not there"),
    ("03 keeps bootstrap-pending", CNI, 'mv "${serving_state}/bootstrap-pending" "${serving_state}/join-pending"', ":",
     "must rename bootstrap-pending"),
    ("second untaint at the end of 03", CNI, END_03,
     "kubectl taint nodes --all node-role.kubernetes.io/control-plane:NoSchedule-\n" + END_03, "exactly one untaint"),
    ("second untaint in 04, quoted, per node", "scripts/cluster/04-addons.sh", END_04,
     'kubectl --kubeconfig "${KUBECONFIG}" taint node "${node}" \\\n  "node-role.kubernetes.io/control-plane-"\n' + END_04,
     "exactly one untaint"),
    ("taints patched away in 05", "scripts/cluster/05-nfs-quota-agent.sh", "#!/bin/bash\n",
     "#!/bin/bash\nkubectl patch node \"$(hostname)\" -p '{\"spec\":{\"taints\":null}}'\n", "exactly one untaint"),
]


def mutate(t, path, old, new):
    """Apply one replacement, or a tuple of them; None when an anchor is missing."""
    text = t[path]
    for o, n in zip(old, new) if isinstance(old, tuple) else [(old, new)]:
        if o not in text:
            return None
        text = text.replace(o, n, 1)
    return dict(t, **{path: text})


def main():
    t = {p: (ROOT / p).read_text() for p in {*PHASE1, INIT, CNI, REG}}
    errors = check(t)
    if errors:
        print("\n".join(f"FAIL: {e}" for e in errors))
        return 1
    caught = 0
    if "--mutation-verify" in sys.argv:
        for name, path, old, new, reason in MUTATIONS:
            mutated = mutate(t, path, old, new)
            if mutated is None:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            found = check(mutated)
            if not any(reason in e for e in found):
                print(f"FAIL: mutation survived: {name} (expected '{reason}', got {found})")
                return 1
            caught += 1
    print(f"OK: {len(STATES)} rerun states; {caught} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
