#!/usr/bin/env python3
"""R511 (D-INIT-TAINT-RERUN, #1167): a rerun of 02-init-cluster.sh on a finished HA cluster keeps the taints.

Usage: check-init-taint-rerun.py [--mutation-verify]
Runs the script's init guard and taint block offline, with stubs, against a temporary state directory.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INIT = "scripts/cluster/02-init-cluster.sh"
CNI = "scripts/cluster/03-cni-install.sh"
REG = "scripts/test/regression-check-kakao.sh"
UNTAINT = "taint nodes --all node-role.kubernetes.io/control-plane-"
STATE = "/var/lib/narwhal/kubelet-serving-tls"
STUBS = r'''
kubectl() { echo "KUBECTL $*"; }
sudo() { :; }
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


def check(t):
    errors = []
    code = blocks(t[INIT])
    for name, initialized, state_file, topology, provider, expected in STATES:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            admin = Path(tmp) / "admin.conf"
            if initialized:
                admin.touch()
            if state_file:
                state.mkdir()
                (state / state_file).touch()
            script = code.replace("/etc/kubernetes/admin.conf", str(admin)).replace(STATE, str(state))
            script = script.replace("/tmp/", tmp + "/")
            env = dict(os.environ, NARWHAL_TOPOLOGY=topology, PROVIDER=provider,
                       VIP_ADDRESS="192.0.2.1", VIP_INTERFACE="test0")
            proc = subprocess.run(["bash", "-c", "set -euo pipefail\n" + STUBS + script],
                                  env=env, capture_output=True, text=True, timeout=30)
            if proc.returncode != 0:
                errors.append(f"{name}: exit {proc.returncode}: {proc.stderr.strip()}")
                continue
            removed = f"KUBECTL {UNTAINT}" in proc.stdout.splitlines()
            if removed != expected:
                errors.append(f"{name}: taint removed={removed}, expected {expected}")
    # The rule holds only while 03 retires the file before it publishes the join files.
    rename = 'mv "${serving_state}/bootstrap-pending" "${serving_state}/join-pending"'
    publish = 'mv "${join_file}.pending" "${join_file}"'
    cni = t[CNI]
    if rename not in cni or publish not in cni or cni.index(rename) > cni.index(publish):
        errors.append(f"{CNI} must rename bootstrap-pending before it publishes the join files")
    if "check R511 " not in t[REG] or "check-init-taint-rerun.py --mutation-verify" not in t[REG]:
        errors.append(f"{REG} must register R511 with check-init-taint-rerun.py --mutation-verify")
    return errors


MUTATIONS = [
    ("unconditional removal", INIT, '= "single" ] || [[ -f ' + STATE + '/bootstrap-pending ]]; then\n  echo "Removing',
     '!= "none" ]; then\n  echo "Removing'),
    ("never removes", INIT, "kubectl " + UNTAINT + " 2>/dev/null", "true"),
    ("single not kept schedulable", INIT, '"single" ] || [[ -f ' + STATE, '"never" ] || [[ -f ' + STATE),
    ("join-pending counts as bootstrap", INIT, STATE + "/bootstrap-pending ]]; then",
     STATE + "/bootstrap-pending || -f " + STATE + "/join-pending ]]; then"),
    ("bootstrap file ignored in HA", INIT, STATE + "/bootstrap-pending ]]; then",
     "/nonexistent ]]; then"),
    ("init stops recording the bootstrap", INIT, "  touch " + STATE + "/bootstrap-pending\n", ""),
    ("03 keeps bootstrap-pending", CNI, 'mv "${serving_state}/bootstrap-pending" "${serving_state}/join-pending"', ":"),
]


def main():
    t = {p: (ROOT / p).read_text() for p in (INIT, CNI, REG)}
    errors = check(t)
    if errors:
        print("\n".join(f"FAIL: {e}" for e in errors))
        return 1
    caught = 0
    if "--mutation-verify" in sys.argv:
        for name, path, old, new in MUTATIONS:
            if old not in t[path]:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            if not check(dict(t, **{path: t[path].replace(old, new, 1)})):
                print(f"FAIL: mutation survived: {name}")
                return 1
            caught += 1
    print(f"OK: {len(STATES)} rerun states; {caught} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
