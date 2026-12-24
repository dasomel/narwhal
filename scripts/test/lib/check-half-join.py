#!/usr/bin/env python3
"""R513 (D-HALF-JOIN, #1172): a control plane that joined only half way is not reported as joined.

Usage: check-half-join.py [--mutation-verify]
Runs the whole of 02-join-control-plane.sh in a temporary root, with stub commands on PATH.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
JOIN = "scripts/cluster/02-join-control-plane.sh"
REG = "scripts/test/regression-check-kakao.sh"
KUBELET = "etc/kubernetes/kubelet.conf"
VIPFILE = "etc/kubernetes/manifests/kube-vip.yaml"
KUBECONFIG = "home/vagrant/.kube/config"
JOINFILE = "tmp/join-control-plane.sh"
# A line every version of the script can use: executed as is, or parsed into a JoinConfiguration.
JOINLINE = ("kubeadm join 192.0.2.1:6443 --token abcdef.0123456789abcdef --discovery-token-ca-cert-hash sha256:"
            + "0" * 64 + " --control-plane --certificate-key " + "0" * 64 + " --ignore-preflight-errors=all\n")
# KUBEADM=ok: a full join. half: fails after kubelet.conf (etcd-join, mark-control-plane). early: fails before it.
STUBS = {
    "kubeadm": '''echo join >>"$FAKE/kubeadm.calls"
[ "$KUBEADM" = early ] && exit 1
touch "$FAKE/etc/kubernetes/kubelet.conf" "$FAKE/etc/kubernetes/admin.conf"
[ "$KUBEADM" = ok ]''',
    "sudo": '''if [ "$1" = install ]; then
  shift; args=()
  while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
  exec install "${args[@]}"
fi
exec "$@"''',
    "sshpass": '''for last; do :; done
case "$*" in
  *" scp "*|*"scp -o"*) cat "$FAKE/master1/$(basename "$last")" >"$last" ;;
  *) echo ClusterConfiguration ;;
esac''',
    "sed": '[ "$1" = -i ] && exit 0\nexec /usr/bin/sed "$@"',
    "kubectl": '[ "$API" = up ]',
    "yq": "echo key",
    "chown": "exit 0",
    "sleep": "exit 0",
}


def make_root(fake, source):
    for d in ("bin", "tmp", "master1", "root", "etc/kubernetes/manifests", "home/vagrant/scripts/cluster",
              "home/vagrant/scripts/common", "var/log"):
        (fake / d).mkdir(parents=True, exist_ok=True)
    for name, body in STUBS.items():
        (fake / "bin" / name).write_text("#!/bin/bash\n" + body + "\n")
        (fake / "bin" / name).chmod(0o755)
    common = fake / "home/vagrant/scripts/common"
    for lib in (ROOT / "scripts/common").glob("lib*.sh"):
        shutil.copy(lib, common / lib.name)
    (common / "lib-harbor-ca.sh").write_text("sync_harbor_containerd_ca() { :; }\n")
    (common / "lib-kubelet-kernel-defaults.sh").write_text("ensure_kubelet_kernel_defaults() { :; }\n")
    shutil.copytree(ROOT / "scripts/ops/lib/kubeadm-patches", fake / "home/vagrant/scripts/ops/lib/kubeadm-patches")
    patch = fake / "home/vagrant/scripts/cluster/patch-apiserver-memory.sh"
    patch.write_text('#!/bin/bash\n[ "$PATCH" = ok ]\n')
    patch.chmod(0o755)
    (fake / "home/vagrant/scripts/cluster/harden-node-files.sh").write_text(":\n")
    (fake / "etc/kube-vip-bootstrap.env").write_text("KUBE_VIP_IMAGE=example/kube-vip:test\nVIP_INTERFACE=test0\n")
    for d in ("master1", "tmp"):  # master1: fetched by scp (Vagrant). tmp: staged by the operator (Kakao).
        (fake / d / "join-control-plane.sh").write_text(JOINLINE)
        (fake / d / "encryption-config.yaml").write_text("fake\n")
        (fake / d / "admission-config.yaml").write_text("fake\n")
    # One pass, so that an inserted path is never rewritten (on Linux the temporary directory is under /tmp).
    paths = re.compile(r"(?<![\w.}])/(etc|home/vagrant|tmp|root|var/log)\b")
    (fake / "join.sh").write_text(paths.sub(lambda m: f"{fake}/{m.group(1)}", source))


class Node:
    def __init__(self, fake, provider):
        self.fake, self.provider = fake, provider

    def run(self, kubeadm="ok", patch="ok", api="up"):
        fake = self.fake
        if self.provider == "kakao":
            (fake / JOINFILE).write_text(JOINLINE)
        env = dict(os.environ, PATH=f"{fake}/bin:{os.environ['PATH']}", FAKE=str(fake), PROVIDER=self.provider,
                   KUBEADM=kubeadm, PATCH=patch, API=api, NODE_IP="192.0.2.12", STAGE_DIR=f"{fake}/home/vagrant",
                   CNI_CONF_DIR=f"{fake}/cni", CNI_WAIT_TIMEOUT="0", TMPDIR=str(fake / "tmp"))
        return subprocess.run(["bash", str(fake / "join.sh")], env=env, capture_output=True, text=True,
                              timeout=HANG_TIMEOUT)

    def has(self, rel):
        return (self.fake / rel).exists()

    def calls(self):
        log = self.fake / "kubeadm.calls"
        return len(log.read_text().split()) if log.exists() else 0

    def put(self, *rels):
        for rel in rels:
            (self.fake / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.fake / rel).write_text("x\n")

    def drop(self, *rels):
        for rel in rels:
            (self.fake / rel).unlink(missing_ok=True)


def proof_of(n):
    return KUBECONFIG if n.provider == "kakao" else VIPFILE


def joined(n, p, what):
    """A rerun of a joined node: rc 0, no second kubeadm join."""
    before = n.calls()
    r = p
    if r.returncode != 0 or "already joined" not in r.stdout or n.calls() != before:
        yield f"{what}: rc={r.returncode}, kubeadm calls {before}->{n.calls()}, want a skip: {r.stderr.strip()[-300:]}"


def refused(n, what, **run):
    """A rerun of a half-joined node: an error with the next step, nothing run or removed."""
    before = n.calls()
    if n.provider == "vagrant":
        n.put(JOINFILE)  # what the failed run left
    r = n.run(**run)
    if r.returncode == 0:
        yield f"{what}: half-joined node accepted (rc=0)"
        return
    if "half way" not in r.stderr or "section 6" not in r.stderr:
        yield f"{what}: no next step in the error: {r.stderr.strip()[-300:]}"
    if n.calls() != before:
        yield f"{what}: kubeadm ran on a half-joined node"
    if not n.has(JOINFILE):
        yield f"{what}: the node's join file was removed"


def fresh_then_rerun(n):
    r = n.run()
    if r.returncode != 0 or n.calls() != 1 or not n.has(proof_of(n)):
        yield f"fresh join: rc={r.returncode}, calls={n.calls()}: {r.stderr.strip()[-300:]}"
        return
    yield from joined(n, n.run(), "finished")
    yield from joined(n, n.run(api="down"), "finished, API away")


def half_at_kubeadm(n):
    if n.run(kubeadm="half").returncode == 0:
        yield "failed join: rc=0"
    yield from refused(n, "half way at kubeadm (etcd-join, mark-control-plane)")
    yield from refused(n, "half way, API away", api="down")
    # the runbook recovery: kubeadm reset, then join again
    n.drop(KUBELET, "etc/kubernetes/admin.conf")
    r = n.run()
    if r.returncode != 0 or not n.has(proof_of(n)):
        yield f"rejoin after reset: rc={r.returncode}: {r.stderr.strip()[-300:]}"


def failed_before_kubelet_conf(n):
    if n.run(kubeadm="early").returncode == 0:
        yield "early failure: rc=0"
    r = n.run()
    if r.returncode != 0 or n.calls() != 2:
        yield f"early failure: the rerun did not join again (rc={r.returncode}, calls={n.calls()})"


def later_step_failed(n):
    if n.run(patch="fail").returncode == 0:
        yield "failed API server patch: rc=0"
    yield from refused(n, "half way after kubeadm (API server patch failed)")


def reset_keeps_old_proof(n):
    """kubeadm reset leaves the vagrant kubeconfig; a hand-removed kubelet.conf leaves both files."""
    n.put(proof_of(n))
    n.run(kubeadm="half")
    yield from refused(n, "half way with a proof file from an earlier join")


def legacy_finished(n):
    n.put(KUBELET, proof_of(n))
    yield from joined(n, n.run(api="down"), "joined by an older version")


def legacy_half(n):
    n.put(KUBELET)
    yield from refused(n, "half joined by an older version")


STATES = [fresh_then_rerun, half_at_kubeadm, failed_before_kubelet_conf, later_step_failed, reset_keeps_old_proof,
          legacy_finished, legacy_half]


def check(t, first_only=None):
    errors = []
    for provider in ("vagrant", "kakao"):
        for state in STATES:
            with tempfile.TemporaryDirectory() as tmp:
                make_root(Path(tmp), t[JOIN])
                errors += [f"{provider}: {e}" for e in state(Node(Path(tmp), provider))]
            if first_only and any(first_only in e for e in errors):
                return errors
    if "check R513 " not in t[REG] or "check-half-join.py --mutation-verify" not in t[REG]:
        errors.append(f"{REG} must register R513 with check-half-join.py --mutation-verify")
    return errors


COND = 'if [[ -f /etc/kubernetes/kubelet.conf && ! -f "${JOIN_PROOF}" ]]; then'
DROP = "sudo rm -f /etc/kubernetes/manifests/kube-vip.yaml /home/vagrant/.kube/config\n"
# name, old, new, text the failure must contain
MUTATIONS = [
    ("kubelet.conf alone is proof again", COND, "if false; then", "vagrant: half way at kubeadm (etcd-join, mark-control-plane): half-joined node accepted"),
    ("half join reported as success", "join again).\" >&2\n  exit 1", "join again).\" >&2\n  exit 0", "half-joined node accepted"),
    ("error deletes the join file", "  echo \"ERROR: this node joined only half way", "  sudo rm -f /tmp/join-control-plane.sh\n  echo \"ERROR: this node joined only half way",
     "the node's join file was removed"),
    ("old proof survives a new join", DROP, "", "kakao: half way with a proof file from an earlier join: half-joined node accepted"),
    ("Kakao asks for a kube-vip manifest", "  JOIN_PROOF=/home/vagrant/.kube/config\n", "  JOIN_PROOF=/etc/kubernetes/manifests/kube-vip.yaml\n",
     "kakao: finished: rc=1"),
    ("Vagrant trusts the kubeconfig", "  JOIN_PROOF=/etc/kubernetes/manifests/kube-vip.yaml\n", "  JOIN_PROOF=/nonexistent\n",
     "vagrant: finished: rc=1"),
    ("next step dropped", "operations.md section 6, half-joined control plane", "operations.md", "no next step in the error"),
    ("a node without kubelet.conf is refused", COND, 'if [[ ! -f "${JOIN_PROOF}" ]]; then', "vagrant: fresh join: rc=1"),
]


def main():
    t = {p: (ROOT / p).read_text() for p in (JOIN, REG)}
    errors = check(t)
    if errors:
        print("\n".join(f"FAIL: {e}" for e in errors))
        return 1
    caught = 0
    if "--mutation-verify" in sys.argv:
        for name, old, new, reason in MUTATIONS:
            if old not in t[JOIN]:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            found = check(dict(t, **{JOIN: t[JOIN].replace(old, new, 1)}), first_only=reason)
            if not any(reason in e for e in found):
                print(f"FAIL: mutation survived: {name} (expected '{reason}', got {found})")
                return 1
            caught += 1
    print(f"OK: {len(STATES)} join states for Vagrant and Kakao; {caught} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
