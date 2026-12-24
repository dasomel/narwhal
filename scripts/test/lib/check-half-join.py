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
MARK = "etc/kubernetes/pki/narwhal-kubeadm-join-done"
BOOTENV = "etc/kube-vip-bootstrap.env"
# A line every version of the script can use: executed as is, or parsed into a JoinConfiguration.
JOINLINE = ("kubeadm join 192.0.2.1:6443 --token abcdef.0123456789abcdef --discovery-token-ca-cert-hash sha256:"
            + "0" * 64 + " --control-plane --certificate-key " + "0" * 64 + " --ignore-preflight-errors=all\n")
# KUBEADM=ok: a full join. half: fails after kubelet.conf (etcd-join, mark-control-plane). early: fails before it.
STUBS = {
    "kubeadm": '''echo join >>"$FAKE/kubeadm.calls"
[ "$KUBEADM" = early ] && exit 1
echo conf | tee "$FAKE/etc/kubernetes/kubelet.conf" >"$FAKE/etc/kubernetes/admin.conf"
[ "$KUBEADM" = ok ]''',
    "sudo": '''if [ "$1" = install ]; then
  shift; args=()
  while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
  exec install "${args[@]}"
fi
exec "$@"''',
    "sshpass": '''[ "$MASTER1" = down ] && exit 1
for last; do :; done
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
    for d in ("bin", "tmp", "master1", "root", "etc/kubernetes/manifests", "etc/kubernetes/pki", "home/vagrant/scripts/cluster",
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
        self.fake, self.provider = fake, provider  # provider None: PROVIDER unset, as Vagrant runs it

    def run(self, kubeadm="ok", patch="ok", api="up", master1="up"):
        fake = self.fake
        if self.provider == "kakao" and master1 == "up":  # the operator stages the join file
            (fake / JOINFILE).write_text(JOINLINE)
        env = dict(os.environ, PATH=f"{fake}/bin:{os.environ['PATH']}", FAKE=str(fake),
                   KUBEADM=kubeadm, PATCH=patch, API=api, MASTER1=master1, NODE_IP="192.0.2.12",
                   STAGE_DIR=f"{fake}/home/vagrant", CNI_CONF_DIR=f"{fake}/cni", CNI_WAIT_TIMEOUT="0",
                   TMPDIR=str(fake / "tmp"))
        env.pop("PROVIDER", None)
        if self.provider:
            env["PROVIDER"] = self.provider
        return subprocess.run(["bash", str(fake / "join.sh")], env=env, capture_output=True, text=True,
                              timeout=HANG_TIMEOUT)

    def has(self, rel):
        return (self.fake / rel).exists()

    def calls(self):
        log = self.fake / "kubeadm.calls"
        return len(log.read_text().split()) if log.exists() else 0

    def put(self, *rels, text="x\n"):
        for rel in rels:
            (self.fake / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.fake / rel).write_text(text)

    def drop(self, *rels):
        for rel in rels:
            (self.fake / rel).unlink(missing_ok=True)

    def reset(self):
        """What `kubeadm reset` removes here: the kubeconfigs in /etc/kubernetes, manifests/ and pki/."""
        self.drop(KUBELET, "etc/kubernetes/admin.conf", VIPFILE, MARK)

    def tree(self):
        return {str(p.relative_to(self.fake)): (p.stat().st_mode, p.read_bytes()) for p in self.fake.rglob("*")
                if p.is_file() and p.relative_to(self.fake).parts[0] not in ("bin", "join.sh")}


def proof_of(n):
    return KUBECONFIG if n.provider == "kakao" else VIPFILE


def err(r):
    return r.stderr.strip()[-300:]


def joined(n, what, **run):
    """A rerun of a joined node: rc 0, no second kubeadm join."""
    before = n.calls()
    r = n.run(**run)
    if r.returncode != 0 or "already joined" not in r.stdout or n.calls() != before:
        yield f"{what}: rc={r.returncode}, kubeadm calls {before}->{n.calls()}, want a skip: {err(r)}"


def refused(n, what, **run):
    """A rerun of a half-joined node: an error with the next step, no file changed."""
    n.put(JOINFILE, text=JOINLINE)  # what the failed run left
    before = n.tree()
    r = n.run(**run)
    if r.returncode == 0:
        yield f"{what}: half-joined node accepted (rc=0)"
        return
    if "half way" not in r.stderr or "section 6" not in r.stderr:
        yield f"{what}: no next step in the error: {err(r)}"
    after = n.tree()
    if after != before:
        yield f"{what}: files changed: {sorted(k for k in {*before, *after} if before.get(k) != after.get(k))}"


def resumed(n, what):
    """kubeadm join succeeded and a later step did not: the rerun finishes it, without kubeadm or master-1."""
    before = n.calls()
    r = n.run(master1="down")
    if r.returncode != 0 or n.calls() != before or not n.has(proof_of(n)) or n.has(JOINFILE):
        yield f"{what}: the later steps did not finish (rc={r.returncode}, calls {before}->{n.calls()}): {err(r)}"
        return
    yield from joined(n, f"{what}, then")


def fresh_then_rerun(n):
    r = n.run()
    if r.returncode != 0 or n.calls() != 1 or not n.has(proof_of(n)) or not n.has(MARK):
        yield f"fresh join: rc={r.returncode}, calls={n.calls()}: {err(r)}"
        return
    yield from joined(n, "finished")
    yield from joined(n, "finished, API away", api="down")


def half_at_kubeadm(n):
    if n.run(kubeadm="half").returncode == 0:
        yield "failed join: rc=0"
    yield from refused(n, "half way at kubeadm (etcd-join, mark-control-plane)")
    yield from refused(n, "half way, API away", api="down")
    n.reset()  # the runbook recovery
    r = n.run()
    if r.returncode != 0 or not n.has(proof_of(n)):
        yield f"rejoin after reset: rc={r.returncode}: {err(r)}"


def failed_before_kubelet_conf(n):
    if n.run(kubeadm="early").returncode == 0:
        yield "early failure: rc=0"
    r = n.run()
    if r.returncode != 0 or n.calls() != 2:
        yield f"early failure: the rerun did not join again (rc={r.returncode}, calls={n.calls()})"


def later_step_failed(n):
    if n.run(patch="fail").returncode == 0:
        yield "failed API server patch: rc=0"
    if n.run(patch="fail").returncode == 0:
        yield "API server patch still failing: rc=0"
    yield from resumed(n, "API server patch failed")


def kube_vip_step_failed(n):
    if n.provider == "kakao":
        return
    env = (n.fake / BOOTENV).read_text()
    n.drop(BOOTENV)
    if n.run().returncode == 0:
        yield "kube-vip step failed: rc=0"
    n.put(BOOTENV, text=env)
    yield from resumed(n, "kube-vip step failed")


def reset_then_half(n):
    """kubeadm reset leaves the vagrant kubeconfig behind."""
    n.run()
    n.reset()
    n.run(kubeadm="half")
    yield from refused(n, "half way after a reset of a finished node")


def only_kubelet_conf_removed_then_half(n):
    n.run()
    n.drop(KUBELET)
    n.run(kubeadm="half")
    yield from refused(n, "half way with records of an earlier join")


def lost_kubelet_conf_master1_away(n):
    n.run()
    n.drop(KUBELET, JOINFILE, "tmp/encryption-config.yaml", "tmp/admission-config.yaml")
    before = n.tree()
    if n.run(master1="down").returncode == 0:
        yield "no join command: rc=0"
    lost = [k for k in (VIPFILE, KUBECONFIG, MARK) if k in before and before[k] != n.tree().get(k)]
    if lost:
        yield f"a run that never reached kubeadm join removed {lost}"


def legacy_finished(n):
    n.put(KUBELET, "etc/kubernetes/admin.conf", proof_of(n))
    yield from joined(n, "joined by an older version", api="down")


def legacy_half(n):
    n.put(KUBELET, "etc/kubernetes/admin.conf")
    yield from refused(n, "half joined by an older version")
    n.put(proof_of(n), text="")
    yield from refused(n, "half joined, empty proof file")
    n.put(MARK)  # the runbook: the join itself is verified finished
    yield from resumed(n, "mark set by hand")


STATES = [fresh_then_rerun, half_at_kubeadm, failed_before_kubelet_conf, later_step_failed, kube_vip_step_failed,
          reset_then_half, only_kubelet_conf_removed_then_half, lost_kubelet_conf_master1_away, legacy_finished,
          legacy_half]


def check(t, first_only=None):
    errors = []
    for provider in (None, "vagrant", "kakao"):
        for state in STATES:
            with tempfile.TemporaryDirectory() as tmp:
                make_root(Path(tmp), t[JOIN])
                errors += [f"{provider or 'unset'}: {e}" for e in state(Node(Path(tmp), provider))]
            if first_only and any(first_only in e for e in errors):
                return errors
    if "check R513 " not in t[REG] or "check-half-join.py --mutation-verify" not in t[REG]:
        errors.append(f"{REG} must register R513 with check-half-join.py --mutation-verify")
    return errors


COND = 'if [[ -f /etc/kubernetes/kubelet.conf && ! -s "${JOIN_PROOF}" ]]; then'
NEEDMARK = 'if [[ ! -f "${JOINED_MARK}" ]]; then'
DROP = ("  sudo rm -f /etc/kubernetes/manifests/kube-vip.yaml /home/vagrant/.kube/config \\\n"
        "    /etc/kubernetes/pki/narwhal-kubeadm-join-done\n")
CALL = '  kubeadm_join_from_command /tmp/join-control-plane.sh "" "${LOCAL_IP}" /etc/kubernetes/patches\n'
TOUCH = "  sudo touch /etc/kubernetes/pki/narwhal-kubeadm-join-done\n"
FETCH = 'if [[ "${resume_join}" != true ]]; then # D-HALF-JOIN'
# name, old (or a tuple), new, text the failure must contain
MUTATIONS = [
    ("kubelet.conf alone is proof again", COND, "if false; then",
     "unset: half way at kubeadm (etcd-join, mark-control-plane): half-joined node accepted"),
    ("half join reported as success", "reset this node last).\" >&2\n    exit 1", "reset this node last).\" >&2\n    exit 0",
     "half-joined node accepted"),
    ("error changes a file", NEEDMARK + "\n", NEEDMARK + "\n    sudo rm -f /tmp/join-control-plane.sh\n", "files changed"),
    ("a finished kubeadm join is refused", NEEDMARK, "if true; then",
     "API server patch failed: the later steps did not finish"),
    ("no mark needed to resume", NEEDMARK, "if false; then", "half way, API away: half-joined node accepted"),
    ("mark written before the join", CALL + TOUCH, TOUCH + CALL, "half-joined node accepted"),
    ("old records survive a new join", DROP, "",
     "kakao: half way after a reset of a finished node: half-joined node accepted"),
    ("old mark survives a new join", " \\\n    /etc/kubernetes/pki/narwhal-kubeadm-join-done", "",
     "half way with records of an earlier join: half-joined node accepted"),
    ("records removed before the fetch", (DROP, FETCH), ("", DROP + FETCH), "never reached kubeadm join removed"),
    ("a resume joins again", 'if [[ "${resume_join:-false}" != true ]]; then\n  # D-HALF-JOIN', "if true; then\n  # D-HALF-JOIN",
     "the later steps did not finish"),
    ("a resume needs master-1", FETCH, "if true; then #", "the later steps did not finish"),
    ("Kakao asks for a kube-vip manifest", "  JOIN_PROOF=/home/vagrant/.kube/config\n",
     "  JOIN_PROOF=/etc/kubernetes/manifests/kube-vip.yaml\n", "kakao: finished: rc=0"),
    ("Vagrant has no proof", "  JOIN_PROOF=/etc/kubernetes/manifests/kube-vip.yaml\n", "  JOIN_PROOF=/nonexistent\n",
     "unset: joined by an older version"),
    ("unset PROVIDER taken as Kakao", '"${PROVIDER:-vagrant}" = "kakao" ]; then\n  JOIN_PROOF', '"${PROVIDER:-kakao}" = "kakao" ]; then\n  JOIN_PROOF',
     "unset: joined by an older version"),
    ("an empty proof file counts", '! -s "${JOIN_PROOF}"', '! -f "${JOIN_PROOF}"', "half joined, empty proof file: half-joined node accepted"),
    ("next step dropped", "operations.md section 6 (check etcd", "operations.md (check etcd", "no next step in the error"),
    ("a node without kubelet.conf is refused", COND, 'if [[ ! -s "${JOIN_PROOF}" ]]; then', "unset: fresh join: rc=1"),
]


def mutate(text, old, new):
    for o, n in zip(old, new) if isinstance(old, tuple) else [(old, new)]:
        if o not in text:
            return None
        text = text.replace(o, n, 1)
    return text


def main():
    t = {p: (ROOT / p).read_text() for p in (JOIN, REG)}
    errors = check(t)
    if errors:
        print("\n".join(f"FAIL: {e}" for e in errors))
        return 1
    caught = 0
    if "--mutation-verify" in sys.argv:
        for name, old, new, reason in MUTATIONS:
            mutated = mutate(t[JOIN], old, new)
            if mutated is None:
                print(f"FAIL: mutation anchor missing: {name}")
                return 1
            found = check(dict(t, **{JOIN: mutated}), first_only=reason)
            if not any(reason in e for e in found):
                print(f"FAIL: mutation survived: {name} (expected '{reason}', got {found})")
                return 1
            caught += 1
    print(f"OK: {len(STATES)} join states, PROVIDER unset, vagrant and kakao; {caught} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
