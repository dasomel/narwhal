#!/usr/bin/env python3
"""R513 (D-HALF-JOIN, #1172): a control plane that joined only half way is not reported as joined.

Usage: check-half-join.py [--mutation-verify]
Runs the whole of 02-join-control-plane.sh in a temporary root, with stub commands on PATH.
"""
import functools
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT
from mutation_runner import Failed, run_cases, write_exe

ROOT = Path(__file__).resolve().parents[3]
JOIN = "scripts/cluster/02-join-control-plane.sh"
PATCH = "scripts/cluster/patch-apiserver-memory.sh"
HARBOR = "scripts/common/lib-harbor-ca.sh"
WORKER = "scripts/cluster/02-join-worker.sh"
CERTS = "etc/containerd/certs.d/harbor.local.narwhal.internal"
INSTALLED = CERTS + "/ca.crt"  # installed by the stub of the node script
ENVIRON = "proc/7/environ"  # of the running kube-apiserver
REG = "scripts/test/regression-check-kakao.sh"
KUBELET = "etc/kubernetes/kubelet.conf"
VIPFILE = "etc/kubernetes/manifests/kube-vip.yaml"
KUBECONFIG = "home/vagrant/.kube/config"
JOINFILE = "tmp/join-control-plane.sh"
MARK = "etc/kubernetes/pki/narwhal-kubeadm-join-done"
BOOTENV = "etc/kube-vip-bootstrap.env"
APISERVER = "etc/kubernetes/manifests/kube-apiserver.yaml"
# What the steps after `kubeadm join` leave behind: a resumed join must leave the same as a normal one.
LATER = (KUBECONFIG, "root/.kube/config", VIPFILE, "etc/kubernetes/kube-vip.conf", APISERVER)
# A line every version of the script can use: executed as is, or parsed into a JoinConfiguration.
JOINLINE = ("kubeadm join 192.0.2.1:6443 --token abcdef.0123456789abcdef --discovery-token-ca-cert-hash sha256:"
            + "0" * 64 + " --control-plane --certificate-key " + "0" * 64 + " --ignore-preflight-errors=all\n")
# KUBEADM=ok: a full join. half: fails after kubelet.conf (etcd-join, mark-control-plane). early: fails before it.
STUBS = {
    "kubeadm": '''echo join >>"$FAKE/kubeadm.calls"
[ "$KUBEADM" = early ] && exit 1
echo conf | tee "$FAKE/etc/kubernetes/kubelet.conf" >"$FAKE/etc/kubernetes/admin.conf"
echo apiserver >"$FAKE/etc/kubernetes/manifests/kube-apiserver.yaml"
[ "$KUBEADM" = ok ]''',
    "sudo": '''if [ "$1" = install ]; then
  shift; args=()
  while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
  exec install "${args[@]}"
fi
exec "$@"''',
    # MASTER1: up, down, or hung (accepts and never answers). HARBOR=unreachable: only the Harbor CA probe fails.
    "sshpass": '''case "$BOUNDED $*" in
  "1 "*ConnectTimeout=*ServerAliveInterval=*ServerAliveCountMax=*) ;;
  *) echo "$*" >>"$FAKE/counters/unbounded" ;;
esac
[ "$MASTER1" = down ] && exit 255
[ "$MASTER1" = hung ] && exec /bin/sleep 20
for last; do :; done
case "$*" in
  *HARBOR_CA_PRESENT*) [ "$HARBOR" != unreachable ] || exit 255; echo HARBOR_CA_PRESENT ;;
  *" scp "*ca.crt" "*|*"scp -o"*ca.crt" "*) cp "$FAKE/master1/ca.crt" "$last" ;;
  *" scp "*|*"scp -o"*) cat "$FAKE/master1/$(basename "$last")" >"$last" ;;
  *) echo ClusterConfiguration ;;
esac''',
    "timeout": 't=30; [ "$MASTER1" = hung ] && t=1\nshift\nBOUNDED=1 exec /usr/bin/timeout "$t" "$@"',
    "sed": '[ "$1" = -i ] && exit 0\nexec /usr/bin/sed "$@"',
    # LIVEZ: the answers in order, the last one repeats. kubectl gets them with the admin kubeconfig; curl (an
    # anonymous request) is there so that a script that asks that way gets the same answers.
    "kubectl": '''case "$*" in
  *"get --raw /livez"*)
    case "$*" in *"--kubeconfig=$FAKE/etc/kubernetes/admin.conf --server=https://127.0.0.1:6443 --request-timeout=5s "*) ;; *) exit 1 ;; esac
    [ -s "$FAKE/etc/kubernetes/admin.conf" ] || exit 1
    [ "$("$(dirname "$0")/next-answer")" = 200 ] ;;
  *) [ "$API" = up ] ;;
esac''',
    "next-answer": '''n=$(cat "$FAKE/counters/livez" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$FAKE/counters/livez"
read -r -a answers <<<"$LIVEZ"
[ "$n" -le "${#answers[@]}" ] || n=${#answers[@]}
echo "${answers[$((n - 1))]}"''',
    # For patch-apiserver-memory.sh: read, add and verify the GOMEMLIMIT entry of the manifest.
    "yq": '''for last; do :; done
case "$*" in
  "-i "*GOMEMLIMIT*) echo GOMEMLIMIT >>"$last" ;;
  "-i "*) ;;
  *GOMEMLIMIT*) grep GOMEMLIMIT "$last" ;;
  *) echo key ;;
esac''',
    "cp": '[ "$1" = --update=none ] || exec /bin/cp "$@"\n[ -e "$3" ] || exec /bin/cp "$2" "$3"',
    "curl": 'code=$("$(dirname "$0")/next-answer")\nprintf %s "$code"\n[ "$code" != 000 ]',
    "chown": "exit 0",
    "sleep": "exit 0",
    # Eight tries of each wait loop are enough here, and much faster than 60. A loop with fewer than 60 gets none.
    "seq": '[ "$2" -ge 60 ] || exit 0\nprintf \'1\\n2\\n3\\n4\\n5\\n6\\n7\\n8\\n\'',
}


@functools.lru_cache(maxsize=None)
def stub_dir():
    """One set of stubs for every root: macOS scans each new executable on its first run."""
    holder = tempfile.TemporaryDirectory()
    for name, body in STUBS.items():
        (Path(holder.name) / name).write_text("#!/bin/bash\n" + body + "\n")
        (Path(holder.name) / name).chmod(0o755)
    return holder


@functools.lru_cache(maxsize=None)
def ca(name):
    """A self-signed certificate that passes validate_harbor_ca_bundle."""
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={name}",
                        "-keyout", f"{tmp}/key", "-out", f"{tmp}/crt"], check=True, capture_output=True,
                       timeout=HANG_TIMEOUT)
        return Path(f"{tmp}/crt").read_text()


def make_root(fake, source, patch_source, harbor_source):
    for d in ("counters", "tmp", "master1", "root", "etc/kubernetes/manifests", "etc/kubernetes/pki", "home/vagrant/scripts/cluster",
              "home/vagrant/scripts/common", "var/log"):
        (fake / d).mkdir(parents=True, exist_ok=True)
    common = fake / "home/vagrant/scripts/common"
    for lib in (ROOT / "scripts/common").glob("lib*.sh"):
        shutil.copy(lib, common / lib.name)
    (common / "lib-kubelet-kernel-defaults.sh").write_text("ensure_kubelet_kernel_defaults() { :; }\n")
    shutil.copytree(ROOT / "scripts/ops/lib/kubeadm-patches", fake / "home/vagrant/scripts/ops/lib/kubeadm-patches")
    (fake / "home/vagrant/scripts/cluster/harden-node-files.sh").write_text(":\n")
    (fake / "etc/kube-vip-bootstrap.env").write_text("KUBE_VIP_IMAGE=example/kube-vip:test\nVIP_INTERFACE=test0\n")
    for d in ("master1", "tmp"):  # master1: fetched by scp (Vagrant). tmp: staged by the operator (Kakao).
        (fake / d / "join-control-plane.sh").write_text(JOINLINE)
        (fake / d / "encryption-config.yaml").write_text("fake\n")
        (fake / d / "admission-config.yaml").write_text("fake\n")
    (fake / "tmp/harbor-ca.crt").write_text(ca("first"))
    (fake / "master1/ca.crt").write_text(ca("first"))
    (fake / "proc/7").mkdir(parents=True)
    (fake / "proc/7/comm").write_text("kube-apiserver\n")
    (fake / ENVIRON).write_text("HOME=/\0GOMEMLIMIT=2GiB\0")
    # One pass, so that an inserted path is never rewritten (on Linux the temporary directory is under /tmp).
    paths = re.compile(r"(?<![\w.}])/(etc|home/vagrant|tmp|root|var/log)\b")
    (fake / "home/vagrant/scripts/cluster/08-6b-harbor-containerd-tls-node.sh").write_text(
        f'mkdir -p "$FAKE/{CERTS}"\ncp "$1" "$FAKE/{INSTALLED}"\n'
        f'echo "ca = \\"$FAKE/{INSTALLED}\\"" >"$FAKE/{CERTS}/hosts.toml"\n')
    for path, text in ((fake / "join.sh", source), (common / "lib-harbor-ca.sh", harbor_source),
                       (fake / "home/vagrant/scripts/cluster/patch-apiserver-memory.sh", patch_source)):
        write_exe(path, paths.sub(lambda m: f"{fake}/{m.group(1)}", text))  # the join runs the patch script directly


class Node:
    def __init__(self, fake, provider, normal):
        self.fake, self.provider = fake, provider  # provider None: PROVIDER unset, as Vagrant runs it
        self.normal = normal  # later() of a normal join

    def run(self, kubeadm="ok", livez="200", api="up", master1="up", harbor="up"):
        fake = self.fake
        if self.provider == "kakao" and master1 == "up":  # the operator stages the join file
            (fake / JOINFILE).write_text(JOINLINE)
        self.drop("counters/livez")
        env = dict(os.environ, PATH=f"{stub_dir().name}:{os.environ['PATH']}", FAKE=str(fake),
                   KUBEADM=kubeadm, LIVEZ=livez, API=api, MASTER1=master1, HARBOR=harbor, BOUNDED="", NODE_IP="192.0.2.12",
                   STAGE_DIR=f"{fake}/home/vagrant", CNI_CONF_DIR=f"{fake}/cni", CNI_WAIT_TIMEOUT="0",
                   TMPDIR=str(fake / "tmp"), MANIFEST=str(fake / APISERVER), PROC_DIR=str(fake / "proc"))
        env.pop("DOMAIN", None)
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
        self.drop(KUBELET, "etc/kubernetes/admin.conf", VIPFILE, APISERVER, MARK)

    def later(self):
        return {rel: (self.fake / rel).read_bytes().replace(str(self.fake).encode(), b"ROOT") if self.has(rel)
                else None for rel in LATER}

    def tree(self):
        return {str(p.relative_to(self.fake)): (p.stat().st_mode, p.read_bytes()) for p in self.fake.rglob("*")
                if p.is_file() and p.name != "join.sh"
                and p.relative_to(self.fake).parts[0] != "counters"}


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
    """kubeadm join succeeded and a later step did not: the rerun finishes it without kubeadm. With master-1 away
    only the Harbor CA step is left, the run says so (Vagrant), and the next one installs it."""
    before = n.calls()
    r = n.run(master1="down")
    if (r.returncode == 0) != (n.provider == "kakao") or n.calls() != before or not n.has(proof_of(n)) \
            or n.has(JOINFILE):
        yield f"{what}: the later steps did not finish (rc={r.returncode}, calls {before}->{n.calls()}): {err(r)}"
        return
    differ = [rel for rel, data in n.later().items() if data != n.normal[rel]]
    if differ:
        yield f"{what}: a resume leaves other files than a normal join: {differ}"
    yield from joined(n, f"{what}, then")
    if not n.has(INSTALLED):
        yield f"{what}: the Harbor CA is missing on a node reported as joined"


def fresh_then_rerun(n):
    r = n.run()
    if r.returncode != 0 or n.calls() != 1 or not n.has(proof_of(n)) or not n.has(MARK):
        yield f"fresh join: rc={r.returncode}, calls={n.calls()}: {err(r)}"
        return
    yield from joined(n, "finished")
    yield from joined(n, "finished, API away", api="down", livez="000")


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


# What /livez answers to a server that does not serve (403: measured while starting and without etcd quorum).
NOT_SERVING = {"000": "no answer", "403": "403", "403 000": "403 then dead", "500": "a failing check",
               "000 403 000 403 000 403 000 403": "000 and 403 alternating", "200 000": "200 once then dead",
               "200 200 000": "200 twice then dead", "200 000 200 000 200 000 200 000": "200 and 000 alternating"}


def later_step_failed(n):
    """The real memory patch: written once, but the API server does not serve afterwards."""
    for livez, what in [("000", "no answer after the patch"), *NOT_SERVING.items()]:  # reruns find it patched
        r = n.run(livez=livez)
        if r.returncode == 0 or n.has(proof_of(n)):
            yield f"{what}: reported as serving (rc={r.returncode})"
            return
    yield from resumed(n, "API server patch failed")


def starting_then_serving(n):
    r = n.run(livez="000 403 200 000 200 200 200")
    if r.returncode != 0 or not n.has(proof_of(n)):
        yield f"a server that came up after a few tries is refused: rc={r.returncode}: {err(r)}"


def old_server_answers(n):
    """200 from the server that still runs the manifest without the patch is not the patched one."""
    n.put(ENVIRON, text="HOME=/\0")
    if n.run().returncode == 0 or n.has(proof_of(n)):
        yield "the old API server answers: reported as serving"
        return
    n.put(ENVIRON, text="HOME=/\0GOMEMLIMIT=2GiB\0")
    yield from resumed(n, "the patched server took over")


def master1_hung(n):
    """master-1 accepts and never answers: an error, not a run that never returns."""
    if n.provider == "kakao":
        return  # no ssh from a Kakao node
    if n.run(master1="hung").returncode == 0 or n.calls():
        yield "master-1 hung, fresh node: not refused before kubeadm"
    if n.run().returncode != 0:
        yield "after master-1 recovered: the join failed"


def finished_master1_away(n):
    """A finished node with a good CA is not failed for a master-1 it cannot reach (up.sh would reboot it)."""
    if n.provider == "kakao":
        return
    n.run()
    (n.fake / "master1/ca.crt").write_text(ca("rotated"))
    for away in ("hung", "down"):
        yield from joined(n, f"finished node, good CA, master-1 {away}", master1=away)
    if (n.fake / INSTALLED).read_text() != ca("first"):
        yield "master-1 away: the local CA changed"
    yield from joined(n, "finished node, master-1 back")
    if (n.fake / INSTALLED).read_text() != ca("rotated"):
        yield "a CA rotated on master-1 is not picked up"
    for bad in ("garbage", None):
        if bad is None:
            n.drop(INSTALLED)
        else:
            n.put(INSTALLED, text=bad)
        for away in ("hung", "down"):
            if n.run(master1=away).returncode == 0:
                yield f"finished node, {'bad' if bad else 'missing'} CA, master-1 {away}: rc=0"


def harbor_ca_step_failed(n):
    if n.provider == "kakao":
        return  # the operator stages the CA; nothing is fetched from master-1
    for run in ("first join", "rerun"):
        if n.run(harbor="unreachable").returncode == 0 or n.has(INSTALLED):
            yield f"Harbor CA unreachable, {run}: reported as success"
    yield from joined(n, "Harbor CA reachable again")
    if not n.has(INSTALLED):
        yield "the Harbor CA is missing on a node reported as joined"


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
    yield from joined(n, "joined by an older version", api="down", livez="000")


def legacy_half(n):
    n.put(KUBELET, "etc/kubernetes/admin.conf", text="conf\n")
    n.put(APISERVER, text="apiserver\n")
    yield from refused(n, "half joined by an older version")
    n.put(proof_of(n), text="")
    yield from refused(n, "half joined, empty proof file")
    n.put(MARK)  # the runbook: the join itself is verified finished
    yield from resumed(n, "mark set by hand")


STATES = [fresh_then_rerun, half_at_kubeadm, failed_before_kubelet_conf, later_step_failed, starting_then_serving, old_server_answers, master1_hung, finished_master1_away, harbor_ca_step_failed,
          kube_vip_step_failed,
          reset_then_half, only_kubelet_conf_removed_then_half, lost_kubelet_conf_master1_away, legacy_finished,
          legacy_half]


def unbounded(t):
    """Every ssh/scp of the join path, the worker's too, has a connect limit, keepalives and `timeout`."""
    words = ("timeout 60 sshpass", "ConnectTimeout=", "ServerAliveInterval=", "ServerAliveCountMax=")
    return [f"unbounded ssh in {path}: {line.strip()[:80]}" for path in (JOIN, WORKER, HARBOR)
            for line in t[path].splitlines()
            if "sshpass -p" in line and not line.lstrip().startswith("#") and not all(w in line for w in words)]


PROVIDERS = (None, "vagrant", "kakao")


def check(t, first_only=None, providers=PROVIDERS):
    errors = unbounded(t)
    if first_only and any(first_only in e for e in errors):
        return errors
    for provider in providers:
        with tempfile.TemporaryDirectory() as tmp:  # what a normal join leaves
            make_root(Path(tmp), t[JOIN], t[PATCH], t[HARBOR])
            node = Node(Path(tmp), provider, None)
            r = node.run()
            if r.returncode != 0:
                return errors + [f"{provider or 'unset'}: fresh join: rc={r.returncode}: {err(r)}"]
            normal = node.later()
        for state in STATES:
            with tempfile.TemporaryDirectory() as tmp:
                make_root(Path(tmp), t[JOIN], t[PATCH], t[HARBOR])
                errors += [f"{provider or 'unset'}: {e}" for e in state(Node(Path(tmp), provider, normal))]
                if (Path(tmp) / "counters/unbounded").exists():
                    errors.append(f"{provider or 'unset'}: {state.__name__}: unbounded ssh call to master-1")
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


# name, file, old, new, text the failure must contain
OTHER = [
    ("an already patched server is not waited for", PATCH, "  wait_for_apiserver\n  exit 0\n", "  exit 0\n",
     "no answer: reported as serving"),
    ("one answer is enough", PATCH, "-ge 3 ]", "-ge 1 ]", "200 once then dead: reported as serving"),
    ("a failure does not reset the count", PATCH, "      streak=0\n", "      :\n",
     "200 and 000 alternating: reported as serving"),
    ("the process environment is not checked", PATCH, "grep -q '^GOMEMLIMIT=' <<<\"${running}\"", "true",
     "the old API server answers: reported as serving"),
    ("kubectl without a request timeout", PATCH, " --request-timeout=5s", "", "fresh join: rc=1"),
    ("a wait that is too short", PATCH, "seq 1 60", "seq 1 1", "fresh join: rc=1"),
    ("a good CA does not excuse an unreachable master-1", JOIN, 'if ! harbor_ca_check_local; then', "if true; then",
     "good CA, master-1 hung: rc=1"),
    ("a failed CA step is always only a warning", JOIN, 'if ! harbor_ca_check_local; then', "if false; then",
     "missing CA, master-1 hung: rc=0"),
    ("the admin kubeconfig is not used", PATCH, '--kubeconfig="${ADMIN_KUBECONFIG}" ', "", "fresh join: rc=1"),
    ("the Harbor probe has no timeout", HARBOR, 'timeout 60 sshpass -p "vagrant" ssh', 'sshpass -p "vagrant" ssh',
     "unbounded ssh"),
    ("a fetch without connect limit", JOIN, "-o ConnectTimeout=10 ", "", "unbounded ssh"),
    ("the worker fetch is unbounded", WORKER, "timeout 60 sshpass", "sshpass", "unbounded ssh"),
    ("a joined node gets no Harbor CA", JOIN, '  if ! sync_harbor_containerd_ca "${MASTER1_IP}"; then',
     "  if false; then", "the Harbor CA is missing"),
    ("a resume skips the root kubeconfig", JOIN, "sudo cp -f /etc/kubernetes/admin.conf /root/.kube/config",
     '[[ "${resume_join:-false}" == true ]] || sudo cp -f /etc/kubernetes/admin.conf /root/.kube/config',
     "a resume leaves other files than a normal join"),
]


def mutate(text, old, new):
    for o, n in zip(old, new) if isinstance(old, tuple) else [(old, new)]:
        if o not in text:
            return None
        text = text.replace(o, n, 1)
    return text


def main():
    t = {p: (ROOT / p).read_text() for p in (JOIN, PATCH, HARBOR, WORKER, REG)}
    stub_dir(), ca("first"), ca("rotated")  # fill the caches before the threads: two misses would make two values

    def baseline(provider):  # one case per provider: the whole check in one case was the long pole
        errors = check(t, providers=(provider,))
        if errors:
            raise Failed("\n".join(f"FAIL: {e}" for e in errors))

    def mutant(name, path, old, new, reason):
        mutated = mutate(t[path], old, new)
        if mutated is None:
            raise Failed(f"FAIL: mutation anchor missing: {name}")
        found = check(dict(t, **{path: mutated}), first_only=reason)
        if not any(reason in e for e in found):
            raise Failed(f"FAIL: mutation survived: {name} (expected '{reason}', got {found})")

    mutations = []
    if "--mutation-verify" in sys.argv:
        mutations = [(m[0], JOIN, *m[1:]) for m in MUTATIONS] + OTHER
    try:
        run_cases([(f"baseline {p or 'unset'}", lambda p=p: baseline(p)) for p in PROVIDERS] + [(m[0], lambda m=m: mutant(*m)) for m in mutations])
    except Failed as exc:
        print(exc)
        return 1
    print(f"OK: {len(STATES)} join states, PROVIDER unset, vagrant and kakao; {len(mutations)} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
