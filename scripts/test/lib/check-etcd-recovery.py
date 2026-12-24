#!/usr/bin/env python3
"""R514 (#1175): the etcd recovery of disaster-recovery.md uses the names, paths, image and commands of this repo.

Section 4 is read against the Vagrantfile, 02-init-cluster.sh and the kubeadm image list; its bash blocks pass
`bash -n`; the manifest edits run on a kubeadm-shaped fixture; the restore and reset blocks run against stubs.
It does not run etcd or a cluster.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
DOC = "docs/vagrant/disaster-recovery.md"
RESTORE_FLAGS = {"--data-dir", "--name", "--initial-cluster", "--initial-cluster-token",
                 "--initial-advertise-peer-urls", "--bump-revision", "--mark-compacted", "--skip-hash-check"}
MANIFEST = """apiVersion: v1
kind: Pod
spec:
  containers:
  - command:
    - etcd
    - --advertise-client-urls=https://192.168.56.10:2379
    - --initial-advertise-peer-urls=https://192.168.56.10:2380
    - --initial-cluster=narwhal-master-1=https://192.168.56.10:2380
    - --name=narwhal-master-1
    image: registry.k8s.io/etcd:0.0.0-0
"""


def facts():
    """Names, IPs, VIP and etcd image of this repo."""
    vagrant = (ROOT / "Vagrantfile").read_text()

    def value(pattern):
        return re.search(pattern, vagrant, re.M).group(1)

    cluster = value(r'^CLUSTER_NAME = "([^"]+)"')
    base = value(r'^MASTER_IP_BASE = "([^"]+)"')
    count = int(value(r'^MASTER_COUNT = .*: (\d+)$'))
    minor = ".".join(value(r'^K8S_PATCH_VERSION = "([^"]+)"').split(".")[:2])
    images = dict(line.split()[:2] for line in (ROOT / "scripts/airgap/lib/kubeadm-images.tsv").read_text().splitlines()
                  if line.startswith(minor + "\t") and "/etcd:" in line)
    init = (ROOT / "scripts/cluster/02-init-cluster.sh").read_text()
    assert f'MASTER_HOSTNAME="{cluster}-master-${{i}}"' in init, "02-init-cluster.sh names control planes differently"
    assert "/etc/kubernetes/enc/encryption-config.yaml" in init, "02-init-cluster.sh moved the encryption config"
    return {
        "nodes": {f"{cluster}-master-{i}": f"{base}{i - 1}" for i in range(1, count + 1)},
        "vip": value(r'^VIP_ADDRESS = "([^"]+)"'),
        "image": images[minor],
    }


def section(doc, start, end):
    a = doc.index(start)
    return doc[a:doc.index(end, a)]


def slug(heading):
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def blocks(sec):
    return re.findall(r"^```bash\n(.*?)^```$", sec, re.M | re.S)


def tagged(sec, tag):
    found = [b for b in blocks(sec) if b.startswith(f"# [{tag}]")]
    return found[0] if len(found) == 1 else None


def run(script, env):
    return subprocess.run(["bash", "-c", script], env={**os.environ, **env}, capture_output=True, text=True,
                          timeout=HANG_TIMEOUT)


def static(doc, fact):
    errors = []
    nodes, image = fact["nodes"], fact["image"]
    sec = section(doc, "## 4. etcd 클러스터 복구\n", "\n## 5. ")
    version = image.rsplit(":", 1)[1].split("-")[0]
    required = [image, f"etcd v{version}", fact["vip"], "/etc/kubernetes/manifests/etcd.yaml", "/var/lib/etcd",
                "/etc/kubernetes/pki/etcd/ca.crt", "/etc/kubernetes/pki/etcd/server.crt",
                "/etc/kubernetes/pki/etcd/server.key", "/etc/kubernetes/enc/encryption-config.yaml",
                "어떤 클러스터에서도 실행한 적이 없다"]
    for name, ip in nodes.items():
        required += [f"`{name}`", f"`etcd-{name}`", f"`{ip}`"]
    errors += [f"section 4 lacks {text!r}" for text in required if text not in sec]
    errors += [f"section 4 names another etcd image: {found}"
               for found in re.findall(r"registry\.k8s\.io/etcd:[\w.\-]+", sec) if found != image]
    for bad in (r"etcd-master-", r"kube-vip-master-", r"--name[= ]master-\d", r"(?<![\w-])master-\d=https",
                r"etcdctl[^\n]*snapshot (restore|status)", r"member add master-"):
        errors += [f"wrong name or command in the runbook: {m.group(0)!r}" for m in re.finditer(bad, doc)]
    for name in re.findall(r"narwhal-master-\d+", doc):
        if name not in nodes:
            errors.append(f"unknown control plane name {name}")
    for name, peer in re.findall(r"member add (\S+).*--peer-urls=(\S+)", sec):
        if f"https://{nodes.get(name)}:2380" != peer:
            errors.append(f"member add {name} has the peer URL {peer}")
    restore = tagged(sec, "복원") or ""
    flags = set(re.findall(r"(--[a-z][a-z\-]+)", restore.split("snapshot restore", 1)[-1]))
    errors += [f"etcdutl {version} has no restore flag {f}" for f in sorted(flags - RESTORE_FLAGS)]
    errors += [f"the restore lacks {f}" for f in ("--bump-revision", "--mark-compacted", "--name",
                                                  "--initial-cluster", "--initial-advertise-peer-urls")
               if f not in flags]
    for number, block in enumerate(blocks(sec), 1):
        result = subprocess.run(["bash", "-n"], input=block, capture_output=True, text=True, timeout=HANG_TIMEOUT)
        if result.returncode:
            errors.append(f"bash -n fails on block {number} of section 4: {result.stderr.strip()}")
    anchors = {slug(h) for h in re.findall(r"^#{2,4} (.+)$", doc, re.M)}
    errors += [f"broken anchor #{a}" for a in re.findall(r"\]\(#([^)]+)\)", doc) if a not in anchors]
    errors += [f"broken link {link}" for link in re.findall(r"\]\((\.\./[^)#]+)", sec)
               if not (ROOT / DOC).parent.joinpath(link).is_file()]
    return errors


def stub(path, body):
    path.write_text("#!/bin/bash\n" + body + "\n")
    path.chmod(0o755)


def behaviour(doc):
    """Run the manifest edits and the two destructive blocks of section 4 in a temporary directory."""
    errors = []
    sec = section(doc, "## 4. etcd 클러스터 복구\n", "\n## 5. ")
    tags = ("설정", "manifest", "시작] master-1에서. diff", "추가] 플래그", "제거] 반드시", "복원", "reset")
    code = {tag: next((b for b in blocks(sec) if b.startswith(f"# [{tag}")), None) for tag in tags}
    missing = [tag for tag, block in code.items() if block is None]
    if missing:
        return [f"section 4 lacks the blocks {missing}"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        work, manifests, data = tmp / "work", tmp / "manifests", tmp / "data"
        for directory in (work / "manifests-off", manifests, tmp / "bin"):
            directory.mkdir(parents=True)

        def local(block):
            return (block.replace("/etc/kubernetes/manifests", str(manifests)).replace("/var/lib/etcd", str(data))
                    .replace("/root/etcd-recovery", str(work)))

        env = {"R": str(work), "TS": "T1", "STUB": str(tmp), "PATH": f"{tmp / 'bin'}:{os.environ['PATH']}"}
        live, off = manifests / "etcd.yaml", work / "manifests-off/etcd.yaml"

        live.write_text(MANIFEST)
        out = run(local(code["설정"]), env).stdout
        want = "NAME=narwhal-master-1 PEER=https://192.168.56.10:2380 IP=192.168.56.10 IMG=registry.k8s.io/etcd:0.0.0-0"
        if want not in out:
            errors.append(f"the setup block does not read the manifest: {out.strip()!r}")

        live.unlink()
        off.write_text(MANIFEST)
        cluster = "narwhal-master-2=https://192.168.56.11:2380,narwhal-master-1=https://192.168.56.10:2380"
        run(local(code["manifest"]).replace("IC=''", f"IC='{cluster}'"), env)
        rejoin = work / "etcd-rejoin.yaml"
        want = MANIFEST.replace("--initial-cluster=narwhal-master-1=https://192.168.56.10:2380",
                                f"--initial-cluster={cluster}\n    - --initial-cluster-state=existing")
        if not rejoin.is_file() or rejoin.read_text() != want:
            errors.append("the rejoin edit does not set initial-cluster and initial-cluster-state=existing only")
        data.mkdir()
        run(local(code["시작] master-1에서. diff"]), env)
        if live.exists():
            errors.append("the rejoin starts etcd although the old data directory is still there")
        data.rmdir()
        run(local(code["시작] master-1에서. diff"]), env)
        if not live.is_file() or off.exists():
            errors.append("the rejoin does not install the manifest and clear manifests-off")

        live.write_text(MANIFEST)
        run(local(code["추가] 플래그"]), env)
        forced = MANIFEST.replace("    - etcd\n", "    - etcd\n    - --force-new-cluster\n")
        if live.read_text() != forced:
            errors.append("the force-new-cluster block does not add exactly the flag")
        run(local(code["제거] 반드시"]), env)
        if live.read_text() != MANIFEST:
            errors.append("the removal block does not remove the --force-new-cluster flag")

        stub(tmp / "bin/crictl", 'cat "$STUB/running" 2>/dev/null; true')
        stub(work / "etcdutl", 'echo "$*" >> "$STUB/utl"')
        restore_env = {**env, "SNAP": "s.db", "NAME": "narwhal-master-1", "PEER": "https://192.168.56.10:2380"}
        data.mkdir()
        (tmp / "running").write_text("abc\n")
        run(local(code["복원"]), restore_env)
        if (tmp / "utl").exists() or not data.is_dir():
            errors.append("the restore acts while the etcd container runs")
        (tmp / "running").unlink()
        run(local(code["복원"]), restore_env)
        calls = (tmp / "utl").read_text() if (tmp / "utl").exists() else ""
        want = (f"snapshot restore s.db --data-dir {data} --name narwhal-master-1 --initial-cluster "
                "narwhal-master-1=https://192.168.56.10:2380 --initial-cluster-token narwhal-restore-T1 "
                "--initial-advertise-peer-urls https://192.168.56.10:2380 --bump-revision 1000000000 --mark-compacted")
        if want not in calls or data.exists() or not Path(f"{data}.old-T1").is_dir():
            errors.append("the restore does not move the old data aside and restore as this member")

        stub(tmp / "bin/kubeadm", 'echo "$*" >> "$STUB/kubeadm"')
        for host, reset in (("narwhal-master-1", False), ("narwhal-master-2", True)):
            stub(tmp / "bin/hostname", f"echo {host}")
            data.mkdir(exist_ok=True)
            run(local(code["reset"]), env)
            if (tmp / "kubeadm").exists() != reset or data.exists() == reset:
                errors.append(f"the reset block on {host}: expected reset={reset} with the data moved first")
    return errors


def evaluate(doc, fact):
    try:
        errors = static(doc, fact)
        return errors + behaviour(doc)
    except ValueError as err:
        return [f"section 4 not found: {err}"]


# (old, new): each must turn the check red.
MUTATIONS = [
    ("`etcd-narwhal-master-1`", "`etcd-master-1`"),
    ("etcd-narwhal-master-1 -- etcdctl", "etcd-master-1 -- etcdctl"),
    ("`192.168.56.12`", "`192.168.56.13`"),
    ("registry.k8s.io/etcd:3.7.3-0", "registry.k8s.io/etcd:3.6.8-0"),
    ("--peer-urls=https://192.168.56.10:2380", "--peer-urls=https://192.168.56.11:2380"),
    ("\"$R/etcdutl\" snapshot restore", "etcdctl snapshot restore"),
    ("       --mark-compacted\n", "       --force\n"),
    ("       --bump-revision 1000000000 \\\n", ""),
    ('--name "${NAME:?}"', "--name master-1"),
    ("ectl endpoint health\nectl member list", "ectl endpoint health\nif true; then\nectl member list"),
    ("NAME=$(sed -n 's/^ *- --name=//p' \"$M\")", "NAME=master-1"),
    ('print p "- --initial-cluster-state=existing"; next', "next"),
    ('[ ! -e /var/lib/etcd ] && grep', "grep"),
    ('- --force-new-cluster" }\'', '- --force-new-cluster=false" }\''),
    ("awk '!/^ *- --force-new-cluster$/'", "awk '1'"),
    ('[ -z "$(crictl ps -q --name \'^etcd$\' --label io.kubernetes.pod.namespace=kube-system)" ] \\\n  && "$R/etcdutl"',
     'true \\\n  && "$R/etcdutl"'),
    ('mv /var/lib/etcd "/var/lib/etcd.old-$TS"; } \\\n  && "$R', 'rm -rf /var/lib/etcd; } \\\n  && "$R'),
    ('[ "$(hostname)" != narwhal-master-1 ] \\', "true \\"),
    ("(#시나리오-3-etcd-snapshot에서-복구)", "(#시나리오-3)"),
    ("어떤 클러스터에서도 실행한 적이 없다", "확인했다"),
]


def main() -> int:
    doc = (ROOT / DOC).read_text()
    fact = facts()
    errors = evaluate(doc, fact)
    for error in errors:
        print(f"R514: {DOC}: {error}", file=sys.stderr)
    if errors or "--mutation-verify" not in sys.argv:
        return 1 if errors else 0
    start = doc.index("## 4. etcd 클러스터 복구\n")
    for old, new in MUTATIONS:
        where = doc.find(old, start)
        if where < 0:
            print(f"R514: mutation source not found: {old!r}", file=sys.stderr)
            return 1
        if not evaluate(doc[:where] + new + doc[where + len(old):], fact):
            print(f"R514: mutation not caught: {old!r} -> {new!r}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
