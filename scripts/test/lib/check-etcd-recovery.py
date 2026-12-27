#!/usr/bin/env python3
"""R514 (#1175): the etcd recovery of disaster-recovery.md uses this repo's names and its blocks refuse what destroys data.

Section 4 is read against the Vagrantfile, 02-init-cluster.sh and the kubeadm image list, and its bash blocks pass
`bash -n`. The blocks then run on a fake control plane: a temporary tree, and a PATH that holds only stubs and a few
coreutils, so a missing runtime tool is really missing. It does not run etcd or a cluster.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
DOC = "docs/vagrant/disaster-recovery.md"
# The CNPG paths for a database that does not answer are in their own file. The check reads it as part of section 4
# (inserted before section 5), so every rule, block case and mutation covers both files.
CNPG_DOC = "docs/vagrant/etcd-recovery-cnpg.md"
SPLIT = "<!-- etcd-recovery-cnpg.md -->"
MOVED = ("CNPG 디스크", "CNPG 제어 파일", "CNPG 최후 수단")
OPS = "docs/vagrant/operations.md"
RESTORE_FLAGS = {"--data-dir", "--name", "--initial-cluster", "--initial-cluster-token",
                 "--initial-advertise-peer-urls", "--bump-revision", "--mark-compacted"}
# Sentences a reader acts on and no block can enforce.
RULES = ("`vagrant halt`한다", "옛 데이터를 가진 다른 노드가 모두 [중지]된 상태에서\n**한 대만** 켜고",
         "**etcd 로그의 단어로 데이터 손상을 판단하지 않는다.**", "**되돌릴 수 없는 지점.**", "하나라도 없으면 다음으로\n가지 않는다",
         "API 서버가 하나라도 돌면 restore하지 않는다", "Vagrant VM과 Kakao에서는 실행한 적이 없다",
         "manifest가 **옮겨진 상태에서**")
TOOLS = ("bash", "sed", "awk", "grep", "cp", "rm", "cat", "tar", "mkdir", "basename", "date",
         "gzip", "tr", "ls", "cmp", "head", "tail", "find", "sort", "touch", "wc", "od", "sha256sum", "cut")
ENC = b"apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nkey: original-key\n"
# Not a real registry reference, and no source line may start with the image key: the airgap image list generator
# collects such lines from scripts/ (R475).
IMAGE = "fixture.invalid/etcd:0"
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
    @IMAGE@
""".replace("@IMAGE@", "image: " + IMAGE)
MANIFESTS = ("etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-vip")
MEMBERS = "aa, started, narwhal-master-1, https://192.168.56.10:2380, https://192.168.56.10:2379, false"
FILTER = 'labels."io.kubernetes.container.name"==%s,labels."io.kubernetes.pod.namespace"==kube-system'
# Every stub appends "<tool> <args>" to $T/calls. Files in $T steer them.
STUBS = {
    "timeout": "exit 1", "timedatectl": "true",
    "mount": "true", "umount": "true",
    "ctr": '''[ ! -e "$T/ctr-fail" ] || exit 1
if [ "$*" = "-n k8s.io tasks ls" ] && [ -e "$T/dying" ]; then
  if [ -e "$T/looked" ]; then
    grep -v "^$(cat "$T/dying") " "$T/tasks" > "$T/tasks.new"; cat "$T/tasks.new" > "$T/tasks"; rm "$T/dying"
  else : > "$T/looked"; fi
fi
# flap: nothing runs at the first look after kubelet is back, etcd runs at every later one (a restart loop)
if [ -e "$T/flap" ] && [ -e "$T/kubelet-started" ] && [ "$*" = "-n k8s.io tasks ls" ]; then
  printf 'TASK PID STATUS\\n'; echo x >> "$T/flapped"
  [ "$(grep -c . "$T/flapped")" -le 5 ] || echo "c-etcd 1 RUNNING"; exit 0
fi
case "$*" in
  *"images ls -q") echo "ghcr.io/cloudnative-pg/postgresql@sha256:0"; exit 0 ;;
  *" run --rm "*) echo "Database cluster state: in production"; exit 0 ;;
esac
[ ! -e "$T/ctr-garbage" ] || { echo oops; exit 0; }
case "$*" in
  *"tasks ls") printf 'TASK PID STATUS\\n'; cat "$T/tasks" 2>/dev/null ;;
  # a running kubelet starts a killed static pod container again at once; "ignore-<id>": it survives SIGTERM
  *"tasks kill "*)
    # boot-heal: kubelet is inactive, so it restarts containerd and kubelet, and this call is lost
    if [ -e "$T/timer-on" ] && [ -e "$T/kubelet-stopped" ]; then rm -f "$T/kubelet-stopped"; exit 1; fi
    if [ -e "$T/lost-${!#}" ]; then rm "$T/lost-${!#}"
    elif [ -e "$T/slow-${!#}" ]; then echo "${!#}" > "$T/dying"
    elif [ -e "$T/kubelet-stopped" ] && [ ! -e "$T/ignore-${!#}" ]; then
      grep -v "^${!#} " "$T/tasks" > "$T/tasks.new"; cat "$T/tasks.new" > "$T/tasks"
    fi ;;
  *"containers ls -q "*)
    for n in etcd kube-apiserver kube-controller-manager kube-scheduler kube-vip; do
      [ "${!#}" != "$(printf "$FILTER" "$n")" ] || cat "$T/ids-$n" 2>/dev/null
    done
    case "$*" in *'namespace"==database'*'name"==postgres') echo db1 ;; esac ;;
  *"containers info db1") echo '    "io.kubernetes.pod.name": "narwhal-db-1",' ;;
  *"tasks exec"*"db1 psql"*) echo f ;;
esac
true''',
    "hostname": 'cat "$T/host"',
    "kubectl": '''case "$*" in
  *"get deployment cnpg-cloudnative-pg"*) [ ! -e "$T/get-fail" ] || exit 1; printf 2 ;;
  *"get statefulset argocd-application-controller"*) printf 1 ;;
esac''',
    "kubeadm": "true",
    "systemctl": '''case "$*" in
  "stop kubelet") [ ! -e "$T/kubelet-wont-stop" ] || exit 1; : > "$T/kubelet-stopped" ;;
  "start kubelet") rm -f "$T/kubelet-stopped"; : > "$T/kubelet-started"; cat "$T/tasks" > "$T/tasks-at-start" 2>/dev/null ;;
  *is-active*) [ ! -e "$T/kubelet-stopped" ] ;;
  "is-enabled --quiet narwhal-boot-heal.timer") [ -e "$T/timer-enabled" ] ;;
  "start narwhal-boot-heal.timer") : > "$T/timer-on" ;;
  "stop narwhal-boot-heal"*) [ ! -e "$T/no-heal" ] || exit 5; [ "$2" != narwhal-boot-heal.timer ] || rm -f "$T/timer-on" ;;
esac''',
    "sleep": "true", "chown": "true", "kill": "true",
    "id": "exit 0", "seq": "echo 1 2 3 4 5 6 7 8 9 10 11 12",
    "du": 'printf "100\\t%s\\n" "${!#}"',
    "df": 'printf "h\\nfs 0 0 %s\\n" "$(cat "$T/free" 2>/dev/null || echo 100000)"',
    "scp": 'cp "$T/remote" "${!#}"',
    "shasum": "cat",
    "vagrant": '''case "$*" in
  ssh-config*) echo cfg ;;
  *"sha256sum <"*) cat "$T/remote-hash" 2>/dev/null || cat "$T/remote" ;;
  *"-c rm "*etcd-transfer) rm "$T/remote" ;;
esac''',
}
TOOL_STUBS = {
    "etcdctl": '''case "$*" in
  # like etcd: the database followed by its SHA-256; "bad-hash": a damaged file
  *"snapshot save"*) echo snap > "${!#}"
    h=$(sha256sum < "${!#}" | cut -d" " -f1); [ ! -e "$T/bad-hash" ] || h=$(echo other | sha256sum | cut -d" " -f1)
    printf "$(echo "$h" | sed 's/../\\\\x&/g')" >> "${!#}" ;;
  *"member list"*) [ ! -e "$T/members-fail" ] || exit 1; cat "$T/members" ;;
  *"get /registry/postgresql.cnpg.io/clusters/database/narwhal-db --print-value-only")
    echo '{"metadata":{"managedFields":[{"f:currentPrimary":{}}]},"spec":{"instances":2},"status":{"currentPrimary":"narwhal-db-1","targetPrimary":"narwhal-db-2"}}' ;;
  *unix://*"endpoint health"*)  # the replay kills etcd right after: wait until the stub logged its start
    end=$((SECONDS + 20)); until grep -q '^etcd --name' "$T/calls" || [ "$SECONDS" -ge "$end" ]; do :; done ;;
  *"endpoint health"*) [ ! -e "$T/unhealthy" ] ;;
esac''',
    "etcdutl": '''case "$*" in
  "snapshot restore"*)
    d=$(echo "$*" | sed -n 's/.*--data-dir \\([^ ]*\\).*/\\1/p')
    mkdir -p "$d/member/snap"
    [ ! -e "$T/restore-fail" ] || exit 1
    mkdir -p "$d/member/wal"; echo restored > "$d/member/snap/db" ;;
esac''',
    "etcd": "true",
}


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


def read_doc():
    dr = (ROOT / DOC).read_text()
    i = dr.index("\n## 5. ")
    return dr[:i] + "\n" + SPLIT + "\n" + (ROOT / CNPG_DOC).read_text() + dr[i:]


def split_errors(doc):
    """Each file keeps its blocks, and the two link each other."""
    if SPLIT not in doc:
        return [f"{CNPG_DOC} is not read"]
    main_part, other = doc.split(SPLIT)
    other = other[:other.index("\n## 5. 데이터베이스 (CNPG) 복구")]
    errors = [f"[{tag}] belongs in {CNPG_DOC}" for tag in MOVED if tag not in tagged(other) or tag in tagged(main_part)]
    errors += [f"section 4 lacks [{tag}]" for tag in ("CNPG 상태", "CNPG 실제", "API 시작") if tag not in tagged(main_part)]
    targets = re.findall(r"\[CNPG 디스크 비교와 최후 수단\]\(([^)]*)\)", section4(main_part + "\n## 5. "))
    if len(targets) != 2 or set(targets) != {"etcd-recovery-cnpg.md"}:
        errors.append(f"section 4 must link etcd-recovery-cnpg.md at the stop list and before [API 시작], found {targets}")
    anchors = {slug(h) for h in re.findall(r"^#{2,4} (.+)$", doc, re.M)}
    links = re.findall(r"\]\(disaster-recovery\.md#([^)]+)\)", other)
    errors += [f"{CNPG_DOC}: broken anchor #{a}" for a in links if a not in anchors]
    if "4-etcd-클러스터-복구" not in links or "[설정]" not in other.split("```")[0]:
        errors.append(f"{CNPG_DOC} does not say at its top where it comes from and which shell it needs")
    return errors


def section4(doc):
    a = doc.index("## 4. etcd 클러스터 복구\n\n>")
    return doc[a:doc.index("\n## 5. ", a)]


def slug(heading):
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def blocks(sec):
    return re.findall(r"^```bash\n(.*?)^```$", sec, re.M | re.S)


def tagged(sec):
    """{tag: block} for the blocks whose first line is '# [tag] ...'."""
    found = {}
    for block in blocks(sec):
        tag = re.match(r'(?:#|: ") ?\[([^\]]+)\]', block)  # ': "[tag]"' for host blocks: zsh
        if tag:
            found[tag.group(1)] = block
    return found


def static(doc, fact):
    errors = split_errors(doc)
    nodes, image = fact["nodes"], fact["image"]
    sec = section4(doc)
    version = image.rsplit(":", 1)[1].split("-")[0]
    required = [image, f"etcd v{version}", fact["vip"], "/etc/kubernetes/manifests/etcd.yaml", "/var/lib/etcd",
                "/etc/kubernetes/pki/etcd/ca.crt", "/etc/kubernetes/pki/etcd/server.crt",
                "/etc/kubernetes/pki/etcd/server.key", "/etc/kubernetes/enc/encryption-config.yaml",
                *RULES]
    # while no API answers, kubelet removes no static pod: only the stop block may take a manifest away
    for tag, block in tagged(sec).items():
        if tag != "중지" and re.search(r"\b(mv|rm)\b[^\n]*/etc/kubernetes/manifests", block):
            errors.append(f"[{tag}] takes a manifest away and relies on kubelet to stop it")
    if re.search(r"grep[^\n]*kube-system_etcd-", sec):
        errors.append("section 4 searches the etcd log: a healthy etcd logs the word corrupt")
    joins = re.findall(r"\]\((\./operations\.md[^)]*)\)", sec)
    if not joins or any(link != "./operations.md#6-worker-노드-추가" for link in joins):
        errors.append(f"section 4 does not link the join file block in operations.md section 6: {joins}")
    for name, ip in nodes.items():
        required += [f"`{name}`", f"`etcd-{name}`", f"`{ip}`"]
    errors += [f"section 4 lacks {text!r}" for text in required if text not in sec]
    errors += [f"section 4 names another etcd image: {found}"
               for found in re.findall(r"registry\.k8s\.io/etcd:[\w.\-]+", sec) if found != image]
    for bad in (r"etcd-master-", r"kube-vip-master-", r"--name[= ]master-\d", r"(?<![\w-])master-\d=https",
                r"etcdctl[^\n]*snapshot (restore|status)", r"member add master-", r"crictl "):
        errors += [f"wrong name or command in the runbook: {m.group(0)!r}" for m in re.finditer(bad, doc)]
    errors += [f"section 4 has {bad!r}" for bad in ("rm -rf", "rm -r ", "upload-certs", "delete node --all")
               if bad in sec]
    errors += [f"unknown control plane name {n}" for n in re.findall(r"narwhal-master-\d+", doc) if n not in nodes]
    for name, peer in re.findall(r"member add (\S+).*--peer-urls=(\S+)", sec):
        if f"https://{nodes.get(name)}:2380" != peer:
            errors.append(f"member add {name} has the peer URL {peer}")
    restore = tagged(sec).get("복원", "")
    flags = set(re.findall(r"(--[a-z][a-z\-]+)", restore.split("snapshot restore", 1)[-1]))
    if flags != RESTORE_FLAGS:
        errors.append(f"the restore flags differ from etcdutl {version}: {sorted(flags ^ RESTORE_FLAGS)}")
    for number, block in enumerate(blocks(sec), 1):
        result = subprocess.run(["bash", "-n"], input=block, capture_output=True, text=True, timeout=HANG_TIMEOUT)
        if result.returncode:
            errors.append(f"bash -n fails on block {number} of section 4: {result.stderr.strip()}")
    anchors = {slug(h) for h in re.findall(r"^#{2,4} (.+)$", doc, re.M)}
    errors += [f"broken anchor #{a}" for a in re.findall(r"\]\(#([^)]+)\)", doc) if a not in anchors]
    errors += [f"broken link {link}" for link in re.findall(r"\]\((\.\.?/[^)#]+)", sec)
               if not (ROOT / DOC).parent.joinpath(link).is_file()]
    if "## 6. Worker 노드 추가" not in (ROOT / OPS).read_text():
        errors.append(f"{OPS} has no section 6 for the join link")
    return errors


class Node:
    """A fake control plane in a temporary directory."""

    def __init__(self, tmp, code):
        self.t, self.code = Path(tmp), code
        self.live = self.t / "var/lib/etcd"
        self.manifests = self.t / "etc/kubernetes/manifests"
        self.enc = self.t / "etc/kubernetes/enc/encryption-config.yaml"
        self.r = self.t / "root/etcd-recovery"
        self.run = self.r / "run-case"
        for directory in (self.live / "member/wal", self.live / "member/snap", self.manifests, self.enc.parent,
                          self.run, self.r / "bin", self.t / "path", self.t / "home/vagrant"):
            directory.mkdir(parents=True)
        (self.live / "member/snap/db").write_text("live\n")
        self.enc.write_bytes(ENC)
        for name in MANIFESTS:
            (self.manifests / f"{name}.yaml").write_text(MANIFEST if name == "etcd" else f"{name}\n")
        (self.r / "current").write_text(f"{self.run}\n")
        self.put("host", "narwhal-master-1")
        self.put("members", MEMBERS)
        self.put("timer-on", "")
        self.put("timer-enabled", "")
        shutil.copytree(self.t / "etc/kubernetes", self.run / "kubernetes")  # as [사고 시작] leaves it
        for tool in TOOLS:
            (self.t / "path" / tool).symlink_to(shutil.which(tool))
        for name, body in STUBS.items():
            self.stub(self.t / "path" / name, name, body)
        # mv is logged: a move into "/" fails on a developer machine and would succeed as root on a node
        self.stub(self.t / "path/mv", "mv", f'exec {shutil.which("mv")} "$@"')
        # root/vagrant accounts need not exist or allow chown here: drop -o <owner> -g <group>
        self.stub(self.t / "path/install", "install", f'[ "$1" != -o ] || shift 4\nexec {shutil.which("install")} "$@"')
        for name, body in TOOL_STUBS.items():
            self.stub(self.r / "bin" / name, name, body)

    def stub(self, path, name, body):
        path.write_text(f'#!{shutil.which("bash")}\necho "{name} $*" >> "$T/calls"\n{body}\n')
        path.chmod(0o755)

    def put(self, name, text):
        (self.t / name).write_text(text + "\n")

    def etcd_runs(self, name="etcd"):
        self.put(f"ids-{name}", f"c-{name}")
        self.put("tasks", f"c-{name} 1 RUNNING")

    def runs(self, *names):
        for name in names:
            self.put(f"ids-{name}", f"c-{name}")
        self.put("tasks", "\n".join([f"c-{name} 1 RUNNING" for name in names] + ["app-1 9 RUNNING"]))

    def local(self, text):
        for prefix in ("/etc/kubernetes", "/var/lib", "/var/log", "/root/etcd-recovery", "/home/vagrant",
                       "/srv/nfs", "/mnt/pgcheck"):
            text = text.replace(prefix, f"{self.t}{prefix}")
        return text

    def sh(self, *tags, values=None, setup=True, typed=False):
        """Run the tagged blocks in one shell, after the setup block; values fill the empty assignments."""
        script = []
        for tag in (("설정",) if setup else ()) + tags:
            block = self.local(self.code[tag])  # values are real paths already: fill them in afterwards
            for name, value in (values or {}).items():
                block = re.sub(rf"(?m)^{name}=[^\n]*$", lambda _: f"{name}='{value}'", block)
            script.append(block)
        env = {"PATH": str(self.t / "path"), "T": str(self.t), "FILTER": FILTER, "HOME": str(self.t / "home"), "LC_ALL": "C"}
        bash, text = str(self.t / "path/bash"), "\n".join(script)
        # typed: an interactive shell, where a failed ${X:?} ends only its own line and the next lines still run
        args, stdin = ([bash, "--norc", "--noprofile", "-i"], text) if typed else ([bash, "-c", text], None)
        return subprocess.run(args, input=stdin, env=env, cwd=self.t, capture_output=True, text=True,
                              errors="replace", timeout=HANG_TIMEOUT, start_new_session=True).stdout

    def calls(self, word=""):
        log = self.t / "calls"
        return [c for c in log.read_text().splitlines() if word in c] if log.exists() else []

    def installed(self):
        return sorted(p.stem for p in self.manifests.glob("*.yaml"))

    def old_dirs(self):
        return [p for p in self.live.parent.glob("etcd.old-*") if (p / "member/snap/db").read_text() == "live\n"]

    def stop_all(self):
        """The state after [중지]: pristine copy made, manifests away, nothing running."""
        off = self.run / "off-0"
        off.mkdir(exist_ok=True)
        for path in self.manifests.glob("*.yaml"):
            path.rename(off / path.name)

    def untouched(self):
        return (self.live / "member/snap/db").is_file() and (self.live / "member/snap/db").read_text() == "live\n"


def case_stopped(n):
    probe = "etcd_stopped && echo yes || echo no"
    n.code["probe"] = probe

    def answer():
        return n.sh("probe").split()[-1]

    assert answer() == "yes", "nothing runs"
    n.etcd_runs()
    assert answer() == "no", "a running etcd counts as stopped"
    n.put("tasks", "c-etcd 1 STOPPED")
    assert answer() == "yes", "a stopped task counts as running"
    n.put("tasks", "c-etcd 1 PAUSED")
    assert answer() == "no", "a paused etcd counts as stopped"
    n.put("ctr-garbage", "")
    assert answer() == "no", "an unreadable task list counts as stopped"
    (n.t / "ctr-garbage").unlink()
    n.put("tasks", "")
    n.put("ctr-fail", "")
    assert answer() == "no", "a failing ctr counts as stopped"
    (n.t / "ctr-fail").unlink()
    (n.t / "path/ctr").unlink()
    assert answer() == "no", "a missing ctr counts as stopped"


def case_setup(n):
    want = "NAME=narwhal-master-1 PEER=https://192.168.56.10:2380 IP=192.168.56.10 IMG=" + IMAGE
    shutil.rmtree(n.run)
    (n.r / "current").unlink()
    out = n.sh()
    assert want in out and not (n.r / "current").exists(), "the setup block starts an incident: " + out
    n.sh("snapshot")
    assert n.calls("snapshot save") and "/snapshots/" in n.calls("snapshot save")[0], "routine snapshot not apart"
    assert not (n.r / "current").exists()
    (n.t / "path/cp").rename(n.t / "cp.away")
    n.stub(n.t / "path/cp", "cp", 'mkdir -p "${!#}"; exit 1')  # interrupted: a partial copy stays
    n.sh("사고 시작")
    assert not (n.r / "current").exists(), "an interrupted copy counts as complete"
    (n.t / "cp.away").rename(n.t / "path/cp")
    time.sleep(1.1)  # the run name carries the second
    n.sh("사고 시작")
    run = Path((n.r / "current").read_text().strip())
    assert (run / "kubernetes/manifests/etcd.yaml").read_text() == MANIFEST, "no copy of /etc/kubernetes"
    assert (run / "kubernetes/enc/encryption-config.yaml").read_bytes() == ENC, "no copy of encryption-config.yaml"
    n.sh("사고 시작")
    assert (n.r / "current").read_text().strip() == str(run), "a second start replaced the run"

    live = n.manifests / "kube-apiserver.yaml"
    live.write_text("kube-apiserver, changed\n")
    assert "STOP:" in n.sh(), "changed manifests before [중지] are accepted"
    n.sh("사고 시작")
    assert (n.r / "current").read_text().strip() == str(run), "a refused run is silently replaced"
    (run / "off-0").mkdir()
    assert "STOP:" in n.sh(), "after [중지] a changed API server flag is accepted"
    live.write_text("kube-apiserver\n")
    (n.manifests / "etcd.yaml").write_text(MANIFEST + "    - --initial-cluster-state=existing\n")
    assert "STOP:" not in n.sh(), "the etcd.yaml a rejoin installs refuses the run"
    (n.manifests / "etcd.yaml").write_text(MANIFEST.replace(IMAGE, "fixture.invalid/etcd:1"))
    assert "STOP:" in n.sh(), "another image is accepted"
    n.sh("etcd 시작")
    (run / "swapped").write_text("ok\n")
    n.sh("etcd 시작")
    assert "etcd:1" in (n.manifests / "etcd.yaml").read_text(), "an old manifest was installed"
    n.sh("사고 닫기")
    assert not (n.r / "current").exists() and list(n.r.glob("done-*"))


# Real lines of etcd 3.7.3: a healthy start, and a member without quorum answering /readyz.
ETCD_LOG = ('{"level":"info","caller":"embed/etcd.go:321","msg":"starting an etcd server","etcd-version":"3.7.3",'
            '"initial-corrupt-check":true,"corrupt-check-time-interval":"0s"}\n'
            '{"level":"error","caller":"etcdhttp/health.go:345","msg":"Health check error","path":"/readyz","reason":"'
            '[-]linearizable_read failed: etcdserver: request timed out\\n[+]data_corruption ok\\n","status-code":503}\n')


def case_diagnosis(n):
    for pod, text in (("etcd-narwhal-master-1_a/etcd", ETCD_LOG),
                      ("kube-apiserver-narwhal-master-1_b/kube-apiserver", "etcdserver: mvcc: database space exceeded\n")):
        log = n.t / "var/log/pods" / f"kube-system_{pod}"
        log.mkdir(parents=True)
        (log / "0.log").write_text(text)
    out = n.sh("진단")
    assert "corrupt" not in out, "the diagnosis shows a healthy etcd line as corruption"
    assert "database space exceeded" in out


def case_cnpg(n):
    out = n.sh("CNPG 상태")
    for want in ('"instances":2', '"currentPrimary":"narwhal-db-1"', '"targetPrimary":"narwhal-db-2"'):
        assert want in out, out
    assert "narwhal-db-1 in_recovery=f" in n.sh("CNPG 실제")
    n.stop_all()
    n.sh("API 시작")
    assert not n.installed(), "the API server starts before the primary was compared"
    n.sh("API 시작", values={"CNPG_OK": "yes"})
    assert n.installed() == ["kube-apiserver", "kube-vip"]
    n.put("get-fail", "")
    n.sh("controller 0")
    assert not n.calls("scale ") and not n.calls("delete pod"), "scaled without the replica counts"
    (n.t / "get-fail").unlink()
    n.sh("controller 0")
    assert (n.run / "replicas-cnpg").read_text() == "2\n" and n.calls("scale deployment cnpg-cloudnative-pg")


def case_export(n):
    source = n.run / "file.db"
    source.write_text("x\n")
    target = n.t / "home/vagrant/etcd-transfer"
    n.put("free", "1")
    n.sh("내보내기", values={"F": str(source)})
    assert not target.exists(), "copied without free space"
    n.put("free", "100000")
    n.sh("내보내기", values={"F": str(source)})
    assert target.read_text() == "x\n"


def case_stop(n):
    n.runs("etcd")
    n.put("ignore-c-etcd", "")
    out = n.sh("중지")
    assert "STOP:" in out and "STOPPED " not in out, out
    (n.t / "ignore-c-etcd").unlink()
    (n.t / "tasks").unlink()
    for name in MANIFESTS:
        (n.manifests / f"{name}.yaml").write_text(MANIFEST if name == "etcd" else f"{name}\n")
    out = n.sh("중지")
    assert "STOPPED narwhal-master-1" in out and not n.installed(), out
    for name in MANIFESTS:
        assert list(n.run.glob(f"off-*/{name}.yaml")), f"{name}.yaml was not kept"
    assert n.untouched()
    for name in ("kube-apiserver", "kube-vip"):
        n.runs(name)
        n.put(f"ignore-c-{name}", "")
        assert "STOPPED " not in n.sh("중지"), f"a running {name} is reported stopped"
    (n.t / "tasks").unlink()
    n.put("ids-etcd", "c-etcd")
    n.put("flap", "")
    (n.t / "kubelet-started").unlink()
    assert "STOPPED " not in n.sh("중지"), "an etcd in a restart loop is reported stopped"


PLANE = ("etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-vip")


def case_stop_no_api_kubelet(n):
    # booted while no API was reachable: kubelet never removes the static pods (v1.38 deletePod)
    n.runs(*PLANE)
    out = n.sh("중지")
    assert "STOPPED narwhal-master-1" in out and not n.installed(), "the control plane keeps running: " + out
    log = n.calls()
    kills = [i for i, call in enumerate(log) if call.startswith("ctr -n k8s.io tasks kill")]
    assert [log[i] for i in kills] == [f"ctr -n k8s.io tasks kill -s SIGTERM c-{x}" for x in
                                       ("kube-vip", "kube-apiserver", "kube-controller-manager", "kube-scheduler",
                                        "etcd")], [log[i] for i in kills]
    assert log.index("systemctl stop narwhal-boot-heal.timer") < log.index("systemctl stop kubelet")
    assert (n.t / "timer-on").exists(), "the boot-heal timer stays off"
    assert log.index("systemctl stop kubelet") < kills[0] and kills[-1] < log.index("systemctl start kubelet")
    assert "app-1 9 RUNNING" in (n.t / "tasks").read_text(), "another container was stopped"
    moves = len(n.calls("mv "))
    out = n.sh("중지")
    assert "STOPPED narwhal-master-1" in out and len(n.calls("mv ")) == moves, "pasting the block again fails"


def case_stop_slow_etcd(n):
    n.runs(*PLANE)
    n.put("slow-c-etcd", "")
    assert "STOPPED narwhal-master-1" in n.sh("중지")
    assert "c-etcd" not in (n.t / "tasks-at-start").read_text(), "kubelet is started before etcd has exited"


def case_stop_timer(n):
    n.runs(*PLANE)
    n.put("lost-c-etcd", "")
    assert "STOPPED narwhal-master-1" in n.sh("중지"), "a lost signal is not sent again"

    # a shell closed in the middle: kubelet and the timer are off, the manifests are gone
    n.runs(*PLANE)
    (n.t / "timer-on").unlink()
    n.put("kubelet-stopped", "")
    assert "STOPPED narwhal-master-1" in n.sh("중지"), "pasting again cannot finish"
    assert not (n.t / "kubelet-stopped").exists() and (n.t / "timer-on").exists(), "pasting again leaves things off"

    n.runs(*PLANE)
    n.put("kubelet-wont-stop", "")
    assert "STOPPED " not in n.sh("중지") and (n.t / "timer-on").exists(), "a failed stop leaves the timer off"
    (n.t / "kubelet-wont-stop").unlink()

    n.runs(*PLANE)
    (n.t / "timer-on").unlink()
    (n.t / "timer-enabled").unlink()
    n.put("no-heal", "")
    assert "STOPPED narwhal-master-1" in n.sh("중지"), "a node without boot-heal"
    assert not (n.t / "timer-on").exists(), "a disabled timer is started"


def case_stop_stuck(n):
    n.runs(*PLANE)
    n.put("ignore-c-etcd", "")
    out = n.sh("중지")
    assert "STOPPED " not in out and "STOP:" in out and "etcd" in out.split("STOP:")[1], out
    assert not (n.t / "kubelet-stopped").exists(), "a failed stop leaves kubelet off"
    moves = len(n.calls("mv "))
    assert "STOPPED " not in n.sh("중지") and len(n.calls("mv ")) == moves, "pasted again after a STOP"
    (n.t / "ignore-c-etcd").unlink()
    assert "STOPPED " in n.sh("중지"), "pasting again cannot finish the stop"
    n.runs(*PLANE)
    n.put("kubelet-wont-stop", "")
    before = len(n.calls("tasks kill"))
    assert "STOPPED " not in n.sh("중지") and len(n.calls("tasks kill")) == before, "killed beside a running kubelet"


def case_stop_halted_node(n):
    # a node that was halted: nothing runs yet, and nobody has started an incident on it
    shutil.rmtree(n.run)
    (n.r / "current").unlink()
    out = n.sh("중지", typed=True)
    assert n.installed() == sorted(MANIFESTS) and "STOPPED " not in out, "STOPPED with every manifest in place"
    assert not n.calls("systemctl stop") and not n.calls("tasks kill"), "stopped something with manifests in place"
    n.run.mkdir()
    (n.r / "current").write_text(f"{n.run}\n")
    shutil.copytree(n.t / "etc/kubernetes", n.run / "kubernetes")
    (n.t / "path/mv").write_text("#!/nonexistent\n")  # the move fails, the runtime query still says nothing runs
    out = n.sh("중지")
    assert n.installed() == sorted(MANIFESTS) and "STOPPED " not in out, "STOPPED although the move failed"


# Blocks that move, delete or start something: pasted into a new shell without the setup block, each does nothing.
DESTRUCTIVE = ("중지", "사고 닫기", "데이터 옮기기", "cold copy", "replay", "복원", "교체", "etcd 시작", "API 시작", "learner 시작",
               "reset", "되돌리기")


def case_no_setup(n):
    for tag in DESTRUCTIVE:
        n.sh(tag, setup=False, typed=True)
        assert n.untouched() and n.installed() == sorted(MANIFESTS), f"[{tag}] acted without the setup block"
        assert not n.calls("mv /") and not n.calls("mv -"), f"[{tag}] moves files without the setup block"
        assert not n.calls("kubeadm reset") and not n.calls("snapshot restore"), f"[{tag}] acted without the setup block"


def case_old_run(n):
    """An incident that was never closed: same image, changed flags or just old."""
    (n.run / "off-0").mkdir()
    assert "STOP:" not in n.sh(), "a running incident is refused"
    flags = n.manifests / "kube-apiserver.yaml"
    flags.write_text("kube-apiserver\n--new-flag\n")
    assert "STOP:" in n.sh(), "a changed flag is accepted after [중지]"
    flags.write_text("kube-apiserver\n")
    old = time.time() - 2 * 86400
    os.utime(n.r / "current", (old, old))
    assert "STOP:" in n.sh(), "a run of two days ago is accepted"


def case_rollback_after_failure(n):
    restore_ready(n)
    n.sh("복원")
    n.sh("교체")
    n.put("restore-fail", "")
    time.sleep(1.1)  # the directory names carry the second
    n.sh("복원")
    n.sh("되돌리기")
    assert n.untouched() and n.installed(), "rollback after a later failed restore leaves no manifests"


def case_cnpg_disk(n):
    base = n.t / "srv/nfs/k8s/database"
    for i, standby in ((1, False), (2, True)):
        data = base / f"narwhal-db-{i}/pgdata"
        (data / "global").mkdir(parents=True)
        (data / "pg_wal").mkdir()
        (data / "global/pg_control").write_text("c")
        data.chmod(0o700)
        os.utime(data / "global/pg_control", (1000000, 1000000))
        (data / f"pg_wal/0000000{3 - i}00000000000000A1").write_text("w")
        if standby:
            (data / "standby.signal").write_text("")
    out = n.sh("CNPG 디스크")
    assert "narwhal-db-1 role=primary wal=0000000200000000000000A1" in out, out
    assert "narwhal-db-2 role=standby wal=0000000100000000000000A1" in out, out
    n.sh("CNPG 제어 파일")
    assert not n.calls(" run --rm"), "pg_controldata without an instance name"
    assert "in production" in n.sh("CNPG 제어 파일", values={"INST": "narwhal-db-1"})
    assert "options=rbind:ro" in n.calls(" run --rm")[0] and "ro," in n.calls("mount -t")[0], "data mounted writable"
    share = base.parent  # the only path on the NFS disk: beside it is master-1's root disk, with etcd
    n.put("free", "1")
    n.sh("CNPG 최후 수단")
    assert not list(share.parent.rglob("cnpg-before-*")), "copy without free space"
    n.put("free", "100000")
    n.sh("CNPG 최후 수단")
    assert not list(share.parent.glob("cnpg-before-*")), "the copy goes to the root disk"
    copies = list(share.glob("cnpg-before-*"))
    assert len(copies) == 1 and (copies[0] / "narwhal-db-1/pgdata/global/pg_control").is_file(), copies
    assert (copies[0] / "narwhal-db-1/pgdata").stat().st_mode & 0o777 == 0o700, "the copy loses the mode"
    # ownership cannot be tested without root; a kept time shows that cp preserves attributes
    assert (copies[0] / "narwhal-db-1/pgdata/global/pg_control").stat().st_mtime == 1000000, "attributes are lost"
    assert any(c.endswith("/srv/nfs/k8s") for c in n.calls("df -Pm")), "space checked on another filesystem"
    assert "cnpg-before" not in n.sh("CNPG 디스크"), "the copy is read as a data directory"


def case_snapshot(n):
    n.put("free", "1")
    n.sh("snapshot")
    assert not n.calls("snapshot save"), "snapshot without free space"
    n.put("free", "100000")
    n.put("bad-hash", "1")
    assert "STOP:" in n.sh("snapshot"), "a damaged snapshot is reported as good"
    (n.t / "bad-hash").unlink()
    (n.t / "calls").write_text("")
    time.sleep(1.1)  # the file name carries the second
    assert "STOP:" not in n.sh("snapshot"), "a good snapshot is refused"
    saved = n.calls("snapshot save")
    assert saved and re.search(r"--command-timeout=60s snapshot save \S+/snapshot-narwhal-master-1-\d{8}T\d{6}Z\.db$",
                               saved[0]), saved


def case_cold_copy(n):
    n.stop_all()
    n.etcd_runs()
    n.sh("cold copy")
    assert not list(n.run.glob("cold-*")), "cold copy of a running etcd"
    (n.t / "tasks").unlink()
    n.put("free", "1")
    n.sh("cold copy")
    assert not list(n.run.glob("cold-*")), "cold copy without free space"
    n.put("free", "100000")
    n.sh("cold copy")
    assert list(n.run.glob("cold-*/member/wal")) and list(n.run.glob("cold-*.tar.gz")) and n.untouched()


def case_replay(n):
    n.stop_all()
    n.sh("cold copy")
    n.etcd_runs()
    n.sh("replay")
    assert not n.calls("etcd --name"), "replay beside a running etcd"
    (n.t / "tasks").unlink()
    n.sh("replay")
    etcd = n.calls("etcd --name")
    assert etcd and "--force-new-cluster" in etcd[0], etcd
    assert re.search(r"--data-dir \S+/run-case/work-", etcd[0]), "replay does not use a copy of the cold copy"
    assert "http" not in etcd[0] and "unix://" in etcd[0], "replay opens a network port"
    assert (n.run / "snapshot").is_file() and n.untouched()


def restore_ready(n):
    n.stop_all()
    (n.run / "snap.db").write_text("snap\n")
    (n.run / "snapshot").write_text(f"{n.run}/snap.db\n")


def case_restore_refused(n):
    restore_ready(n)
    n.etcd_runs()
    n.sh("복원")
    n.etcd_runs("kube-apiserver")
    n.sh("복원")
    (n.t / "tasks").unlink()
    n.put("host", "narwhal-master-2")
    n.sh("복원")
    n.put("host", "narwhal-master-1")
    n.put("free", "1")
    n.sh("복원")
    n.put("free", "100000")
    (n.t / "path/ctr").rename(n.t / "ctr.away")
    n.sh("복원")
    (n.t / "ctr.away").rename(n.t / "path/ctr")
    (n.run / "snapshot").write_text("\n")
    n.sh("복원")
    assert not n.calls("snapshot restore"), n.calls("snapshot restore")
    assert n.untouched()


def case_restore_failed(n):
    restore_ready(n)
    n.put("restore-fail", "")
    (n.run / "restored").write_text("stale\n")
    (n.run / "swapped").write_text("ok\n")
    out = n.sh("복원")
    assert n.calls("snapshot restore") and not (n.run / "restored").exists(), "a failed restore is recorded as done"
    assert "STOP:" in out and "snapshot" in out.split("STOP:")[1], "a failed restore says nothing: " + out
    assert "STOP:" in n.sh("교체"), "swap after a failed restore says nothing"
    n.sh("etcd 시작")
    assert not n.installed(), "etcd is started after a failed restore"
    assert n.untouched() and not n.old_dirs(), "a failed restore moved the live data"


def case_restore(n):
    restore_ready(n)
    n.sh("복원")
    call = n.calls("snapshot restore")[0]
    for part in (r"--data-dir \S+/var/lib/etcd-new-", r"--name narwhal-master-1 ",
                 r"--initial-cluster narwhal-master-1=https://192\.168\.56\.10:2380 ",
                 r"--initial-cluster-token narwhal-restore-\d",
                 r"--initial-advertise-peer-urls https://192\.168\.56\.10:2380 ",
                 r"--bump-revision 1000000000 --mark-compacted"):
        assert re.search(part, call), f"restore lacks {part}: {call}"
    assert n.untouched(), "the restore wrote into the live data directory"
    n.sh("etcd 시작")
    assert not n.installed(), "etcd starts before the swap"
    n.etcd_runs()
    n.sh("교체")
    assert n.untouched(), "swap under a running etcd"
    (n.t / "tasks").unlink()
    n.sh("교체")
    assert n.old_dirs() and (n.live / "member/snap/db").read_text() == "restored\n", "swap lost a directory"
    n.sh("etcd 시작")
    assert n.installed() == ["etcd"], n.installed()

    ok = {"CNPG_OK": "yes"}
    n.put("members", MEMBERS + "\n" + MEMBERS.replace("aa", "bb"))
    n.sh("API 시작", values=ok)
    assert n.installed() == ["etcd"], "the API server starts beside a second member"
    n.put("members", MEMBERS)
    n.put("unhealthy", "")
    n.sh("API 시작", values=ok)
    assert n.installed() == ["etcd"], "the API server starts on an unhealthy etcd"
    (n.t / "unhealthy").unlink()
    n.sh("API 시작", values=ok)
    assert n.installed() == ["etcd", "kube-apiserver", "kube-vip"], n.installed()

    n.sh("controller 0")
    for want in ("scale statefulset argocd-application-controller -n devtools --replicas=0",
                 "scale deployment cnpg-cloudnative-pg -n platform-system --replicas=0",
                 "delete pod -n devtools -l app.kubernetes.io/name=argocd-application-controller",
                 "delete pod -n platform-system -l app.kubernetes.io/name=cloudnative-pg"):
        assert n.calls(want), f"controller 0 lacks {want}"
    assert (n.run / "replicas-cnpg").read_text() == "2\n"
    n.sh("Node 정리")
    deleted = n.calls("delete node")
    assert len(deleted) == 1 and deleted[0].endswith("delete node narwhal-master-2 narwhal-master-3 "
                                                     "--ignore-not-found"), deleted
    n.sh("controller 시작")
    assert n.installed() == sorted(MANIFESTS), n.installed()
    n.sh("복귀")
    assert n.calls("deployment cnpg-cloudnative-pg -n platform-system --replicas=2"), "replicas not restored"

    for path in n.manifests.glob("*.yaml"):
        path.unlink()
    time.sleep(1.1)  # the directory names carry the second
    n.sh("복원")
    n.sh("교체")
    other_key = b"apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nkey: snapshot-key\n"
    (n.t / "home/vagrant/etcd-transfer").write_bytes(other_key)
    n.sh("키 복원")
    assert n.enc.read_bytes() == other_key and not (n.t / "home/vagrant/etcd-transfer").exists()
    n.etcd_runs()
    n.sh("되돌리기")
    assert (n.live / "member/snap/db").read_text() == "restored\n", "rollback under a running etcd"
    assert n.enc.read_bytes() == other_key, "rollback under a running etcd replaced the key"
    (n.t / "tasks").unlink()
    saved = n.run / "kubernetes/enc/encryption-config.yaml"
    saved.rename(saved.with_suffix(".away"))
    n.sh("되돌리기")
    assert (n.live / "member/snap/db").read_text() == "restored\n" and not n.installed() and (n.run / "old-data").exists(), \
        "rollback without the saved key file moved something"
    saved.with_suffix(".away").rename(saved)
    n.sh("되돌리기")
    assert n.untouched(), "rollback does not bring the original data back"
    assert n.enc.read_bytes() == ENC and n.enc.stat().st_mode & 0o777 == 0o600, \
        "rollback does not restore encryption-config.yaml byte for byte"
    enc_idx = max(i for i, c in enumerate(n.calls()) if c.endswith("/etc/kubernetes/enc/encryption-config.yaml"))
    man_idx = max(i for i, c in enumerate(n.calls()) if c.endswith("/etc/kubernetes/manifests/"))
    assert enc_idx < man_idx, "encryption-config.yaml must be restored before the manifests go back"
    assert not (n.run / "swapped").exists() and not (n.run / "old-data").exists(), "the rollback keeps its records"
    assert list(n.live.parent.glob("etcd.failed-*")), "rollback did not keep the restored data"


def case_remove(n):
    n.sh("제거")
    assert not n.calls("member remove"), "member remove without an ID"
    n.sh("제거", values={"ID": "abc"})
    assert n.calls("member remove abc")
    n.etcd_runs()
    n.sh("데이터 옮기기")
    assert n.untouched(), "data moved under a running etcd"
    (n.t / "tasks").unlink()
    n.sh("데이터 옮기기")
    assert n.old_dirs() and not n.live.exists(), "the data is not kept beside"
    n.sh("Node 삭제")
    n.sh("Node 삭제", values={"NODE": "narwhal-master-1"})
    assert not n.calls("delete node"), "Node deleted without a name or for master-1"
    n.sh("Node 삭제", values={"NODE": "narwhal-master-3"})
    assert n.calls("delete node narwhal-master-3 --ignore-not-found")


def case_rejoin_master1(n):
    n.sh("추가")
    assert n.calls("member add narwhal-master-1 --learner --peer-urls=https://192.168.56.10:2380"), n.calls("member")
    n.stop_all()
    n.sh("manifest")
    assert not (n.run / "etcd-rejoin.yaml").exists(), "manifest written without IC"
    cluster = "narwhal-master-2=https://192.168.56.11:2380,narwhal-master-1=https://192.168.56.10:2380"
    n.sh("manifest", values={"IC": cluster})
    want = MANIFEST.replace("--initial-cluster=narwhal-master-1=https://192.168.56.10:2380",
                            f"--initial-cluster={cluster}\n    - --initial-cluster-state=existing")
    assert (n.run / "etcd-rejoin.yaml").read_text() == want, "the rejoin edit changes more or less than it says"
    n.sh("learner 시작")
    assert not n.installed(), "the learner starts on the old data"
    n.live.rename(n.t / "moved")
    n.sh("learner 시작")
    assert n.installed() == ["etcd"]
    n.sh("learner 취소")
    assert not n.calls("member remove"), "member remove without an ID"
    n.sh("learner 취소", values={"NEW_ID": "cc"})
    assert n.calls("member remove cc")
    n.sh("마무리")
    assert n.installed() == sorted(MANIFESTS)


def case_reset(n):
    def refused(why):
        assert not n.calls("kubeadm reset") and n.untouched(), f"reset although {why}"

    own = MANIFEST.replace("master-1", "master-2").replace("56.10", "56.11")
    (n.manifests / "etcd.yaml").write_text(own)
    n.put("host", "narwhal-master-2")
    target = {"TARGET": "narwhal-master-2"}
    n.sh("reset")
    refused("no target is named")
    n.sh("reset", values={"TARGET": "narwhal-master-3"})
    refused("the target is another node")
    n.put("host", "narwhal-master-1")
    n.put("members", "aa, started, other, https://10.0.0.1:2380, x, false")
    n.sh("reset", values={"TARGET": "narwhal-master-1"})
    refused("the target is master-1")
    n.put("members", MEMBERS)
    n.put("host", "narwhal-master-2")
    n.etcd_runs()
    n.sh("reset", values=target)
    refused("etcd runs")
    (n.t / "tasks").unlink()
    n.put("members-fail", "")
    n.sh("reset", values=target)
    refused("the member list failed")
    (n.t / "members-fail").unlink()
    (n.t / "members").write_text("")
    n.sh("reset", values=target)
    refused("the member list is empty")
    n.put("members", MEMBERS + "\nbb, started, narwhal-master-2, https://10.0.0.2:2380, x, false")
    n.sh("reset", values=target)
    refused("the node is still a member")
    n.put("members", MEMBERS + "\nbb, unstarted, , https://192.168.56.11:2380, x, true")
    n.sh("reset", values=target)
    refused("its peer URL is still a member")
    n.put("members", MEMBERS)
    n.sh("reset", values=target)
    assert n.calls("kubeadm reset -f") and n.old_dirs(), "the allowed reset did not move the data and run"


def case_receive(n):
    out = {"OUT": "etcd-a.db"}
    saved = n.t / "home/narwhal-backups/etcd/etcd-a.db"
    n.put("remote", "one")
    n.sh("받기", setup=False)
    assert not n.calls("scp "), "copy without a name"
    n.put("remote-hash", "other")
    assert "OK " not in n.sh("받기", values=out, setup=False) and (n.t / "remote").exists(), "hash mismatch accepted"
    (n.t / "remote-hash").unlink()
    saved.write_text("previous\n")
    refused = n.sh("받기", values=out, setup=False)
    assert saved.read_text() == "previous\n", "a previous backup was overwritten"
    assert "STOP:" in refused and "OK " not in refused, "an existing name is refused without saying why"
    saved.unlink()
    assert "OK " in n.sh("받기", values=out, setup=False) and saved.read_text() == "one\n"
    assert not (n.t / "remote").exists()


CASES = (case_stop_no_api_kubelet, case_stop_timer, case_stop_slow_etcd, case_stop_stuck, case_stop_halted_node, case_old_run, case_rollback_after_failure, case_cnpg_disk, case_diagnosis, case_cnpg, case_export, case_stopped, case_setup, case_stop, case_no_setup, case_snapshot, case_cold_copy, case_replay, case_restore_refused,
         case_restore_failed, case_restore, case_remove, case_rejoin_master1, case_reset, case_receive)


def run_case(code, case):
    with tempfile.TemporaryDirectory() as tmp:
        try:
            case(Node(tmp, dict(code)))
        except (AssertionError, OSError, IndexError, KeyError) as err:
            return f"{case.__name__}: {err!r}"[:400]
    return None


# The tags each case runs; "설정" defines the functions of every block that runs after it.
USES = {case_stop_no_api_kubelet: ("중지",), case_stop_timer: ("중지",), case_stop_slow_etcd: ("중지",), case_stop_stuck: ("중지",), case_stop_halted_node: ("중지",), case_old_run: ("설정",), case_rollback_after_failure: ("되돌리기", "교체", "복원"),
        case_cnpg_disk: ("CNPG 디스크", "CNPG 제어 파일", "CNPG 최후 수단"), case_diagnosis: ("진단",), case_cnpg: ("CNPG 상태", "CNPG 실제", "API 시작", "controller 0"),
        case_export: ("내보내기",), case_stopped: ("설정",), case_setup: ("설정", "사고 시작", "사고 닫기", "snapshot"), case_stop: ("중지",), case_no_setup: DESTRUCTIVE,
        case_snapshot: ("snapshot",),
        case_cold_copy: ("cold copy",), case_replay: ("cold copy", "replay"), case_restore_refused: ("복원",),
        case_restore_failed: ("복원", "교체", "etcd 시작"),
        case_restore: ("복원", "교체", "etcd 시작", "키 복원", "API 시작", "controller 0", "Node 정리", "controller 시작", "복귀", "되돌리기"),
        case_remove: ("제거", "데이터 옮기기", "Node 삭제"), case_rejoin_master1: ("추가", "manifest", "learner 시작", "learner 취소", "마무리"),
        case_reset: ("reset",), case_receive: ("받기",)}


def caught(mutant, fact, code):
    """True if the check turns red on the mutant; code holds the blocks of the unchanged document."""
    try:
        if static(mutant, fact):
            return True
        changed = tagged(section4(mutant))
    except ValueError:
        return True
    tags = {tag for tag in code.keys() | changed.keys() if code.get(tag) != changed.get(tag)}
    return any(run_case(changed, case) for case in CASES
               if tags & set(USES[case]) or ("설정" in tags and case is not case_receive))


def evaluate(doc, fact, pool):
    try:
        errors = static(doc, fact)
        code = tagged(section4(doc))
    except ValueError as err:
        return [f"section 4 not found: {err}"]
    return errors + [e for e in pool.map(lambda case: run_case(code, case), CASES) if e]


# (old, new): each must turn the check red.
MUTATIONS = [
    ("`etcd-narwhal-master-1`", "`etcd-master-1`"),
    ("`192.168.56.12`", "`192.168.56.13`"),
    ("registry.k8s.io/etcd:3.7.3-0", "registry.k8s.io/etcd:3.6.8-0"),
    ('case "$tasks" in TASK*) ;; *) return 1 ;; esac', "true"),
    ('tasks=$(ctr -n k8s.io tasks ls) || return 1', "tasks=$(ctr -n k8s.io tasks ls) || return 0"),
    ('[ -z "$state" ] || [ "$state" = STOPPED ] || return 1', '[ "$state" != RUNNING ] || return 1'),
    ('pod.namespace\\"==kube-system', 'pod.namespace\\"==default'),
    ('  && install -d -m 700 "$OFF" \\\n  && {', '\ninstall -d -m 700 "$OFF"\n{'),
    ('mv /etc/kubernetes/manifests/*.yaml "$OFF/"', "true"),
    ('mv /etc/kubernetes/manifests/*.yaml "$OFF/"', "rm /etc/kubernetes/manifests/*.yaml"),
    ("cp_stopped && sleep 10 && cp_stopped", "cp_stopped"),
    ('CP="kube-vip ', 'CP="'),
    ('CP="kube-vip kube-apiserver kube-controller-manager kube-scheduler etcd"',
     'CP="kube-vip kube-apiserver kube-controller-manager kube-scheduler"'),
    ('ectl member remove "${NEW_ID:?}"', 'mv /etc/kubernetes/manifests/etcd.yaml /tmp/ && ectl member remove "${NEW_ID:?}"'),
    ('tasks kill -s SIGTERM "$id"', 'tasks kill -s SIGKILL "$id"'),
    ('tasks kill -s SIGTERM "$id"', 'tasks kill -a -s SIGTERM "$id"'),
    ("if no_manifests; then\n  # boot-heal", "if true; then\n  # boot-heal"),
    ('  if systemctl stop kubelet; then', '  if true; then'),
    ('  for u in narwhal-boot-heal.timer ', '  for u in '),
    ('  ! systemctl is-enabled --quiet narwhal-boot-heal.timer 2>/dev/null || systemctl start narwhal-boot-heal.timer\n', ''),
    ('! systemctl is-enabled --quiet narwhal-boot-heal.timer 2>/dev/null || ', ''),
    ('  systemctl start kubelet\n  ! ', '  ! '),
    ('[ $((i % 10)) != 1 ] || term "$c"', '[ "$i" != 1 ] || term "$c"'),
    ('        stopped "$c" && break\n        [', '        ['),
    ("manifest가 **옮겨진 상태에서**", "그 상태에서"),
    ('pod.namespace\\"==kube-system") || return 1\n  for id', 'pod.namespace\\"==default") || return 1\n  for id'),
    ('have_space /var/lib/etcd "$R" 2 \\\n  && ', ""),
    ("ectl --command-timeout=60s snapshot save", "ectl snapshot save"),
    ("""  && [ "$(head -c $((n - 32)) "$S" | sha256sum""", """  && true || [ "$(head -c $((n - 32)) "$S" | sha256sum"""),
    ('etcd_stopped && have_space /var/lib/etcd "$RUN" 4', 'have_space /var/lib/etcd "$RUN" 4'),
    ('cp -a /var/lib/etcd "$COLD"', 'mv /var/lib/etcd "$COLD"'),
    ('etcd_stopped && cp -a "$(cat "$RUN/cold")"', 'cp -a "$(cat "$RUN/cold")"'),
    ('--data-dir "$WORK" --force-new-cluster', '--data-dir /var/lib/etcd --force-new-cluster'),
    ('--data-dir "$WORK" --force-new-cluster', '--data-dir "$WORK"'),
    ("--listen-client-urls unix://c:0", "--listen-client-urls http://0.0.0.0:2379"),
    ('rm -f "$RUN/restored" "$RUN/swapped"\n', ""),
    ('[ "$(hostname)" = narwhal-master-1 ] && etcd_stopped && stopped kube-apiserver', "etcd_stopped"),
    ('&& [ -s "$SNAP" ] && [ ! -e "$NEW" ] && have_space "$SNAP" /var/lib 2', ""),
    ('  && echo "$NEW" > "$RUN/restored"', '  ; echo "$NEW" > "$RUN/restored"'),
    ('       --data-dir "$NEW" \\', '       --data-dir /var/lib/etcd \\'),
    ("       --mark-compacted \\\n", ""),
    ('[ -n "$NEW" ] && etcd_stopped && [ -d "$NEW/member/wal" ]', "true"),
    ('[ -s "$RUN/restored" ] || echo', 'true || echo'),
    ('[ -n "$NEW" ] || echo', 'true || echo'),
    ('mv /var/lib/etcd "$OLD" \\\n', 'rm -r /var/lib/etcd \\\n'),
    ('[ "$(cat "${RUN:?}/swapped")" = ok ] && ', ""),
    ('install -m 600 "$RUN/kubernetes/manifests/etcd.yaml" /etc/kubernetes/manifests/etcd.yaml',
     'install -m 600 "$RUN/kubernetes/manifests/"*.yaml /etc/kubernetes/manifests/'),
    ('[ "$(ectl member list | grep -c .)" = 1 ] && ectl endpoint health \\\n  && ', ""),
    ("  && k scale deployment cnpg-cloudnative-pg -n platform-system --replicas=0 \\\n", ""),
    ("k delete node narwhal-master-2 narwhal-master-3", "k delete node --all"),
    ('etcd_stopped && [ -d "${OLD:?}/member/wal" ]', "true"),
    ('ectl member remove "${ID:?}"', 'ectl member remove "$ID"'),
    ("etcd_stopped && [ -d /var/lib/etcd ] && mv", "mv"),
    ('mv /var/lib/etcd "/var/lib/etcd.old-$(now)"\n```', 'rm -rf /var/lib/etcd\n```'),
    ('[ "${NODE:?}" != narwhal-master-1 ] && ', ""),
    (" --learner", ""),
    ('etcd_stopped && [ ! -e /var/lib/etcd ] && grep', "grep"),
    ('[ -n "$TARGET" ] && [ "$TARGET" = "$(hostname)" ] && ', ""),
    ('[ "$TARGET" != narwhal-master-1 ] && etcd_stopped', "true"),
    ('[ -n "$members" ] \\', "true \\"),
    ('! grep -q -e "$TARGET" -e "//${IP:?}:2380" <<< "$members"', "true"),
    ("  && kubeadm reset -f\n", '  && kubeadm reset -f && rm -rf /var/lib/etcd.old-*\n'),
    ('[ -n "$OUT" ] && [ ! -e "$D/$OUT" ] ||', "true ||"),
    ('echo "STOP: OUT이 비었거나', 'true "'),
    ('[ "$(shasum -a 256 < "$D/$OUT")" =', 'true ||  [ "$(shasum -a 256 < "$D/$OUT")" ='),
    ("접속할 수 없는데\n켜져 있을 수 있는 노드는 `vagrant halt`한다.", ""),
    ("API 서버가 하나라도 돌면 restore하지 않는다", "API 서버가 돌아도 restore한다"),
    ("./operations.md#6-worker-노드-추가", "./operations.md"),
    ("](etcd-recovery-cnpg.md)을 연다", "](etcd-recovery.md)을 연다"),
    ("](etcd-recovery-cnpg.md)을 열어", "](etcd-recovery.md)을 열어"),
    ("끝나면 [4절](disaster-recovery.md#4-etcd-클러스터-복구)", "끝나면 [4절](disaster-recovery.md#4-etcd)"),
    ("옛 데이터를 가진 다른 노드가 모두", "다른 노드가 모두"),
    (' "$RUN/old-data" \\\n  && install', ' \\\n  && install'),
    ('rm -f "$RUN/swapped" "$RUN/old-data"', 'rm "$RUN/swapped" "$RUN/old-data"'),
    ('  && install -o root -g root -m 600 "${RUN:?}/kubernetes/enc/encryption-config.yaml" /etc/kubernetes/enc/encryption-config.yaml \\\n', ""),
    ('  && install -o root -g root -m 600 "${RUN:?}/kubernetes/enc/encryption-config.yaml" /etc/kubernetes/enc/encryption-config.yaml \\\n  && mv /var/lib/etcd "/var/lib/etcd.failed-$(now)" \\\n  && mv "$OLD" /var/lib/etcd \\\n',
     '  && mv /var/lib/etcd "/var/lib/etcd.failed-$(now)" \\\n  && mv "$OLD" /var/lib/etcd \\\n  && install -o root -g root -m 600 "${RUN:?}/kubernetes/enc/encryption-config.yaml" /etc/kubernetes/enc/encryption-config.yaml \\\n'),
    ('no_manifests && systemctl is-active', 'systemctl is-active'),
    ('{ no_manifests || mv /etc/kubernetes/manifests/*.yaml "$OFF/"; }', 'mv /etc/kubernetes/manifests/*.yaml "$OFF/"'),
    ('[ -n "$(find "$R/current" -mmin -1440)" ] || ', "true || "),
    ('[ "${f##*/}" = etcd.yaml ] && ls -d', 'ls -d'),
    ('[ ! -f "$d/standby.signal" ] || role=standby', 'true'),
    ('options=rbind:ro', 'options=rbind:rw'),
    ('have_space /srv/nfs/k8s/database /srv/nfs/k8s 1 && ', ""),
    ("COPY=/srv/nfs/k8s/cnpg-before-", "COPY=/srv/nfs/cnpg-before-"),
    ("/srv/nfs/k8s 1 && [ ! -e", "/srv/nfs 1 && [ ! -e"),
    ('cp -a /srv/nfs/k8s/database "$COPY"', 'cp -r /srv/nfs/k8s/database "$COPY"'),
    ('[ -s "$RUN/old-data" ] || ', ""),
    ('[ "$CNPG_OK" = yes ] && ', ""),
    ('[ -z "$stale" ] || ', "true || "),
    ('cmp -s "$f" "$c" || stale=', 'true || stale='),
    ("""[ "$(grep 'image:' "$f")" = "$(grep 'image:' "$c")" ] || stale=""", "true || stale="),
    ('    && mv "$new/kubernetes.partial" "$new/kubernetes" \\\n', '    ; mv "$new/kubernetes.partial" "$new/kubernetes" \\\n'),
    ('[ -s "$RUN/replicas-argo" ] && [ -s "$RUN/replicas-cnpg" ] \\\n  && ', ""),
    ('have_space "${F:?}" /home/vagrant 1 && ', ""),
    ("""grep -h 'database space exceeded' /var/log/pods/kube-system_kube-apiserver-*/kube-apiserver/*.log""",
     "grep -h corrupt /var/log/pods/kube-system_etcd-*/etcd/*.log"),
]


def main() -> int:
    doc = read_doc()
    fact = facts()
    with ThreadPoolExecutor(max_workers=4) as pool:
        errors = evaluate(doc, fact, pool)
        for error in errors:
            print(f"R514: {DOC}: {error}", file=sys.stderr)
        if errors or "--mutation-verify" not in sys.argv:
            return 1 if errors else 0
        start = doc.index("## 4. etcd 클러스터 복구\n\n>")
        code = tagged(section4(doc))

        def survives(mutation):
            old, new = mutation
            where = doc.find(old, start)
            if where < 0:
                return f"mutation source not found: {old!r}"
            if caught(doc[:where] + new + doc[where + len(old):], fact, code):
                return None
            return f"mutation not caught: {old!r} -> {new!r}"

        alive = [line for line in pool.map(survives, MUTATIONS) if line]
        for line in alive:
            print(f"R514: {line}", file=sys.stderr)
    return 1 if alive else 0


if __name__ == "__main__":
    sys.exit(main())
