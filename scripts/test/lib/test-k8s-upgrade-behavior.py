#!/usr/bin/env python3
"""R471b (#977): behavioural harness for scripts/ops/upgrade-k8s.sh with stubbed CLIs."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, timedelta
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback

from hang_timeout import HANG_TIMEOUT, SUCCESS_WAIT

ROOT = Path(__file__).resolve().parents[3]
UPGRADE_SH = ROOT / "scripts/ops/upgrade-k8s.sh"
BASH_BIN = "/bin/bash" if Path("/bin/bash").is_file() else "bash"
GOOD_REL_DATE = (date.today() - timedelta(days=14)).isoformat()
_STOP = threading.Event()  # set on Ctrl-C: the running cases start no further script

APISERVER_YAML_TMPL = """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - name: kube-apiserver
    image: registry.k8s.io/kube-apiserver:{ver}
    command:
    - kube-apiserver
    - --enable-admission-plugins=NodeRestriction
    - --oidc-issuer-url=https://keycloak.local.narwhal.internal/realms/narwhal
    - --oidc-client-id=kubernetes
    - --oidc-username-claim=preferred_username
    - --oidc-groups-claim=groups
    - "--oidc-username-prefix=oidc:"
    - "--oidc-groups-prefix=oidc:"
    - --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt
"""

ETCD_YAML_TMPL = """apiVersion: v1
kind: Pod
metadata:
  name: etcd
  namespace: kube-system
spec:
  containers:
  - name: etcd
    image: registry.k8s.io/etcd:{etcd_ver}
    command:
    - etcd
    - --name={node_name}
    - --initial-advertise-peer-urls=https://{ip}:2380
    - --initial-cluster={node_name}=https://{ip}:2380
    - --advertise-client-urls=https://{ip}:2379
"""

CM_MANIFEST_YAML = """apiVersion: v1
kind: Pod
metadata:
  name: kube-controller-manager
  namespace: kube-system
spec:
  containers:
  - name: kube-controller-manager
    command:
    - kube-controller-manager
    - --profiling=false
"""

CLUSTER_CONFIG_YAML = """apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
kubernetesVersion: v1.35.7
apiServer:
  extraArgs:
  - name: oidc-issuer-url
    value: https://keycloak.local.narwhal.internal/realms/narwhal
  - name: oidc-client-id
    value: kubernetes
  - name: oidc-username-claim
    value: preferred_username
  - name: oidc-groups-claim
    value: groups
  - name: oidc-username-prefix
    value: "oidc:"
  - name: oidc-groups-prefix
    value: "oidc:"
  - name: oidc-ca-file
    value: /etc/kubernetes/pki/oidc-ca.crt
"""

EXISTING_PATCH = """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
  - name: kube-apiserver
    securityContext:
      allowPrivilegeEscalation: false
"""


def saved_snapshot(payload: bytes) -> bytes:
    """What `etcdctl snapshot save` writes: a database of whole 512-byte sectors plus its SHA-256."""
    body = payload.ljust(1024, b"\0")
    return body + hashlib.sha256(body).digest()


def damaged_snapshots(good: bytes) -> dict[str, bytes]:
    odd = good[:1017]  # right hash, impossible size
    return {
        "cut": good[:-100],
        "overwritten": good[:100] + b"X" * 16 + good[116:],
        "no hash": good[:-32],
        "odd size": odd + hashlib.sha256(odd).digest(),
    }


def write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def make_env(root: Path, nodes_spec: list[tuple[str, str, str]], server_url: str = "https://127.0.0.1:6443") -> dict:
    """Create stubbed bin/, cluster state JSON, and node filesystem roots."""
    bindir = root / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    cluster_file = root / "cluster.json"
    log_file = root / "actions.log"
    log_file.write_text("", encoding="utf-8")
    (root / "snap.bin").write_bytes(saved_snapshot(b"FAKE-ETCD-SNAPSHOT"))
    (root / "snap-ctr.bin").write_bytes(saved_snapshot(b"FAKE-ETCD-SNAPSHOT-CTR"))
    state_dir = root / "op-state"
    kubeconfig = root / "kubeconfig"
    kubeconfig.write_text(
        f"apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: {server_url}\n",
        encoding="utf-8",
    )
    verify_script = root / "verify-cluster-stub.sh"
    write_exec(
        verify_script,
        '#!/usr/bin/env bash\nprintf "%s\\n" "${NARWHAL_TOPOLOGY-<unset>}" >> "$STUB_ROOT/verify-topology.log"\nexit "${STUB_VERIFY_RC:-0}"\n',
    )

    nodes_data = []
    for idx, (name, role, ver) in enumerate(nodes_spec):
        minor = ".".join(ver.lstrip("v").split(".")[:2])
        ndir = root / "nodes" / name
        (ndir / "etc/kubernetes/manifests").mkdir(parents=True, exist_ok=True)
        (ndir / "etc/kubernetes/patches").mkdir(parents=True, exist_ok=True)
        (ndir / "etc/kubernetes/pki/etcd").mkdir(parents=True, exist_ok=True)
        (ndir / "etc/kubernetes/.narwhal-tmp").mkdir(parents=True, exist_ok=True)
        (ndir / "etc/apt/keyrings").mkdir(parents=True, exist_ok=True)
        (ndir / "etc/apt/sources.list.d").mkdir(parents=True, exist_ok=True)
        (ndir / "etc/containerd/certs.d").mkdir(parents=True, exist_ok=True)
        (ndir / "var/lib/etcd").mkdir(parents=True, exist_ok=True)
        (ndir / "var/lib/kubelet").mkdir(parents=True, exist_ok=True)
        (ndir / "var/lib/narwhal/k8s-upgrade").mkdir(parents=True, exist_ok=True)
        (ndir / "var/lib/kubelet/config.yaml").write_text("apiVersion: kubelet.config.k8s.io/v1beta1\n", encoding="utf-8")
        (ndir / "var/lib/kubelet/config.yaml").chmod(0o600)
        (ndir / "usr/lib/systemd/system/kubelet.service.d").mkdir(parents=True, exist_ok=True)
        (ndir / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
        for unit_file in (ndir / "usr/lib/systemd/system/kubelet.service", ndir / "usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf"):
            unit_file.write_text("[Service]\n", encoding="utf-8")
            unit_file.chmod(0o600)
        (ndir / "var/lib/kubelet/instance-config.yaml").write_text(f"apiVersion: kubelet.config.k8s.io/v1beta1\n# orig-{name}\n", encoding="utf-8")
        (ndir / "etc/apt/keyrings/kubernetes-apt-keyring.gpg").write_text(f"KEY-{minor}\n", encoding="utf-8")
        (ndir / "etc/apt/sources.list.d/kubernetes.list").write_text(
            f"deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v{minor}/deb/ /\n",
            encoding="utf-8",
        )
        (ndir / "pid.txt").write_text("1001\n", encoding="utf-8")
        (ndir / "images.txt").write_text("", encoding="utf-8")
        (ndir / "pkgs.json").write_text(
            json.dumps({"kubeadm": f"{ver.lstrip('v')}-1.1", "kubelet": f"{ver.lstrip('v')}-1.1", "kubectl": f"{ver.lstrip('v')}-1.1"}),
            encoding="utf-8",
        )
        if role == "control-plane":
            (ndir / "etc/kubernetes/manifests/kube-apiserver.yaml").write_text(
                APISERVER_YAML_TMPL.format(ver=ver), encoding="utf-8"
            )
            (ndir / "etc/kubernetes/manifests/etcd.yaml").write_text(
                ETCD_YAML_TMPL.format(etcd_ver="3.5.16-0", node_name=name, ip=f"192.168.56.{10 + idx}"), encoding="utf-8"
            )
            (ndir / "etc/kubernetes/manifests/kube-controller-manager.yaml").write_text(CM_MANIFEST_YAML, encoding="utf-8")
            (ndir / "etc/kubernetes/patches/kube-apiserver+strategic.yaml").write_text(EXISTING_PATCH, encoding="utf-8")
            (ndir / "etc/kubernetes/pki/oidc-ca.crt").write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8")
            for cert_name in ("ca.crt", "server.crt", "server.key"):
                (ndir / "etc/kubernetes/pki/etcd" / cert_name).write_text(f"FAKE-{cert_name}\n", encoding="utf-8")
        labels = {"node-role.kubernetes.io/control-plane": ""} if role == "control-plane" else {}
        nodes_data.append({"name": name, "role": role, "labels": labels, "version": ver, "ready": True, "cordoned": False, "taints": []})

    cluster = {
        "serverUrl": server_url,
        "serverVersion": nodes_spec[0][2],
        "nodes": nodes_data,
        "kubeadmConfig": CLUSTER_CONFIG_YAML,
        "kubeadmConfigRv": "10",
        "metrics": "# TYPE apiserver_requested_deprecated_apis gauge\n",
        "veleroBackups": [],
        "cisCronJobs": [],
        "cisRecords": {},
        "reportCm": None,
        "reportCmRv": 0,
    }
    cluster_file.write_text(json.dumps(cluster, indent=2), encoding="utf-8")

    write_exec(bindir / "sudo", r'''#!/usr/bin/env bash
if [[ "${1:-}" == "-n" ]]; then shift; fi
exec "$@"
''')

    # Stub ssh: mirrors OpenSSH by running the joined command via bash -c (so printf %q is really tested!)
    write_exec(bindir / "ssh", r'''#!/usr/bin/env python3
import os, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
assert "BatchMode=yes" in args and "StrictHostKeyChecking=yes" in args, f"bad ssh args: {args}"
host_idx = next(i for i, a in enumerate(args) if "@" in a and not a.startswith("-"))
host = args[host_idx].split("@", 1)[1]
root = Path(os.environ["STUB_ROOT"]) / "nodes" / host
cmd_str = " ".join(args[host_idx + 1:])
stdin_text = sys.stdin.read()

replacements = [
    ("/etc/kubernetes/manifests", str(root / "etc/kubernetes/manifests")),
    ("/etc/kubernetes/patches", str(root / "etc/kubernetes/patches")),
    ("/etc/kubernetes/pki", str(root / "etc/kubernetes/pki")),
    ("/etc/kubernetes/.narwhal-tmp", str(root / "etc/kubernetes/.narwhal-tmp")),
    ("/var/lib/kubelet/config.yaml", str(root / "var/lib/kubelet/config.yaml")),
    ("/var/lib/kubelet/instance-config.yaml", str(root / "var/lib/kubelet/instance-config.yaml")),
    ("/var/lib/narwhal/k8s-upgrade", str(root / "var/lib/narwhal/k8s-upgrade")),
    ("/var/lib/etcd", str(root / "var/lib/etcd")),
    ("/etc/apt/keyrings", str(root / "etc/apt/keyrings")),
    ("/etc/apt/sources.list.d", str(root / "etc/apt/sources.list.d")),
    ("/etc/containerd/certs.d", str(root / "etc/containerd/certs.d")),
    ("/usr/lib/systemd/system", str(root / "usr/lib/systemd/system")),
    ("/etc/systemd/system", str(root / "etc/systemd/system")),
    ("/usr/local/bin/crictl", str(root / "usr/local/bin/crictl")),
    ("/usr/bin/crictl", str(root / "usr/bin/crictl")),
    ("/usr/bin/ctr", str(root / "usr/bin/ctr")),
]
stdin_text = stdin_text.replace('export PATH="${PATH}:/usr/local/bin"', 'export PATH="${PATH}"')
for old, new in replacements:
    cmd_str = cmd_str.replace(old, new)
    stdin_text = stdin_text.replace(old, new)

env = dict(os.environ, STUB_NODE=host, STUB_NODE_DIR=str(root))
res = subprocess.run(["bash", "-c", cmd_str], input=stdin_text, text=True, capture_output=True, env=env)
out, err = res.stdout, res.stderr
for old, new in replacements:
    out = out.replace(new, old)
    err = err.replace(new, old)
sys.stdout.write(out)
sys.stderr.write(err)
sys.exit(res.returncode)
''')

    write_exec(bindir / "stat", r'''#!/usr/bin/env python3
import os, sys
if len(sys.argv) == 4 and sys.argv[1] == "-c":
    fmt, p = sys.argv[2], sys.argv[3]
    st = os.stat(p)
    if fmt == "%u %g %a":
        uid, gid, mode = 0, 0, st.st_mode & 0o777
        # STUB_STAT_OVERRIDE="path=uid:gid:octalmode;..." simulates real node ownership
        for ent in os.environ.get("STUB_STAT_OVERRIDE", "").split(";"):
            if "=" in ent and ent.split("=", 1)[0] == p:
                u, g, m = ent.split("=", 1)[1].split(":")
                uid, gid, mode = int(u), int(g), int(m, 8)
        print(f"{uid} {gid} {mode:o}")
        sys.exit(0)
    if fmt == "%d":
        print(st.st_dev)
        sys.exit(0)
    if fmt == "%s":
        print(st.st_size)
        sys.exit(0)
sys.exit(2)
''')

    write_exec(bindir / "install", r'''#!/usr/bin/env python3
import os, shutil, sys
args = sys.argv[1:]
mode = None
is_dir = False
pos = []
i = 0
while i < len(args):
    a = args[i]
    if a == "-d":
        is_dir = True; i += 1
    elif a in ("-o", "-g"):
        i += 2
    elif a == "-m":
        mode = int(args[i + 1], 8); i += 2
    else:
        pos.append(a); i += 1
if is_dir:
    for d in pos:
        os.makedirs(d, exist_ok=True)
        if mode is not None:
            os.chmod(d, mode)
else:
    src, dst = pos[0], pos[1]
    shutil.copyfile(src, dst)
    if mode is not None:
        os.chmod(dst, mode)
''')

    write_exec(bindir / "chown", "#!/usr/bin/env bash\nexit 0\n")
    # STUB_DF_LOW_FOR=<substring>: report 10 MiB free for any path containing it (L1: /var/lib/etcd staging).
    write_exec(bindir / "df", r'''#!/usr/bin/env bash
avail=15000
if [[ -n "${STUB_DF_LOW_FOR:-}" && "$*" == *"${STUB_DF_LOW_FOR}"* ]]; then avail=10; fi
echo 'Filesystem 1048576-blocks Used Available Capacity Mounted on'
echo "/dev/root 20000 5000 ${avail} 25% /"
''')

    # Node-side lock/detach tools (macOS has neither flock nor systemd-run): same contract as util-linux/systemd.
    write_exec(bindir / "flock", r'''#!/usr/bin/env python3
import fcntl, os, sys
a = sys.argv[1:]
nb, code = False, 1
while a and a[0].startswith("-"):
    if a[0] == "-n":
        nb = True; a = a[1:]
    elif a[0] == "-E":
        code = int(a[1]); a = a[2:]
    else:
        sys.exit(64)
fd = os.open(a[0], os.O_CREAT | os.O_RDWR, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nb else 0))
except BlockingIOError:
    sys.exit(code)
os.set_inheritable(fd, True)
os.execvp(a[1], a[1:])
''')
    write_exec(bindir / "systemd-run", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
a = sys.argv[1:]
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"systemd-run {os.environ.get('STUB_NODE','')} {' '.join(a[:6])}\n")
while a and a[0].startswith("--"):
    a = a[1:]
os.execvp(a[0], a)
''')
    write_exec(bindir / "setsid", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
a = sys.argv[1:]
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"setsid {os.environ.get('STUB_NODE','')} {' '.join(a[:3])}\n")
while a and a[0].startswith("-"):
    a = a[1:]
os.execvp(a[0], a)
''')
    # STUB_DPKG_AUDIT_NODE=<node>: `dpkg --audit` reports a half-configured package on that node.
    write_exec(bindir / "dpkg", r'''#!/usr/bin/env bash
if [[ "${1:-}" == "--audit" && "${STUB_DPKG_AUDIT_NODE:-}" == "${STUB_NODE:-}" ]]; then
  echo "The following packages are only half configured, probably due to problems configuring them the first time:"
  echo " kubelet               half-configured"
fi
exit 0
''')
    write_exec(bindir / "gpg", "#!/usr/bin/env bash\nexit 0\n")

    write_exec(bindir / "pgrep", r'''#!/usr/bin/env python3
import os
from pathlib import Path
p = Path(os.environ["STUB_NODE_DIR"]) / "pid.txt"
print(p.read_text().strip())
''')

    write_exec(bindir / "crictl", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
node = os.environ.get("STUB_NODE", "")
ndir = Path(os.environ["STUB_NODE_DIR"])
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"crictl {node} {' '.join(sys.argv[1:])}\n")
if sys.argv[1:2] == ["inspecti"]:
    img = sys.argv[2]
    local_imgs = set((ndir / "images.txt").read_text().splitlines())
    local_imgs |= set(x.strip() for x in os.environ.get("STUB_LOCAL_IMAGES", "").split(",") if x.strip())
    sys.exit(0 if img in local_imgs else 1)
sys.exit(0)
''')

    write_exec(bindir / "curl", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = " ".join(sys.argv[1:])
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"curl {os.environ.get('STUB_NODE','host')} {args}\n")
if "/readyz" in args:
    n_fail = int(os.environ.get("STUB_NODE_READYZ_FAIL_FIRST", "0"))
    if n_fail > 0:
        cnt = Path(os.environ["STUB_ROOT"]) / "node-readyz-count.txt"
        seen = int(cnt.read_text()) if cnt.is_file() else 0
        cnt.write_text(str(seen + 1))
        if seen < n_fail:
            sys.exit(7)
    print("ok")
    sys.exit(0)
if "/manifests/" in args:
    import re
    url = sys.argv[-1]
    if not re.fullmatch(r"https?://[A-Za-z0-9._:-]+/[A-Za-z0-9._/:-]+", url):
        print(f"curl: (3) URL rejected: {url}", file=sys.stderr)
        sys.exit(3)
    missing = os.environ.get("STUB_MISSING_IMAGE", "")
    if missing and missing in args:
        sys.exit(22)
    if os.environ.get("STUB_HEAD_FAIL") == "1":
        sys.exit(22)
    sys.exit(0)
if "pkgs.k8s.io" in args and "/Packages" in args:
    if os.environ.get("STUB_ONLINE_MISSING_PKG"):
        sys.exit(22)
    ver = os.environ.get("STUB_OFFERED_VER", "1.35.8-1.1,1.36.0-1.1")
    for v in [x.strip() for x in ver.split(",") if x.strip()]:
        for pkg in ("kubeadm", "kubelet", "kubectl"):
            print(f"Package: {pkg}\nVersion: {v}\n")
    sys.exit(0)
sys.exit(0)
''')

    write_exec(bindir / "apt-cache", r'''#!/usr/bin/env python3
import os, re, sys
from pathlib import Path
pkg = sys.argv[2]
if os.environ.get("STUB_APT_FROM_SOURCES") == "1":
    ndir = Path(os.environ["STUB_NODE_DIR"])
    src = ndir / "etc/apt/sources.list.d/kubernetes.list"
    txt = src.read_text() if src.is_file() else ""
    m = re.search(r"/v([0-9]+\.[0-9]+)/deb/", txt)
    minor = m.group(1) if m else "1.35"
    offered = "1.36.0-1.1" if minor == "1.36" else "1.35.8-1.1,1.35.7-1.1"
else:
    offered = os.environ.get("STUB_APT_OFFERED", "1.35.8-1.1,1.35.7-1.1,1.36.0-1.1")
for v in [x.strip() for x in offered.split(",") if x.strip()]:
    print(f" {pkg} | {v} | https://repo/ Packages")
''')

    write_exec(bindir / "apt-mark", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"apt-mark {os.environ.get('STUB_NODE','')} {' '.join(sys.argv[1:])}\n")
''')

    write_exec(bindir / "apt-get", r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
node = os.environ.get("STUB_NODE", "")
ndir = Path(os.environ["STUB_NODE_DIR"])
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"apt-get {node} {' '.join(sys.argv[1:])}\n")
    fh.write(f"apt-env {node} DEBIAN_FRONTEND={os.environ.get('DEBIAN_FRONTEND', '')}\n")
if "install" in sys.argv[1:]:
    if os.environ.get("STUB_FAIL_KUBELET_NODE") == node and any(t.startswith("kubelet=") for t in sys.argv[1:]):
        print(f"injected kubelet install failure on {node}", file=sys.stderr)
        sys.exit(1)
    pkgs = json.loads((ndir / "pkgs.json").read_text())
    for tok in sys.argv[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            if k in pkgs:
                pkgs[k] = v
    (ndir / "pkgs.json").write_text(json.dumps(pkgs))
    if os.environ.get("STUB_APT_RESET_MODES") == "1":
        for rel in ("usr/lib/systemd/system/kubelet.service", "usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf"):
            (ndir / rel).chmod(0o644)
''')

    write_exec(bindir / "dpkg-query", r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
pkgs = json.loads((Path(os.environ["STUB_NODE_DIR"]) / "pkgs.json").read_text())
names = [a for a in sys.argv[1:] if not a.startswith("-")]
for name in names:
    if name not in pkgs:
        sys.exit(1)
    print(pkgs[name])
''')

    write_exec(bindir / "systemctl", r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
node = os.environ.get("STUB_NODE", "")
root = Path(os.environ["STUB_ROOT"])
with open(root / "actions.log", "a") as fh:
    fh.write(f"systemctl {node} {' '.join(sys.argv[1:])}\n")
HU = "narwhal-harden-node-files.service"
if sys.argv[1:] == ["cat", HU]:
    sys.exit(1 if os.environ.get("STUB_NO_HARDEN_UNIT") == "1" else 0)
if sys.argv[1:] == ["start", HU]:
    if os.environ.get("STUB_HARDEN_FAIL") == "1":
        sys.exit(1)
    if os.environ.get("STUB_HARDEN_NOOP") != "1":
        for rel in ("usr/lib/systemd/system/kubelet.service", "usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf"):
            (Path(os.environ["STUB_NODE_DIR"]) / rel).chmod(0o600)
    sys.exit(0)
if sys.argv[1:] == ["restart", "kubelet"]:
    pkgs = json.loads((Path(os.environ["STUB_NODE_DIR"]) / "pkgs.json").read_text())
    kver = "v" + pkgs["kubelet"].split("-")[0]
    cpath = root / "cluster.json"
    c = json.loads(cpath.read_text())
    for n in c["nodes"]:
        if n["name"] == node:
            n["version"] = kver
    cpath.write_text(json.dumps(c, indent=2))
''')

    write_exec(bindir / "kubeadm", r'''#!/usr/bin/env python3
import json, os, re, sys
from pathlib import Path

node = os.environ.get("STUB_NODE", "")
ndir = Path(os.environ["STUB_NODE_DIR"])
root = Path(os.environ["STUB_ROOT"])
with open(root / "actions.log", "a") as fh:
    fh.write(f"kubeadm {node} {' '.join(sys.argv[1:])}\n")

if sys.argv[1:3] == ["config", "images"] and len(sys.argv) >= 5 and sys.argv[3] == "list":
    tgt = sys.argv[-1]
    if os.environ.get("STUB_KUBEADM_STDERR_WARN") == "1":
        print(f"W1209 10:00:00.123456 12345 version.go:108] could not fetch a Kubernetes version from the internet: falling back to {tgt}", file=sys.stderr)
    etcd_ver = "3.6.0-0" if tgt.startswith("v1.36.") else "3.5.16-0"
    print(f"registry.k8s.io/kube-apiserver:{tgt}")
    print(f"registry.k8s.io/kube-controller-manager:{tgt}")
    print(f"registry.k8s.io/kube-scheduler:{tgt}")
    print(f"registry.k8s.io/etcd:{etcd_ver}")
    sys.exit(0)

if sys.argv[1:3] == ["config", "images"] and len(sys.argv) >= 5 and sys.argv[3] == "pull":
    tgt = sys.argv[-1]
    etcd_ver = "3.6.0-0" if tgt.startswith("v1.36.") else "3.5.16-0"
    imgs = [
        f"registry.k8s.io/kube-apiserver:{tgt}",
        f"registry.k8s.io/kube-controller-manager:{tgt}",
        f"registry.k8s.io/kube-scheduler:{tgt}",
        f"registry.k8s.io/etcd:{etcd_ver}",
    ]
    (ndir / "images.txt").write_text("\n".join(imgs) + "\n")
    sys.exit(0)

if os.environ.get("STUB_FAIL_NODE") == node:
    print(f"injected kubeadm failure on {node}", file=sys.stderr)
    sys.exit(1)

kf_first = int(os.environ.get("STUB_KUBEADM_FAIL_FIRST", "0"))
kf_fail_now = False
if kf_first > 0 and sys.argv[1:2] == ["upgrade"] and sys.argv[2:3] in (["apply"], ["node"]):
    kf_cnt = ndir / "kubeadm-upgrade-count.txt"
    kf_seen = int(kf_cnt.read_text()) if kf_cnt.is_file() else 0
    kf_cnt.write_text(str(kf_seen + 1))
    kf_fail_now = kf_seen < kf_first
    if kf_fail_now and os.environ.get("STUB_KUBEADM_FAIL_AFTER_CHANGE") != "1":
        print('error execution phase control-plane: couldn\'t complete the static pod upgrade: fatal error creating etcd client: could not retrieve the list of etcd endpoints: Get "https://192.168.56.100:6443/api/v1/namespaces/kube-system/..."', file=sys.stderr)
        sys.exit(1)

if os.environ.get("STUB_SLEEP_KUBEADM_NODE") == node and sys.argv[1:3] in (["upgrade", "apply"], ["upgrade", "node"]):
    import time
    time.sleep(float(os.environ.get("STUB_SLEEP_KUBEADM_SECS", "5")))

def update_cp_manifests(tgt: str) -> bool:
    ap_path = ndir / "etc/kubernetes/manifests/kube-apiserver.yaml"
    if not ap_path.is_file():
        return False
    old_ap = ap_path.read_text()
    new_ap = re.sub(r"(image:\s*registry\.k8s\.io/kube-apiserver:)v[0-9]+\.[0-9]+\.[0-9]+", rf"\g<1>{tgt}", old_ap)
    changed = (new_ap != old_ap)
    if changed:
        ap_path.write_text(new_ap)
    etcd_path = ndir / "etc/kubernetes/manifests/etcd.yaml"
    if etcd_path.is_file():
        etcd_ver = "3.6.0-0" if tgt.startswith("v1.36.") else "3.5.16-0"
        old_et = etcd_path.read_text()
        new_et = re.sub(r"(image:\s*registry\.k8s\.io/etcd:)[^\s]+", rf"\g<1>{etcd_ver}", old_et)
        if new_et != old_et:
            etcd_path.write_text(new_et)
    return changed

if sys.argv[1:3] == ["upgrade", "apply"]:
    tgt = sys.argv[3]
    cpath = root / "cluster.json"
    c = json.loads(cpath.read_text())
    c["serverVersion"] = tgt
    cpath.write_text(json.dumps(c, indent=2))
    if update_cp_manifests(tgt) and os.environ.get("STUB_FREEZE_PID") != node:
        pid = int((ndir / "pid.txt").read_text().strip()) + 1
        (ndir / "pid.txt").write_text(f"{pid}\n")
elif sys.argv[1:3] == ["upgrade", "node"]:
    c = json.loads((root / "cluster.json").read_text())
    tgt = c["serverVersion"]
    if update_cp_manifests(tgt) and os.environ.get("STUB_FREEZE_PID") != node:
        pid = int((ndir / "pid.txt").read_text().strip()) + 1
        (ndir / "pid.txt").write_text(f"{pid}\n")
if kf_fail_now:
    print("error execution phase: transient failure after the static pod changed", file=sys.stderr)
    sys.exit(1)
''')

    write_exec(bindir / "etcdctl", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"etcdctl {os.environ.get('STUB_NODE','')} {' '.join(sys.argv[1:])}\n")
if "snapshot" in sys.argv and "save" in sys.argv:
    out = Path(sys.argv[sys.argv.index("save") + 1])
    out.write_bytes((Path(os.environ["STUB_ROOT"]) / "snap.bin").read_bytes())
''')

    write_exec(bindir / "etcdutl", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
if sys.argv[1:3] == ["snapshot", "status"] and len(sys.argv) >= 4:
    p = Path(sys.argv[3])
    if p.is_file() and p.stat().st_size > 0:
        print("403283d1, 1, 10, 4.1 kB")
        sys.exit(0)
    print(f"Error: invalid snapshot {p}", file=sys.stderr)
    sys.exit(1)
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"etcdutl-EXECUTED {' '.join(sys.argv[1:])}\n")
print("ERROR: etcdutl must NEVER be executed automatically!", file=sys.stderr)
sys.exit(99)
''')

    write_exec(bindir / "ctr", r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path

node = os.environ.get("STUB_NODE", "")
ndir = Path(os.environ["STUB_NODE_DIR"])
a = sys.argv[1:]
with open(Path(os.environ["STUB_ROOT"]) / "actions.log", "a") as fh:
    fh.write(f"ctr {node} {' '.join(a)}\n")

assert a[:2] == ["-n", "k8s.io"], f"ctr must use -n k8s.io: {a}"

if a[2] in ("images", "image") and a[3:4] == ["ls"]:
    local_imgs = [x.strip() for x in (ndir / "images.txt").read_text().splitlines() if x.strip()]
    local_imgs.extend(x.strip() for x in os.environ.get("STUB_LOCAL_IMAGES", "").split(",") if x.strip())
    for img in sorted(set(local_imgs)):
        print(img)
    sys.exit(0)

if a[2:4] == ["containers", "ls"]:
    assert "-q" in a[4:-1], f"expected -q in ctr containers ls: {a}"
    flt_raw = a[-1]
    flt = dict(part.split("==", 1) for part in flt_raw.split(",") if "==" in part)
    comp = flt.get('labels."io.kubernetes.container.name"')
    ns = flt.get('labels."io.kubernetes.pod.namespace"')
    pod = flt.get('labels."io.kubernetes.pod.name"')
    assert comp == "etcd", f"unexpected container filter: {flt_raw}"
    # Decoys first: platform-system/apisix-etcd (RUNNING) and an exited kube-system etcd container (STOPPED).
    if ns in (None, "platform-system") and pod in (None, "apisix-etcd-0"):
        print("decoy-apisix-etcd")
    if ns in (None, "kube-system") and pod in (None, f"etcd-{node}"):
        print("etcd-stopped-old")
        if os.environ.get("STUB_CTR_NO_ETCD_CONTAINER") != "1":
            print(f"etcd-running-{node}")
    sys.exit(0)

if a[2] in ("tasks", "task") and a[3:4] == ["ls"]:
    print("TASK    PID    STATUS")
    print("decoy-apisix-etcd    2100    RUNNING")
    print("etcd-stopped-old    2101    STOPPED")
    state = "STOPPED" if os.environ.get("STUB_CTR_NO_RUNNING_ETCD") == "1" else "RUNNING"
    print(f"etcd-running-{node}    2102    {state}")
    sys.exit(0)

if a[2] in ("tasks", "task") and a[3:4] == ["exec"]:
    assert a[4] == "--exec-id" and a[5], f"missing --exec-id in ctr tasks exec: {a}"
    exec_id = a[5]
    ids_file = ndir / "ctr-exec-ids.txt"
    used_ids = set(ids_file.read_text().splitlines()) if ids_file.is_file() else set()
    assert exec_id not in used_ids, f"duplicate ctr --exec-id {exec_id}"
    used_ids.add(exec_id)
    ids_file.write_text("\n".join(sorted(used_ids)) + "\n")
    cid = a[6]
    cmd = a[7:]
    if cid != f"etcd-running-{node}" or os.environ.get("STUB_CTR_NO_RUNNING_ETCD") == "1":
        print(f"ctr: cannot exec in non-running or decoy container {cid}", file=sys.stderr)
        sys.exit(1)
    assert cmd and cmd[0] in ("/usr/local/bin/etcdctl", "/usr/local/bin/etcdutl"), f"distroless etcd has only etcdctl/etcdutl, got {cmd}"
    if cmd[0] == "/usr/local/bin/etcdctl" and "snapshot" in cmd and "save" in cmd:
        assert "--endpoints=https://127.0.0.1:2379" in cmd, f"missing endpoint in {cmd}"
        for flag, cname in (("--cacert=", "ca.crt"), ("--cert=", "server.crt"), ("--key=", "server.key")):
            cpath = ndir / "etc/kubernetes/pki/etcd" / cname
            assert cpath.is_file() and f"{flag}{cpath}" in cmd, f"missing {flag}{cpath} in {cmd}"
        save_target = Path(cmd[cmd.index("save") + 1])
        assert save_target.parent == (ndir / "var/lib/etcd"), f"snapshot must stage in /var/lib/etcd, got {save_target}"
        if os.environ.get("STUB_CTR_SNAP_SAVE_FAIL") == "1":
            save_target.write_bytes(b"PARTIAL-SNAP")
            print("Error: injected etcdctl snapshot save failure", file=sys.stderr)
            sys.exit(1)
        if os.environ.get("STUB_CTR_SNAP_CORRUPT") == "1":
            save_target.write_bytes(b"CORRUPT-SNAP")
            sys.exit(0)
        save_target.write_bytes((Path(os.environ["STUB_ROOT"]) / "snap-ctr.bin").read_bytes())
        sys.exit(0)
    if cmd[0] == "/usr/local/bin/etcdutl" and cmd[1:3] == ["snapshot", "status"]:
        if os.environ.get("STUB_CTR_NO_ETCDUTL") == "1":
            print('OCI runtime exec failed: exec: "/usr/local/bin/etcdutl": stat /usr/local/bin/etcdutl: no such file or directory', file=sys.stderr)
            sys.exit(126)
        st_target = Path(cmd[3])
        assert st_target.parent == (ndir / "var/lib/etcd") and st_target.is_file(), f"missing staged snapshot {st_target}"
        if st_target.read_bytes() == b"CORRUPT-SNAP":
            print("Error: snapshot file hash mismatch", file=sys.stderr)
            sys.exit(1)
        print("403283d1, 1845, 1234, 4.1 MB")
        sys.exit(0)
    if cmd[0] == "/usr/local/bin/etcdctl" and "snapshot" in cmd and "status" in cmd:
        if os.environ.get("STUB_CTR_NO_ETCDCTL_STATUS") == "1":
            print('Error: unknown command "status" for "etcdctl snapshot"', file=sys.stderr)
            sys.exit(1)
        st_target = Path(cmd[cmd.index("status") + 1])
        if not st_target.is_file() or st_target.read_bytes() == b"CORRUPT-SNAP":
            print("Error: invalid snapshot", file=sys.stderr)
            sys.exit(1)
        print("403283d1, 1845, 1234, 4.1 MB")
        sys.exit(0)
    sys.exit(f"unhandled ctr tasks exec cmd: {cmd}")

sys.exit(f"unhandled ctr args: {a}")
''')

    write_exec(bindir / "kubectl", r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

root = Path(os.environ["STUB_ROOT"])
cpath = root / "cluster.json"
c = json.loads(cpath.read_text())
args = sys.argv[1:]
clean = []
i = 0
ns = "default"
while i < len(args):
    a = args[i]
    if a in ("--kubeconfig", "--request-timeout"):
        i += 2
    elif a.startswith("--request-timeout="):
        i += 1
    elif a in ("-n", "--namespace"):
        ns = args[i + 1]; i += 2
    else:
        clean.append(a); i += 1

def log(msg):
    with open(root / "actions.log", "a") as fh:
        fh.write(f"kubectl {msg}\n")

if clean[:2] == ["config", "view"]:
    sys.stdout.write(c.get("serverUrl", "https://127.0.0.1:6443"))
    sys.exit(0)

if clean[:1] == ["version"]:
    print(json.dumps({"serverVersion": {"gitVersion": c["serverVersion"]}}))
    sys.exit(0)

if clean[:2] == ["get", "--raw"] and clean[2] == "/metrics":
    sys.stdout.write(c["metrics"])
    sys.exit(0)

if clean[:2] == ["get", "--raw"] and clean[2] == "/readyz":
    if os.environ.get("STUB_READYZ_FAIL") == "1":
        print("api unavailable", file=sys.stderr)
        sys.exit(1)
    fail_cnt = int(os.environ.get("STUB_READYZ_FAIL_COUNT", "0"))
    if fail_cnt > 0:
        cnt_file = root / "readyz-attempts.txt"
        seen = int(cnt_file.read_text().strip()) if cnt_file.is_file() else 0
        cnt_file.write_text(str(seen + 1))
        if seen < fail_cnt:
            print("api transiently unavailable", file=sys.stderr)
            sys.exit(1)
    sys.stdout.write("ok")
    sys.exit(0)

if clean[:2] == ["get", "nodes"]:
    items = []
    for n in c["nodes"]:
        items.append({
            "metadata": {"name": n["name"], "labels": n["labels"]},
            "spec": {"unschedulable": bool(n.get("cordoned", False)), "taints": n.get("taints") or []},
            "status": {
                "nodeInfo": {"kubeletVersion": n["version"]},
                "conditions": [{"type": "Ready", "status": "True" if n["ready"] else "False"}],
            },
        })
    print(json.dumps({"items": items}))
    sys.exit(0)

if clean[:2] == ["get", "node"]:
    name = clean[2]
    n = next(x for x in c["nodes"] if x["name"] == name)
    print(json.dumps({
        "metadata": {"name": n["name"], "labels": n["labels"]},
        "spec": {"unschedulable": bool(n.get("cordoned", False)), "taints": n.get("taints") or []},
        "status": {
            "nodeInfo": {"kubeletVersion": n["version"]},
            "conditions": [{"type": "Ready", "status": "True" if n["ready"] else "False"}],
        },
    }))
    sys.exit(0)

if clean[:2] == ["get", "pods"] and ns == "kube-system":
    import re
    items = []
    for n in c["nodes"]:
        if n["role"] != "control-plane":
            continue
        ap_path = root / "nodes" / n["name"] / "etc/kubernetes/manifests/kube-apiserver.yaml"
        img = f"registry.k8s.io/kube-apiserver:{c['serverVersion']}"
        if ap_path.is_file():
            m = re.search(r"^\s*image:\s*(\S+)", ap_path.read_text(), re.M)
            if m:
                img = m.group(1).strip("'\"")
        items.append({
            "metadata": {"name": f"kube-apiserver-{n['name']}"},
            "spec": {"containers": [{"name": "kube-apiserver", "image": img}]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        })
    # STUB_MIRROR_NOTREADY_READS=N: the first N reads see the mirror pods not Ready (static-pod restart window).
    reads_f = root / "mirror-reads"
    reads = int(reads_f.read_text()) if reads_f.exists() else 0
    reads_f.write_text(str(reads + 1))
    if reads < int(os.environ.get("STUB_MIRROR_NOTREADY_READS", "0")):
        for it in items:
            it["status"]["conditions"][0]["status"] = "False"
    print(json.dumps({"items": items}))
    sys.exit(0)

if clean[:2] == ["get", "backups.velero.io"]:
    print(json.dumps({"items": c["veleroBackups"]}))
    sys.exit(0)

if clean[:2] == ["get", "cronjobs"] and ns == "security-system":
    items = [{"metadata": {"name": name}} for name in c.get("cisCronJobs", [])]
    print(json.dumps({"items": items}))
    sys.exit(0)

if clean[:2] == ["create", "job"] and ns == "security-system":
    log(" ".join(clean))
    from_arg = next(a for a in clean if a.startswith("--from="))
    cj = from_arg.split("/", 1)[1]
    cm_name = f"{cj}-latest"
    if os.environ.get("STUB_KUBE_BENCH_REGRESS") == "1":
        rec = {
            "node": "master-1", "status": "complete", "kubernetesVersion": c["serverVersion"],
            "totals": {"pass": 9, "fail": 2},
            "results": [{"controlId": "1.1.1", "status": "FAIL"}, {"controlId": "1.2.1", "status": "FAIL"}],
        }
    else:
        rec = {
            "node": "master-1", "status": "complete", "kubernetesVersion": c["serverVersion"],
            "totals": {"pass": 10, "fail": 1},
            "results": [{"controlId": "1.1.1", "status": "FAIL"}],
        }
    c.setdefault("cisRecords", {})[cm_name] = json.dumps(rec)
    cpath.write_text(json.dumps(c, indent=2))
    sys.exit(0)

if clean[:1] == ["patch"] and ns == "security-system" and clean[1].startswith("job/"):
    log(" ".join(clean))
    sys.exit(0)

if clean[:1] == ["delete"] and ns == "security-system" and clean[1].startswith("job/"):
    log(" ".join(clean))
    sys.exit(0)

if clean[:1] == ["wait"] and ns == "security-system":
    assert not any(a.startswith("--request-timeout") for a in sys.argv[1:]), f"wait must not receive --request-timeout: {sys.argv[1:]}"
    log(" ".join(clean))
    if os.environ.get("STUB_KB_WAIT_FAIL") == "1":
        print("timed out waiting for the condition on jobs", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

if clean[:2] == ["get", "cm"] and ns == "security-system":
    cm_name = clean[2]
    rec_str = c.get("cisRecords", {}).get(cm_name)
    if not rec_str:
        sys.exit(1)
    sys.stdout.write(rec_str)
    sys.exit(0)

if clean[:2] == ["get", "cm"] and clean[2] == "kubeadm-config" and ns == "kube-system":
    if any("ClusterConfiguration" in x for x in clean):
        sys.stdout.write(c["kubeadmConfig"])
    elif any("resourceVersion" in x for x in clean):
        sys.stdout.write(str(c["kubeadmConfigRv"]))
    sys.exit(0)

if clean[:2] == ["patch", "cm"] and clean[2] == "kubeadm-config" and ns == "kube-system":
    pfile = clean[clean.index("--patch-file") + 1]
    patch = json.loads(Path(pfile).read_text())
    assert patch["metadata"]["resourceVersion"] == str(c["kubeadmConfigRv"]), "kubeadm-config rv mismatch"
    c["kubeadmConfig"] = patch["data"]["ClusterConfiguration"]
    c["kubeadmConfigRv"] = str(int(c["kubeadmConfigRv"]) + 1)
    cpath.write_text(json.dumps(c, indent=2))
    log("patch kubeadm-config")
    sys.exit(0)

if os.environ.get("STUB_REPORT_CM_FAIL") == "1" and (
    clean[:3] == ["get", "cm", "narwhal-k8s-upgrade-report"]
    or clean[:2] == ["create", "-f"]
    or clean[:3] == ["patch", "cm", "narwhal-k8s-upgrade-report"]
):
    print('Unable to connect to the server: dial tcp 192.168.56.100:6443: connect: connection refused', file=sys.stderr)
    sys.exit(1)

if clean[:2] == ["get", "cm"] and clean[2] == "narwhal-k8s-upgrade-report" and ns == "kube-system":
    if c["reportCm"] is None:
        print('Error from server (NotFound): configmaps "narwhal-k8s-upgrade-report" not found', file=sys.stderr)
        sys.exit(1)
    if "-o" in clean and "json" in clean:
        obj = json.loads(json.dumps(c["reportCm"]))
        obj.setdefault("metadata", {})["resourceVersion"] = str(c["reportCmRv"])
        sys.stdout.write(json.dumps(obj))
    else:
        sys.stdout.write(str(c["reportCmRv"]))
    sys.exit(0)

if clean[:2] == ["create", "-f"]:
    if os.environ.get("FAIL_REPORT_WRITE") == "1":
        print("injected report create failure", file=sys.stderr)
        sys.exit(1)
    obj = json.loads(Path(clean[2]).read_text())
    c["reportCm"] = obj
    c["reportCmRv"] = 1
    cpath.write_text(json.dumps(c, indent=2))
    log("create report-cm")
    sys.exit(0)

if clean[:2] == ["patch", "cm"] and clean[2] == "narwhal-k8s-upgrade-report" and ns == "kube-system":
    if os.environ.get("FAIL_REPORT_WRITE") == "1":
        print("injected report patch failure", file=sys.stderr)
        sys.exit(1)
    pfile = clean[clean.index("--patch-file") + 1]
    patch = json.loads(Path(pfile).read_text())
    assert patch["metadata"]["resourceVersion"] == str(c["reportCmRv"]), "report rv mismatch"
    c["reportCm"]["metadata"]["labels"] = patch["metadata"]["labels"]
    c["reportCm"]["data"] = patch["data"]
    c["reportCmRv"] += 1
    cpath.write_text(json.dumps(c, indent=2))
    log("patch report-cm")
    sys.exit(0)

if clean[:1] == ["drain"]:
    assert not any(a.startswith("--request-timeout") for a in sys.argv[1:]), f"drain must not receive --request-timeout: {sys.argv[1:]}"
    log(" ".join(clean))
    target_node = clean[1]
    if os.environ.get("STUB_BREAK_STATE_DIR"):
        (Path(os.environ["STUB_BREAK_STATE_DIR"]) / "state.json").write_text("{corrupt")  # next state write fails (L4)
    for n in c["nodes"]:
        if n["name"] == target_node:
            n["cordoned"] = True
    cpath.write_text(json.dumps(c, indent=2))
    if os.environ.get("STUB_FAIL_DRAIN_NODE") == target_node:
        print(f"error when evicting pods on {target_node}", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

if clean[:1] == ["uncordon"]:
    log(" ".join(clean))
    for n in c["nodes"]:
        if n["name"] == clean[1]:
            n["cordoned"] = False
    cpath.write_text(json.dumps(c, indent=2))
    sys.exit(0)

print(f"stub kubectl: unhandled args {sys.argv[1:]}", file=sys.stderr)
sys.exit(2)
''')

    return {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "STUB_ROOT": str(root),
        "NARWHAL_UPGRADE_STATE_DIR": str(state_dir),
        "VERIFY_CLUSTER_SCRIPT": str(verify_script),
        "CONFORMANCE_DIR": str(root / "nonexistent-conformance"),
        "K8S_SYSTEMD_RUN_DIR": str(root),  # an existing dir selects the systemd-run launcher path
        "PID_CHANGE_MAX_ATTEMPTS": "3",
        "PID_CHANGE_SLEEP": "0",
        "READYZ_MAX_ATTEMPTS": "3",
        "READYZ_SLEEP": "0",
        "MIRROR_PODS_MAX_ATTEMPTS": "3",
        "MIRROR_PODS_SLEEP": "0",
        "kubeconfig": str(kubeconfig),
        "cluster_file": cluster_file,
        "log_file": log_file,
        "state_dir": state_dir,
    }


def run_cli(env_info: dict, node_args: list[str], extra: list[str], overrides: dict | None = None) -> subprocess.CompletedProcess:
    if _STOP.is_set():
        raise RuntimeError("interrupted")
    env = {k: v for k, v in env_info.items() if isinstance(v, str) and k != "kubeconfig"}
    env["HOME"] = os.environ.get("HOME", "/tmp")
    if overrides:
        env.update(overrides)
    cmd = [BASH_BIN, str(UPGRADE_SH), "--kubeconfig", env_info["kubeconfig"], "--timeout", SUCCESS_WAIT] + node_args + extra
    return subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=HANG_TIMEOUT)


def read_report(env_info: dict) -> dict:
    c = json.loads(env_info["cluster_file"].read_text())
    assert c["reportCm"] is not None, "report ConfigMap was not written"
    assert c["reportCm"]["metadata"]["name"] == "narwhal-k8s-upgrade-report"
    assert c["reportCm"]["metadata"]["namespace"] == "kube-system"
    assert c["reportCm"]["metadata"]["labels"]["narwhal.io/upgrade-report"] == "kubernetes"
    rep = json.loads(c["reportCm"]["data"]["report.json"])
    assert rep["schemaVersion"] == "1"
    return rep


def test_minor_skip_downgrade_and_injection():
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7"), ("master-2", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2"]
        r = run_cli(env, nargs, ["--target", "v1.37.0", "--release-date", GOOD_REL_DATE, "--preflight"])
        assert r.returncode != 0, "minor skip should fail"
        rep = read_report(env)
        assert rep["phase"] == "preflight" and rep["result"] == "FAIL"
        assert any(g["id"] == "version_rule" and g["result"] == "FAIL" for g in rep["gates"])
        assert "upgrade apply" not in env["log_file"].read_text() and "upgrade node" not in env["log_file"].read_text()

        r2 = run_cli(env, nargs, ["--target", "v1.35.6", "--release-date", GOOD_REL_DATE, "--preflight"])
        assert r2.returncode != 0, "downgrade should fail"

        # Finding 6: injection --target and invalid node name rejected at parse time
        r_inj = run_cli(env, nargs, ["--target", "v1.35.8;touch pwned", "--apply"])
        assert r_inj.returncode == 2 and "invalid --target" in r_inj.stderr
        assert "upgrade apply" not in env["log_file"].read_text()
        r_badnode = run_cli(env, ["--node", ".master=u@master-1"], ["--target", "v1.35.8", "--preflight"])
        assert r_badnode.returncode == 2 and "invalid node mapping" in r_badnode.stderr


def test_helper_crash_and_missing_yq():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        # 1. Missing yq on PATH refused up front (no kubeadm executed)
        # GitHub's ubuntu runner ships yq in /usr/bin, so dropping a PATH entry is not enough:
        # mirror the system dirs as symlinks minus any yq.
        noyq = root / "noyq-bin"
        noyq.mkdir()
        for sysdir in (Path(sys.executable).parent, Path("/usr/bin"), Path("/bin")):
            for exe in sysdir.iterdir():
                if exe.name != "yq" and not (noyq / exe.name).exists() and os.access(exe, os.X_OK):
                    (noyq / exe.name).symlink_to(exe)
        stripped_path = f"{root / 'bin'}:{noyq}"
        assert not (root / "bin" / "yq").exists() and not (noyq / "yq").exists()
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--skip-cooling", "--apply", "--accept-downtime"], overrides={"PATH": stripped_path})
        assert r.returncode != 0 and "yq" in r.stderr
        assert "upgrade apply" not in env["log_file"].read_text()

        # 2. Crashing helper mid-run (broken yq on PATH) must FAIL oidc_persistence & hardening_persistence, never PASS
        bad_yq = root / "bin/yq"
        write_exec(bad_yq, "#!/usr/bin/env bash\nexit 17\n")
        r2 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r2.returncode != 0
        assert "upgrade apply" not in env["log_file"].read_text(), "crashing helper must block --apply"
        rep = read_report(env)
        oidc_g = next(g for g in rep["gates"] if g["id"] == "oidc_persistence")
        hard_g = next(g for g in rep["gates"] if g["id"] == "hardening_persistence")
        assert oidc_g["result"] == "FAIL" and hard_g["result"] == "FAIL"


def test_cooling_and_image_gates():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        # Unknown release date -> FAIL
        r1 = run_cli(env, nargs, ["--target", "v1.35.8", "--apply", "--accept-downtime"])
        assert r1.returncode != 0
        assert any(g["id"] == "cooling_window" and g["result"] == "FAIL" for g in read_report(env)["gates"])
        # Too recent (< 7d) -> FAIL
        young = (date.today() - timedelta(days=2)).isoformat()
        r2 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", young, "--apply", "--accept-downtime"])
        assert r2.returncode != 0
        assert any(g["id"] == "cooling_window" and g["result"] == "FAIL" for g in read_report(env)["gates"])

        # Missing image blocks apply (read-only preflight uses crictl inspecti + curl HEAD, never pull)
        env["log_file"].write_text("")
        r3 = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--skip-cooling", "CVE-2026-0001", "--apply", "--accept-downtime"],
            overrides={"STUB_MISSING_IMAGE": "kube-apiserver/manifests/v1.35.8"},
        )
        assert r3.returncode != 0
        log3 = env["log_file"].read_text()
        assert "crictl master-1 inspecti" in log3
        assert "images pull" not in log3 and "crictl master-1 pull" not in log3
        rep3 = read_report(env)
        cool_g = next(g for g in rep3["gates"] if g["id"] == "cooling_window")
        img_g = next(g for g in rep3["gates"] if g["id"] == "image_availability")
        assert cool_g["result"] == "SKIP" and "CVE-2026-0001" in cool_g["reason"]
        assert img_g["result"] == "FAIL"


def test_single_cp_downtime_and_incomplete_nodes():
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"])
        assert r.returncode != 0, "single CP without --accept-downtime must refuse"
        assert "upgrade apply" not in env["log_file"].read_text(), "refused apply must not run kubeadm upgrade apply"
        rep = read_report(env)
        assert rep["phase"] == "apply" and rep["result"] == "FAIL"
        assert any(g["id"] == "topology_rule" and g["result"] == "FAIL" for g in rep["gates"])

        # With --accept-downtime -> skips drain (single node), passes --patches, pulls images, succeeds
        env["log_file"].write_text("")
        r2 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r2.returncode == 0, f"single CP with --accept-downtime failed: {r2.stdout}\n{r2.stderr}"
        log2 = env["log_file"].read_text()
        assert "kubectl drain" not in log2, "single node must skip drain"
        assert "kubeadm master-1 config images pull" in log2
        assert "--patches" in log2 and "/etc/kubernetes/patches" in log2
        rep2 = read_report(env)
        assert rep2["result"] == "PASS" and rep2["controlPlaneCount"] == 1

    # Finding 9: incomplete CLI node list fails preflight
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        r_inc = run_cli(env, ["--node", "master-1=u@master-1"], ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--preflight"])
        assert r_inc.returncode != 0
        sk_g = next(g for g in read_report(env)["gates"] if g["id"] == "kubelet_skew")
        assert sk_g["result"] == "FAIL" and "worker-1" in sk_g["reason"]


def test_preflight_blocks_apply_and_preserves_rc():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7"), ("master-2", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2"]

        c = json.loads(env["cluster_file"].read_text())
        c["metrics"] = 'apiserver_requested_deprecated_apis{group="g",version="v1beta1",resource="foos",removed_release="1.35"} 2\n'
        env["cluster_file"].write_text(json.dumps(c))
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"])
        assert r.returncode != 0 and "upgrade apply" not in env["log_file"].read_text()
        assert any(g["id"] == "deprecated_apis" and g["result"] == "FAIL" for g in read_report(env)["gates"])
        c["metrics"] = ""
        env["cluster_file"].write_text(json.dumps(c))

        cm_path = root / "nodes/master-1/etc/kubernetes/manifests/kube-controller-manager.yaml"
        orig_cm = cm_path.read_text()
        cm_path.write_text(orig_cm + "    - --terminated-pod-gc-threshold=12500\n")
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"])
        assert r.returncode != 0
        hg = next(g for g in read_report(env)["gates"] if g["id"] == "hardening_persistence")
        assert hg["result"] == "FAIL" and "--terminated-pod-gc-threshold=12500" in hg["reason"]
        cm_path.write_text(orig_cm)

        c["veleroBackups"] = [{"metadata": {"namespace": "storage", "name": "daily-1"}, "status": {"phase": "InProgress"}}]
        env["cluster_file"].write_text(json.dumps(c))
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"])
        assert r.returncode != 0
        assert any(g["id"] == "velero_backups" and g["result"] == "FAIL" for g in read_report(env)["gates"])
        c["veleroBackups"] = []
        env["cluster_file"].write_text(json.dumps(c))

        env["log_file"].write_text("")
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"], overrides={
            "AIRGAP": "1",
            "STUB_APT_OFFERED": "1.35.7-1.1",
            "FAIL_REPORT_WRITE": "1",
        })
        assert r.returncode != 0, "real non-zero rc must be preserved when report write fails"
        assert "pkgs.k8s.io" not in env["log_file"].read_text(), "AIRGAP=1 must never curl pkgs.k8s.io"
        assert "WARN: failed to publish ConfigMap" in r.stderr


def test_pid_unchanged_and_first_cp_resume():
    # Case A: PID-unchanged fails -> then --resume re-runs with identical manifest (PID not bumped!) and succeeds via /readyz; fresh --apply refuses.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [
            ("master-1", "control-plane", "v1.35.7"),
            ("master-2", "control-plane", "v1.35.7"),
            ("worker-1", "worker", "v1.35.7"),
        ])
        nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2", "--node", "worker-1=u@worker-1"]
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"], overrides={"STUB_FREEZE_PID": "master-1"})
        assert r.returncode != 0, "PID-unchanged must fail"
        log = env["log_file"].read_text()
        assert "kubeadm master-1 upgrade apply" in log
        assert "kubeadm master-2 upgrade" not in log
        assert "drain worker-1" not in log
        assert "ROLLBACK COMMAND:" in r.stderr
        assert "UNCORDON COMMAND:" in r.stderr, "draining master-1 before failure must emit uncordon hint"

        # Fresh --apply without --resume must STILL refuse because serverVersion == v1.35.8
        r_fresh = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"])
        assert r_fresh.returncode != 0
        assert any(g["id"] == "unfinished_run" and "--resume" in g["reason"] for g in read_report(env)["gates"])

        # --resume continues from master-1 kubeadm step (manifest already v1.35.8 -> PID not bumped -> /readyz passes!)
        env["log_file"].write_text("")
        r_res = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--resume"])
        assert r_res.returncode == 0, f"resume after first CP kubeadm failed: {r_res.stdout}\n{r_res.stderr}"
        assert "manifest unchanged on re-run; checking /readyz" in r_res.stdout
        assert "kubeadm master-2 upgrade node" in env["log_file"].read_text()

    # Case B: First CP completes kubeadm step, then fails in kubelet step -> --resume skips kubeadm completely (no PID gate required!)
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7"), ("master-2", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2"]
        r1 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"], overrides={"STUB_FAIL_KUBELET_NODE": "master-1"})
        assert r1.returncode != 0
        env["log_file"].write_text("")
        r2 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--resume"])
        assert r2.returncode == 0, f"resume from kubelet step failed: {r2.stdout}\n{r2.stderr}"
        log2 = env["log_file"].read_text()
        assert "kubeadm master-1 upgrade" not in log2 and "kubeadm master-1 config images pull" not in log2, f"resume from kubelet must skip kubeadm step on master-1:\n{log2}"
        assert "kubectl uncordon master-1" in log2, f"resume must uncordon master-1 after kubelet step:\n{log2}"
        assert "apt-get master-1 install -y --allow-downgrades kubelet=" in log2
        assert "kubeadm master-2 upgrade node" in log2


def test_plus1_minor_apply_kube_bench_report_history_and_rollback():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [
            ("master-1", "control-plane", "v1.35.7"),
            ("master-2", "control-plane", "v1.35.7"),
            ("worker-1", "worker", "v1.35.7"),
        ])
        # Configure cis-bench CronJob + pre-upgrade baseline record + compatibility matrix with 1.36 row
        c = json.loads(env["cluster_file"].read_text())
        c["cisCronJobs"] = ["cis-bench-m1"]
        c["cisRecords"] = {
            "cis-bench-m1-latest": json.dumps({
                "node": "master-1", "status": "complete", "kubernetesVersion": "v1.35.7",
                "totals": {"pass": 10, "fail": 1}, "results": [{"controlId": "1.1.1", "status": "FAIL"}],
            })
        }
        env["cluster_file"].write_text(json.dumps(c))
        compat_p = root / "matrix.json"
        compat_p.write_text(json.dumps({
            "schemaVersion": 1,
            "supportedRows": {"1.35": {"cilium": {"min": "1.19"}}, "1.36": {"cilium": {"min": "1.19"}}},
            "pinned": {"kubernetes": "1.35.7", "cilium": "1.19.4"},
        }), encoding="utf-8")

        nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2", "--node", "worker-1=u@worker-1"]
        r = run_cli(
            env, nargs,
            ["--target", "v1.36.0", "--release-date", GOOD_REL_DATE, "--apply", "--with-kube-bench", "--with-conformance"],
            overrides={"COMPAT_MATRIX_PATH": str(compat_p), "STUB_APT_FROM_SOURCES": "1"},
        )
        assert r.returncode == 0, f"+1 minor apply failed: {r.stdout}\n{r.stderr}"
        log = env["log_file"].read_text()
        assert f"kubectl drain master-1 --ignore-daemonsets --delete-emptydir-data --timeout={SUCCESS_WAIT}s" in log
        assert f"kubectl drain master-2 --ignore-daemonsets --delete-emptydir-data --timeout={SUCCESS_WAIT}s" in log
        assert f"kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data --timeout={SUCCESS_WAIT}s" in log
        assert "--patches" in log
        assert "/v1.36/deb/" in (root / "nodes/master-1/etc/apt/sources.list.d/kubernetes.list").read_text()

        rep_apply = read_report(env)
        assert rep_apply["phase"] == "apply" and rep_apply["result"] == "PASS"
        assert any(g["id"] == "post_kube_bench" and g["result"] == "PASS" for g in rep_apply["gates"])
        assert any(g["id"] == "post_conformance" and g["result"] == "SKIP" for g in rep_apply["gates"])
        bdir = rep_apply["backupDir"]
        assert bdir

        # --with-kube-bench detects regressed control in standalone --verify
        rv_reg = run_cli(
            env, nargs,
            ["--verify", "--target", "v1.36.0", "--with-kube-bench"],
            overrides={"STUB_KUBE_BENCH_REGRESS": "1"},
        )
        assert rv_reg.returncode != 0
        assert any(g["id"] == "post_kube_bench" and g["result"] == "FAIL" and "1.2.1" in g["reason"] for g in read_report(env)["gates"])

        # Finding 14: subsequent --preflight must NOT overwrite lastApply in report ConfigMap!
        r_pre = run_cli(
            env, nargs,
            ["--target", "v1.36.1", "--release-date", GOOD_REL_DATE, "--preflight"],
            overrides={"COMPAT_MATRIX_PATH": str(compat_p), "STUB_OFFERED_VER": "1.36.1-1.1"},
        )
        assert r_pre.returncode == 0, f"subsequent preflight failed: {r_pre.stdout}\n{r_pre.stderr}"
        rep_after_pre = read_report(env)
        assert rep_after_pre["phase"] == "preflight"
        assert rep_after_pre["lastApply"]["backupDir"] == bdir and rep_after_pre["lastApply"]["result"] == "PASS"

        # Finding 4 + 10 + 12: Rollback restores APT sources + keyring, runs apt-get update before downgrade,
        # refuses to downgrade etcd.yaml (3.5 != 3.6) & prints manual restore procedure, records accurate role & kubeletVersion.
        m1 = root / "nodes/master-1"
        (m1 / "etc/kubernetes/patches/kube-apiserver+strategic.yaml").write_text("MODIFIED-PATCH\n")
        stray_patch = m1 / "etc/kubernetes/patches/etcd+strategic.yaml"
        stray_patch.write_text("STRAY-PATCH\n")
        c = json.loads(env["cluster_file"].read_text())
        c["kubeadmConfig"] = "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\nkubernetesVersion: v1.36.0\n"
        env["cluster_file"].write_text(json.dumps(c))
        env["log_file"].write_text("")

        rb = run_cli(env, ["--node", "master-1=u@master-1"], ["--rollback", bdir], overrides={"STUB_APT_FROM_SOURCES": "1"})
        assert rb.returncode == 0, f"rollback failed: {rb.stdout}\n{rb.stderr}"
        assert "/v1.35/deb/" in (m1 / "etc/apt/sources.list.d/kubernetes.list").read_text(), "APT source must be restored to v1.35"
        assert (m1 / "etc/apt/keyrings/kubernetes-apt-keyring.gpg").read_text() == "KEY-1.35\n"
        assert "3.6.0-0" in (m1 / "etc/kubernetes/manifests/etcd.yaml").read_text(), "rollback must NOT downgrade etcd.yaml across etcd minor bump"
        assert "etcdutl snapshot restore" in rb.stdout
        # L6: crossing back a minor leaves kube-proxy/CoreDNS at the newer minor: exact recovery commands are printed.
        assert "cross-minor rollback" in rb.stdout and "kubeadm init phase addon kube-proxy --config" in rb.stdout and "kubeadm init phase addon coredns --config" in rb.stdout, rb.stdout
        assert any(g["id"] == "rollback_addons_manual" for g in read_report(env)["gates"])
        assert (m1 / "etc/kubernetes/patches/kube-apiserver+strategic.yaml").read_text() == EXISTING_PATCH
        assert not stray_patch.exists()
        rblog = env["log_file"].read_text()
        assert "apt-get master-1 update\n" in rblog
        assert rblog.index("apt-get master-1 update") < rblog.index("apt-get master-1 install -y --allow-downgrades")
        assert "apt-get master-1 install -y --allow-downgrades kubeadm=1.35.7-1.1 kubelet=1.35.7-1.1 kubectl=1.35.7-1.1" in rblog
        assert "etcdutl-EXECUTED" not in rblog
        rep_rb = read_report(env)
        assert rep_rb["phase"] == "rollback" and rep_rb["result"] == "PASS"
        rb_m1 = next(n for n in rep_rb["nodes"] if n["name"] == "master-1")
        assert rb_m1["role"] == "control-plane" and rb_m1["kubeletVersion"] == "v1.35.7"
        assert rep_rb["lastApply"]["backupDir"] == bdir


def test_drain_failure_and_cluster_keyed_state():
    # Finding 8: drain failure prints uncordon hint + uses --timeout
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1", "--node", "worker-1=u@worker-1"]
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"], overrides={"STUB_FAIL_DRAIN_NODE": "worker-1"})
        assert r.returncode != 0
        assert f"kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data --timeout={SUCCESS_WAIT}s" in env["log_file"].read_text()
        assert "UNCORDON COMMAND:" in r.stderr and "uncordon worker-1" in r.stderr

    # Finding 13: state.json keyed per cluster server URL hash
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env_a = make_env(root / "a", [("master-1", "control-plane", "v1.35.7")], server_url="https://10.0.0.1:6443")
        env_b = make_env(root / "b", [("master-1", "control-plane", "v1.35.7")], server_url="https://10.0.0.2:6443")
        shared_state = str(root / "shared-state")
        ra = run_cli(env_a, ["--node", "master-1=u@master-1"], ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"], overrides={"NARWHAL_UPGRADE_STATE_DIR": shared_state})
        rb = run_cli(env_b, ["--node", "master-1=u@master-1"], ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"], overrides={"NARWHAL_UPGRADE_STATE_DIR": shared_state})
        assert ra.returncode == 0 and rb.returncode == 0
        st = json.loads((Path(shared_state) / "state.json").read_text())
        assert len(st["clusters"]) == 2, f"expected 2 separate cluster entries in state.json: {list(st['clusters'])}"


def test_h1_rollback_then_resume_and_verify_gates():
    # H1a: Apply -> rollback clears cluster state -> --apply --resume MUST refuse (never PASS without kubeadm).
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        r1 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r1.returncode == 0, f"initial apply failed: {r1.stdout}\n{r1.stderr}"
        bdir = read_report(env)["backupDir"]
        # Save a copy of state.json before rollback to test H1b (stale state / manual rollback) afterwards
        saved_state = (env["state_dir"] / "state.json").read_text()

        # Rollback restores manifests/packages and invalidates state.json cluster entry
        rb = run_cli(env, nargs, ["--rollback", bdir])
        assert rb.returncode == 0, f"rollback failed: {rb.stdout}\n{rb.stderr}"
        # Simulate API server restarting at v1.35.7 after rollback
        c = json.loads(env["cluster_file"].read_text())
        c["serverVersion"] = "v1.35.7"
        env["cluster_file"].write_text(json.dumps(c))
        env["log_file"].write_text("")

        r_res_cleared = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime", "--resume"])
        assert r_res_cleared.returncode != 0, "post-rollback --apply --resume must refuse once rollback cleared state"
        assert read_report(env)["result"] == "FAIL"

        # H1b: Even if a stale state.json still claims master-1 completed packages/kubeadm/done while live is v1.35.7,
        # --apply --resume MUST re-run packages + kubeadm (never skip and never PASS without upgrading).
        (env["state_dir"] / "state.json").write_text(saved_state)
        env["log_file"].write_text("")
        r_fail_kadm = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime", "--resume"],
            overrides={"STUB_FAIL_NODE": "master-1"},
        )
        assert r_fail_kadm.returncode != 0, "stale state with failing kubeadm must FAIL, never PASS"
        assert "kubeadm master-1 upgrade plan v1.35.8" in env["log_file"].read_text()

        # Without injected failure, stale state still re-runs packages + kubeadm and only PASSes after real upgrade
        env["log_file"].write_text("")
        r_rerun = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime", "--resume"])
        assert r_rerun.returncode == 0, f"resume re-run failed: {r_rerun.stdout}\n{r_rerun.stderr}"
        log_rr = env["log_file"].read_text()
        assert "apt-get master-1 install -y --allow-downgrades kubeadm=1.35.8-1.1" in log_rr
        assert "kubeadm master-1 upgrade apply v1.35.8" in log_rr

    # H1c: Standalone --verify gates check serverVersion == target, mirror pod image tag == target, and post_kubelet_skew
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        rv = run_cli(env, ["--node", "master-1=u@master-1"], ["--verify", "--target", "v1.35.8"])
        assert rv.returncode != 0
        gates = {g["id"]: g for g in read_report(env)["gates"]}
        assert gates["post_server_version"]["result"] == "FAIL", f"expected post_server_version FAIL: {gates}"
        assert gates["post_apiserver_mirror_pods"]["result"] == "FAIL" and "v1.35.7" in gates["post_apiserver_mirror_pods"]["reason"]
        assert gates["post_kubelet_skew"]["result"] == "FAIL" and "worker-1" in gates["post_kubelet_skew"]["reason"]


def test_h2_kubeadm_klog_warning_stderr():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        # klog warning on stderr must NOT pollute image list -> preflight PASSes
        r_ok = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--preflight", "--accept-downtime"],
            overrides={"STUB_KUBEADM_STDERR_WARN": "1"},
        )
        assert r_ok.returncode == 0, f"preflight with klog stderr warning failed: {r_ok.stdout}\n{r_ok.stderr}"
        img_g = next(g for g in read_report(env)["gates"] if g["id"] == "image_availability")
        assert img_g["result"] == "PASS" and "apply-time pull" in img_g["reason"]

        # On real missing image failure, stderr warning IS included in the gate reason
        r_fail = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--preflight", "--accept-downtime"],
            overrides={"STUB_KUBEADM_STDERR_WARN": "1", "STUB_MISSING_IMAGE": "kube-apiserver/manifests/v1.35.8"},
        )
        assert r_fail.returncode != 0
        img_fail = next(g for g in read_report(env)["gates"] if g["id"] == "image_availability")
        assert img_fail["result"] == "FAIL" and "version.go:108" in img_fail["reason"]


def test_m1_rollback_readyz_wait_and_timeout():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        r1 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r1.returncode == 0
        bdir = read_report(env)["backupDir"]

        # Transient API outage (1 failed /readyz then ok): rollback waits and succeeds
        rb_ok = run_cli(env, nargs, ["--rollback", bdir], overrides={"STUB_READYZ_FAIL_COUNT": "1"})
        assert rb_ok.returncode == 0, f"rollback should wait through transient /readyz failure: {rb_ok.stdout}\n{rb_ok.stderr}"
        assert any(g["id"] == "rollback_kubeadm_config" and g["result"] == "PASS" for g in read_report(env)["gates"])

        # Persistent /readyz failure: times out and prints idempotent re-run message
        env_to = dict(env)
        cmd = [BASH_BIN, str(UPGRADE_SH), "--kubeconfig", env_to["kubeconfig"], "--timeout", "1"] + nargs + ["--rollback", bdir]
        sub_env = {k: v for k, v in env_to.items() if isinstance(v, str) and k != "kubeconfig"}
        sub_env["HOME"] = os.environ.get("HOME", "/tmp")
        sub_env["STUB_READYZ_FAIL"] = "1"
        rb_to = subprocess.run(cmd, env=sub_env, text=True, capture_output=True, timeout=HANG_TIMEOUT)
        assert rb_to.returncode != 0
        assert "--rollback is idempotent" in rb_to.stderr
        kc_g = next(g for g in read_report(env)["gates"] if g["id"] == "rollback_kubeadm_config")
        assert kc_g["result"] == "FAIL" and "idempotent" in kc_g["reason"]


def test_l1_to_l8_and_open_questions():
    # L1: helper crash captures real non-zero rc (not rc=0)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        write_exec(root / "bin/yq", "#!/usr/bin/env bash\nexit 17\n")
        # Force a python helper failure via unreadable matrix path or invalid yq inside oidc-config -> test helper non-zero exit
        bad_helper = root / "bad-nodes.json"
        bad_helper.write_text("NOT-JSON", encoding="utf-8")
        # Break kubectl version so load_cluster_basics fails? Instead break kubectl get nodes output to invalid JSON -> kubelet-skew exits rc=1
        c_orig = (root / "bin/kubectl").read_text()
        (root / "bin/kubectl").write_text(c_orig.replace('print(json.dumps({"items": items}))', 'print("NOT-JSON")'))
        r = run_cli(env, ["--node", "master-1=u@master-1"], ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--preflight", "--accept-downtime"])
        assert r.returncode != 0
        sk_g = next(g for g in read_report(env)["gates"] if g["id"] == "kubelet_skew")
        assert sk_g["result"] == "FAIL" and "rc=1" in sk_g["reason"] and "rc=0" not in sk_g["reason"], f"L1 expected rc=1: {sk_g}"

    # L2 + L3 + Open Question 2: etcdutl flags/numbering, snapshot path only on CP0, digest-only etcd refused, instance-config.yaml restored
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7"), ("master-2", "control-plane", "v1.35.7")])
        compat_p = root / "matrix.json"
        compat_p.write_text(json.dumps({
            "schemaVersion": 1,
            "supportedRows": {"1.35": {"cilium": {"min": "1.19"}}, "1.36": {"cilium": {"min": "1.19"}}},
            "pinned": {"kubernetes": "1.35.7", "cilium": "1.19.4"},
        }), encoding="utf-8")
        nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2"]
        r = run_cli(env, nargs, ["--target", "v1.36.0", "--release-date", GOOD_REL_DATE, "--apply"], overrides={"COMPAT_MATRIX_PATH": str(compat_p), "STUB_APT_FROM_SOURCES": "1"})
        assert r.returncode == 0, f"2-CP +1 minor apply failed: {r.stdout}\n{r.stderr}"
        bdir = read_report(env)["backupDir"]

        # Mutate instance-config.yaml on master-1 and switch master-2 live etcd.yaml to digest-only (L3)
        m1_icfg = root / "nodes/master-1/var/lib/kubelet/instance-config.yaml"
        m1_icfg.write_text("# modified-during-upgrade\n")
        m2_etcd = root / "nodes/master-2/etc/kubernetes/manifests/etcd.yaml"
        m2_etcd.write_text(ETCD_YAML_TMPL.format(etcd_ver="3.6.0-0", node_name="master-2", ip="192.168.56.11").replace("etcd:3.6.0-0", "etcd@sha256:0123456789abcdef"))

        # Rollback CP0: prints numbered steps 1, 2, 3, etcdutl flags, local snapshot path, and restores instance-config.yaml
        rb1 = run_cli(env, ["--node", "master-1=u@master-1"], ["--rollback", bdir], overrides={"STUB_APT_FROM_SOURCES": "1"})
        assert rb1.returncode == 0, f"CP0 rollback failed: {rb1.stdout}\n{rb1.stderr}"
        assert "# orig-master-1" in m1_icfg.read_text(), "instance-config.yaml must be restored on rollback"
        assert "  1. " in rb1.stdout and "  2. sudo etcdutl snapshot restore " in rb1.stdout and "  3. " in rb1.stdout
        assert f"{bdir}/etcd-snapshot.db" in rb1.stdout
        assert "--name master-1" in rb1.stdout and "--initial-cluster master-1=https://192.168.56.10:2380" in rb1.stdout
        assert "--initial-advertise-peer-urls https://192.168.56.10:2380" in rb1.stdout and "--data-dir /var/lib/etcd-restored" in rb1.stdout

        # Rollback CP1 (no local etcd-snapshot.db, digest-only etcd.yaml): refuses etcd.yaml restore & does NOT print local bdir/etcd-snapshot.db
        rb2 = run_cli(env, ["--node", "master-2=u@master-2"], ["--rollback", bdir], overrides={"STUB_APT_FROM_SOURCES": "1"})
        assert rb2.returncode == 0, f"CP1 rollback failed: {rb2.stdout}\n{rb2.stderr}"
        assert "@sha256:0123456789abcdef" in m2_etcd.read_text(), "L3: digest-only etcd.yaml must NOT be overwritten"
        assert f"{bdir}/etcd-snapshot.db" not in rb2.stdout, "L2: must not print snapshot path on node where it does not exist"
        assert "<path-to-etcd-snapshot.db>" in rb2.stdout and "--name master-2" in rb2.stdout

    # L4: taint-aware schedulableCount & per-node drain skip
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        c = json.loads(env["cluster_file"].read_text())
        c["nodes"][0]["taints"] = [{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}]
        env["cluster_file"].write_text(json.dumps(c))
        nargs = ["--node", "master-1=u@master-1", "--node", "worker-1=u@worker-1"]
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r.returncode == 0, f"tainted CP + single worker apply failed: {r.stdout}\n{r.stderr}"
        log = env["log_file"].read_text()
        assert "kubectl drain master-1" in log, "master-1 can drain because worker-1 is schedulable"
        assert "kubectl drain worker-1" not in log, "worker-1 must skip drain when draining leaves 0 schedulable nodes"
        assert "Skipping kubectl drain on worker-1" in r.stdout

    # L5: non-default NARWHAL_UPGRADE_BACKUP_BASE included in printed ROLLBACK COMMAND
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        custom_base = str(root / "nodes/master-1/custom-backups")
        Path(custom_base).mkdir(parents=True, exist_ok=True)
        r = run_cli(
            env, ["--node", "master-1=u@master-1"],
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"],
            overrides={"NARWHAL_UPGRADE_BACKUP_BASE": custom_base, "STUB_FAIL_NODE": "master-1"},
        )
        assert r.returncode != 0
        assert f"NARWHAL_UPGRADE_BACKUP_BASE={custom_base}" in r.stderr, f"L5 missing custom backup base in stderr: {r.stderr}"

    # L6 + Open Question 1: kube-bench sets ttlSecondsAfterFinished, deletes Job with --cascade=background on wait timeout
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        c = json.loads(env["cluster_file"].read_text())
        c["cisCronJobs"] = ["cis-bench-m1"]
        env["cluster_file"].write_text(json.dumps(c))
        rv = run_cli(env, ["--node", "master-1=u@master-1"], ["--verify", "--target", "v1.35.7", "--with-kube-bench"], overrides={"STUB_KB_WAIT_FAIL": "1"})
        assert rv.returncode != 0
        log = env["log_file"].read_text()
        assert "ttlSecondsAfterFinished" in log, f"L6 missing ttlSecondsAfterFinished patch: {log}"
        assert "kubectl delete job/cis-bench-m1-upg-" in log and "--cascade=background" in log, f"L6 missing background job delete: {log}"

    # L7: missing kube-apiserver.yaml emits explicit error; SIGTERM during apply prints rollback hint
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        # Missing kube-apiserver.yaml right before step-kubeadm: test via direct node script call
        node_sh = ROOT / "scripts/ops/lib/k8s-upgrade-node.sh"
        empty_m = root / "empty-manifests"
        empty_m.mkdir()
        sub_env = dict(os.environ, PATH=env["PATH"], STUB_NODE="master-1", STUB_NODE_DIR=str(root / "nodes/master-1"), K8S_MANIFEST_DIR=str(empty_m))
        r_miss = subprocess.run([BASH_BIN, str(node_sh), "step-kubeadm", "first", "v1.35.8"], env=sub_env, text=True, capture_output=True, timeout=HANG_TIMEOUT)
        assert r_miss.returncode != 0 and "missing or invalid static-pod manifest" in r_miss.stderr, f"L7 missing explicit error: {r_miss.stderr}"

        # SIGTERM during apply prints current node's ROLLBACK COMMAND and UNCORDON COMMAND
        env_sig = make_env(root / "sig", [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        sub_env2 = {k: v for k, v in env_sig.items() if isinstance(v, str) and k != "kubeconfig"}
        sub_env2["HOME"] = os.environ.get("HOME", "/tmp")
        sub_env2["STUB_SLEEP_KUBEADM_NODE"] = "master-1"
        sub_env2["STUB_SLEEP_KUBEADM_SECS"] = "5"
        cmd = [BASH_BIN, str(UPGRADE_SH), "--kubeconfig", env_sig["kubeconfig"], "--timeout", SUCCESS_WAIT, "--node", "master-1=u@master-1", "--node", "worker-1=u@worker-1", "--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"]
        proc = subprocess.Popen(cmd, env=sub_env2, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        deadline = time.time() + HANG_TIMEOUT
        while time.time() < deadline:
            if "kubeadm master-1 upgrade apply" in env_sig["log_file"].read_text():
                break
            time.sleep(0.05)
        os.killpg(proc.pid, signal.SIGTERM)
        _out, err = proc.communicate(timeout=HANG_TIMEOUT)
        assert proc.returncode != 0 and "ROLLBACK COMMAND:" in err and "UNCORDON COMMAND:" in err, f"L7 SIGTERM must print rollback+uncordon hint; rc={proc.returncode} err={err}"

    # L8: stale state.json.lock refuses --apply with holder PID and leaves lock intact
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        lock_dir = env["state_dir"] / "state.json.lock"
        lock_dir.mkdir(parents=True)
        (lock_dir / "pid").write_text("999999\n", encoding="utf-8")
        r_lk = run_cli(env, ["--node", "master-1=u@master-1"], ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r_lk.returncode != 0
        assert "stale state lock" in r_lk.stderr and "pid=999999" in r_lk.stderr, f"L8 expected stale lock message: {r_lk.stderr}"
        assert lock_dir.is_dir(), "L8 blocked invocation must NOT delete existing lock"
        shutil.rmtree(lock_dir)
        r_ok = run_cli(env, ["--node", "master-1=u@master-1"], ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r_ok.returncode == 0 and not lock_dir.exists(), "L8 successful run must release lock on exit"


def _make_hermetic_ctr_only_path(root: Path, bindir: Path) -> str:
    """Return a PATH containing bindir (without crictl/etcdctl/etcdutl) + essential POSIX/Python/yq tools."""
    for removed in ("crictl", "etcdctl", "etcdutl"):
        p = bindir / removed
        if p.exists():
            p.unlink()
    sysbin = root / "sysbin"
    sysbin.mkdir(parents=True, exist_ok=True)
    needed = (
        "awk", "base64", "basename", "bash", "cat", "chmod", "cp", "cut", "date",
        "dirname", "env", "expr", "false", "grep", "head", "kill", "mkdir", "mktemp",
        "mv", "od", "printf", "python3", "rm", "sed", "seq", "sh", "sha256sum", "shasum",
        "sleep", "sort", "tail", "test", "tr", "true", "uname", "wc", "yq",
    )
    for tool in needed:
        if (bindir / tool).exists():
            continue
        real = shutil.which(tool)
        if real and not (sysbin / tool).exists():
            os.symlink(real, sysbin / tool)
    hermetic = f"{bindir}:{sysbin}"
    for forbidden in ("crictl", "etcdctl", "etcdutl"):
        assert shutil.which(forbidden, path=hermetic) is None, f"{forbidden} leaked into hermetic PATH"
    assert shutil.which("ctr", path=hermetic) == str(bindir / "ctr")
    return hermetic


def test_damaged_snapshot_is_refused():
    # #1191: the etcdutl stub accepts any non-empty file, as the real `snapshot status` accepts damaged ones.
    good = saved_snapshot(b"FAKE-ETCD-SNAPSHOT")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        apply = ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"]
        node = root / "nodes/master-1"
        for label, data in damaged_snapshots(good).items():
            (root / "snap.bin").write_bytes(data)
            env["log_file"].write_text("")
            r = run_cli(env, nargs, apply)
            assert r.returncode != 0 and "is damaged" in r.stderr, f"{label}: accepted after save: {r.stdout}\n{r.stderr}"
            log = env["log_file"].read_text()
            for change in ("drain", "apt-get master-1 install", "upgrade apply"):
                assert change not in log, f"{label}: '{change}' ran after a damaged snapshot"
            bdir = read_report(env)["backupDir"]
            assert not (node / bdir.lstrip("/") / "etcd-snapshot.db").exists(), f"{label}: damaged snapshot kept"

        (root / "snap.bin").write_bytes(good)
        r_ok = run_cli(env, nargs, apply)
        assert r_ok.returncode == 0, f"good snapshot refused: {r_ok.stdout}\n{r_ok.stderr}"
        bdir = read_report(env)["backupDir"]
        snap = node / bdir.lstrip("/") / "etcd-snapshot.db"

        # The file went bad after the checkpoint: rollback refuses the node before any change.
        def files() -> dict:
            return {str(f): f.read_bytes() for d in ("etc", "var/lib/kubelet") for f in (node / d).rglob("*") if f.is_file()}

        for label, data in damaged_snapshots(good).items():
            snap.write_bytes(data)
            before = files()
            env["log_file"].write_text("")
            rb = run_cli(env, nargs, ["--rollback", bdir])
            assert rb.returncode != 0 and "is damaged" in rb.stderr, f"{label}: trusted on rollback: {rb.stdout}\n{rb.stderr}"
            assert "nothing was changed" in rb.stderr and f"etcd-snapshot.db.damaged and re-run --rollback" in rb.stderr, rb.stderr
            assert "etcdutl snapshot restore" not in rb.stdout, f"{label}: restore offered"
            assert before == files(), f"{label}: files changed"
            assert "apt-get master-1" not in env["log_file"].read_text(), f"{label}: packages touched"

        # The printed way out works, and offers no restore from the damaged file.
        snap.rename(snap.with_name("etcd-snapshot.db.damaged"))
        rb = run_cli(env, nargs, ["--rollback", bdir])
        assert rb.returncode == 0, f"rollback without the snapshot failed: {rb.stdout}\n{rb.stderr}"
        assert "etcdutl snapshot restore" not in rb.stdout, rb.stdout


def test_ctr_fallback_and_failed_checkpoint_rerun():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        hermetic_path = _make_hermetic_ctr_only_path(root, root / "bin")
        nargs = ["--node", "master-1=u@master-1"]
        etcd_dir = root / "nodes/master-1/var/lib/etcd"

        # 1. No crictl/etcdctl on PATH and ctr finds NO RUNNING kube-system etcd -> refuse, report partial run dir
        r_no_etcd = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"],
            overrides={"PATH": hermetic_path, "STUB_CTR_NO_RUNNING_ETCD": "1"},
        )
        assert r_no_etcd.returncode != 0, "ctr with no RUNNING etcd task must refuse"
        assert "no RUNNING kube-system etcd task found via ctr" in r_no_etcd.stderr
        assert "partially created checkpoint directory" in r_no_etcd.stderr
        assert "upgrade apply" not in env["log_file"].read_text()
        assert list(etcd_dir.iterdir()) == [], "no files may remain in /var/lib/etcd"
        rep1 = read_report(env)
        failed_bdir1 = rep1["backupDir"]
        assert rep1["result"] == "FAIL" and failed_bdir1
        ck_g1 = next(g for g in rep1["gates"] if g["id"] == "checkpoint")
        assert ck_g1["result"] == "FAIL" and failed_bdir1 in ck_g1["reason"]

        # 2a. Plain re-run --apply (NOT --resume) reports previous partial dir (not reused!), and if save fails mid-write,
        #     cleans up the partial file from /var/lib/etcd.
        r_save_fail = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"],
            overrides={"PATH": hermetic_path, "STUB_CTR_SNAP_SAVE_FAIL": "1"},
        )
        assert r_save_fail.returncode != 0
        assert f"previous checkpoint directory {failed_bdir1} was incomplete and will not be reused" in r_save_fail.stderr
        assert list(etcd_dir.iterdir()) == [], f"partial snapshot left in /var/lib/etcd: {list(etcd_dir.iterdir())}"
        failed_bdir2 = read_report(env)["backupDir"]
        assert failed_bdir2 and failed_bdir2 != failed_bdir1

        # 2b. Corrupt snapshot rejected by ctr etcdutl snapshot status -> fails closed, cleans up /var/lib/etcd
        r_corrupt = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"],
            overrides={"PATH": hermetic_path, "STUB_CTR_SNAP_CORRUPT": "1"},
        )
        assert r_corrupt.returncode != 0
        assert f"previous checkpoint directory {failed_bdir2} was incomplete and will not be reused" in r_corrupt.stderr
        assert "ctr etcdutl snapshot status rejected" in r_corrupt.stderr
        assert list(etcd_dir.iterdir()) == [], "corrupt staged snapshot must be removed from /var/lib/etcd"
        failed_bdir3 = read_report(env)["backupDir"]
        assert failed_bdir3 and failed_bdir3 not in (failed_bdir1, failed_bdir2)

        # 3. Plain re-run --apply (no --resume) with AIRGAP=1 + pre-cached local images:
        #    proves BOTH image_availability (ctr images ls -q) AND checkpoint etcd snapshot (ctr tasks exec + etcdutl status)
        #    work without crictl/etcdctl, report failed_bdir3 as not reused, and succeed with a fresh backupDir.
        env["log_file"].write_text("")
        local_imgs = ",".join([
            "registry.k8s.io/kube-apiserver:v1.35.8",
            "registry.k8s.io/kube-controller-manager:v1.35.8",
            "registry.k8s.io/kube-scheduler:v1.35.8",
            "registry.k8s.io/etcd:3.5.16-0",
        ])
        r_ok = run_cli(
            env, nargs,
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"],
            overrides={"PATH": hermetic_path, "AIRGAP": "1", "STUB_LOCAL_IMAGES": local_imgs},
        )
        assert r_ok.returncode == 0, f"ctr-only plain re-run --apply failed: {r_ok.stdout}\n{r_ok.stderr}"
        assert f"previous checkpoint directory {failed_bdir3} was incomplete and will not be reused" in r_ok.stderr
        log_ok = env["log_file"].read_text()
        assert "crictl " not in log_ok and "\netcdctl " not in ("\n" + log_ok)
        assert "ctr master-1 -n k8s.io images ls -q" in log_ok
        assert "ctr master-1 -n k8s.io tasks exec --exec-id " in log_ok
        assert "/usr/local/bin/etcdctl" in log_ok and "snapshot save" in log_ok
        assert "/usr/local/bin/etcdutl snapshot status" in log_ok
        assert list(etcd_dir.iterdir()) == [], "staged snapshot must be moved out of /var/lib/etcd"

        rep_ok = read_report(env)
        good_bdir = rep_ok["backupDir"]
        assert rep_ok["result"] == "PASS" and good_bdir not in (failed_bdir1, failed_bdir2, failed_bdir3)
        ck_ok = next(g for g in rep_ok["gates"] if g["id"] == "checkpoint")
        assert ck_ok["result"] == "PASS" and "exec=ctr-tasks-exec" in ck_ok["reason"] and "verify=ctr-etcdutl-status" in ck_ok["reason"]
        snap_host = root / "nodes/master-1" / good_bdir.lstrip("/") / "etcd-snapshot.db"
        meta_host = root / "nodes/master-1" / good_bdir.lstrip("/") / "etcd-snapshot.meta"
        assert snap_host.read_bytes() == saved_snapshot(b"FAKE-ETCD-SNAPSHOT-CTR")
        assert (snap_host.stat().st_mode & 0o777) == 0o600
        assert "EXEC_METHOD=ctr-tasks-exec" in meta_host.read_text() and "VERIFY_METHOD=ctr-etcdutl-status" in meta_host.read_text()

    # 4. Fallback verification when neither etcdutl nor etcdctl snapshot status exists in container -> size-gt-0 recorded
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        hermetic_path = _make_hermetic_ctr_only_path(root, root / "bin")
        r_sz = run_cli(
            env, ["--node", "master-1=u@master-1"],
            ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"],
            overrides={"PATH": hermetic_path, "STUB_CTR_NO_ETCDUTL": "1", "STUB_CTR_NO_ETCDCTL_STATUS": "1"},
        )
        assert r_sz.returncode == 0, f"ctr size-gt-0 fallback failed: {r_sz.stdout}\n{r_sz.stderr}"
        ck_sz = next(g for g in read_report(env)["gates"] if g["id"] == "checkpoint")
        assert ck_sz["result"] == "PASS" and "verify=size-gt-0" in ck_sz["reason"]


def test_rollback_dir_safety_all_or_nothing_and_rerun():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        nargs = ["--node", "master-1=u@master-1"]
        n1 = root / "nodes/master-1"
        mdir, pdir = n1 / "etc/kubernetes/manifests", n1 / "etc/kubernetes/patches"
        kdir = n1 / "var/lib/kubelet"
        r1 = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r1.returncode == 0, f"apply failed: {r1.stdout}\n{r1.stderr}"
        bdir = read_report(env)["backupDir"]
        upgraded_api = (mdir / "kube-apiserver.yaml").read_text()
        assert "v1.35.8" in upgraded_api
        (pdir / "etcd+strategic.yaml").unlink(missing_ok=True)

        # Refusals must be all-or-nothing: list every bad dir, call no apt/dpkg/systemctl, change no file.
        cases = [
            ("non-root owner", f"{mdir}=1000:0:755", "found uid/gid/mode 1000 0 755"),
            ("other-writable", f"{pdir}=0:0:757", "found uid/gid/mode 0 0 757"),
            ("non-root group with g+w", f"{mdir}=0:1000:775", "found uid/gid/mode 0 1000 775"),
        ]
        for label, ov, needle in cases:
            env["log_file"].write_text("")
            before = {f.name: f.read_text() for f in list(mdir.glob("*.yaml")) + list(pdir.glob("*"))}
            bad = run_cli(env, nargs, ["--rollback", bdir], overrides={"STUB_STAT_OVERRIDE": ov})
            assert bad.returncode != 0, f"{label}: rollback must refuse"
            assert needle in bad.stderr and "nothing was changed" in bad.stderr, f"{label}: {bad.stderr}"
            lg = env["log_file"].read_text()
            assert "apt-get" not in lg and "apt-mark" not in lg and "systemctl" not in lg, f"{label}: tools called:\n{lg}"
            assert before == {f.name: f.read_text() for f in list(mdir.glob("*.yaml")) + list(pdir.glob("*"))}, f"{label}: files mutated"
            assert (mdir / "kube-apiserver.yaml").read_text() == upgraded_api
        # Two bad dirs -> both reported in one refusal
        two = run_cli(env, nargs, ["--rollback", bdir], overrides={"STUB_STAT_OVERRIDE": f"{mdir}=1000:0:755;{pdir}=0:0:757"})
        assert two.returncode != 0 and two.stderr.count("refusing:") >= 2, two.stderr
        # A missing backup source also refuses before mutation
        (Path(bdir.replace("/var/lib/narwhal/k8s-upgrade", str(n1 / "var/lib/narwhal/k8s-upgrade"))) / "packages.env").rename(root / "pk.env")
        miss = run_cli(env, nargs, ["--rollback", bdir])
        assert miss.returncode != 0 and "packages.env" in miss.stderr and "nothing was changed" in miss.stderr, miss.stderr
        (root / "pk.env").rename(Path(bdir.replace("/var/lib/narwhal/k8s-upgrade", str(n1 / "var/lib/narwhal/k8s-upgrade"))) / "packages.env")

        # Real kubeadm layout: root:root 775 dirs are accepted; absent patch says nothing to remove.
        ok775 = f"{n1 / 'etc/kubernetes'}=0:0:775;{mdir}=0:0:775;{kdir}=0:0:775;{pdir}=0:0:700"
        rb = run_cli(env, nargs, ["--rollback", bdir], overrides={"STUB_STAT_OVERRIDE": ok775})
        assert rb.returncode == 0, f"775 rollback failed: {rb.stdout}\n{rb.stderr}"
        assert "v1.35.8" not in (mdir / "kube-apiserver.yaml").read_text()
        assert "patch removed: /etc/kubernetes/patches/etcd+strategic.yaml" not in rb.stdout
        assert "patch absent, nothing to remove: /etc/kubernetes/patches/etcd+strategic.yaml" in rb.stdout

        # Re-run on a partially rolled-back node (packages already old, manifests still new) completes.
        (mdir / "kube-apiserver.yaml").write_text(upgraded_api)
        rb2 = run_cli(env, nargs, ["--rollback", bdir], overrides={"STUB_STAT_OVERRIDE": ok775})
        assert rb2.returncode == 0, f"re-run failed: {rb2.stdout}\n{rb2.stderr}"
        assert "v1.35.8" not in (mdir / "kube-apiserver.yaml").read_text()
        assert read_report(env)["result"] == "PASS"


def _apply_args():
    return ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"]


def test_package_install_rehardens_node_files_and_mode_gate():
    # D-K8SUP-HARDEN: dpkg unpack resets kubelet unit modes to 644; the daily timer would take up to 24h.
    nargs = ["--node", "master-1=u@master-1"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        unit = root / "nodes/master-1/usr/lib/systemd/system/kubelet.service"
        r = run_cli(env, nargs, _apply_args(), overrides={"STUB_APT_RESET_MODES": "1"})
        assert r.returncode == 0, f"apply with mode-resetting packages failed: {r.stdout}\n{r.stderr}"
        log = env["log_file"].read_text()
        assert log.count("systemctl master-1 start narwhal-harden-node-files.service") == 2, log
        assert log.index("apt-get master-1 install -y --allow-downgrades kubelet=") < log.rindex("start narwhal-harden-node-files.service") < log.index("systemctl master-1 restart kubelet")
        assert (unit.stat().st_mode & 0o777) == 0o600
        mode_g = next(g for g in read_report(env)["gates"] if g["id"] == "post_node_file_modes")
        assert mode_g["result"] == "PASS", mode_g

        # Rollback restores packages (dpkg resets modes again): hardening runs again and the rollback gate passes.
        bdir = read_report(env)["backupDir"]
        env["log_file"].write_text("")
        rb = run_cli(env, nargs, ["--rollback", bdir], overrides={"STUB_APT_RESET_MODES": "1"})
        assert rb.returncode == 0, f"{rb.stdout}\n{rb.stderr}"
        lg = env["log_file"].read_text()
        assert lg.index("apt-get master-1 install") < lg.index("start narwhal-harden-node-files.service") < lg.index("restart kubelet")
        assert next(g for g in read_report(env)["gates"] if g["id"] == "rollback_node_file_modes")["result"] == "PASS"
        assert (unit.stat().st_mode & 0o777) == 0o600

    # Hardening unit missing -> the package step FAILs naming the hardening script; kubeadm never runs.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, _apply_args(), overrides={"STUB_NO_HARDEN_UNIT": "1", "STUB_APT_RESET_MODES": "1"})
        assert r.returncode != 0
        # M3: the missing unit is now caught read-only in preflight, before any node is touched.
        hu = next(g for g in read_report(env)["gates"] if g["id"] == "harden_unit")
        assert hu["result"] == "FAIL" and "master-1" in hu["reason"] and "scripts/cluster/harden-node-files.sh" in hu["reason"], hu
        assert "apt-get" not in env["log_file"].read_text() and "upgrade apply" not in env["log_file"].read_text()
        # Service present but failing -> also a step FAIL
        r2 = run_cli(env, nargs, _apply_args(), overrides={"STUB_HARDEN_FAIL": "1", "STUB_APT_RESET_MODES": "1"})
        assert r2.returncode != 0 and "systemctl start narwhal-harden-node-files.service failed" in r2.stderr, r2.stderr

    # Service "succeeds" but modes stay 644 (the 24h regression) -> post_node_file_modes FAIL naming file and mode.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, _apply_args(), overrides={"STUB_APT_RESET_MODES": "1", "STUB_HARDEN_NOOP": "1"})
        assert r.returncode != 0
        mode_g = next(g for g in read_report(env)["gates"] if g["id"] == "post_node_file_modes")
        assert mode_g["result"] == "FAIL" and "/usr/lib/systemd/system/kubelet.service=644:0:0" in mode_g["reason"] and "master-1" in mode_g["reason"], mode_g
        # non-root owner is also refused
        env2 = make_env(Path(td) / "b", [("master-1", "control-plane", "v1.35.7")])
        r3 = run_cli(env2, nargs, _apply_args(), overrides={"STUB_STAT_OVERRIDE": f"{Path(td) / 'b/nodes/master-1/var/lib/kubelet/config.yaml'}=1000:0:600"})
        assert r3.returncode != 0
        g3 = next(g for g in read_report(env2)["gates"] if g["id"] == "post_node_file_modes")
        assert g3["result"] == "FAIL" and "config.yaml=600:1000:0" in g3["reason"], g3


def test_kubeadm_retry_once_after_local_readyz_and_report_fallback():
    nargs = ["--node", "master-1=u@master-1"]
    # D-K8SUP-KUBEADM-RETRY: first attempt fails (VIP gone), local readyz not ok yet then ok, retry once passes.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, _apply_args(), overrides={"STUB_KUBEADM_FAIL_FIRST": "1", "STUB_NODE_READYZ_FAIL_FIRST": "1"})
        assert r.returncode == 0, f"retry-once apply failed: {r.stdout}\n{r.stderr}"
        log = env["log_file"].read_text()
        assert log.count("kubeadm master-1 upgrade apply") == 2, log
        assert "retrying once: kubeadm upgrade apply" in r.stdout + r.stderr
        assert (root / "node-readyz-count.txt").read_text().strip() == "2" or int((root / "node-readyz-count.txt").read_text()) >= 2
        assert read_report(env)["result"] == "PASS"

    # The first attempt already changed the static pod and restarted the apiserver (pid bumped) before failing:
    # the baseline is captured once, so the retry (no further change) still proves the restart.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, _apply_args(), overrides={"STUB_KUBEADM_FAIL_FIRST": "1", "STUB_KUBEADM_FAIL_AFTER_CHANGE": "1"})
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        assert env["log_file"].read_text().count("kubeadm master-1 upgrade apply") == 2
        assert read_report(env)["result"] == "PASS"

    # Fails twice -> FAIL after exactly two attempts, with the --resume recovery hint.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, _apply_args(), overrides={"STUB_KUBEADM_FAIL_FIRST": "2"})
        assert r.returncode != 0
        assert env["log_file"].read_text().count("kubeadm master-1 upgrade apply") == 2
        assert "kubeadm retry failed" in r.stderr and "--apply --resume" in r.stderr, r.stderr
        assert read_report(env)["result"] == "FAIL"

    # Local apiserver never becomes ready within --timeout -> no retry, FAIL with resume hint.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        # Expiry is the subject here: a later --timeout wins over the one run_cli passes.
        r = run_cli(env, nargs, _apply_args() + ["--timeout", "5"], overrides={"STUB_KUBEADM_FAIL_FIRST": "1", "STUB_NODE_READYZ_FAIL_FIRST": "9999"})
        assert r.returncode != 0
        assert env["log_file"].read_text().count("kubeadm master-1 upgrade apply") == 1
        assert "did not become ready" in r.stderr and "--apply --resume" in r.stderr, r.stderr

    # Report publish failure: kubectl error text is shown and the report JSON is written to the state dir.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--preflight"], overrides={"STUB_REPORT_CM_FAIL": "1"})
        assert "failed to publish ConfigMap" in r.stderr and "connection refused" in r.stderr, r.stderr
        saved = sorted(env["state_dir"].glob("unpublished-report-*.json"))
        assert len(saved) == 1 and f"report JSON saved locally: {saved[0]}" in r.stderr, (saved, r.stderr)
        assert json.loads(saved[0].read_text())["schemaVersion"] == "1"
        assert (saved[0].stat().st_mode & 0o777) == 0o600


def _state(env_info: dict) -> dict:
    return json.loads((env_info["state_dir"] / "state.json").read_text())["clusters"]


def _only_cluster_state(env_info: dict) -> dict:
    clusters = _state(env_info)
    assert len(clusters) == 1, clusters
    return next(iter(clusters.values()))


def test_fix6_h1_unfinished_run_refused_and_finished_allows_new():
    nargs = ["--node", "master-1=u@master-1"]
    plain = ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        r1 = run_cli(env, nargs, plain, overrides={"STUB_FAIL_NODE": "master-1"})
        assert r1.returncode != 0
        st = _only_cluster_state(env)
        assert st["checkpointDone"] is True and not st.get("finished"), st
        bdir = st["backupDir"]
        runs_before = sorted(p.name for p in (root / "nodes/master-1/var/lib/narwhal/k8s-upgrade").glob("run.*"))
        log_before = env["log_file"].read_text()

        # A plain --apply over the unfinished run must refuse: no new checkpoint, no node touched, recovery printed.
        r2 = run_cli(env, nargs, plain)
        assert r2.returncode != 0
        assert "--resume" in r2.stderr and f"--rollback {bdir}" in r2.stderr, r2.stderr
        assert "ROLLBACK COMMAND:" in r2.stderr, r2.stderr
        assert sorted(p.name for p in (root / "nodes/master-1/var/lib/narwhal/k8s-upgrade").glob("run.*")) == runs_before
        added = [ln for ln in env["log_file"].read_text()[len(log_before):].splitlines() if "report-cm" not in ln]
        assert not added, f"refused --apply must not touch any node: {added}"
        assert _only_cluster_state(env)["backupDir"] == bdir
        ug = next(g for g in read_report(env)["gates"] if g["id"] == "unfinished_run")
        assert ug["result"] == "FAIL" and bdir in ug["reason"], ug

        # --resume completes; a passing post-verify marks the state finished.
        r3 = run_cli(env, nargs, plain + ["--resume"])
        assert r3.returncode == 0, f"{r3.stdout}\n{r3.stderr}"
        assert _only_cluster_state(env)["finished"] is True

        # A finished run no longer blocks: a plain --apply to the next patch starts a fresh checkpoint.
        r4 = run_cli(env, nargs, ["--target", "v1.35.9", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"],
                     overrides={"STUB_APT_OFFERED": "1.35.9-1.1,1.35.8-1.1", "STUB_OFFERED_VER": "1.35.9-1.1"})
        assert r4.returncode == 0, f"{r4.stdout}\n{r4.stderr}"
        st4 = _only_cluster_state(env)
        assert st4["finished"] is True and st4["backupDir"] != bdir and st4["targetVersion"] == "v1.35.9", st4

    # A fully successful rollback also closes the run: state is cleared and a plain --apply starts again.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, plain, overrides={"STUB_FAIL_NODE": "master-1"})
        assert r.returncode != 0
        bdir = _only_cluster_state(env)["backupDir"]
        rb = run_cli(env, nargs, ["--rollback", bdir])
        assert rb.returncode == 0, f"{rb.stdout}\n{rb.stderr}"
        assert _state(env) == {}, "full successful rollback must clear the recorded run"
        r5 = run_cli(env, nargs, plain)
        assert r5.returncode == 0, f"{r5.stdout}\n{r5.stderr}"


def test_fix6_mixed_version_dpkg_and_harden_unit_preflight_gates():
    nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2"]
    pre = ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--preflight"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7"), ("master-2", "control-plane", "v1.35.7")])
        ok = run_cli(env, nargs, pre)
        assert ok.returncode == 0, f"{ok.stdout}\n{ok.stderr}"
        gates = {g["id"]: g for g in read_report(env)["gates"]}
        for gid in ("version_consistency", "dpkg_audit", "harden_unit", "etcd_snapshot_space"):
            assert gates[gid]["result"] == "PASS", gates[gid]
        assert "var/lib/etcd" in gates["etcd_snapshot_space"]["reason"] and "master-2" in gates["etcd_snapshot_space"]["reason"]

        # master-2's kubeadm package is already newer than the running server -> mixed, names master-2 only.
        (root / "nodes/master-2/pkgs.json").write_text(json.dumps({"kubeadm": "1.35.8-1.1", "kubelet": "1.35.7-1.1", "kubectl": "1.35.7-1.1"}))
        r = run_cli(env, nargs, pre[:-1] + ["--apply"])
        assert r.returncode != 0
        vc = next(g for g in read_report(env)["gates"] if g["id"] == "version_consistency")
        assert vc["result"] == "FAIL" and "master-2" in vc["reason"] and "master-1:" not in vc["reason"], vc
        assert " upgrade " not in env["log_file"].read_text() and "apt-get" not in env["log_file"].read_text()
        assert not list((root / "nodes/master-1/var/lib/narwhal/k8s-upgrade").glob("run.*")), "no checkpoint may be taken"
        (root / "nodes/master-2/pkgs.json").write_text(json.dumps({"kubeadm": "1.35.7-1.1", "kubelet": "1.35.7-1.1", "kubectl": "1.35.7-1.1"}))

        # master-1's static-pod apiserver manifest is already at the target while the server still reports the old one.
        ap = root / "nodes/master-1/etc/kubernetes/manifests/kube-apiserver.yaml"
        orig = ap.read_text()
        ap.write_text(orig.replace("kube-apiserver:v1.35.7", "kube-apiserver:v1.35.8"))
        r2 = run_cli(env, nargs, pre)
        assert r2.returncode != 0
        vc2 = next(g for g in read_report(env)["gates"] if g["id"] == "version_consistency")
        assert vc2["result"] == "FAIL" and "master-1" in vc2["reason"], vc2
        ap.write_text(orig)

        # dpkg --audit non-empty on master-2 -> FAIL naming it.
        r3 = run_cli(env, nargs, pre, overrides={"STUB_DPKG_AUDIT_NODE": "master-2"})
        assert r3.returncode != 0
        da = next(g for g in read_report(env)["gates"] if g["id"] == "dpkg_audit")
        assert da["result"] == "FAIL" and "master-2" in da["reason"] and "half-configured" in da["reason"] and "master-1:" not in da["reason"], da

        # M3: a node without narwhal-harden-node-files.service fails before anything is upgraded.
        r4 = run_cli(env, nargs, pre, overrides={"STUB_NO_HARDEN_UNIT": "1"})
        assert r4.returncode != 0
        hu = next(g for g in read_report(env)["gates"] if g["id"] == "harden_unit")
        assert hu["result"] == "FAIL" and "master-1" in hu["reason"] and "master-2" in hu["reason"], hu

        # L1: /var/lib/etcd staging space is checked as well as the backup target.
        r5 = run_cli(env, nargs, pre, overrides={"STUB_DF_LOW_FOR": "var/lib/etcd"})
        assert r5.returncode != 0
        sp = next(g for g in read_report(env)["gates"] if g["id"] == "etcd_snapshot_space")
        assert sp["result"] == "FAIL" and "/var/lib/etcd" in sp["reason"] and "insufficient disk space" in sp["reason"], sp

        # L2: state dir is owner-only even after a read-only preflight; report copies are 0600.
        assert (env["state_dir"].stat().st_mode & 0o777) == 0o700
        assert ((env["state_dir"] / "last-report.json").stat().st_mode & 0o777) == 0o600


def test_fix6_rollback_state_semantics_and_dpkg_audit():
    nargs = ["--node", "master-1=u@master-1", "--node", "worker-1=u@worker-1"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        r = run_cli(env, nargs, ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"])
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        st = _only_cluster_state(env)
        bdir = st["backupDir"]
        assert set(st["completedNodes"]) == {"master-1", "worker-1"}
        pkgs_m1 = (root / "nodes/master-1/pkgs.json").read_text()

        # Refused rollback on master-1 (dpkg --audit dirty): nothing changes there, its state stays; worker is restored.
        rb = run_cli(env, nargs, ["--rollback", bdir], overrides={"STUB_DPKG_AUDIT_NODE": "master-1"})
        assert rb.returncode != 0
        assert "dpkg --audit reports unfinished package state" in rb.stdout + rb.stderr
        assert (root / "nodes/master-1/pkgs.json").read_text() == pkgs_m1
        st = _only_cluster_state(env)
        assert "master-1" in st["completedNodes"] and "worker-1" not in st["completedNodes"], st
        assert st["rolledBackNodes"] == ["worker-1"], st

        # Subset rollback (master-1 only; worker-1 was restored by the earlier run): together they cover every node,
        # so the run is closed (N1: per-node rollbacks accumulate).
        rb2 = run_cli(env, ["--node", "master-1=u@master-1"], ["--rollback", bdir])
        assert rb2.returncode == 0, f"{rb2.stdout}\n{rb2.stderr}"
        assert _state(env) == {}, "per-node rollbacks that together cover every node must clear the run"
        assert any(g["id"] == "rollback_state" and "master-1" in g["reason"] and "cleared" in g["reason"] for g in read_report(env)["gates"])

        # Re-running a full rollback over the cleared state stays a no-op success.
        rb3 = run_cli(env, nargs, ["--rollback", bdir])
        assert rb3.returncode == 0, f"{rb3.stdout}\n{rb3.stderr}"
        assert _state(env) == {}
        # same-minor rollback: no addon recovery note
        assert "cross-minor" not in rb3.stdout


def test_fix6_apply_failure_and_signal_hint_order_and_state_write_failure():
    plain = ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"]
    two_cp = [("master-1", "control-plane", "v1.35.7"), ("master-2", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")]
    nargs3 = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2", "--node", "worker-1=u@worker-1"]
    # M4: failing worker -> failed node first, then touched nodes workers-first / control planes in reverse apply order.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), two_cp)
        r = run_cli(env, nargs3, plain, overrides={"STUB_FAIL_KUBELET_NODE": "worker-1"})
        assert r.returncode != 0
        order = [ln.split("--node ")[1].split()[0] for ln in r.stderr.splitlines() if ln.startswith("ROLLBACK COMMAND:")]
        assert order == ["worker-1=u@worker-1", "master-2=u@master-2", "master-1=u@master-1"], order
    # M5: SIGTERM while master-2 is being upgraded prints hints for master-2 AND the earlier master-1 (reverse order).
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), two_cp[:2])
        sub_env = {k: v for k, v in env.items() if isinstance(v, str) and k != "kubeconfig"}
        sub_env["HOME"] = os.environ.get("HOME", "/tmp")
        sub_env["STUB_SLEEP_KUBEADM_NODE"] = "master-2"
        sub_env["STUB_SLEEP_KUBEADM_SECS"] = "5"
        cmd = [BASH_BIN, str(UPGRADE_SH), "--kubeconfig", env["kubeconfig"], "--timeout", SUCCESS_WAIT, "--node", "master-1=u@master-1", "--node", "master-2=u@master-2"] + plain
        proc = subprocess.Popen(cmd, env=sub_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        deadline = time.time() + HANG_TIMEOUT
        while time.time() < deadline:
            if "kubeadm master-2 upgrade node" in env["log_file"].read_text():
                break
            time.sleep(0.05)
        os.killpg(proc.pid, signal.SIGTERM)
        _out, err = proc.communicate(timeout=HANG_TIMEOUT)
        order = [ln.split("--node ")[1].split()[0] for ln in err.splitlines() if ln.startswith("ROLLBACK COMMAND:")]
        assert order == ["master-2=u@master-2", "master-1=u@master-1"], f"M5 order {order}\n{err}"
    # L4: a state write that fails around a step is a step FAIL (set -e is off under `if !`), never a silent pass.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        r = run_cli(env, ["--node", "master-1=u@master-1", "--node", "worker-1=u@worker-1"], plain + ["--accept-downtime"],
                    overrides={"STUB_BREAK_STATE_DIR": str(env["state_dir"])})
        assert r.returncode != 0
        assert "could not be recorded" in r.stderr or "cannot record step" in r.stderr, r.stderr
        rep = read_report(env)
        assert any(n["name"] == "master-1" and n["result"] == "FAIL" and n["step"] == "drain" for n in rep["nodes"]), rep["nodes"]
        assert "ROLLBACK COMMAND:" in r.stderr
        assert "kubeadm master-1 upgrade" not in env["log_file"].read_text()


def test_fix6_node_lock_detach_and_conformance_runner():
    nargs = ["--node", "master-1=u@master-1"]
    plain = ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"]
    # M2: mutating actions go through the launcher (systemd-run, flock) with non-interactive apt; read-only ones do not.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, plain)
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        log = env["log_file"].read_text()
        assert "systemd-run master-1 --quiet --wait --pipe --collect" in log, log
        assert "setsid master-1" not in log
        assert "apt-env master-1 DEBIAN_FRONTEND=noninteractive" in log
        assert log.index("systemd-run master-1") < log.index("apt-get master-1 install")
        assert not list((root / "nodes/master-1/var/lib/narwhal/k8s-upgrade").glob(".node-script.*")), "temp node scripts must be cleaned up"
        pre_log_len = len(log)
        run_cli(env, nargs, ["--target", "v1.35.9", "--release-date", GOOD_REL_DATE, "--preflight"])
        assert "systemd-run" not in env["log_file"].read_text()[pre_log_len:], "read-only actions must not be wrapped"

    # No systemd-run on the node -> setsid -w fallback, same result.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, plain, overrides={"K8S_SYSTEMD_RUN_DIR": str(Path(td) / "absent")})
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        log = env["log_file"].read_text()
        assert "setsid master-1 -w" in log and "systemd-run master-1" not in log, log

    # A held node lock fails fast with rc 75 semantics: nothing mutated, clear message, no packages touched.
    import fcntl
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        lock = root / "nodes/master-1/var/lib/narwhal/k8s-upgrade/.lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            r = run_cli(env, nargs, plain)
        finally:
            os.close(fd)
        assert r.returncode != 0
        assert "holds" in r.stderr and ".lock" in r.stderr, r.stderr
        assert "apt-get" not in env["log_file"].read_text() and "upgrade apply" not in env["log_file"].read_text()

    # L3: only the exact run-conformance.sh runner is ever executed (never "first *.sh"); absent -> SKIP.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        cdir = root / "conformance"
        cdir.mkdir()
        marker = root / "other-ran"
        write_exec(cdir / "aaa-other.sh", f"#!/usr/bin/env bash\ntouch {marker}\n")
        write_exec(cdir / "run.sh", f"#!/usr/bin/env bash\ntouch {marker}\n")
        verify = ["--verify", "--target", "v1.35.7", "--with-conformance"]
        r = run_cli(env, nargs, verify, overrides={"CONFORMANCE_DIR": str(cdir)})
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        g = next(g for g in read_report(env)["gates"] if g["id"] == "post_conformance")
        assert g["result"] == "SKIP" and "run-conformance.sh" in g["reason"] and not marker.exists(), g
        args_file = root / "runner-args"
        write_exec(cdir / "run-conformance.sh", f"#!/usr/bin/env bash\necho \"$@\" > {args_file}\nexit \"${{STUB_CONF_RC:-0}}\"\n")
        r2 = run_cli(env, nargs, verify, overrides={"CONFORMANCE_DIR": str(cdir)})
        assert r2.returncode == 0
        assert args_file.read_text().strip() == "dry-run" and not marker.exists()
        assert next(g for g in read_report(env)["gates"] if g["id"] == "post_conformance")["result"] == "PASS"
        r3 = run_cli(env, nargs, verify, overrides={"CONFORMANCE_DIR": str(cdir), "STUB_CONF_RC": "3"})
        assert r3.returncode != 0
        g3 = next(g for g in read_report(env)["gates"] if g["id"] == "post_conformance")
        assert g3["result"] == "FAIL" and "rc=3" in g3["reason"], g3


def _hint_nodes(err: str, prefix: str) -> list[str]:
    return [ln.split("--node ")[1].split()[0] for ln in err.splitlines() if ln.startswith(prefix)]


def test_fix7_n1_per_node_rollbacks_close_the_run_and_combined_hint():
    three = [("master-1", "control-plane", "v1.35.7"), ("master-2", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")]
    nargs3 = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2", "--node", "worker-1=u@worker-1"]
    plain = ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply"]
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), three)
        r = run_cli(env, nargs3, plain, overrides={"STUB_FAIL_KUBELET_NODE": "worker-1"})
        assert r.returncode != 0
        st = _only_cluster_state(env)
        bdir = st["backupDir"]
        assert st["allNodes"] == ["master-1", "master-2", "worker-1"], st
        # Failure path: the combined all-nodes command precedes the per-node ones.
        first_all = r.stderr.find("ROLLBACK ALL-NODES COMMAND:")
        assert 0 <= first_all < r.stderr.find("\nROLLBACK COMMAND:", first_all), r.stderr
        # Refusal path prints it too, with the nodes in the order the script needs (workers first, CPs reversed).
        refused = run_cli(env, nargs3, plain)
        assert refused.returncode != 0
        assert _hint_nodes(refused.stderr, "ROLLBACK ALL-NODES COMMAND:") == ["worker-1=u@worker-1"], refused.stderr
        line = next(ln for ln in refused.stderr.splitlines() if ln.startswith("ROLLBACK ALL-NODES COMMAND:"))
        toks = line.split()
        assert [t for t in toks if "=u@" in t] == ["worker-1=u@worker-1", "master-2=u@master-2", "master-1=u@master-1"], line
        assert line.endswith(f"--rollback {bdir}"), line
        order = _hint_nodes(refused.stderr, "ROLLBACK COMMAND:")
        assert order == ["worker-1=u@worker-1", "master-2=u@master-2", "master-1=u@master-1"], order
        # Partial per-node rollback (first two hints) keeps the run open: plain --apply is still refused.
        for mapping in order[:2]:
            rb = run_cli(env, ["--node", mapping], ["--rollback", bdir])
            assert rb.returncode == 0, f"{rb.stdout}\n{rb.stderr}"
        assert _only_cluster_state(env)["backupDir"] == bdir
        partial = run_cli(env, nargs3, plain)
        assert partial.returncode != 0 and "refusing a fresh --apply" in partial.stderr, partial.stderr
        # The last printed per-node command completes the set: the run closes and a plain --apply is accepted.
        rb = run_cli(env, ["--node", order[2]], ["--rollback", bdir])
        assert rb.returncode == 0, f"{rb.stdout}\n{rb.stderr}"
        assert _state(env) == {}, "per-node rollbacks of every node, in hint order, must clear the run"
        # The stub cluster keeps its upgraded kubelet versions after a rollback, so preflight may still fail on
        # version_rule; what matters here is that the unfinished-run refusal is gone.
        after = run_cli(env, nargs3, plain)
        assert "refusing a fresh --apply" not in after.stderr and "unfinished_run" not in after.stdout, f"{after.stdout}\n{after.stderr}"


def test_v137_v1beta3_kubeadm_config_refused():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.36.0"), ("master-2", "control-plane", "v1.36.0")])
        c = json.loads(env["cluster_file"].read_text())
        c["kubeadmConfig"] = (
            "apiVersion: kubeadm.k8s.io/v1beta3\n"
            "kind: ClusterConfiguration\n"
            "kubernetesVersion: v1.36.0\n"
            "apiServer:\n"
            "  extraArgs:\n"
            "    oidc-issuer-url: https://keycloak.local.narwhal.internal/realms/narwhal\n"
            "    oidc-client-id: kubernetes\n"
            "    oidc-username-claim: preferred_username\n"
            "    oidc-groups-claim: groups\n"
            "    oidc-username-prefix: 'oidc:'\n"
            "    oidc-groups-prefix: 'oidc:'\n"
            "    oidc-ca-file: /etc/kubernetes/pki/oidc-ca.crt\n"
        )
        env["cluster_file"].write_text(json.dumps(c))
        compat_p = root / "matrix.json"
        compat_p.write_text(json.dumps({
            "schemaVersion": 1,
            "supportedRows": {"1.36": {"cilium": {"min": "1.19"}}, "1.37": {"cilium": {"min": "1.19"}}},
            "pinned": {"kubernetes": "1.36.0", "cilium": "1.19.4"},
        }), encoding="utf-8")
        nargs = ["--node", "master-1=u@master-1", "--node", "master-2=u@master-2"]
        r = run_cli(
            env, nargs,
            ["--target", "v1.37.0", "--release-date", GOOD_REL_DATE, "--preflight"],
            overrides={"COMPAT_MATRIX_PATH": str(compat_p), "STUB_OFFERED_VER": "1.37.0-1.1"},
        )
        assert r.returncode != 0, f"v1.37.0 preflight must refuse v1beta3 kubeadmConfig: {r.stdout}\n{r.stderr}"
        gates = read_report(env)["gates"]
        oidc_gate = next(g for g in gates if g["id"] == "oidc_persistence")
        assert oidc_gate["result"] == "FAIL" and "v1beta3" in oidc_gate["reason"] and "kubeadm config migrate" in oidc_gate["reason"], oidc_gate


def test_stale_checkpoint_state_is_reported_and_kept():
    # A state entry whose checkpoint dir exists on no node (e.g. a destroyed VM that reused the API URL) stays fail-closed
    # but is reported as stale with the archive hint; the state file is never touched.
    nargs = ["--node", "master-1=u@master-1"]
    plain = ["--target", "v1.35.8", "--release-date", GOOD_REL_DATE, "--apply", "--accept-downtime"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        assert run_cli(env, nargs, plain, overrides={"STUB_FAIL_NODE": "master-1"}).returncode != 0
        st = _only_cluster_state(env)
        bdir = st["backupDir"]
        shutil.rmtree(root / "nodes/master-1/var/lib/narwhal/k8s-upgrade" / Path(bdir).name)
        state_before = (env["state_dir"] / "state.json").read_text()
        log_before = env["log_file"].read_text()
        r = run_cli(env, nargs, plain)
        assert r.returncode != 0, f"{r.stdout}\n{r.stderr}"
        assert "looks stale" in r.stderr and "absent on all 1 node(s)" in r.stderr and bdir in r.stderr, r.stderr
        assert "state.json.stale-" in r.stderr and "ROLLBACK COMMAND:" not in r.stderr, r.stderr
        ug = next(g for g in read_report(env)["gates"] if g["id"] == "unfinished_run")
        assert ug["result"] == "FAIL" and "stale state" in ug["reason"] and bdir in ug["reason"], ug
        assert (env["state_dir"] / "state.json").read_text() == state_before, "stale entry must never be auto-deleted"
        added = [ln for ln in env["log_file"].read_text()[len(log_before):].splitlines() if "report-cm" not in ln]
        assert not added, f"refused --apply must not touch any node: {added}"


def test_verify_cluster_topology_and_mirror_pod_poll():
    ver = ["--verify", "--target", "v1.35.7"]
    topo = lambda env: (env["cluster_file"].parent / "verify-topology.log").read_text().split()

    # Measured 1 CP + 1 node => verify-cluster.sh runs as single; an explicit NARWHAL_TOPOLOGY is honoured as is.
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, ["--node", "master-1=u@master-1"], ver)
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        assert topo(env) == ["single"], topo(env)
        run_cli(env, ["--node", "master-1=u@master-1"], ver, overrides={"NARWHAL_TOPOLOGY": "ha"})
        assert topo(env) == ["single", "ha"], topo(env)

    # Anything bigger than 1 CP + 1 node must never be silently downgraded: variable stays unset (HA expectations).
    with tempfile.TemporaryDirectory() as td:
        env = make_env(Path(td), [("master-1", "control-plane", "v1.35.7"), ("worker-1", "worker", "v1.35.7")])
        r = run_cli(env, ["--node", "master-1=u@master-1", "--node", "worker-1=u@worker-1"], ver)
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        assert topo(env) == ["<unset>"], topo(env)

    # Mirror pods not Ready right after the static-pod restart: poll (bounded) instead of failing on the first read.
    nargs = ["--node", "master-1=u@master-1"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, ver, overrides={"STUB_MIRROR_NOTREADY_READS": "2"})
        assert r.returncode == 0, f"{r.stdout}\n{r.stderr}"
        gates = {g["id"]: g for g in read_report(env)["gates"]}
        assert gates["post_apiserver_mirror_pods"]["result"] == "PASS", gates["post_apiserver_mirror_pods"]
        assert (root / "mirror-reads").read_text() == "3"
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = make_env(root, [("master-1", "control-plane", "v1.35.7")])
        r = run_cli(env, nargs, ver, overrides={"STUB_MIRROR_NOTREADY_READS": "99"})
        assert r.returncode != 0
        gates = {g["id"]: g for g in read_report(env)["gates"]}
        assert gates["post_apiserver_mirror_pods"]["result"] == "FAIL", gates["post_apiserver_mirror_pods"]
        assert (root / "mirror-reads").read_text() == "3", "poll must stay bounded by MIRROR_PODS_MAX_ATTEMPTS"


def main() -> int:
    tests = [
        test_minor_skip_downgrade_and_injection,
        test_helper_crash_and_missing_yq,
        test_cooling_and_image_gates,
        test_single_cp_downtime_and_incomplete_nodes,
        test_preflight_blocks_apply_and_preserves_rc,
        test_pid_unchanged_and_first_cp_resume,
        test_plus1_minor_apply_kube_bench_report_history_and_rollback,
        test_drain_failure_and_cluster_keyed_state,
        test_h1_rollback_then_resume_and_verify_gates,
        test_h2_kubeadm_klog_warning_stderr,
        test_m1_rollback_readyz_wait_and_timeout,
        test_l1_to_l8_and_open_questions,
        test_ctr_fallback_and_failed_checkpoint_rerun,
        test_damaged_snapshot_is_refused,
        test_rollback_dir_safety_all_or_nothing_and_rerun,
        test_package_install_rehardens_node_files_and_mode_gate,
        test_kubeadm_retry_once_after_local_readyz_and_report_fallback,
        test_fix6_h1_unfinished_run_refused_and_finished_allows_new,
        test_fix6_mixed_version_dpkg_and_harden_unit_preflight_gates,
        test_fix6_rollback_state_semantics_and_dpkg_audit,
        test_fix6_apply_failure_and_signal_hint_order_and_state_write_failure,
        test_fix6_node_lock_detach_and_conformance_runner,
        test_fix7_n1_per_node_rollbacks_close_the_run_and_combined_hint,
        test_v137_v1beta3_kubeadm_config_refused,
        test_stale_checkpoint_state_is_reported_and_kept,
        test_verify_cluster_topology_and_mirror_pod_poll,
    ]
    # Every case has its own temp dir, stubs, state dir and environment, so they run in parallel (#1141).
    pool = ThreadPoolExecutor(max_workers=4)
    futures = {pool.submit(fn): fn.__name__ for fn in tests}
    try:
        for done in as_completed(futures):
            if done.exception() is not None:
                break  # leave the loop here: as_completed() is never told about a cancelled future and would wait for ever
        pool.shutdown(cancel_futures=True)  # cancel the queued cases, wait for the running ones
    except BaseException:  # Ctrl-C
        _STOP.set()
        raise
    finally:
        pool.shutdown(cancel_futures=True)
    failed = False
    for fut, name in futures.items():
        if fut.cancelled() or fut.exception() is None:
            continue
        failed = True
        err = fut.exception()
        print(f"FAIL: R471b {name}: {type(err).__name__}: {err}", file=sys.stderr)
        traceback.print_exception(type(err), err, err.__traceback__)
    if failed:
        return 1
    print(f"PASS: R471b k8s upgrade behavioural harness ({len(tests)} suites passed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
