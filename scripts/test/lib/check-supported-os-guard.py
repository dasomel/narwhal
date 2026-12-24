#!/usr/bin/env python3
"""R462: unsupported host OS fails fast before any node change (narwhal#959, D-959-OS-GUARD).

Usage: check-supported-os-guard.py [--mutation-verify]

Pins four things:
  1. scripts/common/lib.sh holds the single supported-OS definition and require_supported_os, and
     every node-side apt entry point sources lib.sh and calls the guard before its first
     host-mutating command.
  2. Every non-test shell script that runs apt/dpkg is either such an entry point or is on an
     allowlist with a reason (it runs on an operator machine, a builder container or over ssh, not
     on the node being provisioned), so a new apt script cannot be added without a decision.
  3. Kakao: scripts/cloud/lib-ssh.sh preflight_supported_os reuses the lib.sh definition over ssh and is
     called by stage-kakao-nodes.sh, configure-node-proxy.sh and provision-kakao.sh before their first
     node-changing step; NARWHAL_ALLOW_UNSUPPORTED_OS reaches the node scripts (Vagrantfile provisioner
     env, provision-kakao node_env).
  4. The guard really runs (real bash, fake os-release): rocky 9, debian 12 and ubuntu 22.04 fail with
     the detected ID/VERSION_ID and the supported list on stderr, ubuntu 24.04/26.04 pass, and
     NARWHAL_ALLOW_UNSUPPORTED_OS=1 passes with a loud warning.
"""
import copy
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

LIB = "scripts/common/lib.sh"
REG = "scripts/test/regression-check-kakao.sh"
# Node-side scripts: run on the Ubuntu VM being provisioned (Vagrant provisioner or staged to
# /home/vagrant/scripts by scripts/cloud/stage-kakao-nodes.sh). Each must guard before it mutates.
ENTRY_POINTS = [
    "scripts/common/01-prerequisites.sh",
    "scripts/common/02-containerd.sh",
    "scripts/common/03-k8s-install.sh",
    "scripts/cluster/01-nfs-server.sh",
    "scripts/cluster/10-dnsmasq.sh",
]
# apt/dpkg appears but the script does not run on the node being provisioned: guarding it would
# block macOS/CI/bastion work that must stay possible (D-959-OS-GUARD).
ALLOWLIST = {
    "scripts/up.sh": "runs on the operator host (macOS); apt/dpkg only inside `vagrant ssh` repair commands",
    "scripts/airgap/02-save-images.sh": "bundle build on macOS/Linux; apt only in an install hint message",
    "scripts/airgap/07-save-apt-packages.sh": "bundle build; apt runs in an ubuntu builder container or over --ssh, not on the host",
    "scripts/airgap/lib/collect-deb-copyright.sh": "read-only dpkg-deb inside the 07 builder, no host mutation",
    "scripts/airgap/lib/fetch-security-db.sh": "bundle build on the operator host; apt only in an install hint message",
    "scripts/cloud/configure-node-proxy.sh": "operator-host script; writes apt proxy config on nodes over ssh",
    "scripts/cloud/provision-kakao.sh": "operator-host orchestrator; runs apt on the bastion/nodes over ssh, the node scripts it stages guard themselves",
    "scripts/cloud/setup-bastion-proxy.sh": "operator-host script; installs squid on the bastion over ssh",
    "scripts/cloud/stage-kakao-nodes.sh": "operator-host script; its apt/dpkg commands are shipped to nodes over ssh",
    "scripts/ops/lib/k8s-upgrade-node.sh": "operator-invoked Kubernetes upgrade helper run over ssh/sudo on already-provisioned kubeadm nodes by scripts/ops/upgrade-k8s.sh (not a Vagrantfile provisioner)",
}
# Scripts that change a node over ssh before any node-side script runs: preflight_supported_os must be
# called before the marker (the first top-level node-changing loop / stage dispatch).
CLOUD_PREFLIGHT = {
    "scripts/cloud/stage-kakao-nodes.sh": re.compile(r'^for ip in "\$\{NODES\[@\]\}"; do'),
    "scripts/cloud/configure-node-proxy.sh": re.compile(r'^for ip in "\$\{NODES\[@\]\}"; do'),
    "scripts/cloud/provision-kakao.sh": re.compile(r'^for arg in "\$@"; do'),
}
CLOUD_LIB = "scripts/cloud/lib-ssh.sh"
CLOUD_ENV = "scripts/cloud/provision-kakao.sh"
VAGRANT = "Vagrantfile"
OVERRIDE = "NARWHAL_ALLOW_UNSUPPORTED_OS"
# apt-less node scripts are deliberately unguarded: in the normal order 01-prerequisites runs first.
SKIP_PREFIXES = ("scripts/test/",)
APT_RE = re.compile(r"\b(apt-get|apt|dpkg|dpkg-query|dpkg-deb)\b")
# set -euo pipefail, source <path>, NAME=single-word-value (no space, ;, &, |, $, `, redirect): no node change.
SAFE_PRE_RE = re.compile(r"^\s*(set\s+-[A-Za-z]+(\s+[A-Za-z]+)?|source\s+\S+|[A-Za-z_][A-Za-z0-9_]*=[^\s;&|`$()<>\"']*|[A-Za-z_][A-Za-z0-9_]*=\"[^\"`$(;&|<>]*\")\s*$")
GUARD_RE = re.compile(r"^\s*require_supported_os\s*$")
SOURCE_RE = re.compile(r"^\s*source\s+/home/vagrant/scripts/common/lib\.sh\s*$")


def code_lines(text):
    return [(i, ln) for i, ln in enumerate(text.splitlines()) if ln.strip() and not ln.lstrip().startswith("#")]


def check_entry(path, text):
    errs = []
    lines = code_lines(text)
    guard = next((i for i, ln in lines if GUARD_RE.match(ln)), None)
    src = next((i for i, ln in lines if SOURCE_RE.match(ln)), None)
    if guard is None:
        return [f"{path}: require_supported_os is never called"]
    if src is None or src > guard:
        errs.append(f"{path}: lib.sh must be sourced before require_supported_os")
    # Only shebang/comments (dropped by code_lines), set, source and plain variable assignments may
    # precede the guard; any other statement (touch, a redirect, a command) is a node change or hides one.
    for i, ln in lines:
        if i >= guard:
            break
        if not SAFE_PRE_RE.match(ln):
            errs.append(f"{path}: line {i + 1} runs before require_supported_os and is not set/source/assignment: {ln.strip()!r}")
    return errs


def check_cloud(texts):
    errs = []
    lib = texts["cloudlib"]
    m = re.search(r"^preflight_supported_os\(\) \{.*?^\}", lib, re.M | re.S)
    if not m:
        errs.append(f"{CLOUD_LIB}: preflight_supported_os is missing")
    else:
        body = m.group(0)
        if "BASH_SOURCE" not in body or "../common/lib.sh" not in body:
            errs.append(f"{CLOUD_LIB}: preflight_supported_os must resolve lib.sh by BASH_SOURCE (../common/lib.sh), not the caller's cwd")
        elif body.find("missing scripts/common/lib.sh") < 0 or body.find("missing scripts/common/lib.sh") > body.find("ssh_node"):
            errs.append(f"{CLOUD_LIB}: preflight_supported_os must fail on a missing lib.sh before any ssh")
        if 'cat "${osdef}"' not in body or "require_supported_os" not in body or "ssh_node" not in body or "bash -s" not in body:
            errs.append(f"{CLOUD_LIB}: preflight_supported_os must pipe scripts/common/lib.sh + require_supported_os to the node over ssh_node")
        if "return \"${rc}\"" not in body:
            errs.append(f"{CLOUD_LIB}: preflight_supported_os must fail when any node fails")
        if "/etc/os-release" in body or "VERSION_ID" in body:
            errs.append(f"{CLOUD_LIB}: preflight_supported_os must not duplicate the OS definition")
    for path, marker in CLOUD_PREFLIGHT.items():
        lines = code_lines(texts["cloud:" + path])
        call = next((i for i, ln in lines if re.match(r"^preflight_supported_os\b.*\|\| exit 1\s*$", ln)), None)
        mark = next((i for i, ln in lines if marker.match(ln)), None)
        src = next((i for i, ln in lines if re.match(r"^source scripts/cloud/lib-ssh\.sh\s*$", ln)), None)
        if call is None:
            errs.append(f"{path}: preflight_supported_os is never called (with || exit 1)")
        elif mark is None:
            errs.append(f"{path}: marker for the first node-changing step not found")
        elif call > mark:
            errs.append(f"{path}: preflight_supported_os (line {call + 1}) runs after the first node-changing step (line {mark + 1})")
        if call is not None and (src is None or src > call):
            errs.append(f"{path}: lib-ssh.sh must be sourced before preflight_supported_os")
    env = texts["cloud:" + CLOUD_ENV]
    nm = re.search(r"^node_env\(\) \{.*?^\}", env, re.M | re.S)
    if not nm or OVERRIDE + "=" not in nm.group(0):
        errs.append(f"{CLOUD_ENV}: node_env does not forward {OVERRIDE}")
    vf = texts["vagrant"]
    for path in ENTRY_POINTS:
        segs = [seg for seg in re.split(r"(?=vm\.provision)", vf) if f'path: "{path}"' in seg]
        if not segs:
            errs.append(f"{VAGRANT}: no provisioner for {path}")
        for seg in segs:
            if OVERRIDE not in seg.split("\n      end")[0]:
                errs.append(f"{VAGRANT}: provisioner for {path} does not pass {OVERRIDE}")
    return errs


def find_bash():
    return "/bin/bash" if os.path.exists("/bin/bash") else "bash"


def run_guard(lib_text, release, env_extra=None):
    with tempfile.TemporaryDirectory() as d:
        libp = Path(d) / "lib.sh"
        libp.write_text(lib_text, encoding="utf-8")
        relp = Path(d) / "os-release"
        if release is not None:
            relp.write_text(release, encoding="utf-8")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "NARWHAL_OS_RELEASE_FILE": str(relp)}
        env.update(env_extra or {})
        p = subprocess.run(
            [find_bash(), "-c", f'. "{libp}"; require_supported_os; echo REACHED'],
            env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT,
        )
        return p.returncode, p.stdout, p.stderr


def rel(id_, ver):
    return f'NAME="x"\nID={id_}\nVERSION_ID="{ver}"\nID_LIKE=debian\n'


def behavior(lib_text):
    errs = []
    for id_, ver in (("rocky", "9.4"), ("debian", "12"), ("ubuntu", "22.04")):
        rc, out, err = run_guard(lib_text, rel(id_, ver))
        if rc == 0 or "REACHED" in out:
            errs.append(f"guard accepted {id_} {ver}")
        if f"ID={id_}" not in err or f"VERSION_ID={ver}" not in err or "24.04" not in err or "26.04" not in err:
            errs.append(f"guard message for {id_} {ver} lacks detected ID/VERSION_ID or the supported list: {err!r}")
    rc, out, err = run_guard(lib_text, None)
    if rc == 0:
        errs.append("guard accepted a missing os-release")
    for ver in ("24.04", "26.04"):
        rc, out, err = run_guard(lib_text, rel("ubuntu", ver))
        if rc != 0 or "REACHED" not in out:
            errs.append(f"guard rejected supported ubuntu {ver}: {err!r}")
    rc, out, err = run_guard(lib_text, rel("rocky", "9.4"), {"NARWHAL_ALLOW_UNSUPPORTED_OS": "1"})
    if rc != 0 or "REACHED" not in out:
        errs.append("override did not continue")
    if "continuing because" not in err or "NARWHAL_ALLOW_UNSUPPORTED_OS" not in err or "ID=rocky" not in err:
        errs.append(f"override is silent or lacks detail: {err!r}")
    rc, out, err = run_guard(lib_text, rel("rocky", "9.4"), {"NARWHAL_ALLOW_UNSUPPORTED_OS": "0"})
    if rc == 0:
        errs.append("override value other than 1 must not bypass the guard")
    rc, out, err = run_guard(lib_text, rel("ubuntu", "24.04"), {"NARWHAL_ALLOW_UNSUPPORTED_OS": "1"})
    if "continuing because" in err:
        errs.append("override warned on a supported OS")
    rc, out, err = run_guard(lib_text, rel("ubuntu", "24.04"))
    if "NARWHAL_OS_RELEASE_FILE" not in err:
        errs.append("NARWHAL_OS_RELEASE_FILE replaces /etc/os-release silently (no stderr warning)")
    rc, out, err = run_guard(lib_text, 'NAME="x"\n', {"ID": "ubuntu", "VERSION_ID": "24.04"})
    if rc == 0 or "REACHED" in out:
        errs.append("caller-exported ID/VERSION_ID leaked into the check (fail-open on an os-release without them)")
    return errs


def check(texts):
    errs = []
    lib = texts["lib"]
    if "require_supported_os()" not in lib or "NARWHAL_SUPPORTED_OS_ID" not in lib or "NARWHAL_SUPPORTED_OS_VERSIONS" not in lib:
        errs.append("lib.sh lacks the supported-OS definition or require_supported_os")
    for path in ENTRY_POINTS:
        errs += check_entry(path, texts["entry:" + path])
    for path, text in texts.items():
        if not path.startswith("scan:"):
            continue
        p = path[5:]
        if p in ENTRY_POINTS:
            continue
        if any(APT_RE.search(ln) for _, ln in code_lines(text)) and p not in ALLOWLIST:
            errs.append(f"{p} runs apt/dpkg but is neither a guarded entry point nor allowlisted with a reason")
    errs += check_cloud(texts)
    reg = texts["reg"]
    if "check-supported-os-guard.py --mutation-verify" not in reg or "R462" not in reg:
        errs.append("R462 is not registered with --mutation-verify")
    errs += behavior(lib)
    return errs


def load(root):
    texts = {"lib": (root / LIB).read_text(encoding="utf-8"), "reg": (root / REG).read_text(encoding="utf-8")}
    for p in ENTRY_POINTS:
        texts["entry:" + p] = (root / p).read_text(encoding="utf-8")
    for p in CLOUD_PREFLIGHT:
        texts["cloud:" + p] = (root / p).read_text(encoding="utf-8")
    texts["cloudlib"] = (root / CLOUD_LIB).read_text(encoding="utf-8")
    texts["vagrant"] = (root / VAGRANT).read_text(encoding="utf-8")
    out = subprocess.run(["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "scripts"], capture_output=True, text=True, check=True).stdout
    for p in out.splitlines():
        if p.endswith(".sh") and not p.startswith(SKIP_PREFIXES) and (root / p).is_file():
            texts["scan:" + p] = (root / p).read_text(encoding="utf-8")
    for p in ALLOWLIST:
        if "scan:" + p not in texts:
            raise SystemExit(f"FAIL: allowlisted script {p} does not exist (stale allowlist)")
    return texts


E = "scripts/common/02-containerd.sh"
GUARD = "require_supported_os\n"
SRC = "source /home/vagrant/scripts/common/lib.sh\n"
CALL = {
    "scripts/cloud/stage-kakao-nodes.sh": 'preflight_supported_os "${NODES[@]}" || exit 1\n',
    "scripts/cloud/configure-node-proxy.sh": 'preflight_supported_os "${NODES[@]}" || exit 1\n',
    "scripts/cloud/provision-kakao.sh": 'preflight_supported_os "${ALL_NODES[@]}" || exit 1\n',
}
# (name, key, old, new): first occurrence of old in texts[key] becomes new; the check must then fail.
MUTATIONS = [
    ("01-prerequisites guard removed", "entry:scripts/common/01-prerequisites.sh", GUARD, ""),
    ("02-containerd guard removed", "entry:" + E, GUARD, ""),
    ("03-k8s-install guard removed", "entry:scripts/common/03-k8s-install.sh", GUARD, ""),
    ("01-nfs-server guard removed", "entry:scripts/cluster/01-nfs-server.sh", GUARD, ""),
    ("10-dnsmasq guard removed", "entry:scripts/cluster/10-dnsmasq.sh", GUARD, ""),
    ("guard commented out", "entry:" + E, GUARD, "# require_supported_os\n"),
    ("lib.sh source removed", "entry:" + E, SRC, ""),
    ("touch inserted before the guard", "entry:" + E, GUARD, "touch /tmp/x\n" + GUARD),
    ("redirect inserted before the guard", "entry:" + E, GUARD, "echo x > /etc/x\n" + GUARD),
    ("env-prefixed command inserted before the guard", "entry:" + E, GUARD, "DEBIAN_FRONTEND=noninteractive apt-get install -y foo\n" + GUARD),
    ("assignment then ; command inserted before the guard", "entry:" + E, GUARD, "X=1; touch /etc/x\n" + GUARD),
    ("assignment then && command inserted before the guard", "entry:" + E, GUARD, "X=1 && rm -rf /srv\n" + GUARD),
    ("lib guard function renamed", "lib", "require_supported_os()", "require_supported_os_x()"),
    ("lib ID check dropped", "lib", 'if [ "${id}" = "${NARWHAL_SUPPORTED_OS_ID}" ]; then', 'NARWHAL_SUPPORTED_OS_VERSIONS="${NARWHAL_SUPPORTED_OS_VERSIONS} 12 9.4"; if true; then'),
    ("lib accepts ubuntu 22.04", "lib", 'NARWHAL_SUPPORTED_OS_VERSIONS="24.04 26.04"', 'NARWHAL_SUPPORTED_OS_VERSIONS="22.04 24.04 26.04"'),
    ("lib drops 26.04", "lib", 'NARWHAL_SUPPORTED_OS_VERSIONS="24.04 26.04"', 'NARWHAL_SUPPORTED_OS_VERSIONS="24.04"'),
    ("lib guard never fails", "lib", '  echo "ERROR: unsupported OS: detected ID=${id} VERSION_ID=${ver}." >&2\n', '  return 0\n'),
    ("lib failure omits detected ID", "lib", "detected ID=${id} VERSION_ID=${ver}.", "detected an OS."),
    ("lib failure omits supported list", "lib", "supports ${NARWHAL_SUPPORTED_OS_ID} ${NARWHAL_SUPPORTED_OS_VERSIONS} only", "supports a few releases only"),
    ("lib override silent", "lib", '    echo "WARNING: unsupported OS ID=${id} VERSION_ID=${ver}; continuing because NARWHAL_ALLOW_UNSUPPORTED_OS=1." >&2\n', ""),
    ("lib override accepts any value", "lib", 'if [ "${NARWHAL_ALLOW_UNSUPPORTED_OS:-}" = "1" ]; then', 'if [ -n "${NARWHAL_ALLOW_UNSUPPORTED_OS:-}" ]; then'),
    ("lib override missing", "lib", 'if [ "${NARWHAL_ALLOW_UNSUPPORTED_OS:-}" = "1" ]; then', 'if false; then'),
    ("lib os-release override ignored", "lib", '${NARWHAL_OS_RELEASE_FILE:-/etc/os-release}', '/etc/os-release'),
    ("lib os-release hook warning removed", "lib", 'echo "WARNING: NARWHAL_OS_RELEASE_FILE=', ': "WARNING: NARWHAL_OS_RELEASE_FILE='),
    ("lib accepts a Debian derivative", "lib", 'if [ "${id}" = "${NARWHAL_SUPPORTED_OS_ID}" ]; then', 'NARWHAL_SUPPORTED_OS_VERSIONS="${NARWHAL_SUPPORTED_OS_VERSIONS} 12"; if [ "${id}" = "${NARWHAL_SUPPORTED_OS_ID}" ] || [ "${id}" = "debian" ]; then'),
    ("preflight function removed", "cloudlib", "preflight_supported_os() {", "preflight_supported_os_x() {"),
    ("preflight does not reuse lib.sh", "cloudlib", 'cat "${osdef}";', "echo true;"),
    ("preflight resolves lib.sh from the caller cwd", "cloudlib", '$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../common/lib.sh', "scripts/common/lib.sh"),
    ("preflight does not fail on a missing lib.sh", "cloudlib", '  if [ ! -r "${osdef}" ]; then\n    echo "ERROR: missing scripts/common/lib.sh (${osdef}); no node was changed." >&2\n    return 1\n  fi\n', ""),
    ("preflight never fails", "cloudlib", '\n  return "${rc}"\n}', '\n  return 0\n}'),
    ("preflight duplicates the OS definition", "cloudlib", 'echo require_supported_os', '. /etc/os-release; echo require_supported_os'),
    ("node_env drops the override", "cloud:" + CLOUD_ENV, "NARWHAL_ALLOW_UNSUPPORTED_OS=${NARWHAL_OS_OVERRIDE} \\\n", ""),
]
for _p, _c in CALL.items():
    MUTATIONS.append((f"{_p} preflight removed", "cloud:" + _p, _c, ""))
# Vagrantfile: drop the override from each provisioner of the guarded entry points in turn.
VAGRANT_KEY = '"NARWHAL_ALLOW_UNSUPPORTED_OS" => NARWHAL_ALLOW_UNSUPPORTED_OS'
VAGRANT_PROVISIONERS = 8


def mutate_order(texts, path):
    """Move the preflight call to the end of the script (after the first node-changing step)."""
    m = copy.deepcopy(texts)
    k = "cloud:" + path
    m[k] = m[k].replace(CALL[path], "", 1) + CALL[path]
    return m


def replace_nth(text, old, new, n):
    idx = -1
    for _ in range(n + 1):
        idx = text.find(old, idx + 1)
        if idx < 0:
            raise SystemExit("FAIL: Vagrantfile mutation target not found")
    return text[:idx] + new + text[idx + len(old):]


def apply_mutation(texts, name, key, old, new):
    m = copy.deepcopy(texts)
    if m[key].count(old) < 1:
        raise SystemExit(f"FAIL: mutation target not found for {name}")
    m[key] = m[key].replace(old, new, 1)
    return m


def extra_mutations(texts):
    """Mutations that are not a single text replacement. Yields (name, mutated texts)."""
    m = copy.deepcopy(texts)
    m["scan:scripts/cluster/99-new.sh"] = "#!/bin/bash\nsudo apt-get install -y foo\n"
    yield "new unguarded apt script", m
    m = copy.deepcopy(texts)
    m["reg"] = m["reg"].replace("check-supported-os-guard.py --mutation-verify", "check-supported-os-guard.py")
    yield "not registered", m
    m = copy.deepcopy(texts)
    m["lib"] = m["lib"].replace("unset ID VERSION_ID; ", "")
    yield "lib caller ID/VERSION_ID not unset before sourcing", m
    for path in CALL:
        yield f"{path} preflight moved after the first node-changing step", mutate_order(texts, path)
    for n in range(VAGRANT_PROVISIONERS):
        m = copy.deepcopy(texts)
        m["vagrant"] = replace_nth(m["vagrant"], VAGRANT_KEY, '"UNRELATED" => ""', n)
        yield f"Vagrantfile provisioner #{n + 1} drops the override", m


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = load(root)
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        cases = [(n, apply_mutation(texts, n, k, o, w)) for n, k, o, w in MUTATIONS]
        cases += list(extra_mutations(texts))
        for name, mutated in cases:
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
        # An allowlisted apt script must stay a deliberate decision: dropping it from the allowlist fails.
        saved = ALLOWLIST.pop("scripts/cloud/setup-bastion-proxy.sh")
        rejected = bool(check(texts))
        ALLOWLIST["scripts/cloud/setup-bastion-proxy.sh"] = saved
        if not rejected:
            print("FAIL: mutation not rejected: allowlist entry removed", file=sys.stderr)
            return 1
        print(f"PASS: R462 supported-OS guard pinned ({len(cases) + 1} mutations rejected)")
        return 0
    print("PASS: R462 supported-OS guard pinned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
