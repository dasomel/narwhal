#!/usr/bin/env python3
"""R493: the node-side yq pin is new enough for the yq syntax the node-side scripts use (#1035, D-YQ-NODE-MIN).

The node installs yq from the airgap bundle (01-prerequisites.sh YQ_VERSION -> 07-save-binaries.sh ->
binary-checksums.tsv). csi-nfs-postrender.sh (#856) uses yq `if ... then ... else ... end`, which
yq v4.44.6 rejects (`1:1: invalid input text "if ((.kind == ..."`) and so does every release up to
v4.53.6 (measured 2026-12-14 with the real darwin binaries); the jq-style
`if-then-elif-else-end` operator arrived in v4.54.1 (release notes, 2026-09-29: "Added jq style
`if-then-elif-else-end` conditional operator (#2871)").

Checks (run from the repo root):
1. YQ_VERSION in 01-prerequisites.sh, 07-save-binaries.sh and refresh-binary-checksums.sh, both
   binary-checksums.tsv yq rows (amd64 + arm64, URL tag included) and the VERSIONS.md yq row agree;
2. that version is >= MIN_YQ whenever a node-side script (scripts/cluster, scripts/common) puts
   `if ... then` inside a yq expression;
3. when a yq binary of exactly the pinned version is available (env YQ_BIN, or .review/bin/yq-<ver> in
   the repo or a parent directory), the real post-renderer runs against a fixture render with rc=0 and
   sets pod-level runAsUser/runAsGroup; otherwise this part is skipped and the static part still runs;
4. the install block of 01-prerequisites.sh (YQ-INSTALL-BEGIN/END) is stub-run under /bin/bash with a fake
   `yq --version` and a fake `install_bin`: missing, old, exact pin, prefix-lookalike (v4.55.10) and non-mikefarah
   yq all converge on the pin, an exact pin is not reinstalled, and a shadowed install fails loudly;
5. R493 is wired into regression-check-kakao.sh with --mutation-verify.
--mutation-verify proves each rule fires (and that the minimum rule is what catches an old pin)."""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

# D-YQ-NODE-MIN: lowest yq with `if ... then ... else ... end`. Raise it when a node-side script starts
# using a newer yq feature; never lower it without re-measuring against a real binary.
MIN_YQ = (4, 54, 1)

NODE_SIDE_DIRS = ("scripts/cluster", "scripts/common")  # run on the nodes; scripts/ops runs on the operator host
FILES = {
    "prereq": "scripts/common/01-prerequisites.sh",
    "save": "scripts/airgap/07-save-binaries.sh",
    "refresh": "scripts/airgap/lib/refresh-binary-checksums.sh",
    "tsv": "scripts/airgap/lib/binary-checksums.tsv",
    "versions": "VERSIONS.md",
    "reg": "scripts/test/regression-check-kakao.sh",
    "postrender": "scripts/cluster/lib/helm-plugins/csi-nfs-postrender/csi-nfs-postrender.sh",
}
SEMVER = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
YQ_IF_THEN = re.compile(r"""\byq\b[^\n]*?'([^']*)'""")
IF_THEN = re.compile(r"(?:^|[\s(|])if\b.*?\bthen\b", re.S)

FIXTURE = (
    "apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: csi-nfs-node\nspec:\n  template:\n    spec:\n"
    "      securityContext:\n        seccompProfile:\n          type: RuntimeDefault\n"
    "      containers:\n      - name: nfs\n      - name: liveness-probe\n      - name: node-driver-registrar\n"
    "---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: csi-nfs-controller\nspec:\n  template:\n    spec:\n"
    "      securityContext:\n        seccompProfile:\n          type: RuntimeDefault\n"
    "      containers:\n      - name: nfs\n      - name: csi-provisioner\n      - name: csi-resizer\n"
    "      - name: csi-snapshotter\n      - name: liveness-probe\n"
)


def semver(tag):
    m = SEMVER.fullmatch(tag)
    return tuple(int(x) for x in m.groups()) if m else None


def uses_yq_if_then(text):
    """True when a (non-comment) yq invocation carries `if ... then` inside a single-quoted expression."""
    body = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    return any(IF_THEN.search(m.group(1)) for m in YQ_IF_THEN.finditer(body))


def pinned_versions(t):
    """(label -> version tag or None) for every place the node yq version lives."""
    out = {}
    for key, label in (("prereq", "01-prerequisites.sh"), ("save", "07-save-binaries.sh"),
                       ("refresh", "refresh-binary-checksums.sh")):
        m = re.search(r'^YQ_VERSION="\$\{YQ_VERSION:-(v[^}]+)\}"', t[key], re.M)
        out[label] = m.group(1) if m else None
    for arch in ("amd64", "arm64"):
        m = re.search(rf"^yq\t{arch}\t(v[^\t]+)\t[0-9a-f]{{64}}\thttps://[^\t]*/download/(v[^/]+)/yq_linux_{arch}$", t["tsv"], re.M)
        out[f"binary-checksums.tsv {arch}"] = m.group(1) if m and m.group(1) == m.group(2) else None
    row = next((l for l in t["versions"].splitlines() if l.startswith("| yq |")), "")
    cells = [c.strip() for c in row.split("|")]
    m = SEMVER.fullmatch(cells[2]) if len(cells) > 2 else None  # the Version cell only, not the note
    out["VERSIONS.md"] = m.group(0) if m else None
    return out


def check_static(t, min_yq=MIN_YQ):
    errs = []
    pins = pinned_versions(t)
    for label, v in pins.items():
        if v is None:
            errs.append(f"{label}: no pinned yq version found (or tsv version and URL tag differ)")
    found = {v for v in pins.values() if v}
    if len(found) > 1:
        errs.append("yq pins disagree: " + ", ".join(f"{k}={v}" for k, v in pins.items()))
    node_users = []
    for d in NODE_SIDE_DIRS:
        for p in sorted((ROOT / d).rglob("*.sh")):
            rel = str(p.relative_to(ROOT))
            text = t["postrender"] if rel == FILES["postrender"] else p.read_text()
            if uses_yq_if_then(text):
                node_users.append(rel)
    if node_users and found:
        ver = semver(sorted(found)[0])
        if ver is None or ver < min_yq:
            errs.append(f"pinned yq {sorted(found)[0]} is below minimum v{'.'.join(map(str, min_yq))} required by "
                        f"node-side yq if/then in: {', '.join(node_users)}")
    errs += check_install_block(t)
    if "check R493 " not in t["reg"] or "check-node-yq-pin.py --mutation-verify" not in t["reg"]:
        errs.append("regression-check-kakao.sh must wire R493 with check-node-yq-pin.py --mutation-verify")
    return errs


def find_yq(version):
    env = os.environ.get("YQ_BIN")
    if env:
        return Path(env)
    for base in (ROOT, *ROOT.parents[:4]):
        cand = base / ".review" / "bin" / f"yq-{version}"
        if cand.is_file():
            return cand
    return None


def run_postrender(yq_bin, postrender_text, version):
    """Returns (errors, ran). Runs the real post-renderer with exactly `yq_bin` first on PATH."""
    errs = []
    try:
        got = subprocess.run([str(yq_bin), "--version"], capture_output=True, text=True).stdout.strip()
    except OSError as e:
        return [f"yq binary {yq_bin} cannot run: {e.strerror or e} (YQ_BIN must be an executable file)"], False
    if not got.endswith(version):
        return [f"yq binary {yq_bin} reports {got!r}, not the pinned {version}"], False
    with tempfile.TemporaryDirectory() as d:
        shim = Path(d) / "bin"
        shim.mkdir()
        os.symlink(yq_bin, shim / "yq")
        script = Path(d) / "csi-nfs-postrender.sh"
        script.write_text(postrender_text)
        env = {**os.environ, "PATH": f"{shim}:{os.environ['PATH']}"}
        proc = subprocess.run(["bash", str(script)], input=FIXTURE, text=True, capture_output=True, env=env)
    if proc.returncode != 0:
        return [f"csi-nfs-postrender.sh failed with yq {version}: rc={proc.returncode} {proc.stderr.strip()[:200]}"], True
    for kind in ("DaemonSet", "Deployment"):
        if proc.stdout.count("runAsGroup: 10100") < 2:
            errs.append(f"post-renderer output with yq {version} lacks runAsGroup 10100 on both workloads ({kind})")
            break
    return errs, True


def install_block(text):
    m = re.search(r"^# YQ-INSTALL-BEGIN\n(.*?)^# YQ-INSTALL-END\n", text, re.S | re.M)
    return m.group(1) if m else None


INHERIT_PATH = False  # mutation switch only: the stub must never see the caller's PATH
STUB_TOOLS = ("sed", "head", "chmod")  # the only external commands the block and the fakes use


def run_install_block(text, initial, mode="ok", pin="v4.55.1"):
    """Stub-run the install block with a hermetic PATH (fake dir + symlinks to STUB_TOOLS, nothing else).
    initial: --version output of the pre-existing yq, or None for no yq. mode of the fake install_bin:
    ok = writes the pinned yq over the PATH one; shadow = pinned yq lands off PATH (an older one still wins);
    oldbundle = the bundled binary itself is an old yq. A yq found anywhere but the fake dir aborts with
    rc 99 ('leaks a yq'), so a runner with a system yq (Ubuntu /usr/bin/yq) cannot change the outcome.
    Returns (rc, installs, output)."""
    block = install_block(text)
    if block is None:
        return None, 0, "install block markers missing"
    with tempfile.TemporaryDirectory() as d:
        fake, tools, off = Path(d) / "bin", Path(d) / "tools", Path(d) / "off-path"
        for x in (fake, tools, off):
            x.mkdir()
        for tool in STUB_TOOLS:
            os.symlink(shutil.which(tool), tools / tool)
        log = Path(d) / "installs"
        if initial is not None:
            (fake / "yq").write_text(f"#!/bin/bash\necho '{initial}'\n")
            (fake / "yq").chmod(0o755)
        dest = {"ok": fake / "yq", "oldbundle": fake / "yq", "shadow": off / "yq"}[mode]
        shown = "yq (https://github.com/mikefarah/yq/) version " + ("v4.44.6" if mode == "oldbundle" else pin)
        script = Path(d) / "run.sh"
        script.write_text(
            "set -euo pipefail\n"
            f"YQ_VERSION={pin}\nFAKE={fake}; LOG={log}; YQ_INSTALL_DEST={dest}\n"
            "for p in $(type -ap yq 2>/dev/null); do\n"
            "  case \"$p\" in \"$FAKE\"/*) ;; *) echo \"LEAK: the stub PATH leaks a yq: $p\" >&2; exit 99 ;; esac\n"
            "done\n"
            "install_bin() { echo x >> \"$LOG\"\n"
            f"  printf '#!/bin/bash\\necho \"%s\"\\n' '{shown}' > \"$2\"; chmod 0755 \"$2\"; }}\n" + block)
        path = f"{fake}:{tools}" + (f":{os.environ['PATH']}" if INHERIT_PATH else "")
        proc = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True,
                              env={"PATH": path, "HOME": d})
        installs = len(log.read_text().split()) if log.exists() else 0
        return proc.returncode, installs, proc.stdout + proc.stderr


OLD = "yq (https://github.com/mikefarah/yq/) version v4.44.6"
PIN = "yq (https://github.com/mikefarah/yq/) version v4.55.1"
# (name, initial yq --version output, install mode, expected installs, expected rc, expected output substring)
INSTALL_CASES = [
    ("missing -> install", None, "ok", 1, 0, ""),
    ("old v4.44.6 -> install", OLD, "ok", 1, 0, "installing the pinned one"),
    ("exact pin -> no install", PIN, "ok", 0, 0, ""),
    ("v4.55.10 is not v4.55.1 -> install", "yq (https://github.com/mikefarah/yq/) version v4.55.10", "ok", 1, 0, ""),
    ("non-mikefarah yq -> install", "yq 3.4.3", "ok", 1, 0, ""),
    ("shadowed install fails loudly", OLD, "shadow", 1, 1, "shadows it"),
    ("bundle still old fails loudly", OLD, "oldbundle", 1, 1, "bundle was not rebuilt"),
]


def check_install_block(t):
    errs = []
    # A yq that prints the pin sits first on the caller's PATH: a hermetic stub must not see it (R493 passed on a
    # macOS laptop and failed on Ubuntu, whose runner image ships /usr/bin/yq).
    with tempfile.TemporaryDirectory() as decoy:
        Path(decoy, "yq").write_text(f"#!/bin/bash\necho '{PIN}'\n")
        Path(decoy, "yq").chmod(0o755)
        saved = os.environ["PATH"]
        os.environ["PATH"] = f"{decoy}:{saved}"
        try:
            for name, initial, mode, want_installs, want_rc, want_msg in INSTALL_CASES:
                rc, installs, out = run_install_block(t["prereq"], initial, mode)
                if rc is None:
                    return [out]
                if rc == 99:
                    errs.append(f"install-block stub case '{name}': {out.strip()[:160]}")
                elif installs != want_installs or rc != want_rc or want_msg not in out:
                    errs.append(f"01-prerequisites.sh yq install block, case '{name}': installs={installs} rc={rc}, "
                                f"expected installs={want_installs} rc={want_rc} containing {want_msg!r} ({out.strip()[:160]})")
        finally:
            os.environ["PATH"] = saved
    return errs


def load(root=ROOT):
    return {k: (root / v).read_text() for k, v in FILES.items()}


def self_tests():
    """Detector and runtime-rule canaries (no repo files involved)."""
    errs = []
    pos = "x=\"$(yq eval-all 'if (.a == 1) then .b = 2 else . end' - <<<\"$m\")\""
    neg = "# yq 'if .a then 1 else 2 end'\nyq eval '.a = 1' f.yaml\ngrep 'if x then y' f"
    if not uses_yq_if_then(pos):
        errs.append("detector missed yq if/then")
    if uses_yq_if_then(neg):
        errs.append("detector flagged a comment, a plain yq call or a non-yq grep")
    with tempfile.TemporaryDirectory() as d:
        stub = Path(d) / "yq"
        stub.write_text("#!/bin/bash\n[ \"$1\" = --version ] && { echo 'yq version v9.9.9'; exit 0; }\n"
                        "echo 'Error: 1:1: invalid input text' >&2; exit 1\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        post = (ROOT / FILES["postrender"]).read_text().replace("grep -q 'version v4\\.'", "grep -q 'version v9\\.'")
        runtime_errs, ran = run_postrender(stub, post, "v9.9.9")
        if not ran or not any("rc=1" in e for e in runtime_errs):
            errs.append("a yq that cannot parse the expressions must fail the runtime check")
        _, ran = run_postrender(stub, post, "v1.0.0")
        if ran:
            errs.append("a yq whose version differs from the pin must not be accepted")
    return errs


def rule_is_load_bearing(t):
    """Execute this file with MIN_YQ removed: an old pin must then slip through, proving the rule catches it."""
    src = Path(__file__).read_text().replace("MIN_YQ = (4, 54, 1)", "MIN_YQ = (0, 0, 0)", 1)
    ns = {"__file__": __file__, "__name__": "mutated"}
    exec(compile(src, "mutated-check", "exec"), ns)
    return ns["check_static"](t, ns["MIN_YQ"])


def mutate(t, key, old, new):
    assert old in t[key], f"mutation anchor missing in {key}: {old!r}"
    return {**t, key: t[key].replace(old, new)}


def pin_back(t):
    old = "v4.55.1"
    for key in ("prereq", "save", "refresh", "tsv", "versions"):
        t = {**t, key: t[key].replace(old, "v4.44.6")}
    return t


MUTATIONS = [
    ("pin back to v4.44.6 everywhere", pin_back, "below minimum"),
    ("01-prerequisites.sh alone back to v4.44.6", lambda t: mutate(t, "prereq", "v4.55.1", "v4.44.6"), "disagree"),
    ("07-save-binaries.sh alone differs", lambda t: mutate(t, "save", "v4.55.1", "v4.54.2"), "disagree"),
    ("tsv arm64 row (version and URL) differs",
     lambda t: mutate(mutate(t, "tsv", "yq\tarm64\tv4.55.1", "yq\tarm64\tv4.54.2"), "tsv", "download/v4.55.1/yq_linux_arm64", "download/v4.54.2/yq_linux_arm64"), "disagree"),
    ("tsv amd64 URL tag differs from its version column",
     lambda t: mutate(t, "tsv", "download/v4.55.1/yq_linux_amd64", "download/v4.44.6/yq_linux_amd64"), "no pinned yq version"),
    ("VERSIONS.md differs", lambda t: mutate(t, "versions", "| yq | v4.55.1 |", "| yq | v4.54.2 |"), "disagree"),
    ("VERSIONS.md yq row back to apt package", lambda t: mutate(t, "versions", "| yq | v4.55.1 |", "| yq | apt package |"), "no pinned yq version"),
    ("install block back to `command -v yq` only",
     lambda t: mutate(t, "prereq", 'if ! command -v yq >/dev/null 2>&1 || [ "$(yq_version_of yq)" != "${YQ_VERSION}" ]; then',
                      "if ! command -v yq >/dev/null 2>&1; then"), "case 'old v4.44.6 -> install'"),
    ("install block compares by prefix",
     lambda t: mutate(t, "prereq", '|| [ "$(yq_version_of yq)" != "${YQ_VERSION}" ]; then',
                      '|| ! [[ "$(yq_version_of yq)" == "${YQ_VERSION}"* ]]; then'), "case 'v4.55.10 is not v4.55.1 -> install'"),
    ("install block without post-install shadow check",
     lambda t: mutate(t, "prereq", '  hash -r\n  if [ "$(yq_version_of yq)" != "${YQ_VERSION}" ]; then',
                      '  hash -r\n  if false; then'), "case 'shadowed install fails loudly'"),
    ("post-install error always blames shadowing",
     lambda t: mutate(t, "prereq", 'if [ "$(yq_version_of "${YQ_INSTALL_DEST}")" = "${YQ_VERSION}" ]; then',
                      "if true; then"), "case 'bundle still old fails loudly'"),
    ("registry wiring dropped", lambda t: mutate(t, "reg", "check-node-yq-pin.py --mutation-verify", "check-node-yq-pin.py"), "must wire R493"),
]


def mutation_verify(t):
    bad = []
    for name, fn, reason in MUTATIONS:
        errs = check_static(fn(t))
        if not any(reason in e for e in errs):
            bad.append(f"mutation not rejected with {reason!r}: {name} (got {errs})")
    global INHERIT_PATH
    INHERIT_PATH = True
    try:
        leaked = check_install_block(t)
    finally:
        INHERIT_PATH = False
    if not any("leaks a yq" in e for e in leaked):
        bad.append(f"stub PATH inheriting the caller's PATH (a system yq) was not caught (got {leaked})")
    if rule_is_load_bearing(pin_back(t)):
        bad.append("minimum-version rule removed: an old pin still fails, so the rule is not what enforces it")
    if not check_static(pin_back(t)):
        bad.append("old pin passed the real rule")
    if "MIN_YQ = (4, 54, 1)" not in Path(__file__).read_text():
        bad.append("MIN_YQ declaration changed; re-measure against a real binary and update this guard")
    return bad


def main():
    t = load()
    errs = check_static(t) + self_tests()
    pin = next(iter(pinned_versions(t).values()))
    yq = find_yq(pin) if pin else None
    if yq:
        runtime_errs, _ = run_postrender(yq, t["postrender"], pin)
        errs += runtime_errs
    if "--mutation-verify" in sys.argv:
        errs += mutation_verify(t)
    if errs:
        for e in errs:
            print(f"FAIL: {e}")
        sys.exit(1)
    suffix = f" ({len(MUTATIONS) + 3} mutations rejected)" if "--mutation-verify" in sys.argv else ""
    print(f"PASS: R493 node yq pin {pin} >= v{'.'.join(map(str, MIN_YQ))}, pins agree; "
          f"post-renderer {'ran with ' + str(yq) if yq else 'not run (no yq ' + str(pin) + ' binary; set YQ_BIN)'}{suffix}")


if __name__ == "__main__":
    main()
