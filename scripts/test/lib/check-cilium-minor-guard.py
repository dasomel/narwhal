#!/usr/bin/env python3
"""R480 (#1023, D-1023-MINOR-GUARD, #1022): reconcile-cilium-hardening.sh --apply refuses an unprepared Cilium minor upgrade.

On a 1.19 cluster the script used to perform the 1.20 minor upgrade with neither the upstream pre-flight nor
--set upgradeCompatibility. Pinned here by stub-running the REAL script under /bin/bash (macOS 3.2) with fake
helm/kubectl/findmnt and the real mikefarah yq:
  - same minor, different patch (live 1.20.4 -> 1.20.5): proceeds as before, no upgradeCompatibility passed;
  - live minor != target minor without flags: refused (non-zero) before any `helm upgrade`;
  - only --preflight-done, or only --upgrade-compatibility: refused;
  - --preflight-done --upgrade-compatibility <live minor> (1.19): proceeds, helm gets upgradeCompatibility=1.19;
  - --upgrade-compatibility that is not the live minor (1.20) or malformed: refused;
  - live chart version undeterminable from `helm list`: refused (fail closed);
  - dry-run: never refuses, never calls a non-dry-run upgrade; warns on a minor mismatch; passes
    upgradeCompatibility to the server-side dry-run only when given.
  - static: the documented pre-flight `helm install cilium-preflight` command in the header carries
    preflight.image.useDigest=false and envoy.image.useDigest=false (the airgap mirror serves tags; a by-digest
    pull 404s), matching 03-cni-install.sh.
--mutation-verify re-runs the check on broken copies; each mutation must fail for its expected reason.
"""
import io
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

OPS = "scripts/ops/reconcile-cilium-hardening.sh"
CNI = "scripts/cluster/03-cni-install.sh"
FLAGS = ("preflight.image.useDigest=false", "envoy.image.useDigest=false")

HELM_STUB = """#!/bin/bash
echo "$*" >> "$STUB_LOG"
case "$1" in
  get) echo '{}'; exit 0 ;;
  list)
    if [ -n "${STUB_CHART-}" ]; then
      printf '[{"name":"cilium","namespace":"kube-system","revision":"7","chart":"%s"}]\\n' "$STUB_CHART"
    else
      echo '[{"name":"cilium","namespace":"kube-system","revision":"7"}]'
    fi
    exit 0 ;;
  upgrade) exit 0 ;;
esac
exit 1
"""
KUBECTL_STUB = """#!/bin/bash
case "$*" in
  *routing-mode*) printf tunnel ;;
  *tunnel-protocol*) printf vxlan ;;
  *kube-proxy-replacement*) printf true ;;
esac
exit 0
"""

# label, live chart, extra args, expect (proceed|refuse), substring of the stderr, helm upgrade needs compat?
CASES = [
    ("same minor, different patch proceeds without compat", "cilium-1.20.4", ["--apply"], "proceed", None, False),
    ("minor mismatch without flags is refused before helm upgrade", "cilium-1.19.4", ["--apply"], "refuse", "D-1023-MINOR-GUARD", None),
    ("minor mismatch with only --preflight-done is refused", "cilium-1.19.4", ["--apply", "--preflight-done"], "refuse", "D-1023-MINOR-GUARD", None),
    ("minor mismatch with only --upgrade-compatibility is refused", "cilium-1.19.4", ["--apply", "--upgrade-compatibility", "1.19"], "refuse", "D-1023-MINOR-GUARD", None),
    ("minor mismatch with both flags proceeds with upgradeCompatibility=1.19", "cilium-1.19.4", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.19"], "proceed", None, "1.19"),
    ("--upgrade-compatibility other than the live minor is refused", "cilium-1.19.4", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.20"], "refuse", "D-1023-MINOR-GUARD", None),
    ("malformed --upgrade-compatibility is refused", "cilium-1.19.4", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.x"], "refuse", "must be <major>.<minor>", None),
    ("undeterminable live chart is refused (fail closed)", "", ["--apply"], "refuse", "cannot determine the live cilium chart", None),
    ("undeterminable live chart is refused even with both flags", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.19"], "refuse", "cannot determine the live cilium chart", None),
    ("dry-run on a minor mismatch only warns and stays a server-side dry-run", "cilium-1.19.4", ["--dry-run"], "dry", "--apply would refuse", False),
    ("dry-run with the flags passes upgradeCompatibility to the dry-run upgrade", "cilium-1.19.4", ["--dry-run", "--preflight-done", "--upgrade-compatibility", "1.19"], "dry", None, "1.19"),
    ("dry-run on the same minor is unchanged", "cilium-1.20.4", ["--dry-run"], "dry", None, False),
]


def run_case(ops_text, chart, args):
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        ops = tmp / "reconcile.sh"
        ops.write_text(ops_text)
        for name, body in (("helm", HELM_STUB), ("kubectl", KUBECTL_STUB), ("findmnt", "#!/bin/bash\nexit 0\n")):
            (tmp / name).write_text(body)
            (tmp / name).chmod(0o755)
        tgz = tmp / "cilium-1.20.5.tgz"
        with tarfile.open(tgz, "w:gz") as tf:
            data = b"apiVersion: v2\nname: cilium\nversion: 1.20.5\n"
            info = tarfile.TarInfo("cilium/Chart.yaml")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        log = tmp / "helm.log"
        log.write_text("")
        env = {
            "PATH": "/usr/bin:/bin:" + str(Path(shutil.which("yq")).parent),
            "HELM": str(tmp / "helm"), "KUBECTL": str(tmp / "kubectl"), "FINDMNT": str(tmp / "findmnt"),
            "CILIUM_CLI": "cilium-absent", "CILIUM_VERSION": "1.20.5", "CILIUM_CHART_TGZ": str(tgz),
            "STUB_LOG": str(log), "STUB_CHART": chart, "TMPDIR": str(tmp),
        }
        proc = subprocess.run(["/bin/bash", str(ops), *args], env=env, capture_output=True, text=True, timeout=60)
        upgrades = [ln for ln in log.read_text().splitlines() if ln.startswith("upgrade ")]
        return proc, upgrades


def check_behavior(ops_text):
    errs = []
    if shutil.which("yq") is None or not Path("/bin/bash").exists():
        return ["yq v4 and /bin/bash are required for the R480 behavioural stub-run"]
    for label, chart, args, expect, msg, compat in CASES:
        proc, upgrades = run_case(ops_text, chart, args)
        tag = f"{label} (rc={proc.returncode}, stderr={proc.stderr.strip()[-160:]!r}, upgrades={upgrades})"
        if expect == "refuse":
            if proc.returncode == 0 or upgrades:
                errs.append(f"must be refused before any helm upgrade: {tag}")
            elif msg and msg not in proc.stderr:
                errs.append(f"refusal must say '{msg}': {tag}")
            continue
        if proc.returncode != 0 or len(upgrades) != 1:
            errs.append(f"must proceed with exactly one helm upgrade: {tag}")
            continue
        if msg and msg not in proc.stderr:
            errs.append(f"must warn '{msg}': {tag}")
        has = "upgradeCompatibility=" in upgrades[0]
        if compat and f"upgradeCompatibility={compat}" not in upgrades[0]:
            errs.append(f"helm upgrade must carry upgradeCompatibility={compat}: {tag}")
        if compat is False and has:
            errs.append(f"helm upgrade must not carry upgradeCompatibility: {tag}")
        if expect == "dry" and "--dry-run=server" not in upgrades[0]:
            errs.append(f"dry-run must stay a server-side dry-run: {tag}")
        if expect == "proceed" and "--dry-run" in upgrades[0]:
            errs.append(f"--apply must run a real upgrade: {tag}")
    return errs


def check_header(ops_text, cni_text):
    errs = []
    head = []
    for ln in ops_text.splitlines():
        if not ln.startswith("#"):
            break
        head.append(ln.lstrip("# ").rstrip())
    text = " ".join(head)
    m = re.search(r"`(helm install cilium-preflight[^`]*)`", text)
    if not m:
        return ["header must document the `helm install cilium-preflight ...` command"]
    for flag in FLAGS:
        if flag not in m.group(1):
            errs.append(f"documented pre-flight command must pass --set {flag} (airgap by-digest pull 404s)")
        if f"--set {flag}" not in cni_text.replace("\\\n", " "):
            errs.append(f"03-cni-install.sh no longer sets {flag}; the header flag list is stale")
    return errs


def check(src):
    return check_header(src[OPS], src[CNI]) + check_behavior(src[OPS])


def mutations():
    def rep(a, b):
        def fn(src):
            assert a in src[OPS], a
            src[OPS] = src[OPS].replace(a, b, 1)
        return fn

    return {
        "guard removed (minor mismatch no longer refused)": (rep('elif [ "${LIVE_MINOR}" != "${TARGET_MINOR}" ]; then', "elif false; then"), "must be refused before any helm upgrade"),
        "preflight attestation no longer required": (rep('[ "${PREFLIGHT_DONE}" != "true" ] || ', ""), "refused before any helm upgrade: minor mismatch with only --upgrade-compatibility"),
        "any non-empty compatibility accepted (mismatched value)": (rep('[ "${UPGRADE_COMPAT}" != "${LIVE_MINOR}" ]', '[ -z "${UPGRADE_COMPAT}" ]'), "--upgrade-compatibility other than the live minor"),
        "upgradeCompatibility never passed to helm": (rep('HELM_COMPAT_ARGS=(--set "upgradeCompatibility=${UPGRADE_COMPAT}")', "HELM_COMPAT_ARGS=()"), "must carry upgradeCompatibility=1.19"),
        "live version undeterminable fails open": (rep('elif [ -z "${LIVE_MINOR}" ]; then\n  guard_fail', 'elif [ -z "${LIVE_MINOR}" ]; then\n  echo skipped >/dev/null #'), "undeterminable live chart"),
        "full version compared (patch bump refused)": (rep('LIVE_MINOR="$(minor_of "${LIVE_CHART#cilium-}")"', 'LIVE_MINOR="${LIVE_CHART#cilium-}"'), "same minor, different patch"),
        "dry-run refuses like --apply": (rep('if [ "${MODE}" = "apply" ]; then\n    echo "ERROR: D-1023-MINOR-GUARD', 'if true; then\n    echo "ERROR: D-1023-MINOR-GUARD'), "dry-run on a minor mismatch"),
        "dry-run drops upgradeCompatibility": (rep('${HELM_COMPAT_ARGS[@]+"${HELM_COMPAT_ARGS[@]}"} --dry-run=server', "--dry-run=server"), "dry-run with the flags"),
        "malformed compatibility not validated": (rep('[[ ! "${UPGRADE_COMPAT}" =~ ^[0-9]+\\.[0-9]+$ ]]', "false"), "malformed --upgrade-compatibility"),
        "header drops preflight.image.useDigest=false": (rep("--set preflight.image.useDigest=false\n# ", "\n# "), "must pass --set preflight.image.useDigest=false"),
        "header drops envoy.image.useDigest=false": (rep("# --set envoy.image.useDigest=false ", "# "), "must pass --set envoy.image.useDigest=false"),
    }


def main():
    base = {p: Path(p).read_text(encoding="utf-8") for p in (OPS, CNI)}
    errs = check(base)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        muts = mutations()
        bad = 0
        for name, (fn, reason) in muts.items():
            src = dict(base)
            fn(src)
            got = check(src)
            if not got:
                print(f"MUTATION SURVIVED: {name}", file=sys.stderr)
                bad += 1
            elif not any(reason in e for e in got):
                print(f"MUTATION CAUGHT FOR THE WRONG REASON: {name} (want '{reason}', got {got[:2]})", file=sys.stderr)
                bad += 1
        if bad:
            return 1
        print(f"{len(muts)} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
