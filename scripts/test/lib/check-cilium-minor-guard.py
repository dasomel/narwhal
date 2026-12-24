"""R481 (#1023, D-1023-MINOR-GUARD, #1022): reconcile-cilium-hardening.sh --apply only runs a prepared one-minor Cilium upgrade.

Stub-runs the REAL script under /bin/bash (macOS 3.2) with fake helm/kubectl/findmnt and the real mikefarah yq.
The helm stub asserts and records its arguments (`list` must carry `-n kube-system -f ^cilium$`; without the
filter it returns a foreign release first, with it a decoy second release, so a dropped filter or `.[-1]` is
caught). Pinned:
  - same minor, different patch: proceeds; a stored upgradeCompatibility is preserved through --set-string;
    --preflight-done / --upgrade-compatibility are refused there (they would silently change chart defaults);
  - minor upgrade (live + 1) needs --preflight-done; upgradeCompatibility is the INITIAL installed minor:
    stored in the live values -> preserved (a conflicting flag is refused, an equal or absent flag is fine);
    not stored -> --upgrade-compatibility is required and must be <= the live minor (a newer one is refused);
  - skipped minors, downgrades, a malformed or unparsable value and an undeterminable live chart are refused
    before any helm upgrade (fail closed);
  - dry-run only warns, stays server-side and passes upgradeCompatibility only when it is determined.
  - static: the header `helm install cilium-preflight` command carries the whole tokens
    `preflight.image.useDigest=false` and `preflight.envoy.image.useDigest=false` (the preflight DaemonSet pre-pulls
    envoy from preflight.envoy.image, NOT envoy.image; airgap by-digest pulls 404) and never the agent's
    `envoy.image.useDigest=false`; 03-cni-install.sh is cross-checked only for `preflight.image.useDigest=false`
    (it installs no preflight); when helm and a cilium-1.20.5.tgz are available (CILIUM_CHART_TGZ or
    .review/charts) the chart is rendered with the header flags and no preflight image may be digest-pinned.
--mutation-verify re-runs the check on broken copies; each mutation must fail for its expected reason.
"""
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

OPS = "scripts/ops/reconcile-cilium-hardening.sh"
CNI = "scripts/cluster/03-cni-install.sh"
NEED = ("preflight.image.useDigest=false", "preflight.envoy.image.useDigest=false")

HELM_STUB = """#!/bin/bash
echo "$*" >> "$STUB_LOG"
case "$1" in
  get)
    if [ -n "${STUB_VALUES-}" ]; then printf '%s\\n' "$STUB_VALUES"; else echo '{}'; fi
    exit 0 ;;
  list)
    case "$*" in *"-n kube-system"*) ;; *) echo "stub: list without -n kube-system" >&2; exit 1 ;; esac
    case "$*" in
      *"-f ^cilium$"*)
        if [ -n "${STUB_CHART-}" ]; then
          printf '[{"name":"cilium","namespace":"kube-system","revision":"7","chart":"%s"},{"name":"cilium","namespace":"kube-system","revision":"99","chart":"cilium-1.99.0"}]\\n' "$STUB_CHART"
        else
          echo '[{"name":"cilium","namespace":"kube-system","revision":"7"}]'
        fi ;;
      *) echo '[{"name":"other","namespace":"kube-system","revision":"1","chart":"other-9.9.9"},{"name":"cilium","namespace":"kube-system","revision":"7","chart":"cilium-1.20.4"}]' ;;
    esac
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

BOTH = ["--preflight-done", "--upgrade-compatibility"]
# label, live chart, stored live values (yaml/json), args, expect (proceed|refuse|dry), stderr substring, compat on helm upgrade
# (str = --set-string upgradeCompatibility=<str>; False = absent)
CASES = [
    ("same minor, different patch proceeds without compat", "cilium-1.20.4", "", ["--apply"], "proceed", None, False),
    ("same minor preserves the stored upgradeCompatibility", "cilium-1.20.4", '{"upgradeCompatibility":"1.19"}', ["--apply"], "proceed", None, "1.19"),
    ("same minor refuses --preflight-done", "cilium-1.20.4", "", ["--apply", "--preflight-done"], "refuse", "only apply to a minor upgrade", None),
    ("same minor refuses --upgrade-compatibility", "cilium-1.20.4", "", ["--apply", "--upgrade-compatibility", "1.19"], "refuse", "only apply to a minor upgrade", None),
    ("minor upgrade without flags is refused", "cilium-1.19.4", "", ["--apply"], "refuse", "pass --preflight-done", None),
    ("minor upgrade with only --preflight-done and nothing stored is refused", "cilium-1.19.4", "", ["--apply", "--preflight-done"], "refuse", "carry no upgradeCompatibility", None),
    ("minor upgrade with only --upgrade-compatibility is refused", "cilium-1.19.4", "", ["--apply", "--upgrade-compatibility", "1.19"], "refuse", "pass --preflight-done", None),
    ("minor upgrade, nothing stored, declared initial 1.19 proceeds", "cilium-1.19.4", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.19"], "proceed", None, "1.19"),
    ("minor upgrade, nothing stored, declared initial 1.18 (< live) proceeds", "cilium-1.19.4", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.18"], "proceed", None, "1.18"),
    ("declared initial newer than live is refused", "cilium-1.19.4", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.20"], "refuse", "newer than the live minor", None),
    ("malformed --upgrade-compatibility is refused", "cilium-1.19.4", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.x"], "refuse", "must be <major>.<minor>", None),
    ("stored 1.18 is preserved without a flag (not overwritten with the live minor)", "cilium-1.19.4", '{"upgradeCompatibility":"1.18"}', ["--apply", "--preflight-done"], "proceed", None, "1.18"),
    ("stored 1.18 with the equal flag proceeds", "cilium-1.19.4", '{"upgradeCompatibility":"1.18"}', ["--apply", "--preflight-done", "--upgrade-compatibility", "1.18"], "proceed", None, "1.18"),
    ("stored 1.18 with a conflicting flag is refused", "cilium-1.19.4", '{"upgradeCompatibility":"1.18"}', ["--apply", "--preflight-done", "--upgrade-compatibility", "1.19"], "refuse", "conflicts with", None),
    ("unparsable stored value is refused", "cilium-1.19.4", '{"upgradeCompatibility":"abc"}', ["--apply", "--preflight-done"], "refuse", "unparsable upgradeCompatibility", None),
    ("skipped minor is refused even with flags", "cilium-1.18.4", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.18"], "refuse", "skips a minor", None),
    ("downgrade is refused even with flags", "cilium-1.21.0", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.19"], "refuse", "downgrades are unsupported", None),
    ("undeterminable live chart is refused", "", "", ["--apply"], "refuse", "cannot determine the live cilium chart", None),
    ("undeterminable live chart is refused even with both flags", "", "", ["--apply", "--preflight-done", "--upgrade-compatibility", "1.19"], "refuse", "cannot determine the live cilium chart", None),
    ("dry-run on a minor upgrade only warns and stays server-side", "cilium-1.19.4", "", ["--dry-run"], "dry", "--apply would refuse", False),
    ("dry-run with the flags passes upgradeCompatibility", "cilium-1.19.4", "", ["--dry-run", "--preflight-done", "--upgrade-compatibility", "1.19"], "dry", None, "1.19"),
    ("dry-run on the same minor is unchanged", "cilium-1.20.4", "", ["--dry-run"], "dry", None, False),
]


def run_case(ops_text, chart, values, args):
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
            "STUB_LOG": str(log), "STUB_CHART": chart, "STUB_VALUES": values, "TMPDIR": str(tmp),
        }
        proc = subprocess.run(["/bin/bash", str(ops), *args], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
        upgrades = [ln for ln in log.read_text().splitlines() if ln.startswith("upgrade ")]
        return proc, upgrades


def check_behavior(ops_text):
    errs = []
    if shutil.which("yq") is None or not Path("/bin/bash").exists():
        return ["yq v4 and /bin/bash are required for the R481 behavioural stub-run"]
    for label, chart, values, args, expect, msg, compat in CASES:
        proc, upgrades = run_case(ops_text, chart, values, args)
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
        up = upgrades[0]
        if compat and f"--set-string upgradeCompatibility={compat}" not in up:
            errs.append(f"helm upgrade must carry --set-string upgradeCompatibility={compat}: {tag}")
        if compat and up.count("upgradeCompatibility=") != 1:
            errs.append(f"helm upgrade must carry upgradeCompatibility exactly once: {tag}")
        if compat is False and "upgradeCompatibility" in up:
            errs.append(f"helm upgrade must not carry upgradeCompatibility: {tag}")
        if expect == "dry" and "--dry-run=server" not in up:
            errs.append(f"dry-run must stay a server-side dry-run: {tag}")
        if expect == "proceed" and "--dry-run" in up:
            errs.append(f"--apply must run a real upgrade: {tag}")
    return errs


def header_command(ops_text):
    head = []
    for ln in ops_text.splitlines():
        if not ln.startswith("#"):
            break
        head.append(ln.lstrip("# ").rstrip())
    m = re.search(r"`(helm install cilium-preflight[^`]*)`", " ".join(head))
    return m.group(1) if m else None


def find_chart():
    cands = [os.environ.get("CILIUM_CHART_TGZ", ""), ".review/charts/cilium-1.20.5.tgz"]
    return next((Path(c) for c in cands if c and Path(c).is_file()), None)


def check_header(ops_text, cni_text):
    cmd = header_command(ops_text)
    if cmd is None:
        return ["header must document the `helm install cilium-preflight ...` command"]
    errs = []
    tokens = cmd.split()
    for want in NEED:
        if want not in tokens or tokens[tokens.index(want) - 1] != "--set":
            errs.append(f"documented pre-flight command must pass `--set {want}` as a whole token (airgap by-digest pull 404s)")
    if "envoy.image.useDigest=false" in tokens:
        errs.append("documented pre-flight command must not use the agent key `envoy.image.useDigest=false` (the preflight DaemonSet reads preflight.envoy.image)")
    if "--set preflight.image.useDigest=false" not in cni_text.replace("\\\n", " "):
        errs.append("03-cni-install.sh no longer sets preflight.image.useDigest=false; the header flag is stale")
    chart, helm = find_chart(), shutil.which("helm")
    if chart and helm and not errs:
        with tempfile.TemporaryDirectory() as td:
            with tarfile.open(chart) as tf:
                tf.extractall(td)
            args = []
            for i, t in enumerate(tokens):
                if t == "--set" and i + 1 < len(tokens):
                    args += ["--set", tokens[i + 1].replace("<API>", "192.0.2.1")]
            res = subprocess.run([helm, "template", "cilium-preflight", f"{td}/cilium", "-n", "kube-system", "-s", "templates/cilium-preflight/daemonset.yaml", *args],
                                 capture_output=True, text=True, timeout=HANG_TIMEOUT)
            if res.returncode != 0:
                errs.append(f"helm template of the pre-flight failed: {res.stderr.strip()[:200]}")
            else:
                pinned = [ln.strip() for ln in res.stdout.splitlines() if ln.strip().startswith("image:") and "@sha256:" in ln]
                if pinned:
                    errs.append(f"rendered pre-flight with the header flags still has digest-pinned images: {pinned}")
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
        "same-minor branch removed (mismatch no longer refused)": (rep('elif [ "${TARGET_MINOR}" = "${LIVE_MINOR}" ]; then', 'elif true; then'), "must be refused before any helm upgrade"),
        "preflight attestation no longer required": (rep('elif [ "${PREFLIGHT_DONE}" != "true" ]; then', 'elif false; then'), "minor upgrade without flags is refused"),
        "declared initial newer than live accepted": (rep('-gt "$(minor_num "${LIVE_MINOR}")" ]; then', '-gt 99999 ]; then'), "declared initial newer than live is refused"),
        "stored value overridden by a conflicting flag": (rep('[ "${UPGRADE_COMPAT}" != "${STORED_COMPAT}" ]', 'false'), "conflicting flag is refused"),
        "stored value ignored (live minor used instead)": (rep('INITIAL_COMPAT="${STORED_COMPAT}"\n  fi\nelif [ "$(minor_num "${TARGET_MINOR}")" -ne', 'INITIAL_COMPAT="${LIVE_MINOR}"\n  fi\nelif [ "$(minor_num "${TARGET_MINOR}")" -ne'), "same minor preserves the stored"),
        "stored value ignored on a minor upgrade": (rep('  else\n    INITIAL_COMPAT="${STORED_COMPAT}"\n  fi\nelif [ -z "${UPGRADE_COMPAT}" ]', '  else\n    INITIAL_COMPAT="${LIVE_MINOR}"\n  fi\nelif [ -z "${UPGRADE_COMPAT}" ]'), "stored 1.18 is preserved"),
        "upgradeCompatibility never passed to helm": (rep('HELM_COMPAT_ARGS=(--set-string "upgradeCompatibility=${INITIAL_COMPAT}")', "HELM_COMPAT_ARGS=()"), "must carry --set-string upgradeCompatibility"),
        "upgradeCompatibility passed only when the flag was given": (rep('if [ -n "${INITIAL_COMPAT}" ]; then\n  HELM_COMPAT_ARGS', 'if [ -n "${UPGRADE_COMPAT}" ]; then\n  HELM_COMPAT_ARGS'), "stored 1.18 is preserved"),
        "skipped minor accepted": (rep('-ne "$(( $(minor_num "${LIVE_MINOR}") + 1 ))" ]', "-lt 0 ]"), "skipped minor is refused"),
        "downgrade accepted": (rep('-lt "$(minor_num "${LIVE_MINOR}")" ]; then', "-lt 0 ]; then"), "downgrade is refused"),
        "same-minor flags accepted": (rep('if [ "${PREFLIGHT_DONE}" = "true" ] || [ -n "${UPGRADE_COMPAT}" ]; then', "if false; then"), "same minor refuses"),
        "live version undeterminable fails open": (rep('elif [ -z "${LIVE_MINOR}" ]; then\n  guard_fail', 'elif [ -z "${LIVE_MINOR}" ]; then\n  echo skipped >/dev/null #'), "undeterminable live chart"),
        "helm list filter dropped": (rep(" -f '^cilium$' -o json 2>/dev/null |", " -o json 2>/dev/null |"), "must"),
        "helm list takes the last release": (rep("'.[0].chart // \"\"'", "'.[-1].chart // \"\"'"), "must"),
        "unparsable stored value accepted": (rep('elif [ -n "${STORED_COMPAT}" ] && [[ ! "${STORED_COMPAT}" =~ ^[0-9]+\\.[0-9]+$ ]]; then', "elif false; then"), "unparsable stored value is refused"),
        "dry-run refuses like --apply": (rep('if [ "${MODE}" = "apply" ]; then\n    echo "ERROR: D-1023-MINOR-GUARD', 'if true; then\n    echo "ERROR: D-1023-MINOR-GUARD'), "dry-run on a minor upgrade"),
        "dry-run drops upgradeCompatibility": (rep('${HELM_COMPAT_ARGS[@]+"${HELM_COMPAT_ARGS[@]}"} --dry-run=server', "--dry-run=server"), "dry-run with the flags"),
        "malformed compatibility not validated": (rep('[[ ! "${UPGRADE_COMPAT}" =~ ^[0-9]+\\.[0-9]+$ ]]', "false"), "malformed --upgrade-compatibility"),
        "header uses the agent envoy key": (rep("--set preflight.envoy.image.useDigest=false", "--set envoy.image.useDigest=false"), "must pass `--set preflight.envoy.image.useDigest=false`"),
        "header drops preflight.envoy key": (rep("# --set preflight.envoy.image.useDigest=false ", "# "), "must pass `--set preflight.envoy.image.useDigest=false`"),
        "header drops preflight.image key": (rep("--set preflight.image.useDigest=false\n", "\n"), "must pass `--set preflight.image.useDigest=false`"),
        "header key only a substring (not a --set token)": (rep("--set preflight.envoy.image.useDigest=false", "--set xpreflight.envoy.image.useDigest=false"), "must pass `--set preflight.envoy.image.useDigest=false`"),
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
