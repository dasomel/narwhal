#!/usr/bin/env python3
"""R496 (#453, D-CNCF-PIN): every version a CNCF Certified Kubernetes submission depends on lives in
scripts/test/conformance/pinned-versions.env and agrees with the install default.

Enforced: K8S_VERSION == versions/kubernetes.yaml version == Vagrantfile K8S_PATCH_VERSION; its minor is inside
the CNCF window (D-CNCF-WINDOW: the newest minor of compatibility-matrix.json supportedRows and the two prior,
per cncf/k8s-conformance instructions.md; this assumes the matrix's newest row is the newest upstream GA);
Sonobuoy version and one 64-hex SHA256 per darwin/linux x arm64/amd64; CONFORMANCE_IMAGE tag == K8S_VERSION with a
sha256:<64 hex> digest; CONFORMANCE_TEST_COUNT is a positive integer; SUBMISSION_DIR minor == K8S minor;
RUN_MODE == certified-conformance; the runner reads the pins (no literal Sonobuoy version, no stale version in
the runner/README/docs/templates) and keeps its submission guards; the templates keep every required PRODUCT.yaml
field and never pre-fill version or contact_email_address; verify-submission.py is exercised on a synthetic tree;
R496 stays wired; the version-upgrade skill points at the pin doc so a Kubernetes default bump also bumps the pin.
Not checked (network facts, verified when the pin is bumped): that the digest/checksums/count are what upstream
publishes. --mutation-verify proves each rule fires on an in-memory copy. Run from the repo root."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PINS = "scripts/test/conformance/pinned-versions.env"
RUNNER = "scripts/test/conformance/run-conformance.sh"
README = "scripts/test/conformance/README.md"
DOC = "docs/common/cncf-conformance-pin.md"
TMPL_P = "scripts/test/conformance/submission/PRODUCT.yaml.tmpl"
TMPL_R = "scripts/test/conformance/submission/README.md.tmpl"
VERIFY = "scripts/test/conformance/verify-submission.py"
KUBE = "versions/kubernetes.yaml"
VAGRANT = "Vagrantfile"
MATRIX = "docs/common/compatibility-matrix.json"
REG = "scripts/test/regression-check-kakao.sh"
SKILL = ".agents/skills/narwhal-version-upgrade/SKILL.md"
FILES = [PINS, RUNNER, README, DOC, TMPL_P, TMPL_R, VERIFY, KUBE, VAGRANT, MATRIX, REG, SKILL]
CNCF_WINDOW = 3  # D-CNCF-WINDOW: current minor + two prior
REQUIRED_PINS = ["K8S_VERSION", "SONOBUOY_VERSION", "CONFORMANCE_IMAGE", "CONFORMANCE_TEST_COUNT", "SUBMISSION_DIR", "RUN_MODE"] + [
    f"SONOBUOY_SHA256_{o}_{a}" for o in ("darwin", "linux") for a in ("arm64", "amd64")]
PRODUCT_KEYS = ["vendor", "name", "version", "website_url", "documentation_url", "type", "description", "contact_email_address"]
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def parse_env(text):
    out = {}
    for ln in text.splitlines():
        if ln.strip() and not ln.lstrip().startswith("#"):
            k, sep, v = ln.partition("=")
            if sep and re.fullmatch(r"[A-Z0-9_a-z]+", k):
                out[k] = v
    return out


def minor_of(v):
    m = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.\d+)?", v)
    return (int(m.group(1)), int(m.group(2))) if m else None


def pin_errors(files):
    errs = []
    pins = parse_env(files[PINS])
    for k in REQUIRED_PINS:
        if not pins.get(k):
            errs.append(f"{PINS}: {k} is missing or empty")
    if errs:
        return errs
    kv = pins["K8S_VERSION"]
    if not re.fullmatch(r"v\d+\.\d+\.\d+", kv):
        return [f"{PINS}: K8S_VERSION '{kv}' is not vX.Y.Z"]
    m = re.search(r"^version: (\S+)\s*$", files[KUBE], re.M)
    if not m or "v" + m.group(1) != kv:
        errs.append(f"{PINS}: K8S_VERSION {kv} != {KUBE} version {m.group(1) if m else '?'} (bump the pin with the default)")
    m = re.search(r'^K8S_PATCH_VERSION = "(\d+\.\d+\.\d+)"', files[VAGRANT], re.M)
    if not m or "v" + m.group(1) != kv:
        errs.append(f"{PINS}: K8S_VERSION {kv} != Vagrantfile K8S_PATCH_VERSION {m.group(1) if m else '?'}")
    rows = sorted(minor_of(k) for k in json.loads(files[MATRIX])["supportedRows"] if minor_of(k))
    window = rows[-CNCF_WINDOW:] if rows else []
    if minor_of(kv) not in window:
        errs.append(f"{PINS}: K8S_VERSION minor {kv} is outside the CNCF window {['%d.%d' % w for w in window]} (newest supportedRows minor and the two prior)")
    if not re.fullmatch(r"v\d+\.\d+\.\d+", pins["SONOBUOY_VERSION"]):
        errs.append(f"{PINS}: SONOBUOY_VERSION '{pins['SONOBUOY_VERSION']}' is not vX.Y.Z")
    for k in REQUIRED_PINS:
        if k.startswith("SONOBUOY_SHA256_") and not HEX64.match(pins[k]):
            errs.append(f"{PINS}: {k} is not 64 lowercase hex")
    sums = [pins[k] for k in REQUIRED_PINS if k.startswith("SONOBUOY_SHA256_")]
    if len(set(sums)) != len(sums):
        errs.append(f"{PINS}: two Sonobuoy SHA256 pins are identical (copy-paste)")
    m = re.fullmatch(r"registry\.k8s\.io/conformance:(v\d+\.\d+\.\d+)@(sha256:[0-9a-f]{64})", pins["CONFORMANCE_IMAGE"])
    if not m:
        errs.append(f"{PINS}: CONFORMANCE_IMAGE must be registry.k8s.io/conformance:<tag>@sha256:<64 hex>")
    elif m.group(1) != kv:
        errs.append(f"{PINS}: CONFORMANCE_IMAGE tag {m.group(1)} != K8S_VERSION {kv}")
    if not re.fullmatch(r"[1-9][0-9]*", pins["CONFORMANCE_TEST_COUNT"]):
        errs.append(f"{PINS}: CONFORMANCE_TEST_COUNT '{pins['CONFORMANCE_TEST_COUNT']}' is not a positive integer")
    m = re.fullmatch(r"v(\d+\.\d+)/[a-z0-9-]+", pins["SUBMISSION_DIR"])
    if not m:
        errs.append(f"{PINS}: SUBMISSION_DIR must be vX.Y/<product>")
    elif minor_of(m.group(1)) != minor_of(kv):
        errs.append(f"{PINS}: SUBMISSION_DIR minor v{m.group(1)} != K8S_VERSION minor {kv}")
    if pins["RUN_MODE"] != "certified-conformance":
        errs.append(f"{PINS}: RUN_MODE must be certified-conformance (CNCF instructions.md)")
    return errs


def runner_errors(files):
    errs = []
    pins = parse_env(files[PINS])
    sv = pins.get("SONOBUOY_VERSION", "")
    run = files[RUNNER]
    if re.search(r"^\s*SONOBUOY_VERSION=", run, re.M):
        errs.append(f"{RUNNER}: must not assign SONOBUOY_VERSION itself (read {PINS})")
    for need, why in [
        ('. "${HERE}/pinned-versions.env"', "source the pins"),
        ('--mode="${RUN_MODE}" --kube-conformance-image "${CONFORMANCE_IMAGE}"', "run the submission with the pinned RUN_MODE and pinned image digest"),
        ('[ "${SERVER_VERSION}" = "${K8S_VERSION}" ]', "refuse a submission run unless the server version equals K8S_VERSION"),
        ('"${KYVERNO_PRESENT:-false}" != true', "refuse a submission run on a cluster with Kyverno"),
        ('SONOBUOY_SHA256_${os}_${arch}', "verify the tarball against the pinned SHA256"),
        ("submission) cmd_submission", "offer the submission subcommand"),
        ("rehearse) cmd_rehearse", "keep the rehearsal subcommand"),
        ("verify-submission.py", "verify the assembled submission"),
    ]:
        if need not in run:
            errs.append(f"{RUNNER}: must {why} ({need!r} not found)")
    m = re.search(r"cmd_run\(\) \{(.*?)\n\}\n", run, re.S)
    if not m or "--plugin" in m.group(1):
        errs.append(f"{RUNNER}: cmd_run (submission) must not restrict plugins (certified-conformance default = e2e + systemd-logs)")
    for path in (RUNNER, README, DOC, TMPL_R):
        for v in re.findall(r"(?i)sonobuoy[^\n]{0,60}?\bv?(0\.\d+\.\d+)\b", files[path]):
            if "v" + v != sv:
                errs.append(f"{path}: references Sonobuoy {v}, pinned is {sv}")
    for path in (README, DOC):
        if "pinned-versions.env" not in files[path]:
            errs.append(f"{path}: must mention pinned-versions.env")
    return errs


def template_errors(files):
    errs = []
    f = {}
    for ln in files[TMPL_P].splitlines():
        m = re.match(r"^([a-z_]+):[ \t]*(.*)$", ln)
        if m:
            f[m.group(1)] = m.group(2).strip().strip("\"'")
    for k in PRODUCT_KEYS:
        if k not in f:
            errs.append(f"{TMPL_P}: required field {k} is absent")
    for k in ("version", "contact_email_address"):
        if f.get(k):
            errs.append(f"{TMPL_P}: {k} is an owner decision and must stay empty (never invent it)")
    if f.get("type") not in ("installer", "distribution", "hosted platform"):
        errs.append(f"{TMPL_P}: type must be installer, distribution or hosted platform")
    for ph in ("@K8S_VERSION@", "@CONFORMANCE_IMAGE@", "@CONFORMANCE_TEST_COUNT@", "@NARWHAL_GIT_SHA@", "@SONOBUOY_VERSION@", "@RUN_MODE@"):
        if ph not in files[TMPL_R]:
            errs.append(f"{TMPL_R}: missing placeholder {ph}")
    for need in ("## Deviations", "Kyverno", "Phase 1"):
        if need not in files[TMPL_R]:
            errs.append(f"{TMPL_R}: must keep the {need} text")
    return errs


def wiring_errors(files):
    errs = []
    lines = files[REG].splitlines()
    idx = [i for i, ln in enumerate(lines) if ln.lstrip().startswith("check R496 ")]
    if len(idx) != 1:
        errs.append(f"R496 must be registered exactly once in {REG}, found {len(idx)}")
    elif "scripts/test/lib/check-conformance-pins.py --mutation-verify" not in lines[idx[0] + 1]:
        errs.append(f"R496 in {REG} must run check-conformance-pins.py --mutation-verify on the next line")
    if "cncf-conformance-pin.md" not in files[SKILL]:
        errs.append(f"{SKILL} must point at docs/common/cncf-conformance-pin.md (a Kubernetes default bump bumps the pin)")
    return errs


def evaluate(files):
    return pin_errors(files) + runner_errors(files) + template_errors(files) + wiring_errors(files)


def run_verify(root, mutate=None, count=467):
    """Build a synthetic submission dir, apply mutate(dir), run verify-submission.py, return (rc, stderr)."""
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        cases = "".join(f'<testcase name="[sig-x] t{i} [Conformance]"/>' for i in range(count))
        (d / "junit_01.xml").write_text(f"<testsuite>{cases}<testcase name='setup'/></testsuite>")
        (d / "e2e.log").write_text(f"x\nRan {count} of 9 Specs\nSUCCESS! -- {count} Passed | 0 Failed | 0 Pending | 5 Skipped\nPASS\n")
        (d / "README.md").write_text("# ok\n")
        (d / "PRODUCT.yaml").write_text("\n".join(f"{k}: v" for k in PRODUCT_KEYS if k != "type") + "\ntype: installer\n")
        if mutate:
            mutate(d)
        p = subprocess.run([sys.executable, "-I", str(root / VERIFY), str(d), str(count)], capture_output=True, text=True)
        return p.returncode, p.stderr


def verify_cases(root):
    def sub(f, a, b):
        return lambda d: (d / f).write_text((d / f).read_text().replace(a, b))
    rc, err = run_verify(root)
    assert rc == 0, f"verify-submission rejects a valid synthetic tree: {err}"
    cases = [
        ("empty contact_email_address", sub("PRODUCT.yaml", "contact_email_address: v", "contact_email_address: "), "'contact_email_address' is empty"),
        ("empty version", sub("PRODUCT.yaml", "\nversion: v", "\nversion: \"\""), "'version' is empty"),
        ("skipped conformance test", sub("junit_01.xml", 't0 [Conformance]"/>', 't0 [Conformance]"><skipped/></testcase>'), "skipped [Conformance]"),
        ("failed conformance test", sub("junit_01.xml", 't0 [Conformance]"/>', 't0 [Conformance]"><failure/></testcase>'), "failed [Conformance]"),
        ("one test missing", sub("junit_01.xml", '<testcase name="[sig-x] t0 [Conformance]"/>', ""), "expected exactly 467"),
        ("no success summary", sub("e2e.log", "SUCCESS!", "FAIL!"), "no success summary"),
        ("summary count differs", sub("e2e.log", "SUCCESS! -- 467", "SUCCESS! -- 466"), "summary passed 466"),
        ("bad type", sub("PRODUCT.yaml", "type: installer", "type: toy"), "type 'toy'"),
        ("unrendered placeholder", sub("README.md", "# ok", "# @K8S_VERSION@"), "unrendered"),
        ("e2e.log missing", lambda d: (d / "e2e.log").unlink(), "missing e2e.log"),
    ]
    for label, mut, expect in cases:
        rc, err = run_verify(root, mut)
        if rc == 0 or expect not in err:
            raise AssertionError(f"verify-submission mutation survived or wrong reason: {label} (rc={rc}, {err!r})")
    return len(cases)


def mutation_verify(root, files):
    def sw(path, a, b, count=1):
        assert files[path].count(a) >= 1, f"mutation anchor {a!r} not in {path}"
        return {**files, path: files[path].replace(a, b, count)}

    pins = parse_env(files[PINS])
    sha = pins["SONOBUOY_SHA256_linux_amd64"]
    cases = [
        ("K8S_VERSION != versions/kubernetes.yaml", sw(PINS, "K8S_VERSION=v1.38.0", "K8S_VERSION=v1.37.4"), "!= versions/kubernetes.yaml"),
        ("K8S_VERSION != Vagrantfile", sw(VAGRANT, 'K8S_PATCH_VERSION = "1.38.0"', 'K8S_PATCH_VERSION = "1.38.1"'), "!= Vagrantfile K8S_PATCH_VERSION"),
        ("K8S_VERSION not vX.Y.Z", sw(PINS, "K8S_VERSION=v1.38.0", "K8S_VERSION=1.38"), "is not vX.Y.Z"),
        ("minor outside CNCF window", {**sw(PINS, "K8S_VERSION=v1.38.0", "K8S_VERSION=v1.35.7"), VAGRANT: files[VAGRANT].replace('K8S_PATCH_VERSION = "1.38.0"', 'K8S_PATCH_VERSION = "1.35.7"'), KUBE: files[KUBE].replace("version: 1.38.0", "version: 1.35.7", 1)}, "outside the CNCF window"),
        ("Sonobuoy checksum missing", sw(PINS, f"SONOBUOY_SHA256_linux_amd64={sha}\n", ""), "SONOBUOY_SHA256_linux_amd64 is missing"),
        ("Sonobuoy checksum malformed", sw(PINS, sha, sha[:-1] + "Z"), "not 64 lowercase hex"),
        ("Sonobuoy checksum truncated", sw(PINS, sha, sha[:60]), "not 64 lowercase hex"),
        ("Sonobuoy checksums duplicated", sw(PINS, sha, pins["SONOBUOY_SHA256_linux_arm64"]), "identical"),
        ("Sonobuoy version malformed", sw(PINS, "SONOBUOY_VERSION=v0.57.6", "SONOBUOY_VERSION=0.57"), "SONOBUOY_VERSION"),
        ("image tag != K8S_VERSION", sw(PINS, "conformance:v1.38.0@", "conformance:v1.37.4@"), "tag v1.37.4 != K8S_VERSION"),
        ("image digest short", sw(PINS, "@sha256:c0986eb4", "@sha256:c0986eb"[:-1] + "Z"), "CONFORMANCE_IMAGE must be"),
        ("image digest missing", sw(PINS, pins["CONFORMANCE_IMAGE"], pins["CONFORMANCE_IMAGE"].split("@")[0]), "CONFORMANCE_IMAGE must be"),
        ("test count not an integer", sw(PINS, "CONFORMANCE_TEST_COUNT=467", "CONFORMANCE_TEST_COUNT=46x"), "not a positive integer"),
        ("test count empty", sw(PINS, "CONFORMANCE_TEST_COUNT=467", "CONFORMANCE_TEST_COUNT="), "CONFORMANCE_TEST_COUNT is missing"),
        ("submission dir minor differs", sw(PINS, "SUBMISSION_DIR=v1.38/narwhal", "SUBMISSION_DIR=v1.37/narwhal"), "SUBMISSION_DIR minor"),
        ("submission dir malformed", sw(PINS, "SUBMISSION_DIR=v1.38/narwhal", "SUBMISSION_DIR=narwhal"), "SUBMISSION_DIR must be"),
        ("run mode weakened", sw(PINS, "RUN_MODE=certified-conformance", "RUN_MODE=non-disruptive-conformance"), "RUN_MODE must be"),
        ("runner assigns its own Sonobuoy version", sw(RUNNER, 'CACHE_DIR=', 'SONOBUOY_VERSION="0.57.5"\nCACHE_DIR='), "must not assign SONOBUOY_VERSION"),
        ("runner stops sourcing pins", sw(RUNNER, '. "${HERE}/pinned-versions.env"', ":"), "source the pins"),
        ("runner drops the server version refusal", sw(RUNNER, '[ "${SERVER_VERSION}" = "${K8S_VERSION}" ]', "true"), "server version equals K8S_VERSION"),
        ("runner drops the Kyverno refusal", sw(RUNNER, '"${KYVERNO_PRESENT:-false}" != true', "true"), "Kyverno"),
        ("runner drops the image digest", sw(RUNNER, '--kube-conformance-image "${CONFORMANCE_IMAGE}"', ""), "pinned image digest"),
        ("runner hardcodes the mode", sw(RUNNER, 'sb run --mode="${RUN_MODE}" --kube-conformance-image', "sb run --mode=quick --kube-conformance-image"), "pinned RUN_MODE"),
        ("runner submission restricted to e2e plugin", sw(RUNNER, 'sb run --mode="${RUN_MODE}" --kube-conformance-image "${CONFORMANCE_IMAGE}" --wait', 'sb run --mode="${RUN_MODE}" --plugin=e2e --kube-conformance-image "${CONFORMANCE_IMAGE}" --wait'), "must not restrict plugins"),
        ("runner skips the pinned SHA256", sw(RUNNER, "SONOBUOY_SHA256_${os}_${arch}", "X_${os}_${arch}"), "pinned SHA256"),
        ("runner loses submission", sw(RUNNER, "submission) cmd_submission", "submission) :"), "submission subcommand"),
        ("runner loses rehearse", sw(RUNNER, "rehearse) cmd_rehearse", "rehearse) :"), "rehearsal subcommand"),
        ("old Sonobuoy version in the runner", sw(RUNNER, "pinned-versions.env (single source", "pinned-versions.env (single source; Sonobuoy v0.57.5"), "references Sonobuoy 0.57.5"),
        ("old Sonobuoy version in the README", {**files, README: files[README] + "\nSonobuoy v0.57.5 is cached.\n"}, "references Sonobuoy 0.57.5"),
        ("old Sonobuoy version in the doc", {**files, DOC: files[DOC] + "\nSonobuoy 0.56.0 cache.\n"}, "references Sonobuoy 0.56.0"),
        ("README stops naming the pin file", {**files, README: files[README].replace("pinned-versions.env", "pins")}, "must mention pinned-versions.env"),
        ("template pre-fills the contact email", sw(TMPL_P, 'contact_email_address: ""', "contact_email_address: x@y.z"), "must stay empty"),
        ("template pre-fills the version", sw(TMPL_P, 'version: ""', 'version: "1.0.0"'), "version is an owner decision"),
        ("template drops a required field", sw(TMPL_P, "website_url:", "site:"), "required field website_url is absent"),
        ("template type invalid", sw(TMPL_P, "type: installer", "type: gadget"), "type must be"),
        ("README template loses the deviation section", sw(TMPL_R, "## Deviations", "## Notes"), "must keep the ## Deviations"),
        ("README template loses a placeholder", sw(TMPL_R, "@CONFORMANCE_IMAGE@", "image"), "missing placeholder @CONFORMANCE_IMAGE@"),
        ("R496 unregistered", sw(REG, "check R496 ", "check R999 "), "registered exactly once"),
        ("R496 mutation flag dropped", sw(REG, "check-conformance-pins.py --mutation-verify", "check-conformance-pins.py"), "must run check-conformance-pins.py --mutation-verify"),
        ("skill pointer removed", sw(SKILL, "cncf-conformance-pin.md", "x.md"), "must point at docs/common/cncf-conformance-pin.md"),
    ]
    for label, mutated, expect in cases:
        errs = evaluate(mutated)
        if not any(expect in e for e in errs):
            raise AssertionError(f"mutation survived or wrong reason: {label} (expected {expect!r}, got {errs})")
    nv = verify_cases(root)
    print(f"PASS --mutation-verify rejected all {len(cases)} pin mutations and {nv} verify-submission mutations with the expected reason")


def main():
    root = ROOT
    try:
        files = {p: (root / p).read_text() for p in FILES}
        errs = evaluate(files)
        for e in errs:
            print(f"FAIL {e}", file=sys.stderr)
        if errs:
            return 1
        print("PASS conformance pins agree with the install default, the runner reads them and the templates keep owner decisions empty")
        if "--mutation-verify" in sys.argv[1:]:
            mutation_verify(root, files)
    except (AssertionError, OSError, ValueError, KeyError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
