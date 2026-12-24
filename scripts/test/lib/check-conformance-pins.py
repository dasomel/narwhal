#!/usr/bin/env python3
"""R496 (#453, D-CNCF-PIN): every version a CNCF Certified Kubernetes submission depends on lives in
scripts/test/conformance/pinned-versions.env and agrees with the install default.

Enforced: K8S_VERSION == versions/kubernetes.yaml version == Vagrantfile K8S_PATCH_VERSION; its minor is inside
the CNCF window (D-CNCF-WINDOW: the newest minor of compatibility-matrix.json supportedRows and the two prior,
per cncf/k8s-conformance instructions.md; this assumes the matrix's newest row is the newest upstream GA);
Sonobuoy version and one 64-hex SHA256 per darwin/linux x arm64/amd64; CONFORMANCE_IMAGE tag == K8S_VERSION with a
sha256:<64 hex> digest; CONFORMANCE_TEST_COUNT is a positive integer; SUBMISSION_DIR minor == K8S minor;
RUN_MODE == certified-conformance; the runner reads the pins (no literal Sonobuoy version, no stale version in
the runner/README/docs/templates) and keeps its submission guards; PHASE1_NAMESPACES (the namespaces a Phase-1-only cluster has pods in,
justified by the Phase 1 scripts) is the runner's cleanliness allow-list, unit-tested by sourcing the runner under bash with
sample pod lists (a Phase-1 set is clean, Kyverno/Argo CD pods are not) and with a stubbed kubectl for Kyverno detection (any
*.kyverno.io CRD counts, an API error aborts); the docs never claim an unmeasured count of blocked tests; the templates keep every required PRODUCT.yaml
field and never pre-fill version or contact_email_address; verify-submission.py is exercised on a synthetic tree and tarball (PRODUCT.yaml shape, server version and e2e image provenance);
R496 stays wired; the version-upgrade skill points at the pin doc so a Kubernetes default bump also bumps the pin.
Not checked (network facts, verified when the pin is bumped): that the digest/checksums/count are what upstream
publishes. --mutation-verify proves each rule fires on an in-memory copy. Run from the repo root."""
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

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
PHASE1_SCRIPTS = ["scripts/cluster/04-addons.sh", "scripts/cluster/05-nfs-quota-agent.sh", "scripts/cluster/install-kubelet-csr-approver.sh"]
FILES = [PINS, RUNNER, README, DOC, TMPL_P, TMPL_R, VERIFY, KUBE, VAGRANT, MATRIX, REG, SKILL] + PHASE1_SCRIPTS
CORE_NAMESPACES = ["kube-system", "kube-public", "kube-node-lease", "default"]
CNCF_WINDOW = 3  # D-CNCF-WINDOW: current minor + two prior
REQUIRED_PINS = ["K8S_VERSION", "SONOBUOY_VERSION", "CONFORMANCE_IMAGE", "CONFORMANCE_TEST_COUNT", "SUBMISSION_DIR", "RUN_MODE", "PHASE1_NAMESPACES"] + [
    f"SONOBUOY_SHA256_{o}_{a}" for o in ("darwin", "linux") for a in ("arm64", "amd64")]
PRODUCT_KEYS = ["vendor", "name", "version", "website_url", "repo_url", "documentation_url", "type", "description", "contact_email_address"]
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
    ns = pins["PHASE1_NAMESPACES"].split(",")
    if not all(re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", n) for n in ns):
        errs.append(f"{PINS}: PHASE1_NAMESPACES must be comma separated namespace names without spaces")
    for n in CORE_NAMESPACES:
        if n not in ns:
            errs.append(f"{PINS}: PHASE1_NAMESPACES lacks the core namespace {n}")
    scripts = "\n".join(files[p] for p in PHASE1_SCRIPTS)
    for n in ns:
        if n not in CORE_NAMESPACES and not re.search(rf"(?<![-\w]){re.escape(n)}(?![-\w])", scripts):
            errs.append(f"{PINS}: PHASE1_NAMESPACES entry {n} is not named in any Phase 1 script {PHASE1_SCRIPTS} (not a Phase 1 namespace)")
    return errs


STUB_KUBECTL = """#!/bin/sh
case "$KSTUB" in
  forbidden) echo "Error from server (Forbidden): customresourcedefinitions is forbidden" >&2; exit 1 ;;
  kyverno) echo customresourcedefinition.apiextensions.k8s.io/foo.example.com; echo customresourcedefinition.apiextensions.k8s.io/updaterequests.kyverno.io ;;
  *) echo customresourcedefinition.apiextensions.k8s.io/foo.example.com; echo customresourcedefinition.apiextensions.k8s.io/notkyverno.io.example.com ;;
esac
"""
PODS_PHASE1 = "kube-system etcd-m1 1/1 Running\nkube-system cilium-x 1/1 Running\nplatform-system metrics-server-a 1/1 Running\nnfs-quota-agent nfs-quota-agent-b 1/1 Running\nsonobuoy sonobuoy 1/1 Running\ndefault p 1/1 Running\n"


def bash_run(files, script, kstub=""):
    """Source a copy of the runner (and its pins) in /bin/bash with a stub kubectl first on PATH; return (rc, stdout, stderr)."""
    with tempfile.TemporaryDirectory() as t:
        conf = Path(t) / "scripts/test/conformance"
        conf.mkdir(parents=True)
        (conf / "run-conformance.sh").write_text(files[RUNNER])
        (conf / "pinned-versions.env").write_text(files[PINS])
        (Path(t) / "bin").mkdir()
        stub = Path(t) / "bin/kubectl"
        stub.write_text(STUB_KUBECTL)
        stub.chmod(0o755)
        env = {**os.environ, "PATH": f"{t}/bin:{os.environ['PATH']}", "KSTUB": kstub}
        p = subprocess.run(["/bin/bash", "-c", f'. "{conf}/run-conformance.sh"; {script}'], capture_output=True, text=True, env=env, timeout=HANG_TIMEOUT)
        return p.returncode, p.stdout, p.stderr


def behavior_errors(files):
    """Unit-test the runner's cleanliness filter and Kyverno detection by sourcing it (nothing touches a cluster)."""
    errs = []
    rc, out, err = bash_run(files, f'printf "{PODS_PHASE1}" | pods_outside_phase1')
    if rc != 0 or out.strip():
        errs.append(f"{RUNNER}: a documented Phase-1 namespace set is flagged non-clean (rc={rc}, out={out.strip()!r}, err={err.strip()!r})")
    rc, out, err = bash_run(files, f'printf "{PODS_PHASE1}kyverno kyverno-admission-x 1/1 Running\\nargocd argocd-server-y 1/1 Running\\n" | pods_outside_phase1')
    if rc != 0 or "kyverno=1" not in out or "argocd=1" not in out:
        errs.append(f"{RUNNER}: Kyverno or Argo CD pods are accepted as clean (rc={rc}, out={out.strip()!r}, err={err.strip()!r})")
    for stub, want in (("none", "false"), ("kyverno", "true")):
        rc, out, err = bash_run(files, "CTX=x; detect_kyverno; echo \"KYVERNO_PRESENT=${KYVERNO_PRESENT}\"", stub)
        if rc != 0 or f"KYVERNO_PRESENT={want}" not in out:
            errs.append(f"{RUNNER}: detect_kyverno gives wrong answer for CRD set '{stub}' (want {want}; rc={rc}, out={out.strip()!r}, err={err.strip()!r})")
    rc, out, err = bash_run(files, "CTX=x; detect_kyverno; echo \"KYVERNO_PRESENT=${KYVERNO_PRESENT:-unset}\"", "forbidden")
    if rc == 0 or "KYVERNO_PRESENT" in out or "cannot list CRDs" not in err:
        errs.append(f"{RUNNER}: detect_kyverno must abort on an API/RBAC error instead of treating Kyverno as absent (rc={rc}, out={out.strip()!r})")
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
        (': "${PHASE1_NAMESPACES:?pinned-versions.env}"', "require PHASE1_NAMESPACES from the pins"),
        ('"${TARBALL}" "${K8S_VERSION}" "${CONFORMANCE_IMAGE}"', "pass the tarball and the pinned version/image to verify-submission.py (provenance)"),
        ("trap cleanup EXIT", "clean temp dirs with one EXIT trap"),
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
    if re.search(r"trap [^\n]*RETURN", run):
        errs.append(f"{RUNNER}: no `trap ... RETURN` (leaks temp dirs when die fires); use mk_tmp and the EXIT trap")
    for path in (README, DOC):
        if "pinned-versions.env" not in files[path]:
            errs.append(f"{path}: must mention pinned-versions.env")
    for path in (README, DOC, TMPL_R):
        if re.search(r"(?i)\b(block|blocks|blocked)\s+(exactly\s+|about\s+)?\d+\b", files[path]):
            errs.append(f"{path}: claims a count of blocked conformance tests; the number is unmeasured (measure with a dry-run first)")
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
    return pin_errors(files) + runner_errors(files) + template_errors(files) + wiring_errors(files) + behavior_errors(files)


GOOD_PRODUCT = {
    "vendor": "dasomel", "name": "Narwhal", "version": "v1.5.0", "website_url": "https://github.com/dasomel/narwhal",
    "repo_url": "https://github.com/dasomel/narwhal", "documentation_url": "https://github.com/dasomel/narwhal/tree/main/docs",
    "product_logo_url": "https://example.org/logo.svg", "type": "installer", "description": "Narwhal installer.",
    "contact_email_address": "owner@example.org",
}


def run_verify(root, pins, mutate=None, tar_mutate=None, count=467):
    """Build a synthetic submission dir and results tarball, apply the mutators, run verify-submission.py, return (rc, stderr)."""
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "sub"
        d.mkdir()
        cases = "".join(f'<testcase name="[sig-x] t{i} [Conformance]"/>' for i in range(count))
        (d / "junit_01.xml").write_text(f"<testsuite>{cases}<testcase name='setup'/></testsuite>")
        (d / "e2e.log").write_text(f"x\nRan {count} of 9 Specs\nSUCCESS! -- {count} Passed | 0 Failed | 0 Pending | 5 Skipped\nPASS\n")
        (d / "README.md").write_text("# ok\n")
        (d / "PRODUCT.yaml").write_text("".join(f"{k}: {v}\n" for k, v in GOOD_PRODUCT.items()))
        members = {
            "resources/cluster/serverversion.json": json.dumps({"major": "1", "minor": "38", "gitVersion": pins["K8S_VERSION"]}).encode(),
            "plugins/e2e/definition.json": json.dumps({"Definition": {"spec": {"image": pins["CONFORMANCE_IMAGE"]}}}).encode(),
        }
        if mutate:
            mutate(d)
        if tar_mutate:
            tar_mutate(members)
        tb = Path(t) / "results.tar.gz"
        with tarfile.open(tb, "w:gz") as tar:
            for n, data in members.items():
                ti = tarfile.TarInfo(n)
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))
        p = subprocess.run([sys.executable, "-I", str(root / VERIFY), str(d), str(count), str(tb), pins["K8S_VERSION"], pins["CONFORMANCE_IMAGE"]], capture_output=True, text=True)
        return p.returncode, p.stderr


def verify_cases(root, pins):
    def sub(f, a, b):
        return lambda d: (d / f).write_text((d / f).read_text().replace(a, b))

    def prod(k, v):
        return sub("PRODUCT.yaml", f"{k}: {GOOD_PRODUCT[k]}", f"{k}: {v}")

    def tar_set(name, value):
        def m(mem):
            if value is None:
                mem.pop(name, None)
            else:
                mem[name] = value
        return m

    sv, df = "resources/cluster/serverversion.json", "plugins/e2e/definition.json"
    rc, err = run_verify(root, pins)
    assert rc == 0, f"verify-submission rejects a valid synthetic tree: {err}"
    cases = [
        ("empty contact_email_address", prod("contact_email_address", ""), None, "'contact_email_address' is empty"),
        ("empty version", prod("version", '""'), None, "'version' is empty"),
        ("skipped conformance test", sub("junit_01.xml", 't0 [Conformance]"/>', 't0 [Conformance]"><skipped/></testcase>'), None, "skipped [Conformance]"),
        ("failed conformance test", sub("junit_01.xml", 't0 [Conformance]"/>', 't0 [Conformance]"><failure/></testcase>'), None, "failed [Conformance]"),
        ("one test missing", sub("junit_01.xml", '<testcase name="[sig-x] t0 [Conformance]"/>', ""), None, "expected exactly 467"),
        ("no success summary", sub("e2e.log", "SUCCESS!", "FAIL!"), None, "no success summary"),
        ("summary count differs", sub("e2e.log", "SUCCESS! -- 467", "SUCCESS! -- 466"), None, "summary passed 466"),
        ("bad type", prod("type", "toy"), None, "type 'toy'"),
        ("type with wrong case", prod("type", "Installer"), None, "type 'Installer'"),
        ("placeholder version x", prod("version", "x"), None, "version 'x' is not a version string"),
        ("placeholder version TODO", prod("version", "TODO"), None, "version 'TODO'"),
        ("placeholder version TBD", prod("version", "TBD"), None, "version 'TBD'"),
        ("email without @", prod("contact_email_address", "notanemail"), None, "contact_email_address 'notanemail' is not an email"),
        ("email without domain dot", prod("contact_email_address", "a@b"), None, "is not an email"),
        ("website url nope", prod("website_url", "nope"), None, "website_url 'nope' is not an https:// URL"),
        ("documentation url http", prod("documentation_url", "http://example.org/docs"), None, "documentation_url"),
        ("repo url without host", prod("repo_url", "https://"), None, "repo_url"),
        ("logo url not a URL", prod("product_logo_url", "logo.svg"), None, "product_logo_url"),
        ("repo url empty", prod("repo_url", '""'), None, "'repo_url' is empty"),
        ("unrendered placeholder", sub("README.md", "# ok", "# @K8S_VERSION@"), None, "unrendered"),
        ("e2e.log missing", lambda d: (d / "e2e.log").unlink(), None, "missing e2e.log"),
        ("tarball server version differs", None, tar_set(sv, json.dumps({"gitVersion": "v1.37.4"}).encode()), "!= pinned K8S_VERSION"),
        ("tarball serverversion.json missing", None, tar_set(sv, None), "server version not recorded"),
        ("tarball serverversion has no gitVersion", None, tar_set(sv, b'{"major": "1"}'), "server version not recorded"),
        ("tarball serverversion not JSON", None, tar_set(sv, b"nope"), "not valid JSON"),
        ("tarball e2e image differs", None, tar_set(df, json.dumps({"Definition": {"spec": {"image": "registry.k8s.io/conformance:v1.38.0"}}}).encode()), "!= pinned CONFORMANCE_IMAGE"),
        ("tarball definition.json missing", None, tar_set(df, None), "e2e image not recorded"),
        ("tarball definition has no image", None, tar_set(df, b'{"Definition": {"spec": {}}}'), "e2e image not recorded"),
    ]
    for label, mut, tmut, expect in cases:
        rc, err = run_verify(root, pins, mut, tmut)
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
        ("Phase 1 namespaces: platform-system removed", sw(PINS, ",default,platform-system", ",default"), "flagged non-clean"),
        ("Phase 1 namespaces: nfs-quota-agent removed", sw(PINS, ",nfs-quota-agent\n", "\n"), "flagged non-clean"),
        ("Phase 1 namespaces: kyverno added", sw(PINS, ",nfs-quota-agent\n", ",nfs-quota-agent,kyverno\n"), "accepted as clean"),
        ("Phase 1 namespaces: argocd added", sw(PINS, ",nfs-quota-agent\n", ",nfs-quota-agent,argocd\n"), "accepted as clean"),
        ("Phase 1 namespaces: kyverno not a Phase 1 namespace", sw(PINS, ",nfs-quota-agent\n", ",nfs-quota-agent,kyverno\n"), "not named in any Phase 1 script"),
        ("Phase 1 namespaces: kube-system dropped", sw(PINS, "NAMESPACES=kube-system,", "NAMESPACES="), "lacks the core namespace kube-system"),
        ("Phase 1 namespaces: empty", sw(PINS, "PHASE1_NAMESPACES=kube-system,kube-public,kube-node-lease,default,platform-system,nfs-quota-agent", "PHASE1_NAMESPACES="), "PHASE1_NAMESPACES is missing"),
        ("Phase 1 namespaces: spaces instead of commas", sw(PINS, "default,platform-system", "default platform-system"), "comma separated"),
        ("runner hardcodes the old namespace list", sw(RUNNER, '"${PHASE1_NAMESPACES},sonobuoy"', '"kube-system,kube-public,kube-node-lease,default,sonobuoy"'), "flagged non-clean"),
        ("runner stops reading PHASE1_NAMESPACES", sw(RUNNER, ': "${PHASE1_NAMESPACES:?pinned-versions.env}"', ":"), "require PHASE1_NAMESPACES"),
        ("Kyverno detection fails open on API errors", sw(RUNNER, '|| die "cannot list CRDs', '|| echo "cannot list CRDs'), "must abort on an API/RBAC error"),
        ("Kyverno detection only knows clusterpolicies", sw(RUNNER, "grep -q '\\.kyverno\\.io$' <<<\"${crds}\"", "grep -q 'clusterpolicies.kyverno.io$' <<<\"${crds}\""), "detect_kyverno gives wrong answer"),
        ("runner leaks temp dirs via trap RETURN", sw(RUNNER, "trap cleanup EXIT", 'trap "rm -rf x" RETURN'), "no `trap ... RETURN`"),
        ("runner stops passing provenance args to verify", sw(RUNNER, '"${TARBALL}" "${K8S_VERSION}" "${CONFORMANCE_IMAGE}"', '"${TARBALL}"'), "provenance"),
        ("README claims a measured blocked count", {**files, README: files[README] + "\nKyverno blocks 3 conformance tests.\n"}, "claims a count of blocked"),
        ("doc claims a measured blocked count", {**files, DOC: files[DOC] + "\nKyverno blocked 3 tests.\n"}, "claims a count of blocked"),
        ("README template claims a blocked count", sw(TMPL_R, "that block", "that block 3"), "claims a count of blocked"),
        ("R496 unregistered", sw(REG, "check R496 ", "check R999 "), "registered exactly once"),
        ("R496 mutation flag dropped", sw(REG, "check-conformance-pins.py --mutation-verify", "check-conformance-pins.py"), "must run check-conformance-pins.py --mutation-verify"),
        ("skill pointer removed", sw(SKILL, "cncf-conformance-pin.md", "x.md"), "must point at docs/common/cncf-conformance-pin.md"),
    ]
    for label, mutated, expect in cases:
        errs = evaluate(mutated)
        if not any(expect in e for e in errs):
            raise AssertionError(f"mutation survived or wrong reason: {label} (expected {expect!r}, got {errs})")
    nv = verify_cases(root, pins)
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
