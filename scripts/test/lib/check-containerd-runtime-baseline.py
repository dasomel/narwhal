#!/usr/bin/env python3
"""R469 (#70): static container-runtime (containerd) security baseline.

D-70-RUNTIME-BASELINE: scripts/common/02-containerd.sh must keep the patches that make containerd
agree with the kubelet (SystemdCgroup, single-directory registry config_path), must not drift back to
a 1.7 default, and VERSIONS.md / compatibility-matrix.md must describe what the script does. Nothing
here touches a node. The script's own sed and python patches are RUN against fixtures, not grepped.

Fixture provenance (limit): the 2.x fixtures reproduce the section layout documented in
containerd/docs/cri/config.md (main, read 2026-12-09: config version 3, plugin ids
io.containerd.cri.v1.runtime / io.containerd.cri.v1.images, `pinned_images.sandbox`, no
`sandbox_image`) and checked against the v2.2.1 source by the independent review. They are NOT
captured `containerd config default` output of a pinned release. Meaning of each fixture:
  "2.x"                    config_path = '' : SYNTHETIC. Upstream 2.x never emits an empty value;
                           it exercises the python patch's empty-value branch only.
  "2.x colon config_path"  config_path = '/etc/containerd/certs.d:/etc/docker/certs.d' : the
                           upstream 2.x default (v2.2.1), in both cri.v1.images.registry and
                           transfer.v1.local. The resolver path accepts a colon list but the
                           transfer path (WithHostDir) takes one directory, so normalising to the
                           single /etc/containerd/certs.d is the safe common denominator.
  "1.x"                    documented 1.7 layout (grpc.v1.cri, sandbox_image, NRI section).
Real-binary drift is out of scope (live).

Static-check limits (not modelled, say so rather than imply coverage):
- apply_sed/apply_python_patch replay the script's patch lines in file order against one config; they
  do not model shell control flow (`if false; then sed ...; fi` still counts as applied), nor a later
  regeneration of config.toml, nor later edits made by init/join scripts (a yq overwrite of
  cgroupDriver after the kubeadm document is built is not seen).
- The stale-doc regex only recognises `1.7` next to a pin/install verb or "on 24.04"; other
  phrasings of a 1.7 pin can slip through, and a legitimate sentence matching it needs rewording.

D-976-PAUSE-SOURCE / D-976-SANDBOX-PATCH: the pause pin is one variable (PAUSE_IMAGE) in the script;
it must equal the images.txt pin as a FULL tag (3.10 vs 3.10.1 slipped through a major.minor compare),
and the script's own sandbox patch is run on the 2.x and 1.x fixtures. A config without either key
must make the script fail instead of continuing with containerd's default.

D-70-SECCOMP-RATCHET: KNOWN_GAPS lists open runtime-hardening gaps. A gap that gets fixed makes this
check fail until its entry is deleted, so the list can only shrink. Cost: closing a gap needs this
file edited in the same PR. Escape: none, by design.
"""

import argparse
import importlib.util
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = "scripts/common/02-containerd.sh"
INIT = "scripts/cluster/02-init-cluster.sh"
JOINS = ("scripts/cluster/02-join-control-plane.sh", "scripts/cluster/02-join-worker.sh")
IMAGES = "scripts/airgap/images.txt"
KUBEADM_TABLE = "scripts/airgap/lib/kubeadm-images.tsv"  # D-994-KUBEADM-TAGS: the generator reads its pause tag here
DIGESTS = "scripts/airgap/lib/image-digests.tsv"
VERSIONS = "VERSIONS.md"
MATRIX = "docs/common/compatibility-matrix.md"
VAGRANT = "Vagrantfile"
FILES = (SCRIPT, INIT, *JOINS, IMAGES, KUBEADM_TABLE, DIGESTS, VERSIONS, MATRIX, VAGRANT)
CERTS_DIR = "/etc/containerd/certs.d"

# gap id -> (human reason, predicate on files that is True once the gap is CLOSED)
KNOWN_GAPS = {
    "kubelet-seccompDefault-unset": "kubelet KubeletConfiguration has no seccompDefault: true "
                                    "(admission layer only: Kyverno add-default-seccomp + PSA)",
}

FIXTURE_2X = """version = 3
[plugins]
  [plugins.'io.containerd.cri.v1.images']
    snapshotter = 'overlayfs'
    [plugins.'io.containerd.cri.v1.images'.pinned_images]
      sandbox = 'registry.k8s.io/pause:3.10.2'
    [plugins.'io.containerd.cri.v1.images'.registry]
      config_path = ''
  [plugins.'io.containerd.cri.v1.runtime']
    [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc]
      runtime_type = 'io.containerd.runc.v2'
      [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc.options]
        SystemdCgroup = false
  [plugins.'io.containerd.nri.v1.nri']
    plugin_config_path = '/etc/nri/conf.d'
  [plugins.'io.containerd.transfer.v1.local']
    config_path = ''
"""
FIXTURE_2X_COLON = FIXTURE_2X.replace("config_path = ''",
                                      "config_path = '/etc/containerd/certs.d:/etc/docker/certs.d'")
FIXTURE_1X = """version = 2
[plugins]
  [plugins."io.containerd.grpc.v1.cri"]
    sandbox_image = "registry.k8s.io/pause:3.8"
    [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc.options]
      SystemdCgroup = false
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = ""
  [plugins."io.containerd.nri.v1.nri"]
    plugin_config_path = "/etc/nri/conf.d"
"""
# 2.x config without the pinned_images table: the sandbox patch has nothing to set and must fail.
FIXTURE_2X_NO_TABLE = re.sub(r"    \[plugins\.'io\.containerd\.cri\.v1\.images'\.pinned_images\]\n      sandbox = '[^']*'\n",
                             "", FIXTURE_2X)
FIXTURES = (("2.x", FIXTURE_2X), ("2.x colon config_path", FIXTURE_2X_COLON), ("1.x", FIXTURE_1X))
EXPECTED_FIXTURES = ["2.x", "2.x colon config_path", "1.x"]
# Sentinel pause replaces the fixture's own value so the check sees what the script writes, not upstream's default.
SENTINEL_PAUSE = "registry.k8s.io/pause:0.0.0-sentinel"

_spec = importlib.util.spec_from_file_location(
    "kubelet_authz_baseline", Path(__file__).with_name("check-kubelet-authz-baseline.py"))
_base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_base)


def apply_sed(script, text):
    """Apply every `sudo sed -i 's<d>A<d>B<d>' /etc/containerd/config.toml` line (single or double quoted)."""
    for m in re.finditer(r"""^sudo sed -i (['"])s(.)(.*?)\2(.*?)\2\1 /etc/containerd/config\.toml\s*$""", script, re.M):
        text = re.sub(m.group(3), m.group(4), text)
    return text


def apply_python_patch(script, text, tag="PYEOF", args=()):
    m = re.search(rf"^sudo python3 - /etc/containerd/config\.toml[^\n]*<<'{tag}'\n(.*?)^{tag}$", script, re.M | re.S)
    if not m:
        raise ValueError(f"{SCRIPT}: {tag} python patch heredoc is missing")
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "config.toml"
        cfg.write_text(text)
        proc = subprocess.run([sys.executable, "-I", "-c", m.group(1), str(cfg), *args],
                              capture_output=True, text=True, timeout=HANG_TIMEOUT)
        if proc.returncode != 0:
            raise ValueError(f"{tag} patch exited {proc.returncode}: {proc.stderr.strip()}")
        return cfg.read_text()


def toml_keys(text):
    """(section, key, value) triples; values unquoted. Enough for the flat keys checked here."""
    section, out = "", []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line.strip("[]")
        elif "=" in line and not line.startswith("#"):
            key, _, val = line.partition("=")
            out.append((section, key.strip(), val.strip().strip("'\"")))
    return out


def kubelet_doc(init_text):
    kubelet, _ = _base.parse_kubeadm_documents(init_text)
    if not isinstance(kubelet, dict):
        raise ValueError("kubelet config unparseable")
    return kubelet


def pause_ref(text):
    refs = re.findall(r"registry\.k8s\.io/pause:(\d+\.\d+(?:\.\d+)?)", text)
    return sorted(set(refs))


def kubeadm_pause_ref(text, minor):
    """Pause tags in kubeadm-images.tsv scoped to the pinned Kubernetes minor."""
    refs = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split("\t")
        if len(parts) == 2 and parts[0] == minor:
            refs.extend(pause_ref(parts[1]))
    return sorted(set(refs))


def script_pause_image(script):
    """The single PAUSE_IMAGE assignment; None unless there is exactly one."""
    code = re.sub(r"(?m)^\s*#.*$", "", script)
    vals = re.findall(r'(?m)^PAUSE_IMAGE="(registry\.k8s\.io/pause:[^"]+)"$', code)
    return vals[0] if len(vals) == 1 and len(re.findall(r"(?m)^\s*(?:export\s+|readonly\s+)?PAUSE_IMAGE=", code)) == 1 else None


def sandbox_call(script):
    """(argument, line index) of the PYSANDBOX invocation as written in the script; (None, -1) when absent."""
    m = re.search(r"(?m)^sudo python3 - /etc/containerd/config\.toml (\S+) <<'PYSANDBOX'", script)
    return (m.group(1), script.count("\n", 0, m.start())) if m else (None, -1)


def sandbox_patch(script, fixture, pause):
    """Run the script's own sandbox patch on a fixture, with the argument the script passes (resolved from
    PAUSE_IMAGE only when it is exactly "${PAUSE_IMAGE}"); the patched text, or ValueError on a non-zero exit."""
    arg, _ = sandbox_call(script)
    if arg != '"${PAUSE_IMAGE}"':
        raise ValueError(f'PYSANDBOX must be invoked with exactly "${{PAUSE_IMAGE}}"; got {arg}')
    return apply_python_patch(script, apply_sed(script, fixture), "PYSANDBOX", (pause,))


def evaluate(files, gaps=None, fixtures=FIXTURES):
    gaps = KNOWN_GAPS if gaps is None else gaps
    errors = []
    script = files[SCRIPT]
    if [label for label, _ in fixtures] != EXPECTED_FIXTURES:
        errors.append(f"fixture set must be exactly {EXPECTED_FIXTURES} (2.x x2 and 1.x); got {[l for l, _ in fixtures]}")

    # 1. SystemdCgroup patch runs, lands on the runc options table, and matches kubelet cgroupDriver.
    for label, fixture in fixtures:
        try:
            patched = apply_python_patch(script, apply_sed(script, fixture))
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            continue
        keys = toml_keys(patched)
        cg = [(s, v) for s, k, v in keys if k == "SystemdCgroup"]
        if not cg or any(v != "true" for _, v in cg) or not all("runc.options" in s for s, _ in cg):
            errors.append(f"SystemdCgroup must be true on runc options after the script patch ({label}); got {cg}")
        # 3. config_path single directory, colon form never survives; NRI plugin_config_path untouched.
        paths = [v for _, k, v in keys if k == "config_path"]
        if not paths or any(v != CERTS_DIR for v in paths):
            errors.append(f"config_path must be the single directory {CERTS_DIR} after the script patch ({label}); got {paths}")
        nri = [v for _, k, v in keys if k == "plugin_config_path"]
        if nri != ["/etc/nri/conf.d"]:
            errors.append(f"plugin_config_path (NRI) must keep its own value ({label}); got {nri}")
    try:
        driver = kubelet_doc(files[INIT]).get("cgroupDriver")
    except ValueError as exc:
        driver = None
        errors.append(f"kubeadm config unresolvable: {exc}")
    if driver != "systemd":
        errors.append(f"kubelet cgroupDriver in {INIT} must be systemd to match containerd SystemdCgroup=true; got {driver!r}")
    for join in JOINS:
        if re.search(r"cgroup-?[dD]river", files[join]):
            errors.append(f"{join} must not set a cgroup driver; it inherits kubelet-config from init (R469)")

    # 2. pause: one PAUSE_IMAGE, full tag equal to the images.txt pin (= kubeadm PauseVersion), digest table in step.
    pause = script_pause_image(script)
    img = pause_ref(files[IMAGES])
    dig = pause_ref(files[DIGESTS])
    if not pause:
        errors.append("02-containerd.sh must assign PAUSE_IMAGE=\"registry.k8s.io/pause:<tag>\" exactly once")
    elif len(img) != 1:
        errors.append(f"{IMAGES} must carry exactly one registry.k8s.io/pause pin to compare with PAUSE_IMAGE; got {img}")
    elif pause != f"registry.k8s.io/pause:{img[0]}":
        errors.append(f"PAUSE_IMAGE {pause} and {IMAGES} pause {img} differ (full tag)")
    if img != dig:
        errors.append(f"pause pins differ: {IMAGES} {img} vs {DIGESTS} {dig}")
    m_minor = re.search(r'(?m)^K8S_VERSION\s*=\s*"([^"]+)"', files[VAGRANT])
    minor = m_minor.group(1) if m_minor else ""
    tbl = kubeadm_pause_ref(files[KUBEADM_TABLE], minor)
    if tbl != img:
        errors.append(f"pause pins differ: {KUBEADM_TABLE} ({minor or 'unknown'}) {tbl} vs {IMAGES} {img}")
    arg, at = sandbox_call(script)
    lines = script.splitlines()
    gen_at = next((i for i, l in enumerate(lines) if re.match(r"\s*containerd config default\b", l)), -1)
    rst_at = next((i for i, l in enumerate(lines) if re.match(r"\s*sudo systemctl restart containerd\b", l)), -1)
    if arg != '"${PAUSE_IMAGE}"':
        errors.append(f'PYSANDBOX must be invoked with exactly "${{PAUSE_IMAGE}}" as its argument; got {arg}')
    if not (0 <= gen_at < at < rst_at):
        errors.append("PYSANDBOX patch must come after `containerd config default` and before the containerd restart")
    # The patch itself: run on each fixture with a sentinel so the result proves the script wrote the pin.
    if pause:
        for label, fixture in fixtures:
            want = pause
            try:
                patched = sandbox_patch(script, re.sub(r"registry\.k8s\.io/pause:[\w.\-]+", SENTINEL_PAUSE, fixture), want)
            except ValueError as exc:
                errors.append(f"sandbox pin patch failed ({label}): {exc}")
                continue
            keys = toml_keys(patched)
            if label.startswith("2.x"):
                vals = [v for s_, k, v in keys if k == "sandbox" and s_.endswith("pinned_images")]
            else:
                vals = [v for s_, k, v in keys if k == "sandbox_image"]
            if vals != [want]:
                errors.append(f"sandbox pin must be {want} after the script patch ({label}); got {vals}")
        try:
            sandbox_patch(script, FIXTURE_2X_NO_TABLE, pause)
            errors.append("sandbox patch must fail (exit 1) when the config has no pinned_images/sandbox_image key")
        except ValueError:
            pass

    # 4. default must stay empty (distro default), never a 1.7 pin again. Count every non-comment
    # assignment and `:=` default: a later reassignment or `: "${V:=1.7.*}"` would override the empty default.
    code = re.sub(r"(?m)^\s*#.*$", "", script)
    assigns = re.findall(r"(?m)^\s*(?:export\s+|readonly\s+)?CONTAINERD_VERSION=.*$", code)
    assigns += re.findall(r"\$\{CONTAINERD_VERSION:=[^}]*\}", code)
    m = re.fullmatch(r'CONTAINERD_VERSION="\$\{CONTAINERD_VERSION:-([^}]*)\}"', assigns[0].strip()) if len(assigns) == 1 else None
    if len(assigns) != 1:
        errors.append(f"CONTAINERD_VERSION must be assigned exactly once (no reassignment, no := default) in 02-containerd.sh; found {len(assigns)}")
    elif not m:
        errors.append(f"CONTAINERD_VERSION assignment must be CONTAINERD_VERSION=\"${{CONTAINERD_VERSION:-}}\"; got {assigns[0].strip()!r}")
    elif m.group(1) != "":
        errors.append(f"CONTAINERD_VERSION default must stay empty, not a pin ({m.group(1)!r}); 1.7.x + runc 1.3 wedges pods (2026-07-26)")

    # 5. docs describe what the script does.
    stale = re.compile(r"pins?\s*1\.7|1\.7\.\*?\s*pin(?!\s*없음)|`1\.7\.x`\s*시도"
                       r"|1\.7(?:\.[x*\d]+)?\s*(?:on|\()\s*(?:Ubuntu\s*)?24\.04"
                       r"|1\.7[^;|]{0,20}?(?:pins|pinned|installs|installed|tries|시도|설치|고정)", re.I)
    for doc, marker in ((VERSIONS, "| containerd |"), (MATRIX, "| containerd |")):
        rows = [ln for ln in files[doc].splitlines() if ln.startswith(marker)]
        if len(rows) != 1:
            errors.append(f"{doc}: expected exactly one containerd row, found {len(rows)}")
            continue
        if stale.search(rows[0]) or "2.x" not in rows[0] or "CONTAINERD_VERSION" not in rows[0]:
            errors.append(f"{doc}: containerd row must say repo default 2.x via CONTAINERD_VERSION and not a 1.7 pin")

    # 6. ratchet: a closed gap must leave the gap list; only gaps with a predicate may be listed.
    closed = {
        "kubelet-seccompDefault-unset": _seccomp_default(files) is True,
    }
    for gap in gaps:
        if gap not in closed:
            errors.append(f"KNOWN_GAPS entry {gap!r} has no closed-predicate in evaluate(); add one or delete the entry")
        elif closed[gap]:
            errors.append(f"KNOWN_GAPS entry {gap!r} is resolved; delete it from KNOWN_GAPS (ratchet only shrinks)")
    for gap in closed:
        if gap not in gaps and not closed[gap]:
            errors.append(f"gap {gap!r} is open but missing from KNOWN_GAPS")
    return errors


def _seccomp_default(files):
    try:
        return kubelet_doc(files[INIT]).get("seccompDefault")
    except ValueError:
        return None


def mutation_verify(files):
    base_errors = evaluate(files)
    if base_errors:
        raise ValueError(f"real tree must be clean before mutation: {base_errors}")
    cases = []

    def case(label, path, old, new, expect, regex=False):
        text = files[path]
        mutated = re.sub(old, new, text, count=1, flags=re.M) if regex else text.replace(old, new, 1)
        if mutated == text:
            raise ValueError(f"no-op mutation: {label}")
        cases.append((label, {**files, path: mutated}, expect, {}))

    def checker_case(label, expect, **kwargs):
        """Mutate the checker's own inputs (gap list, fixture set); expect=None means evaluate() must stay clean."""
        cases.append((label, files, expect, kwargs))

    sed_line = "sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml\n"
    case("SystemdCgroup sed deleted", SCRIPT, sed_line, "", "SystemdCgroup must be true")
    case("SystemdCgroup set to false", SCRIPT, "SystemdCgroup = true/'", "SystemdCgroup = false/'", "SystemdCgroup must be true")
    case("cgroupDriver cgroupfs", INIT, "cgroupDriver: systemd", "cgroupDriver: cgroupfs", "cgroupDriver in")
    case("join sets cgroup driver", JOINS[1], "kubeadm join", "kubeadm join --cgroup-driver=systemd", "must not set a cgroup driver")
    case("PAUSE_IMAGE literal 3.10 (the #976 drift)", SCRIPT, 'PAUSE_IMAGE="registry.k8s.io/pause:3.10.2"', 'PAUSE_IMAGE="registry.k8s.io/pause:3.10"', "differ (full tag)")
    case("PAUSE_IMAGE assigned twice", SCRIPT, "# D-976-SANDBOX-PATCH", 'PAUSE_IMAGE="registry.k8s.io/pause:3.9"\n# D-976-SANDBOX-PATCH', "exactly once")
    case("sandbox patch 2.x table name wrong (scope)", SCRIPT, 'IMAGES = "[plugins.\'io.containerd.cri.v1.images\'.pinned_images]"',
         'IMAGES = "[plugins.\'io.containerd.cri.v1.images\']"', "sandbox pin patch failed (2.x)")
    case("sandbox patch no longer fails on missing key", SCRIPT, "if not scan(lines)[1]:", "if False:", "sandbox patch must fail")
    case("sandbox patch writes wrong value", SCRIPT, "{q}{pin}{q}", "{q}registry.k8s.io/pause:3.10{q}", "sandbox pin patch failed")
    case("sandbox patch verify skipped and value unchanged", SCRIPT, "line = f\"{m.group(1)}{key} = {q}{pin}{q}\\n\"", "pass", "sandbox pin patch failed")
    case("sandbox patch passed a literal, not PAUSE_IMAGE", SCRIPT, 'config.toml "${PAUSE_IMAGE}" <<', 'config.toml "registry.k8s.io/pause:3.10" <<', 'PYSANDBOX must be invoked with exactly "${PAUSE_IMAGE}"')
    case("sandbox patch moved above config default", SCRIPT, r"(?s)(containerd config default \| sudo tee [^\n]*\n)(.*?)(^PYSANDBOX\n)", r"\2\3\1",
         "must come after `containerd config default`", regex=True)
    case("sandbox patch heredoc deleted", SCRIPT, "<<'PYSANDBOX'", "<<'PYOTHER'", "PYSANDBOX must be invoked")
    case("images.txt pause dropped", IMAGES, "registry.k8s.io/pause:3.10.2\n", "", "must carry exactly one registry.k8s.io/pause pin")
    case("kubeadm table pause literal 3.10", KUBEADM_TABLE, "1.38\tregistry.k8s.io/pause:3.10.2\n", "1.38\tregistry.k8s.io/pause:3.10\n", f"pause pins differ: {KUBEADM_TABLE}")
    case("digest table pause differs", DIGESTS, "registry.k8s.io/pause:3.10.2", "registry.k8s.io/pause:3.10.0", "pause pins differ")
    case("config_path colon", SCRIPT, 'r\'\\1"/etc/containerd/certs.d"\'', 'r\'\\1"/etc/containerd/certs.d:/etc/docker/certs.d"\'', "config_path must be the single directory")
    case("config_path patch dropped", SCRIPT, "re.sub(\n    r'(?<![\\w])(config_path", "re.sub(\n    r'(?<![\\w])(never_config_path", "config_path must be the single directory")
    case("CONTAINERD_VERSION 1.7 default", SCRIPT, 'CONTAINERD_VERSION:-}"', 'CONTAINERD_VERSION:-1.7.*}"', "default must stay empty")
    case("VERSIONS regression", VERSIONS, "02-containerd.sh does not pin a version", "02-containerd.sh pins 1.7.* then falls back to repo default", "containerd row must say")
    case("matrix regression", MATRIX, "Ubuntu 24.04/26.04 both distro default `2.x`", "1.7.x on Ubuntu 24.04, 26.04 distro default `2.x`", "containerd row must say")
    case("seccompDefault added (stale gap)", INIT, "cgroupDriver: systemd\n", "cgroupDriver: systemd\nseccompDefault: true\n", "kubelet-seccompDefault-unset' is resolved")

    case("NRI lookbehind removed", SCRIPT, "r'(?<![\\w])(config_path", "r'(config_path", "plugin_config_path (NRI)")
    case("CONTAINERD_VERSION reassigned later", SCRIPT, 'echo "=== containerd', 'CONTAINERD_VERSION="${CONTAINERD_VERSION:-1.7.*}"\necho "=== containerd', "assigned exactly once")
    case("CONTAINERD_VERSION := default before", SCRIPT, 'CONTAINERD_VERSION="${CONTAINERD_VERSION:-}"', ': "${CONTAINERD_VERSION:=1.7.*}"\nCONTAINERD_VERSION="${CONTAINERD_VERSION:-}"', "assigned exactly once")
    case("VERSIONS says 1.7.x on 24.04", VERSIONS, "repo default 2.x on both 24.04", "1.7.x on 24.04, repo default 2.x on 26.04; was 2.x on both 24.04", "containerd row must say")
    case("VERSIONS says 1.7 installed", VERSIONS, "Container runtime (", "Container runtime (1.7.12 installed first; ", "containerd row must say")

    checker_case("open gap removed from KNOWN_GAPS (seccomp)", "is open but missing", gaps={g: r for g, r in KNOWN_GAPS.items() if g != "kubelet-seccompDefault-unset"})
    checker_case("unknown gap added to KNOWN_GAPS", "has no closed-predicate", gaps={**KNOWN_GAPS, "made-up-gap": "x"})
    checker_case("2.x fixture dropped", "fixture set must be", fixtures=FIXTURES[1:])
    checker_case("2.x colon fixture dropped", "fixture set must be", fixtures=FIXTURES[:1] + FIXTURES[2:])
    checker_case("1.x fixture dropped", "fixture set must be", fixtures=FIXTURES[:2])
    checker_case("SystemdCgroup in a non-runc table", "SystemdCgroup must be true on runc options",
                 fixtures=tuple((lab, txt.replace("runc.options", "other.options")) for lab, txt in FIXTURES))

    for label, mutated, expect, kwargs in cases:
        if not kwargs and mutated == files:
            raise ValueError(f"no-op mutation: {label}")
        errors = evaluate(mutated, **kwargs)
        if expect is None:
            if errors:
                raise ValueError(f"mutation must stay clean: {label} (got {errors})")
            continue
        if not any(expect in e for e in errors):
            raise ValueError(f"mutation survived or wrong reason: {label} (expected {expect!r}, got {errors})")
    print(f"PASS --mutation-verify rejected all {len(cases)} R469 mutations with the expected reason")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args()
    root = Path(args.root)
    try:
        files = {p: (root / p).read_text() for p in FILES}
        errors = evaluate(files)
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        if errors:
            return 1
        print(f"PASS containerd runtime baseline holds on 3 fixtures; {len(KNOWN_GAPS)} known gap(s) pinned")
        if args.mutation_verify:
            mutation_verify(files)
    except (OSError, ValueError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
