#!/usr/bin/env python3
"""R489 (D-VERSION-MANIFEST, P2-1): the component tables of VERSIONS.md are GENERATED from versions/*.yaml.
This check runs scripts/versions/manifest.py gen over the real tree and requires
- every marker-delimited region of VERSIONS.md to equal the render of the manifests (a hand edit inside a region,
  a version bump without `make versions`, a swapped row order all fail), and the render to be deterministic and
  idempotent,
- the markers to be balanced with unique ids, every doc.section to have a marker and every marker a manifest row,
  no duplicate row label, `freeze.heldAt == version`,
- text OUTSIDE the markers to stay hand-written: editing prose or the Kubernetes compatibility table must pass,
- the ratchets IMPORTED_MAX / UNBOUND_MAX / DOC_ONLY_MAX (how many manifests only carry their row, how many row
  cells could not be bound to `{version}`, how many rows have no version) to only shrink,
- no merge-conflict marker in versions/*.yaml, and the wiring (R489 registered, `make versions`, version-check paths),
- `manifest.py resolve` to regenerate a conflict inside the markers and refuse one outside them or in a manifest
  (run against temporary git repositories).
--mutation-verify proves each rule fires on an in-memory copy. Run from the repo root."""
import argparse
import contextlib
import importlib.util
import io
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vm = load("scripts/versions/manifest.py", "version_manifest")
r488 = load("scripts/test/lib/check-version-manifest.py", "check_version_manifest")
dg = vm.docgen

# Ratchets: measured on 2026-12-15 (P2-1 import). They may only go down; lower them in the PR that promotes a manifest.
IMPORTED_MAX = 57
UNBOUND_MAX = 0
DOC_ONLY_MAX = 12

TARGET = dg.TARGET
REG = "scripts/test/regression-check-kakao.sh"
MAKEFILE = "Makefile"
VCHECK = ".github/workflows/version-check.yml"
EXTRA = [REG, MAKEFILE, VCHECK]
HELM = "versions/helm.yaml"
FROZEN_M = "versions/apisix-ingress-controller.yaml"
CONFLICT_LINE = re.compile(r"^(<{7}|={7}|>{7})( |$)", re.M)


def wiring_errors(files):
    errs = []
    lines = files.get(REG, "").splitlines()
    idx = [i for i, ln in enumerate(lines) if ln.lstrip().startswith("check R489 ")]
    if len(idx) != 1:
        errs.append(f"R489 must be registered exactly once in {REG}, found {len(idx)}")
    elif "scripts/test/lib/check-version-manifest-gen.py --mutation-verify" not in lines[idx[0] + 1]:
        errs.append(f"R489 in {REG} must run check-version-manifest-gen.py --mutation-verify on the next line")
    mk = files.get(MAKEFILE, "")
    if not re.search(r"^versions:\n\tpython3 scripts/versions/manifest\.py gen --write\n\tnode portal/scripts/gen-oss-versions\.mjs$", mk, re.M):
        errs.append("Makefile must define `versions:` as manifest.py gen --write followed by gen-oss-versions.mjs (make versions)")
    if "'versions/**'" not in files.get(VCHECK, ""):
        errs.append(f"{VCHECK} must list 'versions/**' in its pull_request paths")
    return errs


def all_errors(manifests, files, limits=(IMPORTED_MAX, UNBOUND_MAX, DOC_ONLY_MAX)):
    errs = []
    for path, text in manifests.items():
        if CONFLICT_LINE.search(text):
            errs.append(f"{path}: merge-conflict marker (<<<<<<< / ======= / >>>>>>>) left in a manifest")
    out, gerrs = vm.generate(manifests, files)
    errs += gerrs
    if not gerrs:
        got = out[TARGET]
        if got != files[TARGET]:
            errs.append(f"{TARGET} differs from the render of versions/*.yaml (run `make versions`; first difference: {dg.first_diff(files[TARGET], got)})")
        again, e2 = vm.generate(manifests, {TARGET: got})
        if e2 or again[TARGET] != got:
            errs.append(f"{TARGET}: the render is not idempotent (rendering its own output changes it)")
        docs = {}
        for t in manifests.values():
            d = vm.parse(t)
            docs[d["name"]] = d
        st = dg.stats(docs)
        for key, mx, label in (("imported", limits[0], "status: imported manifests"), ("unbound", limits[1], "unbound (literal) version cells"), ("doc-only", limits[2], "doc-only rows")):
            if st[key] > mx:
                errs.append(f"ratchet: {st[key]} {label} exceed the allowed {mx} (promote manifests instead of adding imported ones)")
    return errs + wiring_errors(files)


def line_of(text, needle):
    return next(ln for ln in text.splitlines() if needle in ln)


def mutations(manifests, files):
    doc = {Path(p).stem: vm.parse(t) for p, t in manifests.items()}
    hv = doc["helm"]["version"]
    kv = doc["kube-vip"]["version"]
    heldat = doc["apisix-ingress-controller"]["freeze"]["heldAt"]
    md = files[TARGET]
    storage = line_of(md, "versions:begin table=Storage ")
    helm_row = line_of(md, f"| Helm | {hv} |")
    after = md.splitlines()[md.splitlines().index(helm_row) + 1]
    fz = manifests[FROZEN_M]
    freeze_block = fz[fz.index("freeze:\n"):fz.index("doc:\n")]
    compat = line_of(md, "| v1.35 | v1.19+ |")
    r = r488
    ok = None  # a mutation that must NOT be rejected
    return [
        ("hand edit inside a generated row", "f", TARGET, f"| Helm | {hv} |", f"| Helm | {r.stale(hv)} |", "differs from the render"),
        ("version bumped, VERSIONS.md not regenerated", "m", HELM, f"version: {hv}\n", f"version: {r.bump(hv, 1)}\n", "differs from the render"),
        ("description edited in the manifest only", "m", HELM, "Package manager", "Package manager (edited)", "differs from the render"),
        ("two rows swapped", "f", TARGET, helm_row + "\n" + after, after + "\n" + helm_row, "differs from the render"),
        ("begin marker deleted", "f", TARGET, storage + "\n", "", "unbalanced markers"),
        ("end marker deleted", "f", TARGET, "<!-- versions:end -->\n", "", "unbalanced markers"),
        ("table id duplicated", "f", TARGET, "versions:begin table=Storage ", "versions:begin table=Database ", "duplicate table id"),
        ("marker without manifest rows", "f", TARGET, "versions:begin table=Dashboard ", "versions:begin table=Dashbord ", "has no manifest row"),
        ("unknown doc.section", "m", HELM, "section: Addons", "section: Nowhere", "has no versions:begin table=Nowhere"),
        ("freeze.heldAt differs from version", "m", FROZEN_M, f"heldAt: {heldat}", f"heldAt: {r.stale(heldat)}", "heldAt"),
        ("freeze block removed, Frozen region left", "m", FROZEN_M, freeze_block, "", "region 'frozen' has no manifest row"),
        ("duplicate row label", "m", "versions/cilium-cli.yaml", "label: Cilium CLI", "label: Helm", "duplicate label"),
        ("unknown doc key", "m", HELM, "doc:\n  section:", "doc:\n  sektion:", "doc must be a mapping"),
        ("version template typo", "m", HELM, 'version: "{version}"', 'version: "{versoin}"', "version template may only use"),
        ("conflict marker in a manifest", "m", HELM, "kind: binary\n", "kind: binary\n<<<<<<< HEAD\n", "merge-conflict marker"),
        ("cell turned literal (unbound ratchet)", "m", "versions/kube-vip.yaml", 'version: "{version}"', f'version: "{kv}"', "ratchet: 1 unbound"),
        ("R489 wiring removed", "f", REG, "python3 scripts/test/lib/check-version-manifest-gen.py --mutation-verify", ":", "R489 in"),
        ("make versions target removed", "f", MAKEFILE, "\nversions:\n", "\nversionz:\n", "Makefile must define"),
        ("version-check paths lack versions/**", "f", VCHECK, "      - 'versions/**'\n", "", "must list 'versions/**'"),
        ("ratchet: one more imported manifest than allowed", "l", "imported", IMPORTED_MAX - 1, None, "status: imported manifests exceed"),
        ("ratchet: one more doc-only row than allowed", "l", "doc-only", DOC_ONLY_MAX - 1, None, "doc-only rows exceed"),
        # Ownership proof: the text outside the markers is hand-written and must stay editable.
        ("OK: prose edited outside the markers", "f", TARGET, "# OSS Versions\n", "# OSS Versions (edited by hand)\n", ok),
        ("OK: Kubernetes compatibility table row edited", "f", TARGET, compat, compat + " edited", ok),
        ("OK: paragraph appended after the last region", "f", TARGET, "## Version Update Policy\n", "## Version Update Policy\n\nA hand-written note.\n", ok),
    ]


def git(root, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=env)


MANIFEST_A = '''schema: narwhal.versions/v1
name: a
kind: component
status: imported
version: "1.0"
doc:
  section: Alpha
  order: 10
  rows:
    - label: A
      version: "{version}"
      description: d
sinks: []
'''
VERSIONS_T = '''# T

intro prose

<!-- versions:begin table=Alpha (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| A | 1.0 | d |
<!-- versions:end -->

outro prose
'''


def resolve_scenario(ours, theirs):
    """Merge `theirs` into `ours` in a fresh repo; returns (root, merge rc). ours/theirs: {path: text}."""
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "commit.gpgsign", "false")
    (root / "versions").mkdir()
    (root / "versions/a.yaml").write_text(MANIFEST_A)
    (root / TARGET).write_text(VERSIONS_T)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "base")
    git(root, "checkout", "-qb", "theirs")
    for p, t in theirs.items():
        (root / p).write_text(t)
    git(root, "commit", "-qam", "theirs")
    git(root, "checkout", "-q", "main")
    for p, t in ours.items():
        (root / p).write_text(t)
    git(root, "commit", "-qam", "ours")
    return tmp, root, git(root, "merge", "--no-edit", "theirs").returncode


def run_resolve(root):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = dg.run_resolve(root, lambda r: vm.cmd_gen(argparse.Namespace(write=True), r))
    return rc, buf.getvalue()


def unmerged(root):
    return git(root, "diff", "--name-only", "--diff-filter=U").stdout.split()


def resolve_errors():
    errs = []
    row = lambda v, d: VERSIONS_T.replace("| A | 1.0 | d |", f"| A | {v} | {d} |")  # noqa: E731

    tmp, root, merge_rc = resolve_scenario(
        {"versions/a.yaml": MANIFEST_A.replace('"1.0"', '"1.1"'), TARGET: row("1.1", "d")},
        {"versions/a.yaml": MANIFEST_A.replace("description: d", "description: d2"), TARGET: row("1.0", "d2")})
    with tmp:
        if merge_rc == 0 or unmerged(root) != [TARGET]:
            errs.append(f"resolve scenario 1 setup: expected exactly {TARGET} conflicted, got {unmerged(root)}")
        else:
            rc, out = run_resolve(root)
            text = (root / TARGET).read_text()
            if rc != 0 or "| A | 1.1 | d2 |" not in text or CONFLICT_LINE.search(text) or unmerged(root):
                errs.append(f"resolve: a conflict inside the markers must be regenerated and staged (rc {rc}): {out.strip()[:200]}")

    tmp, root, merge_rc = resolve_scenario(
        {TARGET: VERSIONS_T.replace("intro prose", "intro ours")}, {TARGET: VERSIONS_T.replace("intro prose", "intro theirs")})
    with tmp:
        rc, out = run_resolve(root)
        if merge_rc == 0 or rc != 1 or "intro ours" not in out or "intro theirs" not in out or unmerged(root) != [TARGET]:
            errs.append(f"resolve: a conflict outside the markers must print the hunk and exit 1 (rc {rc}): {out.strip()[:200]}")

    tmp, root, merge_rc = resolve_scenario(
        {"versions/a.yaml": MANIFEST_A.replace('"1.0"', '"1.1"')}, {"versions/a.yaml": MANIFEST_A.replace('"1.0"', '"1.2"')})
    with tmp:
        rc, out = run_resolve(root)
        if merge_rc == 0 or rc != 1 or "versions/a.yaml" not in out or unmerged(root) != ["versions/a.yaml"]:
            errs.append(f"resolve: a conflicted manifest must exit 1 for a hand merge (rc {rc}): {out.strip()[:200]}")

    tmp, root, merge_rc = resolve_scenario(
        {TARGET: row("1.1", "d").replace("intro prose", "intro ours")}, {TARGET: row("1.2", "d").replace("intro prose", "intro theirs")})
    with tmp:
        rc, out = run_resolve(root)
        if merge_rc == 0 or rc != 1 or "<<<<<<<" not in (root / TARGET).read_text():
            errs.append(f"resolve: with a hunk outside the markers nothing may be regenerated (rc {rc})")
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutation-verify", action="store_true")
    args = ap.parse_args()
    manifests = vm.load_manifests(ROOT)
    files = {TARGET: (ROOT / TARGET).read_text()}
    files.update({p: (ROOT / p).read_text() for p in EXTRA})
    errs = all_errors(manifests, files) + resolve_errors()
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs))
        return 1
    note = ""
    if args.mutation_verify:
        muts = mutations(manifests, files)
        for name, target, path, old, new, reason in muts:
            m2, f2, limits = dict(manifests), dict(files), [IMPORTED_MAX, UNBOUND_MAX, DOC_ONLY_MAX]
            if target == "l":
                limits[("imported", "unbound", "doc-only").index(path)] = old
            else:
                texts = manifests if target == "m" else files
                if old not in texts.get(path, ""):
                    print(f"FAIL: mutation anchor missing: {name} ({path})")
                    return 1
                (m2 if target == "m" else f2)[path] = texts[path].replace(old, new, 1)
            got = all_errors(m2, f2, tuple(limits))
            if reason is None:
                if got:
                    print(f"FAIL: hand-written text outside the markers must stay editable: {name} -> {got[:3]}")
                    return 1
            elif not any(reason in e for e in got):
                print(f"FAIL: mutation not rejected for '{reason}': {name} -> {got[:3]}")
                return 1
        note = f"; {sum(1 for m in muts if m[5])} mutations rejected, {sum(1 for m in muts if m[5] is None)} outside-the-markers edits accepted"
    print(f"PASS: R489 VERSIONS.md generation ({len(manifests)} manifests; regions equal the render, deterministic, resolve regenerates inside the markers only{note})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
