#!/usr/bin/env python3
"""R461 (#955, D-955-PIN): floating image tags must not drive the weekly digest-drift gate.

kong:3.9 and docker.io/valkey/valkey:8-alpine are floating tags: every upstream rebuild moved
their digest, image-digest-drift failed three weeks running, and ArgoCD saw no manifest diff
when it happened. Even patch tags are rebuilt upstream (kong 3.9.5, valkey 8.1.12 both got a
new digest after being accepted), so the fix is a patch tag plus an index digest in every
deployed reference, with a frozen `manifest-pin` row in image-digests.tsv.

Checks: images.txt has no floating tag outside a reasoned allowlist; kong and valkey are
patch-tag@digest pinned and agree with image-digests.tsv (source manifest-pin); every deployed
reference (dashboard values, portal valkey, argocd-redis, OpenBao snapshot job) carries the
same pin; the trivy-db-refresh skopeo (#1069, re-pushed upstream like kong) is pinned the same way
and its CronJob carries the images.txt tag@digest; the refresh script treats manifest-pin as frozen. --mutation-verify proves each
rule fires.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
F = {
    "images": "scripts/airgap/images.txt",
    "tsv": "scripts/airgap/lib/image-digests.tsv",
    "refresh": "scripts/airgap/lib/refresh-image-digests.sh",
    "dash": "gitops/charts/narwhal-apps/templates/kubernetes-dashboard.yaml",
    "portal": "gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml",
    "argocd": "scripts/cluster/13-argocd.sh",
    "backup": "gitops/resources/openbao-backup.yaml",
    "db": "gitops/resources/narwhal-db.yaml",
    "cnpg": "scripts/cluster/07-cnpg.sh",
    "trivy": "gitops/resources/trivy-db-refresh.yaml",
}
# Release-line tags that existed before #955. Each stays gated by its `crane digest` tsv row;
# tightening them to patch tags + digests is a separate change (one image family per PR).
LEGACY_LINE_TAGS = {
    "busybox:1.28": "pre-#955 release-line tag, drift still gated by its crane-digest row",
    "chrislusf/seaweedfs:4.58": "SeaweedFS releases are major.minor only, so this is the full version",
    "mirror.gcr.io/chrislusf/seaweedfs:4.40": "SeaweedFS releases are major.minor only, so this is the full version",
    "docker.io/library/busybox:1.36": "pre-#955 release-line tag, drift still gated by its crane-digest row",
    "docker.io/library/registry:2": "pre-#955 major-line tag, drift still gated by its crane-digest row",
}
# A tag is pinned-enough only when it is a full x.y.z release (optionally v-prefixed, with a
# suffix such as -alpine); anything else (`3.9`, `8`, `stable`, `alpine`, `lts`, `edge`,
# `latest`, no tag) is floating and needs a digest or an allowlist reason.
FULL_VERSION = re.compile(r"^v?\d+\.\d+\.\d+([-.][A-Za-z0-9.]+)*$")
DIGEST = r"sha256:[0-9a-f]{64}"
TRUNCATED_DIGEST = re.compile(
    r"@sha256:(?:"
    r"(?=[0-9a-fA-F])(?![0-9a-f]{64}(?![0-9a-fA-F]|\.\.|…))[0-9a-fA-F.…]+"
    r"|(?<=[A-Za-z0-9._:/-]@sha256:)(?:\.\.\.|…)"
    r")"
)
SCAN_DIRS = ("gitops", "scripts")
SCAN_SKIP_PREFIXES = ("scripts/test/", "scripts/airgap/tests/")
PINS = {  # images.txt ref -> (tsv ref, pinned-in text)
    "kong": ("kong", "3.9.5"),
    "valkey": ("docker.io/valkey/valkey", "9.2.2-alpine"),
    "skopeo": ("quay.io/skopeo/stable", "v1.25.1-immutable"),
}


def load():
    return {k: (ROOT / v).read_text() for k, v in F.items()}


def load_scan_files():
    files = {}
    for d in SCAN_DIRS:
        base = ROOT / d
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            rel = path.relative_to(ROOT).as_posix()
            if any(rel.startswith(prefix) for prefix in SCAN_SKIP_PREFIXES):
                continue
            try:
                files[rel] = path.read_text()
            except UnicodeDecodeError:
                continue
    return files


def check(t, scan_files=None):
    p = []
    refs = [l.strip() for l in t["images"].splitlines() if l.strip() and not l.lstrip().startswith("#")]
    for r in refs:
        bare = re.sub(rf"@{DIGEST}$", "", r)
        tag = bare.rsplit(":", 1)[1] if ":" in bare.rsplit("/", 1)[-1] else ""
        if not FULL_VERSION.match(tag) and bare not in LEGACY_LINE_TAGS \
                and not re.search(rf"@{DIGEST}$", r):
            p.append(f"[A] images.txt floating tag without digest or allowlist reason: {r}")
    bare_refs = {re.sub(rf"@{DIGEST}$", "", r) for r in refs}
    for stale in sorted(set(LEGACY_LINE_TAGS) - bare_refs):
        p.append(f"[G] LEGACY_LINE_TAGS entry no longer in images.txt, remove it: {stale}")
    tsv = {}
    for l in t["tsv"].splitlines():
        if l and not l.startswith("#"):
            c = l.split("\t")
            tsv[c[0]] = c
    digests = {}
    for name, (repo, tag) in PINS.items():
        want = [r for r in refs if r.startswith(f"{repo}:")]
        if len(want) != 1 or not re.fullmatch(rf"{re.escape(repo)}:{re.escape(tag)}@({DIGEST})", want[0]):
            p.append(f"[B] images.txt must list exactly {repo}:{tag}@sha256:<digest> for {name}, found {want}")
            continue
        digest = want[0].split("@", 1)[1]
        digests[name] = digest
        row = tsv.get(f"{repo}:{tag}")
        if not row or len(row) != 4 or row[1] != digest or row[3] != "manifest-pin":
            p.append(f"[C] image-digests.tsv row {repo}:{tag} must carry {digest} with source manifest-pin, found {row}")
        if any(k.startswith(f"{repo}:") and k != f"{repo}:{tag}" for k in tsv):
            p.append(f"[C] image-digests.tsv still has a stale {repo} row")
    d = digests.get("kong")
    if not re.search(r'^\s*repository: kong$', t["dash"], re.M):
        p.append("[D] kubernetes-dashboard.yaml kong.image.repository must be the Docker Hub-resolved `kong` (matches images.txt kong:3.9.5)")
    if d and not re.search(rf'tag: "3\.9\.5@{d}"', t["dash"]):
        p.append("[D] kubernetes-dashboard.yaml kong.image.tag must be 3.9.5@<images.txt digest>")
    if 'effectiveSemver: "3.9.5"' not in t["dash"]:
        p.append("[D] kubernetes-dashboard.yaml kong.image.effectiveSemver must be 3.9.5 (the digest suffix breaks the chart's semver gate)")
    d = digests.get("valkey")
    for key in ("portal", "argocd", "backup"):
        code = "\n".join(l for l in t[key].splitlines() if not l.lstrip().startswith("#"))
        used = re.findall(r"docker\.io/valkey/valkey:[^\s\"'`]+", code)
        if not used or (d and any(r != f"docker.io/valkey/valkey:9.2.2-alpine@{d}" for r in used)):
            p.append(f"[E] {F[key]} valkey reference must be docker.io/valkey/valkey:9.2.2-alpine@<images.txt digest>, found {used}")
    d = digests.get("skopeo")
    code = "\n".join(l for l in t["trivy"].splitlines() if not l.lstrip().startswith("#"))
    used = re.findall(r"quay\.io/skopeo/stable:[^\s\"'`]+", code)
    if not used or (d and any(r != f"quay.io/skopeo/stable:v1.25.1-immutable@{d}" for r in used)):
        p.append(f"[J] {F['trivy']} skopeo image must be quay.io/skopeo/stable:v1.25.1-immutable@<images.txt digest>, found {used}")
    pg = [r for r in refs if r.startswith("ghcr.io/cloudnative-pg/postgresql:")]
    m = re.fullmatch(rf"(ghcr\.io/cloudnative-pg/postgresql:18\.7-system-trixie)@({DIGEST})", pg[0]) if len(pg) == 1 else None
    if not m:
        p.append(f"[H] images.txt must list exactly ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie@sha256:<digest>, found {pg}")
    else:
        row = tsv.get(m[1])
        if not row or len(row) != 4 or row[1] != m[2] or row[3] != "manifest-pin":
            p.append(f"[H] image-digests.tsv row {m[1]} must carry {m[2]} with source manifest-pin, found {row}")
        if any(k.startswith("ghcr.io/cloudnative-pg/postgresql:") and k != m[1] for k in tsv):
            p.append("[H] image-digests.tsv still has a stale ghcr.io/cloudnative-pg/postgresql row")
        if not re.search(rf"^  imageName: {re.escape(pg[0])}$", t["db"], re.M):
            p.append("[H] narwhal-db.yaml spec.imageName must equal the images.txt postgresql operand tag@digest")
        tail = pg[0].split("postgresql:", 1)[1]
        if f'POSTGRES_VERSION="${{POSTGRES_VERSION:-{tail}}}"' not in t["cnpg"]:
            p.append("[H] 07-cnpg.sh POSTGRES_VERSION default must equal the images.txt postgresql operand tag@digest")
    scanned = dict(load_scan_files() if scan_files is None else scan_files)
    for k, rel in F.items():
        if k in t:
            scanned[rel] = t[k]
    for rel, text in scanned.items():
        for lineno, line in enumerate(text.splitlines(), 1):
            for hit in TRUNCATED_DIGEST.finditer(line):
                p.append(f"[I] truncated or non-64-hex digest in {rel}:{lineno}: {hit.group(0)}")
    p += frozen_behavior(t["refresh"])
    return p


FAKE_CRANE = """#!/bin/sh
# offline stand-in: `digest` always reports a moved tag, `manifest` honours FAKE_MANIFEST_RC
case "$1" in
  digest) echo sha256:%s ;;
  manifest) exit "${FAKE_MANIFEST_RC:-0}" ;;
esac
"""


def frozen_behavior(refresh_text):
    """[F] Run the refresh script offline against a fake crane: a manifest-pin/portal-pin row must
    survive a moved tag (rc 0, row kept, ::warning:: only under GITHUB_ACTIONS) and a vanished
    frozen manifest must fail."""
    problems = []
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        lib = td / "airgap" / "lib"
        lib.mkdir(parents=True)
        shutil.copy(ROOT / "scripts/airgap/lib/image-classes.sh", lib / "image-classes.sh")
        (lib / "refresh-image-digests.sh").write_text(refresh_text)
        old, new = "a" * 64, "b" * 64
        (td / "airgap" / "images.txt").write_text(f"kong:3.9.5@sha256:{old}\nfoo/bar:1.0.0\n")
        tsv = f"kong:3.9.5\tsha256:{old}\t2026-01-01T00:00:00Z\tmanifest-pin\n"
        tsv += f"foo/bar:1.0.0\tsha256:{old}\t2026-01-01T00:00:00Z\tportal-pin\n"
        (lib / "image-digests.tsv").write_text(tsv)
        bindir = td / "bin"
        bindir.mkdir()
        (bindir / "crane").write_text(FAKE_CRANE % new)
        (bindir / "crane").chmod(0o755)

        def run(extra_env, args=()):
            env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", **extra_env}
            if "GITHUB_ACTIONS" not in extra_env:
                env.pop("GITHUB_ACTIONS", None)
            return subprocess.run(["bash", str(lib / "refresh-image-digests.sh"), *args],
                                  capture_output=True, text=True, env=env, timeout=60)

        r = run({})  # regenerate: frozen rows must keep the old digest although the tag moved
        out = (lib / "image-digests.tsv").read_text()
        if r.returncode != 0 or out.count(f"sha256:{old}") != 2 or new in out:
            problems.append(f"[F] refresh must keep frozen pin rows when the tag moved (rc {r.returncode}): {r.stderr[-200:]}")
        if "::warning" in r.stderr:
            problems.append("[F] refresh script must emit ::warning:: only under GITHUB_ACTIONS")
        r = run({"GITHUB_ACTIONS": "true"}, ("--check",))
        if r.returncode != 0 or r.stderr.count("::warning") != 2:
            problems.append(f"[F] under GITHUB_ACTIONS a moved frozen tag must give rc 0 and one ::warning:: per frozen row (rc {r.returncode}, warnings {r.stderr.count('::warning')})")
        r = run({"FAKE_MANIFEST_RC": "1"})
        if r.returncode == 0:
            problems.append("[F] refresh script must fail when a frozen manifest no longer exists upstream")
    return problems


MUTATIONS = (
    ("images", "kong:3.9.5@", "kong:3.9@"),
    ("images", "\nkong:3.9.5@sha256:", "\nkong:3.9\n#"),
    ("images", "docker.io/valkey/valkey:9.2.2-alpine@", "docker.io/valkey/valkey:9-alpine\n#"),
    ("images", "\nbusybox:1.28\n", "\nbusybox:1.28\nredis:7\n"),
    ("images", "\nbusybox:1.28\n", "\nbusybox:1.28\nexample/app:latest\n"),
    ("tsv", "kong:3.9.5\t", "kong:3.9\t"),
    ("tsv", "\tmanifest-pin\n", "\tcrane digest\n"),
    ("tsv", "sha256:68befe568d7fa6b97106cce18c619659529a065c6ae9d7717b77e906bf216e9e\t", "sha256:" + "0" * 64 + "\t"),
    ("tsv", "docker.io/valkey/valkey:9.2.2-alpine\t", "docker.io/valkey/valkey:9-alpine\t"),
    ("dash", 'tag: "3.9.5@', 'tag: "3.9@'),
    ("dash", 'effectiveSemver: "3.9.5"', 'effectiveSemver: ""'),
    ("portal", "valkey:9.2.2-alpine@sha256:", "valkey:9-alpine#"),
    ("portal", "valkey:9.2.2-alpine@sha256:ae04", "valkey:9.2.2-alpine@sha256:be04"),
    ("argocd", "valkey:9.2.2-alpine@sha256:", "valkey:9-alpine#"),
    ("backup", "image: docker.io/valkey/valkey:9.2.2-alpine@sha256:", "image: docker.io/valkey/valkey:9-alpine@sha256:"),
    ("refresh", "(portal|manifest)-pin$/ {print $4}", "portal-pin$/ {print $4}"),
    ("refresh", "(portal|manifest)-pin$/ {print $2}", "portal-pin$/ {print $2}"),
    ("refresh", '[ "${GITHUB_ACTIONS:-}" = "true" ]', "false"),
    ("refresh", "fail=1\n      continue\n    fi\n    if current_digest", "continue\n    fi\n    if current_digest"),
    ("images", "\nbusybox:1.28\n", "\n"),  # [G] stale allowlist entry
    ("images", "\nbusybox:1.28\n", "\nbusybox:1.28\nnginx:stable\n"),
    ("images", "\nbusybox:1.28\n", "\nbusybox:1.28\nexample/app:alpine\n"),
    ("images", "\nbusybox:1.28\n", "\nbusybox:1.28\nexample/app:1.2\n"),
    ("dash", "repository: kong\n", "repository: kong-gateway\n"),
    ("images", "postgresql:18.7-system-trixie@", "postgresql:18@"),
    ("images", "postgresql:18.7-system-trixie@", "postgresql:18.7-system-trixie\n#"),
    ("tsv", "postgresql:18.7-system-trixie\t", "postgresql:18\t"),
    ("tsv", "sha256:12865265f2a0f5bb63c3acd644bc8dc6c3bdf688e7c8a6cf77978d69bfbfca28\t", "sha256:" + "0" * 64 + "\t"),
    ("tsv",
     "ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie\tsha256:12865265f2a0f5bb63c3acd644bc8dc6c3bdf688e7c8a6cf77978d69bfbfca28\t2026-12-13T14:07:10Z\tmanifest-pin\n",
     "ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie\tsha256:12865265f2a0f5bb63c3acd644bc8dc6c3bdf688e7c8a6cf77978d69bfbfca28\t2026-12-13T14:07:10Z\tmanifest-pin\n"
     "ghcr.io/cloudnative-pg/postgresql:18\tsha256:899d3ed526b659d77935dde0e6bf2d69dbbf17d3d8c6486ca8cfd04bd3c18533\t2026-09-28T00:00:00Z\tcrane digest\n"),
    ("db", "  imageName: ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie@", "  imageName: ghcr.io/cloudnative-pg/postgresql:18@"),
    ("db", "@sha256:899d3ed526b659d77935dde0e6bf2d69dbbf17d3d8c6486ca8cfd04bd3c18533", "@sha256:899d3ed526b6...8533"),
    ("db", "@sha256:899d3ed526b659d77935dde0e6bf2d69dbbf17d3d8c6486ca8cfd04bd3c18533", "@sha256:899d3ed526b6"),
    ("db", "@sha256:899d3ed526b659d77935dde0e6bf2d69dbbf17d3d8c6486ca8cfd04bd3c18533", "@sha256:..."),
    ("cnpg", "POSTGRES_VERSION:-18.7-system-trixie@", "POSTGRES_VERSION:-18@"),
    ("images", "\nquay.io/skopeo/stable:v1.25.1-immutable@sha256:", "\nquay.io/skopeo/stable:v1.25.1-immutable\n#"),
    ("images", "quay.io/skopeo/stable:v1.25.1-immutable@", "quay.io/skopeo/stable:v1.25@"),
    ("tsv", "quay.io/skopeo/stable:v1.25.1-immutable\tsha256:497c4983a5dd1bfb85d953edabb534f6d34ddee7db19871d45a3f8eff0173281\t2026-12-18T07:37:43Z\tmanifest-pin\n",
     "quay.io/skopeo/stable:v1.25.1-immutable\tsha256:497c4983a5dd1bfb85d953edabb534f6d34ddee7db19871d45a3f8eff0173281\t2026-12-18T07:37:43Z\tcrane digest\n"),
    ("tsv", "quay.io/skopeo/stable:v1.25.1-immutable\tsha256:497c", "quay.io/skopeo/stable:v1.25.1-immutable\tsha256:597c"),
    ("trivy", "image: quay.io/skopeo/stable:v1.25.1-immutable@sha256:497c", "image: quay.io/skopeo/stable:v1.25.1-immutable@sha256:597c"),
    ("trivy", "image: quay.io/skopeo/stable:v1.25.1-immutable@sha256:", "image: quay.io/skopeo/stable:v1.25.1-immutable#"),
)


def mutation_verify(scan_files=None):
    survivors = []
    base = load()
    sf = load_scan_files() if scan_files is None else scan_files
    for key, old, new in MUTATIONS:
        if old not in base[key]:
            survivors.append(f"mutation target not found in {F[key]}: {old!r}")
            continue
        t = dict(base)
        t[key] = base[key].replace(old, new)
        if not check(t, sf):
            survivors.append(f"mutation survived in {F[key]}: {old!r} -> {new!r}")
    return survivors


if __name__ == "__main__":
    sf = load_scan_files()
    found = check(load(), sf)
    if "--mutation-verify" in sys.argv:
        found += mutation_verify(sf)
    for line in found:
        print(line, file=sys.stderr)
    if not found:
        print(f"R461 ok ({len(MUTATIONS)} mutations rejected)" if "--mutation-verify" in sys.argv else "R461 ok")
    sys.exit(1 if found else 0)
