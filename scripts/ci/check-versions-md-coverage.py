#!/usr/bin/env python3
"""R497: VERSIONS.md states every version the repo pins (D-VERSIONS-MD-COVERAGE).

Static; reads only files in the repo. Each distinct pin below must appear in VERSIONS.md as a whole version
token (leading 'v' and any '-suffix' of the pinned tag are ignored: 3.21.0-ubuntu -> 3.21.0, 3.7.3-0 -> 3.7.3,
18.7-system-trixie -> 18.7), or be listed with a reason in scripts/ci/versions-md-coverage-allowlist.tsv.

Pin sources:
  images   scripts/airgap/images.txt (every image tag)
  argo     gitops/charts/narwhal-apps/templates/*.yaml targetRevision (HEAD is not a version)
  vendored gitops/charts/<name>/Chart.yaml version of the vendored (non narwhal-*) charts
  binary   scripts/airgap/lib/binary-checksums.tsv (version column)
  kubeadm  scripts/airgap/lib/kubeadm-images.tsv rows of the default Kubernetes minor (versions/kubernetes.yaml)
  manifest versions/*.yaml top-level version: and per-minor patch:
  script   <NAME>_VERSION="${NAME:-x.y.z}" defaults in scripts/cluster/*.sh and scripts/common/*.sh

A version counts as stated when ONE line of VERSIONS.md (a table row or a prose line) holds both the version token
and a name hint of the pin (image repo path words, template/file stem, script variable words; K8S -> kubernetes), so
a bare "1.28" in the compatibility matrix does not cover busybox:1.28. Allow-list rules: reason required, no duplicate,
no stale entry (must still match a pin) and no redundant entry (must not already be covered by VERSIONS.md).
R497 is wired into regression-check-kakao.sh with --mutation-verify. Run from the repo root."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOW = "scripts/ci/versions-md-coverage-allowlist.tsv"
SOURCES = ("images", "argo", "vendored", "binary", "kubeadm", "manifest", "script")
DOTTED = re.compile(r"\d+\.\d+")
SCRIPT_DEFAULT = re.compile(r'^\s*(?:export\s+)?([A-Z0-9_]*VERSION[A-Z0-9_]*)="\$\{\1:-([^}"]*)\}"', re.M)
TARGET_REV = re.compile(r'^\s*targetRevision:\s*"?([^"\s#]+)"?', re.M)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def core(version):
    """3.21.0-ubuntu -> 3.21.0; v1.39.6-1794-dee -> 1.39.6; 18.7-system-trixie@sha256:.. -> 18.7."""
    return re.split(r"[-@]", version.lstrip("v"), 1)[0]


GENERIC = {"library", "stable", "docker", "kube", "operator", "controller", "generic", "install", "server", "version",
           "chart", "patch", "default", "latest", "ghcr", "quay", "gcr", "registry", "mirror"}
ALIAS = {"k8s": ["kubernetes", "kubeadm", "kubelet"], "cnpg": ["cloudnative-pg"], "nextjs": ["next.js"]}


def hints(key):
    """Lowercase name hints of a pin key: whole path segments plus their dash/underscore words (3+ chars)."""
    key = key.lower()
    if "/" in key and "." in key.split("/", 1)[0]:
        key = key.split("/", 1)[1]  # drop the registry host
    out = set()
    for seg in re.split(r"[/:=]", key):
        seg = re.sub(r"^\d+-|\.(yaml|yml|sh|tsv)$|_(chart_)?version$", "", seg).split(".")[0]
        if not seg:
            continue
        out.add(seg)
        out.add(seg.replace("_", "-"))
        for w in re.split(r"[-_]", seg):
            if len(w) >= 3 and w not in GENERIC and not w.isdigit():
                out.add(w)
            out.update(ALIAS.get(w, []))
    return {h for h in out if len(h) >= 2 and h not in GENERIC and not re.fullmatch(r"v?[\d.]+", h)}


def collect():
    """[(source, key, version_core)] of every version-bearing pin; key identifies it in the allow-list."""
    pins = []
    for ln in read("scripts/airgap/images.txt").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            ref = ln.split("@", 1)[0]
            pins.append(("images", ref, core(ref.rsplit(":", 1)[1])))
    for f in sorted((ROOT / "gitops/charts/narwhal-apps/templates").glob("*.yaml")):
        for rev in TARGET_REV.findall(f.read_text(encoding="utf-8")):
            if rev != "HEAD":
                pins.append(("argo", f"{f.name}:{rev}", core(rev)))
    for f in sorted((ROOT / "gitops/charts").glob("*/Chart.yaml")):
        if not f.parent.name.startswith("narwhal-"):
            ver = re.search(r"^version:\s*\"?([^\s\"#]+)", f.read_text(encoding="utf-8"), re.M).group(1)
            pins.append(("vendored", f"{f.parent.name}:{ver}", core(ver)))
    for ln in read("scripts/airgap/lib/binary-checksums.tsv").splitlines():
        if ln and not ln.startswith("#"):
            name, _arch, ver = ln.split("\t")[:3]
            pins.append(("binary", f"{name}:{ver}", core(ver)))
    kube = read("versions/kubernetes.yaml")
    default = re.search(r"^version:\s*(\S+)", kube, re.M).group(1)
    minor = ".".join(default.split(".")[:2])
    for ln in read("scripts/airgap/lib/kubeadm-images.tsv").splitlines():
        if ln and not ln.startswith("#") and ln.split("\t")[0] == minor:
            ref = ln.split("\t")[1]
            pins.append(("kubeadm", ref, core(ref.rsplit(":", 1)[1])))
    for f in sorted((ROOT / "versions").glob("*.yaml")):
        text = f.read_text(encoding="utf-8")
        for ver in re.findall(r"^version:\s*\"?([^\s\"#]+)", text, re.M):
            pins.append(("manifest", f"{f.name}:{ver}", core(ver)))
        for ver in re.findall(r"^\s+patch:\s*\"?([^\s\"#]+)", text, re.M):
            pins.append(("manifest", f"{f.name}:{ver}", core(ver)))
    for d in ("scripts/cluster", "scripts/common"):
        for f in sorted((ROOT / d).glob("*.sh")):
            for name, val in SCRIPT_DEFAULT.findall(f.read_text(encoding="utf-8")):
                if DOTTED.search(val):
                    pins.append(("script", f"{f.name}:{name}={core(val)}", core(val)))
    return list(dict.fromkeys(pins))


def covered(text, version, key):
    """True when one line holds the whole version token and a name hint of the pin."""
    if "." not in version:
        return False  # a bare major ("registry:2") cannot be located in prose: it must be allow-listed
    tok = re.compile(rf"(?<![\w.])v?{re.escape(version)}(?![\w]|\.\d)")
    hs = hints(key)
    return any(tok.search(ln) and any(h in ln.lower() for h in hs) for ln in text.splitlines())


def parse_allow(text):
    entries, errs = {}, []
    for n, ln in enumerate(text.splitlines(), 1):
        if not ln.strip() or ln.startswith("#"):
            continue
        cols = ln.split("\t")
        if len(cols) != 3 or cols[0] not in SOURCES or not cols[1].strip() or len(cols[2].strip()) < 20:
            errs.append(f"{ALLOW}:{n}: want '<source>\\t<key>\\t<reason of 20+ chars>' with source in {SOURCES}")
            continue
        if (cols[0], cols[1]) in entries:
            errs.append(f"{ALLOW}:{n}: duplicate entry {cols[0]} {cols[1]}")
        entries[(cols[0], cols[1])] = cols[2]
    return entries, errs


def check(pins, versions_md, allow_text, reg_text):
    allow, errs = parse_allow(allow_text)
    keys = {(s, k) for s, k, _ in pins}
    for s, k, v in pins:
        ok = covered(versions_md, v, k)
        if not ok and (s, k) not in allow:
            errs.append(f"VERSIONS.md does not state {v} ({s}: {k}); add it to the owning row or allow-list it with a reason")
        if ok and (s, k) in allow:
            errs.append(f"allow-list entry {s} {k} is redundant: VERSIONS.md already states {v}")
    for s, k in allow:
        if (s, k) not in keys:
            errs.append(f"allow-list entry {s} {k} matches no pin (stale)")
    if "check R497 " not in reg_text or "check-versions-md-coverage.py --mutation-verify" not in reg_text:
        errs.append("regression-check-kakao.sh must wire R497 with check-versions-md-coverage.py --mutation-verify")
    return errs


def mutation_verify(pins, versions_md, allow_text, reg_text):
    allow, _ = parse_allow(allow_text)
    free = next(p for p in pins if (p[0], p[1]) not in allow and p[0] == "images" and covered(versions_md, p[2], p[1]))
    gone = re.sub(rf"(?<![\w.])v?{re.escape(free[2])}(?![\w]|\.\d)", "0.0.0-gone", versions_md)
    allow_one = next(iter(allow)) if allow else None
    cases = [
        ("a pinned version dropped from VERSIONS.md", gone, allow_text, reg_text, "does not state"),
        ("allow-list entry without a reason", versions_md, allow_text + "images\tdocker.io/x/y:9.9\tshort\n", reg_text,
         "want '<source>"),
        ("stale allow-list entry", versions_md, allow_text + "images\tdocker.io/x/y:9.9\tstale entry that matches no pin at all\n",
         reg_text, "stale"),
        ("redundant allow-list entry", versions_md,
         allow_text + f"{free[0]}\t{free[1]}\tlisted although VERSIONS.md already states it\n", reg_text, "redundant"),
        ("R497 wiring dropped", versions_md, allow_text, reg_text.replace("check-versions-md-coverage.py --mutation-verify", ""),
         "must wire R497"),
    ]
    if allow_one:
        cases.append(("allow-listed pin now unpinned", versions_md, allow_text.replace(allow_one[1], "docker.io/gone/gone:0.0"),
                      reg_text, "stale"))
    bad = []
    for name, md, al, reg, want in cases:
        errs = check(pins, md, al, reg)
        if not any(want in e for e in errs):
            bad.append(f"mutation not caught: {name} (wanted '{want}', got {errs[:2]})")
    return bad


def main():
    pins = collect()
    versions_md = read("VERSIONS.md")
    allow_text = read(ALLOW)
    reg_text = read("scripts/test/regression-check-kakao.sh")
    errs = check(pins, versions_md, allow_text, reg_text)
    if "--mutation-verify" in sys.argv:
        errs += mutation_verify(pins, versions_md, allow_text, reg_text)
    if errs:
        print("FAIL: R497 VERSIONS.md coverage")
        for e in errs:
            print(f"  - {e}")
        return 1
    print(f"PASS: R497 VERSIONS.md states all {len(pins)} pinned versions ({len(parse_allow(allow_text)[0])} allow-listed with a reason)"
          + (", mutations caught" if "--mutation-verify" in sys.argv else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
