#!/usr/bin/env python3
"""Build deterministic CycloneDX 1.5 and SPDX 2.3 SBOMs + provenance evidence (narwhal#53).

Invoked by 08-generate-sbom.sh (bundle mode) or CI/release workflows (--from-repo mode).
Uses Python 3 stdlib only, performs zero network requests, and emits byte-deterministic
documents with no wall-clock timestamps or randomness.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from typing import Any

CDX_VERSION = "1.5"
SPDX_VERSION = "2.3"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LICENSE_MAP = pathlib.Path(__file__).with_name("component-licenses.tsv")
IMAGE_DIGESTS_TSV = pathlib.Path(__file__).with_name("image-digests.tsv")
BINARY_CHECKSUMS_TSV = pathlib.Path(__file__).with_name("binary-checksums.tsv")
DEFAULT_POLICY = REPO_ROOT / "configs" / "license-policy.json"

_POLICY_MOD = SourceFileLoader(
    "check_license_policy",
    str(pathlib.Path(__file__).with_name("check-license-policy.py")),
).load_module()
_VENDORED_CHARTS = SourceFileLoader(
    "vendored_charts",
    str(pathlib.Path(__file__).with_name("vendored_charts.py")),
).load_module()
_DEB_COPYRIGHT = SourceFileLoader(
    "deb_copyright",
    str(pathlib.Path(__file__).with_name("deb_copyright.py")),
).load_module()


class SbomInputError(Exception):
    """A required input is missing or unusable; the SBOM would otherwise under-report."""


def get_git_commit(source_dir: pathlib.Path) -> str:
    """Commit of the checkout the SBOM describes, or "unknown".

    D10 (narwhal#53): only the described source's own git state counts. The earlier
    fallback to the tooling repository's HEAD recorded a commit unrelated to the bundle
    as its provenance. Bundle mode therefore reports "unknown" unless --commit /
    SOURCE_COMMIT / GITHUB_SHA is given. Cost: a bundle built without an explicit commit
    carries an honest "unknown"; escape hatch: pass --commit <sha> to 08-generate-sbom.sh.
    """
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=source_dir if source_dir.is_dir() else source_dir.parent,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", res.stdout.strip()):
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_license_map(path: pathlib.Path = LICENSE_MAP) -> dict[str, tuple[str, str]]:
    """Image repository or helm/name@version -> (spdx, note), from the checked-in TSV."""
    out: dict[str, tuple[str, str]] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        repo, _upstream, spdx = parts[0].strip(), parts[1].strip(), parts[2].strip()
        note = parts[3].strip() if len(parts) > 3 else ""
        out[repo] = (spdx, note)
    return out


def load_image_digests_tsv(path: pathlib.Path = IMAGE_DIGESTS_TSV) -> dict[str, str]:
    """image_ref -> upstream index_digest (from scripts/airgap/lib/image-digests.tsv)."""
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1].strip().startswith("sha256:"):
            out[parts[0].strip()] = parts[1].strip()
    return out


def load_saved_digest_inventory(bundle: pathlib.Path) -> dict[str, str]:
    """Read <bundle>/images.digests.json if present (image -> saved sha256 digest)."""
    inv = bundle / "images.digests.json"
    if not inv.is_file() or inv.is_symlink():
        return {}
    try:
        doc = json.loads(inv.read_text(encoding="utf-8"))
        return {
            str(item["image"]): str(item["digest"])
            for item in doc.get("images", [])
            if isinstance(item, dict) and item.get("image") and item.get("digest")
        }
    except (OSError, json.JSONDecodeError, TypeError):
        return {}


def licenses_for(spdx: str) -> list[dict[str, Any]]:
    """CycloneDX licenses[] for one SPDX string."""
    if not spdx or spdx in ("NOASSERTION", "UNKNOWN"):
        return []
    if any(op in spdx for op in (" OR ", " AND ", " WITH ")):
        return [{"expression": spdx}]
    return [{"license": {"id": spdx}}]


def _split_image_ref(ref: str) -> tuple[str, str, str, str]:
    """Return (image_ref_without_digest, name, version, pinned_digest)."""
    image_ref, _, pinned_digest = ref.partition("@")
    tail = image_ref.rsplit("/", 1)[-1]
    if ":" in tail:
        name, _, version = image_ref.rpartition(":")
    else:
        name, version = image_ref, "latest"
    return image_ref, name, version, pinned_digest


def image_components(
    bundle: pathlib.Path,
    *,
    license_map_path: pathlib.Path = LICENSE_MAP,
    digests_tsv_path: pathlib.Path = IMAGE_DIGESTS_TSV,
) -> list[dict[str, Any]]:
    """One component per image ref in manifest.txt, digest from its OCI layout."""
    out: list[dict[str, Any]] = []
    license_map = load_license_map(license_map_path)
    upstream_digests = load_image_digests_tsv(digests_tsv_path)
    saved_digests = load_saved_digest_inventory(bundle)
    unmapped: list[str] = []
    # D-953-FLAT-INVENTORY: read_text() follows a link to a manifest outside the bundle.
    manifest = _require_regular(bundle / "manifest.txt", "manifest.txt")
    for line in manifest.read_text(encoding="utf-8").splitlines():
        ref = line.strip()
        if not ref or ref.startswith("#"):
            continue

        layout = bundle / "oci" / re.sub(r"[/:]", "_", ref)
        digest = None
        index = layout / "index.json"
        if index.is_file():
            try:
                manifests = json.loads(index.read_text(encoding="utf-8")).get("manifests") or []
                if manifests:
                    digest = manifests[0].get("digest")
            except (json.JSONDecodeError, OSError):
                digest = None
        if not digest and ref in saved_digests:
            digest = saved_digests[ref]

        image_ref, name, version, pinned_digest = _split_image_ref(ref)
        upstream_digest = upstream_digests.get(image_ref) or upstream_digests.get(ref)

        purl = f"pkg:oci/{name.rsplit('/', 1)[-1]}?repository_url={name}&tag={version}"
        effective_digest = pinned_digest or digest
        if effective_digest:
            purl += f"&digest={effective_digest}"

        comp: dict[str, Any] = {
            "bom-ref": purl,
            "type": "container",
            "name": name,
            "version": version,
            "purl": purl,
        }
        if digest:
            comp["hashes"] = [{"alg": "SHA-256", "content": digest.removeprefix("sha256:")}]
        else:
            comp["description"] = "digest unavailable: OCI layout missing or unreadable in bundle"

        props = comp.setdefault("properties", [])
        if digest:
            props.append({"name": "narwhal:saved_digest", "value": digest})
        if upstream_digest:
            props.append({"name": "narwhal:upstream_index_digest", "value": upstream_digest})

        spdx, note = license_map.get(name, ("", ""))
        entries = licenses_for(spdx)
        if entries:
            comp["licenses"] = entries
            if note:
                props.append({"name": "narwhal:license-note", "value": note})
        else:
            unmapped.append(name)
        out.append(comp)

    if unmapped:
        print(
            f"  WARN: {len(unmapped)} image(s) have no license mapping; add them to "
            f"{license_map_path.name}: {', '.join(sorted(set(unmapped))[:5])}",
            file=sys.stderr,
        )
    return out


def _bundle_dir(bundle: pathlib.Path, name: str) -> pathlib.Path | None:
    """Bundle subdirectory, None when absent. D-953-FLAT-INVENTORY: a symlinked or non-directory
    entry fails closed (is_dir() follows links, so a link would inventory content outside the bundle)."""
    d = bundle / name
    if d.is_symlink():
        raise SbomInputError(f"{name}/: is a symlink; the bundle directory must be a real directory")
    if not d.exists():
        return None
    if not d.is_dir():
        raise SbomInputError(f"{name}: exists but is not a directory")
    return d


def _require_regular(path: pathlib.Path, label: str) -> pathlib.Path:
    """D-953-FLAT-INVENTORY: is_symlink() first, because is_file() follows the link and hashes its target."""
    if path.is_symlink() or not path.is_file():
        raise SbomInputError(f"{label}: not a regular file (symlink, directory or special file)")
    return path


def chart_components(
    bundle: pathlib.Path,
    *,
    license_map_path: pathlib.Path = LICENSE_MAP,
) -> list[dict[str, Any]]:
    """Helm charts: <name>-<semver>.tgz, so split on the last dash before a digit."""
    out: list[dict[str, Any]] = []
    charts_dir = _bundle_dir(bundle, "charts")
    if charts_dir is None:
        return out
    license_map = load_license_map(license_map_path)
    for tgz in sorted(charts_dir.glob("*.tgz")):
        _require_regular(tgz, f"charts/{tgz.name}")
        stem = tgz.name[: -len(".tgz")]
        m = re.match(r"^(?P<name>.+)-(?P<version>v?\d[^-]*)$", stem)
        name = m.group("name") if m else stem
        version = m.group("version") if m else "unknown"
        purl = f"pkg:helm/{name}@{version}"
        component: dict[str, Any] = {
            "bom-ref": purl,
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "hashes": [{"alg": "SHA-256", "content": sha256_file(tgz)}],
        }
        spdx, note = license_map.get(f"helm/{name}@{version}", ("", ""))
        entries = licenses_for(spdx)
        if entries:
            component["licenses"] = entries
            if note:
                component["properties"] = [{"name": "narwhal:license-note", "value": note}]
        out.append(component)
    return out


def _read_copyright(path: pathlib.Path, label: str) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise SbomInputError(f"{label}: license evidence missing or empty: {path}")
    return path.read_text(encoding="utf-8", errors="replace")


def deb_components(bundle: pathlib.Path) -> list[dict[str, Any]]:
    """OS packages: <name>_<version>_<arch>.deb, licensed from apt/copyright/ (D8).

    07-save-apt-packages.sh stores each deb's own copyright file next to the debs.
    A missing map entry raises (fail closed: the bundle cannot be described); a copyright
    file that is not DEP-5 yields no license, so the gate rejects it unless a reviewed
    package@version exception exists. Nothing is approved in bulk.
    """
    out: list[dict[str, Any]] = []
    apt = _bundle_dir(bundle, "apt")
    if apt is None:
        return out
    debs = sorted(apt.glob("*.deb"))
    for deb in debs:
        _require_regular(deb, f"apt/{deb.name}")
    if debs:
        # D-953-FLAT-INVENTORY: a linked apt/copyright would read license evidence from outside the bundle.
        # The .copyright-link entries inside it are text files, not symlinks, and stay valid.
        if _bundle_dir(bundle, "apt/copyright") is None:
            raise SbomInputError(
                f"{apt}/copyright/ missing: the bundle predates deb license evidence; re-run 07-save-apt-packages.sh"
            )
    # D16 (narwhal#53): index every deb by (name, version); keying on the name alone resolved a
    # copyright-link to whichever version sorted first. Cost: a link with several candidate
    # versions and none matching the linking deb fails the build; escape hatch: bundle one version.
    names: dict[str, list[pathlib.Path]] = {}
    for deb in debs:
        names.setdefault(deb.name.split("_")[0], []).append(deb)
    for deb in debs:
        parts = deb.name[: -len(".deb")].split("_")
        if len(parts) >= 3:
            name, version, arch = parts[0], parts[1], parts[2]
        elif len(parts) == 2:
            name, version, arch = parts[0], parts[1], "unknown"
        else:
            name, version, arch = deb.stem, "unknown", "unknown"
        stem = deb.name[: -len(".deb")]
        cr_dir = apt / "copyright"
        link = cr_dir / f"{stem}.copyright-link"
        if link.is_file() and not link.is_symlink():
            target = link.read_text(encoding="utf-8").strip()
            candidates = names.get(target, [])
            same_version = [d for d in candidates if d.name.split("_")[1:2] == [version]]
            if len(same_version) == 1:
                target_deb = same_version[0]
            elif len(candidates) == 1:
                target_deb = candidates[0]
            elif not candidates:
                raise SbomInputError(f"{deb.name}: copyright doc dir links to package {target!r} which is not in the bundle")
            else:
                raise SbomInputError(
                    f"{deb.name}: copyright doc dir links to package {target!r}, which has several bundled versions and none "
                    f"matches {version}"
                )
            text_path = cr_dir / f"{target_deb.name[: -len('.deb')]}.copyright"
            source_note = f"copyright shared via symlink to package {target}"
        else:
            text_path = cr_dir / f"{stem}.copyright"
            source_note = "debian/copyright"
        text = _read_copyright(text_path, deb.name)
        purl = f"pkg:deb/ubuntu/{name}@{version}?arch={arch}"
        comp: dict[str, Any] = {
            "bom-ref": purl,
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "hashes": [{"alg": "SHA-256", "content": sha256_file(deb)}],
        }
        try:
            expr = _DEB_COPYRIGHT.parse_copyright(text)
        except _DEB_COPYRIGHT.NotMachineReadable as exc:
            comp["properties"] = [{"name": "narwhal:license-note", "value": f"no SPDX license derived: {exc}"}]
        else:
            comp["licenses"] = licenses_for(expr)
            comp["properties"] = [{"name": "narwhal:license-note", "value": f"derived from {source_note} (DEP-5)"}]
        out.append(comp)
    return out


def file_components(bundle: pathlib.Path, subdir: str, ctype: str) -> list[dict[str, Any]]:
    """Binaries and remote manifests carry no version in the name — hash is the identity."""
    out: list[dict[str, Any]] = []
    d = _bundle_dir(bundle, subdir)
    if d is None:
        return out
    for f in sorted(d.iterdir()):
        # D-953-FLAT-INVENTORY: bin/ and manifests/ are flat by contract (07-save-binaries.sh). An
        # entry the flat walk cannot hash (subdirectory, symlink, fifo, socket) used to be skipped
        # silently, so un-inventoried content passed the gate. Cost: a layout change must extend the
        # inventory deliberately; escape hatch: none, recursive inventory is a design change.
        # is_symlink() runs first because is_file() follows links and would hash the target.
        if f.is_symlink() or not f.is_file():
            raise SbomInputError(f"{subdir}/{f.name}: not a regular file (subdirectory, symlink or special file); {subdir}/ must be flat")
        digest = sha256_file(f)
        purl = f"pkg:generic/narwhal-airgap/{f.name}?subdir={subdir}&sha256={digest}"
        out.append({
            "bom-ref": purl,
            "type": ctype,
            "name": f.name,
            "version": "unversioned",
            "purl": purl,
            "description": f"bundled {subdir}; identified by content hash, not by a declared version",
            "hashes": [{"alg": "SHA-256", "content": digest}],
        })
    return out


def repo_components(repo_root: pathlib.Path, arch: str) -> list[dict[str, Any]]:
    """Build deterministic components from checked-in canonical repo inventories (offline CI/release mode)."""
    out: list[dict[str, Any]] = []
    license_map = load_license_map(repo_root / "scripts/airgap/lib/component-licenses.tsv")
    upstream_digests = load_image_digests_tsv(repo_root / "scripts/airgap/lib/image-digests.tsv")

    # D11 (narwhal#53): every canonical inventory must exist. Silently skipping a missing
    # one yielded an SBOM with zero charts/binaries that still passed. Cost: a partial
    # checkout cannot build the release SBOM; escape hatch: check out the full repository.
    for rel in (
        "scripts/airgap/images.txt",
        "scripts/airgap/lib/discover-charts.py",
        "scripts/airgap/lib/chart-upstream-sources.tsv",
        "scripts/airgap/lib/binary-checksums.tsv",
        "scripts/airgap/lib/component-licenses.tsv",
    ):
        if not (repo_root / rel).is_file():
            raise SbomInputError(f"canonical inventory missing: {repo_root / rel}")

    images_txt = repo_root / "scripts/airgap/images.txt"
    for line in sorted(
        {
            ln.strip()
            for ln in images_txt.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        }
    ):
        image_ref, name, version, pinned_digest = _split_image_ref(line)
        digest = pinned_digest or upstream_digests.get(image_ref, "")
        purl = f"pkg:oci/{name.rsplit('/', 1)[-1]}?repository_url={name}&tag={version}"
        if digest:
            purl += f"&digest={digest}"
        comp: dict[str, Any] = {
            "bom-ref": purl,
            "type": "container",
            "name": name,
            "version": version,
            "purl": purl,
        }
        if digest.startswith("sha256:"):
            comp["hashes"] = [{"alg": "SHA-256", "content": digest.removeprefix("sha256:")}]
            comp.setdefault("properties", []).append({"name": "narwhal:upstream_index_digest", "value": digest})
        spdx, note = license_map.get(name, ("", ""))
        entries = licenses_for(spdx)
        if entries:
            comp["licenses"] = entries
            if note:
                comp.setdefault("properties", []).append({"name": "narwhal:license-note", "value": note})
        out.append(comp)

    # Helm charts discovered from gitops + bootstrap scripts
    discover_script = repo_root / "scripts/airgap/lib/discover-charts.py"
    chart_sources = repo_root / "scripts/airgap/lib/chart-upstream-sources.tsv"
    res = subprocess.run(
        [sys.executable, str(discover_script), str(repo_root), str(chart_sources)],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise SbomInputError(f"chart discovery failed (rc={res.returncode}): {res.stderr.strip()[:300]}")
    seen_charts: set[tuple[str, str]] = set()
    for row in res.stdout.splitlines():
        if not row.strip():
            continue
        parts = row.split("|")
        if len(parts) < 4:
            continue
        source_type, source_url, cname, cver = parts[0], parts[1], parts[2], parts[3]
        expected_commit = parts[6] if len(parts) > 6 else ""
        if (cname, cver) in seen_charts:
            continue
        seen_charts.add((cname, cver))
        purl = f"pkg:helm/{cname}@{cver}"
        comp = {
            "bom-ref": purl,
            "type": "library",
            "name": cname,
            "version": cver,
            "purl": purl,
            "properties": [
                {"name": "narwhal:chart_source_type", "value": source_type},
                {"name": "narwhal:chart_source_url", "value": source_url},
            ],
        }
        if expected_commit:
            comp["properties"].append({"name": "narwhal:upstream_commit", "value": expected_commit})
        spdx, note = license_map.get(f"helm/{cname}@{cver}", ("", ""))
        entries = licenses_for(spdx)
        if entries:
            comp["licenses"] = entries
            if note:
                comp["properties"].append({"name": "narwhal:license-note", "value": note})
        out.append(comp)

    # D14: charts vendored into gitops/ (kubernetes-dashboard and its subcharts) are shipped
    # through Gitea but never appear as an ArgoCD helm-repo pin, so discovery cannot see them.
    try:
        vendored = _VENDORED_CHARTS.vendored_charts(repo_root)
    except ValueError as exc:
        raise SbomInputError(f"vendored chart discovery failed: {exc}") from exc
    for cname, cver in vendored:
        if (cname, cver) in seen_charts:
            continue
        seen_charts.add((cname, cver))
        purl = f"pkg:helm/{cname}@{cver}"
        comp = {
            "bom-ref": purl,
            "type": "library",
            "name": cname,
            "version": cver,
            "purl": purl,
            "properties": [{"name": "narwhal:chart_source_type", "value": "vendored"}],
        }
        spdx, note = license_map.get(f"helm/{cname}@{cver}", ("", ""))
        entries = licenses_for(spdx)
        if entries:
            comp["licenses"] = entries
            if note:
                comp["properties"].append({"name": "narwhal:license-note", "value": note})
        out.append(comp)

    # Binaries and remote manifests from binary-checksums.tsv
    bin_tsv = repo_root / "scripts/airgap/lib/binary-checksums.tsv"
    if bin_tsv.is_file():
        for line in bin_tsv.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            bname, barch, bver, bsha, burl = [p.strip() for p in parts[:5]]
            if barch not in ("-", arch):
                continue
            ctype = "file" if bname.endswith((".yaml", ".yml")) else "application"
            purl = f"pkg:generic/narwhal-airgap/{bname}@{bver}?arch={barch}&sha256={bsha}"
            out.append({
                "bom-ref": purl,
                "type": ctype,
                "name": bname,
                "version": bver,
                "purl": purl,
                "hashes": [{"alg": "SHA-256", "content": bsha}],
                "properties": [
                    {"name": "narwhal:upstream_url", "value": burl},
                ],
            })

    return out


def _component_sort_key(comp: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(comp.get("type", "")),
        str(comp.get("name", "")),
        str(comp.get("version", "")),
        str(comp.get("purl", "")),
    )


def _component_license_str(comp: dict[str, Any]) -> str:
    entries = comp.get("licenses") or []
    if not entries:
        return "NOASSERTION"
    parts: list[str] = []
    for entry in entries:
        val = entry.get("expression") or (entry.get("license") or {}).get("id") or (entry.get("license") or {}).get("name")
        if val:
            parts.append(str(val))
    if not parts:
        return "NOASSERTION"
    if len(parts) == 1:
        return parts[0]
    return " AND ".join(f"({p})" if " " in p else p for p in parts)


def _spdx_safe_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9.-]+", "-", raw).strip("-")
    return cleaned or "pkg"


def build_spdx_document(
    components: list[dict[str, Any]],
    bundle_name: str,
    commit_sha: str,
    workflow_run_id: str,
    policy_version: str,
) -> dict[str, Any]:
    """Build a deterministic SPDX 2.3 JSON document with no timestamps or randomness."""
    packages: list[dict[str, Any]] = []
    describes: list[str] = []
    relationships: list[dict[str, str]] = []
    license_refs: set[str] = set()

    for idx, comp in enumerate(components, start=1):
        spdx_id = f"SPDXRef-Pkg-{idx}-{_spdx_safe_id(comp['name'])}"
        lic_str = _component_license_str(comp)
        license_refs.update(re.findall(r"LicenseRef-[A-Za-z0-9.-]+", lic_str))
        checksums = []
        digest_str = None
        for h in comp.get("hashes", []):
            if h.get("alg") == "SHA-256" and h.get("content"):
                checksums.append({"algorithm": "SHA256", "checksumValue": h["content"]})
                digest_str = f"sha256:{h['content']}"
        purl = comp.get("purl", "")
        external_refs = []
        if purl:
            external_refs.append({
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            })

        comment_parts = [f"commit_sha={commit_sha}", f"policy_version={policy_version}"]
        if workflow_run_id:
            comment_parts.append(f"workflow_run_id={workflow_run_id}")
        if digest_str:
            comment_parts.append(f"artifact_digest={digest_str}")

        pkg: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": comp["name"],
            "versionInfo": comp["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": lic_str,
            "licenseDeclared": lic_str,
            "copyrightText": "NOASSERTION",
            "comment": "; ".join(comment_parts),
        }
        if checksums:
            pkg["checksums"] = checksums
        if external_refs:
            pkg["externalRefs"] = external_refs
        packages.append(pkg)
        describes.append(spdx_id)
        relationships.append({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": spdx_id,
        })

    # D17 (narwhal#53): SPDX 2.3 requires every LicenseRef-* used in an expression to be defined.
    # The text states only what is known (an unmapped DEP-5 name); it is deliberately not a
    # license text, and the policy keeps rejecting these ids. Sorted for determinism.
    extracted = [
        {
            "licenseId": ref,
            "name": ref,
            "extractedText": (
                "Unmapped license name taken verbatim from the package's DEP-5 copyright file "
                f"({ref.removeprefix('LicenseRef-deb-')}); no SPDX id was guessed; needs review."
            ),
        }
        for ref in sorted(license_refs)
    ]

    doc = {
        "spdxVersion": f"SPDX-{SPDX_VERSION}",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": bundle_name,
        "documentNamespace": f"https://dasomel.github.io/narwhal/spdx/{bundle_name}-{commit_sha}",
        "creationInfo": {
            "creators": [
                "Organization: dasomel/narwhal",
                "Tool: narwhal-build_sbom-1.0",
            ],
        },
        "documentDescribes": describes,
        "packages": packages,
        "relationships": relationships,
    }
    if extracted:
        doc["hasExtractedLicensingInfos"] = extracted
    return doc


def _write_json_deterministic(path: pathlib.Path, doc: dict[str, Any]) -> tuple[str, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(payload)
    digest = sha256_bytes(payload)
    return digest, len(payload)


def _write_sha256_sidecar(path: pathlib.Path, hex_digest: str) -> None:
    sidecar = path.with_name(path.name + ".sha256")
    sidecar.write_text(f"{hex_digest}  {path.name}\n", encoding="utf-8")


def build_evidence_document(
    *,
    source_mode: str,
    bundle_name: str,
    arch: str,
    commit_sha: str,
    workflow_run_id: str,
    policy: dict[str, Any],
    sbom_records: list[dict[str, Any]],
    components: list[dict[str, Any]],
) -> dict[str, Any]:
    artifacts: list[dict[str, Any]] = []
    for comp in components:
        kind, key = _POLICY_MOD._component_kind_and_key(comp)
        policy["evaluated_kinds"].add(kind)
        lic_str = _component_license_str(comp)
        status, _msg = _POLICY_MOD.evaluate_license(
            lic_str,
            artifact_kind=kind,
            artifact_name=key,
            policy=policy,
        )
        digest_hex = None
        for h in comp.get("hashes", []):
            if h.get("alg") == "SHA-256" and h.get("content"):
                digest_hex = f"sha256:{h['content']}"
                break
        upstream_digest = None
        for prop in comp.get("properties", []):
            if prop.get("name") == "narwhal:upstream_index_digest":
                upstream_digest = prop.get("value")
                break
        artifacts.append({
            "name": comp["name"],
            "version": comp["version"],
            "component_type": comp["type"],
            "purl": comp.get("purl", ""),
            "artifact_digest": digest_hex,
            "upstream_index_digest": upstream_digest,
            "license": lic_str,
            "license_status": status,
            "source_commit_sha": commit_sha,
            "workflow_run_id": workflow_run_id or None,
        })

    # D19: sorted, so the evidence stays deterministic; empty for a repo SBOM (no deb evaluated)
    unused_packages = [a for _k, a in _POLICY_MOD.unused_exceptions(policy, "bundle")]
    return {
        "$schema": "https://dasomel.github.io/narwhal/schemas/sbom-evidence-1.0.schema.json",
        "schema_version": "1.0",
        "source_mode": source_mode,
        "bundle_name": bundle_name,
        "bundle_arch": arch,
        "source_commit_sha": commit_sha,
        "provenance": {
            "builder": "scripts/airgap/lib/build_sbom.py",
            "source_commit_sha": commit_sha,
            "workflow_run_id": workflow_run_id or None,
            "policy_file": "configs/license-policy.json",
            "policy_version": policy["policy_version"],
            "policy_sha256": policy["sha256"],
            "unused_package_exceptions": unused_packages,
        },
        "sboms": sbom_records,
        "artifacts": artifacts,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate deterministic CycloneDX 1.5 and SPDX 2.3 SBOMs + evidence")
    source_group = ap.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--bundle", help="Path to assembled airgap bundle directory")
    source_group.add_argument("--from-repo", help="Path to repository root for repo-native release SBOM")
    ap.add_argument("--arch", required=True, help="Target architecture (e.g. amd64, arm64)")
    ap.add_argument("--output", required=True, help="Output path for CycloneDX 1.5 JSON")
    ap.add_argument("--spdx-output", help="Optional output path for SPDX 2.3 JSON")
    ap.add_argument("--evidence-output", help="Optional output path for sbom-evidence JSON")
    ap.add_argument("--policy", type=pathlib.Path, default=DEFAULT_POLICY, help="Path to configs/license-policy.json")
    ap.add_argument("--commit", help="Source commit SHA for correlation provenance")
    ap.add_argument("--workflow-run-id", help="CI workflow run ID for correlation provenance")
    ap.add_argument("--write-checksums", action="store_true", help="Write .sha256 sidecar files for generated SBOMs")
    args = ap.parse_args(argv)

    try:
        policy = _POLICY_MOD.load_policy(args.policy)
    except Exception as exc:
        print(f"ERROR: failed to load license policy: {exc}", file=sys.stderr)
        return 1

    try:
        if args.bundle:
            source_mode = "bundle"
            source_path = pathlib.Path(args.bundle)
            bundle_name = f"narwhal-airgap-bundle-{args.arch}"
            components = (
                image_components(source_path)
                + chart_components(source_path)
                + deb_components(source_path)
                + file_components(source_path, "bin", "application")
                + file_components(source_path, "manifests", "file")
            )
        else:
            source_mode = "repo"
            source_path = pathlib.Path(args.from_repo).resolve()
            bundle_name = f"narwhal-platform-{args.arch}"
            components = repo_components(source_path, args.arch)
    except SbomInputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    commit_sha = (
        args.commit
        or os.environ.get("SOURCE_COMMIT")
        or os.environ.get("GITHUB_SHA")
        or (get_git_commit(source_path) if source_mode == "repo" else "unknown")
    )
    if commit_sha == "unknown":
        print("  WARN: source commit unknown (pass --commit); recorded as 'unknown' in the SBOM and evidence", file=sys.stderr)
    workflow_run_id = (
        args.workflow_run_id
        or os.environ.get("WORKFLOW_RUN_ID")
        or os.environ.get("GITHUB_RUN_ID")
        or ""
    )

    components = sorted(components, key=_component_sort_key)

    for c in components:
        props = c.setdefault("properties", [])
        props.append({"name": "narwhal:commit_sha", "value": commit_sha})
        if workflow_run_id:
            props.append({"name": "narwhal:workflow_run_id", "value": workflow_run_id})
        props.sort(key=lambda p: (p.get("name", ""), p.get("value", "")))

    meta_props = [
        {"name": "narwhal:architecture", "value": args.arch},
        {"name": "narwhal:commit_sha", "value": commit_sha},
        {"name": "narwhal:policy_sha256", "value": policy["sha256"]},
        {"name": "narwhal:policy_version", "value": policy["policy_version"]},
    ]
    if workflow_run_id:
        meta_props.append({"name": "narwhal:workflow_run_id", "value": workflow_run_id})
    meta_props.sort(key=lambda p: (p.get("name", ""), p.get("value", "")))

    # No timestamp or random serialNumber: output must remain byte-deterministic.
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": CDX_VERSION,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": bundle_name,
                "description": (
                    "Offline installation bundle for the Narwhal Kubernetes IDP. "
                    "Bundle-level inventory: container images, Helm charts, binaries, remote "
                    "manifests and OS packages, each with the digest as bundled. This is NOT a "
                    "package-level SBOM of each image's filesystem — run syft against the OCI "
                    "layouts under oci/ for that."
                ),
            },
            "properties": meta_props,
        },
        "components": components,
    }

    cdx_out = pathlib.Path(args.output)
    cdx_sha, cdx_size = _write_json_deterministic(cdx_out, bom)
    write_sidecars = args.write_checksums or bool(args.evidence_output) or bool(args.spdx_output)
    if write_sidecars:
        _write_sha256_sidecar(cdx_out, cdx_sha)

    sbom_records: list[dict[str, Any]] = [
        {
            "format": "cyclonedx-1.5",
            "file": cdx_out.name,
            "sha256": f"sha256:{cdx_sha}",
            "size_bytes": cdx_size,
            "component_count": len(components),
        }
    ]

    if args.spdx_output:
        spdx_doc = build_spdx_document(
            components,
            bundle_name=bundle_name,
            commit_sha=commit_sha,
            workflow_run_id=workflow_run_id,
            policy_version=policy["policy_version"],
        )
        spdx_out = pathlib.Path(args.spdx_output)
        spdx_sha, spdx_size = _write_json_deterministic(spdx_out, spdx_doc)
        if write_sidecars:
            _write_sha256_sidecar(spdx_out, spdx_sha)
        sbom_records.append({
            "format": "spdx-2.3",
            "file": spdx_out.name,
            "sha256": f"sha256:{spdx_sha}",
            "size_bytes": spdx_size,
            "component_count": len(components),
        })

    if args.evidence_output:
        evidence = build_evidence_document(
            source_mode=source_mode,
            bundle_name=bundle_name,
            arch=args.arch,
            commit_sha=commit_sha,
            workflow_run_id=workflow_run_id,
            policy=policy,
            sbom_records=sbom_records,
            components=components,
        )
        ev_out = pathlib.Path(args.evidence_output)
        ev_sha, _ = _write_json_deterministic(ev_out, evidence)
        _write_sha256_sidecar(ev_out, ev_sha)

    kinds: dict[str, int] = {}
    for c in components:
        kinds[c["type"]] = kinds.get(c["type"], 0) + 1
    print("  components: " + ", ".join(f"{v} {k}" for k, v in sorted(kinds.items())))
    licensed = sum(1 for c in components if c.get("licenses"))
    print(f"  licenses: {licensed}/{len(components)} components carry an SPDX license")
    copyleft = sorted(
        {
            lic.get("expression") or lic.get("license", {}).get("id", "")
            for c in components
            for lic in c.get("licenses", [])
            if _POLICY_MOD.is_copyleft(lic.get("expression") or lic.get("license", {}).get("id", ""), policy)
        }
    )
    if copyleft:
        print("  non-permissive terms present: " + ", ".join(copyleft))
    missing = sum(1 for c in components if "hashes" not in c and c["type"] == "container")
    if missing:
        print(f"  WARN: {missing} container component(s) have no digest", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
