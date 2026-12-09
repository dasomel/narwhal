#!/usr/bin/env python3
"""Fail-closed offline verifier for SBOMs, checksums, provenance evidence, and policy compliance (narwhal#53).

Validates:
1. CycloneDX 1.5 SBOM and SPDX 2.3 SBOM are regular files (never symlinks), valid JSON,
   timestamp-free, and match their .sha256 sidecar checksums and sbom-evidence.json records.
2. sbom-evidence.json conforms to schemas/sbom-evidence-1.0.schema.json and links
   source_commit_sha, policy_sha256, SBOM checksums, and artifact digests.
3. Every artifact in the bundle (--bundle) or canonical repo inventory (--repo-root)
   is present in both SBOMs with matching SHA-256 digest where applicable.
4. Every SBOM component complies with configs/license-policy.json (forbidden licenses,
   compound SPDX expressions, and unapproved UNKNOWN/NOASSERTION licenses fail closed).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from typing import Any

REPOSITORY_ROOT = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_POLICY = REPOSITORY_ROOT / "configs" / "license-policy.json"
DEFAULT_SCHEMA = REPOSITORY_ROOT / "schemas" / "sbom-evidence-1.0.schema.json"

_POLICY_MOD = SourceFileLoader(
    "check_license_policy",
    str(pathlib.Path(__file__).with_name("check-license-policy.py")),
).load_module()
_SCHEMA_MOD = SourceFileLoader(
    "mini_jsonschema",
    str(pathlib.Path(__file__).with_name("mini_jsonschema.py")),
).load_module()
_VENDORED_MOD = SourceFileLoader(
    "vendored_charts",
    str(pathlib.Path(__file__).with_name("vendored_charts.py")),
).load_module()


def _read_regular_bytes(path: pathlib.Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} missing or not a regular file: {path}")
    return path.read_bytes()


def _parse_json(raw: bytes, label: str) -> dict[str, Any]:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{label} root must be a JSON object")
    return doc


def _verify_sidecar(path: pathlib.Path, actual_hex: str, label: str) -> str | None:
    sidecar = path.with_name(path.name + ".sha256")
    if sidecar.is_symlink() or not sidecar.is_file():
        return f"{label} checksum sidecar missing: {sidecar}"
    text = sidecar.read_text(encoding="utf-8").strip()
    parts = text.split()
    if not parts or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
        return f"{label} checksum sidecar malformed: {sidecar}"
    if parts[0] != actual_hex:
        return f"{label} checksum mismatch: expected {parts[0]}, got {actual_hex}"
    return None


def _validate_evidence_schema(doc: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    # D25 (narwhal#953): the stdlib validator is the only path, so the result does not depend on
    # whether jsonschema is installed (the fallback used to check top-level keys only).
    try:
        return [f"Evidence schema violation at {e}" for e in _SCHEMA_MOD.validate(doc, schema)]
    except _SCHEMA_MOD.SchemaError as exc:
        return [f"Evidence schema is unusable: {exc}"]


def _extract_cdx_digest(comp: dict[str, Any]) -> str | None:
    for h in comp.get("hashes", []):
        if h.get("alg") == "SHA-256" and isinstance(h.get("content"), str):
            return "sha256:" + h["content"]
    return None


def _extract_spdx_digest(pkg: dict[str, Any]) -> str | None:
    for c in pkg.get("checksums", []):
        if c.get("algorithm") == "SHA256" and isinstance(c.get("checksumValue"), str):
            return "sha256:" + c["checksumValue"]
    return None


def _split_image_ref(ref: str) -> tuple[str, str, str, str]:
    image_ref, _, pinned = ref.partition("@")
    tail = image_ref.rsplit("/", 1)[-1]
    if ":" in tail:
        name, _, ver = image_ref.rpartition(":")
    else:
        name, ver = image_ref, "latest"
    return image_ref, name, ver, pinned


def _inventory_lines(path: pathlib.Path) -> list[str]:
    return [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _verify_bundle_inventory(bundle_dir: pathlib.Path, cdx_comps: list[dict[str, Any]]) -> list[str]:
    """Every bundled artifact is in the SBOM with the digest recomputed from disk (D12).

    D12 (narwhal#53): the digest of each chart/bin/manifest/deb is recomputed here rather
    than trusted from the SBOM, and a missing images.digests.json or a missing/empty
    per-image digest fails closed instead of skipping the comparison. Cost: an old bundle
    without the digest inventory must be re-saved with 02-save-images.sh.
    """
    errors: list[str] = []
    manifest_txt = bundle_dir / "manifest.txt"
    # D-953-FLAT-INVENTORY: is_symlink() first; is_file() follows a link to a manifest outside the bundle.
    if manifest_txt.is_symlink() or not manifest_txt.is_file():
        return [f"Bundle manifest.txt missing or not a regular file: {manifest_txt}"]

    inv_digests: dict[str, str] = {}
    inv_path = bundle_dir / "images.digests.json"
    if inv_path.is_symlink() or not inv_path.is_file():
        errors.append(f"Bundle images.digests.json missing: {inv_path}")
    else:
        try:
            inv_doc = json.loads(inv_path.read_text(encoding="utf-8"))
            inv_digests = {
                str(item["image"]): str(item["digest"])
                for item in inv_doc.get("images", [])
                if isinstance(item, dict) and item.get("image") and item.get("digest")
            }
        except (OSError, json.JSONDecodeError, AttributeError) as exc:
            errors.append(f"Cannot read images.digests.json: {exc}")

    cdx_containers = {
        (c.get("name"), c.get("version")): _extract_cdx_digest(c)
        for c in cdx_comps
        if c.get("type") == "container"
    }
    for ref in _inventory_lines(manifest_txt):
        ref = ref.strip()
        _, name, ver, _pinned = _split_image_ref(ref)
        if (name, ver) not in cdx_containers:
            errors.append(f"Bundle image {ref} missing from CycloneDX SBOM")
            continue
        sbom_digest = cdx_containers[(name, ver)]
        if ref not in inv_digests:
            errors.append(f"Bundle image {ref} has no digest in images.digests.json")
        elif sbom_digest != inv_digests[ref]:
            errors.append(
                f"SBOM digest mismatch for {ref}: SBOM has {sbom_digest}, "
                f"images.digests.json has {inv_digests[ref]}"
            )

    # D23: a repeated (type, name, version) key would let the later component's digest overwrite
    # the earlier one, so the earlier digest is never compared with the file. Reject duplicates.
    seen_keys: set[tuple[Any, Any, Any]] = set()
    for c in cdx_comps:
        k = (c.get("type"), c.get("name"), c.get("version"))
        if k in seen_keys:
            errors.append(f"SBOM lists component {k[1]}@{k[2]} ({k[0]}) more than once")
        seen_keys.add(k)
    cdx_by_nv = {(c.get("type"), c.get("name"), c.get("version")): _extract_cdx_digest(c) for c in cdx_comps}
    # D23 (narwhal#953): what is actually on disk, by SBOM purl family, for the SBOM -> disk check below.
    on_disk: dict[str, set[tuple[str, str, str]]] = {"pkg:helm/": set(), "pkg:deb/": set(), "pkg:generic/": set()}

    def expect(key: tuple[str, str, str], path: pathlib.Path, label: str, family: str) -> None:
        on_disk[family].add(key)
        if key not in cdx_by_nv:
            errors.append(f"Bundle {label} missing from SBOM")
        elif cdx_by_nv[key] != _sha256_file(path):
            errors.append(f"SBOM sha256 for bundle {label} does not match the file on disk")

    # D-953-FLAT-INVENTORY: mirror build_sbom._bundle_dir/_require_regular. is_dir() and is_file()
    # follow symlinks, so a linked directory or file would be accepted as its target.
    def bundle_subdir(name: str) -> pathlib.Path | None:
        d = bundle_dir / name
        if d.is_symlink():
            errors.append(f"Bundle {name}/ is a symlink; the bundle directory must be a real directory")
            return None
        if not d.exists():
            return None
        if not d.is_dir():
            errors.append(f"Bundle {name} exists but is not a directory")
            return None
        return d

    def regular(path: pathlib.Path, label: str) -> bool:
        if path.is_symlink() or not path.is_file():
            errors.append(f"Bundle {label} is not a regular file (symlink, directory or special file)")
            return False
        return True

    charts_dir = bundle_subdir("charts")
    if charts_dir is not None:
        for tgz in sorted(charts_dir.glob("*.tgz")):
            if not regular(tgz, f"charts/{tgz.name}"):
                continue
            stem = tgz.name[: -len(".tgz")]
            m = re.match(r"^(?P<name>.+)-(?P<version>v?\d[^-]*)$", stem)
            expect(("library", m.group("name") if m else stem, m.group("version") if m else "unknown"), tgz, f"chart {tgz.name}", "pkg:helm/")
    apt_dir = bundle_subdir("apt")
    if apt_dir is not None:
        # The verifier does not re-read license evidence: the builder's license results are recorded in the
        # SBOM and sbom-evidence.json pins that SBOM's checksum; the copyright text itself is not hashed
        # (follow-up candidate). The builder rejects a linked apt/copyright only when debs exist; the
        # verifier always checks, so a bundle without debs is rejected here too.
        bundle_subdir("apt/copyright")
        for deb in sorted(apt_dir.glob("*.deb")):
            if not regular(deb, f"apt/{deb.name}"):
                continue
            parts = deb.name[: -len(".deb")].split("_")
            if len(parts) >= 3:
                name, version = parts[0], parts[1]
            elif len(parts) == 2:
                name, version = parts[0], parts[1]
            else:
                name, version = deb.stem, "unknown"
            expect(("library", name, version), deb, f"apt/{deb.name}", "pkg:deb/")
    for subdir, ctype in (("bin", "application"), ("manifests", "file")):
        d = bundle_subdir(subdir)
        if d is not None:
            for f in sorted(d.iterdir()):
                # D-953-FLAT-INVENTORY: mirror build_sbom.file_components. A subdirectory, symlink or
                # special file is content this flat walk cannot inventory, so it fails closed.
                if f.is_symlink() or not f.is_file():
                    errors.append(f"Bundle {subdir}/{f.name} is not a regular file (subdirectory, symlink or special file); {subdir}/ must be flat")
                    continue
                expect((ctype, f.name, "unversioned"), f, f"{subdir}/{f.name}", "pkg:generic/")

    # D23: the reverse direction. Walking the disk only proves every file is listed; an SBOM that
    # lists a chart/deb/binary/manifest/image the bundle does not hold (a deleted or never-bundled
    # artifact) passed. Every SBOM component must map to a file or a manifest.txt line. A purl
    # family a bundle SBOM never emits fails too, so nothing is skipped silently.
    listed_images = {
        _split_image_ref(ln.strip())[1:3] for ln in _inventory_lines(manifest_txt)
    }
    for comp in cdx_comps:
        key = (comp.get("type"), comp.get("name"), comp.get("version"))
        purl = str(comp.get("purl", ""))
        ref = f"{comp.get('name')}@{comp.get('version')}"
        if purl.startswith("pkg:oci/"):
            if key[1:] not in listed_images:
                errors.append(f"SBOM image {ref} is not in the bundle manifest.txt")
        elif any(purl.startswith(fam) for fam in on_disk):
            fam = next(f for f in on_disk if purl.startswith(f))
            if key not in on_disk[fam]:
                errors.append(f"SBOM component {ref} ({purl.split('?')[0]}) has no matching file in the bundle")
        else:
            errors.append(f"SBOM component {ref} has purl {purl!r}, which a bundle SBOM never lists")
    return errors


def _verify_repo_inventory(repo_root: pathlib.Path, cdx_comps: list[dict[str, Any]], arch: str) -> list[str]:
    """Images, Helm charts and binaries named by the checked-in inventories are all in the SBOM (D11).

    D11 (narwhal#53): completeness used to cover images.txt only, so a release SBOM with
    zero charts or binaries passed. Charts come from discover-charts.py (the same pin
    discovery 03 uses) and binaries from binary-checksums.tsv, each compared with the
    SBOM's component and, where the inventory carries one, its digest. A missing inventory
    file is an error, never an empty expectation.
    """
    errors: list[str] = []
    lib = repo_root / "scripts/airgap/lib"
    images_txt = repo_root / "scripts/airgap/images.txt"
    discover = lib / "discover-charts.py"
    chart_sources = lib / "chart-upstream-sources.tsv"
    bin_tsv = lib / "binary-checksums.tsv"
    digests_tsv = lib / "image-digests.tsv"
    for path in (images_txt, discover, chart_sources, bin_tsv):
        if not path.is_file():
            errors.append(f"Repo inventory missing: {path}")
    if errors:
        return errors

    upstream: dict[str, str] = {}
    if digests_tsv.is_file():
        for ln in _inventory_lines(digests_tsv):
            cols = ln.split("\t")
            if len(cols) >= 2 and cols[1].strip().startswith("sha256:"):
                upstream[cols[0].strip()] = cols[1].strip()

    cdx_containers = {
        (c.get("name"), c.get("version")): _extract_cdx_digest(c) for c in cdx_comps if c.get("type") == "container"
    }
    for ref in _inventory_lines(images_txt):
        ref = ref.strip()
        image_ref, name, ver, pinned = _split_image_ref(ref)
        if (name, ver) not in cdx_containers:
            errors.append(f"Repo image {ref} missing from release SBOM")
            continue
        expected = pinned or upstream.get(image_ref, "")
        if expected.startswith("sha256:") and cdx_containers[(name, ver)] != expected:
            errors.append(f"Repo image {ref}: SBOM digest {cdx_containers[(name, ver)]} != inventory {expected}")

    res = subprocess.run(
        [sys.executable, str(discover), str(repo_root), str(chart_sources)], capture_output=True, text=True
    )
    if res.returncode != 0:
        errors.append(f"chart discovery failed (rc={res.returncode}): {res.stderr.strip()[:300]}")
    else:
        sbom_charts = {(c.get("name"), c.get("version")) for c in cdx_comps if str(c.get("purl", "")).startswith("pkg:helm/")}
        discovered = 0
        for row in res.stdout.splitlines():
            cols = row.split("|")
            if len(cols) < 4:
                continue
            discovered += 1
            if (cols[2], cols[3]) not in sbom_charts:
                errors.append(f"Repo chart {cols[2]}@{cols[3]} missing from release SBOM")
        if discovered == 0:
            errors.append("chart discovery returned no charts; refusing to treat an empty chart inventory as complete")
        # D21: vendored gitops/ charts are not ArgoCD pins, so discover-charts.py never lists them.
        try:
            for vname, vver in _VENDORED_MOD.vendored_charts(repo_root):
                if (vname, vver) not in sbom_charts:
                    errors.append(f"Repo vendored chart {vname}@{vver} missing from release SBOM")
        except ValueError as exc:
            errors.append(f"vendored chart discovery failed: {exc}")

    cdx_by_nv = {(c.get("type"), c.get("name"), c.get("version")): _extract_cdx_digest(c) for c in cdx_comps}
    rows = 0
    for ln in _inventory_lines(bin_tsv):
        cols = [c.strip() for c in ln.split("\t")]
        if len(cols) < 5 or cols[1] not in ("-", arch):
            continue
        rows += 1
        bname, _barch, bver, bsha = cols[0], cols[1], cols[2], cols[3]
        ctype = "file" if bname.endswith((".yaml", ".yml")) else "application"
        got = cdx_by_nv.get((ctype, bname, bver), "absent")
        if got == "absent":
            errors.append(f"Repo binary {bname}@{bver} missing from release SBOM")
        elif got != f"sha256:{bsha}":
            errors.append(f"Repo binary {bname}@{bver}: SBOM digest {got} != binary-checksums.tsv sha256:{bsha}")
    if rows == 0:
        errors.append(f"no binary rows for arch {arch!r} in {bin_tsv.name}; refusing to treat an empty binary inventory as complete")
    return errors


def verify_sbom_evidence(
    *,
    sbom_cdx_path: pathlib.Path,
    sbom_spdx_path: pathlib.Path,
    evidence_path: pathlib.Path,
    policy_path: pathlib.Path = DEFAULT_POLICY,
    schema_path: pathlib.Path = DEFAULT_SCHEMA,
    bundle_dir: pathlib.Path | None = None,
    repo_root: pathlib.Path | None = None,
) -> list[str]:
    errors: list[str] = []

    try:
        policy = _POLICY_MOD.load_policy(policy_path)
    except Exception as exc:
        return [f"license policy invalid: {exc}"]

    try:
        schema_doc = _parse_json(_read_regular_bytes(schema_path, "evidence schema"), "evidence schema")
    except ValueError as exc:
        return [str(exc)]

    loaded: dict[str, tuple[bytes, dict[str, Any], str]] = {}
    for label, path in (
        ("CycloneDX SBOM", sbom_cdx_path),
        ("SPDX SBOM", sbom_spdx_path),
        ("SBOM evidence", evidence_path),
    ):
        try:
            raw = _read_regular_bytes(path, label)
            doc = _parse_json(raw, label)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        actual_hex = hashlib.sha256(raw).hexdigest()
        sidecar_err = _verify_sidecar(path, actual_hex, label)
        if sidecar_err:
            errors.append(sidecar_err)
        loaded[label] = (raw, doc, actual_hex)

    if len(loaded) != 3:
        return errors

    _, cdx_doc, cdx_hex = loaded["CycloneDX SBOM"]
    _, spdx_doc, spdx_hex = loaded["SPDX SBOM"]
    _, ev_doc, _ = loaded["SBOM evidence"]

    # 1. Structure & determinism (no timestamps)
    if cdx_doc.get("bomFormat") != "CycloneDX" or cdx_doc.get("specVersion") != "1.5":
        errors.append(
            f"CycloneDX SBOM must declare bomFormat=CycloneDX specVersion=1.5, "
            f"got {cdx_doc.get('bomFormat')!r}/{cdx_doc.get('specVersion')!r}"
        )
    cdx_meta = cdx_doc.get("metadata") or {}
    if "timestamp" in cdx_meta:
        errors.append("CycloneDX SBOM metadata must not contain a wall-clock timestamp")
    if "serialNumber" in cdx_doc:
        errors.append("CycloneDX SBOM must not contain non-deterministic serialNumber")

    if spdx_doc.get("spdxVersion") != "SPDX-2.3":
        errors.append(f"SPDX SBOM must declare spdxVersion=SPDX-2.3, got {spdx_doc.get('spdxVersion')!r}")
    creation_info = spdx_doc.get("creationInfo") or {}
    if "created" in creation_info:
        errors.append("SPDX SBOM creationInfo must not contain a wall-clock created timestamp")

    # 2. Evidence schema & provenance linkage
    errors.extend(_validate_evidence_schema(ev_doc, schema_doc))
    prov = ev_doc.get("provenance") or {}
    if prov.get("policy_sha256") != policy["sha256"]:
        errors.append(
            f"Evidence policy_sha256 mismatch: expected {policy['sha256']}, got {prov.get('policy_sha256')!r}"
        )
    if prov.get("policy_version") != policy["policy_version"]:
        errors.append(
            f"Evidence policy_version mismatch: expected {policy['policy_version']!r}, got {prov.get('policy_version')!r}"
        )

    ev_commit = ev_doc.get("source_commit_sha")
    if prov.get("source_commit_sha") != ev_commit:
        errors.append("Evidence source_commit_sha disagrees with provenance.source_commit_sha")

    cdx_commit = next(
        (p.get("value") for p in cdx_meta.get("properties", []) if isinstance(p, dict) and p.get("name") == "narwhal:commit_sha"),
        None,
    )
    if cdx_commit != ev_commit:
        errors.append(f"CycloneDX metadata commit_sha {cdx_commit!r} != evidence {ev_commit!r}")

    # 3. SBOM checksum & component count linkage inside evidence
    sbom_by_fmt = {s.get("format"): s for s in ev_doc.get("sboms", []) if isinstance(s, dict)}
    cdx_comps = cdx_doc.get("components") or []
    spdx_pkgs = spdx_doc.get("packages") or []

    for fmt, actual_hex, count in (
        ("cyclonedx-1.5", cdx_hex, len(cdx_comps)),
        ("spdx-2.3", spdx_hex, len(spdx_pkgs)),
    ):
        rec = sbom_by_fmt.get(fmt)
        if not rec:
            errors.append(f"Evidence missing '{fmt}' record in sboms[]")
            continue
        if rec.get("sha256") != f"sha256:{actual_hex}":
            errors.append(f"Evidence {fmt} sha256 {rec.get('sha256')!r} != actual sha256:{actual_hex}")
        if rec.get("component_count") != count:
            errors.append(f"Evidence {fmt} component_count {rec.get('component_count')!r} != actual {count}")

    if len(cdx_comps) != len(spdx_pkgs):
        errors.append(f"CycloneDX component count ({len(cdx_comps)}) != SPDX package count ({len(spdx_pkgs)})")

    # 4. License policy gate on BOTH SBOMs
    cdx_lic_errs, _ = _POLICY_MOD.check_sbom(sbom_cdx_path, policy)
    spdx_lic_errs, _ = _POLICY_MOD.check_sbom(sbom_spdx_path, policy)
    errors.extend(cdx_lic_errs)
    errors.extend(spdx_lic_errs)

    # 5. Component identity + digest parity between CycloneDX and SPDX
    cdx_by_key = {(c.get("type"), c.get("name"), c.get("version")): _extract_cdx_digest(c) for c in cdx_comps}
    spdx_by_name_ver = {(p.get("name"), p.get("versionInfo")): _extract_spdx_digest(p) for p in spdx_pkgs}
    for (_, cname, cver), cdig in cdx_by_key.items():
        if (cname, cver) not in spdx_by_name_ver:
            errors.append(f"SPDX SBOM missing CycloneDX component {cname}@{cver}")
        elif spdx_by_name_ver[(cname, cver)] != cdig:
            errors.append(f"SPDX digest mismatch for {cname}@{cver}: {spdx_by_name_ver[(cname, cver)]} != {cdig}")

    # 6. Bundle inventory completeness & digest match (when --bundle is passed)
    if bundle_dir is not None:
        errors.extend(_verify_bundle_inventory(bundle_dir, cdx_comps))
        # D14/D19: only a bundle SBOM evaluates deb `package` exceptions. An unused one is
        # a warning (the evidence records it), not an error: one policy serves several bundles.
        unused = _POLICY_MOD.unused_exceptions(policy, "bundle")
        for k, a in unused:
            print(f"WARN: review exception not used by this bundle SBOM: {k} {a}", file=sys.stderr)
        # D22: the recorded list must equal the recomputed one; a missing field fails too (the
        # builder always writes it), so a tampered or hand-edited record cannot pass unnoticed.
        recorded = prov.get("unused_package_exceptions")
        if recorded != [a for _k, a in unused]:
            errors.append(
                f"Evidence provenance.unused_package_exceptions {recorded!r} != recomputed {[a for _k, a in unused]!r}"
            )

    # 7. Repo inventory completeness (when --repo-root is passed)
    if repo_root is not None:
        errors.extend(_verify_repo_inventory(repo_root, cdx_comps, str(ev_doc.get("bundle_arch") or "")))

    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify deterministic SBOMs, checksums, provenance, and license policy")
    ap.add_argument("--sbom-cdx", type=pathlib.Path, required=True)
    ap.add_argument("--sbom-spdx", type=pathlib.Path, required=True)
    ap.add_argument("--evidence", type=pathlib.Path, required=True)
    ap.add_argument("--policy", type=pathlib.Path, default=DEFAULT_POLICY)
    ap.add_argument("--schema", type=pathlib.Path, default=DEFAULT_SCHEMA)
    ap.add_argument("--bundle", type=pathlib.Path, default=None)
    ap.add_argument("--repo-root", type=pathlib.Path, default=None)
    args = ap.parse_args(argv)

    errors = verify_sbom_evidence(
        sbom_cdx_path=args.sbom_cdx,
        sbom_spdx_path=args.sbom_spdx,
        evidence_path=args.evidence,
        policy_path=args.policy,
        schema_path=args.schema,
        bundle_dir=args.bundle,
        repo_root=args.repo_root,
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"FAIL: SBOM evidence gate failed with {len(errors)} error(s)", file=sys.stderr)
        return 1

    print(f"PASS: SBOM evidence, checksums, digest linkage, and license policy verified ({args.evidence})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
