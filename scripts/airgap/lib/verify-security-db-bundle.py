#!/usr/bin/env python3
"""Verify an offline security-db OCI bundle, schema, compatibility, and freshness (narwhal#48).

Closes the producer <-> verifier <-> promotion seam:
  1. Validates manifest.json against schemas/security-db-manifest-1.0.schema.json (with
     duplicate-key rejection and deterministic fallback when jsonschema is absent).
  2. Verifies scanner version <-> DB schema_version compatibility against the repo's
     pinned Trivy version in scripts/airgap/images.txt (D-SECDB-COMPAT).
  3. Enforces 1:1 source completeness against scripts/airgap/security-db.txt and rejects
     unlisted files, directories, or symlinks in the bundle root or OCI layouts.
  4. Re-hashes OCI layout manifest, config, and layer blobs on disk, verifies exact
     size_bytes and minimum sanity floors (20MB / 100MB / 10KB), and confirms OCI
     org.opencontainers.image.created matches manifest created_at.
  5. Rejects future timestamps and stale fetched_at / rolling-feed created_at (while
     keeping frozen upstream trivy-checks:1 pinned, and supporting --skip-age-check for rollback).
"""
from __future__ import annotations

import argparse
import datetime
import decimal
import hashlib
import json
import math
import os
import pathlib
import re
import subprocess
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_LIST = REPO_ROOT / "scripts" / "airgap" / "security-db.txt"
DEFAULT_SCHEMA = REPO_ROOT / "schemas" / "security-db-manifest-1.0.schema.json"
DEFAULT_IMAGES = REPO_ROOT / "scripts" / "airgap" / "images.txt"
SCHEMA_URI = "https://dasomel.github.io/narwhal/schemas/security-db-manifest-1.0.schema.json"
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_AGE_CEILING_DAYS = 3650.0

DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
UTC_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:(\d{2}):(\d{2})Z$")
RFC3339_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|([+-])(\d{2}):(\d{2}))\Z"
)
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
TRIVY_IMG_RE = re.compile(r"^(?:.+/)?trivy:([0-9]+\.[0-9]+\.[0-9]+)(?:@sha256:[0-9a-f]{64})?$")

# D-SECDB-COMPAT (#48): scanner version <-> per-artifact schema_version, size floor, and rolling SLO.
# Cost: update alongside security-db.txt / Trivy version bumps. Escape hatch: --max-age-days or --skip-age-check.
COMPATIBILITY_MATRIX: dict[tuple[str, str], dict[str, dict[str, Any]]] = {
    ("trivy", "0.76.1"): {
        "trivy-db": {"schema_version": 2, "min_size_bytes": 20_000_000, "rolling_slo": True},
        "trivy-java-db": {"schema_version": 1, "min_size_bytes": 100_000_000, "rolling_slo": True},
        "trivy-checks": {"schema_version": 1, "min_size_bytes": 10_000, "rolling_slo": False},
    }
}


def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate JSON key")
    return dict(pairs)


def read_strict_json(path: pathlib.Path, label: str) -> Any:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} missing or symlink")
    if path.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"{label} exceeds {MAX_JSON_BYTES} bytes")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_keys)


def parse_rfc3339(raw: Any) -> tuple[datetime.datetime, decimal.Decimal]:
    if not isinstance(raw, str) or not (m := RFC3339_RE.match(raw)):
        raise ValueError(f"invalid RFC 3339 timestamp: {raw!r}")
    yr, mo, dy, hr, mn, sc = (int(m.group(i)) for i in range(1, 7))
    frac = decimal.Decimal(f"0.{m.group(7)}") if m.group(7) else decimal.Decimal(0)
    if m.group(8) in ("Z", "z"):
        tz = datetime.timezone.utc
    else:
        sign = 1 if m.group(9) == "+" else -1
        oh, om = int(m.group(10)), int(m.group(11))
        if oh > 23 or om > 59:
            raise ValueError(f"invalid RFC 3339 offset: {raw!r}")
        tz = datetime.timezone(sign * datetime.timedelta(hours=oh, minutes=om))
    return datetime.datetime(yr, mo, dy, hr, mn, sc, tzinfo=tz).astimezone(datetime.timezone.utc), frac


def age_seconds(now_t: tuple[datetime.datetime, decimal.Decimal], ts_t: tuple[datetime.datetime, decimal.Decimal]) -> float:
    return (now_t[0] - ts_t[0]).total_seconds() + float(now_t[1] - ts_t[1])


def resolve_trivy_version(images_path: pathlib.Path) -> str:
    if images_path.is_symlink() or not images_path.is_file():
        raise ValueError(f"images list missing or symlink: {images_path}")
    found = {
        m.group(1)
        for line in images_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#") and (m := TRIVY_IMG_RE.match(line.strip()))
    }
    if len(found) != 1:
        raise ValueError(f"expected exactly 1 trivy image pin in {images_path}, got {sorted(found)}")
    return next(iter(found))


def read_security_db_list(list_path: pathlib.Path) -> dict[str, str]:
    if list_path.is_symlink() or not list_path.is_file():
        raise ValueError(f"security-db list missing or symlink: {list_path}")
    listed: dict[str, str] = {}
    for line in list_path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
            raise ValueError(f"malformed line in {list_path}: {line!r}")
        name, ref = parts[0].strip(), parts[1].strip()
        if name in listed:
            raise ValueError(f"duplicate source {name!r} in {list_path}")
        listed[name] = ref
    if not listed:
        raise ValueError(f"no sources listed in {list_path}")
    return listed


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_manifest_schema(doc: Any, schema: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        Draft202012Validator.check_schema(schema)
        for e in Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(doc):
            loc = "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in e.absolute_path)
            errs.append(f"schema violation at {loc}: {e.message}")
    except ImportError:
        pass
    if not isinstance(doc, dict):
        return ["manifest must be a JSON object"]
    extra_top = sorted(set(doc) - {"$schema", "schema_version", "generated_at", "scanner", "artifacts"})
    if extra_top:
        errs.append(f"unknown top-level manifest field(s): {extra_top}")
    for req in ("schema_version", "generated_at", "scanner", "artifacts"):
        if req not in doc:
            errs.append(f"missing required manifest field: {req}")
    if "$schema" in doc and (not isinstance(doc["$schema"], str) or not doc["$schema"].strip()):
        errs.append("$schema must be a non-empty string")
    if doc.get("schema_version") != "1.0":
        errs.append(f"unsupported manifest schema_version {doc.get('schema_version')!r} (expected '1.0')")
    if not isinstance(doc.get("generated_at"), str) or not UTC_Z_RE.match(doc["generated_at"]):
        errs.append("generated_at must be canonical UTC YYYY-MM-DDTHH:MM:SSZ")
    sc = doc.get("scanner")
    if not isinstance(sc, dict) or set(sc) != {"name", "version"}:
        errs.append("scanner must be an object with exact keys {'name', 'version'}")
    elif sc.get("name") != "trivy" or not isinstance(sc.get("version"), str) or not SEMVER_RE.match(sc["version"]):
        errs.append(f"invalid scanner block: {sc!r}")
    arts = doc.get("artifacts")
    if not isinstance(arts, list) or not arts:
        errs.append("artifacts must be a non-empty list")
        return errs
    req_art = {"name", "source_ref", "tag", "schema_version", "digest", "created_at", "fetched_at", "size_bytes"}
    for i, a in enumerate(arts):
        if not isinstance(a, dict) or set(a) != req_art:
            errs.append(f"artifacts[{i}] invalid object or keys")
            continue
        if not isinstance(a["name"], str) or not NAME_RE.match(a["name"]):
            errs.append(f"artifacts[{i}].name invalid: {a['name']!r}")
        if not isinstance(a["source_ref"], str) or ":" not in a["source_ref"]:
            errs.append(f"artifacts[{i}].source_ref invalid: {a['source_ref']!r}")
        if not isinstance(a["tag"], str) or not a["tag"].isdigit():
            errs.append(f"artifacts[{i}].tag must be numeric string")
        if isinstance(a["schema_version"], bool) or not isinstance(a["schema_version"], int) or a["schema_version"] < 1:
            errs.append(f"artifacts[{i}].schema_version must be integer >= 1")
        if not isinstance(a["digest"], str) or not DIGEST_RE.match(a["digest"]):
            errs.append(f"artifacts[{i}].digest invalid sha256")
        if not isinstance(a["created_at"], str) or not isinstance(a["fetched_at"], str) or not UTC_Z_RE.match(a["fetched_at"]):
            errs.append(f"artifacts[{i}] invalid created_at/fetched_at")
        if isinstance(a["size_bytes"], bool) or not isinstance(a["size_bytes"], int) or a["size_bytes"] < 1:
            errs.append(f"artifacts[{i}].size_bytes must be integer >= 1")
    return errs


def select_index_manifest(index_doc: Any, tag: str, label: str) -> dict[str, Any]:
    manifests = index_doc.get("manifests") if isinstance(index_doc, dict) else None
    if not isinstance(manifests, list) or not manifests:
        raise ValueError(f"{label}: index.json lists no manifests")
    tagged = [
        m for m in manifests
        if isinstance(m, dict) and isinstance(m.get("annotations"), dict)
        and m["annotations"].get("org.opencontainers.image.ref.name") == tag
    ]
    if len(tagged) == 1:
        return tagged[0]
    if len(manifests) == 1 and isinstance(manifests[0], dict):
        ann = manifests[0].get("annotations")
        if not isinstance(ann, dict) or "org.opencontainers.image.ref.name" not in ann:
            return manifests[0]
    raise ValueError(f"{label}: index.json has no unique manifest for tag {tag!r}")


def check_blob(layout: pathlib.Path, desc: Any, label: str, referenced: set[pathlib.Path]) -> pathlib.Path:
    if not isinstance(desc, dict):
        raise ValueError(f"{label}: descriptor is not an object")
    dg, sz = desc.get("digest"), desc.get("size")
    if not isinstance(dg, str) or not (m := DIGEST_RE.match(dg)):
        raise ValueError(f"{label}: malformed digest {dg!r}")
    if isinstance(sz, bool) or not isinstance(sz, int) or sz < 0:
        raise ValueError(f"{label}: malformed size {sz!r}")
    blob = layout / "blobs" / "sha256" / m.group(1)
    if blob.is_symlink() or not blob.is_file():
        raise ValueError(f"{label}: missing or non-regular blob {dg}")
    if blob.stat().st_size != sz:
        raise ValueError(f"{label}: blob {dg} size {blob.stat().st_size} != descriptor {sz}")
    if (actual_hex := sha256_file(blob)) != m.group(1):
        raise ValueError(f"{label}: SHA-256 mismatch on blob {dg} (got sha256:{actual_hex})")
    referenced.add(blob)
    return blob


def verify_oci_artifact(layout: pathlib.Path, art: dict[str, Any], floor: int) -> list[str]:
    name = art["name"]
    if layout.is_symlink() or not layout.is_dir():
        return [f"{name}: missing or symlink OCI layout directory"]
    all_files: set[pathlib.Path] = set()
    for cur, dirs, files in os.walk(layout, followlinks=False):
        cp = pathlib.Path(cur)
        for d in dirs:
            if (cp / d).is_symlink():
                return [f"{name}: symlink directory inside layout: {d}"]
        for fn in files:
            fp = cp / fn
            if fp.is_symlink() or not fp.is_file():
                return [f"{name}: symlink or non-regular file inside layout: {fp.relative_to(layout)}"]
            all_files.add(fp)
    try:
        oci_doc = read_strict_json(layout / "oci-layout", f"{name}/oci-layout")
        if not isinstance(oci_doc, dict) or oci_doc.get("imageLayoutVersion") != "1.0.0":
            return [f"{name}: invalid oci-layout imageLayoutVersion"]
        m_desc = select_index_manifest(read_strict_json(layout / "index.json", f"{name}/index.json"), art["tag"], name)
        if m_desc.get("digest") != art["digest"]:
            return [f"{name}: index.json digest {m_desc.get('digest')!r} != manifest digest {art['digest']!r}"]
        referenced: set[pathlib.Path] = {layout / "oci-layout", layout / "index.json"}
        m_doc = read_strict_json(check_blob(layout, m_desc, f"{name}.manifest", referenced), f"{name}.manifest")
        if not isinstance(m_doc, dict) or m_doc.get("schemaVersion") != 2:
            return [f"{name}: OCI manifest schemaVersion must be 2"]
        anns = m_doc.get("annotations")
        oci_created = anns.get("org.opencontainers.image.created") if isinstance(anns, dict) else None
        if not isinstance(oci_created, str) or not oci_created:
            return [f"{name}: OCI manifest missing org.opencontainers.image.created annotation"]
        parse_rfc3339(oci_created)
        if oci_created != art["created_at"]:
            return [f"{name}: OCI created {oci_created!r} != manifest created_at {art['created_at']!r}"]
        check_blob(layout, m_doc.get("config"), f"{name}.config", referenced)
        layers = m_doc.get("layers")
        if not isinstance(layers, list) or not layers:
            return [f"{name}: OCI manifest has no layers"]
        for i, layer in enumerate(layers):
            check_blob(layout, layer, f"{name}.layers[{i}]", referenced)
        if stray := sorted(str(p.relative_to(layout)) for p in (all_files - referenced)):
            return [f"{name}: unreferenced or stray file(s) in layout: {stray}"]
        actual_bytes = sum(p.stat().st_size for p in all_files)
        if actual_bytes != art["size_bytes"]:
            return [f"{name}: actual layout size {actual_bytes}B != manifest size_bytes {art['size_bytes']}B"]
        if actual_bytes < floor:
            return [f"{name}: layout size {actual_bytes}B is under the {floor}B sanity floor"]
    except (OSError, ValueError) as exc:
        return [f"{name}: {exc}"]
    return []


def verify_bundle(
    root: pathlib.Path, list_path: pathlib.Path, schema_path: pathlib.Path, images_path: pathlib.Path,
    expected_trivy: str | None, now_t: tuple[datetime.datetime, decimal.Decimal],
    max_age_days: float, skip_age_check: bool, size_floor_mode: str,
) -> tuple[int, list[str]]:
    errors: list[str] = []
    doc: Any = None
    try:
        repo_trivy = resolve_trivy_version(images_path)
        if expected_trivy and repo_trivy != expected_trivy:
            errors.append(f"repo images.txt Trivy {repo_trivy!r} != expected {expected_trivy!r}")
        listed = read_security_db_list(list_path)
        schema_doc = read_strict_json(schema_path, "schema")
        if root.is_symlink() or not root.is_dir():
            raise ValueError("bundle root missing or symlink")
        doc = read_strict_json(root / "manifest.json", "manifest.json")
        schema_errs = validate_manifest_schema(doc, schema_doc)
        errors.extend(schema_errs)
        if not schema_errs:
            if parse_rfc3339(doc["generated_at"]) > now_t:
                errors.append(f"generated_at is in the future: {doc['generated_at']}")
            sc_key = (doc["scanner"]["name"], doc["scanner"]["version"])
            if doc["scanner"]["version"] != repo_trivy:
                errors.append(f"manifest scanner.version {doc['scanner']['version']!r} != pinned Trivy {repo_trivy!r}")
            compat_map = COMPATIBILITY_MATRIX.get(sc_key)
            if compat_map is None:
                errors.append(f"unsupported scanner/version {sc_key} (no compatibility matrix entry)")
            seen: dict[str, dict[str, Any]] = {}
            for art in doc["artifacts"]:
                if art["name"] in seen:
                    errors.append(f"duplicate artifact entry: {art['name']}")
                seen[art["name"]] = art
            if missing := sorted(set(listed) - set(seen)):
                errors.append(f"missing required artifact(s) from {list_path.name}: {missing}")
            if extra := sorted(set(seen) - set(listed)):
                errors.append(f"unlisted artifact(s) not in {list_path.name}: {extra}")
            actual_entries = set()
            for entry in root.iterdir():
                if entry.name != "manifest.json":
                    actual_entries.add(entry.name)
                    if entry.is_symlink() or not entry.is_dir():
                        errors.append(f"symlink or non-directory bundle entry: {entry.name}")
            if actual_entries != set(listed):
                errors.append(f"unlisted or missing bundle directories: {sorted(actual_entries ^ set(listed))}")
            max_sec = max_age_days * 86400.0
            for nm, ref in listed.items():
                if (art := seen.get(nm)) is None:
                    continue
                want_tag = ref.rsplit(":", 1)[1]
                if art["source_ref"] != ref or art["tag"] != want_tag:
                    errors.append(f"{nm}: source_ref/tag {art['source_ref']!r}/{art['tag']!r} != {ref!r}")
                if art["schema_version"] != int(want_tag):
                    errors.append(f"{nm}: schema_version {art['schema_version']} != tag {want_tag}")
                if (compat := (compat_map or {}).get(nm)) is None:
                    errors.append(f"{nm}: no compatibility rule for scanner {sc_key}")
                    continue
                if art["schema_version"] != compat["schema_version"]:
                    errors.append(f"{nm}: incompatible schema_version {art['schema_version']} (expected {compat['schema_version']})")
                try:
                    f_t, c_t = parse_rfc3339(art["fetched_at"]), parse_rfc3339(art["created_at"])
                except ValueError as exc:
                    errors.append(f"{nm}: {exc}")
                    continue
                if f_t > now_t:
                    errors.append(f"{nm}: fetched_at is in the future ({art['fetched_at']})")
                elif not skip_age_check and age_seconds(now_t, f_t) > max_sec:
                    errors.append(f"{nm}: stale fetched_at {art['fetched_at']} (exceeds {max_age_days:g}d SLO)")
                if c_t > now_t:
                    errors.append(f"{nm}: created_at is in the future ({art['created_at']})")
                elif not skip_age_check and compat["rolling_slo"] and age_seconds(now_t, c_t) > max_sec:
                    errors.append(f"{nm}: stale upstream created_at {art['created_at']} (exceeds {max_age_days:g}d SLO)")
                floor = 1 if size_floor_mode == "fixture" else compat["min_size_bytes"]
                errors.extend(verify_oci_artifact(root / nm, art, floor))
    except (OSError, ValueError) as exc:
        errors.append(f"manifest/bundle parse error: {exc}")
    art_count = len(doc.get("artifacts", [])) if isinstance(doc, dict) and isinstance(doc.get("artifacts"), list) else 0
    return art_count, errors


def extract_layout_meta(layout: pathlib.Path, tag: str) -> int:
    try:
        m_desc = select_index_manifest(read_strict_json(layout / "index.json", "index.json"), tag, str(layout))
        if not (m := DIGEST_RE.match(m_desc.get("digest", ""))):
            raise ValueError(f"invalid manifest digest in index.json: {m_desc.get('digest')!r}")
        m_doc = read_strict_json(layout / "blobs" / "sha256" / m.group(1), "manifest")
        anns = m_doc.get("annotations") if isinstance(m_doc, dict) else None
        created = anns.get("org.opencontainers.image.created") if isinstance(anns, dict) else None
        if not isinstance(created, str) or not created:
            raise ValueError("OCI manifest missing org.opencontainers.image.created")
        parse_rfc3339(created)
        if not tag.isdigit() or int(tag) < 1:
            raise ValueError(f"tag {tag!r} is not a positive schema integer")
        print(f"{created}\t{int(tag)}")
        return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=pathlib.Path)
    ap.add_argument("--list", dest="list_path", type=pathlib.Path, default=DEFAULT_LIST)
    ap.add_argument("--schema", type=pathlib.Path, default=DEFAULT_SCHEMA)
    ap.add_argument("--images", type=pathlib.Path, default=DEFAULT_IMAGES)
    ap.add_argument("--expected-trivy-version", default=None)
    ap.add_argument("--max-age-days", type=float, default=7.0)
    ap.add_argument("--skip-age-check", action="store_true")
    ap.add_argument("--now", default=None)
    ap.add_argument("--size-floor-mode", default=os.environ.get("AIRGAP_SECDB_SIZE_FLOOR_MODE", "enforce"))
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--resolve-trivy-version", type=pathlib.Path, default=None)
    ap.add_argument("--extract-layout-meta", nargs=2, metavar=("LAYOUT", "TAG"))
    args = ap.parse_args(argv)

    if args.resolve_trivy_version is not None:
        try:
            print(resolve_trivy_version(args.resolve_trivy_version))
            return 0
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
    if args.extract_layout_meta is not None:
        return extract_layout_meta(pathlib.Path(args.extract_layout_meta[0]), args.extract_layout_meta[1])
    if args.size_floor_mode not in ("enforce", "fixture"):
        print(f"FAIL: invalid --size-floor-mode {args.size_floor_mode!r} (expected 'enforce' or 'fixture')", file=sys.stderr)
        return 2
    if args.self_test:
        test_file = pathlib.Path(__file__).resolve().parents[1] / "tests" / "test_security_db_bundle.py"
        rc = subprocess.call([sys.executable, str(test_file)])
        if rc == 0:
            print("PASS: all security DB bundle self-tests")
        return rc
    if args.root is None:
        print("FAIL: --root DIR is required", file=sys.stderr)
        return 2
    if not args.skip_age_check and (not math.isfinite(args.max_age_days) or not 0 < args.max_age_days <= MAX_AGE_CEILING_DAYS):
        print(f"FAIL: --max-age-days must be a finite number in (0, {MAX_AGE_CEILING_DAYS:g}]", file=sys.stderr)
        return 2
    try:
        now_t = parse_rfc3339(args.now) if args.now else parse_rfc3339(
            datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
    except ValueError as exc:
        print(f"FAIL: invalid --now: {exc}", file=sys.stderr)
        return 2

    art_count, errors = verify_bundle(
        args.root, args.list_path, args.schema, args.images, args.expected_trivy_version,
        now_t, args.max_age_days, args.skip_age_check, args.size_floor_mode,
    )
    print(f"Evaluated: artifacts={art_count}, failures={len(errors)}")
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    if errors:
        return 1
    print("PASS: security DB bundle verified")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
