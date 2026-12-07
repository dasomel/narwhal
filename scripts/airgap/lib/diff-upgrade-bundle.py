#!/usr/bin/env python3
"""Offline Upgrade Bundle & SBOM Dry-Run Diff Tool (narwhal#45, narwhal#53).

Compares a current upgrade bundle manifest or SBOM (CycloneDX 1.5 / SPDX 2.3)
against a candidate manifest or SBOM to report added, removed, updated, and
unchanged artifacts, missing dependencies, and license impact (flagging new
copyleft, forbidden, and unreviewed licenses under configs/license-policy.json).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from runpy import run_path
import sys
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CURRENT = REPOSITORY_ROOT / "scripts" / "airgap" / "lib" / "upgrade-bundle-v1.0.0.json"
DEFAULT_NEW = REPOSITORY_ROOT / "scripts" / "airgap" / "lib" / "upgrade-bundle-v1.1.0.json"
DEFAULT_POLICY = REPOSITORY_ROOT / "configs" / "license-policy.json"

_POLICY_MOD = run_path(str(Path(__file__).with_name("check-license-policy.py")))


def load_manifest(path: Path) -> dict:
    try:
        with path.open(encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        print(f"ERROR: failed to load manifest {path}: {exc}", file=sys.stderr)
        sys.exit(2)


def _spdx_kind_and_key(name: str, version: str, purl: str) -> tuple[str, str]:
    """Same (kind, artifact key) mapping check-license-policy.py applies to SPDX packages."""
    if purl.startswith("pkg:oci/"):
        return "image", name
    if purl.startswith("pkg:generic/"):
        return "binary", name
    if purl.startswith("pkg:helm/"):
        return "chart", f"{name}@{version}" if version else name
    return "package", f"{name}@{version}" if version else name


def _normalize_artifacts(doc: dict) -> list[dict[str, Any]]:
    """Normalize upgrade bundle manifests, CycloneDX 1.5 SBOMs, or SPDX 2.3 SBOMs."""
    if doc.get("bomFormat") == "CycloneDX":
        out: list[dict[str, Any]] = []
        for comp in doc.get("components", []):
            digest = ""
            for h in comp.get("hashes", []):
                if h.get("alg") in ("SHA-256", "sha256") and h.get("content"):
                    c = h["content"]
                    digest = c if c.startswith("sha256:") else f"sha256:{c}"
                    break
            lic_str = "NOASSERTION"
            if comp.get("licenses"):
                parts = []
                for entry in comp["licenses"]:
                    v = entry.get("expression") or (entry.get("license") or {}).get("id") or (entry.get("license") or {}).get("name")
                    if v:
                        parts.append(str(v))
                if parts:
                    lic_str = parts[0] if len(parts) == 1 else " AND ".join(parts)
            kind, policy_name = _POLICY_MOD["_component_kind_and_key"](comp)
            out.append({
                "name": comp.get("name", ""),
                "version": comp.get("version", ""),
                "artifact_type": comp.get("type", "unknown"),
                "policy_kind": kind,
                "policy_name": policy_name,
                "digest": digest,
                "source_ref": comp.get("purl", comp.get("name", "")),
                "license": lic_str,
                "dependencies": [],
            })
        return out

    if str(doc.get("spdxVersion") or "").startswith("SPDX-2."):
        out = []
        for pkg in doc.get("packages", []):
            digest = ""
            for c in pkg.get("checksums", []):
                if c.get("algorithm") == "SHA256" and c.get("checksumValue"):
                    digest = f"sha256:{c['checksumValue']}"
                    break
            purl = ""
            for ref in pkg.get("externalRefs", []):
                if ref.get("referenceType") == "purl":
                    purl = ref.get("referenceLocator", "")
                    break
            lic_str = pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or "NOASSERTION"
            kind, policy_name = _spdx_kind_and_key(pkg.get("name", ""), pkg.get("versionInfo", ""), purl)
            out.append({
                "name": pkg.get("name", ""),
                "version": pkg.get("versionInfo", ""),
                "artifact_type": "spdx_package",
                "policy_kind": kind,
                "policy_name": policy_name,
                "digest": digest,
                "source_ref": purl or pkg.get("name", ""),
                "license": lic_str,
                "dependencies": [],
            })
        return out

    return list(doc.get("artifacts", []))


def _policy_kind(artifact_type: Any) -> str:
    if artifact_type in ("container_image", "container"):
        return "image"
    if artifact_type == "helm_chart":
        return "chart"
    if artifact_type in ("operator_package", "k8s_manifest", "application", "file"):
        return "binary"
    return "package"


def _key_artifacts(artifacts: list[dict[str, Any]]) -> dict[Any, dict[str, Any]]:
    """Identity per artifact: (policy kind, name), plus version when the name repeats.

    D13 (narwhal#53): keying by bare name let two versions/arches of one component (several
    image tags, a chart at two versions) overwrite each other, hiding one from the license
    diff, and ignored the artifact kind. Names that repeat inside one document are keyed
    with their version so every instance is evaluated. Cost: a component that goes from one
    instance to several reads as removed+added once (conservative: it is re-evaluated as
    new). Upgrade manifests keep their unique `name`.
    """
    counts: dict[Any, int] = {}
    for a in artifacts:
        if a.get("name"):
            ident = (a.get("policy_kind") or _policy_kind(a.get("artifact_type")), a["name"])
            counts[ident] = counts.get(ident, 0) + 1
    keyed: dict[Any, dict[str, Any]] = {}
    for a in artifacts:
        if not a.get("name"):
            continue
        ident = (a.get("policy_kind") or _policy_kind(a.get("artifact_type")), a["name"])
        key = ident + (a.get("version", ""),) if counts[ident] > 1 else ident
        if key in keyed:  # still ambiguous (same name+version, e.g. two arches): keep every one
            key = key + (a.get("source_ref", ""),)
        keyed[key] = a
    return keyed


def generate_diff(current_doc: dict, new_doc: dict, policy: dict | None = None) -> dict:
    pol = policy if policy is not None else _POLICY_MOD["load_policy"](DEFAULT_POLICY)
    evaluate_license = _POLICY_MOD["evaluate_license"]
    is_copyleft = _POLICY_MOD["is_copyleft"]

    current_artifacts = _key_artifacts(_normalize_artifacts(current_doc))
    new_artifacts = _key_artifacts(_normalize_artifacts(new_doc))

    added = []
    removed = []
    updated = []
    unchanged = []

    new_forbidden_licenses = []
    new_copyleft_licenses = []
    new_unreviewed_licenses = []
    license_changes = []

    def _classify_new_or_changed(art: dict[str, Any], old_lic: str | None, new_lic: Any, change_kind: str) -> None:
        name = art["name"]
        status, msg = evaluate_license(
            new_lic,
            artifact_kind=art.get("policy_kind") or _policy_kind(art.get("artifact_type")),
            artifact_name=art.get("policy_name") or name,
            policy=pol,
        )
        new_is_copyleft = is_copyleft(new_lic, pol)
        old_is_copyleft = is_copyleft(old_lic, pol) if old_lic else False

        rec = {
            "name": name,
            "change": change_kind,
            "old_license": old_lic,
            "new_license": new_lic,
            "policy_status": status,
            "copyleft": new_is_copyleft,
            "reason": msg,
        }
        if change_kind == "added" or old_lic != new_lic:
            license_changes.append(rec)

        if status == "forbidden":
            new_forbidden_licenses.append(rec)
        elif status in ("needs_review", "malformed"):
            new_unreviewed_licenses.append(rec)

        if new_is_copyleft and (change_kind == "added" or not old_is_copyleft or old_lic != new_lic):
            new_copyleft_licenses.append(rec)

    for key, new_art in new_artifacts.items():
        name = new_art["name"]
        if key not in current_artifacts:
            added.append(new_art)
            _classify_new_or_changed(new_art, None, new_art.get("license"), "added")
        else:
            old_art = current_artifacts[key]
            old_ver, new_ver = old_art.get("version"), new_art.get("version")
            old_dig, new_dig = old_art.get("digest"), new_art.get("digest")
            old_license, new_license = old_art.get("license"), new_art.get("license")
            # D2: License corrections affect review even without a byte/version
            # change. Cost: metadata-only entries become updated; the existing
            # license field retains the candidate value for compatibility.
            if old_ver != new_ver or old_dig != new_dig or old_license != new_license:
                updated.append({
                    "name": name,
                    "artifact_type": new_art.get("artifact_type"),
                    "old_version": old_ver,
                    "new_version": new_ver,
                    "old_digest": old_dig,
                    "new_digest": new_dig,
                    "source_ref": new_art.get("source_ref"),
                    "license": new_license,
                    "old_license": old_license,
                    "new_license": new_license,
                })
                if old_license != new_license:
                    _classify_new_or_changed(new_art, old_license, new_license, "updated")
            else:
                unchanged.append(new_art)

    for key, old_art in current_artifacts.items():
        if key not in new_artifacts:
            removed.append(old_art)

    # Missing dependency analysis
    # D1: A candidate is a complete bundle snapshot, as verify-upgrade-bundle.py
    # requires. Cost: removed dependencies now warn; escape hatch: include the
    # retained dependency in the candidate instead of relying on current state.
    all_available = {a["name"] for a in new_artifacts.values()}
    missing_dependencies = []

    for new_art in new_artifacts.values():
        for dep in new_art.get("dependencies", []):
            if dep not in all_available:
                missing_dependencies.append({"artifact": new_art["name"], "missing_dependency": dep})

    summary = {
        "current_bundle_id": current_doc.get("bundle_id") or (current_doc.get("metadata") or {}).get("component", {}).get("name") or current_doc.get("name"),
        "current_version": current_doc.get("target_version"),
        "new_bundle_id": new_doc.get("bundle_id") or (new_doc.get("metadata") or {}).get("component", {}).get("name") or new_doc.get("name"),
        "new_version": new_doc.get("target_version"),
        "promotion_stage": new_doc.get("promotion_stage"),
        "compatibility_matrix_ref": new_doc.get("compatibility_matrix_ref"),
        "policy_version": pol["policy_version"],
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "updated": len(updated),
            "unchanged": len(unchanged),
            "missing_dependencies": len(missing_dependencies),
            "new_forbidden_licenses": len(new_forbidden_licenses),
            "new_copyleft_licenses": len(new_copyleft_licenses),
            "new_unreviewed_licenses": len(new_unreviewed_licenses),
        },
        "added": added,
        "removed": removed,
        "updated": updated,
        "unchanged": unchanged,
        "missing_dependencies": missing_dependencies,
        "license_impact": {
            "new_forbidden_licenses": new_forbidden_licenses,
            "new_copyleft_licenses": new_copyleft_licenses,
            "new_unreviewed_licenses": new_unreviewed_licenses,
            "license_changes": license_changes,
        },
    }
    return summary


def format_text_report(diff: dict) -> str:
    lines = []
    lines.append("=====================================================================")
    lines.append("                 AIR-GAP UPGRADE BUNDLE DRY-RUN DIFF REPORT")
    lines.append("=====================================================================")
    lines.append(f"Current Bundle : {diff['current_bundle_id']} ({diff['current_version']})")
    lines.append(f"New Candidate  : {diff['new_bundle_id']} ({diff['new_version']}) [Stage: {diff['promotion_stage']}]")
    lines.append(f"Compat Matrix  : {diff['compatibility_matrix_ref']}")
    lines.append(f"License Policy : v{diff.get('policy_version')}")
    lines.append("---------------------------------------------------------------------")
    lines.append(
        f"Summary: {diff['counts']['added']} added, {diff['counts']['removed']} removed, "
        f"{diff['counts']['updated']} updated, {diff['counts']['unchanged']} unchanged"
    )
    if diff['counts']['missing_dependencies'] > 0:
        lines.append(f"WARNING: {diff['counts']['missing_dependencies']} missing dependencies detected!")
    if diff['counts']['new_forbidden_licenses'] > 0:
        lines.append(f"POLICY VIOLATION: {diff['counts']['new_forbidden_licenses']} new forbidden license(s) detected!")
    if diff['counts']['new_copyleft_licenses'] > 0:
        lines.append(f"COPYLEFT REVIEW: {diff['counts']['new_copyleft_licenses']} new copyleft license(s) detected!")
    if diff['counts']['new_unreviewed_licenses'] > 0:
        lines.append(f"REVIEW GATE: {diff['counts']['new_unreviewed_licenses']} unreviewed/UNKNOWN license(s) detected!")
    lines.append("---------------------------------------------------------------------")

    impact = diff.get("license_impact", {})
    if impact.get("new_forbidden_licenses") or impact.get("new_copyleft_licenses") or impact.get("new_unreviewed_licenses"):
        lines.append("\n[LICENSE IMPACT & POLICY FLAGS]")
        for item in impact.get("new_forbidden_licenses", []):
            lines.append(f"  ! FORBIDDEN [{item['change']}]: {item['name']} -> {item['new_license']} ({item['reason']})")
        for item in impact.get("new_copyleft_licenses", []):
            lines.append(f"  ! COPYLEFT  [{item['change']}]: {item['name']} {item.get('old_license') or '-'} -> {item['new_license']}")
        for item in impact.get("new_unreviewed_licenses", []):
            lines.append(f"  ! REVIEW    [{item['change']}]: {item['name']} -> {item['new_license']} ({item['reason']})")

    if diff["updated"]:
        lines.append("\n[UPDATED / VERSION BUMPED ARTIFACTS]")
        for item in diff["updated"]:
            old_dig = (item.get('old_digest') or '')[:19]
            new_dig = (item.get('new_digest') or '')[:19]
            lines.append(
                f"  * {item['name']} ({item['artifact_type']}): "
                f"{item['old_version']} ({old_dig}...) -> "
                f"{item['new_version']} ({new_dig}...)"
                f"; license {item['old_license']} -> {item['new_license']}"
            )

    if diff["added"]:
        lines.append("\n[NEWLY ADDED ARTIFACTS]")
        for item in diff["added"]:
            lines.append(
                f"  + {item['name']} ({item['artifact_type']}) version {item['version']} "
                f"[{item['license']}] ({item['source_ref']})"
            )

    if diff["removed"]:
        lines.append("\n[REMOVED ARTIFACTS]")
        for item in diff["removed"]:
            lines.append(f"  - {item['name']} ({item['artifact_type']}) version {item['version']}")

    if diff["missing_dependencies"]:
        lines.append("\n[MISSING DEPENDENCY WARNINGS]")
        for item in diff["missing_dependencies"]:
            lines.append(f"  ! {item['artifact']} requires missing artifact: '{item['missing_dependency']}'")

    if diff["unchanged"]:
        lines.append("\n[UNCHANGED ARTIFACTS]")
        for item in diff["unchanged"]:
            lines.append(f"  = {item['name']} ({item['artifact_type']}) version {item['version']}")

    lines.append("\n=====================================================================")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Dry-run diff tool for upgrade bundle manifests and SBOMs")
    parser.add_argument("--current", type=Path, default=DEFAULT_CURRENT, help="Path to current bundle manifest or SBOM JSON")
    parser.add_argument("--new", type=Path, default=DEFAULT_NEW, help="Path to new candidate bundle manifest or SBOM JSON")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY, help="Path to configs/license-policy.json")
    parser.add_argument("--json", action="store_true", help="Output report as JSON")
    parser.add_argument("--fail-on-forbidden", "--strict-policy", dest="strict_policy", action="store_true",
                        help="Exit 1 if new forbidden or unreviewed/UNKNOWN licenses are introduced")
    args = parser.parse_args()

    try:
        policy = _POLICY_MOD["load_policy"](args.policy)
    except Exception as exc:
        print(f"ERROR: failed to load license policy: {exc}", file=sys.stderr)
        return 2

    current_doc = load_manifest(args.current)
    new_doc = load_manifest(args.new)

    diff = generate_diff(current_doc, new_doc, policy=policy)

    if args.json:
        print(json.dumps(diff, indent=2))
    else:
        print(format_text_report(diff))

    if args.strict_policy and (
        diff["counts"]["new_forbidden_licenses"] > 0 or diff["counts"]["new_unreviewed_licenses"] > 0
    ):
        print(
            f"FAIL: upgrade introduces {diff['counts']['new_forbidden_licenses']} forbidden and "
            f"{diff['counts']['new_unreviewed_licenses']} unreviewed license(s)",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
