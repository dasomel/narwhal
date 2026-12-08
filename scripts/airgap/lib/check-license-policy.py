#!/usr/bin/env python3
"""Enforce the canonical allowed/forbidden license policy over TSV, SBOM, and upgrade bundles (narwhal#53).

Single policy source of truth: configs/license-policy.json (shared by CI, SBOM gates,
and air-gap upgrade bundle promotion).

Fail-closed guarantees:
- Missing, unreadable, or malformed policy file -> fail closed.
- Blank, non-string, UNKNOWN, or NOASSERTION license without an explicit approved
  review exception in configs/license-policy.json -> fail closed.
- Forbidden license (including inside compound SPDX expressions such as
  "MIT OR SSPLv1" or "(Apache-2.0 AND RSALv2)") -> fail closed.
- Compound SPDX expressions not explicitly listed in allowed_compound_expressions
  -> fail closed as "needs review".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
from importlib.machinery import SourceFileLoader
from typing import Any

REPOSITORY_ROOT = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_PATH = str(REPOSITORY_ROOT / "scripts" / "airgap" / "lib" / "component-licenses.tsv")
DEFAULT_POLICY_PATH = REPOSITORY_ROOT / "configs" / "license-policy.json"
DEFAULT_POLICY_SCHEMA = REPOSITORY_ROOT / "schemas" / "license-policy-1.0.schema.json"

# D25 (narwhal#953): the policy is validated against its schema by a stdlib validator, so the check
# is identical with or without jsonschema installed. Cost: schema keywords outside the validator's
# subset raise, which forces extending mini_jsonschema.py together with the schema.
_SCHEMA_MOD = SourceFileLoader(
    "mini_jsonschema", str(pathlib.Path(__file__).with_name("mini_jsonschema.py"))
).load_module()

SPDX_OPERATORS = {"AND", "OR", "WITH"}
UNKNOWN_TOKENS = {"UNKNOWN", "NOASSERTION", "NONE"}


class PolicyError(Exception):
    pass


def load_policy(
    policy_path: pathlib.Path | str = DEFAULT_POLICY_PATH,
    schema_path: pathlib.Path | str = DEFAULT_POLICY_SCHEMA,
) -> dict[str, Any]:
    path = pathlib.Path(policy_path)
    if path.is_symlink() or not path.is_file():
        raise PolicyError(f"license policy file missing or not a regular file: {path}")
    try:
        raw_bytes = path.read_bytes()
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"license policy file is unreadable or invalid JSON ({path}): {exc}") from exc

    if not isinstance(doc, dict):
        raise PolicyError(f"license policy must be a JSON object: {path}")
    schema_file = pathlib.Path(schema_path)
    if schema_file.is_symlink() or not schema_file.is_file():
        raise PolicyError(f"license policy schema missing or not a regular file: {schema_file}")
    try:
        schema_doc = json.loads(schema_file.read_text(encoding="utf-8"))
        schema_errors = _SCHEMA_MOD.validate(doc, schema_doc)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, _SCHEMA_MOD.SchemaError) as exc:
        raise PolicyError(f"license policy schema {schema_file} is unusable: {exc}") from exc
    if schema_errors:
        raise PolicyError(f"license policy violates {schema_file.name}: " + "; ".join(schema_errors[:5]))
    for key in ("schema_version", "policy_version", "allowed", "forbidden", "copyleft", "allowed_compound_expressions", "review_exceptions"):
        if key not in doc:
            raise PolicyError(f"license policy missing required key '{key}': {path}")
    if doc["schema_version"] != "1.0":
        raise PolicyError(f"unsupported license policy schema_version {doc['schema_version']!r}")
    for list_key in ("allowed", "forbidden", "copyleft", "allowed_compound_expressions"):
        val = doc[list_key]
        if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
            raise PolicyError(f"license policy '{list_key}' must be a list of non-empty strings")
    if not isinstance(doc["review_exceptions"], list):
        raise PolicyError("license policy 'review_exceptions' must be a list")
    # D25: a license on both lists would be judged by evaluation order, not by the policy's intent.
    overlap = sorted({x.lower() for x in doc["allowed"]} & {x.lower() for x in doc["forbidden"]})
    if overlap:
        raise PolicyError(f"license policy lists {overlap} as both allowed and forbidden")

    exceptions_by_key: dict[tuple[str, str], dict[str, str]] = {}
    for idx, entry in enumerate(doc["review_exceptions"]):
        if not isinstance(entry, dict):
            raise PolicyError(f"review_exceptions[{idx}] must be an object")
        for field in ("kind", "artifact", "license", "reason", "reviewer", "status"):
            v = entry.get(field)
            if not isinstance(v, str) or not v.strip():
                raise PolicyError(f"review_exceptions[{idx}].{field} must be a non-empty string")
        key = (entry["kind"].strip(), entry["artifact"].strip())
        # D22: a package exception is an exact name@version key; a versionless one would approve any version.
        if key[0] == "package" and not re.fullmatch(r"[^@\s]+@[^@\s]+", key[1]):
            raise PolicyError(f"review_exceptions[{idx}].artifact must be name@version for kind 'package': {key[1]!r}")
        if key in exceptions_by_key:
            raise PolicyError(f"duplicate review_exceptions entry for {key}")
        exceptions_by_key[key] = {k: str(v).strip() for k, v in entry.items()}

    return {
        "path": str(path),
        "sha256": "sha256:" + hashlib.sha256(raw_bytes).hexdigest(),
        "schema_version": doc["schema_version"],
        "policy_version": str(doc["policy_version"]).strip(),
        "allowed": set(doc["allowed"]),
        "forbidden": set(doc["forbidden"]),
        "forbidden_lower": {x.lower(): x for x in doc["forbidden"]},
        "copyleft": set(doc["copyleft"]),
        "allowed_compound_expressions": set(doc["allowed_compound_expressions"]),
        "review_exceptions": exceptions_by_key,
        # D9: exceptions that actually approved something, for stale-exception reporting.
        "used_exceptions": set(),
        # D14: artifact kinds the SBOMs checked so far actually evaluated.
        "evaluated_kinds": set(),
    }


def parse_spdx_expression(expr: str) -> tuple[list[str], bool, str | None]:
    """Tokenize an SPDX license expression into license/exception identifiers.

    Returns (identifiers, is_compound, syntax_error).
    All non-operator identifier tokens are returned even if syntax is malformed so
    forbidden licenses hidden inside compound/malformed expressions are still caught.
    """
    raw_tokens = re.findall(r"\(|\)|[^\s()]+", expr.strip())
    if not raw_tokens:
        return [], False, "blank expression"

    identifiers: list[str] = []
    has_operator = False
    has_parens = False
    depth = 0
    expect_operand = True
    prev_was_with = False
    syntax_error: str | None = None

    for tok in raw_tokens:
        if tok == "(":
            has_parens = True
            if not expect_operand:
                syntax_error = syntax_error or f"unexpected '(' in expression '{expr}'"
            depth += 1
            prev_was_with = False
        elif tok == ")":
            has_parens = True
            if expect_operand or depth == 0:
                syntax_error = syntax_error or f"unexpected ')' in expression '{expr}'"
            depth = max(0, depth - 1)
            expect_operand = False
            prev_was_with = False
        elif tok in SPDX_OPERATORS:
            has_operator = True
            if expect_operand:
                syntax_error = syntax_error or f"unexpected operator '{tok}' in expression '{expr}'"
            if prev_was_with:
                syntax_error = syntax_error or f"chained operator after WITH in expression '{expr}'"
            expect_operand = True
            prev_was_with = tok == "WITH"
        elif tok.upper() in SPDX_OPERATORS:
            has_operator = True
            syntax_error = syntax_error or f"lowercase/non-standard SPDX operator '{tok}' in '{expr}'"
            expect_operand = True
            prev_was_with = False
        else:
            if not expect_operand:
                syntax_error = syntax_error or f"missing operator before '{tok}' in expression '{expr}'"
            identifiers.append(tok)
            expect_operand = False
            prev_was_with = False

    if depth != 0:
        syntax_error = syntax_error or f"unbalanced parentheses in expression '{expr}'"
    if expect_operand:
        syntax_error = syntax_error or f"trailing operator in expression '{expr}'"

    is_compound = has_operator or has_parens or len(identifiers) > 1
    return identifiers, is_compound, syntax_error


def _find_approved_exception(
    artifact_kind: str | None,
    artifact_name: str | None,
    license_str: str,
    policy: dict[str, Any],
) -> dict[str, str] | None:
    """D9 (narwhal#53): an exception approves exactly one (kind, artifact, license) triple.

    Matching on (kind, artifact) alone let an exception written for NOASSERTION silently
    approve whatever license the artifact later acquired. Cost: a relicensed artifact needs
    its exception re-reviewed; escape hatch: update the exception's license after review.
    """
    if not artifact_kind or not artifact_name:
        return None
    key = (artifact_kind, artifact_name)
    exc = policy["review_exceptions"].get(key)
    if exc and exc.get("status") == "approved" and exc.get("license") == (license_str.strip() or "NOASSERTION"):
        policy["used_exceptions"].add(key)
        return exc
    return None


# D14 (narwhal#53): an exception can only be judged stale by the SBOM that evaluates its
# kind. The repo SBOM (release.yml, completeness gate) evaluates image/chart/binary; only
# a bundle SBOM carries deb `package` components. Judging `package` exceptions against the
# repo SBOM made the one legitimate pass path (a deb package@version exception) always
# "stale". Cost: a `package` exception is verified only when a bundle SBOM with packages is
# checked; escape hatch: none needed, an unevaluated kind approves nothing.
#
# D19 (narwhal#53 round 4): bundle-scope staleness is a warning, never fatal. A `package`
# exception is an exact name@version key, so one policy file shared by amd64/arm64 bundles
# or by an older bundle holds exceptions another bundle does not carry; failing on those
# left no pass path (same defect as D14). An unused exact-version key cannot approve any
# other artifact, so the risk is only dead text. The unused list is recorded in the
# evidence (provenance.unused_package_exceptions) and warned. A version mismatch is still
# needs_review. Repo scope (image/chart/binary) stays fatal under --strict.
# Cost: dead `package` keys linger until a reviewer prunes them; escape hatch: delete the
# key from configs/license-policy.json.
FATAL_STALE_SCOPES = frozenset({"repo"})
STALE_SCOPES = {
    "repo": frozenset({"image", "chart", "binary"}),
    "bundle": frozenset({"package"}),
}


def unused_exceptions(policy: dict[str, Any], scope: str) -> list[tuple[str, str]]:
    """Approved exceptions of this scope's kinds that no evaluated artifact used (stale)."""
    kinds = STALE_SCOPES[scope]
    if scope == "bundle" and not (kinds & policy["evaluated_kinds"]):
        return []  # a bundle without deb evidence did not evaluate the kind
    return sorted(
        k for k, v in policy["review_exceptions"].items()
        if v.get("status") == "approved" and k[0] in kinds and k not in policy["used_exceptions"]
    )


def evaluate_license(
    raw_license: Any,
    *,
    artifact_kind: str | None = None,
    artifact_name: str | None = None,
    policy: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Evaluate a license string against the canonical policy.

    Returns (status, message) where status is one of:
      'allowed', 'approved_exception', 'forbidden', 'needs_review', 'malformed'.
    A forbidden license is never excepted; every other non-allowed result can be
    approved only by a review exception for exactly this (kind, artifact, license).
    """
    pol = policy if policy is not None else load_policy(DEFAULT_POLICY_PATH)
    status, msg = _classify_license(raw_license, pol)
    if status in ("needs_review", "malformed") and isinstance(raw_license, str):
        exc = _find_approved_exception(artifact_kind, artifact_name, raw_license, pol)
        if exc:
            return "approved_exception", f"approved review exception ({exc['reviewer']}): {exc['reason']}"
    return status, msg


def _classify_license(raw_license: Any, pol: dict[str, Any]) -> tuple[str, str]:
    if not isinstance(raw_license, str):
        return "malformed", f"license must be a string, got {type(raw_license).__name__}"

    lic = raw_license.strip()
    if not lic:
        return "malformed", "license is blank"

    identifiers, is_compound, syntax_error = parse_spdx_expression(lic)
    forbidden_lower = pol["forbidden_lower"]

    # Always check forbidden tokens first, even inside compound or malformed expressions.
    for ident in identifiers:
        if ident in pol["forbidden"] or ident.lower() in forbidden_lower:
            canonical = ident if ident in pol["forbidden"] else forbidden_lower[ident.lower()]
            scope = f" inside compound SPDX expression '{lic}'" if is_compound else ""
            return (
                "forbidden",
                f"license '{canonical}'{scope} is on the forbidden list "
                "(source-available, not OSI open source — see configs/license-policy.json)",
            )

    if lic.upper() in UNKNOWN_TOKENS:
        return "needs_review", f"license '{lic}' has no approved review exception; needs review"

    if any(ident.upper() in UNKNOWN_TOKENS for ident in identifiers):
        return "needs_review", f"license expression '{lic}' contains {lic}; needs review"

    if syntax_error:
        return "needs_review", f"malformed SPDX expression '{lic}' ({syntax_error}); needs review"

    if is_compound:
        normalized = " ".join(re.findall(r"\(|\)|[^\s()]+", lic))
        unallowed = [ident for ident in identifiers if ident not in pol["allowed"]]
        if unallowed:
            return (
                "needs_review",
                f"compound SPDX expression '{lic}' includes unapproved identifier(s) "
                f"{', '.join(unallowed)}; needs review in configs/license-policy.json",
            )
        if normalized in pol["allowed_compound_expressions"]:
            return "allowed", "compound expression allowed by policy"
        # D7 (narwhal#53): a flat conjunction (no OR/WITH/parentheses) of individually
        # approved licenses is approved: every obligation is already accepted. An OR is a
        # choice and WITH adds an exception term, so those still need an explicit entry.
        if re.fullmatch(r"[^\s()]+(?: AND [^\s()]+)+", normalized):
            return "allowed", "flat AND of individually allowed licenses"
        return (
            "needs_review",
            f"compound SPDX expression '{lic}' is not explicitly approved; needs review in configs/license-policy.json",
        )

    if lic in pol["allowed"]:
        return "allowed", "allowed by policy"

    return (
        "needs_review",
        f"license '{lic}' is not in the allowed policy list; "
        "needs review in configs/license-policy.json or fix the row",
    )


def is_copyleft(raw_license: Any, policy: dict[str, Any] | None = None) -> bool:
    if not isinstance(raw_license, str) or not raw_license.strip():
        return False
    pol = policy if policy is not None else load_policy(DEFAULT_POLICY_PATH)
    identifiers, _, _ = parse_spdx_expression(raw_license)
    copyleft_set = pol["copyleft"]
    return any(ident in copyleft_set for ident in identifiers)


def check_tsv(path: pathlib.Path, policy: dict[str, Any]) -> tuple[list[str], int]:
    problems: list[str] = []
    rows_checked = 0
    if path.is_symlink() or not path.is_file():
        return [f"{path}: component-licenses TSV missing or not a regular file"], 0
    with path.open(encoding="utf-8") as f:
        for lineno, raw_line in enumerate(f, 1):
            line = raw_line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) < 3:
                problems.append(f"{path}:{lineno}: expected at least 3 tab-separated columns, got {len(cols)}")
                continue
            comp_key, _upstream, license_str = cols[0].strip(), cols[1].strip(), cols[2].strip()
            rows_checked += 1
            kind = "chart" if comp_key.startswith("helm/") else "image"
            lookup_name = comp_key.removeprefix("helm/") if kind == "chart" else comp_key
            status, msg = evaluate_license(
                license_str,
                artifact_kind=kind,
                artifact_name=lookup_name,
                policy=policy,
            )
            if status not in ("allowed", "approved_exception"):
                problems.append(f"{path}:{lineno}: {comp_key} — {msg}")
    if rows_checked == 0:
        problems.append(f"{path}: no component rows found — check the path or the file format")
    return problems, rows_checked


def _component_kind_and_key(comp: dict[str, Any]) -> tuple[str, str]:
    ctype = str(comp.get("type") or "").strip()
    name = str(comp.get("name") or "").strip()
    version = str(comp.get("version") or "").strip()
    purl = str(comp.get("purl") or "").strip()
    if ctype == "container":
        return "image", name
    if purl.startswith("pkg:helm/"):
        return "chart", f"{name}@{version}" if version else name
    if ctype in ("application", "file"):
        return "binary", name
    return "package", f"{name}@{version}" if version else name


def check_sbom(path: pathlib.Path, policy: dict[str, Any]) -> tuple[list[str], int]:
    problems: list[str] = []
    if path.is_symlink() or not path.is_file():
        return [f"{path}: SBOM missing or not a regular file"], 0
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [f"{path}: invalid SBOM JSON ({exc})"], 0
    if not isinstance(doc, dict):
        return [f"{path}: SBOM root must be a JSON object"], 0

    evaluated = 0
    if doc.get("bomFormat") == "CycloneDX":
        components = doc.get("components")
        if not isinstance(components, list) or not components:
            return [f"{path}: CycloneDX SBOM has no components"], 0
        for idx, comp in enumerate(components):
            if not isinstance(comp, dict):
                problems.append(f"{path}: components[{idx}] is not an object")
                continue
            evaluated += 1
            kind, key = _component_kind_and_key(comp)
            policy["evaluated_kinds"].add(kind)
            lic_entries = comp.get("licenses") or []
            if not isinstance(lic_entries, list):
                problems.append(f"{path}: {comp.get('name', idx)} — malformed licenses field")
                continue
            if not lic_entries:
                status, msg = evaluate_license("NOASSERTION", artifact_kind=kind, artifact_name=key, policy=policy)
                if status not in ("allowed", "approved_exception"):
                    problems.append(f"{path}: {kind}:{key} — {msg}")
                continue
            for entry in lic_entries:
                if not isinstance(entry, dict):
                    problems.append(f"{path}: {kind}:{key} — malformed license entry")
                    continue
                lic_val = entry.get("expression")
                if lic_val is None and isinstance(entry.get("license"), dict):
                    lic_val = entry["license"].get("id") or entry["license"].get("name")
                status, msg = evaluate_license(lic_val, artifact_kind=kind, artifact_name=key, policy=policy)
                if status not in ("allowed", "approved_exception"):
                    problems.append(f"{path}: {kind}:{key} — {msg}")

    elif str(doc.get("spdxVersion") or "").startswith("SPDX-2."):
        packages = doc.get("packages")
        if not isinstance(packages, list) or not packages:
            return [f"{path}: SPDX SBOM has no packages"], 0
        for idx, pkg in enumerate(packages):
            if not isinstance(pkg, dict):
                problems.append(f"{path}: packages[{idx}] is not an object")
                continue
            evaluated += 1
            name = str(pkg.get("name") or "").strip()
            version = str(pkg.get("versionInfo") or "").strip()
            purls = [
                r.get("referenceLocator", "")
                for r in (pkg.get("externalRefs") or [])
                if isinstance(r, dict) and r.get("referenceType") == "purl"
            ]
            purl = purls[0] if purls else ""
            if purl.startswith("pkg:oci/"):
                kind, key = "image", name
            elif purl.startswith("pkg:helm/"):
                kind, key = "chart", f"{name}@{version}" if version else name
            elif purl.startswith("pkg:generic/"):
                kind, key = "binary", name
            else:
                kind, key = "package", f"{name}@{version}" if version else name
            policy["evaluated_kinds"].add(kind)

            concluded = pkg.get("licenseConcluded")
            declared = pkg.get("licenseDeclared")
            candidates = [c for c in (concluded, declared) if isinstance(c, str) and c.strip()]
            if not candidates:
                status, msg = evaluate_license("NOASSERTION", artifact_kind=kind, artifact_name=key, policy=policy)
                if status not in ("allowed", "approved_exception"):
                    problems.append(f"{path}: {kind}:{key} — {msg}")
                continue
            # If either concluded or declared is forbidden, fail; if concluded is NOASSERTION
            # and declared is allowed, fail unless exception exists (concluded must be resolved).
            for cand in candidates:
                status, msg = evaluate_license(cand, artifact_kind=kind, artifact_name=key, policy=policy)
                if status not in ("allowed", "approved_exception"):
                    problems.append(f"{path}: {kind}:{key} — {msg}")
                    break
    else:
        return [f"{path}: unsupported SBOM format (expected CycloneDX 1.5 or SPDX 2.3)"], 0

    return problems, evaluated


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Enforce canonical license policy on TSV or SBOM")
    ap.add_argument("path", nargs="?", default=None, help=f"Path to component-licenses.tsv (default: {DEFAULT_PATH})")
    ap.add_argument("--policy", type=pathlib.Path, default=DEFAULT_POLICY_PATH, help="Path to configs/license-policy.json")
    ap.add_argument("--sbom", type=pathlib.Path, help="Path to CycloneDX 1.5 or SPDX 2.3 SBOM JSON to check")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="With --sbom --scope: also fail when a review exception approved nothing in this SBOM (stale exception)",
    )
    ap.add_argument(
        "--scope",
        choices=sorted(STALE_SCOPES),
        help="Which exception kinds this SBOM evaluates (repo: image/chart/binary; bundle: package); required with --strict",
    )
    args = ap.parse_args(argv)
    if args.strict and args.scope is None:
        ap.error("--strict requires --scope")

    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    problems: list[str] = []
    checked_count = 0
    target_label = ""

    if args.sbom is not None:
        target_label = str(args.sbom)
        problems, checked_count = check_sbom(args.sbom, policy)
        # D9: an exception nothing needs is dead approval waiting to match a future artifact.
        # Reported always; fatal with --strict (release gate). Only meaningful against the
        # full-inventory SBOM, so it is not computed for the TSV path.
        stale = [
            f"stale review exception, not used by {args.sbom.name}: {k} {a}"
            for k, a in (unused_exceptions(policy, args.scope) if args.scope else [])
        ]
        if args.strict and args.scope in FATAL_STALE_SCOPES:
            problems = problems + stale
        else:
            for line in stale:
                print(f"WARN: {line}", file=sys.stderr)
    else:
        tsv_path = pathlib.Path(args.path or DEFAULT_PATH)
        target_label = str(tsv_path)
        problems, checked_count = check_tsv(tsv_path, policy)

    if args.json:
        print(json.dumps({
            "policy_version": policy["policy_version"],
            "policy_sha256": policy["sha256"],
            "target": target_label,
            "checked": checked_count,
            "ok": not problems,
            "problems": problems,
        }, indent=2, sort_keys=True))

    for p in problems:
        print(p, file=sys.stderr)
    if not problems:
        print(
            f"{target_label}: {checked_count} component license(s) OK "
            f"(policy v{policy['policy_version']})",
            file=sys.stderr,
        )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
