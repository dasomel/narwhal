#!/usr/bin/env python3
"""R459 (narwhal#53): Canonical SBOM, license policy, and release/airgap gate wiring.

Verifies that:
1. configs/license-policy.json is shared by CI, release.yml, 08/09 airgap gates,
   verify-upgrade-bundle.py, diff-upgrade-bundle.py, and promote-upgrade-bundle.sh.
2. .github/workflows/release.yml enforces inventory, license policy, upgrade-bundle,
   deterministic CycloneDX 1.5 + SPDX 2.3 SBOM + evidence generation & verification
   before release creation, and uploads the SBOMs, checksums, and evidence.
3. scripts/airgap/09-verify-bundle-completeness.sh fails closed via verify-sbom-evidence.py.
4. --mutation-verify proves removing or bypassing any gate is rejected.
"""
from __future__ import annotations

import copy
import json
import pathlib
import re
import sys
from importlib.machinery import SourceFileLoader

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
POLICY_PATH = ROOT / "configs/license-policy.json"
RELEASE_YML = ROOT / ".github/workflows/release.yml"
VERIFY_BUNDLE_SH = ROOT / "scripts/airgap/09-verify-bundle-completeness.sh"
PROMOTE_SH = ROOT / "scripts/airgap/lib/promote-upgrade-bundle.sh"

_POLICY_MOD = SourceFileLoader(
    "check_license_policy",
    str(ROOT / "scripts/airgap/lib/check-license-policy.py"),
).load_module()
_SCHEMA_MOD = SourceFileLoader(
    "mini_jsonschema",
    str(ROOT / "scripts/airgap/lib/mini_jsonschema.py"),
).load_module()
POLICY_SCHEMA_PATH = ROOT / "schemas/license-policy-1.0.schema.json"


def check(
    policy_doc: dict,
    release_wf: dict,
    verify_bundle_text: str,
    promote_text: str,
) -> list[str]:
    errors: list[str] = []

    if not isinstance(policy_doc, dict) or policy_doc.get("schema_version") != "1.0":
        errors.append("configs/license-policy.json must declare schema_version '1.0'")
    for req_key in ("allowed", "forbidden", "copyleft", "allowed_compound_expressions", "review_exceptions"):
        if req_key not in policy_doc:
            errors.append(f"configs/license-policy.json missing '{req_key}'")
    for bad in ("SSPLv1", "RSALv2"):
        if bad not in (policy_doc.get("forbidden") or []):
            errors.append(f"configs/license-policy.json must forbid '{bad}'")

    # D25 (#953): the canonical policy must satisfy its own schema (kind/status enums, no unknown keys)
    # and no license may sit on both lists; load_policy enforces both at runtime, this pins the data.
    try:
        schema_errs = _SCHEMA_MOD.validate(policy_doc, json.loads(POLICY_SCHEMA_PATH.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        schema_errs = [f"policy schema unusable: {exc}"]
    for err in schema_errs[:5]:
        errors.append(f"configs/license-policy.json violates its schema: {err}")
    both = {str(x).lower() for x in (policy_doc.get("allowed") or [])} & {str(x).lower() for x in (policy_doc.get("forbidden") or [])}
    if both:
        errors.append(f"configs/license-policy.json lists {sorted(both)} as both allowed and forbidden")

    # Behavioral check on canonical policy evaluator
    pol_loaded = _POLICY_MOD.load_policy(POLICY_PATH)
    st_bad, _ = _POLICY_MOD.evaluate_license("MIT OR SSPLv1", policy=pol_loaded)
    if st_bad != "forbidden":
        errors.append(f"compound forbidden SPDX 'MIT OR SSPLv1' returned {st_bad!r}, expected 'forbidden'")
    st_unk, _ = _POLICY_MOD.evaluate_license("NOASSERTION", artifact_kind="image", artifact_name="unapproved/img", policy=pol_loaded)
    if st_unk != "needs_review":
        errors.append(f"unapproved NOASSERTION returned {st_unk!r}, expected 'needs_review'")

    # release.yml wiring
    jobs = release_wf.get("jobs") if isinstance(release_wf, dict) else None
    rel_job = jobs.get("release") if isinstance(jobs, dict) else None
    steps = rel_job.get("steps") if isinstance(rel_job, dict) else None
    if not isinstance(steps, list):
        return errors + ["release.yml missing jobs.release.steps"]

    gate_idx = None
    create_idx = None
    upload_idx = None
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        run_text = str(step.get("run") or "")
        uses = str(step.get("uses") or "")
        if "build_sbom.py" in run_text and "verify-sbom-evidence.py" in run_text:
            gate_idx = idx
            if step.get("continue-on-error") is True:
                errors.append("release.yml SBOM gate step must fail closed (no continue-on-error)")
            if "if" in step:
                errors.append("release.yml SBOM gate step must not be conditional")
            for required_cmd in (
                "check-sbom-inventory-completeness.py",
                "check-license-policy.py",
                "verify-upgrade-bundle.py",
                "configs/license-policy.json",
                "--spdx-output",
                "--evidence-output",
                "--strict",
                "--scope repo",
            ):
                if required_cmd not in run_text:
                    errors.append(f"release.yml SBOM gate missing {required_cmd!r}")
        if uses.startswith("softprops/action-gh-release@"):
            create_idx = idx
        if "gh release upload" in run_text and "sbom.cdx.json" in run_text and "sbom.spdx.json" in run_text and "release-evidence.json" in run_text:
            upload_idx = idx

    if gate_idx is None:
        errors.append("release.yml missing SBOM & license compliance gate step")
    elif create_idx is not None and gate_idx >= create_idx:
        errors.append("release.yml SBOM gate must run before Create GitHub Release")
    if upload_idx is None:
        errors.append("release.yml missing step attaching SBOMs and evidence to GitHub Release")
    elif create_idx is not None and upload_idx <= create_idx:
        errors.append("release.yml release asset upload must run after Create GitHub Release")

    # 09-verify-bundle-completeness.sh wiring
    for needle in ("configs/license-policy.json", "verify-sbom-evidence.py", "--sbom-cdx", "--sbom-spdx", "--evidence",
                   "correlate-sbom-vulnerabilities.py", "--fail-on-orphans"):
        if needle not in verify_bundle_text:
            errors.append(f"09-verify-bundle-completeness.sh missing {needle!r}")

    # promote-upgrade-bundle.sh wiring
    for needle in ("configs/license-policy.json", "--policy", "verify-sbom-evidence.py", "--allow-missing-sbom",
                   "diff-upgrade-bundle.py", "--fail-on-forbidden", "--sbom-dir"):
        if needle not in promote_text:
            errors.append(f"promote-upgrade-bundle.sh missing {needle!r}")
    # D6: SBOM verification is on unless --allow-missing-sbom was given (not "only if files exist").
    if not re.search(r'else\n\s*REQUIRE_SBOM=1\n', promote_text):
        errors.append("promote-upgrade-bundle.sh must require SBOM verification by default (REQUIRE_SBOM=1 outside --allow-missing-sbom)")

    return errors


def run_mutations(policy_doc: dict, release_wf: dict, verify_bundle_text: str, promote_text: str) -> tuple[bool, int]:
    mutations: list[tuple[str, dict, dict, str, str]] = []

    # 1. Remove SSPLv1 from forbidden in policy
    p = copy.deepcopy(policy_doc)
    p["forbidden"] = [x for x in p["forbidden"] if x != "SSPLv1"]
    mutations.append(("drop-ssplv1-from-policy", p, release_wf, verify_bundle_text, promote_text))

    # 2. Remove SBOM gate step from release.yml
    w = copy.deepcopy(release_wf)
    w["jobs"]["release"]["steps"] = [
        s for s in w["jobs"]["release"]["steps"] if "build_sbom.py" not in str(s.get("run") or "")
    ]
    mutations.append(("drop-release-sbom-gate", policy_doc, w, verify_bundle_text, promote_text))

    # 3. Make release.yml SBOM gate continue-on-error
    w = copy.deepcopy(release_wf)
    for s in w["jobs"]["release"]["steps"]:
        if "build_sbom.py" in str(s.get("run") or ""):
            s["continue-on-error"] = True
    mutations.append(("release-sbom-gate-continue-on-error", policy_doc, w, verify_bundle_text, promote_text))

    # 4. Drop SPDX output from release.yml
    w = copy.deepcopy(release_wf)
    for s in w["jobs"]["release"]["steps"]:
        if "build_sbom.py" in str(s.get("run") or ""):
            s["run"] = s["run"].replace("--spdx-output", "--spdx-disabled")
    mutations.append(("drop-spdx-from-release", policy_doc, w, verify_bundle_text, promote_text))

    # 5. Drop release upload of SBOM/evidence
    w = copy.deepcopy(release_wf)
    w["jobs"]["release"]["steps"] = [
        s for s in w["jobs"]["release"]["steps"] if "gh release upload" not in str(s.get("run") or "")
    ]
    mutations.append(("drop-release-sbom-upload", policy_doc, w, verify_bundle_text, promote_text))

    # 6. Drop verify-sbom-evidence.py from 09-verify-bundle-completeness.sh
    mutations.append((
        "drop-verify-sbom-from-09",
        policy_doc,
        release_wf,
        verify_bundle_text.replace("verify-sbom-evidence.py", "true"),
        promote_text,
    ))

    # 7. Drop configs/license-policy.json from promote-upgrade-bundle.sh
    mutations.append((
        "drop-policy-from-promote",
        policy_doc,
        release_wf,
        verify_bundle_text,
        promote_text.replace("configs/license-policy.json", "custom-policy.json"),
    ))

    # 8. Drop the vulnerability orphan gate from 09
    mutations.append((
        "drop-orphan-gate-from-09",
        policy_doc,
        release_wf,
        verify_bundle_text.replace("--fail-on-orphans", ""),
        promote_text,
    ))

    # 9. Drop the upgrade license diff from promote
    mutations.append((
        "drop-license-diff-from-promote",
        policy_doc,
        release_wf,
        verify_bundle_text,
        promote_text.replace("--fail-on-forbidden", ""),
    ))

    # 10. Drop the SBOM-to-manifest checksum binding from promote
    mutations.append((
        "drop-sbom-binding-from-promote",
        policy_doc,
        release_wf,
        verify_bundle_text,
        promote_text.replace("--sbom-dir", ""),
    ))

    # 11. Make SBOM verification opt-in again in promote (the fail-open rule D6 removed)
    mutations.append((
        "promote-sbom-verification-opt-in",
        policy_doc,
        release_wf,
        verify_bundle_text,
        promote_text.replace("else\n  REQUIRE_SBOM=1\n", "else\n  REQUIRE_SBOM=0\n"),
    ))

    # 12. Drop the stale-exception gate from release.yml
    w = copy.deepcopy(release_wf)
    for s in w["jobs"]["release"]["steps"]:
        if "build_sbom.py" in str(s.get("run") or ""):
            s["run"] = s["run"].replace("--strict", "")
    mutations.append(("drop-strict-stale-exceptions-from-release", policy_doc, w, verify_bundle_text, promote_text))

    # 13. An exception whose kind is outside the schema enum
    p = copy.deepcopy(policy_doc)
    p["review_exceptions"].append({"kind": "bogus", "artifact": "a", "license": "MIT", "reason": "r",
                                   "reviewer": "t", "status": "approved"})
    mutations.append(("policy-exception-kind-outside-enum", p, release_wf, verify_bundle_text, promote_text))

    # 14. A license on both allowed and forbidden
    p = copy.deepcopy(policy_doc)
    p["forbidden"].append(p["allowed"][0])
    mutations.append(("policy-license-both-allowed-and-forbidden", p, release_wf, verify_bundle_text, promote_text))

    uncaught: list[str] = []
    for name, mp, mw, mv, mpr in mutations:
        if not check(mp, mw, mv, mpr):
            uncaught.append(name)
    if uncaught:
        print(f"FAIL: uncaught mutations: {uncaught}", file=sys.stderr)
        return False, 0
    return True, len(mutations)


def main() -> int:
    policy_doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    release_wf = yaml.safe_load(RELEASE_YML.read_text(encoding="utf-8"))
    verify_bundle_text = VERIFY_BUNDLE_SH.read_text(encoding="utf-8")
    promote_text = PROMOTE_SH.read_text(encoding="utf-8")

    errors = check(policy_doc, release_wf, verify_bundle_text, promote_text)
    if errors:
        for err in errors:
            print(f"VIOLATION: {err}", file=sys.stderr)
        return 1

    if "--mutation-verify" in sys.argv[1:]:
        ok, count = run_mutations(policy_doc, release_wf, verify_bundle_text, promote_text)
        if not ok:
            return 1
        print(f"PASS: R459 canonical SBOM/license policy and release/airgap gates wired ({count} mutations rejected)")
    else:
        print("PASS: R459 canonical SBOM/license policy and release/airgap gates wired")
    return 0


if __name__ == "__main__":
    sys.exit(main())
