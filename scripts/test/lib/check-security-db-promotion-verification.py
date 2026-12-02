#!/usr/bin/env python3
"""Pin staged security DB provenance/integrity verification before promotion."""
import copy
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
FILES = {
    "fetch": ROOT / "scripts/airgap/lib/fetch-security-db.sh",
    "promote": ROOT / "scripts/airgap/lib/promote-security-db.sh",
    "verifier": ROOT / "scripts/airgap/lib/verify-security-db-bundle.py",
    "schema": ROOT / "schemas/security-db-manifest-1.0.schema.json",
    "reg": ROOT / "scripts/test/regression-check-kakao.sh",
}


def check(texts: dict[str, str]) -> list[str]:
    errors: list[str] = []
    fetch = texts["fetch"]
    promote = texts["promote"]
    verifier = texts["verifier"]
    schema = texts["schema"]
    if '--extract-layout-meta "${dest}" "${tag}"' not in fetch or '"created_at": created_at' not in fetch:
        errors.append("fetch must record OCI created_at provenance")
    if '"schema_version": int(schema_version)' not in fetch:
        errors.append("fetch must record OCI schema_version provenance")
    if '"scanner": {"name": "trivy", "version": sys.argv[3]}' not in fetch:
        errors.append("fetch manifest must record the pinned Trivy scanner version")
    verifier_call = '"${SCRIPT_DIR}/verify-security-db-bundle.py"'
    if verifier_call not in promote or "--root \"${SECDB_DIR}/staged\" --max-age-days \"${SLO_DAYS}\"" not in promote:
        errors.append("promotion must invoke the bundle verifier on staged with the SLO")
    elif promote.index(verifier_call) > promote.index('cp -r "${SECDB_DIR}/staged"'):
        errors.append("bundle verification must precede copying staged to promoted")
    for token in ("verify_oci_artifact", "COMPATIBILITY_MATRIX", "stale fetched_at", "duplicate JSON key"):
        if token not in verifier:
            errors.append(f"bundle verifier missing required check: {token}")
    if '"schema_version"' not in schema or '"created_at"' not in schema or '"scanner"' not in schema:
        errors.append("manifest schema must require schema version, scanner, and upstream creation time")
    reg = texts["reg"]
    if "check R446 " not in reg or "check-security-db-promotion-verification.py --mutation-verify" not in reg:
        errors.append("regression-check-kakao.sh must register R446 with --mutation-verify")
    return errors


MUTATIONS = [
    ("drop OCI creation metadata", "fetch", '"created_at": created_at', '"fetched_at": fetched_at',
     "fetch must record OCI created_at provenance"),
    ("drop DB schema metadata", "fetch", '"schema_version": int(schema_version),', '"digest": digest,',
     "fetch must record OCI schema_version provenance"),
    ("drop scanner version", "fetch", '"scanner": {"name": "trivy", "version": sys.argv[3]},', '"artifacts": entries,',
     "fetch manifest must record the pinned Trivy scanner version"),
    ("remove promotion verifier", "promote", 'if ! python3 "${SCRIPT_DIR}/verify-security-db-bundle.py" \\\n  --root "${SECDB_DIR}/staged" --max-age-days "${SLO_DAYS}"; then', 'if true; then',
     "promotion must invoke the bundle verifier on staged with the SLO"),
]


def main() -> int:
    texts = {key: path.read_text(encoding="utf-8") for key, path in FILES.items()}
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new, reason in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if old not in mutated[key]:
                print(f"FAIL: mutation anchor missing: {name}", file=sys.stderr)
                return 1
            mutated[key] = mutated[key].replace(old, new, 1)
            got = check(mutated)
            if reason not in got:
                print(f"FAIL: mutation not rejected for expected reason ({name}): {got}", file=sys.stderr)
                return 1
        suite = subprocess.run(
            [sys.executable, str(FILES["verifier"]), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        if suite.returncode:
            print("FAIL: verifier behavior fixtures failed\n" + suite.stdout + suite.stderr, file=sys.stderr)
            return 1
        print(f"PASS: R446 promotion verification ({len(MUTATIONS)} mutations rejected); verifier OCI/freshness fixtures passed")
        return 0
    print("PASS: R446 promotion verification and manifest provenance")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
