#!/usr/bin/env python3
"""Pin staged security DB provenance/integrity verification before promotion."""
import copy
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
FILES = {
    "fetch": ROOT / "scripts/airgap/lib/fetch-security-db.sh",
    "promote": ROOT / "scripts/airgap/lib/promote-security-db.sh",
    "verifier": ROOT / "scripts/airgap/lib/verify-security-db-bundle.py",
    "schema": ROOT / "schemas/security-db-manifest-1.0.schema.json",
    "reg": ROOT / "scripts/test/regression-check-kakao.sh",
    "images": ROOT / "scripts/airgap/images.txt",
}


VERIFY = 'python3 "${SCRIPT_DIR}/verify-security-db-bundle.py"'


def check_promote(promote: str) -> list[str]:
    errors: list[str] = []
    cp = promote.find('cp -r "${SECDB_DIR}/staged" "${SECDB_DIR}/promoted"')
    blocks = list(re.finditer(r"if ! (?P<call>[^\n]*" + re.escape(VERIFY) + r"[^;]*?); then\n(?P<body>.*?)\nfi\b", promote, re.S))
    staged = next((m for m in blocks if '--root "${SECDB_DIR}/staged"' in m["call"]), None)
    promoted = next((m for m in blocks if '--root "${SECDB_DIR}/promoted"' in m["call"]), None)
    if not staged or cp < 0 or staged.end() > cp or '--list "${LIST_FILE}"' not in staged["call"] \
            or '--max-age-days "${SLO_DAYS}"' not in staged["call"]:
        errors.append("promotion must invoke the bundle verifier on staged with the SLO")
    else:
        if re.search(r"\|\|", staged["call"]) or not re.search(r"^\s*exit 1\s*$", staged["body"], re.M):
            errors.append("promotion verifier failure must stop promotion")
        if "env -u AIRGAP_SECDB_SIZE_FLOOR_MODE" not in staged["call"]:
            errors.append("promotion verifier must unset AIRGAP_SECDB_SIZE_FLOOR_MODE")
    if not promoted or promoted.start() < cp or '--list "${LIST_FILE}"' not in promoted["call"]:
        errors.append("promoted bundle must be verified after copy")
    else:
        if not re.search(r"^\s*exit 1\s*$", promoted["body"], re.M) or re.search(r"\|\|", promoted["call"]):
            errors.append("promoted verifier failure must exit non-zero")
        if "env -u AIRGAP_SECDB_SIZE_FLOOR_MODE" not in promoted["call"]:
            errors.append("promotion verifier must unset AIRGAP_SECDB_SIZE_FLOOR_MODE")
        if re.search(r"\brm\b", promoted["body"]):
            errors.append("promoted verification failure must never delete anything")
        if 'mv "${SECDB_DIR}/promoted" "${SECDB_DIR}/promoted-failed-' not in promoted["body"]:
            errors.append("promoted verification failure must quarantine promoted/ with mv")
    if 'LIST_FILE="${SCRIPT_DIR}/../security-db.txt"' not in promote or '--list)         LIST_FILE="$2"' not in promote:
        errors.append("promotion --list must default to security-db.txt and accept override")
    return errors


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
    errors.extend(check_promote(promote))
    for token in ("verify_oci_artifact", "COMPATIBILITY_MATRIX", "stale fetched_at", "duplicate JSON key"):
        if token not in verifier:
            errors.append(f"bundle verifier missing required check: {token}")
    try:
        sdoc = json.loads(schema)
        top_req = set(sdoc.get("required", []))
        art_req = set(sdoc["properties"]["artifacts"]["items"].get("required", []))
    except (ValueError, KeyError, TypeError, AttributeError):
        top_req, art_req = set(), set()
    if not {"schema_version", "scanner"} <= top_req:
        errors.append("manifest schema must require top-level schema_version and scanner")
    if not {"schema_version", "created_at"} <= art_req:
        errors.append("manifest schema must require per-artifact schema_version and created_at")
    pin = re.search(r"(?:^|/)trivy:([0-9]+\.[0-9]+\.[0-9]+)$", texts["images"], re.M)
    if not pin or f'("trivy", "{pin.group(1)}")' not in verifier:
        errors.append("COMPATIBILITY_MATRIX must include the pinned Trivy version from images.txt")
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
    ("verifier failure no longer exits", "promote", '  echo "       fetch-security-db.sh or repair the bundle before promoting." >&2\n  exit 1', '  echo "       fetch-security-db.sh or repair the bundle before promoting." >&2\n  :',
     "promotion verifier failure must stop promotion"),
    ("verifier failure swallowed with || true", "promote", '--max-age-days "${SLO_DAYS}"; then', '--max-age-days "${SLO_DAYS}" || true; then',
     "promotion verifier failure must stop promotion"),
    ("verify block moved after cp", "promote", "", "",
     "promotion must invoke the bundle verifier on staged with the SLO"),
    ("remove promotion verifier", "promote", 'if ! env -u AIRGAP_SECDB_SIZE_FLOOR_MODE python3 "${SCRIPT_DIR}/verify-security-db-bundle.py" \\\n  --root "${SECDB_DIR}/staged"', 'if ! true \\\n  --root "${SECDB_DIR}/staged"',
     "promotion must invoke the bundle verifier on staged with the SLO"),
    ("staged verifier inherits floor mode", "promote", 'if ! env -u AIRGAP_SECDB_SIZE_FLOOR_MODE python3 "${SCRIPT_DIR}/verify-security-db-bundle.py" \\\n  --root "${SECDB_DIR}/staged"', 'if ! python3 "${SCRIPT_DIR}/verify-security-db-bundle.py" \\\n  --root "${SECDB_DIR}/staged"',
     "promotion verifier must unset AIRGAP_SECDB_SIZE_FLOOR_MODE"),
    ("promoted verifier inherits floor mode", "promote", 'if ! env -u AIRGAP_SECDB_SIZE_FLOOR_MODE python3 "${SCRIPT_DIR}/verify-security-db-bundle.py" \\\n  --root "${SECDB_DIR}/promoted"', 'if ! python3 "${SCRIPT_DIR}/verify-security-db-bundle.py" \\\n  --root "${SECDB_DIR}/promoted"',
     "promotion verifier must unset AIRGAP_SECDB_SIZE_FLOOR_MODE"),
    ("drop post-copy verification", "promote", '--root "${SECDB_DIR}/promoted" --list', '--root "${SECDB_DIR}/staged" --list',
     "promoted bundle must be verified after copy"),
    ("post-copy failure no longer exits", "promote", '  mv "${SECDB_DIR}/promoted" "${SECDB_DIR}/promoted-failed-$(date -u +%Y%m%dT%H%M%SZ)"\n  exit 1', '  mv "${SECDB_DIR}/promoted" "${SECDB_DIR}/promoted-failed-$(date -u +%Y%m%dT%H%M%SZ)"\n  :',
     "promoted verifier failure must exit non-zero"),
    ("post-copy failure deletes promoted", "promote", '  mv "${SECDB_DIR}/promoted" "${SECDB_DIR}/promoted-failed-$(date -u +%Y%m%dT%H%M%SZ)"\n  exit 1', '  mv "${SECDB_DIR}/promoted" "${SECDB_DIR}/promoted-failed-$(date -u +%Y%m%dT%H%M%SZ)"\n  rm -rf "${SECDB_DIR}/promoted-failed-x"\n  exit 1',
     "promoted verification failure must never delete anything"),
    ("post-copy failure leaves unverified promoted in place", "promote", '  mv "${SECDB_DIR}/promoted" "${SECDB_DIR}/promoted-failed-$(date -u +%Y%m%dT%H%M%SZ)"\n', '',
     "promoted verification failure must quarantine promoted/ with mv"),
    ("drop --list override", "promote", '--list)         LIST_FILE="$2"; shift 2 ;;', '--list)         shift 2 ;;',
     "promotion --list must default to security-db.txt and accept override"),
    ("verifier token removed", "verifier", "duplicate JSON key", "dup JSON key",
     "bundle verifier missing required check: duplicate JSON key"),
    ("schema drops required scanner", "schema", '    "scanner",\n    "artifacts"', '    "artifacts"',
     "manifest schema must require top-level schema_version and scanner"),
    ("matrix lacks pinned trivy", "verifier", '("trivy", "0.76.1")', '("trivy", "0.0.0")',
     "COMPATIBILITY_MATRIX must include the pinned Trivy version from images.txt"),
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
            if name == "verify block moved after cp":
                text = mutated[key]
                blk = re.search(r"if ! [^\n]*verify-security-db-bundle\.py.*?--root \"\$\{SECDB_DIR\}/staged\".*?\nfi\n\n", text, re.S)
                cp_line = 'cp -r "${SECDB_DIR}/staged" "${SECDB_DIR}/promoted"\n'
                if not blk or cp_line not in text:
                    print(f"FAIL: mutation anchor missing: {name}", file=sys.stderr)
                    return 1
                text = text.replace(blk.group(0), "", 1)
                mutated[key] = text.replace(cp_line, cp_line + blk.group(0), 1)
            elif old not in mutated[key]:
                print(f"FAIL: mutation anchor missing: {name}", file=sys.stderr)
                return 1
            else:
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
