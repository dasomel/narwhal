#!/bin/bash
set -euo pipefail

# =============================================================================
# promote-upgrade-bundle.sh — dev -> staged -> production promotion gate for
#                              air-gap upgrade bundles (narwhal#45, narwhal#53)
#
# Enforces the canonical configs/license-policy.json policy shared with CI,
# verifies the staged SBOM/evidence artifacts (mandatory, D6), records an append-only audit log (promotion-log.jsonl),
# and preserves promoted-previous/ for 1-step rollback.
#
# USAGE:
#   promote-upgrade-bundle.sh --approved-by <name> [--bundle <dir>] [--policy <file>] [--allow-missing-sbom]
#   promote-upgrade-bundle.sh --rollback --approved-by <name> [--bundle <dir>]
#
# SBOM REQUIREMENT (narwhal#53, D6): staged SBOMs + sbom-evidence.json are mandatory;
#   missing files block promotion. --allow-missing-sbom is the explicit, logged opt-out.
#
# FRESHNESS (#124): promotion (not --rollback, which does not run the verifier)
#   rejects a staged bundle whose created_at is older than
#   UPGRADE_BUNDLE_MAX_AGE_DAYS (default 90; must be 0 < N <= 3650, 0 is not a
#   "disable" value). Raising it to accept a stale-but-legitimate bundle must be
#   a deliberate, reviewed choice, e.g.:
#     UPGRADE_BUNDLE_MAX_AGE_DAYS=180 promote-upgrade-bundle.sh --approved-by <name>
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
# shellcheck source=../00-config.sh
source "${SCRIPT_DIR}/../00-config.sh"

BUNDLE="${AIRGAP_BUNDLE_DIR}"
POLICY="${REPO_ROOT}/configs/license-policy.json"
APPROVED_BY=""
ROLLBACK=0
REQUIRE_SBOM=0
ALLOW_MISSING_SBOM=0
SBOM_VERIFICATION="required"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle)       BUNDLE="$2"; shift 2 ;;
    --policy)       POLICY="$2"; shift 2 ;;
    --approved-by)  APPROVED_BY="$2"; shift 2 ;;
    --require-sbom) shift ;;   # default since D6; accepted for older callers
    --allow-missing-sbom) ALLOW_MISSING_SBOM=1; shift ;;
    --rollback)     ROLLBACK=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${APPROVED_BY}" ]]; then
  echo "ERROR: --approved-by <name> is required — a promotion/rollback with no recorded" >&2
  echo "       approver defeats the point of an approval log." >&2
  exit 1
fi

BUNDLE_ROOT="${BUNDLE}/upgrade-bundle"
LOG_FILE="${BUNDLE_ROOT}/promotion-log.jsonl"
mkdir -p "${BUNDLE_ROOT}"

log_entry() {
  # $1=action $2=manifest-path $3=policy-path [$4=license-diff-json-path]
  python3 - "$1" "$2" "$3" "${APPROVED_BY}" "${LOG_FILE}" "${4:-}" "${SBOM_VERIFICATION}" <<'PYEOF'
import hashlib, json, sys, datetime
from pathlib import Path

action, manifest_path, policy_path, approved_by, log_file, diff_path, sbom_verification = sys.argv[1:8]
digests = None
bundle_id = None
target_version = None
policy_version = None
policy_sha256 = None

if policy_path and Path(policy_path).is_file():
    try:
        raw = Path(policy_path).read_bytes()
        policy_sha256 = "sha256:" + hashlib.sha256(raw).hexdigest()
        policy_version = json.loads(raw.decode("utf-8")).get("policy_version")
    except Exception:
        pass

if manifest_path and manifest_path != "null":
    try:
        with open(manifest_path, encoding="utf-8") as f:
            doc = json.load(f)
            bundle_id = doc.get("bundle_id")
            target_version = doc.get("target_version")
            digests = {a["name"]: a.get("digest") for a in doc.get("artifacts", []) if "name" in a}
    except Exception:
        pass

license_diff = None
if diff_path and Path(diff_path).is_file():
    counts = json.loads(Path(diff_path).read_text(encoding="utf-8")).get("counts", {})
    license_diff = {k: counts.get(k) for k in ("new_forbidden_licenses", "new_copyleft_licenses", "new_unreviewed_licenses")}

entry = {
    "action": action,
    "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "approved_by": approved_by,
    "bundle_id": bundle_id,
    "target_version": target_version,
    "policy_version": policy_version,
    "policy_sha256": policy_sha256,
    "digests": digests,
    "license_diff": license_diff,
    "sbom_verification": sbom_verification,
}
with open(log_file, "a", encoding="utf-8") as f:
    f.write(json.dumps(entry, sort_keys=True) + "\n")
PYEOF
}

if [[ "${ROLLBACK}" -eq 1 ]]; then
  if [[ ! -d "${BUNDLE_ROOT}/promoted-previous" ]]; then
    echo "ERROR: no promoted-previous/ to roll back to." >&2
    exit 1
  fi
  tmp="${BUNDLE_ROOT}/.promoted-swap-tmp"
  rm -rf "${tmp}"
  mv "${BUNDLE_ROOT}/promoted" "${tmp}"
  mv "${BUNDLE_ROOT}/promoted-previous" "${BUNDLE_ROOT}/promoted"
  mv "${tmp}" "${BUNDLE_ROOT}/promoted-previous"

  SBOM_VERIFICATION="n/a"
  log_entry "rollback" "${BUNDLE_ROOT}/promoted/upgrade-bundle.json" "${POLICY}"
  echo "Rolled back upgrade bundle. promoted/ now matches prior promoted-previous/."
  exit 0
fi

STAGED_DIR="${BUNDLE_ROOT}/staged"
STAGED_MANIFEST="${STAGED_DIR}/upgrade-bundle.json"
if [[ ! -f "${STAGED_MANIFEST}" ]]; then
  echo "ERROR: ${STAGED_MANIFEST} not found — stage a candidate bundle first." >&2
  exit 1
fi

# D6 (narwhal#53): SBOM verification is mandatory by default. The earlier "only when
# the staged files exist" rule was fail-open: deleting sbom*.json / sbom-evidence.json
# from staged/ promoted the bundle with no SBOM check, and keying the requirement on
# the manifest alone would let the same edit drop it. Cost: every promotion needs staged
# SBOMs + evidence. Escape hatch: --allow-missing-sbom (a deliberate, reviewed choice;
# it is recorded as sbom_verification=skipped in promotion-log.jsonl). --require-sbom
# is kept as an explicit no-op for older callers.
if [[ "${ALLOW_MISSING_SBOM}" -eq 1 ]]; then
  REQUIRE_SBOM=0
  SBOM_VERIFICATION="skipped"
  echo "WARN: --allow-missing-sbom: SBOM/evidence verification is skipped unless the files are staged." >&2
else
  REQUIRE_SBOM=1
  SBOM_VERIFICATION="required"
fi

# Validate staged manifest schema and canonical license policy
VERIFY_ERR="$(mktemp)"
trap 'rm -f "${VERIFY_ERR}"' EXIT
SBOM_BIND=()
if [[ "${REQUIRE_SBOM}" -eq 1 || -f "${STAGED_DIR}/sbom.cdx.json" || -f "${STAGED_DIR}/sbom.spdx.json" || -f "${STAGED_DIR}/sbom-evidence.json" ]]; then
  SBOM_BIND=(--sbom-dir "${STAGED_DIR}")
fi
if ! python3 "${SCRIPT_DIR}/verify-upgrade-bundle.py" \
    --manifest "${STAGED_MANIFEST}" \
    ${SBOM_BIND[@]+"${SBOM_BIND[@]}"} \
    --policy "${POLICY}" \
    --max-age-days "${UPGRADE_BUNDLE_MAX_AGE_DAYS:-90}" 2> "${VERIFY_ERR}"; then
  cat "${VERIFY_ERR}" >&2
  if grep -q ' old (max ' "${VERIFY_ERR}"; then
    echo "HINT: bundle exceeds the age ceiling (UPGRADE_BUNDLE_MAX_AGE_DAYS, default 90)." >&2
    echo "      To accept an older bundle set UPGRADE_BUNDLE_MAX_AGE_DAYS=<days> (0 < days <= 3650;" >&2
    echo "      0 is NOT allowed). This must be a deliberate, reviewed choice." >&2
  fi
  echo "ERROR: staged upgrade bundle failed schema/policy verification." >&2
  exit 1
fi

# Verify staged SBOMs and evidence when present or when --require-sbom is set
STAGED_CDX="${STAGED_DIR}/sbom.cdx.json"
STAGED_SPDX="${STAGED_DIR}/sbom.spdx.json"
STAGED_EVIDENCE="${STAGED_DIR}/sbom-evidence.json"
# D24 (narwhal#953): this call has no --bundle on purpose. staged/ holds only upgrade-bundle.json
# plus the SBOM files and evidence (checked above), never charts/apt/bin/manifests/manifest.txt,
# so the artifact <-> SBOM comparison (--bundle, D12/D23) has nothing to read here; it runs where
# the artifacts live, in 09-verify-bundle-completeness.sh. Do not point --bundle at ${BUNDLE}:
# nothing proves the staged SBOM describes that tree, so it would compare the wrong bundle.
if [[ "${REQUIRE_SBOM}" -eq 1 || -f "${STAGED_CDX}" || -f "${STAGED_SPDX}" || -f "${STAGED_EVIDENCE}" ]]; then
  if ! python3 "${SCRIPT_DIR}/verify-sbom-evidence.py" \
      --sbom-cdx "${STAGED_CDX}" \
      --sbom-spdx "${STAGED_SPDX}" \
      --evidence "${STAGED_EVIDENCE}" \
      --policy "${POLICY}"; then
    echo "ERROR: staged SBOM/evidence failed verification." >&2
    exit 1
  fi
fi

# D4 (narwhal#53): license diff of staged vs the currently promoted bundle, run through
# the same configs/license-policy.json. A new forbidden/unreviewed license blocks
# promotion (diff --fail-on-forbidden); new copyleft is not a block but is recorded in
# promotion-log.jsonl for the reviewer. Cost: the first promotion has no baseline, so it
# relies on the staged-manifest policy check above and logs license_diff=null. Escape
# hatch: add a reviewed exception to configs/license-policy.json, never skip the diff.
LICENSE_DIFF=""
if [[ -f "${BUNDLE_ROOT}/promoted/upgrade-bundle.json" ]]; then
  LICENSE_DIFF="$(mktemp)"
  trap 'rm -f "${VERIFY_ERR}" "${LICENSE_DIFF}"' EXIT
  diff_rc=0
  python3 "${SCRIPT_DIR}/diff-upgrade-bundle.py" \
      --current "${BUNDLE_ROOT}/promoted/upgrade-bundle.json" \
      --new "${STAGED_MANIFEST}" --policy "${POLICY}" \
      --fail-on-forbidden --json > "${LICENSE_DIFF}" || diff_rc=$?
  if [[ "${diff_rc}" -ne 0 ]]; then
    echo "ERROR: upgrade license diff blocked promotion (new forbidden/unreviewed license, or diff failed; rc=${diff_rc})." >&2
    exit 1
  fi
fi

if [[ -d "${BUNDLE_ROOT}/promoted" ]]; then
  rm -rf "${BUNDLE_ROOT}/promoted-previous"
  mv "${BUNDLE_ROOT}/promoted" "${BUNDLE_ROOT}/promoted-previous"
fi

cp -r "${STAGED_DIR}" "${BUNDLE_ROOT}/promoted"

# Mark promotion_stage as production in promoted manifest
python3 - "${BUNDLE_ROOT}/promoted/upgrade-bundle.json" <<'PYEOF'
import json, sys
path = sys.argv[1]
with open(path, "r+", encoding="utf-8") as f:
    doc = json.load(f)
    doc["promotion_stage"] = "production"
    f.seek(0)
    json.dump(doc, f, indent=2)
    f.truncate()
PYEOF

log_entry "promote" "${BUNDLE_ROOT}/promoted/upgrade-bundle.json" "${POLICY}" "${LICENSE_DIFF}"
echo "Promoted upgrade bundle: staged/ -> promoted/ (stage: production)."
echo "Audit Log: ${LOG_FILE}"
