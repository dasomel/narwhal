#!/usr/bin/env bash
# Shared activation check & recipient sync for encrypted backups (openbao-snapshot #757, etcd-snapshot #1178, gitea-backup #1207).
#
# D-OPENBAO-BACKUP-ACTIVATION: keep applying ConfigMap storage/openbao-backup-recipient a
# documented manual operator step rather than auto-applying a cert file from synced/staged
# repo directories during Phase 2. Reason: Vagrant synced_folder and stage-kakao-nodes.sh
# push configs/ to cluster VMs, so an operator mistaking *.key.pem for *.cert.pem would
# copy the private key onto master-1 before Phase 2 could reject it (weakening D-cms), and
# activation is per-cluster (D-fpr). Cost: every rebuild requires re-applying the public
# certificate (or running keygen for a new cluster). Escape hatch: Phase 2, verify-cluster,
# verify-backup, and Prometheus alerts surface missing/mismatched state loudly so the gap
# cannot stay silent.
#
# Safe under `set -euo pipefail`, `set -u`, and macOS bash 3.2. Never prints secret material.
# Output variables below are consumed by sourcing callers (`06-phase2-start.sh`, `verify-*.sh`).
# shellcheck disable=SC2034

# Checks whether CronJob <namespace>/<name> (default openbao-snapshot in storage; also
# etcd-snapshot in storage #1178, and gitea-backup in devtools #1207) is declared & active
# and whether ConfigMap <namespace>/openbao-backup-recipient matches pinned RECIPIENT_FPR.
# Sets:
#   OPENBAO_BACKUP_STATE         ok | degraded | absent | suspended | unknown | pending
#   OPENBAO_BACKUP_MSG           single-line human-readable status (no secrets)
#   OPENBAO_BACKUP_LAST_SUCCESS  CronJob status.lastSuccessfulTime (RFC3339 or empty)
#   OPENBAO_BACKUP_LAST_SCHEDULE CronJob status.lastScheduleTime (RFC3339 or empty)
# Returns:
#   0 = ok, absent, suspended, or pending (etcd-snapshot/gitea-backup: no successful run yet)
# For etcd-snapshot (8h) and gitea-backup (26h), "ok" also needs the S3 Secret and a recent success;
# the openbao-snapshot result still depends on the recipient alone.
#   1 = degraded (CronJob active, ConfigMap/Secret missing/invalid/stale/mismatch/unpinned)
#   2 = query or local tool error
openbao_backup_check_activation() {
  local cj="${1:-openbao-snapshot}"
  local ns="${2:-}"
  if [ -z "${ns}" ]; then
    case "${cj}" in
      gitea-backup) ns="devtools" ;;
      *) ns="storage" ;;
    esac
  fi
  OPENBAO_BACKUP_STATE="unknown"
  OPENBAO_BACKUP_MSG=""
  OPENBAO_BACKUP_LAST_SUCCESS=""
  OPENBAO_BACKUP_LAST_SCHEDULE=""

  local cj_json="" cm_json="" cj_meta="" cert_pem=""
  local suspend="" pinned_fpr="" success_age="" s3_secret="" rc=0
  local s3_secret_name="" max_age_s="" max_age_label=""

  cj_json=$(kubectl get cronjob "${cj}" -n "${ns}" --ignore-not-found -o json 2>/dev/null) || rc=$?
  if [ "${rc}" -ne 0 ]; then
    OPENBAO_BACKUP_MSG="unable to query CronJob ${ns}/${cj}"
    return 2
  fi
  if [ -z "${cj_json}" ]; then
    OPENBAO_BACKUP_STATE="absent"
    OPENBAO_BACKUP_MSG="CronJob ${ns}/${cj} is not present"
    return 0
  fi

  rc=0
  cj_meta=$(printf '%s' "${cj_json}" | python3 -c '
import json, sys, time
from datetime import datetime
try:
    cj = json.load(sys.stdin)
except Exception:
    sys.exit(2)
if not isinstance(cj, dict) or cj.get("kind") != "CronJob":
    sys.exit(2)
spec = cj.get("spec") or {}
suspend = "true" if spec.get("suspend") is True else "false"
fpr = ""
pod = (spec.get("jobTemplate") or {}).get("spec", {}).get("template", {}).get("spec", {})
for c in (pod.get("initContainers") or []) + (pod.get("containers") or []):
    for e in c.get("env") or []:
        if e.get("name") == "RECIPIENT_FPR":
            fpr = (e.get("value") or "").strip()
status = cj.get("status") or {}
ls = status.get("lastSuccessfulTime", "") or ""
lsc = status.get("lastScheduleTime", "") or ""
try:
    age = str(int(time.time() - datetime.fromisoformat(ls.replace("Z", "+00:00")).timestamp()))
except ValueError:
    age = ""
print(f"{suspend}|{fpr}|{ls}|{lsc}|{age}")
' 2>/dev/null) || rc=$?
  if [ "${rc}" -ne 0 ] || [ -z "${cj_meta}" ]; then
    OPENBAO_BACKUP_MSG="unable to parse CronJob ${ns}/${cj} metadata"
    return 2
  fi

  IFS='|' read -r suspend pinned_fpr OPENBAO_BACKUP_LAST_SUCCESS OPENBAO_BACKUP_LAST_SCHEDULE success_age <<EOF
${cj_meta}
EOF

  if [ "${suspend}" = "true" ]; then
    OPENBAO_BACKUP_STATE="suspended"
    OPENBAO_BACKUP_MSG="CronJob ${ns}/${cj} is suspended"
    return 0
  fi

  rc=0
  cm_json=$(kubectl get configmap openbao-backup-recipient -n "${ns}" --ignore-not-found -o json 2>/dev/null) || rc=$?
  if [ "${rc}" -ne 0 ]; then
    OPENBAO_BACKUP_MSG="unable to query ConfigMap ${ns}/openbao-backup-recipient"
    return 2
  fi
  if [ -z "${cm_json}" ]; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient is missing (${cj} pods cannot start)"
    return 1
  fi

  rc=0
  cert_pem=$(printf '%s' "${cm_json}" | python3 -c '
import json, sys
try:
    cm = json.load(sys.stdin)
except Exception:
    sys.exit(2)
val = (cm.get("data") or {}).get("recipient.pem", "")
if not isinstance(val, str):
    val = ""
sys.stdout.write(val)
' 2>/dev/null) || rc=$?
  if [ "${rc}" -ne 0 ]; then
    OPENBAO_BACKUP_MSG="unable to parse ConfigMap ${ns}/openbao-backup-recipient"
    return 2
  fi
  if [ -z "${cert_pem}" ]; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient key recipient.pem is missing or empty"
    return 1
  fi

  local has_priv="" begin_cnt="0" has_cert=""
  has_priv=$(printf '%s\n' "${cert_pem}" | grep -F 'PRIVATE KEY' || true)
  if [ -n "${has_priv}" ]; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient contains PRIVATE KEY material — replace and rotate immediately"
    return 1
  fi

  begin_cnt=$(printf '%s\n' "${cert_pem}" | grep -c -- '-----BEGIN' || true)
  has_cert=$(printf '%s\n' "${cert_pem}" | grep -F -- '-----BEGIN CERTIFICATE-----' || true)
  if [ "${begin_cnt}" != "1" ] || [ -z "${has_cert}" ]; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient recipient.pem is not a single PEM certificate"
    return 1
  fi

  if ! command -v openssl >/dev/null 2>&1; then
    OPENBAO_BACKUP_MSG="openssl not found; cannot validate recipient certificate fingerprint"
    return 2
  fi

  if ! printf '%s\n' "${cert_pem}" | openssl x509 -noout >/dev/null 2>&1; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient recipient.pem is malformed"
    return 1
  fi

  if ! printf '%s\n' "${cert_pem}" | openssl x509 -noout -checkend 86400 >/dev/null 2>&1; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient certificate is expired or expires within 24h"
    return 1
  fi

  # Match gitops/resources/openbao-backup.yaml (D-oaep): RSA public key >= 3072 bits.
  local cert_text="" key_bits=""
  cert_text=$(printf '%s\n' "${cert_pem}" | openssl x509 -noout -text 2>/dev/null || true)
  if [ -z "${cert_text}" ]; then
    OPENBAO_BACKUP_MSG="unable to inspect recipient certificate public key"
    return 2
  fi
  case "${cert_text}" in
    *"Public Key Algorithm: rsaEncryption"*) ;;
    *)
      OPENBAO_BACKUP_STATE="degraded"
      OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient key must be RSA"
      return 1
      ;;
  esac
  key_bits=$(printf '%s\n' "${cert_text}" | awk '/Public Key Algorithm: rsaEncryption/{f=1; next} f && /Public-Key: \([0-9]+ bit\)/{sub(/.*Public-Key: \(/, ""); sub(/ bit\).*/, ""); print; f=0}')
  key_bits="${key_bits%%$'\n'*}"
  if [ -z "${key_bits}" ] || ! [ "${key_bits}" -ge 3072 ] 2>/dev/null; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient RSA key must be >= 3072 bits (got ${key_bits:-?})"
    return 1
  fi

  local fpr_line="" actual_colon="" actual_norm="" want_norm=""
  fpr_line=$(printf '%s\n' "${cert_pem}" | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)
  actual_colon=$(printf '%s' "${fpr_line}" | sed 's/^.*=//' | tr -d ' \r\n' | tr '[:lower:]' '[:upper:]')
  actual_norm=$(printf '%s' "${actual_colon}" | tr -d ':')
  if [ -z "${actual_norm}" ]; then
    OPENBAO_BACKUP_MSG="unable to compute recipient certificate SHA-256 fingerprint"
    return 2
  fi

  want_norm=$(printf '%s' "${pinned_fpr}" | tr -d ': \r\n' | tr '[:lower:]' '[:upper:]')
  if [ -z "${want_norm}" ]; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="CronJob ${ns}/${cj} RECIPIENT_FPR is empty (recipient ${actual_colon} is not pinned)"
    return 1
  fi

  if [ "${actual_norm}" != "${want_norm}" ]; then
    OPENBAO_BACKUP_STATE="degraded"
    OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient fingerprint ${actual_colon} differs from CronJob RECIPIENT_FPR pin ${pinned_fpr}"
    return 1
  fi

  if [ "${cj}" = "etcd-snapshot" ]; then
    rc=0
    s3_secret=$(kubectl get secret etcd-backup-s3-credentials -n storage --ignore-not-found -o name 2>/dev/null) || rc=$?
    if [ "${rc}" -ne 0 ]; then
      OPENBAO_BACKUP_MSG="unable to query Secret storage/etcd-backup-s3-credentials"
      return 2
    fi
    if [ -z "${s3_secret}" ]; then
      OPENBAO_BACKUP_STATE="degraded"
      OPENBAO_BACKUP_MSG="Secret storage/etcd-backup-s3-credentials is missing (${cj} pods cannot start)"
      return 1
    fi
    if [ -z "${OPENBAO_BACKUP_LAST_SUCCESS}" ]; then
      OPENBAO_BACKUP_STATE="pending"
      OPENBAO_BACKUP_MSG="recipient and S3 Secret are present, but CronJob storage/${cj} has no successful run yet"
      return 0
    fi
    if ! [[ "${success_age}" =~ ^-?[0-9]+$ ]] || [ "${success_age}" -gt 28800 ]; then
      OPENBAO_BACKUP_STATE="degraded"
      OPENBAO_BACKUP_MSG="CronJob storage/${cj} last succeeded at ${OPENBAO_BACKUP_LAST_SUCCESS}, more than 8h ago"
      return 1
    fi
  elif [ "${cj}" = "gitea-backup" ]; then
    rc=0
    s3_secret=$(kubectl get secret gitea-backup-s3-credentials -n "${ns}" --ignore-not-found -o name 2>/dev/null) || rc=$?
    if [ "${rc}" -ne 0 ]; then
      OPENBAO_BACKUP_MSG="unable to query Secret ${ns}/gitea-backup-s3-credentials"
      return 2
    fi
    if [ -z "${s3_secret}" ]; then
      OPENBAO_BACKUP_STATE="degraded"
      OPENBAO_BACKUP_MSG="Secret ${ns}/gitea-backup-s3-credentials is missing (${cj} pods cannot start)"
      return 1
    fi
    if [ -z "${OPENBAO_BACKUP_LAST_SUCCESS}" ]; then
      OPENBAO_BACKUP_STATE="pending"
      OPENBAO_BACKUP_MSG="recipient and S3 Secret are present, but CronJob ${ns}/${cj} has no successful run yet"
      return 0
    fi
    if ! [[ "${success_age}" =~ ^-?[0-9]+$ ]] || [ "${success_age}" -gt 93600 ]; then
      OPENBAO_BACKUP_STATE="degraded"
      OPENBAO_BACKUP_MSG="CronJob ${ns}/${cj} last succeeded at ${OPENBAO_BACKUP_LAST_SUCCESS}, more than 26h ago"
      return 1
    fi
  fi

  OPENBAO_BACKUP_STATE="ok"
  OPENBAO_BACKUP_MSG="ConfigMap ${ns}/openbao-backup-recipient matches pinned RECIPIENT_FPR (${actual_colon})"
  return 0
}

# Copies ConfigMap storage/openbao-backup-recipient -> <target_ns>/openbao-backup-recipient (#1207).
# Idempotent: refuses private keys or invalid certificates before touching the target, performs no
# write when the target already holds identical bytes, and updates when the source changes.
# Sets:
#   OPENBAO_RECIPIENT_SYNC_STATE  unchanged | created | updated | absent | invalid | error
#   OPENBAO_RECIPIENT_SYNC_MSG    human-readable status reason
# Returns:
#   0 = destination synced or already up to date
#   1 = source ConfigMap invalid (private key / malformed / missing recipient.pem)
#   2 = kubectl query/apply error
#   3 = source ConfigMap storage/openbao-backup-recipient is absent (keygen not yet run)
openbao_backup_sync_recipient() {
  local dest_ns="${1:-devtools}"
  OPENBAO_RECIPIENT_SYNC_STATE="unknown"
  OPENBAO_RECIPIENT_SYNC_MSG=""

  local src_json="" dst_json="" src_hash="" dst_hash="" rc=0
  src_json=$(kubectl get configmap openbao-backup-recipient -n storage --ignore-not-found -o json 2>/dev/null) || rc=$?
  if [ "${rc}" -ne 0 ]; then
    OPENBAO_RECIPIENT_SYNC_STATE="error"
    OPENBAO_RECIPIENT_SYNC_MSG="unable to query ConfigMap storage/openbao-backup-recipient"
    return 2
  fi
  if [ -z "${src_json}" ]; then
    OPENBAO_RECIPIENT_SYNC_STATE="absent"
    OPENBAO_RECIPIENT_SYNC_MSG="ConfigMap storage/openbao-backup-recipient is not present yet"
    return 3
  fi

  rc=0
  src_hash=$(printf '%s' "${src_json}" | python3 -c '
import base64, hashlib, json, subprocess, sys
try:
    cm = json.load(sys.stdin)
except Exception:
    sys.exit(2)
data = cm.get("data") or {}
bdata = cm.get("binaryData") or {}
for val in list(data.values()):
    if "PRIVATE KEY" in str(val):
        sys.exit(10)
for bval in list(bdata.values()):
    try:
        raw = base64.b64decode(str(bval), validate=False).decode("utf-8", errors="replace")
    except Exception:
        raw = ""
    if "PRIVATE KEY" in raw:
        sys.exit(10)
pem = data.get("recipient.pem")
if not isinstance(pem, str) or not pem.strip():
    sys.exit(11)
if pem.count("-----BEGIN") != 1 or "-----BEGIN CERTIFICATE-----" not in pem:
    sys.exit(12)
p = subprocess.run(["openssl", "x509", "-noout"], input=pem, text=True, capture_output=True)
if p.returncode != 0:
    sys.exit(13)
sys.stdout.write(hashlib.sha256(pem.encode("utf-8")).hexdigest())
' 2>/dev/null) || rc=$?
  case "${rc}" in
    0) ;;
    10)
      OPENBAO_RECIPIENT_SYNC_STATE="invalid"
      OPENBAO_RECIPIENT_SYNC_MSG="ConfigMap storage/openbao-backup-recipient contains PRIVATE KEY material; refusing to copy"
      return 1
      ;;
    11|12|13)
      OPENBAO_RECIPIENT_SYNC_STATE="invalid"
      OPENBAO_RECIPIENT_SYNC_MSG="ConfigMap storage/openbao-backup-recipient recipient.pem is missing or invalid (rc=${rc})"
      return 1
      ;;
    *)
      OPENBAO_RECIPIENT_SYNC_STATE="error"
      OPENBAO_RECIPIENT_SYNC_MSG="unable to parse ConfigMap storage/openbao-backup-recipient"
      return 2
      ;;
  esac

  rc=0
  dst_json=$(kubectl get configmap openbao-backup-recipient -n "${dest_ns}" --ignore-not-found -o json 2>/dev/null) || rc=$?
  if [ "${rc}" -ne 0 ]; then
    OPENBAO_RECIPIENT_SYNC_STATE="error"
    OPENBAO_RECIPIENT_SYNC_MSG="unable to query ConfigMap ${dest_ns}/openbao-backup-recipient"
    return 2
  fi

  if [ -n "${dst_json}" ]; then
    dst_hash=$(printf '%s' "${dst_json}" | python3 -c '
import hashlib, json, sys
try:
    cm = json.load(sys.stdin)
except Exception:
    sys.exit(0)
data = cm.get("data") or {}
bdata = cm.get("binaryData") or {}
if bdata or set(data.keys()) != {"recipient.pem"} or not isinstance(data.get("recipient.pem"), str):
    sys.exit(0)
sys.stdout.write(hashlib.sha256(data["recipient.pem"].encode("utf-8")).hexdigest())
' 2>/dev/null || true)
    if [ "${dst_hash}" = "${src_hash}" ]; then
      OPENBAO_RECIPIENT_SYNC_STATE="unchanged"
      OPENBAO_RECIPIENT_SYNC_MSG="ConfigMap ${dest_ns}/openbao-backup-recipient matches storage/openbao-backup-recipient"
      return 0
    fi
  fi

  local apply_cmd="apply"
  if [ -n "${dst_json}" ]; then
    # Use replace when the ConfigMap already exists so extra keys/binaryData are removed.
    apply_cmd="replace"
  fi
  if ! printf '%s' "${src_json}" | python3 -c '
import json, sys
cm = json.load(sys.stdin)
out = {
    "apiVersion": "v1",
    "kind": "ConfigMap",
    "metadata": {
        "name": "openbao-backup-recipient",
        "namespace": sys.argv[1],
        "labels": {
            "app.kubernetes.io/part-of": "openbao-backup",
            "narwhal.io/synced-from": "storage.openbao-backup-recipient",
        },
    },
    "data": {"recipient.pem": cm["data"]["recipient.pem"]},
}
json.dump(out, sys.stdout)
' "${dest_ns}" | kubectl "${apply_cmd}" -f - >/dev/null; then
    OPENBAO_RECIPIENT_SYNC_STATE="error"
    OPENBAO_RECIPIENT_SYNC_MSG="failed to sync ConfigMap ${dest_ns}/openbao-backup-recipient"
    return 2
  fi

  if [ -n "${dst_json}" ]; then
    OPENBAO_RECIPIENT_SYNC_STATE="updated"
  else
    OPENBAO_RECIPIENT_SYNC_STATE="created"
  fi
  OPENBAO_RECIPIENT_SYNC_MSG="synced ConfigMap ${dest_ns}/openbao-backup-recipient from storage/openbao-backup-recipient"
  return 0
}
