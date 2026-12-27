#!/usr/bin/env bash
set -uo pipefail

#=========================================
# Backup Verification Suite
#=========================================
# Validates the full backup stack including:
# - Velero server, BSL, schedules, and recent backup status
# - SeaweedFS S3 endpoint and velero bucket availability
# - CNPG narwhal-db cluster health and WAL archiving
# - (Optional) Restore simulation with --restore flag
#
# Usage:
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh"
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh --restore"
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh --section=velero"
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh --section=seaweedfs"
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh --section=cnpg"
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh --section=openbao"
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh --section=etcd"
#   vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-backup.sh --section=gitea"

_OPENBAO_BK_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/common/lib-openbao-backup.sh"
if [ -r "${_OPENBAO_BK_LIB}" ]; then
  # shellcheck source=scripts/common/lib-openbao-backup.sh
  source "${_OPENBAO_BK_LIB}"
fi

SECTION_FILTER=""
RUN_RESTORE=false

for arg in "$@"; do
  case "${arg}" in
    --section=*) SECTION_FILTER="${arg#--section=}" ;;
    --restore)   RUN_RESTORE=true ;;
  esac
done

if [ -f /home/vagrant/.kube/config-local ]; then
  export KUBECONFIG=/home/vagrant/.kube/config-local
fi

SEAWEEDFS_S3_URL="http://seaweedfs-s3.storage.svc.cluster.local:8333"
VELERO_NS="storage"
DATABASE_NS="database"
RESTORE_TEST_NS="restore-test"

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

pass() { PASS_COUNT=$((PASS_COUNT + 1)); echo "  [PASS] $1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); echo "  [FAIL] $1"; }
warn() { WARN_COUNT=$((WARN_COUNT + 1)); echo "  [WARN] $1"; }

should_run() {
  [ -z "${SECTION_FILTER}" ] || [ "${SECTION_FILTER}" = "$1" ]
}

# kubectl wrapper — returns empty string on failure instead of exiting
kube_get() {
  kubectl "$@" 2>/dev/null || true
}

echo "============================================"
echo "Backup Verification Suite"
echo "============================================"
echo "Time: $(date '+%Y-%m-%d %H:%M:%S')"
echo ""

#=========================================
# 1. VELERO STATUS
#=========================================
if should_run "velero"; then
  echo "[1/4] Velero Status"

  # Velero server pod running
  VELERO_PODS=$(kube_get get pods -n "${VELERO_NS}" -l app.kubernetes.io/name=velero \
    --no-headers | { grep -c "Running" || true; })
  if [ "${VELERO_PODS}" -ge 1 ]; then
    pass "Velero server pod is Running (${VELERO_PODS} pod(s))"
  else
    fail "Velero server pod is not Running"
  fi

  # Node Agent DaemonSet ready
  NODE_AGENT_DESIRED=$(kube_get get daemonset node-agent -n "${VELERO_NS}" \
    -o jsonpath='{.status.desiredNumberScheduled}')
  NODE_AGENT_READY=$(kube_get get daemonset node-agent -n "${VELERO_NS}" \
    -o jsonpath='{.status.numberReady}')
  if [ -n "${NODE_AGENT_DESIRED}" ] && [ "${NODE_AGENT_READY}" = "${NODE_AGENT_DESIRED}" ] && [ "${NODE_AGENT_DESIRED}" -gt 0 ]; then
    pass "Velero node-agent DaemonSet ready (${NODE_AGENT_READY}/${NODE_AGENT_DESIRED})"
  else
    warn "Velero node-agent DaemonSet not fully ready (${NODE_AGENT_READY:-0}/${NODE_AGENT_DESIRED:-?})"
  fi

  # BackupStorageLocation Available
  BSL_PHASE=$(kube_get get backupstoragelocations.velero.io default -n "${VELERO_NS}" \
    -o jsonpath='{.status.phase}')
  if [ "${BSL_PHASE}" = "Available" ]; then
    pass "BackupStorageLocation 'default' is Available"
  else
    fail "BackupStorageLocation 'default' phase: '${BSL_PHASE:-unknown}' (expected Available)"
  fi

  # Schedule count
  SCHEDULE_COUNT=$(kube_get get schedules.velero.io -n "${VELERO_NS}" --no-headers | wc -l | tr -d ' ')
  if [ "${SCHEDULE_COUNT}" -ge 1 ]; then
    pass "Velero schedules exist (${SCHEDULE_COUNT} schedule(s))"
    kube_get get schedules.velero.io -n "${VELERO_NS}" --no-headers | awk '{printf "         - %s (%s)\n", $1, $4}' || true

    # Per-schedule newest Completed backup must have status.progress.itemsBackedUp > 0 (#1206)
    SCHEDULES_LIST=$(kube_get get schedules.velero.io -n "${VELERO_NS}" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
    if [ -n "${SCHEDULES_LIST}" ]; then
      if BACKUPS_PROGRESS=$(kubectl get backups.velero.io -n "${VELERO_NS}" \
        --sort-by='.metadata.creationTimestamp' \
        -o jsonpath='{range .items[*]}{.metadata.labels.velero\.io/schedule-name}{"|"}{.metadata.name}{"|"}{.status.phase}{"|"}{.status.progress.itemsBackedUp}{"\n"}{end}'); then
        while IFS= read -r sched; do
          [ -n "${sched}" ] || continue
          NEWEST_INFO=$(printf '%s\n' "${BACKUPS_PROGRESS}" | awk -F'|' -v s="${sched}" '$1 == s && $3 == "Completed" { name=$2; items=$4 } END { if (name != "") printf "%s|%s", name, items }')
          if [ -z "${NEWEST_INFO}" ]; then
            warn "Velero schedule '${sched}' has no Completed backup yet"
          else
            B_NAME="${NEWEST_INFO%%|*}"
            B_ITEMS="${NEWEST_INFO#*|}"
            if ! [[ "${B_ITEMS}" =~ ^[0-9]+$ ]] || [ "${B_ITEMS}" -le 0 ]; then
              fail "Velero schedule '${sched}' newest Completed backup '${B_NAME}' has missing or 0 itemsBackedUp (${B_ITEMS:-missing})"
            else
              pass "Velero schedule '${sched}' newest Completed backup '${B_NAME}' backed up ${B_ITEMS} item(s)"
            fi
          fi
        done <<< "${SCHEDULES_LIST}"
      else
        fail "Failed to query Velero backups for per-schedule progress check"
      fi
    fi
  else
    fail "No Velero schedules found (expected >= 1)"
  fi

  # Most recent backup status
  LATEST_BACKUP=$(kube_get get backups.velero.io -n "${VELERO_NS}" \
    --sort-by='.metadata.creationTimestamp' \
    -o jsonpath='{.items[-1:].metadata.name}' 2>/dev/null || true)

  if [ -n "${LATEST_BACKUP}" ]; then
    BACKUP_PHASE=$(kube_get get backups.velero.io "${LATEST_BACKUP}" -n "${VELERO_NS}" \
      -o jsonpath='{.status.phase}')
    BACKUP_START=$(kube_get get backups.velero.io "${LATEST_BACKUP}" -n "${VELERO_NS}" \
      -o jsonpath='{.status.startTimestamp}')

    if [ "${BACKUP_PHASE}" = "Completed" ]; then
      pass "Latest backup '${LATEST_BACKUP}' is Completed"
    elif [ "${BACKUP_PHASE}" = "InProgress" ]; then
      warn "Latest backup '${LATEST_BACKUP}' is InProgress (started: ${BACKUP_START})"
    else
      fail "Latest backup '${LATEST_BACKUP}' phase: '${BACKUP_PHASE:-unknown}' (started: ${BACKUP_START})"
    fi

    # Backup age check (within 24h = 86400 seconds)
    if [ -n "${BACKUP_START}" ]; then
      BACKUP_TS=$(date -d "${BACKUP_START}" +%s 2>/dev/null || date -u -j -f "%Y-%m-%dT%H:%M:%SZ" "${BACKUP_START}" +%s 2>/dev/null || echo "0")
      NOW_TS=$(date +%s)
      AGE_SECONDS=$(( NOW_TS - BACKUP_TS ))
      AGE_HOURS=$(( AGE_SECONDS / 3600 ))
      if [ "${BACKUP_TS}" -gt 0 ] && [ "${AGE_SECONDS}" -le 86400 ]; then
        pass "Latest backup age: ${AGE_HOURS}h (within 24h SLO)"
      elif [ "${BACKUP_TS}" -gt 0 ]; then
        warn "Latest backup age: ${AGE_HOURS}h (exceeds 24h SLO — check schedule execution)"
      fi
    fi
  else
    warn "No backups found yet (schedules may not have triggered)"
  fi

  echo ""
fi

#=========================================
# 2. SEAWEEDFS S3 ACCESS
#=========================================
if should_run "seaweedfs"; then
  echo "[2/4] SeaweedFS S3 Access"

  # SeaweedFS filer pod running
  FILER_PODS=$(kube_get get pods -n storage -l app.kubernetes.io/component=filer \
    --no-headers | { grep -c "Running" || true; })
  if [ "${FILER_PODS}" -ge 1 ]; then
    pass "SeaweedFS filer pod is Running"
  else
    fail "SeaweedFS filer pod is not Running"
  fi

  # SeaweedFS master pod running
  MASTER_PODS=$(kube_get get pods -n storage -l app.kubernetes.io/component=master \
    --no-headers | { grep -c "Running" || true; })
  if [ "${MASTER_PODS}" -ge 1 ]; then
    pass "SeaweedFS master pod is Running"
  else
    fail "SeaweedFS master pod is not Running"
  fi

  # SeaweedFS volume pod running
  VOLUME_PODS=$(kube_get get pods -n storage -l app.kubernetes.io/component=volume \
    --no-headers | { grep -c "Running" || true; })
  if [ "${VOLUME_PODS}" -ge 1 ]; then
    pass "SeaweedFS volume pod is Running"
  else
    fail "SeaweedFS volume pod is not Running"
  fi

  # S3 endpoint reachability, asked from inside the mesh as an anonymous client.
  # D-s3ops-2 (#419): the Velero pods are distroless (no wget/sh; a node-agent pod was picked
  # first), so the check never ran. A CNPG pod (container postgres) ships python3 and sits in
  # the mesh like Loki/Tempo/Velero. Prefer the primary, fall back to any Ready narwhal-db pod.
  # PASS only when the exec succeeded AND the status is exactly 403; no pod, no python3, exec
  # error, reset/timeout (ERR), 404/500 are FAIL with the status shown.
  ready_pod() {
    kube_get get pod -n "${DATABASE_NS}" -l "$1" \
      -o jsonpath='{range .items[*]}{.metadata.name}{" "}{range .status.conditions[?(@.type=="Ready")]}{.status}{end}{"\n"}{end}' \
      | awk '$2 == "True" && !f++ {print $1}'
  }
  S3_PROBE_POD=$(ready_pod "cnpg.io/cluster=narwhal-db,cnpg.io/instanceRole=primary")
  [ -n "${S3_PROBE_POD}" ] || S3_PROBE_POD=$(ready_pod "cnpg.io/cluster=narwhal-db")

  if [ -z "${S3_PROBE_POD}" ]; then
    fail "SeaweedFS S3 anonymous check: no Ready narwhal-db pod in ${DATABASE_NS} to probe from"
  else
    S3_EXEC_RC=0
    S3_HTTP_CODE=$(kubectl exec -n "${DATABASE_NS}" "${S3_PROBE_POD}" -c postgres -i \
      -- python3 - "${SEAWEEDFS_S3_URL}" 2>/dev/null <<'PY'
import sys
import urllib.error
import urllib.request
try:
    print(urllib.request.urlopen(sys.argv[1], timeout=10).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print("ERR")
PY
    ) || S3_EXEC_RC=$?
    S3_HTTP_CODE="${S3_HTTP_CODE//[[:space:]]/}"
    # D-s3auth: with S3 authentication on, an anonymous request is answered 403 (AccessDenied)
    # and that is the only healthy answer. 200 means anonymous access is open (auth off or
    # bypassed); anything else (no response, 5xx, 400) means the endpoint is not serving.
    # A 403 alone never proves the clients' signed requests work: the BSL/BackupRepository
    # checks below and docs/runbooks/seaweedfs-s3-auth.md (real backup + restore) do.
    if [ "${S3_EXEC_RC}" -ne 0 ]; then
      fail "SeaweedFS S3 anonymous check could not run in ${S3_PROBE_POD} (exec exit ${S3_EXEC_RC}, python3 missing?)"
    elif [ "${S3_HTTP_CODE}" = "403" ]; then
      pass "SeaweedFS S3 endpoint enforces authentication (anonymous request: HTTP 403)"
    elif [ "${S3_HTTP_CODE}" = "200" ]; then
      fail "SeaweedFS S3 endpoint answered an anonymous request with HTTP 200: authentication is not enforced"
    else
      fail "SeaweedFS S3 endpoint unhealthy: HTTP ${S3_HTTP_CODE:-no response} (expected 403 for an anonymous request)"
    fi
  fi

  # kopia repositories can only initialise against an authenticated S3 (the pre-auth
  # failure: "Signed request requires setting up SeaweedFS S3 authentication")
  REPO_PHASES=$(kube_get get backuprepositories.velero.io -n "${VELERO_NS}" \
    -o jsonpath='{range .items[*]}{.metadata.name}{"="}{.status.phase}{" "}{end}')
  if [ -z "${REPO_PHASES}" ]; then
    warn "No Velero BackupRepository exists yet (created by the first volume backup)"
  else
    REPO_BAD=false
    for repo_phase in ${REPO_PHASES}; do
      [ "${repo_phase##*=}" = "Ready" ] || REPO_BAD=true
    done
    if [ "${REPO_BAD}" = true ]; then
      fail "Velero BackupRepository not Ready: ${REPO_PHASES}"
    else
      pass "Velero BackupRepositories Ready: ${REPO_PHASES}"
    fi
  fi

  # Check velero bucket via BackupStorageLocation lastValidationTime
  BSL_LAST_VALIDATED=$(kube_get get backupstoragelocations.velero.io default -n "${VELERO_NS}" \
    -o jsonpath='{.status.lastValidationTime}')
  if [ -n "${BSL_LAST_VALIDATED}" ]; then
    pass "SeaweedFS velero bucket validated at: ${BSL_LAST_VALIDATED}"
  else
    warn "BackupStorageLocation has not been validated yet"
  fi

  echo ""
fi

#=========================================
# 3. CNPG BACKUP
#=========================================
if should_run "cnpg"; then
  echo "[3/4] CNPG Backup"

  # narwhal-db Cluster Ready condition
  CLUSTER_READY=$(kube_get get cluster narwhal-db -n "${DATABASE_NS}" \
    -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')
  if [ "${CLUSTER_READY}" = "True" ]; then
    pass "CNPG narwhal-db Cluster is Ready"
  else
    CLUSTER_MSG=$(kube_get get cluster narwhal-db -n "${DATABASE_NS}" \
      -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')
    fail "CNPG narwhal-db Cluster not Ready: '${CLUSTER_MSG:-unknown}'"
  fi

  # Primary pod running
  PRIMARY_POD=$(kube_get get cluster narwhal-db -n "${DATABASE_NS}" \
    -o jsonpath='{.status.currentPrimary}')
  if [ -n "${PRIMARY_POD}" ]; then
    PRIMARY_PHASE=$(kube_get get pod "${PRIMARY_POD}" -n "${DATABASE_NS}" \
      -o jsonpath='{.status.phase}')
    if [ "${PRIMARY_PHASE}" = "Running" ]; then
      pass "CNPG primary pod '${PRIMARY_POD}' is Running"
    else
      fail "CNPG primary pod '${PRIMARY_POD}' phase: '${PRIMARY_PHASE:-unknown}'"
    fi
  else
    fail "CNPG primary pod not found (cluster may not be Ready)"
  fi

  # Instance count check
  INSTANCES_READY=$(kube_get get cluster narwhal-db -n "${DATABASE_NS}" \
    -o jsonpath='{.status.readyInstances}')
  INSTANCES_TOTAL=$(kube_get get cluster narwhal-db -n "${DATABASE_NS}" \
    -o jsonpath='{.spec.instances}')
  if [ "${INSTANCES_READY}" = "${INSTANCES_TOTAL}" ] && [ -n "${INSTANCES_READY}" ]; then
    pass "CNPG instances ready: ${INSTANCES_READY}/${INSTANCES_TOTAL}"
  else
    warn "CNPG instances: ${INSTANCES_READY:-0}/${INSTANCES_TOTAL:-?} ready"
  fi

  # WAL archiving configuration check
  # The 07-cnpg.sh does NOT configure barmanObjectStore, so we check and warn accordingly
  BARMAN_CONFIG=$(kube_get get cluster narwhal-db -n "${DATABASE_NS}" \
    -o jsonpath='{.spec.backup.barmanObjectStore.destinationPath}')
  if [ -n "${BARMAN_CONFIG}" ]; then
    pass "CNPG WAL archiving configured: destinationPath=${BARMAN_CONFIG}"

    # WAL archiving status from cluster status
    WAL_ARCHIVE_ERROR=$(kube_get get cluster narwhal-db -n "${DATABASE_NS}" \
      -o jsonpath='{.status.currentPrimaryFailingSinceTimestamp}')
    if [ -z "${WAL_ARCHIVE_ERROR}" ]; then
      pass "CNPG WAL archiving: no current failure detected"
    else
      warn "CNPG cluster has been failing since: ${WAL_ARCHIVE_ERROR}"
    fi

    # Check recent ScheduledBackup CRs
    SCHEDULED_BACKUP_COUNT=$(kube_get get scheduledbackups.postgresql.cnpg.io -n "${DATABASE_NS}" \
      --no-headers | wc -l | tr -d ' ')
    if [ "${SCHEDULED_BACKUP_COUNT}" -ge 1 ]; then
      pass "CNPG ScheduledBackup resources found: ${SCHEDULED_BACKUP_COUNT}"
    else
      warn "No CNPG ScheduledBackup resources found in namespace ${DATABASE_NS}"
    fi

    # Check most recent CNPG Backup CR
    LATEST_CNPG_BACKUP=$(kube_get get backups.postgresql.cnpg.io -n "${DATABASE_NS}" \
      --sort-by='.metadata.creationTimestamp' \
      -o jsonpath='{.items[-1:].metadata.name}' 2>/dev/null || true)
    if [ -n "${LATEST_CNPG_BACKUP}" ]; then
      CNPG_BACKUP_STATUS=$(kube_get get backups.postgresql.cnpg.io "${LATEST_CNPG_BACKUP}" -n "${DATABASE_NS}" \
        -o jsonpath='{.status.phase}')
      if [ "${CNPG_BACKUP_STATUS}" = "completed" ]; then
        pass "CNPG latest Backup '${LATEST_CNPG_BACKUP}' is completed"
      else
        warn "CNPG latest Backup '${LATEST_CNPG_BACKUP}' status: '${CNPG_BACKUP_STATUS:-unknown}'"
      fi
    else
      warn "No CNPG Backup CRs found in namespace ${DATABASE_NS}"
    fi
  else
    warn "CNPG WAL archiving NOT configured (no barmanObjectStore in spec.backup)"
    warn "To enable WAL archiving, add spec.backup.barmanObjectStore with SeaweedFS S3 config"
  fi

  # PgBouncer pooler status
  POOLER_READY=$(kube_get get pooler narwhal-db-pooler-rw -n "${DATABASE_NS}" \
    -o jsonpath='{.status.instances}')
  POOLER_DESIRED=$(kube_get get pooler narwhal-db-pooler-rw -n "${DATABASE_NS}" \
    -o jsonpath='{.spec.instances}')
  if [ -n "${POOLER_READY}" ] && [ "${POOLER_READY}" = "${POOLER_DESIRED}" ]; then
    pass "PgBouncer pooler instances ready: ${POOLER_READY}/${POOLER_DESIRED}"
  else
    warn "PgBouncer pooler: ${POOLER_READY:-0}/${POOLER_DESIRED:-?} ready"
  fi

  echo ""
fi

#=========================================
# 4. RESTORE SIMULATION (--restore flag only)
#=========================================
if should_run "restore" || [ "${RUN_RESTORE}" = "true" ]; then
  echo "[4/4] Restore Simulation"

  if [ "${RUN_RESTORE}" != "true" ] && [ "${SECTION_FILTER}" != "restore" ]; then
    warn "Restore simulation skipped. Use --restore or --section=restore to enable."
    echo ""
  else
    # Find the most recent Completed velero-daily-openbao-* backup
    LATEST_COMPLETED=$(kube_get get backups.velero.io -n "${VELERO_NS}" \
      --sort-by='.metadata.creationTimestamp' \
      -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.phase}{"\n"}{end}' \
      | awk '$1 ~ /^velero-daily-openbao-/ && $2 == "Completed" { name = $1 } END { print name }')

    if [ -z "${LATEST_COMPLETED}" ]; then
      fail "No Completed velero-daily-openbao-* backup found to restore from"
    else
      pass "Using backup for restore: ${LATEST_COMPLETED}"

      RESTORE_PREP_OK=true
      RESTORE_OWNED_NS=false
      RESTORE_KEEP_NS=false
      # Clean up any previous restore-test namespace only if it carries our purpose label
      if kubectl get namespace "${RESTORE_TEST_NS}" >/dev/null 2>&1; then
        NS_PURPOSE=$(kube_get get namespace "${RESTORE_TEST_NS}" -o jsonpath='{.metadata.labels.narwhal\.io/purpose}')
        if [ "${NS_PURPOSE}" != "verify-backup-restore" ]; then
          fail "Existing namespace '${RESTORE_TEST_NS}' does not have label narwhal.io/purpose=verify-backup-restore; refusing to touch or delete anything"
          RESTORE_PREP_OK=false
        else
          RESTORE_OWNED_NS=true
          echo "  Cleaning up existing ${RESTORE_TEST_NS} namespace..."
          if ! kubectl delete namespace "${RESTORE_TEST_NS}" --timeout=120s; then
            fail "Failed to delete existing namespace '${RESTORE_TEST_NS}'"
            RESTORE_PREP_OK=false
          fi
        fi
      fi

      # Create the isolated test namespace labeled at creation with a deny-all NetworkPolicy before creating the Restore
      if [ "${RESTORE_PREP_OK}" = "true" ]; then
        if kubectl create -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: ${RESTORE_TEST_NS}
  labels:
    narwhal.io/purpose: verify-backup-restore
EOF
        then
          RESTORE_OWNED_NS=true
          if kubectl apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: ${RESTORE_TEST_NS}
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
EOF
          then
            pass "Test namespace '${RESTORE_TEST_NS}' created with deny-all NetworkPolicy"
          else
            fail "Failed to apply deny-all NetworkPolicy in '${RESTORE_TEST_NS}'"
            RESTORE_PREP_OK=false
          fi
        else
          fail "Failed to create test namespace '${RESTORE_TEST_NS}'"
          RESTORE_PREP_OK=false
        fi
      fi

      RESTORE_NAME="verify-restore-$(date +%Y%m%d-%H%M%S)"
      RESTORE_SKIP=false
      if [ "${RESTORE_PREP_OK}" != "true" ]; then
        RESTORE_SKIP=true
      else
        # Create restore limited to openbao-snapshot-holder pod and PVC from storage
        echo "  Creating restore '${RESTORE_NAME}' from backup '${LATEST_COMPLETED}'..."
        RESTORE_CREATE_OUT=""
        if RESTORE_CREATE_OUT=$(kubectl create -f - 2>&1 <<EOF
apiVersion: velero.io/v1
kind: Restore
metadata:
  name: ${RESTORE_NAME}
  namespace: ${VELERO_NS}
spec:
  backupName: ${LATEST_COMPLETED}
  includedNamespaces:
    - storage
  namespaceMapping:
    storage: ${RESTORE_TEST_NS}
  includedResources:
    - pods
    - persistentvolumeclaims
  orLabelSelectors:
    - matchLabels:
        app.kubernetes.io/name: openbao-snapshot-holder
    - matchLabels:
        app.kubernetes.io/name: openbao-backup
  restorePVs: false
  includeClusterResources: false
EOF
        ); then
          pass "Restore CR '${RESTORE_NAME}' created"
        else
          fail "Failed to create Restore CR '${RESTORE_NAME}': ${RESTORE_CREATE_OUT}"
          RESTORE_SKIP=true
        fi
      fi

      if [ "${RESTORE_SKIP}" != "true" ]; then
        # Wait for restore to complete (max 5 minutes)
        echo "  Waiting for restore to complete (timeout: 5m)..."
        RESTORE_DONE=false
        RESTORE_TERMINAL=false
        RESTORE_PHASE=""
        for i in $(seq 1 30); do
          RESTORE_PHASE=$(kube_get get restores.velero.io "${RESTORE_NAME}" -n "${VELERO_NS}" \
            -o jsonpath='{.status.phase}')
          if [ "${RESTORE_PHASE}" = "Completed" ]; then
            RESTORE_DONE=true
            RESTORE_TERMINAL=true
            break
          elif [ "${RESTORE_PHASE}" = "Failed" ] || [ "${RESTORE_PHASE}" = "PartiallyFailed" ] || [ "${RESTORE_PHASE}" = "FailedValidation" ]; then
            RESTORE_TERMINAL=true
            break
          fi
          echo "    Restore phase: ${RESTORE_PHASE:-Pending} (${i}/30)..."
          sleep 10
        done

        if [ "${RESTORE_DONE}" = "true" ]; then
          PVR_JSON=""
          if PVR_JSON=$(kubectl get podvolumerestores.velero.io -n "${VELERO_NS}" \
            -l "velero.io/restore-name=${RESTORE_NAME}" -o json); then
            PVR_SUMMARY=""
            if PVR_SUMMARY=$(PVR_JSON="${PVR_JSON}" python3 - "${RESTORE_NAME}" <<'PY'
import json
import os
import sys

restore_name = sys.argv[1]
data = json.loads(os.environ["PVR_JSON"])
matched = []
for item in data.get("items", []):
    meta = item.get("metadata") or {}
    labels = meta.get("labels") or {}
    owners = meta.get("ownerReferences") or []
    if labels.get("velero.io/restore-name") == restore_name or any(
        o.get("kind") == "Restore" and o.get("name") == restore_name for o in owners
    ):
        matched.append(item)

if not matched:
    print(f"no PodVolumeRestore found for restore {restore_name}")
    sys.exit(1)

bad = []
summaries = []
for item in matched:
    name = (item.get("metadata") or {}).get("name", "<unknown>")
    status = item.get("status") or {}
    phase = status.get("phase")
    prog = status.get("progress") or {}
    done = prog.get("bytesDone")
    total = prog.get("totalBytes")
    summaries.append(f"{name}={phase}({done}/{total})")
    if (
        phase != "Completed"
        or isinstance(done, bool) or not isinstance(done, int)
        or isinstance(total, bool) or not isinstance(total, int)
        or total <= 0
        or done != total
    ):
        bad.append(f"{name}: phase={phase}, bytesDone={done}, totalBytes={total}")

if bad:
    print("; ".join(bad))
    sys.exit(1)

print(", ".join(summaries))
PY
            ); then
              pass "Restore '${RESTORE_NAME}' Completed and PodVolumeRestore Completed (${PVR_SUMMARY})"
            else
              fail "Restore '${RESTORE_NAME}' Completed but PodVolumeRestore check failed: ${PVR_SUMMARY}"
            fi
          else
            fail "Restore '${RESTORE_NAME}' Completed but failed to query PodVolumeRestores"
          fi
        else
          RESTORE_WARNINGS=$(kube_get get restores.velero.io "${RESTORE_NAME}" -n "${VELERO_NS}" \
            -o jsonpath='{.status.warnings}')
          RESTORE_ERRORS=$(kube_get get restores.velero.io "${RESTORE_NAME}" -n "${VELERO_NS}" \
            -o jsonpath='{.status.errors}')
          RESTORE_REASON=$(kube_get get restores.velero.io "${RESTORE_NAME}" -n "${VELERO_NS}" \
            -o jsonpath='{.status.failureReason}')
          if [ "${RESTORE_TERMINAL}" != "true" ]; then
            RESTORE_KEEP_NS=true
            fail "Restore '${RESTORE_NAME}' timed out (last phase: '${RESTORE_PHASE:-Pending}'; Restore still runs)"
            echo "  Restore '${RESTORE_NAME}' is still running; keeping namespace '${RESTORE_TEST_NS}'."
            echo "  Clean up later once the Restore reaches a terminal phase:"
            echo "    kubectl -n ${VELERO_NS} get restores.velero.io ${RESTORE_NAME}"
            echo "    kubectl delete namespace ${RESTORE_TEST_NS} --timeout=120s"
            echo "    kubectl get pv -o jsonpath='{range .items[*]}{.status.phase}{\" \"}{.spec.claimRef.namespace}{\" \"}{.metadata.name}{\"\\n\"}{end}' | awk '\$1 == \"Released\" && \$2 == \"${RESTORE_TEST_NS}\" { print \$3 }' | while IFS= read -r pv; do [ -n \"\${pv}\" ] && kubectl delete pv \"\${pv}\" --timeout=60s; done"
            echo "    # Also remove /srv/nfs/k8s/${RESTORE_TEST_NS} on the NFS server if needed"
          else
            fail "Restore '${RESTORE_NAME}' phase: '${RESTORE_PHASE:-unknown}' (warnings: ${RESTORE_WARNINGS:-0}, errors: ${RESTORE_ERRORS:-0}${RESTORE_REASON:+, reason: ${RESTORE_REASON}})"
          fi
        fi

        # Keep the Restore CR for audit trail (do not delete)
        pass "Restore CR '${RESTORE_NAME}' preserved for audit (namespace: ${VELERO_NS})"
      fi

      # Cleanup: delete test namespace (only if owned by us and not kept after timeout), then retry Released PV cleanup
      if [ "${RESTORE_OWNED_NS}" = "true" ] && [ "${RESTORE_KEEP_NS}" != "true" ] && kubectl get namespace "${RESTORE_TEST_NS}" >/dev/null 2>&1; then
        echo "  Cleaning up '${RESTORE_TEST_NS}' namespace..."
        if kubectl delete namespace "${RESTORE_TEST_NS}" --timeout=120s; then
          pass "Cleanup: namespace '${RESTORE_TEST_NS}' deleted"
          # jsonpath, not JSON in the environment: Linux limits one string there to 128 KiB
          RELEASED_PVS=""
          PV_LIST_OK=false
          for pv_attempt in $(seq 1 6); do
            if PV_LINES=$(kubectl get pv \
              -o jsonpath='{range .items[*]}{.status.phase}{" "}{.spec.claimRef.namespace}{" "}{.metadata.name}{"\n"}{end}'); then
              PV_LIST_OK=true
              RELEASED_PVS=$(printf '%s\n' "${PV_LINES}" | awk -v ns="${RESTORE_TEST_NS}" '$1 == "Released" && $2 == ns { print $3 }')
              if [ -n "${RELEASED_PVS}" ]; then
                break
              fi
            fi
            if [ "${pv_attempt}" -lt 6 ]; then
              sleep 5
            fi
          done
          if [ "${PV_LIST_OK}" != "true" ]; then
            warn "Cleanup: failed to list PersistentVolumes for Released PV cleanup"
          elif [ -n "${RELEASED_PVS}" ]; then
            while IFS= read -r pv; do
              [ -n "${pv}" ] || continue
              if kubectl delete pv "${pv}" --timeout=60s; then
                pass "Cleanup: deleted Released PV '${pv}' (claimRef.namespace=${RESTORE_TEST_NS})"
              else
                warn "Cleanup: failed to delete Released PV '${pv}'"
              fi
            done <<< "${RELEASED_PVS}"
          else
            warn "Cleanup: no Released PV found for '${RESTORE_TEST_NS}' after 6 attempts (30s); check 'kubectl get pv' manually"
          fi
          echo "  NOTE: NFS directory /srv/nfs/k8s/${RESTORE_TEST_NS} remains on the NFS server and must be removed manually if needed."
        else
          warn "Cleanup: failed to delete '${RESTORE_TEST_NS}' (clean up manually, including Released PVs and /srv/nfs/k8s/${RESTORE_TEST_NS})"
        fi
      fi
    fi

    echo ""
  fi
fi

#=========================================
# 5. OPENBAO SNAPSHOT BACKUP
#=========================================
if should_run "openbao"; then
  echo "[OpenBao] Encrypted Raft Snapshot Backup"
  if declare -F openbao_backup_check_activation >/dev/null 2>&1; then
    ob_rc=0
    openbao_backup_check_activation || ob_rc=$?
    case "${OPENBAO_BACKUP_STATE}" in
      ok)
        pass "OpenBao snapshot backup: ${OPENBAO_BACKUP_MSG}"
        if [ -n "${OPENBAO_BACKUP_LAST_SUCCESS}" ]; then
          # Parse RFC3339 UTC timestamp via python3 (avoids BSD vs GNU `date` timezone drift).
          OB_AGE_S=$(python3 - "${OPENBAO_BACKUP_LAST_SUCCESS}" <<'PYEOF' 2>/dev/null || true
import re, sys, time
from datetime import datetime, timezone

raw = sys.argv[1].strip()
m = re.fullmatch(
    r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})",
    raw,
)
if not m:
    sys.exit(1)
date_part, time_part, tz = m.groups()
if tz == "Z":
    tz = "+00:00"
dt = datetime.fromisoformat(f"{date_part}T{time_part}{tz}")
if dt.tzinfo is None:
    sys.exit(1)
ts = int(dt.astimezone(timezone.utc).timestamp())
if ts <= 0:
    sys.exit(1)
print(int(time.time()) - ts)
PYEOF
          )
          if [[ "${OB_AGE_S}" =~ ^-?[0-9]+$ ]]; then
            if [ "${OB_AGE_S}" -lt -300 ]; then
              warn "OpenBao snapshot lastSuccessfulTime is in the future: ${OPENBAO_BACKUP_LAST_SUCCESS}"
            elif [ "${OB_AGE_S}" -le 93600 ]; then
              OB_AGE_H=$(( OB_AGE_S < 0 ? 0 : OB_AGE_S / 3600 ))
              pass "OpenBao snapshot lastSuccessfulTime: ${OPENBAO_BACKUP_LAST_SUCCESS} (${OB_AGE_H}h ago, within 26h)"
            else
              OB_AGE_H=$(( OB_AGE_S / 3600 ))
              fail "OpenBao snapshot lastSuccessfulTime is stale: ${OPENBAO_BACKUP_LAST_SUCCESS} (${OB_AGE_H}h ago > 26h)"
            fi
          else
            warn "OpenBao snapshot lastSuccessfulTime could not be parsed: ${OPENBAO_BACKUP_LAST_SUCCESS}"
          fi
        elif [ -n "${OPENBAO_BACKUP_LAST_SCHEDULE}" ]; then
          fail "OpenBao snapshot CronJob scheduled at ${OPENBAO_BACKUP_LAST_SCHEDULE} but has never succeeded"
        else
          warn "OpenBao snapshot CronJob has not run yet (no lastSuccessfulTime)"
        fi
        ;;
      degraded)
        fail "OpenBao snapshot backup DEGRADED: ${OPENBAO_BACKUP_MSG} (see docs/runbooks/openbao-snapshot-backup.md)"
        ;;
      suspended)
        warn "OpenBao snapshot backup: CronJob storage/openbao-snapshot is suspended"
        ;;
      absent)
        warn "OpenBao snapshot backup: CronJob storage/openbao-snapshot not found"
        ;;
      *)
        warn "OpenBao snapshot backup check inconclusive (${ob_rc}): ${OPENBAO_BACKUP_MSG}"
        ;;
    esac
  else
    warn "OpenBao snapshot backup helper not found (${_OPENBAO_BK_LIB})"
  fi
  echo ""
fi

#=========================================
# 6. CONTROL-PLANE ETCD SNAPSHOT BACKUP (#1178)
#=========================================
if should_run "etcd"; then
  echo "[etcd] Encrypted control-plane etcd snapshot"
  if declare -F openbao_backup_check_activation >/dev/null 2>&1; then
    ob_rc=0
    openbao_backup_check_activation etcd-snapshot || ob_rc=$?
    case "${OPENBAO_BACKUP_STATE}" in
      ok)
        pass "etcd snapshot backup: ${OPENBAO_BACKUP_MSG}"
        pass "etcd snapshot lastSuccessfulTime: ${OPENBAO_BACKUP_LAST_SUCCESS}"
        ;;
      pending)
        if [ -n "${OPENBAO_BACKUP_LAST_SCHEDULE}" ]; then
          fail "etcd snapshot CronJob scheduled at ${OPENBAO_BACKUP_LAST_SCHEDULE} but has never succeeded"
        else
          warn "etcd snapshot backup: ${OPENBAO_BACKUP_MSG}"
        fi
        ;;
      degraded) fail "etcd snapshot backup DEGRADED: ${OPENBAO_BACKUP_MSG} (see docs/runbooks/etcd-snapshot-backup.md)" ;;
      suspended) warn "etcd snapshot backup: CronJob storage/etcd-snapshot is suspended" ;;
      *) warn "etcd snapshot backup: ${OPENBAO_BACKUP_MSG}" ;;
    esac
  else
    warn "etcd snapshot backup helper not found (${_OPENBAO_BK_LIB})"
  fi

  # D-etcd-enckey: whether /etc/kubernetes/enc was saved off the cluster cannot be observed from here.
  # The operator records the key file's SHA-256 after saving it (runbook section 3); a missing record,
  # or a key changed since then, is a warning. The key itself is never copied anywhere by this repo.
  ENC_FILE="${ETCD_ENC_FILE:-/etc/kubernetes/enc/encryption-config.yaml}"
  ENC_SUM=$(sudo -n sha256sum "${ENC_FILE}" 2>/dev/null | cut -d' ' -f1)
  ENC_RECORD=$(kube_get get configmap etcd-backup-enc-record -n storage -o jsonpath='{.data.sha256}')
  if [ -z "${ENC_SUM}" ]; then
    warn "cannot read ${ENC_FILE} (run on a control plane with sudo); offline copy of the encryption key unverified"
  elif [ -z "${ENC_RECORD}" ]; then
    warn "no record that ${ENC_FILE} was saved off the cluster: an etcd snapshot cannot be restored without it (docs/runbooks/etcd-snapshot-backup.md section 3)"
  elif [ "${ENC_RECORD}" != "${ENC_SUM}" ]; then
    warn "${ENC_FILE} changed since it was recorded as saved: save the new file under a NEW name and keep the older copies until the snapshots taken with them expire (docs/runbooks/etcd-snapshot-backup.md section 3)"
  else
    pass "encryption key file matches the recorded offline copy"
  fi
  echo ""
fi

#=========================================
# 7. GITEA ENCRYPTED BACKUP (#1207)
#=========================================
if should_run "gitea"; then
  echo "[gitea] Encrypted Gitea PVC backup"
  if declare -F openbao_backup_check_activation >/dev/null 2>&1; then
    ob_rc=0
    openbao_backup_check_activation gitea-backup devtools || ob_rc=$?
    case "${OPENBAO_BACKUP_STATE}" in
      ok)
        pass "gitea-backup: ${OPENBAO_BACKUP_MSG}"
        pass "gitea-backup lastSuccessfulTime: ${OPENBAO_BACKUP_LAST_SUCCESS}"
        ;;
      pending)
        if [ -n "${OPENBAO_BACKUP_LAST_SCHEDULE}" ]; then
          fail "gitea-backup CronJob scheduled at ${OPENBAO_BACKUP_LAST_SCHEDULE} but has never succeeded"
        else
          warn "gitea-backup: ${OPENBAO_BACKUP_MSG}"
        fi
        ;;
      degraded) fail "gitea-backup DEGRADED: ${OPENBAO_BACKUP_MSG} (see docs/runbooks/gitea-backup.md)" ;;
      suspended) warn "gitea-backup: CronJob devtools/gitea-backup is suspended" ;;
      *) warn "gitea-backup: ${OPENBAO_BACKUP_MSG}" ;;
    esac
  else
    warn "gitea-backup helper not found (${_OPENBAO_BK_LIB})"
  fi
  echo ""
fi

#=========================================
# SUMMARY
#=========================================
TOTAL=$((PASS_COUNT + FAIL_COUNT + WARN_COUNT))
echo "============================================"
echo "BACKUP VERIFICATION SUMMARY"
echo "============================================"
echo "  Total : ${TOTAL}"
echo "  PASS  : ${PASS_COUNT}"
echo "  FAIL  : ${FAIL_COUNT}"
echo "  WARN  : ${WARN_COUNT}"
echo ""

if [ "${FAIL_COUNT}" -eq 0 ] && [ "${WARN_COUNT}" -eq 0 ]; then
  echo "  RESULT: ALL BACKUP CHECKS PASSED"
  echo "============================================"
  exit 0
elif [ "${FAIL_COUNT}" -eq 0 ]; then
  echo "  RESULT: PASSED WITH ${WARN_COUNT} WARNING(S)"
  echo "============================================"
  exit 0
else
  echo "  RESULT: ${FAIL_COUNT} BACKUP CHECK(S) FAILED"
  echo "============================================"
  exit 1
fi
