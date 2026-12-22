#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh
# shellcheck source=scripts/common/lib.sh
source /home/vagrant/scripts/common/lib.sh

CNPG_CHART_VERSION="${CNPG_CHART_VERSION:-0.30.0}"  # app: v1.31.0
# D-CNPG-OPERAND-PIN: tag@digest, same value as gitops/resources/narwhal-db.yaml and scripts/airgap/images.txt (R461)
POSTGRES_VERSION="${POSTGRES_VERSION:-18.7-system-trixie@sha256:12865265f2a0f5bb63c3acd644bc8dc6c3bdf688e7c8a6cf77978d69bfbfca28}"

echo "=== Installing CloudNative-PG v1.31.0 (chart: ${CNPG_CHART_VERSION}) ==="

# Retry wrapper for transient DNS/network failures (mirrors 03-k8s-install.sh pattern)
retry() {
  local n=1 max=5
  until "$@"; do
    if [ "$n" -ge "$max" ]; then
      echo "ERROR: command failed after ${max} attempts: $*" >&2
      return 1
    fi
    echo "  attempt ${n}/${max} failed, retrying in 15s..." >&2
    n=$((n + 1))
    sleep 15
  done
}

# Use local kubeconfig (bypasses VIP) to avoid disruption during master-2 join
export KUBECONFIG=/home/vagrant/.kube/config-local

# Wait for API server to be reachable (may restart under memory pressure)
echo "Waiting for API server..."
for i in {1..30}; do
  if kubectl get nodes &>/dev/null; then
    break
  fi
  echo "API server not ready, retrying... (${i}/30)"
  sleep 10
done

# Create database namespace
kubectl create namespace database --dry-run=client -o yaml | kubectl apply -f -

# Create database credentials secrets (idempotent: reuse existing passwords)
# D-authmig: narwhal-db-credentials bootstrap user changed from 'authentik' to 'narwhal'
# (Authentik SSO removed; 'narwhal' is the neutral CNPG bootstrap owner)
if ! kubectl get secret narwhal-db-credentials -n database &>/dev/null; then
  NARWHAL_DB_PASS=$(generate_password)
  HARBOR_DB_PASS=$(generate_password)
  GITEA_DB_PASS=$(generate_password)
  KEYCLOAK_DB_PASS=$(generate_password)
  # D-1006-SECRET-STDIN (#1006): manifest over stdin (lib.sh secret_create), no value on the kubectl argv.
  secret_create database narwhal-db-credentials \
    username=narwhal \
    password="${NARWHAL_DB_PASS}" \
    harbor-password="${HARBOR_DB_PASS}" \
    gitea-password="${GITEA_DB_PASS}" \
    keycloak-password="${KEYCLOAK_DB_PASS}"
  echo "DB credentials secret created with generated passwords"
else
  HARBOR_DB_PASS=$(kubectl get secret narwhal-db-credentials -n database \
    -o jsonpath='{.data.harbor-password}' | base64 -d)
  GITEA_DB_PASS=$(kubectl get secret narwhal-db-credentials -n database \
    -o jsonpath='{.data.gitea-password}' | base64 -d)
  # keycloak-password may be absent on clusters provisioned before this fix; add it if missing
  kc_pass_b64=$(kubectl get secret narwhal-db-credentials -n database \
      -o jsonpath='{.data.keycloak-password}' 2>/dev/null || true)
  if [ -n "${kc_pass_b64}" ]; then
    KEYCLOAK_DB_PASS=$(kubectl get secret narwhal-db-credentials -n database \
      -o jsonpath='{.data.keycloak-password}' | base64 -d)
  else
    KEYCLOAK_DB_PASS=$(generate_password)
    # D-1006-SECRET-STDIN (#1006): the JSON patch goes over kubectl stdin (lib.sh secret_patch), not -p argv.
    secret_patch --type json --op add database narwhal-db-credentials "keycloak-password=${KEYCLOAK_DB_PASS}"
    echo "Added missing keycloak-password to existing narwhal-db-credentials secret"
  fi
  echo "DB credentials secret already exists, reusing existing passwords"
fi

# D-CNPG-NO-PLAINTEXT (#1124, R503): stop before the operator or the Cluster is touched. An empty password would
# clear the role's password with exit 0. Recovery: put the application's current
# password back in the Secret (Harbor's copy is devtools/harbor-db-credentials) and re-run. A new value also has to
# reach the application: docs/runbooks/database-password-rotation.md (#1129).
for app in harbor gitea keycloak; do
  case "${app}" in
    harbor) app_pass="${HARBOR_DB_PASS}" ;;
    gitea) app_pass="${GITEA_DB_PASS}" ;;
    keycloak) app_pass="${KEYCLOAK_DB_PASS}" ;;
  esac
  if [ -z "${app_pass}" ]; then
    echo "ERROR: database/narwhal-db-credentials key ${app}-password is missing or empty. Put back the password the application uses now (for a new one see docs/runbooks/database-password-rotation.md), then re-run 07-cnpg.sh." >&2
    exit 1
  fi
done
unset app app_pass

# Add CNPG Helm repo (retry for transient DNS timeouts, e.g. cloudnative-pg.github.io lookup failure)

# Install CNPG Operator (no --wait: avoids atomic rollback on timeout)
# D1: Bound operator resources (chart 0.30.0 resources -> manager); cost: 50m/128Mi
# reserved, 300m/256Mi ceiling. Escape: tune these values if reconciliation is throttled.
retry helm upgrade --install cnpg "$(chart cloudnative-pg)" \
  --force-conflicts \
  --namespace platform-system \
  --create-namespace \
  --version "${CNPG_CHART_VERSION}" \
  --set resources.requests.cpu=50m \
  --set resources.requests.memory=128Mi \
  --set resources.limits.cpu=300m \
  --set resources.limits.memory=256Mi \
  --timeout 5m || echo "WARN: CNPG operator install timed out, waiting manually..."

# Wait for operator pod to be ready (must be running before creating CRs)
echo "Waiting for CNPG operator pod..."
CNPG_READY=false
for attempt in {1..60}; do
  if kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=cloudnative-pg -n platform-system --timeout=10s 2>/dev/null; then
    echo "CNPG operator pod is ready"
    CNPG_READY=true
    break
  fi
  echo "CNPG operator not ready yet... (${attempt}/60)"
  sleep 10
done

if [ "${CNPG_READY}" != "true" ]; then
  echo "ERROR: CNPG operator pod did not become ready after 10 minutes"
  kubectl get pods -n platform-system || true
  kubectl describe pod -l app.kubernetes.io/name=cloudnative-pg -n platform-system 2>/dev/null | tail -20 || true
  exit 1
fi

# Wait extra for webhook to be fully registered
echo "Waiting for CNPG webhook to be ready..."
sleep 15

#=========================================
# Create Unified PostgreSQL HA Cluster
#=========================================
echo "=== Creating Unified PostgreSQL HA Cluster (narwhal-db) ==="

# CNPG bootstrap uses narwhal-db-credentials directly (username/password fields)
# S3 credentials: per-client random keys (D-s3auth). ensure_s3_identities (lib.sh) creates the
# cnpg/loki/tempo/velero client Secrets plus the SeaweedFS server config; an existing random key
# is kept, the historic admin/admin pair is replaced once, a half-filled pair or a read error
# fails closed. 14-gitops-bootstrap.sh no longer applies a cnpg-s3-credentials Secret.
ensure_s3_identities || { echo "ERROR: cannot ensure the SeaweedFS S3 identities" >&2; exit 1; }
# D-s3ops-5 (#415): roll the S3 server when the identities file changed (no-op while the
# seaweedfs-s3 Deployment does not exist yet, i.e. on a clean install).
s3_sync_server_config || { echo "ERROR: cannot sync the SeaweedFS S3 server config" >&2; exit 1; }

# Write cluster manifest to temp file (avoids heredoc + if + set -e issues)
CLUSTER_MANIFEST=$(mktemp)
cat > "${CLUSTER_MANIFEST}" <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: narwhal-db
  namespace: database
spec:
  # D-CNPG-ONE-SPEC (#1128, R504): this manifest equals the Cluster in gitops/resources/narwhal-db.yaml, which
  # 14-gitops-bootstrap.sh applies over it. Rationale for every field is there; change both together. A difference
  # here moves backups or restarts instances each time this script is re-run. Escape hatch: add the field to the
  # reasoned allow-list of scripts/test/lib/check-cnpg-spec-parity.py.
  instances: 2
  imageName: ghcr.io/cloudnative-pg/postgresql:${POSTGRES_VERSION}

  # D-pvb-exclude (#431)
  inheritedMetadata:
    annotations:
      backup.velero.io/backup-volumes-excludes: pgdata

  # D-CNPG-NO-PLAINTEXT (#1124, R503): no user, password or app database here. The Cluster object is readable without
  # Secret access; the ensure-databases step below is the only place that creates harbor, gitea and keycloak.
  bootstrap:
    initdb:
      database: narwhal
      owner: narwhal
      dataChecksums: true
      secret:
        name: narwhal-db-credentials

  storage:
    size: 20Gi
    storageClass: nfs-csi

  # D-CNPG-RESOURCES: kept in sync with gitops/resources/narwhal-db.yaml (applied to the live Cluster by 14-gitops-bootstrap.sh; no Argo Application owns it).
  # No CPU limit: CFS throttling delays /healthz and turns a busy moment into a liveness failure.
  resources:
    requests:
      memory: "512Mi"
      cpu: "250m"
    limits:
      memory: "1Gi"

  postgresql:
    parameters:
      shared_buffers: "256MB"
      effective_cache_size: "768MB"
      work_mem: "8MB"
      max_connections: "200"
      max_wal_size: "1GB"

  # D-CNPG-MON (#600)
  monitoring:
    enablePodMonitor: true

  # D-CNPG-RESTART-AMP
  probes:
    liveness:
      periodSeconds: 10
      timeoutSeconds: 10
      failureThreshold: 12
      isolationCheck:
        enabled: true
        connectionTimeout: 5000
        requestTimeout: 5000

  # D-CNPG-AA-REQUIRED (#564), plus a disk-pressure toleration
  affinity:
    podAntiAffinityType: required
    topologyKey: kubernetes.io/hostname
    tolerations:
      - key: node.kubernetes.io/disk-pressure
        operator: Exists
        effect: NoSchedule

  backup:
    barmanObjectStore:
      destinationPath: s3://cnpg-backup/narwhal-db
      endpointURL: http://seaweedfs-s3.storage.svc.cluster.local:8333
      s3Credentials:
        accessKeyId:
          name: cnpg-s3-credentials
          key: ACCESS_KEY_ID
        secretAccessKey:
          name: cnpg-s3-credentials
          key: ACCESS_SECRET_KEY
      wal:
        compression: gzip
      data:
        compression: gzip
    retentionPolicy: "7d"
EOF

bash /home/vagrant/scripts/gitops/apply-topology.sh --cnpg "${CLUSTER_MANIFEST}"

# Create unified PostgreSQL cluster (retry for webhook readiness)
CLUSTER_CREATED=false
for attempt in {1..15}; do
  if kubectl apply -f "${CLUSTER_MANIFEST}" 2>/dev/null; then
    echo "narwhal-db Cluster CR created successfully"
    CLUSTER_CREATED=true
    break
  fi
  echo "CNPG webhook not ready, retrying... (${attempt}/15)"
  sleep 15
done
rm -f "${CLUSTER_MANIFEST}"

if [ "${CLUSTER_CREATED}" != "true" ]; then
  echo "ERROR: Failed to create narwhal-db cluster after 15 attempts"
  exit 1
fi

# Wait for PostgreSQL cluster to be ready (poll readyInstances == spec.instances with 10m timeout)
echo "Waiting for PostgreSQL cluster to be ready..."
CLUSTER_READY=false
for attempt in {1..60}; do
  SPEC_INSTANCES=$(kubectl get cluster narwhal-db -n database \
    -o jsonpath='{.spec.instances}' 2>/dev/null || echo "0")
  READY_INSTANCES=$(kubectl get cluster narwhal-db -n database \
    -o jsonpath='{.status.readyInstances}' 2>/dev/null || echo "0")
  # jsonpath prints an empty string when the field is absent, and `||` never fires
  # because kubectl exited 0 — so the default is not applied and the numeric test
  # below aborts the loop body with "[: : integer expression expected" every tick.
  # status.readyInstances is absent for the whole "Setting up primary" phase, which
  # is exactly when this loop is supposed to be waiting.
  [ -n "${SPEC_INSTANCES//[!0-9]/}" ] || SPEC_INSTANCES=0
  [ -n "${READY_INSTANCES//[!0-9]/}" ] || READY_INSTANCES=0
  if [ "${SPEC_INSTANCES}" -gt 0 ] && [ "${READY_INSTANCES}" -ge "${SPEC_INSTANCES}" ]; then
    echo "PostgreSQL cluster ready: ${READY_INSTANCES}/${SPEC_INSTANCES} instances"
    CLUSTER_READY=true
    break
  fi
  echo "  Cluster not ready yet (${READY_INSTANCES:-0}/${SPEC_INSTANCES:-?}), waiting... (${attempt}/60)"
  sleep 10
done

if [ "${CLUSTER_READY}" != "true" ]; then
  echo "ERROR: PostgreSQL cluster did not become ready after 10 minutes"
  kubectl get cluster narwhal-db -n database || true
  kubectl get pods -n database || true
  exit 1
fi

# Wait for primary pod to be Ready before exec-ing into it
kubectl wait --for=condition=Ready pod -l "cnpg.io/cluster=narwhal-db,role=primary" \
  -n database --timeout=120s || true

#=========================================
# Ensure all required users and databases exist (idempotent)
# D-CNPG-NO-PLAINTEXT (#1124, R503): the only place that creates the harbor, gitea and keycloak users and databases
# and sets their passwords. Each statement is guarded by an existence check, so re-running is safe.
# Fails closed (07 is a critical script, Phase 2 stops): an empty password would clear the role's password with
# exit 0, and without these users Harbor, Gitea and Keycloak cannot log in. Recovery: fix the cause, re-run 07.
# A failing 07 also skips the PgBouncer Pooler and the ScheduledBackup below, so there are no scheduled backups
# until a run succeeds. Escape hatch: create the users by hand, remove 07-cnpg.sh from CRITICAL_SCRIPTS in
# 06-phase2-start.sh, and apply the Pooler and ScheduledBackup by hand (removing the entry alone does not).
#=========================================
echo "=== Ensuring required databases exist (idempotent) ==="

# Build idempotent SQL: create user+db only when absent, set password unconditionally
# (password update is safe because the secret already holds the correct value)
# D-NO-SECRET-SERVERLOG (#1122, R502): two protections, each covers what the other cannot.
# 1. The passwords travel as bind parameters, never as SQL text, because the crash report (postmaster) and the
#    deadlock report (the OTHER session) print the statement and no setting of this session controls them.
#    base64 keeps quotes and backslashes out of psql argument parsing. Cost: psql 16+ (\bind).
# 2. SET log_min_messages = panic, first: this session writes nothing to the server log. CONTEXT carries the
#    nested CREATE/ALTER USER with its password, and the statement/duration logs carry the bind values.
#    log_error_verbosity = terse is NOT enough: CNPG forces log_destination=csvlog, which writes DETAIL and
#    CONTEXT at any verbosity.
# 3. lock_timeout and statement_timeout bound one attempt, so a blocked lock cannot hang Phase 2 and the retry runs.
#    Measured on a local-disk kind cluster: CREATE DATABASE at most 27ms, ALTER ROLE 5ms; 10s and 60s leave room
#    for slow NFS. Worst case with a held lock is about 6 x 10s plus 50s of sleep. Escape hatch: raise the values.
# Accepted cost: errors of this session are no longer in the server log. psql still prints them, so keep
# ON_ERROR_STOP and never add -a, -b, -e or -E. Escape hatch: drop the SET and accept passwords in the pod log.
HARBOR_PW_B64=$(printf '%s' "${HARBOR_DB_PASS}" | base64 | tr -d '\n')
GITEA_PW_B64=$(printf '%s' "${GITEA_DB_PASS}" | base64 | tr -d '\n')
KEYCLOAK_PW_B64=$(printf '%s' "${KEYCLOAK_DB_PASS}" | base64 | tr -d '\n')
ENSURE_SQL=$(cat <<ENDSQL
SET log_min_messages = panic;
SET lock_timeout = '10s';
SET statement_timeout = '60s';
SELECT set_config('narwhal.harbor_pw', convert_from(decode(\$1, 'base64'), 'UTF8'), false) IS NOT NULL AS harbor,
       set_config('narwhal.gitea_pw', convert_from(decode(\$2, 'base64'), 'UTF8'), false) IS NOT NULL AS gitea,
       set_config('narwhal.keycloak_pw', convert_from(decode(\$3, 'base64'), 'UTF8'), false) IS NOT NULL AS keycloak
\bind '${HARBOR_PW_B64}' '${GITEA_PW_B64}' '${KEYCLOAK_PW_B64}' \g
DO \$\$
BEGIN
  -- harbor
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harbor') THEN
    EXECUTE format('CREATE USER harbor WITH PASSWORD %L', current_setting('narwhal.harbor_pw'));
    RAISE NOTICE 'Created user harbor';
  ELSE
    EXECUTE format('ALTER USER harbor WITH PASSWORD %L', current_setting('narwhal.harbor_pw'));
  END IF;
  -- gitea
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gitea') THEN
    EXECUTE format('CREATE USER gitea WITH PASSWORD %L', current_setting('narwhal.gitea_pw'));
    RAISE NOTICE 'Created user gitea';
  ELSE
    EXECUTE format('ALTER USER gitea WITH PASSWORD %L', current_setting('narwhal.gitea_pw'));
  END IF;
  -- keycloak
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'keycloak') THEN
    EXECUTE format('CREATE USER keycloak WITH PASSWORD %L', current_setting('narwhal.keycloak_pw'));
    RAISE NOTICE 'Created user keycloak';
  ELSE
    EXECUTE format('ALTER USER keycloak WITH PASSWORD %L', current_setting('narwhal.keycloak_pw'));
  END IF;
END
\$\$;
SELECT format('CREATE DATABASE %I OWNER %I', 'harbor', 'harbor') WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'harbor')\gexec
SELECT format('CREATE DATABASE %I OWNER %I', 'gitea', 'gitea') WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'gitea')\gexec
SELECT format('CREATE DATABASE %I OWNER %I', 'keycloak', 'keycloak') WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'keycloak')\gexec
GRANT ALL PRIVILEGES ON DATABASE harbor TO harbor;
GRANT ALL PRIVILEGES ON DATABASE gitea TO gitea;
GRANT ALL PRIVILEGES ON DATABASE keycloak TO keycloak;
ENDSQL
)

# VERBOSITY=terse (R501): a failed CREATE/ALTER USER would otherwise print the statement, with the password, in CONTEXT.
# Pipe SQL to psql via stdin (kubectl exec -i). The CNPG postgres container
# has a READ-ONLY root filesystem, so we must NOT copy a file into the pod
# (kubectl cp / tar fails with "Read-only file system").
# Bounded retry with a fresh primary lookup each time: a switchover right after bootstrap is legitimate.
ENSURE_OK=false
PRIMARY_POD=""
for attempt in 1 2 3 4 5 6; do
  PRIMARY_POD=$(kubectl get pod -n database \
    -l "cnpg.io/cluster=narwhal-db,role=primary" \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || echo "")
  if [ -z "${PRIMARY_POD}" ]; then
    echo "  no primary pod for narwhal-db yet (attempt ${attempt}/6)"
  else
    echo "Primary pod: ${PRIMARY_POD}"
    if printf '%s\n' "${ENSURE_SQL}" | kubectl exec -i -n database "${PRIMARY_POD}" -- \
        psql -U postgres -v ON_ERROR_STOP=1 -v VERBOSITY=terse; then
      ENSURE_OK=true
      break
    fi
    echo "  ensure-databases SQL failed (attempt ${attempt}/6)"
  fi
  if [ "${attempt}" -lt 6 ]; then sleep 10; fi
done

if [ "${ENSURE_OK}" != "true" ]; then
  echo "ERROR: ensure-databases step failed; harbor, gitea and keycloak users or databases may be missing." >&2
  echo "ERROR: check 'kubectl get cluster,pods -n database', then re-run 07-cnpg.sh." >&2
  exit 1
fi
echo "Ensure-databases step completed successfully"

kubectl exec -n database "${PRIMARY_POD}" -- \
  psql -U postgres -c "\l" 2>/dev/null | grep -E "harbor|gitea|keycloak" || true

#=========================================
# Create PgBouncer Connection Pooler
#=========================================
echo "=== Creating PgBouncer Connection Pooler ==="

cat <<EOF | kubectl apply -f - || echo "WARN: PgBouncer pooler creation failed, continuing..."
apiVersion: postgresql.cnpg.io/v1
kind: Pooler
metadata:
  name: narwhal-db-pooler-rw
  namespace: database
spec:
  cluster:
    name: narwhal-db
  instances: 1
  type: rw
  pgbouncer:
    poolMode: transaction
    parameters:
      max_client_conn: "1000"
      default_pool_size: "25"
      min_pool_size: "5"
      reserve_pool_size: "5"
      reserve_pool_timeout: "3"
      server_idle_timeout: "60"
    # Resource limits for PgBouncer pods
  template:
    spec:
      containers:
        - name: pgbouncer
          resources:
            requests:
              memory: "64Mi"
              cpu: "50m"
            limits:
              memory: "128Mi"
              cpu: "200m"
EOF

# Wait for pooler pods
echo "Waiting for PgBouncer pooler..."
sleep 5
kubectl wait --for=condition=Ready pod -l cnpg.io/poolerName=narwhal-db-pooler-rw -n database --timeout=120s || true

#=========================================
# Create ScheduledBackup
#=========================================
echo "=== Creating ScheduledBackup (daily at 02:00) ==="

cat <<EOF | kubectl apply -f - || echo "WARN: ScheduledBackup creation failed, continuing..."
apiVersion: postgresql.cnpg.io/v1
kind: ScheduledBackup
metadata:
  name: narwhal-db-backup
  namespace: database
spec:
  schedule: "0 0 2 * * *"
  backupOwnerReference: self
  cluster:
    name: narwhal-db
EOF

# D2: Consumers use the existing CNPG -rw FQDN; avoid ExternalName findings.
# Cost: consumers depend on the database namespace name. Escape: restore aliases
# before reverting consumer hosts. Existing live aliases are deleted only after
# consumer rollout + login/write verification; never delete them during bootstrap.

echo "=== CNPG Unified PostgreSQL HA Cluster Ready ==="
echo ""
echo "=========================================="
echo "PostgreSQL Unified Cluster: narwhal-db"
echo "=========================================="
echo "Namespace: database"
echo "Instances: ${SPEC_INSTANCES} (${NARWHAL_TOPOLOGY:-ha} topology)"
echo "PgBouncer: 1 pooler pod (transaction mode)"
echo ""
echo "Databases:"
echo "  narwhal   - owner: narwhal   (bootstrap owner; password in secret: narwhal-db-credentials/password)"
echo "  harbor    - owner: harbor    (password in secret: narwhal-db-credentials/harbor-password)"
echo "  gitea     - owner: gitea     (password in secret: narwhal-db-credentials/gitea-password)"
echo "  keycloak  - owner: keycloak  (password in secret: narwhal-db-credentials/keycloak-password)"
echo ""
echo "Connection (via PgBouncer):"
echo "  Host: narwhal-db-pooler-rw.database.svc.cluster.local"
echo "  Port: 5432"
echo ""
echo "Connection (direct, bypassing pooler):"
echo "  Host: narwhal-db-rw.database.svc.cluster.local"
echo "  Port: 5432"
echo ""
kubectl get cluster -n database
kubectl get pooler -n database
# Informational listing — must not decide the script's exit status.
kubectl get pods -n database || true
