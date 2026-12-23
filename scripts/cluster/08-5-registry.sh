#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh
source /home/vagrant/scripts/common/lib.sh

echo "=== Installing Registry Apps (Harbor) ==="

export KUBECONFIG=/home/vagrant/.kube/config-local

#=========================================
# Harbor (Container Registry) - ARM64 images
#=========================================
echo "=== Installing Harbor ==="

# Wait for unified PostgreSQL cluster (narwhal-db) to be ready
echo "Waiting for PostgreSQL (narwhal-db) to be ready..."
kubectl wait --for=condition=Ready cluster/narwhal-db -n database --timeout=300s || true

# Create namespace before Harbor credentials and Helm installation
kubectl create namespace devtools --dry-run=client -o yaml | kubectl apply -f -

# Harbor admin credentials — build harbor-secrets (used by GitOps YAML)
# Key: HARBOR_ADMIN_PASSWORD (required by harbor chart existingSecretAdminPasswordKey)
HARBOR_ADMIN_PASS=$(generate_password)
if ! kubectl get secret harbor-secrets -n devtools &>/dev/null; then
  # D-1006-SECRET-STDIN (#1006): manifest over stdin (lib.sh secret_create), no value on the kubectl argv.
  secret_create devtools harbor-secrets \
    HARBOR_ADMIN_PASSWORD="${HARBOR_ADMIN_PASS}"
  echo "Harbor admin secret created (harbor-secrets)"
else
  HARBOR_ADMIN_PASS=$(kubectl get secret harbor-secrets -n devtools \
    -o jsonpath='{.data.HARBOR_ADMIN_PASSWORD}' | base64 -d)
  echo "Harbor admin secret already exists, reusing"
fi

# Harbor internal shared secrets (secretKey/core/jobservice) — externalized (no plaintext in git)
# Keys read by harbor chart: secretKey (existingSecretSecretKey), secret (core.existingSecret), JOBSERVICE_SECRET (jobservice.existingSecret)
if ! kubectl get secret harbor-shared-secrets -n devtools &>/dev/null; then
  secret_create devtools harbor-shared-secrets \
    secretKey="$(openssl rand -hex 8)" \
    secret="$(openssl rand -hex 8)" \
    JOBSERVICE_SECRET="$(openssl rand -hex 8)"
  echo "Harbor shared secrets created (harbor-shared-secrets)"
else
  echo "Harbor shared secrets already exist, reusing"
fi

# Harbor DB password — provided by 07-cnpg.sh via narwhal-db-credentials Secret
HARBOR_DB_PASS=$(kubectl get secret narwhal-db-credentials -n database \
  -o jsonpath='{.data.harbor-password}' | base64 -d)

# harbor-db-credentials: cross-namespace copy for harbor chart (devtools ns)
# Harbor chart external DB existingSecret requires key 'password' in same namespace
# D-1129-HARBOR (#1129): this copy was written only once, so a rotated password never reached Harbor. It is now
# synced on every run, after the new value has logged in: a value the role does not accept (07-cnpg.sh not yet
# run, or a half-done rotation) leaves the working Secret untouched. harbor-core and harbor-jobservice are
# restarted further down.
if [ -z "${HARBOR_DB_PASS}" ]; then
  echo "ERROR: narwhal-db-credentials/harbor-password is empty. Ensure 07-cnpg.sh ran successfully." >&2
  exit 1
fi
if ! db_login_ok harbor harbor "${HARBOR_DB_PASS}"; then
  echo "ERROR: could not log in to the database as harbor with narwhal-db-credentials/harbor-password (reason above); harbor-db-credentials left unchanged. If the login was rejected, run 07-cnpg.sh first." >&2
  exit 1
fi
if ! kubectl get secret harbor-db-credentials -n devtools &>/dev/null; then
  secret_create devtools harbor-db-credentials \
    password="${HARBOR_DB_PASS}"
  echo "Harbor DB credentials secret created (harbor-db-credentials in devtools)"
else
  secret_patch devtools harbor-db-credentials "password=${HARBOR_DB_PASS}"
  echo "harbor-db-credentials synced to narwhal-db-credentials/harbor-password"
fi

# D-HARBOR-OIDC-TRUST: Harbor core must trust the Narwhal CA so 11-3 can enable
# oidc_verify_cert. 08-6 later overwrites this secret with narwhal+k8s CA; seeding it here
# keeps harbor-core from sitting in ContainerCreating on a missing secret until 08-6 runs.
if ! kubectl get secret narwhal-ca-cert -n devtools >/dev/null 2>&1; then
  HARBOR_CA=$(kubectl get secret narwhal-wildcard-tls -n platform-system -o jsonpath='{.data.ca\.crt}' 2>/dev/null | base64 -d || true)
  if [ -z "${HARBOR_CA}" ]; then
    echo "ERROR: no CA in narwhal-wildcard-tls (platform-system); Harbor cannot trust Keycloak TLS." >&2
    exit 1
  fi
  kubectl create secret generic narwhal-ca-cert --from-literal=ca.crt="${HARBOR_CA}" -n devtools
fi

HARBOR_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install harbor "$(chart harbor)" \
    --force-conflicts \
    --namespace devtools \
    --version 1.20.0 \
    --set expose.type=clusterIP \
    --set expose.tls.enabled=false \
    --set externalURL=http://harbor.local \
    --set existingSecretAdminPassword=harbor-secrets \
    --set existingSecretAdminPasswordKey=HARBOR_ADMIN_PASSWORD \
    --set existingSecretSecretKey=harbor-shared-secrets \
    --set caBundleSecretName=narwhal-ca-cert \
    --set core.existingSecret=harbor-shared-secrets \
    --set jobservice.existingSecret=harbor-shared-secrets \
    --set-string 'jobservice.podAnnotations.backup\.velero\.io/backup-volumes-excludes=job-logs' \
    --set database.type=external \
    --set database.external.host=narwhal-db-rw.database.svc.cluster.local \
    --set database.external.port=5432 \
    --set database.external.username=harbor \
    --set database.external.existingSecret=harbor-db-credentials \
    --set database.external.coreDatabase=harbor \
    --set persistence.enabled=true \
    --set persistence.persistentVolumeClaim.registry.storageClass=nfs-csi \
    --set persistence.persistentVolumeClaim.registry.size=20Gi \
    --set persistence.persistentVolumeClaim.jobservice.storageClass=nfs-csi \
    --set persistence.persistentVolumeClaim.trivy.storageClass=nfs-csi \
    --set redis.type=internal \
    --set trivy.enabled=false \
    --set metrics.enabled=false \
    --set core.image.repository=docker.io/goharbor/harbor-core \
    --set core.image.tag=v2.16.0 \
    --set jobservice.image.repository=docker.io/goharbor/harbor-jobservice \
    --set jobservice.image.tag=v2.16.0 \
    --set registry.registry.image.repository=docker.io/goharbor/registry-photon \
    --set registry.registry.image.tag=v2.16.0 \
    --set registry.controller.image.repository=docker.io/goharbor/harbor-registryctl \
    --set registry.controller.image.tag=v2.16.0 \
    --set portal.image.repository=docker.io/goharbor/harbor-portal \
    --set portal.image.tag=v2.16.0 \
    --set nginx.image.repository=docker.io/goharbor/nginx-photon \
    --set nginx.image.tag=v2.16.0 \
    --set redis.internal.image.repository=docker.io/goharbor/valkey-photon \
    --set redis.internal.image.tag=v2.16.0; then
    HARBOR_OK=true; break
  fi
  echo "Harbor install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${HARBOR_OK}" != true ]; then
  echo "ERROR: Harbor install failed after 5 attempts." >&2
  exit 1
fi

# Opt Harbor SSO-facing pods out of Istio ambient mesh (cookie handling)
for harbor_deploy in harbor-core harbor-nginx harbor-portal; do
  kubectl patch deployment "${harbor_deploy}" -n devtools --type='json' \
    -p='[{"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]' 2>/dev/null || true
done

# D-1129-HARBOR (#1129): in this chart (1.20.0, metrics off) only harbor-core reads harbor-db-credentials, and only
# at container start. harbor-jobservice gets the same password from core at its own start (the exporter, which
# would read the Secret, is off). Helm does not roll for a Secret it does not render, so restart core when a
# running pod still holds another value, and jobservice after core is verified (harbor_jobservice_sync). Cost: one
# more rollout when the upgrade above did not already replace the pod. Escape hatch: none needed, a re-run converges.
kubectl rollout status deployment/harbor-core -n devtools --timeout=300s || true
if ! pods_env_is devtools app=harbor,component=core core POSTGRESQL_PASSWORD "${HARBOR_DB_PASS}"; then
  echo "harbor-core does not hold the current DB password; restarting it"
  kubectl rollout restart deployment/harbor-core -n devtools
  # Polled: right after a rollout one exec or list can fail although the new pod holds the value.
  harbor_core_current=false
  if kubectl rollout status deployment/harbor-core -n devtools --timeout=600s; then
    for attempt in $(seq 1 10); do
      if pods_env_is devtools app=harbor,component=core core POSTGRESQL_PASSWORD "${HARBOR_DB_PASS}"; then
        harbor_core_current=true
        break
      fi
      sleep 5
    done
  fi
  if [ "${harbor_core_current}" != true ]; then
    echo "ERROR: harbor-core is not running with the password from harbor-db-credentials." >&2
    echo "  Check: kubectl get pods -n devtools -l component=core; kubectl logs -n devtools deploy/harbor-core --tail=50" >&2
    exit 1
  fi
fi
echo "Harbor DB password verified (role login and running harbor-core)"
if ! harbor_jobservice_sync; then
  echo "ERROR: harbor-jobservice did not restart with the current database password." >&2
  echo "  Check: kubectl get pods -n devtools -l component=jobservice; kubectl logs -n devtools deploy/harbor-jobservice --tail=50" >&2
  exit 1
fi

echo "Harbor installed"

#=========================================
# Harbor: Offline Security DB Project
#=========================================
echo "Configuring Harbor offline security DB project..."

# Wait for Harbor to be ready before API calls
echo "Waiting for Harbor core pod..."
# rollout status, not `kubectl wait pod -l`: after a rollout the old pod can still be terminating, and waiting on
# it for Ready runs the whole 300s (measured while rotating, #1129).
kubectl rollout status deployment/harbor-core -n devtools --timeout=300s || true

# Wait for Harbor API to respond via internal ClusterIP
# (harbor.local.narwhal.internal DNS is not yet available — dnsmasq runs at step 10)
HARBOR_CORE_IP=$(kubectl get svc harbor-core -n devtools -o jsonpath='{.spec.clusterIP}' 2>/dev/null || echo "")
HARBOR_HEALTH="000"
for attempt in $(seq 1 15); do
  if [ -z "${HARBOR_CORE_IP}" ]; then
    HARBOR_CORE_IP=$(kubectl get svc harbor-core -n devtools -o jsonpath='{.spec.clusterIP}' 2>/dev/null || echo "")
  fi
  HARBOR_HEALTH=$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' "http://${HARBOR_CORE_IP}/api/v2.0/systeminfo" 2>/dev/null || echo "000")
  if [ "${HARBOR_HEALTH}" = "200" ]; then
    echo "Harbor API ready (internal ClusterIP)"
    break
  fi
  echo "Harbor API not ready (HTTP ${HARBOR_HEALTH}), attempt ${attempt}/15..."
  sleep 10
done

if [ "${HARBOR_HEALTH}" = "200" ]; then
  HARBOR_API="http://${HARBOR_CORE_IP}/api/v2.0"
  # trivy-db project (narwhal#48): this only creates the EMPTY project. The operator-run
  # scripts/airgap/lib/push-security-db.sh lands the offline-fetched Trivy DB/Java DB/checks bundle here, and
  # gitops/resources/trivy-operator.yaml points dbRegistry/javaDbRegistry/
  # policiesBundle.registry at harbor.devtools.svc.cluster.local/trivy-db/... instead
  # of ghcr.io — that is the actual fix for #48's "scan Job pulls the DB live from the
  # internet" gap. Public (no auth) so pulling it needs no credential in gitops/ — the
  # trivy-operator chart has no existingSecret option for dbRepository credentials,
  # only plaintext value fields, which docs/common/agent-operational-rules.md forbids putting in git. Public is an
  # acceptable trade here: this project is airgapped from the real internet in the
  # first place, so an unauthenticated pull is only reachable from inside the cluster
  # network. Idempotent: Harbor 400s on an existing project name, which is fine here.
  curl_config user "admin:${HARBOR_ADMIN_PASS}" | curl -sk -K - -X POST "${HARBOR_API}/projects" \
    -H "Content-Type: application/json" \
    -d '{"project_name":"trivy-db","metadata":{"public":"true"}}' 2>/dev/null || true
  echo "Harbor: trivy-db project ensured (public, for narwhal#48 offline vulnerability DB)"

  # D-SECDB-AUTO-ROBOT (#585): the in-cluster refresh CronJob (gitops/resources/trivy-db-refresh.yaml)
  # pushes with a Harbor ROBOT account scoped to this one project (repository push+pull, nothing
  # else), never the admin credential. The robot secret lives only in the Secret
  # security-system/trivy-db-refresh (keys registry, username, password), never in git.
  # Idempotent: an existing robot is checked with its Secret; a missing/stale Secret is rotated
  # (PATCH). A missing robot is created. No expiry (duration -1); Warn, not fail: Harbor itself is healthy without it, and
  # airgap installs (provider kakao) never render the CronJob.
  # D-SECDB-AUTO-RETENTION: every push of a moving tag (trivy-db:2, trivy-java-db:1) leaves the
  # previous artifact untagged in Harbor (live 2026-11-08: 3 artifacts each, 139 MB + 995 MB, and the
  # project had no retention policy). A project retention policy keeps the 2 most recently pushed
  # artifacts per repository, untagged ones included, and the system GC reclaims their blobs. Keep
  # 2 = the current DB plus one rollback step. GC is system-wide: it is created only when no
  # schedule exists (an operator's schedule is not overwritten) and never with delete_untagged, so it
  # cannot touch other projects' untagged artifacts. Cost: one extra copy of each DB (~1.2 GB).
  # Escape hatch: delete the retention policy / GC schedule in the Harbor UI (re-running this script
  # recreates the retention policy).
  DOMAIN="${DOMAIN:-local.narwhal.internal}"
  HARBOR_REGISTRY="${HARBOR_REGISTRY:-harbor.${DOMAIN}}"
  SECDB_KEEP=2
  ensure_namespace security-system >/dev/null
  SECDB_ROBOT_PW=""
  if SECDB_ROBOT_PW=$(read_secret_field trivy-db-refresh security-system password) && [ -n "${SECDB_ROBOT_PW}" ]; then
    SECDB_ROBOT_HAS_SECRET=1
  else
    SECDB_ROBOT_HAS_SECRET=0
    # Harbor wants upper, lower and a digit in a robot secret; generate_password does not guarantee it.
    SECDB_ROBOT_PW="$(generate_password)Aa1"
  fi
  SECDB_RC=0
  SECDB_ROBOT_OUT=$(HARBOR_API="${HARBOR_API}" HARBOR_REGISTRY="${HARBOR_REGISTRY}" HARBOR_ADMIN_PASS="${HARBOR_ADMIN_PASS}" \
      SECDB_KEEP="${SECDB_KEEP}" SECDB_ROBOT_PW="${SECDB_ROBOT_PW}" SECDB_ROBOT_HAS_SECRET="${SECDB_ROBOT_HAS_SECRET}" \
      python3 - <<'PYEOF'
import base64, json, os, sys, time, urllib.error, urllib.parse, urllib.request

# D1 (D-SECDB-API-BASE): keep the REST prefix; only token auth uses the origin.
# Cost: two bases; escape: update both if Harbor changes its API routing.
API = os.environ["HARBOR_API"].rstrip("/")
API_BASE = API[:-len("/api/v2.0")] if API.endswith("/api/v2.0") else API
REGISTRY = os.environ["HARBOR_REGISTRY"]
AUTH = "Basic " + base64.b64encode(("admin:" + os.environ["HARBOR_ADMIN_PASS"]).encode()).decode()
PROJECT, ROBOT = "trivy-db", "trivy-db-refresh"
KEEP = int(os.environ["SECDB_KEEP"])
PW = os.environ["SECDB_ROBOT_PW"]
HAS_SECRET = os.environ["SECDB_ROBOT_HAS_SECRET"] == "1"

# D-SECDB-RETENTION-RETRY: right after helm install, harbor-core answers /systeminfo while
# jobservice (and its nfs-csi PVC) can still be starting, causing transient 5xx on /retentions
# and /system/gc/schedule. Retry 5xx (never 4xx) with bounded backoff totaling 180s
# (5+10+15+30+60+60s, 6 retries / 7 attempts); if retention/GC still fail, keep the robot
# Secret and warn specifically about retention/GC so Trivy DB auto-refresh is unblocked.
# Cost: at most 180s backoff per call (540s across retention + GC GET + GC POST),
# plus network time (30s socket timeout per HTTP attempt); success stops retries early.
# Escape hatch: export SECDB_RETRY_DELAYS="" to skip retries, re-run 08-5-registry.sh later,
# or configure retention/GC in the Harbor UI.
_raw_delays = os.environ.get("SECDB_RETRY_DELAYS")
RETRY_DELAYS = (5, 10, 15, 30, 60, 60) if _raw_delays is None else tuple(
    max(0.0, float(x)) for x in _raw_delays.split(",") if x.strip()
)


def call(method, path, body=None, retry_5xx=False):
    # Errors never echo the request body (it can carry the robot secret).
    delays = RETRY_DELAYS if retry_5xx else ()
    for attempt in range(len(delays) + 1):
        req = urllib.request.Request(
            API + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": AUTH, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            if 500 <= e.code < 600 and attempt < len(delays):
                delay = delays[attempt]
                print(f"{method} {path}: HTTP {e.code}, retrying in {delay:g}s ({attempt + 1}/{len(delays)})", file=sys.stderr)
                time.sleep(delay)
                continue
            raise SystemExit(f"{method} {path}: HTTP {e.code}")


project = call("GET", "/projects/" + PROJECT)
pid = project["project_id"]

# 1. Robot account: project level, repository push+pull only.
q = urllib.parse.quote(f"Level=project,ProjectID={pid}", safe="")
robots = call("GET", f"/robots?q={q}&page_size=100") or []
found = [r for r in robots if r["name"].endswith("+" + ROBOT)]
secret = PW
created_robot = False
ROBOT_DESC = "trivy-db mirror auto refresh (gitops/resources/trivy-db-refresh.yaml)"
ROBOT_PERMS = [{"kind": "project", "namespace": PROJECT, "access": [
    {"resource": "repository", "action": "push"},
    {"resource": "repository", "action": "pull"}]}]
if not found:
    created = call("POST", "/robots", {
        "name": ROBOT, "level": "project", "duration": -1, "disable": False, "secret": PW,
        "description": ROBOT_DESC, "permissions": ROBOT_PERMS})
    secret = created.get("secret") or ""
    created_robot = True
    robots = call("GET", f"/robots?q={q}&page_size=100") or []
    found = [r for r in robots if r["name"].endswith("+" + ROBOT)]
if not found:
    raise SystemExit("robot account not found after create")
if found and not created_robot:
    # D-SECDB-ROBOT-PERMS: an existing robot may have been widened by hand; PUT (Harbor v2.15.1 UpdateRobot,
    # name/level must match) pins it back to repository push+pull on trivy-db. Cost: one PUT per run.
    call("PUT", f"/robots/{found[0]['id']}", {
        "name": found[0]["name"], "level": "project", "duration": -1, "disable": False,
        "description": ROBOT_DESC, "permissions": ROBOT_PERMS})
if found and HAS_SECRET:
    # Verify the persisted credential with Harbor's registry auth endpoint before deciding to rotate.
    # D-SECDB-TOKEN-NOSCOPE: no scope here. With a scope, Harbor v2.15.1 downgrades a failed robot login
    # to anonymous and trivy-db is public, so a wrong secret would still get 200. Without a scope a wrong
    # secret is 401 (same path as docker login).
    user = found[0]["name"]
    harbor_base = API_BASE
    req = urllib.request.Request(harbor_base + "/service/token?service=harbor-registry", headers={
        "Authorization": "Basic " + base64.b64encode((user + ":" + PW).encode()).decode()})
    try:
        urllib.request.urlopen(req, timeout=15).close()
        credential_ok = True
    except urllib.error.HTTPError as e:
        credential_ok = e.code != 401
    except Exception:
        credential_ok = False
    if not credential_ok:
        # Harbor v2.15.1 PATCH /robots/{id} refreshes the secret; supplied value is accepted,
        # and the response secret is empty, so retain the accepted value locally.
        call("PATCH", f"/robots/{found[0]['id']}", {"secret": PW})
        secret = PW
elif found and not created_robot:
    # Missing Kubernetes Secret: use PATCH to set a known replacement before persisting it.
    call("PATCH", f"/robots/{found[0]['id']}", {"secret": PW})
    secret = PW
if not secret:
    raise SystemExit("Harbor did not return a robot secret")
print("ROBOT_SECRET=" + secret)
print("ROBOT_USER=" + found[0]["name"])
sys.stdout.flush()

failed = []

# 2. Retention: keep the KEEP most recently pushed artifacts per repository, untagged included.
try:
    policy = {
        "algorithm": "or",
        "rules": [{
            "disabled": False, "action": "retain", "template": "latestPushedK",
            "params": {"latestPushedK": KEEP},
            "tag_selectors": [{"kind": "doublestar", "decoration": "matches", "pattern": "**",
                               "extras": json.dumps({"untagged": True})}],
            "scope_selectors": {"repository": [{"kind": "doublestar", "decoration": "repoMatches", "pattern": "**"}]},
        }],
        "trigger": {"kind": "Schedule", "settings": {"cron": "0 30 3 * * *"}},
        "scope": {"level": "project", "ref": pid},
    }
    rid = (project.get("metadata") or {}).get("retention_id")
    if rid:
        call("PUT", f"/retentions/{rid}", policy, retry_5xx=True)
    else:
        call("POST", "/retentions", policy, retry_5xx=True)
    print(f"RETENTION=keep-{KEEP}")
except SystemExit as e:
    print(f"WARN: retention setup failed: {e}", file=sys.stderr)
    failed.append("retention")

# 3. GC (system-wide): create a daily schedule only when none exists; never delete_untagged.
try:
    gc = call("GET", "/system/gc/schedule", retry_5xx=True) or {}
    gtype = ((gc.get("schedule") or {}).get("type") or "None")
    if gtype == "None":
        call("POST", "/system/gc/schedule", {
            "schedule": {"type": "Custom", "cron": "0 0 5 * * *"},
            "parameters": {"delete_untagged": False}}, retry_5xx=True)
        print("GC=created")
    else:
        print("GC=kept-existing-" + gtype)
except SystemExit as e:
    print(f"WARN: GC setup failed: {e}", file=sys.stderr)
    failed.append("GC")

if failed:
    print("FAILED=" + ",".join(failed))
    raise SystemExit(2)
PYEOF
  ) || SECDB_RC=$?
  SECDB_ROBOT_USER=$(printf '%s\n' "${SECDB_ROBOT_OUT}" | sed -n 's/^ROBOT_USER=//p')
  SECDB_ROBOT_SECRET=$(printf '%s\n' "${SECDB_ROBOT_OUT}" | sed -n 's/^ROBOT_SECRET=//p')
  if [ -n "${SECDB_ROBOT_USER}" ] && [ -n "${SECDB_ROBOT_SECRET}" ]; then
    HARBOR_REGISTRY_VALUE="${HARBOR_REGISTRY}" HARBOR_ROBOT_USER_VALUE="${SECDB_ROBOT_USER}" \
      HARBOR_ROBOT_SECRET_VALUE="${SECDB_ROBOT_SECRET}" python3 - <<'PYEOF' | kubectl apply -f - >/dev/null
import base64, json, os
registry = os.environ["HARBOR_REGISTRY_VALUE"]
username = os.environ["HARBOR_ROBOT_USER_VALUE"]
password = os.environ["HARBOR_ROBOT_SECRET_VALUE"]
manifest = {"apiVersion":"v1", "kind":"Secret", "metadata":{"name":"trivy-db-refresh", "namespace":"security-system"},
            "type":"Opaque", "data":{"registry":base64.b64encode(registry.encode()).decode(),
            "username":base64.b64encode(username.encode()).decode(), "password":base64.b64encode(password.encode()).decode()}}
print(json.dumps(manifest))
PYEOF
    echo "Harbor: trivy-db robot account + Secret security-system/trivy-db-refresh ensured"
    SECDB_BOUND_SUMMARY=$(printf '%s\n' "${SECDB_ROBOT_OUT}" | grep -E '^(RETENTION|GC)=' | tr '\n' ' ' || true)
    if [ -n "${SECDB_BOUND_SUMMARY}" ]; then
      echo "Harbor: ${SECDB_BOUND_SUMMARY}(project trivy-db)"
    fi
    if [ "${SECDB_RC}" -ne 0 ]; then
      SECDB_FAILED=$(printf '%s\n' "${SECDB_ROBOT_OUT}" | sed -n 's/^FAILED=//p')
      echo "WARN: Harbor trivy-db ${SECDB_FAILED:-retention/GC} setup failed after retries (Secret security-system/trivy-db-refresh was still written); re-run 08-5-registry.sh to converge (D-SECDB-RETENTION-RETRY)"
    fi
  else
    echo "WARN: Harbor trivy-db robot account / retention / GC setup failed; the in-cluster DB auto refresh cannot push until this is re-run (D-SECDB-AUTO-ROBOT)"
  fi
  unset SECDB_ROBOT_PW SECDB_ROBOT_OUT SECDB_ROBOT_SECRET SECDB_RC SECDB_BOUND_SUMMARY SECDB_FAILED

  # D-SECDB-EMPTY-WARN: creating the project does NOT load the DB. Nothing in Phase 2 / up.sh
  # pushes it (push-security-db.sh is the operator-run airgap flow, and a Harbor that was
  # just installed is always empty), so until someone runs it trivy-operator's scan Jobs hit
  # `trivy-db/aquasecurity/trivy-db ... NOT_FOUND`, VulnerabilityReports and
  # InfraAssessmentReports stay at 0 and the Portal Security/Compliance pages are empty with
  # no error anywhere. Say so here, loudly, with the exact commands. Warn, not fail: Harbor
  # and every other component are healthy, and fetching needs internet this step may not have.
  SECDB_REPOS=$(curl_config user "admin:${HARBOR_ADMIN_PASS}" | curl -s --max-time 10 -K - \
    "${HARBOR_API}/projects?name=trivy-db" 2>/dev/null \
    | python3 -c 'import json,sys
try:
    print(sum(p.get("repo_count", 0) for p in json.load(sys.stdin) if p.get("name") == "trivy-db"))
except Exception:
    print(-1)' 2>/dev/null || echo -1)
  if [ "${SECDB_REPOS:--1}" != "-1" ] && [ "${SECDB_REPOS}" -lt 3 ] 2>/dev/null; then
    echo "WARN: Harbor project trivy-db has ${SECDB_REPOS}/3 repositories (trivy-db, trivy-java-db, trivy-checks)."
    echo "WARN: Security Dashboard and Compliance infra data stay EMPTY until the security DB is loaded."
    echo "WARN: With egress to ghcr.io the trivy-db-refresh CronJob fills it at the next 6h mark (first run now: kubectl -n security-system create job --from=cronjob/trivy-db-refresh trivy-db-refresh-first)."
    echo "WARN: On a machine with internet and the cluster DNS (see scripts/airgap/README.md, vulnerability DB section):"
    echo "WARN:   scripts/airgap/lib/fetch-security-db.sh   --bundle <dir>"
    echo "WARN:   scripts/airgap/lib/promote-security-db.sh --bundle <dir> --approved-by <name>"
    echo "WARN:   scripts/airgap/lib/push-security-db.sh    --bundle <dir> --ca-cert <narwhal ca.crt> --kube-context <ctx>"
  fi
else
  echo "WARN: Harbor API not available, skipping offline security DB project setup"
fi

echo "=== Registry Apps Installation Complete ==="
