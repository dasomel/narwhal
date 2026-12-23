#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh
# shellcheck source=scripts/common/lib.sh
source /home/vagrant/scripts/common/lib.sh

# D-GITEA-28 (2026-12-14): upstream renumbered 1.27.x -> 28.x. Chart 12.7.0 (latest stable; 13.0.0 is rc only) defaults
# to image 1.27.0, so image.tag below overrides it with 28.4.0-rootless (amd64+arm64). The DB migration at first start
# is one-way: take a CNPG backup before rolling an existing cluster. Escape hatch: restore that backup, then set
# GITEA_VERSION back; the chart's init keeps MERGING into the PVC app.ini either way.
GITEA_VERSION="${GITEA_VERSION:-v28.4.0}"
DOMAIN="${DOMAIN:-local.narwhal.internal}"

# D-GITEA-OAUTH (2026-10-27, #491): browser logins use Gitea's own 'keycloak' OAuth2 source
# (auto-started by APISIX in apisix-routes.yaml) rather than X-WEBAUTH-USER reverse-proxy auth,
# so Keycloak group claims (cluster-admin -> site admin, developer/viewer -> narwhal teams,
# guest -> restricted) apply on every login. ENABLE_REVERSE_PROXY_AUTHENTICATION and
# ENABLE_REVERSE_PROXY_AUTO_REGISTRATION are set to false explicitly so an upgrade overrides
# any previously persisted true; USERNAME=preferred_username replaces Gitea's 'nickname'
# default (Keycloak sends no nickname claim). Cost: existing unlinked local accounts with the
# same username link on their first OAuth login and receive group/admin sync from the second
# login on; escape hatch: /user/login?direct=1 for the local gitea-admin password form.
# Direct in-cluster access to gitea-http remains bounded by issue #160's NetworkPolicy
# (gitops/resources/gitea-ingress-policy.yaml).

# D-GITEA-CLIENT-IP (2026-10-27, #491 follow-up): which peers Gitea believes about the CLIENT IP.
# Gitea's ForwardedHeadersHandler (routers/common/middleware.go) takes the client address from
# X-Forwarded-For only when the connecting peer is in REVERSE_PROXY_TRUSTED_PROXIES, and the
# default is localhost, so without this every request would appear to come from the APISIX pod
# (access log, InitialIP of new accounts). Reverse-proxy authentication is off (D-GITEA-OAUTH),
# so this no longer decides who is signed in, only which address Gitea records. Cost: any pod in
# the cluster CIDR can claim a client IP in Gitea's logs. Escape hatch: drop the --set below to
# fall back to localhost-only. Never "*" (R40).
POD_NETWORK_CIDR="${POD_NETWORK_CIDR:-10.244.0.0/16}"

echo "=== Installing Gitea ${GITEA_VERSION} ==="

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

# Create namespace
kubectl create namespace devtools --dry-run=client -o yaml | kubectl apply -f -

# Add Gitea Helm repo

# Wait for unified PostgreSQL cluster (narwhal-db) to be ready
echo "Waiting for PostgreSQL (narwhal-db) to be ready..."
kubectl wait --for=condition=Ready cluster/narwhal-db -n database --timeout=300s || true
kubectl wait --for=condition=Ready pod -l cnpg.io/poolerName=narwhal-db-pooler-rw -n database --timeout=120s || true

# D-authmig: Keycloak OIDC (Authentik removed)
KEYCLOAK_URL="https://keycloak.${DOMAIN:-local.narwhal.internal}"
KEYCLOAK_REALM="narwhal"

# Gitea admin password — create Secret on first run, reuse on re-run
if ! kubectl get secret gitea-admin -n devtools &>/dev/null; then
  GITEA_ADMIN_PASS=$(generate_password)
  # D-1006-SECRET-STDIN (#1006): manifest over stdin (lib.sh secret_create), no value on the kubectl argv.
  secret_create devtools gitea-admin \
    admin-password="${GITEA_ADMIN_PASS}"
else
  GITEA_ADMIN_PASS=$(kubectl get secret gitea-admin -n devtools \
    -o jsonpath='{.data.admin-password}' | base64 -d)
fi

# DB password — provided by 07-cnpg.sh via narwhal-db-credentials Secret
GITEA_DB_PASS=$(kubectl get secret narwhal-db-credentials -n database \
  -o jsonpath='{.data.gitea-password}' | base64 -d)
# D-1129-GITEA (#1129): the chart init MERGES this value into the PVC app.ini, so never write one the role
# rejects. An empty or rejected value stops here and leaves the running Gitea as it is.
if ! db_login_ok gitea gitea "${GITEA_DB_PASS}"; then
  echo "ERROR: could not log in to the database as gitea with narwhal-db-credentials/gitea-password (reason above); Gitea left unchanged. If the login was rejected, run 07-cnpg.sh first." >&2
  exit 1
fi

# Install Gitea with Keycloak OIDC
#
# Cache/session/queue backend: the gitea chart bundles a Bitnami Valkey subchart
# (image docker.io/bitnamilegacy/valkey) when valkey.enabled=true, which violates
# this repo's Bitnami ban AND is unnecessary here — gitea runs as a SINGLE replica,
# so it has no need for a shared external cache. With valkey disabled the chart
# leaves gitea on its built-in defaults: memory cache, memory session, and a
# level (leveldb) queue persisted on the gitea PVC. Trade-off: in-memory sessions
# drop on a gitea pod restart (users re-login) — acceptable for a dev IDP git
# server. Re-enable valkey (with a non-Bitnami image) only if gitea goes HA.
GITEA_CHART_VERSION="${GITEA_CHART_VERSION:-12.7.0}"

# D-GITEA-ROFS (R434, KSV014 / NSA 1.1): readOnlyRootFilesystem=true on all four containers (init-directories,
# init-app-ini, configure-gitea, gitea). The chart already mounts the only writable paths: an emptyDir at /tmp
# (GITEA_TEMP=/tmp/gitea, TMPDIR) and the PVC at /data (GITEA_WORK_DIR, GITEA_CUSTOM, app.ini, HOME=/data/gitea/git
# for git/ssh/gpg state). Cost: a path outside /tmp and /data that the image writes would fail with "read-only file
# system" (live-trial log check). Escape hatch: drop the --set; `helm upgrade` re-renders writable. The chart's
# init still MERGES into the PVC app.ini, so nothing here changes persisted config.
# strategy.type=Recreate is set in the chart too (deployment.yaml:18): a re-run on an existing cluster would
# otherwise render RollingUpdate (maxSurge 100%) and briefly run two pods fighting over the LevelDB lock
# before the kubectl patch below; the patch stays for the dataplane-mode label.
#
# D-pvb-exclude (#431): the gitea-shared-storage 'data' volume is excluded from Velero fs-backup (root_squash
# makes the PodVolumeBackup Cancel and hang the Backup); it is NOT protected by Velero.
#
# D-1137-HELM-STDIN (#1137): the two passwords are values on helm's stdin (`-f -`), not `--set` words, which any
# local user can read in `ps` and which change a value holding `,` `{` or `\`. jq writes each one as a quoted string.
GITEA_ADMIN_PASS_JSON=$(printf '%s' "${GITEA_ADMIN_PASS}" | jq -Rs .)
GITEA_DB_PASS_JSON=$(printf '%s' "${GITEA_DB_PASS}" | jq -Rs .)
# Only secrets belong in this printf: the bootstrap drift check (R376) does not compare values read from stdin.
printf '{"gitea":{"admin":{"password":%s},"config":{"database":{"PASSWD":%s}}}}\n' \
  "${GITEA_ADMIN_PASS_JSON}" "${GITEA_DB_PASS_JSON}" |
helm upgrade --install gitea "$(chart gitea)" \
  --force-conflicts \
  --namespace devtools \
  --version "${GITEA_CHART_VERSION}" \
  -f - \
  --set image.tag="${GITEA_VERSION#v}" \
  --set gitea.admin.username=gitea-admin \
  --set gitea.admin.email=admin@local \
  --set postgresql.enabled=false \
  --set postgresql-ha.enabled=false \
  --set gitea.config.database.DB_TYPE=postgres \
  --set gitea.config.database.HOST=narwhal-db-rw.database.svc.cluster.local:5432 \
  --set gitea.config.database.NAME=gitea \
  --set gitea.config.database.USER=gitea \
  --set gitea.config.server.ROOT_URL=https://gitea.${DOMAIN} \
  --set gitea.config.oauth2_client.ENABLE_AUTO_REGISTRATION=true \
  --set gitea.config.oauth2_client.ACCOUNT_LINKING=auto \
  --set gitea.config.oauth2_client.USERNAME=preferred_username \
  --set gitea.config.oauth2_client.UPDATE_AVATAR=true \
  --set gitea.config.oauth2_client.OPENID_CONNECT_SCOPES="openid profile email groups" \
  --set gitea.config.service.ENABLE_REVERSE_PROXY_AUTHENTICATION=false \
  --set gitea.config.service.ENABLE_REVERSE_PROXY_AUTO_REGISTRATION=false \
  --set gitea.config.security.REVERSE_PROXY_TRUSTED_PROXIES="${POD_NETWORK_CIDR}" \
  --set strategy.type=Recreate \
  --set persistence.enabled=true \
  --set persistence.storageClass=nfs-csi \
  --set persistence.size=10Gi \
  --set-string 'gitea.podAnnotations.backup\.velero\.io/backup-volumes-excludes=data' \
  --set redis-cluster.enabled=false \
  --set redis.enabled=false \
  --set valkey-cluster.enabled=false \
  --set valkey.enabled=false \
  --set "extraVolumes[0].name=narwhal-ca" \
  --set "extraVolumes[0].secret.secretName=narwhal-ca-cert" \
  --set "extraContainerVolumeMounts[0].name=narwhal-ca" \
  --set "extraContainerVolumeMounts[0].mountPath=/etc/ssl/certs/narwhal-ca.crt" \
  --set "extraContainerVolumeMounts[0].subPath=ca.crt" \
  --set "extraContainerVolumeMounts[0].readOnly=true" \
  --set containerSecurityContext.allowPrivilegeEscalation=false \
  --set containerSecurityContext.capabilities.drop[0]=ALL \
  --set containerSecurityContext.seccompProfile.type=RuntimeDefault \
  --set containerSecurityContext.runAsNonRoot=true \
  --set containerSecurityContext.runAsUser=1000 \
  --set containerSecurityContext.runAsGroup=1000 \
  --set containerSecurityContext.readOnlyRootFilesystem=true \
  --set resources.requests.cpu=100m \
  --set resources.requests.memory=256Mi \
  --set resources.limits.cpu=500m \
  --set resources.limits.memory=1Gi \
  --set initContainers.resources.limits.cpu=200m \
  --set initContainers.resources.limits.memory=256Mi \
  --timeout=600s || echo "WARN: Gitea install timed out, continuing..."

# Opt Gitea out of Istio ambient mesh (SSO cookie handling)
# Recreate, not RollingUpdate. Gitea's data volume is RWO and its LevelDB queue takes an
# exclusive lock on /data/queues, so two pods can never both run — but the chart ships
# RollingUpdate with maxSurge=100%, which asks for exactly that during any update. The
# label patch below IS such an update, so without this the old pod stays alongside the new
# one, crashlooping on `unable to lock level db ... resource temporarily unavailable`
# (36 restarts observed). The Service keeps both endpoints, so roughly half of ArgoCD's git
# requests get a connection reset and 14 applications sit at Unknown sync forever.
#
# Same patch call as the label so only one rollout is triggered.
kubectl patch deployment gitea -n devtools --type='json' \
  -p='[{"op": "replace", "path": "/spec/strategy", "value": {"type": "Recreate"}},
       {"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]' 2>/dev/null || true

# D-GITEA-ROLLOUT-WAIT: the Recreate patch removes the old pod before creating its replacement.
# Cost: OAuth setup can wait up to 600s; escape hatch: the existing non-fatal warning path remains.
kubectl rollout status deployment/gitea -n devtools --timeout=600s || true

# Configure Keycloak OAuth2 provider via API
echo "Configuring Gitea OAuth2 provider..."
sleep 10

# Wait for Gitea to be ready
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=gitea -n devtools \
  --field-selector=status.phase=Running --timeout=300s || true

# Create OAuth2 source via Gitea API
# A terminating pod still reports phase Running; skip any pod with a deletionTimestamp.
GITEA_POD=$(kubectl get pod -n devtools -l app.kubernetes.io/name=gitea \
  --field-selector=status.phase=Running \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.deletionTimestamp}{"\n"}{end}' 2>/dev/null \
  | awk 'NF == 1 { print $1; exit }' || echo "")

# D-1129-GITEA (#1129): the helm upgrade and rollout wait above only warn when they fail, which would leave the
# old password in app.ini while this script reported success. A changed value changes the chart's checksum/config
# annotation, so a successful upgrade restarts the pod by itself. `gitea admin auth list` makes Gitea read its
# own app.ini and log in to the database. The file is not parsed here: Gitea quotes some values ("...", `...`,
# triple quotes), and the role accepts only the current password, so a successful login proves it is that one.
gitea_db_current=false
gitea_db_error=""
if [ -n "${GITEA_POD}" ]; then
  for attempt in 1 2 3 4 5; do
    if gitea_db_error=$(kubectl exec -n devtools "${GITEA_POD}" -c gitea -- /app/gitea/gitea admin auth list 2>&1); then
      gitea_db_current=true
      break
    fi
    [ "${attempt}" -lt 5 ] && sleep 6
  done
fi
if [ "${gitea_db_current}" != true ]; then
  echo "ERROR: could not confirm that the running Gitea can log in to its database with narwhal-db-credentials/gitea-password." >&2
  # Gitea's own error text (on stdout) may carry configuration: only a known cause is named, never the text itself.
  case "${gitea_db_error}" in
    *"password authentication failed"*) echo "  Last error: password authentication failed (app.ini holds another password)." >&2 ;;
    *"connection refused"*|*"no such host"*|*"i/o timeout"*|*"deadline exceeded"*) echo "  Last error: the database was not reachable." >&2 ;;
    *"unable to upgrade connection"*|*"error dialing backend"*|*"container not found"*) echo "  Last error: kubectl could not exec in the pod." >&2 ;;
    *) [ -n "${GITEA_POD}" ] || echo "  No running Gitea pod was found." >&2 ;;
  esac
  echo "  Check: helm status gitea -n devtools; kubectl get pods -n devtools -l app.kubernetes.io/name=gitea" >&2
  echo "  Reason: kubectl exec -n devtools deploy/gitea -c gitea -- /app/gitea/gitea admin auth list" >&2
  exit 1
fi
echo "Gitea DB password verified (role login and database login from the running Gitea)"

if [ -n "${GITEA_POD}" ]; then
  # Create narwhal organization for group→team mapping
  echo "Creating narwhal organization..."
  curl_config user "gitea-admin:${GITEA_ADMIN_PASS}" | kubectl exec -i -n devtools "${GITEA_POD}" -- \
    curl -sf -K - -X POST "http://localhost:3000/api/v1/orgs" \
      -H "Content-Type: application/json" \
      -d '{"username":"narwhal","full_name":"Narwhal","visibility":"public"}' 2>/dev/null || true

  # Create teams in narwhal org
  for team_data in '{"name":"Developers","permission":"write","units":["repo.code","repo.issues","repo.pulls"]}' \
                   '{"name":"Viewers","permission":"read","units":["repo.code","repo.issues"]}'; do
    curl_config user "gitea-admin:${GITEA_ADMIN_PASS}" | kubectl exec -i -n devtools "${GITEA_POD}" -- \
      curl -sf -K - -X POST "http://localhost:3000/api/v1/orgs/narwhal/teams" \
        -H "Content-Type: application/json" \
        -d "${team_data}" 2>/dev/null || true
  done

  # D-authmig / D-GITEA-OAUTH: Configure or update the Keycloak OAuth2 source in place.
  # gitea-oidc-secret is created by 11-3-keycloak-clients.sh (keycloak client: gitea).
  GITEA_CLIENT_SECRET=$(kubectl get secret gitea-oidc-secret -n devtools \
    -o jsonpath='{.data.client-secret}' 2>/dev/null | base64 -d || echo "")

  if [ -z "${GITEA_CLIENT_SECRET}" ]; then
    echo "WARN: gitea-oidc-secret not found in devtools — run 11-3-keycloak-clients.sh first"
  else
    gitea_upsert_keycloak_source "${GITEA_POD}" "${GITEA_CLIENT_SECRET}" \
      "${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/.well-known/openid-configuration" \
      || echo "WARN: Gitea OAuth config failed"
  fi
else
  echo "WARN: Gitea pod not found, skipping OAuth2 configuration"
fi

#=========================================
# Publish the bundled Helm charts into Gitea's chart registry.
#
# This is what makes the GitOps layer work offline. Every ArgoCD Application used to name a
# public chart repo (charts.jetstack.io, metallb.github.io, …), so the install could be
# fully airgapped while refresh/resync/selfHeal still needed the internet — and it read as
# `34/34 Synced` because those syncs had happened while a route to the internet still
# existed. Applications now point at this registry, so it has to be populated before
# 14-gitops-bootstrap.sh brings the app-of-apps up.
#
# Over the ingress rather than the service: gitea-http is headless (no ClusterIP), so there
# is nothing for the node to curl. /api/packages/ bypasses the OIDC plugin — see the
# gitea-git-bypass ApisixRoute, which lists it for the same reason it lists the git paths.
# -k because the node does not trust the narwhal CA; the ROUTE is what matters here, and the
# ArgoCD side verifies properly via argocd-tls-certs-cm.
#=========================================
echo "=== Publishing bundled Helm charts to the Gitea registry ==="
CHART_DIR="${NARWHAL_CHART_DIR:-/home/vagrant/charts}"
CHART_UPLOAD_RETRIES="${CHART_UPLOAD_RETRIES:-5}"
CHART_UPLOAD_RETRY_DELAY="${CHART_UPLOAD_RETRY_DELAY:-5}"
CHART_REGISTRY_INDEX="https://gitea.${DOMAIN}/api/packages/gitea-admin/helm/index.yaml"
echo "Waiting up to 300s for the Gitea Helm registry index..."
registry_ready=false
registry_deadline=$((SECONDS + 300))
while [ "${SECONDS}" -lt "${registry_deadline}" ]; do
  index_code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "${CHART_REGISTRY_INDEX}" || true)
  if [ "${index_code}" = "200" ]; then
    registry_ready=true
    break
  fi
  sleep 5
done
if [ "${registry_ready}" != true ]; then
  echo "ERROR: Gitea Helm registry index did not return HTTP 200 within 300s (last: ${index_code})." >&2
  exit 1
fi
if [ -d "${CHART_DIR}" ]; then
  chart_ok=0; chart_fail=0
  for tgz in "${CHART_DIR}"/*.tgz; do
    [ -e "${tgz}" ] || continue
    code=000
    for attempt in $(seq 1 "${CHART_UPLOAD_RETRIES}"); do
      code=$(curl_config user "gitea-admin:${GITEA_ADMIN_PASS}" | curl -sk -o /dev/null -w '%{http_code}' --max-time 120 \
        -K - -X POST --upload-file "${tgz}" \
        "https://gitea.${DOMAIN}/api/packages/gitea-admin/helm/api/charts" || true)
      case "${code}" in
        5*|000)
          if [ "${attempt}" -lt "${CHART_UPLOAD_RETRIES}" ]; then
            echo "  retry ${attempt}/${CHART_UPLOAD_RETRIES} for $(basename "${tgz}") after HTTP ${code}; waiting ${CHART_UPLOAD_RETRY_DELAY}s"
            sleep "${CHART_UPLOAD_RETRY_DELAY}"
          fi
          ;;
        *) break ;;
      esac
    done
    # 409 = this exact chart version is already published, which is success on a re-run.
    case "${code}" in
      200|201|409) chart_ok=$((chart_ok + 1)) ;;
      *) chart_fail=$((chart_fail + 1)); echo "  WARN: ${code} $(basename "${tgz}")" >&2 ;;
    esac
  done
  echo "  charts published: ${chart_ok}, failed: ${chart_fail}"
  if [ "${chart_fail}" -gt 0 ]; then
    echo "ERROR: ${chart_fail} chart(s) did not publish; GitOps cannot fetch required charts." >&2
    exit 1
  fi
else
  echo "ERROR: ${CHART_DIR} not found — GitOps cannot fetch required charts." >&2
  exit 1
fi

echo "=== Gitea Installation Done ==="

echo ""
echo "=========================================="
echo "Gitea Ready!"
echo "=========================================="
echo ""
echo "Access:"
echo "  kubectl port-forward svc/gitea-http -n devtools 3000:3000"
echo "  URL: http://localhost:3000"
echo "  User: gitea-admin / (see Secret gitea-admin -n devtools)"
echo ""
# Informational listing — must not decide the script's exit status.
kubectl get pods -n devtools || true
