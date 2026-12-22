#!/bin/bash
set -euo pipefail

# Manifests come from the airgap bundle.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh
source /home/vagrant/scripts/common/lib.sh

# 11-keycloak.sh
# Phase: Keycloak IAM 설치 (Authentik 대체)
# - Keycloak Operator CRD+RBAC 설치 (namespace: iam)
# - CNPG narwhal-db에 keycloak user/db 생성
# - keycloak-db-secret 생성 (iam ns)
# - Keycloak CR 생성 (Operator가 pod 관리)
# - Keycloak HTTPS route is installed by 08-6-tls-routes.sh from the canonical
#   GitOps ApisixUpstream/ApisixRoute template.
# Depends on: 07-cnpg.sh (narwhal-db ready), 08-6-tls-routes.sh (APISIX route ready)

KEYCLOAK_VERSION="${KEYCLOAK_VERSION:-26.8.3}"
DOMAIN="${DOMAIN:-local.narwhal.internal}"
export KUBECONFIG=/home/vagrant/.kube/config-local

echo "=== Installing Keycloak ${KEYCLOAK_VERSION} ==="

# Wait for narwhal-db
echo "Waiting for PostgreSQL (narwhal-db) to be ready..."
kubectl wait --for=condition=Ready cluster/narwhal-db -n database --timeout=300s || true
kubectl wait --for=condition=Ready pod -l cnpg.io/cluster=narwhal-db -n database --timeout=120s || true

ensure_namespace iam

#=========================================
# Create keycloak user/database in CNPG narwhal-db
# Idempotent: CREATE IF NOT EXISTS pattern
#=========================================
echo "=== Creating keycloak database and user ==="

# D9: Single-source keycloak credential from narwhal-db-credentials (set by 07-cnpg.sh).
# Root cause of the credential race: 11-keycloak used to generate its OWN password and
# ALTER USER keycloak to match it — but 07-cnpg's ensure-databases step ALSO ALTERs the
# keycloak role (idempotent block, line ~320). Whichever script ran last won; the other
# script's secret became stale. Fix: 11-keycloak is NOT authoritative for the role password.
# It reads narwhal-db-credentials/keycloak-password (written once by 07-cnpg) and keeps
# keycloak-db-secret in sync with it. The DB role is always set by 07-cnpg.
KEYCLOAK_DB_PASS="$(kubectl get secret narwhal-db-credentials -n database \
  -o jsonpath='{.data.keycloak-password}' | base64 -d)"

if [ -z "${KEYCLOAK_DB_PASS}" ]; then
  echo "ERROR: narwhal-db-credentials/keycloak-password is empty. Ensure 07-cnpg.sh ran successfully." >&2
  exit 1
fi

# D9: Auth gate — verify the password actually authenticates before it reaches keycloak-db-secret.
# This catches any residual mismatch (e.g. 07-cnpg re-ran and changed the role password again).
# D-1129-KEYCLOAK (#1129): before the sync, so a password the role rejects never reaches the running Keycloak
# (the operator restarts it when the Secret changes). The password is no longer on the kubectl argv.
echo "Verifying DB auth with the password to be synced..."
if ! db_login_ok keycloak keycloak "${KEYCLOAK_DB_PASS}"; then
  echo "ERROR: could not log in to the database as keycloak with the password from narwhal-db-credentials (reason above); keycloak-db-secret left unchanged. If the login was rejected, check 07-cnpg.sh logs." >&2
  exit 1
fi
echo "DB auth verified OK"

# Sync keycloak-db-secret to match the DB role password (idempotent: create or overwrite).
if ! kubectl get secret keycloak-db-secret -n iam &>/dev/null; then
  # D-1006-SECRET-STDIN (#1006): manifest over stdin (lib.sh secret_create), no value on the kubectl argv.
  secret_create iam keycloak-db-secret \
    username=keycloak \
    password="${KEYCLOAK_DB_PASS}"
  echo "keycloak-db-secret created in iam namespace"
else
  # Overwrite password field unconditionally so it always matches the DB role.
  # D-1006-SECRET-STDIN (#1006): replace, else add, as JSON patches over kubectl stdin (lib.sh secret_patch).
  secret_patch --type json --op replace iam keycloak-db-secret "password=${KEYCLOAK_DB_PASS}" \
    2>/dev/null || \
  secret_patch --type json --op add iam keycloak-db-secret "password=${KEYCLOAK_DB_PASS}"
  echo "keycloak-db-secret synced to narwhal-db-credentials/keycloak-password"
fi

#=========================================
# Install Keycloak Operator CRD + RBAC
# kubernetes.yml defaults to 'keycloak' namespace → sed to 'iam'
#=========================================
echo "=== Installing Keycloak Operator ${KEYCLOAK_VERSION} ==="


# 1. CRDs (cluster-scoped, no namespace)
kubectl apply -f "$(manifest keycloak-keycloaks.k8s.keycloak.org-v1.yml)"
kubectl apply -f "$(manifest keycloak-keycloakrealmimports.k8s.keycloak.org-v1.yml)"
# The 26.7+ operator registers KeycloakOIDCClient and KeycloakSAMLClient controllers, and upstream
# installs all four CRDs together. Narwhal creates no such CRs; the CRDs only satisfy the operator.
kubectl apply -f "$(manifest keycloak-keycloakoidcclients.k8s.keycloak.org-v1.yml)"
kubectl apply -f "$(manifest keycloak-keycloaksamlclients.k8s.keycloak.org-v1.yml)"

# D-KC-INIT-PARITY: on an in-place upgrade the operator rolls the pod with the init image taken from
# the existing Keycloak CR. If that image is not already the pinned version, the server and the
# lib/quarkus seed differ and the pod crashes with "Wrong class path version" and is never replaced
# (measured 2026-12-14). Refuse until the CR was pushed first with the operator scaled to 0
# (docs/runbooks/keycloak-upgrade-26-8.md section 4). Absent CR (fresh install): no check.
# Escape hatch: KEYCLOAK_SKIP_INIT_PARITY=1.
# Runs after the CRD apply (the 26.5.7 CRD serves only v2alpha1, the CR may already be v2beta1,
# and 26.6+ CRDs serve both; applying CRDs is safe with the operator at 0) and before any operator
# manifest. No error suppression: a failed API read must fail closed.
EXISTING_INIT_IMAGE="$(kubectl get keycloak keycloak -n iam --ignore-not-found \
  -o jsonpath='{.spec.unsupported.podTemplate.spec.initContainers[0].image}')"
if [ -n "${EXISTING_INIT_IMAGE}" ] && [ "${EXISTING_INIT_IMAGE}" != "quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}" ] \
  && [ "${KEYCLOAK_SKIP_INIT_PARITY:-0}" != "1" ]; then
  echo "ERROR: existing Keycloak CR init image ${EXISTING_INIT_IMAGE} != quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}." >&2
  echo "       Scale keycloak-operator to 0, push and sync the Gitea CR first, then rerun (see runbook section 4)." >&2
  exit 1
fi

# 2. Operator RBAC + Deployment (namespaced to iam)
kubectl apply -n iam -f "$(manifest keycloak-kubernetes.yml)"
# 26.7+ dropped the namespaced operator Role; remove the leftover from older installs so re-runs converge.
kubectl delete role/keycloak-operator-role rolebinding/keycloak-operator-role-binding -n iam --ignore-not-found

# D-KC-RBAC-NARROW: both controllers watch only their own namespace, so keep
# Secret access in iam Roles while preserving the upstream cluster-scoped rules.
# Cost: reconciliation outside iam remains unsupported (as configured upstream).
# Escape hatch: restore the pinned upstream RBAC manifest if a future controller
# demonstrably needs cross-namespace Secrets, then document that scope explicitly.
# Absolute path: Vagrant runs provisioners from /tmp/vagrant-shell, so BASH_SOURCE has no sibling.
kubectl apply -n iam -f /home/vagrant/scripts/cluster/keycloak-operator-rbac.yaml

# D-KC-OPERATOR-LIVENESS: upstream keycloak-kubernetes.yml probes /q/health/live for liveness,
# which stays 200 even when the operator's controller informer dies after an API-server blip,
# leaving iam/keycloak-operator NotReady (0/1) indefinitely without kubelet restarting it (#656).
# Point livenessProbe at /q/health/ready (keeping existing port/scheme and startupProbe) with
# conservative thresholds (periodSeconds 30 * failureThreshold 6 = ~3m continuously not ready,
# timeoutSeconds 10) so brief API hiccups do not restart the operator.
# Cost: the operator pod restarts ~3 min after losing its informer (brief reconciliation pause);
# Escape hatch: drop this patch or patch livenessProbe.httpGet.path back to /q/health/live.
OPERATOR_CONTAINERS=$(kubectl get deployment keycloak-operator -n iam \
  -o jsonpath='{range .spec.template.spec.containers[*]}{.name}{"\t"}{.image}{"\n"}{end}' 2>/dev/null || true)
OPERATOR_CONTAINER=""
while IFS=$'\t' read -r cname cimage; do
  [ -n "${cname}" ] || continue
  if [ "${cname}" = "keycloak-operator" ]; then
    OPERATOR_CONTAINER="${cname}"
    break
  fi
  if [[ "${cimage}" == *keycloak-operator* ]] && [ -z "${OPERATOR_CONTAINER}" ]; then
    OPERATOR_CONTAINER="${cname}"
  fi
done <<< "${OPERATOR_CONTAINERS}"
if [ -n "${OPERATOR_CONTAINER}" ]; then
  kubectl patch deployment keycloak-operator -n iam --type=strategic -p "$(cat <<PATCHEOF
{
  "spec": {
    "template": {
      "spec": {
        "securityContext": {
          "runAsNonRoot": true,
          "runAsUser": 10100,
          "runAsGroup": 10100,
          "fsGroup": 10100
        },
        "volumes": [
          {
            "name": "tmp",
            "emptyDir": {}
          }
        ],
        "containers": [
          {
            "name": "${OPERATOR_CONTAINER}",
            "securityContext": {
              "allowPrivilegeEscalation": false,
              "runAsNonRoot": true,
              "runAsUser": 10100,
              "runAsGroup": 10100,
              "readOnlyRootFilesystem": true,
              "capabilities": {
                "drop": ["ALL"]
              },
              "seccompProfile": {
                "type": "RuntimeDefault"
              }
            },
            "volumeMounts": [
              {
                "name": "tmp",
                "mountPath": "/tmp"
              }
            ],
            "livenessProbe": {
              "httpGet": {
                "path": "/q/health/ready"
              },
              "periodSeconds": 30,
              "failureThreshold": 6,
              "timeoutSeconds": 10
            }
          }
        ]
      }
    }
  }
}
PATCHEOF
)" || echo "WARN: keycloak-operator livenessProbe/securityContext patch failed; keeping upstream spec"
else
  echo "WARN: keycloak-operator container not found in deployment/keycloak-operator; skipping livenessProbe patch"
fi

echo "Waiting for Keycloak Operator deployment..."
kubectl rollout status deployment/keycloak-operator -n iam --timeout=180s

#=========================================
# Create Keycloak CR
# - hostname v2: hostname.hostname + hostname.strict + proxy.headers
# - Istio ambient: iam is intentionally excluded in 09-istio-ambient.sh (plain TCP 8080
#   from APISIX/Portal); GitOps keycloak-cr.yaml also sets istio.io/dataplane-mode: none.
# - KC_DB_URL: full JDBC URL with sslmode=disable via podTemplate env
# - Ingress disabled: APISIX handles routing
# - networkPolicy.enabled: false (D-KC-NETPOL-GITOPS) — operator's default policy opens
#   8080/9000 to all sources; GitOps gitops/resources/iam-ingress-policy.yaml owns iam isolation.
#=========================================
echo "=== Creating Keycloak CR ==="

kubectl apply -f - <<EOF
apiVersion: k8s.keycloak.org/v2beta1
kind: Keycloak
metadata:
  name: keycloak
  namespace: iam
spec:
  instances: 1
  db:
    vendor: postgres
    host: narwhal-db-rw.database.svc.cluster.local
    port: 5432
    database: keycloak
    usernameSecret:
      name: keycloak-db-secret
      key: username
    passwordSecret:
      name: keycloak-db-secret
      key: password
  http:
    httpEnabled: true
  # D-KC-BOOTSTRAP-ISSUER: same form as the GitOps CR (narwhal-platform keycloak-cr.yaml). A bare
  # hostname with strict: false let Keycloak take the port from APISIX's X-Forwarded-Port (9443),
  # so the issuer was ...:9443 until ArgoCD replaced the CR, and 11-3 (which runs before GitOps)
  # failed closed at the Harbor OIDC ping on every fresh provision.
  # Cost: pin the public URL at bootstrap; escape hatch: change both CR sources together.
  hostname:
    hostname: https://keycloak.${DOMAIN}
    strict: true
  proxy:
    headers: xforwarded
  ingress:
    enabled: false
  # D-KC-NETPOL-GITOPS: parity with GitOps keycloak-cr.yaml. Disables operator-generated
  # keycloak-network-policy (which otherwise opens 8080/9000 to all sources and defeats
  # iam-default-deny-ingress). ArgoCD wave 2 applies gitops/resources/iam-ingress-policy.yaml.
  networkPolicy:
    enabled: false
  # Operator HONORS spec.resources but IGNORES unsupported.podTemplate resources.
  # Without an effective CPU request Keycloak gets starved under node contention ->
  # 1s health probes time out -> liveness SIGKILL crash loop -> cluster-wide SSO 502.
  resources:
    requests:
      cpu: "600m"
      memory: "1Gi"
    limits:
      cpu: "2"
      memory: "2Gi"
  unsupported:
    podTemplate:
      spec:
        # D-KC-ROFS (KSV014 / NSA 1.1): readOnlyRootFilesystem=true. Writable paths of the stock image at
        # start (start-optimized=false re-augments because KC_DB/KC_HEALTH_ENABLED differ from
        # the image build): /opt/keycloak/lib/quarkus (4 files, 4.2 MiB: build-system.properties,
        # generated-bytecode.jar, transformed-bytecode.jar, quarkus-application.dat; augmentation took
        # ~6.3s live; measured) plus /opt/keycloak/data (empty in the image) and /tmp (JVM/Quarkus
        # temp; precautionary, not individually measured).
        # Each gets an emptyDir. The quarkus emptyDir would hide the image's pre-built files, so the
        # init container seeds it from the same image first and the augmentation output is then
        # identical to today's. The init image MUST equal the operator-chosen server image
        # (quay.io/keycloak/keycloak:<KEYCLOAK_VERSION>; the Keycloak CR sets no spec.image, because a
        # custom image makes the operator add --optimized); R438 pins it to KEYCLOAK_VERSION.
        # sizeLimit: measured live 2026-11-30 (du -sk) /tmp 32K, data 196K, lib/quarkus 2876K; limits are
        # >=4x headroom (128Mi/64Mi/64Mi) so a runaway writer is evicted instead of filling node disk.
        # Cost: ~1s init + 4 emptyDirs lost on pod restart (all regenerated; state lives in CNPG).
        # Escape hatch: delete readOnlyRootFilesystem, the 4 mounts/volumes and the init container.
        # D-1000-KCADM-HOME: kcadm.sh (config credentials) writes its session to
        # <HOME>/.keycloak/kcadm.config (HOME=/opt/keycloak), which the read-only root filesystem refuses
        # ("Failed to create config file"); every kcadm caller (11-1, 11-2, 11-3, 13-2, validators) exec's
        # into this container, so one emptyDir at /opt/keycloak/.keycloak covers all of them (1Mi: the
        # file holds a token, a few KiB). Cost: the session is lost on pod restart (callers re-login).
        # The keycloak-cli mount MUST be in keycloak-cr.yaml too: ArgoCD reverts a bootstrap-only mount to
        # the GitOps template after Phase 2 (observed live), which brings the kcadm failure back (R438 parity).
        # Escape hatch: delete the keycloak-cli volume and mount (kcadm then fails again).
        initContainers:
          - name: keycloak-seed-quarkus
            image: quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}
            imagePullPolicy: IfNotPresent
            command: ["cp", "-r", "/opt/keycloak/lib/quarkus/.", "/seed/quarkus/"]
            securityContext:
              allowPrivilegeEscalation: false
              readOnlyRootFilesystem: true
              runAsNonRoot: true
              runAsUser: 1000
              runAsGroup: 10100
              capabilities:
                drop:
                  - ALL
              seccompProfile:
                type: RuntimeDefault
            resources:
              requests:
                cpu: "50m"
                memory: "64Mi"
              limits:
                cpu: "200m"
                memory: "128Mi"
            volumeMounts:
              - name: keycloak-quarkus
                mountPath: /seed/quarkus
        volumes:
          - name: keycloak-tmp
            emptyDir:
              sizeLimit: 128Mi
          - name: keycloak-data
            emptyDir:
              sizeLimit: 64Mi
          - name: keycloak-quarkus
            emptyDir:
              sizeLimit: 64Mi
          - name: keycloak-cli
            emptyDir:
              sizeLimit: 1Mi
        containers:
          - name: keycloak
            # D-E2-KC-GID (CIS 5.7.3 KSV021): parity with keycloak-cr.yaml; drops image default GID 0
            # while keeping runAsUser 1000 (KSV020 accepted: stock image owns /opt/keycloak 1000:0).
            # Cost: one stateless pod rollout. Escape hatch: remove runAsGroup.
            securityContext:
              allowPrivilegeEscalation: false
              readOnlyRootFilesystem: true
              runAsNonRoot: true
              runAsUser: 1000
              runAsGroup: 10100
              capabilities:
                drop:
                  - ALL
              seccompProfile:
                type: RuntimeDefault
            volumeMounts:
              - name: keycloak-tmp
                mountPath: /tmp
              - name: keycloak-data
                mountPath: /opt/keycloak/data
              - name: keycloak-quarkus
                mountPath: /opt/keycloak/lib/quarkus
              - name: keycloak-cli
                mountPath: /opt/keycloak/.keycloak
            env:
              - name: KC_DB_URL
                value: "jdbc:postgresql://narwhal-db-rw.database.svc.cluster.local:5432/keycloak?sslmode=disable"
            # Relaxed probes (operator HONORS these) tolerate transient CPU spikes;
            # CPU/memory are set via spec.resources above (podTemplate resources ignored).
            livenessProbe:
              httpGet: { path: /health/live, port: 9000 }
              timeoutSeconds: 5
              periodSeconds: 15
              failureThreshold: 5
            readinessProbe:
              httpGet: { path: /health/ready, port: 9000 }
              timeoutSeconds: 5
              periodSeconds: 10
              failureThreshold: 5
            startupProbe:
              httpGet: { path: /health/started, port: 9000 }
              timeoutSeconds: 5
              periodSeconds: 5
              failureThreshold: 120
EOF

#=========================================
# Remove legacy script-created keycloak-allow-hbone if present.
# History: 2026-02-24/04-06 added keycloak-allow-hbone (TCP 15008 + 8080 from ALL sources)
# when iam ran in ambient mesh and operator's keycloak-network-policy blocked HBONE 15008.
# Now iam is non-ambient (09-istio-ambient.sh), operator NetworkPolicy generation is disabled
# (spec.networkPolicy.enabled: false), and gitops/resources/iam-ingress-policy.yaml owns all
# iam ingress allow rules. Keeping an allow-all NetworkPolicy here would defeat iam isolation.
#=========================================
kubectl delete networkpolicy keycloak-allow-hbone -n iam --ignore-not-found

#=========================================
# Wait for Keycloak pod to be ready
#=========================================
echo "Waiting for Keycloak pod to be ready..."
KEYCLOAK_READY=false
for attempt in $(seq 1 60); do
  # No `grep -q "Running"` gate here. It used to be one, written as
  #   if kubectl get pod ... | grep -q "Running" || true; then
  # where the `|| true` — added to dodge pipefail — made the condition ALWAYS true, so the
  # test it looked like it was doing never happened. `kubectl wait` is the real gate and
  # needs no precondition: it returns non-zero on its own timeout, which is exactly what
  # the loop wants. Deleting the dead check is the fix; making it a working check would
  # only duplicate what wait already does.
  if kubectl wait --for=condition=Ready pod -l app=keycloak -n iam --timeout=10s 2>/dev/null; then
    KEYCLOAK_READY=true
    echo "Keycloak pod is ready"
    break
  fi
  echo "Keycloak pod not ready, attempt ${attempt}/60..."
  sleep 10
done

if [ "${KEYCLOAK_READY}" = "false" ]; then
  echo "WARN: Keycloak pod did not become ready within timeout."
  echo "  Check: kubectl get pods -n iam"
  echo "  Check: kubectl logs -n iam -l app=keycloak --tail=50"
fi

#=========================================
# D-1129-KEYCLOAK (#1129): the running pod must hold the synced DB password. Operator 26.8.3 hashes watched
# Secrets into the StatefulSet pod template and so rolls the pod itself; wait for that, and delete the pod only
# if it never happens. A password the pool no longer opens connections with would otherwise surface much later.
# Unchanged value: passes at once. Cost: up to 5 minutes of polling before the fallback.
#=========================================
kc_db_current=false
for attempt in $(seq 1 30); do
  if pods_env_is iam app=keycloak keycloak KC_DB_PASSWORD "${KEYCLOAK_DB_PASS}"; then
    kc_db_current=true
    break
  fi
  echo "Keycloak pod does not hold the current DB password yet, attempt ${attempt}/30..."
  sleep 10
done
if [ "${kc_db_current}" != true ]; then
  echo "Restarting the Keycloak pod to pick up keycloak-db-secret"
  kubectl delete pod -n iam -l app=keycloak --wait=true
  for attempt in $(seq 1 60); do
    if kubectl wait --for=condition=Ready pod -l app=keycloak -n iam --timeout=10s 2>/dev/null &&
       pods_env_is iam app=keycloak keycloak KC_DB_PASSWORD "${KEYCLOAK_DB_PASS}"; then
      kc_db_current=true
      break
    fi
    sleep 10
  done
fi
if [ "${kc_db_current}" != true ]; then
  echo "ERROR: Keycloak is not running with the password from keycloak-db-secret." >&2
  echo "  Check: kubectl get pods -n iam; kubectl logs -n iam -l app=keycloak --tail=50" >&2
  exit 1
fi

#=========================================
# Verify HTTPS endpoint
#=========================================
echo "Verifying Keycloak HTTPS endpoint..."
KEYCLOAK_REACHABLE=false
for attempt in $(seq 1 20); do
  # /health/* is on Keycloak 26's management port (9000), which the gateway route never
  # proxies (it targets :8080), so probing it through the gateway is a permanent 404 (#230).
  # The question here is "does the TLS route reach a serving Keycloak"; pod readiness on :9000
  # is already gated by the pod-status block above.
  HTTP_CODE=$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' \
    "https://keycloak.${DOMAIN}/realms/master" 2>/dev/null || echo "000")
  if [ "${HTTP_CODE}" = "200" ]; then
    KEYCLOAK_REACHABLE=true
    echo "Keycloak ready (HTTP ${HTTP_CODE})"
    break
  fi
  echo "Keycloak not ready (HTTP ${HTTP_CODE}), attempt ${attempt}/20..."
  sleep 15
done

if [ "${KEYCLOAK_REACHABLE}" = "false" ]; then
  echo "ERROR: Keycloak HTTPS endpoint not reachable after timeout." >&2
  echo "  Check: kubectl get pods -n iam"
  echo "  Check: kubectl logs -n iam -l app=keycloak --tail=50"
  echo "  Check: canonical route from 08-6-tls-routes.sh was applied successfully" >&2
  exit 1
fi

#=========================================
# Summary
#=========================================
echo ""
echo "============================================="
echo "  Keycloak ${KEYCLOAK_VERSION} Installation Complete"
echo "============================================="
echo "  Admin URL: https://keycloak.${DOMAIN}"
echo "  Admin user: temporary bootstrap admin (temp-admin), replaced by 11-1-keycloak-admin.sh (#573)"
echo "  Permanent admin credential (after 11-1):"
echo "    kubectl get secret keycloak-admin -n iam -o jsonpath='{.data.password}' | base64 -d"
echo "  DB: narwhal-db-rw.database.svc.cluster.local / keycloak"
echo "============================================="
echo ""
echo "=== [11-keycloak.sh] 완료 ==="
