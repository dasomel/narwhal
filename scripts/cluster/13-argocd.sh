#!/bin/bash
set -euo pipefail

# D-ARGO-APPSET-SECRETS: no ApplicationSets run outside devtools, and the
# namespaced Role covers devtools. ApplicationSets in other namespaces or
# cluster generators reading Secrets elsewhere can fail until re-granted.
# Restore the upstream rule by removing this filter and applying the manifest.
render_argocd_install() {
  yq eval-all 'del(
    select(.apiVersion == "rbac.authorization.k8s.io/v1"
      and .kind == "ClusterRole" and .metadata.name == "argocd-applicationset-controller")
    | .rules[] | select(
      ((keys | sort | @json) == "[\"apiGroups\",\"resources\",\"verbs\"]")
      and ((.apiGroups | @json) == "[\"\"]")
      and ((.resources | sort | @json) == "[\"configmaps\",\"secrets\"]")
      and ((.verbs | sort | @json) == "[\"get\",\"list\",\"watch\"]")
    )
  )' "$1"
}

if [[ "${1:-}" == "--render-install" ]]; then
  render_argocd_install "${2:?install.yaml path required}"
  exit
fi

# secret_patch (D-1006-SECRET-STDIN, #1006) lives in lib.sh. Sourced after the --render-install early exit, which
# runs on a workstation without the guest path; lib.sh only defines functions (same `set -euo pipefail`), and
# none of its names collide with the functions defined here.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib.sh

# Manifests come from the airgap bundle.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh

ARGOCD_VERSION="${ARGOCD_VERSION:-v3.6.7}"
DOMAIN="${DOMAIN:-local.narwhal.internal}"

# D-authmig: Keycloak OIDC (Authentik removed)
KEYCLOAK_ISSUER="https://keycloak.${DOMAIN}/realms/narwhal"

echo "=== Installing ArgoCD ${ARGOCD_VERSION} ==="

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

# Create namespace with Istio ambient mesh label
kubectl create namespace devtools --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace devtools istio.io/dataplane-mode=ambient --overwrite

# Server-side apply for large CRDs and to replace the existing ClusterRole rules.
argocd_manifest="$(manifest argocd-install.yaml)"
render_argocd_install "$argocd_manifest" | kubectl apply -n devtools -f - \
  --server-side --force-conflicts
# Narwhal#251 + D-ARGO-SERVER-RO (D-OWN-ARGO-STAGED): upstream's argocd-server ClusterRole
# grants `*` on `*` (reaching secrets, workload writes, and nodes/proxy). Replace it right
# away with the read-only + argoproj.io role idp-apps reconciles, so this file is the single
# source and a re-run never reopens the grant until selfHeal.
kubectl apply --server-side --force-conflicts \
  -f /home/vagrant/configs/gitops/charts/narwhal-apps/templates/argocd-server-rbac.yaml

# Fix ClusterRoleBindings: ArgoCD is installed in devtools, not argocd namespace
# The upstream manifests always use 'argocd' as Subject namespace - must be patched
echo "Fixing ClusterRoleBinding Subject namespaces (argocd -> devtools)..."
for crb in argocd-application-controller argocd-applicationset-controller argocd-server; do
  kubectl patch clusterrolebinding "${crb}" --type='json' \
    -p='[{"op": "replace", "path": "/subjects/0/namespace", "value": "devtools"}]' 2>/dev/null || true
done

# argocd-redis -> Valkey. LICENSE, not performance.
#
# Upstream install.yaml pins public.ecr.aws/docker/library/redis:8.10.1-alpine, and
# Redis 8 is tri-licensed RSALv2 / SSPLv1 / AGPLv3. RSALv2 and SSPLv1 are
# source-available, NOT OSI open source, and RSALv2 forbids offering the software
# as a managed service to third parties. That is the only non-OSI runtime component
# narwhal would otherwise ship, and the airgap bundle REDISTRIBUTES it (see NOTICE).
# Valkey is the BSD-3-Clause fork of Redis 7.2 and is already in the bundle — the
# portal's cache runs the same image, so this adds no pull.
#
# Why the swap is safe, checked rather than assumed:
#   - The container sets `args` but no `command`, so the image ENTRYPOINT runs.
#     Valkey's docker-entrypoint.sh prepends `valkey-server` when the first arg
#     starts with `-` (same rule as the Redis image), so the upstream args
#     `--save '' --appendonly no --requirepass $(REDIS_PASSWORD)` are unchanged
#     valkey-server flags and keep working verbatim.
#   - The pod runs runAsUser 999; the Valkey alpine image's `valkey` user is also
#     uid 999, matching the `redis` user it replaces.
#   - readOnlyRootFilesystem stays satisfiable: `--save ''` plus `--appendonly no`
#     means no disk writes.
#   - THE ONE HISTORICAL INCOMPATIBILITY was the CLI: Valkey 8.x shipped valkey-cli
#     and NO redis-cli (9.2.2-alpine adds a redis-cli -> valkey-cli symlink). The PING
#     probe added further down resolves valkey-cli first at runtime instead of
#     hardcoding either name.
echo "Repointing argocd-redis at Valkey (BSD-3-Clause) instead of Redis 8..."
kubectl set image deployment/argocd-redis redis=docker.io/valkey/valkey:9.2.2-alpine@sha256:ae04a5023e8dcdcf6aee74542ca38e1e55769bad888e7b2fb99c232b6a63b21a -n devtools


# AppProjects — the deployment boundary, created BEFORE any Application exists.
#
# An Application whose `project` does not exist is rejected by ArgoCD, so this cannot
# be deferred to the GitOps layer that defines the Applications themselves. The same
# file is also synced from git afterwards, so drift is corrected; this apply is what
# makes the first sync possible.
#
# Everything ran in `default`, which has sourceRepos *, destinations * and no
# resource restrictions. See gitops/resources/argocd-projects.yaml for what each
# project narrows and why.
echo "Creating AppProjects (platform, tenants)..."
# The path is the Vagrantfile's synced_folder for gitops/ — the same one
# 08-1-networking.sh and 08-6-tls-routes.sh use. Not manifest(), which resolves
# remote manifests fetched into the airgap bundle; this file lives in the repo.
#
# Fail closed. Without these projects the root Application idp-apps is rejected, so no
# other Application is created, and that surfaces as "app-of-apps never syncs" with no
# indication why.
#
# D-ARGO-CRD-ESTABLISHED: a clean install once failed here right after the server-side apply
# with `no matches for kind "AppProject" in version "argoproj.io/v1alpha1"`, leaving only
# the `default` project and the root Application idp-apps rejected (2026-12-22). The cause is
# INFERRED from the message and timing (CRD establishment / client discovery lag), not proven;
# the failure is intermittent. So wait for the three Argo CRDs to be Established, then retry
# the apply, because Established does not guarantee kubectl's discovery already lists the kind.
# A failed wait (CRD not there yet returns NotFound at once, or an API blip) only warns: under
# `set -e` it would otherwise exit before the retry and without the ERROR line, so the bounded,
# fail-closed apply retry below decides. Cost: up to 3x120s of wait plus 12x5s of retry on a
# failing cluster, nothing when healthy. Escape hatch: revert this block.
# R500-BEGIN
echo "Waiting for the Argo CD CRDs to be established..."
for crd in applications applicationsets appprojects; do
  kubectl wait --for=condition=Established "crd/${crd}.argoproj.io" --timeout=120s ||
    echo "WARN: crd/${crd}.argoproj.io not Established; the AppProject apply retry decides" >&2
done
appprojects_applied=false
for attempt in {1..12}; do
  if kubectl apply -n devtools -f /home/vagrant/configs/gitops/resources/argocd-projects.yaml; then
    appprojects_applied=true
    break
  fi
  echo "AppProject apply failed (attempt ${attempt}/12), retrying in 5s..." >&2
  sleep 5
done
if [[ "${appprojects_applied}" != "true" ]]; then
  echo "ERROR: could not create the AppProjects; the root Application would be rejected" >&2
  exit 1
fi
# R500-END

# Upstream ArgoCD policies are not repo-owned. Append HBONE to each port-restricted
# rule so its existing source peers continue to constrain the new port.
echo "Allowing ambient HBONE on ArgoCD NetworkPolicies..."
for i in $(seq 1 30); do
  argocd_policies="$(kubectl get networkpolicies.networking.k8s.io -n devtools -o json)"
  if jq -e '[.items[] | select(.metadata.name | startswith("argocd"))] | length > 0' \
    <<<"$argocd_policies" >/dev/null; then
    break
  fi
  sleep 1
done

argocd_policies="$(kubectl get networkpolicies.networking.k8s.io -n devtools -o json)"
if ! jq -e '[.items[] | select(.metadata.name | startswith("argocd"))] | length > 0' \
  <<<"$argocd_policies" >/dev/null; then
  echo "ERROR: no ArgoCD NetworkPolicies appeared after the 30-second wait" >&2
  exit 1
fi
patch_failed=0
while IFS= read -r policy_name; do
  [ -n "$policy_name" ] || continue
  policy="$(jq -c --arg name "$policy_name" '.items[] | select(.metadata.name == $name)' \
    <<<"$argocd_policies")"
  if ! jq -e '((.spec.policyTypes // []) | index("Ingress") != null) or (.spec | has("ingress"))' \
    <<<"$policy" >/dev/null; then
    continue
  fi
  policy_failed=0
  while IFS= read -r rule_index; do
    [ -n "$rule_index" ] || continue
    rule="$(jq -c --argjson index "$rule_index" '.spec.ingress[$index]' <<<"$policy")"
    if jq -e 'any(.ports[]?; .port == 15008 and (.protocol // "TCP") == "TCP")' \
      <<<"$rule" >/dev/null; then
      echo "  SKIP $policy_name ingress/$rule_index: TCP 15008 already allowed"
      continue
    fi
    if kubectl patch "networkpolicy/$policy_name" -n devtools --type='json' \
      -p="[{\"op\":\"add\",\"path\":\"/spec/ingress/$rule_index/ports/-\",\"value\":{\"port\":15008,\"protocol\":\"TCP\"}}]"; then
      echo "  PASS $policy_name ingress/$rule_index: appended TCP 15008"
    else
      echo "  ERROR $policy_name ingress/$rule_index: failed to append TCP 15008" >&2
      policy_failed=1
    fi
  done < <(jq -r '.spec.ingress // [] | to_entries[] | select(.value | has("ports")) | .key' <<<"$policy")
  if [ "$policy_failed" -ne 0 ]; then
    patch_failed=1
  fi
  # Re-read after patching: the snapshot above predates this loop's own appends, so
  # checking it would report every freshly patched rule as missing 15008.
  policy="$(kubectl get "networkpolicy/$policy_name" -n devtools -o json)"
  if ! jq -e 'any(.spec.ingress[]?; has("ports") | not)' <<<"$policy" >/dev/null \
    && ! jq -e 'all(.spec.ingress[]?; any(.ports[]?; .port == 15008 and (.protocol // "TCP") == "TCP"))' <<<"$policy" >/dev/null; then
    # Empty ingress arrays have no restricted rule to patch.
    echo "  ERROR $policy_name: one or more restricted rules lack TCP 15008" >&2
    patch_failed=1
  fi
done < <(jq -r '.items[] | select(.metadata.name | startswith("argocd")) | .metadata.name' \
  <<<"$argocd_policies" | sort)

if [ "$patch_failed" -ne 0 ]; then
  echo "ERROR: one or more ArgoCD NetworkPolicies were not patched" >&2
  exit 1
fi

# Give every ArgoCD workload resource requests/limits.
# Upstream install.yaml ships NO resources block, so all 7 components land in the
# BestEffort QoS class -> highest oom_score_adj -> the kernel picks them first when
# a node hits memory pressure. Symptom: application-controller OOMKilled (exit 137)
# seconds after start, CrashLoopBackOff, GitOps reconciliation silently frozen while
# every Application still reports its last-known Synced/Healthy status.
# Requests also keep the scheduler from stacking these onto an already-saturated node,
# which is how the controller ended up on a worker at 93% memory requests.
echo "Setting resource requests/limits on ArgoCD workloads..."
patch_resources() {
  local kind="$1" name="$2" cpu_req="$3" mem_req="$4" cpu_lim="$5" mem_lim="$6"
  kubectl patch "$kind" "$name" -n devtools --type='json' \
    -p="[{\"op\": \"add\", \"path\": \"/spec/template/spec/containers/0/resources\", \"value\": {\"requests\": {\"cpu\": \"${cpu_req}\", \"memory\": \"${mem_req}\"}, \"limits\": {\"cpu\": \"${cpu_lim}\", \"memory\": \"${mem_lim}\"}}}]"
}

patch_init_resources() {
  local kind="$1" name="$2" idx="$3" cpu_req="$4" mem_req="$5" cpu_lim="$6" mem_lim="$7"
  kubectl patch "$kind" "$name" -n devtools --type='json' \
    -p="[{\"op\": \"add\", \"path\": \"/spec/template/spec/initContainers/${idx}/resources\", \"value\": {\"requests\": {\"cpu\": \"${cpu_req}\", \"memory\": \"${mem_req}\"}, \"limits\": {\"cpu\": \"${cpu_lim}\", \"memory\": \"${mem_lim}\"}}}]"
}

# application-controller carries the reconcile loop for every Application - by far the
# largest consumer, and the one that was actually being OOM-killed.
patch_resources statefulset argocd-application-controller 250m 512Mi 1000m 2Gi
patch_resources deployment  argocd-repo-server            100m 256Mi 1000m 1Gi
patch_resources deployment  argocd-server                  50m 128Mi  500m 512Mi
patch_resources deployment  argocd-applicationset-controller 50m 128Mi 500m 512Mi
# redis: an OOM kill here reproduces the recurring "redis EOF wedge" (repo-server
# loses its cache, apps go Unknown), so it gets a floor too.
patch_resources deployment  argocd-redis                   50m  64Mi  200m 256Mi
patch_resources deployment  argocd-notifications-controller 25m 64Mi  200m 256Mi
patch_resources deployment  argocd-dex-server              25m  64Mi  100m 128Mi

# Set resource requests/limits on initContainers (Trivy KSV011/015/016/018)
# D-ARGOCD-COPYUTIL-OOM (2026-11-26, live): the repo-server and dex-server init containers copy the
# ~207MB argocd binary into an emptyDir. The dirty page cache is charged to the init container's memcg,
# and at 64Mi the kernel OOM-killed cp at 75MB. dex's init uses `cp -n`: after the restart it skipped the
# existing truncated file and exited 0, so the dex container exec'd a truncated ELF and SIGSEGV'd (exit
# 139, no log) for the life of the pod. repo-server's init uses plain `cp` (overwrites), so a restart
# re-copies; it only loses time to the same OOM, not the binary. 256Mi completed the copy on the same
# node. Requests stay 32Mi (scheduling budget unchanged). redis's init runs the binary, it does not copy
# it, so it keeps 64Mi.
# Recovery for an already broken pod: delete it (the emptyDir goes with it).
patch_init_resources deployment argocd-repo-server 0 10m 32Mi 100m 256Mi
patch_init_resources deployment argocd-redis       0 10m 32Mi 100m 64Mi
patch_init_resources deployment argocd-dex-server  0 10m 32Mi 100m 256Mi

# D-CIS-E1-ARGOCD-UID (CIS 5.7.3 KSV020/KSV021): run the 6 stateless ArgoCD workloads
# as UID/GID 10100 (all writable dirs are emptyDirs; argocd-redis stays valkey 999:999).
# Cost: none at runtime; escape hatch: remove this block and re-apply argocd-install.yaml.
echo "Setting UID/GID 10100 on stateless ArgoCD workloads..."
patch_uid_gid() {
  local kind="$1" name="$2" container="$3" init_container="${4:-}"
  local init_json=""
  if [ -n "${init_container}" ]; then
    init_json=",\"initContainers\":[{\"name\":\"${init_container}\",\"securityContext\":{\"runAsNonRoot\":true,\"runAsUser\":10100,\"runAsGroup\":10100}}]"
  fi
  kubectl patch "$kind" "$name" -n devtools --type=strategic \
    -p="{\"spec\":{\"template\":{\"spec\":{\"securityContext\":{\"runAsNonRoot\":true,\"runAsUser\":10100,\"runAsGroup\":10100,\"fsGroup\":10100},\"containers\":[{\"name\":\"${container}\",\"securityContext\":{\"runAsNonRoot\":true,\"runAsUser\":10100,\"runAsGroup\":10100}}]${init_json}}}}}"
}

patch_uid_gid statefulset argocd-application-controller    argocd-application-controller
patch_uid_gid deployment  argocd-repo-server               argocd-repo-server               copyutil
patch_uid_gid deployment  argocd-server                    argocd-server
patch_uid_gid deployment  argocd-applicationset-controller argocd-applicationset-controller
patch_uid_gid deployment  argocd-notifications-controller  argocd-notifications-controller
patch_uid_gid deployment  argocd-dex-server                dex                              copyutil

# Fix Istio ambient mesh + kubelet health probe conflict
# In ambient mode, ztunnel intercepts ALL inbound pod traffic including kubelet probes.
# Kubelet sends plain HTTP probes; ztunnel expects mTLS -> probe times out -> CrashLoopBackOff.
# Fix: opt these pods out of ambient (they communicate via plaintext internally)
#   - argocd-repo-server: liveness/readiness on port 8084 (HTTP)
#   - argocd-notifications-controller: liveness probe on port 9001 (TCP)
#   - argocd-application-controller: readiness on port 8082 (HTTP)
echo "Opting ArgoCD pods out of Istio ambient mesh..."

# argocd-server: opt out of ambient (SSO cookie flow breaks under ztunnel interception)
kubectl patch deployment argocd-server -n devtools --type='json' \
  -p='[{"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]'

# repo-server: opt out of ambient (istio.io/dataplane-mode=none on pod label)
kubectl patch deployment argocd-repo-server -n devtools --type='json' \
  -p='[{"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]'

# notifications-controller: opt out of ambient
kubectl patch deployment argocd-notifications-controller -n devtools --type='json' \
  -p='[{"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]'

# redis: opt out of ambient. All its CLIENTS (server/repo-server/controller) are
# opted out above, so with redis mesh-enrolled their plaintext connections hit
# ztunnel expecting mTLS under STRICT → dropped with EOF. Symptom: repo-server
# "failed to list refs: EOF" / "retrieve git references from cache: EOF", apps
# stuck Unknown, gitops pin bumps never sync (recurring "redis EOF wedge").
kubectl patch deployment argocd-redis -n devtools --type='json' \
  -p='[{"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]'

# application-controller (StatefulSet): opt out of ambient
kubectl patch statefulset argocd-application-controller -n devtools --type='json' \
  -p='[{"op": "add", "path": "/spec/template/metadata/labels/istio.io~1dataplane-mode", "value": "none"}]'
# StatefulSet does not auto-rollout on label change; delete pod to trigger recreation
kubectl delete pod argocd-application-controller-0 -n devtools 2>/dev/null || true

# Wait for ArgoCD pods
echo "Waiting for ArgoCD pods..."
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=argocd-server -n devtools --timeout=300s || true
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=argocd-repo-server -n devtools --timeout=300s || true
kubectl wait --for=condition=Ready pod/argocd-application-controller-0 -n devtools --timeout=180s || true

# Configure ArgoCD server params (v3.x reads from cmd-params-cm, not argocd-cm)
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cmd-params-cm
  namespace: devtools
  labels:
    app.kubernetes.io/name: argocd-cmd-params-cm
    app.kubernetes.io/part-of: argocd
data:
  server.insecure: "true"
EOF

# D-authmig: Configure ArgoCD for Keycloak OIDC
# argocd-oidc-secret (devtools) created by 11-3-keycloak-clients.sh with keycloak client 'argocd'
# 08-6-tls-routes.sh tolerates cert-manager's initial issuance race after the same
# bounded wait. Keep bootstrap resilient too: the non-OIDC ArgoCD setup below must
# not be held hostage by a certificate that cert-manager will eventually provide.
ARGOCD_OIDC_CA=""
for attempt in $(seq 1 10); do
  ARGOCD_OIDC_CA=$(kubectl get secret narwhal-wildcard-tls -n platform-system \
    -o jsonpath='{.data.ca\.crt}' 2>/dev/null | base64 -d 2>/dev/null || true)
  if [ -n "${ARGOCD_OIDC_CA}" ]; then
    echo "ArgoCD OIDC CA ready"
    break
  fi
  echo "ArgoCD OIDC CA not ready yet, attempt ${attempt}/10..."
  sleep 10
done

ARGOCD_OIDC_CONFIG=""
if [ -n "${ARGOCD_OIDC_CA}" ]; then
  ARGOCD_OIDC_CONFIG=$(cat <<EOF
  oidc.config: |
    name: Keycloak
    issuer: ${KEYCLOAK_ISSUER}
    clientID: argocd
    clientSecret: \$oidc.keycloak.clientSecret
    rootCA: \$oidc.keycloak.rootCA
    requestedScopes:
      - openid
      - profile
      - email
      - groups
EOF
)
else
  echo "WARN: narwhal-wildcard-tls has no ca.crt after 10 attempts; skipping verified Keycloak OIDC setup" >&2
fi

cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
  namespace: devtools
  labels:
    app.kubernetes.io/name: argocd-cm
    app.kubernetes.io/part-of: argocd
data:
  # 13-2-narwhal-portal-bindings.sh issues the portal's API token against this local
  # account, and its header comment has always claimed this script creates it — it did
  # not. The only declaration lived in the GitOps chart
  # (gitops/charts/narwhal-platform/templates/argocd-config.yaml), which ArgoCD does not
  # apply until 14-gitops-bootstrap.sh, one step LATER than the script that needs it. So
  # on every clean install the token endpoint answered
  # "account 'narwhal-portal' does not exist" and 13-2 fell back to a placeholder. It only
  # ever worked when someone re-ran 13-2 by hand after GitOps had caught up, which is why
  # it looked like a timing problem and got "fixed" twice by waiting longer.
  # Value must stay identical to the chart's, so the later GitOps sync is a no-op.
  accounts.narwhal-portal: apiKey,login
  url: https://argocd.${DOMAIN}
  server.insecure: "true"
${ARGOCD_OIDC_CONFIG}
EOF

#=========================================
# Trust the cluster's private CA for repository access.
#
# Needed because every Application's chart now comes from the in-cluster Gitea Helm
# registry instead of a public chart repo. Gitea publishes index.yaml with ABSOLUTE
# download URLs derived from ROOT_URL, so even when ArgoCD is pointed at the in-cluster
# service it is sent out to https://gitea.${DOMAIN}/api/packages/... — served by APISIX
# with a narwhal-CA certificate that ArgoCD does not otherwise trust. Symptom without
# this: every migrated app goes Unknown with
#   error fetching chart: ... tls: failed to verify certificate: x509: signed by unknown authority
# while the chart is sitting in the registry.
#
# argocd-tls-certs-cm is keyed by hostname and read by repo-server; the ArgoCD install
# manifest already mounts it, so populating the key is the whole change.
#=========================================
echo "=== Trusting the narwhal CA for ArgoCD repository access ==="
if [ -n "${ARGOCD_OIDC_CA}" ]; then
  # Both hostnames. The Application names the in-cluster service, but Gitea's index.yaml
  # redirects the actual download to the external host, and the cert is looked up by the
  # host ArgoCD was configured with — one key alone leaves the other leg unverifiable.
  kubectl create configmap argocd-tls-certs-cm -n devtools \
    --from-literal="gitea.${DOMAIN}=${ARGOCD_OIDC_CA}" \
    --from-literal="gitea-http.devtools.svc.cluster.local=${ARGOCD_OIDC_CA}" \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl label configmap argocd-tls-certs-cm -n devtools \
    app.kubernetes.io/name=argocd-tls-certs-cm app.kubernetes.io/part-of=argocd --overwrite >/dev/null

  # Declaring the repository is not optional, and this is the part that is easy to miss:
  # populating argocd-tls-certs-cm alone changes nothing, because repo-server only passes
  # `--ca-file` to the `helm pull` subprocess for repositories it knows about. Without this
  # Secret the pull runs against the container's system trust store and every app stays
  # Unknown with `x509: certificate signed by unknown authority` — with the CA sitting in
  # the ConfigMap, unused.
  kubectl apply -f - <<REPOEOF
apiVersion: v1
kind: Secret
metadata:
  name: narwhal-charts-repo
  namespace: devtools
  labels:
    argocd.argoproj.io/secret-type: repository
stringData:
  name: narwhal-charts
  type: helm
  url: http://gitea-http.devtools.svc.cluster.local:3000/api/packages/gitea-admin/helm
  enableOCI: "false"
REPOEOF
  echo "  narwhal CA + narwhal-charts helm repo registered with ArgoCD"
else
  echo "WARN: narwhal-wildcard-tls has no ca.crt yet — ArgoCD cannot verify" >&2
  echo "      gitea.${DOMAIN}, so Helm chart fetches will fail until 08-6 has run." >&2
fi

# Configure RBAC for Keycloak groups.
#
# developer sync is scoped to the tenants project. It was `*/*`, which let any
# developer sync any platform Application — argocd, keycloak, kyverno included — and a
# sync is a deploy. The `get` rule stays broad deliberately: seeing that a platform
# component is unhealthy is what makes the portal's dashboards useful, and reading
# cannot change anything.
#
# policy.default stays empty (D-ARGOCD-NO-DEFAULT): ArgoCD retries a denied request with
# the default role, so role:readonly defeated the guest deny (2026-11-04 SSO sweep).
#
# The explanation lives HERE and not inside policy.csv. Two reasons: the heredoc below
# is unquoted so it can interpolate ${DOMAIN}, which means backticks in it would be
# executed by the shell and their output substituted into the policy; and prose inside
# a Casbin policy value is parser input, not documentation.
cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-rbac-cm
  namespace: devtools
  labels:
    app.kubernetes.io/name: argocd-rbac-cm
    app.kubernetes.io/part-of: argocd
data:
  policy.default: ""
  policy.csv: |
    p, role:developer, applications, sync, tenants/*, allow
    p, role:developer, applications, get, */*, allow
    p, role:developer, logs, get, */*, allow
    p, role:none, applications, get, */*, deny
    g, cluster-admin, role:admin
    g, developer, role:developer
    g, viewer, role:readonly
    g, guest, role:none
  scopes: '[groups]'
EOF

# D-authmig: Inject Keycloak OIDC client secret into argocd-secret
# argocd-oidc-secret (devtools) is created by 11-3-keycloak-clients.sh with client 'argocd'
ARGOCD_CLIENT_SECRET=$(kubectl get secret argocd-oidc-secret -n devtools \
  -o jsonpath='{.data.client-secret}' 2>/dev/null | base64 -d || echo "")
if [ -n "${ARGOCD_CLIENT_SECRET}" ]; then
  if [ -n "${ARGOCD_OIDC_CA}" ]; then
    # D-1006-SECRET-STDIN (#1006): merge patch over kubectl stdin (lib.sh secret_patch), not -p argv.
    secret_patch devtools argocd-secret \
      "oidc.keycloak.clientSecret=${ARGOCD_CLIENT_SECRET}" \
      "oidc.keycloak.rootCA=${ARGOCD_OIDC_CA}"
    echo "argocd-secret patched with Keycloak OIDC client secret and CA"
  else
    secret_patch devtools argocd-secret "oidc.keycloak.clientSecret=${ARGOCD_CLIENT_SECRET}"
    echo "argocd-secret patched with Keycloak OIDC client secret; CA-dependent OIDC is deferred" >&2
  fi
else
  echo "WARN: argocd-oidc-secret not found in devtools — run 11-3-keycloak-clients.sh first"
fi

# Restart ArgoCD server to apply OIDC config
kubectl rollout restart deployment argocd-server -n devtools
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=argocd-server -n devtools --timeout=300s || true

# argocd-redis에 PING liveness/readiness probe 추가 (업스트림 manifest에는 probe 없음).
# 호스트 과부하 시 redis가 TCP는 살아 있지만 EOF를 뱉는 웨지 상태가 되면
# repo-server 캐시가 전부 실패해 모든 앱 SYNC=Unknown이 된다(2026-07-10 3회 재발).
# 실제 Redis 프로토콜(PING)로 점검해야 웨지를 감지하고 자동 재시작된다.
# CLI 이름을 박아두지 않는다: 이미지가 Valkey로 바뀌면서 redis-cli가 사라졌다
# (Valkey 이미지에는 valkey-cli만 있다). 둘 중 있는 것을 런타임에 고르므로 이미지를
# 되돌려도 probe가 그대로 동작한다 — 하드코딩했다면 probe 실패로 파드가 영영 Ready가
# 되지 않고, 원인은 '레디스가 죽었다'로 보였을 것이다.
# shellcheck disable=SC2016  # $REDIS_PASSWORD/$(...)는 컨테이너 내부 sh에서 확장 (의도적 single quote)
kubectl patch deployment argocd-redis -n devtools --type strategic -p '{
  "spec": {"template": {"spec": {"containers": [{
    "name": "redis",
    "livenessProbe": {
      "exec": {"command": ["sh", "-c", "CLI=$(command -v valkey-cli || command -v redis-cli); response=$($CLI -a \"$REDIS_PASSWORD\" --no-auth-warning ping) && [ \"$response\" = \"PONG\" ]"]},
      "initialDelaySeconds": 10, "periodSeconds": 15, "timeoutSeconds": 5, "failureThreshold": 3
    },
    "readinessProbe": {
      "exec": {"command": ["sh", "-c", "CLI=$(command -v valkey-cli || command -v redis-cli); response=$($CLI -a \"$REDIS_PASSWORD\" --no-auth-warning ping) && [ \"$response\" = \"PONG\" ]"]},
      "initialDelaySeconds": 5, "periodSeconds": 10, "timeoutSeconds": 5, "failureThreshold": 2
    }
  }]}}}
}' || true
kubectl rollout status deployment argocd-redis -n devtools --timeout=180s || true

# Get initial admin password
ARGOCD_PASSWORD=$(kubectl -n devtools get secret argocd-initial-admin-secret -o jsonpath="{.data.password}" | base64 -d 2>/dev/null || echo "unknown")

echo "=== ArgoCD Installation Done ==="

echo ""
echo "=========================================="
echo "ArgoCD Ready!"
echo "=========================================="
echo ""
echo "Access:"
echo "  kubectl port-forward svc/argocd-server -n devtools 8443:443"
echo "  URL: https://localhost:8443"
echo "  User: admin"
echo "  Password: ${ARGOCD_PASSWORD}"
echo ""
echo "OIDC Login: Use Keycloak credentials (realm: narwhal)"
echo ""
# Informational listing — must not decide the script's exit status.
kubectl get pods -n devtools || true
