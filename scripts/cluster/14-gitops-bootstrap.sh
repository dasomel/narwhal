#!/bin/bash
set -euo pipefail

DOMAIN="${DOMAIN:-local.narwhal.internal}"

echo "=== Bootstrapping GitOps ==="

# shellcheck source=scripts/common/lib.sh
source /home/vagrant/scripts/common/lib.sh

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

# D-CSR-RERUN: reuse the live inventory and topology on manual reruns. Cost: one API read.
# To bootstrap without a live inventory, pass KUBELET_CSR_NODES explicitly.
LIVE_IDP_APPS=""
if [[ -z "${KUBELET_CSR_NODES+x}" || -z "${NARWHAL_TOPOLOGY:-}" ]]; then
  LIVE_IDP_APPS="$(kubectl -n devtools get application idp-apps --ignore-not-found -o json || true)"
fi
if [[ -z "${KUBELET_CSR_NODES+x}" ]]; then
  if ! KUBELET_CSR_NODES="$(printf '%s' "${LIVE_IDP_APPS}" |
    jq -ce '.spec.source.helm.valuesObject.kubeletCsrNodes | select(type == "object" and length > 0)')"; then
    echo "ERROR: set KUBELET_CSR_NODES explicitly when no node inventory can be read from idp-apps." >&2
    exit 1
  fi
fi
: "${KUBELET_CSR_NODES:?missing provisioned node inventory}"
KUBELET_CSR_TOPOLOGY="${NARWHAL_TOPOLOGY:-}"
if [[ -z "${KUBELET_CSR_TOPOLOGY}" && -n "${LIVE_IDP_APPS}" ]]; then
  KUBELET_CSR_TOPOLOGY="$(printf '%s' "${LIVE_IDP_APPS}" | jq -r '.spec.source.helm.valuesObject.kubeletCsrTopology // empty')"
fi
KUBELET_CSR_TOPOLOGY="${KUBELET_CSR_TOPOLOGY:-ha}"
if [[ "${KUBELET_CSR_TOPOLOGY}" != single && "${KUBELET_CSR_TOPOLOGY}" != ha ]]; then
  echo "ERROR: unexpected kubeletCsrTopology ${KUBELET_CSR_TOPOLOGY}" >&2
  exit 1
fi

GITEA_URL="http://gitea-http.devtools.svc.cluster.local:3000"
GITEA_ADMIN_USER="gitea-admin"
GITEA_ADMIN_PASSWORD="$(kubectl get secret gitea-admin -n devtools -o jsonpath='{.data.admin-password}' 2>/dev/null | base64 -d)"
if [[ -z "${GITEA_ADMIN_PASSWORD}" ]]; then
  echo "ERROR: gitea-admin secret not found in devtools namespace. Ensure 12-gitea.sh ran successfully."
  exit 1
fi
REPO_NAME="narwhal-gitops"

#=========================================
# Wait for Gitea to be ready
#=========================================
echo "Waiting for Gitea..."
if ! kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=gitea -n devtools --timeout=300s; then
  echo "ERROR: Gitea did not become Ready within 300s." >&2
  echo "       Everything below needs it, so continuing would only move the failure" >&2
  echo "       somewhere less informative. Check: kubectl -n devtools describe pod -l app.kubernetes.io/name=gitea" >&2
  exit 1
fi
sleep 30

#=========================================
# Create GitOps repository in Gitea
#=========================================
echo "Creating GitOps repository in Gitea..."

# Port-forward Gitea for API access
kubectl port-forward svc/gitea-http -n devtools 3000:3000 &
PF_PID=$!
trap 'kill ${PF_PID} 2>/dev/null || true' EXIT
sleep 5

# Create repository via API.
#
# PRIVATE. It was `"private": false`, which meant anyone who could reach Gitea —
# including anonymous readers — could clone the repository that describes the entire
# cluster: every manifest, every image reference, every namespace and policy. Verified
# on a scratch Gitea 1.26.2: with private=false an anonymous `git clone` succeeds and
# `GET /api/v1/repos/...` returns 200; with private=true the clone fails and the API
# returns 404.
#
# Flipping this ALONE breaks ArgoCD, which reads the repo with no credentials at all
# and only worked because it was public. The read-only account and the ArgoCD
# repository Secret further down are what make the flip survivable — do not separate
# them.
#
# The 201 is checked rather than `|| true`-ed: a swallowed failure here produces a
# cluster with no GitOps source, which then shows up much later as "ArgoCD syncs
# nothing" with no trace of the cause.
create_code=$(curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -s -o /tmp/repo-create.json -w '%{http_code}' -X POST "http://localhost:3000/api/v1/user/repos" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "'${REPO_NAME}'",
    "description": "Narwhal IDP GitOps configurations",
    "private": true,
    "auto_init": true
  }')
case "${create_code}" in
  201) echo "  repository created (private)" ;;
  409) echo "  repository already exists — reasserting visibility"
       curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -sf -X PATCH "http://localhost:3000/api/v1/repos/${GITEA_ADMIN_USER}/${REPO_NAME}" \
         -H "Content-Type: application/json" \
         -d '{"private": true}' >/dev/null \
         || { echo "ERROR: could not set ${REPO_NAME} private" >&2; exit 1; } ;;
  *)   echo "ERROR: repository creation failed (HTTP ${create_code})" >&2
       cat /tmp/repo-create.json >&2; exit 1 ;;
esac

# Kill port-forward
kill "${PF_PID}" 2>/dev/null || true
trap - EXIT

#=========================================
# Push GitOps configs to repository
#=========================================
echo "Pushing GitOps configs..."

# Setup git
cd /tmp
rm -rf "${REPO_NAME}"

# Clone via port-forward
kubectl port-forward svc/gitea-http -n devtools 3000:3000 &
PF_PID=$!
trap 'kill ${PF_PID} 2>/dev/null || true' EXIT
sleep 5

# Fail closed from here down. A swallowed failure in this block produces a cluster
# whose GitOps source is empty or stale, and the symptom — ArgoCD reconciling nothing
# — appears much later with no trace of the cause. That is the whole of issue #159.
#
# (This was already fatal by accident: a failed clone left no directory, so the `cd`
# below aborted under `set -e`. It aborted with "cd: no such file", which named the
# wrong thing.)
# D-1137-GIT-HEADER (#1137): the credential is an http.extraHeader in the environment of the clone and the push
# only (gitea_git), limited to this host: a password in the remote URL sits on git's argv and in the clone's
# .git/config. GIT_TERMINAL_PROMPT=0 makes a rejected header fail instead of asking for a user name.
GITEA_GIT_HEADER="Authorization: Basic $(printf '%s:%s' "${GITEA_ADMIN_USER}" "${GITEA_ADMIN_PASSWORD}" | base64 | tr -d '\n')"
gitea_git() {
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.http://localhost:3000/.extraHeader" \
    GIT_CONFIG_VALUE_0="${GITEA_GIT_HEADER}" GIT_TERMINAL_PROMPT=0 git "$@"
}
if ! gitea_git clone "http://localhost:3000/${GITEA_ADMIN_USER}/${REPO_NAME}.git"; then
  echo "ERROR: could not clone ${REPO_NAME}. The repository exists (created above), so" >&2
  echo "       this is the port-forward or Gitea auth, not the repo." >&2
  exit 1
fi
cd "${REPO_NAME}"

# Copy gitops configs. The source is the Vagrantfile's synced_folder for gitops/; if it
# is missing the repo would be committed EMPTY and ArgoCD would sync nothing forever.
if [ ! -d /home/vagrant/configs/gitops ]; then
  echo "ERROR: /home/vagrant/configs/gitops does not exist — nothing to publish." >&2
  echo "       The Vagrantfile syncs gitops/ there; check the synced_folder." >&2
  exit 1
fi
# D8: save the existing inventory before the source template is copied.
# Cost: one temporary backup; escape hatch: regenerate after discovery recovers.
CIS_BACKUP=""
if [[ -f resources/cis-benchmark.yaml ]] && grep -Eq "^kind: [\"']?CronJob" resources/cis-benchmark.yaml; then
  CIS_BACKUP="$(mktemp)"
  cp resources/cis-benchmark.yaml "${CIS_BACKUP}"
fi
cp -r /home/vagrant/configs/gitops/* .
bash "/home/vagrant/scripts/gitops/apply-topology.sh" "$PWD"

# D5/D8: publish CIS only after discovery and rendering both succeed.
# Cost: stale inventory on failure; escape hatch: rerender and push after recovery.
if ! CIS_NODES_FILE="$(mktemp)" || ! CIS_STAGE="$(mktemp -d)" ||
  ! mkdir -p "${CIS_STAGE}/resources" "${CIS_STAGE}/charts/narwhal-apps/templates" ||
  ! kubectl get nodes -o json > "${CIS_NODES_FILE}" ||
  ! python3 /home/vagrant/scripts/ops/render-cis-benchmark.py \
    --nodes "${CIS_NODES_FILE}" --output-root "${CIS_STAGE}"; then
  if [[ -n "${CIS_BACKUP}" ]]; then
    mv "${CIS_BACKUP}" resources/cis-benchmark.yaml
  fi
  echo "WARN: CIS generation failed; existing rendered file retained; Phase 2 continues. Re-render and push CIS resources later." >&2
else
  mv "${CIS_STAGE}/resources/cis-benchmark.yaml" resources/cis-benchmark.yaml
fi
rm -f "${CIS_NODES_FILE:-}" "${CIS_BACKUP}"
if [[ -n "${CIS_STAGE:-}" ]]; then rm -rf "${CIS_STAGE}"; fi
CIS_MANIFEST="$PWD/resources/cis-benchmark.yaml"

# D-FALCO-045 (2026-10-28): falco is staged on every OS. Until then this block removed
# charts/narwhal-apps/templates/falco.yaml on Ubuntu 26.04 (kernel 7.0) because Falco 0.39.2
# could not open the modern BPF probe there; 0.45.1 carries the upstream kernel-7.0 fixes
# (not yet observed on a Vagrant box). A bootstrap-only `rm` would desync the cluster from
# the GitOps source, so the single off switch is the Helm "if false" guard in falco.yaml.

# The chart the root Application points at. A warning here used to be the only
# signal, and the install continued to create idp-apps against a tree that could not
# possibly sync.
for required in charts/narwhal-apps/Chart.yaml apps/app-of-apps.yaml resources/argocd-projects.yaml; do
  if [ ! -f "${required}" ]; then
    echo "ERROR: ${required} is missing from the staged gitops tree." >&2
    echo "       ArgoCD cannot sync without it; refusing to publish a tree that will not work." >&2
    exit 1
  fi
done

# Commit and push
git config user.email "admin@local"
git config user.name "GitOps Bootstrap"
git add -A

# "nothing to commit" is the expected outcome of a RERUN and is not a failure; any
# other non-zero exit is. Distinguishing them is the point — `|| true` treated a
# broken commit and an idempotent no-op as the same thing.
if git diff --cached --quiet; then
  echo "  no changes to publish (rerun with an identical tree)"
elif ! git commit -m "Initial GitOps configuration"; then
  echo "ERROR: git commit failed with staged changes present." >&2
  exit 1
fi

if ! gitea_git push origin main; then
  echo "ERROR: could not push to ${REPO_NAME} main." >&2
  echo "       If this says 'protected branch', the branch protection was applied before" >&2
  echo "       the initial push — it must come after; see the ordering note below." >&2
  exit 1
fi

GITOPS_COMMIT="$(git rev-parse HEAD)"

#=========================================
# ArgoCD read-only access to the now-private repository
#=========================================
# The repository is private, so ArgoCD can no longer read it anonymously — which is
# how it read it before, with no Secret of any kind. This gives it its own identity
# instead of handing it the admin credential:
#
#   user `argocd`  ->  read collaborator on the repo  ->  read:repository token
#
# Verified on a scratch Gitea 1.26.2: that token clones the private repo and is
# REJECTED on push, so a leak of it cannot rewrite the cluster's desired state.
echo "Provisioning ArgoCD read-only access to ${REPO_NAME}..."
ARGOCD_GIT_USER="argocd"
ARGOCD_GIT_PASSWORD="$(openssl rand -base64 24)"

# 201 = created, 422 = already exists (password is then reset below so the token
# request below authenticates either way).
{ curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}"
  curl_config data-raw "{\"username\":\"${ARGOCD_GIT_USER}\",\"email\":\"argocd@${DOMAIN}\",\"password\":\"${ARGOCD_GIT_PASSWORD}\",\"must_change_password\":false}"
} | curl -s -o /dev/null -K - -X POST "http://localhost:3000/api/v1/admin/users" \
  -H "Content-Type: application/json"
{ curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}"
  curl_config data-raw "{\"login_name\":\"${ARGOCD_GIT_USER}\",\"source_id\":0,\"password\":\"${ARGOCD_GIT_PASSWORD}\",\"must_change_password\":false}"
} | curl -s -o /dev/null -K - -X PATCH "http://localhost:3000/api/v1/admin/users/${ARGOCD_GIT_USER}" \
  -H "Content-Type: application/json"

curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -sf -o /dev/null -X PUT \
  "http://localhost:3000/api/v1/repos/${GITEA_ADMIN_USER}/${REPO_NAME}/collaborators/${ARGOCD_GIT_USER}" \
  -H "Content-Type: application/json" \
  -d '{"permission":"read"}' \
  || { echo "ERROR: could not grant ${ARGOCD_GIT_USER} read on ${REPO_NAME}" >&2; exit 1; }

# Delete existing token if present to ensure token minting is idempotent across re-runs.
curl_config user "${ARGOCD_GIT_USER}:${ARGOCD_GIT_PASSWORD}" | curl -K - -s -o /dev/null -X DELETE \
  "http://localhost:3000/api/v1/users/${ARGOCD_GIT_USER}/tokens/argocd-gitops-read" \
  || true

# Tokens are scoped. read:repository is the whole permission set ArgoCD needs.
argocd_token_resp="$(curl_config user "${ARGOCD_GIT_USER}:${ARGOCD_GIT_PASSWORD}" | curl -K - -s -X POST "http://localhost:3000/api/v1/users/${ARGOCD_GIT_USER}/tokens" \
  -H "Content-Type: application/json" \
  -d '{"name":"argocd-gitops-read","scopes":["read:repository"]}')"
ARGOCD_GIT_TOKEN="$(printf '%s' "${argocd_token_resp}" | grep -o '"sha1":"[^"]*"' | cut -d'"' -f4 || true)"
if [ -z "${ARGOCD_GIT_TOKEN}" ]; then
  echo "ERROR: could not mint a read:repository token for ${ARGOCD_GIT_USER}" >&2
  echo "       Gitea response: $(printf '%s' "${argocd_token_resp}" | sed -E 's/("(sha1|token)"[[:space:]]*:[[:space:]]*")[^"]*/\1<redacted>/g')" >&2
  exit 1
fi

#=========================================
# Portal self-service identity
#=========================================
# The portal requests namespaces by opening a PULL REQUEST here, not by calling the
# Kubernetes API. Its ServiceAccount has `namespaces: [get, list, watch]` and keeps
# it that way — a namespace is a tenancy decision, and the approval on the pull
# request is where that decision gets made and recorded.
#
# This account is deliberately ABSENT from the push whitelist below. Write
# collaborator lets it push a BRANCH; the protection rule stops it reaching main.
# Verified on a scratch Gitea 1.26.2: branch push succeeds, `git push origin main`
# is rejected with "protected branch main", and merging its own PR returns 405
# "Does not have enough approvals". The review gate is therefore not advisory.
echo "Provisioning the portal self-service identity..."
PORTAL_GIT_USER="portal-gitops"
PORTAL_GIT_PASSWORD="$(openssl rand -base64 24)"

{ curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}"
  curl_config data-raw "{\"username\":\"${PORTAL_GIT_USER}\",\"email\":\"portal-gitops@${DOMAIN}\",\"password\":\"${PORTAL_GIT_PASSWORD}\",\"must_change_password\":false}"
} | curl -s -o /dev/null -K - -X POST "http://localhost:3000/api/v1/admin/users" \
  -H "Content-Type: application/json"
{ curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}"
  curl_config data-raw "{\"login_name\":\"${PORTAL_GIT_USER}\",\"source_id\":0,\"password\":\"${PORTAL_GIT_PASSWORD}\",\"must_change_password\":false}"
} | curl -s -o /dev/null -K - -X PATCH "http://localhost:3000/api/v1/admin/users/${PORTAL_GIT_USER}" \
  -H "Content-Type: application/json"

curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -sf -o /dev/null -X PUT \
  "http://localhost:3000/api/v1/repos/${GITEA_ADMIN_USER}/${REPO_NAME}/collaborators/${PORTAL_GIT_USER}" \
  -H "Content-Type: application/json" \
  -d '{"permission":"write"}' \
  || { echo "ERROR: could not grant ${PORTAL_GIT_USER} write on ${REPO_NAME}" >&2; exit 1; }

# Delete existing token if present to ensure token minting is idempotent across re-runs.
curl_config user "${PORTAL_GIT_USER}:${PORTAL_GIT_PASSWORD}" | curl -K - -s -o /dev/null -X DELETE \
  "http://localhost:3000/api/v1/users/${PORTAL_GIT_USER}/tokens/portal-selfservice" \
  || true

portal_token_resp="$(curl_config user "${PORTAL_GIT_USER}:${PORTAL_GIT_PASSWORD}" | curl -K - -s -X POST "http://localhost:3000/api/v1/users/${PORTAL_GIT_USER}/tokens" \
  -H "Content-Type: application/json" \
  -d '{"name":"portal-selfservice","scopes":["write:repository"]}')"
PORTAL_GIT_TOKEN="$(printf '%s' "${portal_token_resp}" | grep -o '"sha1":"[^"]*"' | cut -d'"' -f4 || true)"
if [ -z "${PORTAL_GIT_TOKEN}" ]; then
  echo "ERROR: could not mint a write:repository token for ${PORTAL_GIT_USER}" >&2
  echo "       Gitea response: $(printf '%s' "${portal_token_resp}" | sed -E 's/("(sha1|token)"[[:space:]]*:[[:space:]]*")[^"]*/\1<redacted>/g')" >&2
  exit 1
fi

#=========================================
# Protect main
#=========================================
# AFTER the initial push, not before: the bootstrap itself is the first writer, and
# a rule applied earlier would reject it.
#
# enable_push stays TRUE with a whitelist rather than false. push-to-gitea.sh is the
# only durable way to change this cluster — ArgoCD runs selfHeal, so kubectl edits are
# reverted — and a hard `enable_push:false` would brick that path. Verified on a
# scratch Gitea: with the whitelist, gitea-admin pushes successfully while a
# collaborator holding WRITE is still rejected with "protected branch main". So the
# operator path survives and everyone else goes through a reviewed pull request.
echo "Protecting the ${REPO_NAME} main branch..."
curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -sf -o /dev/null -X POST \
  "http://localhost:3000/api/v1/repos/${GITEA_ADMIN_USER}/${REPO_NAME}/branch_protections" \
  -H "Content-Type: application/json" \
  -d '{"rule_name":"main","enable_push":true,"enable_push_whitelist":true,"push_whitelist_usernames":["'"${GITEA_ADMIN_USER}"'"],"required_approvals":1,"block_on_rejected_reviews":true,"block_on_outdated_branch":true}' \
  || echo "  main protection already present (or unchanged)"

#=========================================
# Validate the published source before ArgoCD is pointed at it
#=========================================
# ArgoCD is about to be told "this repository is the desired state of the cluster".
# Everything above can succeed individually and still leave a source that cannot sync:
# a repo whose default branch is not main, a push that landed on a different branch, a
# tree missing the chart the root Application names. Each of those surfaces as "ArgoCD
# syncs nothing", days from the cause.
#
# So the claim is checked against the SERVER, not against local state — the local
# working copy proves what we intended, the API proves what arrived.
echo "Validating the published GitOps source..."
REPO_API="http://localhost:3000/api/v1/repos/${GITEA_ADMIN_USER}/${REPO_NAME}"

repo_json="$(curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -sf "${REPO_API}")" || {
  echo "ERROR: ${REPO_NAME} is not readable through the API after publishing." >&2
  exit 1
}

default_branch="$(printf '%s' "${repo_json}" | grep -o '"default_branch":"[^"]*"' | cut -d'"' -f4 || true)"
if [ "${default_branch}" != "main" ]; then
  echo "ERROR: default branch is '${default_branch}', expected 'main'." >&2
  echo "       app-of-apps tracks HEAD, so a different default branch means ArgoCD" >&2
  echo "       would reconcile a branch nothing pushes to." >&2
  exit 1
fi

branch_json="$(curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -sf "${REPO_API}/branches/main")" || {
  echo "ERROR: could not read main branch info from ${REPO_API}/branches/main" >&2
  exit 1
}
remote_commit="$(printf '%s' "${branch_json}" | grep -o '"id":"[a-f0-9]\{40\}"' | awk -F'"' 'NR==1 {print $4}')"
if [ "${remote_commit}" != "${GITOPS_COMMIT}" ]; then
  echo "ERROR: main is at ${remote_commit:-<unknown>}, but we pushed ${GITOPS_COMMIT}." >&2
  echo "       Something else wrote to the branch, or the push did not land." >&2
  exit 1
fi

# The paths the root Application and 13-argocd.sh actually name. Checked on the
# SERVER at the pushed revision, so a file that exists locally but was never committed
# (gitignored, or missed by `git add`) is caught here rather than at sync time.
for required in charts/narwhal-apps/Chart.yaml apps/app-of-apps.yaml resources/argocd-projects.yaml; do
  if ! curl_config user "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" | curl -K - -sf -o /dev/null \
    "${REPO_API}/contents/${required}?ref=${GITOPS_COMMIT}"; then
    echo "ERROR: ${required} is not present in ${REPO_NAME} at ${GITOPS_COMMIT}." >&2
    exit 1
  fi
done

GITOPS_SOURCE_VALIDATED=1
echo "  source validated at ${GITOPS_COMMIT}"

# Machine-readable evidence. The next person debugging "why is the cluster like this"
# gets the exact revision ArgoCD was pointed at and when, without reconstructing it
# from shell history.
mkdir -p /home/vagrant/.narwhal
cat > /home/vagrant/.narwhal/gitops-bootstrap.json <<JSONEOF
{
  "repository": "${GITEA_ADMIN_USER}/${REPO_NAME}",
  "private": true,
  "default_branch": "main",
  "commit": "${GITOPS_COMMIT}",
  "validated_paths": [
    "charts/narwhal-apps/Chart.yaml",
    "apps/app-of-apps.yaml",
    "resources/argocd-projects.yaml"
  ],
  "validated_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "argocd_project": "platform"
}
JSONEOF
echo "  evidence written to /home/vagrant/.narwhal/gitops-bootstrap.json"

kill "${PF_PID}" 2>/dev/null || true
trap - EXIT

#=========================================
# Register the private repo with ArgoCD
#=========================================
# Without this Secret ArgoCD reports "authentication required" on every Application
# the moment the repository stops being public. The URL must match app-of-apps.yaml
# exactly — ArgoCD matches credentials to repositories by URL prefix, and a trailing
# `.git` mismatch silently yields no credentials rather than an error.
# D-1006-SECRET-STDIN (#1006): the token goes over kubectl stdin (lib.sh secret_apply), not argv.
secret_apply --label argocd.argoproj.io/secret-type=repository devtools narwhal-gitops-repo \
  name=narwhal-gitops \
  type=git \
  url="${GITEA_URL}/${GITEA_ADMIN_USER}/${REPO_NAME}.git" \
  username="${ARGOCD_GIT_USER}" \
  password="${ARGOCD_GIT_TOKEN}"
echo "  ArgoCD repository credentials registered for ${REPO_NAME}"

# The portal refuses a non-https GITEA_URL in production (readiness 503 "GITEA_URL
# (must be https://)"), so it gets the ingress URL; ArgoCD keeps the in-cluster http URL.
PORTAL_GITEA_URL="https://gitea.${DOMAIN}"
# The portal reads these to open its pull requests. narwhal-portal-secrets is created
# by 13-2-narwhal-portal-bindings.sh, which runs first, so this adds keys to it rather
# than creating it — a `create --dry-run | apply` here would drop every other key.
if kubectl get secret narwhal-portal-secrets -n devtools >/dev/null 2>&1; then
  # D-1006-SECRET-STDIN (#1006): merge patch over kubectl stdin (lib.sh secret_patch), not -p argv.
  secret_patch devtools narwhal-portal-secrets \
    GITEA_URL="${PORTAL_GITEA_URL}" \
    GITEA_OWNER="${GITEA_ADMIN_USER}" \
    GITEA_REPO="${REPO_NAME}" \
    GITEA_TOKEN="${PORTAL_GIT_TOKEN}" \
    GITEA_BASE_BRANCH=main >/dev/null
  echo "  portal self-service credentials added to narwhal-portal-secrets"
else
  echo "WARN: narwhal-portal-secrets not found — run 13-2-narwhal-portal-bindings.sh," >&2
  echo "      then re-run this script, or the portal cannot open namespace requests." >&2
fi

#=========================================
# Ensure unified PostgreSQL cluster is ready
#=========================================
echo "Ensuring unified PostgreSQL cluster (narwhal-db) is ready..."

# Create database namespace first
kubectl create namespace database --dry-run=client -o yaml | kubectl apply -f -

# D-s3auth: cnpg-s3-credentials is owned by 07-cnpg.sh (ensure_s3_identities), no longer by
# narwhal-db.yaml, so this apply cannot revert the keys. Fail closed when 07 never created it:
# narwhal-db would otherwise start with a missing barman Secret.
if ! kubectl get secret cnpg-s3-credentials -n database >/dev/null 2>&1; then
  echo "ERROR: secret database/cnpg-s3-credentials is missing; run scripts/cluster/07-cnpg.sh first." >&2
  exit 1
fi

# Apply unified narwhal-db resource
if [[ -f "/home/vagrant/configs/gitops/resources/narwhal-db.yaml" ]]; then
  kubectl apply -f "${PWD}/resources/narwhal-db.yaml"
else
  echo "WARN: narwhal-db.yaml not found, skipping"
fi

# Wait for unified database
echo "Waiting for narwhal-db cluster..."
kubectl wait --for=condition=Ready cluster/narwhal-db -n database --timeout=300s || true

#=========================================
# Create ArgoCD App-of-Apps
#=========================================
echo "Creating ArgoCD App-of-Apps..."

# The gate. idp-apps is what turns the repository into the cluster's desired state, so
# it is created only after the source was verified to exist, be on main, be at the
# commit we pushed, and contain the paths it names. Without this the install could
# report success while ArgoCD reconciled an empty repo.
if [ "${GITOPS_SOURCE_VALIDATED:-0}" != "1" ]; then
  echo "ERROR: refusing to create idp-apps — the GitOps source was not validated." >&2
  exit 1
fi

# APISIX Admin API allowlist: detected from the live CNI (not POD_NETWORK_CIDR, which other
# scripts use for different purposes), so re-running this script cannot revert idp-apps to the
# chart default and bring back the 403. Aborts on detection errors instead of guessing.
APISIX_ADMIN_CIDR_RESOLVED="$(resolve_apisix_admin_cidr)" || {
  echo "ERROR: could not determine the APISIX Admin API allowlist CIDR; set APISIX_ADMIN_CIDR to override." >&2
  exit 1
}
echo "  APISIX Admin allowlist CIDR: ${APISIX_ADMIN_CIDR_RESOLVED}"

cat <<EOF | kubectl apply -f -
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: idp-apps
  namespace: devtools
  finalizers:
    - resources-finalizer.argocd.argoproj.io
spec:
  # platform, not default. The default project has sourceRepos *, destinations *
  # and no resource restrictions, so an Application accepted into the repo could
  # deploy anything from anywhere into any namespace — iam and database included.
  # 13-argocd.sh creates this project before we get here; an Application naming a
  # project that does not exist is rejected, so the ordering is load-bearing.
  project: platform
  source:
    repoURL: http://gitea-http.devtools.svc.cluster.local:3000/${GITEA_ADMIN_USER}/${REPO_NAME}.git
    targetRevision: HEAD
    path: charts/narwhal-apps
    helm:
      valuesObject:
        baseDomain: ${DOMAIN}
        repoURL: http://gitea-http.devtools.svc.cluster.local:3000/${GITEA_ADMIN_USER}/${REPO_NAME}.git
        # Hands the provisioning-time PROVIDER to ArgoCD. Without it the chart falls back
        # to vagrant and selfHeal undoes the cloud wiring 08-1-networking.sh applied:
        # MetalLB gets re-created and the APISIX gateway flips back to LoadBalancer.
        provider: ${PROVIDER:-vagrant}
        podNetworkCidr: ${APISIX_ADMIN_CIDR_RESOLVED}
        kubeletCsrTopology: ${KUBELET_CSR_TOPOLOGY}
        kubeletCsrNodes: ${KUBELET_CSR_NODES}
  destination:
    server: https://kubernetes.default.svc
    namespace: devtools
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - CreateNamespace=true
      - ServerSideApply=true
EOF

echo "Waiting up to 10 minutes for ArgoCD chart resolution..."
chart_gate_deadline=$((SECONDS + 600))
chart_gate_clear_since=0
while [ "${SECONDS}" -lt "${chart_gate_deadline}" ]; do
  chart_gate_output=$(kubectl get applications -A -o json 2>/dev/null | python3 -c '
import json, re, sys
try:
    apps = json.load(sys.stdin).get("items", [])
except (json.JSONDecodeError, OSError):
    print("COUNT:0")
    sys.exit(0)
print(f"COUNT:{len(apps)}")
pattern = re.compile(r"error fetching chart|failed to fetch chart", re.IGNORECASE)
for app in apps:
    name = app.get("metadata", {}).get("name", "unknown")
    namespace = app.get("metadata", {}).get("namespace", "unknown")
    for condition in app.get("status", {}).get("conditions", []):
        message = condition.get("message", "")
        if pattern.search(message):
            print(f"{namespace}/{name}: {message}")
  ' || true)
  chart_gate_lines=()
  while IFS= read -r gate_line; do
    chart_gate_lines+=("${gate_line}")
  done <<< "${chart_gate_output}"
  chart_app_count=0
  chart_errors=""
  for gate_line in "${chart_gate_lines[@]}"; do
    case "${gate_line}" in
      COUNT:*) chart_app_count="${gate_line#COUNT:}" ;;
      *) chart_errors+="${gate_line}"$'\n' ;;
    esac
  done
  if [ -z "${chart_errors}" ] && [ "${chart_app_count}" -gt 1 ]; then
    if [ "${chart_gate_clear_since}" -eq 0 ]; then
      chart_gate_clear_since="${SECONDS}"
    elif [ $((SECONDS - chart_gate_clear_since)) -ge 60 ]; then
      break
    fi
  else
    chart_gate_clear_since=0
  fi
  if [ -z "${chart_errors}" ] && [ "${chart_app_count}" -le 1 ]; then
    sleep 15
    continue
  fi
  sleep 15
done
if [ "${SECONDS}" -ge "${chart_gate_deadline}" ]; then
  echo "ERROR: ArgoCD chart resolution did not stabilize within 10 minutes." >&2
  if [ -n "${chart_errors}" ]; then
    printf '%s\n' "${chart_errors}" >&2
  else
    echo "No child Applications appeared or chart errors did not clear for 60 seconds." >&2
  fi
  exit 1
fi

# ArgoCD owns the generated tree; seed records without making CIS fatal to Phase 2.
if ! kubectl apply -f "${CIS_MANIFEST}"; then
  echo "WARN: CIS resource seed failed; ArgoCD will retry. Phase 2 continues." >&2
fi

# D-EMPTY-NS-NETPOL (CIS 5.3.2): default-deny NetworkPolicies for the pod-less namespaces
# default, kube-node-lease and kube-public (+ cilium-secrets when present). Bootstrap-owned because
# AppProject/platform does not list them as destinations. Fail-closed: the three always exist.
EMPTY_NS_NETPOL="/home/vagrant/scripts/cluster/empty-namespace-netpol.yaml"
if [ ! -f "${EMPTY_NS_NETPOL}" ]; then
  EMPTY_NS_NETPOL="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/empty-namespace-netpol.yaml"
fi
kubectl apply -f "${EMPTY_NS_NETPOL}"
# cilium-secrets is feature-dependent (Cilium chart creates it only when secret sync/policy secrets
# are configured): apply its policy only if the namespace exists.
CILIUM_SECRETS_NETPOL="${EMPTY_NS_NETPOL%/*}/cilium-secrets-netpol.yaml"
if kubectl get namespace cilium-secrets >/dev/null 2>&1; then
  kubectl apply -f "${CILIUM_SECRETS_NETPOL}"
fi

# D-PSA-LABELS-14 (KISA-POD-01): strict final PSA convergence pass (--require-all).
# The earlier call in 08-3-security.sh is tolerant (no --require-all) because security-system,
# istio-system, iam, dev, and chaos-testing do not exist yet at step 08-3. By this point every
# Phase 2 namespace exists except GitOps-managed namespaces (dev from dev-namespace, chaos-testing
# from chaos-mesh), which ArgoCD may still be syncing after the chart-resolution gate clears.
# Wait boundedly for those GitOps namespaces, then require all 14 namespaces with --require-all.
# Failure surfacing: 14-gitops-bootstrap.sh is in CRITICAL_SCRIPTS (06-phase2-start.sh), so any
# missing namespace, label mismatch, API error, or missing helper exits non-zero and aborts
# Phase 2 loudly (never swallowed).
# Cost: up to PSA_NS_WAIT_TIMEOUT (default 300s) extra wait when ArgoCD sync lags.
# Escape hatch: override PSA_NS_WAIT_TIMEOUT / PSA_NS_WAIT_INTERVAL or fix the blocking ArgoCD
# Application and re-run `bash /home/vagrant/scripts/cluster/lib/apply-psa-labels.sh --require-all`.
psa_ns_wait_timeout="${PSA_NS_WAIT_TIMEOUT:-300}"
psa_ns_wait_interval="${PSA_NS_WAIT_INTERVAL:-10}"
case "${psa_ns_wait_timeout}" in ''|*[!0-9]*) psa_ns_wait_timeout=300 ;; esac
case "${psa_ns_wait_interval}" in ''|0|*[!0-9]*) psa_ns_wait_interval=10 ;; esac

echo "Waiting up to ${psa_ns_wait_timeout}s for GitOps-managed namespaces (dev, chaos-testing)..."
psa_ns_deadline=$((SECONDS + psa_ns_wait_timeout))
while :; do
  psa_missing_ns=()
  for ns in dev chaos-testing; do
    if ! kubectl get namespace "${ns}" -o name >/dev/null 2>&1; then
      psa_missing_ns+=("${ns}")
    fi
  done
  if [ "${#psa_missing_ns[@]}" -eq 0 ]; then
    break
  fi
  if [ "${SECONDS}" -ge "${psa_ns_deadline}" ]; then
    echo "WARN: timed out waiting for GitOps-managed namespace(s): ${psa_missing_ns[*]}" >&2
    break
  fi
  echo "  Waiting for GitOps namespace(s): ${psa_missing_ns[*]}..."
  sleep "${psa_ns_wait_interval}"
done

PSA_HELPER="/home/vagrant/scripts/cluster/lib/apply-psa-labels.sh"
if [ ! -f "${PSA_HELPER}" ]; then
  PSA_HELPER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/apply-psa-labels.sh"
fi
if [ ! -f "${PSA_HELPER}" ]; then
  echo "ERROR: ${PSA_HELPER} not found; cannot enforce required 14/14 PSA audit/warn labels" >&2
  exit 1
fi
bash "${PSA_HELPER}" --require-all

echo "=== GitOps Bootstrap Done ==="

echo ""
echo "=========================================="
echo "GitOps Ready!"
echo "=========================================="
echo ""
echo "GitOps Repository: ${GITEA_URL}/${GITEA_ADMIN_USER}/${REPO_NAME}"
echo ""
echo "ArgoCD will now manage the following apps:"
echo "  - cert-manager"
echo "  - prometheus-stack (Prometheus, Grafana)"
echo "  - loki"
echo "  - k8s-monitoring (Grafana Alloy)"
echo "  - tempo"
echo "  - gitea"
echo "  - harbor"
echo "  - openbao"
echo "  - kyverno"
echo "  - headlamp"
echo ""
echo "Check ArgoCD UI for sync status:"
echo "  kubectl port-forward svc/argocd-server -n devtools 8443:443"
echo ""
