#!/bin/bash
set -euo pipefail

# shellcheck source=scripts/common/lib-topology.sh
source /home/vagrant/scripts/common/lib-topology.sh

echo "============================================"
echo "Phase 2: Platform Apps Installation"
echo "============================================"
echo ""

# D-p2marker: success marker read by scripts/up.sh phase2_complete(). Removed on entry so a
# failed re-run never leaves a stale "complete" behind; written only after every critical
# script passed (the loop below exits 1 on a critical failure before reaching the end).
PHASE2_MARKER="/var/lib/narwhal/phase2-complete"  # keep identical to PHASE2_MARKER in scripts/up.sh
PHASE2_DEGRADED="/var/lib/narwhal/phase2-degraded"  # keep identical to PHASE2_DEGRADED in provision-kakao.sh
mkdir -p "$(dirname "${PHASE2_MARKER}")"
rm -f "${PHASE2_MARKER}" "${PHASE2_DEGRADED}"

# Use local kubeconfig for reliability
export KUBECONFIG=/home/vagrant/.kube/config-local

# Export MASTER_COUNT for downstream scripts (10-dnsmasq.sh, etc.)
export MASTER_COUNT="${MASTER_COUNT:-${TOPOLOGY_MASTERS}}"
export MASTER_IP_BASE="${MASTER_IP_BASE:-192.168.56.1}"

# Source BASE_DOMAIN from cluster.env if DOMAIN is not already set (e.g. non-Vagrant run).
CLUSTER_ENV="/home/vagrant/configs/cluster.env"
if [[ -z "${DOMAIN:-}" && -f "${CLUSTER_ENV}" ]]; then
  BASE_DOMAIN_LINE=$(grep -E '^\s*BASE_DOMAIN\s*=' "${CLUSTER_ENV}" | tail -1 || true)
  if [[ -n "${BASE_DOMAIN_LINE}" ]]; then
    export DOMAIN="${BASE_DOMAIN_LINE#*=}"
    DOMAIN="${DOMAIN%% *}"  # strip trailing spaces/comments
  fi
fi
export DOMAIN="${DOMAIN:-local.narwhal.internal}"

# Wait for all nodes to be Ready
echo "Waiting for all cluster nodes to be Ready..."
kubectl wait --for=condition=Ready node --all --timeout=300s

echo ""
echo "=== Cluster Status ==="
kubectl get nodes
echo ""

#=========================================
# D6: Cilium health-gate + self-healing recovery
# Root cause: cilium-operator hits transient Unauthorized during bring-up (SA token
# not yet issued) → "Failed to start hive" → containerd reserves container name →
# operator stays in CreateContainerError even after apiserver stabilises.
# Fix: poll for a healthy Cilium before handing off to Phase-2 scripts; if still
# degraded after half the timeout, delete wedged/Unknown/CrashLoop pods so they
# reschedule fresh, then re-poll. Exit 1 only if recovery doesn't converge.
#=========================================
cilium_health_gate() {
  local max_wait=300   # seconds total
  local interval=10
  local deadline=$(( $(date +%s) + max_wait ))
  local recovered=false

  echo "=== Cilium health-gate: waiting for all cilium pods Ready (up to ${max_wait}s) ==="

  while true; do
    local now
    now=$(date +%s)
    local elapsed=$(( now - (deadline - max_wait) ))

    # Count expected cilium agent pods (one per node)
    local total_nodes
    total_nodes=$(kubectl get nodes --no-headers 2>/dev/null | wc -l | tr -d ' ')

    # Count Ready cilium agents
    local ready_agents
    ready_agents=$(kubectl get pods -n kube-system -l k8s-app=cilium \
      --field-selector status.phase=Running --no-headers 2>/dev/null \
      | awk '$2=="1/1"' | wc -l | tr -d ' ')

    # Operator ready?
    local op_ready
    op_ready=$(kubectl get pods -n kube-system -l io.cilium/app=operator \
      --no-headers 2>/dev/null | awk '$2=="1/1"' | wc -l | tr -d ' ')

    echo "  [+${elapsed}s] cilium agents Ready: ${ready_agents}/${total_nodes}, operator Ready: ${op_ready}"

    if [[ "${ready_agents}" -ge "${total_nodes}" && "${op_ready}" -ge 1 ]]; then
      echo "  Cilium fully healthy."
      return 0
    fi

    # Mid-point: trigger recovery by evicting wedged pods so they reschedule
    if [[ "${now}" -ge "$(( deadline - max_wait/2 ))" && "${recovered}" == "false" ]]; then
      echo "  WARN: Cilium still degraded at mid-point — purging Unknown/CrashLoop/CreateContainerError pods"
      # Delete wedged cilium-operator pod
      kubectl delete pods -n kube-system -l io.cilium/app=operator \
        --field-selector 'status.phase!=Running' --ignore-not-found 2>/dev/null || true
      # Also catch CreateContainerError (phase=Pending) operator pods
      kubectl get pods -n kube-system -l io.cilium/app=operator --no-headers 2>/dev/null \
        | grep -v '1/1' | awk '{print $1}' \
        | xargs -r kubectl delete pod -n kube-system --ignore-not-found 2>/dev/null || true
      # Delete Unknown and CrashLoopBackOff cilium agent pods
      kubectl delete pods -n kube-system -l k8s-app=cilium \
        --field-selector 'status.phase=Unknown' --ignore-not-found 2>/dev/null || true
      kubectl get pods -n kube-system -l k8s-app=cilium --no-headers 2>/dev/null \
        | grep -E 'Unknown|CrashLoopBackOff|CreateContainerError|Error' | awk '{print $1}' \
        | xargs -r kubectl delete pod -n kube-system --ignore-not-found 2>/dev/null || true
      # Delete stale not-ready cilium-envoy pods so they reschedule
      kubectl get pods -n kube-system -l k8s-app=cilium-envoy --no-headers 2>/dev/null \
        | grep -v '1/1' | awk '{print $1}' \
        | xargs -r kubectl delete pod -n kube-system --ignore-not-found 2>/dev/null || true
      recovered=true
      echo "  Wedged pods purged — waiting for reschedule..."
    fi

    if [[ "${now}" -ge "${deadline}" ]]; then
      echo "ERROR: Cilium did not become healthy within ${max_wait}s. Agents Ready: ${ready_agents}/${total_nodes}, Operator: ${op_ready}" >&2
      echo "  Run: kubectl get pods -n kube-system | grep cilium" >&2
      return 1
    fi

    sleep "${interval}"
  done
}

cilium_health_gate

#=========================================
# Apply control-plane NoSchedule taint
#=========================================
# During Phase 1, taint was removed so DaemonSets could schedule on master-only cluster.
# Now that workers are available, re-apply taint to keep platform apps on workers.
# D-SINGLE-NODE: retain Phase 1's schedulable control plane when it is the workload node.
# Cost: workload/control-plane contention; escape hatch: use the default HA topology.
if [ "${NARWHAL_TOPOLOGY:-ha}" = "single" ]; then
  # D-SINGLE-LB-ANNOUNCE: converge the init policy on Phase 2 re-provision too.
  kubectl label nodes --all node.kubernetes.io/exclude-from-external-load-balancers-
  echo "Single topology: keeping the control plane schedulable."
  kubectl taint nodes --all node-role.kubernetes.io/control-plane:NoSchedule- 2>/dev/null || true
else
  echo "Applying control-plane NoSchedule taint to master nodes..."
  for node in $(kubectl get nodes -l node-role.kubernetes.io/control-plane --no-headers -o custom-columns=NAME:.metadata.name); do
    kubectl taint nodes "${node}" node-role.kubernetes.io/control-plane:NoSchedule --overwrite 2>/dev/null || true
  done
  echo "Control-plane taint applied. Platform apps will schedule on workers only."
fi
echo ""

# Phase 2 scripts
SCRIPT_DIR="/home/vagrant/scripts/cluster"

# Critical scripts - failure stops Phase 2
CRITICAL_SCRIPTS=(
  "07-cnpg.sh"
  "08-1-networking.sh"
  "11-keycloak.sh"
  # 11-1 replaces the operator's temporary master-realm admin (temp-admin) with a permanent one
  # (D-KC-ADMIN-573, #573) and deletes temp-admin only after the new login is verified. 11-2/11-3
  # then log in with it. Idempotent; failure stops Phase 2 so no later script runs on a half-
  # switched admin. Escape hatch: remove this entry; consumers fall back to keycloak-initial-admin.
  "11-1-keycloak-admin.sh"
  "11-2-keycloak-config.sh"
  # 11-3 creates per-service Keycloak OIDC clients and K8s Secrets (argocd, grafana, gitea,
  # harbor, headlamp, openbao, velero-ui, and APISIX proxies). Its client Secrets feed
  # 12-gitea's OAuth source and the ArgoCD/Grafana/Harbor/OpenBao SSO; a partial run or
  # client-secret read failure surfaced days later as SSO 401s and empty secrets (#478).
  # Cost: an 11-3 failure now stops Phase 2 before Gitea and ArgoCD; 11-3 is idempotent,
  # so re-run Phase 2. Escape hatch: remove this entry from CRITICAL_SCRIPTS.
  "11-3-keycloak-clients.sh"
  "11-4-keycloak-apiserver.sh"
  # 12 stands up the Gitea that 14 pushes to, and 14 hands ten platform apps to ArgoCD:
  # cert-manager, prometheus-stack, loki, tempo, alloy, gitea, harbor, openbao, kyverno,
  # headlamp. Both were non-critical, so when Gitea was still ImagePullBackOff the push
  # failed, 14 warned, and Phase 2 printed "Complete" over a cluster with zero ArgoCD
  # applications — grafana, the dashboard, the portal and velero-ui all 503 with nothing
  # behind them. A step whose failure silently removes most of the platform is not
  # non-critical.
  "12-gitea.sh"
  # 13 installs Argo CD and creates the AppProjects `platform` and `tenants`. 14 creates
  # Applications that name project `platform`, so continuing after a 13 failure (a clean
  # install lost the AppProject CRD race, 2026-12-22) left the root Application idp-apps
  # rejected and no other Application created (D-ARGO-CRD-ESTABLISHED). Cost: a 13 failure now stops Phase 2; 13 is
  # re-runnable, so re-run Phase 2. Escape hatch: remove this entry from CRITICAL_SCRIPTS.
  "13-argocd.sh"
  # 13-2 builds narwhal-portal-secrets and the Valkey auth Secret that the TLS-only
  # Valkey and portal 1.1.0 both require. As a warning-only step, a failure let 14 hand
  # the TLS Valkey to ArgoCD while the portal Secret was stale or absent (portal outage).
  # Exit code 3 is the one tolerated result: Secrets applied, only ARGOCD_TOKEN missing.
  "13-2-narwhal-portal-bindings.sh"
  "14-gitops-bootstrap.sh"
)
PORTAL_BINDINGS_DEGRADED_RC=3
DEGRADED_REASONS=()

# Run all scripts in order (07→08-1~08-6→09→10→11-keycloak,11-1,11-2,11-3,11-4→12→13→14)
# Critical scripts will abort Phase 2 on failure; non-critical will warn and continue
for script in "07-cnpg.sh" "08-1-networking.sh" "08-2-monitoring.sh" "08-3-security.sh" "08-4-storage.sh" "08-5-registry.sh" "08-6-tls-routes.sh" "09-istio-ambient.sh" "10-dnsmasq.sh" "11-keycloak.sh" "11-1-keycloak-admin.sh" "11-2-keycloak-config.sh" "11-3-keycloak-clients.sh" "11-4-keycloak-apiserver.sh" "12-gitea.sh" "13-argocd.sh" "13-2-narwhal-portal-bindings.sh" "14-gitops-bootstrap.sh" "15-narwhal-portal.sh"; do
  echo "============================================"
  # Determine if this script is critical
  is_critical=false
  for crit in "${CRITICAL_SCRIPTS[@]}"; do
    if [[ "${script}" == "${crit}" ]]; then
      is_critical=true
      break
    fi
  done

  if [[ "${is_critical}" == "true" ]]; then
    echo ">>> Running ${script} (critical)..."
    echo "============================================"
    rc=0
    bash "${SCRIPT_DIR}/${script}" || rc=$?
    if [[ "${script}" == "13-2-narwhal-portal-bindings.sh" && "${rc}" -eq "${PORTAL_BINDINGS_DEGRADED_RC}" ]]; then
      echo "WARN: ${script} finished without ARGOCD_TOKEN (Secrets applied); continuing — re-run it to mint the token."
      DEGRADED_REASONS+=("13-2-narwhal-portal-bindings.sh: ARGOCD_TOKEN missing (re-run 13-2 to mint the token)")
      rc=0
    fi
    if [[ "${rc}" -ne 0 ]]; then
      echo "ERROR: Critical script ${script} failed. Phase 2 cannot continue safely."
      echo "Fix the error above and re-run: vagrant provision master-1 --provision-with phase2-platform"
      exit 1
    fi
  else
    echo ">>> Running ${script}..."
    echo "============================================"
    rc=0
    bash "${SCRIPT_DIR}/${script}" || rc=$?
    if [[ "${rc}" -ne 0 ]]; then
      echo "WARN: ${script} had issues (rc=${rc}), continuing..." >&2
      if [[ "${script}" == "08-6-tls-routes.sh" ]]; then
        DEGRADED_REASONS+=("08-6-tls-routes.sh failed (rc=${rc}): Harbor containerd CA trust or APISIX TLS routes incomplete (re-run /home/vagrant/scripts/cluster/08-6-tls-routes.sh)")
      fi
    fi
  fi
done

# Verify Harbor containerd CA trust on this node (KISA-IMG-01, D-HARBOR-NODE-CA).
# Vagrant copies 06-phase2-start.sh to /tmp/vagrant-shell, so resolve the guest path first
# and record missing helper loudly in DEGRADED_REASONS instead of silently skipping.
HARBOR_CA_LIB="${HARBOR_CA_LIB:-/home/vagrant/scripts/common/lib-harbor-ca.sh}"
if [[ ! -r "${HARBOR_CA_LIB}" ]]; then
  _harbor_rel="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd || true)/common/lib-harbor-ca.sh"
  if [[ -r "${_harbor_rel}" ]]; then
    HARBOR_CA_LIB="${_harbor_rel}"
  fi
fi
if [[ -r "${HARBOR_CA_LIB}" ]]; then
  # shellcheck source=scripts/common/lib-harbor-ca.sh
  source "${HARBOR_CA_LIB}"
  if ! harbor_ca_check_local "${DOMAIN}"; then
    DEGRADED_REASONS+=("Harbor containerd CA trust: ${HARBOR_CA_LOCAL_MSG} (re-run /home/vagrant/scripts/cluster/08-6-tls-routes.sh)")
  fi
else
  echo "WARN: Harbor containerd CA verification skipped: helper not readable at ${HARBOR_CA_LIB}" >&2
  DEGRADED_REASONS+=("Harbor containerd CA trust: verification helper not readable at ${HARBOR_CA_LIB} (node trust state unverified)")
fi

# Check OpenBao encrypted snapshot backup activation (#757, D-OPENBAO-BACKUP-ACTIVATION):
# surface a missing/mismatched recipient ConfigMap, absent CronJob after wait, lookup
# failure, or missing helper as degraded without failing Phase 2.
# D-OPENBAO-BACKUP-PHASE2-LIB: Vagrant copies 06-phase2-start.sh to /tmp/vagrant-shell, so
# BASH_SOURCE[0]-relative lookup resolves to /common/... and fails. Default to the absolute
# guest path (matching line 5's lib-topology.sh), falling back to a sibling scripts/common
# only when invoked directly from a non-/home/vagrant tree. Missing lib is recorded loudly
# in DEGRADED_REASONS instead of silently skipping.
OPENBAO_BK_LIB="${OPENBAO_BK_LIB:-/home/vagrant/scripts/common/lib-openbao-backup.sh}"
if [[ ! -r "${OPENBAO_BK_LIB}" ]]; then
  _openbao_rel="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd || true)/common/lib-openbao-backup.sh"
  if [[ -r "${_openbao_rel}" ]]; then
    OPENBAO_BK_LIB="${_openbao_rel}"
  fi
fi
if [[ -r "${OPENBAO_BK_LIB}" ]]; then
  # shellcheck source=scripts/common/lib-openbao-backup.sh
  source "${OPENBAO_BK_LIB}"
  # D-OPENBAO-BACKUP-WAIT: openbao-backup is an ArgoCD wave-5 Application; poll a bounded
  # window for CronJob storage/openbao-snapshot regardless of whether the Application object
  # has appeared yet. Absent-after-wait and lookup failures (rc=2) are recorded in
  # DEGRADED_REASONS (never a silent pass). Cost: up to 120s extra when ArgoCD wave-5 sync
  # lags; escape hatch: override OPENBAO_BACKUP_WAIT_ATTEMPTS / OPENBAO_BACKUP_WAIT_INTERVAL.
  ob_wait_attempts="${OPENBAO_BACKUP_WAIT_ATTEMPTS:-12}"
  ob_wait_interval="${OPENBAO_BACKUP_WAIT_INTERVAL:-10}"
  if ! kubectl get cronjob openbao-snapshot -n storage >/dev/null 2>&1; then
    ob_i=1
    while [[ "${ob_i}" -le "${ob_wait_attempts}" ]]; do
      echo "  Waiting for CronJob storage/openbao-snapshot (ArgoCD wave-5 openbao-backup sync)... (${ob_i}/${ob_wait_attempts})"
      sleep "${ob_wait_interval}"
      if kubectl get cronjob openbao-snapshot -n storage >/dev/null 2>&1; then
        break
      fi
      ob_i=$((ob_i + 1))
    done
  fi
  ob_rc=0
  openbao_backup_check_activation || ob_rc=$?
  case "${OPENBAO_BACKUP_STATE}" in
    ok|suspended)
      echo "  OpenBao snapshot backup check: ${OPENBAO_BACKUP_MSG}"
      ;;
    degraded)
      DEGRADED_REASONS+=("openbao-snapshot backup: ${OPENBAO_BACKUP_MSG} (apply public cert: kubectl create configmap openbao-backup-recipient -n storage --from-file=recipient.pem=<cert-path> --dry-run=client -o yaml | kubectl apply -f - ; runbook: docs/runbooks/openbao-snapshot-backup.md)")
      ;;
    absent)
      DEGRADED_REASONS+=("openbao-snapshot backup: ${OPENBAO_BACKUP_MSG} after waiting for ArgoCD openbao-backup sync (check: kubectl get application openbao-backup -n devtools ; runbook: docs/runbooks/openbao-snapshot-backup.md)")
      ;;
    *)
      DEGRADED_REASONS+=("openbao-snapshot backup: activation check inconclusive (rc=${ob_rc}): ${OPENBAO_BACKUP_MSG}")
      ;;
  esac
  # The etcd snapshot (#1178) uses the same recipient. Same bounded wait, degraded only, never fatal.
  ob_i=1
  while [[ "${ob_i}" -le "${ob_wait_attempts}" ]] && ! kubectl get cronjob etcd-snapshot -n storage >/dev/null 2>&1; do
    echo "  Waiting for CronJob storage/etcd-snapshot (ArgoCD wave-5 etcd-backup sync)... (${ob_i}/${ob_wait_attempts})"
    sleep "${ob_wait_interval}"
    ob_i=$((ob_i + 1))
  done
  ob_rc=0
  openbao_backup_check_activation etcd-snapshot || ob_rc=$?
  case "${OPENBAO_BACKUP_STATE}" in
    ok|suspended|pending)
      echo "  etcd snapshot backup check: ${OPENBAO_BACKUP_MSG}"
      ;;
    *)
      DEGRADED_REASONS+=("etcd-snapshot backup: ${OPENBAO_BACKUP_MSG} (rc=${ob_rc}; runbook: docs/runbooks/etcd-snapshot-backup.md)")
      ;;
  esac
else
  echo "WARN: openbao-snapshot backup activation check skipped: helper not readable at ${OPENBAO_BK_LIB}" >&2
  DEGRADED_REASONS+=("openbao-snapshot backup: activation helper not readable at ${OPENBAO_BK_LIB} (backup state unverified)")
fi

# Gitea backup (#1207): runs after 14-gitops-bootstrap.sh creates namespace devtools and
# namespace-quotas (devtools-object-counts). Syncs the shared public recipient certificate from
# storage/openbao-backup-recipient -> devtools/openbao-backup-recipient, then checks activation.
if [[ -r "${OPENBAO_BK_LIB}" ]]; then
  gb_sync_rc=0
  openbao_backup_sync_recipient devtools || gb_sync_rc=$?
  case "${gb_sync_rc}" in
    0)
      echo "  gitea-backup recipient sync: ${OPENBAO_RECIPIENT_SYNC_MSG}"
      ;;
    3)
      echo "  gitea-backup recipient sync skipped: ${OPENBAO_RECIPIENT_SYNC_MSG}"
      ;;
    *)
      DEGRADED_REASONS+=("gitea-backup recipient sync: ${OPENBAO_RECIPIENT_SYNC_MSG} (rc=${gb_sync_rc}; runbook: docs/runbooks/gitea-backup.md)")
      ;;
  esac
  if [[ "${gb_sync_rc}" -eq 0 || "${gb_sync_rc}" -eq 3 ]]; then
    ob_i=1
    while [[ "${ob_i}" -le "${ob_wait_attempts}" ]] && ! kubectl get cronjob gitea-backup -n devtools >/dev/null 2>&1; do
      echo "  Waiting for CronJob devtools/gitea-backup (ArgoCD wave-5 gitea-backup sync)... (${ob_i}/${ob_wait_attempts})"
      sleep "${ob_wait_interval}"
      ob_i=$((ob_i + 1))
    done
    ob_rc=0
    openbao_backup_check_activation gitea-backup devtools || ob_rc=$?
    case "${OPENBAO_BACKUP_STATE}" in
      ok|suspended|pending)
        echo "  gitea-backup check: ${OPENBAO_BACKUP_MSG}"
        ;;
      *)
        DEGRADED_REASONS+=("gitea-backup: ${OPENBAO_BACKUP_MSG} (rc=${ob_rc}; runbook: docs/runbooks/gitea-backup.md)")
        ;;
    esac
  fi
fi

if [[ "${#DEGRADED_REASONS[@]}" -gt 0 ]]; then
  printf '%s\n' "${DEGRADED_REASONS[@]}" > "${PHASE2_DEGRADED}"
  echo ""
  echo "============================================"
  echo "WARN: Phase 2 DEGRADED CONDITIONS (${#DEGRADED_REASONS[@]})"
  echo "============================================"
  for reason in "${DEGRADED_REASONS[@]}"; do
    echo "  WARN [DEGRADED]: ${reason}"
  done
fi

echo ""
echo "============================================"
echo "Phase 2: Platform Apps Installation Complete"
echo "============================================"

date -u '+%Y-%m-%dT%H:%M:%SZ' > "${PHASE2_MARKER}"
