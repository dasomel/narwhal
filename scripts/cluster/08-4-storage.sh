#!/bin/bash
set -euo pipefail

# Charts come from the airgap bundle, never a public repository.
# shellcheck source=/dev/null
source /home/vagrant/scripts/common/lib-charts.sh
# shellcheck source=scripts/common/lib.sh
source /home/vagrant/scripts/common/lib.sh

echo "=== Installing Storage Apps (SeaweedFS, OpenBao, Velero) ==="

export KUBECONFIG=/home/vagrant/.kube/config-local

#=========================================
# SeaweedFS (S3-compatible Object Storage)
#=========================================
echo "=== Installing SeaweedFS ==="

# D-s3ops-4 (#414): read-only pre-flight, before the node label, identities and helm. Aborts when
# an anonymous seaweedfs-s3 would be switched to auth while Loki/Tempo hold no credentials yet.
guard_s3_auth_cutover || exit 1

# D-sw-pin: the volume server stores data on node-local hostPath /ssd/object_store, so it must
# always land on the same node. Label one worker once; an existing label is never moved (the
# data lives where the label is). Clean installs (Vagrant + Kakao) get the first worker by
# name; on a cluster that already holds data, label that node by hand BEFORE running this.
LABELED_NODES="$(kubectl get nodes -l narwhal.io/seaweedfs-volume=true -o name)"
if [ "$(printf '%s' "${LABELED_NODES}" | grep -c .)" -gt 1 ]; then
  echo "ERROR: more than one node carries narwhal.io/seaweedfs-volume=true: ${LABELED_NODES}" >&2
  exit 1
fi
if [ -z "${LABELED_NODES}" ]; then
  SW_NODE="$(kubectl get nodes -l '!node-role.kubernetes.io/control-plane' -o name | sort | head -n1)"
  [ -n "${SW_NODE}" ] || SW_NODE="$(kubectl get nodes -o name | sort | head -n1)"
  echo "Labeling ${SW_NODE} narwhal.io/seaweedfs-volume=true (SeaweedFS volume data is node-local)"
  kubectl label "${SW_NODE}" narwhal.io/seaweedfs-volume=true --overwrite
fi

# D-s3auth: per-client random S3 keys. The server config Secret (storage/seaweedfs-s3-config)
# must exist before the S3 Deployment mounts it. Fails closed (never regenerates over data).
ensure_s3_identities || { echo "ERROR: cannot ensure the SeaweedFS S3 identities" >&2; exit 1; }

# D-pvb-exclude (#431): the seaweedfs-master 'data-storage' volume is excluded from Velero fs-backup (root_squash
# makes the PodVolumeBackup Cancel and hang the Backup); it is NOT protected by Velero.
cat > /tmp/seaweedfs-values.yaml <<'EOF'
master:
  podSecurityContext:
    enabled: true
    runAsNonRoot: true
    runAsUser: 10100
    runAsGroup: 10100
    fsGroup: 10100
    fsGroupChangePolicy: OnRootMismatch
  resources:
    requests:
      cpu: 25m
      memory: 64Mi
    limits:
      memory: 256Mi
  extraVolumes: |
    - name: tmp
      emptyDir: {}
  extraVolumeMounts: |
    - name: tmp
      mountPath: /tmp
  containerSecurityContext:
    enabled: true
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
        - ALL
    seccompProfile:
      type: RuntimeDefault
volume:
  podSecurityContext:
    enabled: true
    runAsNonRoot: true
    runAsUser: 10100
    runAsGroup: 10100
  resources:
    requests:
      cpu: 25m
      memory: 64Mi
    limits:
      memory: 512Mi
  extraVolumes: |
    - name: tmp
      emptyDir: {}
  extraVolumeMounts: |
    - name: tmp
      mountPath: /tmp
  containerSecurityContext:
    enabled: true
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
        - ALL
    seccompProfile:
      type: RuntimeDefault
filer:
  podSecurityContext:
    enabled: true
    runAsNonRoot: true
    runAsUser: 10100
    runAsGroup: 10100
    fsGroup: 10100
    fsGroupChangePolicy: OnRootMismatch
  resources:
    requests:
      cpu: 50m
      memory: 192Mi
    limits:
      memory: 1Gi
  extraVolumes: |
    - name: tmp
      emptyDir: {}
  extraVolumeMounts: |
    - name: tmp
      mountPath: /tmp
  containerSecurityContext:
    enabled: true
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
        - ALL
    seccompProfile:
      type: RuntimeDefault
s3:
  # D-SWFS-LANCE-OFF (#1043): mirrors gitops/charts/narwhal-apps/templates/seaweedfs.yaml (no Lance
  # listener on the S3 gateway; chart 4.56+ would start -port.lance=9101 and publish swfs-lance).
  lancePort: 0
  podSecurityContext:
    enabled: true
    runAsNonRoot: true
    runAsUser: 10100
    runAsGroup: 10100
    fsGroup: 10100
    fsGroupChangePolicy: OnRootMismatch
  # D-SEAWEEDFS-S3-OOM (2026-12-01): mirrors gitops/charts/narwhal-apps/templates/seaweedfs.yaml.
  # 2026-11-29 cgroup OOMKilled (anon-rss 507Mi vs 512Mi limit) during velero-daily-full harbor-registry
  # PVB (12.26GB, 35-93 MB/s; 7d p95 81Mi, max 458Mi, 12-01 439Mi) with unlimited upload buffers and no
  # GOMEMLIMIT. Cost: +512Mi limit ceiling (storage quota 31Gi->32Gi), bounded upload concurrency.
  # Escape hatch: revert limits.memory to 512Mi and remove extraArgs/extraEnvironmentVars.
  extraArgs:
    - "-concurrentUploadLimitMB=128"
  extraEnvironmentVars:
    GOMEMLIMIT: "896MiB"
  resources:
    requests:
      cpu: 25m
      memory: 96Mi
    limits:
      memory: 1Gi
  extraVolumes: |
    - name: tmp
      emptyDir: {}
  extraVolumeMounts: |
    - name: tmp
      mountPath: /tmp
  containerSecurityContext:
    enabled: true
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
        - ALL
    seccompProfile:
      type: RuntimeDefault
EOF

SEAWEEDFS_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install seaweedfs "$(chart seaweedfs)" \
    --force-conflicts \
    --namespace storage \
    --create-namespace \
    --version 4.58.0 \
    -f /tmp/seaweedfs-values.yaml \
    --set global.storageClass=nfs-csi \
    --set master.enabled=true \
    --set master.replicas=1 \
    --set master.data.type=persistentVolumeClaim \
    --set master.data.size=1Gi \
    --set master.data.storageClass=nfs-csi \
    --set master.podSecurityContext.enabled=true \
    --set master.podSecurityContext.runAsNonRoot=true \
    --set master.podSecurityContext.runAsUser=10100 \
    --set master.podSecurityContext.runAsGroup=10100 \
    --set master.podSecurityContext.fsGroup=10100 \
    --set master.podSecurityContext.fsGroupChangePolicy=OnRootMismatch \
    --set master.podSecurityContext.fsGroupChangePolicy=OnRootMismatch \
    --set master.logs.type=emptyDir \
    --set-string 'master.podAnnotations.backup\.velero\.io/backup-volumes-excludes=data-storage' \
    --set volume.enabled=true \
    --set volume.replicas=1 \
    --set volume.podSecurityContext.enabled=true \
    --set volume.podSecurityContext.runAsNonRoot=true \
    --set volume.podSecurityContext.runAsUser=10100 \
    --set volume.podSecurityContext.runAsGroup=10100 \
    --set-string 'volume.nodeSelector=narwhal.io/seaweedfs-volume: "true"' \
    --set volume.data.type=persistentVolumeClaim \
    --set volume.data.size=50Gi \
    --set volume.data.storageClass=nfs-csi \
    --set filer.enabled=true \
    --set filer.replicas=1 \
    --set filer.data.type=persistentVolumeClaim \
    --set filer.data.size=5Gi \
    --set filer.data.storageClass=nfs-csi \
    --set filer.podSecurityContext.enabled=true \
    --set filer.podSecurityContext.runAsNonRoot=true \
    --set filer.podSecurityContext.runAsUser=10100 \
    --set filer.podSecurityContext.runAsGroup=10100 \
    --set filer.podSecurityContext.fsGroup=10100 \
    --set filer.podSecurityContext.fsGroupChangePolicy=OnRootMismatch \
    --set filer.podSecurityContext.fsGroupChangePolicy=OnRootMismatch \
    --set filer.logs.type=emptyDir \
    --set filer.s3.enabled=false \
    --set s3.enabled=true \
    --set s3.enableAuth=true \
    --set s3.existingConfigSecret=seaweedfs-s3-config \
    --set s3.podSecurityContext.enabled=true \
    --set s3.podSecurityContext.runAsNonRoot=true \
    --set s3.podSecurityContext.runAsUser=10100 \
    --set s3.podSecurityContext.runAsGroup=10100 \
    --set s3.podSecurityContext.fsGroup=10100 \
    --set s3.podSecurityContext.fsGroupChangePolicy=OnRootMismatch \
    --set s3.podSecurityContext.fsGroupChangePolicy=OnRootMismatch \
    --set s3.logs.type=emptyDir; then
    SEAWEEDFS_OK=true; break
  fi
  echo "SeaweedFS install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
rm -f /tmp/seaweedfs-values.yaml
if [ "${SEAWEEDFS_OK}" != true ]; then
  echo "ERROR: SeaweedFS install failed after 5 attempts." >&2
  exit 1
fi

# D-s3auth: the S3 server reads its identities file once at start (no hot reload). The restart
# is decided by comparing the config with what the running pods loaded (annotation checksum), not
# by whether this run wrote a Secret, so a repaired or 07-written config still rolls the server.
# The embedded filer S3 is disabled above: the seaweedfs-filer Service would otherwise expose a
# second, unauthenticated :8333.
s3_sync_server_config || { echo "ERROR: cannot sync the S3 server identities" >&2; exit 1; }
kubectl rollout status deployment/seaweedfs-s3 -n storage --timeout=180s

# Create S3 buckets for platform apps
# All apps using SeaweedFS S3: Tempo, Velero, Loki, CNPG backup
#
# D-bucket-race: `kubectl wait --for=condition=Ready` only confirms the filer
# container passed its own readiness probe, not that the embedded S3 API is
# actually accepting requests yet. Observed live (2026-07-05): the single
# fire-and-forget `weed shell` bucket-create below silently no-op'd for
# tempo/velero/loki (only cnpg-backup happened to land, apparently created
# later by CNPG's own first write) while the verify loop printed WARNs and
# the script still exited 0 — Tempo then crashlooped on "bucket does not
# exist", Loki logged continuous NoSuchBucket errors on every index/ruler
# sync, and Velero's backup-location went Unavailable. Retry each bucket's
# create+verify individually and fail loudly (not `|| true`) if one never
# lands, since a silently-missing bucket breaks three other components
# worse than a stopped install here would.
echo "Creating SeaweedFS S3 buckets..."
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=seaweedfs,app.kubernetes.io/component=filer -n storage --timeout=120s || true
for bucket in tempo velero loki cnpg-backup; do
  bucket_ready="false"
  for attempt in 1 2 3 4 5; do
    kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.create -name ${bucket}' | weed shell" >/dev/null 2>&1 || true
    BUCKET_LIST=$(kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.list' | weed shell" 2>/dev/null || true)
    if echo "${BUCKET_LIST}" | grep -q "${bucket}"; then
      echo "  + ${bucket} (attempt ${attempt}/5)"
      bucket_ready="true"
      break
    fi
    echo "  bucket '${bucket}' not confirmed yet, attempt ${attempt}/5, waiting 10s..."
    sleep 10
  done
  if [[ "${bucket_ready}" != "true" ]]; then
    echo "ERROR: bucket '${bucket}' could not be confirmed after 5 attempts" >&2
    exit 1
  fi
done
echo "S3 buckets ready"

echo "SeaweedFS installed"

#=========================================
# OpenBao (Secret Management)
#=========================================
echo "=== Installing OpenBao ==="

# OpenBao runs a TLS listener (raft storage). The server cert MUST exist before the
# pod starts, otherwise it crash-loops on missing tls_cert_file. Issue it from the
# cluster CA (narwhal-ca-issuer, created in 08-1-networking) and wait for the secret.
kubectl create namespace storage --dry-run=client -o yaml | kubectl apply -f -
cat <<'EOF' | kubectl apply -f -
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: openbao-tls
  namespace: storage
spec:
  secretName: openbao-tls
  # D-BAO-VALIDITY: platform convention (1y, renew 30d early); changing duration reissues once.
  # Cost: annual rotation; escape hatch: restore the previous explicit duration.
  duration: 8760h
  renewBefore: 720h
  issuerRef:
    name: narwhal-ca-issuer
    kind: ClusterIssuer
  dnsNames:
    - openbao.storage.svc.cluster.local
    - openbao.storage.svc
    - openbao
    - openbao-0.openbao-internal
    - localhost
  ipAddresses:
    - 127.0.0.1
EOF
echo "Waiting for openbao-tls certificate..."
kubectl wait --for=condition=Ready certificate/openbao-tls -n storage --timeout=120s 2>/dev/null || true

# Helm values mirror gitops/charts/narwhal-apps/templates/openbao.yaml so a clean install matches what ArgoCD
# manages afterward (no config drift / reseal on the first GitOps sync):
#  - global.tlsDisable=false  -> BAO_ADDR/BAO_API_ADDR + readiness probe use https
#                                (else pod NotReady -> Service loses endpoints)
#  - standalone.config        -> raft storage + TLS listener (the chart default is
#                                file storage + tls_disable, which does NOT match)
#  - extraLabels dataplane-mode=none -> opt out of the ambient mesh (storage ns is
#                                ambient; ztunnel otherwise resets plain-TLS clients)
#  - BAO_UI=true              -> server serves /ui/
#  - volumes/volumeMounts     -> mount the openbao-tls cert at /openbao/tls
cat > /tmp/openbao-values.yaml <<'EOF'
global:
  tlsDisable: false
server:
  image:
    tag: "2.7.3"
  extraLabels:
    istio.io/dataplane-mode: none
  extraEnvironmentVars:
    BAO_UI: "true"
  standalone:
    enabled: true
    config: |
      ui = true
      disable_mlock = true

      listener "tcp" {
        address = "[::]:8200"
        cluster_address = "[::]:8201"
        tls_cert_file = "/openbao/tls/tls.crt"
        tls_key_file = "/openbao/tls/tls.key"
      }

      storage "raft" {
        path = "/openbao/data"
      }
  ha:
    enabled: false
    replicas: 1
    raft:
      enabled: true
  # D-pvb-exclude (#431): exclude the volume from Velero fs-backup. NFS root_squash maps kopia (uid 0) to
  # nobody, which cannot read owner-only files, so the PodVolumeBackup is Canceled and leaves the whole Backup
  # InProgress, queueing every later schedule. This volume (mirrors gitops/charts/narwhal-apps/templates/openbao.yaml) is NOT protected by Velero; see CHANGELOG.
  annotations:
    backup.velero.io/backup-volumes-excludes: data
  dataStorage:
    enabled: true
    storageClass: nfs-csi
    size: 10Gi
  auditStorage:
    enabled: true
    storageClass: nfs-csi
    size: 5Gi
  volumes:
    - name: userconfig-openbao-tls
      secret:
        secretName: openbao-tls
    - name: tmp
      emptyDir: {}
  volumeMounts:
    - name: userconfig-openbao-tls
      mountPath: /openbao/tls
      readOnly: true
    - name: tmp
      mountPath: /tmp
  resources:
    requests:
      cpu: 50m
      memory: 128Mi
    limits:
      cpu: 500m
      memory: 512Mi
  statefulSet:
    securityContext:
      container:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
        seccompProfile:
          type: RuntimeDefault
  updateStrategyType: OnDelete
  # D-BAO-HUP: same-container hash watcher; no shared PID namespace or extra image.
  # Cost: one hash/30s; escape hatch: remove extraArgs and HUP the server manually.
  # Fold to one line: chart 0.30.8 interpolates extraArgs without indenting newlines.
  # Wait only for the original entrypoint: watcher failure must not stop the server.
  extraArgs: >-
    & bao_server_pid=$!; (
    last_hash=$(sha256sum /openbao/tls/tls.crt) || exit 1;
    last_hash=${last_hash%% *};
    while sleep 30; do
    current_hash=$(sha256sum /openbao/tls/tls.crt) || {
    echo "ERROR: cannot hash OpenBao TLS certificate" >&2;
    continue;
    };
    current_hash=${current_hash%% *};
    [ "$current_hash" != "$last_hash" ] || continue;
    found=false;
    for proc in /proc/[0-9]*; do
    [ "${proc##*/}" != 1 ] || continue;
    [ "$(cat "$proc/comm" 2>/dev/null)" = bao ] || continue;
    [ "$(tr '\000' '\n' < "$proc/cmdline" 2>/dev/null | sed -n '2p')" = server ] || continue;
    if kill -HUP "${proc##*/}"; then
    found=true;
    last_hash=$current_hash;
    echo "OpenBao TLS certificate changed: sent SIGHUP to ${proc##*/}";
    fi;
    break;
    done;
    [ "$found" = true ] || echo "ERROR: OpenBao server PID missing or SIGHUP denied; retrying next tick" >&2;
    done
    ) & wait "$bao_server_pid"
injector:
  # In-place rollout: the chart's per-node anti-affinity deadlocks a surge on one node
  # (same setting as gitops/charts/narwhal-apps/templates/openbao.yaml).
  strategy: |
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 0
      maxUnavailable: 1
  # D-PSB-UID: same uid/gid as gitops/charts/narwhal-apps/templates/openbao.yaml (CIS 5.7.3 KSV020/KSV021)
  uid: 10100
  gid: 10100
  resources:
    requests:
      cpu: 25m
      memory: 64Mi
    limits:
      cpu: 200m
      memory: 128Mi
  securityContext:
    container:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
          - ALL
ui:
  enabled: true
EOF

OPENBAO_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install openbao "$(chart openbao)" \
    --force-conflicts \
    --namespace storage \
    --create-namespace \
    --version 0.30.8 \
    -f /tmp/openbao-values.yaml; then
    OPENBAO_OK=true; break
  fi
  echo "OpenBao install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${OPENBAO_OK}" != true ]; then
  echo "ERROR: OpenBao install failed after 5 attempts." >&2
  exit 1
fi

# Auto init + unseal OpenBao. The listener is HTTPS with the self-signed cluster CA,
# so every bao CLI call needs -tls-skip-verify (BAO_ADDR is https via tlsDisable=false).
#
# Wait for openbao-0 to be Running (not necessarily Ready — a fresh sealed/uninitialised
# pod fails its readiness probe so it never becomes Ready, which is expected here).
echo "Waiting for OpenBao pod to be Running..."
for i in $(seq 1 36); do
  POD_PHASE=$(kubectl get pod openbao-0 -n storage \
    -o jsonpath='{.status.phase}' 2>/dev/null || true)
  if [ "${POD_PHASE}" = "Running" ]; then
    break
  fi
  echo "  [${i}/36] phase=${POD_PHASE}, retrying in 5s..."
  sleep 5
done

# Query bao status in a pipefail-safe subshell: `bao status` exits 2 when sealed
# (non-zero), which under set -o pipefail would make the whole pipeline fail and
# cause `|| echo ""` to swallow the output — leaving OPENBAO_INITIALIZED="" and
# silently falling into the "could not determine" else branch.  Run the JSON query
# in a subshell that suppresses pipefail so the python3 parser always gets the JSON.
BAO_STATUS_JSON=$(set +o pipefail; \
  kubectl exec openbao-0 -n storage -- \
    bao status -tls-skip-verify -format=json 2>/dev/null || true)
OPENBAO_INITIALIZED=$(printf '%s' "${BAO_STATUS_JSON}" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print("True" if d.get("initialized") else "False")' \
  2>/dev/null || echo "")

if [ "${OPENBAO_INITIALIZED}" = "True" ]; then
  echo "OpenBao already initialized, checking seal status..."
  OPENBAO_SEALED=$(printf '%s' "${BAO_STATUS_JSON}" \
    | python3 -c 'import sys,json; print("true" if json.load(sys.stdin).get("sealed") else "false")' \
    2>/dev/null || echo "true")
  if [ "${OPENBAO_SEALED}" = "true" ]; then
    echo "OpenBao is sealed — retrieving unseal key from openbao-init secret..."
    # One read, its error kept: an API error must not look like "no key" (and then fail the run below),
    # and NotFound must be told apart from a Secret that exists without the key. stderr goes to its own
    # file so a kubectl warning on a successful read cannot corrupt the value being decoded.
    UNSEAL_KEY=""
    key_err_file=$(mktemp)
    if key_read=$(kubectl get secret openbao-init -n storage -o jsonpath='{.data.unseal_keys_b64}' 2>"${key_err_file}"); then
      key_state="present"
      UNSEAL_KEY=$(printf '%s' "${key_read}" | base64 -d 2>/dev/null || echo "")
      rm -f "${key_err_file}"
    else
      key_err=$(cat "${key_err_file}"); rm -f "${key_err_file}"
      case "${key_err}" in
        *NotFound*) key_state="absent" ;;
        *) echo "ERROR: cannot read Secret storage/openbao-init: ${key_err}" >&2; exit 1 ;;
      esac
    fi
    if [ -n "${UNSEAL_KEY}" ]; then
      echo "Unsealing OpenBao..."
      kubectl exec openbao-0 -n storage -- \
        bao operator unseal -tls-skip-verify "${UNSEAL_KEY}" || true
    else
      # D-OPENBAO-ORPHAN-STORAGE (2026-11-26, live): this used to WARN and go on, and Phase 2 died much
      # later in 13-2 on `secrets "openbao-init" not found`, which names the symptom, not the cause. An
      # initialized, sealed OpenBao without its key cannot be unsealed by anything this script can do;
      # the usual cause is a data PV left over from a previous cluster (the key was in that cluster's etcd).
      # key_state comes from the single read above (API errors already exited there).
      if [ "${key_state}" = "absent" ]; then
        echo "ERROR: OpenBao is initialized and sealed, and Secret storage/openbao-init does not exist." >&2
      else
        echo "ERROR: OpenBao is initialized and sealed, and storage/openbao-init has no unseal_keys_b64." >&2
      fi
      echo "       Its unseal key is not in this cluster, so it cannot be unsealed. The usual cause is the" >&2
      echo "       storage/data-openbao-0 PV holding a previous cluster's OpenBao (NFS export reused, see" >&2
      echo "       docs/vagrant/operations.md section 15). With the old key: unseal it by hand and recreate" >&2
      echo "       openbao-init. Without it the old data is unrecoverable: move the PV directory aside on the" >&2
      echo "       NFS server, recreate an empty one, delete pod openbao-0 and re-run Phase 2." >&2
      exit 1
    fi
  else
    echo "OpenBao already unsealed — nothing to do"
  fi
elif [ "${OPENBAO_INITIALIZED}" = "False" ]; then
  echo "Initializing OpenBao (key-shares=1 key-threshold=1)..."
  INIT_JSON=$(kubectl exec openbao-0 -n storage -- \
    bao operator init -tls-skip-verify \
    -key-shares=1 -key-threshold=1 -format=json 2>/dev/null || echo "")
  if [ -n "${INIT_JSON}" ]; then
    UNSEAL_KEY=$(printf '%s' "${INIT_JSON}" \
      | python3 -c 'import sys,json; print(json.load(sys.stdin)["unseal_keys_b64"][0])')
    ROOT_TOKEN=$(printf '%s' "${INIT_JSON}" \
      | python3 -c 'import sys,json; print(json.load(sys.stdin)["root_token"])')
    echo "Unsealing OpenBao..."
    kubectl exec openbao-0 -n storage -- \
      bao operator unseal -tls-skip-verify "${UNSEAL_KEY}" || true
    echo "Saving credentials to openbao-init secret (consumed by auto-unseal CronJob)..."
    # KISA-SEC-01: write keys via 077-umask files (never --from-literal in argv) and use
    # kubectl create/replace (never kubectl apply) so no duplicate copy is stored in
    # metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"].
    OPENBAO_INIT_DIR=$(umask 077 && mktemp -d)
    trap 'rm -rf "${OPENBAO_INIT_DIR:-}"' EXIT
    ( umask 077
      printf '%s' "${UNSEAL_KEY}" > "${OPENBAO_INIT_DIR}/unseal_keys_b64"
      printf '%s' "${ROOT_TOKEN}" > "${OPENBAO_INIT_DIR}/root_token" )
    if kubectl get secret openbao-init -n storage >/dev/null 2>&1; then
      kubectl create secret generic openbao-init -n storage \
        --from-file=unseal_keys_b64="${OPENBAO_INIT_DIR}/unseal_keys_b64" \
        --from-file=root_token="${OPENBAO_INIT_DIR}/root_token" \
        --dry-run=client -o yaml | kubectl replace -f -
    else
      kubectl create secret generic openbao-init -n storage \
        --from-file=unseal_keys_b64="${OPENBAO_INIT_DIR}/unseal_keys_b64" \
        --from-file=root_token="${OPENBAO_INIT_DIR}/root_token"
    fi
    rm -rf "${OPENBAO_INIT_DIR}"
    trap - EXIT
    echo "OpenBao initialized and unsealed"
  else
    echo "WARN: OpenBao init failed — manual init required"
  fi
else
  echo "WARN: Could not determine OpenBao state (got: '${OPENBAO_INITIALIZED}') — skipping init"
fi

# KISA-SEC-01: idempotent, non-destructive metadata hardening on both fresh installs and
# re-runs (never prints or rewrites key material): exclude openbao-init from Velero backups
# (Velero honors the label, not an annotation) and strip any legacy last-applied-configuration.
if kubectl get secret openbao-init -n storage >/dev/null 2>&1; then
  kubectl label secret openbao-init -n storage velero.io/exclude-from-backup=true --overwrite
  kubectl annotate secret openbao-init -n storage kubectl.kubernetes.io/last-applied-configuration-
fi

rm -f /tmp/openbao-values.yaml
echo "OpenBao installed"

# NOTE: an auto-unseal CronJob (gitops/apps/openbao-unseal.yaml + resources/openbao-unseal.yaml)
# re-unseals OpenBao after any restart (Shamir seal, no KMS). It is deployed by ArgoCD
# during GitOps bootstrap (step 14), reading the openbao-init secret created above.

#=========================================
# Velero (Backup & Restore)
#=========================================
echo "=== Installing Velero ==="

# S3 credentials: velero-s3-credentials (key `cloud` = AWS credentials file) was written by
# ensure_s3_identities above; the chart reads it via credentials.existingSecret so no key lands
# in a values file or the Helm release (D-s3auth). An empty aws_secret_access_key would make the
# AWS SDK fall through to EC2 IMDS, which ensure_s3_identities rules out (never empty).
kubectl create namespace storage --dry-run=client -o yaml | kubectl apply -f -

cat > /tmp/velero-values.yaml << EOF
# D-VELERO-IMAGE-TAG: chart 12.2.6 ships appVersion 1.18.2; pin v1.19.0 (see velero.yaml; CRDs: D-VELERO-CRDS).
image:
  tag: v1.19.0
rbac:
  create: false
  clusterAdministrator: false
podSecurityContext:
  runAsNonRoot: true
  runAsUser: 1002
  runAsGroup: 1000
# D-velero-rofs (KSV014): read-only root with a writable home (see velero.yaml).
# Chart mounts its own tmpdir emptyDir at /tmp when readOnlyRootFilesystem=true; do not add a second /tmp mount.
extraVolumes:
  - name: velero-home
    emptyDir: {}
extraVolumeMounts:
  - name: velero-home
    mountPath: /home/cnb
containerSecurityContext:
  allowPrivilegeEscalation: false
  runAsNonRoot: true
  runAsUser: 1002
  runAsGroup: 1000
  readOnlyRootFilesystem: true
  capabilities:
    drop:
      - ALL
resources:
  requests:
    cpu: 50m
    memory: 128Mi
  limits:
    cpu: 500m
    memory: 512Mi
initContainers:
  - name: velero-plugin-for-aws
    image: velero/velero-plugin-for-aws:v1.15.0
    securityContext:
      runAsNonRoot: true
      runAsUser: 65532
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
          - ALL
    resources:
      requests:
        cpu: 10m
        memory: 32Mi
      limits:
        cpu: 100m
        memory: 64Mi
    volumeMounts:
      - mountPath: /target
        name: plugins
configuration:
  backupStorageLocation:
    - name: default
      provider: aws
      bucket: velero
      config:
        region: us-east-1
        s3ForcePathStyle: "true"
        s3Url: http://seaweedfs-s3.storage.svc.cluster.local:8333
  volumeSnapshotLocation:
    - name: default
      provider: aws
      config:
        region: us-east-1
  defaultBackupStorageLocation: default
  uploaderType: kopia
  defaultVolumesToFsBackup: true
credentials:
  useSecret: true
  existingSecret: velero-s3-credentials
snapshotsEnabled: false
# Disable CRD upgrade hook - alpine/k8s musl binaries can't exec in velero glibc container
upgradeCRDs: false
kubectl:
  image:
    # docker.io: registry.k8s.io/kubectl은 distroless(shell 없음), ghcr.io 대안 부재
    repository: docker.io/alpine/k8s
    tag: "1.31.4"
deployNodeAgent: true
nodeAgent:
  podVolumePath: /var/lib/kubelet/pods
  resources:
    requests:
      cpu: 50m
      memory: 128Mi
    limits:
      cpu: 500m
      memory: 512Mi
  # D-node-agent-rofs (KSV014): mirrors gitops/charts/narwhal-apps/templates/velero.yaml.
  # D-NODE-AGENT-DROP-ALL: measured backup/restore succeeds with node-agent CapEff zero; the kopia
  # data copy runs in per-volume data-path Pods (UID 0, chart-default capabilities), not here.
  # Cost: a future uploader needing capabilities will fail backups. Escape hatch: add only
  # capabilities proven necessary by a backup/restore trial.
  containerSecurityContext:
    readOnlyRootFilesystem: true
    capabilities:
      drop: ["ALL"]
  extraVolumes:
    - name: node-agent-home
      emptyDir: {}
    - name: tmp
      emptyDir: {}
  extraVolumeMounts:
    - name: node-agent-home
      mountPath: /root
    - name: tmp
      mountPath: /tmp
  podSecurityContext:
    runAsNonRoot: false
  # D-datapath-labels (#422): mirrors gitops/charts/narwhal-apps/templates/velero.yaml (see comment there).
  extraArgs:
    - --node-agent-configmap=velero-node-agent-config
  tolerations:
    - key: node-role.kubernetes.io/control-plane
      operator: Exists
      effect: NoSchedule
extraObjects:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: velero-node-agent-config
    data:
      node-agent-config.json: |
        {"podLabels": {"app.kubernetes.io/name": "velero-data-mover"}}
  # D-emptydir-skip (#422): see gitops/charts/narwhal-apps/templates/velero.yaml for risks and rollback.
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: velero-volume-policy
      namespace: storage
    data:
      resource-policies.yaml: |
        version: v1
        volumePolicies:
          - conditions:
              volumeTypes: [emptyDir]
            action:
              type: skip
# D2: Keep each schedule's includedResources equal to the generated READ inventory.
# D3: events and coordination Leases stay excluded from that inventory.
schedules:
  daily-full:
    disabled: false
    schedule: 0 2 * * *
    template:
      ttl: 168h
      includedResources: &velero_included
      - alertmanagerconfigs.monitoring.coreos.com
      - alertmanagers.monitoring.coreos.com
      - alloys.collectors.grafana.com
      - apiservices.apiregistration.k8s.io
      - apisixclusterconfigs.apisix.apache.org
      - apisixconsumers.apisix.apache.org
      - apisixglobalrules.apisix.apache.org
      - apisixpluginconfigs.apisix.apache.org
      - apisixroutes.apisix.apache.org
      - apisixtlses.apisix.apache.org
      - apisixupstreams.apisix.apache.org
      - applications.argoproj.io
      - applicationsets.argoproj.io
      - appprojects.argoproj.io
      - authorizationpolicies.security.istio.io
      - backups.postgresql.cnpg.io
      - bfdprofiles.metallb.io
      - bgpadvertisements.metallb.io
      - bgppeers.metallb.io
      - bgpsessionstates.frrk8s.metallb.io
      - certificaterequests.cert-manager.io
      - certificates.cert-manager.io
      - challenges.acme.cert-manager.io
      - ciliumcidrgroups.cilium.io
      - ciliumclusterwideenvoyconfigs.cilium.io
      - ciliumclusterwidenetworkpolicies.cilium.io
      - ciliumendpoints.cilium.io
      - ciliumenvoyconfigs.cilium.io
      - ciliumgatewayclassconfigs.cilium.io
      - ciliumidentities.cilium.io
      - ciliuml2announcementpolicies.cilium.io
      - ciliumloadbalancerippools.cilium.io
      - ciliumnetworkpolicies.cilium.io
      - ciliumnodeconfigs.cilium.io
      - ciliumnodes.cilium.io
      - ciliumpodippools.cilium.io
      - cleanuppolicies.kyverno.io
      - clustercleanuppolicies.kyverno.io
      - clusterephemeralreports.reports.kyverno.io
      - clusterimagecatalogs.postgresql.cnpg.io
      - clusterissuers.cert-manager.io
      - clusterpolicies.kyverno.io
      - clusterpolicyreports.wgpolicyk8s.io
      - clusterrolebindings.rbac.authorization.k8s.io
      - clusterroles.rbac.authorization.k8s.io
      - clusters.postgresql.cnpg.io
      - communities.metallb.io
      - configmaps
      - configurationstates.metallb.io
      - controllerrevisions.apps
      - cronjobs.batch
      - csidrivers.storage.k8s.io
      - csinodes.storage.k8s.io
      - csistoragecapacities.storage.k8s.io
      - customresourcedefinitions.apiextensions.k8s.io
      - daemonsets.apps
      - databases.postgresql.cnpg.io
      - deletingpolicies.policies.kyverno.io
      - deployments.apps
      - destinationrules.networking.istio.io
      - deviceclasses.resource.k8s.io
      - endpoints
      - endpointslices.discovery.k8s.io
      - envoyfilters.networking.istio.io
      - ephemeralreports.reports.kyverno.io
      - failoverquorums.postgresql.cnpg.io
      - flowschemas.flowcontrol.apiserver.k8s.io
      - frrconfigurations.frrk8s.metallb.io
      - frrk8sconfigurations.frrk8s.metallb.io
      - frrnodestates.frrk8s.metallb.io
      - gatewayclasses.gateway.networking.k8s.io
      - gateways.gateway.networking.k8s.io
      - gateways.networking.istio.io
      - generatingpolicies.policies.kyverno.io
      - globalcontextentries.kyverno.io
      - grpcroutes.gateway.networking.k8s.io
      - horizontalpodautoscalers.autoscaling
      - httproutes.gateway.networking.k8s.io
      - imagecatalogs.postgresql.cnpg.io
      - imagevalidatingpolicies.policies.kyverno.io
      - ingressclasses.networking.k8s.io
      - ingresses.networking.k8s.io
      - ipaddresses.networking.k8s.io
      - ipaddresspools.metallb.io
      - issuers.cert-manager.io
      - jobs.batch
      - keycloakoidcclients.k8s.keycloak.org
      - keycloakrealmimports.k8s.keycloak.org
      - keycloaks.k8s.keycloak.org
      - keycloaksamlclients.k8s.keycloak.org
      - l2advertisements.metallb.io
      - limitranges
      - mutatingpolicies.policies.kyverno.io
      - mutatingwebhookconfigurations.admissionregistration.k8s.io
      - namespaceddeletingpolicies.policies.kyverno.io
      - namespacedgeneratingpolicies.policies.kyverno.io
      - namespacedimagevalidatingpolicies.policies.kyverno.io
      - namespacedmutatingpolicies.policies.kyverno.io
      - namespacedvalidatingpolicies.policies.kyverno.io
      - namespaces
      - networkpolicies.networking.k8s.io
      - orders.acme.cert-manager.io
      - peerauthentications.security.istio.io
      - persistentvolumeclaims
      - persistentvolumes
      - poddisruptionbudgets.policy
      - podmonitors.monitoring.coreos.com
      - pods
      - podtemplates
      - policies.kyverno.io
      - policyexceptions.kyverno.io
      - policyexceptions.policies.kyverno.io
      - policyreports.wgpolicyk8s.io
      - poolers.postgresql.cnpg.io
      - priorityclasses.scheduling.k8s.io
      - prioritylevelconfigurations.flowcontrol.apiserver.k8s.io
      - probes.monitoring.coreos.com
      - prometheusagents.monitoring.coreos.com
      - prometheuses.monitoring.coreos.com
      - prometheusrules.monitoring.coreos.com
      - proxyconfigs.networking.istio.io
      - publications.postgresql.cnpg.io
      - quotapolicies.quota.nfs.io
      - referencegrants.gateway.networking.k8s.io
      - replicasets.apps
      - replicationcontrollers
      - requestauthentications.security.istio.io
      - resourceclaims.resource.k8s.io
      - resourceclaimtemplates.resource.k8s.io
      - resourcequotas
      - resourceslices.resource.k8s.io
      - rolebindings.rbac.authorization.k8s.io
      - roles.rbac.authorization.k8s.io
      - runtimeclasses.node.k8s.io
      - scheduledbackups.postgresql.cnpg.io
      - scrapeconfigs.monitoring.coreos.com
      - secrets
      - serviceaccounts
      - servicebgpstatuses.metallb.io
      - servicecidrs.networking.k8s.io
      - serviceentries.networking.istio.io
      - servicel2statuses.metallb.io
      - servicemonitors.monitoring.coreos.com
      - services
      - sidecars.networking.istio.io
      - statefulsets.apps
      - storageclasses.storage.k8s.io
      - subscriptions.postgresql.cnpg.io
      - telemetries.telemetry.istio.io
      - thanosrulers.monitoring.coreos.com
      - trafficextensions.extensions.istio.io
      - updaterequests.kyverno.io
      - validatingadmissionpolicies.admissionregistration.k8s.io
      - validatingadmissionpolicybindings.admissionregistration.k8s.io
      - validatingpolicies.policies.kyverno.io
      - validatingwebhookconfigurations.admissionregistration.k8s.io
      - virtualservices.networking.istio.io
      - volumeattachments.storage.k8s.io
      - volumeattributesclasses.storage.k8s.io
      - wasmplugins.extensions.istio.io
      - workloadentries.networking.istio.io
      - workloadgroups.networking.istio.io
      includedNamespaces:
      - '*'
      excludedNamespaces:
      - kube-system
      - storage
      - monitoring
      includeClusterResources: true
      storageLocation: default
      defaultVolumesToFsBackup: true
      resourcePolicy:
        kind: configmap
        name: velero-volume-policy
  daily-databases:
    disabled: false
    schedule: 0 1 * * *
    template:
      ttl: 336h
      includedResources: *velero_included
      includedNamespaces:
      - iam
      - devtools
      labelSelector:
        matchLabels:
          cnpg.io/cluster: ''
      includeClusterResources: false
      storageLocation: default
      defaultVolumesToFsBackup: true
      resourcePolicy:
        kind: configmap
        name: velero-volume-policy
  daily-gitea:
    disabled: false
    schedule: 0 3 * * *
    template:
      ttl: 336h
      includedResources: *velero_included
      includedNamespaces:
      - devtools
      includeClusterResources: false
      storageLocation: default
      defaultVolumesToFsBackup: true
      resourcePolicy:
        kind: configmap
        name: velero-volume-policy
  daily-harbor:
    disabled: false
    schedule: 0 4 * * *
    template:
      ttl: 168h
      includedResources: *velero_included
      includedNamespaces:
      - devtools
      includeClusterResources: false
      storageLocation: default
      defaultVolumesToFsBackup: true
      resourcePolicy:
        kind: configmap
        name: velero-volume-policy
  daily-openbao:
    disabled: false
    schedule: 0 5 * * *
    template:
      ttl: 336h
      includedResources: *velero_included
      includedNamespaces:
      - storage
      includeClusterResources: false
      storageLocation: default
      defaultVolumesToFsBackup: true
      resourcePolicy:
        kind: configmap
        name: velero-volume-policy
EOF

# Apply the same RBAC source before Helm creates velero-server, so its ServiceAccount
# never starts without the dedicated restore permissions bound to it.
if [[ ! -f /home/vagrant/configs/gitops/resources/velero-server-rbac.yaml ]]; then
  echo "ERROR: Velero RBAC manifest is missing from synced GitOps resources" >&2
  exit 1
fi
# roleRef is immutable. Remove the chart's legacy binding only when it still grants
# cluster-admin; leave any same-named binding with a different roleRef untouched.
LEGACY_VELERO_ROLE_REF="$(kubectl get clusterrolebinding velero-server \
  -o jsonpath='{.roleRef.name}' 2>/dev/null || true)"
if [[ "${LEGACY_VELERO_ROLE_REF}" == cluster-admin ]]; then
  kubectl delete clusterrolebinding velero-server
fi
kubectl apply -f /home/vagrant/configs/gitops/resources/velero-server-rbac.yaml

# D-VELERO-CRDS: chart 12.2.6 bundles the 1.18 CRD schema, which rejects the DownloadRequest Failed
# phase the v1.19 server writes. Apply the 1.19.0 CRDs (gitops/resources/velero-crds.yaml, upstream files
# pinned in binary-checksums.tsv) before the chart and render the chart with --skip-crds so its crds/ copy
# never replaces them. Server-side apply with --force-conflicts: the manifest is ~170KB (over the
# client-side last-applied annotation limit) and ArgoCD or an earlier helm install may own fields.
if [[ ! -f /home/vagrant/configs/gitops/resources/velero-crds.yaml ]]; then
  echo "ERROR: Velero CRD manifest is missing from synced GitOps resources" >&2
  exit 1
fi
kubectl apply --server-side --force-conflicts -f /home/vagrant/configs/gitops/resources/velero-crds.yaml

VELERO_OK=false
for attempt in 1 2 3 4 5; do
  if helm upgrade --install velero "$(chart velero)" \
    --force-conflicts \
    --skip-crds \
    --namespace storage \
    --create-namespace \
    --version 12.2.6 \
    -f /tmp/velero-values.yaml; then
    VELERO_OK=true; break
  fi
  echo "Velero install attempt ${attempt}/5 failed, waiting 15s..."
  sleep 15
done
if [ "${VELERO_OK}" != true ]; then
  echo "ERROR: Velero install failed after 5 attempts." >&2
  exit 1
fi

rm /tmp/velero-values.yaml
echo "Velero installed"

echo "=== Storage Apps Installation Complete ==="
