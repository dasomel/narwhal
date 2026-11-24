# apisix-etcd recovery: empty-prefix bootstrap deadlock

## Background

`apisix-etcd` (`gitops/charts/narwhal-platform/templates/apisix-infra.yaml`) now persists
`/var/etcd/data` on a `1Gi` `nfs-csi` `ReadWriteOnce` PVC (`apisix-etcd-data`,
`strategy.type: Recreate`; #714) so ordinary pod restarts keep routing state. Previously it
used an `emptyDir` volume, and on an empty store (such as first PVC migration on an existing
cluster or a lost PVC) resync is **not reliable** in the current version combination
(apisix chart 2.13.0 / etcd 3.5.31 / apisix-ingress-controller 0.14.1) — an empty etcd can
leave routing config empty and stuck without intervention.

For automated divergence recovery (when APISIX routes/stream_routes/upstreams/ssls fall behind
CRs even though CR status still reports `ResourcesSynced`), run:

```bash
scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system --divergence
```

## Symptoms

- `apisix-etcd` pod is `Running`, `etcdctl` TLS health check reports healthy, but
  listing `/apisix` keys returns **zero keys** (with KISA-ETCD-02 Stage 2 mTLS enabled, pass
  the mounted TLS flags from inside the `apisix-etcd` pod):

  ```bash
  kubectl -n platform-system exec deploy/apisix-etcd -- \
    etcdctl --endpoints=https://127.0.0.1:2379 \
      --cacert=/etc/etcd/tls/ca.crt \
      --cert=/etc/etcd/tls/tls.crt \
      --key=/etc/etcd/tls/tls.key \
      endpoint health

  kubectl -n platform-system exec deploy/apisix-etcd -- \
    etcdctl --endpoints=https://127.0.0.1:2379 \
      --cacert=/etc/etcd/tls/ca.crt \
      --cert=/etc/etcd/tls/tls.crt \
      --key=/etc/etcd/tls/tls.key \
      get /apisix --prefix --keys-only
  ```

## Pre-migration / pre-maintenance snapshot backup

Before any `apisix-etcd` TLS migration, upgrade, or storage maintenance, capture an etcd v3
snapshot directly to the operator host (note: `apisix-etcd` has `readOnlyRootFilesystem: true`,
so stream via stdout or save inside `/var/etcd/data` only temporarily — better: stream or copy
out cleanly; `/var/etcd/data` is writable, and the snapshot file should be removed from the PVC
immediately after `kubectl cp`):

```bash
# Pre-TLS (plain HTTP, before Stage 2):
kubectl -n platform-system exec deploy/apisix-etcd -- \
  etcdctl --endpoints=http://127.0.0.1:2379 snapshot save /var/etcd/data/pre-tls-backup.db
kubectl -n platform-system cp \
  "$(kubectl -n platform-system get pod -l app=apisix-etcd -o jsonpath='{.items[0].metadata.name}'):/var/etcd/data/pre-tls-backup.db" \
  /tmp/apisix-etcd-pre-tls-backup.db
kubectl -n platform-system exec deploy/apisix-etcd -- \
  etcdctl snapshot status /var/etcd/data/pre-tls-backup.db --write-out=table
# Remove temporary snapshot from PVC once verified on host (distroless image has no rm;
# alternatively keep only the latest snapshot and overwrite on next backup, or use Admin API
# export + recover-apisix-resource-sync.sh --divergence because ApisixRoute/ApisixTls CRs
# remain the GitOps source of truth).

# Post-TLS (HTTPS + mTLS, after Stage 2):
kubectl -n platform-system exec deploy/apisix-etcd -- \
  etcdctl --endpoints=https://127.0.0.1:2379 \
    --cacert=/etc/etcd/tls/ca.crt \
    --cert=/etc/etcd/tls/tls.crt \
    --key=/etc/etcd/tls/tls.key \
    snapshot save /var/etcd/data/backup.db
```

Notice `registry.k8s.io/etcd:3.5.31-0` is minimal (no shell/`rm`), and `/var/etcd/data` is
excluded from Velero fs-backup (`backup.velero.io/backup-volumes-excludes: data`), while
`ApisixRoute`, `ApisixUpstream`, and `ApisixTls` CRs remain backed up by Velero and GitOps.
For full TLS migration, certificate renewal, and rollback procedures, see
[`docs/runbooks/apisix-etcd-tls.md`](../runbooks/apisix-etcd-tls.md).
- `GET /apisix/admin/routes` (and `/upstreams`, `/ssls`, etc.) on the APISIX admin API
  returns **HTTP 404** `{"message":"Key not found"}` instead of an empty list
  (`{"total":0,"list":[]}`). This is the actual bug: APISIX's etcd storage layer 404s
  a collection prefix that has *never* had a key written under it, as opposed to one
  that is empty after deletions.
- `apisix-ingress-controller` logs loop forever on startup:
  `failed to list routes/upstreams/ssl in APISIX: unexpected status code 404` →
  `failed to sync cache` → `failed to wait the default cluster to be ready` → retry.
  It never reaches the point of writing real routes from the `ApisixRoute` CRs.
- **User-facing traffic can still be fine** during this window: the live `apisix`
  gateway pod (data-plane) keeps serving from its in-memory route cache as long as
  *it* hasn't restarted. The moment it does restart while etcd is in this state, it
  boots with zero routes — a full outage. This is the real risk: the failure is
  silent until something else forces a gateway pod restart.

## Recovery: seed the empty prefixes to break the bootstrap deadlock

The ingress controller's startup "cluster ready" gate lists every resource type before
it will write anything. Any type that still 404s aborts the whole cycle before real
routes get written, and — confusingly — a genuinely orphaned placeholder row is *not*
pruned by the controller (it coexists with real synced routes), so seeding is safe.

Get the admin key first:

```bash
ADMIN_KEY=$(kubectl -n platform-system get secret apisix-admin-key -o jsonpath='{.data.key}' | base64 -d)
BASE="http://apisix-admin.platform-system.svc.cluster.local:9180/apisix/admin"
```

Seed every collection the controller's startup sync touches, from a throwaway pod
inside the cluster (the apisix/etcd containers have no shell/curl).
Note: `apisix-admin-ingress-policy` restricts ingress on port 9180 to the ingress
controller (`app.kubernetes.io/name: apisix-ingress-controller`) and portal. Break-glass
recovery pods must carry this label to reach the Admin API:

```bash
kubectl -n platform-system run seed-batch --image=curlimages/curl:8.11.0 --restart=Never \
  --labels=app.kubernetes.io/name=apisix-ingress-controller \
  --command -- sleep 180
kubectl -n platform-system wait --for=condition=Ready pod/seed-batch --timeout=30s

kubectl -n platform-system exec seed-batch -- curl -s -X PUT -H "X-API-KEY: ${ADMIN_KEY}" -H "Content-Type: application/json" \
  -d '{"uri":"/__bootstrap-seed-delete-me__","host":"bootstrap.invalid.local","upstream":{"type":"roundrobin","nodes":{"127.0.0.1:1":1}}}' \
  "${BASE}/routes/bootstrap-seed"

kubectl -n platform-system exec seed-batch -- curl -s -X PUT -H "X-API-KEY: ${ADMIN_KEY}" -H "Content-Type: application/json" \
  -d '{"type":"roundrobin","nodes":{"127.0.0.1:1":1}}' \
  "${BASE}/upstreams/bootstrap-seed"

kubectl -n platform-system exec seed-batch -- curl -s -X PUT -H "X-API-KEY: ${ADMIN_KEY}" -H "Content-Type: application/json" \
  -d '{"upstream":{"type":"roundrobin","nodes":{"127.0.0.1:1":1}}}' \
  "${BASE}/services/bootstrap-seed"

kubectl -n platform-system exec seed-batch -- curl -s -X PUT -H "X-API-KEY: ${ADMIN_KEY}" -H "Content-Type: application/json" \
  -d '{"username":"bootstrap-seed"}' \
  "${BASE}/consumers/bootstrap-seed"

kubectl -n platform-system exec seed-batch -- curl -s -X PUT -H "X-API-KEY: ${ADMIN_KEY}" -H "Content-Type: application/json" \
  -d '{"plugins":{"response-rewrite":{"headers":{"X-Bootstrap-Seed":"1"}}}}' \
  "${BASE}/global_rules/bootstrap-seed"

kubectl -n platform-system exec seed-batch -- curl -s -X PUT -H "X-API-KEY: ${ADMIN_KEY}" -H "Content-Type: application/json" \
  -d '{"plugins":{"response-rewrite":{"headers":{"X-Bootstrap-Seed":"1"}}}}' \
  "${BASE}/plugin_configs/bootstrap-seed"

kubectl -n platform-system delete pod seed-batch --wait=false
```

`ssls` needs a real cert/key pair (APISIX validates the payload), generate a throwaway
self-signed one and `kubectl cp` it in rather than trying to inline it:

```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/seed.key -out /tmp/seed.crt -days 1 -nodes \
  -subj "/CN=bootstrap.invalid.local"
python3 -c "
import json
payload = {'cert': open('/tmp/seed.crt').read(), 'key': open('/tmp/seed.key').read(), 'snis': ['bootstrap.invalid.local']}
json.dump(payload, open('/tmp/seed_ssl_payload.json', 'w'))
"
kubectl -n platform-system run seed-ssl --image=curlimages/curl:8.11.0 --restart=Never --command -- sleep 60
kubectl -n platform-system wait --for=condition=Ready pod/seed-ssl --timeout=30s
kubectl -n platform-system cp /tmp/seed_ssl_payload.json seed-ssl:/tmp/seed_ssl_payload.json
kubectl -n platform-system exec seed-ssl -- curl -s -X PUT -H "X-API-KEY: ${ADMIN_KEY}" -H "Content-Type: application/json" \
  --data-binary @/tmp/seed_ssl_payload.json "${BASE}/ssls/bootstrap-seed"
kubectl -n platform-system delete pod seed-ssl --wait=false
```

Note: the admin API path for SSL certs is `/apisix/admin/ssls` (plural) — `/ssl` (singular)
returns `{"error_msg":"Unsupported resource type: ssl"}`, easy to misdiagnose as a
different problem.

Then force the controller to redo its startup sync:

```bash
kubectl -n platform-system rollout restart deployment/apisix-ingress-controller
kubectl -n platform-system rollout status deployment/apisix-ingress-controller --timeout=90s
```

Wait ~1-2 minutes (it converges over several reconcile passes, not instantly), then
confirm real routes landed:

```bash
kubectl -n platform-system run recheck --image=curlimages/curl:8.11.0 --restart=Never --rm -i --command -- \
  curl -s -H "X-API-KEY: ${ADMIN_KEY}" "${BASE}/routes" > /tmp/routes.json
grep -o '"total":[0-9]*' /tmp/routes.json   # should be ~16+ real routes, not just the seed
```

Finally, delete the 7 placeholder entries (they don't get auto-pruned):

```bash
for res in routes upstreams services consumers ssls; do
  kubectl -n platform-system run cleanup-$res --image=curlimages/curl:8.11.0 --restart=Never --rm -i --command -- \
    curl -s -X DELETE -H "X-API-KEY: ${ADMIN_KEY}" "${BASE}/${res}/bootstrap-seed"
done
kubectl -n platform-system run cleanup-globalrules --image=curlimages/curl:8.11.0 --restart=Never --rm -i --command -- \
  curl -s -X DELETE -H "X-API-KEY: ${ADMIN_KEY}" "${BASE}/global_rules/bootstrap-seed"
kubectl -n platform-system run cleanup-pluginconfigs --image=curlimages/curl:8.11.0 --restart=Never --rm -i --command -- \
  curl -s -X DELETE -H "X-API-KEY: ${ADMIN_KEY}" "${BASE}/plugin_configs/bootstrap-seed"
```

(`kubectl run --restart=Never ... _global_rules` / `_plugin_configs` as a pod *name*
is invalid — Kubernetes names can't contain `_`. Use a hyphenated pod name like
`cleanup-globalrules` even though the admin API path itself is `global_rules`.)

## Implemented mitigations (#714) and remaining gap

1. **`apisix-etcd` data PVC (`apisix-etcd-data`, `nfs-csi`, `Recreate`)**: implemented in
   `gitops/charts/narwhal-platform/templates/apisix-infra.yaml`, so pod recreation keeps
   etcd state. Note: first rollout from `emptyDir` starts on an empty PVC and requires
   running `recover-apisix-resource-sync.sh platform-system --divergence` (or seeding below
   if the controller also restarted while etcd was empty).
2. **Controller resync interval (`5m` / `15m`) + divergence recovery script**:
   `08-1-networking.sh` sets `config.apisixResourceSyncInterval=5m` and
   `config.kubernetes.resyncInterval=15m` (shortening periodic resync; it does not bound
   recovery in the startup 404 deadlock below), and `recover-apisix-resource-sync.sh --divergence`
   compares APISIX Admin API object IDs (controller crc32-hex identities across `routes`,
   `stream_routes`, `upstreams`, `ssls`) against CRs, emits `WARN` for extra non-CR objects, and
   annotates `narwhal.io/resync` when CR-derived objects are missing.
3. **Network isolation (`apisix-etcd-ingress-policy`, KISA-ETCD-02 Stage 1)**:
   `gitops/resources/apisix-etcd-ingress-policy.yaml` (delivered via ArgoCD Application
   `apisix-etcd-ingress-policy` and bootstrapped in `08-1-networking.sh`) restricts ingress
   to `app: apisix-etcd` TCP `2379` (plus ambient HBONE `15008` per R200) to `platform-system`
   pods labeled `app.kubernetes.io/name: apisix` only. Peer port `2380`, `apisix-ingress-controller`
   (which calls Admin API `:9180`), and `platform-system/waypoint` are not permitted.
4. **Transport TLS + client-certificate auth (KISA-ETCD-02 Stage 2)**:
   `apisix-etcd` serves HTTPS-only (`--listen-client-urls=https://0.0.0.0:2379`) with
   `--client-cert-auth=true`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, and separate
   cert-manager `Certificate`s (`apisix-etcd-tls` server cert, `apisix-etcd-client-tls`
   APISIX client cert, both `duration: 8760h`, `renewBefore: 720h`). APISIX connects over
   HTTPS with `deployment.etcd.tls.verify: true` and read-only mounted client credentials
   (`/etc/apisix/etcd-tls`). Operator `etcdctl` commands inside the pod must pass
   `--endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key`.
   See [`docs/runbooks/apisix-etcd-tls.md`](../runbooks/apisix-etcd-tls.md) for migration,
   renewal, and rollback.
5. **Remaining gap (upstream)**: the empty-prefix `404` bootstrap deadlock when the
   controller starts against a completely empty etcd remains in the pinned chart/controller
   versions; if `GET /apisix/admin/routes` still returns 404 after controller restart,
   seed the prefixes above.

Treat any `apisix-etcd` PVC migration or empty-store event as an event that needs
`recover-apisix-resource-sync.sh platform-system --divergence` (or routes/upstreams/ssls
count checked afterward), not just pod `Running` status.

## Upgrading an existing cluster to the PVC (one-time)

Clusters created before #714 have `apisix-etcd` with the default `RollingUpdate` strategy. The
ArgoCD app uses server-side apply, which cannot drop the defaulted `spec.strategy.rollingUpdate`,
so the sync fails with `spec.strategy.rollingUpdate: Forbidden: may not be specified when strategy
type is 'Recreate'`. Run once, then let ArgoCD sync:

```bash
kubectl -n platform-system patch deploy apisix-etcd --type=json \
  -p='[{"op":"remove","path":"/spec/strategy/rollingUpdate"},{"op":"replace","path":"/spec/strategy/type","value":"Recreate"}]'
```

The first pod on the new volume starts with empty etcd. APISIX keeps serving from memory, so run
`scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system --divergence` right after the
rollout (measured 2026-11-19 on the local cluster: routes 26/26, upstreams 14/14, ssls 1/1 after
the resync; a later `apisix-etcd` restart followed by an `apisix` restart kept every host up).
