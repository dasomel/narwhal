# APISIX Upgrade Sequence and Rollback Criteria

English | [한국어](apisix-upgrade-sequence-ko.md)

This document is the execution design for narwhal#46, limited to the APISIX components. It
does not mean an automated orchestrator or a zero-downtime procedure verified on a real
cluster. With the current declared state, a minimal-disruption upgrade of APISIX cannot be
approved. In particular, `apisix-etcd` uses a single replica and `emptyDir`, and routing
configuration resynchronization can stall after it is recreated
([`apisix-infra.yaml`](../../gitops/charts/narwhal-platform/templates/apisix-infra.yaml),
[`apisix-etcd-recovery.md`](apisix-etcd-recovery.md)).

## Scope and actual dependency order

APISIX is installed with chart `3.1.0`, and the current values use app `3.21.0` and Ingress
Controller `1.8.4`. APISIX uses the etcd at `apisix-etcd.platform-system.svc.cluster.local:2379`
as its configuration store, and the Controller watches the `ApisixRoute` CRD
([`apisix.yaml`](../../gitops/charts/narwhal-apps/templates/apisix.yaml),
[`VERSIONS.md`](../../VERSIONS.md)). The gateway also uses a wildcard TLS Secret and
`ApisixTls` resources (`apisix-infra.yaml`).

The upgrade dependency order is as follows. Even within the same step, do not start the
next step before the gate of the previous step passes.

| Order | Component | Conditions to proceed and decision |
|---|---|---|
| 0 | Kubernetes/Cilium, cert-manager, cluster DNS | API access, the Pod network, the `narwhal-wildcard-tls` Secret and `narwhal-ca-issuer` must be healthy. The detailed platform order follows [`upgrade-orchestration.md`](upgrade-orchestration.md). |
| 1 | `apisix-etcd` | Upgrade/restart is currently forbidden. To proceed, a separate change must provide persistent storage and a verified snapshot/restore, and the empty-prefix recovery risk must be removed. Do not simply scale a single-member etcd to multiple members. |
| 2 | Gateway and Ingress Controller of the APISIX chart | Review the compatibility of the changed chart/app/controller version combination in advance, then perform only one upgrade at a time. Controller `1.8.4` is designated as frozen in `VERSIONS.md`, so changing it requires a separate migration design, including the v2 transition, first. |
| 3 | Routes and TLS user traffic | The work closes only when synchronization of `ApisixRoute`, `ApisixUpstream` and `ApisixTls` in `narwhal-platform` and verification of actual representative paths pass. These resources are managed by [`apisix-routes.yaml`](../../gitops/charts/narwhal-platform/templates/apisix-routes.yaml) and `apisix-infra.yaml`. |

Until the blocking condition of step 1 is resolved, do not run any change that could
recreate the APISIX pods. The existing recovery document mentions the previous combination
`apisix-ingress-controller 0.14.1`, but the current `VERSIONS.md` and `apisix.yaml` declare
`1.8.4`. This version mismatch does not guarantee that the recovery procedure applies to the
current combination, so it must be verified and corrected separately before the upgrade.

## Pre-run checkpoints and preflight

All of the following items must be satisfied. If even one fails or cannot be confirmed, do
not start.

1. The change approval states the current/target chart, app, Controller and etcd versions
and the change target. Separately confirm that the target images and chart are in the
air-gap bundle of the environment in use. The repository has no automated bundle linkage.
2. Preserve the commit, version pins and values of the current APISIX Application in
GitOps, `apisix-infra.yaml` and `apisix-routes.yaml`. Do not copy Secret values into
documents or checkpoints.
3. Confirm that `endpoint health` of `apisix-etcd` succeeds and that the number of keys
under the `/apisix` prefix is not 0. If there are no keys or this cannot be confirmed,
stop, because the bootstrap deadlock of
[`apisix-etcd-recovery.md`](apisix-etcd-recovery.md) is possible. This key check does not
replace a data-preserving backup.
4. **PROPOSED runtime gate:** Store an etcd snapshot in a persistent location the operator
controls and confirm that it can be restored. The current etcd data volume is `emptyDir`, so
a temporary file inside the pod alone is not a checkpoint that survives a restart or node
loss. Without a durable snapshot and a recovery rehearsal, an upgrade that touches etcd
cannot be approved.
   **Mandatory for APISIX 3.21+ (`$ENC$v1$` marker, apache/apisix#14162):** the first 3.21
gateway write re-saves plugin secrets (for example the `$env://` OIDC secrets) in etcd as
`$ENC$v1$...`, which a pre-3.21 gateway cannot read back. Before upgrading, run
`scripts/ops/apisix-etcd-tls-rollout.sh backup` (in-PVC snapshot
`/var/etcd/data/pre-tls-backup.db`, verified with `etcdctl snapshot status`, plus the
`ApisixRoute`/`ApisixUpstream`/`ApisixTls` export `apisix-crs-pre-tls.yaml` in the script's
state directory) and keep both. The snapshot file name is fixed, so a later `backup`
overwrites it: copy the state-directory export aside and do not re-run `backup` after the
upgrade has started. Do not start without this backup.
5. Confirm on the live cluster the `spec.replicas`, `readyReplicas`, rollout strategy,
Service endpoints and PDB presence of the APISIX and Controller Deployments. The current repo
does not specify the replica count, PDB or topology spread of these two workloads.
Therefore, if fewer than 2 gateways are actually ready, or availability headroom that
prevents the removal of a single gateway is not confirmed, uninterrupted traffic during
rolling cannot be guaranteed and the work does not start.
6. Record the state in which `apisix-etcd`, the gateway and the Controller are healthy and
all intended `ApisixRoute` and `ApisixTls` resources exist. The baseline routes use the
names `narwhal-portal`, `keycloak`, `gitea` and `prometheus` from the `narwhal-platform`
manifest. Compare them with the resources actually deployed on the cluster, and do not
assume hosts or response values that do not exist.
7. Record whether the business paths the operator chose, such as external HTTPS access and
OIDC login, succeed under baseline traffic. Include the APISIX access log and the existing
Prometheus alerts in the baseline.
   **ASSUMPTION:** In the operating environment there is a checking party that can call these paths.

## Single-step execution and health gate

Because GitOps uses `automated` sync and `selfHeal`, a change is applied by pushing an
approved change in the repository to Gitea. A temporary `kubectl patch` is not persistent
state, and Argo CD reverts it ([`gitops-push.md`](gitops-push.md)). This design does not
define new automation commands.

Apply the changes of each step one at a time, and move to the next step only after the
gates below pass.

| Gate | Pass criteria | On failure |
|---|---|---|
| GitOps applied | Argo CD `apisix` Application is `Synced` and `Healthy`; intended chart revision confirmed | Next step forbidden, preserve the changed revision |
| Pod readiness | `readyReplicas == spec.replicas` for APISIX and the Ingress Controller each; rollout complete; no repeated restarts/`CrashLoopBackOff` | Stop immediately and decide on rollback |
| Store/control loop | etcd `endpoint health`; `/apisix` keys exist; Controller converges without startup sync errors; `ApisixRoute`/`ApisixTls` status is the intended value | Stop immediately. On an etcd empty-prefix or controller 404 symptom, gateway restart forbidden |
| Data path | The same representative HTTPS paths as the baseline succeed and certificate and OIDC behavior is preserved; no new 5xx spike or route failure alert during 5 minutes of observation | rollback trigger |

**PROPOSED availability limit:** Confirmed external request failures during a planned APISIX
change must be 0. If the check traffic cannot be observed or there is no baseline, do not
judge it a “minimal-disruption pass”. This document does not claim that the current metrics
can automatically measure request loss.

## Stop and rollback

If any of the following occurs, stop the later steps and do not start a new change: the
Application does not become `Synced`/`Healthy`, not all replicas become ready, etcd is
unhealthy or the `/apisix` keys are lost, Controller sync 404/repeated failure, a
representative route/TLS/OIDC failure, new 5xx/user request failures compared with the
baseline. In the existing APISIX configuration, when the etcd pod is recreated the gateway
can look temporarily healthy because of its in-memory cache even if the routing
configuration is empty, so a gateway restart is forbidden until the route keys and the API
data path are verified.

1. Record the failed GitOps revision, the Application status, the Deployment/pod events and
logs, and whether the route keys exist, then freeze further changes. **ASSUMPTION:** The
person in charge has cluster read permission and can record the time of failure.
2. For an APISIX chart/app/Controller change, create a new change that restores the previous
pins and values from the checkpoint to GitOps, and apply it through the approved Gitea push
procedure. Confirm that Argo CD applied the previous revision. A procedure that runs
`helm rollback` directly inside the workload creates drift from the GitOps desired state,
so it is not used.
`apisix-etcd` may stay on 3.5.37 (a patch rollback is not required).
   **Rollback below 3.21 (ordered; the etcd data carries `$ENC$v1$` secrets):** a pre-3.21
gateway is expected to read those values as literal text (inferred, not measured: whether 3.15 only misreads them or fails config load was not tested), so the five `openid-connect` routes (`gitea`,
`hubble`, `prometheus`, `alertmanager`, `nfs-quota-agent`) stop working until etcd holds
plain `$env://` values again (measured on the 3.21 live trial: `/apisix/routes` held 10
`$ENC$v1$` values and 0 plain `$env://`). Upstream's instruction is to restore the pre-upgrade
etcd data before running a build without marker support. In this repository the Ingress
Controller is authoritative for every route, upstream and TLS object, because all of them come
from `ApisixRoute`/`ApisixUpstream`/`ApisixTls` CRs in
[`apisix-routes.yaml`](../../gitops/charts/narwhal-platform/templates/apisix-routes.yaml) and
`apisix-infra.yaml` (`read_expected_ids` in `recover-apisix-resource-sync.sh` derives its whole
expected set from those CRs). The chosen order is:
   1. Revert the pins as above and wait until the old gateway pod is Ready. Do not restart it
   before the next step has finished.
   2. Force a full Ingress Controller re-sync of the CRs that carry secrets: for each of the
   five routes above, export the CR (`kubectl -n platform-system get apisixroute <name> -o json`),
   strip `status` and server metadata, `kubectl delete` it and `kubectl apply` it again, the
   same delete-and-recreate that `recover_aborted` in
   [`recover-apisix-resource-sync.sh`](../../scripts/cluster/lib/recover-apisix-resource-sync.sh)
   performs. One route at a time; each is briefly absent. `--check-divergence` is **not** a
   gate for this: it compares object IDs only, so it reports clean while values are still
   `$ENC$v1$`.
   3. Confirm no marker remains (prints a count only, never the values):
   `kubectl -n platform-system exec deploy/apisix-etcd -c etcd -- etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key
   get --prefix /apisix/routes | grep -c 'ENC\$v1\$'` must be 0 (the grep runs on the host: the distroless etcd image has no shell or grep).
   4. Verify SSO: the five OIDC routes answer `302` to the Keycloak authorization endpoint,
   then `scripts/test/test-sso.sh` passes.
   5. Fallback when step 2 or 3 fails, or objects were created outside the CRs: restore the
   pre-upgrade snapshot taken by `rollout.sh backup` (scale `apisix` and the Controller to 0,
   `etcdutl snapshot restore` into the etcd data directory, start etcd, then the pre-3.21
   gateway and Controller, then repeat step 4). This path is **not** scripted or rehearsed
   (see item 4 below); it needs separate incident approval.
3. After the rollback, re-verify readiness of all pods, the existence of the `/apisix` keys,
Controller convergence, and the baseline HTTPS/TLS/OIDC paths with the same health gate. If
the previous version also fails the gate, stop the repeated rollback/restart and hand over
to operational incident response.
4. When etcd data loss occurs or a snapshot restore is needed, do not restore with the
general rollback of this document. Under the current `emptyDir` and recovery deadlock
conditions there is no verified automated recovery path, so preserve the service state and
follow a separate recovery procedure.

## Limits of this design

- No fixed replica/PDB/topology placement is confirmed in the current APISIX chart values.
  HA is not inferred from the chart defaults alone.
- `apisix-etcd` has replica 1 and `emptyDir`, and no separate persistent backup/restore
  automation is declared. Therefore zero-downtime/automatic rollback of the whole APISIX
  stack is not guaranteed.
- This document does not provide a maintenance window, an approval system, a progress/audit
  service, sequential multi-cluster execution, automatic disruption measurement, or an
  automated health gate/rollback implementation.
- The cert-manager pilot in `docs/common/upgrade-orchestration.md` is a separate scope; this
  document does not duplicate that procedure or treat it as implemented for APISIX.
