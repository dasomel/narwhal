# Multi-Cluster Control Plane Credential Export and Readiness

This document is the Narwhal-side first increment for [narwhal#6](https://github.com/dasomel/narwhal/issues/6). It is deliberately a credential and identity contract, not a claim that the present Vagrant/Kakao bootstrap can run a fleet. The Kakao cluster is destroyed, so no live registration, rotation, health aggregation, or three-cluster E2E result exists yet. Cross-surface Portal parity and open gaps are tracked in [portal-capability-matrix.md](portal-capability-matrix.md) ([JSON SoT](portal-capability-matrix.json)).

## Cluster identity

Every provisioned cluster that will be registered has one operator-selected, stable `CLUSTER_ID`. It is an RFC 1123 label (`[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?`), unique within the Portal registry, and is never inferred from the current kubeconfig context, VIP, DNS name, or provider account. Select it at provision time and record it in the environment/inventory that invokes the cluster bootstrap; for the existing cluster use a deliberate value such as `primary`, not an implicit default.

`CLUSTER_ID` is the Portal `Cluster.id` and determines the non-secret environment-variable names in the export bundle:

| Cluster ID | API-server variable | token variable | CA variable |
| --- | --- | --- | --- |
| `prod-seoul-1` | `K8S_PROD_SEOUL_1_API_SERVER` | `K8S_PROD_SEOUL_1_SA_TOKEN` | `K8S_PROD_SEOUL_1_CA_BUNDLE` |

The additional Portal fields are operator-declared: `name`, `environment` (`production`, `staging`, `development`, or `sandbox`), `provider` (`kakao-cloud`, `aws`, `gcp`, `azure`, `on-prem`, or `other`), and optional `region`. Capability statuses begin as `unavailable` unless a live preflight proves otherwise; an absent integration is not a healthy one.

The eventual durable declaration should be a `narwhal-cluster-identity` ConfigMap in `kube-system`, stamped from these provisioning inputs and labelled with `app.kubernetes.io/part-of: narwhal`. This pass does **not** create it: creating a new GitOps-owned object while its ownership and reconciliation path are undecided would make a static convention look operational. Until that follow-up lands, the provisioner inventory is authoritative and the exporter requires the ID explicitly.

## Export and registration procedure

Run this on an operator workstation or a control-plane host whose current `kubectl` context targets exactly the cluster being exported. The command does not accept an endpoint override, so it cannot silently package another cluster's URL. The active kubeconfig must carry either embedded `certificate-authority-data` or a readable `certificate-authority` file; both are exported and the script never substitutes insecure TLS.

```bash
scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh \
  --cluster-id prod-seoul-1 \
  --cluster-name "Production Seoul 1" \
  --environment production \
  --provider kakao-cloud \
  --region kr-central-2 \
  --output-dir /secure/operator-controlled/prod-seoul-1
```

The exporter verifies the existing `devtools/narwhal-portal` ServiceAccount and its `narwhal-portal` ClusterRoleBinding, then creates a 24-hour TokenRequest token for that same ServiceAccount. It does not apply RBAC, create a second ServiceAccount, create a long-lived Secret, or broaden permissions. The source RBAC is the GitOps manifest `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml`; it remains the single least-privilege definition for the portal's cluster reader.

The output directory is created with `0700`; `credentials.env` and `kubeconfig` are `0600`; `registration.json` is `0644` and contains no credential bytes. The exporter never prints token or CA values. Treat the entire output directory as secret-bearing because `kubeconfig` and `credentials.env` are credentials; keep it out of Git, CI logs, chat, and ticket attachments.

`registration.json` is the body shape for Portal `POST /api/settings/clusters`: it includes `credentialRef.apiServerEnvVar` and `credentialRef.tokenEnvVar`, not their values. `credentials.env` retains the CA bundle for a TLS-verifying credential sink and `kubeconfig` consumes it. Do not discard the CA or fall back to insecure TLS.

Portal `ClusterCredentialRef` also accepts two optional **file-mounted** refs (Portal 360-S2): `tokenFile` and `caFile`, absolute paths of a mounted token and a PEM CA bundle. The exporter does not emit them, so an operator adds them to the registration body by hand. When `tokenFile` is set it wins over `tokenEnvVar` and is re-read on every request, so a remounted token takes effect without restarting the Portal. `caFile` is the sole TLS trust anchor for that cluster's API server (per-request `node:https` agent; never `NODE_TLS_REJECT_UNAUTHORIZED` or an insecure fallback). An unreadable CA or token file fails closed: the cluster is reported as not configured and no request is sent. Rules enforced at registration and at `config/clusters.json` load:

- Paths must be absolute, free of `..`, and under the mount root `/var/run/narwhal/clusters/` (override: `NARWHAL_CLUSTER_CREDENTIAL_ROOT`); at read time symlinks are resolved and must still land under the root.
- Env var names are an allowlist (D-ENV-ALLOW): a non-primary entry's `apiServerEnvVar` and `tokenEnvVar` must match `^K8S_[A-Z0-9_]+$` (the `K8S_<ID>_API_SERVER` / `K8S_<ID>_SA_TOKEN` names the exporter emits) and may not be one of the Portal's own `K8S_SA_TOKEN`, `K8S_API_SERVER`, `K8S_SA_TOKEN_FILE`, `K8S_TOKEN_AUDIENCE`. Anything else (for example `ARGOCD_TOKEN`, `APISIX_API_KEY*`, `NEXTAUTH_SECRET`) is rejected. Only the exact primary pair (`K8S_API_SERVER` / `K8S_SA_TOKEN`) is exempt, and only for id `primary`.
- The mount root must be absolute and at least two path segments deep (`/` is refused). Credential files must be regular files (no FIFOs or devices), at most 64 KiB for a token and 256 KiB for a CA bundle. `tokenFile`/`caFile` are stored normalized, so `a//token` and `a/./token` count as the same file for the duplicate check.
- An entry that fails validation at load is preserved in `clusters.json` marked `"invalid": true` with an `invalidReason`; it stays invalid until an admin removes the marker by editing the file, and its id cannot be re-registered with POST.
- Every `clusters.json` entry is validated; an invalid one is excluded (requests for it get 400) and listed in `registryErrors` of `GET /api/settings/clusters` rather than crashing the Portal.

Example body with file refs (no secret bytes):

```json
{"id": "prod-seoul-1", "name": "Production Seoul 1", "environment": "production", "provider": "kakao-cloud",
 "credentialRef": {"apiServerEnvVar": "K8S_PROD_SEOUL_1_API_SERVER",
                   "tokenFile": "/var/run/narwhal/clusters/prod-seoul-1/token",
                   "caFile": "/var/run/narwhal/clusters/prod-seoul-1/ca.crt"}}
```

Before calling the Portal registration API, an operator must inject the API-server value under the name in `registration.json` and mount the token and CA files (secret-store volume) under the root. That delivery mechanism is intentionally outside this repository's GitOps tree: committing raw values would violate the Portal contract. On registration, use a privileged Portal management session, then call `GET /api/settings/clusters/<id>/preflight` (cluster-admin only). It probes that cluster's `/version` and a namespace list with **that cluster's own** credentials and returns `reachable`, `authOk`, `tlsOk`, `kubernetesVersion`, `latencyMs`, `measuredAt` and a derived `status`; it never returns token or CA contents and never falls back to the primary's credentials.

### Cluster-aware read routes (Portal 360-S3)

`GET /api/architecture`, `GET /api/namespaces` and the read routes `GET /api/k8s/pods`, `/api/k8s/events` and `/api/k8s/resource` accept `?cluster_id=` with the same contract as `GET /api/cluster`:

- No `cluster_id`, or the default `primary`, behaves and caches exactly as before (same keys, same upstream calls).
- A malformed or unregistered id is `400` (`field: "cluster_id"`); a registered cluster whose credentials or endpoint are not usable is `503`. Neither ever falls back to the primary cluster, and the cluster is resolved before any cache read, so a de-registered or unconfigured cluster is never answered from a stale entry.
- The effective scope (and the 403 access gate) is computed for the requested cluster; every Kubernetes read goes to that cluster with its own credentials.
- Non-default clusters cache under `cluster:{id}:<existing key>` (`cluster:{id}:architecture:topology`, `cluster:{id}:architecture:workloads`, `cluster:{id}:k8s:pods:...`, `cluster:{id}:k8s:events:...`, `cluster:{id}:k8s:resource:...`); the namespace.changed and cluster.changed events purge them by pattern.
- The Portal has one ArgoCD URL, so ArgoCD application health in `/api/architecture` is attributed to the default cluster only. A non-default cluster's topology is derived from that cluster's own workload list, and nodes with no such evidence stay `unknown` rather than borrowing the central ArgoCD's health.

#### Team namespace mappings per cluster (`D-TEAM-MAPPING-CLUSTER`, fail-closed)

The static `teamMappings` in `portal/config/role-filter.json` used to be cluster-agnostic: a team mapped to namespace `X` on the primary passed the visibility check for `X` on every registered cluster, and the cluster-aware read routes expose real pod, event and resource data there. A mapping entry now carries an optional `clusters` list (cluster ids, or `["*"]`):

- On the default cluster (`primary`) behavior is unchanged; entries without `clusters` keep applying to it.
- On any other cluster a mapping applies only if its `clusters` list names that cluster or contains `*`. Otherwise the team gets no static namespaces there (the read routes answer `403 ACCESS_NOT_GRANTED`).
- `narwhal.io/team` label ownership is read from the requested cluster's own namespace list and is not affected by `clusters`.
- `cluster-admin` is unchanged. `getUserScope` (write authorization) stays primary-only.
- Validation: `clusters` must be an array whose entries are `*` or match the cluster id pattern; a mapping that violates this is kept as a primary-only mapping (its `clusters` is treated as absent) and an error is logged; every other mapping and team is unaffected. This cannot widen access, because `clusters` only adds clusters and never restricts primary. Other structural errors (invalid JSON, or a `null` mapping entry) still drop the whole config; a string or number entry is ignored and grants nothing. Cost: the team silently has no static access on the other cluster until the typo is fixed.

Production registers only the primary cluster today, so no live user's access changes. Cost: a team that needs another cluster must be listed explicitly; the escape hatch is `clusters: ["*"]` or labelling that cluster's namespaces.

#### Config and policy reads (Portal 360-S4)

`GET /api/settings/certs`, `GET /api/settings/policies`, `GET /api/governance/rbac` and `GET /api/domain/policies` accept `?cluster_id=` with the same contract as above (400 for a malformed or unregistered id, 503 for an unconfigured cluster, no primary fallback, cluster resolved before any cache read, no `cluster_id` or `primary` unchanged).

- The first three are `cluster-admin` only, so the role gate runs first and a non-admin gets `403` on every cluster whatever the team mapping says (no registry probing); `clusters` mappings do not apply to them. `GET /api/domain/policies` applies the requested cluster's effective scope, so per-cluster team mappings apply (a team without a `clusters` entry for the cluster gets `403 ACCESS_NOT_GRANTED`; an unknown or unconfigured cluster is 400/503 instead of the route's generic "unavailable" 503 envelope).
- Non-default clusters cache under `cluster:{id}:k8s:certs`, `cluster:{id}:k8s:kyverno`, `cluster:{id}:k8s:rbac` and `cluster:{id}:governance:rbac:v2`; `cluster.changed` purges them by pattern (`k8s:rbac` also on `iam.changed`). `domain:policies:v2:{scopeFingerprint}` needs no new builder: the fingerprint already embeds the cluster id (`D-DOMAIN-POLICY-CLUSTER`).
- `getRbacBindings`, `getClusterRoles`, `getRoles`, `getCertificates` and `getKyvernoPolicies` take an optional cluster id. The development-only fixture roles that `getClusterRoles`/`getRoles` return on a fetch failure apply to the default cluster only (see reader errors below).
- **Reader errors (`D-READER-UNAVAILABLE`):** these five readers distinguish "the API answered with an empty list" from "the read failed". A failed read (HTTP 401/403/5xx, network, or one list of a two-list fan-out failing) throws `K8sReaderUnavailableError` (a deregistration race still throws `K8sClusterContextError`); it is never cached, so a later success is not masked, while a genuine empty 200 still returns and caches `[]`. A `404` on the cert-manager or Kyverno API group is "not installed" (an empty answer) only when the group discovery probe `/apis/<group>` also returns a Kubernetes `Status` `NotFound` (`D-NOT-INSTALLED`); a body-less 404, or a 404 while the group probe succeeds or fails, throws `K8sReaderUnavailableError`, and the RBAC readers never treat 404 as "not installed". That empty answer is cached for at most 30 seconds so a later install shows up quickly. The three admin routes map the error to `503 {"error":"upstream unavailable","cluster_id":"<id>"}` (no upstream text); `/api/domain/policies` returns its typed `unavailable` envelope with no items and 503. This applies to the primary cluster too: a broken primary credential is now 503/unavailable instead of an empty list. The development fixture roles on the default cluster are the one remaining fallback.
- Certificate renewal (`POST /api/settings/certs/renew`) and its cache invalidation stay primary-only.

Deliberately not migrated: `POST /api/namespaces` (a mutation: opens a GitOps pull request; cross-cluster mutations need their own design), `dr/restore-preflight` and `storage/pvc-expansion-preflight` (still reject any non-primary cluster), routes that also call Prometheus or ArgoCD (`/api/nodes/[name]`, `/api/governance/resources`, `/api/governance/distribution`, `/api/events`, which wait for the fleet-topology decision), `/api/pods` (calls the Kubernetes API directly, not through `k8s-client.ts`), `/api/settings/effective-permissions` and `/api/settings/role-mappings/preflight` (read the primary namespace list against cluster-agnostic config), and the other `k8s-client.ts` readers and routes, which still read the primary cluster.

### Rotation and removal

For rotation, before the 24-hour TokenRequest expires, export the same `CLUSTER_ID` again, replace the mounted token file (or, for env-only refs, the secret-store values and restart through the approved deployment path), and run Portal preflight. With a `tokenFile` ref no Portal restart is needed (verified by unit test against a mock API server, not on a live fleet). There is **no automatic renewal path**; this procedure is a manual, operator-owned rotation runbook, not an implemented controller. For emergency invalidation, delete/recreate the ServiceAccount only after coordinating the impact on the local Portal connection. A live rotation run remains unverified.

For removal, first remove the cluster from the Portal registry, remove its secret-store values, then remove its Portal RBAC only when that cluster no longer serves any Portal. Never delete the shared `narwhal-portal` binding from a still-managed cluster merely because another cluster was removed.

## Multi-cluster readiness audit

This is an evidence-based inventory of the current single-cluster footprint. It is not a promise that changing one variable creates a fleet.

| Area | Current assumption | Multi-cluster follow-up |
| --- | --- | --- |
| `scripts/cluster/02-init-cluster.sh` | Bootstrap is explicitly `master-1`; it writes local/admin kubeconfigs, VIP-specific configs, join commands, and one cluster's pod/service CIDRs. | Parameterize cluster identity, topology inventory, endpoint, and CIDRs at provisioning time; stamp the identity ConfigMap after API availability. |
| `scripts/cluster/02-join-worker.sh` | Reads the one join command delivered by the bootstrap control plane. | Feed a selected cluster inventory and per-cluster join artifact; keep workers unable to cross-join. |
| `scripts/cluster/02-join-control-plane.sh` | Consumes one control-plane join command/certificate key and assumes the initial control plane. | Carry per-cluster endpoint/cert artifacts and prohibit accidental reuse across clusters. |
| `scripts/cluster/03-cni-install.sh`, `04-addons.sh`, `06-phase2-start.sh` through `15-narwhal-portal.sh` | Run from one master using `/home/vagrant/.kube/config-local`; the phase order has one platform instance. | Introduce an inventory-driven per-cluster runner, explicit context guard, and a central-vs-member component classification. |
| `scripts/cluster/13-2-narwhal-portal-bindings.sh` | Mints one token into the local Portal secret and hardcodes one `K8S_API_SERVER`/`CLUSTER_NAME`. | Remains the current-cluster bootstrap path; this pass adds an explicit per-cluster exporter instead of changing it into a cross-cluster secret distributor. |
| `scripts/cluster/13-argocd.sh`, `14-gitops-bootstrap.sh` | Configure and push one in-cluster ArgoCD/Gitea installation. | Decide fleet topology (central ArgoCD vs per-cluster ArgoCD) and namespace/project isolation before adding cross-cluster credentials. |
| `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml` | Defines exactly one local Portal ServiceAccount/ClusterRoleBinding and injects a single global secret. | Keep the RBAC source of truth, but add a dedicated secret-manager or Portal credential delivery mechanism for multiple named env vars; do not put member-cluster tokens in Git. |

The proof-of-concept implementation is the exporter, not a bootstrap rewrite. It lets an operator package cluster N with the exact existing portal RBAC while preserving a non-secret registration record. Parameterizing the full bootstrap, Portal multi-cluster reads, aggregated health/ArgoCD status, tenant scoping beyond the per-cluster team mappings above, offline fleet replay, and failure isolation require a live multi-cluster environment and are still open.

## Static verification boundary

Static checks establish that the exporter exists, uses restrictive file permissions, references the canonical binding, and preserves Portal credential references rather than secrets. They cannot establish API reachability, CA trust, token authorization, credential rotation, or isolation when one member API is down. Those require the issue's T2/T3 environment with at least three live clusters.
