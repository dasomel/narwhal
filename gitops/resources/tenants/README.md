# Tenant namespaces

One file per requested namespace, grouped by team:

```text
resources/tenants/<team>/<namespace>.yaml
```

**Nothing here is written by hand in normal operation.** The portal opens a pull
request against this directory when a developer requests a namespace; a human
approves it; ArgoCD applies it. That path exists because the portal's Gitea
identity (`portal-gitops`) is deliberately absent from the `main` push whitelist,
so a pull request is the only way it can change this repository.

## What a tenant file must contain

- a `Namespace` carrying `narwhal.io/team: <team>` — this label is the source of
  truth for ownership. The portal filters its views by it and the RoleBinding
  below is what turns it into actual permission.
- a `RoleBinding` granting `developer-workload-admin` to `oidc:<team>` in that
  namespace. The cluster-wide `developer` role is read-only by design (see
  `resources/rbac-policies.yaml`), so without this binding the team can see the
  namespace and change nothing in it.
- a `ResourceQuota`. A namespace with no quota can starve the others; `dev` is
  the worked example.
- optional `narwhal.io/otlp-ingest: "true"` on the `Namespace` labels if workloads in
  that namespace need to send OTLP traces (`4317`/`4318`) to `k8s-monitoring-alloy-logs`.
  `alloy-logs-ingress-policy` blocks OTLP ingest from un-opted namespaces so arbitrary pods
  cannot flood the shared log collector, and omits HBONE `15008` on the opt-in rule so
  ambient senders cannot tunnel to `:12345`. Tenant namespaces that send traces must NOT
  be ambient-enrolled for now (`istio.io/dataplane-mode: none`, as `dev` uses); ambient
  tenant ingest is follow-up work requiring an OTLP-scoped L4 `AuthorizationPolicy` and a
  check that the collector still sees the sender pod IP (see
  `docs/common/unified-observability-contract.md`).

## What the gate enforces (R474)

The `tenants` Application syncs this directory under AppProject `platform`, whose
cluster-scoped whitelist includes `ClusterRole`, `ClusterRoleBinding`, `Namespace` and
webhook configurations, so ArgoCD itself would apply a `ClusterRoleBinding` from a tenant
file. `scripts/test/lib/check-tenant-namespace-contract.py` (R474, `make test`) is the
static control. The portal generator (`tenantManifest()` in `portal/src/lib/gitea.ts`)
emits exactly three kinds, and the check renders that template, so generator drift fails
the gate loudly (the kinds, role, fields and label allow-list are pinned in the checker):

- only `Namespace`, `RoleBinding` and `ResourceQuota`; one `Namespace` per file, named
  like the file and starting with `dev-` (the portal's self-service rule), not a listed platform
  namespace and not used by another tenant file;
- every other object is in that namespace; the directory `<team>` equals the
  `narwhal.io/team` label;
- exactly one `RoleBinding` named `developer-workload-admin`, `roleRef` `ClusterRole`
  `developer-workload-admin`, subjects exactly one `Group` `oidc:<team>`;
- at least one `ResourceQuota`; exact `apiVersion` per kind; Namespace labels only the
  generator's plus `narwhal.io/otlp-ingest: "true"` and `pod-security.kubernetes.io/enforce`
  (`baseline` or `restricted`); no extra fields or annotations other than `sync-wave`; no
  duplicate YAML keys;
- nothing else in the directory: ArgoCD also loads `.yml` and `.json`; no symlinks.

`LimitRange` and `NetworkPolicy` are not emitted by the portal, so they are rejected until
the generator emits them. The gate also fails if the `tenants` Application stops scanning
`resources/tenants` with `recurse: true`. The reserved-namespace list (derived from the repo plus `cilium-secrets` and
`nfs-quota-agent`) is a backstop; the `dev-` prefix is the guarantee. It does not replace review: it removes
cluster-scoped privilege from what a reviewer has to catch.

## Removal is deletion of the file

The Application syncing this directory runs with `prune: true`, so deleting a
file deletes the namespace and everything in it. That is the offboarding path,
and the reason it is safe enough to leave on is that `main` requires a reviewed
pull request — the destructive step cannot happen without someone approving it.
