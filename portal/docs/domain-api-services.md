# Domain API — Service/Application (376-S2)

Additive read route under `/api/domain/*` (issue #376). The legacy `/api/catalog` is unchanged and
is not retrofitted (`D1`, `src/lib/domain/service.ts`). The contract source of truth is the
TypeScript projection (`ServiceDomainObject`) plus the shared envelope in
`src/lib/domain/envelope.ts` (see `domain-api-policy-permissions.md`). The root JSON Schema is
`schemas/domain-services-1.0.schema.json` with golden examples (supported, partial, unavailable)
under `schemas/examples/domain-services-1.0.*.response.json`; it is closed (`additionalProperties`
false), pinned to the TS types by R455 and validated against real route bodies by
`src/lib/domain/service-schema.test.ts` and the route test.

## GET /api/domain/services

ArgoCD Applications projected to services, filtered to the caller's effective scope.

- 401 without a session; 403 when the caller has no effective scope.
- Visibility is the destination namespace, exact match against the caller's effective namespaces
  (all for cluster-admin). The ArgoCD project is not an alternative grant, and `team-a` never
  matches `team-a-extra` (`D2`, `service.ts`). Unlike `/api/catalog`, an app visible there by project
  alone can be absent here.
- This route serves the default (in-cluster) cluster only (`D-SERVICE-DEST-CLUSTER`, fail closed): an
  Application is included only when its destination is `https://kubernetes.default.svc` or the name
  `in-cluster`. Remote-cluster apps are excluded for everyone, cluster-admin included, and are not
  counted anywhere a non-admin can see.
- An Application with a missing or empty `destination.namespace` is cluster-scoped
  (`D-SERVICE-CLUSTER-SCOPED`): visible to cluster-admin only, `namespace` null, `id` = the app name.
  There is no fallback to the ArgoCD control-plane namespace.
- `?fixture=true` serves offline fixtures (no ArgoCD, no cache); still authenticated, scope-filtered and
  role-filtered for deep-links, like the live path.
- `X-Narwhal-Scope` is set on 200 responses; the 503 failure envelope carries no scope header.
- `X-Correlation-Id` is echoed when well-formed (`[A-Za-z0-9._-]{1,128}`, shared `resolveCorrelationId`), else a new one is minted, as on the policies and permissions routes (`D6`; `/api/domain/clusters` still echoes the raw header until its sibling PR merges).

### Item

| Field | Type | Notes |
|---|---|---|
| `id` | string | `{namespace}/{name}`; the bare name for a cluster-scoped app |
| `name`, `namespace` | string; string or null | Application name; destination namespace (null for a cluster-scoped app) |
| `team` | string or null | Team mapped to the namespace in `role-filter.json`; null when unmapped |
| `sync` | `Synced`, `OutOfSync`, `Unknown` | Closed enum (`D3`) |
| `health` | `Healthy`, `Progressing`, `Degraded`, `Suspended`, `Missing`, `Unknown` | Closed enum (`D3`) |
| `lastDeploy` | `{ revision, deployedAt }` or null | First 7 characters of the revision from the last history entry, falling back to the last operation's `syncResult.revision`, then `status.sync.revision`. `revision` is null for a multi-source app, which has no single revision (it records `revisions`) |
| `links` | `{ tool, label, url }[]` | OSS deep-links (below) |
| `resource` | `EventResource` | `kind: "Application"` |

No `repoURL`, source path, resource list, annotation, operation message or other raw ArgoCD/Kubernetes
field is projected.

### Deep-links

Built from `PLATFORM_TOOLS` (`src/lib/tools.ts`), so the host follows `CLUSTER_BASE_DOMAIN`; only the
per-app path lives in `service.ts` (`D4`): ArgoCD `/applications/{name}`, Grafana
`/dashboards?query={name}` (a search, since config has no per-app dashboard uid). Only tools the
caller's role may see are linked, so a viewer gets no ArgoCD link. The registry has no Tempo entry,
so no Tempo link is emitted until one is registered.

### Capability and failure

| Status | When | HTTP |
|---|---|---|
| `supported` | ArgoCD answered and every Application visible to the caller has a known sync and health status. An empty list is a legitimate empty view | 200 |
| `partial` | ArgoCD answered but some of the caller's Applications lack a sync or health status, or carry an unknown value (`D5`); those read `Unknown`. Not cached. Other tenants' apps never count | 200, `degraded: true` |
| `unavailable` | ArgoCD could not be read (detail "ArgoCD could not be read", or "ArgoCD credential <reason>" when the ArgoCD token is missing, empty or rejected, D-382-7) or the scope lookup failed (detail "scope unavailable"); typed envelope, no items, error text not echoed | 503, `degraded: true` |

ArgoCD is read with `getArgoAppsOrThrow`, because `getArgoApps` turns every error into an empty
list and would make "ArgoCD down" look like "no services" (`D2`, `route.ts`).

- Cache: `domain:services:v1:{scopeFingerprint}`, 15 s; stores the already scope-filtered projection,
  never the raw list; partial and unavailable results are never cached (`D1`, `D3`, `route.ts`).

Decision ids: `D1`-`D5` (`service.ts`, `route.ts`), `D-SERVICE-DEST-CLUSTER`, `D-SERVICE-CLUSTER-SCOPED`.
