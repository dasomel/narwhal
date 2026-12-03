# Domain API — Service/Application (376-S2)

Additive read route under `/api/domain/*` (issue #376). The legacy `/api/catalog` is unchanged and
is not retrofitted (`D1`, `src/lib/domain/service.ts`). The contract source of truth is the
TypeScript projection (`ServiceDomainObject`) plus the shared envelope in
`src/lib/domain/envelope.ts` (see `domain-api-policy-permissions.md`); a root JSON schema for this
route is a follow-up, not part of this slice.

## GET /api/domain/services

ArgoCD Applications projected to services, filtered to the caller's effective scope.

- 401 without a session; 403 when the caller has no effective scope.
- Visibility is the destination namespace, exact match against the caller's effective namespaces
  (all for cluster-admin). The ArgoCD project is not an alternative grant, and `team-a` never
  matches `team-a-extra` (`D2`, `service.ts`). Unlike `/api/catalog`, an app visible there by project
  alone can be absent here.
- `?fixture=true` serves offline fixtures (no ArgoCD, no cache); still authenticated and scope-filtered.
- `X-Narwhal-Scope` is set on 200 responses; the 503 failure envelope carries no scope header.
- `X-Correlation-Id` is echoed, else minted, as on the other domain routes.

### Item

| Field | Type | Notes |
|---|---|---|
| `id` | string | `{namespace}/{name}` |
| `name`, `namespace` | string | Application name; destination namespace |
| `team` | string or null | Team mapped to the namespace in `role-filter.json`; null when unmapped |
| `sync` | `Synced`, `OutOfSync`, `Unknown` | Closed enum (`D3`) |
| `health` | `Healthy`, `Progressing`, `Degraded`, `Suspended`, `Missing`, `Unknown` | Closed enum (`D3`) |
| `lastDeploy` | `{ revision, deployedAt }` or null | 7-char revision from the last history entry, falling back to the last operation |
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
| `supported` | ArgoCD answered and every Application has sync and health status. An empty list is a legitimate empty view | 200 |
| `partial` | ArgoCD answered but some Applications lack sync or health status (`D5`); those read `Unknown`. Not cached | 200, `degraded: true` |
| `unavailable` | ArgoCD (or the scope lookup) could not be read; typed envelope, no items, error text not echoed | 503, `degraded: true` |

ArgoCD is read with `getArgoAppsOrThrow`, because `getArgoApps` turns every error into an empty
list and would make "ArgoCD down" look like "no services" (`D2`, `route.ts`).

- Cache: `domain:services:v1:{scopeFingerprint}`, 15 s; stores the already scope-filtered projection,
  never the raw list; partial and unavailable results are never cached (`D1`, `D3`, `route.ts`).
