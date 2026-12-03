# Domain API — Policy and Permissions (376-S1)

Additive read routes under `/api/domain/*` (issue #376). The legacy routes
(`/api/settings/policies`, `/api/settings/effective-permissions`) are unchanged. The contract
source of truth is the TypeScript projection plus the shared envelope in
`src/lib/domain/envelope.ts`; a root JSON schema for these two routes is a follow-up, not part of
this slice.

## Shared envelope

```ts
interface DomainEnvelope<T> {
  schemaVersion: "1.0"
  generatedAt: string
  correlationId: string            // echoes X-Correlation-Id, else minted
  freshness: { asOf: string; source: "registry" | "live-probe" | "cache" | "fixture"; cacheAgeSeconds: number | null }
  capability: { status: "supported" | "partial" | "unavailable" | "not-applicable"; source: string; detail?: string }
  degraded: boolean                // true for partial / unavailable
  items: T[]
}
```

The Cluster/Fleet route (`/api/domain/clusters`) keeps its own shape (`clusters` instead of `items`,
per-item freshness); see `D1` in `envelope.ts`.

Both routes below: 401 without a session, `?fixture=true` serves offline fixtures (no cluster, no
cache; still authenticated and, for policies, still scope-filtered). `X-Narwhal-Scope` is set on
policies responses (fixture included); on permissions it is forwarded from the wrapped route (when present) on the
live path only, so the permissions fixture path does not set it.

## GET /api/domain/policies

Kyverno policy inventory, filtered to the caller's effective scope.

- 403 when the caller has no effective scope.
- A caller whose effective scope is all namespaces (`"*"`: cluster-admin, or a team mapping that
  grants all namespaces) sees every policy, cluster-scoped included; anyone else sees only namespaced
  policies in their namespaces (`D2`, `policy-read.ts`).
- Failure: a scope-lookup, cache or inventory error returns a typed envelope with capability
  `unavailable`, no items, HTTP 503 (auth failures keep 401/403).
- Item: `id`, `name`, `scope`, `namespace`, `enforcement` (`Enforce|Audit|Mixed|Disabled|unknown`),
  `ready`, `state`, `ruleCount`, `title`, `description`, `category`, `severity`, `resource`. No rule
  bodies, match/exclude blocks, excluded namespaces or spec digests.
- `state` is `unknown` until a PolicyReport/Git-drift source is wired (`D1`, `policy-read.ts`).
- Cache: `domain:policies:v1:{scopeFingerprint}`, 30 s; an unavailable result is never cached.
- Capability: `unavailable` when no policy data comes back (Kyverno absent or unreadable are not
  distinguishable at the k8s client seam, `D2`, `route.ts`).

## GET /api/domain/permissions

The caller's own authorization chain, projected from `/api/settings/effective-permissions`.

- Own chain only; there is no user parameter.
- Auth only, no access gate: a caller with no scope gets capability `partial` and an empty view,
  which is the "why is my portal empty" diagnosis (`D1`, `route.ts`).
- Item (`id: "self"`): `identity`, `claimStatus`, `fellBackToGuest`, `mappedTeams`, `namespaces`
  (with `via`/`owner`), `allNamespaces`, `argocdProjects`. The legacy `configured` block and raw
  `claims.groups` are not projected (`D1`, `permissions-read.ts`).
- Failure: a non-ok wrapped response is never parsed as permissions. 401/403 pass through; any other
  failure or a throw is a typed `unavailable` envelope, no items, HTTP 503 (`D4`, `route.ts`).
- Not cached (`D2`, `route.ts`): the body is bound to the caller's identity.
