# Domain API — Policy and Permissions (376-S1)

Additive read routes under `/api/domain/*` (issue #376). The legacy routes
(`/api/settings/policies`, `/api/settings/effective-permissions`) are unchanged. The contract
source of truth is the TypeScript projection plus the shared envelope in
`src/lib/domain/envelope.ts`, pinned by root JSON Schemas (see "Contract schemas" below).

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
  `ready`, `state`, `evidence`, `ruleCount`, `title`, `description`, `category`, `severity`,
  `resource`. No rule bodies, match/exclude blocks, excluded namespaces or spec digests.
- `evidence` (#365, additive): `status` (`collected|incomplete|not-installed|unavailable`),
  `driftChecked` (always `false`: GitOps drift is not collected yet, so `state` never reads `drifted`
  and `enforced`/`audit` mean "no violations seen", not "matches Git"), result counts
  `pass|fail|warn|error|skip` (null = not collected, never zero), per-rule counts `rules`, a bounded
  `sample` of failing resources (`kind`, `namespace`, `name` only; at most 10, `sampleTruncated`
  says more exist) and `exceptionsTotal`/`exceptionsActive`/`exceptionsUnsafe`/`exceptionsUnsafeReasons`/
  `exceptionsCovered`/`exceptionsEnforcementVerified`. `evidence` itself is optional in 1.0 (additive; older bodies without it validate) and
  this producer always sets it. Only results whose `source` is `kyverno` (legacy policies), `KyvernoValidatingPolicy`,
  `KyvernoImageValidatingPolicy` or `KyvernoMutatingPolicy` (policies.kyverno.io CEL policies, `D-KYV-CEL`), or absent are counted;
  ValidatingAdmissionPolicy and other engines are excluded (`D-REPORT-SOURCE`). Counts come from Kyverno
  `PolicyReport`/`ClusterPolicyReport` (`wgpolicyk8s.io/v1alpha2`); `violating` means `fail + error > 0`.
- Exceptions are Kyverno `PolicyException` (`kyverno.io/v2`, and `policies.kyverno.io/v1` projected to the same shape: scoped to its own
  namespace, `matchConditions` count as narrowing, every rule targeted) evaluated default-deny by
  `evaluatePolicyException`. Owner, reason, expiry and approver are read from the annotations
  `narwhal.io/exception-{owner,reason,expires-at,approved-by}`; an exception without them is counted
  but never active (`D-EXCEPTION-ANNOTATIONS`, `policy-evidence.ts`).
- Unsafe scope (`D-EXCEPTION-SCOPE`, Kyverno 1.18.1): the scope comes only from `spec.match`, never from the
  exception's own namespace. A match without a namespaces list applies to every namespace, a
  `namespaceSelector` cannot be evaluated statically, and a glob (`*`, `team-*`, `*` mixed with names) cannot
  be enumerated; all three are never active and are counted in `exceptionsUnsafe` with the reason
  (`cluster-wide`, `namespace-selector`, `wildcard`) in `exceptionsUnsafeReasons`. A bare `policyName` matches
  only a ClusterPolicy; a namespaced Policy needs the exact `ns/name`.
- An exception never masks a violation (`D-EXCEPTION-TARGET`): Kyverno writes `skip` for a resource it
  exempted, so any remaining `fail`/`error` was not exempted. A policy with `fail + error` > 0 is always
  `violating`, whatever its exceptions. `state` is `exception` only when the read is complete, the violation
  count is exactly zero and at least one active, safe exception targets the policy. `exceptionsCovered`
  (active, namespace-wide exceptions cover every rule, spec rules plus rules seen in reports, in every
  violating namespace; globbed `ruleNames` do not count) and `exceptionsUnsafe` are information only and never
  change `state`.
- Narrowing (`D-EXCEPTION-NARROWING`): an exception whose match uses `kinds`, `names`, `selector`,
  `operations`, `subjects`, `roles`, `clusterRoles`, or that uses `spec.conditions` or `podSecurity`, exempts
  only part of a namespace. It still counts as active but gives no namespace-wide cover in `exceptionsCovered`.
- Declared intent only (`D-EXCEPTION-GATE`): `exceptionsEnforcementVerified` (optional in the schema) is always
  `false`. Whether Kyverno honours PolicyExceptions depends on its `policyExceptions` feature gate and namespace
  setting, which the portal does not read (no RBAC on Kyverno's config). This repo's Kyverno chart currently
  leaves the gate disabled, so an `exception` state describes an object Kyverno may ignore.
- Approver (`D-EXCEPTION-APPROVER`): `narwhal.io/exception-approved-by` is self-asserted by whoever created the
  object. It is display metadata, not proof of approval.
- `exceptionsTotal` for a non-admin counts only exceptions in the caller's own namespaces; cluster-admin sees
  the full count (`D-EXCEPTION-COUNT-SCOPE`).
- `state` is `unknown` when the evidence read failed or the API is not installed (null counts), or when a
  truncated read saw zero failures (numeric lower bounds, `incomplete`); a truncated read that saw failures is
  `violating` (`D1`, `D-EVIDENCE-TRUNCATED`, `policy-read.ts`). With zero violations, `exception` also needs an
  active safe exception that targets one of the policy's rules (exact `ruleNames` match, or no `ruleNames`;
  `D-EXCEPTION-RULE-TARGET`).
- Evidence failure (`D-EVIDENCE-PARTIAL`, `route.ts`): the policies are still served with capability
  `partial`, `evidence.status` `unavailable`/`not-installed`/`incomplete` and, unless the list was only
  truncated, null counts and state `unknown`. A truncated list is flagged `evidence.status` `incomplete` and its counts are numeric lower bounds
  (what was seen): a non-zero count reads `violating`, zero seen failures reads `unknown`, and the state is
  never `exception` when violations exist. Needs the narwhal-portal ClusterRole list verbs on
  `clusterpolicyreports` and `policyexceptions` in both `kyverno.io` and `policies.kyverno.io` (`narwhal-portal-k8s.yaml`, R378/R397).
- Cache: `domain:policies:v2:{scopeFingerprint}`, 30 s; an unavailable result is never cached. A partial
  result is cached for 10 s only (`D-PARTIAL-CACHE`), with its partial detail stored, so a hit is served as
  `partial` and a persistent 403 or capped list is not re-listed on every request.
- Capability: `unavailable` when no policy data comes back (Kyverno absent or unreadable are not
  distinguishable at the k8s client seam, `D2`, `route.ts`).

## GET /api/domain/permissions

The caller's own authorization chain, projected from `/api/settings/effective-permissions`.

- Own chain only; there is no user parameter.
- Auth only, no access gate: a caller with no scope gets capability `partial` and an empty view,
  which is the "why is my portal empty" diagnosis (`D1`, `route.ts`).
- Item (`id: "self"`): `identity` (an empty `role` is reported as `guest`, `D-DOMAIN-ROLE-GUEST`, `permissions-read.ts`), `claimStatus`, `fellBackToGuest`, `mappedTeams`, `namespaces`
  (with `via`/`owner`), `allNamespaces`, `argocdProjects`. The legacy `configured` block and raw
  `claims.groups` are not projected (`D1`, `permissions-read.ts`).
- Failure: a non-ok wrapped response is never parsed as permissions. 401/403 pass through; any other
  failure or a throw is a typed `unavailable` envelope, no items, HTTP 503 (`D4`, `route.ts`).
- Not cached (`D2`, `route.ts`): the body is bound to the caller's identity.

## Contract schemas

- `../../schemas/domain-policies-1.0.schema.json` (`$id`
  `https://dasomel.github.io/narwhal/schemas/domain-policies-1.0.schema.json`) and
  `../../schemas/domain-permissions-1.0.schema.json` (`$id`
  `https://dasomel.github.io/narwhal/schemas/domain-permissions-1.0.schema.json`), JSON Schema
  2020-12, describe the envelope above plus `PolicyDomainObject` / `PermissionDomainObject`. Every
  object is closed (`D-DOMAIN-SCHEMA-STRICT`), so a newly emitted field must be added to the schema
  in the same change.
- `D-DOMAIN-SCHEMA-ENVELOPE-DUP`: the shared envelope definitions are duplicated in both schemas
  rather than `$ref`-ed from a third file, because the strict validators resolve only same-file
  `#/$defs` refs. R454 compares both copies to each other and to `envelope.ts`. Escape hatch:
  extract `schemas/domain-envelope-1.0.schema.json` once the validators support cross-file `$ref`.
- `D-DOMAIN-SCHEMA-UNAVAILABLE`: the typed `unavailable` envelope (HTTP 503 on a failure; policies also returns it with HTTP 200 for an empty inventory) has the success shape
  (`capability.status: "unavailable"`, `degraded: true`, `items: []`). The validators' keyword
  subset has no conditionals, so that coupling is pinned by the golden unavailable examples and the
  route tests, not by the schema.
- Golden examples (`../../schemas/examples/domain-{policies,permissions}-1.0.{supported,partial,unavailable}.response.json`)
  are hand-written. The policies route does not emit `partial` today (its capability is `supported`
  or `unavailable`); the `partial` example documents the envelope vocabulary. The permissions route
  emits `partial` for a caller with no effective scope.
- **Vitest**: `src/lib/domain/envelope-schema.test.ts` validates the golden files and the fixture
  projections (the supported fixture envelope equals its golden file) and rejects a mutated
  `schemaVersion`, a missing required field, an unknown field, a wrong enum and a wrong type; the two
  route tests validate real bodies (fixture, live, cache hit, empty inventory / no scope, 503). The
  validator is `contract-schema.testutil.ts` (`D-DOMAIN-SCHEMA-VALIDATOR`).
- **R454** (`scripts/test/lib/check-domain-policy-permissions-contract.py`, in
  `regression-check-kakao.sh`): pins `$id`/version, validates the golden files, and compares the
  schemas' required fields, properties, field types/nullability and enums with the TS types;
  `--mutation-verify` runs 78 mutations. It also pins array element types (`items` must be the TS
  element's primitive type or a `$ref` to its definition) and a fixed table of `minimum`/`minLength`
  constraints TS cannot express (`D-DOMAIN-CONSTRAINTS`).
