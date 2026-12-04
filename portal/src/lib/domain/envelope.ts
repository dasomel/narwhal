/**
 * Shared Domain API envelope — 376-S1.
 *
 * One wrapper for every read-only `/api/domain/*` list route added after the
 * Cluster/Fleet pilot (src/lib/domain/cluster.ts): `schemaVersion`,
 * `generatedAt`, `correlationId`, response-level `freshness`, a 4-state
 * `capability` for the data source, a derived `degraded` flag, and `items`.
 * Pure — no IO. Types are re-used from cluster.ts (not moved) so the pilot
 * route's wire shape is untouched.
 *
 * D1: cluster.ts keeps its own envelope `{schemaVersion, generatedAt,
 * correlationId, clusters}` with per-item freshness/capabilities and NO
 * response-level `freshness`/`capability`/`degraded`/`items`. It is NOT
 * re-expressed through DomainEnvelope here, because that would rename `clusters`
 * to `items` for a shipped route and pinned by schemas/domain-cluster-1.0.schema.json.
 * Cost: two envelope shapes coexist until a schema 2.0 of the cluster route.
 * Escape hatch: add a `clusters` -> `items` adapter at that version bump.
 *
 * D2: each domain schema carries the envelope definitions, pinned to this TS type by its
 * R-check: schemas/domain-policies-1.0.schema.json and schemas/domain-permissions-1.0.schema.json
 * (R454), schemas/domain-services-1.0.schema.json (R455). There is no separate envelope root
 * schema; the TS type stays the contract source of truth.
 */
import type { ClusterCapabilityStatus } from "@/types/cluster"
import type { DomainFreshness, DomainSourceKind } from "@/lib/domain/cluster"

export type DomainEnvelopeSchemaVersion = "1.0"

export const DOMAIN_ENVELOPE_SCHEMA_VERSION: DomainEnvelopeSchemaVersion = "1.0"

/** Same vocabulary as the cluster pilot: supported | partial | unavailable | not-applicable. */
export type DomainCapabilityStatus = ClusterCapabilityStatus

export interface DomainEnvelopeCapability {
  status: DomainCapabilityStatus
  source: DomainSourceKind
  detail?: string
}

export interface DomainEnvelope<T> {
  schemaVersion: DomainEnvelopeSchemaVersion
  generatedAt: string
  /** Echoes an inbound X-Correlation-Id, or a minted one. */
  correlationId: string
  freshness: DomainFreshness
  capability: DomainEnvelopeCapability
  /** True when the caller is not getting a complete, live view (capability partial or unavailable). */
  degraded: boolean
  items: T[]
}

export interface DeriveCapabilityInput {
  /** False when this domain does not exist for the caller/cluster at all. */
  applicable: boolean
  /** False when the backing source could not be read. */
  reachable: boolean
  /** False when the source answered but the view is incomplete. */
  complete: boolean
  source: DomainSourceKind
  detail?: string
}

/** Branch order: not-applicable wins, then unreachable, then incomplete, else supported. */
export function deriveDomainCapability(input: DeriveCapabilityInput): DomainEnvelopeCapability {
  const status: DomainCapabilityStatus = !input.applicable
    ? "not-applicable"
    : !input.reachable
      ? "unavailable"
      : !input.complete
        ? "partial"
        : "supported"
  return { status, source: input.source, ...(input.detail ? { detail: input.detail } : {}) }
}

export interface BuildEnvelopeOptions<T> {
  items: T[]
  capability: DomainEnvelopeCapability
  correlationId: string
  now: Date
  /** Defaults to capability.source. */
  freshnessSource?: DomainSourceKind
  cacheAgeSeconds?: number | null
  /** When serving a cached projection: when it was computed. Defaults to `now`. */
  asOf?: Date
}

export function buildDomainEnvelope<T>(opts: BuildEnvelopeOptions<T>): DomainEnvelope<T> {
  return {
    schemaVersion: DOMAIN_ENVELOPE_SCHEMA_VERSION,
    generatedAt: opts.now.toISOString(),
    correlationId: opts.correlationId,
    freshness: {
      asOf: (opts.asOf ?? opts.now).toISOString(),
      source: opts.freshnessSource ?? opts.capability.source,
      cacheAgeSeconds: opts.cacheAgeSeconds ?? null,
    },
    capability: opts.capability,
    degraded: opts.capability.status === "partial" || opts.capability.status === "unavailable",
    items: opts.items,
  }
}
