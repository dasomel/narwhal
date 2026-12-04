/**
 * Domain API — Policy — 376-S1. Additive read route; GET /api/settings/policies
 * (raw Kyverno shape, cluster-admin only) is untouched. See
 * src/lib/domain/policy-read.ts for the projection and its D-ids, and
 * src/lib/domain/envelope.ts for the shared envelope.
 *
 * D1: the cache stores the already scope-filtered, projected items under a
 * scope-fingerprinted key (cacheKeys.domainPolicies), never the raw policy list,
 * so a cache hit cannot cross tenants. The raw inventory underneath
 * (getKyvernoPolicies) is cluster-wide state and is only ever filtered here.
 *
 * D2: an empty unfiltered inventory is reported as capability "unavailable" and is
 * not cached (Kyverno not installed and "no policies" are not told apart here). A
 * thrown error (scope lookup, cache or inventory) is the same: a typed envelope
 * with capability "unavailable", no items, HTTP 503. Auth failures keep their
 * 401/403.
 *
 * D-READER-UNAVAILABLE (360): getKyvernoPolicies no longer swallows read failures
 * into []; a 401/403/5xx/network failure arrives here as K8sReaderUnavailableError
 * and takes the same thrown-error path (unavailable envelope, 503, nothing cached).
 *
 * D-DOMAIN-POLICY-CLUSTER (360-S4): ?cluster_id= selects the cluster (absent = default,
 * unchanged). An unknown/malformed id is 400 and an unconfigured one 503 (never the generic
 * "unavailable" 503 envelope, never a primary fallback): the scope lookup resolves the cluster
 * before any cache read. No new cache builder: domainPolicies is keyed by scope.fingerprint,
 * which already carries the cluster id (scopeFingerprint), so entries are per cluster and the
 * default key is unchanged. Cost: the isolation rests on the fingerprint, so the multicluster
 * test pins it. Escape hatch: a `domainPoliciesForCluster` builder if the fingerprint changes.
 *
 * D-EVIDENCE-PARTIAL (#365): violation/exception evidence (getKyvernoPolicyEvidence) is read after the
 * inventory. If that reader fails (K8sReaderUnavailableError, e.g. the SA lacks the new list verbs
 * during a rollout) the policies are still served with null counts and state "unknown" (never zero
 * violations) and capability "partial", cached only briefly (D-PARTIAL-CACHE). Same for a not-installed
 * PolicyReport API and a truncated list (counts are then lower bounds, a non-zero count still reads violating). Only an inventory failure is the 503 unavailable envelope. Cost: a broken evidence read
 * is a degraded 200, not a 503; `degraded` and capability.detail say so. Escape hatch: rethrow here.
 * The evidence is additive (`items[].evidence`); the existing fields are unchanged.
 */
import { NextRequest, NextResponse } from "next/server"
import { resolveCorrelationId } from "@/lib/operation-context"
import { auth } from "@/lib/auth"
import { requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { getKyvernoPolicies, getKyvernoPolicyEvidence, K8sReaderUnavailableError, type KyvernoPolicyEvidenceSource } from "@/lib/k8s-client"
import { clusterContextErrorResponse, clusterTail, parseClusterId } from "@/lib/cluster-request"
import { buildDomainEnvelope, deriveDomainCapability } from "@/lib/domain/envelope"
import {
  FIXTURE_POLICIES,
  projectPoliciesForScope,
  type PolicyDomainObject,
} from "@/lib/domain/policy-read"

export const dynamic = "force-dynamic"

interface CachedPolicies {
  items: PolicyDomainObject[]
  cachedAt: string
  /** Set on a short-TTL partial entry (D-PARTIAL-CACHE); a hit then stays partial with this detail. */
  partialDetail?: string
}

// D-PARTIAL-CACHE (#365): a partial result (evidence 403, truncated list, API not installed) is cached for
// 10 s so a persistent condition does not re-list the cluster on every request; the full result keeps its
// normal TTL. The entry carries the partial detail, so a hit is never served as supported. Cost: a fixed
// RBAC or a fixed cap shows up within 10 s, not at once. Escape hatch: set the constant to 0 and skip cacheSet.
const PARTIAL_CACHE_TTL_SECONDS = 10

export async function GET(request: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const now = new Date()
  const correlationId = resolveCorrelationId(request)

  const parsedCluster = parseClusterId(request.nextUrl.searchParams)
  if ("error" in parsedCluster) return parsedCluster.error
  const { clusterId } = parsedCluster

  try {
    const resolved = await requireEffectiveScope(session, clusterId)
    if ("denied" in resolved) return resolved.denied
    const { scope } = resolved

    if (request.nextUrl.searchParams.get("fixture") === "true") {
      // Fixtures go through the same scope filter, so the offline path cannot show more than the live one.
      const items = projectPoliciesForScope(FIXTURE_POLICIES, scope, now)
      const capability = deriveDomainCapability({ applicable: true, reachable: true, complete: true, source: "fixture" })
      return withScopeHeader(NextResponse.json(buildDomainEnvelope({ items, capability, correlationId, now })), scope)
    }

    const key = cacheKeys.domainPolicies(scope.fingerprint)
    const cached = await cacheGet<CachedPolicies>(key)
    if (cached) {
      const cacheAgeSeconds = Math.max(0, Math.round((now.getTime() - new Date(cached.cachedAt).getTime()) / 1000))
      const capability = deriveDomainCapability({ applicable: true, reachable: true, complete: cached.partialDetail === undefined, source: "cache", detail: cached.partialDetail })
      return withScopeHeader(
        NextResponse.json(
          buildDomainEnvelope({ items: cached.items, capability, correlationId, now, asOf: new Date(cached.cachedAt), cacheAgeSeconds }),
        ),
        scope,
      )
    }

    const inventory = await getKyvernoPolicies(...clusterTail(clusterId))
    if (inventory.length === 0) {
      const capability = deriveDomainCapability({
        applicable: true,
        reachable: false,
        complete: false,
        source: "live-probe",
        detail: "no Kyverno policy data returned",
      })
      return withScopeHeader(NextResponse.json(buildDomainEnvelope({ items: [], capability, correlationId, now })), scope)
    }

    let source: KyvernoPolicyEvidenceSource | null = null
    let evidenceDetail: string | undefined
    try {
      source = await getKyvernoPolicyEvidence(...clusterTail(clusterId))
      if (source.reports === null) evidenceDetail = "PolicyReport API not installed; violation evidence unavailable"
      else if (source.truncated) evidenceDetail = "policy evidence list truncated; violation counts may be incomplete"
    } catch (err) {
      if (!(err instanceof K8sReaderUnavailableError)) throw err
      evidenceDetail = "policy violation evidence could not be read"
    }

    const items = projectPoliciesForScope(inventory, scope, now, source)
    const capability = deriveDomainCapability({
      applicable: true,
      reachable: true,
      complete: evidenceDetail === undefined,
      source: "live-probe",
      detail: evidenceDetail,
    })
    await cacheSet(
      key,
      { items, cachedAt: now.toISOString(), ...(evidenceDetail === undefined ? {} : { partialDetail: evidenceDetail }) } satisfies CachedPolicies,
      evidenceDetail === undefined ? cacheTtl("domainPolicies") : PARTIAL_CACHE_TTL_SECONDS,
    )
    return withScopeHeader(NextResponse.json(buildDomainEnvelope({ items, capability, correlationId, now })), scope)
  } catch (err) {
    const mapped = clusterContextErrorResponse(err, clusterId)
    if (mapped) return mapped
    console.error("[api/domain/policies]", err)
    const capability = deriveDomainCapability({
      applicable: true,
      reachable: false,
      complete: false,
      source: "live-probe",
      detail: "policy data could not be read",
    })
    return NextResponse.json(buildDomainEnvelope({ items: [], capability, correlationId, now }), { status: 503 })
  }
}
