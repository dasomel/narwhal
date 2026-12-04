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
 */
import { NextRequest, NextResponse } from "next/server"
import { resolveCorrelationId } from "@/lib/operation-context"
import { auth } from "@/lib/auth"
import { requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { getKyvernoPolicies } from "@/lib/k8s-client"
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
}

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
      const capability = deriveDomainCapability({ applicable: true, reachable: true, complete: true, source: "cache" })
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

    const items = projectPoliciesForScope(inventory, scope, now)
    await cacheSet(key, { items, cachedAt: now.toISOString() } satisfies CachedPolicies, cacheTtl("domainPolicies"))
    const capability = deriveDomainCapability({ applicable: true, reachable: true, complete: true, source: "live-probe" })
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
