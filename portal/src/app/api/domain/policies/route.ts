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
 * D2: getKyvernoPolicies swallows fetch errors and returns [], so "Kyverno
 * absent/unreadable" and "no policies" are indistinguishable at this seam. An
 * empty unfiltered inventory is reported as capability "unavailable" and is not
 * cached. A thrown error (scope lookup, cache or inventory) is the same: a typed
 * envelope with capability "unavailable", no items, HTTP 503. Auth failures keep
 * their 401/403. Escape hatch: make the client report errors.
 */
import { NextRequest, NextResponse } from "next/server"
import { randomUUID } from "crypto"
import { auth } from "@/lib/auth"
import { requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { getKyvernoPolicies } from "@/lib/k8s-client"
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

function readCorrelationId(request: NextRequest): string {
  const inbound = request.headers.get("x-correlation-id")
  return inbound && inbound.trim().length > 0 ? inbound.trim() : randomUUID()
}

export async function GET(request: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const now = new Date()
  const correlationId = readCorrelationId(request)

  try {
    const resolved = await requireEffectiveScope(session)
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

    const inventory = await getKyvernoPolicies()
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
