/**
 * Domain API — Service/Application — 376-S2. Additive read route; GET
 * /api/catalog (legacy shape) is untouched. See src/lib/domain/service.ts for the
 * projection and its D-ids, and src/lib/domain/envelope.ts for the envelope.
 *
 * D1: the cache stores the already scope-filtered, projected items under a
 * scope-fingerprinted key (cacheKeys.domainServices), never the raw Application
 * list, so a cache hit cannot cross tenants.
 *
 * D2: ArgoCD reachability is read with getArgoAppsOrThrow, not getArgoApps (which
 * swallows every error into []), so "ArgoCD down" is distinguishable from "no
 * apps". A throw is a typed envelope with capability "unavailable", no items,
 * HTTP 503; auth failures keep 401/403. An empty list from a reachable ArgoCD is
 * a legitimate, supported, empty view.
 *
 * D3: capability "partial" (some Applications lack sync/health status) is served
 * but never cached, so a transient gap is not pinned for the TTL.
 */
import { NextRequest, NextResponse } from "next/server"
import { randomUUID } from "crypto"
import { auth } from "@/lib/auth"
import { requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { getArgoAppsOrThrow } from "@/lib/argocd"
import { getTeamMappings } from "@/lib/role-filter"
import { getToolsForRole } from "@/lib/tools"
import type { UserRole } from "@/lib/auth"
import { buildDomainEnvelope, deriveDomainCapability } from "@/lib/domain/envelope"
import { isAppStatusComplete, projectServicesForScope, type ServiceDomainObject } from "@/lib/domain/service"
import { FIXTURE_SERVICE_APPS, FIXTURE_SERVICE_TEAMS, FIXTURE_SERVICE_TOOLS } from "@/lib/domain/service.fixtures"

export const dynamic = "force-dynamic"

interface CachedServices {
  items: ServiceDomainObject[]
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
      const items = projectServicesForScope(FIXTURE_SERVICE_APPS, scope, FIXTURE_SERVICE_TEAMS, FIXTURE_SERVICE_TOOLS)
      const capability = deriveDomainCapability({ applicable: true, reachable: true, complete: true, source: "fixture" })
      return withScopeHeader(NextResponse.json(buildDomainEnvelope({ items, capability, correlationId, now })), scope)
    }

    const key = cacheKeys.domainServices(scope.fingerprint)
    const cached = await cacheGet<CachedServices>(key)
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

    const apps = await getArgoAppsOrThrow()
    const role = (session.user?.role ?? "viewer") as UserRole
    const items = projectServicesForScope(apps, scope, getTeamMappings(), getToolsForRole(role))
    const complete = apps.every(isAppStatusComplete)
    const capability = deriveDomainCapability({
      applicable: true,
      reachable: true,
      complete,
      source: "live-probe",
      ...(complete ? {} : { detail: "some Applications reported no sync or health status" }),
    })
    if (complete) {
      await cacheSet(key, { items, cachedAt: now.toISOString() } satisfies CachedServices, cacheTtl("domainServices"))
    }
    return withScopeHeader(NextResponse.json(buildDomainEnvelope({ items, capability, correlationId, now })), scope)
  } catch (err) {
    console.error("[api/domain/services]", err)
    const capability = deriveDomainCapability({
      applicable: true,
      reachable: false,
      complete: false,
      source: "live-probe",
      detail: "ArgoCD could not be read",
    })
    return NextResponse.json(buildDomainEnvelope({ items: [], capability, correlationId, now }), { status: 503 })
  }
}
