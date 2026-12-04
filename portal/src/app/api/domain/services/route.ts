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
 * D3: capability "partial" (some of the CALLER'S Applications lack a known
 * sync/health status) is served but never cached, so a transient gap is not pinned
 * for the TTL. Completeness is computed over the scope-filtered apps only; another
 * tenant's incomplete app must not change this caller's capability or caching.
 *
 * D4: the scope-lookup failure and the ArgoCD failure are both typed 503s but carry
 * distinct fixed details ("scope unavailable" / "ArgoCD could not be read", or
 * "ArgoCD credential <reason>" for an ArgoCDCredentialError, D-382-7); the internal
 * error text is never echoed.
 *
 * D5: the fixture path applies the same role filtering to deep-links as the live path.
 *
 * D6: the inbound X-Correlation-Id goes through the shared resolveCorrelationId
 * (operation-context.ts): a malformed or oversized id is replaced by a minted one
 * instead of being echoed. The contract is schemas/domain-services-1.0.schema.json (R455).
 */
import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { requireEffectiveScope, withScopeHeader, type EffectiveScope } from "@/lib/scope"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { getArgoAppsOrThrow, ArgoCDCredentialError } from "@/lib/argocd"
import { getTeamMappings } from "@/lib/role-filter"
import { getToolsForRole } from "@/lib/tools"
import { resolveCorrelationId } from "@/lib/operation-context"
import type { UserRole } from "@/lib/auth"
import { buildDomainEnvelope, deriveDomainCapability } from "@/lib/domain/envelope"
import { filterAppsForScope, isAppStatusComplete, projectServiceDomain, projectServicesForScope, type ServiceDomainObject } from "@/lib/domain/service"
import { FIXTURE_SERVICE_APPS, FIXTURE_SERVICE_TEAMS, FIXTURE_SERVICE_TOOLS } from "@/lib/domain/service.fixtures"

export const dynamic = "force-dynamic"

interface CachedServices {
  items: ServiceDomainObject[]
  cachedAt: string
}

export async function GET(request: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const now = new Date()
  const correlationId = resolveCorrelationId(request)

  const role = (session.user?.role ?? "viewer") as UserRole

  let scope: EffectiveScope
  try {
    const resolved = await requireEffectiveScope(session)
    if ("denied" in resolved) return resolved.denied
    scope = resolved.scope
  } catch (err) {
    console.error("[api/domain/services] scope", err)
    return unavailable(correlationId, now, "scope unavailable")
  }

  try {
    if (request.nextUrl.searchParams.get("fixture") === "true") {
      // Fixtures go through the same scope filter, so the offline path cannot show more than the live one.
      const roleToolIds = new Set(getToolsForRole(role).map((t) => t.id))
      const fixtureTools = FIXTURE_SERVICE_TOOLS.filter((t) => roleToolIds.has(t.id))
      const items = projectServicesForScope(FIXTURE_SERVICE_APPS, scope, FIXTURE_SERVICE_TEAMS, fixtureTools)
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
    const visible = filterAppsForScope(apps, scope)
    const teams = getTeamMappings()
    const tools = getToolsForRole(role)
    const items = visible.map((a) => projectServiceDomain(a, teams, tools))
    const complete = visible.every(isAppStatusComplete)
    const capability = deriveDomainCapability({
      applicable: true,
      reachable: true,
      complete,
      source: "live-probe",
      ...(complete ? {} : { detail: "some Applications reported no known sync or health status" }),
    })
    if (complete) {
      await cacheSet(key, { items, cachedAt: now.toISOString() } satisfies CachedServices, cacheTtl("domainServices"))
    }
    return withScopeHeader(NextResponse.json(buildDomainEnvelope({ items, capability, correlationId, now })), scope)
  } catch (err) {
    console.error("[api/domain/services]", err)
    // D-382-7: a missing/rejected ArgoCD token says so, not "could not be read"
    // (the status stays 503; the envelope has no separate credential state).
    return unavailable(
      correlationId,
      now,
      err instanceof ArgoCDCredentialError ? `ArgoCD credential ${err.reason}` : "ArgoCD could not be read",
    )
  }
}

function unavailable(correlationId: string, now: Date, detail: string) {
  const capability = deriveDomainCapability({ applicable: true, reachable: false, complete: false, source: "live-probe", detail })
  return NextResponse.json(buildDomainEnvelope({ items: [], capability, correlationId, now }), { status: 503 })
}
