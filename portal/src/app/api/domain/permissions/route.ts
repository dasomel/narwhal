/**
 * Domain API — Permissions — 376-S1. Additive read route that WRAPS the existing
 * GET /api/settings/effective-permissions (one source of truth for the chain
 * Keycloak group -> role -> team -> namespace -> ArgoCD project) and projects its
 * body through src/lib/domain/permissions-read.ts. Own-chain only: there is no
 * user parameter, so one caller can never read another's permissions.
 *
 * D1: auth only, no requireSessionAccess gate — same as the wrapped route. A caller
 * with no effective scope is exactly who needs the "why is my portal empty" answer,
 * and the data is their own. Such a caller gets capability "partial" (empty view).
 *
 * D2: not cached. The body is bound to the caller's identity (name/email), which
 * the scope fingerprint does not cover, and the expensive input (namespace list)
 * is already cached by getNamespaces. Escape hatch: a user+scope keyed builder
 * like cacheKeys.myApps if this ever becomes hot.
 *
 * D4: a non-ok wrapped response is never parsed as permissions. 401/403 pass
 * through unchanged; any other failure (and a throw) is a typed envelope with
 * capability "unavailable", no items, HTTP 503.
 *
 * D3: a fixture request skips the wrapped route entirely and serves
 * FIXTURE_PERMISSIONS, still behind auth.
 */
import { NextRequest, NextResponse } from "next/server"
import { randomUUID } from "crypto"
import { auth } from "@/lib/auth"
import { GET as getEffectivePermissions, type EffectivePermissions } from "@/app/api/settings/effective-permissions/route"
import { SCOPE_FINGERPRINT_HEADER } from "@/lib/scope-constants"
import { buildDomainEnvelope, deriveDomainCapability } from "@/lib/domain/envelope"
import {
  FIXTURE_PERMISSIONS,
  hasNoEffectiveScope,
  projectPermissionDomain,
} from "@/lib/domain/permissions-read"

export const dynamic = "force-dynamic"

function readCorrelationId(request: NextRequest): string {
  const inbound = request.headers.get("x-correlation-id")
  return inbound && inbound.trim().length > 0 ? inbound.trim() : randomUUID()
}

function unavailable(correlationId: string, now: Date) {
  const capability = deriveDomainCapability({
    applicable: true,
    reachable: false,
    complete: false,
    source: "live-probe",
    detail: "effective permissions could not be read",
  })
  return NextResponse.json(buildDomainEnvelope({ items: [], capability, correlationId, now }), { status: 503 })
}

export async function GET(request: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const now = new Date()
  const correlationId = readCorrelationId(request)

  if (request.nextUrl.searchParams.get("fixture") === "true") {
    const capability = deriveDomainCapability({ applicable: true, reachable: true, complete: true, source: "fixture" })
    const items = [projectPermissionDomain(FIXTURE_PERMISSIONS)]
    return NextResponse.json(buildDomainEnvelope({ items, capability, correlationId, now }))
  }

  try {
    const legacy = await getEffectivePermissions()
    if (!legacy.ok) {
      if (legacy.status === 401 || legacy.status === 403) return legacy
      return unavailable(correlationId, now)
    }
    const body = (await legacy.json()) as EffectivePermissions
    const empty = hasNoEffectiveScope(body)
    const capability = deriveDomainCapability({
      applicable: true,
      reachable: true,
      complete: !empty,
      source: "live-probe",
      detail: empty ? "caller has no effective scope" : undefined,
    })
    const res = NextResponse.json(buildDomainEnvelope({ items: [projectPermissionDomain(body)], capability, correlationId, now }))
    const fingerprint = legacy.headers.get(SCOPE_FINGERPRINT_HEADER)
    if (fingerprint) res.headers.set(SCOPE_FINGERPRINT_HEADER, fingerprint)
    return res
  } catch (err) {
    console.error("[api/domain/permissions]", err)
    return unavailable(correlationId, now)
  }
}
