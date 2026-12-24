import { NextRequest, NextResponse } from "next/server"
import { getRoutes, toggleRoute, ApisixCredentialError } from "@/lib/apisix-client"
import { requireAdmin } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { invalidateFor } from "@/lib/cache-invalidation"

export const dynamic = "force-dynamic"

export async function GET() {
  const result = await requireAdmin()
  if ("error" in result) return roleGateErrorResponse(result)
  try {
    const cached = await cacheGet<any[]>(cacheKeys.routesList())
    if (cached) return NextResponse.json(cached)

    const routes = await getRoutes().catch((err) => {
      if (err instanceof ApisixCredentialError) throw err
      console.warn("[api/settings/routes] APISIX could not be read:", (err as Error).message)
      return null
    })
    if (!routes) return NextResponse.json({ error: "Routes could not be read", reason: "apisix_unavailable" }, { status: 503 })
    await cacheSet(cacheKeys.routesList(), routes, cacheTtl("routesList"))
    return NextResponse.json(routes)
  }
  catch (err) {
    console.error("GET /api/settings/routes error:", err)
    // D-382-6: a credential failure is a 503 `{ error, reason }`, not a generic 500.
    if (err instanceof ApisixCredentialError) {
      return NextResponse.json({ error: "APISIX credential unavailable", reason: err.reason }, { status: 503 })
    }
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}

export async function PATCH(req: NextRequest) {
  const result = await requireAdmin()
  if ("error" in result) return roleGateErrorResponse(result)
  try {
    const { id, enable } = await req.json()
    if (!id || typeof id !== "string" || typeof enable !== "boolean") {
      return NextResponse.json({ error: "Invalid input: id (string) and enable (boolean) required" }, { status: 400 })
    }
    await toggleRoute(id, enable)
    await invalidateFor("apisix.route.changed", { routeId: id })
    return NextResponse.json({ ok: true })
  } catch (err) {
    console.error("PATCH /api/settings/routes error:", err)
    if (err instanceof ApisixCredentialError) {
      return NextResponse.json({ error: "APISIX credential unavailable", reason: err.reason }, { status: 503 })
    }
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
