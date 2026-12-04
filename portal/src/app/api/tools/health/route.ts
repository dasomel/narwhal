import { NextResponse } from "next/server"
import { getToolsForRole } from "@/lib/tools"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { fetchWithPolicy } from "@/lib/http-client"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { auth } from "@/lib/auth"
import type { UserRole } from "@/lib/auth"
import { requireSessionAccess } from "@/lib/scope"

export const dynamic = "force-dynamic"

async function checkHealth(url: string): Promise<"healthy" | "degraded" | "offline"> {
  try {
    // D-OUTBOUND-378: a liveness probe must report the first answer, not retry past it.
    const res = await fetchWithPolicy(url, { method: "HEAD", redirect: "follow" }, { timeoutMs: 3000, retry: false })
    return res.status < 500 ? "healthy" : "degraded"
  } catch {
    return "offline"
  }
}

export async function GET() {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  const denied = await requireSessionAccess(session)
  if (denied) return denied

  const role = session.user.role
  const cacheKey = cacheKeys.toolsHealth(role)

  const cached = await cacheGet<Record<string, string>>(cacheKey)
  if (cached) return NextResponse.json(cached)

  const tools = getToolsForRole(role)
  const results = await Promise.all(
    tools.map(async (tool) => [tool.id, await checkHealth(tool.url)])
  )
  const health = Object.fromEntries(results)
  await cacheSet(cacheKey, health, cacheTtl("toolsHealth"))
  return NextResponse.json(health)
}
