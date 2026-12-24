import { NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { getHeroResponse } from "@/lib/hero"
import { requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import type { HeroResponse } from "@/types/api"

export const dynamic = "force-dynamic"

export async function GET(): Promise<NextResponse<HeroResponse | { error: string; code?: string }>> {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  try {
    const scoped = await requireEffectiveScope(session, undefined, { allowUnread: true })
    if ("denied" in scoped) return scoped.denied
    const hero = await getHeroResponse(scoped.scope)
    return withScopeHeader(NextResponse.json(hero), scoped.scope)
  } catch (err) {
    console.error("[api/hero]", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
