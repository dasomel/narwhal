import { NextResponse } from "next/server"
import { getArgoAppsResult } from "@/lib/argocd"
import { auth } from "@/lib/auth"
import { appVisible, requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import type { ArgoCDResponse, ArgoCDApp } from "@/types/api"

export const dynamic = "force-dynamic"

export async function GET(): Promise<NextResponse<ArgoCDResponse | { error: string; code?: string }>> {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const scoped = await requireEffectiveScope(session)
  if ("denied" in scoped) return scoped.denied
  const { scope } = scoped

  try {
    const { apps: rawApps, state, reason } = await getArgoAppsResult()
    const dependency: ArgoCDResponse["dependency"] = { state, ...(reason ? { reason } : {}) }

    const apps: ArgoCDApp[] = rawApps
      .filter((app) =>
        appVisible(app.spec.project ?? "default", app.spec.destination?.namespace ?? app.metadata.namespace ?? "default", scope),
      )
      .map((a) => ({
        name: a.metadata.name,
        namespace: a.spec.destination?.namespace ?? a.metadata.namespace ?? "default",
        project: a.spec.project ?? "default",
        syncStatus: (a.status.sync.status as ArgoCDApp["syncStatus"]) ?? "Unknown",
        healthStatus: (a.status.health.status as ArgoCDApp["healthStatus"]) ?? "Progressing",
        revision: a.status.sync.revision?.slice(0, 7) ?? a.status.history?.at(-1)?.revision?.slice(0, 7) ?? null,
        lastSyncedAt: a.status.operationState?.finishedAt ?? a.status.history?.at(-1)?.deployedAt ?? null,
      }))

    // D-377-ARGO-RESULT: unavailable -> null counts, never a healthy 0.
    const summary: ArgoCDResponse["summary"] = state !== "ok" ? { total: null, synced: null, outOfSync: null, degraded: null } : {
      total: apps.length,
      synced: apps.filter((a) => a.syncStatus === "Synced").length,
      outOfSync: apps.filter((a) => a.syncStatus === "OutOfSync").length,
      degraded: apps.filter((a) => a.healthStatus === "Degraded" || a.healthStatus === "Missing").length,
    }

    return withScopeHeader(NextResponse.json({ summary, apps, dependency }), scope)
  } catch (err) {
    console.error("[api/argocd]", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
