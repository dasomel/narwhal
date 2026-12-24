import { NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { getArgoAppsResult } from "@/lib/argocd"
import { revisionLabel } from "@/lib/argo-revision"
import { getAlertsOrThrow } from "@/lib/alertmanager"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { alertVisible, appVisible, requireEffectiveScope, withScopeHeader, type EffectiveScope } from "@/lib/scope"

export const dynamic = "force-dynamic"

export interface TimelineEvent {
  id: string
  type: "deploy" | "alert" | "sync"
  title: string
  description: string
  timestamp: string
  severity: "info" | "warning" | "error" | "success"
}

type CachedTimelineRecord =
  | {
      kind: "app"
      project: string
      namespace: string
      event: TimelineEvent
    }
  | {
      kind: "alert"
      labels: Record<string, string | undefined>
      event: TimelineEvent
    }

function isValidTimelineEvent(value: unknown): value is TimelineEvent {
  if (typeof value !== "object" || value === null) return false
  const e = value as TimelineEvent
  return (
    typeof e.id === "string" &&
    typeof e.type === "string" &&
    typeof e.title === "string" &&
    typeof e.description === "string" &&
    typeof e.timestamp === "string" &&
    typeof e.severity === "string"
  )
}

function isValidCachedTimeline(value: unknown): value is CachedTimelineRecord[] {
  if (!Array.isArray(value)) return false
  return value.every((item) => {
    if (typeof item !== "object" || item === null) return false
    const rec = item as CachedTimelineRecord
    if (!isValidTimelineEvent(rec.event)) return false
    if (rec.kind === "app") {
      return typeof rec.project === "string" && typeof rec.namespace === "string"
    }
    if (rec.kind === "alert") {
      return typeof rec.labels === "object" && rec.labels !== null
    }
    return false
  })
}

function projectTimeline(records: CachedTimelineRecord[], scope: EffectiveScope): TimelineEvent[] {
  return records
    .filter((rec) =>
      rec.kind === "app"
        ? appVisible(rec.project, rec.namespace, scope)
        : alertVisible(rec.labels, scope),
    )
    .map((rec) => rec.event)
    .slice(0, 50)
}

export async function GET(request: Request) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { searchParams } = new URL(request.url)
  const sinceParam = searchParams.get("since")

  // Validate since param — must be ISO8601 if provided
  let sinceDate: Date | null = null
  if (sinceParam) {
    const parsed = new Date(sinceParam)
    if (isNaN(parsed.getTime())) {
      return NextResponse.json(
        { error: "Invalid since value. Must be ISO8601 timestamp." },
        { status: 400 }
      )
    }
    sinceDate = parsed
  }

  // The timeline was assembled from EVERY ArgoCD application and EVERY alert, and
  // handed to anyone with a session. Deploy history names services, revisions and
  // when they last changed; alerts name what is failing and where. Both are scoped
  // in /api/my-apps already, so this route was the way around that.
  const scoped = await requireEffectiveScope(session)
  if ("denied" in scoped) return scoped.denied
  const { scope } = scoped

  // The cache key has to carry the scope. It was the single literal
  // "events:timeline" holding a fully-rendered result, so once filtering exists,
  // whoever warmed the cache would be serving their view to everyone behind them —
  // a narrower defect than no filtering at all, and a much harder one to notice.
  const cacheKey = cacheKeys.eventsTimeline(scope.fingerprint)
  if (!sinceDate) {
    const cached = await cacheGet<unknown>(cacheKey)
    if (isValidCachedTimeline(cached)) {
      return withScopeHeader(NextResponse.json(projectTimeline(cached, scope)), scope)
    }
  }

  try {
    const [argo, readAlerts] = await Promise.all([getArgoAppsResult(), getAlertsOrThrow().catch(() => null)])
    // #1180: with neither source there is no timeline to show, not an empty one.
    if (!readAlerts && argo.state === "unavailable") {
      return NextResponse.json({ error: "Events could not be read", reason: "upstream_unavailable" }, { status: 503 })
    }
    const alerts = readAlerts ?? []
    const apps = argo.apps

    const records: CachedTimelineRecord[] = []

    // ArgoCD deploy history
    for (const app of apps) {
      const project = app.spec.project ?? "default"
      const namespace = app.spec.destination?.namespace ?? app.metadata.namespace ?? "default"
      if (!appVisible(project, namespace, scope)) continue

      for (const h of app.status.history ?? []) {
        records.push({
          kind: "app",
          project,
          namespace,
          event: {
            id: `deploy-${app.metadata.name}-${h.id}`,
            type: "deploy",
            title: `${app.metadata.name}`,
            description: `Deployed revision ${revisionLabel(h, { short: true }) ?? "unknown"}`,
            timestamp: h.deployedAt,
            severity: "success",
          },
        })
      }

      // Sync status events
      if (app.status.operationState?.finishedAt) {
        const phase = app.status.operationState.phase ?? ""
        records.push({
          kind: "app",
          project,
          namespace,
          event: {
            id: `sync-${app.metadata.name}`,
            type: "sync",
            title: `${app.metadata.name}`,
            description: `Sync ${phase.toLowerCase()}: ${app.status.operationState.message ?? ""}`.trim(),
            timestamp: app.status.operationState.finishedAt,
            severity: phase === "Succeeded" ? "info" : phase === "Failed" ? "error" : "warning",
          },
        })
      }
    }

    // Alertmanager alerts
    alerts
      .filter((alert) => alertVisible(alert.labels, scope))
      .forEach((alert, idx) => {
        records.push({
          kind: "alert",
          labels: alert.labels,
          event: {
            id: `alert-${alert.labels.alertname}-${alert.startsAt}-${idx}`,
            type: "alert",
            title: alert.labels.alertname ?? "Alert",
            description: alert.annotations.summary ?? alert.annotations.description ?? "",
            timestamp: alert.startsAt,
            severity: alert.labels.severity === "critical" ? "error" : "warning",
          },
        })
      })

    // Sort descending by timestamp
    records.sort((a, b) => new Date(b.event.timestamp).getTime() - new Date(a.event.timestamp).getTime())

    // Apply since filter after sort
    const filtered = sinceDate
      ? records.filter((r) => new Date(r.event.timestamp).getTime() > sinceDate!.getTime())
      : records

    // Only cache the unfiltered result. D-377-NOCACHE: not while ArgoCD is unavailable,
    // or the deploy/sync history stays missing for the TTL after ArgoCD recovers.
    if (!sinceDate && argo.state === "ok" && readAlerts) {
      await cacheSet(cacheKey, records, cacheTtl("eventsTimeline"))
    }

    const response = withScopeHeader(NextResponse.json(projectTimeline(filtered, scope)), scope)
    // D-377-EVENTS-HEADER: the body is a bare array (every consumer does Array.isArray),
    // so the dependency state cannot be a body field without a breaking change. An
    // unreadable ArgoCD leaves alerts only, which is a partial timeline, not "no deploys":
    // it is flagged with X-Argocd-State / X-Argocd-Reason (typed code, never a message).
    // Cost: UI consumers do not read the header yet (listed open on #377). Escape hatch:
    // wrap the array in an object with `dependency` as a versioned response.
    if (!readAlerts) response.headers.set("X-Alertmanager-State", "unavailable")
    if (argo.state === "unavailable") {
      response.headers.set("X-Argocd-State", "unavailable")
      if (argo.reason) response.headers.set("X-Argocd-Reason", argo.reason)
    }
    return response
  } catch (err) {
    console.error("[api/events]", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
