import { NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { getArgoAppsResult, type ArgoDependency } from "@/lib/argocd"
import { appRevisionLabel, revisionLabel } from "@/lib/argo-revision"
import { getAlertsOrThrow } from "@/lib/alertmanager"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { alertVisible, appVisible, requireEffectiveScope, withScopeHeader, type EffectiveScope, isScopeUnread } from "@/lib/scope"
import type { ArgoCDApp, HeroIncident, HeroAction, HeroMode, MascotState } from "@/types/api"
import type { TimelineEvent } from "@/app/api/events/route"
import type { MyAppsResponse, MyAppsAlert } from "@/types/my-apps"

export const dynamic = "force-dynamic"

// ---------------------------------------------------------------------------
// Simple hash for group list (cache key component)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Scoped hero builder — pure function, no external fetches
// ---------------------------------------------------------------------------

interface RawAlert {
  labels: Record<string, string>
  annotations: Record<string, string>
  status: { state: string }
  startsAt: string
}

function buildScopedHero(
  apps: ArgoCDApp[],
  alerts: MyAppsAlert[],
  unavailable: string[] = [],
): { mode: HeroMode; mascot: MascotState; title: string; subtitle: string; incidents: HeroIncident[] } {
  const criticalAlerts = alerts.filter((a) => a.labels.severity === "critical")
  const warningAlerts = alerts.filter((a) => a.labels.severity !== "critical")
  const degradedApps = apps.filter(
    (a) => a.healthStatus === "Degraded" || a.healthStatus === "Missing"
  )
  const outOfSyncApps = apps.filter((a) => a.syncStatus === "OutOfSync")

  let mode: HeroMode
  let mascot: MascotState

  if (criticalAlerts.length >= 1 || degradedApps.length >= 1) {
    mode = "radar"
    mascot = "critical"
  } else if (warningAlerts.length >= 1 || outOfSyncApps.length >= 1) {
    mode = "radar"
    mascot = "warning"
  } else {
    mode = "summary"
    mascot = unavailable.length > 0 ? "unknown" : "healthy"
  }

  // Build incidents
  const incidents: HeroIncident[] = []

  for (let i = 0; i < criticalAlerts.length; i++) {
    const alert = criticalAlerts[i]
    incidents.push(alertToIncident(alert as RawAlert, i))
  }
  for (const app of degradedApps) {
    incidents.push(appToIncident(app, "critical"))
  }
  for (let i = 0; i < warningAlerts.length; i++) {
    const alert = warningAlerts[i]
    incidents.push(alertToIncident(alert as RawAlert, criticalAlerts.length + i))
  }
  for (const app of outOfSyncApps) {
    incidents.push(appToIncident(app, "warning"))
  }

  incidents.sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === "critical" ? -1 : 1
    return new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  })

  // Subtitle — fact-based English strings; frontend can override via i18n
  let title: string
  let subtitle: string

  if (mascot === "healthy") {
    title = "All calm in deep water"
    subtitle =
      apps.length === 0
        ? "No apps in your scope"
        : `All ${apps.length} of your app${apps.length !== 1 ? "s" : ""} are calm`
  } else if (mascot === "critical") {
    title = "Deep trouble"
    const parts: string[] = []
    if (criticalAlerts.length) parts.push(`${criticalAlerts.length} critical alert${criticalAlerts.length !== 1 ? "s" : ""}`)
    if (degradedApps.length) parts.push(`${degradedApps.length} of your app${degradedApps.length !== 1 ? "s" : ""} degraded`)
    subtitle = parts.join(" · ")
  } else {
    title = "Shallow ripples"
    const parts: string[] = []
    if (warningAlerts.length) parts.push(`${warningAlerts.length} warning${warningAlerts.length !== 1 ? "s" : ""}`)
    if (outOfSyncApps.length) parts.push(`${outOfSyncApps.length} of your app${outOfSyncApps.length !== 1 ? "s" : ""} ${outOfSyncApps.length === 1 ? "is" : "are"} drifting`)
    subtitle = parts.join(" · ")
  }

  if (mascot === "unknown") {
    title = "Status not fully checked"
    subtitle = "" // the unread sources are in `unavailable`
  }

  return { mode, mascot, title, subtitle, incidents: incidents.slice(0, 5) }
}

function alertToIncident(alert: RawAlert, idx: number): HeroIncident {
  const severity = alert.labels.severity === "critical" ? "critical" : "warning"
  const name = alert.labels.alertname ?? "Alert"
  const actions: HeroAction[] = [
    {
      id: "investigate",
      label: "Investigate",
      requiresRole: null,
      href: null,
      mutationEndpoint: null,
      mutationBody: null,
    },
  ]
  if (alert.annotations.runbook_url) {
    actions.push({
      id: "runbook",
      label: "Runbook",
      requiresRole: null,
      href: alert.annotations.runbook_url,
      mutationEndpoint: null,
      mutationBody: null,
    })
  }
  actions.push({
    id: "silence",
    label: "Silence",
    requiresRole: "developer",
    href: null,
    mutationEndpoint: "/api/alerts/silence",
    mutationBody: { alertname: name, duration: 60 },
  })
  return {
    id: `my-alert-${name}-${idx}`,
    severity,
    kind: "alert",
    title: name,
    detail: alert.annotations.summary ?? alert.annotations.description ?? alert.labels.instance ?? "",
    source: { type: "alert", ref: name },
    actions,
    timestamp: alert.startsAt,
  }
}

function appToIncident(app: ArgoCDApp, severity: "warning" | "critical"): HeroIncident {
  const isDegraded = app.healthStatus === "Degraded" || app.healthStatus === "Missing"
  const kind = isDegraded ? "app-degraded" : "app-drift"
  return {
    id: `my-app-${kind}-${app.name}`,
    severity,
    kind,
    title: `${app.name} ${isDegraded ? `(${app.healthStatus})` : "out of sync"}`,
    detail: `Sync: ${app.syncStatus} · Health: ${app.healthStatus}`,
    source: { type: "argocd", ref: app.name },
    actions: [
      {
        id: "sync",
        label: "Sync",
        requiresRole: "developer",
        href: null,
        mutationEndpoint: "/api/argocd/sync",
        mutationBody: { appName: app.name },
      },
    ],
    timestamp: app.lastSyncedAt ?? new Date().toISOString(),
  }
}

// ---------------------------------------------------------------------------
// Scoped events builder from raw apps + alerts
// ---------------------------------------------------------------------------

function buildScopedEvents(
  rawApps: Awaited<ReturnType<typeof getArgoAppsResult>>["apps"],
  alerts: MyAppsAlert[],
  scope: EffectiveScope
): TimelineEvent[] {
  const events: TimelineEvent[] = []

  for (const app of rawApps) {
    const proj = app.spec.project ?? "default"
    const ns = app.spec.destination?.namespace ?? app.metadata.namespace ?? "default"
    if (!appVisible(proj, ns, scope)) continue

    for (const h of app.status.history ?? []) {
      events.push({
        id: `my-deploy-${app.metadata.name}-${h.id}`,
        type: "deploy",
        title: app.metadata.name,
        description: `Deployed revision ${revisionLabel(h, { short: true }) ?? "unknown"}`,
        timestamp: h.deployedAt,
        severity: "success",
      })
    }

    if (app.status.operationState?.finishedAt) {
      const phase = app.status.operationState.phase ?? ""
      events.push({
        id: `my-sync-${app.metadata.name}`,
        type: "sync",
        title: app.metadata.name,
        description: `Sync ${phase.toLowerCase()}: ${app.status.operationState.message ?? ""}`.trim(),
        timestamp: app.status.operationState.finishedAt,
        severity: phase === "Succeeded" ? "info" : phase === "Failed" ? "error" : "warning",
      })
    }
  }

  for (const alert of alerts) {
    events.push({
      id: `my-alert-evt-${alert.labels.alertname}-${alert.startsAt}`,
      type: "alert",
      title: alert.labels.alertname ?? "Alert",
      description: alert.annotations.summary ?? alert.annotations.description ?? "",
      timestamp: alert.startsAt,
      severity: alert.labels.severity === "critical" ? "error" : "warning",
    })
  }

  events.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
  return events.slice(0, 50)
}

// ---------------------------------------------------------------------------
// Route handler
// ---------------------------------------------------------------------------

function sameStringSet(a: Iterable<string>, b: Iterable<string>): boolean {
  const setA = new Set(a)
  const setB = new Set(b)
  if (setA.size !== setB.size) return false
  for (const item of setA) {
    if (!setB.has(item)) return false
  }
  return true
}

export async function GET(): Promise<NextResponse<MyAppsResponse | { error: string; code?: string }>> {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  // Extract user identity for cache key
  const userSub =
    (session.user as { sub?: string }).sub ??
    (session.user as { id?: string }).id ??
    "unknown"
  const sessionGroups: string[] = session.groups ?? []
  const sessionTeams: string[] = session.teams ?? []
  const scoped = await requireEffectiveScope({
    groups: sessionGroups,
    teams: sessionTeams,
    user: session.user,
    error: session.error,
  }, undefined, { allowUnread: true })
  if ("denied" in scoped) return scoped.denied
  const { scope } = scoped
  const cacheKey = cacheKeys.myApps(userSub, scope.fingerprint)

  // Try cache first, verifying cached scope matches current scope before serving
  const cached = await cacheGet<MyAppsResponse>(cacheKey)
  if (
    cached &&
    cached.scope &&
    cached.scope.hasMapping === scope.hasMapping &&
    sameStringSet(cached.scope.namespaces, scope.namespaces) &&
    sameStringSet(cached.scope.argocdProjects, scope.argocdProjects)
  ) {
    return withScopeHeader(
      NextResponse.json({
        ...cached,
        scopedApps: cached.scopedApps.filter((a) => appVisible(a.project, a.namespace, scope)),
        scopedAlerts: cached.scopedAlerts.filter((a) => alertVisible(a.labels, scope)),
      }),
      scope,
    )
  }

  // What the client gets. namespaces is now the RESOLVED list rather than the config
  // patterns — concrete names are what a "why can I see this" question needs, and a
  // Set does not survive JSON.
  //
  // hasMapping means "has any scope at all", not "has a config entry". Under the label
  // model a team can own namespaces through narwhal.io/team while having no entry in
  // role-filter.json, and keying the early return on the config alone would have shown
  // those users an empty page while their namespaces sat right there.
  const responseScope = {
    groups: sessionGroups,
    namespaces: [...scope.namespaces].sort(),
    argocdProjects: scope.argocdProjects,
    hasMapping: scope.hasMapping,
  }

  // Empty scope — return minimal response immediately
  if (!responseScope.hasMapping) {
    const emptyHero = buildScopedHero([], [])
    const response: MyAppsResponse = {
      scope: responseScope,
      scopedApps: [],
      scopedAlerts: [],
      scopedEvents: [],
      hero: emptyHero,
      generatedAt: new Date().toISOString(),
    }
    await cacheSet(cacheKey, response, cacheTtl("myApps"))
    return withScopeHeader(NextResponse.json(response), scope)
  }

  try {
    // Fan out in parallel
    const [rawAppsResult, rawAlertsResult] = await Promise.allSettled([
      getArgoAppsResult(),
      getAlertsOrThrow(),
    ])

    const argoResult = rawAppsResult.status === "fulfilled" ? rawAppsResult.value : null
    const rawApps = argoResult?.apps ?? []
    // D-377-ARGO-RESULT: surface the ArgoCD state so an empty scopedApps is not read as "no apps".
    const argocdState: ArgoDependency = argoResult
      ? { state: argoResult.state, ...(argoResult.reason ? { reason: argoResult.reason } : {}) }
      : { state: "unavailable", reason: "upstream_error" }
    const rawAlerts = rawAlertsResult.status === "fulfilled" ? rawAlertsResult.value : []
    const unavailable = [
      ...(isScopeUnread(scope) ? ["namespaces"] : []),
      ...(rawAlertsResult.status === "rejected" ? ["alerts"] : []),
      ...(argocdState.state === "ok" ? [] : ["argocd"]),
    ]

    // Filter apps to scope
    const scopedApps: ArgoCDApp[] = rawApps
      .filter((a) => {
        const proj = a.spec.project ?? "default"
        const ns = a.spec.destination?.namespace ?? a.metadata.namespace ?? "default"
        return appVisible(proj, ns, scope)
      })
      .map((a) => ({
        name: a.metadata.name,
        namespace: a.spec.destination?.namespace ?? a.metadata.namespace ?? "default",
        project: a.spec.project ?? "default",
        syncStatus: (a.status.sync.status as ArgoCDApp["syncStatus"]) ?? "Unknown",
        healthStatus: (a.status.health.status as ArgoCDApp["healthStatus"]) ?? "Progressing",
        revision: appRevisionLabel(a.status),
        lastSyncedAt:
          a.status.operationState?.finishedAt ??
          a.status.history?.at(-1)?.deployedAt ??
          null,
      }))

    // Filter alerts to scope namespaces
    const scopedAlerts: MyAppsAlert[] = rawAlerts
      .filter((a) => alertVisible(a.labels, scope))
      .map((a) => ({
        labels: a.labels,
        annotations: a.annotations,
        startsAt: a.startsAt,
      }))

    // Build scoped events from raw data (before ArgoCDApp mapping)
    const scopedEvents = buildScopedEvents(rawApps, scopedAlerts, scope)

    // Build scoped hero
    const hero = buildScopedHero(scopedApps, scopedAlerts, unavailable)

    const response: MyAppsResponse = {
      scope: responseScope,
      scopedApps,
      scopedAlerts,
      scopedEvents,
      hero,
      generatedAt: new Date().toISOString(),
      dependencies: { argocd: argocdState },
      unavailable,
    }

    // Do not pin an outage for the cache TTL (the next request should retry ArgoCD).
    if (unavailable.length === 0) await cacheSet(cacheKey, response, cacheTtl("myApps"))
    return withScopeHeader(NextResponse.json(response), scope)
  } catch (err) {
    console.error("[api/my-apps]", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
