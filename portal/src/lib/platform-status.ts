import { cacheGet, cacheSet } from "./valkey"
import { cacheKeys, cacheTtl } from "./cache-keys"
import { getArgoAppsOrThrow } from "./argocd"
import { getAlertsOrThrow } from "./alertmanager"
import { getNodeReadiness, getControlPlaneHealth, type ControlPlanePodHealth } from "./k8s-client"
import { alertVisible, type EffectiveScope, isScopeUnread } from "./scope"
import type { PlatformStatus, StatusComponent, StatusIncident, ComponentStatus } from "@/types/api"

// ---------------------------------------------------------------------------
// Static config
// ---------------------------------------------------------------------------

/** ArgoCD app name -> component id/name/category. Multiple app names may alias one component id. */
const ARGO_COMPONENT_MAP: Record<string, { id: string; name: string; category: StatusComponent["category"] }> = {
  apisix: { id: "apisix", name: "APISIX", category: "networking" },
  keycloak: { id: "keycloak", name: "Keycloak", category: "identity" },
  harbor: { id: "harbor", name: "Harbor", category: "registry" },
  argocd: { id: "argocd", name: "ArgoCD", category: "gitops" },
  "prometheus-stack": { id: "prometheus-stack", name: "Prometheus", category: "observability" },
  grafana: { id: "grafana", name: "Grafana", category: "observability" },
  loki: { id: "loki", name: "Loki", category: "observability" },
  tempo: { id: "tempo", name: "Tempo", category: "observability" },
  openbao: { id: "openbao", name: "OpenBao", category: "storage" },
  cilium: { id: "cilium", name: "Cilium", category: "networking" },
  coredns: { id: "coredns", name: "CoreDNS", category: "networking" },
  cnpg: { id: "cnpg", name: "CloudNativePG", category: "database" },
  database: { id: "cnpg", name: "CloudNativePG", category: "database" }, // alias: some installs name the app "database"
}

/**
 * Static blast-radius map (id -> user-facing impact if this component goes down).
 * Values are drawn from prior chaos-test findings on this cluster (mesh cascade,
 * STRICT mTLS exceptions, host-overload cascade — see idp memory) rather than
 * derived at runtime: dependency edges don't change often enough to justify a live
 * discovery pass, and a wrong "impacts" list during an actual incident is worse
 * than a slightly stale static one. Components not listed here have no known
 * cross-cutting impact and get an empty impacts array.
 */
const DEPENDENCY_MAP: Record<string, string[]> = {
  apiserver: ["all"],
  etcd: ["all"],
  apisix: ["ingress: all external UIs (portal, grafana, harbor, argocd, keycloak)"],
  keycloak: ["new logins / SSO (existing JWT sessions survive)"],
  coredns: ["cluster DNS + pod networking"],
  cilium: ["cluster DNS + pod networking"],
  argocd: ["new GitOps syncs (running apps unaffected)"],
  harbor: ["new image pulls (running pods unaffected)"],
  "prometheus-stack": ["metrics + portal dashboards"],
  openbao: ["secret sync (external-secrets)"],
  cnpg: ["Keycloak DB, Harbor DB"],
}

/** Categories whose outage is treated as a platform-wide "down", not just "degraded". */
const CRITICAL_CATEGORIES = new Set<StatusComponent["category"]>(["control-plane", "networking", "identity"])

// ---------------------------------------------------------------------------
// Component builders
// ---------------------------------------------------------------------------

function controlPlaneComponent(
  id: "apiserver" | "etcd",
  name: string,
  matchToken: string,
  pods: ControlPlanePodHealth[],
): StatusComponent {
  const matched = pods.filter((p) => p.name.includes(matchToken))
  const running = matched.filter((p) => p.status === "Running").length
  let status: ComponentStatus
  if (matched.length === 0) status = "unknown"
  else if (running === matched.length) status = "healthy"
  else if (running > 0) status = "degraded"
  else status = "down"

  return {
    id,
    name,
    category: "control-plane",
    status,
    detail: matched.length > 0 ? `${running}/${matched.length} pods running` : "no pods found",
    source: "k8s:control-plane-health",
    impacts: DEPENDENCY_MAP[id] ?? [],
  }
}

function argoHealthToStatus(health: string): ComponentStatus {
  switch (health) {
    case "Healthy":
      return "healthy"
    case "Degraded":
    case "Missing":
      return "down"
    case "Progressing":
      return "degraded"
    default:
      return "unknown"
  }
}

function matchIncidentComponent(
  alert: { labels: Record<string, string> },
  componentIds: string[],
): string | null {
  const haystack = [alert.labels.namespace, alert.labels.job, alert.labels.service, alert.labels.alertname]
    .filter(Boolean)
    .join(" ")
    .toLowerCase()
  for (const id of componentIds) {
    if (haystack.includes(id)) return id
  }
  return null
}

function buildSummary(
  overall: ComponentStatus,
  components: StatusComponent[],
  incidents: StatusIncident[],
  unavailable: string[],
): string {
  if (overall === "healthy") return "All systems operational"
  const unhealthy = components.filter((c) => c.status === "degraded" || c.status === "down")
  // Nothing is known to be wrong, something could not be read: do not write "0 component(s)".
  if (unhealthy.length === 0 && incidents.length === 0 && unavailable.length > 0) {
    return `Status incomplete: ${unavailable.join(", ")} unreachable`
  }
  const names = unhealthy.map((c) => c.id).join(", ")
  if (overall === "down") {
    return `Critical outage: ${names || "control-plane"} down`
  }
  const incidentNote = incidents.length > 0 ? `, ${incidents.length} active incident(s)` : ""
  const unavailableNote = unavailable.length > 0 ? `, status incomplete: ${unavailable.join(", ")} unreachable` : ""
  return `${unhealthy.length} component(s) degraded: ${names}${incidentNote}${unavailableNote}`
}

const COMPONENT_STATUSES: readonly string[] = ["healthy", "degraded", "down", "unknown"]

/** Cache entries are untrusted input (#53): a malformed or tampered entry must be a miss, never a served "healthy". */
function isPlatformStatus(value: unknown): value is PlatformStatus {
  if (typeof value !== "object" || value === null) return false
  const v = value as Partial<PlatformStatus>
  return (
    typeof v.overall === "string" &&
    COMPONENT_STATUSES.includes(v.overall) &&
    typeof v.summary === "string" &&
    typeof v.generatedAt === "string" &&
    Array.isArray(v.components) &&
    Array.isArray(v.incidents) &&
    // An answer with unread nodes is never cached, so a cached one always has counts.
    typeof v.nodes?.total === "number" &&
    typeof v.nodes?.ready === "number"
  )
}

// ---------------------------------------------------------------------------
// Aggregator
// ---------------------------------------------------------------------------

// D2 (#53): single-flight. Failed aggregations are not cached, so during an
// outage every poll would re-hit both providers (5s x 3 attempts each); concurrent
// callers share one in-flight aggregation instead. The slot is cleared in finally,
// so a failure is never retained beyond the call that produced it.
let inFlight: Promise<PlatformStatus> | null = null
const scopedInFlight = new Map<string, Promise<PlatformStatus>>()

export function getPlatformStatus(scope?: EffectiveScope): Promise<PlatformStatus> {
  if (!scope || scope.all) {
    if (!inFlight) {
      inFlight = aggregatePlatformStatus(scope).finally(() => {
        inFlight = null
      })
    }
    return inFlight
  }

  const key = scope.fingerprint
  let pending = scopedInFlight.get(key)
  if (!pending) {
    pending = aggregatePlatformStatus(scope).finally(() => {
      scopedInFlight.delete(key)
    })
    scopedInFlight.set(key, pending)
  }
  return pending
}

async function aggregatePlatformStatus(scope?: EffectiveScope): Promise<PlatformStatus> {
  const isScoped = Boolean(scope && !scope.all)
  const cacheKey = isScoped ? cacheKeys.platformStatusScoped(scope!.fingerprint) : cacheKeys.platformStatus()
  const cached = await cacheGet<unknown>(cacheKey)
  if (isPlatformStatus(cached)) return cached

  // D1 (#53): getArgoApps swallows failure into [] (its READ contract,
  // portal#54 D1), so a `fulfilled` result from them proves nothing — an
  // unreachable ArgoCD/Alertmanager looked like "no apps / no incidents" and was
  // reported (and cached) as All systems operational. The OrThrow variants make
  // failure observable here. Cost: a status request during an outage re-queries
  // the providers (their own timeouts bound it) because that result is not cached.
  const [nodesResult, controlPlaneResult, argoResult, alertsResult] = await Promise.allSettled([
    getNodeReadiness(),
    getControlPlaneHealth(),
    getArgoAppsOrThrow(),
    getAlertsOrThrow(),
  ])

  const nodes = nodesResult.status === "fulfilled" ? nodesResult.value : null
  const controlPlanePods = controlPlaneResult.status === "fulfilled" ? controlPlaneResult.value : null
  const argoApps = argoResult.status === "fulfilled" ? argoResult.value : []
  const alerts = alertsResult.status === "fulfilled" ? alertsResult.value : []

  const components: StatusComponent[] = [
    controlPlaneComponent("apiserver", "kube-apiserver", "kube-apiserver", controlPlanePods ?? []),
    controlPlaneComponent("etcd", "etcd", "etcd", controlPlanePods ?? []),
  ]
  if (!controlPlanePods) for (const c of components) c.detail = "provider unreachable"

  for (const app of argoApps) {
    const mapping = ARGO_COMPONENT_MAP[app.metadata.name]
    if (!mapping) continue
    if (components.some((c) => c.id === mapping.id)) continue // dedupe aliases (cnpg/database)
    components.push({
      id: mapping.id,
      name: mapping.name,
      category: mapping.category,
      status: argoHealthToStatus(app.status.health.status),
      detail: `sync ${app.status.sync.status}, health ${app.status.health.status}`,
      source: "argocd",
      impacts: DEPENDENCY_MAP[mapping.id] ?? [],
    })
  }

  // Providers whose read FAILED (not "returned nothing"). Reported as `unknown`
  // components so the UI shows what we could not observe, and forced to at
  // least degraded below.
  const unavailable: string[] = []
  if (!nodes) unavailable.push("nodes")
  if (!controlPlanePods) unavailable.push("control-plane")
  if (argoResult.status === "rejected") {
    unavailable.push("argocd")
    components.push({
      id: "argocd",
      name: "ArgoCD",
      category: "gitops",
      status: "unknown",
      detail: "provider unreachable",
      source: "argocd",
      impacts: DEPENDENCY_MAP.argocd ?? [],
    })
  }
  if (alertsResult.status === "rejected") {
    unavailable.push("alertmanager")
    components.push({
      id: "alertmanager",
      name: "Alertmanager",
      category: "observability",
      status: "unknown",
      detail: "provider unreachable",
      source: "alertmanager",
      impacts: [],
    })
  }

  // #1180: with the viewer's namespaces unread every incident is filtered out; say so.
  if (scope && isScopeUnread(scope)) {
    unavailable.push("namespaces")
    components.push({ id: "namespaces", name: "Namespaces", category: "observability", status: "unknown", detail: "your namespaces could not be read", source: "k8s", impacts: [] })
  }

  const componentIds = components.map((c) => c.id)
  const visibleAlerts = isScoped ? alerts.filter((a) => alertVisible(a.labels, scope!)) : alerts
  const incidents: StatusIncident[] = visibleAlerts.map((a, idx) => ({
    id: `alert-${a.labels.alertname ?? "unknown"}-${idx}`,
    severity: a.labels.severity === "critical" ? "critical" : "warning",
    title: a.labels.alertname ?? "Alert",
    component: matchIncidentComponent(a, componentIds),
    startsAt: a.startsAt,
    summary: a.annotations.summary ?? a.annotations.description ?? "",
  }))

  const anyCriticalDown = components.some((c) => CRITICAL_CATEGORIES.has(c.category) && c.status === "down")
  const anyUnhealthy = components.some((c) => c.status === "degraded" || c.status === "down")
  // "unknown" on a critical component (e.g. apiserver/etcd selector matched no
  // pods) means we CANNOT confirm the platform's core is healthy — surface that
  // as degraded rather than a falsely-green overall. Non-critical unknowns stay
  // tolerated, except an unreachable provider (`unavailable`), which is never healthy.
  const anyCriticalUnknown = components.some((c) => CRITICAL_CATEGORIES.has(c.category) && c.status === "unknown")

  let overall: ComponentStatus
  if (anyCriticalDown) overall = "down"
  else if (anyUnhealthy || anyCriticalUnknown || incidents.length > 0 || unavailable.length > 0) overall = "degraded"
  else overall = "healthy"

  const result: PlatformStatus = {
    overall,
    summary: buildSummary(overall, components, incidents, unavailable),
    nodes,
    components,
    incidents,
    generatedAt: new Date().toISOString(),
  }

  // cachesPartial is false for this namespace (cache-keys.ts): an answer built
  // with a provider missing must not be served again for the TTL as if complete.
  if (unavailable.length === 0) {
    await cacheSet(
      cacheKey,
      result,
      cacheTtl(isScoped ? "platformStatusScoped" : "platformStatus"),
    )
  }
  return result
}
