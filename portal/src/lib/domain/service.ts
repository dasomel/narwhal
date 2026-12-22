/**
 * Service/Application domain projection — 376-S2. Pure: maps ArgoCD Applications
 * (ArgoApp, src/lib/argocd.ts) plus the team mappings from config/role-filter.json
 * to the domain shape served by GET /api/domain/services. The domain object never
 * carries repoURL, source paths, resource lists, annotations, operation messages
 * or any other raw ArgoCD/Kubernetes field.
 *
 * D1: additive route; /api/catalog is not retrofitted. Cost: two answers to "what
 * is deployed" until the UI migrates. Escape hatch: point the catalog UI at this
 * route and retire the legacy shape at a schema bump.
 *
 * D2: visibility is the destination namespace, exact match against the caller's
 * effective namespaces (scope.all for cluster-admin). Unlike appVisible
 * (scope.ts) the ArgoCD project is NOT an alternative grant: an Application whose
 * project is in scope but which deploys into another tenant's namespace stays
 * hidden, and `team-a` never matches `team-a-extra`. Cost: an app visible in
 * /api/catalog by project alone is absent here. Escape hatch: add the namespace to
 * the team mapping.
 *
 * D3: sync/health are normalized to closed enums; any value ArgoCD adds later
 * reads "Unknown" rather than leaking through (incomplete evidence never reads as
 * healthy).
 *
 * D4: deep-links are built from the PlatformTool config (tools.ts), so the host
 * follows CLUSTER_BASE_DOMAIN; only the per-app path is defined here. Only tools
 * the caller's role may see are linked. The tools registry has no Tempo entry, so
 * no Tempo link is emitted until one is registered (the link table below is the
 * single place to extend). Cost: Grafana gets a dashboard search, not a per-app
 * dashboard, because no per-app dashboard uid exists in config.
 *
 * D5: an Application missing status.sync or status.health, or carrying a value
 * outside the closed enums, is an incomplete payload; the item is still served
 * ("Unknown") and the route reports capability "partial". Completeness is judged
 * only over the apps the caller may see (filterAppsForScope), so another tenant's
 * incomplete app can neither degrade the response nor disable its caching.
 *
 * D-SERVICE-DEST-CLUSTER: this route serves the default (in-cluster) cluster only,
 * and resource.cluster is pinned to it. An Application is included only when its
 * destination is the in-cluster server (https://kubernetes.default.svc) or the
 * name "in-cluster"; a remote server/name, or no destination at all, is excluded
 * (fail closed) and counted nowhere visible to non-admins. Cost: apps deploying to
 * remote clusters are absent until a multi-cluster slice exists. Escape hatch: a
 * per-cluster route that carries destination.server into resource.cluster.
 *
 * D-SERVICE-CLUSTER-SCOPED: an Application with a missing or empty
 * destination.namespace is cluster-scoped: visible to cluster-admin (scope.all)
 * only, namespace null, id = the app name. It no longer falls back to the ArgoCD
 * control-plane namespace (metadata.namespace), which would attribute it to the
 * wrong tenant.
 */
import type { ArgoApp } from "@/lib/argocd"
import type { TeamMapping } from "@/lib/role-filter"
import { namespaceMatchesScope } from "@/lib/role-filter"
import type { EffectiveScope } from "@/lib/scope"
import type { PlatformTool } from "@/lib/tools"
import type { EventResource } from "@/types/event-envelope"
import { DEFAULT_CLUSTER_ID } from "@/types/cluster"

export type ServiceSyncStatus = "Synced" | "OutOfSync" | "Unknown"
export type ServiceHealthStatus = "Healthy" | "Progressing" | "Degraded" | "Suspended" | "Missing" | "Unknown"

export interface ServiceDeepLink {
  /** PlatformTool id the URL was derived from. */
  tool: string
  label: string
  url: string
}

export interface ServiceLastDeploy {
  /** First 7 characters of the deployed revision. */
  revision: string | null
  deployedAt: string | null
}

export interface ServiceDomainObject {
  id: string
  name: string
  /** Destination namespace; null for a cluster-scoped Application (D-SERVICE-CLUSTER-SCOPED). */
  namespace: string | null
  /** Team (role-filter mapping) that owns the destination namespace; null when unmapped. */
  team: string | null
  sync: ServiceSyncStatus
  health: ServiceHealthStatus
  lastDeploy: ServiceLastDeploy | null
  links: ServiceDeepLink[]
  resource: EventResource
}

const SYNC: readonly ServiceSyncStatus[] = ["Synced", "OutOfSync"]
const HEALTH: readonly ServiceHealthStatus[] = ["Healthy", "Progressing", "Degraded", "Suspended", "Missing"]

/** tool id -> per-app path (the host comes from the tool's configured url). */
const LINK_PATHS: ReadonlyArray<{ tool: string; label: string; path: (name: string, namespace: string | null) => string }> = [
  { tool: "argocd", label: "ArgoCD application", path: (name) => `/applications/${encodeURIComponent(name)}` },
  { tool: "grafana", label: "Grafana dashboards", path: (name) => `/dashboards?query=${encodeURIComponent(name)}` },
]

export function normalizeSync(value: string | undefined): ServiceSyncStatus {
  return (SYNC as readonly string[]).includes(value ?? "") ? (value as ServiceSyncStatus) : "Unknown"
}

export function normalizeHealth(value: string | undefined): ServiceHealthStatus {
  return (HEALTH as readonly string[]).includes(value ?? "") ? (value as ServiceHealthStatus) : "Unknown"
}

const IN_CLUSTER_SERVER = "https://kubernetes.default.svc"
const IN_CLUSTER_NAME = "in-cluster"

/** D-SERVICE-CLUSTER-SCOPED: destination namespace, or null when missing/empty. */
export function appNamespace(app: ArgoApp): string | null {
  const ns = app.spec?.destination?.namespace
  return typeof ns === "string" && ns.trim().length > 0 ? ns : null
}

/** D-SERVICE-DEST-CLUSTER: every destination identifier present must be the in-cluster one, and at least one must be present. */
export function isInClusterDestination(app: ArgoApp): boolean {
  const server = app.spec?.destination?.server
  const name = app.spec?.destination?.name
  if (!server && !name) return false
  return (!server || server === IN_CLUSTER_SERVER) && (!name || name === IN_CLUSTER_NAME)
}

/** D5: true when ArgoCD gave us a known sync and health status for the app; an unknown value is incomplete. */
export function isAppStatusComplete(app: ArgoApp): boolean {
  return normalizeSync(app.status?.sync?.status) !== "Unknown" && normalizeHealth(app.status?.health?.status) !== "Unknown"
}

export function buildServiceLinks(
  name: string,
  namespace: string | null,
  tools: readonly Pick<PlatformTool, "id" | "url">[],
): ServiceDeepLink[] {
  const links: ServiceDeepLink[] = []
  for (const spec of LINK_PATHS) {
    const tool = tools.find((t) => t.id === spec.tool)
    if (!tool) continue
    let origin: string
    try {
      origin = new URL(tool.url).origin
    } catch {
      continue
    }
    links.push({ tool: spec.tool, label: spec.label, url: `${origin}${spec.path(name, namespace)}` })
  }
  return links
}

function lastDeploy(app: ArgoApp): ServiceLastDeploy | null {
  const h = app.status?.history?.at(-1)
  const op = app.status?.operationState
  const deployedAt = h?.deployedAt ?? op?.finishedAt ?? null
  // `||`, not `??`: a multi-source app has no single revision, and Argo CD reports "" in its syncResult.
  const revision = (h?.revision || op?.syncResult?.revision || app.status?.sync?.revision)?.slice(0, 7) ?? null
  return deployedAt === null && revision === null ? null : { revision, deployedAt }
}

export function projectServiceDomain(
  app: ArgoApp,
  teamMappings: readonly TeamMapping[],
  tools: readonly Pick<PlatformTool, "id" | "url">[],
): ServiceDomainObject {
  const namespace = appNamespace(app)
  const name = app.metadata.name
  return {
    id: namespace === null ? name : `${namespace}/${name}`,
    name,
    namespace,
    team: namespace === null ? null : (teamMappings.find((m) => namespaceMatchesScope(namespace, m.namespaces))?.group ?? null),
    sync: normalizeSync(app.status?.sync?.status),
    health: normalizeHealth(app.status?.health?.status),
    lastDeploy: lastDeploy(app),
    links: buildServiceLinks(name, namespace, tools),
    resource: { cluster: DEFAULT_CLUSTER_ID, ...(namespace === null ? {} : { namespace }), kind: "Application", name },
  }
}

/**
 * The Applications this route may show the caller: in-cluster destination only
 * (D-SERVICE-DEST-CLUSTER), then the effective scope (D2); cluster-scoped apps
 * only when scope.all. Pure.
 */
export function filterAppsForScope(
  apps: readonly ArgoApp[],
  scope: Pick<EffectiveScope, "all" | "namespaces">,
): ArgoApp[] {
  return apps.filter((a) => {
    if (!isInClusterDestination(a)) return false
    const ns = appNamespace(a)
    return scope.all || (ns !== null && scope.namespaces.has(ns))
  })
}

/** Applies the caller's effective scope (D2) and projects. Pure. */
export function projectServicesForScope(
  apps: readonly ArgoApp[],
  scope: Pick<EffectiveScope, "all" | "namespaces">,
  teamMappings: readonly TeamMapping[],
  tools: readonly Pick<PlatformTool, "id" | "url">[],
): ServiceDomainObject[] {
  return filterAppsForScope(apps, scope).map((a) => projectServiceDomain(a, teamMappings, tools))
}
