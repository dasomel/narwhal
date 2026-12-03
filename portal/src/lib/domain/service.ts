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
 * D5: an Application missing status.sync or status.health is an incomplete
 * payload; the item is still served ("Unknown") and the route reports capability
 * "partial".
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
  namespace: string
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
const LINK_PATHS: ReadonlyArray<{ tool: string; label: string; path: (name: string, namespace: string) => string }> = [
  { tool: "argocd", label: "ArgoCD application", path: (name) => `/applications/${encodeURIComponent(name)}` },
  { tool: "grafana", label: "Grafana dashboards", path: (name) => `/dashboards?query=${encodeURIComponent(name)}` },
]

export function normalizeSync(value: string | undefined): ServiceSyncStatus {
  return (SYNC as readonly string[]).includes(value ?? "") ? (value as ServiceSyncStatus) : "Unknown"
}

export function normalizeHealth(value: string | undefined): ServiceHealthStatus {
  return (HEALTH as readonly string[]).includes(value ?? "") ? (value as ServiceHealthStatus) : "Unknown"
}

export function appNamespace(app: ArgoApp): string {
  return app.spec?.destination?.namespace ?? app.metadata.namespace ?? "default"
}

/** D5: true when ArgoCD gave us both sync and health status for the app. */
export function isAppStatusComplete(app: ArgoApp): boolean {
  return Boolean(app.status?.sync?.status) && Boolean(app.status?.health?.status)
}

export function buildServiceLinks(
  name: string,
  namespace: string,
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
  const revision = (h?.revision ?? op?.syncResult?.revision ?? app.status?.sync?.revision ?? null)?.slice(0, 7) ?? null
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
    id: `${namespace}/${name}`,
    name,
    namespace,
    team: teamMappings.find((m) => namespaceMatchesScope(namespace, m.namespaces))?.group ?? null,
    sync: normalizeSync(app.status?.sync?.status),
    health: normalizeHealth(app.status?.health?.status),
    lastDeploy: lastDeploy(app),
    links: buildServiceLinks(name, namespace, tools),
    resource: { cluster: DEFAULT_CLUSTER_ID, namespace, kind: "Application", name },
  }
}

/** Applies the caller's effective scope (D2) and projects. Pure. */
export function projectServicesForScope(
  apps: readonly ArgoApp[],
  scope: Pick<EffectiveScope, "all" | "namespaces">,
  teamMappings: readonly TeamMapping[],
  tools: readonly Pick<PlatformTool, "id" | "url">[],
): ServiceDomainObject[] {
  return apps
    .filter((a) => scope.all || scope.namespaces.has(appNamespace(a)))
    .map((a) => projectServiceDomain(a, teamMappings, tools))
}
