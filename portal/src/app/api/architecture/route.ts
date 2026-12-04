import { NextResponse } from "next/server"
import { K8sClusterContextError } from "@/lib/k8s-client"
import { clusterContextErrorResponse, clusterTail, isDefaultClusterId, parseClusterId } from "@/lib/cluster-request"
import { auth } from "@/lib/auth"
import { requireSessionAccess, type ScopeSession } from "@/lib/scope"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { getWorkloadSnapshot, workloadStatus, type WorkloadKind } from "@/lib/workload-health"
import { getArgoAppsResult, type ArgoAppsResult, type ArgoDependency } from "@/lib/argocd"

export const dynamic = "force-dynamic"

export interface ArchNode {
  id: string
  label: string
  group: "gateway" | "gitops" | "monitoring" | "storage" | "security" | "platform"
  status: "healthy" | "degraded" | "offline" | "unknown"
  responseMs: number
}

export interface ArchEdge {
  source: string
  target: string
  label?: string
}

export interface ArchitectureData {
  nodes: ArchNode[]
  edges: ArchEdge[]
  // #377: additive, default cluster only. "unavailable" means ArgoCD could not be read,
  // so the "unknown" statuses are missing evidence, not an unobserved-but-fine platform.
  dependency?: ArgoDependency
}

function mapArgoHealth(h?: string): ArchNode["status"] {
  switch (h) {
    case "Healthy":
    case "Suspended":
      return "healthy"
    case "Degraded":
    case "Progressing":
      return "degraded"
    case "Missing":
      return "offline"
    default:
      return "unknown"
  }
}

// D3 (#646): explicit workload identities match cluster charts/provisioning. Cost:
// names track releases; escape hatch: ArgoCD fallback only for existing apps.
const NODE_WORKLOAD: Record<string, [string, WorkloadKind, string]> = {
  portal: ["devtools", "Deployment", "narwhal-portal"],
  keycloak: ["iam", "StatefulSet", "keycloak"],
  apisix: ["platform-system", "Deployment", "apisix"],
  argocd: ["devtools", "Deployment", "argocd-server"],
  gitea: ["devtools", "Deployment", "gitea"],
  harbor: ["devtools", "Deployment", "harbor-core"],
  grafana: ["monitoring", "Deployment", "prometheus-stack-grafana"],
  prometheus: ["monitoring", "StatefulSet", "prometheus-prometheus-stack-kube-prom-prometheus"],
  alertmanager: ["monitoring", "StatefulSet", "alertmanager-prometheus-stack-kube-prom-alertmanager"],
  headlamp: ["devtools", "Deployment", "headlamp"],
  hubble: ["kube-system", "Deployment", "hubble-ui"],
  openbao: ["storage", "StatefulSet", "openbao"],
  "velero-ui": ["storage", "Deployment", "velero-ui"],
  cnpg: ["platform-system", "Deployment", "cnpg-cloudnative-pg"],
  seaweedfs: ["storage", "StatefulSet", "seaweedfs-master"],
  istio: ["istio-system", "Deployment", "istiod"],
  cilium: ["kube-system", "DaemonSet", "cilium"],
}
const NODE_APP: Record<string, string[]> = {
  apisix: ["apisix"], harbor: ["harbor"], grafana: ["prometheus-stack"],
  prometheus: ["prometheus-stack"], alertmanager: ["prometheus-stack"],
  headlamp: ["headlamp"], openbao: ["openbao"], "velero-ui": ["velero-ui", "velero"],
  seaweedfs: ["seaweedfs"], istio: ["istiod", "istio-base"],
}

const ARCHITECTURE_NODES: Omit<ArchNode, "status" | "responseMs">[] = [
  { id: "developer", label: "Developer", group: "platform" },
  { id: "portal", label: "IDP Portal", group: "platform" },
  { id: "keycloak", label: "Keycloak SSO", group: "security" },
  { id: "apisix", label: "APISIX Gateway", group: "gateway" },
  { id: "argocd", label: "ArgoCD", group: "gitops" },
  { id: "gitea", label: "Gitea", group: "gitops" },
  { id: "harbor", label: "Harbor", group: "storage" },
  { id: "grafana", label: "Grafana", group: "monitoring" },
  { id: "prometheus", label: "Prometheus", group: "monitoring" },
  { id: "alertmanager", label: "Alertmanager", group: "monitoring" },
  { id: "headlamp", label: "Headlamp", group: "platform" },
  { id: "hubble", label: "Hubble UI", group: "platform" },
  { id: "openbao", label: "OpenBao", group: "security" },
  { id: "velero-ui", label: "Velero UI", group: "storage" },
  { id: "k8s", label: "Kubernetes", group: "platform" },
  { id: "cnpg", label: "PostgreSQL (CNPG)", group: "storage" },
  { id: "seaweedfs", label: "SeaweedFS", group: "storage" },
  { id: "istio", label: "Istio Mesh", group: "gateway" },
  { id: "cilium", label: "Cilium CNI", group: "gateway" },
]

const ARCHITECTURE_EDGES: ArchEdge[] = [
  { source: "developer", target: "portal", label: "HTTPS" },
  { source: "developer", target: "apisix", label: "HTTPS" },
  { source: "portal", target: "keycloak", label: "OIDC" },
  { source: "portal", target: "prometheus", label: "PromQL" },
  { source: "portal", target: "argocd", label: "API" },
  { source: "portal", target: "alertmanager", label: "API" },
  { source: "apisix", target: "argocd", label: "proxy" },
  { source: "apisix", target: "gitea", label: "proxy" },
  { source: "apisix", target: "harbor", label: "proxy" },
  { source: "apisix", target: "grafana", label: "proxy" },
  { source: "apisix", target: "headlamp", label: "proxy" },
  { source: "apisix", target: "hubble", label: "proxy" },
  { source: "apisix", target: "openbao", label: "proxy" },
  { source: "apisix", target: "velero-ui", label: "proxy" },
  { source: "keycloak", target: "cnpg", label: "SQL" },
  { source: "gitea", target: "argocd", label: "webhook" },
  { source: "argocd", target: "k8s", label: "deploy" },
  { source: "harbor", target: "k8s", label: "pull" },
  { source: "prometheus", target: "k8s", label: "scrape" },
  { source: "prometheus", target: "alertmanager", label: "alert" },
  { source: "grafana", target: "prometheus", label: "query" },
  { source: "k8s", target: "cnpg", label: "operator" },
  { source: "k8s", target: "seaweedfs", label: "CSI" },
  { source: "k8s", target: "istio", label: "mesh" },
  { source: "k8s", target: "cilium", label: "CNI" },
  { source: "openbao", target: "k8s", label: "inject" },
]

export async function GET(request?: Request) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  // 360-S3: ?cluster_id= selects the cluster (absent = default, byte-identical to before).
  const parsed = parseClusterId(request ? new URL(request.url).searchParams : new URLSearchParams())
  if ("error" in parsed) return parsed.error
  const { clusterId } = parsed
  const isDefault = isDefaultClusterId(clusterId)
  try {
    return await readArchitecture(session, clusterId, isDefault)
  } catch (err) {
    const mapped = clusterContextErrorResponse(err, clusterId)
    if (mapped) return mapped
    throw err
  }
}

async function readArchitecture(session: ScopeSession, clusterId: string, isDefault: boolean) {
  // Validates the cluster (unknown -> 400, unconfigured -> 503) before the cache is read.
  const denied = await requireSessionAccess(session, clusterId)
  if (denied) return denied

  const cacheKey = isDefault ? cacheKeys.architectureTopology() : cacheKeys.architectureTopologyForCluster(clusterId)
  const cached = await cacheGet<ArchitectureData>(cacheKey)
  if (cached) return NextResponse.json(cached)

  // The portal has one ArgoCD (argocd.ts is single-URL), so its application health describes
  // the default cluster only: a non-default cluster's topology is resolved from that cluster's
  // own workload snapshot and never borrows the central ArgoCD's health.
  const [argo, snapshot] = await Promise.all([
    isDefault ? getArgoAppsResult() : Promise.resolve<ArgoAppsResult | null>(null),
    getWorkloadSnapshot(...clusterTail(clusterId)).catch((err) => {
      if (err instanceof K8sClusterContextError) throw err
      return { complete: false, workloads: [], hidden: [] }
    }),
  ])
  const apps = argo?.apps ?? []
  const healthByName = new Map(apps.map((a) => [a.metadata.name, a.status?.health?.status]))
  const argoReachable = apps.length > 0

  function resolveStatus(id: string): ArchNode["status"] {
    // "developer" is the human actor (always present).
    if (id === "developer") return "healthy"
    if (id === "k8s") return argoReachable ? "healthy" : "unknown"
    const target = NODE_WORKLOAD[id]
    const status = target && workloadStatus(snapshot, target[2], target[0], target[1])
    if (status) return status === "down" ? "offline" : status
    for (const appName of NODE_APP[id] ?? []) {
      if (healthByName.has(appName)) return mapArgoHealth(healthByName.get(appName))
    }
    return "unknown"
  }

  const data: ArchitectureData = {
    nodes: ARCHITECTURE_NODES.map((node) => ({ ...node, status: resolveStatus(node.id), responseMs: 0 })),
    edges: ARCHITECTURE_EDGES,
    ...(argo ? { dependency: { state: argo.state, ...(argo.reason ? { reason: argo.reason } : {}) } } : {}),
  }

  // D-377-NOCACHE: a topology built while ArgoCD is unavailable is not cached, so the
  // recovery shows on the next request instead of after the TTL. Cost: each request
  // during the outage waits for the ArgoCD timeout.
  if (argo?.state !== "unavailable") {
    await cacheSet(cacheKey, data, cacheTtl(isDefault ? "architectureTopology" : "architectureTopologyForCluster"))
  }
  return NextResponse.json(data)
}
