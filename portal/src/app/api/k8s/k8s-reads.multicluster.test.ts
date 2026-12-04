import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http"
import type { AddressInfo } from "node:net"
import { NextRequest } from "next/server"
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest"
import type { Cluster } from "@/types/cluster"

// 360-S3: /api/architecture, /api/namespaces and the /api/k8s read routes accept ?cluster_id=.
// Three local node:http servers play "Kubernetes API" (cluster A, cluster B, the process-global
// primary). Real route + scope + k8s-client + cache-keys code runs; only auth, the registry
// lookup, the cache backend and ArgoCD are replaced. Expected values come from the requirement:
// a cluster's request reads that cluster's data only and caches under that cluster's key.

interface MockApi {
  server: Server
  url: string
  hits: string[]
  tag: string
  namespaces: string[]
  /** portal deployment readiness (replicas/ready) — distinct per cluster so topology is attributable. */
  portal: { replicas: number; ready: number }
}

function startApi(tag: string, namespaces: string[], portal: MockApi["portal"]): Promise<MockApi> {
  const api: MockApi = { server: null as unknown as Server, url: "", hits: [], tag, namespaces, portal }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    api.hits.push(req.url ?? "")
    const path = (req.url ?? "").split("?")[0]
    res.setHeader("Content-Type", "application/json")
    const ns = (name: string) => ({ metadata: { name, labels: {}, creationTimestamp: "2026-01-01T00:00:00Z" }, status: { phase: "Active" } })
    const pod = (name: string, namespace: string) => ({
      metadata: { name, namespace, creationTimestamp: "2026-01-01T00:00:00Z", labels: { cluster: tag } },
      spec: { nodeName: `${tag}-node`, containers: [{ name: "main", image: `img-${tag}` }], serviceAccountName: `sa-${tag}` },
      status: { phase: "Running", podIP: "10.0.0.1", containerStatuses: [{ name: "main", ready: true, restartCount: 0 }] },
    })
    if (path === "/api/v1/namespaces") return void res.end(JSON.stringify({ metadata: {}, items: api.namespaces.map(ns) }))
    let m = /^\/api\/v1\/namespaces\/([^/]+)$/.exec(path)
    if (m && api.namespaces.includes(m[1])) return void res.end(JSON.stringify(ns(m[1])))
    m = /^\/api\/v1\/namespaces\/([^/]+)\/pods$/.exec(path)
    if (m) return void res.end(JSON.stringify({ items: [pod(`pod-${tag}`, m[1])] }))
    m = /^\/api\/v1\/namespaces\/([^/]+)\/pods\/([^/]+)$/.exec(path)
    if (m) return void res.end(JSON.stringify(pod(`${m[2]}-${tag}`, m[1])))
    m = /^\/api\/v1\/namespaces\/([^/]+)\/events$/.exec(path)
    if (m) {
      return void res.end(JSON.stringify({ items: [{ type: "Normal", reason: `Reason-${tag}`, message: `event from ${tag}`, metadata: { creationTimestamp: "2026-01-01T00:00:00Z" } }] }))
    }
    if (path === "/apis/apps/v1/deployments") {
      return void res.end(JSON.stringify({ metadata: {}, items: [
        { metadata: { name: "narwhal-portal", namespace: "devtools" }, spec: { replicas: api.portal.replicas }, status: { readyReplicas: api.portal.ready } },
      ] }))
    }
    if (path === "/apis/apps/v1/statefulsets" || path === "/apis/apps/v1/daemonsets" || path === "/api/v1/pods") {
      return void res.end(JSON.stringify({ metadata: {}, items: [] }))
    }
    res.writeHead(404).end()
  }
  api.server = createServer(handler)
  return new Promise((resolve) => {
    api.server.listen(0, "127.0.0.1", () => {
      api.url = `http://127.0.0.1:${(api.server.address() as AddressInfo).port}`
      resolve(api)
    })
  })
}

let apiA: MockApi
let apiB: MockApi
let apiPrimary: MockApi

const registry = new Map<string, Cluster>()
vi.mock("@/lib/cluster-registry", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/cluster-registry")>()),
  getCluster: async (id: string) => registry.get(id) ?? null,
}))
vi.mock("@/lib/config", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/config")>()),
  getK8sApiServer: () => globalThis.__mcPrimaryUrl as string,
}))
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
// D-TEAM-MAPPING-CLUSTER fixture: the static team mappings this file's non-admin tests resolve against.
vi.mock("fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("fs")>()
  const config = JSON.stringify({
    teamMappings: [
      { group: "team-x", namespaces: ["app-ns"], argocdProjects: [] },
      { group: "team-b", namespaces: ["app-ns"], argocdProjects: [], clusters: ["cluster-b"] },
      { group: "team-all", namespaces: ["app-ns"], argocdProjects: [], clusters: ["*"] },
    ],
  })
  const readFileSync = ((path: unknown, ...rest: unknown[]) =>
    String(path).endsWith("role-filter.json")
      ? config
      : (actual.readFileSync as (...a: unknown[]) => unknown)(path, ...rest)) as typeof actual.readFileSync
  return { ...actual, default: { ...actual, readFileSync }, readFileSync }
})

const mockCache = new Map<string, unknown>()
vi.mock("@/lib/valkey", () => ({
  cacheGet: vi.fn(async (key: string) => mockCache.get(key) ?? null),
  cacheGetWithMeta: vi.fn(async (key: string) => (mockCache.has(key) ? { value: mockCache.get(key), cachedAt: "2026-01-02T00:00:00Z" } : null)),
  cacheSet: vi.fn(async (key: string, val: unknown) => void mockCache.set(key, val)),
  cacheDel: vi.fn(),
}))
const getArgoAppsResult = vi.fn()
vi.mock("@/lib/argocd", () => ({ getArgoAppsResult: (...a: unknown[]) => getArgoAppsResult(...a) }))

declare global {
  var __mcPrimaryUrl: string | undefined
}

const { auth } = await import("@/lib/auth")
const { GET: getArchitecture } = await import("@/app/api/architecture/route")
const { GET: getNamespaces } = await import("@/app/api/namespaces/route")
const { GET: getPods } = await import("./pods/route")
const { GET: getEvents } = await import("./events/route")
const { GET: getResource } = await import("./resource/route")
const { cacheKeys } = await import("@/lib/cache-keys")

const adminSession = { groups: ["cluster-admin"], teams: [], user: { role: "cluster-admin" } }

function cluster(id: string, apiServerEnvVar: string, tokenEnvVar: string): Cluster {
  return {
    id, name: id, environment: "development", provider: "other", region: null, endpointHint: null,
    credentialRef: { apiServerEnvVar, tokenEnvVar },
    capabilities: { argocd: "unavailable", metrics: "unavailable", events: "unavailable", storage: "unavailable", rbac: "unavailable", logs: "unavailable" },
    status: "unknown", registeredAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z",
  }
}

const req = (path: string, clusterId?: string) => {
  const sep = path.includes("?") ? "&" : "?"
  return new NextRequest(`http://localhost${path}${clusterId === undefined ? "" : `${sep}cluster_id=${encodeURIComponent(clusterId)}`}`)
}

// One entry per migrated route; `data` extracts the cluster-identifying value from the 200 body.
const routes = [
  { name: "/api/namespaces", call: (c?: string) => getNamespaces(req("/api/namespaces", c)), data: async (r: Response) => (await r.json() as Array<{ name: string }>).map((n) => n.name).sort().join(",") },
  { name: "/api/k8s/pods", call: (c?: string) => getPods(req("/api/k8s/pods?namespace=app-ns", c)), data: async (r: Response) => (await r.json() as { pods: Array<{ name: string }> }).pods.map((p) => p.name).join(",") },
  { name: "/api/k8s/events", call: (c?: string) => getEvents(req("/api/k8s/events?namespace=app-ns&name=web", c)), data: async (r: Response) => (await r.json() as { events: Array<{ reason: string }> }).events.map((e) => e.reason).join(",") },
  { name: "/api/k8s/resource", call: (c?: string) => getResource(req("/api/k8s/resource?kind=Pod&namespace=app-ns&name=web", c)), data: async (r: Response) => (await r.json() as { name: string }).name },
  { name: "/api/architecture", call: (c?: string) => getArchitecture(req("/api/architecture", c)), data: async (r: Response) => (await r.json() as { nodes: Array<{ id: string; status: string }> }).nodes.find((n) => n.id === "portal")?.status ?? "" },
] as const

// What each route returns per cluster, derived from the fixture definition above (not from running the routes).
const expected: Record<string, { a: string; b: string; primary: string }> = {
  "/api/namespaces": { a: "a-one,app-ns", b: "app-ns,b-one", primary: "app-ns,p-one" },
  "/api/k8s/pods": { a: "pod-a", b: "pod-b", primary: "pod-primary" },
  "/api/k8s/events": { a: "Reason-a", b: "Reason-b", primary: "Reason-primary" },
  "/api/k8s/resource": { a: "web-a", b: "web-b", primary: "web-primary" },
  // readiness 1/1 -> healthy, 0/1 -> down(offline), 1/2 -> degraded
  "/api/architecture": { a: "healthy", b: "offline", primary: "degraded" },
}

const totalHits = () => apiA.hits.length + apiB.hits.length + apiPrimary.hits.length

beforeAll(async () => {
  apiA = await startApi("a", ["a-one", "app-ns"], { replicas: 1, ready: 1 })
  apiB = await startApi("b", ["b-one", "app-ns"], { replicas: 1, ready: 0 })
  apiPrimary = await startApi("primary", ["p-one", "app-ns"], { replicas: 2, ready: 1 })
  globalThis.__mcPrimaryUrl = apiPrimary.url
})

afterAll(async () => {
  delete globalThis.__mcPrimaryUrl
  await Promise.all([apiA, apiB, apiPrimary].filter(Boolean).map((a) => new Promise<void>((resolve) => a.server.close(() => resolve()))))
})

beforeEach(() => {
  for (const a of [apiA, apiB, apiPrimary]) a.hits.length = 0
  mockCache.clear()
  getArgoAppsResult.mockReset()
  getArgoAppsResult.mockResolvedValue({ apps: [{ metadata: { name: "prometheus-stack" }, status: { health: { status: "Healthy" } } }], state: "ok" })
  vi.mocked(auth).mockResolvedValue(adminSession as never)
  registry.clear()
  registry.set("cluster-a", cluster("cluster-a", "MC3_A_API", "MC3_A_TOKEN"))
  registry.set("cluster-b", cluster("cluster-b", "MC3_B_API", "MC3_B_TOKEN"))
  registry.set("no-env", cluster("no-env", "MC3_NOENV_API", "MC3_NOENV_TOKEN"))
  vi.stubEnv("MC3_A_API", apiA.url)
  vi.stubEnv("MC3_A_TOKEN", "token-a")
  vi.stubEnv("MC3_B_API", apiB.url)
  vi.stubEnv("MC3_B_TOKEN", "token-b")
  vi.stubEnv("MC3_NOENV_TOKEN", "present-but-useless")
  delete process.env.MC3_NOENV_API
})

describe.each(routes)("$name cluster isolation", (route) => {
  it("cluster-a data never comes from B or the primary, and the reverse", async () => {
    const resA = await route.call("cluster-a")
    expect(resA.status).toBe(200)
    expect(await route.data(resA)).toBe(expected[route.name].a)
    expect(apiA.hits.length).toBeGreaterThan(0)
    expect(apiB.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)

    for (const a of [apiA, apiB, apiPrimary]) a.hits.length = 0
    mockCache.clear()
    const resB = await route.call("cluster-b")
    expect(resB.status).toBe(200)
    expect(await route.data(resB)).toBe(expected[route.name].b)
    expect(apiB.hits.length).toBeGreaterThan(0)
    expect(apiA.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)
  })

  it("caches per cluster: B is not answered from A's entry, a repeat is served without upstream calls", async () => {
    expect(await route.data(await route.call("cluster-a"))).toBe(expected[route.name].a)
    expect([...mockCache.keys()].filter((k) => k.startsWith("cluster:cluster-a:")).length).toBeGreaterThan(0)
    expect([...mockCache.keys()].some((k) => k.includes("cluster-b"))).toBe(false)

    expect(await route.data(await route.call("cluster-b"))).toBe(expected[route.name].b)
    const before = totalHits()
    expect(await route.data(await route.call("cluster-a"))).toBe(expected[route.name].a)
    expect(await route.data(await route.call("cluster-b"))).toBe(expected[route.name].b)
    expect(totalHits()).toBe(before)
  })

  it("a poisoned cluster-a entry never reaches cluster-b or the default", async () => {
    // Populate A, then overwrite every cluster-a key with a sentinel; B and default must be unaffected.
    await route.call("cluster-a")
    for (const k of [...mockCache.keys()]) if (k.startsWith("cluster:cluster-a:")) mockCache.set(k, [])
    expect(await route.data(await route.call("cluster-b"))).toBe(expected[route.name].b)
    expect(await route.data(await route.call())).toBe(expected[route.name].primary)
  })

  it.each([["nope"], ["a:b"], ["Cluster-A"], ["../primary"]])("cluster_id=%j is a 400 and hits nothing", async (id) => {
    const res = await route.call(id)
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: "ValidationError", field: "cluster_id" })
    expect(totalHits()).toBe(0)
  })

  it("a registered but unconfigured cluster is a 503 and hits nothing", async () => {
    const res = await route.call("no-env")
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "cluster credentials are not configured", cluster_id: "no-env" })
    expect(totalHits()).toBe(0)
  })

  it("an unconfigured cluster is not answered from a stale cache entry", async () => {
    // Pre-fill the exact keys each route would read (captured from a real cluster-a run, then renamed),
    // so a route that read its cache before resolving the cluster would answer 200 from them.
    await route.call("cluster-a")
    const prefilled = new Map<string, unknown>()
    for (const [k, v] of mockCache) prefilled.set(k.replace("cluster:cluster-a:", "cluster:no-env:"), v)
    mockCache.clear()
    for (const [k, v] of prefilled) mockCache.set(k, v)
    expect([...mockCache.keys()].filter((k) => k.startsWith("cluster:no-env:")).length).toBeGreaterThan(0)
    const hitsBefore = totalHits()
    expect((await route.call("no-env")).status).toBe(503)
    expect(totalHits()).toBe(hitsBefore)
  })

  it("default path: no cluster_id and cluster_id=primary both read the primary and use the unprefixed keys", async () => {
    expect(await route.data(await route.call())).toBe(expected[route.name].primary)
    const keysNoParam = [...mockCache.keys()].sort()
    expect(keysNoParam.length).toBeGreaterThan(0)
    expect(keysNoParam.some((k) => k.startsWith("cluster:"))).toBe(false)
    expect(apiA.hits).toHaveLength(0)
    expect(apiB.hits).toHaveLength(0)

    mockCache.clear()
    expect(await route.data(await route.call("primary"))).toBe(expected[route.name].primary)
    expect([...mockCache.keys()].sort()).toEqual(keysNoParam)
  })
})

describe("cache key shapes (360-S3)", () => {
  it("non-default clusters get cluster:{id}: prefixed keys and the default keeps today's strings", async () => {
    await getPods(req("/api/k8s/pods?namespace=app-ns&app=web", "cluster-a"))
    await getEvents(req("/api/k8s/events?namespace=app-ns&name=web", "cluster-a"))
    await getResource(req("/api/k8s/resource?kind=Pod&namespace=app-ns&name=web", "cluster-a"))
    await getArchitecture(req("/api/architecture", "cluster-a"))
    const keys = [...mockCache.keys()]
    expect(keys).toContain("cluster:cluster-a:k8s:pods:app-ns:web")
    expect(keys).toContain("cluster:cluster-a:k8s:events:app-ns:web")
    expect(keys).toContain("cluster:cluster-a:k8s:resource:app-ns:web")
    expect(keys).toContain("cluster:cluster-a:architecture:topology")
    expect(keys).toContain("cluster:cluster-a:architecture:workloads")
    expect(keys.filter((k) => !k.startsWith("cluster:cluster-a:"))).toEqual([])

    mockCache.clear()
    await getPods(req("/api/k8s/pods?namespace=app-ns&app=web"))
    await getArchitecture(req("/api/architecture"))
    // k8s:namespaces is the scope resolution's own (S1) default-cluster entry, unchanged.
    expect([...mockCache.keys()].sort()).toEqual(["architecture:topology", "architecture:workloads", "k8s:namespaces", "k8s:pods:app-ns:web"])
    expect(cacheKeys.architectureTopology()).toBe("architecture:topology")
  })
})

describe("/api/architecture ArgoCD attribution", () => {
  it("the central ArgoCD health is used for the default cluster only", async () => {
    const grafana = async (c?: string) => {
      const body = await (await getArchitecture(req("/api/architecture", c))).json() as { nodes: Array<{ id: string; status: string }> }
      return body.nodes.find((n) => n.id === "grafana")?.status
    }
    expect(await grafana()).toBe("healthy")
    expect(getArgoAppsResult).toHaveBeenCalledTimes(1)
    mockCache.clear()
    expect(await grafana("cluster-a")).toBe("unknown")
    expect(getArgoAppsResult).toHaveBeenCalledTimes(1)
  })
})

// D-TEAM-MAPPING-CLUSTER: a static team mapping is primary-only unless it names the cluster or "*".
// Fixture: team-x -> app-ns (no `clusters`), team-b -> app-ns on cluster-b, team-all -> app-ns on "*".
describe.each(routes.filter((r) => r.name !== "/api/architecture"))("$name team mappings per cluster", (route) => {
  const as = (team: string) => vi.mocked(auth).mockResolvedValue({ groups: ["developer"], teams: [team], user: { role: "developer" } } as never)

  it("a team mapped without `clusters` sees app-ns on the primary but is refused on cluster-b", async () => {
    as("team-x")
    expect(await route.data(await route.call())).toBe(expected[route.name].primary.replace(/p-one,?|,p-one/, ""))
    const before = apiB.hits.length
    const res = await route.call("cluster-b")
    expect(res.status).toBe(403)
    expect(await res.json()).toMatchObject({ code: "ACCESS_NOT_GRANTED" })
    // only the scope's namespace-label lookup may reach B; no pods/events/resource read happens
    expect(apiB.hits.slice(before).every((h) => h.startsWith("/api/v1/namespaces?") || h === "/api/v1/namespaces")).toBe(true)
  })

  it("the same team with `clusters: [cluster-b]` sees app-ns on cluster-b only", async () => {
    as("team-b")
    expect(await route.data(await route.call("cluster-b"))).toBe(expected[route.name].b.replace(/b-one,?|,b-one/, ""))
    expect((await route.call("cluster-a")).status).toBe(403)
  })

  it('`clusters: ["*"]` covers every cluster', async () => {
    as("team-all")
    for (const id of ["cluster-a", "cluster-b", undefined] as const) {
      const key = id === "cluster-a" ? "a" : id === "cluster-b" ? "b" : "primary"
      const res = await route.call(id)
      expect(res.status).toBe(200)
      const all = expected[route.name][key]
      expect(await route.data(res)).toBe(all.replace(/(p|a|b)-one,?|,(p|a|b)-one/, ""))
    }
  })
})
