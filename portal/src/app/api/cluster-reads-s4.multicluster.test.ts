import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http"
import type { AddressInfo } from "node:net"
import { NextRequest } from "next/server"
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest"
import type { Cluster } from "@/types/cluster"

// 360-S4: GET /api/settings/certs, /api/settings/policies, /api/governance/rbac and
// /api/domain/policies accept ?cluster_id=. Same harness as k8s/k8s-reads.multicluster.test.ts:
// three local node:http servers play "Kubernetes API" (cluster A, cluster B, the process-global
// primary); real route + scope + k8s-client + cache-keys code runs, only auth, the registry
// lookup and the cache backend are replaced. Expected values come from the requirement: a
// cluster's request reads that cluster's data only and caches under that cluster's key.

interface MockApi {
  server: Server
  url: string
  hits: string[]
  tag: string
}

function startApi(tag: string): Promise<MockApi> {
  const api: MockApi = { server: null as unknown as Server, url: "", hits: [], tag }
  const list = (items: unknown[]) => JSON.stringify({ metadata: {}, items })
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    api.hits.push(req.url ?? "")
    const path = (req.url ?? "").split("?")[0]
    res.setHeader("Content-Type", "application/json")
    const ns = (name: string) => ({ metadata: { name, labels: {}, creationTimestamp: "2026-01-01T00:00:00Z" }, status: { phase: "Active" } })
    const policy = (name: string, namespace?: string) => ({ metadata: { name, ...(namespace ? { namespace } : {}) }, spec: { rules: [] } })
    if (path === "/api/v1/namespaces") return void res.end(list(["app-ns", `${tag}-one`].map(ns)))
    const m = /^\/api\/v1\/namespaces\/([^/]+)$/.exec(path)
    if (m && ["app-ns", `${tag}-one`].includes(m[1])) return void res.end(JSON.stringify(ns(m[1])))
    if (path === "/apis/cert-manager.io/v1/certificates") {
      return void res.end(list([{ metadata: { name: `cert-${tag}`, namespace: "app-ns" }, spec: { dnsNames: [`${tag}.example`] } }]))
    }
    if (path === "/apis/kyverno.io/v1/clusterpolicies") return void res.end(list([policy(`cpol-${tag}`)]))
    if (path === "/apis/kyverno.io/v1/policies") return void res.end(list([policy(`npol-${tag}`, "app-ns")]))
    // D-KYV-CEL: the policies.kyverno.io/v1 CEL types and exceptions (none in this fixture).
    if (path.startsWith("/apis/policies.kyverno.io/v1/")) return void res.end(list([]))
    // #365 evidence: one failing result per cluster whose resource name carries the cluster tag.
    if (path === "/apis/wgpolicyk8s.io/v1alpha2/policyreports") {
      return void res.end(list([{ metadata: { namespace: "app-ns" }, results: [{ policy: `cpol-${tag}`, rule: "r", result: "fail", resources: [{ kind: "Pod", namespace: "app-ns", name: `bad-${tag}` }] }] }]))
    }
    if (path === "/apis/wgpolicyk8s.io/v1alpha2/clusterpolicyreports" || path === "/apis/kyverno.io/v2/policyexceptions") return void res.end(list([]))
    if (path === "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings") {
      return void res.end(list([{ metadata: { name: `crb-${tag}` }, roleRef: { kind: "ClusterRole", name: "view" }, subjects: [] }]))
    }
    if (path === "/apis/rbac.authorization.k8s.io/v1/rolebindings") {
      return void res.end(list([{ metadata: { name: `rb-${tag}`, namespace: "app-ns" }, roleRef: { kind: "Role", name: "edit" }, subjects: [] }]))
    }
    if (path === "/apis/rbac.authorization.k8s.io/v1/clusterroles" || path === "/apis/rbac.authorization.k8s.io/v1/roles") {
      return void res.end(list([]))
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
  getK8sApiServer: () => globalThis.__mc4PrimaryUrl as string,
}))
vi.mock("@/lib/auth", () => {
  const auth = vi.fn()
  return {
    auth,
    // The role gate only (hasSessionAccess is covered by the S3 suite): the caller's role must be listed.
    requireRole: async (...roles: string[]) => {
      const session = await auth()
      if (!session) return { error: "unauthorized" }
      return roles.includes(session.user.role) ? { session } : { error: "forbidden" }
    },
  }
})
// D-TEAM-MAPPING-CLUSTER fixture (same as the S3 suite).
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

declare global {
  var __mc4PrimaryUrl: string | undefined
}

const { auth } = await import("@/lib/auth")
const { GET: getCerts } = await import("./settings/certs/route")
const { GET: getPolicies } = await import("./settings/policies/route")
const { GET: getRbac } = await import("./governance/rbac/route")
const { GET: getDomainPolicies } = await import("./domain/policies/route")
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

const req = (path: string, clusterId?: string) =>
  new NextRequest(`http://localhost${path}${clusterId === undefined ? "" : `?cluster_id=${encodeURIComponent(clusterId)}`}`)

const names = (xs: Array<{ name: string }>) => xs.map((x) => x.name).sort().join(",")

// `data` extracts the cluster-identifying value from the 200 body; `adminOnly` routes sit behind requireRole("cluster-admin").
const routes = [
  { name: "/api/settings/certs", adminOnly: true, call: (c?: string) => getCerts(req("/api/settings/certs", c)), data: async (r: Response) => names(await r.json()) },
  { name: "/api/settings/policies", adminOnly: true, call: (c?: string) => getPolicies(req("/api/settings/policies", c)), data: async (r: Response) => names(await r.json()) },
  { name: "/api/governance/rbac", adminOnly: true, call: (c?: string) => getRbac(req("/api/governance/rbac", c)), data: async (r: Response) => names((await r.json()).bindings) },
  { name: "/api/domain/policies", adminOnly: false, call: (c?: string) => getDomainPolicies(req("/api/domain/policies", c)), data: async (r: Response) => names((await r.json()).items) },
] as const

// What each route returns per cluster, derived from the fixture definition above (not from running the routes).
const expected: Record<string, { a: string; b: string; primary: string }> = {
  "/api/settings/certs": { a: "cert-a", b: "cert-b", primary: "cert-primary" },
  "/api/settings/policies": { a: "cpol-a,npol-a", b: "cpol-b,npol-b", primary: "cpol-primary,npol-primary" },
  "/api/governance/rbac": { a: "crb-a,rb-a", b: "crb-b,rb-b", primary: "crb-primary,rb-primary" },
  "/api/domain/policies": { a: "cpol-a,npol-a", b: "cpol-b,npol-b", primary: "cpol-primary,npol-primary" },
}

const totalHits = () => apiA.hits.length + apiB.hits.length + apiPrimary.hits.length

beforeAll(async () => {
  apiA = await startApi("a")
  apiB = await startApi("b")
  apiPrimary = await startApi("primary")
  globalThis.__mc4PrimaryUrl = apiPrimary.url
})

afterAll(async () => {
  delete globalThis.__mc4PrimaryUrl
  await Promise.all([apiA, apiB, apiPrimary].filter(Boolean).map((a) => new Promise<void>((resolve) => a.server.close(() => resolve()))))
})

beforeEach(() => {
  for (const a of [apiA, apiB, apiPrimary]) a.hits.length = 0
  mockCache.clear()
  vi.mocked(auth).mockResolvedValue(adminSession as never)
  registry.clear()
  registry.set("cluster-a", cluster("cluster-a", "MC4_A_API", "MC4_A_TOKEN"))
  registry.set("cluster-b", cluster("cluster-b", "MC4_B_API", "MC4_B_TOKEN"))
  registry.set("no-env", cluster("no-env", "MC4_NOENV_API", "MC4_NOENV_TOKEN"))
  vi.stubEnv("MC4_A_API", apiA.url)
  vi.stubEnv("MC4_A_TOKEN", "token-a")
  vi.stubEnv("MC4_B_API", apiB.url)
  vi.stubEnv("MC4_B_TOKEN", "token-b")
  vi.stubEnv("MC4_NOENV_TOKEN", "present-but-useless")
  delete process.env.MC4_NOENV_API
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
    expect(mockCache.size).toBeGreaterThan(0)
    expect([...mockCache.keys()].some((k) => k.includes("cluster-b"))).toBe(false)

    expect(await route.data(await route.call("cluster-b"))).toBe(expected[route.name].b)
    const before = totalHits()
    expect(await route.data(await route.call("cluster-a"))).toBe(expected[route.name].a)
    expect(await route.data(await route.call("cluster-b"))).toBe(expected[route.name].b)
    expect(totalHits()).toBe(before)
  })

  it("a poisoned cluster-a entry never reaches cluster-b or the default", async () => {
    await route.call("cluster-a")
    const aKeys = [...mockCache.keys()].filter((k) => k.includes("cluster-a"))
    expect(aKeys.length).toBeGreaterThan(0)
    for (const k of aKeys) {
      const v = mockCache.get(k)
      // sentinel shaped like each cache's value (list, rbac response, or domain cache entry)
      mockCache.set(k, Array.isArray(v) ? [] : (v as { bindings?: unknown }).bindings ? { bindings: [], summary: {} } : { items: [], cachedAt: "2026-01-02T00:00:00Z" })
    }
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
    // Pre-fill what the route would read for no-env (captured from a real cluster-a run). The domain
    // route keys by scope fingerprint, which embeds the cluster id, so rename that segment too.
    await route.call("cluster-a")
    const prefilled = new Map<string, unknown>()
    for (const [k, v] of mockCache) prefilled.set(k.replace("cluster:cluster-a:", "cluster:no-env:"), v)
    mockCache.clear()
    for (const [k, v] of prefilled) mockCache.set(k, v)
    if (route.name !== "/api/domain/policies") {
      expect([...mockCache.keys()].filter((k) => k.startsWith("cluster:no-env:")).length).toBeGreaterThan(0)
    }
    const hitsBefore = totalHits()
    expect((await route.call("no-env")).status).toBe(503)
    expect(totalHits()).toBe(hitsBefore)
  })

  it("an unregistered cluster is a 400 even when a stale entry sits under its key", async () => {
    await route.call("cluster-a")
    for (const [k, v] of [...mockCache]) mockCache.set(k.replace("cluster:cluster-a:", "cluster:ghost:"), v)
    const hitsBefore = totalHits()
    expect((await route.call("ghost")).status).toBe(400)
    expect(totalHits()).toBe(hitsBefore)
  })

  it("default path: no cluster_id and cluster_id=primary both read the primary and use the unprefixed keys", async () => {
    expect(await route.data(await route.call())).toBe(expected[route.name].primary)
    const keysNoParam = [...mockCache.keys()].sort()
    expect(keysNoParam.length).toBeGreaterThan(0)
    expect(keysNoParam.some((k) => k.includes("cluster:"))).toBe(false)
    expect(apiA.hits).toHaveLength(0)
    expect(apiB.hits).toHaveLength(0)

    mockCache.clear()
    expect(await route.data(await route.call("primary"))).toBe(expected[route.name].primary)
    expect([...mockCache.keys()].sort()).toEqual(keysNoParam)
  })
})

describe("cache key shapes (360-S4)", () => {
  it("non-default clusters get cluster:{id}: prefixed keys and the default keeps today's strings", async () => {
    await getCerts(req("/api/settings/certs", "cluster-a"))
    await getPolicies(req("/api/settings/policies", "cluster-a"))
    await getRbac(req("/api/governance/rbac", "cluster-a"))
    const keys = [...mockCache.keys()].sort()
    expect(keys).toEqual([
      "cluster:cluster-a:governance:rbac:v2",
      "cluster:cluster-a:k8s:certs",
      "cluster:cluster-a:k8s:kyverno",
      "cluster:cluster-a:k8s:rbac",
    ])

    mockCache.clear()
    await getCerts(req("/api/settings/certs"))
    await getPolicies(req("/api/settings/policies"))
    await getRbac(req("/api/governance/rbac"))
    expect([...mockCache.keys()].sort()).toEqual(["governance:rbac:v2", "k8s:certs", "k8s:kyverno", "k8s:rbac"])
    expect(cacheKeys.k8sCerts()).toBe("k8s:certs")
  })
})

// The three config routes are cluster-admin only: a non-admin is refused on every cluster whatever
// the team mapping says, and is refused before the cluster is looked at (no registry probing).
describe.each(routes.filter((r) => r.adminOnly))("$name is cluster-admin only on every cluster", (route) => {
  it.each([["team-x"], ["team-b"], ["team-all"]])("developer in %s gets 403 on the primary and on cluster-b", async (team) => {
    vi.mocked(auth).mockResolvedValue({ groups: ["developer"], teams: [team], user: { role: "developer" } } as never)
    for (const id of [undefined, "cluster-b", "ghost"] as const) {
      expect((await route.call(id)).status, `${team} ${id}`).toBe(403)
    }
    expect(totalHits()).toBe(0)
  })
})

// D-TEAM-MAPPING-CLUSTER: a static team mapping is primary-only unless it names the cluster or "*".
// Fixture: team-x -> app-ns (no `clusters`), team-b -> app-ns on cluster-b, team-all -> app-ns on "*".
// A non-admin sees only namespaced policies in their scope, so each cluster yields `npol-<tag>`.
describe("/api/domain/policies evidence per cluster (#365)", () => {
  it("each cluster's violation evidence comes from its own reports, never another cluster's", async () => {
    const body = async (c: string) => (await getDomainPolicies(req("/api/domain/policies", c))).json() as Promise<{ items: Array<{ id: string; evidence: { fail: number | null; sample: Array<{ name: string }> } }> }>
    const a = (await body("cluster-a")).items.find((i) => i.id === "cluster/cpol-a")!
    expect(a.evidence.fail).toBe(1)
    expect(a.evidence.sample.map((x) => x.name)).toEqual(["bad-a"])
    mockCache.clear()
    const b = await body("cluster-b")
    expect(JSON.stringify(b)).not.toContain("bad-a")
    expect(b.items.find((i) => i.id === "cluster/cpol-b")!.evidence.sample.map((x) => x.name)).toEqual(["bad-b"])
  })
})

describe("/api/domain/policies team mappings per cluster", () => {
  const route = routes.find((r) => r.name === "/api/domain/policies")!
  const as = (team: string) => vi.mocked(auth).mockResolvedValue({ groups: ["developer"], teams: [team], user: { role: "developer" } } as never)

  it("a team mapped without `clusters` sees app-ns policies on the primary but is refused on cluster-b", async () => {
    as("team-x")
    expect(await route.data(await route.call())).toBe("npol-primary")
    const res = await route.call("cluster-b")
    expect(res.status).toBe(403)
    expect(await res.json()).toMatchObject({ code: "ACCESS_NOT_GRANTED" })
    expect(apiB.hits.every((h) => h.startsWith("/api/v1/namespaces"))).toBe(true)
  })

  it("the same team with `clusters: [cluster-b]` sees cluster-b only", async () => {
    as("team-b")
    expect(await route.data(await route.call("cluster-b"))).toBe("npol-b")
    expect((await route.call("cluster-a")).status).toBe(403)
  })

  it('`clusters: ["*"]` covers every cluster', async () => {
    as("team-all")
    expect(await route.data(await route.call("cluster-a"))).toBe("npol-a")
    expect(await route.data(await route.call("cluster-b"))).toBe("npol-b")
    expect(await route.data(await route.call())).toBe("npol-primary")
  })

  it("scope fingerprints are per cluster, so one team's entry on cluster-a is not served on cluster-b", async () => {
    as("team-all")
    await route.call("cluster-a")
    const before = apiB.hits.length
    expect(await route.data(await route.call("cluster-b"))).toBe("npol-b")
    expect(apiB.hits.length).toBeGreaterThan(before)
  })
})
