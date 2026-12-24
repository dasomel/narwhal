import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

const mockAuth = vi.hoisted(() => vi.fn())
const mockGetNamespaces = vi.hoisted(() => vi.fn())

// Drive the real requireRole() -> hasSessionAccess() -> getEffectiveScope() chain;
// stub only NextAuth's module-load wrapper and the upstream namespace list.
vi.mock("next-auth", () => ({
  default: () => ({ handlers: {}, auth: mockAuth, signIn: vi.fn(), signOut: vi.fn() }),
}))
vi.mock("next-auth/providers/credentials", () => ({
  default: (opts: unknown) => opts,
}))
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  // assertClusterResolvable is stubbed with getNamespaces: scope.ts now validates the cluster first (360-S2),
  // and this suite's cluster fixtures carry no credential refs.
  return { ...actual, getNamespaces: mockGetNamespaces, assertClusterResolvable: vi.fn() }
})
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn(), cacheGetWithMeta: vi.fn(), cacheSet: vi.fn() }))
// clusterCacheKey/DEFAULT_CLUSTER_ID are left real (see the leak test below) — only the
// registry lookups and credential resolution are mocked.
vi.mock("@/lib/cluster-registry", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/cluster-registry")>()
  return { ...actual, getCluster: vi.fn(), resolveClusterCredentials: vi.fn() }
})

const { cacheGetWithMeta, cacheSet } = await import("@/lib/valkey")
const { getCluster, resolveClusterCredentials } = await import("@/lib/cluster-registry")
const { GET } = await import("./route")
const { K8sClusterContextError } = await import("@/lib/k8s-client")

const adminSession = { groups: ["cluster-admin"], teams: [], user: { role: "cluster-admin" } }

const req = (clusterId?: string) =>
  new NextRequest(`http://localhost/api/cluster${clusterId ? `?cluster_id=${clusterId}` : ""}`)

describe("GET /api/cluster role gate (portal#33)", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    globalThis.fetch = vi.fn() as unknown as typeof fetch
    mockGetNamespaces.mockResolvedValue([
      { name: "tenant-a", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-a-team" } },
      { name: "platform-system", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: {} },
    ])
  })

  it.each([
    ["unmapped developer", "developer", [], false],
    ["unmapped viewer", "viewer", [], false],
    ["guest", "guest", [], false],
    ["label-only team", "developer", ["tenant-a-team"], true],
    ["mapped team", "developer", ["platform-team"], true],
    ["cluster-admin", "cluster-admin", [], true],
  ] as const)("returns the expected route response for %s", async (_label, role, teams, allowed) => {
    mockAuth.mockResolvedValue({ groups: [role], teams, user: { role } })
    if (allowed) {
      vi.mocked(getCluster).mockResolvedValue({ id: "default" } as never)
      vi.mocked(resolveClusterCredentials).mockReturnValue({ apiServer: "https://cluster", token: "" } as never)
      vi.mocked(cacheGetWithMeta).mockResolvedValueOnce({
        value: {
          nodes: [], controlPlane: [], namespaces: [],
          summary: { totalNodes: 0, readyNodes: 0, totalPods: 0, totalNamespaces: 0, truncated: false },
        } as never,
        cachedAt: "2026-09-27T00:00:00.000Z",
        ageSeconds: 0,
      })
    }

    const response = await GET(req())
    expect(response.status).toBe(allowed ? 200 : 403)
    if (!allowed) {
      expect(await response.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })
      expect(getCluster).not.toHaveBeenCalled()
    }
  })

  it("returns 401 without a session and never touches the cluster", async () => {
    mockAuth.mockResolvedValue(null)
    const res = await GET(req())
    expect(res.status).toBe(401)
    expect(await res.json()).toEqual({ error: "Unauthorized" })
    expect(fetch).not.toHaveBeenCalled()
  })

  it("returns plain 403 without ACCESS_NOT_GRANTED for a scoped role outside the viewer set", async () => {
    mockAuth.mockResolvedValue({ groups: ["guest"], teams: ["platform-team"], user: { role: "guest" } })
    const res = await GET(req())
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({ error: "Forbidden" })
    expect(fetch).not.toHaveBeenCalled()
  })

  it("returns a cached cluster response with its original capture time", async () => {
    mockAuth.mockResolvedValue(adminSession)
    vi.mocked(getCluster).mockResolvedValue({ id: "default" } as never)
    vi.mocked(resolveClusterCredentials).mockReturnValue({ apiServer: "https://cluster", token: "" } as never)
    const cached = {
      nodes: [], controlPlane: [], namespaces: [],
      summary: { totalNodes: 0, readyNodes: 0, totalPods: 0, totalNamespaces: 0, truncated: false },
    }
    vi.mocked(cacheGetWithMeta).mockResolvedValueOnce({ value: cached as never, cachedAt: "2026-09-27T00:00:00.000Z", ageSeconds: 86_400 })
    const body = await (await GET(req())).json()
    expect(body.freshness).toEqual({ source: "cache", observedAt: "2026-09-27T00:00:00.000Z" })
    expect(body.summary).toEqual(cached.summary)
  })

  it("marks a provider response as live", async () => {
    mockAuth.mockResolvedValue(adminSession)
    vi.mocked(getCluster).mockResolvedValue({ id: "default" } as never)
    vi.mocked(resolveClusterCredentials).mockReturnValue({ apiServer: "https://cluster", token: "" } as never)
    vi.mocked(cacheGetWithMeta).mockResolvedValueOnce(null)
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ items: [] }), { status: 200 })) as unknown as typeof fetch

    const body = await (await GET(req())).json()
    expect(body.freshness.source).toBe("live")
    expect(body.summary).toMatchObject({ totalNodes: 0, totalPods: 0, totalNamespaces: 0 })
  })
})

// portal#53 AC-4: clusterCacheKey(clusterId, "infra") (CACHE_NAMESPACES["cluster:{id}:infra"],
// securitySensitive: true) is exercised above only through a fixed literal mock
// ("cluster:test"), so no test here ever proved two different cluster_ids actually get
// different keys, or that one cluster's cached infra can't be returned for another. This
// block uses the REAL clusterCacheKey builder and a real in-memory cacheGetWithMeta/
// cacheSet store (mocking only the registry lookup, credential resolution, and the
// outbound k8s fetch), matching the convention in src/lib/cost.test.ts.
describe("GET /api/cluster — cross-cluster cache isolation (portal#53 AC-4)", () => {
  const cache = new Map<string, unknown>()

  beforeEach(() => {
    vi.clearAllMocks()
    cache.clear()
    mockAuth.mockResolvedValue(adminSession)
    vi.mocked(cacheGetWithMeta).mockImplementation(async (key: string) => {
      const value = cache.get(key)
      return value === undefined ? null : { value, cachedAt: "2026-09-27T00:00:00.000Z", ageSeconds: 0 }
    })
    vi.mocked(cacheSet).mockImplementation(async (key: string, value: unknown) => {
      cache.set(key, value)
    })
    vi.mocked(getCluster).mockImplementation(async (id: string) => ({ id }) as never)
    vi.mocked(resolveClusterCredentials).mockImplementation(
      (cluster: { id: string }) => ({ apiServer: `https://${cluster.id}.example`, token: "" }) as never
    )
    globalThis.fetch = vi.fn(async (url: string) => {
      // Distinct node counts per cluster so a leak would be observable, not just a
      // cache-key string mismatch.
      if (url.startsWith("https://cluster-a.example/api/v1/nodes")) {
        return new Response(JSON.stringify({ items: [{ metadata: { name: "a-node-1", creationTimestamp: "2026-01-01T00:00:00Z" }, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "1", memory: "1Gi" }, nodeInfo: { kubeletVersion: "v1", osImage: "os" } } }] }), { status: 200 })
      }
      if (url.startsWith("https://cluster-b.example/api/v1/nodes")) {
        return new Response(JSON.stringify({ items: [] }), { status: 200 })
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 })
    }) as unknown as typeof fetch
  })

  it("never returns cluster A's cached infra summary for cluster B", async () => {
    const bodyA = await (await GET(req("cluster-a"))).json()
    expect(bodyA.freshness.source).toBe("live")
    expect(bodyA.summary.totalNodes).toBe(1)

    const bodyB = await (await GET(req("cluster-b"))).json()
    expect(bodyB.freshness.source).toBe("live")
    // If cluster-a's cache entry leaked under cluster-b's key, this would be 1.
    expect(bodyB.summary.totalNodes).toBe(0)

    const setKeys = vi.mocked(cacheSet).mock.calls.map((c) => c[0] as string)
    expect(setKeys).toEqual(expect.arrayContaining(["cluster:cluster-a:infra", "cluster:cluster-b:infra"]))
    expect(new Set(setKeys).size).toBe(2)

    // Re-request cluster A: must hit its own cache entry, not cluster B's.
    const cachedBodyA = await (await GET(req("cluster-a"))).json()
    expect(cachedBodyA.freshness.source).toBe("cache")
    expect(cachedBodyA.summary.totalNodes).toBe(1)
  })
})

describe("GET /api/cluster — cluster context errors (360-S1)", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockAuth.mockResolvedValue({ groups: ["developer"], teams: ["tenant-a-team"], user: { role: "developer" } })
    vi.mocked(getCluster).mockResolvedValue({ id: "cluster-x" } as never)
    vi.mocked(resolveClusterCredentials).mockReturnValue({ apiServer: "https://cluster-x.example", token: "t" } as never)
    vi.mocked(cacheGetWithMeta).mockResolvedValue(null)
  })

  it("forwards a non-default cluster_id to getNamespaces", async () => {
    mockGetNamespaces.mockResolvedValue([{ name: "tenant-a", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-a-team" } }])
    await GET(req("cluster-x"))
    expect(mockGetNamespaces).toHaveBeenCalled()
    expect(mockGetNamespaces.mock.calls.some((c) => c[0] === "cluster-x")).toBe(true)
  })

  it("maps an unknown-cluster K8sClusterContextError to 400", async () => {
    // The role gate resolves scope on the default cluster; only the route's own cluster_id fails.
    mockGetNamespaces.mockImplementation(async (id?: string) => {
      if (id === "cluster-x") throw new K8sClusterContextError("unknown", "cluster-x", "not registered")
      return [{ name: "tenant-a", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-a-team" } }]
    })
    const res = await GET(req("cluster-x"))
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: "ValidationError", field: "cluster_id" })
  })

  it("maps an unconfigured-cluster K8sClusterContextError to 503", async () => {
    // The role gate resolves scope on the default cluster; only the route's own cluster_id fails.
    mockGetNamespaces.mockImplementation(async (id?: string) => {
      if (id === "cluster-x") throw new K8sClusterContextError("unconfigured", "cluster-x", "credential token is missing")
      return [{ name: "tenant-a", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-a-team" } }]
    })
    const res = await GET(req("cluster-x"))
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "cluster credentials are not configured", cluster_id: "cluster-x" })
  })
})

describe("GET /api/cluster — tenant scope (narwhal#678)", () => {
  const cache = new Map<string, unknown>()

  beforeEach(() => {
    vi.clearAllMocks()
    cache.clear()
    mockGetNamespaces.mockResolvedValue([
      { name: "team-a-ns", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "team-a" } },
      { name: "team-b-ns", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "team-b" } },
    ])
    vi.mocked(cacheGetWithMeta).mockImplementation(async (key: string) => {
      const value = cache.get(key)
      return value === undefined ? null : { value, cachedAt: "2026-11-17T00:00:00.000Z", ageSeconds: 0 }
    })
    vi.mocked(cacheSet).mockImplementation(async (key: string, value: unknown) => {
      cache.set(key, value)
    })
    vi.mocked(getCluster).mockResolvedValue({ id: "default" } as never)
    vi.mocked(resolveClusterCredentials).mockReturnValue({ apiServer: "https://cluster.example", token: "" } as never)
    globalThis.fetch = vi.fn(async (url: string) => {
      if (url.includes("/api/v1/nodes")) {
        return Response.json({
          items: [
            {
              metadata: { name: "worker-secret-01", creationTimestamp: "2026-01-01T00:00:00Z" },
              status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "4", memory: "8Gi" }, nodeInfo: { kubeletVersion: "v1.35.2", osImage: "Ubuntu" } },
            },
          ],
        })
      }
      if (url.includes("/api/v1/namespaces/kube-system/pods")) {
        return Response.json({
          items: [
            { metadata: { name: "kube-apiserver-cp1", namespace: "kube-system", creationTimestamp: "2026-01-01T00:00:00Z" }, spec: {}, status: { phase: "Running", containerStatuses: [{ restartCount: 0 }] } },
          ],
        })
      }
      if (url.includes("/api/v1/pods")) {
        return Response.json({
          items: [
            { metadata: { name: "pod-a-1", namespace: "team-a-ns", creationTimestamp: "2026-01-01T00:00:00Z" }, spec: { nodeName: "worker-secret-01" }, status: { phase: "Running" } },
            { metadata: { name: "pod-b-1", namespace: "team-b-ns", creationTimestamp: "2026-01-01T00:00:00Z" }, spec: { nodeName: "worker-secret-01" }, status: { phase: "Running" } },
          ],
        })
      }
      if (url.includes("/api/v1/namespaces")) {
        return Response.json({
          items: [
            { metadata: { name: "team-a-ns" }, status: { phase: "Active" } },
            { metadata: { name: "team-b-ns" }, status: { phase: "Active" } },
          ],
        })
      }
      return Response.json({ items: [] })
    }) as unknown as typeof fetch
  })

  it("shows cluster-admin full nodes, controlPlane, and all namespaces", async () => {
    mockAuth.mockResolvedValue(adminSession)
    const body = await (await GET(req())).json()
    expect(body.nodes).toHaveLength(1)
    expect(body.controlPlane).toHaveLength(1)
    expect(body.namespaces.map((n: { name: string }) => n.name)).toEqual(["team-a-ns", "team-b-ns"])
    expect(body.summary).toMatchObject({ totalNodes: 1, readyNodes: 1, totalPods: 2, totalNamespaces: 2 })
  })

  it.each(["developer", "viewer"] as const)("returns aggregates and in-scope namespaces only for %s, hiding nodes/controlPlane/team-b", async (role) => {
    // Warm admin cache first
    mockAuth.mockResolvedValue(adminSession)
    await GET(req())

    mockAuth.mockResolvedValue({ groups: [role], teams: ["team-a"], user: { role } })
    const res = await GET(req())
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.summary).toMatchObject({ totalNodes: 1, readyNodes: 1, totalPods: 2, totalNamespaces: 2 })
    expect(body.nodes).toEqual([])
    expect(body.controlPlane).toEqual([])
    expect(body.namespaces).toEqual([{ name: "team-a-ns", podCount: 1, status: "Active" }])
    const serialized = JSON.stringify(body)
    expect(serialized).not.toContain("team-b")
    expect(serialized).not.toContain("worker-secret-01")
    expect(serialized).not.toContain("kube-apiserver")
  })
})

describe("GET /api/cluster when lists cannot be read (#1180)", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(cacheGetWithMeta).mockResolvedValue(null)
    mockGetNamespaces.mockResolvedValue([])
    mockAuth.mockResolvedValue(adminSession)
    vi.mocked(getCluster).mockResolvedValue({ id: "default" } as never)
    vi.mocked(resolveClusterCredentials).mockReturnValue({ apiServer: "https://cluster", token: "" } as never)
  })

  it("reports null counts and names the sources, without caching", async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(new Error("ECONNREFUSED")) as unknown as typeof fetch
    const body = await (await GET(req())).json()
    expect(body.summary).toEqual({ totalNodes: null, readyNodes: null, totalPods: null, totalNamespaces: null, truncated: false })
    expect(body.unavailable).toEqual(["nodes", "control-plane", "pods", "namespaces"])
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("keeps what it read and marks only the pods", async () => {
    globalThis.fetch = vi.fn(async (url: string) => {
      if (String(url).includes("/api/v1/pods?")) return new Response("", { status: 500 })
      if (String(url).includes("/api/v1/namespaces?")) return Response.json({ items: [{ metadata: { name: "a" }, status: { phase: "Active" } }] })
      return Response.json({ items: [] })
    }) as unknown as typeof fetch
    const body = await (await GET(req())).json()
    expect(body.summary).toMatchObject({ totalNodes: 0, totalPods: null, totalNamespaces: 1 })
    expect(body.namespaces[0].podCount).toBeNull()
    expect(body.unavailable).toEqual(["pods"])
  })
})

describe("GET /api/cluster for a restricted user (#1180 review)", () => {
  it("adds no control-plane card when that list cannot be read", async () => {
    vi.clearAllMocks()
    vi.mocked(cacheGetWithMeta).mockResolvedValue(null)
    mockGetNamespaces.mockResolvedValue([{ name: "a", status: "Active", createdAt: "", labels: { "narwhal.io/team": "tenant-a-team" } }])
    mockAuth.mockResolvedValue({ groups: ["developer"], teams: ["tenant-a-team"], user: { role: "developer" } })
    vi.mocked(getCluster).mockResolvedValue({ id: "default" } as never)
    vi.mocked(resolveClusterCredentials).mockReturnValue({ apiServer: "https://cluster", token: "" } as never)
    globalThis.fetch = vi.fn().mockRejectedValue(new Error("x")) as unknown as typeof fetch
    const body = await (await GET(req())).json()
    expect(body.unavailable).toEqual(["nodes", "pods", "namespaces"])
  })
})
