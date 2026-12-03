import { createServer, type IncomingMessage, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest"
import type { Cluster } from "@/types/cluster"

// 360-S1: cluster-aware k8sFetch + scope.ts isolation. Three local node:http servers play
// "Kubernetes API" — cluster A, cluster B and the process-global primary. Expected values
// below come from the requirement (cluster A's reads reach A only, with A's token, and are
// cached under A's key), not from running the code under test.

interface Hit {
  url: string
  authorization: string | undefined
}

interface MockApi {
  server: Server
  url: string
  hits: Hit[]
  /** Namespaces this "cluster" owns: name -> labels. */
  namespaces: Record<string, Record<string, string>>
  /** When set, every request is answered with this status. */
  forceStatus?: number
}

function startApi(namespaces: MockApi["namespaces"]): Promise<MockApi> {
  const api: MockApi = { server: null as unknown as Server, url: "", hits: [], namespaces }
  const handler = (req: IncomingMessage, res: import("node:http").ServerResponse) => {
    api.hits.push({ url: req.url ?? "", authorization: req.headers.authorization })
    if (api.forceStatus) {
      res.writeHead(api.forceStatus).end()
      return
    }
    const path = (req.url ?? "").split("?")[0]
    const item = (name: string) => ({
      metadata: { name, labels: api.namespaces[name], creationTimestamp: "2026-01-01T00:00:00Z" },
      status: { phase: "Active" },
    })
    res.setHeader("Content-Type", "application/json")
    if (path === "/api/v1/namespaces") {
      res.end(JSON.stringify({ metadata: {}, items: Object.keys(api.namespaces).map(item) }))
      return
    }
    const single = /^\/api\/v1\/namespaces\/([^/]+)$/.exec(path)
    if (single && api.namespaces[single[1]]) {
      res.end(JSON.stringify(item(single[1])))
      return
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

// Registry fixture. getCluster is replaced; resolveClusterCredentials stays REAL so the
// env-var-ref contract (apiServerEnvVar/tokenEnvVar) is what is under test.
const registry = new Map<string, Cluster>()
const getClusterMock = vi.fn(async (id: string) => registry.get(id) ?? null)
vi.mock("./cluster-registry", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./cluster-registry")>()),
  getCluster: (id: string) => getClusterMock(id),
}))

vi.mock("./config", () => ({
  // The global (default-cluster) API server; set per test file run in beforeAll.
  getK8sApiServer: () => globalThis.__mcPrimaryUrl as string,
}))

const mockCache = new Map<string, unknown>()
vi.mock("./valkey", () => ({
  cacheGet: vi.fn(async (key: string) => mockCache.get(key) ?? null),
  cacheSet: vi.fn(async (key: string, val: unknown) => {
    mockCache.set(key, val)
  }),
  cacheDel: vi.fn(),
}))

declare global {
  var __mcPrimaryUrl: string | undefined
}

import { getNamespaces, getNamespacesForScope, listBounded, K8sClusterContextError, K8sCredentialError } from "./k8s-client"
import { getEffectiveScope } from "./scope"
import { cacheKeys } from "./cache-keys"

function cluster(id: string, apiServerEnvVar: string, tokenEnvVar: string): Cluster {
  return {
    id,
    name: id,
    environment: "development",
    provider: "other",
    region: null,
    endpointHint: null,
    credentialRef: { apiServerEnvVar, tokenEnvVar },
    capabilities: { argocd: "unavailable", metrics: "unavailable", events: "unavailable", storage: "unavailable", rbac: "unavailable", logs: "unavailable" },
    status: "unknown",
    registeredAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  }
}

const names = (list: Array<{ name: string }>) => list.map((n) => n.name).sort()
const totalHits = () => apiA.hits.length + apiB.hits.length + apiPrimary.hits.length

beforeAll(async () => {
  apiA = await startApi({ "a-one": {}, "a-two": { "narwhal.io/team": "team-a" } })
  apiB = await startApi({ "b-one": {}, "b-two": { "narwhal.io/team": "team-x" } })
  apiPrimary = await startApi({ "p-one": {}, "p-two": { "narwhal.io/team": "team-x" } })
  globalThis.__mcPrimaryUrl = apiPrimary.url
})

afterAll(async () => {
  delete globalThis.__mcPrimaryUrl
  // beforeAll cannot bind local sockets in some sandboxes. Close only servers
  // that actually started so that EPERM remains the reported cause.
  await Promise.all([apiA, apiB, apiPrimary].filter(Boolean).map((a) => new Promise<void>((resolve) => a.server.close(() => resolve()))))
})

beforeEach(() => {
  for (const a of [apiA, apiB, apiPrimary]) {
    a.hits.length = 0
    a.forceStatus = undefined
  }
  mockCache.clear()
  getClusterMock.mockClear()
  registry.clear()
  registry.set("cluster-a", cluster("cluster-a", "MC_A_API", "MC_A_TOKEN"))
  registry.set("cluster-b", cluster("cluster-b", "MC_B_API", "MC_B_TOKEN"))
  registry.set("no-env", cluster("no-env", "MC_NOENV_API", "MC_NOENV_TOKEN"))
  registry.set("no-token", cluster("no-token", "MC_NOTOKEN_API", "MC_NOTOKEN_TOKEN"))
  vi.stubEnv("MC_A_API", apiA.url)
  vi.stubEnv("MC_A_TOKEN", "token-a-sentinel")
  vi.stubEnv("MC_B_API", apiB.url)
  vi.stubEnv("MC_B_TOKEN", "token-b-sentinel")
  vi.stubEnv("MC_NOTOKEN_API", apiA.url) // reachable, so a leak would be observable as a hit
  vi.stubEnv("MC_NOENV_TOKEN", "present-but-useless") // token alone is not a configured cluster
  delete process.env.MC_NOENV_API
  delete process.env.MC_NOTOKEN_TOKEN
})

afterEach(() => {
  vi.unstubAllEnvs()
})

describe("cluster-aware reads route to the named cluster only", () => {
  it("cluster-a reads hit A (tokenless over http, like the default path) and never touch B or primary", async () => {
    const ns = await getNamespaces("cluster-a")
    expect(names(ns)).toEqual(["a-one", "a-two"])
    expect(apiA.hits.length).toBeGreaterThan(0)
    expect(apiA.hits.every((h) => h.authorization === undefined)).toBe(true)
    expect(apiB.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)
  })

  it("cluster-b reads hit B (tokenless over http) and never touch A or primary", async () => {
    const ns = await getNamespaces("cluster-b")
    expect(names(ns)).toEqual(["b-one", "b-two"])
    expect(apiB.hits.every((h) => h.authorization === undefined)).toBe(true)
    expect(apiA.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)
  })

  it("a non-default cluster over https:// carries its own Bearer; over http:// it carries none", async () => {
    vi.stubEnv("MC_A_API", "https://cluster-a.example")
    const seen: Array<{ url: string; authorization: string | null }> = []
    const realFetch = globalThis.fetch
    globalThis.fetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      seen.push({ url: String(url), authorization: new Headers(init?.headers).get("authorization") })
      return Response.json({ metadata: {}, items: [] })
    }) as unknown as typeof fetch
    try {
      await getNamespaces("cluster-a")
    } finally {
      globalThis.fetch = realFetch
    }
    expect(seen.length).toBeGreaterThan(0)
    expect(seen.every((h) => h.url.startsWith("https://cluster-a.example") && h.authorization === "Bearer token-a-sentinel")).toBe(true)
    // http:// variant is covered by the two tests above: every hit has authorization undefined.
  })

  it("over https:// each non-default cluster receives only its own Bearer, never the other cluster's", async () => {
    vi.stubEnv("MC_A_API", "https://cluster-a.example")
    vi.stubEnv("MC_B_API", "https://cluster-b.example")
    const seen: Array<{ url: string; authorization: string | null }> = []
    const realFetch = globalThis.fetch
    globalThis.fetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      seen.push({ url: String(url), authorization: new Headers(init?.headers).get("authorization") })
      return Response.json({ metadata: {}, items: [] })
    }) as unknown as typeof fetch
    try {
      await getNamespaces("cluster-a")
      await getNamespaces("cluster-b")
    } finally {
      globalThis.fetch = realFetch
    }
    const toA = seen.filter((h) => h.url.startsWith("https://cluster-a.example"))
    const toB = seen.filter((h) => h.url.startsWith("https://cluster-b.example"))
    expect(toA.length).toBeGreaterThan(0)
    expect(toB.length).toBeGreaterThan(0)
    expect(toA.length + toB.length).toBe(seen.length)
    // Exact match against the fixture tokens: any other value (B's token, the primary
    // token, none) on either cluster fails this.
    expect(toA.every((h) => h.authorization === "Bearer token-a-sentinel")).toBe(true)
    expect(toB.every((h) => h.authorization === "Bearer token-b-sentinel")).toBe(true)
    expect(seen.some((h) => h.url.startsWith("https://cluster-a.example") && h.authorization?.includes("token-b-sentinel"))).toBe(false)
    expect(seen.some((h) => h.url.startsWith("https://cluster-b.example") && h.authorization?.includes("token-a-sentinel"))).toBe(false)
  })

  it("listBounded and the small-scope fan-out honour clusterId", async () => {
    const listed = await listBounded<{ metadata: { name: string } }>("/api/v1/namespaces", { clusterId: "cluster-b" })
    expect(listed.items.map((i) => i.metadata.name).sort()).toEqual(["b-one", "b-two"])
    expect(apiA.hits).toHaveLength(0)

    apiB.hits.length = 0
    const scoped = await getNamespacesForScope({ all: false, namespaces: new Set(["b-two"]), clusterId: "cluster-b" })
    expect(names(scoped)).toEqual(["b-two"])
    expect(apiB.hits.map((h) => h.url)).toEqual(["/api/v1/namespaces/b-two"])
    expect(apiA.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)
  })

  it("a namespace that exists only on cluster A is not visible through cluster B", async () => {
    // a-one exists on A only; asking B for it must 404 (-> dropped), not fall through to A.
    const scoped = await getNamespacesForScope({ all: false, namespaces: new Set(["a-one"]), clusterId: "cluster-b" })
    expect(scoped).toEqual([])
    expect(apiA.hits).toHaveLength(0)
  })

  it("a 401 from a non-default cluster fails with a credential error and does not retry or fall back", async () => {
    apiB.forceStatus = 401
    await expect(listBounded("/api/v1/namespaces", { clusterId: "cluster-b" })).rejects.toBeInstanceOf(K8sCredentialError)
    expect(apiB.hits).toHaveLength(1)
    expect(apiA.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)
  })
})

describe("cache isolation", () => {
  it("each cluster caches under its own key and never reads another's entry", async () => {
    await getNamespaces("cluster-a")
    await getNamespaces("cluster-b")
    await getNamespaces()

    expect(cacheKeys.k8sNamespacesForCluster("cluster-a")).toBe("cluster:cluster-a:k8s:namespaces")
    expect(names(mockCache.get("cluster:cluster-a:k8s:namespaces") as Array<{ name: string }>)).toEqual(["a-one", "a-two"])
    expect(names(mockCache.get("cluster:cluster-b:k8s:namespaces") as Array<{ name: string }>)).toEqual(["b-one", "b-two"])
    expect(names(mockCache.get("k8s:namespaces") as Array<{ name: string }>)).toEqual(["p-one", "p-two"])
    expect(mockCache.size).toBe(3)

    // A repeat is served from cache: zero further upstream calls on any server.
    const before = totalHits()
    expect(names(await getNamespaces("cluster-a"))).toEqual(["a-one", "a-two"])
    expect(totalHits()).toBe(before)
  })

  it("poisoning cluster A's cache entry does not leak into cluster B or the default", async () => {
    mockCache.set("cluster:cluster-a:k8s:namespaces", [{ name: "poison", status: "Active", labels: {}, createdAt: "" }])
    expect(names(await getNamespaces("cluster-b"))).toEqual(["b-one", "b-two"])
    expect(names(await getNamespaces())).toEqual(["p-one", "p-two"])
    expect(names(await getNamespaces("cluster-a"))).toEqual(["poison"])
  })

  it("an unregistered cluster is never answered from a stale cache entry", async () => {
    mockCache.set("cluster:gone:k8s:namespaces", [{ name: "stale", status: "Active", labels: {}, createdAt: "" }])
    await expect(getNamespaces("gone")).rejects.toMatchObject({ kind: "unknown", status: 400 })
    expect(totalHits()).toBe(0)
  })
})

describe("fail closed", () => {
  it.each([["nope", "unknown"], ["a:b", "malformed"], ["", "malformed"], ["Cluster-A", "malformed"], ["../primary", "malformed"]])("unknown or malformed clusterId %j throws the typed 400 error (%s) and hits nothing", async (id, kind) => {
    const err = await getNamespaces(id).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(K8sClusterContextError)
    expect(err).toMatchObject({ kind, status: 400, clusterId: id })
    expect(totalHits()).toBe(0)
  })

  it("an unknown clusterId never falls back to the primary cluster on any entry point", async () => {
    await expect(listBounded("/api/v1/namespaces", { clusterId: "nope" })).rejects.toBeInstanceOf(K8sClusterContextError)
    await expect(getNamespacesForScope({ all: false, namespaces: new Set(["p-one"]), clusterId: "nope" })).rejects.toBeInstanceOf(K8sClusterContextError)
    await expect(getNamespacesForScope({ all: true, namespaces: new Set(), clusterId: "nope" })).rejects.toBeInstanceOf(K8sClusterContextError)
    expect(totalHits()).toBe(0)
  })

  it("a registered cluster whose API server env is unset is unconfigured (503) and hits nothing", async () => {
    const err = await getNamespaces("no-env").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(K8sClusterContextError)
    expect(err).toMatchObject({ kind: "unconfigured", status: 503, clusterId: "no-env" })
    expect(totalHits()).toBe(0)
  })

  it("a registered cluster with a reachable API server but no token is unconfigured (503), not anonymous", async () => {
    const err = await getNamespaces("no-token").catch((e: unknown) => e)
    expect(err).toMatchObject({ kind: "unconfigured", status: 503, clusterId: "no-token" })
    expect(String((err as Error).message)).toContain("token is missing")
    expect(totalHits()).toBe(0)
  })

  it("an empty-string token is treated as missing", async () => {
    vi.stubEnv("MC_A_TOKEN", "")
    await expect(getNamespaces("cluster-a")).rejects.toMatchObject({ kind: "unconfigured", status: 503 })
    expect(totalHits()).toBe(0)
  })

  it("production refuses a non-https API server for a registered cluster", async () => {
    vi.stubEnv("NODE_ENV", "production")
    await expect(getNamespaces("cluster-a")).rejects.toMatchObject({ kind: "unconfigured", status: 503 })
    expect(totalHits()).toBe(0)
  })

  it("error messages never carry token values or env var names", async () => {
    const errs = await Promise.all(["no-token", "no-env", "nope"].map((id) => getNamespaces(id).catch((e: Error) => e)))
    for (const e of errs) {
      const text = `${(e as Error).message}`
      expect(text).not.toMatch(/token-[ab]-sentinel|MC_[A-Z]+_(API|TOKEN)|present-but-useless/)
    }
  })
})

describe("scope.ts resolves namespaces against the scope's own cluster", () => {
  const session = { groups: [] as string[], teams: ["team-x"] }

  it("a cluster-b scope sees cluster-b's labelled namespace and never reads cluster A", async () => {
    const scope = await getEffectiveScope(session, "cluster-b")
    expect([...scope.namespaces]).toEqual(["b-two"])
    expect(scope.clusterId).toBe("cluster-b")
    expect(apiA.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)
  })

  it("the same session against cluster-a gets A's view only (no team-x namespace there) and the reverse holds", async () => {
    const a = await getEffectiveScope(session, "cluster-a")
    expect([...a.namespaces]).toEqual([])
    expect(apiB.hits).toHaveLength(0)
    expect(apiPrimary.hits).toHaveLength(0)

    const aTeam = await getEffectiveScope({ groups: [], teams: ["team-a"] }, "cluster-a")
    expect([...aTeam.namespaces]).toEqual(["a-two"])
    const bTeam = await getEffectiveScope({ groups: [], teams: ["team-a"] }, "cluster-b")
    expect([...bTeam.namespaces]).toEqual([])
    expect(a.fingerprint).not.toBe((await getEffectiveScope(session, "cluster-b")).fingerprint)
  })

  it("an unknown or unconfigured cluster rejects instead of yielding an empty-but-valid scope", async () => {
    await expect(getEffectiveScope(session, "nope")).rejects.toMatchObject({ kind: "unknown", status: 400 })
    await expect(getEffectiveScope(session, "no-env")).rejects.toMatchObject({ kind: "unconfigured", status: 503 })
    expect(totalHits()).toBe(0)
  })
})

describe("default path is unchanged", () => {
  it("absent clusterId and DEFAULT_CLUSTER_ID both use the process-global API server, the old key and no registry", async () => {
    const implicit = await getNamespaces()
    expect(names(implicit)).toEqual(["p-one", "p-two"])
    expect(mockCache.has("k8s:namespaces")).toBe(true)
    expect(cacheKeys.k8sNamespaces()).toBe("k8s:namespaces")

    mockCache.clear()
    const explicit = await getNamespaces("primary")
    expect(explicit).toEqual(implicit)
    expect(mockCache.has("k8s:namespaces")).toBe(true)

    expect(apiA.hits).toHaveLength(0)
    expect(apiB.hits).toHaveLength(0)
    // http:// global API servers keep the kubectl-proxy rule: no Bearer header.
    expect(apiPrimary.hits.length).toBeGreaterThan(0)
    expect(apiPrimary.hits.every((h) => h.authorization === undefined)).toBe(true)
    expect(getClusterMock).not.toHaveBeenCalled()
  })

  it("getEffectiveScope without a clusterId still resolves against the global cluster", async () => {
    const scope = await getEffectiveScope({ groups: [], teams: ["team-x"] })
    expect(scope.clusterId).toBe("primary")
    expect([...scope.namespaces]).toEqual(["p-two"])
    expect(apiA.hits).toHaveLength(0)
    expect(apiB.hits).toHaveLength(0)
  })

  it("a 401 on the default path still re-reads the projected token once (retry preserved)", async () => {
    apiPrimary.forceStatus = 401
    await expect(listBounded("/api/v1/namespaces")).rejects.toBeInstanceOf(K8sCredentialError)
    // http:// primary: no Bearer; the 401 handler still performs its single retry.
    expect(apiPrimary.hits).toHaveLength(2)
  })
})
