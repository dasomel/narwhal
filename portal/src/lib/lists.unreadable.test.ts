import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"

// narwhal#1180 part 2: a list that could not be read must not look empty.
vi.mock("server-only", () => ({}))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheGetWithMeta: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock", isProduction: () => false, getDependencyUrl: () => "http://dep.mock" }))
vi.mock("./provider-secret", async (importOriginal) => ({ ...(await importOriginal<object>()), readProviderSecret: () => ({ value: "k" }) }))

import { getRoutes } from "./apisix-client"
import { getAllNodesForDistribution, getAllPodsForDistribution, getAllPodsMinimal, getEventsBounded, getNamespacesForScope, getPodsList } from "./k8s-client"
import { getEffectiveScope, requireEffectiveScope } from "./scope"
import { getCostByService } from "./cost"
import { cacheSet } from "./valkey"

beforeEach(() => {
  // Development used to answer these with sample data.
  vi.stubEnv("NODE_ENV", "development")
  vi.mocked(cacheSet).mockClear()
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})
const down = () => vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("connect ECONNREFUSED")))
const admin = { all: true, namespaces: new Set<string>() }

describe("unreadable lists", () => {
  it.each([
    ["APISIX routes", () => getRoutes()],
    ["pods of a namespace", () => getPodsList("default")],
    ["all pods", () => getAllPodsMinimal()],
    ["nodes for distribution", () => getAllNodesForDistribution()],
    ["pods for distribution", () => getAllPodsForDistribution()],
    ["namespaces of an admin", () => getNamespacesForScope(admin)],
    ["namespaces of a small scope", () => getNamespacesForScope({ all: false, namespaces: new Set(["a"]) })],
  ])("%s throw and cache nothing", async (_label, read) => {
    down()
    await expect(read()).rejects.toThrow()
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("events answer null", async () => {
    down()
    expect(await getEventsBounded()).toBeNull()
  })

  it("a namespace that does not exist is left out of a small scope, not an error", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 404 })))
    expect(await getNamespacesForScope({ all: false, namespaces: new Set(["gone"]) })).toEqual([])
  })
})

describe("scope with an unreadable namespace list", () => {
  const labelOnly = { groups: ["developer"], teams: ["tenant-a-team"] }

  it("stays closed and says the list could not be read", async () => {
    down()
    const scope = await getEffectiveScope(labelOnly)
    expect(scope).toMatchObject({ all: false, namespacesUnread: true })
    expect(scope.namespaces.size).toBe(0)
    const result = await requireEffectiveScope({ ...labelOnly, user: { role: "developer" } })
    const denied = (result as { denied: Response }).denied
    expect(denied.status).toBe(403)
    expect(await denied.json()).toEqual({ error: "Access could not be checked", code: "ACCESS_NOT_GRANTED" })
  })

  it("keeps the ordinary answer when the list was read", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ items: [{ metadata: { name: "other", creationTimestamp: "" }, status: { phase: "Active" } }] })))
    const result = await requireEffectiveScope({ ...labelOnly, user: { role: "developer" } })
    expect(await (result as { denied: Response }).denied.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })
  })
})

describe("service cost with a failed query", () => {
  it.each(["container_cpu_usage_seconds_total", "container_memory_working_set_bytes"])("is unavailable, not 0, without %s", async (broken) => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      decodeURIComponent(String(url)).includes(`sum by (namespace, label_app_kubernetes_io_instance)`) && decodeURIComponent(String(url)).includes(broken)
        ? new Response("", { status: 500 })
        : Response.json({ status: "success", data: { resultType: "vector", result: [{ metric: { pod: "p", namespace: "n" }, value: [1, "1"] }] } })))
    const cost = await getCostByService("svc", { all: true, namespaces: new Set(), fingerprint: "all" } as never, "n")
    expect(cost).toMatchObject({ telemetry: { state: "unavailable" } })
    expect(cost).not.toHaveProperty("cpuCost")
  })
})
