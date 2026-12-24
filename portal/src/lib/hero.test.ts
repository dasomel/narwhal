import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"

vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn() }))
vi.mock("./alertmanager", () => ({ getAlerts: vi.fn(async () => []), getAlertsOrThrow: vi.fn() }))
vi.mock("./argocd", () => ({ getArgoAppsResult: vi.fn() }))
vi.mock("./prometheus", () => ({ getClusterMetrics: vi.fn() }))
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./k8s-token", () => ({ getK8sBearerToken: () => "" }))
vi.mock("./k8s-client", () => ({ K8S_POLICY: { retry: false } }))

import { getAlertsOrThrow } from "./alertmanager"
import { getArgoAppsResult } from "./argocd"
import { getClusterMetrics } from "./prometheus"
import { cacheSet } from "./valkey"
import { getHeroResponse } from "./hero"

const admin = { all: true, namespaces: new Set<string>(), argocdProjects: ["*"], fingerprint: "all" } as never
const metrics = (n: number | null) => ({ cpu: n, memory: n, nodes: { total: n, ready: n }, pods: { total: n, running: n } }) as never
const down = { metadata: { name: "a" }, spec: {}, status: { health: { status: "Degraded" }, sync: { status: "Synced" } } }

beforeEach(() => {
  vi.mocked(cacheSet).mockClear()
  vi.mocked(getAlertsOrThrow).mockResolvedValue([])
  vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "ok" } as never)
  vi.mocked(getClusterMetrics).mockResolvedValue(metrics(0))
  vi.stubGlobal("fetch", vi.fn(async () => Response.json({ items: [] })))
})
afterEach(() => vi.unstubAllGlobals())

describe("hero when a source cannot be read (#1180)", () => {
  it("is healthy, with real zeros, when everything was read", async () => {
    const hero = await getHeroResponse(admin)
    expect(hero).toMatchObject({ mascot: "healthy", unavailable: [], summary: { nodes: { total: 0 }, pods: { total: 0 } } })
    expect(cacheSet).toHaveBeenCalledTimes(1)
  })

  it.each([
    ["alerts", () => vi.mocked(getAlertsOrThrow).mockRejectedValue(new Error("x"))],
    ["nodes", () => vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 500 })))],
    ["argocd", () => vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "unavailable", reason: "network" } as never)],
  ])("is unknown, not healthy and not critical, without %s", async (source, fail) => {
    fail()
    vi.mocked(getClusterMetrics).mockResolvedValue(metrics(null))
    const hero = await getHeroResponse(admin)
    expect(hero.mascot).toBe("unknown")
    expect(hero.unavailable).toEqual([source])
    expect(hero.summary).toMatchObject({ nodes: { total: null, ready: null }, pods: { total: null, running: null } })
    expect(hero.copy.subtitle).not.toMatch(/\b0 (nodes|pods|incidents)/)
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("lets a problem that was read win over an unreadable source", async () => {
    vi.mocked(getAlertsOrThrow).mockRejectedValue(new Error("x"))
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [down], state: "ok" } as never)
    expect(await getHeroResponse(admin)).toMatchObject({ mascot: "critical", unavailable: ["alerts"] })
  })
})

describe("hero cache (#1180 review)", () => {
  it("does not keep an answer with unread counts", async () => {
    vi.mocked(getClusterMetrics).mockResolvedValue(metrics(null))
    await getHeroResponse(admin)
    expect(cacheSet).not.toHaveBeenCalled()
  })
})
