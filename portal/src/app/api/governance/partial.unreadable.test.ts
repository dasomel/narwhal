import { describe, expect, it, vi, beforeEach } from "vitest"

// #1180: an unread cluster figure is not 0%, and an answer built without a source is not cached.
vi.mock("server-only", () => ({}))
const session = { groups: ["cluster-admin"], teams: [], user: { role: "cluster-admin" } }
vi.mock("@/lib/auth", () => ({ auth: vi.fn(async () => session), requireRole: vi.fn(async () => ({ session })), requireAdmin: vi.fn(async () => ({ session })) }))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheGetWithMeta: vi.fn().mockResolvedValue(null), cacheSet: vi.fn() }))
vi.mock("@/lib/k8s-client", () => ({
  getNamespaces: vi.fn(async () => [{ name: "apps", status: "Active", labels: {}, createdAt: "" }]),
  getAllPodsMinimal: vi.fn(async () => ({ items: [], truncated: false, pages: 1 })),
  getAllNodesForDistribution: vi.fn(async () => ({ items: [], truncated: false, pages: 1 })),
  getAllPodsForDistribution: vi.fn(async () => ({ items: [], truncated: false, pages: 1 })),
}))
vi.mock("@/lib/prometheus", () => ({
  queryVector: vi.fn(async () => []),
  getClusterMetrics: vi.fn(async () => ({ cpu: null, memory: null, pods: { total: null } })),
  getNodeMetrics: vi.fn(async () => null),
}))

import { cacheSet } from "@/lib/valkey"

beforeEach(() => vi.mocked(cacheSet).mockClear())

describe("governance answers with an unread source", () => {
  it("resources report null, not 0, and are not cached", async () => {
    const res = await (await import("./resources/route")).GET()
    expect((await res.json()).cluster).toMatchObject({ cpuPercent: null, memPercent: null, totalPods: null })
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("distribution without node metrics is not cached", async () => {
    const res = await (await import("./distribution/route")).GET()
    expect(res.status).toBe(200)
    expect(cacheSet).not.toHaveBeenCalled()
  })
})

describe("resources when kube-state-metrics is missing (#1180 review)", () => {
  it("shows no pod count and no percentage, not 0", async () => {
    const body = await (await (await import("./resources/route")).GET()).json()
    expect(body.namespaces[0]).toMatchObject({ podCount: null, cpuPercent: null, memoryPercent: null, cpuUsedCores: null })
    expect(cacheSet).not.toHaveBeenCalled()
  })
})
