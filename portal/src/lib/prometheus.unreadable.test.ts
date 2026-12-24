import { describe, expect, it, vi, afterEach } from "vitest"

vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn() }))
vi.mock("./config", async (importOriginal) => ({ ...(await importOriginal<typeof import("./config")>()), getPrometheusUrl: () => "http://prom.mock" }))

import { getClusterMetrics, getNodeMetrics, getNodePodCountExplicit, queryRange } from "./prometheus"
import { cacheSet } from "./valkey"

afterEach(() => vi.unstubAllGlobals())

const vector = (result: unknown[]) => Response.json({ status: "success", data: { resultType: "vector", result } })
const query = (url: string) => decodeURIComponent(String(url))

describe("Prometheus reads that fail (#1180)", () => {
  it("answers null, not an empty node list, and caches nothing", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("x")))
    expect(await getNodeMetrics()).toBeNull()
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("leaves the role unknown when the role query fails", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (query(url).includes("kube_node_role")) return new Response("", { status: 500 })
      return vector(query(url).includes("kube_node_info") ? [{ metric: { node: "cp-1" }, value: [1, "1"] }] : [])
    }))
    expect((await getNodeMetrics())![0].role).toBeNull()
  })

  it("counts zero pods only for a node the metrics know", async () => {
    const fetchMock = vi.fn(async () => vector([]))
    vi.stubGlobal("fetch", fetchMock)
    const res = await getNodePodCountExplicit("worker-1")
    expect(res.value).toBeNull()
    expect(query((fetchMock.mock.calls[0] as unknown as [string])[0])).not.toContain("vector(0)")
  })
})

describe("range queries that fail (#1180)", () => {
  it("throw, so a chart says unavailable instead of no data", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("x")))
    await expect(queryRange("up")).rejects.toThrow()
  })
})

describe("partial and empty answers (#1180 review)", () => {
  const nodeInfo = [{ metric: { node: "cp-1" }, value: [1, "1"] }]
  /** Keys of the computed projections (the per-query cache may still keep good answers). */
  const projections = () => vi.mocked(cacheSet).mock.calls.map((c) => String(c[0])).filter((k) => /node[_:-]?metrics|cluster/i.test(k))

  it.each(["kube_node_role", "node_cpu_seconds_total"])("does not cache node metrics when %s cannot be read", async (broken) => {
    vi.mocked(cacheSet).mockClear()
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      query(url).includes(broken) ? new Response("", { status: 500 }) : vector(query(url).includes("kube_node_info") ? nodeInfo : [])))
    expect(await getNodeMetrics()).toHaveLength(1)
    expect(projections()).toEqual([])
  })

  it("does not cache cluster metrics when nothing could be read", async () => {
    vi.mocked(cacheSet).mockClear()
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("x")))
    expect((await getClusterMetrics()).status).toBe("unavailable")
    expect(projections()).toEqual([])
  })

  it("answers null, not an empty list, when Prometheus knows no node", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => vector([])))
    expect(await getNodeMetrics()).toBeNull()
  })

  it("reports a real 0 pods for a node the metrics know", async () => {
    // Answers 0 only to a query that falls back to 0 through kube_node_info of the same node.
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      vector(query(url).replace(/\+/g, " ").includes('or 0 * count(kube_node_info{node="worker-1"})') ? [{ metric: {}, value: [1, "0"] }] : [])))
    expect((await getNodePodCountExplicit("worker-1")).value).toBe(0)
  })
})
