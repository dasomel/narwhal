import { describe, expect, it, vi, afterEach } from "vitest"

vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn() }))
vi.mock("./config", async (importOriginal) => ({ ...(await importOriginal<typeof import("./config")>()), getPrometheusUrl: () => "http://prom.mock" }))

import { getNodeMetrics, getNodePodCountExplicit, queryRange } from "./prometheus"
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
