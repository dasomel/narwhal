import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"

vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn() }))
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock", isProduction: () => false, getDependencyUrl: () => "http://prom.mock" }))

import { getClusterMetrics, getNodeMetrics } from "./prometheus"
import { cacheSet } from "./valkey"

beforeEach(() => vi.mocked(cacheSet).mockClear())
afterEach(() => vi.unstubAllGlobals())

describe("metrics polls while Prometheus fails", () => {
  it.each([["cluster", () => getClusterMetrics()], ["node", () => getNodeMetrics()]])("share one running %s read", async (_label, read) => {
    const fetchMock = vi.fn().mockRejectedValue(new Error("x"))
    vi.stubGlobal("fetch", fetchMock)
    await read()
    const once = fetchMock.mock.calls.length
    fetchMock.mockClear()
    await Promise.all([read(), read(), read()])
    expect(fetchMock.mock.calls.length).toBe(once)
  })

  it.each(['condition="Ready"', 'phase="Running"'])("does not cache cluster metrics when the %s query fails", async (broken) => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      decodeURIComponent(String(url)).replace(/\+/g, " ").includes(broken)
        ? new Response("", { status: 500 })
        : Response.json({ status: "success", data: { resultType: "vector", result: [{ metric: {}, value: [Date.now() / 1000, "1"] }] } })))
    await getClusterMetrics()
    expect(vi.mocked(cacheSet).mock.calls.filter((c) => String(c[0]).toLowerCase().includes("promcluster"))).toEqual([])
  })
})
