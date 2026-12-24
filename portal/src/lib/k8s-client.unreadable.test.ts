import { describe, expect, it, vi, afterEach, beforeEach } from "vitest"

// narwhal#1180: a read that fails must not look like "0", "none" or "not found".
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock", isProduction: () => false }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))

import { getControlPlaneHealth, getNodeDetail, getNodeReadiness, getPodsByNode } from "./k8s-client"
import { cacheSet } from "./valkey"

beforeEach(() => {
  // Development used to answer a failed read with sample data.
  vi.stubEnv("NODE_ENV", "development")
  vi.mocked(cacheSet).mockClear()
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

const unreachable = () => vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED http://10.0.0.1:6443")))

describe("unreachable cluster", () => {
  it.each([
    ["node readiness", () => getNodeReadiness()],
    ["control-plane health", () => getControlPlaneHealth()],
    ["pods of a node", () => getPodsByNode("worker-1")],
  ])("answers null for %s and caches nothing", async (_label, read) => {
    unreachable()
    expect(await read()).toBeNull()
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("throws for a node detail instead of saying the node does not exist", async () => {
    unreachable()
    await expect(getNodeDetail("worker-1")).rejects.toThrow()
  })

  const status = (kind: string) => ({ kind: "Status", apiVersion: "v1", status: "Failure", reason: "NotFound", code: 404, details: { name: "worker-1", kind } })

  it("answers null for a node detail only when the API server says the Node is not found", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json(status("nodes"), { status: 404 })))
    expect(await getNodeDetail("worker-1")).toBeNull()
  })

  it.each([
    ["no body", () => new Response("", { status: 404 })],
    ["a proxy page", () => new Response("<h1>404 Not Found</h1>", { status: 404 })],
    ["another resource", () => Response.json(status("pods"), { status: 404 })],
  ])("throws on a 404 with %s", async (_label, response) => {
    vi.stubGlobal("fetch", vi.fn(async () => response()))
    await expect(getNodeDetail("worker-1")).rejects.toThrow()
  })

  it("keeps a real empty list and a real zero", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ items: [] })))
    expect(await getPodsByNode("worker-1")).toEqual([])
    expect(await getNodeReadiness()).toEqual({ total: 0, ready: 0 })
  })
})

describe("pod waiting reason", () => {
  it.each(["ContainerCreating", "PodInitializing"])("does not let %s hide another reason", async (benign) => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({
      items: [{ metadata: { name: "a", namespace: "n", creationTimestamp: "" }, spec: { containers: [{}, {}] }, status: { phase: "Pending", containerStatuses: [
        { ready: false, state: { waiting: { reason: benign } } },
        { ready: false, state: { waiting: { reason: "ImagePullBackOff" } } },
      ] } }],
    })))
    expect(await getPodsByNode("worker-1")).toMatchObject([{ waitingReason: "ImagePullBackOff" }])
  })
})
