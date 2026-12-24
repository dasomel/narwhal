import { describe, expect, it, vi, afterEach } from "vitest"

vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))

import { getPodsByNode } from "./k8s-client"

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

describe("getPodsByNode", () => {
  it("carries the Ready condition and termination, not only the phase", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({
      items: [{
        metadata: { name: "a", namespace: "n", creationTimestamp: "", deletionTimestamp: "2026-12-24T00:00:00Z" },
        spec: { containers: [{}] },
        status: { phase: "Running", containerStatuses: [{ ready: true }], conditions: [{ type: "Ready", status: "False" }] },
      }],
    })))
    expect(await getPodsByNode("worker-1")).toMatchObject([{ ready: false, terminating: true }])
  })

  it.each([
    ["an init container first", [{ state: { waiting: { reason: "ImagePullBackOff" } } }], [{ ready: false, state: { waiting: { reason: "PodInitializing" } } }], "ImagePullBackOff"],
    ["a main container", [{ state: { terminated: { reason: "Completed" } } }], [{ ready: false, state: { waiting: { reason: "CrashLoopBackOff" } } }], "CrashLoopBackOff"],
  ])("carries the waiting reason of %s", async (_label, initContainerStatuses, containerStatuses, expected) => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({
      items: [{ metadata: { name: "a", namespace: "n", creationTimestamp: "" }, spec: { containers: [{}] }, status: { phase: "Pending", initContainerStatuses, containerStatuses } }],
    })))
    expect(await getPodsByNode("worker-1")).toMatchObject([{ waitingReason: expected }])
  })

  it("answers null, not an empty node, when the pods cannot be read in production", async () => {
    vi.stubEnv("NODE_ENV", "production")
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED")))
    expect(await getPodsByNode("worker-1")).toBeNull()
  })
})
