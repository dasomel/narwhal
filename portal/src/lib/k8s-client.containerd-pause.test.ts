import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"

vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))

import { getNodeDetail } from "./k8s-client"

const node = {
  metadata: { name: "worker-1", creationTimestamp: "2026-12-01T00:00:00Z" },
  spec: {},
  status: {
    nodeInfo: {
      kubeletVersion: "v1.35.7", kubeProxyVersion: "v1.35.7", osImage: "Ubuntu 24.04", operatingSystem: "linux",
      kernelVersion: "6.8", architecture: "arm64", containerRuntimeVersion: "containerd://2.2.1", machineID: "m", systemUUID: "u",
    },
    conditions: [],
    capacity: {},
    allocatable: {},
    addresses: [],
  },
}

describe("getNodeDetail containerd sandbox recommendation (#976)", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      String(url).endsWith("/api/v1/nodes/worker-1") ? Response.json(node) : new Response("", { status: 404 })))
  })
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("recommends the kubeadm PauseVersion tag under the 2.x key name", async () => {
    const detail = await getNodeDetail("worker-1")
    const row = detail?.systemStatus.k8sTuning.containerdConfig.find((c) => c.key.startsWith("pinned_images.sandbox"))
    expect(row?.recommendedValue).toBe("registry.k8s.io/pause:3.10.2")
    expect(row?.key).toContain("sandbox_image")
    expect(row?.currentValue).toBeNull()
  })
})
