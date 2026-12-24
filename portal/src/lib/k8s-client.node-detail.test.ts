import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"

// narwhal#1176: node detail must never answer with sample values where a cluster reading belongs.
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))

import { getNodeDetail } from "./k8s-client"
import { cacheSet } from "./valkey"

const node = (over: Record<string, unknown> = {}) => ({
  metadata: { name: "worker-1", creationTimestamp: "2026-12-01T00:00:00Z" },
  spec: {},
  status: {
    nodeInfo: {
      kubeletVersion: "v1.36.8", kubeProxyVersion: "v1.36.8", osImage: "Ubuntu 24.04", operatingSystem: "linux",
      kernelVersion: "6.8", architecture: "arm64", containerRuntimeVersion: "containerd://2.2.1", machineID: "m", systemUUID: "u",
    },
    conditions: [{ type: "Ready", status: "True", lastTransitionTime: "2026-12-01T00:00:00Z" }],
    capacity: {},
    allocatable: {},
    addresses: [],
    ...over,
  },
})

/** Fake API server: only the listed paths answer; everything else is 403. */
function fakeCluster(routes: Record<string, unknown>) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const path = new URL(String(url)).pathname
    return path in routes ? Response.json(routes[path]) : new Response("", { status: 403 })
  }))
}

const NODE_PATH = "/api/v1/nodes/worker-1"
const CONFIGZ_PATH = "/api/v1/nodes/worker-1/proxy/configz"

beforeEach(() => {
  vi.stubEnv("NODE_ENV", "production")
  vi.mocked(cacheSet).mockClear()
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

describe("getNodeDetail in production", () => {
  it("reports what the portal cannot read as unknown, not as sample values", async () => {
    fakeCluster({ [NODE_PATH]: node() })
    const s = (await getNodeDetail("worker-1"))!.systemStatus

    expect(s).toMatchObject({
      rebootRequired: null, securityUpdates: null, standardUpdates: null,
      packageUpdates: [], kernelParams: [], kernelModules: [], resourceLimits: [], requiredPackages: [],
      diskTuning: [], nicTuning: [], lvmAutoExtend: null, cgroup: null, swap: null,
    })
    expect(s.k8sTuning).toMatchObject({
      clusterVersion: { kubernetes: null, clusterAge: null, isPatchCurrent: null },
      kubeletConfig: [], kubeProxyConfig: [], cniPlugin: null, controlPlaneFlags: [],
    })
    expect(JSON.stringify(s)).not.toMatch(/CVE-|v1\.31\.4|1\.7\.19|wireguard|10\.244\.|180d/)
  })

  it("offers no apply action and no current value for containerd settings it cannot read", async () => {
    fakeCluster({ [NODE_PATH]: node() })
    const rows = (await getNodeDetail("worker-1"))!.systemStatus.k8sTuning.containerdConfig

    expect(rows.map((r) => [r.key, r.currentValue, r.recommendedValue, r.configHint.autoApply])).toEqual([
      ["SystemdCgroup", null, "true", "manual"],
      ["pinned_images.sandbox (1.x: sandbox_image)", null, "registry.k8s.io/pause:3.10.2", "manual"],
    ])
  })

  it("takes versions from the Node status and the API server", async () => {
    fakeCluster({ [NODE_PATH]: node(), "/version": { gitVersion: "v1.36.8" } })
    const s = (await getNodeDetail("worker-1"))!.systemStatus

    expect(s.runtimeStatus.map((r) => [r.name, r.version, r.active])).toEqual([
      ["containerd", "2.2.1", true],
      ["kubelet", "v1.36.8", true],
    ])
    expect(s.k8sTuning.clusterVersion.kubernetes).toBe("v1.36.8")
  })

  it.each([
    ["no conditions", { conditions: [] }],
    ["Ready is Unknown", { conditions: [{ type: "Ready", status: "Unknown", lastTransitionTime: "" }] }],
  ])("does not claim runtimes are active: %s", async (_label, over) => {
    fakeCluster({ [NODE_PATH]: node(over) })
    expect((await getNodeDetail("worker-1"))!.systemStatus.runtimeStatus).toEqual([])
  })

  it("leaves out a runtime whose version field is missing", async () => {
    const n = node()
    delete (n.status.nodeInfo as Partial<typeof n.status.nodeInfo>).containerRuntimeVersion
    fakeCluster({ [NODE_PATH]: n })
    expect((await getNodeDetail("worker-1"))!.systemStatus.runtimeStatus.map((r) => r.name)).toEqual(["kubelet"])
  })

  it("shows live kubelet values without inventing a recommendation", async () => {
    fakeCluster({ [NODE_PATH]: node(), [CONFIGZ_PATH]: { kubeletconfig: { maxPods: 42 } } })
    const [row] = (await getNodeDetail("worker-1"))!.systemStatus.k8sTuning.kubeletConfig

    expect(row).toMatchObject({ key: "maxPods", currentValue: "42", recommendedValue: null })
    expect(row.configHint.autoApply).toBe("manual")
    expect(row.configHint.command).not.toContain("kubectl")
  })

  it("answers null, not sample data, when the cluster is not reachable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED")))
    expect(await getNodeDetail("worker-1")).toBeNull()
    expect(cacheSet).not.toHaveBeenCalled()
  })
})
