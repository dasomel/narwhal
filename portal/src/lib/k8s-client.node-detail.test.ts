import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"

// narwhal#1176: node detail must never answer with sample values where a cluster reading belongs.
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))

import { computeNotChecked } from "@/components/nodes/audit/system-check-summary"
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

  it.each([
    ["no version", undefined, ["container runtime", null, null]],
    ["not containerd", "cri-o://1.33.0", ["cri-o", "1.33.0", null]],
  ])("marks a runtime unknown: %s", async (_label, value, expected) => {
    const n = node()
    Object.assign(n.status.nodeInfo, { containerRuntimeVersion: value })
    fakeCluster({ [NODE_PATH]: n })
    const [runtime] = (await getNodeDetail("worker-1"))!.systemStatus.runtimeStatus
    expect([runtime.name, runtime.version, runtime.active]).toEqual(expected)
  })

  it("does not fill in Cilium settings whose keys are missing", async () => {
    fakeCluster({ [NODE_PATH]: node(), "/api/v1/namespaces/kube-system/configmaps/cilium-config": { metadata: {}, data: {} } })
    const cni = (await getNodeDetail("worker-1"))!.systemStatus.k8sTuning.cniPlugin!
    expect(cni).toMatchObject({ version: null, mode: null, kubeProxyReplacement: null, hubbleEnabled: null, encryptionMode: "none", ipamMode: null })
    expect(cni.description).toMatchObject({ en: expect.not.stringContaining("kube-proxy") })
  })

  // Keys that chart 1.20.5 renders with the flags of scripts/cluster/03-cni-install.sh. It writes
  // an encryption key only when encryption is enabled, and only the key of the chosen type.
  const chartData = { "routing-mode": "tunnel", "tunnel-protocol": "vxlan", "kube-proxy-replacement": "true", "enable-hubble": "true", ipam: "cluster-pool" }

  it.each([
    ["no encryption key", {}, "none"],
    ["wireguard", { "enable-wireguard": "true" }, "wireguard"],
    ["ipsec", { "enable-ipsec": "true" }, "ipsec"],
    ["ztunnel", { "enable-ztunnel": "true" }, "ztunnel"],
  ])("reads the encryption mode of a chart ConfigMap: %s", async (_label, keys, expected) => {
    fakeCluster({
      [NODE_PATH]: node(),
      "/api/v1/namespaces/kube-system/configmaps/cilium-config": { metadata: {}, data: { ...chartData, ...keys } },
      "/apis/apps/v1/namespaces/kube-system/daemonsets/cilium": { spec: { template: { spec: { containers: [{ name: "cilium-agent", image: "quay.io/cilium/cilium:v1.20.5" }] } } } },
    })
    const s = (await getNodeDetail("worker-1"))!.systemStatus
    expect(s.k8sTuning.cniPlugin!.encryptionMode).toBe(expected)
    expect(computeNotChecked(s).has("cni-plugin")).toBe(false)
  })

  it("marks control-plane flags as unread on a control-plane node, and as not applicable on a worker", async () => {
    fakeCluster({ [NODE_PATH]: node() })
    expect((await getNodeDetail("worker-1"))!.systemStatus.k8sTuning.controlPlaneFlags).toEqual([])
    const cp = node()
    Object.assign(cp.metadata, { labels: { "node-role.kubernetes.io/control-plane": "" } })
    fakeCluster({ [NODE_PATH]: cp })
    expect((await getNodeDetail("worker-1"))!.systemStatus.k8sTuning.controlPlaneFlags).toBeNull()
  })

  it("shows live kubelet values without inventing a recommendation", async () => {
    fakeCluster({ [NODE_PATH]: node(), [CONFIGZ_PATH]: { kubeletconfig: { maxPods: 42 } } })
    const [row] = (await getNodeDetail("worker-1"))!.systemStatus.k8sTuning.kubeletConfig

    expect(row).toMatchObject({ key: "maxPods", currentValue: "42", recommendedValue: null })
    expect(row.configHint.autoApply).toBe("manual")
    expect(row.configHint.command).not.toContain("kubectl")
  })

  it("throws, not sample data, when the cluster is not reachable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED")))
    await expect(getNodeDetail("worker-1")).rejects.toThrow()
    expect(cacheSet).not.toHaveBeenCalled()
  })
})
