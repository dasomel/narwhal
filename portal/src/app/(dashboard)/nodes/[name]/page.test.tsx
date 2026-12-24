import { renderToStaticMarkup } from "react-dom/server"
import { beforeEach, describe, expect, it, vi } from "vitest"

const mockRedirect = vi.hoisted(() =>
  vi.fn((url: string): never => {
    throw new Error(`NEXT_REDIRECT:${url}`)
  }),
)
const mockAuth = vi.hoisted(() => vi.fn())
const mockHasSessionAccess = vi.hoisted(() => vi.fn())
const mockGetNodeDetail = vi.hoisted(() => vi.fn())
const mockGetPodsByNode = vi.hoisted(() => vi.fn())
const mockGetNodeMetrics = vi.hoisted(() => vi.fn())
const mockGetNodePodCount = vi.hoisted(() => vi.fn())

vi.mock("server-only", () => ({}))
vi.mock("next/navigation", () => ({ redirect: mockRedirect }))
vi.mock("@/lib/auth", () => ({ auth: mockAuth }))
vi.mock("@/lib/scope", () => ({ hasSessionAccess: mockHasSessionAccess }))
vi.mock("@/lib/k8s-client", () => ({
  getNodeDetail: mockGetNodeDetail,
  getPodsByNode: mockGetPodsByNode,
}))
vi.mock("@/lib/prometheus", () => ({
  getNodeMetrics: mockGetNodeMetrics,
  getNodePodCount: mockGetNodePodCount,
}))
vi.mock("@/lib/i18n-server", () => ({ getLocale: vi.fn(async () => "ko") }))
vi.mock("@/components/dashboard/metric-chart", () => ({ MetricChart: () => null }))
vi.mock("@/components/nodes/audit/audit-tab-client", () => ({ AuditTabClient: () => null }))

const { default: NodeDetailPage } = await import("./page")
const { ko } = await import("@/lib/i18n")

describe("NodeDetailPage server guard", () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it("redirects to /access-denied before fetching node or pod data when scope is empty", async () => {
    mockAuth.mockResolvedValue({ groups: ["developer"], teams: [], user: { role: "developer" } })
    mockHasSessionAccess.mockResolvedValue(false)

    await expect(
      NodeDetailPage({
        params: Promise.resolve({ name: "node-1" }),
        searchParams: Promise.resolve({}),
      }),
    ).rejects.toThrow("NEXT_REDIRECT:/access-denied")

    expect(mockGetNodeDetail).not.toHaveBeenCalled()
    expect(mockGetPodsByNode).not.toHaveBeenCalled()
    expect(mockGetNodeMetrics).not.toHaveBeenCalled()
    expect(mockGetNodePodCount).not.toHaveBeenCalled()
  })

  it("redirects to /login before fetching node or pod data when unauthenticated", async () => {
    mockAuth.mockResolvedValue(null)

    await expect(
      NodeDetailPage({
        params: Promise.resolve({ name: "node-1" }),
        searchParams: Promise.resolve({}),
      }),
    ).rejects.toThrow("NEXT_REDIRECT:/login")

    expect(mockGetNodeDetail).not.toHaveBeenCalled()
    expect(mockGetPodsByNode).not.toHaveBeenCalled()
    expect(mockGetNodeMetrics).not.toHaveBeenCalled()
    expect(mockGetNodePodCount).not.toHaveBeenCalled()
  })
})

const detail = (over: Record<string, unknown> = {}) => ({
  name: "node-1", internalIP: "", operatingSystem: "linux", osImage: "Ubuntu", kernelVersion: "6.8", architecture: "arm64",
  kubeletVersion: "v1.36.8", createdAt: "2026-12-01T00:00:00Z", conditions: [{ type: "Ready", status: "True" }],
  capacity: { cpu: "", memory: "", pods: "" }, allocatable: { cpu: "", memory: "", pods: "" },
  systemStatus: { rebootRequired: null }, ...over,
})

const pod = (name: string, status: string, containersReady: number, over: Record<string, unknown> = {}) => ({
  name, namespace: "apps", status, containersReady, containersTotal: 1, ...over,
})

describe("NodeDetailPage values", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockAuth.mockResolvedValue({ groups: ["cluster-admin"], teams: [], user: { role: "cluster-admin" } })
    mockHasSessionAccess.mockResolvedValue(true)
    mockGetNodeDetail.mockResolvedValue(detail())
    mockGetNodeMetrics.mockResolvedValue([])
    mockGetNodePodCount.mockResolvedValue(3)
    mockGetPodsByNode.mockResolvedValue([])
  })

  const render = async () =>
    renderToStaticMarkup(await NodeDetailPage({ params: Promise.resolve({ name: "node-1" }), searchParams: Promise.resolve({}) }))

  /** The table row of one pod. */
  const row = (html: string, name: string) => html.split("<tr").find((r) => r.includes(`title="${name}"`)) ?? ""

  it.each([
    ["failed", pod("p", "Failed", 0), ko["podHealth.failed"]],
    ["crash looping", pod("p", "Running", 0), `${ko["podHealth.notReady"]} 0/1`],
    ["running with the Ready condition false", pod("p", "Running", 1, { ready: false }), `${ko["podHealth.notReady"]} 1/1`],
    ["pending", pod("p", "Pending", 0), ko["podHealth.pending"]],
    ["completed", pod("p", "Succeeded", 0), ko["podHealth.completed"]],
    ["terminating", pod("p", "Running", 1, { terminating: true }), ko["podHealth.terminating"]],
    ["unknown", pod("p", "Unknown", 0), ko["podHealth.unknown"]],
  ])("does not call a %s pod healthy", async (_label, p, expected) => {
    mockGetPodsByNode.mockResolvedValue([p])
    const html = row(await render(), "p")
    expect(html).toContain(`>${expected}<`)
    expect(html).not.toContain(`>${ko["health.healthy"]}<`)
  })

  it.each([
    ["crash looping", pod("p", "Running", 0, { waitingReason: "CrashLoopBackOff" }), "CrashLoopBackOff 0/1"],
    ["waiting for its image", pod("p", "Pending", 0, { waitingReason: "ImagePullBackOff" }), "ImagePullBackOff 0/1"],
  ])("shows why a %s pod waits", async (_label, p, expected) => {
    mockGetPodsByNode.mockResolvedValue([p])
    expect(row(await render(), "p")).toContain(`>${expected}<`)
  })

  it("calls a running, ready pod healthy", async () => {
    mockGetPodsByNode.mockResolvedValue([pod("p", "Running", 1, { ready: true })])
    expect(row(await render(), "p")).toContain(`>${ko["health.healthy"]}<`)
  })

  it("says the node could not be checked, not that it does not exist", async () => {
    mockGetNodeDetail.mockRejectedValue(new Error("ECONNREFUSED"))
    const html = await render()
    expect(html).toContain(ko["nodes.unreadable"])
    expect(html).not.toContain("Node not found")
  })

  it("says the workload list is not available when it cannot be read", async () => {
    mockGetPodsByNode.mockResolvedValue(null)
    expect(await render()).toContain(ko["nodes.workload.unavailable"])
  })

  it("shows missing capacity instead of zero, with no permanent reboot badge in the header", async () => {
    const html = await render()
    expect(html).not.toContain(ko["nodes.status.rebootUnknown"])
    expect(html).not.toContain("0.0G")
    expect(html).not.toContain(">0G<")
    expect(html).not.toContain("300%")
  })
})
