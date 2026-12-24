import { describe, expect, it, vi, beforeEach } from "vitest"

// The apply route pulls server-only modules through its operation context.
vi.mock("server-only", () => ({}))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn(async () => ({ session: { user: { role: "cluster-admin" } } })), getActorId: () => "a" }))
vi.mock("@/lib/k8s-client", () => ({ getNodeDetail: vi.fn(), readFailureReason: () => "unreachable" }))
vi.mock("@/lib/prometheus", () => ({ getNodeMetrics: vi.fn(async () => null), getNodePodCount: vi.fn(async () => null) }))

const { getNodeDetail } = await import("@/lib/k8s-client")
const params = { params: Promise.resolve({ name: "worker-1" }) }
const post = () => new Request("http://localhost", { method: "POST", body: "{}" })

describe("node routes when the cluster cannot be read (#1180)", () => {
  beforeEach(() => {
    vi.mocked(getNodeDetail).mockRejectedValue(new Error("connect ECONNREFUSED http://10.0.0.1:6443"))
  })

  it.each([
    ["GET", async () => (await import("./route")).GET(new Request("http://localhost"), params)],
    ["approval", async () => (await import("./tuning/approval/route")).POST(post(), params)],
    ["apply", async () => (await import("./tuning/apply/route")).POST(post(), params)],
  ])("%s answers 503, not 404", async (_label, call) => {
    const res = await call()
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "Node could not be read", reason: "unreachable" })
  })
})
