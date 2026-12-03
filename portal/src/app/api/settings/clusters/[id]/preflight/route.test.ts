import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

vi.mock("@/lib/auth", () => ({ requireAdmin: vi.fn() }))
vi.mock("@/lib/cluster-registry", () => ({ getCluster: vi.fn() }))
vi.mock("@/lib/cluster-preflight", () => ({ runClusterPreflight: vi.fn() }))

const { requireAdmin } = await import("@/lib/auth")
const { getCluster } = await import("@/lib/cluster-registry")
const { runClusterPreflight } = await import("@/lib/cluster-preflight")
const { GET } = await import("./route")

const call = (id: string) => GET(new NextRequest(`http://localhost/api/settings/clusters/${id}/preflight`), { params: Promise.resolve({ id }) })

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(requireAdmin).mockResolvedValue({ session: {} } as never)
})

describe("GET /api/settings/clusters/[id]/preflight", () => {
  it("is admin only", async () => {
    vi.mocked(requireAdmin).mockResolvedValue({ error: "forbidden" } as never)
    expect((await call("stage")).status).toBe(403)
    expect(runClusterPreflight).not.toHaveBeenCalled()
  })

  it("distinguishes a malformed id from an unregistered one, both 400", async () => {
    const malformed = await call("Bad:Id")
    expect(malformed.status).toBe(400)
    expect((await malformed.json()).message).toContain("not a valid cluster id")
    vi.mocked(getCluster).mockResolvedValue(null)
    const unknown = await call("nope")
    expect(unknown.status).toBe(400)
    expect((await unknown.json()).message).toContain("not registered")
    expect(runClusterPreflight).not.toHaveBeenCalled()
  })

  it("returns the typed result for a registered cluster", async () => {
    const cluster = { id: "stage" }
    const result = { clusterId: "stage", reachable: true, authOk: true, tlsOk: true, kubernetesVersion: "v1.31.2", latencyMs: 12, measuredAt: "2026-12-03T00:00:00.000Z", status: "healthy", error: null }
    vi.mocked(getCluster).mockResolvedValue(cluster as never)
    vi.mocked(runClusterPreflight).mockResolvedValue(result as never)
    const res = await call("stage")
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual(result)
    expect(runClusterPreflight).toHaveBeenCalledWith(cluster)
  })
})
