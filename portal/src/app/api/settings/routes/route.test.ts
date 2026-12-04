import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

vi.mock("@/lib/auth", () => ({ requireAdmin: vi.fn() }))
vi.mock("@/lib/apisix-client", async (importOriginal) => ({
  ApisixCredentialError: (await importOriginal<typeof import("@/lib/apisix-client")>()).ApisixCredentialError,
  getRoutes: vi.fn(),
  toggleRoute: vi.fn(),
}))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn() }))
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))

const { requireAdmin } = await import("@/lib/auth")
const { getRoutes, toggleRoute, ApisixCredentialError } = await import("@/lib/apisix-client")
const { invalidateFor } = await import("@/lib/cache-invalidation")
const { GET, PATCH } = await import("./route")

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(requireAdmin).mockResolvedValue({ session: {} } as never)
  vi.mocked(toggleRoute).mockResolvedValue(undefined)
})

// #382: a missing APISIX key is a credential state (503 + reason), not a generic 500.
describe("APISIX credential failure mapping", () => {
  it("maps ApisixCredentialError to 503 with the reason on GET and PATCH", async () => {
    vi.mocked(getRoutes).mockRejectedValue(new ApisixCredentialError("missing", "APISIX_API_KEY_READONLY is not configured"))
    const get = await GET()
    expect(get.status).toBe(503)
    expect(await get.json()).toEqual({ error: "APISIX credential unavailable", reason: "missing" })

    vi.mocked(toggleRoute).mockRejectedValue(new ApisixCredentialError("empty", "APISIX_API_KEY is not configured"))
    const req = new NextRequest("http://localhost/api/settings/routes", { method: "PATCH", body: JSON.stringify({ id: "route-1", enable: false }) })
    const patch = await PATCH(req)
    expect(patch.status).toBe(503)
    expect(await patch.json()).toEqual({ error: "APISIX credential unavailable", reason: "empty" })
  })
})

describe("PATCH /api/settings/routes", () => {
  it("invalidates after a successful toggle", async () => {
    const req = new NextRequest("http://localhost/api/settings/routes", { method: "PATCH", body: JSON.stringify({ id: "route-1", enable: false }) })
    expect((await PATCH(req)).status).toBe(200)
    expect(invalidateFor).toHaveBeenCalledWith("apisix.route.changed", { routeId: "route-1" })
  })

  it("does not invalidate after a failed toggle", async () => {
    vi.mocked(toggleRoute).mockRejectedValue(new Error("upstream failed"))
    const req = new NextRequest("http://localhost/api/settings/routes", { method: "PATCH", body: JSON.stringify({ id: "route-1", enable: false }) })
    expect((await PATCH(req)).status).toBe(500)
    expect(invalidateFor).not.toHaveBeenCalled()
  })

  it("preserves ACCESS_NOT_GRANTED code on gate failure and omits it on ordinary forbidden", async () => {
    vi.mocked(requireAdmin).mockResolvedValue({ error: "forbidden", code: "ACCESS_NOT_GRANTED" } as never)
    const denied = await GET()
    expect(denied.status).toBe(403)
    expect(await denied.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })

    const patchReq = new NextRequest("http://localhost/api/settings/routes", { method: "PATCH", body: JSON.stringify({}) })
    const patchDenied = await PATCH(patchReq)
    expect(patchDenied.status).toBe(403)
    expect(await patchDenied.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })

    vi.mocked(requireAdmin).mockResolvedValue({ error: "forbidden" } as never)
    const plainForbidden = await PATCH(patchReq)
    expect(plainForbidden.status).toBe(403)
    expect(await plainForbidden.json()).toEqual({ error: "Forbidden" })
  })
})
