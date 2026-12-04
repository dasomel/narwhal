import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

vi.mock("@/lib/auth", () => ({ requireAdmin: vi.fn() }))
vi.mock("@/lib/keycloak-client", async (importOriginal) => ({
  KeycloakCredentialError: (await importOriginal<typeof import("@/lib/keycloak-client")>()).KeycloakCredentialError,
  setUserActive: vi.fn(),
}))
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))

const { requireAdmin } = await import("@/lib/auth")
const { setUserActive, KeycloakCredentialError } = await import("@/lib/keycloak-client")
const { invalidateFor } = await import("@/lib/cache-invalidation")
const { PATCH } = await import("./route")

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(requireAdmin).mockResolvedValue({ session: {} } as never)
  vi.mocked(setUserActive).mockResolvedValue(undefined)
})

// #382: a Keycloak admin credential failure is a credential state, not a generic 500.
describe("Keycloak credential failure mapping", () => {
  it("maps KeycloakCredentialError to 503 with the reason and does not invalidate", async () => {
    vi.mocked(setUserActive).mockRejectedValue(new KeycloakCredentialError("rejected", "Keycloak admin token request rejected (HTTP 401)"))
    const req = new NextRequest("http://localhost/api/settings/users/11111111-1111-1111-1111-111111111111", { method: "PATCH", body: JSON.stringify({ is_active: false }) })
    const res = await PATCH(req, { params: Promise.resolve({ pk: "11111111-1111-1111-1111-111111111111" }) })
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "Keycloak admin credential unavailable", reason: "rejected" })
    expect(invalidateFor).not.toHaveBeenCalled()
  })
})

describe("PATCH /api/settings/users/[pk]", () => {
  it("invalidates after a successful user update", async () => {
    const req = new NextRequest("http://localhost/api/settings/users/11111111-1111-1111-1111-111111111111", { method: "PATCH", body: JSON.stringify({ is_active: false }) })
    expect((await PATCH(req, { params: Promise.resolve({ pk: "11111111-1111-1111-1111-111111111111" }) })).status).toBe(200)
    expect(invalidateFor).toHaveBeenCalledWith("iam.changed", { userPk: "11111111-1111-1111-1111-111111111111" })
  })

  it("does not invalidate when Keycloak update fails", async () => {
    vi.mocked(setUserActive).mockRejectedValue(new Error("upstream failed"))
    const req = new NextRequest("http://localhost/api/settings/users/11111111-1111-1111-1111-111111111111", { method: "PATCH", body: JSON.stringify({ is_active: false }) })
    expect((await PATCH(req, { params: Promise.resolve({ pk: "11111111-1111-1111-1111-111111111111" }) })).status).toBe(500)
    expect(invalidateFor).not.toHaveBeenCalled()
  })
})
