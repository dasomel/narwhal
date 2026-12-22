import { describe, expect, it, vi } from "vitest"
import type { Session } from "next-auth"
import { rollbackRequest } from "./rollback-request"

// #1116: the body the UI builds is fed to the real route handler, so a field-name drift fails here.
vi.mock("next-auth", () => ({
  default: () => ({ handlers: {}, auth: vi.fn(), signIn: vi.fn(), signOut: vi.fn() }),
}))
vi.mock("next-auth/providers/credentials", () => ({ default: (opts: unknown) => opts }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn(), getActorId: (s: Session) => s.user?.email ?? "unknown" }))
vi.mock("@/lib/argocd", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/argocd")>()),
  assertAppAccessible: vi.fn(),
  rollbackArgoApp: vi.fn(),
  getArgoAppFresh: vi.fn(),
}))
vi.mock("@/lib/valkey", () => ({
  cacheGet: vi.fn().mockResolvedValue(null),
  cacheSet: vi.fn().mockResolvedValue(undefined),
  cacheDel: vi.fn().mockResolvedValue(undefined),
  getLiveValkey: vi.fn().mockImplementation(() => {
    throw new Error("Valkey unavailable in test environment")
  }),
}))
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))

const { requireRole } = await import("@/lib/auth")
const { assertAppAccessible, rollbackArgoApp, getArgoAppFresh } = await import("@/lib/argocd")
const { POST } = await import("@/app/api/catalog/[name]/rollback/route")

describe("rollbackRequest", () => {
  it("is accepted by the rollback route and carries the selected history id", async () => {
    vi.mocked(requireRole).mockResolvedValue({
      session: { user: { email: "admin@example.com", role: "cluster-admin" }, groups: [], teams: [] },
    } as never)
    vi.mocked(assertAppAccessible).mockResolvedValue({ spec: {} } as never)
    vi.mocked(rollbackArgoApp).mockResolvedValue(true)
    vi.mocked(getArgoAppFresh).mockResolvedValue(null)

    const { url, init } = rollbackRequest("checkout-api", 2)
    const res = await POST(new Request(new URL(url, "http://localhost"), init), {
      params: Promise.resolve({ name: "checkout-api" }),
    })

    expect(await res.json()).toMatchObject({ success: true })
    expect(rollbackArgoApp).toHaveBeenCalledWith("checkout-api", 2)
  })
})
