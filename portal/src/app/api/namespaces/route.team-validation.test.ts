import { beforeEach, describe, expect, it, vi } from "vitest"

// #991: unlike route.test.ts, resolveNamespaceOwner is NOT mocked — this pins the wiring
// from the route to the real team validation on the cluster-admin path.
vi.mock("@/lib/auth", () => ({
  auth: vi.fn(),
  requireRole: vi.fn(),
}))
vi.mock("@/lib/k8s-client", () => ({ getNamespacesForScope: vi.fn() }))
vi.mock("@/lib/gitea", () => ({
  GiteaError: class GiteaError extends Error { status = 500 },
  GiteaCredentialError: class GiteaCredentialError extends Error {
    constructor(readonly reason: string, message: string) { super(message) }
  },
  isGiteaConfigured: vi.fn(() => true),
  requestTenantNamespace: vi.fn(),
}))
vi.mock("@/lib/scope", () => ({ getEffectiveScope: vi.fn(), namespaceVisible: vi.fn(() => true) }))
vi.mock("@/lib/operation-context", () => ({
  beginOperation: vi.fn().mockResolvedValue({}), completeOperation: vi.fn(), failOperation: vi.fn(),
}))
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))

const { requireRole } = await import("@/lib/auth")
const { requestTenantNamespace } = await import("@/lib/gitea")
const { POST } = await import("./route")

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(requireRole).mockResolvedValue({ session: { teams: [], user: { role: "cluster-admin", email: "admin@example.com" } } } as never)
  vi.mocked(requestTenantNamespace).mockResolvedValue({ pullRequestNumber: 17, pullRequestUrl: "https://git.example/pr/17" } as never)
})

const post = (team: string) =>
  POST(new Request("http://localhost/api/namespaces", { method: "POST", body: JSON.stringify({ name: "dev-x", team }) }))

describe("POST /api/namespaces — cluster-admin team validation (#991)", () => {
  it.each(["../x", "a\nkind: ClusterRole", "a: b", "-x", "a".repeat(64)])("answers 400 and writes nothing for team %j", async (team) => {
    const res = await post(team)
    expect(res.status).toBe(400)
    expect(await res.json()).toEqual({ error: "Invalid team name" })
    expect(requestTenantNamespace).not.toHaveBeenCalled()
  })

  it("still opens the request for a valid team", async () => {
    expect((await post("team-b")).status).toBe(200)
    expect(requestTenantNamespace).toHaveBeenCalledWith(expect.objectContaining({ team: "team-b" }))
  })
})
