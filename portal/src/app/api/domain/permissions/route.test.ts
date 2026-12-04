import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"
import { loadSchema, validateAgainst } from "@/lib/domain/contract-schema.testutil"

// 376-S1 contract (portal/docs/domain-api-policy-permissions.md): own-chain only,
// no `configured` (other teams' config) and no raw claim lists, 4-state capability.
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  return { ...actual, getNamespaces: vi.fn() }
})

const { auth } = await import("@/lib/auth")
const { getNamespaces } = await import("@/lib/k8s-client")
const { GET } = await import("./route")

const get = (qs = "", headers: Record<string, string> = {}) =>
  GET(new NextRequest(`http://localhost/api/domain/permissions${qs}`, { headers }))

const devSession = {
  user: { name: "Dev", email: "dev@example.invalid", role: "developer" as const },
  groups: ["developer"],
  teams: ["team-a"],
  groupClaimStatus: "ok" as const,
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(auth).mockResolvedValue(devSession as never)
  vi.mocked(getNamespaces).mockResolvedValue([
    { name: "team-a", labels: { "narwhal.io/team": "team-a" } },
    { name: "team-b", labels: { "narwhal.io/team": "team-b" } },
  ] as never)
})

const permissionsSchema = loadSchema("domain-permissions")

describe("GET /api/domain/permissions", () => {
  it("serves bodies that validate against the root schema (fixture, live, no-scope partial, 503)", async () => {
    expect(validateAgainst(permissionsSchema, await (await get("?fixture=true")).json())).toEqual([])
    expect(validateAgainst(permissionsSchema, await (await get()).json())).toEqual([])

    vi.mocked(auth).mockResolvedValue({ user: { name: "G", email: null, role: "guest" }, groups: ["guest"], teams: [], groupClaimStatus: "no_groups" } as never)
    const partial = await (await get()).json()
    expect(partial.capability.status).toBe("partial")
    expect(validateAgainst(permissionsSchema, partial)).toEqual([])

    vi.mocked(auth).mockResolvedValue(devSession as never)
    vi.mocked(getNamespaces).mockRejectedValue(new Error("boom"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(validateAgainst(permissionsSchema, body)).toEqual([])
    expect(body.capability.status).toBe("unavailable")
    expect(body.items).toEqual([])
  })

  it("reports an empty role as guest so the body still validates (D-DOMAIN-ROLE-GUEST)", async () => {
    vi.mocked(auth).mockResolvedValue({ ...devSession, user: { ...devSession.user, role: "" } } as never)
    const body = await (await get()).json()
    expect(body.items[0].identity.role).toBe("guest")
    expect(validateAgainst(permissionsSchema, body)).toEqual([])
  })

  it("401s without a session", async () => {
    vi.mocked(auth).mockResolvedValue(null as never)
    expect((await get()).status).toBe(401)
  })

  it("returns the caller's own chain in the shared envelope", async () => {
    const res = await get()
    const body = await res.json()
    expect(body.schemaVersion).toBe("1.0")
    expect(body.items).toHaveLength(1)
    expect(body.items[0].id).toBe("self")
    expect(body.items[0].identity).toEqual({ name: "Dev", email: "dev@example.invalid", role: "developer" })
    expect(body.items[0].claimStatus).toBe("ok")
    expect(body.capability.status).toBe("supported")
    expect(body.degraded).toBe(false)
  })

  it("cross-tenant: a team-a caller sees only team-a namespaces and no other team's config or claims", async () => {
    const text = JSON.stringify(await (await get()).json())
    const body = JSON.parse(text)
    expect(body.items[0].namespaces.map((n: { name: string }) => n.name)).toEqual(["team-a"])
    expect(text).not.toContain("team-b")
    for (const forbidden of ["configured", "roleDefaults", "unmappedClaims", "\"groups\"", "\"claims\""]) {
      expect(text).not.toContain(forbidden)
    }
    expect(Object.keys(body.items[0]).sort()).toEqual(
      ["allNamespaces", "argocdProjects", "claimStatus", "fellBackToGuest", "id", "identity", "mappedTeams", "namespaces"],
    )
  })

  it("degrades to partial when the caller has no effective scope (empty-portal diagnosis)", async () => {
    vi.mocked(auth).mockResolvedValue({ user: { name: "G", email: null, role: "guest" }, groups: ["guest"], teams: [], groupClaimStatus: "no_groups" } as never)
    const body = await (await get()).json()
    expect(body.capability.status).toBe("partial")
    expect(body.degraded).toBe(true)
    expect(body.items[0].namespaces).toEqual([])
    expect(body.items[0].claimStatus).toBe("no_groups")
  })

  it("returns a typed unavailable envelope (503, no items) rather than fabricating an empty view when the wrapped resolver throws", async () => {
    vi.mocked(getNamespaces).mockRejectedValue(new Error("boom"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(body.capability.status).toBe("unavailable")
    expect(body.degraded).toBe(true)
    expect(body.items).toEqual([])
  })

  it("?fixture=true serves the fixture without touching Kubernetes and without other teams' config", async () => {
    const res = await get("?fixture=true")
    const text = JSON.stringify(await res.json())
    const body = JSON.parse(text)
    expect(getNamespaces).not.toHaveBeenCalled()
    expect(body.freshness.source).toBe("fixture")
    expect(body.capability).toEqual({ status: "supported", source: "fixture" })
    expect(text).not.toContain("fixture-team-b")
    expect(body.items[0].namespaces).toEqual([{ name: "fixture-team-a", via: "label", owner: "fixture-team-a" }])
  })

  it("echoes X-Correlation-Id", async () => {
    expect((await (await get("", { "x-correlation-id": "corr-7" })).json()).correlationId).toBe("corr-7")
  })

  it.each([
    ["over-long", "a".repeat(129)],
    ["inner whitespace", "corr 1"],
  ])("replaces a %s X-Correlation-Id with a generated one", async (_label, value) => {
    const { correlationId } = await (await get("", { "x-correlation-id": value })).json()
    expect(correlationId).not.toBe(value)
    expect(correlationId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
  })
})
