import { describe, expect, it, vi } from "vitest"

// Portal #45: the RBAC role claim ("cluster-admin" / "developer" / "viewer") that a
// Keycloak group name typo silently rejects is a DIFFERENT failure from an unmapped
// TEAM claim — diagnoseClaims() in role-filter.ts only speaks to the latter, so
// `claims.fellBackToGuest` stays false even when the role claim itself was dropped.
// session.groupClaimStatus (narwhal#163) is the field that actually distinguishes
// "no groups claim at all" from "a role claim arrived but was rejected", but until
// this route surfaced it, the distinction only ever reached a server console.log —
// invisible to an admin diagnosing "why is this user's portal empty".
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  return { ...actual, getNamespaces: vi.fn() }
})

const { auth } = await import("@/lib/auth")
const { getNamespaces } = await import("@/lib/k8s-client")
const { GET } = await import("./route")

const baseSession = {
  user: { name: "Dev User", email: "dev@narwhal.local", role: "developer" as const },
  groups: ["developer"],
  teams: [] as string[],
}

describe("GET /api/settings/effective-permissions", () => {
  it("returns 401 when unauthenticated", async () => {
    vi.mocked(auth).mockResolvedValue(null as never)
    const res = await GET()
    expect(res.status).toBe(401)
  })

  it("surfaces groupClaimStatus 'unknown_groups' when a role claim was rejected", async () => {
    vi.mocked(auth).mockResolvedValue({
      ...baseSession,
      groups: ["guest"],
      groupClaimStatus: "unknown_groups",
    } as never)
    vi.mocked(getNamespaces).mockResolvedValue([])
    const res = await GET()
    const body = await res.json()
    expect(body.claims.groupClaimStatus).toBe("unknown_groups")
    // The narwhal#163 bug this guards: a rejected ROLE claim must not read as a
    // clean "fell back to guest with no team either" state.
    expect(body.identity.role).toBe("developer")
  })

  it("reports 'no_groups' for a legitimate no-claims guest session", async () => {
    vi.mocked(auth).mockResolvedValue({
      ...baseSession,
      groups: ["guest"],
      groupClaimStatus: "no_groups",
    } as never)
    vi.mocked(getNamespaces).mockResolvedValue([])
    const res = await GET()
    const body = await res.json()
    expect(body.claims.groupClaimStatus).toBe("no_groups")
  })

  it("defaults to 'no_groups' when the session predates groupClaimStatus", async () => {
    vi.mocked(auth).mockResolvedValue({ ...baseSession } as never)
    vi.mocked(getNamespaces).mockResolvedValue([])
    const res = await GET()
    const body = await res.json()
    expect(body.claims.groupClaimStatus).toBe("no_groups")
  })

  it("reports 'ok' for a clean role match", async () => {
    vi.mocked(auth).mockResolvedValue({
      ...baseSession,
      groupClaimStatus: "ok",
    } as never)
    vi.mocked(getNamespaces).mockResolvedValue([])
    const res = await GET()
    const body = await res.json()
    expect(body.claims.groupClaimStatus).toBe("ok")
  })

  it("returns an unmapped guest's own diagnosis without cluster-wide configuration or namespace owners", async () => {
    vi.mocked(auth).mockResolvedValue({
      user: { name: "Guest", email: "guest@example.test", role: "guest" },
      groups: ["guest"], teams: ["unknown-team"], groupClaimStatus: "unknown_groups",
    } as never)
    vi.mocked(getNamespaces).mockResolvedValue([
      { name: "private-ns", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "private-team" } },
    ])

    const body = await (await GET()).json()
    expect(body.claims).toMatchObject({ groups: ["guest"], teams: ["unknown-team"], roles: [], mappedTeams: [], unmappedClaims: ["unknown-team"], fellBackToGuest: true })
    expect(body.namespaces).toEqual([])
    expect(body.allNamespaces).toBe(false)
    expect(body.argocdProjects).toEqual([])
    expect(body.configured).toEqual({ teams: [], roleDefaults: {} })
    expect(JSON.stringify(body)).not.toContain("private-team")
  })

  it("keeps configured mappings visible to cluster-admin", async () => {
    vi.mocked(auth).mockResolvedValue({
      user: { name: "Admin", email: "admin@example.test", role: "cluster-admin" },
      groups: ["cluster-admin"], teams: [],
    } as never)
    // A cluster always has namespaces; an empty list now means it could not be read (#1180).
    vi.mocked(getNamespaces).mockResolvedValue([{ name: "kube-system", status: "Active", createdAt: "", labels: {} }])

    const body = await (await GET()).json()
    expect(body.configured.teams.length).toBeGreaterThan(0)
    expect(Object.keys(body.configured.roleDefaults).length).toBeGreaterThan(0)
  })
})
