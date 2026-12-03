import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

// #359 audit gap: "Certificate and user lifecycle authorization".
//
// Intended rule (D-LIFECYCLE-ADMIN-ONLY): every certificate and user-lifecycle
// route is cluster-admin only. The portal documents no narrower rule (no
// namespace- or team-scoped certificate/user permission exists in
// config/role-filter.json or docs/common/portal-capability-matrix.md), so the
// fail-closed reading applies: reads and mutations are admin-only.
//
// Unlike the per-route tests, which mock requireRole/requireAdmin and so only
// prove the 401/403 mapping, these tests run the REAL requireRole against a
// mocked next-auth session, so the role decision itself is under test.

const mockAuth = vi.fn()
vi.mock("next-auth", () => ({
  default: () => ({ handlers: {}, auth: mockAuth, signIn: vi.fn(), signOut: vi.fn() }),
}))
vi.mock("next-auth/providers/credentials", () => ({ default: (opts: unknown) => opts }))

const CERT = {
  name: "narwhal-tls",
  namespace: "platform-system",
  ready: true,
  issuing: false,
  revision: 1,
  notAfter: "2026-01-01T00:00:00.000Z",
  notBefore: "2025-01-01T00:00:00.000Z",
  dnsNames: ["narwhal.internal"],
  issuer: "narwhal-ca-issuer",
  renewalTime: "2025-11-01T00:00:00.000Z",
}
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  return {
    ...actual,
    getNamespaces: vi.fn(async () => []),
    getCertificates: vi.fn(async () => [CERT]),
    getCertificate: vi.fn(async () => CERT),
    renewCertificate: vi.fn(async () => undefined),
  }
})
vi.mock("@/lib/keycloak-client", () => ({
  KEYCLOAK_CACHE_KEYS: { groupsEnriched: "keycloak:groups-enriched" },
  getUsers: vi.fn(async () => []),
  createUser: vi.fn(async () => ({ pk: "22222222-2222-2222-2222-222222222222", username: "jdoe" })),
  getGroups: vi.fn(async () => [{ pk: "grp-admin", name: "cluster-admin" }]),
  getGroupsDetailed: vi.fn(async () => []),
  addUserToGroup: vi.fn(async () => undefined),
  removeUserFromGroup: vi.fn(async () => undefined),
  updateGroupAttributes: vi.fn(async () => undefined),
  setUserActive: vi.fn(async () => undefined),
}))
vi.mock("@/lib/operation-context", () => ({
  beginOperation: vi.fn().mockResolvedValue({}),
  completeOperation: vi.fn().mockResolvedValue(undefined),
  failOperation: vi.fn().mockResolvedValue(undefined),
}))
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))
vi.mock("@/lib/valkey", () => ({
  cacheGet: vi.fn(async () => null),
  cacheSet: vi.fn(async () => undefined),
  cacheDel: vi.fn(async () => undefined),
}))

const k8s = await import("@/lib/k8s-client")
const kc = await import("@/lib/keycloak-client")
const certsRoute = await import("./certs/route")
const renewRoute = await import("./certs/renew/route")
const usersRoute = await import("./users/route")
const userPkRoute = await import("./users/[pk]/route")
const groupsRoute = await import("./groups/route")

const USER_PK = "11111111-1111-1111-1111-111111111111"
const sessions = {
  admin: { groups: ["cluster-admin"], teams: [], user: { role: "cluster-admin", email: "admin@example.com" } },
  developerInScope: {
    groups: ["developer"],
    teams: ["platform-system"],
    user: { role: "developer", email: "dev@example.com" },
  },
  developerOutOfScope: {
    groups: ["developer"],
    teams: ["team-b"],
    user: { role: "developer", email: "dev-b@example.com" },
  },
  viewer: { groups: ["viewer"], teams: ["platform-system"], user: { role: "viewer", email: "view@example.com" } },
  guest: { groups: ["guest"], teams: [], user: { role: "guest", email: "guest@example.com" } },
}
const nonAdmins = ["developerInScope", "developerOutOfScope", "viewer", "guest"] as const

function json(url: string, method: string, body?: unknown) {
  return new NextRequest(`http://localhost${url}`, {
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
    headers: { "content-type": "application/json" },
  })
}

const userBody = { username: "jdoe", email: "jdoe@example.com", name: "Jane Doe", password: "correct-horse", groups: ["cluster-admin"] }

interface Case {
  label: string
  call: () => Promise<Response>
  mutated: () => ReturnType<typeof vi.fn>[]
  allowedStatus: number
}
const cases: Case[] = [
  { label: "GET /api/settings/certs", call: () => certsRoute.GET(), mutated: () => [], allowedStatus: 200 },
  {
    label: "POST /api/settings/certs/renew",
    call: () => renewRoute.POST(json("/api/settings/certs/renew", "POST", { name: CERT.name, namespace: CERT.namespace })),
    mutated: () => [vi.mocked(k8s.renewCertificate)],
    allowedStatus: 200,
  },
  { label: "GET /api/settings/users", call: () => usersRoute.GET(), mutated: () => [], allowedStatus: 200 },
  {
    label: "POST /api/settings/users (create)",
    call: () => usersRoute.POST(json("/api/settings/users", "POST", userBody)),
    mutated: () => [vi.mocked(kc.createUser), vi.mocked(kc.addUserToGroup)],
    allowedStatus: 201,
  },
  {
    label: "PATCH /api/settings/users/[pk] (disable)",
    call: () =>
      userPkRoute.PATCH(json(`/api/settings/users/${USER_PK}`, "PATCH", { is_active: false }), {
        params: Promise.resolve({ pk: USER_PK }),
      }),
    mutated: () => [vi.mocked(kc.setUserActive)],
    allowedStatus: 200,
  },
  { label: "GET /api/settings/groups", call: () => groupsRoute.GET(), mutated: () => [], allowedStatus: 200 },
  {
    label: "PATCH /api/settings/groups (add member)",
    call: () => groupsRoute.PATCH(json("/api/settings/groups", "PATCH", { action: "add", groupPk: "grp-admin", userPk: "u-1" })),
    mutated: () => [vi.mocked(kc.addUserToGroup)],
    allowedStatus: 200,
  },
  {
    label: "PATCH /api/settings/groups (remove member)",
    call: () => groupsRoute.PATCH(json("/api/settings/groups", "PATCH", { action: "remove", groupPk: "grp-admin", userPk: "u-1" })),
    mutated: () => [vi.mocked(kc.removeUserFromGroup)],
    allowedStatus: 200,
  },
  {
    label: "PATCH /api/settings/groups (update-attributes)",
    call: () =>
      groupsRoute.PATCH(json("/api/settings/groups", "PATCH", { action: "update-attributes", groupPk: "grp-admin", attributes: { allowed_tools: ["argocd"] } })),
    mutated: () => [vi.mocked(kc.updateGroupAttributes)],
    allowedStatus: 200,
  },
]

beforeEach(() => {
  vi.clearAllMocks()
})

describe.each(cases)("$label authorization (real requireRole)", (c) => {
  it("401s an unauthenticated caller and mutates nothing", async () => {
    mockAuth.mockResolvedValue(null)
    expect((await c.call()).status).toBe(401)
    for (const m of c.mutated()) expect(m).not.toHaveBeenCalled()
  })

  it.each(nonAdmins)("403s %s and mutates nothing", async (who) => {
    mockAuth.mockResolvedValue(sessions[who])
    expect((await c.call()).status).toBe(403)
    for (const m of c.mutated()) expect(m).not.toHaveBeenCalled()
  })

  it("allows cluster-admin", async () => {
    mockAuth.mockResolvedValue(sessions.admin)
    expect((await c.call()).status).toBe(c.allowedStatus)
    for (const m of c.mutated()) expect(m).toHaveBeenCalled()
  })
})

describe("self-escalation to an admin group", () => {
  const selfAdd = () =>
    groupsRoute.PATCH(json("/api/settings/groups", "PATCH", { action: "add", groupPk: "grp-admin", userPk: "dev-own-pk" }))

  it.each(nonAdmins)("denies %s adding themselves to the cluster-admin group", async (who) => {
    mockAuth.mockResolvedValue(sessions[who])
    expect((await selfAdd()).status).toBe(403)
    expect(kc.addUserToGroup).not.toHaveBeenCalled()
  })

  it.each(nonAdmins)("denies %s creating a user that is placed in the cluster-admin group", async (who) => {
    mockAuth.mockResolvedValue(sessions[who])
    expect((await usersRoute.POST(json("/api/settings/users", "POST", userBody))).status).toBe(403)
    expect(kc.createUser).not.toHaveBeenCalled()
    expect(kc.addUserToGroup).not.toHaveBeenCalled()
  })

  it("lets an admin add a user to the cluster-admin group", async () => {
    mockAuth.mockResolvedValue(sessions.admin)
    expect((await selfAdd()).status).toBe(200)
    expect(kc.addUserToGroup).toHaveBeenCalledWith("grp-admin", "dev-own-pk")
  })
})
