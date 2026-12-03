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
// prove the 401/403 mapping, these tests run the REAL requireRole (scope check
// first, then the cluster-admin role comparison) against a mocked next-auth
// session. Two distinct 403 paths are asserted by body, so neither can mask the
// other:
//  - role denial: caller has scope (team mapped in role-filter.json) but is not
//    cluster-admin -> { error: "Forbidden" } with no code;
//  - scope denial: caller has no effective scope -> { error, code: ACCESS_NOT_GRANTED },
//    returned before the role comparison runs.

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
    // One real namespace, labelled for no team: platform-team resolves through its
    // role-filter.json mapping (platform-*), team-b has no mapping and no label.
    getNamespaces: vi.fn(async () => [
      { name: "platform-system", status: "Active", labels: {}, createdAt: "2025-01-01T00:00:00.000Z" },
    ]),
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
    teams: ["platform-team"],
    user: { role: "developer", email: "dev@example.com" },
  },
  developerOutOfScope: {
    groups: ["developer"],
    teams: ["team-b"],
    user: { role: "developer", email: "dev-b@example.com" },
  },
  viewer: { groups: ["viewer"], teams: ["platform-team"], user: { role: "viewer", email: "view@example.com" } },
  guest: { groups: ["guest"], teams: [], user: { role: "guest", email: "guest@example.com" } },
}
// Reach the role check (scope resolves non-empty) and fail it.
const roleDenied = ["developerInScope", "viewer"] as const
// Empty effective scope: denied by the scope check before the role check.
const scopeDenied = ["developerOutOfScope", "guest"] as const
const nonAdmins = [...roleDenied, ...scopeDenied] as const
const ROLE_FORBIDDEN_BODY = { error: "Forbidden" }
const SCOPE_FORBIDDEN_BODY = { error: "Forbidden", code: "ACCESS_NOT_GRANTED" }
const bodyFor = (who: (typeof nonAdmins)[number]) =>
  (roleDenied as readonly string[]).includes(who) ? ROLE_FORBIDDEN_BODY : SCOPE_FORBIDDEN_BODY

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
  /** Data readers that must not run for a denied caller (GET routes). */
  read?: () => ReturnType<typeof vi.fn>[]
  allowedStatus: number
}
const cases: Case[] = [
  { label: "GET /api/settings/certs", call: () => certsRoute.GET(), mutated: () => [], read: () => [vi.mocked(k8s.getCertificates)], allowedStatus: 200 },
  {
    label: "POST /api/settings/certs/renew",
    call: () => renewRoute.POST(json("/api/settings/certs/renew", "POST", { name: CERT.name, namespace: CERT.namespace })),
    mutated: () => [vi.mocked(k8s.renewCertificate)],
    allowedStatus: 200,
  },
  { label: "GET /api/settings/users", call: () => usersRoute.GET(), mutated: () => [], read: () => [vi.mocked(kc.getUsers)], allowedStatus: 200 },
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
  { label: "GET /api/settings/groups", call: () => groupsRoute.GET(), mutated: () => [], read: () => [vi.mocked(kc.getGroupsDetailed)], allowedStatus: 200 },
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

  it.each(nonAdmins)("403s %s with the matching denial body and touches nothing", async (who) => {
    mockAuth.mockResolvedValue(sessions[who])
    const res = await c.call()
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual(bodyFor(who))
    for (const m of [...c.mutated(), ...(c.read?.() ?? [])]) expect(m).not.toHaveBeenCalled()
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
    const res = await selfAdd()
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual(bodyFor(who))
    expect(kc.addUserToGroup).not.toHaveBeenCalled()
  })

  it.each(nonAdmins)("denies %s creating a user that is placed in the cluster-admin group", async (who) => {
    mockAuth.mockResolvedValue(sessions[who])
    const res = await usersRoute.POST(json("/api/settings/users", "POST", userBody))
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual(bodyFor(who))
    expect(kc.createUser).not.toHaveBeenCalled()
    expect(kc.addUserToGroup).not.toHaveBeenCalled()
  })

  it("lets an admin add a user to the cluster-admin group", async () => {
    mockAuth.mockResolvedValue(sessions.admin)
    expect((await selfAdd()).status).toBe(200)
    expect(kc.addUserToGroup).toHaveBeenCalledWith("grp-admin", "dev-own-pk")
  })
})
