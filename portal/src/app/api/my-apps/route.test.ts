import { beforeEach, describe, expect, it, vi } from "vitest"
import type { ArgoApp } from "@/lib/argocd"
import type { MyAppsResponse } from "@/types/my-apps"
import type { NamespaceInfo } from "@/lib/k8s-client"

// portal#53 AC-4: /api/my-apps keys its cache by `user` AND `scope` (cacheKeys.myApps,
// dimensions ["user", "scope"] per CACHE_NAMESPACES["my-apps"]) but had no route-level
// leakage test. This exercises the real cache-key builder and a real in-memory
// cacheGet/cacheSet store (mocking only the valkey/provider boundary, same convention as
// src/app/api/governance/dora/route.test.ts) to prove a cached response for one
// user/team is never served to a different user or team. See src/app/api/catalog/route.test.ts
// for the wholesale-auth-mock rationale (@/lib/scope is left real).
//
// getEffectiveScope (real, via @/lib/scope) calls getNamespaces() (@/lib/k8s-client) to
// resolve a team's namespace glob into concrete names. Left unmocked, that hits a real
// network fetch to a hardcoded fallback K8s API address — fine (fast ECONNREFUSED) on a
// dev box with no local network restrictions, but CI's sandboxed egress lets the
// connection hang instead of failing fast, past vitest's 5s default test timeout. Every
// neighbouring scope-aware route test (e.g. governance/resources, governance/dora,
// events) mocks this same boundary for the same reason.
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/argocd", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/argocd")>()
  return { ...actual, getArgoAppsResult: vi.fn() }
})
vi.mock("@/lib/alertmanager", () => ({ getAlertsOrThrow: vi.fn() }))
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  return { ...actual, getNamespaces: vi.fn() }
})
// Complete mock: @/lib/argocd and @/lib/k8s-client (both left real above except for one
// override each) import cacheDel/getValkey/getLiveValkey/cacheGetWithMeta from this
// module too — omitting them is what let a real, unmocked boundary reach the network
// unnoticed here in the first place.
vi.mock("@/lib/valkey", () => ({
  cacheGet: vi.fn(),
  cacheSet: vi.fn(),
  cacheDel: vi.fn(),
  cacheGetWithMeta: vi.fn(),
  getValkey: vi.fn(),
  getLiveValkey: vi.fn(),
}))

const { auth } = await import("@/lib/auth")
const { getArgoAppsResult } = await import("@/lib/argocd")
const { getAlertsOrThrow } = await import("@/lib/alertmanager")
const { getNamespaces } = await import("@/lib/k8s-client")
const { cacheGet, cacheSet } = await import("@/lib/valkey")
const { cacheKeys } = await import("@/lib/cache-keys")
const { getEffectiveScope } = await import("@/lib/scope")
const { GET } = await import("./route")

const namespaces: NamespaceInfo[] = [
  { name: "platform-system", status: "Active", labels: {}, createdAt: "2026-01-01T00:00:00Z" },
  { name: "frontend-app", status: "Active", labels: {}, createdAt: "2026-01-01T00:00:00Z" },
]

const platformUserA = { groups: ["developer"], teams: ["platform-team"], user: { sub: "user-a", role: "developer" } }
const platformUserB = { groups: ["developer"], teams: ["platform-team"], user: { sub: "user-b", role: "developer" } }
// Same user (sub "user-a") as platformUserA — only the team/scope dimension differs, so a
// key collision here can only be explained by the scope dimension being dropped, not by
// the user dimension (which stayed constant) doing the isolating work instead.
const frontendUserA = { groups: ["developer"], teams: ["frontend-team"], user: { sub: "user-a", role: "developer" } }

function fakeApp(name: string, project: string, namespace: string): ArgoApp {
  return {
    metadata: { name },
    spec: { project, destination: { namespace } },
    status: { sync: { status: "Synced" }, health: { status: "Healthy" } },
  }
}
const platformApp = fakeApp("platform-app", "platform", "platform-system")
const frontendApp = fakeApp("frontend-app", "apps", "frontend-app")

beforeEach(() => {
  vi.clearAllMocks()
  const cache = new Map<string, unknown>()
  vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [platformApp, frontendApp], state: "ok" })
  vi.mocked(getAlertsOrThrow).mockResolvedValue([])
  vi.mocked(getNamespaces).mockResolvedValue(namespaces)
  vi.mocked(cacheGet).mockImplementation(async (key: string) => cache.get(key) ?? null)
  vi.mocked(cacheSet).mockImplementation(async (key: string, value: unknown) => {
    cache.set(key, value)
  })
})

describe("GET /api/my-apps — scope enforcement", () => {
  it.each([
    ["unmapped developer", "developer", [], false],
    ["unmapped viewer", "viewer", [], false],
    ["guest", "guest", [], false],
    ["label-only team", "developer", ["tenant-a-team"], true],
    ["mapped team", "developer", ["platform-team"], true],
    ["cluster-admin", "cluster-admin", [], true],
  ] as const)("applies the access gate to %s", async (_label, role, teams, allowed) => {
    vi.mocked(auth).mockResolvedValue({
      groups: [role], teams, user: { sub: "matrix-user", role },
    } as never)
    vi.mocked(getNamespaces).mockResolvedValue([
      { name: "tenant-a", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-a-team" } },
      { name: "platform-system", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: {} },
    ])

    const response = await GET()
    expect(response.status).toBe(allowed ? 200 : 403)
    if (!allowed) {
      expect(await response.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })
      expect(getArgoAppsResult).not.toHaveBeenCalled()
      expect(getAlertsOrThrow).not.toHaveBeenCalled()
    }
  })

  it("does not leak platform-team's apps to the SAME user on frontend-team, and never serves platform-team's cached entry to it", async () => {
    const platformScope = await getEffectiveScope({ groups: platformUserA.groups, teams: platformUserA.teams })
    const frontendScope = await getEffectiveScope({ groups: frontendUserA.groups, teams: frontendUserA.teams })
    const expectedPlatformKey = cacheKeys.myApps("user-a", platformScope.fingerprint)
    const expectedFrontendKey = cacheKeys.myApps("user-a", frontendScope.fingerprint)

    vi.mocked(auth).mockResolvedValue(platformUserA as never)
    const platformRes = await GET()
    const platformBody = await platformRes.json()
    expect(platformBody.scopedApps.map((a: { name: string }) => a.name)).toEqual(["platform-app"])

    vi.mocked(auth).mockResolvedValue(frontendUserA as never)
    const frontendRes = await GET()
    const frontendBody = await frontendRes.json()
    // Only the team/scope dimension changed between these two calls (same user sub
    // "user-a"). If the scope dimension were dropped from the key, this would come
    // back as platform-team's already-cached response instead of a fresh, correctly
    // scoped one.
    expect(frontendBody.scopedApps.map((a: { name: string }) => a.name)).toEqual(["frontend-app"])
    expect(frontendBody.scopedApps.map((a: { name: string }) => a.name)).not.toContain("platform-app")

    const setKeys = vi.mocked(cacheSet).mock.calls.map((c) => c[0] as string)
    expect(setKeys).toEqual([expectedPlatformKey, expectedFrontendKey])
    expect(new Set(setKeys).size).toBe(2)
  })

  it("keys the cache by user even when scope (team) matches, so two teammates never share one cache slot", async () => {
    vi.mocked(auth).mockResolvedValue(platformUserA as never)
    await GET()
    vi.mocked(auth).mockResolvedValue(platformUserB as never)
    await GET()

    const setKeys = vi.mocked(cacheSet).mock.calls.map((c) => c[0] as string)
    expect(setKeys).toHaveLength(2)
    expect(new Set(setKeys).size).toBe(2)
    expect(setKeys[0]).toContain("user-a")
    expect(setKeys[1]).toContain("user-b")
  })

  it("401s an unauthenticated caller", async () => {
    vi.mocked(auth).mockResolvedValue(null as never)
    const res = await GET()
    expect(res.status).toBe(401)
    expect(getArgoAppsResult).not.toHaveBeenCalled()
  })
})

// D1 (#359): keep scope and response builders real to catch leaks in derived views.
// Cost: provider/cache fixtures only; use browser/live evidence for session/provider behavior.
describe("GET /api/my-apps — tenant-derived views", () => {
  it("isolates alerts, timeline and hero after an admin cache is warmed for the same user", async () => {
    const timestamp = "2026-01-01T00:00:00Z"
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [platformApp, frontendApp].map((app) => ({
      ...app,
      status: {
        ...app.status,
        history: [{ id: 1, revision: "abcdef123", deployedAt: timestamp }],
        operationState: { phase: "Succeeded", finishedAt: timestamp },
      },
    })), state: "ok" })
    vi.mocked(getAlertsOrThrow).mockResolvedValue([
      { labels: { namespace: "platform-system", alertname: "platform-warning", severity: "warning" },
        annotations: { summary: "platform summary" }, status: { state: "active" }, startsAt: timestamp },
      { labels: { namespace: "frontend-app", alertname: "frontend-critical", severity: "critical" },
        annotations: { summary: "frontend private summary" }, status: { state: "active" }, startsAt: timestamp },
    ])
    vi.mocked(auth).mockResolvedValue({
      groups: ["cluster-admin"], teams: [], user: { sub: "user-a", role: "cluster-admin" },
    } as never)
    const admin = await (await GET()).json() as MyAppsResponse
    expect(admin.scopedApps).toHaveLength(2)
    expect(admin.scopedAlerts).toHaveLength(2)
    expect(admin.hero.mascot).toBe("critical")

    vi.mocked(auth).mockResolvedValue(platformUserA as never)
    for (let read = 0; read < 2; read++) {
      const response = await GET()
      expect(response.status).toBe(200)
      const body = await response.json() as MyAppsResponse
      expect(body.scopedApps.map((app) => app.name)).toEqual(["platform-app"])
      expect(body.scopedAlerts.map((alert) => alert.labels.alertname)).toEqual(["platform-warning"])
      expect(body.scopedEvents.map((event) => event.title).sort()).toEqual([
        "platform-app", "platform-app", "platform-warning",
      ])
      expect(body.hero.mascot).toBe("warning")
      expect(body.hero.incidents.map((incident) => incident.title)).toEqual(["platform-warning"])
      expect(JSON.stringify(body)).not.toContain("frontend")
    }
    // Admin miss, tenant miss, then tenant hit: the second read exercises the cache.
    expect(getArgoAppsResult).toHaveBeenCalledTimes(2)
    expect(getAlertsOrThrow).toHaveBeenCalledTimes(2)
    expect(cacheSet).toHaveBeenCalledTimes(2)
  })

  it("returns 403 ACCESS_NOT_GRANTED for an unmapped guest without reading providers", async () => {
    vi.mocked(auth).mockResolvedValue({
      groups: ["guest"], teams: [], user: { sub: "guest-user", role: "guest" },
    } as never)
    const response = await GET()
    expect(response.status).toBe(403)
    expect(await response.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })
    expect(getArgoAppsResult).not.toHaveBeenCalled()
    expect(getAlertsOrThrow).not.toHaveBeenCalled()
  })

  it.each(["developer", "viewer"])("scopes a label-only %s team to its namespace (narwhal#659)", async (role) => {
    vi.mocked(auth).mockResolvedValue({
      groups: [role], teams: ["tenant-a-team"], user: { sub: "dev-tenant-a", role },
    } as never)
    vi.mocked(getNamespaces).mockResolvedValue([
      { name: "tenant-a", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-a-team" } },
      { name: "tenant-b", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-b-team" } },
    ])
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [
      fakeApp("app-a", "default", "tenant-a"),
      fakeApp("app-b", "default", "tenant-b"),
    ], state: "ok" })

    const response = await GET()
    expect(response.status).toBe(200)
    const body = await response.json() as MyAppsResponse
    expect(body.scope.hasMapping).toBe(true)
    expect(body.scope.namespaces).toEqual(["tenant-a"])
    expect(body.scopedApps.map((a) => a.name)).toEqual(["app-a"])
  })

  it("returns 403 ACCESS_NOT_GRANTED for a developer with an unmapped team and no matching namespace label (D-PORTAL-UNMAPPED-DENY)", async () => {
    vi.mocked(auth).mockResolvedValue({
      groups: ["developer"], teams: ["unmapped-team"], user: { sub: "dev-unmapped", role: "developer" },
    } as never)
    vi.mocked(getNamespaces).mockResolvedValue([
      { name: "tenant-a", status: "Active", createdAt: "2026-01-01T00:00:00Z", labels: { "narwhal.io/team": "tenant-a-team" } },
    ])
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [
      fakeApp("app-a", "default", "tenant-a"),
    ], state: "ok" })

    const response = await GET()
    expect(response.status).toBe(403)
    expect(await response.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })
    expect(getArgoAppsResult).not.toHaveBeenCalled()
    expect(getAlertsOrThrow).not.toHaveBeenCalled()
  })

  // D-377-NOCACHE: an outage response must not be pinned for the TTL; an ok one is cached.
  it("does not cache a response built while ArgoCD is unavailable, and reports the dependency", async () => {
    vi.mocked(auth).mockResolvedValue(platformUserA as never)
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "unavailable", reason: "network" })

    const body = await (await GET()).json() as MyAppsResponse

    expect(body.dependencies).toEqual({ argocd: { state: "unavailable", reason: "network" } })
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("caches a response built while ArgoCD is ok", async () => {
    vi.mocked(auth).mockResolvedValue(platformUserA as never)

    const body = await (await GET()).json() as MyAppsResponse

    expect(body.dependencies).toEqual({ argocd: { state: "ok" } })
    expect(cacheSet).toHaveBeenCalledTimes(1)
  })
})

describe("GET /api/my-apps — multi-source applications (#1118)", () => {
  it("shows every revision in the app list and the timeline", async () => {
    vi.mocked(auth).mockResolvedValue(platformUserA as never)
    const revisions = ["1234567890123456789012345678901234567890", "v1.20.20"]
    const app = fakeApp("platform-app", "platform", "platform-system")
    app.status.sync.revisions = revisions
    app.status.history = [{ id: 1, revisions, deployedAt: "2026-01-01T00:00:00Z" }]
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [app], state: "ok" })

    const body: MyAppsResponse = await (await GET()).json()

    expect(body.scopedApps[0].revision).toBe("1234567, v1.20.20")
    expect(body.scopedEvents.map((e) => e.description)).toContain("Deployed revision 1234567, v1.20.20")
  })
})

describe("my-apps hero when a source cannot be read (#1180)", () => {
  it("is unknown, says so, and is not cached", async () => {
    vi.mocked(auth).mockResolvedValue(platformUserA as never)
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "ok" })
    vi.mocked(getAlertsOrThrow).mockRejectedValue(new Error("x"))
    vi.mocked(cacheSet).mockClear()
    const body = await (await GET()).json()
    expect(body.hero.mascot).toBe("unknown")
    expect(body.hero.subtitle).toBe("")
    expect(body.hero.title).toBe("Status not fully checked")
    expect(body.unavailable).toEqual(["alerts"])
    expect(cacheSet).not.toHaveBeenCalled()
  })
})
