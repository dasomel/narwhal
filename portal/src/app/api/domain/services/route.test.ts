import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest, NextResponse } from "next/server"
import type { ArgoApp } from "@/lib/argocd"
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { validateSchema, type SchemaNode } from "@/lib/domain/contract-schema.testutil"

// 376-S2 contract (portal/docs/domain-api-services.md): auth required; non-admins see only
// services in their exact namespaces; no raw ArgoCD field; cache key carries the scope
// fingerprint; ?fixture=true needs no ArgoCD; ArgoCD down is a typed unavailable 503.
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn(), cacheSet: vi.fn() }))
vi.mock("@/lib/argocd", async (importOriginal) => ({
  ArgoCDCredentialError: (await importOriginal<typeof import("@/lib/argocd")>()).ArgoCDCredentialError,
  getArgoAppsOrThrow: vi.fn(),
}))
vi.mock("@/lib/scope", () => ({
  requireEffectiveScope: vi.fn(),
  withScopeHeader: <T>(r: T) => r,
}))

const { auth } = await import("@/lib/auth")
const { cacheGet, cacheSet } = await import("@/lib/valkey")
const { getArgoAppsOrThrow, ArgoCDCredentialError } = await import("@/lib/argocd")
const { requireEffectiveScope } = await import("@/lib/scope")
const { GET } = await import("./route")
const { scopeFingerprint } = await import("@/lib/role-filter")
const { cacheKeys } = await import("@/lib/cache-keys")

function raw(name: string, ns: string): ArgoApp {
  return {
    metadata: { name, namespace: "argocd", annotations: { "narwhal.io/runbook": "https://leak-runbook.invalid" } },
    spec: {
      project: "p",
      source: { repoURL: "https://leak-repo.invalid/r.git", path: "leak/path" },
      destination: { server: "https://kubernetes.default.svc", namespace: ns },
    },
    status: {
      sync: { status: "OutOfSync", revision: "abcdef0123456" },
      health: { status: "Degraded", message: "leak-message" },
      history: [{ id: 1, revision: "1111111222222", deployedAt: "2026-12-01T00:00:00Z" }],
      resources: [{ version: "v1", kind: "Secret", name: "leak-resource" }],
    },
  }
}

const INVENTORY = [raw("a-app", "team-a"), raw("a-extra-app", "team-a-extra"), raw("b-app", "team-b")]

const adminScope = { all: true, namespaces: new Set<string>(), fingerprint: "fp-admin" }
const teamAScope = { all: false, namespaces: new Set(["team-a"]), fingerprint: "fp-team-a" }
const teamBScope = { all: false, namespaces: new Set(["team-b"]), fingerprint: "fp-team-b" }

const servicesSchema = JSON.parse(readFileSync(resolve(__dirname, "../../../../../../schemas/domain-services-1.0.schema.json"), "utf8")) as SchemaNode
const validateBody = (body: unknown) => validateSchema(servicesSchema, servicesSchema, body)

const store = new Map<string, unknown>()
const get = (qs = "") => GET(new NextRequest(`http://localhost/api/domain/services${qs}`))
const ids = (body: { items: { id: string }[] }) => body.items.map((i) => i.id)

beforeEach(() => {
  vi.clearAllMocks()
  store.clear()
  vi.mocked(auth).mockResolvedValue({ groups: ["developer"], teams: ["team-a"], user: { role: "developer" } } as never)
  vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: teamAScope } as never)
  vi.mocked(getArgoAppsOrThrow).mockResolvedValue(INVENTORY)
  vi.mocked(cacheGet).mockImplementation(async (k: string) => store.get(k) ?? null)
  vi.mocked(cacheSet).mockImplementation(async (k: string, v: unknown) => {
    store.set(k, v)
  })
})

describe("GET /api/domain/services", () => {
  it("serves bodies that validate against the root schema (live, partial, cache hit, fixture, 503)", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const live = await (await get()).json()
    expect(live.items.length).toBeGreaterThan(0)
    expect(validateBody(live)).toEqual([])
    const hit = await (await get()).json()
    expect(hit.freshness.source).toBe("cache")
    expect(validateBody(hit)).toEqual([])
    expect(validateBody(await (await get("?fixture=true")).json())).toEqual([])

    store.clear()
    vi.mocked(getArgoAppsOrThrow).mockResolvedValue([{ metadata: { name: "no-status", namespace: "argocd" }, spec: { project: "p", destination: { server: "https://kubernetes.default.svc", namespace: "team-a" } } } as ArgoApp])
    const partial = await (await get()).json()
    expect(partial.capability.status).toBe("partial")
    expect(validateBody(partial)).toEqual([])

    // #382: a credential failure says so in the capability detail (still 503).
    vi.mocked(getArgoAppsOrThrow).mockRejectedValue(new ArgoCDCredentialError("missing", "ARGOCD_TOKEN is not configured"))
    const credRes = await get()
    expect(credRes.status).toBe(503)
    expect((await credRes.json()).capability.detail).toBe("ArgoCD credential missing")

    vi.mocked(getArgoAppsOrThrow).mockRejectedValue(new Error("argocd down"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(validateBody(body)).toEqual([])
    expect(body.capability.status).toBe("unavailable")
    expect(body.degraded).toBe(true)
    expect(body.items).toEqual([])
  })

  it("401s without a session and 403s a caller with no effective scope", async () => {
    vi.mocked(auth).mockResolvedValue(null as never)
    expect((await get()).status).toBe(401)
    expect(getArgoAppsOrThrow).not.toHaveBeenCalled()

    vi.mocked(auth).mockResolvedValue({ groups: [], teams: [] } as never)
    vi.mocked(requireEffectiveScope).mockResolvedValue({
      denied: NextResponse.json({ error: "Forbidden" }, { status: 403 }),
    } as never)
    expect((await get()).status).toBe(403)
    expect(getArgoAppsOrThrow).not.toHaveBeenCalled()
  })

  it("capability supported: shared envelope, normalized enums, last deploy", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const body = await (await get()).json()
    expect(body.schemaVersion).toBe("1.0")
    expect(body.capability).toEqual({ status: "supported", source: "live-probe" })
    expect(body.degraded).toBe(false)
    expect(ids(body)).toEqual(["team-a/a-app", "team-a-extra/a-extra-app", "team-b/b-app"])
    expect(body.items[0]).toMatchObject({ sync: "OutOfSync", health: "Degraded", lastDeploy: { revision: "1111111", deployedAt: "2026-12-01T00:00:00Z" } })
  })

  it("leaks no raw ArgoCD/Kubernetes field or value", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const text = JSON.stringify(await (await get()).json())
    for (const forbidden of ["leak-", "repoURL", "annotations", "destination", "resources", "history", "operationState", "abcdef0"]) {
      expect(text).not.toContain(forbidden)
    }
    const body = JSON.parse(text)
    expect(Object.keys(body.items[0]).sort()).toEqual(["health", "id", "lastDeploy", "links", "name", "namespace", "resource", "sync", "team"])
  })

  it("deep-links are built from the tools config (developer role: ArgoCD and Grafana)", async () => {
    const { PLATFORM_TOOLS } = await import("@/lib/tools")
    const origin = (id: string) => new URL(PLATFORM_TOOLS.find((t) => t.id === id)!.url).origin
    const body = await (await get()).json()
    expect(body.items[0].links).toEqual([
      { tool: "argocd", label: "ArgoCD application", url: `${origin("argocd")}/applications/a-app` },
      { tool: "grafana", label: "Grafana dashboards", url: `${origin("grafana")}/dashboards?query=a-app` },
    ])
  })

  it("a viewer is not linked to ArgoCD (tool roles apply)", async () => {
    vi.mocked(auth).mockResolvedValue({ groups: ["viewer"], teams: ["team-a"], user: { role: "viewer" } } as never)
    const body = await (await get()).json()
    expect(body.items[0].links.map((l: { tool: string }) => l.tool)).toEqual(["grafana"])
  })

  it("cross-tenant: team-a sees neither team-b nor the team-a-extra prefix collision", async () => {
    const body = await (await get()).json()
    expect(ids(body)).toEqual(["team-a/a-app"])
    const text = JSON.stringify(body)
    expect(text).not.toContain("team-b")
    expect(text).not.toContain("team-a-extra")
  })

  it("cross-tenant: cached output for one scope is never served to another scope", async () => {
    await get()
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: teamBScope } as never)
    const body = await (await get()).json()
    expect(ids(body)).toEqual(["team-b/b-app"])
    expect(body.freshness.source).not.toBe("cache")
    expect(vi.mocked(cacheSet).mock.calls.map((c) => c[0])).toEqual(["domain:services:v1:fp-team-a", "domain:services:v1:fp-team-b"])
  })

  it("serves a repeat request from cache with cache freshness", async () => {
    await get()
    const body = await (await get()).json()
    expect(body.capability.source).toBe("cache")
    expect(body.freshness.source).toBe("cache")
    expect(typeof body.freshness.cacheAgeSeconds).toBe("number")
    expect(getArgoAppsOrThrow).toHaveBeenCalledTimes(1)
  })

  it("capability partial: some Applications lack status; served, degraded, not cached", async () => {
    const broken = raw("broken", "team-a")
    broken.status.health = { status: "" }
    vi.mocked(getArgoAppsOrThrow).mockResolvedValue([raw("a-app", "team-a"), broken])
    const res = await get()
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.capability.status).toBe("partial")
    expect(body.degraded).toBe(true)
    expect(ids(body)).toEqual(["team-a/a-app", "team-a/broken"])
    expect(body.items[1].health).toBe("Unknown")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("an incomplete out-of-scope app does not degrade the caller and the response stays cacheable", async () => {
    const foreign = raw("b-broken", "team-b")
    foreign.status.sync = { status: "" }
    vi.mocked(getArgoAppsOrThrow).mockResolvedValue([raw("a-app", "team-a"), foreign])
    const body = await (await get()).json()
    expect(body.capability).toEqual({ status: "supported", source: "live-probe" })
    expect(body.degraded).toBe(false)
    expect(ids(body)).toEqual(["team-a/a-app"])
    expect(cacheSet).toHaveBeenCalledTimes(1)
  })

  it("an in-scope app with an unknown status value makes the capability partial", async () => {
    const odd = raw("odd", "team-a")
    odd.status.health = { status: "Bogus" }
    vi.mocked(getArgoAppsOrThrow).mockResolvedValue([odd])
    const body = await (await get()).json()
    expect(body.capability.status).toBe("partial")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("D-SERVICE-DEST-CLUSTER: remote-cluster apps never appear and never affect capability", async () => {
    const remote = raw("remote-app", "team-a")
    remote.spec.destination = { server: "https://remote.example.invalid", namespace: "team-a" }
    remote.status.health = { status: "" }
    vi.mocked(getArgoAppsOrThrow).mockResolvedValue([raw("a-app", "team-a"), remote])
    const body = await (await get()).json()
    expect(ids(body)).toEqual(["team-a/a-app"])
    expect(body.capability.status).toBe("supported")
    expect(JSON.stringify(body)).not.toContain("remote")
  })

  it("a cluster-scoped app (no destination namespace) is cluster-admin only", async () => {
    const scoped = raw("cluster-thing", "")
    vi.mocked(getArgoAppsOrThrow).mockResolvedValue([raw("a-app", "team-a"), scoped])
    expect(ids(await (await get()).json())).toEqual(["team-a/a-app"])
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    expect(ids(await (await get()).json())).toEqual(["team-a/a-app", "cluster-thing"])
  })

  it("a reachable ArgoCD with no applications is supported and empty (not unavailable)", async () => {
    vi.mocked(getArgoAppsOrThrow).mockResolvedValue([])
    const body = await (await get()).json()
    expect(body.capability.status).toBe("supported")
    expect(body.items).toEqual([])
  })

  it("capability unavailable: ArgoCD down returns a typed 503 envelope, no items, nothing cached", async () => {
    vi.mocked(getArgoAppsOrThrow).mockRejectedValue(new Error("connect ECONNREFUSED"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(body.schemaVersion).toBe("1.0")
    expect(body.capability.status).toBe("unavailable")
    expect(body.degraded).toBe(true)
    expect(body.items).toEqual([])
    expect(JSON.stringify(body)).not.toContain("ECONNREFUSED")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("returns a typed unavailable envelope (503) when the scope lookup throws", async () => {
    vi.mocked(requireEffectiveScope).mockRejectedValue(new Error("k8s down"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(body.capability.status).toBe("unavailable")
    expect(body.capability.detail).toBe("scope unavailable")
    expect(JSON.stringify(body)).not.toContain("k8s down")
    expect(getArgoAppsOrThrow).not.toHaveBeenCalled()
  })

  it("?fixture=true needs no ArgoCD or cache and is stamped fixture", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const body = await (await get("?fixture=true")).json()
    expect(getArgoAppsOrThrow).not.toHaveBeenCalled()
    expect(cacheGet).not.toHaveBeenCalled()
    expect(body.freshness.source).toBe("fixture")
    expect(body.capability).toEqual({ status: "supported", source: "fixture" })
    expect(ids(body)).toEqual(["fixture-team-a/fixture-web", "fixture-team-a-extra/fixture-api", "fixture-team-b/fixture-batch"])
    expect(body.items[0]).toMatchObject({ team: "fixture-team-a", sync: "Synced", health: "Healthy" })
    expect(body.items[0].links[0].url).toBe("https://argocd.fixture.invalid/applications/fixture-web")
    expect(JSON.stringify(body)).not.toContain("fixture.invalid/repo")
  })

  it("?fixture=true is still scope-filtered, including the prefix pair", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({
      scope: { all: false, namespaces: new Set(["fixture-team-a"]), fingerprint: "fp-f" },
    } as never)
    const body = await (await get("?fixture=true")).json()
    expect(ids(body)).toEqual(["fixture-team-a/fixture-web"])
  })

  it("?fixture=true role-filters deep-links like the live path (viewer gets no ArgoCD link)", async () => {
    vi.mocked(auth).mockResolvedValue({ groups: ["viewer"], teams: [], user: { role: "viewer" } } as never)
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const body = await (await get("?fixture=true")).json()
    expect(body.items[0].links.map((l: { tool: string }) => l.tool)).toEqual(["grafana"])
  })

  it("echoes X-Correlation-Id and mints one otherwise", async () => {
    const res = await GET(new NextRequest("http://localhost/api/domain/services", { headers: { "x-correlation-id": "corr-9" } }))
    expect((await res.json()).correlationId).toBe("corr-9")
    expect(typeof (await (await get()).json()).correlationId).toBe("string")
  })

  it("replaces a malformed or oversized inbound X-Correlation-Id with a minted one (D6)", async () => {
    for (const bad of ["has space", "semi;colon", "a".repeat(129), "caf\u00e9"]) {
      const res = await GET(new NextRequest("http://localhost/api/domain/services", { headers: { "x-correlation-id": bad } }))
      const id = (await res.json()).correlationId
      expect(id).not.toBe(bad)
      expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
    }
    const fixture = await GET(new NextRequest("http://localhost/api/domain/services?fixture=true", { headers: { "x-correlation-id": "bad id" } }))
    expect((await fixture.json()).correlationId).not.toBe("bad id")
    const ok = await GET(new NextRequest("http://localhost/api/domain/services", { headers: { "x-correlation-id": "a".repeat(128) } }))
    expect((await ok.json()).correlationId).toBe("a".repeat(128))
  })
})

// The scope module is mocked above, so this block pins the REAL key derivation.
describe("domainServices cache key (real scopeFingerprint)", () => {
  const key = (groups: string[], teams: string[], all: boolean, roleClass: "admin" | "non-admin") =>
    cacheKeys.domainServices(
      scopeFingerprint(groups, teams, "default", all ? ["*"] : ["team-a"], { all, argocdProjects: [], roleClass }),
    )

  it("two users on the same team with different roles get different keys", () => {
    expect(key(["developer"], ["team-a"], false, "non-admin")).not.toBe(key(["viewer"], ["team-a"], false, "non-admin"))
  })

  it("an admin and a non-admin on the same team get different keys", () => {
    expect(key(["cluster-admin"], ["team-a"], true, "admin")).not.toBe(key(["developer"], ["team-a"], false, "non-admin"))
  })

  it("identical scope yields the same key under the domain:services:v1 prefix", () => {
    const a = key(["developer"], ["team-a"], false, "non-admin")
    expect(a).toBe(key(["developer"], ["team-a"], false, "non-admin"))
    expect(a.startsWith("domain:services:v1:")).toBe(true)
  })
})
