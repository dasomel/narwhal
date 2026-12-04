import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest, NextResponse } from "next/server"
import type { KyvernoPolicy } from "@/lib/k8s-client"
import { loadSchema, validateAgainst } from "@/lib/domain/contract-schema.testutil"

// 376-S1 contract (portal/docs/domain-api-policy-permissions.md): auth required;
// non-admins see only namespaced policies in their scope; no raw Kyverno field;
// cache key carries the scope fingerprint; ?fixture=true needs no cluster.
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn(), cacheSet: vi.fn() }))
// K8sClusterContextError is real: the route maps it (360-S4) via cluster-request.ts.
vi.mock("@/lib/k8s-client", async (importOriginal) => ({
  K8sClusterContextError: (await importOriginal<typeof import("@/lib/k8s-client")>()).K8sClusterContextError,
  K8sReaderUnavailableError: (await importOriginal<typeof import("@/lib/k8s-client")>()).K8sReaderUnavailableError,
  getKyvernoPolicies: vi.fn(),
}))
vi.mock("@/lib/scope", () => ({
  requireEffectiveScope: vi.fn(),
  withScopeHeader: <T>(r: T) => r,
}))

const { auth } = await import("@/lib/auth")
const { cacheGet, cacheSet } = await import("@/lib/valkey")
const { getKyvernoPolicies } = await import("@/lib/k8s-client")
const { requireEffectiveScope } = await import("@/lib/scope")
const { GET } = await import("./route")
const { scopeFingerprint } = await import("@/lib/role-filter")
const { cacheKeys } = await import("@/lib/cache-keys")

function raw(name: string, namespace: string | null): KyvernoPolicy {
  return {
    name,
    namespace,
    scope: namespace ? "namespace" : "cluster",
    background: true,
    validationFailureAction: "Enforce",
    effectiveEnforcement: "Enforce",
    specSha256: "deadbeef",
    hasOverrides: true,
    hasValidateOrVerifyRules: true,
    ready: true,
    rulesCount: 2,
    rules: [
      { name: "r1", type: "validate", message: "secret-rule-message", failureAction: "Enforce", matchKinds: ["Pod"], excludeKinds: [], excludeNamespaces: ["tenant-b-hidden"] },
    ],
    title: "T",
    description: "D",
    category: "C",
    severity: "high",
  } as KyvernoPolicy
}

const INVENTORY = [raw("baseline", null), raw("team-a-pol", "team-a"), raw("team-b-pol", "team-b")]

const adminScope = { all: true, namespaces: new Set<string>(), fingerprint: "fp-admin" }
const teamAScope = { all: false, namespaces: new Set(["team-a"]), fingerprint: "fp-team-a" }
const teamBScope = { all: false, namespaces: new Set(["team-b"]), fingerprint: "fp-team-b" }

const store = new Map<string, unknown>()
const get = (qs = "") => GET(new NextRequest(`http://localhost/api/domain/policies${qs}`))

beforeEach(() => {
  vi.clearAllMocks()
  store.clear()
  vi.mocked(auth).mockResolvedValue({ groups: ["developer"], teams: ["team-a"], user: { role: "developer" } } as never)
  vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: teamAScope } as never)
  vi.mocked(getKyvernoPolicies).mockResolvedValue(INVENTORY)
  vi.mocked(cacheGet).mockImplementation(async (k: string) => store.get(k) ?? null)
  vi.mocked(cacheSet).mockImplementation(async (k: string, v: unknown) => {
    store.set(k, v)
  })
})

const policiesSchema = loadSchema("domain-policies")

describe("GET /api/domain/policies", () => {
  it("serves bodies that validate against the root schema (fixture, live, cache hit, empty inventory, 503)", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    expect(validateAgainst(policiesSchema, await (await get("?fixture=true")).json())).toEqual([])
    expect(validateAgainst(policiesSchema, await (await get()).json())).toEqual([])
    const hit = await (await get()).json()
    expect(hit.freshness.source).toBe("cache")
    expect(validateAgainst(policiesSchema, hit)).toEqual([])

    vi.mocked(getKyvernoPolicies).mockResolvedValue([])
    store.clear()
    expect(validateAgainst(policiesSchema, await (await get()).json())).toEqual([])

    vi.mocked(requireEffectiveScope).mockRejectedValue(new Error("k8s down"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(validateAgainst(policiesSchema, body)).toEqual([])
    expect(body.capability.status).toBe("unavailable")
    expect(body.degraded).toBe(true)
    expect(body.items).toEqual([])
  })

  it("401s without a session and 403s a caller with no effective scope", async () => {
    vi.mocked(auth).mockResolvedValue(null as never)
    expect((await get()).status).toBe(401)
    expect(getKyvernoPolicies).not.toHaveBeenCalled()

    vi.mocked(auth).mockResolvedValue({ groups: [], teams: [] } as never)
    vi.mocked(requireEffectiveScope).mockResolvedValue({
      denied: NextResponse.json({ error: "Forbidden" }, { status: 403 }),
    } as never)
    expect((await get()).status).toBe(403)
    expect(getKyvernoPolicies).not.toHaveBeenCalled()
  })

  it("returns the shared envelope with a supported capability", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const body = await (await get()).json()
    expect(body.schemaVersion).toBe("1.0")
    expect(body.capability).toEqual({ status: "supported", source: "live-probe" })
    expect(body.degraded).toBe(false)
    expect(body.freshness.source).toBe("live-probe")
    expect(body.items.map((i: { id: string }) => i.id)).toEqual(["cluster/baseline", "team-a/team-a-pol", "team-b/team-b-pol"])
  })

  it("leaks no raw Kubernetes/Kyverno field or value", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const text = JSON.stringify(await (await get()).json())
    for (const forbidden of ["specSha256", "excludeNamespaces", "matchKinds", "excludeKinds", "rules\"", "background", "hasOverrides", "effectiveEnforcement", "secret-rule-message", "tenant-b-hidden", "deadbeef"]) {
      expect(text).not.toContain(forbidden)
    }
    const body = JSON.parse(text)
    expect(Object.keys(body.items[1]).sort()).toEqual(
      ["category", "description", "enforcement", "id", "name", "namespace", "ready", "resource", "ruleCount", "scope", "severity", "state", "title"],
    )
  })

  it("cross-tenant: a team-a caller never sees team-b or cluster-scoped policies", async () => {
    const body = await (await get()).json()
    expect(body.items.map((i: { id: string }) => i.id)).toEqual(["team-a/team-a-pol"])
    expect(JSON.stringify(body)).not.toContain("team-b")
  })

  it("cross-tenant: cached output for one scope is never served to another scope", async () => {
    await get() // team-a populates the cache
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: teamBScope } as never)
    const body = await (await get()).json()
    expect(body.items.map((i: { id: string }) => i.id)).toEqual(["team-b/team-b-pol"])
    expect(body.freshness.source).not.toBe("cache")
    const keys = vi.mocked(cacheSet).mock.calls.map((c) => c[0])
    expect(keys).toEqual(["domain:policies:v1:fp-team-a", "domain:policies:v1:fp-team-b"])
  })

  it("serves a repeat request from cache with cache freshness", async () => {
    await get()
    const body = await (await get()).json()
    expect(body.capability.source).toBe("cache")
    expect(body.freshness.source).toBe("cache")
    expect(typeof body.freshness.cacheAgeSeconds).toBe("number")
    expect(getKyvernoPolicies).toHaveBeenCalledTimes(1)
  })

  it("degrades to unavailable (and caches nothing) when the policy inventory is empty", async () => {
    vi.mocked(getKyvernoPolicies).mockResolvedValue([])
    const body = await (await get()).json()
    expect(body.capability.status).toBe("unavailable")
    expect(body.degraded).toBe(true)
    expect(body.items).toEqual([])
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("?fixture=true needs no cluster or cache and is stamped fixture", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const body = await (await get("?fixture=true")).json()
    expect(getKyvernoPolicies).not.toHaveBeenCalled()
    expect(cacheGet).not.toHaveBeenCalled()
    expect(body.freshness.source).toBe("fixture")
    expect(body.capability).toEqual({ status: "supported", source: "fixture" })
    expect(body.items.map((i: { id: string }) => i.id)).toEqual([
      "cluster/fixture-require-labels",
      "fixture-team-a/fixture-restrict-registries",
    ])
  })

  it("?fixture=true is still scope-filtered, so it cannot show more than the live path", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({
      scope: { all: false, namespaces: new Set(["fixture-team-a"]), fingerprint: "fp-f" },
    } as never)
    const body = await (await get("?fixture=true")).json()
    expect(body.items.map((i: { id: string }) => i.id)).toEqual(["fixture-team-a/fixture-restrict-registries"])
  })

  it("returns a typed unavailable envelope (503, no items) when the scope lookup throws", async () => {
    vi.mocked(requireEffectiveScope).mockRejectedValue(new Error("k8s down"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(body.capability.status).toBe("unavailable")
    expect(body.degraded).toBe(true)
    expect(body.items).toEqual([])
    expect(getKyvernoPolicies).not.toHaveBeenCalled()
  })

  it("returns a typed unavailable envelope (503, no items) when the inventory throws, caching nothing", async () => {
    vi.mocked(getKyvernoPolicies).mockRejectedValue(new Error("boom"))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(body.capability.status).toBe("unavailable")
    expect(body.items).toEqual([])
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("D-READER-UNAVAILABLE: a K8sReaderUnavailableError is the unavailable envelope (503, no items), caching nothing", async () => {
    const { K8sReaderUnavailableError } = await import("@/lib/k8s-client")
    vi.mocked(getKyvernoPolicies).mockRejectedValue(new K8sReaderUnavailableError("getKyvernoPolicies", "default", 403))
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(body.capability.status).toBe("unavailable")
    expect(body.items).toEqual([])
    expect(JSON.stringify(body)).not.toContain("403")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("echoes X-Correlation-Id", async () => {
    const res = await GET(new NextRequest("http://localhost/api/domain/policies", { headers: { "x-correlation-id": "corr-9" } }))
    expect((await res.json()).correlationId).toBe("corr-9")
  })

  it.each([
    ["over-long", "a".repeat(129)],
    ["inner whitespace", "corr 1"],
  ])("replaces a %s X-Correlation-Id with a generated one", async (_label, value) => {
    const res = await GET(new NextRequest("http://localhost/api/domain/policies", { headers: { "x-correlation-id": value } }))
    const { correlationId } = await res.json()
    expect(correlationId).not.toBe(value)
    expect(correlationId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
  })
})

// The scope module is mocked above, so this block pins the REAL key derivation:
// the real scopeFingerprint feeding the real domainPolicies builder.
describe("domainPolicies cache key (real scopeFingerprint)", () => {
  const key = (groups: string[], teams: string[], all: boolean, roleClass: "admin" | "non-admin") =>
    cacheKeys.domainPolicies(
      scopeFingerprint(groups, teams, "default", all ? ["*"] : ["team-a"], { all, argocdProjects: [], roleClass }),
    )

  it("two users on the same team with different roles get different keys", () => {
    expect(key(["developer"], ["team-a"], false, "non-admin")).not.toBe(key(["viewer"], ["team-a"], false, "non-admin"))
  })

  it("an admin and a non-admin on the same team get different keys", () => {
    expect(key(["cluster-admin"], ["team-a"], true, "admin")).not.toBe(key(["developer"], ["team-a"], false, "non-admin"))
  })

  it("identical scope yields the same key under the domain:policies:v1 prefix", () => {
    const a = key(["developer"], ["team-a"], false, "non-admin")
    expect(a).toBe(key(["developer"], ["team-a"], false, "non-admin"))
    expect(a.startsWith("domain:policies:v1:")).toBe(true)
  })
})
