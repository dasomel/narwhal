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
  getKyvernoPolicyEvidence: vi.fn(),
}))
vi.mock("@/lib/scope", () => ({
  requireEffectiveScope: vi.fn(),
  withScopeHeader: <T>(r: T) => r,
}))

const { auth } = await import("@/lib/auth")
const { cacheGet, cacheSet } = await import("@/lib/valkey")
const { getKyvernoPolicies, getKyvernoPolicyEvidence, K8sReaderUnavailableError } = await import("@/lib/k8s-client")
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

// #365: baseline has 1 failing Pod in team-a and 1 in team-b (the sample must not cross tenants); team-a-pol is clean.
const EVIDENCE = {
  reports: [
    { metadata: { namespace: "team-a" }, results: [
      { policy: "baseline", rule: "r1", result: "fail", resources: [{ kind: "Pod", namespace: "team-a", name: "a-pod" }, { kind: "Pod", namespace: "team-b", name: "b-pod" }] },
      { policy: "team-a/team-a-pol", rule: "r1", result: "pass" },
      { policy: "team-b/team-b-pol", rule: "r1", result: "fail", resources: [{ kind: "Pod", namespace: "team-b", name: "b2" }] },
    ] },
  ],
  exceptions: [],
  truncated: false,
}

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
  vi.mocked(getKyvernoPolicyEvidence).mockResolvedValue(EVIDENCE)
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
    for (const forbidden of ["specSha256", "excludeNamespaces", "matchKinds", "excludeKinds", "background", "hasOverrides", "effectiveEnforcement", "secret-rule-message", "tenant-b-hidden", "deadbeef"]) {
      expect(text).not.toContain(forbidden)
    }
    // #365: evidence.rules is per-rule result counts (names only); no rule body/message field may appear.
    expect(text).not.toContain('"validate"')
    const body = JSON.parse(text)
    expect(Object.keys(body.items[1]).sort()).toEqual(
      ["category", "description", "enforcement", "evidence", "id", "name", "namespace", "ready", "resource", "ruleCount", "scope", "severity", "state", "title"],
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
    expect(keys).toEqual(["domain:policies:v2:fp-team-a", "domain:policies:v2:fp-team-b"])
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

  it("projects violation evidence and state from PolicyReports (admin sees the cluster baseline as violating)", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    const body = await (await get()).json()
    expect(validateAgainst(policiesSchema, body)).toEqual([])
    const byId = Object.fromEntries(body.items.map((i: { id: string }) => [i.id, i]))
    expect(byId["cluster/baseline"]).toMatchObject({ state: "violating", evidence: { status: "collected", fail: 1 } })
    expect(byId["team-a/team-a-pol"]).toMatchObject({ state: "enforced", evidence: { status: "collected", pass: 1, fail: 0 } })
    expect(body.capability).toEqual({ status: "supported", source: "live-probe" })
  })

  it("never shows another tenant's sampled resource to a team caller", async () => {
    vi.mocked(getKyvernoPolicyEvidence).mockResolvedValue({
      ...EVIDENCE,
      reports: [{ metadata: { namespace: "team-a" }, results: [{ policy: "team-a/team-a-pol", rule: "r", result: "fail", resources: [{ kind: "Pod", namespace: "team-b", name: "leak" }, { kind: "Pod", namespace: "team-a", name: "mine" }] }] }],
    })
    const text = JSON.stringify(await (await get()).json())
    expect(text).toContain("mine")
    expect(text).not.toContain("leak")
  })

  it("an unavailable evidence reader is a partial 200 with null counts and state unknown, not zero violations, and is not cached", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    vi.mocked(getKyvernoPolicyEvidence).mockRejectedValue(new K8sReaderUnavailableError("getKyvernoPolicyEvidence", "primary", 403))
    const res = await get()
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(validateAgainst(policiesSchema, body)).toEqual([])
    expect(body.capability.status).toBe("partial")
    expect(body.degraded).toBe(true)
    expect(body.items.length).toBe(3)
    for (const item of body.items) {
      expect(item.state).toBe("unknown")
      expect(item.evidence).toMatchObject({ status: "unavailable", fail: null, pass: null })
    }
    // D-PARTIAL-CACHE: cached for 10 s only (never the 30 s full TTL), and the hit stays partial, so a 403 is not re-listed per request.
    expect(cacheSet).toHaveBeenCalledTimes(1)
    expect(vi.mocked(cacheSet).mock.calls[0][2]).toBe(10)
    const hit = await (await get()).json()
    expect(hit.freshness.source).toBe("cache")
    expect(hit.capability).toMatchObject({ status: "partial", source: "cache", detail: "policy violation evidence could not be read" })
    expect(hit.degraded).toBe(true)
    expect(getKyvernoPolicyEvidence).toHaveBeenCalledTimes(1)
  })

  it("a not-installed PolicyReport API is partial with status not-installed and unknown state", async () => {
    vi.mocked(requireEffectiveScope).mockResolvedValue({ scope: adminScope } as never)
    vi.mocked(getKyvernoPolicyEvidence).mockResolvedValue({ reports: null, exceptions: [], truncated: false })
    const body = await (await get()).json()
    expect(body.capability.status).toBe("partial")
    expect(body.capability.detail).toContain("not installed")
    for (const item of body.items) expect(item).toMatchObject({ state: "unknown", evidence: { status: "not-installed", fail: null } })
    expect(vi.mocked(cacheSet).mock.calls.map((c) => c[2])).toEqual([10])
  })

  it("a truncated evidence list is partial and cached for 10 s only, as partial", async () => {
    vi.mocked(getKyvernoPolicyEvidence).mockResolvedValue({ ...EVIDENCE, truncated: true })
    const body = await (await get()).json()
    expect(body.capability.status).toBe("partial")
    expect(body.items[0].evidence.status).toBe("incomplete")
    expect(vi.mocked(cacheSet).mock.calls.map((c) => c[2])).toEqual([10])
    expect((await (await get()).json()).capability.status).toBe("partial")
  })

  it("the full result keeps the normal 30 s TTL and a hit is supported", async () => {
    await get()
    expect(vi.mocked(cacheSet).mock.calls.map((c) => c[2])).toEqual([30])
    expect((await (await get()).json()).capability.status).toBe("supported")
  })

  it("a legacy 1.0 body without items[].evidence still validates against the schema (evidence is optional)", async () => {
    const body = await (await get()).json()
    for (const item of body.items) delete item.evidence
    expect(validateAgainst(policiesSchema, body)).toEqual([])
  })

  it("an unexpected evidence error is the typed unavailable 503, not a swallowed zero", async () => {
    vi.mocked(getKyvernoPolicyEvidence).mockRejectedValue(new Error("boom"))
    const res = await get()
    expect(res.status).toBe(503)
    expect((await res.json()).items).toEqual([])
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
    // generatedAt, freshness.asOf and correlationId are generated values that can contain "403" (e.g. ms .403); assert on the rest only.
    const { generatedAt: _g, correlationId: _c, freshness: { asOf: _a, ...freshness }, ...others } = body
    const rest = { ...others, freshness }
    expect(JSON.stringify(rest)).not.toContain("403")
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

  it("identical scope yields the same key under the domain:policies:v2 prefix", () => {
    const a = key(["developer"], ["team-a"], false, "non-admin")
    expect(a).toBe(key(["developer"], ["team-a"], false, "non-admin"))
    expect(a.startsWith("domain:policies:v2:")).toBe(true)
  })
})
