import { createHash } from "node:crypto"
import { NextResponse } from "next/server"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import type { NamespaceInfo } from "./k8s-client"
import { SCOPE_FINGERPRINT_HEADER } from "./scope-constants"

vi.mock("./k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./k8s-client")>()
  return { ...actual, getNamespaces: vi.fn() }
})

// 360-S3: the registry lookup behind assertClusterResolvable. "known" is registered with usable
// credentials, "no-env" is registered but its API-server env var is unset, anything else is unregistered.
vi.mock("./cluster-registry", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./cluster-registry")>()),
  getCluster: vi.fn(async (id: string) =>
    id === "known" || id === "no-env"
      ? {
          id,
          credentialRef: { apiServerEnvVar: id === "known" ? "SCOPE_TEST_API" : "SCOPE_TEST_MISSING_API", tokenEnvVar: "SCOPE_TEST_TOKEN" },
        }
      : null),
}))

const { getNamespaces } = await import("./k8s-client")
const {
  ACCESS_NOT_GRANTED_CODE,
  hasEffectiveAccess,
  hasSessionAccess,
  requireEffectiveScope,
  requireSessionAccess,
  resolveEffectiveAccess,
  getEffectiveScope,
  withScopeHeader,
} = await import("./scope")

const namespaces: NamespaceInfo[] = [
  { name: "platform-system", status: "Active", labels: {}, createdAt: "2026-01-01T00:00:00Z" },
  { name: "tenant-a", status: "Active", labels: { "narwhal.io/team": "tenant-a-team" }, createdAt: "2026-01-01T00:00:00Z" },
]

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(getNamespaces).mockResolvedValue(namespaces)
})

describe("portal access gate (D-PORTAL-UNMAPPED-DENY)", () => {
  it("allows cluster-admin with or without team claims without listing namespaces", async () => {
    for (const teams of [[], ["unmapped-team"], ["platform-team"]]) {
      expect(await hasSessionAccess({ groups: ["cluster-admin"], teams })).toBe(true)
      expect(await resolveEffectiveAccess({ groups: ["cluster-admin"], teams })).toMatchObject({ allowed: true })
    }
    expect(getNamespaces).not.toHaveBeenCalled()
  })

  it("allows a non-admin user with a statically mapped team", async () => {
    expect(await hasSessionAccess({ groups: ["developer"], teams: ["platform-team"] })).toBe(true)
    expect(await hasSessionAccess({ groups: ["viewer"], teams: ["frontend-team"] })).toBe(true)
    expect(getNamespaces).not.toHaveBeenCalled()
  })

  it("allows a label-only team that owns a narwhal.io/team namespace", async () => {
    const verdict = await resolveEffectiveAccess({ groups: ["developer"], teams: ["tenant-a-team"] })
    expect(verdict.allowed).toBe(true)
    expect(getNamespaces).toHaveBeenCalledTimes(1)
    if (verdict.allowed && verdict.scope) {
      expect([...verdict.scope.namespaces]).toEqual(["tenant-a"])
    }
  })

  it.each(["developer", "viewer"])("denies an unmapped %s team with no matching namespace label", async (role) => {
    expect(await hasSessionAccess({ groups: [role], teams: ["unmapped-team"] })).toBe(false)
    expect(getNamespaces).toHaveBeenCalledTimes(1)
  })

  it.each(["developer", "viewer"])("denies a %s with no team claims without listing namespaces", async (role) => {
    expect(await hasSessionAccess({ groups: [role], teams: [] })).toBe(false)
    expect(getNamespaces).not.toHaveBeenCalled()
  })

  it("denies guest, unknown/tampered role groups, empty groups, and null session", async () => {
    for (const session of [
      null,
      undefined,
      { groups: ["guest"], teams: [] },
      { groups: ["cluster-admins"], teams: [] },
      { groups: ["super-admin"], teams: [] },
      { groups: [], teams: [] },
    ]) {
      expect(await hasSessionAccess(session)).toBe(false)
    }
    expect(await hasSessionAccess({ groups: ["guest"], teams: ["unmapped-team"] })).toBe(false)
  })

  it("keeps hasEffectiveAccess consistent with getEffectiveScope", async () => {
    const mapped = await getEffectiveScope({ groups: ["developer"], teams: ["platform-team"] })
    const labelOnly = await getEffectiveScope({ groups: ["viewer"], teams: ["tenant-a-team"] })
    const unmapped = await getEffectiveScope({ groups: ["developer"], teams: ["unmapped-team"] })
    const teamless = await getEffectiveScope({ groups: ["developer"], teams: [] })

    expect(hasEffectiveAccess(mapped)).toBe(true)
    expect(hasEffectiveAccess(labelOnly)).toBe(true)
    expect(hasEffectiveAccess(unmapped)).toBe(false)
    expect(hasEffectiveAccess(teamless)).toBe(false)
    expect(ACCESS_NOT_GRANTED_CODE).toBe("ACCESS_NOT_GRANTED")
  })

  it("denies sessions carrying RefreshTokenError even if groups or teams remain populated", async () => {
    const erroredAdmin = {
      groups: ["cluster-admin"],
      teams: ["platform-team"],
      user: { role: "cluster-admin" },
      error: "RefreshTokenError",
    }

    expect(await hasSessionAccess(erroredAdmin)).toBe(false)
    expect(await resolveEffectiveAccess(erroredAdmin)).toEqual({ allowed: false })

    const deniedResp = await requireSessionAccess(erroredAdmin)
    expect(deniedResp?.status).toBe(403)
    expect(await deniedResp?.json()).toEqual({ error: "Forbidden", code: ACCESS_NOT_GRANTED_CODE })

    const scoped = await requireEffectiveScope(erroredAdmin)
    expect("denied" in scoped).toBe(true)
    if ("denied" in scoped) {
      expect(scoped.denied.status).toBe(403)
      expect(await scoped.denied.json()).toEqual({ error: "Forbidden", code: ACCESS_NOT_GRANTED_CODE })
    }

    const emptyScope = await getEffectiveScope(erroredAdmin)
    expect(hasEffectiveAccess(emptyScope)).toBe(false)
    expect(emptyScope.all).toBe(false)
    expect(emptyScope.namespaces.size).toBe(0)
    expect(getNamespaces).not.toHaveBeenCalled()
  })
})

describe("withScopeHeader HMAC signing", () => {
  const savedSecret = process.env.AUTH_SECRET
  const savedNodeEnv = process.env.NODE_ENV
  const savedAuthMock = process.env.AUTH_MOCK

  afterEach(() => {
    if (savedSecret === undefined) delete process.env.AUTH_SECRET
    else process.env.AUTH_SECRET = savedSecret
    ;(process.env as Record<string, string | undefined>).NODE_ENV = savedNodeEnv
    if (savedAuthMock === undefined) delete process.env.AUTH_MOCK
    else process.env.AUTH_MOCK = savedAuthMock
  })

  it("emits a 32-hex-char HMAC keyed by AUTH_SECRET rather than an unsalted SHA-256", async () => {
    process.env.AUTH_SECRET = "test-auth-secret-1"
    const scope = await getEffectiveScope({ groups: ["developer"], teams: ["frontend-team"] })
    const res1 = withScopeHeader(NextResponse.json({ ok: true }), scope)
    const token1 = res1.headers.get(SCOPE_FINGERPRINT_HEADER)

    expect(token1).toMatch(/^[0-9a-f]{32}$/)
    expect(token1).not.toBe(scope.fingerprint)

    // Unsalted SHA-256 of canonical inputs must not match the emitted header
    const unsalted = createHash("sha256")
      .update(JSON.stringify([["developer"], ["frontend-team"], "default", [], false, [], "non-admin"]))
      .digest("hex")
      .slice(0, 32)
    expect(token1).not.toBe(unsalted)

    // Same secret + same scope -> deterministic
    const res1Repeat = withScopeHeader(NextResponse.json({ ok: true }), scope)
    expect(res1Repeat.headers.get(SCOPE_FINGERPRINT_HEADER)).toBe(token1)

    // Different AUTH_SECRET -> different header value
    process.env.AUTH_SECRET = "test-auth-secret-2"
    const res2 = withScopeHeader(NextResponse.json({ ok: true }), scope)
    expect(res2.headers.get(SCOPE_FINGERPRINT_HEADER)).toMatch(/^[0-9a-f]{32}$/)
    expect(res2.headers.get(SCOPE_FINGERPRINT_HEADER)).not.toBe(token1)
  })

  it("fails closed in production when AUTH_SECRET is missing", async () => {
    ;(process.env as Record<string, string | undefined>).NODE_ENV = "production"
    delete process.env.AUTH_MOCK
    delete process.env.AUTH_SECRET
    const scope = await getEffectiveScope({ groups: ["developer"], teams: ["frontend-team"] })
    expect(() => withScopeHeader(NextResponse.json({ ok: true }), scope)).toThrow(
      /AUTH_SECRET/,
    )
  })
})

// D-SCOPE-CLUSTER-FIRST (scope.ts): the cluster is validated BEFORE the cluster-admin "*" shortcut.
// Reverting that line makes both admin cases resolve to { allowed: true } and fails these tests.
describe("resolveEffectiveAccess validates the cluster before the admin shortcut", () => {
  const admin = { groups: ["cluster-admin"], teams: [] as string[] }

  beforeEach(() => {
    vi.stubEnv("SCOPE_TEST_API", "http://127.0.0.1:1")
    vi.stubEnv("SCOPE_TEST_TOKEN", "t")
    vi.stubEnv("SCOPE_TEST_MISSING_API", "")
  })
  afterEach(() => vi.unstubAllEnvs())

  it("admin + unregistered cluster -> typed 400, not allowed", async () => {
    await expect(resolveEffectiveAccess(admin, "nope")).rejects.toMatchObject({ name: "K8sClusterContextError", status: 400 })
    expect(getNamespaces).not.toHaveBeenCalled()
  })

  it("admin + registered but unconfigured cluster -> typed 503", async () => {
    delete process.env.SCOPE_TEST_MISSING_API
    await expect(resolveEffectiveAccess(admin, "no-env")).rejects.toMatchObject({ name: "K8sClusterContextError", status: 503 })
  })

  it("admin + a resolvable cluster is still allowed without listing namespaces", async () => {
    expect(await resolveEffectiveAccess(admin, "known")).toMatchObject({ allowed: true })
    expect(getNamespaces).not.toHaveBeenCalled()
  })
})
