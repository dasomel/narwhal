vi.mock("./valkey", () => ({
  cacheGet: vi.fn(),
  cacheSet: vi.fn(),
}))

import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"
import yaml from "js-yaml"
import { cacheGet, cacheSet } from "./valkey"
import {
  tenantManifest,
  tenantPath,
  requestTenantNamespace,
  getCommitTimestamp,
  isGitSha,
  getGiteaToken,
  GiteaCredentialError,
  GiteaError,
} from "./gitea"

// The live half of this flow — branch push, PR creation, the 409 on a duplicate —
// needs a Gitea to talk to and is verified against a scratch instance by hand; it is
// not asserted here because a CI test that needs a server is a flaky test. What IS
// asserted is the part that is pure and the part that silently matters: the manifest
// a merge applies to the cluster.
describe("tenantPath", () => {
  it("matches the layout the tenants Application recurses over", () =>
    expect(tenantPath("team-a", "dev-alpha")).toBe("resources/tenants/team-a/dev-alpha.yaml"))
})

// #991: the sinks fail closed — a team/namespace that could leave resources/tenants/ or
// inject YAML must throw, whatever the caller validated. Expected values come from the
// identifier rules (team: [A-Za-z0-9_-]{1,63}; namespace: RFC 1123 label), not the code.
describe("tenantPath / tenantManifest reject unsafe identifiers (#991)", () => {
  const badTeams = [
    ["traversal", "../x"],
    ["slash", "a/b"],
    ["newline", "team-a\nkind: ClusterRole"],
    ["yaml injection", "a: b"],
    ["empty", ""],
    ["unicode", "팀-a"],
    ["65 chars", "a".repeat(65)],
    ["64 chars", "a".repeat(64)],
    ["leading dash", "-x"],
    ["trailing dash", "x-"],
    ["leading underscore", "_x"],
    ["lone underscore", "_"],
    ["dot", "a.b"],
  ] as const
  // The route's dev- rule applies at the sink too: null/true/1e3 are valid DNS labels but never self-service names.
  it.each(["null", "true", "1e3", "default"])("rejects non-dev- namespace: %s", (ns) => {
    expect(() => tenantPath("team-a", ns)).toThrow("Invalid namespace name")
    expect(() => tenantManifest(ns, "team-a", "alice")).toThrow("Invalid namespace name")
  })
  it("accepts a dev- namespace", () => {
    expect(tenantPath("team-a", "dev-x")).toBe("resources/tenants/team-a/dev-x.yaml")
    expect(() => tenantManifest("dev-x", "team-a", "alice")).not.toThrow()
  })

  it.each(badTeams)("rejects team: %s", (_n, team) => {
    expect(() => tenantPath(team, "dev-alpha")).toThrow("Invalid team name")
    expect(() => tenantManifest("dev-alpha", team, "alice")).toThrow("Invalid team name")
  })

  it.each([["traversal", "../dev-x"], ["uppercase", "Dev-a"], ["newline", "dev-a\nx"], ["empty", ""], ["64 chars", "a".repeat(64)], ["trailing dash", "dev-"]])(
    "rejects namespace: %s",
    (_n, ns) => {
      expect(() => tenantPath("team-a", ns)).toThrow("Invalid namespace name")
      expect(() => tenantManifest(ns, "team-a", "alice")).toThrow("Invalid namespace name")
    },
  )

  it.each([["single char", "a"], ["inner dash/underscore", "a-b_c"], ["digits", "123"]])("accepts team: %s", (_n, team) => {
    expect(tenantPath(team, "dev-alpha")).toBe(`resources/tenants/${team}/dev-alpha.yaml`)
  })

  it("accepts a 63-character team and keeps the path inside resources/tenants/", () => {
    const team = "a".repeat(63)
    expect(tenantPath(team, "dev-alpha")).toBe(`resources/tenants/${team}/dev-alpha.yaml`)
  })

  // YAML scalars must stay strings: the label value and the group subject are parsed back.
  it.each(["true", "123", "null", "0x1F", "on", "yes", "1e3"])("keeps team %s a string in every generated field", (team) => {
    const docs = yaml.loadAll(tenantManifest("dev-alpha", team, "alice")) as Array<{ metadata: { labels: Record<string, unknown> }; subjects: Array<{ name: string }> }>
    expect(docs[0].metadata.labels["narwhal.io/team"]).toBe(team)
    expect(docs[1].metadata.labels["narwhal.io/team"]).toBe(team)
    expect(docs[1].subjects[0].name).toBe(`oidc:${team}`)
  })

  it("strips Unicode format characters from requestedBy", () => {
    const m = tenantManifest("dev-alpha", "team-a", "a\uFEFFb\u200Ec\u200Fd\u202Ee")
    expect(m.split("\n")[0]).toBe("# Requested through the Narwhal portal by a b c d e.")
  })

  it("flattens control characters in requestedBy so it cannot leave the YAML comment", () => {
    const m = tenantManifest("dev-alpha", "team-a", "eve\nkind: ClusterRoleBinding\r\nx")
    expect(m.split("\n")[0]).toBe("# Requested through the Narwhal portal by eve kind: ClusterRoleBinding  x.")
    expect(m).not.toMatch(/^kind: ClusterRoleBinding/m)
  })
})

describe("tenantManifest", () => {
  const m = tenantManifest("dev-alpha", "team-a", "alice@example.com")

  it("labels the namespace with the owning team", () =>
    expect(m).toContain('narwhal.io/team: "team-a"'))

  // Without this the team can see the namespace and change nothing in it: the
  // cluster-wide `developer` role is read-only by design (narwhal 7551c21).
  it("binds developer-workload-admin, not the read-only developer role", () => {
    expect(m).toContain("name: developer-workload-admin")
    expect(m).not.toMatch(/name: developer$/m)
  })

  it("binds it to the requesting team's OIDC group, not a wildcard", () =>
    expect(m).toContain('name: "oidc:team-a"'))

  it("carries a quota — an unbounded namespace starves its neighbours", () => {
    expect(m).toContain("kind: ResourceQuota")
    expect(m).toContain("requests.memory: 4Gi")
  })

  it("records who asked, since the merge is the audit record", () =>
    expect(m).toContain("alice@example.com"))

  it("is three documents: Namespace, RoleBinding, ResourceQuota", () =>
    expect(m.split(/^---$/m)).toHaveLength(3))
})

describe("gitea credential handling", () => {
  const originalEnv = { ...process.env }
  const originalFetch = global.fetch
  const mockFetch = vi.fn()

  beforeEach(() => {
    process.env = { ...originalEnv }
    process.env.GITEA_URL = "https://gitea.local:3000"
    process.env.GITEA_OWNER = "gitea-admin"
    process.env.GITEA_REPO = "narwhal-gitops"
    global.fetch = mockFetch
    mockFetch.mockReset()
    vi.mocked(cacheGet).mockResolvedValue(null)
    vi.mocked(cacheSet).mockResolvedValue(undefined as never)
  })

  afterEach(() => {
    process.env = originalEnv
    global.fetch = originalFetch
  })

  it("throws GiteaCredentialError in production when GITEA_TOKEN is unset for the write path (requestTenantNamespace)", async () => {
    ;(process.env as Record<string, string | undefined>).NODE_ENV = "production"
    delete process.env.GITEA_TOKEN

    await expect(
      requestTenantNamespace({
        namespace: "dev-alpha",
        team: "team-a",
        requestedBy: "alice",
      })
    ).rejects.toBeInstanceOf(GiteaCredentialError)
    expect(mockFetch).not.toHaveBeenCalled()
  })

  it("returns null (not a throw) in production when GITEA_TOKEN is unset for getCommitTimestamp, and logs it distinctly", async () => {
    // D1 (#54 review): getCommitTimestamp restores its documented "returns null,
    // never throws" contract — the DORA route's Promise.all fan-out over commit
    // shas must not lose every other sha's timestamp because one token is missing.
    ;(process.env as Record<string, string | undefined>).NODE_ENV = "production"
    delete process.env.GITEA_TOKEN
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {})

    await expect(getCommitTimestamp("abc1230")).resolves.toBeNull()
    expect(mockFetch).not.toHaveBeenCalled()
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("check GITEA_TOKEN"),
      expect.anything(),
    )
  })

  it("picks up GITEA_TOKEN change between calls (rotation without restart)", async () => {
    process.env.GITEA_TOKEN = "token-1"
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ commit: { committer: { date: "2026-01-01T00:00:00Z" } } }),
    })

    await getCommitTimestamp("abc1230")

    expect(mockFetch).toHaveBeenCalledWith(
      expect.stringContaining("/api/v1/repos/gitea-admin/narwhal-gitops/git/commits/abc1230"),
      expect.objectContaining({
        headers: { Authorization: "token token-1" },
      })
    )

    process.env.GITEA_TOKEN = "token-2"
    mockFetch.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ commit: { committer: { date: "2026-01-02T00:00:00Z" } } }),
    })

    await getCommitTimestamp("def4560")

    expect(mockFetch).toHaveBeenLastCalledWith(
      expect.stringContaining("/api/v1/repos/gitea-admin/narwhal-gitops/git/commits/def4560"),
      expect.objectContaining({
        headers: { Authorization: "token token-2" },
      })
    )
  })

  it("throws GiteaCredentialError on 401 for the write path (requestTenantNamespace)", async () => {
    process.env.GITEA_TOKEN = "some-token"
    mockFetch.mockResolvedValueOnce({ ok: false, status: 401 })

    await expect(
      requestTenantNamespace({
        namespace: "dev-alpha",
        team: "team-a",
        requestedBy: "alice",
      })
    ).rejects.toBeInstanceOf(GiteaCredentialError)
  })

  it("renders requestedBy in the PR body as inline code with backticks and control chars stripped", async () => {
    process.env.GITEA_TOKEN = "some-token"
    const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } })
    mockFetch.mockResolvedValueOnce(ok({})).mockResolvedValueOnce(ok({ number: 1, html_url: "https://git/pr/1" }))
    await requestTenantNamespace({ namespace: "dev-alpha", team: "team-a", requestedBy: "[x](http://evil) @admin `\n**b**" })
    const prBody = JSON.parse(mockFetch.mock.calls[1][1].body).body as string
    expect(prBody.split("\n")[0]).toBe("Requested by `[x](http://evil) @admin   **b**` for team `team-a`.")
  })

  it("returns null on 401 for getCommitTimestamp (read helper stays non-throwing) and logs it distinctly", async () => {
    process.env.GITEA_TOKEN = "some-token"
    mockFetch.mockResolvedValueOnce({ ok: false, status: 401 })
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {})

    await expect(getCommitTimestamp("abc1230")).resolves.toBeNull()
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("check GITEA_TOKEN"),
      expect.anything(),
    )
  })

  it("treats 403 as a permission error (GiteaError), not a credential failure", async () => {
    process.env.GITEA_TOKEN = "some-token"
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 403,
      statusText: "Forbidden",
      text: async () => JSON.stringify({ message: "user does not have permission" }),
    })

    const err = await requestTenantNamespace({
      namespace: "dev-alpha",
      team: "team-a",
      requestedBy: "alice",
    }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(GiteaError)
    expect(err).not.toBeInstanceOf(GiteaCredentialError)
  })

  it("throws GiteaError (not GiteaCredentialError) on non-auth 5xx error in requestTenantNamespace", async () => {
    process.env.GITEA_TOKEN = "some-token"
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 500,
      statusText: "Internal Server Error",
      text: async () => JSON.stringify({ message: "server broke" }),
    })

    await expect(
      requestTenantNamespace({
        namespace: "dev-alpha",
        team: "team-a",
        requestedBy: "alice",
      })
    ).rejects.toBeInstanceOf(GiteaError)
  })

  it("returns null on non-auth 5xx error in getCommitTimestamp", async () => {
    process.env.GITEA_TOKEN = "some-token"
    mockFetch.mockResolvedValueOnce({ ok: false, status: 500 })

    const ts = await getCommitTimestamp("abc1230")
    expect(ts).toBeNull()
  })

  it("does not include token value in thrown error messages", async () => {
    const secretToken = "super-secret-gitea-token-999"
    process.env.GITEA_TOKEN = secretToken
    mockFetch.mockResolvedValueOnce({ ok: false, status: 401 })

    let thrownError: Error | null = null
    try {
      await requestTenantNamespace({
        namespace: "dev-alpha",
        team: "team-a",
        requestedBy: "alice",
      })
    } catch (err) {
      thrownError = err as Error
    }

    expect(thrownError).toBeInstanceOf(GiteaCredentialError)
    expect(thrownError?.message).not.toContain(secretToken)
    expect(thrownError?.message).toContain("GITEA_TOKEN")
  })
})

describe("gitea API behind an SSO-fronted gateway", () => {
  const originalEnv = { ...process.env }
  const originalFetch = global.fetch
  const mockFetch = vi.fn()

  beforeEach(() => {
    process.env = { ...originalEnv }
    process.env.GITEA_URL = "https://gitea.local:3000"
    process.env.GITEA_TOKEN = "tok"
    global.fetch = mockFetch
    mockFetch.mockReset()
    vi.mocked(cacheGet).mockResolvedValue(null)
    vi.mocked(cacheSet).mockResolvedValue(undefined as never)
  })

  afterEach(() => {
    process.env = originalEnv
    global.fetch = originalFetch
    vi.restoreAllMocks()
  })

  it("isGitSha accepts 7-40 hex chars and rejects Helm chart versions", () => {
    expect(isGitSha("abc1234")).toBe(true)
    expect(isGitSha("a".repeat(40))).toBe(true)
    expect(isGitSha("a".repeat(41))).toBe(false)
    expect(isGitSha("abc123")).toBe(false)
    for (const v of ["86.2.3", "0.14.0", "v1.20.2", "HEAD", "main"]) expect(isGitSha(v)).toBe(false)
  })

  it("does not call Gitea for a non-SHA revision", async () => {
    await expect(getCommitTimestamp("86.2.3")).resolves.toBeNull()
    expect(mockFetch).not.toHaveBeenCalled()
  })

  it("requests with redirect: manual so a cross-host redirect is never followed", async () => {
    mockFetch.mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ commit: { committer: { date: "2026-01-02T00:00:00Z" } } }) })
    await getCommitTimestamp("abc1234")
    expect(mockFetch).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ redirect: "manual" }))
  })

  it("treats a 302 to Keycloak as a clear gateway error, logs the host only, and returns null", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {})
    mockFetch.mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { location: "https://keycloak.local/realms/x/auth?state=SECRET&nonce=N" } }),
    )
    await expect(getCommitTimestamp("def5678")).resolves.toBeNull()
    const msg = String(errorSpy.mock.calls.flat().join(" "))
    expect(msg).toContain("likely an SSO redirect")
    expect(msg).toContain("keycloak.local")
    expect(msg).not.toContain("SECRET")
    expect(msg).not.toContain("tok")
  })

  it("treats a 200 text/html response as a gateway error, not a JSON SyntaxError", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {})
    vi.spyOn(console, "error").mockImplementation(() => {})
    mockFetch.mockResolvedValueOnce(new Response("<!DOCTYPE html>", { status: 200, headers: { "content-type": "text/html" } }))
    await expect(getCommitTimestamp("1234abc")).resolves.toBeNull()
    expect(warnSpy.mock.calls.flat().join(" ")).not.toContain("SyntaxError")
  })

  it("the write path throws a GiteaError naming GITEA_URL when it gets HTML", async () => {
    mockFetch.mockResolvedValueOnce(new Response("<html>", { status: 200, headers: { "content-type": "text/html; charset=utf-8" } }))
    await expect(
      requestTenantNamespace({ namespace: "dev-alpha", team: "team-a", requestedBy: "alice" }),
    ).rejects.toThrow(/gitea-portal-api gateway rule is live/)
  })
})
