import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))
vi.mock("@/lib/alertmanager", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/alertmanager")>()
  return { ...actual, createSilence: vi.fn(), deleteSilence: vi.fn(), getSilence: vi.fn(), getSilenceOrThrow: vi.fn() }
})
vi.mock("@/lib/operation-context", () => ({ beginOperation: vi.fn().mockResolvedValue({}), completeOperation: vi.fn(), failOperation: vi.fn() }))
vi.mock("@/lib/scope", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/scope")>()
  return { ...actual, getEffectiveScope: vi.fn() }
})
vi.mock("@/lib/alert-silence-scope", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/alert-silence-scope")>()
  return { ...actual, checkSilenceScope: actual.checkSilenceScope }
})
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))

const { requireRole } = await import("@/lib/auth")
const { beginOperation, failOperation } = await import("@/lib/operation-context")
const { createSilence, deleteSilence, getSilenceOrThrow, AlertmanagerSilenceOutcomeUnknownError } = await import("@/lib/alertmanager")
const { getEffectiveScope } = await import("@/lib/scope")
const { invalidateFor } = await import("@/lib/cache-invalidation")
const { POST, DELETE } = await import("./route")

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(getEffectiveScope).mockResolvedValue({
    all: true,
    namespaces: new Set(["team-a"]),
    argocdProjects: [],
    hasMapping: true,
    fingerprint: "test",
    resolved: { all: true, names: new Set(["team-a"]), byLabel: new Set(), byPattern: new Set() },
    clusterId: "default",
  } as never)
  vi.mocked(requireRole).mockResolvedValue({ session: { user: { role: "cluster-admin", email: "admin@example.com" } } } as never)
  vi.mocked(createSilence).mockResolvedValue("silence-1")
  vi.mocked(deleteSilence).mockResolvedValue(undefined)
})

describe("silence tenant scope at the route boundary", () => {
  const scopedSession = { user: { role: "developer", email: "dev@example.com" }, groups: ["developer"], teams: ["team-a"] }
  const namespace = { name: "namespace", value: "team-a", isRegex: false }

  it("allows a scoped developer to create and expire an in-scope silence", async () => {
    vi.mocked(requireRole).mockResolvedValue({ session: scopedSession } as never)
    vi.mocked(getEffectiveScope).mockResolvedValue({
      all: false, namespaces: new Set(["team-a"]), argocdProjects: [], hasMapping: true,
      fingerprint: "team-a", resolved: { all: false, names: new Set(["team-a"]), byLabel: new Set(), byPattern: new Set() }, clusterId: "default",
    } as never)
    vi.mocked(getSilenceOrThrow).mockResolvedValue({
      id: "silence-1", matchers: [namespace], createdBy: "dev@example.com", comment: "maintenance",
      startsAt: "2026-12-03T00:00:00Z", endsAt: "2026-12-03T01:00:00Z",
    } as never)

    const created = await POST(new Request("http://localhost/api/alerts/silence", {
      method: "POST", body: JSON.stringify({ matchers: [namespace], comment: "maintenance" }),
    }))
    expect(created.status).toBe(200)
    const expired = await DELETE(new Request("http://localhost/api/alerts/silence?id=silence-1", { method: "DELETE" }))
    expect(expired.status).toBe(200)
  })

  it.each([
    ["missing namespace", [{ name: "alertname", value: "HighCPU", isRegex: false }]],
    ["regex namespace", [{ name: "namespace", value: "team-.*", isRegex: true }]],
    ["out-of-scope namespace", [{ name: "namespace", value: "team-b", isRegex: false }]],
    ["negative namespace (!=)", [{ name: "namespace", value: "team-a", isRegex: false, isEqual: false }]],
    ["negative regex namespace (!~)", [{ name: "namespace", value: "team-a", isRegex: true, isEqual: false }]],
  ])("denies %s silence creates and expirations", async (_label, matchers) => {
    vi.mocked(requireRole).mockResolvedValue({ session: scopedSession } as never)
    vi.mocked(getEffectiveScope).mockResolvedValue({
      all: false, namespaces: new Set(["team-a"]), argocdProjects: [], hasMapping: true,
      fingerprint: "team-a", resolved: { all: false, names: new Set(["team-a"]), byLabel: new Set(), byPattern: new Set() }, clusterId: "default",
    } as never)
    vi.mocked(getSilenceOrThrow).mockResolvedValue({
      id: "silence-1", matchers, createdBy: "dev@example.com", comment: "maintenance",
      startsAt: "2026-12-03T00:00:00Z", endsAt: "2026-12-03T01:00:00Z",
    } as never)

    const created = await POST(new Request("http://localhost/api/alerts/silence", {
      method: "POST", body: JSON.stringify({ matchers, comment: "maintenance" }),
    }))
    expect(created.status).toBe(403)
    const expired = await DELETE(new Request("http://localhost/api/alerts/silence?id=silence-1", { method: "DELETE" }))
    expect(expired.status).toBe(403)
    expect(deleteSilence).not.toHaveBeenCalled()
  })
})

describe("silence expire edge cases", () => {
  const scopedSession = { user: { role: "developer", email: "dev@example.com" }, groups: ["developer"], teams: ["team-a"] }
  const teamAScope = {
    all: false, namespaces: new Set(["team-a"]), argocdProjects: [], hasMapping: true,
    fingerprint: "team-a", resolved: { all: false, names: new Set(["team-a"]), byLabel: new Set(), byPattern: new Set() }, clusterId: "default",
  }
  const owned = (matchers: unknown[]) => ({
    id: "silence-1", matchers, createdBy: "dev@example.com", comment: "maintenance",
    startsAt: "2026-12-03T00:00:00Z", endsAt: "2026-12-03T01:00:00Z",
  })

  it("denies a legacy owned catch-all regex silence on expire with the scope denial (403), not the create-time 400", async () => {
    vi.mocked(requireRole).mockResolvedValue({ session: scopedSession } as never)
    vi.mocked(getEffectiveScope).mockResolvedValue(teamAScope as never)
    vi.mocked(getSilenceOrThrow).mockResolvedValue(owned([{ name: "alertname", value: ".*", isRegex: true }]) as never)
    const res = await DELETE(new Request("http://localhost/api/alerts/silence?id=silence-1", { method: "DELETE" }))
    expect(res.status).toBe(403)
    expect(deleteSilence).not.toHaveBeenCalled()
  })

  it("still rejects a catch-all regex on create with 400", async () => {
    vi.mocked(requireRole).mockResolvedValue({ session: scopedSession } as never)
    vi.mocked(getEffectiveScope).mockResolvedValue(teamAScope as never)
    const res = await POST(new Request("http://localhost/api/alerts/silence", {
      method: "POST", body: JSON.stringify({ matchers: [{ name: "alertname", value: ".*", isRegex: true }], comment: "x" }),
    }))
    expect(res.status).toBe(400)
  })

  it("fails closed with 503 (not the malformed-silence 502) when the scope lookup throws on expire", async () => {
    vi.mocked(requireRole).mockResolvedValue({ session: scopedSession } as never)
    vi.mocked(getSilenceOrThrow).mockResolvedValue(owned([{ name: "namespace", value: "team-a", isRegex: false }]) as never)
    vi.mocked(getEffectiveScope).mockRejectedValue(new Error("config unavailable"))
    const res = await DELETE(new Request("http://localhost/api/alerts/silence?id=silence-1", { method: "DELETE" }))
    expect(res.status).toBe(503)
    expect(JSON.stringify(await res.json())).toContain("scope unavailable")
    expect(deleteSilence).not.toHaveBeenCalled()
  })

  it("fails closed with 503 when the scope lookup throws on create", async () => {
    vi.mocked(requireRole).mockResolvedValue({ session: scopedSession } as never)
    vi.mocked(getEffectiveScope).mockRejectedValue(new Error("config unavailable"))
    const res = await POST(new Request("http://localhost/api/alerts/silence", {
      method: "POST", body: JSON.stringify({ matchers: [{ name: "namespace", value: "team-a", isRegex: false }], comment: "x" }),
    }))
    expect(res.status).toBe(503)
    expect(JSON.stringify(await res.json())).toContain("scope unavailable")
    expect(createSilence).not.toHaveBeenCalled()
  })

  it("records the real operator of each matcher in the audit summary", async () => {
    const res = await POST(new Request("http://localhost/api/alerts/silence", {
      method: "POST",
      body: JSON.stringify({
        matchers: [
          { name: "a", value: "1" },
          { name: "b", value: "2", isEqual: false },
          { name: "c", value: "3.*", isRegex: true },
          { name: "d", value: "4.*", isRegex: true, isEqual: false },
        ],
        comment: "x",
      }),
    }))
    expect(res.status).toBe(200)
    const arg = vi.mocked(beginOperation).mock.calls[0][0]
    expect(arg.description).toBe("Matchers: a=1, b!=2, c=~3.*, d!~4.*")
    expect(arg.resource.name).toBe("a=1, b!=2, c=~3.*, d!~4.*")
  })

  it("rejects a non-boolean isEqual on create", async () => {
    vi.mocked(requireRole).mockResolvedValue({ session: scopedSession } as never)
    const res = await POST(new Request("http://localhost/api/alerts/silence", {
      method: "POST", body: JSON.stringify({ matchers: [{ name: "namespace", value: "team-a", isEqual: "no" }], comment: "x" }),
    }))
    expect(res.status).toBe(400)
    expect(createSilence).not.toHaveBeenCalled()
  })
})

describe("alert silence cache invalidation", () => {
  it("invalidates active alerts after creation", async () => {
    const req = new Request("http://localhost/api/alerts/silence", { method: "POST", body: JSON.stringify({ alertname: "HighCPU", comment: "maintenance" }) })
    expect((await POST(req)).status).toBe(200)
    expect(invalidateFor).toHaveBeenCalledWith("alert.silence.changed", { silenceId: "silence-1" })
  })

  it("does not invalidate after failed create or delete", async () => {
    vi.mocked(createSilence).mockRejectedValue(new AlertmanagerSilenceOutcomeUnknownError())
    let req = new Request("http://localhost/api/alerts/silence", { method: "POST", body: JSON.stringify({ alertname: "HighCPU", comment: "maintenance" }) })
    expect((await POST(req)).status).toBe(502)
    expect(invalidateFor).not.toHaveBeenCalled()

    vi.mocked(deleteSilence).mockRejectedValue(new AlertmanagerSilenceOutcomeUnknownError())
    req = new Request("http://localhost/api/alerts/silence?id=silence-1", { method: "DELETE" })
    expect((await DELETE(req)).status).toBe(502)
    expect(invalidateFor).not.toHaveBeenCalled()
  })
})

// Catch-all branch: errors that are not typed Alertmanager errors (lib always wraps, so only a
// mock reaches this). Neither the body nor the failOperation event may echo err.message / a thrown value.
describe("untyped errors never leak into the response or the failure event", () => {
  const FIXED = "Alertmanager silence outcome unknown; change may have been applied, verify before retrying"
  const thrown: Array<[string, unknown]> = [
    ["Error", new Error("boom alertmanager.internal.example tok-SECRET-123")],
    ["non-Error", "boom alertmanager.internal.example tok-SECRET-123"],
  ]

  it.each(thrown)("POST create: %s", async (_label, err) => {
    vi.mocked(createSilence).mockRejectedValue(err)
    const res = await POST(new Request("http://localhost/api/alerts/silence", { method: "POST", body: JSON.stringify({ alertname: "HighCPU", comment: "maintenance" }) }))
    const text = await res.text()
    expect(res.status).toBe(502)
    expect(JSON.parse(text)).toEqual({ success: false, outcome: "unknown", error: FIXED })
    expect(vi.mocked(failOperation).mock.calls[0]?.[2]).toBe(FIXED)
    for (const out of [text, JSON.stringify(vi.mocked(failOperation).mock.calls)]) {
      expect(out).not.toContain("alertmanager.internal.example")
      expect(out).not.toContain("tok-SECRET-123")
    }
  })

  it.each(thrown)("DELETE: %s", async (_label, err) => {
    vi.mocked(deleteSilence).mockRejectedValue(err)
    const res = await DELETE(new Request("http://localhost/api/alerts/silence?id=silence-1", { method: "DELETE" }))
    const text = await res.text()
    expect(res.status).toBe(502)
    expect(JSON.parse(text)).toEqual({ success: false, outcome: "unknown", error: FIXED })
    expect(vi.mocked(failOperation).mock.calls[0]?.[2]).toBe(FIXED)
    for (const out of [text, JSON.stringify(vi.mocked(failOperation).mock.calls)]) {
      expect(out).not.toContain("alertmanager.internal.example")
      expect(out).not.toContain("tok-SECRET-123")
    }
  })
})
