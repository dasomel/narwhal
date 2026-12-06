import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

vi.mock("server-only", () => ({}))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))
vi.mock("@/lib/config", () => ({ getDependencyUrl: (_n: string, fallback: string) => fallback }))
vi.mock("@/lib/http-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/http-client")>()
  return { ...actual, fetchWithPolicy: vi.fn(), readJsonWithPolicy: vi.fn() }
})

const { requireRole } = await import("@/lib/auth")
const { fetchWithPolicy, readJsonWithPolicy } = await import("@/lib/http-client")
const { GET } = await import("./route")

const CANARY = "CANARY-SECRET-9f86d081"
const adminSession = { session: { user: { role: "cluster-admin" } } }
const call = (qs = "") => GET(new NextRequest(`http://localhost/api/governance/audit-evidence${qs}`))

const line = JSON.stringify({
  apiVersion: "audit.k8s.io/v1",
  kind: "Event",
  auditID: "a1",
  stage: "ResponseComplete",
  verb: "create",
  user: { username: "alice@example.com", groups: ["devs"] },
  sourceIPs: ["10.0.0.5"],
  requestObject: { kind: "Secret", data: { password: CANARY } },
  responseObject: { kind: "Secret", data: { password: CANARY } },
})

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(requireRole).mockResolvedValue(adminSession as never)
  vi.mocked(fetchWithPolicy).mockResolvedValue({ ok: true, status: 200 } as Response)
  vi.mocked(readJsonWithPolicy).mockResolvedValue({
    status: "success",
    data: { result: [{ stream: {}, values: [["1793119706183083438", line]] }] },
  })
})

describe("GET /api/governance/audit-evidence", () => {
  it("returns k8s-audit records with provenance for cluster-admin and leaks no request/response body", async () => {
    const res = await call()
    expect(res.status).toBe(200)
    const text = await res.text()
    expect(text).not.toContain(CANARY)
    const body = JSON.parse(text)
    expect(body).toMatchObject({
      evidenceKind: "k8s-audit",
      provenance: { source: "kube-apiserver-audit", schema: "audit.k8s.io/v1" },
      state: "ok",
      rejectedCount: 0,
      window: { sinceMinutes: 60, limit: 200 },
    })
    expect(body.records).toHaveLength(1)
    expect(body.records[0].user.username).toBe("alice@example.com")
    expect(res.headers.get("Cache-Control")).toBe("no-store")
  })

  it("returns 403 for a non-admin and never queries Loki", async () => {
    vi.mocked(requireRole).mockResolvedValue({ error: "forbidden" } as never)
    const res = await call()
    expect(res.status).toBe(403)
    expect(fetchWithPolicy).not.toHaveBeenCalled()
  })

  it.each([
    "?since=abc", "?since=0m", "?since=25h", "?since=1441m", "?since=-5m", "?since=1d", "?since=60",
    "?limit=0", "?limit=1001", "?limit=1.5", "?limit=-1", "?limit=abc", "?limit=0x10", "?limit=",
  ])("rejects %s with 400 before querying Loki", async (qs) => {
    const res = await call(qs)
    expect(res.status).toBe(400)
    expect(await res.json()).toMatchObject({ error: expect.any(String), reason: expect.any(String) })
    expect(fetchWithPolicy).not.toHaveBeenCalled()
  })

  it("accepts the documented bounds", async () => {
    expect((await call("?since=24h&limit=1000")).status).toBe(200)
    expect((await call("?since=1m&limit=1")).status).toBe(200)
  })

  it("returns 503 {error, reason} uncached when Loki is unavailable", async () => {
    vi.mocked(fetchWithPolicy).mockResolvedValue({ ok: false, status: 503 } as Response)
    const res = await call()
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "audit evidence unavailable", reason: "http_503" })
    expect(res.headers.get("Cache-Control")).toBe("no-store")
  })
})
