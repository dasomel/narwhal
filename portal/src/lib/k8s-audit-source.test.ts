import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("server-only", () => ({}))
vi.mock("./config", () => ({ getDependencyUrl: (_n: string, fallback: string) => fallback }))
vi.mock("./http-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./http-client")>()
  return { ...actual, fetchWithPolicy: vi.fn(), readJsonWithPolicy: vi.fn() }
})

const { fetchWithPolicy, readJsonWithPolicy, HttpClientError } = await import("./http-client")
const { getK8sAuditEvidence, AUDIT_LOKI_SELECTOR } = await import("./k8s-audit-source")

const CANARY = "CANARY-SECRET-d41d8cd9"

const event = (id: string, extra: Record<string, unknown> = {}) => ({
  apiVersion: "audit.k8s.io/v1",
  kind: "Event",
  auditID: id,
  stage: "ResponseComplete",
  level: "Metadata",
  verb: "get",
  user: { username: "alice@example.com", groups: ["devs"] },
  sourceIPs: ["10.0.0.5"],
  objectRef: { resource: "secrets", namespace: "dev", name: "db" },
  ...extra,
})

const lokiBody = (lines: string[]) => ({
  status: "success",
  data: { result: [{ stream: { job: "kube-apiserver-audit" }, values: lines.map((l, i) => [String(BigInt("1793119706183083438") - BigInt(i)), l]) }] },
})

function mockLoki(body: unknown, ok = true, status = 200) {
  vi.mocked(fetchWithPolicy).mockResolvedValue({ ok, status } as Response)
  vi.mocked(readJsonWithPolicy).mockResolvedValue(body)
}

beforeEach(() => {
  vi.clearAllMocks()
})

describe("getK8sAuditEvidence", () => {
  it("returns parsed records with state ok and queries only the audit selector", async () => {
    mockLoki(lokiBody([JSON.stringify(event("a1")), JSON.stringify(event("a2"))]))
    const r = await getK8sAuditEvidence(60, 100)
    expect(r.state).toBe("ok")
    expect(r.records.map((x) => x.auditID)).toEqual(["a1", "a2"])
    expect(r).toMatchObject({ rejectedCount: 0, truncated: false })
    const url = new URL(String(vi.mocked(fetchWithPolicy).mock.calls[0][0]))
    expect(url.searchParams.get("query")).toBe(AUDIT_LOKI_SELECTOR)
    expect(url.searchParams.get("limit")).toBe("100")
  })

  it("asks Loki for the audit tenant on every request (narwhal#1152)", async () => {
    mockLoki(lokiBody([]))
    await getK8sAuditEvidence(4, 100)
    const calls = vi.mocked(fetchWithPolicy).mock.calls
    expect(calls).toHaveLength(2)
    for (const [, init] of calls) expect(init).toEqual({ headers: { "X-Scope-OrgID": "audit" } })
  })

  it("reports empty only for a window shorter than 5 minutes when the last 5 minutes have a line", async () => {
    mockLoki(lokiBody([]))
    vi.mocked(readJsonWithPolicy).mockResolvedValueOnce(lokiBody([])).mockResolvedValueOnce(lokiBody([JSON.stringify(event("older"))]))
    expect(await getK8sAuditEvidence(4, 100)).toEqual({ records: [], rejectedCount: 0, truncated: false, state: "empty" })
  })

  it("does not call a short window empty when nothing is written to the audit tenant (narwhal#1152)", async () => {
    mockLoki(lokiBody([]))
    expect(await getK8sAuditEvidence(4, 100)).toMatchObject({ state: "unavailable", reason: "no_audit_lines", records: [] })
  })

  it("does not call a short window empty when the longer one cannot be read", async () => {
    mockLoki(lokiBody([]))
    vi.mocked(fetchWithPolicy).mockResolvedValueOnce({ ok: true, status: 200 } as Response).mockResolvedValueOnce({ ok: false, status: 503 } as Response)
    expect(await getK8sAuditEvidence(4, 100)).toMatchObject({ state: "unavailable", reason: "http_503", records: [] })
  })

  it.each([5, 60])("treats zero audit lines over a %d minute window as an ingest gap, not empty", async (minutes) => {
    mockLoki(lokiBody([]))
    expect(await getK8sAuditEvidence(minutes, 100)).toMatchObject({ state: "unavailable", reason: "no_audit_lines", records: [] })
    mockLoki({ status: "success", data: { result: [] } })
    expect(await getK8sAuditEvidence(minutes, 100)).toMatchObject({ state: "unavailable", reason: "no_audit_lines", records: [] })
  })

  it.each([
    ["HTTP 401 (Loki has tenants, the request named none)", () => vi.mocked(fetchWithPolicy).mockResolvedValue({ ok: false, status: 401 } as Response), "http_401"],
    ["HTTP 503", () => vi.mocked(fetchWithPolicy).mockResolvedValue({ ok: false, status: 503 } as Response), "http_503"],
    ["timeout", () => vi.mocked(fetchWithPolicy).mockRejectedValue(new HttpClientError("timeout", "http://loki:3100/x")), "timeout"],
    ["network", () => vi.mocked(fetchWithPolicy).mockRejectedValue(new HttpClientError("network", "http://loki:3100/x")), "network"],
    ["oversized body", () => { vi.mocked(fetchWithPolicy).mockResolvedValue({ ok: true, status: 200 } as Response); vi.mocked(readJsonWithPolicy).mockRejectedValue(new HttpClientError("response-too-large", "http://loki:3100/x")) }, "response_too_large"],
    ["non-success body", () => mockLoki({ status: "error" }), "bad_response"],
    ["lines without a parseable timestamp", () => mockLoki({ status: "success", data: { result: [{ stream: {}, values: [["not-a-ts", JSON.stringify(event("a1"))], [123, "x"]] }] } }), "bad_response"],
    ["unparseable body", () => { vi.mocked(fetchWithPolicy).mockResolvedValue({ ok: true, status: 200 } as Response); vi.mocked(readJsonWithPolicy).mockRejectedValue(new SyntaxError("x")) }, "error"],
  ])("returns unavailable (never an empty list) on %s", async (_n, arrange, reason) => {
    arrange()
    const r = await getK8sAuditEvidence(60, 100)
    expect(r).toMatchObject({ state: "unavailable", reason, records: [] })
  })

  it("marks the window truncated when Loki returned exactly the line limit", async () => {
    mockLoki(lokiBody([JSON.stringify(event("a1")), JSON.stringify(event("a2"))]))
    const r = await getK8sAuditEvidence(60, 2)
    expect(r).toMatchObject({ state: "partial", truncated: true, reason: "truncated" })
    expect(r.records).toHaveLength(2)
  })

  it("counts rejected lines and never hides them behind state ok", async () => {
    mockLoki(lokiBody([JSON.stringify(event("a1")), "not json", JSON.stringify({ ...event("a3"), stage: undefined })]))
    const r = await getK8sAuditEvidence(60, 100)
    expect(r).toMatchObject({ state: "partial", rejectedCount: 2, reason: "rejected_lines", truncated: false })
    expect(r.records.map((x) => x.auditID)).toEqual(["a1"])
  })

  it("rejects an oversized single line instead of parsing it", async () => {
    const huge = JSON.stringify(event("big", { userAgent: "x".repeat(1024 * 1024 + 10) }))
    mockLoki(lokiBody([huge, JSON.stringify(event("a2"))]))
    const r = await getK8sAuditEvidence(60, 100)
    expect(r.records.map((x) => x.auditID)).toEqual(["a2"])
    expect(r.rejectedCount).toBe(1)
  })

  it("keeps an event with a long requestURI in records, marked, with state ok (#1150)", async () => {
    mockLoki(lokiBody([JSON.stringify(event("long", { requestURI: `/exec?command=${"a".repeat(10_000)}` }))]))
    const r = await getK8sAuditEvidence(60, 100)
    expect(r).toMatchObject({ state: "ok", rejectedCount: 0 })
    expect(r.records.map((x) => x.auditID)).toEqual(["long"])
    expect(r.records[0].truncatedFields).toEqual(["requestURI"])
    expect(r.records[0].requestURI).toHaveLength(2048)
  })

  it("keeps no requestObject/responseObject content", async () => {
    const line = JSON.stringify(
      event("s1", {
        requestObject: { kind: "Secret", data: { password: CANARY } },
        responseObject: { kind: "Secret", stringData: { token: CANARY } },
      }),
    )
    mockLoki(lokiBody([line]))
    const r = await getK8sAuditEvidence(60, 100)
    expect(r.records).toHaveLength(1)
    expect(JSON.stringify(r)).not.toContain(CANARY)
  })

  it("refuses out-of-range windows before calling Loki", async () => {
    await expect(getK8sAuditEvidence(0, 10)).rejects.toThrow(RangeError)
    await expect(getK8sAuditEvidence(24 * 60 + 1, 10)).rejects.toThrow(RangeError)
    await expect(getK8sAuditEvidence(60, 1001)).rejects.toThrow(RangeError)
    expect(fetchWithPolicy).not.toHaveBeenCalled()
  })
})
