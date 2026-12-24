import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("server-only", () => ({}))
vi.mock("./config", () => ({ getDependencyUrl: (_n: string, fallback: string) => fallback }))
vi.mock("./http-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./http-client")>()
  return { ...actual, fetchWithPolicy: vi.fn(), readJsonWithPolicy: vi.fn() }
})

const { fetchWithPolicy, readJsonWithPolicy, HttpClientError } = await import("./http-client")
const { getK8sAuditEvidence, AUDIT_SOURCE_LIMITS } = await import("./k8s-audit-source")

// A fake Loki query_range: start inclusive, end exclusive, newest first under `limit`, and the
// client's response byte cap. `line_format` replaces the line with "x" (timestamp probe).
type Entry = { ts: bigint; line: string }
const NEWEST = BigInt("1793119706183083438")
const requests: URL[] = []
const bodies = new WeakMap<Response, string>()

function fakeLoki(entries: Entry[], messageLimit = Infinity) {
  const newestFirst = [...entries].sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0))
  vi.mocked(fetchWithPolicy).mockImplementation(async (url) => {
    const u = new URL(String(url))
    requests.push(u)
    const start = BigInt(u.searchParams.get("start")!)
    const end = BigInt(u.searchParams.get("end")!)
    const probe = u.searchParams.get("query")!.includes("line_format")
    const values = newestFirst
      // the fixtures are older than the real clock, so only `start` below them matters
      .filter((e) => e.ts >= start && e.ts < end)
      .slice(0, Number(u.searchParams.get("limit")))
      .map((e) => [String(e.ts), probe ? "x" : e.line])
    if (values.reduce((sum, v) => sum + v[1].length, 0) > messageLimit) return { ok: false, status: 413 } as Response
    const res = { ok: true, status: 200 } as Response
    bodies.set(res, JSON.stringify({ status: "success", data: { result: [{ stream: { job: "kube-apiserver-audit" }, values }] } }))
    return res
  })
  vi.mocked(readJsonWithPolicy).mockImplementation(async (res) => {
    const text = bodies.get(res)!
    if (Buffer.byteLength(text) > AUDIT_SOURCE_LIMITS.maxResponseBytes) throw new HttpClientError("response-too-large", "http://loki:3100/x")
    return JSON.parse(text)
  })
}

const line = (id: string, pad = 0) =>
  JSON.stringify({
    apiVersion: "audit.k8s.io/v1",
    kind: "Event",
    auditID: id,
    stage: "ResponseComplete",
    verb: "get",
    user: { username: "alice", groups: ["devs"] },
    ...(pad ? { extra: "x".repeat(pad) } : {}),
  })

/** `count` entries, newest first, one nanosecond apart, `offset` ns older than NEWEST. */
const entries = (prefix: string, count: number, pad = 0, offset = 0): Entry[] =>
  Array.from({ length: count }, (_, i) => ({ ts: NEWEST - BigInt(offset + i), line: line(`${prefix}${i}`, pad) }))

const ids = (r: { records: { auditID: string }[] }) => r.records.map((x) => x.auditID)

beforeEach(() => {
  vi.clearAllMocks()
  vi.spyOn(Date, "now").mockReturnValue(Number(NEWEST / BigInt(1_000_000)) + 1000)
  requests.length = 0
})

describe("getK8sAuditEvidence with answers over the response limit (#1156)", () => {
  it("returns every event of a window with a few very large ones", async () => {
    fakeLoki([...entries("big", 17, 250_000), ...entries("small", 100, 0, 17)])
    const r = await getK8sAuditEvidence(60, 200)
    expect(r).toMatchObject({ state: "ok", truncated: false, rejectedCount: 0 })
    expect(ids(r)).toEqual([...entries("big", 17), ...entries("small", 100)].map((e) => JSON.parse(e.line).auditID))
  })

  it("asks Loki once, as before, when the answer fits", async () => {
    fakeLoki(entries("a", 50))
    expect(await getK8sAuditEvidence(60, 200)).toMatchObject({ state: "ok" })
    expect(requests).toHaveLength(1)
    expect(requests[0].searchParams.get("limit")).toBe("200")
  })

  it("treats HTTP 413, over Loki's own message limit, like an answer that is too large", async () => {
    fakeLoki([...entries("big", 20, 130_000), ...entries("old", 10, 0, 20)], 1_100_000)
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "ok" })
    expect(r.records).toHaveLength(30)
  })

  it("treats a 413 on a later piece the same way", async () => {
    fakeLoki([...entries("small", 200), ...entries("big", 20, 130_000, 200)], 1_100_000)
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "ok" })
    expect(r.records).toHaveLength(220)
  })

  it("never asks for more than 200 lines at once and reads a larger limit in the same way", async () => {
    fakeLoki(entries("a", 700))
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "ok", truncated: false })
    expect(ids(r)).toEqual(Array.from({ length: 700 }, (_, i) => `a${i}`))
    // limit = new lines wanted + the one border line asked for again
    expect(requests.map((u) => u.searchParams.get("limit"))).toEqual(["200", "201", "201", "201"])
  })

  it("keeps a failed first answer visible as unavailable, with the client's retries", async () => {
    fakeLoki(entries("a", 5))
    vi.mocked(fetchWithPolicy).mockRejectedValue(new HttpClientError("timeout", "http://loki:3100/x"))
    expect(await getK8sAuditEvidence(60, 1000)).toMatchObject({ state: "unavailable", reason: "timeout", records: [] })
    expect(fetchWithPolicy).toHaveBeenCalledTimes(1)
    expect(vi.mocked(fetchWithPolicy).mock.calls[0][2]).toEqual({ timeoutMs: 5000, maxResponseBytes: AUDIT_SOURCE_LIMITS.maxResponseBytes })
  })

  it("loses and repeats nothing when many events share a timestamp across piece borders", async () => {
    const same = Array.from({ length: 30 }, (_, i) => ({ ts: NEWEST - BigInt(20), line: line(`same${i}`, 1000) }))
    const all = [...entries("big", 20, 250_000), ...same, ...entries("old", 40, 0, 40)]
    fakeLoki(all)
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "ok", rejectedCount: 0 })
    expect(ids(r).sort()).toEqual(all.map((e) => JSON.parse(e.line).auditID).sort())
  })

  it("keeps identical lines at one timestamp as often as Loki holds them", async () => {
    const twin = { ts: NEWEST - BigInt(30), line: line("twin") }
    fakeLoki([...entries("big", 20, 250_000), twin, twin, twin, ...entries("old", 10, 0, 40)])
    const r = await getK8sAuditEvidence(60, 1000)
    expect(ids(r).filter((id) => id === "twin")).toHaveLength(3)
    expect(r.records).toHaveLength(33)
  })

  it("stops at the line limit and says truncated", async () => {
    fakeLoki(entries("big", 40, 250_000))
    const r = await getK8sAuditEvidence(60, 25)
    expect(r).toMatchObject({ state: "partial", truncated: true, reason: "truncated" })
    expect(ids(r)).toEqual(Array.from({ length: 25 }, (_, i) => `big${i}`))
  })

  it("skips a single line over the response limit and keeps its neighbours", async () => {
    fakeLoki([...entries("new", 3), ...entries("huge", 1, 5_000_000, 3), ...entries("old", 3, 0, 4)])
    const r = await getK8sAuditEvidence(60, 100)
    expect(r).toMatchObject({ state: "partial", reason: "oversized_entries", truncated: false })
    expect(ids(r)).toEqual(["new0", "new1", "new2", "old0", "old1", "old2"])
  })

  it("moves past a timestamp whose events together do not fit, and says so", async () => {
    const same = Array.from({ length: 40 }, (_, i) => ({ ts: NEWEST - BigInt(1), line: line(`same${i}`, 250_000) }))
    fakeLoki([...entries("new", 1), ...same, ...entries("old", 3, 0, 2)])
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "partial", reason: "oversized_entries" })
    expect(ids(r)).toEqual(expect.arrayContaining(["new0", "old0", "old1", "old2"]))
    expect(new Set(ids(r)).size).toBe(r.records.length)
  })

  it("answers partial, not 'no audit lines', when the only line cannot be read", async () => {
    fakeLoki(entries("huge", 1, 5_000_000))
    expect(await getK8sAuditEvidence(60, 100)).toMatchObject({ state: "partial", reason: "oversized_entries", records: [] })
  })

  it("stops at the total byte bound and returns the newest events as partial", async () => {
    fakeLoki(entries("big", 500, 250_000))
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "partial", reason: "response_too_large", truncated: false })
    expect(r.records.length).toBeGreaterThan(50)
    expect(ids(r)).toEqual(Array.from({ length: r.records.length }, (_, i) => `big${i}`))
    expect(r.records.length * 250_000).toBeLessThanOrEqual(AUDIT_SOURCE_LIMITS.maxTotalBytes + AUDIT_SOURCE_LIMITS.maxResponseBytes)
    expect(requests.length).toBeLessThanOrEqual(AUDIT_SOURCE_LIMITS.maxRequests)
  })

  it("stops at the request bound", async () => {
    // Pieces just over 1 MiB do not grow, so the requests run out before the bytes do.
    fakeLoki(entries("mid", 300, 132_000))
    const r = await getK8sAuditEvidence(60, 1000)
    expect(requests).toHaveLength(AUDIT_SOURCE_LIMITS.maxRequests)
    expect(r).toMatchObject({ state: "partial", reason: "response_too_large" })
    expect(ids(r)).toEqual(Array.from({ length: r.records.length }, (_, i) => `mid${i}`))
  })

  it("answers unavailable, not empty, when nothing was read before a bound", async () => {
    fakeLoki(entries("big", 40, 250_000))
    const answer = vi.mocked(fetchWithPolicy).getMockImplementation()!
    vi.mocked(fetchWithPolicy).mockImplementation(async (...args) => (requests.length >= 1 ? ({ ok: false, status: 502 } as Response) : answer(...args)))
    expect(await getK8sAuditEvidence(60, 1000)).toMatchObject({ state: "unavailable", reason: "http_502", records: [] })
  })

  it("stops at the time bound", async () => {
    let now = Number(NEWEST / BigInt(1_000_000)) + 1000
    vi.mocked(Date.now).mockImplementation(() => now)
    fakeLoki(entries("big", 100, 250_000))
    const answer = vi.mocked(fetchWithPolicy).getMockImplementation()!
    vi.mocked(fetchWithPolicy).mockImplementation((...args) => {
      now += 4000
      return answer(...args)
    })
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "partial", reason: "timeout" })
    expect(requests).toHaveLength(4)
    expect(vi.mocked(fetchWithPolicy).mock.calls[3][2]).toMatchObject({ timeoutMs: 3000, retry: false })
  })

  it("returns what was read when a later request fails", async () => {
    fakeLoki(entries("big", 100, 250_000))
    const answer = vi.mocked(fetchWithPolicy).getMockImplementation()!
    vi.mocked(fetchWithPolicy).mockImplementation(async (...args) => (requests.length >= 2 ? ({ ok: false, status: 500 } as Response) : answer(...args)))
    const r = await getK8sAuditEvidence(60, 1000)
    expect(r).toMatchObject({ state: "partial", reason: "http_500" })
    expect(r.records.length).toBeGreaterThan(0)
  })
})
