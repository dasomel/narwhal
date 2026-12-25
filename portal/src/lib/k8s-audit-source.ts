import "server-only"
import { getDependencyUrl } from "./config"
import type { DependencyState } from "./dependency-health"
import { fetchWithPolicy, HttpClientError, readJsonWithPolicy } from "./http-client"
import { parseK8sAuditLog, type K8sAuditRecord } from "./k8s-audit-event"

// D-357-AUDIT-INGEST: the apiserver audit log reaches the portal only through Loki
// ({job="kube-apiserver-audit"}, shipped by alloy-logs; gitops k8s-monitoring.yaml, pinned by R457).
// This is the caller side of the D-357-AUDIT-PARSER contract: it checks `rejected`, caps the whole
// response in bytes, and parses every line itself (the webhook EventList form never arrives here:
// the file backend writes one Event per line). Loki unavailable is a typed state, never an empty list.
// Cost: a window with more lines than `limit` is `partial` (truncated). Zero lines over a window of
// AUDIT_EMPTY_MAX_MINUTES or more is `unavailable` (no_audit_lines), not `empty`: with this audit policy
// non-lease writes (endpointslices, events) land constantly, so a silent window means the ingest is broken
// (alloy-logs pod recreated, file rotated, pipeline dropped). `empty` is kept for shorter windows only, and
// only when the last AUDIT_EMPTY_MAX_MINUTES have a line.
// Escape hatch: raise the caps here; a bigger window needs a paged route, not a bigger cap.
//
// D-1156-PIECES: the window is read newest-first in pieces of at most maxPieceLines, moving Loki's
// exclusive `end` down, so a window of up to that many lines (the default limit) is one request. A piece
// over maxResponseBytes, or over Loki's own message limit (HTTP 413), is asked for again in smaller
// pieces; lines at the border timestamp are asked for again and matched, so none is lost or repeated.
// A line (or one nanosecond's lines) too big for one answer is skipped: `partial` (oversized_entries).
// The first request keeps the client's retries; maxRequests, maxTotalBytes and maxTotalMs stop the
// later ones: `partial` with the newest events, or `unavailable` if none.
// Cost: a limit over maxPieceLines takes several requests, and a window of very large events loses its
// oldest part; a shorter window does not move `end`, so those events are only in Loki and on the node.
export const AUDIT_LOKI_SELECTOR = '{job="kube-apiserver-audit"}'
// D-1152-TENANTS (narwhal#1152): the audit log is its own Loki tenant, so that Grafana cannot read it. A Loki
// that still runs without tenants ignores the header, so this works before and after the switch.
export const AUDIT_LOKI_TENANT = "audit"
export const AUDIT_EMPTY_MAX_MINUTES = 5
export const AUDIT_SOURCE_LIMITS = {
  maxSinceMinutes: 24 * 60,
  maxLimit: 1000,
  maxResponseBytes: 4 * 1024 * 1024,
  timeoutMs: 5000,
  /** D-1156-PIECES: most lines asked for at once; bounds what Loki has to build for one answer. */
  maxPieceLines: 200,
  /** Piece size after an answer did not fit: 8 lines of Loki's 256 KB line limit fit one. */
  pieceLines: 8,
  maxRequests: 24,
  /** Line bytes read; checked between pieces. Transfer is bounded by maxRequests * maxResponseBytes. */
  maxTotalBytes: 32 * 1024 * 1024,
  maxTotalMs: 15_000,
} as const

export interface K8sAuditSourceResult {
  records: K8sAuditRecord[]
  rejectedCount: number
  truncated: boolean
  state: Extract<DependencyState, "ok" | "empty" | "partial" | "unavailable">
  /** Short coded reason, set only when state is "unavailable" or "partial". Never a URL or raw error. */
  reason?: string
}

interface LokiQueryResponse {
  status?: string
  data?: { result?: { stream?: Record<string, string>; values?: [string, string][] }[] }
}

function unavailable(reason: string): K8sAuditSourceResult {
  return { records: [], rejectedCount: 0, truncated: false, state: "unavailable", reason }
}

const NS_PER_MS = BigInt(1_000_000)
const ONE_NS = BigInt(1)

type Entry = { ts: bigint; line: string }
type Page = { ok: true; entries: Entry[]; returned: number } | { ok: false; reason: string }
/** `stopped` is set when a bound or a failed request ended the read before the window did. */
type Read = { entries: Entry[]; returned: number; skipped: boolean; stopped?: string }

/** One query_range call for [start, end), newest first. */
async function queryLoki(query: string, start: bigint, end: bigint, limit: number, options: { timeoutMs: number; retry?: false }): Promise<Page> {
  const params = new URLSearchParams({ query, start: `${start}`, end: `${end}`, limit: String(limit), direction: "BACKWARD" })
  let body: LokiQueryResponse
  try {
    const base = getDependencyUrl("LOKI_URL", "http://loki.monitoring.svc.cluster.local:3100")
    const res = await fetchWithPolicy(
      `${base}/loki/api/v1/query_range?${params.toString()}`,
      { headers: { "X-Scope-OrgID": AUDIT_LOKI_TENANT } },
      { ...options, maxResponseBytes: AUDIT_SOURCE_LIMITS.maxResponseBytes },
    )
    // 413: the answer is over Loki's own gRPC message limit, so it is too large as well.
    if (!res.ok) return { ok: false, reason: res.status === 413 ? "response_too_large" : `http_${res.status}` }
    body = await readJsonWithPolicy<LokiQueryResponse>(res)
  } catch (err) {
    if (err instanceof HttpClientError) return { ok: false, reason: err.kind === "response-too-large" ? "response_too_large" : err.kind }
    return { ok: false, reason: "error" }
  }
  if (body?.status !== "success") return { ok: false, reason: "bad_response" }

  // Loki returns each stream newest-first; merge them so the line order is one timeline.
  const entries: Entry[] = []
  let returned = 0
  for (const stream of body.data?.result ?? []) {
    for (const [ts, line] of stream.values ?? []) {
      returned++
      if (typeof ts !== "string" || typeof line !== "string" || !/^\d{1,19}$/.test(ts)) continue
      entries.push({ ts: BigInt(ts), line })
    }
  }
  entries.sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0))
  return { ok: true, entries, returned }
}

/** D-1156-PIECES. */
async function readWindow(start: bigint, windowEnd: bigint, limit: number, deadline: number): Promise<Read> {
  const { maxResponseBytes, maxRequests, maxTotalBytes, maxPieceLines, timeoutMs, pieceLines } = AUDIT_SOURCE_LIMITS
  const entries: Entry[] = []
  let end = windowEnd
  let seen: string[] = [] // lines already read at timestamp end - 1, asked for again by the next piece
  let size = maxPieceLines as number
  let requests = 0
  let bytes = 0
  let returned = 0
  let skipped = false
  const done = (stopped?: string): Read => ({ entries, returned, skipped, stopped })
  const query = async (q: string, n: number): Promise<Page> => {
    const left = deadline - Date.now()
    if (left <= 0) return { ok: false, reason: "timeout" }
    if (requests >= maxRequests || bytes >= maxTotalBytes) return { ok: false, reason: "budget" }
    const retry = requests++ === 0 ? {} : { retry: false as const }
    return queryLoki(q, start, end, n, { timeoutMs: Math.min(timeoutMs, left), ...retry })
  }
  const failed = (reason: string) => done(reason === "budget" ? "response_too_large" : reason)

  while (entries.length < limit && end > start) {
    const want = Math.min(size, limit - entries.length)
    const ask = want + seen.length
    const page = await query(AUDIT_LOKI_SELECTOR, ask)
    if (!page.ok) {
      if (page.reason !== "response_too_large") return failed(page.reason)
      if (want > 1) {
        size = want > pieceLines ? pieceLines : Math.floor(want / 2)
        continue
      }
      // Not even one more line fits. Leave that timestamp out and say so.
      skipped = true
      if (seen.length > 0) {
        end -= ONE_NS
        seen = []
        continue
      }
      // Its timestamp is read without its text.
      const probe = await query(`${AUDIT_LOKI_SELECTOR} | line_format "x"`, 1)
      if (!probe.ok) return failed(probe.reason)
      if (probe.entries.length === 0) return done("bad_response")
      end = probe.entries[0].ts
      continue
    }

    returned += page.returned
    const repeated = [...seen]
    let pageBytes = 0
    for (const entry of page.entries) {
      pageBytes += Buffer.byteLength(entry.line)
      const at = entry.ts === end - ONE_NS ? repeated.indexOf(entry.line) : -1
      if (at >= 0) repeated.splice(at, 1)
      else if (entries.length < limit) entries.push(entry)
    }
    bytes += pageBytes
    if (page.returned < ask || page.entries.length === 0) break

    const oldest = page.entries[page.entries.length - 1].ts
    seen = entries.filter((e) => e.ts === oldest).map((e) => e.line)
    end = oldest + ONE_NS
    if (pageBytes < maxResponseBytes / 4) size = Math.min(size * 2, maxPieceLines)
  }
  return done()
}

export async function getK8sAuditEvidence(sinceMinutes: number, limit: number): Promise<K8sAuditSourceResult> {
  // Callers validate; this is the second boundary because the values build the Loki request.
  if (!Number.isInteger(sinceMinutes) || sinceMinutes < 1 || sinceMinutes > AUDIT_SOURCE_LIMITS.maxSinceMinutes) {
    throw new RangeError("sinceMinutes out of range")
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > AUDIT_SOURCE_LIMITS.maxLimit) {
    throw new RangeError("limit out of range")
  }

  const nowMs = Date.now()
  const startNs = BigInt(nowMs - sinceMinutes * 60_000) * NS_PER_MS
  const endNs = BigInt(nowMs) * NS_PER_MS

  const deadline = nowMs + AUDIT_SOURCE_LIMITS.maxTotalMs
  const { entries, returned: returnedLines, skipped, stopped } = await readWindow(startNs, endNs, limit, deadline)
  entries.sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0))

  // Per-line length is enforced by the parser ("line too long" counts as rejected). A raw embedded
  // newline would split one Loki entry into several parser lines, which can only add rejections.
  const parsed = parseK8sAuditLog(entries.map((e) => e.line).join("\n"))
  const truncated = entries.length >= limit
  const rejectedCount = parsed.rejected.length

  // Nothing could be read at all: that is not an ingest gap and not an empty window.
  if (entries.length === 0 && stopped) return unavailable(stopped)
  // Lines came back but none had a parseable timestamp: the response is malformed, not an ingest gap.
  if (entries.length === 0 && returnedLines > 0) return unavailable("bad_response")
  if (entries.length === 0 && !skipped) {
    if (sinceMinutes >= AUDIT_EMPTY_MAX_MINUTES) return unavailable("no_audit_lines")
    // A short window can be quiet, but Loki also answers "no lines" for a tenant nothing was ever written to
    // (narwhal#1152), so it is empty only when the longer window has a line.
    const wider = await readWindow(endNs - BigInt(AUDIT_EMPTY_MAX_MINUTES * 60_000) * NS_PER_MS, endNs, 1, deadline)
    if (wider.entries.length === 0 && !wider.skipped) return unavailable(wider.stopped ?? "no_audit_lines")
    return { records: [], rejectedCount: 0, truncated: false, state: "empty" }
  }
  const reason = stopped ?? (skipped ? "oversized_entries" : truncated ? "truncated" : rejectedCount > 0 ? "rejected_lines" : undefined)
  return {
    records: parsed.records,
    rejectedCount,
    truncated,
    state: reason ? "partial" : "ok",
    ...(reason ? { reason } : {}),
  }
}
