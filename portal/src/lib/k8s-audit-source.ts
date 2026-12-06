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
// Cost: a response over AUDIT_SOURCE_LIMITS.maxResponseBytes is `unavailable` (response_too_large), never
// a silent cut; a window with more lines than `limit` is `partial` (truncated). Zero lines over a window of
// AUDIT_EMPTY_MAX_MINUTES or more is `unavailable` (no_audit_lines), not `empty`: with this audit policy
// non-lease writes (endpointslices, events) land constantly, so a silent window means the ingest is broken
// (alloy-logs pod recreated, file rotated, pipeline dropped). `empty` is kept for shorter windows only.
// Escape hatch: raise the caps here; a bigger window needs a paged route, not a bigger cap.
export const AUDIT_LOKI_SELECTOR = '{job="kube-apiserver-audit"}'
export const AUDIT_EMPTY_MAX_MINUTES = 5
export const AUDIT_SOURCE_LIMITS = {
  maxSinceMinutes: 24 * 60,
  maxLimit: 1000,
  maxResponseBytes: 4 * 1024 * 1024,
  timeoutMs: 5000,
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

export async function getK8sAuditEvidence(sinceMinutes: number, limit: number): Promise<K8sAuditSourceResult> {
  // Callers validate; this is the second boundary because the values build the Loki request.
  if (!Number.isInteger(sinceMinutes) || sinceMinutes < 1 || sinceMinutes > AUDIT_SOURCE_LIMITS.maxSinceMinutes) {
    throw new RangeError("sinceMinutes out of range")
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > AUDIT_SOURCE_LIMITS.maxLimit) {
    throw new RangeError("limit out of range")
  }

  const nowMs = Date.now()
  const params = new URLSearchParams({
    query: AUDIT_LOKI_SELECTOR,
    start: `${nowMs - sinceMinutes * 60_000}000000`,
    end: `${nowMs}000000`,
    limit: String(limit),
    direction: "BACKWARD",
  })

  let body: LokiQueryResponse
  try {
    const base = getDependencyUrl("LOKI_URL", "http://loki.monitoring.svc.cluster.local:3100")
    const res = await fetchWithPolicy(
      `${base}/loki/api/v1/query_range?${params.toString()}`,
      {},
      { timeoutMs: AUDIT_SOURCE_LIMITS.timeoutMs, maxResponseBytes: AUDIT_SOURCE_LIMITS.maxResponseBytes },
    )
    if (!res.ok) return unavailable(`http_${res.status}`)
    body = await readJsonWithPolicy<LokiQueryResponse>(res)
  } catch (err) {
    if (err instanceof HttpClientError) return unavailable(err.kind === "response-too-large" ? "response_too_large" : err.kind)
    return unavailable("error")
  }
  if (body?.status !== "success") return unavailable("bad_response")

  // Loki returns each stream newest-first; merge them so the line order is one timeline.
  const entries: { ts: bigint; line: string }[] = []
  let returnedLines = 0
  for (const stream of body.data?.result ?? []) {
    for (const [ts, line] of stream.values ?? []) {
      returnedLines++
      if (typeof ts !== "string" || typeof line !== "string" || !/^\d{1,19}$/.test(ts)) continue
      entries.push({ ts: BigInt(ts), line })
    }
  }
  entries.sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0))

  // Per-line length is enforced by the parser ("line too long" counts as rejected). A raw embedded
  // newline would split one Loki entry into several parser lines, which can only add rejections.
  const parsed = parseK8sAuditLog(entries.map((e) => e.line).join("\n"))
  const truncated = entries.length >= limit
  const rejectedCount = parsed.rejected.length

  // Lines came back but none had a parseable timestamp: the response is malformed, not an ingest gap.
  if (entries.length === 0 && returnedLines > 0) return unavailable("bad_response")
  if (entries.length === 0) {
    if (sinceMinutes >= AUDIT_EMPTY_MAX_MINUTES) return unavailable("no_audit_lines")
    return { records: [], rejectedCount: 0, truncated: false, state: "empty" }
  }
  const partial = truncated || rejectedCount > 0
  return {
    records: parsed.records,
    rejectedCount,
    truncated,
    state: partial ? "partial" : "ok",
    ...(partial ? { reason: truncated ? "truncated" : "rejected_lines" } : {}),
  }
}
