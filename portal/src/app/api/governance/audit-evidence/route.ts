import { NextRequest, NextResponse } from "next/server"
import { requireRole } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { AUDIT_SOURCE_LIMITS, getK8sAuditEvidence } from "@/lib/k8s-audit-source"

export const dynamic = "force-dynamic"

// D-357-AUDIT-INGEST: Kubernetes *audit* evidence (who did what), distinct from the operational
// Events routes next to it. No cache: an unavailable or partial answer must never be replayed as
// evidence, and the Loki read is already bounded (window, line limit, byte cap).
// `since` is strict `<n>m` or `<n>h` (max 24h, default 1h); `limit` is a plain integer 1-1000
// (default 200). Anything else is a 400, never clamped: a silently shrunk window is a wrong answer.
const DEFAULT_SINCE_MINUTES = 60
const DEFAULT_LIMIT = 200
const SINCE_RE = /^([1-9]\d{0,3})([mh])$/
const LIMIT_RE = /^[1-9]\d{0,3}$/

function parseSince(raw: string | null): number | null {
  if (raw === null) return DEFAULT_SINCE_MINUTES
  const m = SINCE_RE.exec(raw)
  if (!m) return null
  const minutes = Number(m[1]) * (m[2] === "h" ? 60 : 1)
  return minutes <= AUDIT_SOURCE_LIMITS.maxSinceMinutes ? minutes : null
}

function parseLimit(raw: string | null): number | null {
  if (raw === null) return DEFAULT_LIMIT
  if (!LIMIT_RE.test(raw)) return null
  const n = Number(raw)
  return n <= AUDIT_SOURCE_LIMITS.maxLimit ? n : null
}

export async function GET(request: NextRequest) {
  const gate = await requireRole("cluster-admin")
  if ("error" in gate) return roleGateErrorResponse(gate)

  const params = request.nextUrl.searchParams
  const sinceMinutes = parseSince(params.get("since"))
  if (sinceMinutes === null) {
    return NextResponse.json({ error: "invalid since", reason: "expected <n>m or <n>h, at most 24h" }, { status: 400 })
  }
  const limit = parseLimit(params.get("limit"))
  if (limit === null) {
    return NextResponse.json({ error: "invalid limit", reason: "expected an integer from 1 to 1000" }, { status: 400 })
  }

  const result = await getK8sAuditEvidence(sinceMinutes, limit)
  if (result.state === "unavailable") {
    return NextResponse.json(
      { error: "audit evidence unavailable", reason: result.reason ?? "unavailable" },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    )
  }

  return NextResponse.json(
    {
      evidenceKind: "k8s-audit",
      provenance: { source: "kube-apiserver-audit", schema: "audit.k8s.io/v1" },
      state: result.state,
      truncated: result.truncated,
      rejectedCount: result.rejectedCount,
      ...(result.reason ? { reason: result.reason } : {}),
      window: { sinceMinutes, limit },
      records: result.records,
    },
    { headers: { "Cache-Control": "no-store" } },
  )
}
