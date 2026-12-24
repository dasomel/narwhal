import { NextResponse } from "next/server"
import { requireRole } from "@/lib/auth"
import { readFailureReason } from "@/lib/k8s-client"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { getWorkloadVulnerabilitiesWithMeta, getImageVulnReport } from "@/lib/trivy"
import type { Severity } from "@/types/security"

export const dynamic = "force-dynamic"

const unreadable = (reason: string) =>
  NextResponse.json({ error: "Vulnerability reports could not be read", reason }, { status: 503 })

const VALID_SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low", "Unknown"]

export async function GET(req: Request) {
  const gate = await requireRole("cluster-admin")
  if ("error" in gate) return roleGateErrorResponse(gate)

  try {
    const { searchParams } = new URL(req.url)
    const image = searchParams.get("image")
    const severityParam = searchParams.get("severity")
    const namespaceParam = searchParams.get("namespace")

    // Single image report
    if (image) {
      let report
      try {
        report = await getImageVulnReport(image)
      } catch (err) {
        console.warn("[api/security/vulnerabilities] image report could not be read:", (err as Error).message)
        return unreadable(readFailureReason(err))
      }
      if (!report) return NextResponse.json({ error: "Image not found" }, { status: 404 })
      return NextResponse.json(report)
    }

    // Workload list with optional filters
    // #505: the body stays a bare array (existing contract); partial state goes in headers.
    const list = await getWorkloadVulnerabilitiesWithMeta()
    // #1180: an empty array means "no vulnerable workloads"; a failed read must not look like that.
    if (list.failed) return unreadable("unreachable")
    let rows = list.rows

    if (namespaceParam) {
      rows = rows.filter((r) => r.namespace === namespaceParam)
    }

    if (severityParam) {
      if (!VALID_SEVERITIES.includes(severityParam as Severity)) {
        return NextResponse.json({ error: "Invalid severity value" }, { status: 400 })
      }
      const sev = severityParam as Severity
      rows = rows.filter((r) => r.summary[sev] > 0)
    }

    return NextResponse.json(
      rows,
      list.partial
        ? { headers: { "X-Partial-Data": "true", "X-Partial-Reason": list.partialReason ?? "unknown" } }
        : undefined,
    )
  } catch (err) {
    console.error("GET /api/security/vulnerabilities error:", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
