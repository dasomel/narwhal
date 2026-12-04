import { NextRequest, NextResponse } from "next/server"
import { getKyvernoPolicies } from "@/lib/k8s-client"
import { requireRole } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { clusterContextErrorResponse, clusterTail, parseClusterId, readerUnavailableResponse } from "@/lib/cluster-request"

export const dynamic = "force-dynamic"

export async function GET(req?: NextRequest) {
  const gate = await requireRole("cluster-admin")
  if ("error" in gate) return roleGateErrorResponse(gate)

  // 360-S4: ?cluster_id= selects the cluster (absent = default, unchanged); cluster-admin only.
  const parsed = parseClusterId(req?.nextUrl.searchParams ?? new URLSearchParams())
  if ("error" in parsed) return parsed.error
  const { clusterId } = parsed

  try {
    return NextResponse.json(await getKyvernoPolicies(...clusterTail(clusterId)))
  } catch (err) {
    const mapped = clusterContextErrorResponse(err, clusterId)
    if (mapped) return mapped
    const unavailable = readerUnavailableResponse(err, clusterId)
    if (unavailable) return unavailable
    console.error("GET /api/settings/policies error:", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
