import { NextRequest, NextResponse } from "next/server"
import { requireAdmin } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { getCluster } from "@/lib/cluster-registry"
import { runClusterPreflight } from "@/lib/cluster-preflight"
import { isValidClusterId } from "@/types/cluster"

export const dynamic = "force-dynamic"

/**
 * GET /api/settings/clusters/[id]/preflight (360-S2) — cluster-admin only.
 * Probes the named cluster with its OWN credentials (see cluster-preflight.ts) and
 * returns a typed ClusterPreflightResult. A malformed id and an unregistered id are
 * both 400 with distinct messages; the body never contains token or CA material.
 */
export async function GET(_req: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const result = await requireAdmin()
  if ("error" in result) return roleGateErrorResponse(result)
  try {
    const { id } = await params
    if (!isValidClusterId(id)) {
      return NextResponse.json({ error: "ValidationError", message: "cluster id is not a valid cluster id", field: "id" }, { status: 400 })
    }
    const cluster = await getCluster(id)
    if (!cluster) {
      return NextResponse.json({ error: "ValidationError", message: `cluster '${id}' is not registered`, field: "id" }, { status: 400 })
    }
    return NextResponse.json(await runClusterPreflight(cluster))
  } catch (err) {
    console.error("GET /api/settings/clusters/[id]/preflight error:", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
