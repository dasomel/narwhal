import { NextResponse } from "next/server"
import { requireAdmin } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { getNamespaces } from "@/lib/k8s-client"
import { findOrphanedNamespacePatterns } from "@/lib/role-filter"

export const dynamic = "force-dynamic"

export interface RoleMappingPreflightResponse {
  checkedAt: string
  orphanedNamespacePatterns: { group: string; pattern: string }[]
}

// portal#45: admin-only diagnostic for config/role-filter.json drift — see
// findOrphanedNamespacePatterns for what "orphaned" means and its current scope
// (namespace patterns only, not argocdProjects).
export async function GET() {
  const gate = await requireAdmin()
  if ("error" in gate) return roleGateErrorResponse(gate)

  try {
    const namespaces = await getNamespaces()
    if (namespaces.length === 0) return NextResponse.json({ error: "Namespaces could not be read", reason: "unreachable" }, { status: 503 })
    const orphanedNamespacePatterns = findOrphanedNamespacePatterns(namespaces)
    const response: RoleMappingPreflightResponse = {
      checkedAt: new Date().toISOString(),
      orphanedNamespacePatterns,
    }
    return NextResponse.json(response)
  } catch (err) {
    console.error("[api/settings/role-mappings/preflight]", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
