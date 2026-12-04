import { NextResponse } from "next/server"
import { requireRole, getActorId } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { resolveCorrelationId } from "@/lib/operation-context"
import { listSecrets, SecretMetadataError } from "@/lib/openbao"

export const dynamic = "force-dynamic"

export async function GET(req: Request) {
  const gate = await requireRole("cluster-admin")
  if ("error" in gate) return roleGateErrorResponse(gate)
  const { session } = gate

  // portal#11/portal#19: read access to the secret inventory is auditable —
  // actor + inbound correlation id, logged structurally. This intentionally does
  // NOT go through operation-context's beginOperation/dashboard event lifecycle:
  // that pipeline is for mutations and would surface every governance-view load
  // as an "operation" to other viewers, which is a bigger, separate call.
  // The correlation id is caller-supplied: the shared allowlist rule (a malformed id is
  // replaced by a generated one, never stripped into a different id) keeps a crafted
  // header from injecting fake log lines; emit one JSON object, not a free-form string.
  const correlationId = resolveCorrelationId(req)
  console.info(
    JSON.stringify({ audit: "secrets.list", actor: getActorId(session), correlationId })
  )

  try {
    const entries = await listSecrets()
    return NextResponse.json(entries)
  } catch (err) {
    console.warn("[openbao]", (err as Error).message)
    // Fail explicitly degraded rather than silently returning [] — an empty list
    // here would read as "no secrets exist" instead of "metadata read failed".
    const message = err instanceof SecretMetadataError ? err.message : "Failed to list secrets"
    return NextResponse.json({ error: message, degraded: true }, { status: 502 })
  }
}
