import { NextResponse } from "next/server"
import { requireRole, getActorId } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { runHostJob } from "@/lib/k8s-job-runner"
import { getNodeDetail, readFailureReason } from "@/lib/k8s-client"
import { buildJobScript, parseVerification, type ApplyTarget } from "@/lib/tuning-commands"
import { getApprovalLedger, recordOutcome, type ApprovalOutcome } from "@/lib/approval-ledger"
import {
  APPROVAL_STORE_UNAVAILABLE_REASON,
  consumeTuningApproval,
  validateTuningItems,
  type TuningApprovalEnvelope,
} from "@/lib/tuning-approval"
import { assertK8sNodeName, ValidationError, toValidationErrorBody } from "@/lib/validation"
import { beginOperation, completeOperation, failOperation } from "@/lib/operation-context"
import { invalidateFor } from "@/lib/cache-invalidation"

export const dynamic = "force-dynamic"

interface ApplyBody {
  items: ApplyTarget[]
  approval: TuningApprovalEnvelope
  dryRun: false
}

interface DryRunBody {
  items: ApplyTarget[]
  dryRun: true
}

const CONTROL_PLANE_TAINT = "node-role.kubernetes.io/control-plane"
const MASTER_TAINT = "node-role.kubernetes.io/master"

function parseBody(body: unknown): ApplyBody | DryRunBody | { error: string } {
  if (!body || typeof body !== "object") return { error: "invalid body" }
  const raw = body as { items?: unknown; approval?: unknown; dryRun?: unknown }
  let items: ApplyTarget[]
  try {
    items = validateTuningItems(raw.items)
  } catch (error) {
    return { error: (error as Error).message }
  }

  // #55: preflight/dry-run — validates the payload against the same allowlist
  // used for a real apply (buildJobScript, via validateTuningItems above) and
  // returns the planned host script without ever calling runHostJob or
  // consuming a one-shot approval. No host mutation, no approval/evidence
  // trail is produced for a dry run.
  if (raw.dryRun === true) {
    return { items, dryRun: true }
  }

  if (!raw.approval || typeof raw.approval !== "object") return { error: "approval required" }
  const approval = raw.approval as Partial<TuningApprovalEnvelope>
  const fields: Array<keyof TuningApprovalEnvelope> = [
    "approvalId",
    "resolutionId",
    "invocationDigest",
    "canonicalizationVersion",
    "approvedAt",
    "expiresAt",
  ]
  for (const field of fields) {
    if (typeof approval[field] !== "string" || approval[field] === "") {
      return { error: `invalid approval: ${field}` }
    }
  }
  return { items, approval: approval as TuningApprovalEnvelope, dryRun: false }
}

export async function POST(
  req: Request,
  { params }: { params: Promise<{ name: string }> }
) {
  const gate = await requireRole("cluster-admin")
  if ("error" in gate) return roleGateErrorResponse(gate)
  const { session } = gate

  const { name: nodeName } = await params
  try {
    assertK8sNodeName(nodeName)
  } catch (err) {
    if (err instanceof ValidationError) {
      return NextResponse.json(toValidationErrorBody(err), { status: 400 })
    }
    throw err
  }

  let detail
  try {
    detail = await getNodeDetail(nodeName)
  } catch (err) {
    return NextResponse.json({ error: "Node could not be read", reason: readFailureReason(err) }, { status: 503 })
  }
  if (!detail) {
    return NextResponse.json({ error: "Node not found" }, { status: 404 })
  }
  const isControlPlane =
    (detail.taints ?? []).some((t) => t.key === CONTROL_PLANE_TAINT || t.key === MASTER_TAINT) ||
    detail.labels?.[CONTROL_PLANE_TAINT] !== undefined ||
    detail.labels?.[MASTER_TAINT] !== undefined
  if (isControlPlane) {
    return NextResponse.json(
      { error: "Forbidden", message: "Tuning Apply is not allowed on control-plane nodes" },
      { status: 403 },
    )
  }

  const body = await req.json().catch(() => null)
  const parsed = parseBody(body)
  if ("error" in parsed) {
    return NextResponse.json({ error: parsed.error }, { status: 400 })
  }

  if (parsed.dryRun) {
    // #55: preflight — no runHostJob, no approval consumption, no operation
    // context/evidence trail. Pure validation + a preview of the exact script
    // that a real apply would run, for the operator to review before approving.
    const preview = buildJobScript(parsed.items)
    return NextResponse.json({
      dryRun: true,
      ok: true,
      nodeName,
      items: parsed.items,
      preview,
    })
  }

  // portal#78: the side-effect boundary consumes a one-shot approval only after
  // recomputing the canonical resolved invocation from the concrete target/args.
  // Any changed target, changed argument, stale approval, unsupported c14n version,
  // or replay is rejected before beginOperation/runHostJob.
  const approvalCheck = await consumeTuningApproval({
    envelope: parsed.approval,
    nodeName,
    items: parsed.items,
    actor: getActorId(session),
  })
  if (!approvalCheck.ok) {
    // #372 D-372-FAIL-CLOSED: a ledger outage is 503 (retry with a new approval once
    // it is back), never a silent pass; runHostJob has not been called.
    const unavailable = approvalCheck.reason === APPROVAL_STORE_UNAVAILABLE_REASON
    return NextResponse.json(
      { error: unavailable ? "Approval ledger unavailable" : "Approval rejected", reason: approvalCheck.reason },
      { status: unavailable ? 503 : 409 },
    )
  }
  // D-372-UNKNOWN: only definite results are recorded. A job timeout or an exception
  // after the approval was consumed leaves the entry `reserved` (ADR 0002: consumed,
  // outcome unknown): the host may be partially changed, so it is never marked failed.
  // A failed write also leaves `reserved`; replays are rejected either way and the
  // response follows the real result.
  const settle = (outcome: ApprovalOutcome) =>
    recordOutcome(getApprovalLedger(), {
      approvalId: parsed.approval.approvalId,
      invocationDigest: approvalCheck.artifact.invocationDigest,
      outcome,
    })

  const kinds = parsed.items.map((i) => (i as { kind?: string }).kind ?? "?")
  const evidence = {
    approvalId: parsed.approval.approvalId,
    resolutionId: approvalCheck.artifact.resolutionId,
    invocationDigest: approvalCheck.artifact.invocationDigest,
    canonicalizationVersion: approvalCheck.artifact.canonicalizationVersion,
    normalizedInvocationVersion: approvalCheck.artifact.normalizedInvocationVersion,
  }
  const evidenceText = `approval=${evidence.approvalId} resolution=${evidence.resolutionId} invocation=${evidence.invocationDigest}`
  const ctx = await beginOperation({
    request: req,
    session,
    operationType: "node.tuning.apply",
    source: "kubernetes",
    resource: { kind: "Node", name: nodeName },
    title: `Node tuning apply started: ${nodeName}`,
    description: `${parsed.items.length} item(s): ${kinds.join(", ")} | ${evidenceText}`,
  })

  try {
    const result = await runHostJob({
      nodeName,
      targets: parsed.items,
      label: "tuning",
      timeoutMs: 5 * 60_000,
    })
    const verification = parseVerification(result.logs, parsed.items)
    const verifiedOk = result.ok && verification.every((v) => v.ok)
    if (result.finished) await settle(verifiedOk ? "ok" : "failed")
    if (verifiedOk) {
      await invalidateFor("node.tuning.changed", { nodeName })
      await completeOperation(
        ctx,
        `Node tuning apply completed: ${nodeName}`,
        `Job ${result.jobName} | ${evidenceText}`,
      )
    } else {
      await failOperation(
        ctx,
        `Node tuning apply failed: ${nodeName}`,
        `Job ${result.jobName}${result.ok ? " (post-apply verification mismatch)" : ""} | ${evidenceText}`,
      )
    }
    return NextResponse.json({
      ok: verifiedOk,
      jobName: result.jobName,
      logs: result.logs,
      verification,
      evidence,
      appliedBy: session.user.email ?? session.user.name ?? "unknown",
      appliedAt: new Date().toISOString(),
    }, { status: verifiedOk ? 200 : 500 })
  } catch (e) {
    await failOperation(ctx, `Node tuning apply failed: ${nodeName}`, `${(e as Error).message} | ${evidenceText}`)
    return NextResponse.json({ error: (e as Error).message, evidence }, { status: 500 })
  }
}
