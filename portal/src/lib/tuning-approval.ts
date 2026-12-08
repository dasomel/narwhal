import { randomUUID } from "node:crypto"

import {
  CANONICALIZATION_ID,
  createResolutionArtifact,
  revalidateApprovedInvocation,
  type ApprovalRecord,
  type ResolutionArtifact,
} from "@/lib/agent-execution-security"
import { buildJobScript, type ApplyTarget } from "@/lib/tuning-commands"
import { consumeApproval, getApprovalLedger } from "@/lib/approval-ledger"

export const TUNING_TOOL = "node.tuning.apply" as const
export const TUNING_TOOL_CONTRACT_VERSION = "v1" as const
export const TUNING_POLICY_VERSION = "portal-agent-security/v1" as const
export const APPROVAL_TTL_MS = 2 * 60_000
// Replicas may disagree on the clock; the issuer's expiresAt can lead the consumer's now.
export const APPROVAL_CLOCK_SKEW_MS = 30_000
export const APPROVAL_STORE_UNAVAILABLE_REASON = "approval-store-unavailable" as const

export interface TuningApprovalEnvelope {
  approvalId: string
  resolutionId: string
  invocationDigest: string
  canonicalizationVersion: typeof CANONICALIZATION_ID
  approvedAt: string
  expiresAt: string
}

export function validateTuningItems(items: unknown): ApplyTarget[] {
  if (!Array.isArray(items) || items.length === 0) throw new Error("items required")
  if (items.length > 50) throw new Error("too many items (max 50)")
  for (const item of items) {
    if (!item || typeof item !== "object") throw new Error("invalid item")
  }
  const targets = items as ApplyTarget[]
  // This is the authoritative per-kind allowlist validation. The returned targets
  // are the same concrete values bound into the approval digest and later executed.
  buildJobScript(targets)
  return targets
}

export function createTuningResolution(input: {
  nodeName: string
  items: ApplyTarget[]
  actor: string
  resolutionId?: string
}): ResolutionArtifact {
  return createResolutionArtifact({
    resolutionId: input.resolutionId ?? randomUUID(),
    policyVersion: TUNING_POLICY_VERSION,
    agentIdentity: "portal:auto-fix",
    sessionId: `operator:${input.actor}`,
    tool: TUNING_TOOL,
    toolContractVersion: TUNING_TOOL_CONTRACT_VERSION,
    resolvedTarget: { kind: "Node", name: input.nodeName },
    normalizedResolvedArguments: { items: input.items },
  })
}

export function issueTuningApproval(input: {
  nodeName: string
  items: ApplyTarget[]
  actor: string
  now?: Date
}): { artifact: ResolutionArtifact; approval: TuningApprovalEnvelope } {
  const now = input.now ?? new Date()
  const artifact = createTuningResolution(input)
  return {
    artifact,
    approval: {
      approvalId: randomUUID(),
      resolutionId: artifact.resolutionId,
      invocationDigest: artifact.invocationDigest,
      canonicalizationVersion: artifact.canonicalizationVersion,
      approvedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + APPROVAL_TTL_MS).toISOString(),
    },
  }
}

export async function consumeTuningApproval(input: {
  envelope: TuningApprovalEnvelope
  nodeName: string
  items: ApplyTarget[]
  actor: string
  now?: Date
}): Promise<{ ok: true; artifact: ResolutionArtifact } | { ok: false; reason: string }> {
  const artifact = createTuningResolution({
    nodeName: input.nodeName,
    items: input.items,
    actor: input.actor,
    resolutionId: input.envelope.resolutionId,
  })
  const record: ApprovalRecord = {
    ...input.envelope,
    decisionId: input.envelope.approvalId,
    decision: "approved",
    approver: input.actor,
  }
  const validation = revalidateApprovedInvocation(record, artifact, input.now)
  if (!validation.ok) return validation

  // #372: approvedAt/expiresAt are client-supplied and unsigned, so the lifetime cap
  // is enforced here rather than trusting the envelope. This bounds how long a
  // legitimate approval stays usable; it does NOT prevent reuse (a client can resend
  // refreshed timestamps). Reuse is prevented by the TTL-less ledger key, within one Valkey lifetime
  // (D-372-NO-TTL, D-372-VOLATILE: a Valkey restart clears it; #971).
  const approvedAtMs = Date.parse(input.envelope.approvedAt)
  const expiresAtMs = Date.parse(input.envelope.expiresAt)
  const nowMs = (input.now ?? new Date()).getTime()
  if (
    Number.isNaN(approvedAtMs) ||
    Number.isNaN(expiresAtMs) ||
    expiresAtMs - approvedAtMs > APPROVAL_TTL_MS ||
    expiresAtMs - nowMs > APPROVAL_TTL_MS + APPROVAL_CLOCK_SKEW_MS
  ) {
    return { ok: false, reason: "approval-expired" }
  }

  // #372 D-372-LEDGER: fail-closed single use for the Valkey lifetime (D-372-VOLATILE). The ledger never falls back
  // to process memory, so a store outage rejects instead of allowing a second run.
  const consumed = await consumeApproval(getApprovalLedger(), {
    approvalId: input.envelope.approvalId,
    invocationDigest: artifact.invocationDigest,
  })
  if (consumed.status === "replay") return { ok: false, reason: "approval-replayed" }
  if (consumed.status === "mismatch") return { ok: false, reason: "approval-ledger-digest-mismatch" }
  if (consumed.status === "store-unavailable") return { ok: false, reason: APPROVAL_STORE_UNAVAILABLE_REASON }

  return { ok: true, artifact }
}
