import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { InMemoryApprovalLedgerStore, setApprovalLedgerForTesting } from "@/lib/approval-ledger"
import {
  consumeTuningApproval,
  issueTuningApproval,
  validateTuningItems,
} from "@/lib/tuning-approval"

const actor = "admin@example.com"
const items = [{ kind: "swap-off" }] as const

beforeEach(() => {
  setApprovalLedgerForTesting(new InMemoryApprovalLedgerStore())
})

afterEach(() => {
  setApprovalLedgerForTesting(null)
})

describe("exact tuning approval runtime binding", () => {
  it("validates and binds allowlisted resolved arguments", () => {
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:00:00.000Z"),
    })
    expect(issued.artifact.resolvedTarget).toEqual({ kind: "Node", name: "node-1" })
    expect(issued.artifact.normalizedResolvedArguments).toEqual({ items: [{ kind: "swap-off" }] })
    expect(issued.approval.invocationDigest).toBe(issued.artifact.invocationDigest)
  })

  it("consumes the exact approved invocation once", async () => {
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:00:00.000Z"),
    })
    const first = await consumeTuningApproval({
      envelope: issued.approval,
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:01:00.000Z"),
    })
    expect(first.ok).toBe(true)

    const replay = await consumeTuningApproval({
      envelope: issued.approval,
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:01:01.000Z"),
    })
    expect(replay).toEqual({ ok: false, reason: "approval-replayed" })
  })

  it("rejects a changed target before side effects", async () => {
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:00:00.000Z"),
    })
    const result = await consumeTuningApproval({
      envelope: issued.approval,
      nodeName: "node-2",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:01:00.000Z"),
    })
    expect(result).toEqual({ ok: false, reason: "invocation-digest-mismatch" })
  })

  it("rejects changed but independently allowlisted arguments before side effects", async () => {
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:00:00.000Z"),
    })
    const result = await consumeTuningApproval({
      envelope: issued.approval,
      nodeName: "node-1",
      items: validateTuningItems([{ kind: "service-enable", service: "containerd" }]),
      actor,
      now: new Date("2026-09-08T00:01:00.000Z"),
    })
    expect(result).toEqual({ ok: false, reason: "invocation-digest-mismatch" })
  })

  it("rejects an expired approval", async () => {
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:00:00.000Z"),
    })
    const result = await consumeTuningApproval({
      envelope: issued.approval,
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:03:00.000Z"),
    })
    expect(result).toEqual({ ok: false, reason: "approval-expired" })
  })

  it("rejects an approval issued to a different authenticated actor", async () => {
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:00:00.000Z"),
    })
    const result = await consumeTuningApproval({
      envelope: issued.approval,
      nodeName: "node-1",
      items: validated,
      actor: "other-admin@example.com",
      now: new Date("2026-09-08T00:01:00.000Z"),
    })
    expect(result).toEqual({ ok: false, reason: "invocation-digest-mismatch" })
  })
})

describe("tuning approval ledger failure modes", () => {
  it("fails closed with a distinct reason when the ledger is unavailable", async () => {
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:00:00.000Z"),
    })
    setApprovalLedgerForTesting({
      reserve: async () => {
        throw new Error("down")
      },
      finalize: async () => false,
    })
    const result = await consumeTuningApproval({
      envelope: issued.approval,
      nodeName: "node-1",
      items: validated,
      actor,
      now: new Date("2026-09-08T00:01:00.000Z"),
    })
    expect(result).toEqual({ ok: false, reason: "approval-store-unavailable" })
  })
})

describe("approval lifetime cap (#372)", () => {
  const issuedAt = new Date("2026-09-08T00:00:00.000Z")

  async function consumeWith(patch: { approvedAt?: string; expiresAt?: string }, now: Date) {
    const reserve = vi.fn().mockResolvedValue(null)
    setApprovalLedgerForTesting({ reserve, finalize: async () => true })
    const validated = validateTuningItems(items)
    const issued = issueTuningApproval({ nodeName: "node-1", items: validated, actor, now: issuedAt })
    const result = await consumeTuningApproval({
      envelope: { ...issued.approval, ...patch },
      nodeName: "node-1",
      items: validated,
      actor,
      now,
    })
    return { result, reserve }
  }

  it("rejects a far-future expiresAt without touching the ledger", async () => {
    const { result, reserve } = await consumeWith({ expiresAt: "2099-01-01T00:00:00.000Z" }, new Date("2026-09-08T00:01:00.000Z"))
    expect(result).toEqual({ ok: false, reason: "approval-expired" })
    expect(reserve).not.toHaveBeenCalled()
  })

  it("rejects a span between approvedAt and expiresAt beyond the cap", async () => {
    // expiresAt is within the cap of now, but the claimed lifetime is 1 day.
    const { result, reserve } = await consumeWith(
      { approvedAt: "2026-09-07T00:00:00.000Z", expiresAt: "2026-09-08T00:02:00.000Z" },
      new Date("2026-09-08T00:01:00.000Z"),
    )
    expect(result).toEqual({ ok: false, reason: "approval-expired" })
    expect(reserve).not.toHaveBeenCalled()
  })

  it.each(["not-a-date", "NaN"])("rejects an unparsable date (%s)", async (bad) => {
    for (const patch of [{ approvedAt: bad }, { expiresAt: bad }]) {
      const { result, reserve } = await consumeWith(patch, new Date("2026-09-08T00:01:00.000Z"))
      expect(result.ok).toBe(false)
      expect(reserve).not.toHaveBeenCalled()
    }
  })

  it("still accepts an honestly issued approval", async () => {
    const { result, reserve } = await consumeWith({}, new Date("2026-09-08T00:01:00.000Z"))
    expect(result.ok).toBe(true)
    expect(reserve).toHaveBeenCalledTimes(1)
  })
})

// Scenario pin only: this uses the InMemory store, so it cannot catch a TTL regression.
// That is caught by the EVAL argument checks in approval-ledger.test.ts.
describe("single use without TTL, scenario pin (#372 D-372-NO-TTL)", () => {
  it.each([25 * 3600_000, 30 * 24 * 3600_000])(
    "rejects the same approvalId resent %d ms later with refreshed unsigned timestamps",
    async (delay) => {
      const t0 = new Date("2026-12-08T00:00:00.000Z")
      const validated = validateTuningItems(items)
      const issued = issueTuningApproval({ nodeName: "node-1", items: validated, actor, now: t0 })
      const base = { envelope: issued.approval, nodeName: "node-1", items: validated, actor }

      expect((await consumeTuningApproval({ ...base, now: new Date(t0.getTime() + 10_000) })).ok).toBe(true)

      const later = new Date(t0.getTime() + delay)
      const refreshed = {
        ...issued.approval,
        approvedAt: later.toISOString(),
        expiresAt: new Date(later.getTime() + 60_000).toISOString(),
      }
      const result = await consumeTuningApproval({ ...base, envelope: refreshed, now: new Date(later.getTime() + 1000) })
      expect(result).toEqual({ ok: false, reason: "approval-replayed" })
    },
  )
})
