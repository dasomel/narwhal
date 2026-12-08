import { describe, expect, it, vi } from "vitest"

import {
  APPROVAL_LEDGER_KEY_PREFIX,
  InMemoryApprovalLedgerStore,
  ValkeyApprovalLedgerStore,
  consumeApproval,
  recordOutcome,
  type ApprovalLedgerStore,
  type LedgerValkeyClient,
} from "@/lib/approval-ledger"

const D1 = "sha256:aaa"
const D2 = "sha256:bbb"

function failing(overrides: Partial<ApprovalLedgerStore> = {}): ApprovalLedgerStore {
  return {
    reserve: async () => {
      throw new Error("valkey down")
    },
    finalize: async () => {
      throw new Error("valkey down")
    },
    ...overrides,
  }
}

describe("consumeApproval", () => {
  it("consumes the first time", async () => {
    const store = new InMemoryApprovalLedgerStore()
    expect(await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })).toEqual({ status: "consumed" })
    expect(await store.get("a")).toEqual({ state: "reserved", invocationDigest: D1 })
  })

  it("lets exactly one of N concurrent consumers win", async () => {
    const store = new InMemoryApprovalLedgerStore()
    const results = await Promise.all(
      Array.from({ length: 20 }, () => consumeApproval(store, { approvalId: "a", invocationDigest: D1 })),
    )
    expect(results.filter((r) => r.status === "consumed")).toHaveLength(1)
    expect(results.filter((r) => r.status === "replay")).toHaveLength(19)
  })

  it("reports replay for the same digest", async () => {
    const store = new InMemoryApprovalLedgerStore()
    await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })
    expect(await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })).toEqual({
      status: "replay",
      state: "reserved",
    })
  })

  it("reports mismatch for another digest and leaves the entry unchanged", async () => {
    const store = new InMemoryApprovalLedgerStore()
    await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })
    expect(await consumeApproval(store, { approvalId: "a", invocationDigest: D2 })).toEqual({
      status: "mismatch",
      state: "reserved",
    })
    expect(await store.get("a")).toEqual({ state: "reserved", invocationDigest: D1 })
  })

  it("rejects a retry while the entry is still reserved (outcome unknown, e.g. timeout)", async () => {
    const store = new InMemoryApprovalLedgerStore()
    await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })
    // no recordOutcome: the executor timed out or crashed
    expect((await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })).status).toBe("replay")
  })

  it("rejects retries after executed and after failed", async () => {
    const store = new InMemoryApprovalLedgerStore()
    await consumeApproval(store, { approvalId: "ok", invocationDigest: D1 })
    await recordOutcome(store, { approvalId: "ok", invocationDigest: D1, outcome: "ok" })
    await consumeApproval(store, { approvalId: "bad", invocationDigest: D1 })
    await recordOutcome(store, { approvalId: "bad", invocationDigest: D1, outcome: "failed" })
    expect(await consumeApproval(store, { approvalId: "ok", invocationDigest: D1 })).toEqual({
      status: "replay",
      state: "executed",
    })
    expect(await consumeApproval(store, { approvalId: "bad", invocationDigest: D1 })).toEqual({
      status: "replay",
      state: "failed",
    })
  })

  it("is store-unavailable when the store throws, without any fallback", async () => {
    const reserve = vi.fn().mockRejectedValue(new Error("ECONNREFUSED"))
    expect(await consumeApproval(failing({ reserve }), { approvalId: "a", invocationDigest: D1 })).toEqual({
      status: "store-unavailable",
    })
    expect(reserve).toHaveBeenCalledTimes(1)
  })

  it("is store-unavailable on a timeout", async () => {
    const reserve = vi.fn().mockRejectedValue(new Error("Command timed out"))
    expect((await consumeApproval(failing({ reserve }), { approvalId: "a", invocationDigest: D1 })).status).toBe(
      "store-unavailable",
    )
  })

  it("rejects the retry after a lost reserve response (applied server-side, caller saw an error)", async () => {
    const backing = new InMemoryApprovalLedgerStore()
    let lose = true
    const lossy: ApprovalLedgerStore = {
      ...backing,
      reserve: async (id, digest) => {
        const r = await backing.reserve(id, digest)
        if (lose) {
          lose = false
          throw new Error("response lost")
        }
        return r
      },
      finalize: (id, digest, state) => backing.finalize(id, digest, state),
    }
    expect((await consumeApproval(lossy, { approvalId: "a", invocationDigest: D1 })).status).toBe("store-unavailable")
    expect((await consumeApproval(lossy, { approvalId: "a", invocationDigest: D1 })).status).toBe("replay")
  })
})

describe("recordOutcome", () => {
  it("moves reserved to executed on ok and to failed on a definite failure", async () => {
    const store = new InMemoryApprovalLedgerStore()
    for (const [id, outcome, state] of [
      ["a", "ok", "executed"],
      ["b", "failed", "failed"],
    ] as const) {
      await consumeApproval(store, { approvalId: id, invocationDigest: D1 })
      expect(await recordOutcome(store, { approvalId: id, invocationDigest: D1, outcome })).toEqual({ recorded: true })
      expect((await store.get(id))?.state).toBe(state)
    }
  })

  it("does not overwrite a finalized entry or accept another digest", async () => {
    const store = new InMemoryApprovalLedgerStore()
    await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })
    expect(await recordOutcome(store, { approvalId: "a", invocationDigest: D2, outcome: "ok" })).toEqual({ recorded: false })
    await recordOutcome(store, { approvalId: "a", invocationDigest: D1, outcome: "ok" })
    expect(await recordOutcome(store, { approvalId: "a", invocationDigest: D1, outcome: "failed" })).toEqual({ recorded: false })
    expect((await store.get("a"))?.state).toBe("executed")
  })

  it("keeps the consumed state when the write fails", async () => {
    const store = new InMemoryApprovalLedgerStore()
    await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })
    const broken = failing()
    const err = vi.spyOn(console, "error").mockImplementation(() => {})
    expect(await recordOutcome(broken, { approvalId: "a", invocationDigest: D1, outcome: "ok" })).toEqual({ recorded: false })
    err.mockRestore()
    expect((await store.get("a"))?.state).toBe("reserved")
    expect((await consumeApproval(store, { approvalId: "a", invocationDigest: D1 })).status).toBe("replay")
  })
})

describe("ValkeyApprovalLedgerStore", () => {
  function client(reply: unknown) {
    const evalFn = vi.fn().mockResolvedValue(reply)
    return { evalFn, c: { eval: evalFn } as unknown as LedgerValkeyClient }
  }

  it("reserve sends one EVAL with the prefixed key, reserved value and no expiry; nil means first consumption", async () => {
    const { evalFn, c } = client(null)
    const store = new ValkeyApprovalLedgerStore(() => c)
    expect(await store.reserve("a", D1)).toBeNull()
    expect(evalFn).toHaveBeenCalledTimes(1)
    const [script, numKeys, key, value, ...rest] = evalFn.mock.calls[0]
    expect(script).toContain("'SET'")
    expect(script).not.toMatch(/'(EX|PX|EXAT|PXAT)'/)
    expect(numKeys).toBe(1)
    expect(key).toBe(`${APPROVAL_LEDGER_KEY_PREFIX}a`)
    expect(value).toBe(`reserved:${D1}`)
    expect(rest).toEqual([])
  })

  it("reserve decodes an existing entry (digest keeps its own colon)", async () => {
    const { c } = client(`executed:${D2}`)
    expect(await new ValkeyApprovalLedgerStore(() => c).reserve("a", D1)).toEqual({
      state: "executed",
      invocationDigest: D2,
    })
  })

  it("reserve rejects malformed stored values instead of treating them as free", async () => {
    const { c } = client("garbage")
    await expect(new ValkeyApprovalLedgerStore(() => c).reserve("a", D1)).rejects.toThrow(/malformed/)
    const r = await consumeApproval(new ValkeyApprovalLedgerStore(() => c), { approvalId: "a", invocationDigest: D1 })
    expect(r.status).toBe("store-unavailable")
  })

  it("finalize passes expected and new values and maps 1/0", async () => {
    const one = client(1)
    expect(await new ValkeyApprovalLedgerStore(() => one.c).finalize("a", D1, "executed")).toBe(true)
    const [script, , key, ...args] = one.evalFn.mock.calls[0]
    expect(script).not.toMatch(/'(EX|PX|EXAT|PXAT)'/)
    expect([key, ...args]).toEqual([`${APPROVAL_LEDGER_KEY_PREFIX}a`, `reserved:${D1}`, `executed:${D1}`])
    const zero = client(0)
    expect(await new ValkeyApprovalLedgerStore(() => zero.c).finalize("a", D1, "failed")).toBe(false)
  })

  it("maps client errors, timeouts and a throwing client factory to store-unavailable", async () => {
    const evalFn = vi.fn().mockRejectedValue(new Error("Command timed out"))
    const down = new ValkeyApprovalLedgerStore(() => ({ eval: evalFn }))
    expect((await consumeApproval(down, { approvalId: "a", invocationDigest: D1 })).status).toBe("store-unavailable")
    const noClient = new ValkeyApprovalLedgerStore(() => {
      throw new Error("[Valkey] VALKEY_TLS must be 'true' in production")
    })
    expect((await consumeApproval(noClient, { approvalId: "a", invocationDigest: D1 })).status).toBe("store-unavailable")
  })
})
