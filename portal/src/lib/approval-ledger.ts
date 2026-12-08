/**
 * Approval ledger: single-use consumption of agent approvals (#372, D-372-LEDGER).
 *
 * ADR 0002 requires a spend-once grant: the same approvalId must never cause a
 * second side effect, across replicas, portal restarts, timeouts and retries, for as
 * long as the Valkey instance lives. Valkey here is cache-only (no persistence, no PVC),
 * so a Valkey restart loses every entry (D-372-VOLATILE, below).
 * State machine per approvalId: absent -> reserved -> executed | failed.
 * `reserved` that never advances means "consumed, outcome unknown" (ADR 0002,
 * execution timeout/crash) and is rejected like any other consumed state; a retry
 * needs a NEW approval, never this one.
 *
 * D-372-UNKNOWN: only a definite result is finalized (`executed` / `failed`). A job
 * timeout or an exception mid-run may have changed the host partially, so the entry
 * deliberately stays `reserved`. A separate `unknown` state was rejected: ADR 0002
 * already defines reserved as outcome-unknown and a fourth state adds a transition
 * for no behavioral difference (every non-absent state rejects).
 *
 * D-372-FAIL-CLOSED: unlike the generic idempotency store (which degrades to a
 * process-local map), the ledger never falls back to memory. A store error,
 * timeout or lost response yields `store-unavailable` and the caller must not run
 * the side effect. Cost: a Valkey outage blocks privileged applies (503) instead
 * of risking a double execution. Escape hatch: issue a new approval once Valkey is
 * back. If a reserve landed server-side but the response was lost, the next
 * attempt sees the key and is rejected as a replay, so nothing double-executes.
 * Same direction on reconnect: valkey.ts leaves ioredis autoResend on, so a reserve
 * EVAL resent after a reconnect may find its own earlier write and surface as a
 * replay (409) for a first attempt. Fail-closed, so left as is; issue a new approval.
 */
import { getValkey } from "./valkey"

export const APPROVAL_LEDGER_KEY_PREFIX = "agent-approval-ledger:"
// D-372-NO-TTL: ledger keys carry no TTL, so they last as long as the Valkey instance.
// approvedAt/expiresAt are client-supplied, unsigned and not part of the digest, so a
// time check cannot prove an envelope is old: after any expiry window the same
// approvalId could be resent with refreshed timestamps and find an empty slot. While
// the instance lives, only a TTL-less key keeps spend-once.
// The approval lifetime check in consumeTuningApproval (approval-expired) stays as a
// separate layer, but it does NOT prevent reuse; this key does.
// D-372-VOLATILE: the portal Valkey is cache-only (`--save ""`, `--appendonly no`, no
// PVC, 128Mi). A Valkey pod restart, OOM or node reboot drops every
// `agent-approval-ledger:*` key, and a previously consumed approvalId can then be
// replayed with refreshed timestamps. Single use therefore holds only within one Valkey
// lifetime, and ADR D-EV-8 (consumption history survives restarts) is NOT yet met.
// Cost: accepted for now; the alternatives are a design change (ledger-only Valkey with
// persistence reverses the chart's cache-only hardening; HMAC-signed grants need a new
// server secret), both left to #971. Escape hatch: until then a Valkey restart is in
// effect a full ledger prune, so treat envelopes issued before one as replayable; the
// 2-minute lifetime cap is client-forgeable and only a secondary aid.
// Cost of no TTL: keys accumulate without bound within one Valkey lifetime (tuning
// applies are rare, human-approved, so the volume is negligible). An operator may also
// prune `agent-approval-ledger:*` under a retention policy. RISK: every pruned
// approvalId becomes consumable again if its envelope is replayed, so prune only
// entries whose envelopes are known to be retired. Signed grants (HMAC over
// approvedAt/expiresAt) would allow TTLs again; deferred to #971.

export type LedgerState = "reserved" | "executed" | "failed"
/** Definite results only; timeouts and mid-run exceptions are not recorded (D-372-UNKNOWN). */
export type ApprovalOutcome = "ok" | "failed"

export interface LedgerEntry {
  state: LedgerState
  invocationDigest: string
}

export interface ApprovalLedgerStore {
  /**
   * Atomically records the first consumption. Returns `null` when this call
   * created the `reserved` entry, otherwise the entry already present (unchanged).
   * Throws when the store cannot answer.
   */
  reserve(approvalId: string, invocationDigest: string): Promise<LedgerEntry | null>
  /** Moves `reserved` -> `state` only if the digest matches. Returns whether it transitioned. */
  finalize(approvalId: string, invocationDigest: string, state: "executed" | "failed"): Promise<boolean>
}

export type ConsumeResult =
  | { status: "consumed" }
  | { status: "replay"; state: LedgerState }
  | { status: "mismatch"; state: LedgerState }
  | { status: "store-unavailable" }

export async function consumeApproval(
  store: ApprovalLedgerStore,
  input: { approvalId: string; invocationDigest: string },
): Promise<ConsumeResult> {
  try {
    const existing = await store.reserve(input.approvalId, input.invocationDigest)
    if (existing === null) return { status: "consumed" }
    // Any existing state (reserved/executed/failed) rejects; the digest only picks the label.
    return existing.invocationDigest === input.invocationDigest
      ? { status: "replay", state: existing.state }
      : { status: "mismatch", state: existing.state }
  } catch {
    return { status: "store-unavailable" }
  }
}

/**
 * Records a definite execution outcome. Callers must not call this when the result
 * is unknown (timeout, exception): the entry stays `reserved`. Never throws: a failed write leaves the entry
 * `reserved` (consumed, outcome unknown), which still rejects every replay.
 */
export async function recordOutcome(
  store: ApprovalLedgerStore,
  input: { approvalId: string; invocationDigest: string; outcome: ApprovalOutcome },
): Promise<{ recorded: boolean }> {
  try {
    const recorded = await store.finalize(
      input.approvalId,
      input.invocationDigest,
      input.outcome === "ok" ? "executed" : "failed",
    )
    return { recorded }
  } catch (e) {
    console.error("[approval-ledger] outcome not recorded; entry stays reserved:", (e as Error).message)
    return { recorded: false }
  }
}

/** In-memory store for tests only (entries never expire, like the production key TTL, D-372-NO-TTL); production uses ValkeyApprovalLedgerStore. */
export class InMemoryApprovalLedgerStore implements ApprovalLedgerStore {
  private map = new Map<string, LedgerEntry>()

  async reserve(approvalId: string, invocationDigest: string): Promise<LedgerEntry | null> {
    const existing = this.map.get(approvalId)
    if (existing) return { ...existing }
    this.map.set(approvalId, { state: "reserved", invocationDigest })
    return null
  }

  async finalize(approvalId: string, invocationDigest: string, state: "executed" | "failed"): Promise<boolean> {
    const existing = this.map.get(approvalId)
    if (!existing || existing.state !== "reserved" || existing.invocationDigest !== invocationDigest) return false
    this.map.set(approvalId, { state, invocationDigest })
    return true
  }

  /** Test-only inspection; not part of ApprovalLedgerStore. */
  async get(approvalId: string): Promise<LedgerEntry | null> {
    const existing = this.map.get(approvalId)
    return existing ? { ...existing } : null
  }
}

// Value layout: "<state>:<digest>". The digest contains ':' itself, so split on the first one.
function encode(entry: LedgerEntry): string {
  return `${entry.state}:${entry.invocationDigest}`
}

function decode(raw: string): LedgerEntry {
  const i = raw.indexOf(":")
  const state = raw.slice(0, i)
  if (i < 0 || (state !== "reserved" && state !== "executed" && state !== "failed")) {
    throw new Error("approval ledger entry is malformed")
  }
  return { state, invocationDigest: raw.slice(i + 1) }
}

// Single EVAL = atomic on the server (Redis/Valkey run scripts without interleaving),
// so concurrent reserves across replicas get exactly one nil. A GET-then-SET from
// the client would race. No EX on purpose (D-372-NO-TTL); plain SET also clears any
// TTL the key might carry, so finalize leaves the key TTL-less too.
const RESERVE_LUA = `
local v = redis.call('GET', KEYS[1])
if v then return v end
redis.call('SET', KEYS[1], ARGV[1])
return false
`

// Transition only reserved(digest) -> final state; anything else is left untouched.
const FINALIZE_LUA = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('SET', KEYS[1], ARGV[2])
  return 1
end
return 0
`

export interface LedgerValkeyClient {
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>
}

export class ValkeyApprovalLedgerStore implements ApprovalLedgerStore {
  constructor(private readonly clientFactory: () => LedgerValkeyClient = () => getValkey() as unknown as LedgerValkeyClient) {}

  private key(approvalId: string): string {
    return `${APPROVAL_LEDGER_KEY_PREFIX}${approvalId}`
  }

  async reserve(approvalId: string, invocationDigest: string): Promise<LedgerEntry | null> {
    const reply = await this.clientFactory().eval(
      RESERVE_LUA,
      1,
      this.key(approvalId),
      encode({ state: "reserved", invocationDigest }),
    )
    if (reply === null || reply === undefined || reply === false) return null
    if (typeof reply !== "string") throw new Error("approval ledger returned an unexpected reply")
    return decode(reply)
  }

  async finalize(
    approvalId: string,
    invocationDigest: string,
    state: "executed" | "failed",
  ): Promise<boolean> {
    const reply = await this.clientFactory().eval(
      FINALIZE_LUA,
      1,
      this.key(approvalId),
      encode({ state: "reserved", invocationDigest }),
      encode({ state, invocationDigest }),
    )
    return reply === 1
  }
}

let storeOverride: ApprovalLedgerStore | null = null
let defaultStore: ApprovalLedgerStore | null = null

/**
 * D-372-STORE: Valkey only, in every environment. A missing Valkey in dev yields
 * `store-unavailable` (503) rather than a silent process-local ledger that would
 * mask the production failure mode; tests inject InMemoryApprovalLedgerStore.
 */
export function getApprovalLedger(): ApprovalLedgerStore {
  if (storeOverride) return storeOverride
  defaultStore ??= new ValkeyApprovalLedgerStore()
  return defaultStore
}

export function setApprovalLedgerForTesting(store: ApprovalLedgerStore | null): void {
  storeOverride = store
}
