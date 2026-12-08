import { createHash } from "node:crypto"

import { describe, expect, it, vi } from "vitest"

import { canonicalJson } from "../kisa-policy-canonical.mjs"

import {
  DEFAULT_CHANGE_APPROVAL_POLICY,
  RULE_IDS,
  evaluateChangeApproval,
  type ChangeApprovalPolicy,
  type ChangeDecision,
} from "./change-approval"
import { evaluateSlo, type SloState } from "./slo"

const now = new Date("2026-12-09T00:00:00Z")
const HOUR = 3600

const quiet = { "fast-page": [0, 0], "slow-page": [0, 0], ticket: [0, 0] } as Record<string, [number, number]>
const durations: Record<string, [number, number]> = { "fast-page": [3600, 300], "slow-page": [21600, 1800], ticket: [259200, 21600] }

function windows(burn: Record<string, [number, number]> = {}) {
  const merged = { ...quiet, ...burn }
  return Object.entries(merged).map(([name, [burnLong, burnShort]]) => ({
    name, longSeconds: durations[name][0], shortSeconds: durations[name][1], burnLong, burnShort,
  }))
}

const sloFor = (state: SloState) => ({
  state,
  attainment: state === "healthy" ? 0.9995 : state === "at-risk" ? 0.9991 : state === "breached" ? 0.99 : null,
  errorBudgetRemaining: state === "healthy" ? 0.5 : state === "at-risk" ? 0.1 : state === "breached" ? -9 : null,
  burnRate: state === "healthy" ? 0.5 : state === "at-risk" ? 0.9 : state === "breached" ? 10 : null,
  reasons: [] as string[],
})

const base = () => ({ slo: sloFor("healthy"), burnWindows: windows(), tier: "standard", changeRisk: "low" }) as Record<string, unknown>
const run = (patch: Record<string, unknown> = {}, policy?: unknown) => evaluateChangeApproval({ ...base(), ...patch }, now, policy)
const iso = (offsetSeconds: number) => new Date(now.getTime() + offsetSeconds * 1000).toISOString()
const exception = (expiresAt: string) => ({ approvalId: "CHG-1", actor: "alice", reason: "hotfix for P0", expiresAt })

type Matrix = Record<"critical" | "standard" | "low", [ChangeDecision, ChangeDecision, ChangeDecision]>
// Requirement table, risk columns are [low, medium, high]. Written out literally, not derived from the implementation.
const RULE_TABLE: Array<[string, Record<string, unknown>, Matrix, string[]]> = [
  ["breached", { slo: sloFor("breached") }, { critical: ["freeze", "freeze", "freeze"], standard: ["freeze", "freeze", "freeze"], low: ["freeze", "freeze", "freeze"] }, [RULE_IDS.freezeBudgetExhausted]],
  ["page burn (fast)", { burnWindows: windows({ "fast-page": [14.4, 14.4] }) }, { critical: ["freeze", "freeze", "freeze"], standard: ["freeze", "freeze", "freeze"], low: ["freeze", "freeze", "freeze"] }, [RULE_IDS.freezeBudgetExhausted]],
  ["page burn (slow) on healthy slo", { burnWindows: windows({ "slow-page": [6, 6] }) }, { critical: ["freeze", "freeze", "freeze"], standard: ["freeze", "freeze", "freeze"], low: ["freeze", "freeze", "freeze"] }, [RULE_IDS.freezeBudgetExhausted]],
  ["no-data", { slo: sloFor("no-data") }, { critical: ["require-approval", "require-approval", "require-approval"], standard: ["require-approval", "require-approval", "require-approval"], low: ["require-approval", "require-approval", "require-approval"] }, [RULE_IDS.noSignal]],
  ["stale", { slo: sloFor("stale") }, { critical: ["require-approval", "require-approval", "require-approval"], standard: ["require-approval", "require-approval", "require-approval"], low: ["require-approval", "require-approval", "require-approval"] }, [RULE_IDS.noSignal]],
  ["invalid slo state", { slo: sloFor("invalid") }, { critical: ["require-approval", "require-approval", "require-approval"], standard: ["require-approval", "require-approval", "require-approval"], low: ["require-approval", "require-approval", "require-approval"] }, [RULE_IDS.noSignal]],
  ["no-data with ticket burn", { slo: sloFor("no-data"), burnWindows: windows({ ticket: [1, 1] }) }, { critical: ["require-approval", "require-approval", "require-approval"], standard: ["require-approval", "require-approval", "require-approval"], low: ["require-approval", "require-approval", "require-approval"] }, [RULE_IDS.noSignal]],
  ["at-risk", { slo: sloFor("at-risk") }, { critical: ["require-approval", "require-approval", "freeze"], standard: ["require-approval", "require-approval", "require-approval"], low: ["require-approval", "require-approval", "require-approval"] }, [RULE_IDS.pressure, RULE_IDS.freezeCriticalHighRisk]],
  ["ticket burn on healthy slo", { burnWindows: windows({ ticket: [1, 1] }) }, { critical: ["require-approval", "require-approval", "freeze"], standard: ["require-approval", "require-approval", "require-approval"], low: ["require-approval", "require-approval", "require-approval"] }, [RULE_IDS.pressure, RULE_IDS.freezeCriticalHighRisk]],
  ["healthy", {}, { critical: ["allow", "require-approval", "require-approval"], standard: ["allow", "allow", "require-approval"], low: ["allow", "allow", "require-approval"] }, [RULE_IDS.healthyAllow, RULE_IDS.healthyMediumCritical, RULE_IDS.healthyHighRisk]],
]

describe("evaluateChangeApproval rule table", () => {
  for (const [label, patch, matrix, ruleIds] of RULE_TABLE) {
    for (const tier of ["critical", "standard", "low"] as const) {
      it.each(["low", "medium", "high"] as const)(`${label} / ${tier} / %s risk`, (risk) => {
        const result = run({ ...patch, tier, changeRisk: risk })
        const expected = matrix[tier][["low", "medium", "high"].indexOf(risk)]
        expect(result.decision).toBe(expected)
        expect(result.ruleId).toBe(result.evidence.ruleId)
        expect(ruleIds).toContain(result.ruleId)
        expect(result.reasons.length).toBeGreaterThan(0)
      })
    }
  }

  it("never allows without a healthy slo", () => {
    for (const state of ["at-risk", "breached", "no-data", "stale", "invalid"] as const) {
      for (const tier of ["critical", "standard", "low"] as const) {
        for (const changeRisk of ["low", "medium", "high"] as const) {
          expect(run({ slo: sloFor(state), tier, changeRisk }).decision).not.toBe("allow")
        }
      }
    }
  })
})

describe("burn boundaries", () => {
  it.each([
    ["fast-page", 14.4, "freeze"],
    ["slow-page", 6, "freeze"],
    ["ticket", 1, "require-approval"],
  ] as const)("%s fires at exactly the threshold", (name, threshold, decision) => {
    const result = run({ burnWindows: windows({ [name]: [threshold, threshold] }) })
    expect(result.decision).toBe(decision)
    expect(result.reasons).toContain(`burn-firing:${name}(${name === "ticket" ? "ticket" : "page"})`)
  })

  it.each([
    ["fast-page", 14.399999],
    ["slow-page", 5.999999],
    ["ticket", 0.999999],
  ] as const)("%s does not fire just below the threshold", (name, below) => {
    expect(run({ burnWindows: windows({ [name]: [below, below] }) })).toMatchObject({ decision: "allow", ruleId: RULE_IDS.healthyAllow })
  })

  it("needs both windows: short-only and long-only exceedance do not fire", () => {
    expect(run({ burnWindows: windows({ "fast-page": [1, 100] }) }).decision).toBe("allow")
    expect(run({ burnWindows: windows({ "fast-page": [100, 1] }) }).decision).toBe("allow")
    expect(run({ burnWindows: windows({ "fast-page": [100, 100] }) }).decision).toBe("freeze")
  })

  it("honours a custom policy threshold", () => {
    const policy: ChangeApprovalPolicy = {
      ...DEFAULT_CHANGE_APPROVAL_POLICY, version: "custom/1",
      windows: DEFAULT_CHANGE_APPROVAL_POLICY.windows.map((w) => (w.name === "ticket" ? { ...w, threshold: 2 } : w)),
    }
    const result = run({ burnWindows: windows({ ticket: [1.5, 1.5] }) }, policy)
    expect(result).toMatchObject({ decision: "allow" })
    expect(result.evidence.policyVersion).toBe("custom/1")
  })
})

describe("exceptions", () => {
  const frozen = { slo: sloFor("breached") }

  it("lowers freeze to require-approval and records it", () => {
    const result = run({ ...frozen, exception: exception(iso(HOUR)) })
    expect(result).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.freezeBudgetExhausted })
    expect(result.evidence).toMatchObject({ baseDecision: "freeze", exceptionOutcome: "applied" })
    expect(result.reasons).toContain("exception-applied:CHG-1")
  })

  it("lowers the critical high-risk freeze too", () => {
    const result = run({ slo: sloFor("at-risk"), tier: "critical", changeRisk: "high", exception: exception(iso(HOUR)) })
    expect(result).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.freezeCriticalHighRisk })
  })

  it("never raises anything to allow", () => {
    for (const patch of [frozen, { slo: sloFor("no-data") }, { slo: sloFor("at-risk") }, { changeRisk: "high" }]) {
      expect(run({ ...patch, exception: exception(iso(HOUR)) }).decision).not.toBe("allow")
    }
    const result = run({ slo: sloFor("no-data"), exception: exception(iso(HOUR)) })
    expect(result.evidence.exceptionOutcome).toBe("not-needed")
  })

  it("ignores an exception expiring exactly now", () => {
    const result = run({ ...frozen, exception: exception(iso(0)) })
    expect(result.decision).toBe("freeze")
    expect(result.evidence.exceptionOutcome).toBe("expired")
    expect(result.reasons).toContain("exception-ignored:expired")
  })

  it("accepts expiry 1 ms after now and the lifetime cap exactly, rejects 1 ms over", () => {
    const cap = DEFAULT_CHANGE_APPROVAL_POLICY.exceptionMaxLifetimeSeconds
    expect(run({ ...frozen, exception: exception("2026-12-09T00:00:00.001Z") }).evidence.exceptionOutcome).toBe("applied")
    expect(run({ ...frozen, exception: exception(iso(cap)) }).evidence.exceptionOutcome).toBe("applied")
    const over = run({ ...frozen, exception: exception(new Date(now.getTime() + cap * 1000 + 1).toISOString()) })
    expect(over).toMatchObject({ decision: "freeze" })
    expect(over.evidence.exceptionOutcome).toBe("lifetime-exceeded")
  })

  it.each([
    ["missing approvalId", { approvalId: undefined }],
    ["empty actor", { actor: "" }],
    ["blank reason", { reason: " " }],
    ["bad timestamp", { expiresAt: "tomorrow" }],
    ["numeric expiresAt", { expiresAt: 4102444800000 }],
  ])("ignores a malformed exception: %s", (_label, patch) => {
    const result = run({ ...frozen, exception: { ...exception(iso(HOUR)), ...patch } })
    expect(result.decision).toBe("freeze")
    expect(result.evidence.exceptionOutcome).toBe("malformed")
  })

  it("ignores an exception whose getter throws", () => {
    const hostile = Object.defineProperty({ ...exception(iso(HOUR)) }, "actor", { get() { throw new Error("untrusted") } })
    expect(run({ ...frozen, exception: hostile })).toMatchObject({ decision: "freeze" })
  })
})

describe("invalid input fails closed without throwing", () => {
  const throwing = (field: string) => Object.defineProperty({ ...base() }, field, { get() { throw new Error("untrusted") } })

  it.each([
    ["null input", null],
    ["undefined input", undefined],
    ["string input", "x"],
    ["unknown tier", { ...base(), tier: "gold" }],
    ["unknown risk", { ...base(), changeRisk: "extreme" }],
    ["missing tier", { ...base(), tier: undefined }],
    ["missing slo", { ...base(), slo: undefined }],
    ["unknown slo state", { ...base(), slo: { ...sloFor("healthy"), state: "great" } }],
    ["NaN slo metric", { ...base(), slo: { ...sloFor("healthy"), errorBudgetRemaining: NaN } }],
    ["healthy slo without remaining budget", { ...base(), slo: { ...sloFor("healthy"), errorBudgetRemaining: null } }],
    ["healthy slo with negative budget", { ...base(), slo: { ...sloFor("healthy"), errorBudgetRemaining: -0.1 } }],
    ["burnWindows not an array", { ...base(), burnWindows: {} }],
    ["empty burnWindows", { ...base(), burnWindows: [] }],
    ["missing window", { ...base(), burnWindows: windows().slice(0, 2) }],
    ["duplicate window", { ...base(), burnWindows: [...windows(), windows()[0]] }],
    ["unknown window name", { ...base(), burnWindows: [...windows().slice(0, 2), { ...windows()[2], name: "mystery" }] }],
    ["window duration mismatch", { ...base(), burnWindows: windows().map((w) => (w.name === "ticket" ? { ...w, longSeconds: 1 } : w)) }],
    ["NaN burn", { ...base(), burnWindows: windows({ ticket: [NaN, 0] }) }],
    ["Infinity burn", { ...base(), burnWindows: windows({ ticket: [0, Infinity] }) }],
    ["negative burn", { ...base(), burnWindows: windows({ ticket: [-1, 0] }) }],
    ["string burn", { ...base(), burnWindows: windows({ ticket: ["1", 1] as unknown as [number, number] }) }],
    ["bad digest", { ...base(), sloEvidenceDigest: "abc" }],
    ["non-string correlationId", { ...base(), correlationId: 7 }],
    ["throwing slo getter", { ...base(), slo: Object.defineProperty({}, "state", { get() { throw new Error("untrusted") } }) }],
    ["throwing tier getter", throwing("tier")],
    ["throwing burnWindows getter", throwing("burnWindows")],
    ["throwing window element", { ...base(), burnWindows: Object.defineProperty([windows()[0], windows()[1], windows()[2]], 1, { get() { throw new Error("untrusted") } }) }],
  ])("%s -> require-approval", (_label, input) => {
    let result!: ReturnType<typeof evaluateChangeApproval>
    expect(() => { result = evaluateChangeApproval(input, now) }).not.toThrow()
    expect(result).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.invalidInput })
    expect(result.reasons[0]).toBe("invalid-input")
    expect(result.evidence.digest).toMatch(/^[0-9a-f]{64}$/)
  })

  it.each([new Date(NaN), null, undefined, "2026-12-09"])("invalid clock %s", (clock) => {
    expect(evaluateChangeApproval(base(), clock as unknown as Date)).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.invalidInput })
  })

  it("does not let an exception rescue invalid input into anything but require-approval", () => {
    const result = run({ tier: "gold", exception: exception(iso(HOUR)) })
    expect(result.decision).toBe("require-approval")
    expect(result.evidence.exceptionOutcome).toBe("none")
  })
})

describe("evidence determinism", () => {
  it("is stable for equal inputs and independent of key order", () => {
    const a = run({ correlationId: "corr-1" })
    const reordered = evaluateChangeApproval(
      { correlationId: "corr-1", changeRisk: "low", tier: "standard", burnWindows: windows().map((w) => ({ burnShort: w.burnShort, burnLong: w.burnLong, shortSeconds: w.shortSeconds, longSeconds: w.longSeconds, name: w.name })), slo: { reasons: [], burnRate: 0.5, errorBudgetRemaining: 0.5, attainment: 0.9995, state: "healthy" } },
      now,
    )
    expect(reordered.evidence.digest).toBe(a.evidence.digest)
  })

  it("does not depend on the order of burnWindows", () => {
    expect(run({ burnWindows: [...windows()].reverse() }).evidence.digest).toBe(run().evidence.digest)
  })

  it("changes the digest when decision-relevant input, policy, correlation or digest passthrough changes", () => {
    const reference = run().evidence.digest
    const digest = "a".repeat(64)
    for (const patch of [{ tier: "critical" }, { changeRisk: "medium" }, { correlationId: "c" }, { sloEvidenceDigest: digest }, { burnWindows: windows({ ticket: [0.5, 0] }) }]) {
      expect(run(patch).evidence.digest).not.toBe(reference)
    }
    expect(run({ sloEvidenceDigest: digest }).evidence.sloEvidenceDigest).toBe(digest)
    expect(run({ correlationId: "c" }).evidence.correlationId).toBe("c")
    expect(evaluateChangeApproval(base(), new Date("2026-12-09T00:00:01Z")).evidence.digest).not.toBe(reference)
  })

  it("does not mutate the input", () => {
    const input = { ...base(), exception: exception(iso(HOUR)), correlationId: "c" }
    const before = JSON.stringify(input)
    evaluateChangeApproval(input, now)
    expect(JSON.stringify(input)).toBe(before)
  })

  it("carries a canonical policy digest, so a same-version policy with other thresholds yields another evidence digest", () => {
    const loose = { ...DEFAULT_CHANGE_APPROVAL_POLICY, windows: DEFAULT_CHANGE_APPROVAL_POLICY.windows.map((w) => ({ ...w, threshold: w.threshold * 2 })) }
    const a = run({}, DEFAULT_CHANGE_APPROVAL_POLICY)
    const b = run({}, loose)
    expect(a.evidence.policyVersion).toBe(b.evidence.policyVersion)
    expect(a.evidence.policyDigest).toMatch(/^[0-9a-f]{64}$/)
    expect(a.evidence.policyDigest).not.toBe(b.evidence.policyDigest)
    expect(a.evidence.digest).not.toBe(b.evidence.digest)
    const { version, windows: w, exceptionMaxLifetimeSeconds } = DEFAULT_CHANGE_APPROVAL_POLICY
    const sorted = [...w].sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : 0))
    expect(a.evidence.policyDigest).toBe(createHash("sha256").update(canonicalJson({ version, windows: sorted, exceptionMaxLifetimeSeconds })).digest("hex"))
  })

  it("a policy with reordered windows has the same policyDigest", () => {
    const reordered = { ...DEFAULT_CHANGE_APPROVAL_POLICY, windows: [...DEFAULT_CHANGE_APPROVAL_POLICY.windows].reverse() }
    const a = run({}, DEFAULT_CHANGE_APPROVAL_POLICY)
    const b = run({}, reordered)
    expect(b.evidence.policyDigest).toBe(a.evidence.policyDigest)
  })

  it("an unexpected internal failure is R1 require-approval with an invalid-input:internal reason", () => {
    const spy = vi.spyOn(Date.prototype, "toISOString").mockImplementationOnce(() => { throw new Error("boom") })
    try {
      const result = run()
      expect(result).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.invalidInput })
      expect(result.reasons).toContain("invalid-input:internal")
    } finally {
      spy.mockRestore()
    }
  })

  it("pins a known digest and recomputes it from the evidence body", () => {
    const result = run({ correlationId: "corr-1" })
    expect(result.evidence.digest).toBe("e09195574e47dc3e34f61173e754bc70ceae46e007d6cbd9e7555481c4ee3477")
    const { digest, ...rest } = result.evidence
    const body = {
      baseDecision: rest.baseDecision, correlationId: rest.correlationId, decision: result.decision, exceptionOutcome: rest.exceptionOutcome,
      inputs: rest.inputs, policyDigest: rest.policyDigest, policyVersion: rest.policyVersion, reasons: result.reasons, ruleId: rest.ruleId, sloEvidenceDigest: rest.sloEvidenceDigest,
    }
    expect(createHash("sha256").update(canonicalJson(body)).digest("hex")).toBe(digest)
  })
})

describe("with real evaluateSlo output", () => {
  const def = { objective: 0.999, windowSeconds: 3600, freshnessSeconds: 60, atRiskBudgetRemaining: 0.25 }
  const obs = { goodEvents: 9992, totalEvents: 10000, observedAt: "2026-12-09T00:00:00Z", windowCoveredSeconds: 3600 }

  it("an at-risk SLO needs approval for a medium change and freezes a critical high-risk one", () => {
    const slo = evaluateSlo(def, obs, now)
    expect(slo.state).toBe("at-risk")
    expect(run({ slo, tier: "standard", changeRisk: "medium" }).decision).toBe("require-approval")
    expect(run({ slo, tier: "critical", changeRisk: "high" }).decision).toBe("freeze")
  })

  it("a healthy SLO allows a low-risk change, and a stale one never does", () => {
    const healthy = evaluateSlo(def, { ...obs, goodEvents: 10000 }, now)
    expect(healthy.state).toBe("healthy")
    expect(run({ slo: healthy }).decision).toBe("allow")
    const stale = evaluateSlo(def, { ...obs, goodEvents: 10000, observedAt: "2026-12-08T23:00:00Z" }, now)
    expect(stale.state).toBe("stale")
    expect(run({ slo: stale })).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.noSignal })
  })
})

describe("review #112 hardening", () => {
  const frozen = { slo: sloFor("breached") }
  const fastBurn = () => windows({ "fast-page": [100, 100] })
  const validEx = () => exception(iso(HOUR))
  const proxyArray = (target: unknown[]) => new Proxy(target, { get(t, k, r) { if (k === "length" || k === "every" || k === "map" || k === "0") throw new Error("proxy"); return Reflect.get(t, k, r) } })
  const throwingIndex = (items: unknown[], index = 0) => Object.defineProperty([...items], index, { get() { throw new Error("idx") } })
  const winPolicy = (windows: unknown, extra: Record<string, unknown> = {}) => ({ version: "p/1", windows, exceptionMaxLifetimeSeconds: 3600, ...extra })
  const expectR1 = (fn: () => ReturnType<typeof evaluateChangeApproval>) => {
    let r!: ReturnType<typeof evaluateChangeApproval>
    expect(() => { r = fn() }).not.toThrow()
    expect(r).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.invalidInput })
  }

  it("reads every policy field exactly once (no check/use split) and uses the snapshot", () => {
    const reads: Record<string, number> = {}
    const counted = (obj: Record<string, unknown>, tag: string) => {
      const out: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(obj)) Object.defineProperty(out, k, { enumerable: true, get() { reads[`${tag}.${k}`] = (reads[`${tag}.${k}`] ?? 0) + 1; return reads[`${tag}.${k}`] === 1 ? v : k === "threshold" ? 1e9 : NaN } })
      return out
    }
    const policy = counted({ version: "p/1", exceptionMaxLifetimeSeconds: 3600, windows: DEFAULT_CHANGE_APPROVAL_POLICY.windows.map((w, n) => counted({ ...w }, `w${n}`)) }, "policy")
    const result = run({ burnWindows: fastBurn() }, policy)
    expect(result).toMatchObject({ decision: "freeze", ruleId: RULE_IDS.freezeBudgetExhausted })
    expect(Object.keys(reads).length).toBe(3 + 3 * 5)
    expect(Object.values(reads).every((n) => n === 1)).toBe(true)
  })

  it("reads each slo, window and exception field exactly once", () => {
    const reads: Record<string, number> = {}
    const counted = (obj: Record<string, unknown>, tag: string) => {
      const out: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(obj)) Object.defineProperty(out, k, { enumerable: true, get() { reads[`${tag}.${k}`] = (reads[`${tag}.${k}`] ?? 0) + 1; return reads[`${tag}.${k}`] === 1 ? v : NaN } })
      return out
    }
    const result = evaluateChangeApproval(
      counted({ slo: counted({ ...sloFor("breached") }, "slo"), burnWindows: windows().map((w, n) => counted({ ...w }, `bw${n}`)), tier: "standard", changeRisk: "low", exception: counted(validEx(), "ex"), correlationId: "c", sloEvidenceDigest: "a".repeat(64) }, "in"),
      now,
    )
    expect(result.evidence.exceptionOutcome).toBe("applied")
    expect(Object.values(reads).length).toBeGreaterThan(20)
    expect(Object.values(reads).every((n) => n === 1)).toBe(true)
  })

  it("ignores a `policy` key inside the evaluated input (policy is a separate trusted argument)", () => {
    const lax = { ...DEFAULT_CHANGE_APPROVAL_POLICY, windows: DEFAULT_CHANGE_APPROVAL_POLICY.windows.map((w) => ({ ...w, threshold: 1e9 })) }
    expect(run({ policy: lax, burnWindows: fastBurn() })).toMatchObject({ decision: "freeze", ruleId: RULE_IDS.freezeBudgetExhausted })
    expect(run({ policy: { garbage: true } }).decision).toBe("allow")
  })

  it.each([
    ["policy.windows proxy that throws", winPolicy(proxyArray([...DEFAULT_CHANGE_APPROVAL_POLICY.windows]))],
    ["policy.windows throwing index", winPolicy(throwingIndex([...DEFAULT_CHANGE_APPROVAL_POLICY.windows]))],
    ["policy getter throws", Object.defineProperty({ version: "p/1", exceptionMaxLifetimeSeconds: 1 }, "windows", { get() { throw new Error("x") } })],
    ["policy window getter throws", winPolicy([Object.defineProperty({ severity: "page", threshold: 1, longSeconds: 10, shortSeconds: 1 }, "name", { get() { throw new Error("x") } })])],
    ["non-object policy", "p"],
    ["null policy", null],
    ["inherited-only policy", Object.create(DEFAULT_CHANGE_APPROVAL_POLICY)],
    ["no page window", winPolicy([{ name: "t", severity: "ticket", threshold: 1, longSeconds: 10, shortSeconds: 1 }])],
    ["threshold 0", winPolicy([{ name: "p", severity: "page", threshold: 0, longSeconds: 10, shortSeconds: 1 }])],
    ["threshold negative", winPolicy([{ name: "p", severity: "page", threshold: -1, longSeconds: 10, shortSeconds: 1 }])],
    ["threshold NaN", winPolicy([{ name: "p", severity: "page", threshold: NaN, longSeconds: 10, shortSeconds: 1 }])],
    ["threshold Infinity", winPolicy([{ name: "p", severity: "page", threshold: Infinity, longSeconds: 10, shortSeconds: 1 }])],
    ["cap NaN", { ...DEFAULT_CHANGE_APPROVAL_POLICY, exceptionMaxLifetimeSeconds: NaN }],
    ["cap Infinity", { ...DEFAULT_CHANGE_APPROVAL_POLICY, exceptionMaxLifetimeSeconds: Infinity }],
    ["cap 0", { ...DEFAULT_CHANGE_APPROVAL_POLICY, exceptionMaxLifetimeSeconds: 0 }],
    ["cap above the 24h ceiling", { ...DEFAULT_CHANGE_APPROVAL_POLICY, exceptionMaxLifetimeSeconds: 86401 }],
    ["cap 1e308", { ...DEFAULT_CHANGE_APPROVAL_POLICY, exceptionMaxLifetimeSeconds: 1e308 }],
  ])("invalid trusted policy fails closed: %s", (_label, policy) => {
    expectR1(() => run({}, policy))
    expectR1(() => run({ ...frozen, exception: validEx() }, policy))
  })

  it("accepts a policy cap exactly at the 24h ceiling", () => {
    expect(run({}, { ...DEFAULT_CHANGE_APPROVAL_POLICY, exceptionMaxLifetimeSeconds: 86400 }).decision).toBe("allow")
  })

  it.each([
    ["slo.reasons proxy", { slo: { ...sloFor("healthy"), reasons: proxyArray([]) } }],
    ["slo.reasons throwing index", { slo: { ...sloFor("healthy"), reasons: throwingIndex(["a"]) } }],
    ["burnWindows proxy", { burnWindows: proxyArray(windows()) }],
    ["burnWindows throwing index", { burnWindows: throwingIndex(windows(), 2) }],
    ["slo.state getter throws", { slo: Object.defineProperty({ ...sloFor("healthy") }, "state", { get() { throw new Error("x") } }) }],
    ["window name getter throws", { burnWindows: windows().map((w, n) => (n === 0 ? Object.defineProperty({ ...w }, "name", { get() { throw new Error("x") } }) : w)) }],
    ["exception proxy-as-object", { exception: new Proxy({}, { get() { throw new Error("x") }, getOwnPropertyDescriptor() { throw new Error("x") } }) }],
  ])("never throws: %s", (label, patch) => {
    const result = (() => { let r!: ReturnType<typeof evaluateChangeApproval>; expect(() => { r = run(patch) }).not.toThrow(); return r })()
    if (label.startsWith("exception")) expect(result).toMatchObject({ decision: "allow", ruleId: RULE_IDS.healthyAllow })
    else expect(result).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.invalidInput })
  })

  it("never throws for a revoked proxy input or a throwing clock object", () => {
    const { proxy, revoke } = Proxy.revocable({}, {})
    revoke()
    expectR1(() => evaluateChangeApproval(proxy, now))
    expectR1(() => evaluateChangeApproval(base(), { getTime() { throw new Error("x") } } as unknown as Date))
  })

  it.each([
    ["burnRate inconsistent with the remaining budget", { burnRate: 50 }],
    ["burnRate 0.5 but remaining 0.4", { errorBudgetRemaining: 0.4 }],
    ["attainment null", { attainment: null }],
    ["burnRate null", { burnRate: null }],
    ["remaining above 1", { errorBudgetRemaining: 5, burnRate: -4 }],
    ["remaining null", { errorBudgetRemaining: null }],
    ["attainment above 1", { attainment: 5, errorBudgetRemaining: 1, burnRate: 0 }],
    ["attainment negative", { attainment: -0.5, errorBudgetRemaining: 1, burnRate: 0 }],
  ])("a healthy claim is inconsistent and fails closed: %s", (_label, patch) => {
    const result = run({ slo: { ...sloFor("healthy"), ...patch } })
    expect(result).toMatchObject({ decision: "require-approval", ruleId: RULE_IDS.invalidInput })
    expect(result.reasons).toContain("invalid-input:slo")
  })

  it("real evaluateSlo healthy output satisfies the consistency identity", () => {
    const def = { objective: 0.999, windowSeconds: 3600, freshnessSeconds: 60, atRiskBudgetRemaining: 0.25 }
    const healthy = evaluateSlo(def, { goodEvents: 9999, totalEvents: 10000, observedAt: "2026-12-09T00:00:00Z", windowCoveredSeconds: 3600 }, now)
    expect(healthy.state).toBe("healthy")
    expect(run({ slo: healthy }).decision).toBe("allow")
  })

  it("ignores inherited (prototype) fields of the input, slo, windows and exception", () => {
    expectR1(() => evaluateChangeApproval(Object.create(base()), now))
    expectR1(() => run({ slo: Object.create(sloFor("healthy")) }))
    expectR1(() => run({ burnWindows: windows().map((w) => Object.create(w)) }))
    expect(run({ ...frozen, exception: Object.create(validEx()) }).evidence.exceptionOutcome).toBe("malformed")
  })

  it("is not influenced by a polluted Object.prototype", () => {
    const proto = Object.prototype as Record<string, unknown>
    try {
      proto.tier = "critical"
      proto.exception = validEx()
      proto.policy = winPolicy([{ name: "x", severity: "page", threshold: 1e9, longSeconds: 10, shortSeconds: 1 }])
      const noTier = { ...base() } as Record<string, unknown>
      delete noTier.tier
      expectR1(() => evaluateChangeApproval(noTier, now))
      const result = run({ ...frozen })
      expect(result.decision).toBe("freeze")
      expect(result.evidence.exceptionOutcome).toBe("none")
    } finally {
      delete proto.tier
      delete proto.exception
      delete proto.policy
    }
  })
})
