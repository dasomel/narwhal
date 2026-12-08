/**
 * Pure change-approval gate: SLO result + multi-window burn rates + service tier + change risk -> allow | require-approval | freeze,
 * with a deterministic evidence record. No clock reads (the caller passes `now`), no I/O, never throws.
 *
 * D-112-GATE: SLO calculation (slo.ts) and governance (this file) stay separate; this file only consumes an SloResult. It decides
 * whether a change needs approval; it does not consume or record approvals (approval-ledger.ts / tuning-approval.ts do that, and
 * wiring them is a later slice). Rules are evaluated top to bottom and the first match wins; each carries a ruleId.
 * D-112-FAIL-CLOSED: absent, stale, malformed or inconsistent data never yields "allow". Malformed input is require-approval
 * ("invalid-input"), not freeze, so a bad payload does not block P0 work outright. Cost: an operator approves around a bad feed.
 * D-112-BOUNDARY: a window fires when BOTH its long and short burn are >= threshold (Google SRE Workbook, "Alerting on SLOs",
 * Table 5-8: the long window shows the budget loss is significant, the short one that it is still happening). `>=` rather than `>`
 * is this gate's own conservative choice: burn 1.0 means the budget is exactly consumed at window end. slo.ts reaches at-risk at
 * burn 1.0 only when atRiskBudgetRemaining > 0 (remaining 0 < threshold), and its burnRate is whole-window, not multi-window, so
 * nothing is inherited from it. Cost: one tie value is stricter than the workbook's `>` alert expression.
 * D-112-COVERAGE: burnWindows must cover exactly the policy's windows (same names and durations, no duplicates); a missing window
 * is missing data, so it is invalid-input rather than "assumed quiet". Cost: callers must send every window.
 * D-112-EXCEPTION: an exception only lowers freeze to require-approval, never to allow. It must carry approvalId, actor, reason and
 * a strict RFC3339 expiresAt strictly after `now` and at most policy.exceptionMaxLifetimeSeconds ahead (the exception has no
 * issuedAt, so the cap bounds the remaining validity). A bad exception is ignored and the reason recorded. Cost: an expired waiver
 * re-freezes immediately. Escape hatch: raise the cap in the policy.
 * D-112-TRUSTED-POLICY: the policy is a separate, trusted argument (default DEFAULT_CHANGE_APPROVAL_POLICY), never a field of the
 * evaluated input, so a payload cannot choose its own thresholds. It is still validated (at least one page window, finite positive
 * thresholds, exception cap finite, > 0 and <= MAX_EXCEPTION_LIFETIME_SECONDS) and copied once into a frozen plain snapshot; only
 * that snapshot is used afterwards, so a getter or Proxy cannot answer differently between check and use (no TOCTOU). Every input
 * field is likewise read exactly once, and own properties only (Object.hasOwn), so prototype pollution is ignored. Cost: a deployment
 * that wants other thresholds passes its own reviewed policy from code. The evidence carries a canonical policyDigest so two
 * policies with the same version string but different numbers never share an evidence digest.
 * D-112-POLICY: thresholds are policy constants, not hard-coded. The defaults below are the Workbook's 99.9% SLO example; whether
 * they fit other SLO levels is unverified, so each deployment should review them.
 */

import { createHash } from "node:crypto"

import { canonicalJson } from "../kisa-policy-canonical.mjs"

import { SLO_STATES, strictTimestamp, type SloState } from "./slo"

export const CHANGE_DECISIONS = ["allow", "require-approval", "freeze"] as const
export type ChangeDecision = (typeof CHANGE_DECISIONS)[number]
export const SERVICE_TIERS = ["critical", "standard", "low"] as const
export type ServiceTier = (typeof SERVICE_TIERS)[number]
export const CHANGE_RISKS = ["low", "medium", "high"] as const
export type ChangeRisk = (typeof CHANGE_RISKS)[number]
export type BurnSeverity = "page" | "ticket"

export interface BurnWindowPolicy {
  name: string
  severity: BurnSeverity
  threshold: number
  longSeconds: number
  shortSeconds: number
}

export interface ChangeApprovalPolicy {
  version: string
  windows: readonly BurnWindowPolicy[]
  exceptionMaxLifetimeSeconds: number
}

/** Hard ceiling for any policy's exception lifetime cap: a waiver of a freeze never outlives a day. */
export const MAX_EXCEPTION_LIFETIME_SECONDS = 86400

/** Source: Google SRE Workbook "Alerting on SLOs" Table 5-8 (99.9% SLO: 14.4x 1h/5m 2% page, 6x 6h/30m 5% page, 1x 3d/6h 10% ticket). */
export const DEFAULT_CHANGE_APPROVAL_POLICY: ChangeApprovalPolicy = Object.freeze({
  version: "change-approval-policy/1",
  windows: Object.freeze([
    Object.freeze({ name: "fast-page", severity: "page", threshold: 14.4, longSeconds: 3600, shortSeconds: 300 }),
    Object.freeze({ name: "slow-page", severity: "page", threshold: 6, longSeconds: 21600, shortSeconds: 1800 }),
    Object.freeze({ name: "ticket", severity: "ticket", threshold: 1, longSeconds: 259200, shortSeconds: 21600 }),
  ] as const),
  exceptionMaxLifetimeSeconds: MAX_EXCEPTION_LIFETIME_SECONDS,
})

export interface BurnWindowInput {
  name: string
  longSeconds: number
  shortSeconds: number
  burnLong: number
  burnShort: number
}

export interface ChangeException {
  approvalId: string
  actor: string
  reason: string
  expiresAt: string
}

export interface ChangeApprovalInput {
  slo: unknown
  sloEvidenceDigest?: string
  burnWindows: readonly BurnWindowInput[]
  tier: ServiceTier
  changeRisk: ChangeRisk
  exception?: ChangeException
  correlationId?: string
}

export type ExceptionOutcome = "none" | "not-needed" | "applied" | "expired" | "malformed" | "lifetime-exceeded"

export interface ChangeApprovalEvidence {
  policyVersion: string | null
  policyDigest: string | null
  ruleId: string
  baseDecision: ChangeDecision
  exceptionOutcome: ExceptionOutcome
  correlationId: string | null
  sloEvidenceDigest: string | null
  inputs: Record<string, unknown>
  digest: string
}

export interface ChangeApprovalResult {
  decision: ChangeDecision
  ruleId: string
  reasons: string[]
  evidence: ChangeApprovalEvidence
}

export const RULE_IDS = {
  invalidInput: "R1-invalid-input",
  freezeBudgetExhausted: "R2-freeze-breached-or-page-burn",
  noSignal: "R3-require-approval-no-slo-signal",
  freezeCriticalHighRisk: "R4a-freeze-critical-high-risk-under-pressure",
  pressure: "R4b-require-approval-under-pressure",
  healthyHighRisk: "R5a-require-approval-healthy-high-risk",
  healthyMediumCritical: "R5b-require-approval-healthy-medium-risk-critical",
  healthyAllow: "R5c-allow-healthy-low-impact",
} as const

const DIGEST_RE = /^[0-9a-f]{64}$/
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$/
const MAX_TEXT = 128
const MAX_REASON = 512

function finite(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value)
}

function oneOf<T extends string>(list: readonly T[], value: unknown): value is T {
  return typeof value === "string" && (list as readonly string[]).includes(value)
}

function text(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= max && value.trim() === value
}

/** Reads own fields once; null for non-objects and for getters/Proxy traps that throw (untrusted input). Inherited fields are ignored. */
function pick(input: unknown, fields: readonly string[]): Record<string, unknown> | null {
  if (typeof input !== "object" || input === null) return null
  try {
    const out: Record<string, unknown> = {}
    for (const field of fields) out[field] = Object.hasOwn(input, field) ? (input as Record<string, unknown>)[field] : undefined
    return out
  } catch {
    return null
  }
}

/** Copies an array's elements once into a plain array; null when it is not an array, too long, or any read throws. */
function plainArray(raw: unknown, max: number): unknown[] | null {
  try {
    if (!Array.isArray(raw)) return null
    const length = raw.length
    if (!Number.isSafeInteger(length) || length > max) return null
    const out: unknown[] = []
    for (let k = 0; k < length; k++) out.push(raw[k])
    return out
  } catch {
    return null
  }
}

/** Validates a policy into a deep frozen plain snapshot, or null. Nothing reads the original again. */
function snapshotPolicy(policy: unknown): ChangeApprovalPolicy | null {
  const p = pick(policy, ["version", "windows", "exceptionMaxLifetimeSeconds"])
  if (p === null || typeof p.version !== "string" || !VERSION_RE.test(p.version)) return null
  const cap = p.exceptionMaxLifetimeSeconds
  if (!finite(cap) || !(cap > 0 && cap <= MAX_EXCEPTION_LIFETIME_SECONDS)) return null
  const raw = plainArray(p.windows, 16)
  if (raw === null || raw.length === 0) return null
  const names = new Set<string>()
  const windows: BurnWindowPolicy[] = []
  for (const item of raw) {
    const w = pick(item, ["name", "severity", "threshold", "longSeconds", "shortSeconds"])
    if (w === null || !text(w.name, MAX_TEXT) || names.has(w.name)) return null
    names.add(w.name)
    if (w.severity !== "page" && w.severity !== "ticket") return null
    if (!finite(w.threshold) || !(w.threshold > 0)) return null
    const { longSeconds, shortSeconds } = w
    if (typeof longSeconds !== "number" || typeof shortSeconds !== "number") return null
    if (!Number.isSafeInteger(longSeconds) || !Number.isSafeInteger(shortSeconds) || !(shortSeconds > 0 && longSeconds > shortSeconds)) return null
    windows.push(Object.freeze({ name: w.name, severity: w.severity, threshold: w.threshold, longSeconds, shortSeconds }))
  }
  if (!windows.some((w) => w.severity === "page")) return null
  return Object.freeze({ version: p.version, windows: Object.freeze(windows), exceptionMaxLifetimeSeconds: cap })
}

interface SloSnapshot {
  state: SloState | null
  attainment: number | null
  errorBudgetRemaining: number | null
  burnRate: number | null
  reasons: string[] | null
}

function parseSlo(raw: unknown, errors: Set<string>): SloSnapshot {
  const bad: SloSnapshot = { state: null, attainment: null, errorBudgetRemaining: null, burnRate: null, reasons: null }
  const s = pick(raw, ["state", "attainment", "errorBudgetRemaining", "burnRate", "reasons"])
  if (s === null || !oneOf(SLO_STATES, s.state)) {
    errors.add("slo")
    return bad
  }
  const metric = (value: unknown, nonNegative: boolean): number | null => {
    if (value === null) return null
    if (finite(value) && (!nonNegative || value >= 0)) return value
    errors.add("slo")
    return null
  }
  const attainment = metric(s.attainment, false)
  const errorBudgetRemaining = metric(s.errorBudgetRemaining, false)
  const burnRate = metric(s.burnRate, true)
  let reasons: string[] | null = null
  const list = plainArray(s.reasons, 32)
  if (list !== null && list.every((r) => text(r, MAX_TEXT))) reasons = list as string[]
  else errors.add("slo")
  // A "healthy" claim must be complete and self-consistent, or it is forged or truncated; never allow on it.
  // slo.ts computes burnRate = (1 - attainment) / (1 - objective) and errorBudgetRemaining = 1 - burnRate (slo.ts:125-126), so
  // burnRate + errorBudgetRemaining = 1 for every SloResult it emits; healthy additionally means remaining >= 0, and burnRate >= 0
  // (checked above) bounds remaining <= 1.
  if (s.state === "healthy") {
    const consistent =
      attainment !== null && attainment >= 0 && attainment <= 1 && burnRate !== null && errorBudgetRemaining !== null &&
      errorBudgetRemaining >= 0 && errorBudgetRemaining <= 1 &&
      Math.abs(burnRate + errorBudgetRemaining - 1) < 1e-9
    if (!consistent) errors.add("slo")
  }
  return { state: s.state, attainment, errorBudgetRemaining, burnRate, reasons }
}

interface WindowSnapshot {
  name: string
  longSeconds: number
  shortSeconds: number
  burnLong: number | null
  burnShort: number | null
}

function parseWindows(raw: unknown, policy: ChangeApprovalPolicy, errors: Set<string>): WindowSnapshot[] {
  const byName = new Map<string, WindowSnapshot>()
  const items = plainArray(raw, 16)
  if (items === null || items.length === 0) {
    errors.add("burn-windows")
  } else {
    for (const item of items) {
      const w = pick(item, ["name", "longSeconds", "shortSeconds", "burnLong", "burnShort"])
      const rule = w === null ? undefined : policy.windows.find((p) => p.name === w.name)
      if (w === null || rule === undefined) {
        errors.add("burn-window-unknown")
        continue
      }
      if (byName.has(rule.name)) errors.add(`burn-window-duplicate:${rule.name}`)
      if (w.longSeconds !== rule.longSeconds || w.shortSeconds !== rule.shortSeconds) errors.add(`burn-window-mismatch:${rule.name}`)
      const ok = finite(w.burnLong) && w.burnLong >= 0 && finite(w.burnShort) && w.burnShort >= 0
      if (!ok) errors.add(`burn-invalid:${rule.name}`)
      byName.set(rule.name, {
        name: rule.name,
        longSeconds: rule.longSeconds,
        shortSeconds: rule.shortSeconds,
        burnLong: ok ? (w.burnLong as number) : null,
        burnShort: ok ? (w.burnShort as number) : null,
      })
    }
  }
  for (const rule of policy.windows) if (!byName.has(rule.name)) errors.add(`burn-window-missing:${rule.name}`)
  return policy.windows.flatMap((rule) => byName.get(rule.name) ?? [])
}

interface ExceptionSnapshot {
  approvalId: string
  actor: string
  reason: string
  expiresAt: string
}

/** Exception problems never invalidate the input; they only mean the exception is ignored. */
function parseException(raw: unknown): ExceptionSnapshot | "malformed" | null {
  if (raw === undefined || raw === null) return null
  const e = pick(raw, ["approvalId", "actor", "reason", "expiresAt"])
  if (e === null || !text(e.approvalId, MAX_TEXT) || !text(e.actor, MAX_TEXT) || !text(e.reason, MAX_REASON) || strictTimestamp(e.expiresAt) === null) {
    return "malformed"
  }
  return { approvalId: e.approvalId, actor: e.actor, reason: e.reason, expiresAt: e.expiresAt as string }
}

function exceptionOutcome(exception: ExceptionSnapshot | "malformed" | null, nowMs: number | null, maxLifetimeSeconds: number): ExceptionOutcome {
  if (exception === null) return "none"
  if (exception === "malformed" || nowMs === null) return "malformed"
  const expires = strictTimestamp(exception.expiresAt) as number
  if (!(expires > nowMs)) return "expired"
  if (expires - nowMs > maxLifetimeSeconds * 1000) return "lifetime-exceeded"
  return "applied"
}

interface BaseDecision {
  decision: ChangeDecision
  ruleId: string
  reasons: string[]
}

function decideBase(state: SloState, page: boolean, ticket: boolean, tier: ServiceTier, risk: ChangeRisk): BaseDecision {
  if (state === "breached" || page) {
    return { decision: "freeze", ruleId: RULE_IDS.freezeBudgetExhausted, reasons: [state === "breached" ? "slo-breached" : "page-burn"] }
  }
  if (state === "no-data" || state === "stale" || state === "invalid") {
    return { decision: "require-approval", ruleId: RULE_IDS.noSignal, reasons: [`slo-${state}`] }
  }
  if (state === "at-risk" || ticket) {
    const reasons = [state === "at-risk" ? "slo-at-risk" : "ticket-burn"]
    return tier === "critical" && risk === "high"
      ? { decision: "freeze", ruleId: RULE_IDS.freezeCriticalHighRisk, reasons }
      : { decision: "require-approval", ruleId: RULE_IDS.pressure, reasons }
  }
  if (risk === "high") return { decision: "require-approval", ruleId: RULE_IDS.healthyHighRisk, reasons: ["healthy-high-risk"] }
  if (risk === "medium" && tier === "critical") {
    return { decision: "require-approval", ruleId: RULE_IDS.healthyMediumCritical, reasons: ["healthy-medium-risk-critical-tier"] }
  }
  return { decision: "allow", ruleId: RULE_IDS.healthyAllow, reasons: ["healthy-low-impact"] }
}

/** Never throws: any unexpected failure (hostile getter, Proxy trap, revoked Proxy) is an input error, R1 require-approval. */
export function evaluateChangeApproval(input: unknown, now: Date, policy: unknown = DEFAULT_CHANGE_APPROVAL_POLICY): ChangeApprovalResult {
  try {
    return evaluate(input, now, policy)
  } catch {
    return evaluate(undefined, undefined as unknown as Date, undefined, true)
  }
}

function evaluate(input: unknown, now: Date, policyArg: unknown, internalFailure = false): ChangeApprovalResult {
  const errors = new Set<string>()
  if (internalFailure) errors.add("internal")
  const i = pick(input, ["slo", "sloEvidenceDigest", "burnWindows", "tier", "changeRisk", "exception", "correlationId"])
  if (i === null) errors.add("input")
  let nowMs: number | null = null
  try {
    nowMs = Date.prototype.getTime.call(now)
    if (!Number.isFinite(nowMs)) nowMs = null
  } catch {
    nowMs = null
  }
  if (nowMs === null) errors.add("clock")

  const policy = snapshotPolicy(policyArg)
  if (policy === null) errors.add("policy")

  const slo = parseSlo(i?.slo, errors)
  const windows = policy === null ? [] : parseWindows(i?.burnWindows, policy, errors)
  const tier = oneOf(SERVICE_TIERS, i?.tier) ? i.tier : null
  if (tier === null) errors.add("tier")
  const changeRisk = oneOf(CHANGE_RISKS, i?.changeRisk) ? i.changeRisk : null
  if (changeRisk === null) errors.add("change-risk")
  const sloEvidenceDigest =
    i?.sloEvidenceDigest === undefined ? null : typeof i.sloEvidenceDigest === "string" && DIGEST_RE.test(i.sloEvidenceDigest) ? i.sloEvidenceDigest : null
  if (i?.sloEvidenceDigest !== undefined && sloEvidenceDigest === null) errors.add("slo-evidence-digest")
  const correlationId = i?.correlationId === undefined ? null : text(i.correlationId, MAX_TEXT) ? i.correlationId : null
  if (i?.correlationId !== undefined && correlationId === null) errors.add("correlation-id")
  const exception = parseException(i?.exception)

  let page = false
  let ticket = false
  const reasons: string[] = []
  if (policy !== null && errors.size === 0) {
    for (const rule of policy.windows) {
      const w = windows.find((x) => x.name === rule.name)
      if (w && (w.burnLong as number) >= rule.threshold && (w.burnShort as number) >= rule.threshold) {
        reasons.push(`burn-firing:${rule.name}(${rule.severity})`)
        if (rule.severity === "page") page = true
        else ticket = true
      }
    }
  }

  let base: BaseDecision
  let outcome: ExceptionOutcome = "none"
  let decision: ChangeDecision
  if (errors.size > 0 || slo.state === null || tier === null || changeRisk === null || policy === null) {
    base = {
      decision: "require-approval",
      ruleId: RULE_IDS.invalidInput,
      reasons: ["invalid-input", ...[...errors].sort().map((e) => `invalid-input:${e}`)],
    }
    decision = base.decision
  } else {
    base = decideBase(slo.state, page, ticket, tier, changeRisk)
    decision = base.decision
    if (base.decision === "freeze") {
      outcome = exceptionOutcome(exception, nowMs, policy.exceptionMaxLifetimeSeconds)
      if (outcome === "applied") {
        decision = "require-approval"
        reasons.push(`exception-applied:${(exception as ExceptionSnapshot).approvalId}`)
      } else if (outcome !== "none") {
        reasons.push(`exception-ignored:${outcome}`)
      }
    } else if (exception !== null) {
      outcome = "not-needed"
    }
  }
  const allReasons = [...base.reasons, ...reasons]

  const inputs = {
    burnWindows: windows,
    changeRisk,
    evaluatedAt: nowMs === null ? null : new Date(nowMs).toISOString(),
    exception: exception === null || exception === "malformed" ? exception : { ...exception },
    slo,
    tier,
  }
  const policyVersion = policy === null ? null : policy.version
  const policyDigest = policy === null ? null : createHash("sha256").update(canonicalJson({ ...policy, windows: [...policy.windows].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) })).digest("hex")
  const body = {
    baseDecision: base.decision,
    correlationId,
    decision,
    exceptionOutcome: outcome,
    inputs,
    policyDigest,
    policyVersion,
    reasons: allReasons,
    ruleId: base.ruleId,
    sloEvidenceDigest,
  }
  const digest = createHash("sha256").update(canonicalJson(body)).digest("hex")
  return {
    decision,
    ruleId: base.ruleId,
    reasons: allReasons,
    evidence: { policyVersion, policyDigest, ruleId: base.ruleId, baseDecision: base.decision, exceptionOutcome: outcome, correlationId, sloEvidenceDigest, inputs, digest },
  }
}
