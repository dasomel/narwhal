/** Pure SLO attainment and error budget domain rules. */

import { createHash } from "node:crypto"

import { canonicalJson } from "../kisa-policy-canonical.mjs"

export const SLO_STATES = ["healthy", "at-risk", "breached", "no-data", "stale", "invalid"] as const
export type SloState = (typeof SLO_STATES)[number]

// D-366-SLO-EVIDENCE: schemaVersion/policyVersion are optional on the type so existing unversioned definitions keep evaluating,
// but the evidence export requires both and a half-set or malformed pair is invalid. Cost: legacy defs cannot be exported as
// evidence. Escape hatch: make both required once every definition author supplies them.
export const SLO_SCHEMA_VERSION = "slo/1"
const POLICY_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/

export interface SloDefinition {
  schemaVersion?: string
  policyVersion?: string
  objective: number
  windowSeconds: number
  freshnessSeconds: number
  atRiskBudgetRemaining: number
}

export interface SloSource {
  kind: string
  query?: string
}

export interface SloObservation {
  source?: SloSource
  goodEvents: number
  totalEvents: number
  observedAt: string
  windowCoveredSeconds: number
}

export interface SloResult {
  state: SloState
  attainment: number | null
  errorBudgetRemaining: number | null
  burnRate: number | null
  reasons: string[]
}

function finite(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value)
}

function snapshot(input: unknown, fields: readonly string[]): Record<string, unknown> {
  if (typeof input !== "object" || input === null) return {}
  const result: Record<string, unknown> = {}
  for (const field of fields) result[field] = (input as Record<string, unknown>)[field]
  return result
}

export function strictTimestamp(value: unknown): number | null {
  if (typeof value !== "string") return null
  const match = /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d+))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value)
  if (!match || match[0] !== value) return null
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number)
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const monthLength = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]
  if (day > monthLength) return null
  // D1: Mirror policy's calendar/offset checks without lenient parsing; costs explicit UTC construction. Relax only with a timestamp contract.
  const date = new Date(0)
  date.setUTCFullYear(year, month - 1, day)
  date.setUTCHours(hour, minute, second, 0)
  const zone = match[8]
  const offset = zone === "Z" ? 0 : (Number(zone.slice(1, 3)) * 60 + Number(zone.slice(4))) * (zone[0] === "+" ? 1 : -1)
  return date.getTime() + Number(`0.${match[7] ?? "0"}`) * 1000 - offset * 60000
}

function validVersions(schemaVersion: unknown, policyVersion: unknown): boolean {
  return schemaVersion === SLO_SCHEMA_VERSION && typeof policyVersion === "string" && POLICY_VERSION_RE.test(policyVersion)
}

export function evaluateSlo(def: unknown, obs: unknown, now: Date): SloResult {
  const empty = (state: SloState, reason: string): SloResult => ({
    state, attainment: null, errorBudgetRemaining: null, burnRate: null, reasons: [reason],
  })
  let definition: Record<string, unknown>
  let currentTime: number
  // D2: Snapshot getters once and fail closed; costs unavailable evidence. Accept richer inputs only with a revised validation contract.
  try {
    definition = snapshot(def, ["objective", "windowSeconds", "freshnessSeconds", "atRiskBudgetRemaining", "schemaVersion", "policyVersion"])
    currentTime = Date.prototype.getTime.call(now)
  } catch {
    return empty("invalid", "invalid-definition-or-clock")
  }
  const { objective, windowSeconds, freshnessSeconds, atRiskBudgetRemaining } = definition
  if (
    (definition.schemaVersion !== undefined || definition.policyVersion !== undefined) &&
    !validVersions(definition.schemaVersion, definition.policyVersion)
  ) return empty("invalid", "invalid-definition-version")
  if (
    !finite(objective) || !(objective > 0 && objective < 1) ||
    !finite(windowSeconds) || !Number.isSafeInteger(windowSeconds) || !(windowSeconds > 0 && windowSeconds <= 366 * 86400) ||
    !finite(freshnessSeconds) || !Number.isSafeInteger(freshnessSeconds) || !(freshnessSeconds > 0) ||
    !finite(atRiskBudgetRemaining) || !(atRiskBudgetRemaining >= 0 && atRiskBudgetRemaining <= 1) ||
    !finite(currentTime)
  ) return empty("invalid", "invalid-definition-or-clock")
  let observation: Record<string, unknown>
  try {
    observation = snapshot(obs, ["goodEvents", "totalEvents", "observedAt", "windowCoveredSeconds"])
  } catch {
    return empty("no-data", "malformed-observation")
  }
  const { goodEvents, totalEvents, observedAt, windowCoveredSeconds } = observation
  const timestamp = strictTimestamp(observedAt)
  // D4: Reject rounded event counts before ratios; costs unavailable metrics. Use bigint inputs if larger counts are required.
  if ([goodEvents, totalEvents].some((count) => finite(count) && Math.abs(count) > Number.MAX_SAFE_INTEGER)) {
    return empty("no-data", "unsafe-event-counts")
  }
  if (
    !finite(goodEvents) || !Number.isSafeInteger(goodEvents) || !(goodEvents >= 0) ||
    !finite(totalEvents) || !Number.isSafeInteger(totalEvents) || !(totalEvents >= 0) || goodEvents > totalEvents ||
    !finite(windowCoveredSeconds) || !(windowCoveredSeconds >= 0) ||
    timestamp === null || timestamp - currentTime > 60000
  ) return empty("no-data", "malformed-observation")
  const stale = currentTime - timestamp > freshnessSeconds * 1000
  if (totalEvents === 0) return empty(stale ? "stale" : "no-data", stale ? "stale-observation" : "zero-traffic")
  const attainment = goodEvents / totalEvents
  // D3: Exact attainment equality consumes exactly one budget; costs an equality branch. Revise only with numeric boundary semantics.
  const burnRate = attainment === objective ? 1 : (1 - attainment) / (1 - objective)
  const errorBudgetRemaining = 1 - burnRate
  const state = errorBudgetRemaining < 0 ? "breached" : errorBudgetRemaining < atRiskBudgetRemaining ? "at-risk" : "healthy"
  const metrics = { attainment, errorBudgetRemaining, burnRate }
  if (stale) return { ...metrics, state: "stale", reasons: ["stale-observation"] }
  if (windowCoveredSeconds < windowSeconds && state === "healthy") {
    return { ...metrics, state: "no-data", reasons: ["partial-window"] }
  }
  return { ...metrics, state, reasons: [] }
}

function sourceOf(value: unknown): { kind: string; query?: string } | null {
  if (typeof value !== "object" || value === null) return null
  const { kind, query } = value as Record<string, unknown>
  if (typeof kind !== "string" || kind.length === 0 || kind.length > 64) return null
  if (query === undefined) return { kind }
  return typeof query === "string" && query.length <= 2048 ? { kind, query } : null
}

/**
 * Deterministic evidence record for an SLO: sorted keys, no clock reads (the caller passes evaluatedAt), and an
 * evidenceDigest of the canonical JSON without the digest field. The export evaluates the SLO itself from the definition and
 * observation at evaluatedAt, so state, time and data cannot disagree.
 * D-366-SLO-EVIDENCE: no caller-supplied result is trusted (a forged "healthy" is impossible). An unversioned definition
 * exports as "invalid"; an evaluatedAt that is not strict RFC3339 fails closed as state "invalid" with reason
 * "invalid-evaluated-at" and evaluatedAt null (no throw, so a batch export still produces a digest-carrying record). Cost: an
 * unversioned definition or a bad timestamp cannot produce usable evidence. Escape hatch: version the definition, fix the clock.
 * D-366-CANONICAL: reuses canonicalJson (kisa-policy-canonical); it is only fed the plain body built below (finite numbers,
 * strings, null, string arrays, one source object), so bigint/function/cycle inputs cannot reach it.
 * source.query is exported verbatim (up to 2048 chars): the author must not put secrets in it.
 */
export function buildSloEvidenceExport(def: unknown, obs: unknown, evaluatedAt: string): string {
  // Snapshot getters once; evaluateSlo and the export then read the same plain values.
  let d: Record<string, unknown>
  let o: Record<string, unknown>
  try {
    d = snapshot(def, ["schemaVersion", "policyVersion", "objective", "windowSeconds", "freshnessSeconds", "atRiskBudgetRemaining"])
    o = snapshot(obs, ["source", "goodEvents", "totalEvents", "observedAt", "windowCoveredSeconds"])
  } catch {
    d = {}
    o = {}
  }
  const evaluatedMs = strictTimestamp(evaluatedAt)
  const versioned = validVersions(d.schemaVersion, d.policyVersion)
  const result = evaluatedMs === null ? null : evaluateSlo(d, o, new Date(evaluatedMs))
  const state: SloState = result === null || !versioned ? "invalid" : result.state
  const reasons = new Set<string>(result?.reasons.filter((reason): reason is string => typeof reason === "string"))
  if (result === null) reasons.add("invalid-evaluated-at")
  if (!versioned) reasons.add("invalid-definition-version")
  const events = finite(o.goodEvents) && finite(o.totalEvents) ? { good: o.goodEvents, total: o.totalEvents } : null
  const num = (value: unknown) => (finite(value) ? value : null)
  const body = {
    attainment: num(result?.attainment),
    burnRate: num(result?.burnRate),
    definition: {
      atRiskBudgetRemaining: num(d.atRiskBudgetRemaining),
      freshnessSeconds: num(d.freshnessSeconds),
      objective: num(d.objective),
      policyVersion: versioned ? d.policyVersion : null,
      schemaVersion: versioned ? d.schemaVersion : null,
      windowSeconds: num(d.windowSeconds),
    },
    errorBudgetRemaining: num(result?.errorBudgetRemaining),
    evaluatedAt: evaluatedMs === null ? null : evaluatedAt,
    events,
    observedAt: typeof o.observedAt === "string" ? o.observedAt : null,
    reasons: [...reasons].sort(),
    source: sourceOf(o.source),
    state,
    windowCoveredSeconds: num(o.windowCoveredSeconds),
  }
  const evidenceDigest = createHash("sha256").update(canonicalJson(body)).digest("hex")
  return canonicalJson({ ...body, evidenceDigest })
}
