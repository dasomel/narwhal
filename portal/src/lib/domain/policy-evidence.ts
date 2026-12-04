/**
 * Policy violation and exception evidence — #365. Pure: folds Kyverno PolicyReport /
 * ClusterPolicyReport (wgpolicyk8s.io) results and PolicyException (kyverno.io) objects into
 * the per-policy evidence the domain projection (policy-read.ts) feeds to classifyPolicyState.
 * No I/O; the readers live in k8s-client.ts (getKyvernoPolicyEvidence).
 *
 * D-EVIDENCE-SAMPLE (#365): at most VIOLATION_SAMPLE_LIMIT failing resources per policy, and
 * only kind/namespace/name (never the result message, which can quote object fields).
 * Counts stay exact; `sampleTruncated` says the sample is a subset. Cost: an operator sees a
 * few offenders, not all. Escape hatch: raise the constant; the schema has no maxItems pin.
 *
 * D-VIOLATION-COUNT (#365): `violationCount` = fail + error. An "error" result means the rule
 * could not be evaluated, which is not a pass; counting it keeps incomplete evidence from
 * reading as healthy. warn/skip are reported but do not make a policy "violating".
 *
 * D-EXCEPTION-ANNOTATIONS (#365): Kyverno's PolicyException has no owner/reason/expiry/
 * approver fields, which the default-deny evaluator (policy.ts) requires. They are read from
 * `narwhal.io/exception-{owner,reason,expires-at,approved-by}` annotations. An exception
 * without them is inactive by construction (the evaluator answers missing-*), never granted.
 * Cost: the convention is Narwhal's own, not Kyverno's. Escape hatch: change the keys here.
 *
 * D-EXCEPTION-SCOPE (#365): the exception's namespaces are those named in spec.match
 * (any/all resources.namespaces), else its own namespace. A wildcard stays "*" and the
 * evaluator rejects it as out-of-scope.
 */
import { evaluatePolicyException, type PolicyException } from "./policy"

export const VIOLATION_SAMPLE_LIMIT = 10

export const EXCEPTION_ANNOTATIONS = {
  owner: "narwhal.io/exception-owner",
  reason: "narwhal.io/exception-reason",
  expiresAt: "narwhal.io/exception-expires-at",
  approvedBy: "narwhal.io/exception-approved-by",
} as const

export interface RawPolicyReport {
  metadata?: { namespace?: string }
  results?: Array<{
    policy?: string
    rule?: string
    result?: string
    resources?: Array<{ kind?: string; namespace?: string; name?: string }>
  }>
}

interface RawExceptionFilter {
  resources?: { namespaces?: string[] }
}

export interface RawPolicyException {
  metadata?: { name?: string; namespace?: string; annotations?: Record<string, string> }
  spec?: {
    exceptions?: Array<{ policyName?: string; ruleNames?: string[] }>
    match?: { any?: RawExceptionFilter[]; all?: RawExceptionFilter[] }
  }
}

export interface ResultCounts {
  pass: number
  fail: number
  warn: number
  error: number
  skip: number
}

export interface ViolationResource {
  kind: string
  namespace: string | null
  name: string
}

export interface RuleEvidence extends ResultCounts {
  name: string
}

export interface PolicyViolationEvidence extends ResultCounts {
  rules: RuleEvidence[]
  sample: ViolationResource[]
  sampleTruncated: boolean
}

export interface ExceptionEvidence {
  /** Exception objects that name the policy. */
  total: number
  /** Of those, the ones the default-deny evaluator accepts for some namespace. */
  active: number
}

/** The observation inputs for one policy; null members mean "not collected". */
export interface PolicyEvidence {
  violations: PolicyViolationEvidence | null
  exceptions: ExceptionEvidence
  /** Exception to feed classifyPolicyState, with the namespace it is active for. */
  activeException: { exception: PolicyException; namespace: string } | null
}

const emptyCounts = (): ResultCounts => ({ pass: 0, fail: 0, warn: 0, error: 0, skip: 0 })

function countKey(result: string | undefined): keyof ResultCounts | null {
  return result === "pass" || result === "fail" || result === "warn" || result === "error" || result === "skip" ? result : null
}

/** PolicyReport results name a namespaced Policy as "<ns>/<name>" and a ClusterPolicy as "<name>". */
export function policyIdFromReportName(policy: string): string {
  return policy.includes("/") ? policy : `cluster/${policy}`
}

/**
 * Aggregates report results per policy id (same ids as PolicyDomainObject.id). Results with an
 * unknown outcome token or no policy are ignored: they cannot be counted without guessing.
 */
export function aggregatePolicyReports(reports: readonly RawPolicyReport[]): Map<string, PolicyViolationEvidence> {
  const byPolicy = new Map<string, PolicyViolationEvidence>()
  const seen = new Map<string, Set<string>>()
  for (const report of reports) {
    for (const r of report.results ?? []) {
      const key = countKey(r.result)
      if (!key || typeof r.policy !== "string" || r.policy === "") continue
      const id = policyIdFromReportName(r.policy)
      let ev = byPolicy.get(id)
      if (!ev) {
        ev = { ...emptyCounts(), rules: [], sample: [], sampleTruncated: false }
        byPolicy.set(id, ev)
        seen.set(id, new Set())
      }
      ev[key]++
      const ruleName = r.rule ?? ""
      let rule = ev.rules.find((x) => x.name === ruleName)
      if (!rule) {
        rule = { name: ruleName, ...emptyCounts() }
        ev.rules.push(rule)
      }
      rule[key]++
      if (key !== "fail" && key !== "error") continue
      for (const res of r.resources ?? []) {
        if (typeof res.kind !== "string" || typeof res.name !== "string" || res.kind === "" || res.name === "") continue
        const namespace = res.namespace || report.metadata?.namespace || null
        const dedupe = `${res.kind}/${namespace ?? ""}/${res.name}`
        const dedupeSet = seen.get(id) as Set<string>
        if (dedupeSet.has(dedupe)) continue
        dedupeSet.add(dedupe)
        if (ev.sample.length < VIOLATION_SAMPLE_LIMIT) ev.sample.push({ kind: res.kind, namespace, name: res.name })
        else ev.sampleTruncated = true
      }
    }
  }
  return byPolicy
}

export function violationCountOf(ev: Pick<ResultCounts, "fail" | "error">): number {
  return ev.fail + ev.error
}

function toDomainException(raw: RawPolicyException): { exception: PolicyException; namespaces: string[] } {
  const ann = raw.metadata?.annotations ?? {}
  const filters = [...(raw.spec?.match?.any ?? []), ...(raw.spec?.match?.all ?? [])]
  const matched = filters.flatMap((f) => f.resources?.namespaces ?? []).filter((n): n is string => typeof n === "string" && n !== "")
  const namespaces = matched.length > 0 ? [...new Set(matched)] : raw.metadata?.namespace ? [raw.metadata.namespace] : []
  return {
    namespaces,
    exception: {
      owner: ann[EXCEPTION_ANNOTATIONS.owner] ?? "",
      reason: ann[EXCEPTION_ANNOTATIONS.reason] ?? "",
      expiresAt: ann[EXCEPTION_ANNOTATIONS.expiresAt] ?? null,
      approvedBy: ann[EXCEPTION_ANNOTATIONS.approvedBy] ?? null,
      scope: { namespaces },
    },
  }
}

export interface PolicyRef {
  name: string
  namespace: string | null
}

/**
 * Evaluates the exceptions that name `policy` with the default-deny evaluator. For a namespaced
 * policy the target namespace is the policy's own; for a cluster policy each namespace the
 * exception covers is tried and the first active one wins (D-EXCEPTION-TARGET: the policy state
 * says "an active exception exists", the per-namespace detail is not projected. Cost: it can
 * mask violations in other namespaces behind the module's precedence; counts still show them).
 */
export function evaluateExceptionsForPolicy(
  policy: PolicyRef,
  exceptions: readonly RawPolicyException[],
  now: Date,
): { exceptions: ExceptionEvidence; activeException: PolicyEvidence["activeException"] } {
  let total = 0
  let active = 0
  let activeException: PolicyEvidence["activeException"] = null
  for (const raw of exceptions) {
    const exNs = raw.metadata?.namespace ?? null
    const names = (raw.spec?.exceptions ?? []).map((e) => e.policyName)
    const targets = (policy.namespace
      ? names.some((n) => n === `${policy.namespace}/${policy.name}` || (n === policy.name && exNs === policy.namespace))
      : names.includes(policy.name))
    if (!targets) continue
    total++
    const { exception, namespaces } = toDomainException(raw)
    const candidates = policy.namespace ? [policy.namespace] : namespaces
    const hit = candidates.find((ns) => evaluatePolicyException(exception, now, ns).active)
    if (hit === undefined) continue
    active++
    activeException ??= { exception, namespace: hit }
  }
  return { exceptions: { total, active }, activeException }
}
