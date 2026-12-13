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
 * D-EXCEPTION-SCOPE (#365, Kyverno 1.18.1): an exception's scope is read ONLY from spec.match
 * (any: union of resources.namespaces; all: intersection), never from the exception's own namespace.
 * A match with no namespaces list applies to EVERY namespace, a namespaceSelector cannot be evaluated
 * statically, and a glob ("*", "team-*", "*" mixed with names) names namespaces we cannot enumerate.
 * All three are an UNSAFE scope: never active, counted in `unsafe` with a reason. Cost: a legitimately
 * broad exception reads as inactive until narrowed to explicit namespaces. Escape hatch: relax
 * unsafeScopeReason once a selector/glob can be resolved against the live namespace list.
 *
 * D-EXCEPTION-TARGET (#365): an exception NEVER masks a reported violation. Kyverno itself writes `skip`
 * for a resource it exempted, so any remaining fail/error is a resource Kyverno did NOT exempt. A policy
 * with fail+error > 0 is always `violating`. `activeException` (-> state `exception`) is returned only when
 * the report read is complete, the violation count is exactly zero, and at least one active, safe exception
 * targets the policy. `exceptionsCovered` (every rule in every violating namespace has an active,
 * namespace-wide cover) and `exceptionsUnsafe` are information only and never change `state`. Cost: a fully
 * excepted policy whose resources still report fail reads violating. Escape hatch: project per-rule state.
 *
 * D-EXCEPTION-NARROWING (#365): an exception whose match uses a narrowing field (kinds, names, selector,
 * operations, subjects, roles, clusterRoles) or spec.conditions / spec.podSecurity exempts only a subset of
 * a namespace, so it gives NO namespace-wide cover in `exceptionsCovered`. It still counts as active.
 * Cost: a narrow exception never reads as covering. Escape hatch: evaluate the narrowing against the report.
 *
 * D-EXCEPTION-GATE (#365): PolicyException objects are reported as declared intent only. Whether Kyverno
 * honours them depends on its `features.policyExceptions` gate and namespace setting, which the portal does
 * not read (no RBAC on Kyverno's config). This repo's chart currently leaves the gate disabled, so
 * `exceptionsEnforcementVerified` is always false. Cost: `exception` can describe an exception Kyverno
 * ignores. Escape hatch: read the Kyverno ConfigMap/args and set the field from it.
 *
 * D-EXCEPTION-APPROVER (#365): `narwhal.io/exception-approved-by` is self-asserted by whoever created the
 * object; it is display metadata, not proof of approval.
 *
 * D-EXCEPTION-NAME (#365): `policyName` is "ns/name" for a namespaced Policy and a bare name for a
 * ClusterPolicy; a bare name never matches a namespaced Policy.
 *
 * D-REPORT-SOURCE (#365): only results whose `source` is a Kyverno engine ("kyverno" for the legacy policies,
 * "KyvernoValidatingPolicy" / "KyvernoImageValidatingPolicy" / "KyvernoMutatingPolicy" for the policies.kyverno.io
 * CEL policies, D-KYV-CEL) or absent are counted. Reports also carry ValidatingAdmissionPolicy and other
 * engines' results under the same policy names; counting them would attribute foreign violations to Kyverno
 * policies. Without the CEL sources every violation of a Kyverno 1.20 policy would read as zero.
 */
import { evaluatePolicyException, type PolicyException } from "./policy"

export const VIOLATION_SAMPLE_LIMIT = 10

export const KYVERNO_REPORT_SOURCES: ReadonlySet<string> = new Set([
  "kyverno",
  "KyvernoValidatingPolicy",
  "KyvernoImageValidatingPolicy",
  "KyvernoMutatingPolicy",
])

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
    source?: string
    resources?: Array<{ kind?: string; namespace?: string; name?: string }>
  }>
}

interface RawExceptionFilter {
  resources?: { namespaces?: string[]; namespaceSelector?: unknown; kinds?: unknown; names?: unknown; selector?: unknown; operations?: unknown }
  subjects?: unknown
  roles?: unknown
  clusterRoles?: unknown
}

export interface RawPolicyException {
  metadata?: { name?: string; namespace?: string; annotations?: Record<string, string> }
  spec?: {
    exceptions?: Array<{ policyName?: string; ruleNames?: string[] }>
    match?: { any?: RawExceptionFilter[]; all?: RawExceptionFilter[] }
    conditions?: unknown
    podSecurity?: unknown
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
  /** rule -> namespaces (null = cluster-scoped or unknown) with a fail/error result; never projected. */
  violationScopes: Map<string, Set<string | null>>
}

export interface ExceptionEvidence {
  /** Exception objects that name the policy. */
  total: number
  /** Of those, the ones the default-deny evaluator accepts for some namespace. */
  active: number
  /** Of those, the ones with an unsafe scope (cluster-wide, selector, glob): never active. */
  unsafe: number
  unsafeReasons: UnsafeScopeReason[]
  /** Information only: true when active, namespace-wide exceptions cover every rule in every violating
   * namespace. Never changes `state` (D-EXCEPTION-TARGET). */
  covered: boolean
}

/** The observation inputs for one policy; null members mean "not collected". */
export interface PolicyEvidence {
  violations: PolicyViolationEvidence | null
  exceptions: ExceptionEvidence
  /** Exception to feed classifyPolicyState, with the namespace it is active for. */
  activeException: { exception: PolicyException; namespace: string } | null
}

export type UnsafeScopeReason = "cluster-wide" | "namespace-selector" | "wildcard"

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
      if (r.source !== undefined && !KYVERNO_REPORT_SOURCES.has(r.source)) continue
      const id = policyIdFromReportName(r.policy)
      let ev = byPolicy.get(id)
      if (!ev) {
        ev = { ...emptyCounts(), rules: [], sample: [], sampleTruncated: false, violationScopes: new Map() }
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
      const scopes = ev.violationScopes.get(ruleName) ?? new Set<string | null>()
      ev.violationScopes.set(ruleName, scopes)
      const reportNs = report.metadata?.namespace || null
      if (!r.resources?.length) scopes.add(reportNs)
      for (const res of r.resources ?? []) {
        scopes.add(res.namespace || reportNs)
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

interface ParsedException {
  raw: RawPolicyException
  exception: PolicyException
  /** null = unsafe scope (see reason). */
  unsafe: UnsafeScopeReason | null
  /** D-EXCEPTION-NARROWING: match narrows below the namespace, so it gives no namespace-wide cover. */
  narrowed: boolean
  /** rule names this exception lists for the policy; globbed names are dropped (never counted as cover). */
  ruleNames: Set<string>
  /** D-EXCEPTION-RULE-TARGET: some entry for this policy lists no ruleNames, i.e. targets all of its rules. */
  allRules: boolean
}

const hasGlob = (n: string) => n.includes("*") || n.includes("?")

/** D-EXCEPTION-SCOPE: the safe namespace list from spec.match, or the reason it is unsafe. */
function matchScope(raw: RawPolicyException): { namespaces: string[] } | { unsafe: UnsafeScopeReason } {
  const nsOf = (f: RawExceptionFilter) => (f.resources?.namespaces ?? []).filter((n): n is string => typeof n === "string" && n !== "")
  const any = raw.spec?.match?.any ?? []
  const all = raw.spec?.match?.all ?? []
  if ([...any, ...all].some((f) => f.resources?.namespaceSelector !== undefined)) return { unsafe: "namespace-selector" }
  // `any` filters are OR'd: one without namespaces matches everything. `all` filters are AND'd: it narrows nothing.
  if (any.some((f) => nsOf(f).length === 0)) return { unsafe: "cluster-wide" }
  let namespaces: string[] | null = any.length > 0 ? [...new Set(any.flatMap(nsOf))] : null
  for (const f of all) {
    const ns = nsOf(f)
    if (ns.length === 0) continue
    namespaces = namespaces === null ? [...new Set(ns)] : namespaces.filter((n) => ns.includes(n))
  }
  if (namespaces === null) return { unsafe: "cluster-wide" }
  if (namespaces.some(hasGlob)) return { unsafe: "wildcard" }
  return { namespaces }
}

const present = (v: unknown) => v !== undefined && v !== null && !(Array.isArray(v) && v.length === 0) && !(typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length === 0)

function isNarrowed(raw: RawPolicyException): boolean {
  const filters = [...(raw.spec?.match?.any ?? []), ...(raw.spec?.match?.all ?? [])]
  return present(raw.spec?.conditions) || present(raw.spec?.podSecurity) || filters.some((f) =>
    present(f.resources?.kinds) || present(f.resources?.names) || present(f.resources?.selector) || present(f.resources?.operations) ||
    present(f.subjects) || present(f.roles) || present(f.clusterRoles))
}

function parseException(raw: RawPolicyException, ruleNames: Set<string>, allRules: boolean): ParsedException {
  const ann = raw.metadata?.annotations ?? {}
  const scope = matchScope(raw)
  return {
    raw,
    unsafe: "unsafe" in scope ? scope.unsafe : null,
    narrowed: isNarrowed(raw),
    ruleNames,
    allRules,
    exception: {
      owner: ann[EXCEPTION_ANNOTATIONS.owner] ?? "",
      reason: ann[EXCEPTION_ANNOTATIONS.reason] ?? "",
      expiresAt: ann[EXCEPTION_ANNOTATIONS.expiresAt] ?? null,
      approvedBy: ann[EXCEPTION_ANNOTATIONS.approvedBy] ?? null,
      scope: { namespaces: "namespaces" in scope ? scope.namespaces : [] },
    },
  }
}

export interface PolicyRef {
  name: string
  namespace: string | null
  /** Rule names from the policy spec; reported rule names are added by the evaluator. */
  ruleNames?: readonly string[]
}

/**
 * Evaluates the exceptions that name `policy` with the default-deny evaluator (D-EXCEPTION-SCOPE,
 * D-EXCEPTION-NAME, D-EXCEPTION-TARGET). `activeException` is the first active, safe exception (null when
 * none or `truncated`); policy-read.ts passes it to classifyPolicyState only when the violation count is
 * zero. `covered` is information only. `truncated` means the report list is a lower bound.
 */
export function evaluateExceptionsForPolicy(
  policy: PolicyRef,
  exceptions: readonly RawPolicyException[],
  now: Date,
  violationScopes: ReadonlyMap<string, ReadonlySet<string | null>> = new Map(),
  truncated = false,
): { exceptions: ExceptionEvidence; activeException: PolicyEvidence["activeException"] } {
  const parsed: ParsedException[] = []
  for (const raw of exceptions) {
    const entries = (raw.spec?.exceptions ?? []).filter((e) => (policy.namespace ? e.policyName === `${policy.namespace}/${policy.name}` : e.policyName === policy.name))
    if (entries.length === 0) continue
    const ruleNames = new Set(entries.flatMap((e) => e.ruleNames ?? []).filter((n) => typeof n === "string" && n !== "" && !hasGlob(n)))
    parsed.push(parseException(raw, ruleNames, entries.some((e) => !e.ruleNames || e.ruleNames.length === 0)))
  }
  const candidates = (p: ParsedException) =>
    p.unsafe ? [] : (policy.namespace ? p.exception.scope.namespaces.filter((n) => n === policy.namespace) : p.exception.scope.namespaces)
  const activeIn = (p: ParsedException, ns: string) => candidates(p).includes(ns) && evaluatePolicyException(p.exception, now, ns).active
  const activeAny = parsed.filter((p) => candidates(p).some((ns) => activeIn(p, ns)))
  const unsafe = parsed.filter((p) => p.unsafe !== null)

  const required = new Set([...(policy.ruleNames ?? []), ...violationScopes.keys()])
  const covers = (rule: string, ns: string) => parsed.some((p) => !p.narrowed && p.ruleNames.has(rule) && activeIn(p, ns))
  let covered = !truncated && required.size > 0 && activeAny.length > 0
  if (covered) {
    for (const rule of required) {
      const namespaces = [...(violationScopes.get(rule) ?? [])]
      // No violations for this rule: any active cover for it, in a namespace its exception is scoped to.
      const ok = namespaces.length === 0
        ? activeAny.some((p) => !p.narrowed && p.ruleNames.has(rule))
        : namespaces.every((ns) => ns !== null && covers(rule, ns))
      if (!ok) { covered = false; break }
    }
  }
  // D-EXCEPTION-RULE-TARGET: `exception` state needs an active safe exception that targets a rule this policy actually has
  // (exact ruleNames match, or no ruleNames = all rules). Reason: an exception for an unrelated rule must not relabel a
  // clean policy. Cost: a policy whose spec rules are unknown never reads `exception` via explicit ruleNames. Escape hatch: drop the filter.
  const known = new Set(policy.ruleNames ?? [])
  const targets = (p: ParsedException) => p.allRules || [...p.ruleNames].some((n) => known.has(n))
  const rep = truncated ? undefined : activeAny.find(targets)
  const repNs = rep ? candidates(rep).find((ns) => activeIn(rep, ns)) : undefined
  return {
    exceptions: {
      total: parsed.length,
      active: activeAny.length,
      unsafe: unsafe.length,
      unsafeReasons: [...new Set(unsafe.map((p) => p.unsafe as UnsafeScopeReason))].sort(),
      covered,
    },
    activeException: rep && repNs !== undefined ? { exception: rep.exception, namespace: repNs } : null,
  }
}
