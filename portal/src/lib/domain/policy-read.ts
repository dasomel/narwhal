/**
 * Policy read projection — 376-S1. Pure: maps the Kyverno inventory
 * (KyvernoPolicy, src/lib/k8s-client.ts) to the domain shape served by
 * GET /api/domain/policies. The domain object never carries rule bodies,
 * match/exclude blocks, excluded namespaces, spec digests or any other raw
 * Kubernetes/Kyverno field — those can name other tenants' namespaces.
 *
 * D1: `state` comes from classifyPolicyState (policy.ts). Without an evidence source
 * (reader unavailable, fixtures) violationCount is null and the classifier answers
 * "unknown" (its D2: incomplete evidence never reads as healthy), and `evidence.status` is
 * unavailable with null counts, never zeros. With a source (#365, policy-evidence.ts) the violation count and
 * the exception evaluation are filled in. Git drift is NOT collected yet, so the
 * classifier runs with driftUnchecked (D-DRIFT-UNCHECKED) and `evidence.driftChecked`
 * says false: "enforced"/"audit" then mean "no violations seen", not "matches Git".
 * Cost: `drifted` is never produced here. Escape hatch: fill driftedFromGit and drop
 * the option once a GitOps drift source exists.
 *
 * D2: non-admins see only namespaced policies whose namespace is in their scope.
 * Cluster-scoped policies are withheld (fail closed, same rationale as
 * alertVisible's D-PORTAL-TENANT-SCOPE-678). Cost: developers do not see the
 * cluster-wide baseline. Escape hatch: cluster-admin, or a later explicit
 * "baseline policies" projection with no per-tenant detail.
 */
import type { KyvernoPolicy, KyvernoPolicyEvidenceSource } from "@/lib/k8s-client"
import type { EffectiveScope } from "@/lib/scope"
import type { EventResource } from "@/types/event-envelope"
import { DEFAULT_CLUSTER_ID } from "@/types/cluster"
import { classifyPolicyState, type PolicyState } from "./policy"
import {
  aggregatePolicyReports,
  evaluateExceptionsForPolicy,
  violationCountOf,
  type PolicyViolationEvidence,
} from "./policy-evidence"

export type PolicyEnforcement = "Enforce" | "Audit" | "Mixed" | "Disabled" | "unknown"

/**
 * D-EVIDENCE-FLAT (#365): the evidence is always an object with nullable primitives, never a
 * nullable object, because the contract validators (Vitest + R454) support no anyOf/oneOf. A null
 * count means "not collected", never zero: `status` says why. Cost: flatter than the in-memory shape.
 * Escape hatch: nest it once the validators learn anyOf.
 */
export type PolicyEvidenceStatus = "collected" | "incomplete" | "not-installed" | "unavailable"

export interface PolicyRuleEvidence {
  name: string
  pass: number
  fail: number
  warn: number
  error: number
  skip: number
}

export interface PolicyViolationSample {
  kind: string
  namespace: string | null
  name: string
}

export interface PolicyEvidenceDomain {
  /** collected = full lists; incomplete = a list hit its page cap (counts are lower bounds);
   * not-installed = the PolicyReport API group is absent; unavailable = no evidence read (reader failed, fixtures). */
  status: PolicyEvidenceStatus
  /** false until a GitOps drift source exists (D-DRIFT-UNCHECKED). */
  driftChecked: boolean
  pass: number | null
  fail: number | null
  warn: number | null
  error: number | null
  skip: number | null
  rules: PolicyRuleEvidence[]
  sample: PolicyViolationSample[]
  sampleTruncated: boolean
  /** PolicyException objects naming this policy; null when exceptions were not read. */
  exceptionsTotal: number | null
  /** Of those, the ones the default-deny evaluator accepts. */
  exceptionsActive: number | null
  /** Of those, the ones with an unsafe scope (cluster-wide, namespaceSelector, glob): never active. */
  exceptionsUnsafe: number | null
  exceptionsUnsafeReasons: string[]
  /** Information only, never changes `state`: true when active, namespace-wide exceptions cover every rule in
   * every violating namespace. A policy with fail+error > 0 is `violating` whatever this says (D-EXCEPTION-TARGET). */
  exceptionsCovered: boolean | null
  /** D-EXCEPTION-GATE: always false. Exceptions are declared intent; whether Kyverno honours them depends on its
   * `policyExceptions` feature gate and namespace setting, which the portal does not read. Optional in the schema. */
  exceptionsEnforcementVerified?: boolean
}

export interface PolicyDomainObject {
  id: string
  name: string
  scope: "cluster" | "namespace"
  namespace: string | null
  enforcement: PolicyEnforcement
  ready: boolean
  state: PolicyState
  /** Optional in the 1.0 contract so the field is additive for older producers/consumers; this producer always sets it. */
  evidence?: PolicyEvidenceDomain
  ruleCount: number
  title: string | null
  description: string | null
  category: string | null
  severity: string | null
  resource: EventResource
}

function toEnforcement(p: KyvernoPolicy): PolicyEnforcement {
  const value = p.effectiveEnforcement ?? p.validationFailureAction
  return value === "Enforce" || value === "Audit" || value === "Mixed" || value === "Disabled" ? value : "unknown"
}

export function projectPolicyDomain(
  policy: KyvernoPolicy,
  now: Date,
  source: KyvernoPolicyEvidenceSource | null = null,
  reports: ReadonlyMap<string, PolicyViolationEvidence> | null = null,
  sampleVisible: (namespace: string | null) => boolean = () => true,
): PolicyDomainObject {
  const enforcement = toEnforcement(policy)
  const namespaced = policy.scope === "namespace" && policy.namespace
  const id = namespaced ? `${policy.namespace}/${policy.name}` : `cluster/${policy.name}`
  let evidence: PolicyEvidenceDomain = {
    status: "unavailable", driftChecked: false,
    pass: null, fail: null, warn: null, error: null, skip: null,
    rules: [], sample: [], sampleTruncated: false, exceptionsTotal: null, exceptionsActive: null,
    exceptionsUnsafe: null, exceptionsUnsafeReasons: [], exceptionsCovered: null,
    exceptionsEnforcementVerified: false,
  }
  let violationCount: number | null = null
  let exception = null
  let targetNamespace = policy.namespace ?? ""
  if (source) {
    const violations: PolicyViolationEvidence | null = source.reports === null
      ? null
      : (reports?.get(id) ?? { pass: 0, fail: 0, warn: 0, error: 0, skip: 0, rules: [], sample: [], sampleTruncated: false, violationScopes: new Map() })
    // D-EXCEPTION-TARGET (#365): an exception never masks a reported violation (Kyverno writes `skip` for what
    // it exempted, so a remaining fail/error is NOT exempted). It is handed to the classifier only below,
    // when the read is complete and fail+error is exactly zero. Coverage in evidence is information only.
    const evaluated = evaluateExceptionsForPolicy(
      { name: policy.name, namespace: policy.namespace, ruleNames: policy.rules.map((r) => r.name) },
      source.exceptions,
      now,
      violations?.violationScopes,
      source.truncated,
    )
    // D-EVIDENCE-TRUNCATED (#365): a capped list proves failures it shows but not their absence.
    if (violations) {
      const count = violationCountOf(violations)
      violationCount = source.truncated && count === 0 ? null : count
    }
    if (violationCount === 0 && !source.truncated && evaluated.activeException) {
      exception = evaluated.activeException.exception
      // A cluster policy has no namespace of its own: evaluate it for the namespace its active exception covers.
      targetNamespace = evaluated.activeException.namespace
    }
    evidence = {
      status: violations === null ? "not-installed" : source.truncated ? "incomplete" : "collected",
      driftChecked: false,
      pass: violations?.pass ?? null,
      fail: violations?.fail ?? null,
      warn: violations?.warn ?? null,
      error: violations?.error ?? null,
      skip: violations?.skip ?? null,
      rules: violations?.rules ?? [],
      sample: (violations?.sample ?? []).filter((r) => sampleVisible(r.namespace)),
      sampleTruncated: violations?.sampleTruncated ?? false,
      exceptionsTotal: evaluated.exceptions.total,
      exceptionsActive: evaluated.exceptions.active,
      exceptionsUnsafe: evaluated.exceptions.unsafe,
      exceptionsUnsafeReasons: evaluated.exceptions.unsafeReasons,
      exceptionsCovered: evaluated.exceptions.covered,
      // D-EXCEPTION-GATE (#365): declared intent only; the portal does not read Kyverno's policyExceptions gate.
      exceptionsEnforcementVerified: false,
    }
  }
  const state = classifyPolicyState(
    {
      ready: policy.ready,
      validationFailureAction: enforcement === "Enforce" || enforcement === "Audit" ? enforcement : null,
      violationCount,
      driftedFromGit: null,
      exception,
    },
    now,
    targetNamespace,
    { driftUnchecked: source !== null },
  )
  return {
    id,
    name: policy.name,
    scope: policy.scope,
    namespace: policy.namespace,
    enforcement,
    ready: policy.ready,
    state,
    evidence,
    ruleCount: policy.rulesCount,
    title: policy.title,
    description: policy.description,
    category: policy.category,
    severity: policy.severity,
    resource: {
      cluster: DEFAULT_CLUSTER_ID,
      ...(namespaced ? { namespace: policy.namespace as string } : {}),
      kind: namespaced ? "Policy" : "ClusterPolicy",
      name: policy.name,
    },
  }
}

/** Applies the caller's effective scope (D2) and projects. Pure. */
export function projectPoliciesForScope(
  policies: readonly KyvernoPolicy[],
  scope: Pick<EffectiveScope, "all" | "namespaces">,
  now: Date,
  source: KyvernoPolicyEvidenceSource | null = null,
): PolicyDomainObject[] {
  const reports = source?.reports ? aggregatePolicyReports(source.reports) : null
  // D-EXCEPTION-COUNT-SCOPE (#365): a non-admin's exception counts/evaluation only see exceptions in the
  // caller's own namespaces, so exceptionsTotal does not disclose other tenants' exception objects.
  // Cost: a foreign exception that would cover a team policy is not counted. Escape hatch: cluster-admin.
  // This cannot change a violating state: an exception only matters at violation count zero (D-EXCEPTION-TARGET).
  const scoped = source && !scope.all
    ? { ...source, exceptions: source.exceptions.filter((e) => e.metadata?.namespace !== undefined && scope.namespaces.has(e.metadata.namespace)) }
    : source
  // D-SAMPLE-SCOPE (#365): defense in depth, a sampled resource outside the caller's scope is dropped
  // even though non-admins already only receive their own namespaced policies. Cost: none today.
  const sampleVisible = (ns: string | null) => scope.all || (ns !== null && scope.namespaces.has(ns))
  return policies
    .filter((p) => scope.all || (p.scope === "namespace" && p.namespace !== null && scope.namespaces.has(p.namespace)))
    .map((p) => projectPolicyDomain(p, now, scoped, reports, sampleVisible))
}

const FIXTURE_BASE: Pick<KyvernoPolicy, "background" | "validationFailureAction" | "ready" | "rulesCount" | "rules"> = {
  background: true,
  validationFailureAction: "Audit",
  ready: true,
  rulesCount: 1,
  rules: [],
}

export const FIXTURE_POLICIES: KyvernoPolicy[] = [
  {
    ...FIXTURE_BASE,
    name: "fixture-require-labels",
    namespace: null,
    scope: "cluster",
    validationFailureAction: "Enforce",
    effectiveEnforcement: "Enforce",
    title: "Require labels",
    description: "Fixture cluster baseline policy.",
    category: "Best Practices",
    severity: "medium",
  },
  {
    ...FIXTURE_BASE,
    name: "fixture-restrict-registries",
    namespace: "fixture-team-a",
    scope: "namespace",
    effectiveEnforcement: "Audit",
    ready: false,
    title: null,
    description: null,
    category: null,
    severity: null,
  },
]
