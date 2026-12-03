/**
 * Policy read projection — 376-S1. Pure: maps the Kyverno inventory
 * (KyvernoPolicy, src/lib/k8s-client.ts) to the domain shape served by
 * GET /api/domain/policies. The domain object never carries rule bodies,
 * match/exclude blocks, excluded namespaces, spec digests or any other raw
 * Kubernetes/Kyverno field — those can name other tenants' namespaces.
 *
 * D1: `state` comes from classifyPolicyState (policy.ts). This source carries no
 * PolicyReport violation count and no Git-drift evidence, so both are passed as
 * null and the classifier answers "unknown" for every item (its D2: incomplete
 * evidence never reads as healthy). `enforcement` and `ready` are the usable
 * signals until a PolicyReport source is wired. Cost: `state` is uninformative
 * today. Escape hatch: fill PolicyObservation.violationCount/driftedFromGit.
 *
 * D2: non-admins see only namespaced policies whose namespace is in their scope.
 * Cluster-scoped policies are withheld (fail closed, same rationale as
 * alertVisible's D-PORTAL-TENANT-SCOPE-678). Cost: developers do not see the
 * cluster-wide baseline. Escape hatch: cluster-admin, or a later explicit
 * "baseline policies" projection with no per-tenant detail.
 */
import type { KyvernoPolicy } from "@/lib/k8s-client"
import type { EffectiveScope } from "@/lib/scope"
import type { EventResource } from "@/types/event-envelope"
import { DEFAULT_CLUSTER_ID } from "@/types/cluster"
import { classifyPolicyState, type PolicyState } from "./policy"

export type PolicyEnforcement = "Enforce" | "Audit" | "Mixed" | "Disabled" | "unknown"

export interface PolicyDomainObject {
  id: string
  name: string
  scope: "cluster" | "namespace"
  namespace: string | null
  enforcement: PolicyEnforcement
  ready: boolean
  state: PolicyState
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

export function projectPolicyDomain(policy: KyvernoPolicy, now: Date): PolicyDomainObject {
  const enforcement = toEnforcement(policy)
  const state = classifyPolicyState(
    {
      ready: policy.ready,
      validationFailureAction: enforcement === "Enforce" || enforcement === "Audit" ? enforcement : null,
      violationCount: null,
      driftedFromGit: null,
      exception: null,
    },
    now,
    policy.namespace ?? "",
  )
  const namespaced = policy.scope === "namespace" && policy.namespace
  return {
    id: namespaced ? `${policy.namespace}/${policy.name}` : `cluster/${policy.name}`,
    name: policy.name,
    scope: policy.scope,
    namespace: policy.namespace,
    enforcement,
    ready: policy.ready,
    state,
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
): PolicyDomainObject[] {
  return policies
    .filter((p) => scope.all || (p.scope === "namespace" && p.namespace !== null && scope.namespaces.has(p.namespace)))
    .map((p) => projectPolicyDomain(p, now))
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
