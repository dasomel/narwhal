// Kyverno 1.20 stops executing the legacy kyverno.io ClusterPolicy / Policy / PolicyException
// (D-KYV-CEL). The policies are now policies.kyverno.io/v1 ValidatingPolicy, MutatingPolicy and
// ImageValidatingPolicy (plus namespaced variants), and exceptions are policies.kyverno.io/v1
// PolicyException. This module reads them into the legacy-shaped objects the Policy page and
// KISA checks already consume, so one projection serves clusters on either side of the cut-over
// (the portal also manages other clusters, which may still run Kyverno < 1.20).

export const CEL_CLUSTER_POLICY_PATHS = [
  "/apis/policies.kyverno.io/v1/validatingpolicies",
  "/apis/policies.kyverno.io/v1/mutatingpolicies",
  "/apis/policies.kyverno.io/v1/imagevalidatingpolicies",
] as const

export const CEL_NAMESPACED_POLICY_PATHS = [
  "/apis/policies.kyverno.io/v1/namespacedvalidatingpolicies",
  "/apis/policies.kyverno.io/v1/namespacedmutatingpolicies",
  "/apis/policies.kyverno.io/v1/namespacedimagevalidatingpolicies",
] as const

export const CEL_KIND_BY_PATH: Record<string, string> = {
  "/apis/policies.kyverno.io/v1/validatingpolicies": "ValidatingPolicy",
  "/apis/policies.kyverno.io/v1/mutatingpolicies": "MutatingPolicy",
  "/apis/policies.kyverno.io/v1/imagevalidatingpolicies": "ImageValidatingPolicy",
  "/apis/policies.kyverno.io/v1/namespacedvalidatingpolicies": "NamespacedValidatingPolicy",
  "/apis/policies.kyverno.io/v1/namespacedmutatingpolicies": "NamespacedMutatingPolicy",
  "/apis/policies.kyverno.io/v1/namespacedimagevalidatingpolicies": "NamespacedImageValidatingPolicy",
}

export const CEL_POLICY_EXCEPTION_PATH = "/apis/policies.kyverno.io/v1/policyexceptions"

interface CelResourceRule {
  resources?: string[]
}

export interface CelPolicyRaw {
  kind?: string
  metadata: { name: string; namespace?: string; annotations?: Record<string, string> }
  spec: {
    validationActions?: string[]
    evaluation?: { admission?: { enabled?: boolean }; background?: { enabled?: boolean } }
    matchConstraints?: {
      resourceRules?: CelResourceRule[]
      namespaceSelector?: { matchExpressions?: Array<{ key?: string; operator?: string; values?: string[] }> }
    }
    matchImageReferences?: Array<{ glob?: string; expression?: string }>
    validationConfigurations?: { required?: boolean }
    validations?: Array<{ message?: string }>
    [key: string]: unknown
  }
  status?: {
    conditions?: Array<{ type: string; status: string }>
    conditionStatus?: { ready?: boolean; conditions?: Array<{ type: string; status: string }> }
  }
}

/** The legacy-shaped view of a CEL policy (see mapPolicy / KisaRawClusterPolicy). */
export interface CelAsLegacyPolicy {
  kind: string
  metadata: CelPolicyRaw["metadata"]
  spec: {
    admission?: boolean
    background?: boolean
    validationFailureAction: "Enforce" | "Audit"
    rules: Array<{
      name: string
      match: { any: Array<{ resources: { kinds: string[] } }> }
      exclude: { any: Array<{ resources: { namespaces: string[] } }> }
      validate?: { message?: string }
      mutate?: Record<string, never>
      verifyImages?: Array<{ imageReferences: string[]; required: boolean }>
    }>
  }
  status: { conditions: Array<{ type: string; status: string }> }
  /** The object as the API server returned it: the baseline digest is computed from this, never from the projection. */
  rawSource: CelPolicyRaw
}

const RESOURCE_KINDS: Record<string, string> = {
  pods: "Pod",
  "pods/ephemeralcontainers": "Pod",
  deployments: "Deployment",
  daemonsets: "DaemonSet",
  statefulsets: "StatefulSet",
  replicasets: "ReplicaSet",
  jobs: "Job",
  cronjobs: "CronJob",
}

/** CEL policies report readiness as status.conditionStatus.ready; legacy ones as a Ready condition. */
export function isKyvernoPolicyReady(status: CelPolicyRaw["status"] | undefined): boolean {
  if (status?.conditionStatus?.ready === true) return true
  return (status?.conditions ?? []).some((c) => c.type === "Ready" && c.status === "True")
}

export function celPolicyAsLegacy(raw: CelPolicyRaw, kind: string): CelAsLegacyPolicy {
  const spec = raw.spec ?? {}
  const rules = spec.matchConstraints?.resourceRules ?? []
  const kinds = [...new Set(rules.flatMap((r) => (r.resources ?? []).map((res) => RESOURCE_KINDS[res] ?? res)))]
  // A NotIn selector on the namespace name is this repo's exclusion idiom (the legacy exclude.namespaces).
  const excluded = (spec.matchConstraints?.namespaceSelector?.matchExpressions ?? [])
    .filter((e) => e.key === "kubernetes.io/metadata.name" && e.operator === "NotIn")
    .flatMap((e) => e.values ?? [])
  const rule: CelAsLegacyPolicy["spec"]["rules"][number] = {
    name: kind === "MutatingPolicy" || kind === "NamespacedMutatingPolicy" ? "mutations" : "validations",
    match: { any: [{ resources: { kinds } }] },
    exclude: { any: [{ resources: { namespaces: [...new Set(excluded)] } }] },
  }
  if (kind.endsWith("MutatingPolicy")) {
    rule.mutate = {}
  } else if (kind.endsWith("ImageValidatingPolicy")) {
    rule.verifyImages = [{
      imageReferences: (spec.matchImageReferences ?? []).flatMap((m) => (m.glob ? [m.glob] : [])),
      // Kyverno requires verification unless the policy opts out explicitly.
      required: spec.validationConfigurations?.required !== false,
    }]
  } else {
    rule.validate = { message: spec.validations?.find((v) => v.message)?.message }
  }
  return {
    kind,
    metadata: raw.metadata,
    spec: {
      admission: spec.evaluation?.admission?.enabled,
      background: spec.evaluation?.background?.enabled ?? true,
      // Deny blocks the request (legacy Enforce); a policy that only audits or warns is Audit.
      validationFailureAction: (spec.validationActions ?? []).includes("Deny") ? "Enforce" : "Audit",
      rules: [rule],
    },
    status: { conditions: isKyvernoPolicyReady(raw.status) ? [{ type: "Ready", status: "True" }] : [] },
    rawSource: { ...raw, kind },
  }
}

interface CelExceptionRaw {
  metadata?: { name?: string; namespace?: string; annotations?: Record<string, string> }
  spec?: {
    policyRefs?: Array<{ name?: string; kind?: string }>
    matchConditions?: Array<{ name?: string; expression?: string }>
  }
}

/**
 * policies.kyverno.io/v1 PolicyException -> the legacy v2 shape. The exception applies to its own
 * namespace only (it is a namespaced resource), so it is scoped to metadata.namespace; any
 * matchConditions narrow it below the namespace (D-EXCEPTION-NARROWING) and become `conditions`.
 * Rule names do not exist on CEL policies, so an entry targets all of the policy.
 */
export function celExceptionAsLegacy(raw: CelExceptionRaw) {
  const ns = raw.metadata?.namespace
  return {
    metadata: raw.metadata,
    spec: {
      exceptions: (raw.spec?.policyRefs ?? []).flatMap((r) => (r.name ? [{ policyName: r.name }] : [])),
      match: { any: [{ resources: { namespaces: ns ? [ns] : [] } }] },
      conditions: (raw.spec?.matchConditions ?? []).length > 0 ? raw.spec?.matchConditions : undefined,
    },
  }
}
