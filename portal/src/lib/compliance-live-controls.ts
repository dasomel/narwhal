// D-LIVE-CONTROLS: portal-side evaluation of Compliance > Frameworks controls that trivy-operator
// cannot judge ("object is missing" controls, controls reported only as a summary, manual controls
// with a deterministic Kubernetes API answer). Pure functions over a fetched snapshot so every rule
// is unit-testable without a cluster.
//
// Invariants (pinned by R433):
// - A failed or partial list is never a pass: it yields not_evaluated (coverage_unknown, or
//   rbac_not_granted on HTTP 403). An EMPTY successful list passes only where the empty set IS the
//   positive evidence (CIS 5.7.4 "nothing in default"); elsewhere an empty set is not evaluated.
// - Failure first: a live failure always surfaces and goes through the exact-acceptance engine
//   (scope + namespace + kind + name + check); a live pass only upgrades a not_evaluated control.
// - "no failure recorded" (NSA 2.0, KISA-NET-01) is the weaker label and never sets testedByLive.
// Cost: one extra read-only list per resource kind on a framework cache miss (60s TTL).
// Escape hatch: delete the control from LIVE_CONTROL_IDS to hand it back to Trivy/kube-bench.

import { normalizeCheckId } from "./compliance-acceptance"
import type {
  AcceptedScope,
  ComplianceControl,
  ComplianceLiveEvidence,
  ControlNotEvaluatedReason,
} from "@/types/compliance"

export type LiveList<T> = { ok: true; items: T[] } | { ok: false; error: string; status?: number }

interface LiveOwnerRef {
  kind?: string
  name?: string
  controller?: boolean
}

export interface LiveObject {
  /** trivy-operator ConfigAuditReport body (only present on the NetworkPolicy report list). */
  report?: { checks?: Array<{ checkID?: string }> }
  metadata?: {
    name?: string
    namespace?: string
    ownerReferences?: LiveOwnerRef[]
    labels?: Record<string, string>
    annotations?: Record<string, string>
  }
}

export interface LiveNamespace extends LiveObject {
  status?: { phase?: string }
}

interface LiveAppArmor {
  type?: string
}

interface LiveSecurityContext {
  appArmorProfile?: LiveAppArmor
  runAsGroup?: number
  fsGroup?: number
  supplementalGroups?: number[]
}

interface LiveContainer {
  name?: string
  image?: string
  securityContext?: { runAsGroup?: number; appArmorProfile?: LiveAppArmor }
}

export interface LivePod extends LiveObject {
  spec?: {
    securityContext?: LiveSecurityContext
    containers?: LiveContainer[]
    initContainers?: LiveContainer[]
  }
  status?: { phase?: string }
}

export interface LiveDaemonSet extends LiveObject {
  spec?: { template?: { spec?: { containers?: LiveContainer[] } } }
  status?: { desiredNumberScheduled?: number; numberReady?: number }
}

export type DefaultNamespaceKind =
  | "deployments"
  | "statefulsets"
  | "daemonsets"
  | "replicasets"
  | "cronjobs"
  | "services"
  | "configmaps"

export interface LiveSnapshot {
  measuredAt: string
  namespaces: LiveList<LiveNamespace>
  pods: LiveList<LivePod>
  networkPolicies: LiveList<LiveObject>
  resourceQuotas: LiveList<LiveObject>
  limitRanges: LiveList<LiveObject>
  kubeSystemDaemonSets: LiveList<LiveDaemonSet>
  defaultNamespace: Record<DefaultNamespaceKind, LiveList<LiveObject>>
  /** trivy-operator ConfigAuditReports whose resource kind is NetworkPolicy (ok=false when the report list failed). */
  networkPolicyReports: LiveList<LiveObject>
}

export interface LiveFinding {
  namespace: string
  kind: string
  name: string
  checkId: string
  message: string
}

export type LiveOutcome =
  | { state: "passed"; label: "tested" | "no_failure_recorded"; summary: string; items?: string[] }
  | { state: "failed"; summary: string; findings: LiveFinding[] }
  | { state: "not_evaluated"; reason: ControlNotEvaluatedReason; detail: string }

export type LiveDisposition =
  | { status: "actionable" }
  | { status: "dropped" }
  | { status: "accepted"; scope: Extract<AcceptedScope, "system" | "builtin" | "accept" | "upstream"> }

export const CIS_FRAMEWORK_ID = "k8s-cis-1.23"
export const NSA_FRAMEWORK_ID = "k8s-nsa-1.0"
export const KISA_FRAMEWORK_ID = "k8s-kisa-1.0"
export const PSS_BASELINE_FRAMEWORK_ID = "k8s-pss-baseline-0.1"
export const PSS_RESTRICTED_FRAMEWORK_ID = "k8s-pss-restricted-0.1"

export const LIVE_CONTROL_IDS: ReadonlySet<string> = new Set([
  `${CIS_FRAMEWORK_ID}:5.3.1`,
  `${CIS_FRAMEWORK_ID}:5.3.2`,
  `${CIS_FRAMEWORK_ID}:5.7.4`,
  `${NSA_FRAMEWORK_ID}:1.6`,
  `${NSA_FRAMEWORK_ID}:2.0`,
  `${NSA_FRAMEWORK_ID}:3.0`,
  `${NSA_FRAMEWORK_ID}:4.0`,
  `${NSA_FRAMEWORK_ID}:4.1`,
  `${KISA_FRAMEWORK_ID}:KISA-NET-01`,
  // D-LIVE-APPARMOR: Trivy KSV002 only reads the annotation form; see evaluateUnconfinedAppArmor.
  `${NSA_FRAMEWORK_ID}:1.8`,
  `${PSS_BASELINE_FRAMEWORK_ID}:7`,
  `${PSS_RESTRICTED_FRAMEWORK_ID}:7`,
])

const MAX_EVIDENCE_ITEMS = 25
const MAX_FINDINGS = 200

const LIVE_PATHS = {
  namespaces: "/api/v1/namespaces",
  pods: "/api/v1/pods",
  networkPolicies: "/apis/networking.k8s.io/v1/networkpolicies",
  resourceQuotas: "/api/v1/resourcequotas",
  limitRanges: "/api/v1/limitranges",
  kubeSystemDaemonSets: "/apis/apps/v1/namespaces/kube-system/daemonsets",
  defaultNamespace: {
    deployments: "/apis/apps/v1/namespaces/default/deployments",
    statefulsets: "/apis/apps/v1/namespaces/default/statefulsets",
    daemonsets: "/apis/apps/v1/namespaces/default/daemonsets",
    replicasets: "/apis/apps/v1/namespaces/default/replicasets",
    cronjobs: "/apis/batch/v1/namespaces/default/cronjobs",
    services: "/api/v1/namespaces/default/services",
    configmaps: "/api/v1/namespaces/default/configmaps",
  },
} as const

/** Fetches every list the live rules read; each list fails independently (never throws). */
export async function fetchLiveSnapshot(
  list: <T>(path: string) => Promise<LiveList<T>>,
  networkPolicyReports: LiveList<LiveObject>,
  nowIso: string = new Date().toISOString(),
): Promise<LiveSnapshot> {
  const dn = LIVE_PATHS.defaultNamespace
  const [namespaces, pods, networkPolicies, resourceQuotas, limitRanges, kubeSystemDaemonSets, ...defaults] =
    await Promise.all([
      list<LiveNamespace>(LIVE_PATHS.namespaces),
      list<LivePod>(LIVE_PATHS.pods),
      list<LiveObject>(LIVE_PATHS.networkPolicies),
      list<LiveObject>(LIVE_PATHS.resourceQuotas),
      list<LiveObject>(LIVE_PATHS.limitRanges),
      list<LiveDaemonSet>(LIVE_PATHS.kubeSystemDaemonSets),
      list<LiveObject>(dn.deployments),
      list<LiveObject>(dn.statefulsets),
      list<LiveObject>(dn.daemonsets),
      list<LiveObject>(dn.replicasets),
      list<LiveObject>(dn.cronjobs),
      list<LiveObject>(dn.services),
      list<LiveObject>(dn.configmaps),
    ])
  return {
    measuredAt: nowIso,
    namespaces,
    pods,
    networkPolicies,
    resourceQuotas,
    limitRanges,
    kubeSystemDaemonSets,
    defaultNamespace: {
      deployments: defaults[0],
      statefulsets: defaults[1],
      daemonsets: defaults[2],
      replicasets: defaults[3],
      cronjobs: defaults[4],
      services: defaults[5],
      configmaps: defaults[6],
    },
    networkPolicyReports,
  }
}

function notEvaluated(reason: ControlNotEvaluatedReason, detail: string): LiveOutcome {
  return { state: "not_evaluated", reason, detail }
}

/** First failed list as a not_evaluated outcome (403 -> rbac_not_granted), or null when all lists loaded. */
function firstListError(lists: ReadonlyArray<readonly [string, LiveList<unknown>]>): LiveOutcome | null {
  for (const [what, res] of lists) {
    if (res.ok) continue
    const forbidden = res.status === 403 || /\b403\b/.test(res.error)
    return notEvaluated(forbidden ? "rbac_not_granted" : "coverage_unknown", `${what}: ${res.error}`)
  }
  return null
}

const isActivePod = (p: LivePod): boolean => p.status?.phase !== "Succeeded" && p.status?.phase !== "Failed"

function nsOf(o: LiveObject): string {
  return o.metadata?.namespace ?? ""
}

function nameOf(o: LiveObject): string {
  return o.metadata?.name ?? ""
}

function boundedItems(items: string[]): string[] {
  const sorted = [...items].sort()
  return sorted.length > MAX_EVIDENCE_ITEMS
    ? [...sorted.slice(0, MAX_EVIDENCE_ITEMS), `... +${sorted.length - MAX_EVIDENCE_ITEMS} more`]
    : sorted
}

function failed(summary: string, findings: LiveFinding[]): LiveOutcome {
  const sorted = [...findings]
    .sort((a, b) => `${a.namespace}/${a.kind}/${a.name}`.localeCompare(`${b.namespace}/${b.kind}/${b.name}`))
    .slice(0, MAX_FINDINGS)
  return { state: "failed", summary, findings: sorted }
}

// --- CIS 5.3.1 / NSA 3.0: CNI supports NetworkPolicy -----------------------------------------------

const CNI_IMAGE_REPO_RE = /(?:^|\/)cilium\/cilium$/

function imageRepo(image: string): string {
  const noDigest = image.split("@")[0] ?? ""
  const lastSlash = noDigest.lastIndexOf("/")
  const colon = noDigest.indexOf(":", lastSlash + 1)
  return colon === -1 ? noDigest : noDigest.slice(0, colon)
}

// D-LIVE-CNI: closed-world allowlist (Cilium agent DaemonSet in kube-system). The rule proves the
// NetworkPolicy-capable CNI agent is present and ready, not that every namespace is enforced.
// Cost: another NP-capable CNI would read as not evaluated until added; escape hatch: extend here.
function evaluateCni(snap: LiveSnapshot): LiveOutcome {
  const err = firstListError([["daemonsets kube-system", snap.kubeSystemDaemonSets]])
  if (err) return err
  const ds = (snap.kubeSystemDaemonSets as { ok: true; items: LiveDaemonSet[] }).items.find(
    (d) => nameOf(d) === "cilium",
  )
  const images = (ds?.spec?.template?.spec?.containers ?? []).map((c) => imageRepo(c.image ?? ""))
  if (!ds || !images.some((r) => CNI_IMAGE_REPO_RE.test(r))) {
    return notEvaluated("coverage_unknown", "no allow-listed NetworkPolicy-capable CNI agent (kube-system/cilium) found")
  }
  const desired = ds.status?.desiredNumberScheduled ?? 0
  const ready = ds.status?.numberReady ?? 0
  if (desired > 0 && ready === desired) {
    return {
      state: "passed",
      label: "tested",
      summary: `Cilium agent DaemonSet kube-system/cilium ready ${ready}/${desired} (CNI capability present; enforcement per namespace is not asserted)`,
    }
  }
  return failed(`CNI agent kube-system/cilium ready ${ready}/${desired}`, [
    {
      namespace: "kube-system",
      kind: "DaemonSet",
      name: "cilium",
      checkId: "LIVE-CNI-READY",
      message: `ready ${ready}/${desired}`,
    },
  ])
}

// --- CIS 5.3.2: every namespace has a NetworkPolicy ------------------------------------------------

function evaluateNamespacesHaveNetworkPolicy(snap: LiveSnapshot): LiveOutcome {
  const err = firstListError([
    ["namespaces", snap.namespaces],
    ["networkpolicies", snap.networkPolicies],
  ])
  if (err) return err
  const nsItems = (snap.namespaces as { ok: true; items: LiveNamespace[] }).items.filter(
    (n) => n.status?.phase !== "Terminating",
  )
  if (nsItems.length === 0) return notEvaluated("coverage_unknown", "namespace list returned no active namespaces")
  const withPolicy = new Set((snap.networkPolicies as { ok: true; items: LiveObject[] }).items.map(nsOf))
  const missing = nsItems.map(nameOf).filter((n) => n && !withPolicy.has(n))
  if (missing.length === 0) {
    return {
      state: "passed",
      label: "tested",
      summary: `${nsItems.length}/${nsItems.length} namespaces have at least one networking.k8s.io NetworkPolicy (CiliumNetworkPolicy not counted)`,
    }
  }
  return failed(
    `${missing.length}/${nsItems.length} namespaces have no networking.k8s.io NetworkPolicy`,
    missing.map((n) => ({
      namespace: "",
      kind: "Namespace",
      name: n,
      checkId: "KSV038",
      message: "no NetworkPolicy in namespace",
    })),
  )
}

// --- CIS 5.7.4: default namespace unused -----------------------------------------------------------

const DEFAULT_NS_ALLOWED: Readonly<Record<"services" | "configmaps", ReadonlySet<string>>> = {
  services: new Set(["kubernetes"]),
  // kube-root-ca.crt: injected into every namespace; istio-ca-*: injected by istiod.
  configmaps: new Set(["kube-root-ca.crt", "istio-ca-root-cert", "istio-ca-crl"]),
}

const DEFAULT_NS_KINDS: ReadonlyArray<readonly [DefaultNamespaceKind, string]> = [
  ["deployments", "Deployment"],
  ["statefulsets", "StatefulSet"],
  ["daemonsets", "DaemonSet"],
  ["replicasets", "ReplicaSet"],
  ["cronjobs", "CronJob"],
  ["services", "Service"],
  ["configmaps", "ConfigMap"],
]

function evaluateDefaultNamespaceUnused(snap: LiveSnapshot): LiveOutcome {
  const err = firstListError([
    ["pods", snap.pods],
    ...DEFAULT_NS_KINDS.map(([k]) => [`default ${k}`, snap.defaultNamespace[k]] as const),
  ])
  if (err) return err
  const findings: LiveFinding[] = []
  for (const p of (snap.pods as { ok: true; items: LivePod[] }).items) {
    if (nsOf(p) === "default") {
      findings.push({ namespace: "default", kind: "Pod", name: nameOf(p), checkId: "LIVE-DEFAULT-NS", message: "pod in default namespace" })
    }
  }
  for (const [key, kind] of DEFAULT_NS_KINDS) {
    const res = snap.defaultNamespace[key] as { ok: true; items: LiveObject[] }
    const allowed = key === "services" || key === "configmaps" ? DEFAULT_NS_ALLOWED[key] : undefined
    for (const o of res.items) {
      if (allowed?.has(nameOf(o))) continue
      findings.push({ namespace: "default", kind, name: nameOf(o), checkId: "LIVE-DEFAULT-NS", message: `${kind} in default namespace` })
    }
  }
  if (findings.length === 0) {
    return {
      state: "passed",
      label: "tested",
      summary:
        "default namespace holds no Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets or CronJobs; only system-injected Services/ConfigMaps (kubernetes, kube-root-ca.crt, istio-ca-*). Jobs and Secrets are not listed (no RBAC); Job Pods are covered via Pods.",
    }
  }
  return failed(`${findings.length} user object(s) in the default namespace`, findings)
}

// --- NSA 1.6: root group (KSV029 is not in the embedded catalogue; portal-side evaluation) ---------

function podRootGroupMessages(pod: LivePod): string[] {
  const msgs: string[] = []
  const psc = pod.spec?.securityContext
  if (psc?.runAsGroup === 0) msgs.push("pod runAsGroup 0")
  if (psc?.fsGroup === 0) msgs.push("pod fsGroup 0")
  if (psc?.supplementalGroups?.includes(0)) msgs.push("pod supplementalGroups contains 0")
  for (const c of [...(pod.spec?.containers ?? []), ...(pod.spec?.initContainers ?? [])]) {
    if (c.securityContext?.runAsGroup === 0) msgs.push(`container ${c.name ?? "?"} runAsGroup 0`)
  }
  return msgs
}

function podOwner(pod: LivePod): { kind: string; name: string } {
  const refs = pod.metadata?.ownerReferences ?? []
  const owner = refs.find((r) => r.controller === true) ?? refs[0]
  // Node-owned (mirror/static) pods are accepted per Pod, not per Node.
  if (owner?.kind === "Job" && owner.name) {
    // D-LIVE-CRONJOB-OWNER: Jobs are not listed (no RBAC), so a CronJob run is recognised by the
    // controller-generated name `<cronjob>-<scheduled minute since epoch, 8+ digits>`; exact acceptance
    // then matches the stable CronJob name. Cost: a hand-made Job named like that reads as a CronJob;
    // escape hatch: it is still matched on the exact name, never a pattern.
    const m = /^(.+)-\d{8,}$/.exec(owner.name)
    if (m?.[1]) return { kind: "CronJob", name: m[1] }
  }
  if (owner?.kind && owner.name && owner.kind !== "Node") return { kind: owner.kind, name: owner.name }
  return { kind: "Pod", name: nameOf(pod) }
}

function evaluateRootGroup(snap: LiveSnapshot): LiveOutcome {
  const err = firstListError([["pods", snap.pods]])
  if (err) return err
  const pods = (snap.pods as { ok: true; items: LivePod[] }).items.filter(isActivePod)
  if (pods.length === 0) return notEvaluated("coverage_unknown", "pod list returned no running pods")
  const byOwner = new Map<string, LiveFinding>()
  for (const pod of pods) {
    const msgs = podRootGroupMessages(pod)
    if (msgs.length === 0) continue
    const owner = podOwner(pod)
    const key = `${nsOf(pod)}\0${owner.kind}\0${owner.name}`
    if (!byOwner.has(key)) {
      byOwner.set(key, { namespace: nsOf(pod), kind: owner.kind, name: owner.name, checkId: "KSV029", message: msgs.join("; ") })
    }
  }
  if (byOwner.size === 0) {
    return {
      state: "passed",
      label: "tested",
      summary: `${pods.length} pods checked: none sets runAsGroup/fsGroup 0 or supplementalGroups 0 (portal-side check of explicit GID 0; an unset runAsGroup that defaults to GID 0 in the image is not flagged, same as the upstream check)`,
    }
  }
  return failed(`${byOwner.size} workload(s) set GID 0 explicitly`, Array.from(byOwner.values()))
}

// --- NSA 1.8 / PSS baseline 7 / PSS restricted 7: Unconfined AppArmor (field form) -----------------

// D-LIVE-APPARMOR: trivy KSV002 flags only the annotation
// `container.apparmor.security.beta.kubernetes.io/<c>: unconfined`; a pod or container that sets
// `securityContext.appArmorProfile.type: Unconfined` (measured live 2026-12-01: cilium, cilium-envoy)
// reads as KSV002 "success" although the runtime is unconfined, and PSS baseline treats Unconfined as a
// violation in either form. This rule reads the effective profile of every running container (container
// field, else pod field, plus the annotation) and fails on Unconfined. Cost: pods that really need
// Unconfined must be accepted explicitly; escape hatch: remove the three ids from LIVE_CONTROL_IDS.
const APPARMOR_ANNOTATION_PREFIX = "container.apparmor.security.beta.kubernetes.io/"

function unconfinedContainers(pod: LivePod): string[] {
  const podType = pod.spec?.securityContext?.appArmorProfile?.type
  const annotations = pod.metadata?.annotations ?? {}
  const out: string[] = []
  for (const c of [...(pod.spec?.containers ?? []), ...(pod.spec?.initContainers ?? [])]) {
    const name = c.name ?? "?"
    const fieldType = c.securityContext?.appArmorProfile?.type ?? podType
    const annotated = (annotations[`${APPARMOR_ANNOTATION_PREFIX}${name}`] ?? "").toLowerCase() === "unconfined"
    if (fieldType === "Unconfined" || annotated) {
      out.push(`${name} (${fieldType === "Unconfined" ? "field" : "annotation"})`)
    }
  }
  return out
}

function evaluateUnconfinedAppArmor(snap: LiveSnapshot): LiveOutcome {
  const err = firstListError([["pods", snap.pods]])
  if (err) return err
  const pods = (snap.pods as { ok: true; items: LivePod[] }).items.filter(isActivePod)
  if (pods.length === 0) return notEvaluated("coverage_unknown", "pod list returned no running pods")
  const byOwner = new Map<string, LiveFinding>()
  for (const pod of pods) {
    const hits = unconfinedContainers(pod)
    if (hits.length === 0) continue
    const owner = podOwner(pod)
    const key = `${nsOf(pod)}\0${owner.kind}\0${owner.name}`
    if (!byOwner.has(key)) {
      byOwner.set(key, { namespace: nsOf(pod), kind: owner.kind, name: owner.name, checkId: "KSV002", message: `AppArmor Unconfined: ${hits.join(", ")}` })
    }
  }
  if (byOwner.size === 0) {
    return {
      state: "passed",
      label: "tested",
      summary: `${pods.length} pods checked: no container runs with an Unconfined AppArmor profile (field at pod or container level, or annotation)`,
    }
  }
  return failed(`${byOwner.size} workload(s) run with an Unconfined AppArmor profile`, Array.from(byOwner.values()))
}

// --- NSA 4.0 / 4.1: ResourceQuota / LimitRange in every namespace that runs pods -------------------

function evaluatePodNamespacesHaveObject(
  snap: LiveSnapshot,
  objects: LiveList<LiveObject>,
  what: "ResourceQuota" | "LimitRange",
  checkId: string,
): LiveOutcome {
  const err = firstListError([
    ["pods", snap.pods],
    [what === "ResourceQuota" ? "resourcequotas" : "limitranges", objects],
  ])
  if (err) return err
  const podNs = new Set(
    (snap.pods as { ok: true; items: LivePod[] }).items.filter(isActivePod).map(nsOf).filter(Boolean),
  )
  if (podNs.size === 0) return notEvaluated("coverage_unknown", "pod list returned no running pods")
  const have = new Set((objects as { ok: true; items: LiveObject[] }).items.map(nsOf))
  const missing = Array.from(podNs).filter((n) => !have.has(n))
  if (missing.length === 0) {
    return {
      state: "passed",
      label: "tested",
      summary: `${podNs.size}/${podNs.size} namespaces that run pods have a ${what} (namespaces without pods are out of scope)`,
    }
  }
  return failed(
    `${missing.length}/${podNs.size} namespaces that run pods have no ${what}`,
    missing.map((n) => ({ namespace: "", kind: "Namespace", name: n, checkId, message: `no ${what} in namespace` })),
  )
}

// --- NSA 2.0 / KISA-NET-01: reconciliation (weaker "no failure recorded") -------------------------

// D-LIVE-RECONCILE: Trivy cannot say "this NetworkPolicy selects pods"; its KSV038 pass records are
// vacuous. This only reconciles coverage: every API NetworkPolicy has a ConfigAuditReport that records
// a KSV038 check, and no KSV038 failure exists (a failure already makes the control failed before this
// rule is consulted). A report without a KSV038 record (measured 2026-12-01: 3 of 41) is incomplete
// coverage, not a pass. Cost: weak label, never counted as tested; a NetworkPolicy without a report or
// KSV038 record yet is not evaluated. trivy-operator writes the id as `AVD-KSV-0038`, so ids go through
// normalizeCheckId (a raw === "KSV038" matched 0 of 54 live reports; measured 2026-12-01).
function evaluateNetworkPolicyReconciliation(snap: LiveSnapshot): LiveOutcome {
  const err = firstListError([
    ["networkpolicies", snap.networkPolicies],
    ["networkpolicy ConfigAuditReports", snap.networkPolicyReports],
  ])
  if (err) return err
  const nps = (snap.networkPolicies as { ok: true; items: LiveObject[] }).items
  if (nps.length === 0) return notEvaluated("coverage_unknown", "no NetworkPolicy objects to reconcile")
  const reported = new Set(
    (snap.networkPolicyReports as { ok: true; items: LiveObject[] }).items
      .filter((r) => r.report?.checks?.some((c) => normalizeCheckId(c.checkID ?? "") === "KSV038"))
      .map((r) => {
        const l = r.metadata?.labels ?? {}
        return `${l["trivy-operator.resource.namespace"] ?? nsOf(r)}/${l["trivy-operator.resource.name"] ?? ""}`
      }),
  )
  const unreported = nps.filter((np) => !reported.has(`${nsOf(np)}/${nameOf(np)}`))
  if (unreported.length > 0) {
    return notEvaluated(
      "coverage_unknown",
      `incomplete scanner coverage: ${nps.length - unreported.length}/${nps.length} NetworkPolicies have a ConfigAuditReport with a KSV038 record; missing: ${boundedItems(unreported.map((np) => `${nsOf(np)}/${nameOf(np)}`)).join(", ")}`,
    )
  }
  return {
    state: "passed",
    label: "no_failure_recorded",
    summary: `${nps.length}/${nps.length} NetworkPolicies have a KSV038 scanner record and none records a KSV038 failure (selector semantics are not tested; default-deny coverage is a separate control)`,
  }
}

export function evaluateLiveControl(
  frameworkId: string,
  controlId: string,
  snap: LiveSnapshot,
): LiveOutcome | null {
  if (!LIVE_CONTROL_IDS.has(`${frameworkId}:${controlId}`)) return null
  switch (`${frameworkId}:${controlId}`) {
    case `${CIS_FRAMEWORK_ID}:5.3.1`:
    case `${NSA_FRAMEWORK_ID}:3.0`:
      return evaluateCni(snap)
    case `${CIS_FRAMEWORK_ID}:5.3.2`:
      return evaluateNamespacesHaveNetworkPolicy(snap)
    case `${CIS_FRAMEWORK_ID}:5.7.4`:
      return evaluateDefaultNamespaceUnused(snap)
    case `${NSA_FRAMEWORK_ID}:1.6`:
      return evaluateRootGroup(snap)
    case `${NSA_FRAMEWORK_ID}:1.8`:
    case `${PSS_BASELINE_FRAMEWORK_ID}:7`:
    case `${PSS_RESTRICTED_FRAMEWORK_ID}:7`:
      return evaluateUnconfinedAppArmor(snap)
    case `${NSA_FRAMEWORK_ID}:4.0`:
      return evaluatePodNamespacesHaveObject(snap, snap.resourceQuotas, "ResourceQuota", "KSV040")
    case `${NSA_FRAMEWORK_ID}:4.1`:
      return evaluatePodNamespacesHaveObject(snap, snap.limitRanges, "LimitRange", "KSV039")
    case `${NSA_FRAMEWORK_ID}:2.0`:
    case `${KISA_FRAMEWORK_ID}:KISA-NET-01`:
      return evaluateNetworkPolicyReconciliation(snap)
    default:
      return null
  }
}

// --- merge into the framework control -----------------------------------------------------------

// D-LIVE-VACUOUS-KSV038: trivy-operator records KSV038 `success: true` on every resource kind it scans
// (measured 2026-12-01: ~100 on ReplicaSet/DaemonSet/StatefulSet/Pod/CronJob/Service/RoleBinding, 3 on
// NetworkPolicy of 41), so a Trivy "tested" pass on these three controls says nothing about NetworkPolicies.
// The live rule owns their verdict: the report pass is demoted to not_evaluated before the live merge
// (a Trivy failure is untouched). Cost: these controls lose a pass when the live lists fail; escape hatch:
// remove the id here to trust the report pass again.
const VACUOUS_REPORT_PASS_IDS: ReadonlySet<string> = new Set([
  `${CIS_FRAMEWORK_ID}:5.3.2`,
  `${NSA_FRAMEWORK_ID}:2.0`,
  `${KISA_FRAMEWORK_ID}:KISA-NET-01`,
])

export function demoteVacuousReportPass(frameworkId: string, control: ComplianceControl): ComplianceControl {
  if (!VACUOUS_REPORT_PASS_IDS.has(`${frameworkId}:${control.id}`)) return control
  if (control.evaluationState !== "passed" || control.testedByReport !== true || control.testedByBenchmark === true) {
    return control
  }
  return {
    ...control,
    passCount: 0,
    evaluationState: "not_evaluated",
    testedByReport: undefined,
    notEvaluatedReason: "no_evidence_in_report",
    notEvaluatedDetail: "KSV038 pass records are not NetworkPolicy-specific (scanner records success on every scanned kind)",
  }
}

/** Same target string trivy uses for a report (`<namespace>/<kind>-<name>`), for de-duplication. */
export function liveFindingTarget(f: LiveFinding): string {
  return `${f.namespace}/${f.kind.toLowerCase()}-${f.name}`
}

function evidenceFor(outcome: LiveOutcome, measuredAt: string): ComplianceLiveEvidence | undefined {
  if (outcome.state === "not_evaluated") return undefined
  const items =
    outcome.state === "failed"
      ? boundedItems(outcome.findings.map((f) => `${f.namespace ? `${f.namespace}/` : ""}${f.kind}/${f.name}: ${f.message}`))
      : outcome.items
  return {
    source: "k8s-api",
    label: outcome.state === "passed" ? outcome.label : "tested",
    measuredAt,
    summary: outcome.summary,
    ...(items && items.length > 0 ? { items } : {}),
  }
}

/**
 * Failure-first merge of a live outcome into a control already built from Trivy/kube-bench:
 * - live failed: always surfaces (combined with existing failures), each finding classified by
 *   `classify` (the exact-acceptance engine);
 * - live passed: only upgrades a not_evaluated control; never overrides a failure or an existing pass;
 * - live not_evaluated: only replaces the reason of a control that is itself not_evaluated.
 */
export function applyLiveOutcome(
  control: ComplianceControl,
  outcome: LiveOutcome | null,
  measuredAt: string,
  classify: (finding: LiveFinding) => LiveDisposition,
  alreadyCounted: ReadonlySet<string> = new Set(),
): ComplianceControl {
  if (!outcome) return control
  const state = control.evaluationState ?? (control.failCount > 0 ? "failed" : "not_evaluated")

  if (outcome.state === "failed") {
    // A resource Trivy already counted on this control (same target) is not counted twice, even when the
    // Trivy failure was dropped and the control is therefore not "failed".
    const fresh = outcome.findings.filter((f) => !alreadyCounted.has(liveFindingTarget(f)))
    if (fresh.length === 0) return control
    outcome = { ...outcome, findings: fresh }
    let actionable = 0
    let accepted = 0
    let dropped = 0
    const scopes = new Set<string>()
    if (control.accepted === true && control.acceptedScope) scopes.add(control.acceptedScope)
    for (const f of outcome.findings) {
      const disp = classify(f)
      if (disp.status === "accepted") {
        accepted++
        scopes.add(disp.scope)
      } else if (disp.status === "dropped") dropped++
      else actionable++
    }
    const totalFail = control.failCount + outcome.findings.length
    const totalActionable = (control.actionableFailCount ?? control.failCount) + actionable
    const totalAccepted = (control.acceptedFailCount ?? 0) + accepted
    const allAccepted = totalActionable === 0 && totalAccepted > 0
    const evidence = evidenceFor(outcome, measuredAt)
    return {
      ...control,
      passCount: 0,
      failCount: totalFail,
      actionableFailCount: totalActionable,
      acceptedFailCount: totalAccepted,
      droppedFailCount: (control.droppedFailCount ?? 0) + dropped,
      evaluationState: "failed",
      notEvaluatedReason: undefined,
      notEvaluatedDetail: undefined,
      testedByLive: undefined,
      accepted: allAccepted,
      acceptedScope: allAccepted ? (scopes.size === 1 ? (Array.from(scopes)[0] as AcceptedScope) : "mixed") : undefined,
      ...(evidence ? { liveEvidence: evidence } : {}),
    }
  }

  if (state !== "not_evaluated") return control

  if (outcome.state === "passed") {
    const evidence = evidenceFor(outcome, measuredAt)
    return {
      ...control,
      passCount: 1,
      failCount: 0,
      evaluationState: "passed",
      notEvaluatedReason: undefined,
      notEvaluatedDetail: undefined,
      ...(outcome.label === "tested" ? { testedByLive: true } : {}),
      ...(evidence ? { liveEvidence: evidence } : {}),
    }
  }

  return { ...control, evaluationState: "not_evaluated", notEvaluatedReason: outcome.reason, notEvaluatedDetail: outcome.detail }
}

// --- not applicable (evidence-gated on the measured Kubernetes version) ---------------------------

interface NotApplicableRule {
  minMajor: number
  minMinor: number
  detail: string
}

// D-NOT-APPLICABLE: the control's subject no longer exists in the measured Kubernetes version. The gate
// is the kube-bench-recorded kubernetesVersion, so the verdict is itself measured. Never counted as a pass
// and stays in the denominator. Sources: Kubernetes CHANGELOG-1.30 (SecurityContextDeny admission plugin
// removed, deprecated since 1.27) and CHANGELOG-1.24 (kube-apiserver --insecure-port removed).
// Cost: relies on the kube-bench record; escape hatch: delete the entry to return to manual.
const NOT_APPLICABLE_RULES: Readonly<Record<string, NotApplicableRule>> = {
  [`${CIS_FRAMEWORK_ID}:1.2.13`]: {
    minMajor: 1,
    minMinor: 30,
    detail: "SecurityContextDeny admission plugin was removed in Kubernetes 1.30; Pod Security Admission replaces it",
  },
  [`${NSA_FRAMEWORK_ID}:5.0`]: {
    minMajor: 1,
    minMinor: 24,
    detail: "kube-apiserver --insecure-port and --insecure-bind-address were removed in Kubernetes 1.24",
  },
}

export function applyNotApplicable(
  frameworkId: string,
  control: ComplianceControl,
  versionFloor: { major: number; minor: number; label: string } | null,
): ComplianceControl {
  const rule = NOT_APPLICABLE_RULES[`${frameworkId}:${control.id}`]
  if (!rule || !versionFloor) return control
  if ((control.evaluationState ?? "not_evaluated") !== "not_evaluated") return control
  if (versionFloor.major < rule.minMajor || (versionFloor.major === rule.minMajor && versionFloor.minor < rule.minMinor)) {
    return control
  }
  return {
    ...control,
    evaluationState: "not_evaluated",
    notEvaluatedReason: "not_applicable",
    notEvaluatedDetail: `${rule.detail} (kube-bench kubernetesVersion ${versionFloor.label}); not counted as pass`,
  }
}
