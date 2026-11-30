import { describe, expect, it } from "vitest"
import {
  applyLiveOutcome,
  applyNotApplicable,
  demoteVacuousReportPass,
  evaluateLiveControl,
  fetchLiveSnapshot,
  LIVE_CONTROL_IDS,
  type LiveDaemonSet,
  type LiveDisposition,
  type LiveList,
  type LiveNamespace,
  type LiveObject,
  type LiveOutcome,
  type LivePod,
  type LiveSnapshot,
} from "./compliance-live-controls"
import {
  buildBenchmarkStore,
  kubernetesVersionFloor,
  mergeMappedControlWithBenchmark,
  NSA_BENCHMARK_MAP,
  type BenchmarkStore,
} from "./kube-bench"
import type { ComplianceControl } from "@/types/compliance"

const CIS = "k8s-cis-1.23"
const NSA = "k8s-nsa-1.0"
const KISA = "k8s-kisa-1.0"

const ok = <T,>(items: T[]): LiveList<T> => ({ ok: true, items })
const err = (error: string, status?: number): LiveList<never> => ({ ok: false, error, ...(status ? { status } : {}) })

const ns = (name: string, phase = "Active"): LiveNamespace => ({ metadata: { name }, status: { phase } })
const obj = (namespace: string, name: string): LiveObject => ({ metadata: { namespace, name } })
const pod = (
  namespace: string,
  name: string,
  extra: Partial<LivePod> & { owner?: { kind: string; name: string } } = {},
): LivePod => ({
  metadata: {
    namespace,
    name,
    ...(extra.owner ? { ownerReferences: [{ kind: extra.owner.kind, name: extra.owner.name, controller: true }] } : {}),
  },
  spec: extra.spec ?? { containers: [{ name: "c" }] },
  status: extra.status ?? { phase: "Running" },
})
const cilium = (desired: number, ready: number, image = "quay.io/cilium/cilium:v1.19.4"): LiveDaemonSet => ({
  metadata: { namespace: "kube-system", name: "cilium" },
  spec: { template: { spec: { containers: [{ name: "cilium-agent", image }] } } },
  status: { desiredNumberScheduled: desired, numberReady: ready },
})

function snapshot(overrides: Partial<LiveSnapshot> = {}): LiveSnapshot {
  const empty = ok<LiveObject>([])
  return {
    measuredAt: "2026-12-01T00:00:00Z",
    namespaces: ok([ns("default"), ns("a"), ns("b")]),
    pods: ok([pod("a", "a-1"), pod("b", "b-1")]),
    networkPolicies: ok([obj("default", "np"), obj("a", "np"), obj("b", "np")]),
    resourceQuotas: ok([obj("a", "q"), obj("b", "q")]),
    limitRanges: ok([obj("a", "l"), obj("b", "l")]),
    kubeSystemDaemonSets: ok([cilium(1, 1)]),
    defaultNamespace: {
      deployments: empty,
      statefulsets: empty,
      daemonsets: empty,
      replicasets: empty,
      cronjobs: empty,
      services: ok([obj("default", "kubernetes")]),
      configmaps: ok([obj("default", "kube-root-ca.crt"), obj("default", "istio-ca-root-cert"), obj("default", "istio-ca-crl")]),
    },
    networkPolicyReports: ok([
      npReport("default", "np"),
      npReport("a", "np"),
      npReport("b", "np"),
    ]),
    ...overrides,
  }
}

function npReport(namespace: string, name: string, withKsv038 = true, checkID = "KSV038"): LiveObject {
  return {
    metadata: {
      namespace,
      name: `networkpolicy-${name}`,
      labels: {
        "trivy-operator.resource.kind": "NetworkPolicy",
        "trivy-operator.resource.name": name,
        "trivy-operator.resource.namespace": namespace,
      },
    },
    report: { checks: withKsv038 ? [{ checkID }] : [] },
  }
}

const evalOne = (fw: string, id: string, snap: LiveSnapshot): LiveOutcome => {
  const out = evaluateLiveControl(fw, id, snap)
  if (!out) throw new Error(`no live rule for ${fw}:${id}`)
  return out
}

describe("evaluateLiveControl registry", () => {
  it("covers exactly the twelve live controls and nothing else", () => {
    expect(Array.from(LIVE_CONTROL_IDS).sort()).toEqual(
      [
        `${CIS}:5.3.1`, `${CIS}:5.3.2`, `${CIS}:5.7.4`,
        `${NSA}:1.6`, `${NSA}:2.0`, `${NSA}:3.0`, `${NSA}:4.0`, `${NSA}:4.1`,
        `${KISA}:KISA-NET-01`,
        `${NSA}:1.8`, "k8s-pss-baseline-0.1:7", "k8s-pss-restricted-0.1:7",
      ].sort(),
    )
  })

  it.each([
    [CIS, "3.1.1"], [CIS, "3.2.2"], [CIS, "5.4.1"], [CIS, "5.4.2"], [CIS, "5.5.1"], [CIS, "5.7.1"],
    [CIS, "1.2.13"], [NSA, "5.0"], [NSA, "6.0"], [NSA, "8.0"], [NSA, "5.3.1"], ["k8s-pss-baseline-0.1", "5.3.1"],
  ])("never evaluates manual or foreign control %s %s from the live API", (fw, id) => {
    expect(evaluateLiveControl(fw, id, snapshot())).toBeNull()
  })
})

describe("CIS 5.3.1 / NSA 3.0 CNI supports NetworkPolicy", () => {
  it.each([[CIS, "5.3.1"], [NSA, "3.0"]])("%s %s passes when the Cilium agent DaemonSet is ready", (fw, id) => {
    const out = evalOne(fw, id, snapshot())
    expect(out).toMatchObject({ state: "passed", label: "tested" })
    expect(out.state === "passed" && out.summary).toContain("1/1")
    expect(out.state === "passed" && out.summary).toContain("enforcement per namespace is not asserted")
  })

  it("accepts a mirrored registry path for the cilium image", () => {
    const out = evalOne(CIS, "5.3.1", snapshot({ kubeSystemDaemonSets: ok([cilium(2, 2, "registry.local:5000/cilium/cilium@sha256:abc")]) }))
    expect(out).toMatchObject({ state: "passed" })
  })

  it("fails when the agent is not fully ready and never passes on zero desired", () => {
    expect(evalOne(CIS, "5.3.1", snapshot({ kubeSystemDaemonSets: ok([cilium(2, 1)]) }))).toMatchObject({ state: "failed" })
    expect(evalOne(CIS, "5.3.1", snapshot({ kubeSystemDaemonSets: ok([cilium(0, 0)]) }))).toMatchObject({ state: "failed" })
  })

  it("is not evaluated when no allow-listed CNI is found, the image is foreign, or the list errors", () => {
    expect(evalOne(CIS, "5.3.1", snapshot({ kubeSystemDaemonSets: ok([]) }))).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
    expect(evalOne(CIS, "5.3.1", snapshot({ kubeSystemDaemonSets: ok([cilium(1, 1, "evil.io/not-cilium:1")]) }))).toMatchObject({ state: "not_evaluated" })
    expect(evalOne(NSA, "3.0", snapshot({ kubeSystemDaemonSets: err("K8s API 500 for /x") }))).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
    expect(evalOne(NSA, "3.0", snapshot({ kubeSystemDaemonSets: err("K8s API 403 Forbidden", 403) }))).toMatchObject({ state: "not_evaluated", reason: "rbac_not_granted" })
  })
})

describe("CIS 5.3.2 every namespace has a NetworkPolicy", () => {
  it("passes when every active namespace has at least one NetworkPolicy", () => {
    expect(evalOne(CIS, "5.3.2", snapshot())).toMatchObject({ state: "passed", label: "tested" })
  })

  it("fails listing each namespace without one and ignores Terminating namespaces", () => {
    const out = evalOne(CIS, "5.3.2", snapshot({
      namespaces: ok([ns("default"), ns("a"), ns("b"), ns("c"), ns("gone", "Terminating")]),
      networkPolicies: ok([obj("a", "np"), obj("b", "np")]),
    }))
    expect(out.state).toBe("failed")
    expect(out.state === "failed" && out.findings.map((f) => f.name)).toEqual(["c", "default"])
    expect(out.state === "failed" && out.findings.every((f) => f.kind === "Namespace")).toBe(true)
  })

  it("is not evaluated (never pass) on list errors or an empty namespace list", () => {
    expect(evalOne(CIS, "5.3.2", snapshot({ networkPolicies: err("boom") }))).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
    expect(evalOne(CIS, "5.3.2", snapshot({ namespaces: err("boom") }))).toMatchObject({ state: "not_evaluated" })
    expect(evalOne(CIS, "5.3.2", snapshot({ namespaces: ok([]) }))).toMatchObject({ state: "not_evaluated" })
  })
})

describe("CIS 5.7.4 default namespace unused", () => {
  it("passes only on successful lists with no user objects (empty set is the evidence)", () => {
    expect(evalOne(CIS, "5.7.4", snapshot())).toMatchObject({ state: "passed", label: "tested" })
  })

  it.each([
    ["pod", () => snapshot({ pods: ok([pod("default", "p")]) })],
    ["deployment", () => { const s = snapshot(); s.defaultNamespace.deployments = ok([obj("default", "d")]); return s }],
    ["cronjob", () => { const s = snapshot(); s.defaultNamespace.cronjobs = ok([obj("default", "c")]); return s }],
    ["user service", () => { const s = snapshot(); s.defaultNamespace.services = ok([obj("default", "kubernetes"), obj("default", "web")]); return s }],
    ["user configmap", () => { const s = snapshot(); s.defaultNamespace.configmaps = ok([obj("default", "kube-root-ca.crt"), obj("default", "app-cfg")]); return s }],
  ])("fails when default holds a %s", (_label, make) => {
    const out = evalOne(CIS, "5.7.4", make())
    expect(out.state).toBe("failed")
    expect(out.state === "failed" && out.findings.every((f) => f.namespace === "default")).toBe(true)
  })

  it("is not evaluated when any one of the lists failed (no partial pass)", () => {
    const s = snapshot()
    s.defaultNamespace.replicasets = err("K8s API 403", 403)
    expect(evalOne(CIS, "5.7.4", s)).toMatchObject({ state: "not_evaluated", reason: "rbac_not_granted" })
    expect(evalOne(CIS, "5.7.4", snapshot({ pods: err("boom") }))).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
  })
})

describe("NSA 1.6 root group (GID 0)", () => {
  const withGroup = (spec: LivePod["spec"], owner?: { kind: string; name: string }) =>
    snapshot({ pods: ok([pod("a", "ok-1"), pod("istio-system", "istio-cni-node-xyz", { spec, owner })]) })

  it("passes when no pod sets GID 0 explicitly", () => {
    expect(evalOne(NSA, "1.6", snapshot())).toMatchObject({ state: "passed", label: "tested" })
    expect(evalOne(NSA, "1.6", withGroup({ containers: [{ name: "c", securityContext: { runAsGroup: 10100 } }] }))).toMatchObject({ state: "passed" })
  })

  it.each([
    ["container runAsGroup 0", { containers: [{ name: "install-cni", securityContext: { runAsGroup: 0 } }] }],
    ["init container runAsGroup 0", { containers: [{ name: "c" }], initContainers: [{ name: "i", securityContext: { runAsGroup: 0 } }] }],
    ["pod fsGroup 0", { securityContext: { fsGroup: 0 }, containers: [{ name: "c" }] }],
    ["pod runAsGroup 0", { securityContext: { runAsGroup: 0 }, containers: [{ name: "c" }] }],
    ["supplementalGroups 0", { securityContext: { supplementalGroups: [1000, 0] }, containers: [{ name: "c" }] }],
  ] as const)("fails on %s and reports the controller owner (not the pod)", (_l, spec) => {
    const out = evalOne(NSA, "1.6", withGroup(spec as unknown as LivePod["spec"], { kind: "DaemonSet", name: "istio-cni-node" }))
    expect(out.state).toBe("failed")
    expect(out.state === "failed" && out.findings).toEqual([
      expect.objectContaining({ namespace: "istio-system", kind: "DaemonSet", name: "istio-cni-node", checkId: "KSV029" }),
    ])
  })

  it("reports a CronJob run under the CronJob name, and a plain Job under its own name", () => {
    const bad = { containers: [{ name: "c", securityContext: { runAsGroup: 0 } }] }
    const out = evalOne(NSA, "1.6", snapshot({
      pods: ok([
        pod("x", "cis-bench-29412345-abcde", { spec: bad, owner: { kind: "Job", name: "cis-bench-29412345" } }),
        pod("x", "migrate-abcde", { spec: bad, owner: { kind: "Job", name: "migrate" } }),
      ]),
    }))
    expect(out.state === "failed" && out.findings.map((f) => `${f.kind}/${f.name}`).sort()).toEqual(["CronJob/cis-bench", "Job/migrate"])
  })

  it("deduplicates pods of one controller and ignores finished pods", () => {
    const bad = { containers: [{ name: "c", securityContext: { runAsGroup: 0 } }] }
    const out = evalOne(NSA, "1.6", snapshot({
      pods: ok([
        pod("x", "w-1", { spec: bad, owner: { kind: "ReplicaSet", name: "w-abc" } }),
        pod("x", "w-2", { spec: bad, owner: { kind: "ReplicaSet", name: "w-abc" } }),
        pod("x", "done", { spec: bad, status: { phase: "Succeeded" } }),
      ]),
    }))
    expect(out.state === "failed" && out.findings).toHaveLength(1)
  })

  it("is not evaluated on a failed or empty pod list", () => {
    expect(evalOne(NSA, "1.6", snapshot({ pods: err("boom") }))).toMatchObject({ state: "not_evaluated" })
    expect(evalOne(NSA, "1.6", snapshot({ pods: ok([]) }))).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
  })
})

describe("NSA 4.0 ResourceQuota / 4.1 LimitRange", () => {
  it("passes when every pod-bearing namespace has the object (empty namespaces are out of scope)", () => {
    expect(evalOne(NSA, "4.0", snapshot())).toMatchObject({ state: "passed", label: "tested" })
    expect(evalOne(NSA, "4.1", snapshot())).toMatchObject({ state: "passed", label: "tested" })
  })

  it("fails per pod-bearing namespace without the object", () => {
    const q = evalOne(NSA, "4.0", snapshot({ resourceQuotas: ok([obj("a", "q")]) }))
    expect(q.state === "failed" && q.findings.map((f) => f.name)).toEqual(["b"])
    const l = evalOne(NSA, "4.1", snapshot({ limitRanges: ok([]) }))
    expect(l.state === "failed" && l.findings.map((f) => f.name)).toEqual(["a", "b"])
  })

  it("a quota in a namespace without pods does not satisfy another namespace", () => {
    const out = evalOne(NSA, "4.0", snapshot({ resourceQuotas: ok([obj("dev", "dev-quota")]) }))
    expect(out.state === "failed" && out.findings.map((f) => f.name)).toEqual(["a", "b"])
  })

  it("4.1 without the limitranges RBAC rule is not evaluated as rbac_not_granted, never pass", () => {
    const out = evalOne(NSA, "4.1", snapshot({ limitRanges: err("K8s API 403 Forbidden for /api/v1/limitranges", 403) }))
    expect(out).toMatchObject({ state: "not_evaluated", reason: "rbac_not_granted" })
  })

  it("is not evaluated on other list errors or when no pod is running", () => {
    expect(evalOne(NSA, "4.0", snapshot({ resourceQuotas: err("boom") }))).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
    expect(evalOne(NSA, "4.0", snapshot({ pods: err("boom") }))).toMatchObject({ state: "not_evaluated" })
    expect(evalOne(NSA, "4.0", snapshot({ pods: ok([]) }))).toMatchObject({ state: "not_evaluated" })
  })
})

describe("NSA 2.0 / KISA-NET-01 reconciliation (no failure recorded, never tested)", () => {
  it.each([[NSA, "2.0"], [KISA, "KISA-NET-01"]])("%s %s is the weaker label when every NetworkPolicy has a report", (fw, id) => {
    const out = evalOne(fw, id, snapshot())
    expect(out).toMatchObject({ state: "passed", label: "no_failure_recorded" })
  })

  // Live trivy-operator form: `AVD-KSV-0038` (6588 of ~6600 live check records use the AVD- prefix).
  it.each([[NSA, "2.0"], [KISA, "KISA-NET-01"]])("%s %s passes when every NetworkPolicy has an AVD-KSV-0038 record", (fw, id) => {
    const AVD = "AVD-KSV-0038"
    const reports = ok([npReport("default", "np", true, AVD), npReport("a", "np", true, AVD), npReport("b", "np", true, AVD)])
    expect(evalOne(fw, id, snapshot({ networkPolicyReports: reports }))).toMatchObject({ state: "passed", label: "no_failure_recorded" })
  })

  it("is not evaluated when one NetworkPolicy has no AVD-KSV-0038 record, and ignores other AVD ids", () => {
    const AVD = "AVD-KSV-0038"
    const reports = ok([npReport("default", "np", true, AVD), npReport("a", "np", true, AVD), npReport("b", "np", true, "AVD-KSV-0001")])
    const out = evalOne(NSA, "2.0", snapshot({ networkPolicyReports: reports }))
    expect(out).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
    expect(out.state === "not_evaluated" && out.detail).toContain("2/3 NetworkPolicies")
    expect(out.state === "not_evaluated" && out.detail).toContain("b/np")
  })

  it("is not evaluated, with the covered count, when a report lacks a KSV038 record (3 of 3 reports exist, 1 of 3 records)", () => {
    const reports = ok([npReport("default", "np"), npReport("a", "np", false), npReport("b", "np", false)])
    for (const [fw, id] of [[NSA, "2.0"], [KISA, "KISA-NET-01"]] as const) {
      const out = evalOne(fw, id, snapshot({ networkPolicyReports: reports }))
      expect(out).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
      expect(out.state === "not_evaluated" && out.detail).toContain("1/3 NetworkPolicies")
      expect(out.state === "not_evaluated" && out.detail).toContain("a/np")
    }
  })

  it("is not evaluated when a NetworkPolicy has no report yet, or inputs are missing", () => {
    const out = evalOne(NSA, "2.0", snapshot({ networkPolicyReports: ok([npReport("a", "np"), npReport("b", "np")]) }))
    expect(out).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
    expect(out.state === "not_evaluated" && out.detail).toContain("default/np")
    expect(evalOne(NSA, "2.0", snapshot({ networkPolicies: ok([]) }))).toMatchObject({ state: "not_evaluated" })
    expect(evalOne(KISA, "KISA-NET-01", snapshot({ networkPolicyReports: err("boom") }))).toMatchObject({ state: "not_evaluated" })
    expect(evalOne(KISA, "KISA-NET-01", snapshot({ networkPolicies: err("boom") }))).toMatchObject({ state: "not_evaluated" })
  })
})

describe("fetchLiveSnapshot", () => {
  it("fails each list independently and never throws", async () => {
    const calls: string[] = []
    const snap = await fetchLiveSnapshot(
      async <T,>(path: string): Promise<LiveList<T>> => {
        calls.push(path)
        return path.endsWith("/limitranges") ? { ok: false, error: "403", status: 403 } : { ok: true, items: [] as T[] }
      },
      ok([]),
      "2026-12-01T00:00:00Z",
    )
    expect(snap.limitRanges).toMatchObject({ ok: false, status: 403 })
    expect(snap.pods).toMatchObject({ ok: true })
    expect(calls).toHaveLength(13)
    expect(calls).toContain("/apis/apps/v1/namespaces/kube-system/daemonsets")
    expect(calls.every((c) => !c.includes("secrets"))).toBe(true)
  })
})

describe("applyLiveOutcome merge precedence", () => {
  const classifyActionable = (): LiveDisposition => ({ status: "actionable" })
  const control = (over: Partial<ComplianceControl> = {}): ComplianceControl => ({
    id: "x",
    name: "x",
    severity: "Medium",
    passCount: 0,
    failCount: 0,
    evaluationState: "not_evaluated",
    notEvaluatedReason: "summary_only",
    ...over,
  })
  const failedOut: LiveOutcome = {
    state: "failed",
    summary: "1 offender",
    findings: [{ namespace: "istio-system", kind: "DaemonSet", name: "istio-cni-node", checkId: "KSV029", message: "gid 0" }],
  }
  const passedOut: LiveOutcome = { state: "passed", label: "tested", summary: "ok" }
  const weakOut: LiveOutcome = { state: "passed", label: "no_failure_recorded", summary: "weak" }
  const neOut: LiveOutcome = { state: "not_evaluated", reason: "rbac_not_granted", detail: "403" }

  it("live pass upgrades not_evaluated to tested pass and clears the reason", () => {
    const merged = applyLiveOutcome(control(), passedOut, "t", classifyActionable)
    expect(merged).toMatchObject({ evaluationState: "passed", testedByLive: true, passCount: 1, notEvaluatedReason: undefined })
    expect(merged.liveEvidence).toMatchObject({ source: "k8s-api", label: "tested", summary: "ok", measuredAt: "t" })
  })

  it("the weaker no-failure label passes without testedByLive", () => {
    const merged = applyLiveOutcome(control(), weakOut, "t", classifyActionable)
    expect(merged.evaluationState).toBe("passed")
    expect(merged.testedByLive).toBeUndefined()
    expect(merged.liveEvidence?.label).toBe("no_failure_recorded")
  })

  it("live pass never overrides an existing failure or an existing pass", () => {
    const failedCtl = control({ evaluationState: "failed", failCount: 2, actionableFailCount: 2, notEvaluatedReason: undefined })
    expect(applyLiveOutcome(failedCtl, passedOut, "t", classifyActionable)).toBe(failedCtl)
    const passedCtl = control({ evaluationState: "passed", testedByBenchmark: true, notEvaluatedReason: undefined })
    expect(applyLiveOutcome(passedCtl, passedOut, "t", classifyActionable)).toBe(passedCtl)
  })

  it("live failure wins over a pass and over not_evaluated, and adds to existing failures", () => {
    const fromNe = applyLiveOutcome(control(), failedOut, "t", classifyActionable)
    expect(fromNe).toMatchObject({ evaluationState: "failed", failCount: 1, actionableFailCount: 1, accepted: false })
    expect(fromNe.notEvaluatedReason).toBeUndefined()
    const fromPass = applyLiveOutcome(control({ evaluationState: "passed", testedByReport: true, notEvaluatedReason: undefined }), failedOut, "t", classifyActionable)
    expect(fromPass.evaluationState).toBe("failed")
    const existing = control({ evaluationState: "failed", failCount: 2, actionableFailCount: 1, acceptedFailCount: 1, accepted: false, notEvaluatedReason: undefined })
    expect(applyLiveOutcome(existing, failedOut, "t", classifyActionable)).toMatchObject({ failCount: 3, actionableFailCount: 2, acceptedFailCount: 1 })
  })

  it("routes live failures through the classifier: accepted-only failure is accepted with its scope", () => {
    const merged = applyLiveOutcome(control(), failedOut, "t", () => ({ status: "accepted", scope: "upstream" }))
    expect(merged).toMatchObject({ evaluationState: "failed", actionableFailCount: 0, acceptedFailCount: 1, accepted: true, acceptedScope: "upstream" })
    expect(merged.testedByLive).toBeUndefined()
  })

  it("dropped findings count as dropped, not actionable", () => {
    const merged = applyLiveOutcome(control(), failedOut, "t", () => ({ status: "dropped" }))
    expect(merged).toMatchObject({ failCount: 1, actionableFailCount: 0, droppedFailCount: 1, accepted: false })
  })

  it("live not_evaluated only replaces the reason of a not_evaluated control; passes and failures stay", () => {
    expect(applyLiveOutcome(control(), neOut, "t", classifyActionable)).toMatchObject({
      evaluationState: "not_evaluated",
      notEvaluatedReason: "rbac_not_granted",
      notEvaluatedDetail: "403",
    })
    const passedCtl = control({ evaluationState: "passed", testedByBenchmark: true, notEvaluatedReason: undefined })
    expect(applyLiveOutcome(passedCtl, neOut, "t", classifyActionable)).toBe(passedCtl)
  })

  it("returns the control untouched when there is no live rule", () => {
    const c = control()
    expect(applyLiveOutcome(c, null, "t", classifyActionable)).toBe(c)
  })
})

// --- kube-bench: NSA mapping and not-applicable gate ---------------------------------------------

function benchRecord(over: { version?: string | null; results?: Array<{ id: string; status?: "PASS" | "FAIL" | "WARN" }> } = {}) {
  const ids: Array<{ id: string; status?: "PASS" | "FAIL" | "WARN" }> =
    over.results ?? [...NSA_BENCHMARK_MAP["6.0"], ...NSA_BENCHMARK_MAP["8.0"]].map((id) => ({ id }))
  const results = ids.map((r) => ({
    controlId: r.id,
    section: r.id.split(".").slice(0, 2).join("."),
    text: r.id,
    status: r.status ?? "PASS",
    scored: true,
    type: "automated",
    actualValue: "",
    expectedResult: "",
    reason: "",
  }))
  const count = (s: string) => results.filter((r) => r.status === s).length
  return {
    schemaVersion: 1,
    tool: "kube-bench",
    toolVersion: "0.16.0",
    benchmarkId: "cis-1.23",
    node: "m1",
    nodeRoles: ["control-plane"],
    ...(over.version === null ? {} : { kubernetesVersion: over.version ?? "v1.35.7" }),
    finishedAt: new Date(Date.now() - 3600_000).toISOString(),
    status: "complete",
    totals: { pass: count("PASS"), fail: count("FAIL"), warn: count("WARN"), info: 0 },
    results,
  }
}

function benchStore(record: unknown): BenchmarkStore {
  return buildBenchmarkStore({
    configMapRes: { ok: true, data: { items: [{ metadata: { name: "cis-bench-m1-latest" }, data: { "record.json": JSON.stringify(record) } }] } },
    nodesAvailable: true,
    clusterNodes: new Map([["m1", "master" as const]]),
  })
}

const nsaControl = (id: string): ComplianceControl => ({
  id,
  name: id,
  severity: "Medium",
  passCount: 0,
  failCount: 0,
  evaluationState: "not_evaluated",
  notEvaluatedReason: "manual",
})

describe("NSA 6.0 / 8.0 kube-bench mapping", () => {
  it("maps 6.0 to the eight kubeconfig permission/ownership checks and 8.0 to 3.2.1", () => {
    expect(NSA_BENCHMARK_MAP["6.0"]).toEqual(["1.1.13", "1.1.14", "1.1.15", "1.1.16", "1.1.17", "1.1.18", "4.1.5", "4.1.6"])
    expect(NSA_BENCHMARK_MAP["8.0"]).toEqual(["3.2.1"])
  })

  it("passes (tested by benchmark) only when every mapped id PASSes", () => {
    const store = benchStore(benchRecord())
    for (const id of ["6.0", "8.0"]) {
      const merged = mergeMappedControlWithBenchmark(nsaControl(id), NSA_BENCHMARK_MAP[id], store)
      expect(merged).toMatchObject({ evaluationState: "passed", testedByBenchmark: true })
      expect(merged.benchmarkEvidence).toMatchObject({ tool: "kube-bench", verdict: "passed" })
    }
  })

  it("one FAIL fails the control; one WARN keeps it not evaluated", () => {
    const failing = benchStore(benchRecord({ results: [...NSA_BENCHMARK_MAP["6.0"]].map((id) => ({ id, status: id === "4.1.5" ? "FAIL" : "PASS" })) }))
    const failed = mergeMappedControlWithBenchmark(nsaControl("6.0"), NSA_BENCHMARK_MAP["6.0"], failing)
    expect(failed).toMatchObject({ evaluationState: "failed", actionableFailCount: 1, testedByBenchmark: true })
    const warn = benchStore(benchRecord({ results: [...NSA_BENCHMARK_MAP["6.0"]].map((id) => ({ id, status: id === "1.1.13" ? "WARN" : "PASS" })) }))
    const ne = mergeMappedControlWithBenchmark(nsaControl("6.0"), NSA_BENCHMARK_MAP["6.0"], warn)
    expect(ne).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "manual" })
    expect(ne.testedByBenchmark).not.toBe(true)
  })

  it("a missing mapped id (partial record) is not a pass", () => {
    const store = benchStore(benchRecord({ results: NSA_BENCHMARK_MAP["6.0"].slice(0, 7).map((id) => ({ id })) }))
    const merged = mergeMappedControlWithBenchmark(nsaControl("6.0"), NSA_BENCHMARK_MAP["6.0"], store)
    expect(merged).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "benchmark_missing" })
  })

  it("without any kube-bench record the control is returned unchanged", () => {
    const empty = buildBenchmarkStore({ configMapRes: { ok: true, data: { items: [] } }, nodesAvailable: true, clusterNodes: new Map([["m1", "master" as const]]) })
    const c = nsaControl("8.0")
    expect(mergeMappedControlWithBenchmark(c, NSA_BENCHMARK_MAP["8.0"], empty)).toBe(c)
  })

  it("a Trivy failure on the control is never hidden by a benchmark pass", () => {
    const trivyFailed: ComplianceControl = { ...nsaControl("8.0"), evaluationState: "failed", failCount: 1, actionableFailCount: 1, notEvaluatedReason: undefined }
    const merged = mergeMappedControlWithBenchmark(trivyFailed, NSA_BENCHMARK_MAP["8.0"], benchStore(benchRecord()))
    expect(merged).toMatchObject({ evaluationState: "failed", failCount: 1 })
  })
})

describe("not applicable (CIS 1.2.13, NSA 5.0) is evidence-gated and never a pass", () => {
  const floor = (v: string | null) => kubernetesVersionFloor(benchStore(benchRecord({ version: v })))

  it("reads the Kubernetes version from the kube-bench record and fails closed without it", () => {
    expect(floor("v1.35.7")).toMatchObject({ major: 1, minor: 35 })
    expect(floor(null)).toBeNull()
    expect(floor("garbage")).toBeNull()
    expect(kubernetesVersionFloor(buildBenchmarkStore({ configMapRes: { ok: false, error: "x" }, nodesAvailable: true, clusterNodes: new Map() }))).toBeNull()
  })

  it("marks CIS 1.2.13 and NSA 5.0 not_applicable on 1.35 but keeps them not_evaluated (not passed)", () => {
    const cis = applyNotApplicable(CIS, { ...nsaControl("1.2.13"), notEvaluatedReason: "manual" }, floor("v1.35.7"))
    expect(cis).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "not_applicable" })
    expect(cis.notEvaluatedDetail).toContain("v1.35.7")
    expect(cis.testedByBenchmark).toBeUndefined()
    expect(cis.testedByLive).toBeUndefined()
    expect(applyNotApplicable(NSA, nsaControl("5.0"), floor("v1.35.7"))).toMatchObject({ notEvaluatedReason: "not_applicable" })
  })

  it("honours the version gates: 1.2.13 needs >= 1.30, NSA 5.0 needs >= 1.24", () => {
    expect(applyNotApplicable(CIS, nsaControl("1.2.13"), floor("v1.29.9")).notEvaluatedReason).toBe("manual")
    expect(applyNotApplicable(CIS, nsaControl("1.2.13"), floor("v1.30.0")).notEvaluatedReason).toBe("not_applicable")
    expect(applyNotApplicable(NSA, nsaControl("5.0"), floor("v1.23.17")).notEvaluatedReason).toBe("manual")
    expect(applyNotApplicable(NSA, nsaControl("5.0"), floor("v1.24.0")).notEvaluatedReason).toBe("not_applicable")
  })

  it("no version evidence, other controls, or a control that already has a verdict are untouched", () => {
    const c = nsaControl("1.2.13")
    expect(applyNotApplicable(CIS, c, null)).toBe(c)
    const other = nsaControl("1.2.12")
    expect(applyNotApplicable(CIS, other, floor("v1.35.7"))).toBe(other)
    const failed: ComplianceControl = { ...c, evaluationState: "failed", failCount: 1 }
    expect(applyNotApplicable(CIS, failed, floor("v1.35.7"))).toBe(failed)
  })
})

describe("vacuous KSV038 report passes are demoted before the live merge", () => {
  const reportPassed = (id: string): ComplianceControl => ({
    id,
    name: id,
    severity: "Medium",
    passCount: 4,
    failCount: 0,
    evaluationState: "passed",
    testedByReport: true,
  })

  it.each([[CIS, "5.3.2"], [NSA, "2.0"], [KISA, "KISA-NET-01"]])("%s %s: a Trivy tested pass becomes not_evaluated", (fw, id) => {
    const demoted = demoteVacuousReportPass(fw, reportPassed(id))
    expect(demoted).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "no_evidence_in_report", passCount: 0 })
    expect(demoted.testedByReport).toBeUndefined()
  })

  it("leaves other controls, failures, benchmark-tested passes and non-passes untouched", () => {
    const other = reportPassed("1.1.1")
    expect(demoteVacuousReportPass(CIS, other)).toBe(other)
    const failed: ComplianceControl = { ...reportPassed("5.3.2"), evaluationState: "failed", failCount: 1 }
    expect(demoteVacuousReportPass(CIS, failed)).toBe(failed)
    const bench: ComplianceControl = { ...reportPassed("5.3.2"), testedByBenchmark: true }
    expect(demoteVacuousReportPass(CIS, bench)).toBe(bench)
    const ne: ComplianceControl = { ...reportPassed("5.3.2"), evaluationState: "not_evaluated", testedByReport: undefined }
    expect(demoteVacuousReportPass(CIS, ne)).toBe(ne)
  })
})

describe("NSA 1.8 / PSS baseline 7 / PSS restricted 7 Unconfined AppArmor (field form is a fail)", () => {
  const PSS_B = "k8s-pss-baseline-0.1"
  const PSS_R = "k8s-pss-restricted-0.1"
  const apparmorPod = (spec: LivePod["spec"], annotations?: Record<string, string>, owner = { kind: "DaemonSet", name: "cilium" }): LivePod => ({
    metadata: { namespace: "kube-system", name: "cilium-x", ownerReferences: [{ kind: owner.kind, name: owner.name, controller: true }], ...(annotations ? { annotations } : {}) },
    spec,
    status: { phase: "Running" },
  })
  const withPods = (...pods: LivePod[]) => snapshot({ pods: ok([pod("a", "a-1"), ...pods]) })
  const targets: Array<[string, string]> = [[NSA, "1.8"], [PSS_B, "7"], [PSS_R, "7"]]

  it.each(targets)("%s %s passes when nothing is Unconfined", (fw, id) => {
    expect(evalOne(fw, id, snapshot())).toMatchObject({ state: "passed", label: "tested" })
    const rd = apparmorPod({ securityContext: { appArmorProfile: { type: "RuntimeDefault" } }, containers: [{ name: "c" }] })
    expect(evalOne(fw, id, withPods(rd))).toMatchObject({ state: "passed" })
  })

  it.each(targets)("%s %s fails on pod-level field-form Unconfined (Trivy KSV002 misses it)", (fw, id) => {
    const out = evalOne(fw, id, withPods(apparmorPod({ securityContext: { appArmorProfile: { type: "Unconfined" } }, containers: [{ name: "cilium-agent" }] })))
    expect(out.state).toBe("failed")
    expect(out.state === "failed" && out.findings).toEqual([
      expect.objectContaining({ namespace: "kube-system", kind: "DaemonSet", name: "cilium", checkId: "KSV002" }),
    ])
    expect(out.state === "failed" && out.findings[0].message).toContain("field")
  })

  it("fails on container-level field form and on the annotation form, but a container RuntimeDefault overrides the pod field", () => {
    const c = evalOne(NSA, "1.8", withPods(apparmorPod({ containers: [{ name: "x", securityContext: { appArmorProfile: { type: "Unconfined" } } }] })))
    expect(c.state).toBe("failed")
    const a = evalOne(NSA, "1.8", withPods(apparmorPod({ containers: [{ name: "install-cni" }] }, { "container.apparmor.security.beta.kubernetes.io/install-cni": "unconfined" })))
    expect(a.state === "failed" && a.findings[0].message).toContain("annotation")
    const over = evalOne(NSA, "1.8", withPods(apparmorPod({ securityContext: { appArmorProfile: { type: "Unconfined" } }, containers: [{ name: "x", securityContext: { appArmorProfile: { type: "RuntimeDefault" } } }] })))
    expect(over.state).toBe("passed")
  })

  it("init containers count, finished pods do not, and failed/empty pod lists are not evaluated", () => {
    expect(evalOne(NSA, "1.8", withPods(apparmorPod({ containers: [{ name: "c" }], initContainers: [{ name: "i", securityContext: { appArmorProfile: { type: "Unconfined" } } }] }))).state).toBe("failed")
    const done = { ...apparmorPod({ securityContext: { appArmorProfile: { type: "Unconfined" } }, containers: [{ name: "c" }] }), status: { phase: "Succeeded" } }
    expect(evalOne(NSA, "1.8", withPods(done)).state).toBe("passed")
    expect(evalOne(PSS_B, "7", snapshot({ pods: err("boom") }))).toMatchObject({ state: "not_evaluated", reason: "coverage_unknown" })
    expect(evalOne(PSS_R, "7", snapshot({ pods: ok([]) }))).toMatchObject({ state: "not_evaluated" })
  })

  it("does not recount live findings Trivy already counted when its failure was dropped (control not failed)", () => {
    const ctl: ComplianceControl = { id: "1.8", name: "x", severity: "Medium", passCount: 0, failCount: 0, droppedFailCount: 1, evaluationState: "not_evaluated", notEvaluatedReason: "summary_only" }
    const out: LiveOutcome = { state: "failed", summary: "s", findings: [{ namespace: "istio-system", kind: "DaemonSet", name: "istio-cni-node", checkId: "KSV002", message: "m" }] }
    expect(applyLiveOutcome(ctl, out, "t", () => ({ status: "actionable" }), new Set(["istio-system/daemonset-istio-cni-node"]))).toBe(ctl)
    expect(applyLiveOutcome(ctl, out, "t", () => ({ status: "actionable" }), new Set())).toMatchObject({ evaluationState: "failed", failCount: 1 })
  })

  it("does not double count a resource Trivy already failed on the same target", () => {
    const ctl: ComplianceControl = { id: "1.8", name: "x", severity: "Medium", passCount: 0, failCount: 1, actionableFailCount: 1, acceptedFailCount: 0, evaluationState: "failed" }
    const out: LiveOutcome = { state: "failed", summary: "s", findings: [{ namespace: "istio-system", kind: "DaemonSet", name: "istio-cni-node", checkId: "KSV002", message: "m" }] }
    const same = applyLiveOutcome(ctl, out, "t", () => ({ status: "actionable" }), new Set(["istio-system/daemonset-istio-cni-node"]))
    expect(same).toBe(ctl)
    const other = applyLiveOutcome(ctl, out, "t", () => ({ status: "actionable" }), new Set(["x/daemonset-y"]))
    expect(other.failCount).toBe(2)
  })
})
