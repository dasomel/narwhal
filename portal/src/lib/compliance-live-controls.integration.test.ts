import { beforeEach, describe, expect, it, vi } from "vitest"
import snapshot from "./__fixtures__/compliance-snapshot.json"

vi.mock("server-only", () => ({}))
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./k8s-token", () => ({ getK8sBearerToken: () => "mock-token" }))
const cache = new Map<string, unknown>()
vi.mock("./valkey", () => ({
  cacheGet: vi.fn(async (key: string) => cache.get(key) ?? null),
  cacheSet: vi.fn(async (key: string, value: unknown) => {
    cache.set(key, value)
  }),
}))
const fetchMock = vi.fn()
const readMock = vi.fn()
vi.mock("./http-client", () => ({
  fetchWithPolicy: (...args: unknown[]) => fetchMock(...args),
  readJsonWithPolicy: (...args: unknown[]) => readMock(...args),
}))

import { getComplianceFrameworkDetail, getComplianceFrameworks } from "./compliance"

const TRIVY = "/apis/aquasecurity.github.io/v1alpha1/"
const NODES = "/api/v1/nodes"
const BENCH_CM = "/api/v1/namespaces/security-system/configmaps"

const NSA_CONTROLS = [
  { id: "1.6", name: "Run with root privileges or with root group member", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0029" }] },
  { id: "1.8", name: "Sets the SELinux context of the container", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0002" }] },
  { id: "1.12", name: "Namespace kube-system should not be used by users", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0037" }] },
  { id: "2.0", name: "Pod and/or namespace Selectors usage", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0038" }] },
  { id: "3.0", name: "Use CNI plugin that supports NetworkPolicy API (Manual)", severity: "MEDIUM" },
  { id: "4.0", name: "Use ResourceQuota policies", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0040" }] },
  { id: "4.1", name: "Use LimitRange policies", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0039" }] },
  { id: "5.0", name: "Control plan disable insecure port (Manual)", severity: "MEDIUM" },
  { id: "6.0", name: "Ensure kube config file permission (Manual)", severity: "MEDIUM" },
  { id: "8.0", name: "Audit policy is configure (Manual)", severity: "MEDIUM" },
]

const BENCH_IDS = ["1.1.13", "1.1.14", "1.1.15", "1.1.16", "1.1.17", "1.1.18", "4.1.5", "4.1.6", "3.2.1", "1.2.13"]

function benchConfigMap(version = "v1.35.7") {
  const results = BENCH_IDS.map((id) => ({
    controlId: id,
    section: id.split(".").slice(0, 2).join("."),
    text: id,
    status: id === "1.2.13" ? "WARN" : "PASS",
    scored: id !== "1.2.13",
    type: "automated",
    actualValue: "",
    expectedResult: "",
    reason: "",
  }))
  const record = {
    schemaVersion: 1,
    tool: "kube-bench",
    toolVersion: "0.16.0",
    benchmarkId: "cis-1.23",
    node: "narwhal-master-1",
    nodeRoles: ["control-plane"],
    kubernetesVersion: version,
    finishedAt: new Date(Date.now() - 3600_000).toISOString(),
    status: "complete",
    totals: { pass: BENCH_IDS.length - 1, fail: 0, warn: 1, info: 0 },
    results,
  }
  return {
    metadata: { name: "cis-bench-narwhal-master-1-latest", namespace: "security-system", labels: { "narwhal.io/compliance-tool": "kube-bench" } },
    data: { "record.json": JSON.stringify(record) },
  }
}

const pod = (namespace: string, name: string, extra: Record<string, unknown> = {}) => ({
  metadata: { namespace, name, ...extra },
  spec: { containers: [{ name: "c" }] },
  status: { phase: "Running" },
})
const obj = (namespace: string, name: string) => ({ metadata: { namespace, name } })
const npReport = (namespace: string, name: string) => ({
  metadata: {
    namespace,
    name: `networkpolicy-${name}`,
    labels: {
      "trivy-operator.resource.kind": "NetworkPolicy",
      "trivy-operator.resource.name": name,
      "trivy-operator.resource.namespace": namespace,
    },
  },
  report: { summary: { criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0 }, checks: [{ checkID: "KSV038", success: true }] },
})

function ccr(id: string, controls: unknown[]) {
  return {
    metadata: { name: id },
    spec: { compliance: { id, title: id, controls } },
    // reportType=summary like the live cluster: no detailReport.
    status: { summary: { passCount: 0, failCount: 0 } },
  }
}

function setup(over: Record<string, unknown> = {}, failPaths: Record<string, number> = {}) {
  const routes: Record<string, unknown> = {
    [NODES]: snapshot.nodes,
    "/apis/apps/v1/namespaces/security-system/deployments/trivy-operator": snapshot.trivyOperatorDeployment,
    "/api/v1/namespaces/security-system/configmaps/trivy-operator-trivy-config": snapshot.trivyConfigMap,
    [TRIVY + "clustercompliancereports"]: {
      items: [
        ccr("k8s-nsa-1.0", NSA_CONTROLS),
        ccr("k8s-cis-1.23", [
          { id: "1.2.13", name: "SecurityContextDeny", severity: "MEDIUM", checks: [{ id: "AVD-KCV-0013" }] },
          { id: "5.3.1", name: "CNI supports NetworkPolicy", severity: "MEDIUM" },
          { id: "5.3.2", name: "All namespaces have NetworkPolicy", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0038" }] },
          { id: "5.7.4", name: "Default namespace unused", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0110" }] },
          { id: "3.1.1", name: "Client certificate authentication (Manual)", severity: "MEDIUM" },
        ]),
        ccr("k8s-kisa-1.0", [{ id: "KISA-NET-01", name: "NetworkPolicy selector", severity: "MEDIUM", checks: [{ id: "AVD-KSV-0038" }] }]),
      ],
    },
    [BENCH_CM]: { items: [benchConfigMap()] },
    "/api/v1/namespaces": { items: [{ metadata: { name: "default" }, status: { phase: "Active" } }, { metadata: { name: "app" }, status: { phase: "Active" } }] },
    "/api/v1/pods": {
      items: [
        pod("app", "web-1"),
        {
          ...pod("istio-system", "istio-cni-node-x", {
            ownerReferences: [{ kind: "DaemonSet", name: "istio-cni-node", controller: true }],
          }),
          spec: { containers: [{ name: "install-cni", securityContext: { runAsGroup: 0 } }] },
        },
      ],
    },
    "/apis/networking.k8s.io/v1/networkpolicies": { items: [obj("app", "deny"), obj("default", "deny")] },
    [TRIVY + "configauditreports"]: { items: [npReport("app", "deny"), npReport("default", "deny")] },
    "/api/v1/resourcequotas": { items: [obj("app", "q")] },
    "/api/v1/limitranges": { items: [obj("app", "l")] },
    "/apis/apps/v1/namespaces/kube-system/daemonsets": {
      items: [
        {
          metadata: { namespace: "kube-system", name: "cilium" },
          spec: { template: { spec: { containers: [{ name: "agent", image: "quay.io/cilium/cilium:v1.19.4" }] } } },
          status: { desiredNumberScheduled: 1, numberReady: 1 },
        },
      ],
    },
    ...over,
  }
  fetchMock.mockImplementation(async (url: string) => {
    const path = new URL(url).pathname
    const status = failPaths[path]
    return status ? { ok: false, status, statusText: "Forbidden", path } : { ok: true, status: 200, statusText: "OK", path }
  })
  readMock.mockImplementation(async (r: { path: string }) => routes[r.path] ?? { items: [] })
  return routes
}

beforeEach(() => {
  cache.clear()
  fetchMock.mockReset()
  readMock.mockReset()
})

const byId = (d: Awaited<ReturnType<typeof getComplianceFrameworkDetail>>) => new Map(d!.controls.map((c) => [c.id, c]))

describe("live controls through getComplianceFrameworkDetail (D-LIVE-CONTROLS)", () => {
  it("NSA: live pass, live failures, kube-bench mapping, not applicable, and RBAC gap are all distinct", async () => {
    setup({}, { "/api/v1/limitranges": 403 })
    const nsa = await getComplianceFrameworkDetail("k8s-nsa-1.0")
    const c = byId(nsa)
    expect(c.get("3.0")).toMatchObject({ evaluationState: "passed", testedByLive: true })
    // 4.0: namespace istio-system runs a pod but has no ResourceQuota -> real, actionable failure.
    expect(c.get("4.0")).toMatchObject({ evaluationState: "failed", failCount: 1, actionableFailCount: 1, accepted: false })
    // 4.1: portal SA lacks limitranges -> not evaluated with its own reason, never a pass.
    expect(c.get("4.1")).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "rbac_not_granted" })
    // 1.6: GID 0 on DaemonSet/istio-cni-node is covered by the exact acceptance (class upstream).
    expect(c.get("1.6")).toMatchObject({ evaluationState: "failed", failCount: 1, actionableFailCount: 0, acceptedFailCount: 1, accepted: true })
    expect(c.get("2.0")).toMatchObject({ evaluationState: "passed" })
    expect(c.get("2.0")!.testedByLive).toBeUndefined()
    expect(c.get("2.0")!.liveEvidence?.label).toBe("no_failure_recorded")
    expect(c.get("6.0")).toMatchObject({ evaluationState: "passed", testedByBenchmark: true })
    expect(c.get("8.0")).toMatchObject({ evaluationState: "passed", testedByBenchmark: true })
    expect(c.get("5.0")).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "not_applicable" })

    // tested = 3.0, 1.8 (live), 6.0, 8.0 (kube-bench); 2.0 is weaker; 4.0/1.6 are failures; 4.1/5.0 and 1.12 stay not evaluated.
    expect(nsa).toMatchObject({ liveTestedPassCount: 2, benchmarkTestedPassCount: 2, testedPassCount: 4, noFailureRecordedPassCount: 1 })
    expect(nsa!.notEvaluatedCount).toBe(c.size - 4 - 1 - 2)
    expect(nsa!.evaluatedPassCount).toBe(5)
  })

  it("a failed live list is never a pass: every dependent control is not evaluated", async () => {
    setup({}, { "/api/v1/pods": 500, "/apis/networking.k8s.io/v1/networkpolicies": 500, "/apis/apps/v1/namespaces/kube-system/daemonsets": 500 })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    for (const id of ["1.6", "2.0", "3.0", "4.0", "4.1"]) {
      expect(nsa.get(id), id).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "coverage_unknown" })
      expect(nsa.get(id)!.testedByLive).toBeUndefined()
    }
    const cis = byId(await getComplianceFrameworkDetail("k8s-cis-1.23"))
    expect(cis.get("5.3.1")).toMatchObject({ evaluationState: "not_evaluated" })
    expect(cis.get("5.7.4")).toMatchObject({ evaluationState: "not_evaluated" })
    expect(cis.get("5.3.2")).toMatchObject({ evaluationState: "not_evaluated" })
  })

  it("CIS: 5.3.1/5.7.4 tested, 5.3.2 surfaces the namespace without a NetworkPolicy, 1.2.13 not applicable, 3.1.1 stays not evaluated", async () => {
    setup({ "/api/v1/namespaces": { items: [{ metadata: { name: "default" }, status: { phase: "Active" } }, { metadata: { name: "app" }, status: { phase: "Active" } }, { metadata: { name: "bare" }, status: { phase: "Active" } }] } })
    const cis = await getComplianceFrameworkDetail("k8s-cis-1.23")
    const c = byId(cis)
    expect(c.get("5.3.1")).toMatchObject({ evaluationState: "passed", testedByLive: true })
    expect(c.get("5.7.4")).toMatchObject({ evaluationState: "passed", testedByLive: true })
    expect(c.get("5.3.2")).toMatchObject({ evaluationState: "failed", failCount: 1, actionableFailCount: 1 })
    expect(c.get("1.2.13")).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "not_applicable" })
    expect(c.get("3.1.1")).toMatchObject({ evaluationState: "not_evaluated" })
    expect(c.get("3.1.1")!.testedByLive).toBeUndefined()
    expect(cis).toMatchObject({ liveTestedPassCount: 2, testedPassCount: 2 })
  })

  it("KISA-NET-01 is the weaker label and does not count as tested; a missing report keeps it not evaluated", async () => {
    setup()
    const ok = await getComplianceFrameworkDetail("k8s-kisa-1.0")
    expect(ok!.controls[0]).toMatchObject({ evaluationState: "passed" })
    expect(ok!.controls[0].testedByLive).toBeUndefined()
    expect(ok).toMatchObject({ noFailureRecordedPassCount: 1 })
    expect(ok!.testedPassCount).toBeUndefined()
    cache.clear()
    setup({ [TRIVY + "configauditreports"]: { items: [npReport("app", "deny")] } })
    const gap = await getComplianceFrameworkDetail("k8s-kisa-1.0")
    expect(gap!.controls[0]).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "coverage_unknown" })
  })

  it("a live pass is never reported as 100% even when every control passes elsewhere (summary keeps not-evaluated visible)", async () => {
    setup()
    const frameworks = await getComplianceFrameworks()
    const nsa = frameworks.find((f) => f.id === "k8s-nsa-1.0")!
    expect(nsa.evaluatedPassRate).toBeLessThan(1)
    expect(nsa.notEvaluatedCount).toBeGreaterThan(0)
  })

  it("accepts a kube-system Service KSV037 failure only through an exact Service rule (hubble-relay yes, lookalike no)", async () => {
    const reports = [
      {
        metadata: { namespace: "kube-system", name: "service-hubble-relay", labels: { "trivy-operator.resource.kind": "Service", "trivy-operator.resource.name": "hubble-relay" } },
        report: { summary: { criticalCount: 0, highCount: 0, mediumCount: 1, lowCount: 0 }, checks: [{ checkID: "KSV037", severity: "MEDIUM", success: false, title: "kube-system" }] },
      },
      {
        metadata: { namespace: "kube-system", name: "service-hubble-relay-evil", labels: { "trivy-operator.resource.kind": "Service", "trivy-operator.resource.name": "hubble-relay-evil" } },
        report: { summary: { criticalCount: 0, highCount: 0, mediumCount: 1, lowCount: 0 }, checks: [{ checkID: "KSV037", severity: "MEDIUM", success: false, title: "kube-system" }] },
      },
    ]
    setup({ [TRIVY + "configauditreports"]: { items: reports } })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    // 2 failing records: one exact-accepted Service, one lookalike that stays actionable.
    expect(nsa.get("1.12")).toMatchObject({ evaluationState: "failed", failCount: 2, actionableFailCount: 1, acceptedFailCount: 1, accepted: false })
  })
})

describe("vacuous Trivy KSV038 pass records", () => {
  const ksv038Pass = (kind: string, namespace: string, name: string) => ({
    metadata: { namespace, name: `${kind.toLowerCase()}-${name}`, labels: { "trivy-operator.resource.kind": kind, "trivy-operator.resource.name": name } },
    report: { summary: { criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0 }, checks: [{ checkID: "KSV038", severity: "MEDIUM", success: true, title: "np" }] },
  })

  it("NSA 2.0 / KISA-NET-01 / CIS 5.3.2 do not stay tested passes on Pod-level KSV038 success records", async () => {
    setup({ [TRIVY + "configauditreports"]: { items: [ksv038Pass("Pod", "app", "web-1"), npReport("app", "deny"), npReport("default", "deny")] } })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(nsa.get("2.0")).toMatchObject({ evaluationState: "passed" })
    expect(nsa.get("2.0")!.testedByReport).toBeUndefined()
    expect(nsa.get("2.0")!.liveEvidence?.label).toBe("no_failure_recorded")
    const kisa = await getComplianceFrameworkDetail("k8s-kisa-1.0")
    expect(kisa!.controls[0].testedByReport).toBeUndefined()
    expect(kisa!.testedPassCount).toBeUndefined()
  })

  // Live form of the id is `AVD-KSV-0038`; the coverage gate must read it (measured 2026-12-01: 54 NetworkPolicy reports).
  const avdNp = (namespace: string, name: string, success: boolean) => ({
    metadata: { namespace, name: `networkpolicy-${name}`, labels: { "trivy-operator.resource.kind": "NetworkPolicy", "trivy-operator.resource.name": name, "trivy-operator.resource.namespace": namespace } },
    report: { summary: { criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0 }, checks: [{ checkID: "AVD-KSV-0038", severity: "MEDIUM", success, title: "np" }] },
  })

  it("AVD-KSV-0038 records on every NetworkPolicy: NSA 2.0 / KISA-NET-01 pass as no_failure_recorded, CIS 5.3.2 is not turned into a pass", async () => {
    setup({ [TRIVY + "configauditreports"]: { items: [ksv038Pass("Pod", "app", "web-1"), avdNp("app", "deny", true), avdNp("default", "deny", true)] } })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(nsa.get("2.0")).toMatchObject({ evaluationState: "passed" })
    expect(nsa.get("2.0")!.liveEvidence?.label).toBe("no_failure_recorded")
    expect(nsa.get("2.0")!.testedByLive).toBeUndefined()
    // D-LIVE-VACUOUS-KSV038: the Trivy record never makes CIS 5.3.2 / KISA-NET-01 a report-tested pass.
    const cis = byId(await getComplianceFrameworkDetail("k8s-cis-1.23"))
    expect(cis.get("5.3.2")!.testedByReport).toBeUndefined()
    const kisa = await getComplianceFrameworkDetail("k8s-kisa-1.0")
    expect(kisa!.controls[0].testedByReport).toBeUndefined()
  })

  it("one NetworkPolicy without a record keeps NSA 2.0 not evaluated", async () => {
    setup({ [TRIVY + "configauditreports"]: { items: [avdNp("app", "deny", true)] } })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(nsa.get("2.0")).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "coverage_unknown" })
  })

  it("an AVD-KSV-0038 failure on a NetworkPolicy fails NSA 2.0", async () => {
    setup({ [TRIVY + "configauditreports"]: { items: [avdNp("app", "deny", false), avdNp("default", "deny", true)] } })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(nsa.get("2.0")).toMatchObject({ evaluationState: "failed" })
  })

  it("when the live lists fail the vacuous report pass is not kept", async () => {
    setup(
      { [TRIVY + "configauditreports"]: { items: [ksv038Pass("Pod", "app", "web-1")] } },
      { "/apis/networking.k8s.io/v1/networkpolicies": 500 },
    )
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(nsa.get("2.0")).toMatchObject({ evaluationState: "not_evaluated", notEvaluatedReason: "coverage_unknown" })
  })
})

describe("Unconfined AppArmor field form through the framework detail", () => {
  const ciliumPod = {
    metadata: { namespace: "kube-system", name: "cilium-x", ownerReferences: [{ kind: "DaemonSet", name: "cilium", controller: true }] },
    spec: { securityContext: { appArmorProfile: { type: "Unconfined" } }, containers: [{ name: "cilium-agent" }] },
    status: { phase: "Running" },
  }
  const falcoPod = {
    metadata: { namespace: "security-system", name: "falco-x", ownerReferences: [{ kind: "DaemonSet", name: "falco", controller: true }], annotations: { "container.apparmor.security.beta.kubernetes.io/falco": "unconfined" } },
    spec: { containers: [{ name: "falco", securityContext: { appArmorProfile: { type: "Unconfined" } } }] },
    status: { phase: "Running" },
  }
  const strayPod = {
    metadata: { namespace: "app", name: "bad-1", ownerReferences: [{ kind: "ReplicaSet", name: "bad-5b44f8765f", controller: true }] },
    spec: { securityContext: { appArmorProfile: { type: "Unconfined" } }, containers: [{ name: "c" }] },
    status: { phase: "Running" },
  }
  const ksv002Pass = {
    metadata: { namespace: "kube-system", name: "daemonset-cilium", labels: { "trivy-operator.resource.kind": "DaemonSet", "trivy-operator.resource.name": "cilium" } },
    report: { summary: { criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0 }, checks: [{ checkID: "KSV002", severity: "MEDIUM", success: true, title: "apparmor" }] },
  }

  it("cilium and falco fail live (never a Trivy pass) and are accepted by exact rules; an unlisted workload stays actionable", async () => {
    setup({
      "/api/v1/pods": { items: [ciliumPod, falcoPod] },
      [TRIVY + "configauditreports"]: { items: [ksv002Pass] },
    })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(nsa.get("1.8")).toMatchObject({ evaluationState: "failed", failCount: 2, actionableFailCount: 0, acceptedFailCount: 2, accepted: true })
    expect(nsa.get("1.8")!.testedByReport).toBeUndefined()
    cache.clear()
    setup({ "/api/v1/pods": { items: [strayPod] } })
    const stray = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(stray.get("1.8")).toMatchObject({ evaluationState: "failed", actionableFailCount: 1, accepted: false })
  })
})

describe("kube-system exact acceptances (D-KUBE-SYSTEM-LIMITRANGE, CIS 5.3.2)", () => {
  const nsList = (...names: string[]) => ({ items: names.map((n) => ({ metadata: { name: n }, status: { phase: "Active" } })) })
  const quotaFail = (kind: string, name: string, check: string) => ({
    metadata: { namespace: "kube-system", name: `${kind.toLowerCase()}-${name}`, labels: { "trivy-operator.resource.kind": kind, "trivy-operator.resource.name": name } },
    report: { summary: { criticalCount: 0, highCount: 0, mediumCount: 1, lowCount: 0 }, checks: [{ checkID: check, severity: "MEDIUM", success: false, title: check }] },
  })

  it("Namespace/kube-system without a NetworkPolicy is accepted, any other namespace without one stays actionable", async () => {
    setup({ "/api/v1/namespaces": nsList("default", "app", "kube-system", "bare") })
    const cis = byId(await getComplianceFrameworkDetail("k8s-cis-1.23"))
    expect(cis.get("5.3.2")).toMatchObject({ evaluationState: "failed", failCount: 2, actionableFailCount: 1, acceptedFailCount: 1, accepted: false })
    cache.clear()
    setup({ "/api/v1/namespaces": nsList("default", "app", "kube-system") })
    const only = byId(await getComplianceFrameworkDetail("k8s-cis-1.23"))
    expect(only.get("5.3.2")).toMatchObject({ evaluationState: "failed", actionableFailCount: 0, acceptedFailCount: 1, accepted: true })
  })

  it("KSV039/KSV040 on the exact kube-system objects are accepted; the same finding in another namespace is not", async () => {
    const other = quotaFail("LimitRange", "app-default-requests", "KSV039")
    other.metadata.namespace = "app"
    setup({
      [TRIVY + "configauditreports"]: {
        items: [quotaFail("LimitRange", "kube-system-default-requests", "KSV039"), quotaFail("ResourceQuota", "kube-system-object-counts", "KSV040"), other, npReport("app", "deny"), npReport("default", "deny")],
      },
    })
    const nsa = byId(await getComplianceFrameworkDetail("k8s-nsa-1.0"))
    expect(nsa.get("4.1")).toMatchObject({ evaluationState: "failed", failCount: 3, acceptedFailCount: 1, actionableFailCount: 2 })
    // actionable = the app-namespace LimitRange finding + the live finding for istio-system (no LimitRange in the fixture).
    expect(nsa.get("4.0")).toMatchObject({ evaluationState: "failed", acceptedFailCount: 1 })
  })
})
