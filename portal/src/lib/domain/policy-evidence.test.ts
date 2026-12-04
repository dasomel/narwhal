import { describe, expect, it } from "vitest"
import {
  EXCEPTION_ANNOTATIONS,
  VIOLATION_SAMPLE_LIMIT,
  aggregatePolicyReports,
  evaluateExceptionsForPolicy,
  type RawPolicyException,
  type RawPolicyReport,
} from "./policy-evidence"

// Expected values are derived from the issue/requirement (counts per outcome, bounded sample of
// kind/namespace/name only, default-deny exceptions), not from running the module.
const now = new Date("2026-12-03T00:00:00Z")

const result = (policy: string, rule: string, outcome: string, ...res: Array<[string, string | undefined, string]>) => ({
  policy,
  rule,
  result: outcome,
  message: "secret message that must never be projected",
  resources: res.map(([kind, namespace, name]) => ({ kind, namespace, name })),
})

describe("aggregatePolicyReports", () => {
  it("counts pass/fail/warn/error/skip per policy and per rule; ClusterPolicy ids are cluster/<name>, Policy ids <ns>/<name>", () => {
    const reports: RawPolicyReport[] = [
      {
        metadata: { namespace: "team-a" },
        results: [
          result("require-labels", "r1", "pass"),
          result("require-labels", "r1", "fail", ["Pod", "team-a", "p1"]),
          result("require-labels", "r2", "warn"),
          result("require-labels", "r2", "error", ["Pod", "team-a", "p2"]),
          result("require-labels", "r2", "skip"),
          result("team-a/restrict", "r", "fail", ["Pod", undefined, "p3"]),
        ],
      },
    ]
    const m = aggregatePolicyReports(reports)
    expect(m.get("cluster/require-labels")).toMatchObject({ pass: 1, fail: 1, warn: 1, error: 1, skip: 1 })
    expect(m.get("cluster/require-labels")!.rules).toEqual([
      { name: "r1", pass: 1, fail: 1, warn: 0, error: 0, skip: 0 },
      { name: "r2", pass: 0, fail: 0, warn: 1, error: 1, skip: 1 },
    ])
    expect(m.get("team-a/restrict")).toMatchObject({ fail: 1 })
    // a resource without its own namespace takes the report's namespace
    expect(m.get("team-a/restrict")!.sample).toEqual([{ kind: "Pod", namespace: "team-a", name: "p3" }])
  })

  it("bounds the sample at VIOLATION_SAMPLE_LIMIT, keeps counts exact and flags truncation", () => {
    const n = VIOLATION_SAMPLE_LIMIT + 5
    const results = Array.from({ length: n }, (_, i) => result("p", "r", "fail", ["Pod", "ns", `pod-${i}`]))
    const ev = aggregatePolicyReports([{ results }]).get("cluster/p")!
    expect(VIOLATION_SAMPLE_LIMIT).toBe(10)
    expect(ev.fail).toBe(n)
    expect(ev.sample).toHaveLength(10)
    expect(ev.sample[0].name).toBe("pod-0")
    expect(ev.sampleTruncated).toBe(true)
  })

  it("does not flag truncation at exactly the limit and dedupes the same resource", () => {
    const results = Array.from({ length: 10 }, (_, i) => result("p", "r", "fail", ["Pod", "ns", `pod-${i}`]))
    results.push(result("p", "r2", "fail", ["Pod", "ns", "pod-0"]))
    const ev = aggregatePolicyReports([{ results }]).get("cluster/p")!
    expect(ev.fail).toBe(11)
    expect(ev.sample).toHaveLength(10)
    expect(ev.sampleTruncated).toBe(false)
  })

  it("the sample carries kind/namespace/name only, never the message, and skips passes", () => {
    const ev = aggregatePolicyReports([{ results: [result("p", "r", "fail", ["Pod", "ns", "x"]), result("p", "r", "pass", ["Pod", "ns", "ok"])] }]).get("cluster/p")!
    expect(Object.keys(ev.sample[0]).sort()).toEqual(["kind", "name", "namespace"])
    expect(JSON.stringify(ev)).not.toContain("secret message")
    expect(ev.sample.map((s) => s.name)).toEqual(["x"])
  })

  it("ignores results with an unknown outcome or no policy instead of guessing", () => {
    const m = aggregatePolicyReports([{ results: [result("p", "r", "maybe"), { result: "fail" }, result("", "r", "fail")] }])
    expect(m.size).toBe(0)
  })
})

const exception = (annotations: Record<string, string>, namespaces?: string[], over: Partial<RawPolicyException> = {}): RawPolicyException => ({
  metadata: { name: "ex", namespace: "team-a", annotations },
  spec: {
    exceptions: [{ policyName: "require-labels", ruleNames: ["r1"] }],
    ...(namespaces ? { match: { any: [{ resources: { namespaces } }] } } : {}),
  },
  ...over,
})

const FULL = {
  [EXCEPTION_ANNOTATIONS.owner]: "team-a-lead",
  [EXCEPTION_ANNOTATIONS.reason]: "legacy workload, ticket 42",
  [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-31T00:00:00Z",
  [EXCEPTION_ANNOTATIONS.approvedBy]: "security",
}

describe("evaluateExceptionsForPolicy (default deny)", () => {
  const cluster = { name: "require-labels", namespace: null }

  it("a fully annotated, unexpired, approved exception is active for the namespace it names", () => {
    const r = evaluateExceptionsForPolicy(cluster, [exception(FULL, ["team-a"])], now)
    expect(r.exceptions).toEqual({ total: 1, active: 1 })
    expect(r.activeException?.namespace).toBe("team-a")
  })

  it.each([
    ["no annotations at all", {}],
    ["missing approver", { ...FULL, [EXCEPTION_ANNOTATIONS.approvedBy]: "" }],
    ["missing owner", { ...FULL, [EXCEPTION_ANNOTATIONS.owner]: " " }],
    ["no expiry", Object.fromEntries(Object.entries(FULL).filter(([k]) => k !== EXCEPTION_ANNOTATIONS.expiresAt))],
    ["expired", { ...FULL, [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-02T00:00:00Z" }],
    ["unparseable expiry", { ...FULL, [EXCEPTION_ANNOTATIONS.expiresAt]: "next week" }],
  ])("%s is counted but never active", (_label, annotations) => {
    const r = evaluateExceptionsForPolicy(cluster, [exception(annotations, ["team-a"])], now)
    expect(r.exceptions).toEqual({ total: 1, active: 0 })
    expect(r.activeException).toBeNull()
  })

  it("a wildcard namespace is rejected by the evaluator", () => {
    expect(evaluateExceptionsForPolicy(cluster, [exception(FULL, ["*"])], now).exceptions.active).toBe(0)
  })

  it("without spec.match namespaces the exception's own namespace is its scope", () => {
    const r = evaluateExceptionsForPolicy(cluster, [exception(FULL)], now)
    expect(r.activeException?.namespace).toBe("team-a")
  })

  it("an exception that names another policy is ignored", () => {
    const other = exception(FULL, ["team-a"], { spec: { exceptions: [{ policyName: "other" }] } })
    expect(evaluateExceptionsForPolicy(cluster, [other], now).exceptions).toEqual({ total: 0, active: 0 })
  })

  it("a namespaced policy needs the exception to cover its own namespace", () => {
    const ns = { name: "require-labels", namespace: "team-b" }
    const ex = exception(FULL, ["team-a"], { metadata: { name: "ex", namespace: "team-b", annotations: FULL } })
    expect(evaluateExceptionsForPolicy(ns, [ex], now).exceptions).toEqual({ total: 1, active: 0 })
    expect(evaluateExceptionsForPolicy(ns, [exception(FULL, ["team-b"], { metadata: { name: "ex", namespace: "team-b", annotations: FULL } })], now).exceptions.active).toBe(1)
  })
})
