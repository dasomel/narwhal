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

const D = { unsafe: 0, unsafeReasons: [] as string[] }
const exceptionIn = (ns: string, annotations: Record<string, string>, spec: RawPolicyException["spec"]): RawPolicyException => ({
  metadata: { name: "ex", namespace: ns, annotations },
  spec,
})
const entry = (policyName: string, ruleNames: string[] = ["r1"]) => ({ policyName, ruleNames })
const matchNs = (...namespaces: string[]) => ({ any: [{ resources: { namespaces } }] })
const viol = (rule: string, ...ns: Array<string | null>) => new Map([[rule, new Set(ns)]])

describe("evaluateExceptionsForPolicy (default deny)", () => {
  const cluster = { name: "require-labels", namespace: null, ruleNames: ["r1"] }

  it("a fully annotated, unexpired, approved exception is active and covers the violating namespace", () => {
    const r = evaluateExceptionsForPolicy(cluster, [exception(FULL, ["team-a"])], now, viol("r1", "team-a"))
    expect(r.exceptions).toEqual({ total: 1, active: 1, ...D, covered: true })
    expect(r.activeException?.namespace).toBe("team-a")
  })

  it("D-EXCEPTION-RULE-TARGET: an active exception for a rule the policy does not have is no activeException; no ruleNames means all rules", () => {
    const other = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels", ["other-rule"])], match: matchNs("team-a") })
    const r = evaluateExceptionsForPolicy(cluster, [other], now)
    expect(r.exceptions).toMatchObject({ total: 1, active: 1 })
    expect(r.activeException).toBeNull()
    const all = exceptionIn("team-a", FULL, { exceptions: [{ policyName: "require-labels" }], match: matchNs("team-a") })
    expect(evaluateExceptionsForPolicy(cluster, [other, all], now).activeException?.namespace).toBe("team-a")
  })

  it.each([
    ["no annotations at all", {}],
    ["missing approver", { ...FULL, [EXCEPTION_ANNOTATIONS.approvedBy]: "" }],
    ["missing owner", { ...FULL, [EXCEPTION_ANNOTATIONS.owner]: " " }],
    ["no expiry", Object.fromEntries(Object.entries(FULL).filter(([k]) => k !== EXCEPTION_ANNOTATIONS.expiresAt))],
    ["expired", { ...FULL, [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-02T00:00:00Z" }],
    ["unparseable expiry", { ...FULL, [EXCEPTION_ANNOTATIONS.expiresAt]: "next week" }],
  ])("%s is counted but never active", (_label, annotations) => {
    const r = evaluateExceptionsForPolicy(cluster, [exception(annotations, ["team-a"])], now, viol("r1", "team-a"))
    expect(r.exceptions).toEqual({ total: 1, active: 0, ...D, covered: false })
    expect(r.activeException).toBeNull()
  })

  // D-EXCEPTION-SCOPE: Kyverno 1.18.1 applies a match without namespaces to EVERY namespace.
  it("a cluster-wide exception (no match namespaces) is unsafe and never active, even with a namespace of its own", () => {
    const r = evaluateExceptionsForPolicy(cluster, [exception(FULL)], now, viol("r1", "team-a"))
    expect(r.exceptions).toEqual({ total: 1, active: 0, unsafe: 1, unsafeReasons: ["cluster-wide"], covered: false })
    expect(r.activeException).toBeNull()
  })

  it("a match with only a namespaceSelector cannot be evaluated statically: unsafe, never active", () => {
    const ex = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels")], match: { any: [{ resources: { namespaceSelector: { matchLabels: { team: "a" } } } }] } })
    const r = evaluateExceptionsForPolicy(cluster, [ex], now, viol("r1", "team-a"))
    expect(r.exceptions).toMatchObject({ active: 0, unsafe: 1, unsafeReasons: ["namespace-selector"], covered: false })
  })

  it("a namespaceSelector next to explicit namespaces is still unsafe", () => {
    const ex = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels")], match: { any: [{ resources: { namespaces: ["team-a"], namespaceSelector: {} } }] } })
    expect(evaluateExceptionsForPolicy(cluster, [ex], now, viol("r1", "team-a")).exceptions).toMatchObject({ active: 0, unsafe: 1 })
  })

  it.each([
    ["a bare wildcard", ["*"]],
    ["a glob", ["team-*"]],
    ["a wildcard mixed with names", ["team-a", "*"]],
    ["a question-mark glob", ["team-?"]],
  ])("%s is an unsafe scope and never active", (_label, namespaces) => {
    const r = evaluateExceptionsForPolicy(cluster, [exception(FULL, namespaces)], now, viol("r1", "team-a"))
    expect(r.exceptions).toMatchObject({ active: 0, unsafe: 1, unsafeReasons: ["wildcard"], covered: false })
    expect(r.activeException).toBeNull()
  })

  it("an any-filter without namespaces next to a scoped one is cluster-wide (OR semantics)", () => {
    const ex = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels")], match: { any: [{ resources: { namespaces: ["team-a"] } }, { resources: {} }] } })
    expect(evaluateExceptionsForPolicy(cluster, [ex], now, viol("r1", "team-a")).exceptions).toMatchObject({ active: 0, unsafe: 1, unsafeReasons: ["cluster-wide"] })
  })

  it("all-filters intersect their namespaces", () => {
    const ex = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels")], match: { all: [{ resources: { namespaces: ["team-a", "team-b"] } }, { resources: { namespaces: ["team-b"] } }] } })
    expect(evaluateExceptionsForPolicy(cluster, [ex], now, viol("r1", "team-a")).exceptions).toMatchObject({ active: 1, covered: false })
    expect(evaluateExceptionsForPolicy(cluster, [ex], now, viol("r1", "team-b")).exceptions).toMatchObject({ active: 1, covered: true })
  })

  it("a partial-rule exception is active but is not full cover (covered false is information only; it is still the active exception)", () => {
    const two = { name: "require-labels", namespace: null, ruleNames: ["r1", "r2"] }
    const r = evaluateExceptionsForPolicy(two, [exception(FULL, ["team-a"])], now, viol("r1", "team-a"))
    expect(r.exceptions).toMatchObject({ total: 1, active: 1, covered: false })
    expect(r.activeException?.namespace).toBe("team-a")
  })

  // D-EXCEPTION-NARROWING (#365): a narrowing field exempts a subset of a namespace, so it is active but never cover.
  it.each([
    ["kinds", { any: [{ resources: { namespaces: ["team-a"], kinds: ["Pod"] } }] }, undefined],
    ["names", { any: [{ resources: { namespaces: ["team-a"], names: ["web-*"] } }] }, undefined],
    ["selector", { any: [{ resources: { namespaces: ["team-a"], selector: { matchLabels: { a: "b" } } } }] }, undefined],
    ["operations", { any: [{ resources: { namespaces: ["team-a"], operations: ["CREATE"] } }] }, undefined],
    ["subjects", { any: [{ resources: { namespaces: ["team-a"] }, subjects: [{ kind: "User", name: "x" }] }] }, undefined],
    ["roles", { any: [{ resources: { namespaces: ["team-a"] }, roles: ["r"] }] }, undefined],
    ["clusterRoles", { any: [{ resources: { namespaces: ["team-a"] }, clusterRoles: ["c"] }] }, undefined],
    ["conditions", matchNs("team-a"), { conditions: { any: [{ key: "a", operator: "Equals", value: "b" }] } }],
    ["podSecurity", matchNs("team-a"), { podSecurity: [{ controlName: "Capabilities" }] }],
  ])("a %s-narrowed exception is active but gives no namespace-wide cover", (_n, match, extra) => {
    const ex = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels")], match, ...(extra ?? {}) })
    const r = evaluateExceptionsForPolicy(cluster, [ex], now, viol("r1", "team-a"))
    expect(r.exceptions).toMatchObject({ total: 1, active: 1, covered: false })
    expect(r.activeException?.namespace).toBe("team-a")
  })

  it("two exceptions together cover both rules; a namespace left uncovered breaks the cover", () => {
    const two = { name: "require-labels", namespace: null, ruleNames: ["r1", "r2"] }
    const exA = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels", ["r1"])], match: matchNs("team-a") })
    const exB = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels", ["r2"])], match: matchNs("team-a") })
    const v = new Map([["r1", new Set<string | null>(["team-a"])], ["r2", new Set<string | null>(["team-a"])]])
    expect(evaluateExceptionsForPolicy(two, [exA, exB], now, v).exceptions.covered).toBe(true)
    const v2 = new Map([["r1", new Set<string | null>(["team-a", "team-b"])], ["r2", new Set<string | null>(["team-a"])]])
    expect(evaluateExceptionsForPolicy(two, [exA, exB], now, v2).exceptions.covered).toBe(false)
  })

  it("a violation on a cluster-scoped resource (null namespace) or in an unexcepted namespace is never covered", () => {
    expect(evaluateExceptionsForPolicy(cluster, [exception(FULL, ["team-a"])], now, viol("r1", null)).exceptions.covered).toBe(false)
    expect(evaluateExceptionsForPolicy(cluster, [exception(FULL, ["team-a"])], now, viol("r1", "team-a", "team-b")).exceptions.covered).toBe(false)
  })

  it("a rule that only appears in the reports (autogen) must be covered too", () => {
    const v = new Map([["r1", new Set<string | null>(["team-a"])], ["autogen-r1", new Set<string | null>(["team-a"])]])
    expect(evaluateExceptionsForPolicy(cluster, [exception(FULL, ["team-a"])], now, v).exceptions.covered).toBe(false)
  })

  it("a glob in ruleNames is not counted as cover, and a truncated report list never proves cover", () => {
    const globbed = exceptionIn("team-a", FULL, { exceptions: [entry("require-labels", ["r*"])], match: matchNs("team-a") })
    expect(evaluateExceptionsForPolicy(cluster, [globbed], now, viol("r1", "team-a")).exceptions.covered).toBe(false)
    expect(evaluateExceptionsForPolicy(cluster, [exception(FULL, ["team-a"])], now, viol("r1", "team-a"), true).exceptions.covered).toBe(false)
  })

  it("an exception that names another policy is ignored", () => {
    const other = exception(FULL, ["team-a"], { spec: { exceptions: [{ policyName: "other" }] } })
    expect(evaluateExceptionsForPolicy(cluster, [other], now).exceptions).toEqual({ total: 0, active: 0, ...D, covered: false })
  })

  // D-EXCEPTION-NAME: bare name = ClusterPolicy only; a namespaced Policy needs the exact ns/name form.
  it("a bare policyName matches only a ClusterPolicy; a namespaced Policy needs ns/name", () => {
    const ns = { name: "require-labels", namespace: "team-a", ruleNames: ["r1"] }
    const bare = exception(FULL, ["team-a"])
    expect(evaluateExceptionsForPolicy(ns, [bare], now).exceptions.total).toBe(0)
    const qualified = exceptionIn("team-a", FULL, { exceptions: [entry("team-a/require-labels")], match: matchNs("team-a") })
    expect(evaluateExceptionsForPolicy(ns, [qualified], now, viol("r1", "team-a")).exceptions).toMatchObject({ total: 1, active: 1, covered: true })
    // ns/name never matches a ClusterPolicy, and another namespace's ns/name never matches this Policy
    expect(evaluateExceptionsForPolicy(cluster, [qualified], now).exceptions.total).toBe(0)
    const wrongNs = exceptionIn("team-a", FULL, { exceptions: [entry("team-b/require-labels")], match: matchNs("team-a") })
    expect(evaluateExceptionsForPolicy(ns, [wrongNs], now).exceptions.total).toBe(0)
  })

  it("a namespaced policy needs the exception to cover its own namespace", () => {
    const ns = { name: "require-labels", namespace: "team-b", ruleNames: ["r1"] }
    const ex = exceptionIn("team-b", FULL, { exceptions: [entry("team-b/require-labels")], match: matchNs("team-a") })
    expect(evaluateExceptionsForPolicy(ns, [ex], now).exceptions).toMatchObject({ total: 1, active: 0 })
    const ok = exceptionIn("team-b", FULL, { exceptions: [entry("team-b/require-labels")], match: matchNs("team-b") })
    expect(evaluateExceptionsForPolicy(ns, [ok], now, viol("r1", "team-b")).exceptions).toMatchObject({ active: 1, covered: true })
  })
})

describe("aggregatePolicyReports sources (D-REPORT-SOURCE)", () => {
  it("counts only kyverno or source-less results; ValidatingAdmissionPolicy and other engines are excluded", () => {
    const reports: RawPolicyReport[] = [{ metadata: { namespace: "ns" }, results: [
      { ...result("p", "r", "fail", ["Pod", "ns", "a"]), source: "kyverno" },
      result("p", "r", "fail", ["Pod", "ns", "b"]),
      { ...result("p", "r", "fail", ["Pod", "ns", "c"]), source: "ValidatingAdmissionPolicy" },
      { ...result("p", "r", "fail", ["Pod", "ns", "d"]), source: "trivy" },
    ] }]
    const ev = aggregatePolicyReports(reports).get("cluster/p")!
    expect(ev.fail).toBe(2)
    expect(ev.sample.map((x) => x.name)).toEqual(["a", "b"])
  })

  it("counts the policies.kyverno.io CEL engines (D-KYV-CEL) but not generating policies or admission policies", () => {
    const reports: RawPolicyReport[] = [{ metadata: { namespace: "ns" }, results: [
      { ...result("p", "r", "fail", ["Pod", "ns", "a"]), source: "KyvernoValidatingPolicy" },
      { ...result("p", "r", "fail", ["Pod", "ns", "b"]), source: "KyvernoImageValidatingPolicy" },
      { ...result("p", "r", "fail", ["Pod", "ns", "c"]), source: "KyvernoMutatingPolicy" },
      { ...result("p", "r", "fail", ["Pod", "ns", "d"]), source: "KyvernoGeneratingPolicy" },
      { ...result("p", "r", "fail", ["Pod", "ns", "e"]), source: "MutatingAdmissionPolicy" },
    ] }]
    const ev = aggregatePolicyReports(reports).get("cluster/p")!
    expect(ev.fail).toBe(3)
    expect(ev.sample.map((x) => x.name)).toEqual(["a", "b", "c"])
  })

  it("a source-only-foreign policy does not appear at all", () => {
    const m = aggregatePolicyReports([{ results: [{ ...result("vap", "r", "fail", ["Pod", "ns", "a"]), source: "ValidatingAdmissionPolicy" }] }])
    expect(m.size).toBe(0)
  })

  it("records the violating namespaces per rule (resource namespace, else the report's, null for cluster-scoped)", () => {
    const m = aggregatePolicyReports([{ metadata: { namespace: "rep" }, results: [result("p", "r", "fail", ["Pod", "x", "a"], ["Pod", undefined, "b"]), result("p", "q", "fail")] }, { results: [result("p", "r", "fail", ["Namespace", undefined, "n"])] }])
    const v = m.get("cluster/p")!.violationScopes
    expect([...v.get("r")!].sort()).toEqual([null, "rep", "x"])
    expect([...v.get("q")!]).toEqual(["rep"])
  })
})
