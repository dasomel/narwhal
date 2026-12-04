import { describe, expect, it } from "vitest"
import type { KyvernoPolicy } from "@/lib/k8s-client"
import { projectPoliciesForScope } from "./policy-read"

const pol = (name: string, namespace: string | null) =>
  ({
    name,
    namespace,
    scope: namespace ? "namespace" : "cluster",
    background: true,
    validationFailureAction: "Audit",
    ready: true,
    rulesCount: 1,
    rules: [],
  }) as unknown as KyvernoPolicy

describe("projectPoliciesForScope", () => {
  const inventory = [pol("a", "team-a"), pol("ax", "team-a-x"), pol("base", null)]
  const now = new Date("2026-12-03T00:00:00Z")

  it("namespace matching is exact: team-a never matches team-a-x", () => {
    const ids = projectPoliciesForScope(inventory, { all: false, namespaces: new Set(["team-a"]) }, now).map((i) => i.id)
    expect(ids).toEqual(["team-a/a"])
  })

  it("a scope with all=true sees cluster-scoped and every namespace", () => {
    expect(projectPoliciesForScope(inventory, { all: true, namespaces: new Set() }, now)).toHaveLength(3)
  })
})

// #365: projection from fixture reports and exceptions (expected states come from the policy.ts precedence:
// not-ready > exception (only at zero violations) > drifted > violating > enforced/audit; incomplete evidence is "unknown").
import { EXCEPTION_ANNOTATIONS } from "./policy-evidence"
import type { KyvernoPolicyEvidenceSource } from "@/lib/k8s-client"

describe("projectPoliciesForScope with violation/exception evidence", () => {
  const now = new Date("2026-12-03T00:00:00Z")
  const admin = { all: true, namespaces: new Set<string>() }
  const policy = (name: string, namespace: string | null, action: "Enforce" | "Audit") =>
    ({ ...pol(name, namespace), validationFailureAction: action, effectiveEnforcement: action }) as unknown as KyvernoPolicy
  const inventory = [
    policy("enforce-clean", null, "Enforce"),
    policy("audit-clean", null, "Audit"),
    policy("has-fails", null, "Enforce"),
    { ...policy("excepted", null, "Enforce"), rules: [{ name: "r" }] } as unknown as KyvernoPolicy,
    policy("expired-exc", null, "Enforce"),
    policy("team-a-pol", "team-a", "Audit"),
  ]
  const fail = (policy: string, name: string) => ({ policy, rule: "r", result: "fail", resources: [{ kind: "Pod", namespace: "team-a", name }] })
  const source: KyvernoPolicyEvidenceSource = {
    reports: [
      { metadata: { namespace: "team-a" }, results: [{ policy: "enforce-clean", rule: "r", result: "pass" }, fail("has-fails", "p1"), fail("has-fails", "p2"), { policy: "excepted", rule: "r", result: "skip", resources: [{ kind: "Pod", namespace: "team-a", name: "p3" }] }, fail("expired-exc", "p4"), fail("team-a/team-a-pol", "p5")] },
    ],
    exceptions: [
      { metadata: { name: "e1", namespace: "team-a", annotations: { [EXCEPTION_ANNOTATIONS.owner]: "o", [EXCEPTION_ANNOTATIONS.reason]: "r", [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-31T00:00:00Z", [EXCEPTION_ANNOTATIONS.approvedBy]: "a" } }, spec: { exceptions: [{ policyName: "excepted", ruleNames: ["r"] }], match: { any: [{ resources: { namespaces: ["team-a"] } }] } } },
      { metadata: { name: "e2", namespace: "team-a", annotations: { [EXCEPTION_ANNOTATIONS.owner]: "o", [EXCEPTION_ANNOTATIONS.reason]: "r", [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-01T00:00:00Z", [EXCEPTION_ANNOTATIONS.approvedBy]: "a" } }, spec: { exceptions: [{ policyName: "expired-exc", ruleNames: ["r"] }], match: { any: [{ resources: { namespaces: ["team-a"] } }] } } },
    ],
    truncated: false,
  }
  const by = (items: ReturnType<typeof projectPoliciesForScope>) => Object.fromEntries(items.map((i) => [i.id, i]))

  it("derives enforced, audit, violating, exception from reports and exceptions", () => {
    const m = by(projectPoliciesForScope(inventory, admin, now, source))
    expect(m["cluster/enforce-clean"].state).toBe("enforced")
    expect(m["cluster/audit-clean"].state).toBe("audit")
    expect(m["cluster/has-fails"].state).toBe("violating")
    expect(m["cluster/excepted"].state).toBe("exception")
    expect(m["cluster/expired-exc"].state).toBe("violating")
    expect(m["team-a/team-a-pol"].state).toBe("violating")
  })

  it("exposes counts, rules, bounded sample and exception tallies", () => {
    const m = by(projectPoliciesForScope(inventory, admin, now, source))
    expect(m["cluster/has-fails"].evidence).toMatchObject({
      status: "collected", driftChecked: false, pass: 0, fail: 2, warn: 0, error: 0, skip: 0, sampleTruncated: false, exceptionsTotal: 0, exceptionsActive: 0, exceptionsUnsafe: 0, exceptionsUnsafeReasons: [], exceptionsCovered: false,
    })
    expect(m["cluster/has-fails"].evidence!.sample.map((s) => s.name)).toEqual(["p1", "p2"])
    expect(m["cluster/enforce-clean"].evidence).toMatchObject({ pass: 1, fail: 0 })
    expect(m["cluster/excepted"].evidence).toMatchObject({ exceptionsTotal: 1, exceptionsActive: 1, exceptionsCovered: true })
    expect(m["cluster/expired-exc"].evidence).toMatchObject({ exceptionsTotal: 1, exceptionsActive: 0 })
  })

  it("no evidence source: state stays unknown and counts are null, never zero violations", () => {
    for (const item of projectPoliciesForScope(inventory, admin, now)) {
      expect(item.state).toBe("unknown")
      expect(item.evidence).toMatchObject({ status: "unavailable", fail: null, pass: null, exceptionsTotal: null })
    }
  })

  it("PolicyReport API not installed: status not-installed, null counts, state unknown (not clean)", () => {
    const items = projectPoliciesForScope(inventory, admin, now, { reports: null, exceptions: [], truncated: false })
    for (const item of items) {
      expect(item.state).toBe("unknown")
      expect(item.evidence).toMatchObject({ status: "not-installed", fail: null, exceptionsTotal: 0 })
    }
  })

  it("a truncated list never proves absence: zero seen failures is unknown, seen failures still violate", () => {
    const m = by(projectPoliciesForScope(inventory, admin, now, { ...source, truncated: true }))
    expect(m["cluster/enforce-clean"].state).toBe("unknown")
    expect(m["cluster/enforce-clean"].evidence!.status).toBe("incomplete")
    expect(m["cluster/has-fails"].state).toBe("violating")
  })

  it("a non-admin never receives a sampled resource outside their namespaces", () => {
    const wide: KyvernoPolicyEvidenceSource = { ...source, reports: [{ metadata: { namespace: "team-a" }, results: [{ policy: "team-a/team-a-pol", rule: "r", result: "fail", resources: [{ kind: "Pod", namespace: "team-b", name: "leak" }, { kind: "Pod", namespace: "team-a", name: "mine" }] }] }] }
    const [item] = projectPoliciesForScope(inventory, { all: false, namespaces: new Set(["team-a"]) }, now, wide)
    expect(item.evidence!.fail).toBe(1)
    expect(item.evidence!.sample.map((s) => s.name)).toEqual(["mine"])
  })

  // D-EXCEPTION-TARGET / D-EXCEPTION-SCOPE (#365): an exception never masks a violation. "exception" needs zero
  // fail+error (Kyverno writes `skip` for what it exempted) and an active safe exception; every case below that
  // has a fail must read "violating" whatever the exception covers.
  describe("exception safety", () => {
    const ann = { [EXCEPTION_ANNOTATIONS.owner]: "o", [EXCEPTION_ANNOTATIONS.reason]: "r", [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-31T00:00:00Z", [EXCEPTION_ANNOTATIONS.approvedBy]: "a" }
    const exc = (spec: NonNullable<KyvernoPolicyEvidenceSource["exceptions"][number]["spec"]>, namespace = "team-a") => ({ metadata: { name: "e", namespace, annotations: ann }, spec })
    const failing = [{ metadata: { namespace: "team-a" }, results: [fail("excepted", "p3")] }]
    const exempted = [{ metadata: { namespace: "team-a" }, results: [{ policy: "excepted", rule: "r", result: "skip", resources: [{ kind: "Pod", namespace: "team-a", name: "p3" }] }] }]
    const one = (exceptions: KyvernoPolicyEvidenceSource["exceptions"], rules: string[] = ["r"], scope = admin, reports = failing) => {
      const p = { ...policy("excepted", null, "Enforce"), rules: rules.map((name) => ({ name })) } as unknown as KyvernoPolicy
      const src: KyvernoPolicyEvidenceSource = { reports, exceptions, truncated: false }
      return projectPoliciesForScope([p], scope, now, src)[0]
    }
    const scoped = { exceptions: [{ policyName: "excepted", ruleNames: ["r"] }], match: { any: [{ resources: { namespaces: ["team-a"] } }] } }

    it("control: a safe exception and zero violations (Kyverno skipped the exempted resource) gives state exception", () => {
      const item = one([exc(scoped)], ["r"], admin, exempted)
      expect(item.state).toBe("exception")
      expect(item.evidence).toMatchObject({ fail: 0, skip: 1, exceptionsActive: 1, exceptionsCovered: true, exceptionsEnforcementVerified: false })
    })

    it("D-EXCEPTION-RULE-TARGET: zero violations and an active exception for a rule the policy lacks keeps the normal enforced state", () => {
      const other = { exceptions: [{ policyName: "excepted", ruleNames: ["not-a-rule"] }], match: { any: [{ resources: { namespaces: ["team-a"] } }] } }
      const item = one([exc(other)], ["r"], admin, exempted)
      expect(item.state).toBe("enforced")
      expect(item.evidence).toMatchObject({ exceptionsActive: 1 })
    })

    it("a full-cover safe exception plus a fail result is violating: an exception never masks a violation", () => {
      const item = one([exc(scoped)])
      expect(item.state).toBe("violating")
      expect(item.evidence).toMatchObject({ fail: 1, exceptionsActive: 1, exceptionsCovered: true, exceptionsEnforcementVerified: false })
    })

    it("an error result also keeps the policy violating under a full-cover exception", () => {
      const errored = [{ metadata: { namespace: "team-a" }, results: [{ policy: "excepted", rule: "r", result: "error", resources: [{ kind: "Pod", namespace: "team-a", name: "p3" }] }] }]
      expect(one([exc(scoped)], ["r"], admin, errored).state).toBe("violating")
    })

    it("a narrowed exception (kinds) at zero violations is active (state exception) but gives no cover", () => {
      const item = one([exc({ exceptions: scoped.exceptions, match: { any: [{ resources: { namespaces: ["team-a"], kinds: ["Pod"] } }] } })], ["r"], admin, exempted)
      expect(item.state).toBe("exception")
      expect(item.evidence).toMatchObject({ exceptionsActive: 1, exceptionsCovered: false })
    })

    it("a cluster-wide exception (no match namespaces) does not mask violations and is counted unsafe", () => {
      const item = one([exc({ exceptions: [{ policyName: "excepted", ruleNames: ["r"] }] })])
      expect(item.state).toBe("violating")
      expect(item.evidence).toMatchObject({ exceptionsTotal: 1, exceptionsActive: 0, exceptionsUnsafe: 1, exceptionsUnsafeReasons: ["cluster-wide"], exceptionsCovered: false })
    })

    it("a namespaceSelector exception does not mask violations", () => {
      const item = one([exc({ exceptions: scoped.exceptions, match: { any: [{ resources: { namespaceSelector: { matchLabels: { a: "b" } } } }] } })])
      expect(item.state).toBe("violating")
      expect(item.evidence).toMatchObject({ exceptionsUnsafe: 1, exceptionsUnsafeReasons: ["namespace-selector"] })
    })

    it.each([["*", "team-a"], ["team-*"]])("a wildcard scope (%s) does not mask violations", (...namespaces) => {
      const item = one([exc({ exceptions: scoped.exceptions, match: { any: [{ resources: { namespaces } }] } })])
      expect(item.state).toBe("violating")
      expect(item.evidence).toMatchObject({ exceptionsActive: 0, exceptionsUnsafe: 1, exceptionsUnsafeReasons: ["wildcard"] })
    })

    it("a partial-rule exception does not mask the policy: it stays violating and the partial exception is visible", () => {
      const item = one([exc(scoped)], ["r", "other-rule"])
      expect(item.state).toBe("violating")
      expect(item.evidence).toMatchObject({ exceptionsTotal: 1, exceptionsActive: 1, exceptionsCovered: false })
    })

    it("an exception for one namespace does not mask a violation in another", () => {
      const p = policy("excepted", null, "Enforce")
      const reports = [{ results: [{ policy: "excepted", rule: "r", result: "fail", resources: [{ kind: "Pod", namespace: "team-a", name: "a" }, { kind: "Pod", namespace: "team-b", name: "b" }] }] }]
      const item = projectPoliciesForScope([p], admin, now, { reports, exceptions: [exc(scoped)], truncated: false })[0]
      expect(item.state).toBe("violating")
      expect(item.evidence).toMatchObject({ exceptionsActive: 1, exceptionsCovered: false })
    })

    it("a truncated report list never lets an exception mask: zero seen is unknown, seen failures violate", () => {
      const p = policy("excepted", null, "Enforce")
      expect(projectPoliciesForScope([p], admin, now, { ...source, exceptions: [exc(scoped)], truncated: true })[0].state).toBe("unknown")
      expect(projectPoliciesForScope([p], admin, now, { reports: failing, exceptions: [exc(scoped)], truncated: true })[0].state).toBe("violating")
    })

    it("a bare policyName does not except a namespaced Policy; ns/name does", () => {
      const p = policy("team-a-pol", "team-a", "Audit")
      const team = { all: false, namespaces: new Set(["team-a"]) }
      const run = (policyName: string) => projectPoliciesForScope([p], team, now, { reports: source.reports, exceptions: [exc({ exceptions: [{ policyName, ruleNames: ["r"] }], match: { any: [{ resources: { namespaces: ["team-a"] } }] } })], truncated: false })[0]
      expect(run("team-a-pol")).toMatchObject({ state: "violating", evidence: { exceptionsTotal: 0 } })
      expect(run("team-a/team-a-pol")).toMatchObject({ state: "violating", evidence: { exceptionsTotal: 1, exceptionsCovered: true } })
    })

    it("a non-kyverno result source is not counted as a Kyverno violation", () => {
      const p = policy("vap-only", null, "Enforce")
      const reports = [{ results: [{ policy: "vap-only", rule: "r", result: "fail", source: "ValidatingAdmissionPolicy", resources: [{ kind: "Pod", namespace: "x", name: "p" }] }, { policy: "vap-only", rule: "r", result: "pass", source: "kyverno" }] }]
      const item = projectPoliciesForScope([p], admin, now, { reports, exceptions: [], truncated: false })[0]
      expect(item.state).toBe("enforced")
      expect(item.evidence).toMatchObject({ fail: 0, pass: 1 })
    })

    it("tenant exceptionsTotal counts only exceptions in the caller's namespaces; cluster-admin keeps the full count", () => {
      const p = policy("team-a-pol", "team-a", "Audit")
      const mk = (namespace: string) => exc({ exceptions: [{ policyName: "team-a/team-a-pol", ruleNames: ["r"] }], match: { any: [{ resources: { namespaces: ["team-a"] } }] } }, namespace)
      const exceptions = [mk("team-a"), mk("team-b"), mk("team-c")]
      const run = (scope: { all: boolean; namespaces: Set<string> }) => projectPoliciesForScope([p], scope, now, { reports: source.reports, exceptions, truncated: false })[0]
      expect(run({ all: false, namespaces: new Set(["team-a"]) }).evidence!.exceptionsTotal).toBe(1)
      expect(run({ all: true, namespaces: new Set() }).evidence!.exceptionsTotal).toBe(3)
    })

    it("a response without evidence is still a valid PolicyDomainObject shape (evidence is optional in 1.0)", () => {
      const item = one([exc(scoped)], ["r"], admin, exempted)
      const { evidence: _evidence, ...legacy } = item
      expect(legacy.state).toBe("exception")
      expect("evidence" in legacy).toBe(false)
    })
  })
})
