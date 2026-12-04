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
// not-ready > exception > drifted > violating > enforced/audit; incomplete evidence is "unknown").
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
    policy("excepted", null, "Enforce"),
    policy("expired-exc", null, "Enforce"),
    policy("team-a-pol", "team-a", "Audit"),
  ]
  const fail = (policy: string, name: string) => ({ policy, rule: "r", result: "fail", resources: [{ kind: "Pod", namespace: "team-a", name }] })
  const source: KyvernoPolicyEvidenceSource = {
    reports: [
      { metadata: { namespace: "team-a" }, results: [{ policy: "enforce-clean", rule: "r", result: "pass" }, fail("has-fails", "p1"), fail("has-fails", "p2"), fail("excepted", "p3"), fail("expired-exc", "p4"), fail("team-a/team-a-pol", "p5")] },
    ],
    exceptions: [
      { metadata: { name: "e1", namespace: "team-a", annotations: { [EXCEPTION_ANNOTATIONS.owner]: "o", [EXCEPTION_ANNOTATIONS.reason]: "r", [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-31T00:00:00Z", [EXCEPTION_ANNOTATIONS.approvedBy]: "a" } }, spec: { exceptions: [{ policyName: "excepted" }] } },
      { metadata: { name: "e2", namespace: "team-a", annotations: { [EXCEPTION_ANNOTATIONS.owner]: "o", [EXCEPTION_ANNOTATIONS.reason]: "r", [EXCEPTION_ANNOTATIONS.expiresAt]: "2026-12-01T00:00:00Z", [EXCEPTION_ANNOTATIONS.approvedBy]: "a" } }, spec: { exceptions: [{ policyName: "expired-exc" }] } },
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
      status: "collected", driftChecked: false, pass: 0, fail: 2, warn: 0, error: 0, skip: 0, sampleTruncated: false, exceptionsTotal: 0, exceptionsActive: 0,
    })
    expect(m["cluster/has-fails"].evidence.sample.map((s) => s.name)).toEqual(["p1", "p2"])
    expect(m["cluster/enforce-clean"].evidence).toMatchObject({ pass: 1, fail: 0 })
    expect(m["cluster/excepted"].evidence).toMatchObject({ exceptionsTotal: 1, exceptionsActive: 1 })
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
    expect(m["cluster/enforce-clean"].evidence.status).toBe("incomplete")
    expect(m["cluster/has-fails"].state).toBe("violating")
  })

  it("a non-admin never receives a sampled resource outside their namespaces", () => {
    const wide: KyvernoPolicyEvidenceSource = { ...source, reports: [{ metadata: { namespace: "team-a" }, results: [{ policy: "team-a/team-a-pol", rule: "r", result: "fail", resources: [{ kind: "Pod", namespace: "team-b", name: "leak" }, { kind: "Pod", namespace: "team-a", name: "mine" }] }] }] }
    const [item] = projectPoliciesForScope(inventory, { all: false, namespaces: new Set(["team-a"]) }, now, wide)
    expect(item.evidence.fail).toBe(1)
    expect(item.evidence.sample.map((s) => s.name)).toEqual(["mine"])
  })
})
