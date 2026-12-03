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
