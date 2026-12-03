import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// D-TEAM-MAPPING-CLUSTER: static team mappings are primary-only unless they name the cluster (or "*").
// The config is injected through a faked config/role-filter.json read; expected values come from the
// decision, not from running the code.

let configJson = "{}"
vi.mock("fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("fs")>()
  const readFileSync = ((path: unknown, ...rest: unknown[]) =>
    String(path).endsWith("role-filter.json")
      ? configJson
      : (actual.readFileSync as (...a: unknown[]) => unknown)(path, ...rest)) as typeof actual.readFileSync
  return { ...actual, default: { ...actual, readFileSync }, readFileSync }
})

const mapping = (group: string, extra: Record<string, unknown> = {}) => ({
  group,
  namespaces: ["app-ns"],
  argocdProjects: ["proj"],
  ...extra,
})

async function load(teamMappings: unknown[]) {
  configJson = JSON.stringify({ teamMappings })
  vi.resetModules()
  vi.spyOn(console, "warn").mockImplementation(() => {})
  return import("./role-filter")
}

beforeEach(() => {
  configJson = "{}"
})
afterEach(() => vi.restoreAllMocks())

describe("getVisibilityScope per cluster (D-TEAM-MAPPING-CLUSTER)", () => {
  it("a mapping without `clusters` applies to the default cluster only", async () => {
    const { getVisibilityScope } = await load([mapping("t")])
    expect(getVisibilityScope([], ["t"]).namespaces).toEqual(["app-ns"])
    expect(getVisibilityScope([], ["t"], "primary").namespaces).toEqual(["app-ns"])
    const b = getVisibilityScope([], ["t"], "cluster-b")
    expect(b).toEqual({ groups: [], namespaces: [], argocdProjects: [], hasMapping: false })
  })

  it("`clusters: [id]` applies to that cluster and to no other non-default cluster", async () => {
    const { getVisibilityScope } = await load([mapping("t", { clusters: ["cluster-b"] })])
    expect(getVisibilityScope([], ["t"], "cluster-b").namespaces).toEqual(["app-ns"])
    expect(getVisibilityScope([], ["t"], "cluster-b").argocdProjects).toEqual(["proj"])
    expect(getVisibilityScope([], ["t"], "cluster-c").hasMapping).toBe(false)
  })

  it("`clusters` does not remove the default cluster's grant", async () => {
    const { getVisibilityScope } = await load([mapping("t", { clusters: ["cluster-b"] })])
    expect(getVisibilityScope([], ["t"]).namespaces).toEqual(["app-ns"])
  })

  it('`["*"]` covers every cluster', async () => {
    const { getVisibilityScope } = await load([mapping("t", { clusters: ["*"] })])
    for (const id of ["primary", "cluster-b", "cluster-c"]) {
      expect(getVisibilityScope([], ["t"], id).namespaces).toEqual(["app-ns"])
    }
  })

  it("cluster-admin is unchanged on every cluster", async () => {
    const { getVisibilityScope } = await load([])
    for (const id of ["primary", "cluster-b"]) {
      expect(getVisibilityScope(["cluster-admin"], [], id)).toMatchObject({ namespaces: ["*"], argocdProjects: ["*"], hasMapping: true })
    }
  })
})

describe("role-filter config validation (D-TEAM-MAPPING-CLUSTER)", () => {
  const BAD: [string, unknown][] = [
    ["a string instead of an array", "cluster-b"],
    ["a non-array object", { id: "cluster-b" }],
    ["a non-string entry", ["cluster-b", 7]],
    ["a null entry", [null]],
    ["an uppercase id", ["Cluster-B"]],
    ["an id with a colon", ["a:b"]],
    ["a path-like id", ["../primary"]],
    ["an empty id", [""]],
    ["a partial wildcard", ["cluster-*"]],
  ]

  it.each(BAD)("rejects only the clusters field for %s", async (_label, clusters) => {
    const { getVisibilityScope } = await load([
      mapping("bad", { namespaces: ["bad-ns"], clusters }),
      mapping("good", { namespaces: ["good-ns"], clusters: ["cluster-b"] }),
    ])
    // the bad mapping keeps its primary access and gets nothing on cluster-b
    expect(getVisibilityScope([], ["bad"]).namespaces).toEqual(["bad-ns"])
    expect(getVisibilityScope([], ["bad"], "cluster-b").hasMapping).toBe(false)
    // the other team is unaffected on both
    expect(getVisibilityScope([], ["good"]).namespaces).toEqual(["good-ns"])
    expect(getVisibilityScope([], ["good"], "cluster-b").namespaces).toEqual(["good-ns"])
    expect(console.warn).not.toHaveBeenCalled()
  })

  it("logs the malformed field as an error", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {})
    const { sanitizeRoleFilterConfig } = await load([])
    sanitizeRoleFilterConfig({ teamMappings: [mapping("t", { clusters: "cluster-b" })] })
    expect(err).toHaveBeenCalledWith(expect.stringContaining("teamMappings[t].clusters"))
  })

  it("accepts well-formed ids, the wildcard and an empty list unchanged", async () => {
    const { sanitizeRoleFilterConfig } = await load([])
    for (const clusters of [["cluster-b", "prod-seoul-1"], ["*"], []]) {
      const out = sanitizeRoleFilterConfig({ teamMappings: [mapping("t", { clusters })] })
      expect(out.teamMappings?.[0].clusters).toEqual(clusters)
    }
  })

  it("also sanitizes the legacy groupMappings key", async () => {
    const { sanitizeRoleFilterConfig } = await load([])
    const out = sanitizeRoleFilterConfig({ groupMappings: [mapping("t", { clusters: [1] })] } as never)
    expect(out.groupMappings?.[0].clusters).toBeUndefined()
  })

  it("other structural errors still drop the whole config", async () => {
    // a non-object mapping entry cannot be attributed to a team: whole-config fallback
    const { getVisibilityScope } = await load([null, mapping("t")])
    expect(getVisibilityScope([], ["t"]).hasMapping).toBe(false)
    // invalid JSON likewise
    configJson = "{ not json"
    vi.resetModules()
    vi.spyOn(console, "warn").mockImplementation(() => {})
    const again = await import("./role-filter")
    expect(again.getVisibilityScope([], ["t"]).hasMapping).toBe(false)
  })
})
