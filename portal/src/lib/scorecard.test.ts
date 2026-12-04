import { describe, expect, it, vi, beforeEach } from "vitest"

// portal#27: evaluateAll/evaluateService cached evaluations under keys that did
// not depend on the scorecard rules ConfigMap version, so an operator updating
// the ConfigMap kept getting evaluations computed under the OLD rules until the
// evaluation cache's own (shorter) TTL expired. See route.test.ts for the
// mocking rationale on getArgoAppsResult/cacheGet.
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn(), cacheSet: vi.fn() }))
vi.mock("@/lib/argocd", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/argocd")>()
  return { ...actual, getArgoAppsResult: vi.fn(), getArgoAppResult: vi.fn() }
})

const { cacheGet, cacheSet } = await import("@/lib/valkey")
const { getArgoAppsResult, getArgoAppResult } = await import("@/lib/argocd")
const { ArgoUnavailableError, evaluateAll, evaluateService } = await import("@/lib/scorecard")

function configMapResponse(rulesYaml: string) {
  return Response.json({
      metadata: { name: "narwhal-scorecard-rules", namespace: "devtools" },
      data: { "rules.yaml": rulesYaml },
  })
}

const rulesA = "version: 1\nrules: []\ntiers:\n  gold: 90\n  silver: 70\n  bronze: 50\n"
const rulesB = "version: 2\nrules: []\ntiers:\n  gold: 90\n  silver: 70\n  bronze: 50\n"

describe("evaluateAll — evaluation cache key includes the loaded rules version", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "ok" })
    // No cache hits anywhere, so both loadRules() and evaluateAll() always
    // recompute and we can observe the key each cacheGet call is made with.
    vi.mocked(cacheGet).mockResolvedValue(null)
  })

  it("uses a cache key derived from rules.version, and a different key once the ConfigMap version changes", async () => {
    global.fetch = vi.fn().mockResolvedValue(configMapResponse(rulesA))
    await evaluateAll()
    const keyForVersionA = vi.mocked(cacheGet).mock.calls.at(-1)?.[0]
    expect(keyForVersionA).toBe("scorecard:all:1:")

    global.fetch = vi.fn().mockResolvedValue(configMapResponse(rulesB))
    await evaluateAll()
    const keyForVersionB = vi.mocked(cacheGet).mock.calls.at(-1)?.[0]
    expect(keyForVersionB).toBe("scorecard:all:2:")

    // The discriminator: a stale version-A cache entry can no longer be
    // returned for a version-B rules load, because the keys differ.
    expect(keyForVersionB).not.toBe(keyForVersionA)
  })

  it("includes the tier filter alongside the rules version", async () => {
    global.fetch = vi.fn().mockResolvedValue(configMapResponse(rulesA))
    await evaluateAll("gold")
    const key = vi.mocked(cacheGet).mock.calls.at(-1)?.[0]
    expect(key).toBe("scorecard:all:1:gold")
  })
})

// portal#27: a K8s/ArgoCD query failure (network error, non-2xx) was silently
// coerced into "0 resources found" / "no pods found", making a genuine failure
// indistinguishable from an infra outage that prevented evaluation entirely.
// This is the same failure class as the #51 Prometheus / #32 DORA bugs (see
// docs/lessons-log.md): ambiguous data was silently normalized instead of
// surfaced as unavailable.
describe("evaluateService — source-unavailable evidence is not coerced into fail", () => {
  const rulesWithK8sCheck = [
    "version: 1",
    "rules:",
    "  - id: has-pdb",
    "    name: Has PodDisruptionBudget",
    "    weight: 100",
    "    check:",
    "      type: k8s-resource",
    "      kind: PodDisruptionBudget",
    "      minCount: 1",
    "tiers:",
    "  gold: 90",
    "  silver: 70",
    "  bronze: 50",
    "",
  ].join("\n")

  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(cacheGet).mockResolvedValue(null)
    vi.mocked(getArgoAppResult).mockResolvedValue({ app: {
      metadata: { name: "svc-a", annotations: {} },
      spec: { destination: { namespace: "ns-a" } },
      status: { sync: { status: "Synced" }, health: { status: "Healthy" }, history: [] },
    } as never, state: "ok" })
  })

  it("reports a K8s API failure as unavailable, not as a failed rule", async () => {
    global.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes("configmaps")) {
        return Promise.resolve(Response.json({
            metadata: { name: "narwhal-scorecard-rules", namespace: "devtools" },
            data: { "rules.yaml": rulesWithK8sCheck },
        }))
      }
      // PodDisruptionBudget list and pod list both fail (e.g. transient 500)
      return Promise.reject(new Error("connect ECONNREFUSED"))
    })

    const evaluation = await evaluateService("svc-a")

    expect(evaluation.failed).toEqual([])
    expect(evaluation.unavailable).toHaveLength(1)
    expect(evaluation.unavailable[0]).toMatchObject({ ruleId: "has-pdb" })
    expect(evaluation.evaluationComplete).toBe(false)
    // Not silently scored as a pass either — no achieved weight for the check.
    expect(evaluation.score).toBe(0)
  })
})

// #377 (D-377-SCORECARD, D-377-NOCACHE): an unreadable ArgoCD is neither "no services"
// nor "application not found", and nothing computed from it is cached.
describe("ArgoCD dependency state", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(cacheGet).mockResolvedValue(null)
    global.fetch = vi.fn().mockResolvedValue(configMapResponse(rulesA))
  })

  it("evaluateService throws ArgoUnavailableError (typed reason, not a not-found message) when ArgoCD is unavailable", async () => {
    vi.mocked(getArgoAppResult).mockResolvedValue({ app: null, state: "unavailable", reason: "timeout" })

    const err = await evaluateService("svc-a").catch((e: unknown) => e)

    expect(err).toBeInstanceOf(ArgoUnavailableError)
    expect((err as InstanceType<typeof ArgoUnavailableError>).reason).toBe("timeout")
    expect((err as Error).message).not.toContain("not found")
    expect(cacheSet).not.toHaveBeenCalledWith(expect.stringContaining("scorecard:detail"), expect.anything(), expect.anything())
  })

  it("evaluateService keeps the not-found error when ArgoCD answered 404", async () => {
    vi.mocked(getArgoAppResult).mockResolvedValue({ app: null, state: "ok" })
    await expect(evaluateService("svc-a")).rejects.toThrow("not found")
  })

  it("evaluateAll does not cache the empty list built while ArgoCD is unavailable", async () => {
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "unavailable", reason: "network" })

    await expect(evaluateAll()).resolves.toEqual({
      evals: [],
      dependency: { state: "unavailable", reason: "network" },
    })

    // (loadRules caches the rules doc itself; only the evaluation list must not be cached)
    expect(cacheSet).not.toHaveBeenCalledWith("scorecard:all:1:", expect.anything(), expect.anything())
  })

  it("evaluateAll still caches an empty list when ArgoCD answered with no applications", async () => {
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "ok" })

    await expect(evaluateAll()).resolves.toEqual({ evals: [], dependency: { state: "ok" } })

    expect(cacheSet).toHaveBeenCalledWith("scorecard:all:1:", [], expect.anything())
  })

  it("evaluateAll reports unavailable and caches nothing when one per-app lookup was unavailable", async () => {
    vi.mocked(getArgoAppsResult).mockResolvedValue({
      apps: [{ metadata: { name: "svc-a" } }, { metadata: { name: "svc-b" } }] as never,
      state: "ok",
    })
    vi.mocked(getArgoAppResult).mockImplementation(async (name: string) =>
      name === "svc-a"
        ? { app: { metadata: { name }, spec: {}, status: { sync: { status: "Synced" }, health: { status: "Healthy" } } } as never, state: "ok" }
        : { app: null, state: "unavailable", reason: "timeout" },
    )

    global.fetch = vi.fn().mockImplementation(async () => configMapResponse(rulesA))

    const result = await evaluateAll()

    expect(result.evals.map((e) => e.serviceId)).toEqual(["svc-a"])
    expect(result.dependency).toEqual({ state: "unavailable", reason: "timeout" })
    expect(cacheSet).not.toHaveBeenCalledWith("scorecard:all:1:", expect.anything(), expect.anything())
  })
})
