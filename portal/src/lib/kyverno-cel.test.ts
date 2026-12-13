import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { celExceptionAsLegacy, celPolicyAsLegacy, isKyvernoPolicyReady, type CelPolicyRaw } from "./kyverno-cel"

vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))

const vpol = (over: Partial<CelPolicyRaw["spec"]> = {}): CelPolicyRaw => ({
  metadata: { name: "disallow-privileged-containers", annotations: { "policies.kyverno.io/title": "T" } },
  spec: {
    validationActions: ["Deny"],
    evaluation: { background: { enabled: true } },
    matchConstraints: {
      resourceRules: [{ resources: ["pods"] }],
      namespaceSelector: {
        matchExpressions: [{ key: "kubernetes.io/metadata.name", operator: "NotIn", values: ["kube-system", "devtools"] }],
      },
    },
    validations: [{ message: "Privileged mode is disallowed." }],
    ...over,
  },
  status: { conditionStatus: { ready: true } },
})

describe("celPolicyAsLegacy (D-KYV-CEL)", () => {
  it("maps Deny to Enforce, NotIn namespace names to excludes, pods to the Pod kind and the first message", () => {
    const p = celPolicyAsLegacy(vpol(), "ValidatingPolicy")
    expect(p.spec.validationFailureAction).toBe("Enforce")
    expect(p.spec.background).toBe(true)
    expect(p.spec.rules[0]).toMatchObject({
      match: { any: [{ resources: { kinds: ["Pod"] } }] },
      exclude: { any: [{ resources: { namespaces: ["kube-system", "devtools"] } }] },
      validate: { message: "Privileged mode is disallowed." },
    })
  })

  it("an Audit-only or Warn policy is Audit, and an In selector is not an exclusion", () => {
    const p = celPolicyAsLegacy(
      vpol({
        validationActions: ["Audit"],
        matchConstraints: {
          resourceRules: [{ resources: ["pods/ephemeralcontainers"] }],
          namespaceSelector: { matchExpressions: [{ key: "kubernetes.io/metadata.name", operator: "In", values: ["devtools"] }] },
        },
      }),
      "ValidatingPolicy",
    )
    expect(p.spec.validationFailureAction).toBe("Audit")
    expect(p.spec.rules[0].match.any[0].resources.kinds).toEqual(["Pod"])
    expect(p.spec.rules[0].exclude.any[0].resources.namespaces).toEqual([])
  })

  it("a MutatingPolicy is a mutate rule and an ImageValidatingPolicy a verifyImages rule that is required unless opted out", () => {
    expect(celPolicyAsLegacy(vpol({ validationActions: undefined }), "MutatingPolicy").spec.rules[0]).toHaveProperty("mutate")
    const base = vpol({ matchImageReferences: [{ glob: "ghcr.io/dasomel/narwhal-portal:*" }] })
    expect(celPolicyAsLegacy(base, "ImageValidatingPolicy").spec.rules[0].verifyImages).toEqual([
      { imageReferences: ["ghcr.io/dasomel/narwhal-portal:*"], required: true },
    ])
    const optOut = vpol({ matchImageReferences: [{ glob: "a/*" }], validationConfigurations: { required: false } })
    expect(celPolicyAsLegacy(optOut, "ImageValidatingPolicy").spec.rules[0].verifyImages?.[0].required).toBe(false)
  })

  it("readiness is conditionStatus.ready or a Ready condition, never absence of status", () => {
    expect(isKyvernoPolicyReady({ conditionStatus: { ready: true } })).toBe(true)
    expect(isKyvernoPolicyReady({ conditions: [{ type: "Ready", status: "True" }] })).toBe(true)
    expect(isKyvernoPolicyReady({ conditionStatus: { ready: false } })).toBe(false)
    expect(isKyvernoPolicyReady(undefined)).toBe(false)
    expect(celPolicyAsLegacy({ ...vpol(), status: undefined }, "ValidatingPolicy").status.conditions).toEqual([])
  })

  it("keeps the served object for the baseline digest", () => {
    const raw = vpol()
    expect(celPolicyAsLegacy(raw, "ValidatingPolicy").rawSource).toMatchObject({ kind: "ValidatingPolicy", spec: raw.spec })
  })
})

describe("celExceptionAsLegacy", () => {
  it("scopes the exception to its own namespace, targets every rule, and treats matchConditions as narrowing", () => {
    const legacy = celExceptionAsLegacy({
      metadata: { name: "e", namespace: "team-a" },
      spec: { policyRefs: [{ name: "p1", kind: "ValidatingPolicy" }, { kind: "ValidatingPolicy" }], matchConditions: [{ name: "n", expression: "true" }] },
    })
    expect(legacy.spec.exceptions).toEqual([{ policyName: "p1" }])
    expect(legacy.spec.match).toEqual({ any: [{ resources: { namespaces: ["team-a"] } }] })
    expect(legacy.spec.conditions).toHaveLength(1)
    expect(celExceptionAsLegacy({ metadata: { namespace: "x" }, spec: { policyRefs: [{ name: "p" }] } }).spec.conditions).toBeUndefined()
  })
})

describe("getKyvernoPolicies reads the CEL policy types", () => {
  beforeEach(() => vi.clearAllMocks())
  afterEach(() => vi.unstubAllGlobals())

  it("lists the six policies.kyverno.io/v1 kinds next to the legacy ones and tolerates an absent legacy group", async () => {
    const notFound = () => new Response(JSON.stringify({ kind: "Status", reason: "NotFound", code: 404 }), { status: 404 })
    const fetchMock = vi.fn(async (url: string) => {
      const path = new URL(url).pathname
      if (path === "/apis/policies.kyverno.io/v1/validatingpolicies") return Response.json({ items: [vpol()] })
      if (path.startsWith("/apis/policies.kyverno.io/v1/")) return Response.json({ items: [] })
      return notFound()
    })
    vi.stubGlobal("fetch", fetchMock)
    const { getKyvernoPolicies } = await import("./k8s-client")
    const policies = await getKyvernoPolicies()
    expect(policies.map((p) => [p.name, p.scope, p.effectiveEnforcement, p.ready])).toEqual([["disallow-privileged-containers", "cluster", "Enforce", true]])
    expect(policies[0].specSha256).toMatch(/^[0-9a-f]{64}$/)
    const paths = fetchMock.mock.calls.map((c) => new URL(String(c[0])).pathname)
    for (const kind of ["validating", "mutating", "imagevalidating"]) {
      expect(paths).toContain(`/apis/policies.kyverno.io/v1/${kind}policies`)
      expect(paths).toContain(`/apis/policies.kyverno.io/v1/namespaced${kind}policies`)
    }
  })
})
