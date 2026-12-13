import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// #365 reader contract (D-EVIDENCE-READER). Expected values come from the decision: a failed read is
// K8sReaderUnavailableError, never an empty/zero result; only a proven-absent API group is "not installed";
// a capped list is reported as truncated.
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))

import { K8sReaderUnavailableError, getKyvernoPolicyEvidence } from "./k8s-client"

const notFoundStatus = () =>
  new Response(JSON.stringify({ kind: "Status", apiVersion: "v1", status: "Failure", reason: "NotFound", code: 404 }), { status: 404 })

const urlOf = (c: unknown[]) => String(c[0])

afterEach(() => vi.unstubAllGlobals())
beforeEach(() => vi.clearAllMocks())

describe("getKyvernoPolicyEvidence", () => {
  it("reads the namespaced and cluster PolicyReports (wgpolicyk8s.io v1alpha2) and PolicyExceptions (kyverno.io v2 and policies.kyverno.io v1)", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url.includes("/policyreports")) return Response.json({ items: [{ results: [{ policy: "p", result: "fail" }] }] })
      if (url.includes("/clusterpolicyreports")) return Response.json({ items: [{ results: [{ policy: "q", result: "pass" }] }] })
      if (url.includes("/policies.kyverno.io/v1/policyexceptions")) {
        return Response.json({ items: [{ metadata: { name: "cel-ex", namespace: "team-b" }, spec: { policyRefs: [{ name: "disallow-host-ports", kind: "ValidatingPolicy" }] } }] })
      }
      return Response.json({ items: [{ metadata: { name: "ex", namespace: "team-a" } }] })
    })
    vi.stubGlobal("fetch", fetchMock)
    const ev = await getKyvernoPolicyEvidence()
    expect(ev.reports).toHaveLength(2)
    expect(ev.exceptions).toHaveLength(2)
    // D-KYV-CEL: the CEL exception is projected to the legacy shape, scoped to its own namespace.
    expect(ev.exceptions[1]).toMatchObject({
      metadata: { name: "cel-ex", namespace: "team-b" },
      spec: { exceptions: [{ policyName: "disallow-host-ports" }], match: { any: [{ resources: { namespaces: ["team-b"] } }] } },
    })
    expect(ev.truncated).toBe(false)
    const paths = fetchMock.mock.calls.map((c) => new URL(urlOf(c)).pathname).sort()
    expect(paths).toEqual([
      "/apis/kyverno.io/v2/policyexceptions",
      "/apis/wgpolicyk8s.io/v1alpha2/clusterpolicyreports",
      "/apis/policies.kyverno.io/v1/policyexceptions",
      "/apis/wgpolicyk8s.io/v1alpha2/policyreports",
    ].sort())
  })

  it.each([
    ["401", 401],
    ["403", 403],
    ["500", 500],
  ])("an upstream %s throws K8sReaderUnavailableError (never zero violations)", async (_l, status) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status })))
    const err = await getKyvernoPolicyEvidence().catch((e) => e)
    expect(err).toBeInstanceOf(K8sReaderUnavailableError)
    expect(err).toMatchObject({ reader: "getKyvernoPolicyEvidence", clusterId: "primary", upstreamStatus: status })
  })

  it("one failing list of four is a failure, not a half result", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => (url.includes("policyexceptions") ? new Response("", { status: 403 }) : Response.json({ items: [] }))))
    await expect(getKyvernoPolicyEvidence()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
  })

  it("network failure throws K8sReaderUnavailableError", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("fetch failed"))))
    await expect(getKyvernoPolicyEvidence()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
  })

  it("a proven-absent wgpolicyk8s.io group is reports:null (not-installed), distinct from an empty list", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => (url.includes("policyexceptions") ? Response.json({ items: [] }) : notFoundStatus())))
    const ev = await getKyvernoPolicyEvidence()
    expect(ev.reports).toBeNull()
    expect(ev.exceptions).toEqual([])

    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ items: [] })))
    expect((await getKyvernoPolicyEvidence()).reports).toEqual([])
  })

  it("a body-less 404 (proxy / wrong URL) is unavailable, not not-installed", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 404 })))
    await expect(getKyvernoPolicyEvidence()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
  })

  it("an absent PolicyException CRD yields no exceptions while reports are still read", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => (url.includes("policyexceptions") || url.endsWith("/apis/kyverno.io") || url.endsWith("/apis/policies.kyverno.io") ? notFoundStatus() : Response.json({ items: [] }))))
    const ev = await getKyvernoPolicyEvidence()
    expect(ev.reports).toEqual([])
    expect(ev.exceptions).toEqual([])
  })

  it("a list that never ends within the page cap is reported truncated", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      url.includes("/clusterpolicyreports") || url.includes("policyexceptions")
        ? Response.json({ items: [] })
        : Response.json({ items: [], metadata: { continue: "next" } })))
    expect((await getKyvernoPolicyEvidence()).truncated).toBe(true)
  })
})
