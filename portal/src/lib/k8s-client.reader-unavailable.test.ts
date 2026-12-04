import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// D-READER-UNAVAILABLE (360): expected values come from the decision, not the code under test:
// a failed read throws K8sReaderUnavailableError and is never cached; a genuinely empty 200
// returns [] and IS cached; a later success is not masked by a failure.
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock" }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn() }))

import {
  K8sReaderUnavailableError,
  getCertificates,
  getClusterRoles,
  getKyvernoPolicies,
  getRbacBindings,
  getRoles,
} from "./k8s-client"
import { cacheGet, cacheSet } from "./valkey"
import { requireRole } from "@/lib/auth"
import { GET as certsGET } from "@/app/api/settings/certs/route"
import { GET as policiesGET } from "@/app/api/settings/policies/route"
import { GET as rbacGET } from "@/app/api/governance/rbac/route"

const readers: Array<[string, () => Promise<unknown>, boolean]> = [
  // [name, call, cached]
  ["getRbacBindings", () => getRbacBindings(), true],
  ["getClusterRoles", () => getClusterRoles(), false],
  ["getRoles", () => getRoles(), false],
  ["getCertificates", () => getCertificates(), true],
  ["getKyvernoPolicies", () => getKyvernoPolicies(), true],
]

const failures: Array<[string, () => Response | Promise<Response>, number | undefined]> = [
  ["401", () => new Response("", { status: 401 }), 401],
  ["403", () => new Response("", { status: 403 }), 403],
  ["500", () => new Response("", { status: 500 }), 500],
  ["network failure", () => Promise.reject(new TypeError("fetch failed")), undefined],
]

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(cacheGet).mockReset().mockResolvedValue(null)
  vi.mocked(cacheSet).mockReset()
})
afterEach(() => vi.unstubAllGlobals())

describe.each(readers)("%s", (name, call, cached) => {
  it.each(failures)("throws K8sReaderUnavailableError on %s and caches nothing", async (_l, respond, status) => {
    vi.stubGlobal("fetch", vi.fn(async () => respond()))
    const err = await call().catch((e) => e)
    expect(err).toBeInstanceOf(K8sReaderUnavailableError)
    expect(err).toMatchObject({ reader: name, clusterId: "primary", upstreamStatus: status })
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("a partial failure (one of two lists) is a failure, not a half list", async () => {
    if (name === "getClusterRoles" || name === "getRoles" || name === "getCertificates") return
    let n = 0
    vi.stubGlobal("fetch", vi.fn(async () => (n++ === 0 ? Response.json({ items: [] }) : new Response("", { status: 500 }))))
    await expect(call()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it(`a genuinely empty 200 returns [] and ${cached ? "is" : "is not (reader is uncached)"} cached`, async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ items: [] })))
    expect(await call()).toEqual([])
    if (cached) expect(cacheSet).toHaveBeenCalledWith(expect.any(String), [], expect.anything())
    else expect(cacheSet).not.toHaveBeenCalled()
  })

  it("after a failure, a later success is returned and not masked by an empty value", async () => {
    // Stateful cache: if a failure (or an empty stand-in) were cached, the second call would read it back.
    const store = new Map<string, unknown>()
    vi.mocked(cacheSet).mockImplementation(async (k: string, v: unknown) => { store.set(k, v) })
    vi.mocked(cacheGet).mockImplementation(async (k: string) => (store.has(k) ? store.get(k) : null) as never)
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 500 })))
    await expect(call()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
    expect(cacheSet).not.toHaveBeenCalled()
    const item = name === "getCertificates"
      ? { metadata: { name: "c", namespace: "n" }, spec: { dnsNames: [], issuerRef: { name: "i" } }, status: {} }
      : { metadata: { name: "x", namespace: "n" }, roleRef: { kind: "ClusterRole", name: "r" }, spec: {}, rules: [] }
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ items: [item] })))
    const out = (await call()) as unknown[]
    expect(out.length).toBeGreaterThan(0)
    if (cached) expect(store.size).toBe(1)
  })
})

const notFoundStatus = () =>
  new Response(JSON.stringify({ kind: "Status", apiVersion: "v1", status: "Failure", reason: "NotFound", code: 404 }), { status: 404 })

// D-NOT-INSTALLED (360): [] only when the group discovery probe proves the group absent.
describe("404 on a CRD-backed reader: only a proven-absent API group is 'not installed'", () => {
  const crd: Array<[string, () => Promise<unknown>, string]> = [
    ["getCertificates", () => getCertificates(), "cert-manager.io"],
    ["getKyvernoPolicies", () => getKyvernoPolicies(), "kyverno.io"],
  ]

  it.each(crd)("%s: resource 404 + group probe 404 Status NotFound returns [] and caches it with a short TTL", async (_n, call, group) => {
    const fetchMock = vi.fn(async () => notFoundStatus())
    vi.stubGlobal("fetch", fetchMock)
    expect(await call()).toEqual([])
    expect((fetchMock.mock.calls as unknown as Array<[string]>).some(([u]) => u.endsWith(`/apis/${group}`))).toBe(true)
    expect(cacheSet).toHaveBeenCalledWith(expect.any(String), [], expect.any(Number))
    expect(vi.mocked(cacheSet).mock.calls[0][2]).toBeLessThanOrEqual(30)
  })

  it.each(crd)("%s: a body-less 404 (proxy / wrong URL) throws and caches nothing", async (_n, call) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 404 })))
    await expect(call()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it.each(crd)("%s: a 404 whose group probe succeeds throws and caches nothing", async (_n, call, group) => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      url.endsWith(`/apis/${group}`) ? Response.json({ kind: "APIGroup", name: group }) : notFoundStatus()))
    await expect(call()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it.each(crd)("%s: a 404 whose group probe fails (500) throws and caches nothing", async (_n, call, group) => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      url.endsWith(`/apis/${group}`) ? new Response("", { status: 500 }) : notFoundStatus()))
    await expect(call()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
    expect(cacheSet).not.toHaveBeenCalled()
  })
})

describe("404 on an RBAC reader is never 'not installed' (core API)", () => {
  it.each([
    ["getRbacBindings", () => getRbacBindings()],
    ["getClusterRoles", () => getClusterRoles()],
    ["getRoles", () => getRoles()],
  ])("%s throws on a Status NotFound 404 and caches nothing", async (_n, call) => {
    vi.stubGlobal("fetch", vi.fn(async () => notFoundStatus()))
    await expect(call()).rejects.toBeInstanceOf(K8sReaderUnavailableError)
    expect(cacheSet).not.toHaveBeenCalled()
  })
})

describe("routes map K8sReaderUnavailableError to 503 with a stable body", () => {
  beforeEach(() => {
    vi.mocked(requireRole).mockResolvedValue({ session: { user: { role: "cluster-admin" } } } as never)
    vi.stubGlobal("fetch", vi.fn(async () => new Response("secret upstream text", { status: 500 })))
  })

  it.each([
    ["/api/settings/certs", () => certsGET()],
    ["/api/settings/policies", () => policiesGET()],
    ["/api/governance/rbac", () => rbacGET()],
  ])("%s", async (_p, get) => {
    const res = await get()
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "upstream unavailable", cluster_id: "primary" })
  })
})
