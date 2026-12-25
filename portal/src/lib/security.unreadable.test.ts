import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"

// narwhal#1180 M6/M7/M9: an unread scan or event source must not look clean.
vi.mock("server-only", () => ({}))
vi.mock("./valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn(async () => ({ session: { user: { role: "cluster-admin" } } })) }))
vi.mock("./config", () => ({ getK8sApiServer: () => "http://k8s.mock", isProduction: () => false, getDependencyUrl: () => "http://loki.mock" }))

import { getImageVulnReport, getSecuritySummary, getWorkloadVulnerabilitiesWithMeta } from "./trivy"
import { getRuntimeEvents } from "./falco"
import { getTrivyDbStatus } from "./trivy-db-status"
import { cacheSet } from "./valkey"

beforeEach(() => vi.mocked(cacheSet).mockClear())
afterEach(() => vi.unstubAllGlobals())

const down = () => vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("connect ECONNREFUSED http://10.0.0.1")))
const list = (items: unknown[]) => Response.json({ items, metadata: {} })

describe("vulnerabilities that cannot be read", () => {
  it("marks the workload list as failed, not empty", async () => {
    down()
    expect(await getWorkloadVulnerabilitiesWithMeta()).toMatchObject({ rows: [], failed: true })
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("throws for an image instead of saying it has no report", async () => {
    down()
    await expect(getImageVulnReport("h/a:1")).rejects.toThrow()
  })

  it("answers 503 on the API, for the list and for one image", async () => {
    down()
    const { GET } = await import("@/app/api/security/vulnerabilities/route")
    for (const url of ["http://x/api/security/vulnerabilities", "http://x/api/security/vulnerabilities?image=h%2Fa%3A1"]) {
      const res = await GET(new Request(url))
      expect(res.status).toBe(503)
      expect(await res.json()).toEqual({ error: "Vulnerability reports could not be read", reason: "unreachable" })
    }
    const summary = await (await import("@/app/api/security/summary/route")).GET(new Request("http://x"))
    expect(summary.status).toBe(503)
  })

  it("keeps a real empty list", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => list([])))
    expect(await getWorkloadVulnerabilitiesWithMeta()).toEqual({ rows: [], partial: false })
    expect(await getImageVulnReport("h/a:1")).toBeNull()
    expect((await getSecuritySummary()).failed).toBeUndefined()
  })
})

describe("runtime events that cannot be read", () => {
  it("asks Loki for the platform tenant and throws on 401 (narwhal#1152)", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => new Response("no org id", { status: 401 }))
    vi.stubGlobal("fetch", fetchMock)
    await expect(getRuntimeEvents()).rejects.toThrow("401")
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get("X-Scope-OrgID")).toBe("fake")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("throws, caches nothing and answers 503", async () => {
    down()
    await expect(getRuntimeEvents()).rejects.toThrow()
    expect(cacheSet).not.toHaveBeenCalled()
    const { GET } = await import("@/app/api/security/runtime-events/route")
    const res = await GET(new Request("http://x/api/security/runtime-events"))
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "Runtime events could not be read", reason: "loki_unavailable" })
  })
})

describe("scanner state that cannot be read", () => {
  /** Harbor always answers; the two Kubernetes reads are chosen per test. */
  const cluster = (reports: () => Response, events: () => Response) =>
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      const u = String(url)
      if (u.includes("vulnerabilityreports")) return reports()
      if (u.includes("/events")) return events()
      return Response.json([])
    }))
  const forbidden = () => new Response("", { status: 403 })

  it.each([
    ["reports", forbidden, () => list([])],
    ["scan-job events", () => list([]), forbidden],
  ])("is unknown, not 'no report', without the %s, and is not cached", async (_label, reports, events) => {
    cluster(reports, events)
    expect((await getTrivyDbStatus()).scanner).toEqual({ state: "unknown", reportCount: null, newestReportAt: null, recentScanFailures: null, lastFailureAt: null })
    expect(vi.mocked(cacheSet).mock.calls.filter((c) => String(c[0]).includes("trivy-db") || String(c[0]).includes("trivydb"))).toEqual([])
  })

  it("still says no report when there really is none", async () => {
    cluster(() => list([]), () => list([]))
    expect((await getTrivyDbStatus()).scanner.state).toBe("no-reports")
  })
})

describe("vulnerability DB freshness with no report", () => {
  it("is not claimed: there is nothing it could be read from", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => list([])))
    expect((await getSecuritySummary()).vulnDb).toBeUndefined()
  })
})
