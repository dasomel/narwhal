import { describe, expect, it, vi, beforeEach } from "vitest"
import { NextRequest } from "next/server"

// #1180 review: a team with a static ArgoCD project gets in while its namespace list is unread.
// Everything filtered by namespace would then be empty, which must never read as "none" or "healthy".
vi.mock("server-only", () => ({}))
const session = { groups: ["developer"], teams: ["frontend-team"], user: { role: "developer" } }
vi.mock("@/lib/auth", () => ({ auth: vi.fn(async () => session), requireRole: vi.fn(async () => ({ session })), requireAdmin: vi.fn(async () => ({ session })), getActorId: () => "a" }))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheGetWithMeta: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn(), getValkey: () => null }))
vi.mock("@/lib/k8s-client", async (importOriginal) => ({ ...(await importOriginal<object>()), getNamespaces: vi.fn(async () => []), getNodeReadiness: vi.fn(async () => ({ total: 1, ready: 1 })), getControlPlaneHealth: vi.fn(async () => []) }))
vi.mock("@/lib/prometheus", async (importOriginal) => ({ ...(await importOriginal<object>()), getClusterMetrics: vi.fn(async () => ({ cpu: 1, memory: 1, nodes: { total: 1, ready: 1 }, pods: { total: 1, running: 1 } })) }))
const critical = { labels: { alertname: "Boom", severity: "critical", namespace: "frontend-web" }, annotations: {}, status: { state: "active" }, startsAt: "2026-12-24T00:00:00Z" }
vi.mock("@/lib/alertmanager", async (importOriginal) => ({ ...(await importOriginal<object>()), getAlertsOrThrow: vi.fn(async () => [critical]) }))
vi.mock("@/lib/argocd", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  getArgoAppsResult: vi.fn(async () => ({ apps: [], state: "ok" })),
  getArgoAppsOrThrow: vi.fn(async () => []),
  getArgoAppResult: vi.fn(async () => ({ app: null, state: "ok" })),
}))

// The scorecard routes read their rules from a ConfigMap before anything else.
vi.mock("@/lib/scorecard", async (importOriginal) => ({ ...(await importOriginal<object>()), loadRules: vi.fn(async () => ({ rules: [] })) }))

import { cacheSet } from "@/lib/valkey"
import { requireRole } from "@/lib/auth"

beforeEach(() => {
  vi.mocked(cacheSet).mockClear()
  vi.stubGlobal("fetch", vi.fn(async () => Response.json({ items: [] })))
})

const get = (path: string) => new NextRequest(`http://x/api/${path}`)
const post = (path: string, body: unknown) => new Request(`http://x/api/${path}`, { method: "POST", body: JSON.stringify(body) })
const named = { params: Promise.resolve({ name: "web", svc: "web" }) }
type Route = Record<string, (...args: unknown[]) => Promise<Response>>
const load = async (m: Promise<unknown>) => (await m) as Route

describe("routes filtered by namespaces, with the list unread", () => {
  it.each<[string, () => Promise<Response>]>([
    ["alerts", async () => (await load(import("./alerts/route"))).GET(get("alerts"))],
    ["events", async () => (await load(import("./events/route"))).GET(get("events"))],
    ["catalog", async () => (await load(import("./catalog/route"))).GET(get("catalog"))],
    ["catalog detail", async () => (await load(import("./catalog/[name]/route"))).GET(get("catalog/web"), named)],
    ["argocd", async () => (await load(import("./argocd/route"))).GET(get("argocd"))],
    ["scorecard", async () => (await load(import("./governance/scorecard/route"))).GET()],
    ["resources", async () => (await load(import("./governance/resources/route"))).GET()],
    ["dora", async () => (await load(import("./governance/dora/route"))).GET(get("governance/dora"))],
    ["namespaces", async () => (await load(import("./namespaces/route"))).GET()],
    ["traces", async () => (await load(import("./traces/route"))).GET(get("traces"))],
    ["k8s pods", async () => (await load(import("./k8s/pods/route"))).GET(get("k8s/pods?namespace=frontend-web"))],
    ["pods", async () => (await load(import("./pods/route"))).GET(get("pods?namespace=frontend-web"))],
    ["cost", async () => (await load(import("./cost/route"))).GET(get("cost?scope=namespace"))],
    ["cost trend", async () => (await load(import("./cost/trend/route"))).GET(get("cost/trend?scope=cluster&id=cluster"))],
    ["service cost", async () => (await load(import("./cost/[svc]/route"))).GET(get("cost/web"), named)],
    ["scorecards", async () => (await load(import("./scorecards/route"))).GET(get("scorecards"))],
    ["service scorecard", async () => (await load(import("./scorecards/[svc]/route"))).GET(get("scorecards/web"), named)],
    ["service graph", async () => (await load(import("./service-graph/route"))).GET(get("service-graph"))],
    ["service graph detail", async () => (await load(import("./service-graph/[svc]/route"))).GET(get("service-graph/web"), named)],
    ["domain services", async () => (await load(import("./domain/services/route"))).GET(get("domain/services"))],
    ["domain policies", async () => (await load(import("./domain/policies/route"))).GET(get("domain/policies"))],
    ["restore preflight", async () => (await load(import("./dr/restore-preflight/route"))).POST(post("dr/restore-preflight", { cluster_id: "primary", backup_id: "b", source_namespace: "frontend-web", target_namespace: "frontend-web" }))],
    ["pvc preflight", async () => (await load(import("./storage/pvc-expansion-preflight/route"))).POST(post("storage/pvc-expansion-preflight", { cluster_id: "primary", namespace: "frontend-web", pvc_name: "p", requested_size: "2Gi" }))],
  ])("%s answers 503 and caches nothing", async (_label, call) => {
    const res = await call()
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "Your namespaces could not be read", reason: "namespaces_unread" })
    expect(cacheSet).not.toHaveBeenCalled()
  })
})

describe("aggregates with the namespace list unread", () => {
  it("My Apps is unknown, names the namespaces and is not cached", async () => {
    const body = await (await (await load(import("./my-apps/route"))).GET()).json()
    expect(body.hero.mascot).toBe("unknown")
    expect(body.unavailable).toContain("namespaces")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("the hero is unknown and names the namespaces", async () => {
    const body = await (await (await load(import("./hero/route"))).GET()).json()
    expect(body.mascot).toBe("unknown")
    expect(body.unavailable).toContain("namespaces")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("the status page marks the namespaces unread instead of showing no incidents", async () => {
    const body = await (await (await load(import("./status/route"))).GET(get("status"))).json()
    expect(body.overall).not.toBe("healthy")
    expect(body.components).toEqual(expect.arrayContaining([expect.objectContaining({ id: "namespaces", status: "unknown" })]))
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("the cluster view names the namespaces for a restricted user", async () => {
    const body = await (await (await load(import("./cluster/route"))).GET(get("cluster"))).json()
    expect(body.unavailable).toContain("namespaces")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("effective permissions does not call a team unmapped", async () => {
    const res = await (await load(import("./settings/effective-permissions/route"))).GET()
    expect(res.status).toBe(503)
  })
})

describe("other users of the scope", () => {
  it("refuses the live event stream", async () => {
    const res = await (await load(import("./events/stream/route"))).GET(get("events/stream"))
    expect(res.status).toBe(503)
  })

  it("refuses a new silence with the real reason", async () => {
    const now = new Date()
    const res = await (await load(import("./alerts/silence/route"))).POST(post("alerts/silence", {
      matchers: [{ name: "namespace", value: "frontend-web", isRegex: false }],
      startsAt: now.toISOString(), endsAt: new Date(now.getTime() + 60_000).toISOString(), comment: "c",
    }))
    expect(res.status).toBe(503)
    expect(await res.json()).toMatchObject({ reason: "namespaces_unread" })
  })

  it("refuses an Argo CD action without saying the app is outside the namespaces", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => String(url).includes("/api/v1/applications/")
      ? Response.json({ metadata: { name: "web" }, spec: { project: "apps", destination: { namespace: "frontend-web" } }, status: {} })
      : Response.json({ items: [] })))
    const { assertAppAccessible } = await vi.importActual<typeof import("@/lib/argocd")>("@/lib/argocd")
    await expect(assertAppAccessible("web", { role: "developer", groups: ["developer"], teams: ["frontend-team"] } as never)).rejects.toThrow("your namespaces could not be read")
  })
})

describe("silence deletion", () => {
  it("is refused with the real reason, and nothing is deleted", async () => {
    const fetchMock = vi.fn(async (url: string) => String(url).includes("/api/v2/silence/")
      ? Response.json({ id: "s1", createdBy: "dev@x", matchers: [{ name: "namespace", value: "frontend-web", isRegex: false }] })
      : Response.json({ items: [] }))
    vi.stubGlobal("fetch", fetchMock)
    vi.mocked(requireRole).mockResolvedValueOnce({ session: { ...session, user: { role: "developer", email: "dev@x" } } } as never)
    const res = await (await load(import("./alerts/silence/route"))).DELETE(new Request("http://x/api/alerts/silence?id=s1", { method: "DELETE" }))
    expect(res.status).toBe(503)
    expect(await res.json()).toMatchObject({ reason: "namespaces_unread" })
    expect(fetchMock.mock.calls.some((c) => (c as unknown as [string, RequestInit])[1]?.method === "DELETE")).toBe(false)
  })
})
