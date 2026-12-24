import { describe, expect, it, vi, beforeEach } from "vitest"
import type { ArgoApp } from "@/lib/argocd"
import type { NamespaceInfo } from "@/lib/k8s-client"

// portal#31: /api/catalog/[name] gates on appVisible/getEffectiveScope (fixed in
// b36356a — the by-name direct-reference bypass) but had no route-level test.
// See src/app/api/catalog/route.test.ts for the mocking rationale.
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/argocd", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/argocd")>()
  return { ...actual, getArgoAppResult: vi.fn() }
})
vi.mock("@/lib/alertmanager", () => ({ getAlertsOrThrow: vi.fn() }))
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  return { ...actual, getNamespaces: vi.fn() }
})

const { auth } = await import("@/lib/auth")
const { getArgoAppResult } = await import("@/lib/argocd")
const { getAlertsOrThrow } = await import("@/lib/alertmanager")
const { getNamespaces } = await import("@/lib/k8s-client")
const { GET } = await import("./route")

const platformTeamSession = { groups: ["developer"], teams: ["platform-team"], user: { role: "developer" } }
const platformViewerSession = { groups: ["viewer"], teams: ["platform-team"], user: { role: "viewer" } }
const frontendTeamSession = { groups: ["developer"], teams: ["frontend-team"], user: { role: "developer" } }
const adminSession = { groups: ["cluster-admin"], teams: [], user: { role: "cluster-admin" } }

const namespaces: NamespaceInfo[] = [
  { name: "platform-system", status: "Active", labels: {}, createdAt: "2026-01-01T00:00:00Z" },
  { name: "frontend-app", status: "Active", labels: {}, createdAt: "2026-01-01T00:00:00Z" },
]

const platformApp: ArgoApp = {
  metadata: { name: "platform-app" },
  spec: { project: "platform", destination: { namespace: "platform-system" } },
  status: { sync: { status: "Synced" }, health: { status: "Healthy" } },
}

function params(name: string) {
  return { params: Promise.resolve({ name }) }
}

beforeEach(() => {
  vi.mocked(getNamespaces).mockResolvedValue(namespaces)
  vi.mocked(getAlertsOrThrow).mockResolvedValue([])
  vi.mocked(getArgoAppResult).mockImplementation(async (name: string) => ({ app: name === "platform-app" ? platformApp : null, state: "ok" as const }))
})

describe("GET /api/catalog/[name] — scope enforcement", () => {
  it("404s a guessed app name outside the caller's scope (does not confirm existence)", async () => {
    vi.mocked(auth).mockResolvedValue(frontendTeamSession as never)
    const res = await GET(new Request("http://localhost/api/catalog/platform-app"), params("platform-app"))
    expect(res.status).toBe(404)
  })

  it("returns detail for an app the caller's team owns (positive control)", async () => {
    vi.mocked(auth).mockResolvedValue(platformTeamSession as never)
    const res = await GET(new Request("http://localhost/api/catalog/platform-app"), params("platform-app"))
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.app.metadata.name).toBe("platform-app")
  })

  it("401s an unauthenticated caller", async () => {
    vi.mocked(auth).mockResolvedValue(null as never)
    const res = await GET(new Request("http://localhost/api/catalog/platform-app"), params("platform-app"))
    expect(res.status).toBe(401)
  })

  it.each([
    ["developer", platformTeamSession],
    ["viewer", platformViewerSession],
  ] as const)("hides cross-tenant alerts with matching labels.app and namespace-less node alerts from %s", async (_role, session) => {
    vi.mocked(getAlertsOrThrow).mockResolvedValue([
      {
        labels: { alertname: "OwnAlert", namespace: "platform-system", app: "platform-app", severity: "warning" },
        annotations: { summary: "own alert" },
        status: { state: "active" },
        startsAt: "2026-11-17T00:00:00Z",
      },
      {
        labels: { alertname: "TeamBLeak", namespace: "team-b-ns", app: "platform-app", severity: "critical" },
        annotations: { summary: "team-b secret annotation" },
        status: { state: "active" },
        startsAt: "2026-11-17T00:00:00Z",
      },
      {
        labels: { alertname: "NodeLeak", app: "platform-app", instance: "worker-02", severity: "critical" },
        annotations: { summary: "node-level annotation" },
        status: { state: "active" },
        startsAt: "2026-11-17T00:00:00Z",
      },
    ] as never)

    vi.mocked(auth).mockResolvedValue(session as never)
    const res = await GET(new Request("http://localhost/api/catalog/platform-app"), params("platform-app"))
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.alerts.map((a: { labels: { alertname: string } }) => a.labels.alertname)).toEqual(["OwnAlert"])
    const serialized = JSON.stringify(body)
    expect(serialized).not.toContain("team-b")
    expect(serialized).not.toContain("TeamBLeak")
    expect(serialized).not.toContain("NodeLeak")
    expect(serialized).not.toContain("worker-02")

    vi.mocked(auth).mockResolvedValue(adminSession as never)
    const adminRes = await GET(new Request("http://localhost/api/catalog/platform-app"), params("platform-app"))
    expect(adminRes.status).toBe(200)
    const adminBody = await adminRes.json()
    expect(adminBody.alerts).toHaveLength(3)
  })
})

// #377 (D-377-APP-RESULT): an unreadable ArgoCD is not "Not found".
describe("GET /api/catalog/[name] — ArgoCD dependency state", () => {
  it("answers 503 { error, reason } rather than 404 when ArgoCD is unavailable", async () => {
    vi.mocked(auth).mockResolvedValue(adminSession as never)
    vi.mocked(getArgoAppResult).mockResolvedValue({ app: null, state: "unavailable", reason: "rejected" })
    const res = await GET(new Request("http://localhost/api/catalog/platform-app"), params("platform-app"))
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: "ArgoCD unavailable", reason: "rejected" })
  })

  it("still answers 404 when ArgoCD answered and the app does not exist", async () => {
    vi.mocked(auth).mockResolvedValue(adminSession as never)
    const res = await GET(new Request("http://localhost/api/catalog/nope"), params("nope"))
    expect(res.status).toBe(404)
  })
})
