import { beforeEach, describe, expect, it, vi } from "vitest"
import type { ArgoApp } from "@/lib/argocd"
import type { NamespaceInfo } from "@/lib/k8s-client"

vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/lib/argocd", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/argocd")>()
  return { ...actual, getArgoAppsResult: vi.fn() }
})
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  return { ...actual, getNamespaces: vi.fn() }
})

const { auth } = await import("@/lib/auth")
const { getArgoAppsResult } = await import("@/lib/argocd")
const { getNamespaces } = await import("@/lib/k8s-client")
const { GET } = await import("./route")

const platformTeamSession = { groups: ["developer"], teams: ["platform-team"], user: { role: "developer" } }
const frontendTeamSession = { groups: ["developer"], teams: ["frontend-team"], user: { role: "developer" } }

const namespaces: NamespaceInfo[] = [
  { name: "platform-system", status: "Active", labels: {}, createdAt: "2026-01-01T00:00:00Z" },
  { name: "frontend-app", status: "Active", labels: {}, createdAt: "2026-01-01T00:00:00Z" },
]

function fakeApp(name: string, project: string, namespace: string): ArgoApp {
  return {
    metadata: { name },
    spec: { project, destination: { namespace } },
    status: { sync: { status: "Synced" }, health: { status: "Healthy" } },
  }
}

const platformApp = fakeApp("platform-app", "platform", "platform-system")
const frontendApp = fakeApp("frontend-app", "apps", "frontend-app")

beforeEach(() => {
  vi.mocked(getNamespaces).mockResolvedValue(namespaces)
  vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [platformApp, frontendApp], state: "ok" })
})

describe("GET /api/argocd — scope enforcement", () => {
  it("returns only frontend apps and summary counts to the frontend team", async () => {
    vi.mocked(auth).mockResolvedValue(frontendTeamSession as never)

    const res = await GET()

    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.apps.map((app: { name: string }) => app.name)).toEqual(["frontend-app"])
    expect(body.summary).toMatchObject({ total: 1, synced: 1, outOfSync: 0, degraded: 0 })
  })

  it("returns the platform team's visible app", async () => {
    vi.mocked(auth).mockResolvedValue(platformTeamSession as never)

    const res = await GET()

    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.apps.map((app: { name: string }) => app.name)).toEqual(["platform-app"])
  })

  it("reports ok dependency with real counts when ArgoCD is readable", async () => {
    vi.mocked(auth).mockResolvedValue(frontendTeamSession as never)

    const body = await (await GET()).json()

    expect(body.dependency).toEqual({ state: "ok" })
  })

  it("does not read as a healthy zero-app summary when ArgoCD is unavailable (#377)", async () => {
    vi.mocked(auth).mockResolvedValue(platformTeamSession as never)
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "unavailable", reason: "rejected" })

    const res = await GET()
    const body = await res.json()

    expect(res.status).toBe(200)
    expect(body.dependency).toEqual({ state: "unavailable", reason: "rejected" })
    expect(body.summary).toEqual({ total: null, synced: null, outOfSync: null, degraded: null })
    expect(body.apps).toEqual([])
    expect(JSON.stringify(body)).not.toMatch(/token|bearer|secret/i)
  })

  it("401s an unauthenticated caller", async () => {
    vi.mocked(auth).mockResolvedValue(null as never)

    const res = await GET()

    expect(res.status).toBe(401)
  })
})

describe("GET /api/argocd — multi-source applications (#1118)", () => {
  it("reports the sync revisions of a multi-source app", async () => {
    vi.mocked(auth).mockResolvedValue(platformTeamSession as never)
    const app = fakeApp("platform-app", "platform", "platform-system")
    app.status.sync.revisions = ["1234567890123456789012345678901234567890", "v1.20.20"]
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [app], state: "ok" })

    const body = await (await GET()).json()

    expect(body.apps[0].revision).toBe("1234567, v1.20.20")
  })
})
