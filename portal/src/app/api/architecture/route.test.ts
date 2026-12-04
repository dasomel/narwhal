import { beforeEach, expect, it, vi } from "vitest"
vi.mock("@/lib/auth", () => ({
  auth: vi.fn(async () => ({ groups: ["developer"], teams: ["platform-team"], user: { role: "developer" } })),
}))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn(), cacheSet: vi.fn() }))
vi.mock("@/lib/argocd", () => ({ getArgoAppsResult: vi.fn() }))
vi.mock("@/lib/workload-health", async (original) => ({ ...await original<typeof import("@/lib/workload-health")>(), getWorkloadSnapshot: vi.fn() }))
const { auth } = await import("@/lib/auth")
const { getArgoAppsResult } = await import("@/lib/argocd")
const { cacheGet, cacheSet } = await import("@/lib/valkey")
const { getWorkloadSnapshot } = await import("@/lib/workload-health")
const { GET } = await import("./route")

beforeEach(() => {
  vi.resetAllMocks()
  vi.mocked(auth).mockResolvedValue({ groups: ["developer"], teams: ["platform-team"], user: { role: "developer" } } as never)
  vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "ok" })
  vi.mocked(getWorkloadSnapshot).mockResolvedValue({ complete: false, workloads: [], hidden: [] })
})
it("resolves actual workload identities, including nodes without Argo applications", async () => {
  vi.mocked(getWorkloadSnapshot).mockResolvedValue({ complete: false, hidden: [], workloads: [
    { namespace: "devtools", kind: "Deployment", name: "narwhal-portal", status: "healthy" },
    { namespace: "iam", kind: "StatefulSet", name: "keycloak", status: "degraded" },
    { namespace: "devtools", kind: "Deployment", name: "argocd-server", status: "down" },
    { namespace: "platform-system", kind: "Deployment", name: "cnpg-cloudnative-pg", status: "healthy" },
    { namespace: "other", kind: "Deployment", name: "gitea", status: "healthy" },
  ] })
  const data = await (await GET()).json()
  const status = (id: string) => data.nodes.find((n: { id: string }) => n.id === id).status
  expect(status("portal")).toBe("healthy")
  expect(status("keycloak")).toBe("degraded")
  expect(status("argocd")).toBe("offline")
  expect(status("cnpg")).toBe("healthy")
  expect(status("gitea")).toBe("unknown")
})
it("falls back to existing Argo apps, leaving absent evidence unknown", async () => {
  vi.mocked(getWorkloadSnapshot).mockRejectedValue(new Error("403"))
  vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [{ metadata: { name: "prometheus-stack" }, status: { health: { status: "Healthy" } } }] as never, state: "ok" })
  const data = await (await GET()).json()
  expect(data.nodes.find((n: { id: string }) => n.id === "grafana").status).toBe("healthy")
  expect(data.nodes.find((n: { id: string }) => n.id === "gitea").status).toBe("unknown")
})
it("does not list workloads on a topology cache hit", async () => {
  vi.mocked(cacheGet).mockResolvedValue({ nodes: [], edges: [] })
  expect(await (await GET()).json()).toEqual({ nodes: [], edges: [] })
  expect(getWorkloadSnapshot).not.toHaveBeenCalled()
})
it("returns 403 ACCESS_NOT_GRANTED for an unmapped user", async () => {
  vi.mocked(auth).mockResolvedValue({ groups: ["developer"], teams: [], user: { role: "developer" } } as never)
  const res = await GET()
  expect(res.status).toBe(403)
  expect(await res.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })
})

// #377 (D-377-NOCACHE): an unreadable ArgoCD is flagged and not cached; an ok empty read is unchanged.
it("flags an unavailable ArgoCD with its typed reason and does not cache the topology", async () => {
  vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "unavailable", reason: "timeout" })
  const data = await (await GET()).json()
  expect(data.dependency).toEqual({ state: "unavailable", reason: "timeout" })
  expect(data.nodes.find((n: { id: string }) => n.id === "k8s").status).toBe("unknown")
  expect(cacheSet).not.toHaveBeenCalled()
})
it("reports dependency ok and caches the topology when ArgoCD answered with no applications", async () => {
  const data = await (await GET()).json()
  expect(data.dependency).toEqual({ state: "ok" })
  expect(cacheSet).toHaveBeenCalledTimes(1)
})
