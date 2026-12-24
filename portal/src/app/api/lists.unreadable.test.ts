import { describe, expect, it, vi, beforeEach } from "vitest"

vi.mock("server-only", () => ({}))
const session = { groups: ["cluster-admin"], teams: [], user: { role: "cluster-admin" } }
vi.mock("@/lib/auth", () => ({ auth: vi.fn(async () => session), requireRole: vi.fn(async () => ({ session })), requireAdmin: vi.fn(async () => ({ session })), getActorId: () => "a" }))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheGetWithMeta: vi.fn().mockResolvedValue(null), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("@/lib/alertmanager", () => ({ getAlerts: vi.fn(async () => []), getAlertsOrThrow: vi.fn() }))
vi.mock("@/lib/argocd", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  getArgoAppsOrThrow: vi.fn(async () => []),
  getArgoAppsResult: vi.fn(),
  getArgoAppResult: vi.fn(),
}))

import { getAlertsOrThrow } from "@/lib/alertmanager"
import { getArgoAppResult, getArgoAppsResult } from "@/lib/argocd"
import { cacheSet } from "@/lib/valkey"

const app = { metadata: { name: "web" }, spec: { project: "default", destination: { namespace: "apps" } }, status: { sync: { status: "Synced" }, health: { status: "Healthy" } } }

beforeEach(() => {
  vi.mocked(cacheSet).mockClear()
  vi.mocked(getAlertsOrThrow).mockRejectedValue(new Error("connect ECONNREFUSED http://alertmanager.internal"))
  vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "ok" })
  vi.mocked(getArgoAppResult).mockResolvedValue({ app: app as never, state: "ok" })
  vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("connect ECONNREFUSED http://10.0.0.1")))
})

async function expect503(res: Response) {
  expect(res.status).toBe(503)
  const body = await res.json()
  expect(body.error).toMatch(/could not be read/)
  expect(JSON.stringify(body)).not.toMatch(/10\.0\.0\.1|internal/)
  expect(cacheSet).not.toHaveBeenCalled()
}

describe("list APIs when the source cannot be read (#1180)", () => {
  it.each([
    ["routes", async () => (await import("./settings/routes/route")).GET()],
    ["namespaces", async () => (await import("./namespaces/route")).GET()],
    ["effective permissions", async () => (await import("./settings/effective-permissions/route")).GET()],
    ["scorecard", async () => (await import("./governance/scorecard/route")).GET()],
    ["distribution", async () => (await import("./governance/distribution/route")).GET()],
    ["resources", async () => (await import("./governance/resources/route")).GET()],
    ["cluster events", async () => (await import("./governance/events/route")).GET()],
  ])("%s answers 503", async (_label, call) => {
    await expect503(await (call as () => Promise<Response>)())
  })

  it("events mark unread alerts and do not cache", async () => {
    const res = await (await import("./events/route")).GET(new Request("http://x/api/events"))
    expect(res.status).toBe(200)
    expect(res.headers.get("X-Alertmanager-State")).toBe("unavailable")
    expect(cacheSet).not.toHaveBeenCalled()
  })

  it("events answer 503 when neither source can be read", async () => {
    vi.mocked(getArgoAppsResult).mockResolvedValue({ apps: [], state: "unavailable", reason: "network" })
    await expect503(await (await import("./events/route")).GET(new Request("http://x/api/events")))
  })

  it("catalog detail says the alerts were not read", async () => {
    const res = await (await import("./catalog/[name]/route")).GET(new Request("http://x"), { params: Promise.resolve({ name: "web" }) })
    expect(await res.json()).toMatchObject({ alerts: [], alertsState: "unavailable" })
  })
})
