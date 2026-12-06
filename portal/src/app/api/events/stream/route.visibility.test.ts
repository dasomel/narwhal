import { beforeEach, describe, expect, it, vi } from "vitest"

import { DEFAULT_CLUSTER_ID } from "@/types/cluster"
import type { EffectiveScope } from "@/lib/scope"

// D-379-UNFILTERED-PRIMARY-ONLY: unlike route.test.ts this file keeps the REAL isEventFiltered,
// so the cluster rule and the namespace/visibility rule are exercised together.
const state = { role: "developer", scope: {} as EffectiveScope, events: [] as unknown[] }

vi.mock("@/lib/auth", () => ({ auth: vi.fn(async () => ({ user: { role: state.role }, groups: [], teams: [] })) }))
vi.mock("@/lib/scope", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/scope")>()
  return { ...actual, requireEffectiveScope: vi.fn(async () => ({ scope: state.scope })) }
})
vi.mock("@/lib/live-stream", () => ({
  compareLiveEventIds: vi.fn(() => 1),
  connectLiveClient: vi.fn(),
  disconnectLiveClient: vi.fn(),
  subscribeLiveWithReplay: vi.fn(async () => ({
    replay: { events: state.events, gap: false, unknown: false },
    live: { async *[Symbol.asyncIterator]() { /* none */ } },
    status: { dependency: "valkey", state: "ok", observedAt: new Date().toISOString() },
  })),
}))

const { GET } = await import("./route")

function teamAScope(): EffectiveScope {
  return {
    all: false,
    namespaces: new Set(["team-a"]),
    argocdProjects: [],
    hasMapping: true,
    fingerprint: "team-a",
    resolved: { all: false, names: new Set(["team-a"]), byLabel: new Set(), byPattern: new Set() },
    clusterId: DEFAULT_CLUSTER_ID,
  }
}

const ev = (id: string, cluster_id: string | null, extra: Record<string, unknown> = {}) =>
  ({ id, cluster_id, type: "alert", severity: "warning", source: "kubernetes", title: id, description: "", ...extra })

async function ids(url: string): Promise<string> {
  const abort = new AbortController()
  const response = await GET(new Request(url, { signal: abort.signal }))
  const reader = response.body!.getReader()
  const decoder = new TextDecoder()
  let text = ""
  // Replay is enqueued before the heartbeat; read until the status control event has passed plus one tick.
  for (let i = 0; i < 6; i++) {
    const { value, done } = await reader.read()
    if (done) break
    text += decoder.decode(value)
    if (text.includes("event: status") && text.includes("id: sentinel")) break
  }
  abort.abort()
  return text
}

describe("/api/events/stream unfiltered visibility with the real isEventFiltered", () => {
  beforeEach(() => {
    state.role = "developer"
    state.scope = teamAScope()
  })

  it("hides a non-primary cluster's team-a event from a team-a user on an unfiltered stream", async () => {
    state.events = [
      ev("b-team-a", "cluster-b", { resource: { namespace: "team-a" }, visibility: "namespace" }),
      ev("p-team-a", DEFAULT_CLUSTER_ID, { resource: { namespace: "team-a" }, visibility: "namespace" }),
      ev("sentinel", DEFAULT_CLUSTER_ID, { resource: { namespace: "team-a" }, visibility: "namespace" }),
    ]
    const text = await ids("http://localhost/api/events/stream")
    expect(text).toContain("id: p-team-a")
    expect(text).not.toContain("id: b-team-a")
  })

  it("shows that same event once the caller asks for cluster-b explicitly", async () => {
    state.events = [
      ev("b-team-a", "cluster-b", { resource: { namespace: "team-a" }, visibility: "namespace" }),
      ev("sentinel", "cluster-b", { resource: { namespace: "team-a" }, visibility: "namespace" }),
    ]
    const text = await ids("http://localhost/api/events/stream?cluster_id=cluster-b")
    expect(text).toContain("id: b-team-a")
  })

  it("hides a non-primary visibility=cluster event from a viewer on an unfiltered stream", async () => {
    state.role = "viewer"
    state.events = [
      ev("b-cluster", "cluster-b", { visibility: "cluster" }),
      ev("p-cluster", DEFAULT_CLUSTER_ID, { visibility: "cluster" }),
      ev("sentinel", DEFAULT_CLUSTER_ID, { visibility: "cluster" }),
    ]
    const text = await ids("http://localhost/api/events/stream")
    expect(text).toContain("id: p-cluster")
    expect(text).not.toContain("id: b-cluster")
  })
})
