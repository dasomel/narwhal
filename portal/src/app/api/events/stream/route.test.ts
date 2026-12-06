import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { SCOPE_FINGERPRINT_HEADER } from "@/lib/scope-constants"

const metrics = { connectedClients: 0, disconnectCleanups: 0 }
const streamState = { failSetup: false, fingerprint: "", replayEvents: [] as unknown[], liveEvents: [] as unknown[] }

vi.mock("@/lib/auth", () => ({ auth: vi.fn(async () => ({ user: { role: "admin" }, groups: [], teams: [] })) }))
vi.mock("@/lib/scope", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/scope")>()
  return {
    ...actual,
    requireEffectiveScope: vi.fn(async (session, clusterId?: string) => {
      if (session?.error) return actual.requireEffectiveScope(session)
      if (clusterId === "unknown-cluster") throw new K8sClusterContextError("unknown", clusterId, "not registered")
      return {
        scope: streamState.fingerprint ? { fingerprint: streamState.fingerprint } : {},
      }
    }),
  }
})
const { K8sClusterContextError } = await import("@/lib/k8s-client")
vi.mock("@/lib/event-visibility", () => ({ isEventFiltered: vi.fn(() => false) }))
vi.mock("@/lib/live-stream", () => ({
  compareLiveEventIds: vi.fn(() => 1),
  connectLiveClient: vi.fn(() => { metrics.connectedClients++ }),
  disconnectLiveClient: vi.fn(() => { metrics.connectedClients = Math.max(0, metrics.connectedClients - 1); metrics.disconnectCleanups++ }),
  getLiveStreamMetrics: vi.fn(() => ({ ...metrics })),
  subscribeLiveWithReplay: vi.fn(async () => {
    if (streamState.failSetup) throw new Error("replay unavailable")
    return { replay: { events: streamState.replayEvents, gap: false, unknown: false }, live: { async *[Symbol.asyncIterator]() { for (const e of streamState.liveEvents) yield e } }, status: { dependency: "valkey", state: "ok", observedAt: new Date().toISOString() } }
  }),
}))

const { GET } = await import("./route")
const { auth } = await import("@/lib/auth")
const { getLiveStreamMetrics, subscribeLiveWithReplay } = await import("@/lib/live-stream")
const { signScopeFingerprint, requireEffectiveScope } = await import("@/lib/scope")

describe("/api/events/stream client metrics", () => {
  beforeEach(() => {
    metrics.connectedClients = 0
    metrics.disconnectCleanups = 0
    streamState.failSetup = false
    streamState.fingerprint = ""
    vi.mocked(getLiveStreamMetrics).mockClear()
  })

  it("returns connected clients to zero when the request aborts", async () => {
    const abort = new AbortController()
    const response = await GET(new Request("http://localhost/api/events/stream", { signal: abort.signal }))
    const reader = response.body!.getReader()
    await reader.read()
    expect(metrics.connectedClients).toBe(1)

    abort.abort()
    await reader.read()

    expect(getLiveStreamMetrics().connectedClients).toBe(0)
  })

  it("returns connected clients to zero when replay setup throws", async () => {
    streamState.failSetup = true
    const response = await GET(new Request("http://localhost/api/events/stream"))
    const reader = response.body!.getReader()
    await reader.read()
    await reader.read()
    await expect(reader.read()).resolves.toMatchObject({ done: true })

    expect(getLiveStreamMetrics().connectedClients).toBe(0)
  })

  it("signs X-Narwhal-Scope with HMAC instead of exposing raw scope fingerprint", async () => {
    const rawFingerprint = "developer:team-a:platform-system"
    streamState.fingerprint = rawFingerprint
    const abort = new AbortController()
    const response = await GET(new Request("http://localhost/api/events/stream", { signal: abort.signal }))
    const header = response.headers.get(SCOPE_FINGERPRINT_HEADER)
    expect(header).toMatch(/^[0-9a-f]{32}$/)
    expect(header).toBe(signScopeFingerprint(rawFingerprint))
    expect(header).not.toContain("team-a")
    expect(header).not.toContain("platform-system")
    abort.abort()
    await response.body!.cancel()
  })

  it("denies a session carrying RefreshTokenError via requireEffectiveScope", async () => {
    vi.mocked(auth).mockResolvedValueOnce({
      user: { role: "cluster-admin" },
      groups: ["cluster-admin"],
      teams: [],
      error: "RefreshTokenError",
    } as never)

    const response = await GET(new Request("http://localhost/api/events/stream"))
    expect(response.status).toBe(403)
    expect(await response.json()).toEqual({ error: "Forbidden", code: "ACCESS_NOT_GRANTED" })
    expect(getLiveStreamMetrics().connectedClients).toBe(0)
  })
})

async function drainUntilDone(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<boolean> {
  for (let i = 0; i < 20; i++) {
    const { done } = await reader.read()
    if (done) return true
  }
  return false
}

describe("/api/events/stream access-token lifetime bounding (narwhal#734)", () => {
  const FIXED_NOW_MS = Date.UTC(2026, 10, 19, 1, 0, 0)
  const FIXED_NOW_SEC = Math.floor(FIXED_NOW_MS / 1000)

  beforeEach(() => {
    metrics.connectedClients = 0
    metrics.disconnectCleanups = 0
    streamState.failSetup = false
    streamState.fingerprint = ""
    vi.useFakeTimers()
    vi.setSystemTime(FIXED_NOW_MS)
    vi.mocked(subscribeLiveWithReplay).mockClear()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it("closes the SSE stream and aborts its live subscription when session.expiresAt is reached", async () => {
    vi.mocked(auth).mockResolvedValueOnce({
      user: { role: "developer" },
      groups: ["developer"],
      teams: ["platform-team"],
      expiresAt: FIXED_NOW_SEC + 120,
    } as never)

    const response = await GET(new Request("http://localhost/api/events/stream"))
    const reader = response.body!.getReader()
    await reader.read()

    expect(metrics.connectedClients).toBe(1)
    const subSignal = vi.mocked(subscribeLiveWithReplay).mock.calls[0]?.[1]
    expect(subSignal?.aborted).toBe(false)

    await vi.advanceTimersByTimeAsync(119_000)
    expect(metrics.connectedClients).toBe(1)
    expect(subSignal?.aborted).toBe(false)

    await vi.advanceTimersByTimeAsync(1_000)
    expect(subSignal?.aborted).toBe(true)
    expect(getLiveStreamMetrics().connectedClients).toBe(0)
    await expect(drainUntilDone(reader)).resolves.toBe(true)
  })

  it("closes the SSE stream after the 5-minute default lifetime when session.expiresAt is unknown", async () => {
    vi.mocked(auth).mockResolvedValueOnce({
      user: { role: "developer" },
      groups: ["developer"],
      teams: ["platform-team"],
    } as never)

    const response = await GET(new Request("http://localhost/api/events/stream"))
    const reader = response.body!.getReader()
    await reader.read()

    expect(metrics.connectedClients).toBe(1)

    await vi.advanceTimersByTimeAsync(5 * 60_000 - 1_000)
    expect(metrics.connectedClients).toBe(1)

    await vi.advanceTimersByTimeAsync(1_000)
    expect(getLiveStreamMetrics().connectedClients).toBe(0)
    await expect(drainUntilDone(reader)).resolves.toBe(true)
  })
})

describe("/api/events/stream cluster_id filter (D-379-SSE-FILTER)", () => {
  const ev = (id: string, cluster_id: string | null | undefined, resourceCluster = "primary") =>
    ({ id, cluster_id, type: "alert", severity: "warning", source: "kubernetes", title: id, resource: { cluster: resourceCluster } })

  async function collect(url: string): Promise<string> {
    const abort = new AbortController()
    const response = await GET(new Request(url, { signal: abort.signal }))
    const reader = response.body!.getReader()
    let text = ""
    const decoder = new TextDecoder()
    // A trailing `end` event (matching every filter used here) marks the end; the stream itself stays open.
    for (let i = 0; i < 20; i++) {
      const { value, done } = await reader.read()
      if (done) break
      text += decoder.decode(value)
      if (text.includes("id: end")) break
    }
    abort.abort()
    return text
  }

  beforeEach(() => {
    metrics.connectedClients = 0
    streamState.failSetup = false
    streamState.fingerprint = ""
    streamState.replayEvents = [ev("replay-1", "cluster-b"), ev("replay-2", "primary")]
    streamState.liveEvents = [ev("live-1", "cluster-b", "primary"), ev("live-2", "primary", "cluster-b"), ev("end", "cluster-b")]
    vi.mocked(requireEffectiveScope).mockClear()
    vi.mocked(subscribeLiveWithReplay).mockClear()
  })

  afterEach(() => {
    streamState.replayEvents = []
    streamState.liveEvents = []
  })

  it("delivers only primary or unstamped events when cluster_id is absent (D-379-UNFILTERED-PRIMARY-ONLY)", async () => {
    streamState.replayEvents = [ev("replay-1", "cluster-b"), ev("replay-2", "primary"), ev("replay-3", undefined)]
    streamState.liveEvents = [ev("live-1", "cluster-b", "primary"), ev("live-2", "primary", "cluster-b"), ev("end", "primary")]
    const text = await collect("http://localhost/api/events/stream")
    for (const id of ["replay-2", "replay-3", "live-2"]) expect(text).toContain(`id: ${id}`)
    for (const id of ["replay-1", "live-1"]) expect(text).not.toContain(`id: ${id}`)
    expect(vi.mocked(requireEffectiveScope).mock.calls[0]?.[1]).toBeUndefined()
  })

  it("delivers only events whose cluster_id matches, keyed on cluster_id and never resource.cluster", async () => {
    const text = await collect("http://localhost/api/events/stream?cluster_id=cluster-b")
    expect(text).toContain("id: replay-1")
    expect(text).toContain("id: live-1") // cluster_id=cluster-b although resource.cluster says primary
    expect(text).not.toContain("id: replay-2")
    expect(text).not.toContain("id: live-2") // resource.cluster=cluster-b but cluster_id=primary
    expect(vi.mocked(requireEffectiveScope).mock.calls[0]?.[1]).toBe("cluster-b")
  })

  it("never matches an event with no cluster_id on a filtered stream", async () => {
    streamState.replayEvents = [ev("replay-1", undefined), ev("replay-2", null)]
    streamState.liveEvents = [ev("live-1", undefined), ev("live-2", "cluster-b"), ev("end", "cluster-b")]
    const text = await collect("http://localhost/api/events/stream?cluster_id=cluster-b")
    expect(text).not.toContain("id: replay-1")
    expect(text).not.toContain("id: replay-2")
    expect(text).not.toContain("id: live-1")
    expect(text).toContain("id: live-2")
  })

  it.each(["Bad_ID", "a:b", "", "-x"])("rejects an invalid cluster_id %j with 400 before subscribing", async (bad) => {
    const response = await GET(new Request(`http://localhost/api/events/stream?cluster_id=${encodeURIComponent(bad)}`))
    expect(response.status).toBe(400)
    expect(await response.json()).toMatchObject({ field: "cluster_id" })
    expect(vi.mocked(subscribeLiveWithReplay)).not.toHaveBeenCalled()
  })

  it("maps an unregistered cluster to 400 through the same scope authorization as the neighbouring routes", async () => {
    vi.mocked(subscribeLiveWithReplay).mockClear()
    const response = await GET(new Request("http://localhost/api/events/stream?cluster_id=unknown-cluster"))
    expect(response.status).toBe(400)
    expect(vi.mocked(subscribeLiveWithReplay)).not.toHaveBeenCalled()
  })
})
