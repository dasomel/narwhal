import { describe, it, expect, beforeEach, afterEach, vi } from "vitest"
import { setIdempotencyStoreForTesting, InMemoryIdempotencyStore, idempotencyStoreKey } from "./idempotency"
import type { IdempotencyStore } from "./idempotency"

import type { LiveEventIngest } from "@/types/live"

/** Wraps InMemoryIdempotencyStore to record every raw key passed to claim() — used
 * to assert the informer builds the same `source-event:<source>:<id>` shape
 * /api/events/ingest dedups on (portal#18-64), not just that dedup happens at all. */
class SpyIdempotencyStore implements IdempotencyStore {
  claimedKeys: string[] = []
  private inner = new InMemoryIdempotencyStore()

  async claim(key: string, value: string, ttlSeconds: number): Promise<string | null> {
    this.claimedKeys.push(key)
    return this.inner.claim(key, value, ttlSeconds)
  }

  async fulfill(key: string, value: string, ttlSeconds: number): Promise<void> {
    return this.inner.fulfill(key, value, ttlSeconds)
  }
}

const mockGetK8sApiServer = vi.fn(() => "https://kubernetes.default.svc")
const mockGetK8sBearerToken = vi.fn(() => "initial-token")
const mockInvalidateK8sBearerToken = vi.fn()
const mockPushEvent = vi.fn(async (ingest: LiveEventIngest): Promise<void> => { void ingest })
const valkeyState = vi.hoisted(() => ({ value: null as string | null, expiresAt: 0, down: false, rejectRelease: false }))
const LEGACY_LEASE_KEY = "live:k8s-informer:lease"
const heldNonPrimary = new Set<string>()
const mockLeaseValkey = {
  set: vi.fn(async (key: string, value: string, ...options: unknown[]) => {
    if (valkeyState.down) throw new Error("Valkey down")
    // Each non-primary cluster has its own lease, so it is free here unless a test pre-holds it; the legacy key keeps the shared single-holder state.
    if (key !== LEGACY_LEASE_KEY) return heldNonPrimary.has(key) ? null : "OK"
    if (valkeyState.value && valkeyState.expiresAt <= Date.now()) valkeyState.value = null
    if (valkeyState.value) return null
    valkeyState.value = value
    valkeyState.expiresAt = Date.now() + Number(options[1] ?? 15000)
    return "OK"
  }),
  eval: vi.fn(async (script: string, _keys: number, key: string, ...args: unknown[]) => {
    if (valkeyState.down) throw new Error("Valkey down")
    if (key !== LEGACY_LEASE_KEY) return 1
    const token = String(args[0])
    if (valkeyState.expiresAt <= Date.now()) return 0
    if (valkeyState.value !== token) return 0
    if (script.includes("pexpire")) {
      valkeyState.expiresAt = Date.now() + Number(args[1])
      return 1
    }
    if (valkeyState.rejectRelease) return 0
    valkeyState.value = null
    return 1
  }),
}

vi.mock("./config", () => ({
  getK8sApiServer: () => mockGetK8sApiServer(),
}))

vi.mock("./k8s-token", () => ({
  getK8sBearerToken: () => mockGetK8sBearerToken(),
  invalidateK8sBearerToken: () => mockInvalidateK8sBearerToken(),
}))

vi.mock("./live-stream", () => ({
  pushEvent: (ingest: LiveEventIngest) => mockPushEvent(ingest),
}))

vi.mock("./valkey", () => ({ getValkey: () => mockLeaseValkey }))

const mockGetCluster = vi.fn<(id: string) => Promise<unknown>>()
const mockResolveCredentials = vi.fn<(cluster: unknown) => { apiServer: string; token: string; ca?: string } | null>()
vi.mock("./cluster-registry", () => ({
  getCluster: (id: string) => mockGetCluster(id),
  resolveClusterCredentials: (cluster: unknown) => mockResolveCredentials(cluster),
}))
const mockClusterFetch = vi.fn()
vi.mock("./cluster-transport", () => ({ clusterFetch: (...args: unknown[]) => mockClusterFetch(...args) }))

function makeStream(lines: string[]) {
  const encoder = new TextEncoder()
  return new ReadableStream({
    start(controller) {
      for (const line of lines) {
        controller.enqueue(encoder.encode(line + "\n"))
      }
      controller.close()
    },
  })
}

function makePendingStream() {
  return new ReadableStream({
    start() {},
  })
}

describe("live-k8s-informer", () => {
  const originalEnv = { ...process.env }
  let stopInformer: (() => void) | null = null

  beforeEach(() => {
    process.env = { ...originalEnv }
    delete process.env.NEXT_RUNTIME // ensure nodejs runtime check passes
    vi.clearAllMocks()
    mockGetCluster.mockReset()
    mockResolveCredentials.mockReset()
    mockClusterFetch.mockReset()
    valkeyState.value = null
    valkeyState.expiresAt = 0
    valkeyState.down = false
    valkeyState.rejectRelease = false
    heldNonPrimary.clear()
    setIdempotencyStoreForTesting(new InMemoryIdempotencyStore())
    mockGetK8sApiServer.mockReturnValue("https://kubernetes.default.svc")
    mockGetK8sBearerToken.mockReturnValue("valid-bearer-token")
  })

  afterEach(async () => {
    if (stopInformer) {
      stopInformer()
      stopInformer = null
    }
    setIdempotencyStoreForTesting(null)
    process.env = originalEnv
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it("filters events by reason: allowlisted Normal and all Warning events ingested, unallowlisted Normal dropped", async () => {
    const events = [
      // 1. Allowlisted Normal event -> should ingest
      {
        type: "ADDED",
        object: {
          metadata: { uid: "uid-norm-allowed", resourceVersion: "101" },
          reason: "Scheduled",
          type: "Normal",
          message: "Successfully assigned default/pod-1 to node-1",
          involvedObject: { kind: "Pod", name: "pod-1", namespace: "default" },
        },
      },
      // 2. Unallowlisted Normal event -> should be dropped
      {
        type: "ADDED",
        object: {
          metadata: { uid: "uid-norm-dropped", resourceVersion: "102" },
          reason: "SandboxChanged",
          type: "Normal",
          message: "Pod sandbox changed",
          involvedObject: { kind: "Pod", name: "pod-2", namespace: "default" },
        },
      },
      // 3. Warning event (any reason) -> should ingest
      {
        type: "ADDED",
        object: {
          metadata: { uid: "uid-warn", resourceVersion: "103" },
          reason: "FailedMount",
          type: "Warning",
          message: "MountVolume.SetUp failed for volume",
          involvedObject: { kind: "Pod", name: "pod-3", namespace: "default" },
        },
      },
      // 4. Cluster-scoped allowlisted Normal event (Node) -> should ingest with cluster visibility
      {
        type: "ADDED",
        object: {
          metadata: { uid: "uid-node-ready", resourceVersion: "104" },
          reason: "NodeReady",
          type: "Normal",
          message: "Node is ready",
          involvedObject: { kind: "Node", name: "node-1" },
        },
      },
    ]

    let watchCalls = 0
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.includes("/api/v1/events?limit=1")) {
        return new Response(JSON.stringify({ metadata: { resourceVersion: "100" } }))
      }
      if (url.includes("watch=1")) {
        watchCalls++
        if (watchCalls === 1) {
          return {
            ok: true,
            status: 200,
            body: makeStream(events.map((e) => JSON.stringify(e))),
          } as unknown as Response
        }
        return {
          ok: true,
          status: 200,
          body: makePendingStream(),
        } as unknown as Response
      }
      return { ok: false, status: 404 } as Response
    }))

    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting

    startLiveK8sInformer()

    await vi.waitFor(() => {
      expect(mockPushEvent).toHaveBeenCalledTimes(3)
    })

    const pushedTitles = mockPushEvent.mock.calls.map(([call]) => call.title)
    expect(pushedTitles).toContain("Pod pod-1 — Scheduled")
    expect(pushedTitles).not.toContain("Pod pod-2 — SandboxChanged")
    expect(pushedTitles).toContain("Pod pod-3 — FailedMount")
    expect(pushedTitles).toContain("Node node-1 — NodeReady")

    // Check visibility and types
    const pod1Call = mockPushEvent.mock.calls.find(([c]) => c.title.includes("pod-1"))?.[0]
    expect(pod1Call).toMatchObject({
      type: "deploy",
      severity: "info",
      visibility: "namespace",
      cluster_id: "primary", // D-379-CLUSTER-STAMP
      resource: { kind: "Pod", name: "pod-1", namespace: "default" },
    })

    const pod3Call = mockPushEvent.mock.calls.find(([c]) => c.title.includes("pod-3"))?.[0]
    expect(pod3Call).toMatchObject({
      type: "alert",
      severity: "warning",
      visibility: "namespace",
    })

    const nodeCall = mockPushEvent.mock.calls.find(([c]) => c.title.includes("node-1"))?.[0]
    expect(nodeCall).toMatchObject({
      type: "node",
      severity: "info",
      visibility: "cluster",
      cluster_id: "primary",
    })
    // every ingested event carries the stamp, resync and watch alike
    expect(mockPushEvent.mock.calls.every(([c]) => c.cluster_id === "primary")).toBe(true)
    // both cluster fields agree (D-379-CLUSTER-STAMP)
    expect(mockPushEvent.mock.calls.every(([c]) => c.resource?.cluster === c.cluster_id)).toBe(true)
  })

  it("deduplicates duplicate delivery: same uid/resourceVersion delivered twice results in at most one ingested event", async () => {
    const spyStore = new SpyIdempotencyStore()
    setIdempotencyStoreForTesting(spyStore)

    const duplicateEvent = {
      type: "ADDED",
      object: {
        metadata: { uid: "uid-dup-1", resourceVersion: "500" },
        reason: "Started",
        type: "Normal",
        message: "Started container",
        involvedObject: { kind: "Pod", name: "app-1", namespace: "prod" },
      },
    }

    const uniqueEvent = {
      type: "ADDED",
      object: {
        metadata: { uid: "uid-unique-2", resourceVersion: "501" },
        reason: "Started",
        type: "Normal",
        message: "Started container 2",
        involvedObject: { kind: "Pod", name: "app-2", namespace: "prod" },
      },
    }

    let watchCalls = 0
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.includes("/api/v1/events?limit=1")) {
        return new Response(JSON.stringify({ metadata: { resourceVersion: "499" } }))
      }
      if (url.includes("watch=1")) {
        watchCalls++
        if (watchCalls === 1) {
          // Stream receives duplicateEvent twice and uniqueEvent once
          return {
            ok: true,
            status: 200,
            body: makeStream([
              JSON.stringify(duplicateEvent),
              JSON.stringify(duplicateEvent), // Duplicate in same stream
              JSON.stringify(uniqueEvent),
            ]),
          } as unknown as Response
        }
        if (watchCalls === 2) {
          // Reconnect/replay receives duplicateEvent again
          return {
            ok: true,
            status: 200,
            body: makeStream([JSON.stringify(duplicateEvent)]),
          } as unknown as Response
        }
        return {
          ok: true,
          status: 200,
          body: makePendingStream(),
        } as unknown as Response
      }
      return { ok: false, status: 404 } as Response
    }))

    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting

    startLiveK8sInformer()

    // Wait until the replay stream (call 2) has been fully consumed and the loop
    // has moved on to call 3 — otherwise the count below could be read before the
    // replayed duplicate arrives and the assertion would prove nothing.
    await vi.waitFor(() => {
      expect(watchCalls).toBeGreaterThanOrEqual(3)
    }, { timeout: 5_000 }) // D-379-MIN-CYCLE pads each short cycle to 1s
    expect(mockPushEvent).toHaveBeenCalledTimes(2)

    const app1Calls = mockPushEvent.mock.calls.filter(([c]) => c.title.includes("app-1"))
    const app2Calls = mockPushEvent.mock.calls.filter(([c]) => c.title.includes("app-2"))

    expect(app1Calls.length).toBe(1)
    expect(app2Calls.length).toBe(1)

    // The claimed key must equal the ingest-format key so an event delivered both
    // via this informer and via /api/events/ingest dedups against the other.
    expect(spyStore.claimedKeys).toContain(idempotencyStoreKey("source-event:kubernetes:uid-dup-1:500"))
  })

  it("handles watch 401: invalidates token and retries watch with refreshed token", async () => {
    let watchAttempt = 0
    const capturedAuthHeaders: (string | null)[] = []

    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes("/api/v1/events?limit=1")) {
        return new Response(JSON.stringify({ metadata: { resourceVersion: "300" } }))
      }
      if (url.includes("watch=1")) {
        watchAttempt++
        const headers = init?.headers as Record<string, string> | undefined
        capturedAuthHeaders.push(headers?.Authorization ?? null)

        if (watchAttempt === 1) {
          // Simulate 401 unauthorized on first watch
          return {
            ok: false,
            status: 401,
          } as Response
        }

        if (watchAttempt === 2) {
          // Second watch succeeds
          return {
            ok: true,
            status: 200,
            body: makeStream([
              JSON.stringify({
                type: "ADDED",
                object: {
                  metadata: { uid: "uid-post-401", resourceVersion: "301" },
                  reason: "Scheduled",
                  type: "Normal",
                  involvedObject: { kind: "Pod", name: "recovered-pod", namespace: "default" },
                },
              }),
            ]),
          } as unknown as Response
        }

        return {
          ok: true,
          status: 200,
          body: makePendingStream(),
        } as unknown as Response
      }
      return { ok: false, status: 404 } as Response
    }))

    let currentToken = "stale-expired-token"
    mockGetK8sBearerToken.mockImplementation(() => currentToken)
    mockInvalidateK8sBearerToken.mockImplementation(() => {
      currentToken = "fresh-rotated-token"
    })

    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting

    startLiveK8sInformer()

    await vi.waitFor(() => {
      expect(mockInvalidateK8sBearerToken).toHaveBeenCalledTimes(1)
      expect(mockPushEvent).toHaveBeenCalledWith(
        expect.objectContaining({ title: "Pod recovered-pod — Scheduled" }),
      )
    }, { timeout: 3000 })

    expect(capturedAuthHeaders[0]).toBe("Bearer stale-expired-token")
    expect(capturedAuthHeaders[1]).toBe("Bearer fresh-rotated-token")
  })

  it.each([
    { status: 401, phase: "list" },
    { status: 403, phase: "list" },
    { status: 401, phase: "watch" },
    { status: 403, phase: "watch" },
  ])("reports sanitized $status credential diagnostics from $phase", async ({ status, phase }) => {
    const sentinel = "informer-secret-token-sentinel-54"
    mockGetK8sBearerToken.mockReturnValue(sentinel)
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {})
    const fetchMock = vi.fn(async (url: string) => {
      if (phase === "list" || url.includes("watch=1")) return new Response(null, { status })
      return Response.json({ metadata: { resourceVersion: "1" } })
    })
    vi.stubGlobal("fetch", fetchMock)

    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting
    startLiveK8sInformer()

    await vi.waitFor(() => expect(warn).toHaveBeenCalledWith(
      "[live-k8s-informer] watch error, retrying:",
      expect.stringContaining(`K8s API ${status}`),
    ))
    const logged = JSON.stringify(warn.mock.calls)
    expect(logged).toContain("K8S_SA_TOKEN_FILE")
    expect(logged).not.toContain(sentinel)
    expect(mockInvalidateK8sBearerToken).toHaveBeenCalledTimes(status === 401 ? 1 : 0)
  })

  it("cleanly disables informer when no bearer token is available (no throw, no network call)", async () => {
    mockGetK8sBearerToken.mockReturnValue("") // empty token
    const fetchSpy = vi.fn()
    vi.stubGlobal("fetch", fetchSpy)

    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting

    expect(() => startLiveK8sInformer()).not.toThrow()
    expect(fetchSpy).not.toHaveBeenCalled()
    expect(mockPushEvent).not.toHaveBeenCalled()
  })

  it("cleanly disables informer when getK8sBearerToken throws (e.g. unconfigured)", async () => {
    mockGetK8sBearerToken.mockImplementation(() => {
      throw new Error("Missing required production configuration: K8S_SA_TOKEN_FILE")
    })
    const fetchSpy = vi.fn()
    vi.stubGlobal("fetch", fetchSpy)

    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting

    expect(() => startLiveK8sInformer()).not.toThrow()
    expect(fetchSpy).not.toHaveBeenCalled()
    expect(mockPushEvent).not.toHaveBeenCalled()
  })

  it("falls back to a local watch and reports it when Valkey is down", async () => {
    valkeyState.down = true
    vi.stubGlobal("fetch", vi.fn(async (url: string) => url.includes("limit=1")
      ? new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
      : { ok: true, status: 200, body: makePendingStream() } as unknown as Response))
    const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting
    startLiveK8sInformer()
    await vi.waitFor(() => expect(getLiveK8sInformerStatus().ownerState).toBe("local-fallback"))
    expect(vi.mocked(fetch)).toHaveBeenCalledWith(expect.stringContaining("watch=1"), expect.anything())
  })

  it("allows one of two replicas to watch, then takes over after the owner's lease expires", async () => {
    vi.useFakeTimers()
    let watchCalls = 0
    let listCalls = 0
    const watchVersions: string[] = []
    vi.stubGlobal("fetch", vi.fn(async (url: string) => url.includes("limit=1")
      ? (listCalls++, new Response(JSON.stringify({ metadata: { resourceVersion: String(listCalls) } })))
      : (watchVersions.push(new URL(url).searchParams.get("resourceVersion") ?? ""), watchCalls++, { ok: true, status: 200, body: makePendingStream() } as unknown as Response)))
    const replica1 = await import("./live-k8s-informer")
    replica1.startLiveK8sInformer()
    await vi.waitFor(() => expect(watchCalls).toBe(1))

    vi.resetModules()
    const replica2 = await import("./live-k8s-informer")
    replica2.startLiveK8sInformer()
    await vi.waitFor(() => expect(replica2.getLiveK8sInformerStatus().ownerState).toBe("standby"))
    expect(watchCalls).toBe(1)

    // Model process loss: its watch aborts, but it cannot run the token-checked release.
    valkeyState.rejectRelease = true
    replica1.stopLiveK8sInformerForTesting()
    await vi.advanceTimersByTimeAsync(20_000) // TTL + one 5s standby polling tick
    await vi.waitFor(() => expect(watchCalls).toBe(2))
    expect(replica2.getLiveK8sInformerStatus().leaseAcquisitions).toBe(1)
    expect(listCalls).toBe(2)
    expect(watchVersions).toEqual(["1", "2"])
    replica2.stopLiveK8sInformerForTesting()
    vi.useRealTimers()
    stopInformer = null
  }, 15_000)

  it("rejects lease renew and release attempts with a foreign token", async () => {
    await mockLeaseValkey.set("live:k8s-informer:lease", "owner-token")
    expect(await mockLeaseValkey.eval("pexpire", 1, "live:k8s-informer:lease", "foreign-token", 15000)).toBe(0)
    expect(await mockLeaseValkey.eval("del", 1, "live:k8s-informer:lease", "foreign-token")).toBe(0)
    expect(valkeyState.value).toBe("owner-token")
    expect(await mockLeaseValkey.eval("del", 1, "live:k8s-informer:lease", "owner-token")).toBe(1)
    expect(valkeyState.value).toBeNull()
  })

  it("recovers multiple events after 410 before resuming the watch", async () => {
    let lists = 0
    let watches = 0
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (!url.includes("watch=1")) {
        lists++
        return new Response(JSON.stringify({ metadata: { resourceVersion: String(lists) }, items: lists === 1 ? [] : [
          { type: "Warning", reason: "Failed", metadata: { uid: "gap-a", resourceVersion: "a" } },
          { type: "Warning", reason: "Failed", metadata: { uid: "gap-b", resourceVersion: "b" } },
        ] }))
      }
      watches++
      if (watches === 1) return { ok: false, status: 410 } as Response
      return { ok: true, status: 200, body: makePendingStream() } as unknown as Response
    }))
    const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting
    startLiveK8sInformer()
    await vi.waitFor(() => expect(getLiveK8sInformerStatus().resyncs410).toBe(1))
    await vi.waitFor(() => expect(watches).toBe(2), { timeout: 5_000 }) // D-379-MIN-CYCLE pads the 410 cycle
    expect(lists).toBe(2)
    expect(watches).toBe(2)
    expect(mockPushEvent.mock.calls.map(([ingest]) => ingest.source_event_id)).toEqual(["gap-a:a", "gap-b:b"])
  })

  it("waits for acceptance before submitting the next watch event", async () => {
    let acceptFirst!: () => void
    mockPushEvent.mockImplementationOnce(() => new Promise<void>((resolve) => { acceptFirst = resolve }))
    const event = (uid: string) => JSON.stringify({ type: "ADDED", object: {
      type: "Warning", reason: "Failed", metadata: { uid, resourceVersion: uid },
    } })
    let watches = 0
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (!url.includes("watch=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" }, items: [] }))
      watches++
      return { ok: true, status: 200, body: watches === 1
        ? makeStream([event("first"), event("second")]) : makePendingStream() } as unknown as Response
    }))
    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting
    startLiveK8sInformer()
    await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledTimes(1))
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(mockPushEvent).toHaveBeenCalledTimes(1)
    expect(watches).toBe(1)
    acceptFirst()
    await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledTimes(2))
    expect(mockPushEvent.mock.calls.map(([ingest]) => ingest.source_event_id)).toEqual(["first:first", "second:second"])
  })

  it("keeps resourceVersion across owner reconnects", async () => {
    const watchVersions: string[] = []
    let watches = 0
    let lists = 0
    const event = (rv: string) => JSON.stringify({ type: "ADDED", object: { type: "Warning", reason: "Failed", metadata: { uid: rv, resourceVersion: rv } } })
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.includes("limit=1")) {
        lists++
        return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
      }
      watchVersions.push(new URL(url).searchParams.get("resourceVersion") ?? "")
      watches++
      return { ok: true, status: 200, body: watches < 3 ? makeStream([event(String(watches + 1))]) : makePendingStream() } as unknown as Response
    }))
    const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting
    startLiveK8sInformer()
    await vi.waitFor(() => expect(watches).toBe(3), { timeout: 5_000 }) // D-379-MIN-CYCLE pads each short cycle to 1s
    expect(lists).toBe(1)
    expect(watchVersions).toEqual(["1", "2", "3"])
  })

  it("discards an oversized partial line once and resumes at the next event", async () => {
    const encoder = new TextEncoder()
    const validEvent = JSON.stringify({ type: "ADDED", object: { type: "Warning", reason: "Failed", metadata: { uid: "after-overflow", resourceVersion: "2" }, involvedObject: { kind: "Pod", name: "valid-pod" } } })
    const oversizedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode("{" + "x".repeat(1024 * 1024 + 10)))
        controller.enqueue(encoder.encode("\n" + validEvent + "\n"))
        controller.close()
      },
    })
    let watches = 0
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.includes("limit=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
      watches++
      return { ok: true, status: 200, body: watches === 1 ? oversizedStream : makePendingStream() } as unknown as Response
    }))
    const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting
    startLiveK8sInformer()
    await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledWith(expect.objectContaining({ title: "Pod valid-pod — Failed" })))
    expect(getLiveK8sInformerStatus().droppedByBackpressure).toBe(1)
  })

  it("drains complete event lines before applying the partial-line limit", async () => {
    const encoder = new TextEncoder()
    const eventLines = Array.from({ length: 6000 }, (_, index) => JSON.stringify({ type: "ADDED", object: { type: "Warning", reason: "Failed", metadata: { uid: `burst-${index}`, resourceVersion: String(index + 1) } } }))
    const burst = new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(encoder.encode(eventLines.join("\n") + "\n")); controller.close() } })
    let watches = 0
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.includes("limit=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
      watches++
      return { ok: true, status: 200, body: watches === 1 ? burst : makePendingStream() } as unknown as Response
    }))
    const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
    stopInformer = stopLiveK8sInformerForTesting
    startLiveK8sInformer()
    await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledTimes(eventLines.length), { timeout: 10_000 })
    expect(getLiveK8sInformerStatus().droppedByBackpressure).toBe(0)
  })

  it("keeps the primary-cluster lease key byte-identical so a rolling update never runs two leaders (D-379-CLUSTER-STAMP)", async () => {
    const { cacheKeys } = await import("./cache-keys")
    expect(cacheKeys.liveK8sInformerLease()).toBe("live:k8s-informer:lease")
  })

  describe("per-cluster informers (D-379-PER-CLUSTER)", () => {
    const k8sEvent = (uid: string, rv: string) => JSON.stringify({
      type: "ADDED",
      object: { metadata: { uid, resourceVersion: rv }, reason: "FailedMount", type: "Warning", message: "m", involvedObject: { kind: "Pod", name: "p", namespace: "default" } },
    })
    const clusterB = { id: "cluster-b" }
    const clusterC = { id: "cluster-c" }
    const creds: Record<string, { apiServer: string; token: string; ca?: string }> = {
      "cluster-b": { apiServer: "https://b.example:6443", token: "token-b", ca: "ca-b" },
      "cluster-c": { apiServer: "https://c.example:6443", token: "token-c", ca: "ca-c" },
    }

    // Earlier tests call vi.resetModules(); bind a fresh spy store to the module instance the informer will import.
    async function freshIdempotency() {
      const spy = new SpyIdempotencyStore()
      const idem = await import("./idempotency")
      idem.setIdempotencyStoreForTesting(spy)
      return { spy, idem }
    }

    function stubPrimaryFetch(uid = "uid-p", rv = "5") {
      let watches = 0
      vi.stubGlobal("fetch", vi.fn(async (url: string) => {
        if (url.includes("limit=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
        watches++
        return { ok: true, status: 200, body: watches === 1 ? makeStream([k8sEvent(uid, rv)]) : makePendingStream() } as unknown as Response
      }))
    }

    function stubClusterFetch() {
      const watched = new Set<string>()
      mockClusterFetch.mockImplementation(async (url: string, init: RequestInit) => {
        if (url.includes("limit=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
        const host = new URL(url).host
        if (!watched.has(host)) {
          watched.add(host)
          return new Response(k8sEvent("uid-x", "7") + "\n")
        }
        return new Promise<Response>((_resolve, reject) => init.signal?.addEventListener("abort", () => reject(new Error("aborted"))))
      })
      mockGetCluster.mockImplementation(async (id: string) => (id === "cluster-b" ? clusterB : id === "cluster-c" ? clusterC : null))
      mockResolveCredentials.mockImplementation((cluster) => creds[(cluster as { id: string }).id] ?? null)
    }

    it("keeps the primary lease key and idempotency key byte-identical to the legacy strings", async () => {
      const { spy, idem } = await freshIdempotency()
      stubPrimaryFetch("uid-p", "5")
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledTimes(1))
      expect(spy.claimedKeys).toEqual([idem.idempotencyStoreKey("source-event:kubernetes:uid-p:5")])
      expect(mockPushEvent.mock.calls[0][0]).toMatchObject({ cluster_id: "primary", source_event_id: "uid-p:5" })
      expect([...new Set(mockLeaseValkey.set.mock.calls.map((c) => c[0]))]).toEqual(["live:k8s-informer:lease"])
    })

    it("puts the cluster id in a non-primary lease key and keeps the primary key unsuffixed", async () => {
      const { cacheKeys } = await import("./cache-keys")
      expect(cacheKeys.liveK8sInformerLeaseForCluster("primary")).toBe("live:k8s-informer:lease")
      expect(cacheKeys.liveK8sInformerLeaseForCluster("cluster-b")).toBe("live:k8s-informer:lease:cluster-b")
      expect(() => cacheKeys.liveK8sInformerLeaseForCluster("a:b")).toThrow(/invalid cluster id/)
    })

    it("starts only the primary when LIVE_INFORMER_CLUSTERS is unset", async () => {
      delete process.env.LIVE_INFORMER_CLUSTERS
      await freshIdempotency()
      stubPrimaryFetch()
      stubClusterFetch()
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledTimes(1))
      expect(Object.keys(getLiveK8sInformerStatus().clusters)).toEqual(["primary"])
      expect(mockGetCluster).not.toHaveBeenCalled()
      expect(mockClusterFetch).not.toHaveBeenCalled()
    })

    it("starts each listed non-primary cluster with its own transport, lease key and idempotency key when opted in", async () => {
      process.env.LIVE_INFORMER_CLUSTERS = "cluster-b, cluster-c ,primary,Bad_ID,unregistered"
      const { spy, idem } = await freshIdempotency()
      stubPrimaryFetch("uid-p", "5")
      stubClusterFetch()
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledTimes(3))

      expect(spy.claimedKeys.sort()).toEqual([
        "source-event:kubernetes:cluster-b:uid-x:7",
        "source-event:kubernetes:cluster-c:uid-x:7",
        "source-event:kubernetes:uid-p:5",
      ].map(idem.idempotencyStoreKey).sort())
      const stamped = mockPushEvent.mock.calls.map(([e]) => e.cluster_id).sort()
      expect(stamped).toEqual(["cluster-b", "cluster-c", "primary"])
      expect([...new Set(mockLeaseValkey.set.mock.calls.map((c) => c[0]))].sort()).toEqual([
        "live:k8s-informer:lease",
        "live:k8s-informer:lease:cluster-b",
        "live:k8s-informer:lease:cluster-c",
      ])
      // Each non-primary cluster reached ITS api server with ITS token and CA; the primary token never left the primary.
      const calls = mockClusterFetch.mock.calls as [string, RequestInit, { ca?: string }][]
      for (const [id, c] of Object.entries(creds)) {
        const own = calls.filter(([url]) => url.startsWith(c.apiServer))
        expect(own.length, id).toBeGreaterThan(0)
        for (const [, init, opts] of own) {
          expect((init.headers as Record<string, string>).Authorization, id).toBe(`Bearer ${c.token}`)
          expect(opts.ca, id).toBe(c.ca)
        }
      }
      expect(calls.every(([url]) => !url.startsWith("https://kubernetes.default.svc"))).toBe(true)
      const globalCalls = vi.mocked(fetch).mock.calls.map(([url]) => String(url))
      expect(globalCalls.every((url) => url.startsWith("https://kubernetes.default.svc"))).toBe(true)
      expect(mockGetCluster).not.toHaveBeenCalledWith("primary")
      expect(mockGetCluster).toHaveBeenCalledWith("unregistered")
      expect(Object.keys(getLiveK8sInformerStatus().clusters).sort()).toEqual(["cluster-b", "cluster-c", "primary"])
    })

    it("reports status per cluster alongside the flat primary fields", async () => {
      process.env.LIVE_INFORMER_CLUSTERS = "cluster-b"
      await freshIdempotency()
      stubPrimaryFetch()
      stubClusterFetch()
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      expect(getLiveK8sInformerStatus()).toMatchObject({ ownerState: "stopped", clusters: {} })
      startLiveK8sInformer()
      await vi.waitFor(() => expect(getLiveK8sInformerStatus().clusters["cluster-b"]?.ownerState).toBe("owner"))
      const status = getLiveK8sInformerStatus()
      expect(status.ownerState).toBe(status.clusters.primary.ownerState)
      expect(status.clusters["cluster-b"]).toMatchObject({ ownerState: "owner", leaderlessFallback: false })
      expect(status.clusters["cluster-b"].leaseAcquisitions).toBeGreaterThanOrEqual(1)
    })

    it("flags leaderless-fallback per cluster when Valkey is down and logs it", async () => {
      process.env.LIVE_INFORMER_CLUSTERS = "cluster-b"
      valkeyState.down = true
      const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined)
      stubPrimaryFetch()
      stubClusterFetch()
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.waitFor(() => {
        const { clusters } = getLiveK8sInformerStatus()
        expect(clusters.primary?.leaderlessFallback).toBe(true)
        expect(clusters["cluster-b"]?.leaderlessFallback).toBe(true)
      })
      expect(getLiveK8sInformerStatus().leaderlessFallback).toBe(true)
      const messages = warn.mock.calls.map((c) => String(c[0]))
      expect(messages.some((m) => m.includes("leaderless-fallback cluster=primary"))).toBe(true)
      expect(messages.some((m) => m.includes("leaderless-fallback cluster=cluster-b"))).toBe(true)
    })

    it("keeps a non-primary standby while another holder owns its lease key (single-holder exclusivity)", async () => {
      process.env.LIVE_INFORMER_CLUSTERS = "cluster-b"
      heldNonPrimary.add("live:k8s-informer:lease:cluster-b")
      await freshIdempotency()
      stubPrimaryFetch()
      stubClusterFetch()
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.waitFor(() => expect(getLiveK8sInformerStatus().clusters["cluster-b"]?.ownerState).toBe("standby"))
      expect(getLiveK8sInformerStatus().clusters["cluster-b"].leaseAcquisitions).toBe(0)
      expect(mockClusterFetch).not.toHaveBeenCalled() // no list or watch without the lease
      const bCalls = mockLeaseValkey.set.mock.calls.filter((c) => c[0] === "live:k8s-informer:lease:cluster-b")
      expect(bCalls.length).toBeGreaterThan(0)
      expect(bCalls.every((c) => c[4] === "NX")).toBe(true)
    })

    it("retries an opted-in cluster that is not registered yet, with backoff, instead of skipping it permanently", async () => {
      vi.useFakeTimers()
      process.env.LIVE_INFORMER_CLUSTERS = "cluster-b"
      vi.spyOn(console, "warn").mockImplementation(() => undefined)
      await freshIdempotency()
      stubPrimaryFetch()
      stubClusterFetch()
      let registered = false
      let lookups = 0
      mockGetCluster.mockImplementation(async (id: string) => {
        lookups++
        if (lookups === 2) throw new Error("registry down")
        return registered && id === "cluster-b" ? clusterB : null
      })
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.advanceTimersByTimeAsync(0)
      expect(lookups).toBe(1)
      expect(getLiveK8sInformerStatus().clusters["cluster-b"]).toBeUndefined()
      await vi.advanceTimersByTimeAsync(5_000) // second lookup throws
      expect(lookups).toBe(2)
      expect(getLiveK8sInformerStatus().clusters["cluster-b"]).toBeUndefined()
      registered = true
      await vi.advanceTimersByTimeAsync(10_000) // backoff doubled to 10s
      expect(lookups).toBeGreaterThanOrEqual(3) // the informer's own target resolution looks the cluster up again
      expect(getLiveK8sInformerStatus().clusters["cluster-b"]).toBeDefined()
    })

    it("pads a non-primary watch cycle that ends at once so it cannot spin (D-379-MIN-CYCLE)", async () => {
      vi.useFakeTimers()
      process.env.LIVE_INFORMER_CLUSTERS = "cluster-b"
      await freshIdempotency()
      stubPrimaryFetch()
      let watches = 0
      mockClusterFetch.mockImplementation(async (url: string) => {
        if (url.includes("limit=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
        watches++
        return new Response("") // empty watch, ends at once
      })
      mockGetCluster.mockResolvedValue(clusterB)
      mockResolveCredentials.mockImplementation(() => creds["cluster-b"])
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.advanceTimersByTimeAsync(10)
      expect(watches).toBe(1)
      await vi.advanceTimersByTimeAsync(900)
      expect(watches).toBe(1)
      await vi.advanceTimersByTimeAsync(2_100)
      expect(watches).toBeGreaterThanOrEqual(2)
      expect(watches).toBeLessThanOrEqual(4)
    })

    it("treats an in-stream ERROR 410 as Gone for a non-primary cluster and resyncs with a 2 MiB page cap", async () => {
      process.env.LIVE_INFORMER_CLUSTERS = "cluster-b"
      await freshIdempotency()
      stubPrimaryFetch()
      let watches = 0
      mockClusterFetch.mockImplementation(async (url: string, init: RequestInit) => {
        if (url.endsWith("limit=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
        if (!url.includes("watch=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "9" }, items: [] }))
        if (++watches === 1) return new Response(JSON.stringify({ type: "ERROR", object: { kind: "Status", code: 410 } }) + "\n")
        return new Promise<Response>((_r, reject) => init.signal?.addEventListener("abort", () => reject(new Error("aborted"))))
      })
      mockGetCluster.mockResolvedValue(clusterB)
      mockResolveCredentials.mockImplementation(() => creds["cluster-b"])
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.waitFor(() => expect(getLiveK8sInformerStatus().clusters["cluster-b"]?.resyncs410).toBe(1), { timeout: 5_000 })
      await vi.waitFor(() => expect(watches).toBe(2), { timeout: 5_000 })
      const resync = (mockClusterFetch.mock.calls as [string, RequestInit, { maxResponseBytes?: number }][])
        .find(([url]) => url.includes("limit=100"))
      expect(resync?.[2].maxResponseBytes).toBe(2 * 1024 * 1024)
    })
  })

  describe("watch loop hardening", () => {
    it("treats an in-stream ERROR code 410 as Gone and resyncs on the primary", async () => {
      let lists = 0
      let watches = 0
      vi.stubGlobal("fetch", vi.fn(async (url: string) => {
        if (!url.includes("watch=1")) {
          lists++
          return new Response(JSON.stringify({ metadata: { resourceVersion: String(lists) }, items: lists === 1 ? [] : [
            { type: "Warning", reason: "Failed", metadata: { uid: "gap-a", resourceVersion: "a" } },
          ] }))
        }
        watches++
        if (watches === 1) return { ok: true, status: 200, body: makeStream([JSON.stringify({ type: "ERROR", object: { kind: "Status", code: 410, reason: "Expired" } })]) } as unknown as Response
        return { ok: true, status: 200, body: makePendingStream() } as unknown as Response
      }))
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting, getLiveK8sInformerStatus } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.waitFor(() => expect(getLiveK8sInformerStatus().resyncs410).toBe(1), { timeout: 5_000 })
      await vi.waitFor(() => expect(mockPushEvent).toHaveBeenCalledTimes(1), { timeout: 5_000 })
      expect(mockPushEvent.mock.calls[0][0].source_event_id).toBe("gap-a:a")
    })

    it("pads a primary watch that ends at once so the loop cannot spin (D-379-MIN-CYCLE)", async () => {
      vi.useFakeTimers()
      let watches = 0
      vi.stubGlobal("fetch", vi.fn(async (url: string) => {
        if (url.includes("limit=1")) return new Response(JSON.stringify({ metadata: { resourceVersion: "1" } }))
        watches++
        return { ok: true, status: 200, body: makeStream([]) } as unknown as Response
      }))
      const { startLiveK8sInformer, stopLiveK8sInformerForTesting } = await import("./live-k8s-informer")
      stopInformer = stopLiveK8sInformerForTesting
      startLiveK8sInformer()
      await vi.advanceTimersByTimeAsync(10)
      expect(watches).toBe(1)
      await vi.advanceTimersByTimeAsync(900)
      expect(watches).toBe(1)
      await vi.advanceTimersByTimeAsync(2_100)
      expect(watches).toBeGreaterThanOrEqual(2)
      expect(watches).toBeLessThanOrEqual(4)
    })
  })
})
