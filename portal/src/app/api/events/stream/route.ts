import { auth } from "@/lib/auth"
import { compareLiveEventIds, connectLiveClient, disconnectLiveClient, subscribeLiveWithReplay } from "@/lib/live-stream"
import { requireEffectiveScope, SCOPE_FINGERPRINT_HEADER, signScopeFingerprint } from "@/lib/scope"
import { isEventFiltered } from "@/lib/event-visibility"
import { clusterContextErrorResponse, parseClusterId } from "@/lib/cluster-request"
import type { LiveEvent } from "@/types/live"
import type { UserRole } from "@/lib/auth"
import { DEFAULT_CLUSTER_ID } from "@/types/cluster"

export const runtime = "nodejs"
export const dynamic = "force-dynamic"

const HEARTBEAT_MS = 30_000
const DEFAULT_MAX_STREAM_LIFETIME_MS = 5 * 60_000
const MAX_TIMER_MS = 2_147_483_647

function resolveStreamLifetimeMs(expiresAt?: number, nowMs = Date.now()): number {
  if (typeof expiresAt === "number" && Number.isFinite(expiresAt)) {
    return Math.min(Math.max(0, expiresAt * 1000 - nowMs), MAX_TIMER_MS)
  }
  return DEFAULT_MAX_STREAM_LIFETIME_MS
}

function formatSSE(event: LiveEvent): string {
  return `id: ${event.id}\nevent: live\ndata: ${JSON.stringify(event)}\n\n`
}

function formatControl(type: string, data: unknown): string {
  return `event: ${type}\ndata: ${JSON.stringify(data)}\n\n`
}

export async function GET(request: Request) {
  const session = await auth()
  if (!session) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    })
  }

  const role: UserRole = session.user.role ?? "guest"
  const groups: string[] = session.groups ?? []
  const teams: string[] = session.teams ?? []
  // D-379-SSE-FILTER: an optional `?cluster_id=` narrows the stream to events stamped with
  // that cluster (top-level `cluster_id`, never the descriptive `resource.cluster`). Absent =
  // primary-only (D-379-UNFILTERED-PRIMARY-ONLY below). The id is validated, then authorized the way
  // the neighbouring cluster-aware routes do: scope is computed FOR that cluster, so an
  // unknown id is a 400, an unconfigured one a 503, and a caller with no access to it a 403.
  // Cost: events with no cluster_id (webhook producers that do not stamp one) never match a
  // filtered stream. Escape hatch: omit the parameter.
  const requestedCluster = new URL(request.url).searchParams.get("cluster_id")
  let clusterFilter: string | null = null
  if (requestedCluster !== null) {
    const parsed = parseClusterId(new URLSearchParams({ cluster_id: requestedCluster }))
    if ("error" in parsed) return parsed.error
    clusterFilter = parsed.clusterId
  }
  let scoped: Awaited<ReturnType<typeof requireEffectiveScope>>
  try {
    scoped = await requireEffectiveScope({ groups, teams, user: { role }, error: session.error }, clusterFilter ?? undefined)
  } catch (err) {
    const mapped = clusterFilter ? clusterContextErrorResponse(err, clusterFilter) : null
    if (mapped) return mapped
    throw err
  }
  if ("denied" in scoped) return scoped.denied
  const { scope } = scoped
  // D-379-UNFILTERED-PRIMARY-ONLY: `scope` is computed for ONE cluster (the primary when no
  // filter), and isEventFiltered evaluates only namespace/visibility, never cluster_id. So an
  // unfiltered stream delivers only events stamped primary or unstamped (exactly the pre-#379
  // behaviour); a non-primary cluster's events are reachable only through `?cluster_id=`, which
  // authorizes via requireEffectiveScope for that cluster. Without this, a team-a user would see
  // cluster-b's team-a events under the primary's mapping. This route is the only reader of the
  // live ring (replay + pub/sub both go through `hidden`). Cost: no all-clusters firehose.
  // Escape hatch: authorize per event cluster before widening this.
  const hidden = (event: LiveEvent) => {
    const clusterHidden = clusterFilter !== null
      ? event.cluster_id !== clusterFilter
      : event.cluster_id != null && event.cluster_id !== DEFAULT_CLUSTER_ID
    return clusterHidden || isEventFiltered(event, role, scope)
  }
  const streamLifetimeMs = resolveStreamLifetimeMs(session.expiresAt)
  const lastEventId = request.headers.get("Last-Event-ID") ?? null

  let cancelStream: (() => void) | undefined
  const stream = new ReadableStream({
    async start(controller) {
      const encoder = new TextEncoder()

      const enqueue = (chunk: string) => {
        try {
          controller.enqueue(encoder.encode(chunk))
        } catch {
          // controller already closed
        }
      }

      // Open the stream immediately: `retry` sets the browser's reconnect backoff
      // and the comment flushes response headers so EventSource fires `open` right
      // away — the client shows "live" instead of reconnect-storming while we set up.
      enqueue("retry: 5000\n\n")
      enqueue(": connected\n\n")

      let closed = false
      let disconnected = false
      let finishLifetime!: () => void
      const lifetime = new Promise<void>((resolve) => { finishLifetime = resolve })
      const streamAbort = new AbortController()
      const heartbeatTimer: { current?: ReturnType<typeof setInterval> } = {}
      const lifetimeTimer: { current?: ReturnType<typeof setTimeout> } = {}
      const cleanup = () => {
        if (closed) return
        closed = true
        if (!disconnected) {
          disconnected = true
          disconnectLiveClient()
        }
        if (heartbeatTimer.current) clearInterval(heartbeatTimer.current)
        if (lifetimeTimer.current) clearTimeout(lifetimeTimer.current)
        streamAbort.abort()
        request.signal.removeEventListener("abort", cleanup)
        try {
          controller.close()
        } catch {
          // already closed
        }
        finishLifetime()
      }
      cancelStream = cleanup

      connectLiveClient()
      try {
        request.signal.addEventListener("abort", cleanup)
        if (request.signal.aborted) cleanup()
        // Close the stream when the access token expires (or after 5m if unknown)
        // so EventSource reconnects and re-authorizes with refreshed group claims.
        if (!closed) {
          lifetimeTimer.current = setTimeout(cleanup, streamLifetimeMs)
        }
        const setup = await subscribeLiveWithReplay(lastEventId ?? undefined, streamAbort.signal)
        if (closed) return
        if (lastEventId && setup.replay) {
          if (setup.replay.gap) enqueue(formatControl("replay-gap", { after: lastEventId, state: "gap" }))
          if (setup.replay.unknown) enqueue(formatControl("replay-gap", { after: lastEventId, state: "unknown" }))
        }
        enqueue(formatControl("status", setup.status))
        const replaySlice = setup.replay?.events ?? []
        const replayedIds = new Set(replaySlice.map((event) => event.id))
        const replayHighWaterId = replaySlice.map((event) => event.id).filter((id) => /^\d+$/.test(id)).at(-1)

        for (const event of replaySlice) {
          if (!hidden(event)) {
            enqueue(formatSSE(event))
          }
        }

        heartbeatTimer.current = setInterval(() => {
          enqueue(": heartbeat\n\n")
        }, HEARTBEAT_MS)

        // The stream's lifetime is bound to the CLIENT connection (request abort),
        // NOT to the pub/sub subscription. If pub/sub ends or throws, the heartbeat
        // keeps the response open until the client disconnects.
        void (async () => {
          try {
            for await (const event of setup.live) {
              if (closed || streamAbort.signal.aborted) break
              if (/^\d+$/.test(event.id)) {
                if (replayHighWaterId && compareLiveEventIds(event.id, replayHighWaterId) !== 1) continue
              } else {
                if (replayedIds.has(event.id)) continue
              }
              if (!hidden(event)) {
                enqueue(formatSSE(event))
              }
            }
          } catch {
            if (!closed) {
              enqueue(formatControl("status", { dependency: "valkey", state: "partial", observedAt: new Date().toISOString(), reason: "subscription_failure" }))
            }
          }
        })()
        await lifetime
      } finally {
        cleanup()
      }
    },
    cancel() {
      // Consumer cancellation is also a stream end and must release its gauge slot.
      cancelStream?.()
    },
  })

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
      ...(scope.fingerprint ? { [SCOPE_FINGERPRINT_HEADER]: signScopeFingerprint(scope.fingerprint) } : {}),
    },
  })
}
