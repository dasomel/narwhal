import { NextRequest } from "next/server"
import { requireAdmin } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { buildWorkloadToServiceMap, resolveWorkload } from "@/lib/service-graph"
import { startFlowStream } from "@/lib/hubble-stream"

export const dynamic = "force-dynamic"

// SSE: hubble-relay GetFlows(follow)를 구독해 2초 버킷으로 집계한
// {source, destination, flowsPerSec} 목록을 흘려보낸다.
// 서비스 ID는 그래프 API와 동일하게 resolveWorkload로 정규화한다.
const TICK_MS = 2_000
// narwhal#734: admin rights are checked once per connection, so bound the connection to the
// access-token lifetime (5 min when unknown). EventSource reconnects and the new request is
// authorised against the refreshed groups.
const DEFAULT_MAX_STREAM_LIFETIME_MS = 5 * 60_000
const MAX_TIMER_MS = 2_147_483_647

function resolveStreamLifetimeMs(expiresAt?: number, nowMs = Date.now()): number {
  if (typeof expiresAt === "number" && Number.isFinite(expiresAt)) {
    return Math.min(Math.max(0, expiresAt * 1000 - nowMs), MAX_TIMER_MS)
  }
  return DEFAULT_MAX_STREAM_LIFETIME_MS
}

export async function GET(req: NextRequest) {
  const gate = await requireAdmin()
  if ("error" in gate) return roleGateErrorResponse(gate)
  // Use the session the admin gate authorised (one read), not a second auth() call that
  // could see a refreshed, downgraded session after the gate passed.
  const streamDeadlineMs = Date.now() + resolveStreamLifetimeMs(gate.session.expiresAt)

  const serviceMap = await buildWorkloadToServiceMap()
  const encoder = new TextEncoder()

  const stream = new ReadableStream({
    start(controller) {
      const buckets = new Map<string, number>()
      let closed = false
      const lifetime: { timer?: ReturnType<typeof setTimeout> } = {}

      const safeClose = () => {
        if (closed) return
        closed = true
        clearInterval(tick)
        if (lifetime.timer) clearTimeout(lifetime.timer)
        handle.cancel()
        try {
          controller.close()
        } catch {
          // 이미 닫힘
        }
      }

      const handle = startFlowStream(
        (msg) => {
          const flow = msg.flow
          if (!flow) return
          // 요청 방향만 집계 (응답 패킷 중복 제거)
          if (flow.is_reply?.value) return
          const srcW = flow.source?.workloads?.[0]?.name ?? ""
          const dstW = flow.destination?.workloads?.[0]?.name ?? ""
          if (!srcW || !dstW) return
          // waypoint Envoy 경유 구간은 원 흐름과 이중 집계되므로 제외
          if (srcW === "waypoint" || dstW === "waypoint") return
          const srcId = resolveWorkload(srcW, serviceMap, flow.source?.namespace ?? undefined, true)
          const dstId = resolveWorkload(dstW, serviceMap, flow.destination?.namespace ?? undefined, true)
          if (!srcId || !dstId || srcId === dstId) return
          const key = `${srcId}|${dstId}`
          buckets.set(key, (buckets.get(key) ?? 0) + 1)
        },
        () => {
          // 스트림 오류/종료 — 클라이언트(EventSource)가 자동 재연결한다
          safeClose()
        },
      )

      const tick = setInterval(() => {
        if (closed) return
        const edges = Array.from(buckets.entries()).map(([key, count]) => {
          const [source, destination] = key.split("|")
          return { source, destination, flowsPerSec: Math.round((count / (TICK_MS / 1000)) * 10) / 10 }
        })
        buckets.clear()
        try {
          // D-377-STREAM: when ArgoCD was unreadable at connect time every id resolved
          // to unmapped-pods:*; say so in the payload (additive, only when unavailable).
          const dependency = serviceMap.dependency?.state === "unavailable" ? { dependency: serviceMap.dependency } : {}
          controller.enqueue(encoder.encode(`data: ${JSON.stringify({ ts: Date.now(), edges, ...dependency })}\n\n`))
        } catch {
          safeClose()
        }
      }, TICK_MS)

      // Absolute deadline: time spent preparing the stream counts against the lifetime.
      lifetime.timer = setTimeout(safeClose, Math.max(0, streamDeadlineMs - Date.now()))
      req.signal.addEventListener("abort", safeClose)
    },
  })

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      // nginx/APISIX 계열 버퍼링 방지 (SSE 즉시 전달)
      "X-Accel-Buffering": "no",
    },
  })
}
