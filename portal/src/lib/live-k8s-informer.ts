/**
 * Kubernetes informer for the live event stream (`/live`).
 *
 * Watches core/v1 Events cluster-wide and forwards them to the live stream via
 * pushEvent(). Started once from instrumentation.ts on the Node.js runtime.
 * Previously this was a TODO stub that was never invoked, so `/live` had no event
 * source at all — the page could only ever show what the /api/events/ingest webhook
 * received (nothing was posting to it).
 *
 * D-379-PER-CLUSTER: one informer instance per cluster, in a Map keyed by clusterId, each
 * with its own lease, resourceVersion, backoff and status. Only the primary cluster
 * starts by default; registered non-primary clusters start only when LIVE_INFORMER_CLUSTERS
 * (comma-separated ids) names them. Cost: one watch loop per opted-in cluster per replica
 * lease holder. Escape hatch: leave LIVE_INFORMER_CLUSTERS unset for the pre-#379 behaviour.
 */
import { listEventsForResync } from "./k8s-event-resync"
import { getK8sApiServer } from "./config"
import { getCluster, resolveClusterCredentials } from "./cluster-registry"
import { clusterFetch } from "./cluster-transport"
import { getK8sBearerToken, invalidateK8sBearerToken } from "./k8s-token"
import { pushEvent } from "./live-stream"
import { claimIdempotencyKey, getIdempotencyStore } from "./idempotency"
import { getValkey } from "./valkey"
import { cacheKeys } from "./cache-keys"
import { K8sCredentialError, K8S_POLICY } from "./k8s-client"
import { fetchWithPolicy, readJsonWithPolicy } from "./http-client"
import type { LiveEventIngest, LiveEventType, LiveSeverity } from "@/types/live"
import type { EventResource } from "@/types/event-envelope"
import { DEFAULT_CLUSTER_ID, isValidClusterId } from "@/types/cluster"

function needsBearerToken(apiServer: string): boolean {
  return apiServer.startsWith("https://")
}

/** True if the informer has a usable bearer token for `apiServer` right now — used both to decide whether to start and to log a clear disable reason instead of crashing on a production misconfiguration. */
function hasBearerToken(apiServer: string): boolean {
  if (!needsBearerToken(apiServer)) return false
  try {
    return getK8sBearerToken().length > 0
  } catch {
    return false
  }
}

const LEASE_TTL_MS = 15_000
const LEASE_RENEW_MS = LEASE_TTL_MS / 3
// Keep partial watch lines bounded; an oversized line is discarded whole.
const WATCH_BUFFER_LIMIT = 1024 * 1024
// D-379-NONPRIMARY-WATCH-BATCH: clusterFetch buffers a whole response (it has no streaming
// body), so a non-primary watch is a bounded long-poll: the API server closes it after this
// many seconds and the buffered events are parsed then. Cost: up to this much extra latency
// for a non-primary cluster's events. Escape hatch: a streaming variant of cluster-transport.
const NON_PRIMARY_WATCH_SECONDS = 30
const NON_PRIMARY_WATCH_IDLE_MS = 45_000
const NON_PRIMARY_WATCH_DEADLINE_MS = 60_000
const NON_PRIMARY_LIST_TIMEOUT_MS = 10_000
// Same per-page cap as the primary's listEventsForResync (architecture.md: 2 MiB decoded body/page).
const NON_PRIMARY_RESYNC_MAX_BYTES = 2 * 1024 * 1024
// D-379-MIN-CYCLE: a watch cycle that returns (cleanly, empty, or via 410) in under this long
// is padded to it, so an apiserver that closes watches at once (or keeps answering 410) is
// polled at most ~1/s per cluster instead of spinning. Cost: up to 1s extra latency after a
// very short cycle. Escape hatch: lower the constant; real long-polls (30-300s) are unaffected.
const MIN_WATCH_CYCLE_MS = 1_000
// D-379-STARTUP-RETRY: an opted-in cluster that is not registered yet (or whose registry lookup
// failed) is retried with doubling backoff instead of being skipped for the process lifetime.
const NON_PRIMARY_STARTUP_RETRY_MS = 5_000
const NON_PRIMARY_STARTUP_RETRY_MAX_MS = 60_000
type InformerOwnerState = "owner" | "standby" | "local-fallback" | "stopped"
interface InformerMetrics {
  ownerState: InformerOwnerState
  leaseAcquisitions: number
  leaseLosses: number
  reconnects: number
  resyncs410: number
  droppedByBackpressure: number
  /** D-379-LEADERLESS-FALLBACK: true while Valkey is unreachable and this replica watches without a lease. */
  leaderlessFallback: boolean
}
const newMetrics = (): InformerMetrics => ({ ownerState: "stopped", leaseAcquisitions: 0, leaseLosses: 0, reconnects: 0, resyncs410: 0, droppedByBackpressure: 0, leaderlessFallback: false })
const RENEW_SCRIPT = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end"
const RELEASE_SCRIPT = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end"

interface Informer {
  clusterId: string
  abort: AbortController
  metrics: InformerMetrics
}
const informers = new Map<string, Informer>()

/** How one cluster's API server is reached; resolved per watch cycle so rotated credentials are picked up. */
interface InformerTarget {
  apiServer: string
  headers: () => Record<string, string>
  /** One-shot list / resync request. */
  request: (url: string, init: RequestInit, signal?: AbortSignal) => Promise<Response>
  /** Set only for non-primary clusters: the primary's resync keeps listEventsForResync's own bounded policy. */
  resyncRequest?: InformerTarget["request"]
  /** Long-lived watch request. */
  watch: (url: string, signal?: AbortSignal) => Promise<Response>
  watchTimeoutSeconds: number
  onUnauthorized: () => void
}

// Flat fields stay the PRIMARY cluster's (the pre-#379 shape health consumers read);
// `clusters` adds every running informer's own status keyed by clusterId.
export function getLiveK8sInformerStatus() {
  const clusters: Record<string, InformerMetrics> = {}
  for (const [id, informer] of informers) clusters[id] = { ...informer.metrics }
  return { ...(informers.get(DEFAULT_CLUSTER_ID)?.metrics ?? newMetrics()), clusters }
}

function newOwnerToken(): string {
  return `${process.pid}:${Date.now()}:${Math.random().toString(36).slice(2)}`
}

let startupAbort = new AbortController()
const startingClusters = new Set<string>()

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) return resolve()
    const timer = setTimeout(done, ms)
    function done() {
      clearTimeout(timer)
      signal.removeEventListener("abort", done)
      resolve()
    }
    signal.addEventListener("abort", done, { once: true })
  })
}

/** Pads a watch cycle that started at `startedAt` to MIN_WATCH_CYCLE_MS (D-379-MIN-CYCLE). */
async function padCycle(startedAt: number, signal: AbortSignal): Promise<void> {
  const remaining = MIN_WATCH_CYCLE_MS - (Date.now() - startedAt)
  if (remaining > 0) await sleep(remaining, signal)
}

export function stopLiveK8sInformerForTesting(): void {
  startupAbort.abort()
  startupAbort = new AbortController()
  startingClusters.clear()
  for (const informer of informers.values()) informer.abort.abort()
  informers.clear()
}

// Warning events are always surfaced. Normal events are mostly noise (probes,
// image pulls, sandbox churn) — only forward a curated set of meaningful reasons.
const NORMAL_REASON_ALLOW = new Set<string>([
  "Scheduled", "Started", "Created", "Killing", "Pulled", "BackOff",
  "SuccessfulCreate", "SuccessfulDelete", "ScalingReplicaSet",
  "NodeReady", "NodeNotReady", "Rebooted", "LeaderElection", "Completed",
])

interface K8sEvent {
  metadata?: { uid?: string; resourceVersion?: string }
  reason?: string
  message?: string
  type?: string // "Normal" | "Warning"
  involvedObject?: { kind?: string; name?: string; namespace?: string }
}

function primaryHeaders(apiServer: string): Record<string, string> {
  const h: Record<string, string> = { Accept: "application/json" }
  if (needsBearerToken(apiServer)) {
    const token = getK8sBearerToken()
    if (token.length > 0) h.Authorization = `Bearer ${token}`
  }
  return h
}

// D-379-CLUSTER-STAMP: clusterId is a parameter, not a module global, so each
// per-cluster informer passes its own.
// Two fields, one authority: top-level `cluster_id` is authoritative, set only by
// trusted in-process producers (this informer, operation-context); the ingest route
// never copies it from a body. `resource.cluster` is descriptive (a webhook producer
// may supply it), so any cluster scoping must key on `cluster_id`, never on
// `resource.cluster`. Both are set to the same value here so they cannot disagree.
// D-379-IDEMPOTENCY-MIGRATION: the primary keeps `source-event:kubernetes:<uid>:<rv>`
// unchanged (no dedup reset on upgrade); a non-primary cluster's id is `<clusterId>:<uid>:<rv>`
// so two clusters' events with the same uid/resourceVersion cannot collide. Cost: the id
// stored on the event differs in shape between primary and non-primary. Escape hatch: prefix
// the primary too once a one-time dedup reset is acceptable.
function toIngest(ev: K8sEvent, clusterId: string): LiveEventIngest | null {
  const reason = ev.reason ?? ""
  const isWarning = ev.type === "Warning"
  if (!isWarning && !NORMAL_REASON_ALLOW.has(reason)) return null

  const io = ev.involvedObject ?? {}
  const severity: LiveSeverity = isWarning ? "warning" : "info"

  let type: LiveEventType = "custom"
  if (isWarning) {
    type = "alert"
  } else if (
    io.kind === "Pod" ||
    io.kind === "Deployment" ||
    io.kind === "ReplicaSet" ||
    io.kind === "StatefulSet" ||
    io.kind === "DaemonSet" ||
    io.kind === "Job" ||
    io.kind === "CronJob"
  ) {
    type = "deploy"
  } else if (io.kind === "Application" || reason === "LeaderElection") {
    type = "sync"
  } else if (io.kind === "Node") {
    type = "node"
  }

  const objRef = `${io.kind ?? "Object"} ${io.name ?? ""}`.trim()

  // portal#12: structured resource + explicit visibility, not a `namespace=<ns>`
  // description tag for the SSE route to regex back out. A namespaced involvedObject
  // (Pod, Deployment, ...) is scoped via resource.namespace like everything else; a
  // cluster-scoped one (Node, LeaderElection) has no namespace and must declare
  // visibility explicitly — "cluster" here, not left absent (which now default-denies).
  const resource: EventResource = { cluster: clusterId, kind: io.kind, name: io.name, namespace: io.namespace }
  return {
    type,
    severity,
    source: "kubernetes",
    title: `${objRef} — ${reason || "Event"}`.slice(0, 200),
    description: (ev.message ?? "").slice(0, 500),
    resource,
    visibility: io.namespace ? "namespace" : "cluster",
    cluster_id: clusterId,
    source_event_id: ev.metadata?.uid && ev.metadata?.resourceVersion
      ? `${clusterId === DEFAULT_CLUSTER_ID ? "" : `${clusterId}:`}${ev.metadata.uid}:${ev.metadata.resourceVersion}`
      : undefined,
  }
}

function primaryTarget(apiServer: string): InformerTarget {
  return {
    apiServer,
    headers: () => primaryHeaders(apiServer),
    // D-OUTBOUND-378: the one-shot list is a plain request; the watch stays a raw fetch (long-lived stream).
    request: (url, init, signal) => fetchWithPolicy(url, init, { ...K8S_POLICY, signal }),
    watch: (url, signal) => fetch(url, { headers: primaryHeaders(apiServer), signal }),
    watchTimeoutSeconds: 300,
    onUnauthorized: invalidateK8sBearerToken,
  }
}

// D-379-NONPRIMARY-TRANSPORT: a non-primary cluster uses its registry credentials and its
// own CA through clusterFetch, never the primary SA token (that would send cluster A's
// credential to cluster B). Resolution fails closed — unknown or unconfigured throws, and
// the cycle retries with backoff; it never falls back to the primary target.
async function resolveNonPrimaryTarget(clusterId: string): Promise<InformerTarget> {
  const cluster = await getCluster(clusterId)
  if (!cluster) throw new Error(`cluster '${clusterId}' is not registered`)
  const credentials = resolveClusterCredentials(cluster)
  if (!credentials || credentials.token.length === 0) throw new Error(`cluster '${clusterId}' credentials are not configured`)
  const secure = credentials.apiServer.startsWith("https://")
  if (process.env.NODE_ENV === "production" && !secure) throw new Error(`cluster '${clusterId}' API server must use https:// in production`)
  const headers = (): Record<string, string> => ({ Accept: "application/json", ...(secure ? { Authorization: `Bearer ${credentials.token}` } : {}) })
  const { apiServer, ca } = credentials
  return {
    apiServer,
    headers,
    request: (url, init, signal) => clusterFetch(url, { ...init, signal }, { ca, timeoutMs: NON_PRIMARY_LIST_TIMEOUT_MS }),
    watch: (url, signal) => clusterFetch(url, { headers: headers(), signal }, { ca, timeoutMs: NON_PRIMARY_WATCH_IDLE_MS, deadlineMs: NON_PRIMARY_WATCH_DEADLINE_MS }),
    resyncRequest: (url, init, signal) => clusterFetch(url, { ...init, signal }, { ca, timeoutMs: NON_PRIMARY_LIST_TIMEOUT_MS, maxResponseBytes: NON_PRIMARY_RESYNC_MAX_BYTES }),
    watchTimeoutSeconds: NON_PRIMARY_WATCH_SECONDS,
    onUnauthorized: () => undefined,
  }
}

async function listLatestEvent(target: InformerTarget, signal?: AbortSignal): Promise<{ resourceVersion: string; items: K8sEvent[] }> {
  const res = await target.request(`${target.apiServer}/api/v1/events?limit=1`, { headers: target.headers() }, signal)
  if (!res.ok) {
    // Rotated/expired token — drop the cache so the next retry (outer loop's
    // backoff in runInformer) re-reads the projected token file.
    if (res.status === 401) target.onUnauthorized()
    if (res.status === 401 || res.status === 403) throw new K8sCredentialError(res.status, "/api/v1/events?limit=1")
    throw new Error(`list events ${res.status}`)
  }
  const body = await readJsonWithPolicy<{ metadata?: { resourceVersion?: string }; items?: K8sEvent[] }>(res)
  return { resourceVersion: body.metadata?.resourceVersion ?? "0", items: body.items ?? [] }
}

/** Cold start / lease failover: resourceVersion is process-local, so there is
 * nothing to catch up on — start watching from now and deliberately skip
 * existing history. */
async function getLatestResourceVersion(target: InformerTarget, signal?: AbortSignal): Promise<string> {
  return (await listLatestEvent(target, signal)).resourceVersion
}

async function ingestK8sEvent(ev: K8sEvent, clusterId: string): Promise<void> {
  const ingest = toIngest(ev, clusterId)
  if (!ingest) return
  if (ingest.source_event_id) {
    const claimed = await claimIdempotencyKey(
      getIdempotencyStore(),
      `source-event:${ingest.source}:${ingest.source_event_id}`,
      "1",
      3600,
    )
    if (claimed) return
  }
  // D6: The live-store contract records failed persistence as degraded and
  // resolves after memory fallback. Await that acceptance to bound producers
  // to one pending submission; durable atomic claim/write remains #13/#40.
  await pushEvent(ingest)
}

/** Resync a complete bounded paginated snapshot before advancing the watch.
 * Partial snapshots fail/retry visibly rather than silently skipping events. */
async function resyncAfterGone(target: InformerTarget, clusterId: string, signal?: AbortSignal): Promise<string> {
  let snapshot
  try {
    snapshot = await listEventsForResync(target.apiServer, target.headers(), signal, target.resyncRequest)
  } catch (error) {
    if (error instanceof Error && error.message === "resync events 401") target.onUnauthorized()
    throw error
  }
  const { resourceVersion, items } = snapshot
  for (const item of items) {
    await ingestK8sEvent(item, clusterId)
  }
  return resourceVersion
}

/** Runs one watch connection; returns the last-seen resourceVersion when it ends. */
async function watchOnce(target: InformerTarget, resourceVersion: string, clusterId: string, metrics: InformerMetrics, signal?: AbortSignal): Promise<string> {
  const url =
    `${target.apiServer}/api/v1/events` +
    `?watch=1&resourceVersion=${encodeURIComponent(resourceVersion)}&timeoutSeconds=${target.watchTimeoutSeconds}`
  const res = await target.watch(url, signal)
  if (!res.ok || !res.body) {
    if (res.status === 401) target.onUnauthorized()
    if (res.status === 401 || res.status === 403) throw new K8sCredentialError(res.status, "/api/v1/events?watch=1")
    throw new Error(`watch events ${res.status}`)
  }

  const reader = res.body.getReader()
  const onAbort = () => { void reader.cancel() }
  signal?.addEventListener("abort", onAbort, { once: true })
  const decoder = new TextDecoder()
  let buf = ""
  let skippingOversizedLine = false
  let rv = resourceVersion
  // D-379-STREAM-410: an expired resourceVersion can also arrive INSIDE a 200 stream as
  // {"type":"ERROR","object":{"kind":"Status","code":410}}; treat it as Gone like the HTTP status.
  let gone = false
  try {
    for (;;) {
      if (signal?.aborted) break
      const { value, done } = await reader.read()
      if (done || signal?.aborted) break
      buf += decoder.decode(value, { stream: true })
      if (skippingOversizedLine) {
        const newline = buf.indexOf("\n")
        if (newline < 0) {
          buf = ""
          continue
        }
        buf = buf.slice(newline + 1)
        skippingOversizedLine = false
      }
      let nl: number
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (!line) continue
        try {
          const evt = JSON.parse(line) as { type: string; object: K8sEvent }
          const obj = evt.object
          if (evt.type === "ERROR" && (obj as { code?: number } | undefined)?.code === 410) {
            gone = true
            break
          }
          if (obj?.metadata?.resourceVersion) rv = obj.metadata.resourceVersion
          // Only surface newly-created events (skip MODIFIED/DELETED/BOOKMARK/ERROR).
          // Idempotency-keyed the same way resyncAfterGone's relisted items are,
          // via the same `source-event:${source}:${source_event_id}` shape
          // /api/events/ingest dedups on. Webhook<->informer dedup therefore holds
          // for the PRIMARY cluster only (its id is `<uid>:<rv>`, as a webhook sends);
          // a non-primary id is `<clusterId>:<uid>:<rv>`, which a webhook would have
          // to send verbatim to collide. Watch<->410-relist dedup holds for every cluster.
          if (evt.type === "ADDED") await ingestK8sEvent(obj, clusterId)
        } catch {
          // malformed line — skip
        }
      }
      if (gone) break
      // Drain complete events before bounding the remaining partial tail. This
      // preserves bursts whose total size exceeds the limit but whose lines do not.
      if (buf.length > WATCH_BUFFER_LIMIT) {
        buf = ""
        skippingOversizedLine = true
        metrics.droppedByBackpressure++
      }
    }
  } finally {
    signal?.removeEventListener("abort", onAbort)
    try {
      reader.releaseLock()
    } catch {
      // ignore
    }
  }
  if (gone) throw new Error("watch events 410")
  return rv
}

/** D-379-OPT-IN: LIVE_INFORMER_CLUSTERS="id1,id2" starts watches for those registered non-primary clusters; unset/empty (the default) starts only the primary. Invalid ids and the primary id are ignored with a warning. */
function parseOptInClusters(): string[] {
  const ids = new Set<string>()
  for (const raw of (process.env.LIVE_INFORMER_CLUSTERS ?? "").split(",")) {
    const id = raw.trim()
    if (!id) continue
    if (id === DEFAULT_CLUSTER_ID) continue // the primary always starts; listing it is harmless
    if (!isValidClusterId(id)) {
      console.warn("[live-k8s-informer] LIVE_INFORMER_CLUSTERS entry is not a valid cluster id; ignored")
      continue
    }
    ids.add(id)
  }
  return [...ids]
}

async function startNonPrimaryInformer(clusterId: string, signal: AbortSignal): Promise<void> {
  let delay = NON_PRIMARY_STARTUP_RETRY_MS
  let warned = false
  while (!signal.aborted && !informers.has(clusterId)) {
    try {
      if (await getCluster(clusterId)) {
        if (!signal.aborted && !informers.has(clusterId)) runInformer(clusterId, () => resolveNonPrimaryTarget(clusterId))
        return
      }
      if (!warned) console.warn(`[live-k8s-informer] cluster '${clusterId}' is not registered; retrying with backoff`)
    } catch (err) {
      if (!warned) console.warn(`[live-k8s-informer] cluster '${clusterId}' registry lookup failed; retrying with backoff:`, err instanceof Error ? err.message : String(err))
    }
    warned = true
    await sleep(delay, signal)
    delay = Math.min(delay * 2, NON_PRIMARY_STARTUP_RETRY_MAX_MS)
  }
}

export function startLiveK8sInformer(): void {
  if (process.env.NEXT_RUNTIME && process.env.NEXT_RUNTIME !== "nodejs") return
  if (!informers.has(DEFAULT_CLUSTER_ID)) {
    const apiServer = getK8sApiServer()
    if (!hasBearerToken(apiServer)) {
      console.warn("[live-k8s-informer] no K8s bearer token available — live event informer disabled")
    } else {
      runInformer(DEFAULT_CLUSTER_ID, async () => primaryTarget(apiServer))
    }
  }
  const optIn = parseOptInClusters()
  for (const clusterId of optIn) {
    if (startingClusters.has(clusterId)) continue
    startingClusters.add(clusterId)
    void startNonPrimaryInformer(clusterId, startupAbort.signal)
  }
}

function runInformer(clusterId: string, resolveTarget: () => Promise<InformerTarget>): void {
  const controller = new AbortController()
  const metrics = newMetrics()
  informers.set(clusterId, { clusterId, abort: controller, metrics })
  const { signal } = controller
  console.log(`[live-k8s-informer] starting lease-coordinated core/v1 Events watch cluster=${clusterId}`)

  void (async () => {
    let rv = "0"
    let backoff = 1000
    let wasOwner = false
    // Set only by the 410 branch below; consumed (and reset) the moment rv
    // === "0" is next resolved, so it distinguishes "must relist to avoid
    // skipping events" from a plain cold start/failover, which has nothing to
    // catch up on (portal#178 gap 3).
    let resyncDueTo410 = false
    // D-379-LEASE-MIGRATION: primary = the legacy key byte-for-byte; see cacheKeys.
    const clusterLabel = clusterId === DEFAULT_CLUSTER_ID ? "" : ` cluster=${clusterId}`
    const leaseKey = cacheKeys.liveK8sInformerLeaseForCluster(clusterId)
    for (;;) {
      if (signal.aborted) break
      const token = newOwnerToken()
      let valkey: ReturnType<typeof getValkey> | null = null
      let leaseHeld = false
      let leaseUnavailable = false
      try {
        valkey = getValkey()
        leaseHeld = (await valkey.set(leaseKey, token, "PX", LEASE_TTL_MS, "NX")) === "OK"
      } catch {
        leaseUnavailable = true
        metrics.ownerState = "local-fallback"
        // D-379-LEADERLESS-FALLBACK: documented behaviour kept — every replica watches locally
        // while Valkey is down (duplicates are bounded by the idempotency claim, which also
        // needs Valkey, so the live store may briefly see repeats). Cost: N replicas = N
        // watches per cluster. Surfaced as a flag and one log line per outage, not per cycle.
        if (!metrics.leaderlessFallback) {
          console.warn(`[live-k8s-informer] leaderless-fallback cluster=${clusterId}: Valkey lease unavailable; watching locally on this replica`)
        }
        metrics.leaderlessFallback = true
      }
      if (!leaseUnavailable) metrics.leaderlessFallback = false
      if (valkey && !leaseHeld && !leaseUnavailable) {
        wasOwner = false
        resyncDueTo410 = false // losing the lease invalidates any in-flight resync intent
        metrics.ownerState = "standby"
        await new Promise((resolve) => setTimeout(resolve, LEASE_RENEW_MS))
        continue
      }
      if (leaseHeld) {
        metrics.leaseAcquisitions++
        metrics.ownerState = "owner"
      } else if (metrics.ownerState !== "local-fallback") {
        metrics.ownerState = "local-fallback"
      }
      if (leaseHeld) {
        if (!wasOwner) rv = "0" // resourceVersion is process-local; relist after failover.
        wasOwner = true
      } else {
        wasOwner = false
      }
      const watchController = new AbortController()
      const abortWatch = () => watchController.abort()
      signal.addEventListener("abort", abortWatch, { once: true })
      const renewTimer = leaseHeld ? setInterval(() => {
        void valkey!.eval(RENEW_SCRIPT, 1, leaseKey, token, LEASE_TTL_MS).then((renewed) => {
          if (Number(renewed) !== 1) {
            metrics.leaseLosses++
            metrics.ownerState = "standby"
            watchController.abort()
          }
        }).catch(() => {
          metrics.leaseLosses++
          metrics.ownerState = "local-fallback"
          watchController.abort()
        })
      }, LEASE_RENEW_MS) : null
      const cycleStartedAt = Date.now()
      try {
        const target = await resolveTarget()
        if (rv === "0") {
          rv = resyncDueTo410
            ? await resyncAfterGone(target, clusterId, watchController.signal)
            : await getLatestResourceVersion(target, watchController.signal)
          resyncDueTo410 = false
        }
        if (signal.aborted || watchController.signal.aborted) break
        rv = await watchOnce(target, rv, clusterId, metrics, watchController.signal)
        if (!signal.aborted) metrics.reconnects++
        backoff = 1000 // clean cycle — reset backoff
        await padCycle(cycleStartedAt, signal)
      } catch (e) {
        if (signal.aborted) break
        const msg = e instanceof Error ? e.message : String(e)
        if (watchController.signal.aborted) continue
        metrics.reconnects++
        // 410 Gone: resourceVersion too old — relist (not a plain cold start)
        // so events since the expired watch aren't silently skipped.
        if (msg.includes("410")) {
          metrics.resyncs410++
          rv = "0"
          resyncDueTo410 = true
          await padCycle(cycleStartedAt, signal)
          continue
        }
        console.warn(`[live-k8s-informer]${clusterLabel} watch error, retrying:`, msg)
        await new Promise((r) => setTimeout(r, backoff))
        if (signal.aborted) break
        backoff = Math.min(backoff * 2, 30_000)
      } finally {
        signal.removeEventListener("abort", abortWatch)
        if (renewTimer) clearInterval(renewTimer)
        if (leaseHeld && valkey) {
          try { await valkey.eval(RELEASE_SCRIPT, 1, leaseKey, token) } catch { /* TTL expires if release is unavailable. */ }
        }
      }
    }
    metrics.ownerState = "stopped"
  })()
}
