import { cacheGet, cacheSet, cacheDel } from "./valkey"
import { cacheKeys, cacheTtl } from "./cache-keys"
import { K8S_RECOMMENDED_KERNEL_PARAMS } from "./kernel-params"
import { assertK8sName, assertK8sNamespace, assertK8sNodeName, safeK8sSegment } from "./validation"
import { getK8sApiServer } from "./config"
import { getCluster, resolveClusterCredentials } from "./cluster-registry"
import { DEFAULT_CLUSTER_ID, isValidClusterId } from "@/types/cluster"
import { getK8sBearerToken, invalidateK8sBearerToken, K8sTokenError } from "./k8s-token"
import { fetchWithPolicy, readJsonWithPolicy, readTextWithPolicy, type RetryOptions } from "./http-client"
import { clusterFetch } from "./cluster-transport"
import { computeKyvernoPolicyDigest, specHasOverrides } from "./kisa-policy-canonical.mjs"
import {
  CEL_CLUSTER_POLICY_PATHS,
  CEL_KIND_BY_PATH,
  CEL_NAMESPACED_POLICY_PATHS,
  CEL_POLICY_EXCEPTION_PATH,
  celExceptionAsLegacy,
  celPolicyAsLegacy,
  type CelPolicyRaw,
} from "./kyverno-cel"

export type { Localized, MaybeLocalized } from "./i18n-utils"
export { pick } from "./i18n-utils"

import type { MaybeLocalized } from "./i18n-utils"
import type { RawPolicyException, RawPolicyReport } from "./domain/policy-evidence"
import type { Locale } from "./i18n"

// Kubernetes callers were single-shot before #48; 401 refresh and 410 list restart remain the only retries, so don't retry into APF throttling.
export const K8S_POLICY = { retry: false } as const

function authHeaders(apiServer: string): Record<string, string> {
  // kubectl proxy (http://) authenticates via the local kubectl config → no Bearer needed.
  if (!apiServer.startsWith("https://")) return {}
  const token = getK8sBearerToken()
  return token.length > 0 ? { Authorization: `Bearer ${token}` } : {}
}

// Thrown by k8sFetch on a non-OK response. Carries the HTTP status so callers
// (listBounded's 410/Gone restart logic) can branch on it without parsing
// the message string.
export class K8sHttpError extends Error {
  constructor(public readonly status: number, path: string, public readonly body?: string) {
    super(`K8s API ${status}: ${path}`)
    this.name = "K8sHttpError"
  }
}

// D1 (#54): preserve K8sHttpError inheritance so existing status checks and catch paths keep their behavior.
export class K8sCredentialError extends K8sHttpError {
  constructor(status: number, path: string) {
    super(status, path)
    this.name = "K8sCredentialError"
    this.message = `K8s API ${status}: ${path}; check projected service account token file (K8S_SA_TOKEN_FILE) and Kubernetes RBAC`
  }
}

// D-CLUSTER-ERR (360-S1): a cluster the request names but the portal cannot talk to is
// a typed, NON-HTTP error — deliberately not a K8sHttpError, so listBounded's 410/5xx
// handling and every `instanceof K8sHttpError` catch keep treating only real upstream
// responses as upstream. Routes map `status` directly: 400 = the id is not a registered
// cluster (caller error), 503 = registered but its credentials/endpoint are not usable
// (operator error). Messages carry the cluster id only — never env var names or values.
// Cost: callers that swallow all errors must rethrow this one (getNamespaces does).
// Escape hatch: none intended; falling back to the primary cluster is the leak this
// type exists to prevent.
// `malformed` (360-S2) = the id is not even a valid cluster id; `unknown` = valid but not registered.
// Both are 400 so callers/clients keep one contract; only the message differs.
export type K8sClusterErrorKind = "malformed" | "unknown" | "unconfigured"

export class K8sClusterContextError extends Error {
  readonly status: 400 | 503
  constructor(public readonly kind: K8sClusterErrorKind, public readonly clusterId: string, detail: string) {
    super(`K8s cluster '${clusterId}': ${detail}`)
    this.name = "K8sClusterContextError"
    this.status = kind === "unconfigured" ? 503 : 400
  }
}

// D-READER-UNAVAILABLE (360): the cluster-aware list readers (getRbacBindings, getClusterRoles,
// getRoles, getCertificates, getKyvernoPolicies) used to turn ANY read failure (401/403/5xx,
// network, a half-failed fan-out) into `[]`, and the first two cached it, so a broken credential
// read as "no bindings/policies". They now throw this typed error instead and never cache the
// failure; an API answer that is genuinely empty still returns (and caches) `[]`. Routes map it
// to 503. The message carries the reader name and cluster id only, never upstream text.
// Cost: callers that rendered an empty list on failure now see an error (primary included).
// Escape hatch: none intended; an empty list must mean "the API said empty".
export class K8sReaderUnavailableError extends Error {
  constructor(
    public readonly reader: string,
    public readonly clusterId: string,
    /** HTTP status of the failed upstream read; absent for network/parse failures. */
    public readonly upstreamStatus?: number,
  ) {
    super(`K8s reader '${reader}' unavailable on cluster '${clusterId}'${upstreamStatus ? ` (upstream ${upstreamStatus})` : ""}`)
    this.name = "K8sReaderUnavailableError"
  }
}

function readerFailure(err: unknown, reader: string, clusterId: string | undefined): never {
  if (err instanceof K8sClusterContextError || err instanceof K8sReaderUnavailableError) throw err
  throw new K8sReaderUnavailableError(reader, clusterId ?? DEFAULT_CLUSTER_ID, err instanceof K8sHttpError ? err.status : undefined)
}

// D-NOT-INSTALLED (360): a CRD-backed reader (cert-manager, Kyverno) returns [] only when the API group is
// PROVEN absent. A bare 404 on the resource path is not proof (wrong API server URL, a proxy 404 would read as
// "not installed" and be cached). On a 404 we probe the group discovery endpoint /apis/<group>: only a 404 whose
// body is a Kubernetes Status (kind Status, reason NotFound) means absent. A body-less 404, a probe that succeeds
// (group exists, so the resource 404 is unexplained) or any other probe failure throws, and the caller turns it
// into K8sReaderUnavailableError. Cost: one extra GET only on the 404 path. Escape hatch: none; "not installed"
// must be positively shown. Absent results are cached with a short TTL (NOT_INSTALLED_TTL_SECONDS) so a later
// install becomes visible quickly.
const NOT_INSTALLED_TTL_SECONDS = 30

async function emptyIfNotInstalled<T extends { items: unknown[] }>(
  group: string,
  p: Promise<T>,
  clusterId: string | undefined,
): Promise<T | { items: []; notInstalled: true }> {
  try {
    return await p
  } catch (err) {
    if (!(err instanceof K8sHttpError) || err.status !== 404) throw err
    try {
      await k8sFetch<unknown>(`/apis/${group}`, undefined, undefined, clusterId)
    } catch (probeErr) {
      if (probeErr instanceof K8sHttpError && probeErr.status === 404 && isNotFoundStatus(probeErr.body)) {
        return { items: [] as [], notInstalled: true }
      }
    }
    throw err
  }
}

function isNotFoundStatus(body: string | undefined): boolean {
  if (!body) return false
  try {
    const status = JSON.parse(body) as { kind?: unknown; reason?: unknown }
    return status.kind === "Status" && status.reason === "NotFound"
  } catch {
    return false
  }
}

interface K8sTarget {
  apiServer: string
  authHeaders: () => Record<string, string>
  /** Called once after a 401 so a rotated token is re-read; absent when the credential is static. */
  onUnauthorized?: () => void
  /** 360-S2: this cluster's own PEM CA; when set the request goes through clusterFetch (sole trust anchor). */
  ca?: string
}

function isDefaultCluster(clusterId: string | undefined): boolean {
  return clusterId === undefined || clusterId === DEFAULT_CLUSTER_ID
}

// The pre-360 behavior, untouched: process-global API server + projected token file.
function defaultTarget(): K8sTarget {
  const apiServer = getK8sApiServer()
  return { apiServer, authHeaders: () => authHeaders(apiServer), onUnauthorized: invalidateK8sBearerToken }
}

// D-CLUSTER-RESOLVE (360-S1): resolution fails closed at every step and never falls back
// to defaultTarget(). Reason: a silent fallback would send cluster B's request (and the
// primary SA token) to cluster A. Credentials are re-read from the registry's refs on
// every call, so rotating one cluster's env/secret never touches another. Cost: one
// registry lookup per call (FileClusterStore caches the file). Token + HTTPS are
// mandatory in production; plain http:// is accepted only outside production so local
// mock API servers work. File-mounted token/CA refs: see cluster-credential-files.ts (S2).
async function resolveClusterTarget(clusterId: string): Promise<K8sTarget> {
  if (!isValidClusterId(clusterId)) {
    throw new K8sClusterContextError("malformed", clusterId, "not a valid cluster id")
  }
  const cluster = await getCluster(clusterId)
  if (!cluster) throw new K8sClusterContextError("unknown", clusterId, "not registered")
  const credentials = resolveClusterCredentials(cluster)
  if (!credentials) throw new K8sClusterContextError("unconfigured", clusterId, "API server is not configured")
  if (credentials.token.length === 0) {
    throw new K8sClusterContextError("unconfigured", clusterId, "credential token is missing")
  }
  if (process.env.NODE_ENV === "production" && !credentials.apiServer.startsWith("https://")) {
    throw new K8sClusterContextError("unconfigured", clusterId, "API server must use https:// in production")
  }
  // Same rule as the default path: http:// (kubectl proxy / local mock) never carries a Bearer.
  const secure = credentials.apiServer.startsWith("https://")
  const headers: Record<string, string> = secure ? { Authorization: `Bearer ${credentials.token}` } : {}
  // D-CRED-FILES (360-S2): a file-mounted token is re-read per header build, so the
  // single 401 retry in k8sFetch picks up a token rotated mid-request.
  const rotating = Boolean(cluster.credentialRef.tokenFile)
  return {
    apiServer: credentials.apiServer,
    authHeaders: rotating
      ? (): Record<string, string> => {
          if (!secure) return {}
          // A failed re-read during rotation (token or CA) is "unconfigured", never an empty Bearer.
          const fresh = resolveClusterCredentials(cluster)
          if (!fresh || fresh.token.length === 0) {
            throw new K8sClusterContextError("unconfigured", clusterId, "credential could not be re-read")
          }
          return { Authorization: `Bearer ${fresh.token}` }
        }
      : () => headers,
    ...(rotating ? { onUnauthorized: () => undefined } : {}),
    ...(credentials.ca ? { ca: credentials.ca } : {}),
  }
}

// Throws the typed error for a non-default cluster that cannot be resolved; a no-op for the
// default. Callers that read a cache BEFORE k8sFetch use it so a de-registered or
// unconfigured cluster can never be answered from a stale entry.
export async function assertClusterResolvable(clusterId: string | undefined): Promise<void> {
  if (!isDefaultCluster(clusterId)) await resolveClusterTarget(clusterId as string)
}

// `clusterId` is the lowest-layer cluster selector (360-S1). Absent or DEFAULT_CLUSTER_ID
// keeps the exact global behavior, so the ~55 existing call sites are unchanged.
async function k8sFetch<T>(path: string, init?: RequestInit, retry?: RetryOptions, clusterId?: string): Promise<T> {
  const target = isDefaultCluster(clusterId) ? defaultTarget() : await resolveClusterTarget(clusterId as string)
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
    ...target.authHeaders(),
    ...(init?.headers as Record<string, string> | undefined),
  }
  const url = `${target.apiServer}${path}`
  // Large cluster list pages can exceed the shared client's short default.
  const request = (requestHeaders: Record<string, string>) => target.ca
    ? clusterFetch(url, { ...init, headers: requestHeaders }, { ca: target.ca, timeoutMs: 60_000 })
    : fetchWithPolicy(
      url,
      { ...init, headers: requestHeaders },
      { ...K8S_POLICY, ...(retry ? { retry } : {}), timeoutMs: 60_000 },
    )
  let res = await request(headers)
  if (res.status === 401 && target.onUnauthorized) {
    // Cached token may have rotated or expired underneath us — re-read the
    // projected token file once and retry before giving up.
    target.onUnauthorized()
    res = await request({ ...headers, ...target.authHeaders() })
  }
  if (res.status === 401 || res.status === 403) throw new K8sCredentialError(res.status, path)
  // 404 only: keep the body so emptyIfNotInstalled can tell a Kubernetes NotFound Status from a proxy 404.
  if (res.status === 404) throw new K8sHttpError(404, path, await readTextWithPolicy(res).catch(() => undefined))
  if (!res.ok) throw new K8sHttpError(res.status, path)
  return readJsonWithPolicy<T>(res)
}

// D2: expose only a PVC GET; callers lose arbitrary request access and can
// add separate resource helpers when another Kubernetes read is required.
export async function getPersistentVolumeClaim(namespace: string, name: string): Promise<unknown> {
  return k8sFetch<unknown>(
    `/api/v1/namespaces/${encodeURIComponent(namespace)}/persistentvolumeclaims/${encodeURIComponent(name)}`,
    { method: "GET" },
  )
}

// D3: keep StorageClass access GET-only; arbitrary operations remain private.
// Add a separate helper if another resource contract is required.
export async function getStorageClass(name: string): Promise<unknown> {
  return k8sFetch<unknown>(
    `/apis/storage.k8s.io/v1/storageclasses/${encodeURIComponent(name)}`,
    { method: "GET" },
  )
}

// D4: bounded ResourceQuota GET only; incomplete lists cost evidence at the
// caller. Add pagination separately if complete larger lists become necessary.
export async function getResourceQuotas(namespace: string): Promise<unknown> {
  return k8sFetch<unknown>(
    `/api/v1/namespaces/${encodeURIComponent(namespace)}/resourcequotas?limit=100`,
    { method: "GET" },
  )
}

// D-368-LIMITRANGE-READ: bounded LimitRange GET only, same shape as
// getResourceQuotas; a truncated list (metadata.continue) costs evidence at the
// caller. RBAC: narwhal-portal-k8s.yaml (D-LIVE-LIMITRANGES) grants get/list.
export async function getLimitRanges(namespace: string): Promise<unknown> {
  return k8sFetch<unknown>(
    `/api/v1/namespaces/${encodeURIComponent(namespace)}/limitranges?limit=100`,
    { method: "GET" },
  )
}

// --- Bounded/paginated list helper (portal#52) ---
//
// A plain k8sFetch("/api/v1/pods") on a large cluster returns every pod in one
// response with no server-side cap — the Kubernetes API happily returns
// everything if `limit` is omitted. listBounded enforces a server-side `limit`
// and follows metadata.continue up to a hard maxPages, so a caller either gets
// the complete list (the common case) or an explicitly truncated one — never a
// silent full cluster dump.

interface K8sListMetadata {
  continue?: string
}

interface K8sListResponse<T> {
  metadata?: K8sListMetadata
  items: T[]
}

export interface BoundedList<T> {
  items: T[]
  /** true if maxPages was hit before metadata.continue ran out — the list is incomplete. */
  truncated: boolean
  /** Why the list is incomplete; set whenever `truncated` is true. */
  reason?: "max-pages" | "expired" | "error"
  pages: number
}

export interface ListBoundedOptions {
  /** Server-side page size (Kubernetes `limit` query param). */
  limit?: number
  /** Hard cap on continue-token follows, independent of cluster size. */
  maxPages?: number
  labelSelector?: string
  fieldSelector?: string
  /**
   * D-LIST-RETRY (#505): per-page retry of 429/502/503/504 via the shared
   * http-client policy (honours Retry-After, jittered backoff). Off by default:
   * other callers stay single-shot (see K8S_POLICY).
   */
  pageRetry?: RetryOptions
  /**
   * D-LIST-PARTIAL (#505): when a page fails with a retryable status (429/5xx)
   * after items were already collected, return them as truncated (reason
   * "error") instead of throwing. Off by default. A failure on page 1 still throws.
   */
  partialOnError?: boolean
  /** 360-S1: registered cluster to list against; absent = DEFAULT_CLUSTER_ID (global behavior). */
  clusterId?: string
}

// D-LIST-PAGE-378: 200 per page (was 500) keeps a pod page (~19.5 KB/pod, ~3.9 MB) under
// the 8 MiB fetchWithPolicy cap. Every caller's item ceiling (page size x maxPages) is
// unchanged: the default 20 -> 50 pages, and each explicit maxPages is scaled by 2.5
// (events 10 -> 25, cluster-wide pods 40 -> 100).
export const DEFAULT_LIST_LIMIT = 200
export const DEFAULT_LIST_MAX_PAGES = 50

/**
 * Fetches `path` (a base list path with no query string, e.g. "/api/v1/pods" or
 * "/api/v1/namespaces/foo/pods") page by page, following `metadata.continue`
 * until the list is exhausted or `maxPages` is reached.
 *
 * A `continue` token can expire mid-pagination (etcd compacts the watch
 * history it points into), which the API server reports as 410 Gone. On a
 * 410, the whole list is restarted from scratch once (a fresh token is only
 * valid against a resourceVersion the server still holds). If the restart
 * also hits a 410, the items already collected are returned as an explicit
 * partial result (`truncated: true`) instead of throwing.
 */
export async function listBounded<T>(path: string, opts: ListBoundedOptions = {}): Promise<BoundedList<T>> {
  const limit = opts.limit ?? DEFAULT_LIST_LIMIT
  const maxPages = opts.maxPages ?? DEFAULT_LIST_MAX_PAGES
  // D9: Kubernetes limit=0 means unbounded; zero/NaN page budgets otherwise
  // return a misleading complete empty list. Cost: reject invalid caller
  // options before IO; valid explicitly bounded overrides remain supported.
  for (const [name, value] of [["limit", limit], ["maxPages", maxPages]] as const) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new RangeError(`${name} must be a positive safe integer`)
    }
  }

  const fetchPages = async (): Promise<BoundedList<T>> => {
    const items: T[] = []
    let continueToken: string | undefined
    let pages = 0
    let truncated = false
    let reason: BoundedList<T>["reason"]

    while (pages < maxPages) {
      const params = new URLSearchParams()
      params.set("limit", String(limit))
      if (opts.labelSelector) params.set("labelSelector", opts.labelSelector)
      if (opts.fieldSelector) params.set("fieldSelector", opts.fieldSelector)
      if (continueToken) params.set("continue", continueToken)

      const sep = path.includes("?") ? "&" : "?"
      try {
        const data = await k8sFetch<K8sListResponse<T>>(`${path}${sep}${params.toString()}`, undefined, opts.pageRetry, opts.clusterId)
        if (!data || !Array.isArray(data.items) || data.items.length > limit
          || (data.metadata !== undefined && (data.metadata === null || typeof data.metadata !== "object" || Array.isArray(data.metadata)))
          || (data.metadata?.continue !== undefined && typeof data.metadata.continue !== "string")) {
          throw new Error("K8s API invalid list response")
        }
        items.push(...data.items)
        pages++

        continueToken = data.metadata?.continue
        if (!continueToken) break
        if (pages >= maxPages) {
          // More pages exist (continue is set) but we hit the hard cap — the list is incomplete.
          truncated = true
          reason = "max-pages"
        }
      } catch (err) {
        if (err instanceof K8sHttpError && err.status === 410) {
          // Signal the caller to restart; distinguish "expired mid-pagination"
          // (items + pages collected so far) from other failures, which just propagate.
          throw new ListBoundedGoneError<T>(items, pages)
        }
        if (opts.partialOnError && items.length > 0 && err instanceof K8sHttpError
          && (err.status === 429 || err.status >= 500)) {
          return { items, truncated: true, reason: "error", pages }
        }
        throw err
      }
    }

    return { items, truncated, reason, pages }
  }

  try {
    return await fetchPages()
  } catch (err) {
    if (!(err instanceof ListBoundedGoneError)) throw err
    try {
      return await fetchPages()
    } catch (retryErr) {
      if (!(retryErr instanceof ListBoundedGoneError)) throw retryErr
      // Expired again on the restart — report what we have (including pages
      // actually collected during the restart) rather than fail the caller.
      const gone = retryErr as ListBoundedGoneError<T>
      return { items: gone.items, truncated: true, reason: "expired", pages: gone.pages }
    }
  }
}

/** Internal signal from fetchPages: the continue token expired (410) mid-page. */
class ListBoundedGoneError<T> extends Error {
  constructor(public readonly items: T[], public readonly pages: number) {
    super("continue token expired (410 Gone)")
  }
}

/** Runs `fn` over `items` with at most `concurrency` in flight at once. */
export async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length)
  let cursor = 0
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    for (;;) {
      const i = cursor++
      if (i >= items.length) return
      results[i] = await fn(items[i])
    }
  })
  await Promise.all(workers)
  return results
}

// --- Live cluster config fetchers ---

interface RawConfigMap {
  metadata: { name: string; namespace: string }
  data?: Record<string, string>
}

async function getConfigMap(namespace: string, name: string): Promise<RawConfigMap | null> {
  try {
    assertK8sNamespace(namespace)
    assertK8sName(name, "configmap")
    return await k8sFetch<RawConfigMap>(
      `/api/v1/namespaces/${safeK8sSegment(namespace)}/configmaps/${safeK8sSegment(name)}`,
    )
  } catch {
    return null
  }
}

interface RawDaemonSet {
  spec: { template: { spec: { containers: Array<{ name: string; image: string }> } } }
}

async function getCiliumVersionFromDaemonSet(): Promise<string | null> {
  try {
    const ds = await k8sFetch<RawDaemonSet>("/apis/apps/v1/namespaces/kube-system/daemonsets/cilium")
    const agent = ds.spec.template.spec.containers.find((c) => c.name === "cilium-agent")
    if (!agent) return null
    // image format: "quay.io/cilium/cilium:v1.19.0@sha256:..." or "quay.io/cilium/cilium:v1.19.0"
    const tag = agent.image.split(":")[1]?.split("@")[0]
    return tag ?? null
  } catch {
    return null
  }
}

/** Pulls real Cilium config from the cluster; returns null if unreachable. */
export async function getLiveCniPlugin(): Promise<CniPluginInfo | null> {
  const cached = await cacheGet<CniPluginInfo>(cacheKeys.k8sCniPlugin())
  if (cached) return cached

  const [cm, version] = await Promise.all([
    getConfigMap("kube-system", "cilium-config"),
    getCiliumVersionFromDaemonSet(),
  ])
  if (!cm?.data) return null

  const d = cm.data
  const kpr = d["kube-proxy-replacement"]
  const info: CniPluginInfo = {
    name: "cilium",
    version: version ?? "unknown",
    mode: d["routing-mode"] ?? d["tunnel-protocol"] ?? (d["enable-bpf-masquerade"] === "true" ? "ebpf" : "native"),
    // Cilium 1.14+ uses string "true" / "partial" / "false"; pre-1.14 used "strict" / "probe" / "partial"
    kubeProxyReplacement: kpr === "true" || kpr === "strict" || kpr === "partial",
    hubbleEnabled: d["enable-hubble"] === "true",
    encryptionMode:
      d["enable-wireguard"] === "true" ? "wireguard" :
      d["enable-ipsec"] === "true" ? "ipsec" : "none",
    ipamMode: d["ipam"] ?? d["ipam-mode"] ?? "kubernetes",
    description: { ko: "eBPF 기반 CNI + kube-proxy 대체 (live from cilium-config)", en: "eBPF CNI + kube-proxy replacement (live from cilium-config)" },
    configHint: {
      location: "ConfigMap cilium-config (kube-system)",
      command: "kubectl -n kube-system edit cm cilium-config && kubectl -n kube-system rollout restart ds/cilium",
      autoApply: "kubectl",
    },
  }
  await cacheSet(cacheKeys.k8sCniPlugin(), info, cacheTtl("k8sCniPlugin"))
  return info
}

/** Fetches kubelet /configz and flattens relevant keys to KubeletConfigInfo. */
export async function getLiveKubeletConfig(nodeName: string): Promise<KubeletConfigInfo[] | null> {
  const cached = await cacheGet<KubeletConfigInfo[]>(cacheKeys.k8sKubeletConfig(nodeName))
  if (cached) return cached

  try {
    assertK8sNodeName(nodeName)
    const res = await k8sFetch<{ kubeletconfig: Record<string, unknown> }>(
      `/api/v1/nodes/${safeK8sSegment(nodeName)}/proxy/configz`,
    )
    const kc = res.kubeletconfig ?? {}
    const hint = (loc = "/var/lib/kubelet/config.yaml"): ConfigHint => ({
      location: loc,
      command: "kubectl edit kubeletconfigurations.node.k8s.io (via dynamic kubelet) OR sudo vi /var/lib/kubelet/config.yaml && systemctl restart kubelet",
      autoApply: "node-ssh",
    })
    const pick = (key: string, value: unknown, description: MaybeLocalized, impact: MaybeLocalized): KubeletConfigInfo => ({
      key,
      currentValue: String(value ?? "-"),
      recommendedValue: String(value ?? "-"),
      source: "kubelet-config",
      description,
      impact,
      configHint: hint(),
    })
    const out: KubeletConfigInfo[] = []
    if ("maxPods" in kc) out.push(pick("maxPods", kc.maxPods, { ko: "노드당 최대 Pod 수", en: "Max Pods per node" }, { ko: "Pod density 한계 및 스케줄링 여유", en: "Pod density cap and scheduling headroom" }))
    if ("cgroupDriver" in kc) out.push(pick("cgroupDriver", kc.cgroupDriver, { ko: "cgroup 드라이버", en: "cgroup driver" }, { ko: "kubelet/런타임 드라이버 일치 필수", en: "Must match kubelet and container runtime cgroup driver" }))
    if ("serializeImagePulls" in kc) out.push(pick("serializeImagePulls", kc.serializeImagePulls, { ko: "이미지 병렬 Pull 허용", en: "Parallel image pulls" }, { ko: "동시 다운로드로 파드 시작 속도 향상", en: "Concurrent downloads speed up pod startup" }))
    if (kc.evictionHard && typeof kc.evictionHard === "object") {
      const ev = kc.evictionHard as Record<string, string>
      if (ev["memory.available"]) out.push(pick("evictionHard.memory.available", ev["memory.available"], { ko: "메모리 부족 퇴거 임계값", en: "Memory eviction threshold" }, { ko: "OOM Kill 전 조기 퇴거", en: "Early eviction before OOM Kill" }))
      if (ev["nodefs.available"]) out.push(pick("evictionHard.nodefs.available", ev["nodefs.available"], { ko: "노드 파일시스템 여유 공간 퇴거 임계값", en: "Node filesystem eviction threshold" }, { ko: "디스크 고갈 전 파드 퇴거", en: "Evict pods before disk exhaustion" }))
    }
    if (kc.systemReserved && typeof kc.systemReserved === "object") {
      const sr = kc.systemReserved as Record<string, string>
      if (sr.cpu) out.push(pick("systemReserved.cpu", sr.cpu, { ko: "OS 시스템 프로세스용 예약 CPU", en: "Reserved CPU for OS system processes" }, { ko: "시스템 프로세스 CPU 기아 방지", en: "Prevent CPU starvation for system processes" }))
      if (sr.memory) out.push(pick("systemReserved.memory", sr.memory, { ko: "OS 시스템 프로세스용 예약 메모리", en: "Reserved memory for OS system processes" }, { ko: "시스템 OOM 방지", en: "Prevent system OOM" }))
    }
    if (kc.kubeReserved && typeof kc.kubeReserved === "object") {
      const kr = kc.kubeReserved as Record<string, string>
      if (kr.cpu) out.push(pick("kubeReserved.cpu", kr.cpu, { ko: "K8s 컴포넌트용 예약 CPU", en: "Reserved CPU for K8s components" }, { ko: "kubelet CPU 보장", en: "Guaranteed CPU for kubelet" }))
      if (kr.memory) out.push(pick("kubeReserved.memory", kr.memory, { ko: "K8s 컴포넌트용 예약 메모리", en: "Reserved memory for K8s components" }, { ko: "kubelet OOM 방지", en: "Prevent kubelet OOM" }))
    }
    if ("imageMinimumGCAge" in kc) out.push(pick("imageMinimumGCAge", kc.imageMinimumGCAge, { ko: "미사용 이미지 GC 최소 경과 시간", en: "Minimum age before unused image GC" }, { ko: "불필요한 이미지 즉시 삭제 방지", en: "Prevent immediate deletion of unused images" }))
    if ("registryPullQPS" in kc) out.push(pick("registryPullQPS", kc.registryPullQPS, { ko: "이미지 레지스트리 Pull QPS 한도", en: "Image registry pull QPS limit" }, { ko: "레지스트리 레이트리밋 초과 방지", en: "Prevent registry rate limit violations" }))

    if (out.length === 0) return null
    await cacheSet(cacheKeys.k8sKubeletConfig(nodeName), out, cacheTtl("k8sKubeletConfig"))
    return out
  } catch {
    return null
  }
}

// --- Namespace operations ---

export interface NamespaceInfo {
  name: string
  status: string
  labels: Record<string, string>
  createdAt: string
}

interface RawNamespace {
  metadata: { name: string; labels?: Record<string, string>; creationTimestamp: string }
  status: { phase: string }
}

function toNamespaceInfo(i: RawNamespace): NamespaceInfo {
  return {
    name: i.metadata.name,
    status: i.status.phase,
    labels: i.metadata.labels ?? {},
    createdAt: i.metadata.creationTimestamp,
  }
}

// D-CLUSTER-NS (360-S1): the namespace list feeds RBAC scope resolution, so it is the one
// helper that must be cluster-aware before any route is migrated (scope.ts passes the
// effective scope's clusterId). Cluster resolution happens BEFORE the cache read and its
// typed error is rethrown instead of the usual warn-and-return-[] — an unresolvable
// cluster must be a 400/503, not an "empty but valid" namespace list.
export async function getNamespaces(clusterId?: string): Promise<NamespaceInfo[]> {
  await assertClusterResolvable(clusterId)
  const cacheKey = isDefaultCluster(clusterId) ? cacheKeys.k8sNamespaces() : cacheKeys.k8sNamespacesForCluster(clusterId as string)
  const cacheName = isDefaultCluster(clusterId) ? "k8sNamespaces" : "k8sNamespacesForCluster"
  const cached = await cacheGet<NamespaceInfo[]>(cacheKey)
  if (cached) return cached
  try {
    const { items, truncated } = await listBounded<RawNamespace>("/api/v1/namespaces", { clusterId })
    if (truncated) {
      // Namespace count is the one list that feeds RBAC scope resolution (scope.ts) —
      // a silently truncated result would deny access to real namespaces that just
      // didn't fit in DEFAULT_LIST_MAX_PAGES pages, so this is loud rather than a
      // generic fetch-failed warning.
      console.warn(`[k8s] Namespaces list truncated after ${DEFAULT_LIST_MAX_PAGES} pages — some namespaces are missing`)
    }
    const ns = items.map(toNamespaceInfo)
    await cacheSet(cacheKey, ns, cacheTtl(cacheName))
    return ns
  } catch (err) {
    if (err instanceof K8sClusterContextError) throw err
    console.warn("[k8s] Namespaces fetch failed:", (err as Error).message)
    return []
  }
}

// portal#52: below this many namespaces, N individual GETs (fanned out with a
// concurrency cap) cost less than one paginated cluster-wide LIST plus an
// in-memory filter — and it means a scoped caller's request never causes the
// portal to fetch namespaces outside their scope at all, cluster-wide LIST
// included. Above the threshold the per-request overhead of N round trips
// outweighs the saving, so it falls back to the (cached, bounded) cluster-wide
// list. 20 is a starting point, not a measured value — most teams here own a
// handful of namespaces; revisit with real fan-out latency numbers if that
// changes (see issue #52's "load fixtures" follow-up).
export const SMALL_SCOPE_NAMESPACE_THRESHOLD = 20
const NAMESPACE_FANOUT_CONCURRENCY = 10

/**
 * Namespace list for one caller's effective scope. When the scope names a small,
 * bounded set of namespaces, fetches each directly instead of the cluster-wide
 * LIST (getNamespaces) + in-memory filter that /api/namespaces used before.
 */
export async function getNamespacesForScope(scope: {
  all: boolean
  namespaces: Set<string>
  /** 360-S1: EffectiveScope.clusterId; absent = DEFAULT_CLUSTER_ID. */
  clusterId?: string
}): Promise<NamespaceInfo[]> {
  const clusterId = scope.clusterId
  if (scope.all) return getNamespaces(clusterId)

  const names = Array.from(scope.namespaces)
  if (names.length === 0 || names.length > SMALL_SCOPE_NAMESPACE_THRESHOLD) {
    const all = await getNamespaces(clusterId)
    return all.filter((ns) => scope.namespaces.has(ns.name))
  }

  await assertClusterResolvable(clusterId)
  const results = await mapWithConcurrency(names, NAMESPACE_FANOUT_CONCURRENCY, async (name): Promise<NamespaceInfo | null> => {
    try {
      assertK8sNamespace(name)
      const raw = await k8sFetch<RawNamespace>(`/api/v1/namespaces/${safeK8sSegment(name)}`, undefined, undefined, clusterId)
      return toNamespaceInfo(raw)
    } catch (err) {
      if (err instanceof K8sClusterContextError) throw err
      console.warn(`[k8s] Namespace fetch failed for ${name}:`, (err as Error).message)
      return null
    }
  })
  return results.filter((r): r is NamespaceInfo => r !== null)
}

// createNamespace was removed with the switch to the pull-request flow.
//
// It POSTed to /api/v1/namespaces with the portal's ServiceAccount, which has
// `namespaces: [get, list, watch]` — so it returned 403 in every deployed cluster and
// the self-service form had never worked. Requests now go through Gitea
// (src/lib/gitea.ts) and a reviewed merge. Do not reinstate this: the 403 is the
// permission set behaving correctly, not a bug to widen around.

// --- RBAC operations ---

export interface RbacBinding {
  name: string
  namespace: string | null
  scope: "cluster" | "namespace"
  roleRef: { kind: string; name: string }
  subjects: Array<{ kind: string; name: string; namespace?: string }>
}

// 360-S4: `clusterId` (absent = DEFAULT_CLUSTER_ID, unchanged) selects the cluster; it is resolved
// BEFORE the cache read so an unknown/unconfigured cluster is a typed 400/503, never a stale hit.
export async function getRbacBindings(clusterId?: string): Promise<RbacBinding[]> {
  await assertClusterResolvable(clusterId)
  const cacheKey = isDefaultCluster(clusterId) ? cacheKeys.k8sRbac() : cacheKeys.k8sRbacForCluster(clusterId as string)
  const cacheName = isDefaultCluster(clusterId) ? "k8sRbac" : "k8sRbacForCluster"
  const cached = await cacheGet<RbacBinding[]>(cacheKey)
  if (cached) return cached
  try {
    const [cluster, namespaced] = await Promise.all([
      listBounded<{ metadata: { name: string }; roleRef: { kind: string; name: string }; subjects?: Array<{ kind: string; name: string; namespace?: string }> }>("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", { clusterId }),
      listBounded<{ metadata: { name: string; namespace: string }; roleRef: { kind: string; name: string }; subjects?: Array<{ kind: string; name: string; namespace?: string }> }>("/apis/rbac.authorization.k8s.io/v1/rolebindings", { clusterId }),
    ])
    const bindings: RbacBinding[] = []
    if (cluster.truncated) console.warn("[k8s] ClusterRoleBindings list truncated — some bindings are missing")
    for (const i of cluster.items) {
      bindings.push({ name: i.metadata.name, namespace: null, scope: "cluster", roleRef: i.roleRef, subjects: i.subjects ?? [] })
    }
    if (namespaced.truncated) console.warn("[k8s] RoleBindings list truncated — some bindings are missing")
    for (const i of namespaced.items) {
      bindings.push({ name: i.metadata.name, namespace: i.metadata.namespace, scope: "namespace", roleRef: i.roleRef, subjects: i.subjects ?? [] })
    }
    await cacheSet(cacheKey, bindings, cacheTtl(cacheName))
    return bindings
  } catch (err) {
    console.warn("[k8s] RBAC fetch failed:", (err as Error).message)
    return readerFailure(err, "getRbacBindings", clusterId)
  }
}

// --- Resource usage ---

export interface NamespaceResourceUsage {
  namespace: string
  cpuRequests: string
  cpuLimits: string
  memoryRequests: string
  memoryLimits: string
  podCount: number
}

// --- Cert renewal ---

// portal#35: renewCertificate used to swallow assertK8sName/assertK8sNamespace
// failures into the same bare `false` as a transient PATCH failure, so the
// route couldn't tell "caller gave us a bad name/namespace" (400) apart from
// "the renewal call itself failed" (500, safe to retry). Validation errors now
// propagate — the route catches ValidationError the same way other mutation
// routes do (e.g. PATCH /api/settings/users/[pk]).
// D-CERT-RENEW-ISSUING: renewal triggers re-issuance the way `cmctl renew` does
// (cert-manager/cmctl pkg/renew/renew.go, v2.6.2, against cert-manager v1.20.x):
// set the `Issuing` condition (reason ManuallyTriggered) on the status subresource
// and cert-manager's issuing controller does the rest. cmctl GETs the Certificate,
// upserts the condition via apiutil.SetCertificateCondition and calls UpdateStatus
// (PUT .../status), so the other conditions survive and a stale resourceVersion
// yields 409 instead of a clobber. Never PATCH spec.renewBefore: the webhook
// rejects <5m, it would not trigger renewal, and GitOps selfHeal reverts spec drift.
// Cost (D-CERT-RENEW-NS, #562): `update` on certificates/status is a namespaced Role +
// RoleBinding in each namespace holding Certificates (devtools, platform-system, storage),
// not cluster-wide; a Certificate in another namespace renews 403 until a Role is added there.
// Escape hatch: drop the Roles; the route then answers 403 and renewal falls back to `cmctl renew`.
// Failures propagate as K8sHttpError (status preserved) for the route to map.
interface RenewableCertificate {
  metadata: { generation?: number }
  status?: { conditions?: Array<Record<string, unknown>> }
}

export async function renewCertificate(name: string, namespace: string): Promise<void> {
  assertK8sNamespace(namespace)
  assertK8sName(name, "certificate")
  const path = `/apis/cert-manager.io/v1/namespaces/${safeK8sSegment(namespace)}/certificates/${safeK8sSegment(name)}`
  try {
    for (let attempt = 0; ; attempt++) {
      const crt = await k8sFetch<RenewableCertificate>(path)
      const current = crt.status?.conditions ?? []
      const existing = current.find((c) => c.type === "Issuing")
      const issuing = {
        type: "Issuing",
        status: "True",
        reason: "ManuallyTriggered",
        message: "Certificate re-issuance manually triggered by narwhal-portal",
        observedGeneration: crt.metadata.generation ?? 0,
        // cmctl keeps lastTransitionTime when the condition status did not change.
        lastTransitionTime: existing?.status === "True" && existing.lastTransitionTime
          ? existing.lastTransitionTime
          : new Date().toISOString(),
      }
      const conditions = existing ? current.map((c) => (c === existing ? issuing : c)) : [...current, issuing]
      try {
        await k8sFetch(`${path}/status`, {
          method: "PUT",
          body: JSON.stringify({ ...crt, status: { ...crt.status, conditions } }),
        })
        return
      } catch (err) {
        // 409: resourceVersion moved under us (cert-manager wrote status); re-read once.
        if (err instanceof K8sHttpError && err.status === 409 && attempt < 1) continue
        throw err
      }
    }
  } catch (err) {
    // Status and path only — never the request/response body or the token.
    console.warn("[k8s] Certificate renew failed:", (err as Error).message)
    throw err
  }
}

// --- Events ---

export interface K8sEvent {
  type: string
  reason: string
  message: string
  namespace: string
  involvedObject: { kind: string; name: string; namespace?: string }
  lastTimestamp: string | null
  firstTimestamp: string | null
  count?: number
  reportingComponent?: string
  source?: { component?: string; host?: string }
}

interface RawEvent {
  type: string
  reason: string
  message: string
  metadata: { namespace: string }
  involvedObject: { kind: string; name: string }
  lastTimestamp: string | null
  firstTimestamp: string | null
  // Event *producer* identifiers (portal#16) — the component that reported the
  // event, never a user/API-actor identity. Kept distinct from anything that
  // could be mistaken for `user.username` in real Kubernetes Audit records.
  reportingComponent?: string
  source?: { component?: string; host?: string }
}

// D-LIST-PAGE-378: 25 pages x 200 = 5,000 events, the same ceiling as 10 x 500.
const EVENTS_MAX_PAGES = 25

export async function getEvents(namespace?: string): Promise<K8sEvent[]> {
  if (namespace !== undefined) assertK8sNamespace(namespace)
  const path = namespace
    ? `/api/v1/namespaces/${safeK8sSegment(namespace)}/events`
    : "/api/v1/events"
  const cacheKey = cacheKeys.k8sEventsAll(namespace)
  const cached = await cacheGet<K8sEvent[]>(cacheKey)
  if (cached) return cached
  try {
    // A specific namespace's events are already scoped; the cluster-wide branch
    // (namespace undefined, e.g. /api/governance/audit) previously took a fixed
    // `?limit=100` with no continue-following, silently hiding anything past the
    // first page. listBounded follows continue so the cap is explicit instead.
    const { items, truncated } = await listBounded<RawEvent>(path, namespace ? undefined : { maxPages: EVENTS_MAX_PAGES })
    if (truncated) console.warn(`[k8s] Events list truncated for ${namespace ?? "cluster-wide"} — some events are missing`)
    const events = items.map((i) => ({
      type: i.type,
      reason: i.reason,
      message: i.message,
      namespace: i.metadata.namespace,
      involvedObject: i.involvedObject,
      lastTimestamp: i.lastTimestamp,
      firstTimestamp: i.firstTimestamp,
      reportingComponent: i.reportingComponent,
      source: i.source,
    }))
    await cacheSet(cacheKey, events, cacheTtl("k8sEventsAll"))
    return events
  } catch {
    return []
  }
}

export async function getEventsBounded(): Promise<{ items: K8sEvent[]; truncated: boolean }> {
  try {
    const { items, truncated } = await listBounded<RawEvent>("/api/v1/events", { maxPages: EVENTS_MAX_PAGES })
    return {
      items: items.map((i) => ({
        type: i.type,
        reason: i.reason,
        message: i.message,
        namespace: i.metadata.namespace,
        involvedObject: i.involvedObject,
        lastTimestamp: i.lastTimestamp,
        firstTimestamp: i.firstTimestamp,
        reportingComponent: i.reportingComponent,
        source: i.source,
      })),
      truncated,
    }
  } catch {
    return { items: [], truncated: false }
  }
}

export interface Certificate {
  name: string
  namespace: string
  ready: boolean
  issuing: boolean
  revision: number | null
  notAfter: string | null
  notBefore: string | null
  dnsNames: string[]
  issuer: string
  renewalTime: string | null
}

interface RawCertificate {
  metadata: { name: string; namespace: string }
  spec: {
    dnsNames?: string[]
    issuerRef?: { name: string; kind: string }
  }
  status?: {
    conditions?: Array<{ type: string; status: string }>
    revision?: number
    notAfter?: string
    notBefore?: string
    renewalTime?: string
  }
}

interface CertificateList {
  items: RawCertificate[]
}

function mapCertificate(item: RawCertificate): Certificate {
  const revision = item.status?.revision
  return {
    name: item.metadata.name,
    namespace: item.metadata.namespace,
    ready: item.status?.conditions?.some((c) => c.type === "Ready" && c.status === "True") ?? false,
    issuing: item.status?.conditions?.some((c) => c.type === "Issuing" && c.status === "True") ?? false,
    revision: typeof revision === "number" && Number.isFinite(revision) ? revision : null,
    notAfter: item.status?.notAfter ?? null,
    notBefore: item.status?.notBefore ?? null,
    dnsNames: item.spec.dnsNames ?? [],
    issuer: item.spec.issuerRef?.name ?? "unknown",
    renewalTime: item.status?.renewalTime ?? null,
  }
}

// 360-S4: `clusterId` as on getRbacBindings (resolved before the cache read; default unchanged).
export async function getCertificates(clusterId?: string): Promise<Certificate[]> {
  await assertClusterResolvable(clusterId)
  const cacheKey = isDefaultCluster(clusterId) ? cacheKeys.k8sCerts() : cacheKeys.k8sCertsForCluster(clusterId as string)
  const cacheName = isDefaultCluster(clusterId) ? "k8sCerts" : "k8sCertsForCluster"
  const cached = await cacheGet<Certificate[]>(cacheKey)
  if (cached) return cached

  try {
    const data = await emptyIfNotInstalled("cert-manager.io", k8sFetch<CertificateList>("/apis/cert-manager.io/v1/certificates", undefined, undefined, clusterId), clusterId)
    const certs = data.items.map(mapCertificate)
    // A proven-absent group is cached briefly (D-NOT-INSTALLED) so a later install is not hidden for the full TTL.
    const ttl = "notInstalled" in data ? Math.min(cacheTtl(cacheName), NOT_INSTALLED_TTL_SECONDS) : cacheTtl(cacheName)
    await cacheSet(cacheKey, certs, ttl)
    return certs
  } catch (err) {
    console.warn("[k8s] Certificates fetch failed:", (err as Error).message)
    return readerFailure(err, "getCertificates", clusterId)
  }
}

// portal#35: single, always-uncached fetch of one Certificate — used to check
// renewal eligibility (the target must exist) before mutating, and again
// afterward as the post-renewal read-back so "success" reflects the object's
// actual state, not just that the PATCH call returned 2xx. Returns `null` for
// "not found" (404) so the route can 404 rather than 500.
export async function getCertificate(name: string, namespace: string): Promise<Certificate | null> {
  assertK8sNamespace(namespace)
  assertK8sName(name, "certificate")
  try {
    const item = await k8sFetch<RawCertificate>(
      `/apis/cert-manager.io/v1/namespaces/${safeK8sSegment(namespace)}/certificates/${safeK8sSegment(name)}`,
    )
    return mapCertificate(item)
  } catch (err) {
    if ((err as Error).message.includes("K8s API 404")) return null
    throw err
  }
}

// portal#35: getCertificates() caches the full list for 60s — a renewal that
// just mutated one certificate must not be masked by that cache serving the
// pre-renewal snapshot back to the next GET /api/settings/certs.
export async function invalidateCertificatesCache(): Promise<void> {
  await cacheDel(cacheKeys.k8sCerts())
}

export interface KyvernoRule {
  name: string
  type: string
  /** validate.message, truncated; null when the rule has none. */
  message: string | null
  /** Kyverno 1.13+ per-rule validate.failureAction; null when unset. */
  failureAction: string | null
  matchKinds: string[]
  excludeKinds: string[]
  excludeNamespaces: string[]
}

export interface KyvernoPolicy {
  name: string
  namespace: string | null
  scope: "cluster" | "namespace"
  background: boolean
  /** spec.validationFailureAction, else the rules' failureAction ("Mixed" when they differ), else "Audit". */
  validationFailureAction: string
  /** Effective enforcement accounting for spec.admission, overrides, and rule-level actions. */
  effectiveEnforcement?: "Enforce" | "Audit" | "Mixed" | "Disabled"
  /** True when the policy has at least one validate or verifyImages rule. */
  hasValidateOrVerifyRules?: boolean
  /** Canonical spec SHA-256 digest (after stripping only documented Kyverno admission defaults). */
  specSha256?: string
  /** True when policy-level or rule-level failureAction overrides are present. */
  hasOverrides?: boolean
  ready: boolean
  rulesCount: number
  rules: KyvernoRule[]
  // policies.kyverno.io/* annotations; null when absent.
  title: string | null
  description: string | null
  category: string | null
  severity: string | null
}

interface PolicyResourceFilter {
  kinds?: string[]
  namespaces?: string[]
}
interface PolicyMatchBlock {
  resources?: PolicyResourceFilter
  any?: Array<{ resources?: PolicyResourceFilter }>
  all?: Array<{ resources?: PolicyResourceFilter }>
}

interface PolicyItem {
  /** Set on CEL policies projected by celPolicyAsLegacy: the object the baseline digest is computed from. */
  rawSource?: unknown
  metadata: { name: string; namespace?: string; annotations?: Record<string, string> }
  spec: {
    admission?: boolean
    background?: boolean
    validationFailureAction?: string
    failureAction?: string
    validationFailureActionOverrides?: Array<{ action?: string }>
    failureActionOverrides?: Array<{ action?: string }>
    rules?: Array<{
      name: string
      match?: PolicyMatchBlock
      exclude?: PolicyMatchBlock
      failureAction?: string
      validationFailureAction?: string
      validationActions?: string[]
      validate?: {
        message?: string
        failureAction?: string
        validationFailureAction?: string
        validationActions?: string[]
        failureActionOverrides?: Array<{ action?: string }>
      }
      mutate?: unknown
      generate?: unknown
      verifyImages?: Array<{
        failureAction?: string
        validationFailureAction?: string
        validationActions?: string[]
        failureActionOverrides?: Array<{ action?: string }>
      }>
    }>
  }
  status?: {
    conditions?: Array<{ type: string; status: string }>
  }
}

interface PolicyList {
  items: PolicyItem[]
}

const MAX_POLICY_TEXT = 2000

// match/exclude come as legacy `resources`, or `any`/`all` lists of them.
function filterResources(block?: PolicyMatchBlock): PolicyResourceFilter[] {
  if (!block) return []
  return [block.resources, ...(block.any ?? []).map((f) => f.resources), ...(block.all ?? []).map((f) => f.resources)]
    .filter((r): r is PolicyResourceFilter => !!r)
}

function uniq(values: string[]): string[] {
  return [...new Set(values)]
}

function annotation(item: PolicyItem, key: string): string | null {
  const v = item.metadata.annotations?.[`policies.kyverno.io/${key}`]?.trim()
  return v ? v.slice(0, MAX_POLICY_TEXT) : null
}

function normalizeKyvernoActionToken(raw: string | undefined): "Enforce" | "Audit" | null {
  if (!raw) return null
  const lower = raw.trim().toLowerCase()
  if (lower === "enforce" || lower === "deny") return "Enforce"
  if (lower === "audit") return "Audit"
  return null
}

function hasAuditOverrideList(overrides: Array<{ action?: string }> | undefined): boolean {
  return (overrides ?? []).some((o) => normalizeKyvernoActionToken(o.action) === "Audit")
}

export function mapPolicy(item: PolicyItem, scope: "cluster" | "namespace"): KyvernoPolicy {
  const rules: KyvernoRule[] = (item.spec.rules ?? []).map((r) => ({
    name: r.name,
    type: r.validate ? "validate" : r.mutate ? "mutate" : r.generate ? "generate" : r.verifyImages ? "verifyImages" : "unknown",
    message: r.validate?.message?.trim().slice(0, MAX_POLICY_TEXT) || null,
    failureAction: r.validate?.failureAction ?? r.failureAction ?? null,
    matchKinds: uniq(filterResources(r.match).flatMap((f) => f.kinds ?? [])),
    excludeKinds: uniq(filterResources(r.exclude).flatMap((f) => f.kinds ?? [])),
    excludeNamespaces: uniq(filterResources(r.exclude).flatMap((f) => f.namespaces ?? [])),
  }))
  // Kyverno 1.13+ moved the action to validate.failureAction per rule.
  const ruleActions = uniq(rules.flatMap((r) => (r.failureAction ? [r.failureAction] : [])))
  const action = item.spec.validationFailureAction ?? (ruleActions.length > 1 ? "Mixed" : ruleActions[0] ?? "Audit")

  const hasValidateOrVerifyRules = (item.spec.rules ?? []).some(
    (r) => Boolean(r.validate) || (Array.isArray(r.verifyImages) && r.verifyImages.length > 0),
  )

  let effectiveEnforcement: "Enforce" | "Audit" | "Mixed" | "Disabled" = "Audit"
  if (item.spec.admission === false) {
    effectiveEnforcement = "Disabled"
  } else {
    const policyBase =
      normalizeKyvernoActionToken(item.spec.validationFailureAction) ??
      normalizeKyvernoActionToken(item.spec.failureAction) ??
      "Audit"
    const policyHasAuditOverride =
      hasAuditOverrideList(item.spec.validationFailureActionOverrides) ||
      hasAuditOverrideList(item.spec.failureActionOverrides)
    const perRuleEffective: Array<"Enforce" | "Audit"> = []
    for (const r of item.spec.rules ?? []) {
      const ruleAction =
        normalizeKyvernoActionToken(r.validate?.failureAction) ??
        normalizeKyvernoActionToken(r.validate?.validationFailureAction) ??
        normalizeKyvernoActionToken(r.validate?.validationActions?.[0]) ??
        normalizeKyvernoActionToken(r.failureAction) ??
        normalizeKyvernoActionToken(r.validationFailureAction) ??
        normalizeKyvernoActionToken(r.validationActions?.[0]) ??
        policyBase
      const ruleAuditOverride =
        policyHasAuditOverride ||
        hasAuditOverrideList(r.validate?.failureActionOverrides) ||
        (r.verifyImages ?? []).some((vi) =>
          normalizeKyvernoActionToken(vi.failureAction ?? vi.validationFailureAction ?? vi.validationActions?.[0]) === "Audit" ||
          hasAuditOverrideList(vi.failureActionOverrides),
        )
      perRuleEffective.push(ruleAction === "Enforce" && !ruleAuditOverride ? "Enforce" : "Audit")
    }
    if (perRuleEffective.length === 0) {
      effectiveEnforcement = policyBase === "Enforce" && !policyHasAuditOverride ? "Enforce" : "Audit"
    } else if (perRuleEffective.every((a) => a === "Enforce")) {
      effectiveEnforcement = "Enforce"
    } else if (perRuleEffective.every((a) => a === "Audit")) {
      effectiveEnforcement = "Audit"
    } else {
      effectiveEnforcement = "Mixed"
    }
  }

  return {
    name: item.metadata.name,
    namespace: item.metadata.namespace ?? null,
    scope,
    background: item.spec.background ?? true,
    validationFailureAction: action,
    effectiveEnforcement,
    hasValidateOrVerifyRules,
    specSha256: computeKyvernoPolicyDigest(item.rawSource ?? item),
    hasOverrides: specHasOverrides(item.spec ?? {}),
    ready: item.status?.conditions?.some((c) => c.type === "Ready" && c.status === "True") ?? false,
    rulesCount: rules.length,
    rules,
    title: annotation(item, "title"),
    description: annotation(item, "description"),
    category: annotation(item, "category"),
    severity: annotation(item, "severity"),
  }
}

// One policies.kyverno.io/v1 list, projected to the legacy PolicyItem shape. The kind comes from the
// path (a list response carries no per-item kind).
async function readCelPolicies(path: string, clusterId: string | undefined): Promise<{ items: PolicyItem[] } | { items: []; notInstalled: true }> {
  const res = await emptyIfNotInstalled("policies.kyverno.io", k8sFetch<{ items: CelPolicyRaw[] }>(path, undefined, undefined, clusterId), clusterId)
  if ("notInstalled" in res) return res
  return { items: res.items.map((i) => celPolicyAsLegacy(i, CEL_KIND_BY_PATH[path]) as unknown as PolicyItem) }
}

// 360-S4: `clusterId` as on getRbacBindings (resolved before the cache read; default unchanged).
export async function getKyvernoPolicies(clusterId?: string): Promise<KyvernoPolicy[]> {
  await assertClusterResolvable(clusterId)
  const cacheKey = isDefaultCluster(clusterId) ? cacheKeys.k8sKyverno() : cacheKeys.k8sKyvernoForCluster(clusterId as string)
  const cacheName = isDefaultCluster(clusterId) ? "k8sKyverno" : "k8sKyvernoForCluster"
  const cached = await cacheGet<KyvernoPolicy[]>(cacheKey)
  if (cached) return cached

  try {
    // Legacy kyverno.io types (Kyverno < 1.20, still read for clusters that run them) and the
    // policies.kyverno.io/v1 CEL types that replace them (D-KYV-CEL). A group counts as "not
    // installed" only when proven absent, so a Kyverno 1.20 cluster without the legacy CRDs reads as empty there.
    const [cluster, namespaced, celCluster, celNamespaced] = await Promise.all([
      emptyIfNotInstalled("kyverno.io", k8sFetch<PolicyList>("/apis/kyverno.io/v1/clusterpolicies", undefined, undefined, clusterId), clusterId),
      emptyIfNotInstalled("kyverno.io", k8sFetch<PolicyList>("/apis/kyverno.io/v1/policies", undefined, undefined, clusterId), clusterId),
      Promise.all(CEL_CLUSTER_POLICY_PATHS.map((path) => readCelPolicies(path, clusterId))),
      Promise.all(CEL_NAMESPACED_POLICY_PATHS.map((path) => readCelPolicies(path, clusterId))),
    ])

    const policies: KyvernoPolicy[] = [
      ...celCluster.flatMap((l) => l.items.map((i) => mapPolicy(i, "cluster"))),
      ...cluster.items.map((i) => mapPolicy(i, "cluster")),
      ...celNamespaced.flatMap((l) => l.items.map((i) => mapPolicy(i, "namespace"))),
      ...namespaced.items.map((i) => mapPolicy(i, "namespace")),
    ]
    // A proven-absent group is cached briefly (D-NOT-INSTALLED) so a later install is not hidden for the full TTL.
    const ttl = [cluster, namespaced, ...celCluster, ...celNamespaced].every((l) => "notInstalled" in l)
      ? Math.min(cacheTtl(cacheName), NOT_INSTALLED_TTL_SECONDS)
      : cacheTtl(cacheName)
    await cacheSet(cacheKey, policies, ttl)
    return policies
  } catch (err) {
    console.warn("[k8s] Kyverno policies fetch failed:", (err as Error).message)
    return readerFailure(err, "getKyvernoPolicies", clusterId)
  }
}

// #365: violation/exception evidence for the policy domain view. Cluster-aware like getKyvernoPolicies.
// D-EVIDENCE-READER (#365): a failed read throws K8sReaderUnavailableError (never []/zero violations);
// only a PROVEN-absent API group (emptyIfNotInstalled) is "not installed": reports -> null, exceptions -> [].
// A truncated list (page cap) is reported, not hidden, so counts are never presented as complete.
// Not cached here: the route caches the projected, scope-filtered result. Cost: one extra read per
// uncached request. Escape hatch: add a cache key as for getKyvernoPolicies.
export interface KyvernoPolicyEvidenceSource {
  /** null = the wgpolicyk8s.io API group is not installed (violation evidence does not exist). */
  reports: RawPolicyReport[] | null
  exceptions: RawPolicyException[]
  truncated: boolean
}

export async function getKyvernoPolicyEvidence(clusterId?: string): Promise<KyvernoPolicyEvidenceSource> {
  await assertClusterResolvable(clusterId)
  const list = <T>(path: string) => listBounded<T>(path, { clusterId, maxPages: CLUSTER_WIDE_POD_MAX_PAGES })
  try {
    const [nsReports, clusterReports, exceptions, celExceptions] = await Promise.all([
      emptyIfNotInstalled("wgpolicyk8s.io", list<RawPolicyReport>("/apis/wgpolicyk8s.io/v1alpha2/policyreports"), clusterId),
      emptyIfNotInstalled("wgpolicyk8s.io", list<RawPolicyReport>("/apis/wgpolicyk8s.io/v1alpha2/clusterpolicyreports"), clusterId),
      emptyIfNotInstalled("kyverno.io", list<RawPolicyException>("/apis/kyverno.io/v2/policyexceptions"), clusterId),
      // D-KYV-CEL: policies.kyverno.io/v1 PolicyException, the exception type of the CEL policies.
      emptyIfNotInstalled("policies.kyverno.io", list<Parameters<typeof celExceptionAsLegacy>[0]>(CEL_POLICY_EXCEPTION_PATH), clusterId),
    ])
    const lists = [nsReports, clusterReports, exceptions, celExceptions]
    return {
      reports: "notInstalled" in nsReports && "notInstalled" in clusterReports ? null : [...nsReports.items, ...clusterReports.items],
      exceptions: [...exceptions.items, ...celExceptions.items.map(celExceptionAsLegacy)],
      truncated: lists.some((l) => "truncated" in l && l.truncated === true),
    }
  } catch (err) {
    console.warn("[k8s] Kyverno policy evidence fetch failed:", (err as Error).message)
    return readerFailure(err, "getKyvernoPolicyEvidence", clusterId)
  }
}

// --- KISA live-check helpers ---

export interface ApiServerPodInfo {
  name: string
  containerArgs: string[]
  hasApiserverContainer?: boolean
  ready?: boolean
}

interface ApiServerPodList {
  items: Array<{
    metadata: { name: string; deletionTimestamp?: string }
    spec: { containers?: Array<{ name?: string; command?: string[]; args?: string[] }> }
    status?: {
      phase?: string
      conditions?: Array<{ type?: string; status?: string }>
    }
  }>
}

export function mapApiServerPod(p: ApiServerPodList["items"][number]): ApiServerPodInfo {
  // D-KISA-CLOSED-WORLD: isolate the exact "kube-apiserver" container; never merge
  // command/args from sidecars or helper containers.
  // D-KISA-CLOSED-WORLD (R7): a Pod without status or without an explicit Ready=True
  // condition is NOT ready (missing data => manual / not evaluated, never pass).
  const apiserverContainer = (p.spec.containers ?? []).find((c) => c.name === "kube-apiserver")
  const conditions = p.status?.conditions ?? []
  const hasReadyCondition = conditions.some((c) => c.type === "Ready" && c.status === "True")
  const isReady =
    !p.metadata.deletionTimestamp &&
    p.status?.phase === "Running" &&
    hasReadyCondition
  return {
    name: p.metadata.name,
    hasApiserverContainer: Boolean(apiserverContainer),
    ready: isReady,
    containerArgs: apiserverContainer
      ? [...(apiserverContainer.command ?? []), ...(apiserverContainer.args ?? [])]
      : [],
  }
}

/** kube-apiserver pods (kube-system, label component=kube-apiserver) using only the kube-apiserver container. */
export async function getApiServerPods(): Promise<ApiServerPodInfo[]> {
  const cached = await cacheGet<ApiServerPodInfo[]>(cacheKeys.k8sApiserverPods())
  if (cached) return cached
  try {
    const data = await k8sFetch<ApiServerPodList>(
      "/api/v1/namespaces/kube-system/pods?labelSelector=component%3Dkube-apiserver",
    )
    const pods = (data.items ?? []).map(mapApiServerPod)
    await cacheSet(cacheKeys.k8sApiserverPods(), pods, cacheTtl("k8sApiserverPods"))
    return pods
  } catch (err) {
    console.warn("[k8s] API server pods fetch failed:", (err as Error).message)
    return []
  }
}

export interface NodeReadiness {
  total: number
  ready: number
}

interface NodeListForReadiness {
  items: Array<{
    status: { conditions: Array<{ type: string; status: string }> }
  }>
}

/** Node Ready-condition counts, shared by /api/cluster and /api/status. */
export async function getNodeReadiness(): Promise<NodeReadiness> {
  const cached = await cacheGet<NodeReadiness>(cacheKeys.k8sNodeReadiness())
  if (cached) return cached
  try {
    const data = await k8sFetch<NodeListForReadiness>("/api/v1/nodes")
    const items = data.items ?? []
    const ready = items.filter((n) =>
      n.status.conditions.some((c) => c.type === "Ready" && c.status === "True"),
    ).length
    const result: NodeReadiness = { total: items.length, ready }
    await cacheSet(cacheKeys.k8sNodeReadiness(), result, cacheTtl("k8sNodeReadiness"))
    return result
  } catch (err) {
    console.warn("[k8s] node readiness fetch failed:", (err as Error).message)
    return { total: 0, ready: 0 }
  }
}

export interface ControlPlanePodHealth {
  name: string
  status: "Running" | "Pending" | "Failed"
  restarts: number
}

interface ControlPlanePodListRaw {
  items: Array<{
    metadata: { name: string }
    status: { phase: string; containerStatuses?: Array<{ restartCount: number }> }
  }>
}

/** kube-system tier=control-plane pod health (apiserver/etcd/scheduler/controller-manager), shared by /api/cluster and /api/status. */
export async function getControlPlaneHealth(): Promise<ControlPlanePodHealth[]> {
  const cached = await cacheGet<ControlPlanePodHealth[]>(cacheKeys.k8sControlPlaneHealth())
  if (cached) return cached
  try {
    const data = await k8sFetch<ControlPlanePodListRaw>(
      "/api/v1/namespaces/kube-system/pods?labelSelector=tier%3Dcontrol-plane",
    )
    const phaseMap: Record<string, "Running" | "Pending" | "Failed"> = {
      Running: "Running",
      Pending: "Pending",
      Failed: "Failed",
    }
    const pods = (data.items ?? []).map((p) => ({
      name: p.metadata.name.replace(/-[^-]+$/, ""),
      status: phaseMap[p.status.phase] ?? "Pending",
      restarts: p.status.containerStatuses?.reduce((s, c) => s + c.restartCount, 0) ?? 0,
    }))
    await cacheSet(cacheKeys.k8sControlPlaneHealth(), pods, cacheTtl("k8sControlPlaneHealth"))
    return pods
  } catch (err) {
    console.warn("[k8s] control-plane health fetch failed:", (err as Error).message)
    return []
  }
}

export interface NetworkPolicyInfo {
  name: string
  namespace: string
  policyTypes: string[]
  podSelectorEmpty: boolean
}

interface NetworkPolicyList {
  items: Array<{
    metadata: { name: string; namespace: string }
    spec: {
      policyTypes?: string[]
      podSelector?: { matchLabels?: Record<string, string>; matchExpressions?: unknown[] }
    }
  }>
}

export async function getNetworkPolicies(): Promise<NetworkPolicyInfo[]> {
  const cached = await cacheGet<NetworkPolicyInfo[]>(cacheKeys.k8sNetpol())
  if (cached) return cached
  try {
    const data = await k8sFetch<NetworkPolicyList>("/apis/networking.k8s.io/v1/networkpolicies")
    const policies = (data.items ?? []).map((i) => {
      const sel = i.spec.podSelector
      const podSelectorEmpty =
        !sel ||
        ((!sel.matchLabels || Object.keys(sel.matchLabels).length === 0) &&
          (!sel.matchExpressions || sel.matchExpressions.length === 0))
      return {
        name: i.metadata.name,
        namespace: i.metadata.namespace,
        policyTypes: i.spec.policyTypes ?? [],
        podSelectorEmpty,
      }
    })
    await cacheSet(cacheKeys.k8sNetpol(), policies, cacheTtl("k8sNetpol"))
    return policies
  } catch (err) {
    console.warn("[k8s] NetworkPolicies fetch failed:", (err as Error).message)
    return []
  }
}

export interface PackageUpdate {
  name: string
  currentVersion: string
  targetVersion: string
  reason: MaybeLocalized
  cve?: string
  link?: string
  severity: "Critical" | "High" | "Medium" | "Low" | "critical" | "high" | "medium" | "low"
}

// Hint telling the operator where and how to apply a tuning change.
// autoApply values:
//   "node-ssh"  — requires direct node access (portal cannot apply automatically)
//   "kubectl"   — applyable via kubectl from the portal (future auto-apply button candidate)
//   "manual"    — requires human judgement / reboot
export interface ConfigHint {
  location: string
  command?: string
  docLink?: string
  autoApply: "node-ssh" | "kubectl" | "manual"
}

export interface K8sBinaryInfo {
  name: string
  version: string
  installedAt: string
  updateAvailable?: string
}

export interface KernelParamInfo {
  param: string
  currentValue: string
  recommendedValue: string
  description: MaybeLocalized
  group: "network" | "security" | "resource" | "filesystem"
  impact: MaybeLocalized
  configHint: ConfigHint
}

export interface KernelModuleInfo {
  name: string
  required: boolean
  loaded: boolean
  purpose: MaybeLocalized
  configHint: ConfigHint
}

export interface ResourceLimitInfo {
  name: "nofile" | "nproc" | "memlock"
  scope: "soft" | "hard"
  currentValue: string
  recommendedValue: string
  description: MaybeLocalized
  configHint: ConfigHint
}

export interface RequiredPackageInfo {
  name: string
  installed: boolean
  purpose: MaybeLocalized
  configHint: ConfigHint
}

export interface DiskTuningInfo {
  device: string
  ioScheduler: { current: string; recommended: string }
  readAheadKb: { current: number; recommended: number }
  mountOptions: string[]
  noatimeConfigured: boolean
  fsType: string
  xfsPrjquota: boolean
  description: MaybeLocalized
  configHint: ConfigHint
}

export interface LvmAutoExtendInfo {
  serviceName: string
  enabled: boolean
  description: MaybeLocalized
  configHint: ConfigHint
}

export interface NicTuningInfo {
  interface: string
  ringBufferRx: { current: number; recommended: number }
  ringBufferTx: { current: number; recommended: number }
  offloading: { tso: boolean; gso: boolean; gro: boolean }
  coalescingUsec: { rx: number; tx: number }
  description: MaybeLocalized
  configHint: ConfigHint
}

export interface RuntimeStatusInfo {
  name: "containerd" | "kubelet"
  active: boolean
  version: string
  description: MaybeLocalized
  configHint: ConfigHint
}

export interface CgroupInfo {
  version: "v1" | "v2"
  controllers: string[]
  description: MaybeLocalized
  configHint: ConfigHint
}

export interface SwapStatusInfo {
  enabled: boolean
  configuredInFstab: boolean
  totalMb: number
  description: MaybeLocalized
  configHint: ConfigHint
}

// K8s cluster-level tuning types

export interface ClusterVersionInfo {
  kubernetes: string
  clusterAge: string
  isPatchCurrent: boolean
  description: MaybeLocalized
}

export interface KubeletConfigInfo {
  key: string
  currentValue: string
  recommendedValue: string
  source: string
  description: MaybeLocalized
  impact: MaybeLocalized
  configHint: ConfigHint
}

export interface KubeProxyConfigInfo {
  key: string
  currentValue: string
  recommendedValue: string
  source: string
  description: MaybeLocalized
  impact: MaybeLocalized
  configHint: ConfigHint
}

export interface ContainerdConfigInfo {
  key: string
  currentValue: string
  recommendedValue: string
  source: string
  description: MaybeLocalized
  impact: MaybeLocalized
  configHint: ConfigHint
}

export interface CniPluginInfo {
  name: string
  version: string
  mode: string
  kubeProxyReplacement: boolean
  hubbleEnabled: boolean
  encryptionMode: string
  ipamMode: string
  description: MaybeLocalized
  configHint: ConfigHint
}

export interface ControlPlaneFlagInfo {
  component: string
  flag: string
  currentValue: string
  recommendedValue: string
  description: MaybeLocalized
  impact: MaybeLocalized
  configHint: ConfigHint
}

export interface K8sTuningInfo {
  clusterVersion: ClusterVersionInfo
  kubeletConfig: KubeletConfigInfo[]
  kubeProxyConfig: KubeProxyConfigInfo[]
  containerdConfig: ContainerdConfigInfo[]
  cniPlugin: CniPluginInfo
  controlPlaneFlags: ControlPlaneFlagInfo[]
}

export interface NodeDetail {
  name: string
  internalIP: string
  externalIP: string
  kubeletVersion: string
  kubeProxyVersion: string
  osImage: string
  operatingSystem: string
  kernelVersion: string
  architecture: string
  containerRuntime: string
  providerID: string
  machineID: string
  systemUUID: string
  createdAt: string
  conditions: Array<{
    type: string
    status: string
    message: string
    lastTransitionTime: string
  }>
  labels: Record<string, string>
  taints: Array<{ key: string; value?: string; effect: string }>
  capacity: { cpu: string; memory: string; pods: string }
  allocatable: { cpu: string; memory: string; pods: string }
  systemStatus: {
    rebootRequired: boolean
    securityUpdates: number
    standardUpdates: number
    packageUpdates: PackageUpdate[]
    k8sBinaries: K8sBinaryInfo[]
    kernelParams: KernelParamInfo[]
    kernelModules: KernelModuleInfo[]
    resourceLimits: ResourceLimitInfo[]
    requiredPackages: RequiredPackageInfo[]
    diskTuning: DiskTuningInfo[]
    lvmAutoExtend: LvmAutoExtendInfo | null
    nicTuning: NicTuningInfo[]
    runtimeStatus: RuntimeStatusInfo[]
    cgroup: CgroupInfo
    swap: SwapStatusInfo
    k8sTuning: K8sTuningInfo
  }
}


export async function getNodeDetail(name: string): Promise<NodeDetail | null> {
  try {
    assertK8sNodeName(name)
  } catch {
    return null
  }
  const cacheKey = cacheKeys.k8sNode(name)
  const cached = await cacheGet<NodeDetail>(cacheKey)
  if (cached) return cached

  // Fan out live cluster lookups alongside the node fetch.
  const [liveCni, liveKubelet] = await Promise.all([
    getLiveCniPlugin().catch(() => null),
    getLiveKubeletConfig(name).catch(() => null),
  ])

  try {
    const data = await k8sFetch<{
      metadata: {
        name: string
        labels?: Record<string, string>
        creationTimestamp: string
      }
      spec: {
        providerID?: string
        taints?: Array<{ key: string; value?: string; effect: string }>
      }
      status: {
        nodeInfo: {
          kubeletVersion: string
          kubeProxyVersion: string
          osImage: string
          operatingSystem: string
          kernelVersion: string
          architecture: string
          containerRuntimeVersion: string
          machineID: string
          systemUUID: string
        }
        conditions: Array<{
          type: string
          status: string
          message?: string
          lastTransitionTime: string
        }>
        capacity: Record<string, string>
        allocatable: Record<string, string>
        addresses: Array<{ type: string; address: string }>
      }
    }>(`/api/v1/nodes/${safeK8sSegment(name)}`)

    let internalIP = ""
    let externalIP = ""
    for (const a of data.status.addresses) {
      if (a.type === "InternalIP") internalIP = a.address
      else if (a.type === "ExternalIP") externalIP = a.address
    }

    const detail: NodeDetail = {
      name: data.metadata.name,
      internalIP,
      externalIP,
      kubeletVersion: data.status.nodeInfo.kubeletVersion,
      kubeProxyVersion: data.status.nodeInfo.kubeProxyVersion,
      osImage: data.status.nodeInfo.osImage,
      operatingSystem: data.status.nodeInfo.operatingSystem,
      kernelVersion: data.status.nodeInfo.kernelVersion,
      architecture: data.status.nodeInfo.architecture,
      containerRuntime: data.status.nodeInfo.containerRuntimeVersion,
      providerID: data.spec.providerID ?? "",
      machineID: data.status.nodeInfo.machineID,
      systemUUID: data.status.nodeInfo.systemUUID,
      createdAt: data.metadata.creationTimestamp,
      conditions: data.status.conditions.map((c) => ({
        type: c.type,
        status: c.status,
        message: c.message ?? "",
        lastTransitionTime: c.lastTransitionTime,
      })),
      labels: data.metadata.labels ?? {},
      taints: data.spec.taints ?? [],
      capacity: {
        cpu: data.status.capacity.cpu ?? "0",
        memory: data.status.capacity.memory ?? "0",
        pods: data.status.capacity.pods ?? "0",
      },
      allocatable: {
        cpu: data.status.allocatable.cpu ?? "0",
        memory: data.status.allocatable.memory ?? "0",
        pods: data.status.allocatable.pods ?? "0",
      },
      // TODO: real values require node-exec or node-exporter integration; using kube-ready-box defaults for now
      systemStatus: {
        rebootRequired: false,
        securityUpdates: 3,
        standardUpdates: 2,
        packageUpdates: [
          { name: "openssl", currentVersion: "3.0.2-0ubuntu1.14", targetVersion: "3.0.2-0ubuntu1.18", severity: "High", cve: "CVE-2024-5535", link: "https://nvd.nist.gov/vuln/detail/CVE-2024-5535", reason: { ko: "SSL_select_next_proto 버퍼 과소 읽기 취약점 — 원격 DoS 및 민감 정보 노출 가능", en: "SSL_select_next_proto buffer under-read — remote DoS and sensitive data exposure" } },
          { name: "containerd", currentVersion: "1.7.19", targetVersion: "1.7.22", severity: "High", cve: "CVE-2024-40635", link: "https://nvd.nist.gov/vuln/detail/CVE-2024-40635", reason: { ko: "runc 컨테이너 탈출 취약점 — 호스트 파일시스템 접근 가능 (GHSA-265r-hfxg-fhmg)", en: "runc container escape — host filesystem access possible (GHSA-265r-hfxg-fhmg)" } },
          { name: "curl", currentVersion: "7.81.0-1ubuntu1.16", targetVersion: "7.81.0-1ubuntu1.19", severity: "Medium", cve: "CVE-2024-2466", link: "https://nvd.nist.gov/vuln/detail/CVE-2024-2466", reason: { ko: "TLS 인증서 검증 우회 취약점 — MITM 공격에 노출 가능", en: "TLS certificate verification bypass — exposed to MITM attacks" } },
        ],
        k8sBinaries: [],
        kernelParams: K8S_RECOMMENDED_KERNEL_PARAMS,
        kernelModules: [
          { name: "overlay",      required: true, loaded: true, purpose: { ko: "컨테이너 이미지 레이어링에 필요한 OverlayFS 모듈", en: "OverlayFS module for container image layering" }, configHint: { location: "/etc/modules-load.d/k8s.conf", command: "modprobe overlay", autoApply: "node-ssh" } },
          { name: "br_netfilter", required: true, loaded: true, purpose: { ko: "K8s Pod 네트워킹을 위한 브리지 넷필터", en: "Bridge netfilter for K8s Pod networking" }, configHint: { location: "/etc/modules-load.d/k8s.conf", command: "modprobe br_netfilter", autoApply: "node-ssh" } },
        ],
        resourceLimits: [
          { name: "nofile",  scope: "soft", currentValue: "1048576",   recommendedValue: "1048576",   description: { ko: "열린 파일 디스크립터 수 soft 제한 (limits.d/k8s.conf)", en: "Open file descriptor soft limit (limits.d/k8s.conf)" }, configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
          { name: "nofile",  scope: "hard", currentValue: "1048576",   recommendedValue: "1048576",   description: { ko: "열린 파일 디스크립터 수 hard 제한 (limits.d/k8s.conf)", en: "Open file descriptor hard limit (limits.d/k8s.conf)" }, configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
          { name: "nproc",   scope: "soft", currentValue: "65535",     recommendedValue: "65535",     description: { ko: "최대 프로세스 수 soft 제한 (limits.d/k8s.conf)", en: "Max process count soft limit (limits.d/k8s.conf)" },         configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
          { name: "nproc",   scope: "hard", currentValue: "65535",     recommendedValue: "65535",     description: { ko: "최대 프로세스 수 hard 제한 (limits.d/k8s.conf)", en: "Max process count hard limit (limits.d/k8s.conf)" },         configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
          { name: "memlock", scope: "soft", currentValue: "unlimited", recommendedValue: "unlimited", description: { ko: "잠금 메모리 크기 soft 제한 (limits.d/k8s.conf)", en: "Locked memory size soft limit (limits.d/k8s.conf)" },         configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
          { name: "memlock", scope: "hard", currentValue: "unlimited", recommendedValue: "unlimited", description: { ko: "잠금 메모리 크기 hard 제한 (limits.d/k8s.conf)", en: "Locked memory size hard limit (limits.d/k8s.conf)" },         configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
        ],
        requiredPackages: [
          { name: "socat",     installed: true, purpose: { ko: "kubectl port-forward 등 K8s 네트워크 유틸", en: "K8s network util for kubectl port-forward etc." },       configHint: { location: "apt package (on node)", command: "apt-get install -y socat",     autoApply: "node-ssh" } },
          { name: "conntrack", installed: true, purpose: { ko: "kube-proxy conntrack 테이블 관리", en: "kube-proxy conntrack table management" },                configHint: { location: "apt package (on node)", command: "apt-get install -y conntrack", autoApply: "node-ssh" } },
          { name: "ipset",     installed: true, purpose: { ko: "IPVS 기반 서비스 IP 집합 관리", en: "Service IP set management for IPVS" },                  configHint: { location: "apt package (on node)", command: "apt-get install -y ipset",     autoApply: "node-ssh" } },
          { name: "ipvsadm",   installed: true, purpose: { ko: "IPVS kube-proxy 모드에 필요", en: "Required for IPVS kube-proxy mode" },                     configHint: { location: "apt package (on node)", command: "apt-get install -y ipvsadm",   autoApply: "node-ssh" } },
          { name: "ebtables",  installed: true, purpose: { ko: "브리지 레벨 패킷 필터링 (K8s 네트워크 정책)", en: "Bridge-level packet filtering (K8s network policy)" },    configHint: { location: "apt package (on node)", command: "apt-get install -y ebtables",  autoApply: "node-ssh" } },
        ],
        diskTuning: [
          {
            device: "nvme0n1",
            ioScheduler: { current: "none", recommended: "none" },
            readAheadKb: { current: 256, recommended: 256 },
            mountOptions: ["defaults", "noatime", "nodiratime"],
            noatimeConfigured: true,
            fsType: "ext4",
            xfsPrjquota: false,
            description: { ko: "SSD 최적화 I/O 스케줄러, read-ahead, noatime 마운트로 디스크 처리량 향상", en: "SSD-optimized I/O scheduler, read-ahead, and noatime mount for disk throughput" },
            configHint: { location: "/etc/fstab + /sys/block/nvme0n1/queue/{scheduler,read_ahead_kb}", command: "bash /etc/kube-ready-box/05-disk-tuning.sh", autoApply: "node-ssh" },
          },
        ],
        lvmAutoExtend: {
          serviceName: "extend-lvm.service",
          enabled: true,
          description: { ko: "부팅 시 디스크 용량 증가를 감지하여 파티션·PV·LV·파일시스템을 자동 확장", en: "Auto-extend partition, PV, LV, and filesystem on detected disk growth at boot" },
          configHint: { location: "/etc/systemd/system/extend-lvm.service", command: "systemctl enable --now extend-lvm.service", autoApply: "node-ssh" },
        },
        nicTuning: [
          {
            interface: "eth0",
            ringBufferRx: { current: 4096, recommended: 4096 },
            ringBufferTx: { current: 4096, recommended: 4096 },
            offloading: { tso: true, gso: true, gro: true },
            coalescingUsec: { rx: 50, tx: 50 },
            description: { ko: "NIC 버퍼·offloading·interrupt coalescing으로 네트워크 처리량 향상", en: "NIC buffer, offloading, and interrupt coalescing for network throughput" },
            configHint: { location: "ethtool persistent config (networkd or /etc/network/if-up.d)", command: "ethtool -G eth0 rx 4096 tx 4096", autoApply: "node-ssh" },
          },
        ],
        runtimeStatus: [
          { name: "containerd", active: true, version: "1.7.19", description: { ko: "컨테이너 런타임 / kubelet 데몬 실행 상태", en: "Container runtime / kubelet daemon running status" }, configHint: { location: "systemctl unit (containerd.service)", command: "systemctl status containerd", autoApply: "node-ssh" } },
          { name: "kubelet",    active: true, version: "v1.31.4", description: { ko: "컨테이너 런타임 / kubelet 데몬 실행 상태", en: "Container runtime / kubelet daemon running status" }, configHint: { location: "systemctl unit (kubelet.service)", command: "systemctl status kubelet", autoApply: "node-ssh" } },
        ],
        cgroup: { version: "v2", controllers: ["cpu", "memory", "io", "pids", "cpuset"], description: { ko: "리소스 격리/제한을 위한 cgroup 버전 (v2 권장: unified hierarchy)", en: "cgroup version for resource isolation/limits (v2 recommended: unified hierarchy)" }, configHint: { location: "GRUB_CMDLINE_LINUX in /etc/default/grub (systemd.unified_cgroup_hierarchy=1)", command: "update-grub && reboot", autoApply: "manual" } },
        swap: { enabled: false, configuredInFstab: false, totalMb: 0, description: { ko: "스왑 비활성화는 K8s kubelet 필수 조건 (Pod 메모리 예측성 보장)", en: "Swap disabled is a K8s kubelet requirement (Pod memory predictability)" }, configHint: { location: "/etc/fstab", command: "swapoff -a && sed -i '/swap/d' /etc/fstab", autoApply: "node-ssh" } },
        k8sTuning: {
          clusterVersion: { kubernetes: "v1.31.4", clusterAge: "180d", isPatchCurrent: true, description: { ko: "Kubernetes 릴리스 버전과 클러스터 운영 기간", en: "Kubernetes release version and cluster operational age" } },
          kubeletConfig: liveKubelet ?? [
            { key: "maxPods",                       currentValue: "110",     recommendedValue: "110",     source: "kubelet-config", description: { ko: "노드당 최대 Pod 수", en: "Max Pods per node" },                                                       impact: { ko: "Pod density 한계 및 스케줄링 여유", en: "Pod density cap and scheduling headroom" },                                    configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "cgroupDriver",                  currentValue: "systemd", recommendedValue: "systemd", source: "kubelet-config", description: { ko: "cgroup 드라이버", en: "cgroup driver" },                                                                       impact: { ko: "kubelet과 컨테이너 런타임 cgroup 드라이버 일치 필수", en: "Must match kubelet and container runtime cgroup driver" },       configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "serializeImagePulls",           currentValue: "false",   recommendedValue: "false",   source: "kubelet-config", description: { ko: "이미지 병렬 Pull 허용", en: "Parallel image pulls" },                                                          impact: { ko: "동시 이미지 다운로드로 파드 시작 속도 향상", en: "Concurrent downloads speed up pod startup" },                            configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "evictionHard.memory.available", currentValue: "200Mi",   recommendedValue: "200Mi",   source: "kubelet-config", description: { ko: "메모리 부족 시 강제 퇴거 임계값", en: "Hard memory eviction threshold" },                                       impact: { ko: "OOM Kill 전 조기 퇴거로 노드 안정성 확보", en: "Early eviction before OOM Kill for node stability" },                      configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "evictionHard.nodefs.available", currentValue: "10%",     recommendedValue: "10%",     source: "kubelet-config", description: { ko: "노드 파일시스템 여유 공간 퇴거 임계값", en: "Node filesystem eviction threshold" },                              impact: { ko: "디스크 고갈 전 파드 퇴거로 노드 보호", en: "Evict pods before disk exhaustion to protect node" },                          configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "systemReserved.cpu",            currentValue: "100m",    recommendedValue: "100m",    source: "kubelet-config", description: { ko: "OS 시스템 프로세스용 예약 CPU", en: "Reserved CPU for OS system processes" },                                    impact: { ko: "시스템 프로세스 CPU 기아 방지", en: "Prevent CPU starvation for system processes" },                                       configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "systemReserved.memory",         currentValue: "256Mi",   recommendedValue: "256Mi",   source: "kubelet-config", description: { ko: "OS 시스템 프로세스용 예약 메모리", en: "Reserved memory for OS system processes" },                               impact: { ko: "시스템 OOM 방지", en: "Prevent system OOM" },                                                                               configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "kubeReserved.cpu",              currentValue: "100m",    recommendedValue: "100m",    source: "kubelet-config", description: { ko: "K8s 컴포넌트용 예약 CPU", en: "Reserved CPU for K8s components" },                                              impact: { ko: "kubelet·kube-proxy CPU 보장", en: "Guaranteed CPU for kubelet and kube-proxy" },                                            configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "kubeReserved.memory",           currentValue: "512Mi",   recommendedValue: "512Mi",   source: "kubelet-config", description: { ko: "K8s 컴포넌트용 예약 메모리", en: "Reserved memory for K8s components" },                                         impact: { ko: "kubelet OOM 방지", en: "Prevent kubelet OOM" },                                                                             configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "imageMinimumGCAge",             currentValue: "2m0s",    recommendedValue: "2m0s",    source: "kubelet-config", description: { ko: "미사용 이미지 GC 최소 경과 시간", en: "Minimum age before unused image GC" },                                     impact: { ko: "불필요한 이미지 즉시 삭제 방지", en: "Prevent immediate deletion of unused images" },                                       configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            { key: "registryPullQPS",               currentValue: "5",       recommendedValue: "5",       source: "kubelet-config", description: { ko: "이미지 레지스트리 Pull QPS 한도", en: "Image registry pull QPS limit" },                                         impact: { ko: "레지스트리 레이트리밋 초과 방지", en: "Prevent registry rate limit violations" },                                           configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
          ],
          kubeProxyConfig: [
            { key: "mode",                   currentValue: "ipvs",          recommendedValue: "ipvs",          source: "kube-proxy ConfigMap", description: { ko: "kube-proxy 동작 모드", en: "kube-proxy operating mode" },                          impact: { ko: "IPVS는 대규모 서비스에서 iptables 대비 O(1) 조회", en: "IPVS provides O(1) lookup vs iptables at scale" },              configHint: { location: "ConfigMap kube-proxy (namespace kube-system)", command: "kubectl -n kube-system edit cm kube-proxy", autoApply: "kubectl" } },
            { key: "ipvs.scheduler",         currentValue: "rr",            recommendedValue: "rr",            source: "kube-proxy ConfigMap", description: { ko: "IPVS 로드밸런싱 알고리즘", en: "IPVS load balancing algorithm" },                          impact: { ko: "라운드로빈 방식으로 백엔드 Pod 균등 분산", en: "Round-robin distributes load evenly across backend Pods" },         configHint: { location: "ConfigMap kube-proxy (namespace kube-system)", command: "kubectl -n kube-system edit cm kube-proxy", autoApply: "kubectl" } },
            { key: "iptables.masqueradeAll", currentValue: "false",         recommendedValue: "false",         source: "kube-proxy ConfigMap", description: { ko: "모든 트래픽 마스커레이드 여부", en: "Masquerade all traffic" },                             impact: { ko: "불필요한 SNAT 비활성화로 네트워크 오버헤드 감소", en: "Disabling unnecessary SNAT reduces network overhead" },          configHint: { location: "ConfigMap kube-proxy (namespace kube-system)", command: "kubectl -n kube-system edit cm kube-proxy", autoApply: "kubectl" } },
            { key: "clusterCIDR",            currentValue: "10.244.0.0/16", recommendedValue: "10.244.0.0/16", source: "kube-proxy ConfigMap", description: { ko: "클러스터 Pod CIDR 범위", en: "Cluster Pod CIDR range" },                                impact: { ko: "kube-proxy가 CIDR 기반 MASQUERADE 규칙 생성", en: "kube-proxy generates CIDR-based MASQUERADE rules" },               configHint: { location: "ConfigMap kube-proxy (namespace kube-system)", command: "kubectl -n kube-system edit cm kube-proxy", autoApply: "kubectl" } },
          ],
          containerdConfig: [
            { key: "snapshotter",              currentValue: "overlayfs",                   recommendedValue: "overlayfs",                   source: "/etc/containerd/config.toml", description: { ko: "컨테이너 레이어 스냅샷 드라이버", en: "Container layer snapshot driver" },         impact: { ko: "overlayfs가 devicemapper 대비 성능 및 안정성 우수", en: "overlayfs outperforms devicemapper in performance and stability" }, configHint: { location: "/etc/containerd/config.toml", command: "sudo systemctl restart containerd", autoApply: "node-ssh" } },
            { key: "SystemdCgroup",            currentValue: "true",                        recommendedValue: "true",                        source: "/etc/containerd/config.toml", description: { ko: "systemd cgroup driver 사용", en: "Use systemd cgroup driver" },                 impact: { ko: "kubelet과 cgroup driver 일치 필수", en: "Must match kubelet cgroup driver" },                                              configHint: { location: "/etc/containerd/config.toml", command: "sudo systemctl restart containerd", autoApply: "node-ssh" } },
            { key: "pinned_images.sandbox (1.x: sandbox_image)", currentValue: "registry.k8s.io/pause:3.10.2", recommendedValue: "registry.k8s.io/pause:3.10.2", source: "/etc/containerd/config.toml", description: { ko: "pause 컨테이너 이미지", en: "Pause container image" },                         impact: { ko: "K8s pause 컨테이너 버전 불일치 시 파드 시작 실패", en: "Pod startup fails on pause container version mismatch" },            configHint: { location: "/etc/containerd/config.toml", command: "sudo systemctl restart containerd", autoApply: "node-ssh" } },
            { key: "max_concurrent_downloads", currentValue: "3",                           recommendedValue: "3",                           source: "/etc/containerd/config.toml", description: { ko: "동시 이미지 다운로드 수 제한", en: "Max concurrent image downloads" },           impact: { ko: "레지스트리 레이트리밋 및 네트워크 대역폭 조절", en: "Controls registry rate limiting and network bandwidth" },               configHint: { location: "/etc/containerd/config.toml", command: "sudo systemctl restart containerd", autoApply: "node-ssh" } },
          ],
          cniPlugin: liveCni ?? {
            name: "cilium",
            version: "1.18.0",
            mode: "ebpf",
            kubeProxyReplacement: true,
            hubbleEnabled: true,
            encryptionMode: "wireguard",
            ipamMode: "cluster-pool",
            description: { ko: "eBPF 기반 CNI + kube-proxy 대체", en: "eBPF CNI + kube-proxy replacement" },
            configHint: { location: "ConfigMap cilium-config (kube-system)", command: "kubectl -n kube-system edit cm cilium-config && kubectl -n kube-system rollout restart ds/cilium", autoApply: "kubectl" },
          },
          controlPlaneFlags: [],
        },
      }
    }

    await cacheSet(cacheKey, detail, cacheTtl("k8sNode"))
    return detail
  } catch (err) {
    console.warn(`[k8s] Node detail fetch failed for ${name}:`, (err as Error).message)
    if (process.env.NODE_ENV === "development") {
      return {
        name,
        internalIP: "192.168.0.100",
        externalIP: "",
        kubeletVersion: "v1.28.0 (mock)",
        kubeProxyVersion: "v1.28.0 (mock)",
        osImage: "Ubuntu 22.04 LTS",
        operatingSystem: "linux",
        kernelVersion: "5.15.0-100-generic",
        architecture: "amd64",
        containerRuntime: "containerd://1.6.24",
        providerID: "mock://instance-0",
        machineID: "mock-machine-id",
        systemUUID: "mock-system-uuid",
        createdAt: new Date().toISOString(),
        conditions: [
          { type: "Ready", status: "True", message: "kubelet is posting ready status", lastTransitionTime: new Date().toISOString() }
        ],
        labels: {
          "kubernetes.io/hostname": name,
          ...(name.includes("master") ? { "node-role.kubernetes.io/control-plane": "" } : { "node-role.kubernetes.io/worker": "" }),
        },
        taints: name.includes("master") ? [{ key: "node-role.kubernetes.io/control-plane", effect: "NoSchedule" }] : [],
        capacity: { cpu: "8", memory: "16384Ki", pods: "110" },
        allocatable: { cpu: "8", memory: "16384Ki", pods: "110" },
        systemStatus: {
          rebootRequired: true,
          securityUpdates: 3,
          standardUpdates: 12,
          packageUpdates: [
            { name: "openssl", currentVersion: "3.0.2-0ubuntu1.12", targetVersion: "3.0.2-0ubuntu1.15", cve: "CVE-2024-2511", reason: { ko: "SSL/TLS 세션 재사용 시 메모리 누수 취약점 해결", en: "Fix memory leak on SSL/TLS session reuse" }, link: "https://nvd.nist.gov/vuln/detail/CVE-2024-2511", severity: "High" },
            { name: "linux-image-5.15.0-100-generic", currentVersion: "5.15.0-100.110", targetVersion: "5.15.0-101.111", cve: "CVE-2024-1086", reason: { ko: "Local Privilege Escalation (LPE) 취약점 및 커널 패닉 안정성 패치", en: "Local Privilege Escalation (LPE) vulnerability and kernel panic stability patch" }, link: "https://nvd.nist.gov/vuln/detail/CVE-2024-1086", severity: "Critical" },
            { name: "libc-bin", currentVersion: "2.35-0ubuntu3.6", targetVersion: "2.35-0ubuntu3.8", cve: "CVE-2024-2961", reason: { ko: "iconv() out-of-bounds write — 원격 코드 실행 가능", en: "iconv() out-of-bounds write — remote code execution possible" }, link: "https://nvd.nist.gov/vuln/detail/CVE-2024-2961", severity: "Medium" },
          ],
          k8sBinaries: [
            { name: "kubelet", version: "v1.28.0", installedAt: "2024-03-01", updateAvailable: "v1.28.8" },
            { name: "containerd.io", version: "1.6.24", installedAt: "2024-03-01", updateAvailable: "1.7.13" },
          ],
          kernelParams: [
            { param: "net.core.somaxconn",         currentValue: "4096",   recommendedValue: "65535",  group: "network",    description: { ko: "소켓 연결 대기열", en: "Socket connection backlog" },                      impact: { ko: "고부하 상황 접속 지연/거부 방지", en: "Prevent connection delay/rejection under high load" },     configHint: { location: "/etc/sysctl.d/99-k8s-tuning.conf", command: "sysctl -w net.core.somaxconn=65535",         autoApply: "node-ssh" } },
            { param: "net.core.netdev_max_backlog", currentValue: "1000",   recommendedValue: "65535",  group: "network",    description: { ko: "NIC 패킷 수신 대기 큐", en: "NIC packet receive backlog queue" },            impact: { ko: "패킷 드롭 및 네트워크 병목 방지", en: "Prevent packet drops and network bottlenecks" },          configHint: { location: "/etc/sysctl.d/99-k8s-tuning.conf", command: "sysctl -w net.core.netdev_max_backlog=65535", autoApply: "node-ssh" } },
            { param: "vm.swappiness",               currentValue: "60",     recommendedValue: "0",      group: "resource",   description: { ko: "메모리 스왑 사용 빈도", en: "Memory swap frequency" },                      impact: { ko: "스왑 I/O 병목에 의한 노드 포즈 방지", en: "Prevent node pause caused by swap I/O bottleneck" },    configHint: { location: "/etc/sysctl.d/99-k8s-tuning.conf", command: "sysctl -w vm.swappiness=0",                  autoApply: "node-ssh" } },
            { param: "fs.file-max",                 currentValue: "100000", recommendedValue: "2097152", group: "filesystem", description: { ko: "시스템 전체 파일 핸들 한도", en: "System-wide file handle limit" },            impact: { ko: "Too many open files 에러 원천 차단", en: "Eliminate 'Too many open files' errors at root" },       configHint: { location: "/etc/sysctl.d/99-k8s-tuning.conf", command: "sysctl -w fs.file-max=2097152",               autoApply: "node-ssh" } },
            { param: "net.ipv4.conf.all.rp_filter", currentValue: "0",      recommendedValue: "1",      group: "security",   description: { ko: "IP Spoofing 방지 필터", en: "IP spoofing prevention filter" },              impact: { ko: "네트워크 소스 위조 공격 원천 차단", en: "Block network source address spoofing attacks" },        configHint: { location: "/etc/sysctl.d/99-k8s-tuning.conf", command: "sysctl -w net.ipv4.conf.all.rp_filter=1",    autoApply: "node-ssh" } },
          ],
          kernelModules: [
            { name: "br_netfilter", required: true, loaded: true,  purpose: "Bridge netfilter — iptables on bridge traffic (required for K8s)", configHint: { location: "/etc/modules-load.d/k8s.conf", command: "modprobe br_netfilter", autoApply: "node-ssh" } },
            { name: "overlay",      required: true, loaded: true,  purpose: "OverlayFS — container layer storage (containerd)",                  configHint: { location: "/etc/modules-load.d/k8s.conf", command: "modprobe overlay",      autoApply: "node-ssh" } },
            { name: "ip_vs",        required: true, loaded: true,  purpose: "IPVS — kube-proxy load balancing",                                 configHint: { location: "/etc/modules-load.d/k8s.conf", command: "modprobe ip_vs",        autoApply: "node-ssh" } },
            { name: "ip_vs_rr",     required: true, loaded: false, purpose: "IPVS round-robin scheduler",                                       configHint: { location: "/etc/modules-load.d/k8s.conf", command: "modprobe ip_vs_rr",     autoApply: "node-ssh" } },
            { name: "nf_conntrack", required: true, loaded: true,  purpose: "Connection tracking for iptables/Cilium",                          configHint: { location: "/etc/modules-load.d/k8s.conf", command: "modprobe nf_conntrack", autoApply: "node-ssh" } },
          ],
          resourceLimits: [
            { name: "nofile",  scope: "soft", currentValue: "1024",  recommendedValue: "1048576",  description: { ko: "열린 파일 디스크립터 수 (soft)", en: "Open file descriptor count (soft)" }, configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
            { name: "nofile",  scope: "hard", currentValue: "4096",  recommendedValue: "1048576",  description: { ko: "열린 파일 디스크립터 수 (hard)", en: "Open file descriptor count (hard)" }, configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
            { name: "nproc",   scope: "soft", currentValue: "1024",  recommendedValue: "unlimited", description: { ko: "최대 프로세스 수 (soft)", en: "Max process count (soft)" },        configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
            { name: "memlock", scope: "hard", currentValue: "65536", recommendedValue: "unlimited", description: { ko: "잠금 메모리 크기 (hard)", en: "Locked memory size (hard)" },        configHint: { location: "/etc/security/limits.d/k8s.conf", autoApply: "node-ssh" } },
          ],
          requiredPackages: [
            { name: "socat",     installed: true,  purpose: { ko: "kubectl port-forward 등 TCP 포워딩", en: "TCP forwarding for kubectl port-forward etc." }, configHint: { location: "apt package (on node)", command: "apt-get install -y socat",     autoApply: "node-ssh" } },
            { name: "conntrack", installed: true,  purpose: { ko: "kube-proxy conntrack 관리", en: "kube-proxy conntrack management" },          configHint: { location: "apt package (on node)", command: "apt-get install -y conntrack", autoApply: "node-ssh" } },
            { name: "ipset",     installed: false, purpose: { ko: "IPVS 기반 서비스 관리", en: "IPVS-based service management" },              configHint: { location: "apt package (on node)", command: "apt-get install -y ipset",     autoApply: "node-ssh" } },
            { name: "jq",        installed: true,  purpose: { ko: "JSON 파싱 유틸리티", en: "JSON parsing utility" },                 configHint: { location: "apt package (on node)", command: "apt-get install -y jq",        autoApply: "node-ssh" } },
          ],
          diskTuning: [
            {
              device: "/dev/sda",
              ioScheduler: { current: "mq-deadline", recommended: "none" },
              readAheadKb: { current: 128, recommended: 0 },
              mountOptions: ["rw", "relatime"],
              noatimeConfigured: false,
              fsType: "ext4",
              xfsPrjquota: false,
              description: { ko: "SSD 최적화 I/O 스케줄러, read-ahead, noatime 마운트로 디스크 처리량 향상", en: "SSD-optimized I/O scheduler, read-ahead, and noatime mount for disk throughput" },
              configHint: { location: "/etc/fstab + /sys/block/sda/queue/{scheduler,read_ahead_kb}", command: "bash /etc/kube-ready-box/05-disk-tuning.sh", autoApply: "node-ssh" },
            },
            {
              device: "/dev/sdb",
              ioScheduler: { current: "none", recommended: "none" },
              readAheadKb: { current: 0, recommended: 0 },
              mountOptions: ["rw", "noatime", "prjquota"],
              noatimeConfigured: true,
              fsType: "xfs",
              xfsPrjquota: true,
              description: { ko: "XFS prjquota 마운트 — NFS quota agent를 위한 프로젝트 쿼터 활성화", en: "XFS prjquota mount — project quota enabled for NFS quota agent" },
              configHint: { location: "/etc/fstab + /sys/block/sdb/queue/{scheduler,read_ahead_kb}", command: "bash /etc/kube-ready-box/05-disk-tuning.sh", autoApply: "node-ssh" },
            },
          ],
          lvmAutoExtend: {
            serviceName: "lvm2-monitor.service",
            enabled: true,
            description: { ko: "LVM thin pool 자동 확장 (Docker/containerd overlay2)", en: "LVM thin pool auto-extension (Docker/containerd overlay2)" },
            configHint: { location: "/etc/systemd/system/extend-lvm.service", command: "systemctl enable --now extend-lvm.service", autoApply: "node-ssh" },
          },
          nicTuning: [
            {
              interface: "eth0",
              ringBufferRx: { current: 256, recommended: 4096 },
              ringBufferTx: { current: 256, recommended: 4096 },
              offloading: { tso: true, gso: true, gro: true },
              coalescingUsec: { rx: 50, tx: 50 },
              description: { ko: "NIC 버퍼·offloading·interrupt coalescing으로 네트워크 처리량 향상", en: "NIC buffer, offloading, and interrupt coalescing for network throughput" },
              configHint: { location: "ethtool persistent config (networkd or /etc/network/if-up.d)", command: "ethtool -G eth0 rx 4096 tx 4096", autoApply: "node-ssh" },
            },
            {
              interface: "eth1",
              ringBufferRx: { current: 4096, recommended: 4096 },
              ringBufferTx: { current: 4096, recommended: 4096 },
              offloading: { tso: true, gso: true, gro: false },
              coalescingUsec: { rx: 100, tx: 100 },
              description: { ko: "NIC 버퍼·offloading·interrupt coalescing으로 네트워크 처리량 향상", en: "NIC buffer, offloading, and interrupt coalescing for network throughput" },
              configHint: { location: "ethtool persistent config (networkd or /etc/network/if-up.d)", command: "ethtool -G eth1 rx 4096 tx 4096", autoApply: "node-ssh" },
            },
          ],
          runtimeStatus: [
            { name: "containerd", active: true, version: "1.6.24", description: { ko: "컨테이너 런타임 / kubelet 데몬 실행 상태", en: "Container runtime / kubelet daemon running status" }, configHint: { location: "systemctl unit (containerd.service)", command: "systemctl status containerd", autoApply: "node-ssh" } },
            { name: "kubelet",    active: true, version: "v1.28.0", description: { ko: "컨테이너 런타임 / kubelet 데몬 실행 상태", en: "Container runtime / kubelet daemon running status" }, configHint: { location: "systemctl unit (kubelet.service)",    command: "systemctl status kubelet",    autoApply: "node-ssh" } },
          ],
          cgroup: { version: "v2", controllers: ["cpu", "memory", "io", "hugetlb", "pids"], description: { ko: "리소스 격리/제한을 위한 cgroup 버전 (v2 권장: unified hierarchy)", en: "cgroup version for resource isolation/limits (v2 recommended: unified hierarchy)" }, configHint: { location: "GRUB_CMDLINE_LINUX in /etc/default/grub (systemd.unified_cgroup_hierarchy=1)", command: "update-grub && reboot", autoApply: "manual" } },
          swap: { enabled: false, configuredInFstab: false, totalMb: 0, description: { ko: "스왑 비활성화는 K8s kubelet 필수 조건 (Pod 메모리 예측성 보장)", en: "Swap disabled is a K8s kubelet requirement (Pod memory predictability)" }, configHint: { location: "/etc/fstab", command: "swapoff -a && sed -i '/swap/d' /etc/fstab", autoApply: "node-ssh" } },
          k8sTuning: {
            clusterVersion: { kubernetes: "v1.28.0", clusterAge: "47d", isPatchCurrent: false, description: { ko: "Kubernetes 릴리스 버전과 클러스터 운영 기간", en: "Kubernetes release version and cluster operational age" } },
            kubeletConfig: [
              { key: "maxPods",                       currentValue: "110",   recommendedValue: "250",   source: "KubeletConfiguration", description: { ko: "노드당 최대 파드 수", en: "Max Pods per node" },                              impact: { ko: "대규모 배포 시 파드 스케줄링 가능 수 제한", en: "Limits schedulable Pods in large-scale deployments" },          configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
              { key: "evictionHard.memory.available", currentValue: "100Mi", recommendedValue: "500Mi", source: "KubeletConfiguration", description: { ko: "메모리 부족 시 강제 퇴거 임계값", en: "Hard memory eviction threshold" },             impact: { ko: "OOM Kill 전 조기 퇴거로 노드 안정성 확보", en: "Early eviction before OOM Kill for node stability" },           configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
              { key: "kubeAPIQPS",                    currentValue: "5",     recommendedValue: "50",    source: "KubeletConfiguration", description: { ko: "kubelet → API서버 QPS 한도", en: "kubelet to API server QPS limit" },              impact: { ko: "대규모 클러스터에서 API 서버 플러딩 방지", en: "Prevent API server flooding in large clusters" },               configHint: { location: "/var/lib/kubelet/config.yaml", command: "kubectl -n kube-system edit cm kubelet-config && systemctl restart kubelet", autoApply: "kubectl" } },
            ],
            kubeProxyConfig: [
              { key: "mode",                 currentValue: "iptables", recommendedValue: "ipvs",   source: "kube-proxy ConfigMap", description: { ko: "kube-proxy 동작 모드", en: "kube-proxy operating mode" },                                  impact: { ko: "IPVS는 대규모 서비스에서 iptables보다 O(1) 조회", en: "IPVS provides O(1) lookup vs iptables at scale" },       configHint: { location: "ConfigMap kube-proxy (namespace kube-system)", command: "kubectl -n kube-system edit cm kube-proxy", autoApply: "kubectl" } },
              { key: "conntrack.maxPerCore", currentValue: "32768",    recommendedValue: "131072", source: "kube-proxy ConfigMap", description: { ko: "코어당 conntrack 테이블 최대 항목 수", en: "Max conntrack table entries per core" },             impact: { ko: "대규모 서비스 연결 시 conntrack 테이블 소진 방지", en: "Prevent conntrack table exhaustion under high service load" }, configHint: { location: "ConfigMap kube-proxy (namespace kube-system)", command: "kubectl -n kube-system edit cm kube-proxy", autoApply: "kubectl" } },
            ],
            containerdConfig: [
              { key: "snapshotter",  currentValue: "overlayfs", recommendedValue: "overlayfs", source: "/etc/containerd/config.toml", description: { ko: "컨테이너 레이어 스냅샷 드라이버", en: "Container layer snapshot driver" },        impact: { ko: "overlayfs가 devicemapper 대비 성능 우수", en: "overlayfs outperforms devicemapper" },                              configHint: { location: "/etc/containerd/config.toml", command: "sudo systemctl restart containerd", autoApply: "node-ssh" } },
              { key: "systemdCgroup", currentValue: "true",      recommendedValue: "true",      source: "/etc/containerd/config.toml", description: { ko: "systemd cgroup 드라이버 사용 여부", en: "Use systemd cgroup driver" },              impact: { ko: "kubelet과 cgroup 드라이버 불일치 시 노드 불안정", en: "Node instability if cgroup driver mismatches kubelet" },   configHint: { location: "/etc/containerd/config.toml", command: "sudo systemctl restart containerd", autoApply: "node-ssh" } },
            ],
            cniPlugin: {
              name: "Cilium",
              version: "1.15.3",
              mode: "kube-proxy replacement",
              kubeProxyReplacement: true,
              hubbleEnabled: true,
              encryptionMode: "wireguard",
              ipamMode: "cluster-pool",
              description: { ko: "eBPF 기반 CNI. kube-proxy 완전 대체, Hubble 네트워크 가시성, WireGuard 암호화 활성화", en: "eBPF CNI with full kube-proxy replacement, Hubble network visibility, and WireGuard encryption" },
              configHint: { location: "ConfigMap cilium-config (kube-system)", command: "kubectl -n kube-system edit cm cilium-config && kubectl -n kube-system rollout restart ds/cilium", autoApply: "kubectl" },
            },
            controlPlaneFlags: name.includes("master") ? [
              { component: "kube-apiserver",          flag: "--audit-log-maxsize",          currentValue: "100",          recommendedValue: "200",          description: { ko: "감사 로그 파일 최대 크기(MB)", en: "Audit log file max size (MB)" },                       impact: { ko: "로그 로테이션 주기 조정으로 디스크 사용 최적화", en: "Optimizes disk usage by tuning log rotation frequency" },    configHint: { location: "/etc/kubernetes/manifests/kube-apiserver.yaml",          command: "sudo vi /etc/kubernetes/manifests/kube-apiserver.yaml",          autoApply: "node-ssh" } },
              { component: "kube-apiserver",          flag: "--request-timeout",            currentValue: "1m0s",         recommendedValue: "3m0s",         description: { ko: "API 서버 요청 타임아웃", en: "API server request timeout" },                              impact: { ko: "대용량 리소스 조회 시 타임아웃 방지", en: "Prevents timeouts on large resource list requests" },             configHint: { location: "/etc/kubernetes/manifests/kube-apiserver.yaml",          command: "sudo vi /etc/kubernetes/manifests/kube-apiserver.yaml",          autoApply: "node-ssh" } },
              { component: "kube-controller-manager", flag: "--node-monitor-grace-period",  currentValue: "40s",          recommendedValue: "20s",          description: { ko: "노드 장애 감지 유예 기간", en: "Node failure detection grace period" },                    impact: { ko: "노드 장애 감지 및 파드 재스케줄링 속도 향상", en: "Faster node failure detection and pod rescheduling" },         configHint: { location: "/etc/kubernetes/manifests/kube-controller-manager.yaml", command: "sudo vi /etc/kubernetes/manifests/kube-controller-manager.yaml", autoApply: "node-ssh" } },
              { component: "kube-scheduler",          flag: "--profile",                    currentValue: "default-scheduler", recommendedValue: "default-scheduler", description: { ko: "스케줄러 프로파일", en: "Scheduler profile" },                              impact: { ko: "커스텀 스케줄링 정책 적용 가능", en: "Enables custom scheduling policy configuration" },                  configHint: { location: "/etc/kubernetes/manifests/kube-scheduler.yaml",           command: "sudo vi /etc/kubernetes/manifests/kube-scheduler.yaml",           autoApply: "node-ssh" } },
              { component: "etcd",                    flag: "--quota-backend-bytes",        currentValue: "2147483648",   recommendedValue: "8589934592",   description: { ko: "etcd 백엔드 저장소 최대 크기(8GiB)", en: "etcd backend storage quota (8GiB)" },              impact: { ko: "대규모 클러스터에서 etcd alarm 발생 방지", en: "Prevents etcd storage quota alarm in large clusters" },         configHint: { location: "/etc/kubernetes/manifests/etcd.yaml",                    command: "sudo vi /etc/kubernetes/manifests/etcd.yaml",                    autoApply: "node-ssh" } },
            ] : [],
          },
        }
      }
    }
    return null
  }
}

export interface PodInfo {
  name: string
  namespace: string
  status: string
  nodeName: string
  createdAt: string
  containersReady: number
  containersTotal: number
  labels: Record<string, string>
}

interface PodList {
  items: Array<{
    metadata: { name: string; namespace: string; creationTimestamp: string; labels?: Record<string, string> }
    spec: { nodeName?: string; containers: unknown[] }
    status: {
      phase: string
      containerStatuses?: Array<{ ready: boolean }>
    }
  }>
}

export async function getPodsByNode(nodeName: string): Promise<PodInfo[]> {
  try {
    assertK8sNodeName(nodeName)
    const data = await k8sFetch<PodList>(
      `/api/v1/pods?fieldSelector=spec.nodeName=${encodeURIComponent(nodeName)}`,
    )
    return data.items.map((p) => {
      const ready = p.status.containerStatuses?.filter((c) => c.ready).length ?? 0
      const total = p.spec.containers.length
      return {
        name: p.metadata.name,
        namespace: p.metadata.namespace,
        status: p.status.phase,
        nodeName: p.spec.nodeName ?? "",
        createdAt: p.metadata.creationTimestamp,
        containersReady: ready,
        containersTotal: total,
        labels: p.metadata.labels ?? {},
      }
    })
  } catch (err) {
    if (process.env.NODE_ENV === "development") {
      return [
        { name: "mock-pod-1", namespace: "default", status: "Running", nodeName, createdAt: new Date().toISOString(), containersReady: 1, containersTotal: 1, labels: { app: "frontend" } },
        { name: "mock-pod-2", namespace: "kube-system", status: "Pending", nodeName, createdAt: new Date().toISOString(), containersReady: 0, containersTotal: 1, labels: { "k8s-app": "coredns" } },
        { name: "mock-pod-3", namespace: "default", status: "Running", nodeName, createdAt: new Date().toISOString(), containersReady: 2, containersTotal: 2, labels: { app: "backend-api" } }
      ]
    }
    return []
  }
}

// --- Governance / detail drawer interfaces & helpers ---

export interface PodSummary {
  name: string
  namespace: string
  phase: string
  ready: string
  restarts: number
  node: string
  age: string
  images: string[]
}

export interface PodDetail {
  name: string
  namespace: string
  phase: string
  podIP: string
  node: string
  qosClass: string
  serviceAccount: string
  createdAt: string
  labels: Record<string, string>
  owner: { kind: string; name: string } | null
  containers: {
    name: string
    image: string
    ready: boolean
    restarts: number
    state: string
    requests: { cpu?: string; memory?: string }
    limits: { cpu?: string; memory?: string }
  }[]
  conditions: { type: string; status: string; reason?: string; message?: string }[]
}

export interface ResourceEvent {
  type: string
  reason: string
  message: string
  count: number
  firstSeen: string
  lastSeen: string
}

interface RawPod {
  metadata: {
    name: string
    namespace: string
    creationTimestamp: string
    labels?: Record<string, string>
    ownerReferences?: Array<{
      kind: string
      name: string
      uid: string
      apiVersion: string
      controller?: boolean
    }>
  }
  spec: {
    nodeName?: string
    serviceAccountName?: string
    qosClass?: string
    containers?: Array<{
      name: string
      image: string
      resources?: {
        requests?: { cpu?: string; memory?: string }
        limits?: { cpu?: string; memory?: string }
      }
    }>
    initContainers?: Array<{
      name: string
      image: string
      resources?: {
        requests?: { cpu?: string; memory?: string }
        limits?: { cpu?: string; memory?: string }
      }
    }>
  }
  status: {
    phase?: string
    podIP?: string
    qosClass?: string
    containerStatuses?: Array<{
      name: string
      image: string
      ready: boolean
      restartCount: number
      state?: {
        running?: { startedAt?: string }
        waiting?: { reason?: string; message?: string }
        terminated?: { reason?: string; message?: string }
      }
    }>
    initContainerStatuses?: Array<{
      name: string
      image: string
      ready: boolean
      restartCount: number
      state?: {
        running?: { startedAt?: string }
        waiting?: { reason?: string; message?: string }
        terminated?: { reason?: string; message?: string }
      }
    }>
    conditions?: Array<{
      type: string
      status: string
      reason?: string
      message?: string
    }>
  }
}

// 360-S3: `clusterId` (absent = DEFAULT_CLUSTER_ID, the unchanged global behavior) selects the
// cluster for the three read helpers below. The cluster is resolved BEFORE the try block so an
// unknown/unconfigured cluster surfaces as K8sClusterContextError and is never absorbed by the
// development mock fallback or the label-selector retry (which would otherwise answer with data
// from nowhere / re-query the same dead cluster).
export async function getPodsList(namespace: string, app?: string, clusterId?: string): Promise<PodSummary[]> {
  assertK8sNamespace(namespace)
  await assertClusterResolvable(clusterId)

  try {
    let pods: RawPod[] = []
    if (app) {
      const selector = `app.kubernetes.io/instance=${encodeURIComponent(app)}`
      try {
        const data = await k8sFetch<{ items?: RawPod[] }>(
          `/api/v1/namespaces/${safeK8sSegment(namespace)}/pods?labelSelector=${selector}`,
          undefined, undefined, clusterId,
        )
        pods = data.items ?? []
      } catch (err) {
        console.warn(`[getPodsList] Failed to fetch pods with label selector for app ${app}:`, err)
      }
    }

    if (!app || pods.length === 0) {
      const data = await k8sFetch<{ items?: RawPod[] }>(
        `/api/v1/namespaces/${safeK8sSegment(namespace)}/pods`,
        undefined, undefined, clusterId,
      )
      pods = data.items ?? []
    }

    return pods.map((p) => {
      const totalContainers = p.spec.containers?.length ?? 0
      const readyContainers = p.status.containerStatuses?.filter((c) => c.ready).length ?? 0
      
      let restarts = 0
      if (p.status.containerStatuses) {
        for (const c of p.status.containerStatuses) {
          restarts += c.restartCount ?? 0
        }
      }
      if (p.status.initContainerStatuses) {
        for (const c of p.status.initContainerStatuses) {
          restarts += c.restartCount ?? 0
        }
      }

      const images = Array.from(
        new Set([
          ...(p.spec.containers?.map((c) => c.image) ?? []),
          ...(p.spec.initContainers?.map((c) => c.image) ?? []),
        ])
      )

      return {
        name: p.metadata.name,
        namespace: p.metadata.namespace,
        phase: p.status.phase ?? "Unknown",
        ready: `${readyContainers}/${totalContainers}`,
        restarts,
        node: p.spec.nodeName ?? "",
        age: p.metadata.creationTimestamp,
        images,
      }
    })
  } catch (err) {
    if (err instanceof K8sClusterContextError) throw err
    console.warn(`[getPodsList] Failed to fetch pods list in ${namespace}:`, err)
    if (process.env.NODE_ENV === "development") {
      return [
        {
          name: app ? `${app}-pod-1` : "mock-pod-1",
          namespace,
          phase: "Running",
          ready: "1/1",
          restarts: 0,
          node: "mock-node-1",
          age: new Date().toISOString(),
          images: ["nginx:latest"],
        },
        {
          name: app ? `${app}-pod-2` : "mock-pod-2",
          namespace,
          phase: "Running",
          ready: "2/2",
          restarts: 1,
          node: "mock-node-2",
          age: new Date().toISOString(),
          images: ["redis:alpine", "postgres:15"],
        },
      ]
    }
    throw err
  }
}

export async function getPodDetail(namespace: string, name: string, clusterId?: string): Promise<PodDetail> {
  assertK8sNamespace(namespace)
  assertK8sName(name, "pod")
  await assertClusterResolvable(clusterId)

  try {
    const p = await k8sFetch<RawPod>(
      `/api/v1/namespaces/${safeK8sSegment(namespace)}/pods/${safeK8sSegment(name)}`,
      undefined, undefined, clusterId,
    )

    const ownerRef = p.metadata.ownerReferences?.[0]
    const owner = ownerRef ? { kind: ownerRef.kind, name: ownerRef.name } : null

    const containers = (p.spec.containers ?? []).map((c) => {
      const status = p.status.containerStatuses?.find((cs) => cs.name === c.name)
      
      let stateStr = "waiting"
      if (status?.state) {
        if (status.state.running) {
          stateStr = "running"
        } else if (status.state.waiting) {
          stateStr = status.state.waiting.reason ? `waiting:${status.state.waiting.reason}` : "waiting"
        } else if (status.state.terminated) {
          stateStr = status.state.terminated.reason ? `terminated:${status.state.terminated.reason}` : "terminated"
        }
      }

      return {
        name: c.name,
        image: c.image,
        ready: status?.ready ?? false,
        restarts: status?.restartCount ?? 0,
        state: stateStr,
        requests: {
          cpu: c.resources?.requests?.cpu,
          memory: c.resources?.requests?.memory,
        },
        limits: {
          cpu: c.resources?.limits?.cpu,
          memory: c.resources?.limits?.memory,
        },
      }
    })

    const conditions = (p.status.conditions ?? []).map((cond) => ({
      type: cond.type,
      status: cond.status,
      reason: cond.reason,
      message: cond.message,
    }))

    return {
      name: p.metadata.name,
      namespace: p.metadata.namespace,
      phase: p.status.phase ?? "Unknown",
      podIP: p.status.podIP ?? "",
      node: p.spec.nodeName ?? "",
      qosClass: p.status.qosClass ?? (p as any).spec.qosClass ?? "",
      serviceAccount: p.spec.serviceAccountName ?? "",
      createdAt: p.metadata.creationTimestamp,
      labels: p.metadata.labels ?? {},
      owner,
      containers,
      conditions,
    }
  } catch (err) {
    if (err instanceof K8sClusterContextError) throw err
    console.warn(`[getPodDetail] Failed to fetch pod detail for ${namespace}/${name}:`, err)
    if (process.env.NODE_ENV === "development") {
      return {
        name,
        namespace,
        phase: "Running",
        podIP: "10.244.1.23",
        node: "mock-node-1",
        qosClass: "Burstable",
        serviceAccount: "default",
        createdAt: new Date().toISOString(),
        labels: { app: name, tier: "frontend" },
        owner: { kind: "ReplicaSet", name: `${name}-abcde` },
        containers: [
          {
            name: "main",
            image: "nginx:latest",
            ready: true,
            restarts: 0,
            state: "running",
            requests: { cpu: "100m", memory: "128Mi" },
            limits: { cpu: "500m", memory: "512Mi" },
          },
        ],
        conditions: [
          { type: "Initialized", status: "True" },
          { type: "Ready", status: "True" },
          { type: "ContainersReady", status: "True" },
          { type: "PodScheduled", status: "True" },
        ],
      }
    }
    throw err
  }
}

export async function getResourceEvents(namespace: string, name: string, clusterId?: string): Promise<ResourceEvent[]> {
  assertK8sNamespace(namespace)
  assertK8sName(name, "resource")
  await assertClusterResolvable(clusterId)

  try {
    const selector = `involvedObject.name=${encodeURIComponent(name)}`
    const data = await k8sFetch<{
      items?: Array<{
        type: string
        reason: string
        message: string
        count?: number
        firstTimestamp?: string | null
        lastTimestamp?: string | null
        eventTime?: string | null
        metadata: {
          creationTimestamp: string
        }
      }>
    }>(
      `/api/v1/namespaces/${safeK8sSegment(namespace)}/events?fieldSelector=${selector}`,
      undefined, undefined, clusterId,
    )

    const mapped: ResourceEvent[] = (data.items ?? []).map((i) => {
      const firstSeen = i.firstTimestamp || i.metadata.creationTimestamp || i.eventTime || ""
      const lastSeen = i.lastTimestamp || i.metadata.creationTimestamp || i.eventTime || ""
      return {
        type: i.type ?? "Normal",
        reason: i.reason ?? "",
        message: i.message ?? "",
        count: i.count ?? 1,
        firstSeen,
        lastSeen,
      }
    })

    const sorted = mapped.sort((a, b) => {
      const aTime = a.lastSeen ? new Date(a.lastSeen).getTime() : 0
      const bTime = b.lastSeen ? new Date(b.lastSeen).getTime() : 0
      return bTime - aTime
    })

    return sorted.slice(0, 50)
  } catch (err) {
    if (err instanceof K8sClusterContextError) throw err
    console.warn(`[getResourceEvents] Failed to fetch events for ${namespace}/${name}:`, err)
    if (process.env.NODE_ENV === "development") {
      return [
        {
          type: "Normal",
          reason: "Scheduled",
          message: `Successfully assigned ${namespace}/${name} to mock-node-1`,
          count: 1,
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
        },
        {
          type: "Normal",
          reason: "Pulled",
          message: "Container image already present on machine",
          count: 1,
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
        },
      ]
    }
    throw err
  }
}

export interface K8sPolicyRule {
  verbs: string[]
  apiGroups?: string[]
  resources?: string[]
  resourceNames?: string[]
  nonResourceURLs?: string[]
}

export interface K8sClusterRole {
  name: string
  rules?: K8sPolicyRule[]
}

export interface K8sRole {
  name: string
  namespace: string
  rules?: K8sPolicyRule[]
}

export async function getClusterRoles(clusterId?: string): Promise<K8sClusterRole[]> {
  await assertClusterResolvable(clusterId)
  try {
    const { items, truncated } = await listBounded<{ metadata: { name: string }; rules?: K8sPolicyRule[] }>(
      "/apis/rbac.authorization.k8s.io/v1/clusterroles", { clusterId }
    )
    if (truncated) console.warn("[k8s] ClusterRoles list truncated — some roles are missing")
    return items.map((i) => ({
      name: i.metadata.name,
      rules: i.rules,
    }))
  } catch (err) {
    if (err instanceof K8sClusterContextError) throw err
    console.warn("[k8s] ClusterRoles fetch failed:", (err as Error).message)
    // The dev fixture stands in for the local cluster only; never present it as another cluster's roles.
    if (isDefaultCluster(clusterId) && process.env.NODE_ENV === "development") {
      return [
        {
          name: "cluster-admin",
          rules: [
            {
              apiGroups: ["*"],
              resources: ["*"],
              verbs: ["*"],
            },
          ],
        },
        {
          name: "admin",
          rules: [
            {
              apiGroups: ["*"],
              resources: ["*"],
              verbs: ["*"],
            },
          ],
        },
        {
          name: "view",
          rules: [
            {
              apiGroups: ["*"],
              resources: ["*"],
              verbs: ["get", "list", "watch"],
            },
          ],
        },
      ]
    }
    // D-READER-UNAVAILABLE: a failed read is an error, never an empty role list.
    return readerFailure(err, "getClusterRoles", clusterId)
  }
}

export async function getRoles(clusterId?: string): Promise<K8sRole[]> {
  await assertClusterResolvable(clusterId)
  try {
    const { items, truncated } = await listBounded<{ metadata: { name: string; namespace: string }; rules?: K8sPolicyRule[] }>(
      "/apis/rbac.authorization.k8s.io/v1/roles", { clusterId }
    )
    if (truncated) console.warn("[k8s] Roles list truncated — some roles are missing")
    return items.map((i) => ({
      name: i.metadata.name,
      namespace: i.metadata.namespace,
      rules: i.rules,
    }))
  } catch (err) {
    if (err instanceof K8sClusterContextError) throw err
    console.warn("[k8s] Roles fetch failed:", (err as Error).message)
    // The dev fixture stands in for the local cluster only; never present it as another cluster's roles.
    if (isDefaultCluster(clusterId) && process.env.NODE_ENV === "development") {
      return [
        {
          name: "namespace-editor",
          namespace: "default",
          rules: [
            {
              apiGroups: ["*"],
              resources: ["*"],
              verbs: ["create", "update", "patch", "delete"],
            },
          ],
        },
      ]
    }
    // D-READER-UNAVAILABLE: a failed read is an error, never an empty role list.
    return readerFailure(err, "getRoles", clusterId)
  }
}

export interface K8sRawPodMinimal {
  metadata: {
    name: string
    namespace: string
  }
  spec?: {
    containers?: Array<{
      name: string
      resources?: {
        requests?: {
          cpu?: string
          memory?: string
        }
      }
    }>
  }
}

// portal#52: pods can run into the thousands on a large cluster, so this follows
// continue tokens (via listBounded) instead of a single unbounded LIST, and
// returns `truncated` explicitly rather than silently dropping the tail.
// D-LIST-PAGE-378: 100 pages x 200 = 20,000 items, the same ceiling as 40 x 500.
const CLUSTER_WIDE_POD_MAX_PAGES = 100

export async function getAllPodsMinimal(): Promise<BoundedList<K8sRawPodMinimal>> {
  try {
    return await listBounded<K8sRawPodMinimal>("/api/v1/pods", { maxPages: CLUSTER_WIDE_POD_MAX_PAGES })
  } catch (err) {
    console.warn("[k8s] Failed to fetch all pods:", (err as Error).message)
    if (process.env.NODE_ENV === "development") {
      return {
        truncated: false,
        pages: 1,
        items: [
          {
            metadata: { name: "frontend-pod-1", namespace: "default" },
            spec: {
              containers: [
                { name: "web", resources: { requests: { cpu: "100m", memory: "128Mi" } } },
              ],
            },
          },
          {
            metadata: { name: "frontend-pod-2", namespace: "default" },
            spec: {
              containers: [
                { name: "web", resources: { requests: { cpu: "100m" } } },
              ],
            },
          },
          {
            metadata: { name: "backend-pod-1", namespace: "default" },
            spec: {
              containers: [
                { name: "api", resources: {} },
              ],
            },
          },
        ],
      }
    }
    // #52 review: a failed or expired pagination must not read as "empty cluster".
    return { items: [], truncated: true, pages: 0 }
  }
}

export interface K8sPodForDistribution {
  metadata: {
    name: string
    namespace: string
    ownerReferences?: Array<{
      apiVersion: string
      kind: string
      name: string
      uid: string
    }>
  }
  spec?: {
    nodeName?: string
    affinity?: {
      podAntiAffinity?: any
    }
    topologySpreadConstraints?: any[]
  }
}

export interface K8sNodeForDistribution {
  metadata: {
    name: string
    labels?: Record<string, string>
  }
}

export async function getAllNodesForDistribution(): Promise<BoundedList<K8sNodeForDistribution>> {
  try {
    return await listBounded<K8sNodeForDistribution>("/api/v1/nodes")
  } catch (err) {
    console.warn("[k8s] Failed to fetch all nodes for distribution:", (err as Error).message)
    if (process.env.NODE_ENV === "development") {
      return {
        truncated: false,
        pages: 1,
        items: [
          { metadata: { name: "node-master-1", labels: { "node-role.kubernetes.io/control-plane": "" } } },
          { metadata: { name: "node-worker-1", labels: { "kubernetes.io/hostname": "node-worker-1" } } },
          { metadata: { name: "node-worker-2", labels: { "kubernetes.io/hostname": "node-worker-2" } } },
          { metadata: { name: "node-worker-3", labels: { "kubernetes.io/hostname": "node-worker-3" } } },
        ],
      }
    }
    // #52 review: a failed or expired pagination must not read as "empty cluster".
    return { items: [], truncated: true, pages: 0 }
  }
}

export async function getAllPodsForDistribution(): Promise<BoundedList<K8sPodForDistribution>> {
  try {
    return await listBounded<K8sPodForDistribution>("/api/v1/pods", { maxPages: CLUSTER_WIDE_POD_MAX_PAGES })
  } catch (err) {
    console.warn("[k8s] Failed to fetch all pods for distribution:", (err as Error).message)
    if (process.env.NODE_ENV === "development") {
      return { truncated: false, pages: 1, items: [
        {
          metadata: {
            name: "app-auth-1",
            namespace: "auth",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-auth-12345678", uid: "uid1" }]
          },
          spec: { nodeName: "node-worker-1" }
        },
        {
          metadata: {
            name: "app-auth-2",
            namespace: "auth",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-auth-12345678", uid: "uid1" }]
          },
          spec: { nodeName: "node-worker-1" }
        },
        {
          metadata: {
            name: "app-auth-3",
            namespace: "auth",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-auth-12345678", uid: "uid1" }]
          },
          spec: { nodeName: "node-worker-1" }
        },
        {
          metadata: {
            name: "app-payment-1",
            namespace: "finance",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-payment-87654321", uid: "uid2" }]
          },
          spec: { nodeName: "node-worker-1" }
        },
        {
          metadata: {
            name: "app-payment-2",
            namespace: "finance",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-payment-87654321", uid: "uid2" }]
          },
          spec: { nodeName: "node-worker-2" }
        },
        {
          metadata: {
            name: "app-frontend-1",
            namespace: "default",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-frontend-77777777", uid: "uid3" }]
          },
          spec: {
            nodeName: "node-worker-1",
            affinity: { podAntiAffinity: {} }
          }
        },
        {
          metadata: {
            name: "app-frontend-2",
            namespace: "default",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-frontend-77777777", uid: "uid3" }]
          },
          spec: {
            nodeName: "node-worker-2",
            affinity: { podAntiAffinity: {} }
          }
        },
        {
          metadata: {
            name: "app-frontend-3",
            namespace: "default",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "app-frontend-77777777", uid: "uid3" }]
          },
          spec: {
            nodeName: "node-worker-3",
            affinity: { podAntiAffinity: {} }
          }
        },
        {
          metadata: {
            name: "leaked-app-1",
            namespace: "default",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "ReplicaSet", name: "leaked-app-66666666", uid: "uid4" }]
          },
          spec: { nodeName: "node-master-1" }
        },
        {
          metadata: {
            name: "kube-apiserver-node-master-1",
            namespace: "kube-system",
            ownerReferences: []
          },
          spec: { nodeName: "node-master-1" }
        },
        {
          metadata: {
            name: "aws-node-master-1",
            namespace: "kube-system",
            ownerReferences: [{ apiVersion: "apps/v1", kind: "DaemonSet", name: "aws-node", uid: "uid5" }]
          },
          spec: { nodeName: "node-master-1" }
        }
      ] }
    }
    // #52 review: a failed or expired pagination must not read as "empty cluster".
    return { items: [], truncated: true, pages: 0 }
  }
}

// D3 (#610): fixed-name helpers preserve the GitOps/RBAC get/update/patch-only
// boundary. Cost: no generic secret editor; add a separately reviewed helper if
// another resource is needed. GitOps creates both objects before Portal use.
const notificationSecretPath = "/api/v1/namespaces/monitoring/secrets/narwhal-notification-channels"
const notificationConfigPath = "/apis/monitoring.coreos.com/v1alpha1/namespaces/monitoring/alertmanagerconfigs/narwhal-notification-channels"

export async function getNotificationResources() {
  const [secret, config] = await Promise.all([
    k8sFetch<import("@/types/notification-channels").NotificationSecret>(notificationSecretPath),
    k8sFetch<import("@/types/notification-channels").NotificationConfig>(notificationConfigPath),
  ])
  return { secret, config }
}

export async function updateNotificationSecret(secret: import("@/types/notification-channels").NotificationSecret) {
  await k8sFetch(notificationSecretPath, { method: "PUT", body: JSON.stringify(secret) })
}

export async function patchNotificationConfig(resourceVersion: string, spec: unknown) {
  await k8sFetch(notificationConfigPath, {
    method: "PATCH",
    headers: { "Content-Type": "application/json-patch+json" },
    body: JSON.stringify([
      { op: "test", path: "/metadata/resourceVersion", value: resourceVersion },
      { op: "add", path: "/spec", value: spec },
    ]),
  })
}

// D-OSS-UPDATES-READ: read-only, bounded inventory fetchers for Settings > OSS updates.
// Uses only existing portal RBAC (ClusterRole narwhal-portal already grants get/list on
// deployments, daemonsets, statefulsets, and pods; plus an explicit 403 -> "no-permission"
// probe on the Gateway API CRD so the UI explains missing RBAC instead of pretending unknown).
export interface OssLabelSelectorRequirement {
  key: string
  operator: "In" | "NotIn" | "Exists" | "DoesNotExist" | string
  values?: string[]
}

export interface OssLabelSelector {
  matchLabels?: Record<string, string>
  matchExpressions?: OssLabelSelectorRequirement[]
}

export interface OssOwnerRef {
  kind: string
  name: string
  uid?: string
  controller?: boolean
}

export interface OssWorkloadSpecItem {
  namespace: string
  name: string
  uid?: string
  selector?: OssLabelSelector
  containers: Array<{ name: string; image: string }>
  initContainers: Array<{ name: string; image: string }>
}

export interface OssReplicaSetItem {
  namespace: string
  name: string
  uid?: string
  ownerReferences: OssOwnerRef[]
}

export interface OssPodContainerSpec {
  name: string
  /** Runtime image from status.containerStatuses[].image (empty when not yet reported). */
  image: string
  digest?: string | null
  /** Non-empty status.containerStatuses[].imageID preserved verbatim when it contains no sha256/sha512 digest. */
  imageId?: string | null
  running?: boolean
  completed?: boolean
}

export interface OssPodSpecItem {
  namespace: string
  name: string
  labels: Record<string, string>
  phase: string
  terminating?: boolean
  nodeName?: string
  mirrorAnnotation?: string
  ownerReferences?: OssOwnerRef[]
  containers: OssPodContainerSpec[]
  initContainers: OssPodContainerSpec[]
}

export type OssResourceFetch<T> =
  | { status: "ok"; data: T }
  | { status: "truncated"; resource: string }
  | { status: "no-permission"; resource: string }
  | { status: "not-found" }
  | { status: "error" }

export interface OssClusterInventory {
  serverVersion: OssResourceFetch<string | null>
  deployments: OssResourceFetch<OssWorkloadSpecItem[]>
  daemonsets: OssResourceFetch<OssWorkloadSpecItem[]>
  statefulsets: OssResourceFetch<OssWorkloadSpecItem[]>
  replicasets: OssResourceFetch<OssReplicaSetItem[]>
  pods: OssResourceFetch<OssPodSpecItem[]>
  gatewayApiCrdAnnotations: OssResourceFetch<Record<string, string>>
}

interface RawOssOwnerRef {
  kind?: string
  name?: string
  uid?: string
  controller?: boolean
}

interface RawOssWorkload {
  metadata?: { name?: string; namespace?: string; uid?: string; ownerReferences?: RawOssOwnerRef[] }
  spec?: {
    selector?: {
      matchLabels?: Record<string, string>
      matchExpressions?: Array<{ key?: string; operator?: string; values?: string[] }>
    }
    containers?: Array<{ name?: string; image?: string }>
    initContainers?: Array<{ name?: string; image?: string }>
    template?: {
      spec?: {
        containers?: Array<{ name?: string; image?: string }>
        initContainers?: Array<{ name?: string; image?: string }>
      }
    }
  }
}

interface RawOssPodStatusEntry {
  name?: string
  image?: string
  imageID?: string
  state?: {
    running?: Record<string, unknown>
    waiting?: Record<string, unknown>
    terminated?: { exitCode?: number; reason?: string }
  }
}

interface RawOssPod {
  metadata?: {
    name?: string
    namespace?: string
    labels?: Record<string, string>
    deletionTimestamp?: string
    annotations?: Record<string, string>
    ownerReferences?: RawOssOwnerRef[]
  }
  spec?: {
    nodeName?: string
    containers?: Array<{ name?: string; image?: string }>
    initContainers?: Array<{ name?: string; image?: string }>
  }
  status?: {
    phase?: string
    containerStatuses?: RawOssPodStatusEntry[]
    initContainerStatuses?: RawOssPodStatusEntry[]
  }
}

const IMAGE_DIGEST_RE = /@((?:sha256|sha512):[0-9a-fA-F]+)/
const IMAGE_ID_DIGEST_RE = /(?:^|@|\/\/|\/)((?:sha256:[0-9a-fA-F]{64}|sha512:[0-9a-fA-F]{128}))(?=$|[^0-9a-fA-F])/

function mapOwnerRefs(raw: RawOssOwnerRef[] | undefined): OssOwnerRef[] {
  return (raw ?? [])
    .filter((r): r is { kind: string; name: string; uid?: string; controller?: boolean } =>
      typeof r.kind === "string" && typeof r.name === "string",
    )
    .map((r) => ({
      kind: r.kind,
      name: r.name,
      ...(typeof r.uid === "string" && r.uid.length > 0 ? { uid: r.uid } : {}),
      ...(typeof r.controller === "boolean" ? { controller: r.controller } : {}),
    }))
}

function mapRawWorkload(item: RawOssWorkload): OssWorkloadSpecItem {
  const podSpec = item.spec?.template?.spec ?? item.spec
  const toContainers = (list: Array<{ name?: string; image?: string }> | undefined) =>
    (list ?? [])
      .filter((c): c is { name: string; image: string } => typeof c.name === "string" && typeof c.image === "string")
      .map((c) => ({ name: c.name, image: c.image }))
  const rawSel = item.spec?.selector
  const selector: OssLabelSelector | undefined = rawSel
    ? {
        ...(rawSel.matchLabels ? { matchLabels: rawSel.matchLabels } : {}),
        ...(rawSel.matchExpressions
          ? {
              matchExpressions: rawSel.matchExpressions
                .filter((e): e is { key: string; operator: string; values?: string[] } =>
                  typeof e.key === "string" && typeof e.operator === "string",
                )
                .map((e) => ({ key: e.key, operator: e.operator, ...(e.values ? { values: e.values } : {}) })),
            }
          : {}),
      }
    : undefined
  return {
    namespace: item.metadata?.namespace ?? "",
    name: item.metadata?.name ?? "",
    ...(typeof item.metadata?.uid === "string" && item.metadata.uid.length > 0 ? { uid: item.metadata.uid } : {}),
    ...(selector ? { selector } : {}),
    containers: toContainers(podSpec?.containers),
    initContainers: toContainers(podSpec?.initContainers),
  }
}

function mapRawReplicaSet(item: RawOssWorkload): OssReplicaSetItem {
  return {
    namespace: item.metadata?.namespace ?? "",
    name: item.metadata?.name ?? "",
    ...(typeof item.metadata?.uid === "string" && item.metadata.uid.length > 0 ? { uid: item.metadata.uid } : {}),
    ownerReferences: mapOwnerRefs(item.metadata?.ownerReferences),
  }
}

function mapRawPod(item: RawOssPod): OssPodSpecItem {
  const extractImageIdDigest = (imageID: string | undefined): string | null => {
    const trimmed = typeof imageID === "string" ? imageID.trim() : ""
    const m = trimmed ? IMAGE_ID_DIGEST_RE.exec(trimmed) : null
    return m ? m[1] : null
  }
  // D-OSS-STATUS-IMAGE: read what is actually running from status.*ContainerStatuses
  // (image + imageID digest + state.running), never falling back to spec.containers[].image.
  // Spec-only or non-running entries keep running: false with an empty image so
  // CrashLoop/rollout pods do not report stale spec tags as running.
  const toContainers = (
    specList: Array<{ name?: string; image?: string }> | undefined,
    statuses: RawOssPodStatusEntry[] | undefined,
    isInit: boolean,
  ): OssPodContainerSpec[] => {
    const byName = new Map<string, OssPodContainerSpec>()
    for (const s of specList ?? []) {
      if (typeof s.name !== "string") continue
      byName.set(s.name, { name: s.name, image: "", running: false, ...(isInit ? { completed: false } : {}) })
    }
    for (const entry of statuses ?? []) {
      if (typeof entry.name !== "string") continue
      const statusImage = typeof entry.image === "string" ? entry.image : ""
      const running = Boolean(entry.state?.running)
      const completed = isInit ? entry.state?.terminated?.exitCode === 0 : false
      const rawImageId = typeof entry.imageID === "string" ? entry.imageID.trim() : ""
      const imageIdDigest = extractImageIdDigest(rawImageId)
      // Observed imageID is authoritative: extract its digest when present, keep raw
      // non-empty imageID as identity when it has no digest, and fall back to
      // status.image @digest only when imageID is empty.
      const digest = imageIdDigest ?? (!rawImageId && statusImage ? IMAGE_DIGEST_RE.exec(statusImage)?.[1] ?? null : null)
      const rawIdentity = !imageIdDigest && rawImageId ? rawImageId : null
      byName.set(entry.name, {
        name: entry.name,
        image: statusImage,
        ...(digest ? { digest } : {}),
        ...(rawIdentity ? { imageId: rawIdentity } : {}),
        running,
        ...(isInit ? { completed } : {}),
      })
    }
    return [...byName.values()]
  }
  const ownerReferences = mapOwnerRefs(item.metadata?.ownerReferences)
  const mirrorAnnotation = item.metadata?.annotations?.["kubernetes.io/config.mirror"]
  return {
    namespace: item.metadata?.namespace ?? "",
    name: item.metadata?.name ?? "",
    labels: item.metadata?.labels ?? {},
    phase: item.status?.phase ?? "",
    ...(item.metadata?.deletionTimestamp ? { terminating: true } : {}),
    ...(typeof item.spec?.nodeName === "string" && item.spec.nodeName.length > 0 ? { nodeName: item.spec.nodeName } : {}),
    ...(typeof mirrorAnnotation === "string" && mirrorAnnotation.length > 0 ? { mirrorAnnotation } : {}),
    ...(ownerReferences.length > 0 ? { ownerReferences } : {}),
    containers: toContainers(item.spec?.containers, item.status?.containerStatuses, false),
    initContainers: toContainers(item.spec?.initContainers, item.status?.initContainerStatuses, true),
  }
}

function mapOssFetchError<T>(resource: string, err: unknown): OssResourceFetch<T> {
  if (err instanceof K8sCredentialError || err instanceof K8sTokenError) return { status: "no-permission", resource }
  if (err instanceof K8sHttpError && err.status === 404) return { status: "not-found" }
  console.warn(`[oss-updates] K8s read failed (${resource}):`, err instanceof Error ? err.message : err)
  return { status: "error" }
}

async function fetchOssResource<T>(resource: string, fn: () => Promise<T>): Promise<OssResourceFetch<T>> {
  try {
    return { status: "ok", data: await fn() }
  } catch (err) {
    return mapOssFetchError(resource, err)
  }
}

async function fetchOssBoundedResource<Raw, Out>(
  resource: string,
  fn: () => Promise<BoundedList<Raw>>,
  mapper: (item: Raw) => Out,
): Promise<OssResourceFetch<Out[]>> {
  try {
    const res = await fn()
    // D-OSS-TRUNCATED: a bounded list that hit maxPages/expired is incomplete;
    // propagate truncated so affected rows stay unknown instead of false in-sync.
    if (res.truncated) return { status: "truncated", resource }
    return { status: "ok", data: res.items.map(mapper) }
  } catch (err) {
    return mapOssFetchError(resource, err)
  }
}

export async function getOssClusterInventory(): Promise<OssClusterInventory> {
  const [
    serverVersion,
    deployments,
    daemonsets,
    statefulsets,
    replicasets,
    pods,
    gatewayApiCrdAnnotations,
  ] = await Promise.all([
    fetchOssResource("/version", async () => {
      const v = await k8sFetch<{ gitVersion?: string }>("/version")
      return typeof v.gitVersion === "string" ? v.gitVersion : null
    }),
    fetchOssBoundedResource("deployments.apps", () => listBounded<RawOssWorkload>("/apis/apps/v1/deployments"), mapRawWorkload),
    fetchOssBoundedResource("daemonsets.apps", () => listBounded<RawOssWorkload>("/apis/apps/v1/daemonsets"), mapRawWorkload),
    fetchOssBoundedResource("statefulsets.apps", () => listBounded<RawOssWorkload>("/apis/apps/v1/statefulsets"), mapRawWorkload),
    fetchOssBoundedResource("replicasets.apps", () => listBounded<RawOssWorkload>("/apis/apps/v1/replicasets"), mapRawReplicaSet),
    fetchOssBoundedResource("pods", () => listBounded<RawOssPod>("/api/v1/pods"), mapRawPod),
    fetchOssResource("customresourcedefinitions.apiextensions.k8s.io", async () => {
      const crd = await k8sFetch<{ metadata?: { annotations?: Record<string, string> } }>(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/gateways.gateway.networking.k8s.io",
      )
      return crd.metadata?.annotations ?? {}
    }),
  ])

  return {
    serverVersion,
    deployments,
    daemonsets,
    statefulsets,
    replicasets,
    pods,
    gatewayApiCrdAnnotations,
  }
}

// --- KISA live control read-only fetchers (D-KISA-LIVE) ---
// Explicit discriminated outcomes (ok | not-found | forbidden | truncated | error) so KISA
// controls never silently convert 403/5xx/truncation into an empty list or false pass.

export type KisaFetchResult<T> =
  | { status: "ok"; data: T }
  | { status: "not-found" }
  | { status: "forbidden"; resource: string }
  | { status: "truncated"; resource: string }
  | { status: "error"; resource: string; message: string }

export interface KisaRawContainer {
  name?: string
  image?: string
  command?: string[]
  args?: string[]
  env?: Array<{
    name?: string
    value?: string
    valueFrom?: { secretKeyRef?: { name?: string; key?: string } }
  }>
}

export interface KisaRawPodSpec {
  serviceAccountName?: string
  serviceAccount?: string
  automountServiceAccountToken?: boolean
  containers?: KisaRawContainer[]
  initContainers?: KisaRawContainer[]
}

export interface KisaRawDeployment {
  metadata?: { name?: string; namespace?: string; labels?: Record<string, string>; generation?: number }
  spec?: {
    replicas?: number
    paused?: boolean
    template?: {
      metadata?: { labels?: Record<string, string> }
      spec?: KisaRawPodSpec
    }
  }
  status?: {
    observedGeneration?: number
    replicas?: number
    updatedReplicas?: number
    readyReplicas?: number
    availableReplicas?: number
  }
}

export interface KisaRawStatefulSet {
  metadata?: { name?: string; namespace?: string }
  spec?: {
    template?: {
      spec?: KisaRawPodSpec
    }
  }
}

export interface KisaRawCronJob {
  metadata?: { name?: string; namespace?: string }
  spec?: {
    suspend?: boolean
    jobTemplate?: {
      spec?: {
        template?: {
          spec?: KisaRawPodSpec
        }
      }
    }
  }
}

export interface KisaSecretMetadata {
  name: string
  namespace: string
  labels: Record<string, string>
  annotationKeys: string[]
}

export interface KisaNetworkPolicyPeer {
  podSelector?: { matchLabels?: Record<string, string>; matchExpressions?: Array<{ key: string; operator: string; values?: string[] }> }
  namespaceSelector?: { matchLabels?: Record<string, string>; matchExpressions?: Array<{ key: string; operator: string; values?: string[] }> }
  ipBlock?: { cidr?: string; except?: string[] }
}

export interface KisaRawNetworkPolicy {
  metadata?: { name?: string; namespace?: string }
  spec?: {
    podSelector?: { matchLabels?: Record<string, string>; matchExpressions?: Array<{ key: string; operator: string; values?: string[] }> }
    policyTypes?: string[]
    ingress?: Array<{
      from?: KisaNetworkPolicyPeer[]
      ports?: Array<{ port?: number | string; protocol?: string }>
    }>
    egress?: unknown[]
    [key: string]: unknown
  }
}

export interface KisaCiliumPolicyRule {
  endpointSelector?: { matchLabels?: Record<string, string>; matchExpressions?: Array<{ key: string; operator: string; values?: string[] }> }
  [key: string]: unknown
}

export interface KisaRawCiliumNetworkPolicy {
  metadata?: { name?: string; namespace?: string }
  spec?: KisaCiliumPolicyRule
  specs?: KisaCiliumPolicyRule[]
  [key: string]: unknown
}

export interface KisaRawCiliumClusterwideNetworkPolicy {
  metadata?: { name?: string }
  spec?: KisaCiliumPolicyRule
  specs?: KisaCiliumPolicyRule[]
  [key: string]: unknown
}

export interface KisaRawPeerAuthentication {
  metadata?: { name?: string; namespace?: string; creationTimestamp?: string }
  spec?: {
    selector?: { matchLabels?: Record<string, string>; matchExpressions?: unknown[] }
    mtls?: { mode?: string }
    portLevelMtls?: Record<string, { mode?: string }>
  }
}

export interface KisaRawAlertmanagerReceiver {
  name?: string
  slackConfigs?: unknown[]
  emailConfigs?: unknown[]
  webhookConfigs?: unknown[]
  pagerdutyConfigs?: unknown[]
  opsgenieConfigs?: unknown[]
  msteamsConfigs?: unknown[]
  msteamsv2Configs?: unknown[]
  wechatConfigs?: unknown[]
  victoropsConfigs?: unknown[]
  pushoverConfigs?: unknown[]
  snsConfigs?: unknown[]
  telegramConfigs?: unknown[]
  webexConfigs?: unknown[]
  discordConfigs?: unknown[]
  rocketchatConfigs?: unknown[]
  [key: string]: unknown
}

export interface KisaRawAlertmanagerRoute {
  receiver?: string
  routes?: KisaRawAlertmanagerRoute[]
}

export interface KisaRawAlertmanagerConfig {
  metadata?: { name?: string; namespace?: string }
  spec?: {
    route?: KisaRawAlertmanagerRoute
    receivers?: KisaRawAlertmanagerReceiver[]
  }
}

export interface KisaRawPodStatus {
  metadata?: {
    name?: string
    namespace?: string
    labels?: Record<string, string>
    deletionTimestamp?: string
  }
  spec?: {
    containers?: Array<{ name?: string; image?: string }>
    initContainers?: Array<{ name?: string; image?: string }>
  }
  status?: {
    phase?: string
    conditions?: Array<{ type?: string; status?: string }>
    containerStatuses?: Array<{ name?: string; ready?: boolean; image?: string }>
  }
}

export interface KisaRawClusterPolicyRuleValidate {
  failureAction?: string
  validationFailureAction?: string
  validationActions?: string[]
  failureActionOverrides?: Array<{ action?: string; namespaceSelector?: unknown }>
  pattern?: unknown
  anyPattern?: unknown[]
  deny?: unknown
  foreach?: unknown[]
  cel?: { expressions?: Array<{ expression?: string }> }
}

export interface KisaRawClusterPolicyVerifyImage {
  imageReferences?: string[]
  required?: boolean
  failureAction?: string
  validationFailureAction?: string
  validationActions?: string[]
  attestors?: unknown[]
  key?: string
  attestations?: unknown[]
}

export interface KisaRawClusterPolicyRule {
  name?: string
  match?: Record<string, unknown>
  exclude?: Record<string, unknown>
  validationFailureAction?: string
  validationActions?: string[]
  failureAction?: string
  validate?: KisaRawClusterPolicyRuleValidate
  verifyImages?: KisaRawClusterPolicyVerifyImage[]
}

export interface KisaRawClusterPolicy {
  kind?: string
  metadata?: {
    name?: string
    generation?: number
    managedFields?: Array<{ time?: string }>
  }
  spec?: {
    admission?: boolean
    emitWarning?: boolean
    validationFailureAction?: string
    failureAction?: string
    validationFailureActionOverrides?: Array<{ action?: string; namespaceSelector?: unknown }>
    failureActionOverrides?: Array<{ action?: string; namespaceSelector?: unknown }>
    background?: boolean
    rules?: KisaRawClusterPolicyRule[]
    [key: string]: unknown
  }
  status?: {
    conditions?: Array<{ type?: string; status?: string }>
    /** policies.kyverno.io CEL types: readiness is conditionStatus.ready (D-KYV-CEL). */
    conditionStatus?: { ready?: boolean }
  }
}

export interface KisaRawPolicyReport {
  metadata?: { name?: string; namespace?: string }
  scope?: { kind?: string; name?: string; namespace?: string }
  results?: Array<{
    policy?: string
    rule?: string
    result?: string
    message?: string
    timestamp?: { seconds?: number }
    resources?: Array<{ kind?: string; name?: string; namespace?: string }>
  }>
}

export interface KisaRawReplicaSet {
  metadata?: {
    name?: string
    namespace?: string
    annotations?: Record<string, string>
    ownerReferences?: Array<{ kind?: string; name?: string }>
  }
  spec?: { replicas?: number }
  status?: { replicas?: number; terminatingReplicas?: number }
}

export interface KisaRawNamedObject {
  metadata?: { name?: string; namespace?: string }
}

export interface KisaWorkloadInventory {
  pods: KisaFetchResult<KisaRawPodStatus[]>
  replicasets: KisaFetchResult<KisaRawReplicaSet[]>
  deployments: KisaFetchResult<KisaRawNamedObject[]>
  statefulsets: KisaFetchResult<KisaRawNamedObject[]>
  daemonsets: KisaFetchResult<KisaRawNamedObject[]>
  cronjobs: KisaFetchResult<KisaRawNamedObject[]>
}

export interface KisaRbacSnapshot {
  clusterRoleBindings: KisaFetchResult<Array<{
    metadata: { name: string; labels?: Record<string, string>; annotations?: Record<string, string> }
    roleRef: { kind: string; name: string }
    subjects?: Array<{ kind: string; name: string; namespace?: string }>
  }>>
  roleBindings: KisaFetchResult<Array<{
    metadata: { name: string; namespace: string; labels?: Record<string, string>; annotations?: Record<string, string> }
    roleRef: { kind: string; name: string }
    subjects?: Array<{ kind: string; name: string; namespace?: string }>
  }>>
  clusterRoles: KisaFetchResult<Array<{ metadata: { name: string }; rules?: K8sPolicyRule[] }>>
  roles: KisaFetchResult<Array<{ metadata: { name: string; namespace: string }; rules?: K8sPolicyRule[] }>>
}

// D-382-3: a missing/empty/unreadable SA token maps to "forbidden" on purpose.
// The KISA result type has no separate credential state, and K8sCredentialError
// already maps to the same value here. Escape hatch: add a distinct state to
// KisaFetchResult and map K8sTokenError to it.
function mapKisaFetchError<T>(resource: string, err: unknown): KisaFetchResult<T> {
  if (err instanceof K8sCredentialError || err instanceof K8sTokenError) return { status: "forbidden", resource }
  if (err instanceof K8sHttpError && err.status === 404) return { status: "not-found" }
  return { status: "error", resource, message: err instanceof Error ? err.message : String(err) }
}

async function fetchKisaSingle<T>(resource: string, path: string, init?: RequestInit): Promise<KisaFetchResult<T>> {
  try {
    return { status: "ok", data: await k8sFetch<T>(path, init) }
  } catch (err) {
    return mapKisaFetchError(resource, err)
  }
}

async function fetchKisaList<T>(resource: string, path: string, maxPages = DEFAULT_LIST_MAX_PAGES): Promise<KisaFetchResult<T[]>> {
  try {
    const list = await listBounded<T>(path, { maxPages })
    if (list.truncated) return { status: "truncated", resource }
    return { status: "ok", data: list.items }
  } catch (err) {
    return mapKisaFetchError(resource, err)
  }
}

export async function getKisaDeployment(namespace: string, name: string): Promise<KisaFetchResult<KisaRawDeployment>> {
  return fetchKisaSingle(
    `deployments.apps/${namespace}/${name}`,
    `/apis/apps/v1/namespaces/${safeK8sSegment(namespace)}/deployments/${safeK8sSegment(name)}`,
  )
}

export async function getKisaStatefulSet(namespace: string, name: string): Promise<KisaFetchResult<KisaRawStatefulSet>> {
  return fetchKisaSingle(
    `statefulsets.apps/${namespace}/${name}`,
    `/apis/apps/v1/namespaces/${safeK8sSegment(namespace)}/statefulsets/${safeK8sSegment(name)}`,
  )
}

export async function getKisaCronJob(namespace: string, name: string): Promise<KisaFetchResult<KisaRawCronJob>> {
  return fetchKisaSingle(
    `cronjobs.batch/${namespace}/${name}`,
    `/apis/batch/v1/namespaces/${safeK8sSegment(namespace)}/cronjobs/${safeK8sSegment(name)}`,
  )
}

// D-KISA-SECRET-META: request PartialObjectMetadata so Secret .data never crosses the wire.
// ClusterRole narwhal-portal intentionally has NO secrets read in storage; under the portal SA
// this returns { status: "forbidden" } and KISA-SEC-01 degrades that sub-signal to not evaluated.
export async function getKisaSecretMetadata(namespace: string, name: string): Promise<KisaFetchResult<KisaSecretMetadata>> {
  const res = await fetchKisaSingle<{
    kind?: string
    metadata?: { name?: string; namespace?: string; labels?: Record<string, string>; annotations?: Record<string, string> }
  }>(
    `secrets/${namespace}/${name}`,
    `/api/v1/namespaces/${safeK8sSegment(namespace)}/secrets/${safeK8sSegment(name)}`,
    { headers: { Accept: "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1" } },
  )
  if (res.status !== "ok") return res
  const meta = res.data.metadata ?? {}
  return {
    status: "ok",
    data: {
      name: meta.name ?? name,
      namespace: meta.namespace ?? namespace,
      labels: meta.labels ?? {},
      annotationKeys: Object.keys(meta.annotations ?? {}),
    },
  }
}

export async function getKisaNamespacedNetworkPolicies(namespace: string): Promise<KisaFetchResult<KisaRawNetworkPolicy[]>> {
  return fetchKisaList(
    `networkpolicies.networking.k8s.io/${namespace}`,
    `/apis/networking.k8s.io/v1/namespaces/${safeK8sSegment(namespace)}/networkpolicies`,
  )
}

export async function getKisaCiliumNetworkPolicies(): Promise<KisaFetchResult<KisaRawCiliumNetworkPolicy[]>> {
  return fetchKisaList<KisaRawCiliumNetworkPolicy>(
    "ciliumnetworkpolicies.cilium.io",
    "/apis/cilium.io/v2/ciliumnetworkpolicies",
  )
}

export async function getKisaNamespacedCiliumNetworkPolicies(namespace: string): Promise<KisaFetchResult<KisaRawCiliumNetworkPolicy[]>> {
  return fetchKisaList<KisaRawCiliumNetworkPolicy>(
    `ciliumnetworkpolicies.cilium.io/${namespace}`,
    `/apis/cilium.io/v2/namespaces/${safeK8sSegment(namespace)}/ciliumnetworkpolicies`,
  )
}

export async function getKisaCiliumClusterwideNetworkPolicies(): Promise<KisaFetchResult<KisaRawCiliumClusterwideNetworkPolicy[]>> {
  return fetchKisaList<KisaRawCiliumClusterwideNetworkPolicy>(
    "ciliumclusterwidenetworkpolicies.cilium.io",
    "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies",
  )
}

export async function getKisaPeerAuthentications(): Promise<KisaFetchResult<KisaRawPeerAuthentication[]>> {
  return fetchKisaList("peerauthentications.security.istio.io", "/apis/security.istio.io/v1/peerauthentications")
}

export async function getKisaNotificationConfig(): Promise<KisaFetchResult<KisaRawAlertmanagerConfig>> {
  return fetchKisaSingle("alertmanagerconfigs.monitoring.coreos.com/monitoring/narwhal-notification-channels", notificationConfigPath)
}

export async function getKisaNamespacedPods(namespace: string): Promise<KisaFetchResult<KisaRawPodStatus[]>> {
  return fetchKisaList(`pods/${namespace}`, `/api/v1/namespaces/${safeK8sSegment(namespace)}/pods`)
}

// D-KYV-CEL: merge lists read from the CEL policy types and the legacy kyverno.io types. A resource that
// is not served (404) contributes nothing; only when every list is not-found is the result not-found, and any
// other failure (forbidden, error, truncated) wins so a partial view is never reported as complete.
function unionKisaLists<T>(lists: KisaFetchResult<T[]>[]): KisaFetchResult<T[]> {
  const bad = lists.find((l) => l.status !== "ok" && l.status !== "not-found")
  if (bad) return bad
  const ok = lists.flatMap((l) => (l.status === "ok" ? [l.data] : []))
  return ok.length === 0 ? lists[0] : { status: "ok", data: ok.flat() }
}

export async function getKisaKyvernoClusterPolicies(): Promise<KisaFetchResult<KisaRawClusterPolicy[]>> {
  // The CEL policy types first (their digest is computed from the object as served), then the legacy
  // ClusterPolicy for clusters still on Kyverno < 1.20.
  const lists = await Promise.all([
    ...CEL_CLUSTER_POLICY_PATHS.map(async (path): Promise<KisaFetchResult<KisaRawClusterPolicy[]>> => {
      const res = await fetchKisaList<KisaRawClusterPolicy>(`${path.slice(path.lastIndexOf("/") + 1)}.policies.kyverno.io`, path)
      return res.status === "ok" ? { status: "ok", data: res.data.map((p) => ({ ...p, kind: p.kind ?? CEL_KIND_BY_PATH[path] })) } : res
    }),
    fetchKisaList<KisaRawClusterPolicy>("clusterpolicies.kyverno.io", "/apis/kyverno.io/v1/clusterpolicies"),
  ])
  return unionKisaLists(lists)
}

export async function getKisaPolicyReports(): Promise<KisaFetchResult<KisaRawPolicyReport[]>> {
  return fetchKisaList("policyreports.wgpolicyk8s.io", "/apis/wgpolicyk8s.io/v1alpha2/policyreports", CLUSTER_WIDE_POD_MAX_PAGES)
}

export async function getKisaWorkloadInventory(): Promise<KisaWorkloadInventory> {
  const [pods, replicasets, deployments, statefulsets, daemonsets, cronjobs] = await Promise.all([
    fetchKisaList<KisaRawPodStatus>("pods", "/api/v1/pods", CLUSTER_WIDE_POD_MAX_PAGES),
    fetchKisaList<KisaRawReplicaSet>("replicasets.apps", "/apis/apps/v1/replicasets", CLUSTER_WIDE_POD_MAX_PAGES),
    fetchKisaList<KisaRawNamedObject>("deployments.apps", "/apis/apps/v1/deployments"),
    fetchKisaList<KisaRawNamedObject>("statefulsets.apps", "/apis/apps/v1/statefulsets"),
    fetchKisaList<KisaRawNamedObject>("daemonsets.apps", "/apis/apps/v1/daemonsets"),
    fetchKisaList<KisaRawNamedObject>("cronjobs.batch", "/apis/batch/v1/cronjobs"),
  ])
  return { pods, replicasets, deployments, statefulsets, daemonsets, cronjobs }
}

export async function getKisaRbacSnapshot(): Promise<KisaRbacSnapshot> {
  const [clusterRoleBindings, roleBindings, clusterRoles, roles] = await Promise.all([
    fetchKisaList<{
      metadata: { name: string; labels?: Record<string, string>; annotations?: Record<string, string> }
      roleRef: { kind: string; name: string }
      subjects?: Array<{ kind: string; name: string; namespace?: string }>
    }>(
      "clusterrolebindings.rbac.authorization.k8s.io",
      "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
    ),
    fetchKisaList<{
      metadata: { name: string; namespace: string; labels?: Record<string, string>; annotations?: Record<string, string> }
      roleRef: { kind: string; name: string }
      subjects?: Array<{ kind: string; name: string; namespace?: string }>
    }>(
      "rolebindings.rbac.authorization.k8s.io",
      "/apis/rbac.authorization.k8s.io/v1/rolebindings",
    ),
    fetchKisaList<{ metadata: { name: string }; rules?: K8sPolicyRule[] }>(
      "clusterroles.rbac.authorization.k8s.io",
      "/apis/rbac.authorization.k8s.io/v1/clusterroles",
    ),
    fetchKisaList<{ metadata: { name: string; namespace: string }; rules?: K8sPolicyRule[] }>(
      "roles.rbac.authorization.k8s.io",
      "/apis/rbac.authorization.k8s.io/v1/roles",
    ),
  ])
  return { clusterRoleBindings, roleBindings, clusterRoles, roles }
}

export async function getKisaApiServerPods(): Promise<KisaFetchResult<ApiServerPodInfo[]>> {
  const res = await fetchKisaList<ApiServerPodList["items"][number]>(
    "pods/kube-system",
    "/api/v1/namespaces/kube-system/pods?labelSelector=component%3Dkube-apiserver",
  )
  if (res.status !== "ok") return res
  return { status: "ok", data: res.data.map(mapApiServerPod) }
}

export async function getKisaNamespaces(): Promise<KisaFetchResult<NamespaceInfo[]>> {
  const res = await fetchKisaList<RawNamespace>("namespaces", "/api/v1/namespaces")
  if (res.status !== "ok") return res
  return { status: "ok", data: res.data.map(toNamespaceInfo) }
}

export async function getKisaNetworkPolicies(): Promise<KisaFetchResult<KisaRawNetworkPolicy[]>> {
  return fetchKisaList<KisaRawNetworkPolicy>(
    "networkpolicies.networking.k8s.io",
    "/apis/networking.k8s.io/v1/networkpolicies",
  )
}

export async function getKisaCertificates(): Promise<KisaFetchResult<Certificate[]>> {
  const res = await fetchKisaList<RawCertificate>(
    "certificates.cert-manager.io",
    "/apis/cert-manager.io/v1/certificates",
  )
  if (res.status !== "ok") return res
  return { status: "ok", data: res.data.map(mapCertificate) }
}

export async function getKisaKyvernoPolicies(): Promise<KisaFetchResult<KyvernoPolicy[]>> {
  const [celCluster, celNamespaced, cluster, namespaced] = await Promise.all([
    Promise.all(CEL_CLUSTER_POLICY_PATHS.map((path) => fetchKisaList<CelPolicyRaw>(`${path.slice(path.lastIndexOf("/") + 1)}.policies.kyverno.io`, path))),
    Promise.all(CEL_NAMESPACED_POLICY_PATHS.map((path) => fetchKisaList<CelPolicyRaw>(`${path.slice(path.lastIndexOf("/") + 1)}.policies.kyverno.io`, path))),
    fetchKisaList<PolicyItem>("clusterpolicies.kyverno.io", "/apis/kyverno.io/v1/clusterpolicies"),
    fetchKisaList<PolicyItem>("policies.kyverno.io", "/apis/kyverno.io/v1/policies"),
  ])
  const project = (paths: readonly string[], lists: KisaFetchResult<CelPolicyRaw[]>[]) =>
    lists.map((l, i): KisaFetchResult<PolicyItem[]> =>
      l.status === "ok" ? { status: "ok", data: l.data.map((p) => celPolicyAsLegacy(p, CEL_KIND_BY_PATH[paths[i]]) as unknown as PolicyItem) } : l)
  const clusterAll = unionKisaLists([...project(CEL_CLUSTER_POLICY_PATHS, celCluster), cluster])
  const namespacedAll = unionKisaLists([...project(CEL_NAMESPACED_POLICY_PATHS, celNamespaced), namespaced])
  if (clusterAll.status !== "ok") return clusterAll
  if (namespacedAll.status !== "ok") return namespacedAll
  return {
    status: "ok",
    data: [
      ...clusterAll.data.map((i) => mapPolicy(i, "cluster")),
      ...namespacedAll.data.map((i) => mapPolicy(i, "namespace")),
    ],
  }
}
