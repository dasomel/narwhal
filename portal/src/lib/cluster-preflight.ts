/**
 * Cluster preflight probe (360-S2).
 *
 * D-PREFLIGHT: probes ONE registered cluster with THAT cluster's own resolved
 * credentials (resolveClusterCredentials(cluster)) — it never calls the global
 * K8S_API_SERVER/K8S_SA_TOKEN helpers, so a misconfigured member can never be
 * "verified" with the primary's token. Two requests: GET /version (reachability,
 * TLS, version; the API server usually serves it anonymously, so it proves
 * nothing about auth) and GET /api/v1/namespaces?limit=1 (the read the Portal's
 * ClusterRole already grants; 2xx = auth ok, 401/403 = not). Output carries
 * booleans, the version string, timing and a short reason code — never token or
 * CA bytes, never the upstream body. Cost: two round trips; fine for an
 * admin-triggered check.
 */
import { clusterFetch } from "./cluster-transport"
import { HttpClientError } from "./http-client"
import { deriveClusterHealth, resolveClusterCredentials } from "./cluster-registry"
import type { Cluster, ClusterPreflightResult } from "@/types/cluster"

const PROBE_TIMEOUT_MS = 5_000

const TLS_ERROR_CODES = new Set([
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "CERT_UNTRUSTED",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "HOSTNAME_MISMATCH",
])

function causeCode(err: unknown): string | null {
  const cause = err instanceof HttpClientError ? (err.cause as { code?: unknown } | undefined) : undefined
  return typeof cause?.code === "string" ? cause.code : null
}

function result(
  cluster: Cluster,
  fields: Partial<Omit<ClusterPreflightResult, "clusterId" | "measuredAt" | "status">>,
): ClusterPreflightResult {
  const base = {
    clusterId: cluster.id,
    reachable: false,
    authOk: false,
    tlsOk: false,
    kubernetesVersion: null,
    latencyMs: null,
    measuredAt: new Date().toISOString(),
    error: null,
    ...fields,
  }
  return {
    ...base,
    status: deriveClusterHealth({
      reachable: base.reachable,
      authenticated: base.authOk,
      versionKnown: base.kubernetesVersion !== null,
    }),
  }
}

export async function runClusterPreflight(cluster: Cluster): Promise<ClusterPreflightResult> {
  const credentials = resolveClusterCredentials(cluster)
  if (!credentials || credentials.token.length === 0) {
    return result(cluster, { error: "credentials-not-configured" })
  }
  const secure = credentials.apiServer.startsWith("https://")
  if (process.env.NODE_ENV === "production" && !secure) {
    return result(cluster, { error: "https-required" })
  }
  // Same rule as k8s-client: plain http:// never carries a Bearer.
  const headers: Record<string, string> = { Accept: "application/json", ...(secure ? { Authorization: `Bearer ${credentials.token}` } : {}) }
  const opts = { ca: credentials.ca, timeoutMs: PROBE_TIMEOUT_MS, maxResponseBytes: 1024 * 1024 }
  const started = performance.now()
  const elapsed = () => Math.round(performance.now() - started)

  let version: string | null = null
  try {
    const res = await clusterFetch(`${credentials.apiServer}/version`, { method: "GET", headers }, opts)
    if (res.ok) {
      const body = (await res.json().catch(() => null)) as { gitVersion?: unknown } | null
      version = typeof body?.gitVersion === "string" ? body.gitVersion : null
    } else if (res.status !== 401 && res.status !== 403) {
      return result(cluster, { reachable: true, tlsOk: true, latencyMs: elapsed(), error: `unexpected-status-${res.status}` })
    }
  } catch (err) {
    const code = causeCode(err)
    if (code && TLS_ERROR_CODES.has(code)) {
      // TCP connected, certificate chain rejected: reachable, but TLS (and therefore auth) not ok.
      return result(cluster, { reachable: true, tlsOk: false, latencyMs: elapsed(), error: "tls-verification-failed" })
    }
    const kind = err instanceof HttpClientError ? err.kind : "network"
    return result(cluster, { latencyMs: elapsed(), error: kind === "timeout" ? "timeout" : "unreachable" })
  }

  try {
    const res = await clusterFetch(`${credentials.apiServer}/api/v1/namespaces?limit=1`, { method: "GET", headers }, opts)
    const latencyMs = elapsed()
    if (res.ok) return result(cluster, { reachable: true, tlsOk: true, authOk: true, kubernetesVersion: version, latencyMs })
    const error = res.status === 401 ? "unauthorized" : res.status === 403 ? "forbidden" : `unexpected-status-${res.status}`
    return result(cluster, { reachable: true, tlsOk: true, kubernetesVersion: version, latencyMs, error })
  } catch (err) {
    const kind = err instanceof HttpClientError ? err.kind : "network"
    return result(cluster, { reachable: true, tlsOk: true, kubernetesVersion: version, latencyMs: elapsed(), error: kind === "timeout" ? "timeout" : "unreachable" })
  }
}
