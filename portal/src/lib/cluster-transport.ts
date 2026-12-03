/**
 * Per-cluster TLS transport (360-S2).
 *
 * D-CA-TRANSPORT: trust for one cluster's API server is its own CA bundle
 * (`caFile`), applied through a per-request node:https agent — NOT undici
 * (`undici` is only a transitive dependency here, so it cannot be imported
 * without a dependency change) and NEVER NODE_TLS_REJECT_UNAUTHORIZED or
 * `rejectUnauthorized: false`. The agent is created per request and destroyed
 * after it, so a rotated CA takes effect on the next call. Cost: a request via
 * this path skips fetchWithPolicy's retry/correlation (K8S_POLICY already
 * disables retry for Kubernetes calls); it keeps timeout, abort and the response
 * size cap, and errors are HttpClientError (URL redacted, no header values).
 */
import { Agent, request as httpsRequest } from "https"
import { request as httpRequest } from "http"
import { DEFAULT_MAX_RESPONSE_BYTES, HttpClientError } from "./http-client"

export interface ClusterTransportOptions {
  /** PEM CA bundle that is the sole trust anchor for this request. */
  ca?: string
  /** Socket idle timeout. */
  timeoutMs: number
  /** Total request deadline (connect to last body byte); defaults to timeoutMs. */
  deadlineMs?: number
  maxResponseBytes?: number
}

export function clusterFetch(url: string, init: RequestInit, opts: ClusterTransportOptions): Promise<Response> {
  const target = new URL(url)
  const isHttps = target.protocol === "https:"
  const maxBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES
  const headers: Record<string, string> = {}
  new Headers(init.headers).forEach((value, key) => {
    headers[key] = value
  })
  if (init.body !== undefined && init.body !== null && typeof init.body !== "string") {
    return Promise.reject(new HttpClientError("network", url, new TypeError("clusterFetch supports only string request bodies")))
  }
  const agent = isHttps ? new Agent({ ca: opts.ca, keepAlive: false }) : undefined

  return new Promise<Response>((resolveResponse, reject) => {
    let settled = false
    // Total deadline: the socket idle timeout alone lets a slow-drip server hold the request open forever.
    const deadline = setTimeout(() => {
      req.destroy()
      fail("timeout")
    }, opts.deadlineMs ?? opts.timeoutMs)
    const fail = (kind: "timeout" | "network" | "aborted" | "response-too-large", cause?: unknown) => {
      if (settled) return
      settled = true
      clearTimeout(deadline)
      agent?.destroy()
      reject(new HttpClientError(kind, url, cause))
    }
    const send = isHttps ? httpsRequest : httpRequest
    const req = send(
      target,
      { method: init.method ?? "GET", headers, agent, timeout: opts.timeoutMs },
      (res) => {
        const chunks: Buffer[] = []
        let total = 0
        res.on("data", (chunk: Buffer) => {
          total += chunk.length
          if (total > maxBytes) {
            res.destroy()
            fail("response-too-large")
            return
          }
          chunks.push(chunk)
        })
        res.on("error", (err) => fail("network", err))
        res.on("end", () => {
          if (settled) return
          settled = true
          clearTimeout(deadline)
          agent?.destroy()
          const status = res.statusCode ?? 502
          const noBody = status === 204 || status === 205 || status === 304
          resolveResponse(new Response(noBody ? null : Buffer.concat(chunks), { status, headers: { "content-type": String(res.headers["content-type"] ?? "application/json") } }))
        })
      },
    )
    req.on("timeout", () => {
      req.destroy()
      fail("timeout")
    })
    req.on("error", (err) => fail("network", err))
    const signal = init.signal
    if (signal) {
      if (signal.aborted) {
        req.destroy()
        fail("aborted")
      } else {
        signal.addEventListener("abort", () => {
          req.destroy()
          fail("aborted")
        }, { once: true })
      }
    }
    if (init.body) req.write(init.body)
    req.end()
  })
}
