/**
 * Kubernetes API bearer-token provider (Portal #20).
 *
 * Production reads the token from a projected serviceAccountToken volume file
 * (default path is the well-known in-cluster mount; override via
 * K8S_SA_TOKEN_FILE for a non-standard mount). The file is re-read on a short
 * interval and immediately after invalidateK8sBearerToken(), so a 1h-rotated
 * token takes effect without restarting the process — unlike the K8S_SA_TOKEN
 * env var this replaces, which was read once at module load and never changed
 * for the life of the pod (see k8s-client.ts / live-k8s-informer.ts history).
 *
 * K8S_SA_TOKEN remains a fallback outside production. In production it is
 * honoured ONLY with the explicit opt-in K8S_ALLOW_STATIC_TOKEN=true (D-382-1);
 * otherwise a pod with no usable token file throws a typed K8sCredentialError
 * rather than silently falling back to a long-lived static credential.
 *
 * The `aud` claim is checked ONLY when K8S_TOKEN_AUDIENCE is explicitly set —
 * see the comment on expectedAudience() below for why there's no default.
 */
import { readFileSync } from "fs"
import { isProduction } from "./config"

const DEFAULT_TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"
// How long a successfully-read token is served from cache before the file is
// re-read. Short enough that a 3600s-lifetime projected token is always
// refreshed well ahead of expiry with no restart involved.
const REFRESH_INTERVAL_MS = 60_000

let warnedNoAudienceConfigured = false

/**
 * Typed credential failure (portal#382): "the Kubernetes bearer token is
 * missing/empty/unreadable/refused" — distinct from the API server being
 * unreachable or returning no data. Messages carry the file path and env var
 * NAMES only, never a token value.
 */
export type K8sCredentialFailure = "missing" | "empty" | "unreadable" | "static_fallback_refused"

export class K8sCredentialError extends Error {
  constructor(readonly reason: K8sCredentialFailure, message: string) {
    super(message)
    this.name = "K8sCredentialError"
  }
}

interface CachedToken {
  value: string
  readAtMs: number
}

let cached: CachedToken | null = null

function tokenFilePath(): string {
  return process.env.K8S_SA_TOKEN_FILE || DEFAULT_TOKEN_FILE
}

// K8S_TOKEN_AUDIENCE has no default: kubeadm clusters mint the projected
// token's default audience from the API server's --service-account-issuer,
// which is commonly the cluster-internal issuer URL (e.g.
// https://kubernetes.default.svc.cluster.local, see deploy/skaffold-dev-portal.yaml's
// projected volume) rather than the bare https://kubernetes.default.svc some
// docs assume — a hard default here would reject real tokens on real clusters.
// The check only runs when this is explicitly set, and must match whatever
// `audience:` the projected volume declares.
function expectedAudience(): string | null {
  return process.env.K8S_TOKEN_AUDIENCE || null
}

type TokenFileRead = { ok: true; token: string } | { ok: false; reason: "missing" | "empty" | "unreadable" }

function readTokenFile(path: string): TokenFileRead {
  try {
    const raw = readFileSync(path, "utf8").trim()
    return raw.length > 0 ? { ok: true, token: raw } : { ok: false, reason: "empty" }
  } catch (err) {
    return { ok: false, reason: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" }
  }
}

/** Decodes a JWT payload — no signature verification, only used for the audience check below. */
function decodeJwtPayload(token: string): { aud?: string | string[] } | null {
  const parts = token.split(".")
  if (parts.length !== 3) return null
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as { aud?: string | string[] }
  } catch {
    return null
  }
}

/**
 * Rejects a decodable JWT whose `aud` claim doesn't include the expected
 * Kubernetes API audience — but ONLY when K8S_TOKEN_AUDIENCE is explicitly
 * configured. Left unset, any audience is accepted (logged once at debug
 * level) since the cluster's actual default audience varies by issuer
 * configuration and guessing wrong would fail-closed on a healthy token.
 * Opaque (non-JWT) tokens — e.g. a dev-only K8S_SA_TOKEN — can't be decoded
 * and are passed through unchecked either way.
 */
function assertAudience(token: string): void {
  const expected = expectedAudience()
  if (!expected) {
    if (!warnedNoAudienceConfigured) {
      warnedNoAudienceConfigured = true
      // The API server still rejects a wrong-audience token, so this client-side
      // check is defence in depth; make its absence loud in production.
      const log = isProduction() ? console.warn : console.debug
      log("[k8s-token] K8S_TOKEN_AUDIENCE not set — skipping client-side audience check")
    }
    return
  }
  const payload = decodeJwtPayload(token)
  if (!payload) return
  const auds = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : []
  if (auds.length > 0 && !auds.includes(expected)) {
    throw new Error(`K8s service account token audience mismatch: expected "${expected}", got [${auds.join(", ")}]`)
  }
}

/**
 * Forces the next getK8sBearerToken() call to re-read the token file instead
 * of serving the cached value. Call this after a 401 from the API server so a
 * rotated (or freshly re-mounted) token takes effect immediately rather than
 * waiting for REFRESH_INTERVAL_MS.
 */
export function invalidateK8sBearerToken(): void {
  cached = null
}

export function getK8sBearerToken(): string {
  const now = Date.now()
  if (cached && now - cached.readAtMs < REFRESH_INTERVAL_MS) {
    return cached.value
  }

  const path = tokenFilePath()
  const file = readTokenFile(path)
  if (file.ok) {
    assertAudience(file.token)
    cached = { value: file.token, readAtMs: now }
    return file.token
  }

  if (!isProduction()) {
    const envToken = process.env.K8S_SA_TOKEN ?? ""
    cached = { value: envToken, readAtMs: now }
    return envToken
  }

  // D-382-1: a production static token needs an explicit opt-in. Reason: the
  // live Deployment mounts a projected token and injects no K8S_SA_TOKEN, so
  // nothing legitimate depends on this path; a stale env value (e.g. from
  // ENABLE_LEGACY_K8S_SA_TOKEN) must not silently become the production path.
  // Cost: a deployment that really runs on a static token must set
  // K8S_ALLOW_STATIC_TOKEN=true. Escape hatch: that variable.
  const detail = `projected service account token ${file.reason} at ${path}`
  if (process.env.K8S_SA_TOKEN) {
    if (process.env.K8S_ALLOW_STATIC_TOKEN !== "true") {
      throw new K8sCredentialError(
        "static_fallback_refused",
        `Missing required production configuration: ${detail}; K8S_SA_TOKEN is refused in production unless K8S_ALLOW_STATIC_TOKEN=true`,
      )
    }
    cached = { value: process.env.K8S_SA_TOKEN, readAtMs: now }
    return process.env.K8S_SA_TOKEN
  }
  throw new K8sCredentialError(
    file.reason,
    `Missing required production configuration: ${detail} (K8S_SA_TOKEN is dev-only unless K8S_ALLOW_STATIC_TOKEN=true)`,
  )
}
