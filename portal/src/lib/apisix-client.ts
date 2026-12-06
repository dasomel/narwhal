import { cacheDel, cacheGet, cacheSet } from "./valkey"
import { cacheKeys, cacheTtl } from "./cache-keys"
import { getDependencyUrl, isProduction } from "./config"
import { fetchWithPolicy, readJsonWithPolicy } from "./http-client"
import { invalidateProviderSecret, readProviderSecret } from "./provider-secret"

function apisixUrl(): string {
  return getDependencyUrl("APISIX_ADMIN_URL", "http://localhost:9180")
}

// Portal #54: distinguishes "the admin credential itself is missing/misconfigured"
// from "APISIX is unreachable" so callers don't mistake a credential gap for a
// provider outage (mirrors KeycloakCredentialError/KeycloakUnavailableError).
export type ApisixCredentialFailure = "missing" | "empty" | "unreadable"

export class ApisixCredentialError extends Error {
  constructor(readonly reason: ApisixCredentialFailure, message: string) {
    super(message)
    this.name = "ApisixCredentialError"
  }
}

// D05 least-privilege split: full admin key for writes (toggle), viewer key for reads (list).
// Read at call-time (not module-level consts) so a changed credential is seen on the next call.
// D-382-9: the Deployment mounts narwhal-portal-secrets as a directory and sets
// APISIX_API_KEY_FILE / APISIX_API_KEY_READONLY_FILE; provider-secret.ts re-reads the
// file when it changes, so a rotated key needs no pod restart (supersedes D-382-4).
// A configured file that is missing/empty/unreadable is a production fault, never an
// env fallback. Without *_FILE the env var is used (envFrom, older manifests, dev).
function apisixAdminKey(): string {
  const s = readProviderSecret("APISIX_API_KEY")
  if ("fault" in s) throw new ApisixCredentialError(s.fault, s.message)
  const key = s.value
  if (key?.trim()) return key
  if (!isProduction()) return ""
  throw new ApisixCredentialError(
    key === undefined ? "missing" : "empty",
    "APISIX_API_KEY is not configured. Set APISIX_API_KEY to the admin-scoped API key."
  )
}

// Portal #54: previously silently fell back to the admin key whenever the
// scoped readonly key was unset, so a missing READONLY_KEY was invisible and
// reads quietly ran with full write privilege. Production now fails closed
// instead; only non-production keeps the admin-key fallback as a dev
// convenience for a single-key local APISIX (mirrors KEYCLOAK_ADMIN_TOKEN /
// OPENBAO_TOKEN dev-only fallbacks in keycloak-client.ts / openbao.ts).
function apisixReadonlyKey(): string {
  const s = readProviderSecret("APISIX_API_KEY_READONLY")
  if ("fault" in s) throw new ApisixCredentialError(s.fault, s.message)
  const key = s.value
  if (key?.trim()) return key
  if (!isProduction()) return apisixAdminKey()
  throw new ApisixCredentialError(
    key === undefined ? "missing" : "empty",
    "APISIX_API_KEY_READONLY is not configured. Set APISIX_API_KEY_READONLY to a read-only scoped API key."
  )
}

interface ApisixRoute {
  id: string
  name?: string
  uri?: string
  uris?: string[]
  status: number
  plugins?: Record<string, unknown>
}

export async function getRoutes(): Promise<ApisixRoute[]> {
  const cached = await cacheGet<ApisixRoute[]>(cacheKeys.apisixRoutes())
  if (cached) return cached

  try {
    const res = await fetchWithPolicy(
      `${apisixUrl()}/apisix/admin/routes`,
      { headers: { "X-API-KEY": apisixReadonlyKey() } },
      { timeoutMs: 5000 }
    )
    // D-382-9: a 401 drops the cached key so the next call re-reads the mounted file.
    // The swallow-into-[] behaviour for a rejected read is a separate open item (#382).
    if (res.status === 401) invalidateProviderSecret("APISIX_API_KEY_READONLY")
    if (!res.ok) throw new Error(`APISIX routes ${res.status}`)
    const data = await readJsonWithPolicy<{ list?: Array<{ value: ApisixRoute }> }>(res)
    const routes: ApisixRoute[] = (data.list ?? []).map((item) => item.value)
    await cacheSet(cacheKeys.apisixRoutes(), routes, cacheTtl("apisixRoutes"))
    return routes
  } catch (err) {
    // Portal #54: a credential-configuration error is not "provider unreachable" —
    // let it propagate instead of masking it as an empty route list.
    if (err instanceof ApisixCredentialError) throw err
    console.warn("[apisix] Connection failed, returning empty:", (err as Error).message)
    return []
  }
}

export async function toggleRoute(id: string, enable: boolean): Promise<void> {
  // portal#48: PATCH is a mutation against the APISIX admin API — retry: false
  // explicitly (no timeout before this migration; now gets the shared client's
  // default 10s).
  const res = await fetchWithPolicy(
    `${apisixUrl()}/apisix/admin/routes/${id}`,
    {
      method: "PATCH",
      headers: { "X-API-KEY": apisixAdminKey(), "Content-Type": "application/json" },
      body: JSON.stringify({ status: enable ? 1 : 0 }),
    },
    { retry: false }
  )
  if (res.status === 401) invalidateProviderSecret("APISIX_API_KEY")
  if (!res.ok) throw new Error(`Toggle route failed: ${res.status}`)
  await cacheDel(cacheKeys.apisixRoutes())
}
