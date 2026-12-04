import { cacheDel, cacheGet, cacheSet } from "./valkey"
import { cacheKeys, cacheTtl } from "./cache-keys"
import { getDependencyUrl, isProduction } from "./config"
import { fetchWithPolicy, readJsonWithPolicy } from "./http-client"

function apisixUrl(): string {
  return getDependencyUrl("APISIX_ADMIN_URL", "http://localhost:9180")
}

// Portal #54: distinguishes "the admin credential itself is missing/misconfigured"
// from "APISIX is unreachable" so callers don't mistake a credential gap for a
// provider outage (mirrors KeycloakCredentialError/KeycloakUnavailableError).
export type ApisixCredentialFailure = "missing" | "empty"

export class ApisixCredentialError extends Error {
  constructor(readonly reason: ApisixCredentialFailure, message: string) {
    super(message)
    this.name = "ApisixCredentialError"
  }
}

// D05 least-privilege split: full admin key for writes (toggle), viewer key for reads (list).
// Read at call-time (not module-level consts) — mirrors getDependencyUrl's contract
// in config.ts so credential rotation via a re-mounted env/secret takes effect on
// the next call without a process restart.
// D-382-4: APISIX reads a static credential from env that the live
// Deployment injects via envFrom (narwhal-portal-secrets); the pod gets no mounted
// file, so the value only changes with a pod restart. Reason: moving to
// file-injected credentials needs a manifest change (a volume + file path), which
// is owner-gated and out of this slice. Cost: no in-process rotation. The env is
// still read at call time, so a changed value is picked up without a restart if the
// process env is updated. Escape hatch: mount the credential as a file and re-read it
// like k8s-token.ts does. No new production source is added here.
function apisixAdminKey(): string {
  const key = process.env.APISIX_API_KEY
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
  const key = process.env.APISIX_API_KEY_READONLY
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
  if (!res.ok) throw new Error(`Toggle route failed: ${res.status}`)
  await cacheDel(cacheKeys.apisixRoutes())
}
