import { cacheGet, cacheSet, cacheDel } from "./valkey"
import { getDependencyUrl, isProduction } from "./config"
import { fetchWithPolicy, readJsonWithPolicy, readTextWithPolicy, HttpClientError } from "./http-client"
import { invalidateProviderSecret, readProviderSecret } from "./provider-secret"

// Read at call-time, not module top level (see 85ca55c / getDependencyUrl's contract
// in config.ts) so a missing KEYCLOAK_INTERNAL_URL fails on first admin API call in
// production instead of silently sending realm-admin requests to the in-cluster default.
function getKeycloakInternalUrl(): string {
  return getDependencyUrl(
    "KEYCLOAK_INTERNAL_URL",
    "http://keycloak-service.iam.svc.cluster.local:8080"
  )
}
const KEYCLOAK_REALM = process.env.KEYCLOAK_REALM ?? "narwhal"

// C-6: admin grant uses OIDC client_credentials (service account) — NOT ROPC.
// The service account behind KEYCLOAK_ADMIN_CLIENT_ID must have the
// `realm-management:realm-admin` role mapping (or the minimal subset of
// realm-management roles required by this client) for admin REST API access.
// Configure in Keycloak: Clients > <client> > Service Account Roles > assign realm-management/realm-admin.
//
// Read at call-time (not a module-level const) — mirrors getDependencyUrl's
// contract in config.ts ("call at call-time, never at module top level") so a
// changed credential is seen on the next token fetch and it's testable per-call.
// D-382-9: the Deployment mounts narwhal-portal-secrets as a directory and sets
// KEYCLOAK_ADMIN_CLIENT_ID_FILE / KEYCLOAK_ADMIN_CLIENT_SECRET_FILE; provider-secret.ts
// re-reads the file when it changes, so a rotated secret needs no pod restart
// (supersedes D-382-4). A configured file that is missing/empty/unreadable is a
// production fault (typed KeycloakCredentialError), never an env fallback.
function keycloakAdminClientId() {
  return readProviderSecret("KEYCLOAK_ADMIN_CLIENT_ID")
}
function keycloakAdminClientSecret() {
  return readProviderSecret("KEYCLOAK_ADMIN_CLIENT_SECRET")
}
// C-6: client_credentials uses the realm where the service-account client lives.
// Defaults to KEYCLOAK_REALM; override with KEYCLOAK_ADMIN_REALM if the SA client
// is hosted in a different realm (e.g. `master`).
function keycloakAdminRealm(): string {
  return process.env.KEYCLOAK_ADMIN_REALM ?? KEYCLOAK_REALM
}

// Portal #54: distinguishes "the admin credential itself is wrong/rejected"
// from "Keycloak is unreachable/degraded" so callers (eventually
// /api/health/status) can tell a credential-rotation problem apart from a
// provider-outage. Neither ever carries the client secret or the token —
// only an HTTP status / generic network-error message.
export type KeycloakCredentialFailure = "missing" | "empty" | "unreadable" | "rejected" | "malformed" | "unexpected_status"

export class KeycloakCredentialError extends Error {
  constructor(readonly reason: KeycloakCredentialFailure, message: string) {
    super(message)
    this.name = "KeycloakCredentialError"
  }
}

export class KeycloakUnavailableError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "KeycloakUnavailableError"
  }
}

interface CachedAdminToken {
  token: string
  expiresAt: number
}

let cachedAdminToken: CachedAdminToken | null = null
// Shared in-flight fetch so N concurrent callers on a cold/expired cache
// converge on one POST /token instead of a stampede against Keycloak —
// mirrors openbao.ts's loginInFlight.
let adminTokenInFlight: Promise<CachedAdminToken> | null = null

async function fetchAdminToken(): Promise<CachedAdminToken> {
  const idRead = keycloakAdminClientId()
  if ("fault" in idRead) throw new KeycloakCredentialError(idRead.fault, idRead.message)
  const secretRead = keycloakAdminClientSecret()
  if ("fault" in secretRead) throw new KeycloakCredentialError(secretRead.fault, secretRead.message)
  const clientId = idRead.value
  const clientSecret = secretRead.value

  if (!clientId?.trim() || !clientSecret?.trim()) {
    // Dev-only convenience: a hand-issued admin token pasted into the env,
    // skipping the client_credentials round-trip against a local Keycloak.
    // Mirrors K8S_SA_TOKEN (k8s-token.ts) / OPENBAO_TOKEN (openbao.ts) — never
    // a valid production path, and production still fails fast below since
    // this branch is only reached when it isn't set either.
    if (!isProduction() && process.env.KEYCLOAK_ADMIN_TOKEN) {
      return { token: process.env.KEYCLOAK_ADMIN_TOKEN, expiresAt: Date.now() + 50 * 60 * 1000 }
    }
    // D-382-9 (Keycloak): the access token is short-lived and re-fetched at 80% of its
    // lifetime; the client id/secret come from the mounted files (or env without *_FILE).
    throw new KeycloakCredentialError(
      clientId === undefined || clientSecret === undefined ? "missing" : "empty",
      "Keycloak admin client credentials are not configured. " +
        "Set KEYCLOAK_ADMIN_CLIENT_ID and KEYCLOAK_ADMIN_CLIENT_SECRET (service account with realm-management:realm-admin role)."
    )
  }

  let res: Response
  try {
    // POST is a mutation against Keycloak's token endpoint — never auto-retried
    // (portal#48: mutations to Keycloak/APISIX admin pass retry: false explicitly).
    // Previously had no timeout at all — now gets the shared client's default (10s).
    res = await fetchWithPolicy(
      `${getKeycloakInternalUrl()}/realms/${keycloakAdminRealm()}/protocol/openid-connect/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "client_credentials",
          client_id: clientId,
          client_secret: clientSecret,
        }),
      },
      { retry: false }
    )
  } catch (err) {
    // HttpClientError's message/url are already redacted (no header/body values),
    // so it's always safe to fold into this error as-is.
    const message = err instanceof HttpClientError ? err.message : (err as Error).message
    throw new KeycloakUnavailableError(`Keycloak admin token request failed: ${message}`)
  }

  if (!res.ok) {
    // Keycloak answers a bad client_id/client_secret with 400/401 (invalid_client);
    // a 5xx (or the network throw above) means Keycloak itself is unreachable or
    // degraded, not that the credentials are wrong.
    if (res.status >= 500) {
      throw new KeycloakUnavailableError(`Keycloak admin token request failed (HTTP ${res.status})`)
    }
    // D-382-8: only 400/401 prove the credential was refused. 403/404/429 and other
    // non-5xx answers say something else (a proxy, a wrong realm path, rate limiting),
    // so they get their own reason instead of a false "rejected". The status number is
    // in the message; the body never is.
    if (res.status === 400 || res.status === 401) {
      invalidateProviderSecret("KEYCLOAK_ADMIN_CLIENT_ID")
      invalidateProviderSecret("KEYCLOAK_ADMIN_CLIENT_SECRET")
      throw new KeycloakCredentialError("rejected", `Keycloak admin token request rejected (HTTP ${res.status})`)
    }
    throw new KeycloakCredentialError("unexpected_status", `Keycloak admin token request returned unexpected HTTP ${res.status}`)
  }

  const data = await readJsonWithPolicy<{ access_token?: string; expires_in?: number }>(res)
  const token: string | undefined = data.access_token
  if (!token) {
    throw new KeycloakCredentialError("malformed", "Keycloak token response missing access_token")
  }

  const rawExpiresIn = Number(data.expires_in)
  const expiresIn = Number.isFinite(rawExpiresIn) && rawExpiresIn > 0 ? rawExpiresIn : 60 * 60
  // Refresh at 80% of the token lifetime — mirrors openbao.ts's Kubernetes-auth
  // login cache (getOpenBaoToken) so a short-lived admin token is re-fetched
  // well before it actually expires.
  return { token, expiresAt: Date.now() + expiresIn * 0.8 * 1000 }
}

/**
 * Resolves the Keycloak admin bearer token. Cached in-memory (per process)
 * until ~80% of its lifetime elapses; pass `forceRefresh` to bypass the cache
 * and re-fetch (used after a 401 from an admin API call).
 */
export async function getKeycloakAdminToken(forceRefresh = false): Promise<string> {
  if (!forceRefresh && cachedAdminToken && cachedAdminToken.expiresAt > Date.now()) {
    return cachedAdminToken.token
  }

  if (!adminTokenInFlight) {
    adminTokenInFlight = fetchAdminToken().finally(() => {
      adminTokenInFlight = null
    })
  }
  cachedAdminToken = await adminTokenInFlight
  return cachedAdminToken.token
}

/**
 * Authenticated fetch against the Keycloak admin REST API. Retries once,
 * after forcing a fresh admin token, when the first attempt comes back 401 —
 * the cached token may have been revoked/rotated server-side before our
 * cache window elapsed. Callers keep interpreting the returned Response
 * (including non-401 !res.ok statuses) themselves, same as before this token
 * provider existed.
 */
async function kcFetch(url: string, init?: RequestInit): Promise<Response> {
  // portal#48: PUT/POST/DELETE against the Keycloak admin API pass retry: false
  // explicitly — the shared client's default would otherwise auto-retry PUT/DELETE
  // (both idempotent methods) on a 502/503/504/429, which is not safe to assume for
  // an admin mutation. GET reads keep the shared client's default retry behavior.
  const method = (init?.method ?? "GET").toUpperCase()
  const doFetch = async (token: string): Promise<Response> => {
    try {
      return await fetchWithPolicy(
        url,
        {
          ...init,
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
            ...(init?.headers as Record<string, string> | undefined),
          },
        },
        { retry: method === "GET" ? undefined : false }
      )
    } catch (err) {
      const message = err instanceof HttpClientError ? err.message : (err as Error).message
      throw new KeycloakUnavailableError(`Keycloak request failed: ${message}`)
    }
  }

  const token = await getKeycloakAdminToken()
  const res = await doFetch(token)
  if (res.status !== 401) return res

  const retryToken = await getKeycloakAdminToken(true)
  return doFetch(retryToken)
}

export interface KeycloakUser {
  pk: string
  username: string
  email: string
  name: string
  is_active: boolean
  last_login: string | null
  last_login_source: "event" | "session" | null
  groups_obj?: Array<{ pk: string; name: string }>
}

export interface KeycloakGroup {
  pk: string
  name: string
  num_pk: number
}

export interface KeycloakGroupDetailed {
  pk: string
  name: string
  num_pk: number
  is_superuser: boolean
  parent: string | null
  parent_name: string | null
  users: string[]
  attributes: Record<string, unknown>
  roles_obj: Array<{ pk: string; name: string }>
  // Portal #49: true when the per-group members request failed and `users`
  // is a best-effort empty/incomplete list, not a verified membership of
  // zero. Callers must not treat a partial group as authoritative.
  membersPartial: boolean
}

function mapUser(raw: Record<string, unknown>): KeycloakUser {
  const firstName = (raw.firstName as string) ?? ""
  const lastName = (raw.lastName as string) ?? ""
  const name = [firstName, lastName].filter(Boolean).join(" ") || (raw.username as string)
  return {
    pk: raw.id as string,
    username: raw.username as string,
    email: (raw.email as string) ?? "",
    name,
    is_active: (raw.enabled as boolean) ?? true,
    last_login: null,
    last_login_source: null,
  }
}

// Safety limit on pagination to prevent infinite loops if the API returns repeating pages
const MAX_PAGES = 1000

async function fetchAllPages<T>(
  baseUrl: string,
  pageSize = 100,
  errorPrefix = "Keycloak API"
): Promise<T[]> {
  const results: T[] = []
  let first = 0

  for (let page = 0; page < MAX_PAGES; page++) {
    const sep = baseUrl.includes("?") ? "&" : "?"
    const res = await kcFetch(`${baseUrl}${sep}first=${first}&max=${pageSize}`)
    if (!res.ok) throw new Error(`${errorPrefix} ${res.status}`)
    const data: T[] = await readJsonWithPolicy<T[]>(res)
    results.push(...data)
    if (data.length < pageSize) {
      return results
    }
    first += pageSize
  }

  throw new Error(`${errorPrefix} pagination exceeded max page limit`)
}

/**
 * Keycloak-derived Valkey cache keys and invalidation helpers.
 *
 * Cache layers & TTLs:
 * - `keycloak:users`: users enriched with group memberships and login timestamps/sources (TTL 60s / 1m).
 *   Invalidated on user create/update and group membership changes; skipped when memberships are partial.
 * - `keycloak:groups`: raw Keycloak group summary list (TTL 60s / 1m). Invalidated on group attribute updates.
 * - `keycloak:groups-detailed`: groups with resolved user IDs and attributes (TTL 60s / 1m).
 *   Never cached when member fetch is partial. Invalidated on membership and group attribute changes.
 * - `api:groups-enriched`: API route projection combining groups and users with usernames/emails (TTL 60s / 1m).
 *   Must be invalidated whenever group membership or group attributes mutate.
 *
 * OIDC session note:
 * Changes to Keycloak group membership or attributes invalidate the cached API/client projections above,
 * but do NOT immediately alter existing active sessions. A user's OIDC session groups and claims only
 * update on re-login or token refresh; effective runtime permissions remain based on the token until then.
 */
export const KEYCLOAK_CACHE_KEYS = {
  users: "keycloak:users",
  groups: "keycloak:groups",
  groupsDetailed: "keycloak:groups-detailed",
  groupsEnriched: "api:groups-enriched",
} as const

export type KeycloakCacheKey = (typeof KEYCLOAK_CACHE_KEYS)[keyof typeof KEYCLOAK_CACHE_KEYS]

export async function invalidateKeycloakCaches(
  keys: readonly (KeycloakCacheKey | string)[] | KeycloakCacheKey | string
): Promise<void> {
  const keyList = Array.isArray(keys) ? keys : [keys]
  const uniqueKeys = Array.from(new Set(keyList))
  await Promise.all(uniqueKeys.map((k) => cacheDel(k)))
}

export async function getUsers(): Promise<KeycloakUser[]> {
  const cached = await cacheGet<KeycloakUser[]>(KEYCLOAK_CACHE_KEYS.users)
  if (cached?.every((user) => user.last_login_source !== undefined)) return cached

  const data = await fetchAllPages<Record<string, unknown>>(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/users`,
    100,
    "Keycloak API"
  )
  const users = data.map(mapUser)
  let groups: KeycloakGroupDetailed[] = []
  let groupsComplete = true
  try {
    groups = await getGroupsDetailed()
    groupsComplete = groups.every((group) => !group.membersPartial)
  } catch (error) {
    groupsComplete = false
    console.warn("Keycloak user groups could not be resolved", error)
  }

  if (groupsComplete) {
    const memberships = new Map<string, Array<{ pk: string; name: string }>>()
    for (const group of groups) {
      for (const userId of group.users) {
        const membership = memberships.get(userId) ?? []
        membership.push({ pk: group.pk, name: group.name })
        memberships.set(userId, membership)
      }
    }
    for (const user of users) user.groups_obj = memberships.get(user.pk) ?? []
  } else {
    // D1: a partial group inventory could omit a membership for any user, so
    // leave every projection undefined and uncached; retry on the next read.
    // Cost: repeated group reads while Keycloak is degraded. Escape hatch:
    // restore authoritative group reads and the normal users cache resumes.
  }

  let sessionFailures = 0
  let nextUser = 0
  // D-647-LOGIN: prefer retained LOGIN events; cost: one extra request per user
  // without history. Escape hatch: session fallback remains available if events
  // are disabled, expired or unavailable. Both reads share the five-worker bound.
  const readLoginBatch = async () => {
    while (nextUser < users.length) {
      const index = nextUser++
      const user = users[index]
      try {
        const query = new URLSearchParams({ type: "LOGIN", user: user.pk, max: "1", direction: "desc" })
        const res = await kcFetch(
          `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/events?${query}`
        )
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const events = await readJsonWithPolicy<unknown>(res)
        const event = Array.isArray(events) ? events[0] : undefined
        const time = event?.time
        if (event?.type === "LOGIN" && event?.userId === user.pk &&
          typeof time === "number" && time > 0 && Number.isFinite(new Date(time).getTime())) {
          user.last_login = new Date(time).toISOString()
          user.last_login_source = "event"
          continue
        }
      } catch {
        // Event failures are isolated per user; try the active session below.
      }
      try {
        const res = await kcFetch(
          `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/users/${encodeURIComponent(user.pk)}/sessions`
        )
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const sessions = await readJsonWithPolicy<unknown>(res)
        const starts = (Array.isArray(sessions) ? sessions : [])
          .map((session) => session?.start)
          .filter((start): start is number => typeof start === "number" && start > 0 && Number.isFinite(new Date(start).getTime()))
        user.last_login = starts.length > 0 ? new Date(Math.max(...starts)).toISOString() : null
        user.last_login_source = user.last_login ? "session" : null
      } catch {
        user.last_login = null
        sessionFailures++
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(5, users.length) }, () => readLoginBatch()))
  if (sessionFailures > 0) {
    console.warn(`Keycloak sessions unavailable for ${sessionFailures} user(s); last_login set to null`)
  }

  // D2: session-derived timestamps are volatile, so keep this enriched list
  // for 60s instead of the former 300s. Cost: more Keycloak list/group/session
  // traffic; escape hatch: tune this TTL if provider load or freshness needs change.
  if (groupsComplete) await cacheSet(KEYCLOAK_CACHE_KEYS.users, users, 60)
  return users
}

export async function getGroups(): Promise<KeycloakGroup[]> {
  const cached = await cacheGet<KeycloakGroup[]>(KEYCLOAK_CACHE_KEYS.groups)
  if (cached) return cached

  const data = await fetchAllPages<{ id: string; name: string }>(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/groups`,
    100,
    "Keycloak groups"
  )
  const groups: KeycloakGroup[] = data.map((g) => ({ pk: g.id, name: g.name, num_pk: 0 }))
  await cacheSet(KEYCLOAK_CACHE_KEYS.groups, groups, 60)
  return groups
}

export async function getGroupsDetailed(): Promise<KeycloakGroupDetailed[]> {
  const cached = await cacheGet<KeycloakGroupDetailed[]>(KEYCLOAK_CACHE_KEYS.groupsDetailed)
  if (cached) return cached

  const groupList = await fetchAllPages<{
    id: string
    name: string
    attributes?: Record<string, string[]>
  }>(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/groups`,
    100,
    "Keycloak groups"
  )

  const BATCH_SIZE = 10
  const detailed: KeycloakGroupDetailed[] = []
  // Portal #49: a failed per-group members fetch used to be swallowed into an
  // empty `members` array indistinguishable from a genuinely empty group,
  // silently presenting partial data as a complete inventory. Track it here
  // so the aggregate result is never cached (and callers can see which
  // groups are incomplete) instead of caching a wrong snapshot for 60s.
  let anyPartial = false

  for (let i = 0; i < groupList.length; i += BATCH_SIZE) {
    const batch = groupList.slice(i, i + BATCH_SIZE)
    const batchResults = await Promise.all(
      batch.map(async (g) => {
        let members: Array<{ id: string }> = []
        let membersPartial = false
        try {
          members = await fetchAllPages<{ id: string }>(
            `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/groups/${g.id}/members`,
            100,
            "Get group members"
          )
        } catch {
          members = []
          membersPartial = true
        }
        const rawAttrs = g.attributes ?? {}
        const attributes: Record<string, unknown> = {}
        for (const [k, v] of Object.entries(rawAttrs)) {
          if (Array.isArray(v) && v.length === 1) {
            try {
              attributes[k] = JSON.parse(v[0])
            } catch {
              attributes[k] = v[0]
            }
          } else {
            attributes[k] = v
          }
        }
        if (membersPartial) anyPartial = true
        return {
          pk: g.id,
          name: g.name,
          num_pk: 0,
          is_superuser: false,
          parent: null,
          parent_name: null,
          users: members.map((m) => m.id),
          attributes,
          roles_obj: [],
          membersPartial,
        }
      })
    )
    detailed.push(...batchResults)
  }

  // Never cache a partial inventory as if it were complete — the next
  // caller re-fetches instead of being served a snapshot with silently
  // dropped memberships for up to the 60s TTL.
  if (!anyPartial) {
    await cacheSet(KEYCLOAK_CACHE_KEYS.groupsDetailed, detailed, 60)
  }
  return detailed
}

export async function createUser(payload: {
  username: string
  email: string
  name: string
  password: string
}): Promise<KeycloakUser> {
  const [firstName, ...rest] = payload.name.trim().split(" ")
  const lastName = rest.join(" ")

  const res = await kcFetch(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/users`,
    {
      method: "POST",
      body: JSON.stringify({
        username: payload.username,
        email: payload.email,
        firstName,
        lastName,
        enabled: true,
        emailVerified: true,
        credentials: [{ type: "password", value: payload.password, temporary: false }],
      }),
    }
  )
  if (!res.ok) throw new Error(`Create user failed: ${await readTextWithPolicy(res)}`)

  const location = res.headers.get("Location") ?? ""
  const newId = location.split("/").pop()
  if (!newId) throw new Error("Could not parse new user ID from Location header")

  const getRes = await kcFetch(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/users/${newId}`
  )
  if (!getRes.ok) throw new Error(`Get new user failed: ${getRes.status}`)
  await invalidateKeycloakCaches([KEYCLOAK_CACHE_KEYS.users])
  return mapUser(await readJsonWithPolicy<Record<string, unknown>>(getRes))
}

export async function setUserActive(pk: string, isActive: boolean): Promise<void> {
  const res = await kcFetch(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/users/${pk}`,
    {
      method: "PUT",
      body: JSON.stringify({ enabled: isActive }),
    }
  )
  if (!res.ok) throw new Error(`Update user failed: ${res.status}`)
  await invalidateKeycloakCaches([KEYCLOAK_CACHE_KEYS.users])
}

export async function getGroupMembers(groupPk: string): Promise<KeycloakUser[]> {
  const data = await fetchAllPages<Record<string, unknown>>(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/groups/${groupPk}/members`,
    100,
    "Get group members"
  )
  return data.map(mapUser)
}

export async function addUserToGroup(groupPk: string, userPk: string): Promise<void> {
  const res = await kcFetch(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/users/${userPk}/groups/${groupPk}`,
    { method: "PUT" }
  )
  if (!res.ok) throw new Error(`Add user to group failed: ${res.status}`)
  await invalidateKeycloakCaches([
    KEYCLOAK_CACHE_KEYS.groupsDetailed,
    KEYCLOAK_CACHE_KEYS.users,
    KEYCLOAK_CACHE_KEYS.groupsEnriched,
  ])
}

export async function removeUserFromGroup(groupPk: string, userPk: string): Promise<void> {
  const res = await kcFetch(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/users/${userPk}/groups/${groupPk}`,
    { method: "DELETE" }
  )
  if (!res.ok) throw new Error(`Remove user from group failed: ${res.status}`)
  await invalidateKeycloakCaches([
    KEYCLOAK_CACHE_KEYS.groupsDetailed,
    KEYCLOAK_CACHE_KEYS.users,
    KEYCLOAK_CACHE_KEYS.groupsEnriched,
  ])
}

export async function updateGroupAttributes(
  groupPk: string,
  attributes: Record<string, unknown>
): Promise<void> {
  const getRes = await kcFetch(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/groups/${groupPk}`
  )
  if (!getRes.ok) throw new Error(`Get group failed: ${getRes.status}`)
  const group = await readJsonWithPolicy<Record<string, unknown> & { attributes?: Record<string, string[]> }>(getRes)

  // Keycloak stores attributes as Record<string, string[]>
  const kcAttributes: Record<string, string[]> = { ...(group.attributes ?? {}) }
  for (const [k, v] of Object.entries(attributes)) {
    kcAttributes[k] = [typeof v === "string" ? v : JSON.stringify(v)]
  }

  const putRes = await kcFetch(
    `${getKeycloakInternalUrl()}/admin/realms/${KEYCLOAK_REALM}/groups/${groupPk}`,
    {
      method: "PUT",
      body: JSON.stringify({ ...group, attributes: kcAttributes }),
    }
  )
  if (!putRes.ok) throw new Error(`Update group attributes failed: ${putRes.status}`)
  await invalidateKeycloakCaches([
    KEYCLOAK_CACHE_KEYS.groups,
    KEYCLOAK_CACHE_KEYS.groupsDetailed,
    KEYCLOAK_CACHE_KEYS.groupsEnriched,
  ])
}
