import NextAuth from "next-auth"
import type { NextAuthConfig, Session } from "next-auth"
import type { JWT } from "next-auth/jwt"
import Credentials from "next-auth/providers/credentials"
import { getTeamMappings } from "./role-filter"
import { ACCESS_NOT_GRANTED_CODE, hasSessionAccess } from "./scope"
import { assertHttpsInProduction } from "./config"
import { fetchWithPolicy, readJsonWithPolicy } from "./http-client"

// H-8: AUTH_MOCK production guard — module-load-time check
if (process.env.NODE_ENV === "production" && process.env.AUTH_MOCK === "true") {
  throw new Error("AUTH_MOCK cannot be enabled in production (NODE_ENV=production)")
}

// narwhal-portal#39: the OIDC handshake with Keycloak — including the id_token this
// portal trusts for the caller's identity and group claims — must be TLS-verified in
// production. A plain http:// issuer is a downgrade of the whole auth boundary.
assertHttpsInProduction("KEYCLOAK_ISSUER", process.env.KEYCLOAK_ISSUER)

// D-PROD-AUTH-URL: Auth.js derives the callback origin and secure-cookie mode from
// AUTH_URL. Missing or http:// in production silently downgrades session cookies, so
// fail closed at module load. The deployment sets AUTH_URL=https://portal.<domain>
// (scripts/cluster/13-2-narwhal-portal-bindings.sh). Skipped during `next build`
// (see assertHttpsInProduction) where the runtime env is not yet available.
if (process.env.NODE_ENV === "production" && process.env.NEXT_PHASE !== "phase-production-build") {
  if (!process.env.AUTH_URL) {
    throw new Error("Missing required production configuration: AUTH_URL")
  }
  assertHttpsInProduction("AUTH_URL", process.env.AUTH_URL)
}

// See narwhal/docs/common/oidc-rbac-contract.md for the canonical OIDC groups-claim
// contract (raw bare-name values, apiserver-side "oidc:" prefixing) this file implements.
// WO-D16 Role Mapping: UI role 'viewer' maps to OIDC group 'oidc:viewer', which binds to the Kubernetes ClusterRole 'platform-viewer'.
export type UserRole = "cluster-admin" | "developer" | "viewer" | "guest"

// narwhal#163: distinguishes "no groups claim at all" (legitimate, defaults to guest)
// from "groups claim present but none matched ALLOWED_GROUPS" (a rejected/unknown
// claim, still defaults to guest for fail-closed safety, but now surfaced for diagnostics).
export type GroupClaimStatus = "ok" | "unknown_groups" | "no_groups"

// C-5: RBAC role allowlist (must match nav.tsx menuItems[].roles and tools.ts PLATFORM_TOOLS[].roles)
export const ALLOWED_GROUPS: ReadonlySet<UserRole> = new Set([
  "cluster-admin",
  "developer",
  "viewer",
  "guest",
])

// C-5: filter incoming group claims through the RBAC allowlist; unknown values are dropped.
export function sanitizeGroups(input: unknown): UserRole[] {
  if (!Array.isArray(input)) return []
  const out: UserRole[] = []
  for (const g of input) {
    if (typeof g === "string" && ALLOWED_GROUPS.has(g as UserRole)) {
      out.push(g as UserRole)
    }
  }
  return out
}

// narwhal#163: raw claim values that were present but rejected by ALLOWED_GROUPS —
// callers use this to decide whether a guest fallback was legitimate or a silent drop.
export function unknownGroups(input: unknown): string[] {
  if (!Array.isArray(input)) return []
  const out: string[] = []
  for (const g of input) {
    if (typeof g === "string" && !ALLOWED_GROUPS.has(g as UserRole)) {
      out.push(g)
    }
  }
  return out
}

// narwhal#163: classify a raw groups claim as ok / unknown_groups / no_groups so callers
// can tell a legitimate no-role user apart from one whose claims were silently rejected.
export function classifyGroupClaim(input: unknown): GroupClaimStatus {
  if (!Array.isArray(input) || input.length === 0) return "no_groups"
  return unknownGroups(input).length > 0 ? "unknown_groups" : "ok"
}

// Custom team groups for my-apps/events VISIBILITY scoping — kept separate from RBAC roles.
// Any non-role group claim matching a safe identifier is preserved; role-filter.json decides
// which actually map to a scope (unmapped team groups are ignored downstream).
const TEAM_GROUP_RE = /^[a-zA-Z0-9_-]{1,64}$/
function sanitizeTeamGroups(input: unknown): string[] {
  if (!Array.isArray(input)) return []
  const out: string[] = []
  for (const g of input) {
    if (typeof g === "string" && TEAM_GROUP_RE.test(g) && !ALLOWED_GROUPS.has(g as UserRole)) {
      out.push(g)
    }
  }
  return out
}

export function getRoleFromGroups(groups: UserRole[]): UserRole {
  if (groups.includes("cluster-admin")) return "cluster-admin"
  if (groups.includes("developer")) return "developer"
  if (groups.includes("viewer")) return "viewer"
  return "guest"
}

// C-5: validate iss / aud claims against environment configuration.
// Returns true if the OIDC profile passes issuer / audience checks.
function validateIssuerAudience(profile: Record<string, unknown>): boolean {
  if (process.env.AUTH_MOCK === "true") return true

  const expectedIssuer = process.env.KEYCLOAK_ISSUER
  const expectedAudience = process.env.KEYCLOAK_CLIENT_ID

  if (!expectedIssuer || !expectedAudience) {
    console.error("[auth] OIDC issuer/audience env not configured", {
      hasIssuer: !!expectedIssuer,
      hasAudience: !!expectedAudience,
    })
    return false
  }

  const iss = profile.iss
  if (typeof iss !== "string" || iss !== expectedIssuer) {
    console.error("[auth] iss mismatch", { expected: expectedIssuer, got: iss })
    return false
  }

  const aud = profile.aud
  const audMatches =
    (typeof aud === "string" && aud === expectedAudience) ||
    (Array.isArray(aud) && aud.includes(expectedAudience))
  if (!audMatches) {
    console.error("[auth] aud mismatch", { expected: expectedAudience, got: aud })
    return false
  }

  return true
}

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

// D-734-REFRESH-JWT-TRUST: Decode the refreshed token payload without local JWKS
// signature verification. The token arrives directly from Keycloak's token endpoint
// over a server-side TLS fetch (assertHttpsInProduction enforces https:// for
// KEYCLOAK_ISSUER in production, and the portal authenticates with client_secret),
// matching the trust boundary the OIDC sign-in callback relies on; package.json has
// no JWKS dependency. Cost: relies on server-side TLS + Keycloak endpoint integrity
// rather than offline JWS verification. Escape hatch: add `jose` and verify against
// `${KEYCLOAK_ISSUER}/protocol/openid-connect/certs` before reading claims.
function decodeJwtClaims(rawJwt: unknown): Record<string, unknown> | null {
  if (typeof rawJwt !== "string") return null
  const parts = rawJwt.split(".")
  if (parts.length !== 3) return null
  const [headerB64, payloadB64, sigB64] = parts
  if (
    !headerB64 ||
    !payloadB64 ||
    !sigB64 ||
    !BASE64URL_RE.test(headerB64) ||
    !BASE64URL_RE.test(payloadB64)
  ) {
    return null
  }
  try {
    const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"))
    if (!isPlainRecord(header) || typeof header.alg !== "string" || header.alg.toLowerCase() === "none") {
      return null
    }
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"))
    return isPlainRecord(payload) ? payload : null
  } catch {
    return null
  }
}

function isUnexpiredExp(claims: Record<string, unknown>, nowMs = Date.now()): boolean {
  return typeof claims.exp === "number" && Number.isFinite(claims.exp) && claims.exp * 1000 > nowMs
}

function applyGroupClaims(
  token: JWT,
  rawGroups: unknown,
  rawTeams: unknown,
  sub?: string,
): void {
  if (rawGroups !== undefined) {
    token.groups = sanitizeGroups(rawGroups)
    token.groupClaimStatus = classifyGroupClaim(rawGroups)
    // narwhal#163: unknown claims are a diagnostic signal, not a legitimate
    // no-groups case — log them (with the subject) so drops are no longer silent.
    if (token.groupClaimStatus === "unknown_groups") {
      console.warn("[auth/jwt] unrecognized group claims rejected", {
        sub: sub ?? token.sub,
        rejected: unknownGroups(rawGroups),
      })
    }
  }
  if (rawTeams !== undefined) {
    token.teams = sanitizeTeamGroups(rawTeams)
  }
}

function failClosedRefresh(token: JWT, reason: string, details?: Record<string, unknown>): void {
  console.error(`[auth/jwt] ${reason}`, details ?? {})
  token.groups = ["guest"] satisfies UserRole[]
  token.teams = []
  token.groupClaimStatus = "no_groups"
  token.error = "RefreshTokenError"
}

// H-11: mock provider role allowlist — dev only (production blocked by H-8 guard above).
const mockProvider = Credentials({
  id: "mock",
  name: "Mock",
  credentials: { role: { label: "Role", type: "text" }, team: { label: "Team", type: "text" } },
  authorize(credentials) {
    const raw = (credentials.role as string | undefined) ?? "developer"
    if (!ALLOWED_GROUPS.has(raw as UserRole)) {
      console.warn("[auth/mock] rejected unknown role", { role: raw })
      return null
    }
    const role = raw as UserRole
    const rawTeam = credentials.team as string | undefined
    const teams = rawTeam && getTeamMappings().some((mapping) => mapping.group === rawTeam)
      ? [rawTeam]
      : []
    return {
      id: "dev-user",
      name: "Dev User",
      email: "dev@narwhal.local",
      groups: [role],
      teams,
    }
  },
})

const keycloakProvider = {
  id: "keycloak",
  name: "Keycloak",
  type: "oidc" as const,
  issuer: process.env.KEYCLOAK_ISSUER,
  clientId: process.env.KEYCLOAK_CLIENT_ID,
  clientSecret: process.env.KEYCLOAK_CLIENT_SECRET,
  authorization: { params: { scope: "openid email profile groups" } },
  profile(profile: Record<string, unknown>) {
    // C-5: enforce iss/aud and group allowlist at profile mapping time.
    if (!validateIssuerAudience(profile)) {
      throw new Error("OIDC profile failed iss/aud validation")
    }
    return {
      id: profile.sub as string,
      name: profile.name as string,
      email: profile.email as string,
      groups: sanitizeGroups(profile.groups),
    }
  },
}

// Keep the Keycloak SSO session warm. The portal validates its own JWT and never
// re-hits Keycloak after login, so Keycloak's ssoSessionIdleTimeout (30m) would
// idle-expire during portal-only use — then the FIRST linked app (Grafana, Dashboard,
// …) re-prompts for login. Refreshing the access token before it expires counts as
// session activity on Keycloak and resets that idle timer, so linked apps stay
// zero-click while the portal is actively used. Returns the refreshed token fields,
// or throws so the caller can mark the session errored (forces a clean re-login).
type RefreshedToken = {
  access_token: string
  expires_in: number
  refresh_token?: string
  id_token?: string
}

// Single-flight: the jwt callback runs on EVERY request, so concurrent requests
// inside the 60s pre-expiry window (page + parallel API fetches, multiple tabs)
// would each POST the SAME refresh_token to Keycloak — redundant I/O, and if
// Keycloak rotates the refresh token on first use the losers get invalid_grant
// and force a spurious re-login. Concurrent callers share one in-flight fetch.
const inflightRefresh = new Map<string, Promise<RefreshedToken>>()

function refreshKeycloakToken(refreshToken: string): Promise<RefreshedToken> {
  const existing = inflightRefresh.get(refreshToken)
  if (existing) return existing
  const p = (async (): Promise<RefreshedToken> => {
    // D-OUTBOUND-378: a refresh-token POST is never retried (a rotated token would be
    // consumed twice -> invalid_grant); it was unbounded, now capped at 10s.
    const res = await fetchWithPolicy(
      `${process.env.KEYCLOAK_ISSUER}/protocol/openid-connect/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: process.env.KEYCLOAK_CLIENT_ID ?? "",
          client_secret: process.env.KEYCLOAK_CLIENT_SECRET ?? "",
          refresh_token: refreshToken,
        }),
      },
      { timeoutMs: 10_000, retry: false },
    )
    if (!res.ok) throw new Error(`keycloak refresh failed: ${res.status}`)
    return readJsonWithPolicy<RefreshedToken>(res)
  })().finally(() => inflightRefresh.delete(refreshToken))
  inflightRefresh.set(refreshToken, p)
  return p
}

export const config: NextAuthConfig = {
  providers: process.env.AUTH_MOCK === "true" ? [mockProvider] : [keycloakProvider],
  callbacks: {
    async jwt({ token, profile, user, account }) {
      const p = profile as Record<string, unknown> | undefined
      const u = user as Record<string, unknown> | undefined

      // Persist the Keycloak id_token so logout can do RP-initiated (federated)
      // logout via the end_session_endpoint — otherwise the Keycloak SSO session
      // survives and the user is silently logged back in.
      if (account?.id_token) {
        token.idToken = account.id_token as string
      }
      // On initial sign-in, stash the refresh token + expiry for keep-alive below.
      if (account?.refresh_token) {
        token.refreshToken = account.refresh_token as string
        token.accessToken = account.access_token as string | undefined
        token.expiresAt = account.expires_at as number | undefined
      }
      // SSO keep-alive: if the access token is within 60s of expiring (or already
      // expired) and we have a refresh token, refresh now. Mock mode / no refresh
      // token → skip. On failure, flag the session so the client re-authenticates.
      if (
        process.env.AUTH_MOCK !== "true" &&
        token.refreshToken &&
        typeof token.expiresAt === "number" &&
        Date.now() >= token.expiresAt * 1000 - 60_000
      ) {
        try {
          const r = await refreshKeycloakToken(token.refreshToken)
          const rawRefreshedToken = r.id_token !== undefined ? r.id_token : r.access_token
          const claims = decodeJwtClaims(rawRefreshedToken)
          if (!claims || !validateIssuerAudience(claims) || !isUnexpiredExp(claims)) {
            failClosedRefresh(token, "refreshed token failed claims validation")
          } else {
            token.accessToken = r.access_token
            if (typeof r.expires_in === "number" && Number.isFinite(r.expires_in)) {
              token.expiresAt = Math.floor(Date.now() / 1000) + r.expires_in
            }
            if (r.refresh_token) token.refreshToken = r.refresh_token
            if (r.id_token) token.idToken = r.id_token

            if (!Array.isArray(claims.groups)) {
              failClosedRefresh(token, "refreshed token missing readable groups claim", {
                sub: typeof claims.sub === "string" ? claims.sub : token.sub,
              })
            } else {
              delete token.error
              applyGroupClaims(
                token,
                claims.groups,
                claims.groups,
                typeof claims.sub === "string" ? claims.sub : undefined,
              )
            }
          }
        } catch (e) {
          failClosedRefresh(token, "keycloak token refresh failed", {
            error: (e as Error).message,
          })
        }
      }

      // C-5: re-validate iss/aud on the raw OIDC profile when present (defense in depth).
      if (p && process.env.AUTH_MOCK !== "true") {
        if (!validateIssuerAudience(p)) {
          console.error("[auth/jwt] rejecting token due to iss/aud mismatch")
          return { ...token, groups: ["guest"] satisfies UserRole[] }
        }
      }

      const rawGroups = p?.groups !== undefined ? p.groups : u?.groups
      const rawTeams = p?.groups !== undefined ? p.groups : u?.teams
      applyGroupClaims(
        token,
        rawGroups,
        rawTeams,
        typeof p?.sub === "string" ? p.sub : undefined,
      )
      // C-5: ensure token.groups is always a sanitized list; default to guest.
      if (!Array.isArray(token.groups) || token.groups.length === 0) {
        token.groups = ["guest"] satisfies UserRole[]
        if (!token.groupClaimStatus) token.groupClaimStatus = "no_groups"
      }
      return token
    },
    session({ session, token }: { session: Session; token: JWT }) {
      const groups = sanitizeGroups(token.groups)
      const safeGroups: UserRole[] = groups.length > 0 ? groups : ["guest"]
      session.groups = safeGroups
      session.teams = Array.isArray(token.teams) ? token.teams : []
      session.user.role = getRoleFromGroups(safeGroups)
      session.groupClaimStatus = token.groupClaimStatus ?? "no_groups"
      session.idToken = token.idToken
      if (typeof token.expiresAt === "number" && Number.isFinite(token.expiresAt)) {
        session.expiresAt = token.expiresAt
      }
      // Surface a refresh failure so the client can force a clean re-login.
      if (token.error) session.error = token.error as string
      return session
    },
  },
  session: { strategy: "jwt" },
  pages: { signIn: "/login" },
}

export const { handlers, auth, signIn, signOut } = NextAuth(config)

export type RoleGate = { session: Session } | { error: "unauthorized" | "forbidden"; code?: string }

export async function requireRole(...roles: UserRole[]): Promise<RoleGate> {
  const session = await auth()
  if (!session) return { error: "unauthorized" }
  const role = session.user.role
  // D-PORTAL-UNMAPPED-DENY: deny non-admin callers with an empty effective scope
  // on data/mutation routes; guest-inclusive endpoints (e.g. /api/health/summary)
  // remain reachable so the denied page and health indicators keep working. If the
  // namespace list cannot be read, label-only teams fail closed (see scope.ts).
  if (!roles.includes("guest") && !(await hasSessionAccess(session))) {
    return { error: "forbidden", code: ACCESS_NOT_GRANTED_CODE }
  }
  if (!role || !roles.includes(role)) return { error: "forbidden" }
  return { session }
}

export function requireAdmin(): Promise<RoleGate> {
  return requireRole("cluster-admin")
}

export function hasRole(session: Session | null | undefined, ...roles: UserRole[]): boolean {
  const role = session?.user?.role
  return !!role && roles.includes(role)
}

export function getActorId(session: Session): string {
  return session.user.email ?? session.user.name ?? "unknown"
}
