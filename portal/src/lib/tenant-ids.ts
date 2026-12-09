/**
 * #991: the identifiers that end up in a Gitea path (`resources/tenants/<team>/<ns>.yaml`)
 * and in generated YAML (`narwhal.io/team` label, `oidc:<team>` group). Leaf module, so
 * both the auth boundary and the Gitea sink can share it without an import cycle.
 *
 * D-991-TEAM-ID: the identifier class is the existing group-claim class
 * (`TEAM_GROUP_RE`, moved here from auth.ts and re-imported there), but capped at 63
 * characters: the team becomes a Kubernetes label value, which allows at most 63. The
 * claim regex allowed 64; no 64-character team exists in the repo (checked), and a
 * 64-character one could never have produced a valid manifest. Claim sanitising keeps
 * the 64 limit unchanged so regular-user behaviour is untouched; the 63 limit applies
 * where a team is used as a tenant identifier. The label-value rule also requires the first
 * and last character to be alphanumeric, so `isValidTeamId` uses
 * `[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?` (claim class minus edge `_`/`-`; `.` is not
 * allowed, a team becomes the `oidc:<team>` group and a path segment). The R474 gate
 * (scripts/test/lib/check-tenant-namespace-contract.py TEAM_RE) uses the same rule.
 * Escape hatch: raise both together.
 */
export const TEAM_GROUP_RE = /^[a-zA-Z0-9_-]{1,64}$/
const TEAM_ID_RE = /^[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$/

export function isValidTeamId(team: unknown): team is string {
  return typeof team === "string" && TEAM_ID_RE.test(team)
}

/** RFC 1123 DNS label, the Kubernetes Namespace name rule (same as the route's check). */
const NAMESPACE_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/

export function isValidNamespaceName(ns: unknown): ns is string {
  return typeof ns === "string" && NAMESPACE_RE.test(ns)
}

/** Self-service rule shared by the namespaces route and the Gitea sink; the R474 gate reads this literal. */
export function hasTenantNamespacePrefix(ns: string): boolean {
  return ns.startsWith("dev-")
}
