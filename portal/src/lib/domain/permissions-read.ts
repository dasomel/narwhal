/**
 * Permissions read projection — 376-S1. Pure: maps the caller's own
 * EffectivePermissions (src/app/api/settings/effective-permissions/route.ts)
 * to the domain shape served by GET /api/domain/permissions.
 *
 * D1: the legacy body's `configured` block (every team and role default in
 * role-filter.json) and the raw `claims.groups` list are NOT projected: for a
 * non-admin they describe other teams' configuration. The domain object carries
 * only the caller's own resolved chain. Cost: the settings page keeps using the
 * legacy route for the "configured" diagnosis. Escape hatch: a cluster-admin-only
 * projection if the domain API ever needs it.
 *
 * D-DOMAIN-ROLE-GUEST: an empty role is meaningless, so the projection reports it as
 * "guest" (the legacy route already defaults a missing role to "guest"); the schema
 * keeps role minLength 1 (pinned by R454). Cost: an empty string never reaches a
 * consumer. Escape hatch: drop minLength from the schema and this fallback together.
 */
import type { EffectivePermissions } from "@/app/api/settings/effective-permissions/route"

export interface PermissionDomainObject {
  id: "self"
  identity: { name: string | null; email: string | null; role: string }
  claimStatus: EffectivePermissions["claims"]["groupClaimStatus"]
  fellBackToGuest: boolean
  mappedTeams: string[]
  namespaces: Array<{ name: string; via: "label" | "pattern" | "all"; owner: string | null }>
  allNamespaces: boolean
  argocdProjects: string[]
}

export function projectPermissionDomain(p: EffectivePermissions): PermissionDomainObject {
  return {
    id: "self",
    identity: { name: p.identity.name, email: p.identity.email, role: p.identity.role || "guest" },
    claimStatus: p.claims.groupClaimStatus,
    fellBackToGuest: p.claims.fellBackToGuest,
    mappedTeams: [...p.claims.mappedTeams],
    namespaces: p.namespaces.map((n) => ({ name: n.name, via: n.via, owner: n.owner })),
    allNamespaces: p.allNamespaces,
    argocdProjects: [...p.argocdProjects],
  }
}

/** True when the caller resolved to no scope at all (the empty-portal diagnosis case). */
export function hasNoEffectiveScope(p: EffectivePermissions): boolean {
  return !p.allNamespaces && p.namespaces.length === 0 && p.argocdProjects.length === 0
}

export const FIXTURE_PERMISSIONS: EffectivePermissions = {
  identity: { name: "Fixture Developer", email: "fixture-dev@example.invalid", role: "developer" },
  claims: {
    groups: ["developer"],
    teams: ["fixture-team-a"],
    roles: ["developer"],
    mappedTeams: ["fixture-team-a"],
    unmappedClaims: [],
    fellBackToGuest: false,
    groupClaimStatus: "ok",
  },
  namespaces: [{ name: "fixture-team-a", via: "label", owner: "fixture-team-a" }],
  allNamespaces: false,
  argocdProjects: ["fixture-team-a"],
  configured: { teams: ["fixture-team-a", "fixture-team-b"], roleDefaults: {} },
}
