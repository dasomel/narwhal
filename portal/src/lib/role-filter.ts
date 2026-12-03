import { readFileSync } from "fs"
import { join } from "path"
import { createHash } from "node:crypto"
import { CLUSTER_ID_RE, DEFAULT_CLUSTER_ID } from "@/types/cluster"

export interface TeamMapping {
  group: string
  namespaces: string[]
  argocdProjects: string[]
  /**
   * D-TEAM-MAPPING-CLUSTER (360-S3): the non-default clusters this mapping applies to — cluster
   * ids, or "*" for all. Absent means the default (primary) cluster only. The default cluster
   * ignores this field, so every pre-existing entry behaves exactly as before.
   */
  clusters?: string[]
}

interface RoleDefault {
  namespaces: string[]
  argocdProjects: string[]
}

interface RoleFilterConfig {
  roleDefaults?: Record<string, RoleDefault>
  teamMappings?: TeamMapping[]
  // legacy key (pre-rename) — still honored so old configs keep working
  groupMappings?: TeamMapping[]
}

export interface UserScope {
  groups: string[]
  namespaces: string[]
  argocdProjects: string[]
}

let _config: RoleFilterConfig | null = null

/**
 * D-TEAM-MAPPING-CLUSTER: a mapping's `clusters` must be an array of "*" or well-formed cluster
 * ids. Only that field degrades: a mapping with a malformed `clusters` is kept as a primary-only
 * mapping (`clusters` treated as absent) and the error is logged; every other mapping and team is
 * untouched. This never widens access, because `clusters` only adds clusters and never restricts
 * primary, so dropping a bad value grants nothing elsewhere. Reason: one typo must not drop the
 * whole config and strip every mapped team of primary access (the prior fail-whole behaviour).
 * Cost: a team meant for cluster-b silently has no static access there until the typo is fixed
 * (label ownership still works); the error log is the signal. Other structural errors (invalid
 * JSON, a non-object mapping) still throw and loadConfig falls back to the empty config.
 * Mutates `config` in place.
 */
export function sanitizeRoleFilterConfig(config: RoleFilterConfig): RoleFilterConfig {
  for (const mapping of teamMappingsOf(config)) {
    if (mapping.clusters === undefined) continue
    const reason = clustersError(mapping.clusters)
    if (reason) {
      console.error(`[role-filter] teamMappings[${mapping.group}].clusters ignored (mapping kept primary-only): ${reason}`)
      delete mapping.clusters
    }
  }
  return config
}

function clustersError(clusters: unknown): string | null {
  if (!Array.isArray(clusters)) return "must be an array"
  for (const id of clusters) {
    if (typeof id !== "string" || (id !== "*" && !CLUSTER_ID_RE.test(id))) {
      return `entry ${JSON.stringify(id)} must be "*" or match ${CLUSTER_ID_RE.source}`
    }
  }
  return null
}

/** Whether a static mapping grants anything on `clusterId`. Default cluster: always (unchanged). */
function mappingAppliesToCluster(mapping: TeamMapping, clusterId: string): boolean {
  if (clusterId === DEFAULT_CLUSTER_ID) return true
  return Boolean(mapping.clusters?.some((c) => c === "*" || c === clusterId))
}

function loadConfig(): RoleFilterConfig {
  if (_config) return _config
  try {
    const configPath = join(process.cwd(), "config", "role-filter.json")
    const raw = readFileSync(configPath, "utf-8")
    const parsed = JSON.parse(raw) as RoleFilterConfig
    _config = sanitizeRoleFilterConfig(parsed)
  } catch (err) {
    console.warn("[role-filter] Could not load config/role-filter.json, using empty config:", (err as Error).message)
    _config = {}
  }
  return _config
}

function teamMappingsOf(config: RoleFilterConfig): TeamMapping[] {
  return config.teamMappings ?? config.groupMappings ?? []
}

function matchesNamespacePattern(pattern: string, namespace: string): boolean {
  if (pattern.endsWith("*")) {
    return namespace.startsWith(pattern.slice(0, -1))
  }
  return pattern === namespace
}

// The label a Namespace carries to say who owns it. This is the source of truth for
// tenancy: the portal reads it here, the cluster reads it in the RoleBinding that a
// tenant file ships (see narwhal resources/tenants/), and the portal writes it when it
// opens a namespace request. One fact on the governed object, rather than a list in a
// config file that drifts from the cluster it describes.
export const TEAM_LABEL = "narwhal.io/team"

export interface LabelledNamespace {
  name: string
  labels: Record<string, string>
}

export function namespaceOwnedBy(ns: LabelledNamespace, teams: string[]): boolean {
  const owner = ns.labels?.[TEAM_LABEL]
  return Boolean(owner) && teams.includes(owner)
}

export interface ResolvedNamespaceScope {
  /** Every namespace, present and future — cluster-admin or an explicit team wildcard. */
  all: boolean
  names: Set<string>
  /** How each name got in, for the "why can I see this" question. */
  byLabel: Set<string>
  byPattern: Set<string>
}

/**
 * Turns a scope into the concrete namespaces a caller may see.
 *
 * Takes the namespace list as an argument rather than fetching it, so this stays pure
 * and testable and role-filter.ts keeps its zero dependencies on the Kubernetes client.
 * Callers already hold the list — getNamespaces() is cached — so this costs nothing.
 *
 * BOTH sources count, deliberately. Label ownership is where this is going, but every
 * namespace that predates the tenant flow carries no narwhal.io/team label, and a pure
 * label model would show existing team members nothing on the day it shipped. The
 * config patterns stay as the migration path and can be emptied per team once its
 * namespaces are labelled — at which point this function keeps working unchanged.
 */
export function resolveNamespaceScope(
  namespaces: LabelledNamespace[],
  scope: Pick<UserScope, "namespaces">,
  teams: string[],
): ResolvedNamespaceScope {
  if (scope.namespaces.includes("*")) {
    return {
      all: true,
      names: new Set(namespaces.map((n) => n.name)),
      byLabel: new Set(),
      byPattern: new Set(namespaces.map((n) => n.name)),
    }
  }
  const byLabel = new Set<string>()
  const byPattern = new Set<string>()
  for (const ns of namespaces) {
    if (namespaceOwnedBy(ns, teams)) byLabel.add(ns.name)
    else if (namespaceMatchesScope(ns.name, scope.namespaces)) byPattern.add(ns.name)
  }
  return { all: false, names: new Set([...byLabel, ...byPattern]), byLabel, byPattern }
}

export function namespaceMatchesScope(namespace: string, patterns: string[]): boolean {
  return patterns.some((p) => matchesNamespacePattern(p, namespace))
}

export function projectMatchesScope(project: string, patterns: string[]): boolean {
  return patterns.includes("*") || patterns.includes(project)
}

// One predicate for "may this caller see this ArgoCD application", so the routes
// that answer it cannot drift apart. /api/my-apps, /api/catalog and /api/events all
// decide the same question and used to each decide it in their own inline
// expression — which is how /api/catalog ended up not deciding it at all.
//
// An app is visible when EITHER its project or its destination namespace is in
// scope. Either alone is sufficient because the two mappings describe the same
// tenancy from different directions: a team owns namespaces, and ArgoCD projects
// are scoped to namespaces. Requiring both would hide an app from the team that
// owns it whenever only one of the two was configured.
// Aligned with D-PORTAL-TENANT-SCOPE-678 (scope.ts alertVisible): namespace-less
// alerts are visible only to wildcard (cluster-admin) scope.
export function alertMatchesScope(
  labels: Record<string, string | undefined>,
  scope: Pick<UserScope, "namespaces">,
): boolean {
  if (scope.namespaces.includes("*")) return true
  const ns = labels.namespace ?? labels.exported_namespace ?? ""
  return Boolean(ns) && namespaceMatchesScope(ns, scope.namespaces)
}

// Stable fingerprint of a caller's effective scope, for cache keys.
//
// A route that caches a SCOPED result must key on the scope, or the first caller's
// view is served to everyone behind them. /api/events cached its fully-rendered
// timeline under the single key "events:timeline", which is that bug in the form it
// takes when the filtering is added later and the cache is not revisited.
//
// TWO THINGS THIS GETS RIGHT that the version it replaces did not — it was lifted
// from a private hashGroups in /api/my-apps, where it keyed a per-user cache and the
// stakes were lower:
//
//  1. It is SHA-256, not a 32-bit rolling hash. A 32-bit digest collides by birthday
//     at a few tens of thousands of distinct scopes, and a collision here hands one
//     tenant another tenant's cached timeline. The hash is not a security primitive
//     on its own, but the consequence of a collision is a cross-tenant read, so the
//     cost of a real digest is worth paying.
//  2. The two lists are separated structurally, not by a prefix. The old form
//     flattened teams as `team:<name>` into one sorted list, so a GROUP literally
//     named "team:platform" produced the same digest as membership in the TEAM
//     "platform" — verified, not hypothetical. JSON-encoding two sorted arrays
//     cannot express one as the other.
//
// portal#21: `clusterId` joined the canonical form as a third component, not a
// prefix/suffix on the existing two — the same reasoning as (2) above applies
// one level up. It defaults to DEFAULT_CLUSTER_ID so every pre-#21 call site
// (14 routes, none of which pass a third argument) keeps behaving exactly as
// before; a route that resolves a real per-request cluster_id can pass it
// through once one exists to route between. A resolved namespace set may be appended
// by API callers whose cache must retire immediately after live label-scope changes.
// narwhal#678 (M2): `all`, sorted `argocdProjects`, and `roleClass` ("admin" vs
// "non-admin") join the canonical input so every dimension that governs visibility
// (including project grant revocations where claims and namespaces stay unchanged)
// produces a distinct fingerprint.
export interface ScopeFingerprintExtras {
  all?: boolean
  argocdProjects?: Iterable<string>
  roleClass?: "admin" | "non-admin"
}

export function scopeFingerprint(
  groups: string[],
  teams: string[],
  clusterId: string = DEFAULT_CLUSTER_ID,
  resolvedNamespaces?: Iterable<string>,
  extras?: ScopeFingerprintExtras,
): string {
  const sortedGroups = [...groups].sort()
  const sortedTeams = [...teams].sort()
  const sortedNamespaces = resolvedNamespaces ? [...resolvedNamespaces].sort() : null
  const all = extras?.all ?? false
  const sortedProjects = extras?.argocdProjects ? [...extras.argocdProjects].sort() : []
  const roleClass = extras?.roleClass ?? (sortedGroups.includes("cluster-admin") ? "admin" : "non-admin")
  const canonical = JSON.stringify([
    sortedGroups,
    sortedTeams,
    clusterId,
    sortedNamespaces,
    all,
    sortedProjects,
    roleClass,
  ])
  return createHash("sha256").update(canonical).digest("hex").slice(0, 32)
}

export function appMatchesScope(
  project: string,
  namespace: string,
  scope: Pick<UserScope, "namespaces" | "argocdProjects">,
): boolean {
  return projectMatchesScope(project, scope.argocdProjects) || namespaceMatchesScope(namespace, scope.namespaces)
}

/** The raw team mappings from config/role-filter.json, for callers that need the
 * full namespace/project shape rather than just the team names configuredMappings()
 * exposes. */
export function getTeamMappings(): TeamMapping[] {
  return teamMappingsOf(loadConfig())
}

// portal#31 AC: "ArgoCD project and Kubernetes namespace ownership mismatches are
// denied or explicitly flagged". appVisible/appMatchesScope deliberately use OR
// semantics (project match OR namespace match) so an app stays visible to the team
// that owns it even when only one side of role-filter.json is configured for that
// team. That OR is correct for VISIBILITY, but it also means a misconfigured or
// malicious Application can declare `project: platform` while its
// `destination.namespace` is `frontend-prod` and still render normally — silently
// crossing a team boundary the config otherwise enforces. This is a separate,
// informational check for exactly that: it does not change what appVisible/
// appMatchesScope decide, it flags when the two ownership answers disagree.
export interface OwnershipMismatch {
  project: string
  namespace: string
  /** Team whose argocdProjects includes `project`, or null if no team claims it. */
  projectOwner: string | null
  /** Team whose namespaces pattern matches `namespace`, or null if no team claims it. */
  namespaceOwner: string | null
}

/**
 * Compares who owns the app's declared project against who owns its actual
 * destination namespace. Returns null when they agree — including when NEITHER
 * side is owned by any team, which is "unscoped", not a mismatch: an app in an
 * unmapped namespace with an unmapped project hasn't crossed anything.
 *
 * A project owned by team A deployed into a namespace owned by team B (or by no
 * team at all) IS flagged in both directions — a mapped project landing outside
 * its team's namespaces, or a mapped namespace receiving an app from a project
 * nobody assigned it, are both the app leaving its team's declared territory.
 * Both cases, plus the cross-team case, fall out of one rule ("owners differ")
 * with no special-casing: `null === null` (neither owned) is equality in JS, so
 * it naturally resolves to "no mismatch", while `"team" === null` does not.
 */
export function findOwnershipMismatch(
  project: string,
  namespace: string,
  teamMappings: TeamMapping[],
): OwnershipMismatch | null {
  const projectOwner = teamMappings.find((m) => m.argocdProjects.includes(project))?.group ?? null
  const namespaceOwner =
    teamMappings.find((m) => m.namespaces.some((p) => matchesNamespacePattern(p, namespace)))?.group ?? null
  if (projectOwner === namespaceOwner) return null
  return { project, namespace, projectOwner, namespaceOwner }
}

// STRICT authz scope (ArgoCD project authorization via argocd.ts).
// Mapping-only; NO role defaults. Behavior is unchanged from the original getUserScope
// except the config key was renamed groupMappings -> teamMappings (legacy still read).
/** What the configuration knows about, for the diagnostic surface. */
export interface ConfiguredMappings {
  teams: string[]
  roleDefaults: Record<string, RoleDefault>
}

export function configuredMappings(): ConfiguredMappings {
  const config = loadConfig()
  return {
    teams: teamMappingsOf(config).map((m) => m.group),
    roleDefaults: config.roleDefaults ?? {},
  }
}

/** portal#45: a team mapping's namespace pattern that matches no real namespace. */
export interface OrphanedNamespacePattern {
  group: string
  pattern: string
}

/**
 * portal#45 preflight: role-filter.json is hand-maintained and can drift from the
 * cluster it describes — a team renamed, a namespace deleted, a typo in a pattern.
 * None of that fails loudly: the mapping just silently grants access to nothing,
 * which reads as "the team has no namespaces" rather than "the config is wrong".
 * This flags every configured pattern with zero matching namespaces so that
 * distinction is visible instead of inferred.
 *
 * Scoped to namespace patterns only — argocdProjects entries would need an ArgoCD
 * AppProject-listing capability this codebase doesn't have yet (getArgoApps() only
 * sees projects that have at least one Application, so a real-but-empty AppProject
 * would false-positive as orphaned).
 */
export function findOrphanedNamespacePatterns(namespaces: LabelledNamespace[]): OrphanedNamespacePattern[] {
  const config = loadConfig()
  const orphans: OrphanedNamespacePattern[] = []
  for (const mapping of teamMappingsOf(config)) {
    for (const pattern of mapping.namespaces) {
      const matches = namespaces.some((ns) => matchesNamespacePattern(pattern, ns.name))
      if (!matches) orphans.push({ group: mapping.group, pattern })
    }
  }
  return orphans
}

export interface ClaimDiagnosis {
  /** Group claims that matched a portal RBAC role. */
  roles: string[]
  /** Non-role claims that a team mapping recognises. */
  mappedTeams: string[]
  /**
   * Non-role claims nothing recognises — no RBAC role, no team mapping, and no
   * namespace carrying them as an owner label.
   *
   * These are the failure this exists to surface. A Keycloak group named
   * `cluster-admins` (plural, a typo) is dropped by the RBAC allowlist, kept as a
   * "team", matched by no mapping, and the user silently lands on guest seeing an
   * empty portal. Nothing anywhere said the claim was unrecognised, so the symptom
   * reads as "the portal is broken" rather than "the group name is wrong".
   */
  unmappedClaims: string[]
  /** True when no role claim arrived at all and the session fell back to guest. */
  fellBackToGuest: boolean
}

const PORTAL_ROLES = ["cluster-admin", "developer", "viewer", "guest"]

export function diagnoseClaims(
  groups: string[],
  teams: string[],
  namespaces: LabelledNamespace[] = [],
): ClaimDiagnosis {
  const { teams: configuredTeams } = configuredMappings()
  const owners = new Set(
    namespaces.map((n) => n.labels?.[TEAM_LABEL]).filter((v): v is string => Boolean(v)),
  )
  const roles = groups.filter((g) => PORTAL_ROLES.includes(g) && g !== "guest")
  const mappedTeams = teams.filter((t) => configuredTeams.includes(t) || owners.has(t))
  return {
    roles,
    mappedTeams,
    unmappedClaims: teams.filter((t) => !configuredTeams.includes(t) && !owners.has(t)),
    fellBackToGuest: roles.length === 0,
  }
}

export function getUserScope(groups: string[]): UserScope & { hasMapping: boolean } {
  const config = loadConfig()
  const matchedGroups: string[] = []
  const namespacePatternsSet = new Set<string>()
  const argocdProjectsSet = new Set<string>()

  for (const mapping of teamMappingsOf(config)) {
    if (groups.includes(mapping.group)) {
      matchedGroups.push(mapping.group)
      for (const ns of mapping.namespaces) namespacePatternsSet.add(ns)
      for (const proj of mapping.argocdProjects) argocdProjectsSet.add(proj)
    }
  }

  return {
    groups: matchedGroups,
    namespaces: Array.from(namespacePatternsSet),
    argocdProjects: Array.from(argocdProjectsSet),
    hasMapping: matchedGroups.length > 0,
  }
}

// VISIBILITY scope: cluster-admin -> everything; matching teams -> mapped scope;
// otherwise empty. Namespace labels are resolved separately by resolveNamespaceScope.
// D-TEAM-MAPPING-CLUSTER (360-S3, fail-closed): static team mappings used to be cluster-agnostic,
// so a team mapped to namespace X on the primary passed namespaceVisible for X on EVERY registered
// cluster once the read routes became cluster-aware. Now a mapping applies to the default cluster
// unconditionally (existing entries unchanged) and to another cluster only when its `clusters`
// list names that cluster or "*". Cost: multi-cluster teams need an explicit `clusters` entry.
// Escape hatch: `clusters: ["*"]`, or label the namespaces narwhal.io/team on that cluster
// (label ownership is read from the requested cluster's own namespace list and is unaffected).
// cluster-admin is unchanged. getUserScope (write authorization) stays primary-only.
// D-PORTAL-UNMAPPED-SCOPE: Never use role defaults for unmapped non-admins: broad
// defaults expose other tenants (narwhal#659). Cost: unmapped developers see an
// empty portal until a team mapping is added. Escape hatch: map the team in
// config/role-filter.json or label its namespaces with narwhal.io/team=<team>.
export function getVisibilityScope(
  roleGroups: string[],
  teamGroups: string[] = [],
  clusterId: string = DEFAULT_CLUSTER_ID,
): UserScope & { hasMapping: boolean } {
  const config = loadConfig()

  // 1. cluster-admin always sees all.
  if (roleGroups.includes("cluster-admin")) {
    return { groups: ["cluster-admin"], namespaces: ["*"], argocdProjects: ["*"], hasMapping: true }
  }

  // 2. Team mappings take precedence when any match (custom B).
  const matchedTeams: string[] = []
  const namespacePatternsSet = new Set<string>()
  const argocdProjectsSet = new Set<string>()
  for (const mapping of teamMappingsOf(config)) {
    if (teamGroups.includes(mapping.group) && mappingAppliesToCluster(mapping, clusterId)) {
      matchedTeams.push(mapping.group)
      for (const ns of mapping.namespaces) namespacePatternsSet.add(ns)
      for (const proj of mapping.argocdProjects) argocdProjectsSet.add(proj)
    }
  }
  if (matchedTeams.length > 0) {
    return {
      groups: matchedTeams,
      namespaces: Array.from(namespacePatternsSet),
      argocdProjects: Array.from(argocdProjectsSet),
      hasMapping: true,
    }
  }

  return { groups: [], namespaces: [], argocdProjects: [], hasMapping: false }
}
