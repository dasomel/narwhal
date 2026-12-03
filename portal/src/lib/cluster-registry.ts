/**
 * Cluster registry — portal#21 (Multi-Cluster Registration / Cluster Context).
 *
 * Persistence decision (recorded here since there's no ADR file in this repo):
 * clusters are stored as JSON at config/clusters.json, read the same way
 * config/role-filter.json is (src/lib/role-filter.ts's loadConfig — readFileSync
 * from process.cwd()/config, cached in a module-level variable). Two alternatives
 * were considered and rejected for this pass:
 *
 *   - A K8s ConfigMap in the portal's own namespace. Rejected because the portal's
 *     ServiceAccount only has read RBAC today (`namespaces: [get, list, watch]`,
 *     see the createNamespace removal note in k8s-client.ts) — writing a ConfigMap
 *     would need new cluster-side RBAC, which is exactly the narwhal#6 coordination
 *     this issue is blocked on and can't be granted from the portal repo alone.
 *   - A database. Rejected because this stack has none; adding one is a much
 *     bigger decision than cluster registration deserves on its own.
 *
 * A file-based store also satisfies the issue's own acceptance criterion directly:
 * "Offline bootstrap/replay can reproduce the registered cluster inventory and
 * credential references without storing raw credentials in Git" — a git-committed
 * JSON file IS that replayable artifact, as long as it only ever holds credential
 * REFERENCES (env var names — see ClusterCredentialRef), never raw secret values.
 *
 * Known limitation, stated plainly rather than papered over: POST/DELETE below
 * write straight to config/clusters.json via fs.writeFileSync. That works for a
 * single-replica process with a writable filesystem. It does NOT survive a
 * redeploy or propagate across replicas in a multi-pod deployment — there is no
 * shared volume or ConfigMap backing it yet. The `ClusterStore` interface below
 * exists so a real backend (ConfigMap once write RBAC lands, or a database) can
 * replace FileClusterStore later without touching the CRUD route or the pure
 * validation logic, the same way IdempotencyStore (src/lib/idempotency.ts)
 * decouples claimIdempotencyKey from its Valkey-backed implementation.
 */
import { readFileSync, writeFileSync } from "fs"
import { join, resolve } from "path"
import { ValidationError } from "./validation"
import { getK8sBearerToken } from "./k8s-token"
import { CredentialPathError, assertCredentialPathSyntax, readCredentialFile } from "./cluster-credential-files"
import {
  type Cluster,
  type ClusterRegistryIssue,
  type ClusterCredentialRef,
  type ClusterHealthStatus,
  type ClusterPreflightChecks,
  type ClusterRegistrationInput,
  CLUSTER_ID_RE,
  DEFAULT_CAPABILITY_PROFILE,
  DEFAULT_CLUSTER_ID,
  isClusterEnvironment,
  isClusterProvider,
  isClusterCapabilityStatus,
  isClusterHealthStatus,
  isValidClusterId,
} from "@/types/cluster"

export type { Cluster, ClusterRegistrationInput } from "@/types/cluster"
export { DEFAULT_CLUSTER_ID }

// ---------------------------------------------------------------------------
// Store abstraction (injectable — see file header)
// ---------------------------------------------------------------------------

export interface ClusterStore {
  list(): Promise<Cluster[]>
  put(cluster: Cluster): Promise<void>
  remove(id: string): Promise<boolean>
  /** Entries that failed validation at load (excluded from list()); absent for stores that cannot have any. */
  issues?(): ClusterRegistryIssue[]
}

interface ClustersFile {
  clusters: Cluster[]
}

const CONFIG_PATH = () => join(process.cwd(), "config", "clusters.json")

export class FileClusterStore implements ClusterStore {
  private cache: Cluster[] | null = null
  private invalid: ClusterRegistryIssue[] = []
  // Raw invalid entries are written back by persist() so a POST/DELETE never
  // silently destroys an operator's (broken) declaration. D-INVALID-STICKY: they are
  // written back marked `invalid: true` + `invalidReason`, and a marked entry stays
  // invalid on every load until an admin removes the marker by editing the file — an
  // entry invalid only because of a conflict (e.g. a duplicate env var) must not become
  // valid later just because the other cluster was removed.
  private invalidRaw: unknown[] = []

  // D-REGISTRY-LOAD (360-S2): every clusters.json entry goes through
  // validateClusterRegistration; an invalid one is EXCLUDED (fail closed: the
  // cluster is unknown, so requests for it get 400) and reported via issues(),
  // never thrown — one bad entry must not take the Portal down or hide the
  // valid clusters. Timestamps/status are preserved from the file.
  private load(): Cluster[] {
    if (this.cache) return this.cache
    this.invalid = []
    this.invalidRaw = []
    try {
      const raw = readFileSync(CONFIG_PATH(), "utf-8")
      const parsed = JSON.parse(raw) as ClustersFile
      const entries: unknown[] = Array.isArray(parsed.clusters) ? parsed.clusters : []
      const accepted: Cluster[] = []
      for (const entry of entries) {
        try {
          const marked = entry as { invalid?: unknown; invalidReason?: unknown } | null
          if (marked && typeof marked === "object" && marked.invalid === true) {
            throw new Error(typeof marked.invalidReason === "string" ? marked.invalidReason : "entry is marked invalid")
          }
          const validated = validateClusterRegistration(entry as ClusterRegistrationInput, accepted)
          const e = entry as Partial<Cluster>
          accepted.push({
            ...validated,
            status: isClusterHealthStatus(e.status) ? e.status : "unknown",
            registeredAt: typeof e.registeredAt === "string" ? e.registeredAt : validated.registeredAt,
            updatedAt: typeof e.updatedAt === "string" ? e.updatedAt : validated.updatedAt,
          })
        } catch (err) {
          const id = (entry as { id?: unknown } | null)?.id
          const issue: ClusterRegistryIssue = {
            id: typeof id === "string" ? id : null,
            field: err instanceof ValidationError ? (err.field ?? null) : null,
            message: (err as Error).message,
          }
          this.invalid.push(issue)
          this.invalidRaw.push(entry !== null && typeof entry === "object" && !Array.isArray(entry)
            ? { ...(entry as Record<string, unknown>), invalid: true, invalidReason: issue.message }
            : entry)
          console.warn(`[cluster-registry] excluded invalid clusters.json entry '${issue.id ?? "?"}': ${issue.message}`)
        }
      }
      this.cache = accepted
    } catch (err) {
      console.warn("[cluster-registry] Could not load config/clusters.json, using empty registry:", (err as Error).message)
      this.cache = []
    }
    return this.cache
  }

  issues(): ClusterRegistryIssue[] {
    this.load()
    return [...this.invalid]
  }

  private persist(clusters: Cluster[]): void {
    this.cache = clusters
    try {
      writeFileSync(CONFIG_PATH(), JSON.stringify({ clusters: [...clusters, ...this.invalidRaw] }, null, 2) + "\n", "utf-8")
    } catch (err) {
      // Non-fatal by the same convention cacheSet failure is (src/lib/valkey.ts):
      // the in-memory registry still reflects the change for this process's
      // lifetime, but it will NOT survive a restart. Logged loudly (not
      // swallowed) because unlike a cache miss, this one has no self-healing
      // retry path.
      console.warn("[cluster-registry] Failed to persist config/clusters.json — change is in-memory only for this process:", (err as Error).message)
    }
  }

  async list(): Promise<Cluster[]> {
    return [...this.load()]
  }

  async put(cluster: Cluster): Promise<void> {
    const existing = this.load()
    const next = [...existing.filter((c) => c.id !== cluster.id), cluster]
    this.persist(next)
  }

  async remove(id: string): Promise<boolean> {
    const existing = this.load()
    const next = existing.filter((c) => c.id !== id)
    if (next.length === existing.length) return false
    this.persist(next)
    return true
  }
}

let defaultStore: ClusterStore | null = null

export function getClusterStore(): ClusterStore {
  if (!defaultStore) defaultStore = new FileClusterStore()
  return defaultStore
}

// ---------------------------------------------------------------------------
// Pure logic — validation, health derivation, cache keys.
//
// Kept dependency-free of the store/fs, the same way role-filter.ts keeps
// resolveNamespaceScope pure and IO in loadConfig: these are what
// cluster-registry.test.ts exercises directly, without touching the filesystem.
// ---------------------------------------------------------------------------

// D-ENV-ALLOW (360-S2, replaces D-ENV-DENY): a registry entry names env vars the Portal
// reads, so a denylist always misses one (ARGOCD_TOKEN, APISIX_API_KEY*, LIVE_INGEST_SECRET*
// were missed) and the value would be sent as a Bearer token to another cluster's API
// server. A non-primary entry's tokenEnvVar/apiServerEnvVar must therefore match the
// ALLOWLIST `^K8S_[A-Z0-9_]+$` — the prefix scripts/cluster/13-3-export-narwhal-portal-
// cluster-credentials.sh already emits (K8S_<ID>_API_SERVER / _SA_TOKEN) — minus the four
// K8S_* names the Portal itself owns. The primary exemption is the exact pair only, for id
// "primary": K8S_API_SERVER for apiServerEnvVar and K8S_SA_TOKEN for tokenEnvVar (nothing
// else is exempt, so a primary entry cannot name NEXTAUTH_SECRET either). Cost: an operator
// with custom var names renames them to K8S_*. Escape hatch: none by design; a new Portal-
// owned K8S_* variable must be added to PORTAL_OWNED_K8S_ENV.
const ENV_NAME_RE = /^[A-Z_][A-Z0-9_]*$/
const ALLOWED_ENV_RE = /^K8S_[A-Z0-9_]+$/
const PORTAL_OWNED_K8S_ENV = new Set(["K8S_SA_TOKEN", "K8S_API_SERVER", "K8S_SA_TOKEN_FILE", "K8S_TOKEN_AUDIENCE"])
const PRIMARY_API_SERVER_ENV = "K8S_API_SERVER"
const PRIMARY_TOKEN_ENV = "K8S_SA_TOKEN"

export function isAllowedClusterEnvVar(name: string): boolean {
  return ALLOWED_ENV_RE.test(name) && !PORTAL_OWNED_K8S_ENV.has(name)
}

function assertEnvVarName(value: unknown, field: string, clusterId: string, primaryName: string): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new ValidationError(`${field} is required`, field)
  }
  if (!ENV_NAME_RE.test(value)) {
    throw new ValidationError(`${field} must be an environment variable name (A-Z, 0-9, _)`, field)
  }
  if (clusterId === DEFAULT_CLUSTER_ID && value === primaryName) return
  if (!isAllowedClusterEnvVar(value)) {
    throw new ValidationError(`${field} must match ${ALLOWED_ENV_RE.source} and not be a Portal-owned variable`, field)
  }
}

function assertValidCredentialRef(ref: unknown, field: string, clusterId: string): asserts ref is ClusterCredentialRef {
  if (!ref || typeof ref !== "object") {
    throw new ValidationError(`${field} is required`, field)
  }
  const r = ref as Record<string, unknown>
  assertEnvVarName(r.apiServerEnvVar, `${field}.apiServerEnvVar`, clusterId, PRIMARY_API_SERVER_ENV)
  if (r.tokenEnvVar === undefined && r.tokenFile === undefined) {
    throw new ValidationError(`${field}.tokenEnvVar or ${field}.tokenFile is required`, `${field}.tokenEnvVar`)
  }
  if (r.tokenEnvVar !== undefined) assertEnvVarName(r.tokenEnvVar, `${field}.tokenEnvVar`, clusterId, PRIMARY_TOKEN_ENV)
  for (const key of ["tokenFile", "caFile"] as const) {
    if (r[key] === undefined) continue
    try {
      assertCredentialPathSyntax(r[key] as string)
    } catch (err) {
      throw new ValidationError(`${field}.${key}: ${(err as Error).message}`, `${field}.${key}`)
    }
  }
}

// Only the known ref keys are persisted, so an unvalidated extra field in
// clusters.json / a POST body can never ride along into the registry.
function pickCredentialRef(ref: ClusterCredentialRef): ClusterCredentialRef {
  const out: ClusterCredentialRef = { apiServerEnvVar: ref.apiServerEnvVar }
  if (ref.tokenEnvVar !== undefined) out.tokenEnvVar = ref.tokenEnvVar
  if (ref.tokenFile !== undefined) out.tokenFile = ref.tokenFile
  if (ref.caFile !== undefined) out.caFile = ref.caFile
  return out
}

/**
 * Validates a registration request against the currently-registered clusters and
 * returns the full Cluster record ready to persist. Pure — takes `existing`
 * rather than reading the store itself, so it's directly unit-testable (this is
 * the "extract decision logic" convention: see alert-silence-scope.ts,
 * namespace-ownership.ts).
 *
 * Two isolation checks matter more than field presence here, because they're
 * what the issue's acceptance criteria actually hinge on:
 *   - duplicate id -> rejected, so "register at least 2 independent clusters"
 *     is a real, distinct-identity operation, not silently overwriting one.
 *   - a credential env var reused across clusters -> rejected, because two
 *     clusters resolving the SAME env var would mean cluster B silently reads
 *     cluster A's credentials — the exact cross-cluster leak the issue's
 *     negative-test acceptance criterion is about, caught at registration time
 *     instead of at request time.
 */
export function validateClusterRegistration(input: ClusterRegistrationInput, existing: Cluster[]): Cluster {
  if (typeof input.id !== "string" || !isValidClusterId(input.id)) {
    throw new ValidationError(`id must match ${CLUSTER_ID_RE.source}`, "id")
  }
  if (typeof input.name !== "string" || input.name.trim().length === 0) {
    throw new ValidationError("name is required", "name")
  }
  if (!isClusterEnvironment(input.environment)) {
    throw new ValidationError("environment must be one of production|staging|development|sandbox", "environment")
  }
  if (!isClusterProvider(input.provider)) {
    throw new ValidationError("provider must be one of kakao-cloud|aws|gcp|azure|on-prem|other", "provider")
  }
  assertValidCredentialRef(input.credentialRef, "credentialRef", input.id)

  if (existing.some((c) => c.id === input.id)) {
    throw new ValidationError(`cluster id '${input.id}' is already registered`, "id")
  }
  const apiServerVar = input.credentialRef.apiServerEnvVar
  const tokenVar = input.credentialRef.tokenEnvVar
  // Normalized (resolve: collapses `//` and `/./`, strips a trailing slash) before the
  // duplicate check and before storing, so `a//token` and `a/./token` collide.
  const normalizedRef = pickCredentialRef(input.credentialRef)
  if (normalizedRef.tokenFile !== undefined) normalizedRef.tokenFile = resolve(normalizedRef.tokenFile)
  if (normalizedRef.caFile !== undefined) normalizedRef.caFile = resolve(normalizedRef.caFile)
  const tokenFile = normalizedRef.tokenFile
  for (const c of existing) {
    if (c.credentialRef.apiServerEnvVar === apiServerVar || c.credentialRef.tokenEnvVar === apiServerVar) {
      throw new ValidationError(`credentialRef.apiServerEnvVar '${apiServerVar}' is already used by cluster '${c.id}'`, "credentialRef.apiServerEnvVar")
    }
    if (tokenVar && (c.credentialRef.tokenEnvVar === tokenVar || c.credentialRef.apiServerEnvVar === tokenVar)) {
      throw new ValidationError(`credentialRef.tokenEnvVar '${tokenVar}' is already used by cluster '${c.id}'`, "credentialRef.tokenEnvVar")
    }
    if (tokenFile && c.credentialRef.tokenFile && resolve(c.credentialRef.tokenFile) === tokenFile) {
      throw new ValidationError(`credentialRef.tokenFile is already used by cluster '${c.id}'`, "credentialRef.tokenFile")
    }
  }

  if (input.capabilities) {
    for (const [key, value] of Object.entries(input.capabilities)) {
      if (value !== undefined && !isClusterCapabilityStatus(value)) {
        throw new ValidationError(`capabilities.${key} must be one of supported|partial|unavailable|not-applicable`, `capabilities.${key}`)
      }
    }
  }

  const now = new Date().toISOString()
  return {
    id: input.id,
    name: input.name.trim(),
    environment: input.environment,
    provider: input.provider,
    region: input.region ?? null,
    endpointHint: input.endpointHint ?? null,
    credentialRef: normalizedRef,
    capabilities: { ...DEFAULT_CAPABILITY_PROFILE, ...input.capabilities },
    status: "unknown",
    registeredAt: now,
    updatedAt: now,
  }
}

/**
 * Whether `id` may be de-registered given the rest of the fleet. A fleet with
 * zero registered clusters is a portal that can serve no cluster-scoped route
 * at all, which is a worse failure mode than an admin having to register a
 * replacement first — so removing the last cluster is refused rather than
 * silently leaving the registry empty.
 */
export function canRemoveCluster(id: string, existing: Cluster[]): { ok: true } | { ok: false; message: string } {
  const target = existing.find((c) => c.id === id)
  if (!target) return { ok: false, message: `cluster '${id}' is not registered` }
  if (existing.length <= 1) {
    return { ok: false, message: "cannot remove the last registered cluster — register a replacement first" }
  }
  return { ok: true }
}

/**
 * Preflight-check outcomes -> fleet health status. Pure and total: every input
 * combination maps to exactly one of the four ClusterHealthStatus values, so a
 * caller never has to invent a default — the "no false-green" acceptance
 * criterion lives here as an exhaustive function rather than an inline if-chain
 * a future route could get wrong.
 */
export function deriveClusterHealth(checks: ClusterPreflightChecks): ClusterHealthStatus {
  if (!checks.reachable) return "offline"
  if (!checks.authenticated) return "degraded"
  if (!checks.versionKnown) return "degraded"
  return "healthy"
}

/**
 * Cluster-scoped cache key, matching the issue's own spec verbatim
 * (`cluster:{cluster_id}:...`) and the shape scopeFingerprint/role-filter.ts
 * already establish for other cache-key components. Rejects a clusterId
 * outside CLUSTER_ID_RE rather than interpolating it unchecked — a `:` or
 * other separator-shaped id could otherwise be crafted to collide with a
 * different cluster's key (see isValidClusterId's own doc comment).
 */
export function clusterCacheKey(clusterId: string, resource: string): string {
  if (!isValidClusterId(clusterId)) {
    throw new ValidationError(`invalid cluster id for cache key: '${clusterId}'`, "clusterId")
  }
  return `cluster:${clusterId}:${resource}`
}

/**
 * Reads the live credential material a cluster's ClusterCredentialRef points
 * at. Impure (process.env) by necessity — this is the one place raw
 * credentials are ever read, mirroring how src/lib/k8s-client.ts and
 * src/lib/config.ts read K8S_API_SERVER/K8S_SA_TOKEN today. Returns null
 * rather than throwing when the referenced apiServer env var is unset, since
 * "credentials not configured for this cluster yet" is an expected state for
 * a freshly-registered cluster, not a bug.
 */
export function resolveClusterCredentials(cluster: Cluster): { apiServer: string; token: string; ca?: string } | null {
  const apiServer = process.env[cluster.credentialRef.apiServerEnvVar]
  if (!apiServer) return null
  let ca: string | undefined
  if (cluster.credentialRef.caFile) {
    // A declared CA that cannot be read must not degrade to the system trust store.
    try {
      ca = readCredentialFile(cluster.credentialRef.caFile, "ca")
    } catch (err) {
      console.warn(`[cluster-registry] cluster '${cluster.id}' caFile unusable:`, (err as Error).message)
      return null
    }
    if (ca.trim().length === 0) return null
  }
  return { apiServer, token: resolveToken(cluster.credentialRef), ...(ca ? { ca } : {}) }
}

// The in-cluster pair (K8S_API_SERVER + K8S_SA_TOKEN) is owned by k8s-token.ts:
// production mounts a projected token file and sets no K8S_SA_TOKEN env, so
// reading process.env alone sent an empty bearer — every /api/cluster call ran as
// system:anonymous and the architecture page showed 0 nodes. Only the exact pair
// takes the file path: a ref that names K8S_SA_TOKEN with any other apiServer env
// var stays env-only (empty in production), so this pod's SA token is never sent
// to a host other than its own API server.
const IN_CLUSTER_API_SERVER_ENV_VAR = "K8S_API_SERVER"
const IN_CLUSTER_TOKEN_ENV_VAR = "K8S_SA_TOKEN"

function resolveToken(ref: Cluster["credentialRef"]): string {
  // D-CRED-FILES: a token file wins over the env var and is read on EVERY call (rotation
  // without restart). An unreadable file yields "" (never a fallback to the env var), which
  // resolveClusterTarget reports as "credential token is missing".
  if (ref.tokenFile) {
    try {
      return readCredentialFile(ref.tokenFile).trim()
    } catch (err) {
      if (!(err instanceof CredentialPathError)) throw err
      console.warn("[cluster-registry] tokenFile unusable:", err.message)
      return ""
    }
  }
  if (!ref.tokenEnvVar) return ""
  const inCluster = ref.apiServerEnvVar === IN_CLUSTER_API_SERVER_ENV_VAR && ref.tokenEnvVar === IN_CLUSTER_TOKEN_ENV_VAR
  if (!inCluster) return process.env[ref.tokenEnvVar] ?? ""
  try {
    return getK8sBearerToken()
  } catch (err) {
    // Production with no usable token file: keep the old empty-token result rather
    // than throwing from a resolver the settings route also calls for status only,
    // but say so — an empty bearer otherwise surfaces only as an empty page.
    console.warn("[cluster-registry] in-cluster token unavailable, using an empty bearer:", (err as Error).message)
    return ""
  }
}

// ---------------------------------------------------------------------------
// Orchestration (impure — thin wrappers over the store + pure logic above)
// ---------------------------------------------------------------------------

export async function listClusters(store: ClusterStore = getClusterStore()): Promise<Cluster[]> {
  return store.list()
}

/** Entries dropped from the registry at load because they failed validation (health errors). */
export function listClusterIssues(store: ClusterStore = getClusterStore()): ClusterRegistryIssue[] {
  return store.issues?.() ?? []
}

export async function getCluster(id: string, store: ClusterStore = getClusterStore()): Promise<Cluster | null> {
  const all = await store.list()
  return all.find((c) => c.id === id) ?? null
}

export async function registerCluster(
  input: ClusterRegistrationInput,
  store: ClusterStore = getClusterStore(),
): Promise<Cluster> {
  const existing = await store.list()
  // A preserved-invalid entry still owns its id: re-using it would shadow the operator's
  // declaration and, once it is repaired, produce a duplicate.
  if (typeof input.id === "string" && store.issues?.().some((i) => i.id === input.id)) {
    throw new ValidationError(`cluster id '${input.id}' is already declared in clusters.json (invalid entry)`, "id")
  }
  const cluster = validateClusterRegistration(input, existing)
  await store.put(cluster)
  return cluster
}

export async function removeCluster(id: string, store: ClusterStore = getClusterStore()): Promise<{ ok: true } | { ok: false; message: string }> {
  const existing = await store.list()
  const verdict = canRemoveCluster(id, existing)
  if (!verdict.ok) return verdict
  await store.remove(id)
  return { ok: true }
}
