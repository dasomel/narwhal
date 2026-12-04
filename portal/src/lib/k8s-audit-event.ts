// Typed, fail-closed parser for Kubernetes API server audit events (audit.k8s.io/v1).
//
// D-357-AUDIT-PARSER: this is the only Kubernetes *audit* evidence type in the
// portal; operational Events (governance-operational-events.ts) are a different
// kind and never carry an actor. Pure module: no route, no ingestion source, no
// RBAC. Cost: callers must handle `{ ok: false }`. Escape hatch: raise the caps
// below in one place; relaxing a rejection is a design change, not a tweak.
//
// Rules:
// - Fail closed: wrong apiVersion/kind or a missing auditID, stage, verb or
//   user.username is rejected. An actor is never invented ("system"/"unknown").
// - requestObject / responseObject are never read or kept: they can hold Secret
//   data. Only an explicit allowlist of fields is copied.
// - Over-cap strings and arrays are rejected, not truncated: a truncated
//   username or auditID would silently become a different identity.

export const AUDIT_API_VERSION = "audit.k8s.io/v1"
export const AUDIT_KIND = "Event"

/** Per-field caps (D-357-AUDIT-PARSER). Characters, not bytes. */
export const K8S_AUDIT_LIMITS = {
  maxShortString: 256, // ids, verbs, names, usernames, groups, resource fields
  maxUserAgent: 512,
  maxRequestUri: 2048,
  maxAnnotationValue: 1024,
  maxGroups: 64,
  maxSourceIps: 16,
  /** JSON-lines: longest accepted line (an event with bodies can be large; bodies are dropped after parse). */
  maxLineLength: 1024 * 1024,
  /** JSON-lines: most non-empty lines parsed from one input. */
  maxLines: 10_000,
} as const

const STAGES = ["RequestReceived", "ResponseStarted", "ResponseComplete", "Panic"] as const
const LEVELS = ["None", "Metadata", "Request", "RequestResponse"] as const
const ANNOTATION_ALLOWLIST = ["authorization.k8s.io/decision", "authorization.k8s.io/reason"] as const

export type K8sAuditStage = (typeof STAGES)[number]
export type K8sAuditLevel = (typeof LEVELS)[number]

export interface K8sAuditRecord {
  evidenceKind: "k8s-audit"
  provenance: { source: "kube-apiserver-audit"; schema: "audit.k8s.io/v1" }
  auditID: string
  stage: K8sAuditStage
  level?: K8sAuditLevel
  verb: string
  requestURI?: string
  user: { username: string; groups: string[] }
  impersonatedUser?: { username: string; groups: string[] }
  sourceIPs: string[]
  userAgent?: string
  objectRef?: {
    resource?: string
    namespace?: string
    name?: string
    apiGroup?: string
    apiVersion?: string
    subresource?: string
  }
  responseStatusCode?: number
  requestReceivedTimestamp?: string
  stageTimestamp?: string
  annotations: Record<string, string>
}

export type K8sAuditParseResult = { ok: true; record: K8sAuditRecord } | { ok: false; reason: string }

export interface K8sAuditLogResult {
  records: K8sAuditRecord[]
  rejected: { line: number; reason: string }[]
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v)

class Reject extends Error {}
const fail = (reason: string): never => {
  throw new Reject(reason)
}

function reqString(o: Obj, key: string, label: string, max: number = K8S_AUDIT_LIMITS.maxShortString): string {
  const v = o[key]
  if (typeof v !== "string" || v === "") return fail(`missing ${label}`)
  if (v.length > max) return fail(`${label} too long`)
  return v
}

function optString(o: Obj, key: string, label: string, max: number = K8S_AUDIT_LIMITS.maxShortString): string | undefined {
  const v = o[key]
  if (v === undefined || v === null || v === "") return undefined
  if (typeof v !== "string") return fail(`invalid ${label}`)
  if (v.length > max) return fail(`${label} too long`)
  return v
}

function stringArray(v: unknown, label: string, maxItems: number, maxLen: number): string[] {
  if (v === undefined || v === null) return []
  if (!Array.isArray(v)) return fail(`invalid ${label}`)
  if (v.length > maxItems) return fail(`${label} too many entries`)
  return v.map((x) => {
    if (typeof x !== "string") return fail(`invalid ${label}`)
    if (x.length > maxLen) return fail(`${label} entry too long`)
    return x
  })
}

function timestamp(o: Obj, key: string): string | undefined {
  const v = optString(o, key, key, 64)
  if (v !== undefined && Number.isNaN(Date.parse(v))) return fail(`invalid ${key}`)
  return v
}

function userInfo(v: unknown, label: string, required: boolean): { username: string; groups: string[] } | undefined {
  if (v === undefined || v === null) return required ? fail(`missing ${label}.username`) : undefined
  if (!isObj(v)) return fail(`invalid ${label}`)
  return {
    username: reqString(v, "username", `${label}.username`),
    groups: stringArray(v.groups, `${label}.groups`, K8S_AUDIT_LIMITS.maxGroups, K8S_AUDIT_LIMITS.maxShortString),
  }
}

function build(input: unknown): K8sAuditRecord {
  if (!isObj(input)) return fail("not an object")
  if (input.apiVersion !== AUDIT_API_VERSION) return fail("wrong apiVersion")
  if (input.kind !== AUDIT_KIND) return fail("wrong kind")

  const auditID = reqString(input, "auditID", "auditID")
  const stage = reqString(input, "stage", "stage")
  if (!(STAGES as readonly string[]).includes(stage)) return fail("invalid stage")
  const verb = reqString(input, "verb", "verb")
  const user = userInfo(input.user, "user", true) as { username: string; groups: string[] }

  const level = optString(input, "level", "level")
  if (level !== undefined && !(LEVELS as readonly string[]).includes(level)) return fail("invalid level")

  const record: K8sAuditRecord = {
    evidenceKind: "k8s-audit",
    provenance: { source: "kube-apiserver-audit", schema: AUDIT_API_VERSION },
    auditID,
    stage: stage as K8sAuditStage,
    verb,
    user,
    sourceIPs: stringArray(input.sourceIPs, "sourceIPs", K8S_AUDIT_LIMITS.maxSourceIps, 64),
    annotations: {},
  }
  if (level !== undefined) record.level = level as K8sAuditLevel
  const requestURI = optString(input, "requestURI", "requestURI", K8S_AUDIT_LIMITS.maxRequestUri)
  if (requestURI !== undefined) record.requestURI = requestURI
  const impersonated = userInfo(input.impersonatedUser, "impersonatedUser", false)
  if (impersonated) record.impersonatedUser = impersonated
  const userAgent = optString(input, "userAgent", "userAgent", K8S_AUDIT_LIMITS.maxUserAgent)
  if (userAgent !== undefined) record.userAgent = userAgent

  if (input.objectRef !== undefined && input.objectRef !== null) {
    if (!isObj(input.objectRef)) return fail("invalid objectRef")
    const ref: NonNullable<K8sAuditRecord["objectRef"]> = {}
    for (const k of ["resource", "namespace", "name", "apiGroup", "apiVersion", "subresource"] as const) {
      const v = optString(input.objectRef, k, `objectRef.${k}`)
      if (v !== undefined) ref[k] = v
    }
    record.objectRef = ref
  }

  const status = input.responseStatus
  if (status !== undefined && status !== null) {
    if (!isObj(status)) return fail("invalid responseStatus")
    if (status.code !== undefined) {
      if (typeof status.code !== "number" || !Number.isInteger(status.code) || status.code < 100 || status.code > 599) {
        return fail("invalid responseStatus.code")
      }
      record.responseStatusCode = status.code
    }
  }

  const received = timestamp(input, "requestReceivedTimestamp")
  if (received !== undefined) record.requestReceivedTimestamp = received
  const staged = timestamp(input, "stageTimestamp")
  if (staged !== undefined) record.stageTimestamp = staged

  const ann = input.annotations
  if (ann !== undefined && ann !== null) {
    if (!isObj(ann)) return fail("invalid annotations")
    for (const k of ANNOTATION_ALLOWLIST) {
      const v = ann[k]
      if (v === undefined) continue
      if (typeof v !== "string") return fail("invalid annotations")
      if (v.length > K8S_AUDIT_LIMITS.maxAnnotationValue) return fail("annotation too long")
      record.annotations[k] = v
    }
  }
  return record
}

/** Parse one audit.k8s.io/v1 Event. Never throws; rejects instead. */
export function parseK8sAuditEvent(input: unknown): K8sAuditParseResult {
  try {
    return { ok: true, record: build(input) }
  } catch (err) {
    if (err instanceof Reject) return { ok: false, reason: err.message }
    throw err
  }
}

/** Parse JSON-lines audit output (one event per line). Blank lines are skipped; line numbers are 1-based. */
export function parseK8sAuditLog(text: string): K8sAuditLogResult {
  const result: K8sAuditLogResult = { records: [], rejected: [] }
  const lines = text.split("\n")
  let seen = 0
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].endsWith("\r") ? lines[i].slice(0, -1) : lines[i]
    if (raw.trim() === "") continue
    if (++seen > K8S_AUDIT_LIMITS.maxLines) {
      result.rejected.push({ line: i + 1, reason: "too many lines" })
      break
    }
    if (raw.length > K8S_AUDIT_LIMITS.maxLineLength) {
      result.rejected.push({ line: i + 1, reason: "line too long" })
      continue
    }
    let json: unknown
    try {
      json = JSON.parse(raw)
    } catch {
      result.rejected.push({ line: i + 1, reason: "invalid JSON" })
      continue
    }
    const parsed = parseK8sAuditEvent(json)
    if (parsed.ok) result.records.push(parsed.record)
    else result.rejected.push({ line: i + 1, reason: parsed.reason })
  }
  return result
}
