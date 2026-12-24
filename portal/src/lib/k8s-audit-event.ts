// Typed parser for Kubernetes API server audit events (audit.k8s.io/v1).
//
// D-357-AUDIT-PARSER: this is the only Kubernetes *audit* evidence type in the
// portal; operational Events (governance-operational-events.ts) are a different
// kind and never carry an actor. Pure module: no route, no ingestion source, no
// RBAC. Cost: callers must handle `{ ok: false }`.
//
// Rules:
// - D-1150-CUT: an event is rejected only if it is not an audit event (not JSON,
//   not an object, wrong apiVersion/kind, a field of the wrong type, an
//   unreadable object) or cannot be placed (missing or unknown stage, malformed
//   timestamp), or if the input caps of `parseK8sAuditLog` are hit. Whatever a
//   caller can influence by a request (length, blank text, number of entries,
//   unusual method or status, failed authentication) never drops the event:
//   the value is cut and listed in `truncatedFields`, or left out ("" for
//   required strings) and listed in `omittedFields`. Rejecting let a caller hide
//   an event. An actor is never invented ("system"/"unknown"): no user gives "".
//   `auditID` is chosen by the client when it sends an `Audit-ID` header, so it
//   is not unique and must not be used as a key or to deduplicate.
//   Cost: a consumer must read both lists before comparing values. Escape hatch:
//   raise the caps below in one place.
// - D-1155-CUT: the cluster's log pipeline rebuilds a line that is too long for Loki
//   (gitops/.../k8s-monitoring.yaml) and marks it with a top-level `narwhalTruncated`.
//   It cuts in bytes, so a value it cut can be under the caps here: its `cutFields`
//   and `droppedFrom` are added to `truncatedFields`, and `groupCounts` gives
//   `groupCount`. Only the names below are taken. A caller cannot set the key: the
//   apiserver writes only the fields of its Event struct.
// - requestObject / responseObject are never read or kept: they can hold Secret
//   data. Only an explicit allowlist of fields is copied.
// - Only own properties are read (a prototype-polluted or inherited field is
//   not evidence), and a throwing getter becomes `{ ok: false, reason: "unreadable" }`.
// - For `stage`, `auditID`, `verb` and `username` (also the impersonated one) a
//   whitespace-only string is as missing as an empty one; other strings
//   (requestURI, userAgent, objectRef, groups) keep their whitespace.
// - Timestamps must be strict RFC3339 (a bare "2026" parses in Date.parse but is not one).
//
// Caller contract (the ingest slice, not this module, must enforce these):
// - `parseK8sAuditLog` past the line-count cap returns the first N records plus
//   ONE "too many lines" rejection; callers must check `rejected`, not just `records`.
// - There is no total byte cap here (only per-line); the ingest slice must cap
//   the whole input before calling.
// - The kube-apiserver webhook backend POSTs an `audit.k8s.io/v1` EventList
//   (kind "EventList", events in `items`); the ingest slice must unwrap `items`
//   and parse each Event, since `parseK8sAuditEvent` rejects the list itself.

import { maskRequestURI } from "./k8s-audit-mask"

export const AUDIT_API_VERSION = "audit.k8s.io/v1"
export const AUDIT_KIND = "Event"

/** Per-field caps (D-357-AUDIT-PARSER). Characters, not bytes. */
export const K8S_AUDIT_LIMITS = {
  maxShortString: 256, // ids, verbs, names, groups, resource fields
  maxUsername: 512, // a ServiceAccount username can reach 339 (22 + 63 + 1 + 253)
  maxUserAgent: 512,
  maxRequestUri: 2048,
  maxAnnotationValue: 1024,
  maxGroups: 64,
  maxSourceIps: 16,
  maxSourceIpLength: 64, // one sourceIPs entry (IPv6 with zone fits)
  maxTimestamp: 64, // RFC3339 with 9 fractional digits is 35 chars
  /** JSON-lines: longest accepted line (an event with bodies can be large; bodies are dropped after parse). */
  maxLineLength: 1024 * 1024,
  /** JSON-lines: most non-empty lines parsed from one input. */
  maxLines: 10_000,
} as const

/**
 * Privileged groups, kept first when a group list is over the cap: `system:masters` and
 * `kubeadm:cluster-admins` are cluster-admin, `oidc:cluster-admin` is bound to `platform-admin`
 * (gitops/resources/rbac-policies.yaml).
 */
const PRIVILEGED_GROUPS = ["system:masters", "kubeadm:cluster-admins", "oidc:cluster-admin"]
const groupRank = (g: string) => (PRIVILEGED_GROUPS.includes(g) ? 0 : g.startsWith("system:") ? 1 : 2)

const PIPELINE_FIELDS = new Set([
  "auditID", "verb", "requestURI", "userAgent", "sourceIPs", "event", "annotations", "authenticationMetadata",
  "annotations.authorization.k8s.io/decision", "annotations.authorization.k8s.io/reason",
  "responseStatus", "responseStatus.status", "responseStatus.reason", "responseStatus.message",
  ...["user", "impersonatedUser"].flatMap((u) => [`${u}.username`, `${u}.uid`, `${u}.groups`, `${u}.extra`]),
  ...["resource", "namespace", "name", "uid", "apiGroup", "apiVersion", "resourceVersion", "subresource"].map((k) => `objectRef.${k}`),
])
/** Bounds on what is read from the pipeline's mark. */
const MARK_MAX_ENTRIES = 64
const MARK_MAX_ENTRY_LENGTH = 64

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
  user: K8sAuditUser
  impersonatedUser?: K8sAuditUser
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
  /** Fields that were cut, here (D-1150-CUT) or by the log pipeline, which also lists objects it left entries out of (D-1155-CUT). */
  truncatedFields?: string[]
  /** Fields with no usable value: blank, absent or out of range (D-1150-CUT). Absent when none. */
  omittedFields?: string[]
  /** D-1156-MASK: fields in which secret-looking values were replaced, so they are not the original. Absent when none. */
  maskedFields?: string[]
}

export interface K8sAuditUser {
  username: string
  groups: string[]
  /** Number of groups in the original event; present only when `groups` was cut. */
  groupCount?: number
}

interface Marks {
  truncated: Set<string>
  omitted: Set<string>
}

export type K8sAuditParseResult = { ok: true; record: K8sAuditRecord } | { ok: false; reason: string }

export interface K8sAuditLogResult {
  records: K8sAuditRecord[]
  rejected: { line: number; reason: string }[]
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v)

/** Own-property read only: inherited fields are not evidence (D-357-AUDIT-PARSER). */
const get = (o: Obj, key: string): unknown => (Object.hasOwn(o, key) ? o[key] : undefined)

class Reject extends Error {}
const fail = (reason: string): never => {
  throw new Reject(reason)
}

function reqString(o: Obj, key: string, label: string): string {
  const v = get(o, key)
  if (typeof v !== "string" || v.trim() === "") return fail(`missing ${label}`)
  if (v.length > K8S_AUDIT_LIMITS.maxShortString) return fail(`${label} too long`)
  return v
}

function optString(o: Obj, key: string, label: string): string | undefined {
  const v = get(o, key)
  if (v === undefined || v === null || v === "") return undefined
  if (typeof v !== "string") return fail(`invalid ${label}`)
  return v
}

/** A string a caller can influence: blank gives "" and a mark, over-long is cut; only a wrong type rejects. */
function markedString(o: Obj, key: string, label: string, max: number, marks: Marks): string {
  const v = optString(o, key, label)
  if (v === undefined || v.trim() === "") {
    marks.omitted.add(label)
    return ""
  }
  return cut(v, label, max, marks.truncated)
}

/** Cut to `max` UTF-16 units (as `length` counts them) without splitting a surrogate pair, and record the field. */
function cut(v: string, label: string, max: number, truncated: Set<string>): string {
  if (v.length <= max) return v
  truncated.add(label)
  const code = v.charCodeAt(max - 1)
  return v.slice(0, code >= 0xd800 && code <= 0xdbff ? max - 1 : max)
}

/** A cut URI must still decode: drop a trailing partial `%XX` and a partial UTF-8 byte sequence. */
function trimPartialEscape(uri: string): string {
  const whole = uri.replace(/%[0-9a-f]?$/i, "")
  const tail = /%([c-f][0-9a-f])((?:%[89ab][0-9a-f])*)$/i.exec(whole)
  if (!tail) return whole
  const lead = parseInt(tail[1], 16)
  const continuation = lead >= 0xf0 ? 3 : lead >= 0xe0 ? 2 : 1
  return tail[2].length / 3 < continuation ? whole.slice(0, tail.index) : whole
}

/** Every entry is type-checked, then an over-cap list is reduced by `select` and long entries are cut. */
function stringArray(v: unknown, label: string, maxItems: number, maxLen: number, truncated: Set<string>, select: (all: string[]) => string[]): string[] {
  if (v === undefined || v === null) return []
  if (!Array.isArray(v)) return fail(`invalid ${label}`)
  const all = v.map((x) => (typeof x === "string" ? x : fail(`invalid ${label}`)))
  if (all.length > maxItems) truncated.add(label)
  return (all.length > maxItems ? select(all) : all).map((x) => cut(x, label, maxLen, truncated))
}

const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$/

function timestamp(o: Obj, key: string): string | undefined {
  const v = optString(o, key, key)
  if (v !== undefined && v.length > K8S_AUDIT_LIMITS.maxTimestamp) return fail(`${key} too long`)
  if (v !== undefined && (!RFC3339.test(v) || Number.isNaN(Date.parse(v)))) return fail(`invalid ${key}`)
  return v
}

function userInfo(v: unknown, label: string, marks: Marks): K8sAuditUser {
  if (!isObj(v)) return fail(`invalid ${label}`)
  const { maxGroups, maxShortString, maxUsername } = K8S_AUDIT_LIMITS
  const groups = get(v, "groups")
  const user: K8sAuditUser = {
    username: markedString(v, "username", `${label}.username`, maxUsername, marks),
    // Deduplicated and privileged-first, so padding cannot push system:masters out of the list.
    groups: stringArray(groups, `${label}.groups`, maxGroups, maxShortString, marks.truncated, (all) =>
      [...new Set(all)].sort((a, b) => groupRank(a) - groupRank(b)).slice(0, maxGroups),
    ),
  }
  if (Array.isArray(groups) && groups.length > maxGroups) user.groupCount = groups.length
  return user
}

/** D-1155-CUT: what the log pipeline cut before this parser saw the line. A malformed mark adds nothing and rejects nothing. */
function applyPipelineMark(input: Obj, record: K8sAuditRecord, truncated: Set<string>): void {
  const mark = get(input, "narwhalTruncated")
  if (!isObj(mark)) return
  for (const list of [get(mark, "cutFields"), get(mark, "droppedFrom")]) {
    if (!Array.isArray(list)) continue
    for (const name of list.slice(0, MARK_MAX_ENTRIES)) {
      if (typeof name === "string" && name.length <= MARK_MAX_ENTRY_LENGTH && PIPELINE_FIELDS.has(name)) truncated.add(name)
    }
  }
  const counts = get(mark, "groupCounts")
  if (!isObj(counts)) return
  for (const label of ["user", "impersonatedUser"] as const) {
    const user = record[label]
    const n = get(counts, label)
    if (user && typeof n === "number" && Number.isSafeInteger(n) && n > (user.groupCount ?? user.groups.length)) user.groupCount = n
  }
}

function build(input: unknown): K8sAuditRecord {
  if (!isObj(input)) return fail("not an object")
  if (get(input, "apiVersion") !== AUDIT_API_VERSION) return fail("wrong apiVersion")
  if (get(input, "kind") !== AUDIT_KIND) return fail("wrong kind")

  const marks: Marks = { truncated: new Set(), omitted: new Set() }
  const { truncated } = marks
  const auditID = markedString(input, "auditID", "auditID", K8S_AUDIT_LIMITS.maxShortString, marks)
  const stage = reqString(input, "stage", "stage")
  if (!(STAGES as readonly string[]).includes(stage)) return fail("invalid stage")
  // A custom HTTP method gives an empty verb (resource paths) or any lowercased token (other paths).
  const verb = markedString(input, "verb", "verb", K8S_AUDIT_LIMITS.maxShortString, marks)
  // A failed authentication has `"user": {}`: it is kept, with no actor.
  const user = userInfo(get(input, "user") ?? {}, "user", marks)

  let level = optString(input, "level", "level")
  if (level !== undefined && !(LEVELS as readonly string[]).includes(level)) {
    marks.omitted.add("level")
    level = undefined
  }

  const record: K8sAuditRecord = {
    evidenceKind: "k8s-audit",
    provenance: { source: "kube-apiserver-audit", schema: AUDIT_API_VERSION },
    auditID,
    stage: stage as K8sAuditStage,
    verb,
    user,
    // The apiserver lists forwarded (client-supplied) addresses first and the connecting peer last.
    sourceIPs: stringArray(get(input, "sourceIPs"), "sourceIPs", K8S_AUDIT_LIMITS.maxSourceIps, K8S_AUDIT_LIMITS.maxSourceIpLength, truncated, (all) => [
      ...all.slice(0, K8S_AUDIT_LIMITS.maxSourceIps - 1),
      all[all.length - 1],
    ]),
    annotations: {},
  }
  if (level !== undefined) record.level = level as K8sAuditLevel
  const requestURI = optString(input, "requestURI", "requestURI")
  if (requestURI !== undefined) {
    const kept = cut(requestURI, "requestURI", K8S_AUDIT_LIMITS.maxRequestUri, truncated)
    const masked = maskRequestURI(kept === requestURI ? kept : trimPartialEscape(kept))
    record.requestURI = masked.uri
    if (masked.masked) record.maskedFields = ["requestURI"]
  }
  const impersonated = get(input, "impersonatedUser")
  if (impersonated !== undefined && impersonated !== null) record.impersonatedUser = userInfo(impersonated, "impersonatedUser", marks)
  const userAgent = optString(input, "userAgent", "userAgent")
  if (userAgent !== undefined) record.userAgent = cut(userAgent, "userAgent", K8S_AUDIT_LIMITS.maxUserAgent, truncated)

  const objectRef = get(input, "objectRef")
  if (objectRef !== undefined && objectRef !== null) {
    if (!isObj(objectRef)) return fail("invalid objectRef")
    const ref: NonNullable<K8sAuditRecord["objectRef"]> = {}
    for (const k of ["resource", "namespace", "name", "apiGroup", "apiVersion", "subresource"] as const) {
      const v = optString(objectRef, k, `objectRef.${k}`)
      if (v !== undefined) ref[k] = cut(v, `objectRef.${k}`, K8S_AUDIT_LIMITS.maxShortString, truncated)
    }
    if (Object.keys(ref).length > 0) record.objectRef = ref
  }

  const status = get(input, "responseStatus")
  if (status !== undefined && status !== null) {
    if (!isObj(status)) return fail("invalid responseStatus")
    const code = get(status, "code")
    if (code !== undefined) {
      if (typeof code !== "number") return fail("invalid responseStatus.code")
      // A proxied backend can answer with any status; an odd one is left out, not a reason to drop.
      if (Number.isInteger(code) && code >= 100 && code <= 599) record.responseStatusCode = code
      else marks.omitted.add("responseStatus.code")
    }
  }

  const received = timestamp(input, "requestReceivedTimestamp")
  if (received !== undefined) record.requestReceivedTimestamp = received
  const staged = timestamp(input, "stageTimestamp")
  if (staged !== undefined) record.stageTimestamp = staged

  const ann = get(input, "annotations")
  if (ann !== undefined && ann !== null) {
    if (!isObj(ann)) return fail("invalid annotations")
    for (const k of ANNOTATION_ALLOWLIST) {
      const v = get(ann, k)
      if (v === undefined) continue
      if (typeof v !== "string") return fail("invalid annotations")
      record.annotations[k] = cut(v, `annotations.${k}`, K8S_AUDIT_LIMITS.maxAnnotationValue, truncated)
    }
  }
  applyPipelineMark(input, record, truncated)
  if (truncated.size > 0) record.truncatedFields = [...truncated]
  if (marks.omitted.size > 0) record.omittedFields = [...marks.omitted]
  return record
}

/** Parse one audit.k8s.io/v1 Event. Never throws; rejects instead. */
export function parseK8sAuditEvent(input: unknown): K8sAuditParseResult {
  try {
    return { ok: true, record: build(input) }
  } catch (err) {
    if (err instanceof Reject) return { ok: false, reason: err.message }
    return { ok: false, reason: "unreadable" } // throwing getter / Proxy trap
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
