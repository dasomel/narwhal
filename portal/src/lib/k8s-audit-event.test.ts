import { describe, expect, it } from "vitest"
import { K8S_AUDIT_LIMITS, parseK8sAuditEvent, parseK8sAuditLog } from "./k8s-audit-event"

const valid = () => ({
  apiVersion: "audit.k8s.io/v1",
  kind: "Event",
  auditID: "a1b2c3",
  stage: "ResponseComplete",
  level: "Metadata",
  verb: "delete",
  requestURI: "/api/v1/namespaces/dev/pods/web-0",
  user: { username: "alice@example.com", groups: ["devs", "system:authenticated"] },
  sourceIPs: ["10.0.0.5"],
  userAgent: "kubectl/v1.30",
  objectRef: { resource: "pods", namespace: "dev", name: "web-0", apiVersion: "v1" },
  responseStatus: { code: 200 },
  requestReceivedTimestamp: "2026-12-01T10:00:00.000000Z",
  stageTimestamp: "2026-12-01T10:00:00.050000Z",
  annotations: {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": 'RBAC: allowed by ClusterRoleBinding "x"',
    "other/annotation": "dropped",
  },
})

const reject = (mutate: (e: Record<string, unknown>) => void) => {
  const e = valid() as Record<string, unknown>
  mutate(e)
  const r = parseK8sAuditEvent(e)
  expect(r.ok).toBe(false)
  return r.ok ? "" : r.reason
}

describe("parseK8sAuditEvent", () => {
  it("parses a valid event into a typed record", () => {
    const r = parseK8sAuditEvent(valid())
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(r.record).toMatchObject({
      evidenceKind: "k8s-audit",
      provenance: { source: "kube-apiserver-audit", schema: "audit.k8s.io/v1" },
      auditID: "a1b2c3",
      stage: "ResponseComplete",
      level: "Metadata",
      verb: "delete",
      user: { username: "alice@example.com", groups: ["devs", "system:authenticated"] },
      sourceIPs: ["10.0.0.5"],
      userAgent: "kubectl/v1.30",
      objectRef: { resource: "pods", namespace: "dev", name: "web-0", apiVersion: "v1" },
      responseStatusCode: 200,
    })
    expect(r.record.impersonatedUser).toBeUndefined()
  })

  it("emits exactly the documented key set and never user.extra/uid", () => {
    const canary = "CANARY-credential-9f3a"
    const e = valid() as Record<string, unknown>
    e.user = { username: "alice", groups: ["g"], uid: canary, extra: { token: [canary] } }
    e.impersonatedUser = { username: "bob", extra: { token: [canary] } }
    const r = parseK8sAuditEvent(e)
    if (!r.ok) throw new Error("expected ok")
    expect(Object.keys(r.record).sort()).toEqual(
      [
        "annotations", "auditID", "evidenceKind", "impersonatedUser", "level", "objectRef", "provenance",
        "requestReceivedTimestamp", "requestURI", "responseStatusCode", "sourceIPs", "stage", "stageTimestamp",
        "user", "userAgent", "verb",
      ].sort(),
    )
    expect(Object.keys(r.record.user).sort()).toEqual(["groups", "username"])
    expect(Object.keys(r.record.impersonatedUser as object).sort()).toEqual(["groups", "username"])
    expect(JSON.stringify(r.record)).not.toContain(canary)
  })

  it("omits objectRef when it has no allowlisted fields", () => {
    const e = valid() as Record<string, unknown>
    e.objectRef = { uid: "x", resourceVersion: "1" }
    const r = parseK8sAuditEvent(e)
    if (!r.ok) throw new Error("expected ok")
    expect(r.record).not.toHaveProperty("objectRef")
  })

  it("requires strict RFC3339 timestamps", () => {
    expect(reject((e) => { e.requestReceivedTimestamp = "2026" })).toBe("invalid requestReceivedTimestamp")
    expect(reject((e) => { e.stageTimestamp = "2026-12-01" })).toBe("invalid stageTimestamp")
    expect(reject((e) => { e.stageTimestamp = "2026-13-45T10:00:00Z" })).toBe("invalid stageTimestamp")
    const e = valid() as Record<string, unknown>
    e.requestReceivedTimestamp = "2026-12-01T10:00:00.123456Z"
    e.stageTimestamp = "2026-12-01T19:00:00+09:00"
    expect(parseK8sAuditEvent(e).ok).toBe(true)
  })

  it("rejects a whitespace-only username, including the impersonated one", () => {
    expect(reject((e) => { e.user = { username: "   " } })).toBe("missing user.username")
    expect(reject((e) => { e.impersonatedUser = { username: "\t " } })).toBe("missing impersonatedUser.username")
  })

  it("reads own properties only", () => {
    const proto = { apiVersion: "audit.k8s.io/v1", kind: "Event", auditID: "a", stage: "ResponseComplete", verb: "get", user: { username: "u" } }
    const inherited = Object.create(proto) as Record<string, unknown>
    expect(parseK8sAuditEvent(inherited)).toEqual({ ok: false, reason: "wrong apiVersion" })
    const e = valid() as Record<string, unknown>
    e.user = Object.create({ username: "inherited" })
    expect(parseK8sAuditEvent(e)).toEqual({ ok: false, reason: "missing user.username" })
  })

  it("turns a throwing getter into unreadable instead of throwing", () => {
    const e = valid() as Record<string, unknown>
    Object.defineProperty(e, "verb", { enumerable: true, get() { throw new Error("boom") } })
    expect(parseK8sAuditEvent(e)).toEqual({ ok: false, reason: "unreadable" })
  })

  it("keeps only the two allowlisted annotations", () => {
    const r = parseK8sAuditEvent(valid())
    if (!r.ok) throw new Error("expected ok")
    expect(Object.keys(r.record.annotations).sort()).toEqual(["authorization.k8s.io/decision", "authorization.k8s.io/reason"])
  })

  it("rejects each missing or wrong required field with its own reason", () => {
    expect(reject((e) => { e.apiVersion = "audit.k8s.io/v1beta1" })).toBe("wrong apiVersion")
    expect(reject((e) => { e.kind = "EventList" })).toBe("wrong kind")
    expect(reject((e) => { delete e.auditID })).toBe("missing auditID")
    expect(reject((e) => { delete e.stage })).toBe("missing stage")
    expect(reject((e) => { e.stage = "Nope" })).toBe("invalid stage")
    expect(reject((e) => { delete e.verb })).toBe("missing verb")
    expect(reject((e) => { delete e.user })).toBe("missing user.username")
    expect(reject((e) => { e.user = { groups: ["g"] } })).toBe("missing user.username")
    expect(reject((e) => { e.user = { username: "" } })).toBe("missing user.username")
    expect(reject((e) => { e.level = "Everything" })).toBe("invalid level")
    expect(reject((e) => { e.responseStatus = { code: "200" } })).toBe("invalid responseStatus.code")
    expect(reject((e) => { e.requestReceivedTimestamp = "not-a-date" })).toBe("invalid requestReceivedTimestamp")
  })

  it("rejects non-object input", () => {
    for (const v of [null, undefined, "x", 3, [], true]) {
      expect(parseK8sAuditEvent(v)).toEqual({ ok: false, reason: "not an object" })
    }
  })

  it("never invents an actor", () => {
    const noUser = reject((e) => { delete e.user })
    expect(noUser).not.toMatch(/system|unknown/i)
    const r = parseK8sAuditEvent({ ...valid(), user: {} })
    expect(r.ok).toBe(false)
    // an impersonated user alone must not stand in for the caller
    const only = valid() as Record<string, unknown>
    delete only.user
    only.impersonatedUser = { username: "bob" }
    expect(parseK8sAuditEvent(only).ok).toBe(false)
  })

  it("keeps impersonation separate from the caller", () => {
    const e = valid() as Record<string, unknown>
    e.impersonatedUser = { username: "system:serviceaccount:dev:sa", groups: ["system:serviceaccounts"] }
    const r = parseK8sAuditEvent(e)
    if (!r.ok) throw new Error("expected ok")
    expect(r.record.user.username).toBe("alice@example.com")
    expect(r.record.impersonatedUser).toEqual({ username: "system:serviceaccount:dev:sa", groups: ["system:serviceaccounts"] })
  })

  it("rejects an impersonatedUser without a username", () => {
    expect(reject((e) => { e.impersonatedUser = { groups: ["g"] } })).toBe("missing impersonatedUser.username")
  })

  it("drops requestObject and responseObject bodies (Secret data does not survive)", () => {
    const e = valid() as Record<string, unknown>
    e.requestObject = { kind: "Secret", data: { password: "c3VwZXItc2VjcmV0" }, stringData: { token: "hunter2" } }
    e.responseObject = { kind: "Secret", data: { password: "c3VwZXItc2VjcmV0" } }
    const r = parseK8sAuditEvent(e)
    if (!r.ok) throw new Error("expected ok")
    const json = JSON.stringify(r.record)
    expect(json).not.toContain("c3VwZXItc2VjcmV0")
    expect(json).not.toContain("hunter2")
    expect(r.record).not.toHaveProperty("requestObject")
    expect(r.record).not.toHaveProperty("responseObject")
  })

  it("enforces caps by rejecting, not truncating", () => {
    const L = K8S_AUDIT_LIMITS
    expect(reject((e) => { e.auditID = "x".repeat(L.maxShortString + 1) })).toBe("auditID too long")
    expect(reject((e) => { e.user = { username: "u".repeat(L.maxShortString + 1) } })).toBe("user.username too long")
    expect(reject((e) => { e.requestURI = "/" + "a".repeat(L.maxRequestUri) })).toBe("requestURI too long")
    expect(reject((e) => { e.userAgent = "a".repeat(L.maxUserAgent + 1) })).toBe("userAgent too long")
    expect(reject((e) => { e.user = { username: "u", groups: Array(L.maxGroups + 1).fill("g") } })).toBe("user.groups too many entries")
    expect(reject((e) => { e.sourceIPs = Array(L.maxSourceIps + 1).fill("1.1.1.1") })).toBe("sourceIPs too many entries")
    expect(reject((e) => { e.annotations = { "authorization.k8s.io/reason": "r".repeat(L.maxAnnotationValue + 1) } })).toBe("annotation too long")
  })

  it("accepts values exactly at the caps", () => {
    const L = K8S_AUDIT_LIMITS
    const e = valid() as Record<string, unknown>
    e.auditID = "x".repeat(L.maxShortString)
    e.user = { username: "u", groups: Array(L.maxGroups).fill("g") }
    e.sourceIPs = Array(L.maxSourceIps).fill("1.1.1.1")
    expect(parseK8sAuditEvent(e).ok).toBe(true)
  })
})

describe("parseK8sAuditLog", () => {
  it("returns valid records and per-line rejections for mixed input", () => {
    const noUser = { ...valid() } as Record<string, unknown>
    delete noUser.user
    const text = [
      JSON.stringify(valid()),
      "",
      "{not json",
      JSON.stringify(noUser),
      JSON.stringify({ ...valid(), auditID: "second" }) + "\r",
    ].join("\n")
    const out = parseK8sAuditLog(text)
    expect(out.records.map((r) => r.auditID)).toEqual(["a1b2c3", "second"])
    expect(out.rejected).toEqual([
      { line: 3, reason: "invalid JSON" },
      { line: 4, reason: "missing user.username" },
    ])
  })

  it("caps line length", () => {
    const long = JSON.stringify({ ...valid(), pad: "x".repeat(K8S_AUDIT_LIMITS.maxLineLength) })
    const out = parseK8sAuditLog(long + "\n" + JSON.stringify(valid()))
    expect(out.records).toHaveLength(1)
    expect(out.rejected).toEqual([{ line: 1, reason: "line too long" }])
  })

  it("accepts a CRLF line of exactly maxLineLength chars and rejects one more", () => {
    const base = JSON.stringify({ ...valid(), pad: "" })
    const exact = JSON.stringify({ ...valid(), pad: "x".repeat(K8S_AUDIT_LIMITS.maxLineLength - base.length) })
    expect(exact).toHaveLength(K8S_AUDIT_LIMITS.maxLineLength)
    const ok = parseK8sAuditLog(exact + "\r\n")
    expect(ok.records).toHaveLength(1)
    expect(ok.rejected).toEqual([])
    const over = parseK8sAuditLog(exact.replace('"pad":"', '"pad":"x') + "\r\n")
    expect(over.rejected).toEqual([{ line: 1, reason: "line too long" }])
  })

  it("caps the number of lines and stops", () => {
    const line = JSON.stringify(valid())
    const out = parseK8sAuditLog(Array(K8S_AUDIT_LIMITS.maxLines + 5).fill(line).join("\n"))
    expect(out.records).toHaveLength(K8S_AUDIT_LIMITS.maxLines)
    expect(out.rejected).toEqual([{ line: K8S_AUDIT_LIMITS.maxLines + 1, reason: "too many lines" }])
  })

  it("never invents an actor across a log", () => {
    const e = valid() as Record<string, unknown>
    delete e.user
    const out = parseK8sAuditLog(JSON.stringify(e))
    expect(out.records).toEqual([])
    expect(out.rejected).toHaveLength(1)
  })
})
