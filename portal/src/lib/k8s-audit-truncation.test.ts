import { describe, expect, it } from "vitest"
import { parseK8sAuditEvent, parseK8sAuditLog } from "./k8s-audit-event"

// #1150: an over-long free-text field is cut and named in `truncatedFields`; it never drops the event.
const base = (extra: Record<string, unknown> = {}) => ({
  apiVersion: "audit.k8s.io/v1",
  kind: "Event",
  auditID: "a1",
  stage: "ResponseComplete",
  verb: "get",
  user: { username: "alice@example.com", groups: ["devs"] },
  sourceIPs: ["10.0.0.5"],
  objectRef: { resource: "pods", namespace: "dev", name: "web-0", subresource: "exec" },
  ...extra,
})

function parsed(extra: Record<string, unknown>) {
  const r = parseK8sAuditEvent(base(extra))
  if (!r.ok) throw new Error(`rejected: ${r.reason}`)
  return r.record
}

const uriOf = (length: number) => "/api/v1/namespaces/dev/pods/web-0/exec?command=".padEnd(length, "a")

describe("k8s audit truncation (#1150)", () => {
  it("keeps a requestURI exactly at the limit unmarked", () => {
    const r = parsed({ requestURI: uriOf(2048) })
    expect(r.requestURI).toBe(uriOf(2048))
    expect(r.truncatedFields).toBeUndefined()
  })

  it.each([2049, 200_000])("cuts a %d character requestURI to 2048 and marks it", (length) => {
    const r = parsed({ requestURI: uriOf(length) })
    expect(r.requestURI).toBe(uriOf(2048))
    expect(r.truncatedFields).toEqual(["requestURI"])
    expect(r).toMatchObject({ auditID: "a1", verb: "get", user: { username: "alice@example.com" } })
    expect(r.objectRef).toEqual({ resource: "pods", namespace: "dev", name: "web-0", subresource: "exec" })
  })

  it("never splits a surrogate pair", () => {
    const r = parsed({ requestURI: `${uriOf(2047)}😀tail` })
    expect(r.requestURI).toBe(uriOf(2047))
    expect(() => encodeURIComponent(r.requestURI as string)).not.toThrow()
  })

  it.each([
    ["inside a triplet, after %", "%20", 2047, 2047],
    ["inside a triplet, after one hex digit", "%20", 2046, 2046],
    ["between the bytes of one character", "%ED%95%9C", 2045, 2045],
    ["inside the last byte of one character", "%ED%95%9C", 2041, 2041],
    ["after a complete character", "%ED%95%9C", 2039, 2048],
    ["inside a four-byte character", "%F0%9F%98%80", 2039, 2039],
  ])("leaves no broken percent sequence: %s", (_n, encoded, prefix, expected) => {
    const r = parsed({ requestURI: `${uriOf(prefix)}${encoded}zzzz` })
    expect(r.requestURI).toHaveLength(expected)
    expect(() => decodeURIComponent(r.requestURI as string)).not.toThrow()
    expect(r.truncatedFields).toEqual(["requestURI"])
  })

  it("cuts several long fields at once and names each", () => {
    const long = "x".repeat(2000)
    const r = parsed({
      requestURI: uriOf(3000),
      userAgent: long,
      user: { username: long, groups: [long] },
      impersonatedUser: { username: long, groups: Array.from({ length: 65 }, (_, i) => `g${i}`) },
      objectRef: { resource: long, namespace: long, name: long, apiGroup: long, apiVersion: long, subresource: long },
      annotations: { "authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": long },
    })
    expect(r.userAgent).toHaveLength(512)
    expect(r.user.username).toHaveLength(512)
    expect(r.user.groups[0]).toHaveLength(256)
    expect(r.impersonatedUser?.username).toHaveLength(512)
    expect(r.impersonatedUser?.groups).toHaveLength(64)
    for (const v of Object.values(r.objectRef ?? {})) expect(v).toHaveLength(256)
    expect(r.annotations["authorization.k8s.io/reason"]).toHaveLength(1024)
    expect([...(r.truncatedFields ?? [])].sort()).toEqual([
      "annotations.authorization.k8s.io/reason",
      "impersonatedUser.groups",
      "impersonatedUser.username",
      "objectRef.apiGroup",
      "objectRef.apiVersion",
      "objectRef.name",
      "objectRef.namespace",
      "objectRef.resource",
      "objectRef.subresource",
      "requestURI",
      "user.groups",
      "user.username",
      "userAgent",
    ])
  })

  it("keeps the longest legitimate ServiceAccount username exact", () => {
    const username = `system:serviceaccount:${"n".repeat(63)}:${"s".repeat(253)}`
    const r = parsed({ user: { username, groups: [] } })
    expect(r.user.username).toBe(username)
    expect(r.truncatedFields).toBeUndefined()
  })

  it("keeps the last sourceIPs entry (the connecting peer) when forwarded entries overflow", () => {
    const spoofed = Array.from({ length: 40 }, (_, i) => `198.51.100.${i}`)
    const r = parsed({ sourceIPs: [...spoofed, "10.0.0.5"] })
    expect(r.sourceIPs).toEqual([...spoofed.slice(0, 15), "10.0.0.5"])
    expect(r.truncatedFields).toEqual(["sourceIPs"])
  })

  it.each([
    ["auditID", { auditID: "a".repeat(257) }, "auditID too long"],
    ["verb", { verb: "v".repeat(257) }, "verb too long"],
    ["timestamp", { stageTimestamp: "2".repeat(65) }, "stageTimestamp too long"],
    ["non-string requestURI", { requestURI: ["x"] }, "invalid requestURI"],
    ["non-string group past the cap", { user: { username: "a", groups: [...Array(70).fill("g"), 1] } }, "invalid user.groups"],
    ["another field while requestURI is long", { requestURI: uriOf(5000), verb: undefined }, "missing verb"],
  ])("still rejects a bad %s", (_n, extra, reason) => {
    expect(parseK8sAuditEvent(base(extra))).toEqual({ ok: false, reason })
  })

  it("keeps the line cap", () => {
    const r = parseK8sAuditLog(JSON.stringify(base({ requestURI: uriOf(1024 * 1024) })))
    expect(r).toEqual({ records: [], rejected: [{ line: 1, reason: "line too long" }] })
  })
})
