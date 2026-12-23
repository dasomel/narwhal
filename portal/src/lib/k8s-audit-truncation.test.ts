import { describe, expect, it } from "vitest"
import { K8S_AUDIT_LIMITS, parseK8sAuditEvent, parseK8sAuditLog } from "./k8s-audit-event"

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

  const L = K8S_AUDIT_LIMITS
  const x = (n: number) => "x".repeat(n)
  it.each([
    ["auditID", L.maxShortString, (n: number) => ({ auditID: x(n) })],
    ["verb", L.maxShortString, (n: number) => ({ verb: x(n) })],
    ["user.username", L.maxUsername, (n: number) => ({ user: { username: x(n) } })],
    ["user.groups", L.maxShortString, (n: number) => ({ user: { username: "u", groups: [x(n)] } })],
    ["impersonatedUser.username", L.maxUsername, (n: number) => ({ impersonatedUser: { username: x(n) } })],
    ["userAgent", L.maxUserAgent, (n: number) => ({ userAgent: x(n) })],
    ["objectRef.name", L.maxShortString, (n: number) => ({ objectRef: { name: x(n) } })],
    ["sourceIPs", L.maxSourceIpLength, (n: number) => ({ sourceIPs: [x(n)] })],
    ["annotations.authorization.k8s.io/reason", L.maxAnnotationValue, (n: number) => ({ annotations: { "authorization.k8s.io/reason": x(n) } })],
  ] as const)("cuts %s only above %d characters", (field, max, make) => {
    expect(parsed(make(max)).truncatedFields).toBeUndefined()
    expect(parsed(make(max + 1)).truncatedFields).toEqual([field])
  })

  it.each([
    ["user.groups", L.maxGroups, (list: string[]) => ({ user: { username: "u", groups: list } })],
    ["sourceIPs", L.maxSourceIps, (list: string[]) => ({ sourceIPs: list })],
  ] as const)("cuts the %s list only above %d entries", (field, max, make) => {
    const list = (n: number) => Array.from({ length: n }, (_, i) => `e${i}`)
    expect(parsed(make(list(max))).truncatedFields).toBeUndefined()
    expect(parsed(make(list(max + 1))).truncatedFields).toEqual([field])
  })

  it.each([
    ["plain names", (i: number) => `pad-${i}`],
    ["system: names", (i: number) => `system:pad-${i}`],
    ["one repeated privileged name", () => "kubeadm:cluster-admins"],
  ])("keeps privileged groups behind padding of %s, and gives the original count", (_n, pad) => {
    const groups = [...Array.from({ length: 500 }, (_, i) => pad(i)), "system:authenticated", "oidc:cluster-admin", "system:masters"]
    for (const key of ["user", "impersonatedUser"] as const) {
      const u = parsed({ [key]: { username: "u", groups } })[key]
      expect(u?.groups).toEqual(expect.arrayContaining(["system:masters", "oidc:cluster-admin"]))
      expect(u?.groups.length).toBeLessThanOrEqual(64)
      expect(u?.groupCount).toBe(503)
    }
  })

  it("keeps system: groups ahead of other names", () => {
    const groups = [...Array.from({ length: 70 }, (_, i) => `pad-${i}`), "system:nodes"]
    expect(parsed({ user: { username: "u", groups } }).user.groups[0]).toBe("system:nodes")
  })

  it.each([
    ["missing", undefined],
    ["empty", ""],
    ["whitespace-only", "\u00a0 "],
  ])("keeps an event with a %s client-chosen auditID, marked", (_n, auditID) => {
    expect(parsed({ auditID })).toMatchObject({ auditID: "", omittedFields: ["auditID"] })
  })

  it.each(["", " "])("keeps an unusual method with verb %j, marked", (verb) => {
    expect(parsed({ verb })).toMatchObject({ verb: "", omittedFields: ["verb"] })
  })

  it.each([0, 99, 600, 999, 200.5])("keeps an event with status code %d, leaving the code out", (code) => {
    const r = parsed({ responseStatus: { code } })
    expect(r.responseStatusCode).toBeUndefined()
    expect(r.omittedFields).toEqual(["responseStatus.code"])
  })

  it.each([100, 599])("keeps status code %d", (code) => {
    expect(parsed({ responseStatus: { code } })).toMatchObject({ responseStatusCode: code })
  })

  it("leaves out an unknown level, marked", () => {
    const r = parsed({ level: "x".repeat(300) })
    expect(r.level).toBeUndefined()
    expect(r.omittedFields).toEqual(["level"])
  })

  it.each([
    ["auditID type", { auditID: 1 }, "invalid auditID"],
    ["verb type", { verb: ["get"] }, "invalid verb"],
    ["username type", { user: { username: 1 } }, "invalid user.username"],
    ["user type", { user: "alice" }, "invalid user"],
    ["requestURI type", { requestURI: ["x"] }, "invalid requestURI"],
    ["group type past the cap", { user: { username: "a", groups: [...Array(70).fill("g"), 1] } }, "invalid user.groups"],
    ["status code type", { responseStatus: { code: "200" } }, "invalid responseStatus.code"],
    ["missing stage", { stage: undefined }, "missing stage"],
    ["timestamp", { stageTimestamp: "2".repeat(65) }, "stageTimestamp too long"],
    ["stage, with a long requestURI", { requestURI: uriOf(5000), stage: "Nope" }, "invalid stage"],
  ])("still rejects a bad %s", (_n, extra, reason) => {
    expect(parseK8sAuditEvent(base(extra))).toEqual({ ok: false, reason })
  })

  it("accepts a line of exactly the line cap and rejects one character more", () => {
    const empty = JSON.stringify(base({ pad: "" }))
    const line = (length: number) => JSON.stringify(base({ pad: "x".repeat(length - empty.length) }))
    expect(line(L.maxLineLength)).toHaveLength(L.maxLineLength)
    expect(parseK8sAuditLog(line(L.maxLineLength))).toMatchObject({ records: [{ auditID: "a1" }], rejected: [] })
    expect(parseK8sAuditLog(line(L.maxLineLength + 1)).rejected).toEqual([{ line: 1, reason: "line too long" }])
  })

  it.each([1, L.maxGroups])("gives no groupCount for %d groups", (n) => {
    expect(parsed({ user: { username: "u", groups: Array(n).fill("g") } }).user).not.toHaveProperty("groupCount")
  })

  it("keeps an event without a verb key, marked", () => {
    const event: Record<string, unknown> = base()
    delete event.verb
    expect(parseK8sAuditEvent(event)).toMatchObject({ ok: true, record: { verb: "", omittedFields: ["verb"] } })
  })

  it("keeps the line cap", () => {
    const r = parseK8sAuditLog(JSON.stringify(base({ requestURI: uriOf(1024 * 1024) })))
    expect(r).toEqual({ records: [], rejected: [{ line: 1, reason: "line too long" }] })
  })
})

// #1155: the log pipeline cuts an over-long line in bytes and says so in `narwhalTruncated`.
describe("k8s audit pipeline mark (#1155)", () => {
  const korean = (n: number) => "한".repeat(n)

  it("marks values the pipeline cut although they are under the caps here", () => {
    const r = parsed({
      user: { username: korean(200), groups: [korean(100)] },
      impersonatedUser: { username: korean(200), groups: [] },
      objectRef: { resource: "pods", namespace: "dev", name: korean(100) },
      annotations: { "authorization.k8s.io/reason": korean(366) },
      narwhalTruncated: {
        originalBytes: 200_000,
        cutFields: ["annotations.authorization.k8s.io/reason", "impersonatedUser.username", "objectRef.name", "user.groups", "user.username"],
        droppedFrom: ["user.extra"],
      },
    })
    expect(r.truncatedFields).toEqual([
      "annotations.authorization.k8s.io/reason",
      "impersonatedUser.username",
      "objectRef.name",
      "user.groups",
      "user.username",
      "user.extra",
    ])
    expect(r.user.username).toBe(korean(200))
    expect(r.user).not.toHaveProperty("groupCount")
  })

  it("lists a field once when both the pipeline and the parser cut it", () => {
    const r = parsed({ requestURI: uriOf(8192), narwhalTruncated: { cutFields: ["requestURI"] } })
    expect(r.truncatedFields).toEqual(["requestURI"])
  })

  it("gives the original group number from the mark", () => {
    const groups = Array.from({ length: 65 }, (_, i) => `g${i}`)
    const r = parsed({
      user: { username: "u", groups },
      impersonatedUser: { username: "v", groups: ["a"] },
      narwhalTruncated: { cutFields: ["user.groups"], groupCounts: { user: 20_001, impersonatedUser: 90 } },
    })
    expect(r.user.groupCount).toBe(20_001)
    expect(r.impersonatedUser?.groupCount).toBe(90)
  })

  it.each([
    ["a string", "requestURI"],
    ["an array", ["requestURI"]],
    ["null", null],
    ["lists that are not arrays", { cutFields: "requestURI", droppedFrom: { 0: "user.extra" }, groupCounts: [9] }],
    ["entries that are not strings", { cutFields: [1, null, {}, ["requestURI"]] }],
    ["unknown names", { cutFields: ["password", "__proto__", "user", "x".repeat(65)] }],
    ["counts that are not usable", { groupCounts: { user: "9", impersonatedUser: 9 } }],
    ["a count below the list", { groupCounts: { user: 0 } }],
    ["a fractional count", { groupCounts: { user: 1.5 } }],
    ["inherited lists", Object.create({ cutFields: ["requestURI"], groupCounts: { user: 9 } })],
  ])("takes nothing from a malformed mark (%s) and keeps the event", (_n, narwhalTruncated) => {
    const r = parsed({ narwhalTruncated })
    expect(r).not.toHaveProperty("truncatedFields")
    expect(r.user).not.toHaveProperty("groupCount")
  })

  it("reads at most 64 entries of a huge mark", () => {
    const filler = Array<string>(100_000).fill("nothing")
    const r = parsed({ narwhalTruncated: { cutFields: [...filler.slice(0, 63), "verb", "auditID", ...filler], droppedFrom: filler } })
    expect(r.truncatedFields).toEqual(["verb"])
  })
})
