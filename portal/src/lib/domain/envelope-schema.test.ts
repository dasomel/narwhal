import { describe, expect, it } from "vitest"
import { buildDomainEnvelope, deriveDomainCapability, DOMAIN_ENVELOPE_SCHEMA_VERSION, type DomainEnvelopeCapability } from "./envelope"
import { FIXTURE_POLICIES, projectPoliciesForScope } from "./policy-read"
import { FIXTURE_PERMISSIONS, projectPermissionDomain } from "./permissions-read"
import { loadExample, loadSchema, validateAgainst } from "./contract-schema.testutil"

// #376 follow-up (R454): root JSON Schemas for GET /api/domain/policies and
// GET /api/domain/permissions (schemas/domain-{policies,permissions}-1.0.schema.json).
// The golden examples are hand-written from the contract; the projections must equal
// them. The same schemas and examples are checked statically by R454
// (scripts/test/lib/check-domain-policy-permissions-contract.py).

const NOW = new Date("2026-12-04T00:00:00.000Z")
const CORRELATION = "fixture-correlation"
const JSON_ROUNDTRIP = <T,>(v: T): T => JSON.parse(JSON.stringify(v))

const cap = (over: { complete: boolean; reachable: boolean; detail?: string; source: "fixture" | "live-probe" }): DomainEnvelopeCapability =>
  deriveDomainCapability({ applicable: true, ...over })

const policyItems = JSON_ROUNDTRIP(projectPoliciesForScope(FIXTURE_POLICIES, { all: true, namespaces: new Set() }, NOW))
const permissionItems = JSON_ROUNDTRIP([projectPermissionDomain(FIXTURE_PERMISSIONS)])
const guestItem = {
  id: "self",
  identity: { name: "Fixture Guest", email: null, role: "guest" },
  claimStatus: "no_groups",
  fellBackToGuest: true,
  mappedTeams: [],
  namespaces: [],
  allNamespaces: false,
  argocdProjects: [],
}

const DOMAINS = [
  {
    name: "domain-policies",
    id: "https://dasomel.github.io/narwhal/schemas/domain-policies-1.0.schema.json",
    supportedItems: policyItems,
    partialItems: policyItems.slice(0, 1),
    unavailableDetail: "policy data could not be read",
    partialDetail: "illustrative example, the policies route does not emit partial today: policy inventory is incomplete",
  },
  {
    name: "domain-permissions",
    id: "https://dasomel.github.io/narwhal/schemas/domain-permissions-1.0.schema.json",
    supportedItems: permissionItems,
    partialItems: [guestItem],
    unavailableDetail: "effective permissions could not be read",
    partialDetail: "caller has no effective scope",
  },
] as const

describe.each(DOMAINS)("$name-1.0 schema — projection and golden examples conform", (d) => {
  const schema = loadSchema(d.name)
  const supported = loadExample(d.name, "supported")
  const partial = loadExample(d.name, "partial")
  const unavailable = loadExample(d.name, "unavailable")
  const envelope = (items: unknown[], capability: DomainEnvelopeCapability, extra: object = {}) =>
    JSON_ROUNDTRIP(buildDomainEnvelope({ items, capability, correlationId: CORRELATION, now: NOW, ...extra }))

  it("pins $id and schemaVersion to the TS constant", () => {
    expect(schema.$id).toBe(d.id)
    const props = schema.properties as Record<string, { const?: string }>
    expect(props.schemaVersion.const).toBe(DOMAIN_ENVELOPE_SCHEMA_VERSION)
  })

  it("accepts the supported, partial and unavailable golden examples", () => {
    for (const example of [supported, partial, unavailable]) expect(validateAgainst(schema, example)).toEqual([])
  })

  it("the golden examples carry the capability states the contract names", () => {
    expect(supported.capability.status).toBe("supported")
    expect(supported.degraded).toBe(false)
    expect(partial.capability.status).toBe("partial")
    expect(partial.degraded).toBe(true)
    expect(unavailable.capability.status).toBe("unavailable")
    expect(unavailable.degraded).toBe(true)
    expect(unavailable.items).toEqual([])
  })

  it("the fixture projection equals the supported golden example", () => {
    const body = envelope(d.supportedItems, cap({ complete: true, reachable: true, source: "fixture" }), { freshnessSource: "fixture" })
    expect(body).toEqual(supported)
    expect(validateAgainst(schema, body)).toEqual([])
  })

  it("the partial and unavailable envelopes equal their golden examples", () => {
    const live = { freshnessSource: "live-probe" as const }
    const partialBody = envelope([...d.partialItems], cap({ complete: false, reachable: true, source: "live-probe", detail: d.partialDetail }), live)
    expect(partialBody).toEqual(partial)
    const unavailableBody = envelope([], cap({ complete: false, reachable: false, source: "live-probe", detail: d.unavailableDetail }), live)
    expect(unavailableBody).toEqual(unavailable)
    expect(validateAgainst(schema, unavailableBody)).toEqual([])
  })

  it("accepts a cache-hit envelope", () => {
    const body = envelope(d.supportedItems, cap({ complete: true, reachable: true, source: "live-probe" }), {
      freshnessSource: "cache",
      cacheAgeSeconds: 12,
      asOf: new Date("2026-12-03T23:59:48.000Z"),
    })
    expect(validateAgainst(schema, body)).toEqual([])
  })
})

describe.each(DOMAINS)("$name-1.0 schema — rejects contract violations", (d) => {
  const schema = loadSchema(d.name)
  const mutate = (fn: (r: Record<string, any>) => void) => { // eslint-disable-line @typescript-eslint/no-explicit-any
    const copy = loadExample(d.name, "supported")
    fn(copy)
    return validateAgainst(schema, copy)
  }

  it("rejects a mutated schemaVersion", () => {
    expect(mutate((r) => { r.schemaVersion = "2.0" })).toContain("$.schemaVersion: expected const \"1.0\"")
  })

  it("rejects a missing required field (envelope and item)", () => {
    expect(mutate((r) => { delete r.freshness })).toContain("$: required property 'freshness' missing")
    expect(mutate((r) => { delete r.degraded })).toContain("$: required property 'degraded' missing")
    expect(mutate((r) => { delete r.items[0].id })).toContain("$.items[0]: required property 'id' missing")
  })

  it("rejects an unknown field (envelope, capability and item)", () => {
    expect(mutate((r) => { r.clusters = [] })).toContain("$: additional property 'clusters' not allowed")
    expect(mutate((r) => { r.capability.reason = "x" })).toContain("$.capability: additional property 'reason' not allowed")
    expect(mutate((r) => { r.items[0].raw = {} })).toContain("$.items[0]: additional property 'raw' not allowed")
  })

  it("rejects a wrong enum value (capability status, freshness source)", () => {
    expect(mutate((r) => { r.capability.status = "enabled" })).toContain("$.capability.status: value \"enabled\" not in enum")
    expect(mutate((r) => { r.freshness.source = "disk" })).toContain("$.freshness.source: value \"disk\" not in enum")
  })

  it("rejects a wrong JSON type (degraded, items, cacheAgeSeconds)", () => {
    expect(mutate((r) => { r.degraded = "false" })).toContain("$.degraded: wrong type, expected boolean")
    expect(mutate((r) => { r.items = {} })).toContain("$.items: wrong type, expected array")
    expect(mutate((r) => { r.freshness.cacheAgeSeconds = "1" })).toContain("$.freshness.cacheAgeSeconds: wrong type, expected integer|null")
  })
})

describe("domain-policies-1.0 schema — item rules", () => {
  const schema = loadSchema("domain-policies")
  const mutate = (fn: (item: Record<string, any>) => void) => { // eslint-disable-line @typescript-eslint/no-explicit-any
    const copy = loadExample("domain-policies", "supported")
    fn(copy.items[0])
    return validateAgainst(schema, copy)
  }

  it("rejects a wrong enum (enforcement, state, scope)", () => {
    expect(mutate((i) => { i.enforcement = "Block" })).toContain("$.items[0].enforcement: value \"Block\" not in enum")
    expect(mutate((i) => { i.state = "healthy" })).toContain("$.items[0].state: value \"healthy\" not in enum")
    expect(mutate((i) => { i.scope = "global" })).toContain("$.items[0].scope: value \"global\" not in enum")
  })

  it("rejects a wrong type or nullability (ready, ruleCount, namespace)", () => {
    expect(mutate((i) => { i.ready = "yes" })).toContain("$.items[0].ready: wrong type, expected boolean")
    expect(mutate((i) => { i.ruleCount = -1 })).toContain("$.items[0].ruleCount: below minimum")
    expect(mutate((i) => { i.ruleCount = 1.5 })).toContain("$.items[0].ruleCount: wrong type, expected integer")
    expect(mutate((i) => { i.namespace = 7 })).toContain("$.items[0].namespace: wrong type, expected string|null")
  })

  it("rejects a resource without cluster and a leaked Kyverno field", () => {
    expect(mutate((i) => { i.resource = {} })).toContain("$.items[0].resource: required property 'cluster' missing")
    expect(mutate((i) => { i.rules = [] })).toContain("$.items[0]: additional property 'rules' not allowed")
  })
})

describe("domain-permissions-1.0 schema — item rules", () => {
  const schema = loadSchema("domain-permissions")
  const mutate = (fn: (item: Record<string, any>) => void) => { // eslint-disable-line @typescript-eslint/no-explicit-any
    const copy = loadExample("domain-permissions", "supported")
    fn(copy.items[0])
    return validateAgainst(schema, copy)
  }

  it("rejects a wrong enum (claimStatus, namespace via) and a non-self id", () => {
    expect(mutate((i) => { i.claimStatus = "bad" })).toContain("$.items[0].claimStatus: value \"bad\" not in enum")
    expect(mutate((i) => { i.namespaces[0].via = "regex" })).toContain("$.items[0].namespaces[0].via: value \"regex\" not in enum")
    expect(mutate((i) => { i.id = "other" })).toContain("$.items[0].id: expected const \"self\"")
  })

  it("rejects a wrong type (fellBackToGuest, mappedTeams, identity.email)", () => {
    expect(mutate((i) => { i.fellBackToGuest = 0 })).toContain("$.items[0].fellBackToGuest: wrong type, expected boolean")
    expect(mutate((i) => { i.mappedTeams = "team-a" })).toContain("$.items[0].mappedTeams: wrong type, expected array")
    expect(mutate((i) => { i.identity.email = 1 })).toContain("$.items[0].identity.email: wrong type, expected string|null")
  })

  it("rejects the legacy configured/claims blocks leaking into the item", () => {
    expect(mutate((i) => { i.configured = {} })).toContain("$.items[0]: additional property 'configured' not allowed")
    expect(mutate((i) => { i.claims = {} })).toContain("$.items[0]: additional property 'claims' not allowed")
    expect(mutate((i) => { i.identity.groups = [] })).toContain("$.items[0].identity: additional property 'groups' not allowed")
  })
})
