import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"
import type { ArgoApp } from "@/lib/argocd"
import { buildDomainEnvelope, deriveDomainCapability, DOMAIN_ENVELOPE_SCHEMA_VERSION, type DomainEnvelopeCapability } from "./envelope"
import { projectServiceDomain, projectServicesForScope } from "./service"
import { FIXTURE_SERVICE_APPS, FIXTURE_SERVICE_TEAMS, FIXTURE_SERVICE_TOOLS } from "./service.fixtures"
import { validateSchema, type SchemaNode } from "./contract-schema.testutil"

// #376 follow-up (R455): root JSON Schema for GET /api/domain/services
// (schemas/domain-services-1.0.schema.json). The golden examples are hand-checked against the
// contract; the projection must equal them. The same schema and examples are checked statically
// by R455 (scripts/test/lib/check-domain-services-contract.py). Loaders live here, not in
// contract-schema.testutil.ts, so this change does not touch a file the policies/permissions
// schema change also edits (D-SERVICES-LOCAL-LOADERS).

const SCHEMAS_DIR = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../../../schemas")
const load = (rel: string) => JSON.parse(readFileSync(resolve(SCHEMAS_DIR, rel), "utf8"))
const schema = load("domain-services-1.0.schema.json") as SchemaNode
const example = (kind: "supported" | "partial" | "unavailable") => load(`examples/domain-services-1.0.${kind}.response.json`) as Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const validate = (value: unknown) => validateSchema(schema, schema, value)

const NOW = new Date("2026-12-04T00:00:00.000Z")
const roundtrip = <T,>(v: T): T => JSON.parse(JSON.stringify(v))
const envelope = (items: unknown[], capability: DomainEnvelopeCapability, extra: object = {}) =>
  roundtrip(buildDomainEnvelope({ items, capability, correlationId: "fixture-correlation", now: NOW, ...extra }))
const cap = (over: { complete: boolean; reachable: boolean; detail?: string; source: "fixture" | "live-probe" }) =>
  deriveDomainCapability({ applicable: true, ...over })

const supportedItems = roundtrip(projectServicesForScope(FIXTURE_SERVICE_APPS, { all: true, namespaces: new Set() }, FIXTURE_SERVICE_TEAMS, FIXTURE_SERVICE_TOOLS))
const clusterApp = { metadata: { name: "cluster-addon", namespace: "argocd" }, spec: { project: "default", destination: { server: "https://kubernetes.default.svc" } } } as ArgoApp
const partialItems = roundtrip([
  projectServiceDomain(FIXTURE_SERVICE_APPS[0], FIXTURE_SERVICE_TEAMS, FIXTURE_SERVICE_TOOLS),
  projectServiceDomain(clusterApp, FIXTURE_SERVICE_TEAMS, FIXTURE_SERVICE_TOOLS),
])

describe("domain-services-1.0 schema — projection and golden examples conform", () => {
  it("pins $id and schemaVersion to the TS constant", () => {
    expect(schema.$id).toBe("https://dasomel.github.io/narwhal/schemas/domain-services-1.0.schema.json")
    expect((schema.properties as Record<string, { const?: string }>).schemaVersion.const).toBe(DOMAIN_ENVELOPE_SCHEMA_VERSION)
  })

  it("accepts the supported, partial and unavailable golden examples", () => {
    for (const kind of ["supported", "partial", "unavailable"] as const) expect(validate(example(kind))).toEqual([])
  })

  it("the golden examples carry the capability states the contract names", () => {
    expect(example("supported").capability.status).toBe("supported")
    expect(example("supported").degraded).toBe(false)
    expect(example("partial").capability.status).toBe("partial")
    expect(example("partial").degraded).toBe(true)
    expect(example("unavailable").capability.status).toBe("unavailable")
    expect(example("unavailable").degraded).toBe(true)
    expect(example("unavailable").items).toEqual([])
  })

  it("the golden examples cover a namespaced and a cluster-scoped (namespace null) service", () => {
    expect(example("supported").items.every((i: { namespace: unknown }) => typeof i.namespace === "string")).toBe(true)
    expect(example("partial").items.some((i: { namespace: unknown }) => i.namespace === null)).toBe(true)
  })

  it("the fixture projection equals the supported golden example", () => {
    const body = envelope(supportedItems, cap({ complete: true, reachable: true, source: "fixture" }))
    expect(body).toEqual(example("supported"))
    expect(validate(body)).toEqual([])
  })

  it("the partial and unavailable envelopes equal their golden examples", () => {
    const partial = envelope(partialItems, cap({ complete: false, reachable: true, source: "live-probe", detail: "some Applications reported no known sync or health status" }))
    expect(partial).toEqual(example("partial"))
    const unavailable = envelope([], cap({ complete: false, reachable: false, source: "live-probe", detail: "ArgoCD could not be read" }))
    expect(unavailable).toEqual(example("unavailable"))
    expect(validate(unavailable)).toEqual([])
  })

  it("accepts a cache-hit envelope", () => {
    const body = envelope(supportedItems, cap({ complete: true, reachable: true, source: "live-probe" }), {
      freshnessSource: "cache",
      cacheAgeSeconds: 12,
      asOf: new Date("2026-12-03T23:59:48.000Z"),
    })
    expect(validate(body)).toEqual([])
  })
})

describe("domain-services-1.0 schema — rejects contract violations", () => {
  const mutate = (fn: (r: Record<string, any>) => void) => { // eslint-disable-line @typescript-eslint/no-explicit-any
    const copy = example("partial")
    fn(copy)
    return validate(copy)
  }

  it("rejects a mutated schemaVersion", () => {
    expect(mutate((r) => { r.schemaVersion = "2.0" })).toContain("$.schemaVersion: expected const \"1.0\"")
  })

  it("rejects a missing required field (envelope and item)", () => {
    expect(mutate((r) => { delete r.freshness })).toContain("$: required property 'freshness' missing")
    expect(mutate((r) => { delete r.degraded })).toContain("$: required property 'degraded' missing")
    expect(mutate((r) => { delete r.items[0].id })).toContain("$.items[0]: required property 'id' missing")
    expect(mutate((r) => { delete r.items[0].lastDeploy.revision })).toContain("$.items[0].lastDeploy: required property 'revision' missing")
    expect(mutate((r) => { delete r.items[0].links[0].url })).toContain("$.items[0].links[0]: required property 'url' missing")
  })

  it("rejects an unknown field (envelope, capability, item, lastDeploy, link, resource)", () => {
    expect(mutate((r) => { r.clusters = [] })).toContain("$: additional property 'clusters' not allowed")
    expect(mutate((r) => { r.capability.reason = "x" })).toContain("$.capability: additional property 'reason' not allowed")
    expect(mutate((r) => { r.items[0].repoURL = "https://x.invalid" })).toContain("$.items[0]: additional property 'repoURL' not allowed")
    expect(mutate((r) => { r.items[0].lastDeploy.message = "x" })).toContain("$.items[0].lastDeploy: additional property 'message' not allowed")
    expect(mutate((r) => { r.items[0].links[0].icon = "x" })).toContain("$.items[0].links[0]: additional property 'icon' not allowed")
    expect(mutate((r) => { r.items[0].resource.uid = "x" })).toContain("$.items[0].resource: additional property 'uid' not allowed")
  })

  it("rejects a wrong enum value (sync, health, capability status, freshness source)", () => {
    expect(mutate((r) => { r.items[0].sync = "Syncing" })).toContain("$.items[0].sync: value \"Syncing\" not in enum")
    expect(mutate((r) => { r.items[0].health = "Unhealthy" })).toContain("$.items[0].health: value \"Unhealthy\" not in enum")
    expect(mutate((r) => { r.capability.status = "enabled" })).toContain("$.capability.status: value \"enabled\" not in enum")
    expect(mutate((r) => { r.freshness.source = "disk" })).toContain("$.freshness.source: value \"disk\" not in enum")
  })

  it("rejects a wrong JSON type or nullability", () => {
    expect(mutate((r) => { r.degraded = "false" })).toContain("$.degraded: wrong type, expected boolean")
    expect(mutate((r) => { r.items = {} })).toContain("$.items: wrong type, expected array")
    expect(mutate((r) => { r.freshness.cacheAgeSeconds = "1" })).toContain("$.freshness.cacheAgeSeconds: wrong type, expected integer|null")
    expect(mutate((r) => { r.items[0].namespace = 7 })).toContain("$.items[0].namespace: wrong type, expected string|null")
    expect(mutate((r) => { r.items[0].team = 7 })).toContain("$.items[0].team: wrong type, expected string|null")
    expect(mutate((r) => { r.items[0].lastDeploy = "yesterday" })).toContain("$.items[0].lastDeploy: wrong type, expected object|null")
    expect(mutate((r) => { r.items[0].links = {} })).toContain("$.items[0].links: wrong type, expected array")
    expect(mutate((r) => { r.items[0].lastDeploy.revision = 1 })).toContain("$.items[0].lastDeploy.revision: wrong type, expected string|null")
  })

  it("rejects a resource without cluster and an empty id", () => {
    expect(mutate((r) => { r.items[0].resource = {} })).toContain("$.items[0].resource: required property 'cluster' missing")
    expect(mutate((r) => { r.items[0].id = "" })).toContain("$.items[0].id: shorter than minLength")
  })

  it("accepts a null lastDeploy and a null namespace, which the contract allows", () => {
    expect(mutate((r) => { r.items[0].lastDeploy = null; r.items[0].namespace = null })).toEqual([])
  })
})
