import { describe, expect, it } from "vitest"
import { readFileSync } from "node:fs"
import { createServer } from "node:http"
import type { AddressInfo } from "node:net"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"
import {
  deriveCapabilityState,
  projectClusterDomain,
  probeClusterHealth,
  CLUSTER_DOMAIN_SCHEMA_VERSION,
  type ClusterProbeResult,
} from "./cluster"
import type { Cluster } from "@/types/cluster"
import {
  FIXTURE_CLUSTER_REACHABLE,
  FIXTURE_PROBE_REACHABLE,
  FIXTURE_CLUSTER_UNREACHABLE,
  FIXTURE_PROBE_UNREACHABLE,
} from "./cluster.fixtures"

describe("deriveCapabilityState — capability-discovery semantics matrix", () => {
  it("not-applicable always wins, even on an unreachable cluster", () => {
    expect(deriveCapabilityState("not-applicable", { reachable: false, authenticated: false })).toEqual({
      status: "not-applicable",
      source: "registry",
    })
  })

  it("not-applicable wins even when reachable+authenticated", () => {
    expect(deriveCapabilityState("not-applicable", { reachable: true, authenticated: true })).toEqual({
      status: "not-applicable",
      source: "registry",
    })
  })

  it("unreachable cluster degrades a declared 'supported' capability to unavailable", () => {
    const result = deriveCapabilityState("supported", { reachable: false, authenticated: false })
    expect(result.status).toBe("unavailable")
    expect(result.source).toBe("live-probe")
  })

  it("reachable but unauthenticated degrades a declared 'supported' capability to partial", () => {
    const result = deriveCapabilityState("supported", { reachable: true, authenticated: false })
    expect(result.status).toBe("partial")
    expect(result.source).toBe("live-probe")
  })

  it("reachable + authenticated passes the declared 'supported' value through unchanged", () => {
    expect(deriveCapabilityState("supported", { reachable: true, authenticated: true })).toEqual({
      status: "supported",
      source: "registry",
    })
  })

  it("reachable + authenticated passes the declared 'partial' value through unchanged (not upgraded to supported)", () => {
    expect(deriveCapabilityState("partial", { reachable: true, authenticated: true })).toEqual({
      status: "partial",
      source: "registry",
    })
  })

  it("reachable + authenticated passes the declared 'unavailable' value through unchanged (probe doesn't override a known-broken declaration)", () => {
    expect(deriveCapabilityState("unavailable", { reachable: true, authenticated: true })).toEqual({
      status: "unavailable",
      source: "registry",
    })
  })
})

describe("projectClusterDomain — pure projection, fixture-driven", () => {
  it("projects a reachable cluster as healthy with declared capabilities passed through", () => {
    const domain = projectClusterDomain(FIXTURE_CLUSTER_REACHABLE, FIXTURE_PROBE_REACHABLE, {
      now: new Date("2026-08-25T01:00:00.000Z"),
    })

    expect(domain.schemaVersion).toBe(CLUSTER_DOMAIN_SCHEMA_VERSION)
    expect(domain.id).toBe("fixture-reachable")
    expect(domain.health).toBe("healthy")
    expect(domain.capabilities.argocd).toEqual({ status: "supported", source: "registry" })
    expect(domain.capabilities.storage).toEqual({ status: "partial", source: "registry" })
    expect(domain.resource).toEqual({ cluster: "fixture-reachable" })
    expect(domain.freshness).toEqual({
      asOf: "2026-08-25T01:00:00.000Z",
      source: "live-probe",
      cacheAgeSeconds: null,
    })
    // No raw K8s field names leak into the domain shape.
    expect(domain).not.toHaveProperty("metadata")
    expect(domain).not.toHaveProperty("status.conditions")
  })

  it("projects the destroyed/unreachable cluster as offline with every applicable capability unavailable, and preserves its declared not-applicable", () => {
    const domain = projectClusterDomain(FIXTURE_CLUSTER_UNREACHABLE, FIXTURE_PROBE_UNREACHABLE, {
      now: new Date("2026-08-25T01:00:00.000Z"),
    })

    expect(domain.health).toBe("offline")
    expect(domain.capabilities.argocd.status).toBe("unavailable")
    expect(domain.capabilities.metrics.status).toBe("unavailable")
    expect(domain.capabilities.storage.status).toBe("unavailable")
    // logs was declared not-applicable on this fixture cluster while it was
    // still alive — that declaration must survive projection unchanged even
    // though the cluster itself is now unreachable.
    expect(domain.capabilities.logs).toEqual({ status: "not-applicable", source: "registry" })
  })

  it("treats a null probe (credentials not configured) identically to an unreachable probe", () => {
    const domain = projectClusterDomain(FIXTURE_CLUSTER_UNREACHABLE, null, {
      now: new Date("2026-08-25T01:00:00.000Z"),
    })
    expect(domain.health).toBe("offline")
    expect(domain.capabilities.argocd.status).toBe("unavailable")
    expect(domain.freshness.source).toBe("fixture")
  })

  it("honors an explicit freshnessSource/cacheAgeSeconds override for a cache-hit re-serve", () => {
    const domain = projectClusterDomain(FIXTURE_CLUSTER_REACHABLE, FIXTURE_PROBE_REACHABLE, {
      now: new Date("2026-08-25T01:00:30.000Z"),
      freshnessSource: "cache",
      cacheAgeSeconds: 12,
    })
    expect(domain.freshness).toEqual({
      asOf: "2026-08-25T01:00:30.000Z",
      source: "cache",
      cacheAgeSeconds: 12,
    })
  })
})

describe("probeClusterHealth — impure adapter, never throws", () => {
  it("degrades to unreachable rather than throwing when nothing is listening", async () => {
    // Port 1 is a reserved/privileged port with nothing bound to it in test
    // environments — connection is refused immediately, no need to wait out
    // the timeout. This is the same failure mode as probing the destroyed
    // Kakao Cloud cluster's old API server endpoint.
    const result = await probeClusterHealth("http://127.0.0.1:1", "unused-token", 500)
    expect(result.reachable).toBe(false)
    expect(result.authenticated).toBe(false)
    expect(result.versionKnown).toBe(false)
    expect(result.error).toBeTruthy()
  })

  it("reports authenticated:false on a 401 without throwing", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(401, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ message: "unauthorized" }))
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const port = (server.address() as AddressInfo).port
    try {
      const result: ClusterProbeResult = await probeClusterHealth(`http://127.0.0.1:${port}`, "bad-token", 1000)
      expect(result.reachable).toBe(true)
      expect(result.authenticated).toBe(false)
      expect(result.versionKnown).toBe(false)
    } finally {
      server.close()
    }
  })

  it("reports reachable+authenticated+versionKnown on a healthy /version response", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ gitVersion: "v1.32.0" }))
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const port = (server.address() as AddressInfo).port
    try {
      const result = await probeClusterHealth(`http://127.0.0.1:${port}`, "good-token", 1000)
      expect(result).toEqual({
        reachable: true,
        authenticated: true,
        versionKnown: true,
        probedAt: result.probedAt,
        error: null,
      })
    } finally {
      server.close()
    }
  })
})

// ---------------------------------------------------------------------------
// Contract tests — #376-S3. The root schema (schemas/domain-cluster-1.0.schema.json)
// is the machine-readable contract; the same schema + golden example are checked
// statically by R450 (scripts/test/lib/check-domain-cluster-contract.py).
//
// D-DOMAIN-SCHEMA-VALIDATOR: no JSON Schema validator is a direct portal
// dependency (ajv@8 only exists transitively through eslint/next tooling and is
// not resolvable from src/), so this is a minimal STRICT validator for exactly the
// keyword subset the schema uses. It throws on any keyword it does not implement,
// so extending the schema without extending the validator fails loudly instead of
// silently validating nothing. Cost: ~60 lines to maintain. Escape hatch: add
// ajv as a devDependency and replace validateSchema with ajv.compile().
// ---------------------------------------------------------------------------

type SchemaNode = Record<string, unknown>

const SCHEMA_PATH = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../../../schemas/domain-cluster-1.0.schema.json")
const EXAMPLE_PATH = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../../../schemas/examples/domain-cluster-1.0.response.json")
const ANNOTATION_KEYWORDS = new Set(["$schema", "$id", "title", "description", "$defs"])
const VALIDATION_KEYWORDS = new Set([
  "$ref", "const", "enum", "type", "required", "properties", "additionalProperties",
  "items", "pattern", "minLength", "minimum", "format",
])
const DATE_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/

function matchesType(value: unknown, type: string): boolean {
  switch (type) {
    case "null": return value === null
    case "array": return Array.isArray(value)
    case "object": return typeof value === "object" && value !== null && !Array.isArray(value)
    case "integer": return Number.isInteger(value)
    case "number": return typeof value === "number"
    case "string": return typeof value === "string"
    case "boolean": return typeof value === "boolean"
    default: throw new Error(`unsupported type keyword value: ${type}`)
  }
}

function resolveRef(root: SchemaNode, ref: string): SchemaNode {
  const match = /^#\/\$defs\/([A-Za-z0-9]+)$/.exec(ref)
  const defs = root.$defs as Record<string, SchemaNode> | undefined
  const target = match && defs ? defs[match[1]] : undefined
  if (!target) throw new Error(`unresolvable $ref: ${ref}`)
  return target
}

function validateSchema(root: SchemaNode, schema: SchemaNode, value: unknown, path = "$"): string[] {
  for (const key of Object.keys(schema)) {
    if (!ANNOTATION_KEYWORDS.has(key) && !VALIDATION_KEYWORDS.has(key)) throw new Error(`unsupported schema keyword: ${key}`)
  }
  if (typeof schema.$ref === "string") return validateSchema(root, resolveRef(root, schema.$ref), value, path)

  const errors: string[] = []
  if ("const" in schema && value !== schema.const) errors.push(`${path}: expected const ${JSON.stringify(schema.const)}`)
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) errors.push(`${path}: value ${JSON.stringify(value)} not in enum`)
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? (schema.type as string[]) : [schema.type as string]
    if (!types.some((t) => matchesType(value, t))) return [...errors, `${path}: wrong type, expected ${types.join("|")}`]
  }
  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) errors.push(`${path}: shorter than minLength`)
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(value)) errors.push(`${path}: does not match pattern`)
    if (schema.format === "date-time" && !DATE_TIME_RE.test(value)) errors.push(`${path}: not a date-time`)
    else if (schema.format !== undefined && schema.format !== "date-time") throw new Error(`unsupported format: ${String(schema.format)}`)
  }
  if (typeof value === "number" && typeof schema.minimum === "number" && value < schema.minimum) errors.push(`${path}: below minimum`)
  if (Array.isArray(value) && schema.items) {
    value.forEach((item, i) => errors.push(...validateSchema(root, schema.items as SchemaNode, item, `${path}[${i}]`)))
  }
  if (matchesType(value, "object")) {
    const obj = value as Record<string, unknown>
    const props = (schema.properties ?? {}) as Record<string, SchemaNode>
    for (const req of (schema.required ?? []) as string[]) {
      if (!(req in obj)) errors.push(`${path}: required property '${req}' missing`)
    }
    for (const [key, v] of Object.entries(obj)) {
      if (key in props) errors.push(...validateSchema(root, props[key], v, `${path}.${key}`))
      else if (schema.additionalProperties === false) errors.push(`${path}: additional property '${key}' not allowed`)
    }
  }
  return errors
}

const schema = JSON.parse(readFileSync(SCHEMA_PATH, "utf8")) as SchemaNode
const example = JSON.parse(readFileSync(EXAMPLE_PATH, "utf8")) as Record<string, unknown> & { clusters: Array<Record<string, unknown>> }
const validateResponse = (value: unknown) => validateSchema(schema, schema, value)
const validateCluster = (value: unknown) => validateSchema(schema, { $ref: "#/$defs/ClusterDomainObject" }, value)

const CONTRACT_NOW = new Date("2026-08-25T01:00:00.000Z")
const FIXTURE_CLUSTER_DEGRADED: Cluster = { ...FIXTURE_CLUSTER_REACHABLE, id: "fixture-degraded", name: "Fixture — Unauthenticated Cluster" }
const UNAUTHENTICATED_PROBE: ClusterProbeResult = { ...FIXTURE_PROBE_REACHABLE, authenticated: false, versionKnown: false }

function fixtureProjections() {
  const opts = { now: CONTRACT_NOW, freshnessSource: "fixture" as const }
  return [
    projectClusterDomain(FIXTURE_CLUSTER_REACHABLE, FIXTURE_PROBE_REACHABLE, opts),
    projectClusterDomain(FIXTURE_CLUSTER_UNREACHABLE, FIXTURE_PROBE_UNREACHABLE, opts),
    projectClusterDomain(FIXTURE_CLUSTER_DEGRADED, UNAUTHENTICATED_PROBE, opts),
  ]
}

describe("domain-cluster-1.0 schema — projection and fixtures conform", () => {
  it("pins $id and schemaVersion to the TS constant", () => {
    expect(schema.$id).toBe("https://dasomel.github.io/narwhal/schemas/domain-cluster-1.0.schema.json")
    const props = schema.properties as Record<string, { const?: string }>
    expect(props.schemaVersion.const).toBe(CLUSTER_DOMAIN_SCHEMA_VERSION)
  })

  it("accepts the golden example response", () => {
    expect(validateResponse(example)).toEqual([])
  })

  it("accepts every fixture projection, and the projection equals the golden example (healthy / offline / degraded)", () => {
    const projections = fixtureProjections()
    for (const domain of projections) expect(validateCluster(domain)).toEqual([])
    expect(projections.map((d) => d.health)).toEqual(["healthy", "offline", "degraded"])
    expect(JSON.parse(JSON.stringify(projections))).toEqual(example.clusters)
  })

  it("accepts a route-shaped response, including a cache-hit freshness", () => {
    const cached = projectClusterDomain(FIXTURE_CLUSTER_REACHABLE, FIXTURE_PROBE_REACHABLE, {
      now: CONTRACT_NOW,
      freshnessSource: "cache",
      cacheAgeSeconds: 12,
    })
    const body = {
      schemaVersion: CLUSTER_DOMAIN_SCHEMA_VERSION,
      generatedAt: CONTRACT_NOW.toISOString(),
      correlationId: "c-1",
      clusters: [cached],
    }
    expect(validateResponse(JSON.parse(JSON.stringify(body)))).toEqual([])
    expect(validateResponse({ ...body, clusters: [] })).toEqual([])
  })
})

describe("domain-cluster-1.0 schema — rejects contract violations", () => {
  const mutate = (fn: (r: typeof example) => void) => {
    const copy = structuredClone(example)
    fn(copy)
    return validateResponse(copy)
  }

  it("rejects a mutated top-level schemaVersion", () => {
    expect(mutate((r) => { r.schemaVersion = "2.0" })).toContain("$.schemaVersion: expected const \"1.0\"")
  })

  it("rejects a mutated per-cluster schemaVersion", () => {
    expect(mutate((r) => { r.clusters[0].schemaVersion = "1.1" })).toContain("$.clusters[0].schemaVersion: expected const \"1.0\"")
  })

  it("rejects a missing required field", () => {
    expect(mutate((r) => { delete r.clusters[1].freshness })).toContain("$.clusters[1]: required property 'freshness' missing")
    expect(mutate((r) => { delete r.clusters[0].health })).toContain("$.clusters[0]: required property 'health' missing")
  })

  it("rejects an unknown top-level field", () => {
    expect(mutate((r) => { r.degraded = true })).toContain("$: additional property 'degraded' not allowed")
  })

  it("rejects an unknown field inside a cluster object", () => {
    expect(mutate((r) => { r.clusters[0].metadata = {} })).toContain("$.clusters[0]: additional property 'metadata' not allowed")
  })

  it("rejects a wrong enum value (health, capability status, freshness source)", () => {
    expect(mutate((r) => { r.clusters[0].health = "ok" })).toContain("$.clusters[0].health: value \"ok\" not in enum")
    expect(mutate((r) => {
      ((r.clusters[0].capabilities as Record<string, Record<string, unknown>>).argocd).status = "enabled"
    })).toContain("$.clusters[0].capabilities.argocd.status: value \"enabled\" not in enum")
    expect(mutate((r) => {
      ((r.clusters[0].freshness) as Record<string, unknown>).source = "disk"
    })).toContain("$.clusters[0].freshness.source: value \"disk\" not in enum")
  })

  it("rejects a missing capability and a malformed freshness", () => {
    expect(mutate((r) => { delete (r.clusters[0].capabilities as Record<string, unknown>).logs })).toContain(
      "$.clusters[0].capabilities: required property 'logs' missing",
    )
    expect(mutate((r) => { (r.clusters[0].freshness as Record<string, unknown>).asOf = "yesterday" })).toContain(
      "$.clusters[0].freshness.asOf: not a date-time",
    )
    expect(mutate((r) => { (r.clusters[0].freshness as Record<string, unknown>).cacheAgeSeconds = -1 })).toContain(
      "$.clusters[0].freshness.cacheAgeSeconds: below minimum",
    )
  })

  it("rejects an id outside the cluster slug pattern and a resource without cluster", () => {
    expect(mutate((r) => { r.clusters[0].id = "Bad:Id" })).toContain("$.clusters[0].id: does not match pattern")
    expect(mutate((r) => { r.clusters[0].resource = {} })).toContain("$.clusters[0].resource: required property 'cluster' missing")
  })

  it("the validator itself fails loudly on a schema keyword it does not implement", () => {
    expect(() => validateSchema(schema, { oneOf: [] }, {})).toThrow("unsupported schema keyword: oneOf")
  })
})
