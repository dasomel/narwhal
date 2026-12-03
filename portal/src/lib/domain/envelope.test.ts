import { describe, expect, it } from "vitest"
import { buildDomainEnvelope, deriveDomainCapability, DOMAIN_ENVELOPE_SCHEMA_VERSION } from "./envelope"

// Contract (src/lib/domain/envelope.ts, docs/domain-api-policy-permissions.md):
// capability vocabulary is supported | partial | unavailable | not-applicable, with
// not-applicable winning over unreachable, and unreachable over incomplete.
describe("deriveDomainCapability — 4-state degradation", () => {
  const base = { applicable: true, reachable: true, complete: true, source: "live-probe" as const }

  it("supported when applicable, reachable and complete", () => {
    expect(deriveDomainCapability(base)).toEqual({ status: "supported", source: "live-probe" })
  })
  it("partial when reachable but incomplete", () => {
    expect(deriveDomainCapability({ ...base, complete: false, detail: "x" })).toEqual({
      status: "partial",
      source: "live-probe",
      detail: "x",
    })
  })
  it("unavailable when unreachable, even if marked complete", () => {
    expect(deriveDomainCapability({ ...base, reachable: false }).status).toBe("unavailable")
  })
  it("not-applicable wins over every other flag", () => {
    expect(deriveDomainCapability({ ...base, applicable: false, reachable: false, complete: false }).status).toBe("not-applicable")
  })
})

describe("buildDomainEnvelope", () => {
  const now = new Date("2026-12-03T00:00:00.000Z")

  it("stamps the contract fields and marks degraded only for partial/unavailable", () => {
    const mk = (status: "supported" | "partial" | "unavailable" | "not-applicable") =>
      buildDomainEnvelope({ items: [], capability: { status, source: "live-probe" }, correlationId: "c1", now })
    expect(mk("supported").degraded).toBe(false)
    expect(mk("not-applicable").degraded).toBe(false)
    expect(mk("partial").degraded).toBe(true)
    expect(mk("unavailable").degraded).toBe(true)
    const e = mk("supported")
    expect(e.schemaVersion).toBe(DOMAIN_ENVELOPE_SCHEMA_VERSION)
    expect(e.schemaVersion).toBe("1.0")
    expect(e.generatedAt).toBe("2026-12-03T00:00:00.000Z")
    expect(e.correlationId).toBe("c1")
    expect(e.freshness).toEqual({ asOf: "2026-12-03T00:00:00.000Z", source: "live-probe", cacheAgeSeconds: null })
  })

  it("carries cache freshness when serving a cached projection", () => {
    const e = buildDomainEnvelope({
      items: [1],
      capability: { status: "supported", source: "cache" },
      correlationId: "c",
      now,
      asOf: new Date("2026-12-02T23:59:30.000Z"),
      cacheAgeSeconds: 30,
    })
    expect(e.freshness).toEqual({ asOf: "2026-12-02T23:59:30.000Z", source: "cache", cacheAgeSeconds: 30 })
  })
})
