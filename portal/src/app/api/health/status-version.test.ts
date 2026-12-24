import { afterEach, describe, expect, it, vi } from "vitest"
import nextConfig from "../../../../next.config"
import packageJson from "../../../../package.json"

// #1180: `node server.js` has no npm_package_version, so health reported a fixed 0.1.0.
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn(async () => ({ session: {} })) }))
vi.mock("@/lib/config", () => ({ validateRuntimeConfig: () => ({ valid: true, environment: "production", missingRequired: [], missingOptional: [], details: [] }) }))
vi.mock("@/lib/valkey", () => ({ getValkey: () => null }))
vi.mock("@/lib/http-client", () => ({ fetchWithPolicy: vi.fn(async () => new Response("")) }))

afterEach(() => vi.unstubAllEnvs())

describe("reported portal version", () => {
  it("is the package version the build puts into APP_VERSION", async () => {
    // What Next replaces at build time; without this entry the portal reports 0.0.0-dev.
    expect(nextConfig.env?.APP_VERSION).toBe(packageJson.version)
    vi.stubEnv("APP_VERSION", nextConfig.env!.APP_VERSION!)
    vi.stubEnv("npm_package_version", "9.9.9")
    const { GET } = await import("./status/route")
    expect((await (await GET()).json()).version).toBe(packageJson.version)
  })
})
