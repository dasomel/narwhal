import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// narwhal#359: offline production-configuration gate. Every case stubs its own env, resets
// modules, and uses no real credentials. Expected values come from the documented rules:
//   - H-8 AUTH_MOCK guard (auth.ts, instrumentation.ts; docs/security-clean-install.md §9)
//   - narwhal-portal#39 https-only Keycloak issuer (auth.ts, config.ts assertHttpsInProduction)
//   - fail-fast K8S_API_SERVER (config.ts getExternalK8sApiServer, "Mirrors getK8sApiServer")
// Valkey, getDependencyUrl, getK8sApiServer, scope AUTH_SECRET and OpenBao static-token rules
// are already pinned in valkey-security / config / scope.access / openbao tests.
vi.mock("next/headers", () => ({ headers: async () => new Headers() }))

const PROD_SECRETS = {
  AUTH_SECRET: "x".repeat(32),
  KEYCLOAK_ISSUER: "https://keycloak.test/realms/narwhal",
  KEYCLOAK_CLIENT_ID: "portal",
  KEYCLOAK_CLIENT_SECRET: "test-client-secret",
} as const

function stubProd(overrides: Record<string, string | undefined> = {}) {
  vi.stubEnv("NODE_ENV", "production")
  vi.stubEnv("AUTH_MOCK", "")
  vi.stubEnv("NEXT_PHASE", "")
  for (const [k, v] of Object.entries({ ...PROD_SECRETS, ...overrides })) {
    vi.stubEnv(k, v as string)
  }
}

beforeEach(() => {
  vi.resetModules()
  vi.spyOn(console, "error").mockImplementation(() => {})
  vi.spyOn(console, "warn").mockImplementation(() => {})
})

afterEach(() => {
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

describe("H-8 AUTH_MOCK guard at module load (auth.ts)", () => {
  it("throws in production when AUTH_MOCK=true", async () => {
    stubProd({ AUTH_MOCK: "true" })
    await expect(import("./auth")).rejects.toThrow(/AUTH_MOCK cannot be enabled in production/)
  })

  it("loads in development with AUTH_MOCK=true", async () => {
    vi.stubEnv("NODE_ENV", "development")
    vi.stubEnv("AUTH_MOCK", "true")
    await expect(import("./auth")).resolves.toBeDefined()
  })

  it("loads in production with a valid https Keycloak configuration", async () => {
    stubProd()
    await expect(import("./auth")).resolves.toBeDefined()
  })
})

describe("H-8 AUTH_MOCK guard at boot (instrumentation.ts)", () => {
  it("register() throws in production when AUTH_MOCK=true", async () => {
    stubProd({ AUTH_MOCK: "true" })
    const { register } = await import("../instrumentation")
    await expect(register()).rejects.toThrow(/AUTH_MOCK is forbidden in production/)
  })

  it("register() accepts AUTH_MOCK=true in development", async () => {
    vi.stubEnv("NODE_ENV", "development")
    vi.stubEnv("AUTH_MOCK", "true")
    vi.stubEnv("NEXT_RUNTIME", "edge")
    const { register } = await import("../instrumentation")
    await expect(register()).resolves.toBeUndefined()
  })

  it("register() passes in production without AUTH_MOCK", async () => {
    stubProd()
    vi.stubEnv("NEXT_RUNTIME", "edge")
    const { register } = await import("../instrumentation")
    await expect(register()).resolves.toBeUndefined()
  })
})

describe("narwhal-portal#39 https-only Keycloak issuer at module load (auth.ts)", () => {
  it("throws in production for an http:// KEYCLOAK_ISSUER", async () => {
    stubProd({ KEYCLOAK_ISSUER: "http://keycloak.test/realms/narwhal" })
    await expect(import("./auth")).rejects.toThrow(/KEYCLOAK_ISSUER must use https:\/\/ in production/)
  })

  it("accepts an http:// KEYCLOAK_ISSUER in development", async () => {
    stubProd({ KEYCLOAK_ISSUER: "http://localhost:8080/realms/narwhal" })
    vi.stubEnv("NODE_ENV", "development")
    await expect(import("./auth")).resolves.toBeDefined()
  })

  it("skips the check during next build page-data collection", async () => {
    stubProd({ KEYCLOAK_ISSUER: "http://keycloak.test/realms/narwhal" })
    vi.stubEnv("NEXT_PHASE", "phase-production-build")
    await expect(import("./auth")).resolves.toBeDefined()
  })
})

describe("getExternalK8sApiServer fail-fast (config.ts)", () => {
  it("throws in production when K8S_API_SERVER is unset, even with KUBERNETES_SERVICE_HOST", async () => {
    stubProd({ K8S_API_SERVER: "", KUBERNETES_SERVICE_HOST: "10.0.0.1" })
    const { getExternalK8sApiServer } = await import("./config")
    expect(() => getExternalK8sApiServer()).toThrow("Missing required production configuration: K8S_API_SERVER")
  })

  it("falls back to the local VM server in development", async () => {
    vi.stubEnv("NODE_ENV", "development")
    vi.stubEnv("K8S_API_SERVER", "")
    const { getExternalK8sApiServer } = await import("./config")
    expect(getExternalK8sApiServer()).toBe("https://192.168.56.100:6443")
  })

  it("returns the configured server in production", async () => {
    stubProd({ K8S_API_SERVER: "https://k8s.narwhal.internal:6443" })
    const { getExternalK8sApiServer } = await import("./config")
    expect(getExternalK8sApiServer()).toBe("https://k8s.narwhal.internal:6443")
  })
})

describe("validateRuntimeConfig required production secrets (config.ts)", () => {
  const REQUIRED = ["AUTH_SECRET", "KEYCLOAK_ISSUER", "KEYCLOAK_CLIENT_ID", "KEYCLOAK_CLIENT_SECRET"] as const

  it.each(REQUIRED)("reports %s missing in production", async (key) => {
    stubProd({ K8S_API_SERVER: "https://k8s.narwhal.internal:6443", [key]: "" })
    const { validateRuntimeConfig } = await import("./config")
    const result = validateRuntimeConfig()
    expect(result.valid).toBe(false)
    expect(result.missingRequired).toContain(key)
  })

  it.each(REQUIRED)("tolerates %s missing in development", async (key) => {
    vi.stubEnv("NODE_ENV", "development")
    vi.stubEnv(key, "")
    const { validateRuntimeConfig } = await import("./config")
    const result = validateRuntimeConfig()
    expect(result.valid).toBe(true)
    expect(result.missingRequired).toEqual([])
  })

  it("is valid in production with the full required set over https", async () => {
    stubProd({ K8S_API_SERVER: "https://k8s.narwhal.internal:6443" })
    const { validateRuntimeConfig } = await import("./config")
    const result = validateRuntimeConfig()
    expect(result.valid).toBe(true)
    expect(result.environment).toBe("production")
  })
})

describe("documented production rules the code does not enforce (report to orchestrator)", () => {
  // GAP: docs/security-clean-install.md §9 says OPENBAO_ADDR must be https://, but only the
  // call-time assertHttpsInProduction in openbao.ts enforces it; validateRuntimeConfig (the
  // /api/health/status view) lists only KEYCLOAK_ISSUER and GITEA_URL in its https check.
  it.todo("validateRuntimeConfig flags a non-https OPENBAO_ADDR in production")

  // GAP: docs §9 says OTEL_ENABLED needs OTEL_EXPORTER_OTLP_ENDPOINT, and instrumentation.ts
  // throws in production when it is empty, but the `?? "http://tempo..."` default makes that
  // branch unreachable, so a missing endpoint silently uses the in-cluster default.
  it.todo("register() throws in production when OTEL_ENABLED=true and OTEL_EXPORTER_OTLP_ENDPOINT is unset")

  // GAP: no explicit session-cookie `secure` / `useSecureCookies` setting and no trusted-host
  // allowlist in auth.ts; secure cookies depend on Auth.js inferring https from AUTH_URL /
  // x-forwarded-proto, and AUTH_TRUST_HOST is only supplied by deployment config.
  it.todo("production Auth.js config forces secure session cookies and rejects untrusted hosts")

  // GAP: only KEYCLOAK_ISSUER, GITEA_URL and OPENBAO_ADDR are https-checked; getDependencyUrl
  // accepts http:// for PROMETHEUS_URL, ARGOCD_URL, APISIX_ADMIN_URL, etc. in production
  // (in-cluster http is the deployed default, so this may be intentional).
  it.todo("getDependencyUrl rejects http:// credential-bearing upstreams (ARGOCD_URL, APISIX_ADMIN_URL) in production")
})
