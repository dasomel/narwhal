import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// narwhal#359: offline production-configuration gate. Every case stubs its own env, resets
// modules, and uses no real credentials. Expected values come from the documented rules:
//   - H-8 AUTH_MOCK guard (auth.ts, instrumentation.ts; docs/security-clean-install.md §9)
//   - narwhal-portal#39 https-only Keycloak issuer (auth.ts, config.ts assertHttpsInProduction)
//   - fail-fast K8S_API_SERVER (config.ts getExternalK8sApiServer, "Mirrors getK8sApiServer")
// Valkey, getDependencyUrl, getK8sApiServer, scope AUTH_SECRET and OpenBao static-token rules
// are already pinned in valkey-security / config / scope.access / openbao tests.
vi.mock("next/headers", () => ({ headers: async () => new Headers() }))

// instrumentation.ts OTEL path: stub the SDK and the live informer so register() runs offline.
const otlpExporter = vi.fn()
vi.mock("./live-k8s-informer", () => ({ startLiveK8sInformer: vi.fn() }))
vi.mock("@opentelemetry/sdk-node", () => ({ NodeSDK: class { start() {} } }))
vi.mock("@opentelemetry/resources", () => ({ resourceFromAttributes: () => ({}) }))
vi.mock("@opentelemetry/exporter-trace-otlp-http", () => ({
  OTLPTraceExporter: class { constructor(opts: unknown) { otlpExporter(opts) } },
}))
vi.mock("@opentelemetry/semantic-conventions", () => ({ ATTR_SERVICE_NAME: "service.name", ATTR_SERVICE_VERSION: "service.version" }))
vi.mock("@opentelemetry/auto-instrumentations-node", () => ({ getNodeAutoInstrumentations: () => [] }))

const PROD_SECRETS = {
  AUTH_SECRET: "x".repeat(32),
  KEYCLOAK_ISSUER: "https://keycloak.test/realms/narwhal",
  KEYCLOAK_CLIENT_ID: "portal",
  KEYCLOAK_CLIENT_SECRET: "test-client-secret",
  AUTH_URL: "https://portal.narwhal.test",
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
  otlpExporter.mockClear()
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

describe("D-PROD-AUTH-URL: AUTH_URL https in production (auth.ts)", () => {
  it.each([["unset", ""], ["http://", "http://portal.narwhal.test"]])(
    "throws in production when AUTH_URL is %s",
    async (_label, value) => {
      stubProd({ AUTH_URL: value })
      await expect(import("./auth")).rejects.toThrow(
        value ? /AUTH_URL must use https:\/\/ in production/ : /Missing required production configuration: AUTH_URL/
      )
    }
  )

  it("accepts a missing or http:// AUTH_URL in development", async () => {
    stubProd({ AUTH_URL: "http://localhost:3000" })
    vi.stubEnv("NODE_ENV", "development")
    await expect(import("./auth")).resolves.toBeDefined()
    vi.resetModules()
    vi.stubEnv("AUTH_URL", "")
    await expect(import("./auth")).resolves.toBeDefined()
  })

  it("loads in production with an https AUTH_URL", async () => {
    stubProd({ AUTH_URL: "https://portal.narwhal.test" })
    await expect(import("./auth")).resolves.toBeDefined()
  })

  it("skips the check during next build page-data collection", async () => {
    stubProd({ AUTH_URL: "" })
    vi.stubEnv("NEXT_PHASE", "phase-production-build")
    await expect(import("./auth")).resolves.toBeDefined()
  })

  it("validateRuntimeConfig reports a missing or http:// AUTH_URL in production", async () => {
    const { validateRuntimeConfig } = await import("./config")
    stubProd({ K8S_API_SERVER: "https://k8s.narwhal.internal:6443", AUTH_URL: "" })
    expect(validateRuntimeConfig().missingRequired).toContain("AUTH_URL")
    stubProd({ K8S_API_SERVER: "https://k8s.narwhal.internal:6443", AUTH_URL: "http://portal.narwhal.test" })
    const result = validateRuntimeConfig()
    expect(result.valid).toBe(false)
    expect(result.missingRequired).toContain("AUTH_URL (must be https://)")
  })

  it("validateRuntimeConfig tolerates a missing AUTH_URL in development", async () => {
    vi.stubEnv("NODE_ENV", "development")
    vi.stubEnv("AUTH_URL", "")
    const { validateRuntimeConfig } = await import("./config")
    expect(validateRuntimeConfig().missingRequired).toEqual([])
  })
})

describe("D-PROD-OPENBAO-HTTPS: OPENBAO_ADDR https in production (config.ts)", () => {
  it("validateRuntimeConfig flags a non-https OPENBAO_ADDR in production", async () => {
    stubProd({ K8S_API_SERVER: "https://k8s.narwhal.internal:6443", OPENBAO_ADDR: "http://openbao.storage.svc:8200" })
    const { validateRuntimeConfig } = await import("./config")
    const result = validateRuntimeConfig()
    expect(result.valid).toBe(false)
    expect(result.missingRequired).toContain("OPENBAO_ADDR (must be https://)")
  })

  it("accepts the deployed https OPENBAO_ADDR in production", async () => {
    stubProd({
      K8S_API_SERVER: "https://k8s.narwhal.internal:6443",
      OPENBAO_ADDR: "https://openbao.storage.svc.cluster.local:8200",
    })
    const { validateRuntimeConfig } = await import("./config")
    expect(validateRuntimeConfig().valid).toBe(true)
  })

  it("accepts an http:// OPENBAO_ADDR in development", async () => {
    vi.stubEnv("NODE_ENV", "development")
    vi.stubEnv("OPENBAO_ADDR", "http://localhost:8200")
    const { validateRuntimeConfig } = await import("./config")
    expect(validateRuntimeConfig().missingRequired).toEqual([])
  })
})

describe("D-OTEL-ENDPOINT: in-cluster Tempo default (instrumentation.ts)", () => {
  const DEFAULT_URL = "http://tempo.monitoring.svc.cluster.local:4318/v1/traces"

  it("uses the in-cluster default in production when OTEL_ENABLED=true and the endpoint is unset", async () => {
    stubProd()
    vi.stubEnv("NEXT_RUNTIME", "nodejs")
    vi.stubEnv("OTEL_ENABLED", "true")
    vi.stubEnv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    const { register } = await import("../instrumentation")
    await expect(register()).resolves.toBeUndefined()
    expect(otlpExporter).toHaveBeenCalledWith({ url: DEFAULT_URL })
  })

  it("uses the in-cluster default in development when the endpoint is unset", async () => {
    vi.stubEnv("NODE_ENV", "development")
    vi.stubEnv("NEXT_RUNTIME", "nodejs")
    vi.stubEnv("OTEL_ENABLED", "true")
    vi.stubEnv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    const { register } = await import("../instrumentation")
    await register()
    expect(otlpExporter).toHaveBeenCalledWith({ url: DEFAULT_URL })
  })

  it("prefers an explicit endpoint", async () => {
    stubProd()
    vi.stubEnv("NEXT_RUNTIME", "nodejs")
    vi.stubEnv("OTEL_ENABLED", "true")
    vi.stubEnv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otel.narwhal.test")
    const { register } = await import("../instrumentation")
    await register()
    expect(otlpExporter).toHaveBeenCalledWith({ url: "https://otel.narwhal.test/v1/traces" })
  })

  it("does not start the exporter when OTEL_ENABLED is not true", async () => {
    stubProd()
    vi.stubEnv("NEXT_RUNTIME", "nodejs")
    vi.stubEnv("OTEL_ENABLED", "false")
    const { register } = await import("../instrumentation")
    await register()
    expect(otlpExporter).not.toHaveBeenCalled()
  })
})

describe("documented production rules the code does not enforce (report to orchestrator)", () => {
  // DESIGN NOTE (not a documented rule): only KEYCLOAK_ISSUER, GITEA_URL, OPENBAO_ADDR and
  // AUTH_URL are https-checked; ARGOCD_URL and APISIX_ADMIN_URL are http:// in-cluster by
  // deployment default. Kept as a todo to revisit if those upstreams ever leave the cluster network.
  it.todo("decide whether credential-bearing upstreams (ARGOCD_URL, APISIX_ADMIN_URL) must be https in production")
})
