import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("./valkey", () => ({ cacheGet: vi.fn(), cacheSet: vi.fn(), cacheDel: vi.fn() }))
vi.mock("next/headers", () => ({ headers: vi.fn() }))

import { getGiteaToken, GiteaCredentialError } from "./gitea"
import { getArgoToken, ArgoCDCredentialError } from "./argocd"
import { getRoutes, toggleRoute, ApisixCredentialError } from "./apisix-client"
import { getKeycloakAdminToken, KeycloakCredentialError } from "./keycloak-client"

// #382 slice 2 / D-382-4: the live Deployment injects these four credentials as
// env (envFrom). They are read per call, a missing/blank value in production is a
// typed error with a `reason`, and no message carries a value.
const CANARY = "canary-SECRET-value-1234"
const env = process.env as Record<string, string | undefined>
const saved = { ...process.env }

beforeEach(() => {
  env.NODE_ENV = "production"
})
afterEach(() => {
  for (const k of Object.keys(env)) if (!(k in saved)) delete env[k]
  Object.assign(env, saved)
  vi.restoreAllMocks()
})

describe("Gitea token", () => {
  it("reads the env at call time", () => {
    env.GITEA_TOKEN = "first"
    expect(getGiteaToken()).toBe("first")
    env.GITEA_TOKEN = "second"
    expect(getGiteaToken()).toBe("second")
  })

  it("is a typed error in production: unset = missing, blank = empty", () => {
    delete env.GITEA_TOKEN
    expect(() => getGiteaToken()).toThrow(expect.objectContaining({ name: "GiteaCredentialError", reason: "missing" }))
    env.GITEA_TOKEN = "   "
    try {
      getGiteaToken()
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(GiteaCredentialError)
      expect((err as GiteaCredentialError).reason).toBe("empty")
      expect((err as Error).message).toContain("GITEA_TOKEN")
    }
  })

  it("does not put a configured value into an error message", async () => {
    env.GITEA_TOKEN = CANARY
    env.GITEA_URL = "https://gitea.example.test"
    global.fetch = vi.fn().mockResolvedValue(new Response("{}", { status: 401, headers: { "content-type": "application/json" } }))
    const { requestTenantNamespace } = await import("./gitea")
    const err = await requestTenantNamespace({ namespace: "dev-a", team: "team-a", requestedBy: "a@example.com" }).catch((e) => e)
    expect(err).toBeInstanceOf(GiteaCredentialError)
    expect(err.reason).toBe("rejected")
    expect(err.message).not.toContain(CANARY)
  })
})

describe("ArgoCD token", () => {
  it("reads the env at call time", () => {
    env.ARGOCD_TOKEN = "first"
    expect(getArgoToken()).toBe("first")
    env.ARGOCD_TOKEN = "second"
    expect(getArgoToken()).toBe("second")
  })

  it("is a typed error in production: unset = missing, blank = empty", () => {
    delete env.ARGOCD_TOKEN
    expect(() => getArgoToken()).toThrow(expect.objectContaining({ name: "ArgoCDCredentialError", reason: "missing" }))
    env.ARGOCD_TOKEN = ""
    try {
      getArgoToken()
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(ArgoCDCredentialError)
      expect((err as ArgoCDCredentialError).reason).toBe("empty")
      expect((err as Error).message).toContain("ARGOCD_TOKEN")
    }
  })

  it("does not put a configured value into a rejection message", async () => {
    env.ARGOCD_TOKEN = CANARY
    env.ARGOCD_URL = "https://argocd.example.test"
    global.fetch = vi.fn().mockResolvedValue(new Response("{}", { status: 401, headers: { "content-type": "application/json" } }))
    const { getArgoAppsOrThrow } = await import("./argocd")
    const err = await getArgoAppsOrThrow().catch((e) => e)
    expect(err).toBeInstanceOf(ArgoCDCredentialError)
    expect(err.reason).toBe("rejected")
    expect(err.message).not.toContain(CANARY)
  })
})

describe("APISIX keys", () => {
  beforeEach(() => {
    env.APISIX_ADMIN_URL = "https://apisix.example.test"
    global.fetch = vi.fn()
  })

  it("is a typed error in production: unset = missing, blank = empty, and never reaches fetch", async () => {
    env.APISIX_API_KEY = CANARY
    delete env.APISIX_API_KEY_READONLY
    await expect(getRoutes()).rejects.toMatchObject({ name: "ApisixCredentialError", reason: "missing" })
    env.APISIX_API_KEY_READONLY = " "
    const err = await getRoutes().catch((e) => e)
    expect(err).toBeInstanceOf(ApisixCredentialError)
    expect(err.reason).toBe("empty")
    expect(err.message).toContain("APISIX_API_KEY_READONLY")
    expect(err.message).not.toContain(CANARY)
    delete env.APISIX_API_KEY
    await expect(toggleRoute("r1", true)).rejects.toMatchObject({ reason: "missing" })
    expect(global.fetch).not.toHaveBeenCalled()
  })

  it("reads the env at call time", async () => {
    env.APISIX_API_KEY_READONLY = "ro-1"
    vi.mocked(global.fetch).mockImplementation(async () => new Response(JSON.stringify({ list: [] }), { headers: { "content-type": "application/json" } }))
    await getRoutes()
    env.APISIX_API_KEY_READONLY = "ro-2"
    await getRoutes()
    const keys = vi.mocked(global.fetch).mock.calls.map((c) => (c[1]?.headers as Record<string, string>)["X-API-KEY"])
    expect(keys).toEqual(["ro-1", "ro-2"])
  })
})

describe("Keycloak admin client", () => {
  beforeEach(() => {
    env.KEYCLOAK_URL = "https://keycloak.example.test"
    env.KEYCLOAK_INTERNAL_URL = "https://keycloak.example.test"
    delete env.KEYCLOAK_ADMIN_TOKEN
  })

  it("is a typed error in production: unset = missing, blank = empty", async () => {
    delete env.KEYCLOAK_ADMIN_CLIENT_ID
    delete env.KEYCLOAK_ADMIN_CLIENT_SECRET
    await expect(getKeycloakAdminToken(true)).rejects.toMatchObject({ name: "KeycloakCredentialError", reason: "missing" })
    env.KEYCLOAK_ADMIN_CLIENT_ID = "portal-admin"
    env.KEYCLOAK_ADMIN_CLIENT_SECRET = ""
    await expect(getKeycloakAdminToken(true)).rejects.toMatchObject({ reason: "empty" })
  })

  it("maps a rejected secret and a token response without access_token, without leaking the secret", async () => {
    env.KEYCLOAK_ADMIN_CLIENT_ID = "portal-admin"
    env.KEYCLOAK_ADMIN_CLIENT_SECRET = CANARY
    global.fetch = vi.fn().mockResolvedValueOnce(new Response("{}", { status: 401, headers: { "content-type": "application/json" } }))
    const rejected = await getKeycloakAdminToken(true).catch((e) => e)
    expect(rejected).toBeInstanceOf(KeycloakCredentialError)
    expect(rejected.reason).toBe("rejected")
    expect(rejected.message).not.toContain(CANARY)

    global.fetch = vi.fn().mockResolvedValueOnce(new Response("{}", { status: 200, headers: { "content-type": "application/json" } }))
    const malformed = await getKeycloakAdminToken(true).catch((e) => e)
    expect(malformed.reason).toBe("malformed")
    expect(malformed.message).not.toContain(CANARY)
  })

  it("treats a blank client id or secret as empty, like the other providers", async () => {
    env.KEYCLOAK_ADMIN_CLIENT_ID = "   "
    env.KEYCLOAK_ADMIN_CLIENT_SECRET = "s"
    global.fetch = vi.fn()
    await expect(getKeycloakAdminToken(true)).rejects.toMatchObject({ reason: "empty" })
    env.KEYCLOAK_ADMIN_CLIENT_ID = "portal-admin"
    env.KEYCLOAK_ADMIN_CLIENT_SECRET = "  "
    await expect(getKeycloakAdminToken(true)).rejects.toMatchObject({ reason: "empty" })
    expect(global.fetch).not.toHaveBeenCalled()
  })

  it("maps only 400/401 to rejected; other non-5xx answers are unexpected_status without the body", async () => {
    env.KEYCLOAK_ADMIN_CLIENT_ID = "portal-admin"
    env.KEYCLOAK_ADMIN_CLIENT_SECRET = CANARY
    for (const status of [403, 404, 429]) {
      global.fetch = vi.fn().mockResolvedValueOnce(new Response("body-" + CANARY, { status }))
      const err = await getKeycloakAdminToken(true).catch((e) => e)
      expect(err).toBeInstanceOf(KeycloakCredentialError)
      expect(err.reason).toBe("unexpected_status")
      expect(err.message).toContain(String(status))
      expect(err.message).not.toContain(CANARY)
    }
    global.fetch = vi.fn().mockResolvedValueOnce(new Response("{}", { status: 400, headers: { "content-type": "application/json" } }))
    await expect(getKeycloakAdminToken(true)).rejects.toMatchObject({ reason: "rejected" })
  })

  it("reads the client secret at call time", async () => {
    env.KEYCLOAK_ADMIN_CLIENT_ID = "portal-admin"
    const bodies: string[] = []
    global.fetch = vi.fn().mockImplementation(async (_u: string, init: RequestInit) => {
      bodies.push(String(init.body))
      return new Response(JSON.stringify({ access_token: "t", expires_in: 300 }), { headers: { "content-type": "application/json" } })
    })
    env.KEYCLOAK_ADMIN_CLIENT_SECRET = "s-1"
    await getKeycloakAdminToken(true)
    env.KEYCLOAK_ADMIN_CLIENT_SECRET = "s-2"
    await getKeycloakAdminToken(true)
    expect(bodies[0]).toContain("client_secret=s-1")
    expect(bodies[1]).toContain("client_secret=s-2")
  })
})
