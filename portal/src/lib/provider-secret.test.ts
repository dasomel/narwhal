import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { chmodSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

vi.mock("./valkey", () => ({
  cacheGet: vi.fn(),
  cacheSet: vi.fn(),
  cacheDel: vi.fn(),
}))

import { cacheGet, cacheSet } from "./valkey"
import { invalidateProviderSecret, readProviderSecret } from "./provider-secret"
import { getRoutes, ApisixCredentialError } from "./apisix-client"
import { getGiteaToken, isGiteaConfigured, GiteaCredentialError } from "./gitea"
import { getArgoToken, ArgoCDCredentialError } from "./argocd"
import { getKeycloakAdminToken, KeycloakCredentialError } from "./keycloak-client"

// #382 D-382-9: Keycloak admin, Gitea, ArgoCD and APISIX credentials come from a
// kubelet-synced file (<VAR>_FILE). Values below are throwaway canaries.
const CANARY = "canary-secret-value-9f3a"
const originalEnv = { ...process.env }
const originalFetch = global.fetch
const setEnv = (k: string, v: string | undefined) => {
  if (v === undefined) delete (process.env as Record<string, string | undefined>)[k]
  else (process.env as Record<string, string | undefined>)[k] = v
}

describe("provider-secret", () => {
  let dir: string
  let file: string

  beforeEach(() => {
    process.env = { ...originalEnv }
    setEnv("NODE_ENV", "production")
    dir = mkdtempSync(join(tmpdir(), "provider-secret-test-"))
    file = join(dir, "GITEA_TOKEN")
  })

  afterEach(() => {
    process.env = { ...originalEnv }
    global.fetch = originalFetch
    rmSync(dir, { recursive: true, force: true })
    vi.restoreAllMocks()
  })

  it("picks up a rewritten file (new mtime) without a restart", () => {
    process.env.GITEA_TOKEN_FILE = file
    writeFileSync(file, "token-v1\n")
    expect(getGiteaToken()).toBe("token-v1")
    writeFileSync(file, "token-v2-longer\n")
    const future = new Date(Date.now() + 5000)
    utimesSync(file, future, future)
    expect(getGiteaToken()).toBe("token-v2-longer")
  })

  it("falls back to the env var when no *_FILE is set", () => {
    process.env.GITEA_TOKEN = "env-token"
    expect(readProviderSecret("GITEA_TOKEN")).toEqual({ value: "env-token" })
    expect(getGiteaToken()).toBe("env-token")
  })

  it("prefers the file over a stale env value", () => {
    process.env.GITEA_TOKEN = "stale-env"
    process.env.GITEA_TOKEN_FILE = file
    writeFileSync(file, "file-token")
    expect(getGiteaToken()).toBe("file-token")
  })

  it.each([
    ["missing", () => {}],
    ["empty", () => writeFileSync(file, "  \n")],
  ])("production: a %s *_FILE is a typed fault with no env fallback", (reason, arrange) => {
    process.env.GITEA_TOKEN_FILE = file
    process.env.GITEA_TOKEN = CANARY
    arrange()
    let err: unknown
    try {
      getGiteaToken()
    } catch (e) {
      err = e
    }
    expect(err).toBeInstanceOf(GiteaCredentialError)
    expect((err as GiteaCredentialError).reason).toBe(reason)
    expect((err as Error).message).toContain("GITEA_TOKEN_FILE")
    expect((err as Error).message).not.toContain(CANARY)
  })

  it("production: an unreadable *_FILE is a typed fault with no env fallback", () => {
    process.env.ARGOCD_TOKEN_FILE = file
    process.env.ARGOCD_TOKEN = CANARY
    writeFileSync(file, "x")
    chmodSync(file, 0o000)
    // root ignores file modes; the other failure on a path that exists is a directory read (EISDIR).
    const target = process.getuid?.() === 0 ? dir : file
    process.env.ARGOCD_TOKEN_FILE = target
    let err: unknown
    try {
      getArgoToken()
    } catch (e) {
      err = e
    }
    expect(err).toBeInstanceOf(ArgoCDCredentialError)
    expect((err as ArgoCDCredentialError).reason).toBe("unreadable")
    expect((err as Error).message).not.toContain(CANARY)
  })

  it("non-production: a faulty *_FILE falls back to env", () => {
    setEnv("NODE_ENV", "development")
    process.env.GITEA_TOKEN_FILE = file
    process.env.GITEA_TOKEN = "dev-env"
    expect(getGiteaToken()).toBe("dev-env")
  })

  it("never puts the file content in a fault message", () => {
    process.env.GITEA_TOKEN_FILE = file
    writeFileSync(file, CANARY)
    expect(readProviderSecret("GITEA_TOKEN")).toEqual({ value: CANARY }) // read once, now cached
    // Force a fault on a file that really held the canary. Root ignores modes, so truncate instead.
    if (process.getuid?.() === 0) writeFileSync(file, "")
    else chmodSync(file, 0o000)
    const future = new Date(Date.now() + 5000)
    try {
      utimesSync(file, future, future) // new stamp: the cache cannot answer for the faulted file
    } catch {
      /* mode 000 still allows utimes for the owner; nothing to do otherwise */
    }
    const r = readProviderSecret("GITEA_TOKEN")
    expect("fault" in r).toBe(true)
    expect("fault" in r && r.message).toContain("GITEA_TOKEN_FILE")
    expect("fault" in r && r.message).not.toContain(CANARY)
  })

  it("trims env and file values alike", () => {
    process.env.GITEA_TOKEN = "  env-token\n"
    expect(readProviderSecret("GITEA_TOKEN")).toEqual({ value: "env-token" })
    process.env.GITEA_TOKEN_FILE = file
    writeFileSync(file, "file-token\n")
    expect(readProviderSecret("GITEA_TOKEN")).toEqual({ value: "file-token" })
  })

  it("isGiteaConfigured follows the file, not just env", () => {
    process.env.GITEA_URL = "https://gitea.example"
    process.env.GITEA_TOKEN_FILE = file
    expect(isGiteaConfigured()).toBe(false)
    writeFileSync(file, "t")
    expect(isGiteaConfigured()).toBe(true)
  })

  it("invalidate re-reads a file whose stamp did not change (the 401 path)", () => {
    process.env.GITEA_TOKEN_FILE = file
    writeFileSync(file, "aaaa")
    utimesSync(file, 1_700_000_000, 1_700_000_000)
    expect(getGiteaToken()).toBe("aaaa")
    writeFileSync(file, "bbbb")
    utimesSync(file, 1_700_000_000, 1_700_000_000) // same size, same mtime, same inode
    expect(getGiteaToken()).toBe("aaaa") // cached: nothing signals the change
    invalidateProviderSecret("GITEA_TOKEN")
    expect(getGiteaToken()).toBe("bbbb")
  })

  describe("401 from the provider drops the cached credential", () => {
    // Same-stamp rewrite: only an explicit invalidation can make the second call see "bbbb".
    function rewriteSameStamp(path: string) {
      writeFileSync(path, "bbbb")
      utimesSync(path, 1_700_000_000, 1_700_000_000)
    }

    it("APISIX read key", async () => {
      vi.mocked(cacheGet).mockResolvedValue(null)
      vi.mocked(cacheSet).mockResolvedValue(undefined as never)
      process.env.APISIX_ADMIN_URL = "http://apisix-admin.local:9180"
      process.env.APISIX_API_KEY_READONLY_FILE = file
      writeFileSync(file, "aaaa")
      utimesSync(file, 1_700_000_000, 1_700_000_000)
      const mockFetch = vi.fn()
      global.fetch = mockFetch
      mockFetch.mockResolvedValueOnce(new Response("{}", { status: 401 }))
      await expect(getRoutes()).rejects.toThrow()
      expect(mockFetch.mock.calls[0][1].headers["X-API-KEY"]).toBe("aaaa")
      rewriteSameStamp(file)
      mockFetch.mockResolvedValueOnce(new Response(JSON.stringify({ list: [] }), { status: 200, headers: { "content-type": "application/json" } }))
      await getRoutes()
      expect(mockFetch.mock.calls[1][1].headers["X-API-KEY"]).toBe("bbbb")
    })

    it("Keycloak admin client secret", async () => {
      const idFile = join(dir, "id")
      process.env.KEYCLOAK_ADMIN_CLIENT_ID_FILE = idFile
      process.env.KEYCLOAK_ADMIN_CLIENT_SECRET_FILE = file
      process.env.KEYCLOAK_INTERNAL_URL = "http://keycloak.local:8080"
      writeFileSync(idFile, "client")
      writeFileSync(file, "aaaa")
      utimesSync(file, 1_700_000_000, 1_700_000_000)
      const mockFetch = vi.fn()
      global.fetch = mockFetch
      mockFetch.mockResolvedValueOnce(new Response("{}", { status: 401 }))
      await expect(getKeycloakAdminToken(true)).rejects.toMatchObject({ reason: "rejected" })
      expect(String(mockFetch.mock.calls[0][1].body)).toContain("client_secret=aaaa")
      rewriteSameStamp(file)
      mockFetch.mockResolvedValueOnce(new Response(JSON.stringify({ access_token: "t", expires_in: 60 }), { status: 200, headers: { "content-type": "application/json" } }))
      await expect(getKeycloakAdminToken(true)).resolves.toBe("t")
      expect(String(mockFetch.mock.calls[1][1].body)).toContain("client_secret=bbbb")
    })
  })

  it("Keycloak: a missing secret file is a typed fault, not an env fallback", async () => {
    process.env.KEYCLOAK_ADMIN_CLIENT_ID = "client"
    process.env.KEYCLOAK_ADMIN_CLIENT_SECRET = CANARY
    process.env.KEYCLOAK_ADMIN_CLIENT_SECRET_FILE = file
    const mockFetch = vi.fn()
    global.fetch = mockFetch
    const err = await getKeycloakAdminToken(true).catch((e) => e)
    expect(err).toBeInstanceOf(KeycloakCredentialError)
    expect(err.reason).toBe("missing")
    expect(err.message).not.toContain(CANARY)
    expect(mockFetch).not.toHaveBeenCalled()
  })

  it("APISIX: an empty key file is a typed fault, not an env fallback", async () => {
    process.env.APISIX_ADMIN_URL = "http://apisix-admin.local:9180"
    process.env.APISIX_API_KEY_READONLY = CANARY
    process.env.APISIX_API_KEY_READONLY_FILE = file
    writeFileSync(file, "")
    vi.mocked(cacheGet).mockResolvedValue(null)
    const err = await getRoutes().catch((e) => e)
    expect(err).toBeInstanceOf(ApisixCredentialError)
    expect(err.reason).toBe("empty")
    expect(err.message).not.toContain(CANARY)
  })
})
