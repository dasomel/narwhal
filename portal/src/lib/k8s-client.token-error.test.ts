import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

// #382: with no projected token file in production, k8s-token throws K8sTokenError
// BEFORE any request is made. The caller mappers must report the credential
// state, not the generic "error" branch meant for upstream outages.
vi.mock("./config", () => ({ getK8sApiServer: () => "https://k8s.mock", isProduction: () => true }))
vi.mock("./valkey", () => ({ cacheGet: vi.fn(), cacheSet: vi.fn(), cacheDel: vi.fn() }))

describe("K8sTokenError reaches the credential state in caller mappers", () => {
  const originalEnv = { ...process.env }
  let dir: string

  beforeEach(() => {
    vi.resetModules()
    dir = mkdtempSync(join(tmpdir(), "k8s-token-error-test-"))
    process.env = { ...originalEnv, K8S_SA_TOKEN_FILE: join(dir, "missing"), K8S_SA_TOKEN: "ignored-static-sentinel" }
    vi.spyOn(console, "warn").mockImplementation(() => undefined)
  })

  afterEach(() => {
    process.env = originalEnv
    rmSync(dir, { recursive: true, force: true })
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it("KISA reads report forbidden, not error, and never call the API", async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal("fetch", fetchMock)
    const { getKisaPeerAuthentications } = await import("./k8s-client")

    const result = await getKisaPeerAuthentications()
    expect(result.status).toBe("forbidden")
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it("OSS inventory resources report no-permission, not error", async () => {
    vi.stubGlobal("fetch", vi.fn())
    const { getOssClusterInventory } = await import("./k8s-client")

    const inventory = await getOssClusterInventory()
    expect(inventory.serverVersion.status).toBe("no-permission")
  })
})
