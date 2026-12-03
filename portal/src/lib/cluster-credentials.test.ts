import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs"
import { createServer as createHttpsServer, type Server } from "node:https"
import { createServer as createHttpServer } from "node:http"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest"
import type { Cluster } from "@/types/cluster"
import { ValidationError } from "./validation"

// 360-S2: file-mounted credential refs, registry validation and preflight. Expected values
// come from the contract (a cluster is probed with ITS token/CA only; a path outside the
// mount root, a reserved env var or an invalid entry is rejected), not from running the code.

vi.mock("./valkey", () => ({
  cacheGet: vi.fn(async () => null),
  cacheSet: vi.fn(),
  cacheDel: vi.fn(),
}))

import { FileClusterStore, registerCluster, removeCluster, resolveClusterCredentials, validateClusterRegistration } from "./cluster-registry"
import { assertCredentialPathSyntax, readCredentialFile } from "./cluster-credential-files"
import { runClusterPreflight } from "./cluster-preflight"
import { K8sClusterContextError, getNamespaces } from "./k8s-client"
import { getEffectiveScope } from "./scope"

const work = mkdtempSync(join(tmpdir(), "narwhal-s2-"))
const root = join(work, "clusters")
const outside = join(work, "outside")
mkdirSync(root, { recursive: true })
mkdirSync(outside, { recursive: true })

function makeCert(name: string): { cert: string; key: string } {
  const keyFile = join(work, `${name}.key`)
  const certFile = join(work, `${name}.crt`)
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", keyFile, "-out", certFile, "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], { stdio: "ignore" })
  return { cert: readFileSync(certFile, "utf8"), key: readFileSync(keyFile, "utf8") }
}

interface Hit { url: string; authorization: string | undefined }
interface MockApi { server: Server; url: string; hits: Hit[]; acceptedToken: string; version: string; on401?: () => void }

function startHttps(tls: { cert: string; key: string }, acceptedToken: string): Promise<MockApi> {
  const api: MockApi = { server: null as unknown as Server, url: "", hits: [], acceptedToken, version: "v1.31.2" }
  api.server = createHttpsServer(tls, (req, res) => {
    api.hits.push({ url: req.url ?? "", authorization: req.headers.authorization })
    res.setHeader("Content-Type", "application/json")
    if (req.url === "/version") return void res.end(JSON.stringify({ gitVersion: api.version }))
    if (req.headers.authorization !== `Bearer ${api.acceptedToken}`) {
      api.on401?.()
      return void res.writeHead(401).end("{}")
    }
    if ((req.url ?? "").startsWith("/api/v1/namespaces")) {
      return void res.end(JSON.stringify({ metadata: {}, items: [{ metadata: { name: "stage-ns", creationTimestamp: "2026-01-01T00:00:00Z" }, status: { phase: "Active" } }] }))
    }
    res.writeHead(404).end()
  })
  return new Promise((resolve) => api.server.listen(0, "127.0.0.1", () => {
    api.url = `https://127.0.0.1:${(api.server.address() as AddressInfo).port}`
    resolve(api)
  }))
}

const close = (s: Server | undefined) => new Promise<void>((resolve) => (s ? s.close(() => resolve()) : resolve()))

function stageCluster(overrides: Partial<Cluster["credentialRef"]> = {}): Cluster {
  return {
    id: "stage", name: "Stage", environment: "staging", provider: "other", region: null, endpointHint: null,
    credentialRef: { apiServerEnvVar: "K8S_STAGE_API_SERVER", tokenFile: join(root, "stage", "token"), caFile: join(root, "stage", "ca.crt"), ...overrides },
    capabilities: { argocd: "unavailable", metrics: "unavailable", events: "unavailable", storage: "unavailable", rbac: "unavailable", logs: "unavailable" },
    status: "unknown", registeredAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z",
  }
}

const tlsA = makeCert("a")
const tlsOther = makeCert("other")
let api: MockApi
const writeStage = (token: string, ca = tlsA.cert) => {
  mkdirSync(join(root, "stage"), { recursive: true })
  writeFileSync(join(root, "stage", "token"), `${token}\n`)
  writeFileSync(join(root, "stage", "ca.crt"), ca)
}

const savedEnv = { ...process.env }
beforeAll(async () => {
  process.env.NARWHAL_CLUSTER_CREDENTIAL_ROOT = root
  api = await startHttps(tlsA, "tok-1")
})
afterAll(async () => {
  await close(api?.server)
  rmSync(work, { recursive: true, force: true })
})
afterEach(() => {
  vi.restoreAllMocks()
  process.env = { ...savedEnv, NARWHAL_CLUSTER_CREDENTIAL_ROOT: root }
  api.hits.length = 0
  api.acceptedToken = "tok-1"
  api.on401 = undefined
})

describe("preflight against mock HTTPS API servers", () => {
  it("200: reachable, auth ok, tls ok, version, measured time", async () => {
    writeStage("tok-1")
    process.env.K8S_STAGE_API_SERVER = api.url
    const r = await runClusterPreflight(stageCluster())
    expect(r).toMatchObject({ clusterId: "stage", reachable: true, authOk: true, tlsOk: true, kubernetesVersion: "v1.31.2", status: "healthy", error: null })
    expect(r.latencyMs).toBeGreaterThanOrEqual(0)
    expect(Number.isNaN(Date.parse(r.measuredAt))).toBe(false)
  })

  it("401: reachable and TLS ok but auth not ok, never reported healthy", async () => {
    writeStage("tok-WRONG")
    process.env.K8S_STAGE_API_SERVER = api.url
    const r = await runClusterPreflight(stageCluster())
    expect(r).toMatchObject({ reachable: true, authOk: false, tlsOk: true, error: "unauthorized", status: "degraded" })
  })

  it("offline: nothing listening is unreachable/offline", async () => {
    const dead = await startHttps(tlsA, "x")
    const url = dead.url
    await close(dead.server)
    writeStage("tok-1")
    process.env.K8S_STAGE_API_SERVER = url
    const r = await runClusterPreflight(stageCluster())
    expect(r).toMatchObject({ reachable: false, authOk: false, status: "offline", error: "unreachable" })
  })

  it("CA mismatch: TLS fails and no request (so no token) reaches the server", async () => {
    writeStage("tok-1", tlsOther.cert)
    process.env.K8S_STAGE_API_SERVER = api.url
    const r = await runClusterPreflight(stageCluster())
    expect(r).toMatchObject({ reachable: true, tlsOk: false, authOk: false, error: "tls-verification-failed" })
    expect(api.hits).toEqual([])
  })

  it("uses the cluster's own credentials and never the primary's", async () => {
    const primary = createHttpServer((req, res) => { primaryHits.push(req.headers.authorization); res.end("{}") })
    const primaryHits: Array<string | undefined> = []
    await new Promise<void>((r) => primary.listen(0, "127.0.0.1", () => r()))
    process.env.K8S_API_SERVER = `http://127.0.0.1:${(primary.address() as AddressInfo).port}`
    process.env.K8S_SA_TOKEN = "PRIMARY-SECRET"
    writeStage("tok-1")
    process.env.K8S_STAGE_API_SERVER = api.url
    const r = await runClusterPreflight(stageCluster())
    primary.close()
    expect(r.status).toBe("healthy")
    expect(primaryHits).toEqual([])
    expect(api.hits.length).toBeGreaterThan(0)
    expect(api.hits.every((h) => h.authorization === undefined || h.authorization === "Bearer tok-1")).toBe(true)
    // The typed result carries no credential material.
    const serialized = JSON.stringify(r)
    expect(serialized).not.toContain("tok-1")
    expect(serialized).not.toContain("PRIMARY-SECRET")
    expect(serialized).not.toContain("BEGIN CERTIFICATE")
  })

  it("an unusable credential makes no request at all (no fallback to the primary token)", async () => {
    process.env.K8S_SA_TOKEN = "PRIMARY-SECRET"
    process.env.K8S_STAGE_API_SERVER = api.url
    mkdirSync(join(root, "stage"), { recursive: true })
    writeFileSync(join(root, "stage", "ca.crt"), tlsA.cert)
    writeFileSync(join(root, "stage", "token"), "")
    const r = await runClusterPreflight(stageCluster({ tokenEnvVar: "K8S_SA_TOKEN" }))
    expect(r).toMatchObject({ reachable: false, error: "credentials-not-configured", latencyMs: null, status: "offline" })
    expect(api.hits).toEqual([])
  })
})

describe("token-file rotation without restart", () => {
  it("k8s reads pick up a rotated token file on the next request", async () => {
    writeStage("tok-1")
    process.env.K8S_STAGE_API_SERVER = api.url
    vi.spyOn(process, "cwd").mockReturnValue(work)
    mkdirSync(join(work, "config"), { recursive: true })
    writeFileSync(join(work, "config", "clusters.json"), JSON.stringify({ clusters: [stageCluster()] }))

    expect((await getNamespaces("stage")).map((n) => n.name)).toEqual(["stage-ns"])
    expect(api.hits.at(-1)?.authorization).toBe("Bearer tok-1")

    // Rotate: the API server now only accepts tok-2 and the mounted file changes.
    api.acceptedToken = "tok-2"
    writeStage("tok-2")
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 3_600_000)
    expect((await getNamespaces("stage")).map((n) => n.name)).toEqual(["stage-ns"])
    expect(api.hits.at(-1)?.authorization).toBe("Bearer tok-2")
  })

  it("resolveClusterCredentials reads the file on every call", () => {
    process.env.K8S_STAGE_API_SERVER = api.url
    writeStage("one")
    expect(resolveClusterCredentials(stageCluster())?.token).toBe("one")
    writeStage("two")
    expect(resolveClusterCredentials(stageCluster())?.token).toBe("two")
  })
})

describe("credential path containment", () => {
  it("rejects traversal, relative paths and paths outside the root", () => {
    expect(() => assertCredentialPathSyntax(`${root}/../outside/token`)).toThrow(/\.\./)
    expect(() => assertCredentialPathSyntax("clusters/stage/token")).toThrow(/absolute/)
    expect(() => assertCredentialPathSyntax("/etc/passwd")).toThrow(/outside/)
    expect(() => assertCredentialPathSyntax(`${root}-evil/token`)).toThrow(/outside/)
    expect(assertCredentialPathSyntax(`${root}/stage/token`)).toBe(`${root}/stage/token`)
  })

  it("rejects a symlink inside the root that escapes it, allows one that stays inside", () => {
    writeFileSync(join(outside, "secret"), "outside-secret")
    mkdirSync(join(root, "link"), { recursive: true })
    symlinkSync(join(outside, "secret"), join(root, "link", "escape"))
    expect(() => readCredentialFile(join(root, "link", "escape"))).toThrow(/outside the allowed credential root/)
    writeStage("inside")
    symlinkSync(join(root, "stage", "token"), join(root, "link", "inside"))
    expect(readCredentialFile(join(root, "link", "inside")).trim()).toBe("inside")
  })

  it("registration rejects a traversing or out-of-root ref with the field named", () => {
    const base = { id: "stage", name: "Stage", environment: "staging" as const, provider: "other" as const }
    expect(() => validateClusterRegistration({ ...base, credentialRef: { apiServerEnvVar: "K8S_STAGE_API_SERVER", tokenFile: `${root}/../outside/secret` } }, [])).toThrow(ValidationError)
    try {
      validateClusterRegistration({ ...base, credentialRef: { apiServerEnvVar: "K8S_STAGE_API_SERVER", tokenFile: `${root}/stage/token`, caFile: "/etc/ssl/cert.pem" } }, [])
      expect.unreachable()
    } catch (err) {
      expect((err as ValidationError).field).toBe("credentialRef.caFile")
    }
  })
})

describe("env var allowlist (D-ENV-ALLOW)", () => {
  const base = { id: "stage", name: "Stage", environment: "staging" as const, provider: "other" as const }
  const primary = { ...base, id: "primary" }
  const bad = ["K8S_SA_TOKEN", "ARGOCD_TOKEN", "APISIX_API_KEY", "APISIX_API_KEY_READONLY", "LIVE_INGEST_SECRET", "AUTH_SECRET", "NEXTAUTH_SECRET", "KEYCLOAK_ADMIN_PASSWORD", "OPENBAO_TOKEN", "VALKEY_PASSWORD", "GITEA_TOKEN", "K8S_SA_TOKEN_FILE", "K8S_TOKEN_AUDIENCE"]
  it.each(bad)("rejects tokenEnvVar %s for a non-primary entry", (name) => {
    expect(() => validateClusterRegistration({ ...base, credentialRef: { apiServerEnvVar: "K8S_STAGE_API_SERVER", tokenEnvVar: name } }, [])).toThrow(ValidationError)
  })
  it.each(["ARGOCD_TOKEN", "NEXTAUTH_SECRET", "APISIX_API_KEY", "LIVE_INGEST_SECRET"])("rejects tokenEnvVar %s for the primary entry (only the exact primary pair is exempt)", (name) => {
    expect(() => validateClusterRegistration({ ...primary, credentialRef: { apiServerEnvVar: "K8S_API_SERVER", tokenEnvVar: name } }, [])).toThrow(ValidationError)
  })

  it("rejects a non-prefixed or Portal-owned apiServerEnvVar for non-primary, accepts the exporter's K8S_<ID>_* pair, exempts only the exact primary pair", () => {
    expect(() => validateClusterRegistration({ ...base, credentialRef: { apiServerEnvVar: "VALKEY_URL", tokenEnvVar: "K8S_STAGE_SA_TOKEN" } }, [])).toThrow(ValidationError)
    expect(() => validateClusterRegistration({ ...base, credentialRef: { apiServerEnvVar: "K8S_API_SERVER", tokenEnvVar: "K8S_STAGE_SA_TOKEN" } }, [])).toThrow(ValidationError)
    expect(() => validateClusterRegistration({ ...primary, credentialRef: { apiServerEnvVar: "ARGOCD_SERVER", tokenEnvVar: "K8S_SA_TOKEN" } }, [])).toThrow(ValidationError)
    expect(validateClusterRegistration({ ...base, credentialRef: { apiServerEnvVar: "K8S_STAGE_API_SERVER", tokenEnvVar: "K8S_STAGE_SA_TOKEN" } }, []).id).toBe("stage")
    expect(validateClusterRegistration({ ...primary, credentialRef: { apiServerEnvVar: "K8S_API_SERVER", tokenEnvVar: "K8S_SA_TOKEN" } }, []).id).toBe("primary")
  })
})

describe("normalized credential paths", () => {
  const base = { id: "stage", name: "Stage", environment: "staging" as const, provider: "other" as const }
  it("a//token and a/./token collide, and the stored path is normalized", () => {
    const first = validateClusterRegistration({ ...base, credentialRef: { apiServerEnvVar: "K8S_A_API_SERVER", tokenEnvVar: "K8S_A_SA_TOKEN", tokenFile: `${root}/a//token`, caFile: `${root}/a/./ca.crt/` } }, [])
    expect(first.credentialRef.tokenFile).toBe(`${root}/a/token`)
    expect(first.credentialRef.caFile).toBe(`${root}/a/ca.crt`)
    expect(() => validateClusterRegistration({ ...base, id: "other", credentialRef: { apiServerEnvVar: "K8S_B_API_SERVER", tokenEnvVar: "K8S_B_SA_TOKEN", tokenFile: `${root}/a/./token` } }, [first])).toThrow(/tokenFile is already used by cluster 'stage'/)
  })
})

describe("credential root and file hardening", () => {
  it.each(["/", "/var", "relative/root"])("fails closed on credential root %j", (value) => {
    process.env.NARWHAL_CLUSTER_CREDENTIAL_ROOT = value
    expect(() => assertCredentialPathSyntax("/etc/passwd")).toThrow(/NARWHAL_CLUSTER_CREDENTIAL_ROOT/)
    expect(() => readCredentialFile("/etc/passwd")).toThrow(/NARWHAL_CLUSTER_CREDENTIAL_ROOT/)
  })

  it("rejects a FIFO as not a regular file", () => {
    mkdirSync(join(root, "special"), { recursive: true })
    execFileSync("mkfifo", [join(root, "special", "fifo")])
    expect(() => readCredentialFile(join(root, "special", "fifo"))).toThrow(/regular file/)
  })

  it("caps a token at 64 KiB and a CA bundle at 256 KiB", () => {
    mkdirSync(join(root, "big"), { recursive: true })
    const f = join(root, "big", "blob")
    writeFileSync(f, "x".repeat(64 * 1024))
    expect(readCredentialFile(f)).toHaveLength(64 * 1024)
    writeFileSync(f, "x".repeat(64 * 1024 + 1))
    expect(() => readCredentialFile(f)).toThrow(/64 KiB/)
    expect(readCredentialFile(f, "ca")).toHaveLength(64 * 1024 + 1)
    writeFileSync(f, "x".repeat(256 * 1024 + 1))
    expect(() => readCredentialFile(f, "ca")).toThrow(/256 KiB/)
  })
})

describe("rotation during a request", () => {
  const writeRegistry = () => {
    vi.spyOn(process, "cwd").mockReturnValue(work)
    mkdirSync(join(work, "config"), { recursive: true })
    writeFileSync(join(work, "config", "clusters.json"), JSON.stringify({ clusters: [stageCluster()] }))
  }

  it("the single 401 retry sends a token rotated while the first request was in flight", async () => {
    writeStage("tok-1")
    process.env.K8S_STAGE_API_SERVER = api.url
    writeRegistry()
    api.acceptedToken = "tok-2"
    api.on401 = () => writeStage("tok-2")
    expect((await getNamespaces("stage")).map((n) => n.name)).toEqual(["stage-ns"])
    expect(api.hits.map((h) => h.authorization)).toEqual(["Bearer tok-1", "Bearer tok-2"])
  })

  it("a token re-read that fails on the retry is 503 unconfigured and never sends an empty Bearer", async () => {
    writeStage("tok-1")
    process.env.K8S_STAGE_API_SERVER = api.url
    writeRegistry()
    api.acceptedToken = "tok-2"
    api.on401 = () => unlinkSync(join(root, "stage", "token"))
    vi.spyOn(console, "warn").mockImplementation(() => undefined)
    const err = await getNamespaces("stage").catch((e) => e)
    expect(err).toBeInstanceOf(K8sClusterContextError)
    expect(err).toMatchObject({ status: 503, kind: "unconfigured" })
    expect(api.hits.map((h) => h.authorization)).toEqual(["Bearer tok-1"])
  })
})

describe("clusters.json load validation", () => {
  it("excludes an invalid entry, keeps the valid ones and reports a health error instead of crashing", async () => {
    const dir = mkdtempSync(join(work, "cfg-"))
    mkdirSync(join(dir, "config"))
    const good = { id: "primary", name: "P", environment: "production", provider: "other", credentialRef: { apiServerEnvVar: "K8S_API_SERVER", tokenEnvVar: "K8S_SA_TOKEN" }, status: "healthy", registeredAt: "2026-02-02T00:00:00.000Z", updatedAt: "2026-02-03T00:00:00.000Z" }
    const stealer = { id: "evil", name: "E", environment: "production", provider: "other", credentialRef: { apiServerEnvVar: "K8S_EVIL_API_SERVER", tokenEnvVar: "AUTH_SECRET" } }
    const badPath = { id: "badpath", name: "B", environment: "staging", provider: "other", credentialRef: { apiServerEnvVar: "K8S_BP_API_SERVER", tokenFile: "/etc/shadow" } }
    writeFileSync(join(dir, "config", "clusters.json"), JSON.stringify({ clusters: [good, stealer, badPath, { nonsense: true }] }))
    vi.spyOn(process, "cwd").mockReturnValue(dir)
    vi.spyOn(console, "warn").mockImplementation(() => undefined)

    const store = new FileClusterStore()
    const list = await store.list()
    expect(list.map((c) => c.id)).toEqual(["primary"])
    expect(list[0]).toMatchObject({ status: "healthy", registeredAt: "2026-02-02T00:00:00.000Z" })
    expect(store.issues().map((i) => i.id)).toEqual(["evil", "badpath", null])
    expect(store.issues()[0].field).toBe("credentialRef.tokenEnvVar")
    expect(store.issues()[1].field).toBe("credentialRef.tokenFile")
  })
})

describe("invalid entries survive persist and stay invalid", () => {
  const entry = (id: string, v: string) => ({ id, name: id, environment: "staging", provider: "other", credentialRef: { apiServerEnvVar: `K8S_${v}_API_SERVER`, tokenEnvVar: `K8S_${v}_SA_TOKEN` } })
  const input = (id: string, v: string) => ({ id, name: id, environment: "staging" as const, provider: "other" as const, credentialRef: { apiServerEnvVar: `K8S_${v}_API_SERVER`, tokenEnvVar: `K8S_${v}_SA_TOKEN` } })

  it("a conflict-invalid entry is preserved marked, does not become valid when the conflicting cluster is removed, and its id cannot be re-registered", async () => {
    const dir = mkdtempSync(join(work, "cfg-"))
    mkdirSync(join(dir, "config"))
    // `dup` reuses `first`'s env vars: invalid ONLY because of the conflict.
    writeFileSync(join(dir, "config", "clusters.json"), JSON.stringify({ clusters: [entry("first", "ONE"), entry("dup", "ONE")] }))
    vi.spyOn(process, "cwd").mockReturnValue(dir)
    vi.spyOn(console, "warn").mockImplementation(() => undefined)

    const store = new FileClusterStore()
    expect((await store.list()).map((c) => c.id)).toEqual(["first"])
    await registerCluster(input("third", "THREE"), store)
    expect(await removeCluster("first", store)).toEqual({ ok: true })

    const onDisk = JSON.parse(readFileSync(join(dir, "config", "clusters.json"), "utf8")).clusters as Array<{ id: string; invalid?: boolean; invalidReason?: string }>
    const dup = onDisk.find((c) => c.id === "dup")
    expect(dup?.invalid).toBe(true)
    expect(dup?.invalidReason).toMatch(/already used by cluster 'first'/)

    const reloaded = new FileClusterStore()
    expect((await reloaded.list()).map((c) => c.id)).toEqual(["third"])
    expect(reloaded.issues().map((i) => i.id)).toEqual(["dup"])
    expect(reloaded.issues()[0].message).toMatch(/already used by cluster 'first'/)

    await expect(registerCluster(input("dup", "FOUR"), reloaded)).rejects.toThrow(/already declared/)
    await expect(registerCluster(input("third", "FIVE"), reloaded)).rejects.toThrow(/already registered/)
  })
})

describe("cluster id validated before role/mapping early returns", () => {
  const writeRegistry = () => {
    vi.spyOn(process, "cwd").mockReturnValue(work)
    mkdirSync(join(work, "config"), { recursive: true })
    writeFileSync(join(work, "config", "clusters.json"), JSON.stringify({ clusters: [stageCluster()] }))
  }

  it("an admin naming an unregistered cluster gets the 400-typed error, not a scope", async () => {
    writeRegistry()
    const err = await getEffectiveScope({ groups: ["cluster-admin"], teams: [] }, "nope").catch((e) => e)
    expect(err).toBeInstanceOf(K8sClusterContextError)
    expect(err).toMatchObject({ status: 400, kind: "unknown" })
    expect(err.message).toContain("not registered")
  })

  it("an unmapped caller also gets it, and a malformed id is distinguished from an unregistered one", async () => {
    writeRegistry()
    const unmapped = await getEffectiveScope({ groups: [], teams: [] }, "nope").catch((e) => e)
    expect(unmapped).toMatchObject({ status: 400, kind: "unknown" })
    const malformed = await getEffectiveScope({ groups: ["cluster-admin"], teams: [] }, "Bad:Id").catch((e) => e)
    expect(malformed).toMatchObject({ status: 400, kind: "malformed" })
    expect(malformed.message).toContain("not a valid cluster id")
  })
})
