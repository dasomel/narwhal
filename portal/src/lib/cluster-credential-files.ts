/**
 * File-mounted cluster credential refs (360-S2).
 *
 * D-CRED-FILES: a registry entry may reference its token and CA bundle as files
 * (`credentialRef.tokenFile` / `caFile`) instead of env vars, so rotation is a
 * secret remount, not a Portal restart. Files are re-read on every request (they
 * are a few KB; no cache means no stale-token window).
 *
 * D-CRED-ROOT: every ref path must sit under one allowed mount root
 * (NARWHAL_CLUSTER_CREDENTIAL_ROOT, default /var/run/narwhal/clusters). A path is
 * rejected when it is relative, contains a `..` segment, or lies outside the root
 * lexically (syntax check, done at registry load/registration); at read time the
 * REAL path (symlinks resolved) must also lie under the REAL root, so a symlink
 * inside the mount cannot point at e.g. the primary SA token. Reason: clusters.json
 * is operator-declared but a path is still an arbitrary-file-read primitive. Cost:
 * symlinks that stay inside the root (Kubernetes `..data` secret mounts) work;
 * ones that leave it do not. Escape hatch: point the root env var at a different
 * mount; there is deliberately no "disable".
 *
 * D-CRED-ROOT-SANE (360-S2 review): the root itself must be absolute and at least two
 * path segments deep, so NARWHAL_CLUSTER_CREDENTIAL_ROOT=/ (or /etc-style shallow roots)
 * cannot turn containment into "anywhere". Fail closed with a CredentialPathError.
 *
 * D-CRED-READ (360-S2 review): the file is opened (O_NONBLOCK so a FIFO cannot hang the
 * open, O_NOFOLLOW so the final component cannot be swapped for a symlink after realpath)
 * and the read goes through that fd after fstat proves a regular file within the size cap
 * (64 KiB token, 256 KiB CA bundle). Residual: a parent directory swapped between realpath
 * and open is not detectable without openat2; the mount is operator-owned, so accepted.
 */
import { closeSync, constants, fstatSync, openSync, readFileSync, realpathSync } from "fs"
import { isAbsolute, resolve, sep } from "path"

const DEFAULT_ROOT = "/var/run/narwhal/clusters"

export class CredentialPathError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "CredentialPathError"
  }
}

const MAX_TOKEN_BYTES = 64 * 1024
const MAX_CA_BYTES = 256 * 1024

export function credentialRoot(): string {
  const configured = process.env.NARWHAL_CLUSTER_CREDENTIAL_ROOT || DEFAULT_ROOT
  if (!isAbsolute(configured)) {
    throw new CredentialPathError("NARWHAL_CLUSTER_CREDENTIAL_ROOT must be an absolute path")
  }
  const root = resolve(configured)
  if (root.split(sep).filter(Boolean).length < 2) {
    throw new CredentialPathError("NARWHAL_CLUSTER_CREDENTIAL_ROOT must be at least two path segments deep")
  }
  return root
}

function isUnder(path: string, root: string): boolean {
  return path === root || path.startsWith(root.endsWith(sep) ? root : root + sep)
}

/** Lexical check only (no IO): absolute, no `..` segment, inside the root. Returns the normalized path. */
export function assertCredentialPathSyntax(path: string): string {
  if (typeof path !== "string" || path.length === 0 || path.includes("\0")) {
    throw new CredentialPathError("credential path must be a non-empty string")
  }
  if (!isAbsolute(path)) throw new CredentialPathError("credential path must be absolute")
  if (path.split(/[\\/]+/).includes("..")) throw new CredentialPathError("credential path must not contain '..'")
  const normalized = resolve(path)
  if (!isUnder(normalized, credentialRoot())) {
    throw new CredentialPathError("credential path is outside the allowed credential root")
  }
  return normalized
}

/** Reads a credential file after the lexical check, a symlink-resolved containment check and an fd-based regular-file/size check. */
export function readCredentialFile(path: string, kind: "token" | "ca" = "token"): string {
  const normalized = assertCredentialPathSyntax(path)
  const cap = kind === "ca" ? MAX_CA_BYTES : MAX_TOKEN_BYTES
  let realFile: string
  let realRoot: string
  try {
    realFile = realpathSync(normalized)
    realRoot = realpathSync(credentialRoot())
  } catch (err) {
    if (err instanceof CredentialPathError) throw err
    throw new CredentialPathError("credential file is not readable")
  }
  if (!isUnder(realFile, realRoot)) {
    throw new CredentialPathError("credential path resolves outside the allowed credential root")
  }
  let fd: number
  try {
    fd = openSync(realFile, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW)
  } catch {
    throw new CredentialPathError("credential file is not readable")
  }
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) throw new CredentialPathError("credential path is not a regular file")
    if (st.size > cap) throw new CredentialPathError(`credential file exceeds the ${cap / 1024} KiB limit`)
    const content = readFileSync(fd, "utf8")
    if (Buffer.byteLength(content) > cap) throw new CredentialPathError(`credential file exceeds the ${cap / 1024} KiB limit`)
    return content
  } catch (err) {
    if (err instanceof CredentialPathError) throw err
    throw new CredentialPathError("credential file is not readable")
  } finally {
    closeSync(fd)
  }
}
