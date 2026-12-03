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
 */
import { readFileSync, realpathSync } from "fs"
import { isAbsolute, resolve, sep } from "path"

const DEFAULT_ROOT = "/var/run/narwhal/clusters"

export class CredentialPathError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "CredentialPathError"
  }
}

export function credentialRoot(): string {
  return resolve(process.env.NARWHAL_CLUSTER_CREDENTIAL_ROOT || DEFAULT_ROOT)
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

/** Reads a credential file after the lexical check plus a symlink-resolved containment check. */
export function readCredentialFile(path: string): string {
  const normalized = assertCredentialPathSyntax(path)
  let realFile: string
  let realRoot: string
  try {
    realFile = realpathSync(normalized)
    realRoot = realpathSync(credentialRoot())
  } catch {
    throw new CredentialPathError("credential file is not readable")
  }
  if (!isUnder(realFile, realRoot)) {
    throw new CredentialPathError("credential path resolves outside the allowed credential root")
  }
  try {
    return readFileSync(realFile, "utf8")
  } catch {
    throw new CredentialPathError("credential file is not readable")
  }
}
