/**
 * File-backed provider credentials (#382, D-382-9).
 *
 * Keycloak admin, Gitea, ArgoCD and APISIX credentials used to reach the portal
 * only as env from `envFrom: narwhal-portal-secrets`, so a rotated Secret needed
 * a pod restart (D-382-4). The Deployment now also mounts the Secret as a
 * read-only directory (no subPath, so kubelet keeps it fresh) and sets
 * `<VAR>_FILE` to the projected file. This helper reads that file and serves it
 * from cache until the file's mtime/size/inode changes, so a kubelet-synced
 * rotation takes effect on the next call without a restart.
 *
 * Without `<VAR>_FILE` the env var is returned unchanged (older manifests,
 * local dev, tests). In production a configured file that is missing, empty or
 * unreadable is a fault: the caller gets a typed fault and must NOT fall back
 * to the env value, which may be stale or absent by design (D-382-9). Outside
 * production the fault falls back to env as a dev convenience.
 *
 * Messages name only the variable and the path, never a value.
 */
import { readFileSync, statSync } from "fs"
import { isProduction } from "./config"

export type ProviderSecretFault = "missing" | "empty" | "unreadable"
export type ProviderSecret =
  | { value: string | undefined }
  | { fault: ProviderSecretFault; message: string }

interface CachedFile {
  stamp: string
  value: string
}

const cache = new Map<string, CachedFile>()

type FileRead = { ok: true; value: string } | { ok: false; reason: ProviderSecretFault }

function readFileCached(path: string): FileRead {
  try {
    const st = statSync(path)
    // kubelet swaps the ..data symlink atomically, so a rotation changes the
    // resolved file's inode and mtime; size covers a same-second rewrite.
    const stamp = `${st.ino}:${st.size}:${st.mtimeMs}`
    const hit = cache.get(path)
    if (hit && hit.stamp === stamp) return { ok: true, value: hit.value }
    const value = readFileSync(path, "utf8").trim()
    if (value.length === 0) {
      cache.delete(path)
      return { ok: false, reason: "empty" }
    }
    cache.set(path, { stamp, value })
    return { ok: true, value }
  } catch (err) {
    cache.delete(path)
    return { ok: false, reason: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" }
  }
}

/** Read per call (never captured at module load): `<name>_FILE` first, else env `<name>`. */
export function readProviderSecret(name: string): ProviderSecret {
  const path = process.env[`${name}_FILE`]
  // D-382-9: file and env values are both trimmed, so a trailing newline in either
  // source never reaches a header or a client_secret form field. Cost: a credential
  // with meaningful edge whitespace is not representable; none of the six has one.
  const env = process.env[name]?.trim()
  if (!path) return { value: env }
  const file = readFileCached(path)
  if (file.ok) return { value: file.value }
  if (!isProduction()) return { value: env }
  return { fault: file.reason, message: `${name}_FILE ${path} is ${file.reason}; ${name} env is not used as a fallback` }
}

/**
 * Drop the cached value so the next read goes back to the file. Call after the
 * provider answered 401: a rotated credential then takes effect immediately.
 */
export function invalidateProviderSecret(name: string): void {
  const path = process.env[`${name}_FILE`]
  if (path) cache.delete(path)
}
