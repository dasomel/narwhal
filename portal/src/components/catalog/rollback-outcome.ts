/** Server text for a rollback the user must act on (outcome "unknown" / "rejected"). */
export class RollbackOutcomeError extends Error {}

const MAX_BODY_CHARS = 16_384
const MAX_ERROR_CHARS = 300

async function readBody(res: Response): Promise<{ outcome?: unknown; error?: unknown; code?: unknown }> {
  try {
    const text = await res.text()
    if (text.length > MAX_BODY_CHARS) return {} // oversized body: never parse/render it
    return (JSON.parse(text) as object | null) ?? {}
  } catch {
    return {} // unreadable body -> generic
  }
}

/** #1117: the route's code for Argo CD refusing because automated sync is on. Leaves `res` readable. */
export class AutoSyncRefusedError extends Error {}

export async function isAutoSyncRefusal(res: Response): Promise<boolean> {
  const { outcome, code } = await readBody(res.clone())
  return outcome === "rejected" && code === "auto_sync_enabled"
}

/**
 * #47: reads a non-OK rollback response defensively (never throws) and returns the server's
 * `error` text only for outcome "unknown"/"rejected"; otherwise null (caller shows generic). Render as text.
 */
export async function rollbackErrorMessage(res: Response): Promise<string | null> {
  const { outcome, error } = await readBody(res)
  if ((outcome === "unknown" || outcome === "rejected") && typeof error === "string") {
    const msg = error.trim()
    if (msg) return msg.length > MAX_ERROR_CHARS ? `${msg.slice(0, MAX_ERROR_CHARS - 1)}…` : msg
  }
  return null
}
