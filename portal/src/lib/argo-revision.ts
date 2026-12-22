// Client-safe: imported by catalog components as well as API routes.

/** Argo CD sends `revision` for a single-source app and `revisions` for a multi-source one. */
export interface ArgoRevisionFields {
  revision?: string
  revisions?: string[]
}

/** An Argo CD history revision is a commit only if it looks like a git SHA; Helm chart versions (86.2.3, v1.20.2) are not. */
export const isGitSha = (revision: string): boolean => /^[0-9a-f]{7,40}$/i.test(revision)

/** Display label for the recorded revision(s); `short` cuts git SHAs to 7 and leaves other revisions whole. */
export function revisionLabel(entry: ArgoRevisionFields, { short = false } = {}): string | undefined {
  const revisions = entry.revision ? [entry.revision] : (entry.revisions ?? []).filter(Boolean)
  return revisions.map((r) => (short && isGitSha(r) ? r.slice(0, 7) : r)).join(", ") || undefined
}

/** Short label of what an app is at: its sync revision(s), else those of the last history entry. */
export function appRevisionLabel(status: {
  sync: ArgoRevisionFields
  history?: ArgoRevisionFields[]
}): string | null {
  const last = status.history?.at(-1)
  return revisionLabel(status.sync, { short: true }) ?? (last && revisionLabel(last, { short: true })) ?? null
}
