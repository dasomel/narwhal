// D-1180-SCORECARD-REASON: a failed read throws, so it is never taken for an answer. Only a
// failure of the rules ConfigMap is named as one.
export type ScorecardReadError = Error & { rulesMissing?: boolean }

export async function readScorecard<T>(res: Response): Promise<T> {
  if (res.ok) return res.json() as Promise<T>
  const body = (await res.json().catch(() => null)) as { source?: string; message?: string } | null
  throw Object.assign(new Error(String(res.status)), {
    rulesMissing: body?.source === "configmap" && body.message?.includes("ConfigMap"),
  })
}
