import { describe, expect, it } from "vitest"
import { readScorecard } from "./scorecard-fetch"

describe("readScorecard", () => {
  const reason = (body: unknown) => readScorecard(Response.json(body, { status: 503 })).catch((e) => e.rulesMissing)

  it("flags only a ConfigMap failure", async () => {
    expect(await reason({ source: "configmap", message: "Scorecard rules ConfigMap not found" })).toBe(true)
    expect(await reason({ error: "ArgoCD unavailable", reason: "timeout" })).toBeFalsy()
    expect(await reason({ error: "Your namespaces could not be read", reason: "namespaces_unread" })).toBeFalsy()
  })

  it("returns the answer of a successful read", async () => {
    expect(await readScorecard(Response.json({ score: 1 }))).toEqual({ score: 1 })
  })
})
