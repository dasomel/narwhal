import { describe, expect, it } from "vitest"
import { isAutoSyncEnabled } from "./argo-sync-policy"

// #1117: mirrors Argo CD v3.6.7 SyncPolicy.IsAutomatedSyncEnabled().
describe("isAutoSyncEnabled", () => {
  it.each([
    [undefined, false],
    [{}, false],
    [{ automated: {} }, true],
    [{ automated: { enabled: true } }, true],
    [{ automated: { enabled: false } }, false],
  ])("%o -> %s", (policy, expected) => {
    expect(isAutoSyncEnabled(policy)).toBe(expected)
  })
})
