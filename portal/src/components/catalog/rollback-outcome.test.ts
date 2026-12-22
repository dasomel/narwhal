import { describe, expect, it } from "vitest"
import { isAutoSyncRefusal, rollbackErrorMessage } from "./rollback-outcome"

const res = (body: string, status = 502) => new Response(body, { status })

describe("rollbackErrorMessage (#47)", () => {
  it.each(["unknown", "rejected"])("shows the server text for outcome %s", async (outcome) => {
    const r = res(JSON.stringify({ outcome, error: "verify status before retrying" }))
    expect(await rollbackErrorMessage(r)).toBe("verify status before retrying")
  })
  it.each([
    ["other outcome", JSON.stringify({ outcome: "x", error: "secret" })],
    ["no outcome", JSON.stringify({ error: "boom" })],
    ["non-string error", JSON.stringify({ outcome: "unknown", error: 5 })],
    ["empty error", JSON.stringify({ outcome: "unknown", error: "" })],
    ["non-JSON", "<html>"],
    ["null", "null"],
    ["empty", ""],
  ])("falls back to the null for %s", async (_l, body) => {
    expect(await rollbackErrorMessage(res(body))).toBeNull()
  })
  it("truncates an oversized error", async () => {
    const out = await rollbackErrorMessage(res(JSON.stringify({ outcome: "unknown", error: "x".repeat(10_000) })))
    expect(out).toHaveLength(300)
    expect(out?.endsWith("…")).toBe(true)
  })
  it("trims and leaves a normal message unchanged", async () => {
    expect(await rollbackErrorMessage(res(JSON.stringify({ outcome: "unknown", error: "  ok  " })))).toBe("ok")
  })
  it("returns null for whitespace-only error and for an oversized body", async () => {
    expect(await rollbackErrorMessage(res(JSON.stringify({ outcome: "unknown", error: "   " })))).toBeNull()
    expect(await rollbackErrorMessage(res(JSON.stringify({ outcome: "unknown", error: "x".repeat(1_000_000) })))).toBeNull()
  })

  // #1117
  it.each([
    ["rejected", "auto_sync_enabled", true],
    ["rejected", "something_else", false],
    ["unknown", "auto_sync_enabled", false],
  ])("outcome %s with code %s is an auto-sync refusal: %s", async (outcome, code, expected) => {
    const r = res(JSON.stringify({ outcome, code, error: "server text" }))
    expect(await isAutoSyncRefusal(r)).toBe(expected)
    expect(await rollbackErrorMessage(r)).toBe("server text") // the body is still readable
  })
  it.each(["<html>", "null", ""])("is not an auto-sync refusal for body %j", async (body) => {
    expect(await isAutoSyncRefusal(res(body))).toBe(false)
  })
})
