import { describe, expect, it, vi, afterEach } from "vitest"
import { fetchUsers } from "./users-table"
import { fetchGroups } from "./groups-table"

// #1180 review: an error body is not a user or group list, for the tables and the prewarmer alike.
afterEach(() => vi.unstubAllGlobals())

describe.each([["users", fetchUsers], ["groups", fetchGroups]])("%s fetch", (_label, fetchList) => {
  it.each([
    ["a 503", () => Response.json({ error: "Keycloak credential unavailable" }, { status: 503 })],
    ["a 200 that is not a list", () => Response.json({ error: "x" })],
  ])("throws on %s", async (_case, response) => {
    vi.stubGlobal("fetch", vi.fn(async () => response()))
    await expect(fetchList()).rejects.toThrow()
  })

  it("keeps a real empty list", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json([])))
    expect(await fetchList()).toEqual([])
  })
})
