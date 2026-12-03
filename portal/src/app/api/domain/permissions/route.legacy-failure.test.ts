import { beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest, NextResponse } from "next/server"

// 376-S1: a non-ok wrapped response is never parsed as permissions.
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }))
vi.mock("@/app/api/settings/effective-permissions/route", () => ({ GET: vi.fn() }))

const { auth } = await import("@/lib/auth")
const { GET: legacyGet } = await import("@/app/api/settings/effective-permissions/route")
const { GET } = await import("./route")

const get = () => GET(new NextRequest("http://localhost/api/domain/permissions"))

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(auth).mockResolvedValue({ user: { name: "Dev", role: "developer" }, groups: ["developer"], teams: ["team-a"] } as never)
})

describe("GET /api/domain/permissions when the wrapped route is not ok", () => {
  it.each([401, 403])("passes %i through unchanged", async (status) => {
    vi.mocked(legacyGet).mockResolvedValue(NextResponse.json({ error: "nope" }, { status }) as never)
    const res = await get()
    expect(res.status).toBe(status)
    expect(await res.json()).toEqual({ error: "nope" })
  })

  it.each([500, 502, 404])("maps %i to a typed unavailable envelope and never parses the error body", async (status) => {
    vi.mocked(legacyGet).mockResolvedValue(
      NextResponse.json({ error: "x", identity: { name: "Mallory" }, namespaces: [{ name: "leak" }] }, { status }) as never,
    )
    const res = await get()
    expect(res.status).toBe(503)
    const body = await res.json()
    expect(body.capability.status).toBe("unavailable")
    expect(body.degraded).toBe(true)
    expect(body.items).toEqual([])
    expect(JSON.stringify(body)).not.toContain("Mallory")
    expect(JSON.stringify(body)).not.toContain("leak")
  })
})
