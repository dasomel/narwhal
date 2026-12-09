import { describe, expect, it } from "vitest"
import { resolveNamespaceOwner } from "./namespace-ownership"

describe("resolveNamespaceOwner — non-admin", () => {
  it("rejects claiming a team the caller is not a member of (cross-team)", () => {
    const verdict = resolveNamespaceOwner("developer", ["team-a"], "team-b")
    expect(verdict).toEqual({ ok: false, status: 403, message: expect.stringContaining("team-b") })
  })

  it("allows claiming a team the caller belongs to", () => {
    const verdict = resolveNamespaceOwner("developer", ["team-a"], "team-a")
    expect(verdict).toEqual({ ok: true, team: "team-a" })
  })

  it("defaults to the caller's first team when no team is explicitly requested", () => {
    const verdict = resolveNamespaceOwner("developer", ["team-a", "team-b"], null)
    expect(verdict).toEqual({ ok: true, team: "team-a" })
  })

  it("rejects when the caller belongs to no team at all", () => {
    const verdict = resolveNamespaceOwner("developer", [], null)
    expect(verdict).toEqual({ ok: false, status: 400, message: expect.stringContaining("not a member of any team") })
  })
})

describe("resolveNamespaceOwner — cluster-admin", () => {
  it("allows claiming a team the admin does not belong to", () => {
    const verdict = resolveNamespaceOwner("cluster-admin", [], "team-b")
    expect(verdict).toEqual({ ok: true, team: "team-b" })
  })

  it("still requires SOME team — an admin claiming nothing with no teams of their own fails", () => {
    const verdict = resolveNamespaceOwner("cluster-admin", [], null)
    expect(verdict.ok).toBe(false)
  })
})

// #991: the team reaches a Gitea path and generated YAML; the cluster-admin path has no
// membership check, so the shape check must hold for every role.
describe("resolveNamespaceOwner — team identifier validation (#991)", () => {
  it.each([
    ["traversal", "../x"],
    ["slash", "a/b"],
    ["newline", "a\nb"],
    ["yaml injection", "a: b"],
    ["unicode", "팀"],
    ["64 chars", "a".repeat(64)],
    ["65 chars", "a".repeat(65)],
    ["leading dash", "-x"],
    ["trailing dash", "x-"],
    ["lone underscore", "_"],
    ["empty string", ""],
  ])("rejects a cluster-admin requested team: %s", (_n, team) => {
    expect(resolveNamespaceOwner("cluster-admin", [], team)).toEqual({ ok: false, status: 400, message: "Invalid team name" })
  })

  it("rejects an invalid team even for a non-admin before the membership check", () => {
    expect(resolveNamespaceOwner("developer", ["../x"], "../x")).toEqual({ ok: false, status: 400, message: "Invalid team name" })
  })

  it("rejects an invalid defaulted first team", () => {
    expect(resolveNamespaceOwner("developer", ["a".repeat(64)], null)).toEqual({ ok: false, status: 400, message: "Invalid team name" })
  })

  it("accepts a single-character team", () => {
    expect(resolveNamespaceOwner("cluster-admin", [], "a")).toEqual({ ok: true, team: "a" })
  })

  it("accepts a 63-character team", () => {
    const team = "a".repeat(63)
    expect(resolveNamespaceOwner("cluster-admin", [], team)).toEqual({ ok: true, team })
  })
})
