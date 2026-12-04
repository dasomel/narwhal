import { beforeEach, describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

vi.mock("@tanstack/react-query", () => ({ useQuery: vi.fn() }))
vi.mock("next-auth/react", () => ({ useSession: () => ({ data: { user: { email: "me@example.com" } } }) }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))
vi.mock("@/components/ui/data-state", () => ({
  DataState: ({ state }: { state: string }) => <div data-state={state} />,
}))

import { useQuery } from "@tanstack/react-query"
import { MyPermissionsView } from "./my-permissions-view"
import { FIXTURE_PERMISSIONS, projectPermissionDomain } from "@/lib/domain/permissions-read"
import { buildDomainEnvelope, deriveDomainCapability } from "@/lib/domain/envelope"

const now = new Date("2026-12-04T00:00:00Z")

function envelope(status: "supported" | "partial" | "unavailable", items = [projectPermissionDomain(FIXTURE_PERMISSIONS)]) {
  const capability = deriveDomainCapability({
    applicable: true,
    reachable: status !== "unavailable",
    complete: status === "supported",
    source: "live-probe",
  })
  return buildDomainEnvelope({ items: status === "unavailable" ? [] : items, capability, correlationId: "c1", now })
}

function render(state: { data?: unknown; isLoading?: boolean; isError?: boolean }) {
  vi.mocked(useQuery).mockReturnValue({ isLoading: false, isError: false, refetch: vi.fn(), ...state } as never)
  return renderToStaticMarkup(<MyPermissionsView />)
}

describe("MyPermissionsView", () => {
  beforeEach(() => vi.mocked(useQuery).mockReset())

  it("renders the caller's own role, teams, namespaces with via/owner, and projects", () => {
    const html = render({ data: envelope("supported") })
    expect(html).toContain("developer")
    expect(html).toContain("fixture-team-a")
    expect(html).toContain("perm.viaLabel")
    expect(html).not.toContain("data-state")
  })

  it("never renders the legacy configured block or other teams", () => {
    const html = render({ data: envelope("supported") })
    expect(html).not.toContain("fixture-team-b")
    expect(html).not.toContain("perm.defaultsTitle")
    expect(html).not.toContain("perm.colRole")
  })

  it("ignores a stray configured field even if one reached the client", () => {
    const item = { ...projectPermissionDomain(FIXTURE_PERMISSIONS), configured: { teams: ["leaked-team"], roleDefaults: { viewer: { namespaces: ["leaked-ns"], argocdProjects: [] } } } }
    const html = render({ data: envelope("supported", [item as never]) })
    expect(html).not.toContain("leaked-team")
    expect(html).not.toContain("leaked-ns")
  })

  it("shows the partial banner and guest diagnosis for an empty-scope caller", () => {
    const empty = projectPermissionDomain({
      ...FIXTURE_PERMISSIONS,
      identity: { ...FIXTURE_PERMISSIONS.identity, role: "guest" },
      claims: { ...FIXTURE_PERMISSIONS.claims, mappedTeams: [], fellBackToGuest: true },
      namespaces: [],
      argocdProjects: [],
    })
    const html = render({ data: envelope("partial", [empty]) })
    expect(html).toContain('data-state="partial"')
    expect(html).toContain("perm.diagGuest")
    expect(html).toContain("perm.nsEmpty")
    expect(html).toContain("perm.none")
  })

  it("shows the unavailable state and no chain when the capability is unavailable", () => {
    const html = render({ data: envelope("unavailable") })
    expect(html).toContain('data-state="unavailable"')
    expect(html).not.toContain("perm.chainTitle")
  })

  it("scopes the react-query key to the signed-in user", () => {
    render({ isLoading: true })
    const opts = vi.mocked(useQuery).mock.calls[0][0] as { queryKey: unknown[] }
    expect(opts.queryKey).toEqual(["my-permissions", "me@example.com"])
  })

  it("shows loading and error states", () => {
    expect(render({ isLoading: true })).toContain('data-state="loading"')
    expect(render({ isError: true })).toContain('data-state="error"')
  })
})
