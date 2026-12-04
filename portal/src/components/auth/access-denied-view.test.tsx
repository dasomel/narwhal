import { beforeEach, describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

vi.mock("@/lib/i18n-client", () => ({
  useT: () => (key: string) => key,
  LocaleSwitcher: () => null,
}))
vi.mock("@/components/theme-toggle", () => ({ ThemeToggle: () => null }))
vi.mock("@tanstack/react-query", () => ({ useQuery: vi.fn() }))
vi.mock("next-auth/react", () => ({ useSession: () => ({ data: { user: { email: "a@b" } } }) }))
vi.mock("@/components/ui/data-state", () => ({
  DataState: ({ state }: { state: string }) => <div data-state={state} />,
}))

import { useQuery } from "@tanstack/react-query"
import { AccessDeniedView } from "./access-denied-view"
import { FIXTURE_PERMISSIONS, projectPermissionDomain } from "@/lib/domain/permissions-read"
import { buildDomainEnvelope, deriveDomainCapability } from "@/lib/domain/envelope"

function permissionsEnvelope(item: ReturnType<typeof projectPermissionDomain>) {
  const capability = deriveDomainCapability({ applicable: true, reachable: true, complete: false, source: "live-probe" })
  return buildDomainEnvelope({ items: [item], capability, correlationId: "c1", now: new Date("2026-12-04T00:00:00Z") })
}

beforeEach(() => {
  vi.mocked(useQuery).mockReset()
  vi.mocked(useQuery).mockReturnValue({ isLoading: true, isError: false, refetch: vi.fn() } as never)
})

describe("AccessDeniedView", () => {
  it("shows the scope-changed copy and a manual reload link for the scope-changed variant", () => {
    const html = renderToStaticMarkup(<AccessDeniedView account="a@b" role="developer" variant="scope-changed" />)
    expect(html).toContain("accessDenied.scopeChangedTitle")
    expect(html).toContain('href="/"')
    expect(html).toContain("accessDenied.reload")
    expect(html).not.toContain("accessDenied.title<")
  })

  it("keeps the original copy and no reload link by default", () => {
    const html = renderToStaticMarkup(<AccessDeniedView account={null} role="guest" />)
    expect(html).toContain("accessDenied.title")
    expect(html).not.toContain("accessDenied.reload")
  })

  it("includes the My permissions section for every denied caller", () => {
    const html = renderToStaticMarkup(<AccessDeniedView account="a@b" role="developer" />)
    expect(html).toContain("myPerm.title")
    expect(html).toContain("myPerm.subtitle")
  })

  it("shows the guest hint for a guest-style (empty scope) payload", () => {
    const guest = projectPermissionDomain({
      ...FIXTURE_PERMISSIONS,
      identity: { ...FIXTURE_PERMISSIONS.identity, role: "guest" },
      claims: { ...FIXTURE_PERMISSIONS.claims, mappedTeams: [], fellBackToGuest: true },
      namespaces: [],
      argocdProjects: [],
    })
    vi.mocked(useQuery).mockReturnValue({ isLoading: false, isError: false, refetch: vi.fn(), data: permissionsEnvelope(guest) } as never)
    const html = renderToStaticMarkup(<AccessDeniedView account="a@b" role="guest" />)
    expect(html).toContain("perm.diagGuest")
    expect(html).toContain("perm.nsEmpty")
  })
})
