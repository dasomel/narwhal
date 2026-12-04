import { beforeEach, describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

vi.mock("@tanstack/react-query", () => ({ useQuery: vi.fn() }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))
vi.mock("@/components/ui/data-state", () => ({
  DataState: ({ state }: { state: string }) => <div data-state={state} />,
}))

import { useQuery } from "@tanstack/react-query"
import { EffectivePermissions } from "./effective-permissions"

const data = {
  identity: { name: "Dev", email: "dev@example.com", role: "developer" },
  claims: {
    groups: ["team-alpha"],
    teams: ["alpha"],
    roles: ["developer"],
    mappedTeams: ["team-alpha-mapped"],
    unmappedClaims: ["cluster-admins"],
    fellBackToGuest: false,
    groupClaimStatus: "ok",
  },
  namespaces: [{ name: "ns-alpha", via: "label", owner: "team-alpha-mapped" }],
  allNamespaces: false,
  argocdProjects: ["project-alpha"],
  configured: {
    teams: ["cfg-team"],
    roleDefaults: { viewer: { namespaces: ["cfg-viewer-ns"], argocdProjects: ["cfg-viewer-proj"] } },
  },
}

function render(state: { data?: unknown; isLoading?: boolean; isError?: boolean }) {
  vi.mocked(useQuery).mockReturnValue({ isLoading: false, isError: false, refetch: vi.fn(), ...state } as never)
  return renderToStaticMarkup(<EffectivePermissions />)
}

describe("EffectivePermissions (admin panel)", () => {
  beforeEach(() => vi.mocked(useQuery).mockReset())

  it("renders the role, mapped teams, namespaces and projects through the shared chain", () => {
    const html = render({ data })
    expect(html).toContain("developer")
    expect(html).toContain("team-alpha-mapped")
    expect(html).toContain("ns-alpha")
    expect(html).toContain("project-alpha")
  })

  it("renders the admin-only configured block (legitimate here, never on the self view)", () => {
    const html = render({ data })
    expect(html).toContain("perm.defaultsTitle")
    expect(html).toContain("cfg-viewer-ns")
    expect(html).toContain("cfg-viewer-proj")
  })

  it("shows the unmapped-claims diagnosis", () => {
    const html = render({ data })
    expect(html).toContain("perm.diagTitle")
    expect(html).toContain("cluster-admins")
  })

  it("shows loading and error states without the chain", () => {
    expect(render({ isLoading: true })).toContain('data-state="loading"')
    expect(render({ isError: true })).toContain('data-state="error"')
  })
})
