import { describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

vi.mock("@tanstack/react-query", () => ({
  useQuery: vi.fn(),
  useMutation: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock("next/navigation", () => ({ useParams: () => ({ name: "checkout-api" }) }))
vi.mock("next-auth/react", () => ({ useSession: () => ({ data: { user: { role: "cluster-admin" } } }) }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))

import { useQuery } from "@tanstack/react-query"
import { ServiceDetail } from "./service-detail"

function render(history: unknown[]) {
  vi.mocked(useQuery).mockReturnValue({
    data: {
      app: {
        metadata: { name: "checkout-api" },
        spec: {},
        status: { sync: { status: "Synced" }, health: { status: "Healthy" }, history },
      },
      alerts: [],
    },
    isLoading: false,
    error: null,
    refetch: vi.fn(),
  } as never)
  return renderToStaticMarkup(<ServiceDetail />)
}

// #1116: static render only -- it does not click the button or the confirm dialog.
describe("ServiceDetail rollback control", () => {
  it("offers each history entry to roll back to", () => {
    const html = render([
      { id: 0, revision: "aaa111", deployedAt: "2026-09-01T00:00:00Z" },
      { id: 1, revision: "bbb222", deployedAt: "2026-09-02T00:00:00Z" },
    ])
    expect(html).toContain("svcAction.rollback")
    expect(html).toContain('<option value="0">aaa111 — ')
    expect(html).toContain('<option value="1">bbb222 — ')
  })

  it("labels a multi-source entry with its revisions", () => {
    const html = render([{ id: 3, revisions: ["1.2.3", "ccc333"], deployedAt: "2026-09-03T00:00:00Z" }])
    expect(html).toContain('<option value="3">1.2.3, ccc333 — ')
  })
})
