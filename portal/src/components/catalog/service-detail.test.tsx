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

function render(history: unknown[], sync: unknown = { status: "Synced" }, spec: object = {}) {
  vi.mocked(useQuery).mockReturnValue({
    data: {
      app: {
        metadata: { name: "checkout-api" },
        spec,
        status: { sync, health: { status: "Healthy" }, history },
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

// #1118: multi-source apps carry `revisions` and omit `revision`.
describe("ServiceDetail revisions", () => {
  const sha = "1234567890123456789012345678901234567890"

  it("shows a multi-source entry's revisions in the Deploy History card, shortening only git SHAs", () => {
    const html = render([{ id: 3, revisions: [sha, "v1.20.20"], deployedAt: "2026-09-03T00:00:00Z" }])
    expect(html).toContain('<span class="font-mono text-muted-foreground">1234567, v1.20.20</span>')
  })

  it("tells two same-day deployments apart by short SHA and time", () => {
    const times = ["2026-09-03T01:00:00Z", "2026-09-03T05:00:00Z"]
    const html = render(times.map((deployedAt, id) => ({ id, revision: sha, deployedAt })))
    for (const [id, at] of times.entries()) {
      expect(html).toContain(`<option value="${id}">1234567 — ${new Date(at).toLocaleString()}</option>`)
    }
  })

  it("shows a multi-source app's sync revisions in the revision card", () => {
    const html = render([], { status: "Synced", revisions: [sha, "2.8.10"] })
    expect(html).toContain('<span class="text-sm font-mono">1234567, 2.8.10</span>')
  })
})

// #1117: Argo CD refuses to roll back an app with automated sync.
describe("ServiceDetail rollback with automated sync", () => {
  const history = [{ id: 0, revision: "aaa111", deployedAt: "2026-09-01T00:00:00Z" }]

  it.each([{}, { enabled: true }])("disables the control and says why: automated %o", (automated) => {
    const html = render(history, undefined, { syncPolicy: { automated } })
    const id = html.match(/<p id="([^"]+)"[^>]*>svcAction\.rollbackAutoSync<\/p>/)![1]
    expect(html).toMatch(new RegExp(`<select[^>]*disabled=""[^>]*aria-describedby="${id}"`))
    expect(html.match(/<button[^>]*>svcAction\.rollback<\/button>/)![0]).toContain(`aria-describedby="${id}"`)
  })

  it.each([{}, { syncPolicy: {} }, { syncPolicy: { automated: { enabled: false } } }])(
    "leaves the control usable: spec %o",
    (spec) => {
      const html = render(history, undefined, spec)
      expect(html).not.toContain("svcAction.rollbackAutoSync")
      expect(html).not.toContain("aria-describedby")
      expect(html).not.toMatch(/<select[^>]*disabled=""/)
    },
  )
})
