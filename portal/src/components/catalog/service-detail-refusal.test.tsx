import { beforeEach, describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

// #1117: the refusal across successive query results. There is no DOM here, so useState is backed by
// cells that survive between static renders, and the rollback mutation's onError is captured.
const ui = vi.hoisted(() => ({
  cells: [] as unknown[],
  next: 0,
  mutations: [] as Array<{ onError?: (err: unknown) => void }>,
}))
vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>()
  const useState = (initial: unknown) => {
    const i = ui.next++
    if (!(i in ui.cells)) ui.cells[i] = initial
    return [ui.cells[i], (value: unknown) => { ui.cells[i] = value }]
  }
  return { ...actual, useState }
})
vi.mock("@tanstack/react-query", () => ({
  useQuery: vi.fn(),
  useMutation: (options: (typeof ui.mutations)[number]) => {
    ui.mutations.push(options)
    return { mutate: vi.fn(), isPending: false }
  },
}))
vi.mock("next/navigation", () => ({ useParams: () => ({ name: "checkout-api" }) }))
vi.mock("next-auth/react", () => ({ useSession: () => ({ data: { user: { role: "cluster-admin" } } }) }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))

import { useQuery } from "@tanstack/react-query"
import { AutoSyncRefusedError } from "./rollback-outcome"
import { ServiceDetail } from "./service-detail"

const refetch = vi.fn()

/** One render with the query result as of `dataUpdatedAt`. */
function render(dataUpdatedAt: number, { auto = false, error = null as Error | null } = {}) {
  ui.next = 0
  ui.mutations.length = 0
  vi.mocked(useQuery).mockReturnValue({
    data: {
      app: {
        metadata: { name: "checkout-api" },
        spec: auto ? { syncPolicy: { automated: {} } } : {},
        status: {
          sync: { status: "Synced" },
          health: { status: "Healthy" },
          history: [{ id: 1, revision: "aaa111", deployedAt: "2026-09-01T00:00:00Z" }],
        },
      },
      alerts: [],
    },
    dataUpdatedAt,
    isLoading: false,
    error,
    refetch,
  } as never)
  return renderToStaticMarkup(<ServiceDetail />)
}

/** Argo CD refuses the rollback while the page still shows a manual app. */
function refuse() {
  render(1000)
  ui.mutations[1].onError!(new AutoSyncRefusedError())
}

const NOTICE = "svcAction.rollbackAutoSync</p>"
const DISABLED_SELECT = /<select[^>]*disabled=""/

beforeEach(() => {
  ui.cells.length = 0
  refetch.mockClear()
})

describe("ServiceDetail auto-sync refusal", () => {
  it("explains at once and refetches the app", () => {
    refuse()
    expect(refetch).toHaveBeenCalledTimes(1)
    expect(render(1000)).toContain(NOTICE)
  })

  it("keeps explaining while the refetch fails", () => {
    refuse()
    expect(render(1000, { error: new Error("down") })).toContain(NOTICE)
  })

  it("removes the notice when automated sync is turned off again, leaving the control usable", () => {
    refuse()
    const on = render(2000, { auto: true })
    expect(on).toContain(NOTICE)
    expect(on).toMatch(DISABLED_SELECT)

    const off = render(3000)
    expect(off).not.toContain(NOTICE)
    expect(off).not.toContain("aria-describedby")
    expect(off).not.toMatch(DISABLED_SELECT)
  })

  it("lets a successful refetch decide, even if the app still looks manual", () => {
    refuse()
    expect(render(2000)).not.toContain(NOTICE)
    expect(render(2000, { error: new Error("down") })).not.toContain("svcAction.rollbackAutoSync")
  })
})
