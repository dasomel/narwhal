import { describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

// #1117: ServiceDetail keeps the auto-sync refusal, so it survives a failed refetch that unmounts
// ServiceActions. No DOM here: the state is seeded and ServiceActions' props are captured.
const ui = vi.hoisted(() => ({
  refused: false,
  setRefused: vi.fn(),
  props: undefined as undefined | { autoSyncRefused: boolean; onAutoSyncRefusal: (refused: boolean) => void },
}))
vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>()
  // The refusal flag is the only state in ServiceDetail that starts as false.
  const useState = (initial: unknown) => {
    const state = actual.useState(initial)
    return initial === false ? [ui.refused, ui.setRefused] : state
  }
  return { ...actual, useState }
})
vi.mock("./service-actions", () => ({
  ServiceActions: (props: NonNullable<typeof ui.props>) => {
    ui.props = props
    return null
  },
}))
vi.mock("@tanstack/react-query", () => ({ useQuery: vi.fn() }))
vi.mock("next/navigation", () => ({ useParams: () => ({ name: "checkout-api" }) }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))

import { useQuery } from "@tanstack/react-query"
import { ServiceDetail } from "./service-detail"

const app = {
  metadata: { name: "checkout-api" },
  spec: {},
  status: { sync: { status: "Synced" }, health: { status: "Healthy" } },
}

function render(refused: boolean, error: Error | null = null) {
  ui.refused = refused
  ui.props = undefined
  ui.setRefused.mockClear()
  const refetch = vi.fn()
  vi.mocked(useQuery).mockReturnValue({ data: { app, alerts: [] }, isLoading: false, error, refetch } as never)
  return { html: renderToStaticMarkup(<ServiceDetail />), refetch }
}

describe("ServiceDetail auto-sync refusal", () => {
  it("records a refusal and refetches the app", () => {
    const { refetch } = render(false)
    ui.props!.onAutoSyncRefusal(true)
    expect(ui.setRefused).toHaveBeenCalledWith(true)
    expect(refetch).toHaveBeenCalledTimes(1)
  })

  it("clears it without refetching", () => {
    const { refetch } = render(true)
    expect(ui.props!.autoSyncRefused).toBe(true)
    ui.props!.onAutoSyncRefusal(false)
    expect(ui.setRefused).toHaveBeenCalledWith(false)
    expect(refetch).not.toHaveBeenCalled()
  })

  it("still explains the refusal when the refetch fails", () => {
    expect(render(true, new Error("down")).html).toContain("svcAction.rollbackAutoSync")
    expect(render(false, new Error("down")).html).not.toContain("svcAction.rollbackAutoSync")
  })
})
