import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it, vi } from "vitest"
import { ko } from "@/lib/i18n"
import { RoutesTable } from "./routes-table"

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }))

function render(data: unknown) {
  const client = new QueryClient()
  client.setQueryData(["apisix-routes"], data)
  client.getQueryCache().find({ queryKey: ["apisix-routes"] })!.setState({ status: "error", error: new Error("503") })
  return renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(RoutesTable)))
}

describe("routes table after a failed refresh (#1180)", () => {
  it("says unavailable, not empty, with nothing to show", () => {
    const html = render([])
    expect(html).toContain(ko["dataState.unavailable"])
    expect(html).not.toContain(ko["dataState.empty"])
  })

  it("keeps old routes and marks them stale", () => {
    const html = render([{ id: "1", name: "old-route", status: 1 }])
    expect(html).toContain("old-route")
    expect(html).toContain(ko["dataState.stale"])
  })
})
