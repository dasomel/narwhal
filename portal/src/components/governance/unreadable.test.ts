import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it, vi } from "vitest"
import { ResourceChart } from "./resource-chart"

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }), useSearchParams: () => new URLSearchParams(), usePathname: () => "/" }))

describe("resource stat cards with unread cluster figures (#1180)", () => {
  it("shows a dash, not 0.0%", () => {
    const client = new QueryClient()
    client.setQueryData(["governance-resources"], {
      freshness: { source: "live", observedAt: null }, namespaces: [], topCpuPods: [], topMemPods: [], noRequestPodsList: [],
      cluster: { cpuPercent: null, memPercent: null, totalPods: null, noRequestPods: 0, basis: "cluster-capacity" },
    })
    const html = renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(ResourceChart)))
    expect(html).toContain(">—<")
    expect(html).not.toContain("0.0%")
  })
})
