import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createElement, type ReactElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it, vi } from "vitest"
import { ko } from "@/lib/i18n"
import type { WorkloadVulnRow } from "@/types/security"
import { VulnerabilitiesTable } from "./vulnerabilities-table"
import { TrivyDbStatusCard } from "./trivy-db-status-card"

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }) }))

const row: WorkloadVulnRow = { namespace: "apps", kind: "Deployment", name: "old-workload", image: "h/a:1", summary: { Critical: 1, High: 0, Medium: 0, Low: 0, Unknown: 0 } }

function render(element: ReactElement, seed: (client: QueryClient) => void = () => {}) {
  const client = new QueryClient()
  seed(client)
  return renderToStaticMarkup(createElement(QueryClientProvider, { client }, element))
}
function failed(client: QueryClient, key: unknown[], data: unknown) {
  client.setQueryData(key, data)
  client.getQueryCache().find({ queryKey: key })!.setState({ status: "error", error: new Error("503") })
}
const key = ["security-vulnerabilities", "all", "all"]

describe("security views of unreadable data (#1180)", () => {
  it("keeps the old rows and marks them stale after a failed refresh", () => {
    const html = render(createElement(VulnerabilitiesTable), (c) => failed(c, key, { rows: [row], partial: false }))
    expect(html).toContain("old-workload")
    expect(html).toContain(ko["dataState.stale"])
  })

  it("says unavailable, not empty, when an empty answer is all it has", () => {
    const html = render(createElement(VulnerabilitiesTable), (c) => failed(c, key, { rows: [], partial: false }))
    expect(html).toContain(ko["dataState.unavailable"])
    expect(html).not.toContain(ko["dataState.empty"])
  })

  it("says the scanner state is unknown, not that there is no report", () => {
    const html = render(createElement(TrivyDbStatusCard), (c) => c.setQueryData(["security-trivy-db"], {
      observedAt: "", sloDays: 7, harborReachable: true, overall: "fresh", dbRegistry: "r", artifacts: [],
      scanner: { state: "unknown", reportCount: null, newestReportAt: null, recentScanFailures: null, lastFailureAt: null },
    }))
    expect(html).toContain(ko["security.trivyDb.scanner.unknown" as keyof typeof ko])
    expect(html).not.toContain(ko["security.trivyDb.scanner.noReports"])
  })
})
