import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it, vi } from "vitest"
import { ko } from "@/lib/i18n"

vi.mock("server-only", () => ({}))
vi.mock("@/lib/dashboard-access", () => ({ requireDashboardAccess: vi.fn(async () => ({ user: { role: "cluster-admin" } })) }))
vi.mock("@/lib/i18n-server", () => ({ getLocale: vi.fn(async () => "ko") }))
vi.mock("@/components/security/vulnerabilities-table", () => ({ VulnerabilitiesTable: ({ initialData }: { initialData?: unknown[] }) => `table:${initialData === undefined ? "unseeded" : initialData.length}` }))
vi.mock("@/components/security/trivy-db-status-card", () => ({ TrivyDbStatusCard: () => null }))
vi.mock("@/components/security/runtime-events-feed", () => ({ RuntimeEventsFeed: () => null }))
// Fail the read under the real trivy module. Mocking "@/lib/trivy" itself does not work here:
// vitest gives the second of the page's two concurrent dynamic imports the real module.
vi.mock("@/lib/k8s-client", () => ({ listBounded: vi.fn().mockRejectedValue(new Error("connect ECONNREFUSED")), TRIVY_VULNERABILITY_REPORTS_PATH: "/x" }))
vi.mock("@/lib/valkey", () => ({ cacheGet: vi.fn().mockResolvedValue(null), cacheSet: vi.fn() }))

const { default: SecurityPage } = await import("./page")

describe("security page when the reports cannot be read (#1180)", () => {
  it("shows no severity counts and does not seed the table with an empty list", async () => {
    const html = renderToStaticMarkup(await SecurityPage())
    expect(html).toContain(ko["dataState.unavailable"])
    expect(html).not.toContain(ko["security.summary.scannedImages"])
    expect(html).toContain("table:unseeded")
  })
})
