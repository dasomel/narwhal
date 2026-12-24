import { beforeEach, describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

vi.mock("@tanstack/react-query", () => ({
  useQuery: vi.fn(),
  useMutation: vi.fn(() => ({ isPending: false, isError: false, mutate: vi.fn() })),
  useQueryClient: () => ({ invalidateQueries: vi.fn() }),
}))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key, useLocale: () => "en" }))
vi.mock("@/hooks/use-role", () => ({ useRole: () => ({ can: () => true }) }))
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }))

import { useMutation, useQuery } from "@tanstack/react-query"
import { ServiceQualityTab } from "@/components/catalog/service-quality-tab"
import { ScorecardsTable } from "./scorecards-table"
import { ArgoCDAppsTable } from "@/components/dashboard/argocd-apps-table"
import { GroupsTable } from "@/components/settings/groups-table"

type Result = { data?: unknown; isError?: boolean; error?: unknown }
const query = (result: Result) => ({ isLoading: false, isError: false, refetch: vi.fn(), ...result })
const answer = (result: Result) => vi.mocked(useQuery).mockReturnValue(query(result) as never)
const detail = { score: 80, tier: "gold", rules: [], evaluatedAt: "2026-12-24T00:00:00Z", service: { owner: "a" } }

beforeEach(() => { vi.mocked(useQuery).mockReset() })

describe.each([
  ["service quality tab", () => <ServiceQualityTab serviceName="web" />, "scorecard.rulesMissing"],
  ["scorecards table", () => <ScorecardsTable />, "scorecard.loadErrorConfigMap"],
])("%s when the read fails", (_label, view, configMapKey) => {
  it("says unavailable, not empty, without blaming the ConfigMap", () => {
    answer({ isError: true, error: new Error("503") })
    const html = renderToStaticMarkup(view())
    expect(html).toContain("dataState.unavailable")
    expect(html).not.toContain("dataState.empty")
    expect(html).not.toContain(configMapKey)
  })

  it("names the ConfigMap when that is the reason", () => {
    answer({ isError: true, error: Object.assign(new Error("503"), { rulesMissing: true }) })
    expect(renderToStaticMarkup(view())).toContain(configMapKey)
  })
})

describe("service quality tab with old data", () => {
  it("keeps it and marks it stale", () => {
    answer({ data: detail, isError: true, error: new Error("503") })
    const html = renderToStaticMarkup(<ServiceQualityTab serviceName="web" />)
    expect(html).toContain("dataState.stale")
    expect(html).toContain("80")
  })
})

describe("Argo CD apps table", () => {
  it("says that a sync failed", () => {
    answer({ data: { apps: [], summary: { total: 0 } } })
    vi.mocked(useMutation).mockReturnValueOnce({ isPending: false, isError: true, variables: "web", mutate: vi.fn() } as never)
    expect(renderToStaticMarkup(<ArgoCDAppsTable />)).toContain("argocd.syncFailed")
  })
})

describe("groups table when the user list cannot be read", () => {
  it("says so instead of offering nobody to add", () => {
    vi.mocked(useQuery).mockImplementation(((options: { queryKey: string[] }) =>
      query(options.queryKey[0] === "settings-users" ? { isError: true } : { data: [] })) as never)
    expect(renderToStaticMarkup(<GroupsTable tools={[]} />)).toContain("groups.usersUnread")
  })
})
