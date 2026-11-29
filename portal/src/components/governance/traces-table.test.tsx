import { describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"

vi.mock("@tanstack/react-query", () => ({ useQuery: vi.fn() }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))

import { useQuery } from "@tanstack/react-query"
import { TracesTable } from "./traces-table"

describe("TracesTable", () => {
  it("renders summary stats, aggregated rows, service select, human durations, and self-telemetry notice", () => {
    vi.mocked(useQuery).mockReturnValue({
      data: [
        {
          traceID: "4bf92f3577b34da6a3ce929d0e0e4736",
          serviceName: "grafana",
          operationName: "HTTP GET /metrics",
          duration: 568_000,
          startTime: 1_700_000_120_000,
          spanCount: 3,
        },
        {
          traceID: "11112222333344445555666677778888",
          serviceName: "grafana",
          operationName: "open session",
          duration: 1,
          startTime: 1_700_000_000_000,
          spanCount: 2,
        },
      ],
      isLoading: false,
      isError: false,
      error: null,
      dataUpdatedAt: 1_700_000_180_000,
      refetch: vi.fn(),
    } as never)

    const html = renderToStaticMarkup(
      <TracesTable
        clusterBaseDomain="cluster.example.test"
        initialExpandedKeys={["grafana\0HTTP GET /metrics"]}
      />,
    )

    expect(html).toContain("traces.description")
    expect(html).toContain("traces.summary.services")
    expect(html).toContain("traces.summary.traces")
    expect(html).toContain("traces.summary.latency")
    expect(html).toContain("traces.summary.slowest")
    expect(html).toContain("traces.selfTelemetryTitle")
    expect(html).toContain("<select")
    expect(html).not.toContain("<input")
    expect(html).toContain("traces.allServices")
    expect(html).toContain("9m 28s")
    expect(html).not.toContain("568000ms")
    expect(html).toContain("4bf92f35…")
    expect(html).toContain("https://grafana.cluster.example.test/explore?")
    expect(html).toContain("traces.openInGrafana")
  })

  it("hides the self-telemetry notice when application services are reporting", () => {
    vi.mocked(useQuery).mockReturnValue({
      data: [
        {
          traceID: "aaaabbbbccccdddd1111222233334444",
          serviceName: "checkout",
          operationName: "POST /orders",
          duration: 45,
          startTime: 1_700_000_000_000,
          spanCount: 5,
        },
        {
          traceID: "11112222333344445555666677778888",
          serviceName: "grafana",
          operationName: "open session",
          duration: 2,
          startTime: 1_700_000_000_000,
          spanCount: 2,
        },
      ],
      isLoading: false,
      isError: false,
      error: null,
      dataUpdatedAt: 1_700_000_060_000,
      refetch: vi.fn(),
    } as never)

    const html = renderToStaticMarkup(<TracesTable clusterBaseDomain="cluster.example.test" />)

    expect(html).not.toContain("traces.selfTelemetryTitle")
    expect(html).toContain("<option value=\"checkout\">checkout</option>")
    expect(html).toContain("<option value=\"grafana\">grafana</option>")
    expect(html).not.toContain("aaaabbbb…")
  })

  it("renders empty state when no traces are returned", () => {
    vi.mocked(useQuery).mockReturnValue({
      data: [],
      isLoading: false,
      isError: false,
      error: null,
      dataUpdatedAt: 0,
      refetch: vi.fn(),
    } as never)

    const html = renderToStaticMarkup(<TracesTable />)
    expect(html).toContain("dataState.empty")
  })
})
