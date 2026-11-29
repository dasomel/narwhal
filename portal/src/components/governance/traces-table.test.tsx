import type { ReactNode } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it, vi } from "vitest"

vi.mock("@tanstack/react-query", () => ({ useQuery: vi.fn() }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))

import { useQuery } from "@tanstack/react-query"
import { aggregateTraces, summarizeTraces, type TraceEntry } from "@/lib/traces"
import {
  deriveServiceFilterState,
  toggleExpandedKey,
  TracesTable,
  TracesTableView,
} from "./traces-table"

interface LooseElement {
  type?: unknown
  props: Record<string, unknown>
}

function isElement(node: unknown): node is LooseElement {
  return typeof node === "object" && node !== null && "props" in node
}

function findAllByProp(node: ReactNode | LooseElement, predicate: (el: LooseElement) => boolean): LooseElement[] {
  if (Array.isArray(node)) {
    return node.flatMap((child) => findAllByProp(child, predicate))
  }
  if (!isElement(node)) return []
  const matches = predicate(node) ? [node] : []
  return [...matches, ...findAllByProp(node.props.children as ReactNode, predicate)]
}

const GRAFANA_TRACES: TraceEntry[] = [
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
]

const MIXED_TRACES: TraceEntry[] = [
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
]

describe("TracesTable", () => {
  it("renders summary stats, aggregated rows, decoded Grafana link payload, and expander ARIA", () => {
    vi.mocked(useQuery).mockReturnValue({
      data: GRAFANA_TRACES,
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
    expect(html).toContain('aria-label="traces.expandColumn"')
    expect(html).not.toContain('<th class="pb-2 w-8" aria-label="traces.operation"')
    expect(html).toContain('aria-expanded="true"')
    expect(html).toContain('aria-expanded="false"')
    expect(html).toContain('tabindex="-1"')
    expect(html).toContain("traces.openInGrafana")

    const hrefMatch = html.match(/href="(https:\/\/grafana\.cluster\.example\.test\/explore\?[^"]+)"/)
    expect(hrefMatch?.[1]).toBeTruthy()
    const hrefUrl = new URL(hrefMatch![1].replace(/&amp;/g, "&"))
    const panes = JSON.parse(hrefUrl.searchParams.get("panes") ?? "{}")
    expect(panes.a).toEqual({
      datasource: "tempo",
      queries: [
        {
          refId: "A",
          datasource: { type: "tempo", uid: "tempo" },
          queryType: "traceql",
          query: "4bf92f3577b34da6a3ce929d0e0e4736",
        },
      ],
    })
  })

  it("keeps full service filter options from unfiltered query data while filtered", () => {
    vi.mocked(useQuery).mockImplementation(((opts: { queryKey: unknown[] }) => {
      const isAll = opts.queryKey[1] === "all"
      const selected = opts.queryKey[2]
      const data = isAll
        ? MIXED_TRACES
        : MIXED_TRACES.filter((entry) => entry.serviceName === selected)
      return {
        data,
        isLoading: false,
        isError: false,
        error: null,
        dataUpdatedAt: 1_700_000_060_000,
        refetch: vi.fn(),
      }
    }) as never)

    const html = renderToStaticMarkup(
      <TracesTable clusterBaseDomain="cluster.example.test" initialService="grafana" />,
    )

    expect(html).not.toContain("traces.selfTelemetryTitle")
    expect(html).toContain('<option value="checkout">checkout</option>')
    expect(html).toContain('<option value="grafana" selected="">grafana</option>')
    expect(html).not.toContain("POST /orders")

    expect(deriveServiceFilterState(MIXED_TRACES, [MIXED_TRACES[0]], "checkout")).toEqual({
      serviceOptions: ["checkout", "grafana"],
      reportedServices: ["checkout", "grafana"],
    })
  })

  it("toggles aria-expanded, aria-controls, and detail row on expander click without duplicate tab stop", () => {
    const groups = aggregateTraces(GRAFANA_TRACES)
    const summary = summarizeTraces(GRAFANA_TRACES)
    const onServiceChange = vi.fn()
    let expandedKeys = new Set<string>()

    const renderView = () =>
      TracesTableView({
        t: ((key: string) => key) as never,
        tableId: "traces-test",
        service: "",
        onServiceChange,
        serviceOptions: ["grafana"],
        isLoading: false,
        isForbidden: false,
        isError: false,
        onRetry: vi.fn(),
        data: GRAFANA_TRACES,
        unfilteredCount: GRAFANA_TRACES.length,
        summary,
        sortedGroups: groups,
        sortKey: "p95Ms",
        sortDir: "desc",
        onToggleSort: vi.fn(),
        expandedKeys,
        onToggleExpand: (key) => {
          expandedKeys = toggleExpandedKey(expandedKeys, key)
        },
        referenceNowMs: 1_700_000_180_000,
        clusterBaseDomain: "cluster.example.test",
      })

    const collapsedTree = renderView()
    const expandButtons = findAllByProp(
      collapsedTree,
      (el) => el.type === "button" && "aria-expanded" in el.props,
    )
    expect(expandButtons).toHaveLength(4)
    expect(expandButtons[0].props["aria-expanded"]).toBe(false)
    expect(expandButtons[0].props["aria-controls"]).toBeUndefined()
    expect(expandButtons[0].props.tabIndex).toBeUndefined()
    expect(expandButtons[1].props["aria-expanded"]).toBe(false)
    expect(expandButtons[1].props.tabIndex).toBe(-1)
    expect(findAllByProp(collapsedTree, (el) => el.type === "tr" && Boolean(el.props.id))).toHaveLength(0)

    ;(expandButtons[0].props.onClick as () => void)()
    const expandedTree = renderView()
    const updatedButtons = findAllByProp(
      expandedTree,
      (el) => el.type === "button" && "aria-expanded" in el.props,
    )
    expect(updatedButtons[0].props["aria-expanded"]).toBe(true)
    expect(updatedButtons[0].props["aria-controls"]).toBe("traces-test-detail-0")
    expect(updatedButtons[1].props["aria-expanded"]).toBe(true)
    expect(updatedButtons[1].props["aria-controls"]).toBe("traces-test-detail-0")
    expect(updatedButtons[2].props["aria-expanded"]).toBe(false)

    const detailRows = findAllByProp(expandedTree, (el) => el.type === "tr" && el.props.id === "traces-test-detail-0")
    expect(detailRows).toHaveLength(1)

    ;(updatedButtons[1].props.onClick as () => void)()
    const recollapsedTree = renderView()
    const recollapsedButtons = findAllByProp(
      recollapsedTree,
      (el) => el.type === "button" && "aria-expanded" in el.props,
    )
    expect(recollapsedButtons[0].props["aria-expanded"]).toBe(false)
    expect(recollapsedButtons[0].props["aria-controls"]).toBeUndefined()
    expect(findAllByProp(recollapsedTree, (el) => el.type === "tr" && Boolean(el.props.id))).toHaveLength(0)

    const selectEl = findAllByProp(recollapsedTree, (el) => el.type === "select")[0]
    ;(selectEl.props.onChange as (e: { target: { value: string } }) => void)({ target: { value: "grafana" } })
    expect(onServiceChange).toHaveBeenCalledWith("grafana")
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
