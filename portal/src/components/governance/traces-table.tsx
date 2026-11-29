"use client"
import { useQuery } from "@tanstack/react-query"
import { useId, useMemo, useState } from "react"
import { useT } from "@/lib/i18n-client"
import { apiFetch, shouldRetryQuery } from "@/lib/scope-guard"
import {
  aggregateTraces,
  extractServiceNames,
  summarizeTraces,
  type AggregatedTraceGroup,
  type TraceEntry,
} from "@/lib/traces"
import { type SortDir, type SortKey } from "./traces-details"
import { TracesTableView } from "./traces-table-view"

export { TracesTableView, type TracesTableViewProps } from "./traces-table-view"

const NUMERIC_SORT_KEYS = new Set<SortKey>(["count", "p50Ms", "p95Ms", "maxMs", "lastSeenMs"])

class TracesForbiddenError extends Error {}

async function fetchTraces(service: string, signal?: AbortSignal): Promise<TraceEntry[]> {
  const r = await apiFetch(`/api/traces${service ? `?service=${encodeURIComponent(service)}` : ""}`, { signal })
  if (r.status === 403) throw new TracesForbiddenError()
  if (!r.ok) throw new Error(String(r.status))
  const json = await r.json()
  return Array.isArray(json) ? json : []
}

export function toggleExpandedKey(prev: Set<string>, key: string): Set<string> {
  const next = new Set(prev)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  return next
}

export function deriveServiceFilterState(
  unfilteredData: readonly TraceEntry[],
  activeData: readonly TraceEntry[],
  selectedService: string,
): { serviceOptions: string[]; reportedServices: string[] } {
  const unfilteredServices = extractServiceNames(unfilteredData)
  const activeServices = extractServiceNames(activeData)
  const merged = new Set<string>([...unfilteredServices, ...activeServices])
  if (selectedService) merged.add(selectedService)
  return {
    serviceOptions: Array.from(merged).sort((a, b) => a.localeCompare(b)),
    reportedServices:
      !selectedService
        ? activeServices
        : unfilteredServices.length > 0
          ? unfilteredServices
          : activeServices,
  }
}

export interface TracesTableProps {
  clusterBaseDomain?: string
  initialExpandedKeys?: string[]
  initialService?: string
}

export function TracesTable({
  clusterBaseDomain,
  initialExpandedKeys,
  initialService,
}: TracesTableProps = {}) {
  const t = useT()
  const tableId = useId()
  const [service, setService] = useState(initialService ?? "")
  const [sortKey, setSortKey] = useState<SortKey>("p95Ms")
  const [sortDir, setSortDir] = useState<SortDir>("desc")
  const [expandedKeys, setExpandedKeys] = useState<Set<string>>(
    () => new Set(initialExpandedKeys ?? []),
  )

  // D-TRACES-UNFILTERED-QUERY: keep an unfiltered query alongside the optional filtered
  // query so serviceOptions and self-telemetry detection derive from query data with zero
  // setState side effects inside queryFn. Cost: one extra cached query key; escape hatch:
  // revert to a dedicated /api/traces/services endpoint if Tempo traffic grows.
  const unfilteredQuery = useQuery<TraceEntry[]>({
    queryKey: ["governance-traces", "all"],
    queryFn: ({ signal }) => fetchTraces("", signal),
    retry: (failureCount, err) =>
      !(err instanceof TracesForbiddenError) && shouldRetryQuery(failureCount, err),
    refetchInterval: service ? false : 30_000,
  })

  const filteredQuery = useQuery<TraceEntry[]>({
    queryKey: ["governance-traces", "service", service],
    queryFn: ({ signal }) => fetchTraces(service, signal),
    enabled: Boolean(service),
    retry: (failureCount, err) =>
      !(err instanceof TracesForbiddenError) && shouldRetryQuery(failureCount, err),
    refetchInterval: 30_000,
  })

  const activeQuery = service ? filteredQuery : unfilteredQuery
  const { isLoading, isError, error, dataUpdatedAt, refetch } = activeQuery
  const data = useMemo(() => activeQuery.data ?? [], [activeQuery.data])
  const unfilteredData = useMemo(() => unfilteredQuery.data ?? [], [unfilteredQuery.data])

  const { serviceOptions, reportedServices } = useMemo(
    () => deriveServiceFilterState(unfilteredData, data, service),
    [unfilteredData, data, service],
  )

  const summary = useMemo(
    () => summarizeTraces(data, reportedServices),
    [data, reportedServices],
  )

  const groups = useMemo(() => aggregateTraces(data), [data])

  const sortedGroups = useMemo(() => {
    return [...groups].sort((a: AggregatedTraceGroup, b: AggregatedTraceGroup) => {
      let cmp: number
      if (NUMERIC_SORT_KEYS.has(sortKey)) {
        cmp = (a[sortKey] as number) - (b[sortKey] as number)
      } else {
        cmp = (a[sortKey] as string).localeCompare(b[sortKey] as string)
      }
      if (cmp === 0) return b.p95Ms - a.p95Ms
      return sortDir === "asc" ? cmp : -cmp
    })
  }, [groups, sortKey, sortDir])

  function toggleSort(key: SortKey) {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"))
    } else {
      setSortKey(key)
      setSortDir(NUMERIC_SORT_KEYS.has(key) ? "desc" : "asc")
    }
  }

  return (
    <TracesTableView
      t={t}
      tableId={tableId}
      service={service}
      onServiceChange={setService}
      serviceOptions={serviceOptions}
      isLoading={isLoading}
      isForbidden={error instanceof TracesForbiddenError}
      isError={isError}
      onRetry={() => { void refetch() }}
      data={data}
      unfilteredCount={unfilteredData.length}
      summary={summary}
      sortedGroups={sortedGroups}
      sortKey={sortKey}
      sortDir={sortDir}
      onToggleSort={toggleSort}
      expandedKeys={expandedKeys}
      onToggleExpand={(key) => setExpandedKeys((prev) => toggleExpandedKey(prev, key))}
      referenceNowMs={dataUpdatedAt > 0 ? dataUpdatedAt : undefined}
      clusterBaseDomain={clusterBaseDomain}
    />
  )
}
