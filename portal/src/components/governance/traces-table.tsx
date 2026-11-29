"use client"
import { useQuery } from "@tanstack/react-query"
import { ChevronDown, ChevronRight } from "lucide-react"
import { Fragment, useMemo, useState } from "react"
import { Card } from "@/components/ui/card"
import { DataState } from "@/components/ui/data-state"
import { useT } from "@/lib/i18n-client"
import { apiFetch, shouldRetryQuery } from "@/lib/scope-guard"
import {
  aggregateTraces,
  durationColor,
  extractServiceNames,
  formatDuration,
  summarizeTraces,
  type AggregatedTraceGroup,
  type TraceEntry,
} from "@/lib/traces"
import {
  relativeTime,
  TraceGroupDetailList,
  TracesSelfTelemetryNotice,
  TracesSummaryCards,
} from "./traces-details"

type SortKey =
  | "serviceName"
  | "operationName"
  | "count"
  | "p50Ms"
  | "p95Ms"
  | "maxMs"
  | "lastSeenMs"
type SortDir = "asc" | "desc"

const NUMERIC_SORT_KEYS = new Set<SortKey>(["count", "p50Ms", "p95Ms", "maxMs", "lastSeenMs"])

interface SortHeaderProps {
  label: string
  sortKey: SortKey
  current: SortKey
  dir: SortDir
  onToggle: (key: SortKey) => void
  className?: string
}

function SortHeader({ label, sortKey, current, dir, onToggle, className }: SortHeaderProps) {
  const active = current === sortKey
  const icon = active ? (dir === "asc" ? "↑" : "↓") : "↕"
  return (
    <th
      aria-sort={active ? (dir === "asc" ? "ascending" : "descending") : "none"}
      className={`pb-2 font-medium whitespace-nowrap ${className ?? ""}`}
    >
      <button
        type="button"
        className="cursor-pointer select-none hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        onClick={() => onToggle(sortKey)}
      >
        {label}{" "}
        <span className={`text-xs ${active ? "text-foreground" : "opacity-60"}`}>{icon}</span>
      </button>
    </th>
  )
}

class TracesForbiddenError extends Error {}

export interface TracesTableProps {
  clusterBaseDomain?: string
  initialExpandedKeys?: string[]
}

export function TracesTable({ clusterBaseDomain, initialExpandedKeys }: TracesTableProps = {}) {
  const t = useT()
  const [service, setService] = useState("")
  const [knownServices, setKnownServices] = useState<string[]>([])
  const [sortKey, setSortKey] = useState<SortKey>("p95Ms")
  const [sortDir, setSortDir] = useState<SortDir>("desc")
  const [expandedKeys, setExpandedKeys] = useState<Set<string>>(
    () => new Set(initialExpandedKeys ?? []),
  )

  const { data = [], isLoading, isError, error, dataUpdatedAt, refetch } = useQuery<TraceEntry[]>({
    queryKey: ["governance-traces", service],
    queryFn: async ({ signal }) => {
      const r = await apiFetch(`/api/traces${service ? `?service=${encodeURIComponent(service)}` : ""}`, { signal })
      if (r.status === 403) throw new TracesForbiddenError()
      if (!r.ok) throw new Error(String(r.status))
      const json = await r.json()
      const entries: TraceEntry[] = Array.isArray(json) ? json : []
      if (!service) {
        setKnownServices(extractServiceNames(entries))
      }
      return entries
    },
    retry: (failureCount, err) =>
      !(err instanceof TracesForbiddenError) && shouldRetryQuery(failureCount, err),
    refetchInterval: 30_000,
  })

  const serviceOptions = useMemo(() => {
    const merged = new Set<string>([...knownServices, ...extractServiceNames(data)])
    if (service) merged.add(service)
    return Array.from(merged).sort((a, b) => a.localeCompare(b))
  }, [knownServices, data, service])

  const reportedServices = useMemo(() => {
    if (!service) return extractServiceNames(data)
    return knownServices.length > 0 ? knownServices : extractServiceNames(data)
  }, [service, knownServices, data])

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
      if (cmp === 0) {
        return b.p95Ms - a.p95Ms
      }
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

  function toggleExpand(key: string) {
    setExpandedKeys((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const referenceNowMs = dataUpdatedAt > 0 ? dataUpdatedAt : undefined

  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-start justify-between mb-4 gap-3">
        <div>
          <h2 className="font-semibold text-foreground">{t("traces.title")}</h2>
          <p className="text-xs text-muted-foreground mt-0.5">{t("traces.description")}</p>
        </div>
        <select
          aria-label={t("traces.filterByService")}
          value={service}
          onChange={(e) => setService(e.target.value)}
          className="h-8 text-xs border border-border rounded px-2.5 py-1 text-foreground bg-background focus:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <option value="">{t("traces.allServices")}</option>
          {serviceOptions.map((svc) => (
            <option key={svc} value={svc}>
              {svc}
            </option>
          ))}
        </select>
      </div>

      {isLoading ? (
        <DataState state="loading" onRetry={() => { void refetch() }} />
      ) : error instanceof TracesForbiddenError ? (
        <DataState state="unauthorized" />
      ) : isError ? (
        <DataState state="unavailable" onRetry={() => { void refetch() }} />
      ) : data.length === 0 ? (
        <DataState state="empty" />
      ) : (
        <div className="space-y-4">
          {summary.isGrafanaSelfTelemetryOnly && <TracesSelfTelemetryNotice />}

          <TracesSummaryCards summary={summary} />

          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="pb-2 w-8" aria-label={t("traces.operation")} />
                  <SortHeader
                    label={t("traces.service")}
                    sortKey="serviceName"
                    current={sortKey}
                    dir={sortDir}
                    onToggle={toggleSort}
                  />
                  <SortHeader
                    label={t("traces.operation")}
                    sortKey="operationName"
                    current={sortKey}
                    dir={sortDir}
                    onToggle={toggleSort}
                  />
                  <SortHeader
                    label={t("traces.count")}
                    sortKey="count"
                    current={sortKey}
                    dir={sortDir}
                    onToggle={toggleSort}
                    className="text-right"
                  />
                  <SortHeader
                    label={t("traces.p50")}
                    sortKey="p50Ms"
                    current={sortKey}
                    dir={sortDir}
                    onToggle={toggleSort}
                    className="text-right"
                  />
                  <SortHeader
                    label={t("traces.p95")}
                    sortKey="p95Ms"
                    current={sortKey}
                    dir={sortDir}
                    onToggle={toggleSort}
                    className="text-right"
                  />
                  <SortHeader
                    label={t("traces.max")}
                    sortKey="maxMs"
                    current={sortKey}
                    dir={sortDir}
                    onToggle={toggleSort}
                    className="text-right"
                  />
                  <SortHeader
                    label={t("traces.lastSeen")}
                    sortKey="lastSeenMs"
                    current={sortKey}
                    dir={sortDir}
                    onToggle={toggleSort}
                    className="text-right"
                  />
                </tr>
              </thead>
              <tbody>
                {sortedGroups.map((group) => {
                  const isExpanded = expandedKeys.has(group.key)
                  const operationLabel = group.operationName || group.serviceName || "—"
                  return (
                    <Fragment key={group.key}>
                      <tr className="border-b last:border-0 hover:bg-muted/40 transition-colors">
                        <td className="py-2.5 pr-1">
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            aria-label={
                              isExpanded
                                ? t("traces.collapseOperation", { operation: operationLabel })
                                : t("traces.expandOperation", { operation: operationLabel })
                            }
                            onClick={() => toggleExpand(group.key)}
                            className="inline-flex items-center justify-center rounded p-0.5 text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {isExpanded ? (
                              <ChevronDown aria-hidden="true" className="size-4" />
                            ) : (
                              <ChevronRight aria-hidden="true" className="size-4" />
                            )}
                          </button>
                        </td>
                        <td className="py-2.5 text-xs text-foreground whitespace-nowrap">
                          {group.serviceName || "—"}
                        </td>
                        <td className="py-2.5 text-xs text-foreground max-w-xs truncate">
                          <button
                            type="button"
                            onClick={() => toggleExpand(group.key)}
                            className="text-left font-medium hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring truncate max-w-full"
                            title={group.operationName || undefined}
                          >
                            {group.operationName || "—"}
                          </button>
                        </td>
                        <td className="py-2.5 text-xs tabular-nums text-muted-foreground text-right">
                          {group.count}
                        </td>
                        <td className={`py-2.5 text-xs font-medium tabular-nums text-right ${durationColor(group.p50Ms)}`}>
                          {formatDuration(group.p50Ms)}
                        </td>
                        <td className={`py-2.5 text-xs font-medium tabular-nums text-right ${durationColor(group.p95Ms)}`}>
                          {formatDuration(group.p95Ms)}
                        </td>
                        <td className={`py-2.5 text-xs font-medium tabular-nums text-right ${durationColor(group.maxMs)}`}>
                          {formatDuration(group.maxMs)}
                        </td>
                        <td className="py-2.5 text-xs text-muted-foreground text-right whitespace-nowrap">
                          {group.lastSeenMs
                            ? relativeTime(group.lastSeenMs, referenceNowMs ?? group.lastSeenMs, t)
                            : "—"}
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="border-b last:border-0 bg-muted/20">
                          <td colSpan={8} className="px-6 py-3">
                            <TraceGroupDetailList
                              traces={group.traces}
                              referenceNowMs={referenceNowMs}
                              clusterBaseDomain={clusterBaseDomain}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </Card>
  )
}
