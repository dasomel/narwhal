"use client"
import { ChevronDown, ChevronRight } from "lucide-react"
import { Fragment } from "react"
import { Card } from "@/components/ui/card"
import { DataState } from "@/components/ui/data-state"
import { type useT } from "@/lib/i18n-client"
import {
  durationColor,
  formatDuration,
  type AggregatedTraceGroup,
  type TraceEntry,
  type TraceSummary,
} from "@/lib/traces"
import {
  relativeTime,
  SortHeader,
  TraceGroupDetailList,
  TracesSelfTelemetryNotice,
  TracesSummaryCards,
  type SortDir,
  type SortKey,
} from "./traces-details"

export interface TracesTableViewProps {
  t: ReturnType<typeof useT>
  tableId: string
  service: string
  onServiceChange: (service: string) => void
  serviceOptions: string[]
  isLoading: boolean
  isForbidden: boolean
  isError: boolean
  onRetry: () => void
  data: TraceEntry[]
  unfilteredCount: number
  summary: TraceSummary
  sortedGroups: AggregatedTraceGroup[]
  sortKey: SortKey
  sortDir: SortDir
  onToggleSort: (key: SortKey) => void
  expandedKeys: Set<string>
  onToggleExpand: (key: string) => void
  referenceNowMs?: number
  clusterBaseDomain?: string
}

export function TracesTableView({
  t,
  tableId,
  service,
  onServiceChange,
  serviceOptions,
  isLoading,
  isForbidden,
  isError,
  onRetry,
  data,
  unfilteredCount,
  summary,
  sortedGroups,
  sortKey,
  sortDir,
  onToggleSort,
  expandedKeys,
  onToggleExpand,
  referenceNowMs,
  clusterBaseDomain,
}: TracesTableViewProps) {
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
          onChange={(e) => onServiceChange(e.target.value)}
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
        <DataState state="loading" onRetry={onRetry} />
      ) : isForbidden ? (
        <DataState state="unauthorized" />
      ) : isError ? (
        <DataState state="unavailable" onRetry={onRetry} />
      ) : data.length === 0 ? (
        <DataState state="empty" />
      ) : (
        <div className="space-y-4">
          {summary.isGrafanaSelfTelemetryOnly && (
            <TracesSelfTelemetryNotice
              traceCount={unfilteredCount > 0 ? unfilteredCount : summary.traceCount}
            />
          )}

          <TracesSummaryCards summary={summary} />

          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="pb-2 w-8" aria-label={t("traces.expandColumn")} />
                  <SortHeader label={t("traces.service")} sortKey="serviceName" current={sortKey} dir={sortDir} onToggle={onToggleSort} />
                  <SortHeader label={t("traces.operation")} sortKey="operationName" current={sortKey} dir={sortDir} onToggle={onToggleSort} />
                  <SortHeader label={t("traces.count")} sortKey="count" current={sortKey} dir={sortDir} onToggle={onToggleSort} className="text-right" />
                  <SortHeader label={t("traces.p50")} sortKey="p50Ms" current={sortKey} dir={sortDir} onToggle={onToggleSort} className="text-right" />
                  <SortHeader label={t("traces.p95")} sortKey="p95Ms" current={sortKey} dir={sortDir} onToggle={onToggleSort} className="text-right" />
                  <SortHeader label={t("traces.max")} sortKey="maxMs" current={sortKey} dir={sortDir} onToggle={onToggleSort} className="text-right" />
                  <SortHeader label={t("traces.lastSeen")} sortKey="lastSeenMs" current={sortKey} dir={sortDir} onToggle={onToggleSort} className="text-right" />
                </tr>
              </thead>
              <tbody>
                {sortedGroups.map((group, idx) => {
                  const isExpanded = expandedKeys.has(group.key)
                  const operationLabel = group.operationName || group.serviceName || "—"
                  const detailRowId = `${tableId}-detail-${idx}`
                  return (
                    <Fragment key={group.key}>
                      <tr className="border-b last:border-0 hover:bg-muted/40 transition-colors">
                        <td className="py-2.5 pr-1">
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            aria-controls={isExpanded ? detailRowId : undefined}
                            aria-label={
                              isExpanded
                                ? t("traces.collapseOperation", { operation: operationLabel })
                                : t("traces.expandOperation", { operation: operationLabel })
                            }
                            onClick={() => onToggleExpand(group.key)}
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
                          {/* D-TRACES-TABSTOP: keep keyboard focus on the chevron toggle so Tab
                              doesn't visit every row twice while mouse users can click either. */}
                          <button
                            type="button"
                            tabIndex={-1}
                            aria-expanded={isExpanded}
                            aria-controls={isExpanded ? detailRowId : undefined}
                            onClick={() => onToggleExpand(group.key)}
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
                        <tr id={detailRowId} className="border-b last:border-0 bg-muted/20">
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
