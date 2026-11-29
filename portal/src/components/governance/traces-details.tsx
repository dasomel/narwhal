"use client"
import { ExternalLink, Info } from "lucide-react"
import { useT } from "@/lib/i18n-client"
import {
  durationColor,
  formatDuration,
  grafanaTraceUrl,
  TRACES_WINDOW_LIMIT,
  type TraceEntry,
  type TraceSummary,
} from "@/lib/traces"

export type SortKey =
  | "serviceName"
  | "operationName"
  | "count"
  | "p50Ms"
  | "p95Ms"
  | "maxMs"
  | "lastSeenMs"
export type SortDir = "asc" | "desc"

export function SortHeader({
  label,
  sortKey,
  current,
  dir,
  onToggle,
  className,
}: {
  label: string
  sortKey: SortKey
  current: SortKey
  dir: SortDir
  onToggle: (key: SortKey) => void
  className?: string
}) {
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

export function relativeTime(
  epochMs: number,
  nowMs: number,
  t: ReturnType<typeof useT>,
): string {
  const diff = Math.max(0, nowMs - epochMs)
  const mins = Math.floor(diff / 60000)
  if (mins < 1) return t("audit.justNow")
  if (mins < 60) return t("audit.minsAgo", { mins })
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return t("audit.hrsAgo", { hrs })
  return t("audit.daysAgo", { days: Math.floor(hrs / 24) })
}

export function TracesSelfTelemetryNotice({
  traceCount = TRACES_WINDOW_LIMIT,
}: {
  traceCount?: number
}) {
  const t = useT()
  return (
    <div
      role="status"
      className="flex items-start gap-2.5 rounded-lg border border-sky-200 bg-sky-50/70 px-3.5 py-2.5 text-xs text-sky-950 dark:border-sky-900 dark:bg-sky-950/30 dark:text-sky-100"
    >
      <Info aria-hidden="true" className="size-4 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400" />
      <div className="space-y-0.5">
        <p className="font-medium">{t("traces.selfTelemetryTitle", { count: traceCount })}</p>
        <p className="text-sky-900/80 dark:text-sky-200/80 leading-relaxed">
          {t("traces.selfTelemetryBody", { count: traceCount })}
        </p>
      </div>
    </div>
  )
}

export function TracesSummaryCards({ summary }: { summary: TraceSummary }) {
  const t = useT()
  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
      <div className="rounded-lg border bg-muted/20 px-3.5 py-2.5">
        <div className="text-xs font-medium text-muted-foreground">{t("traces.summary.services")}</div>
        <div className="text-xl font-bold tabular-nums text-foreground mt-0.5">
          {summary.serviceCount}
        </div>
      </div>
      <div className="rounded-lg border bg-muted/20 px-3.5 py-2.5">
        <div className="text-xs font-medium text-muted-foreground">{t("traces.summary.traces")}</div>
        <div className="text-xl font-bold tabular-nums text-foreground mt-0.5">
          {summary.traceCount}
        </div>
      </div>
      <div className="rounded-lg border bg-muted/20 px-3.5 py-2.5">
        <div className="text-xs font-medium text-muted-foreground">{t("traces.summary.latency")}</div>
        <div className="text-xl font-bold tabular-nums mt-0.5 flex items-baseline gap-1.5">
          <span className={summary.p50Ms !== null ? durationColor(summary.p50Ms) : "text-muted-foreground"}>
            {formatDuration(summary.p50Ms)}
          </span>
          <span className="text-xs font-normal text-muted-foreground">/</span>
          <span className={summary.p95Ms !== null ? durationColor(summary.p95Ms) : "text-muted-foreground"}>
            {formatDuration(summary.p95Ms)}
          </span>
        </div>
      </div>
      <div className="rounded-lg border bg-muted/20 px-3.5 py-2.5 min-w-0">
        <div className="text-xs font-medium text-muted-foreground">{t("traces.summary.slowest")}</div>
        {summary.slowestOperation ? (
          <div className="mt-0.5 flex items-baseline justify-between gap-2 min-w-0">
            <span
              className="text-sm font-semibold text-foreground truncate"
              title={`${summary.slowestOperation.serviceName} · ${summary.slowestOperation.operationName}`}
            >
              {summary.slowestOperation.operationName || summary.slowestOperation.serviceName || "—"}
            </span>
            <span className={`text-sm font-bold tabular-nums shrink-0 ${durationColor(summary.slowestOperation.maxMs)}`}>
              {formatDuration(summary.slowestOperation.maxMs)}
            </span>
          </div>
        ) : (
          <div className="text-xl font-bold text-muted-foreground mt-0.5">—</div>
        )}
      </div>
    </div>
  )
}

export function TraceGroupDetailList({
  traces,
  referenceNowMs,
  clusterBaseDomain,
}: {
  traces: TraceEntry[]
  referenceNowMs?: number
  clusterBaseDomain?: string
}) {
  const t = useT()
  return (
    <div className="space-y-1 text-xs">
      <div className="grid grid-cols-[minmax(0,1.2fr)_5rem_4rem_6rem_auto] gap-3 pb-1.5 border-b font-medium text-muted-foreground">
        <span>{t("traces.traceId")}</span>
        <span className="text-right">{t("traces.duration")}</span>
        <span className="text-right">{t("traces.spans")}</span>
        <span className="text-right">{t("traces.time")}</span>
        <span className="text-right">{t("traces.openInGrafana")}</span>
      </div>
      <ul className="divide-y divide-border/50">
        {traces.map((trace) => (
          <li
            key={trace.traceID}
            className="grid grid-cols-[minmax(0,1.2fr)_5rem_4rem_6rem_auto] gap-3 items-center py-1.5"
          >
            <span className="font-mono text-foreground truncate" title={trace.traceID}>
              {trace.traceID.slice(0, 8)}…
            </span>
            <span className={`font-medium tabular-nums text-right ${durationColor(trace.duration)}`}>
              {formatDuration(trace.duration)}
            </span>
            <span className="tabular-nums text-muted-foreground text-right">
              {trace.spanCount}
            </span>
            <span className="text-muted-foreground text-right whitespace-nowrap">
              {trace.startTime
                ? relativeTime(trace.startTime, referenceNowMs ?? trace.startTime, t)
                : "—"}
            </span>
            <a
              href={grafanaTraceUrl(trace.traceID, clusterBaseDomain)}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center justify-end gap-1 font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring whitespace-nowrap"
            >
              {t("traces.openInGrafana")}
              <ExternalLink aria-hidden="true" className="size-3" />
            </a>
          </li>
        ))}
      </ul>
    </div>
  )
}
