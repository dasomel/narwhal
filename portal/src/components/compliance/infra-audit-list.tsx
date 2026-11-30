"use client"
import { useState, useMemo } from "react"
import { useQuery } from "@tanstack/react-query"
import { useT, useLocale } from "@/lib/i18n-client"
import { translateAcceptedReason } from "@/lib/i18n"
import { DataState } from "@/components/ui/data-state"
import { translateTitle, translateRemediation } from "@/lib/check-translations"
import { Badge } from "@/components/ui/badge"
import { fetchComplianceJson } from "./fetch-json"
import { sumCheckSummary, type InfraAuditRow, type InfraAuditDetail, type Severity } from "@/types/compliance"

const severityBadgeClass: Record<Severity, string> = {
  Critical: "bg-red-100 text-red-700 dark:bg-red-950/50 dark:text-red-400",
  High: "bg-orange-100 text-orange-700 dark:bg-orange-950/50 dark:text-orange-400",
  Medium: "bg-amber-100 text-amber-700 dark:bg-amber-950/50 dark:text-amber-400",
  Low: "bg-blue-100 text-blue-700 dark:bg-blue-950/50 dark:text-blue-400",
  Unknown: "bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400",
}

export function ExpandedInfraPanel({ node }: { node: string }) {
  const t = useT()
  const locale = useLocale()

  const { data: detail, isLoading, isError, refetch } = useQuery<InfraAuditDetail>({
    queryKey: ["compliance-infra-detail", node],
    queryFn: () =>
      fetchComplianceJson<InfraAuditDetail>(`/api/compliance/infra-audit?node=${encodeURIComponent(node)}`),
    enabled: true,
    staleTime: 60_000,
  })

  const top5Failed = detail?.checks
    ? (() => {
        const order: Severity[] = ["Critical", "High", "Medium", "Low", "Unknown"]
        return detail.checks
          .filter((c) => !c.success)
          .sort((a, b) => {
            const accDiff = Number(Boolean(a.accepted)) - Number(Boolean(b.accepted))
            if (accDiff !== 0) return accDiff
            return order.indexOf(a.severity) - order.indexOf(b.severity)
          })
          .slice(0, 5)
      })()
    : []

  return (
    <div className="mt-3 pt-3 border-t border-dashed space-y-2">
      {isLoading ? (
        <span className="text-xs text-muted-foreground animate-pulse">{t("common.loading")}</span>
      ) : isError ? (
        <DataState state="unavailable" variant="inline" onRetry={() => { void refetch() }} />
      ) : detail ? (
        <>
          {top5Failed.length === 0 ? (
            <div className="rounded-md border border-slate-200 bg-slate-50/60 dark:bg-slate-900/20 dark:border-slate-800 p-3 text-xs">
              <p className="font-medium text-foreground">
                {detail.checks.length === 0
                  ? sumCheckSummary(detail.summary) === 0
                    ? t("compliance.infra.notEvaluated")
                    : t("compliance.infra.summaryFailuresNoDetail")
                  : t("compliance.check.allPassed")}
              </p>
              <p className="text-muted-foreground mt-1">{t("compliance.infra.emptyChecksCaveat")}</p>
            </div>
          ) : (
            <>
              {top5Failed.map((check) => (
                <div
                  key={check.id}
                  className={`rounded-md border p-2 text-xs ${
                    check.accepted
                      ? "border-slate-200 bg-slate-50/60 dark:bg-slate-900/20 dark:border-slate-800"
                      : "border-red-200 bg-red-50/60 dark:bg-red-950/10 dark:border-red-900"
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-muted-foreground">{check.id}</span>
                    <Badge className={`text-xs ${severityBadgeClass[check.severity] ?? severityBadgeClass.Unknown}`}>
                      {check.severity}
                    </Badge>
                    {check.accepted && (
                      <Badge
                        variant="outline"
                        className="text-[0.65rem] px-1.5 py-0 text-muted-foreground border-muted-foreground/30"
                      >
                        {check.acceptedClass === "upstream"
                          ? t("compliance.check.acceptedUpstream")
                          : t("compliance.check.accepted")}
                      </Badge>
                    )}
                  </div>
                  <p className="mt-1 font-medium text-foreground">{translateTitle("ksv", check.id, check.title, locale)}</p>
                  {check.accepted && (check.acceptedReasonKey || check.acceptedReason) && (
                    <p className="mt-1 text-muted-foreground">
                      <span className="font-medium text-foreground">{t("compliance.check.acceptedReason")}: </span>
                      {translateAcceptedReason(locale, check.acceptedReasonKey, check.acceptedReason)}
                        <span className="mt-1 block break-words font-mono">
                          {check.acceptedRuleId} · {check.acceptedOwner} · {check.acceptedReviewedAt}
                        </span>
                    </p>
                  )}
                  {check.remediation && (
                    <p className="mt-0.5 text-muted-foreground line-clamp-2">{translateRemediation("ksv", check.id, check.remediation, locale)}</p>
                  )}
                </div>
              ))}
              <a className="inline-flex items-center gap-1 rounded-lg border border-border bg-background px-2.5 py-1 text-[0.8rem] font-medium hover:bg-muted transition-colors" href={`/compliance/infra-audit/${encodeURIComponent(node)}`}>
                  {t("common.viewFullDetails")}
                </a>
            </>
          )}
        </>
      ) : (
        <span className="text-xs text-muted-foreground">{t("common.notFound")}</span>
      )}
    </div>
  )
}

export function InfraAuditList() {
  const t = useT()
  const [expandedNode, setExpandedNode] = useState<string | null>(null)

  const { data: rows = [], isLoading, isError, refetch } = useQuery<InfraAuditRow[]>({
    queryKey: ["compliance-infra-audit"],
    queryFn: () => fetchComplianceJson<InfraAuditRow[]>("/api/compliance/infra-audit"),
    staleTime: 60_000,
  })

  const { actionableCount, acceptedCount } = useMemo(() => {
    let actionableCount = 0
    let acceptedCount = 0
    for (const r of rows) {
      const total = sumCheckSummary(r.summary)
      if (total === 0) continue
      if (r.accepted) acceptedCount++
      else actionableCount++
    }
    return { actionableCount, acceptedCount }
  }, [rows])

  if (isLoading) return <DataState state="loading" onRetry={() => { void refetch() }} />
  if (isError) return <DataState state="unavailable" onRetry={() => { void refetch() }} />

  if (rows.length === 0) {
    return <DataState state="empty" />
  }

  return (
    <div className="space-y-4">
      <p className="text-xs text-muted-foreground">{t("compliance.infra.emptyChecksCaveat")}</p>
      {(actionableCount > 0 || acceptedCount > 0) && (
        <div className="text-xs text-muted-foreground">
          {t("compliance.table.infraActionableSummary", {
            actionable: String(actionableCount),
            accepted: String(acceptedCount),
          })}
        </div>
      )}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {rows.map((row) => {
          const rawFailures = sumCheckSummary(row.summary)
          const actionableFailures = row.actionableSummary
            ? sumCheckSummary(row.actionableSummary)
            : row.accepted
              ? 0
              : rawFailures
          const acceptedFailures = row.acceptedSummary
            ? sumCheckSummary(row.acceptedSummary)
            : Math.max(0, rawFailures - actionableFailures)
          const hasActionable = actionableFailures > 0
          const isAcceptedOnly = Boolean(row.accepted) && !hasActionable && rawFailures > 0
          const hasChecks = (row.checksCount ?? 0) > 0
          const isExpanded = expandedNode === row.node

          return (
            <div
              key={row.node}
              className={`rounded-lg border p-4 transition-colors ${
                hasActionable
                  ? "border-orange-200 bg-orange-50/50 dark:bg-orange-950/10 dark:border-orange-900"
                  : isAcceptedOnly
                    ? "border-slate-200 bg-slate-50/50 dark:bg-slate-900/20 dark:border-slate-800"
                    : !hasChecks && rawFailures === 0
                      ? "border-slate-200 bg-slate-50/50 dark:bg-slate-900/20 dark:border-slate-800"
                      : "border-green-200 bg-green-50/50 dark:bg-green-950/10 dark:border-green-900"
              }`}
            >
              <button
                className="w-full text-left"
                onClick={() => setExpandedNode((prev) => (prev === row.node ? null : row.node))}
              >
                <div className="flex items-start justify-between mb-2 gap-2">
                  <span className="min-w-0 break-words font-medium text-sm">{row.node}</span>
                  <span
                    className="shrink-0 text-muted-foreground text-sm inline-block transition-transform duration-200"
                    style={{ transform: isExpanded ? "rotate(90deg)" : "rotate(0deg)" }}
                    title={isExpanded ? t("common.collapse") : t("common.expand")}
                  >
                    ›
                  </span>
                </div>
                {/* Status sits on its own row under the name so a long resource name never squeezes it into wrapping. */}
                <div className="flex flex-wrap items-center gap-1.5">
                    {isAcceptedOnly && (
                      <Badge
                        variant="outline"
                        className="whitespace-nowrap text-[0.65rem] px-1.5 py-0 text-muted-foreground border-muted-foreground/30"
                        title={t("compliance.table.acceptedExceptionHint")}
                      >
                        {row.acceptedScope === "upstream"
                          ? t("compliance.table.acceptedUpstream")
                          : t("compliance.table.acceptedException")}
                      </Badge>
                    )}
                    {hasActionable && acceptedFailures > 0 && (
                      <Badge
                        variant="outline"
                        className="whitespace-nowrap text-[0.65rem] px-1.5 py-0 text-muted-foreground border-muted-foreground/30"
                        title={t("compliance.table.acceptedExceptionHint")}
                      >
                        +{acceptedFailures} {t("compliance.framework.acceptedShort")}
                      </Badge>
                    )}
                    <span
                      className={`whitespace-nowrap text-xs font-semibold ${
                        hasActionable
                          ? "text-orange-600"
                          : isAcceptedOnly
                            ? "text-muted-foreground"
                            : !hasChecks && rawFailures === 0
                              ? "text-muted-foreground"
                              : "text-green-600"
                      }`}
                    >
                      {!hasChecks && rawFailures === 0
                        ? t("compliance.infra.notEvaluated")
                        : hasActionable
                          ? `${actionableFailures} issues`
                          : isAcceptedOnly
                            ? `${rawFailures} ${t("compliance.framework.acceptedShort")}`
                            : t("compliance.framework.noFailureRecordedShort")}
                    </span>
                  {(["Critical", "High", "Medium", "Low"] as const).map((s) =>
                    row.summary[s] > 0 ? (
                      <span
                        key={s}
                        className={`text-xs px-1.5 py-0.5 rounded font-medium ${severityBadgeClass[s]}`}
                      >
                        {s}: {row.summary[s]}
                      </span>
                    ) : null
                  )}
                </div>
              </button>

              {isExpanded && <ExpandedInfraPanel node={row.node} />}
            </div>
          )
        })}
      </div>
    </div>
  )
}
