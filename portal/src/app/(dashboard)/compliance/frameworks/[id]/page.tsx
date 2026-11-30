import { requireDashboardAccess } from "@/lib/dashboard-access"
import { getLocale } from "@/lib/i18n-server"
import { t, translateNotEvaluatedReason, type Locale } from "@/lib/i18n"
import { COMPLIANCE_EXCEPTIONS_DOC_URL } from "@/lib/compliance-accepted"
import { translateTitle } from "@/lib/check-translations"
import { Badge } from "@/components/ui/badge"
import {
  formatPassRatePct,
  type AcceptedScope,
  type ComplianceControl,
  type ComplianceFrameworkDetail,
  type Severity,
} from "@/types/compliance"

const severityBadgeClass: Record<Severity, string> = {
  Critical: "bg-red-100 text-red-700 dark:bg-red-950/50 dark:text-red-400",
  High: "bg-orange-100 text-orange-700 dark:bg-orange-950/50 dark:text-orange-400",
  Medium: "bg-amber-100 text-amber-700 dark:bg-amber-950/50 dark:text-amber-400",
  Low: "bg-blue-100 text-blue-700 dark:bg-blue-950/50 dark:text-blue-400",
  Unknown: "bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400",
}

const severityOrder: Severity[] = ["Critical", "High", "Medium", "Low", "Unknown"]

function acceptedScopeBadgeLabel(locale: Locale, scope?: AcceptedScope): string {
  if (scope === "system") return t(locale, "compliance.table.accepted")
  if (scope === "builtin") return t(locale, "compliance.table.acceptedRbac")
  if (scope === "upstream") return t(locale, "compliance.table.acceptedUpstream")
  if (scope === "mixed") return t(locale, "compliance.framework.mixedScope")
  return t(locale, "compliance.table.acceptedException")
}

interface Props {
  params: Promise<{ id: string }>
}

type DetailFetchResult =
  | { status: "ok"; detail: ComplianceFrameworkDetail }
  | { status: "not_found" }
  | { status: "unavailable" }

async function fetchDetail(id: string): Promise<DetailFetchResult> {
  try {
    const { getComplianceFrameworkDetail } = await import("@/lib/compliance")
    const detail = await getComplianceFrameworkDetail(id)
    if (!detail) return { status: "not_found" }
    return { status: "ok", detail }
  } catch (err) {
    if (err && typeof err === "object" && "name" in err && err.name === "ComplianceDataUnavailableError") {
      return { status: "unavailable" }
    }
    return { status: "not_found" }
  }
}

function verdictText(locale: Locale, verdict: "passed" | "failed" | "not_evaluated"): string {
  if (verdict === "passed") return t(locale, "compliance.framework.verdict.passed")
  if (verdict === "failed") return t(locale, "compliance.framework.verdict.failed")
  return t(locale, "compliance.framework.verdict.not_evaluated")
}

function ControlsTable({
  controls,
  frameworkId,
  locale,
  showAcceptedBadge,
  showNotEvaluated = false,
  hasBenchmarkTests = false,
}: {
  controls: ComplianceControl[]
  frameworkId: string
  locale: Locale
  showAcceptedBadge: boolean
  showNotEvaluated?: boolean
  hasBenchmarkTests?: boolean
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-muted-foreground bg-muted/20">
            <th className="px-4 py-2.5 font-medium">ID</th>
            <th className="px-4 py-2.5 font-medium">Name</th>
            <th className="px-4 py-2.5 font-medium">Severity</th>
            {showNotEvaluated ? (
              <th className="px-4 py-2.5 font-medium">{t(locale, "compliance.framework.notEvaluatedShort")}</th>
            ) : (
              <>
                <th className="px-4 py-2.5 font-medium">
                  {hasBenchmarkTests
                    ? t(locale, "compliance.framework.passedTestsCol")
                    : t(locale, "compliance.framework.noFailureRecordedLabel")}
                </th>
                <th className="px-4 py-2.5 font-medium">{t(locale, "compliance.framework.actionableFailed")}</th>
              </>
            )}
          </tr>
        </thead>
        <tbody>
          {controls.map((ctrl) => {
            const actionableFail = ctrl.actionableFailCount ?? ctrl.failCount
            const acceptedFail = ctrl.acceptedFailCount ?? 0
            const droppedFail = ctrl.droppedFailCount ?? 0
            const isNotEvaluated = (ctrl.evaluationState === "not_evaluated" || (!ctrl.evaluationState && ctrl.failCount === 0))
            const isTestedPass =
              ctrl.evaluationState === "passed" &&
              (ctrl.testedByBenchmark === true || ctrl.testedByReport === true || ctrl.testedByLive === true)
            const isLiveOnly =
              ctrl.testedByLive === true && ctrl.testedByBenchmark !== true && ctrl.testedByReport !== true
            const live = ctrl.liveEvidence
            const ev = ctrl.benchmarkEvidence
            return (
              <tr
                key={ctrl.id}
                className={`border-b last:border-0 hover:bg-muted/10 ${
                  isNotEvaluated
                    ? "bg-amber-50/30 dark:bg-amber-950/10"
                    : ctrl.accepted
                      ? "bg-slate-50/40 dark:bg-slate-900/20"
                      : ""
                }`}
              >
                <td className="px-4 py-2.5 font-mono text-xs text-muted-foreground whitespace-nowrap">
                  {ctrl.id}
                </td>
                <td className="px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="font-medium">
                      {frameworkId.startsWith("k8s-cis")
                        ? translateTitle("cis", ctrl.id, ctrl.name, locale)
                        : ctrl.name}
                    </p>
                    {isTestedPass && (
                      <Badge
                        variant="outline"
                        className="text-[0.65rem] px-1.5 py-0 text-green-700 border-green-300 dark:text-green-400 dark:border-green-800"
                      >
                        {isLiveOnly
                          ? t(locale, "compliance.framework.testedLiveShort")
                          : t(locale, "compliance.framework.testedBenchmarkShort")}
                      </Badge>
                    )}
                    {!isNotEvaluated &&
                      ctrl.evaluationState === "passed" &&
                      !isTestedPass &&
                      (hasBenchmarkTests || live?.label === "no_failure_recorded") && (
                      <Badge
                        variant="outline"
                        className="text-[0.65rem] px-1.5 py-0 text-muted-foreground border-muted-foreground/30"
                      >
                        {t(locale, "compliance.framework.noFailureRecordedShort")}
                      </Badge>
                    )}
                    {showAcceptedBadge && ctrl.accepted && (
                      <Badge
                        variant="outline"
                        className="text-[0.65rem] px-1.5 py-0 text-muted-foreground border-muted-foreground/30"
                      >
                        {acceptedScopeBadgeLabel(locale, ctrl.acceptedScope)}
                      </Badge>
                    )}
                  </div>
                  {ctrl.description && (
                    <p className="text-xs text-muted-foreground mt-0.5 line-clamp-2">{ctrl.description}</p>
                  )}
                  {live && (
                    <div className="text-xs text-muted-foreground mt-0.5 space-y-0.5">
                      <p>
                        {live.label === "no_failure_recorded"
                          ? `${t(locale, "compliance.framework.liveEvidenceNoFailure")}: `
                          : ""}
                        {live.summary}
                      </p>
                      {live.items && live.items.length > 0 && (
                        <p className="font-mono break-all">{live.items.join(", ")}</p>
                      )}
                      <p>
                        {t(locale, "compliance.framework.liveEvidenceMeasuredAt")}: {live.measuredAt}
                      </p>
                    </div>
                  )}
                  {ev && ev.finishedAt && (
                    <p className="text-xs text-muted-foreground mt-0.5 font-mono">
                      {t(locale, "compliance.framework.benchmarkSourceLine", {
                        tool: ev.tool,
                        version: ev.toolVersion,
                        benchmarkId: ev.benchmarkId,
                        nodes: t(locale, "compliance.framework.benchmarkNodes", { count: String(ev.nodeCount) }),
                        finishedAt: ev.finishedAt,
                      })}
                    </p>
                  )}
                  {ev?.sourceDisagreement && (
                    <p className="text-xs text-amber-700 dark:text-amber-400 mt-0.5">
                      {t(locale, "compliance.framework.sourceDisagreement", {
                        trivy: verdictText(locale, ev.sourceDisagreement.trivyVerdict),
                        benchmark: verdictText(locale, ev.sourceDisagreement.benchmarkVerdict),
                      })}
                    </p>
                  )}
                  {ev?.failFindings?.map((f) => (
                    <div key={f.node} className="mt-1 text-xs text-muted-foreground space-y-0.5">
                      {f.actualValue && (
                        <p className="break-all">
                          <span className="font-medium text-foreground/80">
                            {f.node} · {t(locale, "compliance.framework.benchmarkActual")}:
                          </span>{" "}
                          {f.actualValue}
                        </p>
                      )}
                      {f.expectedResult && (
                        <p className="break-all">
                          <span className="font-medium text-foreground/80">
                            {t(locale, "compliance.framework.benchmarkExpected")}:
                          </span>{" "}
                          {f.expectedResult}
                        </p>
                      )}
                    </div>
                  ))}
                </td>
                <td className="px-4 py-2.5">
                  <Badge className={`text-xs ${severityBadgeClass[ctrl.severity] ?? severityBadgeClass.Unknown}`}>
                    {ctrl.severity}
                  </Badge>
                </td>
                {showNotEvaluated ? (
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">
                    <Badge
                      variant="outline"
                      className="mr-2 text-[0.65rem] px-1.5 py-0 text-amber-700 border-amber-300 dark:text-amber-400 dark:border-amber-800"
                    >
                      {t(locale, "compliance.framework.notEvaluatedShort")}
                    </Badge>
                    {translateNotEvaluatedReason(locale, ctrl.notEvaluatedReason)}
                    {ctrl.notEvaluatedDetail ? ` (${ctrl.notEvaluatedDetail})` : ""}
                  </td>
                ) : (
                  <>
                    <td className="px-4 py-2.5 text-green-600 font-medium">{ctrl.passCount}</td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`font-medium ${actionableFail > 0 ? "text-red-600" : "text-muted-foreground"}`}>
                          {actionableFail}
                        </span>
                        {(acceptedFail > 0 || ctrl.failCount !== actionableFail || droppedFail > 0) && (
                          <Badge
                            variant="outline"
                            className="text-[0.65rem] px-1.5 py-0 text-muted-foreground border-muted-foreground/30"
                          >
                            {[
                              acceptedFail > 0 ? `+${acceptedFail} ${t(locale, "compliance.framework.acceptedShort")}` : null,
                              droppedFail > 0
                                ? t(locale, "compliance.framework.droppedShort", { count: String(droppedFail) })
                                : null,
                            ]
                              .filter(Boolean)
                              .join(" · ") || t(locale, "compliance.framework.rawChecks", { count: String(ctrl.failCount) })}
                            {(acceptedFail > 0 || droppedFail > 0) &&
                              ` (${t(locale, "compliance.framework.rawChecks", { count: String(ctrl.failCount) })})`}
                          </Badge>
                        )}
                      </div>
                    </td>
                  </>
                )}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export default async function FrameworkDetailPage({ params }: Props) {
  const session = await requireDashboardAccess()

  const locale = await getLocale()

  if (session.user?.role !== "cluster-admin") {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="rounded-lg border bg-card p-8 max-w-md w-full text-center space-y-2">
          <div className="text-4xl">🔒</div>
          <h2 className="text-lg font-semibold">{t(locale, "compliance.forbidden")}</h2>
        </div>
      </div>
    )
  }

  const { id } = await params
  const idDecoded = decodeURIComponent(id)

  const fetched = await fetchDetail(idDecoded)

  if (fetched.status === "unavailable") {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-3">
          <a className="inline-flex items-center gap-1 rounded-lg border border-border bg-background px-2.5 py-1 text-[0.8rem] font-medium hover:bg-muted transition-colors" href="/compliance">← {t(locale, "common.back")}</a>
          <h1 className="text-xl font-bold">{t(locale, "compliance.detail.title")}</h1>
        </div>
        <div role="alert" className="rounded-lg border border-destructive/40 bg-destructive/5 p-8 text-center space-y-1">
          <p className="text-sm font-semibold text-destructive">{t(locale, "compliance.counter.dataUnavailable")}</p>
          <p className="text-xs text-muted-foreground">{t(locale, "dataState.unavailable")}</p>
        </div>
      </div>
    )
  }

  if (fetched.status === "not_found") {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-3">
          <a className="inline-flex items-center gap-1 rounded-lg border border-border bg-background px-2.5 py-1 text-[0.8rem] font-medium hover:bg-muted transition-colors" href="/compliance">← {t(locale, "common.back")}</a>
          <h1 className="text-xl font-bold">{t(locale, "compliance.detail.title")}</h1>
        </div>
        <div className="rounded-lg border bg-card p-8 text-center text-muted-foreground">
          {t(locale, "common.notFound")}
        </div>
      </div>
    )
  }

  const { detail } = fetched

  const mainControls = [...detail.controls]
    .filter((c) => !c.accepted && (c.evaluationState === "passed" || c.evaluationState === "failed" || (!c.evaluationState && c.failCount > 0)))
    .sort((a, b) => {
      const aFail = (a.actionableFailCount ?? a.failCount) > 0 ? 0 : 1
      const bFail = (b.actionableFailCount ?? b.failCount) > 0 ? 0 : 1
      if (aFail !== bFail) return aFail - bFail
      return severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity)
    })

  const acceptedControls = [...detail.controls]
    .filter((c) => Boolean(c.accepted))
    .sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity))

  const notEvaluatedControls = [...detail.controls]
    .filter((c) => (c.evaluationState === "not_evaluated" || (!c.evaluationState && c.failCount === 0)))
    .sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity))

  const evaluatedRate = detail.evaluatedPassRate ?? 0
  const effectiveRate = (detail.evaluatedPassCount === undefined || detail.notEvaluatedCount === undefined ? 0 : detail.effectivePassRate ?? 0)
  const actionableControlsFail = detail.actionableFailCount ?? detail.failCount
  const acceptedControlsFail = detail.acceptedFailCount ?? acceptedControls.length
  const evaluatedPass = detail.evaluatedPassCount ?? 0
  const testedPass =
    detail.testedPassCount ??
    (detail.benchmarkTestedPassCount ?? 0) + (detail.reportTestedPassCount ?? 0) + (detail.liveTestedPassCount ?? 0)
  const noFailurePass = detail.noFailureRecordedPassCount ?? Math.max(0, evaluatedPass - testedPass)
  const hasBenchmarkTests = testedPass > 0 || (detail.benchmarkTestedFailCount ?? 0) > 0
  const notEvaluated = detail.notEvaluatedCount ?? Math.max(0, detail.totalControls - detail.failCount)
  const effectivePassNum = Math.round(effectiveRate * detail.totalControls)
  const droppedControls = detail.droppedFailCount ?? 0
  const droppedChecks = detail.droppedCheckCount ?? 0
  const hasNotEval = notEvaluated > 0 || (Boolean(detail.coverageUnknown) || detail.evaluatedPassCount === undefined || detail.notEvaluatedCount === undefined)

  const evaluatedPctText = formatPassRatePct(evaluatedRate, {
    hasActionableFail: actionableControlsFail > 0,
    hasNotEvaluated: hasNotEval,
  })
  const effectivePctText = formatPassRatePct(effectiveRate, {
    hasActionableFail: actionableControlsFail > 0,
    hasNotEvaluated: hasNotEval,
  })
  const rawWidthPct = Math.max(0, evaluatedRate * (evaluatedRate <= 1 ? 100 : 1))
  const evaluatedWidthPct = Math.min(actionableControlsFail > 0 || hasNotEval ? 99.9 : 100, rawWidthPct)
  const barColor =
    evaluatedRate >= 0.8 ? "bg-green-500" : evaluatedRate >= 0.5 ? "bg-amber-500" : "bg-red-500"

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center gap-3">
        <a className="inline-flex items-center gap-1 rounded-lg border border-border bg-background px-2.5 py-1 text-[0.8rem] font-medium hover:bg-muted transition-colors" href="/compliance">← {t(locale, "common.back")}</a>
        <div>
          <h1 className="text-xl font-bold text-foreground">{detail.title}</h1>
          <p className="text-xs text-muted-foreground mt-0.5">
            {testedPass > 0
              ? t(locale, "compliance.framework.evaluatedPassRateWithBenchmark")
              : t(locale, "compliance.framework.evaluatedPassRate")}: {evaluatedPctText} &middot;{" "}
            {evaluatedPass}/{detail.totalControls} (
            {testedPass > 0
              ? t(locale, "compliance.counter.frameworksPassSplit", {
                  tested: String(testedPass),
                  noFailure: String(noFailurePass),
                })
              : t(locale, "compliance.framework.noFailureRecordedLabel")}
            ) &middot;{" "}
            {t(locale, "compliance.framework.effectivePassRate")}: {effectivePctText} ({effectivePassNum}/{detail.totalControls}) &middot;{" "}
            {t(locale, "compliance.framework.controls", { count: detail.totalControls })}
          </p>
        </div>
      </div>

      {detail.coverageUnknown && (
        <div
          role="status"
          className="rounded-md border border-amber-300/80 bg-amber-50/70 px-3 py-2 text-xs text-amber-800 dark:border-amber-900 dark:bg-amber-950/20 dark:text-amber-300"
        >
          {t(locale, "compliance.framework.coverageUnknownNotice")}
        </div>
      )}

      {/* Pass rate bar + counters */}
      <div className="rounded-lg border bg-card p-4 space-y-3">
        <div className="flex items-center justify-between text-sm">
          <span className="text-muted-foreground">
            {testedPass > 0
              ? t(locale, "compliance.framework.evaluatedPassRateWithBenchmark")
              : t(locale, "compliance.framework.evaluatedPassRate")}
          </span>
          <span
            className={`font-bold text-lg ${
              evaluatedRate >= 0.8
                ? "text-green-600"
                : evaluatedRate >= 0.5
                ? "text-amber-600"
                : "text-red-600"
            }`}
          >
            {evaluatedPctText}{" "}
            <span className="text-xs font-normal text-muted-foreground">
              ({evaluatedPass}/{detail.totalControls})
            </span>
          </span>
        </div>
        <div className="w-full bg-muted rounded-full h-2.5">
          <div className={`h-2.5 rounded-full ${barColor}`} style={{ width: `${evaluatedWidthPct}%` }} />
        </div>
        <p className="text-xs text-muted-foreground">{t(locale, "compliance.framework.failureOnlyNote")}</p>
        <div className="flex flex-wrap items-center gap-4 text-sm">
          {testedPass > 0 ? (
            <>
              <span className="text-green-600 font-medium">✓ {testedPass} {t(locale, "compliance.framework.testedBenchmarkLabel")}</span>
              <span className="text-emerald-600 font-medium">✓ {noFailurePass} {t(locale, "compliance.framework.noFailureRecordedLabel")}</span>
            </>
          ) : (
            <span className="text-green-600 font-medium">✓ {noFailurePass} {t(locale, "compliance.framework.noFailureRecordedLabel")}</span>
          )}
          <span className={`font-medium ${actionableControlsFail > 0 ? "text-red-600" : "text-muted-foreground"}`}>
            ✗ {actionableControlsFail} {t(locale, "compliance.framework.actionableFailed")}
          </span>
          {notEvaluated > 0 && (
            <Badge
              variant="outline"
              className="text-xs text-amber-700 border-amber-300 dark:text-amber-400 dark:border-amber-800"
            >
              ? {notEvaluated} {t(locale, "compliance.framework.notEvaluatedShort")}
            </Badge>
          )}
          {(droppedChecks > 0 || droppedControls > 0) && (
            <Badge
              variant="outline"
              className="text-xs text-muted-foreground border-muted-foreground/30"
            >
              {t(locale, "compliance.framework.droppedShort", { count: String(droppedChecks || droppedControls) })}
            </Badge>
          )}
          {(acceptedControlsFail > 0 || detail.failCount !== actionableControlsFail) && (
            <>
              {acceptedControlsFail > 0 && (
                <Badge
                  variant="outline"
                  className="text-xs text-muted-foreground border-muted-foreground/30"
                >
                  +{acceptedControlsFail} {t(locale, "compliance.framework.acceptedShort")}
                </Badge>
              )}
              <span className="text-xs text-muted-foreground">
                {t(locale, "compliance.framework.rawSummary", {
                  fail: String(detail.failCount),
                })}
              </span>
              <a
                href={COMPLIANCE_EXCEPTIONS_DOC_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs underline text-muted-foreground hover:text-foreground transition-colors"
              >
                {t(locale, "compliance.framework.exceptionsDocLink")}
              </a>
            </>
          )}
        </div>
      </div>

      {/* Main Controls table (actionable + evaluated passed) */}
      <div className="rounded-lg border bg-card overflow-hidden">
        <div className="px-4 py-3 border-b bg-muted/30">
          <h2 className="text-sm font-semibold">
            {t(locale, "compliance.framework.controls", { count: mainControls.length })}
          </h2>
        </div>
        <ControlsTable
          controls={mainControls}
          frameworkId={idDecoded}
          locale={locale}
          showAcceptedBadge={false}
          hasBenchmarkTests={hasBenchmarkTests}
        />
      </div>

      {/* Not-evaluated Controls (collapsed group) */}
      {notEvaluatedControls.length > 0 && (
        <details className="rounded-lg border border-amber-200/80 bg-card overflow-hidden dark:border-amber-900/60">
          <summary className="px-4 py-3 border-b bg-amber-50/40 dark:bg-amber-950/20 cursor-pointer text-sm font-semibold flex flex-wrap items-center justify-between gap-2 select-none">
            <span className="text-amber-800 dark:text-amber-300">
              {t(locale, "compliance.framework.notEvaluatedControlsGroup", { count: String(notEvaluatedControls.length) })}
            </span>
            <Badge
              variant="outline"
              className="text-[0.65rem] px-1.5 py-0 text-amber-700 border-amber-300 dark:text-amber-400 dark:border-amber-800"
            >
              {t(locale, "compliance.framework.notEvaluatedShort")}
            </Badge>
          </summary>
          <ControlsTable
            controls={notEvaluatedControls}
            frameworkId={idDecoded}
            locale={locale}
            showAcceptedBadge={false}
            showNotEvaluated={true}
          />
        </details>
      )}

      {/* Accepted-only Controls (collapsed group) */}
      {acceptedControls.length > 0 && (
        <details className="rounded-lg border bg-card overflow-hidden">
          <summary className="px-4 py-3 border-b bg-muted/30 cursor-pointer text-sm font-semibold flex flex-wrap items-center justify-between gap-2 select-none">
            <span>{t(locale, "compliance.framework.acceptedControlsGroup", { count: String(acceptedControls.length) })}</span>
            <Badge
              variant="outline"
              className="text-[0.65rem] px-1.5 py-0 text-muted-foreground border-muted-foreground/30"
            >
              {t(locale, "compliance.table.acceptedException")}
            </Badge>
          </summary>
          <div className="px-4 py-2 border-b bg-muted/10 flex justify-end">
            <a
              href={COMPLIANCE_EXCEPTIONS_DOC_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs underline text-muted-foreground hover:text-foreground transition-colors"
            >
              {t(locale, "compliance.framework.exceptionsDocLink")}
            </a>
          </div>
          <ControlsTable
            controls={acceptedControls}
            frameworkId={idDecoded}
            locale={locale}
            showAcceptedBadge={true}
            hasBenchmarkTests={hasBenchmarkTests}
          />
        </details>
      )}
    </div>
  )
}
