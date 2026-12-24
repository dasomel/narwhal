"use client"

import { Card } from "@/components/ui/card"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useT } from "@/lib/i18n-client"
import { statusPillClass } from "./status-colors"
import type { PlatformStatus } from "@/types/api"
import type { TranslationKey } from "@/lib/i18n"

const headlineKey: Record<PlatformStatus["overall"], TranslationKey> = {
  healthy: "status.headline.healthy",
  degraded: "status.headline.degraded",
  down: "status.headline.down",
  unknown: "status.headline.unknown",
}

const badgeKey: Record<PlatformStatus["overall"], TranslationKey> = {
  healthy: "status.badge.healthy",
  degraded: "status.badge.degraded",
  down: "status.badge.down",
  unknown: "status.badge.unknown",
}

export function OverallBanner({ status }: { status: PlatformStatus }) {
  const t = useT()

  // Components that could not be read are "unknown", never counted as degraded (#1180).
  const problems = status.components.filter((c) => c.status === "degraded" || c.status === "down")
  const unread = status.components.filter((c) => c.status === "unknown")
  const counted = (list: typeof unread) => ({ count: list.length, names: list.map((c) => c.name).join(", ") })

  function buildHeadline(): string {
    if (status.overall === "healthy") return t(headlineKey.healthy)
    if (status.overall !== "unknown" && problems.length > 0) return t(headlineKey[status.overall], counted(problems))
    const parts: string[] = []
    if (status.incidents.length > 0) parts.push(t("status.headline.incidents", { count: status.incidents.length }))
    if (unread.length > 0) parts.push(t("status.headline.unknown", counted(unread)))
    else if (status.nodes === null) parts.push(t("status.headline.incomplete"))
    return parts.join(" · ")
  }
  const headline = buildHeadline()

  return (
    <Card className="p-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <Tooltip>
          <TooltipTrigger className="flex items-center gap-3 text-left cursor-default">
            <span
              className={`shrink-0 rounded-full px-3 py-1 text-sm font-semibold ${statusPillClass[status.overall]}`}
            >
              {t(badgeKey[status.overall])}
            </span>
            <span className="text-lg font-semibold text-foreground">{headline}</span>
          </TooltipTrigger>
          <TooltipContent>{status.summary}</TooltipContent>
        </Tooltip>
        <div className="flex items-center gap-4 text-sm text-muted-foreground shrink-0">
          <span>
            {status.nodes ? t("status.nodes.label", { ready: status.nodes.ready, total: status.nodes.total }) : t("status.nodes.unavailable")}
          </span>
          <span className="hidden sm:inline">
            {t("status.generatedAt", { time: new Date(status.generatedAt).toLocaleTimeString() })}
          </span>
        </div>
      </div>
    </Card>
  )
}
