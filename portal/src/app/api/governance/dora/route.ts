import { NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { getArgoAppsResult, type ArgoDependency } from "@/lib/argocd"
import { getCommitTimestamp, isGitSha } from "@/lib/gitea"
import { revisionLabel, type ArgoRevisionFields } from "@/lib/argo-revision"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { appVisible, requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import { assertPromQLSafe } from "@/lib/validation"
import { getDependencyUrl } from "@/lib/config"
import { fetchWithPolicy, readJsonWithPolicy } from "@/lib/http-client"

export const dynamic = "force-dynamic"

function prometheusUrl(): string {
  return getDependencyUrl("PROMETHEUS_URL", "http://localhost:9090")
}

// D1: ArgoCD's history[] entries carry no per-entry operation result — only
// operationState.phase reflects the outcome of the MOST RECENT operation.
// Older history entries therefore have no deployment-outcome evidence at all.
// Per the #51 discriminator (don't coerce "no evidence" into a valid value),
// those entries are "Unknown", not silently "Succeeded".
export type DoraDeploymentOutcome = "Succeeded" | "Failed" | "Unknown"

export interface DoraDeployment {
  app: string
  namespace: string
  revision: string
  deployedAt: string
  status: DoraDeploymentOutcome
}

export interface DoraPerApp {
  app: string
  namespace: string
  deploys: number
  lastDeployedAt: string | null
  leadTimeHours: number | null
  leadTimeMinutes: number | null
  // false when none of the app's revisions in the window is a git commit (Helm
  // chart-sourced Argo apps record a chart version): lead time is not applicable,
  // which is different from "applicable but unknown" (null with this true).
  leadTimeApplicable: boolean
}

export const DORA_METRIC_DEFINITION_VERSION = "dora-v2-2026-09-18"

export interface DoraMetrics {
  period: "7d"
  metricDefinitionVersion: string
  // #377: null only with dependency.state "unavailable" (ArgoCD could not be read),
  // never 0, so an outage does not read as "no deploys".
  deployFrequency: number | null
  totalDeploys: number | null
  leadTimeHours: number | null
  leadTimeMinutes: number | null
  // % of deployments with a KNOWN outcome (Succeeded|Failed) that failed.
  // null when no deployment in the window has outcome evidence — distinct
  // from 0%, which means "known outcomes, zero of them failed".
  changeFailureRate: number | null
  // #377: null with dependency.state "unavailable" (no deploy list to classify), never 0.
  knownOutcomeDeploys: number | null
  unknownOutcomeDeploys: number | null
  // mttrMinutes is derived from Prometheus ALERTS firing-episode duration,
  // NOT from an incident-lifecycle (start/ack/recovery-verification) model —
  // no ITSM/incident-command evidence source is wired up yet (see #106).
  // mttrSource makes that distinction explicit in the API response.
  mttrMinutes: number | null
  mttrSource: "alert-episode-duration"
  evidenceWindow: { start: string; end: string }
  dailyDeploys: { date: string; count: number }[]
  perApp: DoraPerApp[]
  recent: DoraDeployment[]
  // #377: additive. Absent on cached pre-#377 payloads, which were built from ok reads.
  dependency?: ArgoDependency
}

async function getMttrMinutes(sevenDaysAgoMs: number): Promise<number | null> {
  try {
    const end = Math.floor(Date.now() / 1000)
    const start = Math.floor(sevenDaysAgoMs / 1000)
    const promql = 'max by (alertname, namespace) (ALERTS{alertstate="firing",severity!="none"})'
    assertPromQLSafe(promql)

    const url = `${prometheusUrl()}/api/v1/query_range?query=${encodeURIComponent(promql)}&start=${start}&end=${end}&step=300`
    // D-OUTBOUND-378: same 5s budget, single attempt (matches PROM_POLICY's no-retry rule).
    const res = await fetchWithPolicy(url, { next: { revalidate: 0 } }, { timeoutMs: 5000, retry: false })
    if (!res.ok) {
      console.warn(`[dora-metrics] Prometheus query failed: ${res.status}`)
      return null
    }

    const data = await readJsonWithPolicy<{ data?: { result?: Array<{ values?: [number, string][] }> } }>(res)
    const results = data?.data?.result ?? []
    if (results.length === 0) return null

    const episodes: number[] = []
    const tolerance = 600 // 10 minutes tolerance to group consecutive points

    for (const r of results) {
      const values: [number, string][] = r.values ?? []
      if (values.length === 0) continue

      const timestamps = values.map(([ts]) => Number(ts)).sort((a, b) => a - b)

      let currentEpisodeStart = timestamps[0]
      let currentEpisodeLast = timestamps[0]

      for (let i = 1; i < timestamps.length; i++) {
        const ts = timestamps[i]
        if (ts - currentEpisodeLast <= tolerance) {
          currentEpisodeLast = ts
        } else {
          // Episode ended. Did it end within the window?
          if (currentEpisodeLast < end - 600) {
            const durationMinutes = Math.max(1, Math.round((currentEpisodeLast - currentEpisodeStart + 300) / 60))
            episodes.push(durationMinutes)
          }
          currentEpisodeStart = ts
          currentEpisodeLast = ts
        }
      }

      // Final episode
      if (currentEpisodeLast < end - 600) {
        const durationMinutes = Math.max(1, Math.round((currentEpisodeLast - currentEpisodeStart + 300) / 60))
        episodes.push(durationMinutes)
      }
    }

    if (episodes.length === 0) return null
    const totalMinutes = episodes.reduce((sum, d) => sum + d, 0)
    return Math.round(totalMinutes / episodes.length)
  } catch (err) {
    console.warn("[dora-metrics] MTTR query failed:", err)
    return null
  }
}

export async function GET() {
  const session = await auth()
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const scoped = await requireEffectiveScope(session)
  if ("denied" in scoped) return scoped.denied
  const { scope } = scoped
  // v2 prefix: response shape changed (nullable changeFailureRate, outcome
  // evidence fields) — keep old cached v1 payloads from being served as-is.
  const cacheKey = cacheKeys.governanceDoraV2(scope.fingerprint)
  try {
    const cached = await cacheGet<DoraMetrics>(cacheKey)
    if (cached) return withScopeHeader(NextResponse.json(cached), scope)
  } catch (err) {
    console.warn("[governance/dora] Cache lookup failed:", err)
  }

  try {
    const argo = await getArgoAppsResult()
    // D-377-DORA: ArgoCD unreadable means the deploy history is unknown, not empty. The
    // degraded value carries null counts plus the dependency state and is never cached
    // (D-377-NOCACHE). Reason: a 0 deploys/day card read as a healthy-but-idle platform.
    // D-377-DORA-MTTR: MTTR comes from Prometheus/Alertmanager, not ArgoCD, so it is still
    // computed during an outage and the widget shows it beside the unavailable deploy
    // metrics. Cost: one extra Prometheus query on the degraded path (5s budget, no retry).
    if (argo.state === "unavailable") {
      const nowIso = new Date().toISOString()
      const degraded: DoraMetrics = {
        period: "7d",
        metricDefinitionVersion: DORA_METRIC_DEFINITION_VERSION,
        deployFrequency: null,
        totalDeploys: null,
        leadTimeHours: null,
        leadTimeMinutes: null,
        changeFailureRate: null,
        knownOutcomeDeploys: null,
        unknownOutcomeDeploys: null,
        mttrMinutes: await getMttrMinutes(Date.now() - 7 * 24 * 60 * 60 * 1000),
        mttrSource: "alert-episode-duration",
        evidenceWindow: { start: nowIso, end: nowIso },
        dailyDeploys: [],
        perApp: [],
        recent: [],
        dependency: { state: "unavailable", ...(argo.reason ? { reason: argo.reason } : {}) },
      }
      return withScopeHeader(NextResponse.json(degraded), scope)
    }
    const apps = argo.apps.filter((app) =>
      appVisible(app.spec.project ?? "default", app.spec.destination?.namespace ?? app.metadata.namespace ?? "default", scope),
    )

    const now = Date.now()
    const sevenDaysAgo = now - 7 * 24 * 60 * 60 * 1000

    interface FlatDeploy {
      app: string
      namespace: string
      // Unset for a multi-source deployment, see below.
      revision?: string
      recorded: ArgoRevisionFields
      deployedAt: string
      deployedAtMs: number
      isLatest: boolean
      phase?: string
    }

    const deployments: FlatDeploy[] = []

    for (const app of apps) {
      const history = app.status.history ?? []
      const namespace = app.spec.destination?.namespace || "default"
      const appName = app.metadata.name
      const phase = app.status.operationState?.phase

      for (let i = 0; i < history.length; i++) {
        const h = history[i]
        const deployedAtMs = new Date(h.deployedAt).getTime()
        if (deployedAtMs > sevenDaysAgo) {
          deployments.push({
            app: appName,
            namespace,
            revision: h.revision,
            recorded: h,
            deployedAt: h.deployedAt,
            deployedAtMs,
            isLatest: i === history.length - 1,
            phase,
          })
        }
      }
    }

    // Sort deployments: newest first
    deployments.sort((a, b) => b.deployedAtMs - a.deployedAtMs)

    // Parallel fetch unique commit SHAs from Gitea. Chart-sourced apps record a Helm
    // chart version (86.2.3, v1.20.2) as the revision; that is not a commit, so it is
    // never sent to Gitea. A multi-source deployment records one revision per source and
    // nothing says which one was deployed, so none is looked up: it counts as a
    // deployment without a lead time rather than borrowing one source's commit.
    const uniqueShas = Array.from(new Set(deployments.flatMap(d => d.revision && isGitSha(d.revision) ? [d.revision] : [])))
    const commitTimeMap: Record<string, string | null> = {}
    await Promise.all(
      uniqueShas.map(async sha => {
        commitTimeMap[sha] = await getCommitTimestamp(sha)
      })
    )

    const recent: DoraDeployment[] = []
    const appStatsMap: Record<string, {
      app: string
      namespace: string
      deploys: number
      lastDeployedAtMs: number | null
      lastDeployedAt: string | null
      leadTimeSumMs: number
      leadTimeCount: number
      hasGitRevision: boolean
    }> = {}

    let totalLeadTimeSumMs = 0
    let totalLeadTimeCount = 0
    let failedDeploysCount = 0
    let knownOutcomeCount = 0

    for (const d of deployments) {
      // D1: only the latest history entry has any outcome evidence
      // (operationState.phase describes the most recent operation only).
      // A definite phase there maps to Succeeded/Failed; anything else
      // (including older entries) is Unknown — never assumed Succeeded.
      let status: DoraDeploymentOutcome = "Unknown"
      if (d.isLatest) {
        if (d.phase === "Failed" || d.phase === "Error") status = "Failed"
        else if (d.phase === "Succeeded") status = "Succeeded"
      }
      if (status !== "Unknown") {
        knownOutcomeCount++
        if (status === "Failed") failedDeploysCount++
      }

      if (recent.length < 20) {
        recent.push({
          app: d.app,
          namespace: d.namespace,
          revision: revisionLabel(d.recorded, { short: true }) ?? "-",
          deployedAt: d.deployedAt,
          status,
        })
      }

      if (!appStatsMap[d.app]) {
        appStatsMap[d.app] = {
          app: d.app,
          namespace: d.namespace,
          deploys: 0,
          lastDeployedAtMs: null,
          lastDeployedAt: null,
          leadTimeSumMs: 0,
          leadTimeCount: 0,
          hasGitRevision: false,
        }
      }
      const stats = appStatsMap[d.app]
      stats.deploys++
      // Multi-source with a git source: lead time is unknown, not inapplicable.
      if ([d.revision, ...(d.recorded.revisions ?? [])].some(r => r && isGitSha(r))) stats.hasGitRevision = true
      if (stats.lastDeployedAtMs === null || d.deployedAtMs > stats.lastDeployedAtMs) {
        stats.lastDeployedAtMs = d.deployedAtMs
        stats.lastDeployedAt = d.deployedAt
      }

      const commitDateStr = d.revision ? commitTimeMap[d.revision] : null
      if (commitDateStr) {
        const commitTimeMs = new Date(commitDateStr).getTime()
        // D2: Clamp clock skew to a measured zero; invalid timestamps remain unknown.
        // Cost: skew is hidden in the duration; drop skewed samples here if that policy changes.
        const leadTimeMs = Math.max(0, d.deployedAtMs - commitTimeMs)
        if (Number.isFinite(leadTimeMs)) {
          stats.leadTimeSumMs += leadTimeMs
          stats.leadTimeCount++
          totalLeadTimeSumMs += leadTimeMs
          totalLeadTimeCount++
        }
      }
    }

    const perApp: DoraPerApp[] = Object.values(appStatsMap).map(stats => {
      const leadTimeHours = stats.leadTimeCount > 0 
        ? Math.round((stats.leadTimeSumMs / stats.leadTimeCount / 3600000) * 10) / 10
        : null

      return {
        app: stats.app,
        namespace: stats.namespace,
        deploys: stats.deploys,
        lastDeployedAt: stats.lastDeployedAt,
        leadTimeHours,
        leadTimeMinutes: stats.leadTimeCount > 0 ? stats.leadTimeSumMs / stats.leadTimeCount / 60000 : null,
        leadTimeApplicable: stats.hasGitRevision,
      }
    })

    perApp.sort((a, b) => b.deploys - a.deploys)
    const perAppSlice = perApp.slice(0, 15)

    const dailyDeploys: { date: string; count: number }[] = []
    for (let i = 6; i >= 0; i--) {
      const d = new Date(now - i * 24 * 60 * 60 * 1000)
      const month = String(d.getMonth() + 1).padStart(2, "0")
      const date = String(d.getDate()).padStart(2, "0")
      dailyDeploys.push({ date: `${month}-${date}`, count: 0 })
    }

    for (const d of deployments) {
      const deployDate = new Date(d.deployedAtMs)
      const month = String(deployDate.getMonth() + 1).padStart(2, "0")
      const date = String(deployDate.getDate()).padStart(2, "0")
      const dateStr = `${month}-${date}`

      const day = dailyDeploys.find(day => day.date === dateStr)
      if (day) {
        day.count++
      }
    }

    const deployFrequency = Math.round((deployments.length / 7) * 10) / 10
    const leadTimeHours = totalLeadTimeCount > 0
      ? Math.round((totalLeadTimeSumMs / totalLeadTimeCount / 3600000) * 10) / 10
      : null
    // D1: rate is over KNOWN outcomes only; null (not 0%) when nothing in
    // the window has outcome evidence, so "no data" never renders as a
    // false-healthy 0% failure rate.
    const changeFailureRate = knownOutcomeCount > 0
      ? Math.round((failedDeploysCount / knownOutcomeCount) * 100)
      : null

    const mttrMinutes = await getMttrMinutes(sevenDaysAgo)

    const result: DoraMetrics = {
      period: "7d",
      metricDefinitionVersion: DORA_METRIC_DEFINITION_VERSION,
      deployFrequency,
      totalDeploys: deployments.length,
      leadTimeHours,
      // D1: Add precise minutes while preserving legacy hours and the v2 cache contract.
      // Cost: old cached values stay rounded until TTL expiry; UI falls back to hours.
      // Escape hatch: remove the additive field once all consumers use a versioned replacement.
      leadTimeMinutes: totalLeadTimeCount > 0 ? totalLeadTimeSumMs / totalLeadTimeCount / 60000 : null,
      changeFailureRate,
      knownOutcomeDeploys: knownOutcomeCount,
      unknownOutcomeDeploys: deployments.length - knownOutcomeCount,
      mttrMinutes,
      mttrSource: "alert-episode-duration",
      evidenceWindow: { start: new Date(sevenDaysAgo).toISOString(), end: new Date(now).toISOString() },
      dailyDeploys,
      perApp: perAppSlice,
      recent,
      dependency: { state: "ok" },
    }

    // ArgoCD가 일시적으로 빈 목록을 반환한 경우(0건)는 캐시에 박제하지 않는다
    if (deployments.length > 0) {
      try {
        await cacheSet(cacheKey, result, cacheTtl("governanceDoraV2"))
      } catch (err) {
        console.warn("[governance/dora] Cache save failed:", err)
      }
    }

    return withScopeHeader(NextResponse.json(result), scope)
  } catch (err) {
    console.error("[governance/dora]", err)
    // D1: source evidence (ArgoCD/Prometheus) failed entirely — report
    // changeFailureRate as null (unknown), not 0 (which would read as
    // false-healthy), per the same rule applied to the happy path above.
    const nowIso = new Date().toISOString()
    return withScopeHeader(NextResponse.json({
      period: "7d",
      metricDefinitionVersion: DORA_METRIC_DEFINITION_VERSION,
      deployFrequency: 0,
      totalDeploys: 0,
      leadTimeHours: null,
      leadTimeMinutes: null,
      changeFailureRate: null,
      knownOutcomeDeploys: 0,
      unknownOutcomeDeploys: 0,
      mttrMinutes: null,
      mttrSource: "alert-episode-duration",
      evidenceWindow: { start: nowIso, end: nowIso },
      dailyDeploys: [],
      perApp: [],
      recent: [],
    }), scope)
  }
}
