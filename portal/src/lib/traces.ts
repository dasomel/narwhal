import { getClusterBaseDomain } from "./tools"

export interface TraceEntry {
  traceID: string
  serviceName: string
  operationName: string
  duration: number
  startTime: number
  spanCount: number
}

export interface AggregatedTraceGroup {
  key: string
  serviceName: string
  operationName: string
  count: number
  p50Ms: number
  p95Ms: number
  maxMs: number
  lastSeenMs: number
  traces: TraceEntry[]
}

export interface SlowestOperationSummary {
  serviceName: string
  operationName: string
  maxMs: number
}

export interface TraceSummary {
  serviceCount: number
  traceCount: number
  p50Ms: number | null
  p95Ms: number | null
  slowestOperation: SlowestOperationSummary | null
  isGrafanaSelfTelemetryOnly: boolean
}

const GRAFANA_SERVICE_NAME = "grafana"
const TEMPO_DATASOURCE_UID = "tempo"
export const TRACES_WINDOW_LIMIT = 100

export function durationColor(ms: number): string {
  if (ms < 100) return "text-narwhal-success"
  if (ms < 500) return "text-narwhal-warning"
  return "text-narwhal-danger"
}

/** Nearest-rank percentile over finite non-negative numbers. Returns null when empty. */
export function percentile(values: readonly number[], p: number): number | null {
  const valid = values.filter((v) => Number.isFinite(v) && v >= 0).sort((a, b) => a - b)
  if (valid.length === 0) return null
  const clamped = Math.min(100, Math.max(0, p))
  if (clamped === 0) return valid[0]
  const index = Math.min(valid.length - 1, Math.max(0, Math.ceil((clamped / 100) * valid.length) - 1))
  return valid[index]
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return "—"
  const roundedMs = Math.round(ms)
  if (roundedMs < 1000) return `${roundedMs}ms`
  if (roundedMs < 60_000) {
    const secs = roundedMs / 1000
    const formatted = Number(secs.toFixed(roundedMs < 10_000 ? 2 : 1))
    if (formatted < 60) return `${formatted}s`
  }
  const totalSeconds = Math.round(roundedMs / 1000)
  const hours = Math.floor(totalSeconds / 3600)
  const mins = Math.floor((totalSeconds % 3600) / 60)
  const secs = totalSeconds % 60
  if (hours > 0) {
    return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`
  }
  return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`
}

export function extractServiceNames(traces: readonly TraceEntry[]): string[] {
  const names = new Set<string>()
  for (const trace of traces) {
    const name = trace.serviceName.trim()
    if (name) names.add(name)
  }
  return Array.from(names).sort((a, b) => a.localeCompare(b))
}

export function isGrafanaOnlyServices(services: readonly string[]): boolean {
  const unique = Array.from(new Set(services.map((s) => s.trim()).filter(Boolean)))
  return unique.length === 1 && unique[0] === GRAFANA_SERVICE_NAME
}

/**
 * Group raw traces by (serviceName, operationName) with p50/p95/max latencies.
 * Default ordering is p95 descending so slowest operations surface first.
 */
export function aggregateTraces(traces: readonly TraceEntry[]): AggregatedTraceGroup[] {
  const buckets = new Map<string, { serviceName: string; operationName: string; items: TraceEntry[] }>()
  for (const trace of traces) {
    const serviceName = trace.serviceName.trim()
    const operationName = trace.operationName.trim()
    const key = `${serviceName}\0${operationName}`
    const existing = buckets.get(key)
    if (existing) {
      existing.items.push(trace)
    } else {
      buckets.set(key, { serviceName, operationName, items: [trace] })
    }
  }

  const groups: AggregatedTraceGroup[] = []
  for (const [key, bucket] of buckets) {
    const durations = bucket.items.map((item) => item.duration)
    const sortedTraces = [...bucket.items].sort((a, b) => {
      if (b.duration !== a.duration) return b.duration - a.duration
      return b.startTime - a.startTime
    })
    let maxMs = 0
    let lastSeenMs = 0
    for (const item of bucket.items) {
      if (Number.isFinite(item.duration) && item.duration > maxMs) maxMs = item.duration
      if (Number.isFinite(item.startTime) && item.startTime > lastSeenMs) lastSeenMs = item.startTime
    }
    groups.push({
      key,
      serviceName: bucket.serviceName,
      operationName: bucket.operationName,
      count: bucket.items.length,
      p50Ms: percentile(durations, 50) ?? 0,
      p95Ms: percentile(durations, 95) ?? 0,
      maxMs,
      lastSeenMs,
      traces: sortedTraces,
    })
  }

  return groups.sort((a, b) => {
    if (b.p95Ms !== a.p95Ms) return b.p95Ms - a.p95Ms
    if (b.count !== a.count) return b.count - a.count
    const svcCmp = a.serviceName.localeCompare(b.serviceName)
    return svcCmp !== 0 ? svcCmp : a.operationName.localeCompare(b.operationName)
  })
}

export function summarizeTraces(
  traces: readonly TraceEntry[],
  reportedServices?: readonly string[],
): TraceSummary {
  const servicesInData = extractServiceNames(traces)
  const coverageServices =
    reportedServices && reportedServices.length > 0 ? reportedServices : servicesInData
  if (traces.length === 0) {
    return {
      serviceCount: 0,
      traceCount: 0,
      p50Ms: null,
      p95Ms: null,
      slowestOperation: null,
      isGrafanaSelfTelemetryOnly: isGrafanaOnlyServices(coverageServices),
    }
  }

  const durations = traces.map((trace) => trace.duration)
  const groups = aggregateTraces(traces)
  let slowest: AggregatedTraceGroup | null = null
  for (const group of groups) {
    if (
      !slowest ||
      group.maxMs > slowest.maxMs ||
      (group.maxMs === slowest.maxMs && group.p95Ms > slowest.p95Ms)
    ) {
      slowest = group
    }
  }

  return {
    serviceCount: servicesInData.length,
    traceCount: traces.length,
    p50Ms: percentile(durations, 50),
    p95Ms: percentile(durations, 95),
    slowestOperation: slowest
      ? {
          serviceName: slowest.serviceName,
          operationName: slowest.operationName,
          maxMs: slowest.maxMs,
        }
      : null,
    isGrafanaSelfTelemetryOnly: isGrafanaOnlyServices(coverageServices),
  }
}

// D-TRACES-GRAFANA-URL: Deep-link into Grafana Explore with Tempo datasource uid "tempo"
// (provisioned by the cluster Tempo datasource lane) and TraceQL trace ID query, reusing
// getClusterBaseDomain() from tools.ts instead of duplicating env fallback rules.
// Cost: assumes Tempo datasource uid is "tempo"; escape hatch: change TEMPO_DATASOURCE_UID.
export function grafanaTraceUrl(traceID: string, clusterBaseDomain?: string): string {
  const domain = clusterBaseDomain?.trim() || getClusterBaseDomain()
  const panes = JSON.stringify({
    a: {
      datasource: TEMPO_DATASOURCE_UID,
      queries: [
        {
          refId: "A",
          datasource: { type: "tempo", uid: TEMPO_DATASOURCE_UID },
          queryType: "traceql",
          query: traceID.trim(),
        },
      ],
    },
  })
  return `https://grafana.${domain}/explore?schemaVersion=1&panes=${encodeURIComponent(panes)}&orgId=1`
}
