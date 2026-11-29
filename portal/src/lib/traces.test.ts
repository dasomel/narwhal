import { afterEach, describe, expect, it } from "vitest"
import { t } from "./i18n"
import {
  aggregateTraces,
  durationColor,
  extractServiceNames,
  formatDuration,
  grafanaTraceUrl,
  isGrafanaOnlyServices,
  percentile,
  summarizeTraces,
  TRACES_WINDOW_LIMIT,
  type TraceEntry,
} from "./traces"

const SAMPLE_TRACES: TraceEntry[] = [
  {
    traceID: "aaaa1111bbbb2222",
    serviceName: "grafana",
    operationName: "open session",
    duration: 1,
    startTime: 1_700_000_000_000,
    spanCount: 2,
  },
  {
    traceID: "aaaa1111bbbb3333",
    serviceName: "grafana",
    operationName: "open session",
    duration: 28,
    startTime: 1_700_000_060_000,
    spanCount: 4,
  },
  {
    traceID: "cccc1111dddd2222",
    serviceName: "grafana",
    operationName: "HTTP GET /metrics",
    duration: 568_000,
    startTime: 1_700_000_120_000,
    spanCount: 3,
  },
]

describe("percentile", () => {
  it("returns null for empty or invalid inputs", () => {
    expect(percentile([], 50)).toBeNull()
    expect(percentile([Number.NaN, -5, Number.POSITIVE_INFINITY], 95)).toBeNull()
  })

  it("returns exact boundary values for single and 20-element datasets", () => {
    expect(percentile([42], 50)).toBe(42)
    expect(percentile([42], 95)).toBe(42)

    const seq = Array.from({ length: 20 }, (_, i) => i + 1)
    expect(percentile(seq, 50)).toBe(10)
    expect(percentile(seq, 95)).toBe(19)
    expect(percentile(seq, 0)).toBe(1)
    expect(percentile(seq, 100)).toBe(20)
  })
})

describe("formatDuration", () => {
  it("formats ms, seconds, minutes, and hours cleanly", () => {
    expect(formatDuration(0)).toBe("0ms")
    expect(formatDuration(1)).toBe("1ms")
    expect(formatDuration(28)).toBe("28ms")
    expect(formatDuration(999)).toBe("999ms")
    expect(formatDuration(999.6)).toBe("1s")
    expect(formatDuration(1000)).toBe("1s")
    expect(formatDuration(1500)).toBe("1.5s")
    expect(formatDuration(12_340)).toBe("12.3s")
    expect(formatDuration(59_950)).toBe("1m")
    expect(formatDuration(60_000)).toBe("1m")
    expect(formatDuration(568_000)).toBe("9m 28s")
    expect(formatDuration(3_600_000)).toBe("1h")
    expect(formatDuration(3_660_000)).toBe("1h 1m")
  })

  it("returns em-dash for invalid durations", () => {
    expect(formatDuration(null)).toBe("—")
    expect(formatDuration(undefined)).toBe("—")
    expect(formatDuration(Number.NaN)).toBe("—")
    expect(formatDuration(-10)).toBe("—")
  })
})

describe("durationColor", () => {
  it("keeps existing ms thresholds", () => {
    expect(durationColor(0)).toBe("text-narwhal-success")
    expect(durationColor(99)).toBe("text-narwhal-success")
    expect(durationColor(100)).toBe("text-narwhal-warning")
    expect(durationColor(499)).toBe("text-narwhal-warning")
    expect(durationColor(500)).toBe("text-narwhal-danger")
  })
})

describe("aggregateTraces", () => {
  it("aggregates by (serviceName, operationName) and defaults to p95 descending", () => {
    const traces: TraceEntry[] = [
      ...SAMPLE_TRACES,
      {
        traceID: "eeee1111ffff2222",
        serviceName: "checkout",
        operationName: "open session",
        duration: 120,
        startTime: 1_700_000_090_000,
        spanCount: 5,
      },
    ]

    const groups = aggregateTraces(traces)
    expect(groups).toHaveLength(3)
    expect(groups.map((g) => `${g.serviceName}:${g.operationName}`)).toEqual([
      "grafana:HTTP GET /metrics",
      "checkout:open session",
      "grafana:open session",
    ])

    const grafanaSession = groups[2]
    expect(grafanaSession.count).toBe(2)
    expect(grafanaSession.p50Ms).toBe(1)
    expect(grafanaSession.p95Ms).toBe(28)
    expect(grafanaSession.maxMs).toBe(28)
    expect(grafanaSession.lastSeenMs).toBe(1_700_000_060_000)
    expect(grafanaSession.traces.map((t) => t.traceID)).toEqual([
      "aaaa1111bbbb3333",
      "aaaa1111bbbb2222",
    ])
  })
})

describe("summarizeTraces and self-telemetry detection", () => {
  it("detects Grafana-only self-telemetry and computes summary stats", () => {
    const summary = summarizeTraces(SAMPLE_TRACES)
    expect(summary).toEqual({
      serviceCount: 1,
      traceCount: 3,
      p50Ms: 28,
      p95Ms: 568_000,
      slowestOperation: {
        serviceName: "grafana",
        operationName: "HTTP GET /metrics",
        maxMs: 568_000,
      },
      isGrafanaSelfTelemetryOnly: true,
    })
  })

  it("clears self-telemetry notice when another service reports even while filtered to grafana", () => {
    const summary = summarizeTraces(SAMPLE_TRACES, ["checkout", "grafana"])
    expect(summary.isGrafanaSelfTelemetryOnly).toBe(false)
    expect(isGrafanaOnlyServices(["grafana"])).toBe(true)
    expect(isGrafanaOnlyServices(["grafana", "checkout"])).toBe(false)
    expect(isGrafanaOnlyServices([])).toBe(false)
    expect(extractServiceNames(SAMPLE_TRACES)).toEqual(["grafana"])
  })

  it("handles empty traces", () => {
    expect(summarizeTraces([])).toEqual({
      serviceCount: 0,
      traceCount: 0,
      p50Ms: null,
      p95Ms: null,
      slowestOperation: null,
      isGrafanaSelfTelemetryOnly: false,
    })
  })
})

describe("grafanaTraceUrl", () => {
  const prevClusterDomain = process.env.CLUSTER_BASE_DOMAIN
  const prevPublicDomain = process.env.NEXT_PUBLIC_CLUSTER_BASE_DOMAIN

  afterEach(() => {
    if (prevClusterDomain === undefined) delete process.env.CLUSTER_BASE_DOMAIN
    else process.env.CLUSTER_BASE_DOMAIN = prevClusterDomain
    if (prevPublicDomain === undefined) delete process.env.NEXT_PUBLIC_CLUSTER_BASE_DOMAIN
    else process.env.NEXT_PUBLIC_CLUSTER_BASE_DOMAIN = prevPublicDomain
  })

  it("builds a Grafana Explore URL with tempo uid and trace ID query", () => {
    const raw = grafanaTraceUrl(" 4bf92f3577b34da6a3ce929d0e0e4736 ", "narwhal.example.com")
    const url = new URL(raw)
    expect(url.origin).toBe("https://grafana.narwhal.example.com")
    expect(url.pathname).toBe("/explore")
    expect(url.searchParams.get("schemaVersion")).toBe("1")
    expect(url.searchParams.get("orgId")).toBe("1")
    const rawPanesParam = raw.match(/[?&]panes=([^&]+)/)?.[1]
    expect(rawPanesParam).toBeTruthy()
    const panes = JSON.parse(decodeURIComponent(rawPanesParam!))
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

  it("resolves CLUSTER_BASE_DOMAIN fallback chain when domain arg is omitted", () => {
    delete process.env.CLUSTER_BASE_DOMAIN
    delete process.env.NEXT_PUBLIC_CLUSTER_BASE_DOMAIN
    expect(grafanaTraceUrl("abc123")).toMatch(/^https:\/\/grafana\.local\.narwhal\.internal\/explore\?/)

    process.env.NEXT_PUBLIC_CLUSTER_BASE_DOMAIN = "public.narwhal.test"
    expect(grafanaTraceUrl("abc123")).toMatch(/^https:\/\/grafana\.public\.narwhal\.test\/explore\?/)

    process.env.CLUSTER_BASE_DOMAIN = "server.narwhal.test"
    expect(grafanaTraceUrl("abc123")).toMatch(/^https:\/\/grafana\.server\.narwhal\.test\/explore\?/)
  })
})

describe("self-telemetry i18n guidance", () => {
  it.each(["ko", "en"] as const)("points %s users only to alloy-logs OTLP with latest-N wording", (locale) => {
    const title = t(locale, "traces.selfTelemetryTitle", { count: TRACES_WINDOW_LIMIT })
    const body = t(locale, "traces.selfTelemetryBody", { count: TRACES_WINDOW_LIMIT })

    expect(title).toContain(String(TRACES_WINDOW_LIMIT))
    expect(body).toContain(String(TRACES_WINDOW_LIMIT))
    expect(body).toContain("k8s-monitoring-alloy-logs.monitoring.svc:4317")
    expect(body).toContain(":4318")
    expect(body).toContain("narwhal.io/otlp-ingest=true")
    expect(body).not.toContain("tempo.monitoring.svc")
  })
})
