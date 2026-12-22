import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// The SDK packages peer-depend on `@opentelemetry/api >=1.10.0 <1.11.0`. With api 1.9.x
// importing `@opentelemetry/sdk-node` throws (missing export SeverityNumber), and
// register() imports it outside any try. These tests load the real SDK the way
// instrumentation.ts does, so a lock that drifts below the peer range fails here.
let started: { shutdown: () => Promise<void> } | undefined

vi.mock("./lib/live-k8s-informer", () => ({ startLiveK8sInformer: vi.fn() }))
vi.mock("@opentelemetry/sdk-node", async (importOriginal) => {
  const real = await importOriginal<typeof import("@opentelemetry/sdk-node")>()
  class CapturedNodeSDK extends real.NodeSDK {
    start() {
      started = { shutdown: () => this.shutdown() }
      super.start()
    }
  }
  return { ...real, NodeSDK: CapturedNodeSDK }
})

describe("instrumentation register() with OTEL_ENABLED=true", () => {
  const originalEnv = { ...process.env }

  beforeEach(() => {
    vi.resetModules()
    started = undefined
    process.env = { ...originalEnv }
    process.env.NEXT_RUNTIME = "nodejs"
    process.env.OTEL_ENABLED = "true"
    // Closed local port: nothing is exported, and no network dependency exists.
    process.env.OTEL_EXPORTER_OTLP_ENDPOINT = "http://127.0.0.1:1"
  })

  afterEach(async () => {
    await started?.shutdown()
    process.env = originalEnv
    vi.restoreAllMocks()
  })

  it("loads the real SDK, starts it and records a span", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {})
    const { register } = await import("./instrumentation")

    await expect(register()).resolves.toBeUndefined()

    expect(started).toBeDefined()
    expect(warn).not.toHaveBeenCalledWith("[OTEL] SDK start failed:", expect.anything())
    const { trace } = await import("@opentelemetry/api")
    const span = trace.getTracer("instrumentation-test").startSpan("probe")
    expect(span.spanContext().traceId).toMatch(/^[0-9a-f]{32}$/)
    // Left unended on purpose: an ended span would be flushed to the closed port on shutdown.
    expect(span.isRecording()).toBe(true)
  })
})
