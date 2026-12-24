export async function register() {
  // H-8: AUTH_MOCK 운영 환경 차단 (부팅 시점 이중 가드)
  if (process.env.NODE_ENV === "production" && process.env.AUTH_MOCK === "true") {
    throw new Error("AUTH_MOCK is forbidden in production")
  }

  // Live event source for `/live`: start the Kubernetes Events informer. Node.js
  // runtime only (it uses ioredis + streaming fetch); dynamic import keeps it out
  // of the edge bundle. Without this the live stream has no producer.
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { startLiveK8sInformer } = await import("./lib/live-k8s-informer")
    startLiveK8sInformer()
  }

  if (process.env.NEXT_RUNTIME === "nodejs" && process.env.OTEL_ENABLED === "true") {
    // D-OTEL-ENDPOINT: the deployment never sets OTEL_EXPORTER_OTLP_ENDPOINT, so the
    // in-cluster Tempo OTLP/HTTP endpoint is the intended default in every environment.
    const endpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT || "http://tempo.monitoring.svc.cluster.local:4318"

    const { getAppVersion } = await import("./lib/app-version")
    const { NodeSDK } = await import("@opentelemetry/sdk-node")
    const { resourceFromAttributes } = await import("@opentelemetry/resources")
    const { OTLPTraceExporter } = await import(
      "@opentelemetry/exporter-trace-otlp-http"
    )
    const { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } = await import(
      "@opentelemetry/semantic-conventions"
    )
    const { getNodeAutoInstrumentations } = await import(
      "@opentelemetry/auto-instrumentations-node"
    )

    const exporter = new OTLPTraceExporter({
      url: `${endpoint}/v1/traces`,
    })

    const sdk = new NodeSDK({
      resource: resourceFromAttributes({
        [ATTR_SERVICE_NAME]: process.env.OTEL_SERVICE_NAME ?? "idp-portal",
        [ATTR_SERVICE_VERSION]: getAppVersion().version,
      }),
      traceExporter: exporter,
      instrumentations: [
        getNodeAutoInstrumentations({
          "@opentelemetry/instrumentation-fs": { enabled: false },
        }),
      ],
    })

    try {
      sdk.start()
    } catch (err) {
      console.warn("[OTEL] SDK start failed:", err)
    }
  }
}
