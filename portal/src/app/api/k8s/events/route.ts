import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { clusterContextErrorResponse, clusterTail, isDefaultClusterId, parseClusterId } from "@/lib/cluster-request"
import { getResourceEvents, ResourceEvent } from "@/lib/k8s-client"
import { cacheGetWithMeta, cacheSet } from "@/lib/valkey"
import { ValidationError, toValidationErrorBody, assertK8sNamespace } from "@/lib/validation"
import { namespaceVisible, requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"

export const dynamic = "force-dynamic"

export interface ResourceEventsResponse {
  events: ResourceEvent[]
  freshness: { source: "cache" | "live"; observedAt: string | null }
}

export async function GET(req: NextRequest) {
  const session = await auth()
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // 360-S3: ?cluster_id= selects the cluster (absent = default, keys and behavior unchanged).
  const parsed = parseClusterId(req.nextUrl.searchParams)
  if ("error" in parsed) return parsed.error
  const { clusterId } = parsed

  const { searchParams } = req.nextUrl
  const namespace = searchParams.get("namespace")
  const name = searchParams.get("name")

  if (!namespace || !name) {
    return NextResponse.json(
      { error: "ValidationError", message: "namespace and name are required parameters", field: "params" },
      { status: 400 }
    )
  }

  // The namespace is a caller-supplied parameter, and nothing checked whether the
  // caller may read it. Any session could name `iam`, `database` or
  // `platform-system` and read events from what runs there. Sibling routes
  // (/api/k8s/pods, /api/k8s/resource) already gate this way — see their comments
  // for why validation runs before authorization.
  try {
    assertK8sNamespace(namespace)
  } catch (err) {
    if (err instanceof ValidationError) {
      return NextResponse.json(toValidationErrorBody(err), { status: 400 })
    }
    throw err
  }

  // The scope is computed for the requested cluster; an unknown cluster is a 400 and an
  // unconfigured one a 503, both before any cache read.
  let scoped: Awaited<ReturnType<typeof requireEffectiveScope>>
  try {
    scoped = await requireEffectiveScope(session, clusterId)
  } catch (err) {
    const mapped = clusterContextErrorResponse(err, clusterId)
    if (mapped) return mapped
    throw err
  }
  if ("denied" in scoped) return scoped.denied
  const { scope } = scoped
  if (!namespaceVisible(namespace, scope)) {
    return withScopeHeader(NextResponse.json({ error: "Forbidden" }, { status: 403 }), scope)
  }

  const cacheKey = isDefaultClusterId(clusterId) ? cacheKeys.k8sEvents(namespace, name) : cacheKeys.k8sEventsForCluster(clusterId, namespace, name)
  try {
    const cached = await cacheGetWithMeta<ResourceEvent[]>(cacheKey)
    if (cached) {
      return withScopeHeader(
        NextResponse.json<ResourceEventsResponse>({ events: cached.value, freshness: { source: "cache", observedAt: cached.cachedAt } }),
        scope,
      )
    }
  } catch (err) {
    console.warn("[k8s-events-api] Cache lookup failed:", err)
  }

  try {
    const events = await getResourceEvents(namespace, name, ...clusterTail(clusterId))

    try {
      await cacheSet(cacheKey, events, cacheTtl("k8sEvents"))
    } catch (err) {
      console.warn("[k8s-events-api] Cache save failed:", err)
    }

    return withScopeHeader(
      NextResponse.json<ResourceEventsResponse>({ events, freshness: { source: "live", observedAt: new Date().toISOString() } }),
      scope,
    )
  } catch (err) {
    if (err instanceof ValidationError) {
      return NextResponse.json(toValidationErrorBody(err), { status: 400 })
    }
    const mapped = clusterContextErrorResponse(err, clusterId)
    if (mapped) return mapped
    console.error(`[k8s-events-api] Error fetching events for ${namespace}/${name}:`, err)
    return NextResponse.json({ error: "Internal Server Error", message: (err as Error).message }, { status: 500 })
  }
}
