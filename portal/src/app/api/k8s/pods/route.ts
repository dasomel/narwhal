import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { clusterContextErrorResponse, clusterTail, isDefaultClusterId, parseClusterId } from "@/lib/cluster-request"
import { getPodsList, PodSummary } from "@/lib/k8s-client"
import { cacheGetWithMeta, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import { ValidationError, toValidationErrorBody, assertK8sNamespace } from "@/lib/validation"
import { namespaceVisible, requireEffectiveScope, withScopeHeader } from "@/lib/scope"

export const dynamic = "force-dynamic"

export interface PodListResponse {
  pods: PodSummary[]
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
  const app = searchParams.get("app") || undefined

  if (!namespace) {
    return NextResponse.json(
      { error: "ValidationError", message: "namespace is required", field: "namespace" },
      { status: 400 }
    )
  }

  // The namespace is a caller-supplied parameter, and nothing checked whether the
  // caller may read it. Any session could name `iam`, `database` or
  // `platform-system` and read what runs there — pod details carry images, nodes,
  // env var names and container state. The namespace list itself is scoped now
  // (/api/namespaces), so leaving this open would just mean guessing a name.
  //
  // VALIDATE BEFORE AUTHORIZING. The scope patterns are prefix matches, so a value
  // like "platform-system/../iam" satisfies `platform-*` while naming a different
  // namespace. The downstream getPodsList/getPodDetail do call assertK8sNamespace
  // and would reject it, but that makes the rejection incidental: the authorization
  // decision would have been made on a string that is not a namespace, and it is
  // also what the cache key is built from. Deciding on a canonical value keeps the
  // guard from depending on a check further down the call stack.
  //
  // The cache keys here are already namespace-scoped, so the authorization gap was
  // a missing check rather than a leak between callers.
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

  const cacheKey = isDefaultClusterId(clusterId) ? cacheKeys.k8sPods(namespace, app) : cacheKeys.k8sPodsForCluster(clusterId, namespace, app)
  try {
    const cached = await cacheGetWithMeta<PodSummary[]>(cacheKey)
    if (cached) {
      return withScopeHeader(
        NextResponse.json<PodListResponse>({ pods: cached.value, freshness: { source: "cache", observedAt: cached.cachedAt } }),
        scope,
      )
    }
  } catch (err) {
    console.warn("[k8s-pods-api] Cache lookup failed:", err)
  }

  try {
    const pods = await getPodsList(namespace, app, ...clusterTail(clusterId))
    
    try {
      await cacheSet(cacheKey, pods, cacheTtl("k8sPods"))
    } catch (err) {
      console.warn("[k8s-pods-api] Cache save failed:", err)
    }

    return withScopeHeader(
      NextResponse.json<PodListResponse>({ pods, freshness: { source: "live", observedAt: new Date().toISOString() } }),
      scope,
    )
  } catch (err) {
    if (err instanceof ValidationError) {
      return NextResponse.json(toValidationErrorBody(err), { status: 400 })
    }
    const mapped = clusterContextErrorResponse(err, clusterId)
    if (mapped) return mapped
    console.error("[k8s-pods-api] Error listing pods:", err)
    return NextResponse.json({ error: "Internal Server Error", message: (err as Error).message }, { status: 500 })
  }
}
