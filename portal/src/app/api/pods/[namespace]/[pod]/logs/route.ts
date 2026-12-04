import { NextResponse } from "next/server"
import { auth } from "@/lib/auth"
import { getK8sApiServer } from "@/lib/config"
import { getK8sBearerToken } from "@/lib/k8s-token"
import { K8S_POLICY } from "@/lib/k8s-client"
import { fetchWithPolicy, readTextWithPolicy } from "@/lib/http-client"
import { cacheGet, cacheSet } from "@/lib/valkey"
import { cacheKeys, cacheTtl } from "@/lib/cache-keys"
import {
  assertK8sName,
  assertK8sNamespace,
  safeK8sSegment,
  ValidationError,
  toValidationErrorBody,
} from "@/lib/validation"
import { namespaceVisible, requireEffectiveScope, withScopeHeader } from "@/lib/scope"

export const dynamic = "force-dynamic"

export interface PodLogsResponse {
  logs: string
  container: string
  pod: string
  namespace: string
}

const ALLOWED_ROLES = ["cluster-admin", "developer", "viewer"]
// D-LOGS-CAP-378: ask the API server to stop at 4 MiB so a verbose log tail stays under the
// 8 MiB fetchWithPolicy cap instead of erroring. Cost: very long lines can truncate the tail.
const LOG_LIMIT_BYTES = 4 * 1024 * 1024
const CONTAINER_NAME_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/

export async function GET(
  req: Request,
  { params }: { params: Promise<{ namespace: string; pod: string }> }
): Promise<NextResponse> {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { namespace, pod } = await params
  try {
    assertK8sNamespace(namespace)
    assertK8sName(pod, "pod")
  } catch (err) {
    if (err instanceof ValidationError) {
      return NextResponse.json(toValidationErrorBody(err), { status: 400 })
    }
    throw err
  }

  // portal#33: check effective scope before ALLOWED_ROLES so empty-scope callers
  // receive ACCESS_NOT_GRANTED rather than a generic 403, then enforce role and
  // per-namespace visibility (which returns plain 403 without ACCESS_NOT_GRANTED).
  const scoped = await requireEffectiveScope(session)
  if ("denied" in scoped) return scoped.denied
  const { scope } = scoped

  const role = session.user?.role
  if (!role || !ALLOWED_ROLES.includes(role)) {
    return withScopeHeader(NextResponse.json({ error: "Forbidden" }, { status: 403 }), scope)
  }

  if (!namespaceVisible(namespace, scope)) {
    return withScopeHeader(NextResponse.json({ error: "Forbidden" }, { status: 403 }), scope)
  }

  const { searchParams } = new URL(req.url)
  const container = searchParams.get("container") ?? ""
  if (container && !CONTAINER_NAME_RE.test(container)) {
    return withScopeHeader(
      NextResponse.json(
        { error: "ValidationError", message: "invalid container name", field: "container" },
        { status: 400 },
      ),
      scope,
    )
  }
  // D-LOGS-CAP-378: a non-numeric/non-positive tailLines falls back to 200 (was NaN).
  const requestedTail = Number(searchParams.get("tailLines") ?? "200")
  const tailLines = Number.isFinite(requestedTail) && requestedTail > 0 ? Math.min(Math.floor(requestedTail), 1000) : 200
  const previous = searchParams.get("previous") === "true"

  const cacheKey = cacheKeys.podsLogs(namespace, pod, container, tailLines, previous)
  const cached = await cacheGet<PodLogsResponse>(cacheKey)
  if (cached) return withScopeHeader(NextResponse.json(cached), scope)

  try {
    const query = new URLSearchParams({ tailLines: String(tailLines), limitBytes: String(LOG_LIMIT_BYTES) })
    if (container) query.set("container", container)
    if (previous) query.set("previous", "true")

    const path = `/api/v1/namespaces/${safeK8sSegment(namespace)}/pods/${safeK8sSegment(pod)}/log?${query}`
    // D-OUTBOUND-378: was unbounded; K8S_POLICY (no retry) + the 10s default now bounds it.
    // A one-shot tailLines read, not a `follow=true` stream.
    const res = await fetchWithPolicy(
      `${getK8sApiServer()}${path}`,
      {
        headers: {
          // Reads the projected serviceAccountToken file each call (cached briefly,
          // auto-refreshed) instead of a token captured once at module load — see
          // src/lib/k8s-token.ts (Portal #20).
          Authorization: `Bearer ${getK8sBearerToken()}`,
          // K8s pod-log subresource rejects `Accept: text/plain` with 406 on this API server;
          // `*/*` returns the plain-text log body (we read it via readTextWithPolicy below).
          Accept: "*/*",
        },
      },
      K8S_POLICY,
    )

    if (!res.ok) {
      const errText = await readTextWithPolicy(res).catch(() => "")
      console.error(`[api/pods/logs] K8s API ${res.status}: ${path}`, errText)
      return NextResponse.json({ error: `K8s API error: ${res.status}` }, { status: res.status })
    }

    const logs = await readTextWithPolicy(res)
    const result: PodLogsResponse = {
      logs,
      container: container || "default",
      pod,
      namespace,
    }

    await cacheSet(cacheKey, result, cacheTtl("podsLogs"))
    return withScopeHeader(NextResponse.json(result), scope)
  } catch (err) {
    console.error("[api/pods/logs]", err)
    return NextResponse.json({ error: "Failed to fetch logs" }, { status: 500 })
  }
}
