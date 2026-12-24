import { NextResponse } from "next/server"
import { auth, requireRole } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { getNamespacesForScope, readFailureReason } from "@/lib/k8s-client"
import { clusterContextErrorResponse, parseClusterId } from "@/lib/cluster-request"
import { GiteaError, GiteaCredentialError, isGiteaConfigured, requestTenantNamespace } from "@/lib/gitea"
import { namespaceVisible, requireEffectiveScope, withScopeHeader } from "@/lib/scope"
import { resolveNamespaceOwner } from "@/lib/namespace-ownership"
import { hasTenantNamespacePrefix } from "@/lib/tenant-ids"
import { beginOperation, completeOperation, failOperation } from "@/lib/operation-context"
import { invalidateFor } from "@/lib/cache-invalidation"

export const dynamic = "force-dynamic"

export async function GET(request?: Request) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  // Scope the list to what the caller may see. It previously returned every
  // namespace in the cluster to anyone who was merely authenticated — a viewer or
  // a guest included — which leaks the tenant list: namespace names carry team and
  // project names, and the set of them is a map of who runs what.
  //
  // getNamespaces() is cached under one global key on purpose. The cache holds the
  // UPSTREAM answer and the filter runs per request, so callers never share a
  // filtered result. Caching post-filter would be the bug this shape avoids.
  // Ownership now comes from the namespace's own narwhal.io/team label, with the
  // config patterns still honoured for namespaces that predate the tenant flow —
  // see resolveNamespaceScope. A caller sees a namespace when their team owns it.
  //
  // portal#52: getNamespacesForScope fetches per-namespace instead of the
  // cluster-wide LIST + filter below SMALL_SCOPE_NAMESPACE_THRESHOLD — most
  // callers here own a handful of namespaces, so this is the common path.
  //
  // 360-S3: ?cluster_id= selects the cluster (absent = default, unchanged). The scope is computed
  // for that cluster and getNamespacesForScope reads scope.clusterId, so the list, the
  // visibility filter and the cache entry all belong to the one cluster.
  const parsed = parseClusterId(request ? new URL(request.url).searchParams : new URLSearchParams())
  if ("error" in parsed) return parsed.error
  const { clusterId } = parsed
  try {
    const scoped = await requireEffectiveScope(session, clusterId)
    if ("denied" in scoped) return scoped.denied
    const { scope } = scoped
    const namespaces = await getNamespacesForScope(scope)
    return withScopeHeader(NextResponse.json(namespaces.filter((ns) => namespaceVisible(ns.name, scope))), scope)
  } catch (err) {
    const mapped = clusterContextErrorResponse(err, clusterId)
    if (mapped) return mapped
    console.warn("[api/namespaces] namespaces could not be read:", (err as Error).message)
    return NextResponse.json({ error: "Namespaces could not be read", reason: readFailureReason(err) }, { status: 503 })
  }
}

export async function POST(req: Request) {
  const gate = await requireRole("cluster-admin", "developer")
  if ("error" in gate) return roleGateErrorResponse(gate)
  const { session } = gate

  const body = await req.json()
  const name = body.name as string
  if (!name || !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name)) {
    return NextResponse.json({ error: "Invalid namespace name" }, { status: 400 })
  }
  if (!hasTenantNamespacePrefix(name)) {
    return NextResponse.json({ error: "Self-service namespaces must start with 'dev-'" }, { status: 400 })
  }

  const teams: string[] = session.teams ?? []
  const requested = typeof body.team === "string" ? body.team : null
  const ownerVerdict = resolveNamespaceOwner(session.user.role, teams, requested)
  if (!ownerVerdict.ok) {
    return NextResponse.json({ error: ownerVerdict.message }, { status: ownerVerdict.status })
  }
  const team = ownerVerdict.team

  // This opens a PULL REQUEST; it does not create the namespace.
  //
  // It used to call the Kubernetes API directly, which never worked in a deployed
  // cluster — the portal's ServiceAccount has `namespaces: [get, list, watch]`, so
  // the call returned 403. That is the right permission set and it stays: a
  // namespace carries an owner, a quota and a group that may deploy into it, and
  // those are a decision, not a form submission. The merge is where the decision
  // gets made, by a person, with a record of who asked.
  if (!isGiteaConfigured()) {
    return NextResponse.json(
      { error: "Namespace requests are unavailable: the portal has no GitOps credentials configured" },
      { status: 503 },
    )
  }

  const ctx = await beginOperation({
    request: req,
    session,
    operationType: "namespace.create.request",
    source: "manual",
    resource: { kind: "Namespace", namespace: name },
    title: `Namespace request started: ${name}`,
    description: `team=${team}`,
  })

  try {
    const result = await requestTenantNamespace({
      namespace: name,
      team,
      requestedBy: session.user.email ?? session.user.name ?? "unknown",
    })
    await invalidateFor("namespace.changed", { namespace: name })
    await completeOperation(
      ctx,
      `Namespace request opened: ${name}`,
      `team=${team}; PR #${result.pullRequestNumber}`,
    )
    return NextResponse.json({
      success: true,
      namespace: name,
      team,
      status: "requested",
      pullRequestUrl: result.pullRequestUrl,
      pullRequestNumber: result.pullRequestNumber,
    })
  } catch (err) {
    if (err instanceof GiteaCredentialError) {
      const message = `Namespace requests are unavailable: ${err.message}`
      await failOperation(ctx, `Namespace request failed: ${name}`, message)
      // D-382-6: 503 `{ error, reason }`, the same shape as the other credential routes.
      return NextResponse.json({ error: message, reason: err.reason }, { status: 503 })
    }
    if (err instanceof GiteaError) {
      // 409/422 from the contents API means the branch or file is already there —
      // that is a duplicate request, not a server fault, and the caller can act on it.
      const status = err.status === 409 || err.status === 422 ? 409 : 502
      const message =
        status === 409 ? `A request for '${name}' is already open` : `Could not open the namespace request: ${err.message}`
      await failOperation(ctx, `Namespace request failed: ${name}`, message)
      return NextResponse.json({ error: message }, { status })
    }
    console.error("[api/namespaces] request failed", err)
    await failOperation(ctx, `Namespace request failed: ${name}`, err instanceof Error ? err.message : String(err))
    return NextResponse.json({ error: "Could not open the namespace request" }, { status: 502 })
  }
}
