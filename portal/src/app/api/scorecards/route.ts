import { NextRequest, NextResponse } from "next/server"
import { requireRole } from "@/lib/auth"
import { roleGateErrorResponse } from "@/lib/role-gate-response"
import { getArgoAppsResult, appToCatalogService, type ArgoDependency } from "@/lib/argocd"
import { evaluateAll, loadRules } from "@/lib/scorecard"
import { appVisible, getEffectiveScope, withScopeHeader, isScopeUnread, unreadScopeResponse } from "@/lib/scope"

export const dynamic = "force-dynamic"

export interface ScorecardListResponse {
  evaluatedAt: string
  rulesVersion: number
  // portal#27: `evaluatedAt` is when this response was assembled, not when the
  // underlying (cached, up to 5min old) per-service evaluations actually ran —
  // exposing the oldest evaluation timestamp in the returned set lets callers
  // tell a fresh-looking response from one built on stale evaluation data.
  oldestEvaluationAt: string | null
  totalServices: number
  // Count of services in the returned set with at least one rule whose source
  // (ArgoCD/K8s) could not be queried, so the score/tier for that service is
  // incomplete rather than a clean pass/fail signal.
  servicesWithIncompleteEvidence: number
  tierCounts: { gold: number; silver: number; bronze: number; none: number }
  // #377: "unavailable" means ArgoCD could not be read (or a per-app lookup failed, so
  // services may be missing); an empty or short services list is then not "no services".
  dependency: ArgoDependency
  services: Array<{
    id: string
    name: string
    namespace: string
    owner?: string
    score: number
    tier: "gold" | "silver" | "bronze" | "none"
    failedRuleIds: string[]
    unavailableRuleIds: string[]
    evaluationComplete: boolean
  }>
}

export async function GET(req: NextRequest) {
  const gate = await requireRole("cluster-admin", "developer", "viewer")
  if ("error" in gate) return roleGateErrorResponse(gate)

  const { searchParams } = req.nextUrl
  const ownerFilter = searchParams.get("owner") ?? undefined
  const tierFilter = searchParams.get("tier") ?? undefined

  // ConfigMap 없으면 503
  let rulesVersion = 0
  try {
    const rules = await loadRules()
    rulesVersion = rules.version
  } catch (err) {
    const msg = (err as Error).message ?? ""
    const isNotFound =
      (err as NodeJS.ErrnoException).code === "NOT_FOUND" || msg.includes("404")
    if (isNotFound) {
      return NextResponse.json(
        { error: "Source unavailable", source: "configmap", message: "Scorecard rules ConfigMap not found" },
        { status: 503 },
      )
    }
    return NextResponse.json(
      { error: "Source unavailable", source: "configmap", message: msg },
      { status: 503 },
    )
  }

  try {
    // #1180: the scope is checked before any work is done for it.
    const scope = await getEffectiveScope(gate.session)
    if (isScopeUnread(scope)) return unreadScopeResponse()
    const [argoResult, evaluated] = await Promise.all([getArgoAppsResult(), evaluateAll(tierFilter)])

    const evals = evaluated.evals
    // D-377-SCORECARD-LIST: unavailable if either the list read or any per-app lookup
    // was unavailable; the list read's reason wins when both are.
    const dependency: ArgoDependency =
      argoResult.state === "unavailable" ? { state: "unavailable", ...(argoResult.reason ? { reason: argoResult.reason } : {}) } : evaluated.dependency
    const apps = argoResult.apps
    const serviceMap = new Map(apps.map((a) => [a.metadata.name, appToCatalogService(a)]))

    // portal#31: this endpoint returned every service's scorecard to any
    // developer/viewer regardless of team ownership — filter to the same scope
    // /api/catalog applies, plus the requested owner, before computing tierCounts
    // so aggregates and returned services share one visibility-filtered set. An
    // app absent from serviceMap (deleted between fetches, or evaluateAll
    // referencing a stale id) is excluded rather than assumed visible.
    const filteredEvals = evals.filter((e) => {
      const svc = serviceMap.get(e.serviceId)
      return (
        svc !== undefined &&
        appVisible(svc.project, svc.namespace, scope) &&
        (!ownerFilter || svc.owner === ownerFilter)
      )
    })

    const tierCounts = { gold: 0, silver: 0, bronze: 0, none: 0 }
    for (const e of filteredEvals) tierCounts[e.tier]++

    const services = filteredEvals.map((e) => {
      const svc = serviceMap.get(e.serviceId)
      return {
        id: e.serviceId,
        name: svc?.name ?? e.serviceId,
        namespace: svc?.namespace ?? "",
        owner: svc?.owner,
        score: e.score,
        tier: e.tier,
        failedRuleIds: e.failed.map((f) => f.ruleId),
        unavailableRuleIds: e.unavailable.map((u) => u.ruleId),
        evaluationComplete: e.evaluationComplete,
      }
    })

    const oldestEvaluationAt = filteredEvals.length
      ? filteredEvals.reduce((oldest, e) => (e.evaluatedAt < oldest ? e.evaluatedAt : oldest), filteredEvals[0].evaluatedAt)
      : null

    const response: ScorecardListResponse = {
      evaluatedAt: new Date().toISOString(),
      rulesVersion,
      oldestEvaluationAt,
      totalServices: services.length,
      servicesWithIncompleteEvidence: services.filter((s) => !s.evaluationComplete).length,
      tierCounts,
      dependency,
      services,
    }

    return withScopeHeader(NextResponse.json(response), scope)
  } catch (err) {
    console.error("[api/scorecards]", err)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
