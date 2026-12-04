"use client"
import { useQuery } from "@tanstack/react-query"
import { Card } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { useT } from "@/lib/i18n-client"
import { apiFetchJson } from "@/lib/scope-guard"
import type { EffectivePermissions as Data } from "@/app/api/settings/effective-permissions/route"
import { DataState } from "@/components/ui/data-state"
import { PermissionChain } from "@/components/permissions/permission-chain"

// Answers "why can I see what I see" for the signed-in user.
//
// The chain crosses four systems — Keycloak group, portal role, team, namespace — and
// when someone reports an empty portal, the question is which link is broken. The
// unmapped-claims panel is the one that pays for this view: a group named
// `cluster-admins` instead of `cluster-admin` is dropped by the RBAC allowlist and the
// session lands on guest with no error anywhere, so the symptom reads as "the portal is
// broken" rather than "the group name is wrong".
export function EffectivePermissions() {
  const t = useT()
  const { data, isLoading, isError, refetch } = useQuery<Data>({
    queryKey: ["settings-effective-permissions"],
    queryFn: ({ signal }) => apiFetchJson<Data>("/api/settings/effective-permissions", { signal }),
  })

  if (isLoading) {
    return <DataState state="loading" onRetry={() => { void refetch() }} />
  }
  if (isError) return <DataState state="error" onRetry={() => { void refetch() }} />
  if (!data) return <DataState state="empty" />

  const rejectedRoleClaim = data.claims.groupClaimStatus === "unknown_groups"
  const hasProblem = data.claims.unmappedClaims.length > 0 || data.claims.fellBackToGuest || rejectedRoleClaim

  return (
    <div className="space-y-4">
      {hasProblem && (
        <Card className="p-5 border-narwhal-warning/40">
          <h2 className="font-semibold text-foreground mb-2">{t("perm.diagTitle")}</h2>
          {rejectedRoleClaim && (
            <p className="text-sm text-narwhal-warning mb-2">{t("perm.diagRejectedRole")}</p>
          )}
          {data.claims.fellBackToGuest && (
            <p className="text-sm text-muted-foreground mb-2">{t("perm.diagGuest")}</p>
          )}
          {data.claims.unmappedClaims.length > 0 && (
            <>
              <p className="text-sm text-muted-foreground mb-2">{t("perm.diagUnmapped")}</p>
              <div className="flex gap-1 flex-wrap">
                {data.claims.unmappedClaims.map((c) => (
                  <Badge key={c} className="bg-narwhal-warning/15 text-narwhal-warning">{c}</Badge>
                ))}
              </div>
            </>
          )}
        </Card>
      )}

      <PermissionChain
        data={{
          role: data.identity.role,
          mappedTeams: data.claims.mappedTeams,
          argocdProjects: data.argocdProjects,
          allNamespaces: data.allNamespaces,
          namespaces: data.namespaces,
        }}
      />

      <Card className="p-5">
        <h2 className="font-semibold text-foreground mb-1">{t("perm.defaultsTitle")}</h2>
        <p className="text-xs text-muted-foreground mb-4">{t("perm.defaultsWhy")}</p>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-muted-foreground border-b border-border">
                <th className="py-2 pr-4 font-medium">{t("perm.colRole")}</th>
                <th className="py-2 pr-4 font-medium">{t("perm.colNamespaces")}</th>
                <th className="py-2 font-medium">{t("perm.colProjects")}</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(data.configured.roleDefaults).map(([role, d]) => (
                <tr key={role} className="border-b border-border/50 last:border-0">
                  <td className="py-2 pr-4 text-foreground">{role}</td>
                  <td className="py-2 pr-4 text-muted-foreground">{d.namespaces.join(", ") || "—"}</td>
                  <td className="py-2 text-muted-foreground">{d.argocdProjects.join(", ") || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  )
}
