"use client"
import { useQuery } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import { Card } from "@/components/ui/card"
import { DataState } from "@/components/ui/data-state"
import { PermissionChain } from "@/components/permissions/permission-chain"
import { useT } from "@/lib/i18n-client"
import { apiFetch } from "@/lib/scope-guard"
import type { DomainEnvelope } from "@/lib/domain/envelope"
import type { PermissionDomainObject } from "@/lib/domain/permissions-read"

type Envelope = DomainEnvelope<PermissionDomainObject>

// D-MY-PERMISSIONS: self-service view of the caller's own chain, backed by the
// self-only GET /api/domain/permissions envelope (#916/#927), never the
// admin-scoped settings route. The envelope has no `configured` block, so no other
// team's mapping can render here. A 503 still carries a typed "unavailable" envelope,
// so it is parsed instead of thrown; 401/403 are handled by the scope guard.
async function fetchMyPermissions(signal: AbortSignal): Promise<Envelope> {
  const res = await apiFetch("/api/domain/permissions", { signal })
  if (!res.ok && res.status !== 503) throw new Error(`HTTP ${res.status}`)
  return (await res.json()) as Envelope
}

// `embedded` renders inside a page that already owns the h1 (/access-denied).
export function MyPermissionsView({ embedded = false }: { embedded?: boolean }) {
  const t = useT()
  const { data: session } = useSession()
  // The key is user-scoped so one tab never serves another user's cached chain.
  const userKey = session?.user?.email ?? session?.user?.name ?? "anonymous"
  const Heading = embedded ? "h2" : "h1"
  const { data, isLoading, isError, refetch } = useQuery<Envelope>({
    queryKey: ["my-permissions", userKey],
    queryFn: ({ signal }) => fetchMyPermissions(signal),
  })

  const retry = () => { void refetch() }
  const header = (
    <div>
      <Heading className={embedded ? "text-lg font-semibold text-foreground" : "text-2xl font-bold text-foreground"}>{t("myPerm.title")}</Heading>
      <p className="text-sm text-muted-foreground mt-1">{t("myPerm.subtitle")}</p>
    </div>
  )

  if (isLoading) return <div className="space-y-4">{header}<DataState state="loading" onRetry={retry} /></div>
  if (isError || !data) return <div className="space-y-4">{header}<DataState state="error" onRetry={retry} /></div>

  const me = data.items[0]
  if (data.capability.status === "unavailable" || !me) {
    return <div className="space-y-4">{header}<DataState state="unavailable" onRetry={retry} /></div>
  }

  const rejectedRoleClaim = me.claimStatus === "unknown_groups"
  return (
    <div className="space-y-4">
      {header}
      {data.degraded && <DataState state="partial" />}
      {(me.fellBackToGuest || rejectedRoleClaim) && (
        <Card className="p-5 border-narwhal-warning/40">
          <h2 className="font-semibold text-foreground mb-2">{t("perm.diagTitle")}</h2>
          {rejectedRoleClaim && <p className="text-sm text-narwhal-warning mb-2">{t("perm.diagRejectedRole")}</p>}
          {me.fellBackToGuest && <p className="text-sm text-muted-foreground">{t("perm.diagGuest")}</p>}
        </Card>
      )}
      <PermissionChain
        data={{
          role: me.identity.role,
          mappedTeams: me.mappedTeams,
          argocdProjects: me.argocdProjects,
          allNamespaces: me.allNamespaces,
          namespaces: me.namespaces,
        }}
      />
    </div>
  )
}
