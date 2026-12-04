"use client"
import { Card } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { useT } from "@/lib/i18n-client"

// Presentational chain shared by the admin /settings panel and the self-service
// /me/permissions view. It takes only the caller's own resolved chain, so neither
// consumer can leak the legacy `configured` block through it.
export interface PermissionChainData {
  role: string
  mappedTeams: string[]
  argocdProjects: string[]
  allNamespaces: boolean
  namespaces: Array<{ name: string; via: "label" | "pattern" | "all"; owner: string | null }>
}

export function PermissionChain({ data }: { data: PermissionChainData }) {
  const t = useT()
  return (
    <>
      <Card className="p-5">
        <h2 className="font-semibold text-foreground mb-4">{t("perm.chainTitle")}</h2>
        <dl className="grid gap-3 text-sm sm:grid-cols-2">
          <div>
            <dt className="text-muted-foreground">{t("perm.role")}</dt>
            <dd className="text-foreground font-medium" data-testid="perm-role">{data.role}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">{t("perm.teams")}</dt>
            <dd className="flex gap-1 flex-wrap mt-0.5" data-testid="perm-teams">
              {data.mappedTeams.length === 0 ? (
                <span className="text-muted-foreground">{t("perm.none")}</span>
              ) : (
                data.mappedTeams.map((g) => (
                  <Badge key={g} className="bg-muted text-muted-foreground">{g}</Badge>
                ))
              )}
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">{t("perm.argocdProjects")}</dt>
            <dd className="flex gap-1 flex-wrap mt-0.5" data-testid="perm-projects">
              {data.argocdProjects.length === 0 ? (
                <span className="text-muted-foreground">{t("perm.none")}</span>
              ) : (
                data.argocdProjects.map((p) => (
                  <Badge key={p} className="bg-muted text-muted-foreground">{p}</Badge>
                ))
              )}
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">{t("perm.nsCount")}</dt>
            <dd className="text-foreground font-medium">
              {data.allNamespaces ? t("perm.allNamespaces") : data.namespaces.length}
            </dd>
          </div>
        </dl>
      </Card>

      <Card className="p-5">
        <h2 className="font-semibold text-foreground mb-1">{t("perm.nsTitle")}</h2>
        <p className="text-xs text-muted-foreground mb-4">{t("perm.nsWhy")}</p>
        {data.namespaces.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("perm.nsEmpty")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm" data-testid="perm-namespaces">
              <thead>
                <tr className="text-left text-muted-foreground border-b border-border">
                  <th className="py-2 pr-4 font-medium">{t("perm.colNamespace")}</th>
                  <th className="py-2 pr-4 font-medium">{t("perm.colVia")}</th>
                  <th className="py-2 font-medium">{t("perm.colOwner")}</th>
                </tr>
              </thead>
              <tbody>
                {data.namespaces.map((ns) => (
                  <tr key={ns.name} className="border-b border-border/50 last:border-0">
                    <td className="py-2 pr-4 text-foreground">{ns.name}</td>
                    <td className="py-2 pr-4">
                      <Badge
                        className={
                          ns.via === "label"
                            ? "bg-narwhal-success/15 text-narwhal-success"
                            : "bg-muted text-muted-foreground"
                        }
                      >
                        {t(ns.via === "label" ? "perm.viaLabel" : ns.via === "all" ? "perm.viaAll" : "perm.viaPattern")}
                      </Badge>
                    </td>
                    <td className="py-2 text-muted-foreground">{ns.owner ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  )
}
