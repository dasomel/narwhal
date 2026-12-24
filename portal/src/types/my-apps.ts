import type { ArgoDependency } from "@/lib/argocd"
import type { ArgoCDApp, HeroIncident, MascotState, HeroMode } from "./api"
import type { TimelineEvent } from "@/app/api/events/route"

export interface MyAppsResponse {
  scope: {
    groups: string[]
    namespaces: string[]
    argocdProjects: string[]
    hasMapping: boolean
  }
  scopedApps: ArgoCDApp[]
  scopedAlerts: MyAppsAlert[]
  scopedEvents: TimelineEvent[]
  hero: {
    mode: HeroMode
    mascot: MascotState
    title: string
    subtitle: string
    incidents: HeroIncident[]
  }
  generatedAt: string
  /** #1180: sources that could not be read: "alerts", "argocd". */
  unavailable?: string[]
  /** #377: ArgoCD read state; "unavailable" means an empty scopedApps is not evidence of no apps. */
  dependencies?: { argocd: ArgoDependency }
}

export interface MyAppsAlert {
  labels: Record<string, string>
  annotations: Record<string, string>
  startsAt: string
}
