import { describe, expect, it } from "vitest"
import { appRevisionLabel, revisionLabel } from "./argo-revision"
import { appToCatalogService, type ArgoApp } from "./argocd"
import { projectServiceDomain } from "./domain/service"

// #1118: Argo CD omits `revision` and sends `revisions` for multi-source apps.
const sha = "1234567890123456789012345678901234567890"

function app(sync: ArgoApp["status"]["sync"], entry: { revision?: string; revisions?: string[] }): ArgoApp {
  return {
    metadata: { name: "chaos-mesh" },
    spec: { destination: { namespace: "chaos-mesh" } },
    status: {
      sync,
      health: { status: "Healthy" },
      // syncResult.revision has no omitempty in Argo CD, so a multi-source operation reports "".
      operationState: { syncResult: { revision: "", revisions: entry.revisions } },
      history: [{ id: 1, deployedAt: "2026-09-03T00:00:00Z", ...entry }],
    },
  }
}

describe("multi-source revisions", () => {
  it("labels the catalog revision from sync.revisions, then from the last history entry", () => {
    const revisions = [sha, "2.8.10"]
    expect(appToCatalogService(app({ status: "Synced", revisions }, {})).revision).toBe("1234567, 2.8.10")
    expect(appToCatalogService(app({ status: "Unknown" }, { revisions })).revision).toBe("1234567, 2.8.10")
    expect(appToCatalogService(app({ status: "Unknown" }, {})).revision).toBe("-")
  })

  it("reports no single deployed revision in the domain projection", () => {
    const multi = app({ status: "Synced", revisions: [sha, "2.8.10"] }, { revisions: [sha, "2.8.10"] })
    expect(projectServiceDomain(multi, [], []).lastDeploy).toEqual({ revision: null, deployedAt: "2026-09-03T00:00:00Z" })
  })

  it("drops empty entries, so an all-empty list falls back to the history", () => {
    expect(revisionLabel({ revisions: ["", "2.8.10"] })).toBe("2.8.10")
    expect(revisionLabel({ revisions: ["", ""] })).toBeUndefined()
    expect(appRevisionLabel({ sync: { revisions: ["", ""] }, history: [{ revision: sha }] })).toBe("1234567")
  })
})
