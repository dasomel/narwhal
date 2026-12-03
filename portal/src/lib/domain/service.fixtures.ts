/**
 * Offline fixtures for GET /api/domain/services?fixture=true — 376-S2. Raw
 * ArgoApp-shaped inputs (including fields the projection must drop), run through
 * the same projection and scope filter as live data. `fixture-team-a` and
 * `fixture-team-a-extra` are a deliberate prefix pair for the exact-match rule.
 */
import type { ArgoApp } from "@/lib/argocd"
import type { TeamMapping } from "@/lib/role-filter"
import type { PlatformTool } from "@/lib/tools"

function app(name: string, namespace: string, sync: string, health: string, deployedAt: string | null, revision: string): ArgoApp {
  return {
    metadata: { name, namespace: "argocd", annotations: { "narwhal.io/owner": "fixture-owner" } },
    spec: {
      project: "fixture",
      source: { repoURL: "https://git.fixture.invalid/repo.git", path: "apps/" + name },
      destination: { server: "https://kubernetes.default.svc", namespace },
    },
    status: {
      sync: { status: sync, revision },
      health: { status: health },
      ...(deployedAt ? { history: [{ id: 1, revision, deployedAt }] } : {}),
      resources: [],
    },
  }
}

export const FIXTURE_SERVICE_APPS: ArgoApp[] = [
  app("fixture-web", "fixture-team-a", "Synced", "Healthy", "2026-12-01T09:00:00Z", "abcdef1234567890"),
  app("fixture-api", "fixture-team-a-extra", "OutOfSync", "Degraded", "2026-12-02T09:00:00Z", "1234567890abcdef"),
  app("fixture-batch", "fixture-team-b", "Synced", "Progressing", null, "fedcba9876543210"),
]

export const FIXTURE_SERVICE_TEAMS: TeamMapping[] = [
  { group: "fixture-team-a", namespaces: ["fixture-team-a"], argocdProjects: ["fixture"] },
  { group: "fixture-team-b", namespaces: ["fixture-team-b"], argocdProjects: [] },
]

export const FIXTURE_SERVICE_TOOLS: Pick<PlatformTool, "id" | "url">[] = [
  { id: "argocd", url: "https://argocd.fixture.invalid/auth/login" },
  { id: "grafana", url: "https://grafana.fixture.invalid/login/generic_oauth" },
]
