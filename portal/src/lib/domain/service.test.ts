import { describe, expect, it } from "vitest"
import type { ArgoApp } from "@/lib/argocd"
import type { TeamMapping } from "@/lib/role-filter"
import { PLATFORM_TOOLS } from "@/lib/tools"
import {
  buildServiceLinks,
  isAppStatusComplete,
  normalizeHealth,
  normalizeSync,
  projectServiceDomain,
  projectServicesForScope,
} from "./service"

// 376-S2 contract (docs/domain-api-services.md): closed sync/health enums, destination-namespace
// exact-match scope, deep-link hosts derived from the tool config, no raw ArgoCD field.
const TEAMS: TeamMapping[] = [{ group: "team-a", namespaces: ["team-a"], argocdProjects: ["proj-a"] }]
const TOOLS = [
  { id: "argocd", url: "https://argocd.example.test/auth/login" },
  { id: "grafana", url: "https://grafana.example.test/login/generic_oauth" },
]

function app(name: string, ns: string, extra: Partial<ArgoApp["status"]> = {}): ArgoApp {
  return {
    metadata: { name, namespace: "argocd", annotations: { "narwhal.io/runbook": "https://secret-runbook.invalid" } },
    spec: {
      project: "proj-a",
      source: { repoURL: "https://git.invalid/secret-repo.git", path: "secret/path", targetRevision: "main" },
      destination: { server: "https://kubernetes.default.svc", namespace: ns },
    },
    status: {
      sync: { status: "Synced", revision: "0123456789abcdef" },
      health: { status: "Healthy", message: "secret-health-message" },
      history: [{ id: 3, revision: "fedcba9876543210", deployedAt: "2026-12-01T00:00:00Z" }],
      resources: [{ version: "v1", kind: "Secret", name: "secret-resource" }],
      ...extra,
    },
  }
}

describe("normalization", () => {
  it("maps known values and everything else to Unknown", () => {
    expect(normalizeSync("Synced")).toBe("Synced")
    expect(normalizeSync("OutOfSync")).toBe("OutOfSync")
    expect(normalizeSync("Whatever")).toBe("Unknown")
    expect(normalizeSync(undefined)).toBe("Unknown")
    for (const h of ["Healthy", "Progressing", "Degraded", "Suspended", "Missing"]) expect(normalizeHealth(h)).toBe(h)
    expect(normalizeHealth("Exploded")).toBe("Unknown")
  })
})

describe("projectServiceDomain", () => {
  it("projects exactly the contract fields and no raw ArgoCD field or value", () => {
    const item = projectServiceDomain(app("web", "team-a"), TEAMS, TOOLS)
    expect(Object.keys(item).sort()).toEqual(["health", "id", "lastDeploy", "links", "name", "namespace", "resource", "sync", "team"])
    expect(item).toMatchObject({
      id: "team-a/web",
      name: "web",
      namespace: "team-a",
      team: "team-a",
      sync: "Synced",
      health: "Healthy",
      lastDeploy: { revision: "fedcba9", deployedAt: "2026-12-01T00:00:00Z" },
      resource: { namespace: "team-a", kind: "Application", name: "web" },
    })
    const text = JSON.stringify(item)
    for (const forbidden of ["secret-repo", "secret/path", "secret-runbook", "secret-health-message", "secret-resource", "repoURL", "kubernetes.default.svc", "annotations", "proj-a", "0123456"]) {
      expect(text).not.toContain(forbidden)
    }
  })

  it("team is null for an unmapped namespace; lastDeploy falls back to operationState, then null", () => {
    const op = app("op", "other", { history: undefined, operationState: { finishedAt: "2026-12-02T00:00:00Z", syncResult: { revision: "99aabbccdd" } } })
    expect(projectServiceDomain(op, TEAMS, TOOLS)).toMatchObject({ team: null, lastDeploy: { revision: "99aabbc", deployedAt: "2026-12-02T00:00:00Z" } })
    const none = app("none", "other", { history: undefined, sync: { status: "Synced" } })
    expect(projectServiceDomain(none, TEAMS, TOOLS).lastDeploy).toBeNull()
  })

  it("unknown sync/health values never leak through", () => {
    const item = projectServiceDomain(app("x", "team-a", { sync: { status: "Bogus" }, health: { status: "Weird" } }), TEAMS, TOOLS)
    expect(item).toMatchObject({ sync: "Unknown", health: "Unknown" })
  })
})

describe("deep-links", () => {
  it("derive their host from the tool config, not from a hardcoded domain", () => {
    const links = buildServiceLinks("web", "team-a", [
      { id: "argocd", url: "https://a.one.test/x" },
      { id: "grafana", url: "https://g.two.test:8443/y" },
    ])
    expect(links.map((l) => l.url)).toEqual([
      "https://a.one.test/applications/web",
      "https://g.two.test:8443/dashboards?query=web",
    ])
    expect(links.map((l) => l.tool)).toEqual(["argocd", "grafana"])
  })

  it("follow the real PLATFORM_TOOLS registry and skip tools that are absent or unparsable", () => {
    const argo = PLATFORM_TOOLS.find((t) => t.id === "argocd")!
    const [link] = buildServiceLinks("web", "ns", PLATFORM_TOOLS.filter((t) => t.id === "argocd"))
    expect(link.url).toBe(`${new URL(argo.url).origin}/applications/web`)
    expect(buildServiceLinks("web", "ns", [])).toEqual([])
    expect(buildServiceLinks("web", "ns", [{ id: "argocd", url: "not a url" }])).toEqual([])
  })

  it("encode the app name into the path", () => {
    const [l] = buildServiceLinks("a b/c", "ns", [{ id: "argocd", url: "https://a.test" }])
    expect(l.url).toBe("https://a.test/applications/a%20b%2Fc")
  })
})

describe("projectServicesForScope", () => {
  const apps = [app("a", "team-a"), app("a-extra", "team-a-extra"), app("b", "team-b")]
  const names = (scope: { all: boolean; namespaces: Set<string> }) => projectServicesForScope(apps, scope, TEAMS, TOOLS).map((i) => i.name)

  it("cluster-admin sees everything; a team sees only its exact namespaces", () => {
    expect(names({ all: true, namespaces: new Set() })).toEqual(["a", "a-extra", "b"])
    expect(names({ all: false, namespaces: new Set(["team-a"]) })).toEqual(["a"])
  })

  it("namespace prefix collision: team-a does not see team-a-extra and vice versa", () => {
    expect(names({ all: false, namespaces: new Set(["team-a"]) })).not.toContain("a-extra")
    expect(names({ all: false, namespaces: new Set(["team-a-extra"]) })).toEqual(["a-extra"])
  })

  it("an in-scope ArgoCD project does not grant an app deployed into another tenant's namespace", () => {
    // all three apps declare project proj-a; only the destination namespace decides.
    expect(names({ all: false, namespaces: new Set(["team-b"]) })).toEqual(["b"])
    expect(names({ all: false, namespaces: new Set() })).toEqual([])
  })
})

describe("isAppStatusComplete", () => {
  it("is false when sync or health status is missing", () => {
    expect(isAppStatusComplete(app("a", "n"))).toBe(true)
    expect(isAppStatusComplete(app("a", "n", { sync: { status: "" } }))).toBe(false)
    expect(isAppStatusComplete(app("a", "n", { health: { status: "" } }))).toBe(false)
    expect(isAppStatusComplete({ ...app("a", "n"), status: undefined } as unknown as ArgoApp)).toBe(false)
  })

  it("is false for an unknown non-empty value", () => {
    expect(isAppStatusComplete(app("a", "n", { sync: { status: "Bogus" } }))).toBe(false)
    expect(isAppStatusComplete(app("a", "n", { health: { status: "Bogus" } }))).toBe(false)
  })
})

describe("destination cluster and cluster-scoped apps", () => {
  const all = { all: true, namespaces: new Set<string>() }
  const team = { all: false, namespaces: new Set(["team-a"]) }
  const withDest = (name: string, dest: NonNullable<ArgoApp["spec"]["destination"]>) => {
    const a = app(name, "team-a")
    a.spec.destination = dest
    return a
  }
  const names = (apps: ArgoApp[], scope: typeof all) => projectServicesForScope(apps, scope, TEAMS, TOOLS).map((i) => i.name)

  it("D-SERVICE-DEST-CLUSTER: a remote server or remote name is excluded, even for cluster-admin", () => {
    const apps = [
      withDest("local", { server: "https://kubernetes.default.svc", namespace: "team-a" }),
      withDest("by-name", { name: "in-cluster", namespace: "team-a" }),
      withDest("remote-server", { server: "https://10.0.0.9:6443", namespace: "team-a" }),
      withDest("remote-name", { name: "prod-eu", namespace: "team-a" }),
      withDest("mixed", { server: "https://10.0.0.9:6443", name: "in-cluster", namespace: "team-a" }),
      withDest("none", { namespace: "team-a" }),
    ]
    expect(names(apps, team)).toEqual(["local", "by-name"])
    expect(names(apps, all)).toEqual(["local", "by-name"])
  })

  it("D-SERVICE-CLUSTER-SCOPED: missing or empty destination namespace is cluster-admin only, namespace null, id = name", () => {
    const missing = withDest("no-ns", { server: "https://kubernetes.default.svc" })
    const empty = withDest("empty-ns", { server: "https://kubernetes.default.svc", namespace: "" })
    expect(names([missing, empty], team)).toEqual([])
    const items = projectServicesForScope([missing, empty], all, TEAMS, TOOLS)
    expect(items.map((i) => i.id)).toEqual(["no-ns", "empty-ns"])
    expect(items.every((i) => i.namespace === null && i.team === null && !("namespace" in i.resource))).toBe(true)
  })
})
