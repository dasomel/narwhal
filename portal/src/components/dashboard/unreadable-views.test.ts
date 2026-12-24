import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createElement, type ReactElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it, vi } from "vitest"
import { ko } from "@/lib/i18n"
import { OverallBanner } from "@/components/status/overall-banner"
import { StatusView } from "@/components/status/status-view"
import { ClusterInfraView } from "@/components/architecture/cluster-infra-view"
import { HeroZoneFromData } from "./hero-zone"
import { MyAppsHero } from "@/components/my-apps/my-apps-hero"
import { buildKpiModels, DashboardOverview } from "./dashboard-overview"

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }))

const render = (element: ReactElement) =>
  renderToStaticMarkup(createElement(QueryClientProvider, { client: new QueryClient() }, element))

const unknownHero = { mode: "summary", mascot: "unknown", title: "t", subtitle: "Could not check: alerts", incidents: [] } as const

describe("views of unreadable data (#1180)", () => {
  it("shows no node count on the status banner and does not call unread components degraded", () => {
    const html = render(createElement(OverallBanner, { status: {
      overall: "degraded", summary: "s", nodes: null, incidents: [], generatedAt: new Date().toISOString(),
      components: [{ id: "apiserver", name: "kube-apiserver", category: "control-plane", status: "unknown", detail: "", source: "", impacts: [] }],
    } }))
    expect(html).toContain(ko["status.nodes.unavailable"])
    expect(html).not.toContain("0/0")
    expect(html).not.toContain("구성요소 저하")
  })

  it("says an unknown hero in the reader's language, without an English line", () => {
    const html = render(createElement(MyAppsHero, { hero: { ...unknownHero, title: "Server title", subtitle: "Server subtitle", incidents: [] }, unavailable: ["alerts"] }))
    expect(html).toContain(ko["hero.unknown.title"])
    expect(html).not.toContain("Server")
  })

  it("renders the My Apps hero without invented counts and not as healthy", () => {
    const html = render(createElement(MyAppsHero, { hero: { ...unknownHero, incidents: [] }, unavailable: ["alerts"] }))
    expect(html).not.toContain("healthy")
    expect(html).not.toMatch(/0%|0\/0|Pods/)
    expect(html).toContain(ko["hero.unavailable.alerts"])
  })

  it("marks unread sources on the hero and shows a dash for unread counts", () => {
    const html = render(createElement(HeroZoneFromData, { data: {
      mode: "summary", mascot: "unknown", incidents: [], incidentTotalCount: 0, unavailable: ["nodes"],
      summary: { nodes: { ready: null, total: null }, pods: { running: null, total: null }, cpu: null, memory: null, syncedAgo: null },
      copy: { title: "t", subtitle: "s" }, generatedAt: new Date().toISOString(),
    } }))
    expect(html).toContain("● unknown")
    expect(html).toContain("Nodes —/—")
    expect(html).toContain(ko["hero.unavailable.nodes"])
  })

  it("does not say average of 0 nodes when the node count is unread", () => {
    const cards = buildKpiModels({ cpu: 12, memory: 13, nodes: { total: null, ready: null }, pods: { total: null, running: null } }, (key, values) => `${key}:${values?.count ?? ""}`)
    expect(cards[0].detail).toBe("")
  })

  it("does not say there are no incidents when alerts could not be read", () => {
    const client = new QueryClient()
    client.setQueryData(["platform-status"], {
      overall: "degraded", summary: "s", nodes: null, incidents: [], generatedAt: new Date().toISOString(),
      components: [{ id: "alertmanager", name: "Alertmanager", category: "observability", status: "unknown", detail: "", source: "alertmanager", impacts: [] }],
    })
    const html = renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(StatusView, { isOperator: false })))
    expect(html).toContain(ko["hero.unavailable.alerts"])
    expect(html).not.toContain(ko["status.incidents.empty"])
  })

  it("writes dashes, not zeros, on the architecture page", () => {
    const client = new QueryClient()
    client.setQueryData(["cluster-infra"], {
      freshness: { source: "live", observedAt: null }, nodes: [], controlPlane: [], namespaces: [],
      summary: { totalNodes: null, readyNodes: null, totalPods: null, totalNamespaces: null, truncated: false },
      unavailable: ["nodes", "control-plane", "pods", "namespaces"],
    })
    const html = renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(ClusterInfraView)))
    expect(html).not.toMatch(/>0\/0<|>0</)
    expect(html).toContain(">—<")
    expect(html).toContain(ko["dataState.unavailable"])
  })
})

describe("status banner headline (#1180 review)", () => {
  const component = (status: string) => ({ id: "apiserver", name: "kube-apiserver", category: "control-plane", status, detail: "", source: "", impacts: [] })
  const incident = { id: "a", severity: "warning", title: "A", component: null, startsAt: "", summary: "" }
  const banner = (components: unknown[], incidents: unknown[], nodes: unknown = { total: 1, ready: 1 }) =>
    render(createElement(OverallBanner, { status: { overall: "degraded", summary: "s", nodes, components, incidents, generatedAt: new Date().toISOString() } as never }))

  it("says there are active incidents when everything was read", () => {
    const html = banner([component("healthy")], [incident])
    expect(html).toContain("활성 인시던트 1건")
    expect(html).not.toContain(ko["status.headline.incomplete"])
  })

  it("names both the incident and the unread component", () => {
    const html = banner([component("unknown")], [incident])
    expect(html).toContain("활성 인시던트 1건")
    expect(html).toContain("1개 구성요소 상태 불명: kube-apiserver")
  })

  it("says incomplete only when something is unread", () => {
    expect(banner([component("healthy")], [], null)).toContain(ko["status.headline.incomplete"])
  })
})

describe("home cards with old data and a failing refresh (#1180 review)", () => {
  /** A query that once answered `data` and whose last refresh failed. */
  function failed(client: QueryClient, key: unknown[], data: unknown) {
    client.setQueryData(key, data)
    client.getQueryCache().find({ queryKey: key })!.setState({ status: "error", error: new Error("503") })
  }
  const home = (seed: (client: QueryClient) => void) => {
    const client = new QueryClient()
    seed(client)
    return renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(DashboardOverview, { title: "t", description: "d" })))
  }

  it("does not keep saying there are no alerts", () => {
    const html = home((c) => failed(c, ["alerts"], []))
    expect(html).not.toContain(ko["alerts.none"])
    expect(html).toContain(ko["dataState.unavailable"])
  })

  it.each([
    ["alerts", ["alerts"], [{ labels: { alertname: "OldAlert", severity: "warning" } }]],
    ["charts", ["metrics-range", "cpu", 60], { data: [{ timestamp: 1, value: 2 }] }],
    ["figures", ["metrics"], { cpu: 1, memory: 1, nodes: { total: 1, ready: 1 }, pods: { total: 1, running: 1 } }],
    ["ArgoCD counts", ["argocd"], { summary: { total: 1, synced: 1, outOfSync: 0, degraded: 0 } }],
  ])("marks old %s as stale", (_label, key, data) => {
    expect(home((c) => failed(c, key, data))).toContain(ko["dataState.stale"])
  })
})

describe("status incidents with the viewer's namespaces unread (#1180 review)", () => {
  it("says they could not be checked, not that there are none", () => {
    const client = new QueryClient()
    client.setQueryData(["platform-status"], {
      overall: "degraded", summary: "s", nodes: { total: 1, ready: 1 }, incidents: [], generatedAt: new Date().toISOString(),
      components: [{ id: "namespaces", name: "Namespaces", category: "observability", status: "unknown", detail: "", source: "k8s", impacts: [] }],
    })
    const html = renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(StatusView, { isOperator: false })))
    expect(html).not.toContain(ko["status.incidents.empty"])
  })
})
