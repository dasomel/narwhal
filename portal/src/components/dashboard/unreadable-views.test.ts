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
import { buildKpiModels } from "./dashboard-overview"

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
