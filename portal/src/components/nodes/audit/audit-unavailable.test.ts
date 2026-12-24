import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createElement, type ReactElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import type { NodeDetail } from "@/lib/k8s-client"
import { en as t, ko } from "@/lib/i18n"
import { AuditItemDetail } from "./audit-item-detail"
import { AuditTabClient } from "./audit-tab-client"

// narwhal#1176: data the portal did not read must never render as "passed" or "healthy".
const unread: NodeDetail["systemStatus"] = {
  rebootRequired: null, securityUpdates: null, standardUpdates: null,
  packageUpdates: [], k8sBinaries: [], kernelParams: [], kernelModules: [], resourceLimits: [],
  requiredPackages: [], diskTuning: [], lvmAutoExtend: null, nicTuning: [], runtimeStatus: [],
  cgroup: null, swap: null,
  k8sTuning: {
    clusterVersion: { kubernetes: null, clusterAge: null, isPatchCurrent: null, description: "" },
    kubeletConfig: [], kubeProxyConfig: [], containerdConfig: [], cniPlugin: null, controlPlaneFlags: [],
  },
}


describe("node audit with unread data", () => {
  it("does not say healthy or all passed, and lists the areas as not available", () => {
    const html = renderToStaticMarkup(createElement(AuditTabClient, {
      systemStatus: unread, locale: "en", nodeName: "worker-1", userRole: "cluster-admin",
      auditTitleLabel: "audit",
    }))

    expect(html).not.toContain(t["nodes.audit.allPassed"])
    expect(html).not.toContain(`>${t["nodes.audit.summary.healthy"]}<`)
    expect(html).toContain(t["nodes.audit.summary.incomplete"])
    expect(html).toContain(t["nodes.audit.security"])
    expect(html).toContain(t["nodes.audit.swap"])
  })

  it.each([
    "kernel-params", "kernel-modules", "resource-limits", "required-packages", "disk-tuning", "lvm-auto-extend",
    "nic-tuning", "runtime-status", "cgroup", "swap", "security", "cni-plugin", "kubelet-config",
    "kubeproxy-config", "containerd-config",
  ])("renders %s as not available", (id) => {
    const html = renderToStaticMarkup(createElement(AuditItemDetail, { id, systemStatus: unread, locale: "en" }))
    expect(html).toContain(t["nodes.audit.notAvailable"])
    expect(html).not.toContain(t["nodes.audit.allPassed"])
  })
})

const hint = { location: "x", autoApply: "manual" as const }
const cni = {
  name: "cilium", version: "1.19.0", mode: "tunnel", kubeProxyReplacement: false, hubbleEnabled: true,
  encryptionMode: "none", ipamMode: "cluster-pool", description: "", configHint: hint,
}
/** A node with some readings: a runtime, live kubelet rows, a CNI that does not replace kube-proxy. */
const mixed: NodeDetail["systemStatus"] = {
  ...unread,
  swap: { enabled: true, configuredInFstab: true, totalMb: 1, description: "", configHint: hint },
  runtimeStatus: [{ name: "kubelet", active: true, version: "v1.36.8", description: "", configHint: hint }],
  k8sTuning: {
    ...unread.k8sTuning,
    kubeletConfig: [{ key: "maxPods", currentValue: "42", recommendedValue: null, source: "kubelet-config", description: "", impact: "", configHint: hint }],
    cniPlugin: cni,
    controlPlaneFlags: null,
  },
}

/** Config hint rows use react-query. */
const markup = (element: ReactElement) =>
  renderToStaticMarkup(createElement(QueryClientProvider, { client: new QueryClient() }, element))

const tab = (systemStatus: NodeDetail["systemStatus"], locale: "en" | "ko" = "en") =>
  markup(createElement(AuditTabClient, { systemStatus, locale, nodeName: "n", auditTitleLabel: "audit" }))
const item = (id: string, systemStatus: NodeDetail["systemStatus"], locale: "en" | "ko" = "en") =>
  markup(createElement(AuditItemDetail, { id, systemStatus, locale }))
/** The collapsed header of one accordion item. */
const header = (html: string, id: string) => html.split('id="audit-item-')[html.split('id="audit-item-').findIndex((p) => p.startsWith(`${id}"`))] ?? ""

describe("node audit with a mix of readings", () => {
  it("labels each collapsed row as unknown or needing action", () => {
    const html = tab(mixed)
    expect(header(html, "swap")).toContain(`>${t["nodes.audit.summary.needsAction"]}<`)
    expect(header(html, "kernel-params")).toContain(`>${t["nodes.audit.state.unknown"]}<`)
    expect(header(html, "kubelet-config")).toContain(`>${t["nodes.audit.state.unknown"]}<`)
  })

  it("shows live kubelet rows without a health verdict", () => {
    const html = item("kubelet-config", mixed)
    expect(html).toContain(">42<")
    expect(html).not.toContain(t["nodes.audit.badge.healthy"])
    expect(html).not.toContain(t["nodes.audit.badge.tuneUp"])
  })

  it("does not say kube-proxy is replaced when it is not, or show rows it never read", () => {
    const html = item("kubeproxy-config", mixed)
    expect(html).toContain(t["nodes.audit.notAvailable"])
    expect(html).not.toContain("kube-proxy-replacement")
  })

  it("shows Cilium settings without a key as not available, not as off", () => {
    const html = item("cni-plugin", { ...mixed, k8sTuning: { ...mixed.k8sTuning, cniPlugin: { ...cni, kubeProxyReplacement: null, hubbleEnabled: null, ipamMode: null } } })
    expect(html).toContain(`kube-proxy replacement ${t["nodes.audit.notAvailable"]}`)
    expect(html).toContain(`Hubble ${t["nodes.audit.notAvailable"]}`)
    expect(html).not.toContain("✗")
  })

  it("lists a missing CNI and unread control-plane flags without opening show all", () => {
    expect(tab(unread)).toContain(t["nodes.audit.cniPlugin"])
    expect(tab(mixed)).toContain(t["nodes.audit.controlPlaneFlags"])
    expect(item("cp-flags", mixed)).toContain(t["nodes.audit.notAvailable"])
  })

  it("does not paint a zero action count green when items were not judged", () => {
    const html = tab(unread)
    const count = html.slice(html.indexOf(t["nodes.audit.summary.action"])).split("</div>")[0]
    expect(count).toContain(">0<")
    expect(count).not.toContain("text-narwhal-success")
  })

  it("says on the audit tab that the reboot need is unknown", () => {
    expect(tab(unread)).toContain(t["nodes.status.rebootUnknown"])
    expect(tab({ ...unread, rebootRequired: false })).not.toContain(t["nodes.status.rebootUnknown"])
  })

  it("makes no continuous-scan claim", () => {
    expect(Object.values(t)).not.toContain("Continuous Scan Insight")
  })

  it("says in Korean that values are missing and why items were not judged", () => {
    const html = tab(mixed, "ko")
    expect(html).toContain(ko["nodes.audit.state.unknown"])
    expect(html).toContain("값이 없거나 비교할 기준이 없어")
    expect(item("containerd-config", { ...unread, k8sTuning: { ...unread.k8sTuning, containerdConfig: [{ key: "SystemdCgroup", currentValue: null, recommendedValue: "true", source: "", description: "", impact: "", configHint: hint }] } }, "ko")).toContain(ko["nodes.audit.notAvailable"])
  })
})
