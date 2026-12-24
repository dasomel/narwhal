import { createElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import type { NodeDetail } from "@/lib/k8s-client"
import { en as t } from "@/lib/i18n"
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
      scanInsightLabel: "scan", auditTitleLabel: "audit",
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
