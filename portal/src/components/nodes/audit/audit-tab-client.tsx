"use client"

import { AuditOpenProvider } from "./audit-open-context"
import { SystemCheckSummary } from "./system-check-summary"
import { NodeTuningSection } from "./node-tuning-section"
import { K8sTuningSection } from "./k8s-tuning-section"
import { ShieldAlert } from "lucide-react"
import type { Locale } from "@/lib/i18n"
import type {
  KernelParamInfo,
  KernelModuleInfo,
  ResourceLimitInfo,
  RequiredPackageInfo,
  DiskTuningInfo,
  LvmAutoExtendInfo,
  NicTuningInfo,
  RuntimeStatusInfo,
  CgroupInfo,
  SwapStatusInfo,
  K8sTuningInfo,
  PackageUpdate,
} from "@/lib/k8s-client"

interface SystemStatusInput {
  kernelParams: KernelParamInfo[]
  kernelModules: KernelModuleInfo[]
  resourceLimits: ResourceLimitInfo[]
  requiredPackages: RequiredPackageInfo[]
  diskTuning: DiskTuningInfo[]
  lvmAutoExtend: LvmAutoExtendInfo | null
  nicTuning: NicTuningInfo[]
  runtimeStatus: RuntimeStatusInfo[]
  cgroup: CgroupInfo | null
  swap: SwapStatusInfo | null
  securityUpdates: number | null
  rebootRequired: boolean | null
  packageUpdates: PackageUpdate[]
  k8sTuning: K8sTuningInfo
}

interface Props {
  systemStatus: SystemStatusInput
  locale: Locale
  nodeName: string
  userRole?: string
  auditTitleLabel: string
}

export function AuditTabClient({
  systemStatus,
  locale,
  nodeName,
  userRole,
  auditTitleLabel,
}: Props) {
  return (
    <AuditOpenProvider>
      <div className="space-y-4">
        <SystemCheckSummary systemStatus={systemStatus} locale={locale} nodeName={nodeName} userRole={userRole} />
        <div className="flex items-center px-1">
          <h2 className="text-xs font-bold flex items-center gap-2 text-foreground uppercase tracking-widest font-mono">
            <ShieldAlert className="h-4 w-4 text-rose-500" /> {auditTitleLabel}
          </h2>
        </div>
        <NodeTuningSection
          locale={locale}
          nodeName={nodeName}
          userRole={userRole}
          systemStatus={systemStatus}
        />
        <K8sTuningSection
          locale={locale}
          systemStatus={systemStatus}
          nodeName={nodeName}
          userRole={userRole}
        />
      </div>
    </AuditOpenProvider>
  )
}
