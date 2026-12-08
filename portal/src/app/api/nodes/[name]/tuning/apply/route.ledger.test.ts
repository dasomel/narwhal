import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"
import type { NodeDetail } from "@/lib/k8s-client"

// #372 integration: the real approval ledger and consumeTuningApproval are wired in;
// only the host-facing edges (auth, node lookup, job runner, evidence) are mocked.
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn(), getActorId: vi.fn((s) => s.user.email ?? "unknown") }))
vi.mock("@/lib/k8s-job-runner", () => ({ runHostJob: vi.fn() }))
vi.mock("@/lib/k8s-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/k8s-client")>()
  return { ...actual, getNodeDetail: vi.fn() }
})
vi.mock("@/lib/operation-context", () => ({
  beginOperation: vi.fn().mockResolvedValue({}),
  completeOperation: vi.fn().mockResolvedValue(undefined),
  failOperation: vi.fn().mockResolvedValue(undefined),
}))
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))

const { requireRole } = await import("@/lib/auth")
const { runHostJob } = await import("@/lib/k8s-job-runner")
const { getNodeDetail } = await import("@/lib/k8s-client")
const { InMemoryApprovalLedgerStore, setApprovalLedgerForTesting } = await import("@/lib/approval-ledger")
const { issueTuningApproval, validateTuningItems } = await import("@/lib/tuning-approval")
const { POST } = await import("./route")

const actor = "admin@example.com"
const items = validateTuningItems([{ kind: "swap-off" }])

function post(approval: unknown) {
  return new NextRequest("http://localhost/api/nodes/node-1/tuning/apply", {
    method: "POST",
    body: JSON.stringify({ items, approval }),
  })
}
const ctx = { params: Promise.resolve({ name: "node-1" }) }

let store: InstanceType<typeof InMemoryApprovalLedgerStore>

beforeEach(() => {
  vi.clearAllMocks()
  store = new InMemoryApprovalLedgerStore()
  setApprovalLedgerForTesting(store)
  vi.mocked(requireRole).mockResolvedValue({ session: { user: { role: "cluster-admin", email: actor } } } as never)
  vi.mocked(getNodeDetail).mockResolvedValue({ taints: [], labels: {} } as unknown as NodeDetail)
  vi.mocked(runHostJob).mockResolvedValue({ ok: true, finished: true, logs: "NARWHAL_VERIFY_0=0\n", jobName: "j" })
})

afterEach(() => {
  setApprovalLedgerForTesting(null)
})

describe("POST tuning/apply with the real approval ledger (#372)", () => {
  it("409s the second POST of the same approval; the job runs once and the entry is executed", async () => {
    const { approval } = issueTuningApproval({ nodeName: "node-1", items, actor })

    const first = await POST(post(approval), ctx)
    expect(first.status).toBe(200)

    const second = await POST(post(approval), ctx)
    expect(second.status).toBe(409)
    expect((await second.json()).reason).toBe("approval-replayed")

    expect(runHostJob).toHaveBeenCalledTimes(1)
    expect((await store.get(approval.approvalId))?.state).toBe("executed")
  })

  it("keeps a timed-out approval reserved and rejects its retry without a second job", async () => {
    vi.mocked(runHostJob).mockResolvedValue({ ok: false, finished: false, logs: "(timeout)", jobName: "j" })
    const { approval } = issueTuningApproval({ nodeName: "node-1", items, actor })

    expect((await POST(post(approval), ctx)).status).toBe(500)
    expect((await store.get(approval.approvalId))?.state).toBe("reserved")

    const retry = await POST(post(approval), ctx)
    expect(retry.status).toBe(409)
    expect(runHostJob).toHaveBeenCalledTimes(1)
  })
})
