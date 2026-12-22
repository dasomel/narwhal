import { afterEach, describe, expect, it, vi } from "vitest"
import { renderToStaticMarkup } from "react-dom/server"
import type { Session } from "next-auth"

// #1116: runs what ServiceActions itself registers. There is no DOM here, so the selected revision is
// seeded through useState and the hooks/dialog are captured from a static render.
const ui = vi.hoisted(() => ({
  selected: "" as number | "",
  mutations: [] as Array<{ mutationFn: (id: number) => Promise<unknown>; onError: (e: unknown) => void }>,
  mutate: vi.fn(),
  actions: [] as Array<{ onClick: () => void; disabled?: boolean }>,
  descriptions: [] as unknown[],
  role: "cluster-admin",
  setFeedback: vi.fn(),
  refusal: vi.fn(),
}))
vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>()
  // selectedId is the only state in the component that starts as "", feedback the only one as null.
  const useState = (initial: unknown) => {
    const state = actual.useState(initial === "" ? ui.selected : initial)
    return initial === null ? [state[0], ui.setFeedback] : state
  }
  return { ...actual, useState }
})
vi.mock("@tanstack/react-query", () => ({
  useMutation: (options: (typeof ui.mutations)[number]) => {
    ui.mutations.push(options)
    return { mutate: ui.mutate, isPending: false }
  },
}))
vi.mock("next-auth/react", () => ({ useSession: () => ({ data: { user: { role: ui.role } } }) }))
vi.mock("@/lib/i18n-client", () => ({ useT: () => (key: string) => key }))
vi.mock("@/components/ui/alert-dialog", () => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>
  return {
    AlertDialog: Pass,
    AlertDialogCancel: Pass,
    AlertDialogContent: Pass,
    AlertDialogDescription: ({ children }: { children?: React.ReactNode }) => {
      ui.descriptions.push(children)
      return <>{children}</>
    },
    AlertDialogFooter: Pass,
    AlertDialogHeader: Pass,
    AlertDialogTitle: Pass,
    AlertDialogAction: (props: (typeof ui.actions)[number]) => {
      ui.actions.push(props)
      return null
    },
  }
})
vi.mock("next-auth", () => ({
  default: () => ({ handlers: {}, auth: vi.fn(), signIn: vi.fn(), signOut: vi.fn() }),
}))
vi.mock("next-auth/providers/credentials", () => ({ default: (opts: unknown) => opts }))
vi.mock("@/lib/auth", () => ({ requireRole: vi.fn(), getActorId: (s: Session) => s.user?.email ?? "unknown" }))
vi.mock("@/lib/argocd", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/argocd")>()),
  assertAppAccessible: vi.fn(),
  rollbackArgoApp: vi.fn(),
  getArgoAppFresh: vi.fn(),
}))
vi.mock("@/lib/valkey", () => ({
  cacheGet: vi.fn().mockResolvedValue(null),
  cacheSet: vi.fn().mockResolvedValue(undefined),
  cacheDel: vi.fn().mockResolvedValue(undefined),
  getLiveValkey: vi.fn().mockImplementation(() => {
    throw new Error("Valkey unavailable in test environment")
  }),
}))
vi.mock("@/lib/cache-invalidation", () => ({ invalidateFor: vi.fn().mockResolvedValue(undefined) }))

const { requireRole } = await import("@/lib/auth")
const { assertAppAccessible, rollbackArgoApp, getArgoAppFresh } = await import("@/lib/argocd")
const { POST } = await import("@/app/api/catalog/[name]/rollback/route")

const { ServiceActions } = await import("./service-actions")
const { AutoSyncRefusedError, RollbackOutcomeError } = await import("./rollback-outcome")

const HISTORY = [{ id: 2, revision: "aaa111", deployedAt: "2026-09-01T00:00:00Z" }]
/** The visible explanation below the controls (the dialog description is not a <p> here). */
const NOTICE = /<p id="[^"]+"[^>]*>svcAction\.rollbackAutoSync<\/p>/

/** Renders with `selected` chosen; dialog actions are [sync, rollback], as are the mutations. */
function render(selected: number, autoSync = false, { history = HISTORY, refused = false } = {}) {
  ui.selected = selected
  ui.mutations.length = 0
  ui.actions.length = 0
  ui.descriptions.length = 0
  ui.mutate.mockClear()
  ui.setFeedback.mockClear()
  ui.refusal.mockClear()
  const html = renderToStaticMarkup(
    <ServiceActions
      name="checkout-api"
      history={history}
      autoSync={autoSync}
      autoSyncRefused={refused}
      onAutoSyncRefusal={ui.refusal}
    />,
  )
  return { html, rollback: ui.mutations[1], confirm: ui.actions[1] }
}

afterEach(() => {
  vi.unstubAllGlobals()
  ui.role = "cluster-admin"
})

describe("ServiceActions rollback", () => {
  it("sends a request that the rollback route accepts for the selected history id", async () => {
    vi.mocked(requireRole).mockResolvedValue({
      session: { user: { email: "admin@example.com", role: "cluster-admin" }, groups: [], teams: [] },
    } as never)
    vi.mocked(assertAppAccessible).mockResolvedValue({ spec: {} } as never)
    vi.mocked(rollbackArgoApp).mockResolvedValue(true)
    vi.mocked(getArgoAppFresh).mockResolvedValue(null)
    const fetchStub = vi.fn().mockResolvedValue(Response.json({ success: true }))
    vi.stubGlobal("fetch", fetchStub)

    await render(2).rollback.mutationFn(2)
    const [url, init] = fetchStub.mock.calls[0] as [string, RequestInit]
    expect(url).toBe("/api/catalog/checkout-api/rollback")

    const res = await POST(new Request(new URL(url, "http://localhost"), init), {
      params: Promise.resolve({ name: "checkout-api" }),
    })
    expect(await res.json()).toMatchObject({ success: true })
    expect(rollbackArgoApp).toHaveBeenCalledWith("checkout-api", 2)
  })

  it("confirms the selected entry while it is in history", () => {
    const { confirm } = render(2)
    expect(confirm.disabled).toBeFalsy()
    confirm.onClick()
    expect(ui.mutate).toHaveBeenCalledWith(2)
  })

  it("does not confirm a selected entry that has left history", () => {
    const { confirm } = render(9)
    expect(confirm.disabled).toBe(true)
    confirm.onClick()
    expect(ui.mutate).not.toHaveBeenCalled()
  })

  // #1118: the outer button follows the same rule as the dialog action.
  it.each([
    [2, false],
    [9, true],
  ])("with history id %s selected, disables the Rollback button: %s", (selected, disabled) => {
    const button = render(selected).html.match(/<button[^>]*>svcAction\.rollback<\/button>/)![0]
    expect(button.includes('disabled=""')).toBe(disabled)
  })

  // #1117: Argo CD refuses the rollback while automated sync is on.
  it("cannot be confirmed for an app with automated sync, even with an entry selected", () => {
    const { html, confirm } = render(2, true)
    expect(html).toMatch(/<select[^>]*disabled=""/)
    expect(html.match(/<button[^>]*>svcAction\.rollback<\/button>/)![0]).toContain('disabled=""')
    expect(confirm.disabled).toBe(true)
    confirm.onClick()
    expect(ui.mutate).not.toHaveBeenCalled()
  })

  it("shows the explanation only to a cluster-admin with history", () => {
    expect(render(2, true).html).toMatch(NOTICE)
    expect(render(2, false).html).not.toMatch(NOTICE)
    expect(render(2, true, { history: [] }).html).not.toMatch(NOTICE)
    ui.role = "developer"
    expect(render(2, true).html).not.toMatch(NOTICE)
  })

  it("explains in the dialog when automated sync turns on while it is open", () => {
    render(2, true)
    expect(ui.descriptions[1]).toBe("svcAction.rollbackAutoSync")
  })

  // The policy changed after page load: the button was usable and Argo CD refused.
  it("hands an auto-sync refusal to the notice instead of the one-line badge", async () => {
    const { rollback } = render(2)
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(
      Response.json({ outcome: "rejected", code: "auto_sync_enabled", error: "server text" }, { status: 400 }),
    ))
    const err = await rollback.mutationFn(2).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(AutoSyncRefusedError)
    rollback.onError(err)
    expect(ui.refusal).toHaveBeenCalledWith(true)
    expect(ui.setFeedback).not.toHaveBeenCalled()
  })

  it("keeps any other rejection in the badge", () => {
    render(2).rollback.onError(new RollbackOutcomeError("server text"))
    expect(ui.setFeedback).toHaveBeenCalledWith({ ok: false, msg: "server text" })
    expect(ui.refusal).not.toHaveBeenCalled()
  })

  it("keeps explaining a refusal until the next attempt, even if the refetched app looks manual", () => {
    const { html, confirm } = render(2, false, { refused: true })
    expect(html).toMatch(NOTICE)
    expect(html).not.toMatch(/<select[^>]*disabled=""/)
    confirm.onClick()
    expect(ui.refusal).toHaveBeenCalledWith(false)
  })
})
