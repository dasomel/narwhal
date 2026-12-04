import { readFileSync } from "node:fs"
import { join } from "node:path"
import { expect, test } from "@playwright/test"

const fixtureURL = process.env.PLAYWRIGHT_E2E_FIXTURE_URL
const valkeyStateURL = process.env.PLAYWRIGHT_E2E_VALKEY_URL

// Expected scope comes from the shipped config, never from the running app.
const roleFilter = JSON.parse(readFileSync(join(__dirname, "../config/role-filter.json"), "utf8")) as {
  teamMappings: { group: string; namespaces: string[]; argocdProjects: string[] }[]
}
const platformTeam = roleFilter.teamMappings.find((m) => m.group === "platform-team")
const matchesPattern = (ns: string, patterns: string[]) =>
  patterns.some((p) => (p.endsWith("*") ? ns.startsWith(p.slice(0, -1)) : ns === p))

test("one operator session: login, effective permissions, scoped view, approved mutation, verified convergence, denied out-of-scope mutation", async ({ page, request }) => {
  // D1: A single mapped non-admin session (Platform Team Developer, team platform-team) runs every
  // step; no admin session is needed because a non-admin can perform the catalog sync
  // (same mutation as admin-catalog-mutation). The confirm dialog is user confirmation, not a signed
  // approval envelope. Cost: mock auth, offline fixtures, no live ArgoCD/OIDC evidence.
  if (!fixtureURL || !valkeyStateURL) throw new Error("Playwright fixtures not configured")
  if (!platformTeam) throw new Error("platform-team mapping missing from config/role-filter.json")
  await request.post(`${fixtureURL}/__test/reset`)
  await request.post(`${valkeyStateURL}/__test/reset`)

  // 1. Login as a mapped, non-admin team member.
  await page.goto("/catalog")
  await expect(page).toHaveURL(/\/login\?callbackUrl=%2Fcatalog$/)
  await page.waitForLoadState("networkidle")
  await page.getByRole("button", { name: "Platform Team Developer으로 로그인" }).click()
  await expect(page).toHaveURL(/\/catalog$/)

  // 2. Effective permissions: role and namespace scope.
  const permissions = await page.evaluate(async () => {
    const response = await fetch("/api/settings/effective-permissions")
    return { status: response.status, body: await response.json() }
  })
  expect(permissions.status).toBe(200)
  expect(permissions.body.identity.role).toBe("developer")
  expect(permissions.body.claims.mappedTeams).toEqual(["platform-team"])
  expect(permissions.body.allNamespaces).toBe(false)
  expect(permissions.body.argocdProjects).toEqual(platformTeam.argocdProjects)
  const scopedNamespaces: string[] = permissions.body.namespaces.map((n: { name: string }) => n.name)
  expect(scopedNamespaces).toContain("platform-e2e")
  for (const ns of scopedNamespaces) expect(matchesPattern(ns, platformTeam.namespaces)).toBe(true)
  expect(scopedNamespaces).not.toContain("frontend-e2e")

  // 3. Scoped view: in-scope app shown, out-of-scope app absent from UI and refused on the API.
  await expect(page.getByRole("link", { name: "portal-e2e", exact: true })).toBeVisible()
  await expect(page.getByRole("link", { name: "frontend-e2e", exact: true })).toHaveCount(0)
  await expect(page.getByText("frontend-e2e", { exact: true })).toHaveCount(0)
  const list = await page.request.get("/api/catalog")
  expect(list.status()).toBe(200)
  expect(JSON.stringify(await list.json())).not.toContain("frontend-e2e")
  expect((await page.request.get("/api/catalog/frontend-e2e")).status()).toBe(404)

  // 4. Approved in-scope mutation (confirm dialog, then sync).
  await page.getByRole("link", { name: "portal-e2e", exact: true }).click()
  await expect(page).toHaveURL(/\/catalog\/portal-e2e$/)
  await expect(page.getByRole("heading", { name: "portal-e2e", exact: true })).toBeVisible()
  await page.getByRole("button", { name: "동기화", exact: true }).click()
  const dialog = page.getByRole("alertdialog")
  await expect(dialog.getByText("'portal-e2e' 서비스를 동기화하시겠습니까?")).toBeVisible()
  const syncResponse = page.waitForResponse((response) =>
    response.url().endsWith("/api/catalog/portal-e2e/sync") && response.request().method() === "POST",
  )
  await dialog.getByRole("button", { name: "동기화", exact: true }).click()

  // 5. Verified result: accepted by ArgoCD, then converged (no pending), persisted as operation events.
  const response = await syncResponse
  expect(response.status()).toBe(200)
  const body = await response.json()
  expect(body).toMatchObject({ success: true, app: { syncStatus: "Synced", revision: "verifie" } })
  expect(body.pending).toBeUndefined()
  await expect(page.getByText("동기화 요청이 전송되었습니다.", { exact: true })).toBeVisible()

  const fixtureState = await (await request.get(`${fixtureURL}/__test/state`)).json()
  expect(fixtureState.syncRequests).toBe(1)
  expect(fixtureState.readsAfterSync).toBeGreaterThan(0)
  expect(fixtureState.app.status).toMatchObject({
    sync: { status: "Synced", revision: "verified-sync-revision" },
    operationState: { phase: "Succeeded" },
  })
  const persistedEvents = await (await request.get(`${valkeyStateURL}/__test/state`)).json()
  expect(persistedEvents.events.map((event: { event_type: string }) => event.event_type)).toEqual([
    "operation.completed",
    "operation.started",
  ])

  // 6. Negative: same user, out-of-scope mutation is denied and nothing changes.
  const denied = await page.request.post("/api/catalog/frontend-e2e/sync")
  expect(denied.status()).toBe(403)
  const afterDenied = await (await request.get(`${fixtureURL}/__test/state`)).json()
  expect(afterDenied.syncRequests).toBe(1)
  const eventsAfterDenied = await (await request.get(`${valkeyStateURL}/__test/state`)).json()
  expect(eventsAfterDenied.events).toEqual(persistedEvents.events)
})
