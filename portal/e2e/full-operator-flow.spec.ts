import { readFileSync } from "node:fs"
import { join } from "node:path"
import { expect, test } from "@playwright/test"

const fixtureURL = process.env.PLAYWRIGHT_E2E_FIXTURE_URL
const valkeyStateURL = process.env.PLAYWRIGHT_E2E_VALKEY_URL

// Expected scope comes from the shipped config, never from the running app.
const roleFilter = JSON.parse(readFileSync(join(__dirname, "../config/role-filter.json"), "utf8")) as {
  roleDefaults: Record<string, unknown>
  teamMappings: { group: string; namespaces: string[]; argocdProjects: string[] }[]
}
// The login page's mock button "Platform Team Developer" signs in as role developer, team platform-team.
const ROLE = "developer"
const TEAM = "platform-team"
const OUT_OF_SCOPE_TEAM = "frontend-team"
const platformTeam = roleFilter.teamMappings.find((m) => m.group === TEAM)
const outOfScopeTeam = roleFilter.teamMappings.find((m) => m.group === OUT_OF_SCOPE_TEAM)
const matchesPattern = (ns: string, patterns: string[]) =>
  patterns.some((p) => (p.endsWith("*") ? ns.startsWith(p.slice(0, -1)) : ns === p))

type FixtureApp = { metadata: { name: string }; spec: { project: string; destination: { namespace: string } } }
type FixtureNamespace = { metadata: { name: string } }

test("one operator session: login, effective permissions, scoped view, approved mutation, verified convergence, denied out-of-scope mutation", async ({ page, request }) => {
  // D1: A single mapped non-admin session (Platform Team Developer, team platform-team) runs every
  // step; no admin session is needed because a non-admin can perform the catalog sync
  // (same mutation as admin-catalog-mutation). The confirm dialog is user confirmation, not a signed
  // approval envelope. Cost: mock auth, offline fixtures, no live ArgoCD/OIDC evidence.
  // D2: Step 2 drives the /me/permissions page (the self-service view every role can open) and asserts
  // the rendered role, team, ArgoCD projects and namespaces via data-testid hooks. The /settings
  // permissions panel is cluster-admin only (settings/page.tsx redirects every other role to "/"), so
  // we keep asserting that redirect. A secondary read of GET /api/domain/permissions, the endpoint the
  // page itself reads, checks that the rendered role, team, projects and namespaces equal that response
  // and covers the via/owner of each namespace (the page shows no testid for them). Namespaces are
  // compared as sorted sets on both sides, so ordering cannot fail the test. Cost: the /settings panel's rendering for an
  // admin is not covered here.
  // D3: Fixture names cannot be imported (upstream-server.mjs starts a server on import), so apps and
  // namespaces are read from the fixture's own API and checked against config/role-filter.json.
  if (!fixtureURL || !valkeyStateURL) throw new Error("Playwright fixtures not configured")
  if (!platformTeam || !outOfScopeTeam) throw new Error("platform-team/frontend-team mapping missing from config/role-filter.json")
  if (!(ROLE in roleFilter.roleDefaults)) throw new Error(`${ROLE} missing from roleDefaults in config/role-filter.json`)
  expect((await request.post(`${fixtureURL}/__test/reset`)).ok()).toBe(true)
  expect((await request.post(`${valkeyStateURL}/__test/reset`)).ok()).toBe(true)

  const fixtureApps = ((await (await request.get(`${fixtureURL}/api/v1/applications`)).json()) as { items: FixtureApp[] }).items
  const inApp = fixtureApps.find((a) => platformTeam.argocdProjects.includes(a.spec.project))
  const outApp = fixtureApps.find((a) => outOfScopeTeam.argocdProjects.includes(a.spec.project))
  if (!inApp || !outApp) throw new Error("fixture lacks an in-scope and an out-of-scope app")
  const inName = inApp.metadata.name
  const inNs = inApp.spec.destination.namespace
  const outName = outApp.metadata.name
  const outNs = outApp.spec.destination.namespace
  expect(matchesPattern(inNs, platformTeam.namespaces)).toBe(true)
  expect(matchesPattern(outNs, platformTeam.namespaces)).toBe(false)
  const fixtureNamespaces = ((await (await request.get(`${fixtureURL}/api/v1/namespaces`)).json()) as { items: FixtureNamespace[] }).items
  const expectedNamespaces = fixtureNamespaces
    .map((n) => n.metadata.name)
    .filter((name) => matchesPattern(name, platformTeam.namespaces))

  // 1. Login as a mapped, non-admin team member.
  await page.goto("/catalog")
  await expect(page).toHaveURL(/\/login\?callbackUrl=%2Fcatalog$/)
  await page.waitForLoadState("networkidle")
  await page.getByRole("button", { name: "Platform Team Developer으로 로그인" }).click()
  await expect(page).toHaveURL(/\/catalog$/)

  // 2. Effective permissions: the /me/permissions page as rendered (see D2), then the API as a cross-check.
  await page.goto("/me/permissions")
  await expect(page.getByTestId("perm-role")).toHaveText(ROLE)
  await expect(page.getByTestId("perm-teams")).toHaveText(TEAM)
  await expect(page.getByTestId("perm-projects").locator(":scope > *")).toHaveText(platformTeam.argocdProjects)
  const sorted = (names: string[]) => [...names].sort()
  const renderedNamespaces = await page.getByTestId("perm-namespaces").locator("tbody tr td:first-child").allTextContents()
  expect(sorted(renderedNamespaces)).toEqual(sorted(expectedNamespaces))
  expect(renderedNamespaces).toContain(inNs)
  expect(renderedNamespaces).not.toContain(outNs)
  const permissions = await page.evaluate(async () => {
    const response = await fetch("/api/domain/permissions")
    return { status: response.status, body: await response.json() }
  })
  expect(permissions.status).toBe(200)
  expect(permissions.body.items).toHaveLength(1)
  const mine = permissions.body.items[0] as {
    identity: { role: string }
    mappedTeams: string[]
    allNamespaces: boolean
    argocdProjects: string[]
    namespaces: { name: string; via: string; owner: string | null }[]
  }
  expect(mine.identity.role).toBe(ROLE)
  expect(mine.mappedTeams).toEqual([TEAM])
  expect(mine.allNamespaces).toBe(false)
  expect(mine.argocdProjects).toEqual(platformTeam.argocdProjects)
  expect(sorted(mine.namespaces.map((n) => n.name))).toEqual(sorted(renderedNamespaces))
  for (const n of mine.namespaces) expect(n).toMatchObject({ via: "label", owner: TEAM })
  // Browser: the permissions panel is admin-only, so the developer is bounced off /settings.
  await page.goto("/settings")
  await expect(page).not.toHaveURL(/\/settings/)
  await page.goto("/catalog")
  await expect(page).toHaveURL(/\/catalog$/)

  // 3. Scoped view: in-scope app shown, out-of-scope app absent from UI and refused on the API.
  await expect(page.getByRole("link", { name: inName, exact: true })).toBeVisible()
  await expect(page.getByRole("link", { name: outName, exact: true })).toHaveCount(0)
  await expect(page.getByText(outName, { exact: true })).toHaveCount(0)
  const list = await page.request.get("/api/catalog")
  expect(list.status()).toBe(200)
  expect(JSON.stringify(await list.json())).not.toContain(outName)
  expect((await page.request.get(`/api/catalog/${outName}`)).status()).toBe(404)

  // 4. Approved in-scope mutation (confirm dialog, then sync).
  await page.getByRole("link", { name: inName, exact: true }).click()
  await expect(page).toHaveURL(new RegExp(`/catalog/${inName}$`))
  await expect(page.getByRole("heading", { name: inName, exact: true })).toBeVisible()
  await expect(page.getByText(inNs, { exact: true })).toBeVisible()
  await page.getByRole("button", { name: "동기화", exact: true }).click()
  const dialog = page.getByRole("alertdialog")
  await expect(dialog.getByText(`'${inName}' 서비스를 동기화하시겠습니까?`)).toBeVisible()
  const syncResponse = page.waitForResponse((response) =>
    response.url().endsWith(`/api/catalog/${inName}/sync`) && response.request().method() === "POST",
  )
  await dialog.getByRole("button", { name: "동기화", exact: true }).click()

  // 5. Verified result: accepted by ArgoCD, then converged (no pending), persisted as operation events.
  const response = await syncResponse
  expect(response.status()).toBe(200)
  const body = await response.json()
  expect(body).toMatchObject({ success: true, app: { syncStatus: "Synced", revision: "verified-sync-revision" } })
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
  expect(persistedEvents.events).toEqual(expect.arrayContaining([
    expect.objectContaining({ type: "operation", source: "argocd", event_type: "operation.started" }),
    expect.objectContaining({ type: "operation", source: "argocd", event_type: "operation.completed" }),
  ]))

  // 6. Negative: same user, out-of-scope mutation is denied (status and gate message) and nothing changes.
  const denied = await page.request.post(`/api/catalog/${outName}/sync`)
  expect(denied.status()).toBe(403)
  expect(await denied.json()).toEqual({
    error: `Forbidden: actor not authorized for ArgoCD project '${outApp.spec.project}'`,
  })
  const afterDenied = await (await request.get(`${fixtureURL}/__test/state`)).json()
  expect(afterDenied.syncRequests).toBe(1)
  const eventsAfterDenied = await (await request.get(`${valkeyStateURL}/__test/state`)).json()
  expect(eventsAfterDenied.events).toEqual(persistedEvents.events)
})
