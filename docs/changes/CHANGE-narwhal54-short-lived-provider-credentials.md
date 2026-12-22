# Change: short-lived, rotatable credentials for portal↔cluster providers

- Change class: `D`
- Owner: (unassigned)
- Related issue: narwhal#382 (formerly dasomel/narwhal-portal#54; cluster-side half); prior work: dasomel/narwhal-portal#134 (ArgoCD/Gitea read-path typed errors), dasomel/narwhal-portal#176 (K8s 401/403 → `K8sCredentialError`), PRs narwhal#938 (typed, fail-closed credential errors) and narwhal#944 (provider credentials mounted as files and re-read on rotation)
- Status: `Draft`
- Accepted by / date: —

Facts re-checked against main on 2026-12-23.

This is a stand-alone draft proposal kept in `docs/changes/`, unlike the packages under
`templates/change/<id>/`; scope acceptance is still pending.

## Problem

`scripts/cluster/13-2-narwhal-portal-bindings.sh` and the scripts it works with provision four
provider credentials for the portal. State on main:

- **ArgoCD**: `ARGOCD_TOKEN` is minted in 13-2 via `POST /api/v1/account/narwhal-portal/token`
  with `{"expiresIn":0,"id":"portal-main"}` — literally no expiry (the token-mint block that sets
  `ARGOCD_TOKEN`; verified live afterwards, result in `ARGOCD_TOKEN_OK`).
- **Keycloak admin**: `KEYCLOAK_ADMIN_CLIENT_SECRET` is a client-credentials secret generated
  once by `ensure_keycloak_client` for `narwhal-portal-admin` and written into
  `narwhal-portal-secrets`. The *access token* the portal exchanges it for is already short-lived
  and refreshed client-side (portal-side gap analysis, 2026-09-29, historic) — the secret itself
  never rotates.
- **APISIX admin key**: no longer static or well-known. `08-1-networking.sh` generates the keys
  into the `apisix-admin-key` Secret (D-apisix-key, narwhal#400) and
  `scripts/cluster/rotate-apisix-admin-key.sh` rotates them with verification and rollback, but it
  restarts the portal at the end (re-syncs `narwhal-portal-secrets`, then restarts it). Only
  restart-free rotation remains.
- **Gitea**: `14-gitops-bootstrap.sh` mints a `portal-selfservice` token (scope
  `write:repository`, user `portal-gitops`) and passes it to the portal as `GITEA_TOKEN`. The
  request carries no expiry, so the token never expires; that is the real gap.

A leaked or long-retained value here grants standing access with no bounded lifetime. This repo
owns issuance for all four, and the portal now lives in this repo (`portal/`), consuming what this
side provisions.

The portal-side prerequisite is done: the portal mounts the Keycloak admin, Gitea, ArgoCD and APISIX
credentials as files (`*_FILE` variables and the `provider-credentials` volume in
`gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml`) and re-reads them
(`portal/src/lib/provider-secret.ts`; narwhal#944). Typed, fail-closed credential errors came
earlier with narwhal#938. `envFrom` stays alongside as a rollout-order guard.

## Intent

Every provider credential the portal receives from this cluster has a bounded lifetime, an
explicit rotation mechanism that does not require restarting portal or re-running full cluster
bootstrap, and a documented owner for *how* rotation happens (script re-run, CronJob, sidecar,
provider-native rotation). Where a provider's own admin surface cannot support short-lived
credentials without further work (APISIX today), that limitation is recorded, not hidden behind a
green check.

## Scope

- In scope: ArgoCD account token issuance/renewal; Keycloak admin client secret rotation;
  restart-free APISIX admin key rotation (the rotation itself exists in
  `rotate-apisix-admin-key.sh`); giving the Gitea `portal-selfservice` token an expiry and renewal.
- Affected users/systems: `scripts/cluster/13-2-narwhal-portal-bindings.sh`,
  `scripts/cluster/08-1-networking.sh`, `scripts/cluster/rotate-apisix-admin-key.sh`,
  `scripts/cluster/14-gitops-bootstrap.sh`, `narwhal-portal-secrets` (multiple writers — see
  lessons-log on narwhal#243/#253), ArgoCD account config, Keycloak realm client
  `narwhal-portal-admin`, APISIX admin API config, and the portal code that reads these secrets
  (`portal/src/lib/provider-secret.ts`).

## Non-goals

- Kubernetes API credentials (already projected-SA-token based; portal-side typed-error work is
  dasomel/narwhal-portal#176, already merged).
- Changing what the portal *does* with a credential once obtained (retry/refresh logic lives in
  `portal/`).
- Introducing a general secrets-manager (OpenBao already exists and is out of scope for portal's
  provider credentials specifically — the portal's OpenBao *client* credential is already
  projected/short-lived per the 2026-09-29 gap analysis).
- Rewriting APISIX's authentication model beyond what's needed to rotate one static key.

## Requirements

- `REQ-001` — ArgoCD tokens issued to the portal carry a finite `expiresIn` and are renewed before
  expiry without a portal restart.
- `REQ-002` — Keycloak's `narwhal-portal-admin` client secret can be regenerated and propagated to
  the running portal without restarting unrelated portal components.
- `REQ-003` — APISIX admin key rotation completes without restarting the portal (the existing
  `rotate-apisix-admin-key.sh` rotation restarts it), or the remaining blocker is documented and a
  follow-up issue filed.
- `REQ-004` — the Gitea `portal-selfservice` token minted by `14-gitops-bootstrap.sh` carries a
  finite expiry and is renewed before it lapses.
- `REQ-005` — No rotation path requires manual `kubectl` intervention as its only recovery; each
  has an idempotent script entry point re-runnable via the existing bootstrap tooling.
- `REQ-006` — Rotation failure is distinguishable from rotation success in script output/logs
  (matches the existing `ARGOCD_TOKEN_OK` pattern in 13-2 — extend, don't replace).

## Acceptance scenarios

### `AC-001` — ArgoCD token has a bounded lifetime and renews itself

- Covers: `REQ-001`, `REQ-006`
- Given the portal's ArgoCD account token is within a defined renewal window of expiry
- When the rotation mechanism runs (script re-run or scheduled job — decided during implementation)
- Then a new token with a fresh `expiresIn` is minted, verified against the ArgoCD API (same
  pattern as the existing verification right after the mint in 13-2), and written to `narwhal-portal-secrets`
  without deleting keys other writers own (see narwhal#243/#253 lessons-log entry on
  `create|apply` erasing sibling keys)

### `AC-002` — Keycloak admin secret rotates without a portal restart

- Covers: `REQ-002`, `REQ-006`
- Given a rotation is triggered for the `narwhal-portal-admin` client secret
- When the new secret is generated via Keycloak's admin API and written to the Secret
- Then the portal's next credential read (it re-reads the mounted `KEYCLOAK_ADMIN_CLIENT_SECRET_FILE`)
  picks up the new secret without a pod restart, and the old secret is invalidated at Keycloak

### `AC-003` — APISIX key rotation is restart-free

- Covers: `REQ-003`
- Given `rotate-apisix-admin-key.sh` already rotates the keys but restarts the portal
- When this change is implemented
- Then rotation works end-to-end without a portal restart (new key issued, APISIX reloaded, mounted
  portal secret updated and re-read, old key rejected), or a filed follow-up issue names the
  specific missing capability and this AC is marked `deferred` with that issue linked

### `AC-004` — Gitea token has a bounded lifetime

- Covers: `REQ-004`
- Given `14-gitops-bootstrap.sh` mints `portal-selfservice` with no expiry
- When this change is implemented
- Then the token is minted with a finite expiry, verified, and renewed before it lapses, following
  the same verified-write pattern as ArgoCD

## Architecture and decisions

- Relevant ADR/design links: none yet — this Change Package doubles as the design record until
  implementation surfaces something that needs its own ADR.
- ADR threshold result: `not required` — rationale: rotation of existing credential types via
  existing provider APIs, not a new architectural pattern; revisit if APISIX rotation (`AC-003`)
  turns out to need a new reload/control-plane mechanism.
- Alternatives and important trade-offs:
  - **ArgoCD**: mint with a short TTL (e.g. 1h, matching the OpenBao role `token_ttl="1h"` already
    set in 13-2) plus a renewal script entry, vs. a long TTL (e.g. 24h) that reduces renewal
    frequency but widens the exposure window. Lean toward the shorter TTL — renewal is already a
    solved pattern in this script (`ensure_keycloak_client`-style idempotent helpers).
  - **Keycloak**: regenerate-in-place (breaks any credential minted before rotation immediately)
    vs. dual-secret overlap window (old secret valid until a grace period expires). Keycloak's
    admin API supports immediate regeneration only for client secrets AFAIK — an overlap window
    would need application-side handling the portal doesn't have; default to immediate
    regeneration and accept a brief portal-side 401→refresh cycle (already handled:
    `portal/src/lib/keycloak-client.ts` refreshes and retries once on 401).
  - **APISIX**: `rotate-apisix-admin-key.sh` already replaces the Secret, restarts APISIX and the
    ingress controller and restarts the portal. Making it restart-free means dropping the portal
    restart now that the portal re-reads the mounted file; the APISIX/IC restarts stay unless a
    reload path exists — needs a check before committing to an approach.

## Change impact

| Area | Impact / evidence needed |
|---|---|
| Source / API / command | `scripts/cluster/13-2-narwhal-portal-bindings.sh`, `14-gitops-bootstrap.sh`, `rotate-apisix-admin-key.sh`; possible new rotation entry point (script flag or separate script) |
| Dependencies / lockfiles | N/A — bash/kubectl/curl, no new deps expected |
| Runtime / toolchain | ArgoCD/Keycloak/APISIX admin API calls at rotation time; must not require cluster downtime |
| CI / CD | New/extended regression check(s) for rotation idempotency, mirroring `R219`/`R220`-style checks from narwhal#243/#253 |
| Release / packaging | N/A |
| Generated output | `narwhal-portal-secrets` gains no new *keys* (existing ones get new values) — verify against every other writer of that Secret (13-2, 14 and `rotate-apisix-admin-key.sh`; see lessons-log) |
| Security / supply chain | This *is* the security change — reduces standing-credential exposure; must not log/print any secret value (matches existing `${#ARGOCD_TOKEN} chars` length-only logging convention) |
| Offline / air-gap | Rotation must work against the in-cluster ArgoCD/Keycloak/APISIX, not an external service — no new air-gap dependency expected |
| Documentation / operations | `docs/common/agent-operational-rules.md` gains an entry if a new durable rule emerges; runbook note on how/when rotation runs (manual re-run vs. scheduled) |
| Portfolio / downstream repositories | narwhal#382 tracks the portal consumer side, whose file-mount prerequisite is done; this Change Package covers the remaining producer-side lifetime and rotation work |

## Verification plan

| Acceptance ID | Verification method | Environment | Expected evidence |
|---|---|---|---|
| `AC-001` | Live re-run of the rotation path against the running cluster; verify old token rejected, new token accepted by ArgoCD API | Live local cluster (vagrant, single-node) | Before/after `curl` against ArgoCD API with each token; script log showing verified issuance (matching existing `attempt` retry pattern) |
| `AC-002` | Live rotation; portal pod NOT restarted; portal's next API call succeeds with new secret | Live cluster + running portal pod | Portal request log / `K8sCredentialError`-style typed result showing no manual restart occurred; Keycloak admin API confirms old secret invalid |
| `AC-003` | Live rotation with the portal pod not restarted, or documented deferral with linked follow-up issue | Live cluster (if implemented) | Follow-up issue link if deferred; otherwise same before/after pattern as AC-001 |
| `AC-004` | Live mint with expiry, verify against Gitea, renew before expiry | Live cluster | Before/after token check against the Gitea API; script log showing verified issuance |

Static/unit checks alone are insufficient for AC-001/002/003 — this is exactly the class of change
where a green regression suite has previously masked a live-only failure in this repo (see
lessons-log: narwhal#243 seam-writer collision, #251 live RBAC gaps, #261 skopeo tag+digest rejection).
Every AC above requires live evidence, not just a new static check.

## Rollout, rollback and recovery

- Rollout sequence: implement and live-verify one provider at a time (ArgoCD → Keycloak → APISIX
  → Gitea, in dependency order — ArgoCD's pattern is the template the others adapt), each as its
  own PR per the existing per-issue PR convention, not one combined change.
- Rollback trigger and procedure: if a rotated credential breaks the portal's provider connectivity
  live, re-run the prior static-provisioning step (the script's existing non-rotating path stays
  available until rotation is proven, per Reversibility — build on what exists rather than
  replacing it outright) to restore a working static credential while the rotation path is fixed.
- Data/configuration recovery: `narwhal-portal-secrets` is namespaced and re-appliable; no data
  loss risk beyond a transient credential mismatch, recoverable by re-running the provisioning
  script.
- Compatibility or migration obligations: the portal re-reads the mounted provider credential
  files (narwhal#944), so rotation is transparent to a current portal. An older portal image
  ignores the `*_FILE` variables and keeps the `envFrom` value until restarted.

## Evidence and durable synchronization

- Evidence location/format: `.agents/evals/traces/` behavior-contract trace per provider PR. The
  gate does not require one for `scripts/cluster/**`, which `.agents/evals/risk-policy.json` does not
  list as high-risk; this package asks for it because the change handles credentials.
- Tests or checks that become durable regression controls: static idempotency checks per provider
  in `scripts/test/regression-check-kakao.sh`, next free R-id per provider PR.
- Documentation to update: this file's Status/Review record as each AC lands; `docs/common/
  agent-operational-rules.md` if a generalizable rule emerges (e.g. "rotation scripts must verify
  against the live provider API before writing the Secret," matching the existing ArgoCD
  verification pattern).
- ADR/evidence/portfolio records to update: narwhal#382 comment thread, cross-linking each
  provider PR as its AC closes.

## Review record

- Accepted scope/requirements: *(pending — this is a Draft; needs explicit acceptance before
  broad implementation per this repo's Class D workflow)*
- Material changes after acceptance and re-review: —
- Open questions or blockers:
  - Does the deployed ArgoCD version support token renewal without deleting/recreating the
    account token object, or does renewal mean issuing a second token and revoking the first?
    (Affects whether `AC-001`'s renewal is atomic or has an overlap window.)
  - What Keycloak admin-API capability actually exists for *secret* rotation vs. just *token*
    refresh — needs a version check against the deployed Keycloak realm before implementation.
  - Can `rotate-apisix-admin-key.sh` drop its portal restart (and which of its APISIX/ingress
    controller restarts are unavoidable)? `AC-003` may resolve to `deferred`.
  - Gitea: which expiry and renewal mechanism fits `portal-selfservice` (token API `expires`
    support on the deployed Gitea, and the idempotent delete-and-reissue already in
    `14-gitops-bootstrap.sh`) — check against the deployed Gitea version.
