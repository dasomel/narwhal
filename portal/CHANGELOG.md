# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

English | [한국어](CHANGELOG-ko.md)

## [Unreleased]

## [1.2.2] - 2026-12-25

Patch release: views no longer show a failed read or built-in sample values as healthy, empty or zero, fixes for the audit evidence API, catalog rollback, multi-source Argo CD apps and the tracing SDK, and security updates for OpenTelemetry and Next.js. Several API responses change; each entry below names them.

### Fixed

- **The portal reads the audit log and Falco events from their own Loki tenants (narwhal#1152):** requests carry `X-Scope-OrgID` (`audit` for `/api/governance/audit-evidence`, `fake` for runtime events). A Loki without tenants ignores it, so this version works before and after the platform switches; roll it out first. A window under 5 minutes without audit events is `empty` only if the last 5 minutes have one, and otherwise 503 `no_audit_lines`.
- **Lists and security figures that could not be read are no longer shown as empty or clean (narwhal#1180, second part):** the security page (vulnerability counts, runtime events, scanner state), routes, namespaces, events, scorecards, catalog alerts, governance distribution and resources, and service cost say what could not be checked; the tables check the response status and mark an old list as stale. API changes: `/api/security/summary`, `vulnerabilities` and `runtime-events`, `/api/settings/routes`, `/api/namespaces`, effective permissions, role-mapping preflight, governance scorecard, distribution, resources and events answer 503 `{error, reason}`; `/api/events` sends `X-Alertmanager-State` (503 when ArgoCD is unreadable too); `/api/catalog/[name]` adds `alertsState`; `/api/security/trivy-db` has scanner state `unknown` with `null` counts; resources' cluster and namespace figures can be `null`. With an unreadable namespace list the scope stays closed; a restricted user who still gets in through an ArgoCD project now gets 503 `namespaces_unread` from the APIs filtered by namespace, including alert silences and the restore and PVC expansion preflights (before: an empty list and a healthy My Apps), while My Apps, the hero, status and the cluster view name the namespaces as unread; users with no access at all are told it could not be checked. The users and groups settings no longer read an error body as a list, and the resources tab shows a dash for pod counts and percentages that were not measured. A failed scorecard read is unavailable (or stale) rather than "no data" and names the rules ConfigMap only when that failed, a failed Argo CD sync and an unread user list for adding group members say so, and the live event stream reconnects after an HTTP error. No vulnerability DB freshness is claimed without a report (`/api/security/summary` then omits `vulnDb`), parallel polls share one metrics read while Prometheus fails, and the remaining development sample data is removed. Cluster, namespace and trend costs still show a partial figure, marked as partial. Unit tests, and a dev server with every backend unreachable; not against a live cluster.
- **A read that failed is no longer shown as 0, "none", healthy or "worker" (narwhal#1180, first part):** the status page, the home alerts card and charts, My Apps, the architecture page and the node page now say what could not be checked. API changes: `GET /api/alerts` and `/api/metrics/range` answer 503 when the source cannot be read; the node routes (`/api/nodes/[name]`, tuning approval and apply) answer 503 with a short `reason` instead of 404; `/api/status` has `nodes: null`; `/api/cluster` has `null` counts and `unavailable`; `/api/hero` and `/api/my-apps` have `unavailable` and the mascot `unknown`, and the node and pod counts in the `summary` of `/api/hero` can be `null`, also without an entry in `unavailable`; `/api/metrics` has `nodeMetrics: null` and `role: null`. My Apps no longer invents CPU 0%, memory 0% and 0/0 nodes. A missing pod metric is not 0 pods, the header label is "Node age" (it was "Uptime"), `/api/health/status` and traces report the built portal version instead of `0.1.0`, and `ContainerCreating` no longer hides another waiting reason. Home cards that keep an old answer after a failed refresh mark it as stale, the status headline counts active incidents and names unread components, only the API server's NotFound for a Node is a 404, and partial status, home, My Apps, cluster and metrics answers are not cached (node detail still keeps its 30 s cache). The development sample node and pods are removed. The security, route, namespace, event and governance lists are covered by the second part above. Unit tests, and a dev server with every backend unreachable; not against a live cluster.
- **The node system audit no longer shows built-in sample values (narwhal#1176):** `/nodes/[name]` and `GET /api/nodes/[name]` answered every reachable node with fixed data: package CVEs, kernel, limit, package, disk, NIC, cgroup and swap values, containerd and kubelet versions, `v1.31.4`, kube-proxy and containerd settings, and a Cilium fallback. What the portal cannot read is now `null` or an empty list in `systemStatus`, shown as "Not available" and never counted as passed; the summary says "Partly unknown". The Kubernetes version comes from the API server and the runtime versions from the Node status. Live kubelet values no longer carry a recommendation equal to the current value (`recommendedValue: null`). The rows behind the audit tab's auto-apply buttons were sample data, so the tab no longer offers them; the apply API is unchanged. Live kubelet config still needs `nodes/proxy`, which the portal does not have. Verified with unit tests and a fake Kubernetes API in a browser, not against a live cluster.
- **The node page no longer calls every pod healthy (narwhal#1176):** the Overview workload table showed a fixed green badge. It now follows the pod's phase, Ready condition and termination (not ready with the ready count, pending, completed, failed, terminating, unknown), and says the list is not available when the pods cannot be read instead of showing none (narwhal#1180). On the same page: Cilium settings whose keys are missing are `null` (no encryption key reads as `none`, because the chart writes one only when encryption is enabled; ztunnel is recognised), a waiting pod shows its reason such as `CrashLoopBackOff`, a runtime that is not containerd or has no version is unknown, unread control-plane flags (`controlPlaneFlags: null`) and the reboot need (on the audit tab) are shown as unknown, missing capacity is empty instead of `"0"`, a zero action count is not green while items are unjudged, and the "Continuous Scan Insight" label is gone. Unit tests and a fake Kubernetes API in a browser, not against a live cluster.
- **More gaps of the audit `requestURI` mask are closed (#1164):** a PEM private key block is now masked wherever it stands in an argument or query value, whatever the name before it (`tls.key=`, a YAML text, inside a shell script), up to its END line; certificates and public keys stay visible. `A=1 PASSWORD=ab cd` as one argument and `password=f"..."` are masked. Scripts of `su -c`, `fish -c`, `bash -o pipefail -c` and `sh +x -c` are recognised, so the command after a masked value stays visible there. Unit tests only, not against a live cluster.
- **Secrets after typical names are masked in the audit evidence (#1156):** since #1147 `requestURI` holds the arguments of `kubectl exec`, which `GET /api/governance/audit-evidence` returned as recorded. Values after names such as `password`, `token`, `secret`, `api_key` and `Authorization`/`Bearer` in its query are now replaced with `[masked]` on the server, and the record lists `requestURI` in the new `maskedFields`. This is a heuristic, not a guarantee (`-p value` and unnamed secrets are not recognised), and a caller can use the mask on purpose to hide part of a command, so check a record with `maskedFields` against the original, which stays in Loki and on the node (of a line over 131072 bytes Loki holds a shortened copy, #1155). `labelSelector` and `fieldSelector` are not masked. Unit tests only, not against a live cluster.
- **A few very large audit events no longer make a time window unreadable (#1156):** `GET /api/governance/audit-evidence` answered 503 `response_too_large` and showed nothing when Loki's answer was over 4 MiB, which a user of the API server can cause. The portal now asks for at most 200 lines at once, and reads in smaller pieces when an answer is over 4 MiB or Loki answers 413 (at most 24 requests, 32 MiB of lines, 15 seconds). What cannot be read is reported with `state: "partial"` and `reason` `response_too_large`, `oversized_entries` or the failure of the later request; 503 remains when nothing could be read. A window with a `limit` of up to 200 (the default) is still one request; a larger `limit` now takes several. No portal page shows this route yet. Unit tests with a fake Loki and local runs against Loki 3.7.11 (filesystem storage; not S3, not the 768 Mi pod limit, not a cluster).
- **A value the log pipeline cut is marked in the audit evidence (#1155):** the cluster's `alloy-logs` now shortens an audit line that is too long for Loki (over 131072 bytes) and marks it `narwhalTruncated`. The parser adds its `cutFields` and `droppedFrom` to `truncatedFields` (known names only, at most 64 entries of 64 characters each) and shows the original number of groups in `groupCount`. Without this a value cut in bytes, such as a long Korean user name, looked complete. Unit tests, and lines produced by a local Alloy and Loki run; not against a live cluster.
- **The audit parser no longer drops an event because of a field value (#1150):** `GET /api/governance/audit-evidence` rejected a whole event for a `requestURI` over 2048 characters, and also for an over-long user agent, group list, `sourceIPs`, name, authorization reason or client-chosen `Audit-ID`, a blank username, an unusual HTTP method (empty verb), a status code outside 100-599 and a failed authentication (no user). Such events are now kept: long values are cut and listed in `truncatedFields`, unusable ones are left out and listed in `omittedFields`, and a cut group list keeps privileged groups first and gives `groupCount`. Usernames are kept up to 512 characters (before: 256). `auditID` can be chosen by the client and is not unique. Events that are not audit events, or have no usable stage or timestamp format, are still rejected, as are lines over 1 MiB. A cut `requestURI` does not show the end of the command; the complete line is on the control-plane node. Verified with unit tests only, not against a live cluster.
- **The tracing SDK loads again when `OTEL_ENABLED=true`:** the lock resolved `@opentelemetry/api` 1.9.1 while the installed OpenTelemetry SDK packages declare the peer range `>=1.10.0 <1.11.0`, so importing `@opentelemetry/sdk-node` failed (missing export `SeverityNumber`). `@opentelemetry/api` is now a direct dependency at `~1.10.0`, a specifier that cannot leave that range, and the lock holds a single api version. The deployment keeps `OTEL_ENABLED="false"`, so a running portal was not affected. The new `src/instrumentation.test.ts` runs `register()` against the real SDK and a closed local port, and fails with api 1.9.1.
- **Rollback for apps with automated sync (#1117):** Argo CD refuses such a rollback, so a cluster-admin could confirm it and only then get the untranslated `ArgoCD rejected the rollback (HTTP 400)`. The service detail page now shows the revision selector and Rollback button disabled, with the reason and the way back (revert the change in Git) in Korean and English. The rule is Argo CD v3.6.7's own: `spec.syncPolicy.automated` is set and its `enabled` is not `false`. `POST /api/catalog/[name]/rollback` still sends the request to Argo CD; for this case its `outcome: "rejected"` response now also carries `code: "auto_sync_enabled"`, and the existing fields are unchanged. Turning automated sync off from the portal is not offered. If Argo CD refuses because the policy changed after the page loaded, the same explanation appears below the controls and the app is refetched. Verified with unit tests and a temporary fixture in a browser, not against a live Argo CD.
- **Catalog rollback control (#1116):** two faults. The control was never rendered, because `service-detail.tsx` passed no `history` to `ServiceActions`; it now passes the same list the Deploy History card shows. The request also used the wrong field name: the UI posted `{ historyId }` while `POST /api/catalog/[name]/rollback` requires `{ id }`. The UI now builds it with `rollbackRequest()`; the API contract is unchanged. Entries of multi-source apps, which carry `revisions` instead of `revision`, are labelled with those. Argo CD refuses to roll back an app with automated sync; the route reports that as rejected (HTTP 400). Found by reading source, not exercised on a running portal.
- **Multi-source Argo CD apps (#1118):** history, sync status and sync results of a multi-source app carry `revisions` and omit `revision`, which the `ArgoApp` type did not declare. A multi-source deployment inside the 7-day window made `GET /api/governance/dora` throw, and the route answered with zero deployments. Such a deployment is now counted and labelled with its revisions; no commit is looked up for it, so it has no lead time (unknown when one of its revisions is a git SHA, not applicable when none is). The catalog, service detail, Argo CD, My Apps and event views show the revisions instead of an empty or `-` value, and the domain services projection reports `lastDeploy.revision: null`. In the catalog, Argo CD, My Apps, event, deploy history and DORA views only git SHAs are shortened now, so long chart versions are no longer cut to 7 characters there; the service detail revision card still cuts a single revision to 12 characters and the domain services projection to 7. This changes a response value: `app.revision` of the sync APIs `POST /api/catalog/[name]/sync` and `POST /api/argocd/sync`, and the revision in their operation event message, now carry a non-SHA revision in full (before: its first 7 characters). The same applies to `revision` in `GET /api/argocd`, `/api/my-apps` and `GET /api/catalog`, to `recent[].revision` in `GET /api/governance/dora`, and to the deployment descriptions in `GET /api/events`. The rollback selector shows the short SHA with date and time, and the Rollback button is disabled when the selected entry has left the history. Found by reading source and reproduced in unit tests only.

### Security

- **OpenTelemetry 3.2.0 / 0.303.0 (GHSA-773w-m6cf-ww8g, #1133):** `@opentelemetry/core` >=2.3.0 <=2.12.1 (fixed in 2.12.2) and >=3.0.0 <=3.1.2 (fixed in 3.2.0) have a high-severity CPU denial of service in `W3CBaggagePropagator`, and the lock held 3.1.1 and 3.1.2. It now holds only 3.2.0, with `auto-instrumentations-node` 0.85.0, `sdk-node` and `exporter-trace-otlp-http` 0.303.0, and `resources` 3.2.0. This brings `gcp-metadata` 9.3.0 and `gaxios` 8.4.0 (both major updates). The `postcss` override is now `>=8.5.35`; the locked version does not change. `pnpm audit` does not list this advisory, so `check-supply-chain-policy.mjs` now fails on a vulnerable `@opentelemetry/core` in the lock. The deployment keeps `OTEL_ENABLED="false"`. Export was verified against a local dummy OTLP receiver, not against Tempo.
- **Next.js 16.5.1 -> 16.5.2:** fixes the advisories published on 2026-12-15. The one that touches the portal's own shape is GHSA-88fg-wmqf-r2vf: an automatic `HEAD` on a streaming Route Handler that exports only `GET` accumulates memory, and the portal self-hosts two such SSE routes (`/api/events/stream`, `/api/service-graph/stream`). Both check authentication before they stream. This was not reproduced against the portal.

### Changed

- **Dependency bumps:** `tw-animate-css` 1.4.0 -> 1.5.0, `postcss` 8.5.29 -> 8.5.35 (with `source-map-js` 1.3.0), and development tooling `eslint-config-next` 16.5.2, `@playwright/test` 1.66.0, `vite` 8.4.4, `@tanstack/react-query-devtools` 5.108.7, `@types/node` 22.20.8, `@types/react` 19.3.4. Versions younger than the 7-day cooling window were not taken.
- Verified for this release (2026-12-25, local): `pnpm install --frozen-lockfile`, `pnpm lint` (0 errors), `pnpm typecheck`, `pnpm test` (273 files, 4694 passed, 1 todo), `pnpm build`, `scripts/harness-rules.sh` and `CI=true pnpm test:e2e` (16 passed) pass; live-cluster behavior was not verified. Not released as a deployment: the GitOps pin is a separate change.

## [1.2.1] - 2026-12-21

Patch release: portal dependency bumps only; no source change.

### Changed

- **OpenTelemetry packages (#1075):** `@opentelemetry/auto-instrumentations-node` 0.83.1 to 0.84.1, `@opentelemetry/exporter-trace-otlp-http` and `@opentelemetry/sdk-node` 0.301.2 to 0.302.0, `@opentelemetry/resources` 3.1.1 to 3.1.2. To satisfy the 7-day lockfile cooling gate the lock keeps `@opentelemetry/resource-detector-aws` 3.2.1, `@opentelemetry/resource-detector-container` 0.9.3 and `systeminformation` 5.33.34 (via `instrumentation-host-metrics`), which the new ranges accept; newer releases were less than 7 days old. The OpenTelemetry 3.1.x packages declare a peer `@opentelemetry/api` `>=1.10.0 <1.11.0` (already true for 1.2.0), while the lock still resolves `@opentelemetry/api` 1.9.1 (pnpm reports the unmet peer when it resolves or updates the lock). Measured in review: with api 1.9.1, loading `@opentelemetry/sdk-node` throws (`SeverityNumber` is missing) on this release and on 1.2.0, so `OTEL_ENABLED=true` would fail in `src/instrumentation.ts`; the deployment sets `OTEL_ENABLED="false"`, so nothing changes at runtime. Adding `@opentelemetry/api` 1.10.0 as a direct dependency is the follow-up before tracing is enabled; runtime tracing was not exercised against a cluster.
- **`shadcn` 4.23.0 to 4.24.1 (#1076)** and **`tailwind-merge` 3.7.1 to 3.7.3 (#1077):** tooling and styling-utility patch/minor bumps; `src/components/ui/` was not regenerated.
- **`@tanstack/react-query` 5.108.4 to 5.108.7 (#1078):** the specifier is an exact pin because 5.108.8 and 5.108.9 had not passed the 7-day cooling gate; `@tanstack/query-core` locks to 5.108.7 as well. `@tanstack/react-query-devtools` stays at 5.108.4.
- Verified for this release: `pnpm lint`, `pnpm typecheck`, `pnpm test` (240 files, 4207 passed, 1 todo), `pnpm build` and `scripts/harness-rules.sh` pass; browser and live-cluster behavior were not re-verified. Not released as a deployment: the GitOps pin is a separate change.

## [1.2.0] - 2026-12-20

Minor release: a Kyverno 1.20 compatible policy view, a fail-closed single-use ledger for node tuning approvals, input validation for tenant creation, a LimitRange-aware PVC expansion preflight, Next.js 16.5.1, and a Node 22.24.0 runtime base image.

### Added

- **Kyverno 1.20 CEL policy support in the policy views (D-KYV-CEL, #1028):** the Policy page, the policy evidence view and the KISA checks and policy-baseline generator now also read the `policies.kyverno.io/v1` types (`ValidatingPolicy`, `MutatingPolicy`, `ImageValidatingPolicy` and their namespaced forms) and `PolicyException`. Report results from the `KyvernoValidatingPolicy`, `KyvernoImageValidatingPolicy` and `KyvernoMutatingPolicy` sources are counted, and readiness uses `status.conditionStatus.ready`. The legacy `kyverno.io` kinds are still read for clusters that run Kyverno older than 1.20.
- **Change-approval gate: pure error-budget governance decision (#112, first slice, D-112-GATE):** new `src/lib/domain/change-approval.ts` `evaluateChangeApproval(input, now, policy?)` turns an `evaluateSlo` result, multi-window burn rates, service tier (`critical|standard|low`) and change risk (`low|medium|high`) into `allow | require-approval | freeze` with a `ruleId`, reasons and a deterministic evidence record (sha256 over canonical JSON, same helper as `slo.ts`; carries the policy version, the input snapshot, an optional pass-through `correlationId` and the upstream `sloEvidenceDigest`). Rules, first match wins: R1 invalid input (unknown enum, NaN/negative burn, missing or mismatched burn window, throwing getter, invalid policy) is `require-approval`, never a throw; R2 `breached` or a page-severity burn is `freeze`; R3 `no-data`/`stale`/`invalid` is `require-approval` (fail-closed, no freeze, no allow); R4 `at-risk` or a ticket-severity burn is `require-approval`, `freeze` for critical tier with high risk; R5 `healthy` allows low risk, allows medium risk except on the critical tier, and requires approval for high risk. A burn window fires only when the long and the short burn are both `>=` its threshold (D-112-BOUNDARY). A valid exception (approvalId, actor, reason, `expiresAt` strictly after `now` and within the policy cap, default 24h) lowers `freeze` to `require-approval` and is recorded; it never yields `allow`, and an expired or malformed one is ignored with the reason recorded (D-112-EXCEPTION). Default thresholds (14.4x 1h/5m and 6x 6h/30m page, 1x 3d/6h ticket) are the Google SRE Workbook 99.9% SLO example, kept as a configurable policy constant because their fit for other SLO levels is unverified. `slo.ts` now exports `strictTimestamp`. Not wired to any route, UI, Prometheus feed or the approval ledger yet. Hardened after independent review (D-112-TRUSTED-POLICY): the policy is now a separate trusted third argument `evaluateChangeApproval(input, now, policy = DEFAULT_CHANGE_APPROVAL_POLICY)` and a `policy` key inside the input is ignored; the policy is validated (a page-severity window, finite positive thresholds, exception cap finite and at most the 24h ceiling `MAX_EXCEPTION_LIFETIME_SECONDS`) and copied once into a frozen snapshot, every input field is read once as an own property only (`Object.hasOwn`), arrays are copied once, and the function never throws (getters, Proxy arrays, revoked Proxies are R1). A `healthy` SLO must be complete and consistent (`burnRate + errorBudgetRemaining = 1`, `0 <= errorBudgetRemaining <= 1`, `0 <= attainment <= 1`, per `slo.ts`) or it is R1. An unexpected internal failure is R1 with `invalid-input:internal`. Evidence gains `policyDigest` (sha256 of the canonical policy, windows sorted by name so a reordered policy hashes the same) so a same-version policy with other thresholds has another digest. The `>=` boundary is this gate's own choice: `slo.ts` treats burn 1.0 as at-risk only when `atRiskBudgetRemaining > 0`, and its burn is whole-window. Known follow-ups: burnWindows carry no observation time, healthy medium-risk on standard/low tier auto-allows (owner policy call), exceptions are not bound to service/changeId/ledger.

### Changed

- **PVC expansion preflight reads LimitRange `max.storage` and `min.storage` (#368, D-368-LIMITRANGE):** `POST /api/storage/pvc-expansion-preflight` now reads the namespace's LimitRanges (`getLimitRanges`, `limit=100`) after the ResourceQuota read and takes the strictest `PersistentVolumeClaim` `max.storage` (smallest) and `min.storage` (largest). A request above the max is `blocked` with the new reason `exceeds-limit-range-max`, one below the min with `below-limit-range-min` (upstream LimitRanger re-validates a PVC update against `min`, so a LimitRange added after creation can reject it); an unparseable value handed to the domain is the reason `limit-range-evidence-missing` (never "no bound"); a complete, identified list is evidence, so the `limit-range` entry leaves `evidence_gaps` and, with StorageClass and quota evidence also present, the verdict can reach `allowed`. A complete list with no PVC max/min is a positive "no LimitRange bound" (unlike quota, no other constraint hides behind an absent key); a forbidden or failed read, a `continue` token (truncation), a wrong kind or any unreadable item or quantity keeps the gap (fail-closed, nothing leaked). The response gains additive `facts.limit_range_max_bytes_text` and `facts.limit_range_min_bytes_text` (bytes or `null`); `evaluatePvcExpansion` accepts optional `limitRangeMaxBytes`/`limitRangeMinBytes`. `allowed` means the admission-level preflight passed (StorageClass, quota, LimitRange); PV backend limits are a resize-stage constraint and remain unread. Cluster RBAC already grants `limitranges` get/list (D-LIVE-LIMITRANGES).
- **Node tuning containerd baseline row shows the 2.x sandbox key and pause 3.10.2 (#976, #995, #1051):** the containerd config row is `pinned_images.sandbox (1.x: sandbox_image)` and recommends `registry.k8s.io/pause:3.10.2`.
- **Compliance accept reasons re-measured on Kubernetes 1.38.0 (#1056, #1061, #1093):** kubeadm control-plane, etcd (3.7.3-0) and CoreDNS (v1.15.0) reasons and 84 acceptance `owner` labels now describe 1.38.0 instead of 1.35; chart-specific reasons were refreshed for the upgraded Cilium (1.20.5), Istio (1.32.1), Harbor (1.20.0), Chaos Mesh (2.8.10), Valkey (9.2.2), Falco and Velero (v1.19.0). Acceptance matching is unchanged: only `owner` and `reviewedAt` fields changed in the rules file, so no acceptance was added or widened.
- **OSS versions page and updates catalog follow the platform upgrades (#1021, #1042, #1087, #1089):** the Istio image match is `docker.io/istio/pilot`, Keycloak no longer tracks a minor cap, and the generated snapshot now lists Kubernetes 1.38.0 (was 1.35.7) with new control-plane rows (kube-apiserver, kube-controller-manager, kube-scheduler, kube-proxy, etcd 3.7.3, CoreDNS 1.15.0, pause 3.10.2) and the upgraded Cilium 1.20.5, Istio 1.32.1, cert-manager 1.21.3, Argo CD 3.6.7, Keycloak 26.8.3, Kyverno 1.20.0, CloudNative-PG 1.31.0, OpenBao 2.7.3, Velero 1.19.0, Harbor 2.16.0, APISIX 3.21.0, SeaweedFS 4.58 and Trivy 0.77.0, plus new rows for Valkey, Chaos Mesh, yq, Sonobuoy and others.
- **Trivy check catalogue regenerated for trivy-operator 0.37.0 (#1033):** pins trivy-checks `v1.12.2-0.20261130103318-671ed08f30d4`.
- **Re-pin the runtime base image to `node:22-alpine` Node 22.24.0 (digest `sha256:83d923b3…`, resolved 2026-12-19; was 22.23.2):** `portal/Dockerfile` only; the multi-arch index carries linux/amd64 and linux/arm64. This is a build-input change only. The bundled npm (10.9.9) still ships `tar` 7.5.22, so the image-scan findings listed in `docs/common/security-review-2026-12-18.md` are not claimed fixed by this bump.
- **Remove the dead Bun install branch and the `oven/bun` base image from `portal/Dockerfile` (and the `bun.lock*` COPY glob from `Dockerfile.dev`):** the repo has no `bun.lock`, so the `bun-source` stage and the `if [ -f bun.lock ]` install/build branches never ran. The pnpm path is unchanged (`pnpm install --frozen-lockfile`, `pnpm build`, same Node base digest, same runner stage), so the runtime image content is not expected to change. This is a build-input change only.
- **Dependencies:** `next` and `eslint-config-next` 16.4.6 -> 16.5.1 (#1062); `lucide-react` 1.70.0 -> 1.84.0, `recharts` 3.10.1 -> 3.11.3, `tailwind-merge` 3.7.0 -> 3.7.1 and `@tanstack/react-query` 5.107.1 -> 5.108.4 (#1014, #1016); dev tooling `vite` 8.3.8 -> 8.4.1, `@vitejs/plugin-react` 6.3.0 -> 6.3.1, `@playwright/test` 1.65.1 -> 1.65.2, `@tanstack/react-query-devtools` 5.107.1 -> 5.108.4, `@types/node` 22.20.5 -> 22.20.7, `@types/react` 19.3.0 -> 19.3.3. Resolved versions from `pnpm-lock.yaml` at `portal/v1.1.43` versus now. `THIRD-PARTY-NOTICES.md` was regenerated in these PRs.

### Fixed

- **Approval ledger: fail-closed single use for tuning approvals, for the Valkey lifetime (#372, D-372-LEDGER):** new `src/lib/approval-ledger.ts` records each consumed `approvalId` in Valkey (`agent-approval-ledger:` prefix, one atomic Lua reserve, no TTL, D-372-NO-TTL) with the states `reserved` -> `executed` | `failed`. Any existing state rejects a second consumption: the same digest is a replay (409 `approval-replayed`, unchanged), a different digest a mismatch (409 `approval-ledger-digest-mismatch`), and `reserved` that never advanced (timeout or crash, outcome unknown) is rejected too, so a retry needs a new approval. The ledger never falls back to process memory: a Valkey error, timeout or lost response is `store-unavailable`, `POST /api/nodes/[name]/tuning/apply` answers 503 `approval-store-unavailable` and does not call `runHostJob` (a reserve that landed but whose response was lost is rejected as a replay on the next attempt). After the job the route records `ok` (verified success) or `failed` (the job finished with a failure, or post-apply verification mismatched). A job timeout or an exception mid-run is not recorded: the entry stays `reserved` (consumed, outcome unknown, ADR 0002; D-372-UNKNOWN) because the host may be partially changed, and `runHostJob` now reports `finished` to tell the two apart. A failed outcome write is only logged and the entry stays consumed. `consumeTuningApproval` also rejects (`approval-expired`) an envelope whose `expiresAt` is unparsable or exceeds the 2-minute approval lifetime from `approvedAt` or from now (+30s clock skew), which bounds how long an approval stays usable but does not prevent reuse: `approvedAt`/`expiresAt` are unsigned client values, so reuse is prevented only by the TTL-less ledger key (D-372-NO-TTL; cost: keys accumulate without bound, escape hatch: an operator may prune `agent-approval-ledger:*` by retention policy, at the risk that a pruned approvalId becomes consumable again). Limitation (D-372-VOLATILE): the portal Valkey is cache-only (no persistence, no PVC), so a Valkey restart, OOM or reboot clears the ledger and a consumed approvalId can be replayed; single use holds only within one Valkey lifetime and ADR D-EV-8 (consumption history survives restarts) is not yet met. Persistence (a ledger-only Valkey) or HMAC-signed grants are deferred to #971. The generic idempotency store keeps its fail-open behavior (other consumers). Without Valkey (including dev) the ledger answers `store-unavailable`; tests inject an in-memory store. Still open for #372: restart-surviving consumption history (#971), grant issuance, evidence storage and replay, and a generalized agent/MCP route and UI; `domain/agent-invocation.ts` remains unwired.
- **Validate the team identifier at the boundary and fail closed at the Gitea sink (#991, D-991-TEAM-ID):** on the cluster-admin path `POST /api/namespaces` used `body.team` unvalidated, and it flows into `tenantPath()` (a Gitea contents path) and `tenantManifest()` (the `narwhal.io/team` label and the `oidc:<team>` group), so a crafted team (`../x`, a newline, `a: b`, an overlong or non-ASCII name) could write a tenant file outside `resources/tenants/` or inject YAML. New leaf module `src/lib/tenant-ids.ts` holds `TEAM_GROUP_RE` (moved from `auth.ts`, which imports it; claim sanitising is unchanged), `isValidTeamId` and `isValidNamespaceName`. `resolveNamespaceOwner` now answers 400 `Invalid team name` for a malformed requested or defaulted team for every role (the route's existing 400 shape), and `tenantPath`/`tenantManifest` throw on an invalid team or namespace (RFC 1123 label) so no future caller can bypass the check. Team ids follow the Kubernetes label-value rule: `[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?` (at most 63 characters, alphanumeric at both ends; the claim regex allowed 64 and edge `-`/`_`, no such team exists in the repo; `.` is not allowed). The R474 gate's `TEAM_RE` uses the same rule. The generated `narwhal.io/team` label values are now double-quoted, so a YAML-scalar team (`true`, `123`, `null`, `0x1F`, `on`) stays a string. `requestedBy`, free text from the session, has control and Unicode format characters (`\p{Cf}`, BOM, LRM/RLM) flattened to a space in the YAML comment, and is rendered in the PR body as inline code with backticks stripped so a display name cannot inject links or mentions. `resolveNamespaceOwner` validates `requestedTeam ?? teams[0]` (an empty `team` is rejected as invalid). Valid names produce the same manifest apart from the quotes. R474 (`scripts/test/lib/check-tenant-namespace-contract.py`) parses the generator source, so generator refactors must update it in the same PR; its render regexes were updated for the function-declaration shape and the new `${requester}` substitution (still 48 mutations).
- **Secret values no longer appear on `kubectl` argv in `portal/scripts/harbor-kaniko-setup.sh` (#1006, #1009):** the script now pipes a base64 Secret manifest to `kubectl` on stdin instead of passing `--from-literal` values.

### Security

- **Portal image dependency findings (#1091):** pnpm overrides `cross-spawn ^7.1.1` (resolves 7.1.2) and `ws 8.23.2` replace the versions with CRITICAL/HIGH findings measured on 2026-12-18 (`cross-spawn` 7.0.6, `ws` 8.22.0); the kaniko build Job's `alpine/git` init image moves v2.54.0 -> v2.56.1. The `tar` findings bundled in the base image's npm are not claimed fixed (`docs/common/security-review-2026-12-18.md`).

### Operator notes / behaviour changes

- The portal ClusterRole needs read access to `policies.kyverno.io` (the six policy types with `get`, `list` and `watch`, and `list` on `policyexceptions`); it ships in the GitOps chart (`narwhal-portal-k8s.yaml`) with the Kyverno 1.20 upgrade (#1028). Without it the CEL policy and exception reads fail and the readers report a read failure instead of an empty list.
- A malformed `team` on `POST /api/namespaces` is now rejected with 400 `Invalid team name` for every role (#991); valid names produce the same manifest apart from quoted `narwhal.io/team` label values.
- Node tuning apply now needs Valkey: without it `POST /api/nodes/[name]/tuning/apply` answers 503 `approval-store-unavailable` instead of running the job (#372).

## [1.1.43] - 2026-12-06

- **Serve Kubernetes audit evidence from Loki (#357, D-357-AUDIT-INGEST):** new server-only reader `src/lib/k8s-audit-source.ts` queries `{job="kube-apiserver-audit"}` over a bounded window (at most 24h, at most 1000 lines, 4 MiB response cap through `fetchWithPolicy`), runs every line through `parseK8sAuditLog` and returns `{ records, rejectedCount, truncated, state }`: `ok`, `empty` (Loki answered with no lines for a window shorter than 5 minutes), `partial` (the line limit was reached or lines were rejected) or `unavailable` with a coded `reason` (`http_<status>`, `timeout`, `network`, `response_too_large`, `bad_response`, `error`; lines returned without a parseable timestamp are `bad_response`) or `no_audit_lines` (Loki reachable, no audit lines); an unavailable Loki is never an empty list, and zero audit lines over a window of 5 minutes or more is `unavailable` `no_audit_lines` (an ingest gap, since non-lease writes land constantly) rather than `empty`. Exceeding the byte cap is `unavailable` (`response_too_large`), not `partial`. New `GET /api/governance/audit-evidence` (`cluster-admin` only) takes `since` (`<n>m` or `<n>h`, default `1h`, at most `24h`) and `limit` (integer 1-1000, default 200), rejects anything else with 400 `{ error, reason }` instead of clamping, returns `{ evidenceKind: "k8s-audit", provenance, state, truncated, rejectedCount, window, records }`, answers 503 `{ error, reason }` when Loki is unavailable, and sends `Cache-Control: no-store` (nothing is cached). `requestObject`/`responseObject` content never reaches the response (the parser keeps an allowlist; tests use a canary secret). The operational-events routes are unchanged. Still open for #357: no UI consumes the route, and the Loki stream needs live proof after the alloy-logs rollout.
- **Keycloak admin, Gitea, ArgoCD and APISIX credentials rotate without a pod restart (#382, third slice, D-382-9):** the Deployment now also mounts `narwhal-portal-secrets` as a read-only directory (`/var/run/secrets/narwhal-portal/providers`, no subPath so kubelet keeps it fresh, only the six provider keys, `optional: true`, `defaultMode 0440`) and sets `KEYCLOAK_ADMIN_CLIENT_ID_FILE`, `KEYCLOAK_ADMIN_CLIENT_SECRET_FILE`, `GITEA_TOKEN_FILE`, `ARGOCD_TOKEN_FILE`, `APISIX_API_KEY_FILE` and `APISIX_API_KEY_READONLY_FILE`; `envFrom` stays, so an older portal image that ignores `*_FILE` keeps working during rollout (merge, release the portal image, then let ArgoCD sync). New `src/lib/provider-secret.ts` reads `<VAR>_FILE` and serves it from cache until the file's inode, size or mtime changes, so a kubelet-synced rotation is seen on the next call; without `<VAR>_FILE` the env var is used as before. In production a configured file that is missing, empty or unreadable throws the provider's typed credential error with the new reason `unreadable` (or `missing` / `empty`) and does **not** fall back to env (outside production it does); messages name the variable and path, never a value. A 401 from the provider drops the cached value so the next call re-reads the file (APISIX still swallows a rejected read into an empty list, unchanged and still open). Static check R456 pins the chart wiring (18 mutations). File and env values are both trimmed (D-382-9), and `defaultMode` must keep the group-read bit (0400 would be unreadable to user 1001). Cost: the same value is reachable as env and as a file until a later release drops the `envFrom` keys. Supersedes D-382-4.

- **ArgoCD outage no longer reads as an empty list, a zero count or "not found" in the remaining callers (#377, second slice):** `getArgoAppResult(name)` returns `{ app, state, reason? }`: `state` `ok` with `app: null` only when ArgoCD answered 404; a credential failure, 403, 5xx, transport error or unreadable body is `unavailable` with the typed `reason` (`missing` | `empty` | `rejected`, an HTTP-client kind, or `upstream_error`), never a message, URL or token; only successful reads are cached; `getArgoApp()` stays the non-throwing wrapper (D-382-5, D-377-APP-RESULT). Detail lookups now answer **503** `{ error: "ArgoCD unavailable", reason }` instead of 404: `/api/catalog/[name]`, `/api/cost/[svc]`, `/api/cost/trend?scope=service`, `/api/scorecards/[svc]` (`evaluateService` throws the new `ArgoUnavailableError`, whose message does not contain "not found"; D-377-SCORECARD). **Behaviour change:** `/api/catalog` (a bare array with no room for a field) answers 503 `{ error, reason }` instead of `[]` when ArgoCD is unavailable, so the catalog table and command palette show their error state (D-377-CATALOG-503). `/api/governance/dora` returns `deployFrequency: null`, `totalDeploys: null` and `dependency: { state: "unavailable", reason }` instead of 0 deploys, and the widget shows the unavailable state (D-377-DORA); `/api/architecture` and the service graph (`getServiceGraph`, `getServiceDependencies`) add `dependency` additively, and the service-graph SSE stream adds it to a tick payload only when unavailable (D-377-STREAM). `/api/events` is a bare array, so it flags an unavailable ArgoCD with the `X-Argocd-State: unavailable` and `X-Argocd-Reason` response headers and keeps the alert events (D-377-EVENTS-HEADER). None of these responses is cached while ArgoCD is unavailable (D-377-NOCACHE), including the scorecard list (`evaluateAll`, which used to cache `[]` for the TTL), so each request during an outage waits for the ArgoCD timeout. The unused `getArgoStatus()` is removed. Follow-up (D-377-DORA-MTTR, D-377-SCORECARD-LIST): the DORA outage payload also sets `knownOutcomeDeploys` and `unknownOutcomeDeploys` to `null` (not 0), and still computes MTTR from Prometheus, so the widget marks the deploy metrics unavailable (`—`, no charts or tables) while showing MTTR; `evaluateAll` now returns `{ evals, dependency }` and reports `dependency: { state: "unavailable", reason }` (`upstream_error` if the lookup carried no typed reason) when the list read worked but any per-app lookup was unavailable, `/api/scorecards` exposes that state next to the evaluated subset (`ArgoDependency` has no `degraded` state, so partial reads share `unavailable`), and that partial list is not cached. Still open for #377: the hero mascot is still derived from the empty list; no UI reads `dependency` on the architecture, service-graph and scorecard views or the `/api/events` headers; the sync/rollback re-read `getArgoAppFresh()` still maps an unavailable ArgoCD to `null`.

- **ArgoCD outage no longer reads as a healthy zero-app summary (#377):** `getArgoAppsResult()` returns `{ apps, state, reason? }` (`state` `ok` or `unavailable`; `reason` is the typed credential reason `missing` | `empty` | `rejected` or an HTTP-client transport kind such as `timeout`, never a message body, URL or credential value); `getArgoApps()` stays a non-throwing wrapper (D-382-5). `/api/argocd` adds `dependency: { state, reason? }` and, when ArgoCD is unavailable, returns `null` summary counts instead of `0`, and the dashboard cards show the unavailable state; `/api/hero`, `/api/my-apps` and `/api/scorecards` add the same state additively (`dependencies.argocd` / `dependency`), and `/api/my-apps` and `/api/hero` no longer cache an unavailable response (D-377-ARGO-RESULT, D-377-NOCACHE); during an outage each such request therefore waits for the ArgoCD timeout, which is the intended trade-off. The result reason is one exported type, `ArgoAppsReason` / `ArgoDependency` (D-377-TYPE). Credential failures map to `unavailable` with the typed reason rather than `unauthorized`. Still open after this first slice: see the second-slice entry above.
- **Versioned SLO definitions and a deterministic evidence export (`D-366-SLO-EVIDENCE`, #366, first slice):** `SloDefinition` gains optional `schemaVersion` (`slo/1`) and `policyVersion` (author string, `[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}`); `evaluateSlo` stays compatible with unversioned definitions but a half-set or malformed pair is `invalid` (`invalid-definition-version`). `SloObservation` gains an optional `source` (`{kind, query?}`). New pure `buildSloEvidenceExport(def, obs, evaluatedAt)` evaluates the SLO itself (`evaluateSlo` at the strictly parsed `evaluatedAt`, no clock reads, no caller-supplied result) and returns canonical sorted-key JSON with the versions, objective, window, freshness and at-risk threshold, good/total events, attainment, burn rate, error budget remaining, state, `observedAt`, `source` (exported verbatim), `evaluatedAt` and an `evidenceDigest` (sha256 of the canonical JSON without the digest). Because the export recomputes the state from the definition and observation at `evaluatedAt`, no-data can never be exported as healthy and an old observation at a later `evaluatedAt` is `stale`. An unversioned definition exports as `invalid`, and an `evaluatedAt` that is not strict RFC3339 fails closed as `invalid` with reason `invalid-evaluated-at`. Pure domain code: no route, collection or UI change. Still open for #366: the evidence route, Prometheus collection, breach-to-alert linkage, and cost rate snapshots.

- **Stamp the originating cluster on live Kubernetes informer events (#379):** events ingested by the live informer now carry an additive `cluster_id` (the primary cluster, `DEFAULT_CLUSTER_ID`), passed to the event builder as a parameter rather than a module global, and `pushEvent` keeps it on the stored and broadcast event (`null` for producers that do not supply one). `cluster_id` is authoritative and set only by in-process producers (the informer and operation lifecycle events, which also set `resource.cluster` to the same value); the external ingest route never copies it, so a webhook body cannot supply it, and `resource.cluster` is descriptive only, so cluster scoping must key on `cluster_id`. The informer lease key stays `live:k8s-informer:lease` (pinned by a test), so this change does not introduce a second leader; the informer still falls back to a local watch on every replica when Valkey is unavailable. `cluster_id` is also on the canonical `EventEnvelope`. Decision `D-379-CLUSTER-STAMP`. The open items listed here at the time (per-cluster watches and lease, SSE `cluster_id` filtering, a cluster in the idempotency key) are addressed by the per-cluster informer entry below.

- **Per-cluster live Kubernetes informers with a legacy-compatible lease and an SSE cluster filter (#379):** the informer is no longer a singleton; it is a map of per-cluster instances, each with its own lease, resourceVersion, backoff and status (`D-379-PER-CLUSTER`). Only the primary cluster starts by default. Registered non-primary clusters start only when `LIVE_INFORMER_CLUSTERS` (comma-separated ids, off by default) lists them, each through its own registry credentials and CA via `clusterFetch`, never the primary token; an unknown or unconfigured cluster is skipped or retried and never falls back to the primary. Because `clusterFetch` buffers a whole response, a non-primary watch is a 30-second bounded long-poll, so its events can arrive up to about 30 seconds late (`D-379-NONPRIMARY-WATCH-BATCH`). Lease migration (`D-379-LEASE-MIGRATION`): the primary keeps exactly `live:k8s-informer:lease`, so a rolling update between an old singleton replica and a new one never runs two primary leaders; non-primary clusters use `live:k8s-informer:lease:<clusterId>` (`cacheKeys.liveK8sInformerLeaseForCluster`, registered in the cache-key contract and pinned by tests). Idempotency (`D-379-IDEMPOTENCY-MIGRATION`): the primary keeps `source-event:kubernetes:<uid>:<rv>` unchanged so there is no dedup reset; non-primary events use `source-event:kubernetes:<clusterId>:<uid>:<rv>`. `GET /api/events/stream` accepts an optional `cluster_id`, validated with `isValidClusterId` (400 when malformed or unregistered, 503 when unconfigured) and authorized through the same cluster-scoped `requireEffectiveScope` as the neighbouring routes; it then delivers only events whose top-level `cluster_id` matches (never `resource.cluster`), so events without a `cluster_id` never match a filtered stream (`D-379-SSE-FILTER`). Without the parameter the stream delivers only primary or unstamped events, exactly as before, because the scope it applies is the primary's and `isEventFiltered` does not look at `cluster_id`; a non-primary cluster's events are reachable only through `?cluster_id=` (`D-379-UNFILTERED-PRIMARY-ONLY`). The stream route is the only reader of the live event ring. `getLiveK8sInformerStatus()` keeps the primary fields flat and adds `clusters` (per-cluster status) and `leaderlessFallback`; the Valkey-down local watch is kept per cluster, flagged and logged once per outage as `leaderless-fallback` (`D-379-LEADERLESS-FALLBACK`). Watch loops are hardened on the primary and non-primary paths: an in-stream `{"type":"ERROR"}` object with `code: 410` is treated as Gone and triggers a resync, and a watch cycle that ends in under one second (empty, immediate close, repeated 410) is padded to one second so a remote apiserver is never spun on (`D-379-STREAM-410`, `D-379-MIN-CYCLE`). An opted-in non-primary cluster that is not registered yet, or whose registry lookup failed, is retried with backoff (5s doubling to 60s) instead of being skipped for the process lifetime (`D-379-STARTUP-RETRY`), and its resync uses the same 2 MiB page cap as the primary. Webhook-to-informer dedup holds for the primary cluster only. No manifest change. Still open: a streaming transport for non-primary watches, and a durable (non-in-memory) cross-replica dedup when Valkey is down.

- **Typed credential errors for Keycloak admin, Gitea, ArgoCD and APISIX (#382, second slice):** `KeycloakCredentialError`, `GiteaCredentialError`, `ArgoCDCredentialError` and `ApisixCredentialError` now carry a `reason` (`missing` when the variable is unset, `empty` when it is blank, `rejected` for an HTTP 401/400 from the provider, `malformed` for a Keycloak token response without `access_token`, and for Keycloak only `unexpected_status` for any other non-5xx token answer such as 403, 404 or 429, with the status number and no body in the message; D-382-8). Keycloak now trims a blank client id or secret like the other three; messages name only the variable, never a value. The settings routes for APISIX routes, Keycloak users/groups and user activation now answer 503 `{ error, reason }` for a credential failure instead of a generic 500, and so does the Gitea namespace request (D-382-6); `/api/domain/services` reports `ArgoCD credential <reason>` in its capability detail instead of "ArgoCD could not be read" (still 503; D-382-7). Unchanged on purpose (D-382-4): the live Deployment injects these four credentials as env from `narwhal-portal-secrets`, so a changed secret still needs a pod restart; moving to mounted files needs a manifest change and stays open for #382 with no new production source added. Still open: the ArgoCD read helpers keep their non-throwing contract (D1, #54) and the OSS Updates `argocd` field has no credential state (D-382-5); an APISIX 401 on read is swallowed into an empty list; a Keycloak admin-API 403 is a generic 500.

- **Project Kyverno violations and exceptions into the policy domain view (`D-EVIDENCE-PARTIAL`, `D-EXCEPTION-ANNOTATIONS`, `D-DRIFT-UNCHECKED`, #365):** `GET /api/domain/policies` items gain an additive `evidence` object: per-policy `pass/fail/warn/error/skip` counts and per-rule counts from Kyverno `PolicyReport`/`ClusterPolicyReport` (`wgpolicyk8s.io/v1alpha2`), a bounded sample (at most 10) of failing resources by kind/namespace/name only, and `PolicyException` (`kyverno.io/v2`) tallies evaluated with the default-deny exception rules. `state` now reports `enforced`, `audit`, `violating`, `exception` or `not-ready` instead of `unknown`. A failed evidence read or a missing PolicyReport API serves the policies with capability `partial`, null counts and state `unknown` (never zero violations); a failed read is cached for 10 s only, as partial. A truncated read gives numeric lower bounds and `incomplete` (`violating` if failures were seen, otherwise `unknown`); the read is cluster-aware (`?cluster_id=`). Exception owner/reason/expiry/approver come from `narwhal.io/exception-*` annotations, so an unannotated exception never grants anything. Git drift is not collected yet (`evidence.driftChecked` is `false`), so `drifted` is never produced. `ClusterRole narwhal-portal` gains `list` on `clusterpolicyreports` and `policyexceptions` (list-only, no secrets; R378/R397 pin it), and the `domain-policies-1.0` schema, goldens and R454 are extended. Follow-up after review (`D-EXCEPTION-SCOPE`, `D-EXCEPTION-TARGET`, `D-EXCEPTION-NAME`, `D-REPORT-SOURCE`, `D-EXCEPTION-COUNT-SCOPE`, `D-EVIDENCE-OPTIONAL`, `D-PARTIAL-CACHE`): an exception whose match has no namespaces, uses a `namespaceSelector`, or contains a glob is an unsafe scope, never active and counted in `evidence.exceptionsUnsafe` with its reason (the exception's own namespace is never used as scope); an exception never masks a reported violation (`D-EXCEPTION-TARGET`: Kyverno writes `skip` for what it exempted, so any remaining `fail`/`error` is not exempted): a policy with `fail + error` above zero is always `violating`, and `exception` needs a complete read, exactly zero violations and at least one active, safe exception that targets one of the policy's rules (`D-EXCEPTION-RULE-TARGET`: an exact `ruleNames` match, or no `ruleNames`); `exceptionsCovered` and `exceptionsUnsafe` are information only and never change `state`; an exception whose match uses `kinds`, `names`, `selector`, `operations`, `subjects`, `roles`, `clusterRoles`, `spec.conditions` or `podSecurity` is still active but gives no namespace-wide cover (`D-EXCEPTION-NARROWING`); `evidence.exceptionsEnforcementVerified` is always `false` (`D-EXCEPTION-GATE`): exceptions are declared intent, and whether Kyverno honours them depends on its `policyExceptions` feature gate and namespace setting, which the portal does not read (this repo's chart leaves the gate disabled); `narwhal.io/exception-approved-by` is self-asserted by the creator and is display metadata, not proof of approval; a bare `policyName` matches only a ClusterPolicy; only `kyverno`-source report results are counted; a non-admin's `exceptionsTotal` counts only exceptions in their namespaces. When a report list is truncated, the counts are numeric lower bounds, `evidence.status` is `incomplete`, a non-zero count reads `violating`, zero seen failures reads `unknown`, and the state is never `exception`. `evidence` is optional in `domain-policies-1.0` (a legacy golden without it validates), the cache key is `domain:policies:v2`, and a partial result is cached for 10 s only (and served as `partial`).
- **Move the remaining server-side provider calls onto `fetchWithPolicy` and pin it with a regression test (#378):** the Tempo traces search, DORA MTTR Prometheus query, per-cluster `/api/cluster` Kubernetes reads, `/api/pods` and pod logs, the Kubernetes counts fallback in `prometheus.ts`, the dependency-health Kubernetes probe, the tools/health and `/api/health/status` probes, the Keycloak refresh-token POST in `auth.ts`, and the one-shot Kubernetes events list in the live informer now go through the shared client (`D-OUTBOUND-378`). Timeouts that existed are kept (5s traces/DORA, 3s tools probe, 1.5s status probe); calls that had none now get the 10s default (30s for the full-cluster node/pod lists). Every migrated call is single-attempt (`retry: false`): reads backing polled or cached views, probes that must report the first answer, and the refresh-token POST, which must never be retried because a rotated refresh token would be consumed twice. The three intentional raw transports are listed with reasons in `OUTBOUND_HTTP_EXCEPTIONS` (`http-client.ts`): the client itself, the live-informer events watch stream, and the per-cluster CA `node:https` transport. `src/lib/outbound-http.regression.test.ts` scans `src` and fails on a new raw `fetch(`, `http(s).request`, `WebSocket` or `EventSource` outside that list (browser-side files excluded). **Behaviour change:** a stalled upstream on these calls now fails after its timeout instead of hanging; a response above the 8 MiB policy cap now errors instead of being buffered, so the large-list paths were adjusted to stay under it on big clusters (`D-LIST-PAGE-378`, `D-PODS-PAGED-378`, `D-LOGS-CAP-378`): the `/api/cluster` pages and `k8s-client` bounded lists now fetch 200 items per page (was 500) with every page ceiling scaled 2.5x (default 20 to 50, events 10 to 25, cluster-wide pods and workload-health pods 40 to 100), so every caller's item ceiling is unchanged; the `prometheus.ts` Kubernetes counts fallback lists pods 200 per page and follows `continue` under one 30s total deadline (`D-PODS-DEADLINE-378`; it reports no fallback counts when the deadline runs out) (and reports no fallback counts above 10,000 pods instead of a partial number); pod logs request `limitBytes=4 MiB` and a non-numeric or non-positive `tailLines` now falls back to 200 instead of `NaN`; the live informer reads its events list through the policy reader. The scan test now also flags `globalThis.fetch(`, `undici` imports and namespace imports of `node:http(s)` used with `.request`/`.get`, and exempts files only by their `"use client"` directive, not by path (two browser-only helpers under `src/components` gained the directive).

- **Add one browser E2E for the operator flow (#359), with one API-level step:** `e2e/full-operator-flow.spec.ts` runs a single mapped non-admin session (Platform Team Developer) through login, a scoped catalog view in the browser (out-of-scope app absent from the UI; `/api/catalog` and a direct detail request also refuse it), an approved catalog sync through the confirm dialog, the verified result (accepted, then converged with persisted operation events), and a denied out-of-scope sync (403 with the gate's `Forbidden: actor not authorized for ArgoCD project` message; fixture sync count and events unchanged). The effective-permissions step is API-level: it reads `/api/settings/effective-permissions` for role, team, ArgoCD project and namespaces against `config/role-filter.json` and the fixtures, because the `/settings` permissions panel is cluster-admin only (the spec asserts the developer is redirected away from it), so the panel's rendering is not covered. Offline: mock auth and the existing fixtures only. Test-only; no runtime change.
- **Typed credential errors for Kubernetes and OpenBao, no new escape hatch (#382, first slice):** `getK8sBearerToken()` already re-reads the projected token file (60 s TTL, immediate on a 401), so rotation needs no restart for the API client and the live informer. Now, in production, a missing, empty or unreadable token file throws `K8sTokenError` (`reason`: `missing` | `empty` | `unreadable`, the real file fault) and a leftover `K8S_SA_TOKEN` is never used (D-382-1; the escape hatch is a code change plus an owner decision, not an env opt-in); main already refused `K8S_SA_TOKEN` in production with a plain `Error`, so the change is the typed error with a `reason` and the callers' mapping. The OSS and KISA callers now map `K8sTokenError` to the same credential state as an API 401/403 (`no-permission` / `forbidden`) instead of the generic error (on the KISA surface, which has no separate credential state, a missing token reads as `forbidden`, D-382-3). OpenBao credential failures (missing/empty/unreadable JWT, refused static token, invalid auth method) throw `OpenBaoCredentialError`, distinct from OpenBao being unreachable; the static OpenBao token keeps its existing production opt-in `OPENBAO_AUTH_METHOD=token` (D-382-2). Messages name variables and paths, never token values. The live Deployment mounts the projected file and sets no static token, so no manifest changes. Still open for #382: Keycloak admin, Git/Gitea, ArgoCD and APISIX credentials.

- **Add one browser E2E for the operator flow (#359), with the effective-permissions step driving `/me/permissions`:** `e2e/full-operator-flow.spec.ts` runs a single mapped non-admin session (Platform Team Developer) through login, a scoped catalog view in the browser (out-of-scope app absent from the UI; `/api/catalog` and a direct detail request also refuse it), an approved catalog sync through the confirm dialog, the verified result (accepted, then converged with persisted operation events), and a denied out-of-scope sync (403 with the gate's `Forbidden: actor not authorized for ArgoCD project` message; fixture sync count and events unchanged). The effective-permissions step opens `/me/permissions` as that developer and asserts the rendered role, mapped team, ArgoCD projects and namespace list (`perm-role`, `perm-teams`, `perm-projects`, `perm-namespaces`) against `config/role-filter.json` and the fixtures, then cross-checks `GET /api/domain/permissions`, the endpoint the page itself reads, as a secondary assertion: its role, mapped team, ArgoCD projects and exact namespace set (compared sorted, so ordering cannot fail the test) equal what the page rendered, and each namespace's `via`/`owner` is checked there because the page shows no testid for them; the `/settings` permissions panel stays cluster-admin only (the spec asserts the developer is redirected away from it). Offline: mock auth and the existing fixtures only. Test-only; no runtime change.

- **One bounded rule for correlation and request ids across routes:** `X-Request-Id` is now stored as `request_id` only when it matches `^[A-Za-z0-9._-]{1,128}$` (the rule #922 introduced for `X-Correlation-Id`); a present but malformed one is replaced by a generated id (absent stays null). `GET /api/domain/clusters` and `GET /api/secrets` now use the shared `resolveCorrelationId` helper instead of echoing the raw header (clusters) or stripping characters and still allowing spaces (secrets); a malformed id is replaced, never sanitized into a different id. The unused `correlationIdFrom` in `http-client.ts` is removed. Route-level malformed-id tests added for domain clusters, policies, permissions and secrets. **Behaviour change:** a caller sending a malformed id now gets a generated one, and `/api/secrets` audit records always carry a correlation id.

- **Make `portal/scripts/kaniko-build.sh --skip-push` build the Gitea head, retry only HTTP 000, and gate `COPY --from` images (#362, R449):** the earlier #362 entry's `:./` fix did not make `--skip-push` work, because without a push the script pinned the monorepo `HEAD`, a SHA that does not exist in the Gitea repo the Job clones. `--skip-push` now resolves the build SHA from the head of the Gitea repo default branch (the branch the Job clones) (`D-KANIKO-SKIP-PUSH-SHA`), reads `pnpm-lock.yaml` and `Dockerfile` from the Gitea raw-file API at that SHA, and fails closed on a missing branch, a non-40-hex SHA, an unreadable file, or a truncated or partial read (curl non-zero exit, even with HTTP 200). The Gitea API helper retries only HTTP 000 (connection failure, max 3 attempts) and never 4xx/5xx. The pre-apply Dockerfile gate now also requires `@sha256:<64 hex>` on any `COPY --from=<image>` that is not an earlier stage name or a stage index. `R449` pins all three (18 mutations); verified with stubbed CLIs only, not a live cluster build.

### Security

- **Production startup now fails closed on a missing or non-https `AUTH_URL`, and `validateRuntimeConfig` flags a non-https `OPENBAO_ADDR` (`D-PROD-AUTH-URL`, `D-PROD-OPENBAO-HTTPS`, #359):** `auth.ts` throws at module load when `AUTH_URL` is unset or `http://` in production (skipped during `next build`), and `/api/health/status` / `/api/health/ready` report `AUTH_URL` as required and `AUTH_URL` / `OPENBAO_ADDR` as must-be-https. The deployment already sets `AUTH_URL=https://portal.<domain>` and `OPENBAO_ADDR=https://openbao.storage.svc.cluster.local:8200`, so the deployed configuration is unaffected. **Behaviour change:** in a production deploy without an https `AUTH_URL`, or with a non-https `OPENBAO_ADDR`, liveness stays 200 but `/api/health/ready` returns 503, so the pod never becomes Ready; with a bad `AUTH_URL` the auth routes also fail with 500 because `auth.ts` throws on first import.

### Fixed

- **Certificate, policy and RBAC readers no longer turn a failed read into an empty list (`D-READER-UNAVAILABLE`, 360):** `getRbacBindings`, `getClusterRoles`, `getRoles`, `getCertificates` and `getKyvernoPolicies` used to return `[]` on any failure (401/403/5xx, network, or one list of a two-list fan-out failing), and the RBAC and policy results were cached for the TTL under the cluster key, so a broken credential read as "no bindings/policies" with a 200. They now throw a typed `K8sReaderUnavailableError`, never cache the failure, and still return and cache `[]` for a genuine empty 200 (a 404 on the cert-manager or Kyverno resource counts as "not installed" only when the `/apis/<group>` discovery probe also returns a Kubernetes `Status` `NotFound`; a body-less or unexplained 404 is a failure, and that empty answer is cached for at most 30 seconds). `GET /api/settings/certs`, `GET /api/settings/policies` and `GET /api/governance/rbac` answer 503 `{"error":"upstream unavailable","cluster_id":"<id>"}`; `GET /api/domain/policies` answers its typed `unavailable` envelope (no items, 503). **Behaviour change for the primary cluster too:** a broken primary credential now shows 503/unavailable instead of an empty list. No other callers of these readers exist.
- **Removed the unreachable OTEL endpoint throw in `instrumentation.ts` (`D-OTEL-ENDPOINT`, #359):** the deployment never sets `OTEL_EXPORTER_OTLP_ENDPOINT`, so the in-cluster Tempo default (`http://tempo.monitoring.svc.cluster.local:4318`) is the intended behaviour in every environment; the dead "required in production" branch is deleted and `docs/security-clean-install.md` §9 now says so. No runtime behaviour change.

### Added

- **Typed fail-closed parser for Kubernetes audit events (#357, first slice, `D-357-AUDIT-PARSER`):** new pure module `src/lib/k8s-audit-event.ts` parses one `audit.k8s.io/v1` Event (or JSON-lines via `parseK8sAuditLog`) into a `K8sAuditRecord` with `evidenceKind: "k8s-audit"` and `provenance` `kube-apiserver-audit`. Kept: auditID, stage, level, verb, requestURI, user and groups, impersonatedUser, sourceIPs, userAgent, objectRef, response status code, the two timestamps, and only the `authorization.k8s.io/decision` and `authorization.k8s.io/reason` annotations. It fails closed with `{ ok: false, reason }`: wrong apiVersion/kind or a missing auditID, stage, verb or `user.username` is rejected, an actor is never invented, over-cap strings and arrays are rejected rather than truncated (caps in `K8S_AUDIT_LIMITS`; the log parser also caps line length and line count), and `requestObject`/`responseObject` bodies are never kept (a test proves a Secret's data does not survive). No route, no ingestion source, no RBAC: nothing consumes it yet. **Hardening (review follow-up):** timestamps must be strict RFC3339, a whitespace-only username (also the impersonated one) is rejected, only own properties are read, a throwing getter yields `{ ok: false, reason: "unreadable" }`, `objectRef` is omitted when it has no allowlisted field, and the timestamp and sourceIP entry caps now live in `K8S_AUDIT_LIMITS`. **Caller contract:** past the line-count cap `parseK8sAuditLog` returns the first N records plus one `too many lines` rejection, so callers must check `rejected`; the parser has only per-line caps, so the ingest slice needs a total byte cap; and the kube-apiserver webhook backend sends an `EventList` whose `items` the ingest slice must unwrap. **Still open for #357:** the ingest source (an apiserver audit webhook or log shipping), retention, and the UI.
- **Self-service "My permissions" view for every authenticated user (#927):** new `/me/permissions` page, linked from the account card in the sidebar, shows the signed-in user's own role, mapped teams, namespaces (with why each is in scope and its owning team) and ArgoCD projects. It reads `GET /api/domain/permissions` (the self-only envelope), never the cluster-admin `/settings` route, so the `configured` block and other teams' mappings cannot render; the degraded (empty scope) and unavailable states are shown explicitly. The same view is also rendered on `/access-denied`, so an unmapped user, a guest or a caller with no effective scope (who are redirected there before the dashboard renders) can still see why their portal is empty; a signed-out visitor still goes to `/login`. The chain cards are now a shared `PermissionChain` component used by both this page and the `/settings` panel (no visible change there). Additive; no API, RBAC or auth change.
- **Cluster-aware certificates, policies and RBAC reads (360-S4):** `GET /api/settings/certs`, `GET /api/settings/policies`, `GET /api/governance/rbac` and `GET /api/domain/policies` accept `?cluster_id=` with the `/api/cluster` contract: a malformed or unregistered id is 400, an unconfigured cluster is 503 (also on `/api/domain/policies`, which no longer folds it into its generic "unavailable" 503), never a 500 and never a fallback to the primary cluster; the cluster is resolved before any cache read. The first three stay `cluster-admin` only (a non-admin is refused on every cluster before the cluster is looked at); `/api/domain/policies` applies that cluster's effective scope, so `clusters` team mappings apply. Non-default clusters cache under `cluster:{id}:k8s:certs`, `cluster:{id}:k8s:kyverno`, `cluster:{id}:k8s:rbac` and `cluster:{id}:governance:rbac:v2` (purged on `cluster.changed`); `domain:policies:v2:{scopeFingerprint}` is already per cluster. With no `cluster_id` or the default one, behavior, upstream calls and cache keys are unchanged. `getRbacBindings`, `getClusterRoles`, `getRoles`, `getCertificates` and `getKyvernoPolicies` take an optional cluster id; the development fixture roles apply to the default cluster only. Not migrated: routes that also call Prometheus or ArgoCD (`/api/nodes/[name]`, `/api/governance/resources`, `/api/governance/distribution`, `/api/events`), `/api/pods` (direct Kubernetes fetch), `/api/settings/effective-permissions`, `/api/settings/role-mappings/preflight`, certificate renewal and other mutations.
- Tests: certificate and user-lifecycle authorization (`src/app/api/settings/lifecycle-authz.test.ts`, #359). Runs the real `requireRole` against mocked sessions for every route (`GET /api/settings/certs`, `POST /api/settings/certs/renew`, `GET`/`POST /api/settings/users`, `PATCH /api/settings/users/[pk]`, `GET`/`PATCH /api/settings/groups`): unauthenticated 401, developer (in and out of team scope), viewer and guest 403 with no Kubernetes or Keycloak mutation, cluster-admin allowed. Self-escalation (a non-admin adding themselves to, or creating a user in, the `cluster-admin` group) is denied. The rule is cluster-admin only for every route (`D-LIFECYCLE-ADMIN-ONLY`: no narrower rule is documented, so fail-closed); all routes already enforced it, so no behaviour changed and no security fix was needed.
- **Cluster-aware architecture, namespaces and k8s read routes (360-S3):** `GET /api/architecture`, `GET /api/namespaces`, `GET /api/k8s/pods`, `GET /api/k8s/events` and `GET /api/k8s/resource` accept `?cluster_id=` with the `/api/cluster` contract: a malformed or unregistered id is 400, an unconfigured cluster is 503, never a 500 and never a fallback to the primary cluster. The effective scope and every Kubernetes read use the requested cluster, and the cluster is resolved before any cache read. Non-default clusters cache under `cluster:{id}:`-prefixed keys (`architecture:topology`, `architecture:workloads`, `k8s:pods`, `k8s:events`, `k8s:resource`); with no `cluster_id` or the default one, behavior, upstream calls and cache keys are unchanged. `getPodsList`, `getPodDetail`, `getResourceEvents` and `getWorkloadSnapshot` take an optional cluster id. ArgoCD health in the architecture topology is attributed to the default cluster only (single ArgoCD URL); another cluster's topology comes from its own workloads. `resolveEffectiveAccess` now validates a non-default cluster before the admin shortcut (a latent gap, only reachable once routes passed a non-default clusterId). **Team mappings are scoped per cluster (`D-TEAM-MAPPING-CLUSTER`):** a `teamMappings` entry in `config/role-filter.json` may carry an optional `clusters: ["<id>", ...]` list or `["*"]`. On the default cluster nothing changes (entries without `clusters` keep applying to primary); on any other cluster a mapping applies only if its list names that cluster or `*`, otherwise the team gets no static namespaces there (label ownership via `narwhal.io/team` is still read from that cluster's own namespaces). cluster-admin is unchanged. Config validation rejects (per mapping) a non-array `clusters` or an entry that is neither `*` nor a valid cluster id (`CLUSTER_ID_RE`); a mapping with a rejected `clusters` is kept primary-only (see Fixed below). Production registers only the primary cluster today, so no live user's access changes. Not migrated: `POST /api/namespaces` and other mutations, `dr/restore-preflight` and `storage/pvc-expansion-preflight` (still primary-only), and the remaining `k8s-client.ts` readers.
- Tests: offline production-configuration gate (`src/lib/production-config.test.ts`) covering the `AUTH_MOCK` boot guards in `auth.ts` and `instrumentation.ts`, the https-only Keycloak issuer, `getExternalK8sApiServer` fail-fast and the required production secrets in `validateRuntimeConfig`, each with a development counterpart and a valid production case; one open design question is recorded as `it.todo` (whether in-cluster `ARGOCD_URL`/`APISIX_ADMIN_URL` must be https). (#359)
- Tests: the three enforceable gaps from that gate are now real tests (AUTH_URL, OPENBAO_ADDR https, OTEL endpoint default), each with production-failure, development-leniency, valid-production and build-phase cases. (#359)
- **File-mounted cluster credential refs, registry validation and preflight (360-S2):** `credentialRef` accepts optional `tokenFile` and `caFile` paths (`tokenEnvVar` stays supported). The token file is re-read on every request, so rotation needs no restart; `caFile` is the sole TLS trust anchor for that cluster's API server (no `NODE_TLS_REJECT_UNAUTHORIZED`). Paths must be absolute, free of `..`, under `/var/run/narwhal/clusters/` (`NARWHAL_CLUSTER_CREDENTIAL_ROOT`) and, after symlink resolution, still under it. Env var names are an allowlist: non-primary entries must use `K8S_*` names (what the export script emits) other than the Portal-owned `K8S_SA_TOKEN`, `K8S_API_SERVER`, `K8S_SA_TOKEN_FILE`, `K8S_TOKEN_AUDIENCE`; only the exact primary pair is exempt for `primary`. The credential root must be absolute and at least two segments deep, credential files must be regular files (token 64 KiB, CA 256 KiB), stored paths are normalized, and invalid `clusters.json` entries are preserved marked `invalid` and stay invalid. A failed token/CA re-read during rotation is a 503 (never an empty Bearer) and the cluster transport has a total request deadline. Every `clusters.json` entry is validated at load; an invalid entry is excluded and reported as `registryErrors` on `GET /api/settings/clusters` instead of crashing the Portal. New admin-only `GET /api/settings/clusters/[id]/preflight` returns reachable, auth, TLS, Kubernetes version and measured time using that cluster's own credentials only. `getEffectiveScope` now validates a non-default cluster before the admin and unmapped-scope early returns, and a malformed `cluster_id` is distinguished from an unregistered one in the 400 message. No new RBAC and no change to the export script schema.
- **Shared domain envelope with Policy and Permissions read APIs (#376, slice 376-S1):** new additive `GET /api/domain/policies` and `GET /api/domain/permissions` on a shared `DomainEnvelope` (`src/lib/domain/envelope.ts`: `schemaVersion`, `generatedAt`, `freshness`, 4-state `capability`, `degraded`, `items`). Both require auth and apply the caller's effective scope (non-admins never see another team's policies, and cluster-scoped policies are shown only to cluster-admin or a team mapping that grants all namespaces (`"*"`)), support `?fixture=true`, and project away raw Kubernetes/Kyverno fields; policies are cached under `domain:policies:v2:{scopeFingerprint}`. The Cluster/Fleet route shape and the legacy settings routes are unchanged; no root JSON schema yet (follow-up). See `docs/domain-api-policy-permissions.md`.
- **Service/Application domain API with OSS deep-links (#376, slice 376-S2):** new additive `GET /api/domain/services` on the shared `DomainEnvelope`. It projects ArgoCD Applications to `id`, `name`, `namespace`, `team`, normalized `sync`/`health` enums, last deploy revision and time, and ArgoCD/Grafana deep-links derived from the `tools.ts` config (role-filtered; no Tempo link until a Tempo tool is registered). Requires auth, shows non-admins only services whose destination namespace is in their scope (exact match, so `team-a` never sees `team-a-extra`, and an in-scope ArgoCD project alone does not grant access), supports `?fixture=true`, and projects away raw ArgoCD/Kubernetes fields. Only in-cluster destinations are served (`D-SERVICE-DEST-CLUSTER`, fail closed; remote-cluster apps are excluded); an Application without a destination namespace is cluster-scoped and visible to cluster-admin only (`D-SERVICE-CLUSTER-SCOPED`). Capability is computed over the caller's own Applications only, so another tenant's incomplete app cannot degrade it: `supported`, `partial` (some of the caller's Applications lack a known sync/health status) or `unavailable` (ArgoCD unreachable or scope lookup failed, typed 503 envelope with a fixed detail). Cached under `domain:services:v1:{scopeFingerprint}`; `/api/catalog` is unchanged and no root JSON schema yet (follow-up). See `docs/domain-api-services.md`.

### Fixed

- **A malformed `clusters` value no longer drops the whole role-filter config (360-S3, `D-TEAM-MAPPING-CLUSTER`):** a `teamMappings` entry whose `clusters` is not an array of `*` or valid cluster ids is now kept as a primary-only mapping (`clusters` treated as absent) and the error is logged with `console.error`; every other mapping and team is unaffected. Previously one typo discarded the entire config and removed every mapped team's primary access. This never widens access, since `clusters` only adds clusters. Other structural errors (invalid JSON, or a `null` mapping entry) still fall back to the empty config; a string or number entry is ignored and grants nothing.
- **Bound correlation ids, log real silence operators, fail closed on POST scope errors (#916/#913 review follow-ups):** an inbound `X-Correlation-Id` is now adopted (and echoed by `GET /api/domain/policies` and `/permissions`, and stored by `beginOperation`) only when it matches `^[A-Za-z0-9._-]{1,128}$`; an over-long, CR/LF, unicode or otherwise malformed value is replaced by a generated id via the shared `resolveCorrelationId` in `src/lib/operation-context.ts`. `/api/domain/clusters` is unchanged here (follow-up after #917). The `POST /api/alerts/silence` audit summary renders each matcher's real operator (`=`, `!=`, `=~`, `!~`) instead of always `=`, and a throw from the tenant-scope lookup on create now returns the same fail-closed 503 as expire instead of an uncaught 500.
- **`GET /api/domain/services` bounds the inbound correlation id (#376, `D6`):** the route now uses the shared `resolveCorrelationId` instead of its own echo, so a malformed or oversized `X-Correlation-Id` (anything outside `[A-Za-z0-9._-]{1,128}`) is replaced by a minted id rather than echoed in the envelope. Route tests cover malformed and oversized ids on the live and fixture paths.

### Security

- **Silence expiry now enforces tenant scope, and every namespace matcher is checked, including negative ones (#359):** `DELETE /api/alerts/silence` now runs `checkSilenceScope` on the existing silence before a non-admin expires it, and a non-admin may create or expire a silence only if every `namespace` matcher is an exact, positive (non-regex, not `!=` / `!~`) namespace inside their scope. A later regex, negative or out-of-scope namespace matcher can no longer hide behind an allowed first one, and an owned `namespace != team-a` silence can no longer be expired to un-silence other tenants' alerts. **Behaviour change:** an owner who lost scope, or who owns a legacy global, regex or negative silence, can no longer expire it through the Portal (403 / 400); cluster-admin still can. If the scope lookup fails, expire fails closed with 503. The catch-all-regex check now applies to create only.

### Added

- **Tenant-scope regression coverage (#359):** Route and unit tests cover allow/deny for in-scope, missing, regex and out-of-scope namespace matchers, and `getVisibilityScope` tests cover conflicting role and team claims (cluster-admin wins, mapped teams union, unmapped claims never widen scope).
- **Contract test for the Cluster/Fleet domain schema (#376-S3):** `src/lib/domain/cluster.test.ts` validates the golden response and every fixture projection against the root `schemas/domain-cluster-1.0.schema.json` (minimal strict validator, `D-DOMAIN-SCHEMA-VALIDATOR`, since no JSON Schema library is a direct dependency), asserts the projection equals the golden file, and rejects a mutated `schemaVersion`, missing required fields, unknown fields wrong enums and wrong JSON types, and `/api/domain/clusters` route tests validate the real `?fixture=true` and cache-hit bodies against it; `docs/domain-api-cluster-fleet.md` §6 documents the schema. The one runtime change: `projectClusterDomain` now emits exactly the `ClusterCapabilityProfile` keys (missing key takes the default `unavailable`, unknown key is dropped; `D-DOMAIN-CAPABILITY-PROJECTION`), so registry entries with extra or missing capability keys no longer break the closed schema.
- **Contract tests for the Service domain schema (#376, R455):** `src/lib/domain/service-schema.test.ts` validates the golden examples and the fixture projection against the root `schemas/domain-services-1.0.schema.json` (the supported fixture envelope equals its golden file; the partial golden covers a cluster-scoped service with a null `namespace` and `lastDeploy`) and rejects a mutated `schemaVersion`, a missing required field, an unknown field, a wrong enum and a wrong JSON type; the `/api/domain/services` route test validates the real live, partial, cache-hit, `?fixture=true` and 503 bodies against the schema.
- **Contract tests for the Policy and Permissions domain schemas (#376, R454):** `src/lib/domain/envelope-schema.test.ts` validates the golden examples and the fixture projections against the root `schemas/domain-policies-1.0.schema.json` and `schemas/domain-permissions-1.0.schema.json` (the supported fixture envelope equals its golden file) and rejects a mutated `schemaVersion`, a missing required field, an unknown field, a wrong enum and a wrong type; both route tests validate real bodies (fixture, live, cache hit, empty inventory or no scope, 503). `contract-schema.testutil.ts` gains generic schema/example loaders. The permissions projection reports an empty `role` as `guest` (`D-DOMAIN-ROLE-GUEST`), so the schema's `role` `minLength: 1` always holds. Docs: `docs/domain-api-policy-permissions.md`.
- **Cluster-aware Kubernetes namespace resolution (360-S1):** `getNamespaces` and namespace scope lookup accept a cluster id, resolve that cluster's registered API server and token, and fail closed with typed 400/503 errors for unknown or unconfigured clusters. Namespace cache entries are isolated by cluster; callers without a cluster id retain the existing primary-cluster behavior. The only route change is `/api/cluster`, which now forwards `cluster_id` to namespace resolution and maps unknown (400) and unconfigured (503) clusters explicitly; no other routes and no credential/TLS refs were migrated. A non-default cluster over `http://` is sent no Bearer token, matching the default path.

## [1.1.42] - 2026-12-02

### Changed

- **Pin live `roleRef` and `subjects` on the `kubeadm:bootstrap-signer-clusterinfo` `KSV122` acceptance (`D-KUBEADM-CLUSTERINFO-ANON-PIN`):** `configAudit` `RoleBinding` acceptance rules in `src/data/compliance-acceptance-rules.json` / `src/lib/compliance-acceptance.ts` / `src/lib/compliance-accepted.ts` now require exact `roleRef` (`Role/kubeadm:bootstrap-signer-clusterinfo`) and `subjects` (`[User/system:anonymous]`), verified in `src/lib/compliance.ts` against live `/apis/rbac.authorization.k8s.io/v1/rolebindings` (already granted read-only in `ClusterRole/narwhal-portal`, no RBAC change) across Config Audit list, detail, summary, and framework paths; unreadable RoleBindings or drifted `roleRef`/`subjects` fail closed as actionable, `buildReportTargetMap` resolves namespaced `ConfigAuditReport` targets via `ownerReferences[0].name`, and the EN/KO `kubeadmClusterInfoAnonymous` reason notes `jws-kubeconfig-<token-id>` signatures during a join window. (#897)

## [1.1.41] - 2026-12-01

### Added

- Compliance: exact acceptance of `AVD-KSV-0122` (anonymous user access binding) for `kube-public/RoleBinding/kubeadm:bootstrap-signer-clusterinfo` (`D-KUBEADM-CLUSTERINFO-ANON`). The binding gives `system:anonymous` only `get` on the single ConfigMap `cluster-info` and kubeadm token discovery needs it; the real fix (file-based discovery) is a cluster-topology change. Config Audit acceptance rules and the framework target path now support the `RoleBinding` kind; any other name, namespace or check stays actionable. (#888)

## [1.1.40] - 2026-12-01

### Fixed

- **NSA 2.0 / KISA-NET-01 coverage gate read Trivy check ids raw (`D-LIVE-RECONCILE`):** trivy-operator writes ConfigAuditReport `checkID` as `AVD-KSV-0038` (6588 of about 6600 live check records), but the NetworkPolicy reconciliation compared `=== "KSV038"`, so it counted 0 NetworkPolicies as covered and NSA 2.0 / KISA-NET-01 stayed `not_evaluated: coverage_unknown` although all 54 NetworkPolicy reports carried `AVD-KSV-0038 success: true`. The id now goes through `normalizeCheckId`. The gate meaning is unchanged (pass only when every NetworkPolicy has a scanner record and none fails; the weaker `no_failure_recorded` label, never counted as tested), and `D-LIVE-VACUOUS-KSV038` still keeps the every-kind KSV038 pass from making CIS 5.3.2 a report-tested pass. (#884)
- **Changelog correction for 1.1.39:** the 1.1.39 entry omitted that it added the NSA 2.0 / KISA-NET-01 KSV038 coverage gate (`D-LIVE-RECONCILE`); the fix above depends on it. (#884)

## [1.1.39] - 2026-12-01

### Added

- **Field-form Unconfined AppArmor is a failure (`D-LIVE-APPARMOR`):** NSA 1.8, PSS baseline 7 and PSS restricted 7 now also read the effective AppArmor profile of every running container (container field, pod field, annotation), because Trivy KSV002 flags only the annotation and let cilium and cilium-envoy (pod-level `appArmorProfile: Unconfined`) read as a pass. Failures are merged failure-first without double counting and routed through the exact-acceptance engine; exact upstream acceptances (measured reasons) cover istio-cni-node (chart offers only Unconfined, `D-ISTIO-CNI-APPARMOR-ACCEPT`), cilium and cilium-envoy (chart default, not proven necessary) and Falco (existing). (#880)
- **kube-system exact acceptances (`D-KUBE-SYSTEM-LIMITRANGE`):** KSV039/KSV040/KSV037 on the count-only `kube-system` LimitRange and ResourceQuota, and CIS 5.3.2 for `Namespace/kube-system` (host-network control plane, CoreDNS and Cilium; default-deny risks cluster-wide outages), via new exact kinds `LimitRange`, `ResourceQuota` and `Namespace`. Other namespaces are not accepted. (#880)
- **Live Kubernetes API controls on Compliance > Frameworks (`src/lib/compliance-live-controls.ts`, `D-LIVE-CONTROLS`):** the portal now evaluates nine controls trivy-operator cannot judge, from read-only lists, with a **tested (live API)** badge and a per-control evidence line: CIS 5.3.1 / NSA 3.0 (Cilium agent DaemonSet ready, capability not enforcement), CIS 5.3.2 (every namespace has a NetworkPolicy), CIS 5.7.4 (default namespace unused), NSA 1.6 (explicit GID 0 on running pods), NSA 4.0 / 4.1 (ResourceQuota / LimitRange in every namespace that runs pods) and, with the weaker **no failure recorded** label that never counts as tested, NSA 2.0 and KISA-NET-01 (NetworkPolicy and scanner-report reconciliation). A failed, forbidden or empty list is never a pass (`coverage_unknown`, or `rbac_not_granted` on 403); a live failure always surfaces and goes through the exact-acceptance engine; the `summary_only` early return is intentionally unchanged. Actionable counts can rise first (CIS 5.3.2, NSA 4.0 and, once the chart grants `limitranges`, NSA 4.1 are real gaps that were hidden as manual/summary). (#880)
- **Vacuous KSV038 report passes are demoted (`D-LIVE-VACUOUS-KSV038`):** trivy-operator records KSV038 `success: true` on every scanned kind, so the Trivy "tested" pass on CIS 5.3.2, NSA 2.0 and KISA-NET-01 (about 100 records on workloads, 3 on NetworkPolicy of 41 measured) was not evidence about NetworkPolicies; it is demoted to not evaluated before the live verdict, which makes CIS 5.3.2 a real failure and NSA 2.0 / KISA-NET-01 the weaker no-failure-recorded pass. (#880)
- **NSA 6.0 / 8.0 consume kube-bench (`D-NSA-BENCH-MAP`):** kubeconfig permission/ownership (CIS `1.1.13`-`1.1.18`, `4.1.5`, `4.1.6`) and audit policy configured (`3.2.1`) pass only when every mapped id PASSes under the same freshness/schema/node validation as the CIS merge. (#880)
- **Evidence-gated not-applicable state (`D-NOT-APPLICABLE`):** CIS 1.2.13 (`SecurityContextDeny` removed in Kubernetes 1.30) and NSA 5.0 (`--insecure-port` removed in 1.24) show `not_applicable` only when the kube-bench-recorded `kubernetesVersion` passes the gate; they stay not evaluated and in the denominator. (#880)
- **`Service` acceptance kind and 31 exact upstream/inherent acceptances (reviewed 2026-12-01):** KSV014 for chart-blocked workloads (chaos-mesh, Harbor, istio-cni, Cilium agent/envoy), KSV106/KSV105 for nfs-quota-agent, metallb-speaker, chaos-controller-manager and cis-bench, NSA 1.6 `KSV029` for `DaemonSet/istio-cni-node`, and KSV037 for the Cilium/Hubble release, kube-vip, CoreDNS/kube-dns and the kube-prometheus-stack scrape Services in `kube-system`. Fixable rows stay actionable. New ko/en reasons and `rbac_not_granted` / `not_applicable` labels. (#880)

### Changed

- **Keep Infra Audit card status on its own row (`src/components/compliance/infra-audit-list.tsx`):** the accepted badge, the status text (accepted count, not evaluated, no failures recorded) and the severity chips now sit on one non-wrapping row under the resource name, and only the name wraps, so long names such as `prometheus-stack-kube-prom-kube-controller-manager` no longer break the status text mid-word. (#875)

## [1.1.38] - 2026-11-30

### Changed

- **Redesign Governance Distributed Traces view for operation-level triage (`src/lib/traces.ts`, `src/components/governance/traces-table.tsx`):** add a bilingual purpose/how-to subtitle, a 4-card summary row (reporting services, traces in window, p50/p95 latency, slowest operation), and an operation-aggregated main table (`serviceName + operationName`, count/p50/p95/max/last-seen, default sorted by p95 descending) whose rows expand with single-tabstop ARIA controls (`aria-expanded`/`aria-controls`) to individual traces with direct Grafana Explore links (`tempo` datasource `uid`, reusing `getClusterBaseDomain()` from `src/lib/tools.ts` via `src/app/(dashboard)/governance/page.tsx`). Replace the blind free-text service filter with a `<select>` populated from the unfiltered query data (`?service=` API semantics unchanged, `TRACES_WINDOW_LIMIT = 100`), format durations as human-readable `ms`/`s`/`m`/`h` strings while preserving color thresholds, and display an informational self-telemetry notice scoped to the latest `N` traces pointing only to the supported `k8s-monitoring-alloy-logs.monitoring.svc` OTLP collector (`4317`/`4318`, `narwhal.io/otlp-ingest=true`) when only `grafana` is reporting. (#867)
- **Update `etcd-narwhal-master-1` exact Config Audit acceptance after 2026-11-29 RCA (`D-CP-ETCD-DAC`, `D-CP-ETCD-OPTIN`, R426):** replace `KSV001`/`KSV003`/`KSV004` (`etcdStaticPodTrialFailed`) with `KSV022`/`KSV106` (`verifiedkubeadmEtcdHost`) on `configAudit:kube-system:Pod:etcd-narwhal-master-1:verified` now that `etcd+strategic.yaml` (`RuntimeDefault` seccomp, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `capabilities.add: [DAC_OVERRIDE]` for UID 0 on `etcd:etcd` `0700` `/var/lib/etcd`) is restored as an opt-in `--component etcd` rollout. (#869)

## [1.1.37] - 2026-11-29

### Changed

- **Extend CIS 5.1.1 fail-closed acceptance to `kubeadm:cluster-admins` and `cluster-admin` ClusterRoleBindings (R395):** `fetchFrameworkContext()` / `classifyFrameworkCheck()` in `src/lib/compliance.ts` now fetch `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings` (already granted read-only in `ClusterRole/narwhal-portal`) and consult `matchRbacBindingException` (`ACCEPTED_RBAC_BINDING_RULES`) for cluster-scoped `ClusterRoleBinding` findings from `clusterconfigauditreports` (`KSV111`), matching exact binding name, live `roleRef`, exact `subjects`, and `requireBootstrapMetadata` when true (staying actionable fail-closed whenever live bindings cannot be read or differ). Added `rbac-binding:cluster:ClusterRoleBinding:kubeadm:cluster-admins:accept` (`requireBootstrapMetadata: false` with exact pinned `Group/kubeadm:cluster-admins` subject and bilingual `compliance.acceptedReason.kubeadmAdminBindings`; `cluster-admin` already includes `KSV111` with `requireBootstrapMetadata: true`); `compliance-acceptance.ts` and `R395` allow `requireBootstrapMetadata: false` only with non-empty exact subjects, and `KISA-RBAC-01` / `KISA-RBAC-02` retain `requireBootstrapRule: true` so KISA behavior is unchanged. (#861)

## [1.1.36] - 2026-11-28

### Changed

- **Update Config Audit acceptances for Lane E1 stateless UID/GID remediation (R428):** add exact `upstream` rules for `istio-system/ReplicaSet/istiod` (`KSV020`/`KSV021`, chart `1.30.1` exposes no UID/GID fields and `pilot:1.30.1` runs as `1337:1337`) and `istio-system/DaemonSet/ztunnel` (`KSV030`/`KSV104`, chart `1.30.1` exposes no `seccompProfile` key and hardcodes container context), plus exact `KSV105` acceptances for `kube-system/DaemonSet/csi-nfs-node` and `kube-system/ReplicaSet/csi-nfs-controller` (`csi-nfs-postrender` sets pod-level `runAsGroup: 10100` alongside explicit `runAsUser: 0` because containerd rejects `runAsGroup` without `runAsUser`). Config Audit allowlist now holds 60 rules across 55 workloads. (#856)
- **Add exact CIS 5.7.3 Config Audit acceptances for Harbor, OpenBao server, and Keycloak UID 1000 (Lane E2/E3, R429):** add disjoint `KSV020`/`KSV021` rules (`upstream`) for all six Harbor 1.19.1 workloads (`harbor-core`, `harbor-jobservice`, `harbor-registry`, `harbor-nginx`, `harbor-portal`, `harbor-redis`; hardcoded `10000`/`999` pod UID and shared `containerSecurityContext`, `D-PSB-UID`/R410), `KSV020`/`KSV021` (`accept`) for `storage/StatefulSet/openbao` (chart `0.28.3` `100:1000` Raft PVC and `OnDelete` Shamir seal), and `KSV020`-only (`upstream`) for `iam/StatefulSet/keycloak` (`KSV021` fixed by `runAsGroup: 10100`, `D-E2-KC-GID`). Prometheus and Alertmanager `KSV020`/`KSV021` stay unaccepted (fixed at `10100:10100`). Config Audit allowlist summary updated to 64 rules across 59 workloads. (#857)
- **CIS 5.1.2 exact RBAC acceptance (R430):** accept only `ClusterRole/k8s-monitoring-alloy-operator` KSV041 based on the measured 2026-11-28 reconciliation failure when ClusterRole access was removed. (#858)

## [1.1.35] - 2026-11-28

### Changed

- **KCV0012 acceptance reason updated for EventRateLimit (CIS 1.2.10):** the AlwaysPullImages reason no longer says NodeRestriction is the only enabled admission plugin; it now names NodeRestriction and EventRateLimit and cites Harbor's own restart and the RKE2/GKE CIS guidance for isolated clusters. (#848)
- Added exact Config Audit exceptions for the measured kube-bench CronJob and observed Chaos Mesh ReplicaSet, and documented why the pinned CNPG 1.29.1 database Pod retains its API token mount (R423). Other generated workload identities remain actionable. (#849)
- **Add exact ClusterRole acceptances for Lane D (CIS 5.1.2/5.1.3):** six exact roles plus KSV046 on istiod, with bilingual technical reasons; the RBAC table summary now reflects 52 rules. (#849)
- **Update Config Audit acceptances for Cilium 1.19.4 hardening and CoreDNS kubeadm addon (R425):** remove `KSV017` and add `KSV001`/`KSV012`/`KSV020`/`KSV021` for `kube-system/DaemonSet/cilium` (chart `1.19.4` templates omit those fields and UID/GID 0 is required for host cgroup/sysctl/bpffs/CNI operations); add `KSV105` for `kube-system/DaemonSet/cilium-envoy` alongside `runAsGroup: 10100` (containerd requires explicit `runAsUser: 0`); add exact rules for `kube-system/ReplicaSet/cilium-operator` (`KSV009`/`KSV024`, `cluster-pool` IPAM hostNetwork + linked hostPort 9234), `kube-system/ReplicaSet/hubble-ui` (`KSV020`/`KSV021`, chart `1001:1001`), and `kube-system/ReplicaSet/coredns` (`KSV012`/`KSV020`/`KSV021`/`KSV022`/`KSV030`/`KSV104`, kubeadm-reconciled addon and port 53 `NET_BIND_SERVICE`). (#850)
- **Clarify Infra Audit evidence:** report rows with zero checks now say “Not evaluated”; failure-free reports retain “No failure recorded” with a caveat about unset and inapplicable checks and links to kube-bench and `verify-cluster.sh` evidence. (#851)
- **Control-plane exact acceptance (Lane C):** retain only `NET_BIND_SERVICE` on kube-apiserver because its v1.35.7 image binary has measured `cap_net_bind_service=ep`. Exact etcd acceptance covers KSV001/KSV003/KSV004 after the 2026-11-28 hardening patch prevented startup; root cause remains under investigation. (#852)
- **Control-plane static Pod Config Audit acceptances updated (`D-CP-STATIC-POD-SC`, `D-CP-ETCD-DEFER`, R426):** exact rules for `etcd-narwhal-master-1`, `kube-apiserver-narwhal-master-1`, `kube-controller-manager-narwhal-master-1`, and `kube-scheduler-narwhal-master-1` accept `KSV012`, `KSV020`, and `KSV021` (kubeadm 1.35.7 runs all four as UID/GID 0; non-root requires the alpha `RootlessControlPlane` gate, `runAsGroup` alone fails containerd without `runAsUser`, and explicit `runAsUser: 0` triggers `KSV105`). `KSV001`, `KSV003`, and `KSV004` are fixed by kubeadm strategic patches on the three components; the apiserver patch retains `NET_BIND_SERVICE` because the v1.35.7 binary has measured `cap_net_bind_service=ep`; live Trivy reports KSV022, accepted in a separate exact rule because dropping the file capability breaks `exec` with EPERM and live CapEff is `0x400`. The exact etcd rule accepts these three checks after its hardening patch prevented startup in the 2026-11-28 trial; root cause remains under investigation. (#852)

## [1.1.34] - 2026-11-27

### Changed

- **SeaweedFS Config Audit acceptance narrowed for UID 10100 (`D-OWN-POD`, R419):** master, filer and s3 drop `KSV020`/`KSV021` (they now run as platform UID/GID 10100) and keep only `KSV011` (no CPU limit, `D-sw-qos`); the volume server, which used to run as root, gets its own exact rule for `KSV011` and `KSV023` (the `/ssd/object_store` hostPath kept by owner decision). (#845)

## [1.1.33] - 2026-11-27

### Changed

- **Narrow CSI NFS Config Audit acceptances (R417):** controller KSV012/KSV020 now cite the measured root-owned 0755 shared CSI socket, and KSV001 is accepted for both workloads because only the privileged SYS_ADMIN nfs container still fails it after the sidecar fix. KSV021 and KSV125 remain actionable. (#837)
- **Narrow Falco Config Audit acceptance for `leastPrivileged: true` (`D-FALCO-LEAST-PRIV`, R421):** `security-system/DaemonSet/falco` removes `KSV001`, `KSV003`, and `KSV017` (now resolved by `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, and removing `privileged: true`) and accepts `KSV002` (chart `falco-9.2.1` renders `container.apparmor.security.beta.kubernetes.io/falco: unconfined` when `driver.modernEbpf.leastPrivileged: true` so containerd AppArmor does not block `/host/proc` `ptrace` reads for container and Kubernetes metadata) and `KSV022` (`capabilities.add: [BPF, SYS_RESOURCE, PERFMON, SYS_PTRACE]`) alongside the retained `KSV012`, `KSV020`, `KSV021`, `KSV023`, `KSV106`, and `KSV121` checks, keeping the original `D-falco-rofs` caveat text and appending the `D-FALCO-LEAST-PRIV` rationale in `src/lib/i18n.ts`. (#841)
- **ArgoCD RBAC acceptance updated for Stage 1 privilege split (`D-OWN-ARGO-STAGED`):** removed `ClusterRole/argocd-server` (`KSV041`, `KSV046`, `KSV048` fixed by `D-ARGO-SERVER-RO`) and added exact `KSV044`/`KSV046` acceptance for `ClusterRole/argocd-application-controller` (reconciles ClusterRoles/Bindings for 14 charts and platform roles; bounded role requires `escalate`/KSV050 or identical leaf rights; revisit with design option C). (#842)

## [1.1.32] - 2026-11-26

### Changed

- **Velero node-agent Config Audit acceptance narrowed:** `storage/node-agent` no longer has KSV003/KSV106 accepted; it now drops all capabilities (#831). The accepted reason records the measured backup and restore.
- **OSS versions list includes kubelet-csr-approver 1.2.16** (#825).

## [1.1.31] - 2026-11-26

### Changed

- **Narrow Batch C node-agent Config Audit acceptances:** Falco KSV004/KSV030/KSV104, Cilium KSV003/KSV004/KSV025, Envoy KSV025, and Envoy, MetalLB speaker, kube-vip and CSI NFS node KSV021 stay actionable when reported. KSV001 reasons for Istio CNI, ztunnel and Cilium Envoy record the measured SYS_ADMIN and the chart behavior. KSV105 is accepted for the exact kube-vip Pod and MetalLB speaker DaemonSet with measured UID 0 reasons. Falco’s accepted privileged eBPF mode retains the caveat about the untested leastPrivileged follow-up. The rule changes take effect with the next portal release.

## [1.1.30] - 2026-11-26

### Changed

- Compliance records scoped risk acceptances for the API server on `narwhal-master-1` (CIS 1.2.1 and 1.2.12) and for the low UID/GID checks on the `narwhal-db-1` Pod and the Deployment-owned `narwhal-db-pooler-rw` ReplicaSet.

## [1.1.29] - 2026-11-25

### Changed

- The Trivy check catalogue (`scripts/gen-trivy-check-catalogue.mjs`, `src/data/trivy-check-catalogue.generated.sha256.json`) is regenerated for trivy-operator 0.36.1 (embedded trivy-checks `v1.12.2-0.20261012053351-ac85645895ed`); the generator reads the new `id` + `aliases` metadata format (#807).
- The accepted-finding reason for `ReplicaSet/trivy-operator` now names `trivy-operator:0.36.1`; the operator still runs as UID/GID 10000 (measured on the live pod) (#807).

### Security

- Resolved OSV advisories with package overrides: `minimatch` `^11.0.1`, `glob` `^14.0.2`, `seroval` `~1.6.11` (#803).

## [1.1.28] - 2026-11-25

### Changed

- **Compliance per-resource verdict source (`D-COMPLIANCE-VERDICT-SOURCE`, `src/lib/compliance.ts`, `src/lib/trivy-check-catalogue.ts`, `src/types/compliance.ts`, `src/components/compliance/failure-counters.tsx`, `src/components/compliance/frameworks-grid.tsx`, `src/app/(dashboard)/compliance/frameworks/[id]/page.tsx`):**
  - Switched framework control verdicts from `ClusterComplianceReport.status.detailReport.results[].checks` to paginated (`limit=200` with `metadata.continue` and single `410 Gone` restart) reads of per-resource Trivy reports (`configauditreports`, `clusterconfigauditreports`, `rbacassessmentreports`, `clusterrbacassessmentreports`, `infraassessmentreports`, `clusterinfraassessmentreports`, already permitted by `ClusterRole/narwhal-portal` without RBAC changes), joined via `ClusterComplianceReport.spec.compliance.controls[].checks[].id` and normalized with `resolveCanonicalCheckId` (including `AVD-KSV-0001`/`KSV001`/`KSV-0001`/`KCV0033` without colliding `KSV0012` and `KSV012`).
  - A control is `failed` if any mapped check has `success: false` on any scanned resource (preserving exact acceptance rules and `kube-bench` failure-first merge/`sourceDisagreement`), `tested-passed` (`testedByReport: true`, counted in optional `reportTestedPassCount` and deduplicated `testedPassCount`) only when at least one mapped check has an explicit `success: true` record on a resource inside the control's scope (node type, namespace, kinds) and none failed; a mapped check missing from the trivy-checks catalogue keeps the control not evaluated (`D-VERDICT-UNKNOWN-CHECK`), and otherwise retains existing honest `no failure recorded` / `not_evaluated` states without inferring a pass from absence. Ignoring `status.detailReport` checks and inflated `status.summary.failCount` prevents `trivy-operator` `0.36.1` (`reportRecordFailedChecksOnly: "false"`) from misclassifying passed checks as failures while keeping `0.25.0` live output identical (verified read-only against `narwhal-portal` ServiceAccount on 2026-11-25 across all 5 frameworks).

## [1.1.27] - 2026-11-25

### Changed

- Added exact node-scoped acceptance rules for CIS benchmark findings 1.1.12 (kubeadm static-pod root etcd), 1.3.7, and 1.4.2 (off-node secure metrics) on node `narwhal-master-1` and matching Trivy infra findings KCV0039 (`kube-controller-manager`) and KCV0041 (`kube-scheduler`), with reasons verified on the live cluster; no live rollout or new passing-test claim (`src/data/compliance-acceptance-rules.json`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/lib/i18n.ts`). Matching is exact on `(benchmarkId, controlId, node)` for benchmark findings and on `(kind, namespace, name, check)` for infra findings. The portal reports observed test records and baseline comparisons and never claims to prove or guarantee a control.
- CIS 1.3.6 / KCV0038 stays actionable without an acceptance rule: observed kubelets lack `serverTLSBootstrap` / CSRs and serve self-signed certificates; `kube-bench` `PASS` checks only the controller-manager gate. Controls 1.2.1, 1.2.6, 1.2.10, 1.2.12, 1.3.6, and 4.2.6 remain actionable by owner decisions (the controller-manager flag for CIS 1.3.1 is a cluster change, not a portal change).

## [1.1.26] - 2026-11-24

### Changed

- **Compliance > CIS `kube-bench` test records integration (`src/lib/kube-bench.ts`, `src/lib/compliance.ts`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/data/compliance-acceptance-rules.json`, `src/types/compliance.ts`, `src/lib/cache-keys.ts`, `src/lib/i18n.ts`, `src/components/compliance/failure-counters.tsx`, `src/components/compliance/frameworks-grid.tsx`, `src/app/(dashboard)/compliance/frameworks/[id]/page.tsx`):**
  - Integrated per-node `kube-bench` ConfigMap records (written by the scheduled CIS benchmark of #792 in `security-system`, label `narwhal.io/compliance-tool=kube-bench`, key `record.json`, read with existing `configmaps` list/get RBAC without portal RBAC changes) into `k8s-cis-1.23` evaluation as test evidence under fail-closed validation (`schemaVersion=1`, `tool=kube-bench`, `benchmarkId=cis-1.23`, `status=complete`, non-empty unique `controlId`s, `totals` consistency, non-future `finishedAt`, `BENCHMARK_MAX_AGE_HOURS = 26`, existing cluster `node` check via `/api/v1/nodes`, `512 KiB` JSON byte cap, and truncation/403 non-caching) and section-scoped cluster node coverage (1.x/2.x/3.x across all control-plane nodes; 4.x across all nodes; 5.x cluster-once). These rules describe the benchmark evidence itself, not the final control state: a record older than 26 h, with error status, malformed, duplicated or missing gives no benchmark verdict (reason stated), and `WARN`/`type: "manual"` (`manual`) and `INFO` (`benchmark_info`) results give none either. The final state then follows the failure-first merge with Trivy: a Trivy failure keeps the control failed, a control Trivy reports without failure stays "no failure recorded", and only a control with no evidence from either source is shown as not evaluated.
  - Enforced failure-first cross-source merging with Trivy: any Trivy failure OR any node `kube-bench` `FAIL` keeps the control `failed` (with `sourceDisagreement` naming both verdicts when Trivy and `kube-bench` disagree, e.g. CIS `1.3.6`), and validation/coverage gaps surface dedicated ko/en `benchmark_*` reasons. Live measurement as the portal ServiceAccount on 2026-11-24 for cis-1.23 (116 controls) yielded: tested passed (benchmark) 70, no failure recorded 4, failed 25 (actionable 24, accepted 1), not evaluated 17 (before: 0 / 4 / 23 / 89). The portal reports observed test records and baseline comparisons and never claims to prove or guarantee a control.
  - Extended `compliance-acceptance-rules.json` with an empty `benchmark` array and exact `(benchmarkId, controlId, node?)` loader/matcher (`matchBenchmarkException`) so benchmark findings can be accepted only by exact rules (no acceptance rules added in this release). Stopped rendering the scanner's raw pass count and pass rate in summary cards, grid, and framework detail UI (which had shown 95/116 for CIS and 122/178 overall; evidence-based figures are 74/116 and 86/178), updating the UI to count `tested (benchmark)` separately from `no failure recorded` and show tool/version/node count/timestamp plus FAIL `actualValue`/`expectedResult` excerpts. Bumped `complianceFrameworksList`, `complianceFrameworksDetail`, and `complianceSummary` cache keys to `v4`; regression check `R402` (23 mutations).

## [1.1.25] - 2026-11-24

### Changed

- **Compliance > KISA live controls under closed-world baseline (`src/lib/kisa.ts`, `src/lib/kisa-checks.ts`, `src/lib/kisa-checks-ops.ts`, `src/lib/kisa-controls.ts`, `src/lib/kisa-policy-canonical.mjs`, `src/data/kisa-policy-baseline.json`, `scripts/gen-kisa-policy-baseline.mjs`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/data/compliance-acceptance-rules.json`, `src/lib/oss-updates/version.ts`, `src/lib/k8s-client.ts`, `src/lib/trivy.ts`, `src/types/security.ts`, `src/types/kisa.ts`, `src/lib/cache-keys.ts`, `src/lib/i18n.ts`, `src/components/compliance/kisa-checklist.tsx`):**
  - Replaced the six remaining hard-coded statuses (SEC-01, ETCD-02, IMG-01, TLS-01, OBS-01, IMG-02) with live Kubernetes API evaluations (IMG-01 becomes `manual` with a stated reason, because node files are not visible through the API) and put all 16 KISA controls under a closed-world rule (`D-KISA-CLOSED-WORLD`, `R397`, `R399`). Live measurement with admin rights on 2026-11-24 yielded pass 3 / fail 4 / warn 8 / manual 1 (1.1.24 showed pass 6 / fail 6 / warn 4, with 10 controls live and 6 static).
  - In this model, `pass` means the observed state equals an enumerated reviewed shape (baseline: 10 Kyverno policies, 33 NetworkPolicy/CiliumNetworkPolicy manifests, 1 cluster-wide policy in `src/data/kisa-policy-baseline.json` schemaVersion 2). The portal never claims to prove or guarantee a control, and never claims tamper detection against an adversary holding cluster-admin who forges objects byte-for-byte equal to reviewed shapes. Three controls (`KISA-SEC-01`, `KISA-ETCD-02`, and `KISA-IMG-01`) have no pass path by design.
  - Portal RBAC (`ClusterRole/narwhal-portal`) gained minimal read-only permissions pinned by regression tests (`R378`, `R397`): `security.istio.io/peerauthentications` [list], `batch/cronjobs` [get, list], `wgpolicyk8s.io/policyreports` [list], and `cilium.io/{ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies}` [list]; no Secret read access was granted.
  - `KISA-IMG-02` replaces custom Kyverno rule/CEL evaluation with canonical spec SHA-256 comparison against `kisa-policy-baseline.json` (stripping 9 documented Kyverno 1.18 defaults after value checks), `Ready=True`, override rejection (`specHasOverrides`), and `enforceEligible`; `KISA-ADM-01` validates all `admissionRelevant: true` policies against the baseline and surfaces unreviewed policies.
  - `KISA-NET-01` (`checkNet01`) and `KISA-ETCD-02` (`checkEtcd02`) verify `CiliumClusterwideNetworkPolicy` parity against baseline `clusterwidePolicies` (`warn` on unreviewed or drifted CCNPs, `0/5` covered namespaces in `KISA-NET-01` whenever any CCNP is unreviewed/drifted, `manual` on 403 or API failure). `KISA-ETCD-02` requires every `NetworkPolicy` and `CiliumNetworkPolicy` in `platform-system` to equal the baseline digest (`warn` on unreviewed policy in namespace), verifies exact `matchesLabelSelector` coverage of running `platform-system/apisix-etcd` pod template labels (`null`/`undefined` selects nothing, `{}` selects everything; `warn` on mismatch, `manual` on missing rollout fields), and reports observed CLI facts only without a `pass` path (`--config-file` reported as `flags may be overridden by the config file; not evaluated`; pass path deferred until etcd TLS is backed by a reviewed workload spec digest).
  - `KISA-OBS-01` (`checkObs01`) enforces an explicit `ALERTMANAGER_INTEGRATION_VALIDATORS` table matching all 15 `AlertmanagerConfig` `v1alpha1` CRD integration types and required destination fields (rejecting empty `webhookConfigs: [{}]`, `slackConfigs` missing `apiURL`, or unlisted types with `warn`), requiring label-matched Falco/falcosidekick pods with `Ready=True`. `KISA-CP-01` and `KISA-ETCD-01` isolate checks strictly to `kube-apiserver` with `Ready=True` pod condition required.
  - `KISA-RBAC-01` and `KISA-RBAC-02` evaluate RBAC bindings under `D-KISA-CLOSED-WORLD` without exempting by name prefixes: `portal/src/data/compliance-acceptance-rules.json` (`rbacBindings`, `R395`) explicitly enumerates 44 verified Kubernetes bootstrap `ClusterRoleBinding` objects matching upstream Kubernetes release-1.35 defaults with zero differences, requiring bootstrap metadata, exact `roleRef`, non-empty `checks`, and exact canonical `subjects` set equality, while clarifying that namespaced `Role/dev/cluster-admin` is evaluated by `KISA-RBAC-02`.
  - `KISA-TLS-01` (`checkTls01`) removes name-priority selection and oldest-wins precedence: requires exactly one selector-less `PeerAuthentication` in `istio-system` with `mtls.mode === "STRICT"` and no `portLevelMtls` (0 mesh-wide => `warn`, 2+ mesh-wide => `warn`, non-STRICT => `fail`), reports `UNSET (inherits)` on selector-less policies, and confirms `STRICT` inheritance only for a sole selector-less `UNSET` policy in a non-root namespace under a single `STRICT` mesh root without `portLevelMtls`.
  - Hardened remaining controls with full `ko`/`en` `detailLocalized` and `reasonKey` across all 16 controls (`not accepted by an exact rule`), handling PSA `audit`/`warn`/`privileged`, missing Certificate `notAfter`, failed/truncated Trivy summaries, `rootPa` `portLevelMtls`, and zero-control false-pass prevention.
- **Dependencies**: Bumped `next` and `eslint-config-next` to 16.4.6 (#708), `@opentelemetry/auto-instrumentations-node` to 0.83.1, `@opentelemetry/exporter-trace-otlp-http` and `@opentelemetry/sdk-node` to 0.301.2, `@opentelemetry/resources` to 3.1.1 (#709), `@playwright/test` to 1.65.1, `@vitejs/plugin-react` to 6.3.0, `vite` to 8.3.8 (#710), `zustand` to 5.1.0 (#711), and `@grpc/grpc-js` to 1.14.7 (#712).
- **Settings > OSS Updates (deployment-side, #778)**: no portal code change; the GitOps chart now grants the portal `get` on the single CRD `gateways.gateway.networking.k8s.io`, so the Gateway API CRDs row shows a version instead of "unknown: no-permission", and sets `OSS_UPDATES_UPSTREAM=true` (default and vagrant providers; `false` for the air-gapped kakao provider), which enables the latest-upstream-release lookup.

## [1.1.24] - 2026-11-23

### Fixed

- **OSS Updates truthful running detection, rollout/suffix/CVE/sibling isolation, and explicit unknown reasons (`src/lib/oss-updates/catalog.ts`, `src/lib/oss-updates/status.ts`, `src/lib/oss-updates/version.ts`, `src/lib/k8s-client.ts`, `src/lib/trivy.ts`, `src/types/oss-updates.ts`, `src/components/settings/oss-updates-table.tsx`, `src/lib/i18n.ts`):**
  - Replaced Trivy-only image discovery with authoritative Kubernetes reads (`getOssClusterInventory()`: `/version`, bounded `deployments`/`daemonsets`/`statefulsets`/`replicasets`, cluster-wide `/api/v1/pods` reading runtime `status.containerStatuses[].image`, `state.running`, `imageID` digests, `metadata.ownerReferences`, `metadata.deletionTimestamp`, and static-pod `kubernetes.io/config.mirror` + `spec.nodeName`, plus a probe on `gateways.gateway.networking.k8s.io` CRD) using existing portal RBAC only. Pods count only when owned by the defining workload (or mirror-annotated on a node for static pods); truncated bounded lists propagate as `list-truncated` (`unknown`); Terminating/Pending/Succeeded/Failed/non-running pods do not count as running; same-tag pods with differing `imageID` digests surface as `rollout-mixed` drift with short digests; chart versions alone and Trivy tags never produce `in-sync`.
  - Replaced substring `imageMatch` (`r.image.includes(...)`) with exact repository+tag/digest attribution (`summarizeCvesForArtifacts`) so CVEs match only reports for the actually running image (returning `No scan (no report for this running image)` when only older tags have reports), and gave each companion/sibling row its own CVE count and visible failure/digest-only reason (`No tag (digest-pinned)` with shortened digest).
  - Enforced per-component tag suffix allow-lists (`allowedTagSuffixes`: `-rootless` for Gitea, `-ubuntu` for APISIX, `-distroless` for Istio; all unlisted suffixes such as `-rc1`, `-preview1`, `-custom`, and non-semver tags stay verbatim as `tag-unparseable`, never `in-sync`) and surfaced ko/en reasons for every unknown/no-scan state (`R394`).

### Changed

- **Exact Compliance acceptance (`src/data/compliance-acceptance-rules.json`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/components/compliance/failure-counters.tsx`, `src/lib/i18n.ts`):** replaced namespace/built-in/substring blanket acceptance with reviewed scope, namespace, kind, resource and explicit check IDs (Config Audit rules 73->45, RBAC 4->47 including 31 Kubernetes bootstrap roles); removed unverifiable exceptions, require ReplicaSet Deployment ownership, versioned affected caches, and expose unused rule targets/counts in the summary API and English/Korean UI (`R395`).

- **Honest three-state Compliance status & data-unavailability reporting (`src/lib/compliance.ts`, `src/lib/kisa.ts`, `src/types/compliance.ts`, `src/components/compliance/*`, `src/app/api/compliance/*`, `src/app/(dashboard)/compliance/*`, `src/lib/i18n.ts`, `src/data/trivy-check-catalogue.generated.json`):**
  - Evaluated failed-only compliance controls against a generated, pinned check catalogue of 158 checks (`src/data/trivy-check-catalogue.generated.json`), replacing binary pass assumptions on Trivy's `{ checkID: "", success: true }` placeholders with three-state control evaluation (`passed`, `failed`, `not_evaluated`) in which `passed` means only that no failure is recorded for the control's catalogued check IDs in an in-scope report of the matching kind (the scanner records failures only; infra checks never show `passed`) (`no_evidence_in_report` on clean `checks: []` reports or unknown IDs, `coverage_unknown` on failed auxiliary reads, `absent_from_report` for spec controls omitted from `detailReport.results`, plus `excluded_namespace`, `unsupported_kind`, `missing_node_type` from spec/collector `nodeType` only, `unlinked_check_id`, `manual`, `scanner_disabled`, `summary_only`, `empty_checks`) (`R387`, `R389`, `R391`, `R392`, `R393`).
  - Pooled aggregate framework pass rates (sum of numerators / sum of denominators with explicit `num/den` labels), prevented `100%` leaks across every `formatPassRatePct` call site (including raw rates), and updated KISA `CFG-01` to fail on actionable controls, warn on unevaluated controls, and pass only when every control is evaluated with zero actionable failures.
  - Surfaced `unacceptedLowConfigAuditFailures` separately from actionable MEDIUM+ (`totalConfigAuditFailures`) and accepted hygiene LOW (`lowSeverityConfigAuditFailures`), plus `droppedConfigAuditReports` / `droppedConfigAuditFailures` / `droppedFailCount` / `droppedCheckCount` for superseded ReplicaSets.
  - Stopped masking Kubernetes list failures as empty `[]` / `0` or caching failed/partial responses: API routes (including `/api/compliance/summary` when all primary sources fail) return `503 { unavailable: true }`, `getComplianceSummary` tracks per-source availability, `partial` / `partialSources` UI notices, and `status.updateTimestamp` freshness alongside the 6-hour rebuild cadence note.
- **Remove `KCV0056` Infra acceptance (`src/lib/compliance-accepted.ts`, `src/lib/i18n.ts`):**
  - Emptied `ACCEPTED_INFRA_RULES` (removing the `KCV0056` `upstream` rule and `compliance.acceptedReason.infraCniDirGlob` ko/en i18n keys) now that `gitops/charts/narwhal-apps/templates/trivy-operator.yaml` mounts host `/etc/cni/net.d/` at container `/etc/cni` (`D-NODE-COLLECTOR-CNI-MOUNT`) so `node-collector` `CMD-0009` (`stat -c %a /*/cni/*`) inspects CNI files rather than the `700` directory. The fail-closed Infra/Frameworks accepted/actionable split machinery stays intact so failing `KCV0056` reports are actionable again and future data-only rules remain supported.

## [1.1.23] - 2026-11-20

### Changed

- **Infra Audit & Frameworks accepted/actionable split for `KCV0056` (`src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/types/compliance.ts`, `src/components/compliance/infra-audit-list.tsx`, `src/components/compliance/failure-counters.tsx`, `src/app/(dashboard)/compliance/infra-audit/[node]/page.tsx`, `src/lib/i18n.ts`):**
  - Extended `normalizeCheckId` for `KCV` IDs (`AVD-KCV-0056 -> KCV0056`) and added `ACCEPTED_INFRA_RULES` / `matchInfraException` fail-closed for `Node` checks, allowlisting `KCV0056` (`upstream`: `node-collector:0.3.1` / `trivy-checks` `CMD-0009` runs `stat -c %a /*/cni/*`, which matches `/etc/cni/net.d` directory mode `700` instead of files inside it `600`, and `trivy-operator` `0.25` has no command override; backed by `harden-node-files.sh` + `verify-cluster.sh`). Unlisted `KCV` IDs (including `KCV0059`, resolved by mounting host `/etc/passwd` + `/etc/group` read-only in `trivy-operator.yaml`) and reports without matching `checks[]` stay actionable.
  - Added `actionableSummary`, `acceptedSummary`, `accepted`, and `acceptedScope` on `InfraAuditRow` plus `acceptedInfraFailures` on `ComplianceSummary`, reused `infraAuditMatcher` for `Node` targets in Compliance Frameworks, and surfaced accepted badges/reasons while preserving raw severity counts in the Infra tab, detail page, and summary counter.

## [1.1.22] - 2026-11-19

### Changed

- **Compliance allowlist for remaining low-severity framework findings (`src/lib/compliance-accepted.ts`, `src/lib/i18n.ts`, `docs/common/compliance-hardening.md`):**
  - Expanded `database/Pod/narwhal-db-1` (`KSV020`, `KSV021` alongside `KSV036`: `postgresql:18` `/etc/passwd` UID 26 and `0700` `pgdata` PVC ownership; exact pod-name match, so other CNPG instance pods stay actionable until listed), added `database/ReplicaSet/narwhal-db-pooler-rw` as `upstream` (`KSV020`, `KSV021`: CloudNativePG v1.29.1 overwrites the Pooler pod securityContext with UID 998/GID 996, no supported setting), added `storage/CronJob/openbao-snapshot` and `storage/ReplicaSet/openbao-snapshot-holder` (`KSV020`, `KSV021`: existing backup files on the PVC are owned by UID 100, changing it needs an ownership migration), and expanded `nfs-quota-agent/DaemonSet/nfs-quota-agent` (`KSV003`, `KSV020`, `KSV021` alongside existing privileged XFS/ext4 quota exceptions). Updated `compliance-accepted.test.ts` and `compliance.test.ts` (`ccr-live-trimmed.json`). `openbao-auto-unseal` was fixed to `runAsUser`/`runAsGroup` `10100` in its GitOps manifest instead of being allowlisted.
- **Compliance Frameworks: separate accepted exceptions from actionable failures (`src/lib/compliance.ts`, `src/components/compliance/frameworks-grid.tsx`, `src/components/compliance/failure-counters.tsx`, `src/app/(dashboard)/compliance/frameworks/[id]/page.tsx`, `docs/common/compliance-hardening.md`):**
  - Evaluated every failing check in `ClusterComplianceReport.status.detailReport.results[].checks[]` using `parseComplianceTarget` (`<namespace>/<kind>-<name>`) and `normalizeCheckId` (`AVD-KSV-00NN -> KSVNNN`) and reused the existing Config Audit (`configAuditMatcher`, `fetchReplicaSetMap()` superseded/Deployment-ownership filtering), RBAC (`rbacAuditMatcher`), and Infra (actionable) matchers fail-closed, resolving hashed Trivy report targets from `configauditreports` / `(cluster)rbacassessmentreports` when available and keeping any unparseable, missing-ID, or unlisted finding actionable.
  - Added `actionableFailCount`, `acceptedFailCount`, and `effectivePassRate` on frameworks and controls alongside raw `failCount` and `passRate` (failing closed when `detailReport.results` is absent), and updated the Frameworks grid, expanded preview, detail page, and Compliance summary counter to headline actionable counts with accepted badges, collapsed accepted-control groups, and links to `docs/common/compliance-hardening.md#risk-accepted-exceptions` (`ko`/`en` i18n).

## [1.1.21] - 2026-11-19

Patch release: Compliance no longer counts Trivy reports left behind by superseded Deployment revisions (narwhal#727).

### Operator notes / behaviour changes

- **Requires the matching platform change:** the portal ClusterRole needs read-only `get`/`list` on `apps/replicasets`
  (added in the same change set to `narwhal-portal-k8s.yaml`). Without it the ReplicaSet list fails and every report
  is kept, which is the previous behaviour.
- A report is dropped only for a fully drained old revision of a Deployment that has a newer revision. Deployments
  scaled to zero, standalone ReplicaSets and revisions with terminating pods are still counted.

### Fixed

- **Exclude ConfigAuditReports of superseded Deployment ReplicaSet revisions and verify Deployment ownership (`src/lib/compliance.ts`, `src/lib/compliance-accepted.ts`, narwhal#727):**
  - Fetched `/apis/apps/v1/replicasets` in the same request path as `configauditreports` (using `complianceK8sFetch` and `K8S_POLICY`, with no separate ReplicaSet cache so stale 0-replica state cannot outlive the report cache) when building Compliance Config Audit list/detail views, and excluded a `ReplicaSet` report only when it is a fully drained superseded Deployment revision (`Deployment` `ownerReferences`, `spec.replicas == 0` and `status.replicas == 0`, and another ReplicaSet owned by the same Deployment in the same namespace with a strictly higher `deployment.kubernetes.io/revision`). Standalone ReplicaSets, scaled-to-zero Deployments (current revision), terminating revisions (`status.replicas > 0`), and unknown metadata remain counted.
  - Failed safe so live findings are never hidden: if `/apis/apps/v1/replicasets` cannot be read (e.g. 403/timeout) or a report's `ReplicaSet` is missing from the list, kept all affected reports and logged one warning.
  - Passed each kept `ReplicaSet`'s `metadata.ownerReferences` Deployment names into `normalizeWorkloadName` / `matchConfigAuditException` so a `SafeEncodeString` hash suffix collapses to `<name>` only when `ownerReferences` names a `Deployment` with `<name>` (standalone ReplicaSets like `harbor-core-<hash-like>` with no Deployment owner are no longer accepted; unknown ownership keeps the alphabet fallback without broadening acceptance).

## [1.1.20] - 2026-11-19

Security patch release: permission reductions now take effect in the portal without waiting for the next sign-in, and
an open tab no longer keeps data fetched under the old scope (narwhal#734, narwhal#688).

### Operator notes / behaviour changes

- Keycloak group changes apply at the next access-token refresh. If the refresh fails (Keycloak unreachable, session
  revoked), the user is treated as guest and sent to sign in again: during a Keycloak outage longer than one token
  lifetime, signed-in users including admins lose access until Keycloak is back.
- When the server-side scope of a session changes, an open tab reloads (or shows a "scope changed" page if it reloaded
  in the last 30 s). Live event and service-flow streams reconnect at least once per token lifetime.
- No configuration is required.

### Fixed

- **Re-derive Keycloak `groups` and `teams` claims on token refresh, fail closed across server gates, and bound SSE stream lifetime (`src/lib/auth.ts`, `src/lib/scope.ts`, `src/app/api/events/stream/route.ts`, `src/components/providers.tsx`, narwhal#734):**
  - On `refreshKeycloakToken` success in `config.callbacks.jwt`, decoded the refreshed `id_token` (or `access_token` when `id_token` is absent) via `decodeJwtClaims` (`D-734-REFRESH-JWT-TRUST`, server-side TLS trust against `KEYCLOAK_ISSUER` without a new JWKS dependency), enforced `validateIssuerAudience`, `isUnexpiredExp`, and `alg !== "none"`, and reused `applyGroupClaims` (`sanitizeGroups`, `classifyGroupClaim`, `sanitizeTeamGroups`) so Keycloak group changes apply within one access-token lifetime.
  - Failed closed (`groups: ["guest"]`, `teams: []`, `groupClaimStatus: "no_groups"`, `token.error = "RefreshTokenError"`) via `failClosedRefresh` without keeping stale `groups`/`teams` or untrusted tokens on both claim-validation errors and token-endpoint failures (e.g. HTTP 400 `invalid_grant` or network error), rejected any session carrying `session.error` at the shared server gates in `src/lib/scope.ts` (`resolveEffectiveAccess`/`hasSessionAccess`/`requireEffectiveScope`/`getEffectiveScope`), and triggered a one-shot client re-sign-in (`signIn` guarded by a ref) via `SessionErrorHandler` in `src/components/providers.tsx` when `session.error === "RefreshTokenError"`.
  - Forwarded `session.expiresAt` from `auth.ts` and bounded `/api/events/stream` to the access token's `expiresAt` (falling back to 5 minutes when unknown) so `EventSource` reconnects and re-authorizes with refreshed claims; added Vitest regression coverage in `src/lib/auth.test.ts`, `src/lib/scope.access.test.ts`, `src/app/api/events/stream/route.test.ts`, and `src/components/providers.test.tsx`. Cross-tab sync remains out of scope for follow-up.

- **Evict stale browser query cache and open detail views on server scope change or revocation (`src/lib/scope.ts`, `src/lib/scope-guard.ts`, `src/components/providers.tsx`, `src/app/api/**`, narwhal#688):**
  - Attached a 32-hex-char `AUTH_SECRET`-keyed HMAC of `scope.fingerprint` (`signScopeFingerprint` in `withScopeHeader`) in the `X-Narwhal-Scope` response header across tenant-scoped API routes and `/api/events/stream` so team/namespace names cannot be dictionary-attacked.
  - Routed React Query `queryFn`s through `apiFetch` / `apiFetchJson` bound to the shared `QueryClient` in `Providers` so a changed `X-Narwhal-Scope` header, `401`, or `403 ACCESS_NOT_GRANTED` synchronously clears the cache, blocks all concurrent/subsequent responses via a module-level `navigating` flag (`ScopeChangeError`), and performs a full document navigation (`window.location.reload()` on fingerprint change, `/access-denied` on `403 ACCESS_NOT_GRANTED`, `/login` on `401`), with a 30 s `sessionStorage` reload limit; when the limit is hit or `sessionStorage` is unavailable the tab navigates to `/access-denied?reason=scope-changed`, which shows a manual Reload link and, unlike the plain page, does not redirect a user who still has access back to `/`, so it cannot loop (replacing the earlier surgical in-memory epoch/cancel/reset eviction, which proved prone to concurrent-response races).
  - Added real-`QueryClient` regression tests (`src/lib/scope-guard.test.ts`) plus `viewer` session and HMAC `X-Narwhal-Scope` assertions in `src/lib/scope.access.test.ts`, `src/app/api/events/route.test.ts`, `src/app/api/events/stream/route.test.ts`, and `src/app/api/alerts/route.test.ts`.
  - Deferred `auth.ts` claim refresh on token renewal, SSE stream (`/api/events/stream`) mid-connection scope re-validation, and cross-tab sync to `narwhal#734`.

## [1.1.19] - 2026-11-18

Patch release that adds reviewed compliance exceptions backed by concrete evidence and closes a fail-open path in
the RBAC exception matcher (narwhal#717, narwhal#722).

### Operator notes / behaviour changes

- More findings that cannot be fixed are shown as accepted with a reason (CloudNativePG instance pod token mount,
  the privileged NFS quota agent, the stock Keycloak image). Findings that can still be fixed stay actionable.
- Authored RBAC exceptions now match only a `Role` in its namespace or a `ClusterRole`; a report of unknown kind is
  never accepted. No configuration is required.

### Added

- **Reviewed Config Audit allowlist additions (`src/lib/compliance-accepted.ts`, `src/lib/i18n.ts`, `docs/common/compliance-hardening.md`):**
  - Expanded `ACCEPTED_CONFIG_AUDIT_RULES` to 70 rules across 58 workloads (adding `Pod` kind support for exact `database/Pod/narwhal-db-1` `KSV036`, `nfs-quota-agent/DaemonSet/nfs-quota-agent` `KSV001`/`KSV012`/`KSV017`/`KSV023`/`KSV121` while keeping `KSV014`/`KSV104` actionable, and `iam/StatefulSet/keycloak` `KSV014` as `upstream` per `D-COMPLIANCE-R2`; fixable `KSV014` findings for `keycloak-operator`, `velero`, and `node-agent` remain actionable).

### Fixed

- **Fail closed on RBAC report kind in `matchRbacException` (`src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, narwhal#717):**
  - Indexed `ACCEPTED_RBAC_RULES` by `(namespace, kind, roleName)` and required `kind === "Role"` (non-empty namespace) or `kind === "ClusterRole"` (empty namespace), failing closed on `Unknown`, omitted, or mismatched kinds such as `devtools/Unknown/narwhal-portal-jobs`.

## [1.1.18] - 2026-11-18

Patch release that separates reviewed, non-actionable compliance findings from actionable ones on the Compliance page
and shows the result of a certificate renewal request (narwhal#713, narwhal#716).

### Operator notes / behaviour changes

- Compliance counters now show actionable findings; reviewed exceptions are still listed, labelled as accepted with a
  reason. The exception list is fixed in code and documented in `docs/common/compliance-hardening.md`; anything not
  listed stays actionable. No configuration is required.

### Added

- **Reviewed Config Audit & RBAC compliance allowlist (`src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/components/compliance/*`, `docs/common/compliance-hardening.md`):**
  - Added typed per-workload/per-check `ACCEPTED_CONFIG_AUDIT_RULES` (67 entries across 56 workloads, with ReplicaSet `SafeEncodeString` pod-template-hash stripping `^[bcdfghjklmnpqrstvwxz2456789]{5,10}$` and `AVD-KSV-*`/`KSV*` ID normalization) and exact role/check `ACCEPTED_RBAC_RULES` (4 platform-authored roles: `platform-admin`, `developer-workload-admin`, `narwhal-portal-jobs`, `narwhal-portal-notification-channels`), plus `UPSTREAM_EXACT_RBAC_ROLES` (13 exact chart role names for `chaos-mesh` and `kubernetes-dashboard` instead of substring matching).
  - Split failing checks into `actionableSummary` vs `acceptedSummary` per row (failing closed on unlisted check IDs, unlisted workloads, or summary-vs-checks mismatches, e.g. `KSV042` on `platform-admin` or summary Critical 1 / High 1 with only one accepted High in `checks[]`), keeping non-system `LOW` checks in `lowSeverityConfigAuditFailures` without double-counting and preserving all findings in API responses.
  - Updated Compliance counters, Config Audit/RBAC tables, expanded check panels, and detail pages to surface accepted counts, per-check accepted badges, and `ko`/`en` i18n accepted reasons (`compliance.acceptedReason.*`); synced the allowlist with `docs/common/compliance-hardening.md` via a markdown-table parity test (`src/lib/compliance-accepted.test.ts`).

### Fixed

- **TLS certificates renewal feedback and issued metadata (`src/components/settings/certs-table.tsx`, `src/lib/k8s-client.ts`):**
  - Added `revision` (`status.revision`) and `issuing` (`Issuing=True` condition) to the `Certificate` projection and `GET /api/settings/certs` response while keeping existing fields and the `cluster-admin` gate.
  - Added an `Issued` (`발급일`) column to `CertsTable` showing locale-formatted `notBefore` alongside `rev <N>`, gave `POST /api/settings/certs/renew` a 15s `AbortSignal` timeout (aborted on unmount as well), and replaced the static renewal-sent badge with bounded row-keyed polling (every 2s for 30s while `Issuing…`, then every 10s up to 5m total while `Still pending — check again later`, keeping the baseline for later manual/refocus refetches and continuing polling across transient GET failures) transitioning across `Issuing…`, `Renewed at <time>`, `Still pending — check again later`, and `Renewal failed` without losing row state across refetches or leaking timers on unmount.

## [1.1.17] - 2026-11-17

Patch release that denies portal access to users without a team mapping or labelled namespace and scopes tenant data
to each caller, while reserving cluster-wide signals for cluster admins (narwhal#659 follow-up, #686, #678, #687).

### Operator notes / behaviour changes

- Accounts with no team mapping and no `narwhal.io/team`-labelled namespace, including guests, can no longer access the
  portal. They land on `/access-denied`, and data APIs return `403 ACCESS_NOT_GRANTED` (narwhal#659 follow-up, #686).
  Add a team mapping or label a namespace before upgrading.
- Developers and viewers no longer see fleet-wide data (narwhal#678, #687). Alerts, incidents, traces, the service graph,
  and cluster overview are limited to their own namespaces. Namespace-less (node/cluster) alerts, workload distribution,
  and the live flow stream are cluster-admin only; traces without a namespace resource attribute are hidden from non-admins.
- No new configuration is required. Cluster-admin behaviour is unchanged.

### Changed

- Non-admin users whose effective visibility scope is empty (no matching `teamMappings` entry and no
  `narwhal.io/team`-labelled namespace) are now redirected after sign-in to a dedicated `/access-denied` screen
  without navigation or tenant data fetches, and portal data/action APIs respond with HTTP `403`
  (`code: "ACCESS_NOT_GRANTED"`) while session, sign-out, and health endpoints remain reachable (`D-PORTAL-UNMAPPED-DENY`,
  follow-up to narwhal#659).
- **Tenant scoping & admin-only enforcement across portal read/stream APIs (narwhal#678):**
  - `GET /api/alerts`, `GET /api/hero`, `GET /api/status`, and `GET /api/events` (plus `/api/my-apps`) now filter
    alerts through the shared `alertVisible` policy (`D-PORTAL-TENANT-SCOPE-678`): developers and viewers see only
    alerts matching their effective namespaces, while namespace-less (node/cluster-level) alerts are restricted to
    `cluster-admin`.
  - `GET /api/hero` filters ArgoCD applications, alerts, and node-pressure incidents (admin-only) and recomputes
    incident counters and mascot state from the caller's filtered set; `GET /api/status` retains platform/core
    component health while scoping Alertmanager `incidents`.
  - `GET /api/traces` scopes queries and post-filters results by each span's own OpenTelemetry namespace resource
    attribute (`k8s.namespace.name` / `service.namespace`) rather than `service.name`, projects non-admin rows strictly
    from the caller's matched in-scope span(s) (`serviceName`, `operationName`, `startTime`, `duration`, and in-scope
    `spanCount` — never foreign root-span metadata, retaining only `traceID` for traces the caller participated in),
    re-filters and re-projects cached span records against the caller's current scope on every read, denies traces with
    unknown/missing namespace to non-admins, and fails closed (`403`) on `?service=` queries when ownership evidence is
    incomplete (`snapshot.complete: false` or provider failure).
  - Scope cache fingerprints (`scopeFingerprint`) now include `all`, sorted resolved namespaces, sorted `argocdProjects`,
    and role class (`admin` / `non-admin`), and app/project-filtered cached routes (`/api/events`, `/api/my-apps`,
    `/api/governance/scorecard`) validate/re-filter cached records against the caller's current scope on read.
  - `GET /api/cluster` returns cluster aggregates (`summary`) and in-scope `namespaces` only for non-admins, redacting
    per-node (`nodes: []`) and control-plane (`controlPlane: []`) lists (`ClusterInfraView` hides those panels when
    redacted).
  - `GET /api/service-graph` and `GET /api/service-graph/[svc]` key Istio error-rate and p95 latency aggregation and
    L7/L4 deduplication by `(sourceNamespace, source, destinationNamespace, destination)`, namespace-qualify ArgoCD app
    mapping and status fallbacks (no cross-tenant name/status bleed), deny Hubble/namespace-less edges to non-admins,
    re-filter cached graph nodes/edges against current scope on read, and return `403` for out-of-scope, ambiguous, or
    incomplete-ownership `[svc]`.
  - `GET /api/catalog/[name]` and `GET /api/governance/scorecard` now enforce the shared `alertVisible` predicate on
    related alerts (hiding cross-namespace `labels.app` matches and namespace-less node alerts from non-admins).
  - **Signals without namespace (denied to non-admins):** OpenTelemetry traces lacking `k8s.namespace.name` /
    `service.namespace`, Hubble-derived service-graph edges without namespace labels, and namespace-less Alertmanager
    alerts remain visible to `cluster-admin` only and are denied (fail closed) to `developer` and `viewer`.
  - `GET /api/governance/distribution` and `GET /api/service-graph/stream` (SSE) are now `cluster-admin` only (`403`
    for `developer` and `viewer`); `DistributionView` shows an admin-required message and `ServiceMapView` hides the
    live stream toggle for non-admins.

## [1.1.16] - 2026-11-16

Patch release that fails closed for unmapped non-admin teams and updates dependencies, including upstream security fixes
(narwhal#659, narwhal#673).

### Fixed

- Non-admin users (`developer`, `viewer`) without a matching `teamMappings` entry in `config/role-filter.json`
  previously fell back to `roleDefaults` (`["*"]`), exposing every namespace across tenants and bypassing
  `narwhal.io/team` label-only isolation. Visibility scope now fails closed (`[]`) when no team mapping or
  `narwhal.io/team` namespace label matches, while preserving label-only namespace ownership (`narwhal#659`).

- **Operator note:** After upgrading, developers and viewers whose team has neither a `teamMappings` entry nor a
  `narwhal.io/team`-labelled namespace see an empty portal. Add a team mapping or label a namespace first.

### Security

- Updated `next` and `eslint-config-next` from 16.4.3 to 16.4.5, including upstream security fixes. Also updated
  `@opentelemetry/sdk-node` and `@opentelemetry/exporter-trace-otlp-http` to 0.301.0,
  `@opentelemetry/auto-instrumentations-node` to 0.83.0, `@opentelemetry/resources` to 3.1.0,
  `@opentelemetry/semantic-conventions` to 1.45.0, `@tanstack/react-query` to 5.107.1 and `lucide-react` to 1.70.0.
  Dev tooling: `@playwright/test` 1.65.0, `tailwindcss` 4.3.5, `vite` 8.3.6 and `@vitejs/plugin-react` 6.2.1
  (narwhal#673).

## [1.1.15] - 2026-11-14

Patch release that preserves ambiguous namespace-less service telemetry when a same-name Job cannot be
distinguished from a live service (narwhal#653).

### Fixed

- The Services graph could hide namespace-less telemetry for a live service when a Job in another namespace
  had the same name. It now retains the telemetry when workload evidence is incomplete or a same-name live
  controller or pod exists (narwhal#653).

## [1.1.14] - 2026-11-11

Patch release that fixes wrong "unknown" statuses and one-off Job noise on the Architecture page, and shows the
real last login in the Settings user list.

### Fixed

- Architecture page and onboarding platform figure showed "unknown" for most services, including IDP Portal,
  Keycloak and ArgoCD. Status now comes from Deployment/StatefulSet/DaemonSet readiness (then live pod readiness),
  with ArgoCD application health as the fallback (narwhal#646, narwhal#649).
- Services tab listed one-off workloads (backup and maintenance Job pods) as services. They are hidden, and the
  number hidden is shown on the tab (narwhal#646, narwhal#649).
- Settings user list lost the last login after logout. It now shows the newest Keycloak LOGIN event (column
  "Last Login"), falling back to the newest active session start, which is marked as session-sourced. This needs
  realm user events, which the provisioning script now enables with 30-day retention (narwhal#647, narwhal#648).

## [1.1.13] - 2026-11-11

Patch release that applies the dashboard design language to the Architecture page and the onboarding platform
figure, and fixes the Settings user list showing no groups and no last login.

### Changed

- Architecture page: infra and service views use the dashboard cards, meters and tokens. Services are grouped by
  observed namespace; the connection graph, filters, live overlay and selection detail are kept (narwhal#640,
  narwhal#642).
- Onboarding: the platform architecture figure is redrawn as five labelled layers of icon, role and status cards,
  with a stacked layer list on narrow screens. Missing status data shows as unknown (narwhal#640, narwhal#642).

### Fixed

- Settings user list showed `—` for every user's groups and "Never" for last login. Groups now come from Keycloak
  group memberships, and the time column shows the newest active session start (relabelled "Latest Session Start";
  the realm keeps no login history). The enriched list is cached for 60 seconds (narwhal#641, narwhal#643).

## [1.1.12] - 2026-11-10

Patch release applying the Figma app shell, dashboard and empty-state designs, and recording the 1.1.11 Portal
pin in the OSS versions snapshot.

### Changed

- The top navigation becomes a grouped left sidebar (Overview, Delivery, Governance, Get started) with the mascot
  wordmark, an active accent bar and a user card; a 56px top bar holds the breadcrumb, ⌘K search, health pill,
  language and theme. Below 1024px the sidebar opens as a drawer. Role gating is unchanged (narwhal#624, narwhal#634).
- The dashboard uses KPI cards with an icon chip and meter, a segmented time range, area charts, ArgoCD status
  pills with a stacked sync bar and alert rows with a severity stripe; cards without data show "No data" instead
  of zero-based labels (narwhal#624, narwhal#634).
- Shared empty and error states show the mascot in a dashed frame with a description and retry (narwhal#624, narwhal#634).
- Update the Portal version in the OSS versions snapshot to 1.1.11 to match the GitOps pin (narwhal#623).

## [1.1.11] - 2026-11-10

Patch release applying the Figma login design and recording the 1.1.10 Portal pin in the OSS versions snapshot.

### Changed

- `/login` uses the Figma split layout: a brand panel (mascot, headline, tagline, contour waves) beside a
  left-aligned 400px column for the redirect spinner or the mock role picker; below 900px only a compact
  wordmark remains (narwhal#619, narwhal#620).
- Update the Portal version in the OSS versions snapshot to 1.1.10 to match the GitOps pin (narwhal#618).

## [1.1.10] - 2026-11-10

Patch release adding alerts and notification channel settings, preserving partial Trivy results on refetch,
and recording the 1.1.9 Portal pin in the OSS versions snapshot.

### Added

- Alerts page with severity filtering, suppression state, degraded upstream handling and navigation (narwhal#610).
- Cluster-admin notification settings for Slack/Mattermost and SMTP, write-only credentials, channel toggles and a five-minute test alert. Existing GitOps-owned resources are updated only; stored values are never returned (narwhal#610).

### Fixed

- Keep the partial-results notice visible after Trivy data is refetched (narwhal#615).

### Changed

- Update the OSS versions snapshot to Portal 1.1.9 for the 1.1.9 GitOps pin (narwhal#608).

## [1.1.9] - 2026-11-09

Patch release with no user-facing feature change beyond a dependency bump and one new entry in the OSS
versions list. `lucide-react` is bumped to 1.66.0, and the OSS versions page lists the `skopeo`
(trivy-db-refresh) image used by the Trivy DB mirror refresh job (#603). The other changes under `portal/`
since `portal/v1.1.8` are the OSS snapshot regenerated by the 1.1.8 pin (#596), the third-party notices
regenerated for the `lucide-react` bump (#539), and a documentation wording update in
`portal/docs/local-dev.md` for the 8GB worker VM memory (#597).

### Changed

- Bump `lucide-react` from 1.58.0 to 1.66.0 (narwhal#539).
- OSS version snapshot (`src/data/oss-versions.generated.json`) gained the `skopeo (trivy-db-refresh)` 1.22.2
  entry in the Registry section (narwhal#603).
- OSS version snapshot regenerated for the 1.1.8 pin: IDP Portal 1.1.7 -> 1.1.8 and Next.js 16.4.2 -> 16.4.3
  (narwhal#596).
- `THIRD-PARTY-NOTICES.md` regenerated for `lucide-react` 1.66.0 (narwhal#539).

## [1.1.8] - 2026-11-06

Patch release: DORA recent-deployment rows without a recorded Argo CD phase show a dash instead of an
"Unknown" badge, and `next` is bumped to 16.4.3. The only other changes under `portal/` since
`portal/v1.1.7` are the OSS version snapshot regenerated for the 1.1.7 pin (#580) and a comment update in
`portal/src/lib/k8s-client.ts` describing the namespaced cert-renew RBAC that now lives in gitops (#592).

### Fixed

- **Governance: DORA history rows labelled "Unknown" (narwhal#581)**: Argo CD records
  `status.operationState.phase` only for the latest operation, and older `status.history` entries have no
  status field, so the recent-deployments table showed an "Unknown" badge that read like a real status.
  Those rows now render "—" with a tooltip (KO/EN) citing the Argo CD field constraint; Succeeded and Failed
  keep their badges.

### Changed

- Bump `next` from 16.4.2 to 16.4.3 (next-react group, narwhal#486).

## [1.1.7] - 2026-11-05

Patch release: DORA lead time preserves minute precision, the Trivy DB status card lists every mirrored
security data source with trivy-checks shown as pinned, the Pretendard font OFL license ships in the
portal container image, and `@opentelemetry/semantic-conventions` is bumped to 1.44.0. The only other change
under `portal/` since `portal/v1.1.6` is the OSS version snapshot regenerated for the 1.1.6 pin (#561).

### Added

- **Security: Trivy DB card lists every mirrored source (narwhal#570)**: the API, the status card and the
  copyable airgap update commands are now driven by a single source list
  (`portal/src/lib/trivy-db-sources.ts`) covering consumer, tag and per-source SLO. Sources without an age
  SLO (such as `trivy-checks:1`, which upstream froze on 2025-10-09) render as "pinned" rather than "stale".

### Fixed

- **Governance: DORA lead time rounded to 0 hours (narwhal#566)**: on 1.1.6, git-sourced apps displayed a
  lead time of "0 h" because the API rounded push-to-sync durations to 0.1 hours. The API now exposes
  `leadTimeMinutes` alongside the backward-compatible `leadTimeHours`, and the summary card and per-app table
  format durations with minute precision (`<1 min`, `N min`, `N h M min`). A real 0 is formatted
  differently from null (which still denotes "N/A" for Helm-sourced apps).

### Changed

- **Packaging: Pretendard OFL license shipped in portal image (narwhal#572)**: the container image now
  copies `src/app/fonts/OFL.txt` to `/app/OFL-Pretendard.txt` alongside the bundled Pretendard font files to
  fulfill SIL Open Font License 1.1 redistribution terms, and font provenance is recorded in `NOTICE`.
- Bump `@opentelemetry/semantic-conventions` from 1.43.0 to 1.44.0 (narwhal#538).

## [1.1.6] - 2026-11-05

Minor-feature patch release: the Settings and Security pages gain the OSS updates tab, the Trivy DB
card and the Kyverno policy explanations, and several fixes reach the cluster that 1.1.5 still lacks.
Everything since `portal/v1.1.5` is covered here.

### Added

- **Settings: OSS updates tab (narwhal#552)**: shows each component's declared version (a committed
  snapshot of `VERSIONS.md`), the running version (Argo CD `targetRevision` plus the image tags and CVEs
  Trivy already reports) and the upstream latest. Versions younger than 7 days are marked as cooling and
  cannot be requested (409). The request button opens an upgrade issue carrying the
  `narwhal-version-upgrade` checklist; the portal never changes the cluster. The upstream lookup is
  public GitHub releases, off unless `OSS_UPDATES_UPSTREAM=true`, cached for 6 hours (10 minutes after
  a failure), and shows "unknown" when off or failing.
- **Security: Trivy DB status card (narwhal#554)**: cluster-admin only and read-only. Shows trivy-db,
  trivy-java-db and trivy-checks in the Harbor `trivy-db` project with tag, age and fresh / stale /
  missing status against the 7-day SLO, plus scanner health (report count, newest report, recent
  `BackoffLimitExceeded` events). A stale or missing DB shows the copyable airgap update commands. Harbor
  is read anonymously; the optional `HARBOR_URL` defaults to
  `http://harbor-core.devtools.svc.cluster.local`. The new `GET /api/security/trivy-db` backs it.
- **Settings: Kyverno policy explanations and detail panel (narwhal#547)**: a legend explains Enforce
  (blocked at admission) and Audit (allowed, recorded in a PolicyReport). The action now comes from each
  rule's `validate.failureAction` (Kyverno 1.13+) and shows `Mixed` when rules disagree. Clicking a policy
  name opens a panel with description, category, severity, scope, action, background setting and
  per-rule details. The policy API gains backward-compatible fields.
- **Local dev cluster**: `make dev-cluster` / `pnpm dev:cluster` runs a live-edit portal build in the
  local cluster, generated from the chart (narwhal#529). Development tooling only.

### Fixed

- **Cost: the service breakdown was empty (narwhal#559)**: it grouped pods only by
  `app.kubernetes.io/instance` from `kube_pod_labels`, which kube-state-metrics did not export, so every
  workload was excluded. Pods are now attributed by instance, name, app, k8s-app, owner workload or
  pod-name stem (fallback rows are marked as estimated), anything left lands in a visible
  "(unclassified)" row, and row totals equal the cluster total. Needs the kube-state-metrics
  label allowlist from the same PR.
- **Certificates: renew always failed (narwhal#549)**: the portal patched `spec.renewBefore: "1s"`,
  which the cert-manager webhook rejects (minimum 5 minutes), and its ServiceAccount could only `get`
  certificates. Renewal now works as `cmctl renew` does: set the `Issuing` condition to `True`
  (`ManuallyTriggered`) through the `/status` subresource, retrying once on a 409; the spec is never
  written. The `narwhal-portal` ClusterRole gains only `update` on `certificates/status`, which needs
  the GitOps chart change to be live. Errors are logged with status and path, and Kubernetes
  403/404/409/422 map to their own responses instead of a bare 500.
- **Governance: DORA lead time always showed "—" (narwhal#556)**: Gitea API calls through the gateway
  were redirected to the Keycloak login, so commit timestamps never parsed. A narrow APISIX rule,
  `gitea-portal-api`, now lets only GET/POST on the `narwhal-gitops` commit, contents and pulls paths
  with a `token <40 hex>` Authorization header reach Gitea. The same redirect also broke the namespace
  request PR flow. Apps sourced from a Helm chart version now show "N/A (Helm chart)" instead of "—".
  A redirect or HTML answer is logged once as a likely SSO redirect (narwhal#557 corrects its hint to
  check the `gitea-portal-api` rule and `GITEA_URL`).
- **Security: partial Trivy results (narwhal#505, narwhal#514)**: a mid-walk 429 or expired continue
  token no longer ends the vulnerability report walk silently. Pages retry up to 3 times honouring
  `Retry-After`; if later pages still fail the page shows a partial-data notice, the APIs set
  `X-Partial-Data`, and partial results are never cached.
- **Settings: permission matrix sticky columns see-through (narwhal#546)**: the group-name, header and
  Save columns are opaque while the matrix scrolls horizontally.
- **Security: Trivy DB display path (narwhal#550)**: the Trivy DB registry shown in the portal now
  matches `trivy-operator.yaml` instead of a nonexistent `/library/trivy-db` path.
- **Hardcoded Korean (narwhal#512, narwhal#513, narwhal#527)**: ten untranslated UI strings in the DORA
  metrics, resource drawer and KISA checklist now use the `ko`/`en` message keys.

### Changed

- OpenTelemetry moves to SDK 3.0: `auto-instrumentations-node` 0.82.0, `sdk-node` and
  `exporter-trace-otlp-http` 0.300.0, with `@opentelemetry/resources` 3.0.0 (narwhal#487). `shadcn`
  4.23.0 (narwhal#540); dev tooling `@tanstack/react-query-devtools` 5.105.0, `eslint-config-next`
  16.4.3, `vite` 8.3.5 (narwhal#517). The unused `hono` and `@hono/node-server` overrides are removed
  (narwhal#543).

## [1.1.5] - 2026-10-31

Patch release: fix the deferred `body-parser` advisory (narwhal#470) and ship the Portal
reader fixes merged in narwhal#503. Everything since `portal/v1.1.4` is covered here.

### Fixed

- **Runtime Events: the priority filter matched nothing (narwhal#503)**: falcosidekick writes the Loki
  `priority` label capitalised (`Critical`), but the reader selected the lowercase value, so the
  priority filter and the critical-alert query matched no stream. The selector now accepts both
  spellings, and the JSON `null` fields Falco emits for processes outside Kubernetes are treated as
  absent.
- **Runtime Events tab hidden on Ubuntu 26.04 (narwhal#503)**: the tab was replaced by an
  "unavailable on Ubuntu 26.04" notice whenever a node ran 26.04. Falco 0.45.1 is enabled on every
  provider, so the tab is always shown and the node-OS probe and the
  `security.runtimeEvents.unavailable2604` text are removed. The KISA control notes no longer say
  Falco is disabled; they make no claim about a live cluster.

### Security

- `body-parser` 2.3.0 to 2.4.0 fixes GHSA-27r3-jxmh-p828 (narwhal#470, narwhal#505).
  Express 5.3.0 already permits it through `^2.3.0`; no override was added. Its required
  dependency `qs` moves from 6.16.0 to 6.16.1 to satisfy `^6.16.1`. Both versions passed the
  7-day lockfile cooling gate.
- `systeminformation` 5.33.15 to 5.33.16 fixes GHSA-3f7j-7jwc-fxfj (high, via
  `@opentelemetry/instrumentation-host-metrics`, whose `^5.31.6` range allows it). 5.33.16 was
  published 2026-10-19 and has passed the cooling gate; the newer 5.33.17-5.33.19 have not and
  are not taken. No other package versions changed.

## [1.1.4] - 2026-10-28

Patch release: the Security page shows vulnerability data again on clusters with many scanned
images, and `fast-uri` is upgraded past its published advisories (narwhal#470). Everything since
`portal/v1.1.3` is covered here.

### Fixed

- **Security page showed no vulnerabilities (narwhal#501)**: the Trivy reader listed every
  VulnerabilityReport in one unbounded request. On Kakao, 109 reports came to 10,761,256 bytes, over
  the client's 8 MiB response cap, and the page fell back to empty results. The summary, the
  workload table and the image view now page through the list 20 reports at a time (up to 50
  pages); a truncated list logs a warning and keeps what was fetched.

### Security

- `fast-uri` 4.2.2 to 4.2.3 (GHSA-w74x-v6f9-j3xg, GHSA-wjr9-j795-jxcr, GHSA-xhq7-xmqj-769h,
  GHSA-333x-w4r6-6crp), the transitive copy under `ajv` 8.20.0 (narwhal#492). The existing
  `>=3.1.2` override already allowed it and nothing else in the lockfile moved; `pnpm audit --prod`
  no longer reports `fast-uri`.

### Known issues

- `body-parser` (GHSA-27r3-jxmh-p828, fixed in 2.4.0) is not upgraded yet: its fix clears the 7-day
  lockfile cooling gate after 2026-10-29 11:39Z. It ships in the next patch (narwhal#470).

## [1.1.3] - 2026-10-27

Patch release: the permission management table shows the tools each role actually reaches.
Everything since `portal/v1.1.2` is covered here.

### Fixed

- **Settings > Permission management looked empty (narwhal#479)**: the table showed only each
  group's `allowed_tools` attribute, while `/api/tools` grants the role defaults from `tools.ts`
  plus that attribute. On a realm where no group carries the attribute, every cell was a faint
  "off" icon. Role defaults are now shown checked and locked (they cannot be removed here);
  attribute grants stay editable.

### Known issues

- `fast-uri` and `body-parser` are not upgraded yet (narwhal#470). The `fast-uri` fix cleared the
  7-day lockfile cooling gate on 2026-10-26 22:51Z but is left out on purpose: 1.1.3 ships only the
  permission management fix, and the lockfile upgrade gets its own reviewed change. `body-parser`
  (GHSA-27r3-jxmh-p828) clears the gate after 2026-10-29 11:39Z. Both ship in a later patch.

## [1.1.2] - 2026-10-27

Patch release: fixes the empty cluster-infrastructure view on production clusters and upgrades
`zod` and `undici` past published advisories (narwhal#470). Everything since `portal/v1.1.1` is
covered here.

### Fixed

- **Architecture > Cluster infrastructure showed 0 nodes, pods and namespaces (narwhal#475)**:
  `/api/cluster` and `/api/domain/clusters` read the in-cluster token only from the `K8S_SA_TOKEN`
  env, which production does not set (it mounts a projected token file), so they called the API
  server with an empty bearer, got 403 as `system:anonymous`, and rendered the failures as empty
  lists. The in-cluster `K8S_API_SERVER` + `K8S_SA_TOKEN` pair now reads the projected token like every
  other Kubernetes route; any other pairing still reads only its own env, so this pod's token is
  never sent to another API server.

### Security

- `zod` 4.6.7 (GHSA-mrhx-c7xc-m3w5) and `undici` 7.30.1 (GHSA-xjj6-f33q-929c,
  GHSA-4qv8-2p9j-2685, GHSA-f72v-6w45-q472), by raising `shadcn` to ^4.22.0 (narwhal#471).

### Changed

- `@opentelemetry/auto-instrumentations-node` 0.81.0 to 0.81.2 (narwhal#469).

### Known issues

- `body-parser` (GHSA-27r3-jxmh-p828, fixed in 2.4.0) and `fast-uri` (GHSA-w74x-v6f9-j3xg,
  GHSA-wjr9-j795-jxcr, GHSA-xhq7-xmqj-769h, GHSA-333x-w4r6-6crp, fixed in 4.2.3) are not upgraded
  yet: their fixes are younger than the 7-day lockfile cooling gate (fast-uri clears it after
  2026-10-26 22:51Z, body-parser after 2026-10-29 11:39Z). They ship in a later patch
  (narwhal#470).

## [1.1.1] - 2026-10-23

Security patch release: upgrades Auth.js and several transitive packages past published advisories
(narwhal#459), and picks up the Next.js 16.4 and React 19.3.1 updates. Everything since
`portal/v1.1.0` is covered here.

### Upgrade notes

- **An OAuth login in flight during the rollout fails once and must be retried (narwhal#461)**:
  `@auth/core` 0.41.3 binds the state, nonce and PKCE check cookies to the provider that created
  them and rejects a callback whose cookie was issued for another provider. Cookies created before
  the upgrade do not carry that binding, so a sign-in started on the old pod and completed on the
  new one fails; signing in again works. Existing sessions are unaffected.

### Security

- **Auth.js upgraded past critical advisories (narwhal#461, fixes narwhal#459)**: `next-auth`
  5.0.0-beta.30 to 5.0.0-beta.32 and `@auth/core` ^0.34.3 to ^0.41.3 (GHSA-8fpg-xm3f-6cx3,
  GHSA-7rqj-j65f-68wh, GHSA-xmf8-cvqr-rfgj). The new regression test
  `src/lib/auth.fail-closed.test.ts` runs the real next-auth: with `AUTH_SECRET` missing, beta.30
  returned an error object instead of `null` (so `if (!session)` gates did not trip) and
  `/api/alerts` answered 200; beta.32 returns `null` and the route answers 401.
- **Transitive packages updated in the lockfile (narwhal#461)**: `form-data` 4.0.6
  (GHSA-hmw2-7cc7-3qxx), `ws` 8.22.0 (GHSA-96hv-2xvq-fx4p) and `protobufjs` 8.8.1
  (GHSA-wcpc-wj8m-hjx6).
- **Next.js 16.4.2, React and React DOM 19.3.1 (narwhal#457)**: picks up the Next.js 16.4.1
  security fixes. The image optimizer is disabled in this app.

### Changed

- `lucide-react` 1.7.0 to 1.58.0 (narwhal#463); the `CheckCircle2` icon has a redrawn check mark.
- `shadcn` 4.19.0 to 4.21.4 (narwhal#353) and `@base-ui/react` 1.8.0 to 1.9.0 (narwhal#354), both
  runtime `dependencies`.
- Development tooling only, not part of the image (narwhal#454): Playwright, Vitest, Vite,
  `@vitejs/plugin-react`, `@types/node`, `eslint-config-next` and TanStack Query devtools.
- `SECURITY.md` and `SECURITY-ko.md` list 1.1.x as the supported series (narwhal#451).

### Known issues

- `braces` (GHSA-vfj7-8cjw-p6xm) has no patched version. It is reached only through the shadcn CLI
  (`shadcn > fast-glob > micromatch`) and is left as is (see `docs/lessons-log.md`).

## [1.1.0] - 2026-10-15

The portal now lives in the `dasomel/narwhal` monorepo under `portal/`; release tags are `portal/vX.Y.Z`
(this is the first release cut from there, and versions up to 1.0.17 keep their old `dasomel/narwhal-portal`
links).

Hardens the portal's production posture (authenticated Valkey TLS, explicit OpenBao auth mode,
call-time dependency configuration checks, namespace-scoped reads) and makes provider failures visible
instead of silently healthy: write routes now distinguish rejected, credential and
outcome-unknown results, and platform status no longer reports green when ArgoCD or Alertmanager
cannot be read. Tags 1.0.18 and 1.0.19 were pushed but never published as GitHub Releases (the
cosign signing step failed), so this section covers everything since 1.0.17.

### Upgrade notes
- **Production now requires authenticated Valkey TLS (#205, 63603d6, after 1.0.19)**: in
  production `getValkey()` / `getLiveValkey()` (`src/lib/valkey.ts`) throw unless all of
  `VALKEY_URL=rediss://…` (TLS scheme), `VALKEY_TLS=true`, `VALKEY_USERNAME` (a dedicated ACL
  user, `portal` in the docs) and `VALKEY_PASSWORD` are set. `VALKEY_INSECURE_PRODUCTION` is no
  longer supported: if it is defined at all (even `false`) the client refuses to initialize.
  See `docs/security-clean-install.md` section 6. The failure is lazy (first Valkey use, not
  process start). With `VALKEY_URL` or `VALKEY_PASSWORD` set, `/api/health/ready` then returns
  503 (`Critical cache dependency unavailable`), so a rollout never becomes Ready (unless
  `AUTH_MOCK=true`). If neither variable is set, the probe skips Valkey and returns 200 and the
  cache is silently disabled: the cache helpers catch the secure-config error (`cacheGet` and
  `cacheGetWithMeta` return null; `cacheSet` and `cacheDel` are no-ops). Code that calls `getValkey()` /
  `getLiveValkey()` directly sees the throw; live-event persistence and idempotency claims catch
  it and degrade to process-local in-memory paths: idempotency claims are not shared across
  replicas (duplicate ingests are no longer deduplicated between replicas), live events are
  neither persisted nor published to other replicas, and both are lost on restart. **The narwhal
  GitOps chart at the time of writing still injects `VALKEY_INSECURE_PRODUCTION=true` and a
  plaintext `redis://` URL against a Valkey without TLS or ACL, so this portal version cannot be
  deployed with it until narwhal provides Valkey TLS + ACL and matching bindings.** Images up to
  1.0.19 predate this change.
- **OpenBao static-token mode must be explicit in production (#237, 5319ada)**: in production,
  if `OPENBAO_TOKEN` is the credential in use, `OPENBAO_AUTH_METHOD` must be exactly `token`;
  otherwise the first OpenBao request throws `Static credentials require explicit
  OPENBAO_AUTH_METHOD=token in production`. The check is lazy (first OpenBao token request, not
  startup) and only reached when the auth method resolves to `token`, i.e. `OPENBAO_AUTH_METHOD`
  is unset and no Kubernetes service-account JWT is mounted. Deployments on Kubernetes auth
  (`OPENBAO_AUTH_METHOD=kubernetes`, or a mounted JWT with the variable unset) are unaffected. In
  production any other non-empty `OPENBAO_AUTH_METHOD` value (for example a typo) now throws
  `OPENBAO_AUTH_METHOD must be kubernetes or token`.
- **OpenBao address must be HTTPS on every request (#236, 513a71a)**: `OPENBAO_ADDR` is now
  validated before each outbound request and the Kubernetes login, not once per process, and a
  non-HTTPS address in production is rejected every time.
- **Dependency URLs no longer fall back to localhost in production (since 1.0.17)**:
  `ARGOCD_URL`, `ALERTMANAGER_URL`, `PROMETHEUS_URL`, `TEMPO_URL`, `LOKI_URL`,
  `APISIX_ADMIN_URL`, `OPENBAO_ADDR`, `GITEA_URL` and `KEYCLOAK_INTERNAL_URL` no longer fall back
  to localhost or in-cluster defaults (752273f, 451bec8). `getDependencyUrl()`
  (`src/lib/config.ts`) throws `Missing required production configuration: <NAME>` on first use,
  not at startup, and `/api/health/ready` does not flag missing values (`validateRuntimeConfig` lists
  them only as `missingOptional`; it does flag a non-https `GITEA_URL`). `SLO_CHAIN_START` is now also required in production for federated
  logout, which throws without it (451bec8). `KEYCLOAK_ISSUER` and `GITEA_URL` must be `https://`
  (#110); `APISIX_API_KEY_READONLY` no longer falls back to the admin `APISIX_API_KEY` (#112).
- **Kubernetes token source (since 1.0.17)**: the portal reads a projected, short-lived
  service-account token (`K8S_SA_TOKEN_FILE` to override the path) instead of `K8S_SA_TOKEN`,
  which is dev-only; setting `K8S_TOKEN_AUDIENCE` enables the client-side `aud` check and an
  unset value logs a warning in production (eeb5ef6, 1a27584, 1e35aac).
- **`/api/events/ingest` is stricter for existing event producers (3344e78)**: a request
  without both `idempotency_key` and `source_event_id` returns 400 (the v1.0.17 route had no such
  requirement); a request whose `X-Producer-Id` (or `X-Ingest-Producer`) header differs from the
  body `source` returns 403; and bodies over 64 KiB (65,536 bytes, `MAX_INGEST_BODY_SIZE_BYTES`) return
  413.
- **The live event stream is default-deny (3c4c36a)**: a namespace-less event is shown to
  non-admin users only if it declares `visibility: "cluster"`; otherwise it is hidden. The
  title/description namespace-regex fallback is removed. Producers must set `resource.namespace`
  or `visibility: "cluster"`. Viewers and guests also still lose `node` events and events whose
  description contains "secret".
- **`/api/secrets` fails visibly and returns no key names (0c715f5)**: a metadata read failure
  now returns 502 `{error, degraded: true}` instead of `[]`, and the response no longer carries
  secret key names. The inventory now reads only KV v2 `secret/metadata/<path>` and no longer
  reads `secret/data/<path>`, so the portal's OpenBao policy needs metadata list and read but not
  data read for this route.
- **`/api/cluster` rejects guests (de1edc7)**: it now requires `cluster-admin`, `developer` or
  `viewer` and returns 403 for other roles; it previously only required a session.
- **Kubeconfig download needs `K8S_API_SERVER` in production (506c279)**: downloaded kubeconfigs
  use `getExternalK8sApiServer()`, which throws without `K8S_API_SERVER` in production.
  `KUBERNETES_SERVICE_HOST` alone is not enough, because it is the unreachable in-cluster address.
- **Namespace visibility follows the `narwhal.io/team` label (b094fb7)**: the label is the
  source of ownership; the namespace patterns in `config/role-filter.json` still resolve as a
  migration path for unlabelled namespaces. `POST /api/namespaces` no longer creates a namespace:
  it commits a tenant manifest to the GitOps repo and opens a pull request (058426e).
- **API consumers**: `/api/governance/audit` is a deprecated alias of the new
  `/api/governance/events` (#161); `/api/health/status` now requires `cluster-admin`
  (a286598); federated logout is POST-only (ab69c4f); catalog rollback, silence create/delete and
  the sync routes return new status codes and fixed error texts (see Changed).
- **Release pipeline**: tag builds sign the image with cosign and fail without the
  `COSIGN_PRIVATE_KEY` / `COSIGN_PASSWORD` repository secrets (3026d23,
  `docs/cosign-signing-setup.md`); the GitHub Release is only created after a successful
  publish (#120).

### Added
- **Aggregate dependency health for every user**: `GET /api/health/summary` returns only
  `{state, observedAt}` to any authenticated role and drives a navigation indicator (#155); the
  detailed, admin-only `/api/health/dependencies` exposes a unified dependency contract with
  informer owner state and live-pipeline counters (#148, #158, #162).
- **`/api/governance/events`**: returns `{items, truncated, evidenceKind, freshness}`; the old
  audit-named route keeps its bare array and adds `X-Truncated`, `Deprecation` and `Link`
  headers (#161).
- **Namespace requests by pull request**: namespaces are requested as a GitOps PR carrying a
  `narwhal.io/team`-labelled Namespace, a RoleBinding and a ResourceQuota (058426e).
- **Canonical event envelope and live-stream resilience**: idempotent `/api/events/ingest` with
  per-producer credentials, rate limiting (429 + `Retry-After`) and payload bounds (3344e78),
  deterministic `Last-Event-ID` replay (#154), and a single-owner Kubernetes informer through a
  Valkey lease (#158).
- **Preflight routes**: `/api/dr/restore-preflight` (#215), `/api/storage/pvc-expansion-preflight`
  (#221, #222, #223) and `/api/settings/role-mappings/preflight` for orphaned namespace patterns
  (2d44836); the DR and PVC verdicts derive from server-observed facts, never from caller input.
- **Cluster registry foundation**: `config/clusters.json`, a `cluster_id` scope dimension,
  admin CRUD at `/api/settings/clusters` (681f845) and a `/api/domain/clusters` pilot (e36a68d).
- **Shared outbound HTTP client**: timeout, bounded retry and correlation for every provider
  client, including the Kubernetes apiserver (#143, #149, #151, #152).
- **Operator UX**: a shared loading/error/empty/partial/stale `DataState` with retry and
  freshness (#156, #159), cache capture time (#157), vulnerability-DB freshness (584b797), portal
  version and commit in the navigation (#150), and a "More" menu for overflowing navigation
  items (#167).
- **User role groups on create**: `POST /api/settings/users` accepts an optional `groups` array
  limited to the portal role allowlist (#132).
- **Supply chain**: cosign image signing (3026d23), OSS attribution and a Dependency SBOM
  (2e3ffc5), and a 7-day lockfile cooling gate for new dependencies (69a4be5).

### Changed
- **Catalog rollback classifies the outcome (#245, b0c304e)**: a 4xx from ArgoCD returns that
  status with `outcome: "rejected"`; a missing or rejected ArgoCD token returns 503; a 403
  returns 403; a timeout, network error, 5xx, 408 or unreadable 2xx returns 502 with
  `outcome: "unknown"` and "verify the application status before retrying". The ArgoCD POST is
  sent once and never auto-retried. A 2xx must carry the requested Application.
- **Silence create and delete classify the outcome (#247, 486ac21)**: delete of an absent
  silence returns 404; other 4xx return that status with `outcome: "rejected"`; 401 returns 503;
  403 returns 403; timeout, network, 408, 5xx or a malformed 2xx return 502 with
  `outcome: "unknown"`. A created `silenceID` is accepted only if it matches
  `[A-Za-z0-9_-]{1,128}` and is used as returned (never trimmed).
- **Silence DELETE ownership lookup (#244, 3b4d320)**: only an explicit Alertmanager 404 reads as
  "not found"; 401 returns 503, 403 returns 403, and other failures or a malformed lookup
  response return 502 without sending the DELETE.
- **ArgoCD write precondition (#243, 7f7dc1c)**: a provider failure while checking the
  application no longer reports `Application not found`; credential errors now reach the 503
  mapping.
- **Fixed error texts on sync routes (#246, 1b9984d)**: `argocd/sync` and `catalog/[name]/sync`
  return `ArgoCD sync failed` (502) instead of the raw upstream error, and the
  `operation.failed` event description is a fixed text; rollback events follow the same rule
  (#245).
- **`/api/status` reports `degraded` when ArgoCD or Alertmanager cannot be read (#242,
  2d38cbb)**: the failed provider appears as an `unknown` component (summary suffix
  `status incomplete: … unreachable`) and the result is not cached. Environments where ArgoCD or
  Alertmanager are unconfigured or unreachable, such as local development, now show `degraded`
  instead of `healthy`.
- **Dependency health fails closed**: an aggregate over zero dependency statuses is
  `unavailable`, not `ok` (#240), and a cached snapshot is trusted only after shape validation
  (#241).
- **Kubernetes list contract (#239, 70bc7ce)**: a 200 response without an `items` array is an
  error, and `limit` / `maxPages` must be positive safe integers or the call is rejected before
  any request. Cluster-wide inventory lists are bounded and report `truncated` (4c146b7).
- **Outbound HTTP bodies and cancellation**: decoded response bodies over 8 MiB fail with a
  `response-too-large` error unless the caller raises the limit (#225); retry backoff and native
  `RequestInit` cancellation now follow the caller's abort (#228, #238).
- **Live events**: recovery after Kubernetes watch expiry applies a bounded paginated snapshot
  (#226), and the informer waits for each event to be accepted so submissions stay in flight one
  at a time (#229).
- **ArgoCD sync and rollback verify convergence**: a 2xx only means accepted; the routes re-read
  the application and return `pending: true` until `operationState` converges (#121).
- **Required CI checks**: `Portal critical regression gate` is an always-reported required check
  (#227), and a SHA-bound `independent-review` commit status gates merges (#213).
- **Dependencies**: Next.js 16.3.5 with React 19.3.0 (#170), `@base-ui/react` 1.8.0 (#212),
  `@grpc/grpc-js` 1.14.5 (#211), and grouped GitHub Actions bumps for `upload-artifact`,
  `download-artifact`, `setup-node` and `harden-runner` (#230, #233, #232, #231).
- **Kaniko build evidence (#169, 5df84c5)**: `kaniko-build.sh` writes `build-evidence/<tag>.json`
  after a successful build and fails on a malformed image digest.
- **Typed Kubernetes credential errors (#176, d34cc54)**: `K8sCredentialError` is raised when a
  401 survives the token refresh, or on a 403.

### Fixed
- **Read-scope gaps closed**: `/api/cost` (2ba8fc5) and its detail and trend routes (#123),
  `/api/governance/resources` (#147), `/api/k8s/events` (#145), `/api/catalog`, `/api/events`,
  `/api/k8s/pods` and `/api/k8s/resource` (1e48371) now filter by the caller's visible
  namespaces before any cache or upstream read; cache keys carry a scope fingerprint.
- **Silence create is scoped**: non-admin callers need an exact-match `namespace` matcher inside
  their scope, catch-all regex matchers are rejected for every role, and an optional
  `Idempotency-Key` is honored (5ce9516).
- **ArgoCD writes check the destination namespace**, not only the project (d00eff1).
- **Unknown is not healthy**: scorecards distinguish `unavailable` evidence from `fail` (#118),
  DORA reports unknown deployment outcomes and a `null` change-failure rate instead of a false
  zero (#117), cost fails closed on unconfigured pricing (e2ad866), and partial Keycloak group
  fetches are no longer presented as complete (#113).
- **Expired list continue token**: a bounded Kubernetes list restarts once on 410 (#141).
- **Kubeconfig server**: downloaded kubeconfigs use the external API server address, not the
  in-cluster one (506c279).
- **Image builds**: the Kaniko path pushes a SHA-named source tag with a digest file instead
  of `latest` (a874ac7), and the standalone image traces `@swc/helpers` and is smoke-booted in CI
  (#164).
- **Outage recovery for live events (#183, 1b8f5ca)**: a numeric pre-outage `Last-Event-ID`
  cursor now replays from the process-local ring, idempotency claims made during a Valkey outage
  survive Valkey recovery within the same process, and a 410 relist ingests the page it already
  fetched (only the most recent event, not a full backlog).

### Security
- **Authenticated Valkey TLS in production** (#205; see Upgrade notes).
- **Logout hardening**: federated logout is POST-only with CSRF protection (ab69c4f), fails
  closed on unverifiable requests (a6fc4ec), and the redirect-host allowlist is anchored so
  `maliciouslocalhost` no longer passes (25381e1).
- **Credential handling**: ArgoCD and Gitea tokens are read per call and fail closed on 401
  (#134), APISIX has no silent admin fallback (#112), and Keycloak admin token acquisition is
  standardized (ea96a9a).
- **Error text no longer leaks upstream hosts or bodies** from sync and rollback responses and
  from the `operation.failed` event stream (#245, #246).
- **Privileged node tuning**: hardened Job execution boundary (3a209f7), a preflight dry-run
  (#105) and exact invocation approval at runtime (#90).
- **Supply chain**: build images pinned by digest and no Gitea password in URLs (#109), CI egress
  blocked on install-time jobs (#106), and `kubelogin` pinned with checksum verification (#104).

### Known issues
- **UI rollback returns 400**: the catalog UI (`service-actions.tsx`) sends `{historyId}` but
  `POST /api/catalog/[name]/rollback` requires `{id}`. This predates 1.0.17.
- **No idempotency for rollback**: the route never claims an `Idempotency-Key`, so retrying with
  the same key after an `outcome: "unknown"` response re-sends the ArgoCD POST.
- **Silence DELETE ownership** compares only `createdBy`, not team scope, and there is a
  lookup-to-delete race window (Alertmanager allows changing `createdBy` on the same id).
- **`ArgoForbiddenError` text** includes the ArgoCD project or namespace in the 403 body.
- **Groups and users PATCH** (`/api/settings/groups`, `/api/settings/users/[pk]`) return a bare
  `{ok: true}` without reading the change back.
- **Cluster-wide views for viewers**: `/api/governance/distribution` (any authenticated user) and
  `/api/service-graph` (viewer and above) apply no scope filter.
- **Cluster registry is a foundation only**: `/api/settings/clusters` persists to
  `config/clusters.json`, and when that file is not writable the change stays in memory and is
  lost on restart; the Kubernetes and ArgoCD clients do not yet resolve a cluster per request.
- **Kaniko build path is unverified (a874ac7)**: the Job placeholder `__HARBOR_DESTINATION__`
  became `__HARBOR_DESTINATION_PREFIX__` (tag appended from `HARBOR_TAG`), and the commit states
  it was not verified with a real in-cluster build and push (unverified).
- **Release notes link**: `release.yml` links `CHANGELOG_ko.md`, but the file is
  `CHANGELOG-ko.md`.

## [1.0.17] - 2026-08-09

Fixes platform tool health checks, node role detection, compliance reporting metrics, and node infrastructure audit queries, while introducing an automated release notes workflow for version tags.

### Added
- **Automated GitHub Release workflow**: Added `.github/workflows/release.yml` to publish release notes from `CHANGELOG.md` on `v*` tag pushes, failing the job if the version section is missing.

### Fixed
- **Configurable platform tool base domain**: Added `CLUSTER_BASE_DOMAIN` (and `NEXT_PUBLIC_CLUSTER_BASE_DOMAIN`) environment variable support (defaulting to `local.narwhal.internal`) to resolve tile URLs on custom cluster domains without in-pod NXDOMAIN health check failures.
- **Node role derivation via Prometheus and K8s labels**: Derived node roles using the `kube_node_role` metric joined on node labels in Prometheus queries, and recognized both `control-plane` and legacy `master` label/taint keys in K8s API responses.
- **Compliance framework pass rate percentage scaling**: Scaled average framework pass rate by multiplying by 100 before rounding, preventing 0-1 pass rate ratios from rendering as 1%.
- **Cluster-scoped node infrastructure audit report querying**: Queried and merged cluster-scoped `clusterinfraassessmentreports` alongside namespaced `infraassessmentreports` so trivy-operator node security audit findings are properly reflected.

## [1.0.16] - 2026-07-25

Introduces a dependency-aware Platform Status page for real-time component health tracking
and optimizes container release workflows with native multi-architecture builds.

### Added
- **Dependency-aware Platform Status page**: Added the `/status` view displaying real-time
  health indicators across cluster components and underlying infrastructure dependencies.
- **Design system token contract**: Introduced `DESIGN.md` establishing design token guidelines
  and CI lint rules for frontend styling consistency.

### Changed
- **Each architecture builds on a native runner** — the 1.0.16 image never published, because
  one job built both platforms and the arm64 leg ran `next build` under QEMU: amd64 finished in
  ~90s while arm64 was still compiling five minutes later, and an earlier run reached 2h38m
  before being cancelled. Now one job per arch (`ubuntu-24.04-arm`, free for public repos)
  pushes by digest and a final job merges them into one multi-arch manifest. No QEMU anywhere.

## [1.0.15] - 2026-07-13

*Version jumped from 1.0.4 to 1.0.15 to align package versioning with the cluster GitOps image pin.*

Improves authentication stability with Keycloak OIDC session keep-alives, single-flight token
refreshing, and chunked session cookie handling, while expanding platform tools and refining
security compliance reporting.

### Added
- **Kubernetes Dashboard and NFS Quota tool tiles**: Integrated zero-click gateway SSO dashboard
  tiles for Kubernetes Dashboard 3.0 and NFS Quota management.
- **Keycloak SSO session keep-alive**: Implemented background token refresh using single-flight
  request execution to maintain active OIDC sessions without user interruption.
- **Parent-domain theme synchronization**: Shared the `narwhal-theme` cookie across the parent
  domain to keep dark/light theme preferences synchronized with Keycloak login screens.
- **Hygiene severity tier in compliance**: Added a `LOW` severity tier to the config-audit
  summary to track minor security hygiene findings separately from actionable threats.

### Fixed
- **Login redirect loop from chunked session cookies**: Updated NextAuth session cookie handling
  with a shared predicate (`isSessionCookie`) to correctly reconstruct split session cookies
  exceeding browser header size limits.
- **Compliance headline noise reduction**: Filtered built-in/upstream RBAC roles and
  system-namespace findings out of actionable headline metrics on the compliance dashboard.

## [1.0.4] - 2026-07-10

Converts core KISA security compliance controls into live Kubernetes resource audits and enhances
real-time event stream classification.

### Added
- **Live KISA security compliance checks**: Converted static compliance rules for `KISA-CP-01`,
  `KISA-ETCD-01`, `KISA-POD-01`, and `KISA-NET-01` into live cluster inspection checks with
  builtin-aware evaluation for `KISA-RBAC-01` / `KISA-RBAC-02`.

### Changed
- **Direct Gitea repository link**: Updated the Gitea platform tool tile link to navigate
  directly to the `narwhal-gitops` repository.
- **Valkey TLS bypass configuration**: Added support for `VALKEY_INSECURE_PRODUCTION` env var to
  bypass strict TLS verification in non-production environments.

### Fixed
- **Live event stream classification**: Categorized streamed K8s events to enable UI category
  filtering and surfaced warning events under critical views.

## [1.0.3] - 2026-07-09

Separates live-streaming pub/sub operations onto a dedicated Valkey connection pool.

### Fixed
- **Dedicated Valkey client for live streaming**: Created a separate Valkey client instance
  for Server-Sent Events (SSE) pub/sub channels and pipelines to prevent subscriber blocking on
  general cache operations.

## [1.0.2] - 2026-07-09

Establishes a live Kubernetes Events informer backend to feed real-time event streams into the
dashboard.

### Added
- **Kubernetes Events informer** — `/live` had no event source at all: `live-k8s-informer.ts`
  was a TODO stub that was never invoked, and nothing posted to `/api/events/ingest`, so the
  page could only ever be empty. It now runs a cluster-wide core/v1 Events watch
  (`resourceVersion` + backoff reconnect, all `Warning` events plus a curated set of `Normal`
  reasons), maps each to a `LiveEvent` and calls `pushEvent()`, which publishes to the Valkey
  pub/sub channel. Started once from `instrumentation.ts` on the Node.js runtime.

### Changed
- **Release CI build triggers**: Restricted GHCR container build workflows to tag pushes (`v*`)
  to prevent redundant untagged image builds on intermediate commits.

## [1.0.1] - 2026-07-09

Stabilizes real-time SSE stream connections, refines compliance report parsing, and cleans up
alert scorecard metrics.

### Added
- **Action-only toggle for node inspection**: Added a filter toggle to hide healthy CNI and
  control-plane info panels in node detail views, focusing on actionable items.

### Fixed
- **SSE reconnect storm**: Kept Server-Sent Events streams open during pub/sub subscriber
  failures to prevent client reconnect loops.
- **Trivy compliance report parsing**: Updated report parsing logic to read `detailReport.results`
  and accurately evaluate per-control pass/fail statuses.
- **Governance scorecard noise**: Excluded Prometheus `Watchdog` and `InfoInhibitor` synthetic
  meta-alerts from governance scorecard metric counts.

## [1.0.0] - 2026-07-07

First public release of the Narwhal IDP Portal, a Kubernetes Internal Developer Platform
management dashboard built with Next.js 16 and React 19.

### Added
- **Core Dashboard & Service Map**:
  - Live dashboard featuring real-time cluster event timelines, activity feeds, and resource summaries.
  - Interactive service dependency graph integrating Hubble relay L4/L7 eBPF network flows,
    live traffic rates, namespace filtering, node detail drawers, and visual legends.
  - Node inspection views with interactive action-needed accordion filters, system audit panels,
    and capacity metrics.
- **Application Catalog & Workloads**:
  - Application catalog and pod management views supporting streaming container logs scoped by
    `app.kubernetes.io/instance`.
  - Role-default application visibility scope (`my-apps`) with team override capabilities.
- **Security Compliance & Governance**:
  - KISA security control framework checklist (`/compliance`) with sortable tables and Trivy
    vulnerability report integration.
  - Governance dashboard featuring workload distribution analysis, pods missing resource requests,
    RBAC risk analysis, and DORA metrics.
  - On-premises actual cost-basis calculation methodology.
- **Single Sign-On & Access Control**:
  - Keycloak OIDC authentication with automatic login proxy redirection and relative `callbackUrl`
    handling.
  - RP-initiated federated logout (SLO chain) routing through the APISIX gateway (`/apisix/logout`)
    while clearing secure cookies (`__Secure-`, `__Host-`).
  - 4-tier Role-Based Access Control supporting `cluster-admin`, `developer`, `viewer`, and `guest`
    roles across navigation and platform tools.
- **Platform Tool Integration**:
  - Platform tools grid with deep links and zero-click SSO bootstrapping for ArgoCD, Grafana,
    Harbor, Gitea, OpenBao, Velero UI, and Headlamp.
- **Internationalization & Design System**:
  - Dual-language i18n support (English and Korean) with cookie-based locale switching and
    self-hosted Pretendard font for Korean typography.
  - Modern responsive UI built with Next.js 16, React 19, and Tailwind CSS.
- **Container Build & Local Development**:
  - Containerization setup supporting multi-arch Docker builds published to GHCR
    (`ghcr.io/dasomel/narwhal-portal:1.0.0`).
  - In-cluster Kaniko build Job manifest (`deploy/kaniko-build-job.yaml`) for offline clean
    installs.
  - Skaffold development profile configured for live Hot Module Replacement (HMR) and container
    file syncing.

[Unreleased]: https://github.com/dasomel/narwhal/compare/portal/v1.2.2...HEAD
[1.2.2]: https://github.com/dasomel/narwhal/compare/portal/v1.2.1...portal/v1.2.2
[1.2.1]: https://github.com/dasomel/narwhal/compare/portal/v1.2.0...portal/v1.2.1
[1.2.0]: https://github.com/dasomel/narwhal/compare/portal/v1.1.43...portal/v1.2.0
[1.1.43]: https://github.com/dasomel/narwhal/compare/portal/v1.1.42...portal/v1.1.43
[1.1.42]: https://github.com/dasomel/narwhal/compare/portal/v1.1.41...portal/v1.1.42
[1.1.41]: https://github.com/dasomel/narwhal/compare/portal/v1.1.40...portal/v1.1.41
[1.1.40]: https://github.com/dasomel/narwhal/compare/portal/v1.1.39...portal/v1.1.40
[1.1.39]: https://github.com/dasomel/narwhal/compare/portal/v1.1.38...portal/v1.1.39
[1.1.38]: https://github.com/dasomel/narwhal/compare/portal/v1.1.37...portal/v1.1.38
[1.1.37]: https://github.com/dasomel/narwhal/compare/portal/v1.1.36...portal/v1.1.37
[1.1.36]: https://github.com/dasomel/narwhal/compare/portal/v1.1.35...portal/v1.1.36
[1.1.35]: https://github.com/dasomel/narwhal/compare/portal/v1.1.34...portal/v1.1.35
[1.1.34]: https://github.com/dasomel/narwhal/compare/portal/v1.1.33...portal/v1.1.34
[1.1.33]: https://github.com/dasomel/narwhal/compare/portal/v1.1.32...portal/v1.1.33
[1.1.32]: https://github.com/dasomel/narwhal/compare/portal/v1.1.31...portal/v1.1.32
[1.1.31]: https://github.com/dasomel/narwhal/compare/portal/v1.1.30...portal/v1.1.31
[1.1.30]: https://github.com/dasomel/narwhal/compare/portal/v1.1.29...portal/v1.1.30
[1.1.29]: https://github.com/dasomel/narwhal/compare/portal/v1.1.28...portal/v1.1.29
[1.1.28]: https://github.com/dasomel/narwhal/compare/portal/v1.1.27...portal/v1.1.28
[1.1.27]: https://github.com/dasomel/narwhal/compare/portal/v1.1.26...portal/v1.1.27
[1.1.26]: https://github.com/dasomel/narwhal/compare/portal/v1.1.25...portal/v1.1.26
[1.1.25]: https://github.com/dasomel/narwhal/compare/portal/v1.1.24...portal/v1.1.25
[1.1.24]: https://github.com/dasomel/narwhal/compare/portal/v1.1.23...portal/v1.1.24
[1.1.23]: https://github.com/dasomel/narwhal/compare/portal/v1.1.22...portal/v1.1.23
[1.1.22]: https://github.com/dasomel/narwhal/compare/portal/v1.1.21...portal/v1.1.22
[1.1.21]: https://github.com/dasomel/narwhal/compare/portal/v1.1.20...portal/v1.1.21
[1.1.20]: https://github.com/dasomel/narwhal/compare/portal/v1.1.19...portal/v1.1.20
[1.1.19]: https://github.com/dasomel/narwhal/compare/portal/v1.1.18...portal/v1.1.19
[1.1.18]: https://github.com/dasomel/narwhal/compare/portal/v1.1.17...portal/v1.1.18
[1.1.17]: https://github.com/dasomel/narwhal/compare/portal/v1.1.16...portal/v1.1.17
[1.1.16]: https://github.com/dasomel/narwhal/compare/portal/v1.1.15...portal/v1.1.16
[1.1.15]: https://github.com/dasomel/narwhal/compare/portal/v1.1.14...portal/v1.1.15
[1.1.14]: https://github.com/dasomel/narwhal/compare/portal/v1.1.13...portal/v1.1.14
[1.1.13]: https://github.com/dasomel/narwhal/compare/portal/v1.1.12...portal/v1.1.13
[1.1.12]: https://github.com/dasomel/narwhal/compare/portal/v1.1.11...portal/v1.1.12
[1.1.11]: https://github.com/dasomel/narwhal/compare/portal/v1.1.10...portal/v1.1.11
[1.1.10]: https://github.com/dasomel/narwhal/compare/portal/v1.1.9...portal/v1.1.10
[1.1.9]: https://github.com/dasomel/narwhal/compare/portal/v1.1.8...portal/v1.1.9
[1.1.8]: https://github.com/dasomel/narwhal/compare/portal/v1.1.7...portal/v1.1.8
[1.1.7]: https://github.com/dasomel/narwhal/compare/portal/v1.1.6...portal/v1.1.7
[1.1.6]: https://github.com/dasomel/narwhal/compare/portal/v1.1.5...portal/v1.1.6
[1.1.5]: https://github.com/dasomel/narwhal/compare/portal/v1.1.4...portal/v1.1.5
[1.1.4]: https://github.com/dasomel/narwhal/compare/portal/v1.1.3...portal/v1.1.4
[1.1.3]: https://github.com/dasomel/narwhal/compare/portal/v1.1.2...portal/v1.1.3
[1.1.2]: https://github.com/dasomel/narwhal/compare/portal/v1.1.1...portal/v1.1.2
[1.1.1]: https://github.com/dasomel/narwhal/compare/portal/v1.1.0...portal/v1.1.1
[1.1.0]: https://github.com/dasomel/narwhal/releases/tag/portal/v1.1.0
[1.0.17]: https://github.com/dasomel/narwhal-portal/compare/v1.0.16...v1.0.17
[1.0.16]: https://github.com/dasomel/narwhal-portal/compare/v1.0.15...v1.0.16
[1.0.15]: https://github.com/dasomel/narwhal-portal/compare/v1.0.4...v1.0.15
[1.0.4]: https://github.com/dasomel/narwhal-portal/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/dasomel/narwhal-portal/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/dasomel/narwhal-portal/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/dasomel/narwhal-portal/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/dasomel/narwhal-portal/releases/tag/v1.0.0
