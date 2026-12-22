# Change: sign, attest, and gate deployment of Kaniko-built Portal images

- Change class: `D`
- Owner: (unassigned)
- Related issue: narwhal#362 (formerly dasomel/narwhal-portal#23; remaining ACs); narwhal#35 (the
  platform-wide capability this consumes one slice of — this package does NOT attempt #35 in full)
- Status: `Draft`
- Accepted by / date: —

Facts re-checked against main on 2026-12-23.

This is a stand-alone draft proposal kept next to the portal docs, unlike the packages under
`templates/change/<id>/`; scope is not accepted.

## Problem

narwhal#362's first three acceptance criteria are done (dasomel/narwhal-portal#168 and dasomel/narwhal-portal#169): the
Gitea admin password no longer appears in a clone URL, build input images (kaniko executor,
alpine/git) are digest-pinned, and every image maps to one source commit SHA and digest. The
build-evidence criterion is partly done: the record captures source revision, lockfile hash, builder
digests, and image digest, but no SBOM reference or signature.
The evidence record's `sbom` and `signature` fields are explicit — but honest:
`{"status": "not-generated"}` and `{"status": "not-signed"}` (still emitted by
`portal/scripts/kaniko-build.sh` on main).

The remaining five ACs assume a signature/attestation/verification pipeline for the Kaniko path
that does not exist yet:

- narwhal has a `verify-image-signatures` Kyverno `ImageValidatingPolicy`
  (`gitops/resources/kyverno-policies.yaml`). It now holds the real public key and already covers
  the `devtools` namespace where the portal runs. What it still lacks for a gate:
  - `validationActions: [Audit]` — a violation is logged, not blocked;
  - `required: false` on `validationConfigurations` — its effect on an unsigned image under `Enforce`
    is untested. In Audit an in-scope image was reported as `fail` with `no signatures found`
    (2026-11-16, `docs/common/supply-chain-policy.md`);
  - its scope is `ghcr.io/dasomel/narwhal-portal:*` and `@sha256:*` references only
    (`matchImageReferences`, `D-KYVERNO-VERIFY-SCOPE`), so the Kaniko job pod, which runs the
    kaniko executor image, is not matched by it.
- The signing key exists: `scripts/airgap/keys/cosign.pub` is committed and inlined in the policy
  (kept in step by R74/R75c), and the GitHub secrets live on `dasomel/narwhal`
  (`portal/docs/cosign-signing-setup.md` records provisioning on 2026-10-15). Evidence that the
  secrets are in use, since they cannot be read from here: `.github/workflows/portal-docker-publish.yml`
  signs in its `sign` job, and the portal pin traces record `cosign verify --key
  scripts/airgap/keys/cosign.pub` rc=0 for the 1.2.0 and 1.2.1 images
  (`.agents/evals/traces/2026-12-portal-pin-1.2.0.json`, `...-1.2.1.json`).
- In-cluster verification works in Audit mode: on 2026-12-23 the local single-node cluster (Kyverno
  1.20.0) reported `verify-image-signatures` `pass` in the PolicyReport of the running portal 1.2.1
  pod, and the admission controller log shows both the cosign signature and the `sbom` attestation
  being checked for that digest. The earlier failures (`no signatures found`, then
  `no matching attestations`) were narwhal#684, closed 2026-11-19;
  `docs/common/supply-chain-policy.md` still describes the older state. Rejection of an unsigned
  image has not been tested, because the policy is Audit.
- The Kaniko in-cluster build path (`portal/scripts/kaniko-build.sh`,
  `portal/deploy/kaniko-build-job.yaml`) has no SBOM generation and no signing step at all —
  distinct from the GitHub Actions release path, which already signs
  (`portal-docker-publish.yml`).
- A rollback surface exists: `portal/src/components/catalog/service-actions.tsx` calls
  `/api/catalog/[name]/rollback`, which calls `rollbackArgoApp` (`portal/src/lib/argocd.ts`) with an
  Argo CD history ID. What is missing is selecting a prior image by digest from build evidence.
  The UI posts `{historyId}` while the route reads `{id}` (read from source, not exercised live),
  so whether the UI path works needs checking.

## Intent

Close narwhal#362's remaining five ACs for the Kaniko-built image specifically, using the
key-management model narwhal#35 already designed (static public key / trusted x509 CA, chosen for
air-gap compatibility — `docs/common/supply-chain-policy.md` §6) and the GitHub Actions path
already implements — without attempting narwhal#35's full platform-wide rollout (every
image-producing pipeline, not just the portal's).

## Scope

- In scope: SBOM generation and Cosign signing for images the Kaniko job builds; flipping the
  existing portal-only policy to `Enforce` with `required: true`; selecting a known-good digest in
  the existing Argo CD rollback path instead of only a history ID; extending
  `scripts/airgap/10-verify-image-signatures.sh` so offline verification really runs
  `cosign verify`, with evidence.
- Affected users/systems: `portal/scripts/kaniko-build.sh`, `portal/deploy/kaniko-build-job.yaml`;
  `gitops/resources/kyverno-policies.yaml`, `scripts/airgap/10-verify-image-signatures.sh`,
  `scripts/test/lib/check-kyverno-signed-image-policy.py`; the existing rollback surface
  (`portal/src/components/catalog/service-actions.tsx`, `portal/src/lib/argocd.ts`).

## Non-goals

- narwhal#35 in full: signing every other component's image, a general SBOM→vulnerability→policy
  closed loop (narwhal#102), or moving off static-key verification.
- Generating or rotating the signing keypair or the GitHub secrets that hold it — per
  `portal/docs/cosign-signing-setup.md`, that is a human action, never scripted or run by an
  agent/CI. The key already exists; rotation is out of scope here.
- Changing the GitHub Actions release path's existing signing (`portal-docker-publish.yml`) — it
  already works; this package only extends the same model to the Kaniko path.
- Any change to `restrict-image-registries` or the other unrelated Kyverno policies in the same
  file.

## Requirements

- `REQ-001` — the Kaniko build job generates an SBOM (CycloneDX, matching the attestation
  predicate type the existing policy already expects) for the image it produces.
- `REQ-002` — the Kaniko build job signs the resulting image and attests the SBOM with Cosign,
  using the same static-key model as the GitHub Actions path (not a second, divergent key-custody
  design).
- `REQ-003` — narwhal's `verify-image-signatures` policy, which already carries the real public key
  and covers the portal's namespace, moves from `Audit` / `required: false` to `Enforce` /
  `required: true` for the portal image references only.
- `REQ-004` — the deployment gate rejects an unsigned or tampered image for the portal's own
  workload specifically; the Kaniko build job pod itself remains exempt (it produces an image, it
  doesn't run one).
- `REQ-005` — build evidence's `sbom` and `signature` fields (narwhal#362 AC, dasomel/narwhal-portal#169) carry real
  references/status once generated, instead of the current honest `not-generated`/`not-signed`.
- `REQ-006` — an operator can select a prior known-good image digest for rollback (the existing
  rollback selects an Argo CD history ID) instead of relying on `latest` or the current tag.
- `REQ-007` — `scripts/airgap/10-verify-image-signatures.sh` is extended to run `cosign verify`
  (today it never does), and then succeeds against the real key and a signed portal image, using
  only imported trust material (no Rekor/Fulcio reachability).

## Acceptance scenarios

### `AC-001` — Kaniko-built image carries a real signature and SBOM attestation

- Covers: `REQ-001`, `REQ-002`, `REQ-005`
- Given the existing key (`scripts/airgap/keys/cosign.pub`, inlined in the policy) and the signing
  secrets used by `portal-docker-publish.yml`
- When the Kaniko job builds and pushes an image
- Then `cosign verify` against the real public key succeeds for that image, `cosign verify-attestation --type cyclonedx` succeeds, and the build-evidence record's `sbom`/`signature` fields
  reference the real artifacts, not `not-generated`/`not-signed`

### `AC-002` — the portal's own pod is verified; the Kaniko build job pod is not blocked by its own check

- Covers: `REQ-003`, `REQ-004`
- Given the `verify-image-signatures` policy is in `Enforce` with `required: true` for the portal
  image references
- When the portal deployment rolls out a signed, attested image
- Then admission succeeds; when it is given an unsigned or re-tagged/tampered image, admission is
  rejected — and the Kaniko build job's own pod (which never carries a pre-existing signature,
  since it's what produces the signature) is unaffected by this rule

### `AC-003` — rollback selects a known-good digest

- Covers: `REQ-006`
- Given a prior build's evidence record with a valid, previously-verified image digest
- When an operator initiates rollback
- Then the deployment is updated to that specific digest (`image@sha256:...`), not `latest` or a
  mutable tag, and the resulting pod passes the same signature/attestation admission check

### `AC-004` — offline verification succeeds with no live Rekor/Fulcio reachability

- Covers: `REQ-007`
- Given an air-gapped bundle carrying the real public key (`scripts/airgap/keys/cosign.pub`)
- When the extended `10-verify-image-signatures.sh` runs against a signed portal image with network egress
  blocked except the bundle/registry
- Then verification succeeds using only the imported key — no external transparency-log call

## Architecture and decisions

- Relevant ADR/design links: `docs/common/supply-chain-policy.md` §6 (narwhal) already made the
  keyless-vs-static-key decision (static key, for air-gap) — this package inherits it rather than
  re-deciding it.
- ADR threshold result: `not required` for the signing-model choice (already decided in §6);
  `flag` for scoping `Enforce` / `required: true` — small enough it may not need a formal ADR, but
  the reviewer should confirm.
- Alternatives and important trade-offs:
  - **Where SBOM generation runs**: inside the Kaniko job pod (adds a container/step to
    `portal/deploy/kaniko-build-job.yaml`, keeps everything in one place) vs. a separate post-build Job
    triggered after Kaniko succeeds (smaller blast radius per pod, but adds a second Job to
    coordinate and a window where the pushed image is unsigned). Leaning toward inside the Kaniko
    job's pipeline: build, SBOM, then sign in one place. The GitHub Actions path does the same steps
    in separate `build`, `sbom` and `sign` jobs, with the same static key.
  - **Signature required for which workloads**: setting `required: true` cluster-wide (not just
    for the portal) is explicitly narwhal#35's job, not this package's — scoping `required: true`
    to just the portal image references (the policy's existing `matchImageReferences`) avoids
    accidentally enforcing unsigned-image rejection for every other unsigned component in the
    cluster before #35 is ready for them.

## Change impact

| Area | Impact / evidence needed |
|---|---|
| Source / API / command | `portal/scripts/kaniko-build.sh`, `portal/deploy/kaniko-build-job.yaml` (SBOM + sign steps); rollback by digest in the existing rollback path |
| Dependencies / lockfiles | Kaniko job image needs `cosign` and an SBOM generator (e.g. `syft`) available — likely a new init/sidecar container with a pinned, digest-referenced image, following the existing kaniko-executor/alpine-git pinning convention (narwhal#254/#261) |
| Runtime / toolchain | New signing/attestation step adds build-job wall-clock time; needs a timeout budget check against `JOB_TIMEOUT` (`portal/scripts/kaniko-build.sh`) |
| CI / CD | `scripts/test/lib/check-kyverno-signed-image-policy.py` (R74/R75 family) already compares the inlined key with `scripts/airgap/keys/cosign.pub` (R75c) and rejects changes to `Enforce`, `required`, the image scope, the `devtools` coverage and the digest settings (R75e–i) — those checks must be updated deliberately when the policy flips |
| Release / packaging | GitHub Actions release signing (`portal-docker-publish.yml`) is unaffected — this only extends the same model to the Kaniko path |
| Generated output | Build-evidence JSON schema (dasomel/narwhal-portal#169) gains real `sbom`/`signature` values; consumers of the "not-generated"/"not-signed" literal strings (if any exist — grep before assuming none do) need updating |
| Security / supply chain | This *is* the security change. The private key never enters this repo's automation — CI/agent-run steps only ever use the public key or a securely-injected signing credential the human already provisioned, matching the GitHub Actions path's existing `COSIGN_PRIVATE_KEY`/`COSIGN_PASSWORD` secret pattern |
| Offline / air-gap | `scripts/airgap/10-verify-image-signatures.sh` must first be extended to run `cosign verify` (today it checks `sbom.cdx.json` presence and manifest line counts only); the key path is `scripts/airgap/keys/cosign.pub` |
| Documentation / operations | `docs/common/supply-chain-policy.md` gains a note that the portal is the first Enforce-mode consumer of the design in §6 |
| Portfolio / downstream repositories | narwhal#362 and narwhal#35 both get a progress comment linking this package once accepted |

## Verification plan

| Acceptance ID | Verification method | Environment | Expected evidence |
|---|---|---|---|
| `AC-001` | Live build via the Kaniko job against a real cluster with the real key present | Live cluster (the local Vagrant cluster, single-node) | `cosign verify` / `verify-attestation` output; build-evidence JSON diff |
| `AC-002` | Live admission test: deploy the portal with a signed image (succeeds), then attempt an unsigned/re-tagged image (rejected); confirm the Kaniko job pod itself still schedules | Live cluster | `kubectl describe` admission events for both cases |
| `AC-003` | Live rollback exercise to a specific prior digest, confirm the resulting pod's running image digest matches (including whether the UI request shape reaches the route) | Live cluster | `kubectl get pod -o jsonpath` image digest before/after |
| `AC-004` | Airgap-isolated node per `scripts/test/airgap-isolate-kakao.sh`-style network block, run the extended `10-verify-image-signatures.sh` | Live cluster, network path blocked except bundle/registry | Script PASS output with a REJECT-not-DROP egress test confirming no external call was attempted |

Every AC here needs live-cluster evidence, not static/unit proof alone — this repo's own lessons
(narwhal#251's RBAC gaps, narwhal#261's skopeo rejection, dasomel/narwhal-portal#178's outage-recovery gaps) show a
green static suite has repeatedly missed exactly this class of defect on security/admission paths.

## Rollout, rollback and recovery

- Rollout sequence, in order (each step blocks the next):
  1. Done: the keypair exists and `scripts/airgap/keys/cosign.pub` is committed and inlined in the
     policy; the signing secrets exist on `dasomel/narwhal` (provisioned 2026-10-15 per
     `portal/docs/cosign-signing-setup.md`; secret values cannot be read here, use is evidenced by
     the portal 1.2.0/1.2.1 pin traces above).
  2. Done: the real key is wired into `gitops/resources/kyverno-policies.yaml`, still `Audit` /
     `required: false`.
  3. Add SBOM generation + signing to the Kaniko job (portal PR) — the image is now really signed,
     policy still Audit, so nothing is at risk yet.
  4. Flip the existing portal-only policy to `Enforce` / `required: true` (narwhal PR) — the first
     point anything can actually be blocked. Test the rejection of an unsigned portal image first
     (verification itself passed in Audit on 2026-12-23).
  5. Digest selection in the existing rollback path (portal PR).
  6. Extend `scripts/airgap/10-verify-image-signatures.sh` to run `cosign verify` and confirm the
     bundle carries the key (narwhal PR).
- Rollback trigger and procedure: if step 4's admission failures cause a portal outage, revert only
  step 4 (drop back to `Audit` / `required: false`) — the earlier steps (real key
  present, image actually signed) stay in place and are not the risk.
- Data/configuration recovery: none beyond standard GitOps revert; no data-plane state involved.
- Compatibility or migration obligations: any existing running portal image predating step 3 has no
  signature — step 4 must not be flipped until at least one freshly-built, signed image has
  successfully deployed, or the very next admission event after Enforce is a self-inflicted outage.

## Evidence and durable synchronization

- Evidence location/format: `.agents/evals/traces/` for the Kaniko job and policy changes (check
  `.agents/evals/risk-policy.json` at implementation time); build-evidence JSON already exists as
  the durable per-build record (dasomel/narwhal-portal#169).
- Tests or checks that become durable regression controls: keep
  `scripts/test/lib/check-kyverno-signed-image-policy.py` in step with the policy flip; a test
  asserting the Kaniko job manifest includes the sign/SBOM steps (matching the style of the
  existing digest-pin checks from narwhal#254/#261, e.g.
  `scripts/test/check-kaniko-tag-portal-contract.sh`).
- Documentation to update: `docs/common/supply-chain-policy.md`,
  `portal/docs/cosign-signing-setup.md`, and the lessons-log of the area touched
  (`docs/common/lessons-log.md` or `portal/docs/lessons-log.md`) once real defects surface.
- ADR/evidence/portfolio records to update: comment on narwhal#362 and narwhal#35 once accepted
  and again once each rollout step lands.

## Review record

- Accepted scope/requirements: *(pending — Draft; needs explicit acceptance before implementation
  per this repo's and narwhal's Class D workflow)*
- Material changes after acceptance and re-review: —
- Open questions or blockers:
  - The signing key and secrets are no longer a blocker (see Rollout steps 1-2). In-cluster
    verification passed in Audit on 2026-12-23; what is untested before `Enforce` is that an
    unsigned or wrongly signed portal image is rejected.
  - Rollback exists by Argo CD history ID (`service-actions.tsx`, `rollbackArgoApp`); only selection
    by digest is missing. The UI posts `{historyId}` while the route reads `{id}` — confirm which
    is intended.
  - The policy matches only `ghcr.io/dasomel/narwhal-portal` references while the Kaniko job builds
    for the in-cluster Harbor registry (`HARBOR_HOST` in `portal/scripts/kaniko-build.sh`); whether
    a Kaniko-built image is in the policy's scope at all is not established.
  - Should the SBOM/sign step be a container added to the existing Kaniko Job, or a distinct
    follow-up Job — affects `JOB_TIMEOUT` budget and failure-isolation (a signing failure
    shouldn't be indistinguishable from a build failure in logs/evidence).
