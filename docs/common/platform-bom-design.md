# Platform BOM design: one pinned version set per release

English | [한국어](platform-bom-design-ko.md)

Status: design proposal (docs only). Only P2-1 (#1092) is implemented; the schema v2, the BOM generator and the release script are not, and no schema, script or generated file changes with this document. The owner decisions of 2026-12-18 (section 9, Decision 1 to Decision 8) and of 2026-12-20 (section 10, Decision 9 to Decision 17) are fixed inputs and are referenced by number.

Goal: pin the whole platform version set per release as YAML, with per-component compatibility and security-fix facts, and generate the compatibility matrix from it.

## 1. Problem

Versions and compatibility facts live in five hand-maintained places, plus a sixth that does not exist.

| Source | What it holds | Gap |
|---|---|---|
| [`VERSIONS.md`](../../VERSIONS.md) | about 63 component rows (pins, chart versions, digests) | generated from `versions/*.yaml` since P2-1 (#1092, merged 2026-12-19); the 57 imported manifests have `sinks: []`, so they are not authoritative until promoted |
| `versions/*.yaml` ([version-manifest.md](version-manifest.md)) | authoritative value plus `sinks` | 64 manifests on main: 7 authoritative with sinks (`helm`, `cilium-cli`, `hubble-cli`, `csi-driver-nfs`, `valkey`, `kubernetes`, `platform`) and 57 imported with `sinks: []`; the `VERSIONS.md` tables are generated from them (P2-1) |
| [`compatibility-matrix.json`](compatibility-matrix.json) | `supportedRows` (3 components per Kubernetes minor: cilium, csi-driver-nfs, istio), `pinned`, `releaseDates`, `coolingExceptions`, `supportPolicy` | read by `scripts/ops/upgrade-k8s.sh`; covers 3 components only |
| [`compatibility-matrix.md`](compatibility-matrix.md) and [`-ko.md`](compatibility-matrix-ko.md) | 84 hand-written table rows with upstream support and Narwhal status | free text; two languages kept in sync by hand; observations have no machine-readable home |
| `scripts/airgap/images.txt`, `image-digests.tsv`, Argo CD templates | image refs and digests | a third and fourth copy of the same pins, checked only by per-file checks |
| platform release BOM | the full version set of one release | **does not exist**: a release is a git tag, not a pinned set |

Related gaps:

- [`upgrade-waves.json`](upgrade-waves.json) models 21 components; 45 more sit in `NOT_YET_MODELLED`. A matrix generated from modelled components would silently omit them.
- Security facts (fixed-in versions, advisories, accepted risk) are not stored anywhere. A reviewer cannot tell from the repo whether a pinned version was checked against known advisories, when, or why a vulnerable pin was kept.
- The cluster's Trivy `VulnerabilityReport` objects are not a substitute: the audit found about two dozen reports (23 on 2026-12-18), many for old image versions of a component that has since been upgraded. They describe what once ran, not what the release pins.

## 2. Principles

1. **Three axes, never merged.** A single "compatible" column mixes claims with different owners and different evidence. Each fact carries its axis:

   | Axis | Owner | Required evidence |
   |---|---|---|
   | `declared` | upstream | source URL and `asOf` date |
   | `tested` | Narwhal | evidence reference (trace id or event id) and topology (`single`, `3+3`, fresh install or upgrade) |
   | `requires` | Narwhal policy | reason (what breaks otherwise); a constraint Narwhal imposes, not an upstream claim |

2. **`live-ok` needs an evidence file.** A `tested` entry with status `live-ok` is refused by the validator unless `evidence` points to an existing file or trace event. Static results use `tested-static` (vocabulary already defined in the matrix status table).
3. **Untested stays untested.** Absence of a `tested` entry renders as `untested`. An upstream listing never upgrades a cell to tested.
4. **Facts are data, prose is a field.** Hand-written observation notes are kept as a `notes:` field per component or row and appended by the generator. Notes live in the manifest, not in free text outside it.
5. **Immutable releases, mutable head.** (Decision 3, Decision 7) `versions/*.yaml` is the live head and changes freely. A release BOM is written once at release time and never edited.
6. **Security decisions are explicit.** (Decision 5) Security facts are recorded automatically; the decision to pin or bump after a review is an owner-approved manifest entry, never an automatic action.
7. **Staged merge into one source.** The portal keeps reading the generated JSON. The generator emits that JSON from the manifests at the end of P2, so the portal needs no change.

## 3. Data model

### 3.1 Component manifest additions

The existing `versions/<name>.yaml` keeps its keys (`schema`, `name`, `kind`, `version`, `sinks`). All manifests move to `narwhal.versions/v2` at once, with no v1/v2 coexistence (Decision 1); the new keys are optional per component.

The manifest `schema: narwhal.versions/v2` is unrelated to `schemaVersion: 2` in [`compatibility-matrix.json`](compatibility-matrix.json), which `scripts/ops/upgrade-k8s.sh` reads and which stays at 2. The JSON becomes a generated artifact in P2-4, but its shape does not change (P2-4 verifies byte equality for the `upgrade-k8s.sh` inputs).

Example for a modelled component, with illustrative values:

```yaml
schema: narwhal.versions/v2
name: cilium
kind: helm-chart
version: "1.20.5"
chart: {name: cilium, repo: https://helm.cilium.io, version: "1.20.5"}
images:
  - ref: quay.io/cilium/cilium:v{version}
    digest: sha256:<index digest>
compat:
  declared:                      # upstream claims; one entry per Kubernetes minor
    - k8s: "1.36"
      status: supported          # supported | tested-upstream | not-listed
      source: https://docs.cilium.io/en/stable/network/kubernetes/compatibility/
      asOf: 2026-12-14
    - k8s: "1.37"
      status: not-listed
      source: https://docs.cilium.io/en/stable/network/kubernetes/compatibility/
      asOf: 2026-12-14
  tested:                        # Narwhal runs; absent means untested
    - k8s: "1.36"
      status: live-ok            # live-ok | tested-static
      topology: single
      evidence: .agents/evals/traces/<trace>.json#<event id>
      on: 2026-12-14
  requires:                      # Narwhal policy
    - component: kubernetes
      range: ">=1.36"
      reason: <what breaks otherwise>
security:
  advisories:
    - id: GHSA-xxxx-xxxx-xxxx    # or CVE-...
      fixedIn: "1.20.6"
      affects: "<1.20.6"
      checkedAt: 2026-12-18
      severity: high             # critical | high | medium | low
      source: https://github.com/advisories/GHSA-xxxx-xxxx-xxxx
  minSafe: "1.20.6"              # lowest version with no unresolved high/critical advisory
  decision:                      # list keyed by advisory id; owner-approved, see section 5
    - advisory: GHSA-xxxx-xxxx-xxxx
      action: pin                # pin | bump | accept
      reason: <why>
      decidedOn: 2026-12-18
      expires: 2027-03-18        # required for pin and accept (default decidedOn + 90 days)
      approvedBy: owner
notes:
  - date: 2026-12-14
    text: <hand-written observation; the generator appends it to the matrix row>
```

Field rules:

| Field | Rule |
|---|---|
| `compat.declared[]` | `source` is a URL and `asOf` an ISO date; both required. The generator warns when `asOf` is older than 90 days (section 5). |
| `compat.tested[]` | `evidence` must resolve to a file in the repo (a trace id, event or runbook). `live-ok` without it is a validation error. `topology` is required. |
| `compat.requires[]` | `reason` required. Enforced by the upgrade gates that already read policy, not by upstream claims. |
| `security.advisories[]` | `id`, `fixedIn`, `affects`, `severity`, `checkedAt`, `source` all required. `severity` is `critical`, `high`, `medium` or `low`. `fixedIn` may be `none` while upstream has no fix (section 5, step 4). |
| `security.minSafe` | Derived hint, checked against `advisories`; a manifest `version` below it needs a `decision` entry for each advisory that raised it. |
| `security.decision[]` | One entry per advisory, keyed by `advisory` (an `id` in `security.advisories`). `advisory`, `action` (`pin`, `bump` or `accept`), `reason`, `decidedOn`, `approvedBy` required; `expires` (ISO date) is required for `pin` and `accept` (default `decidedOn` + 90 days) and an expired entry counts as no decision. A decision covers only the advisory it names, so an old entry never unblocks a later advisory. Never written by a script. |
| `notes[]` | `date` and `text`; appended in order to the generated row. Korean text goes in `text_ko` (optional). |

Only components in `upgrade-waves.json` `components` (21) get `compat` data first (section 6, P2-4). P2-4 migrates ALL manifests to v2 in one PR: 64 manifests in total (7 on main before P2-1 + 57 added by P2-1, merged as #1092). Components without compat data carry `compat: {declared: none}` explicitly and stay in `NOT_YET_MODELLED` until they are modelled. After that PR the checker rejects v1.

### 3.2 Platform release BOM

One file per release, `releases/vX.Y.Z.yaml`, generated at release time by the release script and immutable afterwards (Decision 3, Decision 7). `versions/platform.yaml` stays the live head and keeps the `release` field.

```yaml
schema: narwhal.bom/v1
release: v1.6.0                       # illustrative
generatedFrom: <git sha of the release commit>
generatedAt: 2026-12-18
kubernetes:
  default: "1.38.0"
  supportedMinors: ["1.35", "1.36", "1.37", "1.38"]
conformance:                          # copied from the `conformance` block of versions/kubernetes.yaml (3.3, Decision 4)
  kubernetes: "1.38.0"
  sonobuoy:
    version: <version>
    sha256: {darwin_arm64: <sha256>, darwin_amd64: <sha256>, linux_arm64: <sha256>, linux_amd64: <sha256>}
  image: registry.k8s.io/conformance:v1.38.0@sha256:<index digest>
  testCount: <integer>
  submissionDir: v1.38/narwhal
components:
  - name: cilium
    version: "1.20.5"
    chart: {name: cilium, version: "1.20.5"}
    images:
      - ref: quay.io/cilium/cilium:v1.20.5
        digest: sha256:<index digest>
    compat: {tested: [{k8s: "1.36", status: live-ok, evidence: <ref>}]}
    security: {minSafe: "1.20.6", decision: [{advisory: GHSA-xxxx-xxxx-xxxx, action: pin, decidedOn: 2026-12-18, expires: 2027-03-18}]}
  - name: narwhal-portal               # Decision 2: the portal release is a component
    version: "<X.Y.Z of git tag portal/vX.Y.Z>"
    images:
      - ref: ghcr.io/dasomel/narwhal-portal:<X.Y.Z>
        digest: sha256:<index digest>
  # ... one entry per component
upgradeFrom:                          # supported upgrade edges into this release
  - from: v1.5.0
    verified: <evidence ref or "untested">
```

Rules:

- The BOM is a flattened, resolved copy: versions, digests, and the `compat`/`security` facts as they stood at release time. It does not reference the head manifests, so later edits to `versions/` cannot change it.
- A check refuses any commit that modifies an existing `releases/*.yaml` (the file may only be added).
- `upgradeFrom` records the edges Narwhal verified; an unverified edge is written as `untested`, not omitted.
- Image digests are index digests, consistent with `image-digests.tsv` pins.

### 3.3 Relation to `versions/kubernetes.yaml` and the CNCF pin file

- `versions/kubernetes.yaml` already holds the per-minor patch and kubeadm image digests; the BOM copies `kubernetes.default` and `supportedMinors` from `versions/platform.yaml` and does not restate patches.
- The CNCF pin file `scripts/test/conformance/pinned-versions.env` and its check R496 are on main (PR #1088, merged). Per Decision 4 the conformance data (Kubernetes version, Sonobuoy version and sha256 per platform, conformance image digest, test count, submission dir) moves into a head manifest: a `conformance` block in `versions/kubernetes.yaml`, imported once from the current `.env` in P2-5. The BOM copies that block into its `conformance:` section at release time, like every other fact. The `.env` file becomes a **generated artifact** derived from the head manifest block, not from the BOM (the BOM exists only at release time, the runner needs the file at head); the runner keeps reading the same file, and a hand-edited `.env` is rejected by the generation check. Its constant keys (`RUN_MODE`, `PHASE1_NAMESPACES`) are emitted unchanged. R496 then asserts `K8S_VERSION` equals `versions/kubernetes.yaml` and the other derived values equal the manifest block, instead of checking two hand-edited sources.
- `kubernetes.supportedMinors` in the BOM is the join key for the matrix: one matrix column per supported minor.

## 4. Generated outputs and drift gates

Everything below is generated from `versions/*.yaml` (head) or `releases/*.yaml` (history). Hand edits to a generated region fail a check.

| Output | Generated from | Consumer | Gate |
|---|---|---|---|
| `VERSIONS.md` tables | `versions/*.yaml` | humans, `check-version-consistency.sh` | R489 gen check (P2-1, on main); R497 coverage check (on main) |
| `compatibility-matrix.md` and `-ko.md` | `compat`, `notes`, `security` of each component | humans | gen check, same style as R489 (P2-4) |
| `compatibility-matrix.json` | `compat.requires`/`declared` ranges, `platform.yaml` | `scripts/ops/upgrade-k8s.sh` | gen check plus the existing matrix and pin checks |
| `scripts/airgap/images.txt`, `image-digests.tsv` | `images[]` of every manifest | air-gap bundle scripts | gen check (P2-3); byte-sorted body since P2-0b |
| `releases/vX.Y.Z.yaml` | head manifests, generated and committed by the release script | humans, auditors, release workflow | release workflow status check: the file exists and equals a regeneration from the manifests at the tagged commit (Decision 3, P2-5) |
| `scripts/test/conformance/pinned-versions.env` | `conformance` block of `versions/kubernetes.yaml` (head manifest) | `run-conformance.sh`, R496 | generation check rejects a hand-edited file; R496 checks the values against the manifest block (Decision 4, P2-5) |
| portal `oss-versions` JSON | manifests | portal (unchanged) (Decision 2) | `portal/scripts/gen-oss-versions.mjs --check` stays; generator replaces its input (P2-5) |
| SBOM / VEX (optional) | `security.advisories`, `decision[]` | scanners, auditors | OpenVEX or CycloneDX VEX validity; optional (P2-5) |

Checks that keep the data honest:

| Check | State | Role |
|---|---|---|
| R488 | on main | each manifest `sinks` still carry the authoritative value; no leftover old pin ([version-manifest.md](version-manifest.md)) |
| R489 | on main (P2-1, #1092) | VERSIONS.md regions equal the generator output; `manifest.py resolve` regenerates after a merge conflict |
| R492 | planned in [version-manifest.md](version-manifest.md) | a further generator check named there; scope to be confirmed when it lands |
| R496 | on main (PR #1088) | CNCF pin file consistency; to be switched from two hand-edited sources to the `conformance` block of `versions/kubernetes.yaml` (Decision 4, P2-5) |
| R497 | on main (PR #1089) | every pinned version is stated in VERSIONS.md or sits in the reasoned allow-list |
| new, proposed | this design | schema validation of `compat`/`security`; `live-ok` requires evidence; releases immutable; advisory freshness warning and block; v1 manifests rejected after P2-4 |

Generator rules:

- Output is deterministic (sorted keys, `LC_ALL=C` ordering), so a no-op run produces no diff.
- Generated regions are fenced by markers; everything outside them stays hand-written.
- Notes are appended after the generated cells of their row, in `date` order.

### 4.1 Generated matrix and the marker regions

`VERSIONS.md` already uses `<!-- versions:begin table=... -->` regions. The matrix files use the same fence syntax with new marker ids:

- The matrix pin tables of `compatibility-matrix.md` and `-ko.md` become generated regions. The observation prose stays outside the markers as hand-written text.
- Per-row `notes:` data from the manifests is rendered into a `Notes` column of the generated table (`text_ko` in the Korean file).
- Components without manifests keep hand-written rows outside the markers until they are modelled. The maintainers own those rows; the `NOT_YET_MODELLED` ratchet in [`upgrade-waves.json`](upgrade-waves.json) tracks which components are still unmodelled.

## 5. Security workflow

```text
scan -> record facts -> owner decision -> gate -> freshness
```

1. **Scan the pinned artifact, not the cluster.** Run Trivy against each pinned image digest from the BOM (`image@sha256:...`), and query osv.dev and GitHub Security Advisories for the upstream package and chart. Scanning by digest makes the result reproducible and tied to the release.
   - Cluster `VulnerabilityReport` objects are **not acceptable evidence**: the about two dozen reports found (23 on 2026-12-18) are stale and many describe old image versions.
2. **Record facts.** A script (not an agent's judgement) writes `security.advisories[]` with `id`, `severity`, `fixedIn`, `affects`, `checkedAt`, `source`, and recomputes `minSafe`. It never writes `security.decision[]` and recording a fact never changes a pin.
3. **Owner decision.** (Decision 5) For any advisory affecting the pinned version, the owner decides `pin`, `bump` or `accept` and the decision is committed as an entry of `security.decision[]` that names the advisory (`advisory`, `action`, `reason`, `decidedOn`, `expires`). A bump is then an ordinary upgrade (narwhal-version-upgrade skill); `accept` keeps the vulnerable version and states why; both `accept` and `pin` carry an `expires` date (default 90 days after `decidedOn`), and an expired entry counts as no decision. No automation bumps or accepts.
4. **Release gate.** A critical or high advisory with an existing `fixedIn` greater than the pinned version blocks the release unless a non-expired `security.decision[]` entry names that advisory id. A decision for one advisory never covers another. Medium and low warn only. When there is no upstream fix (`fixedIn: none`), a critical or high advisory does not block by itself but still REQUIRES a non-expired decision entry for that advisory id (`accept` or `pin`, each with `expires`) before a BOM can be generated, so it cannot pass silently.
5. **Freshness, per axis (Decision 6).** `compat.declared[].asOf` warns after 90 days. `security.advisories[].checkedAt` warns after 30 days and blocks BOM generation after 60 days: a BOM is NOT generated when any `checkedAt` is older than 60 days.

## 6. Phased plan

Each phase is its own PR with the usual static checks and a trace; none contacts a cluster except where stated.

| Phase | What changes | How verified | Rollback |
|---|---|---|---|
| **P2-1** VERSIONS.md generation | `VERSIONS.md` rows imported as manifests and the file generated (**merged as #1092 on 2026-12-19, no-op proven**; the 57 imported manifests still have `sinks: []`, so they are not authoritative until promoted) | no-op generation produces zero diff; R489 and its mutation check; full `make test` after a re-merge with main | revert the PR; `VERSIONS.md` is plain text again |
| **P2-3** images and digests | `images.txt` and `image-digests.tsv` generated from `images[]` | generated output byte-equals the current files; R114, R116 and R461 and the air-gap unit tests pass | revert; the files are committed, so the air-gap bundle is unaffected |
| **P2-4** compat schema and matrix | schema v2 (`compat`, `security`, `notes`) for ALL manifests in one PR (64 manifests in total: 7 on main before P2-1 + 57 added by P2-1, merged as #1092; `compat: {declared: none}` where there is no compat data; the checker rejects v1 afterwards, Decision 1); the matrix md, ko and json generated, starting with the Kubernetes minors x the 21 modelled components, pin tables as generated regions (4.1); the existing 84 rows are imported into `notes` and `compat.declared` | generated JSON byte-equals current for `upgrade-k8s.sh` inputs; the matrix status-table checks pass; mutation tests for `live-ok` without evidence | revert; matrix files are committed and `upgrade-k8s.sh` reads the same JSON |
| **P2-5** BOM and audit | BOM generator run by the release script, which commits `releases/vX.Y.Z.yaml`, plus a release workflow status check that the file exists and equals a regeneration from the manifests at the tagged commit (Decision 3); the portal release (`portal/vX.Y.Z`, image digest of `ghcr.io/dasomel/narwhal-portal`) as a BOM component (Decision 2); the `conformance` block imported once from the current `pinned-versions.env` into `versions/kubernetes.yaml`, `pinned-versions.env` generated from that head block (a hand-edited file fails the generation check), the BOM copying the block at release time, and R496 checking against the manifest instead of two hand-edited sources (Decision 4); live cluster audit script (running images vs BOM, read-only); portal JSON generated from manifests; optional VEX output | BOM of the current release compared with `VERSIONS.md`; audit run on the local cluster reports drift as findings only; `gen-oss-versions.mjs --check` unchanged | revert generator PR; released BOM files stay as history; the portal keeps its committed JSON |

P2-2 is not defined in this design. The audit script (P2-5) is the only step that needs a cluster, and only for read access.

## 7. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Schema bloat across about 63 components | model only the 21 `upgrade-waves.json` components first; every other component migrates to v2 with an explicit `compat: {declared: none}`; fields are optional |
| Declared facts go stale | `asOf` and `checkedAt` warnings; periodic audit; the matrix shows the age next to each declared cell |
| Manifest drifts from the live cluster | P2-5 audit compares running images with the BOM; drift is a finding, not an automatic fix |
| Generated-file merge conflicts between parallel PRs | `python3 scripts/versions/manifest.py resolve` regenerates fenced regions and refuses hand-merge cases; generated files are never merged by hand |
| Evidence honesty (a `live-ok` claim without a run) | `live-ok` requires an existing evidence file; the validator has a mutation test; independent review checks the cited event |
| Security decision recorded without owner approval | `security.decision[].approvedBy` is required and changes to it appear in `versions/**`, which is a high-risk path in `.agents/evals/risk-policy.json` and needs a trace |
| Notes lose context when moved into the manifest | the import keeps each note with its original date; the Korean twin is a `text_ko` field |
| Immutable BOM contains a wrong fact | a wrong BOM is corrected by a new patch release only; the BOM file is never edited (Decision 7) |

## 8. Prior art

| Project | Idea reused |
|---|---|
| Kubernetes `build/dependencies.yaml` | one file lists each dependency with version and the files that must carry it; Narwhal `sinks` follow the same model |
| Talos | a release pins a coherent component set; compatibility is stated per release |
| OpenShift release payload | an immutable payload lists every component image by digest; upgrade edges are explicit graph data (`upgradeFrom`) |
| VMware Tanzu BOM | a per-release BOM file with component versions and image refs |
| Helmfile lock (`helmfile.lock`) | resolved chart versions and digests committed beside the intent |
| OpenVEX, CycloneDX VEX | machine-readable "affected / not affected / fixed" statements per product; target format for the optional VEX output |

These are references for the shape of the design; their behaviour was not re-verified for this document.

## 9. Decisions of the owner (2026-12-18)

The open questions of the first draft were answered on 2026-12-18. They are fixed inputs for the implementation.

1. **Schema:** all manifests move to `narwhal.versions/v2` at once (no v1/v2 coexistence); P2-4 migrates the whole set in one PR and the checker rejects v1 afterwards.
2. **Portal tags are part of the BOM:** the BOM includes the portal release (`portal/vX.Y.Z`, image digest) as a component.
3. **BOM generation:** the release script generates and commits `releases/vX.Y.Z.yaml`; the release workflow gets a status check that the file exists and matches the manifests at the tagged commit.
4. **CNCF pin (recommended and adopted):** `scripts/test/conformance/pinned-versions.env` stays the runner-readable file but becomes a generated artifact derived from a `conformance` block in the head manifest `versions/kubernetes.yaml` (imported once from the current file in P2-5); the BOM copies the block at release time; R496 then checks derived values against the manifest instead of against two hand-edited sources, and a hand-edited `.env` is rejected.
5. **`accept` decisions (recommended and adopted):** `security.decision` is a list keyed by advisory id; every entry with `action: accept` or `pin` carries an `expires` date (default 90 days after `decidedOn`) and an expired entry counts as no decision. A release is blocked by an advisory of severity critical or high with an existing `fixedIn` above the pinned version unless a non-expired entry names that advisory id; `fixedIn: none` also requires such an entry.
6. **Freshness (recommended and adopted):** per axis: `compat.declared[].asOf` warns after 90 days; `security.advisories[].checkedAt` warns after 30 days and blocks BOM generation after 60 days (advisories move faster than support statements).
7. **Correcting a wrong immutable BOM:** a new patch release; the BOM file is never edited.
8. **VEX (recommended and adopted):** emit OpenVEX (consumable by Trivy) from the recorded `security.decision[]` entries, optional output of P2-5; CycloneDX VEX is not produced.

## 10. Owner decisions of 2026-12-20 (recommended answers applied)

The owner answered "apply the recommended answers" to the decisions that were still open after section 9. They are fixed inputs, numbered after Decision 8.

- **Decision 9: Portal manifests live in the root `versions/`**, not `portal/versions/`: same schema v2 and the same generator as the platform (Decision 1). Reason: one schema, one checker, one generated matrix. Follow-up: P2-4 (schema migration).
- **Decision 10: Portal compatibility declaration:** each portal release declares `requires.kubernetes` (minimum minor) and `tested` ranges; when the supported range shrinks, the portal minor (or higher) version is bumped. Reason: a narrower range is a user-visible compatibility change. Follow-up: portal release owner, with the P2-4 manifest.
- **Decision 11: No separate portal approval step for BOM inclusion:** the release script of Decision 3 includes the portal; the portal tag keeps its existing independent-review gate. Reason: the gate already approves the artifact the BOM pins. Follow-up: release script (P2-5).
- **Decision 12: Node major (currently 22) changes are an owner decision;** a check (planned P-A follow-up) must keep every place that declares the Node version (`engines.node` in `portal/package.json`, to be added; the Dockerfile base image and the CI `node-version`) equal. Reason: three hand-edited copies drift silently. Follow-up: P-A check, to be assigned an R-id in its own PR.
- **Decision 13: npm advisories need a `security.decision` entry** (pin or accept with `expires`, Decision 5) only for runtime-bundled packages of severity high or critical; devDependencies warn only. Reason: build-time packages do not ship in the image. Follow-up: security-workflow check (section 5).
- **Decision 14: The dead bun install branch and the `oven/bun` base image are removed** from `portal/Dockerfile`. Reason: unused code path and an unnecessary extra base image to keep current (its digest was pinned, but it still needed refreshing). Follow-up: separate PR `chore/portal-drop-bun-branch`.
- **Decision 15: Freshness limits of Decision 6 are confirmed as the owner values:** 30 days warn and 60 days block for security data, 90 days for declared `asOf`. Reason: owner confirmation of the adopted recommendation. Follow-up: none; the P2-5 gates use these values.
- **Decision 16: Pin-float gate:** an Argo CD Application `targetRevision` must be an exact version or SHA (no `*`, ranges, `HEAD` or floating branch names) except an explicit allowlist. Reason: a floating revision makes a release BOM unreproducible. Follow-up: static check in a separate PR `chore/target-revision-pin-gate` (the R-id is assigned there). containerd: pin the installed version in `scripts/common/02-containerd.sh` once the exact packaged version is measured on a cluster node; this is blocked (SSH from the host to master-1 is currently denied), so it is an open item and no version is decided here.
- **Decision 17: Closing and open items:** PR #1080 (K8s 1.37.4 default) is closed as superseded by #1087 (K8s 1.38.0 default). The `release/1.5.0` remote branch is not touched (a release branch needs an explicit owner statement). `PRODUCT.yaml` contact and product fields and any cncf/k8s-conformance submission PR remain open owner items: no recommended default exists and the submission is outward-facing.
