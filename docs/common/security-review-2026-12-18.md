# Security review 2026-12-18: findings with no fix inside this repo

Scope: owner decision of 2026-12-18, "security wave 1: only what can be fixed inside the repo". The fixable findings are in PR #1091 (`chore/security-wave-1`) (skopeo pin recovery, alpine/git, alpine/k8s, portal `cross-spawn` and `ws`, orphan images). This page records what that wave deliberately did **not** fix, so the next reader can tell "not looked at" from "looked at, nothing to do yet".

**Status: decision pending.** Nothing below was accepted, deferred or waived by anyone. Recording an accept needs a `security.decision` entry (schema v2, `docs/common/platform-bom-design.md` sections 5 and 9 on the `docs/platform-bom-design` branch): `accept` carries an `expires` date, default 90 days after `date`, and an expired accept counts as no decision. That mechanism is not merged yet, so this page is a record, not a decision.

## Scan method and its limits

- Trivy 0.69.3, vulnerability DB updated 2026-12-17 13:12Z, scan date 2026-12-18, `--scanners vuln --severity CRITICAL,HIGH --platform linux/arm64`.
- Target: every ref in `scripts/airgap/images.txt` at origin/main `c5867495` (107 images, 68 components), resolved by the digest in `scripts/airgap/lib/image-digests.tsv`, plus `portal/pnpm-lock.yaml` with `trivy fs`. 107 of 107 scans succeeded.
- Counts below are unique (CVE id, package) pairs per component, deduplicated across that component's images. One CVE can appear under several package names (curl and curl-libs) and under Photon BDSA ids, so the Harbor count of 20 CRITICAL is 10 distinct CVE ids.
- Measured aggregate: 219 CRITICAL and 3994 HIGH over all images, duplicates included. 14 components have a CRITICAL that has a fix.
- Limits: arm64 only (amd64 layers not measured); one scanner, no cross-check; no reachability analysis (an OS library in an image that never runs the affected code still counts); Go stdlib findings do not say whether the vulnerable function is called; VEX/`not_affected` hints were reported for no image; only the pinned refs were scanned, not chart-rendered images that are not in `images.txt`, node OS packages or the host VM.
- Newer-tag scans were done only for components that had a CRITICAL. HIGH-only components were not re-scanned against newer tags, so "bump available" there is unverified.
- Raw data (not in the repo): `REPORT.md`, `advisories.json`, `per-image.tsv`, `json/` and `json-newer/` under `/Users/m/narwhal-run/cve/`.

## Methodological finding: cluster VulnerabilityReports are not evidence

The Trivy `VulnerabilityReport` objects in the cluster are stale and must not be quoted as the current state of an image. The 2026-12-18 numbers above come from scanning the pinned digests directly, which is reproducible and tied to a release. The same lesson already applies to the compliance reports (`docs/common/lessons-log.md`, the 2026-11-22 and 2026-11-23 honest-status rows on stale placeholders and checks that were never evaluated): an old or empty report reads as a pass. Rule for this review: a finding or a clean result is only cited when it comes from a scan of a named digest with a named DB date.

## Findings with no upstream fix as of 2026-12-18

Upstream versions were checked with `gh` releases and `crane ls` on 2026-12-18. In every row the pinned version is the newest published one.

| Component | Pinned | CRITICAL | HIGH | What the finding is | Why nothing can be done here |
|---|---|--:|--:|---|---|
| Harbor (7 images) | v2.16.0 | 20 | 81 | Photon OS `curl` / `curl-libs` (10 CVE ids, identical in all 7 images), plus krb5 | Fixed in Photon (`curl 8.23.0-1.ph5`) but Harbor has not rebuilt its images; v2.16.0 is the latest release. User-exposed registry, so the first one to re-check. |
| Kubernetes Dashboard (api 1.14.0, auth 1.4.0, web 1.7.0, scraper 1.2.2) | see left | 3 | 145 | CVE-2025-68121 in the Go stdlib of all four binaries (built with Go 1.23.x; fixed in Go 1.24.13 and later); 145 HIGH are Go modules | Needs an upstream rebuild; these are the newest images and the project has not shipped since 2025-10. |
| trivy-operator node-collector | 0.3.1 | 3 | 82 | Alpine 3.19 base (`libssl3` / `libcrypto3` CVE-2026-31789, fixed 3.5.6) and Go stdlib 1.22.4 | 0.3.1 is the latest tag. Short-lived Job with `hostPath` access. |
| kaniko | v1.24.0 | 2 | 81 | Go stdlib 1.24.3 (CVE-2025-68121) and grpc 1.72.1 (CVE-2026-33186, fixed 1.79.3) | v1.24.0 is the last GoogleContainerTools release (2025-05). Whether the project is archived was not checked (the maintenance halt is an inference from the release date). Fixing it means a fork or replacing the in-cluster builder. |
| Grafana Alloy (alloy-operator) | 1.17.0 | 1 | 92 | UBI9 `ca-certificates` (CVE-2026-114406), plus Go and krb5 HIGH | Needs an upstream image rebuild; 1.17.0 is the latest tag. |
| velero-ui | 0.12.0 | 2 | 66 | npm `cross-spawn` (fixed 7.1.0) in its own bundle, and Debian `zlib1g` CVE-2023-45853 (no Debian fix) | Upstream must bump its lockfile; 0.12.0 is the latest tag. |

Accept candidates, no fix exists in the distribution either:

| Component | Pinned | CRITICAL | HIGH | Finding |
|---|---|--:|--:|---|
| PostgreSQL (CNPG operand) | 18.7-system-trixie | 1 | 104 | `libxml2` CVE-2026-6653 has no Debian fix; of 104 HIGH only 7 have one. 18.7-system-trixie is the latest tag. |
| csi-driver-nfs `nfsplugin` | v4.13.6 | 2 | 163 (all CSI images) | Debian 12 `zlib1g` CVE-2023-45853 (minizip, will-not-fix upstream) and `libsqlite3-0` CVE-2025-7458, both unfixed. The sidecars' HIGH findings are Go-only and fixable by an upstream rebuild. |

Suspected false positive:

- Chaos Mesh v2.8.10 (8 CRITICAL, 137 HIGH): three application CRITICAL (CVE-2025-59359, -59360, -59361) claim a fix in 2.7.3, which is older than the shipped 2.8.10. They match on the module pseudo-version `v0.0.0-2026...` of chaos-mesh's own Go module, so they are probably version-matching noise. Not verified against the advisory text. The other five CRITICAL are unfixed Debian 12 packages (`zlib1g`, `libsqlite3-0`, `libglib2.0-0`, `libglib2.0-data`, `libxml2`).

Left alone on purpose (a fix exists but is not a drop-in):

- `docker.io/library/registry:2` has Go stdlib 1.20.8 (2 CRITICAL, 34 HIGH); distribution `registry:3.1.4` scans 0 CRITICAL / 2 HIGH, but 3.x is a major version and was not checked against Harbor or the bootstrap registry usage.
- APISIX Ingress Controller 1.8.4 (3 CRITICAL, 62 HIGH): the 1.x line ends at 1.8.4; 2.2.0 scans 0 CRITICAL / 28 HIGH but needs the GatewayProxy/ADC migration described in `VERSIONS.md`, and the 2.x line is frozen for this platform.

## Portal image: what the lockfile fix does and does not cover

- `cross-spawn` and `ws` in `portal/pnpm-lock.yaml` are fixed by pnpm overrides in this wave.
- `tar` 7.5.11 (CRITICAL CVE-2026-59873 in the image scan) is **not** in the portal lockfile. It ships inside the `npm` that comes with the `node:22-alpine` base image of `portal/Dockerfile`. A scan of the current `node:22-alpine` (Node 22.24.0, 2026-12-16) still reports `tar` (22 HIGH), `cross-spawn` (1 CRITICAL, 2 HIGH), `brace-expansion`, `picomatch`, `pacote`, `sigstore` and `ip-address` findings, all from that bundled npm. A base-image bump alone would not clear them; removing npm from the runtime stage would. That is a portal Dockerfile change and a portal release, so it is left for a decision.

## Not done in this wave

- No accept, defer or waive decision was recorded for any row above; no `security.decision` exists yet.
- The scan itself used no cluster. A live trial was run afterwards on 2026-12-18: skopeo (the `trivy-db-refresh` manual job succeeded) and ghost-pod-reaper on alpine/k8s 1.37.4 (manual job completed, reaped 0). Not exercised live: alpine/git 2.56.1 (Kaniko build), curl 8.24.0 (probe), the Velero kubectl helper and the portal overrides.
- No portal release, tag, image build or GitOps pin bump.
- HIGH-only components (Dex, OpenBao, Hubble, Argo CD, Gitea, Headlamp, and others) were not re-scanned against newer tags.
