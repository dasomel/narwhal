# Narwhal Platform Test Strategy (T1-T7)

English | [한국어](test-strategy-ko.md)

> First implementation of narwhal#50 "\[P0\]\[Quality\]\[Testing\] Platform Test Strategy / Offline E2E / Failure
> Injection / Upgrade Validation". It maps the scattered test assets
> (`scripts/test/regression-check-kakao.sh`, `tests/chaos/`, `tests/k6/`,
> `docs/common/airgap-isolation-testing.md`, `docs/evaluation/`) onto the T1-T7
> layers defined by the issue, and writes down where the gaps are without hiding them.
>
> **State at the time of writing**: the Kakao Cloud cluster has been destroyed (2026-08-10).
> So what this pass could actually produce was only static analysis, documentation, CI tooling and report
> scaffolding. The runtime half of T3/T4, the live run of T5 and the live upgrade of T6
> **can all be verified only with a live cluster**, and this document does not
> claim them as "done" — each item states when it was last run and whether it has been re-verified since.

## 1. T1-T7 layer definitions

Taken verbatim from the issue body, with only a summary added.

| Layer | Definition | Meaning in this repository |
|------|------|----------------------|
| **T1** Unit/Contract | parser, manifest, policy, API schema, version/compat rules, artifact metadata, webhook/event schema | Checks one file (or a static diff of two files) without any live component |
| **T2** Component/Integration | Start individual components such as K8s API, ArgoCD, Harbor/Registry, Storage, Observability, Keycloak/OpenBao/Kyverno/Cilium on their own and verify them | Keycloak pilot + CNPG second adapter (render only) implemented — offline desired-state contract + local-container OIDC contract, see §3.2 |
| **T3** Platform E2E | cluster bootstrap → validation → GitOps → workload → monitoring → backup, live verification of the full stack | Live cluster required |
| **T4** Offline E2E | With external connectivity blocked, verify artifact/DB import, image/Helm/OCI/package import, and that all runtime egress is blocked | Static half (bundle completeness) covered; for the live half (actual isolation) a separate tool exists but needs to be run |
| **T5** Failure/Chaos | node/pod/control-plane/component failure, network/DNS/LB/registry outage, storage failure, backup/restore failure, upgrade failure/rollback, alert storm/notification failure | 6+1 Chaos Mesh experiments exist (run 2026-07-17); many sub-scenarios not implemented |
| **T6** Upgrade/Compatibility | supported version matrix automatic verification, preflight, canary/staged upgrade, zero/minimal disruption, regression/smoke, rollback, air-gap bundle reproducibility | version-check.yml partially covers only 5 components; everything else is missing |
| **T7** AI/LLM Validation | RCA evidence completeness, hallucination detection, citation/evidence grounding, confidence, tool-call authorization, reproducibility, destructive action approval gate | **Not in this repository** — the LLM features to verify do not exist yet |

## 2. Coverage overview by layer

| Layer | Status | Basis |
|------|------|------|
| T1 | **Good** — 62 static checks automated, CI gate (`lint.yml` → `regression-static`) | §3.1 |
| T2 | **Pilot implemented** — Keycloak render contract and CNPG render contract (R464-R466) are a static CI gate; the local-container runtime runs on a host with the image preloaded | §3.2 |
| T3 | **Designed and implemented, execution blocked** — not run since the cluster was destroyed | §3.3 |
| T4 | **Half**: static/offline-import verification already exists as T1 checks; live isolation verification (`verify-isolation.sh`) is blocked from running | §3.4 |
| T5 | **Partial** — 6-7 chaos experiments exist and were run in the past (re-verification blocked); more than half of the catalog is unimplemented scenarios | `docs/common/failure-injection-catalog.md` |
| T6 | **Partial** — version match for only 5; no matrix-of-combinations, upgrade regression or rollback evidence at all | §3.6 |
| T7 | **Zero coverage** — the LLM features to verify do not exist in this repository yet | §3.7 |

### 3.1 T1 — what this repository actually has

**All** R-checks of `scripts/test/regression-check-kakao.sh --static` are T1. Reason:
none of them calls a live component such as kubectl/argocd/docker/a registry —
they are all grep/AST/structural checks of files inside the repository (scripts, YAML, TSV). This matches
the T1 definition ("parser, manifest, policy, ... artifact metadata validation") exactly.

For the same reason, `yaml-validate` (kubeconform) in `.github/workflows/lint.yml`, the `markdown-lint`
row-format check, and the 5 version comparisons in `version-check.yml` are also T1.

R88/R89 (and CNPG R464-R466) are no exception. They call the T2 adapter's `--mode render`, but they are a **T1 static preflight** that checks the Helm output (Keycloak) or the raw manifest (CNPG) and
the catalog/YAML files. R88 verifies the real chart, and R89 verifies a yq-mutated
temp copy; only `--mode runtime`, which starts a live Keycloak process, is T2 behavior.

**Full R-check mapping** (as of 2026-08-25, `regression-check-kakao.sh` 945 lines):

Some checks are static checks (T1) whose **subject is offline/air-gap** — they are marked in the "T4 related"
column. The mechanism is T1 (runs without anything live), but what they verify overlaps with T4's
concerns (completeness of the import bundle, imitating the isolated state).

| ID | What it verifies | T4 related |
|----|-----------|:---:|
| R01 | No containerd 1.7 hard pin | |
| R02 | nfs-common installed | |
| R03 | ip_forward + br_netfilter configured | |
| R04 | No `sudo -E` in cloud scripts | |
| R05 | Mirror host path is `/v2/<upstream>` | ✓ |
| R06 | Bare ref normalization | ✓ |
| R07 | Image list unions the kubeadm list | ✓ |
| R08 | Existing file removed before writing image tar | ✓ |
| R09 | `stage-kakao-nodes` sets COPYFILE_DISABLE | |
| R10 | patch-apiserver-memory called with an absolute path | |
| R11 | patch-apiserver-memory polls /livez | |
| R12 | kakao branch writes the CoreDNS zone | |
| R13 | LB module depends_on compute | |
| R14 | No hardcoded 192.168.56 in cloud scripts | |
| R15 | All cloud/airgap scripts `set -euo pipefail` | |
| R16 | All provisioning scripts parse (`bash -n`) | |
| R17 | metallb template gated by provider | |
| R18 | `bastion.tf` tracked by git | |
| R19 | Bundle counts (images.txt/manifest/oci) match | ✓ |
| R20 | Bootstrap registry.tar newer than images | ✓ |
| R21 | 01-prerequisites installs yq | |
| R22 | All manifest tools installed from scripts/ | |
| R23 | No hardcoded local.narwhal.internal in cloud scripts | |
| R24 | Bastion serves the domain split DNS | |
| R25 | 01-prerequisites points the node resolver at DNS_SERVER | |
| R26 | No /etc/hosts service-name enumeration | |
| R27 | Public downloads wrapped in retry() | ✓ |
| R28 | No `helm repo add` on the install path | ✓ |
| R28b | No `helm pull/fetch` (bundle only) | ✓ |
| R29 | No internet fetch on the default install path | ✓ |
| R30 | Every `ctr … pull` uses `--hosts-dir` | ✓ |
| R31 | provision-kakao.sh passes AIRGAP to nodes | ✓ |
| R32 | stage-kakao-nodes.sh stages the apt bundle | ✓ |
| R33 | Both bundles have bin/manifests/.deb | ✓ |
| R34 | No public repoURL in the GitOps layer | ✓ |
| R35 | Tracked files do not overlap with .gitignore | |
| R37 | No exec/portforward/attach in the cluster-wide developer role | |
| R38 | No ClusterRoleBinding for developer-workload-admin | |
| R39 | APISIX strips X-WEBAUTH-USER on the gitea bypass route | |
| R40 | gitea does not trust every reverse proxy | |
| R41 | narwhal-gitops not created as public | |
| R42 | bootstrap registers the ArgoCD repo credential | |
| R43 | main branch protection applied | |
| R44 | No Application uses the default AppProject | |
| R45 | developer sync is not cluster-wide | |
| R46 | Every Application matches its AppProject policy | |
| R246 | The Argo CD policy, group map, readonly default and groups scope in bootstrap/GitOps and the full portal-reader policy/binding match the reviewed contract and reject widening mutations | |
| R47 | No swallowed failures in GitOps git operations | |
| R48 | idp-apps gated on source validation | |
| R49 | No backticks inside unquoted heredocs | |
| R50 | No mutable `latest` download on the build path | |
| R51 | No mutable git ref tarball on the build path | |
| R52 | No unpinned global npm install | |
| R53 | Air-gap downloads checksum-verified | ✓ |
| R54 | Fetch fails when a checksum row is missing | ✓ |
| R55 | OIDC RBAC ↔ portal ALLOWED_GROUPS contract matches (+drift detection) | |
| R56 | gitea-http NetworkPolicy allows only the actual callers | |
| R57 | Detects removal of the APISIX rule from the policy above | |
| R58 | image-list generation hard-fails on a missing hook image | ✓ |
| R59 | Detects a regression of the hard-fail above | ✓ |
| R60 | `09-verify-bundle-completeness.sh` exists (bundle 1:1 gate) | ✓ |
| R61 | tuning Job NetworkPolicy denies all ingress+egress | |
| R62 | Detects re-adding an egress rule to the policy above | |
| R63 | No forbidden/blank licenses in component-licenses.tsv | |
| R64 | Detects re-adding a forbidden license to the above | |
| R65 | No mutable (`:latest`/untagged) image references in gitops/ | |
| R66 | Detects re-adding `:latest` to the above | |

R36 does not exist in the script — the numbering skips from R35 to R37. Since we did not check
git blame/PR history for when and why it was dropped, we do not fill this in by guessing; we only record that
it is a reusable number, so the next new check must not use R36.

**Summary**: the R01-R89 static checks are all T1. This repository's static regression suite already does T1 well —
the problem is that everything after T1 is entirely empty.

### 3.1.1 Alert → runbook links (R468, `D-65-RUNBOOK-LINT`, `D-65-RATCHET`, #65)

`check-alert-runbook-links.py` statically verifies, for every alert in `gitops/resources/prometheus-alerts.yaml`, that
`annotations.runbook_url` has the form `https://github.com/dasomel/narwhal/blob/main/<repo-relative path>#<anchor>`,
that the target file exists, and that the anchor matches the GitHub slug of a heading in that file (lowercase, spaces become `-`, only letters/digits/`_`/`-` kept, duplicate headings get
`-1`/`-2`, `#` lines inside code fences excluded). Another host, a link without an anchor, or a missing file/anchor is a failure.

**Ratchet.** Alerts that do not have a runbook yet are pinned in the check file's `BASELINE` (alert name and reason). An alert not in `BASELINE`
that breaks the rule fails, so every new alert must have a runbook. A `BASELINE` alert that already follows the rule
fails as a "stale baseline", so the list can only shrink. Adding an entry to `BASELINE` requires a code diff and review.

**Limits (out of scope).** The kube-prometheus-stack upstream default rules are not checked (external runbooks URLs do not
open in an air-gap). github.com links also do not open inside an air-gap cluster, so this check only proves that the link points to
an actual heading in the repository, not that an operator can open that document. Nor does it verify that the document content fits the actual response.

This check looks only at the PrometheusRule `narwhal-alerts` in `prometheus-alerts.yaml`. The vendored subcharts also contain two PrometheusRule templates,
but they are not rendered at present. `gitops/charts/kubernetes-dashboard/charts/ingress-nginx/templates/controller-prometheusrule.yaml` is
turned off both by `nginx.enabled=false` (parent `values.yaml`) and by `controller.metrics.prometheusRule.enabled=false` (subchart default), and
`gitops/charts/kubernetes-dashboard/charts/kong/charts/postgresql/templates/prometheusrule.yaml` is also turned off by `kong.postgresql.enabled=false` and
`metrics.prometheusRule.enabled=false` (default, both in `values.yaml`) (based on the values as of 2026-12-08; the rendered output was not checked).
If these values are turned on, those rules are outside R468's scope and must be added to what the check covers.
The ratchet also has an upper bound `MAX_BASELINE` (currently 24). Raising the bound requires a code diff and review.
R326 (`check-cnpg-monitoring-alerts.py`) pins the number of cloudnative-pg documentation URLs in `prometheus-alerts.yaml` at exactly 3,
so adding that URL to a `runbook_url` or description makes R326 fail.

### 3.2 T2 — Keycloak pilot implemented (not a substitute for a live cluster)

The reusable entry point is `scripts/test/t2-component.sh <component> --mode render|runtime|all`, and
per-component adapters are registered in `scripts/test/t2/`. The first adapter,
`scripts/test/t2/keycloak.sh`, separates two boundaries.

- `keycloak --mode render` renders the real `gitops/charts/narwhal-platform` with Helm and
  verifies the Keycloak v2alpha1 CR's `iam` namespace, hostname, DB Secret reference, first-class CPU request,
  probes, Istio ambient opt-out and theme mount. It also checks the `iam` + `app: keycloak` selector of
  `tests/chaos/experiments/keycloak-kill.yaml` and the Keycloak T2 link in
  `failure-injection-catalog.md`. This is a **T1 static preflight**;
  R88 confirms a PASS on the real chart, and R89 confirms that removing the CPU request with `yq` in a temp copy always FAILs.
- `keycloak --mode runtime` does not pull; it uses only the locally preloaded
  `quay.io/keycloak/keycloak:26.5.7` to start a `start-dev` container. On every run it
  creates an ephemeral realm/client/user/password, configures the groups and audience mappers, and then
  verifies the bare `groups` and client `aud` of a password grant access token.

Example runs: `scripts/test/t2-component.sh keycloak --mode render`; on a host with the image
loaded, `scripts/test/t2-component.sh keycloak --mode runtime`. render is a **T1 offline
desired-state preflight** and does not prove CRD apply, starting the Operator/PostgreSQL/Kubernetes/Istio, or a Chaos
Mesh run. runtime is T2 behavior that actually starts the Keycloak API/token on the Docker default bridge,
and does not verify network isolation, the Operator, CNPG or a live cluster. In other words it is
not equivalent to full-platform T3, and integration with other components and with a live cluster still remains.

The second adapter, `scripts/test/t2/cnpg.sh` (D-50-T2-CNPG), implements only `--mode render`.
`scripts/test/t2-component.sh cnpg --mode render` uses only `yq`, without Helm, to verify
`gitops/resources/narwhal-db.yaml` (raw CNPG Cluster CR). Unlike keycloak,
`--template` is a **manifest file path**, not a chart directory (the default is the file above). The contract it verifies
is: exactly one `postgresql.cnpg.io/v1` `Cluster`, `database/narwhal-db` (matching the catalog's
`` `cnpg-primary-kill` `` row), `instances: 2`, `bootstrap.initdb` database/owner `narwhal`
(D-CNPG-APPDB), resources (requests cpu 250m / memory 512Mi, limits memory 1Gi), PodMonitor,
the Velero `pgdata` exclude annotation, and the `database` namespace + `cnpg.io/instanceRole: primary` selector of
`tests/chaos/experiments/cnpg-primary-kill.yaml`. Because the operator attaches this label at runtime,
it is checked only in the Chaos YAML, not in the manifest. For the catalog row, missing, duplicate and malformed
(`namespace/name(primary)`) are all FAIL. `--mode runtime` and `all` are not implemented and fail explicitly with exit 2;
they never PASS silently. R464 passes when the real manifest PASSes, R465 when removing the
CPU request with `yq` in a temp copy FAILs, and R466 when reproducing the past incident (D-CNPG-APPDB) that reverts `bootstrap.initdb.database` to `authentik`
FAILs. This is also a **T1 static preflight** and does not prove CRD
apply, starting the CNPG operator/PostgreSQL, or a Chaos Mesh run.

### 3.3 T3 — designed and implemented, execution blocked

"Stage 2 — functional smoke" in `docs/evaluation/README.md` is exactly T3:
`verify-cluster.sh` (nodes/VIP/etcd/CNI/DB/APISIX/TLS/DNS), `test-sso.sh` (OIDC flow),
`verify-backup.sh` (Velero), `check-bootstrap-helm-drift.sh` (bootstrap Helm release drift).
T01-T13 of `regression-check-kakao.sh --runtime` are also T3
(T14/T15 are classified under §3.4 — because they are an air-gap concern).

| ID | What it verifies |
|----|-----------|
| T01 | 6/6 nodes Ready |
| T02 | containerd is not 1.7.x |
| T03 | 10 or more ArgoCD Applications, all Synced+Healthy |
| T04 | No pods stuck in Terminating |
| T05 | No routes left on local.narwhal.internal |
| T06 | ApisixTls reconciled (generation matches) |
| T07 | CoreDNS hairpin zone exists |
| T08 | keycloak.\<domain\> resolves inside the cluster |
| T09 | hairpin zone is a wildcard (not a fixed list) |
| T10 | APISIX admin `/routes` returns 200 (not an etcd deadlock) |
| T11 | No AppleDouble files in Gitea |
| T12 | Every service domain reachable through the ingress LB (default master) |
| T13 | AAAA is NODATA, not SERVFAIL |

**Reason for the block**: the Kakao cluster has been destroyed (2026-08-10, 52/52 resources removed,
confirmed in project memory). This pass did not run `--runtime` — running it would either exit 1 immediately with
"no reachable cluster" or risk picking up the wrong context and producing a false result
(even though there is a §KUBE_CONTEXT guard), and in the first place there is no cluster to verify.

### 3.4 T4 — half

| Sub-verification | Status | Where it runs |
|-----------|------|-----------|
| Bundle completeness (image count, manifest, oci layout match) | **Already automated as T1** | R19/R20/R33/R53/R54/R58-R60 |
| Static evidence that image/Helm/apt bundles really come only from the offline path | **Already automated as T1** | R05-R08/R28-R32/R34 |
| Is the cluster really cut off from the internet (live) | **Docs and tools exist, execution blocked** | `docs/common/airgap-isolation-testing.md` + `scripts/test/verify-isolation.sh` |
| Is the mirror actually used (containerd config_path, registry logs) | **Docs and tools exist, execution blocked** | `regression-check-kakao.sh --runtime` T14/T15 |
| Offline import of the vulnerability DB (trivy-db) | **Missing — newly found gap** | See below |

`gitops/charts/narwhal-apps/templates/trivy-operator.yaml` is configured to pull
`dbRepository: aquasecurity/trivy-db` from `ghcr.io` **at runtime**
(`scripts/airgap/01-generate-image-list.sh` includes only the trivy **binary** image
in the bundle; the DB itself is separate). This repository has no offline DB mirroring/versioning path
for the issue's core scenario 2 ("vulnerability DB import →
image scan → reproduce results") — if trivy-operator is left as is on an air-gap cluster, the scan is presumed to fail (no
network) or be skipped silently, but confirming this requires a live cluster.
**This is the root cause of why AC "record the DB version/digest in security/vulnerability scan results" is
unmet.**

### 3.5 T5 — partial

See `docs/common/failure-injection-catalog.md`. Summary: 6 Chaos Mesh-based experiments
(+1 smoke) exist, and there is a record of them all being run with PASS on 2026-07-17 (the earlier triage's
claim of "no catalog" is inaccurate — it appears to have missed `tests/chaos/RUNBOOK.md`).
However, since that run the cluster was recreated and destroyed again, so they **have never been
re-verified**, and among the sub-scenarios the issue requires, whole-node failure, LB/registry
outage, storage (NFS/SeaweedFS) failure, genuine backup/restore failure injection, upgrade
failure/rollback injection and alert storm/notification failure are not implemented at all
(the alertmanager Slack/Discord webhook configuration remains commented out as a TODO in
`gitops/resources/alertmanager-config.yaml` — confirmed; there is no notification channel at all).

### 3.6 T6 — partial

- `.github/workflows/version-check.yml` compares VERSIONS.md ↔ the actual script/chart values
  for only 5 components (Kubernetes, Cilium, ArgoCD, Keycloak, Traefik chart).
  VERSIONS.md has far more components than this — quantified in §4.
- Air-gap bundle reproducibility is already verified statically by
  R19/R20/R33/R58-R60 (§3.1).
- **Missing**: canary/staged upgrade automation, a preflight gate, zero/minimal-disruption
  verdicts, storing rollback evidence after an upgrade, and automatic verification of "combinations" in the version matrix (e.g. whether K8s
  1.35.7 + Cilium 1.19.4 + Istio 1.30.1 run together) — today there are only per-component
  1:1 version comparisons, and the concept of combination compatibility does not exist at all.

### 3.7 T7 — zero coverage

The narwhal repository itself does not yet have any LLM/AI features to verify (the issue's scenario 4,
"Local LLM first-pass RCA", is a target scenario, not an implemented feature). T7's 8 sub-items
(RCA evidence completeness, hallucination detection, citation grounding, confidence,
tool-call authorization, reproducibility, destructive-action approval gate) are all of the kind that
"cannot be built until there is something to verify", so this pass built nothing here —
rather than scaffolding that pretends to fill an empty tier, we chose to state honestly that
there is nothing to verify.

## 4. Compatibility Matrix ↔ CI connection status

`VERSIONS.md` (210 lines) is divided into the following categories: Core Components, Networking, Service
Mesh, Storage, Database, (and more below that — Observability/Security/Backup, etc.).
`version-check.yml` compares only **5 values** among these:

| VERSIONS.md component | Covered by version-check.yml |
|----------------------|:---:|
| Kubernetes | ✓ |
| Cilium | ✓ |
| ArgoCD | ✓ |
| Keycloak | ✓ |
| Traefik (chart) | ✓ |
| APISIX / APISIX IC / etcd / MetalLB / kube-vip / Istio / ztunnel / csi-driver-nfs / SeaweedFS / CloudNative-PG / (the remaining Observability, Security and Backup sections) | ✗ |

**AC "connect the compatibility matrix to CI regression" is marked as partially met** — the connection
itself has existed since 2026-07-26 (it was not created in this pass), but it does not cover all of VERSIONS.md,
and there is no concept of "combinations". Extending it to cover every component is left outside this pass's
scope — refactoring the repeated 5-block structure of `version-check.yml` into a loop over a component
list is better than adding one block per component,
and that is separate work in itself.

## 5. Standard test fixture pattern — mutated temp copy

The answer to the issue's AC "define standard test data/fixtures" is **not to create anything new**.
`regression-check-kakao.sh` already uses the same pattern in many of its 66 checks (R46/R55/R57/R59/R62/R64/R66),
and this is this repository's standard:

1. **Positive case**: run the check against the actual file/repository state and confirm PASS.
2. **Negative case**: **never touch** the actual file; copy the file into a temporary
   directory created with `mktemp -d` and mutate only that copy — a deleted line, a reverted fix,
   a re-added forbidden pattern.
3. Running the same check script against the mutated copy **must fail** for the result to be correct
   (expressed inverted with `check_not`).
4. The temporary directory is cleaned up with `rm -rf` — so that it is cleaned up on the failure path too,
   `mktemp`/mutate/check/cleanup are placed in order within one block (no trap is used;
   each block in this suite is independent, so even if the whole script dies, the next `run_static` call
   runs mktemp again, so state does not accumulate).

Concrete examples (citing code locations):

- `scripts/test/regression-check-kakao.sh:316-337` (R55) — deletes one group with `sed` from a copy of portal's
  `auth.ts`, then confirms the contract check catches that drift.
- Same file `:352-373` (R57) — removes the APISIX rule with python from a copy of the NetworkPolicy YAML
  and re-checks.
- `:411-417` (R64), `:430-440` (R66), `:457-483` (R59) — the same pattern on TSV/YAML/shell scripts
  respectively.

**Why this is the right pattern**: "I have only ever seen the check pass" is not "evidence that the check
works" (the 2026-08-03 lessons-log incident — where R21 matched a comment instead of code and
missed a regression — is exactly where this lesson comes from). Mutating the actual file risks forgetting to restore it
before committing, and the original may not always be in a complete state (e.g. R19
skipping with a warn when there is no bundle, which differs per execution environment) — a temp copy removes both
of these risks.

This pass did not newly use this pattern anywhere (see §7 — the JSON/MD export is a reporting feature, not a regression
check, so it has no "bug that must be caught when the regression recurs" that this pattern requires);
instead, §7 showed through execution verification (a positive case + an artificially injected failure case) that the script
actually works.

## 6. Compatibility extension candidates — next session

- Refactor `version-check.yml` from 5 hardcoded blocks into a loop over a list of `(VERSIONS.md pattern, file:regex)`
  — lowering the cost of adding a new component from "copy-paste one block" to "one table row".
- Add the remaining components by priority, starting with APISIX/Istio/csi-driver-nfs/CloudNative-PG.

## 7. Machine-readable test reports (JSON / Markdown export)

`regression-check-kakao.sh` supports `--json-report <path>` and `--md-report <path>`
(narwhal#50, added in this pass). The existing stdout output and exit codes are unchanged —
without the flags the behavior does not change at all (backward compatibility confirmed, see §verification).

```bash
scripts/test/regression-check-kakao.sh --static \
  --json-report /tmp/report.json --md-report /tmp/report.md
```

**JSON schema**:

```json
{
  "test_run_id": "20260825T035659Z-83339",
  "script": "scripts/test/regression-check-kakao.sh",
  "mode": "--static",
  "started_at": "2026-08-25T03:56:59Z",
  "ended_at": "2026-08-25T03:57:04Z",
  "git_commit": "7621d32ba20421cac7f644fe648db87a1406172c",
  "git_dirty": false,
  "summary": {"pass": 62, "fail": 0, "warn": 2, "total": 64},
  "checks": [
    {"id": "R01", "status": "PASS", "timestamp": "2026-08-25T03:56:59Z",
     "description": "no hard containerd 1.7 pin (2026-07-26)"}
  ]
}
```

**Mapping to the issue's "common evidence" list**:

| Field the issue requires | This pass | Reason |
|-----------------------|:---:|------|
| test run id | ✓ | `RUN_ID` (timestamp+PID) |
| PASS/FAIL + reason | ✓ | `status` + `description` (the reason is already folded into the description — the description wording of the R-checks itself states the reason for failure) |
| timestamp | ✓ | per-check UTC ISO8601 |
| input/config hash | ✓ (substitute) | `git_commit` + `git_dirty` — not a real "config hash", but the closest thing this repository can honestly claim |
| platform/component versions (actually running versions) | ✗ | Live cluster required |
| artifact/DB/image/chart digest | ✗ | Live scan/registry required |
| cluster/environment metadata | ✗ | Live cluster required |
| logs/metrics/events/traces references | ✗ | Live Loki/Grafana required |
| remediation link | ✗ (partial substitute) | Each row of the Markdown report can be matched by a person against the dates in `docs/common/lessons-log.md`, but it is not an automatic link |
| rollback result | ✗ | T6 live upgrade required |

We deliberately did not pretend to fill the empty fields (e.g. always including `"cluster_metadata": null`)
— if a field is "always null", the report consumer cannot tell null apart from
"not checked", and that is exactly the kind of fake completeness this issue warns against.

**Verification procedure and results** (2026-08-25, run in this worktree):

```console
$ ./scripts/test/regression-check-kakao.sh --static \
    --json-report /tmp/report.json --md-report /tmp/report.md
...
== RESULT
  passed 62   failed 0   warnings 2
  no known bug reappeared
  JSON report: /tmp/report.json
  Markdown report: /tmp/report.md
$ echo $?
0
```

- `python3 -c "import json; json.load(open('/tmp/report.json'))"` — parses successfully,
  `summary.total == len(checks) == 64`, `summary.pass+fail+warn == total`.
- Backward compatibility: running without `--json-report`/`--md-report` → the same exit 0 as before,
  the same stdout as before (only the report-saved notice lines are absent).
- **Negative case**: injected `containerd=1.7.99` into a temporary copy of `scripts/common/02-containerd.sh`
  (in reality, a line was added to the original and immediately reverted — confirmed by the diff below) to
  deliberately break R01, then re-ran → `exit 1`, `summary.fail == 1` in the JSON, and
  the entry with `id=="R01"` in `checks` has `status=="FAIL"`. The original file was
  restored until `git status --short scripts/common/02-containerd.sh` produced empty output
  (no diff confirmed).

## 8. Acceptance Criteria status

The 11 items in the issue text. **We make no claims beyond the status shown here** — we do not mix "not checked" with
"done".

| # | AC | Status | Notes |
|---|----|------|------|
| 1 | Link a test plan to every P0/P1 issue | ❌ Not started | Separate large-scale audit work, outside this scope |
| 2 | Define the offline E2E test environment | 🟡 Partial | `docs/common/airgap-isolation-testing.md` already defines it (since before this pass); running it needs a live cluster |
| 3 | Define standard test data/fixtures | ✅ This pass | §5 — codified the existing mutated-temp-copy pattern as the standard |
| 4 | Define the failure injection scenario catalog | ✅ This pass | `docs/common/failure-injection-catalog.md` |
| 5 | Connect the compatibility matrix to CI regression | 🟡 Partial (pre-existing) | §4 — only 5 of many components; not extended in this pass |
| 6 | Automatically store upgrade results and rollback evidence | ❌ Blocked | Needs a live cluster + new automation |
| 7 | Record the DB version/digest in vulnerability scan results | ❌ New gap found | §3.4 — trivy-db is not mirrored offline |
| 8 | Evidence completeness check for incidents/RCA | ❌ Not started | There is no RCA automation at all (T7 must come first) |
| 9 | Validator and approval gate for LLM features | ❌ Nothing to verify | §3.7 |
| 10 | Export test reports as JSON/Markdown | ✅ This pass | §7 |
| 11 | Release gate: P0 100% PASS, P1 critical path PASS | ❌ Not started | CI already gates on all R-checks passing (`regression-static`), but there is no P0/P1 tier distinction or concept of a "critical path" at all |

**3/11 newly met in this pass, 2/11 reconfirmed as already partially met before, and
6/11 still not started/blocked.** The issue was originally designed with a multi-week scope, and this
pass handled only the pieces of it that could proceed without a live cluster.

## 9. Remaining work

Suggested priority (for the next session or an owner; the order is by dependency, not by importance):

1. **Extend T2** — after the Keycloak pilot (`scripts/test/t2-component.sh`,
   `scripts/test/t2/keycloak.sh`) and the CNPG render adapter (`scripts/test/t2/cnpg.sh`, R464-R466),
   add CNPG `--mode runtime` (not implemented, exit 2), other component adapters and live-cluster
   integration. The current Keycloak render/runtime and CNPG render are not a substitute for T3.
2. **Design an offline import path for trivy-db** — the root cause of AC 7. A DB image/bundle must be added to
   `scripts/airgap/`, and `dbRepository` must be switched to go through the mirror.
3. **After the cluster is brought back up**: the runtime half of T3/T4, T5 chaos re-verification (re-run the 6 experiments +
   implement the top 3 unimplemented scenarios by priority), and at least one real canary upgrade
   rehearsal for T6.
4. **After refactoring version-check.yml** (§6), extend it to every component in VERSIONS.md.
5. **P0/P1 test plan link audit** (AC 1) — a separate session that walks the issue tracker.
