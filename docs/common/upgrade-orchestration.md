# Upgrade Orchestration Model

This is the canonical design reference for narwhal#46. It defines the dependency
order for the platform and implements one complete, statically verifiable pilot:
cert-manager. It is not a claim that the platform has an automatic upgrade
orchestrator or that any live-cluster upgrade has been exercised.

## Scope and operating boundary

The Kakao Cloud cluster is destroyed. The pilot therefore validates GitOps desired
state only. A later live operation must first push the approved GitOps commit with
[`scripts/gitops/push-to-gitea.sh`](gitops-push.md), then perform the live gates
listed below. `kubectl apply` is not a durable path because Argo CD self-heal
reverts it.

## Platform dependency graph

An edge means the row on the left must be healthy before starting the row on the
right. Versions remain pinned in [`VERSIONS.md`](../../VERSIONS.md); an upgrade
proposal must state the source and target pins for every changed component.

The machine-readable component graph is
[`upgrade-waves.json`](upgrade-waves.json). It refines this conceptual ordering
against the deployed Argo CD Applications and separately pinned bootstrap
components. Applications that are configuration bundles or do not yet have an
independent upgrade contract remain in its `NOT_YET_MODELLED` ratchet table with
a reason. Its strategies and repository references define static planning inputs;
they do not implement component-specific upgrades or prove runtime health.

| Wave | Component | Depends on | Reason |
|---|---|---|---|
| 0 | Kubernetes control plane | approved etcd backup and node capacity | The API, scheduler, and CRD machinery are the substrate for every other rollout. |
| 1 | Cilium/CNI | Kubernetes control plane | Pod networking, Service routing, and kube-proxy replacement must settle before scheduling dependent workloads. |
| 2 | CSI/storage and SeaweedFS | Cilium | Stateful platform services need networked volumes and object storage before their controllers reconcile. |
| 3 | cert-manager | Cilium | Admission webhooks and certificate issuers must be ready before services request or rotate TLS material. |
| 4 | APISIX ingress and Istio | Cilium, cert-manager | Gateway routes and mesh workloads consume network reachability and certificates. |
| 5 | Argo CD/GitOps | Cilium, cert-manager, storage | It deploys the remaining desired state and needs repository/network/TLS dependencies available. |
| 6 | Keycloak and OpenBao | Argo CD, cert-manager, storage | Identity and secret services need GitOps reconciliation, TLS, and persistent data. |
| 7 | Harbor | Argo CD, cert-manager, storage, Keycloak | Registry storage, ingress TLS, and optional identity integration must be stable. |
| 8 | Prometheus/Grafana/Loki/Tempo | Argo CD, storage, Istio | Observability needs persistent backends and should not be changed before it can observe earlier waves. |
| 9 | Velero | storage, SeaweedFS, cert-manager | Backup locations and TLS must be healthy before relying on a backup or restore. |
| 10 | Portal and add-ons | APISIX, Istio, Argo CD, Keycloak, observability | User-facing services depend on routing, GitOps, identity, and their operational signals. |

The table is an ordering model, not an implementation of the other components'
upgrade strategies. Wave 0 (Kubernetes control plane and worker nodes) is
executed by the gated operator script [`scripts/ops/upgrade-k8s.sh`](../../scripts/ops/upgrade-k8s.sh)
(runbook and report schema: [`k8s-upgrade.md`](k8s-upgrade.md), narwhal#977);
other waves remain outside that script.

## Pilot: cert-manager

The source of truth is
[`gitops/charts/narwhal-apps/templates/cert-manager.yaml`](../../gitops/charts/narwhal-apps/templates/cert-manager.yaml).
It deploys chart `cert-manager` at `targetRevision: v1.20.2` into
`platform-system`, with CRDs enabled and Argo CD automated sync/self-heal. The
chart values now declare the following topology for controller, webhook, and
cainjector:

| Property | Declared value | Why |
|---|---|---|
| Replicas | 2 each | Each workload has a replacement candidate; controller and cainjector use leader election. |
| Strategy | `RollingUpdate`, `maxSurge: 1`, `maxUnavailable: 1` | Replace at most one replica at a time while allowing a temporary extra replica. |
| PDB | enabled, `minAvailable: 1` | A voluntary disruption cannot evict both replicas. |
| Spread | hostname, `maxSkew: 1`, `DoNotSchedule` | A two-pod workload does not deliberately co-locate when the cluster has suitable nodes. |

This is a rolling HA strategy, not recreate or HA failover. The webhook is the
availability-critical admission endpoint; the controller and cainjector preserve
reconciliation/injection continuity during the chart rollout. A PDB constrains
voluntary evictions only; it neither proves replica readiness nor protects a node
failure.

### Static preflight

Run before changing the chart pin:

```bash
scripts/cluster/preflight-cert-manager-upgrade.sh
```

It rejects a missing cert-manager chart pin, fewer than two replicas, missing
rolling-update limits, missing PDB declaration, or missing hostname topology spread
for each of the three deployments. It reads the GitOps Application only and does
not contact Kubernetes.

Before an actual upgrade, the live preflight must additionally establish all of
the following against the intended cluster:

- Each deployment has `status.readyReplicas == spec.replicas`.
- Each PDB reports `status.disruptionsAllowed >= 1` before a voluntary disruption.
- Ready pods are placed on distinct nodes as intended by the topology constraint.
- The `cert-manager-webhook` Service is reachable from the API server and its
  validating/mutating webhook configurations are present.
- Existing `Certificate` and `ClusterIssuer` resources are `Ready=True`.

The static script cannot establish any of these runtime facts.

### Checkpoint and rollback policy

Before creating the upgrade commit, capture a repository checkpoint:

```bash
scripts/cluster/capture-cert-manager-upgrade-checkpoint.sh \
  --output /safe/operator-controlled/cert-manager-<timestamp>
```

The checkpoint contains the Git commit, whether the Application manifest was
dirty, chart version pin, exact Application manifest, values snapshot, and SHA-256
hashes. It deliberately records `live_state_captured: false`; Kubernetes object
state, Helm release history, and certificate/Secret material are not available
from the repository and must be captured by a live runbook.

On a post-upgrade health-gate failure, the policy is: stop subsequent waves, retain
the failed revision and logs for audit, restore the checkpoint's chart pin and
values in a new Git commit, push it through `push-to-gitea.sh`, and observe the
same live gates. This is a rollback *model*, not an automatic rollback executor.
It must not delete CRDs, Certificates, Issuers, or Secrets as a generic rollback
step, because doing so can cascade-delete platform certificate resources.

### Post-upgrade health gates

The following live checks define success for this pilot, after Argo CD reports the
Application `Synced` and `Healthy`:

1. `cert-manager`, `cert-manager-webhook`, and `cert-manager-cainjector` each have
   `readyReplicas == spec.replicas` and `updatedReplicas == spec.replicas`.
2. No pod in `platform-system` selected by those components has `CrashLoopBackOff`
   during the five-minute observation window.
3. `cert-manager-webhook` serves admission requests from the API server, and both
   webhook configurations remain registered with a nonempty CA bundle.
4. All `ClusterIssuer` resources and every existing `Certificate` are `Ready=True`;
   no certificate has entered a new `Issuing=True`/`Ready=False` state during the
   observation window.
5. Every PDB permits at least one disruption only when its workload has the two
   declared Ready replicas; no availability alert for certificate expiry or webhook
   failure is firing.

## Static HA preflight for every component (R463)

`ha_preflight` in [`upgrade-waves.json`](upgrade-waves.json) classifies every
component whose strategy is `rolling` or `ha-failover`. `scripts/test/lib/check-upgrade-ha-preflight.py`
(R463) reads only the GitOps source and fails when:

- a component has no entry, is both enforced and allowlisted, or an entry names a
  component that is not modelled (new components must choose);
- an **enforced** workload (cert-manager controller, webhook and cainjector; istiod)
  has `replicaCount` below 2; no hostname `topologySpreadConstraints` (`maxSkew` an
  integer >= 1) or `podAntiAffinity` term whose `labelSelector` selects the workload's
  `pod_labels`; a `strategy.type` other than `RollingUpdate` (unset is the default and
  passes); explicit `maxSurge` and `maxUnavailable` whose numeric parts are both zero (`0`,
  `"0%"`; the apiserver rejects that strategy; key paths are declared per workload under
  `rolling`, for example istiod `rollingMaxSurge` and `rollingMaxUnavailable`). A
  percentage that only rounds to 0/0, such as `"0%"` with `"1%"`, is accepted because the
  Deployment controller rounds `maxSurge` up and raises a zero `maxUnavailable` to 1; an
  HPA (`autoscale` key paths, chart default declared) whose flag is not a boolean (Helm
  treats the string `"false"` as true) or that is enabled with a minimum below 2; or
  no PodDisruptionBudget that selects it (inline chart value, or a `resource` file whose
  selector matches the declared `pod_labels`);
- a PDB would block every voluntary disruption or protect nothing. Percentages are
  converted to pod counts rounded up for both `minAvailable` and `maxUnavailable`
  (as the disruption controller does, `intstr.GetScaledValueFromIntOrPercent`), so
  `minAvailable: 99%` of 2 replicas requires 2 and blocks every disruption, while
  `minAvailable: 0` and `maxUnavailable: 100%` protect nothing; setting both fields is
  also rejected;
- cert-manager (R79/R80 pilot) or istiod (first R463 enforced) is moved to the allowlist, or
  its workload declaration in the model (workload set, values path, `rolling`/`autoscale`
  key paths and `default_enabled`, `overlay`, `pdb`, `pod_labels`) differs from the
  declaration pinned in the checker (`PINNED`), so the model cannot be edited to skip a
  check; a component promoted to enforced later is pinned the same way;
- istiod: the chart merges `pilot.*` over the top-level values
  (`templates/zzy_descope_legacy.yaml`, `mustMergeOverwrite`), so the model declares
  `overlay: "pilot"` and every istiod check runs on the merged values (a `pilot.replicaCount: 1`
  or `pilot.autoscaleEnabled: true` is judged like the top-level key). Any `null` in the
  overlay is rejected (D-46-NULL-OVERLAY): Helm deletes a direct null (`pilot.replicaCount: null`
  drops replicas, `pilot.affinity: null` drops the anti-affinity) but keeps a nested one, and
  rejecting all nulls is simpler than modelling that. With the HPA on, `autoscaleMax` (chart
  default 5, declared as `default_max`) must be an integer >= `autoscaleMin` and >= 2: the chart
  renders the HPA only when enabled, min and max are all set, and drops `replicas` when enabled,
  so max 0 or null leaves one pod and max below min is rejected by the apiserver;
- an **allowlisted** component has no reason (at least 30 characters).

The allowlist records the gap between declared strategy and source and is the
follow-up list for #46: `openbao` declares `ha-failover` with `ha.enabled: false` and
one replica, `cilium` declares `ha-failover` but is bootstrap-installed, and apisix,
harbor, headlamp, prometheus-stack, loki, tempo, velero, velero-ui, seaweedfs and
metallb declare no HA contract (chart-default or single replicas, no PDB). Moving one to `enforced` requires
making the source satisfy the contract first; the gate was added without changing any
deployed value.

`pod_labels` and the key paths are declarations in `upgrade-waves.json`, not read
from the chart; a chart upgrade that renames labels or keys must update the model and
`PINNED` together. To demote a pinned component, edit `PINNED` in the checker (the diff is
visible in review); editing the model alone fails the gate. (An absent key means the chart default and is not judged, except an HPA whose
default is declared). `NARWHAL_TOPOLOGY=single` is not modelled: `scripts/gitops/apply-topology.sh` lowers
cert-manager and istiod replicas to one only in the published copy, so the repository
source keeps the HA contract this gate reads. It proves declared desired state, not
Ready replicas, `disruptionsAllowed` or node placement (live gates above). Limit: the
cert-manager chart renders `minAvailable: 1` for an enabled PDB with neither field set; the
gate requires one explicit field and rejects that, it does not read chart defaults. Limit: the
istiod `profile`/`compatibilityVersion` path (`zzz_profile.yaml`) that injects `pilot.*` is not
modelled; none of the current profiles touches replicas, rolling or `autoscaleMin`.

## Explicitly not implemented in this pilot

- Component-specific upgrade execution for Cilium, CSI/storage, APISIX,
  Istio, Argo CD, Keycloak, OpenBao, Harbor, observability, SeaweedFS, Velero,
  Portal, or other add-ons (Wave 0 Kubernetes is handled separately by
  [`scripts/ops/upgrade-k8s.sh`](../../scripts/ops/upgrade-k8s.sh), see [`k8s-upgrade.md`](k8s-upgrade.md)).
- Maintenance-window and approval workflow, which needs a live scheduling system.
- Multi-cluster staggered upgrades, blocked on unstarted narwhal#6.
- Actual automatic rollback execution, live health-gate execution, disruption or
  availability measurement, and post-upgrade smoke/regression automation, all of
  which require a live cluster.
- Automatic Helm/CRD diff collection, live-state input, and consumption of the #45 bundle
  diff for impact analysis; only the static first slice exists (see Upgrade impact analysis).
- Direct integration with the air-gap bundle; an operator must separately confirm
  the proposed target chart/images are present and admissible before a live upgrade.

## Upgrade impact analysis (#47)

`scripts/airgap/lib/analyze-upgrade-impact.py` analyses one candidate (component, current to
target) from desired state only and writes JSON and/or Markdown evidence. It keeps two verdicts
apart: `upgradable` (nothing known blocks it) and `safe_to_upgrade` (every risk input was supplied
and clean). A missing input is never "safe": it is listed in `unknown_inputs` and the verdict is
`"unknown"`.

```sh
python3 scripts/airgap/lib/analyze-upgrade-impact.py --candidate candidate.json --format both --out-dir evidence/
python3 scripts/airgap/lib/analyze-upgrade-impact.py --component istiod --current 1.30.0 --target 1.30.1 --k8s-minor 1.35
```

Options: `--candidate FILE` or `--component/--current/--target`, `--k8s-minor`, `--format json|md|both`,
`--out-dir DIR` (default is stdout; there is no default evidence path), `--root`, `--timestamp`
(RFC 3339, embedded only when given), `--mutation-verify`. Exit 0 on a verdict (including
`upgradable: false`), 2 on invalid input or an inconsistent wave graph.

Inputs: `docs/common/upgrade-waves.json` (read only), `docs/common/compatibility-matrix.json`, the
Argo CD Application `spec.destination.namespace`, and a candidate file validated against
`schemas/upgrade-candidate-1.0.schema.json` (`narwhal.upgrade-candidate/1`, unknown keys rejected;
`breaking_changes`, `api_changes`, `storage_migration`, `rollback` and `k8s_minor` are optional
and reported as unknown when absent). The matrix name `istio` is mapped to `istio-base`, `istiod`
and `ztunnel`; other components report compat `not-covered`; kubernetes is in range when the
target minor has a `supportedRows` entry. A covered row without `max` is `in-range-min-only` and an
unparseable `max` is `no-row`; both list `compat upper bound` as unknown. A component the matrix does
not cover is `not-covered` and lists `compat evidence` as unknown.

Output (`narwhal.upgrade-impact/1`): `graph` (transitive upstream and downstream, topological
order of the candidate plus dependents), `affected` (components and namespaces; bootstrap
components without an Application show `unknown`), `compat`, `ha_preflight` (enforced,
allowlisted or not-modelled), `storage`, `disruption`, `prerequisites` (dependency health gates,
compat row, R463 when enforced, backup when storage migrates), `rollback`, `upgradable`,
`safe_to_upgrade`, `unknown_inputs`, `limits`.

Decisions:

- D-47-LOCATION: next to `mini_jsonschema.py` and `diff-upgrade-bundle.py`; stdlib only, JSON input only.
- D-47-NO-NEW-META: no new metadata file and `upgrade-waves.json` is not edited (conflict-free with #46);
  breaking/CRD/storage/rollback facts come from the candidate file.
- D-47-EVIDENCE: no timestamp unless injected, no default output path; equal inputs give equal bytes.
- D-47-GRADE: `high` for a required storage migration, a high breaking change, a removed API without
  conversion, an out-of-range target, `ha-failover` that is only allowlisted, or 10 or more
  transitive dependents (about half of the 21 modelled components; kubernetes 20, cilium 19,
  cert-manager 10, istiod 4); `medium` for allowlisted rolling components, deprecated/version-bump
  APIs, removed APIs with a conversion webhook, medium breaking changes; `low` only for enforced
  HA with every input known and clean. A `low` outcome (no known risk, or only low-severity
  facts) with any missing input is `unknown`; a known `medium` or `high` is kept. `safe_to_upgrade`
  is true only when upgradable, `low` (so `unknown_inputs` is empty) and rollback supported; an
  irreversible storage migration overrides a declared rollback.
- D-47-VERSION-DELTA: current and target must fully match `v?MAJOR.MINOR[.PATCH][-pre]`, else they are
  unknown inputs (checked in the tool, not only by the schema pattern). Target older than current is a
  downgrade and target equal to current is a no-op: both `upgradable: false` with the reason recorded.
  A major change, a minor skip (more than one minor) or a pre-release target is at least `medium`;
  for `kubernetes`, which does not allow skipping minors, a skip or major change is `upgradable: false`.
- D-47-CONTRADICTION: a candidate whose facts contradict each other (rollback `supported` against
  `method: none`, storage `required` against `kind: none`, or `required: false` with `reversible: false`)
  is rejected with exit 2 rather than guessed, so an operator error never becomes a verdict.

Out of scope: Helm values/schema diff, automatic CRD diff, image/chart bundle linkage, consuming
the #45 bundle diff, live cluster state, VERSIONS.md parsing. The inputs are claims by the operator;
the tool does not verify them. R467 (`--mutation-verify`) runs the real tool against mutated
graphs and candidates plus the istiod (low, safe) and openbao (high) goldens; the harness lives in
`analyze-upgrade-impact-mutations.py`.

## Candidate bundle dependency dry-run (#45/#47)

`diff-upgrade-bundle.py` compares complete bundle snapshots. Declared dependencies
must exist in the candidate, matching `verify-upgrade-bundle.py`; a dependency
removed from the candidate is reported missing even if the current bundle includes
it. JSON `missing_dependencies` and the text report carry the same warning.
The diff remains a reporting tool (exit 0); promotion must also run the existing
bundle verifier, which rejects missing dependencies. Delta bundles are not inferred
from the current cluster or current manifest.

## Upgrade license evidence (#53)

The offline bundle dry-run classifies license-only metadata changes as `updated`,
even if version and digest stay equal. Updated JSON entries retain `license` as
the candidate license and add `old_license`/`new_license`; text exports show both.
This report identifies license review changes; it does not approve new licenses
or replace the existing forbidden-license promotion verifier. Whole transitive
SBOM dependency/license diffs still require complete build inventory.

## Upgrade digest identity validation (#45)

The bundle metadata verifier accepts `sha256:` plus exactly 64 hexadecimal digits
or `sha512:` plus exactly 128 hexadecimal digits. These checks also run without
the optional `jsonschema` package. Null/non-string values, wrong algorithm widths,
unsupported algorithms and trailing characters fail intake validation. This is
syntax evidence; the separate bundle-content verifier is still required to prove
that artifact bytes match a declared digest.

## Upgrade bundle freshness (#124)

`promote-upgrade-bundle.sh` rejects a staged bundle whose `created_at` is older than
`UPGRADE_BUNDLE_MAX_AGE_DAYS` (default 90; valid range above 0 up to 3650, and 0 does
not disable the check). Accepting a stale-but-legitimate bundle means raising this
variable deliberately, as a reviewed decision; the promote error names it. `--rollback`
does not run the verifier, so it applies no freshness check.
