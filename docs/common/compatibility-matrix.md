# Kubernetes and OSS Compatibility Matrix and Support Policy

English | [한국어](compatibility-matrix-ko.md)

This document separates the version combinations declared in the repository from verification evidence. An install pin is the basis for the actual deployment input; by itself it does not mean a compatibility test or an upstream support guarantee. There is no automated matrix that stores verification results per current release identifier.

## Status definitions

| Status | Criteria |
|---|---|
| `pinned` | An install script or GitOps manifest fixes the version. Not a compatibility/support verdict. |
| `declared-compatible` | `VERSIONS.md` declares a compatible range, but this document could not confirm per-combination test evidence. |
| `tested-static` | The pin and manifest conditions passed the repository's static checks. Not runtime compatibility evidence. |
| `tested-runtime` | The scenario was actually run and its result recorded on a specified Narwhal release, architecture and cluster. The evidence this document was written from currently shows no record for such a combination. |
| `deprecated` / `unsupported` | Respectively, a state with an approved removal plan / a state in which policy refuses deployment. Requires the basis for the verdict and an effective date. The declared status per component is recorded in `supportPolicy` of [compatibility-matrix.json](compatibility-matrix.json) and follows the "Support tier record" section below. |

`pinned` in the current version table is not a synonym for the support status `supported`. EOL/EOS dates must be confirmed from upstream and per-product lifecycle evidence. A date that could not be confirmed is left as `unknown`.

## Current repository pin inventory

Versions listed are values confirmed both by the declarations in [VERSIONS.md](../../VERSIONS.md) and by the install sources. `Direct source` identifies the actual place where a value is applied; for further detailed pins, see that file and `VERSIONS.md`.

| Layer / component | Currently declared pin | Direct source / notes | Status |
|---|---|---|---|
| Kubernetes | `v1.38.0`; kubeadm/kubelet/kubectl are also installed with `K8S_PATCH_VERSION` (`v1.38.0`) (the kubeadm/kubelet/kubectl rows of `VERSIONS.md` carry the same value and `check-version-consistency.sh` checks them together) | `K8S_PATCH_VERSION` in `Vagrantfile`, `scripts/common/03-k8s-install.sh`, `scripts/cluster/02-init-cluster.sh`. Control plane and node tool patches are declared differently from each other | pinned (default since 2026-12-17; the upgrade path was live-verified on 2026-12-17, the single-node `vagrant-narwhal` now runs `v1.38.0` after two `scripts/ops/upgrade-k8s.sh` hops via `v1.37.4`; a fresh install is verified statically only); skew needs a separate gate |
| OS | Ubuntu `26.04 LTS`; Vagrant box `v0.3.1` (vmware_desktop arm64, GitHub Pages catalog) | box and `box_version` pin in `Vagrantfile`; there is no guarantee that the Kakao node OS equals this value. The only supported OSes are Ubuntu `24.04`/`26.04`; `require_supported_os` in `scripts/common/lib.sh` (D-959-OS-GUARD, R462) rejects any other OS in the 5 node apt scripts (Vagrant) and the Kakao ssh preflight (`scripts/cloud/lib-ssh.sh`) before changing the node. To deliberately test another Ubuntu release, export `NARWHAL_ALLOW_UNSUPPORTED_OS=1` on the operator host (forwarded to nodes, prints a warning, unsupported). Rocky/RHEL support is out of scope (#299) | pinned (Vagrant) |
| containerd | Ubuntu 24.04/26.04 both distro default `2.x` (no 1.7-series pin) | `scripts/common/02-containerd.sh` installs the repository default when `CONTAINERD_VERSION` is unset and prints the actually installed version. Ubuntu 26.04 (Resolute) apt archive (amd64/arm64, checked 2026-12-14) serves `2.2.2-0ubuntu1.2` and has no 2.4 package; 2.2.2 uses `config.toml` `version = 3`. Not a fixed patch | unpinned runtime version |
| CNI | Cilium `v1.20.5`; CLI `v0.20.3`; Hubble `v1.20.5` | `scripts/cluster/03-cni-install.sh`; `CNI_PLUGIN` defaults to `cilium`; the script also contains a Calico alternative pin | pinned (default path) |
| APISIX / ingress | APISIX app `3.21.0`, chart `3.1.0`; Ingress Controller `1.8.4` | GitOps `apisix.yaml`; ingress controller details in `VERSIONS.md` and the related manifests | pinned; chart 3.1.0 e2e CI tests Kubernetes `v1.37.0` (`apache/apisix-helm-chart` `.github/workflows/ci.yaml` at `apisix-3.1.0`), Narwhal 1.36/1.37 untested; controller 2.2.0 frozen (`docs/runbooks/apisix-ingress-2x-migration.md`: `GatewayProxy`, experimental Gateway API CRDs, ADC full-sync cutover) |
| Istio ambient | Istio, `istio-cni`, `ztunnel` `v1.32.1` | `gitops/charts/narwhal-apps/templates/istiod.yaml`, `gitops/charts/narwhal-apps/templates/istio-cni.yaml`, `gitops/charts/narwhal-apps/templates/ztunnel.yaml`; order: istiod → istio-cni → ztunnel | pinned |
| CSI / storage | NFS CSI chart `4.13.6`; SeaweedFS chart `4.58.0` / app `v4.58` | `scripts/cluster/04-addons.sh`, `gitops/charts/narwhal-apps/templates/seaweedfs.yaml`, `scripts/cluster/08-4-storage.sh`; NFS CSI `4.13.6` and SeaweedFS `4.58.0` are separate chart pins | pinned |
| Identity / secrets | Keycloak and Operator `26.8.3`; OpenBao chart `0.30.8` / app `v2.7.3` | `scripts/cluster/11-keycloak.sh`, GitOps `openbao.yaml`, `VERSIONS.md` | pinned; upstream states Kubernetes 1.30+ as the earliest tested (chart `kubeVersion >= 1.30.0-0`, openbao-helm README); 1.36/1.37 not stated, untested |
| GitOps | Argo CD `v3.6.7`; Gitea `v28.4.0` / chart `12.7.0` | `scripts/cluster/13-argocd.sh`, `scripts/cluster/12-gitea.sh` | pinned; Gitea/chart state no Kubernetes version support (chart 12.7.0 README and Chart.yaml name none): 1.36/1.37 untested |
| Registry | Harbor `v2.16.0`, chart `1.20.0` | `gitops/charts/narwhal-apps/templates/harbor.yaml`; 7 versioned official multi-arch images (docker.io/goharbor official images; valkey-photon replaces redis-photon) pinned; for the disabled exporter, see the description in `VERSIONS.md` | pinned; chart 1.20.0 CI lists Kubernetes 1.35-1.37 (harbor-helm integration workflow), not run on Narwhal: 1.36/1.37 untested |
| Observability | kube-prometheus-stack chart `96.4.0`; Loki chart `22.2.0`; Tempo app `v3.1.2` / chart `3.2.2`; Alloy chart `4.6.4`. VERSIONS.md-only: Loki app `v3.7.11` | `gitops/charts/narwhal-apps/templates/prometheus-stack.yaml`, `loki.yaml`, `tempo.yaml`, `k8s-monitoring.yaml`, `VERSIONS.md`; Loki app version is recorded in `VERSIONS.md` | pinned; VERSIONS.md-only token WARN; Loki chart `kubeVersion >= 1.25.0-0` (chart `22.2.0` Chart.yaml), Tempo chart `3.2.2` declares no `kubeVersion`; neither project states 1.36/1.37 support, untested; Tempo 3 upgrade is gated by the block audit in `docs/runbooks/tempo-3-upgrade.md` |
| Backup | Direct chart `12.2.6`; AWS plugin image `v1.15.0`; VERSIONS.md-only app `v1.19.0` | `gitops/charts/narwhal-apps/templates/velero.yaml`, `scripts/cluster/08-4-storage.sh`, `VERSIONS.md`; chart and plugin are direct source pins; `VERSIONS.md` records the Velero app version | pinned; app version WARN |
| Portal | Direct Narwhal Portal image `1.1.43`, Valkey `9.2.2-alpine`; VERSIONS.md-only Next.js `16.5.1` | `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml`, `scripts/cluster/13-argocd.sh`, `gitops/resources/openbao-backup.yaml`, `VERSIONS.md`; the manifest and scripts pin the Portal image and Valkey `9.2.2-alpine` (`manifest-pin` digest), while `VERSIONS.md` alone records its Next.js version | pinned; framework version WARN; Valkey upstream states no Kubernetes version support (`valkey-io/valkey`, `valkey-io/valkey-container`): 1.36/1.37 untested |
| Runtime security | Falco chart `9.2.2` / app `0.45.2`; falcosidekick `2.35.1` | `gitops/charts/narwhal-apps/templates/falco.yaml`, `VERSIONS.md`; `modern_ebpf` driver; the rules (falco-rules) and the container plugin are built into the Falco image and falcoctl is disabled (air-gap). The falcosidekick subchart 0.14.1 states appVersion 2.31.1 in Chart.yaml and its default image is 2.32.0, but D-FALCO-SIDEKICK pins 2.35.1, and the Alertmanager endpoint is api/v2/alerts (Alertmanager 0.27+ returns 410 for v1). Kernel 7.0 (Ubuntu 26.04 Vagrant) has only upstream issue/release evidence and has not been observed on this repository's nodes | pinned; kernel 7.0 unverified |
| Other major add-ons | Direct: cert-manager chart `v1.21.3`; CNPG app `v1.31.0` / chart `0.30.0`; Kyverno chart `3.10.0`; MetalLB chart `v0.16.2`; metrics-server app `v0.9.1`; Headlamp chart/app `v0.46.0`; Chaos Mesh chart/app `v2.8.10`. VERSIONS.md-only: Kyverno app `v1.20.0`, metrics-server chart `3.14.0` (carries app 0.9.0; no chart ships 0.9.1 yet; the install uses the manifest, so no effect) | `gitops/charts/narwhal-apps/templates/cert-manager.yaml`, `gitops/charts/narwhal-apps/templates/kyverno.yaml`, `gitops/charts/narwhal-apps/templates/metallb.yaml`, `gitops/charts/narwhal-apps/templates/headlamp.yaml`, `gitops/charts/narwhal-apps/templates/chaos-mesh.yaml`, `scripts/cluster/04-addons.sh`, `scripts/cluster/07-cnpg.sh`, `VERSIONS.md`; only the labelled VERSIONS.md-only tokens rely on that inventory | pinned; VERSIONS.md-only tokens WARN |

[VERSIONS.md](../../VERSIONS.md) is the primary reference for all detailed versions and exception reasons. The compatibility table there is treated only as the declared range below and is not read as a table of tested combinations.

## Declared Kubernetes compatibility range and skew

The current compatibility table in `VERSIONS.md` declares the following ranges.

| Kubernetes minor | Cilium | csi-driver-nfs | Istio |
|---|---|---|---|
| `v1.38` | `v1.20+` | `v4.13+` | `v1.32–v1.32` |
| `v1.37` | `v1.20+` | `v4.13+` | `v1.32–v1.32` |
| `v1.36` | `v1.20+` | `v4.13+` | `v1.30–v1.32` |
| `v1.35` | `v1.19+` | `v4.13+` | `v1.29–v1.32` |
| `v1.34` | `v1.17+` | `v4.11+` | `v1.28–v1.30` |
| `v1.33` | `v1.16+` | `v4.10+` | `v1.27–v1.29` |

This table does not contain runtime results, per-release support periods, or the compatibility of other components. The `v1.35` and `v1.36` minimum-version rows match the current pins (`Cilium 1.20.5`, CSI `4.13.6`, Istio `1.32.1`), but neither row is promoted to evidence of a Narwhal integration test: `v1.36` is statically declared compatible from upstream matrices (`Cilium 1.20` tested on `1.33-1.36` per <https://docs.cilium.io/en/stable/network/kubernetes/compatibility/>, `Istio 1.30-1.32` covering `1.36`, `csi-driver-nfs 4.13+` `1.21+` GA) and remains **untested** on a live cluster. The `v1.37` row (the intermediate hop of the `1.36.8` -> `1.37.4` -> `1.38.0` upgrade) and the `v1.38` row (the default since 2026-12-17) are static declarations, never `tested-runtime`: their Cilium cell `v1.20+` only lets the pinned Cilium `1.20.5` stay on those minors, and Cilium `1.20` + Kubernetes `1.37`/`1.38` is **upstream-untested** (the Cilium `1.20` matrix lists `1.33-1.36`; its `main` branch lists `1.34-1.37`, no `1.38`; no GA `1.21` exists yet). The Istio cell is `v1.32` only because `1.32` is the one minor whose recorded support covers `1.37` (2026-12-14 reading); no Istio statement for `1.38` was found, and the Istio `1.32.1` waypoint Gateway controller issue istio/istio#61940 (managed Gateway deployment controller wedged on Kubernetes 1.36+; fix PR merged to master 2026-12-16, not in `1.32.1`) applies to the repo's `istio-waypoint` Gateway already on `1.36`. cert-manager `v1.21.3` states support up to `1.36`. The two-hop upgrade of `vagrant-narwhal` to `v1.38.0` was executed live on 2026-12-17 (both hops PASS); that is an upgrade-path result for the single-node topology, not a support statement for Cilium, cert-manager or Istio, and a fresh install of `1.38`, HA, airgap and a conformance run were not exercised.

Kubernetes skew verdicts must be based on the official upstream policy of each upgrade target version. What can be confirmed in the repository is that `scripts/common/03-k8s-install.sh` installs kubeadm, kubelet and kubectl all with `K8S_PATCH_VERSION` (`1.38.0`) and that `scripts/cluster/02-init-cluster.sh` also records `v1.38.0`; the skew between the install pins is therefore 0. The three rows in `VERSIONS.md` once drifted to `1.35.5` but have been corrected, and `check-version-consistency.sh` compares them with the same pin. **PROPOSED:** a preflight checker compares the minor/patch relationship of control-plane, kubeadm, kubelet and kubectl with the supported upstream skew rules, and exits `BLOCKED` when the policy-basis version is missing or the difference falls outside the allowed range. This document does not redefine the upstream allowed range on its own.

## Support policy and upgrade order

1. The configuration of a Narwhal release is identified by the Git commit together with the target it is applied to (ARM64 Vagrant or AMD64 Kakao). Live runtime state is not inferred from the commit alone.
2. A candidate supported combination records every direct pin, the chart's actual app image overrides, the architecture, the OS and the runtime version. A version that cannot be confirmed is not guessed but treated as `unknown`.
3. Compatibility is judged in the following order: Kubernetes/control plane → CNI → CSI/storage and SeaweedFS → cert-manager → APISIX/Istio → Argo CD/GitOps → Keycloak/OpenBao → Harbor → observability → Velero → Portal/add-ons. This order summarizes the dependency waves of [upgrade-orchestration.md](upgrade-orchestration.md) and does not replace each component's execution procedure.
4. First pass `declared-compatible` and the skew gate, next the static manifest/chart and offline artifact checks, and after that record runtime health and smoke evidence on the target architecture. A state that has not passed or has not been run is not shown as a supported combination.
5. If a wave fails or its evidence is incomplete, entry into the next wave is blocked. A Kubernetes upgrade needs a provider/node drain plan and separately approved work. The cert-manager pilot in `docs/common/upgrade-orchestration.md` is a static GitOps pilot and does not prove a live upgrade run or automatic rollback.

**Support tier record (D-26-SUPPORT-POLICY, D-26-DECLARED-STATUS):** `supported` / `maintenance` / `deprecated` / `unsupported` / `unknown` are *declared* per component and per minor in `supportPolicy` of `compatibility-matrix.json`. The status is not computed automatically from dates. These tiers are upstream lifecycle declarations and do not mean that Narwhal passed a per-combination runtime test (separate from `tested-runtime` evidence). `unknown` is an absence of data, not a support approval. The validator (R238) catches only contradictions against `supportPolicy.asOf`, so that CI does not break depending on the date.

## Offline verification path

The offline checks currently possible are consistency checks of fixed repository inputs and internal-completeness checks of bundles. A step that needs an external registry or an upstream EOL lookup is not offline evidence.

| Purpose | Command/input | Verdict scope and limits |
|---|---|---|
| Representative version sync | `scripts/ci/check-version-consistency.sh` | Compares `VERSIONS.md` with some of the Kubernetes, Cilium/CLI, Argo CD, Keycloak and APISIX chart pins. Not a check of the full component matrix |
| Air-gap image list and bundle | `scripts/airgap/09-verify-bundle-completeness.sh --bundle <bundle-dir>` | Checks the correspondence of images.txt, manifest, OCI layout and `image-digests.tsv` and the actual bundle files. Does not judge whether the source images form a correct Kubernetes combination |
| Chart reference/source check | `scripts/airgap/lib/check-required-charts.py`, `scripts/airgap/lib/check-chart-upstream-sources.py` | Checks bundled chart/version coverage of install references and the upstream source mapping. Does not guarantee that the charts run successfully or are compatible |
| Manifest static regression | `scripts/test/regression-check-kakao.sh --static` | Repository-specific static regression checks. A run without `--runtime` is not cluster health evidence |
| Upgrade order/static pilot | `scripts/cluster/preflight-cert-manager-upgrade.sh` | Checks only the cert-manager GitOps shape. Not an approval gate for upgrading other components |

**PROPOSED offline matrix gate:** take the release manifest and the air-gap bundle as input and compare every component's expected chart/image/binary pin with the actual local artifact metadata/digest. It must output `PASS` in an isolated run that satisfies the no-external-access requirement, and return a non-zero exit code for missing/duplicate/undetermined pins, an unstated support range, a digest mismatch, or a failure of a required static regression. The output records the release id, git commit, architecture, each component's expected/resolved version and digest, the check names/results, and the failure reasons. The repository currently has neither this integrated checker nor a per-release evidence schema.

## Support tier record format

The top-level `supportPolicy` of `compatibility-matrix.json` (`schemaVersion` 2) is the implemented record. The meaning of `supportedRows` and `pinned` is unchanged, and the fields read by the #47 analyzer and the upgrade bundle check have not changed. Since neither consumer reads `schemaVersion`, the value was raised from 1 to 2, and only the R238 validator pins the format.

```json
"supportPolicy": {
  "asOf": "YYYY-MM-DD",
  "components": {
    "<component>": {
      "source": "https://...", "checkedAt": "YYYY-MM-DD", "policy": "<summary of basis>",
      "releases": { "<minor>": {"status": "supported", "eol": "YYYY-MM-DD|null", "recommendation": "stay"} }
    }
  }
}
```

- The target components are `kubernetes`, `cilium`, `csi-driver-nfs` and `istio`, and include the minor of each pin and the minors that `supportedRows` points to.
- `eol` is filled in only when the source publishes a date. Unpublished is `null` (`unknown` in the table). The optional field `maintenanceFrom` is the upstream maintenance start date, and `reason` is the reason for setting `unsupported` before EOL.
- `recommendation` is one of `stay`, `upgrade-to:<minor>` (must be a minor higher than itself in the same component and supported/maintenance), or `no-upstream-policy`. `deprecated` is not used in the current data because none of the four upstreams publishes that concept, but it stays in the enum. Kubernetes 1.36 (`v1.36.8`, maintenance 2027-04-28, EOL 2027-06-28) is the minor the live cluster ran before the 2026-12-17 upgrade, Kubernetes 1.37 (`v1.37.4`, maintenance 2027-08-28, EOL 2027-10-28) was the intermediate upgrade hop and Kubernetes 1.38 (`v1.38.0`, GA 2026-12-16, maintenance 2027-12-28, EOL 2028-02-28) is the default and the live cluster's current minor; all three are declared in `supportedRows` (Cilium 1.20 upstream-untested on 1.37/1.38).
- `releaseDates` and `coolingExceptions` (optional top-level keys, read by `scripts/ops/upgrade-k8s.sh`, D-K8SUP-COOLING / D-K8SUP-COOLING-OWNER): `releaseDates` maps an exact `vX.Y.Z` to its ISO release date so the 7-day cooling gate needs no `--release-date`. `coolingExceptions` maps one exact `vX.Y.Z` to `{decidedOn, reason}` and lets that single version pass the 7-day window with a loud `COOLING EXCEPTION` gate reason; it never matches a minor or a range, an empty `reason` fails closed and every other fresh version still fails. The only entry is `v1.38.0` (owner decision 2026-12-13/17: no cooling window for OSS upgrades; it matures on 2026-12-23, after which the entry is dead weight to delete). The validator (R238) requires an exact key, an ISO `decidedOn`, a non-empty `reason` and a matching `releaseDates` entry.
- 1.33/1.34 are already EOL, but they are not removed from `supportedRows`, so that the input of the #47 analyzer (R467) does not change; they are only marked `unsupported`. The declared row table is the compatibility range, and the table below carries the support status.
- Validator FAIL: the pin's minor is missing from the policy or is `unsupported`; `source`/`checkedAt` missing; `eol` at or before `asOf` but `supported`/`maintenance`/`deprecated`; `unsupported` without a reason while EOL is after `asOf`; a Kubernetes minor of `supportedRows` or a min/max boundary minor of each component missing from the policy (minors inside the range are not enforced because there is no upstream minor list); a component pin outside the range of its Kubernetes row; a mismatch between the table below and the JSON; an `upgrade-to` target that is missing from the policy, is not supported/maintenance, or is not higher than itself (same minor included). WARN (rc 0): the pin's EOL within 30 days of `--now` (default `asOf`) (after EOL included); `checkedAt` more than 90 days older than `asOf`; `eol` null while in a supported status; the pin's status is `unknown`; status still `supported` after `maintenanceFrom`; the pin's `upgrade-to` target outside the `supportedRows` range of the current Kubernetes row. A pin whose EOL has already passed is shown separately as "passed EOL".

## EOL/EOS data and unresolved scope

The table below holds the same values as `supportPolicy`, and R238 checks that it matches the JSON. The sources are official pages whose original text was checked on 2026-12-08. A value that could not be confirmed is `unknown`, and dates are not guessed.

| Component | minor | Status | EOL | Recommendation | Checked | Source |
|---|---|---|---|---|---|---|
| `kubernetes` | `1.33` | `unsupported` | 2026-06-28 | `upgrade-to:1.35` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.34` | `unsupported` | 2026-10-27 | `upgrade-to:1.35` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.35` | `supported` | 2027-02-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.36` | `supported` | 2027-06-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.37` | `supported` | 2027-10-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.38` | `supported` | 2028-02-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `istio` | `1.27` | `unsupported` | 2026-04-07 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.28` | `unsupported` | 2026-07-01 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.29` | `unsupported` | 2026-10-15 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.30` | `supported` | 2026-12-16 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.31` | `supported` | unknown | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.32` | `supported` | unknown | `stay` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `cilium` | `1.16` | `unsupported` | unknown | `upgrade-to:1.19` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `cilium` | `1.17` | `unsupported` | unknown | `upgrade-to:1.19` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `cilium` | `1.19` | `supported` | unknown | `upgrade-to:1.20` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `cilium` | `1.20` | `supported` | unknown | `stay` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `csi-driver-nfs` | `4.10` | `unknown` | unknown | `no-upstream-policy` | 2026-12-13 | `https://github.com/kubernetes-csi/csi-driver-nfs` |
| `csi-driver-nfs` | `4.11` | `unknown` | unknown | `no-upstream-policy` | 2026-12-13 | `https://github.com/kubernetes-csi/csi-driver-nfs` |
| `csi-driver-nfs` | `4.13` | `unknown` | unknown | `no-upstream-policy` | 2026-12-13 | `https://github.com/kubernetes-csi/csi-driver-nfs` |

Caveats per source:

- Kubernetes: 1.35 maintenance starts 2026-12-28, EOL 2027-02-28 (source table). This matches the 1.35 end date in `VERSIONS.md`.
- Istio: the policy is support until 6 weeks after the N+2 minor release, and 1.30's EOL of 2026-12-16 is the value upstream marks as "Expected". For 1.31 only `~Mar 2027 (Expected)` and for 1.32 only `~Jun 2027 (Expected)` is published, which is not a date, so they are `unknown`.
- Cilium: the 3 most recent minors (1.18/1.19/1.20) are maintained and anything older is considered EOL. The date column of the README table is the release date, not EOL. 1.16/1.17 are `unsupported` by policy, but no EOL date is published.
- csi-driver-nfs: the README has no support policy or EOL (the compatibility table states only Kubernetes `1.21+` and GA status). Hence `unknown` / `no-upstream-policy`.

The Istio pin moved to `1.32.1` on 2026-12-13 (supportedRows Kubernetes 1.35 Istio `max` raised to 1.32; upstream lists Kubernetes 1.33-1.37 as supported by 1.32). The 1.30 EOL (2026-12-16, Expected) is therefore no longer a pin warning. Kubernetes 1.35 enters maintenance on 2026-12-28; after that date (`--now`), if the status is still `supported`, the validator emits `WARN` (rc 0). All of the warnings above emit only `WARN`.

The EOL/EOS of the remaining OSS, Ubuntu, containerd, Portal/Next.js and add-ons is not in this table and is `unknown`.

**PROPOSED:** for every release, store per-component EOL/EOS dates, the date the upstream evidence was collected, the replacement/upgrade recommendation and the last allowed release. When a date passes or the evidence is stale, re-evaluate release support, and decide recommendations after reviewing data migration/API/CRD changes and frozen-component conditions. In particular, the freeze/hold reasons in `VERSIONS.md`, such as APISIX Ingress Controller 2.x, Velero UI and the Tempo 2.10.x transition conditions, stay in place until evidence for lifting them appears.

## Issue items not yet satisfied

- A source of truth that generates/preserves the `tested` combinations per release. `supportPolicy` is an upstream lifecycle declaration, not combination test evidence.
- An automatic compatibility checker and support status for the full scope (OS/runtime/ingress/GitOps/identity/registry/observability/backup/Portal/add-ons). `supportPolicy` currently holds only Kubernetes, Cilium, csi-driver-nfs and Istio.
- An EOL/EOS inventory outside the four components above and the basis for regular updates. When `checkedAt` exceeds 90 days it only emits a WARN.
- Automatic linkage among the air-gap bundle, upgrade prerequisite gate, impact analyzer and compatibility regression results. The analyzer does not read `supportPolicy` yet.
- Live integration evidence per multi-architecture combination. The bundle completeness and static check results in existing documents do not substitute for it.

## Component Kubernetes 1.36 / 1.37 / 1.38 Support Inventory

Upstream Kubernetes compatibility checked on `2026-12-14` for the pinned Narwhal components. **Untested stays untested**: upstream listings do not replace a live Narwhal cluster run on `v1.36.8` or `v1.37.4`. Update 2026-12-14: the local single-node cluster `vagrant-narwhal` was live-upgraded from `v1.35.7` to `v1.36.8` with `scripts/ops/upgrade-k8s.sh`; afterwards 62/62 Argo CD applications were `Synced`/`Healthy`, no pod was unhealthy, `readyz` was ok and `test-sso.sh` ended 143 PASS / 0 FAIL / 1 WARN. `single-node live-ok` in the column below means exactly that aggregate platform run on the single-node topology; it is neither a per-component conformance test nor evidence for HA, multi-arch or `v1.37.4` (still `untested`).

Update 2026-12-17: `v1.38.0` (GA 2026-12-16) is the default install at the owner's request and `v1.37.4` the intermediate upgrade hop; the upgrade of the single-node `vagrant-narwhal` through both was executed live on 2026-12-17 (both hops PASS), a fresh install was not; every `1.37`/`1.38` cell stays `untested`. Upstream statements re-read for `1.38` (read 2026-12-17; the 12-14 rows below are unchanged): Cilium `v1.20.5` e2e-tests `1.33-1.36` only (v1.20 branch `Documentation/network/kubernetes/compatibility.rst`), its `main` lists `1.34-1.37`, no `1.38`, and cilium/cilium#50558 ("Update tests and libraries to v1.38.0") is open; cert-manager `v1.21.x` states `1.33-1.36`; Istio `1.32.1` has no `1.38` statement and the waypoint Gateway controller issue istio/istio#61940 is fixed only after `1.32.1` (PR #63371 on master, release-1.30 backport #63388 open); CloudNative-PG `1.31` supports `1.35-1.37`, tests no `1.38`; Argo CD `3.6` tests `1.34-1.37`; Velero `1.19` expects `1.18-latest` and tested `1.36.5`/`1.37.1`; kube-prometheus `release-0.19` and kube-state-metrics `v2.21.0` list up to `1.37`. Kubernetes `1.38` also rejects OIDC JWKS RSA keys larger than 4096 bits (go-jose v4.1.7): check the Keycloak realm signing key size before the second hop. Sources: `docs.cilium.io` compatibility page, `cert-manager.io/docs/releases/`, `istio.io/latest/docs/releases/supported-releases/`, `cloudnative-pg` `docs/src/supported_releases.md`, `argo-cd` `tested-kubernetes-versions.md`, `velero` README, `kubernetes/kubernetes` `CHANGELOG-1.38.md`.

| Component | Repo Pin | Upstream K8s Support | Narwhal Status (1.36 / 1.37) | Source URL (read 2026-12-14) |
|---|---|---|---|---|
| Cilium | `v1.20.5` | `1.33–1.36` tested; `1.37` not listed | single-node live-ok / untested | `https://docs.cilium.io/en/stable/network/kubernetes/compatibility/` |
| Istio | `v1.32.1` | `1.33–1.37` tested | single-node live-ok / untested | `https://istio.io/latest/docs/releases/supported-releases/` |
| cert-manager | `v1.21.3` | `1.33–1.36` supported; `1.37` not listed | single-node live-ok / untested | `https://cert-manager.io/docs/releases/` |
| Argo CD | `v3.6.7` | `1.34–1.37` tested | single-node live-ok / untested | `https://argo-cd.readthedocs.io/en/stable/operator-manual/tested-kubernetes-versions/` |
| Kyverno | `v1.20.0` (chart `3.10.0`) | `1.34–1.37` tested | single-node live-ok / untested | `https://kyverno.io/docs/installation/releases/` |
| CloudNative-PG | `v1.31.0` (chart `0.30.0`) | `1.35–1.37` supported | single-node live-ok / untested | `https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/main/docs/src/supported_releases.md` |
| Velero | `v1.19.0` (chart `12.2.6`) | `1.18–latest` expected; `1.36.5`, `1.37.1` tested | single-node live-ok / untested | `https://raw.githubusercontent.com/vmware-tanzu/velero/main/README.md` |
| csi-driver-nfs | `4.13.6` | `1.21+` GA (no EOL policy) | single-node live-ok / untested | `https://raw.githubusercontent.com/kubernetes-csi/csi-driver-nfs/master/README.md` |
| metrics-server | `v0.9.1` | `1.34+` (`0.9.x`) | single-node live-ok / untested | `https://raw.githubusercontent.com/kubernetes-sigs/metrics-server/master/README.md` |
| Harbor | `v2.16.0` (chart `1.20.0`) | Chart CI tests `1.35.8`, `1.36.4`, `1.37.0` | single-node live-ok / untested | `https://raw.githubusercontent.com/goharbor/harbor-helm/v1.20.0/.github/workflows/integration.yaml` |
| OpenBao | `v2.7.3` (chart `0.30.8`) | Chart `kubeVersion >= 1.30.0-0`; `1.36/1.37` unstated | single-node live-ok / untested | `https://github.com/openbao/openbao-helm` |
| Keycloak / Operator | `26.8.3` | No per-minor K8s matrix published | single-node live-ok / untested | `https://www.keycloak.org/operator/installation` |
| kube-prometheus-stack | chart `96.4.0` | Chart `kubeVersion >= 1.25.0-0`; `1.36/1.37` unstated | single-node live-ok / untested | `https://raw.githubusercontent.com/prometheus-community/helm-charts/kube-prometheus-stack-96.4.0/charts/kube-prometheus-stack/Chart.yaml` |
| Loki / Tempo | Loki chart `22.2.0`, Tempo chart `3.2.2` | Loki `>= 1.25.0-0`; Tempo unstated; `1.36/1.37` unstated | single-node live-ok / untested | `https://github.com/grafana-community/helm-charts` |
| MetalLB | `v0.16.2` | Chart `kubeVersion >= 1.19.0-0`; `1.36/1.37` unstated | single-node live-ok / untested | `https://raw.githubusercontent.com/metallb/metallb/v0.16.2/charts/metallb/Chart.yaml` |
| kube-vip | `v1.3.2` | No per-minor K8s matrix published | single-node live-ok / untested | `https://github.com/kube-vip/kube-vip/releases/tag/v1.3.2` |
| Gateway API | `v1.6.3` | Standard channel; no `1.36/1.37` test matrix | single-node live-ok / untested | `https://github.com/kubernetes-sigs/gateway-api/releases/tag/v1.6.3` |
| Gitea | `v28.4.0` (chart `12.7.0`) | No K8s version constraint declared | single-node live-ok / untested | `https://gitea.com/gitea/helm-chart/src/tag/v12.7.0/Chart.yaml` |
| Headlamp | `v0.46.0` | No `kubeVersion` declared (DRA `resource.k8s.io/v1` `1.34+`) | single-node live-ok / untested | `https://raw.githubusercontent.com/kubernetes-sigs/headlamp/v0.46.0/charts/headlamp/Chart.yaml` |
| trivy-operator | `0.37.0` (chart `0.39.0`) | No `kubeVersion` declared (`nodes/proxy` fallback on `1.36`) | single-node live-ok / untested | `https://raw.githubusercontent.com/aquasecurity/trivy-operator/v0.37.0/deploy/helm/Chart.yaml` |
| Falco | `v0.45.2` (chart `9.2.2`) | No `kubeVersion` declared | single-node live-ok / untested | `https://raw.githubusercontent.com/falcosecurity/charts/falco-9.2.2/charts/falco/Chart.yaml` |
| Chaos Mesh | `v2.8.10` (chart `2.8.10`) | `1.35–1.37` supported (`1.35`, `1.37` e2e-tested) | single-node untested (2.8.10 live trial pending) / untested | `https://raw.githubusercontent.com/chaos-mesh/website/master/src/pages/supported-releases.mdx` |
