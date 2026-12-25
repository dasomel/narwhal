# OSS Versions

Components and versions used in this project.

> **Airgap refresh 2026-06-15:** versions bumped to latest K8s-1.35-compatible / ARM64
> stable. Components that could not move safely this cycle are listed under
> **Frozen this cycle** at the bottom with the reason. After changing this file,
> regenerate the airgap image list from a running cluster:
> `scripts/airgap/01-generate-image-list.sh --live scripts/airgap/images.txt`
> (the `--live` mode is authoritative — static source-scan misses chart-default images).

## Core Components

<!-- versions:begin table=Core Components (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Kubernetes | v1.38.0 | Container orchestration. Default install pin is `v1.38.0` (`2026-12-16`, maintenance `2027-12-28`, EOL `2028-02-28` per the upstream release schedule; owner decision 2026-12-17, **upgrade path live-verified 2026-12-17, fresh install verified statically only**; `kubeadm.k8s.io/v1beta3` removed in `1.37`, fresh installs already use `v1beta4`). The local single-node cluster `vagrant-narwhal` was live-upgraded from `v1.35.7` to `v1.36.8` on `2026-12-14` and on `2026-12-17` to `v1.38.0` in two `scripts/ops/upgrade-k8s.sh` hops (`v1.36.8` -> `v1.37.4` -> `v1.38.0`, one minor per run, both PASS; etcd `3.6.8` -> `3.7.0` -> `3.7.3`; take an etcd snapshot first, see `docs/common/k8s-upgrade.md`); it now runs `v1.38.0`. A fresh install, a conformance run, HA/airgap and kube-bench were not exercised. `1.37` latest is `v1.37.4` (`2026-12-09`, EOL `2027-10-28`). Cilium `1.20.5` is upstream-untested on `1.37` and `1.38` (its matrix covers `1.33`-`1.36`), cert-manager `v1.21.3` states support up to `1.36`, and Istio `1.32.1` has the open waypoint Gateway controller issue istio/istio#61940 (fix after `1.32.1`); all stay **untested**, not supported |
| containerd | repo default 2.x on both 24.04 (apt 2.2.1) and 26.04 (a node measurement on 2026-11-03 showed 2.2.2; 2.3.x LTS noted upstream then, not rechecked) | Container runtime (Ubuntu apt; `CONTAINERD_VERSION` is unset by default and 02-containerd.sh does not pin a version; Ubuntu 26.04 Resolute apt archive serves `2.2.2-0ubuntu1.2` on amd64+arm64 and has no 2.4 package as of 2026-12-14, config.toml `version = 3`; 1.7.x + runc 1.3 wedges pods under AppArmor, 2026-07-26; R469 guards this) |
| kubeadm | v1.38.0 | Cluster bootstrap tool |
| kubelet | v1.38.0 | Node agent |
| kubectl | v1.38.0 | CLI tool |
<!-- versions:end -->

## Networking

<!-- versions:begin table=Networking (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Cilium | v1.20.5 | CNI plugin (default), kube-proxy replacement |
| Cilium CLI | v0.20.3 | Cilium command-line tool |
| APISIX | 3.21.0 (app) / 3.1.0 (chart) | API Gateway, OIDC authentication. Cap lifted 2026-12-14: 3.16+ openid-connect `ssl_verify: true` default works with `apisix.ssl.ssl_trusted_certificate: /usr/local/apisix/conf/cert/narwhal/tls.crt` (`lua_ssl_trusted_certificate`, `lua_ssl_verify_depth 5`, mounted readOnly from `narwhal-root-ca-secret`). Chart 3.0+ auto-generates Admin API keys only when `apisix.admin.credentials.secretName` is unset (Narwhal supplies `apisix-admin-key` with explicit `admin`/`viewer` roles required by 3.21); chart 3.1.0 renders top-level `podLabels`. APISIX Runtime 1.4.3 / NGINX 1.31.9 (10 CVEs fixed); 3.21 `$ENC$v1$` encryption marker: take `apisix-etcd-tls-rollout.sh backup` before upgrading; rollback below 3.21 needs the ordered IC re-sync or snapshot restore in `docs/common/apisix-upgrade-sequence.md`. Upstream chart 3.1.0 e2e CI runs on Kubernetes v1.37.0 (`apache/apisix-helm-chart` `.github/workflows/ci.yaml` at `apisix-3.1.0`); Narwhal 1.36/1.37 untested |
| APISIX Ingress Controller | 1.8.4 | K8s CRD controller for APISIX (latest 1.x patch; 2.x **frozen** — v2.2.0 / chart 1.5.2 requires `GatewayProxy`+`IngressClass`, Gateway API experimental CRDs, ADC full-sync cutover, and blue-green live trial; see `docs/runbooks/apisix-ingress-2x-migration.md`; 1.36/1.37 untested) |
| etcd (APISIX) | 3.5.37 (`registry.k8s.io/etcd:3.5.37-0`) | APISIX configuration store (stay on 3.5 latest patch: `apache/apisix` 3.21.0 does not document etcd 3.6/3.7 support — `apisix/cli/env.lua` sets `min_etcd_version = "3.4.0"`, `docs/en/latest/installation-guide.md` defers to "a supported etcd release", and upstream CI tests 3.5.x; furthermore etcd's v3.5→v3.6 guide requires 3.5.32+ first, which this bump satisfies from 3.5.31; distroless amd64+arm64 verified via `crane`; no K8s API dependency, 1.36/1.37 untested) |
| MetalLB | v0.16.2 (chart) | Bare-metal LoadBalancer (L2 mode; default backend FRR→FRR-K8s, no impact on L2; CVE-2026-33186 / GO-2026-5856 fixed) |
| Gateway API CRDs | v1.6.3 (standard) | Kubernetes Gateway API standard (stopped below v1.7.0: Cilium 1.20.5 supports v1.6.3 while Istio 1.32.1 supports v1.7.0; no TLSRoutes in repo → standard channel safe) |
| Hubble | v1.20.5 | Cilium observability (UI + Relay) |
| Hubble CLI | v1.20.5 | Hubble command-line tool |
| kube-vip | v1.3.2 | Control plane VIP (ARP, leader election; svc_enable=false and no egress annotations, so the Service-only iptables/nftables egress path (`pkg/egress`, `pkg/services/egress.go`; internal SNAT opt-in via `egress_enableinternalsnat`) never runs; v1.2.0 notes do not remove it) |
<!-- versions:end -->

## Service Mesh

<!-- versions:begin table=Service Mesh (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Istio | v1.32.1 | Service mesh (ambient mode, zero sidecars). Upgrade order: istiod→istio-cni→ztunnel. XDS debug auth default-on |
| ztunnel | v1.32.1 | Node proxy DaemonSet (HBONE mTLS) |
| istio-cni | v1.32.1 | CNI node agent (ambient traffic redirect) |
<!-- versions:end -->

## Storage

<!-- versions:begin table=Storage (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| NFS Server | apt package | nfs-kernel-server |
| NFS Client | apt package | nfs-common (pre-installed in box) |
| quota tools | apt package | quota, quotatool |
| csi-driver-nfs | 4.13.6 (chart) | CSI driver for NFS (SECURITY: CVE-2026-3864, CVE-2026-25680, CVE-2026-24051, CVE-2026-56854, CVE-2026-56855, CVE-2026-81870, CVE-2026-84304, CVE-2026-78659, CVE-2026-111943, CVE-2026-29181, CVE-2026-35469 fixed (the last two in v4.13.3); chart drops `v` prefix) |
| nfs-quota-agent | v0.6.0 | NFS project quota enforcement |
| SeaweedFS | v4.58 (chart 4.58.0) | S3-compatible object storage (Apache 2.0); image tag scheme = chart appVersion ("4.58"); ARM64 needs nodeSelector override; no upstream Kubernetes 1.36/1.37 support matrix published (untested) |
<!-- versions:end -->

## Database

<!-- versions:begin table=Database (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| CloudNative-PG | v1.31.0 (chart 0.30.0) | PostgreSQL Operator (metrics exporter RBAC grant needed — CVE-2026-44477). Upstream-supported Kubernetes 1.35-1.37 (cluster 1.36.8, default 1.38.0 not listed); default pgbouncer image 1.26.1; in-tree barmanObjectStore is removed in 1.32 (1.31 is the last minor with it) |
| PostgreSQL | 18.7 (`18.7-system-trixie`, digest-pinned) | Database (HA, unified narwhal-db) |
<!-- versions:end -->

## Identity & Access

<!-- versions:begin table=Identity & Access (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Keycloak | 26.8.3 | IAM / SSO (Operator, kcadm.sh 구성). Cap lifted 2026-12-13: #48030 fixed in 26.6.2+, CR migrated to v2beta1 |
| Keycloak Operator | 26.8.3 | Keycloak CR lifecycle management |
| K8s OIDC | - | API Server OIDC integration (Keycloak issuer) |
<!-- versions:end -->

## Security

<!-- versions:begin table=Security (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| cert-manager | v1.21.3 (chart) | TLS certificate automation (container UID/GID now 65532/65532 — PSA check; upstream supports Kubernetes 1.33-1.36, no 1.37/1.38 statement) |
| OpenBao | v2.7.3 (chart 0.30.8) | Secret management (standalone). ARM64 confirmed on quay.io + docker.io. config: disable_unauthed_rekey_endpoints default→true (since 2.5.0). Chart 0.30.8 injector image vault-k8s 1.7.6 |
| kube-bench | v0.17.0 | Explicit `cis-1.23` benchmark kept (automatic K8s mapping differs; v0.17.0 maps K8s 1.34/1.35 to the new `cis-2.0`, nothing for 1.36/1.37, and left `cis-1.23` unchanged); upstream Docker Hub multi-arch image (amd64+arm64) digest measured 2026-12-13. Digest in `scripts/ops/render-cis-benchmark.py` and airgap inventories; scheduled GitOps workload not yet trialled live. |
| kubelet-csr-approver | v1.2.16 (chart 1.2.16) | PostFinance kubelet-serving CSR controller. The orchestrator measured the amd64/arm64 image index on 2026-11-26. Argo CD and bootstrap use the digest pin and the air-gap bundle preserves that index. Stage 1–2 live trial pending. |
| Kyverno | v1.20.0 (chart 3.10.0) | Policy management (CVE-2026-4789 / -41323 fixed). 1.20 no longer executes the legacy `kyverno.io` ClusterPolicy/Policy/CleanupPolicy/PolicyException (the repo ships `policies.kyverno.io/v1` CEL policies, D-KYV-CEL); the chart blocks install/upgrade while legacy policy objects exist. Upstream tests Kubernetes v1.34-v1.37 (kyverno.io/docs/installation/releases) |
| trivy-operator | 0.37.0 (chart 0.39.0) | Kubernetes vulnerability, config-audit, RBAC, and infra scanner (`reportRecordFailedChecksOnly: "false"` records passing checks in per-resource reports; ClusterComplianceReports use `reportType: summary` per D-CCR-SUMMARY) |
| Trivy | 0.77.0 | Scanner image used by `trivy-operator` (ClientServer mode via built-in `trivy-server`, `node-collector:0.3.1`, embedded `trivy-checks`) |
| Falco | v0.45.2 (chart 9.2.2) | Runtime security (syscall) on every node via `modern_ebpf`, ENABLED 2026-10-28 (D-FALCO-045; was off since 2026-07-08). `docker.io/falcosecurity/falco:0.45.2` pinned in `falco.yaml`; the rules (falco-rules 5.2.0, byte-identical to 0.45.1) and `container` plugin 0.7.6 are baked into the image and falcoctl is off (airgap), so rule updates arrive with an image bump. 0.39→0.45 is breaking (gRPC output dropped 0.44, container plugin 0.41; chart fails to render with `falco.grpc`). Kernel 7.0 (Ubuntu 26.04): upstream fixes falcosecurity/falco#3955, falcosecurity/libs#3086; observed 2026-11-03 on box 0.3.1 (kernel 7.0.0-42 arm64): 6/6 Ready, only the expected arm64 startup warning for the missing `open`/`creat` TOCTOU tracepoints (no coverage loss, see `falco.yaml`); again 2026-12-22 on box 0.3.9 (kernel 7.0.0-48, single node): 1/1 Ready, the same `open`/`creat` warnings |
| Falcosidekick | 2.35.1 (subchart 0.14.1 of the falco chart) | Falco events → Loki (`format: json`, read by the portal) and Alertmanager (`endpoint: /api/v2/alerts`: the chart's default `/api/v1/alerts` gets 410 Gone from Alertmanager >= 0.27, ours is v0.33.0, so every Critical alert would be dropped). Image `docker.io/falcosecurity/falcosidekick:2.35.1` is pinned in `falco.yaml` over the subchart's 2.32.0 default (D-FALCO-SIDEKICK): 2.32.0 predates the vulnerable Go-module fix (falcosecurity/falcosidekick#1366, in 2.34.0) and the multi-output race fix (falcosecurity/falcosidekick#1390, in 2.35.0); trivy 2026-10-28 CRITICAL/HIGH 9/80 → 3/19 (the 3 left are in amqp091-go, whose RabbitMQ output is unused). 2.35.1 (2026-10-26, 0/1; touches only the CA trust bundle, OTLP and syslog, not the Loki/Alertmanager outputs) replaced 2.35.0 on 2026-12-13; live trial pending. The subchart's Chart.yaml still says appVersion 2.31.1 |
<!-- versions:end -->

## Backup

<!-- versions:begin table=Backup (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Velero | v1.19.0 (chart 12.2.6) | Kubernetes backup & restore (keep upgradeCRDs:false for ARM64; chart 12 init image = registry.k8s.io/kubectl; chart 12.2.6 ships app 1.18.2, so `image.tag: v1.19.0` is pinned over it; its 1.18 CRDs are skipped and the 1.19.0 CRDs ship from `gitops/resources/velero-crds.yaml`, D-VELERO-CRDS); 12.2.6 is the last release in the frozen vmware-tanzu repo, newer charts ship from velero-io.github.io/helm-chart (source not switched yet) |
| velero-plugin-for-aws | v1.15.0 | S3-compatible storage plugin (strict pairing w/ Velero 1.19) |
| velero-ui | v0.12.0 (chart 1.2.0) | Velero Web UI (otwld/velero-ui, ARM64; git-sourced chart, untagged main ea6ec713 = chart 1.2.0, app tag v0.12.0 = 911506b8; the airgap bundle build fails closed if main moves) |
<!-- versions:end -->

Velero schedule `includedResources` is the generated readable API inventory; new CRDs are excluded until deliberately added. To add a kind, update the API discovery snapshot, regenerate RBAC with `python3 scripts/ops/gen-velero-rbac.py scripts/ops/velero-rbac-api-resources.snapshot.txt --output gitops/resources/velero-server-rbac.yaml`, then run it with `--check --check-schedules gitops/charts/narwhal-apps/templates/velero.yaml scripts/cluster/08-4-storage.sh` to verify every schedule still matches. Review the new read/write privileges, run the static regressions, and test a backup and restore. Events and coordination Leases remain excluded.

## Observability

<!-- versions:begin table=Observability (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Prometheus | chart 96.4.0 (operator v0.95.2, Prometheus v3.17.0, Alertmanager v0.35.1) | Metrics collection (kube-prometheus-stack); SSA for CRDs. Chart 90 moved control-plane ServiceMonitors from `bearerTokenFile`/`caFile` to a chart-created ServiceAccount token Secret (`prometheus.serviceAccount.createTokenSecret`) + `kube-root-ca.crt`; etcd :2381 stays unauthenticated via `kubeEtcd.serviceMonitor.authorization: null` |
| Grafana | 13.x (bundled with prometheus-stack) | Visualization / Dashboard (image `grafana/grafana:13.4.0-distroless`, grafana chart 15.1.0). Distroless image: read-only root with chart-managed `/tmp` emptyDir, no shell; dashboard/datasource reload via the sidecar `SCRIPT` hook (no admin credentials in sidecar env since chart 15) |
| Loki | v3.7.11 (chart 22.2.0, grafana-community) | Log aggregation. Chart 18.4.0 -> 22.0.1 (majors 19-22) needed no values change for the Monolithic/S3/TSDB values; S3/TSDB storage read as-is, no data migration. `loki-sc-rules` sidecar image now follows the chart (kiwigrid/k8s-sidecar 2.15.0) |
| Grafana Alloy (k8s-monitoring) | chart 4.6.4 / alloy-operator 0.11.0 / Alloy app v1.23.0 | Log collector — replaces Promtail (EOL 2026-03-02). Logs-only (`podLogsViaLoki`); all metrics/events/exporter features left at their default `false` to avoid duplicating prometheus-stack |
| Tempo | v3.1.2 (chart 3.2.2, grafana-community) | Distributed tracing. Monolithic 3.x (live-store + backend scheduler/worker replace ingester + compactor, no Kafka). The vParquet2 pin is lifted: gate a cluster that already has data with `scripts/verify/tempo-block-version-audit.py` (docs/runbooks/tempo-3-upgrade.md); no downgrade, 3.1 writes vParquet5 |
<!-- versions:end -->

## Git / GitOps

<!-- versions:begin table=Git / GitOps (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Gitea | v28.4.0 (chart 12.7.0) | Git server (env_to_ini → config edit-ini). Upstream moved from 1.x to 28.x numbering after v1.27.3 (v28.0.0 2026-09-29, v28.4.0 2026-11-15); the chart 12.7.0 default image is 1.27.0, so `image.tag=28.4.0` overrides it (`docker.gitea.com/gitea:28.4.0-rootless`, amd64+arm64). The chart line 13.0.0 exists only as release candidates (rc7 renders Gitea 28.0.0), so 12.7.0 is the latest stable chart. 28.0 adds the git egress proxy (`[security] ALLOWED_HOST_LIST` no longer restricts public hosts in the default lax mode; Narwhal sets none of the egress, webhook or migration allow-list keys) and `RUN_RETENTION_DAYS` (default 400; Narwhal does not use Actions). The chart init still merges into the PVC `app.ini`. Upstream states no Kubernetes version support for the chart or image: 1.36/1.37 untested. DB migration is automatic and one-way: take a CNPG backup before the roll |
| ArgoCD | v3.6.7 | GitOps CD (manifest install, SSA for CRDs; ApplicationSet ClusterGenerator label format changed). 3.5 moved the bundled Helm 3.19 -> 4.2 (one-time OutOfSync possible; charts come from the in-cluster Gitea `type: helm` HTTP repo, so the Helm 4 plain-HTTP OCI break does not apply); 3.6.6 bundles Helm 4.3.3, which rejects `values.schema.json` `$ref`s to external URLs/files (none of the 17 helm-repo charts pulled and scanned has one; the 4 Istio charts and velero-ui were not scanned; workaround `helm.skipSchemaValidation: true`). 3.6 also makes `ServerSideApply=true` Applications use Server-Side Diff (extra kube-apiserver dry-run load; webhooks, e.g. Kyverno, take part in the diff). Upstream 3.6 adds `*/finalizers update` to the argocd-server ClusterRole (CronJob-to-Job from the UI, argo-cd#26009); Narwhal replaces that role with the read-only `argocd-server-rbac.yaml` and deliberately does not adopt it (D-ARGO-SERVER-RO). Upstream docs list Kubernetes 1.34-1.37 as tested for 3.6 [tested Kubernetes versions](https://argo-cd.readthedocs.io/en/stable/operator-manual/tested-kubernetes-versions/), so the 1.37 target is inside the tested range. `dexidp/dex` bundled at v2.46.0. v3.6.7 (2026-12-15) changes only the `argocd` image tag in install.yaml (no manifest, RBAC, CRD or Dex/redis change) and carries 2026-12-15 GHSA hardening: refuse implicit bare git repos, refuse the Helm post-renderer in the kustomize Helm wrapper, escape status-badge SVG text, stop forwarding client Argo CD headers to proxy-extension backends Security note 2026-07-06: the 2026-05 advisories (CVE-2026-42880 ServerSideDiff secret leak Critical, CVE-2026-45737/45738) were patched at v3.4.2 and are included |
<!-- versions:end -->

## Registry

<!-- versions:begin table=Registry (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Harbor | v2.16.0 (chart 1.20.0) — official multi-arch images `docker.io/goharbor/*` pinned by immutable tag since 2026-12-14 (from 2026-07-07 until v2.15.1 the custom `ghcr.io/dasomel/goharbor` ARM64 rebuild was pinned the same way; see lessons-log) | Container registry. v2.16.0 is the first Harbor release that publishes amd64+arm64 for every image (upstream "Full Multi-Architecture Enablement", goharbor/harbor#22311), so the ARM64 rebuild is retired and `gitops/charts/narwhal-apps/templates/harbor.yaml`, `scripts/cluster/08-5-registry.sh` and `scripts/airgap/lib/image-digests.tsv` pin the 7 components (core, jobservice, registry-photon, registryctl, portal, nginx-photon, valkey-photon) to `docker.io/goharbor/*:v2.16.0`. The internal cache image changed from `redis-photon` to `valkey-photon` (chart 1.20.0 default; harbor-helm#2367, the image still ships `redis-server` and `redis-cli`, data PVC unchanged). harbor-exporter stays disabled (`metrics.enabled=false`). The chart 1.20.0 integration CI matrix lists Kubernetes v1.37.0, v1.36.4 and v1.35.8 (harbor-helm `.github/workflows/integration.yaml` at v1.20.0); Narwhal itself has not run 1.36/1.37, so those stay untested here. v2.15.5 (2026-11-12) exists upstream but its official images are amd64 only, so 2.16.0 is the first official line usable on arm64 |
| skopeo (trivy-db-refresh) | v1.25.1 | `quay.io/skopeo/stable:v1.25.1-immutable` (immutable tag + index digest; the mutable v1.25.1 was re-pushed and its first digest disappeared, 2026-12-18) in `gitops/resources/trivy-db-refresh.yaml`, the CronJob that mirrors `ghcr.io/aquasecurity/trivy-db:2` and `trivy-java-db:1` into Harbor `trivy-db` every 6h (D-SECDB-AUTO, #585; not rendered for provider kakao). Fedora based, amd64+arm64, bash and coreutils present (layers listed 2026-12-14). v1.25.2 (2026-11-16) is a git tag only; no `quay.io/skopeo/stable:v1.25.2` image exists yet |
<!-- versions:end -->

## IDP Portal

<!-- versions:begin table=IDP Portal (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| IDP Portal | 1.2.2 | Custom Next.js developer portal (Next.js 16.5.2). Deployed from `ghcr.io/dasomel/narwhal-portal:1.2.2` (pinned, public GHCR — was in-cluster Kaniko→Harbor `:latest`). Upgrade = bump the tag in `gitops/.../narwhal-portal-k8s.yaml`. In-cluster Kaniko build kept as optional dev tool (`docs/common/developer-kaniko-builds.md`) |
| Next.js | 16.5.2 | React framework (App Router, standalone output) |
| NextAuth.js | 5.0.0-beta.32 | OIDC authentication (Keycloak provider) |
| Valkey (portal) | 9.2.2-alpine | Portal-dedicated cache, argocd-redis and the OpenBao snapshot job (`docker.io/valkey/valkey:9.2.2-alpine@sha256:ae04a5023e8dcdcf6aee74542ca38e1e55769bad888e7b2fb99c232b6a63b21a`, amd64+arm64, pinned tag@digest, R461). Crosses 9.0/9.1/9.2: RDB format moved from `REDIS0011` (v11 in 8.1) to `VALKEY080` (9.0/9.1) and `VALKEY081` (v81 in 9.2), which Valkey 8.1 rejects under default `rdb-version-check strict`; both `narwhal-portal-valkey` and `argocd-redis` run cache-only (`--save "" --appendonly no`, no PVC) and `openbao-snapshot` runs `openssl cms` only, so no RDB/AOF migration applies and rollback loses only volatile cache/ledger keys (`D-372-VOLATILE`). 9.1+ DB-scoped ACLs default to `alldbs` and 9.1+ `tls-auto-reload-interval` stays disabled (0, D5/R247). Harbor's PVC-backed `harbor-redis-0` uses chart-owned `docker.io/goharbor/valkey-photon:v2.16.0` separately. Upstream states no Kubernetes version matrix (`valkey-io/valkey`, `valkey-io/valkey-container`): 1.36/1.37 untested |
| TanStack Query | 5.x | Server state management / polling |
<!-- versions:end -->

## Dashboard

<!-- versions:begin table=Dashboard (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Headlamp | v0.46.0 (chart) | Kubernetes UI (built-in OIDC auto-login) |
<!-- versions:end -->

## Addons

<!-- versions:begin table=Addons (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Helm | v4.3.3 | Package manager |
| metrics-server | v0.9.1 (`components.yaml`) | Resource metrics (installed from the checksum-pinned upstream `components.yaml`, rewritten into `platform-system` by `04-addons.sh`; no metrics-server Helm chart is installed, the `kubernetes-dashboard` sub-chart copy is disabled) |
| Chaos Mesh | v2.8.10 (chart 2.8.10) | Chaos engineering add-on (`chaos-testing` namespace-scoped, `dashboard.create=false`, `dnsServer.create=false`, explicit RBAC via `chaos-mesh-rbac.yaml`, `images.registry=ghcr.io` overriding chart 2.8.10's `cr.chaos-mesh.dev` default; upstream supports Kubernetes 1.35–1.37 and e2e-tests 1.35 & 1.37 per `chaos-mesh.org/supported-releases`, Narwhal 1.37 untested) |
<!-- versions:end -->

## Utilities

<!-- versions:begin table=Utilities (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| jq | apt package | JSON processor (pre-installed in box) |
| yq | v4.55.1 | YAML processor (mikefarah/yq; node pin `YQ_VERSION` in `scripts/common/01-prerequisites.sh`, minimum v4.54.1 for `if/then/else`) |
| sshpass | apt package | SSH password authentication (pre-installed in box) |
<!-- versions:end -->

## Base Infrastructure

<!-- versions:begin table=Base Infrastructure (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Version | Description |
|-----------|---------|-------------|
| Vagrant | 2.4+ | VM management |
| VirtualBox | 7.1+ | Not validated on box 0.3.x: the 0.3.1 catalog lists a `virtualbox` amd64 build, but this repo has only run the arm64 `vmware_desktop` box (0.3.0 had no VirtualBox build) |
| VMware Fusion | 26H1 | Virtualization provider (validated local path: Apple Silicon arm64, box 0.3.9; single topology, 2026-12-22; HA not run on 0.3.9) |
| Ubuntu | 26.04 LTS | Base OS (dasomel/ubuntu-26.04-xfs v0.3.9, Resolute, kernel 7.0.0-48; vmware_desktop arm64 from the kube-ready-box GitHub Pages catalog). Supported node OS: Ubuntu 24.04 and 26.04 only (`scripts/common/lib.sh` `require_supported_os`, D-959-OS-GUARD); any other OS fails before the apt-based node scripts (Vagrant) or the Kakao scripts (ssh preflight, `scripts/cloud/lib-ssh.sh`) change a node unless `NARWHAL_ALLOW_UNSUPPORTED_OS=1` is exported on the operator host (forwarded to the nodes; loud warning, unsupported) |
<!-- versions:end -->

## Kubernetes Control-Plane Images

The images `kubeadm` pulls for the default minor (`v1.38.0`). This table is hand-maintained (no generator markers): the pins live in `scripts/airgap/lib/kubeadm-images.tsv` (pause, etcd, CoreDNS per minor, D-994-KUBEADM-TAGS, R475) and follow `K8S_PATCH_VERSION` for the four `kube-*` images (`Vagrantfile`, `scripts/cluster/02-init-cluster.sh`, `scripts/common/03-k8s-install.sh`, `versions/kubernetes.yaml`; the generator `scripts/airgap/01-generate-image-list.sh` expands them into `scripts/airgap/images.txt`). Multi-arch index digests for every row are in `scripts/airgap/lib/image-digests.tsv` and, for pause/etcd/CoreDNS, also in `versions/kubernetes.yaml` (R488 compares both). `R497` (`scripts/ci/check-versions-md-coverage.py`) keeps these rows in step with the pins.

| Component | Version | Description |
|-----------|---------|-------------|
| kube-apiserver | v1.38.0 | `registry.k8s.io/kube-apiserver:v1.38.0`. Hardening patch `scripts/ops/lib/kubeadm-patches/kube-apiserver+strategic.yaml` (D-CP-STATIC-POD-SC, D-CP-READONLY-ROOTFS, R439); D-CP-APISERVER-FILECAP keeps `NET_BIND_SERVICE` because the `1.35.7` and `1.36.8` binaries carry `cap_net_bind_service=ep` — **not re-measured for the `v1.38.0` image** |
| kube-controller-manager | v1.38.0 | `registry.k8s.io/kube-controller-manager:v1.38.0`. Patch `scripts/ops/lib/kubeadm-patches/kube-controller-manager+strategic.yaml` (D-CP-STATIC-POD-SC, D-CP-READONLY-ROOTFS) |
| kube-scheduler | v1.38.0 | `registry.k8s.io/kube-scheduler:v1.38.0`. Patch `scripts/ops/lib/kubeadm-patches/kube-scheduler+strategic.yaml` (D-CP-STATIC-POD-SC, D-CP-READONLY-ROOTFS) |
| kube-proxy | v1.38.0 | `registry.k8s.io/kube-proxy:v1.38.0`, listed in `images.txt` by the generator but never run: `kubeadm init --skip-phases=addon/kube-proxy` (`scripts/cluster/02-init-cluster.sh`) because Cilium replaces it |
| etcd (kubeadm control plane) | 3.7.3-0 | `registry.k8s.io/etcd:3.7.3-0` (`1.37` hop `3.7.0-0`, `1.36` `3.6.8-0`, `1.35` `3.6.6-0` in `kubeadm-images.tsv`). Distinct from `etcd (APISIX)` above. Opt-in hardening patch `scripts/ops/lib/kubeadm-patches/etcd+strategic.yaml` (D-CP-ETCD-DAC, D-CP-ETCD-OPTIN: applied only with `--component etcd`, an etcd restart takes a single-node API down) |
| CoreDNS | v1.15.0 | `registry.k8s.io/coredns/coredns:v1.15.0` (`1.37` `v1.14.6`, `1.36` `v1.14.2`, `1.35` `v1.13.1`), pin in `kubeadm-images.tsv` |
| pause | 3.10.2 | `registry.k8s.io/pause:3.10.2`, kubeadm `PauseVersion` and the containerd sandbox image: `PAUSE_IMAGE` in `scripts/common/02-containerd.sh` (D-976-PAUSE-SOURCE, D-976-SANDBOX-PATCH, R469 requires it to equal the `images.txt` pin) |

### Kubernetes support window and cooling exception

Source: `docs/common/compatibility-matrix.json` (`releaseDates`, `coolingExceptions`, `supportPolicy`, checked `2026-12-17` against `https://kubernetes.io/releases/patch-releases/`); the markdown view is `docs/common/compatibility-matrix.md` / `-ko.md`.

- Release dates: `v1.36.8` and `v1.37.4` on `2026-12-09`, `v1.38.0` (GA) on `2026-12-16`.
- Per-minor window (maintenance from, EOL): `1.35` `2026-12-28`, `2027-02-28`; `1.36` `2027-04-28`, `2027-06-28`; `1.37` `2027-08-28`, `2027-10-28`; `1.38` `2027-12-28`, `2028-02-28`. `1.33` (EOL `2026-06-28`) and `1.34` (EOL `2026-10-27`) are unsupported.
- Cooling: `scripts/ops/upgrade-k8s.sh` enforces a 7-day release cooling window (D-K8SUP-COOLING, `scripts/ops/lib/k8s-upgrade.py`). `coolingExceptions` lets one exact version through: `v1.38.0`, decided `2026-12-17` (D-K8SUP-COOLING-OWNER, owner decision 2026-12-13/17: no cooling window for OSS upgrades; the window would end `2026-12-23`).
- Companion windows in the same file: Istio `1.30` EOL `2026-12-16` (expected; `1.31`/`1.32` have no published date), Cilium keeps the last three minors upstream (`1.18`-`1.20` at check time).

## Chart-Default, Helper and Transient Images

Images and optional pins that are not a platform component of their own. Hand-maintained (no generator markers). Unless a row says otherwise the image is a chart default captured by `scripts/airgap/01-generate-image-list.sh --live` into `scripts/airgap/images.txt`, with its digest in `scripts/airgap/lib/image-digests.tsv` and its license in `scripts/airgap/lib/component-licenses.tsv`; the parent chart pin is in the component's row above.

| Component | Version | Description |
|-----------|---------|-------------|
| Kubernetes Dashboard | 7.14.0 (chart) | Vendored chart `gitops/charts/kubernetes-dashboard/` (the upstream Helm index returns 404), Argo template `gitops/charts/narwhal-apps/templates/kubernetes-dashboard.yaml` (`devtools`, Istio ambient opt-out labels). Images from `gitops/charts/kubernetes-dashboard/values.yaml`: `dashboard-web` 1.7.0, `dashboard-api` 1.14.0, `dashboard-auth` 1.4.0, `dashboard-metrics-scraper` 1.2.2 (`docker.io/kubernetesui/*`) |
| Kong (Dashboard proxy) | 3.9.5 | D-955-PIN: the chart default `kong:3.9` floats, so `kubernetes-dashboard.yaml` pins `3.9.5@sha256:68befe56...` (`effectiveSemver: "3.9.5"`); a bump edits that template, `images.txt`, the `manifest-pin` row in `image-digests.tsv` and the R461 literals in `scripts/test/lib/check-image-pin-policy.py` together. Internal proxy only (ingress controller, LoadBalancer and manager disabled; APISIX owns the edge) |
| Calico | v3.31.3 | Optional CNI, not the default and not in the air-gap bundle: `CNI_PLUGIN=calico` with `CALICO_VERSION` in `scripts/cluster/03-cni-install.sh` (the default is `CNI_PLUGIN=cilium`) |
| Cilium Envoy | v1.39.6 | `quay.io/cilium/cilium-envoy:v1.39.6-<build>-<sha>` (full tag in `images.txt`), the Envoy DaemonSet of the Cilium `v1.20.5` chart; hardening in `scripts/cluster/03-cni-install.sh` (D-CILIUM-HARDENING) |
| Hubble UI | v0.13.6 | `quay.io/cilium/hubble-ui` and `hubble-ui-backend` of the Cilium `v1.20.5` chart; read-only rootfs in `scripts/cluster/03-cni-install.sh` (D-CILIUM-RO-ROOTFS) |
| csi-driver-nfs sidecars | csi-provisioner v6.3.0 | `registry.k8s.io/sig-storage/`: csi-provisioner `v6.3.0`, csi-resizer `v2.2.1`, csi-snapshotter `v8.6.0`, csi-node-driver-registrar `v2.17.0`, livenessprobe `v2.19.0`, plugin `nfsplugin:v4.13.6`; tags come from the csi-driver-nfs chart (`4.13.6`, `versions/csi-driver-nfs.yaml`), sidecar hardening by the post-renderer `scripts/cluster/lib/helm-plugins/csi-nfs-postrender/csi-nfs-postrender.sh` (D-CSI-NFS-POSTRENDER, D-CIS-E1-CSI-NFS-GID, D-CSI-NFS-NFS-ROOTFS) |
| kube-state-metrics | v2.21.0 | `registry.k8s.io/kube-state-metrics/kube-state-metrics`, subchart of kube-prometheus-stack (`gitops/charts/narwhal-apps/templates/prometheus-stack.yaml`: D-KSM-RBAC, D-COST-LABELS) |
| node-exporter | v1.13.1 | `quay.io/prometheus/node-exporter:v1.13.1-distroless`, prometheus-node-exporter subchart 6.0.1 of kube-prometheus-stack (hardening values in `prometheus-stack.yaml`) |
| prometheus-config-reloader | v0.95.2 | `quay.io/prometheus-operator/prometheus-config-reloader:v0.95.2`, the same version as the operator. `images.txt` also lists `v0.94.2`, added next to `v0.95.2` in #1046 by a live capture; no manifest references it (inferred: a not yet rolled pod at capture time; prune candidate) |
| kube-webhook-certgen | 1.11.2 | `ghcr.io/jkroepke/kube-webhook-certgen:1.11.2`; no repo manifest overrides it (consumer inferred: the admission-webhook patch Job of the kube-prometheus-stack chart, not verified in-repo) |
| registry.k8s.io kubectl | v1.34.13 | `registry.k8s.io/kubectl:v1.34.13` captured in `images.txt` as a chart default (consumer not verified); `gitops/charts/narwhal-apps/templates/velero.yaml` overrides the Velero chart's kubectl image to `docker.io/alpine/k8s:1.37.4` (next row) |
| alpine/k8s | 1.37.4 | `docker.io/alpine/k8s:1.37.4@sha256:cab28545...` shell + kubectl image for the Velero chart (`velero.yaml`), `gitops/resources/ghost-pod-reaper.yaml` and the CIS recorder `scripts/ops/render-cis-benchmark.py` (`RECORDER`); transient image in the generator's `TRANSIENT_IMAGES` |
| alpine/git | v2.56.1 | `docker.io/alpine/git:v2.56.1@sha256:af4922c5...`, portal build helper; `portal-pin` row in `image-digests.tsv` (frozen on purpose), transient image in `scripts/airgap/01-generate-image-list.sh` |
| kaniko | v1.24.0 | `gcr.io/kaniko-project/executor:v1.24.0@sha256:4e7a52dd...`, in-cluster image builder; transient image in `scripts/airgap/01-generate-image-list.sh` |
| busybox | 1.36 | `docker.io/library/busybox:1.36`: DNS probe pod in `scripts/cluster/10-dnsmasq.sh` and NFS write check in `scripts/verify/nfs-nonroot-write-check.sh`. `images.txt` also carries bare `busybox:1.28` (legacy live capture, normalised by `05-load-images.sh`/`06-configure-mirrors.sh`) and `docker.io/library/busybox:1.38.0` (live capture, digest re-pushed upstream 2026-12-15, see lessons-log); neither is referenced by a repo manifest |
| registry (bootstrap) | 2 | `docker.io/library/registry:2` air-gap bootstrap registry: `AIRGAP_BOOTSTRAP_REGISTRY_IMAGE` in `scripts/airgap/00-config.sh`, `scripts/airgap/04-bootstrap-registry-k8s.yaml`; floating major tag by design |

## CNCF Conformance Pins

The versions that a CNCF Certified Kubernetes submission of Narwhal depends on. Hand-maintained (no generator markers): the single source is `scripts/test/conformance/pinned-versions.env`, kept equal to the install default by R496 (`scripts/test/lib/check-conformance-pins.py`); the procedure and the owner decisions still open (contact email, product version, type, logo) are in `docs/common/cncf-conformance-pin.md`. Nothing here has been run against a cluster yet.

| Component | Version | Description |
|-----------|---------|-------------|
| Conformance Kubernetes version | v1.38.0 | The cluster under test must report exactly this server version (`K8S_VERSION`, equal to `versions/kubernetes.yaml` and `Vagrantfile` `K8S_PATCH_VERSION`); submission directory `v1.38/narwhal` |
| Sonobuoy | v0.57.6 | Conformance runner CLI (`SONOBUOY_VERSION`); tarball SHA256 per platform in `pinned-versions.env`; run mode `certified-conformance` (plugins e2e and systemd-logs, focus `\[Conformance\]`, no skip list) |
| Conformance e2e image | v1.38.0 | `registry.k8s.io/conformance:v1.38.0@sha256:c0986eb4...` (`CONFORMANCE_IMAGE`, multi-arch index digest measured 2026-12-17); 467 conformance tests at the v1.38.0 tag (`CONFORMANCE_TEST_COUNT`) |

## Frozen this cycle (airgap refresh 2026-06-15)

These were intentionally NOT upgraded — each needs dedicated migration work, not an in-place bump:

<!-- versions:begin table=frozen (generated from versions/*.yaml; edit there, run make versions) -->
| Component | Held at | Reason |
|-----------|---------|--------|
| APISIX Ingress Controller | 1.8.4 | v2.2.0 (chart 1.5.2) replaces static config with `GatewayProxy`+`IngressClass`, requires Gateway API v1.6.0 experimental CRDs (Narwhal pins standard v1.6.3), warns of ADC diff-loop cache invalidation in etcd mode vs Experimental standalone mode, removes `ApisixClusterConfig`, adds 6 CRDs/RBAC changes, and needs a blue-green live trial (`docs/runbooks/apisix-ingress-2x-migration.md`) |
<!-- versions:end -->

**Resolved this cycle:** APISIX Dashboard (standalone chart, app 3.0.0 / chart 0.9.0) removed
2026-07-05 — upstream deprecated it in favor of a console built directly into APISIX itself,
served on the Admin API port (`/ui/`, see apisix.apache.org/docs/apisix/next/dashboard/). Not
exposed via an external route (would require exposing the Admin API, a separate security
tradeoff) — access locally via `kubectl port-forward svc/apisix-admin 9180:9180` if ever needed.
Routes are managed via GitOps `ApisixRoute`/`ApisixUpstream` CRDs, so `kubectl get apisixroute -A`
covers day-to-day inspection without a UI.

**Superseded (2026-12-14):** Harbor v2.16.0 (chart 1.20.0) replaced the `ghcr.io/dasomel/goharbor` rebuild with the official multi-arch `docker.io/goharbor/*` images; the paragraphs below are kept as historical record of the rebuild policy.

Harbor bumped to chart 1.19.1 2026-07-05 — verified via `docker manifest inspect` that all 8
`ghcr.io/dasomel/goharbor/*:latest` component images now carry both amd64 and arm64 manifests
(the prior freeze reason, ARM64 images missing for the 2.15.x line, no longer applies). Image
tags stay pinned to `:latest` as before (not version-tagged). **Correction (2026-07-06):** the
running app version was assumed to be v2.15.2 (the source release that prompted this work) but
was NOT independently verified at the time — live check via `/api/v2.0/systeminfo` on the
deployed cluster showed `harbor_version: v2.15.0-f585d00b`. `docker manifest inspect` confirms
multi-arch support but says nothing about which app version is behind the tag.
**Update (2026-07-07):** the custom rebuild pipeline has since published explicit **v2.15.2**
tags (amd64+arm64) for 6 of the 8 components — core, jobservice, registry-photon, registryctl,
portal, nginx-photon — verified via `crane ls`. `redis-photon` tops out at v2.15.1 (no v2.15.2
build) and `harbor-exporter` carries no versioned tags (`:latest` only). However `:latest` itself
has only advanced to **v2.15.1**, NOT v2.15.2 (confirmed by digest match: `harbor-core:latest` ==
`harbor-core:v2.15.1`, ≠ `v2.15.2`). Per the `:latest`-auto-track policy (decision D-harbor-latest:
keep `:latest`, do NOT version-pin harbor.yaml — reason: custom rebuild republishes to `:latest`
for automatic pickup; cost: `:latest` is a moving target; escape hatch: pin explicit version tags
if reproducibility becomes required), **the action to reach v2.15.2 is on the registry side, not
this repo**: promote `:latest`→v2.15.2 for the 6 versioned components in the
`ghcr.io/dasomel/goharbor` rebuild pipeline. Once promoted, the cluster picks it up automatically
(ArgoCD selfHeal + image pull) — no narwhal repo change. Chart 1.19.1 remains the correct pin.

**Superseded (2026-07-07, `0e9a1fd`):** the `:latest`-auto-track policy above (`D-harbor-latest`)
was overturned after a pre-baked ARM64 Vagrant box served stale amd64 layers under the mutable
`:latest` tag (`exec format error` on every Harbor pod — see lessons-log 2026-07-07). Both
`harbor.yaml` and `08-5-registry.sh` now pin the immutable tag `v2.15.1` for all 6 versioned
components; `redis-photon` stays at `v2.15.1` (no v2.15.2 build) and `harbor-exporter` (no clean
v2.15.x multi-arch tag) stays disabled (`metrics.enabled=false`) rather than tracking `:latest`.
The table row above has been updated to reflect this; the narrative in this paragraph is kept as
historical record of the superseded decision.

Loki and Tempo chart source moved to grafana-community 2026-07-05 (both `grafana/loki` and
`grafana/tempo` are past the GEL-only cutover date, per each chart's own README migration
notice). Loki: in-place `helm upgrade` to chart 18.4.0 (app v3.7.3), `deploymentMode` renamed
`SingleBinary` -> `Monolithic`, no data migration needed (S3/TSDB storage read as-is). Tempo:
chart 2.2.3, but `image.tag` pinned to 2.9.0 pending a live vParquet2 block audit before allowing
the chart's default app v2.10.7 (2.10 removes vParquet2 read support entirely, with no
auto-migration for any block that used it).

2026-12-14: Loki chart 18.4.0 -> 22.0.1 (app v3.7.3 -> v3.7.11). Chart majors 19-22 change
headless-Service labels (19), drop the MinIO subchart and make the values schema reject unknown
top-level keys (20), flip `rollout_operator` webhook `failurePolicy` (21, not used here) and trim
gateway routes (22, gateway disabled here); none touch the Narwhal values, and `helm template`
old vs new differs only in chart/app labels and the `loki-sc-rules` sidecar image (2.8.1 -> 2.14.3).

2026-12-15: Loki chart 22.0.1 -> 22.1.0 (app stays v3.7.11). The chart diff is the unused `rollout-operator`
subchart 0.56.0 -> 0.57.0 (appVersion v0.43.0) only; `helm template` with the Narwhal values differs in the
`helm.sh/chart` label alone (RBAC stays configmaps-only, retention, canary and sidecar unchanged).

2026-12-17: kube-prometheus-stack chart 96.3.0 -> 96.4.0 (crossing 96.3.1; operator v0.95.2, Prometheus v3.17.0, Alertmanager
v0.35.1, Grafana image 13.4.0-distroless and the grafana subchart 15.1.0 unchanged). The only content changes are
prometheus-node-exporter subchart 6.0.0 -> 6.0.1 (whitespace-only template edits, same image), new optional
`prometheusOperator.admissionWebhooks.patch.activeDeadlineSeconds`/`backoffLimit` (default null, not set here, so the
admission create/patch Jobs render unchanged). `crds/` is byte-identical to 96.3.0, so the SSA CRD apply is a no-op;
`helm template` with the Narwhal values differs only in chart labels and one whitespace character in the node-exporter DaemonSet.

2026-12-17: Loki chart 22.1.1 -> 22.2.0 (minor; app stays v3.7.11, kubeVersion stays >=1.25.0-0). The only chart change is the
`loki-sc-rules` sidecar default image kiwigrid/k8s-sidecar 2.14.3 -> 2.15.0 (docker.io index digest sha256:86c1d2ef..., linux/amd64 +
linux/arm64, identical on quay.io; the grafana subchart sidecar stays quay.io 2.14.3). 2.15.0 fixes WATCH_SERVER_TIMEOUT /
WATCH_CLIENT_TIMEOUT parsing: WATCH_CLIENT_TIMEOUT from the environment is now honoured and must exceed WATCH_SERVER_TIMEOUT, else it is
raised to server+6 with a warning. The chart renders 60/60, so the sidecar will log that warning and use 66; no values change.
`helm template` with the Narwhal values differs in the `helm.sh/chart` label and that image tag alone (RBAC, retention, canary unchanged).

2026-12-16: k8s-monitoring chart 4.6.3 -> 4.6.4 (bundles alloy-operator 0.10.0 -> 0.11.0, operator image 1.16.0 -> 1.17.0; Alloy
app stays v1.23.0, the latest stable). 4.6.4 adds optional `cri.maxPartialLineSize`/`maxPartialLineSizeTruncate` for the
pod-log features (default off, not set here), retargets the experimental profiles enrichment to Alloy v1.23.0 and bumps disabled
subcharts (Beyla, kube-state-metrics 9.2.0, OpenCost). Operator 0.11.0 only adds optional `extraEnv`/`extraEnvFrom`; its Alloy CRD
subchart (alloy-crd 1.0.1) and RBAC are unchanged, its bundled Alloy default is now v1.23.0 (the same tag D-ALLOY-IMAGE-PIN pins),
and the 9 alloy-logs rbac rules are unchanged. `helm template` with the Narwhal values differs only in chart labels and the
operator image tag; the Alloy CR is identical.

2026-12-16: Loki chart 22.1.0 -> 22.1.1 (app stays v3.7.11). The chart diff is the built-in memcached default image
1.6.46-alpine -> 1.6.47-alpine (chunks/results caches are disabled here) and the refreshed lock digest; `helm template` with the
Narwhal values differs in the `helm.sh/chart` label alone (RBAC, retention, canary and sidecar unchanged).

2026-12-16: kube-prometheus-stack chart 96.2.1 -> 96.3.0 (operator v0.95.2, Prometheus v3.17.0, Alertmanager v0.35.1 and
Grafana image 13.4.0-distroless unchanged). The only content changes are the grafana subchart 15.0.0 -> 15.1.0 (ListenerSet
`tpl` support, unused here), refreshed kube-prometheus dashboards, and a new default `PrometheusOperatorResourceError` alert
group in the prometheus-operator rules (fires on non-True status conditions of Prometheus, Alertmanager, ThanosRuler and
PrometheusAgent). `crds/` is byte-identical to 96.2.1, so the SSA CRD apply is a no-op; `helm template` with the Narwhal
values differs only in chart labels, the new alert rules and dashboard sources.

2026-12-14: Tempo chart 2.2.3 -> 3.2.2 (app v2.9.0 -> v3.1.2, crossing 2.10 and 3.0/3.1). Values migrated:
`tempo.tag` 3.1.2 (explicit), `tempo.memBallastSizeMbs` removed (flag dropped in 3.0, GOMEMLIMIT kept);
the chart now renders `backend_scheduler`/`backend_worker` (24h retention, same as before) instead of
`compactor`/`ingester`, and adds `Service/tempo-headless`. Tempo 2.10+ cannot read vParquet2 and 3.x has no
migration: the audit and rollout are in docs/runbooks/tempo-3-upgrade.md. 3.1 writes vParquet5 (2.9 cannot read
it), so rollback after the switch loses what 3.x wrote.

## Version Update Policy

- Use stable versions for production readiness
- All versions must be pinned in installation scripts
- Check latest versions:
  - K8s: `curl -sL https://dl.k8s.io/release/stable.txt`
  - Cilium: `curl -s https://api.github.com/repos/cilium/cilium/releases/latest | jq -r '.tag_name'`

## Compatibility Matrix

| K8s Version | Cilium | csi-driver-nfs | Istio |
|-------------|--------|----------------|-------|
| v1.38 | v1.20+ | v4.13+ | v1.32–v1.32 |
| v1.37 | v1.20+ | v4.13+ | v1.32–v1.32 |
| v1.36 | v1.20+ | v4.13+ | v1.30–v1.32 |
| v1.35 | v1.19+ | v4.13+ | v1.29–v1.32 |
| v1.34 | v1.17+ | v4.11+ | v1.28–v1.30 |
| v1.33 | v1.16+ | v4.10+ | v1.27–v1.29 |

Cilium 1.20 is tested upstream on Kubernetes 1.33-1.36 only; Kubernetes 1.37 and 1.38 are untested for Cilium (not supported-by-evidence). The `v1.37`/`v1.38` rows are static declarations (the `v1.37` row is the intermediate hop of the two-hop upgrade, `v1.38` the default) and are never `tested-runtime`.
