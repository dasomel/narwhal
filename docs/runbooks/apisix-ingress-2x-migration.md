# APISIX Ingress Controller 1.8.4 to 2.x Migration Design

Status: **Design only — pin held at `1.8.4` (chart `0.14.1`)**. Do not half-migrate without a dedicated live-trial window.

## Why 2.x Is Held in This Cycle

Upgrading `apache/apisix-ingress-controller` from `1.8.4` (chart `0.14.1`) to `2.2.0` (chart `1.5.2`, also bundled as subchart `1.5.0` inside `apisix` chart `3.1.0`) is an architectural cutover, not an in-place bump. Evidence read from upstream `apache/apisix-ingress-controller` tag `2.2.0` (`README.md`, `CHANGELOG.md`, `docs/en/latest/upgrade-guide.md`, `docs/en/latest/concepts/deployment-architecture.md`, `config/crd/bases/*`):

1. **Configuration model replaced**: static `config.apisix.*`, `config.kubernetes.*`, `etcdserver.*`, and `plugin_metadata_cm` Helm values are removed. The controller now discovers its data plane exclusively through an `IngressClass` (or `GatewayClass`) referencing a `GatewayProxy` (`apisix.apache.org/v1alpha1`) CRD.
2. **Gateway API experimental CRDs required**: IC `2.2.0` targets Gateway API `v1.6.0` **experimental** CRDs (`TCPRoute`, `UDPRoute`, `TLSRoute`, `ReferenceGrant`) and requires server-side apply. Narwhal currently pins Gateway API **standard** `v1.6.3` (`VERSIONS.md`, Cilium `1.20.5` / Istio `1.32.1` boundary).
3. **Data-plane trade-off**:
   - **Admin API (etcd) mode**: upstream `upgrade-guide.md` warns that IC 2.x's ADC periodic sync compares submitted objects against Admin API responses that contain server-filled defaults, breaking diffs and triggering repeated full updates and data-plane cache invalidations.
   - **Standalone API-driven mode (etcd-free)**: marked **Experimental** in IC `2.2.0` (`deployment-architecture.md`), stores full config in APISIX memory via `/apisix/admin/configs`, and removes `apisix-etcd` along with KISA-ETCD-02 mTLS verification (`R400`).
4. **CRD and RBAC blast radius**: `ApisixClusterConfig` is removed; six new CRDs are introduced (`GatewayProxy`, `BackendTrafficPolicy`, `Consumer`, `HTTPRoutePolicy`, `L4RoutePolicy`, `PluginConfig`), requiring updates across `08-1-networking.sh`, `apisix.yaml`, `velero.yaml` / `08-4-storage.sh` / `velero-server-rbac.yaml`, `argocd-server-rbac.yaml`, `rotate-apisix-admin-key.sh`, `recover-apisix-resource-sync.sh`, and multiple regression checks (`R374`, `R376`, `R366`, `R394`, `R400`).
5. **Blue-green live cutover required**: upstream `upgrade-guide.md` recommends blue-green or canary migration because IC 2.x becomes the single source of truth via ADC full-sync. A static-only PR cannot safely validate SSO/OIDC callback behavior for all 17 routes.

Upstream Kubernetes support for IC `2.2.0`: `README.md` and `CHANGELOG.md` state **Kubernetes 1.31+** (`MIN_K8S_VERSION`); 1.36/1.37 are inside `1.31+` by policy but untested on Narwhal. IC `1.8.4` predates Kubernetes 1.36/1.37 and carries no upstream statement for them (untested).

## Current CRD and Annotation Inventory

Scanned from rendered `gitops/charts/narwhal-platform` (`templates/apisix-infra.yaml`, `templates/apisix-routes.yaml`) and `scripts/`:

- **`k8s.apisix.apache.org/*` Ingress annotations**: **0** in `gitops/` and `scripts/` (Narwhal uses no `networking.k8s.io/v1` `Ingress` objects for APISIX).
- **`ApisixClusterConfig` / `ApisixConsumer` / `ApisixGlobalRule` / `ApisixPluginConfig`**: **0** declared in GitOps (only listed in Velero schedule `includedResources` and RBAC).
- **`ApisixTls` (`apisix.apache.org/v2`)**: **1** object in `platform-system` (`narwhal-wildcard`, hosts `*.<baseDomain>`, secret `platform-system/narwhal-wildcard-tls`, no `spec.ingressClassName`).
- **`ApisixUpstream` (`apisix.apache.org/v2`)**: **14** objects in `platform-system`, all using `spec.externalNodes` (`type: Domain`) and omitting `spec.ingressClassName`:
  - HTTP (12): `keycloak-server`, `argocd-server`, `prometheus-stack-grafana`, `gitea-http`, `harbor-nginx`, `headlamp`, `hubble-ui`, `prometheus-server`, `alertmanager-server`, `velero-ui`, `narwhal-portal`, `nfs-quota-agent`.
  - HTTPS (`scheme: https`, 2): `openbao` (`openbao.storage.svc.cluster.local:8200`), `kubernetes-dashboard` (`kubernetes-dashboard-kong-proxy.devtools.svc.cluster.local:443`).
- **`ApisixRoute` (`apisix.apache.org/v2`)**: **17** GitOps objects (26 HTTP rules total, matching the 26/26 routes synced live, all omitting `spec.ingressClassName`) plus **1** ephemeral probe route in `scripts/ops/apisix-etcd-tls-rollout.sh`:

| `ApisixRoute` | Rules | Features used | Plugins used |
| --- | --- | --- | --- |
| `keycloak` | 1 | `upstreams` | `proxy-rewrite`, `response-rewrite` |
| `argocd` | 1 | `upstreams` | `proxy-rewrite`, `response-rewrite` |
| `argocd-redirect` | 1 | `priority: 10`, `exprs` (2: Path In, Cookie RegexNotMatch) | `redirect` |
| `grafana` | 1 | `upstreams` | `response-rewrite` |
| `gitea-git-bypass` | 3 | `priority: 100/110/105`, `methods`, `exprs` (Path/Header RegexMatch) | `proxy-rewrite`, `serverless-post-function`, `response-rewrite` |
| `gitea` | 1 | `priority: 0`, `$env://` OIDC secrets | `openid-connect`, `serverless-post-function`, `response-rewrite` |
| `harbor` | 1 | `upstreams` | `proxy-rewrite`, `client-control`, `response-rewrite` |
| `harbor-redirect` | 1 | `priority: 10`, `exprs` (2: Path In, Cookie RegexNotMatch) | `redirect` |
| `headlamp` | 1 | `upstreams` | `response-rewrite` |
| `openbao` | 3 | `priority: 10`, multi-path | `serverless-pre-function`, `response-rewrite` |
| `hubble` | 1 | `$env://` OIDC secrets, `gatewayAdminOnly` Lua | `openid-connect`, `serverless-pre-function`, `serverless-post-function`, `response-rewrite` |
| `prometheus` | 1 | `$env://` OIDC secrets, `gatewayAdminOnly` Lua | `openid-connect`, `serverless-pre-function`, `serverless-post-function`, `response-rewrite` |
| `alertmanager` | 1 | `$env://` OIDC secrets, `gatewayAdminOnly` Lua | `openid-connect`, `serverless-pre-function`, `serverless-post-function`, `response-rewrite` |
| `velero-ui` | 5 | `priority: 10`, `exprs`, `websocket: true` | `serverless-pre-function`, `response-rewrite` |
| `narwhal-portal` | 1 | `websocket: true` | `response-rewrite` |
| `nfs-quota-agent` | 1 | `$env://` OIDC secrets, `gatewayAdminOnly` Lua | `openid-connect`, `serverless-pre-function`, `serverless-post-function`, `response-rewrite` |
| `kubernetes-dashboard` | 2 | `priority: 10` | `serverless-pre-function`, `response-rewrite` |

## 2.x Equivalents and Required Changes

IC `2.2.0` retains `apisix.apache.org/v2` `ApisixRoute` (including `exprs`, `priority`, `websocket`, `upstreams`, `plugins`), `ApisixUpstream` (including `externalNodes` and `scheme`), and `ApisixTls`. A full rewrite to Gateway API `HTTPRoute` + `PluginConfig` is optional rather than mandatory for phase 1; however, the following changes ARE mandatory:

| Current (`1.8.4` / chart `0.14.1`) | Target (`2.2.0` / chart `1.5.2`) |
| --- | --- |
| Static Helm values `config.apisix.{serviceNamespace,serviceName,existingSecret,adminAPIVersion}` | `IngressClass` (`apisix`) referencing `GatewayProxy` (`apisix.apache.org/v1alpha1`) with `provider.controlPlane.{service,auth.adminKey.valueFrom.secretKeyRef}` |
| `ApisixRoute`/`ApisixUpstream`/`ApisixTls` without `spec.ingressClassName` | Set `spec.ingressClassName: apisix` on all 17 routes, 14 upstreams, 1 TLS resource, and the probe route (or mark `IngressClass/apisix` as cluster default) |
| `config.apisixResourceSyncInterval=5m` / `config.kubernetes.resyncInterval=15m` | Controller `config.provider.syncPeriod` + `config.provider.initSyncDelay` in chart `1.5.2` |
| Gateway API CRDs standard `v1.6.3` | Evaluate Gateway API experimental CRDs (`v1.6.3` experimental) or disable Gateway API controllers via chart `1.5.2` flags (`crds.gatewayAPI.enabled=false` + controller provider options) and confirm Cilium/Istio compatibility |
| 7 APISIX CRDs (`apisixclusterconfigs` included) | Remove `apisixclusterconfigs.apisix.apache.org`; add `gatewayproxies`, `backendtrafficpolicies`, `consumers`, `httproutepolicies`, `l4routepolicies`, `pluginconfigs` to CRDs, `argocd-server-rbac.yaml`, `velero-rbac-api-resources.snapshot.txt`, and regenerate `velero-server-rbac.yaml` |
| Standalone bootstrap install in `08-1-networking.sh` + ArgoCD `apisix` without IC | Either manage IC 2.2.0 as its own ArgoCD Application (matching `08-1-networking.sh` parity) or enable `ingress-controller` subchart in `apisix` chart `3.1.0` and drop the separate release |
| `scripts/cluster/rotate-apisix-admin-key.sh` + `recover-apisix-resource-sync.sh` | Update Secret reference handling for `GatewayProxy` and ADC sync diagnostics (IC 2.x replaces `ResourceSyncAborted` empty-etcd behavior) |

## Data-Plane Mode Recommendation

- **Phase 1 (lower risk)**: keep APISIX `traditional` mode with `apisix-etcd` (`3.5.37-0`, mTLS `KISA-ETCD-02`) and connect IC `2.2.0` via `GatewayProxy` -> `apisix-admin:9180`. Measure ADC sync frequency and APISIX cache-invalidation rate under real load during the live trial before adopting.
- **Phase 2 (optional future)**: evaluate `standalone` API-driven mode (`/apisix/admin/configs`, no etcd) only after upstream removes the `Experimental` label and Narwhal defines the KISA-ETCD-02 compliance impact of retiring `apisix-etcd`.

## Risks

- **Total ingress outage during CRD/class switchover**: if `IngressClass`/`GatewayProxy` is missing or mis-referenced when IC 2.x runs its first ADC full sync, it can wipe all 17 routes from APISIX.
- **ADC diff churn in etcd mode**: Admin API default-value expansion can cause periodic full re-syncs, spiking CPU and dropping cached OIDC discovery metadata.
- **Gateway API CRD channel conflict**: installing experimental Gateway API CRDs (`TLSRoute`, `TCPRoute`, `UDPRoute`) must not conflict with Cilium `1.20.5` or Istio `1.32.1`.
- **Admin key rotation drift**: `GatewayProxy` reads `apisix-admin-key`; key rotation must verify IC 2.x reloads the Secret without restarting routes.
- **Airgap inventory**: IC `2.2.0` (`docker.io/apache/apisix-ingress-controller:2.2.0`, multi-arch index `sha256:5c5efa4c7f2aa60e21d20fefc0388ad52faaefb71b840ee1e11ece303cd8ed86`) and chart `1.5.2` must be mirrored before any live cutover.

## Live-Trial Plan (Dedicated Future PR)

1. **Snapshot and baseline**: take an `apisix-etcd` snapshot (`apisix-etcd-tls-rollout.sh backup`), export all `ApisixRoute`/`ApisixUpstream`/`ApisixTls` YAML, and run `scripts/test/test-sso.sh` + `recover-apisix-resource-sync.sh platform-system --check-divergence`.
2. **Pre-apply CRDs (SSA)**: apply IC `2.2.0` CRDs with `kubectl apply --server-side --force-conflicts` while IC `1.8.4` is still running; verify existing `ApisixRoute`/`ApisixUpstream`/`ApisixTls` objects validate unchanged.
3. **Stage `IngressClass` + `GatewayProxy`**: create `GatewayProxy` pointing to `apisix-admin.platform-system.svc.cluster.local:9180` with `secretKeyRef` to `apisix-admin-key/key` and add `spec.ingressClassName: apisix` to all CRs.
4. **Cutover controller (scale-swap)**: scale `apisix-ingress-controller` `1.8.4` to 0, deploy `2.2.0` (chart `1.5.2`), and watch controller logs for ADC sync convergence (zero 4xx/5xx from Admin API, no repeating full-sync diff loops over 10 minutes).
5. **End-to-end verification**: verify every route (`keycloak`, `portal`, `gitea` + git bypass + portal API, `argocd`, `grafana`, `harbor`, `headlamp`, `openbao` HTTPS + `/sso`, `hubble`, `prometheus`, `alertmanager`, `velero-ui`, `nfs-quota-agent`, `kubernetes-dashboard`), WebSocket routes (`portal`, `velero-ui`), `test-sso.sh`, and `gatewayAdminOnly` (`R302`).
6. **Rollback**: scale IC `2.2.0` to 0, restore IC `1.8.4` (chart `0.14.1`), remove `GatewayProxy`/`IngressClass` if needed, and verify routes against the pre-trial etcd snapshot or `recover-apisix-resource-sync.sh platform-system --divergence`.
