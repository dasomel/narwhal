# Ambient / Cilium coexistence baseline (#128)

Decision `D-AMBIENT-CILIUM-COMPAT`: the supported baseline is exactly the combination Narwhal runs, because it
matches the documented Istio ambient and Cilium coexistence requirements. Pinned statically by `R452`
(`scripts/test/lib/check-ambient-cilium-baseline.py`). Changing any value below is a design change, not a tweak.

## Compatibility profile

Versions come from `VERSIONS.md`: Cilium v1.19.4 (Hubble v1.19.4), Istio v1.30.1 (istiod, ztunnel and istio-cni
all 1.30.1, profile `ambient`).

| Setting | Value | Why | Set in |
|---|---|---|---|
| `kubeProxyReplacement` | `true` | Narwhal runs without kube-proxy; Cilium owns service load balancing. | `03-cni-install.sh`, reconcile overlay |
| `socketLB.hostNamespaceOnly` | `true` | Socket-level LB in pod namespaces rewrites the destination before ztunnel sees it, bypassing the mesh. | same |
| `cni.exclusive` | `false` | Lets istio-cni chain after Cilium; `true` deletes other CNI configs. | same |
| `routingMode` / `tunnelProtocol` | `tunnel` / `vxlan` | Chart defaults, made explicit so the datapath is auditable. | same |
| `bpf.masquerade` | unset (chart default `false`) | Not part of the ambient requirement; R452 rejects an explicit `true`. | neither |

Live evidence (read-only, 2026-12-03 15:45 UTC, the local single-node cluster): the effective `cilium-config` already
carries these values, so the explicit installer/overlay keys change nothing there.

```text
kubectl -n kube-system get cm cilium-config -o jsonpath='routing-mode={.data.routing-mode} tunnel-protocol={.data.tunnel-protocol} kube-proxy-replacement={.data.kube-proxy-replacement} bpf-lb-sock-hostns-only={.data.bpf-lb-sock-hostns-only} cni-exclusive={.data.cni-exclusive}{"\n"}'
routing-mode=tunnel tunnel-protocol=vxlan kube-proxy-replacement=true bpf-lb-sock-hostns-only=true cni-exclusive=false
```

This is one cluster at one time, not a fleet guarantee. A cluster that drifted is not a no-op: converging
`routingMode`, `tunnelProtocol` or `kubeProxyReplacement` is a full datapath change.
`D-CILIUM-ROUTING-GUARD` (`reconcile-cilium-hardening.sh`) therefore reads the live `cilium-config`
(`routing-mode`, `tunnel-protocol`, `kube-proxy-replacement`) before the overlay is applied and refuses, in dry-run too,
when any differs from the overlay or cannot be read, unless `--allow-routing-change` is passed. The default stays
`--dry-run`. R425 exercises the guard behaviourally; R452 pins that the guard and the flag exist.

Cilium is a bootstrap Helm release, not a GitOps Application, so "GitOps parity" means the reconcile overlay
(`scripts/ops/reconcile-cilium-hardening.sh`) that converges existing clusters carries the same keys as the
installer. Istio is mirrored in `gitops/charts/narwhal-apps/templates/{istiod,istio-cni,ztunnel}.yaml`; the
`profile: ambient` and `cni.ambient.enabled: true` values must match `09-istio-ambient.sh`.

## Enrollment inventory

Enrollment is the `istio.io/dataplane-mode=ambient` namespace label applied by `09-istio-ambient.sh`
(`AMBIENT_NAMESPACES`, parity with R200 enforced by R242). Everything else is explicitly excluded here.

R452 derives the namespace universe from the repo, not from a list in the check: every `kind: Namespace` document in
`gitops/` and `scripts/`, every `kubectl create namespace` / `ensure_namespace` target, every Helm `--namespace`/`-n`
target, and every ArgoCD `destination.namespace`. Each namespace found must have exactly one row below, `enrolled`
(and then present in `AMBIENT_NAMESPACES`, which the script labels `istio.io/dataplane-mode=ambient`) or `excluded`
with a reason, and a row for a namespace nothing creates is rejected as stale. Namespaces named only through an
unresolvable shell variable are not seen; a new namespace must use a literal name to be covered.

| Namespace | State | Reason |
|---|---|---|
| `platform-system` | enrolled | APISIX, Kyverno, metrics-server; waypoint for L7 telemetry. |
| `devtools` | enrolled | ArgoCD, Gitea, Harbor, portal; waypoint. |
| `monitoring` | enrolled | Prometheus, Grafana, Loki, Tempo; waypoint. |
| `storage` | enrolled | SeaweedFS, OpenBao, Velero. |
| `database` | enrolled | CloudNativePG clusters. |
| `dev` | excluded | `dataplane-mode: none` owned by `dev-namespace.yaml`; SSO cookie handling and tenant workloads. |
| `iam` | excluded | Keycloak must take plain HTTP from APISIX; ztunnel intercept blocks inbound plain HTTP. |
| `istio-system` | excluded | Hosts the mesh control plane and node agents; `istio-system-ingress-policy.yaml` states it is not enrolled. |
| `kube-system` | excluded | Control plane and CNI; hostNetwork and static pods are not ambient-redirected. |
| `security-system` | excluded | Falco/Trivy; stated in `security-system-ingress-policy.yaml` as not ambient-enrolled (no R200 HBONE rule). |
| `chaos-testing` | excluded | Stated in `chaos-testing-network-policies.yaml` as no ambient enrollment; the allow-ambient-kubelet-probes CCNP is irrelevant there. |
| `nfs-quota-agent` | excluded | Single DaemonSet on host paths; measured not ambient (`nfs-quota-agent-guardrails.yaml`). |

Namespaces not listed (`default`, `kube-public`, `kube-node-lease`, `cilium-secrets`) are created by Kubernetes or
Cilium and hold no Narwhal workloads; no repo file creates them, so R452 does not see them.

## Workload-level opt-outs

Pods can leave ambient inside an enrolled namespace with the pod label `istio.io/dataplane-mode: none` (templated
values, patch commands and manifests all count). R452 greps `gitops/` and `scripts/` (not `scripts/test/`, comments
and `echo` lines) for every such opt-out and requires one row per file here with the exact occurrence count, so a new
opt-out, or one removed without updating this table, fails. Rows in an excluded namespace are listed for completeness;
the label is redundant there. The `dev` row is the namespace-level label, covered by its `dev` row above.

| File | Count | Namespace | Workloads | Reason |
|---|---|---|---|---|
| `gitops/charts/narwhal-apps/templates/apisix.yaml` | 2 | platform-system | apisix, apisix-ingress-controller | Gateway tier talks plain HTTP/TCP to upstreams and etcd; chart values expose `podLabels` (see `apisix-etcd-ingress-policy.yaml`). |
| `gitops/charts/narwhal-apps/templates/falco.yaml` | 2 | security-system | falco, falcosidekick | Privileged kernel-level DaemonSet plus its forwarder; namespace is not enrolled. |
| `gitops/charts/narwhal-apps/templates/harbor.yaml` | 3 | devtools | harbor-core, harbor-portal, harbor-nginx | SSO cookie handling; the PERMISSIVE exception in `istio-ambient-policies.yaml` covers the enrolled Harbor peers. |
| `gitops/charts/narwhal-apps/templates/headlamp.yaml` | 1 | devtools | headlamp | Web UI SSO cookie handling (ztunnel must not interfere). |
| `gitops/charts/narwhal-apps/templates/kubelet-csr-approver.yaml` | 1 | platform-system | kubelet-csr-approver | Node certificate renewal must not depend on ztunnel (D-NSA-112-CSR-NS). |
| `gitops/charts/narwhal-apps/templates/kubernetes-dashboard.yaml` | 5 | devtools | auth, api, web, metricsScraper, kong | Web UI; mandatory opt-out for web UIs here (see headlamp). |
| `gitops/charts/narwhal-apps/templates/openbao.yaml` | 1 | storage | openbao server | TLS server: ztunnel HBONE interception resets plain-TLS clients (gateway, injector, auto-unseal). |
| `gitops/charts/narwhal-apps/templates/prometheus-stack.yaml` | 2 | monitoring | prometheus, grafana | Grafana SSO cookie handling; Prometheus is queried over plain TCP by opted-out clients (portal, Grafana) under the monitoring PERMISSIVE exception. |
| `gitops/charts/narwhal-apps/templates/trivy-operator.yaml` | 1 | security-system | trivy-operator | Uses only the Kubernetes API and scan Jobs; namespace is not enrolled. |
| `gitops/charts/narwhal-apps/templates/velero-ui.yaml` | 1 | storage | velero-ui | Web UI with OAuth login; same SSO cookie reason as the other UIs. |
| `gitops/charts/narwhal-platform/templates/apisix-infra.yaml` | 1 | platform-system | apisix-etcd | Gateway to etcd is plain TCP 2379 (`apisix-etcd-ingress-policy.yaml`). |
| `gitops/charts/narwhal-platform/templates/keycloak-cr.yaml` | 1 | iam | keycloak | APISIX sends plain HTTP; namespace is not enrolled. |
| `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml` | 2 | devtools | narwhal-portal, narwhal-portal-valkey | Portal SSO cookie handling; its Valkey cache is a plain-TCP peer of the opted-out portal. |
| `gitops/resources/dev-namespace.yaml` | 1 | dev | namespace label | Namespace-level opt-out (SSO cookies, tenant workloads); see the `dev` row. |
| `gitops/resources/ghost-pod-reaper.yaml` | 1 | kube-system | ghost-pod-reaper CronJob | Housekeeping job that needs only the API server; namespace is not enrolled. |
| `gitops/resources/openbao-backup.yaml` | 1 | storage | openbao-snapshot Job | Plain TLS call to the OpenBao listener breaks under ztunnel mTLS. |
| `gitops/resources/openbao-unseal.yaml` | 1 | storage | openbao-auto-unseal Job | Plain TLS call to the OpenBao listener breaks under ztunnel mTLS. |
| `gitops/resources/trivy-db-refresh.yaml` | 1 | security-system | trivy-db-refresh Job | Plain TLS to Harbor through the gateway; namespace is not enrolled. |
| `scripts/airgap/04-bootstrap-registry-k8s.yaml` | 1 | platform-system | airgap-registry | Plain HTTP served to a host process (containerd). |
| `scripts/cluster/04-addons.sh` | 1 | platform-system | metrics-server | API server and kubelet reach it as host-network clients; no mTLS to the pod (D-NSA-112-MS-MESH). |
| `scripts/cluster/08-1-networking.sh` | 1 | platform-system | apisix, apisix-ingress-controller | Bootstrap patch: these charts do not expose pod-template labels in values. |
| `scripts/cluster/08-2-monitoring.sh` | 1 | monitoring | prometheus-stack-grafana | Bootstrap patch for Grafana SSO cookie handling. |
| `scripts/cluster/08-3-security.sh` | 1 | devtools | headlamp | Bootstrap patch for SSO cookie handling. |
| `scripts/cluster/08-4-storage.sh` | 1 | storage | openbao server | Bootstrap values: TLS server, same reason as the GitOps openbao row. |
| `scripts/cluster/08-5-registry.sh` | 1 | devtools | harbor-core, harbor-nginx, harbor-portal | Bootstrap patch for SSO-facing Harbor pods (cookie handling). |
| `scripts/cluster/12-gitea.sh` | 1 | devtools | gitea | Bootstrap patch for SSO cookie handling (Gitea web login), applied in the same patch as the Recreate strategy. |
| `scripts/cluster/13-argocd.sh` | 5 | devtools | argocd-server, repo-server, notifications-controller, redis, application-controller | SSO cookie flow; redis and the others stay out together to avoid the plaintext-vs-STRICT EOF wedge. |
| `scripts/cluster/rotate-apisix-admin-key.sh` | 1 | platform-system | apisix-ingress-controller | Re-applies the opt-out a `helm upgrade` may drop (chart cannot set pod-template labels). |
| `scripts/ops/move-system-addons.sh` | 1 | platform-system | moved system add-ons | Keeps the opt-out on add-ons moved into an ambient namespace (`$mesh == true`). |
| `scripts/ops/render-cis-benchmark.py` | 1 | security-system | cis-benchmark CronJob | Host-level benchmark Job; namespace is not enrolled. |

## HBONE 15008 policy rule

Ambient traffic between enrolled pods is HBONE on TCP 15008. A Kubernetes NetworkPolicy is still enforced on it, so
every ambient-enrolled namespace that has an ingress default-deny must also allow TCP 15008 from ztunnel and the
mesh peers, or enrolled workloads lose mesh connectivity while the app ports still look allowed. R200 pins the
per-rule form (every port-limited rule carries 15008); R452 pins the namespace form (a default-deny never ships
without a 15008 allow). The namespace form is deliberate rather than per policy: Kubernetes NetworkPolicies and Cilium
policies are additive, so the allow may sit in a different policy than the default-deny, and R200 does not see a
namespace whose only policy is a default-deny. A Cilium(Clusterwide)NetworkPolicy that selects pods with ingress rules
and does not set `enableDefaultDeny.ingress: false` is an implicit default-deny and is held to the same rule (a
15008 allow in a policy of the namespace; a clusterwide one applies to every enrolled namespace). Kubelet probes use
the `allow-ambient-kubelet-probes` CCNP (R200).

## L7 ownership

Inside ambient mTLS, Cilium sees only L3/L4 (pod IPs and port 15008). It cannot match HTTP paths, methods or
workload identity of the inner traffic. L7 policy therefore belongs to Istio waypoints (AuthorizationPolicy);
CiliumNetworkPolicy L7 rules on enrolled workloads are ineffective and must not be added.

## Not covered here

Live injection (ztunnel or Cilium restart, enrollment label removal), Hubble flow evidence for HBONE and
tunnel-versus-deny RCA need a cluster and remain open in #128.
