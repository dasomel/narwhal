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

Cilium is a bootstrap Helm release, not a GitOps Application, so "GitOps parity" means the reconcile overlay
(`scripts/ops/reconcile-cilium-hardening.sh`) that converges existing clusters carries the same keys as the
installer. Istio is mirrored in `gitops/charts/narwhal-apps/templates/{istiod,istio-cni,ztunnel}.yaml`; the
`profile: ambient` and `cni.ambient.enabled: true` values must match `09-istio-ambient.sh`.

## Enrollment inventory

Enrollment is the `istio.io/dataplane-mode=ambient` namespace label applied by `09-istio-ambient.sh`
(`AMBIENT_NAMESPACES`, parity with R200 enforced by R242). Everything else is explicitly excluded here.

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

Namespaces not listed (`default`, `kube-public`, `kube-node-lease`, `cilium-secrets`) hold no workloads.

## HBONE 15008 policy rule

Ambient traffic between enrolled pods is HBONE on TCP 15008. A Kubernetes NetworkPolicy is still enforced on it, so
every ambient-enrolled namespace that has an ingress default-deny must also allow TCP 15008 from ztunnel and the
mesh peers, or enrolled workloads lose mesh connectivity while the app ports still look allowed. R200 pins the
per-rule form (every port-limited rule carries 15008); R452 pins the namespace form (a default-deny never ships
without a 15008 allow). Kubelet probes use the `allow-ambient-kubelet-probes` CCNP (R200).

## L7 ownership

Inside ambient mTLS, Cilium sees only L3/L4 (pod IPs and port 15008). It cannot match HTTP paths, methods or
workload identity of the inner traffic. L7 policy therefore belongs to Istio waypoints (AuthorizationPolicy);
CiliumNetworkPolicy L7 rules on enrolled workloads are ineffective and must not be added.

## Not covered here

Live injection (ztunnel or Cilium restart, enrollment label removal), Hubble flow evidence for HBONE and
tunnel-versus-deny RCA need a cluster and remain open in #128.
