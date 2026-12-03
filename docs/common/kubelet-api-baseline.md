# Kubelet API authentication / authorization baseline (#113)

`D-KUBELET-AUTH-BASELINE`: every kubelet authn/authz value and the apiserver node-authorization flags are declared explicitly in `scripts/cluster/02-init-cluster.sh` (the kubeadm config used by init and published to joiners), so a kubeadm default change cannot silently weaken them. Static pin: **R451** (`scripts/test/lib/check-kubelet-auth-baseline.py`, 15 mutations). Overlapping earlier pins: R160/R161/R232 (`check-kubelet-authz-baseline.py`) and the live `scripts/verify/kubelet-authz-check.sh`.

## Baseline (measured 2026-12-04, local single-node cluster, master-1)

| Setting | Declared in repo | Live node value | Source |
|---|---|---|---|
| kubelet `authentication.anonymous.enabled` | `false` | `false` | explicit |
| kubelet `authentication.webhook.enabled` | `true` | `true` | explicit |
| kubelet `authentication.x509.clientCAFile` | `/etc/kubernetes/pki/ca.crt` | same | was kubeadm default, made explicit by #113 |
| kubelet `authorization.mode` | `Webhook` | `Webhook` | explicit |
| kubelet `readOnlyPort` | `0` | closed (`:10255` -> no listener) | explicit |
| apiserver `--authorization-mode` | `Node,RBAC` | `Node,RBAC` | explicit |
| apiserver `--enable-admission-plugins` | `NodeRestriction,EventRateLimit` | same | explicit |
| apiserver `--kubelet-certificate-authority` | not in kubeadm config | `/etc/kubernetes/pki/ca.crt` | applied after serving-cert approval (`D-R416-ORDER`, R416 checks) |

Live probe (from the node): `curl -sk https://127.0.0.1:10250/pods` -> HTTP 401 (anonymous rejected, never 200).

## Node-subresource RBAC inventory

`nodes/proxy` is high risk: it reaches the whole kubelet API including container exec. Treat it as non-read-only even with only `get`.

In-repo sources (static, enforced by R451 allowlist; any new grant or wildcard fails):

| Role | Resource | Verdict | Reason |
|---|---|---|---|
| metrics-server `system:metrics-server` (dashboard subchart) | `nodes/metrics` get | needed | scrapes kubelet resource metrics; read-only, no proxy/exec |

No in-repo ClusterRole or Role grants `nodes/proxy`, `nodes/log`, `nodes/stats`, `nodes/spec`, or a core-group `*` (Velero's `*` is scoped to `velero.io`; `argocd-server` is pinned by R221).

Live roles (chart-rendered or built in; read-only measurement 2026-12-04, covered by `kubelet-authz-check.sh`):

| Live role | Grants | Verdict | Reason |
|---|---|---|---|
| `system:kubelet-api-admin` (bound to `kube-apiserver-kubelet-client`) | proxy, log, stats, metrics, configz, healthz, pods | needed | apiserver -> kubelet path (logs, exec) |
| `trivy-operator` | `nodes/proxy` get | needed, risky | upstream chart 0.27.0 grant for private-registry scan credentials; nodeCollector reads configz. Residual risk accepted; allowlisted in the live verifier |
| `argocd-application-controller`, `cluster-admin` | `*` on `*` | accepted | reconciles arbitrary resources; compromise implies kubelet reach (documented in the verifier) |
| built-in controllers (garbage-collector, namespace, resourcequota, kube-controller-manager) | `*` on `*` get/list/watch/delete | needed | upstream Kubernetes roles |
| `prometheus-stack-kube-prom-prometheus`, `k8s-monitoring-alloy-logs`, `system:monitoring`, `system:metrics-server` | `nodes/metrics` get/list/watch (+ `nodes/pods` for alloy) | needed | scrape kubelet metrics; no proxy |
| `cilium-operator`, `system:node`, node-controller and similar | `nodes/status` | needed | status writes, not kubelet API access |

No grant was classified excessive; trivy-operator's `nodes/proxy` is the one to revisit when the chart offers a narrower mode.

## Not covered by R451 (remaining in #113)

Network reachability negative tests for `:10250` from pod and node networks, kubelet credential rotation/expiry evidence, Kubernetes 1.36 fine-grained kubelet authorization migration (replace `nodes/proxy` with `nodes/metrics|stats|log` where supported), and audit correlation of privileged kubelet actions.
