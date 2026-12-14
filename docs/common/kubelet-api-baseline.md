# Kubelet API authentication / authorization baseline (#113)

`D-KUBELET-AUTH-BASELINE`: every kubelet authn/authz value and the apiserver node-authorization flags are declared explicitly in `scripts/cluster/02-init-cluster.sh` (the kubeadm config used by init and published to joiners), so a kubeadm default change cannot silently weaken them. Static pin: **R451** (`scripts/test/lib/check-kubelet-auth-baseline.py`, 33 mutations). Overlapping earlier pins: R160/R161/R232 (`check-kubelet-authz-baseline.py`) and the live `scripts/verify/kubelet-authz-check.sh`.

## Baseline (re-measured 2026-12-04 read-only, local single-node cluster, node `narwhal-master-1`)

Commands (`KC` = `kubectl --kubeconfig <kubeconfig>`; `SSH` = ssh to `vagrant@192.168.56.10`, strict host-key checking):

```sh
# A. live kubelet values (needs nodes/proxy get)
KC get --raw /api/v1/nodes/narwhal-master-1/proxy/configz \
  | jq -c '.kubeletconfig|{anon:.authentication.anonymous.enabled,webhook:.authentication.webhook.enabled,ca:.authentication.x509.clientCAFile,mode:.authorization.mode,ro:.readOnlyPort}'
# -> {"anon":false,"webhook":true,"ca":"/etc/kubernetes/pki/ca.crt","mode":"Webhook","ro":null}
# B. on-disk kubelet config
SSH 'sudo sed -n 1,12p /var/lib/kubelet/config.yaml; sudo grep -ciE readOnlyPort /var/lib/kubelet/config.yaml'
# -> anonymous.enabled: false, webhook.enabled: true, x509.clientCAFile: /etc/kubernetes/pki/ca.crt, authorization.mode: Webhook; readOnlyPort match count 0
# C. apiserver flags
KC -n kube-system get pods -l component=kube-apiserver -o json \
  | jq -r '.items[]|[.spec.containers[]|(.command[]?,.args[]?)]|map(select(test("authorization-mode|admission-plugins|kubelet-certificate-authority")))|.[]'
# -> --authorization-mode=Node,RBAC / --enable-admission-plugins=NodeRestriction,EventRateLimit / --kubelet-certificate-authority=/etc/kubernetes/pki/ca.crt
# D. read-only port and anonymous probe, from the node
SSH 'sudo ss -ltn | grep -c ":10255 "; curl -s -o /dev/null -w "%{http_code}\n" --max-time 3 http://127.0.0.1:10255/pods'
# -> 0 / 000 (curl rc 7, connection refused: no listener)
SSH 'curl -sk -o /dev/null -w "%{http_code}\n" --max-time 5 https://127.0.0.1:10250/pods'
# -> 401
```

| Setting | Declared in repo | Live node value (command) | Source |
|---|---|---|---|
| kubelet `authentication.anonymous.enabled` | `false` | `false` (A, B) | explicit |
| kubelet `authentication.webhook.enabled` | `true` | `true` (A, B) | explicit |
| kubelet `authentication.x509.clientCAFile` | `/etc/kubernetes/pki/ca.crt` | same (A, B) | was kubeadm default, made explicit by #113 |
| kubelet `authorization.mode` | `Webhook` | `Webhook` (A, B) | explicit |
| kubelet `readOnlyPort` | `0` | key absent from configz (`null`) and from the on-disk config (kubelet omits the zero value); `:10255` has no listener (D) | explicit in repo; live value is the omitted zero default, not a literal `0` |
| apiserver `--authorization-mode` | `Node,RBAC` | `Node,RBAC` (C) | explicit |
| apiserver `--enable-admission-plugins` | `NodeRestriction,EventRateLimit` | same (C) | explicit |
| apiserver `--kubelet-certificate-authority` | not in kubeadm config | `/etc/kubernetes/pki/ca.crt` (C) | applied after serving-cert approval (`D-R416-ORDER`, R416 checks) |

Anonymous probe (D): `https://127.0.0.1:10250/pods` returned HTTP 401 (anonymous rejected, never 200).

## Node-subresource RBAC inventory

`nodes/proxy` is high risk: it reaches the whole kubelet API including container exec. Treat it as non-read-only even with only `get`.

In-repo sources (static, R451 allowlist). R451 scans `gitops/`, `scripts/` and `csp/` (`.yaml/.yml/.tpl/.sh`, excluding `scripts/test/` and `scripts/verify/`) and fails on: ClusterRole/Role rules (also inside `kind: List`) whose core or `*` apiGroup lists `nodes/proxy|log|metrics|stats|spec`, `nodes/*`, the same subresources written as `*/<sub>`, or `*`; `kubectl create clusterrole|role --resource=` with the same resources in scripts; and, in a file that does not parse as YAML, any `nodes/<sub>`, `*/<sub>` or `resources: ["*"]` mention. Not covered: roles that exist only in rendered Helm output or in the cluster (only the live verifier sees those, and it gates just `nodes/proxy`), grants hidden by Helm templating the sanitizer cannot reduce to YAML (those files fall into the coarse unparsed-file text match), and non-core apiGroups.

| Role | Resource | Verdict | Reason |
|---|---|---|---|
| metrics-server `system:metrics-server` (dashboard subchart) | `nodes/metrics` get | needed | scrapes kubelet resource metrics; read-only, no proxy/exec |

No in-repo ClusterRole or Role grants `nodes/proxy`, `nodes/log`, `nodes/stats`, `nodes/spec`, or a core-group `*` (Velero's `*` is scoped to `velero.io`; `argocd-server` is pinned by R221).

Live roles (chart-rendered or built in). The live verifier `scripts/verify/kubelet-authz-check.sh` gates only on `nodes/proxy` subjects; `nodes/log`, `nodes/stats`, `nodes/metrics` and `*` are printed as inventory and never fail it. It reads ClusterRoles and ClusterRoleBindings only (not namespaced Roles/RoleBindings). Re-measured 2026-12-04 with:

```sh
KC get clusterroles,clusterrolebindings -o json | jq -r '(.items|map(select(.kind=="ClusterRole"))|map({key:.metadata.name,value:.rules})|from_entries) as $r | .items[]|select(.kind=="ClusterRoleBinding")|.roleRef.name as $n | ($r[$n]//[])[] | select((.apiGroups//[])|any(.==""or .=="*")) | select((.resources//[])|any(.=="*" or .=="nodes/*" or test("^(nodes|\\*)/(proxy|log|stats|metrics|spec)$"))) | "\($n) | \(.resources|join(",")) | \(.verbs|join(","))"' | sort -u
```

| Live role | Grants | Verdict | Reason |
|---|---|---|---|
| `system:kubelet-api-admin` (bound to `kube-apiserver-kubelet-client`) | proxy, log, stats, metrics, configz, healthz, pods | needed | apiserver -> kubelet path (logs, exec) |
| `trivy-operator` | `nodes/proxy` get | needed, risky | chart (`0.27.0`–`0.39.0`) grants `nodes/proxy` when `accessGlobalSecretsAndServiceAccount: true` for private-registry scan credentials; nodeCollector also reads configz. K8s 1.36 `KubeletFineGrainedAuthz` GA falls back to `nodes/proxy`; residual risk accepted and allowlisted in the live verifier |
| `argocd-application-controller`, `cluster-admin` | `*` on `*` | accepted | reconciles arbitrary resources; compromise implies kubelet reach (documented in the verifier) |
| built-in controllers (`system:controller:generic-garbage-collector` delete/get/list/patch/update/watch; `namespace-controller` delete/deletecollection/get/list/watch; `resourcequota-controller` and `system:kube-controller-manager` list/watch) | `*` on `*` | needed | upstream Kubernetes roles |
| `prometheus-stack-kube-prom-prometheus`, `k8s-monitoring-alloy-logs` (get/list/watch; alloy also `nodes/pods`), `system:monitoring`, `system:metrics-server` (get) | `nodes/metrics` | needed | scrape kubelet metrics; no proxy |
| `cilium-operator`, `system:node`, `system:node-problem-detector` and the attachdetach/node/route controllers | `nodes/status` | needed | status writes, not kubelet API access (not re-measured with a command; the table query above does not select `nodes/status`) |

No grant was classified excessive; trivy-operator's `nodes/proxy` is the one to revisit when the chart offers a narrower mode.

## Not covered by R451 (remaining in #113)

Network reachability negative tests for `:10250` from pod and node networks, kubelet credential rotation/expiry evidence, Kubernetes 1.36 fine-grained kubelet authorization (`KubeletFineGrainedAuthz` GA and locked on in 1.36; `metrics-server`, `prometheus`, and `alloy-logs` already use `nodes/metrics`, while `trivy-operator` `0.37.0` relies on 1.36's `nodes/proxy` fallback until upstream splits `nodes/configz` from global Secrets read), and audit correlation of privileged kubelet actions.
