# APISIX etcd Mutual TLS (KISA-ETCD-02 Stage 2) — Migration, Renewal & Rollback

## Architecture and runtime facts

- **Server (`Deployment/platform-system/apisix-etcd`, container `etcd`)**: `registry.k8s.io/etcd:3.5.31-0` (distroless: only `etcd`/`etcdctl`; no `/bin/sh`, `cat`, `tar`, or `sha256sum` — verified live read-only 2026-11-24), `replicas: 1`, `strategy.type: Recreate`, PVC `apisix-etcd-data` (`/var/etcd/data`), `istio.io/dataplane-mode: none`.
  - Owned by ArgoCD Application `devtools/narwhal-platform` (`gitops/charts/narwhal-platform/templates/apisix-infra.yaml`).
  - Final state serves `:2379` over HTTPS-only (`--listen-client-urls=https://0.0.0.0:2379`) with `--client-cert-auth=true`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, `--cert-file=/etc/etcd/tls/tls.crt`, `--key-file=/etc/etcd/tls/tls.key`, Secret `apisix-etcd-tls` mounted `readOnly: true` at `/etc/etcd/tls`, and HTTPS+mTLS `etcdctl` `readinessProbe`.
- **Certificates (`cert-manager.io/v1`, `narwhal-ca-issuer`, `duration: 8760h`, `renewBefore: 720h`, ECDSA P-256, `argocd.argoproj.io/sync-wave: "-1"`)**:
  - `platform-system/apisix-etcd-tls`: server cert with `server auth` + `client auth` EKU (mandatory in `etcd v3.5.31` `server/embed/etcd.go:835-848`, `client/pkg/transport/listener.go:508-516` so internal gRPC-gateway can self-dial loopback when `--client-cert-auth=true`) and `127.0.0.1` IP SAN (for `readinessProbe`).
  - `platform-system/apisix-etcd-client-tls`: separate client-only cert (`client auth` only).
- **Client (`Deployment/platform-system/apisix`, container `apisix`)**: `apache/apisix:3.15.0-ubuntu` (Helm chart `apisix-2.13.0`; has `/usr/bin/resty` + `/usr/local/apisix/deps/share/lua/5.1/resty/http.lua`, `openssl`, `cat`, `ls`, `grep`, `sha256sum`; **no `curl`/`wget`/`python3`** — verified live read-only 2026-11-24).
  - Owned by ArgoCD Application `devtools/apisix` (Helm chart `2.13.0`), rendered by Git-backed root Application `devtools/idp-apps` (`gitops/charts/narwhal-apps/templates/apisix.yaml`).
  - Mounts `apisix-etcd-client-tls` `readOnly: true` at `/etc/apisix/etcd-tls` and projects **only** `tls.crt` (never Root CA `tls.key`) from `narwhal-root-ca-secret` at `/usr/local/apisix/conf/cert/narwhal`.
- **NetworkPolicy (Stage 1, unchanged)**: `gitops/resources/apisix-etcd-ingress-policy.yaml` restricts `app: apisix-etcd` TCP `2379` (+ HBONE `15008`) to `platform-system` pods labeled `app.kubernetes.io/name: apisix`.
- **Fresh installs (`scripts/cluster/08-1-networking.sh`)**: install `cert-manager` + `narwhal-ca-issuer` before APISIX, wait for `Ready=True` on `narwhal-wildcard-tls`, `apisix-etcd-tls`, and `apisix-etcd-client-tls`, and boot directly in final HTTPS-only mTLS.

## Prerequisites

All migration, verification, backup, renewal-check, and rollback steps are executed by a single fail-closed script: **`scripts/ops/apisix-etcd-tls-rollout.sh`** (`set -euo pipefail`; never uses `kubectl apply` on GitOps-owned objects — delivers via `scripts/gitops/push-to-gitea.sh`).

- Supply `--kubeconfig <path>` (or `KUBECONFIG` env) explicitly; the script never defaults to `~/.kube/config`.
- Required local tools: `kubectl`, `curl`, `git`, `python3` (with PyYAML).
- Add `--dry-run` to print every planned command without executing.
- **Measurement status**: Dual-stack `:2379` (`etcd v3.5.31` `cmux`), APISIX's in-memory route cache, and `RollingUpdate` (`preStop: 30s`) are designed to avoid external traffic drops, but actual outage duration and rollout timings have **not** been measured live yet.

## Ordered staged migration (existing clusters)

Run the subcommands below strictly in order. Every gate exits non-zero on failure or timeout so the next step cannot run.

```bash
KUBECONFIG="<explicit-kubeconfig-path>"
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" preflight
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" backup
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" step1
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" step2
```

What each subcommand pushes and what each gate proves:

| Subcommand | GitOps push (Application / file) | Blocking gates enforced (all fail-closed) |
|---|---|---|
| `preflight` | None | Verifies tools, git commits (`BASE_SHA`, `STEP1_SHA`, `STEP2_SHA`), `Synced`/`Healthy` on `devtools/{narwhal-platform,idp-apps,apisix}`, target Deployments + `ApisixUpstream/prometheus-stack-grafana`, and records baseline HTTP codes for `portal`, `keycloak`, `gitea`, `argocd`, `grafana`. |
| `backup` | None | Saves **one** snapshot (`/var/etcd/data/pre-tls-backup.db` in container `etcd`), validates THAT file via `etcdctl snapshot status` (non-zero keys/size/hash), verifies byte-size/SHA-256 of the same file if the image provides `cat` (distroless `3.5.31-0` keeps the verified snapshot on the `nfs-csi` PVC — never compares two separate snapshots), exports APISIX CRs, and runs `recover-apisix-resource-sync.sh platform-system --check-divergence`. |
| `step1` (1A -> 1B -> `verify-step1`) | 1A: `devtools/narwhal-platform` `charts/narwhal-platform/templates/apisix-infra.yaml` (`STEP1_SHA`); 1B: `devtools/idp-apps` -> `devtools/apisix` `charts/narwhal-apps/templates/apisix.yaml` (`STEP1_SHA`) | 1A: `wait_resource_exists` + `Ready=True` on both Certificates -> `wait_argocd_revision narwhal-platform` -> `wait_rollout_new_generation apisix-etcd` -> dual-stack args -> `probe_etcd_http pass` -> `probe_etcd_mtls etcd` (with cert passes, without cert fails) -> `probe_routes`. Only if 1A passes, 1B pushes `apisix.yaml` and runs `verify-step1`. |
| `verify-step1` | None | `wait_argocd_revision idp-apps` -> `wait_argocd_apisix_app` (`Synced`/`Healthy` + `https://`) -> `wait_rollout_new_generation apisix` -> `deploy/apisix` template `checksum/config` changed and matches running pod annotation -> `exec -c apisix -- cat /usr/local/apisix/conf/config.yaml` structurally verified (`https://`, `verify: true`, client cert/key, SNI) + `/usr/local/apisix/conf/cert/narwhal` contains `tls.crt` and no `tls.key` -> `probe_etcd_mtls both` (`etcdctl` in `etcd` + `resty.http` in `apisix`: with cert passes, without cert fails) -> `probe_routes` -> `--check-divergence` -> `test-sso.sh`. |
| `step2` (-> `verify-step2`) | `devtools/narwhal-platform` `charts/narwhal-platform/templates/apisix-infra.yaml` (`STEP2_SHA`) | Pre-gate confirms running `apisix` config is `https://` + `probe_etcd_mtls both` passes before pushing. After push, runs `verify-step2`. |
| `verify-step2` | None | `wait_argocd_revision narwhal-platform` -> `wait_rollout_new_generation apisix-etcd` -> HTTPS-only args (no `http://`, no `--listen-client-http-urls`) -> `probe_etcd_http fail both` (plain HTTP rejected in both `etcd` and `apisix`) -> `probe_etcd_mtls both` -> `probe_routes` -> `rollout restart deployment/apisix` + `wait_rollout_new_generation` + `probe_routes` -> `probe_route_propagation` (disposable `ApisixRoute/etcd-mtls-trial-probe` create/200+header/delete/gone) -> `--check-divergence` -> `test-sso.sh`. |

## Certificate renewal (`apisix-etcd-tls` & `apisix-etcd-client-tls`)

| Asset | Validity / Renew | Reload behavior (source-verified) | Action on renewal |
|---|---|---|---|
| `apisix-etcd-tls` | `8760h` / `720h` | Hot-reloaded on new handshakes (`etcd v3.5.31` `listener.go:478-525` `GetCertificate`/`GetClientCertificate`). | Run `verify-renewal --restart-if-stale` so long-lived APISIX watch/keepalive pools establish fresh handshakes. |
| `apisix-etcd-client-tls` | `8760h` / `720h` | `resty.http` passes file paths on new sockets, but long-lived pools keep old sessions and runtime re-read in `apisix-base` is not live-tested. | **Mandatory until live-verified**: restart `deployment/apisix` via `verify-renewal --restart-if-stale`. |
| `narwhal-root-ca` | `87600h` / `8760h` | Loaded **once at startup** in both `etcd` (`listener.go:559-567`) and OpenResty (`lua_ssl_trusted_certificate`). Updating the CA Secret does not re-issue leaves. | Follow the **Planned-maintenance Root CA rotation** section below. |

Check renewal alignment (exits non-zero if either leaf's `status.notBefore` is newer than the oldest `apisix` pod's `status.startTime`; add `--restart-if-stale` to roll `deployment/apisix` with generation + mTLS gates):

```bash
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" verify-renewal
```

**Monitoring note (measured live read-only 2026-11-24)**: Live Prometheus currently has zero `certmanager_*` series (`cert-manager.yaml` lacks a `ServiceMonitor`), so adding a `certmanager_*` `PrometheusRule` now would create a dead alert. `ApisixDown` (live today) and `verify-renewal` are the active signals until a follow-up enables cert-manager `ServiceMonitor` + NetworkPolicy + `PERMISSIVE` PeerAuthentication on `:9402`.

## Root CA rotation (`narwhal-root-ca`) — planned maintenance & trust-bundle gap

**Why old+new CA concatenation in `narwhal-root-ca-secret` does NOT work**:

- Per [`cert-manager v1.20.2` `pkg/util/pki/parse_certificate_chain.go`](https://github.com/cert-manager/cert-manager/blob/v1.20.2/pkg/util/pki/parse_certificate_chain.go#L24), cert-manager's CA Issuer accepts only a **single certificate chain** in the signer Secret's `tls.crt` — concatenating two independent Root CAs causes certificate issuance to fail. Furthermore, a leaf Secret's `ca.crt` populated by cert-manager carries only a single CA certificate, so overlapping trust cannot be delivered through `apisix-etcd-tls`'s `ca.crt`.
- Zero-downtime Root CA overlap requires a **separate trust bundle** (e.g., `trust-manager` or a dedicated ConfigMap/Secret bundle) distributed to both `apisix-etcd` (`--trusted-ca-file`) and `apisix` (`lua_ssl_trusted_certificate`) before switching the signer and re-issuing leaves.
- **Current repository gap (follow-up required)**: Narwhal does not currently deploy a separate trust bundle mechanism for `apisix-etcd` and `apisix`. Until that follow-up adds a shared trust bundle volume to both workloads, treat `narwhal-root-ca` rotation as a **planned maintenance** with a short ingress-control-plane outage (APISIX continues serving cached in-memory routes while etcd is unreachable; do not assume a specific outage duration until measured live).

Ordered planned-maintenance steps for Root CA rotation:

1. Run `scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" preflight` and `backup`.
2. Back up `platform-system/narwhal-root-ca-secret`, replace it with the new single-chain Root CA (`tls.crt`, `tls.key`, `ca.crt`), and wait for `ClusterIssuer/narwhal-ca-issuer` `Ready=True`.
3. Explicitly re-issue all leaf certificates via `cmctl renew -n platform-system apisix-etcd-tls apisix-etcd-client-tls narwhal-wildcard-tls` (prefer `cmctl renew` over deleting Secrets because both etcd TLS Secrets are mounted non-optional) and wait for `Ready=True` on all three. Verify both etcd leaf Secrets verify against the new Root CA (`openssl verify -CAfile`).
4. Restart `deployment/apisix-etcd` first (etcd loads the new `ca.crt` + server leaf), wait for rollout convergence, then restart `deployment/apisix` (APISIX loads the new `narwhal-root-ca-secret` `tls.crt` + client leaf).
5. Run `scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" verify-renewal` and `recover-apisix-resource-sync.sh platform-system --check-divergence` to prove mTLS (`etcd` + `apisix`), route baseline parity, and Admin API sync.
6. If CA/leaf mismatch occurs, check `kubectl -n platform-system logs deployment/apisix-etcd --tail=50` (`bad certificate` / `unknown authority`) and `deployment/apisix` (`handshake failed` / `certificate verify failed`), or restore the backed-up Root CA Secret and re-run `cmctl renew`.

## Rollback

Every step is reversible through GitOps via the script's fail-closed rollback subcommands (PVC `/var/etcd/data` is preserved):

```bash
# Step 2 -> Step 1 only (re-enable dual-stack http+https on apisix-etcd):
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" rollback-step2

# Full rollback (Step 2 or Step 1 -> pre-TLS plain HTTP, strictly ordered):
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" rollback-step1
```

What the rollback gates enforce:

- `rollback-step2`: pushes `STEP1_SHA`'s `apisix-infra.yaml` (`devtools/narwhal-platform`), blocks on `wait_argocd_revision` + `wait_rollout_new_generation` + dual-stack args + `probe_etcd_http pass` + `probe_etcd_mtls` + `probe_routes`.
- `rollback-step1`: (1) if `apisix-etcd` is HTTPS-only, runs `rollback-step2` first so etcd accepts HTTP; (2) pushes `BASE_SHA`'s `apisix.yaml` (`devtools/idp-apps` -> `devtools/apisix`), blocks on `wait_argocd_revision` + `wait_argocd_apisix_app http://` + `wait_rollout_new_generation`, and **refuses to touch `apisix-etcd`** unless the running `apisix` pod's `/usr/local/apisix/conf/config.yaml` structurally specifies `http://` (no `https://`, no `tls:` block) **and** a live `resty.http` GET over `http://` from container `apisix` returns etcd `/version` 200; (3) only then pushes `BASE_SHA`'s `apisix-infra.yaml`, blocking on `wait_argocd_revision` + `wait_rollout_new_generation` + `http-only` args + `probe_etcd_http pass both` + `probe_routes` + `--check-divergence`.

## Workload facts for the follow-up Portal `KISA-ETCD-02` pass-path lane

`portal/src/lib/kisa-checks.ts` (`D-KISA-ETCD02-NO-PASS`) stays `warn` until a follow-up portal lane pins the reviewed TLS workload spec digest in `portal/src/data/kisa-policy-baseline.json`. Exact rendered facts on `Deployment/platform-system/apisix-etcd` (container `etcd`):

- `command`: `--listen-client-urls=https://0.0.0.0:2379` (no `http://`, no `--listen-client-http-urls`, no `--config-file`), `--advertise-client-urls=https://apisix-etcd.platform-system.svc.cluster.local:2379`, `--cert-file=/etc/etcd/tls/tls.crt`, `--key-file=/etc/etcd/tls/tls.key`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, `--client-cert-auth=true`.
- `volumeMounts`: `tls` at `/etc/etcd/tls` (`readOnly: true`) backed by Secret `apisix-etcd-tls`.
- `readinessProbe.exec.command`: `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key endpoint health`.
- `NetworkPolicy/platform-system/apisix-etcd-ingress-policy`: unchanged from Stage 1.
