# APISIX etcd Mutual TLS (KISA-ETCD-02 Stage 2) — Migration, Renewal & Rollback

## Architecture and pinned upstream behavior

- **Server (`Deployment/platform-system/apisix-etcd`)**: `registry.k8s.io/etcd:3.5.31-0`, `replicas: 1`, `strategy.type: Recreate`, PVC `apisix-etcd-data` (`/var/etcd/data`), `istio.io/dataplane-mode: none`.
  - Managed by ArgoCD Application `devtools/narwhal-platform` (`gitops/charts/narwhal-platform/templates/apisix-infra.yaml`).
  - Serves client port `2379` over HTTPS-only with mandatory client-certificate authentication:
    - `--listen-client-urls=https://0.0.0.0:2379`
    - `--advertise-client-urls=https://apisix-etcd.platform-system.svc.cluster.local:2379`
    - `--cert-file=/etc/etcd/tls/tls.crt`, `--key-file=/etc/etcd/tls/tls.key`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, `--client-cert-auth=true`
  - Mounts Secret `platform-system/apisix-etcd-tls` read-only at `/etc/etcd/tls`.
  - `readinessProbe` runs `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key endpoint health` (`timeoutSeconds: 3`).
- **Certificates (`cert-manager.io/v1`, `narwhal-ca-issuer`, `duration: 8760h`, `renewBefore: 720h`, ECDSA P-256, `argocd.argoproj.io/sync-wave: "-1"`)**:
  - `platform-system/apisix-etcd-tls`: server cert with SANs `apisix-etcd.platform-system.svc.cluster.local`, `apisix-etcd.platform-system.svc`, `apisix-etcd`, `localhost`, IP `127.0.0.1`, and `usages: [digital signature, key encipherment, server auth, client auth]`.
    - **Why `client auth` EKU is mandatory on the server cert** (verified in `etcd v3.5.31` `server/embed/etcd.go:835-848`, `client/pkg/transport/listener.go:508-516`): APISIX talks to etcd via HTTP/JSON (`lua-resty-etcd`), which terminates on etcd's internal gRPC-gateway. When `--client-cert-auth=true`, etcd's `grpcGatewayDial` dials the local gRPC server presenting `--cert-file`/`--key-file` via `GetClientCertificate`. Omitting `client auth` EKU causes every APISIX request to fail the loopback handshake. `127.0.0.1` IP SAN is required for the `etcdctl` readinessProbe.
  - `platform-system/apisix-etcd-client-tls`: separate client-only cert (`commonName: apisix-etcd-client`, `usages: [digital signature, key encipherment, client auth]`).
- **Client (`Deployment/platform-system/apisix`)**: `apache/apisix:3.15.0-ubuntu` (Helm chart `apisix-2.13.0`), `RollingUpdate`, `preStop: sleep 30`.
  - Managed by ArgoCD Application `devtools/apisix` (`gitops/charts/narwhal-apps/templates/apisix.yaml`).
  - Mounts Secret `apisix-etcd-client-tls` read-only at `/etc/apisix/etcd-tls` (not `optional`) and projects **only** `tls.crt` (never Root CA `tls.key`) from `narwhal-root-ca-secret` read-only at `/usr/local/apisix/conf/cert/narwhal`.
  - `deployment.etcd.host`: `https://apisix-etcd.platform-system.svc.cluster.local:2379`; `deployment.etcd.tls`: `cert: /etc/apisix/etcd-tls/tls.crt`, `key: /etc/apisix/etcd-tls/tls.key`, `verify: true`, `sni: apisix-etcd.platform-system.svc.cluster.local`.
  - `apisix.ssl.ssl_trusted_certificate: /usr/local/apisix/conf/cert/narwhal/tls.crt` (verified in `apache/apisix 3.15.0` `apisix/core/etcd.lua:127-188`, `apisix/cli/etcd.lua:113-132`, `apisix/cli/ngx_tpl.lua:175,451,742`).
- **NetworkPolicy (Stage 1, unchanged)**: `gitops/resources/apisix-etcd-ingress-policy.yaml` restricts `app: apisix-etcd` Ingress TCP `2379` (+ HBONE `15008`) strictly to `platform-system` pods with `app.kubernetes.io/name: apisix`. `apisix-ingress-controller` calls only APISIX Admin API `:9180`.

## Two-step zero-downtime migration (existing clusters)

Because `etcd v3.5.31` supports multiplexing `http://` and `https://` on the **same TCP port 2379** via `cmux` (`server/embed/etcd.go:658-687`, `server/embed/serve.go:100-270`), existing clusters migrate without changing Service ports, NetworkPolicies, or dropping external traffic:

1. **Pre-migration backup**: take an `etcdctl snapshot save` per [`docs/common/apisix-etcd-recovery.md`](../common/apisix-etcd-recovery.md#pre-migration--pre-maintenance-snapshot-backup) and record current HTTP status codes for `portal`, `keycloak`, `gitea`, `argocd`, `grafana`.
2. **Step 1 (Commit 1 — dual-stack + APISIX mTLS switch)**:
   - Push Commit 1's `charts/narwhal-platform/templates/apisix-infra.yaml` to in-cluster Gitea (`scripts/gitops/push-to-gitea.sh`), wait for ArgoCD `narwhal-platform` to create both `Certificate`s (`sync-wave: "-1"`, `Ready=True`) and roll `apisix-etcd` (~10–15s `Recreate`; live APISIX continues serving external traffic from memory with 0s outage and reconnects over HTTP on `:2379` as soon as etcd is Ready).
   - Push Commit 1's `charts/narwhal-apps/templates/apisix.yaml` to in-cluster Gitea, wait for ArgoCD `apisix` (`RollingUpdate` with `preStop: sleep 30`; new pod connects over HTTPS+mTLS before old pod terminates -> 0s external outage).
   - Verify all routes, `test-sso.sh`, mTLS enforcement on the HTTPS path, and route sync.
3. **Step 2 (Commit 2 — drop plain HTTP)**:
   - Push Commit 2's `charts/narwhal-platform/templates/apisix-infra.yaml` (`--listen-client-urls=https://0.0.0.0:2379` only) to Gitea; `apisix-etcd` rolls once (~10–15s `Recreate`, 0s external outage while APISIX serves from cache).
   - Verify unauthenticated HTTP and TLS-without-client-cert connections to `:2379` are rejected, while APISIX routes, pod restart, and `ApisixRoute` changes continue working.

**Fresh installs** (`scripts/cluster/08-1-networking.sh`, both Vagrant and Kakao/airgap) install `cert-manager` + `narwhal-ca-issuer` **before** APISIX, issue all three Certificates (`narwhal-wildcard-tls`, `apisix-etcd-tls`, `apisix-etcd-client-tls`), and bring up `apisix-etcd` and `apisix` directly in the final HTTPS-only + mTLS state with no HTTP window and no manual step.

## Certificate renewal behavior and operational procedure

| Asset | Validity / Renew | Auto-reload behavior (source-verified) | Action needed on renewal |
|---|---|---|---|
| `apisix-etcd-tls` (`--cert-file` / `--key-file`) | 365d (`8760h`) / 30d before (`720h`) | **Hot-reloaded automatically** on every new TLS handshake (`etcd v3.5.31` `client/pkg/transport/listener.go:478-525` leaves `tls.Config.Certificates` empty and reads from disk inside `GetCertificate` and `GetClientCertificate`). | **None** for leaf renewal under the same CA. |
| `apisix-etcd-client-tls` (APISIX `deployment.etcd.tls.{cert,key}`) | 365d (`8760h`) / 30d before (`720h`) | `apisix/core/etcd.lua:132-135` -> `lua-resty-etcd 1.10.6` -> `api7-lua-resty-http 0.2.2` (`http_connect.lua:234-252`) passes file paths to `sock:tlshandshake` on new TCP connections (`getreusedtimes() == 0`), **but** long-lived watch/keepalive pools keep the old session and runtime disk re-read in `apisix-base` has **not** been live-tested yet. | Perform a zero-downtime rolling restart after renewal (or verify via `cmctl renew` once): `kubectl -n platform-system rollout restart deployment/apisix && kubectl -n platform-system rollout status deployment/apisix --timeout=180s`. |
| `narwhal-root-ca` (`--trusted-ca-file` & `lua_ssl_trusted_certificate`) | 10y (`87600h`) / 1y before (`8760h`) | **Loaded ONCE at startup** in BOTH `etcd v3.5.31` (`listener.go:559-567` `cfg.ClientCAs`) and OpenResty (`ngx_tpl.lua:175,451` `lua_ssl_trusted_certificate`). | After any Root CA rotation, restart both deployments sequentially: `kubectl -n platform-system rollout restart deployment/apisix-etcd && kubectl -n platform-system rollout status deployment/apisix-etcd --timeout=180s && kubectl -n platform-system rollout restart deployment/apisix && kubectl -n platform-system rollout status deployment/apisix --timeout=180s`. |

**Alerts**: `gitops/resources/prometheus-alerts.yaml` already monitors `CertificateExpiringSoon` (< 7 days, covers both `apisix-etcd-tls` and `apisix-etcd-client-tls`), `CertificateNotReady` (15m), and `ApisixDown` (5m).

## Rollback procedure

Every step is independently reversible via Git revert + `scripts/gitops/push-to-gitea.sh` (never raw `kubectl apply`, which ArgoCD `selfHeal` would overwrite). Existing etcd PVC data (`/var/etcd/data`) is preserved across all rollbacks.

### Rollback from Step 2 to Step 1 (re-enable dual-stack HTTP+HTTPS)

- **Trigger**: Step 2 dropped HTTP and an unexpected HTTP caller broke.
- **Command** (~15–30s recovery: one `apisix-etcd` `Recreate` rollout; 0s external traffic loss):
  ```bash
  git checkout <step-1-commit-sha> -- gitops/charts/narwhal-platform/templates/apisix-infra.yaml
  ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh \
    "revert(security): restore dual-stack http+https on apisix-etcd" \
    charts/narwhal-platform/templates/apisix-infra.yaml
  kubectl -n platform-system rollout status deployment/apisix-etcd --timeout=180s
  ```

### Full rollback from Step 1 (or Step 2) to pre-TLS plain HTTP

- **Order matters**: revert **APISIX first** (while etcd still accepts HTTP in Step 1 — if currently on Step 2, restore Step 1 dual-stack first or accept a ~15–20s control-plane sync gap), **then** revert `apisix-infra.yaml` to plain HTTP.
- **Commands** (~45–90s total: APISIX `RollingUpdate` + `preStop: 30s`, then `apisix-etcd` `Recreate` ~15s; 0s external traffic loss if dual-stack is active during the APISIX rollback):
  ```bash
  # 1. If currently on Step 2 (HTTPS-only), re-enable Step 1 dual-stack first so APISIX rolls with 0s outage:
  git checkout <step-1-commit-sha> -- gitops/charts/narwhal-platform/templates/apisix-infra.yaml
  ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh \
    "revert(security): re-enable dual-stack before full etcd TLS rollback" \
    charts/narwhal-platform/templates/apisix-infra.yaml
  kubectl -n platform-system rollout status deployment/apisix-etcd --timeout=180s

  # 2. Revert APISIX to plain HTTP etcd:
  git checkout <pre-stage2-sha> -- gitops/charts/narwhal-apps/templates/apisix.yaml
  ARGOCD_APP=apisix scripts/gitops/push-to-gitea.sh \
    "revert(security): switch APISIX back to plain HTTP etcd" \
    charts/narwhal-apps/templates/apisix.yaml
  kubectl -n platform-system rollout status deployment/apisix --timeout=180s

  # 3. Revert apisix-etcd to plain HTTP:
  git checkout <pre-stage2-sha> -- gitops/charts/narwhal-platform/templates/apisix-infra.yaml
  ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh \
    "revert(security): restore plain HTTP on apisix-etcd" \
    charts/narwhal-platform/templates/apisix-infra.yaml
  kubectl -n platform-system rollout status deployment/apisix-etcd --timeout=180s
  ```
- After rollback, verify routes and run `scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system --check-divergence` (PVC data is preserved; `--divergence` is only needed if a route count discrepancy appears).

## Workload facts for the follow-up Portal `KISA-ETCD-02` pass-path lane

`portal/src/lib/kisa-checks.ts` (`D-KISA-ETCD02-NO-PASS`) intentionally stays `warn` until a follow-up portal lane pins the reviewed TLS workload spec digest in `portal/src/data/kisa-policy-baseline.json`. That lane will rely on these exact rendered workload facts on `Deployment/platform-system/apisix-etcd` (container `etcd`):

- `command` (no `--config-file`, no `ETCD_*` override env vars other than `ETCDCTL_API=3`):
  - `--listen-client-urls=https://0.0.0.0:2379` (no `http://`, no `--listen-client-http-urls`)
  - `--advertise-client-urls=https://apisix-etcd.platform-system.svc.cluster.local:2379`
  - `--cert-file=/etc/etcd/tls/tls.crt`, `--key-file=/etc/etcd/tls/tls.key`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, `--client-cert-auth=true`
- `volumeMounts`: `tls` at `/etc/etcd/tls` (`readOnly: true`) backed by Secret `apisix-etcd-tls`.
- `readinessProbe.exec.command`: `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key endpoint health`.
- `NetworkPolicy/platform-system/apisix-etcd-ingress-policy`: unchanged from Stage 1 (`kisa-policy-baseline.json` digest unaffected).
