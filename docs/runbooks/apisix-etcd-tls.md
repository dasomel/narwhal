# APISIX etcd Mutual TLS (KISA-ETCD-02 Stage 2) — Migration, Renewal & Rollback

## Architecture and pinned upstream behavior

- **Server (`Deployment/platform-system/apisix-etcd`)**: `registry.k8s.io/etcd:3.5.31-0` (verified live read-only via `kubectl -n platform-system get deploy apisix-etcd -o jsonpath='{.spec.template.spec.containers[*].image}'`), `replicas: 1`, `strategy.type: Recreate`, PVC `apisix-etcd-data` (`/var/etcd/data`), `istio.io/dataplane-mode: none`.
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
  - Managed by ArgoCD Application `devtools/apisix` (rendered by root app-of-apps `devtools/idp-apps` from `gitops/charts/narwhal-apps/templates/apisix.yaml`).
  - Mounts Secret `apisix-etcd-client-tls` read-only at `/etc/apisix/etcd-tls` (not `optional`) and projects **only** `tls.crt` (never Root CA `tls.key`) from `narwhal-root-ca-secret` read-only at `/usr/local/apisix/conf/cert/narwhal`.
  - `deployment.etcd.host`: `https://apisix-etcd.platform-system.svc.cluster.local:2379`; `deployment.etcd.tls`: `cert: /etc/apisix/etcd-tls/tls.crt`, `key: /etc/apisix/etcd-tls/tls.key`, `verify: true`, `sni: apisix-etcd.platform-system.svc.cluster.local`.
  - `apisix.ssl.ssl_trusted_certificate: /usr/local/apisix/conf/cert/narwhal/tls.crt` (verified in `apache/apisix 3.15.0` `apisix/core/etcd.lua:127-188`, `apisix/cli/etcd.lua:113-132`, `apisix/cli/ngx_tpl.lua:175,451,742`).
- **NetworkPolicy (Stage 1, unchanged)**: `gitops/resources/apisix-etcd-ingress-policy.yaml` restricts `app: apisix-etcd` Ingress TCP `2379` (+ HBONE `15008`) strictly to `platform-system` pods with `app.kubernetes.io/name: apisix`. `apisix-ingress-controller` calls only APISIX Admin API `:9180`.

## Blocking GitOps convergence gates (mandatory before advancing or rolling back)

`scripts/gitops/push-to-gitea.sh` only annotates ArgoCD with `argocd.argoproj.io/refresh=hard` and exits asynchronously (printing `verify: kubectl -n devtools get application idp-apps -o jsonpath='{.status.sync.revision}'`). Running `kubectl rollout status` immediately after `push-to-gitea.sh` can observe the **previous** Deployment generation and return `0` before ArgoCD has synced the new commit — which would drop HTTP before Step 1B completes or invert rollback order.

Every migration and rollback step MUST pass all three blocking gates below before continuing:

```bash
# Resolve the exact commit SHA on Gitea narwhal-gitops main right after push-to-gitea.sh:
gitea_main_sha() {
  local pw pf_pid sha
  pw=$(kubectl -n devtools get secret gitea-admin -o jsonpath='{.data.admin-password}' | base64 -d)
  kubectl -n devtools port-forward svc/gitea-http 13001:3000 >/dev/null 2>&1 &
  pf_pid=$!
  trap 'kill "${pf_pid}" 2>/dev/null || true' RETURN
  for _ in $(seq 1 20); do
    curl -sf -m 2 http://127.0.0.1:13001/ >/dev/null && break
    sleep 1
  done
  sha=$(curl -sf -u "gitea-admin:${pw}" \
    http://127.0.0.1:13001/api/v1/repos/gitea-admin/narwhal-gitops/branches/main \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["commit"]["id"])')
  test -n "${sha}" && printf '%s\n' "${sha}"
}

# Gate 1: Block until Git-backed ArgoCD Application reaches TARGET_REV + Synced + Healthy.
# Note: narwhal-platform and idp-apps track Gitea git commits (40-hex revision);
# apisix tracks Helm chart targetRevision "2.13.0", so for apisix gate idp-apps on TARGET_REV
# first and then verify Application/apisix Synced+Healthy + expected valuesObject.
wait_argocd_rev() {
  local app="$1" target_rev="$2"
  for _i in $(seq 1 60); do
    read -r rev sync health < <(kubectl -n devtools get application "${app}" \
      -o jsonpath='{.status.sync.revision} {.status.sync.status} {.status.health.status}')
    if [ "${rev}" = "${target_rev}" ] && [ "${sync}" = "Synced" ] && [ "${health}" = "Healthy" ]; then
      echo "PASS: Application/${app} rev=${rev} Synced/Healthy"
      return 0
    fi
    echo "  waiting for Application/${app}: rev=${rev:-none} sync=${sync:-none} health=${health:-none} (want ${target_rev})"
    sleep 5
  done
  echo "ERROR: Application/${app} did not converge to ${target_rev}" >&2
  return 1
}

# Gate 2: Block until Deployment metadata.generation > PREV_GEN AND observedGeneration == generation
# AND updatedReplicas == readyReplicas == availableReplicas == spec.replicas.
wait_deploy_gen() {
  local deploy="$1" prev_gen="$2"
  for _i in $(seq 1 60); do
    read -r gen obs rep upd rdy avail < <(kubectl -n platform-system get deploy "${deploy}" \
      -o jsonpath='{.metadata.generation} {.status.observedGeneration} {.spec.replicas} {.status.updatedReplicas} {.status.readyReplicas} {.status.availableReplicas}')
    if [ "${gen:-0}" -gt "${prev_gen}" ] \
      && [ "${obs:-0}" -eq "${gen}" ] \
      && [ "${upd:-0}" -eq "${rep:-1}" ] \
      && [ "${rdy:-0}" -eq "${rep:-1}" ] \
      && [ "${avail:-0}" -eq "${rep:-1}" ]; then
      echo "PASS: Deployment/${deploy} gen=${gen} (prev=${prev_gen}) replicas=${upd}/${rdy}/${avail}"
      return 0
    fi
    echo "  waiting for Deployment/${deploy}: gen=${gen:-0}(>${prev_gen}) obs=${obs:-0} upd=${upd:-0} rdy=${rdy:-0} avail=${avail:-0}"
    sleep 5
  done
  echo "ERROR: Deployment/${deploy} did not roll past gen ${prev_gen}" >&2
  return 1
}
```

## Two-step staged migration (existing clusters)

Because `etcd v3.5.31` supports multiplexing `http://` and `https://` on the **same TCP port 2379** via `cmux` (`server/embed/etcd.go:658-687`, `server/embed/serve.go:100-270`), existing clusters migrate in two commits without changing Service ports or NetworkPolicies.

> **Measurement status**: Dual-stack `:2379` multiplexing, APISIX's in-memory route cache, and `RollingUpdate` with `preStop: sleep 30` are **designed** to avoid external traffic drops during rollout, **but actual outage duration and rollout/recovery timings have NOT been measured live yet**. Do not assume zero outage or fixed second-level recovery until observed in a live trial.

1. **Pre-migration backup**: capture an etcd v3 snapshot (without `kubectl cp`) and CR/divergence baseline per [`docs/common/apisix-etcd-recovery.md`](../common/apisix-etcd-recovery.md#pre-migration--pre-maintenance-snapshot-backup), and record baseline HTTP status codes for `portal`, `keycloak`, `gitea`, `argocd`, `grafana`.
2. **Step 1A (Commit 1 — Certificates + `apisix-etcd` dual-stack)**:
   - Record `PREV_GEN=$(kubectl -n platform-system get deploy apisix-etcd -o jsonpath='{.metadata.generation}')`.
   - Push Commit 1's `charts/narwhal-platform/templates/apisix-infra.yaml` via `ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh` and capture `TARGET_REV=$(gitea_main_sha)`.
   - **Blocking gates**:
     - Wait for both Certificates (`sync-wave: "-1"`) to reach `Ready=True`: `kubectl -n platform-system wait --for=condition=Ready certificate/apisix-etcd-tls certificate/apisix-etcd-client-tls --timeout=120s`.
     - `wait_argocd_rev narwhal-platform "${TARGET_REV}"`.
     - `wait_deploy_gen apisix-etcd "${PREV_GEN}"`.
     - **Functional probe**: confirm `Deployment/apisix-etcd` args include `--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379` and `--client-cert-auth=true`; run `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key endpoint health` (must succeed) and `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt endpoint health` without client cert (must fail); verify external route HTTP codes match baseline.
3. **Step 1B (Commit 1 — switch APISIX gateway to HTTPS+mTLS)**:
   - Record `PREV_GEN=$(kubectl -n platform-system get deploy apisix -o jsonpath='{.metadata.generation}')`.
   - Push Commit 1's `charts/narwhal-apps/templates/apisix.yaml` via `ARGOCD_APP=apisix scripts/gitops/push-to-gitea.sh` and capture `TARGET_REV=$(gitea_main_sha)`.
   - **Blocking gates**:
     - `wait_argocd_rev idp-apps "${TARGET_REV}"`.
     - Wait until `Application/devtools/apisix` reports `Synced` + `Healthy` and its rendered `valuesObject` shows `https://apisix-etcd.platform-system.svc.cluster.local:2379`.
     - `wait_deploy_gen apisix "${PREV_GEN}"`.
     - **Config verification without exec (read-only API checks)**:
       - `kubectl -n platform-system get cm apisix -o jsonpath='{.data.config\.yaml}' | grep -A10 'etcd:'` shows `https://apisix-etcd.platform-system.svc.cluster.local:2379` and `tls: {cert, key, verify: true, sni}`.
       - `kubectl -n platform-system get pod -l app.kubernetes.io/name=apisix -o jsonpath='{.items[0].spec.volumes[*].secret.secretName}'` includes `apisix-etcd-client-tls`, and `checksum/config` annotation on the running pod matches the new ConfigMap SHA-256 (`kubectl -n platform-system get cm apisix -o jsonpath='{.data.config\.yaml}' | shasum -a 256`).
     - **Functional probes requiring `exec` on the allowed `apisix` pod**:
       - Rendered file inside the running pod: `kubectl -n platform-system exec "${APISIX_POD}" -- grep -A10 'etcd:' /usr/local/apisix/conf/config.yaml` confirms `https://` and `verify: true`, and `ls -la /usr/local/apisix/conf/cert/narwhal` confirms only `tls.crt` (never `tls.key`).
       - Live mTLS request from the allowed `apisix` pod to etcd `/version`: `kubectl -n platform-system exec "${APISIX_POD}" -- curl -sfS --cacert /usr/local/apisix/conf/cert/narwhal/tls.crt --cert /etc/apisix/etcd-tls/tls.crt --key /etc/apisix/etcd-tls/tls.key https://apisix-etcd.platform-system.svc.cluster.local:2379/version` (must return etcd version JSON).
     - Verify baseline external HTTP codes, `scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system --check-divergence`, and `bash scripts/test/test-sso.sh`.
4. **Step 2 (Commit 2 — drop plain HTTP listener) — GATED ON STEP 1B**:
   - **Hard gate**: Do NOT push Commit 2 until ALL Step 1B blocking gates and functional probes above (including the allowed-pod `/version` mTLS probe and rendered pod config check) have passed.
   - Record `PREV_GEN=$(kubectl -n platform-system get deploy apisix-etcd -o jsonpath='{.metadata.generation}')`.
   - Push Commit 2's `charts/narwhal-platform/templates/apisix-infra.yaml` (`--listen-client-urls=https://0.0.0.0:2379` only) via `ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh` and capture `TARGET_REV=$(gitea_main_sha)`.
   - **Blocking gates**:
     - `wait_argocd_rev narwhal-platform "${TARGET_REV}"`.
     - `wait_deploy_gen apisix-etcd "${PREV_GEN}"`.
     - Confirm `Deployment/apisix-etcd` command args contain ONLY `--listen-client-urls=https://0.0.0.0:2379` (no `http://`).
     - **Functional probes**:
       1. Plain HTTP to `:2379` fails (`etcdctl --endpoints=http://127.0.0.1:2379 ...` and `curl --max-time 5 http://apisix-etcd.platform-system.svc.cluster.local:2379/version` from `apisix` pod both fail).
       2. HTTPS without client cert fails the TLS handshake (`etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt ...` and `curl --max-time 5 --cacert /usr/local/apisix/conf/cert/narwhal/tls.crt https://apisix-etcd.platform-system.svc.cluster.local:2379/version` from `apisix` pod both fail).
       3. HTTPS with valid client cert succeeds (`etcdctl` inside `apisix-etcd` pod and `curl --cacert ... --cert ... --key ... https://.../version` from `apisix` pod both succeed).
       4. Route codes, `apisix` pod restart, disposable `ApisixRoute` propagation probe, `--check-divergence`, and `test-sso.sh` all pass.

**Fresh installs** (`scripts/cluster/08-1-networking.sh`, both Vagrant and Kakao/airgap) install `cert-manager` + `narwhal-ca-issuer` **before** APISIX, wait for `Ready=True` on all three Certificates (`narwhal-wildcard-tls`, `apisix-etcd-tls`, `apisix-etcd-client-tls`), and bring up `apisix-etcd` and `apisix` directly in the final HTTPS-only + mTLS state with no HTTP window and no manual step.

## Certificate renewal behavior and operational procedure

| Asset | Validity / Renew | Auto-reload behavior (source-verified) | Action needed on renewal |
|---|---|---|---|
| `apisix-etcd-tls` (`--cert-file` / `--key-file`) | 365d (`8760h`) / 30d before (`720h`) | **Hot-reloaded automatically** on every new TLS handshake (`etcd v3.5.31` `client/pkg/transport/listener.go:478-525` leaves `tls.Config.Certificates` empty and reads from disk inside `GetCertificate` and `GetClientCertificate`). | `apisix-etcd` itself needs no restart for leaf renewal under the same CA; **rollout-restart `apisix`** afterward as a safety step so long-lived watch/keepalive connections establish fresh TLS handshakes (live reload behavior unverified). |
| `apisix-etcd-client-tls` (APISIX `deployment.etcd.tls.{cert,key}`) | 365d (`8760h`) / 30d before (`720h`) | `apisix/core/etcd.lua:132-135` -> `lua-resty-etcd 1.10.6` -> `api7-lua-resty-http 0.2.2` (`http_connect.lua:234-252`) passes file paths to `sock:tlshandshake` on new TCP connections (`getreusedtimes() == 0`), **but** long-lived watch/keepalive pools keep the old session and runtime disk re-read in `apisix-base` has **not** been live-tested. | **Mandatory until live-verified**: after `apisix-etcd-client-tls` (or `apisix-etcd-tls`) renews, perform a rolling restart of APISIX and wait for the blocking generation + `/version` mTLS probe: `PREV_GEN=$(kubectl -n platform-system get deploy apisix -o jsonpath='{.metadata.generation}') && kubectl -n platform-system rollout restart deployment/apisix && wait_deploy_gen apisix "${PREV_GEN}"`. |
| `narwhal-root-ca` (`--trusted-ca-file` & `lua_ssl_trusted_certificate`) | 10y (`87600h`) / 1y before (`8760h`) | **Loaded ONCE at startup** in BOTH `etcd v3.5.31` (`listener.go:559-567` `cfg.ClientCAs`) and OpenResty (`ngx_tpl.lua:175,451` `lua_ssl_trusted_certificate`). Updating the CA Secret does **not** trigger cert-manager to re-issue leaf certificates. | Follow the **Root CA rotation procedure** below (trust overlap -> leaf re-issuance -> ordered restarts -> old CA removal). Restarting pods without re-issuing leaves breaks mTLS. |

### Detecting a stale APISIX pod after leaf renewal (operational check & monitoring gap)

- **Why existing expiry alerts are insufficient**: `CertificateExpiringSoon` monitors the `Certificate` / Secret's renewed certificate, not the certificate held in APISIX's open TLS sessions. If cert-manager renews `apisix-etcd-client-tls` 30 days before expiry while APISIX keeps using a cached/older cert or session, expiry alerts will stay silent.
- **Why a PrometheusRule comparing cert `notBefore` to APISIX pod start time is NOT added yet (measured live read-only 2026-11-24)**:
  - `kube-state-metrics` exposes `kube_pod_start_time{namespace="platform-system",pod=~"apisix-.*"}` (verified live), but `kube_secret_created` does not change when cert-manager updates a Secret in place.
  - Live Prometheus currently has **zero `certmanager_*` series** (`cert-manager.yaml` sets `prometheus.enabled: true` on port `9402` without `prometheus.servicemonitor.enabled: true`, and `platform-system` has no `ServiceMonitor` for `cert-manager`). Furthermore, upstream cert-manager exposes `certmanager_certificate_expiration_timestamp_seconds` and `certmanager_certificate_renewal_timestamp_seconds` (next scheduled renewal), not `notBefore` directly.
  - Adding a `PrometheusRule` referencing `certmanager_*` today would create a dead alert that never fires. Consequently, `gitops/resources/prometheus-alerts.yaml` is left unchanged in this stage: `ApisixDown` (live today) and `CertificateExpiringSoon` / `CertificateNotReady` (effective once cert-manager scraping is wired) remain backstops, and the operator check below is the active renewal-vs-restart signal.
  - **Follow-up prerequisite to automate this alert**: enable cert-manager `ServiceMonitor` + NetworkPolicy + `PERMISSIVE` PeerAuthentication on port `9402`, then add a `PrometheusRule` comparing `(certmanager_certificate_expiration_timestamp_seconds{namespace="platform-system",name="apisix-etcd-client-tls"} - 8760*3600)` against `min(kube_pod_start_time{namespace="platform-system",pod=~"apisix-[0-9a-f]+-[a-z0-9]+"})`.
- **Concrete checkable command (run after any renewal or on a periodic audit)** — exits non-zero when either leaf's `status.notBefore` is newer than the oldest running `apisix` pod's `status.startTime`:

```bash
python3 - <<'PY'
import json, subprocess, sys
from datetime import datetime

def kjson(*args):
    return json.loads(subprocess.check_output(["kubectl", "-n", "platform-system", *args, "-o", "json"]))

def parse_ts(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

pods = kjson("get", "pods", "-l", "app.kubernetes.io/name=apisix")["items"]
if not pods:
    sys.exit("FAIL: no apisix pods found")
oldest_pod = min(pods, key=lambda p: parse_ts(p["status"]["startTime"]))
pod_start = parse_ts(oldest_pod["status"]["startTime"])
stale = []
for cert_name in ("apisix-etcd-client-tls", "apisix-etcd-tls"):
    nb = kjson("get", "certificate", cert_name).get("status", {}).get("notBefore")
    if not nb:
        sys.exit(f"FAIL: Certificate/{cert_name} missing status.notBefore")
    if parse_ts(nb) > pod_start:
        stale.append(f"{cert_name} notBefore={nb} > pod {oldest_pod['metadata']['name']} startTime={oldest_pod['status']['startTime']}")
if stale:
    print("RESTART REQUIRED (deployment/apisix):\n  " + "\n  ".join(stale), file=sys.stderr)
    sys.exit(1)
print(f"OK: apisix pod {oldest_pod['metadata']['name']} started at {oldest_pod['status']['startTime']} (newer than both leaf certs)")
PY
```

## Root CA rotation procedure (`narwhal-root-ca`)

Per [cert-manager CA Issuer documentation](https://cert-manager.io/docs/configuration/ca/#important-information), **replacing `platform-system/narwhal-root-ca-secret` does NOT cause cert-manager to re-issue existing leaf `Certificate`s** (`apisix-etcd-tls`, `apisix-etcd-client-tls`, `narwhal-wildcard-tls`). Because both `apisix-etcd` (`--trusted-ca-file=/etc/etcd/tls/ca.crt`, populated by cert-manager at issuance) and `apisix` (`lua_ssl_trusted_certificate: /usr/local/apisix/conf/cert/narwhal/tls.crt`, projected from `narwhal-root-ca-secret`) load CA trust once at startup, rotating the Root CA and restarting pods without trust overlap + leaf re-issuance causes an immediate CA/leaf mismatch and breaks mTLS.

Execute Root CA rotation in this exact 5-phase sequence:

1. **Phase 1 — Distribute trust overlap (`old CA + new CA`) while keeping old signing key active**:
   - Back up the current `platform-system/narwhal-root-ca-secret` (`old_ca.crt`, `old_ca.key`) and generate the new Root CA pair (`new_ca.crt`, `new_ca.key`).
   - Build a combined trust PEM bundle with the currently active CA first: `cat old_ca.crt new_ca.crt > ca-bundle-old-first.crt`.
   - Update `platform-system/narwhal-root-ca-secret` with `tls.key=old_ca.key`, `tls.crt=ca-bundle-old-first.crt`, and `ca.crt=ca-bundle-old-first.crt`.
   - Re-issue `apisix-etcd-tls` once (`cmctl renew -n platform-system apisix-etcd-tls`) so Secret `apisix-etcd-tls`'s `ca.crt` receives `old+new`. Wait for `Ready=True`.
   - Restart `apisix` first (RollingUpdate; loads `old+new` from `narwhal-root-ca-secret`), then restart `apisix-etcd` (`Recreate`; loads `old+new` from `/etc/etcd/tls/ca.crt`). Wait for blocking `wait_deploy_gen` + `/version` mTLS probe after each. Both peers now trust **both** old and new CAs.
2. **Phase 2 — Switch signing CA to the new CA (keeping old CA in trust bundle)**:
   - Build `cat new_ca.crt old_ca.crt > ca-bundle-new-first.crt` (new CA first so the leaf-most cert in `tls.crt` matches `tls.key`).
   - Update `platform-system/narwhal-root-ca-secret` with `tls.key=new_ca.key`, `tls.crt=ca-bundle-new-first.crt`, and `ca.crt=ca-bundle-new-first.crt`.
   - Wait for `ClusterIssuer/narwhal-ca-issuer` `Ready=True`.
3. **Phase 3 — Explicitly re-issue both leaf certificates (mandatory)**:
   - Preferred command: `cmctl renew -n platform-system apisix-etcd-tls apisix-etcd-client-tls` (and `narwhal-wildcard-tls` plus any other `narwhal-ca-issuer` leaves).
   - **Why `cmctl renew` over `kubectl delete secret`**: `cmctl renew` triggers in-place renewal while preserving the Secret objects on disk; deleting `apisix-etcd-tls` or `apisix-etcd-client-tls` (both mounted non-optional) causes `FailedMount` if a pod reschedules before cert-manager finishes issuing. Use `kubectl -n platform-system delete secret <name>` ONLY if `cmctl` is unavailable, one Secret at a time, waiting for `Ready=True` before restarting any pod.
   - Wait for both Certificates to report `Ready=True` and verify both secrets' `tls.crt` are now signed by the new CA (`openssl verify -CAfile new_ca.crt`).
4. **Phase 4 — Ordered restart under overlapping trust**:
   - Restart `apisix-etcd` first (blocking `wait_deploy_gen` + `etcdctl` probe) so etcd serves the new server leaf while still trusting both old and new client leaves via `ca.crt=new+old`.
   - Restart `apisix` second (blocking `wait_deploy_gen` + allowed-pod `/version` mTLS probe + `test-sso.sh`) so APISIX presents the new client leaf.
5. **Phase 5 — Remove old CA from trust bundle**:
   - Update `platform-system/narwhal-root-ca-secret` so `tls.crt=new_ca.crt` and `ca.crt=new_ca.crt` (old CA removed).
   - Run `cmctl renew -n platform-system apisix-etcd-tls` (wait `Ready=True`) so `/etc/etcd/tls/ca.crt` drops the old CA.
   - Restart `apisix-etcd`, verify `wait_deploy_gen` + probe, then restart `apisix`, verify `wait_deploy_gen` + `/version` mTLS probe + route codes + `--check-divergence`.

### Monitoring & diagnostics for CA/leaf mismatch

- **Alerts (live today)**: `ApisixDown` (`kube_deployment_status_replicas_available{namespace="platform-system",deployment="apisix"} == 0` for 5m) if APISIX loses readiness on etcd failure; `apisix-etcd` `readinessProbe` (`etcdctl` loopback mTLS) fails immediately if etcd's own `ca.crt` and `tls.crt` disagree, driving `kube_deployment_status_replicas_available{namespace="platform-system",deployment="apisix-etcd"} == 0`.
- **Immediate pod log signals (faster than 5m alert windows)**:
  - `kubectl -n platform-system logs deployment/apisix-etcd --tail=50` shows `remote error: tls: bad certificate` or `tls: failed to verify client certificate: x509: certificate signed by unknown authority`.
  - `kubectl -n platform-system logs deployment/apisix --tail=50` shows `handshake failed`, `certificate verify failed`, or `unable to get local issuer certificate`.
- **Direct verification**: compare both leaf Secrets against `narwhal-root-ca-secret`'s `tls.crt` with `openssl verify -CAfile` before restarting workloads.

## Rollback procedure

Every step is independently reversible via Git checkout/revert + `scripts/gitops/push-to-gitea.sh` (never raw `kubectl apply`, which ArgoCD `selfHeal` would overwrite). Existing etcd PVC data (`/var/etcd/data`) is preserved across all rollbacks. Every rollback step MUST pass the blocking `wait_argocd_rev` + `wait_deploy_gen` + functional probe gates before advancing to the next rollback step.

### Rollback order summary by current state

- **Failed during Step 1A** (`apisix-etcd` dual-stack; APISIX still on HTTP): revert `apisix-infra.yaml` to `<pre-stage2-sha>` (`narwhal-platform`) -> wait `wait_argocd_rev` + `wait_deploy_gen apisix-etcd` -> verify plain HTTP `etcdctl endpoint health` and external route codes.
- **Failed during Step 1B** (etcd still dual-stack; APISIX switched to HTTPS): revert `apisix.yaml` to `<pre-stage2-sha>` (`apisix` via `idp-apps`) FIRST -> wait `wait_argocd_rev idp-apps` + `wait_deploy_gen apisix` + confirm APISIX ConfigMap shows `http://` -> optionally revert Step 1A (`apisix-infra.yaml`).
- **Failed during Step 2 (Step 2 -> Step 1 only)**: restore Step 1 dual-stack (`apisix-infra.yaml` from `<step-1-commit-sha>`) -> wait `wait_argocd_rev` + `wait_deploy_gen apisix-etcd` -> verify both `http://` and `https://`+mTLS respond on `:2379`.
- **Full rollback from Step 2 -> pre-TLS plain HTTP**: **strict 3-step order** — (1) Step 2 -> Step 1 dual-stack on `apisix-etcd` (block until dual-stack HTTP responds), (2) revert `apisix` to plain HTTP (block until `apisix` generation increases and ConfigMap shows `http://`), (3) revert `apisix-etcd` to plain HTTP (block until `apisix-etcd` generation increases and plain HTTP responds). Never skip step (1) or advance before step (2)'s blocking gate finishes, or APISIX will lose etcd connectivity while still dialing HTTPS against a plain-HTTP etcd.

### Rollback from Step 2 to Step 1 (re-enable dual-stack HTTP+HTTPS)

- **Trigger**: Step 2 dropped HTTP and an unexpected HTTP caller broke.
- **Commands** (rollout duration unmeasured live):

```bash
PREV_GEN=$(kubectl -n platform-system get deploy apisix-etcd -o jsonpath='{.metadata.generation}')
git checkout <step-1-commit-sha> -- gitops/charts/narwhal-platform/templates/apisix-infra.yaml
ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh \
  "revert(security): restore dual-stack http+https on apisix-etcd" \
  charts/narwhal-platform/templates/apisix-infra.yaml
TARGET_REV=$(gitea_main_sha)
wait_argocd_rev narwhal-platform "${TARGET_REV}"
wait_deploy_gen apisix-etcd "${PREV_GEN}"
# Functional gate: verify both HTTP and HTTPS+mTLS succeed on :2379
ETCD_POD=$(kubectl -n platform-system get pod -l app=apisix-etcd -o jsonpath='{.items[0].metadata.name}')
kubectl -n platform-system exec "${ETCD_POD}" -- etcdctl --endpoints=http://127.0.0.1:2379 endpoint health
kubectl -n platform-system exec "${ETCD_POD}" -- etcdctl --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key endpoint health
```

### Full rollback from Step 2 to pre-TLS plain HTTP

- **Commands** (every step gated on ArgoCD revision + Deployment generation + functional probe; total duration unmeasured live):

```bash
# 1. Re-enable Step 1 dual-stack on apisix-etcd FIRST (wait for HTTP to work before moving APISIX):
PREV_GEN=$(kubectl -n platform-system get deploy apisix-etcd -o jsonpath='{.metadata.generation}')
git checkout <step-1-commit-sha> -- gitops/charts/narwhal-platform/templates/apisix-infra.yaml
ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh \
  "revert(security): re-enable dual-stack before full etcd TLS rollback" \
  charts/narwhal-platform/templates/apisix-infra.yaml
TARGET_REV=$(gitea_main_sha)
wait_argocd_rev narwhal-platform "${TARGET_REV}"
wait_deploy_gen apisix-etcd "${PREV_GEN}"
ETCD_POD=$(kubectl -n platform-system get pod -l app=apisix-etcd -o jsonpath='{.items[0].metadata.name}')
kubectl -n platform-system exec "${ETCD_POD}" -- etcdctl --endpoints=http://127.0.0.1:2379 endpoint health

# 2. Revert APISIX to plain HTTP etcd (only AFTER step 1's HTTP probe succeeded):
PREV_GEN=$(kubectl -n platform-system get deploy apisix -o jsonpath='{.metadata.generation}')
git checkout <pre-stage2-sha> -- gitops/charts/narwhal-apps/templates/apisix.yaml
ARGOCD_APP=apisix scripts/gitops/push-to-gitea.sh \
  "revert(security): switch APISIX back to plain HTTP etcd" \
  charts/narwhal-apps/templates/apisix.yaml
TARGET_REV=$(gitea_main_sha)
wait_argocd_rev idp-apps "${TARGET_REV}"
wait_deploy_gen apisix "${PREV_GEN}"
kubectl -n platform-system get cm apisix -o jsonpath='{.data.config\.yaml}' | grep -A4 'etcd:'

# 3. Revert apisix-etcd to plain HTTP (only AFTER step 2's APISIX generation & ConfigMap converged):
PREV_GEN=$(kubectl -n platform-system get deploy apisix-etcd -o jsonpath='{.metadata.generation}')
git checkout <pre-stage2-sha> -- gitops/charts/narwhal-platform/templates/apisix-infra.yaml
ARGOCD_APP=narwhal-platform scripts/gitops/push-to-gitea.sh \
  "revert(security): restore plain HTTP on apisix-etcd" \
  charts/narwhal-platform/templates/apisix-infra.yaml
TARGET_REV=$(gitea_main_sha)
wait_argocd_rev narwhal-platform "${TARGET_REV}"
wait_deploy_gen apisix-etcd "${PREV_GEN}"
ETCD_POD=$(kubectl -n platform-system get pod -l app=apisix-etcd -o jsonpath='{.items[0].metadata.name}')
kubectl -n platform-system exec "${ETCD_POD}" -- etcdctl --endpoints=http://127.0.0.1:2379 endpoint health
```

- After rollback, verify external routes and run `scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system --check-divergence` (PVC data is preserved; `--divergence` is only needed if a route count discrepancy appears).

## Workload facts for the follow-up Portal `KISA-ETCD-02` pass-path lane

`portal/src/lib/kisa-checks.ts` (`D-KISA-ETCD02-NO-PASS`) intentionally stays `warn` until a follow-up portal lane pins the reviewed TLS workload spec digest in `portal/src/data/kisa-policy-baseline.json`. That lane will rely on these exact rendered workload facts on `Deployment/platform-system/apisix-etcd` (container `etcd`):

- `command` (no `--config-file`, no `ETCD_*` override env vars other than `ETCDCTL_API=3`):
  - `--listen-client-urls=https://0.0.0.0:2379` (no `http://`, no `--listen-client-http-urls`)
  - `--advertise-client-urls=https://apisix-etcd.platform-system.svc.cluster.local:2379`
  - `--cert-file=/etc/etcd/tls/tls.crt`, `--key-file=/etc/etcd/tls/tls.key`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, `--client-cert-auth=true`
- `volumeMounts`: `tls` at `/etc/etcd/tls` (`readOnly: true`) backed by Secret `apisix-etcd-tls`.
- `readinessProbe.exec.command`: `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key endpoint health`.
- `NetworkPolicy/platform-system/apisix-etcd-ingress-policy`: unchanged from Stage 1 (`kisa-policy-baseline.json` digest unaffected).
