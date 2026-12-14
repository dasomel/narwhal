# APISIX etcd Mutual TLS (KISA-ETCD-02 Stage 2) — Migration, Renewal & Rollback

## Architecture and runtime facts

- **Server (`Deployment/platform-system/apisix-etcd`, container `etcd`)**: `registry.k8s.io/etcd:3.5.36-0` (distroless, verified via `crane config`/`crane export` 2026-12-14: only `/usr/local/bin/{etcd,etcdctl,etcdutl}` exist; no `/bin/sh`, `cat`, `wc`, `stat`, `tar`, or `sha256sum`), `replicas: 1`, `strategy.type: Recreate`, PVC `apisix-etcd-data` (`/var/etcd/data`), `istio.io/dataplane-mode: none`.
  - Owned by ArgoCD Application `devtools/narwhal-platform` (`gitops/charts/narwhal-platform/templates/apisix-infra.yaml`).
  - Final state serves `:2379` over HTTPS-only (`--listen-client-urls=https://0.0.0.0:2379`) with `--client-cert-auth=true`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, `--cert-file=/etc/etcd/tls/tls.crt`, `--key-file=/etc/etcd/tls/tls.key`, Secret `apisix-etcd-tls` mounted `readOnly: true` at `/etc/etcd/tls`, and HTTPS+mTLS `etcdctl` `readinessProbe`.
- **Certificates (`cert-manager.io/v1`, `narwhal-ca-issuer`, `duration: 8760h`, `renewBefore: 720h`, ECDSA P-256, `argocd.argoproj.io/sync-wave: "-1"`)**:
  - `platform-system/apisix-etcd-tls`: server cert with `server auth` + `client auth` EKU (mandatory in `etcd v3.5.x` (line numbers from v3.5.31) `server/embed/etcd.go:835-848`, `client/pkg/transport/listener.go:508-516` so internal gRPC-gateway can self-dial loopback when `--client-cert-auth=true`) and `127.0.0.1` IP SAN (for `readinessProbe`).
  - `platform-system/apisix-etcd-client-tls`: separate client-only cert (`client auth` only).
- **Client (`Deployment/platform-system/apisix`, container `apisix`)**: `apache/apisix:3.15.0-ubuntu` (Helm chart `apisix-2.13.0`; has `/usr/bin/resty` + `/usr/local/apisix/deps/share/lua/5.1/resty/http.lua`, `openssl`, `cat`, `ls`, `grep`, `sha256sum`; **no `curl`/`wget`/`python3`** — verified live read-only 2026-11-24).
  - Owned by ArgoCD Application `devtools/apisix` (Helm chart `2.13.0`), rendered by Git-backed root Application `devtools/idp-apps` (`gitops/charts/narwhal-apps/templates/apisix.yaml`).
  - Mounts `apisix-etcd-client-tls` `readOnly: true` at `/etc/apisix/etcd-tls` and projects **only** `tls.crt` (never Root CA `tls.key`) from `narwhal-root-ca-secret` at `/usr/local/apisix/conf/cert/narwhal`.
- **NetworkPolicy (Stage 1, unchanged)**: `gitops/resources/apisix-etcd-ingress-policy.yaml` restricts `app: apisix-etcd` TCP `2379` (+ HBONE `15008`) to `platform-system` pods labeled `app.kubernetes.io/name: apisix`.
- **Fresh installs (`scripts/cluster/08-1-networking.sh`)**: install `cert-manager` + `narwhal-ca-issuer` before APISIX, wait for `Ready=True` on `narwhal-wildcard-tls`, `apisix-etcd-tls`, and `apisix-etcd-client-tls`, and boot directly in final HTTPS-only mTLS.

## Prerequisites

All migration, verification, backup, renewal-check, and rollback steps are executed by a single fail-closed script: **`scripts/ops/apisix-etcd-tls-rollout.sh`** (`set -euo pipefail`, `umask 077`; never uses `kubectl apply` on GitOps-owned objects — delivers via `scripts/gitops/push-to-gitea.sh`).

- Supply `--kubeconfig <path>` (or `KUBECONFIG` env) explicitly; the script never defaults to `~/.kube/config`.
- Required local tools: `kubectl`, `curl`, `git`, `python3` (with PyYAML).
- State directory (`--state-dir`, default `$TMPDIR/apisix-etcd-tls-rollout`) is created mode `0700` (verified via `stat`) with a mode `0600` `state.env` file recording preflight freshness, backup status, pushed Gitea commit SHAs, and pre-push Deployment generation baselines.
- Add `--dry-run` to print every planned command without executing.
- **Snapshot sensitivity**: etcd snapshots contain the APISIX wildcard TLS private key and route secrets. Any local streamed copy is written mode `0600` (verified via `stat`) inside the `0700` state directory; store encrypted/restricted and securely remove it once migration is verified.
- **Measurement status**: Dual-stack `:2379` (`etcd v3.5.x` (line numbers from v3.5.31) `cmux`), APISIX's in-memory route cache, and `RollingUpdate` (`preStop: 30s`) are designed to avoid external traffic drops, but actual outage duration and rollout timings have **not** been measured live yet.

## Ordered staged migration (existing clusters)

Sequencing runs **inside** `scripts/ops/apisix-etcd-tls-rollout.sh` under `set -euo pipefail` via the `run` subcommand — never rely on an interactive shell to stop after a failed command.

### Phase 1 — Preflight, backup, Step 1 (dual-stack etcd + APISIX HTTPS+mTLS), and verify-step1

```bash
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "<explicit-kubeconfig-path>" run step1
```

If Phase 1 is interrupted after Step 1A is pushed or synced, re-running the same `run step1` command (against the same `--state-dir`) resumes safely: it skips re-pushing already-pushed commits, verifies against the recorded pre-push generation baseline, and proceeds to Step 1B.

### Phase 2 — Re-verify Step 1, Step 2 (drop plain HTTP on etcd), and verify-step2

Run only after Phase 1 exits `0`:

```bash
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "<explicit-kubeconfig-path>" run step2
```

(To run both phases sequentially in one invocation under internal `set -euo pipefail`, pass `run all`.)

### Building-block subcommands and preconditions

Each stateful building block enforces its own preconditions from `state.env` even if invoked standalone:

| Subcommand | Precondition / GitOps push | Blocking gates enforced (all fail-closed) |
|---|---|---|
| `run step1` | Runs `preflight -> backup -> step1 -> verify-step1` internally under `set -euo pipefail` (resumes cleanly on re-run after partial Step 1A/1B failure). | Stops immediately at the first failing gate; never runs `backup` or `step1` after a failed `preflight`. |
| `run step2` | Runs `verify-step1 -> step2 -> verify-step2` internally under `set -euo pipefail`. | Refuses to drop plain HTTP unless `verify-step1` passes and live APISIX is proven on HTTPS+mTLS. |
| `preflight` | Building block (no push). | Verifies tools, `CERT_SOURCE` Certificate specs (`scripts/ops/lib/apisix-etcd-tls-patch.py`), `Synced`/`Healthy` on `devtools/{narwhal-platform,idp-apps,apisix}`, target Deployments + `ApisixUpstream/prometheus-stack-grafana`, records a strict 3-digit non-`000`/non-`5xx` route baseline (`ingress not healthy before change` on any `curl` error or `000`), fetches live Gitea `apisix-infra.yaml` & `apisix.yaml`, dry-validates hunk patching, and saves immutable pre-TLS snapshots + blob hashes in `state.env`. |
| `backup` | Building block (no push). | Saves **one** snapshot (`/var/etcd/data/pre-tls-backup.db` in container `etcd`), validates THAT file via `etcdctl snapshot status` (non-zero keys/size/hash), and when an image provides `cat` streams THAT same file with `0600` mode (`stat`-verified) and compares actual in-pod file byte length (accounting for etcd v3.5's 32-byte SHA-256 trailer — never equating file length with DB `totalSize`) + in-pod `sha256sum` when available. Prints a wildcard TLS private key handling notice, exports CRs (`0600`), and runs `--check-divergence`. |
| `step1` | Building block; **refuses** without fresh `preflight` baseline, intact pre-TLS snapshots/blobs, and `backup` in `state.env`. Patches only etcd/TLS hunks onto live Gitea content (asserting live blob == recorded pre-state blob before each push) for 1A (`apisix-infra.yaml`) then 1B (`apisix.yaml`), saving post-step snapshots/blobs and pre-push baselines for resumability. | 1A: `wait_resource_exists` + `kubectl wait --timeout` `Ready=True` on both Certificates -> `wait_argocd_revision narwhal-platform` -> `wait_rollout_new_generation apisix-etcd` -> dual-stack args -> `probe_etcd_http pass both` -> `probe_etcd_mtls etcd` (with cert passes, without cert fails) -> `probe_routes`. Only if 1A passes, 1B pushes `apisix.yaml` and runs `verify-step1`. |
| `verify-step1` | Building block (no push). | `wait_argocd_revision idp-apps` -> `wait_argocd_apisix_app` (`Synced`/`Healthy` + `https://`) -> `wait_rollout_new_generation apisix` -> `deploy/apisix` template `checksum/config` changed and matches running pod -> rendered `/usr/local/apisix/conf/config.yaml` YAML (`https://`, `verify: true`, client cert/key, SNI) + `/usr/local/apisix/conf/cert/narwhal` has `tls.crt` and no `tls.key` -> `probe_etcd_mtls both` (`etcdctl` + `resty.http`) -> `probe_routes` -> `--check-divergence` -> `test-sso.sh`. Records `VERIFY_STEP1_OK=1`. |
| `step2` | Building block; **refuses** unless `VERIFY_STEP1_OK=1`, `STEP1A_INFRA_BLOB` recorded in `state.env`, live Gitea blob matches `STEP1A_INFRA_BLOB`, AND live APISIX HTTPS+mTLS pre-gate passes. Patches only `--listen-client-urls` on live `apisix-infra.yaml`, resumable. | Runs `verify-step2` after push. |
| `verify-step2` | Building block (no push). | `wait_argocd_revision narwhal-platform` -> `wait_rollout_new_generation apisix-etcd` -> HTTPS-only args (no `http://`, no `--listen-client-http-urls`) -> `probe_etcd_http fail both` -> `probe_etcd_mtls both` -> `probe_routes` -> `rollout restart deployment/apisix` + `wait_rollout_new_generation` + `probe_routes` -> `probe_route_propagation` (disposable `ApisixRoute/etcd-mtls-trial-probe` with `INT`/`TERM`/`ERR`/`EXIT` cleanup trap registered before `apply` and bounded `kubectl delete --wait=true --timeout`) -> `--check-divergence` -> `test-sso.sh`. |

## Certificate renewal (`apisix-etcd-tls` & `apisix-etcd-client-tls`)

| Asset | Validity / Renew | Reload behavior (source-verified) | Action on renewal |
|---|---|---|---|
| `apisix-etcd-tls` | `8760h` / `720h` | Hot-reloaded on new handshakes (`etcd v3.5.x` (line numbers from v3.5.31) `listener.go:478-525` `GetCertificate`/`GetClientCertificate`). | Run `verify-renewal --restart-if-stale` so long-lived APISIX watch/keepalive pools establish fresh handshakes. |
| `apisix-etcd-client-tls` | `8760h` / `720h` | `resty.http` passes file paths on new sockets, but long-lived pools keep old sessions and runtime re-read in `apisix-base` is not live-tested. | **Mandatory until live-verified**: restart `deployment/apisix` via `verify-renewal --restart-if-stale`. |
| `narwhal-root-ca` | `87600h` / `8760h` | Loaded **once at startup** in both `etcd` (`listener.go:559-567`) and OpenResty (`lua_ssl_trusted_certificate`). Updating the CA Secret does not re-issue leaves. | Follow the **Planned-maintenance Root CA rotation** section below. |

Check renewal alignment (exits non-zero if either leaf's `status.notBefore` is newer than the oldest `apisix` pod's `status.startTime`; add `--restart-if-stale` to roll `deployment/apisix` with generation + mTLS gates):

```bash
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "<explicit-kubeconfig-path>" verify-renewal
```

**Monitoring note (updated 2026-12-09, #107)**: On 2026-11-24 live Prometheus had zero `certmanager_*` series because `cert-manager.yaml` had no `ServiceMonitor`. #107 enables the chart ServiceMonitor (`release=prometheus-stack`, `honorLabels: true`) and the tiered `CertificateExpiry30d/14d/7d/1d`, `CertificateNotReady` and `CertManagerMetricsAbsent` alerts ([`cluster-pki-expiry.md`](./cluster-pki-expiry.md)); live scraping is confirmed only after ArgoCD syncs. No cert-manager NetworkPolicy is needed: the only NetworkPolicies in `platform-system` select APISIX (`apisix-admin-ingress-policy`) and `apisix-etcd` (`apisix-etcd-ingress-policy`), and the namespace has a `PERMISSIVE` PeerAuthentication `platform-system-permissive` (measured live read-only 2026-12-09), so the mesh does not reject a plaintext scrape of `:9402` (the actual scrape is unverified until sync). `ApisixDown` and `verify-renewal` remain the APISIX-specific signals.

## Root CA rotation (`narwhal-root-ca`) — planned maintenance & trust-bundle gap

**Why old+new CA concatenation in `narwhal-root-ca-secret` does NOT work**:

- Per [`cert-manager v1.20.2` `pkg/util/pki/parse_certificate_chain.go`](https://github.com/cert-manager/cert-manager/blob/v1.20.2/pkg/util/pki/parse_certificate_chain.go#L24), cert-manager's CA Issuer accepts only a **single certificate chain** in the signer Secret's `tls.crt` — concatenating two independent Root CAs causes certificate issuance to fail. Furthermore, a leaf Secret's `ca.crt` populated by cert-manager carries only a single CA certificate, so overlapping trust cannot be delivered through `apisix-etcd-tls`'s `ca.crt`.
- Zero-downtime Root CA overlap requires a **separate trust bundle** (e.g., `trust-manager` or a dedicated ConfigMap/Secret bundle) distributed to both `apisix-etcd` (`--trusted-ca-file`) and `apisix` (`lua_ssl_trusted_certificate`) before switching the signer and re-issuing leaves.
- **Current repository gap (follow-up required)**: Narwhal does not currently deploy a separate trust bundle mechanism for `apisix-etcd` and `apisix`. Until that follow-up adds a shared trust bundle volume to both workloads, treat `narwhal-root-ca` rotation as a **planned maintenance** with a short ingress-control-plane outage (APISIX continues serving cached in-memory routes while etcd is unreachable; do not assume a specific outage duration until measured live).

Ordered planned-maintenance steps for Root CA rotation:

1. Run `scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" preflight` and then (only on exit `0`) `backup`.
2. Back up `platform-system/narwhal-root-ca-secret`, replace it with the new single-chain Root CA (`tls.crt`, `tls.key`, `ca.crt`), and wait for `ClusterIssuer/narwhal-ca-issuer` `Ready=True`.
3. Explicitly re-issue all leaf certificates via `cmctl renew -n platform-system apisix-etcd-tls apisix-etcd-client-tls narwhal-wildcard-tls` (prefer `cmctl renew` over deleting Secrets because both etcd TLS Secrets are mounted non-optional) and wait for `Ready=True` on all three. Verify both etcd leaf Secrets verify against the new Root CA (`openssl verify -CAfile`).
4. Restart `deployment/apisix-etcd` first (etcd loads the new `ca.crt` + server leaf), wait for rollout convergence, then restart `deployment/apisix` (APISIX loads the new `narwhal-root-ca-secret` `tls.crt` + client leaf).
5. Run `scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "${KUBECONFIG}" verify-renewal` and `recover-apisix-resource-sync.sh platform-system --check-divergence` to prove mTLS (`etcd` + `apisix`), route baseline parity, and Admin API sync.
6. If CA/leaf mismatch occurs, check `kubectl -n platform-system logs deployment/apisix-etcd --tail=50` (`bad certificate` / `unknown authority`) and `deployment/apisix` (`handshake failed` / `certificate verify failed`), or restore the backed-up Root CA Secret and re-run `cmctl renew`.

## Rollback

Every step is reversible through GitOps via the script's fail-closed rollback subcommands (PVC `/var/etcd/data` is preserved):

### Rollback Step 2 -> Step 1 (restore dual-stack http+https on apisix-etcd)

```bash
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "<explicit-kubeconfig-path>" rollback-step2
```

### Full rollback to pre-TLS plain HTTP (strictly ordered)

```bash
scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "<explicit-kubeconfig-path>" rollback-step1
```

What the rollback gates enforce:

- `rollback-step2`: requires `narwhal-platform` `Synced` (health may be `Degraded`/`Progressing`, logged and tolerated) at live Gitea `main` HEAD and live `apisix-infra.yaml` blob == recorded `STEP2_INFRA_BLOB`, restores the exact recorded `STEP1A_INFRA_FILE` snapshot (`devtools/narwhal-platform`), and blocks on `wait_argocd_revision` + `wait_rollout_new_generation` + dual-stack args + `probe_etcd_http pass` + `probe_etcd_mtls` + `probe_routes`.
- `rollback-step1`: requires `narwhal-platform` and `idp-apps` `Synced` at live Gitea `main` HEAD and `apisix` `Synced` (health is tolerated for all three) and live Gitea blobs matching the recorded state consistent with `Deployment/apisix-etcd` before any push: (1) if `apisix-etcd` is HTTPS-only (and live blob == `STEP2_INFRA_BLOB`), runs `rollback-step2` first so etcd accepts HTTP; (2) asserts live `apisix.yaml` blob == `STEP1B_APISIX_BLOB` (or already `PRE_TLS_APISIX_BLOB`) and restores exact recorded `PRE_TLS_APISIX_FILE` (`devtools/idp-apps` -> `devtools/apisix`), blocks on `wait_argocd_revision` + `wait_argocd_apisix_app http://` + `wait_rollout_new_generation`, and **refuses to touch `apisix-etcd`** unless the running `apisix` pod's `/usr/local/apisix/conf/config.yaml` structurally specifies `http://` (no `https://`, no `tls:` block) **and** a live `resty.http` GET over `http://` from container `apisix` returns etcd `/version` 200; (3) only then asserts live `apisix-infra.yaml` blob == `STEP1A_INFRA_BLOB` and restores exact recorded `PRE_TLS_INFRA_FILE`, blocking on `wait_argocd_revision` + `wait_rollout_new_generation` + `http-only` args + `probe_etcd_http pass both` + `probe_routes` + `--check-divergence`.

### Rollback refused because of drift

The rollback restores the exact recorded pre-state bytes (a byte-for-byte file restore, not a reverse patch), so it refuses with `Gitea drift detected` when `charts/narwhal-platform/templates/apisix-infra.yaml` or `charts/narwhal-apps/templates/apisix.yaml` changed on Gitea `main` after Step 1 (an unrelated edit counts). It never merges such edits, because restoring the snapshot would silently drop them. Manual procedure:

1. Compare the live Gitea file with the recorded snapshot (`<state-dir>/snapshots/pre-tls.apisix-infra.yaml`, `pre-tls.apisix.yaml`) and note the unrelated edits.
2. Preferred: take the unrelated edits off `main` (move them to a branch) so the live blobs equal the recorded ones, then run `rollback-step1`. In dual-stack state `apisix-infra.yaml` must equal `STEP1A_INFRA_BLOB`; in HTTPS-only state (after Step 2, the state a finished `run step2` leaves) it must equal `STEP2_INFRA_BLOB`, because `rollback-step1` first runs `rollback-step2`, which restores the dual-stack snapshot. `apisix.yaml` must equal `STEP1B_APISIX_BLOB`. The script does the ordered, blob-checked pushes (apisix first, etcd only after APISIX is proven on `http://`). Reapply the unrelated edits afterwards in a normal reviewed commit.
3. Only if the edits cannot be moved, hand-revert the KISA-ETCD-02 hunks in reviewed commits, keeping the unrelated edits and comparing against the state snapshots first. The order depends on what `Deployment/apisix-etcd` serves (`kubectl -n platform-system get deploy apisix-etcd -o jsonpath='{.spec.template.spec.containers[0].command}'`):
   - Dual-stack (`http://0.0.0.0:2379` and `https://0.0.0.0:2379` both present, Step 1 state): first `apisix.yaml` to the `http://` etcd host without the `tls:` block, let it roll out and confirm the running APISIX config shows `http://`; only then, for a full pre-TLS rollback, drop the etcd TLS listener, certificates and client-cert args in `apisix-infra.yaml`.
   - HTTPS-only (no `http://0.0.0.0:2379`, Step 2 state): `apisix.yaml` must not move first, because APISIX dials `https://` and an HTTP-only target cuts it off from etcd, and `rollback-step2` also refuses on its blob check under drift. First restore the plain `http://` listener in `apisix-infra.yaml` (back to dual-stack, keeping the https listener, certificates and client-cert args), let it roll out and verify (`probe_etcd_http` and `probe_etcd_mtls` style checks, routes unchanged). Then follow the dual-stack order above: `apisix.yaml` to `http://`, confirm, and only then remove https from `apisix-infra.yaml` if a full pre-TLS rollback is wanted.
   - Never revert etcd while APISIX still dials `https://` without `http://` on etcd, and never move `apisix.yaml` to `http://` while etcd is HTTPS-only.
4. After a hand revert the live blobs differ from the recorded ones, so `rollback-step1` refuses again with `Gitea drift detected`; finish with `probe_etcd_http` and `probe_routes` style checks before closing the change.
5. After a manual recovery, do not delete the state directory: it holds the only off-pod pre-TLS etcd backup and CR dump (`apisix-etcd-pre-tls-backup.db`, `apisix-crs-pre-tls.yaml`). Archive it (keeping those files) or clear only the key prefixes in `state.env`: every `STEP1A_*`, `STEP1B_*`, `STEP2_*`, `VERIFY_STEP1_*` and `VERIFY_STEP2_*` key (what the script clears on success). `STEP1A_INFRA_BLOB` / `STEP1B_APISIX_BLOB` also trigger the resume branch, and a leftover `STEP1A_PREV_GEN` reuses an old generation baseline; otherwise a later `run step1` resumes and stops at the dual-stack deploy-mode check.

### Rollback stops after the revert push or refuses on ArgoCD state

- Pre-rollback gates tolerate `Degraded`/`Progressing`, but after each revert push `wait_argocd_revision` and `wait_argocd_apisix_app` require `Synced`/`Healthy`, so an unrelated health problem lands the push and then times out. Every intermediate state below is safe and re-running `rollback-step1` converges, because the live blobs then equal a recorded blob that the pre-check accepts. Fix the unrelated health issue first.
  - Started from dual-stack, `idp-apps`/`apisix` unhealthy: the apisix push landed, apisix is on `http://` and etcd is still dual-stack.
  - Started from dual-stack, `narwhal-platform` unhealthy: the timeout comes after the etcd HTTP-only push, so etcd is HTTP-only (or rolling to it) and apisix is already on `http://`.
  - Started from HTTPS-only, `narwhal-platform` unhealthy: `rollback-step2` pushes the dual-stack file and its `wait_argocd_revision` times out before any apisix push, so etcd is dual-stack (or rolling to it) and apisix is still on `https://`; the re-run takes the dual-stack branch and continues with the apisix push.
- If a commit failed to apply (`SyncFailed`, Application `OutOfSync`), `rollback-step1` refuses. Read the failing resource from `kubectl -n argocd get application <app> -o yaml`. Do not hand-revert outside the drift procedure: a free-form edit skips the blob checks and the apisix-first ordering. If a hand revert is unavoidable, use only the ordered steps of the drift procedure above (dual-stack versus HTTPS-only branch, snapshots compared first), wait until the Application is `Synced` at the Gitea `main` HEAD, then re-run `rollback-step1`.

### Crashed after a push, then more than 24 hours

Preflight baselines older than `PREFLIGHT_MAX_AGE_SEC` (default `86400`) are stale, so `run step1`/`step1` refuse to continue (on a stale baseline `run step1` falls through to `preflight`, which dies). After a push, do not re-run `preflight`: its dry-patch fails on the already-patched Gitea and records nothing. **Never re-run `backup`**: it overwrites the pre-TLS etcd backup (`apisix-etcd-pre-tls-backup.db` in the state directory and the in-pod snapshot) with post-TLS data. Only override the age once: `PREFLIGHT_MAX_AGE_SEC=604800 scripts/ops/apisix-etcd-tls-rollout.sh --kubeconfig "<explicit-kubeconfig-path>" run step1`. Verify the live blobs first; the override only relaxes the age check.

## Workload facts for the follow-up Portal `KISA-ETCD-02` pass-path lane

`portal/src/lib/kisa-checks.ts` (`D-KISA-ETCD02-NO-PASS`) stays `warn` until a follow-up portal lane pins the reviewed TLS workload spec digest in `portal/src/data/kisa-policy-baseline.json`. Exact rendered facts on `Deployment/platform-system/apisix-etcd` (container `etcd`):

- `command`: `--listen-client-urls=https://0.0.0.0:2379` (no `http://`, no `--listen-client-http-urls`, no `--config-file`), `--advertise-client-urls=https://apisix-etcd.platform-system.svc.cluster.local:2379`, `--cert-file=/etc/etcd/tls/tls.crt`, `--key-file=/etc/etcd/tls/tls.key`, `--trusted-ca-file=/etc/etcd/tls/ca.crt`, `--client-cert-auth=true`.
- `volumeMounts`: `tls` at `/etc/etcd/tls` (`readOnly: true`) backed by Secret `apisix-etcd-tls`.
- `readinessProbe.exec.command`: `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/etcd/tls/ca.crt --cert=/etc/etcd/tls/tls.crt --key=/etc/etcd/tls/tls.key endpoint health`.
- `NetworkPolicy/platform-system/apisix-etcd-ingress-policy`: unchanged from Stage 1.
