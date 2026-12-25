# Gated Kubernetes Upgrade Runbook (`scripts/ops/upgrade-k8s.sh`)

Wave 0 of [`upgrade-orchestration.md`](upgrade-orchestration.md). Replaces manual per-node `kubeadm` commands with one gated operator-host script that runs `preflight -> per-node apply -> post verify -> rollback` and publishes a machine-readable ConfigMap report consumed read-only by the portal (narwhal#978).

## Design Decisions

| Decision ID | Policy | Cost | Escape Hatch |
|---|---|---|---|
| `D-K8SUP-NOCONTROLLER` | Plain operator-host script over SSH (`--node`) or `--local`; no controller, DaemonSet, or Job; Portal never executes upgrades. | Operator runs the CLI from a host with SSH and kubeconfig access. | Run per-node steps locally with `--local <NAME>` or follow manual kubeadm recovery. |
| `D-K8SUP-ONE-MINOR` | Target version (`vX.Y.Z`) must be a newer same-minor patch or exact `current minor + 1` (or `serverVersion == target` when `--resume` finds matching resumable state). Downgrades, no-ops, minor skips, and major jumps are refused. | Multi-minor jumps require separate sequential upgrade runs. | None in-script (deliberately fail-closed to match kubeadm skew policy). |
| `D-K8SUP-COOLING` | Target release must be at least 7 days old (`--release-date YYYY-MM-DD` or `releaseDates` in `compatibility-matrix.json`, offline-safe). Unknown or `< 7`-day releases fail closed. | Operator supplies `--release-date` when the local matrix does not record release dates. | Pass `--skip-cooling [reason]` to skip with the reason recorded in the report. |
| `D-K8SUP-COOLING-OWNER` | Narrow, auditable honouring of the owner's "no cooling window for OSS upgrades" decision (2026-12-13/17): `compatibility-matrix.json` `coolingExceptions` maps ONE exact `vX.Y.Z` to `{decidedOn, reason}`; that exact version passes the 7-day window with a gate reason starting `COOLING EXCEPTION` (also echoed to stderr). Same shape as `COOLING_EXCEPTIONS` in `scripts/ci/check-ci-tool-cooling.py`. The release date still comes from `releaseDates`. | Never a minor, range, wildcard or prefix match; an empty `reason`/missing `decidedOn` fails closed; any other fresh version still fails; R238 requires an exact key plus a matching `releaseDates` entry. Only `v1.38.0` is listed. | Delete the entry once the version is 7 days old (v1.38.0 matures `2026-12-23`); `--skip-cooling [reason]` remains the per-run override. |
| `D-K8SUP-IMAGES` | Preflight verifies every `kubeadm config images list --kubernetes-version <target>` image (filtering stdout by image-ref regex; stderr separated so klog warnings never break parsing) is present locally (`crictl inspecti`, or `ctr -n k8s.io images ls -q` fallback when `crictl` is absent) or pullable via mirror/registry HTTP HEAD without pulling; `--apply` runs `kubeadm config images pull` before `kubeadm upgrade apply`. Note: pre-upgrade `kubeadm` reports `etcd`/`coredns` tags from its own version table; apply-time `kubeadm config images pull` with the upgraded `kubeadm` binary is the authoritative check. | Preflight never modifies containerd image storage; mirror/registry must answer OCI HEAD (or image already cached). | Pre-load images onto nodes with `kubeadm config images pull` or bundle import (`AIRGAP=1`). |
| `D-K8SUP-REPORT` | Every run writes `report.json` (`schemaVersion: "1"`, `<= 512 KiB`) to ConfigMap `kube-system/narwhal-k8s-upgrade-report` with label `narwhal.io/upgrade-report=kubernetes` via resourceVersion-safe create/patch, preserving `lastPreflight`, `lastApply`, `lastVerify`, and `lastRollback` sub-objects so preflight never overwrites a newer apply/rollback report. Report write errors never mask the real exit code. | One ConfigMap write per run (even on `FAIL`); long gate reasons are deterministically truncated to stay under 512 KiB. | Inspect local copy at `${NARWHAL_UPGRADE_STATE_DIR:-$HOME/.narwhal/k8s-upgrade}/last-report.json`. |
| `D-K8SUP-DEPRECATED` | Deprecated-API gate reads `apiserver_requested_deprecated_apis` from `kubectl get --raw /metrics` (offline/air-gap safe, no external tool). | Observes APIs requested since the current apiserver process started, not dormant manifests in Git. | Inspect `kubectl get --raw /metrics \| grep apiserver_requested_deprecated_apis` directly. |
| `D-K8SUP-SINGLE` | If `controlPlaneCount == 1`, `--apply` (and preflight `topology_rule`) refuses without `--accept-downtime`. | Single-master clusters (local Vagrant `single` topology, #662) require explicit opt-in. | Pass `--accept-downtime` during an approved maintenance window. |
| `D-K8SUP-KUBE-BENCH` | Post-upgrade `cis-benchmark-recorder.sh` CronJob execution and baseline regression diff run only when `--with-kube-bench` is given (`SKIP` otherwise). | Adds Job execution time when opted in; requires `cis-bench-*` CronJobs in `security-system`. | Omit `--with-kube-bench` (`SKIP`) or run `cis-bench-*` CronJobs manually after upgrade. |
| `D-K8SUP-ROLLBACK` | `--rollback BACKUP_DIR` restores per-node `/etc/kubernetes/manifests` (refusing `etcd.yaml` when backup vs live etcd image minor differs or cannot be parsed, e.g. digest-only refs), `/etc/kubernetes/patches` (content vs `.absent` markers), kubelet `config.yaml` + `instance-config.yaml` (if present), `/etc/apt/sources.list.d/kubernetes.list` + keyring, waits for API `/readyz` (`--timeout`) then restores `kubeadm-config` `ClusterConfiguration`, and reinstalls recorded previous `kubeadm`/`kubelet`/`kubectl` package versions (`apt-get update` before downgrade). Recorded run state is touched only after the nodes were restored: the run clears once every cluster node is restored without error, in one invocation or cumulatively across per-node invocations (state records the run's node set as `allNodes`; state from before that field falls back to the nodes the run touched); until then the restored nodes only stop counting as completed (`rolledBackNodes`), and a refused or failed rollback keeps the resume path intact. A cross-minor rollback prints the exact `kubeadm init phase addon` commands for kube-proxy/CoreDNS. | Destructive etcd snapshot restore is never automated; CoreDNS, `kube-proxy`, and `kube-system/kubelet-config` ConfigMap updates are not rolled back automatically (the printed `kubeadm init phase addon` commands are a manual step). `--rollback` is idempotent and can be re-run if API readiness times out. | Run the printed `etcdutl snapshot restore` command manually during an approved DR window; re-reconcile CoreDNS/`kube-proxy` manifests manually if needed. |
| `D-K8SUP-DIRSAFE` | Node-side directory guard (checkpoint, apply, rollback): a directory must not be a symlink, must be owned by uid 0, must not be other-writable, and must not be group-writable by a non-root group (`stat -c '%u %g %a'`). `root:root 775` (kubeadm/Ubuntu default for `/etc/kubernetes`, `manifests`, `/var/lib/kubelet`) and `700` are accepted. | A root:root group-writable dir is trusted (gid 0 is already root-equivalent). | `chmod g-w` the directory, or restore files by hand from the backup dir. |
| `D-K8SUP-HARDEN` | After every `kubeadm`/`kubelet` package install (apply `packages` and `kubelet` steps) and every package restore (`--rollback`), the node script runs `systemctl start narwhal-harden-node-files.service` and waits for it. A missing unit or a failing start FAILs the step with a message naming `scripts/cluster/harden-node-files.sh` (no guessed path). Gates `post_node_file_modes` / `rollback_node_file_modes` read `kubelet.service`, its drop-ins (`/usr/lib/systemd/system` and `/etc/systemd/system`) and `/var/lib/kubelet/config.yaml` on every node and require `<=600 root:root`. | dpkg unpacks `kubelet.service` and `10-kubeadm.conf` as 644, undoing CIS 4.1.1 until the daily `narwhal-harden-node-files.timer` fires (up to 24h). | One extra oneshot run per package step. Run `scripts/cluster/harden-node-files.sh` on the node by hand, then `--apply --resume`. |
| `D-K8SUP-LOCK` | Every mutating node action (`checkpoint`, `save-cluster-config`, `step-packages`, `step-kubeadm`, `step-kubelet`, `rollback-node`) runs under a node-side `flock -n` on `$BACKUP_BASE/.lock` (fails fast, rc 75, naming the lock) and detached from the ssh session (`systemd-run --wait --pipe --collect` when systemd is running, else `setsid -w`), with output streamed and the rc propagated; apt runs with `DEBIAN_FRONTEND=noninteractive`. Preflight and rollback refuse a node whose `dpkg --audit` is not empty. | One temp copy of the node script under `$BACKUP_BASE` per mutating action. | Wait for or stop the holder (`systemctl status`, `fuser $BACKUP_BASE/.lock`), `dpkg --configure -a`, then re-run the same command. |
| `D-K8SUP-FINISHED` | A plain `--apply` refuses while this cluster's state has a checkpointed run that never passed post-verify (it prints `--apply --resume` and one `--rollback <dir>` per node, workers first). A passing post-verify marks the run `finished`; a rollback that has restored every cluster node (one command, or per-node commands that together cover all nodes) clears it. The refusal prints one `ROLLBACK ALL-NODES COMMAND` before the per-node ones. Preflight additionally fails on mixed versions (`version_consistency`). | After an abandoned run the operator must `--resume` or `--rollback` first. When the recorded checkpoint directory exists on none of the `--node` hosts (probed read-only with `check-backup-dir`, e.g. a destroyed disposable VM that reused the same API server URL) the refusal says the entry is stale instead of printing a hopeless `--resume`; state is still never auto-deleted. | `--rollback <dir>` on every node, or archive the state file (`mv state.json state.json.stale-<date>`) when the run is known to be void. |
| `D-K8SUP-KUBEADM-RETRY` | When `kubeadm upgrade apply`/`node` fails on a control plane, wait (bounded by `--timeout`, passed to the node as `K8S_RETRY_WAIT_SECS`) for the LOCAL apiserver `https://127.0.0.1:6443/readyz` (not the kube-vip VIP), then retry the same command once. The kube-apiserver PID / manifest-hash baseline is captured once before the first attempt, so a restart done by either attempt is still proven. A second failure (or no `/readyz` in time) FAILs and prints `--apply --resume` as the recovery. | kubeadm restarts etcd/apiserver; the VIP can vanish for ~2 min and kubeadm fails with `could not retrieve the list of etcd endpoints` even though a re-run succeeds. | Up to `--timeout` extra wait on a real failure. `--apply --resume` once `/readyz` is ok. |

## Prerequisites

- **Operator host**: `bash` 3.2+ (macOS `/bin/bash` supported), `python3` (stdlib only), `yq` v4, `kubectl`, and `ssh` (when using `--node`).
- **Target nodes**:
  - Passwordless `sudo`, `kubeadm`/`kubelet`, APT/dpkg tools (`apt-get`, `apt-cache`, `apt-mark`, `dpkg-query`), `systemctl`, `curl`, and `pgrep` (`procps`, used by the `kube-apiserver` PID-change restart gate).
  - Container runtime CLI: **`crictl` optional; `ctr` fallback** (`/usr/bin/ctr` from `containerd`). Narwhal node provisioning does not install `cri-tools`, so both preflight local image checks (`crictl inspecti` -> `ctr -n k8s.io images ls -q`) and checkpoint `etcd` snapshots (`etcdctl` on host -> `crictl exec` -> `ctr -n k8s.io tasks exec` against a `RUNNING` `kube-system` `etcd` task) fall back automatically to `ctr`.
  - Host `etcdctl` / `etcdutl` optional: when absent on the host, checkpoint runs `/usr/local/bin/etcdctl` (and `/usr/local/bin/etcdutl` / `/usr/local/bin/etcdctl snapshot status` for verification) inside the `etcd` static-pod container via `crictl` or `ctr`.

## Usage

Every mode needs `--node` for **all** cluster nodes (the `kubelet_skew` gate refuses an incomplete list), and the target needs `--release-date` (or a `releaseDates` entry in the compatibility matrix, present for `v1.36.8`, `v1.37.4` and `v1.38.0`) or `--skip-cooling <reason>`. The examples below use a shell array so each call lists the same nodes; adapt the names/IPs to `kubectl get nodes -o wide`.

```bash
# HA topology: 3 control planes + 1 worker (Vagrant: user vagrant, per-machine key, pinned host keys)
NODES=(
  --node master-1=vagrant@192.168.56.10 --node master-2=vagrant@192.168.56.11
  --node master-3=vagrant@192.168.56.12 --node worker-1=vagrant@192.168.56.21
)
# Vagrant gives every machine its own private key: offer all of them (ssh tries each IdentityFile; --identity takes only one)
# and fill a known_hosts file first so StrictHostKeyChecking=yes can pass:
mkdir -p ~/.narwhal && ssh-keyscan -H 192.168.56.10 192.168.56.11 192.168.56.12 192.168.56.21 > ~/.narwhal/k8s-upgrade-known-hosts
SSH_ARGS=(--known-hosts ~/.narwhal/k8s-upgrade-known-hosts)
for m in master-1 master-2 master-3 worker-1; do
  SSH_ARGS+=(--ssh-opt "IdentityFile=$PWD/.vagrant/machines/$m/vmware_desktop/private_key")
done

# 1. Read-only preflight (default mode; writes no node/APT/cluster state except the report ConfigMap)
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" \
  --target v1.36.0 --release-date 2026-11-20 --preflight

# 2. Apply (add --resume after fixing a failure; a plain --apply over an unfinished run is refused)
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" \
  --target v1.36.0 --release-date 2026-11-20 --apply

# Single control-plane topology (local Vagrant `single`, #662): all nodes, plus the explicit downtime opt-in
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config --node master-1=vagrant@192.168.56.10 \
  --known-hosts ~/.narwhal/k8s-upgrade-known-hosts --ssh-opt "IdentityFile=$PWD/.vagrant/machines/master-1/vmware_desktop/private_key" --target v1.36.0 --release-date 2026-11-20 --apply --accept-downtime

# Air-gapped cluster (uses bundle APT repo and containerd mirror on nodes; never contacts upstream)
AIRGAP=1 scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" \
  --target v1.36.0 --release-date 2026-11-20 --preflight

# 3. Standalone post-upgrade verification (optional --with-kube-bench and --with-conformance)
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" \
  --verify --target v1.36.0 [--with-kube-bench] [--with-conformance]

# 4. Rollback from the checkpoint directory printed on failure. The printed `ROLLBACK ALL-NODES COMMAND` closes the
#    run in one go; the printed per-node commands, run in the printed order, close it too once together they
#    cover every node. A partial set leaves the run open (plain --apply stays refused).
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" \
  --rollback /var/lib/narwhal/k8s-upgrade/run.<timestamp>.<id>
```

Transport flags mirror `scripts/ops/apply-control-plane-security-context.sh`: `--node NAME=USER@HOST`, `--local NAME`, `--identity KEY`, `--known-hosts FILE`, `--ssh-opt OPT` (repeatable, e.g. `ProxyCommand=...` for Kakao bastion hops), `--timeout SECONDS`. `--target` must match `^v[0-9]+\.[0-9]+\.[0-9]+$`, node names must match `^[a-z0-9][a-z0-9.-]*$`, `AIRGAP` must be `0` or `1`, and all remote SSH arguments and environment variables are escaped via `printf '%q'`.

## Preflight Gates (Read-Only)

Any `FAIL` blocks `--apply` with zero node mutations.

| Gate ID | What it checks |
|---|---|
| `version_rule` | `D-K8SUP-ONE-MINOR`: same-minor patch (`target > current`) or exact `current minor + 1` (or `serverVersion == target` on `--resume` with matching cluster state). |
| `kubelet_skew` | Every cluster node `kubeletVersion <= current apiserver` and within Kubernetes skew policy for `target`; CLI node list must cover every cluster node from `kubectl get nodes` and contain no unknown node names. |
| `version_consistency` | Every node's installed `kubeadm` package equals the running server version line, every control plane's `kube-apiserver.yaml` image tag equals it, and the `kube-apiserver` mirror pods match (`SKIP` while resuming a recorded run). Mixed state names the nodes: an earlier run was left half applied. |
| `dpkg_audit` | `dpkg --audit` is empty on every node (half-configured packages would wedge a package step). |
| `harden_unit` | `systemctl cat narwhal-harden-node-files.service` succeeds on every node (`D-K8SUP-HARDEN`), so a node without it fails before anything is upgraded. |
| `compatibility_matrix` | Target minor exists in [`compatibility-matrix.json`](compatibility-matrix.json) `supportedRows` and every pinned component with `min`/`max` bounds is within range (`SKIP` with reason if no constraints exist). |
| `cooling_window` | `D-K8SUP-COOLING`: release date from `--release-date YYYY-MM-DD` (or matrix `releaseDates` if present) is at least 7 days old; unknown or `< 7` days fails unless `--skip-cooling [reason]` records a `SKIP`. |
| `deprecated_apis` | `D-K8SUP-DEPRECATED`: parses `apiserver_requested_deprecated_apis` from `kubectl get --raw /metrics` and fails on any sample `> 0` with `removed_release <= target minor`. |
| `package_availability` | Target `kubeadm`, `kubelet`, `kubectl` exist in configured APT repo or (when `AIRGAP=0`) upstream `pkgs.k8s.io/core:/stable:/v<minor>/deb/Packages`. Never modifies `/etc/apt/sources.list.d/`. |
| `image_availability` | `D-K8SUP-IMAGES`: checks every image from `kubeadm config images list --kubernetes-version <target>` (stderr isolated from stdout, filtered by strict image-ref regex) on every control plane via `crictl inspecti` (`ctr -n k8s.io images ls -q` fallback when `crictl` is absent) or containerd `hosts.toml` mirror / registry HTTP HEAD (read-only, never pulls in preflight; `AIRGAP=1` never contacts upstream). Note: the pre-upgrade `kubeadm` binary reports `etcd`/`coredns` tags from its own table; apply-time `kubeadm config images pull` with the upgraded `kubeadm` is authoritative. |
| `oidc_persistence` | `kube-system/kubeadm-config` `ClusterConfiguration` carries exact 7 `oidc-*` `apiServer.extraArgs` (`v1beta4` list or `v1beta3` map) and `/etc/kubernetes/pki/oidc-ca.crt` exists non-empty on every control plane (`D-KUBEADM-CONFIG-OIDC`). |
| `hardening_persistence` | Every flag managed by `scripts/ops/lib/control-plane-flags.py` (`--terminated-pod-gc-threshold`) and `scripts/ops/lib/apiserver-admission.py` (`--enable-admission-plugins` with `EventRateLimit`, `--admission-control-config-file`) that is live in a static-pod manifest must also exist in `kubeadm-config` `extraArgs` or `/etc/kubernetes/patches`. Accepting `/etc/kubernetes/patches` is safe because `k8s-upgrade-node.sh` explicitly passes `--patches /etc/kubernetes/patches` to `kubeadm upgrade apply\|node` (`02-init-cluster.sh` sets `InitConfiguration.patches.directory` and `02-join-control-plane.sh` passes `--patches`, neither of which is stored in `kubeadm-config` `ClusterConfiguration`). |
| `etcd_snapshot_space` | On every control plane both the backup filesystem and `/var/lib/etcd` (snapshot staging) have sufficient free MiB (`>= max(ETCD_SNAPSHOT_MIN_MB, 2 * db_size + 128)`). |
| `velero_backups` | No `backups.velero.io` resource is stuck in `status.phase == "InProgress"` (`SKIP` if CRD is absent). |
| `topology_rule` | `D-K8SUP-SINGLE`: single control plane requires `--accept-downtime`. |

## Apply & Resume Flow

1. **Preflight**: every gate above must pass (`PASS` or `SKIP`) before any node or cluster write.
2. **Cluster-keyed state file & lock**: persisted atomically at `${NARWHAL_UPGRADE_STATE_DIR:-$HOME/.narwhal/k8s-upgrade}/state.json` (`0600`), guarded by an operator-side `mkdir` lock directory (`state.json.lock` holding the owner PID; fails closed with a stale-lock hint if already present) and keyed per cluster by the SHA-256 hash of the kubeconfig server URL (`clusters.<key>`). Each node records sub-step progress (`drain`, `packages`, `kubeadm`, `kubelet`, `uncordon`, `ready`, `done`) before and after each step. On `--apply --resume`, steps are only skipped when live state agrees: `packages` is skipped only if `kubeadm`/`kubelet`/`kubectl` installed dpkg versions all match the target APT version, and `kubeadm` is skipped only if live `serverVersion >= target` and (on control planes) the node's `kube-apiserver.yaml` image tag equals `target`. A passing post-verify marks the run `finished` (a later plain `--apply` may then start fresh); until then a plain `--apply` refuses (`D-K8SUP-FINISHED`). `--rollback` updates state only after the nodes were restored: a full, error-free rollback clears the cluster entry, a subset rollback marks just those nodes rolled back, and a refused rollback leaves state untouched, so `--apply --resume` can never skip steps or falsely PASS.
3. **Checkpoint**: saves an etcd snapshot on the first control plane (`$BACKUP_DIR/etcd-snapshot.db`, `0600` `root:root`, plus `$BACKUP_DIR/etcd-snapshot.meta` recording the exec and verification methods) ordered host `etcdctl` -> `crictl exec` -> `ctr -n k8s.io tasks exec` on a `RUNNING` `kube-system` `etcd` task (staging container snapshots at `/var/lib/etcd/.narwhal-upgrade-snap-<unique>.db`, verifying non-empty and running `etcdutl snapshot status` / `etcdctl snapshot status` via the same exec path when available or recording `size-gt-0` (`status` also accepts damaged files, so this is not the integrity check), then moving on the host into `$BACKUP_DIR` and removing any partial file from `/var/lib/etcd` on failure; `D-K8SUP-SNAPHASH`: the moved file must then be a multiple of 512 plus 32 bytes and match the SHA-256 at its end, else it is removed and the upgrade stops before any change), along with cluster `kubeadm-config` `ClusterConfiguration`, per-node `/etc/kubernetes/manifests/*.yaml`, `/etc/kubernetes/patches/*` (with `.absent` markers for missing standard patches per `D-CP-PATCH-ROLLBACK`), `/var/lib/kubelet/config.yaml` and `/var/lib/kubelet/instance-config.yaml` (if present, kubeadm 1.34+), `/etc/apt/sources.list.d/kubernetes.list` + `/etc/apt/keyrings/kubernetes-apt-keyring.gpg` (content or `.absent`), and installed `kubeadm`/`kubelet`/`kubectl` dpkg versions (`packages.env`). If checkpoint fails on any node, the partially created run directory is reported (`checkpoint` gate `FAIL`) and left `checkpointDone: false` so a plain re-run `--apply` (without `--resume`) reports that the partial run directory is not reused and creates a fresh checkpoint directory (the node-side `checkpoint` action also refuses any pre-existing target directory).
4. **Drain policy**: before draining a node, counts other schedulable nodes (excluding cordoned nodes and nodes carrying `NoSchedule` or `NoExecute` taints). If draining the node would leave zero other schedulable nodes, `kubectl drain` is skipped with a printed reason; otherwise `kubectl drain --ignore-daemonsets --delete-emptydir-data --timeout=<TIMEOUT>s` runs (without `--request-timeout=15s`, which would prematurely cut long watches) and the node is uncordoned after `kubelet` restart.
5. **Control planes (first CP, then remaining CPs one at a time)**:
   - `packages`: updates APT source (online + minor bump only) -> unhold/install/hold `kubeadm` -> start `narwhal-harden-node-files.service` (`D-K8SUP-HARDEN`).
   - `kubeadm`: runs `kubeadm config images pull` + `kubeadm upgrade plan` + `kubeadm upgrade apply <target> -y --patches /etc/kubernetes/patches` (first CP) or `kubeadm upgrade node --patches /etc/kubernetes/patches` (remaining CPs). When `kube-apiserver.yaml` changed, waits for `kube-apiserver` **PID change first**, then `https://127.0.0.1:6443/readyz == ok` (`11-4b-apiserver-oidc-node.sh` method); on a re-run with an identical manifest (no kubelet restart expected), checks `/readyz` without requiring a PID bump. A failed `upgrade apply`/`node` is retried once after the local `/readyz` is ok (`D-K8SUP-KUBEADM-RETRY`).
   - `kubelet`: unhold/install/hold `kubelet` + `kubectl`, start `narwhal-harden-node-files.service` (`D-K8SUP-HARDEN`), `daemon-reload`, restart `kubelet`.
   - `uncordon` (when drained) and `ready`: wait for node `Ready` at `<target>`.
6. **Workers**: same per-node steps (`drain` -> `packages` -> `kubeadm upgrade node` -> `kubelet` -> `uncordon` -> `ready`).
7. **Stop on first failure (and SIGINT/SIGTERM)**: aborts immediately without advancing to the next node and prints the exact `--rollback` command for the failing node and for every node already touched in this run (including `NARWHAL_UPGRADE_BACKUP_BASE=...` when non-default, plus `kubectl uncordon` when a node failed or was interrupted after drain). Run them in the printed order: the failing node, then workers, then control planes in reverse apply order. A state-file write that fails around a step fails that step.
8. **Post verification**: runs `--verify` gates automatically after the last node completes.

## Post-Verification Gates (`--verify`)

- `post_kubelet_skew`: every cluster node kubelet is within Kubernetes skew policy and covered by the CLI node list.
- `post_server_version`: cluster `serverVersion` equals `--target`.
- `post_oidc_manifests`: exact 7 `--oidc-*` flags in `/etc/kubernetes/manifests/kube-apiserver.yaml` on every control-plane node.
- `post_kubeadm_config_oidc`: exact 7 `oidc-*` entries in `kube-system/kubeadm-config` `ClusterConfiguration`.
- `post_apiserver_mirror_pods`: Ready `kube-apiserver` mirror pod count equals control-plane node count and every mirror pod carries image tag `== target`. The mirror pod is not Ready for a short while after the static-pod restart, so the gate polls (bounded by `MIRROR_PODS_MAX_ATTEMPTS`, default 12, every `MIRROR_PODS_SLEEP`, default 5s) and records the last read.
- `post_node_versions`: every cluster node is `Ready=True` and reports target `kubeletVersion`.
- `post_node_file_modes`: `kubelet.service`, its drop-ins and `/var/lib/kubelet/config.yaml` are `<=600 root:root` on every node (`D-K8SUP-HARDEN`); the reason names each offending `path=mode:uid:gid`. Rollback records the same check as `rollback_node_file_modes`.
- `post_verify_cluster`: runs `scripts/test/verify-cluster.sh` and records its exit code. An explicit `NARWHAL_TOPOLOGY` is passed through; otherwise a measured 1 control-plane + 1 node cluster is verified with `NARWHAL_TOPOLOGY=single`, and any other cluster keeps the script's HA default (an HA cluster's expectations are never lowered).
- `post_kube_bench`: `SKIP` unless `--with-kube-bench` is passed; triggers `security-system/cis-bench-*` CronJobs (`cis-benchmark-recorder.sh`) with explicit `ttlSecondsAfterFinished`, waits via `--timeout` (without `--request-timeout=15s`), deletes the Job (`--cascade=background`) on timeout/failure, and fails on any regressed `FAIL` control compared to the pre-upgrade baseline.
- `post_conformance`: `SKIP` unless `--with-conformance` is passed and the exact runner `scripts/test/conformance/run-conformance.sh` (#453) exists (no other script in that directory is ever executed); it runs `run-conformance.sh dry-run` (rehearsal, not certification evidence) and propagates its rc.

## Rollback & Manual etcd Restore

- **All-or-nothing per node preconditions (`D-K8SUP-DIRSAFE`)**: this is per node, not per cluster. Before touching a node, rollback validates every target directory (manifests, patches, kubelet dir, APT dirs, staging dir) and every backup source it would restore (manifests, patches incl. `.absent`, kubelet configs, APT files, `packages.env`). Any failure prints the full list and the node is left unchanged (no apt, systemctl, or file write).
- **Re-runnable**: after a partial rollback (e.g. packages already downgraded, manifests still new) run the same `--rollback BACKUP_DIR` again; remaining restores complete. An absent-marker patch that does not exist prints `patch absent, nothing to remove`.

`--rollback BACKUP_DIR` restores per-node `/etc/kubernetes/manifests`, `/etc/kubernetes/patches` (restoring pre-existing files and deleting any file marked `.absent`), `/var/lib/kubelet/config.yaml` and `/var/lib/kubelet/instance-config.yaml` (if backed up), `/etc/apt/sources.list.d/kubernetes.list` + `/etc/apt/keyrings/kubernetes-apt-keyring.gpg` (content vs `.absent`), runs `apt-get update` and reinstalls previous `kubeadm`/`kubelet`/`kubectl` package versions (`--allow-downgrades`), waits in a bounded loop (`--timeout`) for `kubectl get --raw /readyz == ok`, and patches `kube-system/kubeadm-config` `ClusterConfiguration` using a resourceVersion-pinned merge patch (`--rollback` is idempotent and can be re-run if API readiness times out).

- **etcd minor mismatch guard**: if the backed-up `manifests/etcd.yaml` image minor differs from the live `manifests/etcd.yaml` image minor — or either image minor cannot be determined (for example, a digest-only image reference) — `--rollback` **refuses** to downgrade `etcd.yaml` (downgrading etcd binaries against an upgraded etcd data directory can strand the control plane) and prints the manual snapshot-restore procedure instead.
- **Damaged snapshot** (`D-K8SUP-SNAPHASH`): if `$BACKUP_DIR/etcd-snapshot.db` on the node fails the same size and SHA-256 check, `--rollback` refuses that node and changes nothing on it (nodes rolled back before it stay rolled back). Keep `/var/lib/etcd`. To roll back manifests, patches and packages without the snapshot, rename it to `etcd-snapshot.db.damaged` and re-run; an etcd restore then needs another good snapshot.
- **Not rolled back automatically**: CoreDNS deployment/ConfigMap, `kube-proxy` DaemonSet/ConfigMap, and `kube-system/kubelet-config` ConfigMap changes performed by `kubeadm upgrade` are not reverted automatically. When the rollback crosses a minor, the output prints `sudo kubeadm init phase addon kube-proxy --config <BACKUP_DIR>/kubeadm-config.ClusterConfiguration.yaml` and the same for `coredns` (run on the first control plane after every control plane is back; if kubeadm refuses the bare `ClusterConfiguration`, set the images by hand with `kubectl set image`) and records the `rollback_addons_manual` gate as `SKIP`.
- **State handling**: recorded run state is updated last. The run is cleared once every cluster node is restored without error, either by one invocation covering every node or cumulatively by per-node invocations (rollbacks of a subset accumulate in `rolledBackNodes` until they cover the run's `allNodes`); a partial set marks only the restored nodes as rolled back and a plain `--apply` stays refused; a failed or refused node keeps its state. State is untouched when it belongs to a different checkpoint directory.
- **Order**: roll back workers first, then control planes in reverse apply order (the order the failure output prints).
- **Manual etcd restore (`D-K8SUP-ROLLBACK`)**: etcd snapshot restore is destructive and is **never executed automatically**. On the node where `$BACKUP_DIR/etcd-snapshot.db` exists (or when etcd minor differs), rollback prints the numbered recovery procedure with `--name`, `--initial-cluster`, `--initial-advertise-peer-urls`, and `--data-dir` derived from `etcd.yaml` (printing the local snapshot path only on the node where the snapshot exists):

```bash
sudo etcdutl snapshot restore /var/lib/narwhal/k8s-upgrade/run.<id>/etcd-snapshot.db \
  --name <node> \
  --initial-cluster <node>=https://<ip>:2380 \
  --initial-advertise-peer-urls https://<ip>:2380 \
  --data-dir /var/lib/etcd-restored
```

## Known limits

- An ssh drop in the middle of a step can still kill the node action, because its output is piped to the ssh session (the detached `systemd-run`/`setsid` mitigates but does not fully remove this, M2 partial). Recovery is `--apply --resume` or `--rollback`.

## Report ConfigMap Schema (`D-K8SUP-REPORT`)

The state directory is always `0700` and its report/state files `0600`.

If the report ConfigMap cannot be written (for example the API is down after a failed `kubeadm`), the script prints the kubectl error text and saves the report JSON to `${NARWHAL_UPGRADE_STATE_DIR:-$HOME/.narwhal/k8s-upgrade}/unpublished-report-<UTC>-<pid>.json` (`0600`); `last-report.json` there always holds the latest report.

Portal issue narwhal#978 reads this ConfigMap read-only.

- **Namespace:** `kube-system`
- **Name:** `narwhal-k8s-upgrade-report`
- **Label:** `narwhal.io/upgrade-report: kubernetes`
- **Data key:** `report.json`
- **Payload size cap:** `<= 524288` bytes (512 KiB UTF-8)

| Field | Type | Constraints |
|---|---|---|
| `schemaVersion` | string | Constant `"1"` |
| `phase` | string | Latest run phase: `"preflight" \| "apply" \| "verify" \| "rollback"` |
| `result` | string | Latest run result: `"PASS" \| "FAIL"` |
| `startedAt` | string | UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) |
| `finishedAt` | string | UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) |
| `currentVersion` | string | Cluster apiserver version before the phase (e.g. `"v1.35.7"`) |
| `targetVersion` | string | Requested target version (e.g. `"v1.36.0"`, or `""` when omitted on verify/rollback) |
| `controlPlaneCount` | integer | Number of control-plane nodes observed in cluster |
| `nodes` | array | `[{name, role, kubeletVersion, step, result}]` |
| `gates` | array | `[{id, result, reason}]` where `result` is `"PASS" \| "FAIL" \| "SKIP"` |
| `backupDir` | string | Checkpoint/rollback directory path, or `""` in read-only phases |
| `lastPreflight` | object (optional) | Most recent `preflight` sub-report (`phase`, `result`, timestamps, versions, `controlPlaneCount`, `nodes`, `gates`, `backupDir`) |
| `lastApply` | object (optional) | Most recent `apply` sub-report (preserved across subsequent `--preflight` / `--verify` runs) |
| `lastVerify` | object (optional) | Most recent `verify` sub-report |
| `lastRollback` | object (optional) | Most recent `rollback` sub-report (preserved across subsequent `--preflight` / `--verify` runs) |

Example `data["report.json"]`:

```json
{
  "schemaVersion": "1",
  "phase": "preflight",
  "result": "PASS",
  "startedAt": "2026-12-09T01:20:00Z",
  "finishedAt": "2026-12-09T01:20:06Z",
  "currentVersion": "v1.35.7",
  "targetVersion": "v1.35.8",
  "controlPlaneCount": 3,
  "nodes": [
    {"name": "master-1", "role": "control-plane", "kubeletVersion": "v1.35.7", "step": "preflight", "result": "PASS"}
  ],
  "gates": [
    {"id": "version_rule", "result": "PASS", "reason": "same-minor patch upgrade v1.35.7 -> v1.35.8"}
  ],
  "backupDir": "",
  "lastPreflight": {
    "phase": "preflight",
    "result": "PASS",
    "startedAt": "2026-12-09T01:20:00Z",
    "finishedAt": "2026-12-09T01:20:06Z",
    "currentVersion": "v1.35.7",
    "targetVersion": "v1.35.8",
    "controlPlaneCount": 3,
    "nodes": [
      {"name": "master-1", "role": "control-plane", "kubeletVersion": "v1.35.7", "step": "preflight", "result": "PASS"}
    ],
    "gates": [
      {"id": "version_rule", "result": "PASS", "reason": "same-minor patch upgrade v1.35.7 -> v1.35.8"}
    ],
    "backupDir": ""
  }
}
```

## Post-Upgrade Repository Sync

After a live cluster upgrade succeeds, synchronize pinned versions in the repository in the upgrade PR:
`scripts/common/03-k8s-install.sh` (`K8S_VERSION`, `K8S_PATCH_VERSION`), `Vagrantfile`, `docs/common/compatibility-matrix.json`, `VERSIONS.md`, `node portal/scripts/gen-oss-versions.mjs`, and the air-gap bundle inventory (`scripts/airgap/`).

## Prepared Target Releases (`v1.36.8` / `v1.37.4` / `v1.38.0`)

Static readiness for `v1.38.0` verified on `2026-12-17` (digests re-measured with `crane digest`, amd64+arm64 present; `v1.38.0` GA `2026-12-16`). The live `v1.35.7` -> `v1.36.8` upgrade of the local single-node vagrant-narwhal cluster ran on `2026-12-14` (`scripts/ops/upgrade-k8s.sh`, post gates PASS; trace `.agents/evals/traces/2026-12-k8s-1-36-readiness.json` e2live). HA topology, airgap/Kakao, `v1.37` and `v1.38` were not trialed live on `2026-12-14`. Since `2026-12-17` `v1.38.0` is the default install (owner decision) and `v1.37.4` the mandatory intermediate hop (one minor per run, `D-K8SUP-ONE-MINOR`); the upgrade through both was executed live on `2026-12-17` (a fresh install was not), see [Two-hop upgrade](#two-hop-upgrade-of-the-single-node-cluster-v1368---v1374---v1380):

- **`v1.36.8`** (released `2026-12-09`; APT `1.36.8-1.1` from `pkgs.k8s.io/core:/stable:/v1.36/deb/`; EOL `2027-06-28`, maintenance `2027-04-28`; multi-arch `linux/amd64,linux/arm64` index digests via `crane`):
  - `registry.k8s.io/pause:3.10.2` — `sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4`
  - `registry.k8s.io/etcd:3.6.8-0` — `sha256:397189418d1a00e500c0605ad18d1baf3b541a1004d768448c367e48071622e5`
  - `registry.k8s.io/coredns/coredns:v1.14.2` — `sha256:e7e6440cfd1e919280958f5b5a6ab2b184d385bba774c12ad2a9e1e4183f90d9`
  - `registry.k8s.io/kube-apiserver:v1.36.8` — `sha256:53c232344d9313d867f6d85dbc3d777e81afe16d03143e6e300a194b545ef0cf`
  - `registry.k8s.io/kube-controller-manager:v1.36.8` — `sha256:8f920f0c0da7bc5b31e0135a4894aa9e3c57b77a68838499ec2035c11ef8c1f6`
  - `registry.k8s.io/kube-scheduler:v1.36.8` — `sha256:26efb6e760ab62325e2ae8f85098b1bab0808882e840c0771821deb816f5dc47`
  - `registry.k8s.io/kube-proxy:v1.36.8` — `sha256:ce6b96a1f74e2af3ab6d7f304d205477f5bf38033357510c3cb12f38f02290e8`
- **`v1.37.4`** (released `2026-12-09`; APT `1.37.4-1.1` from `pkgs.k8s.io/core:/stable:/v1.37/deb/`; EOL `2027-10-28`, maintenance `2027-08-28`; multi-arch `linux/amd64,linux/arm64` index digests via `crane`; intermediate hop of the two-hop upgrade, declared-compatible `1.37` row in `supportedRows`, not tested-runtime: Cilium `1.20.5` is upstream-untested on `1.37`):
  - `registry.k8s.io/pause:3.10.2` — `sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4`
  - `registry.k8s.io/etcd:3.7.0-0` — `sha256:6ecefbe2510c4a30573a62a4d6dd175acf881ca67003fcd91849a16df7a724d5`
  - `registry.k8s.io/coredns/coredns:v1.14.6` — `sha256:900f9c109f7a33545d3c811516e8376df9019147b750f5ce3e254468769176ea`
  - `registry.k8s.io/kube-apiserver:v1.37.4` — `sha256:f5047cb8d8f62ba5839d6bdff81857c87674f456f32137c98d7e76265b3ed62f`
  - `registry.k8s.io/kube-controller-manager:v1.37.4` — `sha256:4346f683d7ae1593d4a256cf6adb18acb80bacc99a147a10c1bab03d591c7c58`
  - `registry.k8s.io/kube-scheduler:v1.37.4` — `sha256:30b53ba2fbd7bfc563614875be6d6f7c17816c4203f4fcee4ce6224e26d5566e`
  - `registry.k8s.io/kube-proxy:v1.37.4` — `sha256:17f827b6639526fe989761cc7604025506189ed31cd16c9400c711cdf6bdce7f`
- **`v1.38.0`** (released `2026-12-16`; APT `1.38.0-1.1` from `pkgs.k8s.io/core:/stable:/v1.38/deb/`, the only `1.38` patch published; EOL `2028-02-28`, maintenance `2027-12-28`; multi-arch `linux/amd64,linux/arm64` index digests via `crane`, measured `2026-12-17`; static default install; declared-compatible `1.38` row, Cilium `1.20.5` upstream-untested):
  - `registry.k8s.io/pause:3.10.2` — `sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4`
  - `registry.k8s.io/etcd:3.7.3-0` — `sha256:0d27b9478551f431f82d1e0ddb6c87ad07ebae8b904c637f3a99213349523910`
  - `registry.k8s.io/coredns/coredns:v1.15.0` — `sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26`
  - `registry.k8s.io/kube-apiserver:v1.38.0` — `sha256:4939fc987833b4e0d2fd6b77252045271a5f119a47bd29d5d0021d6073e4fb6e`
  - `registry.k8s.io/kube-controller-manager:v1.38.0` — `sha256:629cc70de3627e001248ac0d6743381d34ac301877d910e1cd2a80b518bd1847`
  - `registry.k8s.io/kube-scheduler:v1.38.0` — `sha256:67955215c91b7dd24263ad16bdf42c49df3920fd6985a0b7547ce125cc2e98d3`
  - `registry.k8s.io/kube-proxy:v1.38.0` — `sha256:7698f808fec0d57c4de4ae98ba971f2601d440a9085345bea0f65cde585591ac`
- **Audit notes (`1.35 -> 1.36 -> 1.37`)**:
  - `RotateKubeletServerCertificate` stays Beta (`Default: true`) in `v1.36.8` and `v1.37.4`; `protectKernelDefaults` sysctls and `cap_net_bind_service` on `kube-apiserver` remain unchanged in `v1.36.8`.
  - `KubeletFineGrainedAuthz` is GA and locked on in `1.36` (falls back to `nodes/proxy` when fine-grained subresources are absent).
  - `kubeadm.k8s.io/v1beta3` is removed in `v1.37.0`; `scripts/ops/upgrade-k8s.sh` preflight refuses `v1beta3` when `TARGET >= v1.37.0` (`kubeadm config migrate` required; fresh clusters on `02-init-cluster.sh` already use `v1beta4`).
  - `containerd 2.4` is not present in the Ubuntu 26.04 (Resolute) apt archive: `Packages.gz` of `resolute`, `resolute-updates` and `resolute-security` (`main` and `universe`) on `archive.ubuntu.com` (amd64) and `ports.ubuntu.com/ubuntu-ports` (arm64) list only `containerd 2.2.2-0ubuntu1` / `-0ubuntu1.1` / `-0ubuntu1.2` (checked 2026-12-14; `config.toml` `version = 3`, runtime default unchanged); post-upgrade `02-containerd.sh` bumps `PAUSE_IMAGE` from `3.10.1` to `3.10.2` only when default `K8S_PATCH_VERSION` flips to `1.36.x`.
- **Audit notes (`1.37 -> 1.38`, from `CHANGELOG-1.37.md`/`CHANGELOG-1.38.md`, read `2026-12-17`)**:
  - etcd: `3.6.8-0` (1.36) -> `3.7.0-0` (1.37) is a **minor** jump at hop 1; `3.7.0-0` -> `3.7.3-0` (1.38) is a patch bump at hop 2. etcd `3.7` removed deprecated experimental flags, v2discovery and the v2 request path; Narwhal passes only `listen-metrics-urls` to etcd (`02-init-cluster.sh`), so no removed flag is in use.
  - kubeadm automatic rollback of the etcd data directory was fixed only in the `1.38` changelog (backup was copied into a subdirectory instead of restored); the `1.37.4` kubeadm may still carry the bug (backport status not checked). Do not rely on kubeadm's automatic etcd rollback for hop 1: take your own snapshot first.
  - `1.37`: kubelet embedded cAdvisor flags are removed and the kubelet fails to start if one is set (`--containerd`, `--containerd-namespace`, `--boot-id-file`, `--machine-id-file`, `--storage-driver-*`, `--event-storage-*`, `--global-housekeeping-interval`, `--log-cadvisor-usage`, `--enable-load-reader`, `--container-hints`, `--application-metrics-count-limit`); the repo sets none (only `--node-ip` in `KUBELET_EXTRA_ARGS`), but `grep` the node's `/var/lib/kubelet/kubeadm-flags.env` and `/etc/default/kubelet` before hop 1. Removed metrics `container_cpu_load_average_10s`, `container_cpu_load_d_average_10s`, `container_tasks_state` are not used by the repo.
  - `1.37`: `eventRecordQPS: 0` now means unlimited (not set by the repo); kubeadm sets `KubeProxyConfiguration.mode=iptables` explicitly (the repo skips the kube-proxy addon, Cilium `kubeProxyReplacement=true`); kubeadm preflight warns when the runtime lacks CRI `RuntimeConfig` (containerd `2.2.2` is expected to implement it: confirm no warning).
  - `1.38`: `go-jose v4.1.7` rejects OIDC JWKS RSA keys larger than 4096 bits, so an issuer with a bigger signing key stops authenticating. The repo uses the legacy `--oidc-*` apiserver flags (unchanged, not removed): before hop 2 confirm the Keycloak realm signing key is <= 4096 bits via `<issuer>/protocol/openid-connect/certs`.
  - `1.38`: removed feature gates (`PodSchedulingReadiness`, `SeparateTaintEvictionController`, `DynamicResourceAllocation`, `CustomResourceFieldSelectors`, `CRDValidationRatcheting`, `RecoverVolumeExpansionFailure`, `SupplementalGroupsPolicy`, ...); the repo's only `--feature-gates` entry is `RotateKubeletServerCertificate=true` (controller-manager), still defined (Beta, default true) at `v1.37.4` and `v1.38.0`. `apidiscovery.k8s.io/v2beta1` is removed. Kubelet env-file values like `KEY='v'#x` are rejected; `/etc/subuid` ranges ending at or above `4294967295` must be shrunk (pods stuck in `ContainerCreating` must be deleted) — only relevant to `hostUsers: false` pods, none in the repo.
  - `1.38`: deprecated metrics `apiserver_admission_webhook_rejection_count`/`_fail_open_count` (still emitted; the `_total` names replace them) are used by `gitops/resources/prometheus-alerts.yaml` and `check-admission-webhook-alerts.py`: not a blocker, migrate later. cel-go `v0.33` changes CEL compile-error text; Kyverno evaluates its own CEL, the repo has no `ValidatingAdmissionPolicy`.
  - `kubeadm.k8s.io/v1beta3` was removed in `1.37`; `1.38` adds a disabled kubeadm `v1` API and keeps `v1beta4` served. The kube-apiserver static-pod patch keeps `NET_BIND_SERVICE` (`D-CP-APISERVER-FILECAP`); the `1.37`/`1.38` apiserver image binaries were not re-inspected for the file capability (adding the capability is harmless if the binary lacks it).
  - containerd: upstream recommends `2.3.0+`/`2.4.0+` for `1.36`/`1.37` and lists nothing for `1.38`; the repo runs the Ubuntu archive `2.2.2` (no `2.3`/`2.4` package as of `2026-12-14`), already below the recommended matrix on `1.36`. The matrix is a recommendation, not a gate.

## Two-hop upgrade of the single-node cluster (`v1.36.8` -> `v1.37.4` -> `v1.38.0`)

`scripts/ops/upgrade-k8s.sh` allows exactly one minor per run (`D-K8SUP-ONE-MINOR`), so the local single-node `vagrant-narwhal` (`v1.36.8`) needs two runs. This procedure was **executed live on 2026-12-17** on the local single-node cluster (both hops PASS, trace `.agents/evals/traces/2026-12-k8s-1.38-default.json` event e4live); the notes marked *Live notes* below come from that run. Both targets are in `supportedRows` and `releaseDates`; hop 2 passes the cooling window only through the `v1.38.0` `coolingExceptions` entry (`D-K8SUP-COOLING-OWNER`), so no `--release-date` or `--skip-cooling` is needed. Single control plane: the API is down while `kubeadm upgrade apply` runs, so both applies need `--accept-downtime` and an approved window.

**Before hop 1 (mandatory, off-node):**

1. Velero backup and a CNPG backup (`Backup` custom resource for each cluster) completed and `Completed`/`Succeeded`; OpenBao snapshot current; all Argo CD apps `Synced`/`Healthy`.
2. **etcd snapshot, independent of the script's own checkpoint** (etcd `3.6.8` -> `3.7.0` is a minor jump and the `1.37.4` kubeadm may still lose the etcd data directory on a failed upgrade): `ssh` to `master-1`, run `etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key snapshot save /var/lib/narwhal/pre-1.37-etcd.db` (inside the etcd static-pod container via `crictl exec` when no host `etcdctl`), `etcdutl snapshot status` it, copy it off the node (`scp` to the operator host) and keep it until hop 2 is verified. It is the only supported way back to `3.6.8` after hop 1.
3. Checks: `kubectl get --raw /readyz` is `ok`; `kubeadm-config` `ClusterConfiguration` is `kubeadm.k8s.io/v1beta4` (preflight refuses `v1beta3`); no cAdvisor flags in `/var/lib/kubelet/kubeadm-flags.env`; `cilium status --wait` healthy; read the upstream Cilium/Istio/cert-manager notes in [`compatibility-matrix.md`](compatibility-matrix.md) (all `untested` on `1.37`/`1.38`).

```bash
NODES=(--node narwhal-master-1=vagrant@192.168.56.10)   # the name MUST equal the cluster node name (kubectl get nodes), or preflight kubelet_skew fails
SSH_ARGS=(--known-hosts ~/.narwhal/k8s-upgrade-known-hosts
  --ssh-opt "IdentityFile=$PWD/.vagrant/machines/master-1/vmware_desktop/private_key")

# Hop 1: v1.36.8 -> v1.37.4 (etcd 3.6.8 -> 3.7.0)
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --target v1.37.4 --preflight --accept-downtime
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --target v1.37.4 --apply --accept-downtime
# Closing an unfinished run (post-verify never passed): re-run with the same target; a plain `--verify` does not close it.
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --target v1.37.4 --apply --accept-downtime --resume   # only if the apply left the run open
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --verify --target v1.37.4
```

After hop 1, before hop 2: `kubectl get nodes` shows `v1.37.4`; `etcd` runs `registry.k8s.io/etcd:3.7.0-0` and is healthy; `cilium status --wait`; Argo CD apps `Synced`/`Healthy`; no pod in `CrashLoopBackOff`/`ContainerCreating` (`/etc/subuid` check for `1.38`); `scripts/test/verify-cluster.sh` with `NARWHAL_TOPOLOGY=single`; every `waypoint` Gateway (`kubectl get gateway -A`) is `Programmed` with a running waypoint Deployment (istio/istio#61940: the managed Gateway deployment controller wedges on newer Kubernetes; fixed after Istio 1.32.1); confirm the Keycloak realm signing key is <= 4096 bits; take a fresh etcd snapshot (`pre-1.38-etcd.db`) the same way.

```bash
# Hop 2: v1.37.4 -> v1.38.0 (etcd 3.7.0 -> 3.7.3). Cooling passes via the v1.38.0 coolingExceptions entry (logged as COOLING EXCEPTION).
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --target v1.38.0 --preflight --accept-downtime
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --target v1.38.0 --apply --accept-downtime
# Closing an unfinished run (post-verify never passed): re-run with the same target; a plain `--verify` does not close it.
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --target v1.38.0 --apply --accept-downtime --resume   # only if the apply left the run open
scripts/ops/upgrade-k8s.sh --kubeconfig ~/.kube/config "${NODES[@]}" "${SSH_ARGS[@]}" --verify --target v1.38.0 [--with-conformance]
```

After hop 2: nodes `v1.38.0`, etcd `3.7.3-0`, CoreDNS `v1.15.0`; Argo CD apps `Synced`/`Healthy`; `verify-cluster.sh` (`NARWHAL_TOPOLOGY=single`) and `scripts/test/test-sso.sh` pass (OIDC login against the new apiserver); a test `Certificate` is issued by cert-manager (upstream states support up to `1.36` only); `cilium connectivity test` if the window allows. `--with-conformance` runs the Sonobuoy rehearsal runner only where it exists (`v1.38.0` has 467 conformance tests, `v1.37.4` 462, `v1.36.8` 443); it is not a certification.

**Rollback:**

- A failed run prints `ROLLBACK ALL-NODES COMMAND`; run it (`--rollback /var/lib/narwhal/k8s-upgrade/run.<timestamp>.<id>`). It restores manifests, patches, kubelet config and the previous `kubeadm`/`kubelet`/`kubectl` packages, but **refuses to downgrade `etcd.yaml` when the etcd minor differs** and never restores an etcd snapshot automatically.
- Hop 2 failure (etcd `3.7.0` -> `3.7.3`, same minor): the rollback command is normally sufficient.
- Hop 1 failure or a bad `1.37.4` after etcd moved to `3.7.0`: use the printed rollback, then restore the **pre-hop-1 snapshot** by hand with the `3.6.8-0` etcd image (`etcdutl snapshot restore` per `Rollback & Manual etcd Restore`; stop the etcd static pod first, restore into a new `--data-dir`, point `etcd.yaml` at it and at `registry.k8s.io/etcd:3.6.8-0`). Restoring an old snapshot discards every write since it was taken, so Velero/CNPG data written after the snapshot is recovered from their own backups.
- Both hops passed live (2026-12-17); the default bump may merge after independent review.

**Live notes (2026-12-17):**

- Put the host key of every node in the file given to `--known-hosts` first (strict checking): `ssh-keyscan -t ed25519 <ip> >> ~/.narwhal/k8s-upgrade-known-hosts`, compare the fingerprint with the VM.
- On a single control plane `--accept-downtime` is required for `--preflight` as well (`topology_rule`).
- A run record whose post-verify never passed blocks the next `--apply` (`unfinished_run`). The 12-14 run to v1.36.8 stayed open because its `post_verify_cluster` failed while two Argo apps were Degraded. Close it with the SAME target plus `--apply --accept-downtime --resume`: the completed node steps are skipped and only the post gates re-run.
- `post_verify_cluster` (`scripts/test/verify-cluster.sh`) can fail once right after an apply, while the kubelet restart is still settling pods; wait until no pod is non-Ready, then close the run with `--apply --accept-downtime --resume` for the same target (a plain `--verify` does not update the run record).
- A Degraded Argo app caused by an old PartiallyFailed Velero `Backup` is cleared by deleting the backup with a `DeleteBackupRequest` (`velero.io/v1`, `spec.backupName`), not with `kubectl delete backup`: Velero's backup-sync re-creates a plain-deleted Backup from the bucket.
- Measured window: hop 1 about 8 minutes of API downtime in total, hop 2 similar; etcd moved 3.6.8 -> 3.7.0 -> 3.7.3 with no data-dir rollback needed.
