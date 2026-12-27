# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

English | [한국어](CHANGELOG-ko.md)

## [Unreleased]

- **`nfs-quota-agent` gets 512Mi of memory instead of 128Mi (D-NQA-MEMORY).** It rewrites its whole usage history every five minutes; with 19 volumes the file reaches its cap of 100000 entries (19.8 MB) after about 18 days of running time, and the pod restarted 187 times in 10 days on the local cluster, the last time OOM-killed. With the higher limit it peaked at 171 MiB.
- **The group `guest` can no longer open Grafana (R516; D-1152-STRICT; #1152).** It had Viewer, which reads every platform log; Argo CD already denies guests and the portal hides the link from them. Existing Grafana sessions keep their role until they end.
- **A damaged etcd snapshot no longer passes as the rollback point of a Kubernetes upgrade (R471b; D-K8SUP-SNAPHASH; #1191).** `etcdutl snapshot status` accepts cut and overwritten files, so the upgrade now also checks the size and the SHA-256 that `snapshot save` appends: a damaged new snapshot is removed and the upgrade stops before any change, and `--rollback` refuses the node whose checkpoint snapshot is damaged and says how to roll back without it.
- **The four slowest static checks run their mutations in parallel (R403, R426, R441, R513).** Every mutation, scenario and accepted exception type is unchanged, and a stub that cannot be written now fails the check instead of counting as a rejected mutation.
- **Guards for the sharded static regression run (R515).** R515 now runs the workflow's merge step on fixture reports and covers four untested merge rules; CI keeps the merged report with the evidence artifact, keeps shard reports 7 days, names the warning ids, and records the duration of the whole run instead of the merge.
- **The static regression run in CI is split over 8 runners and merged fail-closed (R515; D-CI-SHARDS).** The job "Clean-install regression (static)" ran 622 checks one after another and took about 45 minutes per pull request. `regression-check-kakao.sh --static --shard K/N` runs one part; `scripts/ci/merge-regression-reports.py` fails unless every check call ran in exactly one shard, on one commit, with the same numbering everywhere. `make test` is unchanged and still runs everything in one go.
- **The Kubernetes audit log is no longer readable in Grafana (R516; D-1152-TENANTS; #1152).** Loki had no tenants, so every Grafana user could query `{job="kube-apiserver-audit"}`. Loki now runs with `auth_enabled: true`: the audit log goes to tenant `audit`, which only the portal (`cluster-admin`) asks for, everything else stays in `fake`, and Grafana's data source is fixed to `fake`. Tried with the pinned Loki, Alloy and Grafana binaries (`scripts/test/audit-tenant-local.py`): a Viewer or Editor who sends another `X-Scope-OrgID` still gets `fake`. A user in none of the groups `cluster-admin`, `developer`, `viewer` gets no Grafana role and is refused at login. A `cluster-admin` can still add a data source for `audit` by hand. **Existing clusters:** update the portal first (1.2.2 or later) and Loki last, then run `scripts/ops/hide-old-audit-log.sh`, or the audit lines stored before stay readable in Grafana for up to 90 days; see `docs/runbooks/audit-log-tenant.md`. **For up to 24 hours after the switch** a portal audit window that reaches back before it can answer `ok` while the events before the switch are missing. A new alert, `LogShippingDropped`, reports log lines that Alloy could not deliver to Loki, for example because of a missing tenant (401). `deletion_mode: filter-only` means that a Loki delete request now hides lines and no longer erases them.
- **The Kubernetes etcd now has a scheduled, encrypted snapshot (R517; #1178).** CronJob `storage/etcd-snapshot` runs every 6 hours on a control plane, checks the snapshot (`etcdutl snapshot status` and the SHA-256 etcd appends, which `status` does not check), encrypts it for the same operator certificate as the OpenBao backup, uploads it to the SeaweedFS bucket `etcd-backup` and keeps 7 days; alert `EtcdSnapshotBackupStale` fires after 8 hours without a success. Limits: SeaweedFS is inside the same cluster, the job's S3 keys can delete the snapshots, a database above 1GiB fails the job, and `/etc/kubernetes/enc` must be saved separately (`verify-backup.sh --section=etcd` warns until you record that). Existing clusters need the S3 identity and bucket steps in `docs/runbooks/etcd-snapshot-backup.md`. Tried on a throwaway kubeadm cluster with kindnet; not on Vagrant or Kakao, and not through Cilium or Istio ambient.
- **A control plane that joined only half way is no longer reported as "already joined" (R513; D-HALF-JOIN; #1172).** `kubelet.conf` can exist after `kubeadm join` failed (measured: unstarted etcd learner, no Node object), and every later run then returned 0. `02-join-control-plane.sh` now also needs the kube-vip manifest (Vagrant) or the vagrant kubeconfig (Kakao), written at the end of the later steps, and records a successful `kubeadm join` in `/etc/kubernetes/pki/narwhal-kubeadm-join-done`. Without the proof it repeats the later steps if the join is recorded, and otherwise stops with an error and changes nothing. A skip needs no API server; `patch-apiserver-memory.sh` (master-1 uses it too) now ends only when this node's `/livez` answers 200 three times in a row, asked with `admin.conf`, and the running server has the patched environment, also when the patch is already in the manifest; a 403 is no longer taken as up (D-LIVEZ-WAIT). Every ssh/scp of the join path has a connect limit, keepalives and `timeout 60`, so a hung master-1 ends in an error (D-SSH-BOUNDS); a Harbor CA step that fails is done again by the next run. A node half-joined by an older version is refused too, also when only a later step had failed. Recovery: `docs/vagrant/operations.md` section 6. A node that has finished and holds a valid Harbor CA is not refused when master-1 is away; it only warns. Workers are unchanged. Tried with real kubeadm 1.38.0 on kind node containers (two trials of this change); not on Vagrant VMs or on Kakao Cloud.
- **The API server audit log file is ten times larger, so a burst is less likely to be rotated away before Alloy reads it (R512; D-1160-AUDIT-SIZE; #1160).** `audit-log-maxsize` goes from 100 to 1000 MiB; `maxbackup` stays 10 (CIS 1.2.21) and `maxage` 30. A burst of up to about one file (1 GB) written before Alloy catches up is safe at any start fill; beyond that a whole file, up to 1000 MiB of events, can be lost, so `AuditLogLinesLost` stays. In a one-node kind trial 200 requests of 6 MB lost 160 lines at 100 MiB and none at 1000 MiB (also when the file started at 872 MB, one run), while 400 requests (about 2.4 GB) lost 166 lines. The audit directory of each control plane can now grow to 11 files (measured peak 10982 MB; the procedure allows 13 GiB) instead of 1.1 GiB. **Existing clusters do not get the new value by themselves**; follow the procedure in `docs/common/unified-observability-contract.md`. Alloy used at most about 210 MiB of heap in the trial (the rest of its 512 MiB limit is page cache), so the limit is unchanged. The procedure was run on a one-node kind cluster (API away 37 to 43 s); its added checks and the `kubeadm-config` rollback were tried with stubs only, and no multi-node cluster was tried.
- **The etcd recovery runbook uses names and commands that exist (R514; #1175).** Section 4 of `docs/vagrant/disaster-recovery.md` called the pod `etcd-master-1` and the member `master-1` and restored with `etcdctl`, which etcd 3.6 removed. It now decides from disk and logs, has one path for a lost quorum (cold copy of the data directory, replay on a copy, restore on master-1 into a new directory, verify, swap, controllers last), uses `ctr` and the image's own `etcdctl`/`etcdutl` (the nodes have no `crictl`), keeps old data, and never re-provisions master-1 (that would run `kubeadm init`). A kubelet that has not seen an API server since boot never removes a static pod (measured on v1.38), so the stop block ends the control plane containers itself. What to do when no database answers is in the new `docs/vagrant/etcd-recovery-cnpg.md`. If every member died at the same instant, the last acknowledged write can be missing (measured in a local lab). Section 13 saved its snapshot inside the etcd container, where `vagrant destroy` would lose it. **Tried on kind node containers with real kubeadm, not on Vagrant VMs or Kakao Cloud;** the runbook says what passed.
- **Re-running master-1 provisioning no longer removes the `NoSchedule` taint from the control planes of a finished HA cluster (R511; D-INIT-TAINT-RERUN; #1167).** `02-init-cluster.sh` skipped `kubeadm init` but still untainted every control plane, so `vagrant provision master-1` (also run by `up.sh` for a NotReady master-1) let application pods land on them. In HA the taint is now removed only while the bootstrap is unfinished (`bootstrap-pending`); single is unchanged. A cluster already affected gets the taint back with `kubectl taint nodes -l node-role.kubernetes.io/control-plane node-role.kubernetes.io/control-plane:NoSchedule --overwrite`; `NoSchedule` does not evict, so pods already running there stay until restarted. Start the workers before provisioning master-1 again (R511 also pins the `bootstrap-pending` marker; #1170). Checked offline with stubs, not on a cluster.
- **Audit lines that Alloy never read now raise an alert (R458; D-1160-LOSS; #1160, detection only).** `alloy-logs` follows only `audit.log`, so a burst that rotates it faster than it is read loses events silently (measured: 40 of 200 reached Loki). `AuditLogLinesLost` compares the events the apiservers produced with the lines Alloy read over 10 and 20 minutes, `AuditLogWriteFailed` reports apiserver audit write errors, and `AuditLogLossUnobservable` reports a missing apiserver metric. Losses of about 100 lines or less and losses after Alloy read a line stay undetected. A change of the request rate hides a loss of up to about 100 + 60 x the change in events per second; it stays hidden for good when the change starts within about 3 minutes of the loss and lasts about 17 minutes or more. A repeating load hides losses the same way, and a loss of about 30 seconds of lines around the replacement of an `alloy-logs` pod can stay hidden. `AuditLogBodyDropped` and `AuditLogLineDiscarded` no longer treat an old counter as new after one or two failed scrapes; like `AuditLogWriteFailed` they miss a restart whose new value equals the old one within about 5 minutes, and can fire again after a data gap of more than 5 minutes. `AuditLogLinesLost` stays quiet while no `alloy-logs` read sample arrived in 2 minutes (`AuditLogIngestStalled` covers that). Measured on a one-node kind cluster (2026-12-24, before that guard): a burst of 200 maximum-size requests was reported after 2m53s and 2m55s, with about 2 lines/s more load only 18 minutes late, with about 20 lines/s more not at all; after an API server restart a loss close to it can stay hidden; alerts about 10 and 20 minutes after a blocked scrape remain. Not verified on a multi-node installation; the guard is checked by replaying the trial samples. The log rotation settings are unchanged.
- **The OpenBao re-initialization is a script, `scripts/ops/openbao-reinit.sh`, instead of shell blocks in the runbook (R510; #1154).** One subcommand per step, with `--dry-run`; a command out of order names the next step. It differs from the blocks: `--data-is-corrupt` (`gate` and `stop`) and `--discard-new-data` replace the override variables; `gate` leaves a record that is valid for 30 minutes, and `stop` requires it and checks again; one command runs at a time (`flock`); every user shares one work directory, and another user's is refused; an empty or damaged state file stops every command; after an interrupted `undo` only `undo` runs; `undo` refuses without the NFS directory; `verify` can now fail (exit 1), and after a snapshot restore it only warns about a revoked root token; `cleanup` refuses a work directory with other files; `undo` refuses when the old data directory is not there; `stop` checks free space first; `cleanup` also removes the plaintext snapshot that `restore` used. `old-key` writes the old Secret from an offline copy and keeps what was there. Section 12 of the disaster recovery runbook says how to copy the script to a node and how to make a new root token. Tried on a single-node kind cluster with a real OpenBao and NFS CSI, stand-ins for Keycloak and Argo CD, and a `cluster-admin` token in place of SSO; not tried: Kakao, a real SSH drop, SSO login, several nodes. The changes made after that trial passed a second trial on the same kind of cluster (`9d628c10`); symlinks, cut-off input and unmounted paths were not tried.
- **The node join token and certificate key, and the service account token of the kubeconfig scripts, are no longer on command lines (R508 extended; D-1142-JOIN-CONFIG, D-1142-KUBECONFIG-HOST; #1142).** The 02-join scripts ran the generated `kubeadm join ... --token ... --certificate-key ...` line, so any local user on the joining node could read it in the process list. They now read the line and run `kubeadm join --config <file>` with a mode 600 `JoinConfiguration` that is removed on success, failure and signal; a join command with a flag the scripts do not map stops the join. `set-config.sh token` and `set-config-kakao.sh token` no longer pass `--token` to `kubectl`: the kubeconfig gets a placeholder that is replaced through the environment. The manual examples in `developer-onboarding.md`, `architecture.md` and the portal's `security-clean-install.md` no longer put a token, unseal key, `secret_id` or service account JWT on a command line. Checked with stubs, a real local `kubectl config`, static checks, and worker and control-plane joins through these scripts with the real kubeadm v1.38.0 on kind node containers. Not run: the Kakao Cloud path, a node with two network interfaces, the Ubuntu 26.04 coreutils, the complete `set-config` scripts. A control-plane join that fails after `kubelet.conf` exists is reported as "already joined" on a rerun (the guard is unchanged); `docs/vagrant/operations.md` section 6 has the recovery. The join files are no longer readable by other local users: `02-init-cluster.sh` creates them on master-1 as mode 700, owner `vagrant`; the copies in `/tmp` on a joining node are fetched with `umask 077` and removed after a successful join (a failed join keeps them for the retry). `set-config.sh` writes the client key to a private temporary directory instead of `/tmp/narwhal-client.key`. **Existing clusters:** the old files stay world-readable until removed: on master-1 `cd /home/vagrant && sudo chown vagrant:vagrant join-command.sh join-control-plane.sh && sudo chmod 700 join-command.sh join-control-plane.sh`, on other nodes `sudo rm -f /tmp/join-command.sh /tmp/join-control-plane.sh`. On Kakao Cloud the files are staged with mode 600 and removed from nodes that had already joined. A retry of a control-plane join that failed halfway needs a still valid token; `docs/vagrant/operations.md` section 6 has the block that writes a new join file. Still on a command line inside a pod only: the Gitea CLI `--secret` (the CLI reads it from the flag only).
- **A long request can no longer keep its audit event out of Loki (R457, R458; D-1155-CUT, D-1155-DISCARD-ALERT; #1155).** Loki discards a line over 262144 bytes, and a long URL, `X-Forwarded-For` header, `Audit-ID` header or `exec` command makes one (reproduced with Alloy 1.23.0 and Loki 3.7.11 as local processes). `alloy-logs` now rebuilds a line over 131072 bytes from its parsed JSON with capped values and marks it with the top-level key `narwhalTruncated`; shorter lines are unchanged. Known authentication extras and annotations are kept; other `user.extra` keys, annotations and fields are left out of a rebuilt line and named in the mark (a map of more than 64 `user.extra` keys or annotations is only named as a whole); the complete line stays in the audit log on the control-plane node. The portal (#1157) reads the mark into `truncatedFields`. New alert `AuditLogLineDiscarded` (rate limits excluded) and PodMonitor `monitoring/loki`; Alloy's own write drops are now scraped but not alerted. **Existing clusters:** push `gitops/` to Gitea; no script has to run again. The portal change needs a portal image that contains it. Not yet tried on a cluster.
- **`kubectl exec`, `attach`, `port-forward` and proxy requests are recorded in the audit log again (R509; D-AUDIT-STREAM; #1147, #1149).** kubectl now uses WebSocket (`GET`, verb `get`), which the policy dropped together with ordinary reads. `pods/exec`, `pods/attach`, `pods/portforward`, `pods/proxy`, `services/proxy` and `nodes/proxy` are now logged at Metadata. **Existing clusters do not get this by themselves**: apply the new policy by hand on every control-plane node, one at a time (`docs/common/unified-observability-contract.md`). **The command arguments now appear in the audit log (`requestURI`), so no secret may be passed as an argument**; the remaining cases are listed on #1142. Arguments and the query string of proxied requests can hold personal data; every Grafana user can probably read them (#1152, not tried with a login; the portal limits them to `cluster-admin`); Loki keeps them 90 days, the node 30 days and 10 backups of 1000 MB (100 MB on an existing cluster until the size change above is applied). So that this change does not start logging them, the Gitea OIDC client secret (`lib.sh`), the Gitea admin password (`test-sso.sh`) and the APISIX admin key (live check in `regression-check-kakao.sh`) now reach the pod on stdin. The Gitea CLI takes the client secret only as a flag, so it is still on the process list inside the Gitea pod while the command runs. The APISIX runbook commands now send `X-API-KEY` on stdin as well (#1149; R508 also reads the shell blocks of `docs/` and `portal/docs/` for `kubectl exec`, `run` and `debug`). If you ran the earlier commands, rotate the key with `scripts/cluster/rotate-apisix-admin-key.sh`.
- **The OpenBao re-initialization procedure works and keeps the old data (R510; #1148).** Section 12 of the disaster recovery runbook deleted the PVC while the pod used it, which hangs, and never updated the Secret `openbao-init`. It now starts with a gate that refuses an OpenBao that is open, that the stored key opens or partly opens, or whose state cannot be read while data exists, moves the NFS data directory aside instead of deleting the PVC, keeps the old Secret and snapshots, saves the new key and token without printing them, records a phase so that a lost shell can resume, lists what to run again, and has an abort and a snapshot restore path. Tried on a throwaway kind cluster (OpenBao 2.7.3, NFS): lost key, lost data with a snapshot restore, a lost shell, and the abort; Argo CD and Keycloak were stand-ins.
- **The OpenBao unseal key and root token are no longer on command lines, nor are several other secrets (R508 extended; D-1142; #1142).** Any local user could read them in the process list: the unseal key (`bao operator unseal <key>` in `08-4-storage.sh` and in the auto-unseal pod), the root token (`kubectl exec ... env BAO_TOKEN=` in `13-2` and `11-3`), the OpenBao OIDC client secret, a `NODE_SSH_PASSWORD` given to the etcd scripts (`sshpass -p`), the exported portal service account token (`13-3`), the Argo CD redis password in its probe and the CIS recorder's service account token. The key is now sent with `bao write sys/unseal key=-` (the same request; the log shows that command's table), the token over `kubectl exec -i` stdin through the new `lib.sh` `bao_exec`, the SSH password with `sshpass -e`. Tested with stubs and static checks, **not on a cluster**: a fresh install and one restart of the OpenBao pod should be tried before relying on it. **Upgrading:** (1) earlier runs may have left the unseal key or root token in the Kubernetes API audit log, because `kubectl exec` puts the command in the request URI. The shipped audit policy drops `get` requests and records other verbs at Metadata level, which includes the URI: a WebSocket exec (the current kubectl default) is a `get`, an SPDY exec (older kubectl, or the fallback) is a `create`. Search the audit logs (and Loki, where they are shipped) and consider replacing the root token. (2) An existing cluster gets the auto-unseal CronJob and CIS recorder changes only after the manifests are pushed to Gitea (`scripts/gitops/push-to-gitea.sh`).
- **Install scripts no longer put passwords or tokens on a helm, curl or git command line (R508; D-1137; #1137).** Any local user could read them in the process list while the command ran: the Gitea admin and database passwords (`helm --set`), Gitea, Harbor and Argo CD credentials in `curl -u`, `Authorization` headers and request bodies, and the Gitea admin password in the `git clone` URL (also kept in the clone's `.git/config`). Helm now gets the two passwords on stdin (`-f -`, so a value holding `,` `{` or a backslash is no longer changed), curl reads `-K -` from stdin through the new `lib.sh` `curl_config`, and git gets an `http.extraHeader` from its environment. Not covered, tracked in #1142 (the entry above closed the rest): the Gitea OAuth `--secret`, the kubeadm join token and certificate key (`02-join-control-plane.sh`, and the `--token` that `02-join-worker.sh` runs from the join file), `kubectl config set-credentials --token` in `set-config.sh` and `set-config-kakao.sh`, and the upstream Gitea chart's `--password`. **Upgrading:** a node installed earlier keeps the Gitea admin password in `/tmp/narwhal-gitops/.git/config`, readable by any local user under the default umask, until `14-gitops-bootstrap.sh` runs again. Delete `/tmp/narwhal-gitops` and consider rotating that password. The rotation runbook's Gitea and empty-password steps are guarded. Tested with stubs, a local server and `helm template`, not on a cluster.
- **A static check now stops the CNPG operator pin from reaching 1.32 while the database backup is in-tree (R507; D-CNPG-BARMAN-132; Refs #1136).** CNPG 1.32 removes `barmanObjectStore`, the only backup of `narwhal-db`. R507 requires the chart pinned in `07-cnpg.sh` and `manual-chart-sources.tsv` to be a reviewed one (now only 0.30.0, appVersion 1.31.0) that matches the operator image tag in `scripts/airgap/images.txt`, and from 1.32 fails on a `Cluster` with `backup.barmanObjectStore` or a `ScheduledBackup` without `method: plugin` or `volumeSnapshot` (`gitops/` and `07-cnpg.sh`). A chart bump therefore fails until its appVersion is looked up and added to the table in the check. Nothing installed changes and the migration is still open.
- **Database passwords are no longer stored in the CNPG `Cluster` object or in `narwhal-db.yaml`, and a failed ensure-databases step stops Phase 2 (R503; D-CNPG-NO-PLAINTEXT; #1124).** `07-cnpg.sh` wrote the harbor, gitea and keycloak passwords into `bootstrap.initdb.postInitSQL` (readable with `get clusters.postgresql.cnpg.io`, without Secret access), and `narwhal-db.yaml` carried literal placeholder passwords that `14-gitops-bootstrap.sh` applied over the live object. Both user blocks are removed; the ensure-databases step is now the only place that creates these users and databases. `07-cnpg.sh` stops before the operator upgrade on an empty or missing password, and the step stops when no primary pod is found or the SQL still fails after 6 attempts 10s apart (each looks the primary up again; `lock_timeout` 10s, `statement_timeout` 60s). Before, it only warned, and an empty password cleared the role's password with exit 0. A failing `07-cnpg.sh` also skips the Pooler and the ScheduledBackup. Recovery: fix the cause and re-run it. Known limit: the step does not change the owner of a database that already exists. A Cluster recreated from `narwhal-db.yaml` alone has no harbor or gitea user until `07-cnpg.sh` runs. **Upgrade:** update the checkout, then on Vagrant run `vagrant provision master-1 --provision-with phase2-platform`. On Kakao, `provision-kakao.sh phase2` alone is skipped once its done marker exists; from the code (not tested), copy the new files with `./scripts/cloud/stage-kakao-nodes.sh <master-1-ip>` and run `FORCE=1 ./scripts/cloud/provision-kakao.sh phase2` with the environment of the original run. On a disposable cluster with operator 1.31.0, re-applying removed `postInitSQL` from the spec and from `last-applied-configuration` without re-running initdb or restarting the instances. Treat the old passwords as readable by anyone who could get `clusters.postgresql.cnpg.io`, and assume Velero backups, etcd snapshots and exports of the object taken before the upgrade still hold them. To rotate them, follow `docs/runbooks/database-password-rotation.md` (#1129, below). R502 now also rejects a redirect anywhere in the psql pipeline and `\c`, and accepts `--set=ON_ERROR_STOP=1`, `2>&1` and SQL comments.
- **The disaster recovery runbook no longer rebuilds `narwhal-db` empty, and it proves the backup before it deletes anything (R506; D-CNPG-ARCHIVE-NAME; #1130).** Deleting the Cluster and running `07-cnpg.sh`, as scenario 3 said, gave empty databases and failing WAL archiving. Scenario 3 now starts with repairs that delete nothing. If the Cluster must be recreated, the delete command refuses to run until four gates pass: applications stopped, last WAL archived, a check restore that matches the live rows, and a cold copy of pgdata. If the database is down, the operator has to confirm the WAL and restore gates by hand. It then recovers into `narwhal-db` under a new archive `serverName`. The archive to read comes from the live object and the newest Backup, not from a literal. Scenario 4 (PITR) uses the same steps, and the check restore is mandatory. Cleaning up old archives also needs a proven restore. Run on a disposable kind cluster with NFS and Cilium, not on Vagrant; the runbook lists what was not tested. Also fixed: the pooler label in two runbooks and `kubectl cnpg` subcommands that do not exist. The retry after a failed recovery now refuses while a database pod is Ready or after Step 7 has verified the data, and the archive cleanup refuses when another Cluster uses the bucket (#1146, stubs only).
- **`07-cnpg.sh` and `narwhal-db.yaml` now define the same `narwhal-db` Cluster (R504; D-CNPG-ONE-SPEC; #1128).** `07-cnpg.sh` used `s3://cnpg-backup/`, 30d retention, no Velero `pgdata` exclusion and ten settings the file does not have, so every re-run moved backups until `14-gitops-bootstrap.sh` ran again. It now takes the file's values. A cluster that went through 14 sees no change: on a disposable cluster, re-running the new script left the backup path, retention and annotation as they were and restarted no pod, and none of the ten settings had survived 14 in the first place. A new install no longer has them between 07 and 14 either (among them `log_min_duration_statement=1000`, `log_connections` and `archive_timeout=300s`, which CNPG defaults to 5min anyway). **After upgrading, take a fresh base backup.** WAL archived between 07 and 14 on earlier installs, or after a manual `07-cnpg.sh` re-run, may sit under `s3://cnpg-backup/narwhal-db/` instead of `s3://cnpg-backup/narwhal-db/narwhal-db/`, so a point-in-time restore across that period can have a gap; apply a `postgresql.cnpg.io/v1` `Backup` with `spec.cluster.name: narwhal-db` in namespace `database` and wait for `status.phase: completed`.
- **The ensure-databases step no longer puts database passwords in the PostgreSQL server log (R502; D-NO-SECRET-SERVERLOG; #1122).** `07-cnpg.sh` piped a `DO` block with the harbor, gitea and keycloak passwords as literals to `psql`, so the CNPG pod log received them when the block failed, ran longer than `log_min_duration_statement` (1s in the Cluster `07-cnpg.sh` created then; `narwhal-db.yaml` does not set it, so it was off once `14-gitops-bootstrap.sh` had applied the file), was part of a deadlock, or its backend was killed by a signal (reproduced on PostgreSQL 18.7). The passwords are now bind parameters (`\bind`, psql 16+, base64 encoded) read through `current_setting`, which keeps them out of the statement text that the crash and deadlock reports print, and that session runs `SET log_min_messages = panic`, so it writes nothing to the server log. `log_error_verbosity = terse` would not be enough: CNPG forces `log_destination=csvlog`, which writes `DETAIL` and `CONTEXT` at any verbosity. Cost: errors from this session no longer appear in the server log, only in the install output. Cluster-wide logging is unchanged. A password containing a quote no longer breaks the step. R502 runs the SQL-building lines with fake passwords; it has no database, so it does not test server behaviour. Not covered: the `postInitSQL` passwords in the Cluster object and in `gitops/resources/narwhal-db.yaml`. If an earlier install hit one of those conditions, treat the passwords in the retained `narwhal-db` pod logs (and any central log store) as exposed.
- **The secret-output check now covers every install script (R501; #1123).** It scanned only `up.sh`, `common`, `cluster` and `cloud`; it now scans every `scripts/**/*.sh` outside `scripts/test`, including `gitops`, `airgap`, `ops`, `verify` and the operator-only scripts beside them. It now fails on a secret piped or heredoc'd into `tee` without `>/dev/null`, and on `>/dev/stdout`. Two parser faults that hid code are fixed: a quote inside a heredoc body hid the lines after it (measured in `01-generate-image-list.sh` and `02-containerd.sh`), and quotes inside `"$( )"` ran a statement past its end. It also never saw a command on the same line as a case pattern, behind an assignment or `sudo` options, or a `tee` on the line after a `|`. The wider scan found no leak.
- **A rotated database password now reaches Harbor, Gitea and Keycloak, or the script fails (R505; D-1129; #1129).** `08-5-registry.sh` created `devtools/harbor-db-credentials` only when it was missing, so after `narwhal-db-credentials/harbor-password` changed Harbor kept the old one. It is now synced on every run; `harbor-core` is restarted only when a running pod holds another value, and `harbor-jobservice`, which asks core for the password when it starts and keeps its own connections, is restarted after core is verified, once per change of the Secret (and once on the first run over an existing install). Without that restart its next job failed with `password authentication failed`. `11-keycloak.sh` restarts the Keycloak pod if the operator has not, and `12-gitea.sh` has the running Gitea log in to its database (`gitea admin auth list`). All three first log in to the database with the new value and change nothing if that login fails (the primary is looked up on every attempt, and a rejected login is reported apart from a pod that cannot be reached); `11-keycloak.sh` no longer puts that password on the `kubectl exec` command line. Behaviour change: 12-gitea and 11-keycloak (critical in Phase 2) and 08-5 (warning only in Phase 2) exit 1 when the database password is empty or rejected or the database cannot be reached, when `harbor-core`, `harbor-jobservice` or Keycloak does not restart with the new value, and when the running Gitea cannot log in. Procedure: `docs/runbooks/database-password-rotation.md`. Trialled on a throwaway single-node cluster with the pinned charts: before the fix Harbor answered 500 after a rotation while `08-5-registry.sh` exited 0; after it, rotations cost about 1 s on Harbor, 7 s on Gitea and 9 to 24 s on Keycloak (Harbor jobs running at that moment are interrupted by the jobservice restart). Not trialled on a Narwhal cluster (Argo CD, ingress, mesh).
- **The install no longer prints the credential values it was found to print (R501; D-NO-SECRET-OUTPUT).** The host keeps install output in log files (mode 0644). `13-argocd.sh` printed the Argo CD initial admin password and `kubeadm init --upload-certs` printed the bootstrap token and certificate key. `13-argocd.sh` now prints the `kubectl` command that retrieves the password, `02-init-cluster.sh` runs kubeadm with `--skip-token-print --skip-certificate-key-print` and redacts both values as a second layer, `14-gitops-bootstrap.sh` redacts a Gitea token response before echoing it on error, and the ensure-databases `psql` in `07-cnpg.sh` runs with `-v VERBOSITY=terse` so a failed `CREATE/ALTER USER` no longer prints the statement, with the password, in `CONTEXT`. R501 fails the build if an install script prints a secret-valued variable, runs an uncaptured secret emitter, traces with `set -x`, runs `kubeadm init` without those two flags, or runs `psql` with `ON_ERROR_STOP` but without `VERBOSITY=terse`, and it runs the real `kubeadm init` redaction over a fake transcript; it is static and cannot see third-party tool output, so this is not a guarantee that no credential reaches a log. If you ran an install before this change, treat the Argo CD admin password and any retained install log as exposed. To rotate the password, also update the `devtools/argocd-initial-admin-secret` Secret to the new value: `13-2-narwhal-portal-bindings.sh` logs in as `admin` with that Secret, so a re-run after a rotation without it fails to issue the portal token (exit 3). Delete old logs.
- **A fresh install no longer continues with a half-configured Argo CD (R500; D-ARGO-CRD-ESTABLISHED).** A clean install once failed `13-argocd.sh` at the AppProject apply with `no matches for kind "AppProject"` and Phase 2 carried on, leaving only the `default` project, so the root Application `idp-apps` was rejected and no other Application was created. 13 now waits for the three Argo CD CRDs to be Established (a failing wait only warns) and retries the AppProject apply (12 attempts, 5s apart, still fail closed), and `13-argocd.sh` joins `CRITICAL_SCRIPTS`, so a 13 failure stops Phase 2 (re-run it). The CRD-lag cause is inferred, not proven, and the fix has not been exercised on a live fresh install.
- **Base box pin moves to kube-ready-box 0.3.9.** `dasomel/ubuntu-26.04-xfs` goes from 0.3.1 to 0.3.9 (kernel 7.0.0-42 -> 7.0.0-48; the release evidence reports scan PASS with no fixable findings, though its `binaries_scanned` for this image lists only the `yq` binary), resolved through the same GitHub Pages catalog (D-BOX-CATALOG). A single-node install on 0.3.9 (2026-12-22, disposable VMware VMs, portal 1.2.1) was not a clean single pass: the first VM failed `13-argocd.sh` (AppProject apply, fixed later in #1115), then the host-side `up.sh` process disappeared (cause unknown) and the VM was destroyed; on the second VM Phase 1 needed a retry (`cilium status --wait` gave up with hubble-relay/hubble-ui Pending, an apt lock failure, then a `vagrant reload --provision`; the Pending cause was not investigated), the host `up.sh` process disappeared again during 08-1, and re-running `scripts/up.sh` finished Phase 2 with rc 0. On that VM `test-sso.sh` passed 144/0 and `verify-cluster.sh` ended 133 passed / 0 failed / 3 warnings after the unseeded Trivy DB was fixed by hand; `verify-backup.sh` had 1 failure (the per-cluster OpenBao backup recipient ConfigMap) and 4 warnings. Live observations without a surviving log: kernel 7.0.0-48, Falco 1/1 Ready with only the two expected arm64 TOCTOU warnings, and `chaos-mesh` Progressing among 62 Argo CD Applications (details in the lessons-log). Not covered: HA topology, air-gap, VirtualBox/amd64, and the #1115 fix.

## [1.6.0] - 2026-12-21

Kubernetes 1.38.0 becomes the default install (live two-hop upgrade 1.36.8 -> 1.37.4 -> 1.38.0 on
2026-12-17; `scripts/ops/upgrade-k8s.sh`), and more than 30 OSS components are upgraded since v1.5.0.
Version manifests, generated `VERSIONS.md` tables and the pin guards R488, R489 and R496-R499 keep the
pins consistent, security wave 1 fixes the image findings that have an upstream fix, and Portal 1.2.0 (released 2026-12-20, digest
`sha256:9999bd236e77...cf3f`) is pinned. Verification and known limitations are listed at the end.

### Changes

- **Version manifests, generated VERSIONS.md tables and pin guards (R488, R489, R497, R498, R499; #1067, #1089, #1092, #1095, #1100):** `versions/*.yaml` (schema `narwhal.versions/v1`, 64 manifests) hold each component's version and the sinks (path plus regex) that must carry it; `scripts/versions/manifest.py` (`check`, `sinks`, `gen`, `import`) and `make versions` regenerate the 17 marked table regions of `VERSIONS.md` and the Portal `oss-versions.generated.json` from them. R488 validates the manifests and their sinks (31 mutations; it catches a wrong pin in one consumer that `check-version-consistency.sh` missed), R489 requires the generated regions to equal a fresh generation (edits outside the markers stay allowed), R497 requires every pin found in `images.txt`, Argo CD `targetRevision`s, vendored charts, `binary-checksums.tsv`, the default minor's kubeadm images and `<NAME>_VERSION` script defaults to appear on a `VERSIONS.md` line that names it (new sections for the control-plane images, the Kubernetes support window and chart-default/helper images), R498 ties the Compliance accept-reason version claims to the kubeadm pins, and R499 fails floating Argo CD `targetRevision`s (`*`, ranges, `HEAD`, `latest`, branch names) and unpinned `helm`/`kubectl apply -f` install sources. Design and owner decisions: `docs/common/platform-bom-design.md`, `docs/common/version-manifest.md`. Generation of a release BOM is not part of this change.
- **Pin the CNCF conformance inputs and add a submission assembler (R496, #453; #1088):** `scripts/test/conformance/pinned-versions.env` pins Kubernetes v1.38.0, Sonobuoy v0.57.6 (SHA256 per platform), the `registry.k8s.io/conformance:v1.38.0` image by digest and 467 conformance tests; R496 fails a Kubernetes default bump that leaves the pin behind. `run-conformance.sh run` is the submission run (refuses unless the server reports exactly the pinned version and Kyverno is absent), `rehearse` is the e2e-only full run, `dry-run` lists the selected conformance tests (`E2E_DRYRUN=true`) without running them, and `submission --tarball <file>` assembles and verifies a local submission directory. Static work only: no conformance run was executed and nothing was submitted to cncf/k8s-conformance.
- **Security wave 1 and image digest drift (#1091, #1073, #1079):** skopeo moved to the immutable tag `quay.io/skopeo/stable:v1.25.1-immutable` pinned by digest (the mutable `v1.25.1` was re-pushed and its digest returned MANIFEST_UNKNOWN) and is a frozen `manifest-pin` (R461, R322) so an upstream re-push warns instead of failing the weekly Image Digest Drift gate; `alpine/git` v2.54.0 -> v2.56.1 (portal build helper); `alpine/k8s` 1.31.4 -> 1.37.4 (ghost-pod-reaper, Velero chart kubectl image, `08-4-storage.sh`, CIS recorder); portal pnpm overrides for `cross-spawn` and `ws`; the orphaned `seaweedfs:4.40` image is removed and `curlimages/curl` is bumped to 8.24.0; findings without an upstream fix are recorded in `docs/common/security-review-2026-12-18.md`. The 2026-12-14 digest drift (keycloak 26.8.2, keycloak-operator 26.8.2, skopeo, `image-digests.tsv` header) is cleared (#1073).
- **OSS upgrade wave since v1.5.0 (#1021, #1022, #1025, #1026, #1031-#1033, #1036, #1038, #1041, #1042, #1044-#1046, #1049, #1050, #1063-#1065, #1081-#1086):** Kubernetes v1.35.7 -> v1.38.0 and Kyverno -> v1.20.0 are in their own items. Cilium v1.19.4 -> v1.20.5 (Hubble v1.20.5, CLI v0.20.3), Istio v1.30.1 -> v1.32.1, cert-manager v1.20.2 -> v1.21.3, Gateway API CRDs v1.5.1 -> v1.6.3, MetalLB v0.16.1 -> v0.16.2, kube-vip v1.1.2 -> v1.3.2, csi-driver-nfs 4.13.2 -> 4.13.6, APISIX 3.15.0 -> 3.21.0 (chart 3.1.0; the openid-connect `ssl_verify` cap is lifted with Narwhal CA trust), APISIX Ingress Controller 1.8.0 -> 1.8.4, APISIX etcd 3.5.31 -> 3.5.37, Argo CD v3.4.4 -> v3.6.7, Keycloak and Operator 26.5.7 -> 26.8.3 (CR migrated to `v2beta1`), OpenBao v2.5.4 -> v2.7.3, CloudNative-PG v1.29.1 -> v1.31.0 with PostgreSQL 18.3 -> 18.7, Harbor v2.15.1 -> v2.16.0 (official multi-arch images), Gitea v1.26.2 -> v28.4.0 (upstream renumbered), Velero v1.18.1 -> v1.19.0 (AWS plugin v1.15.0, velero-ui v0.12.0), SeaweedFS v4.34 -> v4.58, Valkey 8 -> 9.2.2 (portal cache, argocd-redis, OpenBao snapshot job), kube-prometheus-stack chart 86.2.3 -> 96.4.0 (Grafana 12 -> 13), Loki v3.7.3 -> v3.7.11 (chart 22.2.0), Tempo v2.9.0 -> v3.1.2 (the vParquet2 pin is lifted), Grafana Alloy v1.17.0 -> v1.23.0 (alloy-operator 0.11.0), trivy-operator 0.37.0 with Trivy 0.77.0, kube-bench v0.17.0, Falco v0.45.2, Chaos Mesh v2.8.10, nfs-quota-agent v0.6.0, metrics-server v0.9.1, Helm v4.3.3 and yq v4.55.1. Exact pins and per-component notes are in `VERSIONS.md`.
- **Fixes found while upgrading (#1030, #1047, #1048, #1052, #1053, #1057, #1059, #1060, #1061, #1068):** `reconcile-cilium-hardening.sh --apply` refuses a Cilium minor upgrade without the operator's preflight attestation and `upgradeCompatibility` (D-1023-MINOR-GUARD); the node `yq` moved to v4.54.3 (now v4.55.1) so the csi-nfs post-renderer parses, and `03-k8s-install.sh` derives the apt repository minor from `K8S_PATCH_VERSION` instead of a stale 1.35 fallback; Velero 1.19 gets `get, list` on nodes and a namespaced `configmaps` `deletecollection` Role for DataUploadResult cleanup (D-VELERO-RBAC-119), and the Velero CRDs carry `Prune=false,Delete=false`; SeaweedFS keeps the new S3 Lance listener off with `s3.lancePort: 0` (D-SWFS-LANCE-OFF); the unused frr-k8s and frr images are dropped from the airgap list and licence table; `upgrade-k8s.sh` counts unreachable nodes before calling an unfinished run stale; the Compliance accept reasons, acceptance rule owners and expected system images no longer cite 1.35-era kubeadm values; the Tempo checks use a Go-valid `GOMEMLIMIT` parser. R226 and R235 classify webhook templates by repository-relative path (#1029, #1037) and the live `verify-cluster.sh` kcadm uses a per-run `--config` under `/tmp` for the read-only root filesystem (#1020).
- **Default install is Kubernetes v1.38.0; upgrade path live-verified 2026-12-17, fresh install rehearsed 2026-12-21, see Verification (`K8S_VERSION` 1.38, `K8S_PATCH_VERSION` 1.38.0; owner decision 2026-12-17):** the local single-node `vagrant-narwhal` cluster was upgraded live on 2026-12-17 and now runs v1.38.0, in two `scripts/ops/upgrade-k8s.sh` hops (v1.36.8 -> v1.37.4 -> v1.38.0, etcd 3.6.8 -> 3.7.0 -> 3.7.3; etcd snapshot first; both hops PASS), documented in `docs/common/k8s-upgrade.md`. A conformance run, HA, air-gap and kube-bench were not exercised; the fresh install result is under Verification. The Vagrantfile, `02-init-cluster.sh`, `03-k8s-install.sh`, `versions/*.yaml`, `VERSIONS.md`, the README pair, the airgap list, digest table and kubeadm image table (rows for 1.37 and 1.38) and the generated portal data move to 1.38.0; the compatibility matrix gets declared 1.37 and 1.38 rows (Cilium 1.20.5 is upstream-untested on 1.37/1.38, cert-manager states up to 1.36, Istio 1.32.1 has the open waypoint Gateway controller issue istio/istio#61940). The upgrade gate reads per-exact-version `releaseDates` and `coolingExceptions` from the matrix: v1.38.0 passes the 7-day window through a logged owner exception (D-K8SUP-COOLING-OWNER), every other fresh version still fails closed.
- **Upgrade the local cluster live to Kubernetes v1.36.8 and fix `upgrade-k8s.sh` (#1051; the 1.38.0 default above supersedes it):** `vagrant-narwhal` was upgraded from v1.35.7 with `scripts/ops/upgrade-k8s.sh` (etcd checkpoint, `kubeadm upgrade apply`, post gates, 62/62 Argo CD apps `Synced`/`Healthy`, `test-sso.sh` 143 PASS / 0 FAIL). The airgap list and digest table now carry the v1.36.8 `kube-*` images with `pause:3.10.2`, `etcd:3.6.8-0` and `coredns:v1.14.2`, and the compatibility matrix pins `kubernetes` 1.36.8. The live run also fixed the upgrade script: a state entry whose checkpoint directory exists on no node is reported as stale (still fail-closed), `post_verify_cluster` passes the measured topology (`single` for one control plane and one node) to `verify-cluster.sh`, and `post_apiserver_mirror_pods` polls for a bounded time after the static-pod restart (R471/R471b).
- **Upgrade Kyverno 1.19.2 -> 1.20.0 (chart 3.9.2 -> 3.10.0):** step 2 of 2, enabled by the CEL policy conversion below. 1.20 no longer executes the legacy `kyverno.io` policy kinds, denies creating or updating them (reads and deletes still work; the CRDs are kept) and the chart adds a `pre-install,pre-upgrade` hook Job (`kyverno-check-legacy-policies`, `kyverno-cli check-legacy-policies`) that fails the sync while any `ClusterPolicy`/`Policy`/`CleanupPolicy`/`ClusterCleanupPolicy`/`kyverno.io` `PolicyException` exists, so the live ClusterPolicies must be gone first (the opt-out `upgrade.acknowledgeLegacyPoliciesNotEnforced` is deliberately not set). `kyverno.io/ClusterPolicy` leaves the `AppProject/platform` whitelist (14 kinds) and the Argo CD `ClusterPolicy` ignoreDifferences customization is removed. Images are digest-pinned multi-arch (amd64, arm64, arm, s390x); upstream tests Kubernetes v1.34-v1.37 ([Kyverno releases](https://kyverno.io/docs/installation/releases/)).
- **Convert the Kyverno policies to policies.kyverno.io CEL types before Kyverno 1.20 stops executing ClusterPolicy (R480, D-KYV-CEL):** Kyverno 1.20 no longer evaluates `kyverno.io` ClusterPolicy, Policy, CleanupPolicy or PolicyException, and its chart refuses to install while they exist. The 11 live ClusterPolicies (plus the undeployed `narwhal-portal-job-restrictions`) are now 11 `ValidatingPolicy` (12 with the undeployed one), 2 `MutatingPolicy` and 1 `ImageValidatingPolicy` with the same names, Enforce (`Deny`) / Audit modes, background flags and namespace scopes; the three Enforce policies that inspect ephemeral containers get a `<name>-ephemeral` companion on `pods/ephemeralcontainers` so the main policies keep pod-controller autogen. `scripts/test/fixtures/kyverno/` holds Kyverno CLI fixtures (allowed/denied pods and controllers, seccomp and headlamp mutations, the node guard with a mocked Node, the portal service account, plus an opt-in registry test that verifies a real signed portal image); `check-kyverno-cel-policies.py` runs them (CLI >= 1.19) next to static guards and 23 mutations. The policy Applications no longer need `ignoreDifferences` (the CEL types get no webhook defaults), the AppProject whitelist and the portal ClusterRole gain the new kinds, and the portal reads the CEL policies, their `Kyverno*Policy` report sources and `policies.kyverno.io` PolicyExceptions next to the legacy ones. Known differences are listed in `docs/common/lessons-log.md`.
- **Publish an English version of the APISIX upgrade sequence (documentation only):** `docs/common/apisix-upgrade-sequence.md` is now English, following the repository's `X.md` (English) + `X-ko.md` (Korean) pairing; the previous Korean text moved unchanged to `apisix-upgrade-sequence-ko.md`, the pair is linked with a language switcher, and `docs/README.md` lists both. Tables, versions, commands, paths, links and the PROPOSED/ASSUMPTION markers are unchanged, so inbound links keep working. R241 (`check-upgrade-waves.py`) only checks that the `apisix` `health_gate`/`rollback_ref` path in `docs/common/upgrade-waves.json` exists and does not parse the document's text, so it and `upgrade-waves.json` keep pointing at the English `apisix-upgrade-sequence.md` with no change; its verdict and mutation results are unchanged. The Korean file is not machine-checked, so a change to either document updates both in the same PR.
- **Publish English versions of the compatibility matrix and the test strategy (documentation only):** `docs/common/compatibility-matrix.md` and `docs/common/test-strategy.md` are now English, following the repository's `X.md` (English) + `X-ko.md` (Korean) pairing; the previous Korean text moved unchanged to `compatibility-matrix-ko.md` and `test-strategy-ko.md`, each pair is linked with a language switcher, and `docs/README.md` lists both. Tables, versions, commands, paths and links are unchanged, so inbound links keep working. Because the R229/R238/R469 checkers parse `compatibility-matrix.md` by heading and table header, `check-compatibility-pins.py`, `check-compatibility-matrix.py` and `check-containerd-runtime-baseline.py` now match the English markers (`## Current repository pin inventory`, `Layer / component`, the EOL/EOS table header, the `Other major add-ons` and `Runtime security` row labels, the containerd regression mutation); their verdicts, warnings and mutation counts are unchanged. The Korean files are not machine-checked, so a change to either document updates both in the same PR.
- **Keep Secret values off the kubectl argv: no more `--from-literal` secrets (Refs #1006, R478, D-1006-SECRET-STDIN):** after #1005 fixed `keycloak-user-passwords`, 07-cnpg (DB passwords), 08-2 (Grafana), 08-5 (Harbor admin, DB, shared keys), 11-keycloak (Keycloak DB), 11-3 (every Keycloak client secret, including the APISIX loop), 12-gitea (admin password), 13-2 (the whole `narwhal-portal-secrets`: AUTH_SECRET, Keycloak client secrets, APISIX keys, ingest secret and the optional ArgoCD/OpenBao/K8s tokens), 14-gitops-bootstrap (ArgoCD git token) and `portal/scripts/harbor-kaniko-setup.sh` still passed values as `kubectl create secret ... --from-literal=KEY=VALUE`, visible in host `ps`. `scripts/common/lib.sh` gains `secret_manifest`/`secret_create`/`secret_apply`, which base64 every value into a `data:` manifest (no quoting or YAML injection is possible) and hand it to kubectl on stdin; each call site keeps its namespace, name, keys, labels, create-only-when-absent vs apply semantics (14 keeps its `argocd.argoproj.io/secret-type=repository` label, 13-2 still feeds `lib-preserve-secret-keys.py` the same `data` JSON). The kaniko setup runs on a workstation and applies the same base64 manifest over stdin itself. New R478 rejects any `--from-literal` in `scripts/**/*.sh` and `portal/scripts/*.sh` except 8 public (file, key) pairs with a reason and a staleness check (Corefile, CA bundles, issuer URL, realm, etcd probe marker), pins the helper bodies, stub-runs them with quote/newline/`$`/leading-dash/colon/`=`/empty/unicode/long values (no value on any kubectl/base64/tr argv, manifest decodes to the exact bytes, type/labels/namespace kept, unsafe input refused without echo), requires every caller to source lib.sh and pins every call site's semantics; 70 mutations each for its expected reason. R136/R146/R148 and the portal cost-env seam check follow 13-2's argument form, `docs/common/sso-accounts.md` rotates the dev password over stdin. The same PR also moves every `kubectl patch secret ... -p` that carried base64 secret data (07-cnpg, 11-keycloak, 11-3 and 13-argocd `argocd-secret`, 14 portal Gitea token, `ensure_secret_key`) to lib.sh `secret_patch`, which pipes the patch to `kubectl patch --patch-file /dev/stdin` (kubectl >= 1.24; the pinned kubectl is v1.38.0), keeping each patch type and op; 13-argocd now sources lib.sh after its `--render-install` early exit; R478 also rejects `patch secret -p/--patch`, pins every allowlisted `--from-literal` to its exact argument expression and has 70 mutations; `docs/common/sso-accounts.md` shows the stdin `KC_CLI_PASSWORD` form for kcadm login and set-password. Not done: live cluster run.
- **Keep the Keycloak admin and user passwords off every argv (Refs #1005, R477, D-KC-ADMIN-ARGV):** `11-2-keycloak-config.sh`, `11-3-keycloak-clients.sh`, `13-2-narwhal-portal-bindings.sh` and `verify-cluster.sh` logged kcadm in with `--password` through `kubectl exec` (visible in host `ps` and container `/proc/*/cmdline`), and 11-2 set realm user passwords with `--new-password`. `kc_exec_pw` (stdin -> `KC_CLI_PASSWORD`, introduced in 11-1 by #573) now lives in `scripts/common/lib.sh` and 11-1, 11-2, 11-3 and 13-2 use it for the login (13-2 did not source lib.sh, so it now sources it like the other cluster scripts; R477 stub-runs its login function), 11-2 uses it for `set-password`, and 11-2 creates `keycloak-user-passwords` from a stdin manifest instead of `--from-literal`; `verify-cluster.sh` has the same form as `kcadm_login` because it cannot source lib.sh. New R477 rejects any password flag next to kcadm under `scripts/**/*.sh`, requires the helper on every `config credentials`, pins both helper bodies and stub-runs them (password in neither argv, present in `KC_CLI_PASSWORD`), and rejects 31 mutations for their expected reason; `t2/keycloak.sh` (throwaway docker container) is allowlisted with a reason. Not done: live cluster run; other `--from-literal=` secrets (11-3 client secrets, 13-2 portal secrets, DB passwords) remain, listed as follow-ups.
- **Gate Phase 2 on a Phase 1 completion marker and bound the cilium wait (Refs #1001, R476, D-1001-PHASE1-MARKER, D-1001-CILIUM-WAIT):** `up.sh` started Phase 2 on any Ready node, so when `03-cni-install.sh` timed out on `cilium status --wait` (cold image pull) and Vagrant skipped `04-addons.sh`/`05-nfs-quota-agent.sh`, Phase 2 ran without the `nfs-csi` StorageClass and `07-cnpg.sh` failed 5 times on a Pending PVC. Every node role's Phase 1 chain now starts with `07-phase1-marker.sh clear` and ends with `set` (`/var/lib/narwhal/phase1-complete`); `up.sh` re-provisions a Ready node whose SSH answered but whose marker is absent inside the existing `MAX_ATTEMPTS` loop (an unreachable node blocks Phase 2 but is never provisioned or reloaded; the messages list absent and unreachable nodes separately) and starts Phase 2 only when every node has it, otherwise exits 1 naming the nodes and the marker. The cilium wait is retried up to 5 x 120 s and still fails closed. Clusters built before this change have no marker, so the first `up.sh` re-runs Phase 1 on every node (the cilium wait alone is bounded at about 11 min; the rest of Phase 1 adds to that); that this is safe is inferred from the provisioners' guards and not verified live. R476 runs the gate against a fake `vagrant` and rejects 42 mutations, each for its expected reason.
- **Give kcadm a writable config dir under the read-only Keycloak root filesystem (Refs #1000, R438, R321, D-1000-KCADM-HOME):** #880 set `readOnlyRootFilesystem: true` on the Keycloak container with emptyDirs for `/tmp`, `/opt/keycloak/data` and `/opt/keycloak/lib/quarkus` only, but `kcadm.sh config credentials` writes `HOME/.keycloak/kcadm.config` (`HOME=/opt/keycloak`), so every kcadm login failed with "Failed to create config file" and a fresh install stopped at Phase 2 `11-1-keycloak-admin.sh` ("neither keycloak-admin nor keycloak-initial-admin logs in"). The Keycloak pod template in `11-keycloak.sh` and `keycloak-cr.yaml` now carries a `keycloak-cli` emptyDir (`sizeLimit: 1Mi`) mounted at `/opt/keycloak/.keycloak`; 11-1, 11-2, 11-3, 13-2, `validate-keycloak-clients.sh` and `verify-cluster.sh` all exec into that container, so one mount covers them. R438 requires the mount in both copies (parity, sizeLimit, not read-only) and fails when `readOnlyRootFilesystem` has no writable kcadm dir (39 mutations); `kc_login` in 11-1 now prints kcadm's last error line (password redacted, exit code unchanged) and R321 runs it against a stub kcadm (28 mutations). The GitOps copy is required, not optional: ArgoCD reverts a bootstrap-only mount after Phase 2 (observed live), which also broke `verify-cluster.sh`'s in-container `kcadm()` (it execs into `keycloak-0 -c keycloak`, so the mount fixes it, no `--config` needed). GitOps change only; ArgoCD rolls the Keycloak pod on sync (stateless, state lives in CNPG).
- **Fail the SBOM gate on non-flat or linked bundle content (Refs #953, D27, D-953-FLAT-INVENTORY):** `build_sbom.py` and `verify-sbom-evidence.py --bundle` skipped every `bin/` or `manifests/` entry that was not `is_file()`, so a subdirectory was never inventoried or hashed, and `is_dir()`/`is_file()` follow symlinks, so a symlinked `bin/`, `manifests/`, `charts/` or `apt/` directory, a symlinked `charts/*.tgz` or `apt/*.deb`, or a symlink under `bin/`/`manifests/` was accepted as its target. Both now fail closed on a subdirectory, symlink or special file under `bin/`/`manifests/`, on a symlinked or non-directory `bin`, `manifests`, `charts` or `apt`, and on a symlinked or non-regular `.tgz`/`.deb` (the builder exits 1, the verifier names the path); the layout is flat by contract, so there is no recursive inventory. Flat bundles are unchanged. `FlatInventoryLayoutTests` runs the real builder and verifier and fails when either guard is removed.
- **Reject a linked `apt/copyright` directory and `manifest.txt` in the SBOM gate (Refs #953, D27, D-953-FLAT-INVENTORY):** `build_sbom.py` read deb license evidence through an `apt/copyright` directory that was itself a symlink, and both it and `verify-sbom-evidence.py --bundle` accepted a symlinked `manifest.txt`; the verifier also never looked at `apt/copyright`. The builder now fails on a symlinked or non-directory `apt/copyright` (when debs exist) and on a symlinked or non-regular `manifest.txt`; the verifier fails on the same two, checking `apt/copyright` whenever `apt/` exists; `.copyright-link` text files and clean bundles are unchanged (SBOM outputs byte-identical). `CopyrightAndManifestLinkTests` runs the real builder and verifier. The D27 and lessons-log text about what the verifier already rejected is corrected (it also rejected a symlinked `images.digests.json`).
- **Add a positive manifests/ fixture to the SBOM gate tests (Refs #953):** the verifier's disk walk over `manifests/` was already exercised by `test_artifact_added_after_the_sbom_was_written_is_rejected` (a real `manifests/late.yaml`), but no test ran the builder path (`build_sbom.py`'s `file_components(bundle, "manifests", "file")`), the per-file sha256 and purl, or the reverse SBOM-to-disk check against a real manifests file. `ManifestsInventoryTests` in `scripts/airgap/tests/test_sbom_bundle_licenses.py` bundles a real `manifests/` file and asserts the generated component (type `file`, version `unversioned`, `pkg:generic` purl with `subdir=manifests` and the SHA-256, matching hash), that the verifier passes, and that it fails when the file changes, is dropped from the SBOM or is deleted after generation. Test-only; no gate behaviour changed, so manifest coverage was already correct. Removing the manifests inventory line from `build_sbom.py` makes 3 of the 4 tests fail.
- **Surface the kubelet `seccompDefault` gap in the live verifier (#144 detection slice, R388, R469, D-144-SECCOMP-DETECT-ONLY):** `verify-cluster.sh` `verify_node_file_hardening` now adds `seccompDefault!=true(R469)` to the existing kubelet known-gap WARN (anchored grep allowing a trailing comment, WARN never FAIL, header reworded to "kubelet hardening known gap (CIS 4.2.6/4.2.12/4.2.13, R469 seccompDefault; ...)", pointer to `docs/common/compliance-hardening.md#scan-coverage`); a commented-out or `false` value counts as missing. R388 gains true/true-with-comment/false/missing/commented fixtures and three mutations (40 total). `seccompDefault` is deliberately not enabled: it restarts every kubelet and moves each unprofiled pod to `RuntimeDefault`, so the rollout is an owner decision and the R469 known gap `kubelet-seccompDefault-unset` is unchanged. Refs #144.
- **Take the airgap generator's kubeadm image tags from one table and compare them by full tag (#994, R475, D-994-KUBEADM-TAGS):** `01-generate-image-list.sh` carried its own `etcd:3.5.21-0` and `coredns:v1.12.0` while `images.txt` and `image-digests.tsv` carry `3.6.6-0` and `v1.13.1`, so regenerating the list would have drifted from the bundle; `06-configure-mirrors.sh` and `tests/chaos/stress-target.yaml` still said `pause:3.10`. The generator now reads pause/etcd/coredns from `scripts/airgap/lib/kubeadm-images.tsv` (rows per Kubernetes minor, matched against `K8S_PATCH_VERSION`, exit 1 when the minor has no row, no network call) and both pause references are `3.10.1`. New R475 compares the table, a real offline generator run, `images.txt`, `image-digests.tsv`, the mirror hint and the chaos target by full tag and rejects 33 mutations (exact tag sets in `images.txt` and in the generator's real output, with the apisix-etcd pin read from `apisix-infra.yaml`); the generator also rejects a missing, duplicate, extra or malformed table row, strips CRLF, and no longer falls back to `1.35.4` when `K8S_PATCH_VERSION` is unreadable; R469 now reads the table for its pause comparison. Bumping the Kubernetes minor needs a table row, checked against `kubeadm config images list`.
- **Pin the containerd sandbox (pause) image on 2.x and compare the full tag (#976, R469, D-976-PAUSE-SOURCE, D-976-SANDBOX-PATCH):** `02-containerd.sh` patched `sandbox_image`, a containerd 1.x key, so on containerd 2.x (Ubuntu 24.04 2.2.1, 26.04 2.2.2) the sed matched nothing and the pause image was containerd's own default, while the literal said `3.10` against kubeadm 1.35 `PauseVersion` and the airgap bundle `3.10.1`. The script now sets one `PAUSE_IMAGE` (`registry.k8s.io/pause:3.10.1`) through a python patch scoped to `pinned_images.sandbox` (2.x) or `sandbox_image` (1.x), re-reads the result and exits 1 when neither key exists or the value does not stick; `01-generate-image-list.sh` and the portal's recommended `sandbox_image` value follow. R469 drops the `sandbox-image-sed-1x-only` known gap, compares full tags (major.minor hid `3.10` vs `3.10.1`) and runs the patch on 2.x, 1.x and a no-table fixture (33 mutations). Existing nodes keep their config until `02-containerd.sh` is re-run; their effective value was already `3.10.1`. Refs #976.
- **Pin the R474 team rule and the tenant generator render (#991, R474):** `--mutation-verify` now rejects 50 mutations (was 48 when #145 merged; that entry's historical number is unchanged): a team directory and label both `-x`, and an unquoted YAML-bool `narwhal.io/team: true`, are rejected for the team-rule reason. The render regexes for `tenantManifest()`/`tenantPath()` are bounded to the function body, so a `tenantPath` that stops returning a template literal fails with a `tenantPath`-specific message instead of capturing the next function's template.
- **Gate tenant files against cluster-scoped privilege (#145, R474, D-145-TENANT-CONTRACT):** the `tenants` Application syncs `gitops/resources/tenants/**` under AppProject `platform`, whose whitelist includes `ClusterRole`/`ClusterRoleBinding`/`Namespace`/webhook configurations, so only human PR review stopped a tenant file from creating cluster-scoped privilege. New `scripts/test/lib/check-tenant-namespace-contract.py` renders the portal generator (generator drift fails the gate loudly; the contract itself is pinned in the checker) (`tenantManifest()`/`tenantPath()` in `portal/src/lib/gitea.ts`, `dev-` prefix in `portal/src/app/api/namespaces/route.ts`) and validates every multi-doc file under `tenants/**` against it: only `Namespace`, `RoleBinding`, `ResourceQuota` (the three kinds the portal emits; `LimitRange`/`NetworkPolicy` are rejected until it emits them), exactly one `dev-*` Namespace named like the file, every other object in it, path team equal to the `narwhal.io/team` label, a single `developer-workload-admin` RoleBinding to exactly Group `oidc:<team>`, a ResourceQuota, exact `apiVersion` per kind, Namespace labels only the generator's plus `narwhal.io/otlp-ingest` and PSA enforce `baseline`/`restricted`, no duplicate YAML keys, no extra fields or non-`sync-wave` annotations, no namespace that is duplicated or on the best-effort reserved list (derived from `kind: Namespace` in `gitops/resources` and every narwhal-apps destination, plus `kube-*`/`default`/`cilium-secrets`/`nfs-quota-agent`; the `dev-` prefix is the guarantee), no stray `.yml`/`.json`, root files or symlinks, and the tenants Application's `path`/`recurse` must still be what the gate scans. The directory holds only `README.md` today, so the generator output is the fixture; `--mutation-verify` rejects 48 mutations for their specific reason. `gitops/resources/tenants/README.md` documents the contract. Not done: moving the Application to the `tenants` AppProject (a privilege change, owner decision); runtime isolation conformance (#145 stays open).
- **Add admission webhook failure, fail-open and latency alerts (#143, R473, D-143-WEBHOOK-ALERTS, D-143-ERROR-TYPE, D-143-FIRST-SAMPLE, D-143-LATENCY-BOUND):** nothing in `gitops/` or `scripts/` used `apiserver_admission_webhook_*`, so an unreachable `failurePolicy: Fail` webhook (blocked writes) or a skipped `Ignore` webhook (policy not enforced) raised no alert. New PrometheusRule group `admission-webhooks`: `AdmissionWebhookCallFailing` (warning, 3+ rejections with `error_type` `calling_webhook_error`/`apiserver_internal_error` in 10m, for 5m; only `calling_webhook_error` implies a Fail webhook), `AdmissionWebhookUnavailable` (critical, those failures over 50% of `apiserver_admission_webhook_request_total` for 10m), `AdmissionWebhookFailOpen` (warning, `fail_open_count` increased in 10m, or a per-apiserver series has no value before the 10m window or is below it (`last_over_time([1h] offset 10m)`), because a counter series is created by its first increment which `increase()` misses; compared per instance so HA apiservers do not mask each other, and a scrape gap or stale marker under 1h does not make old series look new; cost: one false fire after a gap over about 70m, and a missed event when after a counter reset the new value is not below the previous one and the restart is older than 10m) and `AdmissionWebhookLatencyHigh` (warning, p99 above 2.5s for 10m with a 0.02 req/s guard (live Kyverno Fail webhooks run 0.04-0.08 req/s); 2.5s is the largest `admission_duration_seconds` bucket bound under the shortest 5s webhook timeout, 4s has no bucket). Policy denials are `error_type="no_error"` (live: Kyverno `validate.kyverno.svc-fail` CREATE 400) and are not counted; Ignore-policy call failures reach only `fail_open_count`. Every alert links the new section 7 of `docs/common/admission-webhook-continuity.md` (name lookup, backend endpoints, R235 namespaceSelector self-lock, `failurePolicy` change only as an owner-approved emergency action). R473 (`check-admission-webhook-alerts.py`) pins names, exact expr, for, severity and runbook, runs 20 promtool cases (FailOpen ones at the real 30s scrape interval: first fail-open, HA second apiserver, 2m/8m/20m scrape gaps, apiserver restart) and rejects 42 static mutations plus 8 semantic rule mutations run through promtool, each for its specific reason. Series and labels were read live on vagrant-narwhal (Kubernetes v1.35.7); the four expressions evaluate empty there; thresholds are initial values and nothing was fault-injected. Refs #143, which stays open.
- **Reject CI downloads that bypass the registered checksum pins (#987, R445, D-DOWNLOAD-ALLOWLIST; refs #164):** the strict workflow scan of `check-ci-tool-cooling.py` now requires every external fetch in `.github/workflows/**` and `.github/actions/**` (`curl`, `wget`, `Invoke-WebRequest`/`iwr`, `gh api`, `gh release download`, anything piped into a shell) to be either a registered `CI_BINARIES` download (`curl -o <file> <single URL>` in the same step, before the `sha256sum -c` of that very file) or an entry of `CI_FETCH_ALLOWLIST` (workflow, whole-command regex, mandatory non-empty reason; an empty reason fails even when unused). The shipped allowlist holds only what exists: the portal smoke-test `http://localhost:3000/api/health/{live,ready}` status probes (`portal-build-check.yml`, `portal-docker-publish.yml`) and the `release.yml` `gh api` release tag list; the four registered pins in `lint.yml` and `crane` pass unchanged, no workflow was edited. A verified file written after its `sha256sum -c` in the same step (`>`/`>>`, `tee`, `cp`/`mv`/`install`/`ln` destination, `-o`/`-O`/`--output`, `dd of=`, `sed -i`) fails, also when the writing fetch is allowlisted. The base tree is still parsed non-strict, so an old bypass never blocks a repairing PR. R445 now rejects 54 mutations (was 43). Limits: only those command words are recognised (`git clone`, python/node HTTP, commands or output paths held in variables and overwrites of the installed copy are not seen); allowlist reasons cite line numbers as of this change.
- **Extend the CI cooling gate to manually pinned CI binaries (#164, R445, D-BINARY-TABLE, D-GH-FAILCLOSED):** `check-ci-tool-cooling.py` now parses the `*_VERSION`/`*_SHA256` env pins of shellcheck, helm, yq, kubeconform and crane, treats a changed pin as a delta against the base ref and requires the GitHub release `published_at` of the new tag to be at least 7 days old (`github-release` ecosystem, `GITHUB_TOKEN` read-only). A single `CI_BINARIES` table maps each tool to its upstream repo and tag format; an unregistered `*_SHA256` pin, a missing or duplicated variable, a tag format mismatch, a lookup error or a rate limit fails closed. The download URL must use `${*_VERSION}` and the table's repo/host (literal-version or fork URLs fail, D-BINARY-URL-BIND), and the pinned sha256 of a changed GitHub-hosted tool must equal the release asset `digest` (missing digest fails, D-ASSET-DIGEST; helm is cooled only because get.helm.sh has no GitHub asset digest; a COOLING_EXCEPTIONS entry waives only the age, never this digest check). Unregistered `sha256sum -c` lines, 64-hex literals and `releases/latest` downloads in `.github/workflows/**` and `.github/actions/**`, prereleases and any API transport error fail closed. Cooling ages a version; it does not prove it benign.
- **Extend the cluster lifecycle ADR for issue #14 (documentation only):** `docs/common/cluster-lifecycle-adr.md` gains a Bare Metal / VM / HCI provider requirements table (CAPI provider names only as listed on cluster-api.sigs.k8s.io, checked 2026-12-09; capabilities marked unresearched), a PROPOSED provider-independent adapter contract schema, a backward-compatibility clause pinned to existing R342/R344/R17/R31/R290/R292, extra operating-cost comparison and an issue #14 acceptance-criteria map. The adopted decision (no CAPI now, keep `PROVIDER` branching with OpenTofu/Vagrant) is unchanged; no PoC, migration plan or implementation is claimed.
- **Delete the never-applied CNPG `narwhal-db-daily` manifest and guard against unowned backup schedules (#983, D-983-SCHEDULE-SOURCE, D-983-BACKUP-OWNER):** `gitops/resources/cnpg-backup.yaml` declared a ScheduledBackup that no Application or bootstrap step applied (live schedule: `narwhal-db-backup` from `07-cnpg.sh`), while the ownership check's exclusion reason, the storage-protection check and docs claimed otherwise. The file is removed; the storage-protection check and docs now pin the `07-cnpg.sh` `narwhal-db-backup` schedule (6-field cron `0 0 2 * * *`, cluster `narwhal-db`), and `check-gitops-resource-ownership.py` fails if a `ScheduledBackup`/`Backup` manifest is listed in `EXCLUSIONS` (new mutation cases for trailing-comment and `kind: List` bypasses; the storage-protection check also fails on any `gitops/` ScheduledBackup for `narwhal-db`; the `narwhal-db.yaml` exclusion reason now names its real applier). No live change; moving the schedule under Argo ownership stays a follow-up. Refs #10.
- **Add CNPG base-backup freshness alerts (#10, R326, D-10-CNPG-BACKUP-FRESHNESS):** `CNPGBackupStale` (critical, 15m) fires when the last available barman base backup is older than 26h, never succeeded once the oldest instance pod is over 26h old, or the backup metric is missing while the collector is up; `CNPGBackupFailed` (warning, 5m) fires when the last failed backup is newer than the last success. The database recovery path (pgdata is excluded from Velero) was previously silent when ScheduledBackup stopped or failed. Response steps are in a new `docs/common/database.md` section; R326 pins the expressions with 34 promtool cases and 40 mutations. Not fault-injected live.
- **Tier the certificate expiry alerts and make them able to fire (#107, R472, D-107-TIERS, D-107-SCRAPE, D-107-ABSENT, D-107-CP-EARLY, D-107-CP-GAP):** the single `CertificateExpiringSoon` (7d, info) read `certmanager_*` metrics that nothing scraped (the cert-manager chart's `servicemonitor.enabled` defaults to false; live `up{job=~".*cert-manager.*"}` and `count(certmanager_certificate_expiration_timestamp_seconds)` were empty), so it could never fire. `cert-manager.yaml` now enables the ServiceMonitor with `release=prometheus-stack` and `honorLabels: true` (so the certificate's `namespace` label is not overwritten with `platform-system`), the alert is replaced by `CertificateExpiry30d` (info) / `14d` (warning) / `7d` (warning) / `1d` (critical) in bounded ranges so one certificate fires only its current tier (an expired one stays in 1d), `CertManagerMetricsAbsent` fires when the series disappears, and `CertificateNotReady` plus all tiers link the new `docs/runbooks/cluster-pki-expiry.md` (R468 baseline minus 2: 23 -> 21 on top of #120). Because leaf certificates renew 30d before expiry (renewBefore 720h; the root CA `narwhal-root-ca` is 87600h/8760h), the 30d tier is a renewal-failure signal. New group `control-plane-certs` adds 30d/14d tiers on the kubelet client and server TTL gauges, bounded at 7d where the existing kube-prometheus-stack rules take over; the API server client-cert histogram (buckets 7d/30d/90d) and the API server serving, etcd, front-proxy and CA certificates have no usable metric and are recorded as gaps (`kubeadm certs check-expiration` in the runbook). R472 pins the names, exact expr, severity, for, runbook links and ServiceMonitor, runs 20 promtool cases and rejects 41 mutations for their specific reason. Live scrape is unverified until ArgoCD syncs.
- **Add CoreDNS SLI alerts for SERVFAIL ratio, p99 latency and all-upstreams-down (#120, R470, D-120-COREDNS-SLI, D-120-RUNBOOK):** new PrometheusRule group `coredns-slo` in `prometheus-alerts.yaml`: `CoreDNSServFailRatioHigh` (SERVFAIL share of `coredns_dns_responses_total` above 5% for 10m, warning; NXDOMAIN is excluded because ndots makes it about half of normal traffic (about 45%, measured 2026-12-08)), `CoreDNSRequestLatencyP99High` (replica-summed p99 above 0.256, a histogram bucket bound, for 10m, warning; one slow pod can be diluted) and `CoreDNSForwardUpstreamsDown` (`increase(coredns_forward_healthcheck_broken_total[10m]) > 0`, warning, no `for` because it is an event counter and `increase()` absorbs pod-restart resets; D-120-FORWARD-WARN: the counter has no labels and is shared by the hairpin-zone dnsmasq and the `.:53` upstream forward blocks, and without `failfast_all_unhealthy_upstreams` queries keep flowing, so on 2026-12-07 23:21 UTC it rose on both pods with zero SERVFAIL increase; the runbook narrows the failing upstream by `to` label and judges impact together with `CoreDNSServFailRatioHigh`). The two ratio/latency alerts only evaluate above 0.1 req/s (live rate is about 3 req/s). All three and `CoreDNSDown` link the new `### CoreDNS SLI alert 대응` section in `docs/common/troubleshooting.md` (annotation only on `CoreDNSDown`), so R468 BASELINE shrinks from 24 to 23 and `MAX_BASELINE` is 23. `scripts/test/lib/check-coredns-slo-alerts.py` (R470, 32 mutations) pins group, names, exact expr, for, severity, runbook and registration, rejects the nonexistent `coredns_forward_responses_total`/`coredns_forward_requests_total`, and runs 17 promtool cases including the 5% and 256ms boundaries, `for` pending, p99 vs p50 and counter reset vs delta when promtool exists (CI has none). The 5% and 256ms thresholds are initial values without repo evidence (normal: SERVFAIL about 0, p99 about 0.4ms); the three expressions were run read-only against live Prometheus (valid, empty) but no fault was injected and the procedures are not live-verified. Per-upstream `coredns_proxy_healthcheck_failures_total` is out of scope (flapping noise). Refs #120, which stays open.
- **Add a static containerd runtime baseline (#70, R469, D-70-RUNTIME-BASELINE, D-70-SECCOMP-RATCHET):** `scripts/test/lib/check-containerd-runtime-baseline.py` runs the `02-containerd.sh` sed and python patches against 1.x and 2.x config fixtures and requires `SystemdCgroup = true` on the runc options table, a single `/etc/containerd/certs.d` `config_path` (colon form normalised), kubelet `cgroupDriver: systemd`, a pause tag matching the airgap bundle at major.minor, an empty `CONTAINERD_VERSION` default (no 1.7 pin) and `VERSIONS.md`/compatibility-matrix rows that no longer claim a 1.7 pin (both corrected). Open gaps (kubelet `seccompDefault` unset; `sandbox_image` is a 1.x key so the sed is a no-op on containerd 2.x) are pinned in `KNOWN_GAPS` and must be deleted when closed. Static only: fixtures follow the containerd docs, not captured binary output; no node setting changed; runc pin and CVE floor need a policy decision. Documented in `docs/common/container-runtime-baseline.md`. Refs #70.
- **Add per-component support status and EOL data to the compatibility matrix (#26, R238, D-26-SUPPORT-POLICY, D-26-DECLARED-STATUS):** `compatibility-matrix.json` (`schemaVersion` 2; the #47 analyzer and `upgrade-bundle-check.py` never read it) gains `supportPolicy`: for Kubernetes, Istio, Cilium and csi-driver-nfs, each relevant minor has a declared status (`supported`/`maintenance`/`deprecated`/`unsupported`/`unknown`), an EOL date only where the official source publishes one (otherwise `null`), and a recommendation (`stay`, `upgrade-to:<minor>`, `no-upstream-policy`), with the source URL and `checkedAt` per component, mirrored in a new EOL/EOS table in `compatibility-matrix.md`. R238 fails on contradictions with `asOf` (pin unsupported or missing, EOL passed but still supported, unsupported before EOL without a reason, missing source or checkedAt, `supportedRows` Kubernetes minor or component min/max boundary minor without a policy, component pin outside its Kubernetes row, `upgrade-to` target missing, not supported/maintenance, or not strictly newer (same minor included), JSON/Markdown mismatch) and only warns (rc 0) when a pin's EOL is within 30 days of `--now` (EOL day included; later is "passed"), when `checkedAt` is over 90 days old, when a supported release has no EOL date, when a pin's status is unknown, when a supported release reached `maintenanceFrom`, or when a pin's `upgrade-to` target is outside its Kubernetes row range, so CI never breaks by date alone. Kubernetes 1.33/1.34 stay in `supportedRows` (R467 unchanged) and are marked `unsupported`. Current warning: Istio 1.30 (pinned 1.30.1) is expected to reach EOL 2026-12-16; the recorded recommendation is `upgrade-to:1.31`, recorded only (the upgrade is separate work and needs the air-gap mirror first). Cilium has no per-minor EOL dates and csi-driver-nfs publishes no support policy, so those stay `null`/`unknown`. `--mutation-verify` now checks that each temp copy is clean before mutating and adds 23 policy mutations (including the EOL/EOS table and an upgrade-target/boundary set: EOL equal to `asOf`, absent/unsupported/older upgrade targets, `http://` source, `supportedRows` minors missing from the policy), 10 WARN-path cases plus 4 no-WARN window checks and 1 row-max boundary check (exactly 30 days before EOL, passed EOL, null EOL, unknown pin status, recommendation outside the `supportedRows` range, `maintenanceFrom` reached while supported, stale `checkedAt`), and 2 main-input mutations whose rejection reason is checked. Every mutation fails if it changed nothing. Refs #26, which stays open.
- **Add gated Kubernetes upgrade script with machine-readable report ConfigMap (#977, R471/R471b, D-K8SUP-NOCONTROLLER/ONE-MINOR/COOLING/IMAGES/REPORT/DEPRECATED/SINGLE/KUBE-BENCH/ROLLBACK):** replace the manual kubeadm command block in `docs/vagrant/operations.md` (keeping the OIDC persistence rationale) with `scripts/ops/upgrade-k8s.sh` (`scripts/ops/lib/k8s-upgrade-lib.sh`, `scripts/ops/lib/k8s-upgrade-verify.sh`, `scripts/ops/lib/k8s-upgrade-node.sh`, stdlib `scripts/ops/lib/k8s-upgrade.py` + `scripts/ops/lib/k8s-upgrade-state.py`, macOS `/bin/bash` 3.2 compatible) and add `docs/common/k8s-upgrade.md` plus a Wave-0 pointer in `docs/common/upgrade-orchestration.md`. Default `--preflight` is read-only (never modifies `/etc/apt/sources.list.d/` or pulls images) and gates `--apply` fail-closed (`yq`/`python3`/`kubectl` required up front, strict `--target` and node-name validation, `printf '%q'` SSH escaping) on 12 checks: same-minor patch or exact `+1` minor, complete CLI node coverage + kubelet skew (taint-aware `schedulableCount`), `compatibility-matrix.json`, 7-day release cooling (`--release-date YYYY-MM-DD` or matrix `releaseDates`, override with `--skip-cooling [reason]`), deprecated APIs via `kubectl get --raw /metrics` (`apiserver_requested_deprecated_apis`), package availability (`pkgs.k8s.io` or `AIRGAP=1` bundle APT), read-only control-plane image availability (stderr isolated from `kubeadm config images list`, filtered by image-ref regex; `crictl inspecti` or mirror/registry HTTP HEAD; apply-time pull with upgraded kubeadm is authoritative), exact 7 `oidc-*` `kubeadm-config` extraArgs (`v1beta4`/`v1beta3`) plus `/etc/kubernetes/pki/oidc-ca.crt` on every control plane, live-vs-persisted hardening flags (`control-plane-flags.py` / `apiserver-admission.py`), etcd snapshot free space, no Velero backup stuck `InProgress`, and single-CP `--accept-downtime`. `--apply` acquires a `mkdir`-based `state.json.lock`, checkpoints etcd + per-node manifests/patches (content vs `.absent` markers) + kubelet `config.yaml`/`instance-config.yaml` + APT sources/keyring + `kubeadm-config` + package versions, checks taint-aware drain eligibility per node (`kubectl drain --timeout` without `--request-timeout=15s`, skipping drain when zero other schedulable nodes remain), passes `--patches /etc/kubernetes/patches` and pulls images before `upgrade apply`, verifies `kube-apiserver` PID change before `/readyz` when manifests change, tracks cluster-keyed per-node sub-step state (`drain`/`packages`/`kubeadm`/`kubelet`/`uncordon`/`ready`) for `--resume` (verifying live dpkg versions, `serverVersion >= target`, and CP `kube-apiserver` image tag before skipping steps), stops on first failure or `INT`/`TERM` printing rollback (`NARWHAL_UPGRADE_BACKUP_BASE` when non-default) + uncordon hints, and runs `--verify` (`post_kubelet_skew`, `post_server_version`, OIDC manifests, `kubeadm-config`, mirror pod count + image tag `== target`, node versions, `verify-cluster.sh`, optional `--with-kube-bench` with `ttlSecondsAfterFinished` and `--cascade=background` timeout cleanup, optional `--with-conformance`). `--rollback BACKUP_DIR` clears cluster resume state, restores manifests (refusing `etcd.yaml` on minor mismatch or unknown/digest-only minor), patches (content and `.absent`), kubelet `config.yaml`/`instance-config.yaml`, APT sources/keyring before `apt-get update` and previous packages, waits for API `/readyz` (`--timeout`, idempotent re-run hint on timeout) before restoring `kubeadm-config`, and prints—never runs—numbered `etcdutl snapshot restore` flags derived from `etcd.yaml` (printing the snapshot path only on the node where it exists; CoreDNS/`kube-proxy`/`kubelet-config` ConfigMaps are not rolled back automatically). Every phase writes `report.json` (`schemaVersion: "1"`, `<= 512 KiB`, resourceVersion-safe, preserving `lastPreflight`/`lastApply`/`lastVerify`/`lastRollback`) to `kube-system/narwhal-k8s-upgrade-report` (`narwhal.io/upgrade-report=kubernetes`) for Portal (#978) without masking the real exit code. Verified offline with R471 (68 static + 16 behavioural = 84 mutations) and R471b (21-suite stubbed CLI harness); final review fixes: a plain `--apply` over an unfinished checkpointed run is refused (`D-K8SUP-FINISHED`), mutating node actions run under a node-side `flock` detached from ssh (`D-K8SUP-LOCK`), preflight also gates mixed versions, `dpkg --audit`, the hardening unit and `/var/lib/etcd` space, rollback updates state last and prints hints for every touched node; the live runs of this script are recorded in the two Kubernetes upgrade entries above (v1.36.8 and v1.38.0). Refs #977.
- **Check that every Prometheus alert links to a real runbook section (#65, R468, D-65-RUNBOOK-LINT, D-65-RATCHET):** `scripts/test/lib/check-alert-runbook-links.py` requires each alert in `prometheus-alerts.yaml` to carry a `https://github.com/dasomel/narwhal/blob/main/<path>#<anchor>` `runbook_url` whose file exists and whose anchor is a GitHub heading slug of that file (36 mutations rejected or kept accepted, path case and normalization, fences, comments and setext headings covered). Alerts still without a runbook (24 of 39) sit in a baseline that may only shrink: a new alert without a runbook fails, and a baseline alert that already links correctly fails as stale. `AuditLogBodyDropped` and `AuditLogIngestStalled` now point at new response sections in `unified-observability-contract.md`, and `CNPGInstanceNotReady` and `IstioWaypointCertExpiringSoon` carry the operations.md section 14 link as `runbook_url` (annotations only; expressions, `for` and labels unchanged). Limits: github.com links do not open from an air-gapped cluster, and upstream kube-prometheus-stack rules are out of scope. Refs #65.
- **Add a static upgrade impact analysis (#47, R467, D-47-LOCATION, D-47-NO-NEW-META, D-47-GRADE, D-47-VERSION-DELTA):** `scripts/airgap/lib/analyze-upgrade-impact.py` takes a candidate (component, current, target; optional `schemas/upgrade-candidate-1.0.schema.json` file with breaking changes, API changes, storage migration, rollback) and writes deterministic JSON/Markdown evidence: transitive dependency graph and topological order, affected components and namespaces (`unknown` for bootstrap components), compatibility-matrix status, R463 HA class, disruption grade, prerequisites, rollback and the separate `upgradable` and `safe_to_upgrade` verdicts. Missing metadata is `unknown`, never safe; downgrades and no-ops are never upgrades, unparseable versions are never judged safe (`unknown`), and minor skips, major changes and pre-release targets grade at least medium. It reads `upgrade-waves.json` and the matrix only; no new metadata file. R467 runs the tool against mutated graphs and candidates (52 rejected, 11 valid variants accepted) plus istiod (low, safe) and openbao (high) goldens. Static desired-state analysis only: no Helm/CRD diff, bundle linkage or live state. Refs #47, which stays open.
- **Add a CNPG render adapter to the T2 component harness (#50, R464-R466, D-50-T2-CNPG):** `scripts/test/t2-component.sh cnpg --mode render` (`scripts/test/t2/cnpg.sh`) checks the `narwhal-db` Cluster manifest offline with `yq` only (no Helm): one `postgresql.cnpg.io/v1` Cluster, `database/narwhal-db` matching the single well-formed `cnpg-primary-kill` row of `failure-injection-catalog.md` (absent, duplicate or malformed rows fail), `instances: 2`, `bootstrap.initdb` database and owner `narwhal` (D-CNPG-APPDB), requests `250m`/`512Mi` and memory limit `1Gi`, `enablePodMonitor`, the Velero `pgdata` exclude annotation, and the `database` namespace plus `cnpg.io/instanceRole: primary` selector of `tests/chaos/experiments/cnpg-primary-kill.yaml` (that label is added by the operator at runtime, so it is checked only on the Chaos side). Unlike keycloak, `--template` takes a manifest file (default `gitops/resources/narwhal-db.yaml`). `--mode runtime` and `all` exit 2 as not implemented. R464 is the positive run; R465 (CPU request deleted) and R466 (`initdb.database` set back to `authentik`, the D-CNPG-APPDB incident) mutate a temp copy and must fail. Static desired-state check only: no CNPG operator, PostgreSQL, failover or Chaos Mesh run. Refs #50, which stays open.
- **Generalise the static upgrade HA preflight beyond cert-manager (#46, R463, D-46-HA-PREFLIGHT):** `upgrade-waves.json` gains `ha_preflight`; `check-upgrade-ha-preflight.py` enforces replicas >= 2, a PodDisruptionBudget that selects the workload, with percentages rounded up as Kubernetes does, and both allows one disruption and protects a pod, a hostname spread or anti-affinity whose selector selects the workload, a RollingUpdate that can progress (not Recreate; per-workload key paths such as istiod `rollingMaxSurge`) and a boolean HPA flag with a floor of 2 for cert-manager (controller, webhook, cainjector; R79/R80 pilot) and istiod (first R463 enforced; its chart merges `pilot.*` over the top level, so that overlay is judged), pinned in the checker so neither can be allowlisted or have its model declaration weakened, and requires the other 19 of the 21 rolling/ha-failover components to be allowlisted with a reason (openbao and cilium declare `ha-failover` without an HA source, recorded for follow-up). Desired state only; no deployed value changed; 130 mutations rejected and 12 valid variants accepted. Labels and key paths are model declarations, not read from the chart. Live health gates and rolling execution remain open.
- **Run the upgrade-bundle and SBOM-correlation schema checks on the stdlib validator (#953, D26):** `verify-upgrade-bundle.py` and `correlate-sbom-vulnerabilities.py` no longer import `jsonschema`; without it they fell back to a top-level `required` and `schema_version` check, so a host without the package accepted bad nested fields. Both now use `scripts/airgap/lib/mini_jsonschema.py`, which gained `format: date-time` (strict RFC 3339 with an offset, case-insensitive `T`/`Z`; any other `format` fails the gate as an unsupported keyword), so `created_at` and `generated_at` are checked on every host. A schema outside the supported subset is reported as `Schema unusable` and exits 1. Tests run both scripts under `python -S` and fail when the change is reverted; a 6000-case comparison with `jsonschema` 4.25.1 differed only on `date-time` values (stricter here). `verify-upgrade-bundle.py` already required a timezone offset on `created_at`; the new behavior is that a correlation report whose `generated_at` is not an RFC 3339 timestamp is now rejected on every host.
- **Fail fast on an unsupported host OS (#959, R462, D-959-OS-GUARD):** provisioning is apt/.deb only, but nothing checked the OS, so a Rocky, RHEL or Debian host started and then failed partway with an unrelated error. `scripts/common/lib.sh` now holds the one supported-OS definition (`ID=ubuntu`, `VERSION_ID` 24.04 or 26.04) and `require_supported_os`, called before the first host change in `01-prerequisites.sh`, `02-containerd.sh`, `03-k8s-install.sh`, `01-nfs-server.sh` and `10-dnsmasq.sh`. The Kakao path changes nodes over ssh before any of those run, so `preflight_supported_os` (`scripts/cloud/lib-ssh.sh`) pipes the same `lib.sh` definition to every node first and aborts all of them if any fails; `stage-kakao-nodes.sh`, `configure-node-proxy.sh` and `provision-kakao.sh` call it before their first node change. An unsupported OS exits non-zero with the detected `ID`/`VERSION_ID` and the supported list; `NARWHAL_ALLOW_UNSUPPORTED_OS=1` continues with a loud warning and is now forwarded to the nodes (Vagrantfile provisioner env, `provision-kakao.sh` `node_env`). A `NARWHAL_OS_RELEASE_FILE` test hook warns on stderr, and a caller-exported `ID`/`VERSION_ID` can no longer leak into the check. `up.sh` and the air-gap bundle build are not guarded; node scripts that run no apt (`00-kube-vip.sh`, `06-boot-heal-install.sh`, `02-join-*`, `10-worker-dns.sh`, `06-configure-mirrors.sh`) rely on `01-prerequisites.sh` running first. R462 (`check-supported-os-guard.py`, 48 mutations) pins the call order (only set/source/assignments may precede the guard), the Kakao preflight order, the override forwarding, requires every new apt script to be guarded or allowlisted with a reason, and runs the guard in real bash against fake `os-release` files. Not verified: a live node run. Multi-OS support stays out of scope (#299).
- **Close the #53 SBOM gate follow-ups: vendored chart parser edge cases and recorded exception checks (#953, R459, D22):** `vendored_charts()` now decides first-party by path (`gitops/charts/<name>`), runs first-party charts through the same `requirements.yaml`, undeclared-dependency and `charts/*.tgz` checks (only their own name/version is left out of the result) and rejects any `charts/*.tgz` instead of prefix-matching declared names. `verify-sbom-evidence.py --bundle` requires `provenance.unused_package_exceptions` to equal the recomputed list and the evidence schema declares it; `check-license-policy.py` rejects a `package` exception that is not `name@version`. Each fix has a negative test that fails when it is reverted. Out of scope and unchanged: bundle reverse check, promote-time verification, offline policy schema validation, SBOM signing, a real Linux bundle run.
- **Close three carried #953 items: SBOM -> bundle check, offline schema validation, promote note (#953, R459, D23-D25):** `verify-sbom-evidence.py --bundle` now also fails an SBOM component with no matching file (`charts/*.tgz`, `apt/*.deb`, `bin/`, `manifests/`) or `manifest.txt` image, and a purl family a bundle SBOM never lists (D23). New stdlib `scripts/airgap/lib/mini_jsonschema.py` validates the license policy (`load_policy`, against `schemas/license-policy-1.0.schema.json`) and the SBOM evidence the same way with or without `jsonschema` installed; a schema keyword it does not implement fails the gate, and a license on both `allowed` and `forbidden` is rejected (D25). `promote-upgrade-bundle.sh` stays without `--bundle` on purpose: `staged/` holds only the manifest, SBOMs and evidence, never the artifacts, so the artifact comparison stays in `09-verify-bundle-completeness.sh` (D24, documented, no code change). R459 has 14 mutations (was 12). Still out of scope: SBOM signing, a real Linux bundle run, binding a staged SBOM to a bundle tree.
- **Pin kong and valkey to patch tag plus digest so the weekly digest-drift gate stops failing on upstream rebuilds (#955, R461, D-955-PIN):** `image-digest-drift` failed on 11-23, 11-30 and 12-07 because `kong:3.9` and `docker.io/valkey/valkey:8-alpine` are floating tags that were refreshed digest-only (#775, #682) and moved again. Measured with `crane`: even patch tags are rebuilt (`kong:3.9.5` e9b87ddd... created 2026-11-20 became 68befe56... created 2026-12-02; `valkey:8.1.12-alpine` 9971099a... created 2026-11-18 became c3b7a10e... created 2026-12-04, same upstream versions), so a patch tag alone is not enough. The Kubernetes Dashboard Kong (`kong.image.tag: 3.9.5@sha256:...` plus `effectiveSemver`), the portal Valkey, `argocd-redis`, the OpenBao snapshot job and `images.txt` now pin `<patch tag>@<index digest>`, `image-digests.tsv` holds frozen `manifest-pin` rows and `refresh-image-digests.sh` treats them like `portal-pin` rows (existence verified, a moved tag is INFO locally and a `::warning::` on Actions, so upstream security rebuilds are not picked up automatically and the pin is bumped deliberately after reading the warning). New `R461` rejects a floating tag in `images.txt` outside a reasoned allowlist and any disagreement between the manifests, `images.txt` and the table, and runs the refresh script offline against a fake `crane` to prove the frozen-row behaviour (24 mutations). Rollout needs the two digests mirrored on the bastion first (#468). Observed live on the local cluster on 2026-12-20: the kong and valkey images match `scripts/airgap/lib/image-digests.tsv` (kong `3.9.5@sha256:68befe56...`, valkey `9.2.2-alpine@sha256:ae04a502...`; valkey is now 9.2.2-alpine, not the 8.x tag named above).
- **Pin shellcheck in CI to a verified release binary (#164, R460, D-SHELLCHECK-PIN):** `lint.yml` installed shellcheck with an unpinned `apt-get install`, trusting only the APT signature. It now downloads the pinned `v0.11.0` linux.x86_64 release tarball to a file, verifies its sha256 with `sha256sum -c` and only then extracts it, the same shape as the yq and kubeconform installs. v0.11.0 rather than v0.12.0 (published 2026-12-03, inside the seven-day cooling window); v0.11.0 reports no `--severity=warning` findings over `scripts/**/*.sh` (checked on macOS), so no script changed. `scripts/test/lib/check-ci-shellcheck-pin.py` (R460, 19 mutations) fails on any apt/aptitude/dpkg -i/snap install in a workflow (empty `APT_ALLOWLIST`, reason mandatory), on `/usr/bin/shellcheck` use, or on a shellcheck job without the pinned install step ordered download, verify the same file (failure not ignored), extract, then `shellcheck --version` matching the pin. Bump `SHELLCHECK_VERSION` and `SHELLCHECK_SHA256` together. Not verified: a run on a real GitHub runner.
- **Retain audit evidence in Loki and alert on audit pipeline loss (#357, R458, D-357-LOKI-RETENTION, D-357-AUDIT-ALERTS):** Loki had no retention, so nothing was ever deleted. `loki.yaml` and the `08-2-monitoring.sh` bootstrap values (same periods) now enable the compactor (`retention_enabled`, `delete_request_store`: `s3` in GitOps, `filesystem` in the bootstrap PVC release) with a global `retention_period` of 720h (30d; the repo states no log retention policy, so this is a default pending an owner decision) and one `retention_stream` keeping `{job="kube-apiserver-audit"}` for 2160h (90d). **Behaviour change on the first sync:** the compactor deletes every chunk older than 30d (audit: 90d) after `retention_delete_delay` (default 2h), so existing log data past those ages is removed. Audit volume estimate (not measured): about 5000 lines per 15 minutes per control-plane node after the drops, 0.5-1KB each, roughly 50-100MB/day compressed, so 90d is about 5-9GB per control-plane node; SeaweedFS writes to the host `/ssd/object_store` with no quota, so the bound is the host SSD. Prometheus did not scrape alloy-logs at all (no `loki_process_*` or `loki_source_file_*` series), so the k8s-monitoring `extraObjects` add a PodMonitor `alloy-logs` (GitOps and bootstrap identical; the existing NetworkPolicy already allows Prometheus to :12345) that keeps only the two audit-component series. New group `audit-evidence` in `prometheus-alerts.yaml`: `AuditLogBodyDropped` (warning, `loki_process_dropped_lines_total{reason="audit_body"}` increased, which means the audit policy was raised above Metadata and evidence is dropped) and `AuditLogIngestStalled` (critical, for 5m, no lines read from the audit file for 15m or the series is absent). No `AuditLogMalformedDropped`: Alloy has no counter for `drop_malformed`. R458 (`check-audit-retention-alerts.py`, 37 mutations, plus promtool behaviour cases when promtool is installed) pins the retention settings, the alert expressions and the PodMonitor. Review follow-up (D-357-LOKI-MARKERS): the GitOps compactor keeps its delete markers in an emptyDir (`/var/loki/compactor`), so a restart inside the 2h delete delay would forget them; GitOps now sets `compactor.deletion_marker_object_store_prefix: __markers__/` (valid in Loki 3.7.3, pinned by R458), while the bootstrap PVC release keeps markers on its persistent disk and needs none. `AuditLogIngestStalled` only checks lines read from the audit file, not Loki ingestion, and its text now says so. Open: no alert on `loki.write` push failures, and on a multi-control-plane topology `absent()` fires only when every series is gone, so one node's missing series is not alerted. **Rollout order:** the rules (`prometheus-alerts.yaml`) and the PodMonitor (k8s-monitoring) are synced by different ArgoCD apps, so `AuditLogIngestStalled` can fire briefly through `absent()` until Prometheus scrapes alloy-logs the first time; sync k8s-monitoring first, or expect a short alert. **After the Loki sync**, once data older than 30d exists, query `{job="kube-apiserver-audit"}` over a range older than 30d to confirm the per-stream 90d retention while other streams are gone. Observed live on the local cluster on 2026-12-20 (configuration only; ingestion volume not measured): Loki retention is 720h with a 2160h `kube-apiserver-audit` stream, and the PrometheusRules `AuditLogBodyDropped` and `AuditLogIngestStalled` exist. A compactor run that deletes data and a firing alert stay unverified.
- **Allowlist the two measured kube-system lease heartbeat writers (#357, R457, D-357-AUDIT-INGEST):** the first 15 minutes after the #949 rollout (2026-12-06 09:27Z, read-only Loki) cut lease lines from 2069 to 567 per 5000-line sample, and all 567 remaining lines came from two kube-system service accounts the old wildcard used to hide: `system:serviceaccount:kube-system:csi-nfs-controller-sa` (309 lines, `update` in `kube-system`; leases `nfs-csi-k8s-io`, `external-resizer-nfs-csi-k8s-io`, `external-snapshotter-leader-nfs-csi-k8s-io`) and `system:serviceaccount:kube-system:cilium-operator` (258 lines, `update` in `kube-system`; lease `cilium-operator-resource-lock`). Both exact (namespace, user) pairs are now in the update-only allowlist in `k8s-monitoring.yaml` and `08-2-monitoring.sh` (blocks stay identical), with exact names and no wildcard. R457 (55 mutations, was 54) pins both and adds a mutation turning one into a `kube-system` wildcard. Other kube-system service accounts, and any non-update verb, stay recorded. Observed live on the local cluster on 2026-12-20: the Alloy audit pipeline including the lease allowlist is present (configuration only; ingestion volume not measured).
- **Drop only allowlisted lease heartbeats from the audit stream and keep every other lease write (#357, R457, D-357-AUDIT-INGEST):** the `audit_lease_noise` drop is now `verb = update` AND `resource = leases` AND an exact (namespace, username) pair from an allowlist, one `stage.drop` over the joined source `audit_verb,audit_resource,audit_ns,audit_user` with an anchored RE2 alternation (`^update;leases;(?:...)$`). The former `serviceaccount:kube-system:.+` wildcard is gone (a compromised kube-system service account could have tampered with leases unrecorded) and no kube-system service account is on the list; the hourly measurement could not show any, because the old wildcard dropped their lines before Loki, so kube-system service accounts such as `cilium-operator` (lease `cilium-operator-resource-lock`) were then recorded and measured; the entry above adds `cilium-operator` and `csi-nfs-controller-sa` by exact name. Allowlist: `system:node:*` in `kube-node-lease`; `kube-controller-manager`, `kube-scheduler` and `system:apiserver` in `kube-system`; the Kyverno admission/reports/cleanup/background controllers, `cnpg-cloudnative-pg`, `kubelet-csr-approver` and `apisix-ingress-controller` in `platform-system`; `cert-manager` and `cert-manager-cainjector` (platform-system service accounts) writing in `kube-system`; `k8s-monitoring-alloy-operator` in `monitoring`; `chaos-controller-manager` in `chaos-testing`; `istiod` in `istio-system`. kube-vip renews `kube-system/plndr-cp-lock` as `kubernetes-admin`, so a second stage also pins `objectRef.name` (`audit_name`); a `kubernetes-admin` write to any other lease stays recorded. Recorded and never dropped: create, delete and patch, any human (except an `update` of `kube-system/plndr-cp-lock` made with `admin.conf`, which shares the kube-vip identity), any unknown or wildcard-matching service account, and a known account writing in another namespace. Cost: a new controller's lease updates reach Loki (about 5000 update lines per hour before this change) until its pair is added to both the GitOps and bootstrap blocks. R457 (54 mutations, was 43) pins the update-only rule, the exact allowlist, and the absence of a wildcard in a service-account part, with mutations for a wildcard service account, a dropped verb condition and a dropped namespace pin. Observed live on the local cluster on 2026-12-20: the Alloy audit pipeline including the lease allowlist is present (configuration only; ingestion volume not measured).
- **Ship the kube-apiserver audit log to Loki as Kubernetes audit evidence (#357, R457, D-357-AUDIT-INGEST):** `collectors.alloy-logs.extraConfig` (GitOps `k8s-monitoring.yaml` and the `08-2-monitoring.sh` bootstrap values, identical) adds `local.file_match` + `loki.source.file` + `loki.process` for `/var/log/kubernetes/audit/audit.log` (the apiserver `--audit-log-path`), shipped as `{job="kube-apiserver-audit"}`; the stream also carries `filename`, a constant `node` label (`sys.env("HOSTNAME")` = the node name, the same source the chart's own pod-log discovery uses for `spec.nodeName`; one value per control-plane node, so a line names the apiserver that wrote it) and the constant cluster external labels (user, verb and object are never labels). The path is already inside the DaemonSet's read-only `/var/log` hostPath, so no new mount or Kyverno exception is needed; the file exists on control-plane nodes only, so worker pods ship nothing. The audit policy stays Metadata-only, and `stage.json` extracts the top-level `requestObject`/`responseObject` keys and a `stage.drop` on the extracted value removes the whole line before Loki (`audit_body`, fail closed; a nested key such as an impersonation user-extra named `requestObject` cannot hide a line), `stage.json` sets `drop_malformed = true` (Alloy v1.17.0) so a non-JSON line cannot skip those drops, and only lease updates by allowlisted heartbeat writers are dropped as `audit_lease_noise` (see the lease-writer allowlist entry below). `scripts/test/lib/check-audit-log-pipeline.py` (R457, now 55 mutations) pins path equality, the read-only DaemonSet mount, the fixed label set, the Metadata-only policy in init and join, the body drop, GitOps/bootstrap parity and the portal selector. Portal route and reader are in `portal/CHANGELOG.md`. Known gap: lines written while an alloy-logs pod is recreated are lost (positions live in an emptyDir and the pipeline uses `tail_from_end`); Loki retention and the drop/ingest alerts are in the entry above (R458). Observed live on the local cluster on 2026-12-20 (configuration only; ingestion volume not measured): the apiserver has `--audit-policy-file` and `--audit-log-path`, and Alloy carries this audit pipeline. Still open in #357 is live proof (alloy-logs on the control-plane node reads the file as root with capabilities dropped; Loki ingests the stream and the Loki retention covers the evidence window).
- **Mount the portal provider credentials as files so they rotate without a restart (#382, R456):** `narwhal-portal-k8s.yaml` mounts `narwhal-portal-secrets` read-only at `/var/run/secrets/narwhal-portal/providers` (no subPath, six provider keys, `optional: true`, `defaultMode 0440`) and sets `KEYCLOAK_ADMIN_CLIENT_ID_FILE`, `KEYCLOAK_ADMIN_CLIENT_SECRET_FILE`, `GITEA_TOKEN_FILE`, `ARGOCD_TOKEN_FILE`, `APISIX_API_KEY_FILE` and `APISIX_API_KEY_READONLY_FILE`; `envFrom` is kept so an older portal image keeps working. Rollout order: merge, portal image release (pin bump), ArgoCD sync. `scripts/test/lib/check-portal-provider-cred-files.py` (R456, 16 mutations) pins the wiring. Portal code and tests are listed in `portal/CHANGELOG.md`. Observed live on the local cluster on 2026-12-20: the mount is live (the `narwhal-portal` Deployment, still `ghcr.io/dasomel/narwhal-portal:1.1.43`, mounts `narwhal-portal-secrets` read-only at `/var/run/secrets/narwhal-portal/providers`, no subPath, six keys, `defaultMode 0440`, optional); the reader of the files ships with portal 1.2.0 (pin PR pending).
- **Refresh the capability matrix policy row (R448):** `policy-admission-drift-evidence` in `docs/common/portal-capability-matrix.json` (and the regenerated `.md`) now records that `domain/policy.ts` is wired to `GET /api/domain/policies` (#916); status stays `partial` because no UI consumes it. Portal fixes are listed in `portal/CHANGELOG.md`.
- **Pin the kubelet API auth/authz/NodeRestriction baseline (#113, R451):** make `authentication.x509.clientCAFile` explicit in the kubeadm KubeletConfiguration, add `scripts/test/lib/check-kubelet-auth-baseline.py` (R451, 33 mutations) pinning anonymous off, webhook authn, Webhook authz, `readOnlyPort: 0`, apiserver `Node,RBAC` and `NodeRestriction`, plus an exact allowlist of in-repo roles (scanning `gitops/`, `scripts/` and `csp/`, including `kind: List` items and `kubectl create clusterrole|role`) granting `nodes/proxy|log|metrics|stats|spec`, the `*/<sub>` forms or a core wildcard, and document the RBAC inventory and live evidence in `docs/common/kubelet-api-baseline.md`. Network exposure negative tests, credential rotation evidence and 1.36 fine-grained authorization remain open.
- **Make `portal/scripts/kaniko-build.sh --skip-push` build the Gitea head, retry only HTTP 000, and gate `COPY --from` images (#362, R449):** the earlier #362 entry's `:./` fix did not make `--skip-push` work, because without a push the script pinned the monorepo `HEAD`, a SHA that does not exist in the Gitea repo the Job clones. `--skip-push` now resolves the build SHA from the head of the Gitea repo default branch (the branch the Job clones) (`D-KANIKO-SKIP-PUSH-SHA`), reads `pnpm-lock.yaml` and `Dockerfile` from the Gitea raw-file API at that SHA, and fails closed on a missing branch, a non-40-hex SHA, an unreadable file, or a truncated or partial read (curl non-zero exit, even with HTTP 200). The Gitea API helper retries only HTTP 000 (connection failure, max 3 attempts) and never 4xx/5xx. The pre-apply Dockerfile gate now also requires `@sha256:<64 hex>` on any `COPY --from=<image>` that is not an earlier stage name or a stage index. `R449` pins all three (18 mutations); verified with stubbed CLIs only, not a live cluster build.
- **Add `step-security/harden-runner` in audit mode to every workflow job (#164, R453):** 35 jobs across 19 workflows now start with the SHA-pinned `step-security/harden-runner` (`egress-policy: audit`, same pin as the portal workflows); the six existing portal `block` jobs are unchanged and the only exemptions are the reusable-workflow caller job `publish-openforge-status.yml:publish` and the `portal-docker-publish.yml:sign` job, which holds signing/attestation power and is restricted by R379 to a minimal action allowlist with the SBOM-result gate as step 1 (D-RUNNER-EGRESS-SIGN-EXEMPT; R379 is not weakened). `scripts/test/lib/check-runner-egress.py` (R453, 20 mutations) requires a harden-runner first step or an explicit exemption (a job-level `uses:` caller with no steps, or a restricted-action job that names its reason and a registered guarding check id and has no harden-runner step), one identical full-SHA pin across all `*.yml`/`*.yaml` workflows, an `audit`/`block` policy, no `if:`/`continue-on-error:`/`timeout-minutes: 0` on the step, and that the portal block jobs stay `block` with a non-empty, wildcard-free `allowed-endpoints` set pinned exactly per job. Phase 2 (collect audit insights, then `block` + `allowed-endpoints` per workflow) is not done; the #164 runner-egress item stays open. The signing job `portal-docker-publish.yml:sign`, which holds `id-token`/attestation power, is exempt to keep R379's minimal action allowlist, so it runs with no egress audit.
- **Pin the ambient/Cilium coexistence baseline and HBONE policy rule (#128, R452):** make Cilium `routingMode=tunnel` and `tunnelProtocol=vxlan` explicit in `scripts/cluster/03-cni-install.sh` (chart defaults; a read-only `cilium-config` check on the local cluster on 2026-12-03 already reported `routing-mode=tunnel`, `tunnel-protocol=vxlan`, `kube-proxy-replacement=true`, `bpf-lb-sock-hostns-only=true`, `cni-exclusive=false`), and carry `kubeProxyReplacement`, `socketLB.hostNamespaceOnly=true`, `cni.exclusive=false`, `routingMode` and `tunnelProtocol` in the `scripts/ops/reconcile-cilium-hardening.sh` overlay so existing clusters converge to the installer. Because converging a drifted cluster is a full datapath change, `D-CILIUM-ROUTING-GUARD` reads the live `cilium-config` and refuses (dry-run included) when `routing-mode`, `tunnel-protocol` or `kube-proxy-replacement` differs from the overlay or cannot be read, unless `--allow-routing-change` is passed; the default stays dry-run. Add `docs/common/ambient-cilium-baseline.md` (compatibility profile with the live read-only evidence, enrollment inventory, workload-level opt-out inventory, HBONE 15008 rule, L7-ownership warning) and `scripts/test/lib/check-ambient-cilium-baseline.py` (R452, 37 mutations) pinning the settings with installer/overlay parity, ambient profile + istio-cni, a 15008 allow in every ambient namespace with an ingress default-deny (Kubernetes NetworkPolicy or Cilium policy), a namespace universe derived from `gitops/` and `scripts/` with exactly one inventory row per namespace (enrolled with the ambient label, or excluded with a reason), and a counted row for every `istio.io/dataplane-mode: none` pod opt-out. R425 now asserts the overlay equals the installer values and exercises the routing guard instead of the vacuous routingMode/tunnelProtocol preservation check (38 mutations). Live injection (ztunnel/Cilium restart, enrollment drift) stays open in #128.
- **Document file-mounted cluster credential refs and the preflight route (#360, 360-S2):** `docs/common/multicluster-control-plane.md` now describes the optional `tokenFile`/`caFile` credential refs (mount root, traversal and symlink rules, K8S_* env allowlist, file size/type caps, sticky invalid entries, zero-restart token rotation), `registryErrors` for invalid `clusters.json` entries and `GET /api/settings/clusters/<id>/preflight`. The export script and its `registration.json` schema are unchanged.
- **Pin the Service domain contract with a root JSON Schema (#376, R455):** add `schemas/domain-services-1.0.schema.json` (`$id` and version pinned, closed objects, shared envelope definitions duplicated per `D-DOMAIN-SCHEMA-ENVELOPE-DUP`) for what `GET /api/domain/services` emits: the envelope, `ServiceDomainObject` (nullable `namespace` for a cluster-scoped Application, `team`, closed `sync`/`health` enums, nullable `lastDeploy`, `links`, `resource`) and the typed unavailable envelope, plus golden examples under `schemas/examples/domain-services-1.0.{supported,partial,unavailable}.response.json`. `scripts/test/lib/check-domain-services-contract.py` (R455, 102 mutations rejected) pins `$id`/version, validates the goldens, and compares required fields, field types and nullability, `$ref` targets, array element `$ref`s and enums to the Portal TS types plus an exact constraint table (a missing or an extra `minLength`/`minimum`/`format`/`pattern` fails). It reuses R450's validator and parsing helpers but carries its own array/nullable-object comparison instead of editing R450 (`D-SERVICES-CONTRACT-HELPERS`), so it does not conflict with the Policy/Permissions schema change.
- **Pin the Cluster/Fleet domain contract with a root JSON Schema (#376-S3, R450):** add `schemas/domain-cluster-1.0.schema.json` (`$id` and version pinned, closed objects) for what `GET /api/domain/clusters` and `ClusterDomainObject` emit, a golden `schemas/examples/domain-cluster-1.0.response.json` (healthy, offline, degraded), and `scripts/test/lib/check-domain-cluster-contract.py` (R450, 35 mutations) which validates the golden file and compares the schema's required fields, properties, field types/nullability and enums with the Portal TS types. No new route or module; the Portal Vitest contract test is listed in `portal/CHANGELOG.md`.
- **Pin the Policy and Permissions domain contracts with root JSON Schemas (#376, R454):** add `schemas/domain-policies-1.0.schema.json` and `schemas/domain-permissions-1.0.schema.json` (`$id` and version pinned, closed objects, duplicated shared envelope definitions per `D-DOMAIN-SCHEMA-ENVELOPE-DUP`) for what `GET /api/domain/policies` and `GET /api/domain/permissions` emit, including the typed `unavailable` envelope (HTTP 503 on failure, HTTP 200 for an empty policy inventory); six golden examples under `schemas/examples/` (supported, partial, unavailable for each route); and `scripts/test/lib/check-domain-policy-permissions-contract.py` (R454, 78 mutations) which validates the golden files and compares the schemas' required fields, properties, field types/nullability, array element types and enums (plus a fixed table of `minimum`/`minLength` constraints) with the Portal TS types. The permissions projection now reports an empty `role` as `guest`; the Portal Vitest contract tests are listed in `portal/CHANGELOG.md`.
- **Harden R443/R448 against review escapes:** R443 allows guard `continue-on-error` only when absent or literal `false`, rejects guard step conditions and release-job conditions or `continue-on-error`, requires exactly one `softprops/action-gh-release` in `jobs.release` after both guards, rejects `gh release create` and `gh api` POST release paths across all jobs, and accepts normalized `${{github.token}}` expressions (23 mutations). R448 ignores full-line and trailing-comment seam registrations and supplies registry text to every mutation (12 mutations).
- **Machine-readable Narwhal→Portal capability parity matrix and advisory CI check (#369, R448):** add `docs/common/portal-capability-matrix.json` (source of truth across 40 measured capabilities, existing seams R55/R77/R78/R117/R211/R216, all 10 `portal/src/lib/domain/*.ts` modules, `cluster-registry`, and transferred Portal issues `#356`–`#382`), deterministically generated `docs/common/portal-capability-matrix.md`, static validator `scripts/test/lib/check-portal-capability-matrix.py` (R448, 11 mutations), and an advisory parity checklist item in `.github/pull_request_template.md`. Measured statuses: 11 implemented, 25 partial, 1 missing, 1 not-applicable, and 2 blocked-by-narwhal.
- **Harden Platform release duplicate-tag guard and R443 static checks (#877):** `.github/workflows/release.yml` now queries GitHub releases via `gh api --paginate` under `set -euo pipefail` before `softprops/action-gh-release` (`v3.0.4`, which otherwise calls `updateRelease` on existing tags) and exits 1 if a release (including a draft) already exists for the pushed tag; `docs/common/release-policy.md` updates the changelog heading wording from `headed exactly` to `begins with` and documents the duplicate-release guard; `R443` (`scripts/test/lib/check-release-fail-closed.py`, 15 mutations) pins `tags == ['v*']` via YAML parsing, anchors the full guards, rejects skippable guards and duplicate create steps, pins the guard token and renames the misnamed Platform-to-Portal mutation.
- **Verify staged security DB bundles before promotion (#48, R446):** `narwhal-security-db-manifest-v1` bundles are rejected and must be re-fetched. Fetch now records the Trivy pin and the OCI `created_at`/`schema_version` provenance. Promote verifies schema, compatibility, artifact completeness, freshness and blob digest/size before and after the copy, with an optional matching `--list`. A failed post-copy check quarantines the copy as `promoted-failed-<UTC>/` instead of leaving it in `promoted/`. Remaining gaps: signature/authenticity verification, OSV/VEX intake, Portal freshness display, and live Harbor/scanner proof.
- **Harden in-cluster Portal Kaniko build inputs and credential handling (#362, R449):** replace `curl -u user:pass` argv credentials in `portal/scripts/kaniko-build.sh` with stdin `curl --config -` (`gitea_curl`), fail closed on non-200/404 Gitea API responses, keep the `EXIT` cleanup trap active (`cleanup_all`), exclude `build-evidence` from `rsync`, fix monorepo-relative `git show <sha>:./...`, enforce `@sha256:<64 hex>` digest pins on every external `Dockerfile` `FROM` and rendered Kaniko Job `image:` before touching the cluster, and record `dockerfileSha256`, `baseImages`, and `imageDigestRef` in `build-evidence/<HARBOR_TAG>.json`. Extend `portal/scripts/check-supply-chain-policy.mjs` and `.github/workflows/portal-license-and-sbom.yml` path triggers to gate digest pins across `Dockerfile`, `Dockerfile.dev`, `deploy/tuning-job.Dockerfile`, and `deploy/kaniko-build-job.yaml`, update stale `:latest` Kaniko docs, and pin with `R449` (12 mutations).
- Hardened CI tool cooling checks against pip hash changes (space/equals `--hash` tokenization, sha256-only enforcement, missing `upload_time_iso_8601` fail-closed), requirements includes/options, later PyPI file uploads, and npm alias/resolved-URL mismatches (#164).
- **Pin the kubeadm static-Pod manifest filename inventory (#114, R447):** the node-side SHA-256 verifier now accepts only the five documented control-plane basenames and rejects unknown expected-hash entries; an offline regression checker pins the allowlist and its enforcement.

- **Keep Alertmanager delivery cluster-internal by default (`D-ALERT-INTERNAL-ONLY`, R334):** document cluster-internal alert viewing in the portal `/alerts` page (`/api/alerts/firing`), Grafana and the OIDC-gated Alertmanager UI, point the receiver escape hatch at the portal `/settings` Notifications tab (`/api/settings/notification-channels`) or an `AlertmanagerConfig` backed by a Kubernetes `Secret`, and extend `check-notification-channels.py` (R334, 65 mutations) to pin the `null` receiver default and decision comments while rejecting committed raw or CRD delivery configs, webhook/credential URLs and secret-looking literals across `gitops/`.
- **Refresh `kong:3.9` image digest to `3.9.5` and normalize `image-digests.tsv` row formatting (#775):** update `kong:3.9` in `scripts/airgap/lib/image-digests.tsv` from `sha256:ad6cc0c8...` (`3.9.4`, 2026-11-11) to `sha256:e9b87ddd...` (`3.9.5`, 2026-11-20, verified equal to immutable `kong:3.9.5`), move `docker.io/aquasec/kube-bench:v0.16.0` from EOF to `LC_ALL=C` sorted position (digest `sha256:75506f22...` unchanged), and normalize `ghcr.io/postfinance/kubelet-csr-approver:v1.2.16` column-4 source from `orchestrator-measured` to `crane digest` (digest `sha256:3a09df2f...` unchanged) so `refresh-image-digests.sh --check` passes cleanly. No GitOps manifest changes, so no live pod rollout occurs (`devtools/kubernetes-dashboard-kong` stays on cached `sha256:ad6cc0c8...` under `IfNotPresent`).
- **Fail Platform releases closed when changelog notes are missing (R443):** `vX.Y.Z` releases now require a non-empty matching section in the root `CHANGELOG.md`; placeholder release notes are rejected. `portal/vX.Y.Z` remains routed to the Portal changelog and publisher gate. Added a static regression check for independent tag routing and three failure mutations.
- **Tighten static regression checks from review follow-ups (R388, R395, R435, R441, R442):** strip only whole-word negated or meta-claim spans before matching istio-cni KSV002 fix claims in `check-istio-cni-apparmor-field.py` (R435, 11 mutations); log per-namespace pod counts and model async pod drain in `check-move-system-addons.py` so scenario 2e asserts zero `kube-system` pods at destination scale-up (R441, 30 mutations); pin `targetNamespaces: ""` and sync the `trivy-system`-only `excludeNamespaces` note in `docs/common/compliance-hardening.md` and registration count in `check-compliance-scan-coverage.py` (R388, 37 mutations); add a `ClusterRoleBinding` negative `configAudit` kind mutation to `check-portal-exact-acceptance.py` (R395, 57 mutations); and renumber the duplicate Velero RBAC `R215` check to `R442`.
- **Bound SeaweedFS S3 gateway memory for Velero backup bursts (`D-SEAWEEDFS-S3-OOM`, R310, R362, R437):** `seaweedfs-s3` was cgroup-OOMKilled (`CONSTRAINT_MEMCG`, anon-rss 507Mi vs 512Mi limit) during `velero-daily-full` PodVolumeBackup of `devtools/harbor-registry` (12.26GB streaming at 35-93 MB/s) while `weed s3` ran with `-concurrentUploadLimitMB=0` and no `GOMEMLIMIT`. Raise `s3.resources.limits.memory` from `512Mi` to `1Gi` (keeping `25m/96Mi` requests), add `s3.extraArgs: ["-concurrentUploadLimitMB=128"]` and `s3.extraEnvironmentVars: {GOMEMLIMIT: "896MiB"}` in both `gitops/charts/narwhal-apps/templates/seaweedfs.yaml` and `scripts/cluster/08-4-storage.sh`, and raise `storage` namespace quota `limits.memory` from `31Gi` to `32Gi` to preserve MAX_NODES=15 1.25x headroom. Verified offline via `helm template` (chart 4.34.0) and R310/R362/R437 mutation suites; Observed live on the local cluster on 2026-12-20: `storage/seaweedfs-s3` has the 1Gi limit, `GOMEMLIMIT=896MiB` and `-concurrentUploadLimitMB=128`, 0 restarts in 4d1h and no OOMKilled in lastState; the Velero daily-full backups of 20261217 to 20261220 all Completed (errors 0, warnings 1).
- **Scan kube-public and kube-node-lease with Trivy so every NetworkPolicy has a KSV038 report (`D-SCAN-KUBE-PUBLIC-LEASE`, R388):** `excludeNamespaces` in `trivy-operator.yaml` is now `trivy-system` only. The two namespaces were excluded as zero-value, but #880 put a `default-deny-ingress-egress` NetworkPolicy in each, and the portal NSA 2.0 / KISA-NET-01 gate needs a KSV038 ConfigAuditReport per NetworkPolicy (54 of 56 measured). New findings on the bootstrap-signer RBAC in kube-public are reported, not suppressed. R388 and R404 pin the new value and reject re-excluding either namespace or dropping the trivy-system exclusion.
- **Size security-system, storage and Job-creating namespaces for Job bursts; conditional cilium-secrets policy; LimitRange-first sync (`D-NS-COMPUTE-QUOTA` follow-up, R437):** compute hard values are now 1.25 x (2 x resident + burst), where resident counts limit-less containers and init containers at the 4 CPU / 2Gi default and burst covers trivy-operator scan Jobs (2 concurrent x 8 containers x 300m/1Gi), node-collector, cis-bench, Velero maintenance and data-mover pods and helm-hook Jobs (security-system limits 23 CPU / 35Gi, storage 71 CPU / 23Gi, platform-system requests.cpu 3). LimitRanges carry sync-wave -1; the cilium-secrets policy moved to `scripts/cluster/cilium-secrets-netpol.yaml` and is applied only if that namespace exists.
- **kube-system pod quota sized for the largest fleet (`D-KUBE-SYSTEM-POD-QUOTA`, R437):** `kube-system` `pods` 80 -> 120 = 1.25 x (2 x (19 - 3 DaemonSet - 5 static) + 3 DaemonSets x 15 nodes + 5 static mirror pods x 5 masters = 92), so a 5-master + 10-worker fleet cannot reject a cilium pod (node NotReady). `chaos-testing` pods 20 -> 24 and `istio-system` 40 -> 45 for the same 1.25x padding. R437 now parses `variables.tf` (master/worker bounds) and the Vagrantfile ha count and asserts `MAX_NODES` covers them; the `nfs-quota-agent` guardrails comment now says MAX_NODES does not apply because the DaemonSet is pinned by `nodeSelector nfs-server=true`.
- **Size DaemonSet namespaces for the largest supported fleet (`D-QUOTA-MAX-NODES`, R437):** the compute quotas were sized for the single-node cluster, but DaemonSet pods land on every node (`ha` = 6 nodes, Kakao up to 5 masters + 10 workers = 15), and istio-cni-node/ztunnel take the 4 CPU / 2Gi LimitRange default after a restart, so extra nodes would have hit `exceeded quota`. Compute hard values now follow 1.25 x (2 x (resident - DS1) + DS1 x MAX_NODES + surge + burst) with MAX_NODES = 15 (istio-system limits 165 CPU / 44Gi, monitoring 64 / 37Gi, storage 79 / 31Gi, security-system 96 / 75Gi incl. one node-collector Job per node, chaos-testing 11 / 6Gi, platform-system 38 / 22Gi; istio-system pods 40). R437 recomputes the arithmetic and mutation-checks a one-node istio-system quota. Quotas are ceilings, so the larger values reserve nothing.
- **Compute quota and full LimitRange to satisfy trivy KSV040/KSV039 (NSA 4.0/4.1, `D-NS-COMPUTE-QUOTA`, R437):** trivy-checks require `requests.cpu`, `requests.memory`, `limits.cpu`, `limits.memory` in every ResourceQuota and `type`/`min`/`max`/`default`/`defaultRequest` in a LimitRange, so the count-only objects still failed. Every namespace except kube-system now carries compute hard values >= 2x the measured container sums (limit-less containers counted at the default) and a LimitRange with default limit 4 CPU / 2Gi, defaultRequest 100m/128Mi, min 1m/1Mi, max 8 CPU / 16Gi. `kube-system` stays count-only with a defaultRequest-only LimitRange because a default limit could OOM-kill or throttle Cilium and invent limits on static-pod mirror pods; its two findings need a portal acceptance. Verified offline: `trivy config` on each rendered object passes KSV039/KSV040 except kube-system.
- **Ingress default-deny NetworkPolicies for `istio-system` and `security-system` (CIS 5.3.2, `D-ISTIO-NETPOL`, `D-SECURITY-NETPOL`, R437):** two independent Applications (`istio-system-ingress-policy`, `security-system-ingress-policy`) so each namespace is trialled and rolled back on its own. `istio-system`: istiod accepts xDS/CA `15012` only from ztunnel and Istio-managed waypoint proxies (plaintext `15010` stays closed), Prometheus `15014`, and the kube-apiserver webhook `15017` through a fail-safe `CiliumNetworkPolicy` (no default deny); ztunnel accepts Prometheus `15020`. `security-system` (no admission webhook there; Kyverno is in platform-system): falco `8765`, falcosidekick `2801`, trivy-operator `8080` and trivy-server `4954` accept only their measured callers. Egress stays unrestricted. Regenerated `portal/src/data/kisa-policy-baseline.json` for the new policy files. Observed live on the local cluster on 2026-12-20: both Applications are Synced/Healthy.
- **Ingress default-deny NetworkPolicies for `chaos-testing` and `nfs-quota-agent` (CIS 5.3.2, `D-CHAOS-NETPOL`, `D-NQA-NETPOL`, R437):** new `Application/chaos-testing-network-policies` (`gitops/resources/chaos-testing-network-policies.yaml`, retry because `chaos-mesh` creates the namespace) denies ingress by default and allows only controller-manager -> chaos-daemon gRPC `31767`, Prometheus -> controller-manager `10080`, and kube-apiserver/host/remote-node -> controller-manager webhook `10250` through a `CiliumNetworkPolicy` (no default deny, same pattern as the prometheus-operator webhook). `scripts/cluster/nfs-quota-agent-guardrails.yaml` (applied by `05-nfs-quota-agent.sh`) allows only APISIX -> `8080` and Prometheus -> `9090`. Egress stays unrestricted like the other platform namespaces. Observed live on the local cluster on 2026-12-20: `chaos-testing-network-policies` is Synced/Healthy, and `chaos-testing` and `nfs-quota-agent` have 3 and 2 NetworkPolicies.
- **Count-based ResourceQuota and default-request LimitRange for every pod-bearing namespace (NSA 4.0/4.1, `D-NS-COUNT-QUOTA`, `D-NS-DEFAULT-REQUEST`, `D-KUBE-SYSTEM-LIMITRANGE`, R437):** add `gitops/resources/namespace-quotas.yaml` (new `Application/namespace-quotas`, with retry because `chaos-testing` is created by `chaos-mesh`) for chaos-testing, database, devtools, iam, istio-system, kube-system, monitoring, platform-system, security-system and storage, and `scripts/cluster/nfs-quota-agent-guardrails.yaml` (bootstrap-applied by `05-nfs-quota-agent.sh`) for nfs-quota-agent. Quotas count pods, services, configmaps, secrets, PVCs and replicationcontrollers only (no cpu/memory, hard values >= 3x the counts measured 2026-12-01); LimitRanges set only a 100m/128Mi container `defaultRequest` (no limit, min or max). Measured worst-case added requests ~700m CPU / ~640Mi against 2675m / 8473Mi node headroom. Observed live on the local cluster on 2026-12-20: `namespace-quotas` is Synced/Healthy, and a ResourceQuota and a LimitRange exist in each of those eleven namespaces.
- **Default-deny NetworkPolicies for pod-less namespaces and dev ingress (CIS 5.3.2, `D-EMPTY-NS-NETPOL`, `D-DEFAULT-NS-DNS`, `D-DEV-NETPOL`, R437):** add `scripts/cluster/empty-namespace-netpol.yaml` (default-deny ingress+egress in `kube-node-lease`, `kube-public`, `cilium-secrets`; `default` keeps DNS egress to CoreDNS only because `kubectl run` diagnostics start there), applied fail-closed by `14-gitops-bootstrap.sh` (bootstrap-owned: `AppProject/platform` has no destination for these namespaces). Add ingress default-deny with same-namespace, APISIX and Prometheus allows to `gitops/resources/dev-namespace.yaml` (egress intentionally unrestricted). All five namespaces had 0 pods when measured, so no live traffic changes. Observed live on the local cluster on 2026-12-20: `default`, `kube-node-lease`, `kube-public` and `cilium-secrets` each have a `default-deny-ingress-egress` NetworkPolicy, and `dev` has one NetworkPolicy.
- **Move `metrics-server` and `kubelet-csr-approver` out of `kube-system` to `platform-system` (`D-NSA-112-CSR-NS`, `D-NSA-112-MS-NS`, `D-NSA-112-MS-MESH`, `D-NSA-112-MOVE`, R441):** NSA 1.12 (`KSV037`) fails every workload and Service in `kube-system`, and neither component needs it. The Argo CD Application, its Lease/Event `Role`, the bootstrap installer and the serving-TLS rollout now use `platform-system`; `04-addons.sh` rewrites the checksum-pinned upstream `metrics-server.yaml` on apply (namespaced objects, subjects and the `APIService` service ref move, the `metrics-server-auth-reader` `RoleBinding` stays in `kube-system`). Both pods opt out of the ambient mesh. New `scripts/ops/move-system-addons.sh` migrates a live cluster (dry-run default, `--apply`, `--rollback`, idempotent). `scripts/test/lib/check-move-system-addons.py --mutation-verify` runs the script against a stateful kubectl stub (23 mutations rejected).
  - Merge after the namespace-quota branch (`feat/namespace-netpol-quota-limits`): the upstream metrics-server pods carry no resource limits and depend on the `platform-system` LimitRange/quota.
- **Run all four Gitea containers with `readOnlyRootFilesystem` (`D-GITEA-ROFS`, NSA 1.1 `KSV014`, R434):** add `--set containerSecurityContext.readOnlyRootFilesystem=true` to `scripts/cluster/12-gitea.sh` (bootstrap-only Helm release, no GitOps app). Chart `12.6.0` already mounts the only writable paths on every container: `emptyDir` `/tmp` (`GITEA_TEMP=/tmp/gitea`, `TMPDIR`) and the `/data` PVC (`GITEA_WORK_DIR`, `app.ini`, `HOME=/data/gitea/git`), so no extra volume is needed. `helm template` + `trivy config` show `KSV014` gone for `init-directories`, `init-app-ini`, `configure-gitea` and `gitea`; `R366` now pins the flag instead of forbidding it, `R434` (`check-gitea-readonly-rootfs.py --mutation-verify`) pins it with a rendered-chart check. Also pass `--set strategy.type=Recreate` in the helm block so a re-run on an existing cluster never runs two pods on the LevelDB lock before the `kubectl patch`. Live trial (measured): helm revision 6, 0 `read-only file system` errors in all 4 containers, push-to-gitea round trip OK, `test-sso` 144 passed / 0 failed.
- **Keep istio-cni-node AppArmor Unconfined as an explicit acceptance, not a hidden finding (`D-ISTIO-CNI-APPARMOR-ACCEPT`, `KSV002`, R435):** `cni 1.30.1` offers only the Unconfined annotation or a hardcoded `securityContext.appArmorProfile: Unconfined` field (`cni.useAppArmorAnnotation: false`). Trivy 0.69.3 flags the annotation and ignores the field while the container still runs unconfined, so the toggle would only hide `KSV002`; it is NOT used. The chart has no value for `RuntimeDefault`/`Localhost`, and a post-render override is untested against ambient redirection. Add comments in `istio-cni.yaml` and `09-istio-ambient.sh`, and `R435` (`check-istio-cni-apparmor-field.py --mutation-verify`) rejects the toggle and any KSV002 fix claim. The finding stays actionable until an exact acceptance with this reason is added.
- **Read-only root filesystem for `hubble-relay`, `hubble-ui` (frontend and backend) and `cilium-operator` (`D-CILIUM-RO-ROOTFS`, R436):** set `readOnlyRootFilesystem: true` through chart `1.19.4` values (`hubble.relay.securityContext`, `hubble.ui.frontend.securityContext`, `hubble.ui.backend.securityContext`, `operator.securityContext`, plus a 16Mi `gops` `emptyDir` at `/home/gops` for `hubble-relay` and `cilium-operator` because both images set `GOPS_CONFIG_DIR=/home/gops` and the gops agent is fatal when it cannot write there (live trial 2026-11-30)) in both `scripts/cluster/03-cni-install.sh` and the `scripts/ops/reconcile-cilium-hardening.sh` overlay, clearing Trivy `KSV014` for these four containers. Helm deep-merges the maps, so `runAsNonRoot`/`65532`, `drop: [ALL]` and `allowPrivilegeEscalation: false` are kept; the `hubble-ui` nginx (`nginx-unprivileged`, pid and temp paths under `/tmp`) uses the chart `/tmp` `emptyDir`, and the operator already has the `/var/run/cilium` `emptyDir` (`D-CILIUM-OP-RUNDIR`). The rendered `DaemonSet/cilium` and `DaemonSet/cilium-envoy` are byte-identical with and without the change (no agent restart). Verified offline via `helm template`, `trivy config` and `R436` (`check-cilium-readonly-rootfs.py --mutation-verify`, 19 mutations rejected); live evidence, measured on the single-node local cluster 2026-11-30: the first `reconcile-cilium-hardening.sh --apply` without the gops `emptyDir`s crashed `hubble-relay` and `cilium-operator` with `open /home/gops/1: read-only file system` and was rolled back with `helm rollback cilium 4`; after adding the `/home/gops` `emptyDir`s the second apply rolled out healthy, `test-sso` passed 144/0 and the Argo applications were Synced/Healthy.
- **Run Keycloak with `readOnlyRootFilesystem: true` (`D-KC-ROFS`, KSV014, R438):** `iam/StatefulSet/keycloak` now has a read-only root with `emptyDir` mounts for `/tmp`, `/opt/keycloak/data` and `/opt/keycloak/lib/quarkus` (the stock image re-augments there at start, 4 files / 4.2 MiB, ~6s). Because the `lib/quarkus` `emptyDir` hides the image's pre-built files, a `keycloak-seed-quarkus` initContainer (same `quay.io/keycloak/keycloak:<KEYCLOAK_VERSION>` image, uid 1000:10100, read-only, drop ALL) copies them in first so augmentation behaves as before. Applied identically in `gitops/charts/narwhal-platform/templates/keycloak-cr.yaml` and `scripts/cluster/11-keycloak.sh`; `check-keycloak-readonly-rootfs.py` (R438, 28 mutations) pins the paths, 128Mi/64Mi/64Mi `sizeLimit`s, parity and the init image tag; R359 now requires the CR flag. Live on the local cluster since 2026-12 (the 2026-12-13 measurement behind #1018 found the Keycloak pod root filesystem read-only).

- **Make the csi-driver-nfs `nfs` plugin container read-only (`D-CSI-NFS-NFS-ROOTFS`, KSV014, R440):** extend the bootstrap Helm 4 post-renderer `csi-nfs-postrender` so `container nfs` in `DaemonSet/csi-nfs-node` and `Deployment/csi-nfs-controller` sets `readOnlyRootFilesystem: true` and mounts three size-limited `emptyDir`s for what it writes: `/run` (mount.nfs utab, `rpc.statd` pid/lock started by `start-statd` because StorageClass `nfs-csi` mounts `nfsvers=3` with locking), `/var/lib/nfs` (statd `sm`, `sm.bak`, `state`) and `/tmp` (controller `--working-mount-dir=/tmp`). `privileged`, `SYS_ADMIN` and the `Bidirectional` `pods-mount-dir` hostPath are untouched; R417 now tolerates exactly these `nfs` fields. Verified offline with `helm template` + post-render + `trivy config` (KSV-0014 clear for `nfs` in both workloads) and `R440` (`check-csi-nfs-nfs-rootfs.py --mutation-verify`, 10 mutations rejected); a provision/mount/unmount/delete PVC trial is not recorded. Observed live on the local cluster on 2026-12-20: the `nfs` container has `readOnlyRootFilesystem: true` in both `csi-nfs-controller` and `csi-nfs-node`, with `/run`, `/var/lib/nfs` and `/tmp` mounted.
- **Merge order (`D-KUBE-SYSTEM-LIMITRANGE`):** the portal live-controls acceptance of the `kube-system` LimitRange/ResourceQuota (`kube-system-default-requests`, `kube-system-object-counts`) states that every other namespace carries full compute quotas, and the objects are created by `gitops/resources/namespace-quotas.yaml`; this branch (`feat/portal-compliance-live-controls`) must merge after `feat/namespace-netpol-quota-limits`. NSA 2.0 / KISA-NET-01 now pass as "no failure recorded" only when every NetworkPolicy has a ConfigAuditReport with a KSV038 record (otherwise `not_evaluated` with the covered count); CronJob Pods are reported under the CronJob name; the OSS-updates catalog looks for metrics-server in `platform-system`.

- **Portal live Compliance controls: `limitranges` read and 31 exact acceptances (`D-LIVE-CONTROLS`, `D-LIVE-LIMITRANGES`, R433):** add core `limitranges` `get`/`list` to `ClusterRole/narwhal-portal` (owner-approved, no Secret rule, pin updated in `check-portal-replicasets-rbac.py`); until it is applied NSA 4.1 shows `rbac_not_granted`. Details, rules and the NSA kube-bench map are in `portal/CHANGELOG.md` and `docs/common/compliance-hardening.md`; `check-portal-compliance-live-controls.py --mutation-verify` pins them.

- **Read-only root filesystem on the control-plane static Pods (`D-CP-READONLY-ROOTFS`, CIS 5.2.4 / KSV014, R439):** the four kubeadm strategic patches (`kube-scheduler`, `kube-controller-manager`, `kube-apiserver`, `etcd`) and the `kube-vip` static Pod generators in `02-init-cluster.sh` / `02-join-control-plane.sh` set `readOnlyRootFilesystem: true`; no volume is added (each component writes only to its existing hostPath mounts). `scripts/ops/lib/control-plane-security-context.py` renders it, refuses a pre-set `false`, and its `ctr`/`crictl` health checks now fail unless the running container root is read-only. New `check-control-plane-readonly-rootfs.py` (19 mutations); R426 stubs/expectations extended. Live evidence (measured 2026-12-01, single-node local cluster; apply order scheduler -> controller-manager -> kube-vip (manual) -> apiserver -> etcd): all five components Ready with `readOnlyRootFilesystem` and the root mounted `ro`; apiserver CapEff `0x400` with the audit log still growing; etcd CapEff `0x2`, NoNewPrivs 1, Seccomp 2; kube-vip CapEff `0x3000`, VIP `/readyz` ok, Lease renewing; the other control-plane pods restarted once or twice with `Leaderelection lost` while apiserver and etcd restarted (expected on a single node); `test-sso` 144/0 and all 61 Argo apps Synced/Healthy. Fresh installs still stage only three patches (`D-CP-ETCD-DEFER`), so etcd needs `apply-control-plane-security-context.sh --component etcd` for a read-only root.
- **Mount writable `/var/run/cilium` `emptyDir` in hardened `cilium-operator` (`D-CILIUM-OP-RUNDIR`, R431):** chart `1.19.4` mounts only `/tmp/cilium/config-map` in `Deployment/cilium-operator` (`readOnlyRootFilesystem` unset), and `quay.io/cilium/operator-generic:v1.19.4` (`FROM scratch`) gets `0:0 0755` `/var/run` from kubelet's ServiceAccount mount, so non-root `10100:10100` (PR #850) silently failed `os.MkdirAll("/var/run/cilium", 0775)` and logged `failed to listen on "/var/run/cilium/shell.sock": ... bind: no such file or directory`. Add `operator.extraVolumes` (`cilium-run`, `emptyDir.sizeLimit: 16Mi`) and `operator.extraVolumeMounts` (`/var/run/cilium`) in both `scripts/cluster/03-cni-install.sh` and `scripts/ops/reconcile-cilium-hardening.sh` rather than injecting `operator.extraArgs: ["--shell-sock-path="]` (preserving `cilium-operator-generic shell` and `sysdump` diagnostics on the `scratch` image). Verified offline via `helm template`, `trivy config`, and `R431` (`check-cilium-operator-shell-sock.py --mutation-verify`, 14 mutations rejected). Observed live on the local cluster on 2026-12-20: `cilium-operator` (v1.20.5) mounts `/var/run/cilium` and runs with a read-only root filesystem; a log check is not recorded.
- **Provision Grafana Tempo (`:3200`) and Loki (`:3100`) datasources via GitOps and bootstrap (`D-GRAFANA-TEMPO-DS`, `D-GRAFANA-DATASOURCES-OWNER`, R432):** fix `gitops/resources/grafana-datasources.yaml` (`ConfigMap/monitoring/grafana-datasources-extra`, `grafana_datasource: "1"`) to use Tempo's actual HTTP query port `http://tempo:3200` (was `http://tempo:3100`), add stable `uid: tempo` and `uid: loki`, and configure `tracesToLogsV2` (`k8s.namespace.name` -> `namespace`, `k8s.pod.name` -> `pod`, `filterByTraceID: false`) plus Loki `derivedFields` (`TraceID` -> `tempo`); add ArgoCD `Application/grafana-datasources` (`gitops/charts/narwhal-apps/templates/grafana-datasources.yaml`, registered in `docs/common/upgrade-waves.json`), remove the false `k8s-monitoring` exclusion from `scripts/test/lib/check-gitops-resource-ownership.py` (`R203`), apply `grafana-datasources.yaml` fail-closed during `scripts/cluster/08-2-monitoring.sh` bootstrap, and update `docs/common/unified-observability-contract.md`.
- **KISA-ETCD-02 Stage 2 — `platform-system/apisix-etcd` HTTPS-only mTLS, APISIX HTTPS client, bootstrap parity, and fail-closed rollout driver (`D-ETCD-MTLS`, `D-ETCD-TLS-EKU`, `D-ETCD-MTLS-ORDER`, `D-ETCD-MTLS-ROLLOUT-R3`, `D-ETCD-MTLS-HUNK-PATCH`, `D-ETCD-MTLS-BLOB-GUARD`, `D-ETCD-MTLS-ROLLBACK-CONVERGED`, `D-ETCD-MTLS-BOOTSTRAP-RETRY`, `D-ETCD-MTLS-GITEA-AUTH`, R400):**
  - Add `cert-manager` Certificates `apisix-etcd-tls` (`server auth` + `client auth` EKU for etcd v3.5.31 internal gRPC-gateway self-dial, `127.0.0.1` loopback SAN) and separate `apisix-etcd-client-tls` (`client auth` only; both `narwhal-ca-issuer`, `8760h`/`720h`, `sync-wave: "-1"`) in `gitops/charts/narwhal-platform/templates/apisix-infra.yaml`, switch `apisix-etcd` to HTTPS-only `:2379` with `--client-cert-auth=true`, `readOnly` Secret mount, and HTTPS+mTLS `etcdctl` `readinessProbe`.
  - Switch `gitops/charts/narwhal-apps/templates/apisix.yaml` to dial `https://apisix-etcd.platform-system.svc.cluster.local:2379` with `deployment.etcd.tls` (`verify: true`, `readOnly` non-optional `apisix-etcd-client-tls` mount at `/etc/apisix/etcd-tls`) and project only `tls.crt` (never Root CA `tls.key`) from `narwhal-root-ca-secret`.
  - Reorder `scripts/cluster/08-1-networking.sh` to install `cert-manager` + `narwhal-ca-issuer` (preserving MetalLB/cert-manager pod security contexts) before `apisix-infra.yaml` and APISIX with fail-closed bounded retry loops on `apisix-infra.yaml` apply and `deployment/apisix-etcd` readiness wait so fresh installs boot directly in HTTPS-only mTLS.
  - Add fail-closed rollout driver `scripts/ops/apisix-etcd-tls-rollout.sh` + surgical hunk patcher `scripts/ops/lib/apisix-etcd-tls-patch.py` (`run step1`/`run step2`/`run all`, zero branch SHA defaults, pre-state Gitea blob assertions + exact pre-state rollback restore, ArgoCD convergence/revision/blob pre-checks before rollback, `curl -K -` stdin Gitea auth + verified port-forward PID, resumable `0700`/`0600` state, `umask 077` snapshot checks, `verify-renewal`), offline gate tests + mutation self-checks (`scripts/test/lib/test-apisix-etcd-tls-rollout.sh`), runbook `docs/runbooks/apisix-etcd-tls.md`, updated `docs/common/apisix-etcd-recovery.md`, and `R400` (`scripts/test/lib/check-apisix-etcd-mtls.py --mutation-verify`). Portal `KISA-ETCD-02` (`D-KISA-ETCD02-NO-PASS`) stays `warn` until a follow-up portal lane pins the reviewed TLS workload digest. The local single-node cluster runs this configuration: #873 recorded `run step1` and `run step2` live on 2026-11-30 (etcd HTTPS-only, plain HTTP refused, mTLS without a client certificate rejected), and the #1085 live trial (2026-12-16) rolled apisix-etcd 3.5.37 from a Gitea copy of `apisix-infra.yaml` that equalled main. A fresh install with mTLS from the start is part of the v1.6.0 rehearsal.

- **CIS 5.1.1 fail-closed acceptance for `cluster-admin` and `kubeadm:cluster-admins` ClusterRoleBindings (`portal/src/lib/compliance.ts`, R395):** extend `fetchFrameworkContext()` / `classifyFrameworkCheck()` to read live `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings` (already permitted in `ClusterRole/narwhal-portal`, no RBAC widening) and consult `ACCEPTED_RBAC_BINDING_RULES` (`matchRbacBindingException`) for cluster-scoped `ClusterRoleBinding` `KSV111` findings from `clusterconfigauditreports`, matching exact name, live `roleRef`, exact `subjects`, and `requireBootstrapMetadata` when true (staying actionable fail-closed when unreadable or mismatched). Add exact rule `rbac-binding:cluster:ClusterRoleBinding:kubeadm:cluster-admins:accept` (`requireBootstrapMetadata: false`, pinned `Group/kubeadm:cluster-admins`, bilingual `compliance.acceptedReason.kubeadmAdminBindings`), update `R395` (`check-portal-exact-acceptance.py`) and `docs/common/compliance-hardening.md` (45 RBAC binding rules table), and preserve `KISA-RBAC-01` / `KISA-RBAC-02` behavior via `requireBootstrapRule: true`.

- **CIS 5.7.3 stateful workload UID/GID hardening, NFS PV migration helper, and exact acceptances (Lane E2/E3, `D-E2-PROM-UID`, `D-E2-KC-GID`, `D-E2-OPENBAO-ACCEPT`, R429):**
  - Move `monitoring/StatefulSet/prometheus-prometheus-stack-kube-prom-prometheus` and `monitoring/StatefulSet/alertmanager-prometheus-stack-kube-prom-alertmanager` pod `securityContext` from chart `86.2.3` default `1000:2000` (`fsGroup: 2000`) to `10100:10100` (`fsGroup: 10100`, `RuntimeDefault` seccomp) across `gitops/charts/narwhal-apps/templates/prometheus-stack.yaml` and `scripts/cluster/08-2-monitoring.sh` (resolves `KSV020`/`KSV021`; verified offline with `helm template` and `prometheus-operator` `v0.91.0` source).
  - Set `runAsGroup: 10100` alongside `runAsUser: 1000` on `iam/StatefulSet/keycloak` in `gitops/charts/narwhal-platform/templates/keycloak-cr.yaml` and `scripts/cluster/11-keycloak.sh` (stateless external-DB workload; drops root GID `0` and resolves `KSV021`). Accept `KSV020` (`upstream`) because `quay.io/keycloak/keycloak:26.5.7` owns `/opt/keycloak` as `1000:0` (`g+rwX`) and re-augments at startup.
  - Add `scripts/ops/migrate-pv-ownership.sh` (dry-run default, `--apply`, `--node [NAME=]USER@HOST` / `--local`, `--identity`, `--known-hosts`, `--operator-cr` with `paused`/`replicas` modes, refuses non-NFS PVs and traversal subDirs, preserves the `65534:65534` PV root directory via `-mindepth 1`, verifies zero mismatched entries, and prints exact rollback steps).
  - Add exact Config Audit acceptances in `portal/src/data/compliance-acceptance-rules.json`, bilingual `portal/src/lib/i18n.ts`, and `docs/common/compliance-hardening.md` (64 Config Audit rules across 59 workloads) for Harbor (`harbor-core`, `harbor-jobservice`, `harbor-registry`, `harbor-nginx`, `harbor-portal`, `harbor-redis` `KSV020`/`KSV021` `upstream`, `D-PSB-UID`/R410), `storage/StatefulSet/openbao` (`KSV020`/`KSV021` `accept`, chart `0.28.3` `100:1000` Raft PVC/`OnDelete` Shamir seal), and `iam/StatefulSet/keycloak` (`KSV020` only). Live rollout, PV migration, and Trivy verification were not verified live in this release.

- **CIS 5.1.2 Secret RBAC (D-CA-CILIUM-GW-OFF, R430):** disable Cilium Gateway API and TLS Secret sync in bootstrap and the existing-cluster overlay; chart 1.19.4 still rendered the operator Secret rule with the earlier `secretsNamespace.sync=false`. Exact-accept `ClusterRole/k8s-monitoring-alloy-operator` KSV041 because the 2026-11-28 live trial showed the operator's required ClusterRole read failure made the Alloy CR Irreconcilable; restore Alloy RBAC to origin/main in bootstrap and GitOps.
- **Narrow Keycloak operator Secret RBAC (D-KC-RBAC-NARROW, CIS 5.1.2 KSV041, R427):** preserve the pinned 26.5.7 non-Secret ClusterRole rules, keep the main controller's existing `iam` Secret Role, and add an `iam` Role for RealmImport Secret operations. Bootstrap applies the narrowing after the upstream manifest; GitOps does not own these operator RBAC objects. Observed live on the local cluster on 2026-12-20: the two Keycloak operator controller ClusterRoles have no cluster-wide `secrets` rule. Trivy verification is not recorded.
- **CIS 5.7.3 stateless UID/GID > 10000 remediation (Lane E1, `D-CIS-E1-*`, R428):** move stateless platform workloads to `10100:10100` across bootstrap and GitOps: all 6 stateless ArgoCD workloads (`argocd-application-controller`, `argocd-repo-server`, `argocd-server`, `argocd-applicationset-controller`, `argocd-notifications-controller`, `argocd-dex-server` including `copyutil` initContainers, `13-argocd.sh`; `argocd-redis` untouched), `kube-system/metrics-server` (`04-addons.sh` single D10 JSON patch), `iam/keycloak-operator` (`11-keycloak.sh` strategic patch, updating R359/R370; `Keycloak` CR stays UID `1000`), and Istio `waypoint` proxies in `platform-system`/`monitoring`/`devtools` (`09-istio-ambient.sh` via Gateway `infrastructure.parametersRef` `ConfigMap/waypoint-options` overriding `istiod` 1.30.1 `files/waypoint.yaml` `1337:1337`). Set `grafana.securityContext` (`runAsNonRoot: true`, `runAsUser: 472`, `runAsGroup: 10100`, `fsGroup: 472`) in `prometheus-stack.yaml` and `08-2-monitoring.sh` (fixing `KSV021` while keeping UID/fsGroup `472` for NFS PVC ownership). Update `scripts/cluster/lib/helm-plugins/csi-nfs-postrender/csi-nfs-postrender.sh` to set pod-level `runAsUser: 0` and `runAsGroup: 10100` on `csi-nfs-node` and `csi-nfs-controller` (`KSV021` fixed; explicit `runAsUser: 0` required by containerd triggers `KSV105`, exact-accepted). Record exact `upstream` acceptances for `istio-system/ReplicaSet/istiod` (`KSV020`/`KSV021`, chart `1.30.1` exposes no UID/GID fields and `pilot:1.30.1` uses `1337:1337`) and `istio-system/DaemonSet/ztunnel` (`KSV030`/`KSV104`, chart `1.30.1` exposes no `seccompProfile` field and hardcodes container context). Observed live on the local cluster on 2026-12-20 for the Istio components: `istio-cni-node`, `ztunnel` and `istiod` are 1/1 Ready and the Argo CD apps `istio-base`, `istio-cni`, `istiod` and `istiod-pdb` are Synced/Healthy; `ztunnel` has no `seccompProfile` field and runs as root (the accepted findings above stay). The live state of the other workloads in this entry is not itemized, and a Trivy rescan is not recorded.

- **CNPG token mount hardening and exact workload exceptions (R423 / lane B):** CNPG KSV036 stays accepted for the exact Pod because pinned v1.29.1 lacks the v1.31 token automount override. kube-bench stays root: every non-root variant tried live (UID 1000/10100, with or without DAC_READ_SEARCH, runAsGroup 10100) made the scan fail, so its exact CronJob exception covers KSV010/012/020/021/022/023. The Chaos Mesh controller-manager ReplicaSet keeps three exact checks because chart 2.8.3 exposes no container securityContext.

- **Accept exact operator RBAC findings (Lane D, CIS 5.1.2/5.1.3, R424):** record measured Secret and wildcard rules for six supported exact ClusterRoles in the portal, bilingual reasons and the compliance table. Remove four roles whose former reasons did not justify cluster-wide access; they remain actionable pending version-pinned narrowing and a live reconciliation trial. Observed live on the local cluster on 2026-12-20: the Cilium operator and the two Keycloak operator controller ClusterRoles have no cluster-wide `secrets` rule; only `k8s-monitoring-alloy-operator` still has cluster-wide get, list, watch, create, update, patch and delete on configmaps, secrets, serviceaccounts and services.
- **Harden Cilium 1.19.4 workloads and document CoreDNS kubeadm acceptance (`D-CILIUM-BPFFS-SELINUX`, `D-CILIUM-HARDENING`, R425):** verify the systemd-mounted `/sys/fs/bpf` in `scripts/common/01-prerequisites.sh` and fail-closed check it in `scripts/cluster/03-cni-install.sh` to disable `bpf.autoMount.enabled` (eliminating `mount-bpf-fs` `KSV003`/`KSV004`/`KSV017`) while preserving `cilium-envoy`'s `/sys/fs/bpf` mount via `envoy.extraHostPathMounts`; set `RuntimeDefault` seccomp (`KSV030`/`KSV104`) and `seLinuxOptions=null` (`KSV025`) on `cilium` and `cilium-envoy`; set `runAsUser=0` + `runAsGroup=10100` on `cilium-envoy` (`KSV021`); run `cilium-operator` non-root (`10100:10100`, `KSV012`/`KSV020`/`KSV021`); enable `runAsNonRoot: true`, `RuntimeDefault` seccomp, and `capabilities.drop: [ALL]` on `hubble-ui` (`KSV003`/`KSV004`/`KSV012`/`KSV030`/`KSV104`). Add `scripts/ops/reconcile-cilium-hardening.sh` (`--dry-run`/`--apply`, `D-CILIUM-RECONCILE-BASE`: reads `helm get values`, deep-merges only the hardening overlay with `yq` v4 to preserve live settings the overlay does not name (IPAM, `operator.replicas`, ...), prints unified diff before `--dry-run=server`, waits for all four workload rollouts, and prints the exact `helm rollback` command on failure without auto-rollback) for existing-cluster convergence and update exact Config Audit acceptances for `cilium` (remove `KSV017`, add `KSV001`/`KSV012`/`KSV020`/`KSV021`), `cilium-envoy` (add `KSV105`), `cilium-operator` (`KSV009`/`KSV024`), `hubble-ui` (`KSV020`/`KSV021`), and `coredns` (`KSV012`/`KSV020`/`KSV021`/`KSV022`/`KSV030`/`KSV104`). Observed live on the local cluster on 2026-12-20 (now Cilium v1.20.5): the `cilium` DaemonSet pods use `RuntimeDefault` seccomp; `cilium-envoy` uses `RuntimeDefault`, `runAsUser: 0` and `runAsGroup: 10100`; `cilium-operator` runs `runAsNonRoot` as `10100:10100` with a read-only root filesystem, `drop: [ALL]` and `RuntimeDefault`.
- **Harden control-plane static Pods and enable kubelet `protectKernelDefaults` (CIS 5.2.6/5.2.9/5.2.10/4.2.6, `D-CP-STATIC-POD-SC`, `D-CP-ETCD-DAC`, `D-CP-ETCD-OPTIN`, `D-CP-PATCH-ROLLBACK`, `D-KUBELET-KERNEL-DEFAULTS`, R426):** add kubeadm v1beta4 strategic patches (`scripts/ops/lib/kubeadm-patches/{etcd,kube-apiserver,kube-controller-manager,kube-scheduler}+strategic.yaml`) setting `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, and pod-level `seccompProfile: RuntimeDefault` across `02-init-cluster.sh` (`InitConfiguration.patches.directory` for the three default components), `02-join-control-plane.sh` (`--patches=/etc/kubernetes/patches`), and existing clusters (`scripts/ops/apply-control-plane-security-context.sh`, dry-run by default, repeatable `--component`, node-side `crictl`/`ctr` + local HTTPS / `etcdctl endpoint health` checks with non-blocking API mirror-pod reporting, pre-restore `crictl logs --tail 300`/`crictl inspect` or `ctr` capture in the run backup directory, automatic and `--rollback BACKUP_DIR` restoration of both static-pod manifests and `/etc/kubernetes/patches` from `<backup-dir>/patches/` pre-apply content or `.absent` markers with fail-closed `st_dev`/permission checks and backward-compatible refusal to touch patches on older backup dirs without patch backups). Following the 2026-11-29 node `sudo` + `kubelet` journal RCA (on 2026-11-28 `etcd` applied at `12:29:55` and passed `wait_health` before `kube-apiserver` crashed at `12:32:51` lacking `NET_BIND_SERVICE`; `registry.k8s.io/etcd:3.6.6-0` `getcap` is empty), restore `etcd+strategic.yaml` with `capabilities.add: [DAC_OVERRIDE]` (`D-CP-ETCD-DAC`, preserving `harden-node-files.sh` `etcd:etcd` `0700` `/var/lib/etcd` for CIS 1.1.12 / `KCV0059` while UID 0 `etcd` reads `root:root` `0600` `/etc/kubernetes/pki/etcd`) as an explicit opt-in `--component etcd` (`D-CP-ETCD-OPTIN`, omitted from plain `--apply` so single-node API availability is never interrupted unrequested), verified node-locally via `ctr`/`crictl` plus `/usr/local/bin/etcdctl endpoint health` using `healthcheck-client` certs, and update `etcd-narwhal-master-1` exact Config Audit acceptance from `KSV001`/`KSV003`/`KSV004` to `KSV022`/`KSV106`. The apiserver keeps `NET_BIND_SERVICE` because its v1.35.7 binary carries `cap_net_bind_service=ep` (measured 2026-11-28 on v1.35.7; the 1.37 and 1.38 binaries were not re-inspected, and keeping the capability is harmless if a binary lacks it; `D-CP-APISERVER-FILECAP`; live CapEff `0x400`, isolated exact `KSV022` rule); accept `KSV012`/`KSV020`/`KSV021` on all four `narwhal-master-1` static Pods (kubeadm 1.35.7 ran them as UID/GID 0 when measured; non-root requires alpha `RootlessControlPlane`). Persist and verify the 6 required kernel sysctls (`/etc/sysctl.d/95-kubelet-kernel-defaults.conf`) via `scripts/common/lib-kubelet-kernel-defaults.sh` in `01-prerequisites.sh`, `02-init-cluster.sh`, `02-join-control-plane.sh`, and `02-join-worker.sh` before kubelet starts with `protectKernelDefaults: true`, plus `scripts/ops/apply-kubelet-kernel-defaults.sh` for existing clusters (dry-run default, sysctls verified on all nodes first, serial kubelet restart, `kubelet-config` CM patch last, `--rollback`). The live `--component etcd --apply` trial first ran on 2026-11-30 (its false ROLLBACK FAILED was a probe bug, fixed afterwards) and etcd was applied successfully on 2026-12-01 (see the read-only root entry above); a reboot-survival check is not recorded.

- **Enable EventRateLimit admission (CIS 1.2.10 / AVD-KCV-0010, D-ERL):** configure server and namespace event budgets in kubeadm bootstrap and control-plane joins; add an existing-cluster rollout command. Event writes above budget return HTTP 429.

- **Harden bootstrap CSI NFS sidecars (R417):** the 4.13.2 Helm install idempotently installs a Helm 4 `postrenderer/v1` plugin from the repo scripts before using its name in `--post-renderer`; the plugin fails closed while setting sidecar privilege escalation and read-only rootfs, and 100m CPU limits (10x existing 10m requests) for all containers. Exact controller/node acceptances cite the measured root-owned 0755 shared CSI socket and privileged SYS_ADMIN mount plugin. KSV125 remains actionable pending a separate registry-trust decision; existing clusters install the plugin and rerun the same Helm upgrade on master-1.

- **Stop cluster-wide Secret reads by the Loki and Grafana sidecars and kube-state-metrics (CIS 5.1.2/KSV041, R418):** the sidecars watch ConfigMaps only and each chart's ClusterRole is replaced by a same-named ConfigMap-only role; kube-state-metrics drops only its `secrets` collector. Nothing in the repo used Secret-backed rules, dashboards, datasources or `kube_secret_*` metrics; verified live (31/31 dashboards load, kube-state-metrics up).
- **Switch Falco `modern_ebpf` from `privileged: true` to `leastPrivileged: true` (`D-FALCO-LEAST-PRIV`, CIS 5.2.x/5.7.2, KSV001/KSV003/KSV004/KSV017/KSV030/KSV104, R371/R421):** in `gitops/charts/narwhal-apps/templates/falco.yaml` (chart `9.2.1`, GitOps-only), set `driver.modernEbpf.leastPrivileged: true`, `podSecurityContext.seccompProfile.type: RuntimeDefault`, and `containerSecurityContext` with `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, and `capabilities.add: [BPF, SYS_RESOURCE, PERFMON, SYS_PTRACE]` (keeping `D-falco-rofs` and `D-FALCO-NOISE` unchanged). Narrow `cfg:security-system:DaemonSet:falco:accept` in `portal/src/data/compliance-acceptance-rules.json` by removing `KSV001`, `KSV003`, and `KSV017` and adding `KSV002` (chart `pod-template.tpl` renders `container.apparmor.security.beta.kubernetes.io/falco: unconfined` when `leastPrivileged: true` so containerd AppArmor does not block `/host/proc` `ptrace` reads needed for container/Kubernetes metadata) and `KSV022` (the four kernel tracing capabilities), appending the rationale to the preserved Batch C caveat in `portal/src/lib/i18n.ts` and `docs/common/compliance-hardening.md`. Verified offline with `helm template` and `trivy config` against `falco-9.2.1.tgz` plus R371/R421 (`check-falco-least-privileged.py --mutation-verify`, 21 mutations rejected). Verified live on the single-node cluster (2026-11-27): Falco 1/1 with 0 restarts, `CapEff 000000c001080000`, `NoNewPrivs 1`, `Seccomp 2`, no scap_init errors, and all events in 15 min kept `k8s.ns.name`/pod/image metadata.
- **ArgoCD privilege split Stage 1 (D-OWN-ARGO-STAGED, D-ARGO-SERVER-RO, D-ARGO-PROJECT-WHITELIST, R420; CIS 5.1.2/5.1.3 KSV041/KSV046/KSV048):** make `ClusterRole/argocd-server` (`gitops/charts/narwhal-apps/templates/argocd-server-rbac.yaml`, shared verbatim with `scripts/cluster/13-argocd.sh`) read-only outside `argoproj.io` by removing cluster-wide `secrets`, workload `delete`/`patch`, `pods` `delete`, `batch/jobs` `create`, and CRD-group `resources: ["*"]` (replaced with explicit plural resource names; `velero.io` plurals and Trivy `sbomreports`/`clustersbomreports` are flagged for live `kubectl api-resources` diff) while preserving `pods/log` `get` and `argoproj.io` app lifecycle verbs; narrow `AppProject/platform` `clusterResourceWhitelist` in `gitops/resources/argocd-projects.yaml` from `*/*` to the exact 12 cluster-scoped kinds reconciled by platform Apps (omitting bootstrap-owned `StorageClass`/`CSIDriver`, keeping `tenants` empty); remove the fixed `ClusterRole/argocd-server` RBAC acceptance and add exact `KSV044`/`KSV046` acceptance for `ClusterRole/argocd-application-controller` pending Stage 2 (design option C). R420 rejects 16 mutations. Verified live on the single-node cluster 2026-11-27: argocd-server lost cluster-wide Secret reads and workload writes (kubectl auth can-i), all 56 Applications stayed Synced/Healthy with no `not permitted in project`, test-sso 144/0. Trivy rescan not recorded in the repository.

- **Move SeaweedFS to UID/GID 10100 (CIS 5.7.3, R419):** master, filer, S3 and the hostPath volume server now run non-root as UID/GID 10100 in both GitOps and bootstrap. NFS root-owned entries must be aligned to `10100:10100` before the StatefulSets restart because the NFS CSI driver does not apply `fsGroup`. `01-prerequisites.sh` prepares only empty `/ssd/object_store` directories on each node; existing volume data needs a one-time recursive chown on the labeled node with the volume server stopped. KSV020/KSV021 acceptances are removed; KSV011 stays accepted (no CPU limit, D-sw-qos) and KSV023 is accepted for the owner-approved hostPath. Observed live on the local cluster on 2026-12-20: master, filer, volume and S3 all run as UID/GID 10100 with `runAsNonRoot` and `RuntimeDefault`, up for 4d1h, and the Velero backups of 2026-12-20 Completed.
- **Run CI-only portal version snapshot and behavior trace gates in `make test` (R414).** The static suite checks `node portal/scripts/gen-oss-versions.mjs --check` and evaluates all checked-in behavior traces except the version-consistency trace, which CI binds to fresh consistency evidence. Mutation verification covers a missing `completion_claim` and a mismatched generated JSON snapshot.
- **Drop all capabilities from Velero node-agent (CIS 5.2.x, KSV003/KSV106):** remove the ignored `nodeAgent.privileged` value and set `containerSecurityContext.capabilities.drop: [ALL]` in GitOps and bootstrap. With the node-agent container at CapEff zero, a measured kopia fs-backup and restore completed and preserved uid/gid and file modes (the data copy runs in per-volume data-path Pods with chart-default capabilities); a future uploader that needs capabilities would require a new measured exception.
- **Enforce API server trust for kubelet serving TLS (CIS 1.2.6/1.3.6, R416).** Pin the controller-manager rotation gate and enable API server CA validation after each control plane verifies every registered kubelet's serving certificate. Persist the flags for kubeadm joins and upgrades. The operator procedure includes dry-run and rollback.
- R410 now rejects OpenBao and Headlamp bootstrap Helm chart versions that differ from the GitOps pins.
- **Harden node-agent pod security (Batch C, R411):** Istio CNI sets RuntimeDefault seccomp in GitOps and bootstrap. Both kube-vip static Pod generators keep UID 0 with primary GID 10100, drop ALL capabilities, add only NET_ADMIN/NET_RAW, disable privilege escalation and set pod seccomp to RuntimeDefault. MetalLB 0.16.1 renders speaker GID 10100 from the GitOps and bootstrap values and explicitly sets `runAsUser: 0` for containerd sandbox creation. The kube-vip and MetalLB fixes passed pre-merge live trials. Istio CNI was verified by chart render. The compliance hardening guide records the results and the manual kube-vip rollout.
- **Enable CA-signed kubelet serving certificates in stages (CIS 1.2.6/1.3.6, R412).** Bootstrap runs the pinned PostFinance approver after Cilium with exact node names and private `/32` addresses from provisioning. Leader election and events are scoped to `kube-system`. The rollout verifies each node's served certificate against the cluster CA and its issued CSR before publishing the kubeadm configuration for future joins. Existing clusters use the staged operator procedure.

- **Run the OpenBao agent injector and Headlamp as UID/GID 10100 (pod-security Batch B, CIS 5.7.3 KSV020/KSV021, R410):** both workloads are stateless, so `injector.uid`/`injector.gid` (chart 0.28.3) and Headlamp's main container plus its `ca-bundle` init container (`runAsUser`/`runAsGroup`, chart 0.46.0) move from 100 (GID 1000/101) to 10100 in the GitOps Applications and in the bootstrap installs (`08-4-storage.sh`, `08-3-security.sh`). The OpenBao server keeps UID 100 because its Raft PVC is owned by 100:1000. Harbor nginx/portal are deliberately unchanged: chart 1.19.1 hardcodes the pod UID 10000 and its only knob, `containerSecurityContext`, is shared by the PVC-owning core/jobservice/registry/redis, so R410 forbids setting a UID there. Existing pods restart on the next sync; revert by removing the keys.

- **Scope ApplicationSet controller Secret and ConfigMap reads to `devtools` (CIS 5.1.2/KSV041, R409).** Argo CD bootstrap removes the exact cluster-wide `get/list/watch` rule and preserves the namespaced grant. Existing clusters converge when bootstrap reapplies the filtered manifest. R409 checks the render and rejects three mutations.
- **Drop the unused Istio reader RBAC and Alloy logs Secret access (D-ISTIO-READER, D-ALLOY-RBAC, R407, R408; CIS 5.1.2 KSV041, 5.1.3 KSV046):** (1) `global.enableReaderRBAC: false` on both `istio-base` and `istiod` (GitOps Applications and `scripts/cluster/09-istio-ambient.sh`) removes `ClusterRole`/`ClusterRoleBinding` `istio-reader-clusterrole-istio-system` and `ServiceAccount/istio-system/istio-reader-service-account`; the charts document them as multicluster remote-secret only. On existing clusters the ServiceAccount stays (it is owned by the bootstrap Helm release `istio-base`, which ArgoCD does not prune) until `helm upgrade istio-base` runs; it has no RBAC bound once the ClusterRoleBinding is gone. Read-only live check before the change: no `istio/multiCluster` Secret, no pod running as the ServiceAccount (0 of 106), no token Secret, one node and one cluster, `meshNetworks` empty. (2) `collectors.alloy-logs.rbac.rules` in `k8s-monitoring.yaml` and `08-2-monitoring.sh` lists the 9 k8s-monitoring 4.2.0 rules with the `remote.kubernetes.*` rule narrowed from `[configmaps, secrets]` to `[configmaps]`, so the `k8s-monitoring-alloy-logs` ClusterRole no longer reads Secrets cluster-wide (live `config.alloy` has no `remote.kubernetes`, `discovery.kubernetes` uses the `pod` role only; the other 12 rules are unchanged). The `k8s-monitoring-alloy-operator` ClusterRole keeps its own Secret verbs. `helm template` confirms the objects are gone and the rest kept. Escape hatches are in the values comments.

- **Harden cert-manager, MetalLB controller, trivy-server and istiod pod security contexts (pod-security Batch A, R405):** (1) `cert-manager`, `cert-manager-webhook` and `cert-manager-cainjector` get explicit `runAsUser`/`runAsGroup` `65532` (the image's own `nonroot` user from `crane config`/passwd, so the live identity does not change; deep-merged with the chart's `runAsNonRoot` and `RuntimeDefault` seccomp, `KSV020`/`KSV021`) in `gitops/charts/narwhal-apps/templates/cert-manager.yaml` and the `scripts/cluster/08-1-networking.sh` install; (2) the MetalLB `controller.securityContext` gains `runAsGroup: 65534` (image `nobody:65534:65534`, `KSV021`) while keeping its `seccompProfile`, in `metallb.yaml` and `08-1-networking.sh`; (3) `trivy.server.podSecurityContext` in `trivy-operator.yaml` gains `runAsGroup: 65534` (`KSV021`) with the existing seccomp and container hardening kept (GitOps only, no bootstrap install); (4) `istiod` gets a top-level `seccompProfile: RuntimeDefault` (`KSV030`/`KSV104`; `gateways.seccompProfile` does not reach the `discovery` container) in `istiod.yaml` and the `09-istio-ambient.sh` values. `istio-cni` is untouched. `KSV020`/`KSV021` remain for istiod (the chart has no UID/GID knob; image user `1337`). New `R405` (`check-pod-security-batch-a.py --mutation-verify`, 22 mutations) pins GitOps and bootstrap values per release block. Rendered with `helm template` (cert-manager v1.20.2, metallb 0.16.1, trivy-operator 0.38.1, istiod 1.30.1). Pre-merge live trial (2026-11-26): all four workloads rolled out (cert-manager, MetalLB controller and trivy-server with the explicit UID/GID values, the runtime identity unchanged; istiod with RuntimeDefault seccomp) and Trivy recorded `success: true` for the targeted checks (istiod `KSV020`/`KSV021` stay failed by design).

- **Let the built-in trivy-server pull its DB from in-cluster Harbor over HTTP (D-TRIVY-SERVER-INSECURE, R405):** chart 0.38.1 (#807) renders the server's `TRIVY_INSECURE` from `operator.builtInServerRegistryInsecure` (default `false`), while `harbor.devtools.svc` serves plain HTTP on port 80 only. Once the server's PVC copy of the DB was due for an update it retried `https://harbor…:443` and crash-looped (measured 2026-11-26 during the Batch A live trial); `operator.builtInServerRegistryInsecure: true` fixed it live (DB downloaded, pod Ready, 0 restarts). Because the chart pins the server pod's `checksum/config` to a fixed hash, a `narwhal.io/trivy-server-config-rev` pod annotation (D-TRIVY-SERVER-ROLL) now rolls the server when such values change.
- **Scope Chaos Mesh to `chaos-testing` and run the controller non-root (D-OWN-CHAOS, D-CHAOS-OWN-RBAC, R406):** Turn off chart RBAC and sync explicit controller-only RBAC from `gitops/resources/chaos-mesh-rbac.yaml` in the same Application. Experiment permissions and Secret reads are namespace-scoped, Secret writes are removed, and the controller runs as UID/GID `65532:65532` with `RuntimeDefault` seccomp. Cluster permissions cover node, PV and RemoteCluster reads and SubjectAccessReview creation. The 2026-11-26 trial of the first attempt observed restarts when the RemoteCluster list request was denied. The replacement RBAC passed local rendering and R406, and a pre-merge live trial of it (2026-11-26) ran the controller for 12 minutes with 0 restarts and 0 forbidden log lines, applied a PodChaos pod-kill in `chaos-testing`, denied pod deletion in `devtools` and allowed RemoteCluster reads. Other experiment kinds (NetworkChaos, StressChaos, Schedule, Workflow) were not exercised live.

- **Upgrade `trivy-operator` to `0.36.1` (chart `0.38.1`) and record passing checks in per-resource reports (Phase 2, R388, R391, R404):** bump `gitops/charts/narwhal-apps/templates/trivy-operator.yaml` to chart `0.38.1` (`appVersion` `0.36.1`, `trivy` `0.76.1`, `node-collector` `0.3.1`), add string `trivyOperator.reportRecordFailedChecksOnly: "false"` (chart `operator.yaml` uses Helm `with`, which drops boolean `false`), and switch all `ClusterComplianceReport` specs (`trivy-operator.yaml` CIS/NSA plus `gitops/resources/pss-compliance.yaml` and `gitops/resources/kisa-compliance.yaml`) to `reportType: summary` (`D-CCR-SUMMARY`, preventing `etcd` 1.5 MiB object overflow and the upstream `FromDetailReport` `Success: false` bug while keeping `spec.compliance.controls` for portal 1.1.28+ per-resource verdict evaluation); update `scripts/airgap/images.txt`, `scripts/airgap/lib/image-digests.tsv` (multi-arch `amd64`/`arm64` index digests), `scripts/verify/security-db-bundle-check.sh` (`0.76.1`), `VERSIONS.md`, `portal/src/data/oss-versions.generated.json`, `portal/scripts/gen-trivy-check-catalogue.mjs`, `portal/src/data/trivy-check-catalogue.generated.{json,sha256.json}` (`trivy-checks` `v1.12.2-0.20261012053351-ac85645895ed`, 165 checks), and regression checks `R388`/`R391`/`R404` (`check-trivy-pass-records.py --mutation-verify`, 12 mutations). Observed live on the local cluster on 2026-12-20: now operator `0.37.0` (chart `0.39.0`) with trivy-server `0.77.0`, Argo CD Synced/Healthy; 21 VulnerabilityReports (newest 2026-12-20T04:30Z) and a newest ConfigAuditReport at 08:05Z.

- **Grant `narwhal-portal` ClusterRole single-CRD `get` on `gateways.gateway.networking.k8s.io` and enable `OSS_UPDATES_UPSTREAM` for Portal Settings > OSS Updates (R378, R394):** per explicit owner approval (2026-11-24), (1) deliberately widened `ClusterRole narwhal-portal` in `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml` with `apiGroups: [apiextensions.k8s.io]`, `resources: [customresourcedefinitions]`, `resourceNames: [gateways.gateway.networking.k8s.io]`, `verbs: [get]` (no `list`/`watch`, no other CRDs) so `getOssClusterInventory()` can read the `gateway.networking.k8s.io/bundle-version` annotation instead of reporting `unknown: no-permission`, and updated R378 (`check-portal-replicasets-rbac.py --mutation-verify`, 15 mutations) and R394 (`check-portal-oss-updates-truth.py --mutation-verify`, 27 mutations) to pin `resourceNames` and reject widening to `list` or dropping `resourceNames`; (2) wired `provider` from `narwhal-apps` (`templates/narwhal-platform.yaml`) into `narwhal-platform` (`values.yaml`) and set `OSS_UPDATES_UPSTREAM` on the `narwhal-portal` Deployment (`"true"` by default/`vagrant`, `"false"` for airgap `kakao`, `D-OSS-UPSTREAM`: unauthenticated GitHub Releases API 60 req/h per IP, cached 6h/21600s in Valkey with 10m/600s failure TTL degrading to `unavailable`/`upstream-failed` when offline; escape hatch: unset `OSS_UPDATES_UPSTREAM` or set `provider=kakao`). Applied live on the local cluster for the ClusterRole, observed 2026-12-20: the CRD `resourceNames` `gateways` `get` rule is present, and impersonating `system:serviceaccount:devtools:narwhal-portal`, `get` on the custom resource `gateways` is `no` (expected, the grant is for the CRD object); a `can-i` on the CRD object `gateways.gateway.networking.k8s.io` is `yes` (and `no` for another CRD, `httproutes.gateway.networking.k8s.io`); the live `OSS_UPDATES_UPSTREAM` value is not recorded.

- **Grant `narwhal-portal` ClusterRole read-only `get`/`list` on `apps/replicasets` and filter superseded Deployment revisions in Portal Compliance (R378, #727):** per explicit owner decision (2026-11-19), added `get`/`list` (no `watch`, no write verbs) on `apps` `replicasets` to `ClusterRole narwhal-portal` in `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml` so Portal Compliance fetches `/apis/apps/v1/replicasets` in the same request path as `configauditreports` (no separate ReplicaSet cache), excludes `ConfigAuditReport` entries only for fully drained superseded Deployment revisions (`Deployment` ownerReference, `spec.replicas == 0` and `status.replicas == 0`, and another ReplicaSet of the same Deployment with a higher `deployment.kubernetes.io/revision` — keeping standalone ReplicaSets, scaled-to-zero current Deployment revisions, terminating pods, and unknown metadata), and verifies `Deployment` `ownerReferences` before accepting hash-suffixed ReplicaSet exceptions (failing safe to keep reports with one warning when ReplicaSet lookup fails or an entry is absent); updated `docs/common/compliance-hardening.md`, `docs/common/lessons-log.md`, and R378 (`check-portal-replicasets-rbac.py --mutation-verify`, pinning the entire `narwhal-portal` ClusterRole rule set with 10 mutations rejected). Applied live on the local cluster, observed 2026-12-20: the live ClusterRole has the `replicasets` `get`/`list` rule, and impersonating `system:serviceaccount:devtools:narwhal-portal`, `get`/`list` on `replicasets` is `yes` and `watch`/`delete` is `no`.
- **Round-5 compliance hardening (R375, #726):** enforce `readOnlyRootFilesystem: true` on `platform-system/apisix` across `scripts/cluster/08-1-networking.sh` and `gitops/charts/narwhal-apps/templates/apisix.yaml` using an `init-conf` initContainer (`apache/apisix:3.15.0-ubuntu`, `cp -R /usr/local/apisix/conf/. /conf-rw/`) and writable `emptyDir` mounts at `/usr/local/apisix/conf` (before `cert/narwhal`), `/usr/local/apisix/logs`, `/tmp`, and `/usr/local/apisix/{client_body,proxy,fastcgi,uwsgi,scgi}_temp`; verified via offline `helm template` (`apisix-2.13.0.tgz`), R356/R375, and throwaway-pod trials (measured 2026-11-19; clean install pending; run `scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system --divergence` after rollout). Live on the local single-node cluster (measured 2026-11-19): the serving APISIX Deployment rolled out with the read-only root, all six ingress hosts answered before and after, and the divergence check reported routes 26/26, upstreams 14/14, ssls 1/1. Observed again on the local cluster on 2026-12-20: the `apisix` and `init-conf` containers show `readOnlyRootFilesystem: true`, `runAsNonRoot`, `drop: [ALL]` and `RuntimeDefault`, now on image `3.21.0-ubuntu`; the clean-install verification is still pending and is part of the v1.6.0 rehearsal. The `alloy-logs` collector now runs with no added capabilities (`capabilities.add: []`, D-alloy-caps; the key must stay present or the chart merges its 14 defaults back): logs from ten namespaces kept arriving in Loki, a new pod's lines were collected, no permission errors.

- **Airgap security DB CA bundle validation and documentation (R372, #728):** validate `--ca-cert` early in `push-security-db.sh` across all certificate blocks in the PEM bundle (accepting bundles with at least one currently valid certificate, tolerating CRLF and comments, rejecting missing/empty/non-PEM/unparseable blocks and bundles with no valid certificates, and warning on expired or not-yet-valid siblings without leaking certificate content); fix documentation across operations, DNS access, and disaster recovery to export `narwhal-ca-cert` from the canonical `devtools` namespace instead of the non-existent `cert-manager` namespace.

- **Round-4 compliance hardening (R371):** enforce `readOnlyRootFilesystem: true` with explicit `privileged: true` on `security-system/falco` (`falco.yaml`, GitOps-only), `readOnlyRootFilesystem: true` with `/root` and `/tmp` `emptyDir` mounts on `storage/velero` `node-agent` (`velero.yaml`, `08-4-storage.sh`), and `podSecurityContext.seccompProfile.type=RuntimeDefault` + `securityContext.privileged=true` + `securityContext.readOnlyRootFilesystem=true` via chart values on `nfs-quota-agent` (`05-nfs-quota-agent.sh`); verified live on the local single-node cluster (measured 2026-11-19: Falco Ready with 0 restarts and 22 events in 2m after a test pod, Velero `velero-daily-full` backup Completed 1771/1771 with 2 PodVolumeBackups and 0 read-only errors/restarts, `nfs-quota-agent` Running with 0 restarts and quota/history/cleanup loops active; no volume-data restore and no clean install were run).
- **Round-3 compliance hardening (R370):** enforce `readOnlyRootFilesystem: true` on `storage/velero` server with a `/home/cnb` `emptyDir` (`velero-home`, no second `/tmp` mount; `node-agent` untouched) across `velero.yaml` and `08-4-storage.sh`, and on `iam/keycloak-operator` with a `/tmp` `emptyDir` in `11-keycloak.sh` (Keycloak StatefulSet untouched); verified on the local single-node cluster (measured 2026-11-18: Velero full backup 1774/1774, keycloak-operator started in 3.6s with Keycloak CR Ready=True HasErrors=False; the next two hourly kopia repository maintenance Jobs completed under the read-only root with the `/home/cnb` and `/tmp` mounts inherited, and a ConfigMap restore completed 4/4; a volume-data restore and a clean install remain unrun).
- **Persist node file permissions across reinstallation:** wire `scripts/cluster/harden-node-files.sh` into provisioning (`02-init-cluster.sh`, `02-join-control-plane.sh`, `02-join-worker.sh`, `03-cni-install.sh`) non-fatally and idempotently to enforce CIS 1.1.9, 1.1.12, 4.1.1, 4.1.7, 4.1.9 (R368; clean install pending).
- **Round-2 compliance hardening (R366):** enforce `runAsNonRoot` (`1000:1000`) across all Gitea containers in `12-gitea.sh`; enable `tempo.securityContext` (`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `drop: [ALL]`) with a `/tmp` `emptyDir` in `tempo.yaml` and `08-2-monitoring.sh`, and align the GitOps Tempo persistence with the bootstrap install and the live StatefulSet (10Gi `nfs-csi` claim at `/var/tempo`; the value said `false` but never took effect); add `runAsGroup=65532` parity for `apisix-ingress-controller` in `08-1-networking.sh` without touching `apisix`/`apisix-etcd`; set Velero server `runAsNonRoot: true` with real `cnb` UID `1002`/GID `1000` (omitting `fsGroup` and `readOnlyRootFilesystem`) in `velero.yaml` and `08-4-storage.sh`; classify `iam/keycloak` and `iam/keycloak-operator` `KSV014` as `upstream` (offline `helm template` and R362/R366 verified; applied to the local single-node cluster on 2026-11-18: pods ready, Tempo `/ready`, a full Velero backup completed, 17/17 ApisixRoutes synced).

- **Upgrade note for the hardening above:** rolling out `apisix-etcd` restarts it and, because its data lives in an `emptyDir`, drops every APISIX route; ingress keeps working only until the next APISIX restart (#714). After applying, force a resync by touching the APISIX custom resources (`kubectl annotate apisixupstreams,apisixtlses,apisixroutes -A --all narwhal.io/resync=$(date +%s) --overwrite`) and confirm the ingress hosts answer; if the ingress controller restarted while etcd was empty and resources report `ResourceSyncAborted`, run `scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system` as well. `keycloak` and `openbao-0` restart once (OpenBao is `OnDelete`: delete the pod to pick up the new template; auto-unseal follows). The retired `harbor-db-rw`, `gitea-db-rw` and `authentik-db-rw` Services are not pruned by ArgoCD on existing clusters — delete them after Harbor and Gitea report the direct database host.
- Hardened DevTools components for Trivy compliance: added Headlamp readOnlyRootFilesystem and ca-bundle resources, Kong resources, Chaos Mesh CPU limits, Harbor portal/nginx/redis resources, Gitea resources, and ArgoCD initContainer resources (KSV014 -1, KSV011/015/016/018 -48+).
- Connect Harbor/Gitea directly to CNPG, retire three DB ExternalName aliases, and bound CNPG operator resources (requests 50m/128Mi; limits 300m/256Mi).
- **Harden self-authored platform workloads (`apisix-etcd`, `narwhal-portal`, `narwhal-portal-valkey`).** Added full pod/container `securityContext` (`uid/gid/fsGroup: 10001`, `RuntimeDefault` seccomp, `allowPrivilegeEscalation: false`, `drop: [ALL]`, `readOnlyRootFilesystem: true`) on `apisix-etcd`; enabled `readOnlyRootFilesystem: true` on `narwhal-portal-valkey` and `narwhal-portal` (with `runAsGroup/fsGroup: 1001` and writable `emptyDir` mounts at `/tmp` and `/app/.next/cache`), updating `check-workload-runtime-posture.py` (`platform-system:missingSeccomp` 2→1) and pinning the contract with `R352` (no live rollout claimed).
- **Harden custom RBAC:** make `platform-admin` pod logs read-only and remove unused Secret access from the Velero UI Role (R354).
- **Harden platform-system networking workloads (Lane 4).** Disable unused MetalLB frr-k8s DaemonSet in L2 mode, add speaker/controller resources and seccomp RuntimeDefault, move APISIX resources to top-level with runAsUser 636 non-root, harden APISIX Ingress Controller with readOnlyRootFilesystem and non-root UID 65532, and add resource requests/limits across cert-manager workloads (D-NETWORKING-HARDENING).
- **Harden Security & IAM workloads (`falcosidekick`, `trivy-operator`, `trivy-server`, `kyverno`, `keycloak`, `keycloak-operator`, and `waypoint` seccomp via istiod).** Adds non-root/capability/seccomp/CPU-limit defaults verified against the bundled Helm charts and Keycloak CRD, achieves bootstrap/GitOps parity for `kyverno` limits in `08-3-security.sh` and `istiod` `gateways.seccompProfile.type: RuntimeDefault` in `09-istio-ambient.sh` and `istiod.yaml`, and keeps `KSV014` (`readOnlyRootFilesystem`) unset on Keycloak until writable paths are live-tested (R358/R359; offline-verified only at the time; `readOnlyRootFilesystem` on Keycloak was later enabled and measured live, see `D-KC-ROFS`/R438 above).
- **Harden monitoring stack compliance (prometheus-stack, k8s-monitoring, loki; Lane 6).** Sets resource requests and limits across Prometheus Operator, node-exporter, kube-state-metrics, Alertmanager, Grafana (main and sidecars), Alloy Operator, and Alloy log tailer config-reloader; drops NET_RAW and mounts emptyDir /tmp for readOnlyRootFilesystem on Grafana and Alloy; sets loki-sc-rules sidecar CPU limit (100m); ensures 100% bootstrap parity in 08-2-monitoring.sh (D-MON-HARDENING, R360).
- **Hardened `storage` workloads (`seaweedfs`, `openbao`, `velero`, `velero-ui`) across GitOps and `scripts/cluster/08-4-storage.sh` (R362):** set `seaweedfs-s3` non-root (`uid 1000`) with `emptyDir` logs, `runAsNonRoot: true` on `seaweedfs-master`/`filer`, `readOnlyRootFilesystem: true` + `/tmp` `emptyDir` on SeaweedFS, OpenBao and Velero UI — but not on the Velero server, whose kopia client writes under `$HOME` and whose repo-maintenance Jobs failed with a read-only root (preserving `seaweedfs-volume` and Velero `node-agent` host/UID contracts); the OpenBao injector now replaces its pod in place because the chart's per-node anti-affinity deadlocks a surge rollout on one node, and conservative CPU/memory requests/limits on `openbao`, `openbao-agent-injector`, `velero`, `velero-plugin-for-aws`, and `node-agent` (verified live on the single-node cluster: OpenBao unseals on a read-only root, a full backup completes, kopia maintenance succeeds).

- **Scope Kyverno signature Audit to the signed portal repository (#683).** Include `devtools`, exclude unsigned third-party/Narwhal images, and accept tag references without digest mutation; CycloneDX checks remain. Live check: third-party violations stopped, and Kyverno now reports the portal signature as not found — Cosign v3 stores it as an OCI referrer that Kyverno 1.18.1 did not verify (#684, closed 2026-11-19 after the legacy-format Cosign signature and CycloneDX attestation publishing of #745, #746 and #749); Audit only.

- **Portal is pinned to `narwhal-portal:1.2.0` (was 1.1.15 in released v1.5.0; 1.1.16 to 1.1.43 were intermediate pins).** The portal changes from 1.1.16 to 1.2.0 are listed in `portal/CHANGELOG.md`. The image `ghcr.io/dasomel/narwhal-portal:1.2.0` is signed (cosign, public key `scripts/airgap/keys/cosign.pub`) and published as an image index with linux/amd64 and linux/arm64 (digest `sha256:9999bd236e770f04cfc2e394b6ac63437303085c35feb3fad2673acb8149cf3f`, measured with `crane digest`, and `cosign verify` with the repository key returned rc=0, both on 2026-12-21). No live rollout of this pin is claimed.

### Verification

Measured on 2026-12-17 and 2026-12-21; each result belongs to the run named in its item.

- **Live upgrade path (2026-12-17, long-lived local single-node cluster):** `scripts/ops/upgrade-k8s.sh`
  took the cluster from v1.36.8 to v1.37.4 and then to v1.38.0, with backups first (Velero daily-full,
  CNPG backup, etcd snapshot); both hops PASS. End state: node v1.38.0, etcd 3.7.3-0, CoreDNS v1.15.0,
  Argo CD applications 62/62 Synced/Healthy, 6/6 Certificates Ready, `test-sso.sh` 0 FAIL 0 WARN.
- **Fresh install rehearsal (2026-12-21, disposable single-node VM, `NARWHAL_TOPOLOGY=single`, NFS data
  disk 60 GB):** `scripts/up.sh` from `main` at `fa07f168`; Phase 1 took 13 minutes, Phase 2
  completed on its first attempt, under an hour in total (an earlier launch from a reused bundle had failed in Phase 1 because stale older chart files were installed; see Known limitations). Result: node v1.38.0 Ready, Cilium v1.20.5, Argo CD
  applications 62/62 Synced/Healthy, Portal `narwhal-portal:1.2.0` (digest `sha256:9999bd23...`) ready with
  `/api/health/ready` 200, `verify-cluster.sh` 133 PASS / 0 FAIL / 3 WARN (after the Trivy step below; the WARNs are the known kubelet hardening gap (CIS 4.2.6/4.2.12/4.2.13), the VIP API endpoint not answering on a single node (the check falls back to the node-local address) and the OpenBao snapshot recipient),
  `test-sso.sh` 144 PASS / 0 FAIL, `verify-backup.sh` 16 PASS / 1 FAIL / 4 WARN. The one FAIL is the
  OpenBao snapshot recipient, which is activated per cluster (`docs/runbooks/openbao-snapshot-backup.md`).
- **Trivy DB on a fresh install:** `trivy-server` stays in CrashLoopBackOff and `verify-cluster.sh`
  reports 2 FAIL until the Trivy DB has been copied into Harbor. The `trivy-db-refresh` CronJob
  (`17 */6 * * *`) does it on its first run (which can be up to six hours after install), or run
  `kubectl create job --from=cronjob/trivy-db-refresh <name> -n security-system`. After that and a restart
  of `trivy-server` the check passed. The manual job also confirmed that the immutable skopeo image works
  on a fresh install.
- **Repository tests:** the full `make test` run recorded in #1102 was 604 PASS, 0 FAIL on its head
  `4ee4af65`, before the merge; it was not repeated on the merge commit.

### Known limitations

- **Air-gap install was not verified for this release:** neither the air-gap bundle build nor an
  `AIRGAP=1` install was exercised. A non-air-gap install also needs the bundle directory with charts,
  binaries and manifests (`scripts/airgap/check-bundle.sh`). When the bundle is rebuilt in place, older
  chart `.tgz` files are not pruned and `chart()` in `scripts/common/lib-charts.sh` takes the first
  match in glob order, which is normally the oldest: remove old versions before installing.
- **HA (3+3) topology was not exercised** in this release cycle: the live cluster and the rehearsal were
  both single-node.
- **CNCF conformance was not run for 1.38:** the runner and the pins exist (#1088, R496), but no
  conformance run was executed and nothing was submitted (see the conformance item above).
- **Fresh-install steps that need an operator:** the Trivy DB copy and the per-cluster OpenBao snapshot
  recipient described under Verification.
- **Live verification not completed in this release** (open items carried from #1101): PV owners and
  Trivy results for Harbor, OpenBao and Keycloak (CIS 5.7.3 Lane E2); the KSV125 registry-trust decision;
  APISIX node file permissions and fresh-install verification of node file permissions; audit log
  ingestion volume, compactor deletion and alert firing; the live value of `OSS_UPDATES_UPSTREAM`; Trivy
  rescans for the Istio, Keycloak and Cilium items.

## [1.5.0] - 2026-11-14

Adds a single-node local development profile alongside the default HA topology, ships the redesigned
Portal through 1.1.15, and updates notification-channel, identity and encrypted-backup integration.

### Upgrade notes

- **Local topology is explicit (#662, #664).** HA remains the default (3 control planes + 3 workers).
  `NARWHAL_TOPOLOGY=single ./scripts/up.sh` creates one 10-vCPU / 24GB development VM with one CNPG
  instance and reduced replicas; it provides no HA. To switch, back up data and destroy the entire
  old fleet first. Both profiles share IPs, VIP and the NFS data path. See
  `docs/vagrant/operations.md` section 17. Full teardown deletes the local NFS data disk and PV data.
- **Existing Keycloak integrations:** re-run `11-2-keycloak-config.sh` and `11-3-keycloak-clients.sh`
  through the documented Phase 2 path to enable 30-day user login events and grant the Portal
  service account `view-events` (#648, #652). Older logins cannot be reconstructed from events
  that were never retained. The bootstrap issuer now uses the canonical HTTPS hostname before
  GitOps starts, preventing an internal `:9443` issuer mismatch on fresh installations (#662).
- **OpenBao encryption needs operator-held key material (#613).** The recipient fingerprint is
  pinned in GitOps; the public recipient certificate and auth prerequisites must exist in the
  cluster, while the private key stays offline. A configured CronJob or a successful Velero
  `daily-openbao` backup does not prove a fresh raft snapshot or successful restore. Follow
  `docs/runbooks/openbao-snapshot-backup.md` and verify both separately after rebuilding a cluster.
- **Fresh Harbor needs the security databases.** Verify the `trivy-db-refresh` job and populate
  missing artifacts with the fetch → promote (`--approved-by <operator>`) → push procedure in
  `scripts/airgap/README.md`. `push-security-db.sh --ca-cert` now passes the correct certificate
  directory to `skopeo copy` (#664).
  The `trivy-db-refresh` CronJob runs every 6 hours, so `trivy-server` stays in CrashLoopBackOff
  on a new cluster until its first run; start one with
  `kubectl -n security-system create job --from=cronjob/trivy-db-refresh <name>`.

### Added and changed

- Single-node profile selection is recorded on the host and in `/etc/narwhal-topology`; guest
  verification and reboot healing resolve that profile without requiring an environment variable
  (#662). Single provisioning/healing removes the control-plane external-LB exclusion label so
  MetalLB can advertise the gateway IP; HA keeps the label (#664).
- Portal-managed Alertmanager receivers support notification-channel settings and the firing-alert
  view (#612, #614). Keycloak login uses the split layout and Beluga deep-sea panel (#621, #639).
- The Portal user list reads groups and retained login events, with session fallback when history
  is unavailable (#643, #648). Architecture health uses workload readiness and excludes one-off
  Jobs while preserving ambiguous namespace-less telemetry (#649, #653).
- `show-credentials.sh` identifies a Narwhal cluster before its first Secret read, refusing unrelated
  kubectl contexts (#661). Weekly GitHub Actions evidence backfill and expanded tenant-view
  regression coverage were added (#616, #654); stale agent-document paths were corrected (#665).
- Air-gap digests were refreshed for moved busybox, valkey and kong tags (#611). Existing generated
  bundles must be rebuilt and verified against the current image inventory (#663).

### Fixed

- Harbor's trivy-db retention and GC calls retry transient HTTP 5xx (bounded, never 4xx), and the
  robot Secret `security-system/trivy-db-refresh` is written even if retention/GC finally fail
  (#670). A fresh HA install had lost the Secret to a single `POST /retentions` 500, leaving
  `trivy-server` without a database; the fresh single install then hit three 500s and recovered.
- Gitea OAuth2, the `narwhal` organization and its teams are configured after the Recreate rollout
  completes, and the pod lookup skips terminating pods (#671). A fresh single install had skipped
  the step because no Gitea pod existed yet, failing four SSO checks.

### Verification

Fresh installs from this release line on the local Vagrant cluster (2026-11-14):

- HA 3+3: 6 nodes Ready, 48/48 ArgoCD applications Synced/Healthy, `verify-cluster.sh` FAIL 0,
  `test-sso.sh` 160/160. Provisioning needed manual recovery (apt lists lock on two masters, a
  duplicate NAT address on master-2) and the Trivy Secret was restored by hand before #670.
- Single: provisioned in one unattended `up.sh` run (about 38 minutes), 48/48 applications
  Synced/Healthy, `verify-cluster.sh` FAIL 0, gateway reachable over HTTPS from the host (#664).
  `test-sso.sh` passed 144/144 after re-running the fixed `12-gitea.sh` (#671); the #671 fix itself
  has not yet been exercised by a full fresh install.
- `verify-cluster.sh` reports one WARN on both topologies: its VIP API probe reads admin.conf as
  the `vagrant` user; the VIP `/healthz` endpoint returned 200.

### Known limitations

- **Tenant visibility (#659):** an unmapped developer team falls back to the developer role's
  namespace defaults, which are broad in the shipped config. Explicitly narrow `roleDefaults` and
  configure team mappings before using the Portal for isolated tenants. This release does not fix
  that default-policy issue; write authorization and read visibility use different scope rules.
- Keycloak Operator readiness can remain unhealthy after an API connectivity interruption (#656).
  Local host CPU contention is a suspected cause of etcd leader changes (#660); avoid concurrent heavy host-side
  test runs during provisioning and consult the existing incident guidance.
- Full-backup completion is still tracked in #657. Treat `PartiallyFailed` as a failure and verify
  the complete backup and restore path; fresh-cluster health alone does not close that incident.

### Portal image

- **Portal is pinned to `narwhal-portal:1.1.15` (was 1.1.9).** 1.1.10 adds the alerts page and
  notification channel settings (#610, #614), and keeps the partial-results notice visible after
  Trivy data is refetched (#505, #615); 1.1.11 applies the Figma split-layout login (#619, #620), which
  matches the new Keycloak login theme (#621); 1.1.12 brings the Figma app shell (grouped sidebar), dashboard and
  empty states (#624, #634); 1.1.13 redesigns the Architecture page and the onboarding platform figure (#640)
  and fixes the user list groups and session time (#641); 1.1.14 derives architecture statuses from
  workload readiness, hides one-off Jobs (#646) and shows the last login from Keycloak login events (#647); 1.1.15
  preserves namespace-less service telemetry when a same-name Job in another namespace cannot be distinguished
  from a live service (narwhal#653). The image is Cosign-signed with the repository key (index digest `sha256:88466fb2…`). Mirror it to a cluster bastion
  by digest before the pin goes live there (`scripts/airgap/README.md`, "Mirror a pin bump"); the local Vagrant
  cluster pulls from ghcr.io directly.

## [1.4.0] - 2026-11-09

A stabilisation release after the 1.3.0 hardening. The local cluster was reworked after node-level
out-of-memory kills, host-disk growth and an etcd/NFS I/O incident (worker VMs with 8GB, a dedicated
NFS data disk, far fewer Trivy scan writes, QoS and spreading for the backup path and the monitoring
stack). Keycloak, Velero UI and the gateway admin UIs are now tied to the `cluster-admin` group, and new
alerts cover failures that went unseen (CNPG WAL archiving, mesh certificates, a stale Trivy DB mirror,
Velero backups, VM disk growth). Several changes need an operator action on an existing cluster; read
**Upgrade notes** first.

### Upgrade notes

- **Worker VM memory is 8GB (#597).** `WORKER_MEMORY` goes from 6144 to 8192 (masters stay at 6GB), so
  the host needs about 42GB for the VMs (README: 48GB+ RAM). A running VM keeps its old `memsize`, so
  an existing cluster needs a rolling restart, one worker at a time: cordon and drain, `vagrant halt
  <worker> && vagrant up <worker> --no-provision`, uncordon, then check that allocatable memory is
  about 7.3GiB before the next worker. Because `narwhal-db` now requires anti-affinity (#590), check
  where the CNPG primary runs before each drain, switch it over if it is on that worker, and never take
  down two workers at once. Full procedure and rollback: `docs/vagrant/operations.md` section 13.
- **NFS export moves to a dedicated disk on master-1 (#605, #606); existing clusters need an owner-run
  maintenance window.** Moving the export needs master-1 powered off to attach the disk, and every
  NFS-backed workload stops meanwhile. The estimate is 30 to 60 minutes for under 100GB of data and was
  not measured. Take the Velero backup, a CNPG logical dump and an etcd snapshot first, then follow
  `docs/vagrant/operations.md` section 15 (it reuses steps 3 to 7 of
  `docs/runbooks/nfs-xfs-migration.md`). **Never set `NARWHAL_NFS_DISK_GB=0` on a machine that already
  has the disk:** the Vagrantfile aborts, because booting without it would export the stale copy left
  on the root disk. A new cluster gets the disk (default 200GB) automatically.
- **Keycloak: migrate to the permanent master-realm admin (#598).** A fresh install does this in
  Phase 2. An existing cluster runs `scripts/cluster/11-1-keycloak-admin.sh` once on master-1; it
  creates `platform-admin`, stores the credentials in `iam/keycloak-admin`, checks that the new account
  can call the admin API and only then deletes `temp-admin`. It is idempotent. Until you migrate, the
  scripts fall back to `iam/keycloak-initial-admin`. Steps and recovery:
  `docs/runbooks/keycloak-permanent-admin.md`.
- **Restart ztunnel and the waypoints to get the 168h mesh certificate TTL (#601).** The new TTL is
  requested by the clients, so certificates issued before the sync keep the old 24h lifetime until
  `kubectl -n istio-system rollout restart daemonset/ztunnel` and a rollout restart of each `waypoint`
  Deployment. Verify that `istio_agent_cert_expiry_seconds` is close to 604800. Steps:
  `docs/vagrant/operations.md` section 14.
- **Apply `gitops/resources/narwhal-db.yaml` by hand (#590, #602, #605).** No Argo CD Application owns
  the CNPG `Cluster`; `14-gitops-bootstrap.sh` applies it, so a push to Gitea and a sync do not change
  the live object. Run `kubectl apply -f gitops/resources/narwhal-db.yaml` to get required hostname
  anti-affinity, the longer liveness and isolation checks, explicit memory requests and limits, and
  the PodMonitor. The CNPG instances restart in a rolling fashion. First confirm the two instances run
  on different workers, otherwise one stays Pending.
- **Delete the `trivy-server` StatefulSet before Argo CD syncs the new chart (#584).** Its cache moved
  from an `emptyDir` to a 5Gi `nfs-csi` PVC, and `volumeClaimTemplates` is immutable:
  `kubectl -n security-system delete sts trivy-server` (and clear any pending sync retry). The old
  cache held nothing worth keeping.
- **Reschedule Prometheus, Tempo and Loki once (#586).** The new preferred anti-affinity only applies
  when a pod is scheduled. Delete `tempo-0`, `loki-0` and the Prometheus pod one at a time and check
  placement with `kubectl -n monitoring get pod -o wide`. Tempo and Loki run without persistence, so
  un-flushed data is lost, as in an OOM restart.
- **Re-run `08-5-registry.sh`, `11-2-keycloak-config.sh` and `11-3-keycloak-clients.sh` on an existing
  cluster.** `08-5` creates the
  Harbor robot account and the retention and GC settings the Trivy DB refresh uses (#603). `11-3`
  generates the Velero UI JWT signing key (#555) and binds the `cluster-admin`-only login flow to the
  `velero-ui` client (#599). `11-2` sets `loginTheme` and `adminTheme` to `narwhal` on the `narwhal` and
  `master` realms, which the admin console branding needs (#572).
- **Re-push Gitea directories that were mirrored with the old script (#578).** Before this release,
  `push-to-gitea.sh <dir>` nested an existing directory (`<dir>/<basename>/...`) and
  never propagated deletions. Running it again for that path now replaces the Gitea copy exactly.

### Added

- **`csp/kakao-cloud/terraform/destroy-all.sh` tears down the whole Kakao Cloud deployment
  (D-KAKAO-TEARDOWN).** It releases the six `prevent_destroy` guards (public IPs and the NFS data
  volume), runs `tofu destroy` and restores the guards on every exit it can catch (success, a cancel,
  a failure, Ctrl-C, TERM, HUP, QUIT; only SIGKILL escapes); R292 exercises it against a stub `tofu`. The terraform README's
  "Cleanup" section now lists what a full teardown deletes, data included: every NFS-backed PVC
  with the volume, and the in-cluster Velero and CNPG backups with the worker disk that holds the
  SeaweedFS object store. It also tells a rejected VPC delete (`ACTIVE`) from a slow one
  (`PENDING_DELETE`), and the manual option B now says how to keep the NFS volume, whose own
  guard otherwise blocks a full destroy.
- **A dedicated NFS data disk on master-1 (D-NFS-VMDK, #605, #606).** etcd and the NFS-backed PVs (17 per the incident report)
  shared one VMDK, and an NFS write burst pushed etcd WAL fsync past 8 seconds (2026-11-08), which
  produced API timeouts, CNPG liveness restarts and a failover. The Vagrantfile now attaches a sparse
  200GB disk (`NARWHAL_NFS_DISK_GB`) and `01-nfs-server.sh` formats it XFS with `prjquota` and mounts it
  by UUID; `NFS_DATA_DEVICE=auto` picks a disk only when exactly one has no partition, mount or
  filesystem, and fails otherwise. On vmware_desktop the disk is attached with `nvme0:1` vmx keys and
  a `before up/reload` trigger that runs `vmware-vdiskmanager`, because `config.vm.disk` crashes
  `vagrant up master-1` on vagrant-vmware-desktop 3.0.5 (#606); VirtualBox uses `vm.disk`. Booting with
  `NARWHAL_NFS_DISK_GB=0` once the disk exists is refused (R327). The migration runbook is
  `docs/vagrant/operations.md` section 15; see Upgrade notes. Not verified: a fresh `vagrant up` or
  `reload`, the auto device pick on a new cluster, VirtualBox, and whether etcd fsync improves (both
  VMDKs sit on the same host SSD).
- **Alert and host check for VM disk growth (D-VM-DISK-GUARD, #582).** Worker-3's vmdk reached 298GiB
  on the host while the guest used 43G, because a growable linked-clone vmdk never gives freed blocks
  back and the NVMe has no discard. `NodeDiskWriteRateHigh` fires when a worker's 6h average write
  rate stays above 20GB/day for 30 minutes. `scripts/ops/check-vm-disk.sh` compares each VM's host
  vmdk directory with the guest `df` and warns at a 30G gap, a vmdk of 120G or more, or under 40G of
  host free space (`--strict` exits 1); `scripts/up.sh` runs it warn-only. The reclaim runbook is
  `docs/vagrant/operations.md` section 12 (R309). Not verified: that the alert fires on a real burst.
- **Permanent Keycloak master-realm admin (D-KC-ADMIN-573, #598).** The new critical Phase 2 step
  `11-1-keycloak-admin.sh` creates `platform-admin` with only the realm role `admin` (the same rights
  as `temp-admin`), stores it in `iam/keycloak-admin` without printing it, proves the login against
  `get realms/master`, and only then deletes `temp-admin` (it refuses if both names are equal).
  `11-2`, `11-3`, `13-2`, `test-sso.sh`, `verify-cluster.sh` and `show-credentials.sh` read
  `keycloak-admin` first and fall back to `keycloak-initial-admin`; the portal and the operator do not
  use it. Runbook: `docs/runbooks/keycloak-permanent-admin.md` (R321). Not verified: a real run of
  `11-1`, and that `temp-admin` does not return after a Keycloak pod restart.
- **The Trivy DB mirror refreshes itself, with bounded Harbor storage (D-SECDB-AUTO, #603).** The
  CronJob `trivy-db-refresh` runs every 6 hours, copies only `trivy-db:2` and `trivy-java-db:1` into the
  Harbor `trivy-db` project with a digest-pinned skopeo 1.22.2, skips an already current mirror and
  records the approver as `auto-refresh`. It uses a Harbor robot account scoped to that project (created
  by `08-5`). `08-5` also sets a retention rule that keeps the 2 newest artifacts per repository
  (untagged included) and a GC schedule. Egress-less clusters (Kakao) keep the manual
  fetch, promote and push gate. New alerts: `TrivyDbRefreshFailed` and `TrivyDbRefreshStale` (R322).
  The earlier manual path was also fixed (#550): `push-security-db.sh` now logs in over HTTPS with the
  Harbor admin credential, and `08-5` warns with the exact commands when `trivy-db` holds fewer than
  3 repositories (the Security dashboard and the Compliance infra view had shown no data). Not verified:
  a real CronJob run and the Harbor API calls.
- **Alert when `trivy-server` keeps re-downloading a stale mirrored DB (D-SECDB-STALE, #588).**
  `TrivyServerDbRedownloading` fires when its filesystem writes grow by more than 6e9 bytes in 3 hours,
  that is two or more downloads, because the live cluster exports no `trivy_*` metrics (R316). The
  refresh procedure is in `scripts/airgap/README.md`.
- **Velero metrics and backup alerts (#511).** Prometheus held no `velero_*` series. The Velero chart's
  ServiceMonitor is on, a `velero-metrics` PeerAuthentication makes only port 8085 permissive for the
  server pod, and a NetworkPolicy admits only the `monitoring` Prometheus pods to that port. Alerts
  fire on failed, partially failed and stale backups.
- **CNPG monitoring and alerts (D-CNPG-MON, #602, #604).** WAL archiving failed for about 20 hours
  without notice because `monitoring.enablePodMonitor` was off. `narwhal-db` now enables the PodMonitor
  and Prometheus selects PodMonitors in all namespaces. New alerts: a WAL archive backlog
  (`cnpg_collector_pg_wal_archive_status{value="ready"}` positive for 30 minutes, critical),
  `CNPGMetricsUnavailable` (15 minutes), `CNPGInstanceNotReady` and `IstioWaypointCertExpiringSoon`
  (certificate under 24 hours left, #601). The first WAL alert used `cnpg_pg_stat_archiver_*`, a series
  the live cluster never had, so it could not fire; #604 switched to the metric that was observed
  live (R324, R326). `CNPGClusterNotHealthy`, which always fired because of `absent()`, is fixed.
- **The portal lists OSS updates and the Trivy DB state.** Settings gets an OSS updates tab with the
  declared (a committed snapshot of `VERSIONS.md`, checked by `version-check.yml`), running and
  upstream versions, a 7-day cooling rule and a request flow that generates the upgrade issue text; the portal
  never changes the cluster (#552). The Security dashboard gets a cluster-admin-only Trivy DB card with
  tag, age and fresh, stale or missing status against the 7-day SLO (#554), which lists every mirrored
  source and shows trivy-checks as pinned (#570). The Kyverno policy table explains Enforce and Audit
  and opens a detail panel with the description, category, severity and per-rule scope (#547).
- **Live-edit portal in the local cluster (#529).** The dev Deployment is generated from the chart and
  kept by a field manager, so Argo CD no longer reverts the dev image within 30 seconds, instead of the
  hand-copied `skaffold dev` manifest that had gone stale.
- **The air-gap flow requires mirroring a pin by digest before it goes live (#468, #515).** Kakao
  nodes have no upstream egress, so a bumped pin whose image is missing from the bastion mirror hit
  `ImagePullBackOff` on the next reschedule. The `narwhal-version-upgrade` skill, `scripts/airgap/README.md`
  ("Mirror a pin bump") and the agent rules now require `skopeo copy --all --preserve-digests` and a
  node-side manifest HEAD, and `scripts/test/check-mirror-pins.py` checks the mirror read-only.
- **`check-bundle.sh` requires the exact chart version (D-BUNDLE-PIN-VERSION, #528).** A bundle that held
  only an older `falco` or `headlamp` chart passed, and a local `up.sh` failed in
  `14-gitops-bootstrap` after about 40 minutes. It now stops before any `vagrant up` and names each
  missing `<chart>-<version>.tgz`.
- **Keycloak login theme unified with the portal, branded admin console (#572).** The login theme is now a
  skin over `keycloak.v2` that copies the portal tokens and ships Pretendard (OFL licence), and the admin
  console gets the same branding. The theme source moved into the `narwhal-platform` chart
  (`gitops/charts/narwhal-platform/keycloak-theme`) and renders as two ConfigMaps with a checksum
  annotation, so any theme change rolls Keycloak; `gitops/resources/keycloak-theme` was removed. R306
  checks that the ConfigMap keys match what the Keycloak CR mounts.
- **The `dev` namespace is under GitOps (D-DEV-OWNER, #534).** The new Application `dev-namespace`
  applies `dev-namespace.yaml` (mesh opt-out, `dev-quota`, `dev-limits`, RBAC); live, `dev` had no
  label, quota or limits. R301 checks ownership and sync-wave order.

### Changed

- **Falco is enabled again on every provider, upgraded from 0.39.2 (chart 4.16.0) to 0.45.1 (chart
  9.2.1) (D-FALCO-045).** It was disabled on 2026-07-08 because 0.39.2's `modern_ebpf` probe failed
  `scap_init` on kernel 7.0. 0.45.1 carries the upstream kernel-7.0 fixes (falcosecurity/libs#2997,
  falcosecurity/libs#3021, falcosecurity/libs#3086 and falcosecurity/libs#3119); in a local kernel
  7.0.14 (linuxkit) run it opened the probe where 0.39.2 still fails with the July signature. The
  migration is breaking: the chart refuses `falco.grpc`, container metadata comes from the `container`
  plugin, and falcoctl is off, so the rules (falco-rules 5.2.0) and the plugin are the ones baked into
  the image and nothing is pulled at runtime. falcosidekick is overridden from the subchart's 2.32.0 to
  2.35.0 (D-FALCO-SIDEKICK): 2.32.0 predates falcosecurity/falcosidekick#1366 (vulnerable Go modules,
  fixed in 2.34.0) and falcosecurity/falcosidekick#1390 (multi-output race, fixed in 2.35.0), and trivy
  CRITICAL/HIGH drops from 9/80 to 3/19. It writes JSON lines to Loki (`format: json`), which is what
  the portal parses, and the portal's priority filter matches the Capitalized label falcosidekick
  writes (the old lowercase selector matched nothing). The Alertmanager output now posts to
  `/api/v2/alerts`: the chart default `/api/v1/alerts` gets 410 Gone from Alertmanager 0.27 and later
  (the cluster pins 0.33.0), so every Critical alert was dropped; against a real Alertmanager v0.33.0
  the Critical event now shows in `GET /api/v2/alerts` with `source=falco`. The Security page no
  longer hides the Runtime Events tab on Ubuntu 26.04, and `14-gitops-bootstrap.sh` no longer removes
  Falco there. Checked in a local Docker lab (real Falco, falcosidekick and Alertmanager), not on a
  cluster: the chart tarball, two images and the GitOps push must still reach a cluster, and Falco on
  the Ubuntu 26.04 / kernel 7.0 Vagrant box and on the Kubernetes CRI path has not been observed.
- **Portal is pinned to `narwhal-portal:1.1.9` (was 1.1.0; 1.1.1 to 1.1.8 were pinned in between by
  #467, #477, #481, #502, #520, #561, #580 and #596; 1.1.9 is #608).** 1.1.9 bumps `lucide-react` to 1.66.0 (#539) and
  lists the `skopeo` image in the OSS versions list (#603), with no user-facing feature change; all carry
  the 1.1.8 and earlier fixes. The image is Cosign-signed with the repository key (index digest
  `sha256:72a1f4f4…`). Mirror it to a cluster bastion by digest before the pin goes live there
  (`scripts/airgap/README.md`, "Mirror a pin bump"); the local Vagrant cluster pulls from ghcr.io directly.
- **Worker VMs have 8GB of memory and 4 vCPU, on base box 0.3.1 (D-WORKER-MEMORY, #597, #531).** Worker
  allocatable memory was about 5.3GiB and nodes hit the kernel OOM killer repeatedly on 2026-11-05 and
  06. `WORKER_MEMORY` is now 8192; the VM total grows from 36GB to 42GB on a 64GiB host (R323). Box
  `dasomel/ubuntu-26.04-xfs` moves from 0.1.0 to 0.3.1 (Ubuntu 26.04.1, kernel 7.0.0-42), resolved
  from the kube-ready-box GitHub Pages catalog with a sha256 because Vagrant Cloud stops hosting
  boxes on 2026-12-31 (D-BOX-CATALOG); 0.3.x ships arm64 `vmware_desktop` only. See Upgrade notes.
- **Trivy scans write far less to node disk (#574, #575, #584).** A daily report expiry (`scannerReportTTL` 24h) re-scanned about 114 reports,
  and every scan Job downloaded the roughly 1GB Trivy DB; worker-3 wrote 517GiB in 3 days. Now
  `scannerReportTTL` is 168h, the operator runs with `builtInTrivyServer: true` (scan Jobs query the
  server instead of pulling the DB), and the operator has real resources (requests 100m/384Mi, limit
  1Gi; chart 0.27.0 ignored the old `operator.resources` key and the operator was OOMKilled 33 times in
  22 hours). `operator.scanJobsRetryDelay` is 6h, so scans that hit the docker.io anonymous quota no
  longer retry every 30 seconds, Velero's ephemeral workloads (kopia maintenance Jobs, data-path pods)
  are skipped by label, and the server cache is a 5Gi `nfs-csi` PVC excluded from Velero. Live, 66
  minutes after the change the scan Jobs wrote nothing and `VulnerabilityReport`s grew from 94 to 114;
  24 hours have not been measured. Disk already written to a vmdk cannot be reclaimed in place.
- **The backup path survives node memory pressure (D-sw-qos, D-datapath-qos, #583).** On 2026-11-06
  worker-3 hit a global OOM during a Velero backup and killed the BestEffort `weed` filer, so S3
  returned 500 and PodVolumeBackups failed. SeaweedFS master, volume, filer and s3 now have cpu and
  memory requests and memory limits, and `velero-node-agent-config` sets `loadConcurrency.globalConfig: 1`
  and `podResources`. Schedules, volume policies and backed-up volumes are unchanged (R310). Not
  deployed against a live backup run.
- **Prometheus, Tempo and Loki are spread across workers and Loki is Burstable (D-MON-QOS-LOKI,
  D-MON-SPREAD, #586).** Prometheus was OOMKilled 16 times in about 3 hours while all three sat on
  worker-3, and Loki had no requests or limits. Loki gets requests 100m/256Mi with a 768Mi limit (its
  rules sidecar 10m/64Mi, limit 192Mi), and each of the three gets a preferred (weight 100, never
  required) hostname pod anti-affinity. Retention, storage and scrape config are unchanged (R311).
  See Upgrade notes. Not verified: real placement after the reschedule.
- **Mesh workload certificates live 168 hours (D-MESH-CERT-TTL, #601).** A sleeping host freezes the
  VMs and the renewal timers, and on 2026-11-07 six ztunnels and three waypoints ran with expired
  certificates, CNPG went not Ready and WAL archiving failed for about 20 hours. The TTL is chosen by
  the client, so `SECRET_TTL` is 168h for ztunnel and, through `meshConfig.defaultConfig.proxyMetadata`,
  for waypoints, with `MAX_WORKLOAD_CERT_TTL` 720h on istiod; GitOps and `09-istio-ambient.sh` agree.
  The cost is that a stolen workload key stays valid for 7 days instead of 1. `up.sh` warns when
  host sleep is on. Docs: `docs/vagrant/operations.md` section 14, `docs/common/troubleshooting.md`
  10.2. Not alerted: ztunnel certificate expiry (no metric, and the Loki ruler has no
  `alertmanager_url`).
- **Narwhal's CNPG cluster requires anti-affinity and tolerates probe stalls (D-CNPG-AA-REQUIRED,
  D-CNPG-RESTART-AMP, D-CNPG-RESOURCES, D-CNPG-APPDB, #590, #605).** Both `narwhal-db` instances once
  ran on worker-1, so a worker drain blocked WAL archiving. `podAntiAffinityType` is now `required`
  on `kubernetes.io/hostname`. The cost: draining one worker leaves the displaced instance only the
  third worker, and it stays Pending if that worker has no free requests or two workers are down
  (`docs/common/database.md`). Liveness waits about 120 seconds, the isolation check is 5 seconds, memory
  requests and limits are explicit (no CPU limit), and `bootstrap.initdb` is `narwhal`/`narwhal` like
  the live database; the repo still said `authentik`, which does not exist and made every default
  monitoring query fail with `database "authentik" does not exist`. `narwhal-db.yaml` and `07-cnpg.sh`
  change together (R313). The remaining default-query errors on a live cluster have not been
  re-checked.
- **`kyverno-policies` ignores only the fields Kyverno defaults (D-KYV-IGNORE-NARROW, #589).** The old
  `ignoreDifferences` hid rule bodies, `validationFailureAction`, annotations and labels because
  Kyverno was assumed to inject autogen rules into the spec; Kyverno 1.18 writes them to
  `.status.autogen`, which Argo CD does not compare. Ten live policies differed from git only in
  the Argo tracking annotation. Only `admission`, `emitWarning`, `skipBackgroundRequests`,
  `allowExistingViolations` and the verifyImages `useCache` and `signatureAlgorithm` stay ignored, and
  `add-default-securitycontext` states `Audit` explicitly (already live). `headlamp-policy` and the
  `narwhal-platform` template keep the broad lists. Eight ClusterPolicies gained the standard title,
  description, category and severity annotations (#569).
- **Harbor tolerates scan bursts (#567).** Probes and resource requests were added so Harbor
  components are not restarted or starved while Trivy scans run.
- **The portal's certificate renewal RBAC is namespace-scoped (D-CERT-RENEW-NS, #592).** `update` on
  `certificates/status` moved from the `narwhal-portal` ClusterRole to a Role and RoleBinding in
  `devtools`, `platform-system` and `storage`, the namespaces that hold Certificates (R318). A
  Certificate in any other namespace gets a 403, which the portal shows as not permitted; add a Role
  there.
- **Gitea browser login uses Gitea's own Keycloak OAuth2 source (D-GITEA-OAUTH, #496, #498).** Groups
  now map on every login (`cluster-admin` to site admin, `developer` to `narwhal/Developers`, `viewer` to
  `narwhal/Viewers`, `guest` restricted) and removed memberships are dropped; reverse-proxy
  authentication is off. `REVERSE_PROXY_TRUSTED_PROXIES` is kept for client-IP trust only
  (D-GITEA-CLIENT-IP). The old `gitea admin auth delete --name` never ran (the flag does not exist), so
  re-runs failed silently; the helper now updates the source in place.
- **Headlamp is upgraded from v0.42.0 to v0.46.0 with the built-in OIDC auto-login (#497).** It replaces
  the gateway script injection from #478.
- **Gateway admin UIs and Velero UI follow the `cluster-admin` group.** Hubble, Prometheus, Alertmanager and
  the NFS quota agent return 403 to every Keycloak user outside `cluster-admin` (before, any realm
  user, a viewer included, could create Alertmanager silences; #535). Velero UI login itself is
  limited to `cluster-admin` by a `velero-ui/login` client role and a dedicated `velero-ui-browser`
  authentication flow (D-VELERO-UI-LOGIN-563, #599); the flow is bound to that client only because a
  gate inside a copied browser flow is skipped by SSO cookie sessions. Direct visits to the OpenBao and
  Velero UI root redirect to `/sso` when there is no query string (#472). Admin
  top rights: Grafana `GrafanaAdmin` and Keycloak `realm-admin` for `cluster-admin`; the permission
  matrix now states that developer cannot list namespaces or nodes (#548).
- **Kakao external ingress goes through the master load balancer (D-INGRESS, #473).** The worker LB
  public IP stopped answering from the internet while the cluster was unchanged; the master LB
  forwards 80/443 to the same APISIX NodePorts and all 14 domains answered through it. Its target
  groups have no health monitor, so a failed master can cause intermittent failures; `INGRESS_LB=worker`
  returns to the old path. `setup-hosts-kakao.sh --apply` probes port 443 first (`SKIP_PROBE=1`
  overrides).
- **Kube-apiserver OIDC is applied on every control-plane node and survives kubeadm upgrades (#500,
  #521, #523, #495).** Only master-1 had the seven `--oidc-*` flags, so Dashboard, Headlamp and kubectl
  tokens failed whenever the Service reached master-2 or master-3 (401). `11-4b` writes them on each
  node (atomic move, bounded `readyz` wait), `11-4c` merges them into the `kubeadm-config`
  `ClusterConfiguration` so `kubeadm upgrade` keeps them, `distribute-join-kakao.sh` compares the CA
  hash before a control plane joins, and `11-3-keycloak-clients.sh` is a critical Phase 2 step.
- **Portal changes since 1.1.1 (#475, #479, #501, #514, #546, #547, #549, #556, #559, #566, #581).**
  Architecture and cluster pages authenticate with the projected SA token; the permission table shows
  role-default tools; the Security page paginates `VulnerabilityReport`s (a single response was
  10.7MB and exceeded the 8MiB limit) and retries on 429, marking partial results; the matrix's
  sticky columns are opaque; DORA lead time keeps minute precision and older history rows show a dash
  because Argo CD records a phase only for the latest operation; lead time reads Gitea through the
  new `gitea-portal-api` gateway rule (token-authenticated GET and POST on three paths only; R305)
  and shows N/A for Helm-sourced apps; the Cost service breakdown attributes every pod
  (kube-state-metrics now exports pod labels). Releases 1.1.6 to 1.1.9 were cut in this period;
  1.1.9 carries the lucide-react bump, the `skopeo` entry in the OSS list and the 8GB wording
  (#607).
- **`push-to-gitea.sh <dir>` mirrors a directory exactly and propagates deletions (D-GITOPS-PUSH-DIRS,
  #578).** On 2026-11-05 it nested an existing destination, which left Keycloak unable to mount its
  theme for 12 hours. It now removes the destination in the clone and copies, and refuses `..` and
  absolute paths. Mirror-all mode stays additive on purpose, because the Gitea repository also holds
  resources that exist only there (R308). Not exercised against a live Gitea.
- **Operator docs follow the 1.3.0 behaviour (#451, #452, #541).** The disaster-recovery procedure no
  longer promises "no data loss": it lists, per data set, the copy to take outside the cluster before
  `vagrant destroy` and what is not restored (the five volumes excluded from Velero; the in-cluster
  SeaweedFS is not an external backup). The release notices and indexes, the Velero commands in
  `operations.md` and the OS and containerd statements were corrected. The Falco arm64 TOCTOU warning
  (`libpman` cannot attach `creat` and `open`, which arm64 lacks) is documented as benign, because
  the `openat`, `openat2` and `connect` programs attach.
- **Portal browser E2E jobs time out after 15 minutes and `harden-runner` is pinned to v2.22.3
  (D-job-timeout, #465, #508).** A blocked-egress checkout had hung a job for about 25 minutes twice;
  the egress policy and allowlists are unchanged and a timeout still fails the gate.

### Fixed

- **Falco no longer floods Loki with API-server connections from the platform's own clients
  (D-FALCO-NOISE).** Twenty hours after the 0.45.1 rollout, live Loki held 47,180 events and 47,178 of them
  were the bundled NOTICE rule "Contact K8S API Server From Container", all from components whose job is to
  call the API. The rule now carries one appended exception (`customRules`, mounted on
  `/etc/falco/rules.d`) for 8 exact (namespace, image) pairs: velero-ui, narwhal-portal, keycloak-operator,
  kyverno, headlamp, the Kubernetes dashboard auth and web, and cloudnative-pg. Every other pod still fires,
  the priority floor is unchanged, and the kube-apiserver audit log still records those clients' writes and
  their reads of secrets, configmaps, serviceaccounts and RBAC objects (other reads are not audited).
  Validated with `falco -V` on the real falco:0.45.1 image and in a local lab (the 5 non-docker.io pairs
  silent, any other namespace or image still flagged; the 3 docker.io pairs are checked for syntax only,
  because the lab's Docker engine drops the `docker.io/` prefix that CRI keeps); R291 A11 pins the exception. Static change: the DaemonSet rolls on the
  next sync, and the behaviour on the Kakao cluster has not been observed.
- **Istio-cni retries ambient enrolment, and the verify script flags ztunnel-denied kubelet probes
  (D-576-DETECTION-RETRY, D-576-PROBE-DENY, #576, #577).** After node restarts ztunnel rejected the
  kubelet probes of `storage/seaweedfs-volume-0` and `storage/openbao-agent-injector` (policy
  `istio_converted_static_strict`), because the istio-cni agent can miss a pod that starts during node
  boot. The volume pod's headless DNS record dropped, kopia failed with `unexpected EOF` and Velero
  backups were at risk. `enableAmbientDetectionRetry: true` is set in the Application and in
  `09-istio-ambient.sh`; `verify-cluster.sh` reports the rejections; `troubleshooting.md` has the
  recovery step (R307). Not exercised on a real node reboot.
- **Platform `*Down` alerts can fire (D-DOWN-WORKLOAD, #525, #526).** KeycloakDown, ArgoCDDown,
  HarborDown, GiteaDown and TraefikDown joined `kube_pod_labels` series that did not exist
  (kube-state-metrics exported no pod labels), so none of them could fire, and TraefikDown watched a
  component APISIX had replaced. They now check workload availability.
- **The `loki-canary` DaemonSet is disabled (D-LOKI-CANARY-DISABLE, #587, #591).** `lokiCanary` is a
  top-level key in the chart; the nested `monitoring.lokiCanary.enabled: false` was ignored and a
  canary ran on every node (R315).
- **Phase 2 stops when OpenBao OIDC is not persisted (#544).** `auth/oidc/config` was rejected at
  first provision with an issuer mismatch (`...:9443/realms/narwhal`), the failure was swallowed by
  `&& echo ok || echo WARN`, and OpenBao SSO then failed with `could not load configuration`. The block
  now runs under `set -e`, retries 6 times 10 seconds apart and exits 1; `test-sso.sh` asks OpenBao
  for an `auth_url` and passes only on the Keycloak realm URL. The cause of the `:9443` issuer, the
  bootstrap Keycloak CR (hostname without scheme, `strict: false`), is not fixed.
- **Seamless SSO on Kakao and in the SSO checks (#478, #494, #548, #533, #593).** The bastion dnsmasq
  now restarts on failure and waits for the network (nodes could not resolve the Keycloak issuer for the
  apiserver); an empty Keycloak client-secret read now fails the script instead of writing an empty
  Secret (the cause of the empty `grafana-oidc-secret` and `gitea-oidc-secret`). Argo CD
  `policy.default` is empty so a guest is denied (it could list 46 applications), Harbor verifies the
  OIDC certificate, and the Harbor `developer` and `viewer` groups are mapped after OIDC is on (before,
  the mapping ran under `db_auth`, was rejected silently, and those users had no project access).
  `test-sso.sh` treats a Dashboard API 403 inside an HTTP 200 as denied, and `08-6-tls-routes.sh`
  restarts `harbor-core` only when the CA actually changed. A new `docs/common/sso-accounts.md`
  documents the seed accounts and troubleshooting.
- **Portal certificate renewal works (D-CERT-RENEW-ISSUING, #549).** Settings, Certificates, renew
  always failed: the portal patched `spec.renewBefore: "1s"`, which the cert-manager webhook rejects
  below 5 minutes, and could only `get` certificates. It now sets `Issuing=True` with reason
  `ManuallyTriggered` through `PUT /status`, as `cmctl renew` does, and the ClusterRole got only
  `update` on `certificates/status` (narrowed to three namespaces by #592).
- **Velero schedules skip `emptyDir` volumes (#422, #455).** On kakao-narwhal 107 of 115
  PodVolumeBackups were `emptyDir` volumes and took about 9,770 seconds of the backup window; a
  `velero-volume-policy` ConfigMap now skips them.
- **The Cost page prices Kakao (#493).** Portal 1.1.1 and later returns 503 unless eight `COST_*`
  keys exist, and `13-2-narwhal-portal-bindings.sh` set only three; it now sets all eight per provider.
  `node-collector` is tracked in the air-gap inventory.
- **Live test suites stop reporting false failures (#510, #518, #524, #530, #536).** Dead checks for
  oauth2-proxy and Traefik ForwardAuth are removed, the wildcard TLS check expands, the ambient
  namespace list matches what `09` enrols (`dev` is deliberately not ambient), and a Keycloak login
  form that cannot be parsed fails instead of passing. `test-sso.sh --section=acl` gained 16 live checks
  for the four gateway admin UIs.

### Security

- **Velero UI no longer signs sessions with a public key or hands every user manage-all (#555,
  #594, #599).** The app fell back to the upstream hard-coded JWT passphrase because
  `AUTH_SECRET_PASSPHRASE` was never set, so anyone could mint a token; `11-3` now generates a key with
  `openssl rand -base64 32` into `velero-ui-oauth` (a token forged with the old key gets 401). With
  `POLICY_FILE_PATH` set but no policy file, every logged-in user, guest included, could create and
  delete backups; the policy is now `g,cluster-admin,manage,all` and a missing file blocks pod start.
  The gateway returns 403 for `POST /api/backups/download` (no upstream policy check, and a guest got a
  real download URL; bulk download is lost) and for `DELETE /api/settings/velero/plugins/:name` (an
  upstream stub that the UI never calls). Because the app does its own OAuth, the real boundary is the
  `cluster-admin`-only login flow (#599): `/api/stats/*`, `/api/form/*`, `/api/settings/velero/*` and
  `/api/config` stay callable by anyone who can log in, upstream CORS still reflects any origin, and
  `docs/common/app-sso-permission-matrix.md` records the endpoint exposure.
- **Gateway admin UIs refuse users outside `cluster-admin` (#535, #536, #545).** A shared
  `gatewayAdminOnly` helper strips a client-supplied `X-Userinfo` before `openid-connect` and checks the
  group afterwards. R302 now renders every chart, raw manifest, plugin config and global rule, and
  catches a route in another chart without the restriction.
- **Portal dependencies moved past published advisories.** Auth.js (`next-auth` 5.0.0-beta.32,
  `@auth/core` 0.41.3) for two critical advisories on the Keycloak login path, including auth checks that
  fail open on configuration errors (#461); `zod` 4.6.7 and `undici` 7.30.1 (#471); `fast-uri` 4.2.3
  (#492); and the unused `hono` overrides are removed (#543).
- **Keycloak no longer keeps a temporary bootstrap admin (#598)** and Harbor now verifies the OIDC
  certificate (#548); see Added and Fixed.

### Known issues

- **Host disk already grown cannot be reclaimed in place (#574, #582).** A vmdk written once stays
  allocated and the linked clone cannot shrink; only recreating the worker VM returns the space
  (`docs/vagrant/operations.md` section 12). A worker such as worker-2 can still grow from Trivy scan
  writes (18 of 21GB per 24 hours of container writes were measured after #574 and #575, before #584).
- **Trivy scan Jobs for `docker.io/*` images fail with UNAUTHORIZED** on the anonymous pull quota
  (velero, busybox and dashboard images, #575), and each scan Job still writes the Java DB.
- **Unverified on a live cluster:** the Trivy refresh CronJob and Harbor retention (#603), the Keycloak
  `11-1` migration (#598), the NFS disk attach on a fresh `vagrant up` (#606), the ambient detection
  retry on a node reboot (#577), the Harbor CA restart (#593), the Dashboard forbidden-in-200 check
  (#593), the monitoring placement after the reschedule (#586), and the backup path under memory
  pressure (#583).
- **Mesh certificate expiry has no alert for ztunnel** (#601), and the 168h TTL widens the lifetime of
  a stolen workload key from 1 to 7 days.
- **Draining a worker can leave a CNPG instance Pending** if the one remaining free worker has no room
  for it, or if two workers are down (#590).
- **Headlamp and Kubernetes Dashboard keep the `platform-admin` binding;** widening it to the built-in
  `cluster-admin` waits on an owner decision (#548).

## [1.3.0] - 2026-10-22

A hardening release. The air-gapped bundle and the offline upgrade bundle now carry an
integrity chain that is checked before anything is promoted, the ArgoCD, Gitea, RBAC, OpenBao,
Keycloak, APISIX, NFS and `database` trust boundaries were tightened, and a batch of static CI
gates now keeps those boundaries from regressing. Several changes need an operator action on an
existing cluster or bundle; read **Upgrade notes** first.

### Upgrade notes

- **Re-save air-gap bundles made before the digest inventory (#337).** `02-save-images.sh` now
  writes `images.digests.json`, and `09-verify-bundle-completeness.sh` fails closed if it is
  missing, malformed or unsorted, if an image has no entry, if an `oci/` directory is not
  recorded, or if a digest or platform does not match. A bundle saved earlier fails `09` until
  `02` is re-run; `05` (load) is unchanged.
- **`09` now reads the bytes of every OCI layout (#336, #338).** It hashes manifest, index and
  config blobs, checks layer presence and size, rejects symlinked blobs, requires digest-pinned
  refs to keep their pinned digest, and fails when an image config's `os/architecture` differs
  from the recorded `collapsed_to` platform (an arm64 image in an amd64 bundle is now
  rejected).
- **Upgrade-bundle promotion fails closed on age and provenance (#335).**
  `promote-upgrade-bundle.sh` rejects a bundle whose `created_at` is older than
  `UPGRADE_BUNDLE_MAX_AGE_DAYS` (default 90; allowed range above 0 up to 3650, and 0 does not
  disable the check), is missing, malformed or in the future, or whose `provenance.author` /
  `provenance.source_repo` is empty. Raising the variable is meant to be a reviewed decision.
  `--rollback` does not run the verifier, so it applies no freshness check. The sample manifests
  in `scripts/airgap/lib/` are dated 2026-08-01 and 2026-08-25, so they pass the default ceiling
  only until 2026-10-30 and 2026-11-23. CI does not apply the ceiling.
- **Upgrade-bundle manifests are validated more strictly (#318, #321, #324, #327, #331).**
  Artifact identities must be unique and non-empty, digest width must match the algorithm,
  promotion enforces the reviewed license policy, license-only changes show up in the dry-run
  diff, and dependencies removed from a candidate bundle are reported. A manifest with a
  duplicate or empty identity, a wrong digest width or a license-policy violation is rejected at
  promotion.
- **Image-list collection is now strict (93161df, #222).** A failure to render a bundled chart
  (and so to capture its hook/Job images) aborts `01-generate-image-list.sh`; set
  `AIRGAP_ALLOW_INCOMPLETE=1` to opt out for local iteration. `up.sh` runs `check-bundle.sh`
  before any VM action and stops early when no bundle exists for the host architecture.
- **Air-gapped Trivy reads its databases from in-cluster Harbor (9377dee, #302, #320).** The
  vulnerability DB, Java DB and checks bundle are no longer pulled live from `ghcr.io`; stage
  them with `scripts/airgap/lib/fetch-security-db.sh`, `promote-security-db.sh` and
  `push-security-db.sh` (Harbor project `trivy-db`). Future or malformed freshness evidence is
  rejected.
- **ArgoCD Applications no longer run in the `default` AppProject (6ead267).** `13-argocd.sh`
  applies the new `platform` and `tenants` AppProjects (`gitops/resources/argocd-projects.yaml`)
  and fails closed if it cannot. An Application that names an unlisted namespace or repo is now
  refused at sync time. The `developer` role may `sync` only `tenants/*` in both
  `13-argocd.sh` and the `narwhal-platform` GitOps chart (`argocd-config.yaml`), so the
  self-healing Application no longer reverts the restriction (#342). `portal-reader` keeps
  `sync */*` on purpose. R246 pins both sources, including the full policy line set. Not
  verified on a live cluster. See Known issues.
- **`narwhal-gitops` is a private Gitea repository (52dbb8d).** ArgoCD reads it with its own
  `argocd` account and a `read:repository` token registered as a repository Secret; `main` is
  protected by a push whitelist after the initial push. Re-running `14-gitops-bootstrap.sh`
  reasserts `private: true` on an existing repo. A failed repo creation, clone, config copy or
  push now aborts the bootstrap instead of being swallowed (65d07b1).
- **The `developer` ClusterRole is read-only (7551c21).** Mutating verbs and `exec` /
  `portforward` / `attach` moved to the new `developer-workload-admin` role, bound only in `dev`
  (and in tenant namespaces, ed06e82). Every other namespace is read-only for direct `kubectl`
  use, and developers can no longer `kubectl patch` an ArgoCD Application; the portal uses its
  own ServiceAccount and is unaffected.
- **Portal OpenBao access is a 1-hour Kubernetes-auth token (e923d7b, 2b589b7).**
  `13-2-narwhal-portal-bindings.sh` creates the `narwhal-portal` Kubernetes-auth role (1h TTL,
  audience verified), binds `system:auth-delegator` to `storage:openbao`, and no longer persists
  the 8760h token; the legacy token is issued only with `ENABLE_LEGACY_OPENBAO_TOKEN=true`. The
  projected ServiceAccount token is mounted by the `narwhal-platform` chart
  (`narwhal-portal-k8s.yaml`), not by the script. The portal policy keeps KV-v2 metadata access
  and no longer grants `secret/data/narwhal-portal/*`. What an existing deployment must re-apply
  is unverified; the commits were not run against a live cluster here.
- **The 1-year Kubernetes API token is no longer minted by default (77d6ce3).**
  `13-2-narwhal-portal-bindings.sh` skips the 8760h `K8S_SA_TOKEN` unless
  `ENABLE_LEGACY_K8S_SA_TOKEN=true` (default `false`; setting it prints a WARN); the portal reads a 1-hour
  projected token (audience `https://kubernetes.default.svc.cluster.local`) instead. A deployment
  that still depends on the static `K8S_SA_TOKEN` must set the variable or move to the projected
  token.
- **Keycloak OIDC TLS is verified and fails closed (5352bc2, dae7237, 3950512, 6790454).**
  `insecureSkipVerify` is gone from the ArgoCD OIDC config and `rootCA` is injected into
  `argocd-cm` / `argocd-secret`. `11-3-keycloak-clients.sh` now exits 1 when neither
  `narwhal-wildcard-tls` nor `narwhal-ca-cert` yields a CA. `test-sso.sh` expects verification to
  succeed.
- **The APISIX Admin API allows only the pod CIDR and loopback (1dddbe4, #399).** Source allowlist
  is the pod CIDR (chart default `10.244.0.0/16`) plus `127.0.0.1/32`, and a NetworkPolicy limits `:9180` ingress to the APISIX
  ingress controller and `narwhal-portal` in `devtools`
  (`gitops/resources/apisix-admin-ingress-policy.yaml`). Break-glass recovery pods must carry the
  label `app.kubernetes.io/name=apisix-ingress-controller` (`docs/common/apisix-etcd-recovery.md`,
  `docs/common/apisix-admin-api.md`). The allowed CIDR is the chart value `podNetworkCidr`
  (`gitops/charts/narwhal-apps/templates/apisix.yaml`), filled by `14-gitops-bootstrap.sh` from
  `resolve_apisix_admin_cidr` (`scripts/common/lib.sh`): `APISIX_ADMIN_CIDR`, then the Cilium
  cluster-pool CIDR, then the kubeadm `podSubnet`, then the chart default. It deliberately does not
  use `POD_NETWORK_CIDR`, and it fails closed instead of defaulting when a lookup errors, so a
  custom pod CIDR no longer needs a manual edit. Set `APISIX_ADMIN_CIDR` only to override it.
- **NFS exports default to `root_squash` with a mode-750 root (6151b86, 7e4e622).**
  `no_root_squash` is removed from both export lines. `root_squash` does not rewrite existing
  on-disk ownership; follow the migration runbook in `docs/common/compliance-hardening.md` and
  check with `scripts/test/verify-nfs-root-squash.sh`. For non-root writes, `csi-driver-nfs` runs
  with `feature.enableFSGroupPolicy=false` (a live CSIDriver with the immutable `File` policy is
  deleted by a pre-upgrade guard) and Grafana's `initChownData` is disabled.
- **The `database` namespace denies ingress by default (3148c14).** Only CloudNativePG,
  its operator, Keycloak, Harbor and Gitea are allowed in; any other caller is blocked. The
  `database` and `platform-system` namespaces still carry namespace-wide `PERMISSIVE`
  `PeerAuthentication` exceptions (allowlisted by R243), so mTLS is not required there.
- **Gitea ingress is default-deny (67ea222).** `gitea-http` accepts only APISIX, the ArgoCD
  repo-server and application-controller, the portal backend and the Kaniko build job; every
  other caller is blocked.
- **The node-tuning Job is isolated (6fd186e).** It runs under a dedicated
  `narwhal-tuning-job` ServiceAccount (no RBAC grants, token unmounted) and a deny-all
  ingress and egress NetworkPolicy. CNI enforcement for its `hostNetwork` pod is unverified.
- **Kyverno `disallow-latest-tag` now enforces (24fedbb).** It moved from `Audit` to `Enforce`:
  a Pod whose image is `:latest` is rejected at admission everywhere except `kube-system`,
  `istio-system`, `platform-system`, `devtools` and `security-system`. Pin the tag before
  upgrading any workload outside those namespaces.
- **ArgoCD's cache runs Valkey (3a3aef9).** `13-argocd.sh` points `argocd-redis` at
  `docker.io/valkey/valkey:8-alpine` (Redis 8 is RSALv2/SSPL/AGPL). An existing cluster picks
  it up when `13-argocd.sh` is re-applied.
- **Portal is pinned to `narwhal-portal:1.1.0` (#343, eb993c24; was 1.0.19 from 2a11c10, #245).**
  1.1.0 is Cosign-signed with the repository key; 1.0.19 and earlier are not, and 1.0.18 crashes on
  start and must not be used (`SECURITY.md`). 1.1.0 requires the TLS-only Valkey listener and the
  dedicated ACL user that the same change installs (`rediss://`, `VALKEY_USERNAME`,
  `VALKEY_PASSWORD`); portal 1.0.19 has no `VALKEY_USERNAME` support and cannot run against it.
- **`up.sh` exits 2 when Phase 2 is incomplete (#225)**, and stops with the exact System
  Settings fix when macOS Local Network permission blocks the VM.
- **Kakao Cloud (e496631, 8f24bcf, eda06db).** The bastion has its own security group; SSH is
  limited to the required `bastion_ssh_allowed_cidrs`, which rejects `0.0.0.0/0`. SSH
  host keys are verified against a per-cluster `known_hosts` (trust on first use, a changed
  key fails closed); after rebuilding a node or the bastion, clear the old entry with
  `kakao_forget_host`. Kubelet port 10250 is open to the node subnet only.
- **SeaweedFS S3 needs per-client keys (#412).** The S3 server now runs with `enableAuth` and an
  identities file derived from four client Secrets (`loki`, `tempo`, `velero`, `cnpg`), each limited
  to its own bucket; `storage/seaweedfs-s3-config` is generated and must not be edited by hand. The
  embedded filer S3 is off, so `seaweedfs-filer` no longer publishes `:8333`. Loki and Tempo read
  their keys from `monitoring/loki-s3-credentials` and `monitoring/tempo-s3-credentials` via
  `envFrom`, and `narwhal-db.yaml` no longer carries `cnpg-s3-credentials`. **On an existing cluster
  follow `docs/runbooks/seaweedfs-s3-auth.md` in stages.** `08-4-storage.sh` now runs a read-only
  guard first (#414): it aborts when an existing S3 server has no `-config=` and the Loki or Tempo
  StatefulSet does not yet reference its S3 credential Secret via `envFrom` (the Secrets alone
  prove nothing: `07-cnpg.sh` creates them first); an approved immediate cutover sets
  `NARWHAL_ALLOW_S3_AUTH_CUTOVER=true` (kubectl, RBAC and parse errors are never bypassed). The
  runbook gates were corrected (#419): `backups.velero.io,schedules.velero.io`, WAL archiving
  progress plus an on-demand CNPG backup instead of `env | grep AWS_`, and the S3 server flag is
  read from `command` and `args`. The seaweedfs Application now ignores the
  `narwhal.io/s3-config-sha256` pod-template annotation (`ignoreDifferences` plus
  `RespectIgnoreDifferences=true`) so the restart marker written by `s3_sync_server_config`
  survives self-heal, and the pod template carries the static annotation `narwhal.io/s3-config-source`
  so the Application stays Synced (without it the ignored marker is the only pod-template
  annotation, Argo CD's normalized live state keeps an empty `annotations: {}` and the Application
  reads OutOfSync). Verified on kakao-narwhal on 2026-10-19: the marker survived self-heal, a second
  `s3_sync_server_config` was a no-op and the Application is Synced and Healthy. The first sync of the
  static annotation rolls the S3 server once. `07-cnpg.sh` calls the helper too (#415). `verify-backup.sh` probes the
  anonymous 403 with `python3` inside a `narwhal-db` pod instead of `wget` in a Velero pod (#419; it
  passed 6/6 on kakao-narwhal on 2026-10-19),
  and generated key values are single-quoted so numeric keys stay strings (#415). `verify-backup.sh` now names
  Velero and CNPG resources with their API group (`schedules.velero.io`, `backups.postgresql.cnpg.io`, ...);
  the bare `schedule` resolved to Chaos Mesh and reported "No Velero schedules found" (R278).
  `ensure_s3_identities` is idempotent: a second run keeps the keys.
- **Label the SeaweedFS data node before running `08-4-storage.sh` (#409, cd62c691).** The volume
  server keeps data in node-local hostPath `/ssd/object_store` and is pinned by
  `nodeSelector narwhal.io/seaweedfs-volume=true` (chart and `08-4-storage.sh`). On an existing
  cluster, label the node that already holds the data by hand first. If no node carries the label,
  `08-4` labels the first worker by name, and a volume server that lands on a node without the
  data starts empty (a reschedule during the 2026-10-16 NFS migration did exactly that and
  crash-looped Loki). `08-4` aborts when more than one node has the label. SeaweedFS master and filer now run as uid/gid 1000 (#410).
- **The APISIX admin key is generated (#400).** The live Kakao cluster had been running the public
  upstream admin key. Bootstrap now generates it once (`resolve_apisix_keys`), rejects the upstream
  defaults by sha256, and gives the ingress controller an existing Secret. An existing cluster must
  run `scripts/cluster/rotate-apisix-admin-key.sh` (it verifies 401 for the old key and 200 for the
  new one). A new install needs no action.
- **Optional dedicated XFS volume for the NFS export on Kakao Cloud (#407, #408, #409, #411).**
  `nfs_data_volume_size` (default 0) creates a `prevent_destroy` volume attached to master-1;
  `01-nfs-server.sh` formats it XFS only when it is blank and mounts it with `prjquota`. Moving an
  existing export is the approval-gated `docs/runbooks/nfs-xfs-migration.md`. Its OpenTofu part is
  four `-target`-gated steps (`csp/kakao-cloud/terraform/README.md`), because a full plan after the
  attach replaces four load-balancer members. The same runbook orders the `root_squash` switch (ownership alignment with the dry-run-by-default
  `scripts/cluster/nfs-root-squash-align.sh`, which needs root; the CSIDriver `fsGroupPolicy` is
  immutable). Both ran once on the live Kakao cluster on 2026-10-16
  (`docs/kakao/nfs-xfs-migration-2026-10-16.md`); there is no clean-room repeat.
- **nfs-quota-agent chart/image skew is refused (#404, #406).** `05-nfs-quota-agent.sh` compares
  the chart's flags with the image before `helm` (`scripts/common/lib-nqa.sh`), waits on the
  DaemonSet and exits 1 on `CrashLoopBackOff`. A live cluster had run a v0.3.0 image under a chart
  that passes `--state-dir` (new in v0.4.0) for about 14,000 restarts.
- **Velero volume backup needs two extra permissions (#421).** The generated `velero-server`
  RBAC adds `get` on `nodes` (cluster scope) and a namespaced Role `velero-node-agent-events` for
  `events` get/list/watch in `storage`; `list`/`watch` on nodes and cluster-wide events stay denied.
  Without them a `PodVolumeBackup` fails with `cannot get resource "nodes"` and then stays
  `Prepared`. Argo CD reverts `kubectl apply`: push `resources/velero-server-rbac.yaml` with
  `push-to-gitea.sh`, then hard-refresh the `velero-server-rbac` Application (the script does not
  refresh it). Before #412 the kopia repositories could not initialise against the anonymous S3, and
  on kakao-narwhal no `PodVolumeBackup` had ever existed. Verified on kakao-narwhal on 2026-10-18/19: a volume backup
  and restore, and the permissions. The permanent RBAC was applied on kakao-narwhal on 2026-10-19. That day's
  `velero-daily-databases` run (no volumes) completed. **Volume backups do not work for volumes
  whose files only their owner or group can read when the export uses the default `root_squash`
  (#431).** The Velero data mover runs as root, `root_squash` maps root to `nobody`, kopia gets
  `permission denied` and cancels the volume. Reproduced on kakao-narwhal on 2026-10-19 for the
  OpenBao `data` volume (`vault.db` mode 0660, owner 100:1000) twice with a targeted backup, and for
  the PostgreSQL `pgdata` volume (mode 0700) in the `velero-daily-full` schedule run. emptyDir volumes and
  the OpenBao `audit` volume (world-readable) backed up in the same runs, and a test PVC was
  backed up and restored earlier (#418). In the
  first targeted run the backup, with one Canceled `PodVolumeBackup`, stayed `InProgress` for more
  than 20 minutes and the next backup waited behind it; a delete request was refused while it was
  in progress and restarting the Velero server pod released it. The second targeted run was
  released after about two minutes, so how long such a backup stays `InProgress` is not known.
- **Kakao Cloud networking (#396, #265, #403).** All five `kakaocloud_public_ip` resources are
  `prevent_destroy`; use `-replace` instead of a targeted destroy. The kubelet (10250) security
  group rule is limited to the node subnet. The `08-1` install now gives the APISIX ingress
  controller a 256Mi request and 512Mi limit (it was OOMKilled at 256Mi during its full sync). The
  GitOps chart's `ingressController` block now matches (256Mi request / 512Mi limit, #424);
  the controller on kakao-narwhal is a separate Helm release and runs 512Mi.
- **Existing clusters: CNPG backup schedule, OpenBao snapshot backup, Tempo and Velero restarts
  (#441, #443, #439, #440).** Merging changes nothing on a running cluster, and each step below
  changes a shared cluster, so get authorization first.
  - *CNPG `ScheduledBackup` (#441).* The live `narwhal-db-backup` in `database` is created by
    `07-cnpg.sh` and is not updated by a merge. Re-run that part of `07-cnpg.sh`, or run
    `kubectl patch scheduledbackup -n database narwhal-db-backup --type=merge -p '{"spec":{"schedule":"0 0 2 * * *"}}'`.
    The old 5-field schedule ran hourly, so `Backup` objects have accumulated. Do not bulk-delete
    them: check the cluster's `retentionPolicy` first and let it prune.
  - *OpenBao snapshot backup (#443); not enabled on any cluster yet.* Each step changes a shared
    cluster, in this order (`docs/common/storage-protection-policy.md` section 8; operator runbook
    `docs/runbooks/openbao-snapshot-backup.md`): (1) re-run
    `scripts/cluster/13-2-narwhal-portal-bindings.sh`, which creates the policy and
    Kubernetes-auth role `openbao-backup`; (2) on the operator workstation run
    `scripts/ops/openbao-backup-keygen.sh <private-key-path>`, which generates the RSA key pair
    locally (the private key is passphrase-protected by default and written only to that path)
    and applies only the certificate to the cluster as ConfigMap
    `storage/openbao-backup-recipient`; **keep the private key off the cluster and off Git: if it
    is lost, every snapshot is unrecoverable**; (3) pin the SHA-256 fingerprint the script prints
    by setting `RECIPIENT_FPR` in `gitops/resources/openbao-backup.yaml` through a reviewed Git
    change before deploying (unset, the job only logs a WARNING); (4) deploy with
    `scripts/gitops/push-to-gitea.sh`; (5) check the first run with a manual Job
    (`kubectl create job --from=cronjob/openbao-snapshot ...`) and confirm that the next
    `daily-openbao` `PodVolumeBackup` picks up the snapshot volume. Until the ConfigMap exists the
    CronJob fails closed and writes no snapshot.
  - *Rollouts.* The Tempo change (#439) restarts Tempo and, because `persistence` is off, drops
    its un-flushed WAL. The Velero `node-agent` change (#440) adds the `--node-agent-configmap`
    argument, which restarts the node-agent DaemonSet.

### Added

- **Daily encrypted OpenBao raft snapshot for Velero (#431, #443).** A CronJob at 04:30 UTC
  authenticates with a Kubernetes-auth role limited to reading `sys/storage/raft/snapshot`,
  encrypts the snapshot with `openssl cms` (RSA-OAEP) to an operator-held recipient certificate
  (the private key stays offline), and writes it to a PVC. The plaintext exists only in a memory
  `emptyDir`. A holder Deployment mounts the PVC read-only so Velero fs-backup picks the file up;
  the job pod itself is excluded from Velero. The job fails closed, and `RECIPIENT_FPR` can pin
  the certificate fingerprint. `scripts/ops/openbao-backup-keygen.sh` generates the key pair locally on the operator workstation.
  Verified by static checks and by running the extracted script locally only; see Known issues.
- **OpenBao snapshot backup operator runbook (#431, #449).** `docs/runbooks/openbao-snapshot-backup.md`
  covers the activation order including fingerprint pinning, the first-run check, the routine
  freshness check, key rotation and exposure notes, a pointer to the restore procedure, and
  troubleshooting. The OpenBao snapshot backup is still not enabled on any cluster and its live
  behavior is unverified; see Known issues.
- **Offline upgrade bundle pipeline (7becc87, #300, #301).** JSON schema, verifier, promotion
  gate with approval, dry-run diff, content and dependency verification, and a static check of
  the component upgrade-wave graph (#46); cert-manager is the first orchestration pilot
  (dd9ca0e).
- **Air-gap bundle integrity chain (#336, #337, #338).** OCI layout byte verification, a
  save-time per-image digest inventory, and config-platform verification in the `09` gate;
  `--report FILE` writes a JSON layout report.
- **Offline vulnerability DB bundle integrity check** `scripts/verify/security-db-bundle-check.sh`
  (#302).
- **Immutable-release groundwork (24fedbb, a12401c, b342bff).** `image-digests.tsv` records the
  digest each tag resolved to and `09` fails when an image has no row; kaniko and alpine/git
  are pinned to immutable tags; a scheduled workflow detects image digest drift.
- **Supply-chain CI gates.** Mutable image tags are rejected before merge (ad7804c) and mutable
  package installs across all workflows (#316); pip requirement options need hashes (#330); a
  license policy gate runs over `component-licenses.tsv` (aa9c1a4); SBOM, commit, workflow-run
  and vulnerability correlation (6dab398, #317); a CycloneDX SBOM for the offline bundle
  (c6c16dd); `NOTICE` with a per-image license map (c65f3ab); every release artifact must be
  inventoried or reviewed as `UNKNOWN` (#295); kubeconform CRD schemas are vendored and
  `-ignore-missing-schemas` is gone (7493182); third-party downloads are pinned and checksummed
  (fc31efb).
- **New static gates for the service mesh.** R242 fails CI when `AMBIENT_NAMESPACES` in
  `09-istio-ambient.sh` diverges from the namespaces the NetworkPolicy check covers (#332).
  R243 allows `PeerAuthentication` `PERMISSIVE` / `DISABLE` only from a reviewed allowlist,
  requires mesh-wide `STRICT`, and records two existing exceptions as counted known issues
  (#333, #334). R244 requires an ingress default-deny around every namespace that has a
  namespace-wide `PERMISSIVE` `PeerAuthentication`, and counts `monitoring` and `platform-system`
  as known issues (#339).
- **More static gates for security posture (#283-#293, #319, #322, #325, #326).** Webhook
  `failurePolicy` and timeout, `hostPath` mounts (including nested CronJobs), Pod Security
  Admission labels, workload runtime posture and RuntimeClass references, seccomp overrides,
  the kubelet and API-server authorization baseline, and a rejected disabled `NodeRestriction`.
- **Node and etcd verifiers.** `scripts/verify/kubelet-authz-check.sh` (#227),
  a node-side static-pod manifest verifier (#291), and
  `etcd-encryption-check.sh` with `rotate-etcd-encryption-key.sh` for safe key rotation (#233).
  The kubeadm config now pins kubelet anonymous auth off, webhook authn/authz and
  `readOnlyPort: 0` (identical to kubeadm defaults).
- **Kyverno `verify-image-signatures` (Audit, 9b19aa1) and `scripts/airgap/10-verify-image-signatures.sh`.**
  See Known issues: this policy currently enforces nothing.
- **Kyverno `restrict-tuning-job-admission` (9742afc).** Privileged and host-namespace
  pods in `devtools` are limited to the `narwhal-tuning-job` ServiceAccount.
- **Tenant namespaces by pull request (ed06e82).** `resources/tenants/<team>/<namespace>.yaml`
  is synced by a `tenants` Application; the portal's `portal-gitops` identity can push a branch
  but not merge to `main`.
- **Design documents and baselines.** CAPI-versus-provider ADR (#266), Kubernetes/OSS
  compatibility matrix (#271, #296), unified observability contract (#281), storage protection
  policy (#279), management-plane HA contract (#280), event-envelope baseline and
  multi-cluster credential export (9af2489, 7fc3a45), and the T1-T7 test taxonomy (c16dc86).
- **Agent execution evidence chain, reference implementation (#413, ADR-0002).**
  `scripts/evidence/` is a signed, hash-chained log around grant consumption: an `intent` record
  before the grant is spent and a `result` record after, countersigned checkpoints that detect
  tail truncation and rollback, separate entry and checkpoint keys, and spend-once derived from
  the chain. Python standard library plus `openssl`; 66 attack tests run as R273. It is **not wired
  into any policy enforcement point yet**; `docs/adr/0002-agent-execution-evidence-chain.md` lists
  the residual risks (signing oracle, advisory locking, checkpoint interval). Follow-ups in #417
  are fixed (DER private key rejected, key-pair check, 0600 checkpoint file with rename-swap check,
  documented torn-line recovery).

### Changed

- **Component pins (`VERSIONS.md`).** Kubernetes 1.35.5 to 1.35.7 with the
  kubeadm/kubelet/kubectl rows now checked in CI (80c0c77), nfs-quota-agent 0.2.1 to 0.5.0
  (d8821a9), Harbor pinned to the immutable tag v2.15.1, and the portal image 1.0.16 to 1.0.19
  (#245), then to 1.1.0 (#343).
- **Portal RBAC.** Read-only `StorageClass` and `ResourceQuota` access for PVC preflight
  (#315); `argocd-server` no longer reaches `nodes/proxy` (#255); Velero's server role is
  least-privilege instead of `cluster-admin` (#250); the portal's Gitea token is least-privilege
  (#252, #253).
- **GitOps bootstrap fails closed (65d07b1, a6bc6bb).** The source is validated against the
  Gitea API before ArgoCD is pointed at it, and Gitea token minting is idempotent.
- **Keycloak clients are hardened (e67f234, 50aef34).** Exact per-client `webOrigins` instead of
  a wildcard, `directAccessGrantsEnabled=false` on update paths too, and
  `validate-keycloak-clients.sh` fails the bootstrap on an unexpected client.
- **SBOM correlation no longer matches unrelated vulnerability identities (#317).**
- **CI and release gates.** CI package installs run without lifecycle scripts (#346), the portal
  sign job receives the image digest (#394), the portal `THIRD-PARTY-NOTICES.md` is
  markdownlint-clean (#386), `mark-review-pass` rejects non-ASCII PR numbers (#313), and
  `setup-python` in the research-evidence workflow is pinned to a SHA (#314).
- **Dependency bumps.** `ruby/setup-ruby` 1.327.0 to 1.329.0 (#349), `@base-ui/react` 1.8.0 to
  1.9.0 (#354), and `shadcn` 4.19.0 to 4.21.4 in `portal/` (#353); the portal notices generator
  now converts tabs to spaces in legal text blocks.

### Fixed

- **S3 key-bearing Secrets are applied with server-side apply (#415, #442).** The field manager is
  `narwhal-s3-identities` and the values are written as base64 `data:`, so the key no longer lands
  in the `kubectl.kubernetes.io/last-applied-configuration` annotation. Five Secrets are covered
  (the four client Secrets and `storage/seaweedfs-s3-config`, `s3_apply_secret` in
  `scripts/common/lib.sh`). The old annotation is removed, and a failure of that cleanup or of the
  encoding aborts instead of continuing. **An existing cluster keeps the old annotation, with the
  plaintext keys, until `ensure_s3_identities` runs again (`07-cnpg.sh` / `08-4-storage.sh`).**
  Only a fake `kubectl` has exercised this; ownership transfer from the old client-side owner and
  key rotation on a real API server are unverified.
- **The CNPG `ScheduledBackup` ran hourly (#431, #441).** The schedule was the 5-field
  `0 2 * * *`, but CNPG uses 6 fields with seconds first, so it fired every hour at minute 2 and
  accumulated `Backup` objects. It is now `0 0 2 * * *` (daily at 02:00). See Upgrade notes for the
  live object. Observed on one cluster: at 2026-10-21 02:00:00 UTC the corrected schedule produced
  exactly one `Backup` (`narwhal-db-backup-20261021020000`, completed) and the hourly runs stopped
  (`Backup` objects 1311 to 1312); the existing `Backup` objects were not deleted.
- **Tempo memory ballast disabled and `GOMEMLIMIT=1280MiB` set (#420, #439).** This is a
  hypothesis for the OOMKills, not a confirmed fix; see Known issues.
- **Velero data-movement pods are labelled `app.kubernetes.io/name=velero-data-mover` (#422, #440).**
  The label comes from `podLabels` in the node-agent ConfigMap `velero-node-agent-config` and is
  applied to the pods node-agent creates for volume backups, not to the node-agent DaemonSet pods.
  The `pods/log` and event rejection are documented.

- **Ambient probes and HBONE.** GitOps NetworkPolicies now allow kubelet probes and port 15008
  (#240, #241).
- **Networking.** APISIX values render, the Cilium pool follows `POD_NETWORK_CIDR`, and the
  script aborts on an empty APISIX viewer key (#236, 0ca929e). The Prometheus pod is opted out
  of the ambient dataplane (dee1dca).
- **NFS PVCs mount after a reboot.** `rpc-statd` now starts at boot (#249).
- **Dashboard.** The CSRF Secret renders with `apiVersion` so the app syncs (#258).
- **Air-gap image digests** refreshed after upstream drift (#194, #259, #310), and the
  build-helper digests the portal Kaniko Job pins are shipped (#262).
- **Keycloak HTTPS readiness gate** probes `/realms/master` instead of the management port
  (#231).

### Security

- `portal-release.yml` no longer uses a second `actions/checkout` with a `workflow_run` ref, which
  OpenSSF Scorecard flags as Dangerous-Workflow (#395, #433). The tag is fetched with git, proven to point
  at the run's `head_sha`, and only then added as a `tagged/` worktree; the trust model is unchanged. Not yet exercised by a real `portal/v*` release, and the Scorecard
  score has not been re-scanned.
- Default-deny ingress for `database`, Gitea ingress restricted to its legitimate non-APISIX
  sources, and the APISIX Admin API reachable only from the pod CIDR and loopback.
- The gateway no longer trusts a client-supplied `X-WEBAUTH-USER` (492e65a).
- Private GitOps repository with a read-only ArgoCD identity, AppProject boundaries, and a
  developer role without cluster-wide `exec` or mutation.
- Short-lived portal OpenBao identity, Keycloak OIDC TLS verification and CA trust, and
  `root_squash` NFS exports.
- Kakao bastion SSH allowlist and verified host keys (e496631, 8f24bcf).

### Known issues

- **Image signatures are not enforced.** The Kyverno `verify-image-signatures` policy is
  `Audit`-only with `required: false`. It now carries the repository Cosign public key
  (`scripts/airgap/keys/cosign.pub`, #389; R74/R75c fail if they drift) and skips the Rekor lookup
  for air-gapped verification (#391), so it reports unsigned images but blocks nothing (#35). Portal
  1.1.0 is signed; 1.0.19 and earlier are not.
- **Mesh-wide PERMISSIVE during bootstrap.** `09-istio-ambient.sh` applies a mesh-wide
  PERMISSIVE `PeerAuthentication`; the GitOps chart declares `STRICT` under the same name, so
  traffic is fail-open until ArgoCD reconciles (#126).
- **`monitoring-permissive`** sets PERMISSIVE for the whole `monitoring` namespace although its
  own comment recommends per-workload scope. R243 pins the count so it cannot spread; R244
  tracks `monitoring` and `platform-system` as namespaces that are PERMISSIVE without an
  ingress default-deny (#126, #339).
- **`dev` namespace label conflict.** `gitops/resources/dev-namespace.yaml` sets
  `istio.io/dataplane-mode: none`, while `09-istio-ambient.sh` lists `dev` in
  `AMBIENT_NAMESPACES` and labels it ambient (#128). Which one wins on a live cluster is
  unverified.
- **Ingress isolation is partial.** In `gitops/resources`, only `database`, Gitea, the APISIX
  Admin API and the node-tuning Job (deny-all) have ingress-isolating policies; `monitoring` and
  `platform-system` have none (policies bundled inside charts were not exhaustively checked).
- **The `portal-reader` role keeps `sync */*` by design.** The portal's service identity syncs
  on any project; narrowing it needs a separate review. R246 (#342) checks the ArgoCD policy by
  line set, parsed `argocd-rbac-cm` data and substitution expressions, but not the rendered Helm
  output, other charts, `argocd-cm`, or changes made with `kubectl` outside the bootstrap
  heredoc.
- **Air-gap bundle copy does not preserve OCI referrers** (SBOM, signature, attestation).
  `09` reports the loss but does not fail (#124).
- **The digest inventory is trust-on-first-save.** `images.digests.json` is not signed, so it
  proves the bundle matches what `02` recorded, not that `02` saw the right bytes (#124).
- **S3 authentication operations: remaining gaps (follow-ups to #412; #414 and #415 are closed).** Verified on kakao-narwhal on
  2026-10-19: the roll marker survives self-heal, the Application is Synced, the anonymous check
  passes, and all four clients pass their per-client I/O check after the S3 server rolled. The
  `08-4-storage.sh` guard was run read-only against that authenticated cluster (it passes); its
  abort paths on an anonymous cluster are covered by fake `kubectl` tests and an independent
  review's simulation, not by a live re-run of `08-4`. Since then #442 applies the client Secrets with server-side apply and removes the key from the
  `kubectl.kubernetes.io/last-applied-configuration` annotation (not re-verified on a live cluster).
  Remaining: the guard's `envFrom` check does not prove that the Loki/Tempo
  pods restarted and loaded the new keys. The same Application also lists the Secret
  `seaweedfs-db-secret` with no comparison status; that is not investigated.
- **Velero volume backups fail on volumes with owner-only files under `root_squash` (#431).** On
  the NFS server, files that other users cannot read were found in `database/` (7677 of 7686),
  `monitoring/` (138 of 1317 at the first measurement, 115 of 1296 later: the data is live),
  `devtools/` (72 of 292) and `storage/` (7 of 77). Do not rely on
  the Velero backups of volumes with owner-only files: OpenBao gets an application-level encrypted
  snapshot from a CronJob instead (#443, not enabled on any cluster yet, not a Velero backup hook),
  PostgreSQL relies on CNPG barman, and the other volumes are not protected by Velero.
  CNPG's own barman backups to S3 are separate; an on-demand backup completed and WAL archiving
  advanced on 2026-10-18. Containment (stage 1): the five volumes whose `PodVolumeBackup` was
  Canceled in the scheduled runs (OpenBao `data`, CNPG `pgdata`, Gitea `data`, Harbor jobservice
  `job-logs`, SeaweedFS master `data-storage`) now carry the pod annotation `backup.velero.io/backup-volumes-excludes`, set through
  the OpenBao, Harbor and SeaweedFS (`master.podAnnotations`) charts, the CNPG `Cluster` `inheritedMetadata` and the Gitea chart, so a
  scheduled backup should finish instead of staying `InProgress` and queueing the later schedules.
  This only stops the hang: **Velero still does not protect those volumes.** OpenBao relies on the
  new application-level snapshot (#443, below; not enabled on any cluster yet), PostgreSQL relies on CNPG barman, and Gitea `data`, Harbor
  `job-logs` and the SeaweedFS master `data-storage` (raft metadata) are unprotected; the master's
  `seaweedfs-master-log-volume` stays backed up. The annotation change rolls the OpenBao, CNPG, Gitea,
  Harbor jobservice and SeaweedFS master pods when it is applied. Observed on one cluster (kakao-narwhal): stage 1 (#434, #436) was applied on
  2026-10-19; read-only checks on 2026-10-21 (UTC) showed the scheduled Velero backups of
  2026-10-20 and 2026-10-21 (databases, full, gitea, harbor, openbao) all Completed, and the only
  Canceled `PodVolumeBackup`s (5) belong to the 2026-10-19 runs, none to later runs (345 Completed
  in total). That is an observation, not a guarantee; a full restore of any of these volumes is
  still unverified. #431 stays open for the
  durable fix. **Stage 2 for OpenBao (#443):** the code adds a daily encrypted raft snapshot on a PVC that
  Velero fs-backup can read (see Added). **It is not enabled on any cluster**: it needs the
  operator key, the `13-2` re-run and a deploy (Upgrade notes), and only static checks and local
  OpenSSL runs were done. Limits: **Gitea `data`, the SeaweedFS master
  `data-storage` and the Harbor jobservice `job-logs` volumes are still not protected by Velero
  fs-backup under `root_squash`.** The `openbao-init` Secret (Shamir unseal key and root token) is
  still inside the Velero backup, so the snapshot is protected by the offline key but the cluster's
  unseal secret is not. Restoring an OpenBao snapshot has not been drilled, there is no freshness
  alert for the snapshot yet. Not verified live: real snapshot creation, the Kubernetes-auth login,
  `openssl cms` inside the cluster, the NFS write by uid 100, the effect of the Velero exclusion
  label on the job pod, completion of the holder `PodVolumeBackup`, and a restore drill.
- **Velero schedules also back up emptyDir volumes, and failures are hard to diagnose (#422).** The
  server account had no `pods/log` or `events create`, so the data mover pod's log was unreadable
  without a temporary grant (that is how #431 was found). `pods/log` `get` in namespace `storage`
  is now granted by the generated `velero-pod-logs` Role (not verified on a live cluster);
  `events create` is still missing because it needs a write verb and the rejected namespace is
  not established. The data-movement pods that node-agent creates now carry the label
  `app.kubernetes.io/name=velero-data-mover` (#440; applied live on 2026-10-20, but whether the
  Kyverno events drop is not yet verified), but Velero v1.18 cannot label its repository-maintenance Jobs, so their Kyverno audit
  events remain. The `events create` rejection is only documented, not fixed.
- **Tempo is chronically OOMKilled at its 1536Mi limit (#420).** Hundreds of restarts a week on the
  live cluster, unrelated to the S3 change. #439 sets the memory ballast to 0 and `GOMEMLIMIT` to
  1280MiB as a hypothesis; whether the restarts stop is not yet observed, and a rollout drops the
  un-flushed WAL (`persistence` is off).
- **Not applied to a live cluster.** The commit messages for the AppProject split, the
  developer RBAC change, the private Gitea repository and the Valkey swap state that they were
  checked statically or on a scratch cluster, not on a running narwhal cluster.
  Verified on the live kakao-narwhal cluster since: S3 authentication, Velero backup and restore
  (2026-10-18), the Velero RBAC permissions (2026-10-19), the S3 operations fixes (2026-10-19), and the NFS to XFS and `root_squash`
  switch (2026-10-16).

## [1.2.0] - 2026-08-08

Airgap goes from "images only" to an install that genuinely completes with no route to
the internet, on both Vagrant (arm64) and Kakao Cloud (amd64).

### Added

- **A closed-network install that is actually closed.** The bundle now carries Helm charts,
  binaries (helm/cilium/hubble/yq), remote manifests and OS packages — previously only
  container images were bundled and everything else came from the public internet, hidden
  behind the egress proxy. `AIRGAP=1` switches APT to `file:///srv/airgap/apt` and drops the
  default route so the isolation is enforced rather than assumed.
- **Kakao Cloud as a first-class provider**: OpenTofu bring-up, bastion proxy/registry
  stages, `kakao.narwhal.internal` service zone served from bastion dnsmasq, per-arch
  bundles, and `set-config-kakao.sh` / `setup-hosts-kakao.sh` for access.
- **Isolation tooling**: `scripts/test/verify-isolation.sh` checks route, networkd drop-in,
  direct egress, mirror reachability and APT sources per node; `airgap-isolate-kakao.sh`
  isolates already-provisioned nodes. Documented in `docs/common/airgap-isolation-testing.md`.
- **Chaos Mesh 2.8.3 + k6 load-test suite** with Grafana dashboards and a Prometheus
  remote-write receiver; Dr. Pym rightsizing recommendations.
- **Clean-install regression suite** (`regression-check-kakao.sh`, 36 static + runtime
  checks, each mapped to a dated lessons-log row) wired into CI on every push.

### Fixed

- **The airgap mirror had never served a single pull.** Ubuntu's containerd 2.2.1 ships
  `config_path` as a colon-separated pair, which containerd does not accept — it looked for
  a directory of that literal name and ignored every `hosts.toml`. Measured both ways on one
  node: colon form → `network is unreachable`; single path → all images pull from the mirror,
  registry log 0 → 132 containerd requests.
- **Mirror coverage**: only 5 of 11 registries in the image list had a `hosts.toml`, so
  istiod, istio-cni, gitea and argocd-redis pulled upstream. The list is now derived from
  `images.txt`.
- **GitOps could not sync offline** — every ArgoCD Application named a public chart repo.
  Charts now come from the in-cluster Gitea Helm registry.
- **Isolation did not survive DHCP renewal**: `ip route del default` is undone on the next
  lease, so a networkd drop-in (`UseGateway=false`) makes it durable. On Kakao only the
  gateway is dropped — the lease also carries the metadata/NTP routes.
- **Phase 2 could report success with zero platform apps**: the Gitea and GitOps bootstrap
  steps warned and continued, leaving four services 503 with nothing behind them. Both are
  now critical.
- NFS moved to v3 with pinned NLM helper ports (the v4.1 client/server deadlock stalled
  storage for ~24h), kube-apiserver heap bounded, and resource requests/limits set across
  ArgoCD, Cilium operator, Tempo and Prometheus.

### Security

- Removed a hardcoded S3 credential and a stale public IP from the repo, and scrubbed a
  6.8 GB accidentally-committed registry blob store from history (5.79 GiB → 3.86 MiB).
- New check R35 fails the build on any file that is tracked *and* gitignored — the
  combination that let that blob store in, since `.gitignore` never applies retroactively.

### Removed

- The KubeMetal MLOps integration (MLflow/SeaweedFS/Prefect). kubemetal installs only its
  agent now, via Helm OCI charts into its own namespace, so the gitops export had no caller.
  Takes the mlflow and prefect images out of both bundles with it.

## [1.1.0] - 2026-07-13

Released without a CHANGELOG entry at the time; reconstructed here from the 83 commits in
`v1.0.0..v1.1.0` so the history is continuous.

### Added

- Kubernetes Dashboard 3.0 (chart 7.14.0, vendored — the upstream Helm index 404s) with
  zero-click Keycloak SSO.
- Dual-mode (light/dark) Keycloak login theme synced with the portal, plus logout
  auto-redirect.
- PSA audit/warn labels on all namespaces (KISA-POD-01); Trivy compliance scanners for the
  governance page.
- Policy, alert and RBAC resources managed as ArgoCD Applications.
- First `PROVIDER=kakao` groundwork: guards to skip kube-vip and Vagrant-only paths,
  MetalLB→NodePort ingress, bastion host, LB public IPs and pinned contiguous private IPs.

### Fixed

- argocd-redis opted out of the ambient mesh — root cause of the recurring EOF wedge.
- APISIX proxy buffers raised; the portal login callback 502'd on a too-big `Set-Cookie`.
- Harbor's non-deterministic chart secrets caused an endless ~5 min rollout.
- Post-logout redirect URIs registered for the SLO chain.

## [1.0.0] - 2026-07-08

First stable release — validated by consecutive zero-fix, from-scratch clean installs
(6-node HA control plane, Ubuntu 26.04 / kernel 7.0, ARM64).

### Highlights

- **IDP Portal (Next.js 16 + React 19) ships from a pinned public image** `ghcr.io/dasomel/narwhal-portal:1.0.0` (GHCR, multi-arch); the in-cluster Kaniko build is demoted to an optional developer self-service tool.
- **Harbor hardened**: internal shared secrets externalized to the `harbor-shared-secrets` K8s Secret (no plaintext in git); all component images pinned to immutable `:v2.15.1` (fixes the stale-`:latest` amd64 layer crashloop — `exec format error` — on ARM64 kernel-7.0 nodes); metrics/exporter disabled.
- **Portal ↔ cluster seam fixed end-to-end**: `monitoring` PERMISSIVE mTLS exception (metrics/logs/traces/alerts now reach the non-mesh portal), retry-hardened ArgoCD API-token and ServiceAccount-token issuance, kube-apiserver CA added to the portal trust bundle, and trivy scan-job CPU/memory tuned for the 2-core workers.
- **Falco disabled on kernel 7.0** (`modern_ebpf` `scap_init` incompatibility, documented in the mistakes log) — runtime security coverage remains via trivy-operator, kyverno, NetworkPolicy, and STRICT mTLS.
- CI (Lint & Validate / ShellCheck) is green; the READMEs (EN + KO) gain a live portal screenshot gallery.

### Changed

- **Domain migration `local.narwhal.io` → `local.narwhal.internal`** (2026-06-28): all 61 source
  files updated. Reason: `narwhal.io` is a real public domain — its wildcard DNS entry shadowed the
  internal cluster domain, causing external DNS resolution to win over the local dnsmasq. The
  `.internal` TLD is ICANN-reserved for private use and is never publicly resolvable, eliminating
  the shadow. Takes effect on next clean install; existing live clusters still run `.io`.

### Added

- OIDC RBAC test section (`test-sso.sh` 8/8: 15 checks)
- Keycloak `kubernetes` client audience mapper (validates K8s API server `aud` claim)
- `--oidc-ca-file` API server flag (validates self-signed certificate JWKS)
- Automatic cleanup of duplicate groups mapper in `microprofile-jwt` scope
- SSO web server Istio ambient mesh opt-out (`istio.io/dataplane-mode: none`)
- Strengthened per-app access control (authorization): applied across all 4 tiers (cluster-admin/developer/viewer/guest)
  - ArgoCD: explicit blocking of guest→`role:none` (added deny policy)
  - Gitea: automatic creation of `narwhal` Organization + Developers/Viewers teams, configured with `--restricted-group guest` + `--group-team-map`
  - Harbor: automatic configuration of developer→Developer and viewer→Guest group members in project `library`
  - OAuth2-Proxy: added `allowed_groups` filter (blocks guest group)
- Added `test-sso.sh` 9/9 per-app access control validation section

### Fixed

- `kcadm.sh --format csv --noquotes` returned incorrect IDs → replaced with jq-based queries (11 locations)
- Stale namespace references in `test-sso.sh` (keycloak→iam, argocd→devtools, etc.)
- Test false negatives caused by `kubectl auth can-i` warning messages
- Istio ambient mesh ztunnel SSO cookie corruption → SSO failures in ArgoCD, Grafana, Harbor, Gitea, etc.
- Gitea OAuth2 source name case mismatch (`Keycloak` → `keycloak`)

## [0.2.0] - 2026-02-24

### Added

- Consolidated namespaces by function (`platform-system`, `iam`, `devtools`, `storage`, `dev`)
- 4-user system: `admin`, `dev`, `view`, `guest`
- 4-group system (singular form): `cluster-admin`, `developer`, `viewer`, `guest`
- OIDC group-based K8s RBAC (ClusterRoleBinding + RoleBinding)
- Early creation of Keycloak HTTPRoute (required before OIDC validation)
- Keycloak HBONE NetworkPolicy (`keycloak-allow-hbone`, port 15008)
- ArgoCD ambient mesh opt-out (`istio.io/dataplane-mode: none`)
- Automatic patching of ArgoCD ClusterRoleBinding namespace (devtools)
- CoreDNS hairpin fix (resolves `*.local.narwhal.internal` to Traefik ClusterIP)
- Release and license badges in README

### Changed

- Namespace restructuring: individual OSS namespaces → consolidated function-based namespaces
  - `metallb-system`, `traefik`, `cert-manager`, `cnpg-system`, `kyverno` → `platform-system`
  - `keycloak`, `oauth2-proxy` → `iam`
  - `argocd`, `gitea`, `harbor`, `headlamp` → `devtools`
  - `seaweedfs`, `velero`, `openbao` → `storage`
- Group names plural→singular: `cluster-admins`→`cluster-admin`, `developers`→`developer`, `viewers`→`viewer`
- Username changes: `k8s-admin`→`admin`, `developer`→`dev`
- PeerAuthentication STRICT → PERMISSIVE (allows kubelet probes + external traffic)
- Keycloak hostname v1 (`hostname-url`) → v2 (`hostname.hostname` + `hostname.strict`)

### Fixed

- Missing HBONE 15008 port in Keycloak Operator NetworkPolicy (mesh-to-mesh communication failure)
- ArgoCD ClusterRoleBinding subject namespace mismatch (`argocd`→`devtools`)
- ArgoCD pods CrashLoopBackOff (ztunnel blocking kubelet probes)
- Shell quotes inserted into yq OIDC URL → API server crash
- Timing issue adding API server OIDC flags (HTTPRoute non-existent)

## [0.1.0] - 2026-02-20

### Added

- Vagrant-based Kubernetes v1.35 IDP cluster automated provisioning
- 2-Phase provisioning architecture (Phase 1: cluster infrastructure, Phase 2: platform apps)
- HA Control Plane: 3 masters + kube-vip VIP (192.168.56.100)
- CNI: Cilium v1.19 (kube-proxy replacement) + Hubble network observability
- Service Mesh: Istio v1.29 ambient mode (zero sidecars, ztunnel mTLS)
- Gateway API: Traefik v3.6 + cert-manager self-signed TLS
- Storage: NFS (Block) + SeaweedFS (S3) + nfs-quota-agent
- Database: CloudNative-PG v1.28 consolidated `narwhal-db` (shared by Keycloak, Gitea, Harbor)
- IAM/SSO: Keycloak v26.5 OIDC (integrated 6 apps: ArgoCD, Grafana, Gitea, Harbor, Headlamp, OAuth2-Proxy)
- GitOps: ArgoCD v3.3 + Gitea v1.25 (App-of-Apps pattern)
- Observability: Prometheus + Grafana + Loki + Tempo + Promtail
- Security: cert-manager (TLS), OpenBao (Secrets), Kyverno (Policy)
- Backup: Velero + CNPG barman → SeaweedFS S3
- Networking: MetalLB (LoadBalancer), dnsmasq (local DNS)
- Dashboard: Headlamp + OAuth2-Proxy
- Cluster verification scripts (`verify-cluster.sh`, `test-sso.sh`)
- Automatic deployment of SSO CA cert (Headlamp, Grafana, ArgoCD)
- DNS HA: dnsmasq on all master nodes, CoreDNS forward configuration

### Changed

- 3 CNPG clusters → consolidated `narwhal-db` (HA failover, ExternalName services)
- Individual scripts → extracted common scripts based on kube-ready-box
- Topology: single node → 3m+3w (Master NoSchedule, platform apps running on Workers)
- NFS StorageClass: hierarchical subDir + optimized mountOptions

[Unreleased]: https://github.com/dasomel/narwhal/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/dasomel/narwhal/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/dasomel/narwhal/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/dasomel/narwhal/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/dasomel/narwhal/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/dasomel/narwhal/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/dasomel/narwhal/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/dasomel/narwhal/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/dasomel/narwhal/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/dasomel/narwhal/releases/tag/v0.1.0
