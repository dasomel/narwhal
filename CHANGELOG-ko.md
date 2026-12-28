# Changelog

이 프로젝트의 주요 변경 사항은 이 파일에 기록됩니다.

이 형식은 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)를 따르며,
이 프로젝트는 [Semantic Versioning](https://semver.org/spec/v2.0.0.html)을 준수합니다.

[English](CHANGELOG.md) | 한국어

## [Unreleased]

- **Gitea 백업의 복원을 시험했고, 런북의 파일 전송을 고쳤습니다 (R521; #1207).** 격리한 네임스페이스에서 파일과 DB를 되살려 로그인, clone, push, 패키지 65개를 확인했습니다. 전송 단계의 macOS `tar`가 저장소를 망가뜨려, 이제 압축 파일을 그대로 보내고 노드에서 검증합니다.
- **운영자 Mac 일일 복사가 최신 암호화 Gitea 백업도 함께 복사합니다 (R519; #1207).** `scripts/ops/pull-etcd-snapshot.py`가 한 번의 `seaweedfs-filer-0` port-forward로 `etcd-<UTC>.snap.cms`(`s3://etcd-backup` → `~/narwhal-backups/etcd`)와 함께 `gitea-<UTC>.tar.gz.cms`(`s3://gitea-backup` → `~/narwhal-backups/gitea`, 크기·`ETag` MD5·남아 있으면 `backup OK` 로그 SHA-256·CMS 프레이밍 검증)를 모두 복사합니다. 스크립트 파일 이름과 `launchd` 레이블 `io.narwhal.etcd-snapshot-pull`을 유지해 `~/narwhal-backups/bin/pull-etcd-snapshot.py`만 교체하면 기존 에이전트 재설치 없이 두 백업을 모두 받습니다. 한 종류가 실패해도 다른 종류를 계속 진행하며 종료 코드는 가장 나쁜 결과입니다. 보관(`--keep 14`), 신선도(48시간), macOS 알림은 종류별로 동작하며 종류 이름을 적습니다. `--only etcd|gitea`와 양쪽 모두를 보여 주는 `--status`를 추가했고, `--dir`은 `etcd` 전용 의미를 유지합니다(`--only gitea`와 함께 쓰면 거부, 기본값이 아니면 `etcd`만 선택, 생략하거나 기본 `~/narwhal-backups/etcd`면 둘 다 실행). `gitea-backup` 버킷이나 객체가 아직 없는 클러스터는 그 사실을 알리고 로컬 사본이나 `CronJob devtools/gitea-backup`이 있을 때만 실패로 셉니다. `docs/runbooks/etcd-snapshot-backup.md` 6절과 `docs/runbooks/gitea-backup.md`(클러스터 밖 복제 문장 대체 및 7절 추가)를 갱신했습니다. `kubectl`/`launchctl`/`osascript` 스텁과 로컬 filer로 검증했고(`R519`, 43개 변이) 로컬 클러스터에서 두 백업을 함께 복사하는 수동 실행을 한 번 확인했습니다.

- **Gitea 영속 볼륨의 일일 암호화 백업을 추가했습니다 (R521; #1207).** Argo CD wave-5 Application `gitea-backup` (`gitops/resources/gitea-backup.yaml`, `CronJob devtools/gitea-backup`, CNPG base backup 이후 매일 `02:40 UTC`)을 추가했습니다. 초기화 컨테이너 `archive`(`docker.gitea.com/gitea:28.4.0-rootless`, uid `1000`, `512Mi` 메모리 `emptyDir`)가 영속 경로(`git`, `gitea/conf`, `jwt`, `ssh`, `packages`, `attachments`, `avatars`, `repo-avatars`, `actions_artifacts`, `actions_log`, `lfs`, `custom`, `gitea/{lfs,public,templates,...}`)를 복사하고 임시·차트 홈 경로(`queues`, `tmp`, `home`, `repo-archive`, `indexers`, `sessions`, `log`, `gitea/git`)는 건너뛴 뒤 모든 `*.git` 저장소의 복사 전·후·복사본 `git for-each-ref` 비교와 `git fsck --full`을 최대 3회까지 검사하고, `/src`·`/src/gitea` 최상위의 미등록 비어 있지 않은 경로(`not_included=`)를 점검합니다(`app.ini` 누락·저장소 0건은 즉시, 복사 오류는 3회 시도 뒤 전체 실패, 일부 저장소 fsck/ref 실패나 미등록 경로만 남으면 나머지 볼륨 복사는 유지하고 매니페스트와 `work/degraded`에 `fsck_failed=`/`not_included=` 기록). `encrypt`(uid `1000`, 공통 `RECIPIENT_FPR`)가 해시·`gzip -t`·수신자 검증 후 CMS 암호화(`AES-256-CBC` + `RSA-OAEP`)와 `work/degraded` -> `out/degraded`(`0644`) 복사를 수행하고 `upload`(`alpine/k8s`, uid `10100`)가 `s3://gitea-backup`에 `gitea-<UTC>.tar.gz.cms`를 올려 14일·최소 14개를 유지한 뒤 `out/degraded`가 있으면 `backup DEGRADED:`를 출력하고 종료 코드 `1`로 끝내 `GiteaBackupJobFailed`가 울리게 합니다(`backoffLimit: 1`에 의한 같은 날 2회차 업로드는 허용). `devtools` ambient 메시 편입(`STRICT` mTLS), 읽기 권한 없는 `gitea` S3 식별자, `08-4-storage.sh` 버킷 생성, `storage-ingress-policy.yaml` 및 KISA 기준선 갱신, `devtools` 쿼터 여유(`limits.cpu: "109"`, `limits.memory: 47Gi`), Phase 2 수신자 복사(`openbao_backup_sync_recipient`, 개인키 거부, 대상 추가 키 제거용 `kubectl replace`) 및 활성화 점검(`06-phase2-start.sh`, `verify-backup.sh --section=gitea`, `verify-cluster.sh`), `GiteaBackupStale`/`GiteaBackupJobFailed`/`GiteaBackupAbsent` 알림, 런북(`docs/runbooks/gitea-backup.md`의 파드 중지 관문·복원 마커 검증·`.before-restore-*` 안내 포함)·문서 반영, `velero-ui`/비-`exec` `kubectl` 호출을 허용하는 R520 수정 및 `seaweedfs-s3-auth.md` 미시험 주석, `R521` 행동·변이 검사를 포함했습니다. `archive`·`encrypt` 단계는 2026-12-28 로컬 클러스터에서 실행해 복호화까지 확인했고(정상 볼륨 1,402개 파일, 손상 저장소를 넣은 사본 4,060개), 업로드와 내려받기도 확인했습니다(1,413개 파일이 라이브 볼륨과 일치). 보존 정리·알림·Gitea 복원은 클러스터에서 시험하지 않았습니다.

- **런북과 README의 Velero 명령이 실제로 있는 프로그램을 부릅니다 (R520).** 모두 이미지의 PATH에 없는 `velero`를 호출했습니다(실제 경로 `/velero`). 최신 전체 백업을 고르는 명령에는 구문 오류가 있었고, `backup delete --older-than`은 없는 옵션이었습니다.
- **Velero 백업·복원 검증 공백을 메우고 NFS 장애 뒤 SeaweedFS 점검 절차를 문서화했습니다 (R520; #1206, #1205).** `iam`/`devtools`에서 `cnpg.io/cluster: ""`를 선택해 항상 0건으로 완료되던 `daily-databases` Velero 스케줄을 제거했습니다(데이터베이스는 CNPG base backup과 WAL로 보호). **동기화 후 정리:** Velero는 삭제된 스케줄이라도 `Completed` 백업이 남아 있는 동안 1분마다 재동기화해 `velero_backup_last_successful_timestamp`를 유지하므로 `VeleroBackupStale`(`critical`)이 최대 14일간 울릴 수 있습니다. 동기화 후에는 `kubectl delete backup`(S3에서 다시 동기화됨) 대신 `DeleteBackupRequest`를 만드는 `kubectl exec -n storage deployment/velero -- /velero backup delete --selector velero.io/schedule-name=velero-daily-databases --confirm`으로 0건 백업을 삭제해야 합니다. `scripts/test/verify-backup.sh`는 `--section=velero`에서 모든 기존 스케줄의 최신 `Completed` 백업 `status.progress.itemsBackedUp`이 없거나 0이면 실패하게 했고, `--restore`에서는 생성 시 `narwhal.io/purpose=verify-backup-restore` 라벨을 붙인 `restore-test`와 `default-deny-all` NetworkPolicy를 먼저 만들고(라벨 없는 기존 `restore-test`가 있으면 PV 정리를 포함해 아무것도 건드리지 않고 실패), 최신 `Completed` `velero-daily-openbao-*` 백업에서 `namespaceMapping`(기존 오타 `namespaceMappings`)으로 `openbao-snapshot-holder` 파드와 PVC만 복원하며, API 오류를 숨기지 않고, `Restore`와 `PodVolumeRestore`가 모두 `Completed`이면서 `bytesDone == totalBytes > 0`일 때만 통과시키고, 시간 초과 시에는 복원이 아직 실행 중임을 알리고 사후 정리 명령을 출력한 채 네임스페이스를 보존하며, 삭제 후에는 `Released` PV 목록을 5초 간격 최대 6회 재시도해 정리하고(미발견 시 경고) `/srv/nfs/k8s/restore-test`가 남음을 안내합니다(`R520`, `scripts/test/lib/check-velero-schedules.py`, `gitops/resources/velero-crds.yaml` 기준 v1.19.0 `Restore` spec 전체 23필드 허용 목록과 `kubectl` 스텁 `/bin/bash` 행동 테스트, 21변이). `docs/common/storage-protection-policy.md`(Gitea `gitea-shared-storage` #434 제외 반영, 4개 스케줄, 2026-12-28 수동 복원 증거와 한계, 알림 절의 `DeleteBackupRequest` 정리), `docs/runbooks/etcd-snapshot-backup.md`(`AccessDenied` 시 `s3.bucket.list` 확인), `docs/vagrant/disaster-recovery.md`(10절 `NFS 장애 뒤 점검`: 메모리 캐시된 filer 한계, 계획 재시작 전 `fs.meta.save` 및 Argo CD `selfHeal` 회피를 위한 `delete pod seaweedfs-filer-0` + Pod UID 변경·`rollout status` 확인과 전·후 `fs.tree /buckets | tail -1`·`s3.bucket.list` 비교, `journal@drop` 추정 원인, 복원 검증 전 `volume.fsck` 삭제 금지, Tempo 손상 블록 두 단계 이상 아래로 격리)를 갱신했습니다. Tempo 차트 3.2.2에는 `startupProbe` 값이 없어 차트를 우회 수정하지 않고 미해결로 남겼습니다. `verify-backup.sh --restore` 1차 버전은 2026-12-28 로컬 클러스터에서 실행해 통과했고(7/7 통과, `263,412`바이트 복원, PV 제거), 리뷰를 반영한 버전도 같은 클러스터에서 통과했습니다(7/7, 새 항목 수 검사는 비어 있는 `daily-databases` 백업을 의도대로 실패 처리). 시간 초과, 다른 용도의 네임스페이스, 정책 적용 실패 경로는 스텁으로만 검증했습니다. macOS에서 백업 나이를 계산할 때 UTC를 현지 시각으로 읽던 오류도 고쳤습니다.
- **`nfs-quota-agent`의 메모리 한도를 128Mi에서 512Mi로 올렸습니다 (D-NQA-MEMORY).** 5분마다 사용량 이력 전체를 다시 쓰는데, 볼륨 19개면 가동 약 18일 만에 상한인 10만 건(19.8MB)에 이릅니다. 로컬 클러스터에서는 10일 동안 187번 재시작했고 마지막은 OOM이었습니다. 한도를 올린 뒤의 최고 사용량은 171MiB였습니다.
- **`guest` 그룹은 이제 Grafana를 열 수 없습니다 (R516, D-1152-STRICT, #1152).** 지금까지는 모든 플랫폼 로그를 읽는 Viewer였습니다. Argo CD는 이미 guest를 거부하고 포털은 링크를 숨깁니다. 이미 열린 Grafana 세션은 끝날 때까지 역할을 유지합니다.
- **최신 암호화 etcd 스냅샷을 운영자 Mac으로 매일 복사한다 (R519; Refs #1178).** #1178의 스냅샷은 클러스터 안 SeaweedFS에 있다. `scripts/ops/pull-etcd-snapshot.py`(Python 3 표준 라이브러리)가 filer에 `kubectl port-forward`를 열어 최신 `etcd-<UTC>.snap.cms`를 `~/narwhal-backups/etcd`(`0700`, 파일 `0600`)로 복사하며, 크기, filer `ETag`, Job의 `snapshot OK` 로그가 남아 있으면 그 SHA-256, CMS 프레이밍을 확인한 뒤에만 저장하고 최신 14개를 남긴다. 개인키는 필요 없다. `--context`는 필수이고, `--status`는 최신 정상 사본이 48시간을 넘으면 실패하며, 클러스터 미접속은 종료 코드 `3`이고, `--install-agent` / `--uninstall-agent`가 매일 실행하는 macOS launchd 에이전트를 관리한다. 사용법과 한계는 런북 6절에 있다. 로컬 Vagrant 클러스터에서 수동 복사와 재실행을 확인했고, 실패 경로와 에이전트는 스텁으로만 확인했다(R519).
- **완료된 etcd 암호화 키 교체 뒤에 `scripts/ops/rotate-etcd-encryption-key.sh`를 다시 실행하면 새 키로 교체를 시작하고, phase 5가 etcd의 모든 Secret이 새 키 이름으로 암호화되었는지 직접 증명한 뒤에만 phase 6에서 옛 키를 삭제한다 (R518; #1196).** 이전에는 상태 파일이 `phase 7`에 머물러 이후 실행이 모든 단계를 건너뛰고, phase 5가 Secret 목록 실패나 빈 목록을 무시하며 `k8s:enc:` 접두어만 검사했고, 일부 컨트롤 플레인 IP만 넘겨도 통과했으며, 동시 실행 잠금이 없고, `sync_config`가 SSH로(master-1 포함) 원본 파일을 제자리 덮어쓰기했으며, `promote`가 새 키 누락을 통과시키고, 비루트 `--dry-run`이 `0700` 상태 디렉터리를 보지 못해 잘못 안내했다. 이제 `phase 7` 상태(이전 스크립트의 기존 상태 포함)는 완료로 간주하고 phase 7 끝에서 지우며, 중단된 실행(`0`–`6`)은 마지막 완료 단계부터 재개하고 손상된 상태는 거부한다. 상태 읽기 전에 `flock` 잠금을 잡으며, master-1은 로컬 임시 파일 검증 후 `mv`로 교체하고(로컬 노드 SSH 복사 없음) 다른 노드는 비어 있지 않고 새 키 이름이 들어 있는 임시 파일 검증 뒤 `mv`로 교체하며 `EXIT` 트랩과 잠금 획득 직후 잔여 임시 파일을 정리한다. phase 1 전과 phase 6 전에 모든 컨트롤 플레인 `InternalIP`가 들어 있고 로컬 노드가 첫 번째인지 검증한다(첫 번째 이후의 순서는 검사하지 않는다). phase 1 전에 검증기가 etcd를 읽을 수 있어야 하며, 옛 키를 삭제하는 도중 멈춘 실행도 재개되고, Secret 목록과 etcd 조회 결과는 here-string(bash가 임시 파일에 쓴다)을 거치지 않으며, 재암호화 중 삭제된 Secret은 실패가 아니라 건수로 센다. 재시작마다 `/etc/kubernetes/admin.conf`의 엔드포인트가 안정될 때까지 기다린다. 재시작 중 노드가 꺼져 API 서버 매니페스트가 `.rotation`으로 남으면 다음 실행에서 되돌린다(그동안 검증기는 그 파일을 읽는다). phase 5는 목록/재암호화 건수를 세며(phase 5 재개 포함) `etcd-encryption-check.sh --strict --require-key <name> --min-secrets <count>`로 etcd `/registry/secrets/` 값이 모두 `k8s:enc:aescbc:v1:<name>:`로 시작하는지 검증한다. `promote`는 새 키가 없으면 실패하고, 키 이름은 같은 초 충돌을 피하며(`base64 | tr -d '\n'`), `--dry-run`은 루트 권한을 요구해 시작/재개 및 전·후 키 이름(키 값 제외)을 출력한다. `docs/common/compliance-hardening.md`에 etcd 직접 검증, 전체 IP 목록, 중단 복구 절차, 키 변경 확인 및 별도 사본 갱신 안내(#1178)를 반영했다. API 서버별 활성 키와 Secret별 키 이름을 모델링한 스텁 및 `etcd-encryption-check.sh`로 오프라인 검증했고(`R518`, `R171`–`R179`), 실제 단일/HA 클러스터에서는 확인하지 않았다.

- **손상된 etcd 스냅샷이 Kubernetes 업그레이드의 롤백 지점으로 통과하지 않는다 (R471b; D-K8SUP-SNAPHASH; #1191).** `etcdutl snapshot status`는 잘리거나 덮어쓴 파일도 받아들이므로, 업그레이드가 크기와 `snapshot save`가 끝에 붙이는 SHA-256도 확인한다. 새 스냅샷이 손상되었으면 지우고 어떤 변경도 하기 전에 멈추며, `--rollback`은 체크포인트 스냅샷이 손상된 노드를 거부하고 스냅샷 없이 되돌리는 방법을 알려 준다.
- **가장 느린 정적 검사 네 개가 변이를 병렬로 실행한다 (R403, R426, R441, R513).** 변이, 시나리오, 허용 예외 종류는 그대로이며, 스텁을 쓰지 못하면 변이를 잡은 것으로 세지 않고 검사가 실패한다.
- **샤드로 나눈 정적 회귀 검사의 보호 장치를 보강했다 (R515).** R515가 워크플로의 병합 step을 fixture 리포트로 실제 실행하고, 테스트가 없던 병합 규칙 4개를 검사한다. CI는 병합 리포트를 evidence 아티팩트에 함께 남기고, 샤드 리포트를 7일 보관하며, 경고 id를 출력하고, 병합 시간이 아닌 전체 실행 시간을 기록한다.
- **CI의 정적 회귀 검사를 러너 8대로 나누고, 병합은 하나라도 어긋나면 실패한다 (R515; D-CI-SHARDS).** "Clean-install regression (static)" job은 검사 622개를 차례로 실행해 PR마다 약 45분이 걸렸다. `regression-check-kakao.sh --static --shard K/N`이 한 부분을 실행하고, `scripts/ci/merge-regression-reports.py`는 모든 검사 호출이 같은 커밋과 같은 번호로 정확히 한 샤드에서 실행되지 않았으면 실패한다. `make test`는 그대로 전체를 한 번에 실행한다.
- **Kubernetes 감사 로그를 더는 Grafana에서 읽을 수 없습니다(R516, D-1152-TENANTS, #1152).** Loki에 테넌트가 없어 모든 Grafana 사용자가 `{job="kube-apiserver-audit"}`를 조회할 수 있었습니다. 이제 Loki는 `auth_enabled: true`로 실행됩니다. 감사 로그는 포털(`cluster-admin`)만 요청하는 테넌트 `audit`로 가고, 나머지는 `fake`에 남으며, Grafana 데이터 소스는 `fake`로 고정됩니다. 고정된 버전의 Loki, Alloy, Grafana 바이너리로 확인했습니다(`scripts/test/audit-tenant-local.py`): Viewer나 Editor가 다른 `X-Scope-OrgID`를 보내도 `fake`만 조회됩니다. `cluster-admin`, `developer`, `viewer` 중 어느 그룹에도 없는 사용자는 Grafana 역할을 받지 못하고 로그인이 거부됩니다. `cluster-admin`은 여전히 `audit`용 데이터 소스를 직접 추가할 수 있습니다. **기존 클러스터:** 포털(1.2.2 이상)을 먼저, Loki를 마지막에 바꾼 다음 `scripts/ops/hide-old-audit-log.sh`를 실행하세요. 실행하지 않으면 이전에 저장된 감사 줄이 최대 90일 동안 Grafana에서 읽힙니다. 절차는 `docs/runbooks/audit-log-tenant.md`에 있습니다. **전환 후 최대 24시간 동안** 전환 이전까지 거슬러 올라가는 포털 감사 조회는 전환 전 이벤트가 빠진 채 `ok`로 응답할 수 있습니다. 새 경보 `LogShippingDropped`는 테넌트 누락(401) 등으로 Alloy가 Loki에 전달하지 못한 로그 줄을 알립니다. `deletion_mode: filter-only`이므로 Loki delete 요청은 이제 줄을 지우지 않고 숨기기만 합니다.
- **Kubernetes etcd의 암호화 snapshot을 주기적으로 만듭니다(R517, #1178).** CronJob `storage/etcd-snapshot`이 6시간마다 control plane에서 snapshot을 받아 검사하고(`etcdutl snapshot status`와, `status`가 확인하지 않는 etcd의 SHA-256), OpenBao 백업과 같은 운영자 인증서로 암호화해 SeaweedFS 버킷 `etcd-backup`에 올리고 7일 보관합니다. 8시간 동안 성공이 없으면 `EtcdSnapshotBackupStale` 알림이 울립니다. 한계: SeaweedFS는 같은 클러스터 안에 있고, Job의 S3 키로 snapshot을 지울 수 있으며, 데이터베이스가 1GiB를 넘으면 Job이 실패하고, `/etc/kubernetes/enc`는 따로 보관해야 합니다(기록하기 전까지 `verify-backup.sh --section=etcd`가 경고). 기존 클러스터는 `docs/runbooks/etcd-snapshot-backup.md`의 S3 식별자·버킷 절차가 필요합니다. 일회용 kubeadm 클러스터(kindnet)에서 시험했고, Vagrant·Kakao 클러스터와 Cilium·Istio ambient 경로는 시험하지 않았습니다.
- **절반만 join된 control plane을 더는 "already joined"로 보고하지 않습니다(R513, D-HALF-JOIN, #1172).** `kubeadm join`이 실패해도 `kubelet.conf`가 남을 수 있고(실측: 시작하지 않은 etcd learner, Node 객체 없음), 이후 실행은 모두 0을 반환했습니다. 이제 `02-join-control-plane.sh`는 뒤 단계 끝에 쓰는 kube-vip manifest(Vagrant) 또는 vagrant kubeconfig(Kakao)도 요구하며, `kubeadm join` 성공을 `/etc/kubernetes/pki/narwhal-kubeadm-join-done`에 기록합니다. 증거가 없을 때 join 기록이 있으면 뒤 단계를 다시 실행하고, 없으면 아무것도 바꾸지 않고 오류로 멈춥니다. 건너뛰기에는 API server가 필요 없습니다. `patch-apiserver-memory.sh`(master-1도 사용)는 `admin.conf`로 물은 이 노드의 `/livez`가 200을 세 번 연속 답하고 실행 중인 서버에 패치한 환경 변수가 있어야 끝나며, manifest에 패치가 이미 있어도 같습니다. 403은 더 이상 정상으로 보지 않습니다(D-LIVEZ-WAIT). join 경로의 모든 ssh/scp에는 접속 제한, keepalive, `timeout 60`이 있어 멈춘 master-1은 오류로 끝납니다(D-SSH-BOUNDS). 실패한 Harbor CA 단계는 다음 실행에서 다시 합니다. 이전 버전으로 절반만 join했거나 뒤 단계만 실패한 노드도 거부됩니다. 복구 절차는 `docs/vagrant/operations.md` 6절에 있습니다. join이 끝났고 유효한 Harbor CA가 있는 노드는 master-1에 접속할 수 없어도 거부하지 않고 경고만 냅니다. worker는 그대로입니다. kind 노드 컨테이너와 실제 kubeadm 1.38.0으로 이 변경을 두 차례 시험했고, Vagrant VM과 Kakao Cloud에서는 확인하지 않았습니다.
- **apiserver 감사 로그 파일을 10배로 키워, 폭주한 로그가 Alloy가 읽기 전에 로테이션될 가능성을 줄였습니다(R512, D-1160-AUDIT-SIZE, #1160).** `audit-log-maxsize`를 100에서 1000MiB로 바꿨고 `maxbackup` 10(CIS 1.2.21)과 `maxage` 30은 그대로입니다. Alloy가 따라잡기 전에 쓰인 양이 파일 하나(약 1GB) 이하인 폭주는 파일이 얼마나 차 있든 안전하고, 그보다 크면 파일 하나(이벤트 최대 1000MiB)가 통째로 유실될 수 있어 `AuditLogLinesLost`는 그대로 필요합니다. 단일 노드 kind 시험에서 6MB 요청 200건은 100MiB에서 160줄이 유실됐고 1000MiB에서는 유실이 없었습니다(872MB가 찬 상태에서도, 1회). 400건(약 2.4GB)은 166줄이 유실됐습니다. control plane마다 감사 디렉터리가 1.1GiB 대신 파일 11개까지 커질 수 있습니다(측정 최대 10982MB, 절차는 13GiB를 잡습니다). **기존 클러스터에는 자동 적용되지 않습니다.** `docs/common/unified-observability-contract.md`의 절차를 따르세요. 시험에서 Alloy의 heap은 최대 약 210MiB였고 512MiB limit의 나머지는 page cache라서 limit은 바꾸지 않았습니다. 절차는 단일 노드 kind에서 실행했고(API 중단 37-43초), 그 뒤 추가한 확인과 `kubeadm-config` 롤백은 stub으로만 실행했습니다. 다중 노드에서는 시험하지 않았습니다.
- **etcd 복구 런북이 실제로 있는 이름과 명령을 씁니다(R514, #1175).** `docs/vagrant/disaster-recovery.md` 4절은 Pod를 `etcd-master-1`, 멤버를 `master-1`로 부르고 etcd 3.6에서 없어진 `etcdctl` restore를 썼습니다. 이제 디스크와 로그로 상황을 판별하고, 쿼럼 손실의 길은 하나입니다(데이터 디렉터리의 cold copy, 사본에서 replay, master-1의 새 디렉터리에 복원, 확인 후 교체, controller는 마지막). 노드에 `crictl`이 없으므로 `ctr`와 이미지의 `etcdctl`/`etcdutl`을 쓰고, 옛 데이터를 남기며, master-1을 다시 프로비저닝하지 않습니다(`kubeadm init`이 실행됩니다). 부팅한 뒤 API 서버를 한 번도 보지 못한 kubelet은 static Pod를 지우지 않으므로(v1.38에서 측정), 중지 블록은 control plane 컨테이너를 직접 끝냅니다. 답하는 데이터베이스가 없을 때의 절차는 새 문서 `docs/vagrant/etcd-recovery-cnpg.md`에 있습니다. 모든 멤버가 같은 순간에 죽었으면 성공 응답을 받은 마지막 쓰기가 없을 수 있습니다(로컬 실험에서 측정). 13절은 snapshot을 etcd 컨테이너 안에 저장해 `vagrant destroy`로 사라질 수 있었습니다. **실제 kubeadm을 쓴 kind 노드 컨테이너에서 시험했고 Vagrant VM과 Kakao Cloud에서는 실행하지 않았습니다.** 통과한 범위는 런북에 있습니다.
- **master-1 프로비저닝을 다시 실행해도 완성된 HA 클러스터의 컨트롤 플레인 `NoSchedule` taint가 제거되지 않습니다(R511, D-INIT-TAINT-RERUN, #1167).** `02-init-cluster.sh`는 `kubeadm init`은 건너뛰면서도 모든 컨트롤 플레인의 taint를 제거했습니다. 그래서 `vagrant provision master-1`(NotReady인 master-1에는 `up.sh`도 실행) 뒤에 애플리케이션 파드가 컨트롤 플레인에 배치될 수 있었습니다. 이제 HA에서는 부트스트랩이 끝나지 않은 동안(`bootstrap-pending`)에만 제거하며, single은 그대로입니다. 이미 영향을 받은 클러스터는 `kubectl taint nodes -l node-role.kubernetes.io/control-plane node-role.kubernetes.io/control-plane:NoSchedule --overwrite`로 되돌립니다. `NoSchedule`은 파드를 쫓아내지 않으므로 이미 컨트롤 플레인에서 실행 중인 파드는 재시작할 때까지 남습니다. master-1을 다시 프로비저닝하기 전에 워커를 먼저 켜십시오(R511은 `bootstrap-pending` 마커도 고정합니다, #1170). 스텁을 쓴 오프라인 검사만 했고 클러스터에서는 확인하지 않았습니다.
- **Alloy가 읽지 못한 감사 줄이 있으면 알림이 발생합니다(R458, D-1160-LOSS, #1160, 탐지만).** `alloy-logs`는 `audit.log`만 따라가므로, 읽는 속도보다 빠르게 로테이션시키는 폭주가 오면 이벤트가 아무 표시 없이 사라졌습니다(측정: 200건 중 40건만 Loki에 도달). `AuditLogLinesLost`는 apiserver가 만든 이벤트 수와 Alloy가 읽은 줄 수를 10분과 20분 창에서 비교하고, `AuditLogWriteFailed`는 apiserver의 감사 기록 실패를, `AuditLogLossUnobservable`은 apiserver 메트릭 부재를 알립니다. 약 100줄 이하의 유실과 Alloy가 읽은 뒤의 유실은 여전히 탐지하지 않습니다. 요청률이 변하면 약 `100 + 60 x 초당 이벤트 수 변화` 이하의 유실이 가려지고, 그 변화가 유실 전후 약 3분 안에 시작해 약 17분 이상 이어지면 끝까지 가려집니다. 반복되는 부하도 같은 방식으로 유실을 가리고, `alloy-logs` 파드 교체 전후의 약 30초 분 유실은 가려질 수 있습니다. `AuditLogBodyDropped`와 `AuditLogLineDiscarded`는 수집이 한두 번 실패해도 오래된 카운터를 새것으로 보지 않습니다. 두 경보와 `AuditLogWriteFailed`는 재시작 뒤 새 값이 이전과 같고 약 5분 안이면 놓치며, 5분 넘는 데이터 공백 뒤에는 다시 발화할 수 있습니다. `AuditLogLinesLost`는 2분 동안 `alloy-logs` 읽기 샘플이 없으면 조용합니다(그 상태는 `AuditLogIngestStalled`가 맡습니다). 단일 노드 kind 클러스터에서 측정했습니다(2026-12-24, 이 조건을 넣기 전): 최대 크기 요청 200건 폭주는 2분 53초, 2분 55초 뒤에 알렸고, 부하가 약 2줄/s 늘면 18분 늦게, 약 20줄/s 늘면 알리지 않았습니다. apiserver 재시작 근처의 유실은 가려질 수 있고, 수집 차단 뒤 약 10분, 20분의 알림은 남아 있습니다. 다중 노드 설치에서는 확인하지 않았고, 새 조건은 시험 샘플 재생으로 확인했습니다. 로그 로테이션 설정은 바꾸지 않았습니다.
- **OpenBao 재초기화가 runbook의 셸 블록 대신 스크립트 `scripts/ops/openbao-reinit.sh`가 됐습니다(R510; #1154).** 단계마다 하위 명령 하나이고 `--dry-run`이 있으며, 순서가 아닌 명령은 다음 단계를 알려 줍니다. 블록과 다른 점: override 변수 대신 `--data-is-corrupt`(`gate`와 `stop`), `--discard-new-data`를 씁니다. `gate`는 30분 동안만 유효한 기록을 남기고, `stop`은 그 기록을 요구한 뒤 다시 검사합니다. 한 번에 한 명령만 실행됩니다(`flock`). 모든 사용자가 같은 작업 폴더를 쓰고, 다른 사용자의 것이면 거부합니다. state 파일이 비었거나 손상되면 모든 명령이 중단합니다. `undo`가 끊긴 뒤에는 `undo`만 실행됩니다. `undo`는 NFS 디렉터리가 없으면 거부합니다. `verify`는 실패할 수 있고(종료 코드 1), 스냅샷 복원 뒤의 폐기된 root 토큰은 경고만 합니다. `cleanup`은 다른 파일이 있는 작업 폴더를 거부합니다. `undo`는 옛 데이터 디렉터리가 없으면 거부합니다. `stop`은 남은 공간을 먼저 확인하고, `cleanup`은 `restore`가 쓴 평문 스냅샷도 지웁니다. `old-key`는 오프라인 사본의 값으로 옛 Secret을 쓰고, 있던 것은 남깁니다. 노드로 스크립트를 올리는 방법과 새 root 토큰을 만드는 방법은 재해 복구 runbook 12절에 있습니다. 단일 노드 kind 클러스터에서 실제 OpenBao와 NFS CSI, Keycloak·Argo CD 대역, SSO 대신 `cluster-admin` 토큰으로 시험했습니다. Kakao, 실제 SSH 끊김, SSO 로그인, 여러 노드는 시험하지 않았습니다. 시험 뒤의 변경은 같은 구성의 두 번째 시험(`9d628c10`)에서 통과했고, symlink, 중간에 끊긴 입력, mount가 안 된 경로는 시험하지 않았습니다.
- **노드 join 토큰과 certificate key, kubeconfig 스크립트의 서비스 어카운트 토큰이 더는 명령줄에 오르지 않습니다(R508 확장, D-1142-JOIN-CONFIG, D-1142-KUBECONFIG-HOST, #1142).** 02-join 스크립트는 생성된 `kubeadm join ... --token ... --certificate-key ...` 줄을 그대로 실행해, join 중인 노드의 로컬 사용자 누구나 프로세스 목록에서 읽을 수 있었습니다. 이제 그 줄을 읽어 mode 600 `JoinConfiguration` 파일로 만들고 `kubeadm join --config <file>`을 실행하며, 파일은 성공, 실패, 신호 중단 시 모두 지웁니다. 스크립트가 대응하지 않는 flag가 있으면 join하지 않습니다. `set-config.sh token`과 `set-config-kakao.sh token`은 `kubectl`에 `--token`을 넘기지 않고, kubeconfig에 placeholder를 쓴 뒤 환경 변수로 받은 토큰으로 바꿉니다. `developer-onboarding.md`, `architecture.md`, 포털 `security-clean-install.md`의 수동 예시도 토큰, unseal key, `secret_id`, 서비스 어카운트 JWT를 명령줄에 두지 않습니다. stub, 로컬의 실제 `kubectl config`, 정적 검사로 확인했고, kind 노드 컨테이너에서 실제 kubeadm v1.38.0으로 이 스크립트를 통한 worker와 control-plane join을 실행했습니다. 실행하지 않은 것: Kakao Cloud 경로, 네트워크 인터페이스가 둘인 노드, Ubuntu 26.04 coreutils, `set-config` 스크립트 전체. `kubelet.conf`가 생긴 뒤 실패한 control-plane join은 재실행 시 "already joined"로 보고됩니다(guard는 바꾸지 않음). 복구 절차는 `docs/vagrant/operations.md` 6절에 있습니다. join 파일도 다른 로컬 사용자가 읽을 수 없습니다. `02-init-cluster.sh`는 master-1에 mode 700, 소유자 `vagrant`로 만들고, join하는 노드의 `/tmp` 사본은 `umask 077`로 가져와 join에 성공하면 지웁니다(실패하면 재시도를 위해 남깁니다). `set-config.sh`는 client key를 `/tmp/narwhal-client.key` 대신 전용 임시 디렉터리에 씁니다. **기존 클러스터:** 예전 파일은 지우기 전까지 누구나 읽을 수 있습니다. master-1에서 `cd /home/vagrant && sudo chown vagrant:vagrant join-command.sh join-control-plane.sh && sudo chmod 700 join-command.sh join-control-plane.sh`, 다른 노드에서 `sudo rm -f /tmp/join-command.sh /tmp/join-control-plane.sh`를 실행하세요. Kakao Cloud에서는 파일을 mode 600으로 배치하고, 이미 join한 노드에서는 지웁니다. 중간에 실패한 control-plane join의 재시도에는 아직 유효한 토큰이 필요하며, 새 join 파일을 만드는 블록은 `docs/vagrant/operations.md` 6절에 있습니다. 파드 안 명령줄에만 남은 것: Gitea CLI `--secret`(CLI가 flag로만 받음).
- **긴 요청으로 감사 이벤트를 Loki에서 빠지게 할 수 없습니다(R457, R458, D-1155-CUT, D-1155-DISCARD-ALERT, #1155).** Loki는 262144바이트를 넘는 줄을 버리는데, 긴 URL, `X-Forwarded-For` 헤더, `Audit-ID` 헤더, `exec` 명령으로 그런 줄을 만들 수 있었습니다(Alloy 1.23.0과 Loki 3.7.11을 로컬 프로세스로 띄워 재현). 이제 `alloy-logs`는 131072바이트를 넘는 줄만 파싱한 JSON에서 값을 잘라 다시 만들고 최상위 키 `narwhalTruncated`로 표시합니다. 더 짧은 줄은 그대로입니다. 알려진 인증 extra와 annotation은 남기고, 그 밖의 `user.extra` 키, annotation, 필드는 빼며 표시에 이름을 적습니다(`user.extra`나 annotation이 64개를 넘으면 그 map 이름만 적습니다). 전체 줄은 컨트롤 플레인 노드의 감사 로그에 남습니다. 포털(#1157)은 이 표시를 읽어 `truncatedFields`에 넣습니다. 경보 `AuditLogLineDiscarded`(rate limit 제외)와 PodMonitor `monitoring/loki`를 추가했고, Alloy의 자체 전송 유실은 수집만 하고 경보는 없습니다. **기존 클러스터:** `gitops/`를 Gitea에 push하면 되고 스크립트를 다시 실행할 필요는 없습니다. 포털 변경은 이를 담은 포털 이미지가 필요합니다. 클러스터에서는 아직 확인하지 않았습니다.
- **`kubectl exec`, `attach`, `port-forward`, proxy 요청이 다시 감사 로그에 남습니다(R509, D-AUDIT-STREAM, #1147, #1149).** 지금의 kubectl은 WebSocket(`GET`, verb `get`)을 쓰는데, 정책이 이를 일반 조회와 함께 버렸습니다. `pods/exec`, `pods/attach`, `pods/portforward`, `pods/proxy`, `services/proxy`, `nodes/proxy`를 Metadata로 기록합니다. **기존 클러스터에는 자동 적용되지 않습니다**: 모든 control-plane 노드에 한 대씩 수동으로 적용해야 합니다(`docs/common/unified-observability-contract.md`). **이제 명령 인자가 감사 로그(`requestURI`)에 남으므로 시크릿을 인자로 넘기면 안 됩니다.** 남아 있는 사례는 #1142에 있습니다. 인자와 proxy 요청의 query string에는 개인정보가 들어 있을 수 있고 Grafana 사용자는 누구나 읽을 수 있는 것으로 보이며(#1152, 로그인으로 확인하지 않음; portal은 `cluster-admin`으로 제한), Loki는 90일, 노드는 30일·1000MB 백업 10개를 보존합니다(기존 클러스터는 위 크기 변경을 적용하기 전까지 100MB). 이 변경으로 시크릿이 기록되기 시작하지 않도록 Gitea OIDC client secret(`lib.sh`), Gitea 관리자 비밀번호(`test-sso.sh`), APISIX admin key(`regression-check-kakao.sh`의 라이브 검사)는 이제 stdin으로 파드에 전달합니다. Gitea CLI는 client secret을 플래그로만 받으므로 명령이 실행되는 동안 Gitea 파드 안의 프로세스 목록에는 남습니다. APISIX runbook 명령도 이제 `X-API-KEY`를 stdin으로 보냅니다(#1149. R508이 `docs/`와 `portal/docs/`의 셸 블록에서 `kubectl exec`·`run`·`debug`도 검사합니다). 이전 명령을 실행했다면 `scripts/cluster/rotate-apisix-admin-key.sh`로 키를 교체하세요.
- **OpenBao 재초기화 절차가 멈추지 않고 옛 데이터를 남깁니다 (R510; #1148).** 재해 복구 런북 12절은 파드가 쓰는 PVC를 지워 멈췄고 Secret `openbao-init`을 갱신하지 않았습니다. 이제 열려 있거나, 저장된 키로 열리거나 일부 열리거나, 데이터가 있는데 상태를 읽지 못하는 OpenBao를 거부하는 관문으로 시작하고, PVC를 지우는 대신 NFS 데이터 디렉터리를 옆으로 옮기며, 옛 Secret과 스냅샷을 남기고, 새 키와 토큰을 출력하지 않고 저장합니다. 셸이 끊겨도 이어 가도록 단계를 기록하고, 다시 실행할 것, 되돌리기, 스냅샷 복원 절차도 있습니다. 일회용 kind 클러스터(OpenBao 2.7.3, NFS)에서 키 손실, 데이터 손실과 스냅샷 복원, 셸 끊김, 되돌리기를 확인했습니다. 실제 Argo CD와 Keycloak은 대역이었습니다.
- **OpenBao unseal key와 root 토큰, 그 밖의 여러 시크릿이 더는 명령줄에 오르지 않습니다(R508 확장, D-1142, #1142).** 로컬 사용자 누구나 프로세스 목록에서 읽을 수 있었습니다: unseal key(`08-4-storage.sh`와 자동 unseal 파드의 `bao operator unseal <key>`), root 토큰(`13-2`와 `11-3`의 `kubectl exec ... env BAO_TOKEN=`), OpenBao OIDC 클라이언트 시크릿, etcd 스크립트에 준 `NODE_SSH_PASSWORD`(`sshpass -p`), 내보낸 포털 서비스 어카운트 토큰(`13-3`), Argo CD redis probe의 비밀번호, CIS recorder의 서비스 어카운트 토큰. 이제 key는 `bao write sys/unseal key=-`로 보내고(같은 요청이며 로그에는 이 명령의 표가 남음), 토큰은 새 `lib.sh` `bao_exec`를 통해 `kubectl exec -i` stdin으로, SSH 비밀번호는 `sshpass -e`로 전달합니다. stub과 정적 검사로 시험했으며 **클러스터에서는 확인하지 않았습니다**. 신뢰하기 전에 신규 설치와 OpenBao 파드 재시작 한 번을 시험해야 합니다. **업그레이드 시:** (1) `kubectl exec`는 명령을 요청 URI에 넣으므로, 이전 실행의 unseal key나 root 토큰이 Kubernetes API 감사 로그에 남아 있을 수 있습니다. 배포된 감사 정책은 `get` 요청을 버리고 그 밖의 verb는 URI가 포함되는 Metadata 수준으로 기록합니다. WebSocket exec(현재 kubectl 기본값)는 `get`이고 SPDY exec(이전 kubectl 또는 fallback)는 `create`입니다. 감사 로그(Loki로 보내는 경우 Loki 포함)를 검색하고 root 토큰 교체를 검토하세요. (2) 기존 클러스터는 manifest를 Gitea에 push(`scripts/gitops/push-to-gitea.sh`)해야 자동 unseal CronJob과 CIS recorder 변경이 적용됩니다.
- **설치 스크립트가 더는 비밀번호와 토큰을 helm, curl, git 명령줄에 올리지 않습니다(R508, D-1137, #1137).** 명령이 실행되는 동안 로컬 사용자 누구나 프로세스 목록에서 읽을 수 있었습니다. Gitea 관리자 및 DB 비밀번호(`helm --set`), `curl -u`와 `Authorization` 헤더와 요청 본문에 담긴 Gitea, Harbor, Argo CD 자격 증명, 그리고 `git clone` URL의 Gitea 관리자 비밀번호(clone의 `.git/config`에도 남았음)가 해당합니다. 이제 helm은 두 비밀번호를 stdin(`-f -`)으로 받으므로 `,` `{` 백슬래시가 든 값도 바뀌지 않고, curl은 새 `lib.sh` `curl_config`를 통해 `-K -`로 stdin을 읽으며, git은 환경 변수의 `http.extraHeader`를 받습니다. 다루지 않은 것은 #1142에서 추적합니다(나머지는 위 항목에서 처리): Gitea OAuth `--secret`, kubeadm join 토큰과 certificate key(`02-join-control-plane.sh`, 그리고 `02-join-worker.sh`가 join 파일로 실행하는 `--token`), `set-config.sh`와 `set-config-kakao.sh`의 `kubectl config set-credentials --token`, 업스트림 Gitea 차트의 `--password`. **업그레이드 시:** 이전에 설치한 노드는 `14-gitops-bootstrap.sh`를 다시 실행하기 전까지 `/tmp/narwhal-gitops/.git/config`에 Gitea 관리자 비밀번호가 남아 있으며, 기본 umask에서는 로컬 사용자 누구나 읽을 수 있습니다. `/tmp/narwhal-gitops`를 삭제하고 그 비밀번호의 교체를 검토하세요. 비밀번호 교체 runbook의 Gitea 단계와 빈 비밀번호 단계에 확인 조건을 넣었습니다. stub, 로컬 서버, `helm template`으로 시험했으며 클러스터에서는 확인하지 않았습니다.
- **DB 백업이 in-tree 방식인 동안 CNPG 오퍼레이터 pin이 1.32에 이르면 실패하는 정적 검사를 추가했습니다(R507, D-CNPG-BARMAN-132, Refs #1136).** CNPG 1.32는 `narwhal-db`의 유일한 백업인 `barmanObjectStore`를 제거합니다. R507은 `07-cnpg.sh`와 `manual-chart-sources.tsv`에 고정한 차트가 검토된 버전(현재 0.30.0, appVersion 1.31.0만)이며 `scripts/airgap/images.txt`의 오퍼레이터 이미지 태그와 일치할 것을 요구하고, 1.32부터는 `backup.barmanObjectStore`가 있는 `Cluster`나 `method: plugin`이나 `volumeSnapshot`이 없는 `ScheduledBackup`(`gitops/`와 `07-cnpg.sh`)이 있으면 실패합니다. 따라서 차트를 올리면 appVersion을 확인해 검사의 표에 추가하기 전까지 실패합니다. 설치 결과는 달라지지 않으며 전환 작업은 남아 있습니다.
- **CNPG `Cluster` 객체와 `narwhal-db.yaml`에 더는 DB 비밀번호를 저장하지 않으며, 데이터베이스 보장 단계가 실패하면 Phase 2가 중단됩니다(R503, D-CNPG-NO-PLAINTEXT, #1124).** `07-cnpg.sh`는 harbor, gitea, keycloak 비밀번호를 `bootstrap.initdb.postInitSQL`에 써 넣어 Secret 권한 없이 `get clusters.postgresql.cnpg.io`만으로 읽을 수 있었고, `narwhal-db.yaml`에는 고정 비밀번호 문자열이 있어 `14-gitops-bootstrap.sh`가 라이브 객체에 적용했습니다. 두 사용자 블록을 제거했고, 이제 데이터베이스 보장 단계만 이 사용자와 데이터베이스를 만듭니다. 비밀번호가 비었거나 없으면 `07-cnpg.sh`가 오퍼레이터 업그레이드 전에 중단하고, primary 파드를 찾지 못하거나 10초 간격 6회 시도(매번 primary 재조회, `lock_timeout` 10초, `statement_timeout` 60초) 후에도 SQL이 실패하면 보장 단계가 중단합니다. 이전에는 경고만 냈고, 빈 비밀번호는 exit 0으로 역할의 비밀번호를 지웠습니다. `07-cnpg.sh`가 실패하면 Pooler와 ScheduledBackup도 건너뜁니다. 복구: 원인을 고치고 다시 실행합니다. 알려진 한계: 이미 있는 데이터베이스의 소유자는 바꾸지 않습니다. `narwhal-db.yaml`만으로 다시 만든 Cluster에는 `07-cnpg.sh`를 실행하기 전까지 harbor, gitea 사용자가 없습니다. **업그레이드:** 체크아웃을 갱신한 뒤 Vagrant에서는 `vagrant provision master-1 --provision-with phase2-platform`을 실행합니다. Kakao에서는 완료 마커가 있으면 `provision-kakao.sh phase2`만으로는 건너뜁니다. 코드상으로는(검증하지 않음) `./scripts/cloud/stage-kakao-nodes.sh <master-1-ip>`로 새 파일을 복사한 뒤, 처음 설치와 같은 환경에서 `FORCE=1 ./scripts/cloud/provision-kakao.sh phase2`를 실행합니다. 오퍼레이터 1.31.0의 일회용 클러스터에서 재적용하면 initdb 재실행이나 인스턴스 재시작 없이 spec과 `last-applied-configuration`에서 `postInitSQL`이 사라졌습니다. 기존 비밀번호는 `clusters.postgresql.cnpg.io`를 조회할 수 있었던 누구나 읽었을 수 있다고 간주하고, 업그레이드 전의 Velero 백업, etcd 스냅샷, 객체 덤프에도 남아 있다고 가정하십시오. 교체하려면 `docs/runbooks/database-password-rotation.md` 절차를 따르십시오(#1129, 아래 항목). R502는 psql 파이프라인 어디의 리다이렉트든, 그리고 `\c`를 거부하며 `--set=ON_ERROR_STOP=1`, `2>&1`, SQL 주석은 허용합니다.
- **재해복구 런북이 더는 `narwhal-db`를 빈 DB로 다시 만들지 않으며, 지우기 전에 백업이 복원되는지 확인합니다(R506, D-CNPG-ARCHIVE-NAME, #1130).** 시나리오 3대로 Cluster를 지우고 `07-cnpg.sh`를 실행하면 빈 데이터베이스가 만들어지고 WAL 아카이빙이 실패했습니다. 이제 시나리오 3은 아무것도 지우지 않는 복구부터 시작합니다. Cluster를 다시 만들어야 하면 네 관문(앱 중지, 마지막 WAL 아카이브, 현재 DB의 행과 일치하는 확인용 복원, 멈춘 상태의 pgdata 사본)을 모두 통과하기 전에는 삭제 명령이 실행되지 않습니다. DB가 죽어 있으면 WAL과 복원 관문은 운영자가 직접 확인해 입력합니다. 그 뒤 새 아카이브 `serverName`으로 `narwhal-db`를 복구합니다. 읽을 아카이브 이름은 고정값이 아니라 라이브 객체와 최신 Backup에서 가져옵니다. 시나리오 4(PITR)도 같은 단계를 쓰며 확인용 복원이 필수입니다. 이전 아카이브 정리에도 복원 증명이 필요합니다. Vagrant가 아니라 NFS와 Cilium을 쓴 일회용 kind 클러스터에서 실행했고, 시험하지 않은 것은 런북에 적었습니다. 런북 두 곳의 pooler 라벨과 존재하지 않는 `kubectl cnpg` 하위 명령도 고쳤습니다. 실패한 복구의 재시도는 DB 파드가 `Ready`이거나 Step 7이 데이터를 확인한 뒤에는 거부하고, 아카이브 정리는 다른 Cluster가 그 버킷을 쓰면 거부합니다(#1146, stub으로만 확인).
- **`07-cnpg.sh`와 `narwhal-db.yaml`이 이제 같은 `narwhal-db` Cluster를 정의합니다(R504, D-CNPG-ONE-SPEC, #1128).** `07-cnpg.sh`는 `s3://cnpg-backup/`, 보존 30일, Velero `pgdata` 제외 없음, 파일에 없는 설정 10개를 사용해, 다시 실행할 때마다 `14-gitops-bootstrap.sh`가 다시 돌기 전까지 백업 위치가 옮겨졌습니다. 이제 파일의 값을 사용합니다. 14를 거친 클러스터는 달라지는 것이 없습니다. 일회용 클러스터에서 새 스크립트를 다시 실행해도 백업 경로, 보존 기간, annotation이 그대로였고 파드는 재시작하지 않았으며, 설정 10개는 애초에 14 이후 남아 있지 않았습니다. 신규 설치도 07과 14 사이에 이 설정들이 더는 없습니다(`log_min_duration_statement=1000`, `log_connections`, `archive_timeout=300s` 등이며, 마지막 것은 CNPG 기본값도 5분입니다). **업그레이드 후 베이스 백업을 새로 받으십시오.** 이전 설치의 07과 14 사이, 또는 `07-cnpg.sh`를 수동으로 다시 실행한 뒤에 아카이빙한 WAL은 `s3://cnpg-backup/narwhal-db/narwhal-db/`가 아니라 `s3://cnpg-backup/narwhal-db/` 아래에 있을 수 있어, 그 구간을 지나는 시점 복구에 공백이 생길 수 있습니다. 네임스페이스 `database`에 `spec.cluster.name: narwhal-db`인 `postgresql.cnpg.io/v1` `Backup`을 적용하고 `status.phase: completed`를 확인합니다.
- **데이터베이스 보장 단계가 더는 DB 비밀번호를 PostgreSQL 서버 로그에 남기지 않습니다(R502, D-NO-SECRET-SERVERLOG, #1122).** `07-cnpg.sh`는 harbor, gitea, keycloak 비밀번호를 리터럴로 담은 `DO` 블록을 `psql`에 넘겼기 때문에, 블록이 실패하거나, `log_min_duration_statement`(당시 `07-cnpg.sh`가 만든 Cluster에서 1초이며, `narwhal-db.yaml`에는 없어 `14-gitops-bootstrap.sh` 적용 뒤에는 꺼짐)보다 오래 걸리거나, 데드락에 걸리거나, 백엔드가 시그널로 종료되면 CNPG 파드 로그에 비밀번호가 남았습니다(PostgreSQL 18.7에서 재현). 이제 비밀번호는 bind 파라미터(`\bind`, psql 16 이상, base64 인코딩)로 전달해 `current_setting`으로 읽으므로 크래시·데드락 보고에 찍히는 문장 본문에 들어가지 않고, 해당 세션은 `SET log_min_messages = panic`으로 서버 로그에 아무것도 남기지 않습니다. `log_error_verbosity = terse`로는 부족합니다. CNPG는 `log_destination=csvlog`를 강제하며 csvlog는 verbosity와 무관하게 `DETAIL`과 `CONTEXT`를 기록합니다. 대가로 이 세션의 오류는 서버 로그에 남지 않고 설치 출력에만 보입니다. 클러스터 전체 로깅 설정은 그대로입니다. 따옴표가 들어간 비밀번호로도 이 단계가 깨지지 않습니다. R502는 SQL을 만드는 줄을 가짜 비밀번호로 실행해 확인하며, 데이터베이스가 없어 서버 동작은 검사하지 않습니다. Cluster 객체의 `postInitSQL`과 `gitops/resources/narwhal-db.yaml`의 비밀번호는 다루지 않습니다. 이전 설치에서 위 조건이 발생했다면 보관 중인 `narwhal-db` 파드 로그(중앙 로그 저장소 포함)의 비밀번호는 노출된 것으로 간주하세요.
- **자격 증명 출력 검사가 이제 모든 설치 스크립트를 봅니다(R501, #1123).** 기존에는 `up.sh`, `common`, `cluster`, `cloud`만 검사했습니다. 이제 `gitops`, `airgap`, `ops`, `verify`와 같은 디렉터리의 운영자 전용 스크립트까지 `scripts/test`를 제외한 모든 `scripts/**/*.sh`를 검사합니다. `>/dev/null` 없이 `tee`로 파이프하거나 heredoc으로 넘긴 비밀 값과 `>/dev/stdout`도 실패 처리합니다. 코드를 가리던 파서 결함 두 가지를 고쳤습니다. heredoc 본문의 따옴표가 뒤의 줄을 가렸고(`01-generate-image-list.sh`, `02-containerd.sh`에서 확인), `"$( )"` 안의 따옴표 때문에 문장이 끝을 넘어갔습니다. case 패턴과 같은 줄의 명령, 대입문이나 `sudo` 옵션 뒤의 명령, `|` 다음 줄의 `tee`도 보지 못하던 것을 고쳤습니다. 넓힌 검사에서 유출은 발견되지 않았습니다.
- **교체한 데이터베이스 비밀번호가 Harbor, Gitea, Keycloak에 반영되며, 그러지 못하면 스크립트가 실패합니다(R505, D-1129, #1129).** `08-5-registry.sh`는 `devtools/harbor-db-credentials`가 없을 때만 만들었기 때문에 `narwhal-db-credentials/harbor-password`가 바뀌어도 Harbor는 이전 값을 계속 사용했습니다. 이제 실행할 때마다 동기화하고, 실행 중인 파드가 다른 값을 가진 경우에만 `harbor-core`를 재시작합니다. `harbor-jobservice`는 시작할 때 core에서 비밀번호를 받아 자체 연결을 유지하므로, core를 확인한 뒤 Secret이 바뀔 때마다 한 번(기존 설치에서는 첫 실행 때 한 번) 재시작합니다. 이 재시작이 없으면 다음 작업이 `password authentication failed`로 실패했습니다. `11-keycloak.sh`는 operator가 재시작하지 않으면 Keycloak 파드를 재시작하고, `12-gitea.sh`는 실행 중인 Gitea가 DB에 로그인되는지 확인합니다(`gitea admin auth list`). 세 스크립트 모두 새 값으로 먼저 DB 로그인을 해 보고 로그인하지 못하면 아무것도 바꾸지 않습니다(primary는 시도할 때마다 다시 찾고, 로그인 거부와 파드에 접근하지 못한 경우를 구분해 알립니다). `11-keycloak.sh`는 더는 그 비밀번호를 `kubectl exec` 명령줄에 넣지 않습니다. 동작 변경: DB 비밀번호가 비었거나 거부되거나 DB에 접근할 수 없을 때, `harbor-core`, `harbor-jobservice`, Keycloak이 새 값으로 재시작하지 않을 때, 실행 중인 Gitea가 로그인하지 못할 때 12-gitea와 11-keycloak(Phase 2 critical), 08-5(Phase 2에서는 경고만)가 exit 1로 끝납니다. 절차: `docs/runbooks/database-password-rotation.md`. 고정 버전 차트를 올린 일회용 단일 노드 클러스터에서 시험했습니다. 수정 전에는 교체 후 Harbor가 500을 응답하는데도 `08-5-registry.sh`가 0으로 끝났고, 수정 후 교체 시 중단은 Harbor 약 1초, Gitea 약 7초, Keycloak 9~24초였습니다(Harbor에서 그때 실행 중이던 작업은 jobservice 재시작으로 중단됩니다). Narwhal 클러스터(Argo CD, ingress, mesh)에서는 시험하지 않았습니다.
- **설치가 출력하던 것으로 확인된 자격 증명 값을 더는 출력하지 않습니다(R501, D-NO-SECRET-OUTPUT).** 호스트는 설치 출력을 로그 파일(모드 0644)에 보관하는데, `13-argocd.sh`가 Argo CD 초기 관리자 비밀번호를, `kubeadm init --upload-certs`가 bootstrap 토큰과 certificate key를 출력하고 있었습니다. 이제 `13-argocd.sh`는 비밀번호를 읽는 `kubectl` 명령을 출력하고, `02-init-cluster.sh`는 kubeadm을 `--skip-token-print --skip-certificate-key-print`로 실행하고 이중 방어로 출력에서도 두 값을 가리며, `14-gitops-bootstrap.sh`는 오류 시 Gitea 토큰 응답을 가린 뒤 출력하고, `07-cnpg.sh`의 데이터베이스 생성용 `psql`은 `-v VERBOSITY=terse`로 실행되어 `CREATE/ALTER USER`가 실패해도 비밀번호가 든 구문이 `CONTEXT`로 출력되지 않습니다. R501은 설치 스크립트가 비밀 값 변수를 출력하거나, 캡처되지 않은 비밀 출력 명령을 실행하거나, `set -x`로 추적하거나, `kubeadm init`을 이 두 옵션 없이 실행하거나, `ON_ERROR_STOP`을 쓰는 `psql`을 `VERBOSITY=terse` 없이 실행하면 실패하고, 가짜 기록에 실제 `kubeadm init` 마스킹을 실행해 봅니다. 정적 검사라 외부 도구의 출력은 보지 못하므로 어떤 자격 증명도 로그에 남지 않는다는 보증은 아닙니다. 이 변경 전에 설치를 실행했다면 Argo CD 관리자 비밀번호와 남아 있는 설치 로그는 노출된 것으로 보고, 비밀번호를 교체할 때 `devtools/argocd-initial-admin-secret` Secret도 새 값으로 함께 갱신하세요. `13-2-narwhal-portal-bindings.sh`가 이 Secret으로 `admin`에 로그인하므로, 갱신하지 않고 교체한 뒤 다시 실행하면 포털 토큰 발급이 실패합니다(exit 3). 오래된 로그는 삭제하세요.
- **새로 설치할 때 Argo CD가 반쯤만 구성된 채 진행되지 않습니다(R500, D-ARGO-CRD-ESTABLISHED).** 클린 설치에서 `13-argocd.sh`의 AppProject 적용이 `no matches for kind "AppProject"`로 한 번 실패했는데 Phase 2가 그대로 진행되어 `default` 프로젝트만 남아 루트 Application `idp-apps`가 거부되었고 다른 Application은 생성되지 않았습니다. 이제 13은 Argo CD CRD 세 개가 Established가 될 때까지 기다리고(대기가 실패해도 경고만 출력) AppProject 적용을 재시도하며(12회, 5초 간격, 마지막에는 여전히 실패 처리), `13-argocd.sh`가 `CRITICAL_SCRIPTS`에 들어가 13이 실패하면 Phase 2가 멈춥니다(다시 실행). CRD 지연이라는 원인은 추정이며 증명되지 않았고, 실제 새 설치에서는 아직 검증하지 못했습니다.
- **베이스 box 핀이 kube-ready-box 0.3.9로 올라갑니다.** `dasomel/ubuntu-26.04-xfs`가 0.3.1에서 0.3.9로 올라가며(커널 7.0.0-42 -> 7.0.0-48, 릴리스 증거는 스캔 PASS, 수정 가능한 항목 없음이지만 이 이미지의 `binaries_scanned`에는 `yq` 바이너리만 있음), 같은 GitHub Pages 카탈로그로 받아 옵니다(D-BOX-CATALOG). 0.3.9 single 토폴로지 설치(2026-12-22, 일회용 VMware VM, 포털 1.2.1)는 한 번에 끝난 깨끗한 설치가 아니었습니다. 첫 VM은 `13-argocd.sh`가 실패(AppProject apply, #1115에서 나중에 수정)한 뒤 호스트의 `up.sh` 프로세스가 사라져(원인 미상) 파기했고, 두 번째 VM은 Phase 1을 재시도해야 했으며(`cilium status --wait`가 hubble-relay/hubble-ui Pending 상태로 포기, apt 락 실패, 이어서 `vagrant reload --provision`; Pending 원인은 조사하지 않음) 08-1 단계에서 호스트 `up.sh` 프로세스가 다시 사라져 `scripts/up.sh`를 다시 실행해 Phase 2를 rc 0으로 마쳤습니다. 그 VM에서 `test-sso.sh`는 144/0, `verify-cluster.sh`는 시드되지 않은 Trivy DB를 손으로 고친 뒤 133 통과 / 0 실패 / 경고 3, `verify-backup.sh`는 1 실패(클러스터별 OpenBao 백업 수신자 ConfigMap)와 경고 4였습니다. 로그가 남지 않은 라이브 관찰: 커널 7.0.0-48, Falco 1/1 Ready(예상된 arm64 TOCTOU 경고 2건뿐), Argo CD Application 62개 중 `chaos-mesh` Progressing(자세한 내용은 lessons-log). 검증하지 않은 것: HA 토폴로지, 폐쇄망, VirtualBox/amd64, #1115 수정.

## [1.6.0] - 2026-12-21

Kubernetes 1.38.0이 기본 설치 버전이 되었다(2026-12-17에 `scripts/ops/upgrade-k8s.sh`로 1.36.8 ->
1.37.4 -> 1.38.0 두 단계 실제 업그레이드). v1.5.0 이후 30개가 넘는 OSS 구성요소를 올렸다. 버전 매니페스트,
생성되는 `VERSIONS.md` 표, 고정 가드 R488, R489, R496-R499가 고정 값의 일관성을 지키고, 보안 1차 묶음이
업스트림 수정이 있는 이미지 취약점을 수정하며, Portal 1.2.0(2026-12-20 출시, digest `sha256:9999bd236e77...cf3f`)을 고정한다.
검증 결과와 알려진 한계는 끝부분에 있다.

### 변경

- **버전 매니페스트, 생성되는 VERSIONS.md 표, 핀 가드 (R488, R489, R497, R498, R499; #1067, #1089, #1092, #1095, #1100):** `versions/*.yaml`(스키마 `narwhal.versions/v1`, 매니페스트 64개)이 컴포넌트별 버전과 그 버전을 가져야 하는 sink(경로와 정규식)를 담고, `scripts/versions/manifest.py`(`check`, `sinks`, `gen`, `import`)와 `make versions`가 `VERSIONS.md`의 표시된 표 영역 17개와 포털 `oss-versions.generated.json`을 매니페스트에서 재생성한다. R488은 매니페스트와 sink를 검증하고(변이 31건, `check-version-consistency.sh`가 놓친 단일 소비처의 잘못된 핀을 잡는다), R489는 생성 영역이 새로 생성한 결과와 같을 것을 요구하며(마커 밖 편집은 허용), R497은 `images.txt`, Argo CD `targetRevision`, 벤더링 차트, `binary-checksums.tsv`, 기본 마이너의 kubeadm 이미지, `<NAME>_VERSION` 스크립트 기본값에서 발견되는 모든 핀이 이를 명시한 `VERSIONS.md` 행에 나타나도록 요구하고(컨트롤 플레인 이미지, Kubernetes 지원 기간, 차트 기본/보조 이미지 섹션 추가), R498은 Compliance 허용 사유의 버전 주장을 kubeadm 핀에 묶고, R499는 떠다니는 Argo CD `targetRevision`(`*`, 범위, `HEAD`, `latest`, 브랜치 이름)과 고정되지 않은 `helm`/`kubectl apply -f` 설치 소스를 실패시킨다. 설계와 소유자 결정은 `docs/common/platform-bom-design.md`, `docs/common/version-manifest.md`에 있다. 릴리스 BOM 생성은 이 변경에 포함되지 않는다.
- **CNCF conformance 입력 고정과 제출물 조립기 추가 (R496, #453; #1088):** `scripts/test/conformance/pinned-versions.env`가 Kubernetes v1.38.0, Sonobuoy v0.57.6(플랫폼별 SHA256), `registry.k8s.io/conformance:v1.38.0` 이미지(digest), conformance 테스트 467개를 고정하고, R496은 Kubernetes 기본값 변경이 핀을 두고 가는 것을 실패시킨다. `run-conformance.sh run`은 제출용 실행(서버가 정확히 고정된 버전을 보고하고 Kyverno가 없을 때만 실행), `rehearse`는 e2e 전용 전체 실행, `dry-run`은 선택된 conformance 테스트를 실행하지 않고 목록만 만들며(`E2E_DRYRUN=true`), `submission --tarball <file>`은 로컬 제출 디렉터리를 조립해 검증한다. 정적 작업만 수행했다: conformance 실행도, cncf/k8s-conformance 제출도 하지 않았다.
- **보안 1차 정비와 이미지 digest 드리프트 (#1091, #1073, #1079):** skopeo는 변경 불가 태그 `quay.io/skopeo/stable:v1.25.1-immutable`을 digest로 고정하고(가변 `v1.25.1`이 다시 push되어 기존 digest가 MANIFEST_UNKNOWN을 반환), 동결된 `manifest-pin`(R461, R322)이라 upstream 재push는 주간 Image Digest Drift 게이트를 실패시키지 않고 경고만 낸다. `alpine/git` v2.54.0 -> v2.56.1(포털 빌드 보조), `alpine/k8s` 1.31.4 -> 1.37.4(ghost-pod-reaper, Velero 차트 kubectl 이미지, `08-4-storage.sh`, CIS 기록기), 포털 pnpm overrides(`cross-spawn`, `ws`), 고아 `seaweedfs:4.40` 이미지 제거와 `curlimages/curl` 8.24.0 상향이 포함되고, upstream 수정이 없는 항목은 `docs/common/security-review-2026-12-18.md`에 기록했다. 2026-12-14 digest 드리프트(keycloak 26.8.2, keycloak-operator 26.8.2, skopeo, `image-digests.tsv` 헤더)도 해소했다(#1073).
- **v1.5.0 이후 OSS 업그레이드 묶음 (#1021, #1022, #1025, #1026, #1031-#1033, #1036, #1038, #1041, #1042, #1044-#1046, #1049, #1050, #1063-#1065, #1081-#1086):** Kubernetes v1.35.7 -> v1.38.0과 Kyverno -> v1.20.0은 별도 항목이다. Cilium v1.19.4 -> v1.20.5(Hubble v1.20.5, CLI v0.20.3), Istio v1.30.1 -> v1.32.1, cert-manager v1.20.2 -> v1.21.3, Gateway API CRD v1.5.1 -> v1.6.3, MetalLB v0.16.1 -> v0.16.2, kube-vip v1.1.2 -> v1.3.2, csi-driver-nfs 4.13.2 -> 4.13.6, APISIX 3.15.0 -> 3.21.0(차트 3.1.0, Narwhal CA 신뢰로 openid-connect `ssl_verify` 상한 해제), APISIX Ingress Controller 1.8.0 -> 1.8.4, APISIX etcd 3.5.31 -> 3.5.37, Argo CD v3.4.4 -> v3.6.7, Keycloak과 Operator 26.5.7 -> 26.8.3(CR `v2beta1`로 이전), OpenBao v2.5.4 -> v2.7.3, CloudNative-PG v1.29.1 -> v1.31.0과 PostgreSQL 18.3 -> 18.7, Harbor v2.15.1 -> v2.16.0(공식 멀티 아키텍처 이미지), Gitea v1.26.2 -> v28.4.0(upstream 버전 체계 변경), Velero v1.18.1 -> v1.19.0(AWS 플러그인 v1.15.0, velero-ui v0.12.0), SeaweedFS v4.34 -> v4.58, Valkey 8 -> 9.2.2(포털 캐시, argocd-redis, OpenBao 스냅샷 Job), kube-prometheus-stack 차트 86.2.3 -> 96.4.0(Grafana 12 -> 13), Loki v3.7.3 -> v3.7.11(차트 22.2.0), Tempo v2.9.0 -> v3.1.2(vParquet2 고정 해제), Grafana Alloy v1.17.0 -> v1.23.0(alloy-operator 0.11.0), trivy-operator 0.37.0과 Trivy 0.77.0, kube-bench v0.17.0, Falco v0.45.2, Chaos Mesh v2.8.10, nfs-quota-agent v0.6.0, metrics-server v0.9.1, Helm v4.3.3, yq v4.55.1이 포함된다. 정확한 핀과 컴포넌트별 비고는 `VERSIONS.md`에 있다.
- **업그레이드 중 발견한 수정 (#1030, #1047, #1048, #1052, #1053, #1057, #1059, #1060, #1061, #1068):** `reconcile-cilium-hardening.sh --apply`는 운영자의 preflight 확인과 `upgradeCompatibility` 없이는 Cilium 마이너 업그레이드를 거부한다(D-1023-MINOR-GUARD). 노드 `yq`를 v4.54.3(현재 v4.55.1)으로 올려 csi-nfs post-renderer가 파싱되게 했고, `03-k8s-install.sh`는 오래된 1.35 폴백 대신 `K8S_PATCH_VERSION`에서 apt 저장소 마이너를 도출한다. Velero 1.19에는 nodes `get, list`와 DataUploadResult 정리를 위한 네임스페이스 한정 `configmaps` `deletecollection` Role이 추가되고(D-VELERO-RBAC-119) Velero CRD에는 `Prune=false,Delete=false`가 붙는다. SeaweedFS는 `s3.lancePort: 0`으로 새 S3 Lance 리스너를 꺼 둔다(D-SWFS-LANCE-OFF). 사용하지 않는 frr-k8s·frr 이미지는 airgap 목록과 라이선스 표에서 제거했고, `upgrade-k8s.sh`는 미완료 실행을 stale로 판정하기 전에 접근 불가 노드를 센다. Compliance 허용 사유, 허용 규칙 owner, 기대 시스템 이미지는 더 이상 1.35 시절 kubeadm 값을 인용하지 않으며, Tempo 검사는 Go에서 유효한 `GOMEMLIMIT` 파서를 쓴다. R226과 R235는 웹훅 템플릿을 저장소 상대 경로로 분류하고(#1029, #1037), 라이브 `verify-cluster.sh`의 kcadm은 읽기 전용 루트 파일시스템을 위해 `/tmp` 아래 실행별 `--config`를 쓴다(#1020).
- **기본 설치를 Kubernetes v1.38.0으로 변경, 업그레이드 경로는 2026-12-17 실제 검증, 신규 설치는 2026-12-21 리허설, 검증 절 참조 (`K8S_VERSION` 1.38, `K8S_PATCH_VERSION` 1.38.0; 2026-12-17 소유자 결정):** 로컬 single-node `vagrant-narwhal` 클러스터는 2026-12-17에 `scripts/ops/upgrade-k8s.sh` 두 번(v1.36.8 -> v1.37.4 -> v1.38.0, etcd 3.6.8 -> 3.7.0 -> 3.7.3, 먼저 etcd 스냅샷; 두 단계 모두 PASS)으로 실제 업그레이드되어 현재 v1.38.0이다. 절차는 `docs/common/k8s-upgrade.md`에 있다. conformance 실행, HA, airgap, kube-bench는 수행하지 않았다. 신규 설치 결과는 검증 절에 있다. Vagrantfile, `02-init-cluster.sh`, `03-k8s-install.sh`, `versions/*.yaml`, `VERSIONS.md`, README 쌍, airgap 목록·digest 표·kubeadm 이미지 표(1.37·1.38 행), 생성된 포털 데이터가 1.38.0으로 바뀌고, 호환성 매트릭스에 선언형 1.37·1.38 행이 추가된다(Cilium 1.20.5는 1.37/1.38에서 upstream 미검증, cert-manager는 1.36까지만 명시, Istio 1.32.1은 waypoint Gateway 컨트롤러 이슈 istio/istio#61940가 열려 있음). 업그레이드 게이트는 매트릭스의 정확한 버전별 `releaseDates`·`coolingExceptions`를 읽는다: v1.38.0만 기록된 소유자 예외(D-K8SUP-COOLING-OWNER)로 7일 쿨링을 통과하고 다른 최신 버전은 계속 fail-closed이다.
- **로컬 클러스터를 Kubernetes v1.36.8로 실제 업그레이드하고 `upgrade-k8s.sh`를 수정함 (#1051; 위 항목의 1.38.0이 이후 기본값):** `vagrant-narwhal`을 `scripts/ops/upgrade-k8s.sh`로 v1.35.7에서 업그레이드했다(etcd 체크포인트, `kubeadm upgrade apply`, post gate, Argo CD 앱 62/62 `Synced`/`Healthy`, `test-sso.sh` 143 PASS / 0 FAIL). airgap 목록과 digest 표는 v1.36.8 `kube-*` 이미지와 `pause:3.10.2`, `etcd:3.6.8-0`, `coredns:v1.14.2`를 담고, 호환성 매트릭스는 `kubernetes` 1.36.8을 고정한다. 실제 실행에서 업그레이드 스크립트도 고쳤다: 체크포인트 디렉터리가 어느 노드에도 없는 상태 항목은 stale로 보고하고(여전히 fail-closed), `post_verify_cluster`는 측정한 토폴로지(컨트롤 플레인 1대·노드 1대이면 `single`)를 `verify-cluster.sh`에 전달하며, `post_apiserver_mirror_pods`는 static Pod 재시작 직후 제한된 시간 동안 재조회한다(R471/R471b).
- **Kyverno 1.19.2 -> 1.20.0 업그레이드 (차트 3.9.2 -> 3.10.0):** 아래 CEL 정책 전환으로 가능해진 2단계 중 두 번째. 1.20은 legacy `kyverno.io` 정책 kind를 더 이상 실행하지 않고, 생성·수정을 거부하며(조회·삭제는 가능, CRD는 유지), 차트가 `pre-install,pre-upgrade` hook Job(`kyverno-check-legacy-policies`, `kyverno-cli check-legacy-policies`)을 추가해 `ClusterPolicy`/`Policy`/`CleanupPolicy`/`ClusterCleanupPolicy`/`kyverno.io` `PolicyException`이 하나라도 있으면 sync를 실패시킨다. 따라서 라이브 ClusterPolicy를 먼저 없애야 한다(우회값 `upgrade.acknowledgeLegacyPoliciesNotEnforced`는 의도적으로 설정하지 않음). `kyverno.io/ClusterPolicy`는 `AppProject/platform` 화이트리스트(14개 kind)와 Argo CD `ClusterPolicy` ignoreDifferences 커스터마이징에서 빠진다. 이미지는 digest 고정 멀티 아키텍처(amd64, arm64, arm, s390x)이며 업스트림 테스트 대상 Kubernetes는 v1.34-v1.37이다([Kyverno releases](https://kyverno.io/docs/installation/releases/)).
- **Kyverno 1.20이 ClusterPolicy 실행을 중단하기 전에 정책을 policies.kyverno.io CEL 타입으로 전환 (R480, D-KYV-CEL):** Kyverno 1.20은 `kyverno.io`의 ClusterPolicy·Policy·CleanupPolicy·PolicyException을 더 이상 평가하지 않고, 이들이 남아 있으면 차트 설치도 거부한다. 라이브 ClusterPolicy 11개(와 배포되지 않는 `narwhal-portal-job-restrictions`)를 같은 이름·Enforce(`Deny`)/Audit 모드·background 플래그·네임스페이스 범위의 `ValidatingPolicy` 11(미배포 포함 12), `MutatingPolicy` 2, `ImageValidatingPolicy` 1로 바꿨다. ephemeralContainers를 보는 Enforce 정책 3개는 `pods/ephemeralcontainers`용 `<이름>-ephemeral` 동반 정책을 두어 본 정책이 파드 컨트롤러 autogen을 유지한다. `scripts/test/fixtures/kyverno/`에 Kyverno CLI 픽스처(허용/거부 파드·컨트롤러, seccomp·headlamp 변형, Node를 모킹한 node guard, portal 서비스 계정, 서명된 실제 portal 이미지를 검증하는 선택형 레지스트리 테스트)를 두고 `check-kyverno-cel-policies.py`가 CLI(>= 1.19)로 실행하며 정적 가드와 변형 23건을 확인한다. 정책 Application은 `ignoreDifferences`가 필요 없고(CEL 타입은 webhook 기본값이 없음), AppProject 화이트리스트와 portal ClusterRole에 새 kind가 추가되며, portal은 CEL 정책·`Kyverno*Policy` 리포트 source·`policies.kyverno.io` PolicyException을 기존 것과 함께 읽는다. 알려진 차이는 `docs/common/lessons-log.md`에 정리했다.
- **APISIX 업그레이드 순서 문서의 영문판 게시 (문서 전용):** 저장소의 `X.md`(영문) + `X-ko.md`(국문) 짝 규칙에 따라 `docs/common/apisix-upgrade-sequence.md`를 영문으로 바꾸고, 기존 국문 본문은 내용 변경 없이 `apisix-upgrade-sequence-ko.md`로 옮겼다. 두 파일은 언어 전환 링크로 연결하고 `docs/README.md`에 둘 다 올렸다. 표·버전·명령·경로·링크와 PROPOSED/ASSUMPTION 표지는 그대로이므로 기존 링크는 계속 동작한다. R241(`check-upgrade-waves.py`)은 `docs/common/upgrade-waves.json`의 `apisix` `health_gate`/`rollback_ref` 경로가 존재하는지만 확인하고 문서 본문을 파싱하지 않으므로, 검사기와 `upgrade-waves.json`은 변경 없이 영문 `apisix-upgrade-sequence.md`를 계속 가리키며 판정과 변이 결과는 같다. 국문 파일은 기계 검사 대상이 아니므로 어느 한쪽 문서를 바꾸면 같은 PR에서 두 파일을 함께 갱신한다.
- **호환 매트릭스와 테스트 전략 문서의 영문판 게시 (문서 전용):** 저장소의 `X.md`(영문) + `X-ko.md`(국문) 짝 규칙에 따라 `docs/common/compatibility-matrix.md`와 `docs/common/test-strategy.md`를 영문으로 바꾸고, 기존 국문 본문은 내용 변경 없이 `compatibility-matrix-ko.md`와 `test-strategy-ko.md`로 옮겼다. 각 짝은 언어 전환 링크로 연결하고 `docs/README.md`에 둘 다 올렸다. 표·버전·명령·경로·링크는 그대로이므로 기존 링크는 계속 동작한다. R229/R238/R469 검사기가 `compatibility-matrix.md`를 제목과 표 헤더로 파싱하므로 `check-compatibility-pins.py`, `check-compatibility-matrix.py`, `check-containerd-runtime-baseline.py`가 영문 표지(`## Current repository pin inventory`, `Layer / component`, EOL/EOS 표 헤더, `Other major add-ons`·`Runtime security` 행 이름, containerd 회귀 변이)를 읽도록 바꿨으며 판정·경고·변이 수는 같다. 국문 파일은 기계 검사 대상이 아니므로 어느 한쪽 문서를 바꾸면 같은 PR에서 두 파일을 함께 갱신한다.
- **Secret 값을 kubectl argv 에서 제거: `--from-literal` 시크릿 폐지 (Refs #1006, R478, D-1006-SECRET-STDIN):** #1005 가 `keycloak-user-passwords` 만 고친 뒤에도 07-cnpg(DB 비밀번호), 08-2(Grafana), 08-5(Harbor 관리자·DB·공유 키), 11-keycloak(Keycloak DB), 11-3(APISIX 루프 포함 모든 Keycloak 클라이언트 시크릿), 12-gitea(관리자 비밀번호), 13-2(`narwhal-portal-secrets` 전체: AUTH_SECRET, Keycloak 클라이언트 시크릿, APISIX 키, ingest 시크릿, 선택적 ArgoCD/OpenBao/K8s 토큰), 14-gitops-bootstrap(ArgoCD git 토큰), `portal/scripts/harbor-kaniko-setup.sh` 가 값을 `kubectl create secret ... --from-literal=KEY=VALUE` 로 넘겨 호스트 `ps` 에 보였다. `scripts/common/lib.sh` 에 `secret_manifest`/`secret_create`/`secret_apply` 를 추가해 모든 값을 base64 `data:` 매니페스트로 만들고(따옴표·YAML 주입 불가) kubectl 에 stdin 으로 넘기며, 각 호출 지점은 네임스페이스, 이름, 키, 레이블, 없을 때만 생성 vs apply 의미를 그대로 유지한다(14 는 `argocd.argoproj.io/secret-type=repository` 레이블 유지, 13-2 는 `lib-preserve-secret-keys.py` 에 같은 `data` JSON 을 준다). kaniko 설정은 워크스테이션에서 돌아 같은 base64 매니페스트를 직접 stdin 으로 apply 한다. 새 R478 은 `scripts/**/*.sh`, `portal/scripts/*.sh` 의 모든 `--from-literal` 을 거부하되 공개 값 8쌍(파일, 키; Corefile, CA 번들, issuer URL, realm, etcd 프로브 marker)만 이유·stale 검사와 함께 허용하고, helper 본문을 고정하며, 따옴표/개행/`$`/선행 대시/콜론/`=`/빈 값/유니코드/긴 값으로 stub 실행해(kubectl/base64/tr argv 에 값 없음, 매니페스트가 정확한 바이트로 복호화, type/레이블/네임스페이스 유지, 안전하지 않은 입력은 값 출력 없이 거부) 모든 호출 지점이 lib.sh 를 source 하는지와 의미를 확인하며 70개 변이를 각자의 이유로 거부한다. R136/R146/R148 과 포털 cost-env seam 검사는 13-2 의 새 인자 형태를 따르고 `docs/common/sso-accounts.md` 는 dev 비밀번호 교체를 stdin 으로 안내한다. 같은 PR 에서 base64 시크릿 데이터를 싣던 모든 `kubectl patch secret ... -p`(07-cnpg, 11-keycloak, 11-3 와 13-argocd 의 `argocd-secret`, 14 포털 Gitea 토큰, `ensure_secret_key`)도 lib.sh `secret_patch` 로 옮겨 `kubectl patch --patch-file /dev/stdin` 으로 넘기고(kubectl 1.24 이상, 고정된 kubectl은 v1.38.0) 패치 타입과 op 는 유지하며, 13-argocd 는 `--render-install` 조기 종료 뒤에 lib.sh 를 source 하고, R478 은 `patch secret -p/--patch` 도 거부하고 허용 목록의 각 `--from-literal` 을 정확한 인자 표현식에 고정하며 변이 70개를 거부하고, `docs/common/sso-accounts.md` 는 kcadm 로그인/set-password 를 stdin `KC_CLI_PASSWORD` 형태로 안내한다. 미수행: 라이브 클러스터 실행.
- **Keycloak 관리자/사용자 비밀번호를 모든 argv 에서 제거 (Refs #1005, R477, D-KC-ADMIN-ARGV):** `11-2-keycloak-config.sh`, `11-3-keycloak-clients.sh`, `13-2-narwhal-portal-bindings.sh`, `verify-cluster.sh` 가 `kubectl exec` 로 kcadm 에 `--password` 를 넘겨 호스트 `ps` 와 컨테이너 `/proc/*/cmdline` 에 비밀번호가 보였고, 11-2 는 realm 사용자 비밀번호를 `--new-password` 로 설정했다. 11-1 (#573)의 `kc_exec_pw`(stdin -> `KC_CLI_PASSWORD`)를 `scripts/common/lib.sh` 로 옮겨 11-1, 11-2, 11-3, 13-2 의 로그인이 쓰고(13-2 는 lib.sh 를 source 하지 않아 다른 cluster 스크립트처럼 source 하도록 추가했고, R477 이 그 로그인 함수를 stub 으로 실행한다) 11-2 `set-password` 도 쓰며 11-2 는 `keycloak-user-passwords` 를 `--from-literal` 대신 stdin 매니페스트로 만들고, `verify-cluster.sh` 는 lib.sh 를 source 할 수 없어 같은 형태의 `kcadm_login` 을 둔다. 새 R477 은 `scripts/**/*.sh` 에서 kcadm 옆의 비밀번호 플래그를 거부하고, 모든 `config credentials` 가 helper 를 쓰는지 확인하며, 두 helper 본문을 고정하고 stub 으로 실행해(비밀번호가 argv 에 없고 `KC_CLI_PASSWORD` 로 전달) 31개 변이를 각자의 이유로 거부한다. `t2/keycloak.sh`(일회용 docker 컨테이너)는 이유와 함께 허용 목록에 있다. 미수행: 라이브 클러스터 실행; 11-2 의 `keycloak-user-passwords` 는 stdin 매니페스트로 만들지만, 그 외 `--from-literal=` 시크릿(11-3 클라이언트 시크릿, 13-2 포털 시크릿, DB 비밀번호)은 남아 있어 후속 과제다.
- **Phase 2 시작을 Phase 1 완료 마커로 막고 cilium 대기를 제한 재시도로 변경 (Refs #1001, R476, D-1001-PHASE1-MARKER, D-1001-CILIUM-WAIT):** `up.sh`는 Ready인 노드면 Phase 2를 시작했다. 그래서 `03-cni-install.sh`가 `cilium status --wait`에서 시간 초과(콜드 이미지 pull)로 실패하고 Vagrant가 `04-addons.sh`/`05-nfs-quota-agent.sh`를 건너뛰어도 Phase 2가 `nfs-csi` StorageClass 없이 진행되어 `07-cnpg.sh`가 PVC Pending으로 5번 실패했다. 이제 모든 노드 역할의 Phase 1 체인이 `07-phase1-marker.sh clear`로 시작해 `set`으로 끝나며(`/var/lib/narwhal/phase1-complete`), `up.sh`는 SSH가 응답했지만 마커가 없는 Ready 노드만 기존 `MAX_ATTEMPTS` 루프 안에서 다시 provision하고(닿지 않는 노드는 Phase 2를 막지만 provision/reload 하지 않으며, 메시지는 absent와 unreachable 노드를 따로 나열한다), 모든 노드에 마커가 있을 때만 Phase 2를 시작한다. 없으면 노드 이름과 마커를 출력하고 exit 1 한다. cilium 대기는 최대 5 x 120초로 재시도하되 끝내 실패하면 그대로 실패한다. 이 변경 이전에 만든 클러스터는 마커가 없어 첫 `up.sh`가 모든 노드에서 Phase 1을 다시 실행하며(cilium 대기만 최대 약 11분으로 제한되며 나머지 Phase 1 시간이 더해진다), 안전하다는 것은 provisioner의 가드로부터 추정한 것이고 라이브로 검증하지 않았다. R476이 가짜 `vagrant`로 게이트를 실행하고 변이 42건을 각각 예상한 이유로 거부한다.
- **읽기 전용 Keycloak 루트 파일시스템에서 kcadm 설정 디렉터리를 쓰기 가능하게 함 (Refs #1000, R438, R321, D-1000-KCADM-HOME):** #880이 Keycloak 컨테이너에 `readOnlyRootFilesystem: true`를 걸면서 `/tmp`, `/opt/keycloak/data`, `/opt/keycloak/lib/quarkus` emptyDir만 추가했는데, `kcadm.sh config credentials`는 `HOME/.keycloak/kcadm.config`(`HOME=/opt/keycloak`)에 쓰므로 모든 kcadm 로그인이 "Failed to create config file"로 실패했고, 새 설치가 Phase 2 `11-1-keycloak-admin.sh`("neither keycloak-admin nor keycloak-initial-admin logs in")에서 멈췄습니다. `11-keycloak.sh`와 `keycloak-cr.yaml`의 Keycloak 파드 템플릿에 `keycloak-cli` emptyDir(`sizeLimit: 1Mi`)를 `/opt/keycloak/.keycloak`에 마운트했습니다. 11-1, 11-2, 11-3, 13-2, `validate-keycloak-clients.sh`, `verify-cluster.sh`는 모두 이 컨테이너로 exec하므로 마운트 하나로 모두 해결됩니다. R438은 두 사본 모두에 이 마운트(parity, sizeLimit, 읽기 전용 아님)를 요구하고 `readOnlyRootFilesystem`인데 쓰기 가능한 kcadm 디렉터리가 없으면 실패합니다(변이 39개). 11-1의 `kc_login`은 이제 kcadm의 마지막 오류 줄을 출력하며(비밀번호는 가려지고 종료 코드는 그대로), R321이 stub kcadm으로 이를 실행합니다(변이 28개). GitOps 사본은 선택이 아니라 필수입니다. 부트스트랩에만 있는 마운트는 Phase 2 이후 ArgoCD가 GitOps 템플릿으로 되돌립니다(실측). 이 때문에 `verify-cluster.sh`의 컨테이너 내부 `kcadm()`(`keycloak-0 -c keycloak`로 exec)도 실패했고, 마운트로 해결되므로 `--config`는 필요 없습니다. GitOps 변경만 있으며 ArgoCD sync 시 Keycloak 파드가 다시 뜹니다(stateless, 상태는 CNPG).
- **SBOM 게이트가 평탄하지 않거나 링크된 번들 내용을 거부 (Refs #953, D27, D-953-FLAT-INVENTORY):** `build_sbom.py`와 `verify-sbom-evidence.py --bundle`은 `bin/`·`manifests/`에서 `is_file()`이 아닌 항목을 모두 건너뛰어 하위 디렉터리가 인벤토리에도 해시에도 들어가지 않았고, `is_dir()`/`is_file()`이 심볼릭 링크를 따라가므로 링크된 `bin/`·`manifests/`·`charts/`·`apt/` 디렉터리, 링크된 `charts/*.tgz`·`apt/*.deb`, `bin/`·`manifests/` 아래 심볼릭 링크가 대상의 해시로 받아들여졌다. 이제 두 도구 모두 `bin/`·`manifests/` 아래의 하위 디렉터리·심볼릭 링크·특수 파일, 링크이거나 디렉터리가 아닌 `bin`·`manifests`·`charts`·`apt`, 링크이거나 일반 파일이 아닌 `.tgz`·`.deb`에서 실패한다(빌더는 exit 1, 검증기는 경로를 출력). 레이아웃은 계약상 평탄하므로 재귀 인벤토리는 추가하지 않았다. 평탄한 번들의 동작은 그대로다. `FlatInventoryLayoutTests`가 실제 빌더와 검증기를 실행하며, 두 가드 중 하나를 제거하면 실패한다.
- **SBOM 게이트가 링크된 `apt/copyright` 디렉터리와 `manifest.txt`를 거부 (Refs #953, D27, D-953-FLAT-INVENTORY):** `build_sbom.py`는 그 자체가 심볼릭 링크인 `apt/copyright` 디렉터리를 통해 deb 라이선스 증거를 읽었고, `verify-sbom-evidence.py --bundle`은 링크된 `manifest.txt`를 받아들이며 `apt/copyright`는 아예 확인하지 않았다. 빌더도 링크된 `manifest.txt`를 받아들였다. 이제 빌더는 링크이거나 디렉터리가 아닌 `apt/copyright`(deb가 있을 때)와 링크이거나 일반 파일이 아닌 `manifest.txt`에서, 검증기는 같은 두 가지(`apt/`가 있으면 항상 `apt/copyright` 확인)에서 실패한다. `.copyright-link` 텍스트 파일과 정상 번들은 그대로이며 SBOM 출력은 바이트 단위로 동일하다. `CopyrightAndManifestLinkTests`가 실제 빌더와 검증기를 실행한다. 검증기가 이미 무엇을 거부했는지에 대한 D27과 lessons-log의 서술을 바로잡았다(링크된 `images.digests.json`도 이미 거부했다).
- **SBOM 게이트 테스트에 실제 manifests/ 파일 양성 픽스처 추가 (Refs #953):** 검증기의 `manifests/` 디스크 순회는 기존 `test_artifact_added_after_the_sbom_was_written_is_rejected`(실제 `manifests/late.yaml`)가 이미 검증했지만, 빌더 경로(`build_sbom.py`의 `file_components(bundle, "manifests", "file")`), 파일별 sha256과 purl, 역방향(SBOM→디스크) 검사는 실제 manifests 파일로 실행된 적이 없었다. `scripts/airgap/tests/test_sbom_bundle_licenses.py`의 `ManifestsInventoryTests`는 실제 `manifests/` 파일을 번들에 넣고 생성된 컴포넌트(type `file`, version `unversioned`, `subdir=manifests`와 SHA-256이 들어간 `pkg:generic` purl, 일치하는 hash)와 검증기 통과를 확인하며, 생성 후 파일이 바뀌거나 SBOM에서 빠지거나 삭제되면 실패함을 확인한다. 테스트만 추가했고 게이트 동작은 바꾸지 않았다(manifests 커버리지는 이미 정상). `build_sbom.py`의 manifests 인벤토리 줄을 제거하면 4개 중 3개가 실패한다.
- **라이브 검증기에 kubelet `seccompDefault` 격차 표시 (#144 탐지 슬라이스, R388, R469, D-144-SECCOMP-DETECT-ONLY):** `verify-cluster.sh`의 `verify_node_file_hardening`이 기존 kubelet 기지 격차 WARN에 `seccompDefault!=true(R469)`를 추가한다(주석 허용 앵커 grep, FAIL 아닌 WARN, `docs/common/compliance-hardening.md#scan-coverage` 참조). 주석 처리되었거나 `false`인 값은 미설정으로 본다. R388에 true/주석 포함 true/false/누락/주석 처리 fixture와 변형 3개(총 40개)를 추가했다. `seccompDefault`는 의도적으로 켜지 않는다. 켜면 모든 kubelet이 재시작되고 프로파일 없는 파드가 `RuntimeDefault`로 바뀌므로 롤아웃은 오너 결정이며, R469 기지 격차 `kubelet-seccompDefault-unset`은 그대로다. Refs #144.
- **airgap 생성기의 kubeadm 이미지 태그를 한 표에서 가져오고 전체 태그로 비교 (#994, R475, D-994-KUBEADM-TAGS):** `01-generate-image-list.sh`는 `etcd:3.5.21-0`, `coredns:v1.12.0`을 자체 리터럴로 들고 있었지만 `images.txt`와 `image-digests.tsv`는 `3.6.6-0`, `v1.13.1`이라 목록을 다시 생성하면 번들과 어긋났고, `06-configure-mirrors.sh`와 `tests/chaos/stress-target.yaml`도 `pause:3.10`을 적고 있었다. 이제 생성기는 pause/etcd/coredns를 `scripts/airgap/lib/kubeadm-images.tsv`(Kubernetes minor별 행, `K8S_PATCH_VERSION`의 minor로 선택, 행이 없으면 exit 1, 네트워크 호출 없음)에서 읽고 두 pause 참조는 `3.10.1`이다. 새 R475는 표, 실제 오프라인 생성기 실행, `images.txt`, `image-digests.tsv`, 미러 안내, chaos 타깃을 전체 태그로 대조하며 변이 33건을 거부한다(`images.txt`와 생성기 실제 출력의 정확한 태그 집합, apisix-etcd 핀은 `apisix-infra.yaml`에서 읽음). 생성기는 표의 행 누락/중복/추가/형식 오류도 거부하고 CRLF를 제거하며 `K8S_PATCH_VERSION`을 못 읽을 때 `1.35.4`로 되돌아가지 않는다. R469의 pause 비교는 이제 표를 읽는다. Kubernetes minor를 올릴 때는 표 행을 추가하고 `kubeadm config images list`로 확인해야 한다.
- **containerd 2.x의 sandbox(pause) 이미지를 실제로 고정하고 전체 태그로 비교 (#976, R469, D-976-PAUSE-SOURCE, D-976-SANDBOX-PATCH):** `02-containerd.sh`는 containerd 1.x 키인 `sandbox_image`를 sed로 고쳤기 때문에 containerd 2.x(Ubuntu 24.04 2.2.1, 26.04 2.2.2)에서는 아무것도 매치되지 않아 pause 이미지가 containerd 기본값이었고, 리터럴은 kubeadm 1.35 `PauseVersion`과 airgap 번들의 `3.10.1`이 아닌 `3.10`이었다. 이제 스크립트는 단일 `PAUSE_IMAGE`(`registry.k8s.io/pause:3.10.1`)를 `pinned_images.sandbox`(2.x) 또는 `sandbox_image`(1.x) 테이블 범위의 python 패치로 적용하고, 결과를 다시 읽어 두 키가 모두 없거나 값이 반영되지 않으면 exit 1 한다. `01-generate-image-list.sh`와 포털의 권장 `sandbox_image` 값도 맞췄다. R469는 `sandbox-image-sed-1x-only` known gap을 삭제하고 major.minor 대신 전체 태그로 비교하며(`3.10` vs `3.10.1`이 가려졌던 원인), 2.x/1.x/테이블 없는 fixture에 패치를 실행한다(mutation 33개). 기존 노드는 `02-containerd.sh`를 다시 실행(재프로비저닝)하기 전까지 기존 설정을 유지하며, 실효 값은 이미 `3.10.1`이었다. Refs #976.
- **R474 팀 규칙과 tenant 생성기 렌더 고정 (#991, R474):** `--mutation-verify`가 이제 변형 50개를 거부한다(#145 병합 당시 48개이며 해당 항목의 과거 수치는 그대로 둔다). 팀 디렉터리와 레이블이 모두 `-x`인 경우, 따옴표 없는 YAML bool `narwhal.io/team: true`인 경우를 팀 규칙 사유로 거부한다. `tenantManifest()`/`tenantPath()` 렌더 정규식을 함수 본문으로 제한해, `tenantPath`가 템플릿 리터럴을 반환하지 않으면 다음 함수의 템플릿을 잡지 않고 `tenantPath` 전용 메시지로 실패한다.
- **tenant 파일의 cluster-scoped 권한 생성을 정적으로 차단 (#145, R474, D-145-TENANT-CONTRACT):** `tenants` Application은 `gitops/resources/tenants/**`를 `platform` AppProject로 sync하고 그 whitelist에는 `ClusterRole`/`ClusterRoleBinding`/`Namespace`/webhook 설정이 있어, tenant 파일이 cluster-scoped 권한을 만드는 것을 막는 것은 사람의 PR 리뷰뿐이었다. 새 `scripts/test/lib/check-tenant-namespace-contract.py`는 포털 생성기(`portal/src/lib/gitea.ts`의 `tenantManifest()`/`tenantPath()`, `portal/src/app/api/namespaces/route.ts`의 `dev-` 접두어)를 직접 렌더링해(생성기가 바뀌면 게이트가 시끄럽게 실패하며 계약 자체는 검사기에 고정됨) `tenants/**`의 모든 멀티 문서 파일을 검증한다: `Namespace`, `RoleBinding`, `ResourceQuota`만 허용(포털이 내보내는 세 종류이며 `LimitRange`/`NetworkPolicy`는 생성기가 내보내기 전까지 거부), 파일명과 같은 `dev-*` Namespace 정확히 1개, 나머지 객체는 그 namespace에 존재, 경로의 team과 `narwhal.io/team` 레이블 일치, `developer-workload-admin` RoleBinding 1개와 subject는 Group `oidc:<team>` 하나뿐, ResourceQuota 필수, kind별 정확한 `apiVersion`, Namespace 레이블은 생성기 레이블과 `narwhal.io/otlp-ingest`, PSA enforce(`baseline`/`restricted`)만, 중복 YAML 키 금지, 추가 필드와 `sync-wave` 외 annotation 금지, 중복되었거나 최선 노력 예약 목록(`gitops/resources`의 `kind: Namespace`와 narwhal-apps 모든 destination에서 도출, `kube-*`/`default`/`cilium-secrets`/`nfs-quota-agent` 포함; 보장은 `dev-` 접두어)에 있는 namespace 금지, 불필요한 `.yml`/`.json`/루트 파일과 symlink 금지, tenants Application의 `path`/`recurse`가 게이트가 보는 경로와 같아야 한다. 디렉터리에는 현재 `README.md`뿐이라 생성기 출력이 fixture이며, `--mutation-verify`는 48개 변형을 각각의 구체적 사유로 거부한다. `gitops/resources/tenants/README.md`에 계약을 문서화했다. 미수행: Application을 `tenants` AppProject로 옮기는 것(권한 변경, 소유자 결정), 런타임 격리 적합성(#145는 열린 채 유지).
- **Admission webhook 호출 실패/fail-open/지연 알림 추가 (#143, R473, D-143-WEBHOOK-ALERTS, D-143-ERROR-TYPE, D-143-FIRST-SAMPLE, D-143-LATENCY-BOUND):** `gitops/`와 `scripts/` 어디에서도 `apiserver_admission_webhook_*`를 쓰지 않아, 닿지 않는 `failurePolicy: Fail` webhook(쓰기 차단)이나 건너뛴 `Ignore` webhook(정책 미적용)에 알림이 없었다. 새 PrometheusRule 그룹 `admission-webhooks`: `AdmissionWebhookCallFailing`(warning, `error_type`이 `calling_webhook_error`/`apiserver_internal_error`인 거부 10분 3건 이상, for 5m; Fail webhook을 뜻하는 것은 `calling_webhook_error`뿐), `AdmissionWebhookUnavailable`(critical, 그 실패가 `apiserver_admission_webhook_request_total`의 50% 초과가 10분 지속), `AdmissionWebhookFailOpen`(warning, `fail_open_count`가 10분 안에 증가했거나, apiserver 인스턴스별로 10분 창 직전 값(`last_over_time([1h] offset 10m)`)이 없거나 그보다 작아짐; counter 시계열은 첫 증가로 만들어져 `increase()`가 첫 이벤트를 놓치기 때문이고, 인스턴스별로 비교해 HA apiserver끼리 가리지 않으며 1시간 미만의 scrape 공백/stale marker가 기존 시계열을 새것으로 보이게 하지 않는다; 비용: 약 70분을 넘는 공백 뒤 한 번 오탐, reset 뒤 새 값이 이전 값 이상이고 재시작이 10분보다 오래되면 그 이벤트는 놓침), `AdmissionWebhookLatencyHigh`(warning, p99가 2.5초 초과 10분 지속, 0.02 req/s 트래픽 가드(라이브 Kyverno Fail webhook은 0.04-0.08 req/s); 2.5초는 가장 짧은 webhook timeout 5초 아래의 `admission_duration_seconds` 최대 버킷 경계이고 4초 버킷은 없다). 정책 거부는 `error_type="no_error"`(라이브: Kyverno `validate.kyverno.svc-fail` CREATE 400)라 세지 않고, Ignore webhook 호출 실패는 `fail_open_count`로만 보인다. 모든 알림이 `docs/common/admission-webhook-continuity.md` 7절(`name`으로 webhook 찾기, 백엔드 endpoint, R235 namespaceSelector 자기 잠금, `failurePolicy` 변경은 소유자 승인 응급 조치로만)을 링크한다. R473(`check-admission-webhook-alerts.py`)이 이름, 정확한 expr, for, severity, 런북을 고정하고 promtool 20건(FailOpen은 실제 30초 scrape 간격으로: 첫 fail-open, HA 두 번째 apiserver, 2/8/20분 scrape 공백, apiserver 재시작)과 정적 변이 42건, promtool로 실행하는 의미 변이 8건을 각자의 사유로 거부한다. 시계열과 라벨은 vagrant-narwhal(Kubernetes v1.35.7)에서 라이브로 읽었고 네 expr은 거기서 빈 결과이며, 임계값은 초기값이고 fault injection은 하지 않았다. Refs #143(계속 열림).
- **등록된 체크섬 핀을 우회하는 CI 다운로드 거부 (#987, R445, D-DOWNLOAD-ALLOWLIST, #164 연관):** `check-ci-tool-cooling.py`의 엄격 워크플로 스캔이 `.github/workflows/**`·`.github/actions/**`의 모든 외부 가져오기(`curl`, `wget`, `Invoke-WebRequest`/`iwr`, `gh api`, `gh release download`, 셸로 파이프하는 다운로드)를 (a) 같은 step에서 해당 파일의 `sha256sum -c` *앞에* 오는 등록된 `CI_BINARIES` 다운로드(`curl -o <파일> <URL 1개>`) 또는 (b) `CI_FETCH_ALLOWLIST` 항목(워크플로, 명령 전체 정규식, 비어 있지 않은 필수 사유. 사유가 비면 미사용이어도 실패)으로 제한한다. 배포된 허용 목록은 실제로 있는 것만 담는다: 포털 스모크 테스트의 `http://localhost:3000/api/health/{live,ready}` 상태 코드 조회(`portal-build-check.yml`, `portal-docker-publish.yml`)와 `release.yml`의 `gh api` 릴리스 태그 목록. `lint.yml` 등록 핀 4개와 `crane`은 그대로 통과하며 워크플로는 수정하지 않았다. 검증된 파일을 같은 step의 `sha256sum -c` 뒤에 다시 쓰면(`>`/`>>`, `tee`, `cp`/`mv`/`install`/`ln` 대상, `-o`/`-O`/`--output`, `dd of=`, `sed -i`) 쓰는 가져오기가 허용 목록에 있어도 실패한다. 베이스 트리는 여전히 비엄격으로 파싱하므로 과거 우회가 복구 PR을 막지 않는다. R445 변이 검증은 54개(기존 43개)를 거부한다. 한계: 위 명령어만 인식하며(`git clone`, python/node HTTP, 변수에 담긴 명령·출력 경로, 설치된 사본 덮어쓰기는 보이지 않음) 허용 목록 사유의 줄 번호는 작성 시점 기준이다.
- **수동 고정 CI 바이너리까지 CI 쿨링 게이트 확장 (#164, R445, D-BINARY-TABLE, D-GH-FAILCLOSED):** `check-ci-tool-cooling.py`가 shellcheck, helm, yq, kubeconform, crane의 `*_VERSION`/`*_SHA256` env 핀을 파싱해 베이스 대비 변경분을 델타로 보고, 새 태그의 GitHub 릴리스 `published_at`이 7일 이상인지 요구한다(`github-release` 생태계, 읽기 전용 `GITHUB_TOKEN`). `CI_BINARIES` 표 하나가 도구별 업스트림 저장소와 태그 형식을 정의하며, 미등록 `*_SHA256` 핀·변수 누락/중복·태그 형식 불일치·조회 오류·rate limit은 모두 fail-closed다. 다운로드 URL은 `${*_VERSION}`과 표의 저장소/호스트를 써야 하고(리터럴 버전·포크 URL 실패, D-BINARY-URL-BIND), 변경된 GitHub 호스팅 도구의 sha256은 릴리스 에셋 `digest`와 같아야 한다(digest 없으면 실패, D-ASSET-DIGEST; helm은 `get.helm.sh`라 GitHub 에셋 digest가 없어 쿨링만 적용; COOLING_EXCEPTIONS는 나이 요건만 면제하고 이 digest 대조는 면제하지 않음). `.github/workflows/**`·`.github/actions/**`의 미등록 `sha256sum -c`·64자리 hex 리터럴·`releases/latest` 다운로드, prerelease, API 전송 오류는 fail-closed다. 쿨링은 버전의 나이를 보장할 뿐 무해함을 증명하지 않는다.
- **클러스터 라이프사이클 ADR을 이슈 #14 기준으로 보강 (문서만):** `docs/common/cluster-lifecycle-adr.md`에 Bare Metal / VM / HCI provider 요구사항 표(CAPI provider 이름은 2026-12-09에 확인한 cluster-api.sigs.k8s.io 목록 등재 사실만, 기능은 미조사 표기), PROPOSED provider-independent adapter 계약 스키마, 기존 R342/R344/R17/R31/R290/R292에 고정되는 하위 호환성 조항, 운영 비용 비교 보강, 이슈 #14 AC 대응표를 추가했다. 채택 결정(CAPI 미도입, `PROVIDER` 분기와 OpenTofu/Vagrant 유지)은 바뀌지 않으며 PoC, migration plan, 구현은 주장하지 않는다.
- **적용되지 않던 CNPG `narwhal-db-daily` 매니페스트 삭제 및 소유자 없는 백업 일정 방지 (#983, D-983-SCHEDULE-SOURCE, D-983-BACKUP-OWNER):** `gitops/resources/cnpg-backup.yaml`은 어떤 Application이나 부트스트랩도 적용하지 않는 ScheduledBackup을 선언했고(라이브 일정은 `07-cnpg.sh`의 `narwhal-db-backup`), 소유권 검사의 예외 사유, 스토리지 보호 검사와 문서는 반대로 주장했다. 파일을 삭제하고 스토리지 보호 검사와 문서가 `07-cnpg.sh`의 `narwhal-db-backup`(6필드 cron `0 0 2 * * *`, cluster `narwhal-db`)을 고정하도록 바꿨으며, `check-gitops-resource-ownership.py`는 `ScheduledBackup`/`Backup` 매니페스트가 `EXCLUSIONS`에 있으면 실패한다(변이 케이스(후행 주석, `kind: List` 우회) 추가, storage-protection 검사는 `gitops/`의 `narwhal-db`용 ScheduledBackup도 실패 처리, `narwhal-db.yaml` 예외 사유는 실제 적용 주체로 수정). 라이브 변경 없음, Argo 소유로 옮기는 작업은 후속. Refs #10.
- **CNPG 베이스 백업 신선도 alert 추가 (#10, R326, D-10-CNPG-BACKUP-FRESHNESS):** `CNPGBackupStale`(critical, 15m)은 마지막 barman 베이스 백업이 26시간을 넘었거나, 가장 오래된 인스턴스 파드가 26시간을 넘었는데도 한 번도 성공하지 못했거나, collector는 살아 있는데 백업 메트릭이 없을 때 발화한다. `CNPGBackupFailed`(warning, 5m)는 마지막 실패가 마지막 성공보다 최근일 때 발화한다. pgdata가 Velero에서 제외되어 DB 복구 경로는 이 백업뿐인데, ScheduledBackup이 멈추거나 실패해도 알림이 없었다. 대응 절차는 `docs/common/database.md`의 새 절에 있고, R326이 식을 promtool 34케이스와 변이 40종으로 고정한다. 라이브 장애 주입은 하지 않았다.
- **인증서 만료 알림을 단계화하고 실제로 발화하게 수정 (#107, R472, D-107-TIERS, D-107-SCRAPE, D-107-ABSENT, D-107-CP-EARLY, D-107-CP-GAP):** 단일 `CertificateExpiringSoon`(7일, info)은 아무도 수집하지 않는 `certmanager_*` 메트릭을 읽어 발화할 수 없었다(cert-manager 차트의 `servicemonitor.enabled` 기본값이 false이며, 라이브 `up{job=~".*cert-manager.*"}`와 `count(certmanager_certificate_expiration_timestamp_seconds)`가 비어 있었다). `cert-manager.yaml`이 `release=prometheus-stack` 라벨과 `honorLabels: true`(인증서의 `namespace` 라벨이 `platform-system`으로 덮이지 않게)의 ServiceMonitor를 켜고, 알림은 `CertificateExpiry30d`(info) / `14d`(warning) / `7d`(warning) / `1d`(critical)로 바뀌어 범위가 나뉘므로 인증서 하나는 현재 단계만 발화한다(만료된 인증서는 1d에 남는다). 시계열이 사라지면 `CertManagerMetricsAbsent`가 발화하고, `CertificateNotReady`와 모든 단계가 새 `docs/runbooks/cluster-pki-expiry.md`로 연결된다(R468 baseline 2건 감소: #120 반영 후 23 -> 21). leaf 인증서는 만료 30일 전에 갱신되므로(루트 CA `narwhal-root-ca`만 87600h/8760h) 30일 단계는 갱신 실패 신호다. 새 그룹 `control-plane-certs`는 kubelet 클라이언트/서버 TTL 게이지에 30일/14일 단계를 더하고 7일부터는 기존 kube-prometheus-stack 규칙에 넘긴다. API server 클라이언트 인증서 히스토그램(버킷 7일/30일/90일)과 API server 서빙, etcd, front-proxy, CA 인증서는 쓸 만한 메트릭이 없어 공백으로 기록하고 런북의 `kubeadm certs check-expiration`으로 대신한다. R472는 이름, 정확한 expr, severity, for, 런북 링크, ServiceMonitor를 고정하고 promtool 20건을 실행하며 변이 41건을 각자의 사유로 거부한다. 라이브 수집은 ArgoCD sync 전까지 미검증이다.
- **CoreDNS SLI alert 추가: SERVFAIL 비율, p99 지연, 전체 upstream 장애 (#120, R470, D-120-COREDNS-SLI, D-120-RUNBOOK):** `prometheus-alerts.yaml`에 PrometheusRule 그룹 `coredns-slo`를 추가했다. `CoreDNSServFailRatioHigh`는 `coredns_dns_responses_total` 중 SERVFAIL 비율이 10분간 5%를 넘으면 warning이다(NXDOMAIN은 ndots 때문에 정상 트래픽의 절반 가까이(약 45%, 2026-12-08 측정)라 제외). `CoreDNSRequestLatencyP99High`는 replica 합산 p99가 10분간 0.256(히스토그램 bucket 경계값)을 넘으면 warning이며 pod 하나만 느린 경우는 희석될 수 있다. `CoreDNSForwardUpstreamsDown`은 `increase(coredns_forward_healthcheck_broken_total[10m]) > 0`이고 warning이며(D-120-FORWARD-WARN: counter에 label이 없어 hairpin 존 dnsmasq와 `.:53` upstream forward 블록이 공유하고 `failfast_all_unhealthy_upstreams`가 없으면 쿼리가 계속 흐르므로 2026-12-07 23:21 UTC에 SERVFAIL 증가 없이 두 pod에서 올랐다. runbook이 `to` label로 실패 upstream을 가리고 `CoreDNSServFailRatioHigh`와 함께 영향을 판단한다), 이벤트 counter라 `for`를 두지 않고 pod 재시작 reset은 `increase()`가 흡수한다. 비율/지연 alert는 요청률이 0.1 req/s를 넘을 때만 평가한다(라이브 요청률 약 3 req/s). 세 alert와 `CoreDNSDown`은 `docs/common/troubleshooting.md`의 새 `### CoreDNS SLI alert 대응` 섹션을 runbook_url로 가리키며(`CoreDNSDown`은 annotation만 추가), R468 BASELINE이 24에서 23으로 줄고 `MAX_BASELINE`은 23이다. `scripts/test/lib/check-coredns-slo-alerts.py`(R470, mutation 32개)가 그룹, 이름, 정확한 expr, for, severity, runbook, 등록을 고정하고 존재하지 않는 `coredns_forward_responses_total`/`coredns_forward_requests_total` 사용을 거부하며, promtool이 있으면 케이스 17개(5%와 256ms 경계, `for` pending, p99와 p50 구분, counter reset과 delta 구분 포함)를 실행한다(CI에는 없음). 5%와 256ms는 레포 근거가 없는 초기값이다(정상 값: SERVFAIL 거의 0, p99 약 0.4ms). 세 expr은 라이브 Prometheus에서 읽기 전용으로 구문과 미발화만 확인했고 장애를 주입하지 않았으므로 대응 절차는 라이브 검증 전이다. upstream별 `coredns_proxy_healthcheck_failures_total`은 플래핑 노이즈로 범위 밖이다. Refs #120, 이슈는 열린 채 유지.
- **정적 containerd 런타임 baseline 추가 (#70, R469, D-70-RUNTIME-BASELINE, D-70-SECCOMP-RATCHET):** `scripts/test/lib/check-containerd-runtime-baseline.py`가 `02-containerd.sh`의 sed와 python 패치를 1.x/2.x config fixture에 실제로 실행해 runc options 테이블의 `SystemdCgroup = true`, 단일 `/etc/containerd/certs.d` `config_path`(콜론 형식 정규화), kubelet `cgroupDriver: systemd`, airgap 번들과 major.minor가 같은 pause 태그, 비어 있는 `CONTAINERD_VERSION` 기본값(1.7 pin 금지)을 요구하고, 1.7 pin을 주장하던 `VERSIONS.md`와 호환 매트릭스 행을 실제 동작으로 고쳤다. 열린 gap(kubelet `seccompDefault` 없음, `sandbox_image`는 1.x 키라 containerd 2.x에서는 sed가 no-op)은 `KNOWN_GAPS`로 고정돼 해소되면 삭제해야 한다. 정적 검사일 뿐이며 fixture는 containerd 문서 기준이고 실제 바이너리 출력이 아니다. 노드 설정은 바꾸지 않았고 runc pin과 CVE 하한은 정책 결정이 필요하다. 문서는 `docs/common/container-runtime-baseline.md`. Refs #70.
- **호환 매트릭스에 컴포넌트별 지원 상태와 EOL 데이터 추가 (#26, R238, D-26-SUPPORT-POLICY, D-26-DECLARED-STATUS):** `compatibility-matrix.json`(`schemaVersion` 2, #47 분석기와 `upgrade-bundle-check.py`는 이 값을 읽지 않음)에 `supportPolicy`가 추가된다. Kubernetes, Istio, Cilium, csi-driver-nfs의 각 minor에 선언 상태(`supported`/`maintenance`/`deprecated`/`unsupported`/`unknown`), 공식 출처가 게시한 경우에만 채운 EOL 날짜(없으면 `null`), 권고(`stay`, `upgrade-to:<minor>`, `no-upstream-policy`)가 있고 컴포넌트별 출처 URL과 `checkedAt`을 갖는다. 같은 값이 `compatibility-matrix.md`의 새 EOL/EOS 표에 있다. R238은 `asOf`와의 모순(pin이 unsupported이거나 정책에 없음, EOL이 지났는데 supported, EOL 전 unsupported인데 사유 없음, source/checkedAt 누락, 정책에 없는 `supportedRows`의 Kubernetes minor와 컴포넌트 min/max 경계 minor, 컴포넌트 pin이 Kubernetes 행 범위 밖, 정책에 없거나 supported/maintenance가 아니거나 같거나 낮은 minor인 `upgrade-to` 대상, JSON/마크다운 불일치)을 FAIL로 하고, pin의 EOL이 `--now` 기준 30일 이내이거나(EOL 당일 포함, 이후는 passed) `checkedAt`이 90일을 넘었거나 supported인데 EOL 날짜가 없거나 pin의 status가 unknown이거나 supported인데 `maintenanceFrom`에 도달했거나 pin의 `upgrade-to` 대상이 Kubernetes 행 범위 밖이면 WARN(rc 0)만 내므로 CI가 날짜만으로 깨지지 않는다. Kubernetes 1.33/1.34는 R467이 바뀌지 않도록 `supportedRows`에 두고 `unsupported`로 표기한다. 현재 경고: Istio 1.30(pin 1.30.1)은 2026-12-16 EOL 예정이고 기록된 권고는 `upgrade-to:1.31`이며 기록만 한다(업그레이드는 별도 작업이고 air-gap 미러가 먼저 필요). Cilium은 minor별 EOL 날짜가 없고 csi-driver-nfs는 지원 정책이 없어 `null`/`unknown`이다. `--mutation-verify`는 변이 전에 temp 사본이 깨끗한지 확인하고 정책 변이 23건(EOL/EOS 표, 그리고 EOL=`asOf` 경계, 없음/unsupported/낮은 minor인 upgrade 대상, `http://` 출처, 정책에 없는 `supportedRows` minor 포함), WARN 경로 10건과 WARN이 없어야 하는 윈도 밖 검사 4건과 행 max 경계 검사 1건(EOL 정확히 30일 전, EOL 이후, EOL null, pin 상태 unknown, 권고가 `supportedRows` 범위 밖, supported인데 `maintenanceFrom` 도달, stale `checkedAt`), 거부 사유까지 확인하는 main 입력 변이 2건을 추가한다. 모든 변이는 아무것도 바꾸지 못하면 실패한다. Refs #26(이슈는 열려 있음).
- **기계 판독형 리포트 ConfigMap을 기록하는 게이트형 Kubernetes 업그레이드 스크립트 추가 (#977, R471/R471b, D-K8SUP-NOCONTROLLER/ONE-MINOR/COOLING/IMAGES/REPORT/DEPRECATED/SINGLE/KUBE-BENCH/ROLLBACK):** `docs/vagrant/operations.md`의 수동 kubeadm 명령 블록을 `scripts/ops/upgrade-k8s.sh`(`scripts/ops/lib/k8s-upgrade-lib.sh`, `scripts/ops/lib/k8s-upgrade-verify.sh`, `scripts/ops/lib/k8s-upgrade-node.sh`, 표준 라이브러리 `scripts/ops/lib/k8s-upgrade.py` + `scripts/ops/lib/k8s-upgrade-state.py`, macOS `/bin/bash` 3.2 호환) 호출로 교체하고(OIDC 영속성 근거 유지), `docs/common/k8s-upgrade.md`(런북·리포트 스키마)와 `docs/common/upgrade-orchestration.md` Wave 0 포인터를 추가했다. 기본 `--preflight`는 읽기 전용(`/etc/apt/sources.list.d/` 미수정, 이미지 pull 금지)이며 fail-closed(`yq`/`python3`/`kubectl` 사전 필수, `--target`/노드명 엄격 검증, 원격 인자 `printf '%q'` 이스케이프) 12개 게이트(같은 마이너 패치 또는 정확히 `+1` 마이너, CLI 노드 전체 포함 + kubelet skew 및 taint 반영 `schedulableCount`, `compatibility-matrix.json`, 7일 릴리스 쿨링 `--release-date`/`--skip-cooling`, `kubectl get --raw /metrics`의 `apiserver_requested_deprecated_apis`, `pkgs.k8s.io` 또는 `AIRGAP=1` 번들 APT 가용성, `kubeadm config images list` stderr 분리 및 이미지 참조 정규식 필터 + `crictl inspecti`/미러·레지스트리 HTTP HEAD 이미지 가용성, `kubeadm-config` `v1beta4`/`v1beta3` `oidc-*` 7개 + 모든 컨트롤 플레인 `oidc-ca.crt`, `control-plane-flags.py`/`apiserver-admission.py` 하드닝 플래그 영속성, etcd 스냅샷 여유 공간, Velero `InProgress` 정체 없음, 단일 컨트롤 플레인 `--accept-downtime`) 중 하나라도 FAIL이면 `--apply`를 거부한다. `--apply`는 `mkdir` 기반 `state.json.lock`을 획득하고 체크포인트(etcd 스냅샷, 노드별 매니페스트·패치 원문/`.absent`·kubelet `config.yaml`/`instance-config.yaml`·APT 소스/키링·`kubeadm-config`·패키지 버전) 후 노드별 taint 반영 drain 가능 여부를 판단(`--request-timeout=15s` 없이 `--timeout`으로 drain, 다른 스케줄 가능 노드가 0대면 사유 출력 후 생략)하고 `kubeadm config images pull` 및 `--patches /etc/kubernetes/patches` 전달 후 첫 마스터 → 나머지 마스터(매니페스트 변경 시 PID 변경 확인 후 `/readyz`) → 워커 순으로 진행하며, 클러스터별 키가 분리된 노드 서브스텝(`drain`/`packages`/`kubeadm`/`kubelet`/`uncordon`/`ready`) 상태로 `--resume`(라이브 dpkg 버전·`serverVersion >= target`·CP `kube-apiserver` 이미지 태그 확인 시에만 건너뜀)을 지원하고, 첫 실패 또는 `INT`/`TERM` 시 롤백(비기본 `NARWHAL_UPGRADE_BACKUP_BASE` 포함)·uncordon 명령을 출력한 뒤 사후 `--verify`(`post_kubelet_skew`, `post_server_version`, OIDC 매니페스트, `kubeadm-config`, 미러 파드 수 + 이미지 태그 `== target`, 노드 버전, `verify-cluster.sh`, 선택 `--with-kube-bench` `ttlSecondsAfterFinished` 설정 및 타임아웃 시 `--cascade=background` 삭제, 선택 `--with-conformance`)를 실행한다. `--rollback BACKUP_DIR`은 클러스터 재개 상태를 무효화하고 매니페스트(etcd 마이너 불일치 또는 digest-only 등 판별 불가 시 `etcd.yaml` 복원 거부), 패치(원문/`.absent`), kubelet `config.yaml`/`instance-config.yaml`, APT 소스/키링 복원 후 `apt-get update` 및 이전 패키지 복원, API `/readyz` 대기(`--timeout`, 타임아웃 시 멱등 재실행 안내) 후 `kubeadm-config`를 되돌리고 파괴적인 `etcdutl snapshot restore`는 `etcd.yaml`에서 추출한 플래그와 번호 매김으로 명령만 출력하며(스냅샷 경로는 파일이 있는 노드에서만 출력, 자동 실행 금지; CoreDNS/`kube-proxy`/`kubelet-config` ConfigMap은 자동 롤백하지 않음). 모든 단계는 실제 종료 코드를 가리지 않고 `kube-system/narwhal-k8s-upgrade-report`(`narwhal.io/upgrade-report=kubernetes`, `report.json`, `schemaVersion: "1"`, `<= 512 KiB`, `lastPreflight`/`lastApply`/`lastVerify`/`lastRollback` 보존, resourceVersion 고정)에 결과를 기록해 포털(#978)이 읽기 전용으로 소비할 수 있게 한다. R471(정적 68 + 동작 16 = 84건 변이)과 R471b(스텁 CLI 21개 스위트 동작 하네스)로 오프라인 검증했다. 최종 리뷰 수정: 끝나지 않은 체크포인트 실행 위에서 `--resume` 없는 `--apply`는 거부(`D-K8SUP-FINISHED`), 변경성 노드 동작은 ssh와 분리된 노드 `flock` 아래 실행(`D-K8SUP-LOCK`), 사전 점검은 혼합 버전·`dpkg --audit`·hardening 유닛·`/var/lib/etcd` 여유 공간도 게이트, 롤백은 상태를 마지막에 갱신하고 건드린 모든 노드의 힌트를 출력한다. 이 스크립트의 라이브 실행은 위의 Kubernetes 업그레이드 항목 두 개(v1.36.8, v1.38.0)에 기록되어 있다. Refs #977.
- **모든 Prometheus alert가 실제 runbook 섹션을 가리키는지 검사 (#65, R468, D-65-RUNBOOK-LINT, D-65-RATCHET):** `scripts/test/lib/check-alert-runbook-links.py`는 `prometheus-alerts.yaml`의 각 alert가 `https://github.com/dasomel/narwhal/blob/main/<경로>#<앵커>` 형식의 `runbook_url`을 갖고, 그 파일이 존재하며 앵커가 해당 파일 제목의 GitHub slug인지 요구한다(mutation 36건, 경로 대소문자·정규화, 펜스·주석·setext 제목 포함). runbook이 아직 없는 alert(39개 중 24개)는 줄어들기만 하는 baseline에 고정한다. runbook 없는 새 alert는 실패하고, 이미 올바른 링크를 가진 baseline alert는 stale로 실패한다. `AuditLogBodyDropped`와 `AuditLogIngestStalled`는 `unified-observability-contract.md`에 새로 쓴 대응 섹션을 가리키고, `CNPGInstanceNotReady`와 `IstioWaypointCertExpiringSoon`은 operations.md 14절 링크를 `runbook_url`로 올렸다(annotation만 변경, expr/`for`/labels 불변). 한계: github.com 링크는 air-gap 클러스터 안에서 열리지 않고, kube-prometheus-stack 업스트림 rule은 범위 밖이다. Refs #65.
- **정적 업그레이드 영향도 분석 추가 (#47, R467, D-47-LOCATION, D-47-NO-NEW-META, D-47-GRADE, D-47-VERSION-DELTA):** `scripts/airgap/lib/analyze-upgrade-impact.py`가 후보(component, current, target과 선택 항목인 breaking change, API 변경, storage migration, rollback을 담은 `schemas/upgrade-candidate-1.0.schema.json` 파일)를 받아 결정적인 JSON/Markdown evidence를 만든다. 전이 의존 그래프와 위상 순서, 영향받는 컴포넌트·namespace(bootstrap 컴포넌트는 `unknown`), 호환 매트릭스 상태, R463 HA 분류, disruption 등급, 선행조건, rollback, 그리고 분리된 `upgradable`/`safe_to_upgrade` 판정을 담는다. 메타데이터가 없으면 safe가 아니라 `unknown`이고, 다운그레이드·동일 버전은 업그레이드가 아니고 해석 불가 버전은 safe가 아니라 `unknown`이며, minor 건너뛰기·major 변경·pre-release 목표는 최소 medium이다. `upgrade-waves.json`과 매트릭스만 읽고 새 메타 파일은 만들지 않는다. R467은 변형한 그래프/후보에 도구를 실행(52건 거부, 정상 변형 11건 수락)하고 istiod(low, safe)와 openbao(high) golden을 확인한다. 정적 desired-state 분석일 뿐 Helm/CRD diff, 번들 연계, 라이브 상태는 범위 밖이다. Refs #47(이슈는 열려 있음).
- **T2 컴포넌트 하네스에 CNPG render 어댑터 추가 (#50, R464-R466, D-50-T2-CNPG):** `scripts/test/t2-component.sh cnpg --mode render`(`scripts/test/t2/cnpg.sh`)가 Helm 없이 `yq`만으로 `narwhal-db` Cluster 매니페스트를 오프라인 검증한다. `postgresql.cnpg.io/v1` Cluster 1개, `failure-injection-catalog.md`의 `cnpg-primary-kill` 행(정확히 1개의 올바른 형식, 누락/중복/형식 오류는 실패)과 일치하는 `database/narwhal-db`, `instances: 2`, `bootstrap.initdb` database/owner `narwhal`(D-CNPG-APPDB), requests `250m`/`512Mi`와 memory limit `1Gi`, `enablePodMonitor`, Velero `pgdata` exclude annotation, 그리고 `tests/chaos/experiments/cnpg-primary-kill.yaml`의 `database` namespace와 `cnpg.io/instanceRole: primary` selector를 확인한다(이 라벨은 operator가 런타임에 붙이므로 Chaos YAML에서만 확인). keycloak과 달리 `--template`은 매니페스트 파일(기본 `gitops/resources/narwhal-db.yaml`)을 받는다. `--mode runtime`과 `all`은 미구현으로 exit 2다. R464는 정상 실행, R465(CPU request 삭제)와 R466(`initdb.database`를 `authentik`으로 되돌린 D-CNPG-APPDB 사고)은 temp copy를 변형해 FAIL해야 통과한다. 정적 desired-state 검사일 뿐 CNPG operator, PostgreSQL, failover, Chaos Mesh 실행은 증명하지 않는다. Refs #50(이슈는 열려 있음).
- **cert-manager 외 컴포넌트로 정적 업그레이드 HA 사전검증 일반화 (#46, R463, D-46-HA-PREFLIGHT):** `upgrade-waves.json`에 `ha_preflight`를 추가하고 `check-upgrade-ha-preflight.py`가 cert-manager(controller, webhook, cainjector)와 istiod에 replicas 2 이상, 워크로드를 선택하고(백분율은 Kubernetes처럼 올림) 중단 1건을 허용하면서 파드 1개 이상을 보호하는 PodDisruptionBudget, 워크로드를 실제로 선택하는 hostname 분산 또는 anti-affinity, 진행 가능한 RollingUpdate(Recreate 거부, istiod `rollingMaxSurge` 등 워크로드별 키 경로), 불리언 HPA 플래그와 최소 2를 강제한다(istiod 차트는 `pilot.*`를 최상위 값 위에 병합하므로 이 overlay도 판정). cert-manager(R79/R80 pilot)와 istiod(R463 첫 enforced)는 검사기에 선언이 고정되어 allowlist로 옮기거나 모델 선언을 약화할 수 없다. rolling/ha-failover 21개 중 나머지 19개는 사유가 있는 allowlist에 있어야 한다(openbao와 cilium은 `ha-failover`를 선언하지만 HA 소스가 없어 후속으로 기록). 배포 값은 바꾸지 않았고 변이 130개를 거부하고 유효 변형 12개를 수용한다. 라벨과 키 경로는 차트가 아니라 모델의 선언이다. 라이브 헬스 게이트와 롤링 실행은 범위 밖이다.
- **upgrade-bundle과 SBOM 상관관계 스키마 검사를 stdlib 검증기로 실행 (#953, D26):** `verify-upgrade-bundle.py`와 `correlate-sbom-vulnerabilities.py`는 더 이상 `jsonschema`를 import하지 않는다. 패키지가 없으면 최상위 `required`와 `schema_version`만 보는 대체 검사로 떨어져, 패키지 없는 호스트는 잘못된 중첩 필드를 통과시켰다. 두 스크립트는 이제 `scripts/airgap/lib/mini_jsonschema.py`를 쓰며, 이 모듈에 `format: date-time`(오프셋이 있는 엄격한 RFC 3339, `T`/`Z` 대소문자 무관, 다른 `format` 값은 미지원 키워드로 게이트 실패)이 추가되어 `created_at`과 `generated_at`을 모든 호스트에서 검사한다. 지원 범위를 벗어난 스키마는 `Schema unusable`로 보고하고 종료 코드 1이다. 테스트는 두 스크립트를 `python -S`로 실행하며 변경을 되돌리면 실패한다. `jsonschema` 4.25.1과의 6000건 비교에서 차이는 `date-time` 값뿐이었다(여기서 더 엄격). `verify-upgrade-bundle.py`는 이미 `created_at`의 시간대 오프셋을 요구했으므로, 새로 달라진 동작은 RFC 3339 형식이 아닌 `generated_at`을 가진 상관관계 보고서가 모든 호스트에서 거부된다는 점이다.
- **지원하지 않는 호스트 OS에서 즉시 실패 (#959, R462, D-959-OS-GUARD):** 프로비저닝은 apt/.deb 전용인데 OS를 확인하지 않아, Rocky/RHEL/Debian 호스트에서는 시작한 뒤 중간에 관련 없어 보이는 오류로 실패했다. `scripts/common/lib.sh`에 지원 OS 정의(`ID=ubuntu`, `VERSION_ID` 24.04 또는 26.04) 한 곳과 `require_supported_os`를 두고, `01-prerequisites.sh`, `02-containerd.sh`, `03-k8s-install.sh`, `01-nfs-server.sh`, `10-dnsmasq.sh`가 호스트를 바꾸기 전에 호출한다. Kakao 경로는 이 스크립트들보다 먼저 ssh로 노드를 바꾸므로, `preflight_supported_os`(`scripts/cloud/lib-ssh.sh`)가 같은 `lib.sh` 정의를 모든 노드에 보내 먼저 검사하고 하나라도 실패하면 어느 노드도 바꾸지 않는다. `stage-kakao-nodes.sh`, `configure-node-proxy.sh`, `provision-kakao.sh`가 첫 노드 변경 전에 호출한다. 비지원 OS는 감지한 `ID`/`VERSION_ID`와 지원 목록을 출력하고 non-zero로 종료하며, `NARWHAL_ALLOW_UNSUPPORTED_OS=1`이면 큰 경고 후 계속하며 이 값은 이제 노드로 전달된다(Vagrantfile provisioner env, `provision-kakao.sh` `node_env`). `NARWHAL_OS_RELEASE_FILE` 시험용 우회는 stderr에 경고하고, 호출자가 export한 `ID`/`VERSION_ID`가 검사에 새지 않는다. `up.sh`와 에어갭 번들 빌드는 가드 대상이 아니고, apt를 쓰지 않는 노드 스크립트(`00-kube-vip.sh`, `06-boot-heal-install.sh`, `02-join-*`, `10-worker-dns.sh`, `06-configure-mirrors.sh`)는 `01-prerequisites.sh`가 먼저 실행된다는 순서에 기댄다. R462(`check-supported-os-guard.py`, 변이 48개)가 호출 순서(가드 앞에는 set/source/변수대입만 허용), Kakao 사전점검 순서, 우회 변수 전달을 고정하고, 새 apt 스크립트는 가드 또는 사유가 있는 허용 목록 등록을 요구하며, 가짜 `os-release`로 실제 bash에서 가드를 실행한다. 미검증: 실제 노드 실행. 다중 OS 지원은 계속 범위 밖(#299).
- **#53 SBOM 게이트 후속 정리: vendored 차트 파서 경계 사례와 기록된 예외 검증 (#953, R459, D22):** `vendored_charts()`는 first-party를 경로(`gitops/charts/<name>`)로 판정하고, first-party 차트도 `requirements.yaml`, 미선언 의존성, `charts/*.tgz` 검사를 같게 통과시키며(결과에서는 자기 name/version만 제외), 선언 이름 접두사 매칭 대신 모든 `charts/*.tgz`를 거부한다. `verify-sbom-evidence.py --bundle`은 `provenance.unused_package_exceptions`가 재계산 목록과 같아야 통과하고 evidence 스키마가 이 필드를 선언하며, `check-license-policy.py`는 `name@version`이 아닌 `package` 예외를 거부한다. 각 수정은 되돌리면 실패하는 negative 테스트를 가진다. 범위 밖(변경 없음): 번들 역방향 검사, promote 시점 검증, 오프라인 정책 스키마 검증, SBOM 서명, 실제 Linux 번들 실행.
- **#953에서 넘어온 세 항목 정리: SBOM -> 번들 검사, 오프라인 스키마 검증, promote 근거 (#953, R459, D23-D25):** `verify-sbom-evidence.py --bundle`은 이제 대응하는 파일(`charts/*.tgz`, `apt/*.deb`, `bin/`, `manifests/`)이나 `manifest.txt` 이미지가 없는 SBOM 컴포넌트와, 번들 SBOM에 나올 수 없는 purl 종류도 실패시킨다(D23). 새 stdlib 모듈 `scripts/airgap/lib/mini_jsonschema.py`가 라이선스 정책(`load_policy`, `schemas/license-policy-1.0.schema.json`)과 SBOM evidence를 `jsonschema` 설치 여부와 무관하게 똑같이 검증하며, 구현하지 않은 스키마 키워드는 게이트를 실패시키고 `allowed`와 `forbidden`에 같은 라이선스가 있으면 거부한다(D25). `promote-upgrade-bundle.sh`는 의도적으로 `--bundle` 없이 둔다: `staged/`에는 manifest, SBOM, evidence만 있고 아티팩트가 없어서 아티팩트 대조는 `09-verify-bundle-completeness.sh`에 남는다(D24, 문서화만, 코드 변경 없음). R459 변이 14개(기존 12개). 범위 밖 유지: SBOM 서명, 실제 Linux 번들 실행, staged SBOM과 번들 트리의 결합.
- **kong과 valkey를 패치 태그 + digest로 고정해 주간 digest-drift 게이트가 업스트림 재빌드로 실패하지 않도록 함 (#955, R461, D-955-PIN):** `image-digest-drift`가 11-23, 11-30, 12-07에 실패했다. `kong:3.9`와 `docker.io/valkey/valkey:8-alpine`은 floating 태그라 digest만 갱신(#775, #682)해도 다시 움직였다. `crane`으로 실측한 결과 패치 태그도 재빌드된다(`kong:3.9.5` e9b87ddd... 2026-11-20 생성이 68befe56... 2026-12-02 생성으로, `valkey:8.1.12-alpine` 9971099a... 2026-11-18 생성이 c3b7a10e... 2026-12-04 생성으로 바뀜, 업스트림 버전은 동일). 패치 태그만으로는 부족하다. Kubernetes Dashboard의 Kong(`kong.image.tag: 3.9.5@sha256:...` + `effectiveSemver`), 포털 Valkey, `argocd-redis`, OpenBao 스냅샷 Job, `images.txt`가 모두 `<패치 태그>@<index digest>`를 고정하고, `image-digests.tsv`는 동결된 `manifest-pin` 행을 가지며, `refresh-image-digests.sh`는 이를 `portal-pin`처럼 취급한다(존재 확인, 태그 이동은 로컬에서는 INFO, Actions에서는 `::warning::`이므로 업스트림 보안 재빌드는 자동 반영되지 않고 경고를 확인한 뒤 의도적으로 bump한다). 새 `R461`은 사유가 있는 허용 목록 밖의 floating 태그와 매니페스트·`images.txt`·표 사이의 불일치를 거부하고 가짜 `crane`으로 refresh 스크립트를 오프라인 실행해 동결 동작을 검증한다(변이 24건). 롤아웃 전에 두 digest를 bastion 미러에 먼저 올려야 한다(#468). 2026-12-20 로컬 클러스터에서 관측: kong과 valkey 이미지가 `scripts/airgap/lib/image-digests.tsv`와 일치한다(kong `3.9.5@sha256:68befe56...`, valkey `9.2.2-alpine@sha256:ae04a502...`; valkey는 위에 적은 8.x 태그가 아니라 현재 9.2.2-alpine이다).
- **CI의 shellcheck를 검증된 릴리스 바이너리로 고정 (#164, R460, D-SHELLCHECK-PIN):** `lint.yml`은 버전 미고정 `apt-get install`로 shellcheck를 설치해 APT 서명만 신뢰했다. 이제 고정된 `v0.11.0` linux.x86_64 릴리스 tarball을 파일로 내려받아 `sha256sum -c`로 sha256을 검증한 뒤에만 추출하며, yq·kubeconform 설치와 같은 형태다. v0.12.0(2026-12-03 게시, 7일 쿨링 창 안)이 아니라 v0.11.0을 택했다. v0.11.0은 `scripts/**/*.sh`에 `--severity=warning` 경고가 없어(macOS에서 확인) 스크립트는 바꾸지 않았다. `scripts/test/lib/check-ci-shellcheck-pin.py`(R460, 변이 19개)는 워크플로의 apt/aptitude/dpkg -i/snap 설치(`APT_ALLOWLIST`는 비어 있고 사유 필수), `/usr/bin/shellcheck` 사용, 또는 고정 설치 단계(순서: 다운로드, 같은 파일 검증(실패 무시 금지), 추출, 이후 `shellcheck --version`이 고정 버전과 일치)가 없는 shellcheck job을 실패시킨다. 버전을 올릴 때 `SHELLCHECK_VERSION`과 `SHELLCHECK_SHA256`을 함께 바꾼다. 미검증: 실제 GitHub 러너 실행.
- **감사 증거를 Loki에 보존하고 감사 파이프라인 유실을 알림 (#357, R458, D-357-LOKI-RETENTION, D-357-AUDIT-ALERTS):** Loki에는 보존 설정이 없어 아무것도 삭제되지 않았다. `loki.yaml`과 `08-2-monitoring.sh` 부트스트랩 values(기간 동일)가 컴팩터(`retention_enabled`, `delete_request_store`는 GitOps `s3`, 부트스트랩 PVC 릴리스 `filesystem`)를 켜고, 전체 `retention_period`는 720h(30일; 저장소에 로그 보존 정책이 명시되어 있지 않아 owner 결정 전까지의 기본값), `{job="kube-apiserver-audit"}`만 `retention_stream`으로 2160h(90일) 보존한다. **첫 동기화 때 동작 변경:** 컴팩터가 `retention_delete_delay`(기본 2h) 뒤 30일(감사는 90일)보다 오래된 모든 청크를 삭제하므로 그 기간을 넘긴 기존 로그 데이터는 사라진다. 감사 용량 추정(측정값 아님): 필터 후 컨트롤 플레인 노드당 15분 약 5000줄, 줄당 0.5-1KB, 압축 후 약 50-100MB/일이라 90일에 노드당 약 5-9GB이며, SeaweedFS는 쿼터 없이 호스트 `/ssd/object_store`에 쓰므로 상한은 호스트 SSD다. Prometheus는 alloy-logs를 전혀 수집하지 않아(`loki_process_*`, `loki_source_file_*` 시리즈 없음) k8s-monitoring `extraObjects`에 PodMonitor `alloy-logs`를 추가했다(GitOps와 부트스트랩 동일, 기존 NetworkPolicy가 이미 Prometheus의 :12345를 허용, 감사 컴포넌트 시리즈 두 개만 유지). `prometheus-alerts.yaml`의 새 그룹 `audit-evidence`: `AuditLogBodyDropped`(warning, `loki_process_dropped_lines_total{reason="audit_body"}` 증가 = 감사 정책이 Metadata보다 올라가 증거가 삭제됨)와 `AuditLogIngestStalled`(critical, 5분, 15분간 감사 파일에서 읽은 줄이 없거나 시리즈 부재). Alloy에는 `drop_malformed` 카운터가 없어 `AuditLogMalformedDropped`는 만들지 않았다. R458(`check-audit-retention-alerts.py`, 변이 37개, promtool이 있으면 동작 사례 포함)이 보존 설정, 알림 식, PodMonitor를 고정한다. 리뷰 후속(D-357-LOKI-MARKERS): GitOps 컴팩터는 삭제 마커를 emptyDir(`/var/loki/compactor`)에 두므로 2시간 삭제 지연 안에 재시작하면 마커를 잃는다. GitOps에 `compactor.deletion_marker_object_store_prefix: __markers__/`를 설정했고(Loki 3.7.3에서 유효, R458 고정), 부트스트랩 PVC 릴리스는 마커가 영속 디스크에 남아 필요 없다. `AuditLogIngestStalled`는 감사 파일에서 읽은 줄만 보며 Loki 수집 여부는 확인하지 않는다(문구에 명시). 미해결: `loki.write` push 실패 알림 없음, 다중 컨트롤 플레인에서 `absent()`는 모든 시리즈가 사라질 때만 발화하므로 노드 한 대의 시리즈 부재는 알림이 없다. **롤아웃 순서:** 규칙(`prometheus-alerts.yaml`)과 PodMonitor(k8s-monitoring)는 서로 다른 ArgoCD 앱이 동기화하므로 Prometheus가 alloy-logs를 처음 수집하기 전까지 `absent()` 때문에 `AuditLogIngestStalled`가 잠깐 발화할 수 있다. k8s-monitoring을 먼저 동기화하거나 짧은 알림을 예상한다. **Loki 동기화 후** 30일보다 오래된 데이터가 생기면 30일 이전 범위에서 `{job="kube-apiserver-audit"}`를 조회해 다른 스트림은 사라지고 감사 스트림만 90일 보존되는지 확인한다. 2026-12-20 로컬 클러스터에서 관측: 설정이 라이브로 적용돼 있다(설정만 확인했고 수집량은 측정하지 않았다): Loki 보존은 720h이고 `kube-apiserver-audit` 스트림은 2160h이며 PrometheusRule `AuditLogBodyDropped`와 `AuditLogIngestStalled`가 존재한다. 실제 삭제를 수행하는 컴팩터 실행과 알림 발화는 검증되지 않았다.
- **측정된 kube-system lease 하트비트 작성자 두 개를 허용 목록에 추가 (#357, R457, D-357-AUDIT-INGEST):** #949 롤아웃(2026-12-06 09:27Z) 후 첫 15분 Loki 읽기 전용 측정에서 5000줄 샘플당 lease 줄이 2069에서 567로 줄었고, 남은 567줄은 모두 기존 와일드카드가 가려 두었던 kube-system 서비스어카운트 두 개였다: `system:serviceaccount:kube-system:csi-nfs-controller-sa`(309줄, `kube-system`의 `update`, lease `nfs-csi-k8s-io`, `external-resizer-nfs-csi-k8s-io`, `external-snapshotter-leader-nfs-csi-k8s-io`)와 `system:serviceaccount:kube-system:cilium-operator`(258줄, `kube-system`의 `update`, lease `cilium-operator-resource-lock`). 두 (네임스페이스, 사용자명) 쌍을 `k8s-monitoring.yaml`과 `08-2-monitoring.sh`의 update 전용 허용 목록에 정확한 이름으로 추가했다(두 블록 동일, 와일드카드 없음). R457(변이 55개, 기존 54개)이 두 항목을 고정하며 하나를 `kube-system` 와일드카드로 바꾸는 변이를 추가했다. 다른 kube-system 서비스어카운트와 update 이외의 verb는 계속 기록된다. 2026-12-20 로컬 클러스터에서 관측: 이 허용 목록을 포함한 Alloy 감사 파이프라인이 존재한다(설정만 확인했고 수집량은 측정하지 않았다).
- **감사 스트림에서 허용 목록의 lease 하트비트만 삭제하고 나머지 lease 쓰기는 모두 기록 (#357, R457, D-357-AUDIT-INGEST):** `audit_lease_noise` 삭제는 이제 `verb = update`이고 `resource = leases`이며 (네임스페이스, 사용자명) 쌍이 허용 목록과 정확히 일치할 때만 적용된다. 결합 source `audit_verb,audit_resource,audit_ns,audit_user` 위의 단일 `stage.drop`과 앵커 RE2 대안 목록(`^update;leases;(?:...)$`)을 쓴다. 기존 `serviceaccount:kube-system:.+` 와일드카드는 제거했다(탈취된 kube-system 서비스어카운트가 기록 없이 lease를 변조할 수 있었다). kube-system 서비스어카운트는 이 시점 목록에 없었다(위 항목에서 측정 후 `cilium-operator`, `csi-nfs-controller-sa`를 정확한 이름으로 추가). 기존 와일드카드가 그 줄을 Loki 전에 버렸으므로 시간당 측정으로는 확인할 수 없었다. `cilium-operator`(lease `cilium-operator-resource-lock`) 같은 계정은 이제 기록되며 롤아웃 후 측정한다. 허용 목록: `kube-node-lease`의 `system:node:*`, `kube-system`의 `kube-controller-manager`, `kube-scheduler`, `system:apiserver`, `platform-system`의 Kyverno admission/reports/cleanup/background 컨트롤러, `cnpg-cloudnative-pg`, `kubelet-csr-approver`, `apisix-ingress-controller`, `kube-system`에 쓰는 `cert-manager`, `cert-manager-cainjector`(platform-system 서비스어카운트), `monitoring`의 `k8s-monitoring-alloy-operator`, `chaos-testing`의 `chaos-controller-manager`, `istio-system`의 `istiod`. kube-vip은 `kube-system/plndr-cp-lock`을 `kubernetes-admin`으로 갱신하므로 두 번째 stage가 `objectRef.name`(`audit_name`)까지 고정하며, 다른 lease에 대한 `kubernetes-admin` 쓰기는 기록에 남는다. 항상 기록되는 것: create, delete, patch, 모든 사람(`admin.conf`로 `kube-system/plndr-cp-lock`을 `update`하는 경우는 kube-vip 신원과 같아 제외), 알 수 없거나 와일드카드로만 일치하는 서비스어카운트, 다른 네임스페이스에 쓰는 허용 계정. 비용: 새 컨트롤러의 lease update는 GitOps와 부트스트랩 블록 양쪽에 쌍을 추가하기 전까지 Loki에 도달한다(변경 전 시간당 약 5000줄). R457(변이 54개, 기존 43개)이 update 전용 규칙, 정확한 허용 목록, 서비스어카운트 부분의 와일드카드 부재를 고정하며 와일드카드 서비스어카운트, verb 조건 제거, 네임스페이스 고정 제거 변이를 포함한다. 2026-12-20 로컬 클러스터에서 관측: 이 허용 목록을 포함한 Alloy 감사 파이프라인이 존재한다(설정만 확인했고 수집량은 측정하지 않았다).
- **kube-apiserver 감사 로그를 Kubernetes 감사 증거로 Loki에 전송 (#357, R457, D-357-AUDIT-INGEST):** `collectors.alloy-logs.extraConfig`(GitOps `k8s-monitoring.yaml`과 `08-2-monitoring.sh` 부트스트랩 values, 동일)에 apiserver `--audit-log-path`인 `/var/log/kubernetes/audit/audit.log`용 `local.file_match` + `loki.source.file` + `loki.process`를 추가해 `{job="kube-apiserver-audit"}`로 전송한다. 스트림에는 `filename`, 상수 `node` 라벨(`sys.env("HOSTNAME")` = 노드 이름, 차트의 pod-log discovery가 `spec.nodeName`으로 쓰는 것과 같은 출처, 컨트롤 플레인 노드당 한 값이므로 어느 apiserver가 쓴 줄인지 식별), 클러스터 상수 external 라벨도 붙으며 user, verb, object는 라벨이 되지 않는다. 이 경로는 DaemonSet의 읽기 전용 `/var/log` hostPath 안에 이미 있어 새 마운트나 Kyverno 예외가 필요 없고, 파일은 컨트롤 플레인 노드에만 있으므로 워커 파드는 아무것도 전송하지 않는다. 감사 정책은 Metadata 전용을 유지하며, `stage.json`이 최상위 `requestObject`/`responseObject` 키를 추출하고 추출값에 대한 `stage.drop`이 Loki 이전에 줄 전체를 제거한다(`audit_body`, fail closed. impersonation user-extra의 `requestObject` 같은 중첩 키로는 줄을 숨길 수 없다). `stage.json`은 `drop_malformed = true`(Alloy v1.17.0)로 JSON이 아닌 줄이 본문 삭제를 건너뛰지 못하게 하고, 허용 목록에 있는 하트비트 작성자의 lease update 줄만 `audit_lease_noise`로 삭제한다(아래 lease 작성자 허용 목록 항목 참조). `scripts/test/lib/check-audit-log-pipeline.py`(R457, 현재 변이 55개)가 경로 일치, DaemonSet 읽기 전용 마운트, 고정 라벨 집합, init/join의 Metadata 전용 정책, 본문 삭제, GitOps/부트스트랩 일치, 포털 selector를 고정한다. 포털 라우트와 리더는 `portal/CHANGELOG.md`에 있다. 알려진 공백: alloy-logs 파드가 재생성되는 동안 쓰인 줄은 유실되고(positions가 emptyDir에 있고 파이프라인이 `tail_from_end`를 쓴다), Loki 보존과 드롭/수집 알림은 위 항목(R458)에서 다룬다. 2026-12-20 로컬 클러스터에서 관측: apiserver에 `--audit-policy-file`과 `--audit-log-path`가 있고 Alloy에 이 감사 파이프라인이 있다(설정만 확인했고 수집량은 측정하지 않았다). 라이브 증명(컨트롤 플레인 노드의 alloy-logs가 capability 제거 상태에서 root로 파일을 읽는지, Loki가 스트림을 수집하는지, Loki 보존 기간이 증거 기간을 덮는지)은 #357에 남는다.
- **포털 프로바이더 자격 증명을 파일로 마운트해 재시작 없이 회전 (#382, R456):** `narwhal-portal-k8s.yaml`이 `narwhal-portal-secrets`를 `/var/run/secrets/narwhal-portal/providers`에 읽기 전용(subPath 없음, 프로바이더 키 여섯 개, `optional: true`, `defaultMode 0440`)으로 마운트하고 `KEYCLOAK_ADMIN_CLIENT_ID_FILE`, `KEYCLOAK_ADMIN_CLIENT_SECRET_FILE`, `GITEA_TOKEN_FILE`, `ARGOCD_TOKEN_FILE`, `APISIX_API_KEY_FILE`, `APISIX_API_KEY_READONLY_FILE`을 설정한다. 구형 포털 이미지가 계속 동작하도록 `envFrom`은 유지한다. 롤아웃 순서: 병합, 포털 이미지 릴리스(핀 범프), ArgoCD 동기화. `scripts/test/lib/check-portal-provider-cred-files.py`(R456, 변이 16건)가 배선을 고정한다. 포털 코드와 테스트는 `portal/CHANGELOG.md` 참고. 2026-12-20 로컬 클러스터에서 관측: 마운트는 라이브다(`narwhal-portal` Deployment는 아직 `ghcr.io/dasomel/narwhal-portal:1.1.43`이며 `narwhal-portal-secrets`를 `/var/run/secrets/narwhal-portal/providers`에 읽기 전용, subPath 없음, 키 6개, `defaultMode 0440`, optional로 마운트한다). 파일을 읽는 코드는 포털 1.2.0에 포함되어 출시된다(핀 PR 대기).
- **capability 매트릭스 policy 행 갱신 (R448):** `docs/common/portal-capability-matrix.json`(및 재생성된 `.md`)의 `policy-admission-drift-evidence`가 `domain/policy.ts`가 `GET /api/domain/policies`에 연결되었음(#916)을 기록한다. UI가 이를 소비하지 않아 상태는 `partial`로 유지한다. 포털 수정은 `portal/CHANGELOG.md`에 있다.
- **kubelet API 인증/인가/NodeRestriction 기준선 고정 (#113, R451):** kubeadm KubeletConfiguration의 `authentication.x509.clientCAFile`을 명시하고, `scripts/test/lib/check-kubelet-auth-baseline.py`(R451, 변이 33건)로 anonymous 비활성, webhook 인증, Webhook 인가, `readOnlyPort: 0`, apiserver `Node,RBAC`·`NodeRestriction`, 그리고 `nodes/proxy|log|metrics|stats|spec`, `*/<sub>` 형태 또는 core 와일드카드를 부여하는 저장소 내 Role(`gitops/`, `scripts/`, `csp/` 스캔, `kind: List` 항목과 `kubectl create clusterrole|role` 포함)의 정확한 허용 목록을 고정했다. RBAC 인벤토리와 실측 증거는 `docs/common/kubelet-api-baseline.md`에 기록했다. 네트워크 노출 음성 테스트, 자격 증명 회전 증거, 1.36 세분화 인가는 #113에 남는다.
- **`portal/scripts/kaniko-build.sh --skip-push`가 Gitea head를 빌드하도록 수정하고, HTTP 000만 재시도하며, `COPY --from` 이미지를 검증 (#362, R449):** 앞선 #362 항목의 `:./` 수정만으로는 `--skip-push`가 동작하지 않았다. push 없이는 스크립트가 모노레포 `HEAD`를 고정하는데, 이 SHA는 Job이 clone하는 Gitea 저장소에 없기 때문이다. 이제 `--skip-push`는 Gitea 기본 브랜치(Job이 clone하는 브랜치) head에서 빌드 SHA를 얻고(`D-KANIKO-SKIP-PUSH-SHA`), 그 SHA 기준으로 Gitea raw-file API에서 `pnpm-lock.yaml`과 `Dockerfile`을 읽으며, 브랜치 누락·40자리 hex가 아닌 SHA·읽기 실패·잘림(curl 비정상 종료, HTTP 200이어도)·일부만 읽힌 경우 fail-closed 처리한다. Gitea API 헬퍼는 HTTP 000(연결 실패)만 최대 3회 재시도하고 4xx/5xx는 재시도하지 않는다. 사전 적용 Dockerfile 검사는 이전 스테이지 이름이나 스테이지 번호가 아닌 `COPY --from=<이미지>`에도 `@sha256:<64 hex>`를 요구한다. `R449`가 세 가지를 모두 고정한다(변이 18건). 스텁 CLI로만 검증했으며 실제 클러스터 빌드는 아니다.
- **모든 워크플로 job에 `step-security/harden-runner` audit 모드 추가 (#164, R453):** 19개 워크플로의 job 35개가 첫 단계에서 SHA 고정 `step-security/harden-runner`(`egress-policy: audit`, 포털 워크플로와 동일 고정)를 실행한다. 기존 포털 `block` job 6개는 그대로이며 예외는 재사용 워크플로 호출 job `publish-openforge-status.yml:publish`와, 서명/증명 권한을 가져 R379가 최소 액션 허용 목록과 첫 단계 SBOM 결과 게이트로 제한하는 `portal-docker-publish.yml:sign` job 둘뿐이다(D-RUNNER-EGRESS-SIGN-EXEMPT, R379는 약화하지 않음). `scripts/test/lib/check-runner-egress.py`(R453, 변이 20건 거부)가 harden-runner 첫 단계(또는 명시 예외: steps 없는 job 수준 `uses:` 호출 job, 또는 사유와 등록된 보호 검사 id를 명시하고 harden-runner 단계가 없는 제한 액션 job), 모든 `*.yml`/`*.yaml` 워크플로에서 동일한 전체 SHA 고정, `audit`/`block` 정책, 해당 단계의 `if:`/`continue-on-error:`/`timeout-minutes: 0` 금지, 포털 block job의 `block` 유지와 job별 `allowed-endpoints` 집합(비어 있지 않고 와일드카드 없음) 정확 고정을 검증한다. 2단계(audit 인사이트 수집 후 워크플로별 `block` + `allowed-endpoints` 전환)는 아직 수행되지 않았으며 #164 러너 egress 항목은 열려 있다. 서명 권한(`id-token`/attestation)을 가진 `portal-docker-publish.yml:sign` job은 R379의 최소 action 허용 목록을 지키기 위해 제외되므로 egress audit 없이 실행된다.
- **ambient/Cilium 공존 기준선과 HBONE 정책 규칙 고정 (#128, R452):** `scripts/cluster/03-cni-install.sh`에 Cilium `routingMode=tunnel`·`tunnelProtocol=vxlan`을 명시했다(차트 기본값이며, 2026-12-03 로컬 클러스터의 읽기 전용 `cilium-config` 조회에서 `routing-mode=tunnel`, `tunnel-protocol=vxlan`, `kube-proxy-replacement=true`, `bpf-lb-sock-hostns-only=true`, `cni-exclusive=false`가 이미 확인됨). `scripts/ops/reconcile-cilium-hardening.sh` 오버레이에는 `kubeProxyReplacement`·`socketLB.hostNamespaceOnly=true`·`cni.exclusive=false`·`routingMode`·`tunnelProtocol`을 넣어 기존 클러스터도 설치 스크립트와 같은 값으로 수렴하게 했다. 드리프트된 클러스터를 수렴시키는 것은 데이터패스 전체 변경이므로 `D-CILIUM-ROUTING-GUARD`가 라이브 `cilium-config`의 `routing-mode`·`tunnel-protocol`·`kube-proxy-replacement`를 읽어 오버레이와 다르거나 읽을 수 없으면 `--allow-routing-change` 없이는(dry-run 포함) 거부하며, 기본값은 계속 dry-run이다. `docs/common/ambient-cilium-baseline.md`(라이브 읽기 전용 증거가 포함된 호환 프로필, enrollment 목록, 워크로드 단위 opt-out 목록, HBONE 15008 규칙, L7 소유권 경고)와 `scripts/test/lib/check-ambient-cilium-baseline.py`(R452, 변이 37건 거부)를 추가해 설치 스크립트/오버레이 정합, ambient 프로필 + istio-cni, ingress default-deny(Kubernetes NetworkPolicy 또는 Cilium 정책)가 있는 모든 ambient 네임스페이스의 15008 허용, `gitops/`와 `scripts/`에서 도출한 네임스페이스 전체에 대해 네임스페이스당 정확히 한 행(ambient 레이블로 enrolled 또는 사유가 있는 excluded)의 목록, `istio.io/dataplane-mode: none` 파드 opt-out마다 개수가 맞는 행을 고정한다. R425는 의미 없던 routingMode/tunnelProtocol 보존 단언 대신 오버레이가 설치 스크립트 값과 같은지 확인하고 라우팅 가드를 실행해 검증한다(변이 38건). 라이브 장애 주입(ztunnel/Cilium 재시작, enrollment 드리프트)은 #128에 남아 있다.
- **파일 마운트 클러스터 자격 증명 참조와 사전 점검 라우트 문서화 (#360, 360-S2):** `docs/common/multicluster-control-plane.md`에 선택적 `tokenFile`/`caFile` 자격 증명 참조(마운트 루트, 경로 탐색·심볼릭 링크 규칙, `K8S_*` 환경 변수 허용 목록, 파일 형식·크기 제한, 잘못된 항목 유지 규칙, 재시작 없는 토큰 회전), 잘못된 `clusters.json` 항목의 `registryErrors`, `GET /api/settings/clusters/<id>/preflight`를 설명했다. export 스크립트와 `registration.json` 스키마는 변경하지 않았다.
- **Service 도메인 계약을 루트 JSON Schema로 고정 (#376, R455):** `GET /api/domain/services`가 내보내는 엔벨로프, `ServiceDomainObject`(클러스터 범위 Application의 nullable `namespace`, `team`, 닫힌 `sync`/`health` enum, nullable `lastDeploy`, `links`, `resource`)와 타입이 지정된 unavailable 엔벨로프를 기술하는 `schemas/domain-services-1.0.schema.json`(`$id`와 버전 고정, 닫힌 객체, 공유 엔벨로프 정의는 `D-DOMAIN-SCHEMA-ENVELOPE-DUP`에 따라 복제)과 `schemas/examples/domain-services-1.0.{supported,partial,unavailable}.response.json` 골든 예제를 추가한다. `scripts/test/lib/check-domain-services-contract.py`(R455, 변이 90건 거부)가 `$id`/버전 고정, 골든 검증, 필수 필드·필드 타입과 nullability·배열 요소 `$ref`·enum을 Portal TS 타입과 고정 제약 표에 대해 비교한다. R450의 검증기와 파싱 헬퍼를 재사용하되 배열/nullable 객체 비교는 R450을 수정하지 않고 자체로 가져(`D-SERVICES-CONTRACT-HELPERS`) Policy/Permissions 스키마 변경과 충돌하지 않는다.
- **Cluster/Fleet 도메인 계약을 루트 JSON Schema로 고정 (#376-S3, R450):** `GET /api/domain/clusters`와 `ClusterDomainObject`가 내보내는 형태를 정의하는 `schemas/domain-cluster-1.0.schema.json`(`$id`·버전 고정, 닫힌 객체), 정상·오프라인·저하 상태를 담은 골든 응답 `schemas/examples/domain-cluster-1.0.response.json`, 골든 파일을 검증하고 스키마의 필수 필드·속성·필드 타입/nullable·배열 요소 타입·enum을 Portal TS 타입과 대조하는 `scripts/test/lib/check-domain-cluster-contract.py`(R450, 변이 35건 거부)를 추가했다. 새 라우트나 모듈은 없으며 Portal Vitest 계약 테스트는 `portal/CHANGELOG-ko.md`에 기록한다.
- **Policy·Permissions 도메인 계약을 루트 JSON Schema로 고정 (#376, R454):** `GET /api/domain/policies`와 `GET /api/domain/permissions`가 내보내는 형태를 정의하는 `schemas/domain-policies-1.0.schema.json`, `schemas/domain-permissions-1.0.schema.json`(`$id`·버전 고정, 닫힌 객체, 공유 envelope 정의는 `D-DOMAIN-SCHEMA-ENVELOPE-DUP`에 따라 각 스키마에 중복 정의, 타입이 지정된 `unavailable` envelope(실패 시 HTTP 503, 정책 인벤토리가 비면 HTTP 200) 포함), `schemas/examples/` 아래 골든 예제 6개(라우트별 supported·partial·unavailable), 골든 파일을 검증하고 스키마의 필수 필드·속성·필드 타입/nullable·배열 요소 타입·enum과 고정 `minimum`/`minLength` 제약을 Portal TS 타입과 비교하는 `scripts/test/lib/check-domain-policy-permissions-contract.py`(R454, 변이 78개)를 추가했습니다. permissions 투영은 빈 `role`을 `guest`로 보고하며, Portal Vitest 계약 테스트는 `portal/CHANGELOG-ko.md`에 기록되어 있습니다.
- **R443/R448 리뷰 우회 경로 차단:** R443은 `continue-on-error`가 없거나 literal `false`인 경우만 허용하고 두 가드의 `if` 조건과 release job 조건·`continue-on-error`를 거부한다. `jobs.release`에 가드 뒤의 `softprops/action-gh-release`가 정확히 하나 있어야 하며 모든 job에서 `gh release create`와 `/releases` 대상 `gh api` POST도 거부한다. `${{github.token}}`처럼 표현식 내부 공백이 없는 토큰은 허용한다(변이 23건). R448은 전체 줄과 후행 주석의 seam 등록을 무시하고 각 변이에 registry 입력을 제공한다(변이 12건).
- **기계 판독형 Narwhal→Portal 기능 정합성 매트릭스 및 advisory CI 검사 추가 (#369, R448):** 실측 저장소 상태 기반의 단일 원본 `docs/common/portal-capability-matrix.json`(기능 40건, 기존 seam R55/R77/R78/R117/R211/R216, `portal/src/lib/domain/*.ts` 10개 모듈, `cluster-registry`, 이관된 Portal 이슈 `#356`–`#382` 포함), 자동 생성 뷰 `docs/common/portal-capability-matrix.md`, 정적 검증기 `scripts/test/lib/check-portal-capability-matrix.py`(R448, 변이 11건 거부), `.github/pull_request_template.md` advisory 체크리스트 항목을 추가했다. 실측 상태는 implemented 11건, partial 25건, missing 1건, not-applicable 1건, blocked-by-narwhal 2건이다.
- **플랫폼 릴리스 중복 태그 차단 및 R443 정적 검사 강화 (#877):** `.github/workflows/release.yml`이 `softprops/action-gh-release`(`v3.0.4`, 기존 태그에는 `updateRelease`를 호출) 앞에서 `set -euo pipefail` 아래 `gh api --paginate`로 GitHub 릴리스를 조회하고, 푸시된 태그에 이미 릴리스(초안 포함)가 있으면 exit 1 한다. `docs/common/release-policy.md`는 changelog 제목 표현을 `headed exactly`에서 `begins with`로 바꾸고 중복 릴리스 가드를 문서화하며, `R443`(`scripts/test/lib/check-release-fail-closed.py`, 변이 15건)은 `tags == ['v*']`를 YAML 파싱으로 고정하고 전체 가드를 앵커링하며 건너뛸 수 있는 가드와 중복 생성 단계를 거부하고 가드 토큰을 고정하며 이름이 잘못된 Platform-to-Portal 변이의 이름을 바로잡는다.
- **승격 전에 취약점 DB 번들 검증 (#48, R446):** 구 manifest 형식인 `narwhal-security-db-manifest-v1` 번들은 거부되므로 다시 가져와야 한다. fetch는 이제 Trivy 고정 버전과 OCI `created_at`/`schema_version` 출처 정보를 기록한다. promote는 복사 전후로 스키마, 호환성, 아티팩트 완전성, 최신성, blob 다이제스트/크기를 검증하며 동일한 목록을 지정하는 `--list`를 지원한다. 복사 후 검증이 실패하면 복사본을 `promoted/`에 두지 않고 `promoted-failed-<UTC>/`로 격리한다. 남은 #48 과제: 서명/진위 검증, OSV/VEX 입력, Portal 최신성 표시, 실제 Harbor/scanner 검증.
- **인클러스터 포털 Kaniko 빌드 입력 다이제스트 고정 및 자격 증명 경로 강화 (#362, R449):** `portal/scripts/kaniko-build.sh`의 `curl -u user:pass` argv 자격 증명을 stdin `curl --config -`(`gitea_curl`)로 교체하고 Gitea API 오류 응답 시 fail-closed 처리했으며, `EXIT` 정리 트랩(`cleanup_all`)을 유지하고 `rsync`에서 `build-evidence`를 제외하고 모노레포 상대 경로(`git show <sha>:./...`)를 사용하도록 수정했다. 클러스터 적용 전에 `Dockerfile`의 모든 외부 `FROM`과 렌더링된 Kaniko Job 이미지의 `@sha256:<64 hex>` 고정을 검증하고 `build-evidence/<HARBOR_TAG>.json`에 `dockerfileSha256`·`baseImages`·`imageDigestRef`를 기록하며, `portal/scripts/check-supply-chain-policy.mjs`와 `.github/workflows/portal-license-and-sbom.yml` 경로 트리거가 `Dockerfile`·`Dockerfile.dev`·`deploy/tuning-job.Dockerfile`·`deploy/kaniko-build-job.yaml`의 다이제스트 고정을 강제하도록 확장했다. 낡은 `:latest` 문서를 갱신하고 `R449`(변이 12건)로 고정했다.
- pip 해시 변경(`--hash` 공백·등호 토큰화, sha256 전용 강제, `upload_time_iso_8601` 누락 시 fail-closed)·requirements 포함/옵션 우회, 최신 PyPI 파일 업로드, npm alias 이름 및 `resolved` 타르볼 URL 불일치 처리를 막도록 CI 도구 쿨링 검사를 강화했다(#164).
- **kubeadm static Pod 매니페스트 파일명 inventory 고정 (#114, R447):** 노드 SHA-256 검증기는 문서화된 control-plane basename 다섯 개만 허용하고 expected-hash의 미등록 이름을 거부한다. 허용 목록과 enforcement를 오프라인 회귀 검사로 고정했다.

- **Alertmanager 알림 전달을 기본 클러스터 내부 전용으로 유지 (`D-ALERT-INTERNAL-ONLY`, R334):** 포털 `/alerts` 페이지(`/api/alerts/firing`), Grafana, OIDC 보호 Alertmanager UI의 클러스터 내부 알림 조회 경로를 문서화하고, 수신기 설정 탈출구를 포털 `/settings` Notifications 탭(`/api/settings/notification-channels`) 또는 Kubernetes `Secret` 기반 `AlertmanagerConfig`로 정정했으며, `check-notification-channels.py`(R334, 변이 65건)가 `null` receiver 기본값·결정 주석을 고정하고 `gitops/` 전체에서 raw 및 CRD 알림 설정·웹훅/인증 URL·시크릿 리터럴 커밋을 거부하도록 강화했다.
- **`kong:3.9` 이미지 다이제스트를 `3.9.5`로 갱신하고 `image-digests.tsv` 행 정렬·출처 열 정규화 (#775):** `scripts/airgap/lib/image-digests.tsv`의 `kong:3.9`를 `sha256:ad6cc0c8...`(`3.9.4`, 2026-11-11)에서 불변 태그 `kong:3.9.5`와 일치하는 `sha256:e9b87ddd...`(`3.9.5`, 2026-11-20)로 갱신하고, 파일 끝에 추가됐던 `docker.io/aquasec/kube-bench:v0.16.0`(다이제스트 `sha256:75506f22...` 불변)을 `LC_ALL=C` 정렬 위치로 옮기며, `ghcr.io/postfinance/kubelet-csr-approver:v1.2.16`(다이제스트 `sha256:3a09df2f...` 불변)의 4번째 열을 `orchestrator-measured`에서 `crane digest`로 정규화해 `refresh-image-digests.sh --check`가 통과하도록 맞췄다. GitOps 매니페스트 변경이 없으므로 라이브 클러스터 롤아웃은 발생하지 않는다(`devtools/kubernetes-dashboard-kong`은 `IfNotPresent` 아래 기존 `sha256:ad6cc0c8...` 유지).
- **플랫폼 릴리스 changelog 누락 시 실패 처리 (R443):** `vX.Y.Z` 릴리스는 루트 `CHANGELOG.md`에 일치하는 비어 있지 않은 섹션이 있어야 하며 placeholder 릴리스 노트는 거부한다. `portal/vX.Y.Z`는 Portal changelog와 게시 검증 흐름을 계속 사용한다. 태그별 changelog 경로와 세 가지 실패 변이를 검사하는 정적 회귀 검사를 추가했다.
- **리뷰 후속 정적 회귀 검사 강화 (R388, R395, R435, R441, R442):** `check-istio-cni-apparmor-field.py`에서 줄 전체 건너뛰기 대신 부정·메타 표현 구간만 제거한 뒤 istio-cni KSV002 해결 주장을 판정하도록 보강하고(R435, 변이 11건), `check-move-system-addons.py` 스텁이 네임스페이스별 파드 수와 비동기 파드 종료를 기록해 시나리오 2e의 대상 스케일업 시점에 `kube-system` 파드 0개를 검증하며(R441, 변이 30건), `check-compliance-scan-coverage.py`에 `targetNamespaces: ""` 고정과 `docs/common/compliance-hardening.md`의 `trivy-system` 단독 제외 문구·등록 변이 수 정합을 반영하고(R388, 변이 37건), `check-portal-exact-acceptance.py`에 `configAudit` `ClusterRoleBinding` 거부 변이를 추가하며(R395, 변이 57건), 중복 등록된 Velero RBAC `R215` 검사를 `R442`로 재부여했다.
- **Velero 백업 버스트 대응 SeaweedFS S3 게이트웨이 메모리 상한 및 GC 제어 (`D-SEAWEEDFS-S3-OOM`, R310, R362, R437):** `velero-daily-full`의 `devtools/harbor-registry` PodVolumeBackup(12.26GB, 35-93 MB/s 스트리밍) 중 `weed s3`가 `-concurrentUploadLimitMB=0`·`GOMEMLIMIT` 미설정 상태로 동작해 `seaweedfs-s3`가 cgroup OOMKill(`CONSTRAINT_MEMCG`, anon-rss 507Mi / 한도 512Mi)됐다. `gitops/charts/narwhal-apps/templates/seaweedfs.yaml`과 `scripts/cluster/08-4-storage.sh` 양쪽에서 `s3.resources.limits.memory`를 `512Mi`에서 `1Gi`로 올리고(requests `25m/96Mi` 유지), `s3.extraArgs: ["-concurrentUploadLimitMB=128"]`과 `s3.extraEnvironmentVars: {GOMEMLIMIT: "896MiB"}`를 추가했으며, `storage` 네임스페이스 쿼터 `limits.memory`를 `31Gi`에서 `32Gi`로 올려 MAX_NODES=15 1.25x 여유를 유지했다. 차트 4.34.0 `helm template`과 R310/R362/R437 변이 검증을 오프라인으로 통과했으며 2026-12-20 로컬 클러스터에서 관측: `storage/seaweedfs-s3`에 limit 1Gi, `GOMEMLIMIT=896MiB`, `-concurrentUploadLimitMB=128`이 적용돼 있고 4일 1시간 동안 재시작 0회, lastState에 OOMKilled가 없으며, 20261217~20261220 Velero daily-full 백업은 모두 Completed다(오류 0, 경고 1).
- **kube-public, kube-node-lease를 Trivy로 스캔해 모든 NetworkPolicy에 KSV038 리포트 확보 (`D-SCAN-KUBE-PUBLIC-LEASE`, R388):** `trivy-operator.yaml`의 `excludeNamespaces`를 `trivy-system` 하나로 줄였다. 두 네임스페이스는 가치 없는 곳으로 제외했지만 #880이 각각에 `default-deny-ingress-egress` NetworkPolicy를 넣었고, 포털 NSA 2.0 / KISA-NET-01 게이트는 NetworkPolicy마다 KSV038 ConfigAuditReport를 요구한다(실측 56개 중 54개). kube-public bootstrap-signer RBAC에서 새 결과가 나오면 숨기지 않고 그대로 보고한다. R388과 R404가 새 값을 고정하고 두 네임스페이스 재제외 및 trivy-system 제외 삭제를 거부한다.
- **security-system, storage 및 Job 생성 네임스페이스 쿼터를 Job 버스트 기준으로 재산정하고 cilium-secrets 정책을 조건부 적용, LimitRange 우선 동기화 (`D-NS-COMPUTE-QUOTA` 후속, R437):** 컴퓨트 hard 값을 1.25 x (2 x 상주 + 버스트)로 산정한다. 상주 값은 limit이 없는 컨테이너와 init 컨테이너를 기본값 4 CPU / 2Gi로 계산하고, 버스트는 trivy-operator 스캔 Job(동시 2개 x 8컨테이너 x 300m/1Gi), node-collector, cis-bench, Velero maintenance/data-mover 파드, helm hook Job을 포함한다(security-system limits 23 CPU / 35Gi, storage 71 CPU / 23Gi, platform-system requests.cpu 3). LimitRange에 sync-wave -1을 지정했고 cilium-secrets 정책은 `scripts/cluster/cilium-secrets-netpol.yaml`로 분리해 해당 네임스페이스가 있을 때만 적용한다.
- **kube-system pod 쿼터를 최대 규모에 맞춤 (`D-KUBE-SYSTEM-POD-QUOTA`, R437):** `kube-system` `pods` 80 -> 120 = 1.25 x (2 x (19 - DaemonSet 3 - static 5) + DaemonSet 3개 x 15 노드 + static 미러 pod 5개 x master 5 = 92)로 master 5 + worker 10 구성에서도 cilium pod가 거부되어 노드가 NotReady가 되지 않는다. 같은 1.25x 여유로 `chaos-testing` pods 20 -> 24, `istio-system` 40 -> 45. R437이 `variables.tf`(master/worker 상한)와 Vagrantfile ha 개수를 파싱해 `MAX_NODES`가 이를 덮는지 검증한다. `nfs-quota-agent` 가드레일 주석은 DaemonSet이 `nodeSelector nfs-server=true`로 고정되어 MAX_NODES가 적용되지 않는다고 고쳤다.
- **DaemonSet 네임스페이스 쿼터를 지원 최대 노드 수 기준으로 재산정 (`D-QUOTA-MAX-NODES`, R437):** 컴퓨트 쿼터가 단일 노드 클러스터 기준이라, 노드마다 뜨는 DaemonSet 파드(`ha` 6노드, Kakao 최대 master 5 + worker 10 = 15노드)와 재시작 후 LimitRange 기본값(4 CPU / 2Gi)을 받는 istio-cni-node/ztunnel 때문에 추가 노드에서 `exceeded quota`가 날 수 있었다. 컴퓨트 hard 값을 1.25 x (2 x (상주 - DS1) + DS1 x MAX_NODES + 서지 + 버스트), MAX_NODES = 15로 산정한다 (istio-system limits 165 CPU / 44Gi, monitoring 64 / 37Gi, storage 79 / 31Gi, security-system 96 / 75Gi(노드당 node-collector Job 포함), chaos-testing 11 / 6Gi, platform-system 38 / 22Gi, istio-system pods 40). R437이 산식을 다시 계산하고 단일 노드 기준 istio-system 쿼터 변형을 거부한다. 쿼터는 상한이라 예약되는 자원은 없다.
- **trivy KSV040/KSV039를 충족하는 컴퓨트 쿼터와 전체 LimitRange (NSA 4.0/4.1, `D-NS-COMPUTE-QUOTA`, R437):** trivy-checks는 ResourceQuota에 `requests.cpu`, `requests.memory`, `limits.cpu`, `limits.memory`를, LimitRange에 `type`/`min`/`max`/`default`/`defaultRequest`를 요구하므로 개수 전용 객체는 여전히 실패했다. kube-system을 제외한 모든 네임스페이스에 측정된 컨테이너 합계(limit 없는 컨테이너는 기본값으로 계산)의 2배 이상 컴퓨트 hard 값과, 기본 limit 4 CPU / 2Gi, defaultRequest 100m/128Mi, min 1m/1Mi, max 8 CPU / 16Gi LimitRange를 적용했다. `kube-system`은 기본 limit이 Cilium을 OOM 종료하거나 throttle하고 static pod 미러 파드에 limit을 만들어 낼 수 있어 개수 전용 쿼터와 defaultRequest 전용 LimitRange를 유지하며, 해당 두 finding은 포털 예외 처리가 필요하다. 오프라인 검증: 렌더링한 각 객체에 `trivy config`를 실행하면 kube-system을 제외하고 KSV039/KSV040을 통과한다.
- **`istio-system`, `security-system` ingress 기본 차단 NetworkPolicy 추가 (CIS 5.3.2, `D-ISTIO-NETPOL`, `D-SECURITY-NETPOL`, R437):** 네임스페이스별로 독립 시험·롤백할 수 있도록 두 개의 Application(`istio-system-ingress-policy`, `security-system-ingress-policy`)을 추가했다. `istio-system`: istiod의 xDS/CA `15012`는 ztunnel과 Istio 관리 waypoint 프록시에서만 허용(평문 `15010`은 닫힘), Prometheus `15014`, kube-apiserver 웹훅 `15017`은 fail-safe `CiliumNetworkPolicy`(default deny 없음)로 허용하며 ztunnel은 Prometheus `15020`만 허용한다. `security-system`(이 네임스페이스에는 admission 웹훅이 없고 Kyverno는 platform-system에 있음): falco `8765`, falcosidekick `2801`, trivy-operator `8080`, trivy-server `4954`가 측정된 호출자만 허용한다. egress는 제한하지 않는다. 새 정책 파일에 맞춰 `portal/src/data/kisa-policy-baseline.json`을 재생성했다. 2026-12-20 로컬 클러스터에서 관측: 두 Application 모두 Synced/Healthy다.
- **`chaos-testing`, `nfs-quota-agent` ingress 기본 차단 NetworkPolicy 추가 (CIS 5.3.2, `D-CHAOS-NETPOL`, `D-NQA-NETPOL`, R437):** 신규 `Application/chaos-testing-network-policies`(`gitops/resources/chaos-testing-network-policies.yaml`, 네임스페이스를 `chaos-mesh`가 만들므로 retry 포함)가 ingress를 기본 차단하고 controller-manager -> chaos-daemon gRPC `31767`, Prometheus -> controller-manager `10080`, kube-apiserver/host/remote-node -> controller-manager 웹훅 `10250`(`CiliumNetworkPolicy`, default deny 없음, prometheus-operator 웹훅과 동일 패턴)만 허용한다. `scripts/cluster/nfs-quota-agent-guardrails.yaml`(`05-nfs-quota-agent.sh`이 적용)은 APISIX -> `8080`, Prometheus -> `9090`만 허용한다. egress는 다른 플랫폼 네임스페이스처럼 제한하지 않는다. 2026-12-20 로컬 클러스터에서 관측: `chaos-testing-network-policies`는 Synced/Healthy이고 `chaos-testing`과 `nfs-quota-agent`에는 NetworkPolicy가 각각 3개, 2개 있다.
- **파드가 있는 모든 네임스페이스에 개수 기반 ResourceQuota 및 기본 request LimitRange 추가 (NSA 4.0/4.1, `D-NS-COUNT-QUOTA`, `D-NS-DEFAULT-REQUEST`, `D-KUBE-SYSTEM-LIMITRANGE`, R437):** `gitops/resources/namespace-quotas.yaml`(신규 `Application/namespace-quotas`, `chaos-testing`은 `chaos-mesh`가 만들므로 retry 포함)로 chaos-testing, database, devtools, iam, istio-system, kube-system, monitoring, platform-system, security-system, storage에 적용하고, nfs-quota-agent는 `05-nfs-quota-agent.sh`가 부트스트랩 시 적용하는 `scripts/cluster/nfs-quota-agent-guardrails.yaml`로 처리한다. 쿼터는 pods, services, configmaps, secrets, PVC, replicationcontrollers 개수만 제한하고(cpu/memory 없음, 2026-12-01 측정 개수의 3배 이상), LimitRange는 컨테이너 `defaultRequest` 100m/128Mi만 지정한다(limit, min, max 없음). 측정상 최악의 추가 request는 CPU 약 700m, 메모리 약 640Mi로 노드 여유(2675m / 8473Mi) 안이다. 2026-12-20 로컬 클러스터에서 관측: `namespace-quotas`는 Synced/Healthy이며 위 열한 개 네임스페이스 각각에 ResourceQuota와 LimitRange가 있다.
- **파드 없는 네임스페이스 default-deny NetworkPolicy 및 dev ingress 기본 차단 (CIS 5.3.2, `D-EMPTY-NS-NETPOL`, `D-DEFAULT-NS-DNS`, `D-DEV-NETPOL`, R437):** `scripts/cluster/empty-namespace-netpol.yaml`을 추가해 `kube-node-lease`, `kube-public`, `cilium-secrets`에 ingress+egress 기본 차단을 적용하고, `default`는 `kubectl run` 진단 파드가 사용하므로 CoreDNS DNS egress만 허용한다. `14-gitops-bootstrap.sh`가 fail-closed로 적용한다(`AppProject/platform`에 해당 네임스페이스 destination이 없어 부트스트랩이 소유). `gitops/resources/dev-namespace.yaml`에는 동일 네임스페이스, APISIX, Prometheus만 허용하는 ingress 기본 차단을 추가했다(egress는 의도적으로 제한하지 않음). 측정 시점에 다섯 네임스페이스 모두 파드가 0개여서 실제 트래픽은 바뀌지 않는다. 2026-12-20 로컬 클러스터에서 관측: `default`, `kube-node-lease`, `kube-public`, `cilium-secrets`에는 각각 `default-deny-ingress-egress` NetworkPolicy가 있고 `dev`에도 NetworkPolicy가 1개 있다.
- **`metrics-server`와 `kubelet-csr-approver`를 `kube-system`에서 `platform-system`으로 이동 (`D-NSA-112-CSR-NS`, `D-NSA-112-MS-NS`, `D-NSA-112-MS-MESH`, `D-NSA-112-MOVE`, R441):** NSA 1.12(`KSV037`)는 `kube-system`의 모든 워크로드와 Service를 실패 처리하며 두 컴포넌트는 `kube-system`이 필요하지 않습니다. Argo CD Application, Lease/Event `Role`, 부트스트랩 설치 스크립트, serving-TLS 롤아웃이 `platform-system`을 사용합니다. `04-addons.sh`는 체크섬 고정된 업스트림 `metrics-server.yaml`을 적용 시 재작성합니다(네임스페이스 오브젝트, subject, `APIService` service ref 이동, `metrics-server-auth-reader` `RoleBinding`은 `kube-system` 유지). 두 파드는 ambient 메시에서 제외됩니다. 신규 `scripts/ops/move-system-addons.sh`가 라이브 클러스터를 이전합니다(기본 dry-run, `--apply`, `--rollback`, 멱등). `scripts/test/lib/check-move-system-addons.py --mutation-verify`는 상태 있는 kubectl 스텁으로 스크립트를 실행합니다(변이 23건 거부).
  - 네임스페이스 쿼터 브랜치(`feat/namespace-netpol-quota-limits`) 이후에 머지: 업스트림 metrics-server 파드는 리소스 limit이 없어 `platform-system`의 LimitRange/쿼터에 의존합니다.
- **Gitea 컨테이너 4개 모두 `readOnlyRootFilesystem` 적용 (`D-GITEA-ROFS`, NSA 1.1 `KSV014`, R434):** `scripts/cluster/12-gitea.sh`(부트스트랩 전용 Helm, GitOps 앱 없음)에 `--set containerSecurityContext.readOnlyRootFilesystem=true`를 추가했다. 차트 `12.6.0`은 모든 컨테이너에 쓰기 가능한 경로(`/tmp` `emptyDir`, `/data` PVC)를 이미 마운트하므로 별도 볼륨은 필요 없다. `helm template` + `trivy config`로 `init-directories`·`init-app-ini`·`configure-gitea`·`gitea`의 `KSV014` 해소를 확인했고, `R366`은 플래그 금지에서 요구로 바꾸고 `R434`가 렌더 검사와 함께 고정한다. 또한 기존 클러스터에서 재실행해도 `kubectl patch` 전에 LevelDB 잠금을 두고 다투는 파드 2개가 뜨지 않도록 helm 블록에 `--set strategy.type=Recreate`를 추가했다. 라이브 시험(실측): helm revision 6, 4개 컨테이너 모두 `read-only file system` 오류 0건, push-to-gitea 왕복 정상, `test-sso` 144 통과 / 0 실패.
- **istio-cni-node AppArmor Unconfined를 숨기지 않고 명시적 수용으로 유지 (`D-ISTIO-CNI-APPARMOR-ACCEPT`, `KSV002`, R435):** `cni 1.30.1`은 Unconfined 어노테이션 또는 하드코딩된 `securityContext.appArmorProfile: Unconfined` 필드(`cni.useAppArmorAnnotation: false`)만 제공한다. Trivy 0.69.3은 어노테이션만 지적하고 필드는 무시하지만 컨테이너는 그대로 unconfined로 실행되므로, 이 토글은 `KSV002`를 숨길 뿐이라 사용하지 않는다. 차트에는 `RuntimeDefault`/`Localhost` 값이 없고 post-render 덮어쓰기는 ambient 리다이렉션에 대해 검증되지 않았다. `istio-cni.yaml`과 `09-istio-ambient.sh`에 주석을 두고 `R435`(`check-istio-cni-apparmor-field.py --mutation-verify`)가 토글과 KSV002 해결 주장을 거부한다. 사유가 담긴 정확한 수용이 추가되기 전까지 항목은 조치 필요로 남는다.
- **`hubble-relay`, `hubble-ui`(frontend/backend), `cilium-operator`에 읽기 전용 루트 파일시스템 적용 (`D-CILIUM-RO-ROOTFS`, R436):** 차트 `1.19.4` 값(`hubble.relay.securityContext`, `hubble.ui.frontend.securityContext`, `hubble.ui.backend.securityContext`, `operator.securityContext`)과, 두 이미지가 `GOPS_CONFIG_DIR=/home/gops`를 쓰고 쓰기 불가 시 gops 에이전트가 치명 오류를 내므로(2026-11-30 라이브 시험) `hubble-relay`·`cilium-operator`의 `/home/gops`에 16Mi `gops` `emptyDir`을 함께 `readOnlyRootFilesystem: true`를 `scripts/cluster/03-cni-install.sh`와 `scripts/ops/reconcile-cilium-hardening.sh` 오버레이 양쪽에 설정해 이 컨테이너 4개의 Trivy `KSV014`를 해소합니다. Helm이 맵을 깊게 병합하므로 `runAsNonRoot`/`65532`, `drop: [ALL]`, `allowPrivilegeEscalation: false`는 유지되고, `hubble-ui` nginx(`nginx-unprivileged`, pid·임시 경로가 `/tmp`)는 차트의 `/tmp` `emptyDir`을, operator는 기존 `/var/run/cilium` `emptyDir`(`D-CILIUM-OP-RUNDIR`)을 사용합니다. 렌더된 `DaemonSet/cilium`, `DaemonSet/cilium-envoy`는 변경 전후 동일(에이전트 재시작 없음)합니다. `helm template`, `trivy config`, `R436`(`check-cilium-readonly-rootfs.py --mutation-verify`, 변이 19개 거부)로 오프라인 검증했으며 라이브 증거(단일 노드 로컬 클러스터에서 2026-11-30 실측): gops `emptyDir` 없이 한 첫 `reconcile-cilium-hardening.sh --apply`는 `hubble-relay`와 `cilium-operator`가 `open /home/gops/1: read-only file system`으로 충돌해 `helm rollback cilium 4`로 되돌렸고, `/home/gops` `emptyDir` 추가 후 두 번째 적용은 정상 롤아웃되어 `test-sso` 144/0, Argo 애플리케이션 Synced/Healthy를 확인했습니다.
- **Keycloak을 `readOnlyRootFilesystem: true`로 실행 (`D-KC-ROFS`, KSV014, R438):** `iam/StatefulSet/keycloak`의 루트 파일시스템을 읽기 전용으로 바꾸고 `/tmp`, `/opt/keycloak/data`, `/opt/keycloak/lib/quarkus`에 `emptyDir`을 마운트했다(스톡 이미지는 기동 시 `lib/quarkus`에 재증강 쓰기를 수행하며 파일 4개 4.2 MiB, 약 6초). `lib/quarkus` `emptyDir`이 이미지의 사전 빌드 파일을 가리므로, 같은 이미지(`quay.io/keycloak/keycloak:<KEYCLOAK_VERSION>`, uid 1000:10100, 읽기 전용, drop ALL)의 `keycloak-seed-quarkus` initContainer가 먼저 복사해 증강 동작이 기존과 같다. `keycloak-cr.yaml`과 `11-keycloak.sh`에 동일하게 적용했고 `check-keycloak-readonly-rootfs.py`(R438, 변이 28개)가 경로·`sizeLimit`(128Mi/64Mi/64Mi)·parity·init 이미지 태그를 고정한다. R359는 CR 플래그를 요구하도록 바뀌었다. 2026-12부터 로컬 클러스터에서 라이브로 동작한다(#1018의 2026-12-13 실측에서 Keycloak 파드 루트 파일시스템이 읽기 전용임을 확인).

- **csi-driver-nfs `nfs` 플러그인 컨테이너 읽기 전용 rootfs 적용 (`D-CSI-NFS-NFS-ROOTFS`, KSV014, R440):** 부트스트랩 Helm 4 post-renderer `csi-nfs-postrender`를 확장해 `DaemonSet/csi-nfs-node`와 `Deployment/csi-nfs-controller`의 `nfs` 컨테이너에 `readOnlyRootFilesystem: true`를 설정하고, 쓰기 경로용 크기 제한 `emptyDir` 3개를 마운트한다: `/run`(mount.nfs utab, StorageClass `nfs-csi`가 `nfsvers=3`(잠금 사용)로 마운트하므로 `start-statd`가 띄우는 `rpc.statd` pid/lock), `/var/lib/nfs`(statd `sm`, `sm.bak`, `state`), `/tmp`(컨트롤러 `--working-mount-dir=/tmp`). `privileged`, `SYS_ADMIN`, `Bidirectional` `pods-mount-dir` hostPath는 그대로이며 R417은 이 `nfs` 필드만 허용하도록 조정했다. 오프라인 `helm template` + post-render + `trivy config`(두 워크로드의 `nfs` KSV-0014 해소)와 `R440`(`check-csi-nfs-nfs-rootfs.py --mutation-verify`, 변이 10개 거부)으로 검증했으며, PVC 프로비저닝/마운트/언마운트/삭제 시험은 기록되지 않았다. 2026-12-20 로컬 클러스터에서 관측: `csi-nfs-controller`와 `csi-nfs-node`의 `nfs` 컨테이너는 `readOnlyRootFilesystem: true`이며 `/run`, `/var/lib/nfs`, `/tmp`가 마운트되어 있다.
- **병합 순서 (`D-KUBE-SYSTEM-LIMITRANGE`):** portal 라이브 컨트롤이 `kube-system` LimitRange/ResourceQuota(`kube-system-default-requests`, `kube-system-object-counts`)를 수용하면서 "다른 모든 네임스페이스는 전체 compute 쿼터를 가진다"고 명시하며, 해당 객체는 `gitops/resources/namespace-quotas.yaml`이 생성합니다. 따라서 이 브랜치(`feat/portal-compliance-live-controls`)는 `feat/namespace-netpol-quota-limits` 이후에 병합해야 합니다. NSA 2.0 / KISA-NET-01은 모든 NetworkPolicy에 KSV038 기록이 있는 ConfigAuditReport가 있을 때만 "no failure recorded"로 통과하며(아니면 확인된 개수와 함께 `not_evaluated`), CronJob Pod는 CronJob 이름으로 보고하고, OSS-updates 카탈로그는 metrics-server를 `platform-system`에서 찾습니다.

- **포털 라이브 Compliance 컨트롤: `limitranges` 읽기와 정확한 수용 31건 (`D-LIVE-CONTROLS`, `D-LIVE-LIMITRANGES`, R433):** `ClusterRole/narwhal-portal`에 core `limitranges` `get`/`list`를 추가한다(소유자 승인, Secret 규칙 없음, `check-portal-replicasets-rbac.py` 핀 갱신). 적용 전까지 NSA 4.1은 `rbac_not_granted`로 표시된다. 규칙과 NSA kube-bench 매핑 상세는 `portal/CHANGELOG-ko.md`와 `docs/common/compliance-hardening.md`에 있고 `check-portal-compliance-live-controls.py --mutation-verify`가 고정한다.

- **컨트롤 플레인 static Pod 루트 파일시스템 읽기 전용 (`D-CP-READONLY-ROOTFS`, CIS 5.2.4 / KSV014, R439):** kubeadm strategic patch 4종(`kube-scheduler`, `kube-controller-manager`, `kube-apiserver`, `etcd`)과 `02-init-cluster.sh` / `02-join-control-plane.sh`의 `kube-vip` static Pod 생성기에 `readOnlyRootFilesystem: true`를 설정하고, 볼륨은 추가하지 않습니다(각 컴포넌트는 기존 hostPath 마운트에만 씁니다). `control-plane-security-context.py`가 이를 렌더링하고 `false` 사전 설정은 거부하며, `ctr`/`crictl` 헬스 체크는 실행 중인 컨테이너 루트가 읽기 전용이 아니면 실패합니다. 신규 `check-control-plane-readonly-rootfs.py`(변이 19종), R426 스텁/기대값 확장. 실측 근거(2026-12-01, 단일 노드 로컬 클러스터; 적용 순서 scheduler -> controller-manager -> kube-vip(수동) -> apiserver -> etcd): 5개 컴포넌트 모두 `readOnlyRootFilesystem`과 루트 `ro` 마운트 상태로 Ready; apiserver CapEff `0x400`, 감사 로그 계속 증가; etcd CapEff `0x2`, NoNewPrivs 1, Seccomp 2; kube-vip CapEff `0x3000`, VIP `/readyz` ok, Lease 갱신 중; apiserver/etcd 재시작 동안 나머지 컨트롤 플레인 Pod는 `Leaderelection lost`로 1~2회 재시작(단일 노드에서 예상된 동작); `test-sso` 144/0, Argo 앱 61개 모두 Synced/Healthy. 신규 설치는 여전히 패치 3종만 배치하므로(`D-CP-ETCD-DEFER`) etcd 읽기 전용 루트는 `apply-control-plane-security-context.sh --component etcd`가 필요합니다.
- **비루트 `cilium-operator`에 쓰기 가능한 `/var/run/cilium` `emptyDir` 마운트 추가 (`D-CILIUM-OP-RUNDIR`, R431):** 차트 `1.19.4`의 `Deployment/cilium-operator`는 `/tmp/cilium/config-map`만 마운트하고(`readOnlyRootFilesystem` 미설정), `quay.io/cilium/operator-generic:v1.19.4`(`FROM scratch`)의 `/var/run`은 kubelet ServiceAccount 마운트로 `0:0 0755`가 되어 PR #850의 비루트 `10100:10100` 전환 후 `os.MkdirAll("/var/run/cilium", 0775)`가 조용히 거부되고 기동 시 `failed to listen on "/var/run/cilium/shell.sock": ... bind: no such file or directory` 오류가 기록됐다. `operator.extraArgs: ["--shell-sock-path="]` 대신 `scripts/cluster/03-cni-install.sh`와 `scripts/ops/reconcile-cilium-hardening.sh` 양쪽에 `operator.extraVolumes`(`cilium-run`, `emptyDir.sizeLimit: 16Mi`)와 `operator.extraVolumeMounts`(`/var/run/cilium`)를 동일 반영해 `scratch` 이미지의 `cilium-operator-generic shell`·`sysdump` 진단 기능을 보존했다. 오프라인 `helm template`, `trivy config`, `R431`(`check-cilium-operator-shell-sock.py --mutation-verify`, 변이 14건 거부)로 검증했으며, 2026-12-20 로컬 클러스터에서 관측: `cilium-operator`(v1.20.5)는 `/var/run/cilium`을 마운트하고 읽기 전용 루트 파일시스템으로 동작하며, 기동 로그 확인은 기록되지 않았다.
- **Grafana Tempo(`:3200`) 및 Loki(`:3100`) 데이터소스의 GitOps·부트스트랩 배포 연결 (`D-GRAFANA-TEMPO-DS`, `D-GRAFANA-DATASOURCES-OWNER`, R432):** `gitops/resources/grafana-datasources.yaml`(`ConfigMap/monitoring/grafana-datasources-extra`, `grafana_datasource: "1"`)의 Tempo URL을 실제 `Service/monitoring/tempo` HTTP 쿼리 포트인 `http://tempo:3200`(기존 `http://tempo:3100`)으로 수정하고 고정 `uid: tempo`·`uid: loki`, `tracesToLogsV2`(`k8s.namespace.name` -> `namespace`, `k8s.pod.name` -> `pod`, `filterByTraceID: false`) 및 Loki `derivedFields`(`TraceID` -> `tempo`)를 추가했다. 이를 소유하는 ArgoCD `Application/grafana-datasources`(`gitops/charts/narwhal-apps/templates/grafana-datasources.yaml`, `docs/common/upgrade-waves.json` 등록)와 `scripts/cluster/08-2-monitoring.sh` fail-closed 부트스트랩 적용을 추가하고, `scripts/test/lib/check-gitops-resource-ownership.py`(`R203`)의 잘못된 `k8s-monitoring` 예외를 제거했으며 `docs/common/unified-observability-contract.md`를 정정했다.
- **KISA-ETCD-02 2단계 — `platform-system/apisix-etcd` HTTPS 전용 mTLS, APISIX HTTPS 클라이언트, 부트스트랩 정합 및 fail-closed 롤아웃 드라이버 (`D-ETCD-MTLS`, `D-ETCD-TLS-EKU`, `D-ETCD-MTLS-ORDER`, `D-ETCD-MTLS-ROLLOUT-R3`, `D-ETCD-MTLS-HUNK-PATCH`, `D-ETCD-MTLS-BLOB-GUARD`, `D-ETCD-MTLS-ROLLBACK-CONVERGED`, `D-ETCD-MTLS-BOOTSTRAP-RETRY`, `D-ETCD-MTLS-GITEA-AUTH`, R400):**
  - `gitops/charts/narwhal-platform/templates/apisix-infra.yaml`에 `cert-manager` 인증서 `apisix-etcd-tls`(etcd v3.5.31 내부 gRPC-gateway 자가 연결용 `server auth`+`client auth` EKU, 루프백 프로브용 `127.0.0.1` SAN)와 별도 클라이언트 전용 `apisix-etcd-client-tls`(`client auth` 전용, 둘 다 `narwhal-ca-issuer`, `8760h`/`720h`, `sync-wave: "-1"`)를 추가하고 `apisix-etcd`를 `:2379` HTTPS 전용 + `--client-cert-auth=true` + `readOnly` Secret 마운트 + HTTPS+mTLS `etcdctl` `readinessProbe`로 전환했다.
  - `gitops/charts/narwhal-apps/templates/apisix.yaml`이 `https://apisix-etcd.platform-system.svc.cluster.local:2379`와 `deployment.etcd.tls`(`verify: true`, `/etc/apisix/etcd-tls` `readOnly` 필수 마운트)로 연결하도록 전환하고 `narwhal-root-ca-secret` 마운트를 `tls.crt` 전용으로 제한해 루트 CA 개인키(`tls.key`) 노출을 제거했다.
  - `scripts/cluster/08-1-networking.sh`에서 `cert-manager` + `narwhal-ca-issuer`(MetalLB·cert-manager 보안 컨텍스트 유지)를 `apisix-infra.yaml` 및 APISIX 앞으로 배치하고 `apisix-infra.yaml` 적용과 `deployment/apisix-etcd` 준비 대기에 fail-closed 유한 재시도 루프를 추가해 신규 설치가 즉시 HTTPS 전용 mTLS 상태로 기동하게 했다.
  - fail-closed 롤아웃 드라이버 `scripts/ops/apisix-etcd-tls-rollout.sh`와 헝크 패처 `scripts/ops/lib/apisix-etcd-tls-patch.py`(`run step1`/`run step2`/`run all`, 브랜치 SHA 기본값 제거, 모든 푸시 전 Gitea pre-state 블롭 단언·롤백 시 기록 원문 복원, 롤백 전 ArgoCD 동기화·리비전·블롭 검증, `curl -K -` stdin Gitea 인증·port-forward PID 검증, 재개 가능 `0700`/`0600` 상태 파일, `umask 077` 스냅샷 검증, `verify-renewal`), 오프라인 게이트 테스트+변이 자가검증(`scripts/test/lib/test-apisix-etcd-tls-rollout.sh`), 런북 `docs/runbooks/apisix-etcd-tls.md`, `docs/common/apisix-etcd-recovery.md` 갱신, `R400`(`scripts/test/lib/check-apisix-etcd-mtls.py --mutation-verify`)을 추가했다. 포털 `KISA-ETCD-02`(`D-KISA-ETCD02-NO-PASS`)는 후속 포털 레인에서 검토된 TLS 워크로드 스펙 다이제스트를 고정할 때까지 `warn`을 유지한다. 로컬 단일 노드 클러스터는 이 구성으로 동작한다. #873이 2026-11-30에 `run step1`과 `run step2`를 라이브로 수행한 결과(etcd HTTPS 전용, 평문 HTTP 거부, 클라이언트 인증서 없는 mTLS 거부)를 기록했고, #1085 라이브 시험(2026-12-16)은 main과 같았던 Gitea의 `apisix-infra.yaml` 사본으로 apisix-etcd 3.5.37을 롤아웃했다. 처음부터 mTLS를 적용하는 신규 설치는 v1.6.0 리허설에 포함된다.

- **CIS 5.1.1 `cluster-admin`·`kubeadm:cluster-admins` ClusterRoleBinding fail-closed 수용 확장 (`portal/src/lib/compliance.ts`, R395):** `fetchFrameworkContext()` / `classifyFrameworkCheck()`가 `ClusterRole/narwhal-portal`의 기존 읽기 권한으로 라이브 `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings`를 조회해 `clusterconfigauditreports`의 클러스터 범위 `ClusterRoleBinding` `KSV111` 항목을 `ACCEPTED_RBAC_BINDING_RULES`(`matchRbacBindingException`)로 검증하도록 확장했다(바인딩 이름·라이브 `roleRef`·정확한 `subjects`·`requireBootstrapMetadata` 일치 시에만 수용, 조회 실패/불일치 시 조치 대상 유지). `rbac-binding:cluster:ClusterRoleBinding:kubeadm:cluster-admins:accept`(`requireBootstrapMetadata: false`, `Group/kubeadm:cluster-admins` 고정, 이중 언어 `compliance.acceptedReason.kubeadmAdminBindings`), `R395`(`check-portal-exact-acceptance.py`), `docs/common/compliance-hardening.md`(45개 RBAC binding 규칙 표)를 갱신했으며, `KISA-RBAC-01`/`02`는 `requireBootstrapRule: true`로 기존 동작을 그대로 유지한다.

- **CIS 5.7.3 스테이트풀 워크로드 UID/GID 강화, NFS PV 소유권 이관 도구 및 정확 수용 (Lane E2/E3, `D-E2-PROM-UID`, `D-E2-KC-GID`, `D-E2-OPENBAO-ACCEPT`, R429):**
  - `monitoring/StatefulSet/prometheus-prometheus-stack-kube-prom-prometheus`와 `monitoring/StatefulSet/alertmanager-prometheus-stack-kube-prom-alertmanager`의 Pod `securityContext`를 차트 `86.2.3` 기본값 `1000:2000`(`fsGroup: 2000`)에서 `10100:10100`(`fsGroup: 10100`, `RuntimeDefault` seccomp)으로 전환했다(`gitops/charts/narwhal-apps/templates/prometheus-stack.yaml`, `scripts/cluster/08-2-monitoring.sh`, `KSV020`/`KSV021` 해소, 오프라인 `helm template` 및 `prometheus-operator` `v0.91.0` 소스 검증).
  - `iam/StatefulSet/keycloak`에 `runAsUser: 1000` 유지 + `runAsGroup: 10100`을 GitOps(`gitops/charts/narwhal-platform/templates/keycloak-cr.yaml`)와 부트스트랩(`scripts/cluster/11-keycloak.sh`)에 동일 반영해 루트 GID `0`을 제거했다(외부 DB 무상태 워크로드, `KSV021` 해소). `KSV020`은 `quay.io/keycloak/keycloak:26.5.7`이 `/opt/keycloak`을 `1000:0`(`g+rwX`)로 소유하고 기동 시 재증강하는 업스트림 제약으로 정확 수용했다.
  - `scripts/ops/migrate-pv-ownership.sh`를 추가했다(기본 dry-run, `--apply`, `--node [NAME=]USER@HOST`/`--local`, `--identity`, `--known-hosts`, 오퍼레이터 관리 StatefulSet용 `--operator-cr` `paused`/`replicas` 모드, 비-NFS PV 및 경로 이탈 차단, `-mindepth 1`로 `65534:65534` PV 루트 보존, 소유권 불일치 0건 검증, 정확한 롤백 명령 출력).
  - `portal/src/data/compliance-acceptance-rules.json`·`portal/src/lib/i18n.ts`·`docs/common/compliance-hardening.md`(64개 Config Audit 규칙 / 59개 워크로드)에 Harbor 6개 워크로드(`harbor-core`/`jobservice`/`registry`/`nginx`/`portal`/`redis` `KSV020`/`KSV021` `upstream`, `D-PSB-UID`/R410), `storage/StatefulSet/openbao`(`KSV020`/`KSV021` `accept`, 차트 `0.28.3` `100:1000` Raft PVC/`OnDelete` Shamir seal), `iam/StatefulSet/keycloak`(`KSV020` 단독) 정확 수용을 추가했다. 라이브 롤아웃·PV 이관·Trivy 확인은 이 릴리스에서는 라이브 검증하지 않았다.

- **CIS 5.1.2 시크릿 RBAC (D-CA-CILIUM-GW-OFF, R430):** 부트스트랩과 기존 클러스터 overlay에서 Cilium Gateway API와 TLS Secret sync를 비활성화한다. 앞선 `secretsNamespace.sync=false`에도 차트 1.19.4가 operator Secret 규칙을 렌더링했다. 2026-11-28 라이브 시험에서 Alloy Operator의 필수 ClusterRole 조회가 거부되어 Alloy CR이 Irreconcilable이 됐으므로 `ClusterRole/k8s-monitoring-alloy-operator` KSV041만 정확 수용하고, 부트스트랩/GitOps Alloy RBAC 변경은 origin/main으로 원복한다.
- **Keycloak Operator Secret RBAC 범위 축소 (D-KC-RBAC-NARROW, CIS 5.1.2 KSV041, R427):** 고정된 26.5.7의 Secret 외 ClusterRole 규칙은 보존하고, main controller의 기존 `iam` Secret Role을 유지하며 RealmImport Secret 작업용 `iam` Role을 추가했다. Bootstrap은 upstream manifest 적용 뒤 축소 manifest를 적용한다. GitOps는 Operator RBAC 객체를 소유하지 않는다. 2026-12-20 로컬 클러스터에서 관측: Keycloak Operator controller ClusterRole 2개에 클러스터 전역 `secrets` 규칙이 없다. Trivy 검증은 기록되지 않았다.
- **CIS 5.7.3 무상태 워크로드 UID/GID > 10000 조치 (Lane E1, `D-CIS-E1-*`, R428):** 부트스트랩과 GitOps 전반에서 무상태 워크로드를 `10100:10100`으로 전환했다: ArgoCD 무상태 6개(`argocd-application-controller`, `argocd-repo-server`, `argocd-server`, `argocd-applicationset-controller`, `argocd-notifications-controller`, `argocd-dex-server` 및 `copyutil` initContainer, `13-argocd.sh`; `argocd-redis` 유지), `kube-system/metrics-server`(`04-addons.sh` 단일 D10 JSON 패치), `iam/keycloak-operator`(`11-keycloak.sh` 전략 패치 및 R359/R370 갱신; `Keycloak` CR은 UID `1000` 유지), `platform-system`/`monitoring`/`devtools`의 Istio `waypoint` 프록시(`09-istio-ambient.sh` Gateway `infrastructure.parametersRef` `ConfigMap/waypoint-options`로 `istiod` 1.30.1 `files/waypoint.yaml`의 `1337:1337` 오버라이드). `prometheus-stack.yaml`과 `08-2-monitoring.sh`의 `grafana.securityContext`를 `runAsNonRoot: true`, `runAsUser: 472`, `runAsGroup: 10100`, `fsGroup: 472`로 설정해 NFS PVC 소유권(`UID/fsGroup 472`)을 유지하면서 `KSV021`을 해소했다. `scripts/cluster/lib/helm-plugins/csi-nfs-postrender/csi-nfs-postrender.sh`에서 `csi-nfs-node`와 `csi-nfs-controller` Pod 수준에 `runAsUser: 0`, `runAsGroup: 10100`을 설정해 `KSV021`을 해소하고(containerd 요건상 명시한 `runAsUser: 0`이 유발하는 `KSV105`는 정확 수용), `istio-system/ReplicaSet/istiod`(`KSV020`/`KSV021`)와 `istio-system/DaemonSet/ztunnel`(`KSV030`/`KSV104`)은 차트 `1.30.1` 미노출 사유로 정확 `upstream` 수용했다. 2026-12-20 로컬 클러스터에서 관측: Istio 구성요소는 `istio-cni-node`, `ztunnel`, `istiod`가 모두 1/1 Ready이고 Argo CD 앱 `istio-base`, `istio-cni`, `istiod`, `istiod-pdb`가 Synced/Healthy이며, `ztunnel`에는 `seccompProfile` 필드가 없고 root로 실행된다(위 수용 항목은 그대로 유지). 이 항목의 나머지 워크로드의 라이브 상태는 개별 확인하지 않았고 Trivy 재스캔은 기록되지 않았다.

- **워크로드 정확 수용과 kube-bench 비루트 실행 (R423 / lane B):** 고정된 CNPG v1.29.1에는 v1.31에서 추가된 토큰 자동 마운트 설정이 없어 정확한 DB 파드에 KSV036을 수용한다. kube-bench는 root로 유지한다. 라이브에서 시도한 비root 실행(UID 1000/10100, DAC_READ_SEARCH 유무, runAsGroup 10100)은 모두 스캔을 실패시켜, 정확한 CronJob 수용이 KSV010/012/020/021/022/023을 다룬다. 2.8.3 차트가 컨테이너 보안 설정을 노출하지 않는 Chaos Mesh controller-manager ReplicaSet의 세 체크도 수용한다.

- **Lane D operator RBAC 수용 (CIS 5.1.2/5.1.3, R424):** 기술 근거가 확인된 ClusterRole 6개의 Secret·와일드카드 규칙만 portal, 이중 언어 사유와 컴플라이언스 표에 기록했다. 검토에서 사유가 불충분하다고 판정한 4개 역할은 acceptance에서 제거해 actionable 상태로 남겼다. 네임스페이스 축소는 라이브 조정 검증이 필요하다. 2026-12-20 로컬 클러스터에서 관측: Cilium operator와 Keycloak Operator controller ClusterRole 2개에는 클러스터 전역 `secrets` 규칙이 없고, `k8s-monitoring-alloy-operator`만 configmaps, secrets, serviceaccounts, services에 대한 get, list, watch, create, update, patch, delete를 클러스터 전역으로 아직 가지고 있다.
- **Cilium 1.19.4 워크로드 보안 컨텍스트 강화 및 CoreDNS kubeadm 수용 정리 (`D-CILIUM-BPFFS-SELINUX`, `D-CILIUM-HARDENING`, R425):** `scripts/common/01-prerequisites.sh`에서 systemd가 마운트한 `/sys/fs/bpf`를 확인하고 `scripts/cluster/03-cni-install.sh`에서 fail-closed 검증 후 `bpf.autoMount.enabled=false`를 적용해 특권 `mount-bpf-fs` initContainer(`KSV003`/`KSV004`/`KSV017`)를 제거하고 `envoy.extraHostPathMounts`로 `cilium-envoy`의 `/sys/fs/bpf` 마운트를 복원했다. `cilium`과 `cilium-envoy`에 `RuntimeDefault` seccomp(`KSV030`/`KSV104`)와 `seLinuxOptions=null`(`KSV025`), `cilium-envoy`에 `runAsUser=0`+`runAsGroup=10100`(`KSV021`), `cilium-operator`에 비루트 `10100:10100`(`KSV012`/`KSV020`/`KSV021`), `hubble-ui`에 `runAsNonRoot: true`·`RuntimeDefault` seccomp·`capabilities.drop: [ALL]`(`KSV003`/`KSV004`/`KSV012`/`KSV030`/`KSV104`)을 적용했다. 기존 클러스터 반영용 `scripts/ops/reconcile-cilium-hardening.sh`(`--dry-run`/`--apply`, `D-CILIUM-RECONCILE-BASE`: `helm get values`로 라이브 사용자 값을 읽어 `yq` v4로 강화 오버레이만 deep-merge해 IPAM·`operator.replicas` 등 오버레이가 지정하지 않은 기존 설정을 보존하고, dry-run에서 unified diff와 서버 드라이런을 출력하며, `--apply`에서 4개 워크로드 롤아웃 대기 후 실패 시 자동 롤백 없이 정확한 `helm rollback` 명령을 출력)을 추가하고 `cilium`(`KSV017` 제거, `KSV001`/`KSV012`/`KSV020`/`KSV021` 추가)·`cilium-envoy`(`KSV105` 추가)·`cilium-operator`(`KSV009`/`KSV024`)·`hubble-ui`(`KSV020`/`KSV021`)·`coredns`(`KSV012`/`KSV020`/`KSV021`/`KSV022`/`KSV030`/`KSV104`) 정확 수용 규칙을 갱신했다. 2026-12-20 로컬 클러스터에서 관측: (현재 Cilium v1.20.5) `cilium` DaemonSet 파드는 `RuntimeDefault` seccomp를 쓰고, `cilium-envoy`는 `RuntimeDefault`, `runAsUser: 0`, `runAsGroup: 10100`이며, `cilium-operator`는 `runAsNonRoot`로 `10100:10100`, 읽기 전용 루트 파일시스템, `drop: [ALL]`, `RuntimeDefault`로 실행된다.
- **컨트롤플레인 정적 Pod 보안 컨텍스트 강화 및 kubelet `protectKernelDefaults` 활성화 (CIS 5.2.6/5.2.9/5.2.10/4.2.6, `D-CP-STATIC-POD-SC`, `D-CP-ETCD-DAC`, `D-CP-ETCD-OPTIN`, `D-CP-PATCH-ROLLBACK`, `D-KUBELET-KERNEL-DEFAULTS`, R426):** `scripts/ops/lib/kubeadm-patches/{etcd,kube-apiserver,kube-controller-manager,kube-scheduler}+strategic.yaml` 전략 패치로 컨트롤플레인 정적 Pod에 `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, Pod 수준 `seccompProfile: RuntimeDefault`를 정의하고 `02-init-cluster.sh`(`InitConfiguration.patches.directory`, 기본 3개 구성요소 스테이징), `02-join-control-plane.sh`(`--patches=/etc/kubernetes/patches`), 기존 클러스터 적용 스크립트(`scripts/ops/apply-control-plane-security-context.sh`, 기본 dry-run·반복 가능 `--component`·API 비의존 노드 측 `crictl`/`ctr`+로컬 HTTPS 및 `etcdctl endpoint health` 점검과 비차단 미러 파드 리포트·복구 전 `crictl logs --tail 300`/`crictl inspect` 또는 `ctr` 진단 저장·`<backup-dir>/patches/`의 사전 패치 내용 또는 `.absent` 마커를 통한 정적 Pod 매니페스트 및 `/etc/kubernetes/patches` 동시 자동/수동 `--rollback BACKUP_DIR` 복원과 구 백업 디렉터리 패치 미변경 보호)에 연결했다. 2026-11-29 노드 `sudo`·`kubelet` 저널 RCA 실측(2026-11-28 시험에서 `etcd`는 `12:29:55` 적용 후 `wait_health`를 통과했고 `12:32:11` `NET_BIND_SERVICE` 없이 적용된 `kube-apiserver`가 `12:32:51` `CrashLoopBackOff`에 진입했으며 `registry.k8s.io/etcd:3.6.6-0`의 `getcap`은 빈 값임)에 따라 `etcd+strategic.yaml`(`capabilities.add: [DAC_OVERRIDE]`, `D-CP-ETCD-DAC`: `harden-node-files.sh`의 `etcd:etcd` `0700` `/var/lib/etcd` CIS 1.1.12 / `KCV0059`를 유지하며 UID 0 `etcd`가 접근)을 복원하고 명시적 `--component etcd` opt-in(`D-CP-ETCD-OPTIN`: 기본 `--apply`에서 제외해 단일 노드 클러스터의 의도치 않은 전체 API 순단 방지)과 노드 로컬 `ctr`/`crictl` + `healthcheck-client` 인증서 기반 `/usr/local/bin/etcdctl endpoint health` 검증을 추가했으며, `etcd-narwhal-master-1` 정확 수용 규칙을 `KSV001`/`KSV003`/`KSV004`에서 `KSV022`/`KSV106`으로 갱신했다. apiserver는 v1.35.7 바이너리의 `cap_net_bind_service=ep` 실측(2026-11-28, v1.35.7 기준이며 1.37·1.38 바이너리는 다시 확인하지 않았고, 바이너리에 해당 capability가 없어도 유지하는 것은 무해하다; 라이브 CapEff `0x400`)에 따라 `NET_BIND_SERVICE`만 유지하고(`D-CP-APISERVER-FILECAP`, 별도 exact `KSV022` 규칙), `narwhal-master-1` 네 정적 Pod의 `KSV012`/`KSV020`/`KSV021`(kubeadm 1.35.7이 측정 당시 UID/GID 0으로 실행, 비루트 전환에는 알파 `RootlessControlPlane` 필요)을 정확 수용했다. CIS 4.2.6용 6개 sysctl(`/etc/sysctl.d/95-kubelet-kernel-defaults.conf`)은 `scripts/common/lib-kubelet-kernel-defaults.sh`로 `01-prerequisites.sh`·`02-init-cluster.sh`·`02-join-control-plane.sh`·`02-join-worker.sh`에서 kubelet 기동 전 영속화·검증한 뒤 `protectKernelDefaults: true`를 적용하며, 기존 클러스터용 `scripts/ops/apply-kubelet-kernel-defaults.sh`(기본 dry-run, 전체 노드 sysctl 선적용·검증 → 순차 kubelet 재기동 → `kubelet-config` CM 패치, `--rollback`)를 추가했다. 라이브 `--component etcd --apply` 시험은 2026-11-30에 처음 수행되었으나(잘못 표시된 ROLLBACK FAILED는 프로브 버그였고 이후 수정됨) etcd 적용은 2026-12-01에 성공했으며(위의 읽기 전용 루트 항목 참조), 재부팅 생존 검증은 기록되어 있지 않다.

- **EventRateLimit admission 활성화 (CIS 1.2.10 / AVD-KCV-0010, D-ERL):** kubeadm 초기화와 control-plane 조인에 서버/네임스페이스 이벤트 한도를 설정하고 기존 클러스터 적용 명령을 추가했습니다. 한도를 넘는 Event 쓰기는 HTTP 429를 반환합니다.

- **부트스트랩 CSI NFS sidecar 강화 (R417):** 4.13.2 Helm 설치 전에 저장소 스크립트의 Helm 4 `postrenderer/v1` 플러그인을 멱등 설치하고 `--post-renderer`에는 플러그인 이름을 전달한다. 플러그인은 sidecar 권한 상승 방지·지정한 읽기 전용 루트 파일 시스템을 fail-closed로 적용하고 모든 컨테이너 CPU limit을 기존 10m 요청의 10배인 100m로 설정한다. controller/node의 정확한 수용 근거는 실측한 root:root 0755 공유 CSI 소켓과 privileged SYS_ADMIN 마운트 플러그인이다. 레지스트리 신뢰 별도 결정 전까지 KSV125는 조치 대상으로 남기며, 기존 클러스터는 master-1에서 플러그인 설치와 같은 Helm upgrade를 실행해 반영한다.

- **Loki·Grafana 사이드카와 kube-state-metrics의 클러스터 전체 Secret 읽기 제거 (CIS 5.1.2/KSV041, R418):** 사이드카는 ConfigMap만 감시하고 각 차트의 ClusterRole을 같은 이름의 ConfigMap 전용 role로 교체했다. kube-state-metrics는 `secrets` collector만 뺐다. 저장소에 Secret 기반 rule·dashboard·datasource나 `kube_secret_*` 메트릭 사용이 없었고, 라이브에서 확인했다(대시보드 31/31 로드, kube-state-metrics up).
- **Falco `modern_ebpf`를 `privileged: true`에서 `leastPrivileged: true`로 전환 (`D-FALCO-LEAST-PRIV`, CIS 5.2.x/5.7.2, KSV001/KSV003/KSV004/KSV017/KSV030/KSV104, R371/R421):** `gitops/charts/narwhal-apps/templates/falco.yaml`(차트 `9.2.1`, GitOps 전용)에 `driver.modernEbpf.leastPrivileged: true`, `podSecurityContext.seccompProfile.type: RuntimeDefault`, 그리고 `containerSecurityContext`에 `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `capabilities.add: [BPF, SYS_RESOURCE, PERFMON, SYS_PTRACE]`를 설정했다(`D-falco-rofs` 및 `D-FALCO-NOISE` 유지). `portal/src/data/compliance-acceptance-rules.json`의 `cfg:security-system:DaemonSet:falco:accept`에서 해소된 `KSV001`, `KSV003`, `KSV017`을 제거하고, 차트 `pod-template.tpl`이 컨테이너·Kubernetes 메타데이터용 `/host/proc` `ptrace` 읽기가 containerd 기본 AppArmor에 차단되지 않도록 렌더링하는 `container.apparmor.security.beta.kubernetes.io/falco: unconfined`(`KSV002`)와 4개 커널 트레이싱 capability(`KSV022`)를 수용 목록에 반영하며 `portal/src/lib/i18n.ts` 및 `docs/common/compliance-hardening.md`의 기존 사유 뒤에 근거를 덧붙였다. `falco-9.2.1.tgz` 오프라인 `helm template` 및 `trivy config` 스캔과 R371/R421(`check-falco-least-privileged.py --mutation-verify`, 변이 21건 거부)로 검증했으며, 단일 노드 클러스터에서 라이브 검증(2026-11-27): Falco 1/1, 재시작 0, `CapEff 000000c001080000`, `NoNewPrivs 1`, `Seccomp 2`, scap_init 오류 없음, 15분간 모든 이벤트에 `k8s.ns.name`/파드/이미지 메타데이터 유지.
- **ArgoCD 권한 분리 1단계 (D-OWN-ARGO-STAGED, D-ARGO-SERVER-RO, D-ARGO-PROJECT-WHITELIST, R420; CIS 5.1.2/5.1.3 KSV041/KSV046/KSV048):** `gitops/charts/narwhal-apps/templates/argocd-server-rbac.yaml`(`scripts/cluster/13-argocd.sh` 부트스트랩과 단일 파일 공유)의 `ClusterRole/argocd-server`에서 클러스터 전역 `secrets`, 워크로드 `delete`/`patch`, `pods` `delete`, `batch/jobs` `create`, CRD 그룹 `resources: ["*"]`을 제거하고 명시적 복수 리소스명으로 대체했다(`velero.io` 복수명과 Trivy `sbomreports`/`clustersbomreports`는 라이브 `kubectl api-resources` 대조 대상). `pods/log` `get`과 `argoproj.io` 앱 수명주기 동사는 유지한다. `gitops/resources/argocd-projects.yaml`의 `AppProject/platform` `clusterResourceWhitelist`를 `*/*`에서 플랫폼 앱이 조정하는 정확한 12개 클러스터 범위 kind로 축소했다(부트스트랩 소유 `StorageClass`/`CSIDriver` 제외, `tenants`는 빈 목록 유지). 해소된 `ClusterRole/argocd-server` RBAC 수용 규칙을 제거하고 2단계(설계안 C) 재검토 전까지 `ClusterRole/argocd-application-controller`의 `KSV044`/`KSV046` 정확 수용을 추가했다. R420에서 16건의 변이를 거부한다. 2026-11-27 단일 노드 클러스터에서 라이브 검증: argocd-server의 클러스터 전체 Secret 읽기와 워크로드 쓰기 권한이 사라졌고(kubectl auth can-i), 앱 56개 모두 Synced/Healthy이며 `not permitted in project`가 없었다. test-sso 144/0. Trivy 재스캔은 저장소에 기록되어 있지 않다.

- **SeaweedFS를 UID/GID 10100으로 전환 (CIS 5.7.3, R419):** GitOps와 부트스트랩 양쪽에서 master, filer, S3, hostPath volume 서버를 UID/GID 10100 non-root로 실행한다. NFS CSI가 `fsGroup`을 적용하지 않으므로 StatefulSet 재시작 전에 NFS의 root 소유 항목을 `10100:10100`으로 정렬해야 한다. `01-prerequisites.sh`는 모든 노드에서 비어 있는 `/ssd/object_store`만 준비하며, 기존 데이터는 volume 서버를 내린 뒤 라벨된 노드에서 한 번 재귀 chown해야 한다. KSV020/KSV021 수용은 제거했고, KSV011은 CPU limit 미설정(D-sw-qos)으로 계속 수용하며 KSV023은 소유자가 승인한 hostPath로 수용한다. 2026-12-20 로컬 클러스터에서 관측: master, filer, volume, S3가 모두 UID/GID 10100, `runAsNonRoot`, `RuntimeDefault`로 4일 1시간째 실행 중이며 2026-12-20 Velero 백업은 Completed다.
- **CI 전용 포털 버전 스냅샷 및 행동 trace 검사를 `make test`에 포함 (R414).** 정적 검사에서 `node portal/scripts/gen-oss-versions.mjs --check`와 버전 일관성 trace를 제외한 모든 체크인 행동 trace를 baseline gate로 평가한다. 버전 trace는 CI에서 최신 일관성 증거를 바인딩하므로 제외한다. `completion_claim` 누락과 생성 JSON 불일치 변이를 검증한다.
- **Velero node-agent의 모든 capability 제거 (CIS 5.2.x, KSV003/KSV106):** 차트가 무시하는 `nodeAgent.privileged` 값을 제거하고 GitOps와 부트스트랩의 `containerSecurityContext.capabilities.drop: [ALL]`을 설정했다. node-agent 컨테이너가 CapEff 0인 상태에서 kopia 파일시스템 백업과 복원이 완료됐고 uid/gid 및 파일 모드가 보존됨을 실측했다(데이터 복사는 차트 기본 capability를 가진 볼륨별 data-path Pod에서 실행된다). 향후 uploader가 capability를 요구하면 새 백업·복원 실측 후 예외를 재평가해야 한다.
- **API 서버의 kubelet 서빙 인증서 검증 적용 (CIS 1.2.6/1.3.6, R416).** 컨트롤러 매니저의 서빙 인증서 회전 게이트를 명시한다. 각 컨트롤 플레인에서 등록된 모든 kubelet의 서빙 인증서를 확인한 뒤 API 서버의 CA 검증을 켜고, kubeadm 조인과 업그레이드에 사용할 설정에 저장한다. 운영 절차는 드라이런과 롤백을 지원한다.
- R410이 OpenBao와 Headlamp의 부트스트랩 Helm 차트 버전이 GitOps에 고정된 버전과 다르면 실패하도록 수정했다.
- **노드 에이전트 Pod 보안 강화 (Batch C, R411):** Istio CNI는 GitOps와 부트스트랩에서 RuntimeDefault seccomp를 설정한다. kube-vip 정적 Pod 생성 경로 두 곳은 UID 0과 기본 GID 10100을 지정하고, 모든 capability를 드롭한 뒤 NET_ADMIN/NET_RAW만 추가하며, 권한 상승을 끄고 Pod seccomp를 RuntimeDefault로 설정한다. MetalLB 0.16.1은 GitOps와 부트스트랩에서 speaker GID 10100과 `runAsUser: 0`을 명시해 containerd 샌드박스 생성 요건을 충족한다. kube-vip와 MetalLB는 병합 전 라이브 시험을 통과했고, Istio CNI는 차트 렌더로 검증했다. 시험 결과와 기존 노드의 kube-vip 적용 절차는 컴플라이언스 강화 문서에 기록했다.
- **kubelet 서빙 인증서의 클러스터 CA 서명을 단계적으로 적용 (CIS 1.2.6/1.3.6, R412).** Cilium 이후 고정 버전의 PostFinance 승인기를 배포하고 프로비저닝에서 받은 정확한 노드 이름과 사설 `/32` 주소를 사용한다. 리더 선출과 이벤트 권한은 `kube-system`으로 제한한다. 노드가 실제 제공하는 인증서를 클러스터 CA와 발급된 CSR로 검증한 뒤, 이후 조인에 사용할 kubeadm 설정을 게시한다. 기존 클러스터에는 운영 절차로 적용한다.

- **OpenBao agent injector와 Headlamp를 UID/GID 10100으로 실행 (pod-security Batch B, CIS 5.7.3 KSV020/KSV021, R410):** 두 워크로드는 상태가 없으므로 `injector.uid`/`injector.gid`(차트 0.28.3)와 Headlamp 본체 및 `ca-bundle` init 컨테이너(`runAsUser`/`runAsGroup`, 차트 0.46.0)를 기존 100(GID 1000/101)에서 10100으로 옮겼다. GitOps Application과 부트스트랩 설치(`08-4-storage.sh`, `08-3-security.sh`)에 함께 반영했다. OpenBao 서버는 Raft PVC 소유자가 100:1000이라 UID 100을 유지한다. Harbor nginx/portal은 의도적으로 바꾸지 않았다. 차트 1.19.1은 파드 UID 10000을 하드코딩하고, 유일한 설정 키인 `containerSecurityContext`는 PVC를 가진 core/jobservice/registry/redis와 공유되므로 R410이 여기에 UID를 두는 것을 막는다. 기존 파드는 다음 동기화 때 재시작되며, 키를 제거하면 되돌아간다.

- **ApplicationSet 컨트롤러의 Secret·ConfigMap 읽기 권한을 `devtools`로 제한 (CIS 5.1.2/KSV041, R409).** Argo CD 부트스트랩에서 클러스터 범위 `get/list/watch` 규칙 한 개를 제거하고 네임스페이스 권한을 보존한다. 기존 클러스터에는 필터링된 매니페스트를 재적용하면 반영된다. R409에서 렌더링과 세 가지 변이를 검증한다.
- **사용하지 않는 Istio reader RBAC와 Alloy logs의 Secret 접근 제거 (D-ISTIO-READER, D-ALLOY-RBAC, R407, R408; CIS 5.1.2 KSV041, 5.1.3 KSV046):** (1) `istio-base`와 `istiod` 양쪽(GitOps Application과 `scripts/cluster/09-istio-ambient.sh`)에 `global.enableReaderRBAC: false`를 설정해 `ClusterRole`/`ClusterRoleBinding` `istio-reader-clusterrole-istio-system`과 `ServiceAccount/istio-system/istio-reader-service-account`를 제거합니다. 기존 클러스터에서는 이 ServiceAccount가 부트스트랩 Helm 릴리스 `istio-base` 소유라 ArgoCD가 정리하지 않으므로 `helm upgrade istio-base` 전까지 남지만, ClusterRoleBinding이 사라져 연결된 권한은 없습니다. 차트는 이 객체들을 멀티클러스터 remote-secret 전용으로 문서화합니다. 변경 전 읽기 전용 라이브 확인: `istio/multiCluster` Secret 없음, 해당 ServiceAccount로 실행되는 Pod 없음(106개 중 0개), 토큰 Secret 없음, 노드·클러스터 각 1개, `meshNetworks` 비어 있음. (2) `k8s-monitoring.yaml`과 `08-2-monitoring.sh`의 `collectors.alloy-logs.rbac.rules`에 k8s-monitoring 4.2.0의 규칙 9개를 적되 `remote.kubernetes.*`용 규칙만 `[configmaps, secrets]`에서 `[configmaps]`로 좁혀, `k8s-monitoring-alloy-logs` ClusterRole이 클러스터 전체 Secret을 읽지 않게 합니다(라이브 `config.alloy`에 `remote.kubernetes` 없음, `discovery.kubernetes`는 `pod` role만 사용, 나머지 12개 규칙은 그대로). `k8s-monitoring-alloy-operator` ClusterRole의 Secret 권한은 별개로 유지됩니다. `helm template`으로 객체가 사라지고 나머지가 유지됨을 확인했습니다. 되돌리는 방법은 values 주석에 있습니다.

- **cert-manager, MetalLB controller, trivy-server, istiod 파드 보안 컨텍스트 강화 (pod-security Batch A, R405):** (1) `cert-manager`, `cert-manager-webhook`, `cert-manager-cainjector`에 명시적 `runAsUser`/`runAsGroup` `65532`를 추가했다(이미지 자체의 `nonroot` 사용자이므로 실행 중 신원은 바뀌지 않음, 차트 기본 `runAsNonRoot`·`RuntimeDefault` seccomp와 병합, `KSV020`/`KSV021`; `gitops/charts/narwhal-apps/templates/cert-manager.yaml`, `scripts/cluster/08-1-networking.sh`). (2) MetalLB `controller.securityContext`에 기존 `seccompProfile`을 유지한 채 `runAsGroup: 65534`를 추가했다(`metallb.yaml`, `08-1-networking.sh`, `KSV021`). (3) `trivy-operator.yaml`의 `trivy.server.podSecurityContext`에 `runAsGroup: 65534`를 추가했다(기존 seccomp·컨테이너 보안 유지, 부트스트랩 설치 없음, `KSV021`). (4) `istiod`에 최상위 `seccompProfile: RuntimeDefault`를 추가했다(`gateways.seccompProfile`은 `discovery` 컨테이너에 적용되지 않음, `KSV030`/`KSV104`; `istiod.yaml`, `09-istio-ambient.sh`). `istio-cni`는 변경하지 않았고, istiod의 `KSV020`/`KSV021`은 차트에 UID/GID 설정이 없어(이미지 사용자 `1337`) 남는다. 신규 `R405`(`check-pod-security-batch-a.py --mutation-verify`, 변이 22건)가 릴리스별 블록 단위로 GitOps·부트스트랩 값을 고정한다. `helm template`(cert-manager v1.20.2, metallb 0.16.1, trivy-operator 0.38.1, istiod 1.30.1)로 렌더 확인. 병합 전 라이브 시험(2026-11-26)에서 네 워크로드가 롤아웃됐고(cert-manager·MetalLB controller·trivy-server는 명시한 UID/GID 값으로, 실행 신원은 그대로; istiod는 RuntimeDefault seccomp) Trivy가 대상 체크를 `success: true`로 기록했다(istiod `KSV020`/`KSV021`은 의도대로 실패 유지).

- **내장 trivy-server가 클러스터 내 Harbor에서 HTTP로 DB를 받도록 수정 (D-TRIVY-SERVER-INSECURE, R405):** 차트 0.38.1(#807)은 서버의 `TRIVY_INSECURE`를 `operator.builtInServerRegistryInsecure`(기본값 `false`)로 렌더하는데, `harbor.devtools.svc`는 80번 포트의 평문 HTTP만 제공합니다. 서버 PVC의 DB 갱신 시점이 되자 `https://harbor…:443`을 재시도하며 CrashLoopBackOff에 빠졌습니다(2026-11-26 Batch A 라이브 시험 중 실측). `operator.builtInServerRegistryInsecure: true`로 라이브에서 해결했습니다(DB 다운로드, 파드 Ready, 재시작 0). 차트가 서버 파드의 `checksum/config`를 고정 해시로 두기 때문에, 이런 값이 바뀔 때 서버가 다시 뜨도록 `narwhal.io/trivy-server-config-rev` 파드 주석을 추가했습니다(D-TRIVY-SERVER-ROLL).
- **Chaos Mesh를 `chaos-testing`으로 제한하고 컨트롤러를 비루트로 실행 (D-OWN-CHAOS, D-CHAOS-OWN-RBAC, R406):** 차트 RBAC를 끄고 같은 Application에서 `gitops/resources/chaos-mesh-rbac.yaml`의 컨트롤러 전용 RBAC를 동기화한다. 실험 권한과 Secret 읽기는 네임스페이스에 한정하고 Secret 쓰기 권한을 제거한다. 컨트롤러는 UID/GID `65532:65532`와 `RuntimeDefault` seccomp를 사용한다. 클러스터 권한은 노드·PV·RemoteCluster 읽기와 SubjectAccessReview 생성이다. 2026-11-26 첫 수정의 라이브 시험에서 RemoteCluster 목록 조회 거부와 컨트롤러 재시작이 관측됐다. 새 RBAC는 로컬 렌더링과 R406을 통과했고, 병합 전 라이브 시험(2026-11-26)에서 컨트롤러가 12분간 재시작 0회·forbidden 로그 0건으로 동작했으며 `chaos-testing`에서 PodChaos pod-kill이 적용됐고 `devtools` 파드 삭제는 거부, RemoteCluster 읽기는 허용됐다. 다른 실험 종류(NetworkChaos, StressChaos, Schedule, Workflow)는 라이브로 시험하지 않았다.

- **`trivy-operator` `0.36.1`(차트 `0.38.1`) 업그레이드 및 리소스별 리포트 통과 체크 기록 활성화 (Phase 2, R388, R391, R404):** `gitops/charts/narwhal-apps/templates/trivy-operator.yaml`을 차트 `0.38.1`(`appVersion` `0.36.1`, `trivy` `0.76.1`, `node-collector` `0.3.1`)로 올리고 `trivyOperator.reportRecordFailedChecksOnly: "false"`(차트 `operator.yaml`이 Helm `with` 블록을 사용해 불리언 `false`가 누락되므로 문자열 `"false"` 필수)를 설정했으며, 차트(CIS/NSA)와 `gitops/resources/{pss,kisa}-compliance.yaml`의 모든 `ClusterComplianceReport`를 `reportType: summary`로 전환함(`D-CCR-SUMMARY`: `spec.compliance.controls` 매핑은 유지해 포털 1.1.28+가 리소스별 리포트로 직접 판정하도록 하면서 `etcd` 1.5 MiB 초과 및 업스트림 `FromDetailReport` `Success: false` 버그 회피). `scripts/airgap/images.txt`, `scripts/airgap/lib/image-digests.tsv`(`amd64`/`arm64` 멀티아치 인덱스 다이제스트), `scripts/verify/security-db-bundle-check.sh`(`0.76.1`), `VERSIONS.md`, `portal/src/data/oss-versions.generated.json`, `portal/scripts/gen-trivy-check-catalogue.mjs`, `portal/src/data/trivy-check-catalogue.generated.{json,sha256.json}`(`trivy-checks` `v1.12.2-0.20261012053351-ac85645895ed`, 165체크), 회귀 검사 `R388`/`R391`/`R404`(`check-trivy-pass-records.py --mutation-verify`, 변이 12종)를 함께 갱신함. 2026-12-20 로컬 클러스터에서 관측: 현재 operator `0.37.0`(차트 `0.39.0`), trivy-server `0.77.0`이며 Argo CD는 Synced/Healthy이고, VulnerabilityReport 21건(최신 2026-12-20T04:30Z)과 최신 ConfigAuditReport(08:05Z)가 있다.

- **`narwhal-portal` ClusterRole에 단일 CRD `gateways.gateway.networking.k8s.io` `get` 권한 부여 및 Portal Settings > OSS 업데이트 `OSS_UPDATES_UPSTREAM` 활성화 (R378, R394):** 오너 명시 승인(2026-11-24)에 따라 (1) `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml`의 `ClusterRole narwhal-portal`에 `apiGroups: [apiextensions.k8s.io]`, `resources: [customresourcedefinitions]`, `resourceNames: [gateways.gateway.networking.k8s.io]`, `verbs: [get]`만 의도적으로 확장 추가(`list`/`watch` 및 타 CRD 금지)해 `getOssClusterInventory()`가 `gateway.networking.k8s.io/bundle-version` 어노테이션을 읽어 `unknown: no-permission`을 해소하도록 했고, R378(`check-portal-replicasets-rbac.py --mutation-verify`, 변이 15종)과 R394(`check-portal-oss-updates-truth.py --mutation-verify`, 변이 27종)에서 `resourceNames` 핀과 `list` 확장/`resourceNames` 누락 거부를 고정했다. (2) `narwhal-apps` (`templates/narwhal-platform.yaml`)에서 `narwhal-platform` (`values.yaml`)으로 `provider`를 전달하고 `narwhal-portal` Deployment에 `OSS_UPDATES_UPSTREAM` 환경변수를 설정했다(기본/`vagrant` `"true"`, 에어갭 `kakao` `"false"`, `D-OSS-UPSTREAM`: 비인증 GitHub Releases API IP당 60 req/h 한도·Valkey 6시간/21600s 캐시·실패 10분/600s 캐시로 오프라인 시 `unavailable`/`upstream-failed` 감쇄, 탈출구: env 해제 또는 `provider=kakao`). ClusterRole은 로컬 클러스터에 라이브로 적용됨, 2026-12-20 관측: CRD `resourceNames` `gateways` `get` 규칙이 존재하며 `system:serviceaccount:devtools:narwhal-portal`을 가장했을 때 커스텀 리소스 `gateways`의 `get`은 `no`다(부여 대상이 CRD 객체이므로 예상된 결과). CRD 객체 `gateways.gateway.networking.k8s.io`에 대한 `can-i`는 `yes`이고(다른 CRD `httproutes.gateway.networking.k8s.io`는 `no`), 라이브 `OSS_UPDATES_UPSTREAM` 값은 기록되지 않았다.

- **`narwhal-portal` ClusterRole에 `apps/replicasets` 읽기 전용(`get`/`list`) 부여 및 포털 컴플라이언스 구 리비전 필터링 (R378, #727):** 오너 결정(2026-11-19)에 따라 `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml`의 `ClusterRole narwhal-portal`에 `apps` `replicasets` `get`/`list`만 추가(`watch`·쓰기 제외)해 포털 컴플라이언스가 `configauditreports`와 같은 요청 경로에서 별도 장기 캐시 없이 `/apis/apps/v1/replicasets`를 조회하고, `Deployment` 소유권·`spec.replicas == 0 && status.replicas == 0`·같은 `Deployment`의 더 높은 `deployment.kubernetes.io/revision` 형제 조건을 모두 만족하는 구 리비전의 `ConfigAuditReport`만 제외하도록 수정함(단독 ReplicaSet·0으로 축소한 현행 Deployment·종료 중인 파드·메타데이터 미상·목록 조회 실패/누락은 모두 fail-safe 유지 및 해시 접미사 예외 매칭 시 `Deployment` `ownerReferences` 검증); `docs/common/compliance-hardening.md`, `docs/common/lessons-log.md` 및 R378(`check-portal-replicasets-rbac.py --mutation-verify`, 전체 `narwhal-portal` ClusterRole 규칙 집합 고정 및 변이 10종 거부)를 갱신함. 로컬 클러스터에 라이브로 적용됨, 2026-12-20 관측: 라이브 ClusterRole에 `replicasets` `get`/`list` 규칙이 있고 `system:serviceaccount:devtools:narwhal-portal`을 가장했을 때 `replicasets`의 `get`/`list`는 `yes`, `watch`/`delete`는 `no`다.
- **5차 컴플라이언스 하드닝 (R375, #726):** `scripts/cluster/08-1-networking.sh`와 `gitops/charts/narwhal-apps/templates/apisix.yaml`의 `platform-system/apisix`에 `readOnlyRootFilesystem: true`를 적용하고, `init-conf` 초기화 컨테이너(`apache/apisix:3.15.0-ubuntu`, `cp -R /usr/local/apisix/conf/. /conf-rw/`) 및 `/usr/local/apisix/conf`(`cert/narwhal` 앞 순서), `/usr/local/apisix/logs`, `/tmp`, `/usr/local/apisix/{client_body,proxy,fastcgi,uwsgi,scgi}_temp` 쓰기 가능 `emptyDir` 마운트를 구성함. 오프라인 `helm template`(`apisix-2.13.0.tgz`)·R356/R375 및 일회용 파드 실증(measured 2026-11-19)으로 확인했으며 클린 인스톨은 아직 미실행(롤아웃 후 `scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system --divergence` 실행 필요). 로컬 단일 노드 클러스터 실측(measured 2026-11-19): 서비스 중인 APISIX Deployment를 읽기 전용 루트로 롤아웃했고 전후로 인그레스 호스트 6개가 모두 응답했으며 괴리 점검은 routes 26/26, upstreams 14/14, ssls 1/1이었다. 2026-12-20 로컬 클러스터에서 다시 관측: `apisix`와 `init-conf` 컨테이너는 `readOnlyRootFilesystem: true`, `runAsNonRoot`, `drop: [ALL]`, `RuntimeDefault`이며 이미지는 현재 `3.21.0-ubuntu`다. 클린 인스톨 검증은 아직 대기 중이며 v1.6.0 리허설에 포함된다. `alloy-logs` 수집기는 추가 capability 없이 동작한다(`capabilities.add: []`, D-alloy-caps. 키를 지우면 차트가 기본 14개를 다시 병합하므로 빈 값으로 유지): 10개 네임스페이스 로그가 계속 Loki에 도착했고 새 파드 로그도 수집됐으며 권한 오류는 없었다.

- **에어갭 보안 DB CA 번들 검증 및 문서화 (R372, #728):** `push-security-db.sh`에서 `--ca-cert` PEM 번들의 모든 인증서 블록을 조기 분할·검증하여 CRLF 및 블록 간 주석을 허용하고, 최소 1개 이상의 유효한 인증서가 있는 번들은 허용하되 만료/미도래 인증서 수량을 WARN으로 알리며, 인증서 블록 부재·X.509 파싱 실패 블록·유효 인증서 전무 시 파일 내용 유출 없이 거부하도록 개선함. 운영·DNS·재해복구 문서에서 존재하지 않는 `cert-manager` 대신 표준 `devtools` 네임스페이스에서 `narwhal-ca-cert`를 추출하도록 수정함.

- **4차 컴플라이언스 하드닝 (R371):** `falco.yaml`(GitOps 전용)의 `security-system/falco`에 `privileged: true`를 명시적으로 유지한 채 `readOnlyRootFilesystem: true`를 적용하고, `velero.yaml`·`08-4-storage.sh`의 `storage/velero` `node-agent`에 `readOnlyRootFilesystem: true`와 `/root`·`/tmp` `emptyDir`을 추가했으며, `05-nfs-quota-agent.sh`의 `nfs-quota-agent`에 차트 값으로 `podSecurityContext.seccompProfile.type=RuntimeDefault`, `securityContext.privileged=true`, `securityContext.readOnlyRootFilesystem=true`를 적용함. 로컬 단일 노드 클러스터 실측(measured 2026-11-19: Falco Ready·재시작 0회·테스트 파드 생성 후 2분간 이벤트 22건 탐지, Velero `velero-daily-full` 백업 1771/1771 및 PodVolumeBackup 2건 Completed·read-only 오류/재시작 0회, `nfs-quota-agent` Running·재시작 0회·전체 PV 쿼터 적용 및 history/cleanup 루프 정상 기동; 볼륨 데이터 복원과 클린 인스톨은 미실행).
- **3차 컴플라이언스 하드닝 (R370):** `velero.yaml`·`08-4-storage.sh`에서 `storage/velero` 서버에 `readOnlyRootFilesystem: true` 및 `/home/cnb` `emptyDir`(`velero-home`, 중복 `/tmp` 마운트 없음, `node-agent` 미변경)을 적용하고, `11-keycloak.sh`의 `iam/keycloak-operator` 전략적 패치에 `readOnlyRootFilesystem: true`와 `/tmp` `emptyDir`을 추가함(Keycloak StatefulSet 미변경). 로컬 단일 노드 클러스터 실측(measured 2026-11-18: Velero 전체 백업 1774/1774 완료, keycloak-operator 3.6초 기동 및 Keycloak CR Ready=True HasErrors=False; 이후 매시 kopia 저장소 유지보수 Job 2건이 읽기 전용 루트에서 완료됐고 Job 파드가 `/home/cnb`·`/tmp` 마운트를 상속함을 확인, ConfigMap 복원 4/4 완료; 볼륨 데이터 복원과 클린 인스톨은 미실행).
- **재설치 시 노드 파일 권한 유지:** `scripts/cluster/harden-node-files.sh`를 프로비저닝 경로(`02-init-cluster.sh`, `02-join-control-plane.sh`, `02-join-worker.sh`, `03-cni-install.sh`)에 non-fatal 및 멱등 호출로 연동하여 CIS 1.1.9, 1.1.12, 4.1.1, 4.1.7, 4.1.9 준수를 영속화함(R368; 클린 인스톨 검증 대기).
- **2차 컴플라이언스 하드닝 (R366):** `12-gitea.sh`의 모든 Gitea 컨테이너에 `runAsNonRoot`(`1000:1000`)을 적용하고, `tempo.yaml`·`08-2-monitoring.sh`에 `tempo.securityContext`(`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `drop: [ALL]`) 및 `/tmp` `emptyDir`를 구성하고 GitOps의 Tempo persistence를 부트스트랩 설치·라이브 StatefulSet과 일치시켰으며(`/var/tempo`의 10Gi `nfs-csi` 클레임. 값은 `false`였지만 적용된 적이 없음), `08-1-networking.sh`의 `apisix-ingress-controller`에 `runAsGroup=65532`를 보강했고(`apisix`/`apisix-etcd` 미변경), `velero.yaml`·`08-4-storage.sh`에 실제 `cnb` UID `1002`/GID `1000`으로 `runAsNonRoot: true`(`fsGroup`·`readOnlyRootFilesystem` 미설정 유지)를 적용함. `iam/keycloak`·`keycloak-operator` `KSV014`는 `upstream`으로 분류(오프라인 `helm template` 및 R362/R366 검증 완료, 2026-11-18 로컬 단일 노드 클러스터 적용: 파드 Ready, Tempo `/ready`, Velero 전체 백업 완료, ApisixRoute 17/17 동기화).

- **위 하드닝의 업그레이드 참고:** `apisix-etcd`를 롤아웃하면 재시작되고, 데이터가 `emptyDir`에 있어 APISIX 라우트가 모두 사라진다. 인그레스는 다음 APISIX 재시작 전까지만 동작한다(#714). 적용 후 APISIX 커스텀 리소스를 건드려 재동기화하고(`kubectl annotate apisixupstreams,apisixtlses,apisixroutes -A --all narwhal.io/resync=$(date +%s) --overwrite`) 인그레스 호스트 응답을 확인한다. etcd가 빈 상태에서 인그레스 컨트롤러가 재시작돼 리소스가 `ResourceSyncAborted`로 남으면 `scripts/cluster/lib/recover-apisix-resource-sync.sh platform-system`도 실행한다. `keycloak`과 `openbao-0`은 한 번 재시작한다(OpenBao는 `OnDelete`라 파드를 삭제해야 새 템플릿이 적용되며 자동 unseal이 뒤따른다). 기존 클러스터에서 `harbor-db-rw`·`gitea-db-rw`·`authentik-db-rw` Service는 ArgoCD가 정리하지 않으므로 Harbor와 Gitea가 직접 DB 호스트를 쓰는 것을 확인한 뒤 삭제한다.
- DevTools 컴포넌트 컴플라이언스 하드닝: Headlamp readOnlyRootFilesystem 및 ca-bundle 리소스, Kong 리소스, Chaos Mesh CPU 한도, Harbor portal/nginx/redis 리소스, Gitea 리소스, ArgoCD initContainers 리소스를 추가함(KSV014 -1건, KSV011/015/016/018 -48+건).
- Harbor/Gitea를 CNPG에 직접 연결하고 DB ExternalName 별칭 3개를 제거하며 CNPG 오퍼레이터 리소스를 설정함(요청 50m/128Mi, 제한 300m/256Mi).
- **자체 매니페스트 플랫폼 워크로드(`apisix-etcd`, `narwhal-portal`, `narwhal-portal-valkey`) 보안 컨텍스트를 강화함.** `apisix-etcd`에 `uid/gid/fsGroup: 10001`, `RuntimeDefault` seccomp, `allowPrivilegeEscalation: false`, `drop: [ALL]`, `readOnlyRootFilesystem: true`를 적용하고, `narwhal-portal-valkey`와 `narwhal-portal`(`runAsGroup/fsGroup: 1001`, `/tmp`·`/app/.next/cache` 쓰기 가능 `emptyDir`)에 `readOnlyRootFilesystem: true`를 설정했다. `check-workload-runtime-posture.py`(`platform-system:missingSeccomp` 2→1)를 갱신하고 `R352` 정적 회귀 검사를 추가했다(라이브 롤아웃은 미확인).
- **자체 RBAC 강화:** `platform-admin`의 Pod 로그를 읽기 전용으로 분리하고 Velero UI Role의 불필요한 Secret 접근을 제거함(R354).
- **Platform-system 네트워킹 워크로드 보안 강화 (Lane 4).** L2 모드 MetalLB의 미사용 frr-k8s 제거, speaker/controller 리소스 및 seccomp RuntimeDefault 추가, APISIX 최상위 리소스 이동 및 runAsUser 636 비루트 적용, APISIX Ingress Controller readOnlyRootFilesystem 및 UID 65532 비루트 적용, cert-manager 3개 워크로드 리소스 지정(D-NETWORKING-HARDENING).
- **Security & IAM 워크로드(`falcosidekick`, `trivy-operator`, `trivy-server`, `kyverno`, `keycloak`, `keycloak-operator`, istiod 기반 `waypoint` seccomp) 보안 컨텍스트 및 CPU 제한 강화.** 번들 Helm 차트와 Keycloak CRD로 검증된 non-root·capability·seccomp·`limits.cpu` 설정을 적용하고, `08-3-security.sh`와 GitOps 간 `kyverno` CPU 제한 패리티 및 `09-istio-ambient.sh`와 `istiod.yaml` 간 `gateways.seccompProfile.type: RuntimeDefault` 패리티를 맞췄다(Keycloak `KSV014` `readOnlyRootFilesystem`은 당시에는 쓰기 경로 라이브 검증 전까지 보류; R358/R359; 당시 오프라인 검증만 완료, 이후 Keycloak `readOnlyRootFilesystem`을 활성화해 라이브로 실측함: 위의 `D-KC-ROFS`/R438 참조).
- **모니터링 스택 컴플라이언스 강화 (prometheus-stack, k8s-monitoring, loki; Lane 6).** Prometheus Operator, node-exporter, kube-state-metrics, Alertmanager, Grafana(본체 및 사이드카), Alloy Operator, Alloy config-reloader에 리소스 requests/limits를 설정하고, Grafana 및 Alloy 컨테이너에 NET_RAW 제거·/tmp emptyDir 마운트 및 readOnlyRootFilesystem을 적용하며, loki-sc-rules 사이드카 CPU limit(100m)을 추가하고 08-2-monitoring.sh 부트스트랩 스크립트와 완전한 패리티를 구성함 (D-MON-HARDENING, R360).
- **GitOps 및 `scripts/cluster/08-4-storage.sh`에서 `storage` 워크로드(`seaweedfs`, `openbao`, `velero`, `velero-ui`) 보안 컨텍스트·리소스를 강화함(R362):** `seaweedfs-s3` non-root(`uid 1000`) + `emptyDir` 로그, `seaweedfs-master`/`filer` `runAsNonRoot: true`, SeaweedFS·OpenBao·Velero UI에 `readOnlyRootFilesystem: true` + `/tmp` `emptyDir`를 적용했다. Velero 서버에는 적용하지 않았다(kopia 클라이언트가 `$HOME` 아래에 쓰며, 읽기 전용 루트에서 저장소 유지보수 Job이 실패함). `seaweedfs-volume`·Velero `node-agent` 호스트/UID 계약은 유지한다. OpenBao injector는 차트의 노드별 anti-affinity가 단일 노드에서 surge 롤아웃을 교착시키므로 제자리 교체로 바꿨다, `openbao`·`openbao-agent-injector`·`velero`·`velero-plugin-for-aws`·`node-agent` CPU/메모리 requests/limits를 추가했다(single 클러스터 라이브 확인: 읽기 전용 루트에서 OpenBao unseal, 전체 백업 완료, kopia 유지보수 성공).

- **Kyverno 서명 Audit 대상을 서명 경로가 있는 포털 저장소로 한정함(#683).** `devtools`를 포함하고 미서명 타사·Narwhal 이미지는 제외하며 digest 변환 없이 태그를 허용한다. CycloneDX 검사는 유지한다. 라이브 확인: 타사 이미지 위반은 멈췄고, Kyverno는 포털 서명을 찾지 못한다고 보고한다. Cosign v3가 서명을 OCI referrer로 저장하는데 Kyverno 1.18.1이 이를 검증하지 못했다(#684, 레거시 형식 Cosign 서명과 CycloneDX 증명 게시(#745, #746, #749) 후 2026-11-19 종료). Audit 전용이다.

- **포털을 `narwhal-portal:1.2.0`으로 고정함 (출시된 v1.5.0의 1.1.15에서 변경; 1.1.16부터 1.1.43까지는 중간 핀).** 1.1.16부터 1.2.0까지의 포털 변경 사항은 `portal/CHANGELOG.md`에 정리되어 있다. 이미지 `ghcr.io/dasomel/narwhal-portal:1.2.0`은 cosign으로 서명되어 있고(공개 키 `scripts/airgap/keys/cosign.pub`) linux/amd64와 linux/arm64를 포함한 이미지 인덱스로 게시되어 있다(digest `sha256:9999bd236e770f04cfc2e394b6ac63437303085c35feb3fad2673acb8149cf3f`, `crane digest`로 측정했고 저장소 키로 `cosign verify`가 rc=0을 반환했다, 모두 2026-12-21). 이 핀의 라이브 롤아웃은 주장하지 않는다.

### 검증

2026-12-17과 2026-12-21에 측정했다. 각 결과는 해당 항목에 적힌 실행에만 해당한다.

- **실제 업그레이드 경로(2026-12-17, 오래 운영한 로컬 single-node 클러스터):**
  `scripts/ops/upgrade-k8s.sh`로 v1.36.8에서 v1.37.4를 거쳐 v1.38.0으로 올렸고, 먼저 백업했다(Velero
  daily-full, CNPG 백업, etcd 스냅샷). 두 단계 모두 PASS. 최종 상태: 노드 v1.38.0, etcd 3.7.3-0,
  CoreDNS v1.15.0, Argo CD 애플리케이션 62/62 Synced/Healthy, Certificate 6/6 Ready, `test-sso.sh`
  0 FAIL 0 WARN.
- **신규 설치 리허설(2026-12-21, 일회용 single-node VM, `NARWHAL_TOPOLOGY=single`, NFS 데이터 디스크
  60 GB):** `main`의 `fa07f168`에서 `scripts/up.sh` 실행. Phase 1은 13분, Phase 2는 첫 시도에
  완료, 전체 1시간 미만(재사용한 번들의 낡은 차트 파일이 설치돼 Phase 1에서 실패한 이전 실행이 있었음, 알려진 한계 참조). 결과: 노드 v1.38.0 Ready, Cilium v1.20.5, Argo CD 애플리케이션 62/62
  Synced/Healthy, Portal `narwhal-portal:1.2.0`(digest `sha256:9999bd23...`)이 준비되어
  `/api/health/ready` 200, `verify-cluster.sh` 133 PASS / 0 FAIL / 3 WARN(아래 Trivy 절차 이후; WARN은 알려진 kubelet 하드닝 격차(CIS 4.2.6/4.2.12/4.2.13), 단일 노드에서 VIP API 엔드포인트가 응답하지 않아 노드 로컬 주소로 대체한 것, OpenBao 스냅샷 수신자다),
  `test-sso.sh` 144 PASS / 0 FAIL, `verify-backup.sh` 16 PASS / 1 FAIL / 4 WARN. FAIL 1건은 클러스터마다
  활성화하는 OpenBao 스냅샷 수신자 키이다(`docs/runbooks/openbao-snapshot-backup.md`).
- **신규 설치의 Trivy DB:** Trivy DB를 Harbor로 복사하기 전까지 `trivy-server`는 CrashLoopBackOff
  상태이고 `verify-cluster.sh`는 FAIL 2건을 낸다. `trivy-db-refresh` CronJob(`17 */6 * * *`)이 첫
  실행(설치 후 최대 6시간 뒤)에서 복사하며, 바로 하려면
  `kubectl create job --from=cronjob/trivy-db-refresh <name> -n security-system`를 실행한다. 그 뒤
  `trivy-server`를 재시작하면 점검이 통과했다. 이 수동 Job으로 불변 skopeo 이미지가 신규 설치에서
  동작함도 확인했다.
- **저장소 테스트:** #1102에 기록된 전체 `make test`는 머지 전 head `4ee4af65`에서 604 PASS, 0 FAIL이었다.
  머지 커밋에서는 다시 실행하지 않았다.

### 알려진 한계

- **이 릴리즈에서 air-gap 설치는 검증하지 않았다:** air-gap 번들 빌드와 `AIRGAP=1` 설치 모두 실행하지
  않았다. air-gap이 아닌 설치에도 차트, 바이너리, 매니페스트가 든 번들 디렉터리가 필요하다
  (`scripts/airgap/check-bundle.sh`). 번들을 같은 위치에서 다시 만들면 이전 차트 `.tgz`가 정리되지
  않고, `scripts/common/lib-charts.sh`의 `chart()`는 glob 순서의 첫 번째 일치 파일(보통 가장 오래된
  버전)을 고른다. 설치 전에 오래된 버전을 지운다.
- **HA(3+3) 토폴로지는 이번 릴리즈 주기에 실행하지 않았다:** 실제 클러스터와 리허설 모두 single-node였다.
- **1.38 CNCF conformance는 실행하지 않았다:** 실행기와 고정 값은 있으나(#1088, R496) conformance 실행도
  제출도 하지 않았다(위의 conformance 항목 참조).
- **운영자 조치가 필요한 신규 설치 단계:** 검증 절의 Trivy DB 복사와 클러스터별 OpenBao 스냅샷 수신자
  설정.
- **이 릴리즈에서 실제 검증을 마치지 못한 항목**(#1101에서 이어받은 미해결 항목): Harbor, OpenBao,
  Keycloak의 PV 소유자와 Trivy 결과(CIS 5.7.3 Lane E2), KSV125 레지스트리 신뢰 결정, APISIX 노드 파일
  권한과 노드 파일 권한의 신규 설치 검증, 감사 로그 수집량·compactor 삭제·경보 발화, `OSS_UPDATES_UPSTREAM`의
  실제 값, Istio·Keycloak·Cilium 항목의 Trivy 재스캔.

## [1.5.0] - 2026-11-14

기본 HA 토폴로지에 단일 노드 로컬 개발 프로파일을 추가하고, 개편된 Portal 1.1.15와
알림 채널·인증·암호화 백업 연동을 배포한다.

### 업그레이드 참고

- **로컬 토폴로지를 명시한다(#662, #664).** 기본은 HA(컨트롤 플레인 3대 + 워커 3대)다.
  `NARWHAL_TOPOLOGY=single ./scripts/up.sh`는 10 vCPU / 24GB 개발 VM 한 대와 CNPG 인스턴스
  하나, 축소된 복제 수를 사용하며 HA를 제공하지 않는다. 전환하려면 데이터를 백업하고 기존
  VM 전체를 먼저 파기한다. 두 프로파일은 IP·VIP·NFS 경로를 공유한다.
  `docs/vagrant/operations.md` 17절 참조. 전체 파기는 로컬 NFS 디스크와 PV 데이터도 삭제한다.
- **기존 Keycloak 연동:** 문서의 Phase 2 경로로 `11-2-keycloak-config.sh`와
  `11-3-keycloak-clients.sh`를 재실행해 사용자 로그인 이벤트 30일 보존과 Portal 서비스 계정의
  `view-events` 권한을 적용한다(#648, #652). 보존하지 않은 과거 로그인은 복원할 수 없다.
  새 설치는 GitOps 시작 전부터 정규 HTTPS hostname을 써서 내부 `:9443` issuer 불일치를
  방지한다(#662).
- **OpenBao 암호화에는 운영자가 보관하는 키가 필요하다(#613).** GitOps는 수신자 지문을
  고정한다. 공개 수신자 인증서와 인증 전제조건은 클러스터에 있어야 하며 개인키는 오프라인에
  둔다. CronJob 설정이나 Velero `daily-openbao` 성공만으로 최신 raft snapshot과 복원 성공을
  입증할 수 없다. 재구축 후 `docs/runbooks/openbao-snapshot-backup.md`에 따라 각각 검증한다.
- **새 Harbor에는 보안 DB가 필요하다.** `trivy-db-refresh` Job을 확인하고 누락된 산출물은
  `scripts/airgap/README.md`의 fetch → promote(`--approved-by <운영자>`) → push 절차로
  반입한다. `push-security-db.sh --ca-cert`는 이제 `skopeo copy`에 올바른 인증서 디렉터리를
  전달한다(#664).
  `trivy-db-refresh` CronJob은 6시간마다 돌기 때문에 새 클러스터에서는 첫 실행 전까지
  `trivy-server`가 CrashLoopBackOff이다. `kubectl -n security-system create job
  --from=cronjob/trivy-db-refresh <이름>`으로 한 번 실행한다.

### 추가 및 변경

- 호스트와 게스트 `/etc/narwhal-topology`에 토폴로지를 기록해 환경변수 없이도 게스트 검증과
  재부팅 복구가 프로파일을 판별한다(#662). single 프로비저닝·복구는 컨트롤 플레인의 외부 LB
  제외 라벨을 제거해 MetalLB가 gateway IP를 광고하게 한다. HA는 라벨을 유지한다(#664).
- Portal 관리 Alertmanager receiver로 알림 채널 설정과 발화 경보 조회를 지원한다(#612, #614).
  Keycloak 로그인은 분할 레이아웃과 Beluga 심해 패널을 사용한다(#621, #639).
- Portal 사용자 목록은 실제 그룹과 보존된 로그인 이벤트를 읽고 이력이 없으면 세션으로
  대체한다(#643, #648). Architecture 상태는 워크로드 준비 상태를 사용하며 일회성 Job을
  숨기되 식별이 모호한 namespace 없는 telemetry는 보존한다(#649, #653).
- `show-credentials.sh`는 첫 Secret 조회 전에 Narwhal 클러스터인지 확인해 다른 kubectl
  컨텍스트를 거부한다(#661). 주간 GitHub Actions 증거 백필과 테넌트 뷰 회귀 검증을 추가하고
  (#616, #654), 에이전트 문서의 낡은 경로를 정리했다(#665).
- 이동한 busybox·valkey·kong 태그의 에어갭 다이제스트를 갱신했다(#611). 기존 생성 번들은
  현재 이미지 목록으로 다시 만들고 검증해야 한다(#663).

### 수정

- Harbor trivy-db 보존·GC 호출이 일시적 HTTP 5xx를 제한적으로 재시도하고(4xx는 재시도하지 않음),
  보존·GC가 끝내 실패해도 robot Secret `security-system/trivy-db-refresh`를 기록한다(#670). 새 HA
  설치에서는 `POST /retentions` 500 한 번으로 Secret이 빠져 `trivy-server`에 DB가 없었고, 새
  single 설치에서는 500이 세 번 난 뒤 재시도로 복구됐다.
- Gitea OAuth2, `narwhal` 조직과 팀 구성을 Recreate 롤아웃 완료 뒤에 수행하고, 파드 조회에서
  종료 중인 파드를 제외한다(#671). 새 single 설치에서 Gitea 파드가 아직 없어 이 단계가 건너뛰어져
  SSO 검사 4건이 실패했었다.

### 검증

로컬 Vagrant 클러스터에서 이 릴리즈 라인으로 새로 설치했다(2026-11-14).

- HA 3+3: 노드 6개 Ready, ArgoCD 앱 48/48 Synced/Healthy, `verify-cluster.sh` FAIL 0,
  `test-sso.sh` 160/160. 프로비저닝 중 수동 복구가 필요했다(마스터 2대의 apt lists 잠금,
  master-2의 NAT 주소 중복). Trivy Secret은 #670 전에 수동으로 복구했다.
- single: 무인 `up.sh` 1회(약 38분)로 설치, 앱 48/48 Synced/Healthy, `verify-cluster.sh` FAIL 0,
  호스트에서 HTTPS로 gateway 접속 확인(#664). `test-sso.sh`는 수정된 `12-gitea.sh`(#671)를 다시
  실행한 뒤 144/144 통과했다. #671 수정 자체는 아직 전체 신규 설치로 검증하지 않았다.
- `verify-cluster.sh`는 두 토폴로지 모두 WARN 1건을 낸다. VIP API 점검이 `vagrant` 사용자로
  admin.conf를 읽기 때문이며, VIP `/healthz`는 200을 반환했다.

### 알려진 한계

- **테넌트 조회 범위(#659):** 팀 매핑이 없는 개발자는 developer 역할의 기본 namespace 범위를
  사용하며, 배포 설정의 기본값은 넓다. 테넌트를 격리하려면 `roleDefaults`를 명시적으로 좁히고
  팀 매핑을 설정해야 한다. 이 릴리즈는 해당 기본 정책 문제를 고치지 않는다. 쓰기 권한과
  읽기 가시성은 서로 다른 범위 규칙을 사용한다.
- API 연결 장애 뒤 Keycloak Operator가 계속 NotReady일 수 있다(#656). 로컬 etcd 리더 변경의 원인으로 호스트 CPU
  경합이 의심된다(#660). 프로비저닝 중 무거운 호스트 테스트의 동시
  실행을 피하고 기존 장애 기록을 참고한다.
- 전체 백업 성공은 #657에서 추적 중이다. `PartiallyFailed`를 실패로 취급하고 전체 백업과
  복원 경로를 검증한다. 새 클러스터가 정상이라는 사실만으로 기존 장애를 종결하지 않는다.

### Portal 이미지

- **포털이 `narwhal-portal:1.1.15`으로 고정됨 (기존 1.1.9).** 1.1.10은 경보 페이지와 알림 채널 설정을
  추가하고(#610, #614), Trivy 데이터를 다시 가져온 뒤에도 부분 결과 안내를 표시한다(#505, #615).
  1.1.11은 Figma 분할 레이아웃 로그인(#619, #620)을 적용해 새 Keycloak 로그인 테마(#621)와 맞춘다.
  1.1.12는 Figma 앱 셸(그룹형 사이드바), 대시보드, 빈 상태 디자인을 적용한다(#624, #634).
  1.1.13은 아키텍처 페이지와 온보딩 플랫폼 아키텍처 그림을 다시 디자인하고(#640) 사용자 목록의 권한·세션 시각 표시를
  고친다(#641). 1.1.14는 아키텍처 상태를 워크로드 준비 상태에서 가져오고 일회성 Job을 숨기며(#646), Keycloak
  로그인 이벤트로 최근 로그인을 표시한다(#647). 1.1.15는 다른 네임스페이스의 동명 Job과 실제 서비스를
  구분할 수 없을 때 네임스페이스 없는 서비스 텔레메트리를 보존한다(narwhal#653).
  이미지는 저장소 키로 Cosign 서명되어 있다(index digest `sha256:88466fb2…`). 클러스터 bastion에서 이 고정을 적용하기 전에 digest로
  미러링해야 한다(`scripts/airgap/README.md`의 "Mirror a pin bump").
  로컬 Vagrant 클러스터는 ghcr.io에서 직접 pull한다.

## [1.4.0] - 2026-11-09

1.3.0 하드닝 이후의 안정화 릴리스. 노드 수준 OOM 종료, 호스트 디스크 증가, etcd/NFS I/O 사고 이후 로컬
클러스터를 다시 손봤다(8GB 워커 VM, 전용 NFS 데이터 디스크, 크게 줄어든 Trivy 스캔 쓰기량, 백업 경로와
모니터링 스택의 QoS와 분산 배치). Keycloak, Velero UI, 게이트웨이 관리자 UI는 이제 `cluster-admin` 그룹에
묶이고, 그동안 눈에 띄지 않던 장애(CNPG WAL 아카이빙, 메시 인증서, 오래된 Trivy DB 미러, Velero 백업, VM
디스크 증가)에 대한 경보가 추가되었다. 기존 클러스터에서 운영자 조치가 필요한 변경이 여러 개 있으므로
먼저 **업그레이드 참고**를 읽을 것.

### 업그레이드 참고

- **워커 VM 메모리가 8GB (#597).** `WORKER_MEMORY`가 6144에서 8192로 오르고(마스터는 6GB 유지) VM 합계가
  약 42GB라 호스트 RAM 48GB 이상이 필요하다(README). 실행 중인 VM은 예전 `memsize`를 유지하므로 기존
  클러스터는 워커를 한 대씩 롤링 재시작해야 한다: cordon과 drain, `vagrant halt <worker> && vagrant up
  <worker> --no-provision`, uncordon, 할당 가능 메모리가 약 7.3GiB인지 확인한 뒤 다음 워커. `narwhal-db`가
  이제 anti-affinity를 필수로 요구하므로(#590) drain 전에 CNPG primary 위치를 확인하고 그 워커에 있으면
  먼저 switchover하며, 워커 두 대를 동시에 내리지 않는다. 전체 절차와 롤백:
  `docs/vagrant/operations.md` 13절.
- **NFS export가 master-1의 전용 디스크로 이동 (#605, #606). 기존 클러스터는 소유자가 직접 수행하는 점검
  작업이 필요하다.** 디스크를 붙이려면 master-1을 꺼야 하고 그동안 NFS를 쓰는 모든 워크로드가 멈춘다.
  100GB 미만이면 30~60분으로 추정하며 측정하지 않았다. 먼저 Velero 백업, CNPG 논리 덤프, etcd 스냅샷을
  받고 `docs/vagrant/operations.md` 15절을 따른다(`docs/runbooks/nfs-xfs-migration.md`의 3~7단계를 재사용).
  **디스크가 이미 있는 머신에서 `NARWHAL_NFS_DISK_GB=0`을 쓰지 말 것:** 디스크 없이 부팅하면 루트
  디스크에 남은 옛 복사본을 export하므로 Vagrantfile이 중단한다. 새 클러스터는 디스크(기본 200GB)를
  자동으로 받는다.
- **Keycloak: 영구 master realm 관리자로 이전 (#598).** 새로 설치하면 Phase 2에서 자동으로 한다. 기존
  클러스터는 master-1에서 `scripts/cluster/11-1-keycloak-admin.sh`를 한 번 실행한다. `platform-admin`을
  만들고 자격증명을 `iam/keycloak-admin`에 저장하며, 새 계정이 관리 API를 호출할 수 있는지 확인한 뒤에만
  `temp-admin`을 삭제한다. 다시 실행해도 결과가 같다. 이전하기 전까지 스크립트는
  `iam/keycloak-initial-admin`으로 폴백한다. 절차와 복구: `docs/runbooks/keycloak-permanent-admin.md`.
- **168h 메시 인증서 TTL을 받으려면 ztunnel과 waypoint를 재시작 (#601).** 새 TTL은 클라이언트가 요청하므로
  동기화 전에 발급된 인증서는 `kubectl -n istio-system rollout restart daemonset/ztunnel`과 각 `waypoint`
  Deployment의 rollout restart 전까지 예전 24h 수명을 유지한다. `istio_agent_cert_expiry_seconds`가 604800에
  가까운지 확인한다. 절차: `docs/vagrant/operations.md` 14절.
- **`gitops/resources/narwhal-db.yaml`을 수동으로 적용 (#590, #602, #605).** CNPG `Cluster`는 어떤 Argo CD
  Application도 소유하지 않고 `14-gitops-bootstrap.sh`가 적용하므로, Gitea에 push하고 동기화해도 라이브
  객체는 바뀌지 않는다. `kubectl apply -f gitops/resources/narwhal-db.yaml`을 실행하면 호스트명 기준 필수
  anti-affinity, 더 긴 liveness와 isolation 점검, 명시적 메모리 requests/limits, PodMonitor가 적용된다.
  CNPG 인스턴스는 롤링 재시작된다. 먼저 두 인스턴스가 서로 다른 워커에 있는지 확인하지 않으면 하나가
  Pending으로 남는다.
- **새 차트를 Argo CD가 동기화하기 전에 `trivy-server` StatefulSet을 삭제 (#584).** 캐시가 `emptyDir`에서
  5Gi `nfs-csi` PVC로 바뀌었고 `volumeClaimTemplates`는 변경할 수 없다:
  `kubectl -n security-system delete sts trivy-server`(걸려 있는 동기화 재시도도 비운다). 이전 캐시에는
  잃어도 되는 데이터만 있었다.
- **Prometheus, Tempo, Loki를 한 번 재스케줄 (#586).** 새 preferred anti-affinity는 파드가 스케줄될 때만
  적용된다. `tempo-0`, `loki-0`, Prometheus 파드를 한 번에 하나씩 삭제하고 `kubectl -n monitoring get pod
  -o wide`로 배치를 확인한다. Tempo와 Loki는 영속 저장소 없이 돌므로 flush되지 않은 데이터는 OOM 재시작과
  마찬가지로 사라진다.
- **기존 클러스터에서 `08-5-registry.sh`, `11-2-keycloak-config.sh`, `11-3-keycloak-clients.sh`를 다시
  실행.** `08-5`는 Trivy DB 갱신이
  쓰는 Harbor robot 계정과 보존·GC 설정을 만든다(#603). `11-3`은 Velero UI JWT 서명 키를 생성하고(#555)
  `cluster-admin` 전용 로그인 흐름을 `velero-ui` 클라이언트에 연결한다(#599). `11-2`는 `narwhal`과 `master`
  realm의 `loginTheme`·`adminTheme`을 `narwhal`로 설정하며, 관리 콘솔 브랜딩에 필요하다(#572).
- **예전 스크립트로 미러링된 Gitea 디렉터리를 다시 push (#578).** 이 릴리스 이전의
  `push-to-gitea.sh <dir>`은 이미 있는 디렉터리를 중첩시키고(`<dir>/<basename>/...`) 삭제를
  전파하지 않았다. 해당 경로에 대해 다시 실행하면 이제 Gitea 사본이 정확히 교체된다.

### 추가

- **`csp/kakao-cloud/terraform/destroy-all.sh`로 Kakao Cloud 배포 전체를 삭제 (D-KAKAO-TEARDOWN).**
  `prevent_destroy` 가드 6개(공인 IP와 NFS 데이터 볼륨)를 풀고 `tofu destroy`를 실행한 뒤, 잡을 수 있는
  모든 종료(성공, 취소, 실패, Ctrl-C, TERM, HUP, QUIT; SIGKILL만 예외)에서 가드를 되돌린다. R292가 stub `tofu`로 동작을 검증한다. terraform README의
  "정리" 절에 전체 삭제로 사라지는 것을 데이터까지 정리했다. NFS 볼륨과 함께 NFS로 제공되는 모든 PVC가,
  SeaweedFS 객체 저장소가 있는 워커 디스크와 함께 클러스터 안 Velero·CNPG 백업이 사라진다. 거부된 VPC
  삭제(`ACTIVE`)와 오래 걸리는 삭제(`PENDING_DELETE`)를 구분하고, 수동 방법 B에는 볼륨 자체의 가드가
  전체 삭제를 막을 때 NFS 볼륨을 남기는 방법을 적었다.
- **master-1의 전용 NFS 데이터 디스크 (D-NFS-VMDK, #605, #606).** etcd와 NFS PV(사고 보고 기준 17개)가 VMDK
  하나를 같이 써서, NFS 쓰기 폭주 때 etcd WAL fsync가 8초를 넘겼고(2026-11-08) API 타임아웃, CNPG liveness
  재시작, failover가 이어졌다. Vagrantfile이 이제 sparse 200GB 디스크(`NARWHAL_NFS_DISK_GB`)를 붙이고
  `01-nfs-server.sh`가 이를 XFS(`prjquota`)로 포맷해 UUID로 마운트한다. `NFS_DATA_DEVICE=auto`는 파티션·마운트·
  파일시스템이 없는 디스크가 정확히 하나일 때만 고르고 아니면 실패한다. vmware_desktop에서는 `nvme0:1` vmx
  키와 `vmware-vdiskmanager`를 실행하는 `before up/reload` 트리거로 붙인다. `config.vm.disk`가
  vagrant-vmware-desktop 3.0.5에서 `vagrant up master-1`을 깨뜨리기 때문이다(#606). VirtualBox는 `vm.disk`를
  쓴다. 디스크가 이미 있는데 `NARWHAL_NFS_DISK_GB=0`으로 부팅하는 것은 거부된다(R327). 이전 런북은
  `docs/vagrant/operations.md` 15절이며 업그레이드 참고를 볼 것. 확인하지 못한 것: 새 `vagrant up`/`reload`,
  새 클러스터의 auto 디스크 선택, VirtualBox, etcd fsync가 실제로 개선되는지(두 VMDK가 같은 호스트 SSD에
  있다).
- **VM 디스크 증가 경보와 호스트 점검 (D-VM-DISK-GUARD, #582).** 게스트가 43G를 쓰는데 worker-3의 vmdk가
  호스트에서 298GiB에 이르렀다. 성장형 linked clone vmdk는 해제된 블록을 돌려주지 않고 NVMe는 discard를
  받지 않기 때문이다. `NodeDiskWriteRateHigh`는 워커의 6시간 평균 쓰기율이 30분 동안 20GB/일을 넘으면
  울린다. `scripts/ops/check-vm-disk.sh`는 VM별 호스트 vmdk 디렉터리와 게스트 `df`를 비교해 차이가 30G,
  vmdk가 120G 이상, 호스트 여유가 40G 미만이면 경고한다(`--strict`는 exit 1). `scripts/up.sh`는 경고만 하는
  모드로 실행한다. 회수 런북은 `docs/vagrant/operations.md` 12절(R309). 확인하지 못한 것: 실제 폭주에서
  경보가 울리는지.
- **영구 Keycloak master realm 관리자 (D-KC-ADMIN-573, #598).** 새 critical Phase 2 단계
  `11-1-keycloak-admin.sh`가 realm role `admin`만 가진 `platform-admin`(`temp-admin`과 같은 권한)을 만들고
  `iam/keycloak-admin`에 출력 없이 저장하며, `get realms/master`로 로그인을 확인한 뒤에만 `temp-admin`을
  삭제한다(두 이름이 같으면 거부). `11-2`, `11-3`, `13-2`, `test-sso.sh`, `verify-cluster.sh`,
  `show-credentials.sh`는 `keycloak-admin`을 먼저 읽고 `keycloak-initial-admin`으로 폴백한다. 포털과
  operator는 쓰지 않는다. 런북: `docs/runbooks/keycloak-permanent-admin.md`(R321). 확인하지 못한 것: `11-1`의
  실제 실행, Keycloak 파드 재시작 뒤 `temp-admin`이 다시 생기지 않는지.
- **Trivy DB 미러가 스스로 갱신되고 Harbor 저장 공간에 상한이 있음 (D-SECDB-AUTO, #603).** CronJob
  `trivy-db-refresh`가 6시간마다 돌며 `trivy-db:2`와 `trivy-java-db:1`만 digest를 고정한 skopeo 1.22.2로
  Harbor `trivy-db` 프로젝트에 복사하고, 이미 최신이면 건너뛰며, 승인자를 `auto-refresh`로 기록한다. 이
  프로젝트로 권한이 한정된 Harbor robot 계정을 쓴다(`08-5`가 생성). `08-5`는 저장소마다 최신 2개(untagged
  포함)만 남기는 보존 규칙과 GC 일정도 설정한다. egress가 없는 클러스터(Kakao)는 수동 fetch, promote, push
  게이트를 그대로 쓴다. 새 경보: `TrivyDbRefreshFailed`, `TrivyDbRefreshStale`(R322). 수동 경로도
  고쳤다(#550): `push-security-db.sh`가 이제 Harbor 관리자 자격증명으로 HTTPS 로그인하고, `08-5`는
  `trivy-db`에 저장소가 3개 미만이면 정확한 명령과 함께 경고한다(보안 대시보드와 컴플라이언스 인프라 화면이
  빈 상태였다). 확인하지 못한 것: 실제 CronJob 실행과 Harbor API 호출.
- **`trivy-server`가 오래된 미러 DB를 계속 다시 받으면 경보 (D-SECDB-STALE, #588).**
  `TrivyServerDbRedownloading`은 3시간 동안 파일시스템 쓰기량이 6e9바이트를 넘게 늘어날 때, 즉 다운로드가
  2회 이상일 때 울린다. 라이브 클러스터가 `trivy_*` 지표를 내지 않기 때문이다(R316). 갱신 절차는
  `scripts/airgap/README.md`에 있다.
- **Velero 지표와 백업 경보 (#511).** Prometheus에 `velero_*` 시계열이 없었다. Velero 차트의 ServiceMonitor를
  켜고, `velero-metrics` PeerAuthentication이 서버 파드의 8085 포트만 PERMISSIVE로 두며, NetworkPolicy는
  `monitoring`의 Prometheus 파드만 그 포트에 들인다. 실패, 부분 실패, 오래된 백업에 경보가 울린다.
- **CNPG 모니터링과 경보 (D-CNPG-MON, #602, #604).** `monitoring.enablePodMonitor`가 꺼져 있어 WAL 아카이빙이
  약 20시간 실패해도 아무도 몰랐다. `narwhal-db`가 이제 PodMonitor를 켜고 Prometheus는 모든 네임스페이스의
  PodMonitor를 선택한다. 새 경보: WAL 아카이브 적체(`cnpg_collector_pg_wal_archive_status{value="ready"}`가
  30분 동안 양수, critical), `CNPGMetricsUnavailable`(15분), `CNPGInstanceNotReady`,
  `IstioWaypointCertExpiringSoon`(인증서 잔여 24시간 미만, #601). 첫 WAL 경보는 라이브에 없는
  `cnpg_pg_stat_archiver_*` 시계열을 써서 울릴 수 없었고, #604가 라이브에서 확인한 지표로 바꿨다(R324,
  R326). `absent()` 때문에 항상 울리던 `CNPGClusterNotHealthy`도 고쳤다.
- **포털의 OSS 업데이트와 Trivy DB 상태 표시.** 설정에 OSS 업데이트 탭이 생겼다: 선언된 버전(`VERSIONS.md`의
  커밋된 스냅샷, `version-check.yml`이 검사), 실행 중인 버전, 업스트림 버전, 7일 cooling 규칙, 업그레이드
  이슈 본문을 만들어 주는 요청 흐름이 있으며 포털은 클러스터를 바꾸지 않는다(#552). 보안 대시보드에는
  cluster-admin 전용 Trivy DB 카드가 생겨 태그, 나이, 7일 SLO 기준 fresh/stale/missing을 보여 주고(#554),
  미러된 모든 소스를 나열하며 trivy-checks를 고정으로 표시한다(#570). Kyverno 정책 표는 Enforce와 Audit을
  설명하고, 설명·분류·심각도·규칙별 범위를 보여 주는 상세 패널을 연다(#547).
- **로컬 클러스터의 라이브 편집 포털 (#529).** dev Deployment를 차트에서 생성하고 field manager로 유지하므로
  Argo CD가 30초 안에 dev 이미지를 되돌리지 않는다. 낡은 수동 복사본 `skaffold dev` 매니페스트를 대체한다.
- **에어갭 흐름이 고정 버전을 라이브로 올리기 전에 digest 미러링을 요구 (#468, #515).** Kakao 노드는 업스트림
  egress가 없어서 bastion 미러에 이미지가 없는 채로 핀을 올리면 다음 재스케줄에서 `ImagePullBackOff`가
  났다. `narwhal-version-upgrade` 스킬, `scripts/airgap/README.md`("Mirror a pin bump"), 에이전트 규칙이 이제
  `skopeo copy --all --preserve-digests`와 노드 쪽 manifest HEAD를 요구하고,
  `scripts/test/check-mirror-pins.py`가 미러를 읽기 전용으로 점검한다.
- **`check-bundle.sh`가 정확한 차트 버전을 요구 (D-BUNDLE-PIN-VERSION, #528).** 예전 `falco`나 `headlamp`
  차트만 있는 번들이 통과해 로컬 `up.sh`가 약 40분 뒤 `14-gitops-bootstrap`에서 실패했다. 이제 `vagrant up`
  이전에 멈추고 빠진 `<chart>-<version>.tgz`를 하나씩 알려 준다.
- **Keycloak 로그인 테마를 포털과 통일, 관리 콘솔 브랜딩 (#572).** 로그인 테마는 이제 `keycloak.v2` 위의
  스킨으로 포털 토큰을 그대로 가져오고 Pretendard(OFL 라이선스)를 포함하며, 관리 콘솔에도 같은 브랜딩이
  적용된다. 테마 소스는 `narwhal-platform` 차트(`gitops/charts/narwhal-platform/keycloak-theme`)로 옮겨져
  ConfigMap 두 개와 체크섬 어노테이션으로 렌더링되므로 테마가 바뀌면 Keycloak이 롤링된다.
  `gitops/resources/keycloak-theme`은 제거했다. R306은 ConfigMap 키가 Keycloak CR이 마운트하는 키와
  일치하는지 검사한다.
- **`dev` 네임스페이스가 GitOps 관리 아래로 (D-DEV-OWNER, #534).** 새 Application `dev-namespace`가
  `dev-namespace.yaml`(메시 제외, `dev-quota`, `dev-limits`, RBAC)을 적용한다. 라이브의 `dev`에는 라벨, 쿼터,
  limits가 없었다. R301이 소유권과 sync-wave 순서를 검사한다.

### 변경

- **Falco가 모든 프로바이더에서 다시 활성화되고 0.39.2(차트 4.16.0)에서 0.45.1(차트 9.2.1)로 올라감
  (D-FALCO-045).** 0.39.2의 `modern_ebpf` 프로브가 커널 7.0에서 `scap_init`에 실패해 2026-07-08에
  비활성화되었다. 0.45.1은 업스트림 커널 7.0 수정(falcosecurity/libs#2997, falcosecurity/libs#3021,
  falcosecurity/libs#3086, falcosecurity/libs#3119)을 포함하며, 로컬 커널 7.0.14(linuxkit) 실행에서
  프로브를 열었고 0.39.2는 같은 환경에서 7월과 같은 증상으로 여전히 실패한다. 마이그레이션은
  breaking이다: 차트는 `falco.grpc`를 거부하고, 컨테이너 메타데이터는 `container` 플러그인에서 오며,
  falcoctl이 꺼져 룰(falco-rules 5.2.0)과 플러그인은 이미지에 내장된 것을 쓰고 런타임에 아무것도
  내려받지 않는다. falcosidekick은 서브차트 기본 2.32.0 대신 2.35.0을 쓴다(D-FALCO-SIDEKICK): 2.32.0은
  falcosecurity/falcosidekick#1366(취약한 Go 모듈, 2.34.0에서 수정)과 falcosecurity/falcosidekick#1390
  (다중 출력 레이스, 2.35.0에서 수정)을 고치기 전 버전이고, trivy CRITICAL/HIGH가 9/80에서 3/19로
  준다. Loki에는 JSON 라인(`format: json`)을 쓰고 포털이 이를 파싱하며, 포털의 priority 필터는
  falcosidekick이 쓰는 대문자 시작 라벨과 일치한다(기존 소문자 셀렉터는 아무것도 매칭하지 못했다).
  Alertmanager 출력은 `/api/v2/alerts`로 보낸다: 차트 기본값 `/api/v1/alerts`는 Alertmanager 0.27
  이상에서 410 Gone을 돌려줘(클러스터는 0.33.0 고정) Critical 알림이 모두 버려졌고, 실제
  Alertmanager v0.33.0에서 Critical 이벤트가 `GET /api/v2/alerts`에 `source=falco`로 보인다. 보안
  화면은 Ubuntu 26.04에서 런타임 이벤트 탭을 더 이상 숨기지 않고, `14-gitops-bootstrap.sh`도 그곳에서
  Falco를 제거하지 않는다. 클러스터가 아닌 로컬 Docker 랩(실제 Falco·falcosidekick·Alertmanager)에서
  확인했으며, 차트 타르볼·이미지 2개·GitOps push는 별도로 클러스터에 반영해야 하고, Ubuntu 26.04 /
  커널 7.0 Vagrant 박스와 Kubernetes CRI 경로에서의 Falco는 아직 관측되지 않았다.
- **포털이 `narwhal-portal:1.1.9`로 고정됨 (기존 1.1.0, 중간에 #467·#477·#481·#502·#520·#561·#580·#596이 1.1.1~1.1.8로
  고정, 1.1.9는 #608).** 1.1.9는 `lucide-react`를 1.66.0으로 올리고(#539) OSS 버전 목록에 `skopeo` 이미지를
  추가한다(#603). 사용자에게 보이는 기능 변경은 없다. 1.1.8 이하의 수정을 모두 포함한다. 이미지는 저장소 키로
  Cosign 서명되어 있다(index digest `sha256:72a1f4f4…`). 클러스터 bastion에서 이 고정을 적용하기 전에 digest로
  미러링해야 한다(`scripts/airgap/README.md`의 "Mirror a pin bump"). 로컬 Vagrant 클러스터는 ghcr.io에서 직접 pull한다.
- **워커 VM이 메모리 8GB, vCPU 4개, 베이스 box 0.3.1 (D-WORKER-MEMORY, #597, #531).** 워커 할당 가능 메모리가
  약 5.3GiB였고 2026-11-05~06에 노드가 커널 OOM killer에 반복해서 당했다. `WORKER_MEMORY`가 8192가 되었고
  64GiB 호스트에서 VM 합계는 36GB에서 42GB가 된다(R323). box `dasomel/ubuntu-26.04-xfs`는 0.1.0에서
  0.3.1(Ubuntu 26.04.1, 커널 7.0.0-42)로 올라가며, Vagrant Cloud가 2026-12-31에 box 호스팅을 끝내므로
  sha256이 있는 kube-ready-box GitHub Pages 카탈로그에서 받는다(D-BOX-CATALOG). 0.3.x는 arm64
  `vmware_desktop`만 제공한다. 업그레이드 참고를 볼 것.
- **Trivy 스캔이 노드 디스크에 쓰는 양이 크게 줄었음 (#574, #575, #584).** 매일 리포트가 만료되어
  (`scannerReportTTL` 24h) 약 114개를 다시 스캔했고 스캔 Job마다 약 1GB의 Trivy DB를 받아서 worker-3이 3일
  동안 517GiB를 썼다. 이제 `scannerReportTTL`은 168h, operator는 `builtInTrivyServer: true`(스캔 Job이 DB를
  받지 않고 서버에 질의)로 돌며, operator에 실제 리소스(requests 100m/384Mi, limit 1Gi)를 준다. 차트
  0.27.0은 예전 `operator.resources` 키를 무시했고 operator는 22시간에 33번 OOMKilled되었다.
  `operator.scanJobsRetryDelay`는 6h라서 docker.io 익명 쿼터에 걸린 스캔이 30초마다 재시도하지 않고,
  Velero 임시 워크로드(kopia maintain Job, 데이터 경로 파드)는 라벨로 스캔에서 제외되며, 서버 캐시는
  Velero 백업에서 제외된 5Gi `nfs-csi` PVC다. 라이브에서 변경 66분 뒤 스캔 Job의 쓰기는 0이었고
  `VulnerabilityReport`는 94개에서 114개로 늘었다. 24시간 측정은 하지 않았다. 이미 vmdk에 쓰인 공간은 제자리에서
  회수할 수 없다.
- **백업 경로가 노드 메모리 압박에서 살아남음 (D-sw-qos, D-datapath-qos, #583).** 2026-11-06 worker-3이 Velero
  백업 중 전역 OOM에 빠져 BestEffort `weed` filer가 죽었고 S3가 500을 돌려주어 PodVolumeBackup이 실패했다.
  SeaweedFS master, volume, filer, s3에 cpu·메모리 requests와 메모리 limits를 주고,
  `velero-node-agent-config`는 `loadConcurrency.globalConfig: 1`과 `podResources`를 설정한다. 스케줄, 볼륨
  정책, 백업 대상 볼륨은 그대로다(R310). 실제 백업 실행에 배포해 보지는 않았다.
- **Prometheus, Tempo, Loki를 워커에 분산하고 Loki를 Burstable로 (D-MON-QOS-LOKI, D-MON-SPREAD, #586).**
  셋이 모두 worker-3에 있는 동안 Prometheus가 약 3시간에 16번 OOMKilled되었고 Loki에는 requests와 limits가
  없었다. Loki는 requests 100m/256Mi, limit 768Mi(규칙 사이드카 10m/64Mi, limit 192Mi)를 받고, 셋 모두
  preferred(weight 100, required 아님) 호스트명 파드 anti-affinity를 받는다. 보존, 저장 크기, 스크레이프
  설정은 그대로다(R311). 업그레이드 참고를 볼 것. 확인하지 못한 것: 재스케줄 뒤 실제 배치.
- **메시 워크로드 인증서 수명이 168시간 (D-MESH-CERT-TTL, #601).** 호스트가 슬립하면 VM과 갱신 타이머가
  멈추고, 2026-11-07에 ztunnel 6개와 waypoint 3개가 만료된 인증서로 돌아 CNPG가 Ready가 아니게 되었으며
  WAL 아카이빙이 약 20시간 실패했다. TTL은 클라이언트가 정하므로 ztunnel의 `SECRET_TTL`을 168h로,
  waypoint에는 `meshConfig.defaultConfig.proxyMetadata`로 같은 값을, istiod의 `MAX_WORKLOAD_CERT_TTL`을
  720h로 두었고 GitOps와 `09-istio-ambient.sh`가 일치한다. 대가는 탈취된 워크로드 키의 유효 기간이 1일에서
  7일이 되는 것이다. `up.sh`는 호스트 슬립이 켜져 있으면 경고한다. 문서: `docs/vagrant/operations.md` 14절,
  `docs/common/troubleshooting.md` 10.2. ztunnel 인증서 만료는 경보가 없다(지표가 없고 Loki ruler에
  `alertmanager_url`이 없다).
- **Narwhal의 CNPG 클러스터가 anti-affinity를 필수로 요구하고 probe 지연을 견딤 (D-CNPG-AA-REQUIRED,
  D-CNPG-RESTART-AMP, D-CNPG-RESOURCES, D-CNPG-APPDB, #590, #605).** `narwhal-db`의 두 인스턴스가 한때 모두
  worker-1에 있어 워커 drain이 WAL 아카이빙을 막았다. `podAntiAffinityType`이 이제 `kubernetes.io/hostname`
  기준 `required`다. 대가: 워커 하나를 drain하면 쫓겨난 인스턴스가 갈 곳은 세 번째 워커뿐이고, 그 워커에
  requests 여유가 없거나 워커 두 대가 내려가 있으면 Pending으로 남는다(`docs/common/database.md`). liveness는
  약 120초를 기다리고 isolation 점검은 5초이며 메모리 requests와 limits를 명시했고(CPU limit 없음),
  `bootstrap.initdb`는 라이브 DB와 같은 `narwhal`/`narwhal`이다. 저장소에는 존재하지 않는 `authentik`이
  남아 있어 CNPG 기본 모니터링 쿼리가 `database "authentik" does not exist`로 모두 실패했다. `narwhal-db.yaml`과
  `07-cnpg.sh`를 함께 바꾼다(R313). 라이브 클러스터의 기본 쿼리 오류가 남아 있는지는 다시 확인하지 않았다.
- **`kyverno-policies`가 Kyverno가 채우는 필드만 무시 (D-KYV-IGNORE-NARROW, #589).** 예전
  `ignoreDifferences`는 Kyverno가 autogen 규칙을 spec에 주입한다고 가정해 규칙 본문,
  `validationFailureAction`, annotations, labels를 숨겼다. Kyverno 1.18은 이를 `.status.autogen`에 쓰고 Argo
  CD는 status를 비교하지 않는다. 라이브 정책 10개는 git과 Argo tracking annotation만 달랐다. 이제
  `admission`, `emitWarning`, `skipBackgroundRequests`, `allowExistingViolations`, verifyImages의 `useCache`와
  `signatureAlgorithm`만 무시하고, `add-default-securitycontext`는 `Audit`을 명시한다(라이브도 이미 Audit).
  `headlamp-policy`와 `narwhal-platform` 템플릿에는 같은 광범위한 목록이 남아 있다. ClusterPolicy 8개에 표준
  title, description, category, severity annotation을 추가했다(#569).
- **Harbor가 스캔 폭주를 견딤 (#567).** Trivy 스캔이 도는 동안 Harbor 구성 요소가 재시작되거나 굶지 않도록
  probe와 리소스 requests를 추가했다.
- **포털의 인증서 갱신 RBAC이 네임스페이스로 한정됨 (D-CERT-RENEW-NS, #592).** `certificates/status`의
  `update`를 `narwhal-portal` ClusterRole에서 빼고 Certificate가 있는 `devtools`, `platform-system`, `storage`
  세 네임스페이스의 Role과 RoleBinding으로 옮겼다(R318). 다른 네임스페이스의 Certificate는 갱신할 때 403이
  나며 포털은 이를 권한 없음으로 보여 준다. 그 네임스페이스에 Role을 추가하면 된다.
- **Gitea 브라우저 로그인이 Gitea 자체 Keycloak OAuth2 소스를 사용 (D-GITEA-OAUTH, #496, #498).** 이제 로그인할
  때마다 그룹이 매핑되고(`cluster-admin`은 사이트 관리자, `developer`는 `narwhal/Developers`, `viewer`는
  `narwhal/Viewers`, `guest`는 제한), 제거된 멤버십은 빠지며, 리버스 프록시 인증은 꺼졌다.
  `REVERSE_PROXY_TRUSTED_PROXIES`는 클라이언트 IP 신뢰용으로만 유지한다(D-GITEA-CLIENT-IP). 예전
  `gitea admin auth delete --name`은 그런 플래그가 없어 실행되지 않았고 재실행이 조용히 실패했다. 이제 헬퍼가
  소스를 제자리에서 갱신한다.
- **Headlamp를 v0.42.0에서 v0.46.0으로 올리고 내장 OIDC 자동 로그인 사용 (#497).** #478의 게이트웨이 스크립트
  주입을 대체한다.
- **게이트웨이 관리자 UI와 Velero UI가 `cluster-admin` 그룹을 따름.** Hubble, Prometheus, Alertmanager, NFS
  quota agent는 `cluster-admin` 밖의 모든 Keycloak 사용자에게 403을 돌려준다(예전에는 viewer를 포함한 모든
  realm 사용자가 Alertmanager silence를 만들 수 있었다, #535). Velero UI 로그인 자체는 `velero-ui/login`
  client role과 전용 `velero-ui-browser` 인증 흐름으로 `cluster-admin`에 한정된다(D-VELERO-UI-LOGIN-563,
  #599). 복사한 browser 흐름 안의 게이트는 SSO 쿠키 세션이 건너뛰므로 이 흐름은 해당 클라이언트에만
  연결한다. OpenBao와 Velero UI 루트에 직접 들어가면 쿼리 문자열이 없을 때 `/sso`로 리다이렉트한다(#472).
  관리자 최상위 권한: `cluster-admin`은 Grafana `GrafanaAdmin`과 Keycloak `realm-admin`을 받고, 권한
  매트릭스는 developer가 네임스페이스나 노드를 조회할 수 없다고 정정했다(#548).
- **Kakao 외부 ingress가 master 로드밸런서를 경유 (D-INGRESS, #473).** 클러스터는 그대로인데 worker LB 공인
  IP가 인터넷에서 응답하지 않게 되었다. master LB는 같은 APISIX NodePort로 80/443을 전달하고 14개 도메인이
  모두 응답했다. master ingress 타깃 그룹에는 health monitor가 없어 master가 죽으면 간헐적 실패가 날 수
  있다. `INGRESS_LB=worker`로 예전 경로로 돌아간다. `setup-hosts-kakao.sh --apply`는 먼저 443 포트를
  점검한다(`SKIP_PROBE=1`로 우회).
- **kube-apiserver OIDC가 모든 컨트롤 플레인 노드에 적용되고 kubeadm 업그레이드에도 유지됨 (#500, #521, #523,
  #495).** master-1에만 `--oidc-*` 플래그 7개가 있어서 Service가 master-2나 master-3으로 가면 Dashboard,
  Headlamp, kubectl 토큰이 401로 실패했다. `11-4b`가 노드마다 플래그를 쓰고(원자적 이동, 제한된 `readyz`
  대기), `11-4c`가 `kubeadm-config`의 `ClusterConfiguration`에 병합해 `kubeadm upgrade`가 유지하며,
  `distribute-join-kakao.sh`는 컨트롤 플레인이 합류하기 전에 CA 해시를 비교하고,
  `11-3-keycloak-clients.sh`는 critical Phase 2 단계다.
- **1.1.1 이후 포털 변경 (#475, #479, #501, #514, #546, #547, #549, #556, #559, #566, #581).** 아키텍처와 클러스터
  페이지가 projected SA 토큰으로 인증하고, 권한 표가 역할 기본 도구를 보여 주며, 보안 페이지가
  `VulnerabilityReport`를 페이지 단위로 가져오고(한 응답이 10.7MB로 8MiB 한도를 넘었다) 429에서 재시도하며
  부분 결과를 표시하고, 매트릭스의 sticky 열이 불투명해지고, DORA 리드타임이 분 단위 정밀도를 유지하며
  Argo CD가 최신 작업에만 phase를 기록하므로 오래된 이력 행은 대시로 표시되고, 리드타임은 새
  `gitea-portal-api` 게이트웨이 규칙(토큰 인증된 GET과 POST, 세 경로만, R305)으로 Gitea를 읽고 Helm 소스 앱은
  N/A로 표시하며, 비용 서비스 분석이 모든 파드를 귀속시킨다(kube-state-metrics가 이제 파드 라벨을 내보낸다).
  이 기간에 1.1.6~1.1.9가 릴리스되었고 1.1.9는 lucide-react 업데이트, OSS 목록의 `skopeo` 항목, 8GB 문구를
  담고 있다(#607).
- **`push-to-gitea.sh <dir>`이 디렉터리를 정확히 미러링하고 삭제를 전파 (D-GITOPS-PUSH-DIRS, #578).**
  2026-11-05에 이 스크립트가 이미 있는 대상을 중첩시켜 Keycloak이 12시간 동안 테마를 마운트하지 못했다.
  이제 clone 안의 대상을 지운 뒤 복사하며 `..`와 절대 경로는 거부한다. 경로 없는 mirror-all 모드는 Gitea
  저장소에만 있는 리소스가 있으므로 의도적으로 추가 전용으로 남겼다(R308). 라이브 Gitea에서는 실행해 보지
  않았다.
- **운영 문서를 1.3.0 동작에 맞춤 (#451, #452, #541).** 재해 복구 절차가 더 이상 "데이터 손실 없이"를
  약속하지 않고, `vagrant destroy` 전에 클러스터 밖에 받아 둘 사본과 복원되지 않는 것(Velero에서 제외된 5개
  볼륨, 클러스터 내부 SeaweedFS는 외부 백업이 아님)을 데이터별로 적는다. 릴리스 안내와 색인,
  `operations.md`의 Velero 명령, OS와 containerd 서술을 바로잡았다. Falco arm64 TOCTOU 경고(arm64에는
  `creat`와 `open`이 없어 `libpman`이 붙이지 못함)는 `openat`, `openat2`, `connect` 프로그램이 붙으므로
  무해하다고 문서화했다.
- **포털 브라우저 E2E 잡이 15분 뒤 종료되고 `harden-runner`가 v2.22.3으로 고정 (D-job-timeout, #465, #508).**
  차단된 egress 때문에 checkout이 두 번 약 25분 멈췄다. egress 정책과 허용 목록은 그대로이고 타임아웃은
  여전히 게이트를 실패시킨다.

### 수정

- **Falco가 플랫폼 자체 클라이언트의 API 서버 연결로 Loki를 뒤덮지 않음 (D-FALCO-NOISE).** 0.45.1 롤아웃
  20시간 뒤 라이브 Loki에 이벤트 47,180건이 쌓였고 그중 47,178건이 번들 NOTICE 룰 "Contact K8S API Server
  From Container"였으며, 모두 API 호출이 본업인 컴포넌트에서 나왔다. 이 룰에 `customRules`
  (`/etc/falco/rules.d`에 마운트)로 정확한 (네임스페이스, 이미지) 쌍 8개(velero-ui, narwhal-portal,
  keycloak-operator, kyverno, headlamp, Kubernetes dashboard auth·web, cloudnative-pg)에 대한 예외를 하나
  추가했다. 그 밖의 파드는 그대로 탐지하고, priority 바닥은 바꾸지 않았으며, kube-apiserver 감사 로그에는
  이 클라이언트들의 쓰기와 secrets·configmaps·serviceaccounts·RBAC 객체 읽기가 계속 기록된다(그 밖의 읽기는
  감사되지 않는다). 실제 falco:0.45.1 이미지의 `falco -V`와 로컬 랩(docker.io가 아닌 5쌍은 조용하고 다른
  네임스페이스·이미지는 여전히 탐지, docker.io 3쌍은 랩의 Docker 엔진이 CRI와 달리 `docker.io/` 접두사를
  떼어 문법만 확인)에서 검증했고 R291 A11이 예외를 고정한다. 정적 변경만 포함하며
  DaemonSet은 다음 동기화에서 롤링되고, Kakao 클러스터에서의 동작은 아직 관측되지 않았다.
- **istio-cni가 ambient 등록을 재시도하고 verify 스크립트가 ztunnel에 거부된 kubelet probe를 표시
  (D-576-DETECTION-RETRY, D-576-PROBE-DENY, #576, #577).** 노드 재시작 뒤 ztunnel이
  `storage/seaweedfs-volume-0`과 `storage/openbao-agent-injector`의 kubelet probe를 거부했다(정책
  `istio_converted_static_strict`). istio-cni 에이전트가 노드 부팅 중 시작한 파드를 놓칠 수 있기 때문이다.
  volume 파드의 headless DNS 레코드가 빠져 kopia가 `unexpected EOF`로 실패했고 Velero 백업이 위험해졌다.
  Application과 `09-istio-ambient.sh`에 `enableAmbientDetectionRetry: true`를 설정했고,
  `verify-cluster.sh`가 거부를 보고하며, `troubleshooting.md`에 복구 단계가 있다(R307). 실제 노드 재부팅에서는
  실행해 보지 않았다.
- **플랫폼 `*Down` 경보가 울릴 수 있게 됨 (D-DOWN-WORKLOAD, #525, #526).** KeycloakDown, ArgoCDDown,
  HarborDown, GiteaDown, TraefikDown은 존재하지 않는 `kube_pod_labels` 시계열(kube-state-metrics가 파드
  라벨을 내보내지 않았다)과 조인해서 어느 것도 울릴 수 없었고, TraefikDown은 APISIX로 대체된 컴포넌트를
  보고 있었다. 이제 워크로드 가용성을 확인한다.
- **`loki-canary` DaemonSet 비활성화 (D-LOKI-CANARY-DISABLE, #587, #591).** `lokiCanary`는 차트의 최상위
  키인데 중첩된 `monitoring.lokiCanary.enabled: false`가 무시되어 모든 노드에서 canary가 돌았다(R315).
- **OpenBao OIDC가 저장되지 않으면 Phase 2가 멈춤 (#544).** 최초 프로비저닝에서 `auth/oidc/config`가 issuer
  불일치(`...:9443/realms/narwhal`)로 거부되었고 `&& echo ok || echo WARN`이 실패를 삼켜 OpenBao SSO가
  `could not load configuration`으로 실패했다. 이제 블록이 `set -e`로 돌며 10초 간격 6회 재시도 뒤 exit
  1하고, `test-sso.sh`는 OpenBao에 `auth_url`을 요청해 Keycloak realm URL일 때만 통과한다. `:9443` issuer의
  원인인 bootstrap Keycloak CR(스킴 없는 hostname, `strict: false`)은 고치지 않았다.
- **Kakao의 매끄러운 SSO와 SSO 점검 (#478, #494, #548, #533, #593).** bastion dnsmasq가 실패하면 다시
  시작하고 네트워크를 기다린다(노드가 apiserver용 Keycloak issuer를 해석하지 못했다). 비어 있는 Keycloak
  클라이언트 시크릿 읽기는 이제 빈 Secret을 쓰지 않고 스크립트를 실패시킨다(`grafana-oidc-secret`과
  `gitea-oidc-secret`이 비었던 원인). Argo CD `policy.default`를 비워 guest가 거부되고(예전에는 애플리케이션
  46개를 볼 수 있었다), Harbor가 OIDC 인증서를 검증하며, Harbor `developer`와 `viewer` 그룹은 OIDC가 켜진 뒤
  매핑된다(예전에는 `db_auth`에서 실행되어 조용히 거부되었고 그 사용자는 프로젝트 접근이 없었다).
  `test-sso.sh`는 HTTP 200 안에 담긴 Dashboard API 403을 거부로 판정하고, `08-6-tls-routes.sh`는 CA가
  실제로 바뀐 때만 `harbor-core`를 재시작한다. 새 `docs/common/sso-accounts.md`가 시드 계정과 문제 해결을
  설명한다.
- **포털 인증서 갱신이 동작 (D-CERT-RENEW-ISSUING, #549).** 설정, 인증서, 갱신이 항상 실패했다. 포털이
  cert-manager 웹훅이 5분 미만을 거부하는 `spec.renewBefore: "1s"`를 패치했고 인증서를 `get`만 할 수 있었다.
  이제 `cmctl renew`처럼 `PUT /status`로 reason `ManuallyTriggered`의 `Issuing=True`를 설정하고,
  ClusterRole에는 `certificates/status`의 `update`만 추가했다(#592가 네임스페이스 세 곳으로 좁힘).
- **Velero 스케줄이 `emptyDir` 볼륨을 건너뜀 (#422, #455).** kakao-narwhal에서 PodVolumeBackup 115개 중
  107개가 `emptyDir` 볼륨이었고 백업 창에서 약 9,770초를 썼다. 이제 `velero-volume-policy` ConfigMap이
  이를 건너뛴다.
- **Kakao에서 Cost 페이지가 가격을 계산 (#493).** 포털 1.1.1 이상은 `COST_*` 키 8개가 없으면 503을 돌려주는데
  `13-2-narwhal-portal-bindings.sh`는 3개만 설정했다. 이제 프로바이더별로 8개를 모두 설정한다.
  `node-collector`는 에어갭 인벤토리에서 추적한다.
- **라이브 테스트 스위트가 거짓 실패를 보고하지 않음 (#510, #518, #524, #530, #536).** oauth2-proxy와 Traefik
  ForwardAuth의 죽은 점검을 제거하고, 와일드카드 TLS 점검이 올바르게 확장되며, ambient 네임스페이스
  목록이 `09`가 등록하는 것과 일치하고(`dev`는 의도적으로 ambient가 아님), 파싱할 수 없는 Keycloak 로그인
  폼은 통과가 아니라 실패한다. `test-sso.sh --section=acl`에 게이트웨이 관리자 UI 4개에 대한 라이브 점검
  16개를 추가했다.

### 보안

- **Velero UI가 공개된 키로 세션에 서명하거나 모두에게 manage-all을 주지 않음 (#555, #594, #599).** 앱이
  `AUTH_SECRET_PASSPHRASE`가 설정되지 않아 업스트림의 하드코딩된 JWT passphrase로 폴백했으므로 누구나 토큰을
  만들 수 있었다. 이제 `11-3`이 `openssl rand -base64 32`로 키를 만들어 `velero-ui-oauth`에 넣는다(예전 키로
  위조한 토큰은 401). `POLICY_FILE_PATH`는 있는데 정책 파일이 없어서 guest를 포함한 로그인 사용자 누구나
  백업을 만들고 삭제할 수 있었다. 정책은 이제 `g,cluster-admin,manage,all`이고 파일이 없으면 파드가
  시작하지 않는다. 게이트웨이는 `POST /api/backups/download`(업스트림에 정책 점검이 없고 guest가 실제 다운로드
  URL을 받았다. 일괄 다운로드는 사라짐)와 `DELETE /api/settings/velero/plugins/:name`(UI가 호출하지 않는
  업스트림 stub)에 403을 돌려준다. 앱이 자체 OAuth를 쓰므로 실제 경계는 `cluster-admin` 전용 로그인
  흐름(#599)이다. `/api/stats/*`, `/api/form/*`, `/api/settings/velero/*`, `/api/config`는 로그인할 수 있는
  사람이면 누구나 호출할 수 있고, 업스트림 CORS는 여전히 모든 origin을 반사하며,
  `docs/common/app-sso-permission-matrix.md`에 엔드포인트 노출을 기록했다.
- **게이트웨이 관리자 UI가 `cluster-admin` 밖의 사용자를 거부 (#535, #536, #545).** 공용 `gatewayAdminOnly`
  헬퍼가 `openid-connect` 앞에서 클라이언트가 보낸 `X-Userinfo`를 지우고 뒤에서 그룹을 확인한다. R302는 이제
  모든 차트, raw 매니페스트, plugin config, global rule을 렌더링해 다른 차트에서 제한이 없는 라우트를
  잡는다.
- **포털 의존성을 공개된 권고 이후 버전으로 올림.** Keycloak 로그인 경로의 Auth.js(`next-auth`
  5.0.0-beta.32, `@auth/core` 0.41.3)에서 설정 오류 시 인증 점검이 fail open되는 것을 포함한 critical
  권고 두 건(#461), `zod` 4.6.7과 `undici` 7.30.1(#471), `fast-uri` 4.2.3(#492)을 반영했고 쓰이지 않는 `hono`
  override를 제거했다(#543).
- **Keycloak이 임시 bootstrap 관리자를 더 이상 유지하지 않고 (#598), Harbor가 OIDC 인증서를 검증한다
  (#548).** 추가와 수정 항목을 볼 것.

### 알려진 이슈

- **이미 커진 호스트 디스크는 제자리에서 회수할 수 없음 (#574, #582).** 한 번 쓰인 vmdk는 할당된 채로 남고
  linked clone은 줄일 수 없다. 워커 VM을 다시 만들어야 공간이 돌아온다(`docs/vagrant/operations.md` 12절).
  worker-2처럼 Trivy 스캔 쓰기로 계속 커질 수 있다(#574·#575 이후, #584 이전에 컨테이너 쓰기 24시간 21GB 중
  18GB가 측정되었다).
- **`docker.io/*` 이미지의 Trivy 스캔 Job이 UNAUTHORIZED로 실패**한다(익명 pull 쿼터; velero, busybox,
  dashboard 이미지, #575). 스캔 Job마다 Java DB도 여전히 쓴다.
- **라이브 클러스터에서 확인하지 못한 것:** Trivy 갱신 CronJob과 Harbor 보존(#603), Keycloak `11-1` 이전(#598),
  새 `vagrant up`에서의 NFS 디스크 연결(#606), 노드 재부팅에서의 ambient 감지 재시도(#577), Harbor CA
  재시작(#593), Dashboard의 200 안 forbidden 점검(#593), 재스케줄 뒤 모니터링 배치(#586), 메모리 압박에서의
  백업 경로(#583).
- **ztunnel 인증서 만료에는 경보가 없고** (#601), 168h TTL은 탈취된 워크로드 키의 수명을 1일에서 7일로
  늘린다.
- **워커를 drain하면 CNPG 인스턴스가 Pending으로 남을 수 있다.** 남은 여유 워커에 자리가 없거나 워커 두 대가
  내려가 있는 경우다(#590).
- **Headlamp와 Kubernetes Dashboard는 `platform-admin` 바인딩을 유지한다.** 내장 `cluster-admin`으로 넓히는
  것은 소유자 결정을 기다린다(#548).

## [1.3.0] - 2026-10-22

보안 강화 중심의 릴리스. 에어갭 번들과 오프라인 업그레이드 번들에 무결성 검증 체인이 추가되어 승격 전에 검사되며,
ArgoCD, Gitea, RBAC, OpenBao, Keycloak, APISIX, NFS, `database` 신뢰 경계가 강화되었고, 이 경계가 퇴행하지 않도록
정적 CI 게이트가 다수 추가됨. 기존 클러스터나 번들에서 운영자 조치가 필요한 변경이 여러 건 있으므로 먼저
**업그레이드 참고**를 읽을 것.

### 업그레이드 참고

- **다이제스트 인벤토리 도입 이전에 만든 에어갭 번들은 다시 저장해야 함 (#337).** `02-save-images.sh`가 이제
  `images.digests.json`을 기록하며, `09-verify-bundle-completeness.sh`는 이 파일이 없거나, 형식이 잘못되었거나,
  정렬되지 않았을 때, 이미지에 항목이 없을 때, `oci/` 디렉터리가 기록되어 있지 않을 때, 다이제스트 또는 플랫폼이
  일치하지 않을 때 실패(fail closed)함. 이전에 저장한 번들은 `02`를 다시 실행하기 전까지 `09`에서 실패하며,
  `05`(로드)는 변경 없음.
- **`09`가 모든 OCI 레이아웃의 바이트를 읽음 (#336, #338).** manifest, index, config blob의 해시를 재계산하고,
  레이어 존재 여부와 크기를 확인하며, 심볼릭 링크된 blob을 거부하고, 다이제스트로 고정된 ref가 고정된 다이제스트를
  유지하도록 요구하며, 이미지 config의 `os/architecture`가 기록된 `collapsed_to` 플랫폼과 다르면 실패함
  (amd64 번들에 arm64 이미지가 들어간 경우 이제 거부됨).
- **업그레이드 번들 승격이 번들 생성 시각과 출처에 대해 fail closed로 동작 (#335).**
  `promote-upgrade-bundle.sh`는 `created_at`이 `UPGRADE_BUNDLE_MAX_AGE_DAYS`(기본 90, 허용 범위는 0 초과 3650
  이하이며 0은 검사를 끄지 않음)보다 오래되었거나, 없거나, 형식이 잘못되었거나, 미래 시각이거나,
  `provenance.author` / `provenance.source_repo`가 비어 있는 번들을 거부함. 이 값을 올리는 것은 검토를 거친
  결정이어야 함. `--rollback`은 검증기를 실행하지 않으므로 신선도 검사를 적용하지 않음.
  `scripts/airgap/lib/`의 샘플 매니페스트는 2026-08-01과 2026-08-25 날짜이므로 기본 상한을 통과하는 기간이
  각각 2026-10-30, 2026-11-23까지임. CI는 이 상한을 적용하지 않음.
- **업그레이드 번들 매니페스트 검증이 더 엄격해짐 (#318, #321, #324, #327, #331).**
  아티팩트 ID는 유일하고 비어 있지 않아야 하며, 다이제스트 길이는 알고리즘과 일치해야 하고, 승격 시 검토된
  라이선스 정책이 강제되며, 라이선스만 바뀐 변경도 dry-run diff에 나타나고, 후보 번들에서 제거된 의존성이
  보고됨. ID가 중복되거나 비어 있거나, 다이제스트 길이가 틀렸거나, 라이선스 정책을 위반한 매니페스트는 승격 시
  거부됨.
- **이미지 목록 수집이 엄격해짐 (93161df, #222).** 번들된 차트를 렌더링하지 못하면(따라서 hook/Job 이미지를
  수집하지 못하면) `01-generate-image-list.sh`가 중단됨. 로컬 반복 작업에서는 `AIRGAP_ALLOW_INCOMPLETE=1`로
  해제할 수 있음. `up.sh`는 VM 작업 전에 `check-bundle.sh`를 실행하며 호스트 아키텍처용 번들이 없으면 일찍 중단됨.
- **에어갭 Trivy가 클러스터 내 Harbor에서 DB를 가져옴 (9377dee, #302, #320).** 취약점 DB, Java DB, 정책 번들을
  더 이상 `ghcr.io`에서 실시간으로 받지 않음. `scripts/airgap/lib/fetch-security-db.sh`,
  `promote-security-db.sh`, `push-security-db.sh`로 준비해야 함(Harbor 프로젝트 `trivy-db`). 미래 시각이거나
  형식이 잘못된 신선도 증거는 거부됨.
- **ArgoCD Application이 더 이상 `default` AppProject에서 실행되지 않음 (6ead267).** `13-argocd.sh`가 새
  `platform`, `tenants` AppProject(`gitops/resources/argocd-projects.yaml`)를 적용하며 적용하지 못하면 실패함.
  목록에 없는 네임스페이스나 리포지토리를 지정한 Application은 동기화 시점에 거부됨. `developer` 역할은 `13-argocd.sh`와 `narwhal-platform`
  GitOps 차트(`argocd-config.yaml`) 양쪽에서 `tenants/*`만 `sync`할 수 있으며, 자가 복구 Application이 제한을 더 이상
  되돌리지 않음(#342). `portal-reader`의 `sync */*`는 의도적으로 유지됨. R246이 전체 정책 줄 집합을 포함해 두 소스를
  고정함. 라이브 클러스터에서는 확인하지 않음. 알려진 이슈 참고.
- **`narwhal-gitops`가 비공개 Gitea 리포지토리가 됨 (52dbb8d).** ArgoCD는 전용 `argocd` 계정과
  `read:repository` 토큰(리포지토리 Secret으로 등록)으로 읽으며, 최초 push 이후 `main`은 push 허용 목록으로
  보호됨. `14-gitops-bootstrap.sh`를 다시 실행하면 기존 리포지토리에도 `private: true`가 재적용됨.
  리포지토리 생성, clone, 설정 복사, push 실패는 더 이상 무시되지 않고 부트스트랩을 중단시킴 (65d07b1).
- **`developer` ClusterRole이 읽기 전용이 됨 (7551c21).** 변경 동사와 `exec` / `portforward` / `attach`는 새
  `developer-workload-admin` 역할로 옮겨졌고 `dev`(및 테넌트 네임스페이스, ed06e82)에만 바인딩됨. 그 외 모든
  네임스페이스는 직접 `kubectl` 사용 시 읽기 전용이고 개발자는 더 이상 ArgoCD Application을 `kubectl patch`할 수
  없으며, 포털은 자체 ServiceAccount를 쓰므로 영향 없음.
- **포털의 OpenBao 접근이 1시간짜리 Kubernetes 인증 토큰이 됨 (e923d7b, 2b589b7).**
  `13-2-narwhal-portal-bindings.sh`가 `narwhal-portal` Kubernetes 인증 역할(TTL 1h, audience 검증)을 만들고,
  `storage:openbao`에 `system:auth-delegator`를 바인딩하며, 8760h 토큰을 더 이상 저장하지 않음. 레거시 토큰은
  `ENABLE_LEGACY_OPENBAO_TOKEN=true`일 때만 발급됨. projected ServiceAccount 토큰은 스크립트가 아니라
  `narwhal-platform` 차트(`narwhal-portal-k8s.yaml`)가 마운트함. 포털 정책은 KV-v2 메타데이터 접근만 유지하고
  `secret/data/narwhal-portal/*`는 더 이상 부여하지 않음. 기존 배포에서 무엇을 다시 적용해야 하는지는 확인되지
  않음(unverified). 해당 커밋은 여기서 라이브 클러스터에 실행되지 않았음.
- **1년짜리 Kubernetes API 토큰이 기본적으로 더 이상 발급되지 않음 (77d6ce3).**
  `13-2-narwhal-portal-bindings.sh`는 `ENABLE_LEGACY_K8S_SA_TOKEN=true`(기본값 `false`, 설정하면 WARN 출력)가 아니면 8760h
  `K8S_SA_TOKEN`을 만들지 않으며, 포털은 대신 1시간짜리 projected 토큰(audience
  `https://kubernetes.default.svc.cluster.local`)을 읽음. 정적 `K8S_SA_TOKEN`에 의존하는 배포는 이 변수를
  설정하거나 projected 토큰으로 옮겨야 함.
- **Keycloak OIDC TLS가 검증되며 실패 시 차단됨 (5352bc2, dae7237, 3950512, 6790454).** ArgoCD OIDC 설정에서
  `insecureSkipVerify`가 제거되었고 `rootCA`가 `argocd-cm` / `argocd-secret`에 주입됨.
  `11-3-keycloak-clients.sh`는 `narwhal-wildcard-tls`와 `narwhal-ca-cert` 어디에서도 CA를 얻지 못하면 exit 1로
  종료함. `test-sso.sh`는 검증이 성공하기를 기대함.
- **APISIX Admin API는 파드 CIDR과 루프백만 허용 (1dddbe4, #399).** 허용 소스는 파드 CIDR(차트 기본값
  `10.244.0.0/16`)과 `127.0.0.1/32`이며, NetworkPolicy가 `:9180` ingress를 APISIX ingress controller와
  `devtools`의 `narwhal-portal`로 제한함(`gitops/resources/apisix-admin-ingress-policy.yaml`). 장애 복구(break-glass)용
  파드에는 라벨 `app.kubernetes.io/name=apisix-ingress-controller`가 있어야 함(`docs/common/apisix-etcd-recovery.md`,
  `docs/common/apisix-admin-api.md`). 허용 CIDR은 차트 값 `podNetworkCidr`
  (`gitops/charts/narwhal-apps/templates/apisix.yaml`)이며, `14-gitops-bootstrap.sh`가
  `resolve_apisix_admin_cidr`(`scripts/common/lib.sh`)를 통해 채움: `APISIX_ADMIN_CIDR`, Cilium
  cluster-pool CIDR, kubeadm `podSubnet`, 차트 기본값 순서임. 의도적으로 `POD_NETWORK_CIDR`을 사용하지
  않으며, 조회 오류 시 기본값으로 대체하는 대신 fail closed로 동작하므로 커스텀 파드 CIDR에 더 이상
  수동 편집이 필요 없음. 재정의할 때만 `APISIX_ADMIN_CIDR`을 설정할 것.
- **NFS export 기본값이 `root_squash`와 모드 750 루트로 변경 (6151b86, 7e4e622).** 두 export 줄에서
  `no_root_squash`가 제거됨. `root_squash`는 디스크에 이미 있는 소유권을 바꾸지 않으므로
  `docs/common/compliance-hardening.md`의 마이그레이션 런북을 따르고 `scripts/test/verify-nfs-root-squash.sh`로
  확인할 것. 비루트 쓰기를 위해 `csi-driver-nfs`는 `feature.enableFSGroupPolicy=false`로 실행되며(불변 `File`
  정책을 가진 라이브 CSIDriver는 사전 업그레이드 가드가 삭제함) Grafana의 `initChownData`는 비활성화됨.
- **`database` 네임스페이스가 기본적으로 ingress를 차단 (3148c14).** CloudNativePG, 그 오퍼레이터, Keycloak,
  Harbor, Gitea만 허용되며 그 외 호출자는 차단됨. `database`와 `platform-system` 네임스페이스에는 여전히
  네임스페이스 전체 `PERMISSIVE` `PeerAuthentication` 예외가 있어(R243 허용 목록) mTLS가 요구되지 않음.
- **Gitea ingress가 기본 차단 (67ea222).** `gitea-http`는 APISIX, ArgoCD repo-server와 application-controller,
  포털 백엔드, Kaniko 빌드 Job만 허용하며 그 외 호출자는 차단됨.
- **노드 튜닝 Job이 격리됨 (6fd186e).** 전용 `narwhal-tuning-job` ServiceAccount(RBAC 부여 없음, 토큰 미마운트)와
  ingress·egress 전체 차단 NetworkPolicy로 실행됨. `hostNetwork` 파드에 대한 CNI 적용 여부는 확인되지 않음.
- **Kyverno `disallow-latest-tag`가 이제 집행됨 (24fedbb).** `Audit`에서 `Enforce`로 바뀌어, 이미지가 `:latest`인
  Pod는 `kube-system`, `istio-system`, `platform-system`, `devtools`, `security-system`을 제외한 모든 곳에서
  어드미션 시 거부됨. 이 네임스페이스 밖의 워크로드는 업그레이드 전에 태그를 고정할 것.
- **ArgoCD 캐시가 Valkey로 실행됨 (3a3aef9).** `13-argocd.sh`가 `argocd-redis`를
  `docker.io/valkey/valkey:8-alpine`으로 지정함(Redis 8은 RSALv2/SSPL/AGPL). 기존 클러스터는 `13-argocd.sh`를
  다시 적용하면 반영됨.
- **포털이 `narwhal-portal:1.1.0`으로 고정됨 (#343, eb993c24; 기존 2a11c10, #245의 1.0.19).**
  1.1.0은 리포지토리 키로 Cosign 서명됨. 1.0.19 및 그 이전 버전은 서명되지 않았으며, 1.0.18은 시작 시
  크래시하므로 사용하면 안 됨(`SECURITY.md`). 1.1.0은 동일한 변경에서 설치하는 TLS 전용 Valkey 리스너와
  전용 ACL 사용자를 필요로 함(`rediss://`, `VALKEY_USERNAME`, `VALKEY_PASSWORD`). 포털 1.0.19는
  `VALKEY_USERNAME`을 지원하지 않아 이에 연결하여 실행할 수 없음.
- **`up.sh`가 Phase 2가 불완전하면 exit 2로 종료 (#225)**, macOS 로컬 네트워크 권한이 VM을 막는 경우 정확한
  시스템 설정 수정 방법을 출력하고 중단함.
- **Kakao Cloud (e496631, 8f24bcf, eda06db).** 바스천이 자체 보안 그룹을 가지며, SSH는 필수값인
  `bastion_ssh_allowed_cidrs`로 제한되고 `0.0.0.0/0`은 거부됨. SSH 호스트 키는 클러스터별 `known_hosts`로
  검증되며(최초 접속 시 신뢰, 키가 바뀌면 차단), 노드나 바스천을 재구축한 후에는 `kakao_forget_host`로 이전
  항목을 지울 것. kubelet 포트 10250은 노드 서브넷에만 열림.
- **SeaweedFS S3에 클라이언트별 키 필요 (#412).** S3 서버가 이제 `enableAuth` 및 각자 전용 버킷으로 제한된 4개
  클라이언트 Secret(`loki`, `tempo`, `velero`, `cnpg`)에서 생성된 identities 파일로 실행됨.
  `storage/seaweedfs-s3-config`는 자동 생성되며 직접 편집하면 안 됨. 내장 filer S3는 꺼져 있으므로
  `seaweedfs-filer`는 더 이상 `:8333`을 게시하지 않음. Loki와 Tempo는 `envFrom`을 통해
  `monitoring/loki-s3-credentials` 및 `monitoring/tempo-s3-credentials`에서 키를 읽으며,
  `narwhal-db.yaml`은 더 이상 `cnpg-s3-credentials`를 포함하지 않음. **기존 클러스터에서는
  `docs/runbooks/seaweedfs-s3-auth.md`를 단계별로 따를 것.** `08-4-storage.sh`는 이제 읽기 전용 가드를 먼저
  실행함(#414): 기존 S3 서버에 `-config=`가 없고 Loki 또는 Tempo StatefulSet이 아직 `envFrom`으로 S3 자격 증명 Secret을 참조하지 않으면 중단하며(Secret 존재만으로는 아무것도 증명되지 않음: `07-cnpg.sh`가 먼저 생성함), 승인된 즉시
  전환은 `NARWHAL_ALLOW_S3_AUTH_CUTOVER=true`를 설정함(kubectl, RBAC, 파싱 오류는 절대 우회되지 않음). 런북
  게이트가 수정됨(#419): `backups.velero.io,schedules.velero.io`, `env | grep AWS_` 대신 WAL 아카이빙 진행
  확인과 온디맨드 CNPG 백업, S3 서버 플래그는 `command`와 `args`에서 읽음. seaweedfs Application은 이제
  `narwhal.io/s3-config-sha256` 파드 템플릿 어노테이션을 무시하므로(`ignoreDifferences`와
  `RespectIgnoreDifferences=true`) `s3_sync_server_config`가 기록한 재시작 표식이 자가 치유(self-heal) 후에도
  유지됨. 파드 템플릿에는 정적 어노테이션 `narwhal.io/s3-config-source`가 있어
  Application이 Synced 상태를 유지함(없으면 무시한 표식이 파드 템플릿의 유일한 어노테이션이라 Argo CD의 정규화된
  라이브 상태에 빈 `annotations: {}`가 남고 Application이 OutOfSync로 표시됨). 2026-10-19 kakao-narwhal에서
  검증됨: 표식이 자가 치유 후에도 유지되었고, 두 번째 `s3_sync_server_config`는 무동작이었으며 Application은
  Synced / Healthy임. 정적 어노테이션의 첫 sync는 S3 서버를 한 번 롤링함. `07-cnpg.sh`도 해당 헬퍼를 호출함(#415). `verify-backup.sh`는 Velero 파드의 `wget` 대신
  `narwhal-db` 파드 안에서 `python3`로 익명 403을 확인함(#419, 2026-10-19 kakao-narwhal에서 6/6 통과). 생성되는 키 값은 작은따옴표로 감싸므로 숫자 형태의
  키도 문자열로 유지됨(#415). `verify-backup.sh`는 Velero·CNPG 리소스를 API 그룹까지 붙여 지정함
  (`schedules.velero.io`, `backups.postgresql.cnpg.io` 등). 짧은 이름 `schedule`이 Chaos Mesh로 해석되어
  "No Velero schedules found"가 보고되던 문제를 고침(R278). `ensure_s3_identities`는 멱등적임: 두 번째 실행 시 기존 키를 유지함.
- **`08-4-storage.sh` 실행 전 SeaweedFS 데이터 노드 라벨링 필요 (#409, cd62c691).** 볼륨 서버는 노드 로컬
  hostPath `/ssd/object_store`에 데이터를 보관하며 `nodeSelector narwhal.io/seaweedfs-volume=true`로 고정됨
  (차트 및 `08-4-storage.sh`). 기존 클러스터에서는 이미 데이터를 보관 중인 노드에 먼저 수동으로 라벨을 지정할 것.
  라벨이 지정된 노드가 없으면 `08-4`는 이름순 첫 번째 워커에 라벨을 지정하며, 데이터가 없는 노드에 배치된 볼륨
  서버는 빈 상태로 시작됨(2026-10-16 NFS 마이그레이션 중 재스케줄링이 정확히 이 문제를 일으켜 Loki가
  크래시 루프에 빠짐). 둘 이상의 노드에 라벨이 있으면 `08-4`는 중단됨. SeaweedFS master와 filer는 이제
  uid/gid 1000으로 실행됨 (#410).
- **APISIX admin 키가 생성됨 (#400).** 라이브 Kakao 클러스터는 공개된 업스트림 admin 키로 실행 중이었음.
  이제 부트스트랩 시 키를 1회 생성하고(`resolve_apisix_keys`), 업스트림 기본값을 sha256으로 거부하며,
  ingress controller에 기존 Secret을 제공함. 기존 클러스터는 `scripts/cluster/rotate-apisix-admin-key.sh`를
  실행해야 함(이전 키에 대한 401 및 새 키에 대한 200을 검증함). 신규 설치에는 별도 조치가 필요 없음.
- **Kakao Cloud의 NFS export용 선택적 전용 XFS 볼륨 (#407, #408, #409, #411).** `nfs_data_volume_size`
  (기본값 0)는 master-1에 연결되는 `prevent_destroy` 볼륨을 생성함. `01-nfs-server.sh`는 볼륨이 비어 있을
  때만 XFS로 포맷하고 `prjquota`로 마운트함. 기존 export 마이그레이션은 승인 기반
  `docs/runbooks/nfs-xfs-migration.md`를 따름. OpenTofu 부분은 4단계의 `-target` 제한 단계이며
  (`csp/kakao-cloud/terraform/README.md`), 연결 후 전체 plan 실행 시 로드밸런서 멤버 4개가 교체되기 때문임. 동일 런북이 `root_squash` 전환도 함께 처리함(기본 dry-run인
  `scripts/cluster/nfs-root-squash-align.sh`로 소유권 일치 작업 수행, root 필요, CSIDriver `fsGroupPolicy`는
  불변). 두 작업 모두 2026-10-16 라이브 Kakao 클러스터에서 1회 수행되었으며
  (`docs/kakao/nfs-xfs-migration-2026-10-16.md`), 클린룸 재수행 이력은 없음.
- **nfs-quota-agent 차트/이미지 버전 불일치 거부 (#404, #406).** `05-nfs-quota-agent.sh`는 `helm` 실행 전
  차트의 플래그와 이미지를 비교하고(`scripts/common/lib-nqa.sh`), DaemonSet을 대기하며 `CrashLoopBackOff` 시
  exit 1로 종료함. 라이브 클러스터에서 `--state-dir`(v0.4.0 신규)을 전달하는 차트에 v0.3.0 이미지가 실행되어
  약 14,000회 재시작된 바 있음.
- **Velero 볼륨 백업에 두 가지 추가 권한 필요 (#421).** 생성된 `velero-server` RBAC에 `nodes`에 대한 `get`
  (클러스터 스코프)과 `storage` 네임스페이스의 `events` get/list/watch를 위한 네임스페이스 Role
  `velero-node-agent-events`가 추가됨. 노드에 대한 `list`/`watch` 및 클러스터 전체 이벤트는 계속 거부됨.
  이 권한이 없으면 `PodVolumeBackup`이 `cannot get resource "nodes"` 오류로 실패하고 `Prepared` 상태로
  남게 됨. Argo CD가 `kubectl apply`를 되돌리므로, `push-to-gitea.sh`로
  `resources/velero-server-rbac.yaml`을 push한 후 `velero-server-rbac` Application을 하드 새로고침(hard-refresh)할 것
  (스크립트는 이를 새로고침하지 않음). #412 이전에는 kopia 리포지토리가 익명 S3에 대해 초기화되지 못했고,
  kakao-narwhal에는 `PodVolumeBackup`이 한 번도 존재한 적이 없었음. 2026-10-18/19 kakao-narwhal에서 볼륨 백업 및 복원, 권한이 검증됨. 영구 RBAC는
  2026-10-19 kakao-narwhal에 적용되었음. 그날의 `velero-daily-databases` 실행(볼륨 없음)은 완료되었음.
  **export가 기본값 `root_squash`일 때 소유자나 그룹만 읽을 수 있는 파일이 있는 볼륨은 볼륨 백업이 동작하지
  않음 (#431).** Velero 데이터 이동 파드는 root로 실행되고 `root_squash`는 root를 `nobody`로 매핑하므로 kopia가
  `permission denied`를 받고 해당 볼륨을 취소함. 2026-10-19 kakao-narwhal에서 OpenBao `data` 볼륨(`vault.db`
  모드 0660, 소유자 100:1000)은 타깃 백업으로 2회, PostgreSQL `pgdata` 볼륨(모드 0700)은
  `velero-daily-full` 스케줄 실행에서 재현됨. 같은 실행에서 emptyDir 볼륨과 (누구나 읽을 수 있는) OpenBao `audit` 볼륨은
  백업되었고, 시험용 PVC는 앞서 백업·복원되었음(#418). 첫 번째 타깃 실행에서는 `Canceled` `PodVolumeBackup`이 하나 있는 백업이 20분
  넘게 `InProgress`로 남았고 다음 백업이 그 뒤에서 대기했으며, 진행 중에는 삭제 요청이 거부되었고 Velero 서버 파드를
  재시작하자 풀렸음. 두 번째 타깃 실행은 약 2분 뒤에 풀어 주었으므로 이런 백업이 얼마나 오래 `InProgress`로 남는지는
  알 수 없음.
- **Kakao Cloud 네트워킹 (#396, #265, #403).** 5개의 `kakaocloud_public_ip` 리소스 전체가 `prevent_destroy`로
  설정됨. 대상 지정 destroy 대신 `-replace`를 사용할 것. kubelet(10250) 보안 그룹 규칙은 노드 서브넷으로
  제한됨. `08-1` 설치는 이제 APISIX ingress controller에 request 256Mi, limit 512Mi를 부여함(전체 동기화 중
  256Mi에서 OOMKilled되었음). GitOps 차트의 `ingressController` 블록은 이제 일치하며(256Mi request / 512Mi limit, #424),
  kakao-narwhal의 컨트롤러는 별도 Helm 릴리즈이고 512Mi로 실행 중임.
- **기존 클러스터: CNPG 백업 스케줄, OpenBao 스냅샷 백업, Tempo·Velero 재시작 (#441, #443, #439, #440).**
  머지만으로는 실행 중인 클러스터가 바뀌지 않으며, 아래 단계는 모두 공유 클러스터를 변경하므로 먼저 승인을 받을 것.
  - *CNPG `ScheduledBackup` (#441).* `database`의 라이브 `narwhal-db-backup`은 `07-cnpg.sh`가 만들며 머지로
    갱신되지 않음. `07-cnpg.sh`의 해당 부분을 다시 실행하거나
    `kubectl patch scheduledbackup -n database narwhal-db-backup --type=merge -p '{"spec":{"schedule":"0 0 2 * * *"}}'`를
    실행할 것. 기존 5필드 스케줄은 매시간 실행되어 `Backup` 객체가 누적되었음. 일괄 삭제하지 말고 먼저 클러스터의
    `retentionPolicy`를 확인한 뒤 정리를 맡길 것.
  - *OpenBao 스냅샷 백업 (#443). 아직 어느 클러스터에도 활성화되지 않음.* 각 단계가 공유 클러스터를 변경하며
    순서는 다음과 같음(`docs/common/storage-protection-policy.md` 8절, 운영자 런북
    `docs/runbooks/openbao-snapshot-backup.md`). (1) `scripts/cluster/13-2-narwhal-portal-bindings.sh`를
    다시 실행해 정책과 Kubernetes-auth 역할 `openbao-backup`을 만듦. (2) 운영자 워크스테이션에서
    `scripts/ops/openbao-backup-keygen.sh <개인키 경로>`를 실행함. RSA 키 쌍을 로컬에서 생성하고(개인 키는 기본적으로
    패스프레이즈로 보호되며 해당 경로에만 기록됨) 인증서만 ConfigMap `storage/openbao-backup-recipient`로 클러스터에
    적용함. **개인 키는 클러스터와 Git 밖에 보관할 것. 분실하면 모든 스냅샷을 복구할 수 없음.** (3) 스크립트가 출력한
    SHA-256 지문을 배포 전에 검토된 Git 변경으로 `gitops/resources/openbao-backup.yaml`의 `RECIPIENT_FPR`에 고정할 것
    (비어 있으면 job은 WARNING만 남김). (4) `scripts/gitops/push-to-gitea.sh`로 배포함. (5) 수동 Job
    (`kubectl create job --from=cronjob/openbao-snapshot ...`)으로 첫 실행을 확인하고 다음 `daily-openbao`
    `PodVolumeBackup`이 스냅샷 볼륨을 가져가는지 확인함. ConfigMap이 생기기 전까지 CronJob은 fail closed로 동작하며
    스냅샷을 쓰지 않음.
  - *롤아웃.* Tempo 변경(#439)은 Tempo를 재시작하며 `persistence`가 꺼져 있어 아직 flush되지 않은 WAL을 잃음.
    Velero `node-agent` 변경(#440)은 `--node-agent-configmap` 인자를 추가하므로
    node-agent DaemonSet이 재시작됨.

### 추가

- **Velero용 일일 암호화 OpenBao raft 스냅샷 (#431, #443).** 04:30 UTC CronJob이 `sys/storage/raft/snapshot` 읽기로만
  제한된 Kubernetes-auth 역할로 인증하고, 운영자가 보관하는 수신자 인증서로 `openssl cms`(RSA-OAEP) 암호화하여 PVC에
  기록함(개인 키는 오프라인). 평문은 메모리 `emptyDir`에만 존재함. holder Deployment가 PVC를 읽기 전용으로 마운트해
  Velero fs-backup이 파일을 가져가며, job 파드 자체는 Velero에서 제외됨. 실패 시 fail closed로 동작하고
  `RECIPIENT_FPR`로 인증서 지문을 고정할 수 있음. 키 쌍은 `scripts/ops/openbao-backup-keygen.sh`로 운영자 워크스테이션에서 로컬 생성함.
  정적 검사와 추출한 스크립트의 로컬 실행으로만 검증함. 알려진 이슈 참고.
- **OpenBao 스냅샷 백업 운영자 런북 (#431, #449).** `docs/runbooks/openbao-snapshot-backup.md`가 지문 고정을 포함한
  활성화 순서, 첫 실행 확인, 정기 최신성 점검, 키 교체 및 노출 시 유의사항, 복원 절차 안내, 문제 해결을 다룸.
  OpenBao 스냅샷 백업은 여전히 어느 클러스터에도 활성화되지 않았고 실제 동작은 검증되지 않음. 알려진 이슈 참고.
- **오프라인 업그레이드 번들 파이프라인 (7becc87, #300, #301).** JSON 스키마, 검증기, 승인이 포함된 승격
  게이트, dry-run diff, 내용 및 의존성 검증, 컴포넌트 업그레이드 웨이브 그래프의 정적 검사(#46). cert-manager가
  첫 오케스트레이션 파일럿임 (dd9ca0e).
- **에어갭 번들 무결성 체인 (#336, #337, #338).** OCI 레이아웃 바이트 검증, 저장 시점 이미지별 다이제스트
  인벤토리, `09` 게이트의 config 플랫폼 검증. `--report FILE`로 JSON 레이아웃 리포트를 기록함.
- **오프라인 취약점 DB 번들 무결성 검사** `scripts/verify/security-db-bundle-check.sh` (#302).
- **불변 릴리스 기반 작업 (24fedbb, a12401c, b342bff).** `image-digests.tsv`가 각 태그가 해석된 다이제스트를
  기록하며 `09`는 행이 없는 이미지가 있으면 실패함. kaniko와 alpine/git은 불변 태그로 고정되고, 예약된
  워크플로가 이미지 다이제스트 드리프트를 감지함.
- **공급망 CI 게이트.** 가변 이미지 태그를 병합 전에 거부(ad7804c)하고 모든 워크플로의 가변 패키지 설치를
  거부(#316)하며, pip 요구 사항 옵션에는 해시가 필요하고(#330), `component-licenses.tsv`에 대한 라이선스 정책
  게이트(aa9c1a4), SBOM·커밋·워크플로 실행·취약점 상관 분석(6dab398, #317), 오프라인 번들용 CycloneDX
  SBOM(c6c16dd), 이미지별 라이선스 맵이 포함된 `NOTICE`(c65f3ab), 모든 릴리스 아티팩트는 목록에 있거나
  `UNKNOWN`으로 검토되어야 함(#295), kubeconform CRD 스키마를 벤더링하고 `-ignore-missing-schemas`를
  제거(7493182), 서드파티 다운로드는 고정되고 체크섬이 검증됨(fc31efb).
- **서비스 메시용 신규 정적 게이트.** R242는 `09-istio-ambient.sh`의 `AMBIENT_NAMESPACES`가 NetworkPolicy
  검사가 다루는 네임스페이스와 다르면 CI를 실패시킴(#332). R243은 `PeerAuthentication`의 `PERMISSIVE` /
  `DISABLE`을 검토된 허용 목록에서만 허용하고, 메시 전역 `STRICT`를 요구하며, 기존 예외 2건을 개수가 고정된 알려진
  이슈로 기록함(#333, #334). R244는 네임스페이스 전체 `PERMISSIVE` `PeerAuthentication`이 있는 모든 네임스페이스에
  ingress 기본 차단을 요구하며 `monitoring`과 `platform-system`을 알려진 이슈로 집계함(#339).
- **보안 태세용 정적 게이트 추가 (#283-#293, #319, #322, #325, #326).** 웹훅 `failurePolicy`와 타임아웃,
  `hostPath` 마운트(중첩된 CronJob 포함), Pod Security Admission 라벨, 워크로드 런타임 태세와 RuntimeClass 참조,
  seccomp 오버라이드, kubelet 및 API 서버 인가 기준선, 비활성화된 `NodeRestriction` 거부.
- **노드 및 etcd 검증기.** `scripts/verify/kubelet-authz-check.sh`(#227), 노드 측 static pod 매니페스트
  검증기(#291), 안전한 키 교체를 위한 `etcd-encryption-check.sh`와 `rotate-etcd-encryption-key.sh`(#233).
  kubeadm 설정은 이제 kubelet 익명 인증 끔, webhook 인증/인가, `readOnlyPort: 0`을 명시함(kubeadm 기본값과
  동일).
- **Kyverno `verify-image-signatures`(Audit, 9b19aa1)와
  `scripts/airgap/10-verify-image-signatures.sh`.** 알려진 이슈 참조: 이 정책은 현재 아무것도 집행하지 않음.
- **Kyverno `restrict-tuning-job-admission` (9742afc).** `devtools`의 privileged 및 호스트 네임스페이스 파드는
  `narwhal-tuning-job` ServiceAccount로 제한됨.
- **풀 리퀘스트 기반 테넌트 네임스페이스 (ed06e82).** `resources/tenants/<team>/<namespace>.yaml`을 `tenants`
  Application이 동기화하며, 포털의 `portal-gitops` 신원은 브랜치를 push할 수 있지만 `main`에 병합할 수 없음.
- **설계 문서와 기준선.** CAPI 대 프로바이더 ADR(#266), Kubernetes/OSS 호환성 매트릭스(#271, #296), 통합 관측성
  계약(#281), 스토리지 보호 정책(#279), 관리 플레인 HA 계약(#280), 이벤트 엔벨롭 기준선과 멀티클러스터 자격 증명
  내보내기(9af2489, 7fc3a45), T1-T7 테스트 분류(c16dc86).
- **에이전트 실행 증거 체인, 참조 구현체 (#413, ADR-0002).** `scripts/evidence/`는 권한 부여(grant) 사용에 대한
  서명 및 해시 체인 로그임: grant 사용 전의 `intent` 레코드와 사용 후의 `result` 레코드, 꼬리 잘림(tail truncation)과
  롤백을 감지하는 교차 서명 체크포인트, 분리된 엔트리 및 체크포인트 키, 체인에서 파생되는 1회 사용(spend-once)
  보장. Python 표준 라이브러리와 `openssl`로 구현되었으며, 66개의 공격 테스트가 R273으로 실행됨. 현재 **어떤
  정책 집행 지점에도 아직 연동되지 않음**; `docs/adr/0002-agent-execution-evidence-chain.md`에 잔여 위험
  (서명 오라클, advisory locking, 체크포인트 간격)이 정리됨. #417의 후속 작업이 수정됨 (DER 개인 키 거부,
  key-pair 검사, rename-swap 검사를 포함한 0600 checkpoint 파일 모드, 문서화된 torn-line 복구 절차).

### 변경

- **컴포넌트 고정 (`VERSIONS.md`).** Kubernetes 1.35.5 → 1.35.7(kubeadm/kubelet/kubectl 행은 이제 CI에서
  검사, 80c0c77), nfs-quota-agent 0.2.1 → 0.5.0(d8821a9), Harbor는 불변 태그 v2.15.1로 고정, 포털 이미지
  1.0.16 → 1.0.19(#245), 이후 1.1.0(#343).
- **포털 RBAC.** PVC 사전 점검을 위한 `StorageClass`, `ResourceQuota` 읽기 전용 접근(#315), `argocd-server`가
  더 이상 `nodes/proxy`에 접근하지 않음(#255), Velero 서버 역할이 `cluster-admin` 대신 최소 권한이 됨(#250),
  포털의 Gitea 토큰이 최소 권한이 됨(#252, #253).
- **GitOps 부트스트랩이 fail closed로 동작 (65d07b1, a6bc6bb).** ArgoCD가 소스를 바라보기 전에 Gitea API로
  소스를 검증하며, Gitea 토큰 발급은 멱등적임.
- **Keycloak 클라이언트 강화 (e67f234, 50aef34).** 와일드카드 대신 클라이언트별 정확한 `webOrigins`, 업데이트
  경로에서도 `directAccessGrantsEnabled=false`, 예상치 못한 클라이언트가 있으면 부트스트랩을 실패시키는
  `validate-keycloak-clients.sh`.
- **SBOM 상관 분석이 무관한 취약점 식별자와 매칭되지 않음 (#317).**
- **CI 및 릴리스 게이트.** CI 패키지 설치가 라이프사이클 스크립트 없이 실행됨(#346), 포털 서명 job이
  이미지 다이제스트를 전달받음(#394), 포털 `THIRD-PARTY-NOTICES.md`가 markdownlint를 통과함(#386),
  `mark-review-pass`가 비-ASCII PR 번호를 거부함(#313), research-evidence 워크플로의 `setup-python`이
  SHA로 고정됨(#314).
- **의존성 업데이트.** `ruby/setup-ruby` 1.327.0 → 1.329.0(#349), `@base-ui/react` 1.8.0 → 1.9.0(#354),
  `portal/`의 `shadcn` 4.19.0 → 4.21.4(#353). 포털 notices 생성기가 이제 법적 고지 텍스트 블록의 탭을
  공백으로 변환함.

### 수정

- **S3 키를 담은 Secret을 서버 사이드 어플라이로 적용 (#415, #442).** 필드 매니저는 `narwhal-s3-identities`이고
  값은 base64 `data:`로 기록되므로 키가 `kubectl.kubernetes.io/last-applied-configuration` 어노테이션에 남지
  않음. 대상은 Secret 5개(클라이언트 Secret 4개와 `storage/seaweedfs-s3-config`, `scripts/common/lib.sh`의
  `s3_apply_secret`)임. 기존 어노테이션은 제거되며, 이 정리나 인코딩이 실패하면 계속 진행하지 않고 중단함. **기존
  클러스터는 `ensure_s3_identities`(`07-cnpg.sh` / `08-4-storage.sh`)를 다시 실행하기 전까지 평문 키가 든 옛
  어노테이션을 그대로 가짐.** 가짜 `kubectl`로만 검증했으며, 실제 API 서버에서의 옛 client-side 소유자로부터의 소유권
  이전과 키 회전은 검증하지 않았음.
- **CNPG `ScheduledBackup`이 매시간 실행됨 (#431, #441).** 스케줄이 5필드 `0 2 * * *`였으나 CNPG는 초가 앞에 오는
  6필드를 쓰므로 매시간 2분에 실행되어 `Backup` 객체가 누적되었음. 이제 `0 0 2 * * *`(매일 02:00)임. 라이브
  객체는 업그레이드 참고 확인. 한 클러스터에서 관찰함: 2026-10-21 02:00:00 UTC에 수정된 스케줄이 `Backup`
  (`narwhal-db-backup-20261021020000`, completed) 정확히 1건을 만들었고 매시간 실행은 멈춤(`Backup` 객체 1311개에서
  1312개); 기존 `Backup` 객체는 삭제하지 않았음.
- **Tempo 메모리 ballast 비활성화 및 `GOMEMLIMIT=1280MiB` 설정 (#420, #439).** OOMKilled에 대한 가설이며
  확인된 수정이 아님. 알려진 이슈 참고.
- **Velero 데이터 이동 파드에 `app.kubernetes.io/name=velero-data-mover` 라벨 부여 (#422, #440).** 라벨은 node-agent
  ConfigMap `velero-node-agent-config`의 `podLabels`에서 오며, node-agent DaemonSet 파드가 아니라 node-agent가 볼륨
  백업을 위해 만드는 파드에 적용됨. `pods/log`와 이벤트 거부에 대한 문서를 추가함.

- **Ambient 프로브와 HBONE.** GitOps NetworkPolicy가 이제 kubelet 프로브와 포트 15008을 허용함(#240, #241).
- **네트워킹.** APISIX values 렌더링, Cilium 풀이 `POD_NETWORK_CIDR`을 따름, APISIX viewer 키가 비어 있으면
  스크립트가 중단됨(#236, 0ca929e). Prometheus 파드는 ambient 데이터플레인에서 제외됨(dee1dca).
- **재부팅 후 NFS PVC 마운트.** `rpc-statd`가 이제 부팅 시 시작됨(#249).
- **대시보드.** CSRF Secret이 `apiVersion`과 함께 렌더링되어 앱이 동기화됨(#258).
- **에어갭 이미지 다이제스트**를 업스트림 드리프트 이후 갱신(#194, #259, #310)하고, 포털 Kaniko Job이 고정한
  빌드 헬퍼 다이제스트를 번들에 포함(#262).
- **Keycloak HTTPS 준비 게이트**가 관리 포트 대신 `/realms/master`를 조사함(#231).

### 보안

- `portal-release.yml`이 `workflow_run` ref를 쓰는 두 번째 `actions/checkout`을 더 이상 사용하지 않음. OpenSSF
  Scorecard가 Dangerous-Workflow로 지적하던 패턴임 (#395, #433). 태그를 git으로 가져와 실행의 `head_sha`를 가리키는지
  증명한 뒤에만 `tagged/` worktree로 추가하며, 신뢰 모델은 그대로임. 실제 `portal/v*` 릴리스로 아직 실행되지 않았고 Scorecard 점수도
  재검사하지 않았음.
- `database` 기본 ingress 차단, Gitea ingress를 APISIX를 거치지 않는 정당한 소스로 제한, APISIX Admin API는
  파드 CIDR과 루프백에서만 접근 가능.
- 게이트웨이가 더 이상 클라이언트가 보낸 `X-WEBAUTH-USER`를 신뢰하지 않음 (492e65a).
- ArgoCD 읽기 전용 신원을 가진 비공개 GitOps 리포지토리, AppProject 경계, 클러스터 전역 `exec`나 변경 권한이 없는
  개발자 역할.
- 단기 포털 OpenBao 신원, Keycloak OIDC TLS 검증과 CA 신뢰, `root_squash` NFS export.
- Kakao 바스천 SSH 허용 목록과 검증된 호스트 키 (e496631, 8f24bcf).

### 알려진 이슈

- **이미지 서명이 집행되지 않음.** Kyverno `verify-image-signatures` 정책은 `Audit` 전용이며 `required: false`임.
  이제 리포지토리 Cosign 공개 키(`scripts/airgap/keys/cosign.pub`, #389; 드리프트 시 R74/R75c 실패)를 포함하고
  에어갭 검증을 위해 Rekor 조회를 건너뛰므로(#391), 서명되지 않은 이미지를 보고하지만 아무것도 차단하지 않음
  (#35). 포털 1.1.0은 서명되었으며 1.0.19 및 이전 버전은 서명되지 않음.
- **부트스트랩 중 메시 전역 PERMISSIVE.** `09-istio-ambient.sh`가 메시 전역 PERMISSIVE `PeerAuthentication`을
  적용하고, GitOps 차트는 같은 이름으로 `STRICT`를 선언하므로 ArgoCD가 수렴하기 전까지 트래픽이 fail-open임
  (#126).
- **`monitoring-permissive`**는 자체 주석이 워크로드별 범위를 권장함에도 `monitoring` 네임스페이스 전체를
  PERMISSIVE로 설정함. R243이 개수를 고정하여 확산되지 않으며, R244가
  `monitoring`과 `platform-system`을 ingress 기본 차단 없이 PERMISSIVE인 네임스페이스로 추적함(#126, #339).
- **`dev` 네임스페이스 라벨 충돌.** `gitops/resources/dev-namespace.yaml`은
  `istio.io/dataplane-mode: none`을 설정하지만 `09-istio-ambient.sh`는 `dev`를 `AMBIENT_NAMESPACES`에 넣고
  ambient로 라벨링함(#128). 라이브 클러스터에서 어느 쪽이 우선하는지는 확인되지 않음(unverified).
- **Ingress 격리가 부분적임.** `gitops/resources`에서 ingress를 격리하는 정책은 `database`, Gitea, APISIX Admin
  API, 노드 튜닝 Job(전체 차단)뿐이며 `monitoring`과 `platform-system`에는 없음(차트에 포함된 정책은 전수 확인하지
  않음).
- **`portal-reader` 역할은 설계상 `sync */*`를 유지함.** 포털의 서비스 신원은 모든 프로젝트를 동기화하며, 범위를
  좁히려면 별도 검토가 필요함. R246(#342)은 ArgoCD 정책을 줄 집합, 파싱된 `argocd-rbac-cm` data, 치환식 기준으로
  검사하지만 렌더링된 Helm 결과, 다른 차트, `argocd-cm`, 부트스트랩 heredoc 밖의 `kubectl` 변경은 보지 않음.
- **에어갭 번들 복사는 OCI referrer(SBOM, 서명, attestation)를 보존하지 않음.** `09`는 손실을 보고하지만
  실패시키지 않음(#124).
- **다이제스트 인벤토리는 최초 저장 시점 신뢰(trust-on-first-save)임.** `images.digests.json`에는 서명이 없으므로
  번들이 `02`가 기록한 것과 일치함은 증명하지만 `02`가 올바른 바이트를 보았음은 증명하지 않음(#124).
- **S3 인증 운영 작업: 남은 공백 (#412 후속, #414와 #415는 종료됨).** 2026-10-19 kakao-narwhal에서 검증됨: 롤 표식이 자가 치유
  후에도 유지되고, Application이 Synced이며, 익명 검사가 통과하고, S3 서버를 롤링한 뒤에도 네 클라이언트 모두
  클라이언트별 I/O 검사를 통과함. `08-4-storage.sh` 가드는 인증된 그 클러스터에 읽기 전용으로 실행해 통과를
  확인했고, 익명 클러스터에서의 중단 경로는 가짜 `kubectl` 테스트와 독립 리뷰의 시뮬레이션으로만 확인했으며
  `08-4`를 라이브에서 다시 실행하지는 않았음. 이후 #442가 클라이언트 Secret을 서버 사이드 어플라이로 적용하고
  `kubectl.kubernetes.io/last-applied-configuration` 어노테이션에서 키를 제거함(라이브 클러스터에서 다시 검증하지
  않음). 남은 공백: 가드가 확인하는 `envFrom` 참조는 Loki/Tempo 파드가 재시작되어 새 키를 로드했음을 증명하지 않음.
  같은 Application은 `Secret seaweedfs-db-secret`을 비교 상태 없이 표시하며, 이는 조사하지 않았음.
- **`root_squash`에서는 소유자 전용 파일이 있는 볼륨의 Velero 볼륨 백업이 실패함 (#431).** NFS 서버에서 다른
  사용자가 읽을 수 없는 파일이 `database/`(7686개 중 7677개), `monitoring/`(최초 측정 1317개 중 138개, 이후 1296개 중 115개: 데이터가 계속 변함), `devtools/`(292개
  중 72개), `storage/`(77개 중 7개)에서 발견됨. 소유자 전용 파일이 있는 볼륨의 Velero 백업에는 의존하지 말 것:
  OpenBao는 대신 CronJob의 애플리케이션 수준 암호화 스냅샷을 쓰고(#443, 아직 어느 클러스터에도 활성화되지 않음, Velero
  백업 훅 아님), PostgreSQL은 CNPG barman에 의존하며, 나머지 볼륨은 Velero로 보호되지 않음. CNPG 자체
  barman 백업은 S3로 별도 수행되며, 2026-10-18에 온디맨드 백업이 완료되고 WAL 아카이빙이 진행됨을 확인함.
  봉쇄 조치(1단계): 스케줄 실행에서 `PodVolumeBackup`이 Canceled된 다섯 볼륨(OpenBao `data`, CNPG `pgdata`, Gitea
  `data`, Harbor jobservice `job-logs`, SeaweedFS 마스터 `data-storage`)에 파드 어노테이션 `backup.velero.io/backup-volumes-excludes`를 부여함
  (OpenBao·Harbor·SeaweedFS(`master.podAnnotations`) 차트, CNPG `Cluster`의 `inheritedMetadata`, Gitea 차트로 설정). 스케줄 백업이 `InProgress`로
  멈춰 뒤 스케줄을 막는 대신 끝나도록 하기 위한 것임. 멈춤만 막을 뿐이며 **Velero는 여전히 이 볼륨들을 보호하지
  않음.** OpenBao는 새 애플리케이션 수준 스냅샷(#443, 아래, 아직 어느 클러스터에도 활성화되지 않음)에 의존하고, PostgreSQL은 CNPG barman에 의존하며, Gitea `data`,
  Harbor `job-logs`, SeaweedFS 마스터 `data-storage`(raft 메타데이터)는 보호되지 않으며, 마스터의
  `seaweedfs-master-log-volume`은 계속 백업됨. 이 어노테이션을 적용하면 OpenBao, CNPG, Gitea, Harbor jobservice,
  SeaweedFS 마스터 파드가 롤링됨. 한 클러스터(kakao-narwhal)에서 관찰함: 1단계(#434, #436)는
  2026-10-19에 적용되었고, 2026-10-21(UTC) 읽기 전용 확인에서 2026-10-20과 2026-10-21의 예약 Velero 백업(databases,
  full, gitea, harbor, openbao)이 모두 Completed였으며, Canceled된 `PodVolumeBackup` 5건은 모두 2026-10-19 실행분이고
  이후 실행분에는 없음(Completed 총 345건). 관찰일 뿐 보장이 아니며, 이 볼륨들의 전체 복원은 여전히 검증되지 않음. 근본 해결을 위해 #431은 계속 열려 있음. **OpenBao 2단계 (#443):** Velero fs-backup이 읽을 수 있는 PVC에
  일일 암호화 raft 스냅샷을 저장하는 코드가 추가됨(추가 항목 참고). **어느 클러스터에도 활성화되지 않았음.** 운영자 키,
  `13-2` 재실행, 배포가 필요하며(업그레이드 참고) 정적 검사와 로컬 OpenSSL 실행만 수행했음. 한계: **`root_squash`
  환경에서 Gitea `data`, SeaweedFS 마스터 `data-storage`, Harbor jobservice `job-logs` 볼륨은 여전히 Velero
  fs-backup으로 보호되지 않음.** `openbao-init` Secret(Shamir 언실 키와 root 토큰)은 여전히 Velero 백업 안에
  있으므로 스냅샷은 오프라인 키로 보호되지만 클러스터의 언실 시크릿은 보호되지 않음. OpenBao 스냅샷 복원은 훈련으로
  검증하지 않았고, 스냅샷 최신성 알림도 아직 없음. 라이브 미검증: 실제 스냅샷 생성, Kubernetes-auth 로그인, 클러스터
  안에서의 `openssl cms`, uid 100의 NFS 쓰기, job 파드에 대한 Velero 제외 라벨의 효과, holder `PodVolumeBackup`
  완료, 복원 드릴.
- **Velero 스케줄은 emptyDir도 백업하며 실패 원인을 진단하기 어려움 (#422).** 서버 계정에 `pods/log`와
  `events create`가 없어 임시 권한 없이는 데이터 이동 파드 로그를 읽을 수 없었음(#431은 이렇게 발견됨).
  이제 생성기가 만드는 `velero-pod-logs` Role로 `storage` 네임스페이스의 `pods/log` `get`을 부여함(라이브 클러스터에서
  검증하지 않음). `events create`는 쓰기 동사가 필요하고 거부된 네임스페이스가 확인되지 않아 여전히 없음.
  node-agent가 만드는 데이터 이동 파드에는 이제 `app.kubernetes.io/name=velero-data-mover` 라벨이 붙지만(#440,
  2026-10-20 라이브 적용, 단 Kyverno 이벤트가 실제로 줄었는지는 아직 검증하지 않음), Velero v1.18은
  repository-maintenance Job에 라벨을 붙일 수 없어 해당 Kyverno audit 이벤트는 남음. `events create` 거부는 문서화만
  되었고 수정되지 않았음.
- **Tempo가 1536Mi 제한에서 만성적으로 OOMKilled됨 (#420).** S3 변경과 무관하게 라이브 클러스터에서
  매주 수백 건의 재시작이 발생함. #439는 메모리 ballast를 0으로, `GOMEMLIMIT`를 1280MiB로 설정했으나 가설이며,
  재시작이 멈추는지는 아직 관찰되지 않았고 롤아웃 시 flush되지 않은 WAL을 잃음(`persistence` 꺼짐).
- **라이브 클러스터에 적용되지 않음.** AppProject 분리, 개발자 RBAC 변경, 비공개 Gitea 리포지토리, Valkey 교체의
  커밋 메시지는 실행 중인 narwhal 클러스터가 아니라 정적 검사 또는 임시 클러스터에서 확인했다고 명시함.
  이후 라이브 kakao-narwhal 클러스터에서 검증 완료됨: S3 인증, Velero 백업 및 복원(2026-10-18), Velero RBAC 권한
  (2026-10-19), S3 운영 수정(2026-10-19), NFS의 XFS 및 `root_squash` 전환(2026-10-16).

## [1.2.0] - 2026-08-08

Vagrant (arm64) 및 Kakao Cloud (amd64) 환경 모두에서 에어갭이 "이미지 전용"에서 인터넷 경로 없이
완전히 완료되는 설치 방식으로 전환됨.

### 추가
- **실제로 폐쇄된 폐쇄망 설치**: 번들에 Helm 차트, 바이너리(helm/cilium/hubble/yq),
  원격 매니페스트 및 OS 패키지가 포함됨. 이전에는 컨테이너 이미지만 번들링되고 나머지는 이그레스
  프록시 뒤에 숨겨진 공용 인터넷에서 가져왔음. `AIRGAP=1` 설정 시 APT를 `file:///srv/airgap/apt`로
  전환하고 기본 라우트를 삭제하여 격리가 추정이 아닌 강제로 적용됨.
- **일등 시민(First-class) 프로바이더로서의 Kakao Cloud**: OpenTofu 인프라 생성, 바스천
  프록시/레지스트리 단계, 바스천 dnsmasq에서 제공하는 `kakao.narwhal.internal` 서비스 존,
  아키텍처별 번들, 접속을 위한 `set-config-kakao.sh` / `setup-hosts-kakao.sh` 제공.
- **격리 도구**: `scripts/test/verify-isolation.sh`가 노드별 라우트, networkd 드롭인,
  직접 이그레스, 미러 도달 가능성, APT 소스를 검사함. `airgap-isolate-kakao.sh`는 이미
  프로비저닝된 노드를 격리함. `docs/common/airgap-isolation-testing.md`에 문서화됨.
- **Chaos Mesh 2.8.3 + k6 부하 테스트 수트**: Grafana 대시보드 및 Prometheus remote-write
  리시버 포함, Dr. Pym 적정 규모 산정(rightsizing) 권장 사항 포함.
- **클린 설치 회귀 테스트 수트** (`regression-check-kakao.sh`, 36개 정적 + 런타임 검사,
  각 검사는 날짜가 기재된 lessons-log 항목에 매핑됨)가 모든 푸시 시 CI에 연동됨.

### 수정
- **에어갭 미러가 단 하나의 풀(pull)도 처리하지 못했던 문제**: Ubuntu의 containerd 2.2.1이
  `config_path`를 콜론으로 구분된 쌍으로 제공했으나, containerd가 이를 허용하지 않아 해당
  문자열 자체를 디렉터리 이름으로 찾고 모든 `hosts.toml`을 무시했음. 한 노드에서 두 방식을 측정한
  결과: 콜론 형식 → `network is unreachable`, 단일 경로 → 모든 이미지를 미러에서 풀함(레지스트리
  로그 containerd 요청 0개 → 132개).
- **미러 커버리지**: 이미지 목록의 11개 레지스트리 중 5개만 `hosts.toml`을 가지고 있어
  istiod, istio-cni, gitea, argocd-redis가 업스트림에서 풀되었음. 이제 목록은 `images.txt`에서
  추출됨.
- **GitOps가 오프라인에서 동기화되지 않던 문제**: 모든 ArgoCD Application이 공개 차트
  리포지토리를 지정하고 있었음. 이제 차트는 클러스터 내 Gitea Helm 레지스트리에서 가져옴.
- **격리가 DHCP 갱신 시 유지되지 않던 문제**: `ip route del default`가 다음 임대 시 취소되었으나,
  networkd 드롭인(`UseGateway=false`)을 통해 지속성을 확보함. Kakao에서는 게이트웨이만 삭제됨(임대
  정보에 메타데이터/NTP 라우트도 포함됨).
- **Phase 2가 플랫폼 앱이 전혀 없는 상태에서도 성공을 보고할 수 있었던 문제**: Gitea 및
  GitOps 부트스트랩 단계가 경고만 출력하고 계속 진행되어, 백엔드가 없는 503 상태의 4개 서비스가
  남았음. 두 단계 모두 이제 필수(critical) 처리됨.
- NFS를 NLM 헬퍼 포트가 고정된 v3로 전환(v4.1 클라이언트/서버 교착 상태로 약 24시간 동안
  스토리지 중단 발생), kube-apiserver 힙 제한 설정, ArgoCD, Cilium operator, Tempo, Prometheus
  전반에 리소스 requests/limits 설정.

### 보안
- 하드코딩된 S3 자격 증명과 오래된 공인 IP를 리포지토리에서 제거하고, 실수로 커밋된
  6.8 GB 크기의 레지스트리 블롭 스토어를 히스토리에서 정리함 (5.79 GiB → 3.86 MiB).
- 추적(tracked)되면서 *동시에* gitignore된 파일이 존재할 경우 빌드를 실패시키는 신규 검사
  R35 추가 (`.gitignore`는 소급 적용되지 않으므로 해당 블롭 스토어가 유입되었던 원인 차단).

### 제거
- KubeMetal MLOps 연동(MLflow/SeaweedFS/Prefect) 제거. kubemetal은 이제 자체 네임스페이스에
  Helm OCI 차트를 통해 에이전트만 설치하므로 gitops 내보내기의 호출자가 없어졌음. 이에 따라
  두 번들 모두에서 mlflow 및 prefect 이미지가 함께 제거됨.

## [1.1.0] - 2026-07-13

당시 CHANGELOG 항목 없이 릴리스되었으며, 히스토리의 연속성을 위해 `v1.0.0..v1.1.0` 사이의
83개 커밋을 바탕으로 여기에 재구성함.

### 추가
- 제로클릭(zero-click) Keycloak SSO가 적용된 Kubernetes Dashboard 3.0 (차트 7.14.0, 벤더링됨 —
  업스트림 Helm 인덱스가 404 응답).
- 포털과 동기화된 듀얼 모드(라이트/다크) Keycloak 로그인 테마 및 로그아웃 자동 리다이렉트 기능.
- 모든 네임스페이스에 PSA audit/warn 라벨 적용 (KISA-POD-01); 거버넌스 페이지용 Trivy
  컴플라이언스 스캐너 추가.
- ArgoCD Application으로 관리되는 정책, 알림, RBAC 리소스.
- 최초의 `PROVIDER=kakao` 기반 작업: kube-vip 및 Vagrant 전용 경로를 건너뛰는 가드,
  MetalLB→NodePort 인그레스, 바스천 호스트, LB 공인 IP 및 고정된 연속 사설 IP.

### 수정
- argocd-redis를 앰비언트 메쉬(ambient mesh)에서 제외 — 반복적인 EOF 교착 문제의 근본 원인 해결.
- APISIX 프록시 버퍼 크기 증설; 지나치게 큰 `Set-Cookie`로 인해 포털 로그인 콜백에서
  502 에러가 발생하던 문제 해결.
- Harbor의 비결정적 차트 시크릿으로 인해 약 5분 간격의 무한 롤아웃이 발생하던 문제 해결.
- SLO 체인을 위한 로그아웃 후 리다이렉트 URI 등록.

## [1.0.0] - 2026-07-08

첫 번째 안정화 릴리스 — 연속적인 수정 없는 처음부터의 클린 설치로 검증됨
(6노드 HA 컨트롤 플레인, Ubuntu 26.04 / 커널 7.0, ARM64).

### 주요 변경
- **IDP 포털(Next.js 16 + React 19)이 고정된 공개 이미지로 제공됨**: `ghcr.io/dasomel/narwhal-portal:1.0.0` (GHCR, 멀티 아키텍처); 클러스터 내 Kaniko 빌드는 선택적 개발자 셀프서비스 도구로 변경됨.
- **Harbor 보안 강화**: 내부 공유 시크릿을 `harbor-shared-secrets` K8s Secret으로 외부에 분리(git에 평문 없음); 모든 컴포넌트 이미지를 불변 태그 `:v2.15.1`로 고정(ARM64 커널 7.0 노드에서 오래된 `:latest` amd64 레이어 CrashLoopBackOff — `exec format error` — 수정); 메트릭/exporter 비활성화.
- **포털 ↔ 클러스터 연동부 종단 간 수정**: `monitoring` PERMISSIVE mTLS 예외 처리(메트릭/로그/트레이스/알림이 메쉬 외부 포털에 도달함), 재시도 보강된 ArgoCD API 토큰 및 ServiceAccount 토큰 발급, 포털 신뢰 번들에 kube-apiserver CA 추가, 2코어 워커 노드에 맞게 trivy 스캔 작업 CPU/메모리 튜닝.
- **커널 7.0에서 Falco 비활성화** (`modern_ebpf` `scap_init` 호환성 문제, mistakes log에 문서화됨) — trivy-operator, kyverno, NetworkPolicy 및 STRICT mTLS를 통해 런타임 보안 커버리지 유지.
- CI (Lint & Validate / ShellCheck) 정상 통과; README (영문 + 국문)에 실시간 포털 스크린샷 갤러리 추가.

### 변경
- **도메인 마이그레이션 `local.narwhal.io` → `local.narwhal.internal`** (2026-06-28): 총 61개 소스
  파일 업데이트. 사유: `narwhal.io`는 실제 공개 도메인으로, 와일드카드 DNS 항목이 내부 클러스터
  도메인을 가려 로컬 dnsmasq 대신 외부 DNS 확인이 우선되는 문제가 있었음. `.internal` TLD는
  사용을 위해 ICANN에 의해 예약된 TLD로 공개적으로 해석되지 않으므로 샤도잉 문제가 해결됨.
  다음 클린 설치부터 적용되며, 기존 라이브 클러스터는 여전히 `.io`로 동작함.

### 추가
- OIDC RBAC 테스트 섹션 (`test-sso.sh` 8/8: 15개 체크)
- Keycloak `kubernetes` 클라이언트 audience mapper (K8s API 서버 `aud` 클레임 검증)
- `--oidc-ca-file` API 서버 플래그 (self-signed 인증서 JWKS 검증)
- `microprofile-jwt` 스코프 중복 groups 매퍼 자동 정리
- SSO 웹 서버 Istio ambient mesh opt-out (`istio.io/dataplane-mode: none`)
- 앱별 접근제어(인가) 강화: 4계층(cluster-admin/developer/viewer/guest) 전체 적용
  - ArgoCD: guest→`role:none` 명시적 차단 (deny 정책 추가)
  - Gitea: `narwhal` Organization + Developers/Viewers 팀 자동 생성, `--restricted-group guest` + `--group-team-map` 설정
  - Harbor: 프로젝트 `library`에 developer→Developer, viewer→Guest 그룹 멤버 자동 설정
  - OAuth2-Proxy: `allowed_groups` 필터 추가 (guest 그룹 차단)
- `test-sso.sh` 9/9 앱별 접근제어 검증 섹션 추가

### 수정
- `kcadm.sh --format csv --noquotes` 잘못된 ID 반환 → jq 기반 조회로 교체 (11곳)
- `test-sso.sh` 구 네임스페이스 참조 (keycloak→iam, argocd→devtools 등)
- `kubectl auth can-i` 경고 메시지로 인한 테스트 false negative
- Istio ambient mesh ztunnel SSO 쿠키 손상 → ArgoCD, Grafana, Harbor, Gitea 등 SSO 실패
- Gitea OAuth2 소스 이름 대소문자 불일치 (`Keycloak` → `keycloak`)

## [0.2.0] - 2026-02-24

### 추가
- 기능별 네임스페이스 통합 (`platform-system`, `iam`, `devtools`, `storage`, `dev`)
- 4사용자 체계: `admin`, `dev`, `view`, `guest`
- 4그룹 체계 (단수형): `cluster-admin`, `developer`, `viewer`, `guest`
- OIDC 그룹 기반 K8s RBAC (ClusterRoleBinding + RoleBinding)
- Keycloak HTTPRoute 조기 생성 (OIDC 검증 전 필수)
- Keycloak HBONE NetworkPolicy (`keycloak-allow-hbone`, 포트 15008)
- ArgoCD ambient mesh opt-out (`istio.io/dataplane-mode: none`)
- ArgoCD ClusterRoleBinding namespace 자동 패치 (devtools)
- CoreDNS hairpin fix (Traefik ClusterIP로 `*.local.narwhal.internal` 해석)
- README에 릴리스/라이선스 배지

### 변경
- 네임스페이스 재구조화: 개별 OSS NS → 기능별 통합 NS
  - `metallb-system`, `traefik`, `cert-manager`, `cnpg-system`, `kyverno` → `platform-system`
  - `keycloak`, `oauth2-proxy` → `iam`
  - `argocd`, `gitea`, `harbor`, `headlamp` → `devtools`
  - `seaweedfs`, `velero`, `openbao` → `storage`
- 그룹명 복수→단수: `cluster-admins`→`cluster-admin`, `developers`→`developer`, `viewers`→`viewer`
- 사용자명 변경: `k8s-admin`→`admin`, `developer`→`dev`
- PeerAuthentication STRICT → PERMISSIVE (kubelet probe + external 트래픽 허용)
- Keycloak hostname v1(`hostname-url`) → v2(`hostname.hostname` + `hostname.strict`)

### 수정
- Keycloak Operator NetworkPolicy에 HBONE 15008 누락 (mesh-to-mesh 통신 실패)
- ArgoCD ClusterRoleBinding subject namespace 불일치 (`argocd`→`devtools`)
- ArgoCD pods CrashLoopBackOff (ztunnel이 kubelet probe 차단)
- yq OIDC URL에 셸 따옴표 삽입 → API 서버 크래시
- API 서버 OIDC 플래그 추가 시점 문제 (HTTPRoute 미존재)

## [0.1.0] - 2026-02-20

### 추가
- Vagrant 기반 Kubernetes v1.35 IDP 클러스터 자동 프로비저닝
- 2-Phase 프로비저닝 구조 (Phase 1: 클러스터 인프라, Phase 2: 플랫폼 앱)
- HA Control Plane: 3 masters + kube-vip VIP (192.168.56.100)
- CNI: Cilium v1.19 (kube-proxy replacement) + Hubble 네트워크 옵저버빌리티
- Service Mesh: Istio v1.29 ambient mode (zero sidecars, ztunnel mTLS)
- Gateway API: Traefik v3.6 + cert-manager self-signed TLS
- Storage: NFS (Block) + SeaweedFS (S3) + nfs-quota-agent
- Database: CloudNative-PG v1.28 통합 `narwhal-db` (Keycloak, Gitea, Harbor 공유)
- IAM/SSO: Keycloak v26.5 OIDC (6개 앱 연동: ArgoCD, Grafana, Gitea, Harbor, Headlamp, OAuth2-Proxy)
- GitOps: ArgoCD v3.3 + Gitea v1.25 (App-of-Apps 패턴)
- Observability: Prometheus + Grafana + Loki + Tempo + Promtail
- Security: cert-manager (TLS), OpenBao (Secrets), Kyverno (Policy)
- Backup: Velero + CNPG barman → SeaweedFS S3
- Networking: MetalLB (LoadBalancer), dnsmasq (로컬 DNS)
- Dashboard: Headlamp + OAuth2-Proxy
- 클러스터 검증 스크립트 (`verify-cluster.sh`, `test-sso.sh`)
- SSO CA cert 자동 배포 (Headlamp, Grafana, ArgoCD)
- DNS HA: 모든 master 노드에 dnsmasq, CoreDNS forward 설정

### 변경

- 3 CNPG 클러스터 → 통합 `narwhal-db` (HA failover, ExternalName 서비스)
- 개별 스크립트 → kube-ready-box 기반 공통 스크립트 분리
- 토폴로지: 단일 노드 → 3m+3w (Master NoSchedule, Worker에서 플랫폼 앱 실행)
- NFS StorageClass: 계층적 subDir + 최적화된 mountOptions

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
