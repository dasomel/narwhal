# Gitea 암호화 백업 운영 런북 (#1207)

CronJob `devtools/gitea-backup`(`gitops/resources/gitea-backup.yaml`, Application `gitea-backup`)이 매일 `02:40 UTC`에
(`schedule: "40 2 * * *"`, CNPG base backup `02:00 UTC` 이후) PVC `devtools/gitea-shared-storage`의 영속 데이터를
메모리 `emptyDir`(`512Mi`)로 복사해 저장소마다 `git fsck --full`로 검증(변동 시 최대 3회 재복사)한 뒤
`gitea-backup-manifest.txt`를 포함해 `.tar.gz`로 묶고, OpenBao 백업과 같은 공개 수신자 인증서로
CMS(`AES-256-CBC` + `RSA-OAEP`) 암호화해 SeaweedFS 버킷 `gitea-backup`에 `gitea-<UTC>.tar.gz.cms`로 올립니다.
최근 14일·최소 14개를 남깁니다.

> **실제로 확인한 범위 (2026-12-28, 로컬 클러스터):** 2절 활성화, 3절 수동 실행, 첫 정기 실행, 5.1절 내려받기·복호화·전송을
> 적힌 명령대로 실행했습니다(전송 블록에는 확인용 출력만 더했습니다). **복원 시험:** 격리한 네임스페이스에서 Mac 사본과 CNPG 아카이브만으로 Gitea를 되살렸습니다.
> DB는 `created_utc`로 PITR(약 45초), 파일은 5.3절 2항(대상 경로만 바꿈)으로 복원했습니다. 관리자 로그인, 사용자·저장소 목록,
> 저장소 clone과 push, Helm 패키지 65개 내려받기가 되었고 라이브와 같았습니다(백업 뒤의 커밋 2개만 없음). `gitea doctor` 정상.
> **시험하지 않음:** 라이브 Gitea를 실제로 바꾸는 5.2절과 5.3절 1·3항(시나리오 4 전체, Helm 배포로 기동), Keycloak SSO 로그인,
> `SECRET_KEY`로 암호화된 값(지금 DB에 2단계 인증이나 Actions secret이 없음), 보존 정리, 알림 발화, 동시 push, 여러 노드.

## 1. 백업 범위와 위협 모델

### 포함·제외 경로

Gitea PVC(`devtools/gitea-shared-storage`, 파드 마운트 `/src`)는 NFS `root_squash` 때문에 #434부터
Velero `fs-backup`에서 제외됩니다(`12-gitea.sh`의 `backup.velero.io/backup-volumes-excludes=data`).
`gitea-backup` 파드는 Gitea 데이터 소유자(`uid/gid 1000`)로 실행해 아래 경로만 백업합니다.

- **백업 포함 (존재 시 복사):** `git`, `gitea/conf`, `jwt`, `ssh`, `packages`, `attachments`, `avatars`,
  `repo-avatars`, `actions_artifacts`, `actions_log`, `lfs`, `custom` 및 Gitea rootless 차트의 `gitea/` 하위 경로
  (`gitea/jwt`, `gitea/packages`, `gitea/attachments`, `gitea/avatars`, `gitea/repo-avatars`,
  `gitea/actions_artifacts`, `gitea/actions_log`, `gitea/lfs`, `gitea/public`, `gitea/templates`).
- **백업 제외 (복사하지 않음):** `queues`, `tmp`, `home`, `repo-archive`, `indexers`, `sessions`, `log` 및 차트
  `HOME=/data/gitea/git`(`12-gitea.sh`, `gitea/git`; 재기동 시 재생성되거나 실행 중 잠금·임시·홈 파일이 있는 경로).
- **미등록 경로·저장소 부분 실패 (`DEGRADED`):** 복사 뒤 `/src`와 `/src/gitea` 최상위를 포함·제외 목록과 대조해 목록에 없는
  비어 있지 않은 항목이 있으면 경고 로그, 매니페스트 `not_included=<이름>`, `work/degraded`를 남깁니다. 복사 전·후 및
  복사본의 `git for-each-ref` 비교나 `git fsck --full`이 3회 시도 후에도 일부 저장소만 실패하면(복사 I/O 오류·`app.ini`
  누락·저장소 0건은 즉시 치명적 실패) 나머지 볼륨 복사는 유지하고 `fsck_failed=<경로>`와 `work/degraded`를 기록한 뒤
  업로드·검증·보존까지 마치고 `backup DEGRADED:`를 출력한 후 종료 코드 `1`로 끝내 `GiteaBackupJobFailed`가 울리게 합니다.
  (`backoffLimit: 1` 때문에 같은 날 재시도 업로드가 한 번 더 수행되며 이는 허용된 동작입니다.)
- **아카이브 내부 검증:** `.tar.gz` 루트에 `gitea-backup-manifest.txt`(생성 UTC 시각, 저장소 수, 파일 수,
  이미지 태그, 해당 시 `fsck_failed=`/`not_included=` 줄, 모든 파일의 SHA-256 목록)가 함께 들어갑니다.
- **Velero 파드 제외:** 백업 파드 템플릿에는 `velero.io/exclude-from-backup: "true"`와
  `backup.velero.io/backup-volumes-excludes: work,out`가 설정되어 평문·임시 볼륨이 Velero로 복사되지 않습니다.

### 위협 모델과 보안 경계

- **고민감 비밀 포함:** 백업 아카이브(`.tar.gz`)에는 `gitea/conf/app.ini`(`SECRET_KEY`, `INTERNAL_TOKEN`, DB 비밀번호),
  `jwt/`(OAuth2/JWT 서명 키), `ssh/`(SSH 호스트 개인키)가 들어갑니다. 복호화한 파일과 추출 디렉터리는 `0600`/`0700`으로
  다루고 작업 뒤 즉시 삭제하십시오.
- **수신자 개인키 격리:** 복호화 개인키(`openbao-backup-key.pem`)는 OpenBao·etcd 백업과 같은 운영자 오프라인 키입니다.
  개인키는 클러스터 안(ConfigMap/Secret/VM)에 두지 말고, SeaweedFS 백업과 분리된 오프라인 매체에 보관하십시오.
- **S3 키 탈취 위험:** S3 식별자 `gitea`는 버킷 `gitea-backup`의 `Write`와 `List`만 가집니다(`Read` 없음). 다만
  SeaweedFS는 `DeleteObject`를 `Write` 권한으로 처리하므로, `devtools/gitea-backup-s3-credentials`를 읽거나 파드를
  장악하면 저장된 Gitea 백업을 지우거나 덮어쓸 수 있습니다(`D-gitea-s3`).
- **클러스터 내부 저장:** SeaweedFS는 이 클러스터 안에 있으므로 클러스터나 스토리지를 잃으면 백업도 함께 사라집니다.
  [7절](#7-운영자-mac으로-일일-복사)([etcd 백업 런북 6절](etcd-snapshot-backup.md#6-운영자-mac으로-일일-복사-pull-etcd-snapshotpy))의 일일 Mac 복사로 `~/narwhal-backups/gitea`에 사본을 남겨 두면 클러스터 전체를 잃은 뒤에도 복원할 수 있습니다(단, 같은 호스트에서 도는 로컬 Vagrant VM의 호스트 디스크 동시 손실은 제외).
- **메시·권한 경계:** `gitea-backup`은 `devtools` ambient 메시에 편입되어(`istio-system` `STRICT` mTLS),
  `storage-ingress-policy.yaml`이 `devtools`의 `app.kubernetes.io/name: gitea-backup` -> `seaweedfs-s3` (`8333`, `15008`)만
  허용합니다. 파드 라벨에 `app=gitea`나 `app.kubernetes.io/name: gitea`를 두지 않으므로 Gitea 서비스나 DB/Gitea
  수신 정책이 백업 파드를 선택하지 않습니다.

## 2. 기존 클러스터 활성화 절차

새 설치(`scripts/up.sh`)는 Phase 2에서 S3 식별자, 버킷, 수신자 복사까지 자동으로 연결합니다. 이미 떠 있는
클러스터에 GitOps로 `gitea-backup`을 처음 들이면 아래 순서대로 활성화합니다.

1. **새 `scripts/`·`gitops/`를 `master-1`에 먼저 동기화:** 기존 클러스터에서는 먼저 이 버전의 `scripts/`와 `gitops/`를
   `master-1`(`/home/vagrant/scripts`, `/home/vagrant/gitops`)에 동기화합니다([etcd 런북 2절](etcd-snapshot-backup.md#2-활성화),
   [gitops-push](../common/gitops-push.md)). 이전 버전의 `scripts/common/lib.sh`에는 `gitea` 식별자가 없어
   `ensure_s3_identities`가 오류 없이 조용히 `gitea` S3 키를 만들지 않고 지나갑니다.
2. **수신자 인증서 확인:** `storage/openbao-backup-recipient`가 없으면
   [OpenBao 스냅샷 백업 런북](openbao-snapshot-backup.md#1-키-생성과-공개-인증서-등록-한-번)대로 키를 생성해
   `storage`에 먼저 등록하고, 지문이 `gitops/resources/gitea-backup.yaml`의 `RECIPIENT_FPR`와 일치하는지 확인합니다.
3. **`devtools` 네임스페이스로 수신자 복사:** 개인키가 절대 포함되지 않도록 검증 헬퍼로 복사합니다.

   ```bash
   source /home/vagrant/scripts/common/lib-openbao-backup.sh
   openbao_backup_sync_recipient devtools
   echo "state=${OPENBAO_RECIPIENT_SYNC_STATE} msg=${OPENBAO_RECIPIENT_SYNC_MSG}"
   ```

4. **S3 식별자·Secret·버킷 생성:** 기존 S3 키는 보존됩니다.

   ```bash
   # gitea 식별자와 Secret devtools/gitea-backup-s3-credentials를 만들고 S3 서버 설정에 반영한다.
   # s3_sync_server_config는 seaweedfs-s3 Deployment를 다시 시작한다(S3가 잠시 끊긴다). 빼면 업로드가 거부된다.
   bash -c 'set -euo pipefail; source /home/vagrant/scripts/common/lib.sh; ensure_s3_identities; s3_sync_server_config'
   kubectl rollout status deployment/seaweedfs-s3 -n storage --timeout=180s

   # gitea-backup 버킷 생성 및 확인
   kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.create -name gitea-backup' | weed shell"
   kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.list' | weed shell" | grep gitea-backup
   ```

   다시 실행하면 `s3.bucket.create`가 무해한 `error: bucket gitea-backup already exists`를 출력할 수 있으나,
   마지막 줄에 `gitea-backup`이 보이면 정상입니다.

5. **GitOps 반영 및 검증:** `scripts/gitops/push-to-gitea.sh`로 `gitea-backup`, `storage-ingress-policy`,
   `namespace-quotas`, `narwhal-alerts`를 동기화한 뒤 검증 스크립트를 실행합니다.

   ```bash
   bash /home/vagrant/scripts/test/verify-backup.sh --section=gitea
   ```

## 3. 수동 실행과 확인

정기 시각(`02:40 UTC`)을 기다리지 않고 백업을 한 번 실행하려면:

```bash
bash -s <<'EOF'
set -euo pipefail
JOB="gitea-backup-manual-$(date -u +%Y%m%d%H%M%S)"
kubectl create job -n devtools --from=cronjob/gitea-backup "${JOB}"
deadline=$((SECONDS + 300))
state=""
while [ "${SECONDS}" -lt "${deadline}" ]; do
  if kubectl -n devtools wait --for=condition=complete "job/${JOB}" --timeout=5s >/dev/null 2>&1; then
    state="complete"
    break
  fi
  if kubectl -n devtools wait --for=condition=failed "job/${JOB}" --timeout=0s >/dev/null 2>&1; then
    state="failed"
    break
  fi
  kubectl -n devtools get "job/${JOB}" >/dev/null
  sleep 2
done
kubectl -n devtools get "job/${JOB}"
if [ "${state}" != "complete" ]; then
  echo "ERROR: job/${JOB} finished with state=${state:-timeout}" >&2
  exit 1
fi
EOF
```

최신 백업 로그에서 단계별 결과를 확인합니다(`upload` 컨테이너의 `sha256=` 값을 기록해 두면 복원 시 대조할 수 있습니다).

```bash
bash -s <<'EOF'
set -euo pipefail
POD=$(kubectl get pod -n devtools -l app.kubernetes.io/name=gitea-backup --sort-by=.metadata.creationTimestamp -o jsonpath="{.items[-1].metadata.name}")
[ -n "${POD}" ] || { echo "ERROR: no gitea-backup pod found" >&2; exit 1; }
kubectl logs -n devtools "${POD}" -c archive
kubectl logs -n devtools "${POD}" -c encrypt
kubectl logs -n devtools "${POD}" -c upload
EOF
```

## 4. 정기 점검

`prometheus-alerts.yaml`의 `gitea-backup` 그룹은 아래 세 알림을 정의합니다.

- `GiteaBackupStale` (`critical`, `for: 15m`): 마지막 성공(`kube_cronjob_status_last_successful_time`)이 26시간(`93600`초)을
  넘겼거나, CronJob 생성 후 26시간이 지났는데도 한 번도 성공하지 못했을 때(중단 `spec.suspend: true` 예외 없음).
- `GiteaBackupJobFailed` (`warning`, `for: 30m`): 최근 스케줄(`last_schedule_time`)이 시작된 뒤 `activeDeadlineSeconds`(20분) +
  여유(10분) 안에 성공하지 못해 실패 또는 정체 상태일 때.
- `GiteaBackupAbsent` (`critical`, `for: 15m`): `devtools/gitea-backup` CronJob이 삭제되었거나 kube-state-metrics 메트릭이
  수집되지 않을 때.

```bash
# 전체 상태 점검
bash /home/vagrant/scripts/test/verify-backup.sh --section=gitea
kubectl get cronjob,jobs -n devtools -l app.kubernetes.io/name=gitea-backup
```

| 증상 | 원인 및 확인 방법 |
|------|-------------------|
| `Pod CreateContainerConfigError` / `Init:0/2` 정체 (`recipient` 또는 `s3-credentials`) | `devtools/openbao-backup-recipient` 또는 `devtools/gitea-backup-s3-credentials` 부재. 2절 3–4항 실행 |
| `archive`: `missing gitea/conf/app.ini` 또는 `no *.git repositories` | `gitea-shared-storage` PVC 마운트·초기화(`12-gitea.sh`) 확인(즉시 실패, 아카이브 미생성) |
| `upload`: `backup DEGRADED: ...` (종료 코드 `1`, `GiteaBackupJobFailed`) | 전체 볼륨 아카이브는 S3에 업로드·보존되었으나 일부 사유가 격하됨(`backoffLimit: 1`로 같은 날 재시도 업로드가 1회 더 실행됨). (1) `fsck_failed=<경로>`: 해당 저장소만 3회 시도 뒤에도 `git for-each-ref` 불일치(백업 중 푸시) 또는 `git fsck --full` 실패. 수동 1회 재실행 후 계속되면 Gitea 파드에서 해당 `.git` 저장소 점검·복구. (2) `not_included=<이름>`: `/src` 또는 `/src/gitea` 최상위에 포함·제외 목록에 없는 비어 있지 않은 항목 존재. `gitea-backup.yaml`의 포함·제외 목록 갱신 |
| `archive`: `No space left on device` (`512Mi` `work` 한도 초과) | 영속 데이터가 `512Mi` 임시 메모리 한도를 넘김(`stage` + `.tar.gz` 공존). `gitea-backup.yaml`의 `work`/`out` `sizeLimit`, `archive` 메모리 limit, `namespace-quotas.yaml` `devtools` 버스트 한도를 함께 상향 |
| `encrypt`: `recipient.pem` 불일치·만료·약한 키·개인키 오류 | `openbao-backup-recipient` 점검. 개인키가 들어갔다면 즉시 ConfigMap 교체 및 오프라인 키 폐기·재발급 |
| `upload`: `AccessDenied` / `NoSuchBucket` / 연결 실패 | `weed shell` `s3.bucket.list`로 `gitea-backup` 버킷 확인, `seaweedfs-s3-config` 내 `gitea` 식별자(`ensure_s3_identities`), `storage-ingress-policy.yaml`과 ambient/waypoint 상태 확인 |

## 5. 복원

> **일부만 검증한 절차:** 격리한 시험에서 확인한 범위는 이 문서 첫머리에 있습니다. 라이브 Gitea에 적용한 적은 없습니다.
> 시험용으로 다른 네임스페이스에 되살릴 때는 `app.ini`의 `[database] HOST`가 운영 DB를 가리키므로, 켜기 **전에** 바꾸고
> 운영 DB로 가는 통신을 막으십시오.
> 복원 전 현재 `/srv/nfs/k8s/devtools/gitea-shared-storage`와 CNPG `gitea` 데이터베이스 상태를 별도 사본으로 남겨 두십시오.

### 5.1 백업 파일 내려받기 및 복호화 (클러스터 밖)

`gitea` S3 키에는 `Read` 권한이 없으므로, `etcd-snapshot-backup.md`와 같이 `seaweedfs-filer`에서 직접 내려받아
(또는 S3 읽기 권한이 있는 별도 관리 도구로) 작업 디렉터리(`0700`)로 가져온 뒤 기록해 둔 `upload` 로그의 `sha256=`와 대조합니다.
[7절](#7-운영자-mac으로-일일-복사)의 일일 복사로 이미 `~/narwhal-backups/gitea`에 사고 전 시각의 `gitea-<UTC>.tar.gz.cms`가 있으면 다시 내려받지 않고 `~/gitea-restore`로 복사해 바로 복호화 단계로 갈 수 있습니다.

```bash
# SeaweedFS 버킷 목록 확인
kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.ls -l /buckets/gitea-backup' | weed shell"

# 클러스터 밖 복구 작업 디렉터리 준비
bash -s <<'EOF'
set -euo pipefail
mkdir -m 0700 -p ~/gitea-restore
kubectl -n storage port-forward pod/seaweedfs-filer-0 18888:8888 &
PF_PID=$!
trap 'kill "${PF_PID}" 2>/dev/null || true' EXIT
sleep 2
curl --retry 5 --retry-connrefused -fo ~/gitea-restore/gitea-<UTC>.tar.gz.cms \
  "http://127.0.0.1:18888/buckets/gitea-backup/gitea-<UTC>.tar.gz.cms"
# 암호문 SHA-256 확인 (upload 로그의 sha256=... 과 대조)
sha256sum ~/gitea-restore/gitea-<UTC>.tar.gz.cms
EOF
```

오프라인 보관 매체의 개인키(`openbao-backup-key.pem`)와 공개 인증서(`recipient.pem`)로 복호화하고,
아카이브 내부 `gitea-backup-manifest.txt`의 모든 파일 해시와 개수를 검증합니다.

```bash
bash -s <<'EOF'
set -euo pipefail
umask 077
cd ~/gitea-restore
openssl cms -decrypt -binary -inform DER \
  -in gitea-<UTC>.tar.gz.cms \
  -inkey /path/to/openbao-backup-key.pem \
  -recip /path/to/recipient.pem \
  -out gitea.tar.gz
gzip -t gitea.tar.gz

rm -rf unpacked && mkdir -m 0700 unpacked
tar -xzpf gitea.tar.gz -C unpacked
sed -n '1,/^# sha256/p' unpacked/gitea-backup-manifest.txt   # created_utc / repo_count / file_count / degraded 줄 확인
(cd unpacked && grep -v '^#' gitea-backup-manifest.txt | grep -Ev '^(created_utc|repo_count|file_count|gitea_image|fsck_failed|not_included)=' | sha256sum -c -)
EOF
```

해시가 하나라도 다르면 `sha256sum`이 `FAILED`를 출력하고 블록이 실패합니다. 머리말에 `fsck_failed=<경로>`가 있으면 그
저장소는 백업할 때 이미 손상돼 있었습니다. 더 오래된 백업을 고르거나, 이 백업을 쓰고 그 저장소만 원본에서 다시 push합니다.

5.3절을 실행할 `master-1`로 옮깁니다. 저장소 최상위에서 실행하며, 평문 비밀(`app.ini`, JWT, SSH 키)이 두 곳에 생깁니다.
**푼 디렉터리가 아니라 `gitea.tar.gz`를 보내고 `master-1`에서 풉니다.** macOS의 `tar`로 다시 묶으면 파일마다 `._이름`이
생겨 Git 저장소 안(`refs/heads/._main`)까지 들어가고 `git fsck`가 실패합니다(2026-12-28 복원 시험에서 1,822개).

```bash
bash -s <<'EOF'
set -euo pipefail
umask 077
vagrant ssh-config master-1 > ~/gitea-restore/ssh.cfg
ssh -F ~/gitea-restore/ssh.cfg master-1 \
  'umask 077; rm -rf ~/gitea-restore && mkdir ~/gitea-restore && cat > ~/gitea-restore/gitea.tar.gz' < ~/gitea-restore/gitea.tar.gz
ssh -n -F ~/gitea-restore/ssh.cfg master-1 'set -eu; umask 077; cd ~/gitea-restore; mkdir unpacked
  tar -xzpf gitea.tar.gz -C unpacked; cd unpacked
  grep -E "^[0-9a-f]{64}  " gitea-backup-manifest.txt | sha256sum --quiet -c -
  echo "verified on master-1: $(grep -cE "^[0-9a-f]{64}  " gitea-backup-manifest.txt) files"'
EOF
```

### 5.2 Gitea 중지 및 PostgreSQL DB 복구

Gitea는 PVC `/data/queues`에 배타 잠금을 잡고 PostgreSQL(`narwhal-db`의 `gitea` DB)에 저장소·이슈·사용자·패키지
메타데이터를 보관합니다. **볼륨 파일만 되돌리면 DB와 상태가 어긋납니다.**

1. **자동 재조정·백업 일시 중지 및 Gitea 파드 완전 종료 관문 (시험하지 않음):** 복구 중 Argo CD `selfHeal`이나
   CronJob이 개입하지 않게 멈추고 Gitea를 축소한 뒤 파드가 실제로 모두 사라질 때까지 기다립니다(`no matching resources`는
   이미 파드가 0개라는 뜻이므로 허용하되, 마지막 확인에서 파드가 남았으면 중단합니다).

   ```bash
   bash -s <<'EOF'
   set -euo pipefail
   kubectl -n devtools patch cronjob gitea-backup -p '{"spec":{"suspend":true}}'
   # Argo CD가 관리하는 관련 앱에 selfHeal이 켜져 있다면 수동 조작 전 잠시 해제:
   # kubectl -n devtools patch application gitea-backup --type=merge -p '{"spec":{"syncPolicy":null}}'
   kubectl -n devtools scale deployment gitea --replicas=0
   out=""
   if ! out=$(kubectl -n devtools wait --for=delete pod -l app.kubernetes.io/name=gitea --timeout=180s 2>&1); then
     case "${out}" in
       *"no matching resources"*|*"No matching resources"*) ;;
       *) echo "ERROR: kubectl wait failed: ${out}" >&2; exit 1 ;;
     esac
   fi
   left=$(kubectl -n devtools get pod -l app.kubernetes.io/name=gitea -o name)
   if [ -n "${left}" ]; then
     echo "ERROR: Gitea pod(s) still present: ${left}" >&2
     exit 1
   fi
   EOF
   ```

2. **CNPG PostgreSQL 데이터베이스 복원 (PITR 자체는 격리 환경에서 시험함, 운영 DB 교체는 시험하지 않음):** `gitea-backup-manifest.txt`에 기록된 `created_utc` 직전/근처
   시점으로 `gitea` DB가 포함되도록 [CNPG PITR 복원 절차](../vagrant/disaster-recovery.md#시나리오-4-cnpg-backup에서-pitr-복원)를
   따릅니다(`02:40 UTC` Gitea 백업과 `02:00 UTC` CNPG base backup + WAL 아카이브의 시점 차이를 PITR로 맞춥니다).
   **중요:** 시나리오 4(시나리오 3 Step 2–10)를 진행할 때 **Step 10에서 `gitea`는 `--replicas=1`로 올리지 마십시오**
   (`harbor-core` 등 다른 앱만 복구). 기동된 파드가 기존 NFS inode를 붙잡은 상태에서 5.3절이 디렉터리를 옮기면
   복원된 파일이 반영되지 않습니다. Gitea는 5.3절에서 볼륨 파일을 되돌린 뒤에만 다시 올립니다.

### 5.3 PVC 파일 복원 및 확인

1–3항은 모두 `master-1`에서 같은 사용자(`vagrant`)로 실행합니다.

1. **Gitea 파드 중지 확인 관문 (시험하지 않음):** 시나리오 4 Step 10이나 다른 경로에서 Gitea가 다시 올라와 있을 수
   있으므로, 볼륨 디렉터리를 건드리기 전에 반드시 `gitea`를 0으로 축소하고 파드가 하나도 남지 않았는지 먼저 확인합니다.
   파드가 남아 있으면 여기서 중단합니다.

   ```bash
   bash -s <<'EOF'
   set -euo pipefail
   kubectl -n devtools scale deployment gitea --replicas=0
   out=""
   if ! out=$(kubectl -n devtools wait --for=delete pod -l app.kubernetes.io/name=gitea --timeout=180s 2>&1); then
     case "${out}" in
       *"no matching resources"*|*"No matching resources"*) ;;
       *) echo "ERROR: kubectl wait failed: ${out}" >&2; exit 1 ;;
     esac
   fi
   left=$(kubectl -n devtools get pod -l app.kubernetes.io/name=gitea -o name)
   if [ -n "${left}" ]; then
     echo "ERROR: Gitea pod(s) still present: ${left}" >&2
     exit 1
   fi
   EOF
   ```

2. **파일 복사·소유권 복구 및 마커 파일 기록 (격리 환경에서 시험함, 라이브 경로로는 시험하지 않음):** Gitea 파드가 완전히 내려간 것을 확인한 뒤, NFS 서버(`master-1`)의
   PVC 디렉터리에 추출된 디렉터리(`git`, `gitea/conf`, `jwt`, `ssh`, `packages`, `attachments`, `avatars`,
   `repo-avatars`, `actions_artifacts`, `actions_log`, `lfs`, `custom`, `gitea/*`)를 권한 보존(`cp -a`)으로 복원하고
   소유권을 `1000:1000`으로 맞춥니다. `gitea-backup-manifest.txt`는 라이브 PVC에서 지웁니다. Gitea를 올리기 **전**에
   임의의 난수 값을 담은 `.restore-verify-marker` 파일을 복원 디렉터리에 써 두어, 재기동 후 파드가 실제로 새 디렉터리를
   마운트했는지 증명합니다. 이 항을 마친 뒤 5.1절의 전송 블록을 다시 실행하면 `master-1`의 마커 사본도 지워지므로,
   그때는 1항(파드 중지 확인)부터 다시 실행합니다.

   ```bash
   # NFS 서버(master-1)에서 실행 (라이브 경로로는 시험하지 않음). ~/gitea-restore/unpacked 는 5.1절 마지막 블록이 옮겨 둔 것이다.
   sudo SRC="${HOME}/gitea-restore/unpacked" MARKER_OUT="${HOME}/gitea-restore/.restore-verify-marker" bash -s <<'EOF'
   set -euo pipefail
   TARGET="/srv/nfs/k8s/devtools/gitea-shared-storage"
   [ -d "${TARGET}" ] || { echo "ERROR: target missing: ${TARGET}" >&2; exit 1; }
   [ -s "${SRC}/gitea/conf/app.ini" ] || { echo "ERROR: unpacked backup missing app.ini: ${SRC}" >&2; exit 1; }
   BACKUP_DIR="${TARGET}.before-restore-$(date -u +%Y%m%dT%H%M%SZ)"
   mv "${TARGET}" "${BACKUP_DIR}"
   mkdir -m 0775 "${TARGET}"
   cp -a "${SRC}/." "${TARGET}/"
   rm -f "${TARGET}/gitea-backup-manifest.txt"
   MARKER_VAL=$(od -An -tx1 -N16 /dev/urandom | tr -d " \n")
   printf "%s\n" "${MARKER_VAL}" > "${TARGET}/.restore-verify-marker"
   chown -R 1000:1000 "${TARGET}"
   umask 077
   printf "%s\n" "${MARKER_VAL}" > "${MARKER_OUT}"
   chown "${SUDO_UID}:${SUDO_GID}" "${MARKER_OUT}"  # 다음 항은 sudo 없이 읽는다
   echo "RESTORE_BACKUP_DIR=${BACKUP_DIR}"
   echo "RESTORE_MARKER=${MARKER_VAL}"
   EOF
   ```

   - **`.before-restore-*`의 역할과 삭제 시점:** `${TARGET}.before-restore-<UTC>`는 복원 직전에 라이브 PVC에 있던
     **복원 전 원본 Gitea 볼륨 데이터**(저장소, `app.ini`, 패키지 등)의 안전 사본입니다. 복원 중 오류가 나거나 복원 뒤
     누락·오류가 확인되면 원래 디렉터리로 되돌리는 데 씁니다. 아래 3항의 마커 확인·`git fsck`·로그인·주요 저장소 검증을
     끝내고 며칠간 정상 운영을 확인한 뒤(더는 복원 전 상태로 되돌릴 필요가 없을 때) 운영자가
     `sudo rm -rf /srv/nfs/k8s/devtools/gitea-shared-storage.before-restore-<UTC>`로 직접 삭제하십시오.

3. **Gitea 재기동·볼륨 마커 증명·무결성 검증 (시험하지 않음):** Helm 시크릿·설정이 어긋났으면 `12-gitea.sh`로 재조정하고,
   Gitea를 다시 올린 뒤(Keycloak이 먼저 떠 있어야 합니다. 응답이 없으면 기동이 약 30초 늦고 SSO 로그인은 Gitea를 다시 시작할 때까지
   등록되지 않습니다) 파드 안에서 `.restore-verify-marker`를 읽어 기동 전 기록한 난수 값과 같은지 확인하고 삭제합니다
   (파드가 오래된 NFS 핸들을 붙잡고 있지 않음을 증명). 검증과 마커 제거가 끝난 뒤에야 `gitea-backup` CronJob을 재개합니다.

   ```bash
   bash -s <<'EOF'
   set -euo pipefail
   WANT_MARKER="${RESTORE_MARKER:-$(cat ~/gitea-restore/.restore-verify-marker)}"
   [ -n "${WANT_MARKER}" ] || { echo "ERROR: missing expected restore marker" >&2; exit 1; }

   kubectl -n devtools scale deployment gitea --replicas=1
   kubectl -n devtools rollout status deployment/gitea --timeout=180s
   kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=gitea -n devtools \
     --field-selector=status.phase=Running --timeout=180s

   GITEA_POD=$(kubectl get pod -n devtools -l app.kubernetes.io/name=gitea \
     --field-selector=status.phase=Running \
     -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.deletionTimestamp}{"\n"}{end}' \
     | awk 'NF == 1 { print $1; exit }')
   [ -n "${GITEA_POD}" ] || { echo "ERROR: running Gitea pod not found" >&2; exit 1; }

   GOT_MARKER=$(kubectl exec -n devtools "${GITEA_POD}" -c gitea -- cat /data/.restore-verify-marker)
   [ "${GOT_MARKER}" = "${WANT_MARKER}" ] || {
     echo "ERROR: pod marker mismatch (got=${GOT_MARKER}, want=${WANT_MARKER}) — stale NFS mount?" >&2
     exit 1
   }
   kubectl exec -n devtools "${GITEA_POD}" -c gitea -- rm -f /data/.restore-verify-marker
   rm -f ~/gitea-restore/.restore-verify-marker

   kubectl exec -n devtools "${GITEA_POD}" -c gitea -- sh -c \
     'set -eu; find /data/git -type d -name "*.git" -prune | while IFS= read -r d; do git -c safe.directory="*" -C "$d" fsck --full; done'
   kubectl exec -n devtools "${GITEA_POD}" -c gitea -- /app/gitea/gitea admin auth list
   kubectl -n devtools patch cronjob gitea-backup -p '{"spec":{"suspend":false}}'
   EOF
   ```

   머리말에 `fsck_failed`가 있던 백업이면 `git fsck`에서 멈추고 CronJob은 중단된 채 남습니다. Gitea는 떠 있으므로 그
   저장소를 원본에서 다시 push한 뒤, 먼저 `GITEA_POD=$(kubectl get pod -n devtools -l app.kubernetes.io/name=gitea -o jsonpath='{.items[0].metadata.name}')`를
   정하고 이 블록의 마지막 세 명령을 실행합니다(`GITEA_POD`는 블록 안에서만 정해집니다).

   브라우저에서 `https://gitea.<DOMAIN>` Keycloak SSO 및 `gitea-admin` 로그인과 주요 저장소 clone을 확인한 뒤,
   **두 곳 모두**에서 평문을 지웁니다(운영자 호스트와 `master-1`에서 각각 실행).

   ```bash
   find ~/gitea-restore -depth -delete
   ```

4. **패키지·DB 시점 불일치 주의:** Gitea Package Registry(`packages/`) 파일이나 첨부파일은 DB 메타데이터(`package_blob` 등)와
   트랜잭션으로 묶여 있지 않아, PITR 목표 시각과 `created_utc` 사이에 푸시된 패키지는 고아 파일이거나 DB 행만 있고
   blob이 없을 수 있습니다. 해당 패키지(예: Narwhal Helm 차트)는 `scripts/gitops/`나 빌드 파이프라인에서 다시 푸시하십시오.

5. **Velero 참고:** `gitea-shared-storage`는 Velero에서 제외되므로 Velero 백업을 조회·복원할 일이 있더라도
   `kubectl exec -n storage deployment/velero -- /velero backup get`처럼 서버 이미지의 `/velero`만 사용하십시오.

## 6. 업그레이드 참고

`gitops/resources/gitea-backup.yaml`의 `archive` 컨테이너 이미지는 Gitea 본체와 같은
`docker.gitea.com/gitea:28.4.0-rootless`를 사용합니다(`scripts/cluster/12-gitea.sh`, `scripts/airgap/images.txt`).
Gitea 차트나 이미지 버전을 올릴 때는 `archive` 이미지 태그와 `R521`(`scripts/test/lib/check-gitea-backup.py`) 핀도
함께 맞추고, Gitea PVC 디렉터리 레이아웃 변경 여부를 확인하십시오.

## 7. 운영자 Mac으로 일일 복사

소유자 결정(2026-12-28, R519)에 따라 `scripts/ops/pull-etcd-snapshot.py`가 매일 `etcd` 스냅샷과 함께 최신
`gitea-<UTC>.tar.gz.cms`를 하나의 `seaweedfs-filer-0` port-forward로 운영자 Mac의 `~/narwhal-backups/gitea`(`0700`,
파일 `0600`, 기본 14개 보관, 48시간 초과 시 알림)에 복사합니다. 개인키 없이 암호문만 가져오며, 크기·`ETag`(MD5)·`upload` 로그의
`backup OK` SHA-256(남아 있을 때)·CMS 프레이밍을 검증합니다.

```bash
# etcd와 Gitea 백업을 한 번에 복사
python3 scripts/ops/pull-etcd-snapshot.py --context vagrant-narwhal
# Gitea 백업만 수동 복사 또는 상태 확인
python3 scripts/ops/pull-etcd-snapshot.py --context vagrant-narwhal --only gitea
python3 scripts/ops/pull-etcd-snapshot.py --status --only gitea
```

이미 `io.narwhal.etcd-snapshot-pull` 에이전트가 설치된 Mac은 `~/narwhal-backups/bin/pull-etcd-snapshot.py` 파일만
교체하면 재설치 없이 두 백업을 모두 받습니다. 에이전트 설치, `--dir` 규칙, 버킷·객체가 아직 없는 클러스터 처리, 로컬 네트워크 권한,
오프라인 키 분리 주의사항은 [etcd 백업 런북 6절](etcd-snapshot-backup.md#6-운영자-mac으로-일일-복사-pull-etcd-snapshotpy)을 따릅니다.
