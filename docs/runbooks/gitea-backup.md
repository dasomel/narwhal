# Gitea 암호화 백업 운영 런북 (#1207)

CronJob `devtools/gitea-backup`(`gitops/resources/gitea-backup.yaml`, Application `gitea-backup`)이 매일 `02:40 UTC`에
(`schedule: "40 2 * * *"`, CNPG base backup `02:00 UTC` 이후) PVC `devtools/gitea-shared-storage`의 영속 데이터를
메모리 `emptyDir`(`512Mi`)로 복사해 저장소마다 `git fsck --full`로 검증(변동 시 최대 3회 재복사)한 뒤
`gitea-backup-manifest.txt`를 포함해 `.tar.gz`로 묶고, OpenBao 백업과 같은 공개 수신자 인증서로
CMS(`AES-256-CBC` + `RSA-OAEP`) 암호화해 SeaweedFS 버킷 `gitea-backup`에 `gitea-<UTC>.tar.gz.cms`로 올립니다.
최근 14일·최소 14개를 남깁니다.

> **실제로 확인한 범위 (2026-12-28, 로컬 클러스터):** 수신자 복사와, 같은 매니페스트로 만든 Job의 `archive`·`encrypt`
> 단계를 실행했습니다(파일 1,402개, 암호문 16,485,093바이트, 9초). 클러스터 밖에서 5.1절처럼 복호화해 매니페스트 해시
> 1,402개, `git fsck`, 그때의 라이브 볼륨과의 일치를 확인했습니다. S3 업로드·보존·알림, 그리고 Gitea와 DB를 되돌리는
> 5.2절과 5.3절은 "시험하지 않음"입니다.

## 1. 백업 범위와 위협 모델

### 포함·제외 경로

Gitea PVC(`devtools/gitea-shared-storage`, 파드 마운트 `/src`)는 NFS `root_squash` 때문에 #434부터
Velero `fs-backup`에서 제외됩니다(`12-gitea.sh`의 `backup.velero.io/backup-volumes-excludes=data`).
`gitea-backup` 파드는 Gitea 데이터 소유자(`uid/gid 1000`)로 실행해 아래 경로만 백업합니다.

- **백업 포함 (존재 시 복사):** `git`, `gitea/conf`, `jwt`, `ssh`, `packages`, `attachments`, `avatars`,
  `repo-avatars`, `actions_artifacts`, `actions_log` (Gitea rootless 차트의 `gitea/<subdir>` 하위 경로 포함).
- **백업 제외 (복사하지 않음):** `queues`, `tmp`, `home`, `repo-archive`, `indexers`, `sessions` (재기동 시
  재생성이 가능하거나 실행 중 잠금·임시 파일이 있는 경로).
- **아카이브 내부 검증:** `.tar.gz` 루트에 `gitea-backup-manifest.txt`(생성 UTC 시각, 저장소 수, 파일 수,
  이미지 태그, 모든 파일의 SHA-256 목록)가 함께 들어갑니다.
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
  재구축 대비가 필요하면 `gitea-<UTC>.tar.gz.cms`를 주기적으로 클러스터 밖으로 복제해 두십시오.
- **메시·권한 경계:** `gitea-backup`은 `devtools` ambient 메시에 편입되어(`istio-system` `STRICT` mTLS),
  `storage-ingress-policy.yaml`이 `devtools`의 `app.kubernetes.io/name: gitea-backup` -> `seaweedfs-s3` (`8333`, `15008`)만
  허용합니다. 파드 라벨에 `app=gitea`나 `app.kubernetes.io/name: gitea`를 두지 않으므로 Gitea 서비스나 DB/Gitea
  수신 정책이 백업 파드를 선택하지 않습니다.

## 2. 기존 클러스터 활성화 절차

새 설치(`scripts/up.sh`)는 Phase 2에서 S3 식별자, 버킷, 수신자 복사까지 자동으로 연결합니다. 이미 떠 있는
클러스터에 GitOps로 `gitea-backup`을 처음 들이면 아래 순서대로 활성화합니다. (실제 클러스터에서 시험하지 않음.)

1. **수신자 인증서 확인:** `storage/openbao-backup-recipient`가 없으면
   [OpenBao 스냅샷 백업 런북](openbao-snapshot-backup.md#1-키-생성과-공개-인증서-등록-한-번)대로 키를 생성해
   `storage`에 먼저 등록하고, 지문이 `gitops/resources/gitea-backup.yaml`의 `RECIPIENT_FPR`와 일치하는지 확인합니다.
2. **`devtools` 네임스페이스로 수신자 복사:** 개인키가 절대 포함되지 않도록 검증 헬퍼로 복사합니다.

   ```bash
   source /home/vagrant/scripts/common/lib-openbao-backup.sh
   openbao_backup_sync_recipient devtools
   echo "state=${OPENBAO_RECIPIENT_SYNC_STATE} msg=${OPENBAO_RECIPIENT_SYNC_MSG}"
   ```

3. **S3 식별자·Secret·버킷 생성:** 기존 S3 키는 보존됩니다.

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

4. **GitOps 반영 및 검증:** `scripts/gitops/push-to-gitea.sh`로 `gitea-backup`, `storage-ingress-policy`,
   `namespace-quotas`, `narwhal-alerts`를 동기화한 뒤 검증 스크립트를 실행합니다.

   ```bash
   bash /home/vagrant/scripts/test/verify-backup.sh --section=gitea
   ```

## 3. 수동 실행과 확인

정기 시각(`02:40 UTC`)을 기다리지 않고 백업을 한 번 실행하려면(시험하지 않음):

```bash
kubectl create job -n devtools --from=cronjob/gitea-backup gitea-backup-manual-$(date -u +%Y%m%d%H%M)
kubectl wait -n devtools --for=condition=complete job -l job-name --timeout=300s || true
kubectl get jobs -n devtools -l app.kubernetes.io/name=gitea-backup
```

최신 백업 로그에서 단계별 결과를 확인합니다(`upload` 컨테이너의 `sha256=` 값을 기록해 두면 복원 시 대조할 수 있습니다).

```bash
POD=$(kubectl get pod -n devtools -l app.kubernetes.io/name=gitea-backup --sort-by=.metadata.creationTimestamp -o jsonpath='{.items[-1].metadata.name}')
kubectl logs -n devtools "${POD}" -c archive
kubectl logs -n devtools "${POD}" -c encrypt
kubectl logs -n devtools "${POD}" -c upload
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
# 전체 상태 점검 (시험하지 않음)
bash /home/vagrant/scripts/test/verify-backup.sh --section=gitea
kubectl get cronjob,jobs -n devtools -l app.kubernetes.io/name=gitea-backup
```

| 증상 | 원인 및 확인 방법 |
|------|-------------------|
| Pod `CreateContainerConfigError` / `Init:0/2` 정체 (`recipient` 또는 `s3-credentials`) | `devtools/openbao-backup-recipient` 또는 `devtools/gitea-backup-s3-credentials` 부재. 2절 2–3항 실행 |
| `archive`: `missing gitea/conf/app.ini` 또는 `no *.git repositories` | `gitea-shared-storage` PVC 마운트·초기화(`12-gitea.sh`) 확인 |
| `archive`: `git fsck --full failed` (3회 재시도 뒤 실패) | 백업 중 쓰기가 겹쳤거나 실제 Git 저장소 손상. 수동 1회 재실행 후 계속 실패하면 Gitea 파드에서 해당 `.git` 저장소 점검 |
| `archive`: `No space left on device` (`512Mi` `work` 한도 초과) | 영속 데이터가 `512Mi` 임시 메모리 한도를 넘김(`stage` + `.tar.gz` 공존). `gitea-backup.yaml`의 `work`/`out` `sizeLimit`, `archive` 메모리 limit, `namespace-quotas.yaml` `devtools` 버스트 한도를 함께 상향 |
| `encrypt`: `recipient.pem` 불일치·만료·약한 키·개인키 오류 | `openbao-backup-recipient` 점검. 개인키가 들어갔다면 즉시 ConfigMap 교체 및 오프라인 키 폐기·재발급 |
| `upload`: `AccessDenied` / `NoSuchBucket` / 연결 실패 | `weed shell` `s3.bucket.list`로 `gitea-backup` 버킷 확인, `seaweedfs-s3-config` 내 `gitea` 식별자(`ensure_s3_identities`), `storage-ingress-policy.yaml`과 ambient/waypoint 상태 확인 |

## 5. 복원

> **미검증 절차:** 아래 복원 순서는 실제 클러스터에 적용·종단 검증하지 않았습니다("시험하지 않음").
> 복원 전 현재 `/srv/nfs/k8s/devtools/gitea-shared-storage`와 CNPG `gitea` 데이터베이스 상태를 별도 사본으로 남겨 두십시오.

### 5.1 백업 파일 내려받기 및 복호화 (클러스터 밖)

`gitea` S3 키에는 `Read` 권한이 없으므로, `etcd-snapshot-backup.md`와 같이 `seaweedfs-filer`에서 직접 내려받아
(또는 S3 읽기 권한이 있는 별도 관리 도구로) 작업 디렉터리(`0700`)로 가져온 뒤 기록해 둔 `upload` 로그의 `sha256=`와 대조합니다.

```bash
# SeaweedFS 버킷 목록 확인 (시험하지 않음)
kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.ls -l /buckets/gitea-backup' | weed shell"

# 클러스터 밖 복구 작업 디렉터리 준비
mkdir -m 0700 -p ~/gitea-restore
kubectl -n storage port-forward pod/seaweedfs-filer-0 18888:8888 &
PF_PID=$!
sleep 2
curl --retry 5 --retry-connrefused -fo ~/gitea-restore/gitea-<UTC>.tar.gz.cms \
  "http://127.0.0.1:18888/buckets/gitea-backup/gitea-<UTC>.tar.gz.cms"
kill "${PF_PID}" 2>/dev/null || true

# 암호문 SHA-256 확인 (upload 로그의 sha256=... 과 대조)
sha256sum ~/gitea-restore/gitea-<UTC>.tar.gz.cms
```

오프라인 보관 매체의 개인키(`openbao-backup-key.pem`)와 공개 인증서(`recipient.pem`)로 복호화하고,
아카이브 내부 `gitea-backup-manifest.txt`의 모든 파일 해시와 개수를 검증합니다.

```bash
umask 077
cd ~/gitea-restore
openssl cms -decrypt -binary -inform DER \
  -in gitea-<UTC>.tar.gz.cms \
  -inkey /path/to/openbao-backup-key.pem \
  -recip /path/to/recipient.pem \
  -out gitea.tar.gz
gzip -t gitea.tar.gz

mkdir -m 0700 unpacked
tar -xzpf gitea.tar.gz -C unpacked
head -n 6 unpacked/gitea-backup-manifest.txt   # created_utc / repo_count / file_count 확인
(cd unpacked && grep -v '^#' gitea-backup-manifest.txt | grep -Ev '^(created_utc|repo_count|file_count|gitea_image)=' | sha256sum -c -)
```

### 5.2 Gitea 중지 및 PostgreSQL DB 복구

Gitea는 PVC `/data/queues`에 배타 잠금을 잡고 PostgreSQL(`narwhal-db`의 `gitea` DB)에 저장소·이슈·사용자·패키지
메타데이터를 보관합니다. **볼륨 파일만 되돌리면 DB와 상태가 어긋납니다.**

1. **자동 재조정·백업 일시 중지 (시험하지 않음):** 복구 중 Argo CD `selfHeal`이나 CronJob이 개입하지 않게 멈추고
   Gitea를 축소합니다(`gitea` 자체 Helm 릴리스가 Argo CD 앱에 포함돼 있지 않더라도 `gitea-backup`과 플랫폼 앱을
   잠시 중지해 둡니다).

   ```bash
   kubectl -n devtools patch cronjob gitea-backup -p '{"spec":{"suspend":true}}'
   # Argo CD가 관리하는 관련 앱에 selfHeal이 켜져 있다면 수동 조작 전 잠시 해제:
   # kubectl -n devtools patch application gitea-backup --type=merge -p '{"spec":{"syncPolicy":null}}'
   kubectl -n devtools scale deployment gitea --replicas=0
   kubectl -n devtools rollout status deployment/gitea --timeout=120s
   ```

2. **CNPG PostgreSQL 데이터베이스 복원 (시험하지 않음):** `gitea-backup-manifest.txt`에 기록된 `created_utc` 직전/근처
   시점으로 `gitea` DB가 포함되도록 [CNPG PITR 복원 절차](../vagrant/disaster-recovery.md#시나리오-4-cnpg-backup에서-pitr-복원)를
   따릅니다. (`02:40 UTC` Gitea 백업과 `02:00 UTC` CNPG base backup + WAL 아카이브의 시점 차이를 PITR로 맞춥니다.)

### 5.3 PVC 파일 복원 및 확인

1. **파일 복사 및 소유권 복구 (시험하지 않음):** Gitea 파드가 중지된 상태에서 NFS 서버의 PVC 디렉터리(또는 `devtools`
   네임스페이스에 `gitea-shared-storage`를 마운트한 임시 `runAsUser: 1000` 파드)로 추출된 디렉터리(`git`, `gitea/conf`,
   `jwt`, `ssh`, `packages`, `attachments`, `avatars`, `repo-avatars`, `actions_artifacts`, `actions_log`)를
   권한 보존(`tar`/`rsync -a`)으로 덮어쓰고 소유권을 `1000:1000`으로 맞춥니다. `gitea-backup-manifest.txt`는
   라이브 PVC에 남기지 않도록 제외하거나 복사 후 삭제합니다.

   ```bash
   # 예시: NFS 경로 직접 복구 시 (사전 백업 후 실행, 시험하지 않음)
   TARGET="/srv/nfs/k8s/devtools/gitea-shared-storage"
   mv "${TARGET}" "${TARGET}.before-restore-$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir -m 0775 "${TARGET}"
   cp -a ~/gitea-restore/unpacked/. "${TARGET}/"
   rm -f "${TARGET}/gitea-backup-manifest.txt"
   chown -R 1000:1000 "${TARGET}"
   ```

2. **Gitea 재기동 및 검증 (시험하지 않음):** Helm 시크릿·설정이 어긋났으면 `12-gitea.sh`로 재조정하고, 파드를 다시 올려
   저장소 무결성과 로그인을 점검합니다.

   ```bash
   kubectl -n devtools scale deployment gitea --replicas=1
   kubectl -n devtools rollout status deployment/gitea --timeout=180s
   kubectl -n devtools patch cronjob gitea-backup -p '{"spec":{"suspend":false}}'

   GITEA_POD=$(kubectl get pod -n devtools -l app.kubernetes.io/name=gitea -o jsonpath='{.items[0].metadata.name}')
   kubectl exec -n devtools "${GITEA_POD}" -c gitea -- sh -c \
     'for d in $(find /data/git -type d -name "*.git" -prune); do git -c safe.directory="*" -C "$d" fsck --full || exit 1; done'
   kubectl exec -n devtools "${GITEA_POD}" -c gitea -- /app/gitea/gitea admin auth list
   ```

   브라우저에서 `https://gitea.<DOMAIN>` Keycloak SSO 및 `gitea-admin` 로그인과 주요 저장소 clone을 확인한 뒤,
   호스트의 `~/gitea-restore` 평문 작업 디렉터리를 안전하게 삭제합니다(`shred` 또는 즉시 제거).

3. **패키지·DB 시점 불일치 주의:** Gitea Package Registry(`packages/`) 파일이나 첨부파일은 DB 메타데이터(`package_blob` 등)와
   트랜잭션으로 묶여 있지 않아, PITR 목표 시각과 `created_utc` 사이에 푸시된 패키지는 고아 파일이거나 DB 행만 있고
   blob이 없을 수 있습니다. 해당 패키지(예: Narwhal Helm 차트)는 `scripts/gitops/`나 빌드 파이프라인에서 다시 푸시하십시오.

4. **Velero 참고:** `gitea-shared-storage`는 Velero에서 제외되므로 Velero 백업을 조회·복원할 일이 있더라도
   `kubectl exec -n storage deployment/velero -- /velero backup get`처럼 서버 이미지의 `/velero`만 사용하십시오.

## 6. 업그레이드 참고

`gitops/resources/gitea-backup.yaml`의 `archive` 컨테이너 이미지는 Gitea 본체와 같은
`docker.gitea.com/gitea:28.4.0-rootless`를 사용합니다(`scripts/cluster/12-gitea.sh`, `scripts/airgap/images.txt`).
Gitea 차트나 이미지 버전을 올릴 때는 `archive` 이미지 태그와 `R521`(`scripts/test/lib/check-gitea-backup.py`) 핀도
함께 맞추고, Gitea PVC 디렉터리 레이아웃 변경 여부를 확인하십시오.
