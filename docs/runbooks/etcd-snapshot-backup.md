# Runbook: Kubernetes control-plane etcd 암호화 스냅샷 백업 (#1178)

CronJob `storage/etcd-snapshot`(`gitops/resources/etcd-backup.yaml`, Application `etcd-backup`)이 6시간마다(`15 */6 * * *` UTC)
control plane 하나에서 etcd snapshot을 받아 검사하고, [OpenBao 백업](openbao-snapshot-backup.md)과 **같은 운영자 공개 인증서**로 암호화해
SeaweedFS 버킷 `etcd-backup`에 `etcd-<UTC>.snap.cms`로 올립니다. 7일 보관합니다.

> **검증 상태:** 실제 클러스터에서 실행한 적이 없습니다. 정적 검사와 stub 실행(R517), 호스트의 etcd 3.7.3·SeaweedFS 4.58로
> 일부 동작만 확인했습니다. Pod 실행, hostPath, `HOST_IP:2379` 접속, mesh, 복원은 미확인입니다.

## 1. 보호 범위와 한계

- **같은 클러스터 안에 저장합니다.** SeaweedFS는 이 클러스터에서 돕니다. 클러스터 전체, SeaweedFS 볼륨 노드, master-1(NFS)을
  잃으면 snapshot도 함께 잃습니다. 외부 대상은 아직 없습니다. 필요하면 5절의 방법으로 `.snap.cms`를 주기적으로 클러스터 밖에
  복사하십시오.
- **S3 키를 가진 주체는 snapshot을 지울 수 있습니다.** `etcd` 식별자는 버킷 `etcd-backup`의 `Write`·`List`만 가집니다(읽기
  불가). 그러나 SeaweedFS는 `DeleteObject`·`DeleteMultipleObjects`를 `Write`로 허용합니다(4.58에서 확인). Secret
  `storage/etcd-backup-s3-credentials`를 읽거나 이 Pod를 장악하면 모든 snapshot을 지우거나 덮어쓸 수 있습니다. filer를 직접
  쓸 수 있는 SeaweedFS 관리자도 같습니다.
- **Job의 etcd 인증서는 cluster-admin만큼 강합니다.** `ca.crt`와 `healthcheck-client.{crt,key}`만 읽기 전용으로 mount하지만,
  etcd RBAC가 없어 이 인증서로 모든 키를 읽고 쓸 수 있습니다. 소유자가 수용한 위험입니다.
- **크기 한도 1GiB.** 평문은 메모리 emptyDir `work`(1Gi)에만 있습니다. etcd 기본 quota는 2GiB라서, 데이터베이스 파일이 1GiB를
  넘으면 `snapshot` 컨테이너가 쓰기 오류(`no space left on device`)로 실패하고 Job이 실패하며 8시간 뒤
  `EtcdSnapshotBackupStale`이 울립니다. 현재 크기: control plane에서 `sudo ls -l /var/lib/etcd/member/snap/db`.
  한도를 올리려면 `work`·`out` `sizeLimit`, `snapshot`·`verify` 메모리 한도, storage quota를 함께 올립니다.
- **저장 공간:** 7일 x 하루 4개 = 최대 28개. 각 파일은 그 시점의 데이터베이스 크기와 비슷합니다(압축하지 않음).
- control plane이 하나도 Ready가 아니거나 API 서버가 없으면 실행되지 않습니다. HA에서는 Pod가 배치된 노드의 멤버를 읽습니다.
  뒤처진 멤버였다면 그만큼 오래된 내용일 수 있습니다.

## 2. 활성화

1. OpenBao 백업의 수신자 ConfigMap `storage/openbao-backup-recipient`를 그대로 씁니다. 아직 없으면
   [OpenBao 백업 3절](openbao-snapshot-backup.md)을 따릅니다. 없으면 Pod가 시작하지 못해(FailedMount) Job이 1200초 뒤
   실패하고 알림이 울립니다. Phase 2는 멈추지 않고 degraded로 끝납니다. 지문 고정 `RECIPIENT_FPR`은 두 CronJob이 같아야 합니다.
2. 새로 설치한 클러스터는 Phase 2가 S3 식별자, Secret, 버킷을 만듭니다.
3. **기존 클러스터**는 GitOps만으로는 Secret과 버킷이 생기지 않습니다. Phase 2 전체를 다시 돌릴 필요는 없습니다. 이 버전의
   `scripts/`와 `gitops/`를 master-1에 동기화한 뒤([gitops-push](../common/gitops-push.md)), master-1에서:

   ```bash
   # S3 식별자 etcd와 Secret storage/etcd-backup-s3-credentials를 만든다. 기존 키는 유지한다.
   # s3_sync_server_config는 seaweedfs-s3 Deployment를 다시 시작한다(S3가 잠시 끊긴다).
   bash -c 'set -euo pipefail; source /home/vagrant/scripts/common/lib.sh; ensure_s3_identities; s3_sync_server_config'
   kubectl rollout status deployment/seaweedfs-s3 -n storage --timeout=180s
   kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.create -name etcd-backup' | weed shell"
   kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.list' | weed shell" | grep etcd-backup
   ```

4. 첫 실행을 확인합니다.

   ```bash
   kubectl -n storage create job --from=cronjob/etcd-snapshot etcd-snapshot-manual
   kubectl -n storage wait --for=condition=complete job/etcd-snapshot-manual --timeout=1200s
   kubectl -n storage logs job/etcd-snapshot-manual --all-containers
   ```

## 3. 암호화 키 `/etc/kubernetes/enc`는 따로 보관합니다

snapshot 안의 Secret은 API 서버 키로 암호화되어 있습니다. **`/etc/kubernetes/enc/encryption-config.yaml`이 없으면 복원해도
Secret을 읽을 수 없습니다.** 클러스터 밖의 운영자 보관소에 따로 저장하십시오. **snapshot, 버킷 `etcd-backup`, 수신자 개인키와
같은 곳에 두지 마십시오.** 이 저장소의 어떤 것도 이 파일을 복사하지 않습니다.

클러스터는 사본이 실제로 있는지 알 수 없습니다. 저장한 뒤 파일의 SHA-256을 기록하면 `verify-backup.sh --section=etcd`가
기록이 없거나 키가 바뀌었을 때 경고합니다. 키를 교체(`rotate-etcd-encryption-key.sh`)하면 다시 저장하고 다시 기록합니다.

```bash
# master-1에서, 사본을 클러스터 밖에 저장하고 확인한 뒤에만
SUM=$(sudo sha256sum /etc/kubernetes/enc/encryption-config.yaml | cut -d' ' -f1)
kubectl create configmap etcd-backup-enc-record -n storage --from-literal=sha256="$SUM" --dry-run=client -o yaml | kubectl apply -f -
```

## 4. 점검

```bash
kubectl -n storage get cronjob etcd-snapshot
kubectl -n storage get job,pod -l app.kubernetes.io/name=etcd-snapshot
bash /home/vagrant/scripts/test/verify-backup.sh --section=etcd
```

알림 `EtcdSnapshotBackupStale`: 마지막 성공이 8시간을 넘었거나, CronJob 생성 8시간 뒤에도 성공이 없습니다.

| 증상 | 원인과 조치 |
|---|---|
| Pod `ContainerCreating`, FailedMount | 수신자 ConfigMap 또는 S3 Secret이 없음(2절). control plane에 `healthcheck-client.crt/key`가 없어도 같음 |
| `snapshot` 실패 `no space left on device` 또는 `OOMKilled` | 데이터베이스가 1GiB 한도를 넘음(1절) |
| `snapshot` 실패, 접속/TLS 오류 | 노드의 `status.hostIP`에서 etcd가 `:2379`를 듣는지, 인증서 SAN에 그 IP가 있는지 확인 |
| `verify` 실패 | snapshot 데이터베이스가 손상됨. etcd 로그 확인 |
| `encrypt`: `snapshot SHA-256 does not match` / `too short` | 전송이 끊겼거나 손상됨. 아무것도 올리지 않는다 |
| `encrypt`: 인증서 오류 | [OpenBao runbook 7절](openbao-snapshot-backup.md)의 같은 메시지 |
| `upload`: AccessDenied, NoSuchBucket | 2절 3항 |

실패한 실행은 아무것도 지우지 않습니다. 오래된 객체는 새 업로드를 목록에서 확인한 뒤에만 지웁니다.

## 5. 복원

1. **snapshot을 가져옵니다.** Job의 식별자는 읽을 수 없습니다. SeaweedFS filer에서 꺼냅니다(master-1, API가 살아 있을 때).

   ```bash
   kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.ls -l /buckets/etcd-backup' | weed shell"
   kubectl -n storage port-forward seaweedfs-filer-0 8888:8888 &
   curl -fo etcd-<UTC>.snap.cms http://127.0.0.1:8888/buckets/etcd-backup/etcd-<UTC>.snap.cms
   ```

   API 서버가 이미 없으면 이 경로를 쓸 수 없습니다. 그래서 중요한 변경 전에는 `.snap.cms`를 클러스터 밖에 복사해 두십시오.
2. **운영자 PC에서 복호화합니다**(개인키는 클러스터에 올리지 않습니다). `openssl cms -decrypt`는 파일 전체를 메모리에 올립니다.
   OpenSSL 4.1에서 354MB 파일에 약 1.8GB(5배)를 썼습니다. 1GiB snapshot이면 5GiB 이상 비워 두십시오.

   ```bash
   umask 077
   openssl cms -decrypt -binary -inform DER -in etcd-<UTC>.snap.cms -inkey <개인키> -recip <인증서> -out etcd-<UTC>.db
   ```

3. 복호화한 `.db`를 master-1의 `$RUN`에 올리고 [재해 복구 4절 시나리오 3](../vagrant/disaster-recovery.md#시나리오-3-snapshot에서-복원)을
   따릅니다. `etcdutl snapshot restore`가 SHA-256을 검사합니다. `--skip-hash-check`를 쓰지 마십시오. 복원이 끝나면 평문 `.db`를
   모든 곳에서 지웁니다.

### 얼마나 오래된 snapshot까지 쓸까 (제안, 소유자 결정 전)

- 쓰지 않습니다: 그 뒤에 Kubernetes/etcd를 업그레이드함, 클러스터 PKI를 다시 만듦, 암호화 키를 바꾸고 옛 키가 없음.
- 복원하면 snapshot 이후의 API 변경(새 Secret, PV 연결, lease)을 모두 잃습니다. PVC 데이터는 되돌아가지 않아 객체와 어긋날 수
  있습니다. 24시간보다 오래됐고 Git·Velero·CNPG·OpenBao 백업이 더 새로우면 재설치와 비교하여 결정하십시오.
