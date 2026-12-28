# Runbook: Kubernetes control-plane etcd 암호화 스냅샷 백업 (#1178)

CronJob `storage/etcd-snapshot`(`gitops/resources/etcd-backup.yaml`, Application `etcd-backup`)이 6시간마다(`15 */6 * * *` UTC)
control plane 하나에서 etcd snapshot을 받아 검사하고, [OpenBao 백업](openbao-snapshot-backup.md)과 **같은 운영자 공개 인증서**로 암호화해
SeaweedFS 버킷 `etcd-backup`에 `etcd-<UTC>.snap.cms`로 올립니다. 7일 보관합니다.

> **검증 상태:** 2026-12-25 일회용 kubeadm 1.38.0 클러스터(Cilium 대신 kindnet)에서 시험했습니다. 정기 실행과 수동 실행,
> 2절 3항의 업그레이드 절차, 손상 snapshot·수신자 없음·S3 중단 시 실패, 1GiB 경계, 7일 만료, 5절의 가져오기(API 있음·없음)와
> 복원, 암호화 키 교체 후 복원이 통과했습니다. **Vagrant·Kakao 클러스터, Cilium·Istio ambient를 거치는 접속, Argo CD 배포,
> 알림 발생, Kyverno 판정은 시험하지 않았습니다.** 리뷰로 고친 뒤에는 Pod가 배치된 직후(시작 전)
> control plane 세 대 중 한 대를 잃은 경우와, [중지]한 상태에서 snapshot을 가져와 복원하는 절차를 같은 날 다시 시험해 통과했습니다.

## 1. 보호 범위와 한계

- **기본 저장소는 같은 클러스터 안입니다.** SeaweedFS는 이 클러스터에서 돕니다. 클러스터 전체, SeaweedFS 볼륨 노드, master-1(NFS)을
  잃으면 버킷의 snapshot도 함께 잃습니다. 6절의 `scripts/ops/pull-etcd-snapshot.py`(macOS `launchd` 일일 복사)로 최신 `.snap.cms`를
  운영자 Mac(`~/narwhal-backups/etcd`, Gitea 백업은 `~/narwhal-backups/gitea`)에 복사해 두면 클러스터 전체를 잃은 뒤에도 그 사본으로 복원할 수 있습니다. 다만
  **운영자 Mac과 클러스터를 함께 잃는 경우**(같은 장비에서 도는 로컬 Vagrant VM의 호스트 디스크 손실이나 같은 장소의 동시 손실)는
  다루지 않습니다.
- **S3 키를 가진 주체는 snapshot을 지울 수 있습니다.** `etcd` 식별자는 버킷 `etcd-backup`의 `Write`·`List`만 가집니다(읽기
  불가). 그러나 SeaweedFS는 `DeleteObject`·`DeleteMultipleObjects`를 `Write`로 허용합니다(4.58에서 확인). Secret
  `storage/etcd-backup-s3-credentials`를 읽거나 이 Pod를 장악하면 모든 snapshot을 지우거나 덮어쓸 수 있습니다. filer를 직접
  쓸 수 있는 SeaweedFS 관리자도 같습니다.
- **Job의 etcd 인증서는 cluster-admin만큼 강합니다.** `ca.crt`와 `healthcheck-client.{crt,key}`만 읽기 전용으로 mount하지만,
  etcd RBAC가 없어 이 인증서로 모든 키를 읽고 쓸 수 있습니다. 소유자가 수용한 위험입니다.
- **크기 한도 1GiB.** 평문은 메모리 emptyDir `work`(1Gi)에만 있습니다. etcd 기본 quota는 2GiB라서, 데이터베이스 파일이 1GiB를
  넘으면 `snapshot` 컨테이너가 쓰기 오류(`no space left on device`)로 실패하고 Job이 실패하며 8시간 뒤
  `EtcdSnapshotBackupStale`이 울립니다. 현재 크기: control plane에서 `sudo ls -l /var/lib/etcd/member/snap/db`.
  시험에서 1,020,706,848바이트는 성공했고(Pod 메모리 최대 1231MiB / 1280MiB), 1,099,771,904바이트는 24초 만에 실패했습니다.
  **compaction이나 객체 삭제만으로는 파일이 줄지 않습니다.** `etcdctl defrag`를 해야 줄어듭니다(시험에서 1.1GB → 4MB,
  [etcd 운영 기준](../common/etcd-operations.md) D4: 한 번에 한 멤버). defrag로도 1GiB를 넘으면 `work`·`out` `sizeLimit`,
  `snapshot`·`verify` 메모리 한도, storage quota를 함께 올립니다.
- **작은 노드:** Job은 control plane의 메모리를 씁니다. 평문 snapshot만큼(최대 1GiB, 메모리 한도 1280Mi) RAM(tmpfs)에
  올라갑니다. control plane이 4GB면 데이터베이스가 수백 MB일 때부터 메모리 압박으로 etcd·API 지연이나 eviction이 생길 수
  있습니다. 첫 실행과 데이터베이스가 커진 뒤에는 `free -h`와 etcd 지연 알림을 확인하고, 여유가 없으면
  `kubectl -n storage patch cronjob etcd-snapshot`이 아니라 Git에서 `suspend: true`로 두십시오(알림은 계속 울립니다).
  참고 측정(일회용 kubeadm 클러스터, 2026-12-25, 평문 875MB): `snapshot` 8초·컨테이너 최대 816MiB(그중 tmpfs 799MiB),
  `encrypt` 30초, `upload` 28초. `encrypt`·`upload`는 page cache로 256Mi 한도에 닿았지만 OOM은 없었습니다. etcd 지연에 주는
  영향은 확정하지 못했습니다.
- **저장 공간:** 7일 x 하루 4개 = 평소 28개이고, 각 파일은 그 시점의 데이터베이스 크기와 비슷합니다(압축하지 않음). 1GiB면
  약 28GiB입니다. SeaweedFS volume 데이터는 `narwhal.io/seaweedfs-volume=true` 노드의 **hostPath `/ssd/object_store`** 에 있고
  (차트 값의 50Gi PVC는 쓰이지 않습니다), 그 노드 디스크를 Velero·CNPG·Loki·Tempo 데이터와 함께 씁니다. 활성화하기 전과
  데이터베이스가 커지면 빈 공간이 데이터베이스 크기 x 28보다 큰지 확인하십시오.

  ```bash
  sudo ls -l /var/lib/etcd/member/snap/db                                      # control plane에서
  kubectl get node -l narwhal.io/seaweedfs-volume=true                         # volume 노드 확인
  df -h /ssd/object_store                                                      # 그 노드에서
  ```

- **오래된 객체:** 7일이 지나고 **동시에** 최신 28개에 들지 않는 객체만 지웁니다. 시계가 앞서 있어도 최신 28개는 남습니다.
  수동 실행을 많이 하면 28개보다 오래된 것부터 7일 뒤에 지워지고, Job이 멈추면 아무것도 지워지지 않습니다.
- control plane이 하나도 Ready가 아니거나 API 서버가 없으면 실행되지 않습니다. HA에서는 Pod가 배치된 노드의 멤버를 읽습니다.
  뒤처진 멤버였다면 그만큼 오래된 내용일 수 있습니다.

## 2. 활성화

1. OpenBao 백업의 수신자 ConfigMap `storage/openbao-backup-recipient`를 그대로 씁니다. 아직 없으면
   [OpenBao 백업 3절](openbao-snapshot-backup.md)을 따릅니다. 없으면 Pod가 시작하지 못해(FailedMount) Job이 1200초 뒤
   실패하고 알림이 울립니다. Phase 2는 멈추지 않고 degraded로 끝납니다. 지문 고정 `RECIPIENT_FPR`은 두 CronJob이 같아야 합니다.
   Phase 2와 `verify-cluster.sh`는 수신자 인증서, S3 Secret, 마지막 성공 시각을 봅니다. 첫 성공 전에는 `ok`가 아니라
   "no successful run yet"입니다.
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

   다시 실행하면 `s3.bucket.create` 줄이 무해한 `error: bucket etcd-backup already exists` 오류를 출력할 수 있으며, 마지막 줄에
   `etcd-backup`이 나오면 정상입니다.

4. 첫 실행을 확인합니다.

   ```bash
   kubectl -n storage create job --from=cronjob/etcd-snapshot etcd-snapshot-manual
   kubectl -n storage wait --for=condition=complete job/etcd-snapshot-manual --timeout=1200s
   kubectl -n storage logs job/etcd-snapshot-manual --all-containers
   ```

## 3. 복원에 필요한 키와 PKI는 따로 보관합니다

snapshot만으로는 클러스터를 되살릴 수 없습니다. 다음 둘을 **클러스터 밖의 운영자 보관소**에 따로 저장하십시오.
**snapshot(`~/narwhal-backups/etcd` 포함), 버킷 `etcd-backup`, 수신자 개인키와 같은 곳이나 바로 옆에 두지 마십시오.**
이 저장소의 어떤 것도 이 파일들을 복사하지 않습니다.

| 파일 | 없으면 |
|---|---|
| `/etc/kubernetes/enc/encryption-config.yaml` | snapshot 안의 Secret은 API 서버 키로 암호화되어 있어 **읽을 수 없습니다** |
| `/etc/kubernetes/pki/` 전체: `ca.crt`·`ca.key`, `etcd/ca.crt`·`etcd/ca.key`, `front-proxy-ca.crt`·`front-proxy-ca.key`, `sa.key`·`sa.pub` | control plane 노드를 잃으면 같은 클러스터로 되살릴 수 없습니다. CA가 다르면 kubelet·kubeconfig가 거부되고, `sa.key`가 다르면 snapshot의 ServiceAccount 토큰이 모두 무효입니다 |

파일은 [재해 복구 4절의 [내보내기]·[받기] 블록](../vagrant/disaster-recovery.md#자주-쓰는-블록)으로 호스트에 가져옵니다.
암호화 키는 `F=/etc/kubernetes/enc/encryption-config.yaml`이고, PKI는 먼저 한 파일로 묶습니다.

```bash
# control plane에서 root로. 만든 tar는 비밀키 묶음이다. [받기]가 끝나면 노드에서 지운다
(umask 077; tar -C /etc/kubernetes -czf /root/pki-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ).tar.gz pki)
```

**암호화 키는 덮어쓰지 않습니다.** 키를 교체(`rotate-etcd-encryption-key.sh`)하면 옛 키가 파일에서 지워지므로, 그 전에
만든 snapshot은 옛 파일로만 읽을 수 있습니다. 저장 이름([받기]의 `OUT`)에 날짜와 SHA-256을 넣으십시오.

```bash
# control plane에서. 출력한 이름으로 [받기]의 OUT을 정한다
SUM=$(sudo sha256sum /etc/kubernetes/enc/encryption-config.yaml | cut -d' ' -f1)
echo "encryption-config-$(date -u +%Y%m%dT%H%M%SZ)-${SUM:0:12}.yaml"
```

새 파일을 저장해도 옛 파일은 **그 키로 만든 snapshot이 모두 만료될 때까지(교체 후 최소 7일, 그리고 클러스터 밖에 복사해 둔
`.snap.cms`를 버릴 때까지)** 보관합니다. 어느 snapshot이 어느 파일을 쓰는지는 snapshot 시각과 파일 이름의 날짜로 정합니다.

클러스터는 사본이 실제로 있는지 알 수 없습니다. 저장한 뒤 파일의 SHA-256을 기록하면 `verify-backup.sh --section=etcd`가
기록이 없거나 키가 바뀌었을 때 경고합니다.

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

알림 `EtcdSnapshotBackupStale`: 마지막 성공이 8시간을 넘었거나, CronJob 생성 8시간 뒤에도 성공이 없습니다. CronJob이
suspend여도 울립니다. `EtcdSnapshotBackupAbsent`: CronJob이 삭제되었거나 kube-state-metrics 데이터가 없습니다.

| 증상 | 원인과 조치 |
|---|---|
| Pod `Init:0/3`, FailedMount | 수신자 ConfigMap 또는 S3 Secret이 없음(2절). control plane에 `healthcheck-client.crt/key`가 없어도 같음. 1200초 뒤에는 Pod가 지워져 Job의 `DeadlineExceeded` 이벤트만 남음 |
| `snapshot` 실패 `no space left on device` 또는 `OOMKilled` | 데이터베이스 파일이 1GiB 한도를 넘음. 먼저 `etcdctl defrag`, 그래도 넘으면 한도 상향(1절) |
| `snapshot` 실패, 접속/TLS 오류 | 노드의 `status.hostIP`에서 etcd가 `:2379`를 듣는지, 인증서 SAN에 그 IP가 있는지 확인 |
| `verify` 실패 | snapshot 데이터베이스가 손상됨. etcd 로그 확인 |
| `encrypt`: `snapshot SHA-256 does not match` / `too short` | 전송이 끊겼거나 손상됨. 아무것도 올리지 않는다 |
| `encrypt`: 인증서 오류 | [OpenBao runbook 7절](openbao-snapshot-backup.md)의 같은 메시지 |
| `upload`: `AccessDenied`, `NoSuchBucket` | 버킷 `etcd-backup`이 없을 수 있음(SeaweedFS에서 부재 시 `AccessDenied` 응답 가능). 먼저 `seaweedfs-filer-0`에서 `weed shell`의 `s3.bucket.list`로 확인한 뒤 2절 3항 수행 |
| `upload`: `Connect timeout on endpoint URL` | `seaweedfs-s3` Pod, Service, NetworkPolicy 확인. 두 번 시도하고 약 11분 뒤 실패 |
| Job이 `SuccessCriteriaMet`에 머물고 Pod가 `Terminating` | 실행 중에 control plane이 죽음. 다른 노드의 Pod가 이미 올렸을 수 있으니 `upload` 로그의 `snapshot OK`를 확인. 다음 정기 실행이 이 Job을 밀어낸다(`Replace`). 그 전에 `EtcdSnapshotBackupStale`이 울릴 수 있으며, 노드를 영영 잃었으면 `kubectl delete node <이름>`으로 바로 끝난다. 그 노드가 다시 등록되면 control-plane label과 taint를 직접 다시 붙인다 |

실패한 실행은 아무것도 지우지 않습니다. 오래된 객체는 새 업로드를 목록에서 확인한 뒤에만 지웁니다.

## 5. 복원

**가져오기, 확인, 복호화, 검사는 되도록 etcd를 멈추기 전에([중지] 전에) 끝냅니다.** 노드를 재부팅한 뒤에는 snapshot을
가져올 수 없게 될 수 있습니다. 이미 [중지]했더라도 filer(와 SeaweedFS master·volume) 컨테이너가 계속 돌고 있으면 API 없이
가져오는 5.3절은 그대로 동작합니다.

### 5.1 어느 snapshot을 쓸까

- 잃으려는 변경(사고, 잘못된 삭제) **전** 시각의 것 가운데 가장 새로운 것. 파일 이름이 UTC 시각입니다.
- 그 파일의 `snapshot OK: ... sha256=<값>` 로그 줄을 찾을 수 있는 것. Job 로그는 마지막 성공 1개만, 최대 24시간 남습니다
  (`kubectl create job --from=cronjob`으로 만든 수동 Job도 CronJob 소유라서 history limit에 함께 지워집니다)
  (`kubectl -n storage logs job/<이름> -c upload`, API가 없으면 그 Pod가 돈 control plane의
  `/var/log/pods/storage_etcd-snapshot-*/upload/*.log`). 더 오래된 줄은 Loki(클러스터 안, 감사 로그가 아니면 30일)에 있습니다.
  API가 죽고 Loki도 내려갔으며 `/var/log/pods`에도 로그가 남지 않아 어떤 줄도 찾을 수 없으면, 출처 확인이 되지 않는다는 점을
  알고 감수한 상태에서 그 snapshot을 쓸 수 있습니다(복호화와 5.4절 3번의 내장 SHA-256 검사는 그대로 수행합니다).
- 암호화 키와 etcd/Kubernetes 버전이 맞는 것(아래 "얼마나 오래된").

**snapshot에는 출처 증명이 없습니다.** 인증서는 공개 정보이고 S3 키를 가진 주체는 임의의 etcd 내용을 암호화해 올릴 수 있으며,
그런 파일은 정상으로 복원됩니다. SHA-256 비교는 **클러스터 밖에 따로 적어 둔 값**과 할 때만 의미가 있습니다. 중요한 변경 전에
`.snap.cms`를 `~/narwhal-backups/etcd`가 아닌 디렉터리에 복사하고(6절의 보관 개수에 밀려 지워지지 않게) `snapshot OK` 줄도 함께 적어 두십시오. 같은 클러스터의 로그만 확인할 수 있으면 클러스터를 장악한
공격자에 대해서는 보장이 없습니다.

### 5.2 가져오기: API 서버가 있을 때

6절의 `scripts/ops/pull-etcd-snapshot.py`가 사고 전 시각의 `etcd-<UTC>.snap.cms`를 이미 `~/narwhal-backups/etcd`에 복사해
두었으면 다시 가져올 필요 없이 바로 5.4절로 갑니다.

Job의 S3 식별자는 읽을 수 없습니다. SeaweedFS filer에서 꺼냅니다(master-1).

```bash
kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.ls -l /buckets/etcd-backup' | weed shell"
kubectl -n storage port-forward seaweedfs-filer-0 8888:8888 &
PF=$!
curl --retry 10 --retry-delay 1 --retry-connrefused -fo etcd-<UTC>.snap.cms http://127.0.0.1:8888/buckets/etcd-backup/etcd-<UTC>.snap.cms
kill "$PF"
```

### 5.3 가져오기: API 서버가 없을 때

> **시험 범위:** 2026-12-25, 일회용 kubeadm 클러스터(control plane을 [중지]한 상태, filer는 worker에서 실행)에서 아래 방식으로
> 5MB 파일을 가져왔고 MD5가 filer의 ETag와 같았습니다. API 없이 filer 노드를 재부팅하자 kubelet이 컨테이너를 하나도 시작하지
> 않았고 옛 컨테이너의 `ctr tasks start`도 실패했습니다(`can't find shim for sandbox`). Vagrant·Kakao 클러스터에서는
> 시험하지 않았습니다.

이미 돌고 있는 filer 컨테이너는 API 서버가 죽어도 계속 돕니다. filer가 있는 노드를 찾아(노드마다 첫 명령의 출력이 있는지
확인) 그 안에서 꺼냅니다. SeaweedFS의 master·volume Pod도 돌고 있어야 합니다.

```bash
# filer가 도는 노드에서 root로. ID가 한 줄이어야 한다. 재시작한 적이 있으면 옛 컨테이너도 목록에 남으므로 도는 것만 고른다
RUNNING=$(ctr -n k8s.io tasks ls | awk '$3 == "RUNNING" { print $1 }')
ID=$(ctr -n k8s.io containers ls -q 'labels."io.kubernetes.pod.namespace"==storage,labels."io.kubernetes.pod.name"==seaweedfs-filer-0,labels."io.kubernetes.container.name"==seaweedfs' | grep -Fx "$RUNNING"); echo "$ID"
ex() { ctr -n k8s.io tasks exec --exec-id "x$$-$RANDOM" "$ID" "$@" </dev/null; }   # </dev/null이 없으면 붙여 넣은 다음 줄들을 삼킨다
ex sh -c "echo 'fs.ls -l /buckets/etcd-backup' | weed shell"
F=etcd-<UTC>.snap.cms
(umask 077; ex wget -qO- "http://127.0.0.1:8888/buckets/etcd-backup/$F" > "/root/$F")
# 두 값(Etag, md5)이 같아야 한다
ex wget -S -O /dev/null "http://127.0.0.1:8888/buckets/etcd-backup/$F" 2>&1 | grep -i ' etag'
md5sum < "/root/$F"
install -o vagrant -g vagrant -m 600 "/root/$F" /home/vagrant/etcd-transfer
```

파일 이름이 틀리면 `404`가 나고 빈 파일이 남습니다. 재해 복구 4절의 `[내보내기]` 블록은 control plane의 `[설정]` 함수(`have_space`)를
쓰므로 worker에서는 동작하지 않습니다. 위 `install`로 `/home/vagrant/etcd-transfer`에 둔 뒤 운영자 PC(호스트)에서
[재해 복구 4절의 [받기] 블록](../vagrant/disaster-recovery.md#자주-쓰는-블록)을 `VM=<그 worker, 예: worker-1>`,
`OUT=etcd-<UTC>.snap.cms`로 실행해 `$HOME/narwhal-backups/etcd/$OUT`으로 가져오고, 끝나면 노드의 `"/root/$F"`도 지웁니다.

**이 방법도 안 되는 경우:** API 서버 없이 그 노드(또는 master·volume Pod의 노드)를 재부팅한 뒤(kubelet은 API 없이 이 Pod들을
다시 만들지 못합니다), 그 노드나 볼륨 저장소를 잃은 경우. 재부팅만 했고 디스크가 남아 있으면 volume 파일(`/ssd/object_store`)과
filer 저장소(master-1 NFS의 PVC)의 **사본**으로 임시 `weed server`를 띄워 읽을 수 있었지만(일회용 클러스터에서 1회), 두 저장소가
모두 필요하고 여기에 절차로 적지 않았습니다. **단일 노드 클러스터에서 재부팅했거나 노드를 잃었으면 클러스터 밖에
미리 복사해 둔 `.snap.cms`만 쓸 수 있습니다.** 그러니 주기적으로 밖에 복사해 두십시오.

### 5.4 확인, 복호화, 검사

1. 로그의 값과 비교합니다(5.1절처럼 로그 줄을 찾을 수 없어 출처 확인 없이 감수하고 쓸 때는 건너뜁니다). 다르면 쓰지 않습니다.

   ```bash
   sha256sum etcd-<UTC>.snap.cms        # macOS는 shasum -a 256
   ```

2. 운영자 PC에서 복호화합니다(개인키는 클러스터에 올리지 않습니다). `openssl cms -decrypt`는 파일 전체를 메모리에 올립니다.
   OpenSSL 4.1에서 354MB 파일에 약 1.8GB(5배)를 썼습니다. 1GiB snapshot이면 5GiB 이상 비워 두십시오.

   ```bash
   umask 077
   openssl cms -decrypt -binary -inform DER -in etcd-<UTC>.snap.cms -inkey <개인키> -recip <인증서> -out etcd-<UTC>.db
   ```

3. etcd가 붙인 SHA-256을 확인합니다(`etcdutl snapshot status`는 이 값을 보지 않습니다). 두 줄이 같아야 합니다.

   ```bash
   N=$(wc -c < etcd-<UTC>.db)
   head -c $((N - 32)) etcd-<UTC>.db | shasum -a 256 | cut -d' ' -f1
   tail -c 32 etcd-<UTC>.db | od -An -v -tx1 | tr -d ' \n'; echo
   ```

4. 복호화한 `.db`를 master-1로 보내고 [재해 복구 4절 시나리오 3](../vagrant/disaster-recovery.md#시나리오-3-snapshot에서-복원)을
   따릅니다. `etcdutl snapshot restore`가 SHA-256을 다시 검사합니다. `--skip-hash-check`를 쓰지 마십시오. 그 snapshot 시점의
   암호화 키 파일도 함께 준비합니다. 복원이 끝나면 평문 `.db`를 모든 곳에서 지웁니다.

### 얼마나 오래된 snapshot까지 쓸까 (제안, 소유자 결정 전)

- 쓰지 않습니다: 그 뒤에 Kubernetes/etcd를 업그레이드함, 클러스터 PKI를 다시 만듦, 암호화 키를 바꾸고 옛 키가 없음.
- 복원하면 snapshot 이후의 API 변경(새 Secret, PV 연결, lease)을 모두 잃습니다. PVC 데이터는 되돌아가지 않아 객체와 어긋날 수
  있습니다. 24시간보다 오래됐고 Git·Velero·CNPG·OpenBao 백업이 더 새로우면 재설치와 비교하여 결정하십시오.

## 6. 운영자 Mac으로 일일 복사 (`pull-etcd-snapshot.py`)

클러스터를 잃어도 암호화된 백업이 남도록, 같은 `scripts/ops/pull-etcd-snapshot.py`가 한 번의 `kubectl port-forward`로 최신
`etcd-<UTC>.snap.cms`(`etcd-backup`, 소유자 결정 2026-12-27)와 최신 `gitea-<UTC>.tar.gz.cms`(`gitea-backup`, 소유자 결정
2026-12-28; [Gitea 백업 런북 7절](gitea-backup.md#7-운영자-mac으로-일일-복사))를 모두 운영자 Mac에 복사합니다(R519).
**개인키를 쓰지 않습니다.** 암호문만 가져오며, filer에는 읽기만 합니다. 파일 이름과 `launchd` 레이블(`io.narwhal.etcd-snapshot-pull`)은
그대로이므로, 이미 에이전트가 설치된 Mac은 `~/narwhal-backups/bin/pull-etcd-snapshot.py` 파일만 교체하면 재설치 없이 두 백업을
모두 받습니다.

```bash
# context는 복사와 설치에 반드시 지정한다 (kubectl config get-contexts); 기본은 etcd·gitea 둘 다 복사
python3 scripts/ops/pull-etcd-snapshot.py --context vagrant-narwhal
# 수동으로 한 종류만 복사하려면 --only etcd 또는 --only gitea를 준다
python3 scripts/ops/pull-etcd-snapshot.py --context vagrant-narwhal --only gitea
# 최신 정상 사본의 나이 (클러스터 없이 동작, 기본은 둘 다 표시, 한도 48시간)
python3 scripts/ops/pull-etcd-snapshot.py --status
# 하루 한 번(12:30)과 로드 시 실행하는 launchd 에이전트 설치, 해제
python3 scripts/ops/pull-etcd-snapshot.py --context vagrant-narwhal --install-agent
python3 scripts/ops/pull-etcd-snapshot.py --uninstall-agent
```

- **저장:** 기본 디렉터리는 `etcd`가 `~/narwhal-backups/etcd`, `gitea`가 `~/narwhal-backups/gitea`입니다(둘 다 디렉터리 `0700`,
  파일 `0600`). 크기, filer `ETag`(MD5), 남아 있으면 upload 로그(`snapshot OK` / `backup OK`)의 SHA-256, CMS 프레이밍을 확인한
  뒤에만 이름을 바꿉니다. 종류별로 새 파일을 저장한 뒤에만 최신 14개(`--keep`)를 남기며, 이름 형식이 다른 파일은 건드리지 않습니다.
  **오래 둘 사본(직접 받은 것, 중요한 변경 전의 것)과, 클러스터를 다시 만들기 전의 모든 사본은 다른 디렉터리로 옮기십시오.**
  그대로 두면 새 사본 14개에 밀려 지워집니다.
- **`--dir`과 `--only`:** `--dir`은 `etcd` 디렉터리를 지정합니다(기본 `~/narwhal-backups/etcd`). 다른 클러스터용으로 기본값이 아닌
  `--dir`을 주면 `etcd`만 복사·점검하며(기본 `~/narwhal-backups/gitea`를 덮어쓰지 않기 위함), `--only gitea`와는 함께 쓸 수 없습니다.
  `--dir`을 생략하거나 기본값 `~/narwhal-backups/etcd`를 주면(기존 에이전트 plist 포함) `etcd`와 `gitea`를 모두 처리합니다.
- **한쪽 실패·Gitea 미활성 클러스터·종료 코드:** 한 종류가 실패하거나 오래되어도 다른 종류의 복사는 계속 실행합니다.
  종료 코드는 처리한 종류 중 가장 나쁜 값입니다(`0` 정상, `1` 실패 또는 `STALE`—복사는 됐지만 클러스터의 최신 백업이 오래된 경우 포함,
  `2` 잘못된 옵션·context, `3` 클러스터 미접속—VM이 꺼져 있으면 정상). 클러스터에 `gitea-backup` 버킷이 없거나(HTTP 404) 아직
  `gitea-<UTC>.tar.gz.cms` 객체가 없을 때는 그 사실을 출력하고, 로컬 Gitea 사본이 이미 있거나 `CronJob devtools/gitea-backup`이
  존재할 때만 실패로 셉니다(아직 `gitea-backup`을 쓰지 않는 클러스터는 건너뛰며, 반대로 CronJob을 막 배포하고 첫 `02:40 UTC` 실행 전이라면
  첫 백업이 끝날 때까지 실패합니다).
- **알림과 로그:** 사본이 `--max-age-hours`(48시간)보다 오래되거나 없으면 종류별로 macOS 알림을 띄우며 제목과 본문에 종류(`etcd` /
  `Gitea`)를 적습니다. 에이전트 로그는 `~/Library/Logs/io.narwhal.etcd-snapshot-pull.log`입니다.
- **에이전트:** 설치할 때의 스크립트 경로, kubeconfig, context를 plist에 고정합니다. 스크립트를 옮기면 새 경로에서 `--install-agent`를
  다시 실행하십시오. 옮긴 뒤 다시 설치하지 않으면 복사도 알림도 **아무 말 없이** 멈춥니다. 설치 뒤와 가끔 `launchctl print
  gui/$(id -u)/io.narwhal.etcd-snapshot-pull`(`last exit code`), 로그, `--status`를 확인하십시오. 재설치가 실패하면 한 번 더 실행하십시오.
- **macOS 로컬 네트워크 권한:** launchd 에이전트는 이 권한이 있어야 클러스터 주소에 접속합니다(Apple TN3179). 권한이 없으면 터미널에서는
  되는데 에이전트만 `no route to host`, 종료 코드 `3`으로 실패합니다. macOS는 에이전트가 실패 뒤 바로 끝나면 허용 창을 띄우지 않으므로
  스크립트가 약 1분간 다시 시도합니다. 창이 뜨면 허용하고, 없으면 **시스템 설정 → 개인정보 보호 및 보안 → 로컬 네트워크**에서 Python을
  켜십시오(macOS 27.2부터 추가 버튼이 있음). 그 뒤 `launchctl kickstart -k gui/$(id -u)/io.narwhal.etcd-snapshot-pull`을 실행하고
  `last exit code = 0`을 확인하십시오. 권한은 설치된 Python의 경로로 등록되므로, Homebrew Python을 올린 뒤에도 같은 확인을 하십시오.
- **복원:** etcd는 5.1절 기준으로 사고 **전** 시각의 파일을 골라 5.4절로 가고, Gitea는 [Gitea 백업 런북 5.1절](gitea-backup.md#51-백업-파일-내려받기-및-복호화-클러스터-밖)로 갑니다.
- **Mac 자체가 보호 대상이 됩니다.** FileVault, 화면 잠금, 백업 접근 통제를 유지하십시오.
  `/etc/kubernetes/enc`, `/etc/kubernetes/pki`, 수신자 개인키는 3절대로 따로 보관하고 **snapshot 옆에 두지 마십시오.**
- **다루지 않는 것:** Mac과 클러스터를 동시에 잃는 사고(같은 Mac의 Vagrant VM은 디스크를 잃으면 사본도 함께 잃습니다).
- **확인한 범위:** etcd 수동 복사와 `launchd` 에이전트 동작은 2026-12-27 `vagrant-narwhal`에서 확인했습니다(250113039바이트, 3초, 종료 코드 `0`;
  허용 창이 실제로 뜨는 것은 미확인). etcd와 Gitea를 함께 복사하는 수동 실행은 2026-12-28에 같은 클러스터에서 확인했습니다(Gitea
  16535061바이트, 로그의 SHA-256과 일치). 부분 실패·버킷 부재 분기는 스텁 기반 `R519`로만 확인했습니다.
