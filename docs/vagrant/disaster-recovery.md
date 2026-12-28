# Narwhal Disaster Recovery 런북

> Narwhal Kubernetes IDP 클러스터의 장애 복구 절차 문서
>
> **환경**: Vagrant + VMware Desktop, K8s 3 Master + 3 Worker
> **VIP**: 192.168.56.100 (kube-vip), **MetalLB**: 192.168.56.200, **NFS**: master-1(/srv/nfs/k8s)

---

## 목차

1. [단일 Worker 노드 장애](#1-단일-worker-노드-장애)
2. [단일 Master 노드 장애 (master-2/3)](#2-단일-master-노드-장애-master-23)
3. [Master-1 (Primary) 장애](#3-master-1-primary-장애)
4. [etcd 클러스터 복구](#4-etcd-클러스터-복구)
5. [데이터베이스 (CNPG) 복구](#5-데이터베이스-cnpg-복구)
6. [Velero 전체 클러스터 복원](#6-velero-전체-클러스터-복원)
7. [인증서 만료 대응](#7-인증서-만료-대응)
8. [Keycloak SSO 장애](#8-keycloak-sso-장애)
9. [ArgoCD GitOps 장애](#9-argocd-gitops-장애)
10. [NFS 스토리지 장애](#10-nfs-스토리지-장애)
11. [Istio Ambient Mesh 장애](#11-istio-ambient-mesh-장애)
12. [OpenBao 장애 및 Unseal](#12-openbao-장애-및-unseal)
13. [전체 클러스터 재구축](#13-전체-클러스터-재구축)
14. [부록: 빠른 진단 명령어](#부록-빠른-진단-명령어)
15. [부록: narwhal-db 복구 검증 기록](#부록-narwhal-db-복구-검증-기록)

---

## 1. 단일 Worker 노드 장애

### 증상

```bash
kubectl get nodes
# NAME          STATUS     ROLES    AGE
# worker-1      NotReady   <none>   1d    ← 장애
# worker-2      Ready      <none>   1d
# worker-3      Ready      <none>   1d
```

워커 노드 하나가 `NotReady`이면 해당 노드의 Pod가 다른 노드로 재스케줄링됩니다.

### 복구 절차

#### Step 1: 장애 원인 파악

```bash
# 호스트에서 VM 상태 확인
vagrant status

# 노드 이벤트/조건 확인
kubectl describe node worker-1 | grep -A 10 "Conditions:"
kubectl describe node worker-1 | grep -A 20 "Events:"
```

#### Step 2: VM 재시작

```bash
# 호스트 머신에서
vagrant halt worker-1
vagrant up worker-1

# VM 기동 후 kubelet 상태 확인 (VM 내에서)
vagrant ssh worker-1 -c "sudo systemctl status kubelet"
vagrant ssh worker-1 -c "sudo journalctl -u kubelet -n 50"
```

#### Step 3: 노드 상태 확인

```bash
# Ready 상태 복귀 확인 (최대 2-3분 대기)
kubectl get nodes -w

# 해당 노드의 Pod 재스케줄링 확인
kubectl get pods -A -o wide | grep worker-1
```

#### Step 4: 노드가 자동 복귀하지 않을 경우

```bash
# kubelet 재시작
vagrant ssh worker-1 -c "sudo systemctl restart kubelet"

# containerd 재시작 (런타임 문제일 경우)
vagrant ssh worker-1 -c "sudo systemctl restart containerd"

# 노드 drain 후 uncordon (Pod 재분배 강제)
kubectl drain worker-1 --ignore-daemonsets --delete-emptydir-data
# 문제 해결 후
kubectl uncordon worker-1
```

#### Step 5: 디스크 압력 (DiskPressure) 발생 시

```bash
# 디스크 사용량 확인
vagrant ssh worker-1 -c "df -h"

# 미사용 컨테이너 이미지 정리
vagrant ssh worker-1 -c "sudo ctr -n k8s.io images prune --all"

# 로그 정리
vagrant ssh worker-1 -c "sudo journalctl --vacuum-size=1G"
```

### 검증

```bash
kubectl get nodes
# NAME       STATUS   ROLES    AGE
# worker-1   Ready    <none>   ...  ← 복구 완료

kubectl get pods -A -o wide | grep worker-1
# 모든 Pod가 Running 상태인지 확인
```

---

## 2. 단일 Master 노드 장애 (master-2/3)

### 증상

master-2 또는 master-3이 `NotReady`이지만 VIP(192.168.56.100)는 정상 동작합니다.
etcd 3노드 클러스터에서 1노드 장애는 쿼럼(2/3)을 유지하므로 클러스터 운영에 영향 없습니다.

```bash
kubectl get nodes
# narwhal-master-1   Ready    control-plane   1d
# narwhal-master-2   NotReady control-plane   1d    ← 장애
# narwhal-master-3   Ready    control-plane   1d
```

### 복구 절차

#### Step 1: VM 재시작

```bash
# 호스트에서
vagrant halt master-2
vagrant up master-2

# kubelet 상태 확인
vagrant ssh master-2 -c "sudo systemctl status kubelet"
vagrant ssh master-2 -c "sudo systemctl status containerd"
```

#### Step 2: etcd 멤버 확인

VM을 다시 켜도 멤버가 unhealthy이거나 `unstarted`이면
[4절 시나리오 1](#시나리오-1-멤버-하나-손실-쿼럼-유지)을 따른다. 여기서 멤버를 지우거나 데이터를 지우지 않는다.

#### Step 3: kube-vip 상태 확인

```bash
# master-2의 kube-vip Static Pod 확인
vagrant ssh master-2 -c "sudo cat /etc/kubernetes/manifests/kube-vip.yaml | head -20"
vagrant ssh master-2 -c "sudo ps -ef | grep [k]ube-vip"
```

### 검증

```bash
# 모든 마스터 Ready 확인
kubectl get nodes | grep master

# etcd 멤버와 health는 4절의 [검증] 블록으로 확인한다
```

---

## 3. Master-1 (Primary) 장애

### 증상

master-1이 장애를 일으키면 다음 영향이 발생합니다:

- **kube-vip**: VIP(192.168.56.100)가 master-2 또는 master-3으로 ARP 기반 자동 페일오버
- **NFS 서버**: master-1 전용이므로 `/srv/nfs/k8s` PVC I/O 중단
- **dnsmasq**: master-1의 dnsmasq 중단 (master-2, master-3에도 설치됨)
- **API 서버 접근**: VIP 페일오버 후 약 10-30초 내 복구

```bash
# VIP 현재 위치 확인
for node in master-1 master-2 master-3; do
  echo -n "${node}: "
  vagrant ssh ${node} -c "ip addr show | grep 192.168.56.100" 2>/dev/null || echo "(no VIP)"
done
```

### 복구 절차

#### Step 1: VIP 페일오버 확인

```bash
# API 서버 접근 테스트
kubectl get nodes

# VIP 소유 노드 확인
vagrant ssh master-2 -c "ip addr show | grep 192.168.56.100"
vagrant ssh master-3 -c "ip addr show | grep 192.168.56.100"
```

#### Step 2: master-1 VM 재시작

```bash
vagrant halt master-1
vagrant up master-1

# 기동 후 상태 확인
vagrant ssh master-1 -c "sudo systemctl status kubelet"
vagrant ssh master-1 -c "sudo ps -e -o pid,etime,comm | grep -E 'etcd|kube-apiserver|kube-controller|kube-scheduler'"
```

#### Step 3: NFS 서버 복구

```bash
# NFS 서비스 상태 확인
vagrant ssh master-1 -c "sudo systemctl status nfs-kernel-server"

# NFS 서비스 재시작
vagrant ssh master-1 -c "sudo systemctl restart nfs-kernel-server"

# NFS exports 재적용
vagrant ssh master-1 -c "sudo exportfs -ra"

# NFS 마운트 확인 (worker 노드에서)
vagrant ssh worker-1 -c "df -h | grep nfs || showmount -e 192.168.56.10"
```

#### Step 4: dnsmasq 서비스 확인

```bash
# dnsmasq 상태 확인
vagrant ssh master-1 -c "sudo systemctl status dnsmasq"

# dnsmasq 재시작
vagrant ssh master-1 -c "sudo systemctl restart dnsmasq"

# DNS 해석 테스트
vagrant ssh master-1 -c "dig @192.168.56.10 keycloak.local.narwhal.internal"
```

#### Step 5: NFS 기반 PVC Pod 복구

```bash
# NFS 관련 PVC 상태 확인
kubectl get pvc -A | grep nfs-csi

# NFS I/O 오류로 Pending/Unknown 상태인 Pod 재시작
kubectl get pods -A --field-selector=status.phase=Unknown
kubectl delete pod <pod-name> -n <namespace> --force --grace-period=0
```

#### Step 6: kube-vip 재확인 (master-1 복귀 후)

```bash
# master-1이 복귀하면 VIP가 다시 master-1으로 돌아올 수 있음
# kube-vip은 선출 기반이므로 자동 처리

# kube-vip Pod 로그 확인
kubectl logs -n kube-system kube-vip-narwhal-master-1 --tail=20

# 현재 VIP 소유 확인
vagrant ssh master-1 -c "ip addr show | grep 192.168.56.100"
```

### 검증

```bash
# 전체 노드 Ready 확인
kubectl get nodes

# API 서버 접근 (VIP 경유)
kubectl --server=https://192.168.56.100:6443 get nodes

# NFS PVC 정상화 확인
kubectl get pvc -A | grep -v Bound

# dnsmasq DNS 확인
vagrant ssh master-1 -c "dig @127.0.0.1 grafana.local.narwhal.internal +short"
```

---

## 4. etcd 클러스터 복구

> **검증 상태: Vagrant VM과 Kakao에서는 실행한 적이 없다.** kind 노드 컨테이너와 실제 kubeadm 1.38.0(etcd v3.7.3, control plane 3,
> worker 1)에서 2026-12-25에 시험했다. 첫 시험은 `d5d9d8d6`, 고친 뒤의 재시험은 `b3fb33cb`와 `938866c3`이다.
>
> - 통과(`d5d9d8d6`): 도구와 평소 백업, cold copy·replay·복원, CNPG 확인과 단계별 시작, 복원 실패와 되돌리기, 워커 재부팅을 포함한
>   두 번째 복원, control plane 다시 붙이기, 사고 닫기.
> - 실패 후 수정: 쿼럼 없이 부팅한 노드에서 예전 [중지]가 멈추지 못했다(다시 붙이기 단계에서는 reboot로 넘겼다).
> - 재시험 통과(`b3fb33cb`): 새 [중지]로 쿼럼 손실부터 다시 진행, 데이터가 더 새로운 master-2 확인, API 서버가 한 번도 답하지
>   않은 상태에서 되돌리기.
> - 재시험 통과(`938866c3`): master-2의 사본으로 복원(확인된 쓰기 61개가 모두 남음), [API 시작] 뒤 약 7분([복귀] 뒤 5분) 동안 지워지거나 다시 시작된
>   컨테이너 없음, master-2 다시 붙이기. [중지]는 쿼럼 없이 부팅한 노드에서 19초, 정상 노드에서 13초 걸렸고, 도중에 셸이 닫히거나
>   containerd가 재시작돼도 끝났다.
> - 시험하지 않음: [복원]·[교체]의 새 `STOP:` 안내, 시나리오 1(1A, 1B), [CNPG 최후 수단], 단일 control plane, 실제 CNPG operator와 Argo CD, 실제 정전.
>
> 실제 사고에서는 블록을 하나씩 붙여 넣고, 출력이 설명과 다르면 **멈춘다**.

대상은 kubeadm static Pod인 **control plane etcd**다. APISIX etcd는
[`apisix-etcd-recovery.md`](../common/apisix-etcd-recovery.md)를 따른다.

| 항목 | 값 (Vagrant) |
|---|---|
| 노드 = etcd 멤버 이름 | `narwhal-master-1`, `narwhal-master-2`, `narwhal-master-3` (Vagrant VM 이름은 `master-1` 등) |
| static Pod 이름 | `etcd-narwhal-master-1`, `etcd-narwhal-master-2`, `etcd-narwhal-master-3` |
| IP (peer `:2380`, client `:2379`) | `192.168.56.10`, `192.168.56.11`, `192.168.56.12` |
| VIP (kube-vip) | `192.168.56.100` |
| manifest / 데이터 | `/etc/kubernetes/manifests/etcd.yaml` / `/var/lib/etcd` |
| 인증서 | `/etc/kubernetes/pki/etcd/` (`ca.crt`, `server.crt`, `server.key`) |
| etcd | 3.7.3 (`registry.k8s.io/etcd:3.7.3-0`). 이미지에 shell이 없고 `etcd`, `etcdctl`, `etcdutl`만 있다 |
| Secret 암호화 키 | `/etc/kubernetes/enc/encryption-config.yaml` |

**이 절이 다루지 않는 것. 해당하면 여기서 멈추고 데이터를 그대로 둔다.** master-1의 VM이나 디스크를 잃음, VM을 모두
새로 만듦(PKI와 암호화 키가 달라진다, [13절](#13-전체-클러스터-재구축)), Kakao(이름·VM·join 명령이 다르다).
CNPG primary가 복원된 상태와 다르면 [API 시작] 전에 멈추고 [CNPG 디스크 비교와 최후 수단](etcd-recovery-cnpg.md)을 연다.

**snapshot의 출처는 셋이다.** CronJob `storage/etcd-snapshot`이 6시간마다 SeaweedFS에 올리는 암호화 파일(7일 보관,
[가져오기와 복호화](../runbooks/etcd-snapshot-backup.md#5-복원), API가 없을 때 포함; SeaweedFS는 이 클러스터 안에 있어 클러스터를 잃으면 함께
잃는다. [운영자 Mac 사본](../runbooks/etcd-snapshot-backup.md#6-운영자-mac으로-일일-복사-pull-etcd-snapshotpy)을 받아 두었다면 그것은 남는다), 직접 만든 것, `upgrade-k8s.sh`가 업그레이드 직전에 남긴 `/var/lib/narwhal/k8s-upgrade/run.*/etcd-snapshot.db`.
뒤의 둘은 암호화되지 않은 파일이다(Secret 값만 API 서버 키로 암호화되어 있다). **어느 것이든
`/etc/kubernetes/enc/encryption-config.yaml`이 있어야 Secret을 읽는다. 이 키는 snapshot과 다른 곳에 따로 보관한다.**
Velero 백업은 etcd snapshot이 아니다.

### 한눈에: 쿼럼 손실과 snapshot 복원의 순서

블록 이름은 아래 본문의 첫 줄에 있다. 기대한 출력이 아니면 **거기서 멈춘다.** `CP`는 control plane 노드다.

| # | 블록 | 어디서 | 기대 출력 |
|---|---|---|---|
| 1 | [설정], [사고 시작], [도구] | 모든 CP | `RUN=...`, etcdutl 버전 |
| 2 | [진단] → 배제 표 → 판별표 | 모든 CP | 시나리오 번호 |
| 3 | [중지], [VIP] | 모든 CP, 한 대씩 | `STOPPED <노드>`, VIP 출력 없음 |
| 4 | [cold copy] → [내보내기]·[받기] → [replay] (시나리오 3은 이 줄 대신 외부 snapshot. **3번 [중지] 전에** 가져오기·복호화·검사를 끝낸다. 이미 [중지]했어도 filer가 돌면 5.3절로 가져올 수 있다) | 데이터가 있는 모든 CP, 호스트 | 해시 `OK`, `Snapshot saved`, `REVISION` 표 |
| 5 | 가장 큰 `REVISION`의 `.db`를 master-1로, [복원], [교체] | master-1 | 표 2개(revision +1000000000), 출력 없음 |
| 6 | [etcd 시작], [etcd 확인] | master-1 | 멤버 1개, healthy |
| 7 | [CNPG 상태], [CNPG 실제] (답이 없으면 [CNPG 디스크]) | master-1, DB 노드 | primary 하나, 셋이 같은 이름 |
| 8 | [API 시작], [controller 0] | master-1 | Pod 삭제 |
| 9 | [비교], [Node 정리], [controller 시작], 워커 kubelet 재시작, [복귀] | master-1, 호스트 | 비교 결과가 모두 맞음 |
| **10** | [snapshot]·[받기] → [reset] → join → [join 확인] | 나머지 CP, 한 대씩 | **되돌릴 수 없는 지점.** 첫 [reset] 뒤에는 [되돌리기]를 쓸 수 없다 |
| 11 | [검증], [snapshot]·[받기], [사고 닫기] | 사고를 시작한 모든 CP | `current` 없음 |

### 공통 준비 (control plane 노드에서)

`vagrant ssh master-1` 후 `sudo -i`. **새 셸마다 [설정]을 다시 실행한다.** 복구를 할 때만 [사고 시작]을 노드마다 한
번 실행한다. 한 사고의 파일은 `/root/etcd-recovery/current`가 가리키는 디렉터리(`RUN`)에 모인다. 평소 백업은
[설정], [도구], [snapshot]만 쓰며 `RUN`을 만들지 않는다. 노드에는 CRI 조회 도구(`cri-tools`)가 없다. 컨테이너 조회는 `ctr`, etcd 도구는 노드의 etcd 이미지에서 꺼내 쓴다.

```bash
# [설정] 사고 상태를 만들지 않는다
R=/root/etcd-recovery
install -d -m 700 "$R" "$R/bin" "$R/mnt" "$R/snapshots"
RUN=$(cat "$R/current" 2>/dev/null)
# 지난 사고의 current가 남아 있으면 옛 manifest와 기록을 쓰게 된다. 하루가 지났거나, 지금 manifest가 사본과 다르면 쓰지
# 않는다(etcd.yaml은 [중지] 뒤에는 복구가 인자를 바꾸므로 image만 본다)
if [ -n "$RUN" ]; then
  stale=
  [ -n "$(find "$R/current" -mmin -1440)" ] || stale="하루 넘게 지났다(이어서 하는 사고면 touch $R/current)"
  for f in /etc/kubernetes/manifests/*.yaml; do
    [ -e "$f" ] || continue
    c=$RUN/kubernetes/manifests/${f##*/}
    if [ "${f##*/}" = etcd.yaml ] && ls -d "$RUN"/off-* >/dev/null 2>&1; then
      [ "$(grep 'image:' "$f")" = "$(grep 'image:' "$c")" ] || stale="$f 의 image가 다르다"
    else
      cmp -s "$f" "$c" || stale="$f 가 사본과 다르다"
    fi
  done
  [ -z "$stale" ] || { echo "STOP: $RUN: $stale. 지난 사고면 mv $R/current $R/done-$(date -u +%Y%m%dT%H%M%SZ)"; RUN=; }
fi
M=/etc/kubernetes/manifests/etcd.yaml
[ -z "$RUN" ] || M=$RUN/kubernetes/manifests/etcd.yaml
NAME=$(sed -n 's/^ *- --name=//p' "$M")
PEER=$(sed -n 's/^ *- --initial-advertise-peer-urls=//p' "$M")
IP=${PEER#https://}
IP=${IP%:2380}
IMG=$(sed -n 's/^ *image: //p' "$M")
now() { date -u +%Y%m%dT%H%M%SZ; }
# 이름이 $1인 kube-system 컨테이너: 조회가 성공했고 도는 것이 없을 때만 참
stopped() {
  local tasks ids id state
  tasks=$(ctr -n k8s.io tasks ls) || return 1
  case "$tasks" in TASK*) ;; *) return 1 ;; esac
  ids=$(ctr -n k8s.io containers ls -q "labels.\"io.kubernetes.container.name\"==$1,labels.\"io.kubernetes.pod.namespace\"==kube-system") || return 1
  for id in $ids; do
    state=$(printf '%s\n' "$tasks" | awk -v id="$id" '$1 == id { print $3 }') || return 1
    [ -z "$state" ] || [ "$state" = STOPPED ] || return 1
  done
}
etcd_stopped() { stopped etcd; }
no_manifests() { local f; for f in /etc/kubernetes/manifests/*.yaml; do [ ! -e "$f" ] || return 1; done; }
CP="kube-vip kube-apiserver kube-controller-manager kube-scheduler etcd"
cp_stopped() { local c; for c in $CP; do stopped "$c" || return 1; done; }
# 이름이 $1인 kube-system 컨테이너에 SIGTERM을 보낸다. 다른 namespace의 Pod와 sandbox는 건드리지 않는다
term() {
  local ids id
  ids=$(ctr -n k8s.io containers ls -q "labels.\"io.kubernetes.container.name\"==$1,labels.\"io.kubernetes.pod.namespace\"==kube-system") || return 1
  for id in $ids; do ctr -n k8s.io tasks kill -s SIGTERM "$id" 2>/dev/null; done
}
# $2의 파일시스템에 $1 크기의 $3배 + 512MB가 비어 있을 때만 참
have_space() {
  local need free
  need=$(du -sm "$1" | awk -v f="$3" '{ print $1 * f + 512 }')
  free=$(df -Pm "$2" | awk 'NR == 2 { print $4 }')
  [ -n "$need" ] && [ -n "$free" ] && [ "$free" -ge "$need" ]
}
ectl() {
  "$R/bin/etcdctl" --command-timeout=30s --endpoints=https://127.0.0.1:2379 \
    --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt \
    --key=/etc/kubernetes/pki/etcd/server.key "$@"
}
k() { kubectl --kubeconfig=/etc/kubernetes/admin.conf --server="https://$IP:6443" "$@"; }
echo "RUN=$RUN NAME=$NAME PEER=$PEER IP=$IP IMG=$IMG"
```

`NAME`, `PEER`, `IMG`가 비었거나 `NAME`이 이 노드가 아니면, 또는 `STOP:`이 나오면 **멈춘다**.
다시 붙인 control plane은 `kubeadm join`이 manifest를 새로 쓰므로 [설정]이 `STOP:`을 낼 수 있다. join 뒤에는 예상된
것이며 [사고 닫기]는 그대로 동작한다.

```bash
# [사고 시작] 복구할 때만, 노드마다 한 번. /etc/kubernetes(manifest, PKI, 암호화 키)의 사본을 RUN에 남긴다
if [ -n "$RUN" ]; then
  echo "이미 시작한 사고: $RUN"
elif [ -s "${R:?}/current" ]; then
  echo "STOP: [설정]이 거부한 current가 남아 있다"
else
  new=${R:?}/run-$(hostname)-$(now)
  [ ! -e "$new" ] \
    && install -d -m 700 "$new" \
    && cp -a /etc/kubernetes "$new/kubernetes.partial" \
    && mv "$new/kubernetes.partial" "$new/kubernetes" \
    && echo "$new" > "$R/current" \
    && RUN=$new && echo "RUN=$RUN"
fi
```

```bash
# [도구] 노드의 etcd 이미지에서 꺼낸다(내려받지 않는다)
ctr -n k8s.io images mount "${IMG:?}" "${R:?}/mnt" \
  && install -m 700 "$R/mnt/usr/local/bin/etcd" "$R/mnt/usr/local/bin/etcdctl" "$R/mnt/usr/local/bin/etcdutl" "$R/bin/"
ctr -n k8s.io images unmount "$R/mnt"
"$R/bin/etcdutl" version
```

#### 진단: 디스크부터

클라이언트가 응답하지 않는 것은 데이터가 없다는 뜻이 **아니다**. 쿼럼 없이 다시 시작한 etcd는 데이터가 온전해도
응답하지 않고 kubelet이 계속 재시작한다. **etcd 로그의 단어로 데이터 손상을 판단하지 않는다.** 정상 etcd의 시작 줄과
health 줄에도 `corrupt`가 들어 있다. 손상 여부는 replay가 되는지로만 판단한다. control plane마다 실행한다.

```bash
# [진단] 아무것도 바꾸지 않는다
hostname
ls -l /var/lib/etcd/member/snap/db /var/lib/etcd/member/wal
df -h /var/lib
timedatectl | grep -i synchronized
kubeadm certs check-expiration
grep -h 'database space exceeded' /var/log/pods/kube-system_kube-apiserver-*/kube-apiserver/*.log | tail -n 3
for p in 10 11 12; do timeout 3 bash -c "</dev/tcp/192.168.56.$p/2380" 2>/dev/null && echo ".$p:2380 open" || echo ".$p:2380 closed"; done
etcd_stopped && echo "etcd container not running" || echo "etcd container running (or ctr failed)"
ectl endpoint health
```

**먼저 배제한다. 하나라도 해당하면 etcd 복구가 아니다. 데이터를 건드리지 않고 그 원인을 고친다.**

| 보이는 것 | 원인 |
|---|---|
| `ectl endpoint health`는 2대 이상에서 성공하는데 `kubectl`만 실패 | API 서버, VIP, kubeconfig (2절·3절) |
| 인증서 만료 (`ectl`도 인증서를 쓰므로 죽은 etcd처럼 보인다) | [7절](#7-인증서-만료-대응) |
| 디스크 가득 참, `ectl alarm list`의 `NOSPACE`, API 서버 로그의 `database space exceeded` (etcd 로그에는 `exceeded backend quota`가 남거나, 요청이 바로 거부되면 아무것도 남지 않는다) | 공간 확보, compaction·defrag ([etcd 운영 기준](../common/etcd-operations.md) D4) |
| 시계 어긋남 | 시간 동기화 |
| 각 노드의 etcd는 도는데 서로의 `2380`이 `closed` | 네트워크 분리 |
| VM·kubelet·containerd가 꺼져 있음 | 먼저 켠다 |

### 어느 시나리오인가

| 판별 (디스크·로그·진단 결과) | 시나리오 |
|---|---|
| 한 멤버만 계속 실패하고 나머지 2대의 `ectl endpoint health`가 성공 | [1](#시나리오-1-멤버-하나-손실-쿼럼-유지) |
| 2대 이상 실패(죽었거나, 컨테이너가 돌거나 재시작을 반복하며 `ectl`이 timeout). `member/snap/db`와 `member/wal`이 있는 노드가 하나라도 있다 | [2](#시나리오-2-쿼럼-손실-데이터는-남아-있음) |
| `db`와 `wal`이 있는 노드가 없다, 시나리오 2의 [replay]가 **모든 노드에서** 실패했다, 또는 과거 시점으로 되돌린다 | [3](#시나리오-3-snapshot에서-복원) |

control plane이 1대(`NARWHAL_TOPOLOGY=single`)면 시나리오 1은 없다. 데이터가 있으면 먼저 2, replay가 실패하면 3이고,
다른 control plane에 관한 단계는 건너뛴다. 복구 동안 API는 내려간다.

### 자주 쓰는 블록

**snapshot** (etcd가 응답할 때). `/root/etcd-recovery/snapshots`에 노드와 시각이 든 이름으로 남고 덮어쓰지 않는다.

```bash
# [snapshot]
S=${R:?}/snapshots/snapshot-$(hostname)-$(now).db
have_space /var/lib/etcd "$R" 2 \
  && ectl --command-timeout=60s snapshot save "$S" \
  && "$R/bin/etcdutl" snapshot status "$S" -w table \
  && n=$(wc -c < "$S") \
  && [ "$(head -c $((n - 32)) "$S" | sha256sum | cut -d' ' -f1)" = "$(tail -c 32 "$S" | od -An -v -tx1 | tr -d ' \n')" ] \
  && echo "$S" \
  || echo "STOP: snapshot을 만들지 못했거나 파일의 SHA-256이 맞지 않는다. 이 파일을 쓰지 않는다"
```

**노드 밖으로 복사.** 평소 백업도 이 방법이다. 파일마다 실행한다.

```bash
# [내보내기] 노드에서. F에 복사할 파일의 전체 경로를 적는다
F=
have_space "${F:?}" /home/vagrant 1 && install -o vagrant -g vagrant -m 600 "$F" /home/vagrant/etcd-transfer \
  || echo "STOP: 파일이 없거나 /home/vagrant에 공간이 없다"
```

```bash
: "[받기] 호스트에서. VM은 파일이 있는 VM, OUT은 저장 이름(노드와 시각이 들어간 원래 이름)"
VM=master-1
OUT=
D=$HOME/narwhal-backups/etcd
(
  umask 077
  mkdir -p "$D" \
    && { [ -n "$OUT" ] && [ ! -e "$D/$OUT" ] || { echo "STOP: OUT이 비었거나 $D/$OUT 이 이미 있다. 아무것도 복사하지 않았다"; false; }; } \
    && vagrant ssh-config "$VM" > "$D/ssh-config-$VM" \
    && scp -F "$D/ssh-config-$VM" "$VM:/home/vagrant/etcd-transfer" "$D/$OUT" \
    && [ "$(shasum -a 256 < "$D/$OUT")" = "$(vagrant ssh "$VM" -c 'sha256sum < /home/vagrant/etcd-transfer' | tr -d '\r')" ] \
    && vagrant ssh "$VM" -c 'rm /home/vagrant/etcd-transfer' \
    && echo "OK $D/$OUT"
)
```

암호화 키도 같은 방법으로 받는다(`F=/etc/kubernetes/enc/encryption-config.yaml`). 받은 뒤 snapshot과 **다른 곳**으로
옮겨 접근을 제한한다. 키가 없으면 복원해도 Secret을 읽을 수 없다. 호스트에서 노드로 보낼 때는
`scp -F "$D/ssh-config-$VM" <파일> "$VM:/home/vagrant/etcd-transfer"` 후 노드에서 `mv`하고 `sha256sum`을 비교한다.

**중지** (시나리오 1·2·3, 되돌리기, learner 취소). **옛 데이터를 가진 control plane은 한 번에 하나만 다룬다.** 접속할 수 없는데
켜져 있을 수 있는 노드는 `vagrant halt`한다. 나중에 켤 때는 옛 데이터를 가진 다른 노드가 모두 [중지]된 상태에서
**한 대만** 켜고(복원해서 돌고 있는 master-1은 그대로 둔다),
바로 [설정]·[사고 시작]·[중지]를 하고, `STOPPED`를 본 뒤 다음 대를 켠다. 옛 멤버 2대가 함께 돌면 옛 클러스터가 다시 쿼럼을 만들어
같은 VIP 뒤에서 쓰기를 받는다.

부팅한 뒤 API 서버를 한 번도 보지 못한 kubelet은 manifest를 옮겨도 static Pod를 지우지 않는다(kubelet v1.38은 모든
설정 출처를 보기 전에는 Pod를 지우지 않는다). 쿼럼을 잃고 재부팅한 노드가 그렇다. 그래서 manifest를 옮긴 뒤 kubelet을
멈추고, control plane 컨테이너 5개에만 SIGTERM을 보내고, kubelet을 다시 켠다. 그 노드의 다른 Pod는 멈추지 않는다.
그래서 복구 중에 etcd나 다른 control plane을 다시 멈출 때도 manifest만 옮기지 말고 **항상 [중지]를 쓴다**(API 서버를
올리기 전의 [etcd 시작] 뒤, 되돌리기 전 포함). kubelet을 다시 켜므로 미뤄 둔 삭제가 나중에 실행되지 않는다.

```bash
# [중지] 한 control plane. 다시 붙여 넣어도 된다. SIGKILL은 보내지 않는다. SIGTERM은 20초마다 다시 보낸다
OFF=${RUN:?}/off-$(now) \
  && install -d -m 700 "$OFF" \
  && { no_manifests || mv /etc/kubernetes/manifests/*.yaml "$OFF/"; }
if no_manifests; then
  # boot-heal timer는 2분마다 멈춘 kubelet과 containerd를 되살리므로 잠시 끈다(없는 노드에서도 된다)
  for u in narwhal-boot-heal.timer narwhal-boot-heal-periodic.service narwhal-boot-heal.service; do systemctl stop "$u" 2>/dev/null; done
  if systemctl stop kubelet; then
    for c in $CP; do
      for i in $(seq 60); do
        stopped "$c" && break
        [ $((i % 10)) != 1 ] || term "$c"
        sleep 2
      done
    done
  fi
  systemctl start kubelet
  ! systemctl is-enabled --quiet narwhal-boot-heal.timer 2>/dev/null || systemctl start narwhal-boot-heal.timer
fi
ok=
for i in $(seq 5); do
  no_manifests && systemctl is-active --quiet kubelet && cp_stopped && sleep 10 && cp_stopped && { ok=1; break; }
  sleep 2
done
[ -n "$ok" ] && echo "STOPPED $(hostname)" || {
  echo "STOP: $(hostname). 다음 단계 금지. 남은 것:"
  ls /etc/kubernetes/manifests/*.yaml 2>/dev/null
  for c in $CP; do stopped "$c" || echo "  $c 컨테이너(실행 중이거나 ctr 조회 실패)"; done
  echo "  kubelet: $(systemctl is-active kubelet)"
}
```

`STOP:`이면 남은 것을 보고 블록을 다시 붙여 넣는다. manifest가 남아 있으면 [사고 시작]을 먼저 한다. 도중에 셸이
닫히면 kubelet과 boot-heal timer가 꺼진 채 남고, **etcd가 아직 돌고 있을 수 있다.** `STOPPED`를 보기 전에는 멈춘 것이
아니다. 반드시 [설정] 뒤 이 블록을 다시 붙여 넣는다. 그러면 kubelet과 timer도 다시 켜진다. 그래도 컨테이너가 남을 때의 마지막 방법은, 블록을 한 번 더 붙여 넣은 다음 manifest가 **옮겨진 상태에서**
`reboot`하고 [설정]·[중지]를 다시 하는 것이다. master-1을 reboot하면 NFS 서버도 내려가 그동안 워커의 DB Pod가 멈춘다.

쿼럼이 없는 etcd는 SIGTERM에 종료 로그 없이 바로 끝난다(종료 처리는 쿼럼에 들어간 뒤에 걸린다). 안전하다. cold copy에는
WAL이 들어 있다.

모든 control plane에서 `STOPPED <노드 이름>` 줄을 확인한다(halt한 노드는 그렇게 적어 둔다). 하나라도 없으면 다음으로
가지 않는다(Kubernetes 문서: API 서버가 하나라도 돌면 restore하지 않는다). 이어서 각 노드에서 VIP가 남았는지 본다.

```bash
# [VIP] 아무것도 나오지 않아야 한다. 인터페이스 이름이 나오면: ip addr del 192.168.56.100/32 dev <이름>
ip -o -4 addr show | awk '$4 == "192.168.56.100/32" { print $2 }'
```

### 시나리오 1: 멤버 하나 손실 (쿼럼 유지)

- **쓰지 않는 경우:** 한 번의 health 실패. VM을 다시 켜고 디스크·시계를 확인한 뒤에도 **5분 넘게 반복**될 때만 쓴다.
  2대가 healthy가 아니면 시나리오 2다.
- **잃는 것:** 없다.
- **위험:** `member remove` 뒤부터 새 멤버를 승격할 때까지 남은 2대가 모두 있어야 한다(2/2). 그동안 두 노드를
  재시작하지 않는다. 시작 전에 정상 노드에서 [snapshot]을 만들어 [받기]까지 한다.

```bash
# [확인] 정상 노드에서. 실패한 노드의 줄(PEER ADDRS)과 ID를 확인한다
ectl endpoint health --cluster
ectl member list -w table
```

실패한 노드(접속할 수 있으면)에서 [설정], [사고 시작], [중지]를 한다. master-1이 실패했으면 그 뒤의 정상 노드
블록은 master-2나 3에서 한다.

```bash
# [제거] 정상 노드에서. 실패한 노드의 ID만 적는다. 정상 노드의 ID를 지우면 클러스터가 멈춘다
ID=
ectl member remove "${ID:?}"
ectl member list -w table
```

```bash
# [데이터 옮기기] 실패한 노드에서
etcd_stopped && [ -d /var/lib/etcd ] && mv /var/lib/etcd "/var/lib/etcd.old-$(now)"
```

접속할 수 없거나 VM 디스크가 손상된 노드를 새로 만드는 절차는 다루지 않는다.

**1A. 실패한 노드가 master-2 또는 master-3이면** Node를 지우고
[나머지 control plane 다시 붙이기](#나머지-control-plane-다시-붙이기)를 그 노드에 대해 한다.

```bash
# [Node 삭제] 정상 노드에서. 1A에서만
NODE=
[ "${NODE:?}" != narwhal-master-1 ] && k delete node "$NODE" --ignore-not-found
```

**1B. 실패한 노드가 master-1이면** `vagrant provision master-1`과 `kubeadm reset`을 **하지 않는다**
(`02-init-cluster.sh`는 `admin.conf`가 없으면 `kubeadm init`으로 새 클러스터를 만든다). etcd 멤버만 교체한다.

```bash
# [추가] 정상 노드에서. 출력의 ETCD_INITIAL_CLUSTER="..." 값을 복사한다
ectl member add narwhal-master-1 --learner --peer-urls=https://192.168.56.10:2380
```

```bash
# [manifest] master-1에서. IC= 뒤에 위 따옴표 안의 값을 적는다
IC=
awk -v ic="${IC:?}" '
  /^ *- --initial-cluster-state=/ { next }
  /^ *- --initial-cluster=/ { match($0, /^ */); p = substr($0, 1, RLENGTH)
    print p "- --initial-cluster=" ic; print p "- --initial-cluster-state=existing"; next }
  { print }' "${RUN:?}/kubernetes/manifests/etcd.yaml" > "$RUN/etcd-rejoin.yaml"
diff "$RUN/kubernetes/manifests/etcd.yaml" "$RUN/etcd-rejoin.yaml"
```

```bash
# [learner 시작] master-1에서. diff가 위 두 인자만 바꿨을 때
etcd_stopped && [ ! -e /var/lib/etcd ] && grep -q -- '- --initial-cluster-state=existing' "${RUN:?}/etcd-rejoin.yaml" \
  && install -m 600 "$RUN/etcd-rejoin.yaml" /etc/kubernetes/manifests/etcd.yaml
```

```bash
# [승격] 정상 노드에서. 새 줄이 started, IS LEARNER=true. 따라잡기 전에는 거부되므로 잠시 뒤 다시 한다
ectl member list -w table
NEW_ID=
ectl member promote "${NEW_ID:?}"
ectl endpoint health --cluster
```

learner가 몇 분이 지나도 승격되지 않으면 되돌린다. master-1에서 [설정] 후 [중지]를 하고, 정상 노드에서 아래를 한다.
클러스터는 멤버 2개로 남는다(2/2). 원인을 고친 뒤 [추가]부터 다시 한다. 옛 데이터는 `/var/lib/etcd.old-*`에 있고,
실패한 learner의 `/var/lib/etcd`는 [데이터 옮기기]로 치운다.

```bash
# [learner 취소] 정상 노드에서. NEW_ID= 뒤에 learner의 ID를 적는다
NEW_ID=
ectl member remove "${NEW_ID:?}"
ectl member list -w table
```

```bash
# [마무리] master-1에서. 3줄 모두 healthy일 때
for f in kube-apiserver kube-controller-manager kube-scheduler kube-vip; do
  install -m 600 "${RUN:?}/kubernetes/manifests/$f.yaml" /etc/kubernetes/manifests/
done
! id -u etcd >/dev/null 2>&1 || chown -R etcd:etcd /var/lib/etcd
```

### 시나리오 2: 쿼럼 손실, 데이터는 남아 있음

- **쓰지 않는 경우:** 멈춘 노드를 다시 켜서 2대가 살아날 수 있으면 그렇게 한다. 로컬 측정에서 3개 중 2개의 데이터
  디렉터리를 그대로 다시 켜면 빠진 것이 없었다(60/60, 2회).
- **잃는 것:** 고른 노드가 commit을 기록하지 못한 마지막 쓰기. **성공 응답을 받은 쓰기도 포함될 수 있다.** 로컬
  측정(3멤버, 100회 쓰기): 마지막 쓰기 직후 전부 죽이면 어느 멤버의 사본(leader 포함)에서도 1건이 빠졌고, 0.3초 뒤에
  죽이면 남았다. 두 멤버만 죽고 남은 etcd가 계속 돌았던 6번은 빠진 것이 없었다. 그 노드가 뒤처져 있었다면 더 많다.
- **방법:** 원본을 그대로 두고, 데이터 디렉터리 전체의 cold copy를 만들어 **사본**을 `--force-new-cluster`로 열고
  (WAL까지 replay), 거기서 snapshot을 만들어 시나리오 3으로 master-1에 복원한다.

**1)** 모든 control plane에서 [설정], [사고 시작], [도구], [중지], [VIP].

**2)** 데이터가 남은 노드마다 cold copy.

```bash
# [cold copy] etcd가 멈춘 노드에서. 원본은 읽기만 한다
COLD=${RUN:?}/cold-$(hostname)-$(now)
etcd_stopped && have_space /var/lib/etcd "$RUN" 4 \
  && cp -a /var/lib/etcd "$COLD" \
  && tar -C "$RUN" -czf "$COLD.tar.gz" "$(basename "$COLD")" \
  && echo "$COLD" > "$RUN/cold" \
  && echo "$COLD.tar.gz"
```

**3)** `*.tar.gz`를 [내보내기]·[받기]로 호스트에 둔다.

**4)** cold copy를 만든 **모든 노드에서** replay한다. 네트워크 포트를 열지 않는다(unix socket).

```bash
# [replay] cold copy를 만든 노드마다. 사본만 연다
WORK=${RUN:?}/work-$(now)
SNAP=$RUN/replayed-$(hostname)-$(now).db
etcd_stopped && cp -a "$(cat "$RUN/cold")" "$WORK" && install -d -m 700 "$WORK.sock" && (
  cd "$WORK.sock" || exit 1
  "$R/bin/etcd" --name "${NAME:?}" --data-dir "$WORK" --force-new-cluster \
    --listen-client-urls unix://c:0 --advertise-client-urls unix://c:0 --listen-peer-urls unix://p:0 > "$WORK.log" 2>&1 &
  pid=$!
  for i in $(seq 30); do "$R/bin/etcdctl" --endpoints=unix://c:0 --command-timeout=2s endpoint health && break; sleep 2; done
  "$R/bin/etcdctl" --endpoints=unix://c:0 --command-timeout=60s snapshot save "$SNAP"
  rc=$?
  kill "$pid"
  wait "$pid" 2>/dev/null
  exit "$rc"
) && echo "$SNAP" > "$RUN/snapshot" && "$R/bin/etcdutl" snapshot status "$SNAP" -w table
```

**5)** replay가 된 노드들의 표에서 `REVISION`이 가장 큰 것을 고른다(같으면 master-1). cold copy의 `db` 파일이 가진
revision은 WAL을 반영하지 않으므로 비교에 쓰지 않는다. `Snapshot saved`와 표가 나오지 않으면 `$WORK.log`를 보고 다른
노드의 것을 쓴다. 모든 노드에서 실패하면 시나리오 3이다. 고른 노드가 master-1이 아니면 그 `.db`를 호스트를
거쳐 master-1의 `RUN`으로 옮기고, master-1에서 `echo "$RUN/<파일 이름>" > "$RUN/snapshot"`.
이어서 [시나리오 3](#시나리오-3-snapshot에서-복원)의 [복원]부터 한다. master-2·3의 원본 데이터는 그대로 남는다.

### 시나리오 3: snapshot에서 복원

- **쓰지 않는 경우:** 쿼럼이 있고 객체 몇 개만 되살리려는 목적(Git, [6절 Velero](#6-velero-전체-클러스터-복원)).
  snapshot의 etcd minor 버전이 `IMG`와 다르다. 직접 만든 것이 아닌 raw `db` 파일이다(시나리오 2의 replay를 거친다).
- **잃는 것:** snapshot 이후의 모든 객체 변경.
- **전제:** master-1의 `/etc/kubernetes`가 온전하다. snapshot 뒤에 암호화 키를 바꿨다면 그때의 키가 있어야 한다.
- **먼저, 아무것도 멈추기 전에:** SeaweedFS의 snapshot을 쓰면 [가져오기, 확인, 복호화, 검사](../runbooks/etcd-snapshot-backup.md#5-복원)를
  끝내고, 그 시점의 암호화 키 파일도 준비한다. 재부팅 뒤에는 가져오지 못할 수 있다(이미 [중지]했더라도 filer와 SeaweedFS
  master·volume 컨테이너가 돌고 있으면 API 없이 가져오는 [5.3절](../runbooks/etcd-snapshot-backup.md#53-가져오기-api-서버가-없을-때)은 동작한다).
- **준비:** 모든 control plane에서 [설정], [사고 시작], [도구](master-1), [중지], [VIP]. 외부 snapshot은 master-1의 `RUN`에 두고
  `echo "$RUN/<파일 이름>" > "$RUN/snapshot"`.

**1) 새 디렉터리에 복원한다.** 지금 데이터는 건드리지 않는다.

```bash
# [복원] master-1에서
NEW=/var/lib/etcd-new-$(now)
SNAP=$(cat "${RUN:?}/snapshot")
rm -f "$RUN/restored" "$RUN/swapped"
[ "$(hostname)" = narwhal-master-1 ] && etcd_stopped && stopped kube-apiserver \
  && [ -s "$SNAP" ] && [ ! -e "$NEW" ] && have_space "$SNAP" /var/lib 2 \
  && "$R/bin/etcdutl" snapshot status "$SNAP" -w table \
  && "$R/bin/etcdutl" snapshot restore "$SNAP" \
       --data-dir "$NEW" \
       --name "${NAME:?}" \
       --initial-cluster "$NAME=${PEER:?}" \
       --initial-cluster-token "narwhal-restore-$(now)" \
       --initial-advertise-peer-urls "$PEER" \
       --bump-revision 1000000000 \
       --mark-compacted \
  && echo "$NEW" > "$RUN/restored" \
  && "$R/bin/etcdutl" snapshot status "$NEW/member/snap/db" -w table
[ -s "$RUN/restored" ] || echo "STOP: 복원하지 않았다. 위에 etcdutl의 panic이나 오류가 있으면 이 snapshot은 쓸 수 없다(다른 것을 고른다). 없으면 노드 이름, STOPPED, 빈 공간을 확인한다"
```

표 두 개를 비교한다. 두 번째 `REVISION`은 첫 번째보다 1000000000 크고, 두 번째 `TOTAL KEYS`는 첫 번째와 같거나 1개
많아야 한다(revision을 올리면 표시용 key가 하나 생긴다). 아니면 멈춘다.

`--bump-revision`과 `--mark-compacted`: Kubernetes informer는 revision(`resourceVersion`)으로 캐시를 갱신한다. revision이
뒤로 가면 controller가 옛 캐시를 믿는다. 올리고 compaction으로 표시하면 모든 watch가 끊기고 다시 목록을 읽는다.

**2) 교체한다.** 옛 데이터는 옮길 뿐 지우지 않는다.

```bash
# [교체] master-1에서
NEW=$(cat "${RUN:?}/restored" 2>/dev/null)
OLD=/var/lib/etcd.old-$(now)
[ -n "$NEW" ] || echo "STOP: 복원 기록이 없다. [복원]이 성공한 뒤에 실행한다"
[ -n "$NEW" ] && etcd_stopped && [ -d "$NEW/member/wal" ] \
  && { [ ! -e /var/lib/etcd ] || { [ ! -e "$OLD" ] && mv /var/lib/etcd "$OLD" \
       && { [ -s "$RUN/old-data" ] || echo "$OLD" > "$RUN/old-data"; }; }; } \
  && mv "$NEW" /var/lib/etcd \
  && echo ok > "$RUN/swapped" \
  && { ! id -u etcd >/dev/null 2>&1 || chown -R etcd:etcd /var/lib/etcd; }
```

**3) etcd만 시작한다.** 데이터 없이 시작하면 빈 클러스터가 `healthy`로 뜨므로, 교체 기록이 없으면 시작하지 않는다.

```bash
# [etcd 시작] master-1에서
[ "$(cat "${RUN:?}/swapped")" = ok ] && [ -d /var/lib/etcd/member/wal ] \
  && install -m 600 "$RUN/kubernetes/manifests/etcd.yaml" /etc/kubernetes/manifests/etcd.yaml
```

```bash
# [etcd 확인] 1~2분 안에: narwhal-master-1 한 줄, healthy, REVISION은 1000000000 이상
ectl member list -w table
ectl endpoint health
ectl endpoint status -w table
```

**4) API 서버를 올리기 전에 CNPG primary를 비교한다.** operator를 내려도 각 DB Pod 안의 instance manager는 API가
돌아오는 순간 `Cluster`의 `status.targetPrimary`를 따른다. 옛 status가 다른 인스턴스를 가리키면 실제 primary가 내려가고
옛 인스턴스가 승격한다. CNPG를 쓰지 않는 클러스터는 `CNPG_OK=yes`로 넘어간다.

```bash
# [CNPG 상태] master-1에서. 복원한 etcd에 저장된 값. 아무것도 안 나오면 멈춘다(key나 형식이 다르다)
ectl get /registry/postgresql.cnpg.io/clusters/database/narwhal-db --print-value-only > "${RUN:?}/cnpg.json"
for f in '"instances":[0-9]*' '"currentPrimary":"[^"]*"' '"targetPrimary":"[^"]*"'; do grep -o "$f" "$RUN/cnpg.json" | head -n 1; done
```

```bash
# [CNPG 실제] DB Pod가 있는 노드마다 root로(single이면 master-1). API 없이 직접 묻는다
for id in $(ctr -n k8s.io containers ls -q 'labels."io.kubernetes.pod.namespace"==database,labels."io.kubernetes.container.name"==postgres'); do
  pod=$(ctr -n k8s.io containers info "$id" | sed -n 's/.*"io.kubernetes.pod.name": *"\([^"]*\)".*/\1/p' | head -n 1)
  echo "$(hostname) $pod in_recovery=$(ctr -n k8s.io tasks exec --exec-id "pg$$-$RANDOM" "$id" psql -Atc 'select pg_is_in_recovery()')"
done
```

`instances` 수만큼 `t` 또는 `f`가 답하고, `in_recovery=f`가 정확히 하나이며, 그 Pod가 `currentPrimary`와
`targetPrimary` 둘 다와 같으면 `CNPG_OK=yes`다.

**답하는 DB가 없거나 위 조건을 맞출 수 없으면** API 서버를 시작하지 말고
[CNPG 디스크 비교와 최후 수단](etcd-recovery-cnpg.md)을 열어 `CNPG_OK=yes`를 정한 뒤, 여기의 [API 시작] 블록으로
돌아온다.

**5) API 서버를 시작하고, Argo CD application controller와 CNPG operator를 바로 내린다.** controller manager는 아직
없으므로 지운 Pod가 다시 생기지 않는다. 두 Pod는 워커에서 계속 떠 있었으므로 API가 돌아온 직후 잠깐은 동작할 수
있다. 두 블록을 이어서 실행한다.

snapshot 뒤에 암호화 키를 바꿨으면 [API 시작] **전에** 그 시점의 키 파일을 **모든 control plane**에 넣는다(파일은
[내보내기] 아래의 `scp`로 노드의 `/home/vagrant/etcd-transfer`에 올린다). 지금 파일은 [사고 시작]이 `$RUN/kubernetes/enc/`에
남긴 사본에도 있다. 바꾸지 않았으면 건너뛴다.

틀린 키의 증상(일회용 kubeadm 클러스터, 2026-12-25): 키 파일이 없으면 API 서버가 `error reading encryption provider
configuration file`로 crash loop하고, 다른 키이면 `/livez`는 정상이지만 `/readyz`가 500이며 Secret 읽기가
`data from the storage is not transformable`로 실패한다.
같은 클러스터에서 키를 교체하기 전 snapshot을 복원하고 [API 시작] 전에 옛 키 파일을 넣으면 정상으로 올라왔다.

```bash
# [키 복원] control plane마다. 두 SHA-256이 같아야 한다
sha256sum /home/vagrant/etcd-transfer
install -o root -g root -m 600 /home/vagrant/etcd-transfer /etc/kubernetes/enc/encryption-config.yaml \
  && rm /home/vagrant/etcd-transfer && sha256sum /etc/kubernetes/enc/encryption-config.yaml
```

master-1에서는 다른 control plane이 join할 때 가져가는 사본도 맞춘다. 맞추지 않으면 새로 붙는 노드가 틀린 키를 받는다.

```bash
install -o vagrant -g vagrant -m 600 /etc/kubernetes/enc/encryption-config.yaml /home/vagrant/encryption-config.yaml
```

```bash
# [API 시작] master-1에서. CNPG 비교가 맞으면 CNPG_OK= 뒤에 yes를 적는다
CNPG_OK=
[ "$CNPG_OK" = yes ] && [ "$(ectl member list | grep -c .)" = 1 ] && ectl endpoint health \
  && install -m 600 "${RUN:?}/kubernetes/manifests/kube-apiserver.yaml" "$RUN/kubernetes/manifests/kube-vip.yaml" /etc/kubernetes/manifests/
```

```bash
# [controller 0] master-1에서. 원래 replica 수를 RUN에 적어 두고 0으로 만든 뒤 Pod를 지운다
for i in $(seq 120); do k get --raw=/readyz >/dev/null 2>&1 && break; sleep 2; done
save() { [ -s "$1" ] || { v=$(k get "$2" "$3" -n "$4" -o jsonpath='{.spec.replicas}') && [ -n "$v" ] && echo "$v" > "$1"; }; }
save "${RUN:?}/replicas-argo" statefulset argocd-application-controller devtools
save "$RUN/replicas-cnpg" deployment cnpg-cloudnative-pg platform-system
[ -s "$RUN/replicas-argo" ] && [ -s "$RUN/replicas-cnpg" ] \
  && k scale statefulset argocd-application-controller -n devtools --replicas=0 \
  && k scale deployment cnpg-cloudnative-pg -n platform-system --replicas=0 \
  && k delete pod -n devtools -l app.kubernetes.io/name=argocd-application-controller --wait=false \
  && k delete pod -n platform-system -l app.kubernetes.io/name=cloudnative-pg --wait=false \
  || echo "STOP: replica 수를 읽지 못했거나 scale/삭제가 실패했다"
```

`STOP:`이 나오면(webhook 오류 등) 멈춘다.

**6) 실제 상태와 비교한다.** controller manager와 scheduler는 아직 시작하지 않는다.

```bash
# [비교] master-1에서. PV는 NFS 디렉터리와, CNPG는 status와 실제 primary를 비교한다
k get secrets -A >/dev/null && echo secrets-readable
k get nodes
k get pv
ls /srv/nfs/k8s
k get cluster narwhal-db -n database -o jsonpath='{.status.currentPrimary} {.status.targetPrimary}{"\n"}'
for p in $(k get pods -n database -l cnpg.io/cluster=narwhal-db,cnpg.io/podRole=instance -o name); do echo "$p in_recovery=$(k exec -n database "$p" -c postgres -- psql -Atc 'select pg_is_in_recovery()')"; done
```

- `secrets-readable`이 없으면 암호화 키가 다르다. [되돌리기].
- `in_recovery=f`인 인스턴스가 정확히 하나이고 `currentPrimary`와 같아야 한다. 아니면 **여기서 멈춘다.** operator를
  올리지 않는다(이 절이 다루지 않는다, [5절](#5-데이터베이스-cnpg-복구)).
- snapshot 뒤에 만든 PV는 객체가 없고 NFS 디렉터리만 남는다. 뒤에 지운 PV는 객체가 되살아나지만 데이터가 없다.
  디렉터리를 지우지 않는다.

**7) Node 정리, 나머지 controller 시작.**

```bash
# [Node 정리] master-1에서. single이면 지울 것이 없다
k delete node narwhal-master-2 narwhal-master-3 --ignore-not-found
```

```bash
# [controller 시작] master-1에서
install -m 600 "${RUN:?}/kubernetes/manifests/kube-controller-manager.yaml" "$RUN/kubernetes/manifests/kube-scheduler.yaml" /etc/kubernetes/manifests/
systemctl restart kubelet
```

호스트에서 워커마다 `vagrant ssh worker-1 -c "sudo systemctl restart kubelet"`(Kubernetes 문서 권장). 그다음 Git에 있는
내용이 snapshot보다 새로우면 Argo CD가 다시 적용하고 prune 설정에 따라 지운다는 것을 확인하고, 둘을 올린다.

```bash
# [복귀] master-1에서. [비교]가 모두 맞을 때만
k scale deployment cnpg-cloudnative-pg -n platform-system --replicas="$(cat "${RUN:?}/replicas-cnpg")"
k scale statefulset argocd-application-controller -n devtools --replicas="$(cat "$RUN/replicas-argo")"
k get pods -n kube-system -l component=etcd    # etcd-narwhal-master-1만 남을 때까지 기다린다
```

**같은 snapshot을 두 번째로 복원한 경우**(첫 복원에서 API 서버가 이미 응답한 뒤 같은 파일을 다시 `[복원]`한 경우): 두 번 모두 같은
`REVISION`(+1000000000)에서 시작하므로, 첫 복원을 본 클라이언트가 더 앞선 값을 갖고 있어 watch가 갱신되지 않는다(시험 DR-1에서
CoreDNS가 5분 넘게 옛 주소를 반환했다). 끝나면 `kubectl -n kube-system rollout restart deploy/coredns`를 실행하고, 옛 데이터로
동작하는 다른 controller도 다시 시작한다.

#### 되돌리기

다른 control plane을 reset하기 **전에만** 한다. revision이 1000000000 내려가므로 새 값을 본 모든 kubelet과
controller를 다시 시작해야 한다. [API 시작] 뒤에 쓴 것은 모두 없어진다. 먼저 master-1에서
[중지].

```bash
# [되돌리기] master-1에서
OLD=$(cat "${RUN:?}/old-data")
etcd_stopped && [ -d "${OLD:?}/member/wal" ] \
  && install -o root -g root -m 600 "${RUN:?}/kubernetes/enc/encryption-config.yaml" /etc/kubernetes/enc/encryption-config.yaml \
  && mv /var/lib/etcd "/var/lib/etcd.failed-$(now)" \
  && mv "$OLD" /var/lib/etcd \
  && rm -f "$RUN/swapped" "$RUN/old-data" \
  && install -m 600 "$RUN/kubernetes/manifests/"*.yaml /etc/kubernetes/manifests/ \
  && systemctl restart kubelet
```

암호화 키 파일을 가장 먼저 되돌린다. 그 파일이 `$RUN`에 없으면 아무것도 옮기지 않고 멈추므로, 파일을 채운 뒤 다시 붙여 넣는다.

`STOPPED`였던 다른 control plane마다 [설정] 후(키를 바꿨으면 manifest를 되돌리기 전에
`install -o root -g root -m 600 "${RUN:?}/kubernetes/enc/encryption-config.yaml" /etc/kubernetes/enc/encryption-config.yaml`을 먼저 실행하고)
`install -m 600 "$RUN/kubernetes/manifests/"*.yaml /etc/kubernetes/manifests/`,
워커마다 kubelet 재시작, [복귀]로 내렸던 것을 올리고, `kube-system` 밖에서 API를 watch하는 Pod(operator)를 다시 시작한다.

### 나머지 control plane 다시 붙이기

**한 번에 한 대.** 붙이기 전마다 master-1에서 [snapshot]·[받기]를 한다. 대상 노드는 [중지]된 상태다(새 셸이면 [설정],
[도구]).

```bash
# [reset] 다시 붙일 노드에서. TARGET= 뒤에 그 노드 이름을 직접 적는다
TARGET=
[ -n "$TARGET" ] && [ "$TARGET" = "$(hostname)" ] && [ "$TARGET" != narwhal-master-1 ] && etcd_stopped \
  && members=$(ectl --endpoints=https://192.168.56.10:2379 member list) && [ -n "$members" ] \
  && ! grep -q -e "$TARGET" -e "//${IP:?}:2380" <<< "$members" \
  && { [ ! -e /var/lib/etcd ] || mv /var/lib/etcd "/var/lib/etcd.old-$(now)"; } \
  && kubeadm reset -f
```

아무 출력도 없으면 조건 하나가 거짓이다. 어느 것인지 확인하기 전에는 `kubeadm reset`을 직접 실행하지 않는다.

join 파일은 [`operations.md` 6절](./operations.md#6-worker-노드-추가)의 **"join 파일 다시 만들기"** 블록으로 master-1에서
만든다. 거기의 `vagrant ssh master-1` 블록, 그 셸에서 heredoc 블록까지만 하고 `exit`한다. 마지막
`vagrant provision master-2` 블록은 **하지 않는다.** 아래 [join]에서 따로 실행한다. 그 전에 `sudo cmp /etc/kubernetes/enc/encryption-config.yaml /home/vagrant/encryption-config.yaml`이 아무것도
출력하지 않는지 본다(다르면 [키 복원] 아래의 `install`로 사본을 맞춘다). join 파일 블록이 오류 없이 끝난 **뒤에** 붙이는 노드 이름으로 실행한다.

```bash
: "[join] 호스트에서"
vagrant provision master-2
```

join은 API 서버를 기다리느라 최대 약 15분 걸릴 수 있다. `joined only half way` 오류나 API 서버 manifest가 없다는 오류는
[reset]을 건너뛴 것이다. 복구하는 동안 `up.sh`를 실행하지 않는다(노드를 다시 provision하거나 재부팅할 수 있다).

```bash
# [join 확인] master-1에서. 새 멤버가 started, learner 아님, 모두 healthy
ectl member list -w table
ectl endpoint health --cluster
```

join이 실패하면 **reset하지 않는다.** [`operations.md` 6절](./operations.md#6-worker-노드-추가)의 실패한 join 절차(멤버
제거가 먼저다)를 따른다. 승격 뒤에 실패해 2대 중 1대가 죽었으면 쿼럼 손실이므로 master-1에서 시나리오 2를 한다.
둘째 노드는 `master-3`. etcd hardening(`--component etcd`)을 적용했던 클러스터는 새 노드에
[다시 적용](../common/compliance-hardening.md)한다.

### 검증

```bash
# master-1
ectl member list -w table            # control plane 수만큼, 모두 started, learner 없음
ectl endpoint health --cluster
ectl endpoint status --cluster -w table
ectl alarm list
k get --raw='/readyz'
k get nodes
k get pods -n kube-system
```

끝난 뒤 [snapshot]·[받기]를 하고, [사고 시작]을 한 **모든 노드에서** 사고를 닫는다. 닫지 않으면 다음 사고에서 옛
manifest를 쓰게 된다.

```bash
# [사고 닫기] 노드마다
mv "${R:?}/current" "$R/done-$(now)"
```

`/var/lib/etcd.old-*`와 `/root/etcd-recovery/`(키와 Secret 포함)는 복구를 확인한 다음 날짜를 정해 지운다.

근거: [etcd v3.7 Disaster recovery](https://etcd.io/docs/v3.7/op-guide/recovery/),
[Kubernetes: Operating etcd clusters](https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/).

---

## 5. 데이터베이스 (CNPG) 복구

Narwhal은 단일 CNPG 클러스터 `narwhal-db` (namespace: `database`)에
keycloak, harbor, gitea 3개 DB를 통합 운영합니다.

### 상태 진단

```bash
# CNPG 클러스터 상태
kubectl get cluster narwhal-db -n database
kubectl get pods -n database -l cnpg.io/cluster=narwhal-db

# 현재 Primary 확인
kubectl get cluster narwhal-db -n database \
  -o jsonpath='{.status.currentPrimary}'

# PgBouncer Pooler 확인
kubectl get pooler narwhal-db-pooler-rw -n database
kubectl get pods -n database -l cnpg.io/poolerName=narwhal-db-pooler-rw

# 이벤트 확인
kubectl get events -n database --sort-by='.lastTimestamp' | tail -20
```

### 시나리오 1: 단일 인스턴스 장애 (Replica 장애)

CNPG Operator가 자동으로 PVC 재생성 및 WAL replay로 복구합니다.

```bash
# 문제 있는 Pod 확인
kubectl get pods -n database

# 자동 복구 대기 (약 5-10분)
kubectl get pods -n database -w

# 자동 복구가 안 될 경우: 문제 Pod와 PVC 삭제
kubectl delete pod narwhal-db-2 -n database
kubectl delete pvc narwhal-db-2 -n database
# CNPG가 자동으로 PVC 재생성 및 WAL replay 수행
```

### 시나리오 2: Primary 장애 (자동 Failover)

CNPG Operator가 자동으로 Replica를 Primary로 승격합니다.

```bash
# Failover 진행 모니터링
kubectl get cluster narwhal-db -n database -w

# 수동 Failover (특정 인스턴스로)
kubectl cnpg promote narwhal-db narwhal-db-2 -n database

# Primary 변경 확인
kubectl get cluster narwhal-db -n database \
  -o jsonpath='{.status.currentPrimary}{"\n"}'
```

### 시나리오 3: 전체 클러스터 장애

> **위험: `narwhal-db`를 지운 뒤 `07-cnpg.sh`를 실행하지 마세요 (#1130).** `07-cnpg.sh`와
> `gitops/resources/narwhal-db.yaml`은 `bootstrap.initdb`만 정의하므로 **빈 데이터베이스**가 만들어지고
> WAL 아카이빙은 `Expected empty archive`로 실패합니다.

#### 먼저: 아무것도 지우지 않는 복구

대부분의 장애는 여기서 끝나야 합니다. 이 명령은 PVC와 데이터를 지우지 않습니다.

```bash
kubectl get pods,pvc -n database
kubectl get pods -n storage                                  # SeaweedFS(S3)
systemctl is-active nfs-kernel-server; df -h /srv/nfs/k8s    # NFS와 남은 공간
kubectl get events -n database --sort-by='.lastTimestamp' | tail -20

# CNPG Operator 재시작
kubectl rollout restart deployment -n platform-system -l app.kubernetes.io/name=cloudnative-pg
kubectl rollout status deployment -n platform-system -l app.kubernetes.io/name=cloudnative-pg --timeout=120s
```

파드만 비정상이면 **그 파드 하나만** 다시 띄웁니다(PVC는 그대로). S3가 고장 난 상태에서는 하지 마세요. 시험에서
primary 파드가 WAL을 보내려고 종료되지 않아(유예 시간 1800초) DB가 멈췄고, S3를 고치자 회복했습니다.

```bash
POD=narwhal-db-1   # 비정상인 파드 이름
kubectl delete pod "$POD" -n database
kubectl wait --for=condition=Ready cluster/narwhal-db -n database --timeout=600s
```

- 인스턴스가 하나라도 정상이면 시나리오 1, 2를 따릅니다.
- **WAL 아카이빙이나 백업만 실패한다면 DB를 지우지 말고** S3(파드, 자격 증명, NetworkPolicy, 용량)를 고칩니다.
- 모든 인스턴스의 데이터가 손상되었거나 과거 시점이 필요할 때(시나리오 4)만 아래로 진행합니다.

#### 재생성 복구 절차

아래 명령은 모두 `vagrant ssh master-1` 안에서 **하나의 bash 셸**로 실행합니다.

Harbor, Gitea, Keycloak은 DB 비밀번호 사본을 따로 가집니다. 진행 중인 교체가 있으면
[비밀번호 교체 런북](../runbooks/database-password-rotation.md)을 먼저 끝내세요.

| Step | 하는 일 | 되돌리기 |
|------|---------|----------|
| 1 | 읽을 아카이브(`OLD`)와 새로 쓸 아카이브(`NEW`) 결정 | 변경 없음 |
| 2 | 앱 중지 | Step 10 |
| 3 | 마지막 WAL이 S3에 도착했는지 확인 | 변경 없음 |
| 4 | 별도 클러스터에 복원해 보고 최신 데이터 확인 | 확인용 클러스터만 삭제 |
| 5 | DB 정지, pgdata 복사 | hibernation 해제 |
| **6** | **`narwhal-db` 삭제 후 복구 생성** | **불가** |
| 7~10 | 데이터 확인, 설정 복귀, 새 백업, 앱 시작 | - |

블록을 하나씩 실행하고 출력을 읽습니다. `중단`이 나오면 다음 블록으로 가지 마세요. Step 6은 네 관문
(`APPS_OK`, `WAL_OK`, `RESTORE_OK`, `COPY_OK`)이 모두 `yes`이고 앱 파드와 `Ready`인 DB 파드가 없을 때만 지웁니다.
**Step 6 전에 그만두려면** Step 5 아래의 "중단하고 되돌리기"를 실행합니다.

#### 셸이 끊겼다면

- **Step 6 전:** "중단하고 되돌리기"를 먼저 실행한 뒤 Step 1부터 다시 합니다(DB가 원래 죽어 있었으면 그 블록이
  `중단`으로 끝나도 Step 1로 갑니다). Step 1은 네 관문을 모두 `no`로 지웁니다. 시나리오 4는 `TARGET`을 다시 입력합니다.
- **Step 6 후:** 처음부터 다시 하지 마세요(Step 7에서 데이터가 틀린 경우와 Step 7의 확인 뒤에 생긴 새 장애만
  Step 1부터 합니다). 함수와 경로를 정의하기 위해 Step 1 블록만 실행하고(`중단`이 나올 수
  있음) Step 6의 재시도 블록이나 Step 7로 갑니다. 둘은 Step 6이 삭제 직전에 저장한 `~/narwhal-dr-approved/`만
  씁니다. 재시도 블록이 앱이 떠 있다고 하면 Step 2를 실행합니다(`narwhal-db`가 없거나 복구본이면 이 폴더를
  남깁니다). `~/narwhal-dr.*`의 파일을 골라 쓰지 마세요.

#### Step 1: 아카이브 이름 결정

아카이브는 `destinationPath` 아래 `serverName` 디렉터리이고, 한 번 복구한 클러스터는 이름이 다릅니다.
추측한 이름을 쓰면 **이전 복구 이전의 데이터**가 오류 없이 복원되므로 라이브 객체와 Backup에서 읽습니다.

```bash
export OLD='' NEW='' TARGET=''
APPS_OK=no WAL_OK=no RESTORE_OK=no COPY_OK=no MARK=''
export SRC=/home/vagrant/configs/gitops/resources/narwhal-db.yaml
WORK=$(mktemp -d "$HOME/narwhal-dr.XXXXXX")
primary() { kubectl get cluster narwhal-db -n database -o jsonpath='{.status.currentPrimary}'; }
db() { kubectl exec -n database "$1" -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 -qAt "${@:2}"; }
marker() { db "$1" -c "select shobj_description(oid, 'pg_database') from pg_database where datname = 'narwhal'"; }
newest() {   # 파드 이름을 받아 표식과 앱별 최신 행의 시각(UTC)을 출력
  echo "marker    $(marker "$1")"
  echo "harbor    $(db "$1" -d harbor -c 'select max(op_time)::timestamptz from audit_log_ext')"
  echo "gitea     $(db "$1" -d gitea -c 'select to_timestamp(max(created_unix)) from action')"
  echo "keycloak  $(db "$1" -d keycloak -c 'select to_timestamp(max(event_time) / 1000) from event_entity')"
}
APPROVED=$HOME/narwhal-dr-approved   # Step 6이 삭제 직전에 승인한 restore.yaml을 두는 곳
instances() { kubectl get pods -n database -l cnpg.io/cluster=narwhal-db,cnpg.io/podRole=instance -o name; }
ready_pods() {   # Ready인 DB 파드. 조회에 실패하면 실패 코드
  local all
  all=$(kubectl get pods -n database -l cnpg.io/cluster=narwhal-db,cnpg.io/podRole=instance \
    -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}') || return 1
  grep ' True$' <<< "$all" || true
}
can_create() {   # 지금 $1로 Cluster를 만들 수 있는지(Operator webhook 포함) 서버 dry-run으로 확인
  yq '.metadata.name = "narwhal-db-dryrun"' "$1" | kubectl create --dry-run=server -f - > /dev/null
}
app_pods() {   # 아직 떠 있는 앱 파드. 조회에 실패하면 실패 코드
  local all
  all=$(kubectl get pods -A --no-headers) || return 1
  grep -E '^(devtools +(harbor-core|harbor-jobservice|gitea|argocd-application-controller)|iam +keycloak)-' <<< "$all" || true
}
space_ok() {   # NFS 여유 확인. 필요량 = (인스턴스 수 x 2 + $1) x 가장 큰 pgdata x 1.2 + 5GiB
  sudo bash -c 'cd /srv/nfs/k8s/database || exit 1
    n=0 max=0
    for d in narwhal-db-[0-9]*/pgdata; do
      s=$(du -sk "$d") || { echo "du 실패: $d"; exit 1; }; s=${s%%[!0-9]*}; n=$((n + 1)); if ((s > max)); then max=$s; fi
    done
    free=$(df -Pk . | awk "NR == 2 {print \$4}")
    need=$(((2 * n + $1) * max * 12 / 10 + 5 * 1048576))
    echo "NFS 필요 $((need / 1024))MiB, 남음 $((free / 1024))MiB (인스턴스 $n, 한 벌 $((max / 1024))MiB)"
    ((n > 0 && free >= need))' _ "$1"
}

ERR=no
LIVE=$(kubectl get cluster narwhal-db -n database --ignore-not-found \
  -o jsonpath='{.spec.backup.barmanObjectStore.destinationPath}/{.spec.backup.barmanObjectStore.serverName}') || ERR=yes
LIST=$(kubectl get backups.postgresql.cnpg.io -n database --sort-by=.status.stoppedAt \
  -o jsonpath='{range .items[?(@.status.phase=="completed")]}{.spec.cluster.name}{" "}{.status.destinationPath}/{.status.serverName}{"\n"}{end}') || ERR=yes
BACKUP=$(sed -n 's/^narwhal-db //p' <<< "$LIST" | tail -1)
LIVE=${LIVE/%\//\/narwhal-db} BACKUP=${BACKUP/%\//\/narwhal-db}   # serverName이 비면 Cluster 이름
echo "라이브 Cluster: ${LIVE:-없음}"; echo "최신 완료 Backup: ${BACKUP:-없음}"
if [ "$ERR" = yes ]; then
  echo "중단: 조회에 실패했습니다. 객체가 없다는 뜻이 아닙니다. 원인을 고치고 다시 실행하세요."
elif [[ "$BACKUP" == s3://cnpg-backup/narwhal-db/?* && ( -z "$LIVE" || "$LIVE" == "$BACKUP" ) ]]; then
  export OLD=${BACKUP##*/} NEW=narwhal-db-$(date -u +%Y%m%d%H%M%S)
  echo "계속: OLD=$OLD NEW=$NEW"
else
  echo "중단: 두 값이 다르거나 완료된 Backup이 없습니다. 아무것도 지우지 마세요."
fi
```

`중단`이면 원인부터 찾습니다.

- 직전 복구 뒤 완료된 백업이 없는 경우: DB가 살아 있으면 Step 9의 첫 블록으로 새 Backup을 만들고 Step 1을
  다시 합니다.
- 직전 복구가 실패한 경우: 라이브 객체의 `serverName`에는 백업이 없습니다. Backup 쪽 이름을 `OLD`로 직접
  지정하고(`export OLD=... NEW=...`) Step 4로 검증합니다.
- Backup 객체도 없는 경우(클러스터 재구축): 13절의 "외부 사본에서 DB 복구"를 따릅니다.

#### Step 2: 앱 중지

복원한 DB를 확인하기 전에 앱이 쓰지 못하게 합니다. Argo CD(selfHeal)와 Keycloak Operator가 앱을 다시
띄우므로 그 둘을 먼저 멈춥니다. 이 동안 **모든 Argo CD 동기화, SSO, 레지스트리, Git이 중단**됩니다.

PostgreSQL 이미지는 `ghcr.io`(airgap은 번들 registry)에서 받으므로 Harbor를 멈춰도 되지만, 이미지가 없는 노드는 그 원본에 닿아야 합니다.

예약 백업(`narwhal-db-backup`, 02:00)도 멈춥니다. 복구는 최신 완료 백업을 쓰므로, Step 4 뒤에 새 백업이
생기면 확인하지 않은 백업으로 복구하게 됩니다. `07-cnpg.sh`가 만든 객체라 Argo CD가 되돌리지 않습니다.
**중간에 그만두면 중단 블록이나 Step 10을 실행하기 전까지 예약 백업이 꺼져 있습니다**(마지막 백업이 26시간을
넘으면 `CNPGBackupStale` 경보).

```bash
APPS_OK=no WAL_OK=no RESTORE_OK=no COPY_OK=no SUSPENDED=no
# 이전 복구의 승인 파일을 치웁니다. narwhal-db가 없거나 복구본이면 지금 복구의 것일 수 있어 남깁니다.
if [ -d ~/narwhal-dr-approved ] &&
   ! { CUR=$(kubectl get cluster narwhal-db -n database --ignore-not-found \
         -o jsonpath='{.metadata.name}|{.spec.bootstrap.recovery.source}') && [[ -z "$CUR" || "$CUR" == *'|'?* ]]; }; then
  mv -v ~/narwhal-dr-approved ~/narwhal-dr-approved.$(date -u +%Y%m%d%H%M%S)
fi
SB=scheduledbackups.postgresql.cnpg.io/narwhal-db-backup
FOUND=$(kubectl get "$SB" -n database --ignore-not-found -o name) &&
  { [ -z "$FOUND" ] || kubectl patch "$SB" -n database --type merge -p '{"spec":{"suspend":true}}'; } && SUSPENDED=yes
kubectl scale statefulset argocd-application-controller -n devtools --replicas=0
kubectl scale deployment keycloak-operator -n iam --replicas=0
kubectl scale statefulset keycloak -n iam --replicas=0
kubectl scale deployment harbor-core harbor-jobservice gitea -n devtools --replicas=0

LEFT='조회 실패'
for i in {1..36}; do   # 종료 중인 파드도 다시 접속해 쓸 수 있으므로 파드가 모두 사라질 때까지 기다립니다
  if PODS=$(app_pods); then
    LEFT=$PODS
    if [ -z "$LEFT" ]; then [ "$SUSPENDED" = yes ] && APPS_OK=yes; break; fi
  fi
  sleep 5
done
echo "APPS_OK=$APPS_OK 예약 백업 정지=$SUSPENDED 남은 파드: ${LEFT:-없음}"
kubectl get backups.postgresql.cnpg.io -n database   # 실행 중인 백업이 있으면 끝난 뒤 다음으로
```

#### Step 3: 마지막 WAL이 S3에 도착했는지 확인

`pg_switch_wal()`은 아카이빙이 고장 나도 성공하고 `ContinuousArchiving`은 한동안 `True`로 남습니다. 그래서
표식을 기록하고 그 WAL이 실제로 아카이브될 때까지 기다립니다. 표식은 Step 4에서도 씁니다.

```bash
WAL_OK=no RESTORE_OK=no COPY_OK=no MARK="dr-$(date -u +%FT%TZ)" PRIMARY=$(primary)
SEG=$(db "$PRIMARY" -c "comment on database narwhal is '$MARK'" -c 'select pg_walfile_name(pg_current_wal_insert_lsn())')
db "$PRIMARY" -c 'select pg_switch_wal()' > /dev/null
for i in {1..30}; do
  LAST='' READY=''
  read -r LAST READY < <(db "$PRIMARY" -F ' ' -c "select coalesce(left(last_archived_wal, 24), '0'),
    (select count(*) from pg_ls_archive_statusdir() where name like '%.ready') from pg_stat_archiver")
  echo "필요=$SEG 아카이브됨=$LAST 대기=$READY"
  if [[ -n "$SEG" && -n "$LAST" && ! "$LAST" < "$SEG" && "$READY" == 0 ]]; then WAL_OK=yes; break; fi
  sleep 10
done
if [ "$WAL_OK" = yes ]; then echo "계속: WAL_OK=yes"; else echo "중단: WAL이 S3에 없습니다. 지우면 이 데이터를 잃습니다."; fi
```

- `중단`인데 DB가 살아 있으면 S3를 고치고 Step 3을 다시 합니다. 원인은
  `kubectl logs -n database "$PRIMARY" -c postgres | grep -i archive | tail`에 있습니다.
- DB가 죽어 실행할 수 없으면 아카이브되지 않은 마지막 WAL은 복구본에 **없습니다**(시험에서 이 단계 없이 지우자
  마지막 4분 33초가 빠졌고 pgdata에는 남아 있었음). `WAL_OK=no`인 채로 Step 4로 갑니다.

#### Step 4: 별도 클러스터에 복원해서 확인

Backup의 `completed`는 복원할 수 있다는 뜻이 아닙니다. 필요한 WAL이 S3에 없어도 `completed`일 수 있으므로
**지우기 전에** 같은 아카이브로 실제로 복원합니다. 이 클러스터는 `backup` 절이 없어 S3에 쓰지 않습니다.
S3의 상시 NetworkPolicy는 `narwhal-db` 파드만 허용하므로 확인하는 동안만 임시 정책을 둡니다.

만들기 전에 NFS 여유를 확인합니다. 확인용 복원, Step 5의 사본, 새 인스턴스가 모두 S3 아카이브와 같은
디스크를 씁니다. 부족하면 공간을 늘린 뒤 진행합니다.

```bash
RESTORE_OK=no COPY_OK=no CREATED=no PHASE='' CHECK=narwhal-db-check-1
[ -n "$OLD" ] && [ -n "$NEW" ] && yq 'select(.kind == "Cluster")
  | .spec.backup.barmanObjectStore as $store
  | .spec.bootstrap = {"recovery": {"source": "old-archive", "database": "narwhal", "owner": "narwhal", "secret": {"name": "narwhal-db-credentials"}}}
  | .spec.externalClusters = [{"name": "old-archive", "barmanObjectStore": ($store * {"serverName": strenv(OLD)})}]
  | .spec.backup.barmanObjectStore.serverName = strenv(NEW)' "$SRC" > "$WORK/restore.yaml"
[ -z "$TARGET" ] || yq -i '.spec.bootstrap.recovery.recoveryTarget.targetTime = strenv(TARGET)' "$WORK/restore.yaml"
bash /home/vagrant/scripts/gitops/apply-topology.sh --cnpg "$WORK/restore.yaml"   # ha에서는 아무것도 바꾸지 않음
yq '.metadata.name = "narwhal-db-check" | .spec.instances = 1 | del(.spec.backup, .spec.monitoring)' \
  "$WORK/restore.yaml" > "$WORK/check.yaml"
grep -n -E 'serverName|targetTime' "$WORK/restore.yaml"   # OLD, NEW, (시나리오 4만) 목표 시각

cat > "$WORK/check-s3.yaml" <<'YAML'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: dr-check-s3
  namespace: storage
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: seaweedfs
      app.kubernetes.io/instance: seaweedfs
      app.kubernetes.io/component: s3
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: database
          podSelector:
            matchLabels:
              cnpg.io/cluster: narwhal-db-check
      ports:
        - {protocol: TCP, port: 8333}
        - {protocol: TCP, port: 15008}   # ambient mesh(HBONE)로 감싼 같은 S3 트래픽
YAML
if ! space_ok 1; then
  echo "중단: NFS 여유 공간이 부족하거나 확인하지 못했습니다(위 출력). 확인용 클러스터를 만들지 않았습니다."
elif [ -s "$WORK/restore.yaml" ] && [ -s "$WORK/check.yaml" ] &&
   kubectl apply -f "$WORK/check-s3.yaml" && kubectl create -f "$WORK/check.yaml"; then
  CREATED=yes
  for i in {1..60}; do
    PHASE=$(kubectl get cluster narwhal-db-check -n database -o jsonpath='{.status.phase}')
    case "$PHASE" in *healthy*|*unrecoverable*) break ;; esac
    sleep 10
  done
  echo "확인용 클러스터: $PHASE"
else
  echo "중단: 확인용 클러스터를 만들지 못했습니다. 이전 것이 남아 있으면 아래 삭제 명령 뒤 다시 실행하세요."
fi
```

`healthy`가 되면 최신 데이터까지 들어 있는지 비교합니다. `healthy`만으로는 오래된 데이터인지 알 수 없습니다.

```bash
RESTORE_OK=no
PHASE=$(kubectl get cluster narwhal-db-check -n database -o jsonpath='{.status.phase}')
RESTORED=$(newest "$CHECK") CURRENT=$(newest "$(primary)")
echo "== 복원본"; echo "$RESTORED"; echo "== 현재 DB"; echo "$CURRENT"
BLANK=$(printf '%s\n%s\n' "$RESTORED" "$CURRENT" | awk 'NF < 2 {print $1}' | sort -u | tr '\n' ' ')
if [[ "$CREATED" == yes && "$PHASE" == *healthy* && -z "$BLANK" && -z "$TARGET" && -n "$MARK" &&
      "$RESTORED" == *"$MARK"* && "$RESTORED" == "$CURRENT" ]]; then
  RESTORE_OK=yes; echo "계속: 복원본이 현재 DB와 같습니다. RESTORE_OK=yes"
else
  echo "중단: 자동으로 확인하지 못했습니다(빈 값: ${BLANK:-없음}, 확인용: ${PHASE:-없음}). 아래 판단 기준을 보세요."
fi
```

- **DB가 살아 있는데 두 출력이 다르면**(시나리오 3) 앱이 아직 쓰고 있거나 WAL이 빠진 것입니다. 확인용
  클러스터를 지우고 Step 2부터 다시 합니다.
- **DB가 죽었거나 시나리오 4인 경우**에는 자동으로 비교할 수 없습니다. 복원본의 앱별 최신 시각이 예상한 시각
  (장애 직전, 또는 목표 시각 직전)과 맞는지 직접 보고, 이번에 만든 확인용 클러스터가 `healthy`이고 시각이 맞을
  때만 `RESTORE_OK=yes`를 입력합니다. 며칠 전 시각이면 `OLD`가 틀렸거나 WAL이 중간에 빠진 것입니다.
- **빈 값:** Keycloak 이벤트는 30일 뒤 지워지므로 조용한 클러스터는 양쪽 다 비어 있을 수 있습니다. `marker`가
  같고, 양쪽에서 **같은 항목**이 비어 있고 나머지가 같으면 `RESTORE_OK=yes`를 직접 입력해도 됩니다. 한쪽만
  비었으면 입력하지 마세요.
- **Step 3을 통과하지 못한 죽은 DB**는 복원본의 최신 시각과 장애 시각의 차이가 잃는 구간입니다. 감수하기로
  결정했을 때만 `WAL_OK=yes`를 직접 입력합니다.
- **확인용 클러스터가 `healthy`가 아니면** 아래 명령으로 원인을 봅니다. `unrecoverable`이 아니면 아직 복원 중일
  수 있으니 기다렸다가 비교 블록을 다시 실행합니다.

    ```bash
    for PREV in false true; do   # 재시도 중이면 원인이 직전 시도의 로그에 있습니다
      kubectl logs -n database "$CHECK" -c bootstrap-instance --previous=$PREV 2>/dev/null
    done | grep -oE '"error":"[^"]+"|"error_severity":"FATAL".*"message":"[^"]+"' | sort -u
    ```

    | 로그 | 뜻과 다음 행동 |
    |------|----------------|
    | `WAL not found`, `WAL ends before consistent recovery point` | **이 백업은 복원 불가.** DB가 살아 있으면 Step 9의 첫 블록으로 새 Backup을 만들고, 확인용 클러스터를 지운 뒤 Step 3부터 다시 |
    | `no target backup found` | 목표 시각이 `OLD`의 첫 완료 백업보다 앞. 더 늦은 시각 사용 |
    | `recovery ended before configured recovery target was reached` | 목표 시각이 아카이브의 마지막 트랜잭션보다 뒤. 더 이른 시각 사용 |
    | 아무 출력도 없음(몇 분 뒤 `unrecoverable`) | 백업이 아니라 S3 접속 문제. `dr-check-s3` 정책과 S3 파드 확인 |

- DB가 죽었고 최신 백업도 복원되지 않으면 **`narwhal-db`를 지우지 마세요.** NFS의 pgdata가 마지막 사본입니다.
  Step 5의 복사만 하고, 시나리오 4의 방법으로 더 이른 시각을 확인용 클러스터에서 시도합니다.

확인이 끝나면(실패했을 때도) 확인용 클러스터와 임시 정책만 지웁니다. **이름의 `-check`를 확인하세요.**

```bash
kubectl delete cluster narwhal-db-check -n database
kubectl delete networkpolicy dr-check-s3 -n storage
echo "RESTORE_OK=$RESTORE_OK"
```

#### Step 5: DB를 멈추고 pgdata 복사

`nfs-csi`는 `reclaimPolicy: Retain`이고 경로가 `<namespace>/<pvc>`이므로, PVC를 지워도 파일은 NFS 서버
(master-1)의 `/srv/nfs/k8s/database/narwhal-db-<n>/pgdata`에 남습니다. 새 클러스터는 같은 디렉터리를 쓰며
CNPG 1.31.0은 남은 pgdata를 `pg_controldata`가 읽으면 `pgdata_<시각>`으로 바꾸고, **읽지 못하면
삭제합니다**(`pg_control` 손상 등). 그때는 아래 사본이 유일한 파일 사본이므로 반드시 만듭니다.

> 이 사본은 DB, S3 아카이브와 **같은 디스크**에 있습니다. 디스크 고장은 막지 못합니다.

```bash
COPY_OK=no
kubectl annotate cluster narwhal-db -n database cnpg.io/hibernation=on --overwrite
for i in {1..30}; do [ -z "$(instances)" ] && break; sleep 10; done
echo "남은 파드: $(instances)"   # 비어 있어야 합니다
```

DB가 비정상(`CrashLoopBackOff` 등)이면 hibernation이 파드를 멈추지 못합니다. **파드가 남았을 때만** Operator를 잠시
멈추고 파드를 지웁니다(PVC는 그대로).

```bash
kubectl scale deployment -n platform-system -l app.kubernetes.io/name=cloudnative-pg --replicas=0
kubectl wait --for=delete pod -n platform-system -l app.kubernetes.io/name=cloudnative-pg --timeout=120s
kubectl delete pod -n database -l cnpg.io/cluster=narwhal-db,cnpg.io/podRole=instance
```

멈춘 상태에서 복사하고 Operator를 다시 켭니다(멈추지 않았다면 변화 없음).

```bash
COPY=/srv/nfs/k8s/dr-$(date -u +%Y%m%d%H%M%S)
if ! LEFT=$(instances) || [ -n "$LEFT" ]; then
  echo "중단: DB 파드가 남았거나 조회하지 못했습니다: $LEFT"
elif ! space_ok 0; then
  echo "중단: NFS 여유 공간이 부족하거나 확인하지 못했습니다(위 출력). 복사하지 않았습니다."
elif sudo COPY="$COPY" bash -c 'mkdir "$COPY" &&
    cd /srv/nfs/k8s/database && cp -a --reflink=auto --parents narwhal-db-[0-9]*/pgdata "$COPY"/ && touch "$COPY"/COMPLETE'; then
  COPY_OK=yes; echo "계속: 사본 $COPY"
else
  echo "중단: 복사하지 못했습니다."
  sudo test -d "$COPY" && echo "COMPLETE 파일이 없는 부분 사본입니다. 지우기: sudo rm -r $COPY"
fi
kubectl scale deployment -n platform-system -l app.kubernetes.io/name=cloudnative-pg --replicas=1
kubectl rollout status deployment -n platform-system -l app.kubernetes.io/name=cloudnative-pg --timeout=120s
```

DB가 손상된 경우에는 Operator를 켜면 파드가 다시 생겨 재시작을 반복합니다. 그대로 두고 Step 6으로 갑니다(Step 6은
`Ready`인 파드가 있을 때만 멈춥니다). Operator를 0으로 둔 채 지우지 마세요. webhook이 없어 다시 만들 수 없습니다.

#### 중단하고 되돌리기 (Step 6 삭제 전에만)

Step 2~5 어디서든, 새 셸에서도, 여러 번 실행해도 됩니다. Operator가 0이면 webhook 때문에 변경이 거부되므로 먼저
켭니다.

```bash
APPS_OK=no WAL_OK=no RESTORE_OK=no COPY_OK=no
kubectl scale deployment -n platform-system -l app.kubernetes.io/name=cloudnative-pg --replicas=1
kubectl rollout status deployment -n platform-system -l app.kubernetes.io/name=cloudnative-pg --timeout=180s
READY=no
if FOUND=$(kubectl get cluster narwhal-db -n database --ignore-not-found -o name) && [ -z "$FOUND" ]; then
  echo "narwhal-db가 없습니다. hibernation 해제와 대기를 건너뜁니다."
else
  for i in {1..12}; do
    kubectl annotate cluster narwhal-db -n database cnpg.io/hibernation=off --overwrite && break
    sleep 10
  done
  for i in {1..60}; do
    WANT=$(kubectl get cluster narwhal-db -n database -o jsonpath='{.spec.instances}')
    HAVE=$(kubectl get pods -n database -l cnpg.io/cluster=narwhal-db,cnpg.io/podRole=instance \
      -o jsonpath='{range .items[*]}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' | grep -c True)
    echo "Ready 파드 $HAVE/$WANT (최대 10분 대기)"
    if [ -n "$WANT" ] && [ "$HAVE" = "$WANT" ]; then READY=yes; break; fi
    sleep 10
  done
fi
kubectl delete cluster narwhal-db-check -n database --ignore-not-found
kubectl delete networkpolicy dr-check-s3 -n storage --ignore-not-found
kubectl patch scheduledbackups.postgresql.cnpg.io/narwhal-db-backup -n database --type merge -p '{"spec":{"suspend":false}}'
RECOVERY=$(kubectl get cluster narwhal-db -n database -o jsonpath='{.spec.bootstrap.recovery.source}')
if [ "$READY" = yes ] && [ -z "$RECOVERY" ]; then
  echo "계속: Step 10을 실행합니다."
else
  echo "중단: DB가 Ready가 아니거나 Step 6 이후입니다. 앱을 시작하지 마세요(READY=$READY)."
fi
```

#### Step 6: 삭제 후 복구 생성 (되돌릴 수 없음)

> **여기가 되돌릴 수 없는 지점입니다.** 이 블록 뒤에는 `OLD` 아카이브와 Step 5의 사본만 남습니다.

```bash
echo "APPS_OK=$APPS_OK WAL_OK=$WAL_OK RESTORE_OK=$RESTORE_OK COPY_OK=$COPY_OK OLD=$OLD NEW=$NEW"
APPS='' PODS=''
if [ "$APPS_OK $WAL_OK $RESTORE_OK $COPY_OK" != "yes yes yes yes" ]; then
  echo "중단: 통과하지 못한 관문이 있어 아무것도 지우지 않았습니다."
elif ! APPS=$(app_pods) || ! PODS=$(ready_pods) || [ -n "$APPS$PODS" ]; then
  echo "중단: 앱 파드나 Ready인 DB 파드가 있거나 조회하지 못했습니다. 지우지 않았습니다. $APPS $PODS"
elif [ ! -s "$WORK/restore.yaml" ]; then
  echo "중단: $WORK/restore.yaml이 비어 있습니다. 지우지 않았습니다."
elif ! can_create "$WORK/restore.yaml"; then
  echo "중단: 지금은 다시 만들 수 없습니다(CNPG Operator와 webhook 확인). 지우지 않았습니다."
else
  mkdir -p "$APPROVED" && rm -f "$APPROVED/VERIFIED" && cp "$WORK/restore.yaml" "$APPROVED/restore.yaml" &&
    printf '%s\n' "$RESTORED" > "$APPROVED/restored.txt" &&
    kubectl delete cluster narwhal-db -n database --ignore-not-found &&
    kubectl wait --for=delete pvc -l cnpg.io/cluster=narwhal-db -n database --timeout=300s &&
    kubectl create -f "$APPROVED/restore.yaml"   # apply가 아니라 create
  WAL_OK=no RESTORE_OK=no COPY_OK=no
  kubectl wait --for=condition=Ready cluster/narwhal-db -n database --timeout=1200s
fi
```

`kubectl apply`로 만들면 다음에 저장소 매니페스트를 apply할 때 `serverName`이 지워져 이전 아카이브를 가리킵니다.

**생성이나 복구가 실패하면** `OLD`와 사본은 그대로입니다. `narwhal-db`가 없거나 `unrecoverable`일 때만 아래로 다시
만듭니다. 다른 phase(`Setting up primary` 등)는 복구 중이니 기다립니다. `unrecoverable`은 복원 컨테이너가 처음
실패하면 바로 붙고 kubelet은 계속 재시도하므로, 원인(S3 등)을 먼저 고친 뒤 실행하세요.

`unrecoverable`은 **복구를 마친 DB에도 붙습니다**(살아 있는 인스턴스가 잠시 없거나 두 번째 복제본의 job이 실패한
경우). 그래서 `Ready`인 DB 파드가 있거나 Step 7이 확인을 기록했으면 이 블록은 지우지 않습니다. **이번 절차의
Step 6을 실행한 뒤에만** 쓰세요.

```bash
APPS='' PODS='' CUR=''
if [ -e "$APPROVED/VERIFIED" ]; then
  echo "중단(확인 완료): Step 7에서 확인한 DB입니다. 다시 만들지 말고 Step 8로 갑니다. 새 장애면 Step 1부터."
elif [ ! -s "$APPROVED/restore.yaml" ]; then
  echo "중단(승인 파일 없음): Step 1 블록을 실행했는지 봅니다. 이번 복구의 폴더가 ~/narwhal-dr-approved.<시각>으로 옮겨졌으면 되돌립니다. 다른 복구의 것은 쓰지 마세요."
elif ! APPS=$(app_pods); then
  echo "중단(조회 실패): 앱 파드를 읽지 못했습니다. API를 확인하고 다시 실행합니다."
elif [ -n "$APPS" ]; then
  echo "중단(앱 실행 중): Step 2를 실행한 뒤 다시 합니다. $APPS"
elif ! PODS=$(ready_pods); then
  echo "중단(조회 실패): DB 파드를 읽지 못했습니다. API를 확인하고 다시 실행합니다."
elif [ -n "$PODS" ]; then
  echo "중단(Ready인 DB 파드): DB가 살아 있습니다. 지우지 말고 Step 7로 확인합니다. $PODS"
elif ! CUR=$(kubectl get cluster narwhal-db -n database --ignore-not-found \
       -o jsonpath='{.spec.bootstrap.recovery.source}|{.status.phase}'); then
  echo "중단(조회 실패): Cluster를 읽지 못했습니다. API를 확인하고 다시 실행합니다."
elif [[ -n "$CUR" && "$CUR" != "old-archive|"* ]]; then
  echo "중단(복구본 아님): Step 8 뒤이거나 원래 DB입니다. 새 장애면 Step 1부터. CUR=$CUR"
elif [[ -n "$CUR" && "$CUR" != *unrecoverable* ]]; then
  echo "중단(복구 진행 중): 기다립니다. healthy면 Step 7로 갑니다. CUR=$CUR"
elif ! can_create "$APPROVED/restore.yaml"; then
  echo "중단(webhook 거부): 지금은 만들 수 없습니다. 위 오류와 CNPG Operator를 확인하고 다시 실행합니다."
else
  export NEW=narwhal-db-$(date -u +%Y%m%d%H%M%S)
  kubectl delete cluster narwhal-db -n database --ignore-not-found &&
    kubectl wait --for=delete pvc -l cnpg.io/cluster=narwhal-db -n database --timeout=300s &&
    yq -i '.spec.backup.barmanObjectStore.serverName = strenv(NEW)' "$APPROVED/restore.yaml" &&
    kubectl create -f "$APPROVED/restore.yaml"
  kubectl wait --for=condition=Ready cluster/narwhal-db -n database --timeout=1200s
fi
```

**수동(복원이 정말 멈췄을 때만):** phase가 `unrecoverable`이 되지 않는데 파드 로그(Step 4의 로그 명령에서
`CHECK=narwhal-db-1`)가 더 진행되지 않으면, 아래로 복구 중인 Cluster를 지운 뒤 위 블록을 실행합니다. 여기서도
`Ready`인 DB 파드나 Step 7의 확인 기록이 있으면 지우지 않습니다.

```bash
PODS=''
STUCK=$(kubectl get cluster narwhal-db -n database -o jsonpath='{.spec.bootstrap.recovery.source}|{.status.phase}')
echo "$STUCK"
if [ -e "$APPROVED/VERIFIED" ] || ! PODS=$(ready_pods) || [ -n "$PODS" ]; then
  echo "중단: 확인을 마쳤거나 Ready인 DB 파드가 있거나 조회하지 못했습니다. 지우지 않았습니다. $PODS"
elif [[ "$STUCK" == "old-archive|"* && "$STUCK" != *healthy* ]]; then
  kubectl delete cluster narwhal-db -n database
else
  echo "중단: 복구 중인 Cluster가 아닙니다. 지우지 않았습니다."
fi
```

#### Step 7: 데이터 확인

새 셸이면 Step 1 블록을 먼저 실행합니다. Step 6이 저장한 복원본과 같으면 `VERIFIED`를 남기고, 그 뒤로 재시도
블록은 이 DB를 지우지 않습니다. 이 기록은 다음 Step 6이 지우고, Step 10은 폴더째 옮깁니다.

```bash
NOW=$(newest "$(primary)")
echo "== 복원본"; cat "$APPROVED/restored.txt"; echo "== 복구한 DB"; echo "$NOW"
if awk 'NF > 1 {n++} END {exit !n}' <<< "$NOW" && [ "$NOW" = "$(cat "$APPROVED/restored.txt")" ]; then
  touch "$APPROVED/VERIFIED" && echo "계속: 두 출력이 같습니다. Step 8로 갑니다."
else
  echo "중단: 다르거나 읽지 못했습니다. 앱을 시작하지 말고 원인을 찾습니다. 데이터가 틀리면 Step 1부터 다시 합니다."
fi
```

#### Step 8: `bootstrap`을 저장소 값으로 되돌리기 (필수)

`recovery`가 남아 있으면 `07-cnpg.sh`와 `14-gitops-bootstrap.sh`의 apply가
`Only one bootstrap method can be specified at a time`으로 거부됩니다. `bootstrap`은 생성할 때만 쓰입니다.

```bash
INITDB=$(yq -o=json -I=0 'select(.kind == "Cluster") | .spec.bootstrap.initdb' "$SRC")
kubectl patch cluster narwhal-db -n database --type merge \
  -p "{\"spec\":{\"bootstrap\":{\"recovery\":null,\"initdb\":${INITDB}},\"externalClusters\":null}}"

sudo bash /home/vagrant/scripts/cluster/07-cnpg.sh
kubectl get cluster narwhal-db -n database \
  -o jsonpath='{.spec.backup.barmanObjectStore.serverName}{"\n"}'   # NEW 값이 그대로여야 합니다
```

`07-cnpg.sh`는 harbor/gitea/keycloak 비밀번호를 `database/narwhal-db-credentials`의 현재 값으로 다시
설정합니다. Harbor(`devtools/harbor-db-credentials`), Gitea, Keycloak은 별도 사본을 쓰므로 값이 다르면
로그인하지 못합니다. 이 Secret을 새 값으로 바꾸지 말고, 다르면
[교체 런북](../runbooks/database-password-rotation.md)을 따릅니다.

#### Step 9: 새 베이스 백업과 아카이빙 확인

```bash
BK=manual-$(date -u +%Y%m%d%H%M%S)
cat <<EOF | kubectl create -f -
apiVersion: postgresql.cnpg.io/v1
kind: Backup
metadata:
  name: $BK
  namespace: database
spec:
  target: primary   # standby에서 만들면 이미 빠진 이전 WAL부터 필요할 수 있습니다
  cluster:
    name: narwhal-db
EOF
kubectl wait --for=jsonpath='{.status.phase}'=completed "backups.postgresql.cnpg.io/$BK" -n database --timeout=1200s
```

이어서 **Step 3을 한 번 더 실행해 `WAL_OK=yes`를 확인합니다.** `ContinuousArchiving=True`만으로는 부족합니다.

> 새 `serverName`은 라이브 객체에만 있습니다. 다시 복구할 때도 Step 1부터 시작하고, 이전 `OLD` 값을
> 재사용하지 마세요.

#### Step 10: 앱 시작과 뒷정리

> **Gitea 볼륨도 함께 복원하는 경우([Gitea 백업 복원 5.3절](../runbooks/gitea-backup.md#53-pvc-파일-복원-및-확인)):**
> 아래 명령에서 `gitea`는 `--replicas=1`로 올리지 말고(`harbor-core harbor-jobservice`만 1로 복구하고
> `kubectl rollout status deployment/gitea`는 건너뜀) 나머지 뒷정리만 마친 뒤 5.3절로 이동하십시오. Gitea 파드가
> 떠 있는 상태에서 NFS 디렉터리를 옮기면 파드가 기존 NFS 핸들을 계속 붙잡아 복원된 파일이 반영되지 않습니다.

```bash
APPS_OK=no WAL_OK=no RESTORE_OK=no COPY_OK=no   # 앱이 다시 쓰므로 이전 확인은 무효입니다
kubectl patch scheduledbackups.postgresql.cnpg.io/narwhal-db-backup -n database --type merge -p '{"spec":{"suspend":false}}'
kubectl scale statefulset keycloak -n iam --replicas=1
kubectl scale deployment keycloak-operator -n iam --replicas=1
kubectl scale deployment harbor-core harbor-jobservice gitea -n devtools --replicas=1
kubectl scale statefulset argocd-application-controller -n devtools --replicas=1
kubectl rollout status deployment/gitea -n devtools --timeout=600s
kubectl rollout status deployment/harbor-core -n devtools --timeout=600s
kubectl rollout status statefulset/keycloak -n iam --timeout=600s
[ -d ~/narwhal-dr-approved ] && mv ~/narwhal-dr-approved ~/narwhal-dr-approved.$(date -u +%Y%m%d%H%M%S)   # 다음 복구가 쓰지 않게
type newest > /dev/null 2>&1 && newest "$(primary)"   # Step 1을 실행한 셸에서만 출력. 로그인, push 뒤 다시 실행하면 새로워집니다
```

사본과 이전 데이터는 NFS 공간을 계속 차지합니다. 며칠 정상 운영한 뒤, 새 아카이브에서 Step 1, 3, 4로 복원을
확인하고 나서 운영자가 직접 지웁니다.

```bash
sudo bash -c 'cd /srv/nfs/k8s && du -sh dr-* database/narwhal-db-*/pgdata_* database/narwhal-db-check-*; df -h .'
kubectl get pv | grep Released
```

#### 검증 범위

요약과 확인하지 않은 것은 [부록: narwhal-db 복구 검증 기록](#부록-narwhal-db-복구-검증-기록)에 있습니다.
Vagrant 클러스터에서는 확인하지 않았습니다.

### 시나리오 4: CNPG Backup에서 PITR 복원

앱, Service, Pooler는 모두 `narwhal-db`를 쓰므로 결과도 **같은 이름**이어야 합니다. 절차는 시나리오 3과 같고
Step 1 뒤에 목표 시각만 지정합니다. 확인용 복원(Step 4)은 여기서도 필수입니다.

```bash
# Step 1을 실행한 뒤에 입력합니다. 시간대를 꼭 붙이세요. 한국 시각 11:00 = 02:00 UTC
export TARGET='2026-02-26 11:00:00+09'
kubectl get backups.postgresql.cnpg.io -n database --sort-by=.status.stoppedAt \
  -o custom-columns='NAME:.metadata.name,PHASE:.status.phase,SERVER:.status.serverName,STOPPED(UTC):.status.stoppedAt'
```

- **지정할 수 있는 범위**: `SERVER`가 `OLD`인 `completed` Backup 중 하나의 `STOPPED` 뒤부터, 마지막으로
  아카이브된 트랜잭션까지입니다. 앞이면 Step 4가 `no target backup found`로, 뒤면
  `recovery ended before configured recovery target was reached`로 실패합니다(운영 DB는 그대로).
- 이어서 Step 2부터 10까지 실행합니다. Step 4에서 다른 시각을 시도하려면 확인용 클러스터를 지우고 `TARGET`을
  바꿔 Step 4를 다시 실행합니다.
- 목표 시각 뒤의 DB 데이터는 새 클러스터에 없습니다(`OLD` 아카이브와 Step 5의 사본에는 남음).
- Keycloak 사용자, 세션, client secret과 DB 역할 비밀번호도 그 시각으로 돌아갑니다. 그 뒤에 만든 사용자는
  없어지고 지운 사용자는 되살아나며, 그 뒤에 바꾼 client secret은 앱의 값과 다시 맞춰야 합니다.
- **DB만 과거로 돌아갑니다.** Gitea 저장소(`devtools`의 PVC)와 Harbor blob은 현재 상태 그대로라 DB보다
  새롭습니다. 목표 시각 뒤에 만든 저장소와 이미지는 파일만 있고 DB 기록이 없으며, 그 뒤에 지운 것은 DB
  기록만 있을 수 있습니다. 필요하면 Gitea는 [Gitea 백업 복원](../runbooks/gitea-backup.md#5-복원)(`created_utc` 근접 시점)으로
  볼륨을 맞추거나 다시 push하고(볼륨까지 복원할 때는 **Step 10에서 `gitea`를 `--replicas=1`로 올리지 말고**
  [5.3절](../runbooks/gitea-backup.md#53-pvc-파일-복원-및-확인)에서 볼륨 복원 후 기동), 정합성을 확인하기 전에는 Harbor GC를 실행하지 마세요.

### 이전 아카이브 정리 (#1130)

별도 런북: [CNPG 이전 아카이브 정리](../runbooks/cnpg-archive-cleanup.md).

### PgBouncer 재시작

연결 풀링 문제 발생 시:

```bash
kubectl rollout restart deployment \
  -n database -l cnpg.io/poolerName=narwhal-db-pooler-rw

kubectl wait --for=condition=Available deployment/narwhal-db-pooler-rw \
  -n database --timeout=60s
```

### 검증

```bash
# DB 연결 테스트 (임시 pod)
kubectl run -it --rm pg-test \
  --image=ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie \
  --restart=Never \
  --namespace=database \
  -- psql -h narwhal-db-rw.database.svc.cluster.local \
     -U keycloak -d keycloak -c "\l"

# PgBouncer 경유 테스트
kubectl run -it --rm pg-test \
  --image=ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie \
  --restart=Never \
  --namespace=database \
  -- psql -h narwhal-db-pooler-rw.database.svc.cluster.local \
     -U keycloak -d keycloak -c "SELECT 1;"
```

---

## 6. Velero 전체 클러스터 복원

Velero는 SeaweedFS S3(`http://seaweedfs-s3.storage.svc.cluster.local:8333`)에 백업을 저장합니다.

### 전제조건

- 새 클러스터 Phase 1 완료 (kubeadm init, CNI, addons까지)
- Velero 설치 완료
- SeaweedFS(또는 외부 S3) 접근 가능

> **경고: Velero는 모든 PVC를 보호하지 않습니다 (v1.3.0).** NFS `root_squash` 환경에서는 Velero 데이터
> 무버(root)가 owner-only 볼륨을 읽지 못해, 다섯 개 볼륨을 `backup.velero.io/backup-volumes-excludes`로
> fs-backup에서 제외했습니다: OpenBao `data`, CNPG `pgdata`, Gitea `data`, Harbor jobservice `job-logs`,
> SeaweedFS master `data-storage`. 따라서 이 절의 Velero 복원으로는 이 볼륨들의 **데이터가 복원되지 않습니다**.
> PostgreSQL은 CNPG Barman 복원(위 시나리오 4), OpenBao는 암호화 스냅샷 복구(12절의 "Velero에서 OpenBao
> 데이터 복원" 참고, 기본 비활성), Gitea는 일일 암호화 백업 `s3://gitea-backup` 복구([Gitea 백업 런북](../runbooks/gitea-backup.md#5-복원), 격리 환경에서만 시험),
> Harbor `job-logs`·SeaweedFS master는 별도 백업이 없습니다.
> 자세한 내용은 `docs/common/storage-protection-policy.md`를 참고하세요.
>
> 네 정기 스케줄은 `storage/velero-volume-policy`로 모든 `emptyDir` 데이터도 제외합니다(#422).
> 복원한 파드는 빈 scratch로 시작합니다. `apisix-etcd`도 빈 상태로 시작하므로(원래 emptyDir라 재시작 때와 같음)
> ingress controller의 APISIX CRD 재동기화는 빈 prefix에서 멈출 수 있어 복구를 보장하지 않습니다.
> 이 경우 `docs/common/apisix-etcd-recovery.md`를 따르세요.
> PVC의 기본 fs-backup과 위 볼륨 제외 어노테이션은 유지됩니다.

### 백업 목록 확인

> **경고 (#1130):** Velero 백업에는 DB 데이터(`pgdata`)가 없습니다. `database` 네임스페이스의 `Cluster`
> 객체가 복원되면 빈 DB가 만들어질 수 있으므로, DB는 5절 시나리오 3으로 복구하세요(Velero 복원과의
> 조합은 시험하지 않음).

```bash
# 현재 사용 가능한 백업 목록
kubectl exec -n storage deployment/velero -- /velero backup get

# 백업 상세 정보 (포함된 네임스페이스, 완료 시각)
kubectl exec -n storage deployment/velero -- \
  /velero backup describe velero-daily-full-<타임스탬프> --details
```

### 전체 클러스터 복원 절차

#### Step 1: 최신 백업 확인

```bash
# 전체 백업만 고른다: 가장 최근 백업은 storage 네임스페이스만 담은 daily-openbao일 수 있다
LATEST_BACKUP=$(kubectl exec -n storage deployment/velero -- /velero backup get -o json | jq -r '
  [.items[] | select(.status.phase=="Completed"
    and .metadata.labels["velero.io/schedule-name"]=="velero-daily-full")]
  | sort_by(.status.completionTimestamp) | last | .metadata.name // empty')
echo "최신 백업: ${LATEST_BACKUP:?완료된 velero-daily-full 백업이 없음. 진행하지 말 것}"
```

#### Step 2: 복원 실행

> 복원 명령은 2026-12-28에 `-o yaml`로 구문만 확인했습니다. 전체 클러스터 복원과 `restore describe`·`restore logs`는 시험하지 않았습니다.

```bash
# 전체 클러스터 복원
kubectl exec -n storage deployment/velero -- \
  /velero restore create full-restore-$(date +%Y%m%d) \
  --from-backup ${LATEST_BACKUP} \
  --include-namespaces '*' \
  --exclude-namespaces kube-system,storage,monitoring

# 복원 진행 모니터링
kubectl exec -n storage deployment/velero -- \
  /velero restore describe full-restore-$(date +%Y%m%d) --details
```

#### Step 3: 복원 상태 확인

```bash
# 복원 완료 대기
kubectl exec -n storage deployment/velero -- \
  /velero restore get

# 복원 로그 확인 (오류 메시지 검색)
kubectl exec -n storage deployment/velero -- \
  /velero restore logs full-restore-$(date +%Y%m%d) | grep -i error | head -20
```

#### Step 4: 네임스페이스별 리소스 확인

```bash
# 주요 네임스페이스 리소스 복원 확인
for ns in iam devtools monitoring; do
  echo "=== ${ns} ==="
  kubectl get pods -n ${ns} | head -10
done

# PVC 복원 확인
kubectl get pvc -A | grep -v Bound
```

#### Step 5: Phase 2 스크립트로 미복원 컴포넌트 재설치

Velero 복원 후에도 일부 컴포넌트(cert-manager webhook, APISIX 등)가 누락될 수 있습니다.

```bash
# cert-manager, APISIX, MetalLB 재확인
vagrant ssh master-1 -c "kubectl get pods -n platform-system"

# 문제 있는 컴포넌트 재설치 (전체 Phase 2 재실행)
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/06-phase2-start.sh"
```

#### Step 6: DNS/라우팅 확인

```bash
# MetalLB LB IP 확인
kubectl get svc -n platform-system apisix-gateway -o jsonpath='{.status.loadBalancer.ingress[0].ip}'
# 결과: 192.168.56.200 이어야 함

# ApisixRoute 정상화 확인
kubectl get apisixroute -A

# DNS 해석 테스트
dig @192.168.56.10 grafana.local.narwhal.internal +short
# 결과: 192.168.56.200 이어야 함
```

### 개별 네임스페이스 복원

특정 앱만 복원할 경우:

> **경고:** Gitea `data` 볼륨은 Velero fs-backup에서 제외되어 아래 Velero Gitea 복원으로는 저장소 데이터가
> 돌아오지 않습니다. 저장소와 `app.ini` 데이터는 `s3://gitea-backup` 일일 암호화 백업에서 복원하고([런북](../runbooks/gitea-backup.md#5-복원), 격리 환경에서만 시험),
> GitOps 소스는 로컬 저장소에서 `scripts/gitops/push-to-gitea.sh`로도 다시 푸시할 수 있습니다. Harbor 복원도 `job-logs` 볼륨은 포함하지 않습니다.

```bash
# Gitea만 복원 (예시)
kubectl exec -n storage deployment/velero -- \
  /velero restore create restore-gitea-$(date +%Y%m%d) \
  --from-backup velero-daily-gitea-<타임스탬프> \
  --include-namespaces devtools \
  --selector 'app.kubernetes.io/name=gitea'

# Harbor만 복원 (예시)
kubectl exec -n storage deployment/velero -- \
  /velero restore create restore-harbor-$(date +%Y%m%d) \
  --from-backup velero-daily-harbor-<타임스탬프> \
  --include-namespaces devtools \
  --selector 'app.kubernetes.io/name=harbor'
```

### 검증

```bash
# 전체 클러스터 검증
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-cluster.sh"

# SSO 통합 테스트
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/test-sso.sh"
```

---

## 7. 인증서 만료 대응

cert-manager가 self-signed CA 기반 wildcard 인증서(`*.local.narwhal.internal`)를 자동 관리합니다.

### 인증서 상태 진단

```bash
# 전체 인증서 목록 및 만료일 확인
kubectl get certificates -A
kubectl get certificates -A -o json | \
  jq -r '.items[] | "\(.metadata.namespace)/\(.metadata.name): \(.status.notAfter)"'

# cert-manager Pod 상태 확인 (platform-system)
kubectl get pods -n platform-system -l app.kubernetes.io/instance=cert-manager

# Certificate 이벤트 확인
kubectl describe certificate narwhal-wildcard-tls -n platform-system | grep -A 10 Events
```

### 시나리오 1: cert-manager 자동 갱신 실패

```bash
# CertificateRequest 상태 확인
kubectl get certificaterequests -n platform-system

# 갱신 실패한 Certificate 강제 갱신
# TLS Secret 삭제 → cert-manager가 자동 재발급
kubectl delete secret narwhal-wildcard-tls -n platform-system

# 갱신 진행 확인 (약 30초 이내)
kubectl get certificate narwhal-wildcard-tls -n platform-system -w
```

### 시나리오 2: CA 인증서 만료

```bash
# CA 인증서 만료일 확인 (devtools 또는 08-6이 배포한 네임스페이스)
kubectl get secret narwhal-ca-cert -n devtools \
  -o jsonpath='{.data.ca\.crt}' | base64 -d | \
  openssl x509 -noout -dates

# CA가 만료된 경우: ClusterIssuer/CA 재생성 (ArgoCD가 자동 재적용)
kubectl delete clusterissuer narwhal-ca-issuer
# cert-manager ArgoCD app sync
kubectl annotate application cert-manager \
  -n devtools argocd.argoproj.io/refresh=normal
```

### 시나리오 3: OIDC 인증서 관련 API 서버 장애

API 서버가 `--oidc-ca-file`로 Keycloak 인증서 검증 실패 시:

```bash
# API 서버 로그 확인
vagrant ssh master-1 -c "sudo journalctl -u kubelet -n 50 | grep oidc"
kubectl logs -n kube-system kube-apiserver-master-1 --tail=50 | grep oidc

# Keycloak 인증서 재추출
vagrant ssh master-1 -c "openssl s_client -connect keycloak.local.narwhal.internal:443 \
  -servername keycloak.local.narwhal.internal </dev/null 2>/dev/null | \
  openssl x509 -outform PEM > /etc/kubernetes/pki/oidc-ca.crt"

# API 서버 자동 재시작 (manifest 수정 시)
vagrant ssh master-1 -c "sudo touch /etc/kubernetes/manifests/kube-apiserver.yaml"
```

### 앱 네임스페이스 CA cert 배포 확인

08-6-tls-routes.sh는 각 앱 네임스페이스에 CA cert를 복사합니다:

```bash
# CA cert Secret이 없는 네임스페이스 확인
for ns in devtools iam monitoring storage security-system; do
  echo -n "${ns}: "
  kubectl get secret narwhal-ca-cert -n ${ns} 2>/dev/null && echo "OK" || echo "MISSING"
done

# 누락된 네임스페이스에 수동 복사 (08-6-tls-routes.sh 재실행 또는 수동 복사)
kubectl get secret narwhal-ca-cert -n devtools -o yaml | \
  sed 's/namespace: devtools/namespace: <target-ns>/' | \
  kubectl apply -f -
```

### 검증

```bash
# 인증서 Ready 상태 확인
kubectl get certificates -A | grep -v True

# HTTPS 접근 테스트
curl -k https://grafana.local.narwhal.internal/api/health
curl -k https://keycloak.local.narwhal.internal/health/ready
```

---

## 8. Keycloak SSO 장애

### 증상

- 모든 앱(Grafana, Harbor, Gitea, ArgoCD, Headlamp 등) 로그인 불가
- OAuth2-Proxy 502/503 응답
- 브라우저에서 `ERR_CONNECTION_REFUSED` 또는 OIDC 에러

### 상태 진단

```bash
# Keycloak Pod 상태
kubectl get pods -n iam -l app=keycloak

# Keycloak 이벤트
kubectl get events -n iam --sort-by='.lastTimestamp' | tail -20

# Keycloak 로그
kubectl logs -n iam -l app=keycloak --tail=100 | grep -i "error\|warn\|fatal"

# OAuth2-Proxy 상태
kubectl get pods -n devtools -l app.kubernetes.io/name=oauth2-proxy
kubectl logs -n devtools -l app.kubernetes.io/name=oauth2-proxy --tail=50

# DB 연결 확인
kubectl get cluster narwhal-db -n database
kubectl get pods -n database -l cnpg.io/cluster=narwhal-db
```

### 복구 절차

#### Step 1: Keycloak Pod 재시작

```bash
kubectl rollout restart deployment keycloak-operator -n iam
# Operator가 Keycloak CR을 재조정

# 또는 Keycloak StatefulSet/Deployment 직접 재시작
kubectl get deployment,statefulset -n iam
kubectl rollout restart statefulset keycloak -n iam
```

#### Step 2: DB 연결 확인

```bash
# CNPG 클러스터 상태
kubectl get cluster narwhal-db -n database

# Keycloak DB Secret 확인
kubectl get secret narwhal-db-credentials -n database -o jsonpath='{.data.password}' | base64 -d

# ExternalName Service 확인
kubectl get svc keycloak-db-rw -n iam
```

#### Step 3: OIDC 엔드포인트 접근 테스트

```bash
# Keycloak HTTPS 엔드포인트 테스트
kubectl run -it --rm curl-test \
  --image=curlimages/curl:latest \
  --restart=Never \
  -- curl -k https://keycloak.local.narwhal.internal/realms/narwhal/.well-known/openid-configuration

# 내부 서비스 경유 테스트
kubectl run -it --rm curl-test \
  --image=curlimages/curl:latest \
  --restart=Never \
  -- curl http://keycloak-service.iam.svc.cluster.local:8080/realms/narwhal/.well-known/openid-configuration
```

#### Step 4: OAuth2-Proxy 재시작

```bash
kubectl rollout restart deployment oauth2-proxy -n devtools
kubectl wait --for=condition=Available deployment/oauth2-proxy -n devtools --timeout=60s
```

#### Step 5: Keycloak 재설정 (최후 수단)

Realm 설정이 손상된 경우:

```bash
# Keycloak 재설치 (기존 DB 유지) - 4단계 순차 실행
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-1-keycloak-operator.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-2-keycloak-realm.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-3-keycloak-clients.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-4-keycloak-apiserver.sh"
```

### 중요 설정 검증

```bash
# SSO 통합 테스트 전체 실행
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/test-sso.sh"

# OIDC 로그인 테스트 (호스트에서, 브라우저 로그인) — ROPC는 꺼져 있다
kubectl oidc-login get-token \
  --oidc-issuer-url=https://keycloak.local.narwhal.internal/realms/narwhal \
  --oidc-client-id=kubernetes | jq -r '.status.token' | head -c 20; echo
```

계정·그룹 상태 확인은 [SSO 계정 확인 가이드](../common/sso-accounts.md#3-계정과-그룹-상태-확인-kcadm).

### 알려진 문제: Istio Ambient Mesh Cookie 손상

SSO 콜백 후 `http: named cookie not present` 에러가 발생하면:

```bash
# SSO 웹 서버 Pod에 ambient opt-out 레이블 확인
kubectl get pods -n devtools -l 'app.kubernetes.io/name in (argocd-server,grafana,harbor-core)' \
  -o jsonpath='{range .items[*]}{.metadata.name}: {.metadata.labels.istio\.io/dataplane-mode}{"\n"}{end}'

# 레이블이 없으면 추가 (ArgoCD 관리 리소스의 경우 GitOps values 수정 필요)
kubectl label pod <pod-name> -n <namespace> istio.io/dataplane-mode=none
```

---

## 9. ArgoCD GitOps 장애

### 증상

- ArgoCD UI 접근 불가
- Application이 `OutOfSync` 또는 `Degraded` 상태 고착
- Gitea 리포지토리 접근 실패

### 상태 진단

```bash
# ArgoCD Pod 상태
kubectl get pods -n devtools -l app.kubernetes.io/part-of=argocd

# Application 상태
kubectl get applications -n devtools

# ArgoCD 서버 로그
kubectl logs -n devtools deployment/argocd-server --tail=50

# repo-server 로그 (Git 접근 문제 확인)
kubectl logs -n devtools deployment/argocd-repo-server --tail=50
```

### 복구 절차

#### Step 1: ArgoCD Pod 재시작

```bash
kubectl rollout restart deployment \
  argocd-server argocd-repo-server argocd-application-controller \
  -n devtools

kubectl wait --for=condition=Available deployment/argocd-server \
  -n devtools --timeout=120s
```

#### Step 2: Gitea 연결 확인

```bash
# Gitea 서비스 확인
kubectl get pods -n devtools -l app=gitea

# ArgoCD → Gitea 연결 테스트
# narwhal-gitops 저장소는 비공개이므로 익명 요청은 401/404를 반환합니다(서비스 도달 확인용).
# 인증 상태는 ArgoCD 저장소 Secret의 읽기 전용 계정으로 확인합니다.
kubectl exec -n devtools deployment/argocd-repo-server -- \
  curl -s -o /dev/null -w '%{http_code}\n' \
  'http://gitea-http.devtools.svc.cluster.local:3000/gitea-admin/narwhal-gitops.git/info/refs?service=git-upload-pack'
```

#### Step 3: Application 강제 동기화

```bash
# 특정 앱 강제 동기화
kubectl patch application harbor \
  -n devtools \
  --type merge \
  -p '{"operation":{"initiatedBy":{"username":"admin"},"sync":{"revision":"HEAD","force":true}}}'

# 전체 앱 동기화 (argocd CLI 사용)
vagrant ssh master-1 -c "argocd app sync --all --server argocd.local.narwhal.internal"
```

#### Step 4: App-of-Apps 재bootstrap

```bash
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/14-gitops-bootstrap.sh"
```

#### Step 5: 알려진 정상 릴리스로 롤백 (issue #52, D4-A)

App-of-Apps 재bootstrap으로도 복구되지 않거나, 최근 발행된 커밋 자체가 원인으로
의심되는 경우 마지막으로 태깅된 릴리스로 롤백합니다. 자세한 사용법은
[`operations.md` §릴리스 태깅 & 롤백](operations.md#릴리스-태깅--롤백-issue-52-d4-a)
참고 — `main`을 되돌려 쓰는 게 아니라 태그의 tree를 재현하는 새 forward commit이라
branch protection/selfHeal과 충돌하지 않습니다:

```bash
scripts/gitops/push-to-gitea.sh --rollback <마지막으로 알려진 정상 태그, 예: v1.2.3>
```

### ClusterRoleBinding namespace 불일치 수정

ArgoCD를 `devtools` 네임스페이스에 설치 시 발생할 수 있는 권한 문제:

```bash
# Subject namespace 확인
kubectl get clusterrolebinding argocd-application-controller \
  -o jsonpath='{.subjects[0].namespace}'

# devtools로 수정
for crb in argocd-application-controller argocd-applicationset-controller argocd-server; do
  kubectl patch clusterrolebinding ${crb} \
    --type json \
    -p '[{"op":"replace","path":"/subjects/0/namespace","value":"devtools"}]'
done
```

---

## 10. NFS 스토리지 장애

NFS는 master-1 전용으로 `/srv/nfs/k8s`를 제공합니다.

### 증상

```bash
# PVC가 Pending 상태
kubectl get pvc -A | grep Pending

# Pod가 ContainerCreating 고착
kubectl get pods -A | grep ContainerCreating
kubectl describe pod <pod-name> -n <namespace> | grep -A 5 "Warning"
# "Unable to attach or mount volumes: ...NFS..." 에러
```

### 복구 절차

#### Step 1: NFS 서버 상태 확인

```bash
# NFS 서비스 상태
vagrant ssh master-1 -c "sudo systemctl status nfs-kernel-server"
vagrant ssh master-1 -c "sudo exportfs -v"

# NFS 공유 디렉토리 확인
vagrant ssh master-1 -c "ls -la /srv/nfs/k8s/"
vagrant ssh master-1 -c "df -h /srv/nfs/k8s"
```

#### Step 2: NFS 서비스 재시작

```bash
vagrant ssh master-1 -c "sudo systemctl restart nfs-kernel-server"
vagrant ssh master-1 -c "sudo exportfs -ra"

# worker 노드에서 NFS 마운트 테스트
vagrant ssh worker-1 -c "sudo mount -t nfs 192.168.56.10:/srv/nfs/k8s /tmp/nfs-test && \
  ls /tmp/nfs-test && sudo umount /tmp/nfs-test"
```

#### Step 3: csi-driver-nfs 재시작

```bash
kubectl rollout restart daemonset csi-nfs-node -n kube-system
kubectl rollout restart deployment csi-nfs-controller -n kube-system

# CSI 드라이버 Pod 상태 확인
kubectl get pods -n kube-system -l app=csi-nfs-node
```

#### Step 4: PVC 재생성 필요 시

```bash
# 문제 PVC의 PV 확인
kubectl get pv | grep <pvc-name>

# PVC 삭제 후 재생성 (데이터 손실 주의!)
# 경고: OpenBao data, CNPG pgdata, Gitea data, Harbor job-logs, SeaweedFS master data-storage는 Velero 백업이
# 없어(제외됨) PVC를 삭제하면 복구할 수 없습니다. 이 PVC들은 삭제하지 말고 위 절의 전용 복구 경로를 따르세요.
kubectl delete pvc <pvc-name> -n <namespace>
# ArgoCD가 자동으로 PVC를 재생성하거나 앱 Helm values에서 재생성
```

#### Step 5: 디스크 공간 부족 시

```bash
# NFS 서버 디스크 사용량
vagrant ssh master-1 -c "df -h /srv/nfs/k8s"
vagrant ssh master-1 -c "du -sh /srv/nfs/k8s/*/ | sort -rh | head -10"

# 필요 없는 Velero 백업 정리 (Velero가 정상일 경우; 만료(TTL)된 백업은 Velero가 스스로 지운다)
kubectl exec -n storage deployment/velero -- /velero backup get
kubectl exec -n storage deployment/velero -- /velero backup delete <backup-name> --confirm

# 직접 정리 (주의: 사용 중인 PVC 삭제 금지)
vagrant ssh master-1 -c "sudo ls /srv/nfs/k8s/"
```

### 검증

```bash
# PVC 전체 Bound 확인
kubectl get pvc -A | grep -v Bound

# NFS PV 상태 확인
kubectl get pv | grep nfs
```

### NFS 장애 뒤 점검

NFS 쓰기 실패나 지연이 발생한 뒤 SeaweedFS filer(`nfs-csi` 볼륨 위의 LevelDB)를 점검할 때 따른다.

- **정상처럼 보이는 filer는 증거가 아니다.** `seaweedfs-filer`는 메모리에 캐시된 엔트리로 응답할 수 있으므로, Pod가 Running이거나 당장 S3/filer 조회가 되더라도 메타데이터가 디스크에 온전히 기록됐다는 뜻이 아니다(2026-12-27 장애에서 11시간 동안 정상처럼 보이다 재시작 후 유실이 드러남).
- **계획된 filer 재시작 전 `fs.meta.save` 및 비교:** 재시작 전에 먼저 `weed shell`로 메타데이터를 백업해 둔 뒤 의도적으로 filer Pod를 삭제해 재시작하고(`rollout restart`의 PodTemplate 어노테이션은 Argo CD `selfHeal`이 되돌릴 수 있으므로 `delete pod` 후 Pod UID 변경을 확인한다), 재시작 후 버킷과 엔트리를 이전 상태와 비교한다.

  ```bash
  umask 077  # 버킷 전체의 파일 목록이 들어 있다
  kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.meta.save -o /tmp/filer.meta /' | weed shell"
  # /tmp는 Pod와 함께 사라지므로 재시작 전에 반드시 밖으로 복사하고 두 해시가 같은지 확인한다
  kubectl exec -n storage seaweedfs-filer-0 -- cat /tmp/filer.meta > "filer-$(date +%Y%m%dT%H%M).meta"
  kubectl exec -n storage seaweedfs-filer-0 -- sha256sum /tmp/filer.meta && shasum -a 256 filer-*.meta
  # 재시작 전 상태 기록
  kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.tree /buckets' | weed shell" | tail -1
  kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.list' | weed shell"
  # Pod 삭제로 재기동 및 UID 변경·rollout 완료 확인
  OLD_UID=$(kubectl get pod seaweedfs-filer-0 -n storage -o jsonpath='{.metadata.uid}')
  kubectl -n storage delete pod seaweedfs-filer-0
  kubectl -n storage wait --for=create pod/seaweedfs-filer-0 --timeout=60s
  kubectl -n storage rollout status statefulset/seaweedfs-filer --timeout=180s
  NEW_UID=$(kubectl get pod seaweedfs-filer-0 -n storage -o jsonpath='{.metadata.uid}')
  test "${OLD_UID}" != "${NEW_UID}"
  # 재시작 후 상태 비교
  kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 'fs.tree /buckets' | weed shell" | tail -1
  kubectl exec -n storage seaweedfs-filer-0 -- sh -c "echo 's3.bucket.list' | weed shell"
  ```

  2026-12-28에 내보내기와 복사만 확인했다(21MB, 버킷 항목 35,773개 전부 포함, filer 변경 이력 `/topics`는 제외됨).
  재시작과 `fs.meta.load`로 되돌리는 절차는 시험하지 않았다.

- **LevelDB `LOG`의 `journal@drop` 확인:** filer 데이터 디렉터리의 LevelDB `LOG`에서 `journal@drop` 줄이 기록됐는지 확인한다. (추정: 2026-12-27 사례에서 NFS 쓰기 거부·지연이 LevelDB 저널에 빈 구멍을 남겨 재시작 시 `journal@drop`이 발생하고 해당 구간의 메타데이터가 빠진 것은 시각 일치에서 **추정(inferred)**한 원인이며, 재현 실험으로 증명하지는 않았다.)
- **복원 검증 전 삭제 옵션 `volume.fsck` 금지:** `volume.fsck`가 고아 청크를 보고하더라도, Velero/kopia 복원 시험으로 필요한 데이터가 안전하게 복원되는지 확인하기 전에는 **삭제 옵션과 함께 `volume.fsck`를 실행하지 않는다.**
- **청크가 지워진 Tempo 블록 격리:** 청크가 삭제되고 `meta.json` 등만 남은 Tempo 블록이 있으면 기동 시 S3 재시도로 liveness probe에 걸려 재시작 루프가 날 수 있다. 버킷의 **모든 최상위 디렉터리는 Tempo가 tenant로 읽으므로**, 격리할 때는 최상위가 아니라 **두 단계 이상 깊은 경로**(예: `tempo/stale-YYYYMMDD/blocks`)로 옮긴다.

---

## 11. Istio Ambient Mesh 장애

### 증상

- 서비스 간 통신 불가 (mTLS 핸드셰이크 실패)
- Pod가 CrashLoopBackOff (kubelet probe 차단)
- SSO 쿠키 손상 (`http: named cookie not present`)

### 상태 진단

```bash
# Istio 컴포넌트 상태
kubectl get pods -n istio-system

# ztunnel 로그 (mTLS 문제 확인)
kubectl logs -n istio-system -l app=ztunnel --tail=50 | grep -i "error\|warn"

# Ambient 네임스페이스 확인
kubectl get ns -L istio.io/dataplane-mode

# PeerAuthentication 정책 확인
kubectl get peerauthentication -A
```

### 복구 절차

#### Step 1: ztunnel DaemonSet 재시작

```bash
kubectl rollout restart daemonset ztunnel -n istio-system
kubectl wait --for=condition=Ready pod -l app=ztunnel -n istio-system --timeout=120s
```

#### Step 2: istiod 재시작

```bash
kubectl rollout restart deployment istiod -n istio-system
kubectl wait --for=condition=Available deployment/istiod -n istio-system --timeout=120s
```

#### Step 3: CrashLoopBackOff Pod 진단 (probe 차단)

```bash
# 영향 받는 Pod 확인
kubectl get pods -A | grep CrashLoopBackOff

# Pod의 ambient opt-out 레이블 확인
kubectl get pod <pod-name> -n <namespace> -o jsonpath='{.metadata.labels.istio\.io/dataplane-mode}'
# SSO 웹 서버는 "none"이어야 함

# opt-out 레이블 추가 (임시 조치)
kubectl label pod <pod-name> -n <namespace> istio.io/dataplane-mode=none
```

#### Step 4: Cilium + Istio 공존 설정 확인

```bash
# Cilium ConfigMap 확인 (cni.exclusive=false, socketLB.hostNamespaceOnly=true)
kubectl get cm cilium-config -n kube-system -o yaml | \
  grep -E "cni-exclusive|socket-lb-host-ns-only"

# 값이 없거나 잘못된 경우
kubectl patch cm cilium-config -n kube-system \
  --type merge \
  -p '{"data":{"cni-exclusive":"false","socket-lb-host-ns-only":"true"}}'

# Cilium DaemonSet 재시작
kubectl rollout restart daemonset cilium -n kube-system
```

#### Step 5: NetworkPolicy HBONE 포트 (15008) 누락

```bash
# Ambient 네임스페이스의 NetworkPolicy에 15008 포트 누락 여부 확인
kubectl get networkpolicy -n devtools -o yaml | grep -A 5 "port: 15008"

# 누락 시 별도 NetworkPolicy 생성 (예: devtools 네임스페이스)
cat <<EOF | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-hbone
  namespace: devtools
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - ports:
        - port: 15008
          protocol: TCP
EOF
```

---

## 12. OpenBao 장애 및 Unseal

OpenBao는 VM 재시작 시마다 sealed 상태로 기동됩니다.

### 증상

```bash
# OpenBao Pod가 Running이지만 시크릿 접근 불가
kubectl get pods -n storage -l app.kubernetes.io/name=openbao

# Sealed 상태 확인
kubectl exec -n storage openbao-0 -- bao status -tls-skip-verify
# Sealed: true  ← unseal 필요
```

### 복구 절차

#### Unseal 실행

```bash
# Unseal Key는 최초 초기화 시 안전하게 보관해야 함
vagrant ssh master-1

# Sealed 상태 확인
kubectl exec -n storage openbao-0 -- bao status -tls-skip-verify

# Unseal 실행 (저장해 둔 Unseal Key 를 프롬프트에 입력. 인자로 주면 ps 와 셸 history 에 남는다, #1142)
kubectl exec -it -n storage openbao-0 -- bao operator unseal -tls-skip-verify

# 상태 확인
kubectl exec -n storage openbao-0 -- bao status -tls-skip-verify
# Sealed: false 확인
```

### OpenBao 재초기화 (키·데이터 손실)

재초기화는 **마지막 수단**입니다. 먼저 어느 경우인지 정합니다.

| 상태 (`bao status`) | 할 일 |
|---|---|
| `Initialized true / Sealed false` | 정상입니다. **재초기화하지 않습니다** |
| `Sealed true`, `openbao-init`(또는 오프라인 사본)의 키가 맞음 | 위의 Unseal만 합니다 |
| 데이터는 잃었고 원본 unseal 키·root 토큰, 스냅샷 개인키, 복호화되는 스냅샷이 모두 있음 | `gate`~`save` 뒤 [스냅샷 복원](#스냅샷이-있으면-save-뒤-첫-번째-선택) (첫 번째 선택) |
| unseal 키를 어디에서도 못 찾음(스냅샷도 그 키가 있어야 함), 또는 데이터를 잃었고 스냅샷이 없음 | `gate`부터 `cleanup`까지 |

**잃는 것.** KV `secret/`의 모든 값(설치 스크립트는 넣지 않으므로 사용자·앱이 넣은 값. 포털은 목록만 읽습니다), 정책,
auth `kubernetes`·`oidc`, identity 그룹, 모든 토큰, 직접 추가한 engine(PKI 등). 저장소가 만드는 것은 `configure`가 다시 만듭니다.

절차는 `scripts/ops/openbao-reinit.sh`이며 명령 하나가 한 단계입니다. `중단`이 나오면(종료 코드 1) 다음으로 가지 않습니다.
옛 데이터, 옛 `openbao-init`, 옛 스냅샷은 옆에 남깁니다. **PVC를 지우지 말고, `08-4-storage.sh`를 다시 실행하지 마세요.**
이 절차는 Argo CD controller를 다시 켜므로 [시나리오 3](#시나리오-3-전체-클러스터-장애)의 DB 복구와 동시에 하지 마세요.

#### 스크립트 준비

첫 번째 control-plane 노드(NFS 서버이기도 함)에서 실행합니다. 노드의 `/home/vagrant/scripts`는 설치 때의 사본일 수
있으므로, 워크스테이션에서 쓰려는 버전(릴리스 태그나 `main`)을 체크아웃해 올리고 checksum을 비교합니다.

| | Vagrant | Kakao |
|---|---|---|
| 올리기 | `vagrant upload scripts/ops/openbao-reinit.sh /home/vagrant/openbao-reinit.sh master-1` | `scp scripts/ops/openbao-reinit.sh narwhal-master-1:` |
| 실행 사용자 | `vagrant ssh master-1` (`vagrant`) | `ssh narwhal-master-1`(`ubuntu`) 뒤 `sudo -i` (root) |
| 스크립트 경로 (`R`) | `/home/vagrant/openbao-reinit.sh` | `/home/ubuntu/openbao-reinit.sh` |

```bash
shasum -a 256 scripts/ops/openbao-reinit.sh
```

노드에서 `R`을 위 표의 경로로 정하고 버전을 봅니다(Kakao는 `/home/ubuntu/openbao-reinit.sh`).

```bash
R=/home/vagrant/openbao-reinit.sh
bash "$R" --version
```

버전 줄의 `sha256`이 워크스테이션의 값과 같아야 합니다.

- 작업 폴더는 모든 사용자에게 같은 `/home/vagrant/narwhal-bao-reinit`입니다(`NARWHAL_BAO_WORKDIR`로 바꿈). 다른 사용자가
  만든 것이면 소유자를 알려 주고 중단합니다. 시작한 사용자로 끝까지 진행합니다.
- `KUBECONFIG`가 없으면 설치 스크립트와 같은 `/home/vagrant/.kube/config-local`을 씁니다. Kakao의 `ubuntu`는 이 파일을
  읽지 못하므로 `sudo -i`가 필요합니다. 첫 줄에 쓰는 kubeconfig가 출력됩니다.
- 한 번에 한 명령만 실행됩니다(`flock`). `status`는 lock 없이 실행되지만, 다른 명령처럼 다른 사용자의 작업 폴더면 거부합니다. 잠겨 있다고 나오면 `sudo fuser -v /home/vagrant`에서
  ACCESS 열에 `f`가 있는 `bash`, `kubectl`이 잡고 있는 프로세스입니다.
- `configure`는 노드의 `/home/vagrant/scripts/cluster/`에 있는 `11-3`, `13-2`를 실행합니다(`config-local`과
  `lib.sh`를 읽고 `/home/vagrant/.narwhal`에 씁니다).
- **시험한 범위:** 단일 노드 kind 클러스터에서 실제 OpenBao와 NFS CSI로 실행했습니다. Keycloak과 Argo CD는 대역이었고 SSO
  토큰 대신 `cluster-admin` 토큰을 썼습니다. 첫 시험 뒤에 바꾼 동작(남은 `x.snap` 처리, `save`의 다음 단계 안내, 공간 확인,
  `old-key` 뒤의 `undo` 안내, 빈 root 토큰)은 두 번째 시험(2026-12-24, `9d628c10`, 실제 OpenBao 2.7.3과 NFS)에서 통과했습니다.
  Kakao, 실제 SSH 끊김, SSO 로그인, 여러 노드는 시험하지 않았고, symlink, 중간에 끊긴 입력, mount가 안 된 경로도 시험하지
  않았습니다.

#### 명령

모든 명령에 `--dry-run`을 붙이면 아무것도 바꾸지 않고, 확인할 것만 확인한 뒤 실행할 것을 보여 줍니다.

| 상황 | 명령 (새 셸마다 `R`을 다시 정함) |
|---|---|
| 지금 어디인지, 다음이 무엇인지 (셸이 끊겼을 때 먼저) | `bash $R status` |
| 1. 관문. 아무것도 지우지 않음. `openbao-init`의 키가 있으면 unseal을 한 번 해 보고, 열리면 중단 | `bash $R gate` |
| 1'. 로그로 데이터 손상이 확실할 때만(예: `failed to open bolt file`) | `bash $R gate --data-is-corrupt`, 2도 `stop --data-is-corrupt` |
| 2. **먼저 [복호화 시험](#스냅샷이-있으면-save-뒤-첫-번째-선택)(스냅샷이 있으면).** `gate` 뒤 30분 안에. 남은 공간을 먼저 확인(작업 폴더 50 MB 여유분, NFS는 여기에 스냅샷 사본 크기를 더한 만큼 없으면 중단. 지금 데이터 디렉터리 크기만큼의 여유가 없거나 크기를 읽지 못하면 경고만 함: 스냅샷 복원에는 그만큼 더 필요할 수 있음). Argo CD controller(모든 동기화가 멈춤), 자동 unseal·스냅샷 CronJob, OpenBao 정지. 관문을 다시 검사 | `bash $R stop` |
| 3. **먼저 `nfs-quota-agent`의 자동 정리(`cleanup-dry-run=false`)와 웹 UI의 고아 삭제를 끔.** 옛 `openbao-init`·스냅샷 사본, 옛 데이터 디렉터리 이동 | `bash $R set-aside` |
| 4. 새로 초기화. 키와 토큰은 `/home/vagrant/narwhal-bao-reinit`(700)의 600 파일에만. `bao`가 도는 동안(보통 60초 안) Ctrl-C는 효과가 없음 | `bash $R init` |
| 5. unseal, `openbao-init` 저장·확인, 정지한 것 재개 | `bash $R save` |
| 원본 값이 오프라인 사본에만 있을 때 (`set-aside` 뒤, `restore` 전) | `bash $R old-key` |
| 스냅샷이 있으면 (아래) | `bash $R restore`, `bash $R finish-restore` |
| 6. OIDC auth, 정책, `secret/` KV, kubernetes auth 다시 만들기 | `bash $R configure` |
| 7. 파드 재기동, 자동 unseal, root 토큰, 스냅샷 백업 확인 | `bash $R verify` |
| 평문 키 파일 삭제 | `bash $R cleanup` |
| 되돌리기: 옛 디렉터리와 옛 `openbao-init`을 돌려놓고 재개 | `bash $R undo` |
| 되돌리기(`save` 뒤). **새 OpenBao에 쓴 값이 운영에서 사라짐** | `bash $R undo --discard-new-data` |

- 자동 정리와 고아 삭제는 절차가 끝날 때까지 꺼 둡니다.
- 스냅샷 사본 `openbao-snapshots.old-<TS>`는 절차 한 번에 하나이고 크기를 출력합니다. 데이터 디렉터리는 이동만 하지만
  스냅샷은 통째로 복사되어 **시도할 때마다 쌓이므로** 여러 번 했다면 `openbao-snapshots.old-*`의 크기를 확인하세요.
- `gate`의 통과 기록은 30분 뒤 무효입니다. 손상 override는 기록하지 않으므로 `gate`와 `stop`에 각각 줍니다.
- `configure`는 Argo CD controller가 `Running`이면 실행합니다. `DOMAIN`과 `VIP_ADDRESS`는 실행 중인 클러스터에서 읽습니다.
  `ENABLE_LEGACY_OPENBAO_TOKEN=true`로 설치했다면 `export`하고 실행합니다. 새로 넣을 것은 KV 값과 직접 추가한
  설정·토큰입니다. OIDC client secret은 Keycloak의 값을 `11-3`이 다시 넣습니다.
- `verify` 뒤 `https://openbao.<도메인>`에 SSO로 로그인합니다. 스냅샷 복원 뒤 root 토큰 경고가 나오면 아래 '새 root 토큰'을 봅니다. 새 unseal 키와 root 토큰의 오프라인 사본을 새로 만드세요.
- `.old-*` 디렉터리와 `openbao-init-old-*`는 옛 키를 못 찾는다고 정한 뒤 지웁니다.

#### 진행 상태 (`PHASE`)

각 명령은 `PHASE`를 먼저 확인하고, 순서가 아니면 다음 명령을 알려 주고 중단합니다. 중간에 끊겨도 아래대로 다시 실행합니다.
아래 `$W`는 `/home/vagrant/narwhal-bao-reinit`입니다.

| `PHASE` | `openbao-init` / NFS 데이터 | 다음 |
|---|---|---|
| 없음(작업 폴더 없음) | 원본 / 원본 | `gate`, `stop` |
| 없음(폴더만 있고 `state` 없음) | 원본 / 원본 | `rm -f $W/state.new; rmdir $W` 뒤 `gate` |
| `stopping` | 원본 / 원본 | `undo`, 그 뒤 `gate` |
| `stopped` | 원본 / 원본 또는 옮기는 중 | `set-aside` (다시 실행해도 됨) |
| `init` | 원본(사본 `-old-`) / 옛것은 `.old-*`, 새것은 빈 폴더 | `init` |
| `save` | 원본 / 새 저장소, 키는 `$W/init.json` | `save` |
| `done` | 새 값 / 새 저장소 | `configure` 또는 `restore` |
| `restoring` | 새 값 또는 원본 / 새 저장소 또는 스냅샷 | `finish-restore` |
| `restored` | 원본 / 스냅샷 | `verify`, `cleanup` (`configure`는 필요 없음) |
| `undoing` | 되돌리는 중 | `undo`를 다시 실행(`save` 뒤에 시작했으면 `--discard-new-data`). 다른 명령은 거부 |

`PHASE=save`인데 `init.json`이 비어 있으면 `status`가 OpenBao를 보고 다음을 정합니다. 초기화됐으면 `undo`
(`--discard-new-data` 없이. 새 저장소의 키는 잃었지만 비어 있습니다), 안 됐으면 `save`(`init` 단계로 되돌림)입니다.

**되돌리기가 중간에 끊겼으면 `undo`를 다시 실행합니다.**

**도중에 디스크가 가득 차면** 단계를 기록할 수 없어 `undo`를 포함한 모든 명령이 중단하며, 멈춘 OpenBao와 Argo CD는 멈춘
채입니다. `df -h /home/vagrant /srv/nfs/k8s/storage`로 확인해 공간을 만든 뒤 `status`가 알려 주는 명령(`stop` 중이었으면
`undo`)을 실행합니다. 급해도 `.old-*`, `.failed-*`, 스냅샷 사본, `$W`를 지워 공간을 만들지 마세요.

`state` 파일이 비었거나 손상되면 모든 명령이 중단하고 남아 있는 `.old-*`, `.failed-*`, `openbao-init-old-*`를 보여 줍니다.
아무것도 지우지 말고, 위 표와 그 목록으로 어디까지 갔는지 정한 뒤 `$W/state`를 다음 형식으로 고칩니다(`TS`는 `.old-<TS>`의
숫자, `SNAPWAS`는 정지 전 `openbao-snapshot`의 `suspend`: `true`, `false`, 없으면 빈 값. `undoing`이면
`UNDOFROM=<되돌리기 시작 때의 PHASE>` 줄도 넣음). `restore`를 실행했으면 `SNAPFILE=<x.snap의 절대 경로>`, `old-key`를
실행했으면 `KEPT=<-prev1 Secret 이름 또는 none>` 줄이 더 있으며, 있던 줄은 그대로 둡니다.

```text
TS=20260101000000
DIR=/srv/nfs/k8s/storage/data-openbao-0
SNAPWAS=false
PHASE=init
```

#### 스냅샷이 있으면 (save 뒤, 첫 번째 선택)

복원한 데이터는 **스냅샷 때의** unseal 키와 root 토큰으로만 열립니다(OpenBao 2.7.3 로컬 확인). 원본 값이 없으면
복원하지 마세요.

1. **`stop`(2번) 전에** 파일을 정하고 복호화를 시험합니다. 파일 이름과 시각(UTC, 이 뒤에 쓴 값은 돌아오지 않음)은
   `sudo cat /srv/nfs/k8s/storage/openbao-snapshots/raft/last-success`에 있습니다(`set-aside` 뒤의 사본은
   `openbao-snapshots.old-*/raft/`). 워크스테이션에서 [정책 문서 8절](../common/storage-protection-policy.md)의
   3번으로 복호화하고 `tar -tzf x.snap`이 성공하는지 봅니다. 평문 `x.snap`은 워크스테이션과 master-1 모두
   `chmod 600`으로 둡니다. `restore`는 그 경로를 기록하고, `finish-restore`가 복원에 성공하면 지웁니다. 남아 있으면
   `status`, `verify`, `undo`가 알려 주고 `cleanup`이 지웁니다(`restore`는 symlink인 `x.snap`을 거부하며, 뒤에
   symlink로 바뀌었으면 `cleanup`은 지우지 않고 중단합니다). 워크스테이션의 사본은 `rm -f x.snap`으로 지웁니다.
2. `x.snap`이 있는 디렉터리(작업 폴더 밖)에서 `restore`를 실행합니다(`configure` 전이라 멈출 쓰기 클라이언트가 없습니다).
3. 같은 디렉터리에서 `finish-restore`를 실행합니다(여러 번 실행해도 됨). 파드를 다시 띄우고 **어느 키로 열리는지**로
   복원 여부를 정합니다. `restored`가 되면 `restore`가 기록한 `x.snap`만 지우고, `verify`와 `cleanup`을 합니다. 복원 직후에는 `configure`가
   필요 없습니다.

##### 원본 값이 오프라인 사본에만 있을 때

`restore` 전에 `bash $R old-key`로 `openbao-init-old-<TS>`를 만듭니다. unseal 키와 root 토큰을 차례로 묻고 화면에 보이지
않습니다(stdin으로 두 줄을 줄 수도 있음. 명령행 인자로는 받지 않음). Secret을 손으로 만들거나 고치지 마세요. 그것이 옛 키의
유일한 사본일 수 있습니다.

- 빈 키나 형식이 다른 값은 거부합니다(키는 base64 44자 또는 hex 64/66자, 토큰은 `s.`로 시작). `init.json`의 `["..."]` 괄호와
  따옴표는 빼고 넣습니다.
- root 토큰을 잃었으면 빈 줄을 넣습니다. 경고하고 저장하며, 토큰이 필요하면 아래 '새 root 토큰'으로 만듭니다.
- 이 뒤의 `undo`는 `openbao-init`에 입력한 값이 들어간다는 것과 그 전 값이 있는 Secret 이름을 알려 줍니다.
- `finish-restore`가 어느 키로도 열리지 않는다고 하면, 스냅샷을 의심하기 전에 입력한 키를 확인해 다시 실행합니다.
- Secret이 이미 있으면 먼저 `openbao-init-old-<TS>-prev<N>`으로 복사한 뒤 씁니다. 지우지 않습니다.
- `finish-restore`가 끊겨 OpenBao가 봉인된 때가 아니면 값이 맞는지 확인할 방법이 없고, 그렇게 출력합니다.
- `set-aside` 전에는 거부합니다(`set-aside`가 같은 Secret을 `openbao-init`에서 씁니다).

##### 새 root 토큰 (원본 root 토큰이 동작하지 않을 때)

데이터와 자동 unseal은 정상입니다. 토큰이 필요하면 SSO로 `cluster-admin` 로그인한 토큰(UI 사용자 메뉴의 Copy token)과
`openbao-init`의 unseal 키로 새 root 토큰을 만들어 `openbao-init`에 저장합니다. 키, 토큰, 일회용 비밀번호는 stdin으로만
전달합니다(`kubectl exec` 인자는 audit log에 남습니다).

```bash
read -rs SSO_TOKEN
```

```bash
NEW_TOKEN=$({ printf '%s\n' "$SSO_TOKEN"
  kubectl get secret openbao-init -n storage -o jsonpath='{.data.unseal_keys_b64}' | base64 -d | tr -d '[]" ' | cut -d, -f1
} | kubectl exec -i -n storage openbao-0 -- sh -c '
  read -r BAO_TOKEN; export BAO_TOKEN; read -r KEY
  field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p"; }
  S=sys/generate-root-token
  begin=$(bao write -f -tls-skip-verify -format=json "$S/attempt") || exit 1
  nonce=$(printf %s "$begin" | field nonce) otp=$(printf %s "$begin" | field otp)
  enc=$(printf "{\"nonce\":\"%s\",\"key\":\"%s\"}" "$nonce" "$KEY" |
    bao write -tls-skip-verify -format=json "$S/update" - | field encoded_token)
  [ -n "$enc" ] || exit 1
  printf "{\"encoded_token\":\"%s\",\"otp\":\"%s\"}" "$enc" "$otp" |
    bao write -tls-skip-verify -field=token sys/decode-token -
')
if [ -n "$NEW_TOKEN" ] && printf '%s\n' "$NEW_TOKEN" | kubectl exec -i -n storage openbao-0 -- \
    sh -c 'read -r BAO_TOKEN; export BAO_TOKEN; bao token lookup -tls-skip-verify >/dev/null'; then
  printf '{"data":{"root_token":"%s"}}' "$(printf %s "$NEW_TOKEN" | base64 | tr -d '\n')" |
    kubectl patch secret openbao-init -n storage --type=merge --patch-file=/dev/stdin
else
  echo "중단: 새 토큰을 만들지 못했거나 OpenBao가 받지 않습니다. openbao-init은 바꾸지 않았습니다. 위 오류를 봅니다."
fi
unset SSO_TOKEN NEW_TOKEN
```

`root token generation already in progress`가 나오면 진행 중인 시도를 취소하고 위를 다시 합니다.

```bash
read -rs SSO_TOKEN
```

```bash
printf '%s\n' "$SSO_TOKEN" | kubectl exec -i -n storage openbao-0 -- \
  sh -c 'read -r BAO_TOKEN; export BAO_TOKEN; bao delete -tls-skip-verify sys/generate-root-token/attempt'
unset SSO_TOKEN
```

위의 두 블록은 OpenBao 2.7.3 로컬 dev
서버와 kind 클러스터에서 `path "*"` 정책의 토큰으로 확인했습니다. 실제 SSO 로그인으로는 확인하지 않았습니다.

SSO를 쓸 수 없으면 unseal 키만으로 하는 generate-root는 기본 설정에서 거부됩니다
(listener `disable_unauthed_generate_root_endpoints=false` 필요).

### Velero에서 OpenBao 데이터 복원

> **경고: Velero로 OpenBao `data` 볼륨을 복원할 수 없습니다.** `data` 볼륨은 NFS `root_squash` 때문에
> Velero fs-backup에서 제외되어 있어(#431) 아래 `daily-openbao` 복원은 raft 데이터를 되살리지 못합니다.
> 실제 복구 경로는 OpenBao의 암호화 raft 스냅샷(매일 04:30 UTC, PVC `openbao-snapshots`, `daily-openbao`
> 실행이 수집)이며, 절차는 `docs/runbooks/openbao-snapshot-backup.md`와
> `docs/common/storage-protection-policy.md` 8절을 따릅니다. 이 스냅샷 백업은 **기본으로 활성화되어 있지
> 않고**(운영자 수신자 인증서·키 준비 필요), 복구 절차는 아직 드릴로 검증되지 않았습니다. 활성화하지
> 않은 클러스터에는 OpenBao 백업이 없으므로 Unseal Key와 Root Token을 별도로 보관하세요.
>
> 아래 명령은 **읽기 전용 확인**입니다: 최신 `daily-openbao` 백업이 스냅샷 볼륨을 가져갔는지(holder 파드의
> `snapshots` 볼륨 PodVolumeBackup)만 봅니다. `data` 볼륨 복원에는 쓸 수 없고, 복원 명령은 이 절에
> 두지 않습니다(복구는 위 런북 6절 / 정책 문서 8절).

```bash
# 가장 최근 daily-openbao Backup과 상태 (docs/runbooks/openbao-snapshot-backup.md 3.6절과 동일)
LATEST=$(kubectl -n storage get backups.velero.io --sort-by=.metadata.creationTimestamp -o name | grep 'daily-openbao' | tail -1 | cut -d/ -f2)
echo "${LATEST}"
kubectl -n storage get backups.velero.io "${LATEST}" -o jsonpath='{.status.phase}{"\n"}'

# 그 Backup의 PodVolumeBackup: POD가 openbao-snapshot-holder-*, VOLUME이 snapshots, PHASE가 Completed인 행이 있어야 함
kubectl -n storage get podvolumebackups.velero.io -l "velero.io/backup-name=${LATEST}" \
  -o custom-columns=NAME:.metadata.name,POD:.spec.pod.name,VOLUME:.spec.volume,PHASE:.status.phase
```

스냅샷 PVC는 라벨 `app.kubernetes.io/name=openbao-backup`, holder 파드는
`app.kubernetes.io/name=openbao-snapshot-holder`입니다(`gitops/resources/openbao-backup.yaml`).

---

## 13. 전체 클러스터 재구축

전체 클러스터를 재구축하는 절차입니다. **이 절차는 데이터 손실 없는 절차가 아닙니다.** `vagrant destroy -f`는
모든 VM과 NFS 데이터를 삭제하며, 클러스터 안의 SeaweedFS는 외부 백업이 아닙니다(Velero 백업, CNPG Barman
백업이 모두 그 안에 있어 클러스터와 함께 사라집니다). Velero 복원과 unseal로도 Velero에서 제외된 볼륨(OpenBao
`data`, Gitea `data`, Harbor jobservice `job-logs`, SeaweedFS master `data-storage`)의 데이터는 돌아오지 않습니다.

### 전제조건: 클러스터 밖의 독립 사본

`vagrant destroy` 전에 아래를 **클러스터 밖(호스트, 외부 S3 등)** 으로 복사해 두었는지 확인하세요.

| 데이터 | 복구 가능 여부 | 필요한 외부 사본 |
|--------|---------------|------------------|
| PostgreSQL (CNPG) | Barman 백업(`s3://cnpg-backup/narwhal-db`)이 클러스터 내 SeaweedFS에 있어 클러스터와 함께 사라짐 | S3 버킷(`cnpg-backup`, `velero`) 데이터를 외부로 복사한 경우에만 복구 가능. 새 설치가 만든 `narwhal-db`는 빈 DB이며 5절 시나리오 3으로 복구(#1130) |
| Kubernetes 리소스 (Velero) | Velero 백업(버킷 `velero`)도 같은 SeaweedFS에 있음 | 위와 같이 외부 복사본 |
| OpenBao | Velero로는 복구 불가(`data` 제외). 암호화 스냅샷 백업을 **활성화했고 스냅샷 파일을 클러스터 밖으로 복사한 경우에만** 복구 가능(기본 비활성, 복구 미검증) | 스냅샷 `.snap.cms` 파일, 운영자 개인키, 원본 unseal 키·root 토큰(`openbao-init`) |
| Gitea `data` | Velero로는 복구 불가(`data` 제외). 일일 암호화 백업 `s3://gitea-backup`(`devtools/gitea-backup`)을 **클러스터 밖으로 복사한 경우에만** 복구 가능(격리 환경에서만 시험). GitOps 소스는 `scripts/gitops/push-to-gitea.sh`로 재푸시 | `gitea-<UTC>.tar.gz.cms` 파일, 운영자 개인키(`openbao-backup-key.pem`), 근접 시점 CNPG 백업 또는 로컬 GitOps 저장소 |
| Harbor `job-logs`, SeaweedFS master `data-storage` | 백업 없음 | 없음 |

위 사본이 없으면 **PostgreSQL 데이터, OpenBao 시크릿, Gitea 데이터, Harbor job-logs가 영구 손실**된다는 것을
확인하고 진행하세요. 그 외 전제: etcd 스냅샷 보유.

### 절차

#### Step 1: 사전 백업 확인

```bash
# 최신 Velero 백업 확인 (이 백업은 클러스터 안의 SeaweedFS에 있음 - 외부 사본은 위 표 참고)
kubectl exec -n storage deployment/velero -- /velero backup get
```

etcd snapshot은 [4절 공통 준비](#공통-준비-control-plane-노드에서)의 [설정]·[도구] 뒤 [snapshot] 블록으로 만들고, **[내보내기]·[받기]로
호스트에 복사한 뒤에만** 다음 단계로 간다. 새로 만든 클러스터는 PKI와 암호화 키가 달라, 이 snapshot을 그대로 복원할 수
없다(4절 시나리오 3의 전제).

#### Step 2: 클러스터 삭제 및 재생성

```bash
# 전체 VM 삭제
vagrant destroy -f

# 클러스터 재생성 (Phase 1)
vagrant up --provider=vmware_desktop

# Phase 1 완료 후 Phase 2 실행
vagrant provision master-1 --provision-with phase2-platform
```

#### Step 3: Velero 복원

(Velero 제외 볼륨은 이 단계로 복원되지 않습니다. PostgreSQL은 아래 "외부 사본에서 DB 복구"를, OpenBao는
12절의 스냅샷 경로를 따릅니다.)

[6번 항목: Velero 전체 클러스터 복원](#6-velero-전체-클러스터-복원) 절차를 따르세요.

**외부 사본에서 DB 복구 (#1130):** 새로 설치한 `narwhal-db`(빈 DB)는 이미 `cnpg-backup/narwhal-db/narwhal-db/`에
WAL을 쓰고 있습니다. 외부 사본을 **그 위치에 덮어쓰지 마세요.** 파일 이름이 같은 두 클러스터의 WAL이 섞입니다.

1. 외부 사본의 `<이전 serverName>/{base,wals}`를 쓰지 않는 이름의 prefix(예:
   `cnpg-backup/narwhal-db/imported-20260226/`)로 복사합니다.
2. 5절 시나리오 3의 Step 1을 실행하고, 결과와 관계없이 이름을 직접 지정합니다.
   `export OLD=imported-20260226 NEW=narwhal-db-$(date -u +%Y%m%d%H%M%S)`
3. Step 2부터 10까지 진행합니다. 표식이 없으므로 Step 4에서는 앱별 최신 시각을 외부 사본을 만든 시각과 직접
   비교합니다.

시험한 것은 prefix를 복사한 아카이브로 확인용 클러스터가 복원되는 데까지입니다. 재구축한 클러스터에서 앱까지
복구하는 것은 **시험하지 않았으며**, Harbor처럼 암호화 키가 Secret에 있는 앱은 이전 키도 필요할 수 있습니다.

#### Step 4: Phase 2 스크립트 재실행 (필요 시)

```bash
# Keycloak SSO 재설정 - 4단계 순차 실행
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-1-keycloak-operator.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-2-keycloak-realm.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-3-keycloak-clients.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/11-4-keycloak-apiserver.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/12-gitea.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/13-argocd.sh"
vagrant ssh master-1 -c "sudo bash /home/vagrant/scripts/cluster/14-gitops-bootstrap.sh"
```

#### Step 5: OpenBao Unseal

[12번 항목: OpenBao Unseal](#12-openbao-장애-및-unseal) 절차를 따르세요. 재구축 후 OpenBao는 비어 있으므로,
외부로 복사해 둔 암호화 스냅샷이 없다면 새로 초기화(모든 시크릿 손실)해야 합니다.

---

## 부록: 빠른 진단 명령어

### 전체 클러스터 상태 한눈에 보기

```bash
# 노드 상태
kubectl get nodes -o wide

# 문제 있는 Pod 전체 확인
kubectl get pods -A | grep -v Running | grep -v Completed

# 최근 이벤트 (Warning 포함)
kubectl get events -A --sort-by='.lastTimestamp' | grep Warning | tail -30

# 전체 검증 스크립트 실행
vagrant ssh master-1 -c "bash /home/vagrant/scripts/test/verify-cluster.sh"
```

### 컴포넌트별 빠른 상태 확인

```bash
# 클러스터 핵심 컴포넌트
kubectl get pods -n kube-system
kubectl get pods -n platform-system

# 네트워킹 (Cilium + Istio)
kubectl get pods -n kube-system -l k8s-app=cilium
kubectl get pods -n istio-system

# 스토리지
kubectl get pods -n database     # CNPG PostgreSQL
kubectl get pods -n storage      # SeaweedFS, Velero, OpenBao

# 플랫폼 앱
kubectl get pods -n iam          # Keycloak
kubectl get pods -n devtools     # Gitea, ArgoCD, Harbor, Headlamp, OAuth2-Proxy

# 모니터링
kubectl get pods -n monitoring   # Prometheus, Grafana, Loki, Tempo
```

### VIP / LB / DNS 진단

```bash
# VIP (192.168.56.100) 소유 노드 확인
for node in master-1 master-2 master-3; do
  echo -n "${node}: "
  vagrant ssh ${node} -c "ip addr show | grep 192.168.56.100 && echo VIP_HERE" 2>/dev/null || echo "-"
done

# MetalLB LB IP 확인
kubectl get svc -n platform-system apisix-gateway -o jsonpath='{.status.loadBalancer.ingress[0].ip}'

# dnsmasq DNS 테스트
vagrant ssh master-1 -c "dig @127.0.0.1 grafana.local.narwhal.internal +short"
vagrant ssh master-1 -c "dig @127.0.0.1 keycloak.local.narwhal.internal +short"
```

### etcd 빠른 진단

```bash
# etcd 멤버 목록과 health (API 서버가 응답할 때). 응답하지 않으면 4절의 ectl을 쓴다
for cmd in "member list -w table" "endpoint health --cluster"; do
  vagrant ssh master-1 -c "kubectl exec -n kube-system etcd-narwhal-master-1 -- etcdctl $cmd \
    --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt \
    --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key"
done
```

### 로그 수집 (트러블슈팅 시)

```bash
# 특정 Pod 로그 (최근 100줄)
kubectl logs -n <namespace> <pod-name> --tail=100

# 이전 Pod 로그 (CrashLoopBackOff 분석 시)
kubectl logs -n <namespace> <pod-name> --previous --tail=100

# 전체 네임스페이스 Pod 로그 병합
kubectl logs -n <namespace> -l app=<label> --all-containers --tail=50

# kubelet 로그 (노드 문제 시)
vagrant ssh master-1 -c "sudo journalctl -u kubelet -n 100 --no-pager"
```

---

## 관련 문서

- [reboot-survivability.md](reboot-survivability.md) - VM 리부트 생존성 아키텍처
- [operations.md](operations.md) - 일상 운영 가이드
- [troubleshooting.md](../common/troubleshooting.md) - 트러블슈팅 가이드
- [architecture.md](../common/architecture.md) - 아키텍처 개요
- [database.md](../common/database.md) - 데이터베이스 관리
- [dns-access.md](dns-access.md) - 서비스 URL, SSO 로그인, 기본 자격 증명
- [dns-access.md](dns-access.md) - DNS 및 접근 방법

---

## 부록: narwhal-db 복구 검증 기록

2026-12-23, 일회용 VM을 master-1로 삼아 이 문서에서 추출한 명령을 실행했습니다: kind(Kubernetes 1.37.0, 워커 2),
Cilium 1.20.5, NFS(XFS)와 `nfs-csi`(`Retain`), CNPG 1.31.0, PostgreSQL 18.7, SeaweedFS 4.58 단일 파드, 저장소의
`07-cnpg.sh`와 storage/database NetworkPolicy, 실제 Gitea 28.4.0과 Keycloak 26.8.3. Harbor, Argo CD controller,
Keycloak Operator는 이름이 같은 대역입니다.

| 시험 | 관찰한 결과 |
|------|-------------|
| 정상 DB에서 Step 1~10(Step 9 뒤의 Step 3 포함) | Step 4가 자동으로 `RESTORE_OK=yes`, Step 7의 두 출력이 같음. `07-cnpg.sh` 재실행 뒤에도 예약 백업은 꺼진 채였고 Step 10이 다시 켬 |
| 두 인스턴스의 `pg_control`을 0바이트로 손상, Step 1~7 | Step 3 중단(`WAL_OK` 직접 입력), Step 4는 직접 판단. hibernation은 `WaitingForHealthy`로 보류. Step 5 뒤 Operator를 켜자 파드가 다시 생겨 `CrashLoopBackOff`였고 Step 6은 진행. CNPG는 `pg_controldata` 실패를 기록하고 **이전 pgdata를 삭제**. 마지막으로 아카이브된 행까지 복구 |
| Step 5 뒤 중단 블록(새 셸) | 정상 DB: `Ready` 2/2, "Step 10"(두 번 실행해 같음). 손상 DB: 약 11분 뒤 `중단`, Operator 1개, 예약 백업 켜짐 |
| 복구 중에 재시도 블록 | `Waiting for the instances to become active`에서 세 번 거부, Cluster의 UID 그대로 |
| 복구가 실패한 뒤 재시도 블록(S3 NetworkPolicy 제거) | 약 3분 뒤 `unrecoverable`. 정책을 되돌리고 실행하니 다시 만들어 `healthy`, 그 뒤 Step 7~10 정상 |

앞선 시험(그때의 명령): 연속 복구 두 번, 시작 전 S3 차단(Step 3에서 중단), `completed`인데 WAL이 없는
Backup(Step 4에서 중단, 한 경우는 `healthy`였지만 12분 이전 데이터), PITR(+09)과 범위 밖 시각, `Cluster`가 이미 삭제된
경우의 복구와 pgdata 사본을 단독 모드로 열기.

**확인하지 않은 것:** Vagrant 클러스터 자체와 ambient mesh(15008), 실제 Harbor, Argo CD, Keycloak Operator,
SeaweedFS chart 배포, `single` 토폴로지의 복구, 대용량 데이터의 소요 시간, `14-gitops-bootstrap.sh`, 최종 명령으로의
PITR, 수동 멈춘-복구 블록, 디스크 부족과 빈 값의 직접 판단(stub으로만), pgdata 사본으로 클러스터를 다시 만드는 절차,
7일 retention이 이전 아카이브에 미치는 영향.

**시험 뒤에 추가해 stub으로만 실행한 것(#1146):** 재시도와 수동 블록의 `Ready` 파드·`VERIFIED` 거부, 거부 원인
출력, Step 2가 승인 폴더를 남기는 조건, Step 6의 `VERIFIED` 삭제, Step 7의 기록, 아카이브 정리의 다른 Cluster
확인. 위 표의 결과는 이 관문들이 없던 명령의 것입니다.
