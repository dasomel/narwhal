# ADR: Cluster Lifecycle 관리 방식

- 상태: 채택
- 결정일: 2026-09-29
- 범위: Narwhal의 VM/인프라와 kubeadm 기반 Kubernetes 노드 수명주기
- 결정: 당장은 `PROVIDER` 분기와 OpenTofu/Vagrant 실행 구조를 유지하고, 그 위에 명시적 lifecycle 계약을 추가한다. CAPI는 도입하지 않는다. provider별 어댑터 경계와 상태 계약은 아래처럼 설계하며, CAPI 전환 조건이 충족되면 재검토한다.

## 배경과 현재 동작

현재 저장소는 하나의 클러스터 API가 아니라 두 실행 경로를 가진다. `Vagrantfile`이 로컬 VM과 provisioner 순서를 관리하고, Kakao 경로는 `csp/kakao-cloud/terraform/`의 OpenTofu 상태 및 `scripts/cloud/provision-kakao.sh`가 리소스 출력, SSH 전달, 단계 실행을 관리한다. 후자는 `base`, `mirror`, `init`, `join`, `phase1`, `phase2` 등 단계를 노드별 `.narwhal-stage/` sentinel로 건너뛰고 `FORCE=1`로 재실행한다.

공통 클러스터 구성은 `scripts/cluster/02-init-cluster.sh`, `02-join-control-plane.sh`, `02-join-worker.sh`와 이후 단계 스크립트가 맡는다. `PROVIDER=kakao` 분기는 VIP 인터페이스, 노드 주소, join artifact 전달 같은 환경 차이를 처리한다. Vagrant 경로의 `scripts/up.sh`와 Kakao runner는 서로 다른 재시도/단계 관리 구현이다. `configs/cluster.env`는 현재 `BASE_DOMAIN`만 선언하므로 issue가 암시하는 lifecycle 설정 인벤토리는 아직 없다.

`02-init-cluster.sh`는 기존 `/etc/kubernetes/admin.conf`가 있으면 kubeadm init을 건너뛰고 join 명령을 재생성한다. `02-join-worker.sh`는 `/etc/kubernetes/kubelet.conf`가 있으면 join을 건너뛴다. 이는 각 동작의 제한된 멱등성 증거이지, 모든 lifecycle 작업의 재시도 보장은 아니다. `cluster-heal.sh`는 master-1 부팅 후 API/노드 상태를 기다리며 일부 비정상 pod를 best-effort 정리하지만, 노드 교체나 인프라 복구 controller는 아니다.

저장소 내 CAPI `Cluster`/`Machine` 리소스, CAPI controller 설치, infrastructure provider 구현은 확인되지 않았다. 이 ADR은 CAPI를 현재 기능인 것처럼 표현하지 않는다. Velero는 `docs/vagrant/operations.md`에 백업/복원 절차가 있고 `gitops/charts/narwhal-apps`에서 배포되지만, Kubernetes/control-plane upgrade 전후 backup hook 또는 자동 rollback 실행기는 확인되지 않는다. `docs/common/upgrade-orchestration.md`도 Kubernetes upgrade 실행을 이 pilot 범위 밖으로 명시한다.

## 결정 기준

가중치가 아닌 필수 통과 기준으로 평가한다. RFP의 수 분 내 배포 목표는 현재 측정치가 아니므로 숫자 목표를 임의로 계약하지 않는다.

| 기준 | 통과 조건 | 현재 근거/격차 |
|---|---|---|
| Provider 경계 | Vagrant와 Kakao의 VM 생성/삭제, 주소 및 접근 경로를 lifecycle 호출자가 provider 분기 없이 사용할 수 있음 | 현재는 `Vagrantfile`, OpenTofu, `provision-kakao.sh`가 분리됨 |
| 멱등성/재개 | 작업 ID와 원하는 topology가 같을 때 재시도해도 중복 노드/삭제가 없고, 실패 단계부터 재개 가능 | 일부 init/join guard 및 Kakao sentinel만 존재 |
| 건강 게이트 | 단계 전환 전 API readiness, etcd quorum, 노드 Ready, 핵심 workload 상태를 구분해 판정하고 실패 시 후속 단계 중단 | `cluster-heal.sh`의 best-effort 대기는 lifecycle 전이 게이트가 아님 |
| air-gap | 필요한 OS 패키지, 실행 바이너리, 이미지, 차트와 controller/provider 의존성을 반입하고 격리 검증 가능 | `scripts/airgap/` 번들은 현재 OS 패키지/바이너리/이미지/차트를 다룸. CAPI 구성요소는 포함 근거 없음 |
| 데이터 안전 | decommission과 upgrade는 백업/복구 가능성을 확인하고, 데이터가 포함된 자원은 명시적 보호 절차가 있음 | Velero 절차 존재. 인프라 state와 영속 볼륨 보존 정책은 작업별로 다름 |
| 운영부담/가역성 | 현재 실행 경로를 유지하며 단계적으로 바꾸고 provider controller 장애 시 기존 접근/복구 경로 유지 | 현 provider 경로는 운영 중이며 CAPI 도입 시 별도 controller와 provider 조합 필요 |

## 대안 비교

| 항목 | 기존 provider 추상화 확장 (선택) | CAPI 채택 |
|---|---|---|
| 제어 방식 | Vagrant/OpenTofu가 인프라를 만들고, 공통 lifecycle runner가 기존 shell 단계를 명시적 상태/게이트로 감싼다 | Kubernetes API의 CAPI 리소스와 controller reconciliation을 중심으로 cluster/machine 수명주기를 관리한다. 인프라별 infrastructure provider와 bootstrap/control-plane provider 조합도 운영해야 한다 |
| 현 코드 재사용 | 높음: `PROVIDER` 분기, kubeadm 스크립트, Kakao runner를 adapter 뒤에 단계적으로 수용 | 제한적: kubeadm 설정과 후속 플랫폼 스크립트 일부를 재사용할 수 있어도 VM, bootstrap, control-plane ownership 연결 및 전환 설계가 필요 |
| lifecycle 일관성 | 공통 계약/상태 저장/오류 규칙을 별도 구현해야 함 | reconciliation이 원하는 상태와 관측 상태를 연결하는 기본 모델을 제공하지만 Narwhal의 모든 단계/정책이 자동으로 해결되는 것은 아님 |
| air-gap 영향 | 현 번들 확장: 새 runner 의존성만큼 반입 및 검증 | CAPI core 및 각 provider/controller 이미지, CRD/manifest, 버전/호환성 자료를 번들에 추가하고 controller가 설치 전에 로컬에서 동작하는지 검증해야 함. 현재 bundle 완전성 검사에는 CAPI 입력이 없음 |
| 소유권/위험 | OpenTofu state와 Vagrantfile이 계속 VM source of truth. 새 controller가 동일 리소스를 동시에 소유하지 않음 | 기존 OpenTofu와 CAPI가 같은 VM을 관리하면 drift/경합/의도치 않은 삭제 위험. resource import/ownership handoff가 필요 |
| 판정 | 현재 제품 요구의 첫 단계로 적합. controller 도입 없이도 lifecycle 계약과 회귀 검증을 만들 수 있음 | 향후 여러 provider/다중 클러스터가 Kubernetes API 기반 self-service를 요구하고, 지원 provider 및 air-gap 패키징이 검증된 때 재검토 |

## 수명주기 계약 (제안)

아래는 구현된 기능 설명이 아니라 다음 구현이 따라야 할 **PROPOSED 계약**이다. 외부 API, 새 환경 변수, Kubernetes namespace를 현재 존재하는 것처럼 정의하지 않는다. durable 상태 저장 위치와 사용자 호출면은 별도 설계 항목이다.

### 상태와 전이

각 실행은 불변 `operation_id`, `cluster_id`, `operation` (`Create|Register|Scale|Upgrade|Heal|Decommission`), 요청 topology/version, 현재 단계, 시작/종료 시각, 시도 횟수, 마지막 오류 코드/단계 참조를 기록한다. 비밀값과 join token은 상태 기록에서 제외한다.

| 작업 | 상태 순서 | 성공 조건 |
|---|---|---|
| Create | `Requested → InfrastructureProvisioning → InfrastructureReady → ControlPlaneBootstrapping → ControlPlaneReady → WorkersJoining → ClusterHealthy → Succeeded` | 요청한 노드 수가 등록되고 아래 health gate 통과 |
| Register | `Requested → AccessPreflight → IdentityRecorded → HealthChecked → Succeeded` | 명시적 cluster identity와 대상 API 연결/인증/CA 검증 완료. 기존 cluster를 수정하거나 재생성하지 않음 |
| Scale | `Requested → CapacityCheck → NodesProvisioning → NodesJoining` 또는 `NodesDraining → NodesRemoving → InfrastructureRemoving → ClusterHealthy → Succeeded` | 증설은 새 노드 Ready 확인, 축소는 drain 및 보호된 workload/PDB 확인 후 대상 인프라만 제거 |
| Upgrade | `Requested → Preflight → BackupRequested → BackupVerified → ControlPlaneRolling → WorkersRolling → PostUpgradeGate → Succeeded` | 버전 skew와 순차 진행 정책 통과, backup이 `Completed`이고 대상 범위/복구 가능성 확인, 사후 gate 통과 |
| Heal | `Requested → Diagnose → Repairing → HealthGate → Succeeded` | 원인과 대상 자원 식별 후 최소 범위 복구 및 health gate 통과. 무조건적인 노드/데이터 삭제 금지 |
| Decommission | `Requested → OwnershipCheck → BackupDecision → WorkloadDrain → ClusterRemoval → InfrastructureRemoval → Succeeded` | 대상 식별과 백업 보존 결정을 기록하고 의존 리소스/공유 자원을 보호한 뒤 제거 확인 |

모든 작업은 `FailedRetryable`, `FailedTerminal`, `BlockedHealthGate`, `Cancelled` 중 하나로 종료될 수 있다. `FailedRetryable`은 transport timeout, 일시적인 API 미가용처럼 동일 입력 재시도가 안전한 오류에만 부여한다. 설정/인증/버전 불일치, 소유권 충돌, backup 미검증, health gate 실패는 자동 진행을 멈추고 `FailedTerminal` 또는 `BlockedHealthGate`로 남긴다. 재시도는 같은 `operation_id`와 단계별 완료 marker를 사용하며, 완료 증거가 불명확하면 같은 작업을 재실행하지 않고 관측 상태부터 재조정한다. 삭제 작업은 자동 재시도 전에 실제 리소스 소유자를 재확인한다.

### Health gate

`ClusterHealthy` 판정은 다음을 각각 관측해야 한다. 기본 topology 및 workload 수치는 구현 시 provider/클러스터 profile에서 입력받으며 본 ADR은 새 숫자를 기본값으로 고정하지 않는다.

1. API endpoint에서 인증서 검증을 포함한 `/readyz` 성공.
2. control-plane/etcd 멤버가 요청 topology와 일치하고 etcd quorum이 유지됨.
3. 요청된 모든 노드가 Kubernetes `Ready=True`; 미등록/중복 node identity가 없음.
4. 변경 대상 workload가 모두 Ready이며, 기존 upgrade gate가 정한 관찰 기간 중 새 CrashLoop/가용성 저하가 없음.
5. Upgrade는 API version, node version, CNI 및 핵심 플랫폼 gate가 목표 버전/정책을 만족. Backup은 해당 변경을 복구할 범위로 성공했음.

이 중 하나라도 확인 불가이면 성공으로 간주하지 않고 다음 단계 실행을 중지한다. `cluster-heal.sh`처럼 오류를 기록하고 0으로 종료하는 best-effort 동작은 gate evaluator가 성공 결과로 해석해서는 안 된다.

### Provider adapter 경계

**PROPOSED:** 공통 runner는 `cluster_id`, provider 식별자, master/worker topology, 네트워크/CIDR, Kubernetes 목표 버전, air-gap bundle 참조와 작업 ID를 입력받는다. adapter 책임은 `validate`, `plan`, `provision_nodes`, `discover_nodes`, `remove_nodes`, `destroy_cluster_infrastructure`이며 각 응답에 대상 자원 ID와 완료/오류 증거를 포함한다. 실제 구현은 기존 Vagrant 호출과 Kakao의 OpenTofu 출력/SSH runner를 감싸며, shell script가 OpenTofu/Vagrant state를 직접 대체하지 않는다. 공통 runner는 단계 상태, 멱등 키, health gate, backup 정책, 감사 기록을 소유한다.

`PROVIDER`는 현재 `vagrant` 기본값과 `kakao` 분기를 가진 코드상의 구분이다. 이를 새 범용 provider API나 `PROVIDER=vagrant|kakao` 외 값까지 지원하는 계약으로 간주하지 않는다. provider별 네트워크/LB/DNS 차이와 플랫폼 GitOps 소유권은 adapter 및 기존 플랫폼 경계에 남긴다.

## Air-gap 결정

air-gap은 CAPI 선택 여부와 별개인 필수 설치 경로다. `scripts/airgap/README.md`, `scripts/airgap/09-verify-bundle-completeness.sh`, `Vagrantfile`, `scripts/cloud/provision-kakao.sh`는 각각 이미지/차트/바이너리/apt 패키지 번들, completeness gate, 로컬 마운트 또는 Kakao 전달 및 mirror 구성을 보여준다. Kakao의 기본 `AIRGAP=0`은 프록시 설치 경로이며 격리망 검증과 동일하지 않다.

CAPI를 도입하는 경우 controller 이미지와 CRD/manifest 및 그 의존 이미지가 같은 반입·digest/SBOM·완전성 검증 경로에 추가되어야 한다. controller를 클러스터에 넣기 전에 provider 리소스를 생성해야 하는 bootstrap 순서가 성립하는지도 폐쇄망에서 검증해야 한다. 온라인 registry 조회가 남거나 필요한 provider 바이너리가 누락되면 해당 air-gap 시나리오는 배포 불가로 판정한다. 이 조건은 현재 충족됐다는 주장이 아니라 도입 전 필수 acceptance 조건이다.

## 마이그레이션과 재검토 조건

1. **계약 먼저:** 현재 shell 단계별 선행조건, 출력 artifact, 재실행 안전성, 실패 코드를 목록화한다. `configs/cluster.env`에 이미 정의된 값만 그대로 참조하고 새 lifecycle 필드는 별도 승인/구현 전까지 PROPOSED로 둔다.
2. **공통 runner pilot:** 우선 기존 경로를 호출하는 lifecycle 상태 기록, operation 중복 방지, 단계별 health gate와 오류 분류를 구현한다. 초기에는 Vagrant create와 Kakao create를 각각 별도 검증하고 `Scale`, `Upgrade`, `Heal`, `Decommission`을 지원한다고 광고하지 않는다.
3. **회귀/운영 검증:** 최소 acceptance는 HA control-plane 3대, worker 증설/축소, 중간 단계 재시도, API/노드 health gate 실패, upgrade 전후 Velero backup 검증과 실패 중단, 대상 외 인프라 보존 확인이다. 격리망은 완성 bundle만으로 설치/복구되는지 별도 수행한다. issue의 자동검증 요구는 이 ADR만으로 충족되지 않는다.
4. **CAPI 재검토:** 서로 다른 지원 대상에서 동일 lifecycle API/self-service가 실제 요구되고, 수동 단계 조정이 반복 운영 비용/오류 원인으로 측정되며, 목표 provider의 CAPI provider 구현·지원 버전·폐쇄망 배포·기존 리소스 import 경로를 검증할 수 있을 때 새 ADR로 결정한다.
5. **가역 전환:** CAPI pilot은 새 disposable cluster에서 시작한다. 동일 VM/클러스터를 OpenTofu와 CAPI가 동시에 관리하지 않는다. 기존 cluster 전환은 소유권 handoff와 state backup/복구 절차, 무중단/재생성 여부가 입증되기 전 허용하지 않는다. 실패 시 CAPI controller가 기존 리소스를 reconcile하지 않게 한 후 기존 Vagrant/OpenTofu + shell 운영 경로로 복귀한다. 실제 import 및 rollback 절차는 미검증이므로 전환 조건으로 남긴다.

## 이슈 #14 AC 보강 (2026-12-09)

아래 절은 이슈 #14의 acceptance criteria에 대응하려고 **추가**한 내용이다. 위의 채택 결정(CAPI 미도입, `PROVIDER` 분기와 OpenTofu/Vagrant 유지 + lifecycle 계약)은 바꾸지 않는다. 현재 지원 상태는 2026-12-09 기준 저장소(`origin/main` `02fa65ee`)에서 읽은 것이며 실행으로 측정한 값이 아니다.

### Bare Metal / VM / HCI provider 요구사항

| 대상 | 이미지/디스크 | 부팅·네트워크 | 노드 추가/제거 | air-gap 산출물 반입 | Narwhal 현재 지원 | CAPI 후보 infrastructure provider |
|---|---|---|---|---|---|---|
| vagrant (기준) | Vagrant box `dasomel/ubuntu-26.04-xfs` 0.3.1 (`Vagrantfile:182-183`), master-1 NFS용 별도 vmdk | `private_network` 고정 IP 192.168.56.x (`Vagrantfile:291`, `515`), provisioner 순서는 `Vagrantfile`이 소유 | 토폴로지는 `ha`(master 3 + worker 3) 또는 `single`(master 1)만 허용 (`Vagrantfile:73-76`). 개수 단위 증감 없음 | `AIRGAP=1`에서 `narwhal-airgap-bundle-<arch>`를 synced folder로 마운트 (`Vagrantfile:239-268`) | 지원(기본 경로). 생성/삭제는 `scripts/up.sh`, `vagrant destroy` | 해당 없음 (로컬 개발/검증 경로) |
| kakao (기준) | OpenTofu `image_name`/flavor/volume 변수 (`csp/kakao-cloud/terraform/variables.tf:125-153`) | VPC/서브넷/LB/bastion을 OpenTofu가 생성, 노드는 공인 IP 없이 bastion 경유 (`provision-kakao.sh:5-7`) | `master_count` 1-5, `worker_count` 1-10 (`variables.tf:32-50`) 변경 후 `join` 단계. 제거 시 drain/`kubeadm reset` 자동화는 확인되지 않음 | `AIRGAP`를 노드에 전달 (`scripts/cloud/provision-kakao.sh:115`, `:192`, R31이 고정)하고 bastion의 registry:2에 bundle 적재 (registry 단계, `scripts/cloud/provision-kakao.sh:291`). 기본 `AIRGAP=0`은 프록시 경로 | 지원. 단계 sentinel로 재실행 (`provision-kakao.sh:31-32`), 전체 삭제는 `destroy-all.sh` | 해당 없음 (Kakao 전용 CAPI provider는 미조사) |
| Bare Metal | 미구현: PXE/IPMI/BMC 기반 OS 설치 경로 없음 | 미구현 | 미구현 | bundle 구조(`scripts/airgap/`)는 재사용 가능하나 bare metal 전용 반입·부팅 이미지 경로는 없음 | **미지원**. 저장소에 bare metal provisioning 코드 없음 | Metal3, Tinkerbell, metal-stack (공식 provider 목록 등재 사실만 확인, 기능은 미조사) |
| VM (vSphere/VMware 계열) | 미구현: 템플릿/OVA 배포 경로 없음. (로컬 Vagrant의 `vmware_desktop`은 데스크톱 하이퍼바이저로 vSphere API를 쓰지 않음) | 미구현 | 미구현 | 미구현 | **미지원** | vSphere (목록 등재만 확인, 기능은 미조사). OpenStack, Nutanix도 같은 목록에 등재 |
| HCI | 미구현 | 미구현 | 미구현 | 미구현 | **미지원** | Harvester (목록 등재만 확인, 기능은 미조사), BYOH (기존 호스트 등록 방식 후보는 이름 기준 추정, 미조사) |

확인한 출처 (2026-12-09 확인):

- <https://cluster-api.sigs.k8s.io/reference/providers>: 위 provider 이름과 저장소 링크가 infrastructure provider 목록에 등재됨을 확인했다. 페이지에는 provider별 설명이 없고 "Each provider is the responsibility of the respective maintainers"라고 명시한다. 따라서 지원 버전, air-gap 지원, 노드 교체/업그레이드 능력, 유지 상태는 **미조사**이며 이 표는 후보 이름까지만 주장한다.
- <https://cluster-api.sigs.k8s.io/user/concepts>: management cluster가 "Cluster API and one or more Cluster API providers run"하는 Kubernetes cluster이며, infrastructure/bootstrap/control plane provider가 별도 구성요소임을 확인했다.

Bare Metal/VM/HCI 요구사항으로 공통 확정할 항목: (1) 이미지/디스크 provisioning 방법과 OS 이미지 출처, (2) 부팅 및 네트워크(VIP, DNS, LB) 소유 주체, (3) 노드 추가/제거 시 drain과 인프라 제거의 순서, (4) bundle만으로 설치되는 air-gap 반입 경로. 각 대상의 세부 요구는 해당 provider 조사 후 별도 결정으로 채운다 (미조사).

### 운영 비용 비교 보강

| 항목 | 기존 확장 (선택) | CAPI |
|---|---|---|
| 추가로 운영할 클러스터 | 없음. 운영자 호스트의 Vagrant/OpenTofu/shell을 계속 사용 | management cluster 1개 이상 필요 (공식 정의: CAPI와 provider가 실행되는 cluster). 그 자체의 HA/백업/업그레이드가 새 운영 대상 |
| 업그레이드 대상 | 단계 스크립트와 OpenTofu provider | CAPI core + bootstrap + control plane + infrastructure provider 컨트롤러와 CRD. provider 간 버전 호환 관리 필요 (호환 매트릭스는 미조사) |
| air-gap 미러 이미지 | 현 bundle만 (`scripts/airgap/09-verify-bundle-completeness.sh`) | CAPI core와 선택 provider의 컨트롤러 이미지·manifest 추가 필요. 구체 이미지 목록과 크기는 **미조사** (provider 선정 전) |
| 장애 시 영향 | 단계 실패는 해당 스크립트 재실행 | 컨트롤러 장애 시 reconcile 중단. 기존 접근/복구 경로 유지가 필요 (기존 결정 기준 "운영부담/가역성") |
| 비용 수치 | 실측 없음 | 실측 없음. 시간/인건비 수치는 이 ADR이 만들지 않는다 |

### provider-independent 계약 스키마 (PROPOSED)

**PROPOSED, 구현 아님, 소유자 승인 필요.** 위 "Provider adapter 경계"의 여섯 책임을 작업별 입력/출력/멱등 키/증거로 형식화한 초안이다. 새 API, 환경 변수, 파일 포맷을 현재 존재하는 것으로 만들지 않는다. 공통 입력은 `cluster_id`, provider 식별자, topology(master/worker 수), 네트워크/CIDR, Kubernetes 목표 버전, air-gap bundle 참조, `operation_id`이다. 비밀값과 join token은 입력/증거에 넣지 않는다.

| adapter 책임 | 입력 | 출력 | 멱등 키 | 증거 | 대응 상태 전이 | 현재 이미 충족하는 부분 |
|---|---|---|---|---|---|---|
| `validate` | 공통 입력 | 통과/거부 + 사유 | `operation_id` (부작용 없음) | 거부 사유 코드 | 모든 작업의 `Requested` 직후 (`Preflight`, `CapacityCheck`, `AccessPreflight`) | Vagrant: 잘못된 `NARWHAL_TOPOLOGY`와 기록된 토폴로지 불일치 거부 (`Vagrantfile:67-91`). Kakao: 변수 validation (`variables.tf:32-50`), `STAGE_DIR` 검증 (`provision-kakao.sh:43-52`) |
| `plan` | 공통 입력 + 관측된 인프라 | 생성/변경/삭제 대상 자원 ID 목록 | `cluster_id` + 요청 topology 해시 | 계획 목록 (대상 외 자원 비포함 확인) | `Create`의 `InfrastructureProvisioning` 진입 전, `Scale`의 `CapacityCheck`, `Decommission`의 `OwnershipCheck` | Kakao: `tofu plan`/state가 자원 목록의 source of truth, `csp/kakao-cloud/terraform/destroy-all.sh`가 `tofu destroy`(`:76`)로 plan을 보여주고 "yes" 확인을 받음 (`:21`, `:25`가 동작을 기술, 삭제 대상 수 출력 `:53`). `-auto-approve`는 확인을 건너뜀 (`:26`) |
| `provision_nodes` | plan 결과 | 노드 자원 ID, 주소 | `operation_id` + 노드 이름 | 자원 ID와 생성 완료 관측 | `InfrastructureProvisioning → InfrastructureReady`, `NodesProvisioning` | Vagrant: `scripts/up.sh`가 "not created"만 `vagrant up` (`up.sh:12`, `404-405`). Kakao: OpenTofu apply. 중복 생성 방지는 provider 상태에 의존 |
| `discover_nodes` | `cluster_id` | 노드 이름/주소/역할 목록 | 읽기 전용 | 관측 시각과 자원 ID | `InfrastructureReady`, `NodesJoining`, `HealthChecked` | Kakao: `tofu output`으로 주소를 읽음 (`provision-kakao.sh:64-72`) |
| `remove_nodes` | 대상 노드 ID (drain 완료 후) | 제거된 자원 ID | `operation_id` + 노드 ID (삭제 전 소유자 재확인) | 제거 전후 자원 목록 | `NodesDraining → NodesRemoving → InfrastructureRemoving` | 부분: Kakao `worker_count` 감소 후 apply. drain/`kubeadm reset` 자동화는 확인되지 않음 |
| `destroy_cluster_infrastructure` | `cluster_id`, 보존 결정 | 삭제된 자원 목록, 남은 자원 | `cluster_id` | 삭제 후 state 확인 | `Decommission`의 `InfrastructureRemoval` | Kakao: `csp/kakao-cloud/terraform/destroy-all.sh` (guard 해제, 삭제, trap으로 복원; R292). Vagrant: `vagrant destroy`는 `up.sh`가 래핑하지 않음 |

부트스트랩 단계 멱등성은 adapter 밖의 공통 단계에 이미 일부 있다: `02-init-cluster.sh:332-333` (admin.conf가 있으면 init 건너뜀), `02-join-worker.sh:67-68` (kubelet.conf가 있으면 join 건너뜀), Kakao 단계 sentinel (`provision-kakao.sh:31-32`, `FORCE=1`). 공통 runner의 상태 저장소, 동시성 제어, 감사 기록, health gate evaluator는 없으며 위 "결과 및 미결 사항"의 설계 항목으로 남는다.

### 하위 호환성

- 기본값은 바뀌지 않는다. `scripts/cluster/*`의 `PROVIDER`는 미설정이면 `vagrant`이고 `kakao`일 때만 분기한다 (예: `02-init-cluster.sh:317`, `02-join-control-plane.sh:85`). 같은 분기 지점은 이 밖에도 있다 (예: `scripts/cluster/00-kube-vip.sh:15`, `08-1-networking.sh:20`, `08-6-tls-routes.sh:124`, 반대 조건 `!= "kakao"`는 `02-init-cluster.sh:339`, `:402`). `scripts/up.sh`의 `PROVIDER`(기본 `vmware_desktop`, `up.sh:25`)는 Vagrant 하이퍼바이저 provider 이름이며 위 분기 변수와 이름만 같다. 둘을 합치거나 값을 바꾸지 않는다.
- `NARWHAL_TOPOLOGY` 미설정/빈 값은 `ha`이고 기록된 토폴로지가 있으면 그것을 유지하며 `single`/`ha` 외 값은 거부한다 (`Vagrantfile:67-76`). 기존 단일 클러스터(`single`) 설치와 `ha` 설치는 이 ADR의 어떤 항목으로도 경로가 바뀌지 않는다.
- Kakao 경로(`provision-kakao.sh`, OpenTofu, `csp/kakao-cloud/terraform/destroy-all.sh`)는 이 ADR로 바뀌지 않는다. 계약이 구현될 때도 기존 호출 방식은 유지하고 공통 runner는 그것을 감싸는 방향으로만 추가한다 (위 "마이그레이션" 1-2항).
- 이를 지키는 기존 회귀 검사 (`scripts/test/regression-check-kakao.sh`): R342 (Vagrant HA/single 정의, 빈 값 = ha, 기록 우선, 가드; `check-single-node-topology.py`), R344 (single 전용 MetalLB 제외 수렴; `check-single-lb-announce.py`), R17 (metallb 템플릿이 `provider=kakao`일 때만 제외), R31 (`provision-kakao.sh`의 `AIRGAP` 전달), R290 (Kakao `provision-kakao.sh`의 phase2+oidc 연결), R292 (`csp/kakao-cloud/terraform/destroy-all.sh` 동작 harness). 이 검사들은 계약 구현 시에도 그대로 통과해야 한다. 이 ADR 본문은 어떤 검사에도 고정되어 있지 않다 (`scripts/test`에서 이 파일 참조 없음).

### 이슈 #14 AC 대응

| AC | 상태 | 근거 |
|---|---|---|
| CAPI 도입 타당성 ADR 작성 | 충족 | 이 문서 (2026-09-29 채택, #266). 결정은 CAPI 미도입 유지 |
| shell provisioning과 CAPI 기능/운영비용 비교 | 충족 (정성) | "대안 비교", "운영 비용 비교 보강". 수치 실측과 CAPI provider 이미지 목록은 미조사 |
| Bare Metal/VM/HCI provider 요구사항 정의 | 부분 충족 | 위 표. 현재 지원 상태와 후보 이름까지만, provider 기능은 미조사 |
| provider-independent Cluster API 계약 정의 | 부분 충족 (PROPOSED) | 위 스키마 초안. 소유자 승인과 구현 전 |
| 기존 단일 클러스터 설치와 backward compatibility 보장 | 충족 (문서 조항) | "하위 호환성". 보장은 기존 R-check가 담당 |
| 도입 결정 시 PoC로 create/scale/upgrade/delete 검증 | 열림 | CAPI 도입이 결정되지 않아 조건부. 재검토 조건은 "마이그레이션과 재검토 조건" 4항 |
| 산출물: API model, PoC, migration plan | 열림 | API model은 PROPOSED 초안만. PoC와 migration plan(CAPI 전환)은 도입 결정 후 |

채택된 결정은 변하지 않는다.

## 결과 및 미결 사항

- 단기적으로 익숙하고 검증된 provider별 실행기를 보존하며, 사용자 요구를 state/gate/retry 계약으로 먼저 정리할 수 있다.
- runner 상태 저장소, lifecycle 진입점, `cluster_id`와 topology의 source of truth, operation 동시성 제어는 구현 설계가 필요하다.
- 자동 rollback은 일반적인 노드/클러스터 복구로 가정하지 않는다. Upgrade는 backup 확인 후 실패 시 정지하고, 복구는 명시적 restore 또는 이전 버전 절차가 지원되는 경우에만 수행한다.
- 자동화된 3-control-plane 및 worker 증감/upgrade/heal 검증, backup 복구 검증, 실측 배포시간, CAPI air-gap completeness는 미수행이다.
- Portal/Next.js lifecycle UI/API, 새 외부 API나 환경 변수, CAPI 설치/운영, 다른 클라우드 provider, Velero의 cluster 전체 복구 능력 주장은 이 결정 범위 밖이다.
