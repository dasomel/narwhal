# Kubernetes 및 OSS 호환성 행렬과 지원 정책

[English](compatibility-matrix.md) | 한국어

이 문서는 저장소에 선언된 버전 조합과 검증 증거를 구분한다. 설치 pin은 실제 배포 입력의 근거이고, 그 자체로 호환성 시험이나 upstream 지원 보증을 뜻하지 않는다. 현재 release 식별자별 검증 결과를 저장하는 자동화된 matrix는 없다.

## 상태 정의

| 상태 | 판정 기준 |
|---|---|
| `pinned` | 설치 스크립트 또는 GitOps manifest가 버전을 고정한다. 호환/지원 판정은 아니다. |
| `declared-compatible` | `VERSIONS.md`가 호환 범위를 선언했으나 이 문서에서 조합별 시험 증거를 확인하지 못했다. |
| `tested-static` | 저장소 정적 검사에서 해당 pin 및 manifest 조건이 통과했다. 런타임 호환 증거는 아니다. |
| `tested-runtime` | 지정된 Narwhal release, 아키텍처, 클러스터에서 시나리오를 실제 실행하고 결과를 기록했다. 현재 이 문서 작성 근거에서는 해당 조합 기록을 확인하지 못했다. |
| `deprecated` / `unsupported` | 각각 제거 계획이 승인된 상태 / 정책상 배포를 거부하는 상태. 판정 근거와 유효일이 필요하다. 컴포넌트별 선언 상태는 [compatibility-matrix.json](compatibility-matrix.json)의 `supportPolicy`에 기록하며 아래 "지원 등급 기록" 절을 따른다. |

현재 버전 표의 `pinned`는 지원 상태 `supported`와 동의어가 아니다. EOL/EOS 날짜는 upstream 및 제품별 수명주기 근거로 확인해야 한다. 확인하지 못한 날짜는 `unknown`으로 둔다.

## 현재 저장소 pin 인벤토리

버전은 [VERSIONS.md](../../VERSIONS.md)의 선언과 설치 소스가 함께 확인되는 값을 기재했다. `Direct source`는 실제 적용 위치를 특정하며, 추가 세부 pin은 해당 파일과 `VERSIONS.md`를 확인한다.

| 계층 / 컴포넌트 | 현재 선언 pin | Direct source / 비고 | 상태 |
|---|---|---|---|
| Kubernetes | `v1.38.0`; kubeadm/kubelet/kubectl도 `K8S_PATCH_VERSION`(`v1.38.0`)으로 설치됨 (`VERSIONS.md`의 kubeadm/kubelet/kubectl 행이 같은 값이며 `check-version-consistency.sh`가 함께 검사한다) | `Vagrantfile`의 `K8S_PATCH_VERSION`, `scripts/common/03-k8s-install.sh`, `scripts/cluster/02-init-cluster.sh`. control plane과 node 도구 patch가 서로 다르게 선언됨 | pinned (2026-12-17부터 기본값; 업그레이드 경로는 2026-12-17 실제 검증, single-node `vagrant-narwhal`은 `scripts/ops/upgrade-k8s.sh` 두 번으로 `v1.37.4`를 거쳐 현재 `v1.38.0`; 신규 설치는 정적 검증만); skew 별도 gate 필요 |
| OS | Ubuntu `26.04 LTS`; Vagrant box `v0.3.1` (vmware_desktop arm64, GitHub Pages catalog) | `Vagrantfile`의 box 및 `box_version` pin; Kakao 노드 OS가 이 값과 같다는 보장은 없음. 지원 OS는 Ubuntu `24.04`/`26.04`뿐이며 `scripts/common/lib.sh`의 `require_supported_os`(D-959-OS-GUARD, R462)가 노드 apt 스크립트 5개(Vagrant)와 Kakao ssh 사전점검(`scripts/cloud/lib-ssh.sh`)에서 노드를 바꾸기 전에 그 밖의 OS를 거부한다. 다른 Ubuntu 릴리스를 일부러 시험하려면 운영자 호스트에서 `NARWHAL_ALLOW_UNSUPPORTED_OS=1`을 export(노드로 전달, 경고 출력, 미지원). Rocky/RHEL 지원은 범위 밖(#299) | pinned (Vagrant) |
| containerd | Ubuntu 24.04/26.04 모두 distro default `2.x` (1.7 계열 pin 없음) | `scripts/common/02-containerd.sh`는 `CONTAINERD_VERSION` 미설정 시 저장소 기본값을 설치하고 실제 설치 버전을 출력. Ubuntu 26.04(Resolute) apt archive(amd64/arm64, 2026-12-14 확인)는 `2.2.2-0ubuntu1.2`를 제공하며 2.4 패키지는 없음; 2.2.2는 `config.toml` `version = 3` 사용. 고정 patch가 아님 | unpinned runtime version |
| CNI | Cilium `v1.20.5`; CLI `v0.20.3`; Hubble `v1.20.5` | `scripts/cluster/03-cni-install.sh`; `CNI_PLUGIN`은 기본 `cilium`, 스크립트에는 Calico 대체 pin도 존재 | pinned (기본 경로) |
| APISIX / ingress | APISIX app `3.21.0`, chart `3.1.0`; Ingress Controller `1.8.4` | GitOps `apisix.yaml`, ingress controller 세부는 `VERSIONS.md` 및 관련 manifests | pinned; chart 3.1.0 e2e CI는 Kubernetes `v1.37.0` 테스트 (`apache/apisix-helm-chart` `.github/workflows/ci.yaml` `apisix-3.1.0`), Narwhal 1.36/1.37 미검증; controller 2.2.0은 `docs/runbooks/apisix-ingress-2x-migration.md` 사유(`GatewayProxy`, experimental Gateway API CRDs, ADC full-sync 전환)로 frozen |
| Istio ambient | Istio, `istio-cni`, `ztunnel` `v1.32.1` | `gitops/charts/narwhal-apps/templates/istiod.yaml`, `gitops/charts/narwhal-apps/templates/istio-cni.yaml`, `gitops/charts/narwhal-apps/templates/ztunnel.yaml`; 순서: istiod → istio-cni → ztunnel | pinned |
| CSI / storage | NFS CSI chart `4.13.6`; SeaweedFS chart `4.58.0` / app `v4.58` | `scripts/cluster/04-addons.sh`, `gitops/charts/narwhal-apps/templates/seaweedfs.yaml`, `scripts/cluster/08-4-storage.sh`; NFS CSI `4.13.6` and SeaweedFS `4.58.0` are separate chart pins | pinned |
| Identity / secrets | Keycloak 및 Operator `26.8.3`; OpenBao chart `0.30.8` / app `v2.7.3` | `scripts/cluster/11-keycloak.sh`, GitOps `openbao.yaml`, `VERSIONS.md` | pinned; upstream은 Kubernetes 1.30+를 최초 테스트 버전으로 명시(chart `kubeVersion >= 1.30.0-0`, openbao-helm README); 1.36/1.37은 명시 없음, untested |
| GitOps | Argo CD `v3.6.7`; Gitea `v28.4.0` / chart `12.7.0` | `scripts/cluster/13-argocd.sh`, `scripts/cluster/12-gitea.sh` | pinned; Gitea/차트는 Kubernetes 지원 버전을 명시하지 않음(chart 12.7.0 README·Chart.yaml에 없음): 1.36/1.37 untested |
| Registry | Harbor `v2.16.0`, chart `1.20.0` | `gitops/charts/narwhal-apps/templates/harbor.yaml`; 공식 멀티아키 이미지 7종(docker.io/goharbor 공식 이미지; redis-photon 대신 valkey-photon) 고정, exporter 비활성 상태는 `VERSIONS.md` 설명 참조 | pinned; chart 1.20.0 CI는 Kubernetes 1.35-1.37을 명시(harbor-helm integration workflow)하나 Narwhal에서 실행하지 않음: 1.36/1.37 untested |
| Observability | kube-prometheus-stack chart `96.4.0`; Loki chart `22.2.0`; Tempo app `v3.1.2` / chart `3.2.2`; Alloy chart `4.6.4`. VERSIONS.md-only: Loki app `v3.7.11` | `gitops/charts/narwhal-apps/templates/prometheus-stack.yaml`, `loki.yaml`, `tempo.yaml`, `k8s-monitoring.yaml`, `VERSIONS.md`; Loki app version is recorded in `VERSIONS.md` | pinned; VERSIONS.md-only token WARN; Loki chart `kubeVersion >= 1.25.0-0`(chart `22.2.0` Chart.yaml), Tempo chart `3.2.2`는 `kubeVersion`을 선언하지 않음; 두 프로젝트 모두 1.36/1.37 지원을 명시하지 않아 untested; Tempo 3 상향은 `docs/runbooks/tempo-3-upgrade.md`의 block audit으로 게이트 |
| Backup | Direct chart `12.2.6`; AWS plugin image `v1.15.0`; VERSIONS.md-only app `v1.19.0` | `gitops/charts/narwhal-apps/templates/velero.yaml`, `scripts/cluster/08-4-storage.sh`, `VERSIONS.md`; chart and plugin are direct source pins; `VERSIONS.md` records the Velero app version | pinned; app version WARN |
| Portal | Direct Narwhal Portal image `1.1.43`, Valkey `9.2.2-alpine`; VERSIONS.md-only Next.js `16.5.1` | `gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml`, `scripts/cluster/13-argocd.sh`, `gitops/resources/openbao-backup.yaml`, `VERSIONS.md`; 매니페스트와 스크립트는 Portal 이미지와 Valkey `9.2.2-alpine`(`manifest-pin` 다이제스트)을 고정하고 `VERSIONS.md`만 Next.js 버전을 기록한다 | pinned; framework version WARN; Valkey upstream은 Kubernetes 지원 버전을 명시하지 않음(`valkey-io/valkey`, `valkey-io/valkey-container`): 1.36/1.37 untested |
| 런타임 보안 | Falco chart `9.2.2` / app `0.45.2`; falcosidekick `2.35.1` | `gitops/charts/narwhal-apps/templates/falco.yaml`, `VERSIONS.md`; `modern_ebpf` driver, 룰(falco-rules)과 container 플러그인은 Falco 이미지에 내장되고 falcoctl은 비활성(air-gap). falcosidekick subchart 0.14.1은 Chart.yaml에 appVersion 2.31.1을 적고 기본 이미지는 2.32.0이지만 D-FALCO-SIDEKICK로 2.35.1을 핀하며 Alertmanager endpoint는 api/v2/alerts(Alertmanager 0.27+는 v1에 410). 커널 7.0(Ubuntu 26.04 Vagrant)은 upstream 이슈/릴리스 근거만 있고 이 저장소 노드에서는 관측되지 않음 | pinned; 커널 7.0 미검증 |
| 기타 주요 add-ons | Direct: cert-manager chart `v1.21.3`; CNPG app `v1.31.0` / chart `0.30.0`; Kyverno chart `3.10.0`; MetalLB chart `v0.16.2`; metrics-server app `v0.9.1`; Headlamp chart/app `v0.46.0`; Chaos Mesh chart/app `v2.8.10`. VERSIONS.md-only: Kyverno app `v1.20.0`, metrics-server chart `3.14.0` (앱 0.9.0 포함; 0.9.1 차트는 아직 없음; 설치는 매니페스트를 사용하므로 영향 없음) | `gitops/charts/narwhal-apps/templates/cert-manager.yaml`, `gitops/charts/narwhal-apps/templates/kyverno.yaml`, `gitops/charts/narwhal-apps/templates/metallb.yaml`, `gitops/charts/narwhal-apps/templates/headlamp.yaml`, `gitops/charts/narwhal-apps/templates/chaos-mesh.yaml`, `scripts/cluster/04-addons.sh`, `scripts/cluster/07-cnpg.sh`, `VERSIONS.md`; only the labelled VERSIONS.md-only tokens rely on that inventory | pinned; VERSIONS.md-only tokens WARN |

전체 세부 버전과 예외 사유는 [VERSIONS.md](../../VERSIONS.md)가 우선 참조다. 거기에 있는 compatibility 표는 아래 선언 범위로만 취급하며 tested 조합 표로 읽지 않는다.

## 선언된 Kubernetes 호환 범위와 skew

`VERSIONS.md`의 현재 compatibility 표는 다음 범위를 선언한다.

| Kubernetes minor | Cilium | csi-driver-nfs | Istio |
|---|---|---|---|
| `v1.38` | `v1.20+` | `v4.13+` | `v1.32–v1.32` |
| `v1.37` | `v1.20+` | `v4.13+` | `v1.32–v1.32` |
| `v1.36` | `v1.20+` | `v4.13+` | `v1.30–v1.32` |
| `v1.35` | `v1.19+` | `v4.13+` | `v1.29–v1.32` |
| `v1.34` | `v1.17+` | `v4.11+` | `v1.28–v1.30` |
| `v1.33` | `v1.16+` | `v4.10+` | `v1.27–v1.29` |

이 표는 runtime 결과, release별 지원 기간, 다른 component의 호환성을 담지 않는다. `v1.35`와 `v1.36`의 최소 버전 행은 현재 pin(`Cilium 1.20.5`, CSI `4.13.6`, Istio `1.32.1`)과 일치하지만 Narwhal 통합 시험 증거로 승격하지 않는다. `v1.36`은 upstream 호환 표(`Cilium 1.20`은 `1.33-1.36` 시험, <https://docs.cilium.io/en/stable/network/kubernetes/compatibility/>; `Istio 1.30-1.32`는 `1.36` 포함; `csi-driver-nfs 4.13+`는 `1.21+` GA) 근거로 선언적 호환만 기록하며 live cluster 기준 **untested**다. `v1.37` 행(`1.36.8` -> `1.37.4` -> `1.38.0` 업그레이드의 중간 단계)과 `v1.38` 행(2026-12-17부터 기본값)은 정적 선언일 뿐 `tested-runtime`이 아니다. Cilium 셀 `v1.20+`는 고정된 Cilium `1.20.5`가 해당 minor에 머무를 수 있게 할 뿐이며 Cilium `1.20` + Kubernetes `1.37`/`1.38`은 **upstream 미시험**이다(Cilium `1.20` 매트릭스는 `1.33-1.36`, `main`은 `1.34-1.37`, GA `1.21`은 아직 없음). Istio 셀이 `v1.32`뿐인 것은 `1.37` 지원이 기록된 minor가 `1.32`뿐이기 때문이며(2026-12-14 확인) `1.38`에 대한 Istio 명시는 찾지 못했다. Istio `1.32.1`의 waypoint Gateway 컨트롤러 이슈 istio/istio#61940(Kubernetes 1.36+에서 관리형 Gateway deployment 컨트롤러 정지; 수정 PR은 2026-12-16 master 병합, `1.32.1`에는 없음)은 저장소의 `istio-waypoint` Gateway에 이미 `1.36`에서 적용된다. cert-manager `v1.21.3`은 `1.36`까지만 지원을 명시한다. `vagrant-narwhal`의 `v1.38.0` 2단계 업그레이드는 2026-12-17에 실제 실행되었고(두 단계 모두 PASS), 이는 single-node 토폴로지의 업그레이드 경로 결과일 뿐 Cilium, cert-manager, Istio의 지원 진술이 아니다. `1.38` 신규 설치, HA, airgap, conformance 실행은 수행하지 않았다.

Kubernetes skew 판정은 각 upgrade 대상 버전의 upstream 공식 정책을 기준으로 해야 한다. 저장소에서 확인되는 사실은 `scripts/common/03-k8s-install.sh`가 kubeadm·kubelet·kubectl을 모두 `K8S_PATCH_VERSION`(`1.38.0`)으로 설치하고 `scripts/cluster/02-init-cluster.sh`도 `v1.38.0`을 기록한다는 것이며, 따라서 설치 pin 사이 skew는 0이다. `VERSIONS.md`의 세 행은 과거 `1.35.5`로 드리프트했으나 정정되었고 `check-version-consistency.sh`가 같은 pin과 비교한다. **PROPOSED:** 사전 검사기는 control-plane, kubeadm, kubelet, kubectl의 minor/patch 관계를 지원 upstream skew 규칙과 비교하고, 정책 근거 버전이 없거나 차이가 허용 범위를 벗어나면 `BLOCKED`로 종료한다. 이 문서는 upstream 허용 범위를 자체적으로 재정의하지 않는다.

## 지원 정책과 upgrade 순서

1. Narwhal release의 구성은 Git commit과 적용 대상(ARM64 Vagrant 또는 AMD64 Kakao)을 함께 식별한다. commit만으로 live runtime 상태를 추정하지 않는다.
2. 지원 후보 조합은 모든 직접 pin, chart의 실제 app image override, 아키텍처, OS 및 runtime 버전을 기록한다. 확인할 수 없는 버전은 추정하지 않고 `unknown` 처리한다.
3. 다음 순서로 호환성을 판단한다: Kubernetes/control plane → CNI → CSI/storage 및 SeaweedFS → cert-manager → APISIX/Istio → Argo CD/GitOps → Keycloak/OpenBao → Harbor → observability → Velero → Portal/add-ons. 이는 [upgrade-orchestration.md](upgrade-orchestration.md)의 dependency wave를 요약한 순서이며 각 컴포넌트의 실행 절차를 대체하지 않는다.
4. 먼저 `declared-compatible`과 skew gate를 통과하고, 다음 static manifest/chart 및 offline artifact 검사, 이후 target architecture의 runtime health 및 smoke evidence를 기록한다. 미통과/미실행 상태는 지원 조합으로 표시하지 않는다.
5. 한 wave가 실패하거나 증거가 불완전하면 다음 wave 진입을 차단한다. Kubernetes upgrade는 provider/node drain 계획과 별도 승인된 작업이 필요하다. `docs/common/upgrade-orchestration.md`의 cert-manager pilot은 정적 GitOps pilot이며 live upgrade 실행이나 자동 rollback을 증명하지 않는다.

**지원 등급 기록 (D-26-SUPPORT-POLICY, D-26-DECLARED-STATUS):** `supported` / `maintenance` / `deprecated` / `unsupported` / `unknown`은 `compatibility-matrix.json`의 `supportPolicy`에 컴포넌트별 minor 단위로 *선언*한다. 상태는 날짜로 자동 계산하지 않는다. 이 등급은 upstream 수명주기 선언이며 Narwhal의 조합별 runtime 시험 통과를 뜻하지 않는다(`tested-runtime` 증거와 별개). `unknown`은 데이터 부재이지 지원 승인이 아니다. 검증기(R238)는 `supportPolicy.asOf`를 기준으로 모순만 잡아 CI가 날짜에 따라 깨지지 않게 한다.

## 오프라인 검증 경로

현재 가능한 offline 검사는 고정된 repository 입력의 정합성 및 번들 내부 완전성 검사다. 외부 registry나 upstream EOL 확인이 필요한 단계는 offline 증거가 아니다.

| 목적 | 명령/입력 | 판정 범위와 제한 |
|---|---|---|
| 대표 버전 동기화 | `scripts/ci/check-version-consistency.sh` | `VERSIONS.md`와 Kubernetes, Cilium/CLI, Argo CD, Keycloak, APISIX chart pin 중 일부를 비교한다. 전체 component matrix 검사가 아님 |
| air-gap image 목록과 번들 | `scripts/airgap/09-verify-bundle-completeness.sh --bundle <bundle-dir>` | images.txt, manifest, OCI layout, `image-digests.tsv` 대응 및 실제 번들 파일을 검사한다. source image가 올바른 Kubernetes 조합인지 판정하지 않음 |
| chart 참조/소스 검사 | `scripts/airgap/lib/check-required-charts.py`, `scripts/airgap/lib/check-chart-upstream-sources.py` | 설치 참조의 번들 chart/version 커버리지와 upstream source mapping을 검사한다. chart 실행 성공/호환성은 보장하지 않음 |
| manifest 정적 회귀 | `scripts/test/regression-check-kakao.sh --static` | repo 전용 정적 회귀 검사. `--runtime` 없는 실행은 클러스터 health 증거가 아님 |
| upgrade 순서/정적 pilot | `scripts/cluster/preflight-cert-manager-upgrade.sh` | cert-manager GitOps shape만 확인한다. 다른 컴포넌트 upgrade 승인 게이트가 아님 |

**PROPOSED offline matrix gate:** release manifest와 air-gap bundle을 입력으로 받아 모든 component의 기대 chart/image/binary pin을 실제 local artifact metadata/digest와 비교한다. 외부 접속 금지를 만족하는 격리 실행에서 `PASS`를 내고, 누락/중복/미정 pin, 지원 범위 미기재, digest 불일치, 필수 정적 회귀 실패에는 0이 아닌 종료 코드를 반환해야 한다. 출력에는 release id, git commit, architecture, 각 component의 expected/resolved version 및 digest, 검사 이름/결과, 실패 사유를 기록한다. 현재 저장소에는 이 통합 checker나 release별 evidence schema가 없다.

## 지원 등급 기록 형식

`compatibility-matrix.json`(`schemaVersion` 2)의 최상위 `supportPolicy`가 구현된 기록이다. `supportedRows`와 `pinned`의 의미는 그대로이며, #47 분석기와 업그레이드 번들 검사가 읽는 필드는 바뀌지 않았다. 두 소비자는 `schemaVersion`을 읽지 않으므로 값을 1에서 2로 올렸고, 형식 고정은 R238 검증기만 한다.

```json
"supportPolicy": {
  "asOf": "YYYY-MM-DD",
  "components": {
    "<component>": {
      "source": "https://...", "checkedAt": "YYYY-MM-DD", "policy": "<근거 요약>",
      "releases": { "<minor>": {"status": "supported", "eol": "YYYY-MM-DD|null", "recommendation": "stay"} }
    }
  }
}
```

- 대상 컴포넌트는 `kubernetes`, `cilium`, `csi-driver-nfs`, `istio`이고, 각 pin의 minor와 `supportedRows`가 가리키는 minor를 포함한다.
- `eol`은 출처가 날짜를 게시한 경우만 채운다. 미게시는 `null`(표에서는 `unknown`)이다. 선택 필드 `maintenanceFrom`은 upstream의 maintenance 시작일, `reason`은 EOL 전에 `unsupported`로 둔 사유다.
- `recommendation`은 `stay`, `upgrade-to:<minor>`(같은 컴포넌트에서 자기보다 높은 minor이고 supported/maintenance여야 함), `no-upstream-policy` 중 하나다. `deprecated`는 네 upstream 모두 해당 개념을 게시하지 않아 현재 데이터에서 쓰지 않지만 enum에는 남겨 둔다. Kubernetes 1.36(`v1.36.8`, maintenance 2027-04-28, EOL 2027-06-28)은 2026-12-17 업그레이드 전 live 클러스터의 minor, Kubernetes 1.37(`v1.37.4`, maintenance 2027-08-28, EOL 2027-10-28)은 업그레이드 중간 단계, Kubernetes 1.38(`v1.38.0`, GA 2026-12-16, maintenance 2027-12-28, EOL 2028-02-28)은 기본값이자 live 클러스터의 현재 minor이며 셋 모두 `supportedRows`에 선언한다(Cilium 1.20은 1.37/1.38 upstream 미시험).
- `releaseDates`와 `coolingExceptions`(선택 최상위 키, `scripts/ops/upgrade-k8s.sh`가 읽음, D-K8SUP-COOLING / D-K8SUP-COOLING-OWNER): `releaseDates`는 정확한 `vX.Y.Z`를 ISO 릴리스 날짜에 매핑해 7일 쿨링 게이트가 `--release-date` 없이 동작하게 한다. `coolingExceptions`는 정확한 `vX.Y.Z` 하나를 `{decidedOn, reason}`에 매핑해 그 버전만 7일 창을 통과시키며 게이트 사유는 큰 `COOLING EXCEPTION` 문구로 남는다. minor·범위와는 절대 일치하지 않고, 빈 `reason`은 fail-closed이며, 다른 최신 버전은 계속 실패한다. 유일한 항목은 `v1.38.0`(소유자 결정 2026-12-13/17: OSS 업그레이드에 쿨링 없음; 2026-12-23에 성숙하므로 그 뒤에는 삭제 대상)이다. 검증기(R238)는 정확한 키, ISO `decidedOn`, 비어 있지 않은 `reason`, 같은 버전의 `releaseDates` 항목을 요구한다.
- 1.33/1.34는 이미 EOL이지만 #47 분석기(R467)의 입력이 바뀌지 않도록 `supportedRows`에서 빼지 않고 `unsupported`로만 표기한다. 선언 행 표는 호환 범위이고 지원 상태는 아래 표가 담당한다.
- 검증기 FAIL: pin의 minor가 정책에 없거나 `unsupported`, `source`/`checkedAt` 누락, `eol`이 `asOf` 이하인데 `supported`/`maintenance`/`deprecated`, `asOf` 이후 EOL인데 사유 없는 `unsupported`, `supportedRows`의 Kubernetes minor와 각 컴포넌트의 min/max 경계 minor가 정책에 없음(범위 안쪽 minor는 upstream minor 목록이 없어 강제하지 않는다), 컴포넌트 pin이 해당 Kubernetes 행의 범위 밖, 아래 표와 JSON 불일치, 정책에 없거나 supported/maintenance가 아니거나 자기보다 높지 않은(같은 minor 포함) `upgrade-to` 대상. WARN(rc 0): pin의 EOL이 `--now`(기본 `asOf`)로부터 30일 이내(EOL 이후 포함), `checkedAt`이 `asOf`보다 90일 넘게 오래됨, 지원 상태인데 `eol`이 null, pin의 status가 `unknown`, `maintenanceFrom` 이후인데 status가 `supported`, pin의 `upgrade-to` 대상이 현재 Kubernetes 행의 `supportedRows` 범위 밖. EOL이 이미 지난 pin은 "passed EOL"로 구분해 표시한다.

## EOL/EOS 데이터와 미해결 범위

아래 표는 `supportPolicy`와 같은 값이며 R238이 JSON과 일치를 검사한다. 출처는 2026-12-08에 원문을 확인한 공식 페이지다. 확인하지 못한 값은 `unknown`이고 날짜를 추정하지 않는다.

| 컴포넌트 | minor | 상태 | EOL | 권고 | 확인일 | 출처 |
|---|---|---|---|---|---|---|
| `kubernetes` | `1.33` | `unsupported` | 2026-06-28 | `upgrade-to:1.35` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.34` | `unsupported` | 2026-10-27 | `upgrade-to:1.35` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.35` | `supported` | 2027-02-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.36` | `supported` | 2027-06-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.37` | `supported` | 2027-10-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `kubernetes` | `1.38` | `supported` | 2028-02-28 | `stay` | 2026-12-17 | `https://kubernetes.io/releases/patch-releases/` |
| `istio` | `1.27` | `unsupported` | 2026-04-07 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.28` | `unsupported` | 2026-07-01 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.29` | `unsupported` | 2026-10-15 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.30` | `supported` | 2026-12-16 | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.31` | `supported` | unknown | `upgrade-to:1.32` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `istio` | `1.32` | `supported` | unknown | `stay` | 2026-12-08 | `https://istio.io/latest/docs/releases/supported-releases/` |
| `cilium` | `1.16` | `unsupported` | unknown | `upgrade-to:1.19` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `cilium` | `1.17` | `unsupported` | unknown | `upgrade-to:1.19` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `cilium` | `1.19` | `supported` | unknown | `upgrade-to:1.20` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `cilium` | `1.20` | `supported` | unknown | `stay` | 2026-12-13 | `https://raw.githubusercontent.com/cilium/cilium/main/README.rst` |
| `csi-driver-nfs` | `4.10` | `unknown` | unknown | `no-upstream-policy` | 2026-12-13 | `https://github.com/kubernetes-csi/csi-driver-nfs` |
| `csi-driver-nfs` | `4.11` | `unknown` | unknown | `no-upstream-policy` | 2026-12-13 | `https://github.com/kubernetes-csi/csi-driver-nfs` |
| `csi-driver-nfs` | `4.13` | `unknown` | unknown | `no-upstream-policy` | 2026-12-13 | `https://github.com/kubernetes-csi/csi-driver-nfs` |

출처별 주의점:

- Kubernetes: 1.35 maintenance 시작 2026-12-28, EOL 2027-02-28(출처 표). `VERSIONS.md`의 1.35 종료일과 일치한다.
- Istio: 정책은 N+2 minor 릴리스 후 6주 지원이며, 1.30의 EOL 2026-12-16은 upstream이 "Expected"로 표기한 값이다. 1.31은 `~Mar 2027 (Expected)`, 1.32는 `~Jun 2027 (Expected)`만 게시되어 날짜가 아니므로 `unknown`이다.
- Cilium: 최근 3개 minor(1.18/1.19/1.20)를 유지하고 그 이전은 EOL로 간주한다. README 표의 날짜 열은 릴리스 날짜이지 EOL이 아니다. 1.16/1.17은 정책상 `unsupported`이나 EOL 날짜는 게시되지 않았다.
- csi-driver-nfs: README에 지원 정책이나 EOL이 없다(호환 표는 Kubernetes `1.21+`과 GA 상태만 적는다). 그래서 `unknown` / `no-upstream-policy`다.

Istio pin은 2026-12-13에 `1.32.1`로 올라갔다(`supportedRows`의 Kubernetes 1.35 행 Istio `max`를 1.32로 갱신했고, upstream은 1.32가 Kubernetes 1.33-1.37을 지원한다고 게시한다). 따라서 1.30의 EOL(2026-12-16, Expected)은 더 이상 pin 경고가 아니다. Kubernetes 1.35는 2026-12-28에 maintenance로 들어가며, 그 날짜 이후(`--now`) status가 여전히 `supported`면 검증기가 `WARN`을 낸다(rc 0). 위 경고들은 모두 `WARN`만 낸다.

나머지 OSS, Ubuntu, containerd, Portal/Next.js 및 add-on의 EOL/EOS는 이 표에 없으며 `unknown`이다.

**PROPOSED:** 매 release마다 component별 EOL/EOS 날짜, upstream 근거 수집일, 교체/업그레이드 권고와 마지막 허용 release를 저장한다. 날짜가 지나거나 근거가 stale한 경우 release support를 재평가하고, 권고는 data migration/API/CRD 변경 및 frozen component 조건을 검토한 뒤 정한다. 특히 APISIX Ingress Controller 2.x, Velero UI, Tempo 2.10.x 전환 조건 등 `VERSIONS.md`의 freeze/hold 사유는 해제 증거가 나오기 전 유지한다.

## 현재 충족되지 않은 issue 항목

- Release별 `tested` 조합을 생성/보존하는 source of truth. `supportPolicy`는 upstream 수명주기 선언이며 조합 시험 증거가 아니다.
- 전체 대상(OS/runtime/ingress/GitOps/identity/registry/observability/backup/Portal/add-ons)의 자동 호환 checker와 지원 상태. 현재 `supportPolicy`는 Kubernetes, Cilium, csi-driver-nfs, Istio만 담는다.
- 위 네 컴포넌트 밖의 EOL/EOS inventory와 정기 갱신 근거. `checkedAt`이 90일을 넘기면 WARN만 낸다.
- air-gap bundle, upgrade prerequisite gate, impact analyzer 및 compatibility 회귀 결과 간 자동 연결. 분석기는 아직 `supportPolicy`를 읽지 않는다.
- 멀티 아키텍처 조합별 live integration 증거. 기존 문서의 bundle completeness 및 static check 결과는 이를 대신하지 않는다.

## 컴포넌트별 Kubernetes 1.36 / 1.37 / 1.38 지원 인벤토리

Narwhal 고정 컴포넌트의 upstream Kubernetes 호환성을 `2026-12-14`에 확인한 결과다. **untested는 untested로 유지한다**: upstream 표시는 `v1.36.8` 또는 `v1.37.4` 실클러스터 검증을 대신하지 않는다. 2026-12-14 갱신: 로컬 single-node 클러스터 `vagrant-narwhal`을 `scripts/ops/upgrade-k8s.sh`로 `v1.35.7`에서 `v1.36.8`로 실제 업그레이드했고, 이후 Argo CD 앱 62/62가 `Synced`/`Healthy`, 비정상 Pod 0, `readyz` ok, `test-sso.sh` 143 PASS / 0 FAIL / 1 WARN이었다. 아래 표의 `single-node live-ok`는 정확히 이 single-node 토폴로지의 플랫폼 전체 실행 결과이며, 컴포넌트별 적합성 시험이나 HA·멀티아키·`v1.37.4`의 근거가 아니다(`v1.37.4`는 계속 `untested`).

2026-12-17 갱신: `v1.38.0`(GA 2026-12-16)이 소유자 요청으로 기본 설치가 되었고 `v1.37.4`는 업그레이드 중간 단계이며, single-node `vagrant-narwhal`의 두 단계 업그레이드는 2026-12-17에 실제 실행되었다(두 단계 모두 PASS, 신규 설치는 수행하지 않음). 모든 `1.37`/`1.38` 셀은 `untested`로 유지한다. `1.38`에 대해 다시 확인한 upstream 진술(2026-12-17 확인, 아래 12-14 행은 그대로): Cilium `v1.20.5`는 `1.33-1.36`만 e2e 시험(v1.20 브랜치 `Documentation/network/kubernetes/compatibility.rst`), `main`은 `1.34-1.37`이고 `1.38`은 없으며 cilium/cilium#50558("Update tests and libraries to v1.38.0")이 열려 있다. cert-manager `v1.21.x`는 `1.33-1.36`; Istio `1.32.1`은 `1.38` 진술이 없고 waypoint Gateway 컨트롤러 이슈 istio/istio#61940는 `1.32.1` 이후에만 수정됨(master PR #63371, release-1.30 백포트 #63388 열림); CloudNative-PG `1.31`은 `1.35-1.37` 지원, `1.38` 시험 없음; Argo CD `3.6`은 `1.34-1.37` 시험; Velero `1.19`는 `1.18-latest` 예상, `1.36.5`/`1.37.1` 시험; kube-prometheus `release-0.19`와 kube-state-metrics `v2.21.0`은 `1.37`까지 기재. Kubernetes `1.38`은 4096비트를 넘는 OIDC JWKS RSA 키도 거부한다(go-jose v4.1.7): 2단계 전에 Keycloak realm 서명 키 크기를 확인한다. 출처: `docs.cilium.io` 호환성 페이지, `cert-manager.io/docs/releases/`, `istio.io/latest/docs/releases/supported-releases/`, `cloudnative-pg` `docs/src/supported_releases.md`, `argo-cd` `tested-kubernetes-versions.md`, `velero` README, `kubernetes/kubernetes` `CHANGELOG-1.38.md`.

| 컴포넌트 | 저장소 Pin | Upstream K8s 지원 | Narwhal 상태 (1.36 / 1.37) | 출처 URL (2026-12-14 확인) |
|---|---|---|---|---|
| Cilium | `v1.20.5` | `1.33–1.36` 시험, `1.37` 미기재 | single-node live-ok / untested | `https://docs.cilium.io/en/stable/network/kubernetes/compatibility/` |
| Istio | `v1.32.1` | `1.33–1.37` 시험 | single-node live-ok / untested | `https://istio.io/latest/docs/releases/supported-releases/` |
| cert-manager | `v1.21.3` | `1.33–1.36` 지원, `1.37` 미기재 | single-node live-ok / untested | `https://cert-manager.io/docs/releases/` |
| Argo CD | `v3.6.7` | `1.34–1.37` 시험 | single-node live-ok / untested | `https://argo-cd.readthedocs.io/en/stable/operator-manual/tested-kubernetes-versions/` |
| Kyverno | `v1.20.0` (chart `3.10.0`) | `1.34–1.37` 시험 | single-node live-ok / untested | `https://kyverno.io/docs/installation/releases/` |
| CloudNative-PG | `v1.31.0` (chart `0.30.0`) | `1.35–1.37` 지원 | single-node live-ok / untested | `https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/main/docs/src/supported_releases.md` |
| Velero | `v1.19.0` (chart `12.2.6`) | `1.18–latest` 예상, `1.36.5`/`1.37.1` 시험 | single-node live-ok / untested | `https://raw.githubusercontent.com/vmware-tanzu/velero/main/README.md` |
| csi-driver-nfs | `4.13.6` | `1.21+` GA (EOL 정책 없음) | single-node live-ok / untested | `https://raw.githubusercontent.com/kubernetes-csi/csi-driver-nfs/master/README.md` |
| metrics-server | `v0.9.1` | `1.34+` (`0.9.x`) | single-node live-ok / untested | `https://raw.githubusercontent.com/kubernetes-sigs/metrics-server/master/README.md` |
| Harbor | `v2.16.0` (chart `1.20.0`) | Chart CI `1.35.8`, `1.36.4`, `1.37.0` 시험 | single-node live-ok / untested | `https://raw.githubusercontent.com/goharbor/harbor-helm/v1.20.0/.github/workflows/integration.yaml` |
| OpenBao | `v2.7.3` (chart `0.30.8`) | Chart `kubeVersion >= 1.30.0-0`, `1.36/1.37` 미명시 | single-node live-ok / untested | `https://github.com/openbao/openbao-helm` |
| Keycloak / Operator | `26.8.3` | minor별 K8s 매트릭스 미게시 | single-node live-ok / untested | `https://www.keycloak.org/operator/installation` |
| kube-prometheus-stack | chart `96.4.0` | Chart `kubeVersion >= 1.25.0-0`, `1.36/1.37` 미명시 | single-node live-ok / untested | `https://raw.githubusercontent.com/prometheus-community/helm-charts/kube-prometheus-stack-96.4.0/charts/kube-prometheus-stack/Chart.yaml` |
| Loki / Tempo | Loki chart `22.2.0`, Tempo chart `3.2.2` | Loki `>= 1.25.0-0`, Tempo 미명시, `1.36/1.37` 미명시 | single-node live-ok / untested | `https://github.com/grafana-community/helm-charts` |
| MetalLB | `v0.16.2` | Chart `kubeVersion >= 1.19.0-0`, `1.36/1.37` 미명시 | single-node live-ok / untested | `https://raw.githubusercontent.com/metallb/metallb/v0.16.2/charts/metallb/Chart.yaml` |
| kube-vip | `v1.3.2` | minor별 K8s 매트릭스 미게시 | single-node live-ok / untested | `https://github.com/kube-vip/kube-vip/releases/tag/v1.3.2` |
| Gateway API | `v1.6.3` | Standard 채널, `1.36/1.37` 매트릭스 미게시 | single-node live-ok / untested | `https://github.com/kubernetes-sigs/gateway-api/releases/tag/v1.6.3` |
| Gitea | `v28.4.0` (chart `12.7.0`) | K8s 버전 제약 미선언 | single-node live-ok / untested | `https://gitea.com/gitea/helm-chart/src/tag/v12.7.0/Chart.yaml` |
| Headlamp | `v0.46.0` | `kubeVersion` 미선언 (`resource.k8s.io/v1` DRA `1.34+`) | single-node live-ok / untested | `https://raw.githubusercontent.com/kubernetes-sigs/headlamp/v0.46.0/charts/headlamp/Chart.yaml` |
| trivy-operator | `0.37.0` (chart `0.39.0`) | `kubeVersion` 미선언 (`1.36` `nodes/proxy` fallback) | single-node live-ok / untested | `https://raw.githubusercontent.com/aquasecurity/trivy-operator/v0.37.0/deploy/helm/Chart.yaml` |
| Falco | `v0.45.2` (chart `9.2.2`) | `kubeVersion` 미선언 | single-node live-ok / untested | `https://raw.githubusercontent.com/falcosecurity/charts/falco-9.2.2/charts/falco/Chart.yaml` |
| Chaos Mesh | `v2.8.10` (chart `2.8.10`) | `1.35–1.37` 지원 (`1.35`, `1.37` e2e 시험) | single-node untested (2.8.10 live trial pending) / untested | `https://raw.githubusercontent.com/chaos-mesh/website/master/src/pages/supported-releases.mdx` |
