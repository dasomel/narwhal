# Narwhal Airgap (폐쇄망) 설치 가이드

Rancher airgap 방식을 Narwhal에 적용한 버전입니다. 외부 인터넷이 차단된 환경에서 프라이빗 레지스트리를 이용해 클러스터를 구축합니다.

## 아키텍처

```
[인터넷 가능 환경]                  [에어갭 내부]
┌─────────────────┐                ┌──────────────────────────┐
│ collect +       │                │ Private Registry         │
│ save images     │ ─── USB/NAS ──▶│ (Harbor / registry:2)    │
│ → tar bundle    │                │         ▲                │
└─────────────────┘                │         │ pull           │
                                   │  ┌──────┴─────┐          │
                                   │  │ Narwhal    │          │
                                   │  │ K8s Cluster│          │
                                   │  └────────────┘          │
                                   └──────────────────────────┘
```

## 아키텍처별 번들 (arm64 / amd64)

한 번들 = 한 아키텍처다(skopeo `--override-arch`가 멀티아치 매니페스트에서 단일
아치를 골라 저장). `AIRGAP_ARCH`로 선택하며, 번들 디렉토리는 아치 접미사가 붙어
서로 덮어쓰지 않는다:

| 대상 | `AIRGAP_ARCH` | 번들 디렉토리(기본) |
|------|---------------|---------------------|
| 로컬 Apple-Silicon Vagrant 클러스터 | `linux/arm64` (기본) | `narwhal-airgap-bundle-arm64` |
| **Kakao Cloud 등 x86_64** | `linux/amd64` | `narwhal-airgap-bundle-amd64` |

`images.txt`(이미지 목록)는 아키텍처와 무관하게 공용이다 — 같은 목록으로 두 아치
번들을 만든다. 저장되는 바이트(OCI 레이어)와 부트스트랩 `registry.tar`만 아치별로
다르다. **Kakao Cloud용 amd64 번들**은 Phase A를 `AIRGAP_ARCH=linux/amd64`로 한 번
더 돌리면 된다(아래 각 명령 앞에 `AIRGAP_ARCH=linux/amd64` prefix). amd64 변형이
없는 이미지가 있으면 `02-save-images.sh`가 그 이미지에서 실패하므로 조기에 드러난다.

## 워크플로우

### Phase A — 인터넷 가능 환경에서 번들 생성

```bash
# 1. 이미지 목록 생성 — 실행 중인 클러스터에서 실제 이미지 세트를 추출 (권장)
#    정적 소스 스캔(인자 없이 실행)은 Helm 차트 기본 이미지를 못 잡아 ~60개 누락되므로
#    반드시 --live 를 사용한다. images.txt 는 이미 이 방식으로 커밋되어 있다. (아치 공용)
./scripts/airgap/01-generate-image-list.sh --live scripts/airgap/images.txt
#    (정적 교차검증용:  ./scripts/airgap/01-generate-image-list.sh > /tmp/static.txt)

# 1b. resolved-digest 테이블 갱신 (narwhal#52 D1-A) — images.txt가 바뀔 때마다 실행.
#     각 태그가 지금 가리키는 다이제스트를 커밋해, 나중에 태그가 레지스트리에서
#     재푸시되면 --check가 그 드리프트를 잡는다. 09-verify-bundle-completeness.sh가
#     이 테이블을 완전성 게이트의 일부로 요구한다.
./scripts/airgap/lib/refresh-image-digests.sh
#    CI/드리프트 감지용:  ./scripts/airgap/lib/refresh-image-digests.sh --check

# 2. 모든 이미지를 로컬 tar 번들로 저장 (skopeo + oci layout)
#    --out 을 생략하면 AIRGAP_BUNDLE_DIR(아치 접미사 자동) 로 저장된다.
./scripts/airgap/02-save-images.sh --list scripts/airgap/images.txt
#    Kakao Cloud(amd64):
#    AIRGAP_ARCH=linux/amd64 ./scripts/airgap/02-save-images.sh --list scripts/airgap/images.txt

# 3. Helm chart 다운로드 (아치 공용 — .tgz 는 아치 무관)
./scripts/airgap/03-save-helm-charts.sh
#    AIRGAP_ARCH=linux/amd64 ./scripts/airgap/03-save-helm-charts.sh   # amd64 번들에도 채우려면

# 4. 바이너리 · OS 패키지
./scripts/airgap/07-save-binaries.sh
./scripts/airgap/07-save-apt-packages.sh

# 5. SBOM 생성 — 번들 조립이 끝난 뒤 마지막에 실행 (내용물을 읽어 목록을 만든다, #53)
#    산출물: sbom.cdx.json (CycloneDX 1.5), sbom.spdx.json (SPDX 2.3), sbom-evidence.json (출처·체크섬 증적)
#    + 각각의 .sha256. 라이선스 판정은 configs/license-policy.json 하나로 하며(--policy로 교체 가능),
#    --commit <sha>를 주지 않으면 소스 커밋은 "unknown"으로 기록된다(도구 저장소 HEAD로 대체하지 않는다).
./scripts/airgap/08-generate-sbom.sh --bundle ./narwhal-airgap-bundle-amd64 --commit "$(git rev-parse HEAD)"
#    OS 패키지(.deb) 라이선스는 07-save-apt-packages.sh가 연결된 빌더에서 저장한 apt/copyright/ 에서
#    읽는다(DEP-5 → SPDX). 이 디렉터리가 없는 옛 번들은 SBOM 생성이 실패하므로 07을 다시 실행한다.
#    DEP-5가 아닌 자유 형식 copyright(libc6, nfs-common, quota 등)는 라이선스가 NOASSERTION이 되어
#    configs/license-policy.json에 package@version 단위의 검토된 예외가 있어야 게이트를 통과한다.

# 6. 완전성 게이트 — release 아티팩트로 취급하기 전 반드시 통과해야 한다 (narwhal#51, #52).
#    images.txt의 이미지 전부가 manifest.txt에 기록되고 oci/ 아래 실제 layout(index.json)이
#    있는지, 그리고 lib/image-digests.tsv에 resolved digest 행이 있는지 1:1로 대조한다.
#    하나라도 빠지면 exit 1 — CI/release에서는 이 결과를 게이트로 써야 한다.
#    (#124) layout 안의 manifest/index/config blob을 sha256으로 재계산하고 layer 존재·크기를
#    확인하며, digest 고정 ref(@sha256:)는 layout 최상위 digest가 pin과 같아야 한다.
#    skopeo copy는 OCI referrer(SBOM/서명/attestation)를 복사하지 않으므로 보존 0건임을
#    stderr(또는 --report FILE의 JSON)에 명시한다 — 실패로 처리하지는 않는다(미해결 AC).
#    (#124) 02가 저장 시점에 기록한 <bundle>/images.digests.json(이미지 → 최상위 digest, layout 경로,
#    플랫폼 모드, skopeo 버전; 정렬·타임스탬프 없음)과 디스크의 layout을 대조한다. 목록에 없는 oci/
#    디렉터리, 항목 없는 이미지, digest/플랫폼 불일치, 비정렬·중복·알 수 없는 필드는 exit 1.
#    (#124) 단일 플랫폼 이미지는 layout의 config blob(os/architecture)이 인벤토리의 collapsed_to와 일치해야
#    하며, 아키텍처 불일치·필드 누락·비객체 config는 exit 1로 차단한다(arm64 이미지를 amd64 번들에 오인 반입 방지).
#    인벤토리 도입 전에 만든 번들은 의도적으로 실패한다 — 02-save-images.sh를 다시 실행해 재생성한다
#    (현재 디스크에서 만든 인벤토리는 디스크 내용을 그대로 보증할 뿐이라 만들지 않는다).
#    05-load-images.sh는 이 파일을 읽지 않으므로 적재 경로는 영향이 없다.
#    주의: 이 인벤토리는 최초 저장 시점을 신뢰하는 방식(trust-on-first-save)이다. layout과 인벤토리를
#    함께 다시 쓸 수 있는 사람은 통과시킬 수 있다 — 우발적 손상·layout 바꿔치기를 잡을 뿐 악의적인
#    번들 생성자를 막지 못하며, 서명이나 외부 고정(pin)은 아직 없다. `tool`(skopeo 버전) 필드는 호스트에
#    따라 달라 파일이 호스트 간에 바이트 단위로 같지 않다. OCI referrer는 여전히 보존되지 않는다.
#    02는 layout 이름이 겹치는 두 ref(`docker.io/a/b:c`와 `docker.io/a_b:c`)나 이번 목록이 만들지 않는
#    기존 oci/ 디렉터리가 있으면 저장 전에 exit 1 한다(아무것도 지우지 않음) — 지우거나 새 --out을 쓴다.
#    (#53) 같은 게이트가 verify-sbom-evidence.py로 SBOM/증적을 검증한다: 체크섬, 출처 연결, 디스크의
#    charts/bin/manifests/apt 파일 sha256 재계산, images.digests.json 대조, 라이선스 정책(--policy FILE,
#    기본 configs/license-policy.json). 번들에 trivy-report.json이 있으면 SBOM 컴포넌트와의 상관관계도
#    강제한다(고아 finding은 exit 1).
./scripts/airgap/09-verify-bundle-completeness.sh --bundle ./narwhal-airgap-bundle-amd64

# 결과: narwhal-airgap-bundle-<arch>/ 폴더를 대상 클러스터로 전송
```

**SBOM (`<bundle>/sbom.cdx.json`)**: CycloneDX 1.5 형식으로 번들 내용물 전체를 나열한다 —
컨테이너 이미지(OCI layout에서 읽은 digest), Helm 차트, .deb, 바이너리, 원격 매니페스트가
각각 sha256과 함께 들어간다. 폐쇄망 반입 시 "무엇을 설치했는가"에 기계적으로 답하기 위한
것이고, 규제 환경에서 요구되는 자료가 대개 이것이다.

두 가지를 알고 써야 한다. **번들 수준 목록이지 이미지 내부 패키지 SBOM이 아니다** —
"apisix 안의 libc 버전" 같은 질문에 답하려면 `oci/` 아래 레이아웃을 대상으로 syft를 돌려
중첩 BOM으로 붙여야 한다. 그리고 **타임스탬프를 넣지 않아 재현 가능하다** — 같은 번들이면
몇 번을 생성해도 파일이 동일하므로, diff가 나면 번들이 바뀐 것이다.

**업그레이드 번들 승격 (#53):** `lib/promote-upgrade-bundle.sh --approved-by <이름> [--policy FILE]`는
staged 번들의 SBOM(`sbom.cdx.json`, `sbom.spdx.json`)과 `sbom-evidence.json`을 항상 검증한다 — 파일이
없으면 승격이 막힌다. 의도적으로 건너뛰려면 `--allow-missing-sbom`을 명시해야 하고, 그 사실은
`promotion-log.jsonl`에 `sbom_verification=skipped`로 남는다. 직전 `promoted/`와의 라이선스 diff에서
새 금지·미검토 라이선스가 나오면 승격이 막힌다.

**번들 전송 (Kakao Cloud):** amd64 번들을 `scp -r` 로 master-1 에 복사한 뒤 그 노드에서
Phase B/C 를 실행한다. 노드는 프라이빗 서브넷이므로 bastion 을 ProxyJump 로 경유한다
(`tofu output bastion_ssh` 가 명령을 그대로 뱉는다). 번들은 약 5.7G 라 전송이 길다.

```bash
cd csp/kakao-cloud/terraform
BASTION=$(tofu output -raw bastion_public_ip)
MASTER1=$(tofu output -json master_private_ips | jq -r '.[0]')
cd -

# 전송 전 무결성 기준값 (전송 후 대상에서 같은 명령으로 대조)
find narwhal-airgap-bundle-amd64 -type f -not -name .DS_Store | sort | \
  xargs shasum -a 256 | shasum -a 256

scp -r -o ProxyJump=ubuntu@"${BASTION}" \
  narwhal-airgap-bundle-amd64 ubuntu@"${MASTER1}":~/
```

### Mirror a pin bump (핀 변경 시 bastion 미러 선반영, narwhal#468)

`images.txt` / `image-digests.tsv` 의 핀을 올리면 **GitOps 반영(라이브) 전에** 새 이미지를 bastion 미러에
digest 로 복사해야 한다. 노드는 상위 레지스트리로 나갈 수 없어, 미러에 없는 핀은 파드가 재스케줄될 때
`ImagePullBackOff` 가 된다(실행 중 파드는 노드 캐시 덕에 멀쩡해 보인다).

```bash
# bastion 에서 (경로는 완전 수식 ref: docker.io/library/busybox, docker.io/<org>/<name>, ghcr.io/...).
# 목적지는 반드시 태그(:<tag>)로 쓴다. @<digest> 목적지는 태그를 만들지 않아 아래 태그 조회와 노드의 태그 pull이 404가 된다.
# --preserve-digests 이므로 태그가 가리키는 manifest digest는 원본과 같다.
skopeo copy --all --preserve-digests \
  docker://<src>@<digest> docker://<mirror>/<path>:<tag>
# 노드에서: 200 + 같은 Docker-Content-Digest 여야 한다
curl -sI -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
  http://<mirror>/v2/<path>/manifests/<tag>
# 전체 대조 (읽기 전용, HEAD 만): MISSING / DIGEST-MISMATCH 가 있으면 exit 1
MIRROR=http://<bastion>:5000 python3 scripts/test/check-mirror-pins.py
# 05-load-images.sh 로 채운 미러라면: ... check-mirror-pins.py --digest-scope pinned
```

05-load-images.sh 로 채운 미러는 일반 이미지를 OCI 로 재직렬화해 digest 가 tsv 와 다르므로
`--digest-scope pinned` 로 `@sha256:` 핀만 digest 대조한다. kaniko 는 선택(개발 도구)이라 WARN 이다.

### Phase B — 에어갭 내부에서 레지스트리 준비

Kakao Cloud 에서는 번들을 복사해 둔 **master-1 에서 실행**한다(bastion 경유 SSH).

```bash
# 4. 임시 부트스트랩 레지스트리 (Harbor 설치 전에 필요한 이미지 호스팅용)
./scripts/airgap/04-bootstrap-registry.sh --addr registry.airgap.local:5000

# 5. 번들 이미지를 레지스트리로 로드
#    --bundle 은 아치 접미사가 붙은 실제 디렉토리를 가리켜야 한다(생략하면
#    AIRGAP_BUNDLE_DIR 기본값이 AIRGAP_ARCH 를 따라간다).
./scripts/airgap/05-load-images.sh --bundle ./narwhal-airgap-bundle-amd64 --registry registry.airgap.local:5000
```

### Phase C — 에어갭 내부에서 Narwhal 클러스터 부팅

```bash
# 6. 모든 노드의 containerd에 mirror 설정 적용
AIRGAP_REGISTRY=registry.airgap.local:5000 ./scripts/airgap/06-configure-mirrors.sh

# 7. 일반 Narwhal 부팅 (VERSIONS 변경 없이 containerd 레벨에서 재작성)
export AIRGAP_REGISTRY=registry.airgap.local:5000

#    로컬 Vagrant:
vagrant up --provider=vmware_desktop

#    Kakao Cloud: vagrant 가 없으므로 각 노드에서 프로비저닝 스크립트를 직접 돌린다.
#    PROVIDER=kakao 가 kube-vip / MetalLB / dnsmasq 등 Vagrant 전용 경로를 건너뛰고
#    Kakao LB + 클라우드 리졸버를 쓰게 만든다 (scripts/up.sh 는 Vagrant 전용이라 사용하지 않음).
export PROVIDER=kakao
sudo -E ./scripts/common/01-prerequisites.sh     # 전 노드
sudo -E ./scripts/cluster/02-init-cluster.sh     # master-1
#    이후 join/Phase 2 순서는 파일명 접두사 순서를 따른다 (docs/common/agent-operational-rules.md "Core flows").
```

## 구성 요소

| 스크립트 | 역할 |
|---------|------|
| `00-config.sh` | 공통 설정 (registry URL, 아키텍처) |
| `01-generate-image-list.sh` | `--live`: 실행 클러스터에서 실제 이미지 세트 추출(권장, 완전). 인자 없음: gitops/스크립트 정적 스캔(불완전, 교차검증용) |
| `02-save-images.sh` | skopeo copy → OCI layout tar |
| `03-save-helm-charts.sh` | Helm chart `.tgz` 번들링 |
| `04-bootstrap-registry.sh` | 부트스트랩 registry:2 배포 (Harbor 설치 전 사용) |
| `05-load-images.sh` | 번들 → 레지스트리 push |
| `06-configure-mirrors.sh` | containerd `hosts.toml` 미러 설정 |

## 이미지 소스 (14개 레지스트리 → 1개 미러)

외부 레지스트리 → 미러 매핑:
- `registry.k8s.io/*` → `<MIRROR>/registry.k8s.io/*`
- `quay.io/*` → `<MIRROR>/quay.io/*`
- `ghcr.io/*` → `<MIRROR>/ghcr.io/*`
- `docker.io/*` → `<MIRROR>/docker.io/*`

containerd `config_path = "/etc/containerd/certs.d"`를 이용하므로 이미지 참조는 **변경하지 않아도** 자동으로 미러로 라우팅됩니다.

## 취약점 DB (Trivy 등) — 위 미러와 별개 파이프라인 (narwhal#48)

**위 hosts.toml 미러는 여기 적용되지 않는다.** Trivy는 Standalone 모드로 배포되고, scan Job pod
안의 Trivy 바이너리가 vulnerability DB / Java DB / checks(정책) 번들을 **자기 OCI 레지스트리
클라이언트로 직접** 가져온다 — containerd/kubelet을 거치지 않으므로 `06-configure-mirrors.sh`가
아무리 잘 설정돼도 이 pull은 미러로 리다이렉트되지 않는다. 대상 클러스터가 폐쇄망이면 이 pull은
그냥 실패한다. 고치는 방법은 미러가 아니라 **Trivy 설정 자체를 내부 레지스트리로 바꾸는 것**
(`gitops/charts/narwhal-apps/templates/trivy-operator.yaml`의 `trivy.dbRegistry` /
`trivy.javaDbRegistry` / `policiesBundle.registry`를 `harbor.devtools.svc.cluster.local`로).

```bash
# 1. 인터넷 가능 환경에서 fetch (skopeo copy, fetch 시점 digest 검증 — 콘텐츠가 같은 태그
#    아래서도 계속 갱신되므로 binary-checksums.tsv처럼 커밋된 golden digest는 쓰지 않는다)
./scripts/airgap/lib/fetch-security-db.sh --bundle ./narwhal-airgap-bundle-amd64

# 2. dev(staged/) -> verified(promoted/) 승인 기록. 승격 전에 manifest schema,
#    pinned Trivy/DB schema 호환, 1:1 source 목록, OCI blob digest/size, upstream
#    created_at과 fetched_at 7일 freshness를 다시 검사한다. --rollback은 기존 동작대로 검증을 건너뛴다.
#    승격 후 복사된 promoted/도 다시 검증한다(실패 시 non-zero 종료, 삭제 없음). --list로 소스 목록 지정 가능.
#    구 manifest 형식(narwhal-security-db-manifest-v1)으로 staged된 번들은 거부되므로 fetch-security-db.sh로 다시 가져와야 한다.
./scripts/airgap/lib/promote-security-db.sh --bundle ./narwhal-airgap-bundle-amd64 \
  --approved-by "<name>"

# 3. 에어갭 내부에서, Harbor가 뜬 뒤 (harbor.devtools.svc.cluster.local 도달 가능한 곳에서)
# 로컬 Vagrant 포함, push 는 Harbor 외부 URL(https harbor.<domain>) + admin 자격증명이 필요하다
# (harbor-secrets 에서 읽음, 출력 안 함). 클러스터 CA 는 devtools 네임스페이스의 narwhal-ca-cert Secret 의 ca.crt.
#   추출: kubectl get secret narwhal-ca-cert -n devtools -o jsonpath='{.data.ca\.crt}' | base64 -d > ./narwhal-ca.crt
# plain-HTTP port-forward / in-cluster Service 로는 토큰 realm 이 https 라 실패한다.
# 번들 아치와 무관: DB 는 단일 매니페스트 OCI 아티팩트라 amd64/arm64 어디서 받아도 같다.
./scripts/airgap/lib/push-security-db.sh --bundle ./narwhal-airgap-bundle-amd64 \
  --ca-cert ./narwhal-ca.crt --kube-context <ctx>

# 운영 중 staged/promoted manifest만 빠르게 freshness 확인 (승격 시 전체 bundle 검증은 자동 수행)
python3 scripts/airgap/lib/check-security-db-freshness.py \
  ./narwhal-airgap-bundle-amd64/security-db/promoted/manifest.json

# 로컬 검증 재현 (OCI layout fixture, 외부 네트워크 불필요)
python3 scripts/airgap/lib/verify-security-db-bundle.py --self-test
```

### 보안 DB 갱신 절차와 낡은 미러 경보 (D-SECDB-STALE)

미러의 `trivy-db:2`가 `NextUpdate`를 넘기면 trivy-server는 마지막 다운로드 후 1시간마다 **같은 DB를 다시** 받는다
(1회 약 1.6GiB, cAdvisor 쓰기 기준 약 3.7GiB, 하루 수십 GiB가 NFS 서버 디스크에 쌓임, #585). 업스트림 DB는 약 6~24시간마다
새로 나오므로 미러는 주기적으로 갱신해야 한다. 또한 `trivy-db-refresh` 등으로 이미 갱신된 미러 위에 옛 로컬 에어갭 번들을
덮어쓰면 미러가 만료 DB로 되돌아가 같은 매시간 재다운로드가 재발한다(#658). 에어갭에서는 자동 갱신하지 않는다:
promote는 사람이 승인하는 게이트다. ghcr.io로 나갈 수 있는 클러스터(로컬 Vagrant)는 아래 "보안 DB 자동 갱신"이 이 절차를 대신한다.

감지: `TrivyServerDbRedownloading`(`gitops/resources/prometheus-alerts.yaml`)이 trivy-server 컨테이너 쓰기가 3시간에 6GB를
넘으면 울린다(다운로드 2회 이상). 미러 나이를 직접 재는 메트릭은 없다. Portal 보안 페이지의 "Trivy DB 상태" 카드(Harbor를
읽음)에서 나이와 stale 여부를 확인한다.

갱신 절차(인터넷 가능한 곳에서 fetch, 승인 후 promote, 클러스터 CA로 push):

```bash
./scripts/airgap/lib/fetch-security-db.sh --bundle <bundle-dir>
./scripts/airgap/lib/promote-security-db.sh --bundle <bundle-dir> --approved-by "<name>"
# CA 추출: kubectl get secret narwhal-ca-cert -n devtools -o jsonpath='{.data.ca\.crt}' | base64 -d > ./narwhal-ca.crt
./scripts/airgap/lib/push-security-db.sh --bundle <bundle-dir> \
  --ca-cert ./narwhal-ca.crt --kube-context narwhal
```

이 push 단계는 실행 전 모든 아티팩트의 OCI `org.opencontainers.image.created`(RFC 3339)와 매니페스트 다이제스트를 미러와 비교하고, 각 복사 직전에도 미러를 다시 확인한다(`D-SECDB-NO-DOWNGRADE`):
미러가 더 새것이면 덮어쓰기를 거부하고 비정상 종료하며, 타임스탬프와 다이제스트가 모두 같을 때만 건너뛰고(타임스탬프만 같고 다이제스트가 다르면 push), 미러에 연결할 수 없으면 비어 있다고 추정하지 않고 실패한다.
OCI 레지스트리는 태그 쓰기에 compare-and-swap(원자적 조건부 덮어쓰기)을 제공하지 않으므로 복사 직전 재조회와 `skopeo copy` 사이의 수 초 간격(TOCTOU 창)은 수용된 잔여 위험으로 남는다(`trivy-db-refresh`가 같은 몇 초 사이에 push하면 다음 갱신 주기 또는 재실행 전까지 덮일 수 있음).
의도적 롤백(`promote-security-db.sh --rollback`) 등 예외 시에만 `--allow-downgrade` 또는 `AIRGAP_SECURITY_DB_ALLOW_DOWNGRADE=1`로 우회한다.

push 뒤 trivy-server는 다음 시간 주기에 새 DB를 한 번 받고 멈춘다. 서둘러 반영하려면 `kubectl -n security-system delete pod trivy-server-0`
(캐시 PVC는 유지, 새 DB를 1회 받음). 경보는 3시간 창이 지나면 해소된다.

### 보안 DB 자동 갱신 (D-SECDB-AUTO)

결정(소유자, 2026-11-08, #585): ghcr.io로 나갈 수 있는 클러스터는 미러를 자동으로 갱신하고, 에어갭 설치는 위 수동 승인 게이트를
그대로 쓴다.

- **무엇**: `gitops/resources/trivy-db-refresh.yaml`의 CronJob `security-system/trivy-db-refresh`가 6시간마다
  `ghcr.io/aquasecurity/trivy-db:2`, `trivy-java-db:1`을 Harbor `trivy-db` 프로젝트로 복사한다(`trivy-checks:1`은 업스트림이
  동결해서 수동 1회 push로 둔다). 6시간 주기는 업스트림 발행 주기와 같다. 트리비는 로드된 DB가 `NextUpdate`(발행 후 24시간)를
  넘길 때만 새로 받으므로 미러를 자주 갱신해도 trivy-server의 다운로드는 늘지 않는다.
- **신선도 검사**: 소스와 미러의 매니페스트 sha256이 같으면 아무것도 복사하지 않고 `skipped-current`로 끝난다.
  다르면 레이어 크기 하한(trivy-db 20MB, java-db 100MB: `fetch-security-db.sh`와 같은 값)을 확인하고
  `skopeo copy --preserve-digests`로 복사한 뒤 미러의 다이제스트가 소스와 같은지 다시 읽어 확인한다.
- **승인 기록**: 수동 게이트의 `--approved-by`에 해당하는 값은 `auto-refresh`다. 아티팩트마다 JSON 한 줄
  (`{"event":"secdb-auto-refresh","name":...,"action":"promoted|skipped-current|rejected-*","approved_by":"auto-refresh",...}`)을
  Job 로그(stdout, Loki에 남음)에 쓴다. 수동 흐름의 `promotion-log.jsonl`은 워크스테이션 파일이라 클러스터에는 없다.
  수동 게이트와 다른 점: 사람의 눈을 거치지 않고, `promoted-previous` 롤백 디렉터리가 없다(이전 아티팩트는 retention이 지울 때까지
  Harbor에 남는다. 되돌리려면 수동 흐름을 쓴다).
- **자격 증명**: Harbor 로봇 계정(프로젝트 `trivy-db` 범위의 repository push+pull만)을 `scripts/cluster/08-5-registry.sh`가
  만들고 Secret `security-system/trivy-db-refresh`(registry, username, password)에 저장한다. git에는 없다. 로테이션: 그 Secret을
  지우고 08-5를 다시 실행한다. CA는 `security-system/narwhal-ca-cert`(08-6이 배포)이고 TLS 검증은 끄지 않는다.
- **끄는 법**: 에어갭(provider `kakao`)에서는 Application이 렌더되지 않는다. 다른 에어갭 설치는 narwhal-apps 값
  `securityDbAutoRefresh.enabled=false`.
- **첫 실행**: 새 클러스터는 다음 6시간 경계(UTC 00/06/12/18시 17분)까지 미러가 비어 있다. 바로 채우려면:
  `kubectl -n security-system create job --from=cronjob/trivy-db-refresh trivy-db-refresh-first` (Secret이 먼저 있어야 한다.
  없으면 08-5를 다시 실행). 결과: `kubectl -n security-system logs job/trivy-db-refresh-first`.
- **경보**: `TrivyDbRefreshFailed`(최근 실행이 1시간 뒤에도 성공하지 못함), `TrivyDbRefreshStale`(36시간 성공 없음, 또는 생성 12시간
  뒤에도 성공 없음). 둘 다 CronJob이 없는 클러스터에서는 시리즈가 없어 조용하다. 에어갭은 기존 `TrivyServerDbRedownloading`이 맡는다.

#### 저장소 증가 상한 (#585)

- **Harbor `trivy-db` 프로젝트**: 이동 태그(`2`, `1`)를 다시 push하면 이전 아티팩트가 태그 없이 남는다(2026-11-08 라이브:
  리포지터리마다 3개, trivy-db 139MB, java-db 995MB, retention 정책 없음). 08-5가 프로젝트 retention 정책(리포지터리별 최근 push
  2개 유지, 태그 없는 아티팩트 포함, 매일 03:30 UTC)과 시스템 GC 일정(매일 05:00 UTC, `delete_untagged` 끔, 이미 일정이 있으면 건드리지
  않음)을 멱등으로 만든다. 상한은 리포지터리당 약 2개, 합쳐 약 2.3GB + GC 대기분이다. 되돌리기: Harbor UI에서 정책/일정을 지운다.
- **trivy-server 캐시 PVC (5Gi)**: Trivy가 DB를 제자리에서 교체한다. 라이브 증거(2026-11-08): `/home/scanner/.cache/trivy/db`는
  `trivy.db` 1.6GiB 한 파일과 `metadata.json`뿐이고 `trivy.db`의 mtime이 마지막 교체 시각으로 갱신된다. 다운로드 임시 영역은 PVC가 아니라
  emptyDir `/tmp`(비어 있음). PVC 사용량은 1.6G/5G(31%)다. 유일하게 이론상 증가하는 것은 스캔 레이어 캐시 `fanal/fanal.db`(2MiB,
  eviction 없음)인데 새 레이어가 생길 때만 늘고 이미지당 수 KB~수백 KB라 5Gi 여유(3.4G) 안에서 사실상 상한이 있다.
- **워크스테이션 번들**(`fetch/promote-security-db.sh`): `security-db/`는 최대 세 세트(staged, promoted, promoted-previous, 세트당 약
  1.2GB)다. promote는 이전 `promoted-previous`를 지우고 교체하므로 쌓이지 않고, fetch는 목록에서 빠진 이름의 `staged/` 디렉터리를
  지운다(D-SECDB-BOUND). 승인 로그는 추가 전용이며 줄당 수백 바이트라 회전하지 않는다.

### 보안 데이터 소스 인벤토리 (2026-12-13 재확인, Trivy 0.77.0 / trivy-operator 0.37.0)

런타임에 온라인으로 가져오는 소스는 위 3개가 전부다. 나머지는 미러 대상이 아니다.

| 소스 | 소비자 | 가져오는 곳 | 에어갭 | 조치 |
|---|---|---|---|---|
| trivy-db:2 | scan Job (`trivy image`) | Harbor `trivy-db` (미러) | 동작 | 미러됨, SLO 7일 |
| trivy-java-db:1 | scan Job | Harbor (미러) | 동작 | 미러됨, SLO 7일 |
| trivy-checks:1 | trivy-operator `policies.bundle.oci.ref` | Harbor (미러) | 동작, 단 `useBuiltinRegoPolicies=false`라 현재 로드되지 않음(임베디드 정책 사용) | 미러됨, 버전 고정(업스트림이 :1을 2025-10-09에 동결, :2는 신규 Trivy용), 나이 SLO 없음 |
| VEX Hub / VEX repo | 없음 (`--vex repo`는 opt-in, operator 0.25.0에 설정 항목 없음) | - | 해당 없음 | 조치 없음 |
| SBOM 소스 oci/rekor | 없음 (`trivy.sbomSources` 빈 값) | - | 해당 없음 | 조치 없음 |
| Kyverno 서명 검증 | `verify-image-signatures` | 정적 공개키, `rekor.ignoreTlog: true` | TUF/Rekor 조회 없음 | 조치 없음 |
| Falco 룰 | falco DaemonSet | 이미지에 내장 (falco-rules 5.2.0), falcoctl off | 영향 없음 | 이미지 핀으로 버전 관리 |
| KISA/CIS/NSA/PSS 컴플라이언스 | ClusterComplianceReport | 저장소 YAML + operator 차트 | 영향 없음 | 조치 없음 |
| OSS 업데이트 upstream | Portal `oss-updates/upstream.ts` | GitHub Releases API | 연결 프로파일 ON / `kakao` 프로파일 `"false"` (`OSS_UPDATES_UPSTREAM`) | 조치 없음 (OCI 아티팩트 아님, 실패 시 `unavailable`) |

별개 사실: scan Job의 *대상 이미지* pull(`docker.io/...`)은 Trivy가 직접 레지스트리에서 받으므로 에어갭에서
실패할 수 있다. 이는 보안 DB가 아니라 스캔 대상 이미지 문제이므로 이 목록과 무관하다.

Portal 보안 페이지의 "Trivy DB 상태" 카드는 `portal/src/lib/trivy-db-sources.ts`의 목록(= `security-db.txt`와
R304가 일치를 강제)을 순회하며 소스별 태그/나이/상태/SLO/소비자를 보여준다.

대상 목록은 `scripts/airgap/security-db.txt` (images.txt와 별도 파일 — 이유는 그 파일 헤더 참고).
Harbor `trivy-db` 프로젝트(public, 무인증 pull) **생성**은 `scripts/cluster/08-5-registry.sh`가
Harbor 설치의 일부로 수행하지만 **내용은 비어 있다** — up.sh/Phase 2 어디에서도 push 하지 않으므로
위 fetch → promote → push 를 한 번 실행해야 Security Dashboard / Compliance infra 데이터가 생긴다.
08-5 는 프로젝트가 비어 있으면 `WARN` 으로 이 사실을 알린다 (D-SECDB-EMPTY-WARN).

## 주의사항

- **Private CA**: Harbor/레지스트리가 자체 서명 인증서를 사용하면 `hosts.toml`에 `skip_verify = true` 추가 또는 CA를 `/usr/local/share/ca-certificates/`에 설치 (`08-6-tls-routes.sh`의 DaemonSet 패턴 참고).
- **Multi-arch**: 한 번들 = 한 아치다. `AIRGAP_ARCH` 로 고르며(위 per-arch 섹션 참고) 로컬 Vagrant 는 `linux/arm64`, Kakao Cloud 는 `linux/amd64`. 기본값만 `00-config.sh` 에 있다.
- **Helm 차트 의존성**: `helm pull --untar`로 서브차트까지 포함해 번들링.
- **Bitnami 금지**: Bitnami 이미지는 번들링 대상에서 제외 (프로젝트 정책, docs/common/agent-operational-rules.md 참고).

### Security DB promotion freshness (#48)

`lib/check-security-db-freshness.py` rejects future-dated intake metadata as well
as stale/missing evidence. Synchronize the intake clock before generating the
manifest; a future timestamp is never a freshness extension. `--slo-days` must
be a finite positive duration. Malformed manifest/artifact/timestamp shapes fail
with explicit diagnostics instead of tracebacks. This checks promotion metadata,
not the age of a DB actually loaded by a live scanner.
