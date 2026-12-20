# 플랫폼 BOM 설계: 릴리스당 하나의 고정 버전 집합

[English](platform-bom-design.md) | 한국어

상태: 설계 제안(문서 전용). 구현된 것은 P2-1(#1092)뿐이며, 스키마 v2, BOM 생성기, 릴리스 스크립트는 아직 없고 이 문서와 함께 스키마, 스크립트, 생성 파일은 바뀌지 않습니다. 2026-12-18 소유자 결정(9절, Decision 1~Decision 8)과 2026-12-20 소유자 결정(10절, Decision 9~Decision 17)은 고정 입력이며 번호로 참조합니다.

목표: 플랫폼 전체 버전 집합을 릴리스마다 YAML로 고정하고, 컴포넌트별 호환성 및 보안 수정 사실을 기록하며, 호환성 매트릭스를 그로부터 생성합니다.

## 1. 문제

버전과 호환성 사실이 손으로 관리하는 다섯 곳에 흩어져 있고, 여섯 번째(릴리스 BOM)는 존재하지 않습니다.

| 소스 | 담는 내용 | 공백 |
|---|---|---|
| [`VERSIONS.md`](../../VERSIONS.md) | 약 63개 컴포넌트 행(핀, 차트 버전, 다이제스트) | P2-1(#1092, 2026-12-19 병합)부터 `versions/*.yaml`에서 생성. 가져온 57개 매니페스트는 `sinks: []`이므로 승격 전에는 권위 있는 값이 아님 |
| `versions/*.yaml` ([version-manifest.md](version-manifest.md)) | 권위 값과 `sinks` | main에 매니페스트 64개: 싱크가 있는 권위 값 7개(`helm`, `cilium-cli`, `hubble-cli`, `csi-driver-nfs`, `valkey`, `kubernetes`, `platform`)와 `sinks: []`로 가져온 57개. `VERSIONS.md` 표는 이들로부터 생성됨(P2-1) |
| [`compatibility-matrix.json`](compatibility-matrix.json) | `supportedRows`(Kubernetes minor당 3개 컴포넌트: cilium, csi-driver-nfs, istio), `pinned`, `releaseDates`, `coolingExceptions`, `supportPolicy` | `scripts/ops/upgrade-k8s.sh`가 읽음. 3개 컴포넌트만 다룸 |
| [`compatibility-matrix.md`](compatibility-matrix.md), [`-ko.md`](compatibility-matrix-ko.md) | 손으로 쓴 표 행 84개(업스트림 지원, Narwhal 상태) | 자유 텍스트. 두 언어를 수작업으로 동기화. 관찰 기록의 기계 판독 위치가 없음 |
| `scripts/airgap/images.txt`, `image-digests.tsv`, Argo CD 템플릿 | 이미지 참조와 다이제스트 | 같은 핀의 세 번째, 네 번째 사본. 파일별 검사로만 확인 |
| 플랫폼 릴리스 BOM | 한 릴리스의 전체 버전 집합 | **없음**: 릴리스는 git 태그일 뿐 고정된 집합이 아님 |

관련 공백:

- [`upgrade-waves.json`](upgrade-waves.json)은 21개 컴포넌트를 모델링하고 45개는 `NOT_YET_MODELLED`에 있습니다. 모델링된 컴포넌트만으로 매트릭스를 생성하면 나머지는 조용히 빠집니다.
- 보안 사실(수정 버전, 권고, 수용한 위험)이 어디에도 저장되지 않습니다. 고정된 버전이 알려진 권고와 대조되었는지, 언제인지, 취약한 핀을 왜 유지했는지 저장소에서 알 수 없습니다.
- 클러스터의 Trivy `VulnerabilityReport`는 대체 근거가 될 수 없습니다. 감사에서 보고서 약 24개(2026-12-18 기준 23개)를 확인했고, 이후 업그레이드된 컴포넌트의 옛 이미지 버전에 대한 것이 많았습니다. 릴리스가 고정한 것이 아니라 과거에 실행된 것을 설명합니다.

## 2. 원칙

1. **세 축을 절대 합치지 않습니다.** 하나의 "호환" 열은 소유자와 증거가 다른 주장을 섞습니다. 각 사실은 자신의 축을 가집니다.

   | 축 | 소유자 | 필요한 증거 |
   |---|---|---|
   | `declared` | 업스트림 | 출처 URL과 `asOf` 날짜 |
   | `tested` | Narwhal | 증거 참조(trace id 또는 event id)와 토폴로지(`single`, `3+3`, 신규 설치 또는 업그레이드) |
   | `requires` | Narwhal 정책 | 사유(그렇지 않으면 무엇이 깨지는가). 업스트림 주장이 아니라 Narwhal이 부과하는 제약 |

2. **`live-ok`는 증거 파일이 필요합니다.** 상태가 `live-ok`인 `tested` 항목은 `evidence`가 존재하는 파일 또는 trace 이벤트를 가리키지 않으면 검증기가 거부합니다. 정적 결과는 `tested-static`을 씁니다(매트릭스 상태 표에 이미 정의된 어휘).
3. **테스트하지 않은 것은 테스트하지 않은 것입니다.** `tested` 항목이 없으면 `untested`로 표시합니다. 업스트림 목록이 셀을 tested로 올리지 않습니다.
4. **사실은 데이터, 산문은 필드입니다.** 손으로 쓴 관찰 노트는 컴포넌트 또는 행별 `notes:` 필드로 보관하고 생성기가 덧붙입니다. 노트는 매니페스트 밖 자유 텍스트가 아니라 매니페스트 안의 데이터입니다.
5. **릴리스는 불변, head는 가변.** (Decision 3, Decision 7) `versions/*.yaml`은 살아있는 head로 자유롭게 바뀝니다. 릴리스 BOM은 릴리스 시점에 한 번 쓰이고 이후 수정되지 않습니다.
6. **보안 결정은 명시적입니다.** (Decision 5) 보안 사실은 자동으로 기록하지만, 검토 후 핀을 유지할지 올릴지의 결정은 소유자가 승인한 매니페스트 항목이며 자동 동작이 아닙니다.
7. **단일 소스로의 단계적 병합.** 포털은 지금처럼 생성된 JSON을 읽습니다. 생성기가 P2 끝에서 매니페스트로부터 그 JSON을 내보내므로 포털 변경이 없습니다.

## 3. 데이터 모델

### 3.1 컴포넌트 매니페스트 추가 항목

기존 `versions/<name>.yaml`은 기존 키(`schema`, `name`, `kind`, `version`, `sinks`)를 유지합니다. 모든 매니페스트가 v1/v2 병행 없이 한 번에 `narwhal.versions/v2`로 올라가며(Decision 1), 새 키는 컴포넌트별 선택입니다.

매니페스트의 `schema: narwhal.versions/v2`는 [`compatibility-matrix.json`](compatibility-matrix.json)의 `schemaVersion: 2`와 무관합니다. 후자는 `scripts/ops/upgrade-k8s.sh`가 읽으며 2로 유지됩니다. 이 JSON은 P2-4에서 생성 산출물이 되지만 형태는 바뀌지 않습니다(P2-4가 `upgrade-k8s.sh` 입력의 바이트 동일성을 검증).

모델링된 컴포넌트의 예(값은 예시):

```yaml
schema: narwhal.versions/v2
name: cilium
kind: helm-chart
version: "1.20.5"
chart: {name: cilium, repo: https://helm.cilium.io, version: "1.20.5"}
images:
  - ref: quay.io/cilium/cilium:v{version}
    digest: sha256:<index digest>
compat:
  declared:                      # 업스트림 주장. Kubernetes minor당 한 항목
    - k8s: "1.36"
      status: supported          # supported | tested-upstream | not-listed
      source: https://docs.cilium.io/en/stable/network/kubernetes/compatibility/
      asOf: 2026-12-14
    - k8s: "1.37"
      status: not-listed
      source: https://docs.cilium.io/en/stable/network/kubernetes/compatibility/
      asOf: 2026-12-14
  tested:                        # Narwhal 실행 결과. 없으면 untested
    - k8s: "1.36"
      status: live-ok            # live-ok | tested-static
      topology: single
      evidence: .agents/evals/traces/<trace>.json#<event id>
      on: 2026-12-14
  requires:                      # Narwhal 정책
    - component: kubernetes
      range: ">=1.36"
      reason: <그렇지 않으면 무엇이 깨지는가>
security:
  advisories:
    - id: GHSA-xxxx-xxxx-xxxx    # 또는 CVE-...
      fixedIn: "1.20.6"
      affects: "<1.20.6"
      checkedAt: 2026-12-18
      severity: high             # critical | high | medium | low
      source: https://github.com/advisories/GHSA-xxxx-xxxx-xxxx
  minSafe: "1.20.6"              # 미해결 high/critical 권고가 없는 가장 낮은 버전
  decision:                      # 권고 id를 키로 하는 목록. 소유자 승인, 5절 참조
    - advisory: GHSA-xxxx-xxxx-xxxx
      action: pin                # pin | bump | accept
      reason: <사유>
      decidedOn: 2026-12-18
      expires: 2027-03-18        # pin과 accept에 필수(기본 decidedOn + 90일)
      approvedBy: owner
notes:
  - date: 2026-12-14
    text: <손으로 쓴 관찰. 생성기가 매트릭스 행에 덧붙임>
```

필드 규칙:

| 필드 | 규칙 |
|---|---|
| `compat.declared[]` | `source`는 URL, `asOf`는 ISO 날짜이며 둘 다 필수. `asOf`가 90일보다 오래되면 생성기가 경고(5절) |
| `compat.tested[]` | `evidence`는 저장소의 파일(trace id, 이벤트, 런북)로 해석되어야 함. 증거 없는 `live-ok`는 검증 오류. `topology` 필수 |
| `compat.requires[]` | `reason` 필수. 업스트림 주장이 아니라 정책을 읽는 기존 업그레이드 게이트가 집행 |
| `security.advisories[]` | `id`, `fixedIn`, `affects`, `severity`, `checkedAt`, `source` 모두 필수. `severity`는 `critical`, `high`, `medium`, `low`. 업스트림에 수정이 없는 동안 `fixedIn`은 `none` 가능(5절 4단계) |
| `security.minSafe` | 파생 힌트로 `advisories`와 대조. 매니페스트 `version`이 이보다 낮으면 해당 권고마다 `decision` 항목 필요 |
| `security.decision[]` | 권고마다 항목 하나, `advisory`(`security.advisories`의 `id`)가 키. `advisory`, `action`(`pin`, `bump`, `accept`), `reason`, `decidedOn`, `approvedBy` 필수. `pin`과 `accept`는 `expires`(ISO 날짜)도 필수(기본 `decidedOn` + 90일)이며 만료된 항목은 결정이 없는 것으로 봄. 결정은 이름을 적은 그 권고에만 적용되므로 오래된 항목이 이후 권고를 풀어주지 않음. 스크립트가 쓰지 않음 |
| `notes[]` | `date`와 `text`. 생성된 행에 순서대로 덧붙임. 한국어 본문은 `text_ko`(선택) |

`compat` 데이터는 먼저 `upgrade-waves.json`의 `components`(21개)에만 부여합니다(6절 P2-4). P2-4는 모든 매니페스트를 한 PR에서 v2로 이전합니다. 총 64개(P2-1 이전 main 7개 + P2-1이 추가한 57개, #1092로 병합)입니다. compat 데이터가 없는 컴포넌트는 `compat: {declared: none}`을 명시적으로 두고 모델링될 때까지 `NOT_YET_MODELLED`에 남습니다. 그 PR 이후 검사기는 v1을 거부합니다.

### 3.2 플랫폼 릴리스 BOM

릴리스당 파일 하나(`releases/vX.Y.Z.yaml`)를 릴리스 스크립트가 릴리스 시점에 생성하며, 이후에는 불변입니다(Decision 3, Decision 7). `versions/platform.yaml`은 살아있는 head로 남고 `release` 필드를 유지합니다.

```yaml
schema: narwhal.bom/v1
release: v1.6.0                       # 예시
generatedFrom: <릴리스 커밋의 git sha>
generatedAt: 2026-12-18
kubernetes:
  default: "1.38.0"
  supportedMinors: ["1.35", "1.36", "1.37", "1.38"]
conformance:                          # versions/kubernetes.yaml의 `conformance` 블록에서 복사(3.3, Decision 4)
  kubernetes: "1.38.0"
  sonobuoy:
    version: <버전>
    sha256: {darwin_arm64: <sha256>, darwin_amd64: <sha256>, linux_arm64: <sha256>, linux_amd64: <sha256>}
  image: registry.k8s.io/conformance:v1.38.0@sha256:<index 다이제스트>
  testCount: <정수>
  submissionDir: v1.38/narwhal
components:
  - name: cilium
    version: "1.20.5"
    chart: {name: cilium, version: "1.20.5"}
    images:
      - ref: quay.io/cilium/cilium:v1.20.5
        digest: sha256:<index digest>
    compat: {tested: [{k8s: "1.36", status: live-ok, evidence: <ref>}]}
    security: {minSafe: "1.20.6", decision: [{advisory: GHSA-xxxx-xxxx-xxxx, action: pin, decidedOn: 2026-12-18, expires: 2027-03-18}]}
  - name: narwhal-portal               # Decision 2: 포털 릴리스도 컴포넌트
    version: "<git 태그 portal/vX.Y.Z의 X.Y.Z>"
    images:
      - ref: ghcr.io/dasomel/narwhal-portal:<X.Y.Z>
        digest: sha256:<index 다이제스트>
  # ... 컴포넌트마다 한 항목
upgradeFrom:                          # 이 릴리스로 들어오는 지원 업그레이드 간선
  - from: v1.5.0
    verified: <증거 참조 또는 "untested">
```

규칙:

- BOM은 평탄화된 해석본입니다. 버전, 다이제스트, 릴리스 시점의 `compat`/`security` 사실을 담습니다. head 매니페스트를 참조하지 않으므로 이후 `versions/` 수정이 BOM을 바꾸지 못합니다.
- 기존 `releases/*.yaml`을 수정하는 커밋은 검사가 거부합니다(파일 추가만 허용).
- `upgradeFrom`은 Narwhal이 검증한 간선을 기록합니다. 검증하지 않은 간선은 생략하지 않고 `untested`로 씁니다.
- 이미지 다이제스트는 `image-digests.tsv` 핀과 같은 index 다이제스트입니다.

### 3.3 `versions/kubernetes.yaml` 및 CNCF 핀 파일과의 관계

- `versions/kubernetes.yaml`에는 minor별 패치와 kubeadm 이미지 다이제스트가 이미 있습니다. BOM은 `versions/platform.yaml`의 `kubernetes.default`와 `supportedMinors`를 복사하고 패치를 다시 적지 않습니다.
- CNCF 핀 파일 `scripts/test/conformance/pinned-versions.env`와 검사 R496은 main에 있습니다(PR #1088, 병합됨). Decision 4에 따라 적합성 데이터(Kubernetes 버전, Sonobuoy 버전과 플랫폼별 sha256, 적합성 이미지 다이제스트, 테스트 수, 제출 디렉터리)는 head 매니페스트인 `versions/kubernetes.yaml`의 `conformance` 블록으로 옮기며, P2-5에서 현재 `.env`로부터 한 번 가져옵니다. BOM은 릴리스 시점에 다른 사실과 똑같이 그 블록을 `conformance:` 섹션으로 복사합니다. `.env` 파일은 BOM이 아니라 head 매니페스트 블록에서 파생되는 **생성 산출물**이 됩니다(BOM은 릴리스 시점에만 존재하고 러너는 head에서 파일이 필요함). 러너는 같은 파일을 계속 읽고, 손으로 편집한 `.env`는 생성 검사가 거부합니다. 상수 키(`RUN_MODE`, `PHASE1_NAMESPACES`)는 그대로 출력합니다. R496은 손으로 편집하는 두 원천 대신 `K8S_VERSION`이 `versions/kubernetes.yaml`과 같은지, 나머지 파생값이 매니페스트 블록과 같은지 확인합니다.
- BOM의 `kubernetes.supportedMinors`는 매트릭스의 조인 키입니다. 지원 minor마다 매트릭스 열 하나.

## 4. 생성 산출물과 드리프트 게이트

아래는 모두 `versions/*.yaml`(head) 또는 `releases/*.yaml`(이력)에서 생성합니다. 생성된 영역의 수작업 편집은 검사가 실패시킵니다.

| 산출물 | 생성 원천 | 소비자 | 게이트 |
|---|---|---|---|
| `VERSIONS.md` 표 | `versions/*.yaml` | 사람, `check-version-consistency.sh` | R489 생성 검사(P2-1, main에 있음), R497 커버리지 검사(main에 있음) |
| `compatibility-matrix.md`, `-ko.md` | 컴포넌트별 `compat`, `notes`, `security` | 사람 | R489와 같은 방식의 생성 검사(P2-4) |
| `compatibility-matrix.json` | `compat.requires`/`declared` 범위, `platform.yaml` | `scripts/ops/upgrade-k8s.sh` | 생성 검사와 기존 매트릭스/핀 검사 |
| `scripts/airgap/images.txt`, `image-digests.tsv` | 모든 매니페스트의 `images[]` | 에어갭 번들 스크립트 | 생성 검사(P2-3). P2-0b 이후 본문은 바이트 정렬 |
| `releases/vX.Y.Z.yaml` | head 매니페스트. 릴리스 스크립트가 생성해 커밋 | 사람, 감사자, 릴리스 워크플로 | 릴리스 워크플로 상태 검사: 태그된 커밋에서 파일이 존재하고 매니페스트로부터의 재생성과 같음(Decision 3, P2-5) |
| `scripts/test/conformance/pinned-versions.env` | `versions/kubernetes.yaml`(head 매니페스트)의 `conformance` 블록 | `run-conformance.sh`, R496 | 생성 검사가 손으로 편집한 파일을 거부, R496이 값을 매니페스트 블록과 대조(Decision 4, P2-5) |
| 포털 `oss-versions` JSON | 매니페스트 | 포털(변경 없음) (Decision 2) | `portal/scripts/gen-oss-versions.mjs --check` 유지. 생성기가 그 입력을 대체(P2-5) |
| SBOM / VEX(선택) | `security.advisories`, `decision[]` | 스캐너, 감사자 | OpenVEX 또는 CycloneDX VEX 유효성. 선택(P2-5) |

데이터를 정직하게 유지하는 검사:

| 검사 | 상태 | 역할 |
|---|---|---|
| R488 | main에 있음 | 각 매니페스트의 `sinks`가 권위 값을 계속 담고 옛 핀이 남지 않음([version-manifest.md](version-manifest.md)) |
| R489 | main에 있음(P2-1, #1092) | VERSIONS.md 영역이 생성기 출력과 같음. 병합 충돌 후 `manifest.py resolve`가 재생성 |
| R492 | [version-manifest.md](version-manifest.md)에 계획됨 | 거기에 이름만 있는 또 다른 생성기 검사. 범위는 도입 시 확정 |
| R496 | main에 있음(PR #1088) | CNCF 핀 파일 일관성. 손으로 편집하는 두 원천 대신 `versions/kubernetes.yaml`의 `conformance` 블록을 대조하도록 전환(Decision 4, P2-5) |
| R497 | main에 있음(PR #1089) | 고정된 모든 버전이 VERSIONS.md에 적혀 있거나 사유가 있는 허용 목록에 있음 |
| 신규 제안 | 이 설계 | `compat`/`security` 스키마 검증, `live-ok`의 증거 요구, 릴리스 불변, 권고 신선도 경고와 차단, P2-4 이후 v1 매니페스트 거부 |

생성기 규칙:

- 출력은 결정적입니다(정렬된 키, `LC_ALL=C` 순서). 따라서 no-op 실행은 diff를 만들지 않습니다.
- 생성 영역은 마커로 둘러싸며, 그 밖은 계속 수작업입니다.
- 노트는 해당 행의 생성 셀 뒤에 `date` 순으로 덧붙입니다.

### 4.1 생성 매트릭스와 마커 영역

`VERSIONS.md`는 이미 `<!-- versions:begin table=... -->` 영역을 씁니다. 매트릭스 파일은 같은 구분 문법을 새 마커 id로 사용합니다.

- `compatibility-matrix.md`와 `-ko.md`의 핀 표는 생성 영역이 됩니다. 관찰 서술은 마커 밖에 손으로 쓴 텍스트로 남습니다.
- 매니페스트의 행별 `notes:` 데이터는 생성 표의 `Notes` 열로 렌더링됩니다(한국어 파일은 `text_ko`).
- 매니페스트가 없는 컴포넌트는 모델링될 때까지 마커 밖의 손으로 쓴 행으로 남습니다. 그 행의 소유자는 메인테이너이며, 아직 모델링되지 않은 컴포넌트는 [`upgrade-waves.json`](upgrade-waves.json)의 `NOT_YET_MODELLED` 래칫이 추적합니다.

## 5. 보안 워크플로

```text
스캔 -> 사실 기록 -> 소유자 결정 -> 게이트 -> 신선도
```

1. **클러스터가 아니라 고정된 산출물을 스캔합니다.** BOM의 각 이미지 다이제스트(`image@sha256:...`)에 Trivy를 실행하고, 업스트림 패키지와 차트에 대해 osv.dev와 GitHub Security Advisories를 조회합니다. 다이제스트로 스캔하면 결과가 재현 가능하고 릴리스에 묶입니다.
   - 클러스터의 `VulnerabilityReport`는 **허용되는 증거가 아닙니다**: 확인된 약 24개 보고서(2026-12-18 기준 23개)는 오래되었고 다수가 옛 이미지 버전을 설명합니다.
2. **사실을 기록합니다.** 스크립트(에이전트의 판단이 아님)가 `id`, `severity`, `fixedIn`, `affects`, `checkedAt`, `source`로 `security.advisories[]`를 쓰고 `minSafe`를 다시 계산합니다. `security.decision[]`은 쓰지 않으며 사실 기록은 핀을 바꾸지 않습니다.
3. **소유자 결정.** (Decision 5) 고정 버전에 영향을 주는 권고마다 소유자가 `pin`, `bump`, `accept`를 정하고, 그 결정을 권고를 지목하는 `security.decision[]` 항목(`advisory`, `action`, `reason`, `decidedOn`, `expires`)으로 커밋합니다. bump는 이후 일반 업그레이드(narwhal-version-upgrade 스킬)입니다. `accept`는 취약한 버전을 유지하며 이유를 적습니다. `accept`와 `pin` 모두 `expires` 날짜(기본 `decidedOn` + 90일)를 두며 만료된 항목은 결정이 없는 것으로 봅니다. 자동으로 올리거나 수용하지 않습니다.
4. **릴리스 게이트.** 심각도 critical 또는 high이고 고정 버전보다 큰 `fixedIn`이 실제 존재하는 권고는, 그 권고 id를 지목하는 만료되지 않은 `security.decision[]` 항목이 없으면 릴리스를 막습니다. 한 권고의 결정은 다른 권고를 덮지 않습니다. medium과 low는 경고만 합니다. 업스트림 수정이 없을 때(`fixedIn: none`) critical/high 권고는 그것만으로 막지는 않지만 BOM을 생성하기 전에 그 권고 id에 대한 만료되지 않은 결정 항목(각각 `expires`가 있는 `accept` 또는 `pin`)을 반드시 요구하므로 조용히 통과할 수 없습니다.
5. **신선도, 축별(Decision 6).** `compat.declared[].asOf`는 90일 후 경고합니다. `security.advisories[].checkedAt`은 30일 후 경고하고 60일 후 BOM 생성을 막습니다. 어떤 `checkedAt`이라도 60일보다 오래되면 BOM을 생성하지 않습니다.

## 6. 단계별 계획

각 단계는 별도 PR이며 통상의 정적 검사와 trace를 갖습니다. 명시한 경우 외에는 클러스터에 접촉하지 않습니다.

| 단계 | 변경 | 검증 | 롤백 |
|---|---|---|---|
| **P2-1** VERSIONS.md 생성 | `VERSIONS.md` 행을 매니페스트로 가져오고 파일 생성(**#1092로 2026-12-19 병합, no-op 증명됨**. 가져온 57개 매니페스트는 아직 `sinks: []`이므로 승격 전에는 권위 있는 값이 아님) | no-op 생성이 diff 0, R489와 그 변이 검사, main 재병합 후 전체 `make test` | PR 되돌림. `VERSIONS.md`는 다시 일반 텍스트 |
| **P2-3** 이미지/다이제스트 | `images[]`에서 `images.txt`와 `image-digests.tsv` 생성 | 생성 결과가 현재 파일과 바이트 동일, R114, R116, R461, 에어갭 단위 테스트 통과 | 되돌림. 파일이 커밋되어 있으므로 에어갭 번들 영향 없음 |
| **P2-4** compat 스키마와 매트릭스 | 모든 매니페스트에 한 PR로 스키마 v2(`compat`, `security`, `notes`) 적용(총 64개: P2-1 이전 main 7개 + P2-1이 추가한 57개, #1092로 병합. compat 데이터가 없으면 `compat: {declared: none}`. 이후 검사기가 v1 거부, Decision 1). Kubernetes minor x 모델링된 21개 컴포넌트부터 매트릭스 md, ko, json 생성하며 핀 표는 생성 영역(4.1). 기존 84행을 `notes`와 `compat.declared`로 가져옴 | `upgrade-k8s.sh` 입력 JSON이 현재와 바이트 동일, 매트릭스 상태 표 검사 통과, 증거 없는 `live-ok`에 대한 변이 테스트 | 되돌림. 매트릭스 파일은 커밋되어 있고 `upgrade-k8s.sh`는 같은 JSON을 읽음 |
| **P2-5** BOM과 감사 | 릴리스 스크립트가 실행하는 BOM 생성기가 `releases/vX.Y.Z.yaml`을 커밋하고, 릴리스 워크플로 상태 검사가 태그된 커밋에서 파일의 존재와 매니페스트로부터의 재생성과의 일치를 확인(Decision 3). 포털 릴리스(`portal/vX.Y.Z`, `ghcr.io/dasomel/narwhal-portal` 이미지 다이제스트)를 BOM 컴포넌트로 포함(Decision 2). 현재 `pinned-versions.env`에서 `versions/kubernetes.yaml`로 한 번 가져오는 `conformance` 블록, 그 head 블록에서 생성되는 `pinned-versions.env`(손으로 편집한 파일은 생성 검사 실패), 릴리스 시점에 블록을 복사하는 BOM, 손으로 편집하는 두 원천 대신 매니페스트를 대조하는 R496(Decision 4). 라이브 클러스터 감사 스크립트(실행 이미지 vs BOM, 읽기 전용), 매니페스트에서 포털 JSON 생성, 선택적 VEX 출력 | 현재 릴리스 BOM을 `VERSIONS.md`와 비교, 로컬 클러스터 감사는 드리프트를 발견 사항으로만 보고, `gen-oss-versions.mjs --check` 불변 | 생성기 PR 되돌림. 발행된 BOM 파일은 이력으로 남고 포털은 커밋된 JSON을 유지 |

P2-2는 이 설계에서 정의하지 않습니다. 클러스터가 필요한 것은 감사 스크립트(P2-5)뿐이며 읽기 접근만 합니다.

## 7. 위험과 완화

| 위험 | 완화 |
|---|---|
| 약 63개 컴포넌트에 걸친 스키마 비대화 | `upgrade-waves.json`의 21개만 먼저 모델링. 나머지는 명시적 `compat: {declared: none}`으로 v2에 이전. 필드는 선택 |
| 선언된 사실의 노후화 | `asOf`/`checkedAt` 경고, 주기적 감사, 매트릭스가 선언 셀 옆에 나이를 표시 |
| 매니페스트와 라이브 클러스터의 드리프트 | P2-5 감사가 실행 이미지와 BOM을 비교. 드리프트는 발견 사항이며 자동 수정이 아님 |
| 병렬 PR 사이 생성 파일 병합 충돌 | `python3 scripts/versions/manifest.py resolve`가 마커 영역을 재생성하고 수작업 병합 사례는 거부. 생성 파일은 손으로 병합하지 않음 |
| 증거의 정직성(실행 없는 `live-ok` 주장) | `live-ok`는 존재하는 증거 파일 필요. 검증기에 변이 테스트. 독립 리뷰가 인용된 이벤트를 확인 |
| 소유자 승인 없는 보안 결정 기록 | `security.decision[].approvedBy` 필수. 변경은 `.agents/evals/risk-policy.json`의 high 위험 경로인 `versions/**`에 나타나 trace 필요 |
| 노트를 매니페스트로 옮길 때 맥락 손실 | 가져오기가 각 노트의 원래 날짜를 유지. 한국어 쌍은 `text_ko` 필드 |
| 불변 BOM에 잘못된 사실이 들어감 | 잘못된 BOM은 새 패치 릴리스로만 정정하며 BOM 파일은 편집하지 않음(Decision 7) |

## 8. 선행 사례

| 프로젝트 | 차용한 아이디어 |
|---|---|
| Kubernetes `build/dependencies.yaml` | 한 파일이 의존성별 버전과 그것을 담아야 하는 파일을 나열. Narwhal `sinks`가 같은 모델 |
| Talos | 릴리스가 일관된 컴포넌트 집합을 고정. 호환성은 릴리스별로 명시 |
| OpenShift release payload | 불변 payload가 모든 컴포넌트 이미지를 다이제스트로 나열. 업그레이드 간선이 명시적 그래프 데이터(`upgradeFrom`) |
| VMware Tanzu BOM | 컴포넌트 버전과 이미지 참조를 담은 릴리스별 BOM 파일 |
| Helmfile lock(`helmfile.lock`) | 해석된 차트 버전과 다이제스트를 의도 옆에 커밋 |
| OpenVEX, CycloneDX VEX | 제품별 "영향/비영향/수정됨" 기계 판독 진술. 선택적 VEX 출력의 목표 형식 |

이들은 설계 형태에 대한 참고이며, 동작은 이 문서를 위해 다시 검증하지 않았습니다.

## 9. 오너 결정 (2026-12-18)

초안의 열린 질문에 2026-12-18에 답했고, 아래는 구현의 고정 입력입니다.

1. **스키마:** 모든 매니페스트를 한 번에 `narwhal.versions/v2`로 올립니다(v1/v2 병행 없음). P2-4가 전체를 한 PR에서 이전하고 이후 검사기는 v1을 거부합니다.
2. **포털 태그를 BOM에 포함:** BOM이 포털 릴리스(`portal/vX.Y.Z`, 이미지 다이제스트)를 컴포넌트로 포함합니다.
3. **BOM 생성:** 릴리스 스크립트가 `releases/vX.Y.Z.yaml`을 생성해 커밋합니다. 릴리스 워크플로에는 태그된 커밋에서 이 파일이 존재하고 매니페스트와 일치하는지 보는 상태 검사를 둡니다.
4. **CNCF 고정(권장 채택):** `scripts/test/conformance/pinned-versions.env`는 러너가 읽는 파일로 남기되 head 매니페스트 `versions/kubernetes.yaml`의 `conformance` 블록(P2-5에서 현재 파일로부터 한 번 가져옴)에서 파생되는 생성물로 바꿉니다. BOM은 릴리스 시점에 그 블록을 복사합니다. R496은 손으로 편집하는 두 원천 대신 매니페스트와 파생값을 대조하며 손으로 편집한 `.env`는 거부됩니다.
5. **`accept` 결정(권장 채택):** `security.decision`은 권고 id를 키로 하는 목록이며 `action: accept` 또는 `pin`인 모든 항목에 `expires`(기본 `decidedOn` + 90일)를 둡니다. 만료된 항목은 결정이 없는 것으로 봅니다. 심각도 critical/high이고 고정 버전보다 높은 `fixedIn`이 실제로 존재하는 권고는 그 권고 id를 지목하는 만료되지 않은 항목이 없으면 릴리스를 막으며, `fixedIn: none`도 그런 항목을 요구합니다.
6. **신선도(권장 채택):** 축별로 다릅니다. `compat.declared[].asOf`는 90일 후 경고합니다. `security.advisories[].checkedAt`은 30일 후 경고하고 60일 후 BOM 생성을 막습니다(보안 권고가 지원 선언보다 빨리 바뀌기 때문).
7. **잘못된 불변 BOM의 정정:** 새 패치 릴리스로 합니다. BOM 파일은 절대 수정하지 않습니다.
8. **VEX(권장 채택):** 기록된 `security.decision[]` 항목에서 OpenVEX(Trivy가 읽을 수 있음)를 만들고 P2-5의 선택 출력으로 둡니다. CycloneDX VEX는 만들지 않습니다.

## 10. 오너 결정 (2026-12-20, 권장 답안 적용)

9절 이후에도 열려 있던 결정에 오너가 "권장 처리"로 답했습니다. 아래는 고정 입력이며 Decision 8 다음 번호를 잇습니다.

- **Decision 9: 포털 매니페스트는 루트 `versions/`에 둡니다.** `portal/versions/`가 아닙니다. 플랫폼과 같은 스키마 v2와 같은 생성기를 씁니다(Decision 1). 이유: 스키마, 검사기, 생성 매트릭스를 하나로 유지합니다. 후속: P2-4(스키마 이전).
- **Decision 10: 포털 호환성 선언:** 포털 릴리스마다 `requires.kubernetes`(최소 마이너)와 `tested` 범위를 선언하며, 지원 범위가 줄어들면 포털 마이너(또는 그 이상) 버전을 올립니다. 이유: 범위 축소는 사용자에게 보이는 호환성 변경입니다. 후속: 포털 릴리스 담당, P2-4 매니페스트와 함께.
- **Decision 11: BOM 포함을 위한 별도 포털 승인 단계는 없습니다.** Decision 3의 릴리스 스크립트가 포털을 포함하고, 포털 태그는 기존 독립 리뷰 게이트를 유지합니다. 이유: 게이트가 이미 BOM이 고정하는 산출물을 승인합니다. 후속: 릴리스 스크립트(P2-5).
- **Decision 12: Node 메이저(현재 22) 변경은 오너 결정입니다.** Node 버전을 선언하는 모든 곳(`package.json`의 `engines.node`(추가 예정), Dockerfile 베이스 이미지, CI `node-version`)을 같게 유지하는 검사(P-A 후속으로 계획)가 필요합니다. 이유: 손으로 고치는 세 사본은 조용히 어긋납니다. 후속: P-A 검사, R-id는 해당 PR에서 부여.
- **Decision 13: npm 권고는 `security.decision` 항목이 필요합니다**(Decision 5의 `expires`를 가진 pin 또는 accept). 대상은 런타임에 번들되는 패키지 중 심각도 high/critical뿐이며 devDependencies는 경고만 합니다. 이유: 빌드 시점 패키지는 이미지에 들어가지 않습니다. 후속: 보안 워크플로 검사(5절).
- **Decision 14: `portal/Dockerfile`의 죽은 bun 설치 분기와 `oven/bun` 베이스 이미지를 제거합니다.** 이유: 쓰이지 않는 경로이자 추적해야 하는 불필요한 추가 베이스 이미지(digest는 고정돼 있었지만 갱신 대상)입니다. 후속: 별도 PR `chore/portal-drop-bun-branch`.
- **Decision 15: Decision 6의 신선도 한도를 오너 값으로 확정합니다.** 보안 데이터는 30일 경고, 60일 차단, 선언 `asOf`는 90일입니다. 이유: 채택된 권장안에 대한 오너 확인입니다. 후속: 없음. P2-5 게이트가 이 값을 씁니다.
- **Decision 16: 고정 부동 게이트:** Argo CD Application의 `targetRevision`은 정확한 버전 또는 SHA여야 하며(`*`, 범위, `HEAD`, 움직이는 브랜치 이름 불가) 명시적 허용 목록만 예외입니다. 이유: 움직이는 리비전은 릴리스 BOM의 재현성을 깨뜨립니다. 후속: 별도 PR `chore/target-revision-pin-gate`의 정적 검사(R-id는 그 PR에서 부여). containerd는 클러스터 노드에서 실제 패키지 버전을 측정한 뒤 `scripts/common/02-containerd.sh`에 고정합니다. 현재 호스트에서 master-1로의 SSH가 거부되어 막혀 있으므로 열린 항목이며 여기서는 버전을 정하지 않습니다.
- **Decision 17: 종료 및 열린 항목:** PR #1080(K8s 1.37.4 기본값)은 #1087(K8s 1.38.0 기본값)로 대체되어 닫습니다. 원격 `release/1.5.0` 브랜치는 건드리지 않습니다(릴리스 브랜치는 오너의 명시적 언급이 필요). `PRODUCT.yaml`의 연락처/제품 필드와 cncf/k8s-conformance 제출 PR은 계속 열린 오너 항목입니다. 권장 기본값이 없고 제출은 외부에 공개되는 행위입니다.
