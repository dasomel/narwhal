# Narwhal / Narwhal-Portal 공급망 및 의존성 채택 정책 (Supply Chain Policy)

## 1. 수립 배경 (Why This Exists)

2026년 8월 발생한 Rust build-script 침해 사건이 이 정책의 직접적인 계기다. 당시 타사 패키지의 API를 직접 호출하지 않았음에도 `cargo build` 실행 과정에서 빌드 스크립트를 통해 악성 코드가 즉시 실행되었다.

'호환되는 최신 버전(latest compatible)'은 결코 신뢰 신호가 될 수 없다. narwhal 및 narwhal-portal 프로젝트는 외부 바이너리, npm 패키지, 컨테이너 이미지, Git Ref를 무조건 수용하지 않는다. 또한 실제 검증/차단이 강제화된 항목(`ENFORCED`)과 문서상 원칙에 불과한 항목을 엄격히 구분한다.

## 2. 통제 정책 및 강제화 현황 (Policy Rules & Enforcement Table)

두 저장소의 기본 쿨링 기간(Cooling window)은 7일이다.

오너 결정(2026-12-13/15): OSS 컴포넌트 업그레이드에는 쿨링 기간을 적용하지 않는다. CI 도구의 7일 검사는 그대로 두되, 해당 버전만 `scripts/ci/check-ci-tool-cooling.py`의 `COOLING_EXCEPTIONS`에 사유와 함께 등록한다(버전 단위 정확 일치, digest 검사는 유지, 다음 버전에는 자동 적용되지 않음). 현재 예외: `mikefarah/yq` `v4.55.1`.

| 검증 대상 / 영역 | 정책 내용 | 강제화 수단 (`Enforced by`) |
| --- | --- | --- |
| narwhal 린트 도구 버전 및 무결성 | `shellcheck` `v0.11.0`, `yq` `v4.55.1`, `kubeconform` `v0.8.0` 해시 검증 및 `markdownlint-cli@0.50.0` 잠금 설치 | `.github/workflows/lint.yml` (`sha256sum -c`로 `shellcheck`, `yq`, `kubeconform` 무결성 검증. R460은 설치 직후 `shellcheck --version`이 고정 버전인지, 다운로드 파일과 검증 파일이 같은지, 실패 무시(`\|\| true`)와 러너 이미지 `/usr/bin/shellcheck` 사용이 없는지 검사하고, 모든 워크플로의 `apt`/`apt-get`/`aptitude`/`dpkg -i`/`snap install`을 금지한다. 정당한 필요는 `check-ci-shellcheck-pin.py`의 `APT_ALLOWLIST`(`"<워크플로>:<job>": "<사유>"`, 사유 필수, 현재 비어 있음)에 추가하고 이 문서를 함께 갱신해야 한다), `.github/tools/markdownlint/package-lock.json` (`npm ci --ignore-scripts`로 전이 의존성까지 무결성 해시 검증, Dependabot 추적) |
| narwhal CI 도구 잠금 파일 쿨링 기간 | `.github/tools/markdownlint/package-lock.json` 및 `.github/requirements/research-evidence.txt`의 신규 추가·변경 버전 배포 후 7일 미만 경과 시 CI 실패. pip은 `--hash=sha256:...` 및 `--hash sha256:...` 토큰화를 모두 지원하며(다이제스트 소문자 정규화, sha256 외 해시 알고리즘 거부) 동일 버전의 pinned SHA-256 집합 변경도 델타로 검사하고, pinned 해시에 해당하는 모든 PyPI 파일의 `upload_time_iso_8601` 존재·매칭을 fail-closed로 검증해 가장 늦은 업로드를 검사한다. requirements의 include/index 옵션은 거부한다. npm은 lock entry의 `name`이 문자열임을 강제하고 실제 패키지명·버전의 `registry.npmjs.org` `resolved` 타르볼 URL 일치 여부를 검증한다. | `scripts/ci/check-ci-tool-cooling.py` (`.github/workflows/lint.yml`의 `ci-deps-cooling` 작업에서 베이스 커밋 대비 델타만 검사, npm/PyPI/GitHub 릴리스 API 조회(수동 바이너리 핀 포함, 풀 요청에서 바뀐 핀의 sha256은 릴리스 에셋 `digest`와 대조), `COOLING_EXCEPTIONS` 사유 필수, `R445` 정적·변이 검사) |
| narwhal GitHub Actions Action 고정 | `.github/workflows/` 내 모든 `uses:` 지시자 커밋 SHA 고정 | `.github/workflows/` 내 모든 워크플로우 (40자리 hex commit SHA + `# vX.Y.Z` 주석) |
| narwhal 에어갭 바이너리 무결성 | 에어갭 번들에 포함된 19개 아티팩트의 SHA-256 검증 | `scripts/airgap/lib/binary-checksums.tsv` 및 `scripts/airgap/07-save-binaries.sh` (`fetch()` 시 검증, 누락 시 즉시 실패), `scripts/airgap/lib/refresh-binary-checksums.sh`로 갱신 |
| narwhal 외부 컴포넌트 커밋 고정 | `nfs-quota-agent` 커밋 SHA 고정 | `scripts/airgap/07-save-binaries.sh` (커밋 `0b136533a460bbac5b212de353ed46f1750135ba` 고정) |
| narwhal 정적 정밀 검사 | 동적/가변 다운로드 및 미고정 설치 금지 | `scripts/test/regression-check-kakao.sh --static` (CI `regression-static` 작업에서 `R50`~`R54` 검사) |
| narwhal 컨테이너 이미지 태그 | admission 차원에서 `*:latest` 태그 사용 금지 (narwhal#52 D2-A: 2026-09-06부터 `Enforce`) | `gitops/resources/kyverno-policies.yaml` (`disallow-latest-tag` 정책, `validationFailureAction: Enforce`); 머지 전 단계는 `scripts/gitops/check-no-mutable-tags.py` (R65/R66)가 이미 담당 |
| narwhal 컨테이너 이미지 서명/attestation | `ghcr.io/dasomel/narwhal-portal`의 태그·sha256 digest 참조만 Cosign 서명 및 CycloneDX SBOM attestation을 Audit 검사. `devtools` 포함, `kube-system`·`istio-system`·`platform-system`·`security-system` 제외. 타사 이미지·nfs-quota-agent·Harbor 미러는 대상 아님 | `gitops/resources/kyverno-policies.yaml` (`verify-image-signatures` Audit 정책, `required: false`, narwhal#35 선행 전까지 유지; 키는 `scripts/airgap/keys/cosign.pub`과 R75c로 동기화) 및 `scripts/airgap/10-verify-image-signatures.sh`. **한계**: 이 스크립트는 `sbom.cdx.json` 존재와 manifest 줄 수만 확인하며 `cosign verify`를 실행하지 않는다(`--key`는 안내 메시지만 출력). 기존 문서에 기록된 외부 서명 검증 증적은 `cosign verify --key scripts/airgap/keys/cosign.pub --insecure-ignore-tlog=true ghcr.io/dasomel/narwhal-portal@sha256:16e228757febda1b7649ce2ee79908f30a70ba41648943987fe26831d88ac30a`(portal/v1.1.0, rc=0)이며 이번 변경의 실행 증적은 아니다. 클러스터 내 서명 검증은 현재 실패하며(2026-11-16 실측 `no signatures found`, narwhal#684) Enforce 전환·번들 이미지 서명 검증은 미구현 |
| narwhal 에어갭 이미지 resolved-digest 아티팩트 | 태그가 아니라 이미지가 실제로 가리키는 다이제스트를 커밋해, 레지스트리 쪽에서 태그가 재푸시되어도(태그 이동) 감지 | `scripts/airgap/lib/image-digests.tsv` (images.txt의 모든 라인에 대해 `crane digest`로 resolve한 upstream index digest 1행씩; in-cluster 빌드 이미지만 `UNRESOLVED` + 사유), `scripts/airgap/lib/refresh-image-digests.sh --check`로 드리프트 감지, `scripts/airgap/09-verify-bundle-completeness.sh`가 번들 완전성 게이트에 조인 검사로 통합 |
| narwhal 에어갭 빌드-헬퍼 이미지 고정 | kaniko executor·alpine/git은 `portal/deploy/kaniko-build-job.yaml`과 같은 이미지를 같은 태그로 고정해야 함(둘 중 하나만 바뀌면 번들과 배포가 서로 다른 빌더를 씀) | `scripts/airgap/images.txt` + `scripts/airgap/01-generate-image-list.sh`(TRANSIENT_IMAGES) 고정 태그, `scripts/test/check-kaniko-tag-portal-contract.sh` + `regression-check-kakao.sh`의 `R114`~`R117b` |
| narwhal-portal npm 쿨링 기간 | 신규 도입 패키지 배포 후 7일 미만 경과 시 CI 실패 | `portal/scripts/check-lockfile-cooling.mjs` (`pnpm-lock.yaml`과 베이스 커밋 비교, npm registry API 조회, `COOLING_EXCEPTIONS` 사유 필수, CI `.github/workflows/license-and-sbom.yml`의 `cooling` 작업) |
| narwhal-portal 설치 스크립트 실행 | 어떤 의존성도 install script를 실행할 수 없음 | `portal/pnpm-workspace.yaml` (`onlyBuiltDependencies: []` — 빈 허용 목록을 명시해, 예외 추가가 리뷰에 보이는 diff가 되게 함) |
| narwhal-portal 잠금 파일 고정 | CI와 이미지의 모든 install이 잠긴 그래프만 설치 | `portal/scripts/check-supply-chain-policy.mjs` — 워크플로와 Dockerfile의 install 줄마다 `--frozen-lockfile`(bun은 `--ignore-scripts`까지)을 요구. **설정이 아니라 명령줄을 검사한다** (3절 3항 참고) |
| narwhal-portal 무결성 검증 | 위의 공급망 정책 통제 항목 자동 검증 | `portal/scripts/check-supply-chain-policy.mjs` (통제 항목 제거 시 실패) |

### narwhal 정적 검사 규칙 (`scripts/test/regression-check-kakao.sh --static`)

- `R50`: 빌드 경로 내 mutable `releases/latest/download` URL 사용 금지
- `R51`: 빌드 경로 내 mutable `archive/refs/heads` 또는 `refs/tags` 타르볼 사용 금지
- `R52`: 버전을 명시하지 않은 글로벌 `npm install` 사용 금지
- `R53`: 에어갭 다운로드의 체크섬 검증 수행
- `R54`: 체크섬 행 누락 시 스킵하지 않고 즉시 실패 처리
- `R74`: Kyverno `verify-image-signatures`의 포털 전용 범위·devtools 포함·Audit·태그 호환 설정·키·CycloneDX 구조 검증
- `R75`~`R75i`: 정책 제거·키 오타/드리프트·Rekor 설정·전체 이미지 와일드카드·devtools 제외·Enforce 전환·digest 요구·required 변경을 변이로 거부
- `R76`: `scripts/airgap/10-verify-image-signatures.sh` 에어갭 서명 게이트 스크립트 실행 권한 검증
- `R114`/`R114b`: `images.txt`/`TRANSIENT_IMAGES`에 문서화되지 않은 `:latest` 태그가 없는지, 재도입 시 검출되는지 검증 (narwhal#52)
- `R115`/`R115b`: Kyverno `disallow-latest-tag`가 `Enforce`인지, `Audit`로 되돌려질 시 검출되는지 검증 (narwhal#52)
- `R116`/`R116b`: `image-digests.tsv`가 `images.txt`의 모든 이미지에 대해 행을 갖는지, 신규 이미지 추가 시 누락이 검출되는지 검증 (narwhal#52)
- `R117`/`R117b`: `images.txt`와 `portal/deploy/kaniko-build-job.yaml`의 kaniko/alpine-git 태그가 일치하는지, 드리프트 시 검출되는지 검증 (narwhal#52; portal/은 저장소 안에 있으므로 스킵 없이 항상 실행, D-MONO-2)
- `R445`: CI 도구 잠금 파일(`.github/tools/markdownlint/package-lock.json`, `.github/requirements/research-evidence.txt`)의 7일 쿨링 기간, pip `--hash` 토큰화·sha256 강제·누락/타임스탬프 fail-closed·include 처리, npm alias·`resolved` URL 검증, `lint.yml` `ci-deps-cooling` 실행 및 `.github/dependabot.yml` 설정 정합성, 수동 바이너리(`CI_BINARIES`) 핀 델타·태그 형식·다운로드 URL의 `${*_VERSION}`/저장소 결속·에셋 digest 대조·미등록 핀/체크섬 리터럴/`releases/latest`·prerelease·GitHub 조회 fail-closed·`GITHUB_TOKEN`/권한 유지, 변이 43종 거부 검증 (narwhal#164)

## 3. 의도적으로 사용하지 않는 기능 (Deliberately Not Used)

다음 기능들은 공급망 통제 목적으로 검토했으나 의도적으로 배제했다.

### 1) pnpm `minimumReleaseAge` 설정

`minimumReleaseAge`는 새로 추가되는 변경(Delta)이 아니라 전체 의존성 그래프를 **해상(resolution) 시점**에 제약한다. 이로 인해 이미 검토 및 승인되어 `pnpm-lock.yaml`에 존재하던 기존 전이 의존성(transitive dependency)이 풀릴 때 전체 설치가 차단된다.

- 실사례 실패 로그: `ERR_PNPM_NO_MATURE_MATCHING_VERSION Version 1.2.5 (released 3 days ago) of rolldown does not meet the minimumReleaseAge constraint / This error happened while installing the dependencies of vite@8.2.1`
- 결과: 이미 검토된 `rolldown` 1.2.5 버전 때문에 보안 업데이트를 포함한 13개의 Dependabot PR이 모두 실패했다.

### 2) Dependabot `cooldown:` 설정

Dependabot의 `cooldown:` 설정은 pnpm 적용 시 내부적으로 `--config.minimumReleaseAge=10080` 옵션을 추가하는 방식으로 구현되어 동일한 문제를 유발한다.

### 3) pnpm `frozenLockfile` 설정

같은 부류의 세 번째 스위치다. 잠금 파일을 **의도적으로 다시 만드는** 작업까지 포함해 모든 install에 걸리므로, 의존성 범프가 자기 자신의 `package.json` 수정 때문에 실패한다.

- 실사례 실패 로그: `ERR_PNPM_OUTDATED_LOCKFILE  Cannot install with "frozen-lockfile" because pnpm-lock.yaml is not up to date with package.json / - @tanstack/react-query (lockfile: ^5.95.2, manifest: ^5.101.4)`
- 대체 수단: `check-supply-chain-policy.mjs`가 워크플로·Dockerfile의 install 줄에 `--frozen-lockfile`이 있는지 검사한다. 같은 보장을 런타임이 아니라 **리뷰 시점**에 주고, 잠금 파일을 바꿔야 하는 단 하나의 install은 막지 않는다.

### 핵심 교훈 (Lesson)

세 사례의 공통점은 셋 다 '델타'가 아니라 '모든 install/해상'에 거는 스위치였다는 것이다. 공급망 통제는 전체 의존성 상태(resolved state)가 아니라 **해당 변경이 새로 도입하는 델타**에 걸어야 하고, 그렇지 않으면 정상 유지보수 경로 — 특히 보안 업데이트 — 를 함께 잠근다. `onlyBuiltDependencies: []`만 설정으로 남은 이유도 이것이다: 그것은 install이 무엇을 *바꿀 수* 있는지가 아니라 의존성이 무엇을 *할 수* 있는지를 제약하므로 델타와 무관하다.

## 4. 미적용 및 한계 사항 (Not Enforced)

다음 항목들은 현재 통제 수단이 적용되지 않는 명확한 한계 영역(Gap)이다.

- CI/CD 빌드 작업의 아웃바운드 네트워크 통제는 부분 적용이다 (#164 러너 egress 항목은 계속 열려 있음). 1단계(D-RUNNER-EGRESS-PHASED, R453)로 모든 워크플로 job의 첫 단계에 SHA 고정 `step-security/harden-runner`를 `egress-policy: audit`으로 추가했다(audit은 차단하지 않으므로 CI를 깨지 않는다). 기존 `portal-*` block job 6개(`portal-build-check` build, `portal-research-evidence` research-check, `portal-test` test·browser-e2e, `portal-license-and-sbom` notices·cooling)는 `block` + 허용 엔드포인트를 유지하며 R453이 audit으로의 후퇴를 막는다. 예외는 둘이다: 재사용 워크플로 호출 job `publish-openforge-status.yml:publish`(자체 steps/러너 없음), 그리고 서명/증명 권한을 가진 `portal-docker-publish.yml:sign` job(R379가 최소 액션 허용 목록과 첫 단계 SBOM 결과 게이트로 제한하므로 루트 서드파티 단계를 추가하지 않는다. D-RUNNER-EGRESS-SIGN-EXEMPT, 보호 검사 R379; R453이 harden-runner 부재와 R379 등록을 검증). **2단계는 아직 수행되지 않았다**: audit 인사이트(StepSecurity 런 인사이트)에서 워크플로별 실제 엔드포인트를 수집한 뒤 워크플로별로 `block` + `allowed-endpoints`로 전환한다. 빌드 provenance/build-time SBOM 생성도 #164 미해결 과제로 남음.
  - 예외 결과: 서명 권한(`id-token`/attestation)을 가진 `portal-docker-publish.yml:sign` job은 R379의 최소 action 허용 목록을 지키기 위해 harden-runner를 넣지 않으므로 egress audit 기록 없이 실행된다(D-RUNNER-EGRESS-SIGN-EXEMPT).
- 여러 저장소 간 카나리/점진적 채택(Canary/progressive adoption) 메커니즘 부재.
- 이슈 #165에서 언급된 다른 저장소들(`Beluga`, `OpenForge`, `KubeMetal`, `kube-ready-box`, `ldapium`, `nfs-quota-agent`)은 본 문서의 통제 대상에 포함되지 않음.
- `Go`, `Rust`, `Java` 의존성 그래프의 통제 수단은 없음. Python `research-evidence.yml`·`portal-research-evidence.yml`은 `.github/requirements/research-evidence.txt`로 전이 의존성 hash-lock이 적용됐으나, OpenForge 템플릿 복사본인 `.github/workflows/research-evidence-backfill.yml`은 `jsonschema==4.25.1` 단독 핀만 사용하며 hash-lock 미적용. 이 파일 상단은 OpenForge 템플릿 소유와 저장소별 복사 방식을 명시하므로 로컬 수정 대상이 아니다. `lint.yml`·`image-digest-drift.yml`의 수동 바이너리(`shellcheck`, `helm`, `yq`, `kubeconform`, `crane`)는 R445 쿨링 게이트가 `*_VERSION`/`*_SHA256` env 핀 변경을 베이스 대비 델타로 잡아 GitHub 릴리스 `published_at`이 7일 미만이면 실패시킨다(`check-ci-tool-cooling.py`의 `CI_BINARIES` 표가 도구별 업스트림 저장소·태그 형식의 유일한 출처이며, 표에 없는 `*_SHA256` 핀·표에 없는 체크섬 검증/64자리 hex 리터럴·`releases/latest` 다운로드·누락/중복 변수·태그 형식 불일치·prerelease·릴리스 조회 오류·rate limit은 모두 fail-closed. 워크플로 다운로드 URL은 표의 호스트/저장소와 `${*_VERSION}`을 그대로 써야 하며(리터럴 버전이나 포크 저장소 URL 거부, D-BINARY-URL-BIND), 핀이 바뀐 도구(shellcheck, yq, kubeconform, crane)는 `*_SHA256`이 GitHub 릴리스 에셋의 `digest`와 같아야 하고 digest가 없으면 실패한다(D-ASSET-DIGEST). `helm`은 `get.helm.sh`에서 받고 GitHub 릴리스에 tarball 에셋이 없어 쿨링만 적용되며 sha256은 업스트림과 대조되지 않는다. 워크플로 밖의 핀과 변경되지 않은 핀의 digest는 검사하지 않는다. D-BINARY-TABLE, D-GH-FAILCLOSED). 한계: 쿨링은 버전의 나이를 보장할 뿐 특정 버전이 무해함을 증명하지 않으며, 도구를 추가할 때는 `CI_BINARIES` 행을 같은 PR에 넣어야 한다. `shellcheck`는 APT 설치(버전 미고정, APT 서명만 신뢰)에서 고정 릴리스 바이너리 + sha256 검증으로 바꿨고(D-SHELLCHECK-PIN, R460; 예외 절차는 위 도구 표의 `APT_ALLOWLIST` 설명 참조), 쿨링 7일은 이제 게이트가 지킨다(v0.11.0 선택: v0.12.0은 2026-12-03 게시로 당시 5일차). 비용: 버전을 올릴 때 `lint.yml`의 `SHELLCHECK_VERSION`과 `SHELLCHECK_SHA256`을 함께 바꿔야 한다.
- R445의 쿨링·asset digest 검사는 `CI_BINARIES`에 등록된 핀에만 적용된다. 체크섬을 건너뛰는 다운로드와 검증 뒤 덮어쓰기는 같은 스크립트의 다운로드 가드가 막는다(#987, D-DOWNLOAD-ALLOWLIST, 엄격 모드 전용이라 베이스 파싱은 영향 없음). `.github/workflows/**`·`.github/actions/**`의 모든 외부 가져오기(`curl`, `wget`, `Invoke-WebRequest`/`iwr`, `gh api`, `gh release download`, 셸로 파이프하는 다운로드)는 (a) 등록된 `CI_BINARIES` 다운로드(`curl -o <파일> <URL 1개>`)로서 같은 step에서 그 *뒤에* 오는 `sha256sum -c`가 검증하는 바로 그 파일이거나, (b) `CI_FETCH_ALLOWLIST`의 명령 전체 정규식 항목(워크플로 경로, 정규식, 비어 있지 않은 사유)이어야 하며, 아니면 실패한다. 사유가 비면 미사용 항목이어도 실패한다. 현재 허용 목록은 포털 스모크 테스트의 `http://localhost:3000/api/health/{live,ready}` 상태 코드 조회(`portal-build-check.yml`, `portal-docker-publish.yml`)와 `release.yml`의 이 저장소 릴리스 태그 목록 조회(`gh api`)뿐이다. 또한 검증된 파일은 같은 step의 `sha256sum -c` 뒤에 리다이렉트(`>`, `>>`), `tee`, `cp`/`mv`/`install`/`ln` 대상, `-o`/`-O`/`--output`, `dd of=`, `sed -i`로 다시 쓰이면 실패한다. 한계: 위 명령어만 인식하며(`git clone`, python/node 내장 HTTP, 변수에 담긴 명령·경로, 셸 변수로 지정한 출력 경로, 설치된 사본(`/usr/local/bin/...`)의 덮어쓰기, `pip install <URL>`·`npx pkg@latest`·`aria2c` 같은 다른 가져오기 도구, 대상 디렉터리를 앞에 두는 `cp -t`·디렉터리로의 `mv`, 다른 step에서의 덮어쓰기, `c''url`·줄 이음으로 쪼갠 명령 같은 난독화는 보이지 않으므로 리뷰에서 확인한다) 허용 목록 사유의 줄 번호는 작성 시점 기준이다. COOLING_EXCEPTIONS는 나이 요건만 면제하고 digest 대조는 계속 수행한다.

## 5. 고정 도구 버전 변경 절차 (How to Bump a Pinned Tool)

고정된 도구 및 바이너리의 버전을 올릴 때 수행하는 작업 절차:

1. `.github/workflows/lint.yml`에서 해당 도구의 버전 변수와 `SHA256` 해시를 함께 수정한다.
2. `scripts/airgap/lib/refresh-binary-checksums.sh` 스크립트를 실행하여 `scripts/airgap/lib/binary-checksums.tsv` 테이블을 재생성한다.
3. 수정된 `git diff` 내용(버전 bump, SHA256 변경, tsv 갱신)을 리뷰 아티팩트로 제출한다.

## 6. Cosign 이미지 서명 및 Attestation 검증 아키텍처 설계 (narwhal#35)

### 1) Keyless vs Public Key (Key-based) 검증 방식 선택 근거

Sigstore Cosign은 Keyless(Fulcio OIDC + Rekor 투명성 로그) 및 Static Public Key/X.509 CA 방식을 모두 지원한다.

- **Keyless 방식의 한계 (Air-gapped 환경)**: Keyless 검증은 pod admission 또는 image verification 시점에 Rekor 투명성 로그(`rekor.sigstore.dev`) 및 Fulcio CA 조회가 기본 필요하다. 외부 인터넷이 차단된 공공/금융 에어갭 환경에서는 별도의 내부 Rekor/Fulcio 스택을 구축하여 운영하지 않는 한 Keyless 검증이 차단된다.
- **채택안 (Static Public Key / Trusted Authority)**: 에어갭 및 오프라인 검증이 필수인 Narwhal 클러스터 특성에 맞추어, **고정 공개키(Static Public Key) / 신뢰 x509 CA 기반 검증 모델**을 기본으로 채택한다.
- **D-REKOR (Rekor 투명성 로그 처리)**: CI(`portal-docker-publish.yml`)는 공개 이미지이므로 서명을 공개 Rekor에 계속 업로드해 온라인 소비자에게 투명성을 제공한다. 대신 **모든 오프라인 검증자는 tlog를 건너뛴다**: Kyverno key attestor(서명·CycloneDX attestation 모두)에 `rekor.ignoreTlog: true`, `ctlog.ignoreSCT: true`를 설정하고, 오프라인 `cosign verify`는 `--insecure-ignore-tlog=true`를 쓴다(예: `portal/docs/cosign-signing-setup.md` §5). 비용: 오프라인 검증은 고정 공개키에만 의존한다. 탈출구: 클러스터가 Rekor에 도달할 수 있게 되면 ignore 플래그를 제거한다. R74/R75d가 플래그 유지 여부를 검사한다.
- **Admission 정책 (Kyverno Audit Mode)**: `gitops/resources/kyverno-policies.yaml`에 `verify-image-signatures` ImageValidatingPolicy(`policies.kyverno.io/v1`)를 도입하여, `ghcr.io/dasomel/narwhal-portal:*` 및 `ghcr.io/dasomel/narwhal-portal@sha256:*`만 admission 시점 Cosign 서명 및 CycloneDX SBOM attestation 검사 대상으로 삼는다. `devtools`를 포함하되 `kube-system`, `istio-system`, `platform-system`, `security-system`은 제외한다. 현재 포털은 `devtools`에서 실행되므로 다른 제외가 대상을 숨기지 않는다. `validationFailureAction: Audit`, `required: false`를 유지한다(narwhal#683).
- **D-KYVERNO-VERIFY-SCOPE (범위·태그 호환)**: 이 저장소의 고정 키 서명 경로는 `.github/workflows/portal-docker-publish.yml`의 포털뿐이다. nfs-quota-agent와 공식 Harbor 이미지(`docker.io/goharbor/*`, 2026-12-14 이전에는 `ghcr.io/dasomel/goharbor/*` 재빌드)는 이 키로 서명하는 워크플로가 없어 제외한다. `mutateDigest: false`를 유지하고 `verifyDigest: false`로 바꾼다. [Kyverno 1.18 공식 의미](https://release-1-18-0.kyverno.io/docs/policy-types/cluster-policy/verify-images/overview/)상 `verifyDigest: true`는 digest 참조를 요구하므로 태그로 고정한 포털에 거짓 실패를 만든다. 서명·attestation 검사는 유지하지만 이미지 digest 고정을 강제하지 않는 비용이 있다. 탈출구: 서명 경로를 갖춘 이미지에만 범위를 확장하고 digest 변환을 채택할 때 두 digest 설정을 함께 켠다.
- **라이브 실측(2026-11-16, single, Kyverno v1.18.1)**: 범위 변경 후 타사 이미지 위반은 0건이 됐고 Kyverno가 포털을 처음 검사했다. 결과는 1.1.16·1.1.15 모두 `no signatures found` **실패**다. Cosign v3가 서명을 OCI referrer 번들로만 저장하고 레거시 `.sig` 태그가 없어 현재 검증 설정이 찾지 못한다(검증기 설정 7종 시도, 모두 실패). 클러스터 밖 `cosign verify --key`(v3.1.4)는 통과한다. 따라서 클러스터 내 서명 검증은 현재 동작하지 않으며 narwhal#684에서 추적한다. Audit 모드라 배포는 막지 않는다.
- **미검증 경계**: 현재 포털 게시 워크플로는 `cosign sign`만 실행하며 `cosign attest`로 CycloneDX 증명을 게시하지 않는다. 기존 CycloneDX 검사 블록은 유지하므로 서명이 유효해도 attestation 누락으로 Audit 실패할 수 있다. 클러스터 내 서명·attestation 성공을 이번 정적 변경만으로 주장하지 않는다.

### 2) Promotion & Verification Pipeline

```text
[Build & Scan Stage] -> [Cosign Sign & Attest] -> [Harbor Internal Registry] -> [GitOps & Kyverno Admission Audit]
```

1. **Build & Scan**: 이미지 빌드 후 Trivy 취약점/라이선스 검사 수행.
2. **Cosign Sign & Attest**: `cosign sign`으로 서명 생성 및 `cosign attest --type cyclonedx`로 SBOM 증명 첨부.
3. **Harbor Internal Registry**: 검증된 이미지를 Harbor 레지스트리로 promote.
4. **GitOps & Kyverno Admission**: ArgoCD 배포 시 위 범위의 포털만 Kyverno `verify-image-signatures`로 Audit 검사한다. 위 단계 2·3은 목표 경로이며 현재 포털 워크플로에는 Cosign 서명만 구현되어 있다. `10-verify-image-signatures.sh`는 파일 존재·줄 수 검사여서 암호학적 서명/증명 검증 증적이 아니다.

## SBOM 취약점 correlation identity (#53)

`correlate-sbom-vulnerabilities.py`는 container의 `RepoDigests` manifest digest가
존재하면 이를 우선하며, 불일치 시 같은 image name/tag여도 연결하지 않는다.
Digest evidence가 없을 때만 정확한 artifact name/tag 또는 Trivy OS suffix를
제거한 target으로 매칭한다. Prefix/substring은 identity가 아니다. Trivy
`ImageID`는 image config digest여서 manifest digest와 혼동하지 않는다.
Package component는 name과 installed version 모두 일치해야 한다.

검증: `python3 -m unittest discover -s scripts/airgap/tests -v` (offline).
이 검증은 CVE identity join의 회귀 증적이며, 실제 scanner/DB freshness나
release 전체 SBOM completeness를 증명하지 않는다.

Package ecosystem은 현재 Trivy `Result.Type`을 보존하지 않으므로 같은 name/version의
서로 다른 ecosystem package 구별은 후속 과제다. Container manifest identity 회귀와
실제 CLI의 JSON 출력/strict promotion gate는 함께 검증한다.

## CI mutable-input gate coverage (narwhal#164)

`python3 scripts/ci/check-mutable-inputs.py .github/workflows scripts/airgap/lib/binary-checksums.tsv`
is invoked by Agent Behavior for every workflow, including newly added workflows.
It rejects floating npm/pnpm/pip package versions, requirements installs without
`--require-hashes`, mutable Git archive refs, and download-to-shell/tar pipes, in
addition to latest tags/downloads and non-SHA GitHub Actions. Exact package
versions and frozen lockfile installs remain usable.

This is a source-text guard, not a shell interpreter or malware scanner. It does
not prove transitive package integrity, network containment, release age, SBOM
completeness, or trust in an exact version. Runner egress is audit-only outside the portal block jobs (phase 1, R453; phase 2 `block` is not done) and build
provenance gaps in #164 remain open. `research-evidence.yml` and
`portal-research-evidence.yml` now enforce `--require-hashes` via
`.github/requirements/research-evidence.txt`, and `scripts/ci/check-ci-tool-cooling.py`
gates 7-day release age on lockfile updates to `.github/tools/markdownlint/package-lock.json`
and `.github/requirements/research-evidence.txt`; `.github/workflows/research-evidence-backfill.yml`
(OpenForge template copy, identified by its header's upstream provenance and copy instructions)
still installs `jsonschema==4.25.1` without `--require-hashes`; update the upstream template rather
than editing this vendored copy locally. The cooling gate requires npm `name` (when present) to be a
string, validates `resolved` against the `https://registry.npmjs.org/<name>/-/<basename>-<version>.tgz`
tarball URL for that real name and version, rejects pip include/index options, tokenizes both
`--hash=X` and `--hash X` forms with lowercased `sha256` digests (rejecting other algorithms),
treats pinned `sha256` hash-set changes on the same version as deltas, fails closed when any
pinned hash has no matching PyPI file or any pinned PyPI file lacks `upload_time_iso_8601`, and
checks the latest PyPI upload time among files matching the pinned hashes.

## Upgrade bundle license review gate (#53)

`verify-upgrade-bundle.py`, `promote-upgrade-bundle.sh`, `check-license-policy.py`,
`08-generate-sbom.sh`, `09-verify-bundle-completeness.sh`, `diff-upgrade-bundle.py`,
and `.github/workflows/release.yml` all enforce the single canonical policy file
`configs/license-policy.json` (validated against `schemas/license-policy-1.0.schema.json`).
Blank, malformed, UNKNOWN, NOASSERTION (without an explicit `approved` entry in
`review_exceptions`), forbidden identifiers (including inside compound SPDX expressions
such as `MIT OR SSPLv1`), and unreviewed compound SPDX expressions fail verification
closed. Distribute `configs/license-policy.json` together with `scripts/airgap/lib/`
for offline validation. `build_sbom.py` emits byte-deterministic CycloneDX 1.5 and
SPDX 2.3 SBOMs plus `.sha256` checksums and `sbom-evidence.json`
(`schemas/sbom-evidence-1.0.schema.json`) linking digests, source commit, workflow run
ID, and policy hash; `verify-sbom-evidence.py` gates completeness and policy compliance.
This bundle/repo-inventory gate does not prove per-image OS filesystem package coverage
without an optional offline Trivy/Syft report join.

### Exceptions are license approvals, not inventory acknowledgements (#53)

Before #53 `scripts/test/lib/check-sbom-inventory-completeness.py` kept a private table
of artifacts that were merely *acknowledged* as "no mapped license" (an inventory
acknowledgement: the artifact is known to the inventory, nothing is claimed about its
license). Those 37 entries now live in `configs/license-policy.json` `review_exceptions`
and the same entry means something stronger: the artifact is **approved** to ship with
exactly that `license` value (today `NOASSERTION`). The entry matches on
`(kind, artifact, license)`; it never approves a different license the artifact later
acquires, never approves a forbidden one, and an entry that no evaluated artifact uses is
stale (the completeness check fails, and `check-license-policy.py --sbom ... --strict` —
used by `release.yml` — fails on it). New charts must get a real license row in
`component-licenses.tsv` (source cited in the note), not an exception; the six charts
added by #53 review (apisix-ingress-controller, cilium, cloudnative-pg, csi-driver-nfs,
gitea, nfs-quota-agent) were resolved that way from their upstream `LICENSE` files (Apache-2.0 for five, MIT for gitea). The `chart common@2.x.x` entry was removed in D14: `common` is a real vendored, deployed subchart (see D14), so it is covered by a license row (`helm/common@2.0.4`) instead of an exception.

### Decisions D6-D13 (#53 round 2)

| Id | Decision | Cost | Escape hatch |
|----|----------|------|--------------|
| D6 | `promote-upgrade-bundle.sh` verifies staged SBOM/evidence by default; missing files block | every promotion needs staged SBOMs | `--allow-missing-sbom`, logged as `sbom_verification=skipped` |
| D7 | a flat `A AND B` of individually allowed licenses is allowed; `OR`, `WITH`, parentheses still need an `allowed_compound_expressions` entry | none for AND (a conjunction adds no choice) | list the expression |
| D8 | `.deb` licenses come from each package's own DEP-5 copyright, saved by `07-save-apt-packages.sh` (`apt/copyright/`) and parsed offline by `deb_copyright.py`; unmapped names become `LicenseRef-deb-*`, free-form files yield `NOASSERTION`; a missing evidence file fails the SBOM build. No package-class blanket approval exists | free-form copyright files (libc6, nfs-common, quota ...) need a reviewed `package@version` exception per version | add the exception after reading the file, or fix the DEP-5 mapping |
| D9 | exceptions match `(kind, artifact, license)`; stale exceptions are reported and fatal under `--strict`; the checker no longer loads the policy at import | relicensing needs re-review | update the exception after review |
| D10 | bundle-mode SBOMs record `unknown` instead of the tool repository HEAD when no `--commit` is given | evidence without a commit is visibly incomplete | pass `--commit` to `08-generate-sbom.sh` |
| D11 | repo-mode build and verify require every canonical inventory (`images.txt`, `discover-charts.py`, `chart-upstream-sources.tsv`, `binary-checksums.tsv`) and compare images, charts and binaries (with digests) with the SBOM; an empty inventory is an error | partial checkouts cannot build the release SBOM | use the full repository |
| D12 | bundle verification recomputes sha256 of charts, bin, manifests and `.deb` files and requires `images.digests.json` plus a digest per image | old bundles must be re-saved with 02/07 | regenerate the bundle |
| D13 | SBOM upgrade diff keeps artifact kind (from the purl) and keys by `(kind, name)`, adding the version when a name repeats | a component going from one to several instances reads as removed+added once | none needed |

### Decisions D14-D18 (#53 round 3)

| Id | Decision | Cost | Escape hatch |
|----|----------|------|--------------|
| D14 | Stale-exception judgement is scoped to the SBOM that evaluates the kind: `check-license-policy.py --strict` needs `--scope repo` (image/chart/binary; `release.yml`, completeness gate) or `--scope bundle` (deb `package`; `verify-sbom-evidence.py --bundle`, i.e. `09`). A `package@version` exception, the only pass path for a free-form deb (D8), is therefore never stale in the repo gates. A bundle without any deb component did not evaluate the kind and flags nothing; an exception of an unknown kind is rejected by the completeness gate. Separately, charts vendored under `gitops/` (kubernetes-dashboard 7.14.0 and its kong, postgresql, common, ingress-nginx, cert-manager and metrics-server subcharts) are discovered by `vendored_charts.py`, one stdlib parser shared by `build_sbom.py` and the completeness gate. The old gate regex missed the 0-column `- name:` list `helm dependency update` writes, which made the live `common` subchart look stale; it was not stale (kong is enabled, postgresql and common are vendored in the deployed chart). A declared dependency that is not vendored fails the build | `--strict` callers must name a scope; a Chart.yaml shape the parser does not understand fails the build | extend the parser with a test |
| D15 | DEP-5 comma groups keep their precedence: `A or B, and C` is `(A or B) AND C`; mixed and/or between comma groups yields no license (`NOASSERTION`, needs a reviewed exception) | extra parentheses in the SBOM expression | none needed |
| D16 | a deb `copyright-link` resolves by `(name, version)` of the linking package; several candidate versions with none matching fails the build | a bundle with two versions of a linked package needs matching versions | bundle one version |
| D17 | SPDX output defines every `LicenseRef-*` it uses in `hasExtractedLicensingInfos` (sorted; text states only the unmapped DEP-5 name, never a guessed license); the policy keeps rejecting these ids | none | none needed |
| D18 | `allowed` lists `LGPL-2.0-or-later`, `LGPL-2.1-or-later` and `Zlib` (real Ubuntu debs declare them, e.g. libacl1, zlib1g; D8) next to the existing GPL-2.0 entries; D7 (flat `AND`) is what lets `GPL-2.0-or-later AND LGPL-2.0-or-later` pass. `LGPL-2.1-only` and `LGPL-3.0-only` stay off the list on purpose: a deliberate conservative policy judgement, not an oversight. They are copyleft with additional redistribution obligations (LGPL-3.0 adds anti-tivoization terms) that a reviewer should accept per artifact, so they need a reviewed exception, and the list is not widened symmetrically | an `-only` LGPL deb needs a reviewed exception | add an exception, or change `allowed` in a reviewed policy change |

### Decisions D19-D21 (#53 round 4)

| Id | Decision | Cost | Escape hatch |
|----|----------|------|--------------|
| D19 | Bundle-scope stale `package` exceptions are a warning, not a failure (`verify-sbom-evidence.py --bundle`, `check-license-policy.py --scope bundle --strict`). A `package` exception is an exact `name@version` key, so amd64/arm64 bundles or an older bundle that share one `configs/license-policy.json` each carry exceptions the others do not use; failing on them (D14's defect again) left no pass path. An unused exact key cannot approve another artifact. The sorted list is recorded in `sbom-evidence.json` `provenance.unused_package_exceptions` and warned on stderr. A version mismatch is still `needs_review` and fails. Repo scope (image/chart/binary) stays fatal under `--strict` | dead `package` keys linger until pruned | delete the key from `configs/license-policy.json` |
| D20 | First-party charts are an explicit list (`FIRST_PARTY_CHARTS` in `vendored_charts.py`: narwhal-apps, narwhal-platform, the only roots authored under `gitops/charts/`); every other root chart and every subchart is third-party and needs a license row. Flow-style `dependencies:`, a `requirements.yaml`, and a `charts/*.tgz` raise `ValueError` (D22 tightened the tgz rule) (the old home/sources heuristic silently dropped such charts from the SBOM) | adding a first-party chart needs one list edit | edit the list in the PR that adds the chart |
| D21 | `verify-sbom-evidence.py --repo-root` compares vendored charts (`vendored_charts()`, same module as the builder) with the SBOM by (name, version); `discover-charts.py` only sees ArgoCD helm pins, so a release SBOM missing the dashboard chain used to pass D11. Mutation: `VerifierMutationTests.test_repo_completeness_checks_are_load_bearing`. The airgap bundle does not carry vendored charts, so `build_sbom.py` bundle mode does not list them: `03-save-helm-charts.sh` saves only charts from `discover-charts.py` (Application templates with a literal `chart:` plus bootstrap `helm` pins; local-path apps are skipped, header lines 9-14), and `kubernetes-dashboard` is a `path: charts/kubernetes-dashboard` app (`gitops/charts/narwhal-apps/templates/kubernetes-dashboard.yaml:20`) served from the Gitea repo, not from the bundle | none | none needed |
| D22 | #953 follow-ups to D14/D19/D20, four fixes. (1) First-party is decided by path (`gitops/charts/<name>` with directory name == chart name and name in `FIRST_PARTY_CHARTS`), not by the `Chart.yaml` name, so an upstream chart reusing `narwhal-platform` elsewhere is inventoried. (2) First-party charts pass the same `requirements.yaml`, undeclared-dependency and `charts/*.tgz` checks and only their own (name, version) is left out, so a remote dependency added to one cannot drop out silently. (3) Any `charts/*.tgz` is rejected: vendored dependencies are directories (`gitops` holds no `.tgz`, measured), which also closes the `kong-extra-9.9.9.tgz` prefix match. (4) `verify-sbom-evidence.py --bundle` requires `provenance.unused_package_exceptions` to equal the recomputed list (a missing field fails; the builder always writes it, `[]` when no deb was evaluated), and the evidence schema declares it as an array of strings (optional there, so repo-mode and pre-D19 evidence still validate; the bundle check is the enforcement). `load_policy` rejects a `package` exception whose artifact is not `name@version` (exactly one `@`, both sides non-empty). Tests: `test_vendored_charts.py`, `test_sbom_bundle_licenses.py::test_recorded_unused_exceptions_must_match_the_recomputed_list`, `test_license_policy.py::test_package_exception_without_version_is_rejected` | a `.tgz` subchart now needs unpacking into a directory; a bundle evidence written by an older builder without the field fails `--bundle` | rebuild the evidence with `build_sbom.py`; unpack the chart |
| D23 | #953 N6: `verify-sbom-evidence.py --bundle` also checks SBOM -> disk. Each CycloneDX component is mapped by purl family: `pkg:oci/` to a `manifest.txt` image (name, tag), `pkg:helm/` to a `charts/*.tgz`, `pkg:deb/` to an `apt/*.deb`, `pkg:generic/` to a `bin/` or `manifests/` file, with the same (type, name, version) the builder derives. A component with no such file or line fails, and a component whose purl is in none of those families, or has no purl, fails (a bundle SBOM never lists one). Two components with the same (type, name, version) also fail, since the earlier one's digest would never be compared (the repo SBOM has none, measured with `build_sbom.py --from-repo`). Before this only disk -> SBOM was walked, so an SBOM listing a chart, deb, binary or image the bundle no longer held passed. Tests: `test_sbom_bundle_licenses.py::test_sbom_component_without_a_bundled_artifact_is_rejected`, `test_sbom_image_missing_from_the_bundle_manifest_is_rejected`, `test_sbom_manifest_file_deleted_from_the_bundle_is_rejected`, `test_sbom_component_with_an_unknown_or_empty_purl_is_rejected`, `test_duplicate_sbom_component_key_is_rejected` and the `*_check_is_load_bearing` mutation tests | a bundle SBOM built from a different tree than the one on disk now fails instead of passing; the repo-mode SBOM has no disk side and is unchanged | rebuild the SBOM with `build_sbom.py --bundle` from the bundle being verified |
| D24 | #953 N7: `promote-upgrade-bundle.sh` keeps calling `verify-sbom-evidence.py` without `--bundle`, deliberately. `staged/` holds `upgrade-bundle.json`, `sbom.cdx.json`, `sbom.spdx.json` and `sbom-evidence.json` only (the script reads exactly these; `scripts/airgap/README.md` describes the staged SBOM and evidence), never `charts/`, `apt/`, `bin/`, `manifests/`, `manifest.txt` or `images.digests.json`, so D12/D23 have nothing to read there. The artifacts live in the airgap bundle directory, and `09-verify-bundle-completeness.sh` already passes `--bundle` to the same verifier. Passing `--bundle "${BUNDLE}"` from promote was rejected: nothing proves the staged SBOM was built from that tree, so it would compare the wrong bundle and either block a valid promotion or pass on the wrong files. The staged manifest is still bound to the staged SBOM bytes by `verify-upgrade-bundle.py --sbom-dir` (D5) | promotion does not compare the SBOM with artifacts | run `09-verify-bundle-completeness.sh` on the bundle the staged SBOM was built from before promoting; binding a staged SBOM to a bundle tree needs an owner decision on how staging is produced |
| D25 | #953 N9: `scripts/airgap/lib/mini_jsonschema.py` is a stdlib validator for the keyword subset the two schemas use (`type`, `required`, `properties`, `additionalProperties`, `enum`, `const`, `items`, `minItems`, `minLength`, `minimum`, `pattern`, plus the annotations `$schema`, `$id`, `title`, `description`). `check-license-policy.py` `load_policy` validates the policy against `schemas/license-policy-1.0.schema.json` with it (a missing or unusable schema fails), and `verify-sbom-evidence.py` validates the evidence with it instead of `jsonschema` or the old top-level `required` fallback, so the result no longer depends on whether `jsonschema` is installed. `integer` accepts only a Python `int` (not `1.0`, which JSON Schema 2020-12 would accept), a deliberate fail-closed difference. The two scripts that still depended on `jsonschema` are closed by D26. A schema keyword outside the subset raises `SchemaError` (the gate fails) instead of being ignored. `load_policy` also rejects a license on both `allowed` and `forbidden` (case-insensitive); exception `kind` and `status` enums come from the schema. R459 validates `configs/license-policy.json` the same way and has two more mutations (kind outside the enum, allowed and forbidden overlap). Tests: `test_mini_jsonschema.py`, `test_license_policy.py::test_policy_is_validated_against_its_schema` and two siblings, `test_sbom_bundle_licenses.py` nested-evidence and unsupported-keyword tests | adding a schema keyword (for example `format`, `oneOf`) needs the validator extended in the same change, and `jsonschema`'s `format` assertions are no longer applied (neither schema uses `format`) | extend `mini_jsonschema.py` with a test, or drop the keyword from the schema |
| D26 | #953: `verify-upgrade-bundle.py` (`validate_schema`, against `schemas/upgrade-bundle-1.0.schema.json`) and `correlate-sbom-vulnerabilities.py` (`validate_correlation_schema`, against `schemas/sbom-correlation-1.0.schema.json`) now validate with `mini_jsonschema.py` on every run; the `jsonschema` import and the weak top-level fallback are gone. Both schemas use only the D25 keywords plus `format: date-time`, so `mini_jsonschema.py` gained `format` with exactly one supported value, `date-time` (strict RFC 3339: case-insensitive `T`/`Z`, seconds, a `Z` or `+hh:mm` offset required, real calendar date, no trailing newline); any other `format` raises `SchemaError`. `jsonschema`'s `FormatChecker` only asserts `date-time` when the optional `rfc3339-validator` package is installed, so the old result also varied with that; now `created_at` and `generated_at` are always checked. A schema using an unsupported keyword is reported as `Schema unusable: ...` and fails the gate (exit 1). A 6000-case mutation comparison against `jsonschema` 4.25.1 (no format checking) over both schemas differed only on `date-time` values (stricter here), never on any other keyword. Tests: `test_upgrade_digest.py` and `test_sbom_correlation.py` run the validators under `python -S` (no site-packages) and fail when the change is reverted; `test_mini_jsonschema.py` covers `date-time` and now also checks all four repo schemas | a correlation `generated_at` (or any `date-time` value) that `jsonschema` accepted without `rfc3339-validator` is now rejected (`created_at` already required an offset via `validate_freshness`); `format` values other than `date-time` fail the gate | extend `mini_jsonschema.py` with a test, or drop the keyword from the schema |
| D27 | #953 D-953-FLAT-INVENTORY: `bin/` and `manifests/` are flat by contract (`07-save-binaries.sh` writes `${OUT}/<name>` and `${MAN}/<name>` only). `build_sbom.py` `file_components` and the `bin`/`manifests` walk in `verify-sbom-evidence.py --bundle` used to skip every entry that was not `is_file()`, so a subdirectory (never inventoried, never hashed) passed, and a symlink (`is_file()` follows it) was hashed as its target and accepted. Both now fail closed, in the builder (`SbomInputError`, exit 1) and the verifier (an error naming the path): a `bin/`, `manifests/`, `charts/` or `apt/` that is itself a symlink or exists but is not a directory (`is_dir()` follows links); any symlink, subdirectory or special file (fifo, socket) under `bin/` or `manifests/`; and any `charts/*.tgz` or `apt/*.deb` that is a symlink or not a regular file (`is_file()` follows links, so a link was hashed as its target and accepted). `is_symlink()` runs before `is_file()`. Before this the builder rejected symlinks only for the copyright evidence files (`_read_copyright`), and the verifier only for the SBOM documents, the `.sha256` sidecars and `images.digests.json` (`_read_regular_bytes`, `_verify_sidecar`, `_verify_bundle_inventory`); the builder's `images.digests.json` read returns `{}` for a symlink rather than failing. A follow-up closes the `apt/copyright` and `manifest.txt` gaps: the builder routes `apt/copyright` through `_bundle_dir()` (only when debs exist; a symlinked or non-directory one raises `SbomInputError`; a missing one keeps its existing error when debs are present; the `.copyright-link` text files inside are not symlinks and are unchanged), the verifier rejects a symlinked or non-directory `apt/copyright` whenever `apt/` exists, with or without debs (it does not re-read license evidence: the builder's license results are recorded in the SBOM, `sbom-evidence.json` pins that SBOM's checksum, and the copyright text itself is not hashed, a follow-up candidate), and both the verifier and the builder (`_require_regular`) reject a symlinked or non-regular `manifest.txt` (`is_symlink()` before `is_file()`; `08-generate-sbom.sh` only tests existence with `[ -f ]` and then runs the builder, so the builder is the guard). Recursive inventory was rejected: it would turn an unexpected layout into accepted content. Tests: `test_sbom_bundle_licenses.py::FlatInventoryLayoutTests` (real builder/verifier subprocess runs per subdir; fails when either guard is removed) and `CopyrightAndManifestLinkTests` (the four follow-up guards: builder and verifier, `apt/copyright` and `manifest.txt`, each proven by removal) | a future layout change under these four directories makes the gate fail until the inventory is extended deliberately | extend `file_components` and the verifier walk together with a test; do not relax the guard |

Vendored subchart licenses (checked 2026-12-07 with `gh api repos/<repo>/license`, LICENSE read directly where the API said NOASSERTION): kubernetes-dashboard (kubernetes/dashboard), kong (Kong/charts), ingress-nginx, cert-manager, metrics-server are Apache-2.0; postgresql and common come from bitnami/charts, whose `LICENSE.md` states `SPDX-License-Identifier: APACHE-2.0` (the API returns NOASSERTION; the vendored postgresql README also carries the Apache-2.0 header). Rows with these notes are in `component-licenses.tsv`.

Not done in #53 (follow-ups): signing/attestation of the SBOMs and evidence, and strict
schema validation when `jsonschema` is not installed (the offline verifier falls back to a
required-field check there).

### #53 acceptance criteria to gate map

| Criterion | Gate (fail-closed) |
|-----------|--------------------|
| OSS inventory and deterministic CycloneDX 1.5 / SPDX 2.3 | `build_sbom.py`, `check-sbom-inventory-completeness.py`, `test_sbom_determinism_and_evidence.py` |
| License compliance, compound SPDX expressions | `configs/license-policy.json` via `check-license-policy.py` (CI, `09`, `promote`) |
| Checksums, provenance, offline evidence | `verify-sbom-evidence.py` (`09`, `release.yml`, `promote`) |
| SBOM bound to upgrade manifest | `verify-upgrade-bundle.py --sbom-dir` (`sbom_attestation.checksums`, D5) |
| Upgrade license diff | `promote-upgrade-bundle.sh` runs `diff-upgrade-bundle.py --fail-on-forbidden` against `promoted/`, logs `license_diff` (D4) |
| Vulnerability to SBOM correlation | `09` runs `correlate-sbom-vulnerabilities.py --fail-on-orphans` when `<bundle>/trivy-report.json` exists (D3); no bundle step produces that report yet |
| Gate wiring cannot be dropped | `check-sbom-release-gate.py --mutation-verify` (R459) |

### Attached pip file options (#164)

The requirements hash obligation also applies to pip's equivalent attached
`--requirement=file`, `-rfile`, `--constraint=file`, and `-cfile` forms. Actual CLI
negative tests reject all four without `--require-hashes`; hash-enforced variants
remain accepted. This closes an option-spelling bypass, not transitive integrity
verification of the existing exact-version Python CI install.

## Quarantine and rollback of a compromised dependency (narwhal#164)

악성 릴리스 또는 회수(retract/yank)된 릴리스가 고정된 도구·이미지·바이너리에서 발견됐을 때의 절차다. 이 저장소에는 추적되는 `requirements*.txt`, `package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`이 없다(`git ls-files`로 확인). 고정 지점은 아래 표의 파일뿐이며, narwhal-portal의 잠금 파일은 다른 저장소에 있다.

| 단계 | 조치 (정확한 명령/파일) | 강제화 수단 (`Enforced by`) |
| --- | --- | --- |
| (a) 동결 | 자동 갱신을 멈춘다. `.github/dependabot.yml`은 `github-actions`만 감시하므로 해당 Action 항목을 PR로 제거(또는 보류)한다. Renovate 설정은 없다. 에어갭 번들 입력(`scripts/airgap/07-save-binaries.sh`, `scripts/airgap/images.txt`)을 쓰는 번들 빌드를 중단하고, 이미 만든 번들은 전달하지 않는다. | 수동. `.github/dependabot.yml`이 유일한 자동 갱신 경로라는 점만 구조로 보장된다. |
| (b) 영향 범위 | `grep -rnF '<이름 또는 버전 또는 digest>' VERSIONS.md scripts/airgap/lib/binary-checksums.tsv scripts/airgap/lib/image-digests.tsv scripts/airgap/images.txt scripts/airgap/07-save-binaries.sh .github/workflows gitops` 후 `git log -S'<값>' --oneline -- <파일>`로 도입 시점을 찾는다. npm/pip 설치는 `python3 scripts/test/lib/check-install-scripts.py`가 출력하는 `KNOWN-ISSUE` 줄과 표 아래의 `grep -rnE` 명령으로 확인한다. | 수동 조회. `check-install-scripts.py`(R245)는 설치 줄이 패키지 스크립트를 실행하는지만 알려준다. |
| (c) 롤백 | 고정을 직전 검증본으로 되돌린다. 워크플로 도구는 `.github/workflows/lint.yml`의 버전과 `SHA256`을 함께, 에어갭 바이너리는 `scripts/airgap/07-save-binaries.sh`의 버전과 `scripts/airgap/lib/binary-checksums.tsv` 행을 `git log -p -- scripts/airgap/lib/binary-checksums.tsv`에서 찾은 이전 커밋 값으로 되돌린다. 이미지 태그는 `scripts/airgap/images.txt`와 `scripts/airgap/lib/image-digests.tsv`를 되돌린다. 이전 digest는 당시 리뷰된 값이므로 재다운로드로 새로 계산한 값보다 신뢰한다. | `07-save-binaries.sh`의 `fetch()`가 `binary-checksums.tsv`와 대조하고 행이 없으면 실패(R53/R54). `scripts/airgap/lib/refresh-binary-checksums.sh --check`와 `scripts/airgap/lib/refresh-image-digests.sh --check`가 표와 업스트림의 드리프트를 알려준다(네트워크 필요). |
| (d) 번들 재생성·재검증 | `scripts/airgap/07-save-binaries.sh`(및 필요 시 `02-save-images.sh`)로 번들을 다시 만들고 `scripts/airgap/09-verify-bundle-completeness.sh`(`--list`, `--bundle` 옵션), `scripts/airgap/lib/refresh-image-digests.sh --check`, `scripts/airgap/10-verify-image-signatures.sh`를 다시 실행한다. 마지막으로 `make lint validate test`. | `09-verify-bundle-completeness.sh`가 `image-digests.tsv`와 조인해 불일치를 실패 처리(R60). `10-verify-image-signatures.sh`는 Cosign 서명을 검증한다. |
| (e) 기록 | `docs/common/lessons-log.md`의 `Supply Chain Mistakes` 표에 행을 추가한다(날짜, 무엇이 들어왔고 어떻게 발견했는지, 롤백한 고정값, 판별자). 기존 유사 행이 있으면 새 행 대신 그 행을 보강한다. | `docs/common/agent-operational-rules.md`의 규칙(모든 수정은 행을 남김). 자동 검사는 없다. |
| (f) 자동화되지 않은 것 | 위 (a)~(e) 전부 사람이 수행한다. 악성 여부 판정, 레지스트리 회수 알림 수신, 이미 배포된 클러스터·이미 전달된 번들의 회수와 재배포, 유출 가능성이 있는 자격 증명의 폐기·회전, 자동화된 "롤백 PR" 생성은 없다. | 없음 (아래 미적용 목록과 같음). |

```bash
grep -rnE 'npm (install|ci)|pip3? install' .github/workflows scripts
```

`check-install-scripts.py`가 훑는 집합은 `.github/workflows/*.y(a)ml`과 `scripts/` 아래 `*.sh`·`*.txt`(`scripts/test/` 제외)뿐이다. 그 밖의 파일(Dockerfile, `gitops/`, 문서)의 설치 줄은 보지 않는다.

미적용 항목: 위 절차를 실행하는 스크립트는 없다. 빌드 러너가 이미 악성 코드를 실행했는지를 탐지하는 수단과 러너 아웃바운드 통제도 없다(4절). `check-install-scripts.py`는 설치 줄 텍스트만 검사하며, 정확한 버전이 악성인 경우 자체는 막지 못한다. 다만 설치 시 패키지 스크립트가 실행되지 않게 해 피해 범위를 줄인다. 기준선(`KNOWN_ISSUES`)은 비어 있다. 처음 기록됐던 3건(`lint.yml`·`markdown-changed.yml`의 `npm install -g markdownlint-cli@0.49.1`, `research-evidence.yml`의 `pip install 'jsonschema==4.25.1'`)은 각각 `--ignore-scripts`, `--only-binary=:all:`을 붙여 해소했다. 로컬에서 임시 prefix/venv로 동작과 휠 존재를 확인했을 뿐, 실제 CI 러너에서의 동작은 해당 워크플로가 실행되기 전까지 검증되지 않았다.
