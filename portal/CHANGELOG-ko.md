# Changelog

이 프로젝트의 주요 변경 사항은 이 파일에 기록됩니다.

이 형식은 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)를 따르며,
이 프로젝트는 [Semantic Versioning](https://semver.org/spec/v2.0.0.html)을 준수합니다.

[English](CHANGELOG.md) | 한국어

## [Unreleased]

## [1.2.2] - 2026-12-25

패치 릴리스: 읽기에 실패한 값이나 내장 예시 값을 화면이 정상, 빈 목록, 0으로 보여 주지 않도록 고치고, 감사 증거 API, 카탈로그 롤백, multi-source Argo CD 앱, 트레이싱 SDK의 결함을 수정했으며, OpenTelemetry와 Next.js의 보안 업데이트를 담았다. 일부 API 응답이 바뀌며 아래 각 항목에 적었다.

### Fixed

- **감사 로그와 Falco 이벤트를 각각의 Loki 테넌트에서 읽는다 (narwhal#1152):** 요청에 `X-Scope-OrgID`를 보낸다(`/api/governance/audit-evidence`는 `audit`, 런타임 이벤트는 `fake`). 테넌트가 없는 Loki는 이를 무시하므로 이 버전은 플랫폼 전환 전후 모두 동작한다. 먼저 배포한다. 감사 이벤트가 없는 5분 미만 구간은 최근 5분에 이벤트가 있을 때만 `empty`이고, 아니면 503 `no_audit_lines`다.
- **읽지 못한 목록과 보안 수치를 비어 있거나 깨끗한 것으로 보여 주지 않는다 (narwhal#1180, 2차):** 보안 화면(취약점 수, 런타임 이벤트, 스캐너 상태), 라우트, 네임스페이스, 이벤트, 스코어카드, 카탈로그 알림, 거버넌스 분산·리소스, 서비스 비용이 확인할 수 없는 것을 그렇게 표시한다. 표는 응답 상태를 확인하고 이전 목록은 오래된 값으로 표시한다. API 변화: `/api/security/summary`, `vulnerabilities`, `runtime-events`, `/api/settings/routes`, `/api/namespaces`, 유효 권한, 역할 매핑 preflight, 거버넌스 scorecard·distribution·resources·events는 503 `{error, reason}`이다. `/api/events`는 `X-Alertmanager-State`를 보내고(ArgoCD도 읽지 못하면 503), `/api/catalog/[name]`에 `alertsState`가 추가되며, `/api/security/trivy-db`의 스캐너 상태에 `unknown`과 `null` 개수가 생기고, 리소스의 클러스터·네임스페이스 수치는 `null`일 수 있다. 네임스페이스 목록을 읽지 못하면 권한 범위는 닫힌 채다. ArgoCD 프로젝트 매핑으로 들어올 수 있는 제한 사용자는 네임스페이스로 거르는 API(알림 silence, 복원과 PVC 확장 preflight 포함)에서 503 `namespaces_unread`를 받고(이전에는 빈 목록과 정상으로 보이는 내 앱), 내 앱, hero, 상태, 클러스터 화면은 네임스페이스를 읽지 못했다고 표시한다. 접근 권한이 아예 없는 사용자에게는 확인할 수 없다고 알린다. 사용자·그룹 설정은 오류 본문을 목록으로 읽지 않고, 리소스 탭은 측정되지 않은 파드 수와 비율을 대시로 보여 준다. 스코어카드 읽기 실패는 '데이터 없음'이 아니라 확인할 수 없음(또는 오래됨)이며 규칙 ConfigMap 실패일 때만 ConfigMap을 말한다. Argo CD 동기화 실패와 그룹 멤버 추가용 사용자 목록 읽기 실패를 알리고, 실시간 이벤트 스트림은 HTTP 오류 뒤에 다시 연결한다. 리포트가 없으면 취약점 DB 최신 여부를 말하지 않고(`/api/security/summary`에서 `vulnDb`가 빠진다), Prometheus가 실패하는 동안 동시 폴링은 지표 읽기 하나를 공유하며, 남은 개발용 예시 데이터는 삭제했다. 클러스터·네임스페이스·추이 비용은 일부 값과 '일부' 표시를 그대로 보여 준다. 단위 테스트와 모든 백엔드에 접속할 수 없는 개발 서버로 확인했고 실제 클러스터에서는 확인하지 않았다.
- **읽기 실패를 0, "없음", 정상, "worker"로 보여 주지 않는다 (narwhal#1180, 1차):** 상태 화면, 홈의 알림 카드와 추이 차트, 내 앱, 아키텍처 화면, 노드 화면이 확인할 수 없는 것을 그렇게 표시한다. API 변화: `GET /api/alerts`와 `/api/metrics/range`는 원본을 읽지 못하면 503, 노드 경로(`/api/nodes/[name]`, 튜닝 승인·적용)는 404 대신 짧은 `reason`이 있는 503이다. `/api/status`는 `nodes: null`, `/api/cluster`는 `null` 개수와 `unavailable`, `/api/hero`와 `/api/my-apps`는 `unavailable`과 마스코트 `unknown`(`/api/hero`의 `summary`에 있는 노드·파드 수는 `unavailable`에 항목이 없어도 `null`일 수 있다), `/api/metrics`는 `nodeMetrics: null`과 `role: null`을 줄 수 있다. 내 앱이 CPU 0%, 메모리 0%, 노드 0/0을 지어내지 않는다. 파드 지표가 없으면 0개가 아니고, 헤더 표시는 "노드 등록 경과"(이전 "가동 시간")이며, `/api/health/status`와 트레이스는 `0.1.0` 대신 빌드된 포털 버전을 알린다. `ContainerCreating`이 다른 대기 이유를 가리지 않는다. 새로 고침에 실패해 이전 값을 유지하는 홈 카드는 오래된 값이라고 표시하고, 상태 제목은 활성 인시던트 수와 읽지 못한 구성요소 이름을 말하며, API 서버가 Node에 대해 NotFound라고 답한 것만 404이고, 상태, 홈, 내 앱, 클러스터, 지표의 일부만 읽은 응답은 캐시하지 않는다(노드 상세의 30초 캐시는 그대로다). 개발용 예시 노드와 파드는 삭제했다. 보안, 라우트, 네임스페이스, 이벤트, 거버넌스 목록은 위의 2차에서 다룬다. 단위 테스트와 모든 백엔드에 접속할 수 없는 개발 서버로 확인했고 실제 클러스터에서는 확인하지 않았다.
- **노드 시스템 감사가 내장 예시 값을 더 이상 보여 주지 않는다 (narwhal#1176):** `/nodes/[name]`과 `GET /api/nodes/[name]`은 접속 가능한 모든 노드에 고정 데이터를 돌려주었다. 패키지 CVE, 커널·리소스 한계·패키지·디스크·NIC·cgroup·swap 값, containerd·kubelet 버전, `v1.31.4`, kube-proxy·containerd 설정, Cilium 대체 값이다. 이제 포털이 읽을 수 없는 항목은 `systemStatus`에서 `null` 또는 빈 목록이고, 화면에는 "확인할 수 없음"으로 표시하며 통과로 세지 않는다. 종합 상태는 "일부 미확인"이 된다. Kubernetes 버전은 API 서버에서, 런타임 버전은 Node status에서 읽는다. 실측 kubelet 값에는 현재값과 같은 권장값을 더 이상 붙이지 않는다(`recommendedValue: null`). 감사 탭의 자동 적용 버튼은 예시 데이터 행에 붙어 있었으므로 이제 제공하지 않는다. 적용 API는 그대로다. 실측 kubelet 설정에는 포털에 없는 `nodes/proxy` 권한이 필요하다. 단위 테스트와 가짜 Kubernetes API를 쓴 브라우저 확인까지이며 실제 클러스터에서는 확인하지 않았다.
- **노드 화면이 모든 파드를 정상으로 표시하지 않는다 (narwhal#1176):** 개요 탭의 워크로드 표는 고정된 녹색 배지를 보여 주었다. 이제 파드의 phase, Ready condition, 종료 중 여부를 따르며(준비 개수와 함께 준비 안 됨, 대기 중, 완료, 실패, 종료 중, 알 수 없음), 파드를 읽지 못하면 0개가 아니라 확인할 수 없다고 표시한다(narwhal#1180). 같은 화면에서 키가 없는 Cilium 설정은 `null`(암호화 키는 chart가 켠 경우에만 쓰므로 없으면 `none`이며 ztunnel도 알아본다), 대기 중인 파드는 `CrashLoopBackOff` 같은 이유를 보여 주고, containerd가 아니거나 버전이 없는 런타임은 미확인, 읽지 않은 컨트롤 플레인 플래그(`controlPlaneFlags: null`)와 재부팅 필요 여부(감사 탭)는 미확인으로 표시한다. 없는 용량은 `"0"`이 아니라 빈 값이고, 판정하지 않은 항목이 있으면 조치 0건을 녹색으로 칠하지 않으며, "Continuous Scan Insight" 표시는 없앴다. 단위 테스트와 가짜 Kubernetes API를 쓴 브라우저 확인까지이며 실제 클러스터에서는 확인하지 않았다.
- **감사 `requestURI` 가림의 남은 틈을 막았다 (#1164):** PEM 개인 키 블록은 앞의 이름과 관계없이(`tls.key=`, YAML 본문, 셸 스크립트 안) 인자나 query 값의 어디에 있든 END 줄까지 가린다. 인증서와 공개 키는 그대로 보인다. 한 인자인 `A=1 PASSWORD=ab cd`와 `password=f"..."`도 가린다. `su -c`, `fish -c`, `bash -o pipefail -c`, `sh +x -c`의 스크립트를 알아보므로 그 안에서는 가린 값 뒤의 명령이 보인다. 단위 테스트로만 확인했고 실제 클러스터에서는 확인하지 않았다.
- **감사 증거에서 흔한 이름 뒤의 비밀 값을 가린다 (#1156):** #1147부터 `requestURI`에는 `kubectl exec` 인자가 담기며 `GET /api/governance/audit-evidence`는 이를 기록된 그대로 돌려주었다. 이제 그 query에서 `password`, `token`, `secret`, `api_key`, `Authorization`/`Bearer` 같은 이름 뒤의 값을 서버에서 `[masked]`로 바꾸고, 새 필드 `maskedFields`에 `requestURI`를 적는다. 추정 방식이며 보장이 아니다(`-p value`나 이름 없이 넘긴 비밀은 알아보지 못한다). 호출자가 일부러 명령의 일부를 가리는 데 쓸 수도 있으므로 `maskedFields`가 있는 레코드는 Loki와 노드에 남는 원본과 대조해야 한다(131072바이트를 넘는 줄은 Loki에 줄인 사본이 남는다, #1155). `labelSelector`와 `fieldSelector`는 가리지 않는다. 단위 테스트로만 확인했고 실제 클러스터에서는 확인하지 않았다.
- **아주 큰 감사 이벤트 몇 개가 시간 구간 전체를 읽을 수 없게 만들지 않는다 (#1156):** `GET /api/governance/audit-evidence`는 Loki 응답이 4 MiB를 넘으면 503 `response_too_large`를 내고 아무것도 보여 주지 않았고, API 서버 사용자가 이 상황을 만들 수 있었다. 이제 한 번에 최대 200줄을 요청하고, 응답이 4 MiB를 넘거나 Loki가 413을 내면 더 작은 조각으로 읽는다(요청 24개, 줄 32 MiB, 15초 이내). 읽지 못한 것은 `state: "partial"`과 `reason` `response_too_large`, `oversized_entries` 또는 뒤 요청의 실패 사유로 알리며, 아무것도 읽지 못했을 때만 503이다. `limit`이 200 이하(기본값)인 구간은 여전히 요청 한 번이고, 더 큰 `limit`은 이제 여러 번 요청한다. 이 경로를 보여 주는 포털 화면은 아직 없다. 가짜 Loki 단위 테스트와 로컬 Loki 3.7.11 실행으로 확인했다(파일시스템 저장소. S3, 768 Mi 파드 제한, 클러스터에서는 확인하지 않음).
- **로그 파이프라인이 자른 값이 감사 증거에 표시된다 (#1155):** 클러스터의 `alloy-logs`는 이제 Loki에 너무 긴 감사 줄(131072바이트 초과)을 줄이고 `narwhalTruncated`로 표시한다. 파서는 `cutFields`와 `droppedFrom`을 `truncatedFields`에 더하고(알려진 이름만, 64자 이하 항목 최대 64개) `groupCount`에 원래 그룹 수를 보여 준다. 이것이 없으면 긴 한글 사용자명처럼 바이트 단위로 잘린 값이 온전해 보였다. 단위 테스트와 로컬 Alloy·Loki 실행이 만든 줄로 확인했고 실제 클러스터에서는 확인하지 않았다.
- **감사 파서가 필드 값 때문에 이벤트를 버리지 않는다 (#1150):** `GET /api/governance/audit-evidence`는 2048자를 넘는 `requestURI`뿐 아니라 긴 user agent, 그룹 목록, `sourceIPs`, 이름, authorization reason, 클라이언트가 정한 `Audit-ID`, 공백 username, 특이한 HTTP method(빈 verb), 100-599 밖의 status code, 인증 실패(user 없음)에도 이벤트 전체를 거부했다. 이제 이런 이벤트를 남긴다. 긴 값은 잘라 `truncatedFields`에 적고, 쓸 수 없는 값은 빼고 `omittedFields`에 적으며, 잘린 그룹 목록은 권한 그룹을 먼저 남기고 `groupCount`를 준다. username은 512자까지 유지한다(이전 256). `auditID`는 클라이언트가 정할 수 있어 고유하지 않다. 감사 이벤트가 아니거나 stage 또는 타임스탬프 형식을 쓸 수 없는 이벤트, 1 MiB를 넘는 줄은 계속 거부한다. 잘린 `requestURI`에는 명령의 뒷부분이 없다. 전체 줄은 control-plane 노드에 있다. 단위 테스트로만 확인했고 실제 클러스터에서는 확인하지 않았다.
- **`OTEL_ENABLED=true`에서 트레이싱 SDK가 다시 로드된다:** lock은 `@opentelemetry/api` 1.9.1을 해석했지만 설치된 OpenTelemetry SDK 패키지는 peer `>=1.10.0 <1.11.0`을 선언해, `@opentelemetry/sdk-node` import가 실패했다(`SeverityNumber` export 없음). 이제 `@opentelemetry/api`를 그 범위를 벗어날 수 없는 `~1.10.0`으로 직접 의존성에 두며, lock의 api 버전은 하나다. 배포는 `OTEL_ENABLED="false"`를 유지하므로 실행 중인 포털에는 영향이 없었다. 새 `src/instrumentation.test.ts`는 실제 SDK와 닫힌 로컬 포트로 `register()`를 실행하며 api 1.9.1에서는 실패한다.
- **자동 동기화 앱의 롤백 (#1117):** Argo CD는 이런 롤백을 거부하므로, cluster-admin은 확인까지 마친 뒤에야 번역되지 않은 `ArgoCD rejected the rollback (HTTP 400)`을 받았다. 이제 서비스 상세 화면은 revision 선택 목록과 Rollback 버튼을 비활성화하고, 이유와 되돌리는 방법(Git에서 해당 변경을 revert)을 한국어와 영어로 보여 준다. 판정은 Argo CD v3.6.7의 규칙 그대로다: `spec.syncPolicy.automated`가 있고 그 `enabled`가 `false`가 아니다. `POST /api/catalog/[name]/rollback`은 여전히 요청을 Argo CD에 보내며, 이 경우의 `outcome: "rejected"` 응답에 `code: "auto_sync_enabled"`가 추가되고 기존 필드는 바뀌지 않는다. 포털에서 자동 동기화를 끄는 기능은 제공하지 않는다. 페이지를 연 뒤 정책이 바뀌어 Argo CD가 거부하면 같은 안내가 컨트롤 아래에 나오고 앱을 다시 조회한다. 단위 테스트와 임시 fixture를 쓴 브라우저에서 확인했고 실제 Argo CD에서는 확인하지 않았다.
- **카탈로그 롤백 컨트롤 (#1116):** 결함이 두 개였다. `service-detail.tsx`가 `ServiceActions`에 `history`를 넘기지 않아 컨트롤이 렌더링된 적이 없었다. 이제 배포 이력 카드와 같은 목록을 넘긴다. 요청 필드 이름도 틀렸다. UI는 `{ historyId }`를 보냈지만 `POST /api/catalog/[name]/rollback`은 `{ id }`를 요구한다. 이제 UI는 `rollbackRequest()`로 요청을 만들며 API 계약은 바꾸지 않았다. `revision` 대신 `revisions`를 갖는 multi-source 앱의 항목은 그 값으로 표시한다. Argo CD는 자동 동기화를 켠 앱의 롤백을 거부하며, 라우트는 이를 거절(HTTP 400)로 알린다. 소스를 읽어 발견했고 실행 중인 포털에서는 확인하지 않았다.
- **multi-source Argo CD 앱 (#1118):** multi-source 앱의 배포 이력, sync status, sync result는 `revision` 없이 `revisions`를 갖는데 `ArgoApp` 타입에는 선언되어 있지 않았다. 7일 기간 안에 multi-source 배포가 있으면 `GET /api/governance/dora`가 예외를 던지고 배포 0건으로 응답했다. 이제 그런 배포도 건수에 포함하고 revision 목록으로 표시한다. 커밋은 조회하지 않으므로 lead time이 없다(revision 중 git SHA가 있으면 알 수 없음, 없으면 해당 없음). 카탈로그, 서비스 상세, Argo CD, My Apps, 이벤트 화면은 빈 값이나 `-` 대신 revision 목록을 보여 주고, 도메인 services 프로젝션은 `lastDeploy.revision: null`을 반환한다. 카탈로그, Argo CD, My Apps, 이벤트, 배포 이력, DORA 화면은 이제 git SHA만 줄이므로 긴 chart 버전을 7자로 자르지 않는다. 서비스 상세의 revision 카드는 단일 revision을 여전히 12자로, 도메인 services 프로젝션은 7자로 자른다. 응답 값이 바뀐다: sync API인 `POST /api/catalog/[name]/sync`와 `POST /api/argocd/sync`의 `app.revision`, 그리고 그 operation 이벤트 메시지의 revision은 SHA가 아닌 revision을 전체 값으로 담는다(이전: 앞 7자). `GET /api/argocd`, `/api/my-apps`, `GET /api/catalog`의 `revision`, `GET /api/governance/dora`의 `recent[].revision`, `GET /api/events`의 배포 설명도 같다. 롤백 선택 목록은 짧은 SHA와 날짜·시각을 보여 주고, 선택한 항목이 이력에서 사라지면 Rollback 버튼을 비활성화한다. 소스를 읽어 발견했고 단위 테스트에서만 재현했다.

### Security

- **OpenTelemetry 3.2.0 / 0.303.0 (GHSA-773w-m6cf-ww8g, #1133):** `@opentelemetry/core` >=2.3.0 <=2.12.1(2.12.2에서 수정)과 >=3.0.0 <=3.1.2(3.2.0에서 수정)에는 `W3CBaggagePropagator`의 CPU 서비스 거부(high) 결함이 있고, lock에는 3.1.1과 3.1.2가 있었다. 이제 3.2.0만 있으며 `auto-instrumentations-node` 0.85.0, `sdk-node`·`exporter-trace-otlp-http` 0.303.0, `resources` 3.2.0이다. 이에 따라 `gcp-metadata` 9.3.0과 `gaxios` 8.4.0(둘 다 major 업데이트)이 들어온다. `postcss` override는 `>=8.5.35`로 올렸고 lock의 버전은 바뀌지 않는다. `pnpm audit`는 이 권고를 보여 주지 않으므로 `check-supply-chain-policy.mjs`가 lock의 취약한 `@opentelemetry/core`에서 실패하도록 했다. 배포는 `OTEL_ENABLED="false"`를 유지한다. 전송은 로컬 더미 OTLP 수신기로 확인했고 Tempo로는 확인하지 않았다.
- **Next.js 16.5.1 -> 16.5.2:** 2026-12-15에 공개된 권고를 고친다. 포털 구조에 해당하는 것은 GHSA-88fg-wmqf-r2vf다. `GET`만 export하는 스트리밍 Route Handler에 자동 `HEAD` 요청이 오면 메모리가 누적되며, 포털은 이런 SSE 라우트 두 개(`/api/events/stream`, `/api/service-graph/stream`)를 자체 호스팅한다. 둘 다 스트리밍 전에 인증을 검사한다. 포털에서 재현하지는 않았다.

### Changed

- **의존성 업데이트:** `tw-animate-css` 1.4.0 -> 1.5.0, `postcss` 8.5.29 -> 8.5.35(`source-map-js` 1.3.0 포함), 개발 도구 `eslint-config-next` 16.5.2, `@playwright/test` 1.66.0, `vite` 8.4.4, `@tanstack/react-query-devtools` 5.108.7, `@types/node` 22.20.8, `@types/react` 19.3.4. 7일 cooling 기간이 지나지 않은 버전은 올리지 않았다.
- 이번 릴리스에서 검증한 것(2026-12-25, 로컬): `pnpm install --frozen-lockfile`, `pnpm lint`(오류 0), `pnpm typecheck`, `pnpm test`(273개 파일, 4694 통과, 1 todo), `pnpm build`, `scripts/harness-rules.sh`, `CI=true pnpm test:e2e`(16 통과) 통과. 실제 클러스터 동작은 검증하지 않았다. 배포로서는 릴리스되지 않았다: GitOps 핀은 별도 변경이다.

## [1.2.1] - 2026-12-21

패치 릴리스: 포털 의존성 업데이트만 포함하며 소스 변경은 없다.

### Changed

- **OpenTelemetry 패키지 (#1075):** `@opentelemetry/auto-instrumentations-node` 0.83.1에서 0.84.1, `@opentelemetry/exporter-trace-otlp-http`와 `@opentelemetry/sdk-node` 0.301.2에서 0.302.0, `@opentelemetry/resources` 3.1.1에서 3.1.2. 7일 lockfile 숙성 게이트를 만족하도록 lock은 `@opentelemetry/resource-detector-aws` 3.2.1, `@opentelemetry/resource-detector-container` 0.9.3, `systeminformation` 5.33.34(`instrumentation-host-metrics` 경유)를 유지한다. 새 버전 범위가 이를 허용하며 더 새로운 릴리스는 공개 7일 미만이었다. OpenTelemetry 3.1.x 패키지는 peer `@opentelemetry/api` `>=1.10.0 <1.11.0`을 선언하지만(1.2.0도 동일) lock은 여전히 `@opentelemetry/api` 1.9.1을 해석한다(lock을 resolve하거나 갱신할 때 pnpm이 unmet peer를 표시). 리뷰에서 측정한 결과, api 1.9.1에서는 `@opentelemetry/sdk-node`를 로드하면 오류(`SeverityNumber` 없음)가 나며 이는 이번 릴리스와 1.2.0 모두 같아서 `OTEL_ENABLED=true`이면 `src/instrumentation.ts`에서 실패한다. 배포는 `OTEL_ENABLED="false"`로 설정되어 있어 런타임 동작은 바뀌지 않는다. 트레이싱을 켜기 전에 `@opentelemetry/api` 1.10.0을 직접 의존성으로 추가하는 것이 후속 작업이다. 클러스터에서의 런타임 트레이싱 동작은 검증하지 않았다.
- **`shadcn` 4.23.0에서 4.24.1 (#1076)**, **`tailwind-merge` 3.7.1에서 3.7.3 (#1077):** 도구와 스타일 유틸리티의 패치/마이너 업데이트이며 `src/components/ui/`는 재생성하지 않았다.
- **`@tanstack/react-query` 5.108.4에서 5.108.7 (#1078):** 5.108.8과 5.108.9가 7일 숙성 게이트를 통과하지 못해 지정자를 정확한 버전으로 고정했다. `@tanstack/query-core`도 5.108.7로 잠긴다. `@tanstack/react-query-devtools`는 5.108.4를 유지한다.
- 이번 릴리스에서 검증한 것: `pnpm lint`, `pnpm typecheck`, `pnpm test`(240개 파일, 4207 통과, 1 todo), `pnpm build`, `scripts/harness-rules.sh` 통과. 브라우저와 실제 클러스터 동작은 다시 검증하지 않았다. 배포로서는 릴리스되지 않았다: GitOps pin은 별도 변경이다.

## [1.2.0] - 2026-12-20

마이너 릴리스: Kyverno 1.20 호환 정책 뷰, 노드 튜닝 승인의 fail-closed 단일 사용 원장, 테넌트 생성 입력 검증, LimitRange를 반영하는 PVC 확장 preflight, Next.js 16.5.1, Node 22.24.0 런타임 베이스 이미지.

### Added

- **정책 뷰의 Kyverno 1.20 CEL 정책 지원 (D-KYV-CEL, #1028):** 정책 페이지, 정책 evidence 뷰, KISA 점검과 정책 기준선 생성기가 `policies.kyverno.io/v1` 타입(`ValidatingPolicy`, `MutatingPolicy`, `ImageValidatingPolicy` 및 네임스페이스형)과 `PolicyException`도 읽는다. `KyvernoValidatingPolicy`, `KyvernoImageValidatingPolicy`, `KyvernoMutatingPolicy` 소스의 리포트 결과를 집계하고, 준비 상태는 `status.conditionStatus.ready`로 판단한다. Kyverno 1.20 미만 클러스터를 위해 기존 `kyverno.io` 종류도 계속 읽는다.
- **변경 승인 게이트: 순수 error budget 거버넌스 결정 함수 (#112, 첫 조각, D-112-GATE):** 새 `src/lib/domain/change-approval.ts`의 `evaluateChangeApproval(input, now, policy?)`가 `evaluateSlo` 결과, multi-window burn rate, 서비스 tier(`critical|standard|low`), 변경 위험도(`low|medium|high`)를 받아 `allow | require-approval | freeze`와 `ruleId`, reasons, 결정적 evidence(`slo.ts`와 같은 canonical JSON 위의 sha256, 정책 버전과 입력 스냅샷, 그대로 통과시키는 `correlationId`, 상위 `sloEvidenceDigest` 포함)를 돌려준다. 규칙은 첫 일치 우선: R1 잘못된 입력(알 수 없는 enum, NaN/음수 burn, 누락·불일치 burn window, throw하는 getter, 잘못된 정책)은 throw 없이 `require-approval`, R2 `breached` 또는 page급 burn은 `freeze`, R3 `no-data`/`stale`/`invalid`는 `require-approval`(fail-closed, freeze도 allow도 아님), R4 `at-risk` 또는 ticket급 burn은 `require-approval`이며 critical tier의 high risk는 `freeze`, R5 `healthy`는 low risk를 허용하고 medium risk는 critical tier만 제외하고 허용하며 high risk는 승인을 요구한다. burn window는 긴 창과 짧은 창이 모두 임계 `>=`일 때만 발화한다(D-112-BOUNDARY). 유효한 예외(approvalId, actor, reason, `now`보다 엄격히 뒤이며 정책 상한(기본 24h) 이내인 `expiresAt`)는 `freeze`를 `require-approval`로 낮추고 기록하며 `allow`는 만들지 않는다. 만료되었거나 형식이 잘못된 예외는 무시하고 사유를 기록한다(D-112-EXCEPTION). 기본 임계(page 14.4x 1h/5m와 6x 6h/30m, ticket 1x 3d/6h)는 Google SRE Workbook의 99.9% SLO 예시이며 다른 SLO 수준에 맞는지 확인되지 않아 설정 가능한 정책 상수로 두었다. `slo.ts`가 `strictTimestamp`를 export한다. 아직 어떤 route, UI, Prometheus 입력, 승인 원장에도 연결되지 않았다. 독립 리뷰 후 보강(D-112-TRUSTED-POLICY): 정책은 이제 별도 신뢰 인자인 세 번째 인수 `evaluateChangeApproval(input, now, policy = DEFAULT_CHANGE_APPROVAL_POLICY)`이며 입력 안의 `policy` 키는 무시한다. 정책은 검증(page급 window 1개 이상, 유한한 양의 임계, 유한하고 24시간 상한 `MAX_EXCEPTION_LIFETIME_SECONDS` 이하인 예외 상한)한 뒤 한 번만 읽어 고정 스냅샷으로 쓰고, 모든 입력 필드는 own property만 한 번 읽으며(`Object.hasOwn`) 배열도 한 번 복사하고, 함수는 getter/Proxy 배열/revoked Proxy에도 throw하지 않는다(R1). `healthy` SLO는 완전하고 일관(`slo.ts` 기준 `burnRate + errorBudgetRemaining = 1`, `0 <= errorBudgetRemaining <= 1`, `0 <= attainment <= 1`)해야 하며 아니면 R1이다. 예기치 못한 내부 실패도 `invalid-input:internal` 사유의 R1이다. evidence에 `policyDigest`(window를 이름순 정렬한 정책의 canonical sha256, 순서만 다른 정책은 같은 값)가 추가되어 같은 버전에 다른 임계를 가진 정책은 다른 digest를 갖는다. `>=` 경계는 이 게이트의 자체 선택이다: `slo.ts`는 `atRiskBudgetRemaining > 0`일 때만 burn 1.0을 at-risk로 보며 그 burn은 전체 window 기준이다. 알려진 후속: burnWindows에 관측 시각 없음, standard/low tier의 healthy medium-risk 자동 허용(소유자 정책 결정), 예외가 service/changeId/원장에 묶이지 않음.

### Changed

- **PVC 확장 preflight가 LimitRange `max.storage`/`min.storage`를 읽음 (#368, D-368-LIMITRANGE):** `POST /api/storage/pvc-expansion-preflight`가 ResourceQuota 다음에 네임스페이스의 LimitRange(`getLimitRanges`, `limit=100`)를 읽어 `PersistentVolumeClaim` `max.storage`(가장 작은 값)와 `min.storage`(가장 큰 값)를 적용한다. max를 넘는 요청은 새 사유 `exceeds-limit-range-max`로, min 미만은 `below-limit-range-min`으로 `blocked`이며(upstream LimitRanger는 PVC 수정 시 `min`도 다시 검증하므로 생성 이후 추가된 LimitRange가 거부할 수 있다), 도메인에 파싱 불가 값이 전달되면 "한도 없음"이 아니라 사유 `limit-range-evidence-missing`이다. 완전하고 식별된 목록은 증거이므로 `evidence_gaps`에서 `limit-range`가 빠지고 StorageClass·quota 증거도 있으면 verdict가 `allowed`가 될 수 있다. PVC max/min이 없는 완전한 목록은 "LimitRange 한도 없음"이라는 긍정 증거다(quota와 달리 없는 키 뒤에 숨은 다른 제약이 없다). 403/읽기 실패, `continue` 토큰(truncation), kind 불일치, 읽을 수 없는 항목·수량은 gap을 유지한다(fail-closed, 내부 정보 비노출). 응답에 가산 필드 `facts.limit_range_max_bytes_text`·`facts.limit_range_min_bytes_text`(바이트 또는 `null`)가 추가되고 `evaluatePvcExpansion`은 선택 입력 `limitRangeMaxBytes`/`limitRangeMinBytes`를 받는다. `allowed`는 admission 수준 사전검사(StorageClass·quota·LimitRange) 통과를 뜻하며 PV 백엔드 한도는 resize 단계 제약으로 여전히 미조회다. 클러스터 RBAC는 이미 `limitranges` get/list를 부여한다(D-LIVE-LIMITRANGES).
- **노드 튜닝 containerd 기준 행이 2.x sandbox 키와 pause 3.10.2를 표시 (#976, #995, #1051):** containerd 설정 행이 `pinned_images.sandbox (1.x: sandbox_image)`이며 권장값이 `registry.k8s.io/pause:3.10.2`이다.
- **Compliance 수용 사유를 Kubernetes 1.38.0 기준으로 재측정 (#1056, #1061, #1093):** kubeadm 컨트롤 플레인, etcd(3.7.3-0), CoreDNS(v1.15.0) 사유와 수용 규칙 `owner` 라벨 84개가 1.35 대신 1.38.0을 설명한다. 업그레이드된 Cilium(1.20.5), Istio(1.32.1), Harbor(1.20.0), Chaos Mesh(2.8.10), Valkey(9.2.2), Falco, Velero(v1.19.0)의 차트별 사유도 갱신했다. 수용 매칭은 그대로여서 규칙 파일에서 `owner`와 `reviewedAt` 필드만 바뀌었고 추가되거나 넓어진 수용은 없다.
- **OSS 버전 페이지와 업데이트 카탈로그가 플랫폼 업그레이드를 반영 (#1021, #1042, #1087, #1089):** Istio 이미지 매칭이 `docker.io/istio/pilot`이 되고 Keycloak은 더 이상 마이너 상한을 추적하지 않으며, 생성된 스냅샷이 Kubernetes 1.38.0(이전 1.35.7)과 새 컨트롤 플레인 행(kube-apiserver, kube-controller-manager, kube-scheduler, kube-proxy, etcd 3.7.3, CoreDNS 1.15.0, pause 3.10.2), 업그레이드된 Cilium 1.20.5, Istio 1.32.1, cert-manager 1.21.3, Argo CD 3.6.7, Keycloak 26.8.3, Kyverno 1.20.0, CloudNative-PG 1.31.0, OpenBao 2.7.3, Velero 1.19.0, Harbor 2.16.0, APISIX 3.21.0, SeaweedFS 4.58, Trivy 0.77.0, 그리고 Valkey, Chaos Mesh, yq, Sonobuoy 등의 새 행을 표시한다.
- **trivy-operator 0.37.0용 Trivy 점검 카탈로그 재생성 (#1033):** trivy-checks `v1.12.2-0.20261130103318-671ed08f30d4`로 고정한다.
- **런타임 베이스 이미지를 `node:22-alpine` Node 22.24.0으로 재고정 (digest `sha256:83d923b3…`, 2026-12-19 확인, 이전 22.23.2):** `portal/Dockerfile`만 변경. 멀티 아키 인덱스에 linux/amd64·linux/arm64가 있다. 빌드 입력만 바뀐 변경이다. 번들 npm(10.9.9)에 `tar` 7.5.22가 남아 있어 `docs/common/security-review-2026-12-18.md`의 이미지 스캔 항목이 해소됐다고 주장하지 않는다.
- **`portal/Dockerfile`에서 사용된 적 없는 Bun 설치 분기와 `oven/bun` 베이스 이미지를 제거 (`Dockerfile.dev`는 `bun.lock*` COPY glob만 제거):** 저장소에 `bun.lock`이 없어 `bun-source` stage와 `if [ -f bun.lock ]` 설치/빌드 분기는 실행된 적이 없다. pnpm 경로(`pnpm install --frozen-lockfile`, `pnpm build`, 같은 Node 베이스 digest, 같은 runner stage)는 그대로이므로 런타임 이미지 내용은 바뀌지 않는다. 빌드 입력만 바뀐 변경이다.
- **의존성:** `next`와 `eslint-config-next` 16.4.6 -> 16.5.1 (#1062), `lucide-react` 1.70.0 -> 1.84.0, `recharts` 3.10.1 -> 3.11.3, `tailwind-merge` 3.7.0 -> 3.7.1, `@tanstack/react-query` 5.107.1 -> 5.108.4 (#1014, #1016). 개발 도구는 `vite` 8.3.8 -> 8.4.1, `@vitejs/plugin-react` 6.3.0 -> 6.3.1, `@playwright/test` 1.65.1 -> 1.65.2, `@tanstack/react-query-devtools` 5.107.1 -> 5.108.4, `@types/node` 22.20.5 -> 22.20.7, `@types/react` 19.3.0 -> 19.3.3. 버전은 `portal/v1.1.43`과 현재의 `pnpm-lock.yaml`에서 해석된 값이며, `THIRD-PARTY-NOTICES.md`는 해당 PR에서 재생성했다.

### Fixed

- **승인 원장: 튜닝 승인의 fail-closed 단일 사용(Valkey 수명 동안) (#372, D-372-LEDGER):** 새 `src/lib/approval-ledger.ts`가 소비된 `approvalId`를 Valkey(`agent-approval-ledger:` 접두사, 원자적 Lua reserve 1회, TTL 없음, D-372-NO-TTL)에 `reserved` -> `executed` | `failed` 상태로 기록한다. 기존 상태가 있으면 어떤 상태든 재소비를 거부한다. 같은 digest는 replay(409 `approval-replayed`, 기존 값 유지), 다른 digest는 mismatch(409 `approval-ledger-digest-mismatch`)이며, 진행되지 않은 `reserved`(timeout·크래시, 결과 불명)도 거부되므로 재시도는 새 승인이 필요하다. 원장은 프로세스 메모리로 fallback하지 않는다. Valkey 오류·timeout·응답 유실은 `store-unavailable`이며 `POST /api/nodes/[name]/tuning/apply`는 503 `approval-store-unavailable`로 응답하고 `runHostJob`을 호출하지 않는다(서버에 반영됐지만 응답이 유실된 reserve는 다음 시도에서 replay로 거부된다). 작업 후 라우트는 `ok`(검증 성공) 또는 `failed`(Job이 실패로 종료했거나 적용 후 검증 불일치)만 기록한다. job timeout이나 실행 중 예외는 기록하지 않고 `reserved`(소비됨, 결과 불명, ADR 0002, D-372-UNKNOWN)로 남기는데, 호스트가 일부 변경됐을 수 있기 때문이며 `runHostJob`이 `finished`로 둘을 구분한다. 결과 기록 쓰기 실패는 로그만 남기고 소비 상태를 유지한다. 또한 `consumeTuningApproval`은 `expiresAt`을 파싱할 수 없거나 `approvedAt`·현재 시각 기준 승인 수명(2분, clock skew 30초 허용)을 넘으면 `approval-expired`로 거부하며, 이는 승인이 사용 가능한 기간을 제한할 뿐 재사용을 막지는 않는다. `approvedAt`/`expiresAt`은 서명 없는 클라이언트 값이므로 재사용 방지는 TTL 없는 원장 키만이 보장한다(D-372-NO-TTL. 비용: 키가 무한히 누적됨. escape hatch: 운영자가 보관 정책에 따라 `agent-approval-ledger:*`를 정리할 수 있으나, 정리된 approvalId는 다시 소비될 수 있는 위험이 있다). 한계(D-372-VOLATILE): 포털 Valkey는 영속성 없는 cache-only(PVC 없음)라 Valkey 재시작·OOM·재부팅 시 원장이 사라져 소비된 approvalId를 다시 쓸 수 있다. 단일 사용은 한 Valkey 수명 안에서만 성립하며 ADR D-EV-8(재시작 후 소비 이력 유지)은 아직 충족하지 못한다. 영속화(원장 전용 Valkey)나 HMAC 서명 grant는 #971로 미룬다. 범용 idempotency store의 fail-open 동작은 다른 소비자를 위해 그대로 둔다. Valkey가 없으면(개발 포함) 원장은 `store-unavailable`로 답하며 테스트는 in-memory store를 주입한다. #372에 남은 일: 재시작 후에도 유지되는 소비 이력(#971), grant 발급, 증거 저장과 리플레이, 범용 agent/MCP route와 UI이며 `domain/agent-invocation.ts`는 여전히 연결되지 않았다.
- **팀 식별자를 경계에서 검증하고 Gitea 싱크에서 fail-closed 처리 (#991, D-991-TEAM-ID):** cluster-admin 경로의 `POST /api/namespaces`가 `body.team`을 검증 없이 사용했고, 이 값은 `tenantPath()`(Gitea contents 경로)와 `tenantManifest()`(`narwhal.io/team` 라벨, `oidc:<team>` 그룹)로 흘러가므로, 조작된 team(`../x`, 개행, `a: b`, 과도하게 긴 이름, 비ASCII)이 `resources/tenants/` 밖에 tenant 파일을 쓰거나 YAML을 주입할 수 있었다. 새 leaf 모듈 `src/lib/tenant-ids.ts`가 `TEAM_GROUP_RE`(`auth.ts`에서 이동, `auth.ts`가 import하며 claim 정제 동작은 그대로), `isValidTeamId`, `isValidNamespaceName`을 가진다. `resolveNamespaceOwner`는 모든 역할에서 형식이 잘못된 요청/기본 team에 400 `Invalid team name`(route의 기존 400 형태)으로 답하고, `tenantPath`/`tenantManifest`는 잘못된 team 또는 namespace(RFC 1123 label)에서 throw하여 이후 호출자가 검증을 우회할 수 없다. team id는 Kubernetes 라벨 값 규칙 `[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?`를 따른다(최대 63자, 양 끝은 영숫자. claim 정규식은 64자와 가장자리 `-`/`_`를 허용했으나 저장소에 그런 team은 없고 `.`은 허용하지 않는다). R474 게이트의 `TEAM_RE`도 같은 규칙을 쓴다. 생성되는 `narwhal.io/team` 라벨 값은 큰따옴표로 감싸 YAML 스칼라 team(`true`, `123`, `null`, `0x1F`, `on`)도 문자열로 남는다. 세션 자유 텍스트 `requestedBy`는 YAML 주석에서 제어 문자와 유니코드 서식 문자(`\p{Cf}`, BOM, LRM/RLM)를 공백으로 바꾸고, PR 본문에서는 백틱을 제거한 인라인 코드로 렌더링해 표시 이름이 링크나 멘션을 주입할 수 없다. `resolveNamespaceOwner`는 `requestedTeam ?? teams[0]`를 검증한다(빈 `team`은 유효하지 않음). 유효한 이름의 manifest는 따옴표를 제외하면 이전과 같다. R474(`scripts/test/lib/check-tenant-namespace-contract.py`)는 generator 소스를 파싱하므로 generator 리팩터링은 같은 PR에서 R474를 갱신해야 하며, 렌더 정규식을 함수 선언 형태와 새 `${requester}` 치환에 맞게 갱신했다(변이 48개 유지).
- **`portal/scripts/harbor-kaniko-setup.sh`에서 시크릿 값이 `kubectl` 인자에 나타나지 않도록 수정 (#1006, #1009):** 스크립트가 `--from-literal` 값을 넘기는 대신 base64 Secret manifest를 stdin으로 `kubectl`에 전달한다.

### Security

- **포털 이미지 의존성 취약점 조치 (#1091):** pnpm overrides `cross-spawn ^7.1.1`(7.1.2로 해석)과 `ws 8.23.2`가 2026-12-18에 측정한 CRITICAL/HIGH 항목이 있던 버전(`cross-spawn` 7.0.6, `ws` 8.22.0)을 대체하고, kaniko 빌드 Job의 `alpine/git` init 이미지를 v2.54.0 -> v2.56.1로 올렸다. 베이스 이미지의 번들 npm에 포함된 `tar` 항목은 해소됐다고 주장하지 않는다(`docs/common/security-review-2026-12-18.md`).

### Operator notes / behaviour changes

- 포털 ClusterRole에 `policies.kyverno.io` 읽기 권한(정책 타입 6종의 `get`, `list`, `watch`와 `policyexceptions`의 `list`)이 필요하다. Kyverno 1.20 업그레이드(#1028)와 함께 GitOps 차트(`narwhal-portal-k8s.yaml`)로 배포된다. 권한이 없으면 CEL 정책과 예외 읽기가 실패하고, reader는 빈 목록 대신 읽기 실패를 보고한다.
- `POST /api/namespaces`의 형식이 잘못된 `team`은 이제 모든 역할에서 400 `Invalid team name`으로 거부된다(#991). 유효한 이름은 `narwhal.io/team` 라벨 값에 따옴표가 붙는 점 외에 같은 manifest를 만든다.
- 노드 튜닝 적용은 이제 Valkey가 필요하다. 없으면 `POST /api/nodes/[name]/tuning/apply`가 Job을 실행하지 않고 503 `approval-store-unavailable`로 답한다(#372).

## [1.1.43] - 2026-12-06

- **Loki에서 Kubernetes 감사 증거 제공 (#357, D-357-AUDIT-INGEST):** 서버 전용 리더 `src/lib/k8s-audit-source.ts`가 제한된 기간(최대 24시간, 최대 1000줄, `fetchWithPolicy`를 통한 응답 4 MiB 상한)에 대해 `{job="kube-apiserver-audit"}`를 조회하고, 모든 줄을 `parseK8sAuditLog`에 통과시켜 `{ records, rejectedCount, truncated, state }`를 반환한다. `state`는 `ok`, `empty`(5분 미만 기간에 Loki가 줄 없이 응답), `partial`(줄 수 상한 도달 또는 거부된 줄 존재), 코드화된 `reason`(`http_<status>`, `timeout`, `network`, `response_too_large`, `bad_response`, `error`. 파싱 가능한 타임스탬프가 없는 줄만 반환되면 `bad_response`) 또는 `no_audit_lines`(Loki 응답 정상, 감사 줄 없음)를 가진 `unavailable` 중 하나이며, Loki 장애는 빈 목록이 되지 않고, 5분 이상 기간에 감사 줄이 0개이면(lease 외 쓰기가 계속 발생하므로 수집 공백) `empty`가 아니라 `unavailable` `no_audit_lines`다. 바이트 상한 초과는 `partial`이 아니라 `unavailable`(`response_too_large`)이다. 새 `GET /api/governance/audit-evidence`(`cluster-admin` 전용)는 `since`(`<n>m` 또는 `<n>h`, 기본 `1h`, 최대 `24h`)와 `limit`(1-1000 정수, 기본 200)를 받고, 그 외 값은 보정하지 않고 400 `{ error, reason }`으로 거부하며, `{ evidenceKind: "k8s-audit", provenance, state, truncated, rejectedCount, window, records }`를 반환하고, Loki 장애 시 503 `{ error, reason }`으로 답하며 `Cache-Control: no-store`를 보낸다(캐시 없음). `requestObject`/`responseObject` 내용은 응답에 도달하지 않는다(파서가 허용 목록만 유지하며 테스트는 카나리 시크릿을 사용한다). 운영 이벤트 라우트는 변경하지 않았다. #357에 남은 일: 이 라우트를 쓰는 UI가 없고, alloy-logs 롤아웃 후 Loki 스트림의 라이브 증명이 필요하다.
- **Keycloak admin·Gitea·ArgoCD·APISIX 자격 증명이 파드 재시작 없이 회전 (#382, 세 번째 슬라이스, D-382-9):** Deployment가 `narwhal-portal-secrets`를 읽기 전용 디렉터리(`/var/run/secrets/narwhal-portal/providers`, kubelet이 갱신하도록 subPath 없음, 프로바이더 키 여섯 개만, `optional: true`, `defaultMode 0440`)로도 마운트하고 `KEYCLOAK_ADMIN_CLIENT_ID_FILE`, `KEYCLOAK_ADMIN_CLIENT_SECRET_FILE`, `GITEA_TOKEN_FILE`, `ARGOCD_TOKEN_FILE`, `APISIX_API_KEY_FILE`, `APISIX_API_KEY_READONLY_FILE`을 설정한다. `envFrom`은 남겨 두므로 `*_FILE`을 읽지 않는 구형 포털 이미지도 롤아웃 중 계속 동작한다(병합, 포털 이미지 릴리스, ArgoCD 동기화 순). 새 `src/lib/provider-secret.ts`가 `<VAR>_FILE`을 읽어 파일의 inode·크기·mtime이 바뀔 때까지 캐시하므로 kubelet이 동기화한 회전이 다음 호출에 반영된다. `<VAR>_FILE`이 없으면 기존처럼 env를 쓴다. 프로덕션에서 설정된 파일이 없거나 비었거나 읽을 수 없으면 해당 프로바이더의 타입 자격 증명 오류를 새 reason `unreadable`(또는 `missing`/`empty`)로 던지고 env로 **대체하지 않는다**(비프로덕션은 대체). 메시지에는 변수 이름과 경로만 담고 값은 담지 않는다. 프로바이더가 401을 돌려주면 캐시 값을 버려 다음 호출이 파일을 다시 읽는다(APISIX가 거부된 읽기를 빈 목록으로 삼키는 동작은 그대로이며 여전히 열린 항목). 정적 검사 R456이 차트 배선을 고정한다(변이 18개). 파일 값과 env 값은 모두 앞뒤 공백을 잘라 쓰며(D-382-9), `defaultMode`에는 그룹 읽기 비트가 있어야 한다(0400은 사용자 1001이 읽지 못한다). 비용: 이후 릴리스에서 `envFrom` 키를 없애기 전까지 같은 값이 env와 파일 두 경로로 노출된다. D-382-4를 대체한다.

- **남은 호출부에서도 ArgoCD 장애가 빈 목록·0 개수·"찾을 수 없음"으로 보이지 않음 (#377, 두 번째 슬라이스):** `getArgoAppResult(name)`가 `{ app, state, reason? }`를 반환한다. `app: null`과 `state` `ok`는 ArgoCD가 404로 답한 경우뿐이고, 자격 증명 실패·403·5xx·전송 오류·읽을 수 없는 본문은 타입 `reason`(`missing` | `empty` | `rejected`, HTTP 클라이언트 종류, `upstream_error`)을 가진 `unavailable`이며 메시지·URL·토큰은 담지 않는다. 성공한 읽기만 캐시하며 `getArgoApp()`은 non-throwing 래퍼로 유지된다(D-382-5, D-377-APP-RESULT). 상세 조회는 이제 404 대신 **503** `{ error: "ArgoCD unavailable", reason }`을 반환한다: `/api/catalog/[name]`, `/api/cost/[svc]`, `/api/cost/trend?scope=service`, `/api/scorecards/[svc]`(`evaluateService`가 메시지에 "not found"가 없는 새 `ArgoUnavailableError`를 던진다; D-377-SCORECARD). **동작 변경:** 필드를 넣을 수 없는 배열 응답인 `/api/catalog`는 ArgoCD를 읽을 수 없으면 `[]` 대신 503 `{ error, reason }`을 반환하므로 카탈로그 표와 명령 팔레트는 오류 상태를 표시한다(D-377-CATALOG-503). `/api/governance/dora`는 0 배포 대신 `deployFrequency: null`, `totalDeploys: null`, `dependency: { state: "unavailable", reason }`을 반환하고 위젯은 사용 불가 상태를 표시한다(D-377-DORA). `/api/architecture`와 서비스 그래프(`getServiceGraph`, `getServiceDependencies`)는 `dependency`를 추가 필드로 노출하고, 서비스 그래프 SSE 스트림은 사용 불가일 때만 틱 페이로드에 추가한다(D-377-STREAM). `/api/events`는 배열 응답이므로 `X-Argocd-State: unavailable`과 `X-Argocd-Reason` 응답 헤더로 표시하고 알림 이벤트는 유지한다(D-377-EVENTS-HEADER). ArgoCD가 사용 불가인 동안 만든 이 응답들은 캐시하지 않으며(D-377-NOCACHE), TTL 동안 `[]`를 캐시하던 스코어카드 목록(`evaluateAll`)도 포함한다. 따라서 장애 중에는 요청마다 ArgoCD 타임아웃을 기다린다. 호출부가 없던 `getArgoStatus()`는 제거했다. 후속(D-377-DORA-MTTR, D-377-SCORECARD-LIST): DORA 장애 페이로드는 `knownOutcomeDeploys`와 `unknownOutcomeDeploys`도 0이 아닌 `null`로 두고 MTTR은 Prometheus에서 계속 계산하므로, 위젯은 배포 지표를 사용 불가(`—`, 차트·표 없음)로 표시하면서 MTTR은 보여 준다. `evaluateAll`은 이제 `{ evals, dependency }`를 반환하며 목록 조회는 성공했지만 앱별 조회 중 하나라도 사용 불가이면 `dependency: { state: "unavailable", reason }`(타입 사유가 없으면 `upstream_error`)을 보고한다. `/api/scorecards`는 평가된 부분 집합과 함께 이 상태를 노출하고(`ArgoDependency`에 `degraded` 상태가 없어 부분 조회도 `unavailable`을 공유), 이 부분 목록은 캐시하지 않는다. #377에 아직 열려 있는 항목: hero mascot은 여전히 빈 목록에서 계산되고, 아키텍처·서비스 그래프·스코어카드 화면과 `/api/events` 헤더는 UI가 `dependency`를 읽지 않으며, 동기화/롤백 재조회 `getArgoAppFresh()`는 사용 불가 ArgoCD를 여전히 `null`로 매핑한다.

- **ArgoCD 장애가 정상 0개 앱 요약으로 보이지 않음 (#377):** `getArgoAppsResult()`가 `{ apps, state, reason? }`를 반환한다(`state`는 `ok` 또는 `unavailable`, `reason`은 타입 자격 증명 사유 `missing` | `empty` | `rejected` 또는 `timeout` 같은 HTTP 클라이언트 전송 종류이며 메시지 본문·URL·자격 증명 값은 담지 않는다). `getArgoApps()`는 non-throwing 래퍼로 유지된다(D-382-5). `/api/argocd`는 `dependency: { state, reason? }`를 추가하고 ArgoCD를 읽을 수 없으면 요약 개수를 `0`이 아닌 `null`로 돌려주며 대시보드 카드는 사용 불가 상태를 표시한다. `/api/hero`, `/api/my-apps`, `/api/scorecards`도 같은 상태를 추가 필드로 노출하고(`dependencies.argocd` / `dependency`), `/api/my-apps`와 `/api/hero`는 사용 불가 응답을 더 이상 캐시하지 않는다(D-377-ARGO-RESULT, D-377-NOCACHE). 따라서 장애 중에는 해당 요청마다 ArgoCD 타임아웃을 기다리며, 이는 의도한 절충이다. 결과 사유는 하나의 export 타입 `ArgoAppsReason` / `ArgoDependency`로 통일했다(D-377-TYPE). 자격 증명 실패는 `unauthorized`가 아니라 타입 사유를 가진 `unavailable`로 매핑한다. 첫 슬라이스 이후 남은 항목은 위의 두 번째 슬라이스 항목을 본다.
- **버전이 있는 SLO 정의와 결정적 증거 내보내기(`D-366-SLO-EVIDENCE`, #366, 첫 슬라이스):** `SloDefinition`에 선택 필드 `schemaVersion`(`slo/1`)과 `policyVersion`(작성자 문자열, `[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}`)이 추가된다. `evaluateSlo`는 버전 없는 정의와 호환되지만 한쪽만 있거나 형식이 잘못된 쌍은 `invalid`(`invalid-definition-version`)다. `SloObservation`에 선택 필드 `source`(`{kind, query?}`)가 추가된다. 새 순수 함수 `buildSloEvidenceExport(def, obs, evaluatedAt)`는 엄격하게 파싱한 `evaluatedAt` 시점의 `evaluateSlo`로 SLO를 직접 평가하고(시계 읽기 없음, 호출자가 넘긴 결과 없음) 버전, 목표, 윈도우, 신선도·위험 임계값, good/total 이벤트, 달성률, 번 레이트, 잔여 에러 버짓, 상태, `observedAt`, `source`(그대로 내보냄), `evaluatedAt`과 `evidenceDigest`(digest를 뺀 정규 JSON의 sha256)를 키 정렬된 정규 JSON으로 돌려준다. 정의와 관측값에서 `evaluatedAt` 시점의 상태를 다시 계산하므로 no-data가 healthy로 내보내질 수 없고, 오래된 관측값은 더 늦은 `evaluatedAt`에서 `stale`이 된다. 버전 없는 정의는 `invalid`로, 엄격한 RFC3339가 아닌 `evaluatedAt`은 `invalid`(`invalid-evaluated-at`)로 닫힌다. 순수 도메인 코드이며 라우트, 수집, UI 변경은 없다. #366에서 아직 열려 있는 것: 증거 라우트, Prometheus 수집, 위반-알림 연결, 비용 단가 스냅샷.

- **라이브 Kubernetes informer 이벤트에 발생 클러스터 표시 (#379):** 라이브 informer가 수집하는 이벤트에 추가 필드 `cluster_id`(기본 클러스터, `DEFAULT_CLUSTER_ID`)가 붙는다. 이 값은 모듈 전역이 아니라 이벤트 빌더의 인자로 전달되고, `pushEvent`는 저장·브로드캐스트되는 이벤트에 그대로 유지한다(값을 주지 않는 producer는 `null`). `cluster_id`가 권위 있는 값이며 프로세스 내부 producer(informer와 작업 수명주기 이벤트, 둘 다 `resource.cluster`도 같은 값으로 설정)만 설정한다. 외부 ingest 라우트는 이 값을 복사하지 않으므로 웹훅 본문으로는 지정할 수 없고, `resource.cluster`는 설명용일 뿐이므로 클러스터 범위 판단은 `cluster_id` 기준이어야 한다. informer 리스 키는 `live:k8s-informer:lease`를 유지하며(테스트로 고정) 이 변경이 두 번째 리더를 만들지 않는다. 다만 Valkey를 쓸 수 없으면 informer는 여전히 모든 레플리카에서 로컬 watch로 폴백한다. `cluster_id`는 표준 `EventEnvelope`에도 추가했다. 결정 `D-379-CLUSTER-STAMP`. 당시 남았던 항목(클러스터별 watch와 리스, SSE `cluster_id` 필터, 멱등 키의 클러스터)은 아래 클러스터별 informer 항목에서 다룬다.

- **레거시 호환 리스와 SSE 클러스터 필터를 갖춘 클러스터별 라이브 Kubernetes informer (#379):** informer가 더 이상 싱글턴이 아니라 클러스터별 인스턴스 맵이며, 인스턴스마다 자체 리스, resourceVersion, 백오프, 상태를 가진다(`D-379-PER-CLUSTER`). 기본값에서는 기본(primary) 클러스터만 시작한다. 등록된 비기본 클러스터는 `LIVE_INFORMER_CLUSTERS`(쉼표로 구분한 id, 기본 꺼짐)에 나열된 경우에만 시작하며, 각각 레지스트리 자격 증명과 CA를 `clusterFetch`로 사용하고 기본 토큰은 쓰지 않는다. 미등록·미구성 클러스터는 건너뛰거나 재시도하며 기본 클러스터로 대체되지 않는다. `clusterFetch`가 응답 전체를 버퍼링하므로 비기본 watch는 30초 제한 롱폴이고, 그 클러스터 이벤트는 최대 약 30초 늦게 도착할 수 있다(`D-379-NONPRIMARY-WATCH-BATCH`). 리스 마이그레이션(`D-379-LEASE-MIGRATION`): 기본 클러스터는 정확히 `live:k8s-informer:lease`를 유지하므로 롤링 업데이트 중 예전 싱글턴 레플리카와 새 레플리카가 기본 리더를 둘로 만들지 않는다. 비기본 클러스터는 `live:k8s-informer:lease:<clusterId>`를 쓴다(`cacheKeys.liveK8sInformerLeaseForCluster`, 캐시 키 계약에 등록되고 테스트로 고정). 멱등성 키(`D-379-IDEMPOTENCY-MIGRATION`): 기본 클러스터는 `source-event:kubernetes:<uid>:<rv>`를 그대로 유지해 중복 제거가 초기화되지 않고, 비기본 이벤트는 `source-event:kubernetes:<clusterId>:<uid>:<rv>`를 쓴다. `GET /api/events/stream`은 선택 파라미터 `cluster_id`를 받아 `isValidClusterId`로 검증하고(형식 오류·미등록 400, 미구성 503) 인접 라우트와 같은 클러스터 범위 `requireEffectiveScope`로 인가한 뒤, 최상위 `cluster_id`가 일치하는 이벤트만 전달한다(`resource.cluster`는 쓰지 않음). 따라서 `cluster_id`가 없는 이벤트는 필터링된 스트림에 나타나지 않는다(`D-379-SSE-FILTER`). 파라미터가 없으면 기본 클러스터 또는 `cluster_id`가 없는 이벤트만 전달되어 기존과 같다. 이때 적용되는 범위가 기본 클러스터의 것이고 `isEventFiltered`는 `cluster_id`를 보지 않기 때문이며, 비기본 클러스터 이벤트는 `?cluster_id=`로만 볼 수 있다(`D-379-UNFILTERED-PRIMARY-ONLY`). 스트림 라우트가 라이브 이벤트 링의 유일한 소비자다. `getLiveK8sInformerStatus()`는 기본 클러스터 필드를 평평하게 유지하고 `clusters`(클러스터별 상태)와 `leaderlessFallback`을 추가한다. Valkey 중단 시 로컬 watch는 클러스터별로 유지되며 플래그와 장애당 1회 로그 `leaderless-fallback`으로 드러난다(`D-379-LEADERLESS-FALLBACK`). watch 루프도 기본·비기본 경로 모두 보강했다. 스트림 안의 `{"type":"ERROR"}` 객체의 `code: 410`을 Gone으로 보고 재동기화하며, 1초 미만에 끝나는 watch 주기(빈 응답, 즉시 종료, 반복 410)는 1초로 맞춰 원격 apiserver를 계속 두드리지 않는다(`D-379-STREAM-410`, `D-379-MIN-CYCLE`). 아직 등록되지 않았거나 레지스트리 조회가 실패한 비기본 클러스터는 프로세스 수명 동안 건너뛰지 않고 백오프(5초에서 60초까지 2배)로 재시도하며(`D-379-STARTUP-RETRY`), 재동기화 페이지 상한도 기본 클러스터와 같은 2 MiB다. 웹훅과 informer 사이의 중복 제거는 기본 클러스터에만 성립한다. 매니페스트 변경 없음. 남은 과제: 비기본 watch용 스트리밍 전송, Valkey 중단 시 레플리카 간 내구성 있는 중복 제거.

- **Keycloak admin·Gitea·ArgoCD·APISIX 타입 자격 증명 오류 (#382, 두 번째 조각):** `KeycloakCredentialError`, `GiteaCredentialError`, `ArgoCDCredentialError`, `ApisixCredentialError`가 이제 `reason`을 가진다(`missing`: 변수 미설정, `empty`: 빈 값, `rejected`: 프로바이더의 HTTP 401/400, `malformed`: `access_token` 없는 Keycloak 토큰 응답, Keycloak만 `unexpected_status`: 403·404·429 등 그 밖의 비5xx 토큰 응답이며 메시지에는 상태 번호만 담고 본문은 담지 않는다, D-382-8). Keycloak도 빈 client id/secret을 다른 셋처럼 trim해서 판정한다. 메시지는 변수 이름만 담고 값은 담지 않는다. APISIX 라우트, Keycloak 사용자/그룹, 사용자 활성화 설정 라우트는 자격 증명 실패 시 일반 500 대신 503 `{ error, reason }`으로 응답하며 Gitea 네임스페이스 요청도 같다(D-382-6). `/api/domain/services`는 capability detail에 "ArgoCD could not be read" 대신 `ArgoCD credential <reason>`을 담는다(여전히 503, D-382-7). 의도적으로 바꾸지 않은 것(D-382-4): 라이브 Deployment는 이 네 자격 증명을 `narwhal-portal-secrets` env로 주입하므로 시크릿을 바꾸면 여전히 파드 재시작이 필요하다. 파일 마운트로 옮기려면 매니페스트 변경이 필요해 새 프로덕션 출처 없이 #382의 열린 항목으로 남긴다. 아직 열려 있는 항목: ArgoCD 읽기 헬퍼는 non-throwing 계약(D1, #54)을 유지하고 OSS Updates의 `argocd` 필드에는 자격 증명 상태가 없다(D-382-5), APISIX 읽기의 401은 빈 목록으로 삼켜지며, Keycloak admin API의 403은 일반 500이다.

- **Kyverno 위반·예외를 정책 도메인 뷰에 반영(`D-EVIDENCE-PARTIAL`, `D-EXCEPTION-ANNOTATIONS`, `D-DRIFT-UNCHECKED`, #365):** `GET /api/domain/policies` 항목에 추가 필드 `evidence`가 생긴다. Kyverno `PolicyReport`/`ClusterPolicyReport`(`wgpolicyk8s.io/v1alpha2`)의 정책별 `pass/fail/warn/error/skip` 집계와 규칙별 집계, 위반 리소스의 제한된 샘플(최대 10개, kind/namespace/name만), 기본 거부 예외 규칙으로 평가한 `PolicyException`(`kyverno.io/v2`) 집계를 담는다. `state`는 이제 `unknown` 대신 `enforced`, `audit`, `violating`, `exception`, `not-ready`를 보고한다. 증거 조회 실패 또는 PolicyReport API 부재 시 정책 목록은 capability `partial`, 집계 null, state `unknown`(위반 0건으로 보이지 않음)으로 제공되고 부분 결과로 10초만 캐시한다. 조회가 잘리면 집계는 숫자 하한과 `incomplete`이며 실패가 확인되면 `violating`, 아니면 `unknown`이다. 조회는 클러스터 인식(`?cluster_id=`)이다. 예외의 owner/reason/expiry/approver는 `narwhal.io/exception-*` 어노테이션에서 읽으므로 어노테이션 없는 예외는 아무것도 허용하지 않는다. Git 드리프트는 아직 수집하지 않으므로(`evidence.driftChecked`는 `false`) `drifted`는 생성되지 않는다. `ClusterRole narwhal-portal`에 `clusterpolicyreports`, `policyexceptions`의 `list`만 추가(list 전용, secrets 없음; R378/R397로 고정)하고 `domain-policies-1.0` 스키마, 골든, R454를 확장했다. 리뷰 후속(`D-EXCEPTION-SCOPE`, `D-EXCEPTION-TARGET`, `D-EXCEPTION-NAME`, `D-REPORT-SOURCE`, `D-EXCEPTION-COUNT-SCOPE`, `D-EVIDENCE-OPTIONAL`, `D-PARTIAL-CACHE`): match에 namespaces가 없거나 `namespaceSelector`를 쓰거나 글롭이 있는 예외는 안전하지 않은 범위로 분류되어 활성화되지 않고 `evidence.exceptionsUnsafe`에 사유와 함께 집계된다(예외 자신의 네임스페이스는 범위로 쓰지 않는다). 예외는 보고된 위반을 가리지 않는다(`D-EXCEPTION-TARGET`: Kyverno는 면제한 리소스를 `skip`으로 기록하므로 남은 `fail`/`error`는 면제되지 않은 것이다). `fail + error`가 0보다 큰 정책은 항상 `violating`이고, `exception`은 읽기가 완전하고 위반이 정확히 0건이며 정책의 규칙을 대상으로 하는(`D-EXCEPTION-RULE-TARGET`: `ruleNames`가 정확히 일치하거나 `ruleNames`가 없는) 활성·안전한 예외가 하나 이상일 때만 나온다. `exceptionsCovered`와 `exceptionsUnsafe`는 정보 전용이며 `state`를 바꾸지 않는다. match에 `kinds`, `names`, `selector`, `operations`, `subjects`, `roles`, `clusterRoles`, `spec.conditions`, `podSecurity`를 쓰는 예외는 활성으로 집계되지만 네임스페이스 전체 커버로는 인정하지 않는다(`D-EXCEPTION-NARROWING`). `evidence.exceptionsEnforcementVerified`는 항상 `false`다(`D-EXCEPTION-GATE`): 예외는 선언된 의도일 뿐이며 Kyverno가 이를 적용하는지는 `policyExceptions` 기능 게이트와 네임스페이스 설정에 달려 있고 포털은 이를 읽지 않는다(이 저장소의 차트는 현재 게이트를 비활성으로 둔다). `narwhal.io/exception-approved-by`는 작성자가 스스로 적는 값으로, 승인 증명이 아니라 표시용 메타데이터다. 접두 없는 `policyName`은 ClusterPolicy에만 일치하고 `source`가 `kyverno`인 리포트 결과만 집계하며, 비관리자의 `exceptionsTotal`은 본인 네임스페이스의 예외만 센다. 리포트 목록이 잘리면 집계는 숫자 하한이고 `evidence.status`는 `incomplete`이며, 0이 아닌 값은 `violating`, 확인된 실패가 0건이면 `unknown`이고 `exception`은 되지 않는다. `domain-policies-1.0`에서 `evidence`는 선택 필드(없는 레거시 골든도 유효)이고 캐시 키는 `domain:policies:v2`이며, 부분 결과는 10초만 캐시되고 `partial`로 제공된다.
- **남은 서버 측 provider 호출을 `fetchWithPolicy`로 이전하고 회귀 테스트로 고정 (#378):** Tempo 트레이스 검색, DORA MTTR Prometheus 쿼리, 클러스터별 `/api/cluster` Kubernetes 조회, `/api/pods`와 파드 로그, `prometheus.ts`의 Kubernetes 개수 폴백, dependency-health Kubernetes 프로브, tools/health와 `/api/health/status` 프로브, `auth.ts`의 Keycloak 리프레시 토큰 POST, 라이브 informer의 단발 Kubernetes 이벤트 목록 조회가 이제 공통 클라이언트를 거친다(`D-OUTBOUND-378`). 기존 타임아웃은 유지하고(트레이스/DORA 5초, tools 프로브 3초, status 프로브 1.5초), 타임아웃이 없던 호출은 기본 10초(클러스터 전체 노드/파드 목록은 30초)를 갖는다. 이전한 모든 호출은 단일 시도(`retry: false`)다. 폴링/캐시되는 조회, 첫 응답을 그대로 보고해야 하는 프로브, 그리고 회전된 리프레시 토큰이 두 번 소비되므로 재시도하면 안 되는 리프레시 토큰 POST가 그 대상이다. 의도적으로 남긴 raw 전송 세 가지는 이유와 함께 `OUTBOUND_HTTP_EXCEPTIONS`(`http-client.ts`)에 기록했다: 클라이언트 자신, 라이브 informer의 이벤트 watch 스트림, 클러스터별 CA를 쓰는 `node:https` 전송. `src/lib/outbound-http.regression.test.ts`는 `src`를 스캔해 이 목록 밖의 새 raw `fetch(`, `http(s).request`, `WebSocket`, `EventSource`가 생기면 실패한다(브라우저 측 파일 제외). **동작 변경:** 이 호출들에서 멈춘 업스트림은 더 이상 무한 대기하지 않고 타임아웃 후 실패하며, 8 MiB 정책 상한을 넘는 응답은 버퍼링되지 않고 오류가 되므로, 큰 클러스터에서 상한을 넘지 않도록 대량 목록 경로를 조정했다(`D-LIST-PAGE-378`, `D-PODS-PAGED-378`, `D-LOGS-CAP-378`): `/api/cluster` 페이지와 `k8s-client`의 bounded 목록은 페이지당 200개를 가져오고(기존 500), 모든 페이지 상한을 2.5배로 올려(기본 20에서 50, 이벤트 10에서 25, 클러스터 전체 파드와 workload-health 파드 40에서 100) 모든 호출자의 항목 한도는 그대로 유지하며, `prometheus.ts`의 Kubernetes 개수 폴백은 파드를 페이지당 200개로 나눠 `continue`를 따라가되 전체 30초 데드라인을 두며(`D-PODS-DEADLINE-378`, 소진되면 폴백 개수를 내지 않음) (10,000개 초과 시 부분 값 대신 폴백 개수를 내지 않음), 파드 로그는 `limitBytes=4 MiB`를 요청하고 숫자가 아니거나 0 이하인 `tailLines`는 `NaN` 대신 200으로 대체되며, 라이브 informer는 이벤트 목록을 정책 리더로 읽는다. 스캔 테스트는 이제 `globalThis.fetch(`, `undici` import, `.request`/`.get`과 함께 쓰이는 `node:http(s)` 네임스페이스 import도 잡고, 경로가 아닌 `"use client"` 지시어로만 파일을 제외한다(`src/components` 아래 브라우저 전용 헬퍼 두 개에 지시어를 추가했다).

- **운영자 흐름 브라우저 E2E 추가 (#359), 한 단계는 API 수준:** `e2e/full-operator-flow.spec.ts`가 매핑된 비관리자 세션(Platform Team Developer) 하나로 로그인, 브라우저에서의 범위 내 카탈로그 조회(범위 밖 앱이 UI에서 노출되지 않으며 `/api/catalog`와 상세 직접 요청도 거부), 확인 대화상자를 거친 승인된 카탈로그 동기화, 검증된 결과(수락 후 수렴, 저장된 작업 이벤트), 범위 밖 동기화 거부(게이트의 `Forbidden: actor not authorized for ArgoCD project` 메시지와 함께 403, 픽스처 동기화 횟수와 이벤트 불변)까지 실행한다. 유효 권한 단계는 API 수준이다. `/settings` 권한 패널은 cluster-admin 전용이라(스펙은 개발자가 해당 페이지에서 리디렉션됨을 검증) `/api/settings/effective-permissions`의 역할, 팀, ArgoCD 프로젝트, 네임스페이스를 `config/role-filter.json`과 픽스처 기준으로 검증하며, 패널 렌더링은 다루지 않는다. 오프라인이며 모의 인증과 기존 픽스처만 사용한다. 테스트 전용이며 런타임 변경은 없다.
- **Kubernetes·OpenBao 타입 자격 증명 오류, 새 우회 경로 없음 (#382, 첫 번째 조각):** `getK8sBearerToken()`은 이미 projected 토큰 파일을 다시 읽으므로(60초 TTL, 401 시 즉시) API 클라이언트와 live informer 모두 회전 시 재시작이 필요 없다. 이제 production에서 토큰 파일이 없거나 비어 있거나 읽을 수 없으면 `K8sTokenError`(`reason`: `missing` | `empty` | `unreadable`, 실제 파일 오류)를 던지고, 남아 있는 `K8S_SA_TOKEN`은 사용하지 않는다(D-382-1; 우회는 환경 변수 opt-in이 아니라 코드 변경과 소유자 결정). main은 이미 production에서 `K8S_SA_TOKEN`을 일반 `Error`로 거부했으므로, 이번 변경은 `reason`이 있는 타입 오류와 호출부 매핑이다. OSS·KISA 호출부는 이제 `K8sTokenError`를 API 401/403과 같은 자격 증명 상태(`no-permission` / `forbidden`)로 매핑한다(별도 자격 증명 상태가 없는 KISA에서는 토큰 없음이 `forbidden`으로 보인다, D-382-3). OpenBao 자격 증명 실패(JWT 없음/비어 있음/읽기 불가, 거부된 정적 토큰, 잘못된 인증 방식)는 OpenBao 접속 불가와 구분되는 `OpenBaoCredentialError`를 던지며, 정적 OpenBao 토큰은 기존 production opt-in인 `OPENBAO_AUTH_METHOD=token`을 유지한다(D-382-2). 메시지에는 변수·경로 이름만 있고 토큰 값은 없다. 실제 배포는 projected 파일을 마운트하고 정적 토큰을 주입하지 않으므로 매니페스트 변경은 없다. #382에 남은 항목: Keycloak admin, Git/Gitea, ArgoCD, APISIX 자격 증명.

- **운영자 흐름 브라우저 E2E 추가 (#359), 유효 권한 단계는 `/me/permissions` 화면 검증:** `e2e/full-operator-flow.spec.ts`가 매핑된 비관리자 세션(Platform Team Developer) 하나로 로그인, 브라우저에서의 범위 내 카탈로그 조회(범위 밖 앱이 UI에서 노출되지 않으며 `/api/catalog`와 상세 직접 요청도 거부), 확인 대화상자를 거친 승인된 카탈로그 동기화, 검증된 결과(수락 후 수렴, 저장된 작업 이벤트), 범위 밖 동기화 거부(게이트의 `Forbidden: actor not authorized for ArgoCD project` 메시지와 함께 403, 픽스처 동기화 횟수와 이벤트 불변)까지 실행한다. 유효 권한 단계는 해당 개발자로 `/me/permissions`를 열어 화면에 렌더링된 역할, 매핑된 팀, ArgoCD 프로젝트, 네임스페이스 목록(`perm-role`, `perm-teams`, `perm-projects`, `perm-namespaces`)을 `config/role-filter.json`과 픽스처 기준으로 검증하고, 화면이 실제로 읽는 `GET /api/domain/permissions`를 보조 검증으로 교차 확인한다. 이 응답의 역할, 매핑된 팀, ArgoCD 프로젝트, 정확한 네임스페이스 집합(정렬 후 비교하므로 순서 변경으로 실패하지 않음)이 화면에 렌더링된 값과 같아야 하며, 화면에 testid가 없는 네임스페이스별 `via`/`owner`는 이 응답으로 검증한다. `/settings` 권한 패널은 계속 cluster-admin 전용이다(스펙은 개발자가 해당 페이지에서 리디렉션됨을 검증). 오프라인이며 모의 인증과 기존 픽스처만 사용한다. 테스트 전용이며 런타임 변경은 없다.

- **라우트 전반에 상관관계/요청 ID의 단일 길이 제한 규칙 적용:** `X-Request-Id`는 이제 `^[A-Za-z0-9._-]{1,128}$`(#922에서 `X-Correlation-Id`에 도입한 규칙)에 맞을 때만 `request_id`로 저장하고, 아니면 새로 생성한 ID를 사용한다. `GET /api/domain/clusters`와 `GET /api/secrets`는 원본 헤더를 그대로 반환하거나(clusters) 문자를 제거하되 공백은 허용하던(secrets) 방식 대신 공용 `resolveCorrelationId` 헬퍼를 사용한다. 잘못된 ID는 다른 값으로 정제되지 않고 교체된다. `http-client.ts`의 사용되지 않는 `correlationIdFrom`을 제거했다. domain clusters, policies, permissions, secrets에 라우트 수준의 잘못된 ID 테스트를 추가했다. **동작 변경:** 잘못된 ID를 보내면 생성된 ID가 사용되며, `/api/secrets` 감사 기록에는 항상 상관관계 ID가 포함된다.

- **`portal/scripts/kaniko-build.sh --skip-push`가 Gitea head를 빌드하도록 수정하고, HTTP 000만 재시도하며, `COPY --from` 이미지를 검증 (#362, R449):** 앞선 #362 항목의 `:./` 수정만으로는 `--skip-push`가 동작하지 않았다. push 없이는 스크립트가 모노레포 `HEAD`를 고정하는데, 이 SHA는 Job이 clone하는 Gitea 저장소에 없기 때문이다. 이제 `--skip-push`는 Gitea 기본 브랜치(Job이 clone하는 브랜치) head에서 빌드 SHA를 얻고(`D-KANIKO-SKIP-PUSH-SHA`), 그 SHA 기준으로 Gitea raw-file API에서 `pnpm-lock.yaml`과 `Dockerfile`을 읽으며, 브랜치 누락·40자리 hex가 아닌 SHA·읽기 실패·잘림(curl 비정상 종료, HTTP 200이어도)·일부만 읽힌 경우 fail-closed 처리한다. Gitea API 헬퍼는 HTTP 000(연결 실패)만 최대 3회 재시도하고 4xx/5xx는 재시도하지 않는다. 사전 적용 Dockerfile 검사는 이전 스테이지 이름이나 스테이지 번호가 아닌 `COPY --from=<이미지>`에도 `@sha256:<64 hex>`를 요구한다. `R449`가 세 가지를 모두 고정한다(변이 18건). 스텁 CLI로만 검증했으며 실제 클러스터 빌드는 아니다.

### 보안

- **production 시작 시 `AUTH_URL` 누락/non-https를 fail-closed로 차단하고 `validateRuntimeConfig`가 non-https `OPENBAO_ADDR`를 표시(`D-PROD-AUTH-URL`, `D-PROD-OPENBAO-HTTPS`, #359):** production에서 `AUTH_URL`이 없거나 `http://`이면 `auth.ts`가 모듈 로드 시 예외를 던진다(`next build` 중에는 건너뜀). `/api/health/status`·`/api/health/ready`는 `AUTH_URL`을 필수로, `AUTH_URL`/`OPENBAO_ADDR`를 https 필수로 보고한다. 배포는 이미 `AUTH_URL=https://portal.<domain>`, `OPENBAO_ADDR=https://openbao.storage.svc.cluster.local:8200`을 설정하므로 배포 구성에는 영향이 없다. **동작 변경:** production에서 `AUTH_URL`이 https가 아니거나 없을 때, 또는 `OPENBAO_ADDR`가 https가 아닐 때 liveness는 200을 유지하지만 `/api/health/ready`가 503을 반환해 파드가 Ready가 되지 않는다. `AUTH_URL`이 잘못되면 `auth.ts`가 첫 import에서 예외를 던져 인증 라우트도 500으로 실패한다.

### 수정

- **인증서·정책·RBAC 조회가 실패를 빈 목록으로 바꾸지 않도록 수정(`D-READER-UNAVAILABLE`, 360):** `getRbacBindings`, `getClusterRoles`, `getRoles`, `getCertificates`, `getKyvernoPolicies`는 어떤 실패(401/403/5xx, 네트워크, 두 목록 중 하나의 실패)에서도 `[]`를 반환했고, RBAC·정책 결과는 클러스터 키로 TTL 동안 캐시되어 잘못된 자격 증명이 200과 함께 "바인딩/정책 없음"으로 보였다. 이제 타입이 있는 `K8sReaderUnavailableError`를 던지고 실패는 캐시하지 않으며, 실제로 비어 있는 200 응답은 그대로 `[]`를 반환하고 캐시한다(cert-manager·Kyverno 리소스의 404는 `/apis/<group>` 디스커버리 조회도 Kubernetes `Status` `NotFound`로 응답할 때만 "미설치"로 보며, 본문 없는 404나 설명되지 않는 404는 실패이고, 이 빈 결과는 최대 30초만 캐시한다). `GET /api/settings/certs`, `GET /api/settings/policies`, `GET /api/governance/rbac`는 503 `{"error":"upstream unavailable","cluster_id":"<id>"}`를 반환하고, `GET /api/domain/policies`는 타입이 있는 `unavailable` 엔벨로프(항목 없음, 503)를 반환한다. **primary 클러스터도 동작이 바뀐다:** primary 자격 증명이 깨지면 빈 목록 대신 503/unavailable이 표시된다. 이 조회 함수의 다른 호출자는 없다.
- **`instrumentation.ts`의 도달 불가능한 OTEL 엔드포인트 예외 제거(`D-OTEL-ENDPOINT`, #359):** 배포는 `OTEL_EXPORTER_OTLP_ENDPOINT`를 설정하지 않으므로 클러스터 내부 Tempo 기본값(`http://tempo.monitoring.svc.cluster.local:4318`)이 모든 환경에서 의도된 동작이다. 죽은 "production 필수" 분기를 삭제하고 `docs/security-clean-install.md` §9에 명시했다. 런타임 동작 변경 없음.

### 추가

- **Kubernetes 감사 이벤트용 타입 지정 fail-closed 파서 (#357, 첫 슬라이스, `D-357-AUDIT-PARSER`):** 새 순수 모듈 `src/lib/k8s-audit-event.ts`가 `audit.k8s.io/v1` Event 하나(또는 `parseK8sAuditLog`로 JSON-lines)를 `evidenceKind: "k8s-audit"`와 `provenance` `kube-apiserver-audit`을 가진 `K8sAuditRecord`로 파싱합니다. 보존 필드: auditID, stage, level, verb, requestURI, user와 groups, impersonatedUser, sourceIPs, userAgent, objectRef, 응답 상태 코드, 두 타임스탬프, 그리고 `authorization.k8s.io/decision`과 `authorization.k8s.io/reason` 어노테이션만. `{ ok: false, reason }`으로 fail-closed 합니다: apiVersion/kind가 틀리거나 auditID, stage, verb, `user.username`이 없으면 거부하고, actor를 지어내지 않으며, 상한을 넘는 문자열과 배열은 자르지 않고 거부하고(상한은 `K8S_AUDIT_LIMITS`, 로그 파서는 줄 길이와 줄 수도 제한), `requestObject`/`responseObject` 본문은 보존하지 않습니다(Secret 데이터가 남지 않음을 테스트로 증명). 라우트, 수집 소스, RBAC는 없으며 아직 이 모듈을 사용하는 곳이 없습니다. **보강(리뷰 후속):** 타임스탬프는 엄격한 RFC3339여야 하고, 공백만 있는 username(impersonatedUser 포함)은 거부하며, own property만 읽고, getter가 예외를 던지면 `{ ok: false, reason: "unreadable" }`을 반환하고, 허용 필드가 없으면 `objectRef`를 생략하며, 타임스탬프와 sourceIP 항목 상한은 이제 `K8S_AUDIT_LIMITS`에 있습니다. **호출자 계약:** 줄 수 상한을 넘으면 `parseK8sAuditLog`는 처음 N개 레코드와 `too many lines` 거부 하나를 반환하므로 호출자는 `rejected`를 확인해야 하고, 파서는 줄 단위 상한만 있으므로 수집 슬라이스에 전체 바이트 상한이 필요하며, kube-apiserver 웹훅 백엔드는 `items`를 가진 `EventList`를 보내므로 수집 슬라이스가 이를 풀어야 합니다. **#357에 남은 작업:** 수집 소스(apiserver 감사 웹훅 또는 로그 전달), 보존 기간, UI.
- **Self-service "My permissions" 화면 추가, 모든 인증 사용자 대상 (#927):** 새 `/me/permissions` 페이지(사이드바 계정 카드에서 연결)가 로그인한 사용자 본인의 역할, 매핑된 팀, 네임스페이스(범위에 포함된 근거와 소유 팀), ArgoCD 프로젝트를 보여준다. 클러스터 관리자 전용 `/settings` 라우트가 아니라 본인 전용 엔벨로프인 `GET /api/domain/permissions`를 읽으므로 `configured` 블록이나 다른 팀의 매핑은 표시될 수 없다. degraded(범위 없음)와 unavailable 상태는 명시적으로 표시한다. 같은 화면을 `/access-denied`에도 표시하므로, 대시보드 렌더 전에 그곳으로 리다이렉트되는 미매핑 사용자, 게스트, 유효 범위가 없는 사용자도 포털이 비어 보이는 이유를 확인할 수 있다(로그아웃 상태 방문자는 그대로 `/login`으로 이동). 권한 체인 카드는 이 페이지와 `/settings` 패널이 함께 쓰는 `PermissionChain` 컴포넌트로 분리했다(`/settings` 화면 변화 없음). 추가 변경이며 API, RBAC, 인증 변경은 없다.
- **인증서·정책·RBAC 조회의 클러스터 인식(360-S4):** `GET /api/settings/certs`, `GET /api/settings/policies`, `GET /api/governance/rbac`, `GET /api/domain/policies`가 `/api/cluster`와 같은 계약으로 `?cluster_id=`를 받는다. 형식이 잘못되었거나 등록되지 않은 id는 400, 자격 증명이 구성되지 않은 클러스터는 503(`/api/domain/policies`도 일반 "unavailable" 503에 섞지 않고 동일하게 처리)이며, 500이나 primary 클러스터로의 대체는 없고 캐시를 읽기 전에 클러스터를 먼저 확인한다. 앞의 세 라우트는 계속 `cluster-admin` 전용이다(비관리자는 클러스터를 조회하기 전에 모든 클러스터에서 거부). `/api/domain/policies`는 해당 클러스터의 유효 범위를 적용하므로 `clusters` 팀 매핑이 적용된다. 기본이 아닌 클러스터는 `cluster:{id}:k8s:certs`, `cluster:{id}:k8s:kyverno`, `cluster:{id}:k8s:rbac`, `cluster:{id}:governance:rbac:v2` 키로 캐시하며(`cluster.changed` 시 삭제), `domain:policies:v2:{scopeFingerprint}`는 이미 클러스터별이다. `cluster_id`가 없거나 기본값이면 동작, 업스트림 호출, 캐시 키가 그대로다. `getRbacBindings`, `getClusterRoles`, `getRoles`, `getCertificates`, `getKyvernoPolicies`가 선택적 클러스터 id를 받으며, 개발용 fixture 역할은 기본 클러스터에만 적용된다. 이관하지 않은 것: Prometheus·ArgoCD도 호출하는 라우트(`/api/nodes/[name]`, `/api/governance/resources`, `/api/governance/distribution`, `/api/events`), `/api/pods`(Kubernetes 직접 호출), `/api/settings/effective-permissions`, `/api/settings/role-mappings/preflight`, 인증서 갱신 등 변경 라우트.
- 테스트: 인증서·사용자 수명주기 권한 검증(`src/app/api/settings/lifecycle-authz.test.ts`, #359). 모든 라우트(`GET /api/settings/certs`, `POST /api/settings/certs/renew`, `GET`/`POST /api/settings/users`, `PATCH /api/settings/users/[pk]`, `GET`/`PATCH /api/settings/groups`)에 대해 모의 세션과 실제 `requireRole`로 검증한다: 미인증 401, developer(팀 범위 안·밖)·viewer·guest는 403이며 Kubernetes/Keycloak 변경이 없고, cluster-admin은 허용된다. 비관리자가 `cluster-admin` 그룹에 자신을 추가하거나 그 그룹의 사용자를 만드는 자기 권한 상승은 거부된다. 모든 라우트의 규칙은 cluster-admin 전용이며(`D-LIFECYCLE-ADMIN-ONLY`: 더 좁은 규칙이 문서화되어 있지 않아 fail-closed), 모든 라우트가 이미 이를 강제하고 있어 동작 변경과 보안 수정은 없다.
- **클러스터별 아키텍처·네임스페이스·k8s 조회 라우트 (360-S3):** `GET /api/architecture`, `GET /api/namespaces`, `GET /api/k8s/pods`, `GET /api/k8s/events`, `GET /api/k8s/resource`가 `/api/cluster`와 같은 규약으로 `?cluster_id=`를 받는다. 형식이 잘못되었거나 미등록인 ID는 400, 미설정 클러스터는 503이며 500이나 primary 클러스터로의 대체는 없다. 유효 범위와 모든 Kubernetes 조회는 요청한 클러스터를 사용하고, 캐시를 읽기 전에 클러스터를 먼저 확인한다. 기본이 아닌 클러스터는 `cluster:{id}:` 접두 키(`architecture:topology`, `architecture:workloads`, `k8s:pods`, `k8s:events`, `k8s:resource`)로 캐시하며, `cluster_id`가 없거나 기본값이면 동작·업스트림 호출·캐시 키가 그대로이다. `getPodsList`, `getPodDetail`, `getResourceEvents`, `getWorkloadSnapshot`은 선택적 클러스터 ID를 받는다. 아키텍처 토폴로지의 ArgoCD 상태는 기본 클러스터에만 귀속되며(ArgoCD URL이 하나), 다른 클러스터의 토폴로지는 해당 클러스터의 워크로드에서 구한다. `resolveEffectiveAccess`는 관리자 단축 경로보다 먼저 기본이 아닌 클러스터를 검증한다(라우트가 기본이 아닌 clusterId를 넘기기 전에는 도달할 수 없던 잠복 결함). **팀 매핑은 클러스터별로 범위가 정해진다(`D-TEAM-MAPPING-CLUSTER`, fail-closed):** `config/role-filter.json`의 `teamMappings` 항목은 선택적으로 `clusters: ["<id>", ...]` 또는 `["*"]`를 가질 수 있다. 기본 클러스터에서는 변화가 없고(`clusters`가 없는 기존 항목은 primary에 계속 적용), 그 밖의 클러스터에서는 목록이 해당 클러스터 또는 `*`를 지정한 매핑만 적용되며 그렇지 않으면 정적 네임스페이스가 없다(`narwhal.io/team` 라벨 소유권은 그 클러스터 자신의 네임스페이스에서 그대로 읽는다). cluster-admin은 그대로이다. 설정 검증은 배열이 아닌 `clusters`나 `*`도 유효한 클러스터 ID(`CLUSTER_ID_RE`)도 아닌 항목을 거부하며, 잘못된 `clusters`는 해당 매핑에서만 무시되어 primary 전용으로 유지된다(아래 수정 항목 참조). 현재 운영은 primary만 등록하므로 실제 사용자의 접근은 달라지지 않는다. 이전하지 않은 것: `POST /api/namespaces`를 비롯한 변경 라우트, `dr/restore-preflight`와 `storage/pvc-expansion-preflight`(여전히 primary 전용), 나머지 `k8s-client.ts` 조회 함수.
- 테스트: 오프라인 production 설정 검증 게이트(`src/lib/production-config.test.ts`) 추가. `auth.ts`와 `instrumentation.ts`의 `AUTH_MOCK` 부팅 차단, https 전용 Keycloak issuer, `getExternalK8sApiServer` fail-fast, `validateRuntimeConfig`의 production 필수 시크릿을 각각 개발 환경 대응 케이스 및 유효한 production 케이스와 함께 검증한다. 미해결 설계 질문 1건(클러스터 내부 `ARGOCD_URL`/`APISIX_ADMIN_URL`에 https를 요구할지)은 `it.todo`로 기록했다. (#359)
- 테스트: 위 게이트의 검증 가능한 공백 3건(AUTH_URL, OPENBAO_ADDR https, OTEL 엔드포인트 기본값)을 실제 테스트로 전환했다. 각각 production 실패, 개발 환경 허용, 유효한 production, 빌드 단계 건너뛰기 케이스를 포함한다. (#359)
- **파일 마운트 클러스터 자격 증명 참조, 레지스트리 검증, 사전 점검 (360-S2):** `credentialRef`가 선택적 `tokenFile`·`caFile` 경로를 받는다(`tokenEnvVar`도 계속 지원). 토큰 파일은 요청마다 다시 읽어 회전 시 재시작이 필요 없고, `caFile`은 해당 클러스터 API 서버의 유일한 TLS 신뢰 앵커이다(`NODE_TLS_REJECT_UNAUTHORIZED` 미사용). 경로는 절대 경로여야 하며 `..` 없이 `/var/run/narwhal/clusters/`(`NARWHAL_CLUSTER_CREDENTIAL_ROOT`) 아래여야 하고 심볼릭 링크를 해석한 뒤에도 그 아래여야 한다. 환경 변수 이름은 허용 목록이다. primary가 아닌 항목은 export 스크립트가 만드는 `K8S_*` 이름만 쓸 수 있으며 Portal 소유의 `K8S_SA_TOKEN`, `K8S_API_SERVER`, `K8S_SA_TOKEN_FILE`, `K8S_TOKEN_AUDIENCE`는 제외되고, `primary`만 정확한 primary 쌍이 예외이다. 자격 증명 루트는 절대 경로이며 두 단계 이상 깊어야 하고, 자격 증명 파일은 일반 파일(토큰 64 KiB, CA 256 KiB)이어야 하며, 저장 경로는 정규화되고, 잘못된 `clusters.json` 항목은 `invalid`로 표시되어 보존되며 계속 잘못된 상태로 남는다. 회전 중 토큰·CA 재읽기에 실패하면 빈 Bearer 대신 503을 반환하고 클러스터 전송에는 전체 요청 제한 시간이 있다. `clusters.json`의 모든 항목을 로드 시 검증하며, 잘못된 항목은 Portal을 중단시키지 않고 제외한 뒤 `GET /api/settings/clusters`의 `registryErrors`로 보고한다. 관리자 전용 `GET /api/settings/clusters/[id]/preflight`가 해당 클러스터 자신의 자격 증명만으로 도달성·인증·TLS·Kubernetes 버전·측정 시간을 반환한다. `getEffectiveScope`는 관리자·미매핑 범위의 조기 반환보다 먼저 기본이 아닌 클러스터를 검증하며, 400 메시지는 형식이 잘못된 `cluster_id`와 미등록 클러스터를 구분한다. 새 RBAC와 export 스크립트 스키마 변경은 없다.
- **공유 도메인 엔벨로프와 정책·권한 조회 API (#376, 슬라이스 376-S1):** 공유 `DomainEnvelope`(`src/lib/domain/envelope.ts`: `schemaVersion`, `generatedAt`, `freshness`, 4단계 `capability`, `degraded`, `items`)를 쓰는 추가형 `GET /api/domain/policies`와 `GET /api/domain/permissions`를 도입했다. 두 경로 모두 인증이 필요하고 호출자의 유효 범위를 적용하며(비관리자는 다른 팀의 정책을 볼 수 없고 클러스터 범위 정책은 cluster-admin 또는 모든 네임스페이스(`"*"`)를 부여하는 팀 매핑만 조회), `?fixture=true`를 지원하고, 원시 Kubernetes/Kyverno 필드를 노출하지 않는다. 정책은 `domain:policies:v2:{scopeFingerprint}` 키로 캐시된다. Cluster/Fleet 경로 형태와 기존 settings 경로는 변경이 없으며 루트 JSON 스키마는 후속 작업이다. `docs/domain-api-policy-permissions.md` 참고.
- **Service/Application 도메인 API와 OSS 딥링크 (#376, 슬라이스 376-S2):** 공유 `DomainEnvelope`를 쓰는 추가형 `GET /api/domain/services`를 도입했다. ArgoCD Application을 `id`, `name`, `namespace`, `team`, 정규화된 `sync`/`health` 열거형, 마지막 배포 리비전·시각, `tools.ts` 설정에서 만든 ArgoCD/Grafana 딥링크(역할별 필터링, Tempo 도구가 등록되기 전에는 Tempo 링크 없음)로 투영한다. 인증이 필요하고, 비관리자에게는 대상 네임스페이스가 자신의 범위에 있는 서비스만(정확 일치이므로 `team-a`는 `team-a-extra`를 볼 수 없고 범위 내 ArgoCD 프로젝트만으로는 접근이 허용되지 않음) 보여주며, `?fixture=true`를 지원하고, 원시 ArgoCD/Kubernetes 필드를 노출하지 않는다. 클러스터 내부(in-cluster) 대상만 제공하며(`D-SERVICE-DEST-CLUSTER`, fail closed, 원격 클러스터 앱은 제외), 대상 네임스페이스가 없는 Application은 클러스터 범위로 간주해 cluster-admin에게만 보인다(`D-SERVICE-CLUSTER-SCOPED`). capability는 호출자 자신의 Application만으로 계산하므로 다른 테넌트의 불완전한 앱이 영향을 주지 못하며, `supported`, `partial`(호출자의 일부 Application에 알려진 sync/health 상태 없음), `unavailable`(ArgoCD 접근 불가 또는 범위 조회 실패, 고정 detail이 있는 타입 지정 503 엔벨로프) 중 하나이다. `domain:services:v1:{scopeFingerprint}` 키로 캐시되며 `/api/catalog`는 변경이 없고 루트 JSON 스키마는 후속 작업이다. `docs/domain-api-services.md` 참고.

### 수정

- **잘못된 `clusters` 값이 role-filter 설정 전체를 버리지 않는다 (360-S3, `D-TEAM-MAPPING-CLUSTER`):** `clusters`가 `*` 또는 유효한 클러스터 ID의 배열이 아닌 `teamMappings` 항목은 이제 primary 전용 매핑으로 유지되고(`clusters`는 없는 것으로 취급) 오류가 `console.error`로 기록된다. 다른 모든 매핑과 팀은 영향을 받지 않는다. 이전에는 오타 하나가 설정 전체를 버려 모든 매핑된 팀의 primary 접근이 사라졌다. `clusters`는 클러스터를 추가만 하므로 접근 범위가 넓어지지 않는다. 그 밖의 구조 오류(잘못된 JSON, `null` 매핑 항목)는 기존대로 빈 설정으로 대체되고, 문자열이나 숫자 항목은 무시되며 아무 권한도 주지 않는다.
- **`GET /api/domain/services`가 인바운드 correlation id를 제한한다 (#376, `D6`):** 라우트가 자체 echo 대신 공유 `resolveCorrelationId`를 사용하므로 형식이 잘못되었거나 지나치게 긴 `X-Correlation-Id`(`[A-Za-z0-9._-]{1,128}` 밖의 값)는 엔벨로프에 그대로 반사되지 않고 새로 발급한 id로 대체된다. 라이브와 fixture 경로 모두에서 잘못된 id와 초과 길이 id를 라우트 테스트로 검증한다.
- **상관관계 ID 길이·문자 제한, 사일런스 감사 로그에 실제 연산자 기록, POST 범위 조회 오류 시 fail-closed (#916/#913 리뷰 후속):** 인바운드 `X-Correlation-Id`는 `^[A-Za-z0-9._-]{1,128}$`와 일치할 때만 채택되어(`GET /api/domain/policies`·`/permissions` 응답으로 반환되고 `beginOperation`이 저장) 길이 초과, CR/LF, 유니코드 등 잘못된 값은 `src/lib/operation-context.ts`의 공유 `resolveCorrelationId`가 생성한 ID로 대체됩니다. `/api/domain/clusters`는 이번에 변경하지 않았습니다(#917 이후 후속). `POST /api/alerts/silence` 감사 요약은 항상 `=` 대신 매처의 실제 연산자(`=`, `!=`, `=~`, `!~`)를 기록하고, 생성 시 테넌트 범위 조회가 예외를 던지면 처리되지 않은 500 대신 만료와 동일한 fail-closed 503을 반환합니다.

### 보안

- **사일런스 만료가 테넌트 범위를 강제하고, 부정 매처를 포함한 모든 네임스페이스 매처를 검사 (#359):** `DELETE /api/alerts/silence`가 비관리자의 만료 전에 기존 사일런스에 `checkSilenceScope`를 실행하며, 비관리자는 모든 `namespace` 매처가 자신의 범위 안의 정확하고 긍정적인(정규식이 아니고 `!=` / `!~`도 아닌) 네임스페이스일 때만 사일런스를 생성하거나 만료할 수 있다. 뒤쪽의 정규식·부정·범위 밖 네임스페이스 매처가 허용된 첫 매처 뒤에 숨을 수 없고, 소유한 `namespace != team-a` 사일런스를 만료해 다른 테넌트의 알림 억제를 해제하는 것도 더는 불가능하다. **동작 변경:** 범위를 잃은 소유자나 레거시 전역·정규식·부정 사일런스의 소유자는 더 이상 포털에서 이를 만료할 수 없다(403 / 400). cluster-admin은 계속 가능하다. 범위 조회가 실패하면 만료는 fail-closed로 503을 반환하며, 전체 정규식(catch-all) 검사는 생성에만 적용된다.

### 추가

- **테넌트 범위 회귀 테스트 (#359):** 라우트·단위 테스트가 범위 내, 누락, 정규식, 범위 밖 네임스페이스 매처의 허용/거부를 검증하고, `getVisibilityScope` 테스트가 상충하는 역할·팀 클레임(cluster-admin 우선, 매핑된 팀 합집합, 매핑되지 않은 클레임은 범위를 넓히지 않음)을 검증한다.
- **Cluster/Fleet 도메인 스키마 계약 테스트 (#376-S3):** `src/lib/domain/cluster.test.ts`가 골든 응답과 모든 fixture 투영 결과를 루트 `schemas/domain-cluster-1.0.schema.json`으로 검증하고(직접 의존하는 JSON Schema 라이브러리가 없어 최소 엄격 검증기 사용, `D-DOMAIN-SCHEMA-VALIDATOR`), 투영 결과가 골든 파일과 같음을 확인하며, 변경된 `schemaVersion`·필수 필드 누락·알 수 없는 필드·잘못된 enum·잘못된 JSON 타입을 거부하며, `/api/domain/clusters` 라우트 테스트가 실제 `?fixture=true` 응답과 캐시 적중 응답을 스키마로 검증한다. `docs/domain-api-cluster-fleet.md` §6에 스키마를 문서화했다. 런타임 변경은 하나다: `projectClusterDomain`이 이제 `ClusterCapabilityProfile` 키만 정확히 내보낸다(누락된 키는 기본값 `unavailable`, 알 수 없는 키는 제외; `D-DOMAIN-CAPABILITY-PROJECTION`). 그래서 capability 키가 남거나 빠진 레지스트리 항목도 닫힌 스키마를 깨지 않는다.
- **Service 도메인 스키마 계약 테스트 (#376, R455):** `src/lib/domain/service-schema.test.ts`가 골든 예제와 fixture 투영 결과를 루트 `schemas/domain-services-1.0.schema.json`으로 검증하고(supported fixture 엔벨로프는 골든 파일과 동일, partial 골든은 `namespace`와 `lastDeploy`가 null인 클러스터 범위 서비스를 포함), 변조된 `schemaVersion`, 누락된 필수 필드, 알 수 없는 필드, 잘못된 enum, 잘못된 JSON 타입을 거부하며, `/api/domain/services` 라우트 테스트는 실제 라이브, partial, 캐시 적중, `?fixture=true`, 503 응답 본문을 스키마로 검증한다.
- **Policy·Permissions 도메인 스키마 계약 테스트 (#376, R454):** `src/lib/domain/envelope-schema.test.ts`가 골든 예제와 fixture 투영 결과를 루트 `schemas/domain-policies-1.0.schema.json`, `schemas/domain-permissions-1.0.schema.json`으로 검증하고(supported fixture envelope은 골든 파일과 동일), 변조된 `schemaVersion`, 누락된 필수 필드, 알 수 없는 필드, 잘못된 enum, 잘못된 타입을 거부하며, 두 라우트 테스트는 실제 응답 본문(fixture, 라이브, 캐시 적중, 빈 인벤토리 또는 범위 없음, 503)을 검증합니다. `contract-schema.testutil.ts`에 범용 스키마/예제 로더를 추가했고, permissions 투영은 빈 `role`을 `guest`로 보고합니다(`D-DOMAIN-ROLE-GUEST`). 문서: `docs/domain-api-policy-permissions.md`.
- **클러스터별 Kubernetes 네임스페이스 조회 (360-S1):** `getNamespaces`와 네임스페이스 범위 조회가 클러스터 ID를 받아 등록된 API 서버와 토큰을 사용하며, 미등록·미설정 클러스터는 타입이 지정된 400/503 오류로 fail-closed 처리한다. 네임스페이스 캐시를 클러스터별로 분리하고, 클러스터 ID가 없는 기존 호출은 기본 클러스터 동작을 유지한다. 라우트 중 `/api/cluster`만 변경되어 `cluster_id`를 네임스페이스 조회로 전달하고 미등록(400)·미설정(503) 클러스터를 명시적으로 매핑하며, 그 외 라우트와 자격 증명/TLS 참조는 변경하지 않았다. 기본이 아닌 클러스터도 `http://`에서는 기본 경로와 같이 Bearer 토큰을 보내지 않는다.

## [1.1.42] - 2026-12-02

### 변경

- **`kubeadm:bootstrap-signer-clusterinfo` `KSV122` 수용에 라이브 `roleRef`와 `subjects` 고정 (`D-KUBEADM-CLUSTERINFO-ANON-PIN`):** `src/data/compliance-acceptance-rules.json` · `src/lib/compliance-acceptance.ts` · `src/lib/compliance-accepted.ts`의 `configAudit` `RoleBinding` 규칙이 정확한 `roleRef`(`Role/kubeadm:bootstrap-signer-clusterinfo`)와 `subjects`(`[User/system:anonymous]`)를 필수로 요구하며, `src/lib/compliance.ts`가 Config Audit 목록·상세·요약 및 프레임워크 경로 전반에서 라이브 `/apis/rbac.authorization.k8s.io/v1/rolebindings`(`ClusterRole/narwhal-portal`에 이미 읽기 권한 부여됨, RBAC 변경 없음)와 대조해 조회 실패나 변경 시 조치 대상으로 fail-closed 처리한다. 또한 `buildReportTargetMap`이 네임스페이스 `ConfigAuditReport`의 `ownerReferences[0].name` 폴백을 지원하고, EN/KO `kubeadmClusterInfoAnonymous` 사유에 조인 창 동안의 `jws-kubeconfig-<token-id>` 서명 포함 사실을 반영했다. (#897)

## [1.1.41] - 2026-12-01

### 추가

- Compliance: `kube-public/RoleBinding/kubeadm:bootstrap-signer-clusterinfo`의 `AVD-KSV-0122`(익명 사용자 접근 바인딩)를 정확 수용으로 추가(`D-KUBEADM-CLUSTERINFO-ANON`). 이 바인딩은 `system:anonymous`에 ConfigMap `cluster-info` 하나에 대한 `get`만 허용하며 kubeadm 토큰 디스커버리에 필요하다. 근본 해결(파일 기반 디스커버리)은 클러스터 토폴로지 변경이다. Config Audit 수용 규칙과 프레임워크 대상 경로가 `RoleBinding` 종류를 지원하며, 다른 이름·네임스페이스·점검은 계속 조치 대상으로 남는다. (#888)

## [1.1.40] - 2026-12-01

### 수정

- **NSA 2.0 / KISA-NET-01 커버리지 게이트가 Trivy 검사 ID를 정규화 없이 비교 (`D-LIVE-RECONCILE`):** trivy-operator는 ConfigAuditReport `checkID`를 `AVD-KSV-0038` 형태로 기록한다(실측 약 6600건 중 6588건). 그러나 NetworkPolicy 대조 로직이 `=== "KSV038"`로 비교해 커버된 NetworkPolicy를 0개로 세었고, NetworkPolicy 리포트 54개가 모두 `AVD-KSV-0038 success: true`를 가졌는데도 NSA 2.0 / KISA-NET-01이 `not_evaluated: coverage_unknown`에 머물렀다. 이제 ID가 `normalizeCheckId`를 거친다. 게이트 의미는 그대로다(모든 NetworkPolicy에 스캐너 기록이 있고 실패가 없을 때만 통과, 더 약한 `no_failure_recorded` 라벨이며 tested로 세지 않음). `D-LIVE-VACUOUS-KSV038`도 유지되어 모든 종류에 기록되는 KSV038 통과가 CIS 5.3.2를 리포트 tested 통과로 만들지 않는다. (#884)
- **1.1.39 변경 이력 정정:** 1.1.39 항목에는 NSA 2.0 / KISA-NET-01 KSV038 커버리지 게이트(`D-LIVE-RECONCILE`)가 추가되었다는 내용이 빠져 있었다. 위 수정이 이 게이트에 의존한다. (#884)

## [1.1.39] - 2026-12-01

### 추가

- **필드 형태 Unconfined AppArmor는 실패 (`D-LIVE-APPARMOR`):** Trivy KSV002는 어노테이션만 지적해 cilium과 cilium-envoy(Pod 수준 `appArmorProfile: Unconfined`)가 통과로 보였다. NSA 1.8, PSS baseline 7, PSS restricted 7은 이제 실행 중 모든 컨테이너의 유효 AppArmor 프로파일(컨테이너 필드, Pod 필드, 어노테이션)을 직접 읽는다. 실패는 이중 집계 없이 실패 우선으로 병합되어 정확 수용 엔진을 거치며, istio-cni-node(차트가 Unconfined만 제공, `D-ISTIO-CNI-APPARMOR-ACCEPT`), cilium·cilium-envoy(차트 기본값, 필요성 미증명), Falco(기존)에 실측 사유의 정확 수용을 둔다. (#880)
- **kube-system 정확 수용 (`D-KUBE-SYSTEM-LIMITRANGE`):** 개수 기반 `kube-system` LimitRange·ResourceQuota의 KSV039/KSV040/KSV037과 `Namespace/kube-system`의 CIS 5.3.2(호스트 네트워크 컨트롤 플레인, CoreDNS, Cilium; default-deny는 클러스터 전체 중단 위험)를 새 정확 종류 `LimitRange`, `ResourceQuota`, `Namespace`로 수용한다. 다른 네임스페이스는 수용하지 않는다. (#880)
- **Compliance > Frameworks 라이브 Kubernetes API 컨트롤 (`src/lib/compliance-live-controls.ts`, `D-LIVE-CONTROLS`):** trivy-operator가 판단하지 못하는 9개 컨트롤을 포털이 읽기 전용 목록으로 직접 평가하고 **테스트 통과 (라이브 API)** 배지와 항목별 증거 줄을 표시한다. CIS 5.3.1 / NSA 3.0(Cilium 에이전트 DaemonSet 준비 상태, 적용이 아닌 지원 여부), CIS 5.3.2(모든 네임스페이스에 NetworkPolicy), CIS 5.7.4(default 네임스페이스 미사용), NSA 1.6(실행 중 Pod의 명시적 GID 0), NSA 4.0 / 4.1(Pod가 있는 모든 네임스페이스의 ResourceQuota / LimitRange)이며, NSA 2.0과 KISA-NET-01은 테스트 통과로 세지 않는 더 약한 **실패 기록 없음** 라벨로 NetworkPolicy와 스캐너 리포트를 대조한다. 조회 실패·403·빈 목록은 통과가 아니며(`coverage_unknown`, 403은 `rbac_not_granted`), 라이브 실패는 항상 노출되어 기존 정확 수용 엔진을 거친다. `summary_only` 조기 반환은 의도적으로 바꾸지 않았다. 조치 필요 건수가 먼저 늘 수 있다(CIS 5.3.2, NSA 4.0, 차트가 `limitranges`를 부여한 뒤 NSA 4.1은 수동/요약으로 가려져 있던 실제 격차). (#880)
- **공허한 KSV038 리포트 통과를 강등 (`D-LIVE-VACUOUS-KSV038`):** trivy-operator는 스캔한 모든 종류에 KSV038 `success: true`를 기록하므로 CIS 5.3.2, NSA 2.0, KISA-NET-01의 Trivy "테스트 통과"(워크로드 약 100건, NetworkPolicy는 41개 중 3건 실측)는 NetworkPolicy에 대한 증거가 아니었다. 라이브 판정 전에 미평가로 강등하여 CIS 5.3.2는 실제 실패로, NSA 2.0 / KISA-NET-01은 더 약한 실패 기록 없음 통과로 표시된다. (#880)
- **NSA 6.0 / 8.0이 kube-bench 사용 (`D-NSA-BENCH-MAP`):** kubeconfig 권한·소유자(CIS `1.1.13`~`1.1.18`, `4.1.5`, `4.1.6`)와 감사 정책 설정(`3.2.1`)은 CIS 병합과 같은 만료·스키마·노드 검증 아래 매핑된 모든 ID가 PASS일 때만 통과한다. (#880)
- **증거 기반 해당 없음 상태 (`D-NOT-APPLICABLE`):** CIS 1.2.13(`SecurityContextDeny`는 Kubernetes 1.30에서 제거)과 NSA 5.0(`--insecure-port`는 1.24에서 제거)은 kube-bench가 기록한 `kubernetesVersion`이 기준을 넘을 때만 `not_applicable`로 표시되며 미평가·분모 포함 상태를 유지한다. (#880)
- **`Service` 수용 종류와 정확한 상위·고유 수용 31건 (2026-12-01 검토):** 차트가 막는 워크로드(chaos-mesh, Harbor, istio-cni, Cilium agent/envoy)의 KSV014, nfs-quota-agent·metallb-speaker·chaos-controller-manager·cis-bench의 KSV106/KSV105, `DaemonSet/istio-cni-node`의 NSA 1.6 `KSV029`, Cilium/Hubble 릴리스·kube-vip·CoreDNS/kube-dns·kube-prometheus-stack 스크레이프 Service(`kube-system`)의 KSV037. 수정 가능한 항목은 조치 필요로 유지한다. ko/en 사유와 `rbac_not_granted` / `not_applicable` 라벨 추가. (#880)

### 변경

- **인프라 감사 카드의 상태 표시를 이름 아래 별도 줄로 이동 (`src/components/compliance/infra-audit-list.tsx`):** 수용 배지, 상태 문구(수용 건수·미평가·실패 기록 없음), 심각도 칩을 리소스 이름 아래 한 줄에 줄바꿈 없이 두고 이름만 줄바꿈되게 해, `prometheus-stack-kube-prom-kube-controller-manager`처럼 긴 이름에서 상태 문구가 글자 단위로 꺾이지 않는다. (#875)

## [1.1.38] - 2026-11-30

### 변경

- **거버넌스 분산 트레이스 화면 오퍼레이션 단위 개편 (`src/lib/traces.ts`, `src/components/governance/traces-table.tsx`):** 제목 아래 목적·사용 안내 문구와 4개 요약 카드(보고 중인 서비스, 조회된 트레이스, p50/p95 지연 시간, 가장 느린 오퍼레이션)를 추가하고, 기본 목록을 `(serviceName, operationName)` 집계 테이블(건수·p50·p95·최대·최근 발생, 기본 정렬 p95 내림차순)로 전환해 단일 탭 스톱과 `aria-expanded`/`aria-controls`로 행을 펼치면 개별 트레이스와 Grafana Explore(`tempo` 데이터소스 `uid`, `src/app/(dashboard)/governance/page.tsx`에서 `getClusterBaseDomain()` 전달) 직행 링크를 볼 수 있게 했다. 자유 입력 서비스 필터를 비필터 쿼리 데이터에서 파생한 `<select>`로 교체하고(`?service=` API 검증/의미 유지, `TRACES_WINDOW_LIMIT = 100`), 소요 시간을 `ms`/`s`/`m`/`h` 단위로 포맷하며(`durationColor` 임계치 유지), `grafana` 자체 텔레메트리만 관측될 때 최근 N건 범위임을 명시하고 지원되는 `k8s-monitoring-alloy-logs.monitoring.svc`(`4317`/`4318`, `narwhal.io/otlp-ingest=true`) OTLP 경로만 안내한다. (#867)
- **2026-11-29 RCA에 따른 `etcd-narwhal-master-1` Config Audit 정확 수용 규칙 갱신 (`D-CP-ETCD-DAC`, `D-CP-ETCD-OPTIN`, R426):** `etcd+strategic.yaml`(`RuntimeDefault` seccomp, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `etcd:etcd` `0700` `/var/lib/etcd` 접근용 `capabilities.add: [DAC_OVERRIDE]`)을 `--component etcd` opt-in으로 복원함에 따라 `configAudit:kube-system:Pod:etcd-narwhal-master-1:verified`에서 해소된 `KSV001`/`KSV003`/`KSV004`(`etcdStaticPodTrialFailed`)를 제거하고 `KSV022`/`KSV106`(`verifiedkubeadmEtcdHost`)을 수용한다. (#869)

## [1.1.37] - 2026-11-29

### 변경

- **CIS 5.1.1 `kubeadm:cluster-admins` 및 `cluster-admin` ClusterRoleBinding fail-closed 수용 확장 (R395):** `src/lib/compliance.ts`의 `fetchFrameworkContext()` / `classifyFrameworkCheck()`가 `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings`(`ClusterRole/narwhal-portal` 기존 읽기 권한 내)를 함께 조회해 `clusterconfigauditreports`의 클러스터 범위 `ClusterRoleBinding` `KSV111` 항목을 `matchRbacBindingException` (`ACCEPTED_RBAC_BINDING_RULES`)으로 검증하도록 확장했다(바인딩 이름·라이브 `roleRef`·정확한 `subjects` 집합·해당 시 부트스트랩 메타데이터가 모두 일치할 때만 수용, 조회 실패/불일치 시 조치 대상 유지). `rbac-binding:cluster:ClusterRoleBinding:kubeadm:cluster-admins:accept` (`requireBootstrapMetadata: false`, 정확한 `Group/kubeadm:cluster-admins` 주체 고정 및 이중 언어 `compliance.acceptedReason.kubeadmAdminBindings` 추가; `cluster-admin`은 `requireBootstrapMetadata: true` 및 `KSV111` 포함 유지)를 추가했고, `compliance-acceptance.ts`와 `R395`는 비어 있지 않은 정확 `subjects`가 있는 경우에만 `requireBootstrapMetadata: false`를 허용하며, `KISA-RBAC-01` / `KISA-RBAC-02`는 `requireBootstrapRule: true`를 유지해 기존 KISA 동작을 변경하지 않는다. (#861)

## [1.1.36] - 2026-11-28

### 변경

- **Lane E1 무상태 UID/GID 조치에 따른 Config Audit 수용 규칙 갱신 (R428):** `istio-system/ReplicaSet/istiod`(`KSV020`/`KSV021`, 차트 `1.30.1` UID/GID 설정 미노출 및 `pilot:1.30.1` `1337:1337`)와 `istio-system/DaemonSet/ztunnel`(`KSV030`/`KSV104`, 차트 `1.30.1` `seccompProfile` 키 미노출 및 컨테이너 컨텍스트 하드코딩) `upstream` 정확 수용 규칙을 추가하고, `kube-system/DaemonSet/csi-nfs-node` 및 `kube-system/ReplicaSet/csi-nfs-controller`에 `KSV105` 정확 수용 규칙을 추가했다(`csi-nfs-postrender`가 `KSV021` 해소를 위해 Pod 수준 `runAsGroup: 10100`과 함께 containerd 요건상 `runAsUser: 0`을 명시). Config Audit 수용 목록은 이제 55개 워크로드 60개 규칙이다. (#856)
- **Harbor·OpenBao 서버·Keycloak UID 1000 CIS 5.7.3 Config Audit 정확 수용 추가 (Lane E2/E3, R429):** Harbor 1.19.1 6개 워크로드(`harbor-core`/`jobservice`/`registry`/`nginx`/`portal`/`redis`, Pod `10000`/`999` 하드코딩 및 전역 `containerSecurityContext` 공유, `D-PSB-UID`/R410)에 기존 `KSV011`과 분리된 `KSV020`/`KSV021`(`upstream`), `storage/StatefulSet/openbao`에 `KSV020`/`KSV021`(`accept`, 차트 `0.28.3` `100:1000` Raft PVC·`OnDelete` Shamir seal), `iam/StatefulSet/keycloak`에 `KSV020` 단독(`upstream`, `KSV021`은 `runAsGroup: 10100`으로 수정, `D-E2-KC-GID`) 정확 수용 규칙을 추가했다. `10100:10100`으로 수정된 Prometheus·Alertmanager의 `KSV020`/`KSV021`은 미수용(조치 대상)을 유지한다. Config Audit 수용 표 요약을 64개 규칙 / 59개 워크로드로 갱신했다. (#857)
- **CIS 5.1.2 정확 RBAC 수용 (R430):** ClusterRole 접근 제거 시 2026-11-28 라이브 조정이 실패한 실측에 따라 `ClusterRole/k8s-monitoring-alloy-operator`의 KSV041만 수용한다. (#858)

## [1.1.35] - 2026-11-28

### 변경

- **EventRateLimit 활성화(CIS 1.2.10)에 맞춘 KCV0012 수용 사유 갱신:** AlwaysPullImages 사유에서 "활성화된 어드미션 플러그인은 NodeRestriction뿐"이라는 문장을 NodeRestriction과 EventRateLimit으로 고치고, Harbor 자신의 재기동과 격리 클러스터에 대한 RKE2·GKE CIS 안내를 근거로 덧붙였다. (#848)
- **Lane D 정확 ClusterRole 수용 추가 (CIS 5.1.2/5.1.3):** 역할 6개와 istiod의 KSV046을 기술 근거의 이중 언어 사유로 추가하고 RBAC 표 요약을 52개로 갱신했다. (#849)
- 측정된 kube-bench CronJob과 관측된 Chaos Mesh ReplicaSet의 Config Audit 정확 수용을 추가하고, 고정된 CNPG 1.29.1 DB 파드가 API 토큰 마운트를 유지해야 하는 이유를 기록했다(R423). 다른 생성 워크로드 이름은 계속 조치 대상으로 남는다. (#849)
- **Cilium 1.19.4 하드닝 및 CoreDNS kubeadm 애드온 Config Audit 수용 규칙 갱신 (R425):** `kube-system/DaemonSet/cilium`에서 `KSV017`을 제거하고 `KSV001`/`KSV012`/`KSV020`/`KSV021`을 추가했으며(차트 `1.19.4` 템플릿 미렌더링 및 cgroup·sysctl·bpffs·CNI용 UID/GID 0 필요), `kube-system/DaemonSet/cilium-envoy`에 `runAsGroup: 10100`과 함께 `runAsUser: 0`을 명시함에 따라 `KSV105`를 추가했다. 또한 `kube-system/ReplicaSet/cilium-operator`(`KSV009`/`KSV024`, `cluster-pool` IPAM hostNetwork 및 연동 `hostPort 9234`), `kube-system/ReplicaSet/hubble-ui`(`KSV020`/`KSV021`, 차트 `1001:1001`), `kube-system/ReplicaSet/coredns`(`KSV012`/`KSV020`/`KSV021`/`KSV022`/`KSV030`/`KSV104`, kubeadm 업그레이드 덮어쓰기 및 포트 53 `NET_BIND_SERVICE`) 정확 수용 규칙을 추가했다. (#850)
- **Infra Audit 증거 문구 명확화:** 검사 수가 0인 보고서는 “미평가”로 표시하고, 실패 기록이 없는 보고서에는 미설정·비적용 검사의 한계와 kube-bench 및 `verify-cluster.sh` 증거 안내를 표시한다. (#851)
- **컨트롤 플레인 exact acceptance (Lane C):** kube-apiserver v1.35.7 이미지 바이너리에서 `cap_net_bind_service=ep`를 실측해 `NET_BIND_SERVICE`만 유지한다. 2026-11-28 hardening patch가 etcd 시작을 막아 etcd exact acceptance에 KSV001/KSV003/KSV004를 포함하며 원인은 조사 중이다. (#852)
- **컨트롤플레인 정적 Pod Config Audit 수용 규칙 갱신 (`D-CP-STATIC-POD-SC`, `D-CP-ETCD-DEFER`, R426):** `etcd-narwhal-master-1`, `kube-apiserver-narwhal-master-1`, `kube-controller-manager-narwhal-master-1`, `kube-scheduler-narwhal-master-1`의 정확 규칙에 `KSV012`, `KSV020`, `KSV021`을 반영했다(kubeadm 1.35.7은 네 정적 Pod를 UID/GID 0으로 실행하며 비루트 전환은 알파 `RootlessControlPlane` 게이트가 필요하고, `runAsGroup` 단독 지정은 `runAsUser` 없이 containerd가 거부하며 `runAsUser: 0` 명시는 `KSV105`를 유발). `KSV001`, `KSV003`, `KSV004`는 `kube-apiserver`·`kube-controller-manager`·`kube-scheduler`에서 kubeadm 전략 패치로 해결한다. 라이브 Trivy에서 검출된 apiserver `KSV022`는 `getcap cap_net_bind_service=ep` 실측, 제거 시 EPERM으로 실패하는 `exec`, `NET_BIND_SERVICE`만 유지한 라이브 CapEff `0x400`에 따라 별도 exact rule로 수용한다. `etcd-narwhal-master-1`은 2026-11-28 라이브 시험에서 hardening patch 적용 후 시작이 막혀 KSV001/KSV003/KSV004를 기존 체크와 함께 정확 수용하며 원인은 조사 중이다. (#852)

## [1.1.34] - 2026-11-27

### 변경

- **SeaweedFS Config Audit 수용 범위 축소 (`D-OWN-POD`, R419):** master·filer·s3는 플랫폼 UID/GID 10100으로 실행되므로 `KSV020`/`KSV021`을 빼고 `KSV011`(CPU limit 없음, `D-sw-qos`)만 남긴다. root로 실행되던 volume 서버는 `KSV011`과 `KSV023`(오너 결정으로 유지한 `/ssd/object_store` hostPath)에 대한 정확 수용 규칙을 따로 갖는다. (#845)

## [1.1.33] - 2026-11-27

### 변경

- **CSI NFS Config Audit 수용 범위 축소 (R417):** controller KSV012/KSV020은 실측한 root 소유 0755 공유 CSI 소켓을 근거로 수용하고, sidecar 수정 후 KSV001은 privileged SYS_ADMIN nfs 컨테이너만 남으므로 두 워크로드에서 수용한다. KSV021과 KSV125는 조치 대상으로 남긴다. (#837)
- **Falco `leastPrivileged: true` 전환에 따른 Config Audit 수용 범위 갱신 (`D-FALCO-LEAST-PRIV`, R421):** `security-system/DaemonSet/falco`에서 해소된 `KSV001`, `KSV003`, `KSV017`(`allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `privileged: true` 제거로 해결)을 빼고, 차트 `falco-9.2.1`이 `driver.modernEbpf.leastPrivileged: true`일 때 컨테이너·Kubernetes 메타데이터용 `/host/proc` `ptrace` 읽기가 containerd 기본 AppArmor에 차단되지 않도록 렌더링하는 `container.apparmor.security.beta.kubernetes.io/falco: unconfined`(`KSV002`) 및 4개 커널 트레이싱 capability(`KSV022`: `BPF, SYS_RESOURCE, PERFMON, SYS_PTRACE`)를 기존 `KSV012`, `KSV020`, `KSV021`, `KSV023`, `KSV106`, `KSV121`과 함께 수용하며 `src/lib/i18n.ts`의 기존 `D-falco-rofs` 사유 원문을 보존한 채 `D-FALCO-LEAST-PRIV` 근거를 덧붙였다. (#841)
- **ArgoCD 권한 분리 1단계 RBAC 수용 규칙 갱신 (`D-OWN-ARGO-STAGED`):** `D-ARGO-SERVER-RO`로 해소된 `ClusterRole/argocd-server`(`KSV041`, `KSV046`, `KSV048`) 수용 규칙을 제거하고, 14개 차트와 플랫폼 역할의 ClusterRole/ClusterRoleBinding을 조정하는 `ClusterRole/argocd-application-controller`에 대해 `KSV044`/`KSV046` 정확 수용을 추가했다(제한 시 `escalate`/KSV050 또는 동일 말단 권한 필요; 설계안 C로 재검토 예정). (#842)

## [1.1.32] - 2026-11-26

### 변경

- **Velero node-agent Config Audit 수용 범위 축소:** `storage/node-agent`의 KSV003/KSV106 수용을 제거했다. 이제 모든 capability를 제거한다(#831). 수용 사유에 실측한 백업·복원 결과를 기록했다.
- **OSS 버전 목록에 kubelet-csr-approver 1.2.16 추가** (#825).

## [1.1.31] - 2026-11-26

### 변경

- **Batch C 노드 에이전트 Config Audit 수용 범위 축소:** Falco KSV004/KSV030/KSV104, Cilium KSV003/KSV004/KSV025, Envoy KSV025, Envoy·MetalLB speaker·kube-vip·CSI NFS 노드 KSV021은 보고서에 나오면 조치 대상으로 표시된다. Istio CNI·ztunnel·Cilium Envoy의 KSV001 사유에는 SYS_ADMIN 실측과 차트 동작을 기록했다. kube-vip Pod와 MetalLB speaker DaemonSet의 KSV105는 실측에 근거해 해당 리소스에만 수용한다. Falco의 privileged eBPF 수용 사유에는 미검증 상태인 leastPrivileged 후속 경로를 명시했다. 다음 포털 릴리스부터 적용된다.

## [1.1.30] - 2026-11-26

### 변경

- 컴플라이언스에서 `narwhal-master-1`의 API 서버(CIS 1.2.1, 1.2.12)와 `narwhal-db-1` 파드 및 Deployment가 소유한 `narwhal-db-pooler-rw` ReplicaSet의 낮은 UID/GID 검사에 한해 위험 수용을 기록합니다.

## [1.1.29] - 2026-11-25

### 변경

- Trivy 점검 카탈로그(`scripts/gen-trivy-check-catalogue.mjs`, `src/data/trivy-check-catalogue.generated.sha256.json`)를 trivy-operator 0.36.1(내장 trivy-checks `v1.12.2-0.20261012053351-ac85645895ed`) 기준으로 다시 생성했습니다. 생성기는 새 `id` + `aliases` 메타데이터 형식을 읽습니다(#807).
- `ReplicaSet/trivy-operator` 수용 사유가 `trivy-operator:0.36.1`을 가리키도록 바꿨습니다. 운영자는 여전히 UID/GID 10000으로 실행됩니다(라이브 파드 실측) (#807).

### 보안

- 패키지 override로 OSV 권고를 해소했습니다: `minimatch` `^11.0.1`, `glob` `^14.0.2`, `seroval` `~1.6.11` (#803).

## [1.1.28] - 2026-11-25

### 변경

- **Compliance 리소스별 리포트 판정 원천 전환 (`D-COMPLIANCE-VERDICT-SOURCE`, `src/lib/compliance.ts`, `src/lib/trivy-check-catalogue.ts`, `src/types/compliance.ts`, `src/components/compliance/failure-counters.tsx`, `src/components/compliance/frameworks-grid.tsx`, `src/app/(dashboard)/compliance/frameworks/[id]/page.tsx`):**
  - 프레임워크 통제 판정 원천을 `ClusterComplianceReport.status.detailReport.results[].checks`에서 기존 `ClusterRole/narwhal-portal` 권한으로 조회 가능한 리소스별 Trivy 리포트 6종(`configauditreports`, `clusterconfigauditreports`, `rbacassessmentreports`, `clusterrbacassessmentreports`, `infraassessmentreports`, `clusterinfraassessmentreports`)의 페이지네이션 조회(`limit=200`, `metadata.continue`, `410 Gone` 1회 재시작)로 전환하고 `ClusterComplianceReport.spec.compliance.controls[].checks[].id`와 `resolveCanonicalCheckId`(`AVD-KSV-0001`/`KSV001`/`KSV-0001`/`KCV0033` 정규화, `KSV0012`·`KSV012` 비충돌 유지)로 조인하도록 변경했습니다(RBAC 확장 없음).
  - 매핑된 점검 중 하나라도 `success: false`가 있으면 `failed`(기존 정확 수용 규칙 및 `kube-bench` 실패 우선 병합·`sourceDisagreement` 유지), 실패 없이 통제 범위(노드 종류·네임스페이스·리소스 종류) 안의 리소스에 명시적 `success: true` 기록이 1건 이상 있으면 `tested-passed`(`testedByReport: true`, 선택 필드 `reportTestedPassCount`·중복 제거 `testedPassCount` 집계), 그 외에는 기존 정직 상태(`실패 기록 없음` / `미평가`)를 유지하며 기록 부재로 통과를 추론하지 않습니다. trivy-checks 카탈로그에 없는 점검이 매핑된 통제는 미평가로 남습니다(`D-VERDICT-UNKNOWN-CHECK`). `status.detailReport` 체크와 부풀려진 `status.summary.failCount`를 판정 원천에서 제외해 `trivy-operator` `0.36.1`(`reportRecordFailedChecksOnly: "false"`)의 `FromDetailReport` 버그로 통과 항목이 실패로 오판되는 문제를 차단했으며, `0.25.0` 라이브 클러스터 출력은 5개 프레임워크 전 카운트 필드에서 기존 `1.1.27` 실측과 동일함을 포털 ServiceAccount 읽기 전용 조회로 확인했습니다(2026-11-25).

## [1.1.27] - 2026-11-25

### 변경

- 라이브 클러스터에서 사유가 검증된 `narwhal-master-1` 노드의 CIS 벤치마크 1.1.12(kubeadm static-pod root etcd), 1.3.7, 1.4.2(노드 외부 보안 metrics) 점검 결과와 매칭되는 Trivy 인프라 KCV0039(`kube-controller-manager`), KCV0041(`kube-scheduler`) 점검 결과에 실측 노드별 정확 수용 규칙을 추가했습니다(라이브 적용이나 새로운 테스트 통과를 주장하지 않음, `src/data/compliance-acceptance-rules.json`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/lib/i18n.ts`). 매칭은 벤치마크 항목의 경우 `(benchmarkId, controlId, node)`, 인프라 항목의 경우 `(kind, namespace, name, check)`에 대해 정확히 일치합니다. 포털은 관측된 테스트 기록과 기준선 대조 결과만 보고하며 통제를 증명하거나 보장한다고 표현하지 않습니다.
- CIS 1.3.6 / KCV0038은 수용 규칙 없이 조치 필요로 유지합니다. 관측된 kubelet은 `serverTLSBootstrap`·CSR이 없고 자체 서명 서빙 인증서를 사용하며, `kube-bench` `PASS`는 controller-manager 게이트만 검사합니다. 1.2.1, 1.2.6, 1.2.10, 1.2.12, 1.3.6, 4.2.6 통제는 담당자 결정에 따라 조치 필요로 유지됩니다(CIS 1.3.1을 위한 controller-manager 플래그는 클러스터 변경 사항이며 포털 변경이 아닙니다).

## [1.1.26] - 2026-11-24

### 변경

- **Compliance > CIS `kube-bench` 테스트 기록 연동 (`src/lib/kube-bench.ts`, `src/lib/compliance.ts`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/data/compliance-acceptance-rules.json`, `src/types/compliance.ts`, `src/lib/cache-keys.ts`, `src/lib/i18n.ts`, `src/components/compliance/failure-counters.tsx`, `src/components/compliance/frameworks-grid.tsx`, `src/app/(dashboard)/compliance/frameworks/[id]/page.tsx`):**
  - 기존 포털 RBAC 변경 없이 기존 `configmaps` list/get 권한으로 `security-system` 네임스페이스의 노드별 `kube-bench` ConfigMap(#792의 정기 CIS 벤치마크가 기록, `narwhal.io/compliance-tool=kube-bench`, `record.json`)을 조회해 `k8s-cis-1.23` 평가의 테스트 근거로 연동했습니다. `schemaVersion=1`, `tool=kube-bench`, `benchmarkId=cis-1.23`, `status=complete`, 중복 없는 비어 있지 않은 `controlId`, `totals` 일치, 미래 시각이 아닌 `finishedAt`, 26시간 상한(`BENCHMARK_MAX_AGE_HOURS = 26`), `/api/v1/nodes` 실존 노드 확인, 512 KiB JSON 크기 상한, 잘림/403 비캐시 등 fail-closed 검증과 섹션별 노드 커버리지(1.x/2.x/3.x 전체 컨트롤플레인 노드, 4.x 전체 노드, 5.x 클러스터 1회)를 적용했습니다. 이 규칙은 벤치마크 근거 자체에 대한 것이며 최종 통제 상태가 아닙니다. 26시간 초과·오류 상태·형식 오류·중복 또는 누락된 기록은 벤치마크 판정을 내지 않고(사유 표시), `WARN`/`type: "manual"`(`manual`)과 `INFO`(`benchmark_info`) 결과도 판정을 내지 않습니다. 최종 상태는 Trivy와의 실패 우선 병합을 따릅니다. Trivy가 실패를 기록한 통제는 실패로 유지되고, Trivy가 실패 없이 보고한 통제는 "실패 기록 없음"으로 유지되며, 두 소스 어디에도 근거가 없는 통제만 미평가로 표시됩니다.
  - Trivy와 도구 간 실패 우선(failure-first) 병합을 적용했습니다: Trivy 실패 또는 노드 `kube-bench` `FAIL` 중 하나라도 있으면 컨트롤을 `failed`로 유지하고(판정 불일치 시 `sourceDisagreement`로 양쪽 판정 병기, 예: CIS `1.3.6`), 검증·커버리지 결함은 전용 한영 `benchmark_*` 사유로 표시합니다. 2026-11-24 포털 ServiceAccount 권한 실측에서 cis-1.23(116개 통제)은 테스트 통과(벤치마크) 70, 실패 기록 없음 4, 실패 25(조치 필요 24, 수용 1), 미평가 17(이전: 0 / 4 / 23 / 89)로 집계되었습니다. 포털은 관측된 테스트 기록과 기준선 대조 결과만 보고하며 통제를 증명하거나 보장한다고 표현하지 않습니다.
  - 벤치마크 점검 결과는 정확한 규칙으로만 수용 가능하도록 `compliance-acceptance-rules.json`에 빈 `benchmark` 배열과 정확 일치 로더/매처(`matchBenchmarkException`: `benchmarkId`, `controlId`, 선택적 `node`)를 확장했습니다(이번 릴리스에서 추가된 수용 규칙 없음). 스캐너 원본 통과 수 렌더링을 제거하여(기존 CIS 95/116, 전체 122/178로 표시되던 원본 수치 대신 근거 기반 74/116 및 86/178 표시) 요약 카드·그리드·상세 UI가 `테스트 통과(벤치마크)`를 `실패 기록 없음`과 분리 집계하고 도구·버전·노드 수·타임스탬프 및 FAIL `actualValue`/`expectedResult` 발췌를 표시하도록 개선했습니다. 프레임워크 목록·상세·요약 캐시 키를 `v4`로 올렸으며 회귀 검증 `R402`(23개 변이)를 통과합니다.

## [1.1.25] - 2026-11-24

### 변경

- **Compliance > 닫힌 세계(closed-world) 기준선 기반 KISA 실시간 통제 점검 (`src/lib/kisa.ts`, `src/lib/kisa-checks.ts`, `src/lib/kisa-checks-ops.ts`, `src/lib/kisa-controls.ts`, `src/lib/kisa-policy-canonical.mjs`, `src/data/kisa-policy-baseline.json`, `scripts/gen-kisa-policy-baseline.mjs`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/data/compliance-acceptance-rules.json`, `src/lib/oss-updates/version.ts`, `src/lib/k8s-client.ts`, `src/lib/trivy.ts`, `src/types/security.ts`, `src/types/kisa.ts`, `src/lib/cache-keys.ts`, `src/lib/i18n.ts`, `src/components/compliance/kisa-checklist.tsx`):**
  - 남아 있던 고정 상태 6개(SEC-01, ETCD-02, IMG-01, TLS-01, OBS-01, IMG-02)를 실시간 평가로 바꾸고(IMG-01은 노드 파일을 API로 볼 수 없어 사유가 붙은 `manual`), KISA 16개 통제 전체를 닫힌 세계 원칙(`D-KISA-CLOSED-WORLD`, `R397`, `R399`)에 따른 Kubernetes API 평가로 전환했습니다. 2026-11-24 관리자 권한 실측 분포는 pass 3 / fail 4 / warn 8 / manual 1입니다(1.1.24는 pass 6 / fail 6 / warn 4였고, 그중 10개는 실시간·6개는 고정 상태).
  - 이 모델에서 `pass`는 관측된 상태가 사전에 열거·검토된 기준선 형상(`src/data/kisa-policy-baseline.json` schemaVersion 2 내 Kyverno 정책 10건, NetworkPolicy/CiliumNetworkPolicy 매니페스트 33건, 클러스터 전역 정책 1건)과 일치함을 의미합니다. 포털은 통제를 증명하거나 보장한다고 표현하지 않으며, 이미 cluster-admin 권한을 획득하고 검토 형상과 바이트 단위로 동일한 객체를 위조하는 공격자에 대한 변조 탐지를 주장하지 않습니다. `KISA-SEC-01`, `KISA-ETCD-02`, `KISA-IMG-01` 세 개 통제는 설계상 pass 경로가 없습니다.
  - 포털 RBAC(`ClusterRole/narwhal-portal`)에 회귀 검증(`R378`, `R397`)으로 고정된 최소 읽기 전용 권한을 추가했습니다: `security.istio.io/peerauthentications` [list], `batch/cronjobs` [get, list], `wgpolicyk8s.io/policyreports` [list], `cilium.io/{ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies}` [list]. Secret 읽기 권한은 부여되지 않았습니다.
  - `KISA-IMG-02`는 임의 Kyverno 규칙/CEL 해석을 제거하고 `kisa-policy-baseline.json` 대비 정규화 스펙 SHA-256 대조(값 검증 후 문서화된 Kyverno 1.18 기본값 9개 제거), `Ready=True`, 오버라이드 거부(`specHasOverrides`), `enforceEligible` 검증으로 전환했습니다. `KISA-ADM-01`은 `admissionRelevant: true` 전체 정책을 기준선과 대조하고 미검토 정책을 노출합니다.
  - `KISA-NET-01`(`checkNet01`)과 `KISA-ETCD-02`(`checkEtcd02`)는 `CiliumClusterwideNetworkPolicy`와 기준선 `clusterwidePolicies`의 일치 여부를 검증합니다(CCNP 미검토/드리프트 시 `warn`, `KISA-NET-01`에서는 CCNP 미검토/드리프트 시 충족 네임스페이스를 `0/5`로 집계, 403/API 실패 시 `manual`). `KISA-ETCD-02`는 `platform-system` 내 모든 `NetworkPolicy`·`CiliumNetworkPolicy`의 기준선 다이제스트 일치를 요구하고(네임스페이스 내 미검토 정책 시 `warn`), 실행 중인 `platform-system/apisix-etcd` 파드 템플릿 라벨에 대한 `matchesLabelSelector`(`null`/`undefined`는 미선택, `{}`는 전체 선택; 불일치 시 `warn`, 롤아웃 필드 누락 시 `manual`)를 검증하며, pass 경로 없이 관측 사실만 보고합니다(`--config-file` 존재 시 `flags may be overridden by the config file; not evaluated`; pass 경로는 검토된 etcd TLS 워크로드 스펙 다이제스트와 함께 추가 예정).
  - `KISA-OBS-01`(`checkObs01`)은 `AlertmanagerConfig` `v1alpha1` CRD 15종 통합 타입별 필수 목적지 테이블(`ALERTMANAGER_INTEGRATION_VALIDATORS`)을 적용해 빈 `webhookConfigs: [{}]`나 `apiURL` 누락 `slackConfigs` 및 미등록 타입을 `warn`으로 감지하며, `Ready=True`인 라벨 매칭 Falco/falcosidekick 파드를 요구합니다. `KISA-CP-01` 및 `KISA-ETCD-01`은 `Ready=True` 파드 조건이 필수인 `kube-apiserver`로 검사를 엄격히 격리했습니다.
  - `KISA-RBAC-01` 및 `KISA-RBAC-02`는 이름 접두사 예외 없이 `D-KISA-CLOSED-WORLD` 원칙으로 RBAC 바인딩을 평가합니다: `portal/src/data/compliance-acceptance-rules.json`(`rbacBindings`, `R395`)은 업스트림 Kubernetes release-1.35 기본값과 차이 0건으로 전수 일치하는 44개 부트스트랩 `ClusterRoleBinding`을 명시적으로 열거하며, 부트스트랩 메타데이터, 정확한 `roleRef`, 비어 있지 않은 `checks`, 정규화된 `subjects` 집합 일치를 요구하고, 네임스페이스 `Role/dev/cluster-admin`은 `KISA-RBAC-02` 대상임을 명시했습니다.
  - `KISA-TLS-01`(`checkTls01`)은 이름 우선순위와 생성 시각 기준 우선순위 재구현을 제거했습니다: `istio-system` 내 selector 없는 `PeerAuthentication`이 정확히 1건이고 `mtls.mode === "STRICT"`이며 `portLevelMtls`가 없을 때만 유효하며(0건→`warn`, 2건 이상→`warn`, 비-STRICT→`fail`), selector 없는 정책에 `UNSET (inherits)`를 보고하고, 단일 `STRICT` 루트 아래 비루트 네임스페이스의 단독 selector-less `UNSET` 정책에 대해서만 `portLevelMtls`가 없을 때 `STRICT` 상속을 확인합니다.
  - 16개 전 통제에 `ko`/`en` `detailLocalized`와 `reasonKey`를 완비하여(`정확 규칙 미수용` / `not accepted by an exact rule`), PSA `audit`/`warn`/`privileged`, `notAfter` 누락 인증서, 실패·잘린 Trivy 요약, `rootPa` `portLevelMtls`, 통제 0건에 따른 거짓 통과를 차단했습니다.
- **의존성 업데이트**: `next` 및 `eslint-config-next` 16.4.6(#708), `@opentelemetry/auto-instrumentations-node` 0.83.1, `@opentelemetry/exporter-trace-otlp-http` 및 `@opentelemetry/sdk-node` 0.301.2, `@opentelemetry/resources` 3.1.1(#709), `@playwright/test` 1.65.1, `@vitejs/plugin-react` 6.3.0, `vite` 8.3.8(#710), `zustand` 5.1.0(#711), `@grpc/grpc-js` 1.14.7(#712)로 판올림했습니다.
- **설정 > OSS 업데이트(배포 측 변경, #778)**: 포털 코드 변경은 없습니다. GitOps 차트가 포털에 CRD `gateways.gateway.networking.k8s.io` 하나에 대한 `get` 권한을 부여해 Gateway API CRDs 행이 "알 수 없음: 권한 없음" 대신 버전을 표시하고, `OSS_UPDATES_UPSTREAM=true`(기본·vagrant 프로바이더, 에어갭 kakao 프로바이더는 `false`)를 설정해 업스트림 최신 릴리스 조회를 켭니다.

## [1.1.24] - 2026-11-23

### 수정

- **OSS 업데이트 실행 Pod 실측·접미사 허용목록·실행 이미지 CVE 귀속·사유 명시 (`src/lib/oss-updates/catalog.ts`, `src/lib/oss-updates/status.ts`, `src/lib/oss-updates/version.ts`, `src/lib/k8s-client.ts`, `src/lib/trivy.ts`, `src/types/oss-updates.ts`, `src/components/settings/oss-updates-table.tsx`, `src/lib/i18n.ts`):**
  - 기존 포털 RBAC 범위 내 직접 Kubernetes 조회(`getOssClusterInventory()`: `/version`, bounded `deployments`·`daemonsets`·`statefulsets`·`replicasets`, 실제 실행 중인 `status.containerStatuses[].image`·`state.running`·`imageID` digest·`ownerReferences`·`deletionTimestamp`·정적 Pod `kubernetes.io/config.mirror`+`nodeName` 조회용 `/api/v1/pods`, `gateways.gateway.networking.k8s.io` CRD 403 확인)로 전환했습니다. 라벨만 겹치는 Job Pod 등은 소유권(`ownerReferences`) 검증으로 제외하고, 목록 페이지 상한 초과(`truncated`) 시 `목록이 잘려 전체 Pod을 확인하지 못함`(`unknown`)으로 처리하며, Terminating·Pending·Succeeded·Failed·비실행 컨테이너는 실행 중으로 세지 않습니다. 동일 태그라도 `imageID` digest가 다르면 축약 digest와 함께 `롤아웃 중 (혼재)` 드리프트로 표시하며, 워크로드·컨테이너 부재나 K8s 조회 실패 시 차트 버전·Trivy 태그만으로 `일치`를 내지 않고 `Helm`은 `해당 없음 (CLI)`로 구분합니다.
  - 부분 문자열 `imageMatch` 대신 실행 중인 이미지의 정확한 `repo+tag`(또는 `digest`)만 매칭(`summarizeCvesForArtifacts`)해 이전 태그 리포트가 현재 실행 이미지 CVE로 합산되지 않도록 했으며(미일치 시 `스캔 없음 (이 실행 이미지의 리포트 없음)`), 동반·초기화·사이드카 이미지도 개별 CVE 수치와 조회 실패·digest-only(`태그 없음 (digest 고정)` 및 축약 digest) 사유를 생략 없이 표시합니다.
  - 컴포넌트별 허용 접미사 목록(`allowedTagSuffixes`: Gitea `-rootless`, APISIX `-ubuntu`, Istio `-distroless`) 외의 접미사(`-rc1`, `-preview1`, `-custom`)와 비-SemVer 태그는 원문 그대로 `태그 해석 불가`로 두고 `일치` 처리하지 않습니다(`R394`).

### 변경

- **Compliance 정확한 예외 수용 (`src/data/compliance-acceptance-rules.json`, `src/lib/compliance-acceptance.ts`, `src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/components/compliance/failure-counters.tsx`, `src/lib/i18n.ts`):** namespace·기본 역할·이름 부분문자열 일괄 수용을 범위·namespace·kind·정확한 이름·검사 ID별 검토 규칙으로 대체했습니다(Config Audit 규칙 73->45, RBAC 4->47 [31개 Kubernetes 부트스트랩 역할 포함]). 근거 미확인 예외를 제거하고 ReplicaSet Deployment 소유 확인, 캐시 버전 갱신, summary API·한영 UI의 미사용 규칙 목록/개수를 추가했습니다(`R395`).

- **Compliance 정직한 3-상태 판정 및 조회 실패 구분 표시 (`src/lib/compliance.ts`, `src/lib/kisa.ts`, `src/types/compliance.ts`, `src/components/compliance/*`, `src/app/api/compliance/*`, `src/app/(dashboard)/compliance/*`, `src/lib/i18n.ts`, `src/data/trivy-check-catalogue.generated.json`):**
  - 생성·고정된 158개 점검 카탈로그(`src/data/trivy-check-catalogue.generated.json`) 기반으로 실패 전용 점검을 평가하고, Trivy의 `{ checkID: "", success: true }` 플레이스홀더를 통과로 간주하던 가정을 세 가지 상태(`passed`, `failed`, `not_evaluated`)의 컨트롤 평가로 대체해 `passed`는 해당 종류·범위의 리포트에 그 컨트롤의 카탈로그 점검 ID로 기록된 실패가 없다는 뜻으로만 쓰도록 변경했습니다(스캐너는 실패만 기록하며, 인프라 점검은 `passed`로 표시하지 않음)(`no_evidence_in_report`, `coverage_unknown`, `absent_from_report`, `excluded_namespace`, `unsupported_kind`, 스펙/수집기 `nodeType` 기반 `missing_node_type`, `unlinked_check_id`, `manual`, `scanner_disabled`, `summary_only`, `empty_checks`) (`R387`, `R389`, `R391`, `R392`, `R393`).
  - 요약 프레임워크 통과율을 분자/분모 라벨 포함 풀링 비율로 계산하고 모든 `formatPassRatePct` 호출(원본 통과율 포함)에 `hasNotEvaluated`를 전달해 `100%` 누수를 차단했으며, KISA `CFG-01`이 조치가능 실패 시 `fail`, 미평가 잔존 시 `warn`, 전수 평가·조치가능 0건일 때만 `pass`가 되도록 변경했습니다.
  - Config Audit에서 미수용 MEDIUM+(`totalConfigAuditFailures`)와 별도로 미수용 LOW(`unacceptedLowConfigAuditFailures`) 및 수용 위생 LOW(`lowSeverityConfigAuditFailures`)를 분리 표시하고, 제외된 구 ReplicaSet 수(`droppedConfigAuditReports`·`droppedConfigAuditFailures`·`droppedFailCount`·`droppedCheckCount`)를 대조할 수 있게 했습니다.
  - Kubernetes API 목록 조회 오류를 `0`이나 빈 배열로 숨기거나 실패·부분 응답을 캐시하지 않고 API `503 { unavailable: true }`(전 소스 실패 시 `/api/compliance/summary` 포함), 부분 조회 알림 배너(`partial`/`partialSources`), 소스별 타임스탬프(`status.updateTimestamp` 우선)·6시간 재집계 주기 안내를 표시합니다.
- **`KCV0056` 인프라 수용 규칙 제거 (`src/lib/compliance-accepted.ts`, `src/lib/i18n.ts`):**
  - `gitops/charts/narwhal-apps/templates/trivy-operator.yaml`에서 호스트 `/etc/cni/net.d/`를 컨테이너 `/etc/cni`로 마운트해(`D-NODE-COLLECTOR-CNI-MOUNT`) `node-collector` `CMD-0009`(`stat -c %a /*/cni/*`)가 `700` 디렉터리가 아닌 내부 CNI 파일을 검사하도록 수정됨에 따라 `ACCEPTED_INFRA_RULES`에서 `KCV0056` 수용 규칙을 제거하고 `compliance.acceptedReason.infraCniDirGlob` ko/en i18n keys를 삭제했습니다. fail-closed 인프라/프레임워크 수용·조치가능 분리 구조는 유지하므로 실패한 `KCV0056`은 다시 조치가능으로 표시되며 향후 데이터 전용 규칙 추가도 계속 지원합니다.

## [1.1.23] - 2026-11-20

### 변경

- **`KCV0056` 인프라 감사 및 프레임워크 수용/조치가능 분리 (`src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/types/compliance.ts`, `src/components/compliance/infra-audit-list.tsx`, `src/components/compliance/failure-counters.tsx`, `src/app/(dashboard)/compliance/infra-audit/[node]/page.tsx`, `src/lib/i18n.ts`):**
  - `normalizeCheckId`가 `KCV` ID(`AVD-KCV-0056 -> KCV0056`)를 정규화하도록 확장하고 `Node` 점검용 fail-closed `ACCEPTED_INFRA_RULES` / `matchInfraException`을 추가해 `KCV0056`(`upstream`: `node-collector:0.3.1` / `trivy-checks` `CMD-0009`가 `stat -c %a /*/cni/*`로 내부 파일 `600`이 아닌 `/etc/cni/net.d` 디렉터리 `700`을 검사하며 `trivy-operator` `0.25`에 명령 오버라이드 없음; 디스크 파일 권한은 `harden-node-files.sh`·`verify-cluster.sh`로 보장)만 수용 처리했습니다. 미등록 `KCV` ID(`trivy-operator.yaml`의 `/etc/passwd`·`/etc/group` 읽기 전용 마운트로 해결하는 `KCV0059` 포함)와 `checks[]`가 누락된 리포트는 조치가능으로 유지합니다.
  - `InfraAuditRow`에 `actionableSummary`·`acceptedSummary`·`accepted`·`acceptedScope`, `ComplianceSummary`에 `acceptedInfraFailures`를 추가하고, 프레임워크 `Node` 타깃 판정에도 `infraAuditMatcher`를 재사용하며, 인프라 탭·상세 페이지·요약 카운터에서 원본 심각도 건수를 보존한 채 수용 배지와 사유를 표시합니다.

## [1.1.22] - 2026-11-19

### 변경

- **잔여 저위험 컴플라이언스 프레임워크 항목 수용 목록 반영 (`src/lib/compliance-accepted.ts`, `src/lib/i18n.ts`, `docs/common/compliance-hardening.md`):**
  - `database/Pod/narwhal-db-1`(`KSV036`에 `KSV020`, `KSV021` 추가: `postgresql:18` `/etc/passwd` UID 26 및 `0700` `pgdata` PVC 소유권; 파드 이름 정확 일치이므로 다른 CNPG 인스턴스 파드는 등록 전까지 조치 가능으로 남음), `database/ReplicaSet/narwhal-db-pooler-rw`(`upstream`, `KSV020`, `KSV021`: CloudNativePG v1.29.1이 Pooler 파드 securityContext를 UID 998/GID 996으로 덮어쓰며 지원 설정 없음), `storage/CronJob/openbao-snapshot`·`storage/ReplicaSet/openbao-snapshot-holder`(`KSV020`, `KSV021`: PVC의 기존 백업 파일이 UID 100 소유라 변경에 소유권 마이그레이션 필요), `nfs-quota-agent/DaemonSet/nfs-quota-agent`(`KSV003`, `KSV020`, `KSV021` 추가: privileged XFS/ext4 프로젝트 쿼터 실행에 필수)을 수용 목록에 추가하고 `compliance-accepted.test.ts` 및 `compliance.test.ts`(`ccr-live-trimmed.json`)를 갱신했습니다. `openbao-auto-unseal`은 예외에 넣지 않고 GitOps 매니페스트에서 `runAsUser`/`runAsGroup` `10100`으로 수정했습니다.
- **컴플라이언스 프레임워크에서 수용된 예외와 조치 가능 실패 분리 (`src/lib/compliance.ts`, `src/components/compliance/frameworks-grid.tsx`, `src/components/compliance/failure-counters.tsx`, `src/app/(dashboard)/compliance/frameworks/[id]/page.tsx`, `docs/common/compliance-hardening.md`):**
  - `ClusterComplianceReport.status.detailReport.results[].checks[]`의 모든 실패 점검에 대해 `parseComplianceTarget`(`<namespace>/<kind>-<name>`)과 `normalizeCheckId`(`AVD-KSV-00NN -> KSVNNN`)를 적용하고 기존 Config Audit(`configAuditMatcher`, `fetchReplicaSetMap()` 구 리비전/Deployment 소유권 필터), RBAC(`rbacAuditMatcher`), 인프라(조치 가능) 판정 함수를 그대로 재사용했습니다. 가능할 때는 `configauditreports` / `(cluster)rbacassessmentreports`에서 해시된 리포트 이름을 해석하고, 파싱 불가·ID 누락·미등록 항목은 fail-closed로 조치 가능에 유지합니다.
  - 원본 `failCount`와 `passRate`를 보존한 채 `actionableFailCount`, `acceptedFailCount`, `effectivePassRate`를 계산하고(`detailReport.results` 부재 시 fail-closed), 프레임워크 카드 목록·확장 패널·상세 페이지·요약 카운터에서 조치 가능 건수를 헤드라인으로 표시하고 수용 배지·접힌 예외 그룹·`docs/common/compliance-hardening.md#risk-accepted-exceptions` 링크(`ko`/`en` i18n)를 제공합니다.

## [1.1.21] - 2026-11-19

패치 릴리스: 교체된 옛 Deployment 리비전이 남긴 Trivy 리포트를 Compliance 집계에서 제외합니다(narwhal#727).

### 운영자 참고 / 동작 변경

- **플랫폼 변경이 함께 필요합니다:** 포털 ClusterRole에 `apps/replicasets` 읽기 전용 `get`/`list`가 있어야 합니다
  (같은 변경 묶음에서 `narwhal-portal-k8s.yaml`에 추가). 권한이 없으면 ReplicaSet 조회가 실패하고 모든 리포트를
  유지하며, 이는 이전 동작과 같습니다.
- 새 리비전이 있는 Deployment의, 파드가 모두 사라진 옛 리비전 리포트만 제외합니다. 0으로 축소한 Deployment,
  단독 ReplicaSet, 종료 중인 파드가 남은 리비전은 계속 집계합니다.

### 수정

- **교체된 구 Deployment 리비전 ReplicaSet의 ConfigAuditReport 제외 및 Deployment 소유권 검증 (`src/lib/compliance.ts`, `src/lib/compliance-accepted.ts`, narwhal#727):**
  - 컴플라이언스 Config Audit 목록·상세 조회 시 `configauditreports`와 같은 요청 경로에서 별도 캐시 없이 `complianceK8sFetch`(`K8S_POLICY`)로 `/apis/apps/v1/replicasets`를 조회하고, (a) `Deployment` `ownerReferences`가 있고 (b) `spec.replicas == 0` 및 `status.replicas == 0`이며 (c) 동일 네임스페이스의 같은 `Deployment`가 더 높은 `deployment.kubernetes.io/revision`을 가진 다른 `ReplicaSet`을 소유한 구 리비전의 보고서만 목록·상세·요약에서 제외하도록 수정했습니다(단독 ReplicaSet·0으로 축소한 현행 Deployment·종료 중인 리비전·메타데이터 미상은 모두 유지).
  - 라이브 결함이 가려지지 않도록 fail-safe로 동작합니다. `ReplicaSet` 목록 조회 실패(403/타임아웃 등) 또는 목록 내 대상 `ReplicaSet` 누락 시 해당 보고서를 모두 유지하고 경고 1건만 기록합니다.
  - 유지되는 `ReplicaSet`의 `metadata.ownerReferences` Deployment 이름을 `normalizeWorkloadName` / `matchConfigAuditException`에 전달해 `ownerReferences`가 동일 이름의 `Deployment`를 가리킬 때만 `SafeEncodeString` 해시 접미사를 접도록 수정했습니다(소유자가 없는 `harbor-core-<hash-like>` 단독 ReplicaSet은 수용하지 않으며, 소유권 미확인 시에는 범위를 넓히지 않고 기존 알파벳 규칙을 유지합니다).

## [1.1.20] - 2026-11-19

권한 축소가 다음 로그인을 기다리지 않고 포털에 반영되고, 열린 탭이 이전 범위로 가져온 데이터를 계속 보여 주지 않도록 하는
보안 패치 릴리스입니다(narwhal#734, narwhal#688).

### 운영자 참고 / 동작 변경

- Keycloak 그룹 변경은 다음 액세스 토큰 갱신 시 반영됩니다. 갱신이 실패하면(Keycloak 접속 불가, 세션 회수) 사용자는
  guest로 처리되고 다시 로그인하도록 안내됩니다. 토큰 수명보다 긴 Keycloak 장애 중에는 관리자를 포함한 로그인 사용자가
  Keycloak이 복구될 때까지 접근할 수 없습니다.
- 세션의 서버 측 접근 범위가 바뀌면 열린 탭이 새로고침됩니다(최근 30초 안에 이미 새로고침했다면 "접근 범위가 변경되었습니다"
  화면). 실시간 이벤트·서비스 흐름 스트림은 토큰 수명마다 최소 한 번 다시 연결됩니다.
- 별도 설정은 필요하지 않습니다.

### 수정

- **Keycloak 토큰 갱신 시 `groups`·`teams` 클레임 재도출, 전 서버 게이트 fail-closed 차단 및 SSE 수명 제한 (`src/lib/auth.ts`, `src/lib/scope.ts`, `src/app/api/events/stream/route.ts`, `src/components/providers.tsx`, narwhal#734):**
  - `config.callbacks.jwt`에서 `refreshKeycloakToken` 성공 시 새 `id_token`(없으면 `access_token`)을 `decodeJwtClaims`로 디코딩하고(`D-734-REFRESH-JWT-TRUST`, 별도 JWKS 의존성 없이 `KEYCLOAK_ISSUER` 서버 TLS 호출 신뢰 유지), `validateIssuerAudience`, `isUnexpiredExp`, `alg !== "none"` 검증 후 로그인 경로와 동일한 `applyGroupClaims`(`sanitizeGroups`, `classifyGroupClaim`, `sanitizeTeamGroups`)로 `groups`·`teams`·역할을 재계산해 최대 access token 수명 내에 Keycloak 그룹 변경이 반영되도록 수정했습니다.
  - 디코딩·`iss`/`aud`/`exp` 검증 실패, `Array.isArray(claims.groups)` 부재뿐 아니라 토큰 엔드포인트 요청 실패(HTTP 400 `invalid_grant`·네트워크 오류 등) 시에도 `failClosedRefresh`로 이전 그룹·팀을 남기지 않고 `groups: ["guest"]`, `teams: []`, `groupClaimStatus: "no_groups"`, `token.error = "RefreshTokenError"`로 fail-closed 처리했으며, `src/lib/scope.ts`의 공통 접근 게이트(`resolveEffectiveAccess`/`hasSessionAccess`/`requireEffectiveScope`/`getEffectiveScope`)가 `session.error`를 거부하고 `src/components/providers.tsx`의 `SessionErrorHandler`가 ref 가드로 `signIn`을 1회만 호출하도록 했습니다.
  - `auth.ts`에서 `session.expiresAt`을 전달하고 `/api/events/stream`이 access token 만료 시각(미지정 시 5분)에 스트림을 닫아 `EventSource` 재연결 시 최신 권한으로 재인가되도록 했으며, `src/lib/auth.test.ts`, `src/lib/scope.access.test.ts`, `src/app/api/events/stream/route.test.ts`, `src/components/providers.test.tsx`에 회귀 테스트를 추가했습니다(다중 탭 동기화는 후속 과제로 범위에서 제외).

- **서버 스코프 변경·권한 회수 시 브라우저 캐시 초기화 및 전체 문서 내비게이션 전환 (`src/lib/scope.ts`, `src/lib/scope-guard.ts`, `src/components/providers.tsx`, `src/app/api/**`, narwhal#688):**
  - 테넌트 스코프 API 라우트와 `/api/events/stream` 응답의 `X-Narwhal-Scope` 헤더에 무염 SHA-256 대신 서버 `AUTH_SECRET`으로 서명한 32자리 16진수 HMAC(`signScopeFingerprint`)을 반환해 팀·네임스페이스 이름 사전 대입을 차단했습니다.
  - React Query `queryFn`을 `Providers`의 공유 `QueryClient`에 바인딩된 `apiFetch` / `apiFetchJson`으로 통합해, `X-Narwhal-Scope` 헤더 변경 또는 `401`·`403 ACCESS_NOT_GRANTED` 응답 시 즉시 캐시를 비우고 모듈 수준 `navigating` 플래그(`ScopeChangeError`)로 동시·지연 응답의 캐시 저장을 차단한 뒤 전체 페이지 내비게이션(지문 변경 → `window.location.reload()`, `403 ACCESS_NOT_GRANTED` → `/access-denied`, `401` → `/login`)을 수행하며, replica 불일치로 인한 무한 새로고침을 막기 위해 `sessionStorage` 기반 30초 1회 제한을 뒀습니다(제한 초과 또는 `sessionStorage`를 쓸 수 없으면 새로고침 대신 `/access-denied?reason=scope-changed`로 이동: 권한이 남아 있어도 `/`로 되돌리지 않고 수동 `다시 불러오기` 링크만 보여 반복되지 않음)(생존 중인 React Query 캐시를 인메모리로 부분 제거·취소·재조회하는 이전 방식은 동시 응답 경합을 구조적으로 막지 못해 폐기했습니다).
  - 실제 `QueryClient`·`QueryObserver` 기반 회귀 테스트(`src/lib/scope-guard.test.ts`)와 `scope.access.test.ts`, `events/route.test.ts`, `events/stream/route.test.ts`, `alerts/route.test.ts`의 `viewer` 세션·HMAC 헤더 검증을 추가했습니다.
  - `auth.ts` 토큰 갱신 시 claims 재동기화, SSE 스트림(`/api/events/stream`) 연결 중 스코프 재검증, 다중 탭 간 동기화는 `narwhal#734`로 분리해 추후 처리합니다.

## [1.1.19] - 2026-11-18

구체적 근거가 있는 검토 완료 컴플라이언스 예외를 추가하고 RBAC 예외 매칭의 fail-open 경로를 닫는 패치 릴리스입니다
(narwhal#717, narwhal#722).

### 운영자 참고 / 동작 변경

- 조치할 수 없는 항목이 사유와 함께 수용됨으로 더 표시됩니다(CloudNativePG 인스턴스 파드의 토큰 마운트, privileged NFS
  쿼터 에이전트, 기본 Keycloak 이미지). 조치할 수 있는 항목은 조치 대상으로 유지됩니다.
- 직접 작성한 RBAC 예외는 해당 네임스페이스의 `Role` 또는 `ClusterRole`에만 일치하며, kind를 알 수 없는 리포트는
  수용되지 않습니다. 별도 설정은 필요하지 않습니다.

### 추가

- **Config Audit 검토 완료 예외 추가 (`src/lib/compliance-accepted.ts`, `src/lib/i18n.ts`, `docs/common/compliance-hardening.md`):**
  - `ACCEPTED_CONFIG_AUDIT_RULES`를 58개 워크로드 70건으로 갱신했습니다(`Pod` 리소스 유형 추가로 `database/Pod/narwhal-db-1` `KSV036` 정확 매칭, `nfs-quota-agent/DaemonSet/nfs-quota-agent` `KSV001`/`KSV012`/`KSV017`/`KSV023`/`KSV121` 추가 및 `KSV014`/`KSV104` 조치대상 유지, `D-COMPLIANCE-R2`에 따른 `iam/StatefulSet/keycloak` `KSV014` `upstream` 추가; 플랫폼에서 수정 가능한 `keycloak-operator`, `velero`, `node-agent`의 `KSV014`는 조치 대상으로 유지).

### 수정

- **`matchRbacException`의 리소스 kind fail-closed 검증 (`src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, narwhal#717):**
  - `ACCEPTED_RBAC_RULES` 인덱스와 `matchRbacException` 매칭에 `kind`를 포함해 `Role`(비어 있지 않은 namespace)과 `ClusterRole`(빈 namespace)만 일치시키고 `devtools/Unknown/narwhal-portal-jobs` 등 `Unknown`·누락·불일치 kind는 수용하지 않도록 수정했습니다.

## [1.1.18] - 2026-11-18

Compliance 화면에서 검토를 마친 조치 불가 항목과 조치 대상 항목을 구분하고, 인증서 갱신 요청의 결과를 표시하는 패치
릴리스입니다 (narwhal#713, narwhal#716).

### 운영자 참고 / 동작 변경

- Compliance 카운터는 조치 대상 항목을 표시합니다. 검토를 마친 예외는 목록에 그대로 남고 사유와 함께 수용됨으로
  표시됩니다. 예외 목록은 코드에 고정되어 있으며 `docs/common/compliance-hardening.md`에 문서화되어 있습니다. 목록에
  없는 항목은 조치 대상으로 유지됩니다. 별도 설정은 필요하지 않습니다.

### 추가

- **Config Audit 및 RBAC 검토 완료 예외(Risk-accepted / Upstream) 분류 (`src/lib/compliance-accepted.ts`, `src/lib/compliance.ts`, `src/components/compliance/*`, `docs/common/compliance-hardening.md`):**
  - ReplicaSet `SafeEncodeString` pod-template-hash 정규화(`^[bcdfghjklmnpqrstvwxz2456789]{5,10}$`)와 `AVD-KSV-*`/`KSV*` ID 정규화를 적용한 워크로드·점검ID 단위 `ACCEPTED_CONFIG_AUDIT_RULES`(56개 워크로드 67건)와 역할·점검ID 정확 매칭 기반 `ACCEPTED_RBAC_RULES`(`platform-admin`, `developer-workload-admin`, `narwhal-portal-jobs`, `narwhal-portal-notification-channels` 4건)를 도입하고, `chaos-mesh`·`kubernetes-dashboard` 차트의 실제 역할 13건은 부분일치 대신 `UPSTREAM_EXACT_RBAC_ROLES` 정확 일치로 제한했습니다.
  - 미등록 점검ID·타 워크로드·`summary` 대 `checks[]` 불일치(예: `platform-admin`의 `KSV042`, summary Critical 1/High 1인데 `checks[]`에 수용된 High 1건만 있는 경우)는 fail-closed로 조치가능(`actionableSummary`)에 남기며, 비시스템 `LOW` 점검은 기존 위생(`lowSeverityConfigAuditFailures`)에만 집계해 이중 집계를 방지하고 모든 실패 항목을 API 응답에 유지합니다.
  - 컴플라이언스 요약 카운터, Config Audit/RBAC 표, 확장 패널, 상세 페이지에 수용 건수와 항목별 수용 배지 및 `ko`/`en` 다국어 사유(`compliance.acceptedReason.*`)를 표시하고, `docs/common/compliance-hardening.md` 표와의 일치 검증 테스트(`src/lib/compliance-accepted.test.ts`)를 추가했습니다.

### 수정

- **TLS 인증서 갱신 결과 피드백 및 발급 시각/리비전 표시 (`src/components/settings/certs-table.tsx`, `src/lib/k8s-client.ts`):**
  - `Certificate` 투영과 `GET /api/settings/certs` 응답에 `revision`(`status.revision`)과 `issuing`(`Issuing=True` 조건) 필드를 추가했습니다(기존 필드와 `cluster-admin` 권한 경계 유지).
  - `CertsTable`에 로케일 기준 `notBefore`와 `rev <N>`을 표시하는 `발급일` 열을 추가하고, `POST /api/settings/certs/renew` 요청에 15초 `AbortSignal` 타임아웃(언마운트 시에도 중단)을 두었으며, 갱신 POST 성공 후 행 단위 상태(리렌더에도 유지)로 쿼리를 무효화·재조회하며 30초까지 2초 간격(`발급 중...`), 이후 최대 5분까지 10초 간격(`아직 대기 중 — 잠시 후 다시 확인하세요`, 이후 수동/재포커스 재조회에도 기준선 유지)으로 일시적인 GET 실패에도 중단 없이 폴링해 `{time} 갱신됨` 또는 `갱신 실패`를 구분 표시하고 언마운트 시 중단합니다.

## [1.1.17] - 2026-11-17

팀 매핑이나 라벨 네임스페이스가 없는 계정의 포털 접근을 차단하고 사용자별 네임스페이스로 데이터를 제한하며,
클러스터 전체 신호는 클러스터 관리자로 한정하는 패치 릴리스입니다 (narwhal#659 후속, #686, #678, #687).

### 운영자 참고 / 동작 변경

- 팀 매핑도 없고 `narwhal.io/team` 라벨이 지정된 네임스페이스도 없는 계정은 게스트를 포함해 더 이상 포털에 접근할 수
  없습니다. `/access-denied`로 이동하며 데이터 API는 `403 ACCESS_NOT_GRANTED`를 반환합니다 (narwhal#659 후속, #686).
  업그레이드 전에 팀 매핑을 추가하거나 네임스페이스에 라벨을 지정하세요.
- developer와 viewer는 더 이상 클러스터 전체 데이터를 볼 수 없습니다 (narwhal#678, #687). 경보, 인시던트, 트레이스,
  서비스 그래프, 클러스터 개요는 각자의 네임스페이스로 제한됩니다. 네임스페이스가 없는(노드/클러스터) 경보,
  워크로드 분포, 실시간 플로우 스트림은 클러스터 관리자만 볼 수 있으며, 네임스페이스 리소스 속성이 없는 트레이스는
  비관리자에게 숨겨집니다.
- 새 설정은 필요하지 않으며 클러스터 관리자 동작은 변경되지 않습니다.

### 변경

- 유효 가시성 범위가 빈 비관리자 사용자(일치하는 `teamMappings` 항목과 `narwhal.io/team` 라벨 네임스페이스가 모두
  없는 경우)는 로그인 후 내비게이션이나 테넌트 데이터 조회 없이 전용 `/access-denied` 안내 화면(관리자 문의 및
  로그아웃 제공)으로 이동하며, 포털 데이터·작업 API는 HTTP `403`(`code: "ACCESS_NOT_GRANTED"`)을 반환합니다.
  세션·로그아웃·헬스 엔드포인트는 계속 접근할 수 있습니다(`D-PORTAL-UNMAPPED-DENY`, narwhal#659 후속).
- **포털 읽기/스트림 API 테넌트 스코프 및 관리자 전용 경계 강화 (narwhal#678):**
  - `GET /api/alerts`, `GET /api/hero`, `GET /api/status`, `GET /api/events`(및 `/api/my-apps`)가 공통
    `alertVisible` 규칙(`D-PORTAL-TENANT-SCOPE-678`)을 공유해 developer·viewer에게는 유효 네임스페이스에 속한
    경보만 표시하고, 네임스페이스 없는(노드/클러스터 수준) 경보는 `cluster-admin`에게만 노출합니다.
  - `GET /api/hero`는 ArgoCD 앱·경보·노드 압박 인시던트(관리자 전용)를 스코프로 걸러 건수·마스코트 상태를 재계산하며,
    `GET /api/status`는 플랫폼 핵심 구성요소 상태는 유지하되 Alertmanager `incidents`만 스코프 필터링합니다.
  - `GET /api/traces`는 `service.name` 대신 각 span 자체의 OpenTelemetry 네임스페이스 속성(`k8s.namespace.name` /
    `service.namespace`)으로 쿼리·사후 필터링하고, 비관리자 응답 행은 호출자의 유효 네임스페이스에 속한 span들만으로
    투영합니다(`serviceName`·`operationName`·`startTime`·`duration`·범위 내 `spanCount`를 가장 이른 범위 내 span에서
    산출하고 타 테넌트 루트 span 메타데이터는 노출하지 않으며 참여 트레이스의 `traceID`만 유지). 또한 캐시 읽기마다
    호출자의 현재 스코프로 재필터링·재투영하고, 네임스페이스가 없는 트레이스는 비관리자에게 차단하며, `?service=`
    조회는 소유권 스냅샷이 불완전(`snapshot.complete: false` 또는 조회 실패)하면 `403`으로 fail-closed 차단합니다.
  - 스코프 캐시 지문(`scopeFingerprint`)이 `all` 플래그, 정렬된 해석 네임스페이스, 정렬된 `argocdProjects`, 역할
    클래스(`admin`/`non-admin`)까지 포함하도록 확장했으며, 앱/프로젝트로 필터링하는 캐시 라우트(`/api/events`,
    `/api/my-apps`, `/api/governance/scorecard`)도 캐시 읽기 시 현재 스코프로 재검증·재필터링합니다.
  - `GET /api/cluster`는 비관리자에게 전체 집계(`summary`)와 유효 범위 내 `namespaces` 목록만 반환하고 노드별
    목록(`nodes: []`)·컨트롤플레인 파드 목록(`controlPlane: []`)은 비웁니다(`ClusterInfraView`에서도 해당 패널을
    숨깁니다).
  - `GET /api/service-graph` 및 `GET /api/service-graph/[svc]`는 Istio 오류율·p95 지연 집계 및 L7/L4 중복 제거를
    양쪽 `(namespace, workload)` 쌍으로 분리하고, ArgoCD 앱 매핑과 상태 fallback을 네임스페이스로 한정해 타 테넌트
    앱 이름/상태 혼입을 차단하며, 캐시 읽기 시 현재 스코프로 재필터링하고, 범위 외·모호한 이름·불완전 소유권 `[svc]`
    조회는 `403`을 반환합니다.
  - `GET /api/catalog/[name]`과 `GET /api/governance/scorecard`의 연관 경보 필터에도 공통 `alertVisible` 규칙을 적용해
    `labels.app`만 같은 타 네임스페이스 경보와 네임스페이스 없는 노드 경보를 비관리자에게 차단했습니다.
  - **네임스페이스 부재로 비관리자에게 차단되는 신호:** `k8s.namespace.name`·`service.namespace` 속성이 없는 OTel
    트레이스, 네임스페이스 라벨이 없는 Hubble 기반 서비스 그래프 엣지, 네임스페이스 없는 Alertmanager 경보는
    `cluster-admin`에게만 노출되며 `developer`·`viewer`에게는 fail-closed로 차단됩니다.
  - `GET /api/governance/distribution` 및 `GET /api/service-graph/stream`(SSE)을 `cluster-admin` 전용으로
    제한했습니다(developer·viewer는 `403`). `DistributionView`는 관리자 권한 안내를 표시하고 `ServiceMapView`는
    비관리자에게 실시간 스트림 토글을 숨깁니다.

## [1.1.16] - 2026-11-16

팀 매핑이 없는 비관리자 접근 범위를 제한하고, 상위 보안 수정이 포함된 의존성 업데이트를 반영한 패치 릴리스입니다
(narwhal#659, narwhal#673).

### Fixed

- `config/role-filter.json`의 `teamMappings`에 일치하는 팀이 없는 비관리자(`developer`, `viewer`)가
  `roleDefaults`(`["*"]`)로 폴백되어 전체 네임스페이스가 노출되고 `narwhal.io/team` 라벨 단독 격리가
  우회되던 문제를 수정했습니다. 이제 매핑된 팀이나 `narwhal.io/team` 라벨이 없으면 빈 가시성 범위(`[]`,
  fail-closed)를 반환하며, 라벨 단독 소유권 해석은 그대로 유지합니다 (`narwhal#659`).

- **운영자 참고:** 업그레이드 후 팀에 `teamMappings` 항목도 없고 `narwhal.io/team` 라벨이 지정된 네임스페이스도 없는
  developer와 viewer는 포털이 비어 보입니다. 먼저 팀 매핑을 추가하거나 네임스페이스에 라벨을 지정하세요.

### 보안

- 상위 보안 수정이 포함된 `next`와 `eslint-config-next`를 16.4.3에서 16.4.5로 업데이트했습니다. 또한
  `@opentelemetry/sdk-node`, `@opentelemetry/exporter-trace-otlp-http`를 0.301.0으로,
  `@opentelemetry/auto-instrumentations-node`를 0.83.0으로, `@opentelemetry/resources`를 3.1.0으로,
  `@opentelemetry/semantic-conventions`를 1.45.0으로, `@tanstack/react-query`를 5.107.1로,
  `lucide-react`를 1.70.0으로 업데이트했습니다. 개발 도구: `@playwright/test` 1.65.0, `tailwindcss` 4.3.5,
  `vite` 8.3.6, `@vitejs/plugin-react` 6.2.1 (narwhal#673).

## [1.1.15] - 2026-11-14

같은 이름의 Job과 실행 중인 서비스를 구분할 수 없는 경우 네임스페이스 없는 서비스 telemetry를 보존하는 패치 릴리스입니다
(narwhal#653).

### Fixed

- 다른 네임스페이스의 같은 이름 Job 때문에 실행 중인 서비스의 네임스페이스 없는 telemetry가 서비스 그래프에서 숨겨질 수
  있었습니다. 워크로드 정보가 불완전하거나 같은 이름의 실행 중인 컨트롤러 또는 파드가 있으면 이제 telemetry를 유지합니다
  (narwhal#653).

## [1.1.14] - 2026-11-11

아키텍처 페이지의 잘못된 "알 수 없음" 상태와 일회성 Job 노이즈를 고치고, 설정 사용자 목록에 실제 최근 로그인을
표시하는 패치 릴리스입니다.

### Fixed

- 아키텍처 페이지와 온보딩 플랫폼 그림에서 IDP Portal, Keycloak, ArgoCD를 포함한 대부분의 서비스가 "알 수 없음"으로
  표시되었습니다. 상태를 Deployment/StatefulSet/DaemonSet 준비 상태(다음으로 실행 중인 파드 준비 상태)에서 가져오고,
  ArgoCD 애플리케이션 상태는 폴백으로 사용합니다 (narwhal#646, narwhal#649).
- 서비스 탭이 일회성 워크로드(백업·유지보수 Job 파드)를 서비스로 나열했습니다. 이제 숨기고, 숨긴 개수를 탭에
  표시합니다 (narwhal#646, narwhal#649).
- 설정 사용자 목록에서 로그아웃하면 최근 로그인 값이 사라졌습니다. 이제 가장 최근의 Keycloak LOGIN 이벤트를
  표시하고("최근 로그인" 컬럼), 이벤트가 없으면 가장 최근 활성 세션 시작 시각으로 대체하며 세션 출처임을 표시합니다.
  realm 사용자 이벤트가 필요하며, 프로비저닝 스크립트가 30일 보존으로 활성화합니다 (narwhal#647, narwhal#648).

## [1.1.13] - 2026-11-11

아키텍처 페이지와 온보딩 플랫폼 아키텍처 그림에 대시보드 디자인을 적용하고, 설정 사용자 목록에서 권한과 마지막 로그인이
비어 보이던 문제를 고친 패치 릴리스.

### 변경

- 아키텍처 페이지: 인프라·서비스 뷰에 대시보드 카드, 미터, 토큰을 적용. 서비스는 관측된 네임스페이스별로 묶고 연결
  그래프, 필터, 실시간 오버레이, 선택 상세는 유지 (narwhal#640, narwhal#642).
- 온보딩: 플랫폼 아키텍처 그림을 아이콘·역할·상태 카드로 구성한 5개 레이어로 다시 그리고, 좁은 화면에서는 레이어
  목록으로 표시. 상태 데이터가 없으면 "알 수 없음"으로 표시 (narwhal#640, narwhal#642).

### 수정

- 설정 사용자 목록에서 모든 사용자의 권한이 `—`, 마지막 로그인이 "없음"으로 표시되던 문제. 권한은 Keycloak 그룹
  멤버십에서 가져오고, 시각 열은 가장 최근 활성 세션의 시작 시각을 표시한다(열 이름을 "최근 세션 시작"으로 변경. 렐름에
  로그인 이력이 없기 때문). 보강된 목록은 60초 동안 캐시 (narwhal#641, narwhal#643).

## [1.1.12] - 2026-11-10

Figma 앱 셸, 대시보드, 빈 상태 디자인을 적용하고 OSS 버전 스냅샷에 1.1.11 Portal pin을 기록한 패치 릴리스.

### 변경

- 상단 내비게이션을 그룹형 왼쪽 사이드바(개요, 딜리버리, 거버넌스, 시작하기)로 바꾸고 마스코트 워드마크, 활성 강조 막대,
  사용자 카드를 추가. 56px 상단 바에 경로, ⌘K 검색, 상태 표시, 언어, 테마를 배치. 1024px 미만에서는 사이드바가 드로어로
  열린다. 역할별 메뉴 노출은 그대로 (narwhal#624, narwhal#634).
- 대시보드에 아이콘·미터가 있는 KPI 카드, 구간 선택, 영역 차트, ArgoCD 상태 배지와 동기화 막대, 심각도 표시가 있는
  경보 목록을 적용. 데이터가 없는 카드는 0 기준 문구 대신 "데이터 없음"을 표시 (narwhal#624, narwhal#634).
- 공용 빈 상태·오류 상태에 마스코트, 점선 프레임, 설명, 다시 시도 버튼을 적용 (narwhal#624, narwhal#634).
- 1.1.11 GitOps pin에 맞춰 OSS 버전 스냅샷의 Portal 버전을 1.1.11로 갱신 (narwhal#623).

## [1.1.11] - 2026-11-10

Figma 로그인 디자인을 적용하고, OSS 버전 스냅샷에 1.1.10 Portal pin을 기록한 패치 릴리스.

### 변경

- `/login`을 Figma 분할 레이아웃으로 개편: 브랜드 패널(마스코트, 헤드라인, 태그라인, 물결 장식)과 리다이렉트
  스피너 또는 mock 역할 선택을 담는 왼쪽 정렬 400px 열. 900px 이하에서는 작은 워드마크만 표시 (narwhal#619, narwhal#620).
- 1.1.10 GitOps pin에 맞춰 OSS 버전 스냅샷의 Portal 버전을 1.1.10으로 갱신 (narwhal#618).

## [1.1.10] - 2026-11-10

경보 및 알림 채널 설정을 추가하고, Trivy 재조회 후에도 부분 결과를 유지하며, OSS 버전 스냅샷에 1.1.9 Portal pin을 기록한 패치 릴리스.

### 추가

- 심각도 필터·억제 상태·연결 저하 안내를 제공하는 경보 화면과 메뉴 추가 (narwhal#610).
- cluster-admin 전용 Slack/Mattermost·SMTP 알림 설정, 비밀값 교체·삭제, 채널 활성화 및 5분 테스트 경보 추가. GitOps 소유 리소스만 갱신하며 저장된 값은 반환하지 않음 (narwhal#610).

### 수정

- Trivy 데이터를 재조회한 뒤에도 부분 결과 안내 표시를 유지 (narwhal#615).

### 변경

- 1.1.9 GitOps pin에 맞춰 OSS 버전 스냅샷의 Portal 버전을 1.1.9로 갱신 (narwhal#608).

## [1.1.9] - 2026-11-09

패치 릴리스. 의존성 업데이트와 OSS 버전 목록 항목 1개 추가 외에 사용자에게 보이는 기능 변경은 없음.
`lucide-react`를 1.66.0으로 올렸고, OSS 버전 페이지에 Trivy DB 미러 갱신 작업이 쓰는 `skopeo`
(trivy-db-refresh) 이미지가 추가됨(#603). `portal/v1.1.8` 이후 `portal/`의 그 밖의 변경은 1.1.8 pin에서 다시
생성한 OSS 스냅샷(#596), `lucide-react` 업데이트에 맞춰 다시 생성한 서드파티 고지(#539), worker VM 메모리 8GB를
반영한 `portal/docs/local-dev.md` 문구 수정(#597)임.

### 변경

- `lucide-react`를 1.58.0에서 1.66.0으로 올림 (narwhal#539).
- OSS 버전 스냅샷(`src/data/oss-versions.generated.json`)의 Registry 섹션에 `skopeo (trivy-db-refresh)` 1.22.2
  항목이 추가됨 (narwhal#603).
- 1.1.8 pin에 맞춰 OSS 버전 스냅샷을 다시 생성함: IDP Portal 1.1.7 -> 1.1.8, Next.js 16.4.2 -> 16.4.3
  (narwhal#596).
- `lucide-react` 1.66.0에 맞춰 `THIRD-PARTY-NOTICES.md`를 다시 생성함 (narwhal#539).

## [1.1.8] - 2026-11-06

패치 릴리스. Argo CD가 phase를 기록하지 않은 DORA 최근 배포 행을 "Unknown" 뱃지 대신 대시로 표시하고,
`next`를 16.4.3으로 올림. `portal/v1.1.7` 이후 `portal/`의 그 밖의 변경은 1.1.7 핀(#580)에 맞춰 다시 생성한
OSS 버전 스냅샷과, 이제 gitops에 있는 네임스페이스 단위 인증서 갱신 RBAC를 설명하도록 고친
`portal/src/lib/k8s-client.ts`의 주석(#592)뿐임.

### 수정

- **거버넌스: DORA 이력 행이 "Unknown"으로 표시됨 (narwhal#581)**: Argo CD는 최근 작업의 결과만
  `status.operationState.phase`에 기록하고 이전 `status.history` 항목에는 상태 필드가 없어, 최근 배포 표가
  실제 상태처럼 보이는 "Unknown" 뱃지를 표시했음. 이제 해당 행은 Argo CD 필드 제약을 설명하는 툴팁(KO/EN)과
  함께 "—"로 표시하며, Succeeded와 Failed는 기존 뱃지를 유지함.

### 변경

- `next`를 16.4.2에서 16.4.3으로 올림 (next-react 그룹, narwhal#486).

## [1.1.7] - 2026-11-05

패치 릴리스. DORA 리드타임에 분 단위 정밀도를 표시하고, Trivy DB 상태 카드에 미러링된 모든 보안
데이터 소스를 나열하며 trivy-checks를 고정(pinned) 상태로 표시함. Pretendard 폰트의 OFL 라이선스를
포털 컨테이너 이미지에 포함하고, `@opentelemetry/semantic-conventions`를 1.44.0으로 올림.
`portal/v1.1.6` 이후 `portal/`의 그 밖의 변경은 1.1.6 핀(#561)에 맞춰 다시 생성한 OSS 버전 스냅샷뿐임.

### 추가

- **보안: Trivy DB 카드에 미러링된 모든 데이터 소스 표시 (narwhal#570)**: 상태 API, 카드 및 복사 가능한
  에어갭 갱신 명령이 소비자, 태그, 소스별 SLO가 정의된 단일 소스 목록(`portal/src/lib/trivy-db-sources.ts`)을
  기반으로 동작함. 사용 기한 SLO가 없는 소스(업스트림에서 2025-10-09에 동결된 `trivy-checks:1` 등)는
  "오래됨(stale)" 대신 "고정(pinned)"으로 표시함.

### 수정

- **거버넌스: DORA 리드타임이 0시간으로 반올림됨 (narwhal#566)**: 1.1.6에서 Git 기반 앱의 리드타임이 0.1시간
  단위로 반올림되어 항상 "0시간"으로 표시되었음. API가 하위 호환성을 유지하는 `leadTimeHours` 외에
  `leadTimeMinutes`를 함께 반환하고, 요약 카드와 앱별 표에서 분 단위 정밀도(`<1분`, `N분`, `N시간 M분`)로
  표시하도록 포맷터를 적용함. 실제 0분은 null(Helm 기반 앱의 "N/A")과 구분하여 표시함.

### 변경

- **패키징: Pretendard OFL 라이선스를 포털 이미지에 포함 (narwhal#572)**: SIL Open Font License 1.1 재배포
  조건을 충족하기 위해 컨테이너 이미지가 번들된 Pretendard 폰트 파일과 함께 `src/app/fonts/OFL.txt`를
  `/app/OFL-Pretendard.txt`로 복사하며, 폰트 출처를 `NOTICE`에 기록함.
- `@opentelemetry/semantic-conventions`를 1.43.0에서 1.44.0으로 올림 (narwhal#538).

## [1.1.6] - 2026-11-05

기능이 더해진 패치 릴리스. 설정·보안 화면에 OSS 업데이트 탭, Trivy DB 카드, Kyverno 정책 설명이
추가되고, 1.1.5에는 없던 여러 수정이 클러스터에 반영됨. `portal/v1.1.5` 이후의 모든 변경을 다룸.

### 추가

- **설정: OSS 업데이트 탭 (narwhal#552)**: 구성요소별 선언 버전(`VERSIONS.md`를 커밋한 스냅샷), 실행
  버전(Argo CD `targetRevision`과 Trivy가 이미 보고하는 이미지 태그·CVE), 업스트림 최신 버전을 보여
  줌. 게시 7일 미만 버전은 쿨링 중으로 표시하고 요청할 수 없음(409). 요청 버튼은
  `narwhal-version-upgrade` 체크리스트가 담긴 업그레이드 이슈를 만들며, 포털은 클러스터를 직접
  바꾸지 않음. 업스트림 조회는 공개 GitHub 릴리스이며 `OSS_UPDATES_UPSTREAM=true`일 때만 켜지고 6시간
  (실패 시 10분) 캐시하며, 꺼져 있거나 실패하면 "알 수 없음"으로 표시함.
- **보안: Trivy DB 상태 카드 (narwhal#554)**: cluster-admin 전용 읽기 화면. Harbor `trivy-db`
  프로젝트의 trivy-db, trivy-java-db, trivy-checks에 대해 태그, 경과 시간, 7일 SLO 기준
  최신/오래됨/없음 상태를 보여주고, 스캐너 상태(리포트 수, 최신 리포트 시각, 최근
  `BackoffLimitExceeded` 이벤트)도 보여줌. 오래됐거나 없으면 복사 가능한 에어갭 갱신 명령을 안내함.
  Harbor는 익명으로 읽으며 선택 환경변수 `HARBOR_URL`의 기본값은
  `http://harbor-core.devtools.svc.cluster.local`임. `GET /api/security/trivy-db`가 이를 제공함.
- **설정: Kyverno 정책 설명과 상세 패널 (narwhal#547)**: 범례가 Enforce(admission 시 차단)와
  Audit(허용하되 PolicyReport에 기록)를 설명함. 동작은 이제 규칙별 `validate.failureAction`
  (Kyverno 1.13+)에서 가져오며 규칙끼리 다르면 `Mixed`로 표시함. 정책 이름을 누르면 설명, 분류, 심각도,
  적용 범위, 동작, 백그라운드 설정, 규칙별 상세가 담긴 패널이 열림. 정책 API에는 하위 호환 필드가
  추가됨.
- **로컬 개발 클러스터**: `make dev-cluster` / `pnpm dev:cluster`가 로컬 클러스터에서 실시간 편집
  포털 빌드를 차트로부터 생성해 실행함(narwhal#529). 개발 도구에 한정됨.

### 수정

- **비용: 서비스 분해가 비어 있음 (narwhal#559)**: `kube_pod_labels`의 `app.kubernetes.io/instance`로만
  묶었는데 kube-state-metrics가 그 지표를 내보내지 않아 모든 워크로드가 제외됐다. 이제 instance, name, app,
  k8s-app, 소유 워크로드, 파드 이름 순으로 귀속하고(대체 기준 행은 추정으로 표시), 남는 것은 보이는
  "(미분류)" 행에 모으며 행 합계가 클러스터 총액과 같다. 같은 PR의 kube-state-metrics 라벨 allowlist가 필요하다.
- **인증서: 갱신이 항상 실패함 (narwhal#549)**: 포털이 `spec.renewBefore: "1s"`를 패치했으나
  cert-manager 웹훅이 5분 미만을 거부했고, 포털 ServiceAccount는 인증서 `get`만 가능했음. 이제
  `cmctl renew`와 같이 `/status` 서브리소스로 `Issuing` 조건을 `True`(`ManuallyTriggered`)로
  설정하고 409면 한 번 재시도하며, spec은 쓰지 않음. `narwhal-portal` ClusterRole에는
  `certificates/status`의 `update`만 추가되며, 이는 GitOps 차트 변경이 반영되어야 함. 오류는
  상태와 경로만 로그에 남기고, Kubernetes 403/404/409/422는 일괄 500 대신 각각의 응답으로 매핑됨.
- **거버넌스: DORA 리드타임이 항상 "—"로 표시됨 (narwhal#556)**: 게이트웨이를 통한 Gitea API 호출이
  Keycloak 로그인으로 리다이렉트되어 커밋 시각을 읽지 못했음. 이제 좁은 APISIX 규칙
  `gitea-portal-api`가 `narwhal-gitops`의 커밋·contents·pulls 경로에 대한 GET/POST 중
  `token <40자리 hex>` Authorization 헤더가 있는 요청만 Gitea로 통과시킴. 같은 리다이렉트로 네임스페이스
  요청 PR 흐름도 깨져 있었음. Helm 차트 버전을 소스로 쓰는 앱은 "—" 대신 "N/A (Helm chart)"로 표시함.
  리다이렉트나 HTML 응답은 SSO 리다이렉트 가능성으로 한 번 로그에 남기며, 안내 문구는
  `gitea-portal-api` 규칙과 `GITEA_URL`을 확인하라고 안내하도록 고침(narwhal#557).
- **보안: Trivy 결과 일부만 반환 (narwhal#505, narwhal#514)**: 조회 중 429나 만료된 continue 토큰이
  리포트 조회를 조용히 끝내지 않음. 페이지당 최대 3회 재시도하며 `Retry-After`를 따르고, 이후에도
  실패하면 화면에 부분 데이터 안내를 띄우고 API는 `X-Partial-Data`를 설정하며 부분 결과는 캐시하지
  않음.
- **설정: 권한 표 고정 열 비침 (narwhal#546)**: 표를 가로로 스크롤할 때 그룹 이름, 헤더, 저장 열이
  불투명하게 유지됨.
- **보안: Trivy DB 표시 경로 (narwhal#550)**: 포털이 보여주는 Trivy DB 레지스트리가 존재하지 않는
  `/library/trivy-db` 대신 `trivy-operator.yaml`과 일치함.
- **한글 하드코딩 (narwhal#512, narwhal#513, narwhal#527)**: DORA 지표, 리소스 상세, KISA 점검표의
  번역되지 않은 UI 문자열 10개가 `ko`/`en` 메시지 키를 쓰도록 바뀜.

### 변경

- OpenTelemetry를 SDK 3.0으로 올림: `auto-instrumentations-node` 0.82.0, `sdk-node`와
  `exporter-trace-otlp-http` 0.300.0, `@opentelemetry/resources` 3.0.0(narwhal#487). `shadcn` 4.23.0
  (narwhal#540), 개발 도구 `@tanstack/react-query-devtools` 5.105.0, `eslint-config-next` 16.4.3,
  `vite` 8.3.5(narwhal#517). 쓰이지 않는 `hono`, `@hono/node-server` override를 제거함(narwhal#543).

## [1.1.5] - 2026-10-31

패치 릴리스. 쿨링 기간 때문에 보류했던 `body-parser` 권고(narwhal#470)를 해결하고,
narwhal#503에서 병합한 Portal 리더 수정을 배포함. `portal/v1.1.4` 이후의 모든 변경을 다룸.

### 수정

- **런타임 이벤트: 우선순위 필터가 아무것도 매칭하지 못함 (narwhal#503)**: falcosidekick은 Loki
  `priority` 라벨을 대문자로 시작하는 이름(`Critical`)으로 쓰는데, 리더는 소문자 값으로 조회해서
  우선순위 필터와 critical 알림 조회가 어떤 스트림도 찾지 못했음. 이제 두 표기를 모두 받고, Falco가
  Kubernetes 밖 프로세스에 내보내는 JSON `null` 필드는 없는 값으로 취급함.
- **Ubuntu 26.04에서 런타임 이벤트 탭이 숨겨짐 (narwhal#503)**: 노드 하나라도 26.04이면 탭 대신
  "Ubuntu 26.04에서 사용할 수 없음" 안내가 나왔음. Falco 0.45.1이 모든 프로바이더에서 활성화되므로
  탭을 항상 보여주고, 노드 OS 판별과 `security.runtimeEvents.unavailable2604` 문구를 제거함. KISA 통제
  메모는 더 이상 Falco가 비활성이라고 하지 않으며, 라이브 클러스터에 대한 주장은 하지 않음.

### 보안

- `body-parser`를 2.3.0에서 2.4.0으로 올려 GHSA-27r3-jxmh-p828을 해결함(narwhal#470,
  narwhal#505). Express 5.3.0의 기존 `^2.3.0` 범위가 허용하므로 override는 추가하지 않음.
  필수 의존성 `qs`도 `^6.16.1` 요구를 만족하도록 6.16.0에서 6.16.1로 올림. 두 버전 모두
  7일 lockfile cooling gate를 통과함.
- `systeminformation`을 5.33.15에서 5.33.16으로 올려 GHSA-3f7j-7jwc-fxfj(high,
  `@opentelemetry/instrumentation-host-metrics` 경유, 부모 범위 `^5.31.6`이 허용)를 해결함.
  5.33.16은 2026-10-19 게시로 cooling gate를 통과했고, 그 뒤의 5.33.17~5.33.19는 아직 통과하지
  못해 받지 않음. 다른 패키지 버전은 바뀌지 않음.

## [1.1.4] - 2026-10-28

패치 릴리스. 스캔한 이미지가 많은 클러스터에서도 보안 화면에 취약점 데이터가 다시 나오고,
`fast-uri`를 공개된 권고 이후 버전으로 올림(narwhal#470). `portal/v1.1.3` 이후의 모든 변경을 다룸.

### 수정

- **보안 화면에 취약점이 하나도 안 보임 (narwhal#501)**: Trivy 리더가 VulnerabilityReport 전체를
  `limit` 없이 한 번에 조회했음. Kakao에서는 리포트 109개가 10,761,256바이트로 클라이언트 응답 상한
  8 MiB를 넘었고, 화면은 빈 결과로 대체됨. 이제 요약·워크로드 표·이미지 화면 모두 한 번에 20개씩
  (최대 50페이지) 나눠 받고, 목록이 잘리면 경고를 남기고 받은 만큼은 표시함.

### 보안

- `ajv` 8.20.0 아래의 전이 의존성 `fast-uri`를 4.2.2에서 4.2.3으로 올림(GHSA-w74x-v6f9-j3xg,
  GHSA-wjr9-j795-jxcr, GHSA-xhq7-xmqj-769h, GHSA-333x-w4r6-6crp) (narwhal#492). 기존 `>=3.1.2`
  override 범위 안이라 lockfile의 다른 패키지는 바뀌지 않았고, `pnpm audit --prod`에서 `fast-uri`
  권고가 사라짐.

### 알려진 문제

- `body-parser`(GHSA-27r3-jxmh-p828, 2.4.0에서 수정)는 아직 올리지 않음. 수정판이 2026-10-29
  11:39Z 이후에 7일 lockfile cooling gate를 지남. 다음 패치에서 반영 (narwhal#470).

## [1.1.3] - 2026-10-27

패치 릴리스. 권한 관리 표가 각 역할이 실제로 접근하는 도구를 보여 줌. `portal/v1.1.2` 이후의 모든
변경을 다룸.

### 수정

- **설정 > 권한 관리 표가 비어 보임 (narwhal#479)**: 표가 그룹의 `allowed_tools` 속성만 보여
  줬는데, `/api/tools`는 `tools.ts`의 역할 기본값에 그 속성을 더해 권한을 줌. 속성이 있는 그룹이
  없는 realm에서는 모든 칸이 흐린 "꺼짐" 아이콘이었음. 이제 역할 기본값은 체크·잠금 상태로
  표시되고(여기서 끌 수 없음), 속성으로 더한 도구만 편집할 수 있음.

### 알려진 문제

- `fast-uri`와 `body-parser`는 아직 올리지 않음 (narwhal#470). `fast-uri` 수정판은 2026-10-26
  22:51Z에 7일 lockfile cooling gate를 지났지만 일부러 뺐음. 1.1.3은 권한 관리 수정만 담고, lockfile
  업그레이드는 따로 리뷰받는 변경으로 진행함. `body-parser`(GHSA-27r3-jxmh-p828)는 2026-10-29
  11:39Z 이후 gate를 지남. 둘 다 다음 패치에서 반영.

## [1.1.2] - 2026-10-27

패치 릴리스. 프로덕션 클러스터에서 클러스터 인프라 화면이 비던 문제를 고치고, `zod`와 `undici`를
공개된 권고 이후 버전으로 올림(narwhal#470). `portal/v1.1.1` 이후의 모든 변경을 다룸.

### 수정

- **아키텍처 > 클러스터 인프라가 노드·Pod·네임스페이스 0으로 표시됨 (narwhal#475)**:
  `/api/cluster`와 `/api/domain/clusters`가 in-cluster 토큰을 `K8S_SA_TOKEN` 환경변수에서만
  읽었는데, 프로덕션은 이 변수 없이 projected token 파일만 마운트함. 그래서 빈 bearer로 API
  서버를 호출해 `system:anonymous` 403을 받았고, 실패가 빈 목록으로 표시됨. 이제 in-cluster
  `K8S_API_SERVER` + `K8S_SA_TOKEN` 쌍은 다른 Kubernetes 라우트와 같이 projected token을 읽음.
  다른 조합은 계속 자기 환경변수만 읽으므로 이 파드의 토큰이 다른 API 서버로 가지 않음.

### 보안

- `shadcn`을 ^4.22.0으로 올려 `zod` 4.6.7(GHSA-mrhx-c7xc-m3w5)과 `undici` 7.30.1
  (GHSA-xjj6-f33q-929c, GHSA-4qv8-2p9j-2685, GHSA-f72v-6w45-q472) 반영 (narwhal#471).

### 변경

- `@opentelemetry/auto-instrumentations-node` 0.81.0 → 0.81.2 (narwhal#469).

### 알려진 문제

- `body-parser`(GHSA-27r3-jxmh-p828, 2.4.0에서 수정)와 `fast-uri`(GHSA-w74x-v6f9-j3xg,
  GHSA-wjr9-j795-jxcr, GHSA-xhq7-xmqj-769h, GHSA-333x-w4r6-6crp, 4.2.3에서 수정)는 아직 올리지
  않음. 수정판이 7일 lockfile cooling gate를 지나지 않았기 때문임(fast-uri는 2026-10-26 22:51Z,
  body-parser는 2026-10-29 11:39Z 이후). 다음 패치에서 반영 (narwhal#470).

## [1.1.1] - 2026-10-23

보안 패치 릴리스. Auth.js와 일부 전이 의존성을 공개된 권고 이후 버전으로 올리고(narwhal#459)
Next.js 16.4와 React 19.3.1 업데이트를 반영함. `portal/v1.1.0` 이후의 모든 변경을 다룸.

### 업그레이드 노트

- **롤아웃 중 진행 중이던 OAuth 로그인은 한 번 실패하므로 다시 시도해야 함 (narwhal#461)**:
  `@auth/core` 0.41.3은 state, nonce, PKCE 검사 쿠키를 이를 만든 provider에 묶고, 다른 provider용으로
  발급된 쿠키의 콜백은 거부함. 업그레이드 이전에 만든 쿠키에는 이 바인딩이 없으므로 이전 파드에서
  시작해 새 파드에서 끝나는 로그인은 실패하며, 다시 로그인하면 정상 동작함. 기존 세션은 영향을 받지 않음.

### 보안

- **치명적(critical) 권고를 해소하도록 Auth.js 업그레이드 (narwhal#461, narwhal#459 해결)**:
  `next-auth` 5.0.0-beta.30에서 5.0.0-beta.32로, `@auth/core` ^0.34.3에서 ^0.41.3으로
  (GHSA-8fpg-xm3f-6cx3, GHSA-7rqj-j65f-68wh, GHSA-xmf8-cvqr-rfgj). 새 회귀 테스트
  `src/lib/auth.fail-closed.test.ts`가 실제 next-auth를 실행하며, `AUTH_SECRET`이 없을 때 beta.30은
  `null` 대신 오류 객체를 반환해(`if (!session)` 게이트가 걸리지 않음) `/api/alerts`가 200을
  응답했고, beta.32는 `null`을 반환해 해당 라우트가 401을 응답함.
- **lockfile의 전이 의존성 갱신 (narwhal#461)**: `form-data` 4.0.6(GHSA-hmw2-7cc7-3qxx),
  `ws` 8.22.0(GHSA-96hv-2xvq-fx4p), `protobufjs` 8.8.1(GHSA-wcpc-wj8m-hjx6).
- **Next.js 16.4.2, React 및 React DOM 19.3.1 (narwhal#457)**: Next.js 16.4.1 보안 수정을 반영함.
  이 앱은 이미지 최적화기를 사용하지 않도록 비활성화되어 있음.

### 변경

- `lucide-react` 1.7.0에서 1.58.0으로(narwhal#463). `CheckCircle2` 아이콘의 체크 모양이 새로 그려짐.
- `shadcn` 4.19.0에서 4.21.4로(narwhal#353), `@base-ui/react` 1.8.0에서 1.9.0으로(narwhal#354).
  둘 다 런타임 `dependencies`임.
- 개발 도구만 해당하며 이미지에 포함되지 않음(narwhal#454): Playwright, Vitest, Vite,
  `@vitejs/plugin-react`, `@types/node`, `eslint-config-next`, TanStack Query devtools.
- `SECURITY.md`와 `SECURITY-ko.md`가 지원 대상 버전을 1.1.x로 표기함(narwhal#451).

### 알려진 문제

- `braces`(GHSA-vfj7-8cjw-p6xm)는 패치된 버전이 없음. shadcn CLI 경로(`shadcn > fast-glob > micromatch`)로만
  도달하며 그대로 둠(`docs/lessons-log.md` 참고).

## [1.1.0] - 2026-10-15

포털은 이제 `dasomel/narwhal` 모노레포의 `portal/` 아래에 있으며 릴리스 태그는 `portal/vX.Y.Z`임
(모노레포에서 만든 첫 릴리스이며, 1.0.17 이하 버전은 기존 `dasomel/narwhal-portal` 링크를 유지함).

프로덕션 보안 기준을 강화하고(인증된 Valkey TLS, 명시적 OpenBao 인증 모드, 호출 시점 의존성 설정 검사,
네임스페이스 범위 읽기) provider 장애가 조용히 정상으로 보이지 않도록 수정함. 쓰기 라우트는 이제
거절·자격 증명·결과 미상을 구분하며, ArgoCD나 Alertmanager를 읽을 수 없을 때 플랫폼 상태가 더 이상
정상으로 표시되지 않음. 1.0.18과 1.0.19 태그는 푸시되었으나 cosign 서명 단계 실패로 GitHub Release로
게시되지 않았으므로, 이 섹션은 1.0.17 이후의 모든 변경을 다룸.

### 업그레이드 노트

- **프로덕션은 이제 인증된 Valkey TLS를 요구함 (#205, 63603d6, 1.0.19 이후)**: 프로덕션에서
  `getValkey()` / `getLiveValkey()`(`src/lib/valkey.ts`)는 `VALKEY_URL=rediss://…`(TLS 스킴),
  `VALKEY_TLS=true`, `VALKEY_USERNAME`(전용 ACL 사용자, 문서에서는 `portal`), `VALKEY_PASSWORD`가
  모두 설정되지 않으면 예외를 던짐. `VALKEY_INSECURE_PRODUCTION`은 더 이상 지원되지 않으며, 값이
  `false`여도 정의만 되어 있으면 클라이언트 초기화를 거부함. `docs/security-clean-install.md` 6절 참고.
  실패는 지연 발생(프로세스 시작 시가 아니라 첫 Valkey 사용 시)임. `VALKEY_URL` 또는
  `VALKEY_PASSWORD`가 설정된 경우 `/api/health/ready`가 503(`Critical cache dependency unavailable`)을
  반환하므로 롤아웃은 Ready가 되지 못함(`AUTH_MOCK=true`가 아닌 경우). 두 변수가 모두 없으면 프로브가
  Valkey를 건너뛰고 200을 반환하며 캐시는 조용히 비활성화됨: 캐시 헬퍼가 보안 설정 오류를 잡음(`cacheGet`과
  `cacheGetWithMeta`는 null을 반환하고, `cacheSet`과 `cacheDel`은 아무 동작도 하지 않음).
  `getValkey()` / `getLiveValkey()`를 직접 호출하는 코드는 예외를 그대로 받으며, 라이브 이벤트
  영속화와 멱등성 claim은 이를 잡아 프로세스 로컬 인메모리 경로로 저하됨: 멱등성 claim이 레플리카 간에
  공유되지 않고(레플리카 사이의 중복 수집이 더 이상 걸러지지 않음), 라이브 이벤트는 영속화되지도 다른
  레플리카로 게시되지도 않으며, 둘 다 재시작 시 사라짐. **작성 시점의 narwhal GitOps 차트는 여전히
  `VALKEY_INSECURE_PRODUCTION=true`와 평문 `redis://` URL을 TLS·ACL이 없는 Valkey에 대해 주입하므로,
  narwhal이 Valkey TLS + ACL과 대응하는 바인딩을 제공하기 전까지 이 포털 버전은 해당 차트와 함께
  배포할 수 없음.** 1.0.19까지의 이미지는 이 변경 이전임.
- **프로덕션에서 OpenBao 정적 토큰 모드는 명시해야 함 (#237, 5319ada)**: 프로덕션에서
  `OPENBAO_TOKEN`을 자격 증명으로 사용하는 경우 `OPENBAO_AUTH_METHOD`는 정확히 `token`이어야 하며,
  그렇지 않으면 첫 OpenBao 요청이 `Static credentials require explicit OPENBAO_AUTH_METHOD=token in
  production` 예외를 던짐. 검사는 지연 방식(시작 시가 아니라 첫 OpenBao 토큰 요청 시)이며 인증 방식이
  `token`으로 결정될 때만 도달함. 즉 `OPENBAO_AUTH_METHOD`가 미설정이고 Kubernetes 서비스 어카운트 JWT가
  마운트되지 않은 경우임. Kubernetes 인증(`OPENBAO_AUTH_METHOD=kubernetes`, 또는 변수 미설정 + JWT
  마운트)을 쓰는 배포는 영향 없음. 프로덕션에서 비어 있지 않은 그 밖의 `OPENBAO_AUTH_METHOD` 값(예:
  오타)은 이제 `OPENBAO_AUTH_METHOD must be kubernetes or token` 예외를 던짐.
- **OpenBao 주소는 모든 요청에서 HTTPS여야 함 (#236, 513a71a)**: `OPENBAO_ADDR`는 프로세스당 한 번이
  아니라 매 외부 요청과 Kubernetes 로그인 전에 검증되며, 프로덕션에서 HTTPS가 아닌 주소는 매번 거부됨.
- **의존성 URL은 프로덕션에서 더 이상 localhost로 대체되지 않음 (1.0.17 이후)**: `ARGOCD_URL`,
  `ALERTMANAGER_URL`, `PROMETHEUS_URL`, `TEMPO_URL`, `LOKI_URL`, `APISIX_ADMIN_URL`, `OPENBAO_ADDR`,
  `GITEA_URL`, `KEYCLOAK_INTERNAL_URL`은 더 이상 localhost나 클러스터 내부 기본값으로 대체되지
  않음(752273f, 451bec8). `getDependencyUrl()`(`src/lib/config.ts`)은 첫 사용 시
  `Missing required production configuration: <NAME>` 예외를 던지며(시작 시가 아님),
  `/api/health/ready`는 누락된 값을 표시하지 않음(`validateRuntimeConfig`는 `missingOptional`로만
  나열하며, https가 아닌 `GITEA_URL`은 표시함).
  `SLO_CHAIN_START`도 이제 프로덕션의 federated logout에 필수이며 없으면 예외를 던짐(451bec8).
  `KEYCLOAK_ISSUER`와 `GITEA_URL`은 `https://`여야 하며(#110), `APISIX_API_KEY_READONLY`는 더 이상
  관리자용 `APISIX_API_KEY`로 대체되지 않음(#112).
- **Kubernetes 토큰 출처 (1.0.17 이후)**: 포털은 `K8S_SA_TOKEN` 대신 projected 단기 서비스 어카운트
  토큰을 읽음(경로 변경은 `K8S_SA_TOKEN_FILE`). `K8S_SA_TOKEN`은 개발 전용임. `K8S_TOKEN_AUDIENCE`를
  설정하면 클라이언트 측 `aud` 검사가 활성화되며, 프로덕션에서 미설정이면 경고를 기록함(eeb5ef6,
  1a27584, 1e35aac).
- **`/api/events/ingest`가 기존 이벤트 생산자에게 더 엄격해짐 (3344e78)**: `idempotency_key`와
  `source_event_id`가 모두 없는 요청은 400을 반환하고(v1.0.17 라우트에는 이 요구사항이 없었음),
  `X-Producer-Id`(또는 `X-Ingest-Producer`) 헤더가 본문 `source`와 다르면 403을 반환하며, 64 KiB
  (65,536바이트, `MAX_INGEST_BODY_SIZE_BYTES`)를 넘는 본문은 413을 반환함.
- **라이브 이벤트 스트림은 기본 거부임 (3c4c36a)**: 네임스페이스가 없는 이벤트는 `visibility: "cluster"`를
  선언한 경우에만 관리자가 아닌 사용자에게 표시되며, 그 외에는 숨겨짐. 제목/설명의 네임스페이스
  정규식 대체 경로는 제거됨. 생산자는 `resource.namespace` 또는 `visibility: "cluster"`를 설정해야 함. 뷰어와 게스트는
  여전히 `node` 이벤트와 설명에 "secret"이 포함된 이벤트도 볼 수 없음.
- **`/api/secrets`는 실패를 드러내고 키 이름을 반환하지 않음 (0c715f5)**: 메타데이터 읽기 실패 시 `[]`
  대신 502 `{error, degraded: true}`를 반환하며, 응답에 시크릿 키 이름이 더 이상 포함되지 않음.
  인벤토리는 이제 KV v2 `secret/metadata/<path>`만 읽고 `secret/data/<path>`는 읽지 않으므로, 이
  라우트에는 포털의 OpenBao 정책에 메타데이터 목록 조회와 읽기가 필요하고 데이터 읽기는 필요하지 않음.
- **`/api/cluster`는 guest를 거부함 (de1edc7)**: 이제 `cluster-admin`, `developer`, `viewer`가
  필요하며 그 밖의 역할에는 403을 반환함. 이전에는 세션만 있으면 됐음.
- **프로덕션에서 kubeconfig 다운로드에는 `K8S_API_SERVER`가 필요함 (506c279)**: 다운로드되는
  kubeconfig는 `getExternalK8sApiServer()`를 사용하며, 프로덕션에서 `K8S_API_SERVER`가 없으면 예외를
  던짐. `KUBERNETES_SERVICE_HOST`만으로는 부족함. 이는 외부에서 도달할 수 없는 클러스터 내부 주소이기
  때문임.
- **네임스페이스 가시성은 `narwhal.io/team` 라벨을 따름 (b094fb7)**: 소유권의 기준은 라벨이며,
  `config/role-filter.json`의 네임스페이스 패턴은 라벨이 없는 네임스페이스를 위한 마이그레이션 경로로
  계속 해석됨. `POST /api/namespaces`는 더 이상 네임스페이스를 직접 만들지 않고, GitOps 저장소에 테넌트
  매니페스트를 커밋하여 풀 리퀘스트를 엶(058426e).
- **API 소비자**: `/api/governance/audit`는 새 `/api/governance/events`의 deprecated 별칭임(#161).
  `/api/health/status`는 이제 `cluster-admin`이 필요하며(a286598), federated logout은 POST 전용임
  (ab69c4f). 카탈로그 롤백, silence 생성/삭제, sync 라우트는 새 상태 코드와 고정 오류 문구를 반환함
  (변경 항목 참고).
- **릴리스 파이프라인**: 태그 빌드는 cosign으로 이미지를 서명하며 `COSIGN_PRIVATE_KEY` /
  `COSIGN_PASSWORD` 저장소 시크릿이 없으면 실패함(3026d23, `docs/cosign-signing-setup.md`).
  GitHub Release는 게시가 성공한 뒤에만 생성됨(#120).

### 추가
- **모든 사용자를 위한 의존성 상태 집계**: `GET /api/health/summary`는 모든 인증된 역할에 `{state,
  observedAt}`만 반환하고 내비게이션 표시기를 구동함(#155). 관리자 전용 `/api/health/dependencies`는
  informer 소유자 상태와 라이브 파이프라인 카운터를 포함한 통합 의존성 계약을 제공함(#148, #158, #162).
- **`/api/governance/events`**: `{items, truncated, evidenceKind, freshness}`를 반환함. 기존
  audit 이름의 라우트는 배열 응답을 유지하면서 `X-Truncated`, `Deprecation`, `Link` 헤더를 추가함(#161).
- **풀 리퀘스트 기반 네임스페이스 요청**: `narwhal.io/team` 라벨이 붙은 Namespace, RoleBinding,
  ResourceQuota를 담은 GitOps PR로 네임스페이스를 요청함(058426e).
- **정규 이벤트 envelope와 라이브 스트림 복원력**: producer별 자격 증명, 속도 제한(429 +
  `Retry-After`), 페이로드 상한을 갖춘 멱등 `/api/events/ingest`(3344e78), 결정적 `Last-Event-ID`
  재생(#154), Valkey lease 기반 단일 소유 Kubernetes informer(#158).
- **Preflight 라우트**: `/api/dr/restore-preflight`(#215), `/api/storage/pvc-expansion-preflight`
  (#221, #222, #223), 고아 네임스페이스 패턴을 찾는 `/api/settings/role-mappings/preflight`(2d44836).
  DR과 PVC 판정은 호출자 입력이 아니라 서버가 관찰한 사실에서만 도출됨.
- **클러스터 레지스트리 기반**: `config/clusters.json`, `cluster_id` 스코프 차원, `/api/settings/clusters`
  관리자 CRUD(681f845), `/api/domain/clusters` 파일럿(e36a68d).
- **공통 외부 HTTP 클라이언트**: Kubernetes apiserver를 포함한 모든 provider 클라이언트에 타임아웃,
  제한된 재시도, 상관 ID를 적용함(#143, #149, #151, #152).
- **운영자 UX**: 재시도와 최신성 표시를 갖춘 공용 로딩/오류/빈 상태/부분/오래됨 `DataState`(#156,
  #159), 캐시 캡처 시각(#157), 취약점 DB 최신성(584b797), 내비게이션의 포털 버전·커밋 표시(#150),
  넘치는 내비게이션 항목을 위한 "More" 메뉴(#167).
- **사용자 생성 시 역할 그룹 지정**: `POST /api/settings/users`가 포털 역할 허용 목록으로 제한된 선택적
  `groups` 배열을 받음(#132).
- **공급망**: cosign 이미지 서명(3026d23), OSS 고지와 의존성 SBOM(2e3ffc5), 신규 의존성에 대한 7일
  lockfile 숙성 게이트(69a4be5).

### 변경
- **카탈로그 롤백이 결과를 분류함 (#245, b0c304e)**: ArgoCD의 4xx는 해당 상태와 `outcome: "rejected"`로
  반환됨. ArgoCD 토큰이 없거나 거부되면 503, 403은 403을 반환함. 타임아웃, 네트워크 오류, 5xx, 408,
  읽을 수 없는 2xx는 502와 `outcome: "unknown"`("재시도 전에 애플리케이션 상태를 확인")으로 반환됨.
  ArgoCD POST는 한 번만 전송되며 자동 재시도되지 않음. 2xx는 요청한 Application을 담고 있어야 함.
- **Silence 생성/삭제가 결과를 분류함 (#247, 486ac21)**: 존재하지 않는 silence 삭제는 404, 그 밖의
  4xx는 해당 상태와 `outcome: "rejected"`, 401은 503, 403은 403, 타임아웃·네트워크 오류·408·5xx·깨진
  2xx는 502와 `outcome: "unknown"`을 반환함. 생성된 `silenceID`는 `[A-Za-z0-9_-]{1,128}`에 맞을 때만
  수락되며 trim 없이 반환된 값 그대로 사용됨.
- **Silence DELETE 소유권 조회 (#244, 3b4d320)**: 명시적인 Alertmanager 404만 "없음"으로 취급함. 401은
  503, 403은 403, 그 밖의 실패나 깨진 조회 응답은 DELETE를 보내지 않고 502를 반환함.
- **ArgoCD 쓰기 전제 조건 (#243, 7f7dc1c)**: 애플리케이션 확인 중 provider 장애가 더 이상
  `Application not found`로 보고되지 않으며, 자격 증명 오류가 503 매핑에 도달함.
- **sync 라우트의 고정 오류 문구 (#246, 1b9984d)**: `argocd/sync`와 `catalog/[name]/sync`는 상류 원문
  오류 대신 `ArgoCD sync failed`(502)를 반환하고, `operation.failed` 이벤트 description도 고정
  문구임. 롤백 이벤트도 같은 규칙을 따름(#245).
- **`/api/status`는 ArgoCD 또는 Alertmanager를 읽을 수 없으면 `degraded`를 보고함 (#242, 2d38cbb)**:
  실패한 provider는 `unknown` 컴포넌트(요약 접미사 `status incomplete: … unreachable`)로 표시되며
  결과는 캐시되지 않음. 로컬 개발처럼 ArgoCD나 Alertmanager가 미구성이거나 접근 불가한 환경은 이제
  `healthy` 대신 `degraded`로 표시됨.
- **의존성 상태가 fail closed로 동작함**: 의존성 상태가 0건인 집계는 `ok`가 아니라 `unavailable`이며
  (#240), 캐시된 스냅샷은 형태 검증을 통과한 경우에만 신뢰함(#241).
- **Kubernetes 목록 계약 (#239, 70bc7ce)**: `items` 배열이 없는 200 응답은 오류이며, `limit` /
  `maxPages`는 양의 안전 정수여야 하고 아니면 요청 전에 거부됨. 클러스터 전체 인벤토리 목록은 상한이
  있고 `truncated`를 보고함(4c146b7).
- **외부 HTTP 본문과 취소**: 디코딩된 응답 본문이 8 MiB를 넘으면 호출자가 한도를 올리지 않은 이상
  `response-too-large` 오류로 실패함(#225). 재시도 백오프와 네이티브 `RequestInit` 취소는 호출자의
  abort를 따름(#228, #238).
- **라이브 이벤트**: Kubernetes watch 만료 후 복구는 상한이 있는 페이지네이션 스냅샷을 적용하고(#226),
  informer는 각 이벤트가 수락될 때까지 기다려 제출이 한 번에 하나만 진행됨(#229).
- **ArgoCD sync와 rollback이 수렴을 검증함**: 2xx는 수락만 의미하므로 라우트는 애플리케이션을 다시
  읽고 `operationState`가 수렴할 때까지 `pending: true`를 반환함(#121).
- **필수 CI 체크**: `Portal critical regression gate`는 항상 보고되는 필수 체크이며(#227), SHA에 묶인
  `independent-review` 커밋 상태가 머지를 막음(#213).
- **의존성**: Next.js 16.3.5와 React 19.3.0(#170), `@base-ui/react` 1.8.0(#212), `@grpc/grpc-js`
  1.14.5(#211), `upload-artifact`, `download-artifact`, `setup-node`, `harden-runner` GitHub Actions
  묶음 업데이트(#230, #233, #232, #231).
- **Kaniko 빌드 증거 (#169, 5df84c5)**: `kaniko-build.sh`가 빌드 성공 후 `build-evidence/<tag>.json`을
  기록하며, 이미지 digest 형식이 잘못되면 실패함.
- **타입이 있는 Kubernetes 자격 증명 오류 (#176, d34cc54)**: 토큰 갱신 후에도 401이 남거나 403이면
  `K8sCredentialError`가 발생함.

### 수정
- **읽기 범위 누락 해소**: `/api/cost`(2ba8fc5)와 상세·추세 라우트(#123), `/api/governance/resources`
  (#147), `/api/k8s/events`(#145), `/api/catalog`, `/api/events`, `/api/k8s/pods`,
  `/api/k8s/resource`(1e48371)가 캐시나 상류 읽기 이전에 호출자의 가시 네임스페이스로 필터링하며,
  캐시 키에 스코프 지문이 포함됨.
- **Silence 생성에 범위 적용**: 관리자가 아닌 호출자는 자신의 범위 안의 정확 일치 `namespace` matcher가
  필요하고, 모든 역할에서 전체 일치 정규식 matcher는 거부되며, 선택적 `Idempotency-Key`를 지원함
  (5ce9516).
- **ArgoCD 쓰기가 프로젝트뿐 아니라 대상 네임스페이스도 검사함** (d00eff1).
- **미상은 정상이 아님**: 스코어카드는 `unavailable` 증거와 `fail`을 구분하고(#118), DORA는 알 수 없는
  배포 결과와 `null` 변경 실패율을 거짓 0 대신 보고하며(#117), 비용은 가격 미구성 시 fail closed로
  동작하고(e2ad866), 부분적인 Keycloak 그룹 조회를 완전한 것처럼 표시하지 않음(#113).
- **만료된 목록 continue 토큰**: 상한이 있는 Kubernetes 목록은 410에서 한 번 재시작함(#141).
- **Kubeconfig 서버**: 다운로드한 kubeconfig는 클러스터 내부가 아닌 외부 API 서버 주소를 사용함
  (506c279).
- **이미지 빌드**: Kaniko 경로는 `latest` 대신 digest 파일과 함께 SHA 이름의 소스 태그를 푸시하고
  (a874ac7), 독립 실행형 이미지는 `@swc/helpers`를 포함하며 CI에서 smoke boot 됨(#164).
- **라이브 이벤트 장애 복구 (#183, 1b8f5ca)**: 장애 이전의 숫자형 `Last-Event-ID` 커서가 이제 프로세스
  로컬 링에서 재생되고, Valkey 장애 중에 이뤄진 멱등성 claim이 같은 프로세스 안에서 Valkey 복구 후에도 유지되며, 410 재조회는
  이미 가져온 페이지를 수집함(전체 백로그가 아니라 가장 최근 이벤트 하나만).

### 보안
- **프로덕션 인증된 Valkey TLS** (#205, 업그레이드 노트 참고).
- **로그아웃 강화**: federated logout은 POST 전용이며 CSRF 보호가 적용되고(ab69c4f), 검증할 수 없는
  요청은 fail closed로 처리하며(a6fc4ec), 리디렉션 호스트 허용 목록이 고정(anchor)되어
  `maliciouslocalhost`가 더 이상 통과하지 않음(25381e1).
- **자격 증명 처리**: ArgoCD와 Gitea 토큰은 호출마다 읽고 401에서 fail closed로 처리하며(#134),
  APISIX는 조용한 관리자 대체가 없고(#112), Keycloak 관리자 토큰 획득이 표준화됨(ea96a9a).
- **오류 문구가 상류 호스트나 본문을 노출하지 않음**: sync/rollback 응답과 `operation.failed` 이벤트
  스트림에서 제거됨(#245, #246).
- **권한 있는 노드 튜닝**: Job 실행 경계 강화(3a209f7), preflight dry-run(#105), 런타임에서의 정확한
  호출 승인(#90).
- **공급망**: 빌드 이미지를 digest로 고정하고 URL에 Gitea 비밀번호를 넣지 않으며(#109), 설치 시점
  작업의 CI 외부 통신을 차단하고(#106), `kubelogin`을 고정하고 체크섬을 검증함(#104).

### 알려진 문제
- **UI 롤백이 400을 반환함**: 카탈로그 UI(`service-actions.tsx`)는 `{historyId}`를 보내지만
  `POST /api/catalog/[name]/rollback`은 `{id}`를 요구함. 1.0.17 이전부터 있던 문제임.
- **롤백에 멱등성 없음**: 라우트가 `Idempotency-Key`를 점유하지 않으므로, `outcome: "unknown"` 응답
  뒤에 같은 키로 재시도하면 ArgoCD POST가 다시 전송됨.
- **Silence DELETE 소유권**은 팀 범위가 아니라 `createdBy`만 비교하며, 조회와 삭제 사이에 경쟁 구간이
  있음(Alertmanager는 같은 id의 `createdBy` 변경을 허용함).
- **`ArgoForbiddenError` 문구**가 403 본문에 ArgoCD 프로젝트 또는 네임스페이스를 포함함.
- **Groups / users PATCH**(`/api/settings/groups`, `/api/settings/users/[pk]`)는 변경을 다시 읽지 않고
  단순한 `{ok: true}`만 반환함.
- **viewer에게 클러스터 전체 뷰 노출**: `/api/governance/distribution`(인증된 모든 사용자)과
  `/api/service-graph`(viewer 이상)에는 스코프 필터가 없음.
- **클러스터 레지스트리는 기반 단계일 뿐임**: `/api/settings/clusters`는 `config/clusters.json`에
  저장하며, 해당 파일에 쓸 수 없으면 변경이 메모리에만 남아 재시작 시 사라짐. Kubernetes와 ArgoCD
  클라이언트는 아직 요청별로 클러스터를 해석하지 않음.
- **Kaniko 빌드 경로는 검증되지 않음 (a874ac7)**: Job 플레이스홀더 `__HARBOR_DESTINATION__`이
  `__HARBOR_DESTINATION_PREFIX__`로 바뀌었고(태그는 `HARBOR_TAG`로 덧붙임), 커밋은 실제 클러스터 내
  빌드와 푸시로 검증하지 않았다고 밝힘(미검증).
- **릴리스 노트 링크**: `release.yml`은 `CHANGELOG_ko.md`를 링크하지만 실제 파일명은
  `CHANGELOG-ko.md`임.

## [1.0.17] - 2026-08-09

플랫폼 도구 헬스 체크, 노드 역할 감지, 컴플라이언스 리포팅 지표 및 노드 인프라 감사 쿼리를 수정하고
버전 태그에 대한 자동화된 릴리스 노트 워크플로를 도입함.

### 추가
- **자동화된 GitHub Release 워크플로**: `v*` 태그 푸시 시 `CHANGELOG.md`에서 릴리스 노트를 추출하여
  게시하고, 버전 섹션이 누락되면 작업을 실패 처리하는 `.github/workflows/release.yml` 워크플로 추가.

### 수정
- **구성 가능한 플랫폼 도구 기본 도메인**: 인팟(in-pod) 헬스 체크의 NXDOMAIN 실패를 방지하고 커스텀
  클러스터 도메인을 지원하기 위해 `CLUSTER_BASE_DOMAIN`(및 `NEXT_PUBLIC_CLUSTER_BASE_DOMAIN`) 환경 변수 지원
  추가(기본값 `local.narwhal.internal`).
- **Prometheus 및 K8s 라벨 기반 노드 역할 도출**: Prometheus 쿼리에서 노드 라벨에 조인된 `kube_node_role`
  메트릭을 사용하고, K8s API 응답에서 `control-plane` 및 기존 `master` 라벨/테인트 키를 모두 인식하여 노드가
  'worker'로 잘못 표시되던 문제 수정.
- **컴플라이언스 프레임워크 통과율 스케일링**: 평균 프레임워크 통과율 비율(0-1)에 100을 곱한 뒤 반올림하도록
  수정하여 0.77과 같은 비율이 1%로 표시되던 오류 해결.
- **클러스터 범위 노드 인프라 감사 리포트 쿼리**: trivy-operator의 노드 보안 감사 발견 사항이 올바르게
  반영되도록 네임스페이스 범위의 `infraassessmentreports`와 함께 클러스터 범위의
  `clusterinfraassessmentreports`를 조회하여 병합.

## [1.0.16] - 2026-07-25

실시간 컴포넌트 상태 추적을 위한 종속성 인지 플랫폼 상태(Platform Status) 페이지를 도입하고
네이티브 멀티 아키텍처 빌드로 컨테이너 릴리스 워크플로를 최적화함.

### 추가
- **종속성 인지 플랫폼 상태 페이지**: 클러스터 컴포넌트 및 하위 인프라 종속성 전반의 실시간
  상태 지표를 표시하는 `/status` 뷰 추가.
- **디자인 시스템 토큰 계약**: 프론트엔드 스타일링 일관성을 위한 디자인 토큰 가이드라인 및 CI
  린트 규칙을 정의하는 `DESIGN.md` 도입.

### 변경
- **각 아키텍처가 네이티브 러너에서 빌드됨** — 단일 작업이 두 플랫폼을 모두 빌드하고 arm64
  단계가 QEMU 환경에서 `next build`를 실행했기 때문에 1.0.16 이미지가 게시되지 않았음: amd64는
  약 90초 만에 완료된 반면 arm64는 5분이 지난 후에도 계속 컴파일 중이었으며, 이전 실행은
  취소되기 전까지 2시간 38분에 달했음. 이제 아키텍처당 하나의 작업(`ubuntu-24.04-arm`, 공개
  리포지토리 무료)이 다이제스트별로 푸시하고 최종 작업이 이를 하나의 멀티 아키텍처 매니페스트로
  병합함. 어디에서도 QEMU를 사용하지 않음.

## [1.0.15] - 2026-07-13

*패키지 버전을 클러스터 GitOps 이미지 핀과 맞추기 위해 버전이 1.0.4에서 1.0.15로 건너뜀.*

Keycloak OIDC 세션 유지(keep-alive), 단일 실행(single-flight) 토큰 갱신 및 분할(chunked) 세션
쿠키 처리를 통해 인증 안정성을 향상시키고, 플랫폼 도구를 확장하며 보안 컴플라이언스 리포팅을
개선함.

### 추가
- **Kubernetes Dashboard 및 NFS Quota 도구 타일**: Kubernetes Dashboard 3.0 및 NFS Quota 관리를
  위한 제로클릭 게이트웨이 SSO 대시보드 타일 통합.
- **Keycloak SSO 세션 유지(keep-alive)**: 사용자 중단 없이 활성 OIDC 세션을 유지하기 위해 단일
  실행(single-flight) 요청 실행을 사용하는 백그라운드 토큰 갱신 구현.
- **상위 도메인 테마 동기화**: Keycloak 로그인 화면과 다크/라이트 테마 기본 설정을 동기화
  상태로 유지하기 위해 상위 도메인 전체에 `narwhal-theme` 쿠키 공유.
- **컴플라이언스의 위생 심각도 계층**: 조치가 필요한 위협과 별개로 마이너한 보안 위생 발견
  사항을 추적하기 위해 config-audit 요약에 `LOW` 심각도 계층 추가.

### 수정
- **분할 세션 쿠키로 인한 로그인 리다이렉트 루프**: 브라우저 헤더 크기 제한을 초과하는 분할
  세션 쿠키를 올바르게 재구성하도록 공유 서술어(`isSessionCookie`)를 통해 NextAuth 세션 쿠키
  처리 업데이트.
- **컴플라이언스 주요 지표 노이즈 감소**: 컴플라이언스 대시보드의 조치가 필요한 주요 지표에서
  내장/업스트림 RBAC 역할 및 시스템 네임스페이스 발견 사항을 필터링하여 제외.

## [1.0.4] - 2026-07-10

핵심 KISA 보안 컴플라이언스 통제 항목을 실시간 Kubernetes 리소스 검사로 전환하고 실시간 이벤트
스트림 분류를 강화함.

### 추가
- **실시간 KISA 보안 컴플라이언스 검사**: `KISA-CP-01`, `KISA-ETCD-01`, `KISA-POD-01`,
  `KISA-NET-01`에 대한 정적 컴플라이언스 규칙을 실시간 클러스터 검사로 전환하고 `KISA-RBAC-01`
  / `KISA-RBAC-02`에 대한 내장 인지 평가 구현.

### 변경
- **직접 Gitea 리포지토리 링크**: Gitea 플랫폼 도구 타일 링크가 `narwhal-gitops` 리포지토리로
  직접 이동하도록 업데이트.
- **Valkey TLS 우회 구성**: 비프로덕션 환경에서 엄격한 TLS 검증을 우회하기 위해
  `VALKEY_INSECURE_PRODUCTION` 환경 변수 지원 추가.

### 수정
- **실시간 이벤트 스트림 분류**: 스트리밍된 K8s 이벤트를 분류하여 UI 카테고리 필터링을 가능하게
  하고 심각한 뷰 아래에 경고 이벤트를 노출.

## [1.0.3] - 2026-07-09

실시간 스트리밍 게시/구독(pub/sub) 작업을 전용 Valkey 연결 풀로 분리함.

### 수정
- **실시간 스트리밍을 위한 전용 Valkey 클라이언트**: 일반 캐시 작업에서 구독자 블로킹을
  방지하기 위해 SSE(Server-Sent Events) 게시/구독(pub/sub) 채널 및 파이프라인 전용 Valkey
  클라이언트 인스턴스 생성.

## [1.0.2] - 2026-07-09

실시간 이벤트 스트림을 대시보드에 공급하기 위한 실시간 Kubernetes Events 인포머 백엔드를
구축함.

### 추가
- **Kubernetes Events 인포머** — `/live`에 이벤트 소스가 전혀 없었음: `live-k8s-informer.ts`는
  호출된 적이 없는 TODO 스터브였으며 `/api/events/ingest`로 아무것도 게시되지 않아 페이지가
  비어 있을 수밖에 없었음. 이제 클러스터 범위의 core/v1 Events watch(`resourceVersion` + 백오프
  재연결, 모든 `Warning` 이벤트 및 정선된 `Normal` 사유 세트)를 실행하고, 각 이벤트를
  `LiveEvent`로 매핑하여 Valkey pub/sub 채널로 게시하는 `pushEvent()`를 호출함. Node.js
  런타임의 `instrumentation.ts`에서 한 번 시작됨.

### 변경
- **릴리스 CI 빌드 트리거**: 중간 커밋에서 불필요한 태그 없는 이미지 빌드를 방지하기 위해 GHCR
  컨테이너 빌드 워크플로를 태그 푸시(`v*`)로 제한.

## [1.0.1] - 2026-07-09

실시간 SSE 스트림 연결을 안정화하고, 컴플라이언스 리포트 파싱을 개선하며, 알림 스코어카드
지표를 정리함.

### 추가
- **노드 검사를 위한 조치 항목 전용 토글**: 노드 상세 뷰에서 정상 상태의 CNI 및 컨트롤 플레인
  정보 패널을 숨기고 조치가 필요한 항목에 집중할 수 있는 필터 토글 추가.

### 수정
- **SSE 재연결 스톰**: 클라이언트 재연결 루프를 방지하기 위해 pub/sub 구독자 실패 중에도
  SSE(Server-Sent Events) 스트림을 유지.
- **Trivy 컴플라이언스 리포트 파싱**: `detailReport.results`를 읽고 통제 항목별 통과/실패
  상태를 정확하게 평가하도록 리포트 파싱 로직 업데이트.
- **거버넌스 스코어카드 노이즈**: 거버넌스 스코어카드 지표 집계에서 Prometheus의 합성 메타
  알림인 `Watchdog` 및 `InfoInhibitor` 제외.

## [1.0.0] - 2026-07-07

Next.js 16 및 React 19로 구축된 Kubernetes 내부 개발자 플랫폼(IDP) 관리 대시보드인 Narwhal IDP
Portal의 첫 번째 공개 릴리스.

### 추가
- **핵심 대시보드 및 서비스 맵**:
  - 실시간 클러스터 이벤트 타임라인, 활동 피드 및 리소스 요약을 제공하는 라이브 대시보드.
  - Hubble 릴레이 L4/L7 eBPF 네트워크 흐름, 실시간 트래픽 비율, 네임스페이스 필터링, 노드 상세
    드로어 및 시각적 범례를 통합한 대화형 서비스 종속성 그래프.
  - 대화형 조치 필요 아코디언 필터, 시스템 감사 패널 및 용량 지표를 포함한 노드 검사 뷰.
- **애플리케이션 카탈로그 및 워크로드**:
  - `app.kubernetes.io/instance` 범위의 스트리밍 컨테이너 로그를 지원하는 애플리케이션 카탈로그
    및 파드 관리 뷰.
  - 팀 재정의 기능을 갖춘 역할 기본 애플리케이션 가시성 범위(`my-apps`).
- **보안 컴플라이언스 및 거버넌스**:
  - 정렬 가능한 테이블 및 Trivy 취약점 리포트 통합을 포함한 KISA 보안 통제 프레임워크
    체크리스트(`/compliance`).
  - 워크로드 분배 분석, 리소스 요청(requests)이 누락된 파드, RBAC 위험 분석 및 DORA 지표를
    제공하는 거버넌스 대시보드.
  - 온프레미스 실제 비용 기준 계산 방법론.
- **단일 로그인(SSO) 및 접근 제어**:
  - 자동 로그인 프록시 리다이렉트 및 상대 경로 `callbackUrl` 처리를 포함한 Keycloak OIDC 인증.
  - 보안 쿠키(`__Secure-`, `__Host-`)를 정리하면서 APISIX 게이트웨이(`/apisix/logout`)를 통해
    라우팅되는 RP 개시 연합 로그아웃(SLO 체인).
  - 탐색 및 플랫폼 도구 전반에서 `cluster-admin`, `developer`, `viewer`, `guest` 역할을
    지원하는 4계층 역할 기반 접근 제어(RBAC).
- **플랫폼 도구 연동**:
  - ArgoCD, Grafana, Harbor, Gitea, OpenBao, Velero UI 및 Headlamp를 위한 딥링크 및 제로클릭
    SSO 부트스트랩을 지원하는 플랫폼 도구 그리드.
- **국제화 및 디자인 시스템**:
  - 쿠키 기반 로캘 전환 및 한국어 타이포그래피를 위한 자체 호스팅 Pretendard 폰트를 갖춘 이중
    언어 i18n 지원(영어 및 한국어).
  - Next.js 16, React 19 및 Tailwind CSS로 구축된 현대적인 반응형 UI.
- **컨테이너 빌드 및 로컬 개발**:
  - GHCR에 게시되는 멀티 아키텍처 Docker 빌드를 지원하는 컨테이너화
    설정(`ghcr.io/dasomel/narwhal-portal:1.0.0`).
  - 오프라인 클린 설치를 위한 클러스터 내 Kaniko 빌드 Job
    매니페스트(`deploy/kaniko-build-job.yaml`).
  - 실시간 핫 모듈 교체(HMR) 및 컨테이너 파일 동기화를 위해 구성된 Skaffold 개발 프로필.

[Unreleased]: https://github.com/dasomel/narwhal/compare/portal/v1.2.2...HEAD
[1.2.2]: https://github.com/dasomel/narwhal/compare/portal/v1.2.1...portal/v1.2.2
[1.2.1]: https://github.com/dasomel/narwhal/compare/portal/v1.2.0...portal/v1.2.1
[1.2.0]: https://github.com/dasomel/narwhal/compare/portal/v1.1.43...portal/v1.2.0
[1.1.43]: https://github.com/dasomel/narwhal/compare/portal/v1.1.42...portal/v1.1.43
[1.1.42]: https://github.com/dasomel/narwhal/compare/portal/v1.1.41...portal/v1.1.42
[1.1.41]: https://github.com/dasomel/narwhal/compare/portal/v1.1.40...portal/v1.1.41
[1.1.40]: https://github.com/dasomel/narwhal/compare/portal/v1.1.39...portal/v1.1.40
[1.1.39]: https://github.com/dasomel/narwhal/compare/portal/v1.1.38...portal/v1.1.39
[1.1.38]: https://github.com/dasomel/narwhal/compare/portal/v1.1.37...portal/v1.1.38
[1.1.37]: https://github.com/dasomel/narwhal/compare/portal/v1.1.36...portal/v1.1.37
[1.1.36]: https://github.com/dasomel/narwhal/compare/portal/v1.1.35...portal/v1.1.36
[1.1.35]: https://github.com/dasomel/narwhal/compare/portal/v1.1.34...portal/v1.1.35
[1.1.34]: https://github.com/dasomel/narwhal/compare/portal/v1.1.33...portal/v1.1.34
[1.1.33]: https://github.com/dasomel/narwhal/compare/portal/v1.1.32...portal/v1.1.33
[1.1.32]: https://github.com/dasomel/narwhal/compare/portal/v1.1.31...portal/v1.1.32
[1.1.31]: https://github.com/dasomel/narwhal/compare/portal/v1.1.30...portal/v1.1.31
[1.1.30]: https://github.com/dasomel/narwhal/compare/portal/v1.1.29...portal/v1.1.30
[1.1.29]: https://github.com/dasomel/narwhal/compare/portal/v1.1.28...portal/v1.1.29
[1.1.28]: https://github.com/dasomel/narwhal/compare/portal/v1.1.27...portal/v1.1.28
[1.1.27]: https://github.com/dasomel/narwhal/compare/portal/v1.1.26...portal/v1.1.27
[1.1.26]: https://github.com/dasomel/narwhal/compare/portal/v1.1.25...portal/v1.1.26
[1.1.25]: https://github.com/dasomel/narwhal/compare/portal/v1.1.24...portal/v1.1.25
[1.1.24]: https://github.com/dasomel/narwhal/compare/portal/v1.1.23...portal/v1.1.24
[1.1.23]: https://github.com/dasomel/narwhal/compare/portal/v1.1.22...portal/v1.1.23
[1.1.22]: https://github.com/dasomel/narwhal/compare/portal/v1.1.21...portal/v1.1.22
[1.1.21]: https://github.com/dasomel/narwhal/compare/portal/v1.1.20...portal/v1.1.21
[1.1.20]: https://github.com/dasomel/narwhal/compare/portal/v1.1.19...portal/v1.1.20
[1.1.19]: https://github.com/dasomel/narwhal/compare/portal/v1.1.18...portal/v1.1.19
[1.1.18]: https://github.com/dasomel/narwhal/compare/portal/v1.1.17...portal/v1.1.18
[1.1.17]: https://github.com/dasomel/narwhal/compare/portal/v1.1.16...portal/v1.1.17
[1.1.16]: https://github.com/dasomel/narwhal/compare/portal/v1.1.15...portal/v1.1.16
[1.1.15]: https://github.com/dasomel/narwhal/compare/portal/v1.1.14...portal/v1.1.15
[1.1.14]: https://github.com/dasomel/narwhal/compare/portal/v1.1.13...portal/v1.1.14
[1.1.13]: https://github.com/dasomel/narwhal/compare/portal/v1.1.12...portal/v1.1.13
[1.1.12]: https://github.com/dasomel/narwhal/compare/portal/v1.1.11...portal/v1.1.12
[1.1.11]: https://github.com/dasomel/narwhal/compare/portal/v1.1.10...portal/v1.1.11
[1.1.10]: https://github.com/dasomel/narwhal/compare/portal/v1.1.9...portal/v1.1.10
[1.1.9]: https://github.com/dasomel/narwhal/compare/portal/v1.1.8...portal/v1.1.9
[1.1.8]: https://github.com/dasomel/narwhal/compare/portal/v1.1.7...portal/v1.1.8
[1.1.7]: https://github.com/dasomel/narwhal/compare/portal/v1.1.6...portal/v1.1.7
[1.1.6]: https://github.com/dasomel/narwhal/compare/portal/v1.1.5...portal/v1.1.6
[1.1.5]: https://github.com/dasomel/narwhal/compare/portal/v1.1.4...portal/v1.1.5
[1.1.4]: https://github.com/dasomel/narwhal/compare/portal/v1.1.3...portal/v1.1.4
[1.1.3]: https://github.com/dasomel/narwhal/compare/portal/v1.1.2...portal/v1.1.3
[1.1.2]: https://github.com/dasomel/narwhal/compare/portal/v1.1.1...portal/v1.1.2
[1.1.1]: https://github.com/dasomel/narwhal/compare/portal/v1.1.0...portal/v1.1.1
[1.1.0]: https://github.com/dasomel/narwhal/releases/tag/portal/v1.1.0
[1.0.17]: https://github.com/dasomel/narwhal-portal/compare/v1.0.16...v1.0.17
[1.0.16]: https://github.com/dasomel/narwhal-portal/compare/v1.0.15...v1.0.16
[1.0.15]: https://github.com/dasomel/narwhal-portal/compare/v1.0.4...v1.0.15
[1.0.4]: https://github.com/dasomel/narwhal-portal/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/dasomel/narwhal-portal/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/dasomel/narwhal-portal/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/dasomel/narwhal-portal/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/dasomel/narwhal-portal/releases/tag/v1.0.0
