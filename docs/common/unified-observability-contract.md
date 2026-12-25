# Unified Observability Contract

- 상태: 설계 계약 초안
- 범위: Narwhal에 배포된 metrics/logs/traces의 현재 구성과 서비스·워크로드 SLO, 상관 키, 보존 및 비용 귀속의 목표 계약
- 근거 구현: `gitops/charts/narwhal-apps/templates/{prometheus-stack,loki,tempo,k8s-monitoring}.yaml`, `gitops/resources/{grafana-datasources,prometheus-alerts}.yaml`
- 경계: 현재 설정은 **현재 구현**으로, 새 필드·경로·동작은 **PROPOSED**로 표시한다. 미구현 상태를 acceptance 완료로 간주하지 않는다.

## 현재 신호 인벤토리

| Signal | 확인된 배포 구성 | 보존 및 한계 |
|---|---|---|
| Metrics | `prometheus-stack.yaml`의 `kube-prometheus-stack`은 `monitoring`에 배포되고 Prometheus `retention: 7d`, 10Gi PVC를 사용한다. `enableRemoteWriteReceiver: true`이며 주석상 k6 결과를 remote-write로 받는다. | TSDB 보존은 7일이다. remote-write 수신 활성화는 OTLP 수신을 뜻하지 않는다. |
| Logs | `k8s-monitoring.yaml`의 `k8s-monitoring` chart는 `podLogsViaLoki.enabled: true`로 `alloy-logs`를 사용하며 Loki push URL은 `http://loki:3100/loki/api/v1/push`다. `loki.yaml`은 Loki Monolithic 1 replica, SeaweedFS S3 `loki` bucket, TSDB schema v13을 설정한다. | 저장은 S3이고 컴팩터 보존(`D-357-LOKI-RETENTION`, R458)이 켜져 있다: 전체 `retention_period` 720h(30일), `{job="kube-apiserver-audit"}`만 `retention_stream`으로 2160h(90일)이며 `delete_request_store`는 GitOps가 `s3`, 부트스트랩(파일시스템 10Gi PVC)이 `filesystem`이다. 30일은 저장소에 명시된 로그 보존 정책이 없어 고른 기본값이며 owner 결정 전까지의 값이다. 이전에는 아무것도 삭제되지 않았으므로 첫 동기화 때 컴팩터가 30일(감사는 90일)보다 오래된 청크를 `retention_delete_delay`(기본 2h) 뒤 삭제한다. 감사 용량 추정(측정값 아님): 후처리 후 노드당 15분 약 5000줄, 줄당 0.5-1KB는 원본 하루 240-480MB, Loki 압축 후 약 50-100MB/일이라 90일에 컨트롤 플레인 노드당 약 5-9GB다. SeaweedFS 볼륨 서버는 호스트 `/ssd/object_store`(`-max 0`, 쿼터 없음)에 쓰므로 상한은 호스트 SSD다. replication factor는 1이다. Loki는 테넌트로 나뉜다(`auth_enabled: true`, `D-1152-TENANTS`, R516): 감사 로그는 `audit`, 나머지는 모두 `fake`(테넌트 없이 쓰던 때의 이름이라 기존 플랫폼 로그가 그대로 읽힘)이고, 두 테넌트 모두 같은 보존 설정을 쓴다. 테넌트 없는 요청은 401이다. `deletion_mode: filter-only`(`D-1152-HIDE`)라 delete 요청은 줄을 조회에서 숨길 뿐 지우지 않는다. 전환 순서와 남는 위험은 `docs/runbooks/audit-log-tenant.md`. kube-apiserver 감사 로그는 같은 `alloy-logs`가 `{job="kube-apiserver-audit"}` 단일 스트림으로 Loki에 전송한다(`D-357-AUDIT-INGEST`, R457): 경로는 apiserver `--audit-log-path`, 마운트는 DaemonSet의 읽기 전용 `/var/log`, 라벨은 `job`, `filename`, 상수 `node`(컨트롤 플레인 노드명)와 클러스터 상수 external 라벨이며, 감사 정책은 Metadata 전용이고 최상위 `requestObject`/`responseObject` 키가 있는 줄(`audit_body`)과 JSON이 아닌 줄(`drop_malformed`)과, `verb = update`인 `leases` 줄 중 (네임스페이스, 사용자명) 쌍이 허용 목록과 정확히 일치하는 하트비트 작성자(`system:node:*`/kube-node-lease, kube-controller-manager·kube-scheduler·`system:apiserver`/kube-system, kube-system의 `csi-nfs-controller-sa`·`cilium-operator`(2026-12-06 #949 롤아웃 후 Loki 15분 측정에서 남은 567줄 전부), Kyverno 컨트롤러 4종·cnpg·kubelet-csr-approver·apisix-ingress-controller/platform-system, kube-system에 쓰는 cert-manager·cert-manager-cainjector, k8s-monitoring-alloy-operator, chaos-controller-manager, istiod, 그리고 `kubernetes-admin`의 `kube-system/plndr-cp-lock` 한 건)의 줄(`audit_lease_noise`)만 Loki 이전에 삭제한다. 서비스어카운트 와일드카드는 없다. 항상 기록: create/delete/patch, 사람(단, `admin.conf`로 `kube-system/plndr-cp-lock`을 `update`하면 kube-vip와 신원이 같아 삭제됨), 알 수 없는 서비스어카운트, 다른 네임스페이스의 허용 계정. 작성자 추가 방법: `k8s-monitoring.yaml`과 `08-2-monitoring.sh`의 audit `stage.drop` 정규식에 `<namespace>;system:serviceaccount:<ns>:<name>` 대안을 정확한 이름으로 한 줄 추가(두 블록 동일)하고 `check-audit-log-pipeline.py`의 `LEASE_WRITERS`에 같은 항목을 추가한 뒤 `--mutation-verify`를 실행한다. 알림(`D-357-AUDIT-ALERTS`, R458): Prometheus는 alloy-logs를 수집하지 않았으므로 k8s-monitoring `extraObjects`의 PodMonitor `alloy-logs`가 두 감사 컴포넌트 시리즈만 수집한다(실제 alloy-logs `/metrics`에서 확인한 `loki_process_dropped_lines_total{reason}`, `loki_source_file_read_lines_total`). `AuditLogBodyDropped`(warning)는 `reason="audit_body"` 증가(감사 정책이 Metadata보다 올라가 증거가 삭제됨), `AuditLogIngestStalled`(critical, 5분)는 15분간 감사 파일 읽기 0줄 또는 시리즈 부재다. `AuditLogIngestStalled`는 감사 파일에서 읽은 줄만 보며 Loki 수집 성공은 확인하지 않는다. `drop_malformed`에는 Alloy 카운터가 없어 JSON이 아닌 줄은 알림이 없다. apiserver가 기록한 이벤트를 Alloy가 읽지 못한 경우는 `AuditLogLinesLost`(warning), apiserver의 기록 실패는 `AuditLogWriteFailed`(critical), 유실 비교에 필요한 apiserver 메트릭 부재는 `AuditLogLossUnobservable`(warning)이 알린다(`D-1160-LOSS`, 아래 "감사 로그 경보 대응"; 단일 노드 kind 시험에서 측정, 실제 설치에서는 미검증). Loki가 거부한 감사 줄은 `AuditLogLineDiscarded`(warning)가 알린다(PodMonitor `loki`가 `loki_discarded_samples_total`만 수집, `D-1155-DISCARD-ALERT`). 131072바이트를 넘는 줄은 Loki 이전에 값을 잘라 `narwhalTruncated`로 표시한다(`D-1155-CUT`, 아래 "긴 감사 줄"). GitOps 컴팩터는 삭제 마커를 emptyDir 대신 버킷 `__markers__/`에 둔다(`D-357-LOKI-MARKERS`, 부트스트랩 PVC 릴리스는 영속 디스크라 불필요). 알려진 공백: alloy-logs 파드 재생성 중의 줄은 유실된다(emptyDir positions, `tail_from_end`). 열려 있음: `loki.write` push 실패 알림 없음, 다중 컨트롤 플레인에서 `absent()`는 모든 시리즈가 사라질 때만 발화하므로 노드별 부재는 알림이 없다. 롤아웃: 규칙과 PodMonitor는 다른 ArgoCD 앱이 동기화하므로 첫 수집 전까지 `absent()`로 `AuditLogIngestStalled`가 잠깐 발화할 수 있다(k8s-monitoring을 먼저 동기화하거나 짧은 알림을 예상). Loki 보존 변경 후 확인: 30일보다 오래된 데이터가 생기면 해당 범위에서 `{job="kube-apiserver-audit"}`를 조회해 감사 스트림만 남는지 본다. Alertmanager 수신자가 null이면(#610) 알림은 UI에만 보인다. |
| Traces | `tempo.yaml`은 Tempo 3.1.2(차트 3.2.2), SeaweedFS S3 `tempo` bucket을 설정하고 OTLP/HTTP(`4318`) 수신기를 비활성화(`http: null`)한다. `k8s-monitoring.yaml`은 `alloy-logs` DaemonSet `extraConfig`로 OTLP(`4317`/`4318`)를 받아 `memory_limiter`(`limit=256MiB`, `spike_limit=64MiB`) → `strip_client_k8s` → `k8sattributes`(노드 로컬 캐시·connection IP 전용)를 거쳐 Tempo(`4317`)로 전달하고, `prometheus-stack.yaml`은 Grafana OTLP address를 `k8s-monitoring-alloy-logs.monitoring.svc.cluster.local:4317`로 지정한다. `gitops/resources/network-policies.yaml`의 `tempo-ingress-policy`는 Tempo 수신(`4317`)을 `alloy-logs`로만, 조회/메트릭(`3200`)을 Grafana·Prometheus·`narwhal-portal`·Tempo로만 제한한다. | 설정상 trace retention은 확인되지 않았다. `service.namespace`는 수집기에서 삭제되므로 `service.namespace` 기준 조회·그룹핑은 동작하지 않는다. |
| Profiles | 해당 배포 manifest에서 profile backend/수집 구성을 찾지 못했다. | **PROPOSED:** profile 신호는 현 계약의 배포 범위 밖이며 별도 backend 채택 전 수집/보존을 약속하지 않는다. |

`grafana-datasources.yaml`은 Loki를 `http://loki:3100`(`uid: loki`, 테넌트 `fake`로 고정되어 감사 로그는 조회되지 않음), Tempo를 `http://tempo:3200`(`uid: tempo`) datasource로 등록한다. `docs/common/architecture.md`는 telemetry source에 Prometheus, Loki, Tempo, Hubble을 열거한다. datasource 존재만으로 로그↔trace correlation이나 incident UI가 동작한다고 추정하지 않는다. `gitops/resources/prometheus-alerts.yaml`의 `narwhal-alerts`는 PrometheusRule 기반 인프라/플랫폼 alert의 실제 예이며 SLO 정책은 아니다.

## 제안된 정규 telemetry 레코드

**PROPOSED:** 모든 signal은 다음 공통 resource identity를 제공한다. Kubernetes resource attribute와 log label / metric label / trace resource attribute에 동일 값을 사용한다.

| 필드 | 필수 | 정의 / 검증 |
|---|---:|---|
| `service.name` | 예 | 안정된 논리 서비스 이름. pod 이름이나 replica ID로 쓰지 않는다. |
| `service.namespace` | 예 | 서비스 도메인 구분자. Kubernetes namespace와 다를 수 있으며 혼용 금지. |
| `deployment.environment.name` | 예 | 운영 환경 ID. 허용 값은 배포 inventory가 소유한다. |
| `k8s.cluster.name` | 예 | 클러스터 ID. 현재 Alloy 설정의 `cluster.name: narwhal`과 일치시킨다. |
| `k8s.namespace.name` | 해당 시 | Kubernetes namespace. 플랫폼 수집기는 workload identity에서 채운다. |
| `k8s.workload.name` | 해당 시 | owning Deployment/StatefulSet/DaemonSet/Job 등. pod UID/name 대신 집계 가능한 상위 workload. |
| `service.version` | 권장 | 배포 버전 또는 immutable image digest의 안정적 표기. |

**PROPOSED cardinality 규칙:** `trace_id`, `span_id`, `request_id`, 사용자 ID, pod UID 및 임의 URL은 metric label로 금지한다. 이들은 trace/log event 또는 exemplar 연결에만 둔다. 누락/충돌 값을 임의의 `unknown` tenant로 합치지 않고 ingest 오류·drop 지표로 계량한다.

## 상관 ID 계약

**PROPOSED:** 세 종류 ID 의미를 분리한다. `trace_id`는 W3C Trace Context 16-byte ID의 lowercase hex 32자, `span_id`는 8-byte ID의 lowercase hex 16자다. `request_id`는 한 요청의 경계 ID이며 trace sampling/생성 정책과 별개다. 비밀·사용자 직접 식별 정보는 ID에 인코딩하지 않는다.

| 신호/경계 | 계약 |
|---|---|
| HTTP 진입·전파 | 유효한 `traceparent`가 있으면 검증 후 전파한다. malformed 값은 새 trace를 시작하고 오류 카운터/구조화 로그에 `invalid_trace_context`를 기록한다. `tracestate`는 크기/형식 제한을 적용하고 외부 신뢰 경계에서는 허용 목록 정책을 적용한다. |
| 애플리케이션 로그 | 구조화 필드 `trace_id`, `span_id`, `request_id`를 제공한다. 현재 Alloy의 pod log 수집 경로에 맞는 parser/label 구현은 **PROPOSED**다. 이 필드는 Loki index label이 아닌 event field로 둔다. |
| Trace | SDK/계측이 W3C context를 생성·전파한다. OTLP 수신 이후 Tempo에 보존한다. 현재 일반 workload OTLP 수신이 구성되었다는 근거는 없다. |
| Metrics | trace/request ID는 label이 아니다. 가능한 경우 exemplar에 trace ID를 붙이고, service/resource label은 정규 telemetry 필드를 쓴다. exemplar 지원/활성화는 **PROPOSED**다. |
| Platform alert / incident | alert fingerprint는 alert name 및 안정된 resource labels로 만든다. `trace_id`나 매 시각 바뀌는 값은 fingerprint에 넣지 않는다. incident record는 `alert_fingerprint`, `cluster`, `namespace`, `workload`, `service`, 시간 구간 및 선택적 trace/request ID를 연결한다. incident 화면/저장소는 **PROPOSED**다. |

알 수 없는 trace ID를 로그에 생성하거나 ID 형식 오류를 정상 correlation으로 처리하지 않는다. trace sampling으로 trace가 없을 수 있으므로 로그/metric의 ID 부재는 저장 실패와 구분한다. alert가 활성화되지 않거나 owner mapping이 없으면 incident 자동 생성 대신 correlation 상태를 `unmatched`로 표시한다.

## SLO 및 error budget 형식

**PROPOSED:** SLO는 서비스별 version-controlled 선언으로 정의한다. `docs/common/test-strategy.md`와 `gitops/resources/prometheus-alerts.yaml`은 테스트 계층 및 일반 alert를 설명하지만, 저장소에서 공통 SLI/SLO schema·목표값·error budget 정책은 확인하지 못했다. 아래 형식은 예시가 아닌 필수 계약 필드이며 실제 값은 서비스 owner가 승인해야 한다.

| 필드 | 형식 및 제약 |
|---|---|
| `apiVersion`, `kind` | `observability.narwhal.io/v1alpha1`, `ServiceSLO` (**PROPOSED 식별자**) |
| `metadata.name` | DNS label; 안정된 서비스별 이름 |
| `spec.owner` | 책임 team 또는 운영 그룹 ID; 빈 값이면 승인 불가 |
| `spec.target` | `cluster`, `namespace`, `service` 필수 식별 범위. `service`는 `service.name`과 일치 |
| `spec.indicator.type` | `availability` 또는 `latency` 중 하나. 지원되지 않는 유형은 reject |
| `spec.indicator.query` | 검토 가능한 PromQL 식. 분자·분모 또는 latency threshold/분위수와 제외 조건을 문서화 |
| `spec.objective` | `[0,1]` 사이 비율, 예: `0.999`; 숫자만으로 단위 혼동이 없도록 ratio로 고정 |
| `spec.window` | 고정 rolling 기간 (`7d`, `28d` 등); 승인된 정책에 없는 값은 reject |
| `spec.budgetPolicy` | 기간별 허용 실패량 계산 방식 및 burn-rate alert window/배수. 미정이면 계산/alert 생성 금지 |
| `spec.exclusions` | 계획 점검 등 제외 조건. 이유, 적용 기간, 승인자 필요; 무기한 wildcard 금지 |
| `spec.revision` | spec 변경 revision; 결과 및 alert annotation에서 확인 가능 |

가용성 SLI는 `good_events / eligible_events`, latency SLI는 `threshold 이내 eligible requests / eligible requests`로 정의한다. `eligible_events = 0`, 필수 데이터 소실, 쿼리 오류 또는 분모 불일치는 SLO `unknown`이며 성공으로 계산하지 않는다. `error_budget = eligible_events × (1 - objective)`는 고정 window 기준이다. 소수 event 처리/기간 경계 계산은 구현 시 PromQL recording rule 단위테스트로 고정한다. SLA는 계약상 외부 약속으로 SLO와 구분하고, 법무/서비스 owner 승인 없는 SLO를 SLA로 표시하지 않는다.

상태는 **PROPOSED** 다음 enum을 쓴다: `pending` (필드/owner 미승인), `active` (유효 쿼리 및 데이터 존재), `breached` (window 내 budget 초과), `exhausted` (남은 budget 0 이하), `unknown` (데이터·쿼리 신뢰 불가), `disabled` (owner가 승인된 기간 동안 비활성). `unknown`은 `active`로 오인하거나 budget 소진 판단을 숨기지 않는다.

## 변경 승인 게이트 (error budget, `#112` 첫 조각)

`portal/src/lib/domain/change-approval.ts`의 `evaluateChangeApproval(input, now, policy = DEFAULT_CHANGE_APPROVAL_POLICY)`은 SLO 계산(`slo.ts`)과 분리된 순수 거버넌스 결정 함수다. `evaluateSlo` 결과, multi-window burn rate, 서비스 tier(`critical`/`standard`/`low`), 변경 위험도(`low`/`medium`/`high`)를 받아 `allow`/`require-approval`/`freeze`와 `ruleId`, reasons, 결정적 evidence(sha256 digest, 정책 버전과 정책 digest, 입력 스냅샷, `correlationId` 통과)를 돌려준다. 시계를 읽지 않고(`now` 인자), 어떤 입력에도 throw하지 않는다(getter/Proxy 포함). 정책은 평가 대상(신뢰하지 않는) `input`의 필드가 아니라 별도 신뢰 인자이며 `input.policy`는 무시한다(`D-112-TRUSTED-POLICY`). 정책 인자도 검증하고(page급 window 1개 이상, 유한한 양의 임계, 예외 상한은 유한하고 0 초과 24시간 이하) 한 번만 읽어 고정 스냅샷으로 쓰므로 check와 use 사이에 값이 바뀔 수 없다. 모든 입력 필드는 own property만 정확히 한 번 읽는다. 잘못된 정책은 R1이다.

| 순서 | 조건 | 결정 |
|---|---|---|
| R1 | 입력 오류(알 수 없는 enum, NaN/음수 burn, 누락·중복·불일치 window, 일관되지 않은 `healthy` 주장, throw하는 getter/Proxy, 잘못된 정책/시계) | `require-approval` (`invalid-input`) |
| R2 | `breached` 또는 page급 burn | `freeze` |
| R3 | `no-data`, `stale`, `invalid` | `require-approval` (fail-closed) |
| R4 | `at-risk` 또는 ticket급 burn | critical tier + high risk면 `freeze`, 그 외 `require-approval` |
| R5 | `healthy`(attainment·burnRate 존재, 0 <= attainment <= 1, 0 <= 남은 예산 <= 1, burnRate + 남은 예산 = 1: `slo.ts:125-126` 항등식) | high risk `require-approval`, medium risk는 critical tier만 `require-approval`, low risk `allow` |

- 예외: `approvalId`, `actor`, `reason`, `expiresAt`(`now`보다 엄격히 뒤, 정책 상한 이내, 기본 24시간)가 유효하면 `freeze`를 `require-approval`로 **낮추기만** 한다. `allow`로 올리지 못하며, 만료·형식 오류·상한 초과 예외는 무시하고 evidence에 사유를 남긴다.
- burn 판정: 긴 창과 짧은 창이 **모두** 임계 이상(`>=`)일 때 발화한다. `>=`는 이 게이트의 보수적 선택이다. burn 1.0은 예산을 창 끝에서 정확히 소진하는 값이며, `slo.ts`는 `atRiskBudgetRemaining > 0`일 때만 이를 at-risk로 보고 그 burn은 multi-window가 아니라 전체 window 기준이라 여기서 상속되는 것이 없다. Workbook의 alert 식은 `>`이므로 경계값 하나는 더 엄격하다.
- 기본 정책 수치(출처: Google SRE Workbook "Alerting on SLOs" Table 5-8, 99.9% SLO 예시): 14.4x 1h/5m(page), 6x 6h/30m(page), 1x 3d/6h(ticket). 예산 초과 시 동결은 "Error Budget Policy"를 따른다. 이 수치가 다른 SLO 수준에 맞는지는 확인되지 않았으므로 정책 상수(`DEFAULT_CHANGE_APPROVAL_POLICY`, 버전 문자열 포함)로 두고 배포별로 검토한다.
- 한계(알려진 후속, 이번 조각 범위 밖): (a) `burnWindows`에는 관측 시각·신선도가 없어 오래된 burn 값도 그대로 쓰인다. (b) healthy + medium risk는 standard/low tier에서 R5c로 자동 `allow`된다. 이슈 본문은 low risk 자동 승인이므로 소유자 정책 결정이 필요하다. (c) 예외 상한은 남은 수명에만 적용되고(발급 시각 없음), 예외는 service/changeId/원장에 묶이지 않는다. (d) 어떤 route, UI, Prometheus 입력, 승인 원장(`approval-ledger.ts`)에도 아직 연결되지 않았다. ITSM/topology 연동, escalation, SLO hierarchy도 범위 밖이다. tier와 risk는 호출자가 주는 값이며 이 함수가 검증할 근거는 enum 소속뿐이다.
- 후속: 위 `ServiceSLO` 상태 enum(`pending`/`active`/`breached`/`exhausted`/`unknown`/`disabled`)은 코드의 `slo.ts` enum(`healthy`/`at-risk`/`breached`/`no-data`/`stale`/`invalid`)과 다르다. 이번 작업은 코드 enum을 기준으로 했고 문서 정합화는 후속으로 남긴다.

## 보존 계약

**현재 확인:** Prometheus 7일. Loki는 30일(감사 `{job="kube-apiserver-audit"}` 90일, `D-357-LOKI-RETENTION`). Tempo의 저장 backend는 SeaweedFS S3(`tempo`)이나 retention 기간은 GitOps values에서 확인되지 않는다. `docs/common/architecture.md`의 10Gi 관측 PVC 표는 기존 설명이며, 현 Loki/Tempo manifest는 S3를 설정한다. 이 문서는 해당 표를 현재 Loki/Tempo 보존 증거로 사용하지 않는다.

**PROPOSED:** 각 signal의 retention은 배포 values에서 명시적 유한 기간으로 선언되어야 하며, 설정 부재/0/무제한 값은 release 검토에서 실패로 취급한다. metrics 기본 7d는 현 설정을 유지하는 baseline이다. logs/traces/profile의 기간과 저장량 quota는 owner가 비용/규제 요건으로 결정하기 전까지 미정이며, 추정 기간을 구현 사실처럼 기재하지 않는다. deletion/compaction 지연, object versioning 및 backup으로 인한 물리 잔존 기간은 별도 기록하고 법적 보존/삭제 요구에 대해 검증한다.

## FinOps 귀속 및 사용량

**PROPOSED:** ingest usage record의 차원은 `cluster`, `signal` (`metrics|logs|traces|profiles`), `service.name`, `k8s.namespace.name`, `k8s.workload.name`, `deployment.environment.name`, `period_start`, `period_end`다. byte 기반 필수 측정값은 수신량과 저장 증가량을 분리하고, metrics는 samples 수와 series 수를 함께 기록한다. 비용은 실제 청구가 아니라 가격표/용량단가를 곱한 `estimate`로 표시하며 통화, 단가 revision, 계산 기간, 미분배분을 함께 보여야 한다.

비용 배분 순서: 직접 식별 가능한 namespace/workload ingest → 공유 플랫폼/collector overhead → 미할당 잔여분. 직접 계측이 불가능하면 비용을 임의 tenant에 나누지 않고 `unallocated`로 표시한다. 이 계약은 quota enforcement, chargeback 또는 tenant 격리를 새로 부여하지 않는다.

**PROPOSED attribution labels:** `narwhal.io/owner`, `narwhal.io/cost-center`, `narwhal.io/environment`는 resource metadata 계약 후보이며 현 Kubernetes label로 존재한다고 주장하지 않는다. 값은 GitOps 승인/소유 inventory에서 검증하고 사용자 자유 입력은 정규화/허용 목록 검사 없이 청구 키로 사용하지 않는다. cluster/namespace는 현재 Kubernetes 식별자를 그대로 귀속의 최소 단위로 사용한다. label 누락은 ingest를 중단시키지 않고 `unallocated` 금액/사용량을 높이며 데이터 품질 경고를 낸다.

## Collector, export 및 오류 기준

`prometheus-stack.yaml`의 remote-write receiver는 k6 remote-write 용도로 설명되어 있다. 이 설정은 OTLP gRPC/HTTP endpoint가 아니며 issue의 “OTel ingress 경로 정의” 수용 기준을 충족한다고 보지 않는다.

### OTLP 트레이스 신뢰 경계 및 잔여 위험 (`#691`, `#735`)

- **신뢰 경계 구현(`k8s-monitoring.yaml`, `tempo.yaml`, `08-2-monitoring.sh`, `network-policies.yaml`, `alloy-logs-ingress-policy.yaml`, `dev-namespace.yaml`):** `k8s-monitoring` 4.2.0~4.6.4의 `feature-application-observability`는 `receiver -> [memory_limiter ->] resourcedetection -> k8sattributes -> transform` 순서가 고정돼 `k8sattributes` 앞단에서 클라이언트 속성을 제거할 수 없으므로(`k8sattributes`는 기존 리소스 속성을 덮어쓰지 않고 보존함), `applicationObservability.enabled: false`로 두고 `collectors.alloy-logs.extraConfig`로 파이프라인을 명시한다: `otelcol.receiver.otlp` → `otelcol.processor.memory_limiter`(`check_interval=1s`, `limit=256MiB`, `spike_limit=64MiB` → soft limit `192MiB`, 512Mi 컨테이너 상한 내 로그 파이프라인용 `256MiB` 여유 확보) → `otelcol.processor.transform "strip_client_k8s"`(`error_mode=propagate`, `^k8s[.]` 및 `service.namespace` 삭제) → `otelcol.processor.k8sattributes`(`filter.node=sys.env("HOSTNAME")`, `pod_association` `from="connection"` 전용) → `tempo` destination. Tempo 직접 우회를 닫기 위해 `gitops/resources/network-policies.yaml`의 `tempo-ingress-policy`는 Tempo 수신(`4317`, HBONE `15008`)을 `monitoring/alloy-logs`로만, 조회/메트릭(`3200`, HBONE `15008`)을 `monitoring/grafana`, `monitoring/prometheus`, `devtools/narwhal-portal`, `monitoring/tempo`로만 허용하고 나머지(포트 `4318`, Jaeger `14250`/`14268`/`6831`/`6832`, Zipkin `9411`, legacy OTLP `55680`/`55681`)를 차단한다. `tempo.yaml`·`08-2-monitoring.sh`는 미사용 `tempo.receivers.otlp.protocols.http`를 비활성화(`null`)하고(`jaeger` 및 `9411`/`55680`/`55681`은 차트 `_ports.tpl` 제약으로 `NetworkPolicy`가 차단), `monitoring` waypoint 경유 시 소스 파드 IP가 waypoint IP로 가려지지 않도록 `tempo`와 `k8s-monitoring-alloy-logs` Service에 `istio.io/use-waypoint: "none"`을 설정한다(`monitoring/waypoint`는 `tempo-ingress-policy`·`alloy-logs-ingress-policy`에서 제외). 추가로 `#735`에서 `gitops/resources/alloy-logs-ingress-policy.yaml`의 `alloy-logs-ingress-policy`(`08-2-monitoring.sh`가 `k8s-monitoring` 설치 전에 선적용해 신규 설치 부트스트랩 노출 구간을 없애고, 이후 ArgoCD `alloy-logs-ingress-policy` Application이 인계함)가 `alloy-logs` 파드의 OTLP 수신을 `monitoring/grafana`(`4317`, HBONE `15008`)와 `narwhal.io/otlp-ingest: "true"` 라벨을 가진 옵트인 네임스페이스(`dev` 포함, 평문 `4317`/`4318` 전용)로만 제한하고, Prometheus 메트릭 스크랩(`12345`, HBONE `15008`)만 `monitoring/prometheus`에 허용한다(`kubelet` probe는 `allow-ambient-kubelet-probes` CCNP `169.254.7.127/32`, `config-reloader`는 동일 파드 loopback `localhost:12345`, `alloy-operator`는 Kubernetes API만 사용). `monitoring/grafana`와 `monitoring/prometheus` 규칙의 HBONE `15008`은 해당 두 플랫폼 피어에 `alloy-logs` 파드의 모든 포트를 여나, 신뢰 범위 내 허용이다.
- **네임스페이스 OTLP 옵트인 절차 및 ambient 제약(`#735`):** 기본 상태에서는 모든 비옵트인 네임스페이스(예: `chaos-testing`, `devtools`, `storage`, `database`, `iam`)와 `monitoring` 내 비허용 파드가 `alloy-logs:4317/4318`에 연결할 수 없다. 트레이스 전송이 필요한 네임스페이스는 `Namespace` 메타데이터 라벨에 `narwhal.io/otlp-ingest: "true"`를 부여한다(GitOps 테넌트 네임스페이스는 `gitops/resources/tenants/<team>/<namespace>.yaml` PR 또는 `gitops/resources/dev-namespace.yaml`, 비-GitOps 임시 네임스페이스는 `kubectl label namespace <ns> narwhal.io/otlp-ingest=true`). **중요 제약(측정 2026-11-19):** 옵트인 규칙은 HBONE `15008`을 열지 않으므로(열면 ambient 송신원이 터널 내부 `:12345` 메트릭 포트까지 도달함), 트레이스를 보내는 테넌트 네임스페이스는 현재 Istio ambient에 편입하지 말아야 한다(`istio.io/dataplane-mode: none`, `dev`는 이미 `none`이며 ambient 편입 네임스페이스에서는 Service `:4318` 호출이 HTTP 503으로 실패함). ambient 편입 테넌트 네임스페이스의 OTLP 수집 지원은 후속 작업이며, OTLP 포트(`4317`/`4318`)로 제한된 L4 `AuthorizationPolicy` 추가와 수집기 `k8sattributes`가 여전히 송신원 파드 IP를 보는지 검증이 필요하다.
- **`service.namespace` 삭제 및 Grafana/`internalTrafficPolicy: Local` 선택:** 클라이언트 `service.namespace`는 신뢰 경계 외부 입력이므로 `strip_client_k8s`에서 무조건 삭제한다(비용: TraceQL에서 `resource.service.namespace` 그룹핑·필터링 불가, 미연관 송신자는 포털 비관리자 화면에서 숨김/fail closed). `service.internalTrafficPolicy: Local`은 `from="connection"`과 노드 로컬 `k8sattributes` 캐시 일치를 위해 필수이며, 트레이드오프로 해당 노드의 `alloy-logs` 파드가 비정상이면 다른 노드로 우회하지 않는다. Grafana 자체 OTLP 트레이싱(`tracing.opentelemetry.otlp.address`)은 Tempo 수신 포트에 별도 예외를 열지 않고 단일 신뢰 수집 경로를 유지하기 위해 `k8s-monitoring-alloy-logs:4317` 경유를 유지한다(노드 `alloy-logs` 장애 시 Grafana 자체 트레이싱도 함께 중단되는 대가).
- **hostNetwork 송신자는 신뢰 경계 안쪽으로 본다(측정 2026-11-19):** Pod NetworkPolicy는 같은 노드의 hostNetwork 파드에서 오는 트래픽을 막지 못한다. 그래서 Kyverno `disallow-host-namespaces`(Enforce)가 hostNetwork를 허용하는 네임스페이스(`kube-system`, `istio-system`, `platform-system`, `devtools`, `security-system`, `chaos-testing`, `nfs-quota-agent`, `monitoring`의 node-exporter)는 플랫폼 소유로 간주한다. 테넌트 네임스페이스(`dev` 및 `narwhal.io/team` 라벨 네임스페이스)는 hostNetwork 파드를 만들 수 없다(`kubectl run --dry-run=server`로 `dev`에서 거부 확인). 예외 목록에 테넌트 네임스페이스를 추가하면 이 경계가 깨진다.
- **비인증 OTLP 수신기(`4317`/`4318`)의 한계 및 잔여 위험(`#735` 이후):** `alloy-logs-ingress-policy` 적용으로 미옵트인 네임스페이스의 일반 파드는 `alloy-logs:4317/4318`에 도달할 수 없다. **불가능한 공격:** (1) 클라이언트가 `k8s.namespace.name`, `service.namespace`, `k8s.pod.ip`, `k8s.pod.uid`를 조작해 타 네임스페이스 포털 화면에 트레이스를 주입하는 행위(수집기 경로·Tempo 직접 경로 모두 차단), (2) `narwhal.io/otlp-ingest: "true"` 라벨이 없는 네임스페이스의 일반(non-`hostNetwork`) 파드가 OTLP 요청을 보내는 행위. **여전히 가능한 위험:** (1) **옵트인된 네임스페이스**(`dev` 등 `narwhal.io/otlp-ingest: "true"` 네임스페이스) 내 파드 또는 `monitoring/grafana`는 여전히 인증 없이 `alloy-logs`로 대량 OTLP 요청을 보낼 수 있으며(`internalTrafficPolicy: Local`이라도 다른 노드 collector Pod IP로 직접 전송 가능), `memory_limiter`는 `1s` 주기로 프로세스 메모리를 검사할 뿐 OTLP 디코딩 이전 요청 버퍼 할당이나 동시 연결 수를 제한하지 못하므로 동일 `512Mi`/`500m` 프로세스를 공유하는 로그 전송(`podLogsViaLoki`)을 지연·포화시키거나 자기 네임스페이스 조회 한도(20건)를 소진할 수 있다. (2) 플랫폼 네임스페이스의 **`hostNetwork` 파드**는 Pod `NetworkPolicy`를 우회한다. **후속 선택지:** 트레이스 수집기를 로그용 `alloy-logs`와 분리된 별도 `Deployment`로 격리하거나 송신원별 rate limiting을 도입한다(본 변경에서는 미도입).

**PROPOSED ingest 경로:** 서비스 계측은 OTLP/gRPC 또는 OTLP/HTTP로 수집 계층에 전송하고, 수집 계층은 resource identity 검증·속성 정규화·quota/rate limit·batch/retry 후 signal별 backend로 내보낸다. 중앙 OpenTelemetry Collector 배포 및 DNS/service endpoint, 인증, TLS, network policy, queue/persistence 및 export protocol은 별도 설계·보안 검토 후 정한다. 현재 없는 host/port, endpoint, namespace, secret, environment variable 이름을 이 계약에서 만들지 않는다. Prometheus pull scrape, remote-write producer와 Loki/Tempo push 경로는 OTLP와 서로 다른 protocol로 취급한다.

**PROPOSED 실패 처리:** 잘못된 resource identity/trace context는 이유별 카운터 및 rate-limited diagnostic을 남긴다. 인증/TLS 오류는 fail closed이며 익명 tenant로 downgrade하지 않는다. backend unavailable은 bounded queue/retry 후 drop을 계량하고, backpressure가 producer에 전달 가능한 protocol에서는 retryable response를 반환한다. 허용량 초과는 차원별 quota/error telemetry를 남기며 일부 signal drop이 다른 signal의 성공으로 표시되지 않게 한다. credential이나 원문 payload를 로그로 출력하지 않는다.

Vendor-neutral export는 **PROPOSED** OpenTelemetry OTLP 표준 payload와 Prometheus/OpenMetrics 호환 metrics 경로로 제한된 개념 계약이다. 실제 외부 export API, endpoint, 인증 모델, 필터링, rate limit, format version 및 audit는 미정이며 public API가 있다고 이 문서는 주장하지 않는다.

## 현재 격차 및 수용 판정

| 이슈 수용 항목 | 저장소 근거 기준 판정 |
|---|---|
| OTLP ingress / Collector | 미구현 확인. Grafana→Tempo OTLP tracing address만 존재. **PROPOSED** |
| Prometheus/Loki/Tempo correlation ID | datasource만 확인; 공통 ID 전파/parser/exemplar 및 correlation 화면은 근거 없음. **PROPOSED** |
| 서비스·워크로드 SLI/SLO/error budget | 공통 모델·목표 없음. 일반 Prometheus alert와 혼동 금지. **PROPOSED** |
| alert-to-incident correlation UI | 확인되지 않음. **PROPOSED** |
| signal별 ingestion volume / retention cost | Prometheus 7d 외 retention 근거 없고 용량/비용 dashboard 확인 안 됨. **PROPOSED** |
| tenant/namespace 사용량 | `k8s.namespace.name`는 귀속 후보. per-namespace 수집량/비용 구현은 확인되지 않음. **PROPOSED** |
| vendor-neutral export/API | receiver 또는 Grafana datasource 설정은 외부 export/API를 의미하지 않음. **PROPOSED** |
| 기존 stack regression 없음 | 문서만으로 runtime 회귀 테스트를 증명할 수 없음. 구현/배포 시 기존 scrape, log push, Tempo query, retention 검증 필요. |

**ASSUMPTION:** `service.namespace` 및 `deployment.environment.name`은 OpenTelemetry resource attribute 이름을 적용할 수 있는 애플리케이션 계측 체계가 존재한다는 가정이다. 현재 repo에서 이를 채우는 공통 SDK/bootstrap을 확인하지 못했다. **ASSUMPTION:** namespace는 개발 tenant 귀속 최소 경계로 제안하지만, 현재 observability backend가 tenant 격리/namespace별 billing을 제공한다는 뜻은 아니다.

## 감사 정책과 기존 클러스터 적용

정책의 원본은 `scripts/cluster/02-init-cluster.sh`와 `scripts/cluster/02-join-control-plane.sh`의 `audit-policy.yaml` heredoc이다(두 사본은 동일해야 한다, R509). 첫 번째로 일치하는 규칙이 적용된다.

| 순서 | 대상 | 수준 |
|---|---|---|
| 1 | health, `/version`, `/metrics`, `/openapi*` URL | None |
| 2 | `pods/exec`, `pods/attach`, `pods/portforward`, `pods/proxy`, `services/proxy`, `nodes/proxy` (모든 verb, `D-AUDIT-STREAM`, #1147) | Metadata |
| 3 | `secrets`, `configmaps`, `serviceaccounts`, RBAC 리소스 | Metadata |
| 4 | 그 밖의 `get`/`list`/`watch` (`pods/log` 포함) | None |
| 5 | 나머지 전부 | Metadata |

- kubectl의 WebSocket `exec`/`attach`/`port-forward`는 `GET`(verb `get`), SPDY는 `POST`(verb `create`)다. 그래서 2번 규칙은 verb를 제한하지 않고 4번보다 앞에 있어야 한다.
- 세션 하나는 `ResponseStarted`(업그레이드 시점)와 `ResponseComplete`(종료 시점) 두 줄을 남긴다. 진행 중인 세션은 첫 줄로 보인다.
- **`requestURI`에는 명령 인자(`command=`)와 proxy 요청의 query string이 그대로 기록되며 개인정보가 들어 있을 수 있다.** 비밀번호와 토큰을 인자로 넘기지 말 것(stdin 또는 mode 600 파일). Grafana 데이터 소스로는 읽을 수 없고(#1152, R516) portal은 `cluster-admin`으로 제한한다. 보존은 Loki 90일, 노드에서는 30일·백업 10개·파일당 1000MB이다(아래 "감사 로그 파일 크기"; 기존 클러스터는 적용 전까지 100MB).
- 남아 있는 인자 전달 사례는 #1142에 있다. APISIX runbook 명령은 admin key를 stdin으로 넘긴다(#1149). 이전 명령을 실행했다면 `scripts/cluster/rotate-apisix-admin-key.sh`로 키를 교체한다. stdin/stdout 내용은 기록되지 않는다.
- 늘어나는 양(계산값, 측정 아님): Kubernetes Dashboard API가 30초마다 `services/proxy`로 metrics-scraper를 확인해 클러스터 전체 하루 약 5,760줄, portal의 kubelet 설정 조회(`nodes/proxy`, 캐시 60초)가 노드당 하루 최대 2,880줄을 더한다. proxy 요청 하나는 두 줄이다.
- kubelet의 10250 포트를 직접 호출하면 apiserver를 거치지 않아 기록되지 않는다.
- kubelet의 `exec` probe는 apiserver를 거치지 않아 기록되지 않는다.
- portal은 `requestURI` query에서 흔한 비밀 이름(`password`, `token`, `secret`, `Authorization` 등) 뒤의 값을 `[masked]`로 가려 보여 주고 `maskedFields`에 표시한다(#1156). 추정 방식이며 보장이 아니고, 호출자가 일부러 명령의 일부를 가리는 데 쓸 수도 있으므로 `maskedFields`가 있는 레코드는 Loki의 원본과 대조한다(Grafana에서는 보이지 않으므로 cluster-admin이 [port-forward](../runbooks/audit-log-tenant.md#check)로 테넌트 `audit`을 조회). Loki와 노드의 원본은 가리지 않으므로 인자로 넘긴 비밀은 교체해야 한다. 범위는 `portal/docs/governance-events-api.md`에 있다.
- portal은 2048자를 넘는 `requestURI`를 잘라서 보여 주고 `truncatedFields`에 표시한다(#1150). 명령의 뒷부분은 같은 방법으로 Loki의 테넌트 `audit`에서 확인한다. 131072바이트를 넘는 줄은 alloy-logs가 잘라 `narwhalTruncated`를 붙여 보내므로(#1155, 아래 "긴 감사 줄") 그 줄의 전체 내용은 노드의 `/var/log/kubernetes/audit/audit.log`에 있다.

### 기존 클러스터에 적용

새 설치와 새로 join하는 노드에는 자동 적용된다. 기존 control-plane 노드는 아래를 **한 번에 한 노드씩, 사람이 지켜보며** 실행한다. apiserver는 정책 파일을 시작할 때만 읽으므로 static Pod를 다시 만들어야 한다. control-plane이 1대면 재시작 동안 API가 끊긴다. 자동 롤아웃 스크립트는 일부러 두지 않았다.

**이 절차는 저장소의 정책을 고치지 않고 그대로 적용할 때만 쓴다.** 노드의 사전 확인은 파일의 SHA-256이 운영 호스트에서 추출한 저장소 원본과 같은지 본다(그 텍스트는 R509가 검사한다). `kind: Policy`만으로는 잘못된 `level`이나 `rules: []`가 통과하고, 적용하면 apiserver가 crash loop에 빠진다.

**중단 시간 측정(kind, Kubernetes 1.38.0):** control-plane 1대에서는 API가 적용 때 약 38초, 롤백 때 약 42초 응답하지 않았다. 2대에서는 로드 밸런서를 거친 약 195건 중 일부(4건, 6건)가 실패했다. kube-vip와 실제 노드에서는 시험하지 않았다. 아래 블록의 현재 사전 확인과 백업 조건은 stub으로만 실행했다.

```bash
# 운영 호스트, 저장소 루트 (정책을 수정하지 않은 checkout)
NEW=$(mktemp)
sed -n "/<<'AUDEOF'/,/^AUDEOF$/p" scripts/cluster/02-init-cluster.sh | sed '1d;$d' > "$NEW"
shasum -a 256 "$NEW" | cut -c1-64   # 노드의 SHA= 에 붙여 넣는다
scp "$NEW" <user>@<노드IP>:audit-policy.new
ssh <user>@<노드IP>
```

`diff`가 비어 있어도 정책이 적용 중이라는 뜻은 아니다. `02-init-cluster.sh`는 "already initialized" 종료보다 먼저 정책 파일을 쓰기 때문에 파일만 새것일 수 있다. apiserver 시작 시각(`kubectl -n kube-system get pod kube-apiserver-<노드> -o jsonpath='{.status.containerStatuses[0].state.running.startedAt}'`)이 파일 시각(`date -u -r <정책 파일>`)보다 뒤인지 보거나 3)의 marker 확인을 한다.

```bash
# 노드에서 root 셸을 연다. 이 블록만 따로 실행한다.
sudo -i
```

```bash
# 1) 사전 확인과 백업. 백업은 통과했을 때만, 이 변경에서 처음 한 번만 만든다
umask 077
NODE=<k8s 노드명>; IP=<노드IP>; NEW=/home/<user>/audit-policy.new
M=/etc/kubernetes/manifests/kube-apiserver.yaml
P=/etc/kubernetes/audit/audit-policy.yaml
K="kubectl --kubeconfig /etc/kubernetes/admin.conf --server=https://$IP:6443"
SHA=<운영 호스트가 출력한 SHA-256>
B=/var/lib/narwhal/audit-policy/$SHA   # 새 정책마다 고정된 이름: 다시 실행해도 첫 백업을 덮어쓰지 않는다
T=/etc/kubernetes/.narwhal-tmp   # manifests 밖, 같은 파일시스템
OK=; H=
[ "$(sha256sum "$NEW" | cut -c1-64)" = "$SHA" ] && yq -e '.kind == "Policy"' "$NEW" && grep -qF -- "--audit-policy-file=$P" "$M" && $K get --raw /readyz && OK=1
diff "$P" "$NEW"                 # 2번 규칙 추가 외의 차이가 있으면 중단
install -d -m 700 "$T"
if [ "$OK" = 1 ] && [ ! -e "$B" ]; then   # OK=1: 방금 /readyz 확인. 새 정책과 같은 파일은 정책 백업으로 남기지 않는다
  install -d -m 700 "$B.tmp" && cp -p "$M" "$B.tmp/" && { cmp -s "$P" "$NEW" || cp -p "$P" "$B.tmp/"; } && mv "$B.tmp" "$B"
fi
D='del(.metadata.annotations."narwhal.io/audit-policy-sha256")'   # 이 절차가 넣는 annotation은 빼고 비교
if [ ! -s "$B/kube-apiserver.yaml" ]; then
  OK=
elif cmp -s <(yq "$D" "$M") <(yq "$D" "$B/kube-apiserver.yaml"); then
  echo "rollback: B=$B"   # 이 줄을 적어 둔다
else
  OK=; echo "STOP: $B 백업 뒤에 manifest가 바뀌었다(업그레이드 등). 이 백업으로 롤백하면 옛 버전으로 돌아간다."
fi
```

```bash
# 2) 적용: 사전 확인이 통과했고 백업이 있을 때만 정책을 바꾸고 static Pod를 다시 만든다
if [ "$OK" = 1 ] && [ -s "$B/kube-apiserver.yaml" ] && { [ -s "$B/audit-policy.yaml" ] || cmp -s "$P" "$NEW"; }; then
  cp "$NEW" "$P" && H=$(sha256sum "$P" | cut -c1-64) \
    && H="$H" yq '.metadata.annotations."narwhal.io/audit-policy-sha256" = strenv(H)' "$M" > "$T/kube-apiserver.yaml" \
    && [ -s "$T/kube-apiserver.yaml" ] && mv "$T/kube-apiserver.yaml" "$M"
else
  echo "STOP: preflight or backup failed, nothing changed"
fi
```

```bash
# 3) 확인: 새 Pod(annotation 일치) + Ready, 그리고 이번에 만든 exec 이벤트
for i in $(seq 60); do
  [ -n "$H" ] && [ "$($K -n kube-system get pod "kube-apiserver-$NODE" -o jsonpath='{.metadata.annotations.narwhal\.io/audit-policy-sha256}' 2>/dev/null)" = "$H" ] \
    && $K get --raw /readyz >/dev/null 2>&1 && break
  sleep 5
done
$K -n kube-system get pod "kube-apiserver-$NODE" -o jsonpath='{.metadata.annotations}{"\n"}'
$K -n kube-system wait --for=condition=Ready "pod/kube-apiserver-$NODE" --timeout=120s
MARK=narwhal-audit-$(date +%s)-$RANDOM
$K -n kube-system exec "etcd-$NODE" -- etcdctl version "$MARK"
sleep 5
grep -F "command=$MARK" /var/log/kubernetes/audit/audit.log | grep -F '"verb":"get"'   # 두 stage
rm -f "$NEW"
```

annotation이 `$H`이고 Ready이며 마지막 `grep`에 줄이 보여야 다음 노드로 간다.

`STOP`이 백업 뒤의 manifest 변경 때문이면 `mv "$B" "$B.old-$(date -u +%Y%m%dT%H%M%SZ)"`로 이름을 바꾸고 1)부터 다시 한다. 옛 정책의 유일한 사본일 수 있으므로 지우지 않는다.

**롤백** (5분 안에 Ready가 안 되거나 위 확인이 실패하면). API 없이 새 SSH 세션에서도 실행할 수 있다. manifest를 백업 시점으로 되돌리므로 그 뒤에 manifest를 바꾼 내용도 함께 사라진다. 1)을 실행할 때 정책 파일이 이미 새것과 같았다면 정책 백업은 없고 manifest만 되돌린다. 이때는 새 정책이 그대로 쓰이며, 옛 정책은 저장소의 git 이력에서 가져온다.

```bash
sudo -i
```

```bash
B=/var/lib/narwhal/audit-policy/<SHA-256>   # 1)이 출력한 rollback: B= 값 (ls /var/lib/narwhal/audit-policy/)
IP=<노드IP>
M=/etc/kubernetes/manifests/kube-apiserver.yaml
P=/etc/kubernetes/audit/audit-policy.yaml
T=/etc/kubernetes/.narwhal-tmp
if [ -s "$B/kube-apiserver.yaml" ]; then
  [ -s "$B/audit-policy.yaml" ] || echo "주의: 정책 백업이 없어 새 정책이 그대로 남는다."
  { [ ! -s "$B/audit-policy.yaml" ] || cp -p "$B/audit-policy.yaml" "$P"; } && install -d -m 700 "$T" \
    && install -m 600 "$B/kube-apiserver.yaml" "$T/kube-apiserver.yaml" && mv "$T/kube-apiserver.yaml" "$M"
else
  echo "STOP: backup not found in $B"
fi
kubectl --kubeconfig /etc/kubernetes/admin.conf --server=https://$IP:6443 get --raw /readyz   # ok가 될 때까지 반복
# 계속 안 뜨면: tail /var/log/pods/kube-system_kube-apiserver-*/kube-apiserver/*.log
```

## 감사 로그 파일 크기 (`D-1160-AUDIT-SIZE`, R512)

apiserver는 `--audit-log-maxsize=1000`(MiB), `--audit-log-maxbackup=10`, `--audit-log-maxage=30`을 쓴다. 원본은 `scripts/cluster/02-init-cluster.sh`의 kubeadm `ClusterConfiguration`이고, join하는 control plane은 그 `kubeadm-config`를 물려받는다.

- **이유:** `alloy-logs`는 `audit.log`만 읽으므로 읽기 전에 로테이션된 파일은 Loki에 없다. 2026-12-24 kind 시험(단일 노드, 6MB 요청 200건을 2-3초에 전송, 각 2회): 100MB에서는 200줄 중 40줄만 읽었고 다른 계정의 이벤트 18건이 사라졌다. 1000MB(그 시험은 백업 5개)에서는 200줄을 모두 읽었다.
- **백업 10개를 유지하는 이유:** CIS 1.2.21(kube-bench, Trivy KCV0021)이 10 이상을 요구한다. Alloy는 백업을 읽지 않으므로 탐지에는 백업 수가 아니라 파일 크기가 효과가 있다. 그래서 총량은 `maxsize`로 정한다.
- **어느 크기의 폭주까지 안전한가:** Alloy가 따라잡기 전에 쓰인 양이 파일 하나(1000MiB, 약 1GB) 이하면 로테이션은 최대 한 번이므로, 시작 시점의 `audit.log`가 얼마나 차 있든 읽지 못하는 파일이 생기지 않는다(바이트 모델, 리뷰 계산). 그보다 크면 시작 크기와 Alloy 속도에 따라 파일 하나(이벤트 최대 1000MiB)가 통째로 빠질 수 있다. 시험 결과(2026-12-24, 단일 노드 kind, 1000/10):

| 폭주 | 시작 시 `audit.log` | 로테이션 | 읽은 줄 | 다른 계정 유실 | Alloy 메모리 최대(anon / page cache) |
|---|---|---|---|---|---|
| 200줄(약 1.2GB), 1회 | 2MB | 1 | 200/200 | 0 | 424MiB (210 / 211) |
| 200줄, 1회 | 872MB | 2 | 200/200 | 0 | 416MiB (202 / 211) |
| 400줄(약 2.4GB), 1회 | 78MB | 2 | 234/400 (166줄 유실) | 21 | 512MiB (182 / 328, 별도 시점의 anon 최대 210) |

872MB에서 시작한 200줄은 1GB를 넘고도 살았지만 한 번의 측정이며 보장이 아니다. 400줄 유실에서 `AuditLogLinesLost`는 pending까지만 갔다(앞선 폭주와 apiserver 재시작이 창 안에 있었다). 읽는 속도보다 빠른 쓰기가 계속되면 파일 크기와 무관하게 유실된다.

- **디스크 상한:** 디렉터리는 11개 x 1000MiB다. 상한까지 채운 시험의 최대치는 10982MB(`du -m`, 파일 11개)였고 Alloy가 연 채로 지워진 파일은 관측되지 않았다. 지우는 중이거나 열린 파일의 여지를 두어 절차는 13GiB로 잡는다(추론). 이전 값은 약 1.1GiB였다. 노드에 남는 기록도 그만큼 늘어난다. 요청을 보낼 수 있는 계정이 채우는 속도를 정하지만 상한은 넘지 않는다.
- **노드별 여유:** Vagrant 게스트 루트는 첫 부팅에 약 1TB로 늘어나는 sparse 디스크라 실제 한계는 호스트 SSD다(control plane당 약 11GiB가 늘고 vmdk는 줄지 않는다). Kakao 루트 볼륨 기본값 200GB에서는 약 6%다. `volume_size` 최소값 50GB에서는 약 4분의 1이고, `nfs_data_volume_size = 0`(기본)이면 master-1 루트가 PV까지 함께 담는다. kubelet 기본값은 85%부터 이미지를 지우고 여유가 10% 아래면 파드를 축출한다. 경보는 늦다(`NodeHighDiskUsage` 85%가 10분, `NodeDiskPressure` 5분). 시험의 폭주 속도(약 400MB/s)라면 늘어나는 약 10GiB가 30초 안팎에 찰 수 있다. 작은 루트에서는 먼저 여유 공간을 확인한다.
- **택하지 않은 값:** 100/10과 200/10은 시험의 폭주(약 1.2GB)보다 훨씬 작다. 500/10(약 5.5GiB)은 측정하지 않았고 같은 폭주에서 두 번 로테이션되므로 유실이 예상된다(추론). 2000/10(22GiB 이상)은 50GB 루트에 크다. 1000/5는 시험한 값이지만 CIS에 어긋난다. `--audit-log-compress`는 내용이 압축되지 않으면 상한을 줄이지 못하고 압축 중 파일이 더 쌓일 수 있다. `--audit-log-mode=batch`는 버퍼가 차면 이벤트를 버리므로 쓰지 않는다.
- **Alloy 메모리 limit(512Mi)은 바꾸지 않는다.** 위 시험에서 heap(anon)은 최대 약 210MiB였고 나머지는 page cache였다. page cache는 limit에서 회수되므로 400줄 폭주에서 `memory.events`의 `max`가 늘었지만 OOM kill은 없었다. 첫 시험의 200줄 폭주 두 번은 201MiB와 512MiB였다(cgroup `memory.current`, page cache 포함).

### 기존 클러스터에 적용 (감사 로그 크기)

새 설치에는 자동 적용된다. 기존 클러스터는 `kubeadm-config`를 먼저 바꾸고(그래야 `kubeadm upgrade`나 join이 옛 값을 다시 쓰지 않는다) control plane을 **한 번에 한 노드씩, 사람이 지켜보며** 바꾼다. static Pod가 다시 만들어지므로 control plane이 1대면 API가 끊긴다. 단일 노드 kind 시험에서 API는 적용 때 37.4초, 롤백 때 39.3초, 다시 적용 때 42.5초 응답하지 않았다. 그 시험 뒤에 `yq`·다른 control plane·디스크 확인과 `kubeadm-config` 롤백 블록을 바꿨고 바뀐 부분은 stub으로만 실행했다. 다중 control plane과 실제 노드에서는 실행하지 않았다. 모든 블록은 노드의 root 셸(`sudo -i`)에서 순서대로 실행한다. mikefarah `yq` v4가 필요하다(Narwhal 노드 설치에는 포함, kind 시험 노드에는 없어 따로 설치했다).

```bash
# audit-size disk) 0)보다 먼저 모든 control plane에서. 하나라도 STOP이면 0)을 실행하지 않는다
# (0) 뒤의 kubeadm upgrade나 join은 그 노드에 곧바로 1000을 쓴다)
command -v yq >/dev/null || echo "STOP: yq가 없다"
df -Pk /var/log/kubernetes/audit | awk 'NR==2 { ok = ($4 - 13*1024*1024 >= $2 * 0.15); printf "%s: 여유 %d GiB / %d GiB\n", ok ? "OK" : "STOP", $4/1048576, $2/1048576 }'
```

```bash
# audit-size 0) kubeadm-config: 클러스터에서 한 번, 아무 control plane에서
umask 077
K="kubectl --kubeconfig /etc/kubernetes/admin.conf"
C=$(mktemp)
if command -v yq >/dev/null && $K -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' > "$C" \
  && [ "$(yq '[.apiServer.extraArgs[] | select(.name == "audit-log-maxsize" or .name == "audit-log-maxbackup")] | length' "$C")" = 2 ]; then
  echo "이전 값:"; yq '.apiServer.extraArgs[] | select(.name == "audit-log-max*")' "$C"   # 롤백에 쓰므로 적어 둔다
  yq -i '(.apiServer.extraArgs[] | select(.name == "audit-log-maxsize") | .value) = "1000" | (.apiServer.extraArgs[] | select(.name == "audit-log-maxbackup") | .value) = "10"' "$C" \
    && $K -n kube-system patch cm kubeadm-config --type merge -p "$(C="$C" yq -n -o=json '.data.ClusterConfiguration = load_str(strenv(C))')"
else
  echo "STOP: yq가 없거나, ClusterConfiguration을 읽지 못했거나, audit-log 항목이 없다. 바꾼 것 없음"
fi
$K -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' | yq '.apiServer.extraArgs[] | select(.name == "audit-log-max*")'
rm -f "$C"
```

```bash
# audit-size 1) 사전 확인과 백업. 백업은 통과했을 때만, 처음 한 번만 만든다
umask 077
NODE=<k8s 노드명>; IP=<노드IP>
OTHERS="<다른 control plane IP를 공백으로 구분, 1대면 비움>"
M=/etc/kubernetes/manifests/kube-apiserver.yaml
T=/etc/kubernetes/.narwhal-tmp   # manifests 밖, 같은 파일시스템
B=/var/lib/narwhal/audit-log-size/1000x10
L=/var/log/kubernetes/audit
K="kubectl --kubeconfig /etc/kubernetes/admin.conf --server=https://$IP:6443"
D='del(.metadata.annotations."narwhal.io/audit-log-size") | del(.spec.containers[0].command[] | select(test("^--audit-log-max(size|backup)=")))'
OK=
# 최대 13GiB를 더 써도 15%가 남아야 한다 (NodeHighDiskUsage 85%)
df -Pk "$L" | awk 'NR==2 { ok = ($4 - 13*1024*1024 >= $2 * 0.15) } END { exit !ok }' \
  && command -v yq >/dev/null && [ "$(grep -cE -- '- --audit-log-max(size|backup)=' "$M")" = 2 ] && $K get --raw /readyz && OK=1
# 다른 control plane이 하나라도 준비되지 않았으면 이 노드를 재시작하지 않는다
for o in $OTHERS; do
  kubectl --kubeconfig /etc/kubernetes/admin.conf --server=https://$o:6443 get --raw /readyz || { OK=; echo "STOP: control plane $o 가 준비되지 않았다"; }
done
install -d -m 700 "$T" "$B"
if [ "$OK" = 1 ] && [ ! -e "$B/kube-apiserver.yaml" ]; then
  cp -p "$M" "$B/kube-apiserver.yaml.tmp" && mv "$B/kube-apiserver.yaml.tmp" "$B/kube-apiserver.yaml"
fi
if [ ! -s "$B/kube-apiserver.yaml" ]; then
  OK=
elif cmp -s <(yq "$D" "$M") <(yq "$D" "$B/kube-apiserver.yaml"); then
  echo "rollback: $B/kube-apiserver.yaml"
else
  OK=; echo "STOP: $B 백업 뒤에 manifest가 바뀌었다(업그레이드 등). 이 백업으로 롤백하면 옛 버전으로 돌아간다."
fi
```

```bash
# audit-size 2) 적용: 1)이 통과했을 때만
if [ "$OK" = 1 ]; then
  yq '(.spec.containers[0].command[] | select(test("^--audit-log-maxsize="))) = "--audit-log-maxsize=1000" | (.spec.containers[0].command[] | select(test("^--audit-log-maxbackup="))) = "--audit-log-maxbackup=10" | .metadata.annotations."narwhal.io/audit-log-size" = "1000x10"' "$M" > "$T/kube-apiserver.yaml" \
    && [ -s "$T/kube-apiserver.yaml" ] && mv "$T/kube-apiserver.yaml" "$M"
else
  echo "STOP: preflight or backup failed, nothing changed"
fi
```

```bash
# audit-size 3) 확인: 새 Pod(annotation 일치) + Ready + 실행 인자
for i in $(seq 60); do
  [ "$($K -n kube-system get pod "kube-apiserver-$NODE" -o jsonpath='{.metadata.annotations.narwhal\.io/audit-log-size}' 2>/dev/null)" = 1000x10 ] \
    && $K get --raw /readyz >/dev/null 2>&1 && break
  sleep 5
done
$K -n kube-system wait --for=condition=Ready "pod/kube-apiserver-$NODE" --timeout=120s
$K -n kube-system get pod "kube-apiserver-$NODE" -o jsonpath='{.spec.containers[0].command}' | tr ',' '\n' | grep audit-log-max
ls -l "$L"
```

세 인자가 `maxsize=1000`, `maxbackup=10`, `maxage=30`이고 Ready이면 다음 노드로 간다. `STOP`이 백업 뒤의 manifest 변경 때문이면 `$B/kube-apiserver.yaml`의 이름을 바꾸고 1)부터 다시 한다.

**롤백**(5분 안에 Ready가 안 되거나 확인이 실패하면). 먼저 노드의 manifest를 백업 시점으로 되돌린다. **백업 뒤에 manifest를 바꾼 내용(업그레이드, OIDC 플래그 등)도 함께 사라지므로** 늦은 롤백이면 백업과 현재 파일을 `diff`로 비교하고 `maxsize` 줄만 직접 고친다. 이미 만들어진 1000MB 백업 파일은 `maxbackup` 개수에서 밀려날 때까지 남는다.

```bash
# audit-size 롤백
M=/etc/kubernetes/manifests/kube-apiserver.yaml
T=/etc/kubernetes/.narwhal-tmp
B=/var/lib/narwhal/audit-log-size/1000x10
if [ -s "$B/kube-apiserver.yaml" ]; then
  install -d -m 700 "$T" && install -m 600 "$B/kube-apiserver.yaml" "$T/kube-apiserver.yaml" && mv "$T/kube-apiserver.yaml" "$M"
else
  echo "STOP: backup not found in $B"
fi
```

그다음 `kubeadm-config`를 클러스터에서 한 번 되돌린다. 저장해 둔 `ClusterConfiguration` 전체를 다시 넣지 않고 `maxsize`만 바꾼다(그 사이의 `kubernetesVersion`, OIDC 설정을 지킨다).

```bash
# audit-size 0-롤백) kubeadm-config의 maxsize만 되돌린다
umask 077
K="kubectl --kubeconfig /etc/kubernetes/admin.conf"
OLD=100   # 0)이 출력한 이전 값
C=$(mktemp)
if command -v yq >/dev/null && $K -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' > "$C" \
  && [ "$(yq '[.apiServer.extraArgs[] | select(.name == "audit-log-maxsize")] | length' "$C")" = 1 ]; then
  OLD="$OLD" yq -i '(.apiServer.extraArgs[] | select(.name == "audit-log-maxsize") | .value) = strenv(OLD)' "$C" \
    && $K -n kube-system patch cm kubeadm-config --type merge -p "$(C="$C" yq -n -o=json '.data.ClusterConfiguration = load_str(strenv(C))')"
else
  echo "STOP: yq가 없거나 kubeadm-config를 읽지 못했다. 바꾼 것 없음"
fi
$K -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' | yq '.apiServer.extraArgs[] | select(.name == "audit-log-max*")'
rm -f "$C"
```

## 감사 로그 경보 대응

`prometheus-alerts.yaml`의 `audit-evidence` 그룹 경보 일곱 개의 대응 절차다(`D-357-AUDIT-ALERTS`, `D-1160-LOSS`, R458). 경보 설명에 적힌 확인 항목을 순서대로 정리한 것이며, 라이브 클러스터에서 재현한 절차가 아니다.

`AuditLogBodyDropped`, `AuditLogWriteFailed`, `AuditLogLineDiscarded`, `LogShippingDropped`는 첫 증가도 잡기 위해 15분 전까지의 5분 동안 샘플이 없던 카운터를 새 카운터로 본다(`D-1160-FIRST-SAMPLE`; kind 시험에서는 apiserver 재시작 뒤의 `AuditLogWriteFailed`가 3분 2초에 발화한 것만 확인, 나머지는 promtool). 수집이 한두 번 실패해도 오래된 카운터를 새것으로 보지 않는다.

- 놓치는 것: 재시작 뒤 새 값이 이전 값과 같고(예: 1건, 재시작, 1건) 그 새 이벤트가 이전 시리즈의 마지막 샘플에서 약 5분 안에 생긴 경우. 5-15분이면 더 짧게 발화한다.
- 오탐: 값이 0이 아닌 오래된 카운터는 5분 넘는 수집 데이터 공백이 있으면 15분 뒤 (공백 - 5분) 동안 다시 발화한다.

### AuditLogBodyDropped 대응

의미: alloy-logs가 최상위 `requestObject`/`responseObject` 키가 있는 감사 줄을 삭제했다(`reason="audit_body"` 증가). 감사 정책이 Metadata보다 높은 수준으로 올라가 본문 증거가 Loki에 도달하지 못한다는 뜻이다.

1. `/etc/kubernetes/audit/audit-policy.yaml`의 `level`이 Metadata인지 컨트롤 플레인 노드에서 확인한다. 정책은 `scripts/cluster/02-init-cluster.sh`와 `scripts/cluster/02-join-control-plane.sh`가 쓴다(R457이 두 파일의 Metadata 전용을 고정한다).
2. 의도하지 않은 상승이면 두 스크립트의 정책과 노드의 정책 파일을 Metadata로 되돌리고 apiserver 감사 설정이 다시 적용되도록 한다.
3. 본문 수집이 의도된 변경이라면 이 경보는 설계와 충돌한다. 본문에는 Secret 등 민감 값이 들어갈 수 있으므로 정책 변경은 설계 변경으로 다룬다.

### AuditLogIngestStalled 대응

의미: alloy-logs가 `/var/log/kubernetes/audit/audit.log`에서 15분 창 동안 한 줄도 읽지 못했거나(`rate == 0`) 해당 메트릭이 수집되지 않는다(`absent`). 경보는 `for: 5m` 뒤에 발화하므로 읽기 중단 후 약 20분 만에 울린다(15분 창 + 5분). 파일에서 읽은 줄만 보며 Loki push 성공은 확인하지 않는다(`loki.write` 실패는 이 경보로 알 수 없다).

1. 컨트롤 플레인 노드에서 감사 로그 파일이 존재하고 줄이 늘어나는지 확인한다.
2. `monitoring` 네임스페이스의 `alloy-logs` 파드가 Running인지, PodMonitor `alloy-logs`(k8s-monitoring `extraObjects`)가 존재하는지 확인한다. 메트릭 부재(`absent`)는 PodMonitor 누락이나 Prometheus 수집 실패에서도 발화한다.
3. 알려진 공백: alloy-logs 파드를 재생성하는 동안의 줄은 유실된다(positions는 emptyDir, `tail_from_end`). 다중 컨트롤 플레인에서 `absent()`는 모든 시리즈가 사라질 때만 발화한다.
4. 롤아웃 직후에는 PodMonitor가 동기화되기 전까지 `absent()`로 잠깐 발화할 수 있다.

### AuditLogLinesLost 대응

의미: apiserver가 감사 백엔드로 보낸 이벤트 수(`apiserver_audit_event_total`, 로그 백엔드에서 stage마다 한 줄)가 alloy-logs가 `audit.log`에서 읽은 줄 수(`loki_source_file_read_lines_total`)보다 `window` 라벨의 시간(10분 또는 20분) 동안 100줄 넘게 많다(`D-1160-LOSS`, #1160). alloy-logs는 `audit.log`만 따라가므로, 읽기 전에 로테이션된 파일의 줄은 Loki에 없다. 2026-12-24 #1158 kind 시험에서 최대 크기 요청 200건을 2.7초에 보내 40건만 Loki에 남았다(유실은 측정했고, 그 시험에서 로테이션이 원인인지는 따로 측정하지 않았다). apiserver가 기록에 실패한 이벤트도 이 차이에 들어간다. alloy-logs 읽기 샘플이 최근 2분 안에 하나도 없으면 발화하지 않는다(`D-1160-SCRAPE-GUARD`). 그 상태는 `AuditLogIngestStalled`(5분 뒤)가 맡는다. 여러 파드 중 하나만 없으면 그대로 발화한다. 이 조건은 시험의 원시 샘플을 promtool로 재생해 확인했고, 1000/10 시험의 3분 수집 차단 동안에는 이 경보가 발화하지 않았다(2026-12-24, 단일 노드 kind). 단일 노드에서 alloy-logs가 2분 넘게 없으면 이 경보는 샘플이 돌아올 때까지 조용하고, 3분 수집 차단에서는 아무 경보도 울리지 않았다(유실 0줄). 단일 노드에서 `alloy-logs` 수집이 5번 중 4번 이상 계속 실패하면 그동안 유실이 있어도 `AuditLogLinesLost`와 `AuditLogIngestStalled`가 모두 조용하다(promtool).

**kind 시험 측정(2026-12-24).** 단일 노드 kind, Kubernetes v1.38.0, kube-prometheus-stack 96.4.0, Loki 22.2.0(파일시스템), k8s-monitoring 4.6.4, 위 조건(guard) 없는 식. 실제 설치와 다른 점: 컨트롤 플레인 1개, kind, 파일시스템 Loki, 합성 부하.

| 상황 | 결과 |
|---|---|
| 08:06-08:30의 24분(부하 단계 변화, helm 작업) / 10:23-10:45의 22분(약 10줄/s 일정 부하, 컨테이너 재시작 1회 포함) | 경보 없음 |
| 최대 크기 요청 200건(폭주 줄 160개 유실), 2회 | 10분 창이 2분 53초, 2분 55초 뒤 발화. 10분 창은 약 7분, 10분 뒤, 20분 창은 약 17분, 20분 뒤 해제 |
| 같은 폭주 + 약 2줄/s 증가 | 20분 창만 18분 늦게 약 1분 발화(표본 1회) |
| 같은 폭주 + 약 20줄/s 증가(162줄 유실) | 경보 없음 |
| alloy-logs 파드 삭제(42줄 유실), 컨테이너 재시작 | 경보 없음 |
| apiserver 재시작(유실 0줄) | 오탐 없음. 차이는 최저 -1345 |
| 수집 차단 3분 / 6분(유실 0줄) | 차단 중 `AuditLogLinesLost` 오탐(guard로 제거), 차단 뒤 약 10분, 20분에 다시 발화(3분 차단은 각 약 15초, 6분 차단은 각 약 3분). 6분 차단에서 `AuditLogIngestStalled` 발화 |
| 감사 파일 삭제로 244줄 유실 | 20분 창만 약 20분 뒤 약 15초 |
| 기록 실패 / 재시작 뒤 두 번째 실패 | `AuditLogWriteFailed` 44초 / 3분 2초 |
| apiserver 메트릭 drop | `AuditLogLossUnobservable` 11분 13초 |
| 규칙 그룹 평가 시간 | 중앙값 0.84ms, 최대 9.39ms |

**apiserver 재시작 뒤에는 유실이 가려질 수 있다.** 마지막 수집 뒤 종료까지의 이벤트는 카운터에 남지 않고, 창 시작이 수집 공백(시험에서 150초)에 걸리면 `increase()`가 공백 너머를 보지 못해 차이가 음수가 된다. 시험에서 10분 창은 약 12분, 20분 창은 약 22분 동안 -100 아래였다. 시험 모양의 모의에서는 재시작 2분 전부터 3분 뒤까지의 500줄 유실이 끝까지 발화하지 않았고, 그 뒤의 유실은 늦게라도 발화했다. 마지막 수집과 apiserver 종료 사이의 유실은 그 이벤트가 카운터에 없으므로 크기와 관계없이 드러나지 않는다. 재시작 전후의 유실은 노드의 감사 로그로 확인한다.

1. 각 컨트롤 플레인 노드의 `/var/log/kubernetes/audit/`를 로테이션 파일까지 먼저 다른 곳에 복사한다. 노드 로그도 `--audit-log-maxbackup=10`, `--audit-log-maxsize=1000`으로 오래된 파일을 지운다(100MB였던 시험에서는 200건 중 34건이 노드에서도 삭제됨). 1000MB에서도 Alloy가 따라잡기 전에 약 1GB를 넘게 쓰이면 파일 하나가 통째로 빠질 수 있다(시험: 400줄 약 2.4GB 폭주에서 166줄 유실, 이 경보는 pending까지만. "감사 로그 파일 크기" 절).
2. `AuditLogWriteFailed`를 확인한다. 발화 중이면 로테이션이 아니라 기록 실패가 원인일 수 있고, 그 이벤트는 노드에도 없을 수 있다.
3. 경보 시각 전후의 요청 주체를 Loki와 노드 로그의 `user.username`으로 확인한다. 한 주체의 폭주는 다른 사용자의 이벤트도 함께 밀어낼 수 있다.
4. alloy-logs 재시작과 파드 교체를 확인한다(`kubectl -n monitoring get pod`의 RESTARTS와 AGE). 파드를 새로 만들면 그사이의 줄은 실제로 유실된다. 같은 파드의 컨테이너 재시작은 마지막 수집 뒤 읽은 줄(최대 30초 분)이 카운터에서 빠져 실제 유실 없이도 100줄을 넘을 수 있다.
5. 노드별로 어느 쪽이 모자라는지는 `sum by (instance) (increase(apiserver_audit_event_total{job="apiserver"}[10m]))`와 `sum by (pod) (increase(loki_source_file_read_lines_total{component_id="loki.source.file.kube_apiserver_audit"}[10m]))`를 비교한다. 한 노드의 alloy-logs만 수집되지 않아도 이 경보가 발화하므로 Prometheus 타겟도 확인한다.

식의 설계: 클러스터 합계로 비교한다(apiserver `instance`와 alloy-logs 파드를 잇는 공통 라벨이 없다). 두 타겟은 30초 간격이지만 수집 시각이 달라(차이 `d`, 30초 미만) 요청률 변화만으로도 차이가 생긴다. 그래서 이벤트를 30초 앞당긴 비교와 읽기를 30초 앞당긴 비교가 모두 100줄을 넘어야 한다. 요청률 변화는 두 비교에서 부호가 반대이고 유실은 둘 다에 나타난다. 이를 10분 창과 20분 창에 각각 적용하고 창마다 `for: 2m`을 따로 센다. 1시간 안에 보이지 않던 alloy-logs 시리즈는 `min_over_time`을 더한다(`increase()`가 버리는 첫 값). 발화는 유실 약 3분 뒤이고 유실 시점이 창을 벗어나면 해제된다(10분, 길게는 20분). 해제는 복구를 뜻하지 않는다.

가려지는 유실(정확한 조건): `d`를 이벤트 샘플의 나이에서 읽기 샘플의 나이를 뺀 값(30초 미만, 음수일 수 있음)이라 하면, 창 하나는 요청률이 올랐을 때 `유실 L <= 100 + (30 + d) x (r_now - r_then)`, 내렸을 때 `L <= 100 + (30 - d) x (r_then - r_now)`이면 발화하지 않는다. `r_now`는 지금, `r_then`은 창 길이 전의 클러스터 감사 이벤트 발생률(건/초)이다. 따라서 `100 + 60 x |요청률 변화|`를 넘는 유실은 항상 조건을 만족한다(`increase()` 외삽 때문에 약 5% 오차). 예: 변화 2/s이면 약 220줄, 5/s이면 약 400줄, 20/s이면 약 1300줄까지 가려질 수 있다.

가려지는 기간: 두 창 모두에서 가려져야 한다. 요청률이 유실 약 3분 전부터 3분 뒤 사이에 바뀌고 그 상태가 약 17분 이상 이어지면, 위 크기 이하의 유실은 끝까지 발화하지 않는다(모의 계산). 변화가 더 일찍 또는 늦게 일어나거나 17분 안에 원래 요청률로 돌아오면 10분 또는 20분 창이 잡는다. 요청률을 계속 올리는 폭주는 이 조건을 의도적으로 만들 수 있다. 반복되는 부하도 같다: 10분마다 +0, +20, +40건/s를 도는 부하에서는 20분마다 600줄씩의 유실이 3시간 동안 한 번도 발화하지 않았다(모의 계산).

그 밖에 탐지하지 못하는 것:

- 창 안에서 약 100줄 이하의 유실(폭주로도, 20분에 약 100줄 미만으로 천천히 새는 유실로도).
- alloy-logs 파드 교체 전후의 약 30초 분 유실: 새 파드의 첫 수집 전에 읽지 않고 지나간 줄은 카운터 차이로 드러나지 않을 수 있다. 모의 계산에서 50줄/s의 1500줄은 첫 수집 시점에 따라 발화하지 않았고 2000줄은 항상 발화했다(10줄/s에서는 400줄이 발화하지 않기도 했고 600줄은 발화).
- Alloy가 읽은 뒤의 유실: 파이프라인의 `stage.drop`, `loki.write` 재시도 실패, Loki 거부(`AuditLogLineDiscarded`가 거부만 알린다).
- 개수가 맞는 잘못: 같은 줄을 다시 읽으면 그만큼 다른 유실이 가려질 수 있다.
- 한 컨트롤 플레인 노드에서 감사 기록이 꺼진 경우: 카운터가 0인 채 수집되므로 `AuditLogLossUnobservable`도 `AuditLogLinesLost`도 알리지 않는다.
- 새 apiserver 타겟(컨트롤 플레인 추가, `instance` 변경)의 첫 수집 전 이벤트는 `increase()`가 세지 않아 약 10-20분 동안 유실이 가려질 수 있다. 첫 값을 더하지 않은 이유: 그 값은 apiserver 시작 이후 누적이라 Prometheus 데이터 공백 뒤에 큰 오탐이 된다.
- alloy-logs 수집이 1시간 넘게 끊긴 뒤에는 누적값이 더해져 한동안 유실이 가려진다.
- alloy-logs 시리즈 전체가 없는 동안(`AuditLogIngestStalled`가 알린다), apiserver 메트릭이 없는 동안(`AuditLogLossUnobservable`, `KubeAPIServerDown`), Prometheus가 수집하지 않는 동안.
- 노드 로그에서도 로테이션으로 지워진 이벤트는 경보가 있어도 복구할 수 없다.

알려진 오탐:

- alloy-logs 수집이 2분 넘게 연속 실패하면 약 10분과 20분 뒤에 발화할 수 있다(`increase()`가 창 시작의 공백을 건너뛰지 못한다). kind 시험에서 3분 차단은 각 약 15초, 6분 차단은 각 약 3분 발화했다(유실 0줄). 차단 시각과 `up{job="monitoring/alloy-logs"}`를 먼저 확인한다.
- 약 45초마다 200-2000건이 몰리는 요청(모의 계산에서 400회 중 13회, 5분 간격에서는 0회).
- 부하 중 alloy-logs 재시작, 새 파드가 첫 수집 전에 큰 폭주를 읽은 뒤 다시 재시작한 경우.
- 설치 직후처럼 alloy-logs가 apiserver보다 늦게 읽기 시작하면 그 이전 줄 때문에 최대 20분(kind 시험에서 10분 창과 20분 창 모두 설치 직후 한 번 발화).

### AuditLogWriteFailed 대응

의미: kube-apiserver가 감사 이벤트를 백엔드에 기록하지 못했다(`apiserver_audit_error_total` 증가). 노드의 `audit.log`에도 없을 수 있다. 첫 오류로 생기는 시리즈도 발화한다.

1. 해당 `instance` 노드의 kube-apiserver 로그에서 `Error in audit plugin`을 찾는다. 영향받은 이벤트가 그 로그에 남는다.
2. `/var/log/kubernetes/audit`의 디스크 여유, 권한, 마운트를 확인한다.

### AuditLogLossUnobservable 대응

의미: `apiserver_audit_event_total{job="apiserver"}`가 없거나 어떤 apiserver 타겟에서 10분 넘게 수집되지 않아 `AuditLogLinesLost`가 판정할 수 없다. alloy-logs 쪽 부재는 `AuditLogIngestStalled`가 알린다.

1. Prometheus의 apiserver 타겟 상태를 확인한다.
2. 타겟이 정상이면 `kubectl get --raw /metrics`에 메트릭이 있는지, ServiceMonitor `metricRelabelings`가 버리는지 확인한다. 이 메트릭은 ALPHA라 Kubernetes 업그레이드 때 이름이 바뀔 수 있다.

### AuditLogLineDiscarded 대응

의미: Loki가 감사 스트림의 줄을 거부했다(`loki_discarded_samples_total{retention_hours="2160"}` 증가, `D-1155-DISCARD-ALERT`). Loki의 메트릭에는 스트림 라벨이 없어 감사 스트림만 쓰는 90일 보존값으로 구분한다. 파이프라인은 131072바이트를 넘는 줄을 잘라 보내므로(`D-1155-CUT`) 평소에는 발생하지 않는다.

1. `reason` 라벨을 확인한다. `line_too_long`이면 자르기 단계를 통과한 긴 줄이 있다는 뜻이다(`stage.template` 실행 실패 등). `rate_limited`와 `per_stream_rate_limit`은 이 경보에서 제외한다(`D-1155-RATE-LIMIT`): Loki는 시도마다 세고 Alloy가 재시도해 대부분 성공한다.
2. `monitoring`의 `loki` 파드 로그에서 거부된 스트림과 크기를 확인한다.
3. 빠진 이벤트는 컨트롤 플레인 노드의 `/var/log/kubernetes/audit/audit.log`(로테이션 파일 포함)에서 경보 시각 전후를 찾는다.
4. 이 경보가 다루지 않는 유실:
   - Alloy가 재시도 끝에 버린 줄(Loki 연결 실패, rate limit 소진). `LogShippingDropped`가 알린다(아래).
   - 감사 로그가 Alloy가 읽는 속도보다 빠르게 로테이션되면 줄이 유실될 수 있다(2026-12-24 리뷰에서 400 MB/s 폭주로 측정, #1158 kind 시험에서 유실 재현, 원인은 그 시험에서 따로 측정하지 않음). `AuditLogLinesLost`가 알린다(가려지는 조건은 위 절). 노드의 로테이션 파일에서 확인한다.
   - Loki가 수집되지 않으면 이 경보는 울리지 않는다.

### LogShippingDropped 대응

의미: `alloy-logs`가 Loki에 보내지 못한 줄을 버렸다(`loki_write_dropped_entries_total{component_id="loki.write.loki"}` 증가, `D-1152-SHIP-ALERT`). 최종 유실만 세고 재시도 중인 줄은 세지 않는다. 감사 로그와 파드 로그가 같은 `loki.write`를 쓰고 메트릭에 테넌트 라벨이 없어 어느 쪽인지는 구분되지 않는다. Falcosidekick은 Loki에 직접 쓰므로 이 경보의 대상이 아니다.

1. `kubectl -n monitoring logs <pod> | grep 'final error sending batch'`에서 `status`와 `tenant`를 본다.
2. 401(`no org id`)이면 테넌트 없이 보낸 것이다. 렌더링된 Alloy 설정에 `tenant_id = "fake"`와 감사 파이프라인의 `stage.tenant`가 있는지 확인한다(R516, [전환 순서](../runbooks/audit-log-tenant.md)). 401은 재시도하지 않으므로 고칠 때까지 계속 유실된다.
3. `reason="rate_limited"`는 재시도를 다 쓴 rate limit, `batch_too_large`는 413, 그 밖의 `ingester_error`는 Loki 연결 실패나 거부다. Loki 파드 상태와 로그를 확인한다.
4. 빠진 감사 이벤트는 컨트롤 플레인 노드의 `/var/log/kubernetes/audit/audit.log`(로테이션 파일 포함)에서 찾는다. 파드 로그는 노드의 `/var/log/pods`에 로테이션되기 전까지 남는다.

### 긴 감사 줄 (`narwhalTruncated`)

131072바이트를 넘는 감사 줄은 alloy-logs가 JSON을 다시 만들어 보낸다(`D-1155-CUT`, R457). 최상위 `narwhalTruncated`에 `originalBytes`, `cutFields`(잘린 값), `droppedFrom`(항목이 빠진 객체), `droppedKeys`(빠진 키 이름, 최대 32개), `groupCounts`(그룹을 줄인 경우의 원래 수)가 있다. apiserver는 Event 구조체의 필드만 쓰므로 호출자는 이 키를 만들 수 없다.

- 자르는 길이(바이트, 문자 경계): `requestURI` 8192, `userAgent`·`username`·`uid` 600, `auditID`·`verb` 300, `objectRef` 값 300, 인가 annotation 1100, `responseStatus.message` 2048.
- 그룹 이름 300바이트, 65개(권한 그룹 우선, 앞에서 2000개만 살핀다. 권한 그룹 세 개는 전체에서 찾는다). 결과가 190000바이트를 넘으면 8개. `sourceIPs`는 앞 16개와 마지막 1개.
- 남기는 것: `user.extra`의 `authentication.kubernetes.io/` `credential-id`·`pod-name`·`pod-uid`·`node-name`·`node-uid`(값 2개, 256바이트), `authenticationMetadata.impersonationConstraint`, annotation `authentication.kubernetes.io/issued-credential-id`, `authentication.k8s.io/` annotation 최대 4개.
- 빠지는 것: 그 밖의 `user.extra` 키, annotation, 필드. `user.extra`나 annotation이 64개를 넘으면 빠진 키 이름은 `droppedKeys`에 남기지 않고 `droppedFrom`에만 표시한다(Alloy CPU 상한). 전체 줄은 컨트롤 플레인 노드의 감사 로그 파일에 있다.

포털은 `cutFields`와 `droppedFrom`을 `truncatedFields`에 더하고 `groupCounts`를 `groupCount`로 보여 준다. 자르기는 바이트, 포털 상한은 문자 수라서 잘린 값이 포털 상한보다 짧을 수 있기 때문이다. 감사 `loki.process` 블록 전체(주석 포함)는 R457이 SHA-256으로 고정한다. 바꿀 때는 `scripts/test/audit-cut-local.py <alloy> <loki>`를 고정 버전 바이너리로 먼저 실행한다(로컬 프로세스만 쓰며 정적 스위트에는 없다).

## 범위 밖

이 deliverable은 계약 문서다. Collector/SDK 설치와 endpoint, API/CRD 구현, dashboard 및 incident UI, SLO query/alert 배포, retention policy 수치 확정, 가격표 및 실제 비용 회계, profile backend, tenant isolation, vendor export 구현/회귀 실행은 범위 밖이다. 이를 완료 처리하려면 각각 GitOps/코드 변경과 cluster 또는 통합 환경 증거가 필요하다.
