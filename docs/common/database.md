# PostgreSQL 데이터베이스 아키텍처

> CloudNative-PG 기반 통합 PostgreSQL 클러스터 문서

## 개요

Narwhal 프로젝트는 CloudNative-PG Operator를 사용하여 단일 통합 PostgreSQL 클러스터를 운영합니다.
기존의 앱별 독립 DB 클러스터 구성에서 하나의 HA 클러스터로 통합하여 리소스 효율성과 관리 편의성을 확보했습니다.

## 아키텍처

### 클러스터 정보

- **Operator**: CloudNative-PG v1.31.0 (Helm chart 0.30.0)
- **클러스터명**: `narwhal-db`
- **네임스페이스**: `database`
- **인스턴스 수**: 2개 (Primary 1개 + Replica 1개)
- **PostgreSQL 버전**: 18.7 (`18.7-system-trixie`, digest 고정)
- **커넥션 풀러**: PgBouncer (transaction mode)

### HA 구성

- Primary/Replica 구조로 고가용성 확보
- Primary 장애 시 Replica가 자동으로 Primary로 승격
- CNPG Operator가 etcd 스타일 리더 선출 관리
- WAL 스트리밍 복제로 데이터 동기화
- 인스턴스 2개는 `affinity.podAntiAffinityType: required` (topologyKey `kubernetes.io/hostname`)로 서로 다른 워커에만 스케줄된다 (D-CNPG-AA-REQUIRED, #564). 같은 노드 공존으로 노드 장애/드레인 때 DB 전체가 멈추고 WAL 아카이빙이 막히던 문제를 막는다.
  - 비용: 워커 1대 드레인 시 쫓겨난 파드는 나머지 워커 중 상대 인스턴스가 없는 노드(3대 중 1대)로만 갈 수 있다. 그 노드에 requests 여유가 없거나 워커가 2대 이상 내려가 있으면 파드는 Pending으로 남는다(단일 인스턴스, HA 없음). 한 노드에 몰아넣지 않는 것이 의도된 동작이며, 용량 확보 또는 uncordon으로 해소한다.
  - 롤아웃: 기존 파드는 즉시 쫓겨나지 않는다. 스펙 변경 시 CNPG가 replica를 먼저, primary를 마지막에 롤링 재시작한다(`primaryUpdateMethod: restart`, 제자리 재시작). 되돌리기: 값을 `preferred`로 변경.

## 데이터베이스 목록

| 데이터베이스 | Owner | 비밀번호 | 사용처 |
|--------------|-------|----------|--------|
| keycloak | keycloak | Secret `narwhal-db-credentials` 키 `keycloak-password` | Keycloak IAM/SSO |
| harbor | harbor | Secret `narwhal-db-credentials` 키 `harbor-password` | Harbor 컨테이너 레지스트리 |
| gitea | gitea | Secret `narwhal-db-credentials` 키 `gitea-password` | Gitea Git 서버 |

사용자와 데이터베이스는 `scripts/cluster/07-cnpg.sh`의 ensure-databases 단계만 만든다(D-CNPG-NO-PLAINTEXT, #1124). `Cluster` 객체에는 비밀번호가 없으며, `gitops/resources/narwhal-db.yaml`만으로 Cluster를 다시 만들었다면 07-cnpg.sh를 실행해야 한다. 다만 **데이터가 있던 클러스터를 이렇게 다시 만들지 않는다**: 빈 DB가 만들어지고, 이전 WAL이 같은 경로에 남아 있어 아카이빙이 `Expected empty archive`로 실패한다(#1130). 복구는 [재해복구 런북](../vagrant/disaster-recovery.md#시나리오-3-전체-클러스터-장애)을 따른다. 이 단계는 비밀번호가 비어 있거나 primary가 없거나 SQL이 재시도 후에도 실패하면 Phase 2를 중단하며, 원인을 고치고 07-cnpg.sh를 다시 실행하면 된다.

## 접속 방법

### PgBouncer를 통한 접속 (권장)

```text
Host: narwhal-db-pooler-rw.database.svc.cluster.local
Port: 5432
```

커넥션 풀링으로 성능과 안정성 향상.

### 직접 접속

```text
Host: narwhal-db-rw.database.svc.cluster.local
Port: 5432
```

마이그레이션 등 특수 작업 시에만 사용.

### 네임스페이스 간 접속

애플리케이션은 CNPG가 만든 읽기/쓰기 서비스의 FQDN으로 직접 접속한다. 예전의 네임스페이스별
ExternalName 별칭(`harbor-db-rw`, `gitea-db-rw`, `authentik-db-rw`)은 제거했다(Trivy `AVD-KSV-0108`,
2026-11-18).

| 소비자 | 네임스페이스 | 접속 대상 |
|--------|--------------|-----------|
| Keycloak | iam | narwhal-db-rw.database.svc.cluster.local:5432 |
| Harbor | devtools | narwhal-db-rw.database.svc.cluster.local:5432 |
| Gitea | devtools | narwhal-db-rw.database.svc.cluster.local:5432 |

**예시 연결 문자열**:

```text
jdbc:postgresql://narwhal-db-rw.database.svc.cluster.local:5432/keycloak
```

## 성능 튜닝 파라미터

### PostgreSQL 설정

| 파라미터 | 값 | 설명 |
|----------|-----|------|
| shared_buffers | 256MB | 공유 버퍼 크기 |
| effective_cache_size | 768MB | OS 캐시 크기 추정값 |
| work_mem | 8MB | 정렬/해시 작업 메모리 |
| max_connections | 200 | 최대 동시 연결 수 |
| max_wal_size | 1GB | WAL 최대 크기 |

위 다섯 값만 설정하고 나머지는 CNPG/PostgreSQL 기본값이다(`gitops/resources/narwhal-db.yaml`과 `07-cnpg.sh`가 동일, D-CNPG-ONE-SPEC, #1128). 따라서 `log_min_duration_statement`는 꺼져 있어 느린 쿼리는 로그에 남지 않는다.

### PgBouncer 설정

| 파라미터 | 값 | 설명 |
|----------|-----|------|
| pool_mode | transaction | 트랜잭션 단위 커넥션 재사용 |
| max_client_conn | 1000 | 클라이언트 최대 연결 수 |
| default_pool_size | 25 | DB당 기본 풀 크기 |
| min_pool_size | 5 | 최소 유지 커넥션 |
| reserve_pool_size | 5 | 예약 커넥션 |
| server_idle_timeout | 60s | 유휴 서버 커넥션 타임아웃 |

## 스토리지

- **용량**: 인스턴스당 20Gi
- **StorageClass**: nfs-csi
- **총 사용량**: 40Gi (Primary 20Gi + Replica 20Gi)

## 백업 전략

### CNPG Barman (S3 백업)

- **주기**: 매일 02:00 UTC (CNPG 6필드 cron `0 0 2 * * *`)
- **대상**: SeaweedFS S3 (`s3://cnpg-backup/narwhal-db`)
- **자격증명**: Secret `cnpg-s3-credentials` (클라이언트별 랜덤 키, `ensure_s3_identities`가 생성; admin/admin 아님)
- **방식**: WAL 아카이빙 + Full Backup

### Velero (PVC 백업)

- **주기**: 매일 02:00
- **대상**: PVC (owner-only 5종 제외: OpenBao `data`, CNPG `pgdata`, Gitea `data`, Harbor `job-logs`, SeaweedFS master `data-storage`; `narwhal-db`의 `pgdata`는 Velero가 보호하지 않으며 Barman이 DB를 보호)
- **용도**: 재해복구 (Disaster Recovery)

## 운영 명령어

### 클러스터 상태 확인

```bash
# 클러스터 정보
kubectl get cluster -n database

# Pod 상태
kubectl get pods -n database

# 상세 정보
kubectl describe cluster narwhal-db -n database
```

### 데이터베이스 접속

```bash
# psql 접속
kubectl exec -it narwhal-db-1 -n database -- psql -U postgres

# 특정 데이터베이스 접속
kubectl exec -it narwhal-db-1 -n database -- psql -U keycloak -d keycloak
```

### 복제 상태 확인

```bash
# 복제 상태 조회
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT * FROM pg_stat_replication;"

# 복제 지연 확인
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT client_addr, state, sync_state, write_lag, flush_lag, replay_lag FROM pg_stat_replication;"
```

### 데이터베이스 목록 확인

```bash
# 모든 데이터베이스 목록
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "\l"

# 크기 포함
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT datname, pg_size_pretty(pg_database_size(datname)) AS size FROM pg_database WHERE datname NOT LIKE 'template%' ORDER BY pg_database_size(datname) DESC;"
```

### 커넥션 모니터링

```bash
# 데이터베이스별 연결 수
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT datname, numbackends FROM pg_stat_database WHERE datname NOT LIKE 'template%';"

# 활성 쿼리 확인
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT pid, usename, datname, state, query FROM pg_stat_activity WHERE state = 'active';"
```

### 수동 Failover

```bash
# Replica를 Primary로 승격
kubectl cnpg promote narwhal-db narwhal-db-2 -n database

# 승격 확인
kubectl get cluster narwhal-db -n database -o jsonpath='{.status.currentPrimary}'
```

### 백업 관리

```bash
# 수동 백업 실행
kubectl cnpg backup narwhal-db -n database --backup-name manual-backup-$(date +%Y%m%d)

# 백업 목록과 상태 확인 (completed는 복원할 수 있다는 증거가 아님: 재해복구 런북 시나리오 3의 Step 4)
kubectl get backups.postgresql.cnpg.io -n database
```

### 복구 (Restore)

`kubectl cnpg`에는 `recovery` 하위 명령이 없다(plugin 1.31.0으로 확인). 복구와 PITR은 새 `Cluster`의
`bootstrap.recovery`로 하며, 절차는 재해복구 런북의
[시나리오 3](../vagrant/disaster-recovery.md#시나리오-3-전체-클러스터-장애),
[시나리오 4](../vagrant/disaster-recovery.md#시나리오-4-cnpg-backup에서-pitr-복원)를 따른다.
**`narwhal-db`를 지우고 `07-cnpg.sh`를 실행하면 복원이 아니라 빈 DB가 만들어진다.**

## 모니터링

### 주요 메트릭

Prometheus로 수집되는 주요 메트릭:

- `cnpg_pg_stat_replication_lag`: 복제 지연 시간
- `cnpg_pg_database_size_bytes`: 데이터베이스 크기
- `cnpg_pg_stat_database_numbackends`: 연결 수
- `cnpg_pg_postmaster_start_time`: PostgreSQL 시작 시간
- `cnpg_pg_settings_max_connections`: 최대 연결 수 설정
- `cnpg_pg_stat_archiver_archived_count`: 아카이빙된 WAL 수

### Grafana 대시보드

ArgoCD를 통해 배포된 Prometheus Stack에 CNPG 대시보드가 포함되어 있습니다.

접속: `https://grafana.local.narwhal.internal` → Dashboards → CloudNativePG

## 트러블슈팅

### Pod가 시작하지 않을 때

```bash
# 로그 확인
kubectl logs narwhal-db-1 -n database

# 이벤트 확인
kubectl get events -n database --sort-by='.lastTimestamp'

# PVC 상태 확인
kubectl get pvc -n database
```

### 복제가 중단되었을 때

```bash
# Replica PVC 삭제 (CNPG가 자동 재생성)
kubectl delete pvc narwhal-db-2 -n database

# Pod 재시작 대기
kubectl wait --for=condition=Ready pod/narwhal-db-2 -n database --timeout=300s

# 복제 재개 확인
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT * FROM pg_stat_replication;"
```

### 연결 수 초과

```bash
# 현재 연결 수 확인
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT count(*) FROM pg_stat_activity;"

# 유휴 연결 종료
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE state = 'idle' AND state_change < NOW() - INTERVAL '10 minutes';"
```

### 느린 쿼리 분석

```bash
# 1초 이상 실행된 쿼리 확인
kubectl exec narwhal-db-1 -n database -- psql -U postgres -c "SELECT pid, now() - pg_stat_activity.query_start AS duration, query FROM pg_stat_activity WHERE state = 'active' AND now() - pg_stat_activity.query_start > interval '1 second';"
```

### CNPG 베이스 백업 경보 대응

`CNPGBackupStale`(critical)은 마지막 성공 베이스 백업이 26시간(24시간 일정 + 2시간 여유)을 넘었거나 한 번도 성공하지 못했다는 뜻이고, `CNPGBackupFailed`(warning)는 가장 최근 시도가 실패했고 그 뒤 성공이 없다는 뜻이다 (D-10-CNPG-BACKUP-FRESHNESS, #10). `narwhal-db`의 `pgdata`는 Velero가 보호하지 않으므로 이 백업이 DB의 유일한 복구 경로다. 아래는 모두 읽기 전용이다.

```bash
# 1) 백업 CR의 단계와 오류, 예약 백업의 마지막 실행
kubectl get backups.postgresql.cnpg.io,scheduledbackups.postgresql.cnpg.io -n database
kubectl describe backups.postgresql.cnpg.io -n database <실패한 backup 이름>

# 2) 인스턴스가 보고하는 값 (유닉스 초; last_failed가 last_available보다 크면 실패가 더 최근)
#    Prometheus 쿼리로 확인한다 (Grafana Explore 또는 Prometheus UI):
#    cnpg_collector_last_available_backup_timestamp{namespace="database"}
#    cnpg_collector_last_failed_backup_timestamp{namespace="database"}

# 3) WAL 아카이빙 대기열 (CNPGWALArchivingFailing과 같은 원인인지), 같은 방식으로 쿼리한다:
#    cnpg_collector_pg_wal_archive_status{namespace="database"}

# 4) 백업 대상(SeaweedFS S3) 연결: 시크릿 값은 출력하지 말고 파드 상태와 로그만 본다.
#    barman 로그는 prefer-standby 설정 때문에 primary가 아니라 standby 파드에 있을 수 있으므로 두 파드를 모두 본다.
PRIMARY=$(kubectl get cluster narwhal-db -n database -o jsonpath='{.status.currentPrimary}')
kubectl get pods -n storage | grep -i seaweed
kubectl logs -n database "$PRIMARY" -c postgres --tail=50 | grep -i -E 'barman|backup|archive'
kubectl get pods -n database -l cnpg.io/cluster=narwhal-db,cnpg.io/podRole=instance -o name   # 나머지 인스턴스 로그도 같은 방식으로 확인
```

- `Backup`의 `ERROR` 열이 S3 연결/인증이면 SeaweedFS S3 파드와 `cnpg-s3-credentials` 시크릿 존재 여부를 먼저 본다(`docs/runbooks/seaweedfs-s3-auth.md`).
- 라이브 일정은 `scripts/cluster/07-cnpg.sh`가 만드는 ScheduledBackup `narwhal-db-backup`이다. GitOps 매니페스트는 없다(미적용 `narwhal-db-daily` 파일은 #983에서 삭제). ArgoCD 소유가 아니므로 07-cnpg.sh를 다시 실행하지 않은 클러스터에서는 일정이 없을 수 있다. `ScheduledBackup`이 없거나 `LAST BACKUP`이 갱신되지 않으면 `narwhal-db-backup`의 일정(6필드 cron `0 0 2 * * *`)을 확인한다.
- 원인을 해소한 뒤의 복구 조치는 수동 백업이다. 공유 클러스터에서는 승인 후 실행한다: `kubectl cnpg backup narwhal-db -n database --backup-name manual-backup-$(date +%Y%m%d)`. 성공하면 두 경보가 다음 수집 주기에 해소된다.
- 지원 중단 메트릭: 이 경보가 쓰는 `cnpg_collector_last_available_backup_timestamp`, `cnpg_collector_last_failed_backup_timestamp`, `cnpg_collector_first_recoverability_point`는 HELP에 `(Deprecated)`가 붙어 있다(2026-12-09 Prometheus metadata로 확인). CNPG 업그레이드로 사라지거나 Barman Cloud Plugin으로 옮기면 메트릭 부재/한 번도 성공하지 않음 분기가 critical로 발화하므로(조용히 멈추지 않는다) `CNPGBackupStale`/`CNPGBackupFailed` 식을 대체 메트릭이나 `Backup` CR 기반으로 교체해야 한다. CNPG를 올릴 때는 이 메트릭이 남아 있는지 먼저 확인한다.
- 복구 지점 확인: `cnpg_collector_first_recoverability_point`(가장 오래된 복구 가능 시각)와 `cnpg_collector_last_available_backup_timestamp`(가장 최근 백업)로 현재 RPO를 계산한다.

## 설치 방법

이 클러스터는 `scripts/cluster/07-cnpg.sh` 스크립트로 자동 설치됩니다.

```bash
# Vagrant 프로비저닝 시 자동 실행
vagrant up

# 수동 실행
vagrant ssh master-1
bash /home/vagrant/scripts/cluster/07-cnpg.sh
```

## 참고 자료

- [CloudNative-PG 공식 문서](https://cloudnative-pg.io/)
- [PostgreSQL 18 문서](https://www.postgresql.org/docs/18/)
- [PgBouncer 문서](https://www.pgbouncer.org/)
- [CNPG Mistakes Log](lessons-log.md#kuberneteshelm-mistakes)
