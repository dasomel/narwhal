# Narwhal IDP Portal — 클린 설치 보안 운영 가이드

이 문서는 0부터 시작하는 클린 설치에서 보안 감사 결과를 빠짐없이 반영하기 위한 단계별 절차다. 자동화 가능한 부분은 `scripts/bootstrap-secrets.sh`가 담당하고, 외부 시스템(Keycloak/ArgoCD/OpenBao 등) 설정은 운영자가 직접 수행한다.

## 0. 사전 요구

- Narwhal 클러스터 부트스트랩 완료 (narwhal 리포의 `idp/` Terraform + `gitops/apps/app-of-apps.yaml` 적용)
- 도구: `kubectl`, `openssl`, `docker`, `helm`, `vault`(OpenBao), `argocd` CLI, `curl`, `jq`
- 클러스터 접근 권한: cluster-admin
- 도메인: 본 가이드는 `*.local.narwhal.internal`을 가정. 실제 환경에 맞게 치환

---

## 1. 시크릿 부트스트랩

**목적:** 자동 생성 가능한 랜덤 시크릿을 생성해 `.env.local`을 초기화.

```bash
./scripts/bootstrap-secrets.sh
```

생성되는 키: `AUTH_SECRET`, `VALKEY_PASSWORD`, `LIVE_INGEST_SECRET`
placeholder로 남는 키 (이후 단계에서 채움): `OIDC_CLIENT_SECRET`, `KEYCLOAK_ADMIN_CLIENT_SECRET`, `OPENBAO_TOKEN`, `K8S_SA_TOKEN`, `ARGOCD_TOKEN`, `APISIX_API_KEY`

스크립트는 멱등이므로 재실행해도 기존 값을 보존한다. 재생성하려면 `.env.local`에서 해당 라인을 직접 삭제 후 재실행.

**검증:**
```bash
test -f .env.local && stat -f '%Sp' .env.local  # -rw------- (600) 확인
grep -c '^AUTH_SECRET=' .env.local              # 1
```

---

## 2. Keycloak OIDC 클라이언트 등록

**목적:** 포털 사용자 로그인을 OIDC로 위임. Keycloak이 IdP 역할.

> 클러스터 `scripts/cluster/11-3-keycloak-clients.sh`가 narwhal-portal 클라이언트(realm `narwhal`, redirect `/api/auth/callback/keycloak`)를 자동 등록한다. 수동 등록이 필요할 때만 아래 절차를 따른다.

**Keycloak Admin Console:**
1. Clients → Create client → Type: OpenID Connect, Client ID: `narwhal-portal`, Client authentication: On
2. `Valid redirect URIs`: `https://portal.local.narwhal.internal/api/auth/callback/keycloak`
3. Scopes: `openid email profile groups`
4. Client scopes → `groups` mapper로 groups claim에 RBAC 4 role(`cluster-admin`, `developer`, `viewer`, `guest`)만 노출
5. 발급된 Client ID/Secret 추출

**`.env.local`:**
```bash
KEYCLOAK_ISSUER=https://keycloak.local.narwhal.internal/realms/narwhal
KEYCLOAK_CLIENT_ID=narwhal-portal
KEYCLOAK_CLIENT_SECRET=<keycloak-client-secret>
```

**검증:**
```bash
curl -s "$KEYCLOAK_ISSUER/.well-known/openid-configuration" | jq .issuer
# 출력의 issuer가 KEYCLOAK_ISSUER와 정확히 일치해야 함 (NextAuth iss 검증)
```

---

## 3. Keycloak Service Account 클라이언트 생성

**목적:** 포털이 Keycloak admin API(사용자 관리)에 접근할 때 ROPC가 아닌 client_credentials 사용.

> 클러스터 리포: `narwhal/gitops/apps/keycloak.yaml`, `narwhal/gitops/resources/keycloak-cr.yaml`.

**Keycloak Admin Console:**
1. realm 선택 → Clients → Create
2. `Client ID`: `idp-portal-admin`, `Access Type`: `confidential`
3. `Service Accounts Enabled`: ON
4. `Standard Flow Enabled`: OFF, `Direct Access Grants Enabled`: OFF (ROPC 차단)
5. Save → Service Account Roles 탭
6. Client Roles → `realm-management` 선택 → `realm-admin` (또는 최소: `manage-users`, `query-users`, `view-realm`, `view-users`, `view-events`) 할당
7. Credentials 탭 → Secret 복사

**`.env.local`:**
```bash
KEYCLOAK_URL=https://keycloak.local.narwhal.internal
KEYCLOAK_REALM=narwhal
KEYCLOAK_ADMIN_CLIENT_ID=narwhal-portal-admin
KEYCLOAK_ADMIN_CLIENT_SECRET=<copied-secret>
```

**검증:**
```bash
curl -s -X POST "$KEYCLOAK_URL/realms/$KEYCLOAK_REALM/protocol/openid-connect/token" \
  -d "grant_type=client_credentials" \
  -u "$KEYCLOAK_ADMIN_CLIENT_ID:$KEYCLOAK_ADMIN_CLIENT_SECRET" | jq -r .access_token | head -c 40
# Bearer 토큰 prefix가 출력되어야 함
```

ROPC 절대 사용 금지(보안 감사 C-6).

---

## 4. ArgoCD project allowlist 결정

**목적:** `developer` role이 sync/rollback 가능한 project 범위 제한.

> 클러스터 리포: `narwhal/gitops/apps/` 의 ArgoCD Application들이 사용하는 `spec.project` 값 확인.

**절차:**
```bash
argocd login argocd.local.narwhal.internal
argocd proj list
```

`developer`가 만질 수 있는 project를 콤마 구분으로 환경변수에 입력:

**`.env.local`:**
```bash
ARGOCD_URL=https://argocd.local.narwhal.internal
ARGOCD_TOKEN=<argocd-account-token>
ARGOCD_DEVELOPER_PROJECTS=user-apps,sandbox  # 예시. 실제 project 이름으로 교체
```

ArgoCD 토큰 발급:
```bash
# Settings → Accounts → idp-portal → Generate Token
# 또는
argocd account generate-token --account idp-portal
```

`cluster-admin`은 모든 project 허용. `viewer`/`guest`는 sync/rollback 불가(role 자체 차단).

---

## 5. Tuning Job 이미지 빌드·푸시 (digest pin)

**목적:** 노드 튜닝 Job(privileged + nsenter)이 사용하는 이미지를 digest로 고정해 supply-chain 변조 방지.

> 클러스터 리포: 별도 Tuning 이미지가 없으면 신규 작성 필요. 예: `narwhal/idp/manifests/tuning/Dockerfile`.

**Dockerfile 예시 (별도 디렉터리):**
```dockerfile
FROM alpine:3.20@sha256:<pinned>
RUN apk add --no-cache util-linux bash kmod iproute2
ENTRYPOINT ["/bin/bash"]
```

**빌드·푸시:**
```bash
TAG=0.1.0
docker build -t harbor.local.narwhal.internal/narwhal/tuning:$TAG narwhal/idp/manifests/tuning/
docker push harbor.local.narwhal.internal/narwhal/tuning:$TAG
docker images --digests harbor.local.narwhal.internal/narwhal/tuning | grep $TAG
# RELEASE@sha256:<64hex> 추출
```

**`.env.local`:**
```bash
TUNING_JOB_IMAGE=harbor.local.narwhal.internal/narwhal/tuning@sha256:<64hex>
TUNING_JOB_NAMESPACE=devtools
```

태그만(`@sha256:` 누락) 입력하면 부팅 시 `k8s-job-runner.ts`의 정규식 검증이 거부.

**검증:**
```bash
node -e "console.log(/^[^\s@:]+(?::[0-9]+)?\/[a-z0-9._\-\/]+@sha256:[0-9a-f]{64}$/i.test(process.env.TUNING_JOB_IMAGE))" \
  TUNING_JOB_IMAGE=$TUNING_JOB_IMAGE
# true
```

---

## 6. Valkey TLS + AUTH 활성화

**목적:** 포털 캐시(Valkey) 평문 통신 차단, AUTH 강제.

> 클러스터 리포: `narwhal/gitops/resources/narwhal-portal-k8s.yaml` 의 `narwhal-portal-valkey` Deployment에 TLS/AUTH가 없는 상태(`valkey-server --save "" --appendonly no`만). 이 매니페스트를 갱신해야 한다(클러스터 리포에서 처리).

**클러스터 리포 변경 사항(narwhal/ repo에서 처리):**

1. Narwhal 제공자 설정에서 Valkey TLS를 켜고 `portal` 전용 ACL 사용자와 비밀번호를 생성한다. 비밀번호는 Secret으로만 저장한다.
2. cert-manager가 발급한 Valkey 인증서와 클러스터 CA를 마운트하고, 평문 포트는 비활성화한다.
3. Service는 TLS 포트 6379만 노출하며 포털 workload만 연결할 수 있게 제한한다.

**포털 측(`.env.local`):**
```bash
VALKEY_URL=rediss://narwhal-portal-valkey.devtools.svc.cluster.local:6379  # rediss:// (TLS)
VALKEY_TLS=true
VALKEY_USERNAME=portal
VALKEY_PASSWORD=<전용 Valkey ACL Secret에서 주입>
```

`VALKEY_USERNAME`은 `portal` 전용 ACL 사용자이며 `VALKEY_PASSWORD`는 전용 Kubernetes Secret 참조로 주입한다. 우회 환경 변수 `VALKEY_INSECURE_PRODUCTION`은 지원하지 않는다. 포털은 production에서 TLS, `rediss://` URL, username, password가 모두 유효하지 않으면 Valkey 클라이언트를 초기화하지 않는다. 기존 `NODE_EXTRA_CA_CERTS=/etc/ssl/narwhal/ca.crt` 마운트가 Node TLS의 추가 CA 신뢰를 제공하므로 Valkey 클라이언트는 이를 덮어쓰는 별도 CA 옵션을 지정하지 않는다.

**검증:**
```bash
# 비밀번호는 stdin으로 넘긴다: `kubectl exec` 인자는 감사 로그에 남는다
printf '%s\n' "$VALKEY_PASSWORD" | kubectl exec -i -n devtools deploy/narwhal-portal-valkey -- \
  sh -c 'IFS= read -r VALKEYCLI_AUTH && export VALKEYCLI_AUTH && exec valkey-cli --tls --cacert /etc/valkey/tls/ca.crt --user portal ping'
# PONG
```

production 환경에서 `VALKEY_TLS!=true`, `rediss://`가 아닌 URL, username/password 누락, 또는 폐기된 우회 변수가 설정되면 포털이 Valkey 초기화를 거부(`src/lib/valkey.ts`).

---

## 7. OpenBao 서버 HTTPS 강제

**목적:** OpenBao 통신 평문 차단.

> 클러스터 리포: `narwhal/gitops/apps/openbao.yaml`, `narwhal/idp/manifests/openbao/`(있다면).

**OpenBao listener 설정(클러스터 리포에서):**
```hcl
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = false
  tls_cert_file = "/vault/tls/tls.crt"
  tls_key_file  = "/vault/tls/tls.key"
}
```

cert-manager Certificate로 TLS Secret 발급 → openbao Deployment에 마운트.

**클러스터 배포 (narwhal#156 이후 — 권장, `OPENBAO_TOKEN` 미주입):** 클러스터가
`narwhal-portal-secrets`로 아래 env를 주입하면 `src/lib/openbao.ts`의 `getOpenBaoToken()`이
매 호출마다 OpenBao Kubernetes auth(`POST /v1/auth/${mount}/login`, body
`{role, jwt}`)로 client token을 발급받아 인메모리에 캐시한다(만료 = `lease_duration * 0.8`,
403 응답 시 1회 재로그인). `OPENBAO_TOKEN`을 아예 주입하지 않는 것이 의도된 구성이다.

```bash
OPENBAO_ADDR=https://openbao.local.narwhal.internal  # https:// 필수
OPENBAO_AUTH_METHOD=kubernetes
OPENBAO_K8S_ROLE=narwhal-portal
OPENBAO_K8S_AUTH_MOUNT=kubernetes
OPENBAO_K8S_TOKEN_PATH=/var/run/secrets/openbao/token  # 없으면 SA 기본 토큰(.../serviceaccount/token)으로 폴백
OPENBAO_K8S_AUTH_AUDIENCE=vault  # 프로젝션 볼륨의 audience — 애플리케이션 코드가 아니라 kubelet이 소비
```

**로컬 개발(`.env.local`, 정적 토큰 폴백):** `OPENBAO_AUTH_METHOD`가 없고 Kubernetes SA 토큰
파일도 없으면 `OPENBAO_TOKEN`으로 폴백한다 — production에서는 이 폴백이 fail-fast로 막힌다
(`OPENBAO_AUTH_METHOD=token`을 명시하지 않는 한).

```bash
OPENBAO_ADDR=https://openbao.local.narwhal.internal  # https:// 필수
OPENBAO_TOKEN=<vault token 또는 AppRole secret_id>
```

OpenBao 초기화 + 토큰 발급(로컬 개발용):
```bash
vault operator init -key-shares=5 -key-threshold=3   # 최초 1회만
# 키를 명령행에 쓰지 않는다: 인자 없이 실행하면 터미널에서 묻는다
vault operator unseal; vault operator unseal; vault operator unseal
# AppRole 권장
vault auth enable approle
vault write auth/approle/role/idp-portal token_policies="idp-portal" \
  token_ttl=1h token_max_ttl=4h
ROLE_ID=$(vault read -field=role_id auth/approle/role/idp-portal/role-id)
SECRET_ID=$(vault write -f -field=secret_id auth/approle/role/idp-portal/secret-id)
TOKEN=$(printf '%s' "$SECRET_ID" | vault write -field=token auth/approle/login role_id="$ROLE_ID" secret_id=-)
echo $TOKEN  # → OPENBAO_TOKEN
```

`http://`로 시작하면 production에서 `src/lib/openbao.ts`가 첫 호출 시 throw.

**검증:**
```bash
# 정적 토큰(OPENBAO_TOKEN) 사용 시
printf 'header = "X-Vault-Token: %s"\n' "$OPENBAO_TOKEN" | curl -sk -K - "$OPENBAO_ADDR/v1/sys/health" | jq .

# Kubernetes auth 사용 시 (파드 안에서)
JWT=$(cat /var/run/secrets/openbao/token)
printf '{"role":"narwhal-portal","jwt":"%s"}' "$JWT" | curl -sk -X POST -d @- \
  "$OPENBAO_ADDR/v1/auth/kubernetes/login" | jq .auth.client_token
```

---

## 8. K8s Service Account 단기 토큰 (TokenRequest API)

**목적:** SA 토큰 만료가 2036년인 장기 토큰 대신 1시간 단위 회전 토큰 사용.

> 보안 감사 C-1: SA 토큰 단기화는 운영 측 핵심 권고.

**옵션 A — projected service account token (기본값, portal#20에서 구현 완료):**

`deploy/skaffold-dev-portal.yaml`의 `narwhal-portal` Deployment에 이미 반영되어 있다(프로덕션
클러스터 리포의 매니페스트도 동일한 volume을 추가해야 한다 — narwhal 쪽 작업):
```yaml
spec:
  template:
    spec:
      serviceAccountName: idp-portal
      containers:
        - name: portal
          volumeMounts:
            - name: kube-api-token
              mountPath: /var/run/secrets/kubernetes.io/serviceaccount
              readOnly: true
      volumes:
        - name: kube-api-token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  expirationSeconds: 3600
                  audience: https://kubernetes.default.svc.cluster.local
```

포털 코드(`src/lib/k8s-token.ts`)가 `/var/run/secrets/kubernetes.io/serviceaccount/token`을
매 호출마다 읽는다(최대 60초 캐시, 401 응답 시 즉시 무효화 후 재읽기) — 이 마운트 경로가 기본값이라
`K8S_SA_TOKEN_FILE`을 별도로 지정할 필요는 없다.

`audience`는 **기본값이 없다** — `aud` 클레임 검증은 `K8S_TOKEN_AUDIENCE`를 명시적으로
설정했을 때만 켜진다. kubeadm 클러스터는 `--service-account-issuer`(narwhal의
`scripts/cluster/02-init-cluster.sh`가 오버라이드하지 않음)로부터 기본 audience를 만드는데,
그 값은 보통 `https://kubernetes.default.svc.cluster.local`이지 일부 문서가 가정하는
`https://kubernetes.default.svc`가 아니다. 하드코딩된 기본값이었다면 실제 클러스터마다
`getK8sBearerToken()`이 매번 throw했을 것이다. **`K8S_TOKEN_AUDIENCE`를 설정한다면 위
projected volume의 `audience:` 값과 정확히 같아야 한다** — 둘이 다르면 불일치로 즉시 거부된다.
설정하지 않으면 어떤 `aud`든 통과하고(디버그 로그 1회만 남김), Deployment에 오타가 있어도
포털이 조용히 계속 뜨는 대신 API 서버가 401로 알려준다.

**옵션 B — kubectl create token (개발 전용, production에서 자동 차단):**
```bash
kubectl -n devtools create serviceaccount idp-portal
kubectl create clusterrolebinding idp-portal --clusterrole=narwhal-portal \
  --serviceaccount=devtools:idp-portal
TOKEN=$(kubectl -n devtools create token idp-portal --duration=3600s)
```

`TOKEN` 값을 `.env.local`의 `K8S_SA_TOKEN`에 입력 — 프로젝트 토큰 파일이 없을 때만 쓰이는
**개발 전용 폴백**이다. `NODE_ENV=production`에서는 `k8s-token.ts`가 이 값을 무시하고 즉시
throw하므로(옵션 A 마운트 없이 production을 띄우는 설정 실수를 조기에 잡기 위함), 프로덕션에
`K8S_SA_TOKEN`을 넣어도 되살아나지 않는다.

**검증:**
```bash
curl -sk -H "Authorization: Bearer $TOKEN" \
  "https://kubernetes.default.svc/api/v1/namespaces/devtools/pods" | jq '.items | length'
```

---

## 9. `.env.local` placeholder 채우기

`scripts/bootstrap-secrets.sh` 실행 + 단계 2~8 완료 후, `.env.local`이 다음 키를 모두 가져야 한다.

| 키 | 출처 단계 | 비고 |
|---|---|---|
| `AUTH_SECRET` | 1 | 자동 생성 |
| `AUTH_URL` | 수동 | `https://portal.local.narwhal.internal`. production에서 누락되거나 `http://`이면 부팅 차단 |
| `AUTH_MOCK` | 미설정 또는 `false` | production에서 `true`면 부팅 차단 |
| `KEYCLOAK_ISSUER`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET` | 2 | 포털 로그인 OIDC |
| `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_ADMIN_CLIENT_ID`, `KEYCLOAK_ADMIN_CLIENT_SECRET` | 3 | Keycloak admin API |
| `K8S_API_SERVER` | 8 | 클러스터 내 부팅 시 in-cluster config 자동 사용 가능 |
| `K8S_SA_TOKEN` | 8 | **개발 전용 폴백.** production은 옵션 A의 projected token 볼륨을 요구하며 이 값을 무시한다(파일이 없으면 `K8sTokenError`). `ENABLE_LEGACY_K8S_SA_TOKEN`으로 발급한 값도 production 포털은 쓰지 않는다 |
| `ARGOCD_URL`, `ARGOCD_TOKEN`, `ARGOCD_DEVELOPER_PROJECTS` | 4 | |
| `APISIX_ADMIN_URL`, `APISIX_API_KEY` | 수동 | APISIX admin 설정값 |
| `PROMETHEUS_URL`, `ALERTMANAGER_URL`, `LOKI_URL` | 수동 | 클러스터 내부 DNS |
| `VALKEY_URL`, `VALKEY_TLS=true`, `VALKEY_USERNAME=portal`, `VALKEY_PASSWORD` | 1+6 | rediss:// + ACL AUTH |
| `OPENBAO_ADDR` | 7 | https:// 필수 (production에서 `http://`이면 `/api/health/status`가 실패로 표시하고 `/api/health/ready`가 503을 반환해 readinessProbe가 실패) |
| `OPENBAO_AUTH_METHOD`, `OPENBAO_K8S_ROLE`, `OPENBAO_K8S_AUTH_MOUNT`, `OPENBAO_K8S_TOKEN_PATH`, `OPENBAO_K8S_AUTH_AUDIENCE` | 7 | 클러스터 배포 기본값(Kubernetes auth); `OPENBAO_TOKEN`은 주입하지 않음 |
| `OPENBAO_TOKEN` | 7 (로컬 전용) | Kubernetes SA 토큰이 없을 때만 폴백; production은 `OPENBAO_AUTH_METHOD=token`을 명시해야 이 폴백을 허용 |
| `TUNING_JOB_IMAGE`, `TUNING_JOB_NAMESPACE` | 5 | digest pin |
| `LIVE_INGEST_SECRET` | 1 | 자동 생성 |
| `OTEL_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT` | 수동 | `OTEL_ENABLED=true`만 필요. 엔드포인트 미설정 시 클러스터 내부 기본값(`http://tempo.monitoring.svc.cluster.local:4318`)을 사용한다 (의도된 동작) |

전체 키 그룹·prod 필수 표기는 `.env.example` 참조.

### 프로바이더 자격 증명 (#382)

| 프로바이더 | 자격 증명 출처 | 대상(audience) | 수명 | 회전 | 실패 방식 |
|---|---|---|---|---|---|
| Kubernetes | projected SA 토큰 파일 | API 서버 issuer | 1h | 파일 재읽기(60초), 재시작 불필요 | `K8sTokenError` (`missing`/`empty`/`unreadable`) |
| OpenBao | projected SA JWT로 Kubernetes auth 로그인 | `vault` | 1h JWT, 로그인 토큰 캐시 | 파일 재읽기, 재시작 불필요 | `OpenBaoCredentialError` |
| Keycloak admin | `KEYCLOAK_ADMIN_CLIENT_ID_FILE`/`KEYCLOAK_ADMIN_CLIENT_SECRET_FILE` 파일 마운트(`narwhal-portal-secrets`)로 client_credentials | `narwhal` realm | 액세스 토큰 단기(80%에 재발급), 클라이언트 시크릿은 장기 정적 | kubelet 동기화(통상 1~2분) 후 다음 호출에 반영, 재시작 불필요(D-382-9) | `KeycloakCredentialError` (`missing`/`empty`/`unreadable`/`rejected`(400·401만)/`malformed`/`unexpected_status`(그 밖의 비5xx, D-382-8)), 설정 API는 503 + `reason`(D-382-6) |
| Gitea | `GITEA_TOKEN_FILE` 파일 마운트(`narwhal-portal-secrets`) | 포털 서비스 계정 | 장기 정적 | kubelet 동기화(통상 1~2분) 후 다음 호출에 반영, 재시작 불필요(D-382-9) | `GiteaCredentialError` (`missing`/`empty`/`unreadable`/`rejected`), 네임스페이스 요청은 503 + `reason`(D-382-6) |
| ArgoCD | `ARGOCD_TOKEN_FILE` 파일 마운트(`narwhal-portal-secrets`) | `narwhal-portal` 계정 | 장기 정적 | kubelet 동기화(통상 1~2분) 후 다음 호출에 반영, 재시작 불필요(D-382-9) | `ArgoCDCredentialError` (`missing`/`empty`/`unreadable`/`rejected`), 쓰기 API 503, 서비스 도메인은 503 + `ArgoCD credential <reason>`(D-382-7) |
| APISIX | `APISIX_API_KEY_FILE`(쓰기), `APISIX_API_KEY_READONLY_FILE`(읽기) 파일 마운트(`narwhal-portal-secrets`) | APISIX admin | 장기 정적 | kubelet 동기화(통상 1~2분) 후 다음 호출에 반영, 재시작 불필요(D-382-9) | `ApisixCredentialError` (`missing`/`empty`/`unreadable`), 설정 라우트 API는 503 + `reason` |

Keycloak·Gitea·ArgoCD·APISIX 자격 증명은 Deployment가 `narwhal-portal-secrets`를 `/var/run/secrets/narwhal-portal/providers`에 읽기 전용 볼륨으로 마운트하고(subPath 없음: kubelet은 subPath 마운트를 갱신하지 않는다) 각 파일 경로를 `<VAR>_FILE` env로 알려 준다. 필요한 키 여섯 개만 투영하고(`optional: true`: 13-2가 의도적으로 생략하는 `ARGOCD_TOKEN`이 파드 기동을 막지 않는다), `defaultMode`는 `0440`(fsGroup 1001만 읽는다)이다. 코드(`src/lib/provider-secret.ts`)는 파일의 inode·크기·mtime이 바뀔 때만 다시 읽어 회전을 재시작 없이 반영하고, 프로바이더가 401을 돌려주면 캐시를 버려 다음 호출이 파일을 다시 읽는다. 파일 값과 env 값은 모두 앞뒤 공백을 잘라 쓴다(D-382-9).

- `<VAR>_FILE`이 없으면 기존처럼 env 값을 쓴다(구형 이미지, 로컬 개발).
- 프로덕션에서 `<VAR>_FILE`이 설정됐는데 파일이 없거나(`missing`), 비었거나(`empty`), 읽을 수 없으면(`unreadable`) 해당 프로바이더의 `*CredentialError`를 던지며 env로 대체하지 않는다. 설정된 파일이 실패한 것은 장애이고, env 값은 오래됐거나 의도적으로 없을 수 있다. 비프로덕션에서는 env로 대체한다.
- `envFrom`은 그대로 남겨 둔다(롤아웃 순서 보호: `*_FILE`을 읽지 않는 구형 포털 이미지가 계속 동작한다). 비용: 같은 값이 env와 파일 두 경로로 노출된다. `envFrom`의 해당 키를 없애는 것은 모든 환경이 새 이미지로 옮겨 간 뒤의 후속 릴리스 몫이다.
- 롤아웃 순서: 병합, 포털 이미지 릴리스(핀 범프), ArgoCD 동기화. 매니페스트가 먼저 적용돼도 구형 이미지는 `*_FILE`을 무시하고 env를 쓰므로 안전하다.
- 오류 메시지는 변수 이름과 경로만 담고 값은 담지 않는다.

아직 열려 있는 항목(고치지 않음, #382):

- APISIX 읽기 경로의 401은 빈 목록으로 삼켜진다(`getRoutes`).
- Keycloak admin API의 403은 일반 500으로 응답한다.
- ArgoCD 읽기 헬퍼는 non-throwing 계약을 유지하고(D-382-5), OSS Updates `argocd` 필드에는 자격 증명 상태가 없다.

---

## 10. 배포 직전 체크리스트

```bash
# 1) 의존성 + 빌드
pnpm install
pnpm audit                   # → 0 vulnerabilities
pnpm build                   # → 성공
npx tsc --noEmit             # → 0 errors

# 2) 환경변수 누락 확인
for k in AUTH_SECRET AUTH_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET \
         KEYCLOAK_URL KEYCLOAK_ADMIN_CLIENT_SECRET \
         ARGOCD_URL ARGOCD_TOKEN \
         VALKEY_URL VALKEY_TLS VALKEY_USERNAME VALKEY_PASSWORD \
         OPENBAO_ADDR \
         TUNING_JOB_IMAGE LIVE_INGEST_SECRET; do
  grep -q "^$k=.\+" .env.local || echo "MISSING: $k"
done
# OPENBAO_TOKEN is only required when OPENBAO_AUTH_METHOD=token (or unset outside
# production); a cluster deployment using Kubernetes auth intentionally omits it.
if [ "${OPENBAO_AUTH_METHOD:-}" = "token" ]; then
  grep -q "^OPENBAO_TOKEN=.\+" .env.local || echo "MISSING: OPENBAO_TOKEN"
fi

# 3) Tuning 이미지 digest 형식 검증
grep '^TUNING_JOB_IMAGE=' .env.local | grep -qE '@sha256:[0-9a-f]{64}$' \
  && echo "OK" || echo "FAIL: TUNING_JOB_IMAGE must be digest-pinned"

# 4) AUTH_MOCK 누설 차단
grep -q '^AUTH_MOCK=true' .env.local && echo "FAIL: AUTH_MOCK must not be true" || echo "OK"
```

배포 후 런타임 검증:

```bash
# CSP / 보안 헤더
curl -sI https://portal.local.narwhal.internal | grep -iE 'strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|referrer-policy|permissions-policy'

# 미인증 API 차단
curl -s -o /dev/null -w '%{http_code}' https://portal.local.narwhal.internal/api/cluster
# → 401

# events/ingest 미인증 차단 (shared-secret 검증)
curl -s -o /dev/null -w '%{http_code}' -X POST https://portal.local.narwhal.internal/api/events/ingest -d '{}'
# → 401

# /api/auth는 통과
curl -s -o /dev/null -w '%{http_code}' https://portal.local.narwhal.internal/api/auth/session
# → 200 (세션 없음 응답)
```

모든 체크가 통과하면 배포 준비 완료.

---

## 부록: 추가 권장 후속 작업

- **Valkey CVE-2025-49844 ("RediShell", CVSS 10.0)** — Valkey/Redis 서버 자체 패치 버전 사용 확인 (이미지 `valkey/valkey:9.2.2-alpine`의 보안 패치 라인 점검)
- **Dockerfile 베이스 이미지 digest pin** — `node:22-alpine`, `oven/bun:1.3.13-alpine` digest 추출 후 Dockerfile/Dockerfile.dev 1번째·2번째 FROM 절에 적용 (이력: bun 이미지는 1.2.0에서 제거되어 현재 FROM은 `node:22-alpine` 하나)
- **Makefile `:latest` 태그 푸시 정책** — immutable tag(SHA 또는 semver) 정책으로 전환
- **추후 CSP 강화** — 현재 `script-src 'unsafe-inline'`. nonce 기반으로 전환(`src/proxy.ts`에서 nonce 발급 후 layout/heads에 주입)
