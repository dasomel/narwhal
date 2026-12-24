# 개발자 온보딩 가이드

Narwhal IDP 클러스터에서 개발자로 작업하기 위한 가이드입니다.

---

## 1. 접속 정보

### 웹 서비스 URL

| 서비스 | URL | 용도 |
|--------|-----|------|
| **Narwhal Portal** | <https://portal.local.narwhal.internal> | 클러스터 관리 UI (대시보드, 온보딩, 설정) |
| ArgoCD | <https://argocd.local.narwhal.internal> | GitOps 배포 관리 |
| Gitea | <https://gitea.local.narwhal.internal> | Git 저장소 |
| Harbor | <https://harbor.local.narwhal.internal> | 컨테이너 레지스트리 |
| Grafana | <https://grafana.local.narwhal.internal> | 모니터링 대시보드 |
| Headlamp | <https://headlamp.local.narwhal.internal> | Kubernetes UI |
| Keycloak | <https://keycloak.local.narwhal.internal> | SSO 계정 관리 |
| OpenBao | <https://openbao.local.narwhal.internal> | 시크릿 관리 |

> Narwhal Portal은 이 저장소의 `portal/`에서 빌드되어 GHCR 이미지(`ghcr.io/dasomel/narwhal-portal`)로 배포되며, 다른 서비스와 달리 APISIX
> openid-connect 플러그인이 아닌 자체 NextAuth.js로 Keycloak OIDC 연동을 처리합니다.

### DNS 설정 (로컬 머신)

모든 `*.local.narwhal.internal` 도메인은 MetalLB IP `192.168.56.200`(APISIX)으로 라우팅됩니다.
DNS는 Master 노드의 dnsmasq가 처리합니다.

**macOS:**

```bash
sudo mkdir -p /etc/resolver
printf 'nameserver 192.168.56.10\nnameserver 192.168.56.11\nnameserver 192.168.56.12\n' \
  | sudo tee /etc/resolver/local.narwhal.internal

# 설정 확인
scutil --dns | grep -A3 "local.narwhal.internal"
```

**Linux (systemd-resolved):**

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo tee /etc/systemd/resolved.conf.d/narwhal.conf << 'EOF'
[Resolve]
DNS=192.168.56.10 192.168.56.11 192.168.56.12
Domains=~local.narwhal.internal
EOF
sudo systemctl restart systemd-resolved
```

**간편 대안 — /etc/hosts 직접 추가:**

```text
192.168.56.200 portal.local.narwhal.internal argocd.local.narwhal.internal gitea.local.narwhal.internal harbor.local.narwhal.internal
192.168.56.200 grafana.local.narwhal.internal headlamp.local.narwhal.internal keycloak.local.narwhal.internal
192.168.56.200 openbao.local.narwhal.internal
```

> 자세한 내용: [DNS 접속 가이드](../vagrant/dns-access.md)

---

## 2. 로그인 (SSO)

### 첫 로그인 절차

1. 위 URL 중 아무 곳이나 브라우저로 접속
2. APISIX openid-connect 플러그인 → Keycloak 로그인 페이지로 자동 리다이렉트
3. 관리자가 발급한 사용자명/비밀번호로 로그인
4. 로그인 후 모든 서비스에서 SSO 세션 공유 (재로그인 불필요)

> self-signed 인증서 사용으로 브라우저 보안 경고가 표시됩니다. "위험 감수 및 계속"을 클릭하세요.

### 기본 계정

realm `narwhal`에 시드된 사용자 `admin`(cluster-admin) / `dev`(developer) / `view`(viewer) /
`guest`(guest, 웹 UI만)를 쓴다. 비밀번호는 프로비저닝 때 무작위로 생성되어
`iam/keycloak-user-passwords` Secret에 있다 — 고정 값이 없다. 조회·상태 확인 절차는
[SSO 계정 확인 가이드](./sso-accounts.md)를 본다.

### 역할별 접근 권한

앱별 권한은 [앱 SSO 권한 매트릭스](./app-sso-permission-matrix.md)가 정본이다. Kubernetes 쪽 요약:
`cluster-admin` → `platform-admin`(노드 조작·RBAC 변경 등 위험 권한 제거), `developer` → 클러스터
읽기 + `dev` 네임스페이스 쓰기, `viewer` → `platform-viewer`(읽기 전용), `guest` → 바인딩 없음.

---

## 3. kubectl 설정

### 빠른 설정 (인증서 기반, 관리자용)

```bash
# 로컬 머신에서 실행
./scripts/common/set-config.sh cert

# 연결 확인
kubectl get nodes
```

### OIDC 기반 인증 (역할별 권한 적용)

```bash
# kubelogin 설치
brew install int128/kubelogin/kubelogin  # macOS

# OIDC kubeconfig 설정
./scripts/common/set-config.sh oidc

# 컨텍스트 전환
kubectl config use-context narwhal-oidc

# 브라우저 로그인 창이 열림 → Keycloak 계정으로 로그인
kubectl get pods -n dev
```

### 수동 토큰 발급

> 비밀번호 grant(ROPC)는 모든 Keycloak 클라이언트에서 꺼져 있다(`directAccessGrantsEnabled=false`). 토큰은 kubelogin으로 받는다 — [SSO 계정 확인 가이드](./sso-accounts.md#4-로그인-확인).

```bash
TOKEN=$(kubectl oidc-login get-token \
  --oidc-issuer-url=https://keycloak.local.narwhal.internal/realms/narwhal \
  --oidc-client-id=kubernetes | jq -r '.status.token')

# 토큰은 명령행(`ps`)에 두지 않고 임시 kubeconfig(mktemp, 600)에 쓴다. 이 파일만 읽으므로 X.509 인증을 우회한다.
CFG=$(mktemp)
cat > "$CFG" <<EOF
apiVersion: v1
kind: Config
clusters: [{name: narwhal, cluster: {server: "https://192.168.56.100:6443", insecure-skip-tls-verify: true}}]
users: [{name: me, user: {token: "${TOKEN}"}}]
contexts: [{name: me, context: {cluster: narwhal, user: me}}]
current-context: me
EOF
kubectl --kubeconfig="$CFG" get pods -n dev
rm -f "$CFG"
```

### 컨텍스트 목록

```bash
kubectl config get-contexts

# 전환
kubectl config use-context narwhal       # 인증서 기반
kubectl config use-context narwhal-oidc  # OIDC 기반
kubectl config use-context narwhal-token # 서비스 계정 토큰
```

> 자세한 내용: [Kubeconfig 설정 가이드](./kubeconfig.md)

---

## 4. 앱 배포 워크플로우

### 개발자 전용 네임스페이스

`dev` 네임스페이스가 개발자 워크로드 전용으로 예약되어 있습니다.
`developer` 역할은 이 네임스페이스에서 `edit` 권한(Secrets 쓰기 포함)을 가집니다.

```bash
kubectl get pods -n dev
kubectl apply -f my-app.yaml -n dev
```

### GitOps 배포 (권장)

1. **Gitea에서 레포 생성**: <https://gitea.local.narwhal.internal>
2. **Kubernetes 매니페스트 작성 후 push**
3. **ArgoCD Application YAML 작성**:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: my-app
  namespace: devtools
spec:
  project: default
  source:
    repoURL: http://gitea-http.gitea.svc.cluster.local:3000/dev/my-app.git
    targetRevision: HEAD
    path: k8s
  destination:
    server: https://kubernetes.default.svc
    namespace: dev
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - CreateNamespace=false
```

1. **App-of-Apps에 자동 반영** (`gitops/charts/narwhal-apps/templates/`에 YAML 추가 후 Gitea에 push)
2. ArgoCD가 자동 감지하여 배포

> `selfHeal: true`가 활성화된 경우 ArgoCD 외부에서 직접 수정하면 원복됩니다.

### 수동 배포 (kubectl)

```bash
kubectl apply -f my-app.yaml -n dev
kubectl rollout status deployment/my-app -n dev
```

---

## 5. Harbor 컨테이너 레지스트리

### Docker 로그인

```bash
docker login harbor.local.narwhal.internal -u dev
# 비밀번호: Keycloak 계정 비밀번호 (OIDC 연동)
```

### 이미지 Push

```bash
# 이미지 태그
docker tag myapp:latest harbor.local.narwhal.internal/library/myapp:latest

# Push
docker push harbor.local.narwhal.internal/library/myapp:latest
```

> self-signed 인증서로 인해 Docker daemon에 insecure registry 추가가 필요할 수 있습니다.

**`/etc/docker/daemon.json`에 추가:**

```json
{
  "insecure-registries": ["harbor.local.narwhal.internal"]
}
```

### Kubernetes에서 이미지 사용

```yaml
spec:
  containers:
    - name: myapp
      image: harbor.local.narwhal.internal/library/myapp:latest
```

---

## 6. 모니터링 및 로그

### Grafana 대시보드

<https://grafana.local.narwhal.internal> 접속 → Keycloak SSO 로그인

- **Kubernetes / Cluster Overview**: 클러스터 전체 상태
- **Kubernetes / Pods**: Pod별 CPU/메모리
- **Explore > Loki**: 실시간 로그 조회

### 로그 조회 (Loki)

Grafana > Explore > Loki 데이터소스 선택:

```logql
# 특정 네임스페이스의 앱 로그
{namespace="dev", app="myapp"}

# 에러만 필터
{namespace="dev"} |= "error"

# 최근 1시간
{namespace="dev", app="myapp"} | json
```

### Pod 직접 로그

```bash
kubectl logs -n dev deployment/myapp -f
kubectl logs -n dev deployment/myapp --previous  # 재시작된 컨테이너
```

---

## 7. 문제 해결

### SSO 로그인 실패

```bash
# 1. 브라우저 쿠키 삭제 (*.local.narwhal.internal)

# 2. Keycloak 상태 확인
vagrant ssh master-1 -c "kubectl get pods -n iam"

# 3. APISIX 상태 확인
vagrant ssh master-1 -c "kubectl get pods -n platform-system -l app.kubernetes.io/name=apisix"

# 4. Keycloak 접근 테스트
curl -k https://keycloak.local.narwhal.internal/realms/narwhal/.well-known/openid-configuration
```

### DNS 해석 실패

```bash
# DNS 서버로 직접 질의
nslookup argocd.local.narwhal.internal 192.168.56.10

# dnsmasq 상태 확인 (Master 노드에서)
vagrant ssh master-1 -c "sudo systemctl status dnsmasq"
```

### Pod 문제 진단

```bash
# Pod 상태
kubectl get pods -n dev

# 상세 이벤트
kubectl describe pod <pod-name> -n dev

# 로그
kubectl logs <pod-name> -n dev

# 실행 중인 컨테이너에 접속 (developer 권한)
kubectl exec -it <pod-name> -n dev -- /bin/sh
```

### kubectl 권한 부족

```bash
# 현재 인증 정보 확인
kubectl auth whoami

# 허용된 작업 목록
kubectl auth can-i --list -n dev
```

### OIDC 토큰 캐시 문제

```bash
# kubelogin 캐시 초기화
rm -rf ~/.kube/cache/oidc-login
kubectl get pods -n dev  # 재로그인 프롬프트 표시됨
```

---

## 8. 네임스페이스 구조

| 네임스페이스 | 컴포넌트 | 개발자 접근 |
|-------------|---------|------------|
| `dev` | 개발자 워크로드 | edit (Secrets 포함) |
| `devtools` | ArgoCD, Gitea, Harbor, Headlamp, Narwhal Portal | view |
| `monitoring` | Prometheus, Grafana, Loki, Tempo | view |
| `platform-system` | MetalLB, APISIX, cert-manager | view |
| `iam` | Keycloak | view |
| `storage` | OpenBao, Velero | view |

---

## 9. 참고 문서

| 문서 | 설명 |
|------|------|
| [DNS 접속 가이드](../vagrant/dns-access.md) | DNS 설정 상세 및 문제 해결 |
| [Kubeconfig 설정](./kubeconfig.md) | kubectl 인증 설정 |
| [SSO 계정 확인 가이드](./sso-accounts.md) | SSO 로그인 계정, 비밀번호 위치, 계정·그룹 상태 확인 |
| `scripts/test/show-credentials.sh` | 계정과 비밀번호 — 클러스터가 생성하므로 문서에 값이 없다 |
| [dns-access.md](../vagrant/dns-access.md) · [service-domains.md](../kakao/service-domains.md) | 서비스 도메인과 SSO 연동 방식 (배포 대상별) |
| [아키텍처 문서](./architecture.md) | 전체 시스템 구조 |
| [트러블슈팅](./troubleshooting.md) | 공통 문제 해결 |
