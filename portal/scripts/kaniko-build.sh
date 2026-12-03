#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2025 dasomel
# kaniko-build.sh — In-cluster Kaniko build + push to Harbor for narwhal-portal
#
# 동작 순서:
#   1. kubectl / git 연결 확인
#   2. Kaniko 인증 Secret 준비 (harbor-kaniko-setup.sh 위임)
#   3. narwhal-portal 소스를 in-cluster Gitea에 push
#      (gitea-admin/narwhal-portal repo 없으면 Gitea API로 생성)
#   4. Kaniko Job manifest 적용 (domain placeholder sed 치환)
#   5. Job 완료 대기 (최대 20분)
#   6. Job 결과 출력 + build-evidence(JSON) 기록 — 성공/실패 반환
#
# 재실행 안전 (idempotent):
#   - Gitea repo 이미 있으면 create 무시 (|| true)
#   - 이전 Job이 있으면 삭제 후 재생성
#
# 사용: ./scripts/kaniko-build.sh [--skip-push]
#   --skip-push : Gitea push 생략 (소스가 이미 최신 상태일 때 사용).
#                 빌드 대상은 Gitea ${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO} 의 main 브랜치 head 커밋
#                 (monorepo HEAD 가 아님 — D-KANIKO-SKIP-PUSH-SHA)
#
# 환경변수 오버라이드:
#   DOMAIN=local.narwhal.internal
#   BUILD_NAMESPACE=devtools
#   HARBOR_PROJECT=library
#   HARBOR_REPO=narwhal-portal
#   HARBOR_TAG=v1.2.3  # optional SemVer override; default is the full source SHA
#   GITEA_ADMIN_USER=gitea-admin
#   GITEA_PORTAL_REPO=narwhal-portal
#   JOB_TIMEOUT=1200   # seconds (default 20 min)
#   GITEA_HTTP_RETRY_SLEEP=2  # seconds between Gitea API retries (HTTP 000 only, max 3 attempts)
#   BUILD_EVIDENCE_PATH  # portal#23 AC; default <repo>/build-evidence/<HARBOR_TAG>.json
#   SCRIPT_DIR        # auto-detected; override only for testing
#
# 의존:
#   - harbor-kaniko-setup.sh (Kaniko Secret + CA 복제)
#   - narwhal-portal/deploy/kaniko-build-job.yaml (Job template)
#   - kubectl, curl, git, jq, shasum

set -euo pipefail

DOMAIN="${DOMAIN:-local.narwhal.internal}"
BUILD_NAMESPACE="${BUILD_NAMESPACE:-devtools}"
HARBOR_HOST="harbor.${DOMAIN}"
HARBOR_PROJECT="${HARBOR_PROJECT:-library}"
HARBOR_REPO="${HARBOR_REPO:-narwhal-portal}"
HARBOR_TAG_OVERRIDE="${HARBOR_TAG:-}"
GITEA_ADMIN_USER="${GITEA_ADMIN_USER:-gitea-admin}"
GITEA_PORTAL_REPO="${GITEA_PORTAL_REPO:-narwhal-portal}"
JOB_TIMEOUT="${JOB_TIMEOUT:-1200}"
JOB_NAME="kaniko-build-narwhal-portal"
BUILD_EVIDENCE_PATH_OVERRIDE="${BUILD_EVIDENCE_PATH:-}"

SKIP_PUSH="false"
for arg in "$@"; do
  case "$arg" in
    --skip-push) SKIP_PUSH="true" ;;
  esac
done

# ---- 출력 유틸 -------------------------------------------------------------
red()    { printf '\033[31m%s\033[0m\n' "$*" >&2; }
yellow() { printf '\033[33m%s\033[0m\n' "$*" >&2; }
green()  { printf '\033[32m%s\033[0m\n' "$*"; }
info()   { printf '▸ %s\n' "$*"; }

# ---- 스크립트 위치 자동 감지 -----------------------------------------------
SCRIPT_DIR="${SCRIPT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
JOB_TEMPLATE="${REPO_ROOT}/deploy/kaniko-build-job.yaml"

# ---- 필수 파일 확인 --------------------------------------------------------
if [[ ! -f "${JOB_TEMPLATE}" ]]; then
  red "Job template not found: ${JOB_TEMPLATE}"
  exit 1
fi

# ---- 1. kubectl 연결 확인 --------------------------------------------------
info "kubectl 연결 확인..."
if ! kubectl cluster-info >/dev/null 2>&1; then
  red "kubectl이 클러스터에 연결되지 않습니다."
  red "  KUBECONFIG를 설정한 뒤 다시 시도하세요."
  exit 1
fi
info "컨텍스트: $(kubectl config current-context)"

# ---- 2. Kaniko Secret / CA 준비 -------------------------------------------
info "Kaniko 인증 Secret + CA 준비 (harbor-kaniko-setup.sh)..."
bash "${SCRIPT_DIR}/harbor-kaniko-setup.sh"

# ---- 3. Gitea 접근 정보 조회 -----------------------------------------------
info "Gitea admin 비밀번호 조회..."
GITEA_ADMIN_PASSWORD="$(kubectl get secret gitea-admin -n "${BUILD_NAMESPACE}" \
  -o jsonpath='{.data.admin-password}' 2>/dev/null | base64 -d || echo "")"
if [[ -z "${GITEA_ADMIN_PASSWORD}" ]]; then
  red "gitea-admin secret이 ${BUILD_NAMESPACE} 네임스페이스에 없습니다."
  red "  12-gitea.sh 가 성공적으로 실행되었는지 확인하세요."
  exit 1
fi

# ---- 4. Gitea port-forward (로컬에서 실행 시) --------------------------------
# in-cluster 환경(VM)이면 http://gitea-http.devtools.svc.cluster.local:3000 직접 접근 가능.
# 로컬 호스트에서 실행 시 port-forward 필요.
GITEA_BASE_URL=""
PF_PID=""
WORK_DIR=""
FETCH_DIR=""
BRANCH_JSON=""
REPO_JSON=""
ASKPASS_SCRIPT=""

cleanup_all() {
  if [[ -n "${PF_PID}" ]]; then
    kill "${PF_PID}" 2>/dev/null || true
    PF_PID=""
  fi
  if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
    WORK_DIR=""
  fi
  if [[ -n "${FETCH_DIR}" && -d "${FETCH_DIR}" ]]; then
    rm -rf "${FETCH_DIR}"
    FETCH_DIR=""
  fi
  if [[ -n "${BRANCH_JSON}" ]]; then
    rm -f "${BRANCH_JSON}"
    BRANCH_JSON=""
  fi
  if [[ -n "${REPO_JSON}" ]]; then
    rm -f "${REPO_JSON}"
    REPO_JSON=""
  fi
  if [[ -n "${ASKPASS_SCRIPT}" && -f "${ASKPASS_SCRIPT}" ]]; then
    rm -f "${ASKPASS_SCRIPT}"
    ASKPASS_SCRIPT=""
  fi
}
trap cleanup_all EXIT

# portal#23 / narwhal#362: pass Gitea API credentials over curl stdin (--config -)
# instead of `-u user:pass` on argv so the password never appears in ps/process args.
gitea_curl() {
  local creds="${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}"
  if [[ "${creds}" == *$'\n'* || "${creds}" == *$'\r'* ]]; then
    red "Gitea 자격 증명에 줄바꿈 문자를 포함할 수 없습니다."
    return 1
  fi
  creds="${creds//\\/\\\\}"
  creds="${creds//\"/\\\"}"
  printf 'user = "%s"\n' "${creds}" | curl --config - "$@"
}

# narwhal#362: a connection failure (curl prints HTTP 000) is usually a port-forward or
# DNS blip, so retry it a bounded number of times. Any real HTTP status (2xx/4xx/5xx) is
# returned at once — never retried — and 000 after the last attempt is returned as-is so
# every caller still fails closed. A non-zero curl exit that still printed a status (e.g.
# rc=18 partial transfer: "200" with a truncated body) is reported as ERR<rc>, never as the
# status, and is not retried: the body on disk cannot be trusted.
# Usage: gitea_http <body-out-file> <curl args...>
GITEA_HTTP_MAX_ATTEMPTS=3
GITEA_HTTP_RETRY_SLEEP="${GITEA_HTTP_RETRY_SLEEP:-2}"
if [[ ! "${GITEA_HTTP_RETRY_SLEEP}" =~ ^[0-9]+$ ]]; then
  red "GITEA_HTTP_RETRY_SLEEP 는 0 이상의 정수(초)여야 합니다: ${GITEA_HTTP_RETRY_SLEEP}"
  exit 1
fi
gitea_http() {
  local out_file="$1" attempt=1 code rc
  shift
  while :; do
    rc=0
    code="$(gitea_curl -s -o "${out_file}" -w "%{http_code}" --max-time 10 "$@" 2>/dev/null)" || rc=$?
    code="${code:-000}"
    if [[ "${rc}" -ne 0 && "${code}" != "000" ]]; then
      code="ERR${rc}"
    fi
    if [[ "${code}" != "000" || "${attempt}" -ge "${GITEA_HTTP_MAX_ATTEMPTS}" ]]; then
      printf '%s' "${code}"
      return 0
    fi
    attempt=$((attempt + 1))
    sleep "${GITEA_HTTP_RETRY_SLEEP}"
  done
}

# in-cluster 여부 확인: gitea-http DNS 직접 resolve 시도
if curl -s --max-time 3 \
    "http://gitea-http.${BUILD_NAMESPACE}.svc.cluster.local:3000/api/healthz" \
    >/dev/null 2>&1; then
  GITEA_BASE_URL="http://gitea-http.${BUILD_NAMESPACE}.svc.cluster.local:3000"
  info "in-cluster Gitea 직접 접근: ${GITEA_BASE_URL}"
else
  info "로컬 환경 — Gitea port-forward 시작..."
  kubectl port-forward svc/gitea-http -n "${BUILD_NAMESPACE}" 13000:3000 &
  PF_PID=$!
  sleep 5
  GITEA_BASE_URL="http://localhost:13000"
  info "port-forward PID=${PF_PID}, URL=${GITEA_BASE_URL}"
fi

GITEA_API="${GITEA_BASE_URL}/api/v1"

# ---- 5. Gitea repo 생성 (없으면) -------------------------------------------
info "Gitea 저장소 확인: ${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO}"
REPO_JSON="$(mktemp)"
REPO_CHECK_HTTP="$(gitea_http "${REPO_JSON}" \
  "${GITEA_API}/repos/${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO}")"

if [[ "${REPO_CHECK_HTTP}" == "200" ]]; then
  info "저장소 이미 존재 — 건너뜀"
elif [[ "${REPO_CHECK_HTTP}" == "404" ]]; then
  info "저장소 없음 — 생성 중..."
  CREATE_REPO_PAYLOAD="$(jq -n --arg name "${GITEA_PORTAL_REPO}" '{
    name: $name,
    description: "narwhal-portal source (Kaniko build source)",
    private: true,
    auto_init: false
  }')"
  REPO_CREATE_HTTP="$(gitea_http /dev/null \
    -X POST "${GITEA_API}/user/repos" \
    -H "Content-Type: application/json" \
    -d "${CREATE_REPO_PAYLOAD}")"
  if [[ "${REPO_CREATE_HTTP}" != "201" && "${REPO_CREATE_HTTP}" != "200" && "${REPO_CREATE_HTTP}" != "409" ]]; then
    red "Gitea 저장소 생성 실패 (HTTP ${REPO_CREATE_HTTP})"
    exit 1
  fi
  info "저장소 생성 완료"
else
  red "Gitea 저장소 조회 실패 (HTTP ${REPO_CHECK_HTTP})"
  exit 1
fi

# ---- 6. narwhal-portal 소스 push -------------------------------------------
if [[ "${SKIP_PUSH}" == "true" ]]; then
  yellow "[--skip-push] Gitea push 생략"
  # D-KANIKO-SKIP-PUSH-SHA: with no push there is no throwaway commit, and the monorepo
  # HEAD does not exist in the Gitea repo the Job clones — pinning it made the Job SHA
  # check and the lockfile read target a revision Gitea never had. The build target is
  # therefore the head of the repo's default branch (what the Job clones), read through
  # the fail-closed gitea_http helper.
  # Cost: --skip-push builds whatever Gitea holds, not the local tree (that is its
  # contract). Escape hatch: omit --skip-push to push and build the local tree.
  GITEA_DEFAULT_BRANCH="$(jq -r '.default_branch // empty' "${REPO_JSON}" 2>/dev/null || true)"
  if [[ ! "${GITEA_DEFAULT_BRANCH}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    red "Gitea 저장소의 default_branch 를 확인할 수 없습니다: ${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO}"
    red "  --skip-push 없이 실행해 소스를 먼저 push 하세요."
    exit 1
  fi
  BRANCH_JSON="$(mktemp)"
  BRANCH_HTTP="$(gitea_http "${BRANCH_JSON}" \
    "${GITEA_API}/repos/${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO}/branches/${GITEA_DEFAULT_BRANCH}")"
  if [[ "${BRANCH_HTTP}" != "200" ]]; then
    red "Gitea ${GITEA_DEFAULT_BRANCH} 브랜치 조회 실패 (HTTP ${BRANCH_HTTP}): ${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO}"
    red "  --skip-push 없이 실행해 소스를 먼저 push 하세요."
    exit 1
  fi
  BUILD_GIT_SHA="$(jq -r '.commit.id // empty' "${BRANCH_JSON}" 2>/dev/null || true)"
else
  info "narwhal-portal 소스를 Gitea에 push 중..."

  # portal#23: username-only in the URL, password handed to git via GIT_ASKPASS
  # instead of embedded in the URL — the password never appears in argv/`ps`,
  # shell history, or git's own error output (which echoes the remote URL).
  PUSH_URL="${GITEA_BASE_URL/http:\/\//http://${GITEA_ADMIN_USER}@}/${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO}.git"

  WORK_DIR="$(mktemp -d)"
  ASKPASS_SCRIPT="$(mktemp)"

  cat > "${ASKPASS_SCRIPT}" <<'EOF'
#!/usr/bin/env bash
# Invoked by git as: askpass "Password for 'http://user@host': "
# Only ever asked for the password since the URL already carries the username.
printf '%s\n' "${GITEA_ADMIN_PASSWORD}"
EOF
  chmod 700 "${ASKPASS_SCRIPT}"

  # 현재 narwhal-portal 소스 복사 (node_modules, .next, build-evidence 제외)
  rsync -a --exclude='.git' --exclude='node_modules' --exclude='.next' --exclude='build-evidence' \
    "${REPO_ROOT}/" "${WORK_DIR}/"

  cd "${WORK_DIR}"
  git init -b main
  git config user.email "kaniko-build@local"
  git config user.name "Kaniko Build"
  git add -A
  git commit -m "build: narwhal-portal source for Kaniko in-cluster build"
  BUILD_GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo dev)"

  # push (force: 이전 build 커밋 덮어쓰기)
  GIT_ASKPASS="${ASKPASS_SCRIPT}" GITEA_ADMIN_PASSWORD="${GITEA_ADMIN_PASSWORD}" \
    git push --force "${PUSH_URL}" main
  cd "${REPO_ROOT}"

  info "Gitea push 완료"
fi

if [[ ! "${BUILD_GIT_SHA:-}" =~ ^[0-9a-f]{40}$ ]]; then
  red "소스의 전체 Git SHA를 확인할 수 없습니다: ${BUILD_GIT_SHA:-empty}"
  exit 1
fi
HARBOR_TAG="${HARBOR_TAG_OVERRIDE:-${BUILD_GIT_SHA}}"
if [[ -n "${HARBOR_TAG_OVERRIDE}" && ! "${HARBOR_TAG_OVERRIDE}" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
  red "HARBOR_TAG는 SemVer 형식이어야 합니다 (예: v1.2.3)."
  exit 1
fi
BUILD_EVIDENCE_PATH="${BUILD_EVIDENCE_PATH_OVERRIDE:-${REPO_ROOT}/build-evidence/${HARBOR_TAG}.json}"

# portal#23 build-evidence: lockfile hash and Dockerfile base images must match the exact
# revision the Job builds, never the (possibly dirty) working tree — read the blobs via
# `git show <sha>:path`. WORK_DIR (the throwaway push commit) is still on disk here.
# --skip-push has no WORK_DIR: the revision lives only in Gitea (D-KANIKO-SKIP-PUSH-SHA),
# so read both files from the Gitea raw-file API at ref=<sha>; an unreadable, empty, or
# truncated read (curl non-zero exit, reported by gitea_http as non-200) fails closed.
if [[ -n "${WORK_DIR:-}" ]]; then
  LOCKFILE_SHA256="$(git -C "${WORK_DIR}" show "${BUILD_GIT_SHA}:./pnpm-lock.yaml" | shasum -a 256 | awk '{print $1}')"
  DOCKERFILE_SHA256="$(git -C "${WORK_DIR}" show "${BUILD_GIT_SHA}:./Dockerfile" | shasum -a 256 | awk '{print $1}')"
  DOCKERFILE_TEXT="$(git -C "${WORK_DIR}" show "${BUILD_GIT_SHA}:./Dockerfile")"
else
  FETCH_DIR="$(mktemp -d)"
  for rel in pnpm-lock.yaml Dockerfile; do
    RAW_HTTP="$(gitea_http "${FETCH_DIR}/${rel}" \
      "${GITEA_API}/repos/${GITEA_ADMIN_USER}/${GITEA_PORTAL_REPO}/raw/${rel}?ref=${BUILD_GIT_SHA}")"
    if [[ "${RAW_HTTP}" != "200" || ! -s "${FETCH_DIR}/${rel}" ]]; then
      red "Gitea에서 ${rel} 를 읽을 수 없습니다 (HTTP ${RAW_HTTP}, revision ${BUILD_GIT_SHA})"
      exit 1
    fi
  done
  LOCKFILE_SHA256="$(shasum -a 256 "${FETCH_DIR}/pnpm-lock.yaml" | awk '{print $1}')"
  DOCKERFILE_SHA256="$(shasum -a 256 "${FETCH_DIR}/Dockerfile" | awk '{print $1}')"
  DOCKERFILE_TEXT="$(cat "${FETCH_DIR}/Dockerfile")"
fi
if [[ ! "${LOCKFILE_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
  red "pnpm-lock.yaml sha256 계산 실패 (revision ${BUILD_GIT_SHA})"
  exit 1
fi
if [[ ! "${DOCKERFILE_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
  red "Dockerfile sha256 계산 실패 (revision ${BUILD_GIT_SHA})"
  exit 1
fi

# narwhal#362 AC2: verify every external FROM stage (and COPY --from image) in Dockerfile is pinned by @sha256:<64 hex>
# and collect the unique base/runtime image refs for build-evidence before touching the cluster.
BASE_IMAGES_RAW="$(printf '%s\n' "${DOCKERFILE_TEXT}" | awk '
  BEGIN { line = ""; out_n = 0; failed = 0 }
  { sub(/\r$/, "") }
  /^[[:space:]]*#/ { next }
  /^[[:space:]]*$/ { if (line == "") next }
  {
    sub(/^[[:space:]]+/, "")
    sub(/[[:space:]]+$/, "")
    if (line != "") line = line " " $0
    else line = $0
    if (line ~ /\\$/) {
      sub(/\\$/, "", line)
      sub(/[[:space:]]+$/, "", line)
      next
    }
    if (tolower(line) ~ /^from[[:space:]]+/) {
      n = split(line, tok)
      idx = 2
      while (idx <= n && tok[idx] ~ /^--/) idx++
      if (idx > n) {
        print "ERROR: malformed FROM instruction: " line > "/dev/stderr"
        failed = 1
        exit 1
      }
      ref = tok[idx]
      if (idx + 2 <= n && tolower(tok[idx + 1]) == "as") {
        stage = tolower(tok[idx + 2])
      } else {
        stage = ""
      }
      lref = tolower(ref)
      if (lref != "scratch" && !(lref in stages)) {
        dn = split(ref, dparts, "@sha256:")
        if (dn != 2 || dparts[1] == "" || index(dparts[1], "@") > 0 || length(dparts[2]) != 64 || dparts[2] !~ /^[0-9a-f]+$/ || index(ref, "$") > 0) {
          print "ERROR: unpinned Dockerfile FROM image (requires @sha256:<64 hex>): " ref > "/dev/stderr"
          failed = 1
          exit 1
        }
        if (!(ref in seen)) {
          seen[ref] = 1
          out[++out_n] = ref
        }
      }
      if (stage != "") stages[stage] = 1
    } else if (tolower(line) ~ /^copy[[:space:]]+/) {
      # COPY --from=<image> pulls files from an external image just like FROM does, so a
      # value that is neither a stage defined earlier nor a numeric stage index must be
      # digest-pinned too.
      n = split(line, tok)
      for (idx = 2; idx <= n; idx++) {
        if (tok[idx] !~ /^--/) break
        if (tolower(tok[idx]) !~ /^--from=/) continue
        cref = substr(tok[idx], 8)
        lcref = tolower(cref)
        if (lcref in stages || lcref ~ /^[0-9]+$/) continue
        cn = split(cref, cparts, "@sha256:")
        if (cn != 2 || cparts[1] == "" || index(cparts[1], "@") > 0 || length(cparts[2]) != 64 || cparts[2] !~ /^[0-9a-f]+$/ || index(cref, "$") > 0) {
          print "ERROR: unpinned Dockerfile COPY --from image (requires @sha256:<64 hex>): " cref > "/dev/stderr"
          failed = 1
          exit 1
        }
      }
    }
    line = ""
  }
  END {
    if (failed) exit 1
    if (out_n == 0) {
      print "ERROR: no external FROM base image found in Dockerfile" > "/dev/stderr"
      exit 1
    }
    for (i = 1; i <= out_n; i++) print out[i]
  }
')"
if [[ -z "${BASE_IMAGES_RAW}" ]]; then
  red "Dockerfile에서 digest 고정된 base 이미지를 확인할 수 없습니다."
  exit 1
fi

cleanup_all

# Render and verify the Job manifest BEFORE waiting on Harbor or applying anything to the
# cluster, so missing builder/git-helper digest pins fail closed immediately.
HARBOR_DESTINATION_PREFIX="${HARBOR_HOST}/${HARBOR_PROJECT}/${HARBOR_REPO}"
HARBOR_DESTINATION="${HARBOR_DESTINATION_PREFIX}:${HARBOR_TAG}"
RENDERED_JOB_YAML="$(sed \
  -e "s|__HARBOR_DESTINATION_PREFIX__|${HARBOR_DESTINATION_PREFIX}|g" \
  -e "s|__HARBOR_HOST__|${HARBOR_HOST}|g" \
  -e "s|__GIT_SHA__|${BUILD_GIT_SHA}|g" \
  -e "s|__HARBOR_TAG__|${HARBOR_TAG}|g" \
  "${JOB_TEMPLATE}")"

# Only `image:` lines count: the pin comments above them name the same image and would
# otherwise match first ("alpine/git:v2.54.0." — no digest, trailing full stop).
# Use awk (no head -1) so `set -o pipefail` never SIGPIPEs and missing pins reach the error below.
BUILDER_IMAGE="$(printf '%s\n' "${RENDERED_JOB_YAML}" | awk '/^[[:space:]]*image:/ && match($0, /gcr\.io\/kaniko-project\/executor:[^[:space:]"\047]+/) { if (out == "") out = substr($0, RSTART, RLENGTH) } END { print out }')"
GIT_HELPER_IMAGE="$(printf '%s\n' "${RENDERED_JOB_YAML}" | awk '/^[[:space:]]*image:/ && match($0, /alpine\/git:[^[:space:]"\047]+/) { if (out == "") out = substr($0, RSTART, RLENGTH) } END { print out }')"
if [[ ! "${BUILDER_IMAGE}" =~ @sha256:[0-9a-f]{64}$ || ! "${GIT_HELPER_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
  red "렌더링된 Job YAML의 builder/git-helper 이미지에 @sha256:<64 hex> 고정이 없습니다: builder=${BUILDER_IMAGE:-empty} git=${GIT_HELPER_IMAGE:-empty}"
  exit 1
fi

# ---- 7. Harbor 준비 대기 (D8: push race 방지) ---------------------------------
# D8: On a clean install, harbor-core and harbor-registry restart several times
# while config DB migrations run. Kaniko's push attempt hitting a mid-restart core
# returns 502 Bad Gateway. Gate here: wait for both deployments to be fully
# available before applying the Job, so the push never races a restarting Harbor.
# Timeout: 5 min (300s). If Harbor is already ready this completes immediately.
info "Harbor 준비 대기 (최대 5분)..."
HARBOR_READY_TIMEOUT=300
if ! kubectl rollout status deployment/harbor-core \
    -n "${BUILD_NAMESPACE}" \
    --timeout="${HARBOR_READY_TIMEOUT}s"; then
  red "harbor-core가 ${HARBOR_READY_TIMEOUT}초 내에 Ready 상태가 되지 않았습니다."
  red "  kubectl rollout status deployment/harbor-core -n ${BUILD_NAMESPACE} 로 상태를 확인하세요."
  exit 1
fi
if ! kubectl rollout status deployment/harbor-registry \
    -n "${BUILD_NAMESPACE}" \
    --timeout="${HARBOR_READY_TIMEOUT}s"; then
  red "harbor-registry가 ${HARBOR_READY_TIMEOUT}초 내에 Ready 상태가 되지 않았습니다."
  red "  kubectl rollout status deployment/harbor-registry -n ${BUILD_NAMESPACE} 로 상태를 확인하세요."
  exit 1
fi
info "Harbor 준비 완료 (core + registry 모두 Available)"

# ---- 8. 이전 Job 삭제 (있으면) ---------------------------------------------
if kubectl get job "${JOB_NAME}" -n "${BUILD_NAMESPACE}" &>/dev/null; then
  info "이전 Job 삭제: ${JOB_NAME}"
  kubectl delete job "${JOB_NAME}" -n "${BUILD_NAMESPACE}" --ignore-not-found=true
  # Pods가 Terminating에서 벗어날 때까지 잠시 대기
  sleep 5
fi

# ---- 9. Job manifest 적용 (domain placeholder 치환) -----------------------
info "Kaniko Job 적용: destination=${HARBOR_DESTINATION}"
printf '%s\n' "${RENDERED_JOB_YAML}" | kubectl apply -f -

# ---- 10. Job 완료 대기 -------------------------------------------------------
info "Kaniko 빌드 대기 중 (최대 ${JOB_TIMEOUT}초)..."
info "  로그 확인: kubectl logs -n ${BUILD_NAMESPACE} -l app.kubernetes.io/name=${JOB_NAME} -f"

# Job Pod이 생성될 때까지 대기 (Kaniko executor 이미지 pull 포함)
POD_WAIT=0
while [[ ${POD_WAIT} -lt 120 ]]; do
  POD_PHASE=$(kubectl get pods -n "${BUILD_NAMESPACE}" \
    -l "app.kubernetes.io/name=${JOB_NAME}" \
    -o jsonpath='{.items[0].status.phase}' 2>/dev/null || echo "")
  if [[ -n "${POD_PHASE}" ]] && [[ "${POD_PHASE}" != "Pending" ]]; then
    break
  fi
  sleep 5
  POD_WAIT=$((POD_WAIT + 5))
done

# Job 성공/실패 대기
if kubectl wait \
    --for=condition=complete \
    job/"${JOB_NAME}" \
    -n "${BUILD_NAMESPACE}" \
    --timeout="${JOB_TIMEOUT}s" 2>/dev/null; then
  green ""
  green "[완료] Kaniko 빌드 성공!"
  green "  이미지: ${HARBOR_DESTINATION}"
  IMAGE_DIGEST="$(kubectl get pods -n "${BUILD_NAMESPACE}" \
    -l "job-name=${JOB_NAME}" \
    --field-selector=status.phase=Succeeded \
    -o jsonpath='{.items[0].status.containerStatuses[?(@.name=="kaniko")].state.terminated.message}' 2>/dev/null || true)"
  # portal#23: the digest is the pushed image's identity — an empty/malformed value
  # here means the evidence record below would be lying, so fail instead of recording it.
  if [[ ! "${IMAGE_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    red "이미지 다이제스트 형식이 올바르지 않습니다: ${IMAGE_DIGEST:-empty}"
    exit 1
  fi
  green "  다이제스트: ${IMAGE_DIGEST}"

  # ---- 11. build-evidence(JSON) 기록 (portal#23 AC) -------------------------
  IMAGE_DIGEST_REF="${HARBOR_DESTINATION_PREFIX}@${IMAGE_DIGEST}"
  BASE_IMAGES_JSON="$(printf '%s\n' "${BASE_IMAGES_RAW}" | jq -R . | jq -s .)"
  mkdir -p "$(dirname "${BUILD_EVIDENCE_PATH}")"
  jq -n \
    --argjson schemaVersion 1 \
    --arg sourceRevision "${BUILD_GIT_SHA}" \
    --arg lockfileSha256 "${LOCKFILE_SHA256}" \
    --arg dockerfileSha256 "${DOCKERFILE_SHA256}" \
    --argjson baseImages "${BASE_IMAGES_JSON}" \
    --arg builderImage "${BUILDER_IMAGE}" \
    --arg gitHelperImage "${GIT_HELPER_IMAGE}" \
    --arg imageRef "${HARBOR_DESTINATION}" \
    --arg imageDigest "${IMAGE_DIGEST}" \
    --arg imageDigestRef "${IMAGE_DIGEST_REF}" \
    '{
      schemaVersion: $schemaVersion,
      sourceRevision: $sourceRevision,
      lockfileSha256: $lockfileSha256,
      dockerfileSha256: $dockerfileSha256,
      baseImages: $baseImages,
      builderImage: $builderImage,
      gitHelperImage: $gitHelperImage,
      imageRef: $imageRef,
      imageDigest: $imageDigest,
      imageDigestRef: $imageDigestRef,
      sbom: {status: "not-generated"},
      signature: {status: "not-signed"}
    }' > "${BUILD_EVIDENCE_PATH}"
  green "  Build evidence: ${BUILD_EVIDENCE_PATH}"
  exit 0
else
  # 실패 또는 타임아웃 — 로그 출력
  red ""
  red "[실패] Kaniko 빌드 실패 또는 타임아웃"
  red "  Job 상태:"
  kubectl get job "${JOB_NAME}" -n "${BUILD_NAMESPACE}" || true
  red ""
  red "  Pod 로그 (마지막 50줄):"
  kubectl logs -n "${BUILD_NAMESPACE}" \
    -l "app.kubernetes.io/name=${JOB_NAME}" \
    --tail=50 2>/dev/null || red "  (로그 없음)"
  exit 1
fi
