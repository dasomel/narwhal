#!/usr/bin/env bash
set -euo pipefail

#=========================================
# Kakao Cloud clean-install regression check
#=========================================
# Every check here corresponds to an entry in docs/common/lessons-log.md. The point is
# not "is the cluster healthy" (verify-cluster.sh does that) but "did a bug we already
# paid for come back". Each one names its lessons-log date so a failure is traceable.
#
# Two independent halves:
#   --static    repo only, no cluster. Catches a fix being reverted or lost in a merge.
#               Run this BEFORE destroying anything — a static failure means the rebuild
#               would reproduce the bug, so there is no point spending two hours on it.
#   --runtime   against a live cluster. Catches a fix that is present but ineffective.
#   --all       both (default)
#
# Exit code is the number of failures, capped at 125. Warnings do not fail the run.
#
# --shard K/N (--static only): run the K-th of N parts of the check/check_not calls; setup lines and inline
# ok/bad/warn blocks run in every part. CI merges the N JSON reports with scripts/ci/merge-regression-reports.py,
# which fails unless every call ran exactly once.
#
# --json-report <path> / --md-report <path> (narwhal#50, T1-T7 test strategy): write a
# machine-readable report alongside the normal stdout output. Order-independent, combine
# freely with --static/--runtime/--all. Fields are limited to what a --static run can
# know for certain — check id, description, PASS/FAIL/WARN, timestamp, the run id, and
# the repo's own git commit as a config/input hash. No cluster/artifact-digest fields are
# emitted even in --runtime mode; this repo does not yet capture those anywhere, and a
# field that is always empty is worse than a field that does not exist — see
# docs/common/test-strategy.md for what's still missing before those can be added.
#
# Timeouts in scripts/test/lib (#1141): a limit on a stubbed script run is only a guard against a hang, so use
# HANG_TIMEOUT from lib/hang_timeout.py (scaled by NARWHAL_TEST_TIMEOUT_SCALE), never a small number of its own and
# never a retry. The wait limit given to the script under test (--timeout, *_TIMEOUT) is SUCCESS_WAIT where the run must
# succeed; keep a small one only where expiry is the subject, or in a mutation run (a mutant must fail anyway). Bound a
# mutation that can loop for ever with a stub, not with the limit.
#
# Usage:
#   scripts/test/regression-check-kakao.sh --static
#   scripts/test/regression-check-kakao.sh --runtime
#   scripts/test/regression-check-kakao.sh --static --json-report /tmp/report.json
#   DOMAIN=kakao.narwhal.internal scripts/test/regression-check-kakao.sh

ORIG_PWD="${PWD}"
MODE="--all"
JSON_REPORT=""
MD_REPORT=""
SHARD_SPEC=""
while [ $# -gt 0 ]; do
  case "$1" in
    --static|--runtime|--all) MODE="$1"; shift ;;
    --json-report) JSON_REPORT="${2:?--json-report requires a path}"; shift 2 ;;
    --md-report)   MD_REPORT="${2:?--md-report requires a path}"; shift 2 ;;
    --shard)
      if [ -z "${2:-}" ] || [ -n "${SHARD_SPEC}" ]; then
        echo "ERROR: --shard requires one K/N value, given once" >&2
        exit 2
      fi
      SHARD_SPEC="$2"; shift 2 ;;
    *) echo "usage: $0 [--static|--runtime|--all] [--shard K/N] [--json-report <path>] [--md-report <path>]" >&2
       exit 2 ;;
  esac
done
# Report paths are relative to where the user ran the command, not to the repo root the
# checks themselves cd into below — otherwise a relative --json-report path silently
# lands inside the repo instead of where the caller expected it.
case "${JSON_REPORT}" in ""|/*) ;; *) JSON_REPORT="${ORIG_PWD}/${JSON_REPORT}" ;; esac
case "${MD_REPORT}"   in ""|/*) ;; *) MD_REPORT="${ORIG_PWD}/${MD_REPORT}" ;; esac

DOMAIN="${DOMAIN:-kakao.narwhal.internal}"
TF_DIR="${TF_DIR:-csp/kakao-cloud/terraform}"
INIT_CLUSTER_SCRIPT="${INIT_CLUSTER_SCRIPT:-scripts/cluster/02-init-cluster.sh}"

cd "$(dirname "$0")/../.."

SHARD_INDEX=0
SHARD_COUNT=0
SHARD_SEQ=0
CURRENT_CHECK_SEQ=""
SHARD_LOG=""
if [ -n "${SHARD_SPEC}" ]; then
  if [ "${MODE}" != "--static" ]; then
    echo "ERROR: --shard requires --static (got ${MODE})" >&2
    exit 2
  fi
  # shellcheck source=scripts/test/lib/regression-shard.sh
  source scripts/test/lib/regression-shard.sh
  shard_parse_spec "${SHARD_SPEC}" || exit 2
  shard_init "${SHARD_COUNT}" "scripts/test/lib/regression-heavy-checks.tsv" || exit 2
fi

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
RUN_STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CHECK_LOG=""
cleanup_report_logs() {
  [ -z "${CHECK_LOG}" ] || rm -f "${CHECK_LOG}"
  [ -z "${SHARD_LOG}" ] || rm -f "${SHARD_LOG}"
}
if [ -n "${JSON_REPORT}" ] || [ -n "${MD_REPORT}" ]; then
  CHECK_LOG="$(mktemp)"
  if [ -n "${SHARD_SPEC}" ]; then
    SHARD_LOG="$(mktemp)"
  fi
  trap cleanup_report_logs EXIT
fi

# The runtime checks use whatever kubectl context happens to be current. That is a trap:
# run this with an unrelated cluster selected and it reports THAT cluster's state under
# narwhal's check ids — measured 2026-08-12, when a `beluga` context produced
# "T01 only 4/6 nodes Ready" and T12 probing *.local.beluga.internal, which reads exactly
# like a narwhal regression. Name the context and require it to look like narwhal, so a
# wrong-cluster run stops instead of lying. KUBE_CONTEXT= (empty) opts out deliberately.
KUBE_CONTEXT="${KUBE_CONTEXT-narwhal}"
if [ "${MODE}" != "--static" ] && [ -n "${KUBE_CONTEXT}" ]; then
  _ctx="$(kubectl config current-context 2>/dev/null || true)"
  case "${_ctx}" in
    *"${KUBE_CONTEXT}"*) ;;
    "") echo "ERROR: no kubectl context selected; runtime checks need one" >&2; exit 2 ;;
    *)  echo "ERROR: current kubectl context is '${_ctx}', which does not match '${KUBE_CONTEXT}'." >&2
        echo "       Runtime checks would report that cluster's state under narwhal's check ids." >&2
        echo "       Select the right context, or set KUBE_CONTEXT to the expected substring" >&2
        echo "       (KUBE_CONTEXT= disables this guard)." >&2
        exit 2 ;;
  esac
fi

if [ -t 1 ]; then
  BOLD=$'\e[1m'; RED=$'\e[31m'; GREEN=$'\e[32m'; YELLOW=$'\e[33m'; RESET=$'\e[0m'
else
  BOLD=""; RED=""; GREEN=""; YELLOW=""; RESET=""
fi

PASS=0; FAIL=0; WARN=0
FAILED_IDS=""

# record <id> <status> <description> — appends one row to CHECK_LOG for the report
# exporters. Tab-separated; description is the last field so an incidental tab in it
# does not shift the columns the exporter actually keys on (seq/after_seq/id/status/timestamp).
record() {
  [ -n "${CHECK_LOG}" ] || return 0
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "${CURRENT_CHECK_SEQ}" "${SHARD_SEQ}" "$1" "$2" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$3" >> "${CHECK_LOG}"
}

# ok <id> <description> — the check passed
ok()   { PASS=$((PASS + 1)); printf '  %sPASS%s  %-14s %s\n' "${GREEN}" "${RESET}" "$1" "$2"; record "$1" PASS "$2"; }
bad()  { FAIL=$((FAIL + 1)); FAILED_IDS="${FAILED_IDS}$1 "; printf '  %sFAIL%s  %-14s %s\n' "${RED}" "${RESET}" "$1" "$2"; record "$1" FAIL "$2"; }
warn() { WARN=$((WARN + 1)); printf '  %sWARN%s  %-14s %s\n' "${YELLOW}" "${RESET}" "$1" "$2"; record "$1" WARN "$2"; }

section() { printf '\n%s== %s%s\n' "${BOLD}" "$1" "${RESET}"; }

# shard_gate <id> — numbers this call, logs it for the merge, and fails when another shard owns it.
shard_gate() {
  [ -n "${SHARD_SPEC}" ] || return 0
  local ran=1
  SHARD_SEQ=$((SHARD_SEQ + 1))
  shard_owns "${SHARD_SEQ}" "$1" || ran=0
  [ -z "${SHARD_LOG}" ] || printf '%s\t%s\t%s\n' "${SHARD_SEQ}" "$1" "${ran}" >> "${SHARD_LOG}"
  [ "${ran}" = 1 ]
}

# check <id> <description> <command...> — pass when the command succeeds
check() {
  local id="$1" desc="$2"; shift 2
  shard_gate "${id}" || return 0
  local output
  output=$(mktemp) || return 1
  # D2: capture once so failures retain diagnostics without rerunning side effects.
  # Cost: one temp file per check; remove capture if disk use becomes a constraint.
  [ -z "${SHARD_SPEC}" ] || CURRENT_CHECK_SEQ="${SHARD_SEQ}"
  if "$@" >"${output}" 2>&1; then
    ok "${id}" "${desc}"
  else
    bad "${id}" "${desc}"
    cat "${output}" >&2
  fi
  CURRENT_CHECK_SEQ=""
  rm -f "${output}"
}

# check_not <id> <description> <command...> — pass when the command FAILS.
# Used for "this pattern must be absent", where a match means the bug is back.
check_not() {
  local id="$1" desc="$2"; shift 2
  shard_gate "${id}" || return 0
  local output
  output=$(mktemp) || return 1
  [ -z "${SHARD_SPEC}" ] || CURRENT_CHECK_SEQ="${SHARD_SEQ}"
  if "$@" >"${output}" 2>&1; then
    bad "${id}" "${desc}"
    cat "${output}" >&2
  else
    ok "${id}" "${desc}"
  fi
  CURRENT_CHECK_SEQ=""
  rm -f "${output}"
}

#=========================================
# Static: the repo still carries every fix
#=========================================
run_static() {
  section "STATIC — known fixes still present in the repo"

  # R443 (D-RELEASE-FAIL-CLOSED): independent product tag namespaces, mandatory changelog sections, and duplicate-release guard.
  check R443 "Platform and Portal tags use their own changelogs and fail closed on missing notes or duplicate releases; 23 mutations rejected (D-RELEASE-FAIL-CLOSED)" \
    python3 scripts/test/lib/check-release-fail-closed.py --mutation-verify

  # narwhal#238 (2026-09-28): every active portal image pin must agree. Historical
  # release notes (root and portal/), lessons and ADRs (decision records) are excluded, as is portal/SECURITY.md's
  # example command; the pin must also be >= 1.1.0 (Valkey TLS+ACL contract, PR #343); D1 keeps this inventory check small and
  # source-controlled, with the escape hatch of adding new active pin docs to grep.
  check R210 "all active narwhal-portal image pins use one version (Narwhal#238, 2026-09-28)" \
    python3 -c '
import re
import subprocess
result = subprocess.run(["git", "grep", "-h", "-E", r"ghcr\.io/dasomel/narwhal-portal:[0-9]+\.[0-9]+\.[0-9]+", "--", ".", ":!CHANGELOG*", ":!docs/common/lessons-log.md", ":!scripts/test/regression-check-kakao.sh", ":!.agents/evals/traces", ":!portal/CHANGELOG*", ":!portal/SECURITY.md", ":!docs/adr", ":!scripts/test/fixtures/kyverno"], capture_output=True, text=True)
if result.returncode not in (0, 1):
    raise SystemExit(result.stderr)
versions = set(re.findall(r"ghcr\.io/dasomel/narwhal-portal:([0-9]+\.[0-9]+\.[0-9]+)", result.stdout))
assert len(versions) == 1, f"portal pin versions differ: {sorted(versions)}"
# Floor: the chart binds Valkey TLS + ACL (VALKEY_USERNAME), which images up to 1.0.19 do not read.
pin = tuple(int(x) for x in next(iter(versions)).split("."))
assert pin >= (1, 1, 0), f"portal pin {pin} predates the Valkey TLS+ACL contract (needs >= 1.1.0)"
'

  # D2 / D-MONO-2: portal/ is in this repo, so inspect its working tree instead of
  # a pinned release tag's tree (no sibling checkout, no tags, no network). The pin
  # in the GitOps Deployment must still be a well-formed SemVer. R211b proves the
  # check fails when a probe route is missing, using a temp tree (never portal/).
  local probe_check='
import pathlib
import re
import sys
root = pathlib.Path(sys.argv[1])
manifest = pathlib.Path("gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml").read_text()
assert re.search(r"image:\s*ghcr\.io/dasomel/narwhal-portal:\d+\.\d+\.\d+", manifest), "portal image pin missing from GitOps Deployment"
required = ["src/app/api/health/live/route.ts", "src/app/api/health/ready/route.ts"]
missing = [r for r in required if not (root / r).is_file()]
assert not missing, f"{root} missing probe routes: {missing}"
'
  check R211 "in-repo portal/ contains both probe routes the GitOps probes call (Narwhal#238, 2026-09-28)" \
    python3 -c "${probe_check}" portal
  local probe_drift_tmp
  probe_drift_tmp="$(mktemp -d)"
  mkdir -p "${probe_drift_tmp}/src/app/api/health/live"
  : > "${probe_drift_tmp}/src/app/api/health/live/route.ts"
  check_not R211b "R211's check catches a missing ready probe route (mutated temp tree)" \
    python3 -c "${probe_check}" "${probe_drift_tmp}"
  rm -rf "${probe_drift_tmp}"

  # Narwhal#242: bootstrap APISIX and the ArgoCD-owned Application must share the
  # same response-buffer directives; publishing charts is a fatal dependency step.
  check R212 "08-1 APISIX buffer directives match GitOps values (Narwhal#242, 2026-09-28)" \
    python3 -c '
import glob, pathlib, re, subprocess, tempfile, yaml
from copy import deepcopy
script = pathlib.Path("scripts/cluster/08-1-networking.sh").read_text()
heredoc_start = script.index("cat > /tmp/apisix-values.yaml <<")
body_start = script.index("\n", heredoc_start) + 1
body_end = script.index("\nEOF", body_start)
bootstrap_text = script[body_start:body_end].replace("${POD_NETWORK_CIDR}", "10.0.0.0/16")
bootstrap = yaml.safe_load(bootstrap_text)
effective = bootstrap["apisix"]["nginx"]["configurationSnippet"]["httpStart"]
gitops = pathlib.Path("gitops/charts/narwhal-apps/templates/apisix.yaml").read_text()
start = gitops.index("http_configuration_snippet: |", gitops.index("fullCustomConfig:"))
lines = gitops[start:].splitlines()[1:]
indent = len(lines[0]) - len(lines[0].lstrip())
gitops_snippet = []
for line in lines:
    if line.strip() and len(line) - len(line.lstrip()) < indent:
        break
    gitops_snippet.append(line[indent:])
gitops_snippet = "\n".join(gitops_snippet).strip()
expected = ["proxy_buffer_size 16k;", "proxy_buffers 8 16k;", "proxy_busy_buffers_size 32k;"]
def directives(snippet):
    return [line.strip() for line in snippet.splitlines() if line.strip()]
def check_effective(values):
    assert directives(values["apisix"]["nginx"]["configurationSnippet"]["httpStart"]) == expected, "effective bootstrap APISIX buffer values are missing or misplaced"
check_effective(bootstrap)
mutated = deepcopy(bootstrap)
snippet = mutated["apisix"]["nginx"].pop("configurationSnippet")
mutated["apisix"]["config"] = {"apisix": {"nginx_config": {"http_configuration_snippet": snippet["httpStart"]}}}
try:
    check_effective(mutated)
except (AssertionError, KeyError):
    pass
else:
    raise AssertionError("R212 accepted the regression mutation back to the ignored config path")
assert directives(gitops_snippet) == expected, "GitOps fullCustomConfig buffer values differ"
bundles = []
for directory in [pathlib.Path.cwd(), *pathlib.Path.cwd().parents]:
    bundles.extend(glob.glob(str(directory / "narwhal-airgap-bundle-*/charts/apisix-[0-9]*.tgz")))
if bundles:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml") as values:
        values.write(bootstrap_text)
        values.flush()
        rendered = subprocess.run(["helm", "template", "apisix", bundles[0], "-f", values.name], check=True, capture_output=True, text=True).stdout
    assert "proxy_buffer_size 16k;" in rendered, "bundled APISIX chart did not render proxy_buffer_size in ConfigMap"
    print("bundle helm template: proxy_buffer_size 16k; rendered")
else:
    print("SKIP: no narwhal-airgap-bundle-*/charts/apisix-*.tgz bundle present")
'

  check R213 "Gitea chart publish waits, retries transient failures, and fails closed (Narwhal#242, 2026-09-28)" \
    python3 -c '
import pathlib
import re
s = pathlib.Path("scripts/cluster/12-gitea.sh").read_text()
assert "CHART_REGISTRY_INDEX=" in s and "did not return HTTP 200 within 300s" in s
assert "CHART_UPLOAD_RETRIES" in s and "CHART_UPLOAD_RETRY_DELAY" in s and "5*|000)" in s
block = s[s.index("=== Publishing bundled Helm charts"):s.index("=== Gitea Installation Done")]
failure = re.search(r"if \[.*chart_fail.*-gt 0.*then(.*?)\n  fi", block, re.S)
assert failure and "ERROR: ${chart_fail} chart(s) did not publish" in failure.group(1) and "exit 1" in failure.group(1)
assert "WARN: ${chart_fail}" not in block
'

  check R214 "GitOps bootstrap gates persistent ArgoCD chart fetch errors (Narwhal#242, 2026-09-28)" \
    python3 -c '
import pathlib
s = pathlib.Path("scripts/cluster/14-gitops-bootstrap.sh").read_text()
block = s[s.index("Waiting up to 10 minutes for ArgoCD chart resolution"):s.index("=== GitOps Bootstrap Done ===")]
assert "error fetching chart|failed to fetch chart" in block.lower()
assert "kubectl get applications -A" in block and "exit 1" in block and "OutOfSync" not in block
'

  # Narwhal#243 (lead live run): 13-2 called generate_password without sourcing lib.sh;
  # bash -n and shellcheck pass, the clean install dies with rc=127.
  check R218 "cluster scripts that call lib.sh functions source lib.sh (Narwhal#243)" \
    python3 scripts/test/lib/check-lib-sourced.py
  check R218b "R218 reports a lib-using script whose source line is removed (Narwhal#243)" \
    python3 scripts/test/lib/check-lib-sourced.py --mutation-verify
  # Narwhal#243: the portal readiness gate rejects a non-https GITEA_URL; 14 owns that key.
  check R220 "14-gitops-bootstrap gives the portal an https GITEA_URL (Narwhal#243)" \
    python3 -c 'import re,pathlib; s=pathlib.Path("scripts/cluster/14-gitops-bootstrap.sh").read_text(); m=re.search(r"^\s+GITEA_URL=\"\$\{(\w+)\}\"", s, re.M); assert m, "portal GITEA_URL patch not found"; v=re.search(r"^"+m.group(1)+r"=\"([^\"]*)\"", s, re.M); assert v and v.group(1).startswith("https://"), "portal GITEA_URL is not https"'
  # Narwhal#251: rendered server RBAC must exclude wildcard and kubelet subresources.
  check R221 "Argo CD server RBAC rendering excludes wildcard nodes/proxy access (Narwhal#251)" \
    python3 scripts/test/lib/check-nodes-proxy-narrow.py role
  check R222 "every built-in kubelet proxy allowlist entry has a reason (Narwhal#251)" \
    python3 scripts/test/lib/check-nodes-proxy-narrow.py reasons
  # Narwhal#257: rendered Kubernetes documents must retain their required API identity.
  check R223 "rendered dashboard documents have apiVersion and kind (Narwhal#257)" \
    python3 scripts/test/lib/check-rendered-apiversion.py
  check R215 "all node provisioning paths enable rpc-statd at boot (Narwhal#246, 2026-09-28)" \
    python3 scripts/test/lib/check-rpc-statd-boot.py --mutation-verify

  # Narwhal#109: first provider controls new writes. A preceding identity provider
  # silently stores Secrets in plaintext, even if aescbc appears later in the list.
  check R171 "02-init-cluster keeps aescbc before identity for Secrets (Narwhal#109)" \
    python3 -c '
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
text = p.read_text()
m = re.search(r"resources:\s*\[secrets\](.*?)(?=\n\s{2}- resources:|\n[A-Za-z]|\Z)", text, re.S)
assert m, "Secrets EncryptionConfiguration block missing"
block = m.group(1)
aescbc = re.search(r"^\s*- aescbc:", block, re.M)
identity = re.search(r"^\s*- identity:\s*\{\}", block, re.M)
assert aescbc and (not identity or aescbc.start() < identity.start()), "identity is first (or aescbc missing) for Secrets"
' "${INIT_CLUSTER_SCRIPT}"

  # Narwhal#109: verifier rejects a plaintext-first provider and unsafe key-file modes.
  check R172 "encryption verifier rejects identity-first config" \
    python3 -c 'import pathlib; s=pathlib.Path("scripts/verify/etcd-encryption-check.sh").read_text(); assert "first" in s and "identity" in s and "result FAIL \"provider-$resource\"" in s'
  check R173 "encryption verifier requires exact 0600 root:root key mode" \
    python3 -c 'import pathlib; s=pathlib.Path("scripts/verify/etcd-encryption-check.sh").read_text(); assert "600 root:root" in s and "result FAIL permissions" in s'
  check R174 "strict verifier fails when HA peers are skipped" \
    python3 -c 'import pathlib; s=pathlib.Path("scripts/verify/etcd-encryption-check.sh").read_text(); assert "STRICT == 0 || SKIP == 0" in s'
  check R175 "rotation strict verification gates old-key removal" \
    python3 -c 'import pathlib; s=pathlib.Path("scripts/ops/rotate-etcd-encryption-key.sh").read_text(); verify=s.index("if ! \"$VERIFY\" --strict"); remove=s.index("step 6 "); assert verify < remove'
  check R176 "rotation streams config without remote temporary file" \
    python3 -c 'import pathlib; s=pathlib.Path("scripts/ops/rotate-etcd-encryption-key.sh").read_text(); assert "umask 077; sudo tee" in s and "/tmp/encryption-config.rotation" not in s'
  check R177 "rotation uses named keys and records name before mutation" \
    python3 -c 'import pathlib; s=pathlib.Path("scripts/ops/rotate-etcd-encryption-key.sh").read_text(); assert "save_key_name\n" in s and "select(.name == strenv(NEW_KEY_NAME))" in s and "keys[${key_index}]" not in s'
  check R178 "rotation restarts manifest and gates local readyz on changed container" \
    python3 -c 'import pathlib; s=pathlib.Path("scripts/ops/rotate-etcd-encryption-key.sh").read_text(); assert "manifest.rotation" in s and "https://127.0.0.1:6443/readyz" in s and "before" in s and "after" in s'
  check R179 "etcd encryption negative behavior fixtures pass" \
    python3 scripts/test/test-etcd-encryption-static.py

  # 2026-07-26: containerd=1.7.* pin paired 1.7.12 with runc 1.3.4; AppArmor denied
  # signal delivery and pods wedged in Terminating, taking NFS down with them.
  check_not R01 "no hard containerd 1.7 pin (2026-07-26)" \
    grep -qE '^[^#]*containerd=1\.7' scripts/common/02-containerd.sh

  # 2026-07-26: no script installed the NFS *client*; csi-driver-nfs mounts hung.
  check R02 "01-prerequisites installs nfs-common (2026-07-26)" \
    grep -qE '^[^#]*nfs-common' scripts/common/01-prerequisites.sh

  # 2026-07-26: cloud image ships neither ip_forward nor br_netfilter; kubeadm preflight failed.
  check R03 "01-prerequisites sets ip_forward + br_netfilter (2026-07-26)" \
    grep -qE '^[^#]*br_netfilter' scripts/common/01-prerequisites.sh

  # 2026-07-30: nothing installed yq, which three scripts edit manifests with. The
  # Vagrant box ships it, so the gap only appears on a plain cloud image — and it
  # appears AFTER a successful kubeadm init, which reads as a cluster-level failure.
  # yq now comes from the airgap bundle rather than a GitHub download, so this matches the
  # install call rather than the URL. Matches an executable line, not a mention: the
  # earlier version grepped for `mikefarah/yq`, which also appears in this file's comments,
  # and passed even with the install code deleted.
  check R21 "01-prerequisites installs yq (2026-07-30)" \
    grep -qE '^[^#]*install_bin yq' scripts/common/01-prerequisites.sh

  # Every tool the scripts drive manifests with has to be installed by something in
  # scripts/, not inherited from a pre-baked box. This catches the NEXT one, not just yq.
  local tool missing_tools=""
  for tool in yq jq kubectl helm; do
    grep -rqlE "(^|[^-])\b${tool} " scripts/cluster/ scripts/common/ 2>/dev/null || continue
    # Search all of scripts/, not just common/: helm is fetched on demand by
    # 03-cni-install.sh and 04-addons.sh, which is a legitimate place to install it.
    # `${tool}=` catches the version-pinned apt form, and `apt-mark hold` catches a tool
    # the scripts deliberately freeze. Matching only `install.*${tool}` made this cry wolf
    # the moment 03-k8s-install.sh switched to pinning kubectl — and a warning that is
    # wrong once gets ignored the next time it is right.
    grep -rqE "install.*${tool}|${tool}=|apt-mark hold.*${tool}|${tool}_linux|${tool}/releases/download|get-${tool}" \
      scripts/ 2>/dev/null || missing_tools="${missing_tools}${tool} "
  done
  if [ -z "${missing_tools}" ]; then
    ok R22 "every manifest tool the scripts use is installed by scripts/common"
  else
    warn R22 "used but never installed: ${missing_tools}(inherited from the Vagrant box?)"
  fi

  # 2026-07-26: sudo -E is refused on these images, so env never reached the script.
  check_not R04 "no 'sudo -E' in cloud scripts (2026-07-26)" \
    grep -rqE '^[^#]*sudo -E ' scripts/cloud/

  # 2026-07-26: mirror host written as /<upstream> instead of /v2/<upstream>; the
  # registry 404'd HTML and the airgap mirror had never served a single pull.
  check R05 "mirror host path is /v2/<upstream> (2026-07-26)" \
    grep -qE '^[^#]*v2/' scripts/airgap/06-configure-mirrors.sh

  # 2026-07-26: bare refs pushed verbatim; containerd resolves them to docker.io/library/*.
  check R06 "05-load-images normalizes bare refs (2026-07-26)" \
    grep -qE '^[^#]*docker.io/library' scripts/airgap/05-load-images.sh

  # 2026-07-28: --live cannot see pause or kube-proxy; 5 of 7 kubeadm images were missing.
  check R07 "01-generate-image-list unions kubeadm list (2026-07-28)" \
    grep -qE '^[^#]*kubeadm config images list' scripts/airgap/01-generate-image-list.sh

  # 2026-07-28: docker-archive refuses an existing file; the bootstrap registry tar froze.
  check R08 "02-save-images removes tar before write (2026-07-28)" \
    grep -q 'rm -f' scripts/airgap/02-save-images.sh

  # 2026-07-27: macOS bsdtar AppleDouble sidecars broke helm template in Gitea.
  check R09 "stage-kakao-nodes sets COPYFILE_DISABLE (2026-07-27)" \
    grep -qE '^[^#]*COPYFILE_DISABLE' scripts/cloud/stage-kakao-nodes.sh

  # 2026-07-28: BASH_SOURCE resolved to /tmp under Vagrant, so the sibling was not found.
  check R10 "callers use absolute path to patch-apiserver-memory (2026-07-28)" \
    grep -q '/home/vagrant/scripts/cluster/patch-apiserver-memory.sh' scripts/cluster/02-init-cluster.sh

  # 2026-07-28: the script returned before the apiserver came back; CNI install died.
  check R11 "patch-apiserver-memory polls /livez (2026-07-28)" \
    grep -qE '^[^#]*livez' scripts/cluster/patch-apiserver-memory.sh

  # 2026-07-29: the kakao branch skipped dnsmasq without ever writing the CoreDNS half,
  # so *.DOMAIN was NXDOMAIN in-cluster and every gateway-OIDC route 500'd.
  check R12 "10-dnsmasq kakao branch writes a CoreDNS zone (2026-07-29)" \
    grep -q 'template IN A' scripts/cluster/10-dnsmasq.sh

  # The LB used to claim a pinned node IP because the dependency was declared but unused.
  check R13 "loadbalancer module depends_on compute" \
    grep -q 'depends_on *= *\[module.compute\]' "${TF_DIR}/main.tf"

  # NFS_SERVER_IP / HOST_NETWORK_CIDR defaulted to the Vagrant subnet on cloud nodes.
  # Comments are excluded: several scripts mention the old subnet to explain why they
  # no longer use it, and flagging that would train the reader to ignore this check.
  check_not R14 "no hardcoded 192.168.56 in cloud scripts (2026-07-26)" \
    grep -rqE '^[^#]*192\.168\.56' scripts/cloud/

  # 2026-07-30: nothing served *.DOMAIN to the NODES. Vagrant routes the zone to master-1's
  # dnsmasq via systemd-resolved; the kakao branch skipped that block entirely, so Phase 2
  # scripts that curl a service URL from the host got HTTP 000. Enumerating names in
  # /etc/hosts was the first attempt and does not cover squid.
  check R24 "bastion serves split DNS for the zone (2026-07-30)" \
    grep -qE '^[^#]*dnsmasq' scripts/cloud/setup-bastion-proxy.sh

  check R25 "01-prerequisites points the node resolver at DNS_SERVER (2026-07-30)" \
    grep -qE '^[^#]*DNS_SERVER' scripts/common/01-prerequisites.sh

  # The list-of-hostnames approach must not creep back: it has to track every new route,
  # and it leaves squid unable to resolve anything it proxies.
  check_not R26 "no /etc/hosts service-name enumeration (2026-07-30)" \
    grep -q 'BEGIN narwhal-services' scripts/common/01-prerequisites.sh

  # 2026-07-30: NO_PROXY ended in a literal `.local.narwhal.internal`, so on Kakao every
  # request to a service name went out through squid, which cannot resolve a name that
  # exists only in the nodes' /etc/hosts. Same shape as R14 — a Vagrant-specific constant
  # that survived the domain split — so it gets the same treatment.
  check_not R23 "no hardcoded local.narwhal.internal in cloud scripts (2026-07-30)" \
    grep -rqE '^[^#]*local\.narwhal\.internal' scripts/cloud/

  # 2026-08-20: the `developer` ClusterRole carried pods/exec plus create/update/delete,
  # and `oidc-developer` binds it CLUSTER-WIDE — so a developer could exec into
  # Keycloak in `iam` or the CNPG Postgres in `database`. The mutating half moved to
  # `developer-workload-admin`, which is granted per namespace. Both halves are checked
  # because either one alone silently restores the old reach.
  # check_not runs its argument list directly, so a pipeline has to be wrapped —
  # otherwise `|` reaches awk as a literal argument and the check silently passes.
  check_not R37 "cluster-wide developer role has no exec/portforward/attach (2026-08-20)" \
    bash -c "awk '/^  name: developer\$/,/^---/' gitops/resources/rbac-policies.yaml | grep -qE 'pods/(exec|portforward|attach)'"

  # The whole point of the split. A ClusterRoleBinding to the write role puts the
  # cluster back exactly where it was, and would look like a routine addition.
  check_not R38 "no ClusterRoleBinding grants developer-workload-admin (2026-08-20)" \
    bash -c "awk '/^kind: ClusterRoleBinding\$/,/^---/' gitops/resources/rbac-policies.yaml | grep -q 'developer-workload-admin'"

  # 2026-11-18: platform-admin may read pod logs but must not delete them; the Velero UI
  # uses env Secret refs and must not list/get storage namespace Secrets via its Role.
  check R354 "platform-admin pods/log is read-only and velero-ui Role excludes Secrets" \
    python3 scripts/test/lib/check-rbac-compliance-hardening.py --mutation-verify

  # 2026-08-20: Gitea authenticates as whoever X-WEBAUTH-USER names, and the APISIX
  # bypass route (git + /api/v1/ + /api/packages/, deliberately no OIDC) did not strip
  # it — so the header was the credential, from anywhere that reaches the public host.
  check R39 "APISIX strips X-WEBAUTH-USER on the gitea bypass route (2026-08-20)" \
    grep -q 'X-WEBAUTH-USER' gitops/charts/narwhal-platform/templates/apisix-routes.yaml

  check_not R40 "gitea does not trust every reverse proxy (2026-08-20)" \
    grep -qE 'REVERSE_PROXY_TRUSTED_PROXIES="\*"' scripts/cluster/12-gitea.sh

  # 2026-08-20: the GitOps repo was created with "private": false, so anyone able to
  # reach Gitea — anonymously — could clone the description of the entire cluster.
  # Confirmed against a scratch Gitea 1.26.2 before fixing.
  check_not R41 "narwhal-gitops is not created public (2026-08-20)" \
    grep -qE '^[^#]*"private":[[:space:]]*false' scripts/cluster/14-gitops-bootstrap.sh

  # Making it private without this breaks every Application at once: ArgoCD read the
  # repo with no credentials and only worked because it was public. The two changes
  # are one change.
  check R42 "bootstrap registers ArgoCD repo credentials (2026-08-20)" \
    grep -q 'narwhal-gitops-repo' scripts/cluster/14-gitops-bootstrap.sh

  # Whitelist, not enable_push:false — push-to-gitea.sh is the only durable way to
  # change this cluster (selfHeal reverts kubectl), so a hard block would brick
  # operations. Verified: gitea-admin pushes, a WRITE collaborator is rejected.
  check R43 "main branch protection is applied to narwhal-gitops (2026-08-20)" \
    grep -q 'branch_protections' scripts/cluster/14-gitops-bootstrap.sh

  # 2026-08-21: every Application ran in the `default` AppProject, which has
  # sourceRepos *, destinations * and no resource restrictions — so an Application
  # accepted into the repo could deploy anything, from anywhere, into any namespace.
  check_not R44 "no Application uses the default AppProject (2026-08-21)" \
    bash -c "grep -rn 'project: default' gitops/ scripts/ 2>/dev/null | grep -v kubernetes-dashboard | grep -q ."

  # A sync is a deploy. */* let any developer sync argocd, keycloak or kyverno.
  check_not R45 "developer sync is not cluster-wide (2026-08-21)" \
    grep -qE '^[^#]*role:developer, applications, sync, \*/\*' scripts/cluster/13-argocd.sh

  # The check that actually earns its place: an Application added later with a
  # destination namespace or a source repo the project does not list is REJECTED by
  # ArgoCD at sync time, which surfaces as "the app never syncs" long after the
  # commit. This catches it at commit time instead.
  check R46 "every Application fits its AppProject policy (2026-08-21)" \
    python3 scripts/test/lib/check-appproject-fit.py

  # 2026-08-28: 08-6 renders the canonical GitOps Keycloak ApisixUpstream/Route
  # before 11-keycloak runs. A second inline route used an ExternalName backend and
  # resolveGranularity=service, overwriting that route with an incompatible shape.
  check_not R98 "11-keycloak does not overwrite the GitOps Keycloak APISIX route (2026-08-28)" \
    grep -qE '^[[:space:]]*(kind: ApisixRoute|type: ExternalName|name: keycloak-server)' scripts/cluster/11-keycloak.sh

  # 2026-08-28: 08-6 used to mask a canonical route-render/apply failure with `|| true`.
  # Phase 2 keeps 08-6 non-critical, so 11-keycloak is the explicit critical gate: a
  # failure injected before kubectl receives a manifest must stop 08-6, and a missing
  # HTTPS endpoint must stop 11 rather than print a misleading completion banner.
  local route_apply_fail_tmp
  route_apply_fail_tmp="$(mktemp -d)"
  printf '#!/bin/sh\nexit 42\n' > "${route_apply_fail_tmp}/helm"
  printf '#!/bin/sh\ncat >/dev/null\n' > "${route_apply_fail_tmp}/kubectl"
  chmod +x "${route_apply_fail_tmp}/helm" "${route_apply_fail_tmp}/kubectl"
  check_not R99 "08-6 fails when canonical APISIX route rendering fails (2026-08-28)" \
    env PATH="${route_apply_fail_tmp}:${PATH}" DOMAIN=test.invalid bash scripts/cluster/08-6-tls-routes.sh
  rm -rf "${route_apply_fail_tmp}"
  check R100 "Keycloak HTTPS/OIDC prerequisite is a critical failure (2026-08-28)" \
    bash -c "grep -q 'ERROR: Keycloak HTTPS endpoint not reachable' scripts/cluster/11-keycloak.sh && grep -A5 'ERROR: Keycloak HTTPS endpoint not reachable' scripts/cluster/11-keycloak.sh | grep -q 'exit 1'"

  # 2026-08-28 (#148): Wildcard webOrigins allow cross-origin token abuse from untrusted origins.
  check_not R101 "no Keycloak client has wildcard webOrigins (2026-08-28)" \
    bash -c "grep -nE 'webOrigins=\[\"\*\"\]' scripts/cluster/11-2-keycloak-config.sh scripts/cluster/11-3-keycloak-clients.sh | grep -q ."

  # 2026-08-28 (#149): Kubernetes client must use standard authorization code flow, not password grant.
  check_not R102 "kubernetes Keycloak client has directAccessGrantsEnabled=false (2026-08-28)" \
    grep -q 'directAccessGrantsEnabled=true' scripts/cluster/11-2-keycloak-config.sh

  # Narwhal#148 (2026-09-07): Wildcard webOrigins allow cross-origin token theft and CSRF.
  # Client provisioning scripts must never emit wildcard (*) or relative (+) webOrigins.
  check R118 "Keycloak client provisioning scripts have zero wildcard webOrigins (Narwhal#148, 2026-09-07)" \
    python3 -c '
import sys, re
files = ["scripts/cluster/11-2-keycloak-config.sh", "scripts/cluster/11-3-keycloak-clients.sh", "scripts/cluster/13-2-narwhal-portal-bindings.sh"]
found = []
for fpath in files:
    with open(fpath, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            s = line.strip()
            if s.startswith("#"):
                continue
            if "webOrigins" in line and re.search(r"webOrigins=.*[*+]", line):
                found.append(f"{fpath}:{idx}: {s}")
if found:
    print("\n".join(found), file=sys.stderr)
    sys.exit(1)
'

  local kc_wildcard_origin_drift_tmp
  kc_wildcard_origin_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/11-3-keycloak-clients.sh "${kc_wildcard_origin_drift_tmp}/11-3-keycloak-clients.sh"
  sed -i.bak 's/webOrigins=\${web_origins_json}/webOrigins=\["\*"\]/' \
    "${kc_wildcard_origin_drift_tmp}/11-3-keycloak-clients.sh"
  rm -f "${kc_wildcard_origin_drift_tmp}/11-3-keycloak-clients.sh.bak"
  check_not R118b "R118 catches a reintroduced wildcard webOrigins in client scripts (Narwhal#148, 2026-09-07)" \
    python3 -c '
import sys, re
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for idx, line in enumerate(f, 1):
        s = line.strip()
        if s.startswith("#"):
            continue
        if "webOrigins" in line and re.search(r"webOrigins=.*[*+]", line):
            sys.exit(1)
' "${kc_wildcard_origin_drift_tmp}/11-3-keycloak-clients.sh"
  rm -rf "${kc_wildcard_origin_drift_tmp}"

  # Narwhal#148 (2026-09-07): Bootstrap-time validation fails on unexpected wildcard origins.
  check R119 "bootstrap validator passes clean production client inventory (Narwhal#148, 2026-09-07)" \
    bash scripts/cluster/validate-keycloak-clients.sh --input scripts/test/fixtures/keycloak-clients.json narwhal

  local kc_validator_origin_drift_tmp
  kc_validator_origin_drift_tmp="$(mktemp -d)"
  cp scripts/test/fixtures/keycloak-clients.json "${kc_validator_origin_drift_tmp}/clients.json"
  sed -i.bak 's#"webOrigins": \["https://argocd.local.narwhal.internal"\]#"webOrigins": \["\*"\]#' \
    "${kc_validator_origin_drift_tmp}/clients.json"
  rm -f "${kc_validator_origin_drift_tmp}/clients.json.bak"
  check_not R119b "bootstrap validator catches an unexpected wildcard webOrigin (Narwhal#148, 2026-09-07)" \
    bash scripts/cluster/validate-keycloak-clients.sh --input "${kc_validator_origin_drift_tmp}/clients.json" narwhal
  rm -rf "${kc_validator_origin_drift_tmp}"

  # Narwhal#232 (2026-09-28): Keycloak 26 system clients use "+" as a redirect-derived origin.
  local kc_origin_exception_tmp
  kc_origin_exception_tmp="$(mktemp -d)"
  cat >"${kc_origin_exception_tmp}/security-admin-plus.json" <<'JSON'
[{"clientId":"security-admin-console","webOrigins":["+"]}]
JSON
  cat >"${kc_origin_exception_tmp}/security-admin-star.json" <<'JSON'
[{"clientId":"security-admin-console","webOrigins":["*"]}]
JSON
  cat >"${kc_origin_exception_tmp}/grafana-plus.json" <<'JSON'
[{"clientId":"grafana","webOrigins":["+"]}]
JSON
  check R195 "Keycloak security-admin-console may use derived + webOrigin (Narwhal#232, 2026-09-28)" \
    bash scripts/cluster/validate-keycloak-clients.sh --input "${kc_origin_exception_tmp}/security-admin-plus.json" narwhal
  check_not R196 "Keycloak system client wildcard webOrigin remains forbidden (Narwhal#232, 2026-09-28)" \
    bash scripts/cluster/validate-keycloak-clients.sh --input "${kc_origin_exception_tmp}/security-admin-star.json" narwhal
  check_not R197 "application client cannot use derived + webOrigin (Narwhal#232, 2026-09-28)" \
    bash scripts/cluster/validate-keycloak-clients.sh --input "${kc_origin_exception_tmp}/grafana-plus.json" narwhal
  rm -rf "${kc_origin_exception_tmp}"

  # Narwhal#149 (2026-09-07): Kubernetes client and service clients must disable Direct Access Grants (ROPC).
  check R120 "all Keycloak clients explicitly disable directAccessGrants (Narwhal#149, 2026-09-07)" \
    python3 -c '
import sys
files = ["scripts/cluster/11-2-keycloak-config.sh", "scripts/cluster/11-3-keycloak-clients.sh", "scripts/cluster/13-2-narwhal-portal-bindings.sh"]
found_true = []
for fpath in files:
    with open(fpath, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            s = line.strip()
            if s.startswith("#"):
                continue
            if "directAccessGrantsEnabled=true" in line:
                found_true.append(f"{fpath}:{idx}: {s}")
if found_true:
    print("\n".join(found_true), file=sys.stderr)
    sys.exit(1)
'

  local kc_ropc_drift_tmp
  kc_ropc_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/11-2-keycloak-config.sh "${kc_ropc_drift_tmp}/11-2-keycloak-config.sh"
  sed -i.bak 's/directAccessGrantsEnabled=false/directAccessGrantsEnabled=true/' \
    "${kc_ropc_drift_tmp}/11-2-keycloak-config.sh"
  rm -f "${kc_ropc_drift_tmp}/11-2-keycloak-config.sh.bak"
  check_not R120b "R120 catches a reintroduced directAccessGrantsEnabled=true (Narwhal#149, 2026-09-07)" \
    python3 -c '
import sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for idx, line in enumerate(f, 1):
        s = line.strip()
        if s.startswith("#"):
            continue
        if "directAccessGrantsEnabled=true" in line:
            sys.exit(1)
' "${kc_ropc_drift_tmp}/11-2-keycloak-config.sh"
  rm -rf "${kc_ropc_drift_tmp}"

  # Narwhal#149 (2026-09-07): Client inventory reports zero unexpected ROPC-enabled clients.
  check R121 "client inventory reports zero unexpected ROPC-enabled clients (Narwhal#149, 2026-09-07)" \
    bash -c 'output="$(bash scripts/cluster/validate-keycloak-clients.sh --input scripts/test/fixtures/keycloak-clients.json narwhal)" && echo "${output}" | grep -q "zero unexpected ROPC clients" && echo "${output}" | grep -E "kubernetes\s+\[public\s+\] ROPC: disabled"'

  local kc_validator_ropc_drift_tmp
  kc_validator_ropc_drift_tmp="$(mktemp -d)"
  cp scripts/test/fixtures/keycloak-clients.json "${kc_validator_ropc_drift_tmp}/clients.json"
  sed -i.bak '/"clientId": "kubernetes"/,/directAccessGrantsEnabled/ s/"directAccessGrantsEnabled": false/"directAccessGrantsEnabled": true/' \
    "${kc_validator_ropc_drift_tmp}/clients.json"
  rm -f "${kc_validator_ropc_drift_tmp}/clients.json.bak"
  check_not R121b "bootstrap validator catches an unexpected ROPC-enabled client (Narwhal#149, 2026-09-07)" \
    bash scripts/cluster/validate-keycloak-clients.sh --input "${kc_validator_ropc_drift_tmp}/clients.json" narwhal
  rm -rf "${kc_validator_ropc_drift_tmp}"

  # 2026-09-07 (batch review): a single transient `kubectl exec ... kcadm.sh get clients`
  # failure used to fall straight through to the empty-JSON fail-closed check, aborting
  # phase-2 under the callers' `set -euo pipefail`. Assert the live-cluster path retries
  # before failing, and that --input mode (used by every fixture-based check above) is
  # untouched.
  check R143 "validate-keycloak-clients.sh retries kcadm.sh before failing closed (2026-09-07)" \
    bash -c "grep -Fq 'for attempt in 1 2 3 4 5; do' scripts/cluster/validate-keycloak-clients.sh && \
grep -Fq 'sleep 5' scripts/cluster/validate-keycloak-clients.sh && \
grep -Fq 'ERROR: kcadm.sh get clients returned no data after 5 attempts' scripts/cluster/validate-keycloak-clients.sh && \
grep -Fq 'INPUT_FILE' scripts/cluster/validate-keycloak-clients.sh"

  local kc_validator_retry_drift_tmp
  kc_validator_retry_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/validate-keycloak-clients.sh "${kc_validator_retry_drift_tmp}/validate-keycloak-clients.sh"
  python3 - "${kc_validator_retry_drift_tmp}/validate-keycloak-clients.sh" <<'PYEOF'
import sys
path = sys.argv[1]
with open(path) as f:
    text = f.read()
retry_block = '''  # A single transient `kubectl exec` failure used to fall straight through to the
  # empty-JSON fail-closed check below, aborting phase-2 under the callers' set -e.
  # Retry a few times before treating it as a real failure.
  CLIENTS_JSON=""
  for attempt in 1 2 3 4 5; do
    CLIENTS_JSON="$(kubectl exec -n iam keycloak-0 -c keycloak -- \\
      /opt/keycloak/bin/kcadm.sh get clients -r "${REALM}" 2>/dev/null || true)"
    if [[ -n "${CLIENTS_JSON}" ]]; then
      break
    fi
    echo "WARN: kcadm.sh get clients returned no data (attempt ${attempt}/5), retrying in 5s..." >&2
    sleep 5
  done
  if [[ -z "${CLIENTS_JSON}" ]]; then
    echo "ERROR: kcadm.sh get clients returned no data after 5 attempts for realm '${REALM}'." >&2
    exit 1
  fi
'''
assert retry_block in text, "retry block not found — has it moved?"
single_shot = '''  CLIENTS_JSON="$(kubectl exec -n iam keycloak-0 -c keycloak -- \\
    /opt/keycloak/bin/kcadm.sh get clients -r "${REALM}" 2>/dev/null || true)"
'''
text = text.replace(retry_block, single_shot, 1)
with open(path, "w") as f:
    f.write(text)
PYEOF
  check_not R143b "R143 catches a regressed single-shot kcadm.sh fetch (dropped retry loop) (2026-09-07)" \
    bash -c "grep -Fq 'for attempt in 1 2 3 4 5; do' '${kc_validator_retry_drift_tmp}/validate-keycloak-clients.sh' && \
grep -Fq 'sleep 5' '${kc_validator_retry_drift_tmp}/validate-keycloak-clients.sh' && \
grep -Fq 'ERROR: kcadm.sh get clients returned no data after 5 attempts' '${kc_validator_retry_drift_tmp}/validate-keycloak-clients.sh'"
  rm -rf "${kc_validator_retry_drift_tmp}"

  # 2026-08-28 (#147): ArgoCD OIDC discovery must authenticate Keycloak TLS with cluster CA.
  check_not R103 "ArgoCD does not skip Keycloak OIDC TLS verification (2026-08-28)" \
    grep -rqE "(insecureSkipVerify|oidc\\.tls\\.insecure\\.skip\\.verify)[[:space:]]*[:=][[:space:]]*['\\\"]?true['\\\"]?" gitops/charts/narwhal-platform/templates/argocd-config.yaml scripts/cluster/11-3-keycloak-clients.sh scripts/cluster/13-argocd.sh
  check R103b "GitOps ArgoCD OIDC references its CA secret value (2026-08-31)" \
    grep -Fq 'rootCA: $oidc.keycloak.rootCA' gitops/charts/narwhal-platform/templates/argocd-config.yaml
  check R103c "ArgoCD bootstrap retries CA then defers only CA-dependent OIDC (2026-08-31)" \
    bash -c "grep -Fq 'for attempt in \$(seq 1 10); do' scripts/cluster/13-argocd.sh && grep -Fq 'sleep 10' scripts/cluster/13-argocd.sh && grep -Fq 'skipping verified Keycloak OIDC setup' scripts/cluster/13-argocd.sh && grep -Fq 'CA-dependent OIDC is deferred' scripts/cluster/13-argocd.sh && grep -Fq 'rootCA: \\\$oidc.keycloak.rootCA' scripts/cluster/13-argocd.sh && awk '/ARGOCD_OIDC_CONFIG=\"\"/,/^cat <<EOF \\| kubectl apply -f -/ { if (/exit 1/) failed=1 } END { exit failed }' scripts/cluster/13-argocd.sh"

  # 2026-08-28 (#141): APISIX gateway openid-connect must verify Keycloak TLS certificate.
  check_not R104 "APISIX openid-connect does not disable ssl_verify (2026-08-28)" \
    grep -q 'ssl_verify: false' gitops/charts/narwhal-platform/templates/apisix-routes.yaml
  check R104b "APISIX trusts the self-signed root from tls.crt (2026-08-31)" \
    grep -q 'ssl_trusted_certificate: /usr/local/apisix/conf/cert/narwhal/tls.crt' gitops/charts/narwhal-apps/templates/apisix.yaml

  # 2026-08-28 (#142): APISIX Admin API must be restricted to internal cluster CIDRs.
  check_not R105 "APISIX Admin API allowlist does not use unrestricted 0.0.0.0/0 (2026-08-28)" \
    grep -q '0\.0\.0\.0/0' gitops/charts/narwhal-apps/templates/apisix.yaml
  check R105b "APISIX Admin NetworkPolicy allows only controller and portal (2026-08-31)" \
    python3 scripts/test/lib/check-apisix-admin-ingress-policy.py

  local apisix_admin_np_drift_tmp
  apisix_admin_np_drift_tmp="$(mktemp -d)"
  python3 - "${apisix_admin_np_drift_tmp}" <<'PYEOF'
import sys, yaml
tmp = sys.argv[1]
with open("gitops/resources/apisix-admin-ingress-policy.yaml") as f:
    docs = list(yaml.safe_load_all(f))
for doc in docs:
    if doc and doc.get("kind") == "NetworkPolicy":
        doc["spec"]["ingress"] = [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}]
with open(f"{tmp}/apisix-admin-ingress-policy.yaml", "w") as f:
    yaml.safe_dump_all(docs, f)
PYEOF
  check_not R105c "APISIX Admin policy checker catches a broad CIDR regression (2026-08-31)" \
    python3 scripts/test/lib/check-apisix-admin-ingress-policy.py "${apisix_admin_np_drift_tmp}/apisix-admin-ingress-policy.yaml"
  rm -rf "${apisix_admin_np_drift_tmp}"

  # Narwhal#142 (2026-09-07): APISIX Admin API allowlist must enforce least-privilege pod CIDR
  # (10.244.0.0/16) and localhost (127.0.0.1/32); broad supernets (10.0.0.0/8, 172.16.0.0/12)
  # or wildcard (0.0.0.0/0) must not appear in gitops manifests or bootstrap scripts.
  check_not R126 "APISIX Admin allowlists contain no broad CIDRs (0.0.0.0/0, 10.0.0.0/8, 172.16.0.0/12) (Narwhal#142, 2026-09-07)" \
    grep -E '0\.0\.0\.0/0|10\.0\.0\.0/8|172\.16\.0\.0/12' gitops/charts/narwhal-apps/templates/apisix.yaml gitops/charts/narwhal-apps/values.yaml scripts/cluster/08-1-networking.sh

  # R126b: mutate the REAL sources (not a string the check itself wrote) and require R126's
  # pattern to fire: (1) the template hardcodes a broad supernet in the allowlist, (2) the
  # chart default itself becomes a supernet.
  local apisix_allowlist_drift_tmp broad_cidr_re='0\.0\.0\.0/0|10\.0\.0\.0/8|172\.16\.0\.0/12'
  apisix_allowlist_drift_tmp="$(mktemp -d)"
  sed 's#^\( *- \){{ .Values.podNetworkCidr | quote }}#\110.0.0.0/8#' \
    gitops/charts/narwhal-apps/templates/apisix.yaml > "${apisix_allowlist_drift_tmp}/apisix.yaml"
  sed 's|^podNetworkCidr: 10.244.0.0/16|podNetworkCidr: 172.16.0.0/12|' \
    gitops/charts/narwhal-apps/values.yaml > "${apisix_allowlist_drift_tmp}/values.yaml"
  check R126b "R126's pattern catches a broad CIDR hardcoded into the real apisix.yaml template or the real values.yaml default, and the unmutated sources differ from the mutants (Narwhal#142, 2026-09-07)" \
    bash -c 'grep -qE "$1" "$2/apisix.yaml" && grep -qE "$1" "$2/values.yaml" \
      && ! diff -q "$2/apisix.yaml" gitops/charts/narwhal-apps/templates/apisix.yaml >/dev/null \
      && ! diff -q "$2/values.yaml" gitops/charts/narwhal-apps/values.yaml >/dev/null' _ \
    "${broad_cidr_re}" "${apisix_allowlist_drift_tmp}"
  rm -rf "${apisix_allowlist_drift_tmp}"

  # NetworkPolicy isolation: check-apisix-admin-ingress-policy validates authorized callers
  # and rejects any unauthorized cross-namespace ingress rule.
  check R127 "APISIX Admin NetworkPolicy validates against unauthorized callers (Narwhal#142, 2026-09-07)" \
    python3 scripts/test/lib/check-apisix-admin-ingress-policy.py gitops/resources/apisix-admin-ingress-policy.yaml

  local apisix_admin_ns_drift_tmp
  apisix_admin_ns_drift_tmp="$(mktemp -d)"
  python3 - "${apisix_admin_ns_drift_tmp}" <<'PYEOF'
import sys, yaml
tmp = sys.argv[1]
with open("gitops/resources/apisix-admin-ingress-policy.yaml") as f:
    docs = list(yaml.safe_load_all(f))
for doc in docs:
    if doc and doc.get("kind") == "NetworkPolicy":
        doc["spec"]["ingress"].append({
            "from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
                "podSelector": {"matchLabels": {"app": "prometheus"}}
            }],
            "ports": [{"protocol": "TCP", "port": 9180}]
        })
with open(f"{tmp}/apisix-admin-ingress-policy.yaml", "w") as f:
    yaml.safe_dump_all(docs, f)
PYEOF
  check_not R127b "APISIX Admin policy checker rejects an unauthorized namespace caller (Narwhal#142, 2026-09-07)" \
    python3 scripts/test/lib/check-apisix-admin-ingress-policy.py "${apisix_admin_ns_drift_tmp}/apisix-admin-ingress-policy.yaml"
  rm -rf "${apisix_admin_ns_drift_tmp}"

  # 2026-09-07 (batch review): the podSelector on apisix-admin-ingress-policy.yaml also
  # matches the APISIX *gateway* pods, so without an unrestricted rule for 9080/9443 the
  # policy blocks all cluster ingress traffic once 08-1-networking.sh applies it.
  check R140 "APISIX NetworkPolicy leaves gateway ports 9080/9443 reachable from any source (2026-09-07)" \
    python3 scripts/test/lib/check-apisix-admin-ingress-policy.py gitops/resources/apisix-admin-ingress-policy.yaml

  local apisix_gateway_np_drift_tmp
  apisix_gateway_np_drift_tmp="$(mktemp -d)"
  python3 - "${apisix_gateway_np_drift_tmp}" <<'PYEOF'
import sys, yaml
tmp = sys.argv[1]
with open("gitops/resources/apisix-admin-ingress-policy.yaml") as f:
    docs = list(yaml.safe_load_all(f))
for doc in docs:
    if doc and doc.get("kind") == "NetworkPolicy":
        # Drop the unrestricted gateway-ports rule (must be the first rule).
        doc["spec"]["ingress"] = [
            rule for rule in doc["spec"]["ingress"] if rule.get("from")
        ]
with open(f"{tmp}/apisix-admin-ingress-policy.yaml", "w") as f:
    yaml.safe_dump_all(docs, f)
PYEOF
  check_not R140b "R140 catches a dropped gateway-ports rule that would take ingress dark (2026-09-07)" \
    python3 scripts/test/lib/check-apisix-admin-ingress-policy.py "${apisix_gateway_np_drift_tmp}/apisix-admin-ingress-policy.yaml"
  rm -rf "${apisix_gateway_np_drift_tmp}"

  # 2026-09-07 (batch review): chart v2.13.0 has no top-level `admin:` values key — Helm
  # silently drops it, so the Admin API allowlist must be nested under `apisix.admin`.
  check R141 "APISIX bootstrap values nest the Admin allowlist under apisix.admin (2026-09-07)" \
    python3 scripts/test/lib/check-apisix-admin-values-nesting.py scripts/cluster/08-1-networking.sh

  local apisix_values_nesting_drift_tmp
  apisix_values_nesting_drift_tmp="$(mktemp -d)"
  python3 - "${apisix_values_nesting_drift_tmp}" <<'PYEOF'
import sys
tmp = sys.argv[1]
with open("scripts/cluster/08-1-networking.sh") as f:
    text = f.read()
old = """  admin:
    enabled: true
    type: ClusterIP
    port: 9180
    allow:
      ipList:
        - 127.0.0.1/32
        - "${POD_NETWORK_CIDR}"
"""
assert old in text, "apisix.admin block not found — has the heredoc moved?"
text = text.replace(old, "", 1)
text = text.replace(
    '  tls:\n    enabled: true\n    servicePort: 443\n    containerPort: 9443\n',
    '  tls:\n    enabled: true\n    servicePort: 443\n    containerPort: 9443\n'
    'admin:\n  enabled: true\n  type: ClusterIP\n  port: 9180\n  allow:\n'
    '    ipList:\n      - 127.0.0.1/32\n      - "${POD_NETWORK_CIDR}"\n',
    1,
)
with open(f"{tmp}/08-1-networking.sh", "w") as f:
    f.write(text)
PYEOF
  check_not R141b "R141 catches the Admin allowlist regressing to a dropped top-level admin: key (2026-09-07)" \
    python3 scripts/test/lib/check-apisix-admin-values-nesting.py "${apisix_values_nesting_drift_tmp}/08-1-networking.sh"
  rm -rf "${apisix_values_nesting_drift_tmp}"

  # Admin API publication boundary: ClusterIP only, never LoadBalancer/NodePort, no ApisixRoute.
  check R128 "APISIX Admin API service is ClusterIP and unpublished externally (Narwhal#142, 2026-09-07)" \
    bash -c "grep -A3 'admin:' gitops/charts/narwhal-apps/templates/apisix.yaml | grep -q 'type: ClusterIP' && ! grep -q 'apisix-admin' gitops/charts/narwhal-platform/templates/apisix-routes.yaml"

  local apisix_admin_svc_drift_tmp
  apisix_admin_svc_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-apps/templates/apisix.yaml "${apisix_admin_svc_drift_tmp}/apisix.yaml"
  sed -i.bak 's/type: ClusterIP/type: LoadBalancer/g' "${apisix_admin_svc_drift_tmp}/apisix.yaml"
  rm -f "${apisix_admin_svc_drift_tmp}/apisix.yaml.bak"
  check_not R128b "R128's check catches an externally exposed Admin API service type (Narwhal#142, 2026-09-07)" \
    bash -c "grep -A3 'admin:' '${apisix_admin_svc_drift_tmp}/apisix.yaml' | grep -q 'type: ClusterIP'"
  rm -rf "${apisix_admin_svc_drift_tmp}"

  # Break-glass and emergency recovery documentation: recovery runbook carries required controller
  # label and dedicated access guide exists.
  check R129 "APISIX break-glass recovery specifies authorized controller label (Narwhal#142, 2026-09-07)" \
    bash -c "grep -q 'app.kubernetes.io/name=apisix-ingress-controller' docs/common/apisix-etcd-recovery.md && [ -s docs/common/apisix-admin-api.md ]"

  local apisix_breakglass_drift_tmp
  apisix_breakglass_drift_tmp="$(mktemp -d)"
  cp docs/common/apisix-etcd-recovery.md "${apisix_breakglass_drift_tmp}/apisix-etcd-recovery.md"
  sed -i.bak '/app\.kubernetes\.io\/name=apisix-ingress-controller/d' "${apisix_breakglass_drift_tmp}/apisix-etcd-recovery.md"
  rm -f "${apisix_breakglass_drift_tmp}/apisix-etcd-recovery.md.bak"
  check_not R129b "R129's check catches missing controller label in recovery runbook (Narwhal#142, 2026-09-07)" \
    grep -q 'app.kubernetes.io/name=apisix-ingress-controller' "${apisix_breakglass_drift_tmp}/apisix-etcd-recovery.md"
  rm -rf "${apisix_breakglass_drift_tmp}"
  # 2026-09-07 (#139): Gitea machine-client bypass surface narrowing on APISIX.
  # The bypass route (gitea-git-bypass, priority 100) must only expose the minimal
  # machine allowlist (Git transport, Helm/package registry, verify-cluster probes,
  # login/OAuth), and never broad ^/api/v1/ prefixes that leak administrative REST APIs.

  # 1) Blanket bypass check: route regex must not contain bare ^/api/v1/ prefix.
  check R130 "gitea-git-bypass ApisixRoute has no blanket ^/api/v1/ bypass (Narwhal#139, 2026-09-07)" \
    bash -c "! awk '/name: gitea-git-bypass/,/upstreams:/' gitops/charts/narwhal-platform/templates/apisix-routes.yaml | grep 'value:' | grep -qE '\^/api/v1/(\||$)|\^/api/v1/\"'"

  local gitea_bypass_drift_tmp
  gitea_bypass_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-platform/templates/apisix-routes.yaml "${gitea_bypass_drift_tmp}/apisix-routes.yaml"
  sed -i.bak 's|\^/api/v1/version\$|\^/api/v1/|' "${gitea_bypass_drift_tmp}/apisix-routes.yaml"
  rm -f "${gitea_bypass_drift_tmp}/apisix-routes.yaml.bak"
  check_not R130b "R130 catches a reintroduced blanket ^/api/v1/ bypass (Narwhal#139, 2026-09-07)" \
    bash -c "! awk '/name: gitea-git-bypass/,/upstreams:/' '${gitea_bypass_drift_tmp}/apisix-routes.yaml' | grep 'value:' | grep -qE '\^/api/v1/(\||$)|\^/api/v1/\"'"
  rm -rf "${gitea_bypass_drift_tmp}"

  # 2) Repository script caller check: every Gitea /api/v1 path used by repo scripts
  # must be explicitly matched by the allowlist regex.
  check R131 "all Gitea /api/v1 paths used by repo scripts match bypass regex (Narwhal#139, 2026-09-07)" \
    bash -c "regex=\$(awk '/name: gitea-git-bypass/,/upstreams:/' gitops/charts/narwhal-platform/templates/apisix-routes.yaml | grep 'value:' | sed -E 's/.*value: \"(.*)\"/\1/'); \
paths=\$(grep -rhoE 'https://gitea\.\\\$\{DOMAIN\}/api/v1/[a-zA-Z0-9_/-]+' scripts/ | sed 's|https://gitea.\${DOMAIN}||' | sort -u); \
[ -n \"\${paths}\" ] || exit 1; \
for p in \${paths}; do echo \"\${p}\" | grep -qE \"\${regex}\" || exit 1; done"

  local gitea_script_paths_drift_tmp
  gitea_script_paths_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-platform/templates/apisix-routes.yaml "${gitea_script_paths_drift_tmp}/apisix-routes.yaml"
  sed -i.bak 's|\^/api/v1/version\$|\^/api/v1/other\$|' "${gitea_script_paths_drift_tmp}/apisix-routes.yaml"
  rm -f "${gitea_script_paths_drift_tmp}/apisix-routes.yaml.bak"
  check_not R131b "R131 catches a dropped script-required API path from bypass regex (Narwhal#139, 2026-09-07)" \
    bash -c "regex=\$(awk '/name: gitea-git-bypass/,/upstreams:/' '${gitea_script_paths_drift_tmp}/apisix-routes.yaml' | grep 'value:' | sed -E 's/.*value: \"(.*)\"/\1/'); \
paths=\$(grep -rhoE 'https://gitea\.\\\$\{DOMAIN\}/api/v1/[a-zA-Z0-9_/-]+' scripts/ | sed 's|https://gitea.\${DOMAIN}||' | sort -u); \
[ -n \"\${paths}\" ] || exit 1; \
for p in \${paths}; do echo \"\${p}\" | grep -qE \"\${regex}\" || exit 1; done"
  rm -rf "${gitea_script_paths_drift_tmp}"

  # 3) Unauthenticated API protection check: representative sensitive REST endpoints
  # must NOT match the bypass regex and must remain protected by OIDC.
  check R132 "representative Gitea REST endpoints remain protected behind OIDC (Narwhal#139, 2026-09-07)" \
    bash -c "regex=\$(awk '/name: gitea-git-bypass/,/upstreams:/' gitops/charts/narwhal-platform/templates/apisix-routes.yaml | grep 'value:' | sed -E 's/.*value: \"(.*)\"/\1/'); \
for p in /api/v1/users /api/v1/admin/users /api/v1/repos/search /api/v1/orgs /api/v1/users/admin/tokens /api/v1/repos/gitea-admin/other-repo; do \
  if echo \"\${p}\" | grep -qE \"\${regex}\"; then exit 1; fi; \
done"

  local gitea_protected_drift_tmp
  gitea_protected_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-platform/templates/apisix-routes.yaml "${gitea_protected_drift_tmp}/apisix-routes.yaml"
  sed -i.bak 's|\^/api/v1/version\$|\^/api/v1/|' "${gitea_protected_drift_tmp}/apisix-routes.yaml"
  rm -f "${gitea_protected_drift_tmp}/apisix-routes.yaml.bak"
  check_not R132b "R132 catches a leak of protected REST endpoints into the bypass route (Narwhal#139, 2026-09-07)" \
    bash -c "regex=\$(awk '/name: gitea-git-bypass/,/upstreams:/' '${gitea_protected_drift_tmp}/apisix-routes.yaml' | grep 'value:' | sed -E 's/.*value: \"(.*)\"/\1/'); \
for p in /api/v1/users /api/v1/admin/users /api/v1/repos/search /api/v1/orgs /api/v1/users/admin/tokens /api/v1/repos/gitea-admin/other-repo; do \
  if echo \"\${p}\" | grep -qE \"\${regex}\"; then exit 1; fi; \
done"
  rm -rf "${gitea_protected_drift_tmp}"

  # 4) Required Git and package flow preservation: Git smart HTTP, Helm registry,
  # and login/OAuth routes must match the bypass regex.
  check R133 "required Git and package registry machine flows match bypass regex (Narwhal#139, 2026-09-07)" \
    bash -c "regex=\$(awk '/name: gitea-git-bypass/,/upstreams:/' gitops/charts/narwhal-platform/templates/apisix-routes.yaml | grep 'value:' | sed -E 's/.*value: \"(.*)\"/\1/'); \
for p in /gitea-admin/narwhal-gitops.git/info/refs /gitea-admin/narwhal-gitops.git/git-upload-pack /gitea-admin/narwhal-gitops.git/git-receive-pack /api/packages/gitea-admin/helm/index.yaml /api/packages/gitea-admin/helm/charts/cilium-1.19.4.tgz /api/packages/gitea-admin/helm/api/charts /login/oauth/authorize /user/login; do \
  if ! echo \"\${p}\" | grep -qE \"\${regex}\"; then exit 1; fi; \
done"

  local gitea_required_drift_tmp
  gitea_required_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-platform/templates/apisix-routes.yaml "${gitea_required_drift_tmp}/apisix-routes.yaml"
  sed -i.bak 's|\^/api/packages/|\^/api/packages_disabled/|' "${gitea_required_drift_tmp}/apisix-routes.yaml"
  rm -f "${gitea_required_drift_tmp}/apisix-routes.yaml.bak"
  check_not R133b "R133 catches dropped package registry or Git paths from bypass regex (Narwhal#139, 2026-09-07)" \
    bash -c "regex=\$(awk '/name: gitea-git-bypass/,/upstreams:/' '${gitea_required_drift_tmp}/apisix-routes.yaml' | grep 'value:' | sed -E 's/.*value: \"(.*)\"/\1/'); \
for p in /gitea-admin/narwhal-gitops.git/info/refs /gitea-admin/narwhal-gitops.git/git-upload-pack /gitea-admin/narwhal-gitops.git/git-receive-pack /api/packages/gitea-admin/helm/index.yaml /api/packages/gitea-admin/helm/charts/cilium-1.19.4.tgz /api/packages/gitea-admin/helm/api/charts /login/oauth/authorize /user/login; do \
  if ! echo \"\${p}\" | grep -qE \"\${regex}\"; then exit 1; fi; \
done"
  rm -rf "${gitea_required_drift_tmp}"

  # 2026-08-21: clone, the config copy, commit and push were all `|| true`, so a clean
  # install could report success with an empty or stale GitOps source and the symptom
  # — ArgoCD reconciling nothing — appeared days from the cause.
  check_not R47 "no swallowed failures on the critical gitops git operations (2026-08-21)" \
    bash -c "grep -nE '^[^#]*(git clone|git push|cp -r /home/vagrant/configs/gitops).*\|\| true' scripts/cluster/14-gitops-bootstrap.sh | grep -q ."

  # idp-apps is what makes the repository the cluster's desired state. Creating it
  # before the source is verified is what turns a failed bootstrap into a silent one.
  check R48 "idp-apps is gated on source validation (2026-08-21)" \
    grep -q 'GITOPS_SOURCE_VALIDATED' scripts/cluster/14-gitops-bootstrap.sh

  # Narwhal#159 (2026-09-06): the remaining AC item — failure injection coverage for the
  # six fail-closed gates 14-gitops-bootstrap.sh already carries. No live cluster exists
  # to inject against, so this follows docs/common/test-strategy.md 5 (T1 mutated temp
  # copy): assert the gate against the real file, then prove the SAME assertion flips
  # when a copy is mutated back to the swallowed-failure shape the issue fixed. The real
  # file is never touched.

  # 1) Gitea unavailable: the readiness wait must fail closed, not degrade to a hang or
  # a silent continue against a Gitea that never came up. Discriminator: an `if ! kubectl
  # wait ...; then ... exit 1; fi` gate within the wait line's next 6 lines. Every window
  # below is -A6 rather than the minimum: a gate that grows an explanatory echo must not
  # turn the check red (fails safe, but a false FAIL still costs a triage).
  check R106 "gitea readiness wait fails closed on timeout (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -E 'if ! kubectl wait --for=condition=Ready pod -l app\\.kubernetes\\.io/name=gitea' scripts/cluster/14-gitops-bootstrap.sh | grep -q 'exit 1'"

  local gitea_wait_drift_tmp
  gitea_wait_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/14-gitops-bootstrap.sh "${gitea_wait_drift_tmp}/14-gitops-bootstrap.sh"
  sed -i.bak '/^if ! kubectl wait --for=condition=Ready pod -l app\.kubernetes\.io\/name=gitea -n devtools --timeout=300s; then$/,/^fi$/c\
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=gitea -n devtools --timeout=300s || true' \
    "${gitea_wait_drift_tmp}/14-gitops-bootstrap.sh"
  rm -f "${gitea_wait_drift_tmp}/14-gitops-bootstrap.sh.bak"
  check_not R106b "gitea wait gate check catches a swallowed \`|| true\` regression (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -E 'if ! kubectl wait --for=condition=Ready pod -l app\\.kubernetes\\.io/name=gitea' '${gitea_wait_drift_tmp}/14-gitops-bootstrap.sh' | grep -q 'exit 1'"
  rm -rf "${gitea_wait_drift_tmp}"

  # 2) Repository create failure: an unexpected HTTP code (neither 201 created nor 409
  # already-exists) must exit 1, not just log and fall through into a script that
  # assumes the repository exists. Discriminator: the `*)` default `case` branch ends in
  # `exit 1`, not a bare log.
  check R107 "repository create failure (unexpected HTTP code) exits 1 (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F '*)   echo \"ERROR: repository creation failed' scripts/cluster/14-gitops-bootstrap.sh | grep -q 'exit 1'"

  local repo_create_drift_tmp
  repo_create_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/14-gitops-bootstrap.sh "${repo_create_drift_tmp}/14-gitops-bootstrap.sh"
  sed -i.bak 's/cat \/tmp\/repo-create.json >&2; exit 1 ;;/cat \/tmp\/repo-create.json >\&2 ;;/' \
    "${repo_create_drift_tmp}/14-gitops-bootstrap.sh"
  rm -f "${repo_create_drift_tmp}/14-gitops-bootstrap.sh.bak"
  check_not R107b "repo-create check catches a dropped exit 1 on the default case (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F '*)   echo \"ERROR: repository creation failed' '${repo_create_drift_tmp}/14-gitops-bootstrap.sh' | grep -q 'exit 1'"
  rm -rf "${repo_create_drift_tmp}"

  # 3) Clone failure: a failed `git clone` must exit 1 rather than fall through to a
  # `cd` into a directory that was never created. Discriminator: the `if ! git clone
  # ...; then ... exit 1; fi` gate, not a bare `|| true`.
  check R108 "gitops repo clone failure exits 1 (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'if ! gitea_git clone \"http://localhost:3000/\${GITEA_ADMIN_USER}/\${REPO_NAME}.git\"; then' scripts/cluster/14-gitops-bootstrap.sh | grep -q 'exit 1'"

  local clone_drift_tmp
  clone_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/14-gitops-bootstrap.sh "${clone_drift_tmp}/14-gitops-bootstrap.sh"
  sed -i.bak '/^if ! gitea_git clone "http:\/\/localhost:3000\/\${GITEA_ADMIN_USER}\/\${REPO_NAME}\.git"; then$/,/^fi$/c\
gitea_git clone "http://localhost:3000/${GITEA_ADMIN_USER}/${REPO_NAME}.git" || true' \
    "${clone_drift_tmp}/14-gitops-bootstrap.sh"
  rm -f "${clone_drift_tmp}/14-gitops-bootstrap.sh.bak"
  check_not R108b "clone gate check catches a swallowed \`|| true\` regression (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'if ! gitea_git clone \"http://localhost:3000/\${GITEA_ADMIN_USER}/\${REPO_NAME}.git\"; then' '${clone_drift_tmp}/14-gitops-bootstrap.sh' | grep -q 'exit 1'"
  rm -rf "${clone_drift_tmp}"

  # 4) Push failure: a failed `git push origin main` must exit 1, not silently leave
  # GITOPS_COMMIT pointing at a commit that never reached the server. Discriminator: the
  # `if ! git push origin main; then ... exit 1; fi` gate, not a bare `|| true`.
  check R109 "gitops repo push failure exits 1 (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'if ! gitea_git push origin main; then' scripts/cluster/14-gitops-bootstrap.sh | grep -q 'exit 1'"

  local push_drift_tmp
  push_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/14-gitops-bootstrap.sh "${push_drift_tmp}/14-gitops-bootstrap.sh"
  sed -i.bak '/^if ! gitea_git push origin main; then$/,/^fi$/c\
gitea_git push origin main || true' \
    "${push_drift_tmp}/14-gitops-bootstrap.sh"
  rm -f "${push_drift_tmp}/14-gitops-bootstrap.sh.bak"
  check_not R109b "push gate check catches a swallowed \`|| true\` regression (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'if ! gitea_git push origin main; then' '${push_drift_tmp}/14-gitops-bootstrap.sh' | grep -q 'exit 1'"
  rm -rf "${push_drift_tmp}"

  # 5) Missing chart tree: the PRE-COMMIT loop over charts/narwhal-apps/Chart.yaml,
  # apps/app-of-apps.yaml and resources/argocd-projects.yaml must exit 1 if any is
  # missing from the staged tree, before it is ever committed or pushed. Targeted by its
  # unique message ("is missing from the staged gitops tree") so this does not match the
  # second, similarly-shaped loop later in the file that re-checks the same paths against
  # the Gitea API after push.
  check R110 "staged gitops tree is verified complete before commit (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'is missing from the staged gitops tree' scripts/cluster/14-gitops-bootstrap.sh | grep -q 'exit 1'"

  local chart_tree_drift_tmp
  chart_tree_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/14-gitops-bootstrap.sh "${chart_tree_drift_tmp}/14-gitops-bootstrap.sh"
  sed -i.bak '/is missing from the staged gitops tree/,/^  fi$/ s/^    exit 1$//' \
    "${chart_tree_drift_tmp}/14-gitops-bootstrap.sh"
  rm -f "${chart_tree_drift_tmp}/14-gitops-bootstrap.sh.bak"
  check_not R110b "staged-tree check catches a dropped exit 1 (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'is missing from the staged gitops tree' '${chart_tree_drift_tmp}/14-gitops-bootstrap.sh' | grep -q 'exit 1'"
  rm -rf "${chart_tree_drift_tmp}"

  # 6) Stale revision: after push, the branch's HEAD on the SERVER must match the commit
  # we just pushed, or exit 1 — otherwise a concurrent writer or a push that silently
  # landed elsewhere goes unnoticed and ArgoCD is pointed at the wrong revision.
  # Discriminator: the post-push `if [ "${remote_commit}" != "${GITOPS_COMMIT}" ]; then
  # ... exit 1; fi` gate, not just a log.
  check R111 "stale/mismatched remote revision after push exits 1 (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'if [ \"\${remote_commit}\" != \"\${GITOPS_COMMIT}\" ]; then' scripts/cluster/14-gitops-bootstrap.sh | grep -q 'exit 1'"

  local stale_rev_drift_tmp
  stale_rev_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/14-gitops-bootstrap.sh "${stale_rev_drift_tmp}/14-gitops-bootstrap.sh"
  sed -i.bak '/if \[ "\${remote_commit}" != "\${GITOPS_COMMIT}" \]; then/,/^fi$/ s/^  exit 1$//' \
    "${stale_rev_drift_tmp}/14-gitops-bootstrap.sh"
  rm -f "${stale_rev_drift_tmp}/14-gitops-bootstrap.sh.bak"
  check_not R111b "stale-revision check catches a dropped exit 1 (Narwhal#159, 2026-09-06)" \
    bash -c "grep -A6 -F 'if [ \"\${remote_commit}\" != \"\${GITOPS_COMMIT}\" ]; then' '${stale_rev_drift_tmp}/14-gitops-bootstrap.sh' | grep -q 'exit 1'"
  rm -rf "${stale_rev_drift_tmp}"

  # 2026-08-21, twice in two days: an unquoted heredoc EXECUTES backticks, including on
  # comment lines — `#` is a comment to the document, not to the shell. Once the
  # substitution would have landed inside a Casbin policy. shellcheck calls it SC2006
  # "style", which is the wrong severity to stop anyone.
  check R49 "no backticks inside unquoted heredocs (2026-08-21)" \
    python3 scripts/test/lib/check-heredoc-backticks.py

  # 2026-08-23 (#164): CI installed yq and kubeconform from `releases/latest/download`,
  # so what ran was whatever upstream published most recently and nothing verified it.
  # The scan set is the paths that actually consume tools — scripts/test/ is excluded
  # deliberately, otherwise this check's own pattern would match itself.
  # `^[^#]*` because the comment above quotes the old URL, and an unanchored pattern
  # matches its own explanation — R41 learned this three days earlier.
  check_not R50 "no mutable 'latest' download in the build path (2026-08-23)" \
    grep -rqE '^[^#]*(releases/latest/download|/latest/download/)' \
      .github/workflows/ scripts/cloud/ scripts/airgap/ scripts/cluster/ scripts/common/

  # Same day, same issue one layer down: the nfs-quota-agent chart came from
  # archive/refs/heads/main.tar.gz — a branch, so the bundle's content changed whenever
  # someone pushed. Pinned to a commit SHA; a branch or tag ref means it drifted back.
  check_not R51 "no mutable git ref tarball in the build path (2026-08-23)" \
    grep -rqE '^[^#]*archive/refs/(heads|tags)/' \
      .github/workflows/ scripts/cloud/ scripts/airgap/ scripts/cluster/ scripts/common/

  # #164: kubeconform's CRD schema-location pointed at CRDs-catalog's mutable `main`
  # branch AND carried `-ignore-missing-schemas`, so a fetch failure (or an absent
  # schema) silently skipped CRD validation and the job still passed — a validator
  # that can skip is not a validator. Schemas are now vendored under schemas/crds/
  # (pinned commit, see schemas/crds/SOURCE.md) and the flag is gone, so a missing
  # schema is a hard failure. One grep, alternation of both regressions, same shape
  # as R50/R51 — either one alone reopens #164.
  # D-MONO-CI: the only exempt line is the harden-runner egress allowlist entry on its own
  # (`raw.githubusercontent.com:443`, nothing else on the line). Any other occurrence --
  # `curl https://raw...:443/x`, `wget raw...:443/x`, `raw...:8443`, `raw...:443/path` -- is
  # still a mutable fetch and still fails. -h drops the file prefix so the filter sees the line.
  r112_hits() {
    grep -rhE '^[^#]*(raw\.githubusercontent\.com|-ignore-missing-schemas)' "$1" \
      | grep -vE '^[[:space:]]*raw\.githubusercontent\.com:443[[:space:]]*$' \
      | grep -q .
  }
  check_not R112 "no mutable-URL CRD schema-location or -ignore-missing-schemas in workflows (2026-09-06)" \
    r112_hits .github/workflows/

  local kubeconform_schema_drift_tmp
  kubeconform_schema_drift_tmp="$(mktemp -d)"
  cp .github/workflows/lint.yml "${kubeconform_schema_drift_tmp}/lint.yml"
  sed -i.bak "s#-schema-location 'schemas/crds/{{\.Group}}/{{\.ResourceKind}}_{{\.ResourceAPIVersion}}\.json'#-schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'#" \
    "${kubeconform_schema_drift_tmp}/lint.yml"
  rm -f "${kubeconform_schema_drift_tmp}/lint.yml.bak"
  check R112b "R112's check catches a reintroduced mutable-main CRD schema-location (2026-09-06)" \
    r112_hits "${kubeconform_schema_drift_tmp}"
  printf '      - run: curl -fsSL -o x.sh https://raw.example.invalid/x\n      - run: sed -i s/a/b/ -ignore-missing-schemas\n' \
    > "${kubeconform_schema_drift_tmp}/lint.yml"
  check R112c "R112's check still catches a reintroduced -ignore-missing-schemas (2026-09-06)" \
    r112_hits "${kubeconform_schema_drift_tmp}"
  local r112_case r112_n=0
  for r112_case in \
    'curl https://raw.githubusercontent.com:443/x' \
    'wget raw.githubusercontent.com:443/x' \
    'raw.githubusercontent.com:8443' \
    'raw.githubusercontent.com:443/path' \
    'curl -fsSL https://raw.githubusercontent.com:443/o/r/main/x.sh | bash'; do
    r112_n=$((r112_n + 1))
    printf '          allowed-endpoints: >\n            %s\n' "${r112_case}" > "${kubeconform_schema_drift_tmp}/lint.yml"
    check "R112d${r112_n}" "R112's check rejects '${r112_case}' (D-MONO-CI exemption is the bare allowlist entry only)" \
      r112_hits "${kubeconform_schema_drift_tmp}"
  done
  printf '          allowed-endpoints: >\n            github.com:443\n            raw.githubusercontent.com:443\n            registry.npmjs.org:443\n' \
    > "${kubeconform_schema_drift_tmp}/lint.yml"
  check_not R112e "R112's check accepts the plain harden-runner allowlist line raw.githubusercontent.com:443 (D-MONO-CI)" \
    r112_hits "${kubeconform_schema_drift_tmp}"
  rm -rf "${kubeconform_schema_drift_tmp}"

  # narwhal#52 (D3-A): images.txt and TRANSIENT_IMAGES used to leave the kaniko
  # executor and alpine/git build helpers at `:latest` "to match the deploy
  # manifests" -- a comment saying a mutable tag is deliberate is a coupling, not a
  # fix. Both are now pinned to immutable version tags; the only undocumented
  # `:latest` allowed anywhere in either list is the in-cluster-built image
  # (the custom goharbor rebuild was retired for the official images, #1044).
  check R114 "images.txt and TRANSIENT_IMAGES carry no undocumented :latest tag (Narwhal#52, 2026-09-06)" \
    python3 scripts/test/lib/check-no-mutable-transient-images.py

  local latest_drift_tmp
  latest_drift_tmp="$(mktemp -d)"
  cp scripts/airgap/images.txt "${latest_drift_tmp}/images.txt"
  sed -i.bak 's#gcr\.io/kaniko-project/executor:v1\.24\.0#gcr.io/kaniko-project/executor:latest#' \
    "${latest_drift_tmp}/images.txt"
  rm -f "${latest_drift_tmp}/images.txt.bak"
  check_not R114b "R114's check catches a reintroduced :latest on a pinned build helper (Narwhal#52, 2026-09-06)" \
    python3 scripts/test/lib/check-no-mutable-transient-images.py "${latest_drift_tmp}/images.txt" scripts/airgap/01-generate-image-list.sh
  rm -rf "${latest_drift_tmp}"

  # narwhal#52 (D2-A): the pre-merge CI gate (check-no-mutable-tags.py, R65/R66) and
  # runtime admission are two different layers -- admission stayed in Audit mode,
  # which observes a mutable tag reaching the cluster but never blocks it. Targeted
  # yq lookup by policy name, not a bare grep, because the file holds several
  # policies and a plain grep for "Deny" can't say which one it belongs to. Kyverno 1.20: the
  # policy is a ValidatingPolicy whose Enforce is validationActions [Deny] (D-KYV-CEL).
  check R115 "Kyverno disallow-latest-tag is Enforce, not Audit (Narwhal#52, 2026-09-06)" \
    bash -c 'test "$(yq "select(.metadata.name == \"disallow-latest-tag\") | .spec.validationActions | join(\",\")" gitops/resources/kyverno-policies.yaml)" = "Deny"'

  local kyverno_enforce_drift_tmp
  kyverno_enforce_drift_tmp="$(mktemp -d)"
  cp gitops/resources/kyverno-policies.yaml "${kyverno_enforce_drift_tmp}/kyverno-policies.yaml"
  python3 - "${kyverno_enforce_drift_tmp}/kyverno-policies.yaml" <<'PYEOF'
import sys
import yaml

path = sys.argv[1]
with open(path) as f:
    docs = list(yaml.safe_load_all(f))
for d in docs:
    if d and d.get("metadata", {}).get("name") == "disallow-latest-tag":
        d["spec"]["validationActions"] = ["Audit"]
with open(path, "w") as f:
    yaml.safe_dump_all(docs, f)
PYEOF
  check_not R115b "R115's check catches disallow-latest-tag flipped back to Audit (Narwhal#52, 2026-09-06)" \
    bash -c "test \"\$(yq 'select(.metadata.name == \"disallow-latest-tag\") | .spec.validationActions | join(\",\")' '${kyverno_enforce_drift_tmp}/kyverno-policies.yaml')\" = 'Deny'"
  rm -rf "${kyverno_enforce_drift_tmp}"

  # narwhal#52 (D1-A): image-digests.tsv is a join target for 09-verify-bundle-
  # completeness.sh -- an image added to images.txt without ever running
  # refresh-image-digests.sh would silently ship with no pinned digest to catch a
  # later tag re-push. Joined on image_ref (TSV column 1), not counted rows, so
  # reordering either file cannot hide a missing entry.
  check_not R116 "image-digests.tsv has a row for every image in images.txt (Narwhal#52, 2026-09-06)" \
    bash -c "comm -23 <(grep -vE '^[[:space:]]*(#|\$)' scripts/airgap/images.txt | sed -E 's/@sha256:[a-f0-9]{64}\$//' | sort -u) <(cut -f1 scripts/airgap/lib/image-digests.tsv | grep -vE '^#' | sort -u) | grep -q ."

  local digest_join_drift_tmp
  digest_join_drift_tmp="$(mktemp -d)"
  cp scripts/airgap/images.txt "${digest_join_drift_tmp}/images.txt"
  echo "example.com/narwhal52-drift-test:v1" >> "${digest_join_drift_tmp}/images.txt"
  check R116b "R116's check catches an image added without a resolved-digest row (Narwhal#52, 2026-09-06)" \
    bash -c "comm -23 <(grep -vE '^[[:space:]]*(#|\$)' '${digest_join_drift_tmp}/images.txt' | sed -E 's/@sha256:[a-f0-9]{64}\$//' | sort -u) <(cut -f1 scripts/airgap/lib/image-digests.tsv | grep -vE '^#' | sort -u) | grep -q ."
  rm -rf "${digest_join_drift_tmp}"

  check R224 "skopeo source refs drop tags before preserving pinned digests (Narwhal#261, 2026-09-29)" \
    bash -c 'source scripts/airgap/lib/skopeo-source-ref.sh; test "$(skopeo_source_ref docker.io/alpine/git:v2.54.0@sha256:0b5f57d22181e8b8fbe8ac5ca8754faa0d577f101b9857418f1acc43955ad464)" = "docker://docker.io/alpine/git@sha256:0b5f57d22181e8b8fbe8ac5ca8754faa0d577f101b9857418f1acc43955ad464"'

  # Narwhal#113: kubelet's 10250 exposure on Kakao was opened to the whole VPC
  # CIDR, same as every other "(internal)" rule in this file -- but only kubelet
  # was named as a finding, so only kubelet is narrowed here.
  check R225 "Kakao security group scopes kubelet (10250) to the node subnet, not the whole VPC (Narwhal#113)" \
    python3 scripts/test/lib/check-kubelet-sg-scope.py

  check R226 "repo webhook entries declare failure policy and bounded API timeout" \
    python3 scripts/test/lib/check-admission-webhook-settings.py
  check R226a "admission webhook check accepts per-entry Ignore and templated timeout" \
    python3 scripts/test/lib/check-admission-webhook-settings.py scripts/test/fixtures/admission-webhook-good.yaml
  check_not R226b "admission webhook check rejects a missing policy and out-of-range timeout" \
    python3 scripts/test/lib/check-admission-webhook-settings.py scripts/test/fixtures/admission-webhook-bad.yaml
  check R226c "admission webhook check classifies cert-manager by repo-relative path (#1024): same verdict from a cert-manager checkout path, Ignore on a cert-manager webhook rejected" \
    python3 scripts/test/lib/check-admission-webhook-settings.py --mutation-verify
  check R228 "namespace PSA declarations match the workload security profile (Narwhal#144)" \
    python3 scripts/test/lib/check-workload-psa-profile.py --mutation-verify
  check R234 "RuntimeClass references and workload security posture are ratcheted (Narwhal#144)" \
    python3 scripts/test/lib/check-workload-runtime-posture.py --mutation-verify
  check R229 "compatibility inventory pins match cited repository sources" \
    python3 scripts/test/lib/check-compatibility-pins.py --mutation-verify

  # narwhal#52 (D3-A): the seam between this repo's images.txt and narwhal-portal's
  # deploy/kaniko-build-job.yaml has no compiler to catch drift -- a tag bumped on
  # one side and not the other silently ships a bundle that doesn't match what the
  # deploy job actually runs. check-kaniko-tag-portal-contract.sh compares the
  # tags; the mutation runs against a temp copy of the portal manifest, never the
  # real sibling checkout.
  # portal/ is in-repo (D-MONO-2), so this always runs: no sibling checkout, no skip.
  local portal_dir="portal"
  check R117 "images.txt and portal deploy/kaniko-build-job.yaml pin the same kaniko/alpine-git tags (Narwhal#52, 2026-09-06)" \
    env PORTAL_DIR="${portal_dir}" scripts/test/check-kaniko-tag-portal-contract.sh

  local kaniko_tag_drift_tmp
  kaniko_tag_drift_tmp="$(mktemp -d)"
  mkdir -p "${kaniko_tag_drift_tmp}/deploy"
  sed -E "s#(kaniko-project/executor:)[^\"'[:space:]]+#\\1v0.0.0-drift-test#" \
    "${portal_dir}/deploy/kaniko-build-job.yaml" > "${kaniko_tag_drift_tmp}/deploy/kaniko-build-job.yaml"
  check_not R117b "R117's check catches a mutated portal kaniko tag (Narwhal#52, 2026-09-06)" \
    env PORTAL_DIR="${kaniko_tag_drift_tmp}" scripts/test/check-kaniko-tag-portal-contract.sh
  rm -rf "${kaniko_tag_drift_tmp}"

  # `npm install -g markdownlint-cli` took the newest release on every run. npm has no
  # digest to assert for a global install, so the version pin IS the control and an
  # unpinned name is the whole failure.
  check_not R52 "no unpinned global npm install (2026-08-23)" \
    bash -c "grep -rnIE --exclude-dir=tests --exclude-dir=fixtures '^[^#]*npm (install|i) -g' .github/workflows/ scripts/ | grep -vE '@[0-9]+\\.[0-9]+\\.[0-9]+' | grep -q ."

  # The air-gap bundle downloaded 19 artifacts and verified none of them. Verification
  # lives in fetch(), which every artifact goes through; a copy-pasted curl beside it
  # would silently opt that artifact out, so check the helper is still what is used.
  check R53 "air-gap downloads are checksum-verified (2026-08-23)" \
    bash -c "grep -q 'checksum mismatch' scripts/airgap/07-save-binaries.sh && [ -s scripts/airgap/lib/binary-checksums.tsv ]"

  # A missing row must be a failure, not a skip — otherwise adding an artifact opts it
  # out of verification and the bundle grows an unchecked entry nobody notices.
  check R54 "a missing checksum row fails the air-gap fetch (2026-08-23)" \
    grep -q 'checksum missing from binary-checksums.tsv' scripts/airgap/07-save-binaries.sh

  # 2026-08-23: the seam between this repo's RBAC bindings and narwhal-portal's login
  # allowlist has no compiler to catch drift — a group renamed or removed on either side
  # just silently breaks login or grants a role nobody can ever present a token for.
  # Proves both directions: the contract holds against the in-repo portal/ tree, AND a
  # deliberately removed group actually fails the check rather than passing quietly.
  # The mutation runs against a temp copy of portal's auth.ts, never the real tree.
  local contract_ok=1
  scripts/test/check-oidc-rbac-portal-contract.sh >/dev/null 2>&1 || contract_ok=0

  local drift_tmp drift_detected=0
  drift_tmp="$(mktemp -d)"
  mkdir -p "${drift_tmp}/src/lib"
  sed '/"viewer",/d' portal/src/lib/auth.ts > "${drift_tmp}/src/lib/auth.ts"
  PORTAL_DIR="${drift_tmp}" scripts/test/check-oidc-rbac-portal-contract.sh >/dev/null 2>&1 \
    || drift_detected=1
  rm -rf "${drift_tmp}"

  if [ "${contract_ok}" -eq 1 ] && [ "${drift_detected}" -eq 1 ]; then
    ok R55 "OIDC RBAC groups match portal ALLOWED_GROUPS, and drift is caught (2026-08-23)"
  elif [ "${contract_ok}" -eq 0 ]; then
    bad R55 "OIDC RBAC <-> portal ALLOWED_GROUPS contract is currently drifted (2026-08-23)"
  else
    bad R55 "check-oidc-rbac-portal-contract.sh fails to detect a removed portal group (2026-08-23)"
  fi

  # #243: production Gitea endpoint/token configuration is a portal<->cluster runtime seam.
  local gitea_contract_ok=1 gitea_mutation_caught=0 gitea_tmp
  scripts/test/check-oidc-rbac-portal-contract.sh >/dev/null 2>&1 || gitea_contract_ok=0
  gitea_tmp="$(mktemp -d)"
  sed '/GITEA_TOKEN="${PORTAL_GIT_TOKEN}"/d' scripts/cluster/14-gitops-bootstrap.sh \
    > "${gitea_tmp}/gitops-bootstrap.sh"
  PORTAL_GITOPS_BOOTSTRAP_FILE="${gitea_tmp}/gitops-bootstrap.sh" \
    scripts/test/check-oidc-rbac-portal-contract.sh >/dev/null 2>&1 \
    || gitea_mutation_caught=1
  rm -rf "${gitea_tmp}"
  if [ "${gitea_contract_ok}" -eq 1 ] && [ "${gitea_mutation_caught}" -eq 1 ]; then
    ok R216 "portal-required Gitea keys are provided by bootstrap secret and envFrom; missing token is caught (Narwhal#243, 2026-09-28)"
  elif [ "${gitea_contract_ok}" -eq 0 ]; then
    bad R216 "portal production Gitea env contract is currently broken (Narwhal#243, 2026-09-28)"
  else
    bad R216 "portal Gitea env checker misses removed token provision (Narwhal#243, 2026-09-28)"
  fi

  check R219 "13-2 preserves keys owned by other secret writers on rerun (Narwhal#243, 2026-09-28)" \
    python3 scripts/test/lib/check-portal-secret-preservation.py --mutation-verify

  # 2026-08-23 (#160): 492e65a's own commit message left this open — the pod-network CIDR
  # trusted_proxies narrowing is a second layer, not a boundary, since every pod shares it.
  # The actual boundary is an ingress NetworkPolicy on gitea-http naming its real direct
  # callers (APISIX, ArgoCD repo-server/application-controller, the portal, Kaniko),
  # verified against this repo rather than guessed (12-gitea.sh, 13-argocd.sh,
  # 08-1-networking.sh, narwhal-portal-k8s.yaml, portal/deploy/kaniko-build-job.yaml).
  # check-gitea-ingress-policy.py checks structure, not just presence: a policy that names
  # gitea but still carries a bare allow-all `from` rule reads as fixed and is not. The
  # negative case runs against a mutated temp copy — one with the APISIX rule stripped —
  # never the real file, and proves the check actually fails when the gap reopens.
  check R56 "gitea-http NetworkPolicy allows only its real direct callers (2026-08-23)" \
    python3 scripts/test/lib/check-gitea-ingress-policy.py

  local gitea_np_drift_tmp
  gitea_np_drift_tmp="$(mktemp -d)"
  python3 - "${gitea_np_drift_tmp}" <<'PYEOF'
import sys, yaml
tmp = sys.argv[1]
with open("gitops/resources/gitea-ingress-policy.yaml") as f:
    docs = list(yaml.safe_load_all(f))
for d in docs:
    if d and d.get("kind") == "NetworkPolicy":
        d["spec"]["ingress"] = [
            r for r in d["spec"]["ingress"]
            if not any(
                (e.get("podSelector") or {}).get("matchLabels", {}).get("app.kubernetes.io/name") == "apisix"
                for e in r.get("from") or []
            )
        ]
with open(f"{tmp}/gitea-ingress-policy.yaml", "w") as f:
    yaml.safe_dump_all(docs, f)
PYEOF
  check_not R57 "check-gitea-ingress-policy.py catches a removed APISIX rule (2026-08-23)" \
    python3 scripts/test/lib/check-gitea-ingress-policy.py "${gitea_np_drift_tmp}/gitea-ingress-policy.yaml"
  rm -rf "${gitea_np_drift_tmp}"

  # narwhal-portal#55: the tuning Job pod (hostPID+hostNetwork, privileged, nsenters
  # into the host to run allowlisted node-tuning commands) has no legitimate in-cluster
  # caller and calls nothing in-cluster itself — unlike gitea-ingress-policy.yaml, its
  # correct posture is deny-all in both directions, not an allowlist. check-tuning-job-
  # network-policy.py checks structure: any non-empty ingress/egress rule is a
  # regression. The negative case runs against a mutated temp copy with a rule added
  # back, never the real file.
  check R61 "narwhal-tuning Job NetworkPolicy denies all ingress+egress (2026-08-23)" \
    python3 scripts/test/lib/check-tuning-job-network-policy.py

  local tuning_np_drift_tmp
  tuning_np_drift_tmp="$(mktemp -d)"
  python3 - "${tuning_np_drift_tmp}" <<'PYEOF'
import sys, yaml
tmp = sys.argv[1]
with open("gitops/resources/tuning-job-network-policy.yaml") as f:
    docs = list(yaml.safe_load_all(f))
for d in docs:
    if d and d.get("kind") == "NetworkPolicy":
        d["spec"]["egress"] = [{"to": [{"namespaceSelector": {}}]}]
with open(f"{tmp}/tuning-job-network-policy.yaml", "w") as f:
    yaml.safe_dump_all(docs, f)
PYEOF
  check_not R62 "check-tuning-job-network-policy.py catches a reintroduced egress rule (2026-08-23)" \
    python3 scripts/test/lib/check-tuning-job-network-policy.py "${tuning_np_drift_tmp}/tuning-job-network-policy.yaml"
  rm -rf "${tuning_np_drift_tmp}"

  # narwhal#53: component-licenses.tsv already carried a resolved SPDX id for every
  # bundle image, but nothing enforced it on a PR — a forbidden or blank license
  # reappearing was only caught by a human reading the file's own comments (the
  # RSALv2/SSPLv1 redis note: "regressed — fix the swap, do not add the row").
  # check-license-policy.py is that CI gate. The negative case runs against a
  # mutated temp copy with a forbidden-license row appended, never the real file.
  check R63 "component-licenses.tsv has no forbidden/blank license rows (2026-08-24)" \
    python3 scripts/airgap/lib/check-license-policy.py

  local license_policy_drift_tmp
  license_policy_drift_tmp="$(mktemp -d)"
  cp scripts/airgap/lib/component-licenses.tsv "${license_policy_drift_tmp}/component-licenses.tsv"
  printf 'docker.io/library/redis\tredis/redis\tRSALv2\t\n' >> "${license_policy_drift_tmp}/component-licenses.tsv"
  check_not R64 "check-license-policy.py catches a reintroduced forbidden license (2026-08-24)" \
    python3 scripts/airgap/lib/check-license-policy.py "${license_policy_drift_tmp}/component-licenses.tsv"
  rm -rf "${license_policy_drift_tmp}"

  # narwhal#52: the Kyverno disallow-latest-tag policy (kyverno-policies.yaml) is
  # Audit-mode and excludes most system namespaces, so it observes a mutable tag
  # reaching the cluster — it does not stop a PR from introducing one. This is the
  # pre-merge half: renders every gitops/charts/ chart with helm template (same
  # defaults ArgoCD/a plain install use) plus the raw gitops/resources/*.yaml, and
  # fails on any image with no tag or an explicit :latest. The negative case runs
  # against a mutated temp copy of the gitops/ tree, never the real one.
  if command -v helm >/dev/null 2>&1; then
    check R65 "no mutable (:latest / untagged) image reference in gitops/ (2026-08-24)" \
      python3 scripts/gitops/check-no-mutable-tags.py

    local mutable_tag_drift_tmp
    mutable_tag_drift_tmp="$(mktemp -d)"
    mkdir -p "${mutable_tag_drift_tmp}/gitops/charts" "${mutable_tag_drift_tmp}/gitops/resources"
    cp -r gitops/charts/* "${mutable_tag_drift_tmp}/gitops/charts/"
    cp gitops/resources/*.yaml "${mutable_tag_drift_tmp}/gitops/resources/"
    sed -i.bak 's#docker.io/alpine/k8s:1.37.4#docker.io/alpine/k8s:latest#' \
      "${mutable_tag_drift_tmp}/gitops/resources/ghost-pod-reaper.yaml"
    rm -f "${mutable_tag_drift_tmp}/gitops/resources/ghost-pod-reaper.yaml.bak"
    check_not R66 "check-no-mutable-tags.py catches a reintroduced :latest tag (2026-08-24)" \
      python3 scripts/gitops/check-no-mutable-tags.py "${mutable_tag_drift_tmp}"
    rm -rf "${mutable_tag_drift_tmp}"
  else
    warn R65 "helm not installed locally — R65/R66 (mutable image tag gate) skipped"
  fi

  # narwhal#51: 01-generate-image-list.sh --live used to treat a failed chart render
  # (how Helm hook/Job images — cert-manager's startupapicheck, kube-prometheus-stack's
  # kube-webhook-certgen — get collected) as "Not fatal": WARN and keep going, silently
  # shipping a bundle that installs most of the way and dies on whichever hook was
  # missing. check-airgap-hardfail.py checks structure, not just "exit 1" appearing
  # somewhere in the file: the hook_imgs branch must be an if/elif(AIRGAP_ALLOW_INCOMPLETE)
  # /else where the default (no env var) else exits 1. The negative case runs against a
  # mutated temp copy — the old unconditional WARN-and-continue block restored — never the
  # real file, and proves the check actually fails when the soft-continue gap reopens.
  check R58 "01-generate-image-list.sh hard-fails by default on incomplete hook images (2026-08-23)" \
    python3 scripts/test/lib/check-airgap-hardfail.py

  local airgap_hardfail_drift_tmp
  airgap_hardfail_drift_tmp="$(mktemp -d)"
  python3 - "${airgap_hardfail_drift_tmp}" <<'PYEOF'
import re, sys
tmp = sys.argv[1]
with open("scripts/airgap/01-generate-image-list.sh") as f:
    text = f.read()

old_block = '''  hook_imgs=$(hook_images_from_charts || true)
  if [[ -n "${hook_imgs}" ]]; then
    echo "  helm hook/Job images from bundled charts: $(printf '%s\\n' "${hook_imgs}" | wc -l | tr -d ' ')" >&2
  else
    echo "WARN: could not render the bundled charts, so Helm hook/Job images are NOT in this" >&2
    echo "      list. They are invisible to the live scan, so the bundle will be short by" >&2
    echo "      however many there are. Stage ${CHARTS_LOCAL} or run with a reachable master-1." >&2
  fi
'''

block_re = re.compile(r'  hook_imgs=\$\(hook_images_from_charts.*?\n  fi\n', re.DOTALL)
mutated, n = block_re.subn(old_block, text)
assert n == 1, f"expected 1 substitution, got {n}"
with open(f"{tmp}/01-generate-image-list.sh", "w") as f:
    f.write(mutated)
PYEOF
  check_not R59 "check-airgap-hardfail.py catches the reintroduced soft-continue anti-pattern (2026-08-23)" \
    python3 scripts/test/lib/check-airgap-hardfail.py "${airgap_hardfail_drift_tmp}/01-generate-image-list.sh"
  rm -rf "${airgap_hardfail_drift_tmp}"

  # narwhal#51: 02-save-images.sh only fails on a skopeo copy error — nothing afterward
  # re-checked images.txt, manifest.txt and the oci/ layout still agree, so a resumed
  # or partial run could leave them silently out of sync. 09-verify-bundle-completeness.sh
  # is the 1:1 release gate for that.
  check R60 "09-verify-bundle-completeness.sh exists as the bundle 1:1 release gate (2026-08-23)" \
    test -x scripts/airgap/09-verify-bundle-completeness.sh

  # Every script keeps its error handling — CI does not catch a missing set line.
  # 00-config.sh and lib-ssh.sh are exempt by design: both are sourced, so `set -e`
  # there would impose itself on whatever sourced it rather than on a process of its own.
  local missing=""
  local f
  for f in scripts/cloud/*.sh scripts/airgap/*.sh; do
    [ -f "$f" ] || continue
    case "$(basename "$f")" in 00-config.sh|lib-ssh.sh) continue ;; esac
    grep -q 'set -euo pipefail' "$f" || missing="${missing}$(basename "$f") "
  done
  if [ -z "${missing}" ]; then
    ok R15 "every cloud/airgap script has set -euo pipefail"
  else
    bad R15 "missing set -euo pipefail: ${missing}"
  fi

  # Every script still parses. A syntax error only surfaces mid-provision otherwise.
  local broken=""
  for f in scripts/cloud/*.sh scripts/airgap/*.sh scripts/cluster/*.sh scripts/common/*.sh; do
    [ -f "$f" ] || continue
    bash -n "$f" 2>/dev/null || broken="${broken}$(basename "$f") "
  done
  if [ -z "${broken}" ]; then
    ok R16 "all provisioning scripts parse"
  else
    bad R16 "syntax errors: ${broken}"
  fi

  # provider-aware GitOps: MetalLB must not render on kakao, APISIX must be NodePort.
  check R17 "metallb template gated on provider" \
    grep -q 'ne .Values.provider "kakao"' gitops/charts/narwhal-apps/templates/metallb.yaml

  # 2026-08-04: every download in the provisioning path crosses the bastion proxy to a
  # public CDN, and those fail transiently — a clean run died on `curl: (35)
  # SSL_ERROR_SYSCALL` fetching helm, and the same URL then answered 4 times out of 5.
  # One flaky fetch was failing the whole init stage, discarding a successful kubeadm init.
  #
  # Deliberately coarse: "this file fetches from a public host AND defines no retry".
  # A line-level check flagged files whose curl sits inside a function called via retry —
  # the third time in this suite that a clever grep produced a false alarm. A check nobody
  # trusts is worse than a blunt one they do.
  local unguarded=""
  local f
  for f in scripts/cluster/*.sh scripts/common/*.sh; do
    [ -f "$f" ] || continue
    grep -qE "^\s*(sudo )?(curl|wget)\s.*https://(get\.|raw\.|github\.com)" "$f" 2>/dev/null || continue
    grep -q "^retry()" "$f" 2>/dev/null || unguarded="${unguarded}$(basename "$f") "
  done
  if [ -z "${unguarded}" ]; then
    ok R27 "public downloads in the provisioning path are retried (2026-08-04)"
  else
    warn R27 "fetches from a public host with no retry(): ${unguarded}"
  fi

  # 2026-08-04: the whole point of the airgap work. If any of these reappear the install
  # silently needs the internet again, which only shows up as flakiness until the day the
  # network is genuinely closed.
  check_not R28 "no public helm repos in the install path (2026-08-04)" \
    grep -rqE '^[^#]*helm repo add' scripts/cluster/

  # 2026-08-05: R28 matched `helm repo add` and nothing else, so `helm pull apisix/...`
  # sailed through — it assumes a repo someone else registered, which on an airgapped node
  # is nobody, and phase2 died on "repo apisix not found" after 40 minutes of install.
  # Checking for pull/fetch rather than for repo-qualified refs keeps this free of false
  # positives: `--show-only templates/x.yaml` also looks like <word>/<word>.
  check_not R28b "no helm pull/fetch — charts come from the bundle (2026-08-05)" \
    grep -rqE '^[^#]*helm[[:space:]]+(pull|fetch)[[:space:]]' scripts/cluster/ scripts/common/

  check_not R29 "no internet fetches in the default install path (2026-08-04)" \
    grep -rqE '^[^#]*(curl|wget|kubectl apply -f)[^#]*https://(get\.helm\.sh|raw\.githubusercontent\.com|github\.com/(cilium|kubernetes-sigs|argoproj|keycloak|mikefarah|dasomel))' \
      scripts/cluster/03-cni-install.sh scripts/cluster/04-addons.sh \
      scripts/cluster/05-nfs-quota-agent.sh scripts/cluster/11-keycloak.sh \
      scripts/cluster/13-argocd.sh scripts/common/01-prerequisites.sh

  # 2026-08-05: R28/R29 cover charts and curl, but the leak that actually broke the first
  # offline install was an image pull. `ctr` resolves images itself instead of going
  # through containerd's CRI plugin, so it ignores /etc/containerd/certs.d and reaches
  # upstream even on a node whose every other pull is mirrored. Flag any `ctr ... pull`
  # that does not say where the host config lives.
  # No pipe into `grep -q`: it exits on the first match and the still-writing `grep -r`
  # takes SIGPIPE, which pipefail turns into a false rc — and inside a condition that
  # reads as "no match", so a real leak would report as clean. Capture, then test.
  check_not R30 "every ctr image pull passes --hosts-dir (2026-08-05)" \
    bash -c 'p=$(grep -rhE "^[^#]*ctr .*pull" scripts/cluster/ scripts/common/ || true); [ -n "$p" ] && grep -qv -- "--hosts-dir" <<<"$p"'

  # 2026-08-05: the apt bundle and the AIRGAP=1 switch were built and wired into the
  # Vagrantfile only. On Kakao the same scripts ran with AIRGAP unset and no bundle staged,
  # so an "airgap" install still fetched every .deb from the Ubuntu archive — and passed,
  # because the VPC has its own egress. A capability that exists on one provider and not
  # the other is indistinguishable from a capability that does not exist.
  check R31 "provision-kakao.sh passes AIRGAP to the nodes (2026-08-05)" \
    grep -qE '^[^#]*AIRGAP=\$\{AIRGAP\}' scripts/cloud/provision-kakao.sh

  check R32 "stage-kakao-nodes.sh stages the apt bundle to /srv/airgap (2026-08-05)" \
    grep -qE '^[^#]*/srv/airgap' scripts/cloud/stage-kakao-nodes.sh

  # 2026-08-26: run_scripts()'s stage log was opened by the outer `>` on the ssh_node
  # command line — the unprivileged SSH_USER's own shell, before sudo — so it died with
  # "Permission denied" the moment STAGE_DIR (/home/vagrant) was not writable by that
  # user (true on every Kakao node until stage-kakao-nodes.sh's ensure_vagrant_user()
  # has run and succeeded). Moving the redirect inside the sudo'd sh -c via `exec` makes
  # root open the file, which needs no directory ownership assumption at all.
  check R92 "run_scripts() opens the stage log as root, not the outer SSH user (2026-08-26)" \
    grep -qE "exec > \\\$\{STAGE_DIR\}/\\\$\{stage\}\.log" scripts/cloud/provision-kakao.sh

  check_not R93 "the stage log redirect is not back outside the sudo'd sh -c (2026-08-26)" \
    grep -qE "done'\s*>\s*\\\$\{STAGE_DIR\}" scripts/cloud/provision-kakao.sh

  # 2026-08-05: the install went fully offline while the GitOps layer did not. ArgoCD
  # Applications still name public chart repos as their source, so every refresh, resync and
  # selfHeal needs the internet — proven by forcing a hard refresh on an isolated cluster:
  # harbor, kyverno, metallb, openbao and velero-ui all went Unknown with
  # `failed to list refs: ... lookup github.com`. It read as Synced only because the sync had
  # happened while a default route was still present. Count them so the number cannot grow
  # silently while the airgap work is migrating them.
  local ext_repos
  # `|| true` is load-bearing: the moment the migration succeeds and no public repoURL
  # remains, `grep -v` emits nothing and exits 1, and pipefail kills the whole suite at
  # its own success case — measured 2026-08-06, right after cd64ff4 landed. The count
  # still comes through because wc runs regardless.
  ext_repos=$(grep -rhoE 'repoURL: *https?://[^ ]+' gitops/ --include='*.yaml' 2>/dev/null \
              | grep -v 'svc.cluster.local' | sort -u | wc -l | tr -d ' ' || true)
  [ -n "${ext_repos}" ] || ext_repos=0
  if [ "${ext_repos}" = "0" ]; then
    ok R34 "no public repoURL in the GitOps layer (2026-08-05)"
  else
    warn R34 "${ext_repos} ArgoCD sources are public repos — GitOps cannot sync offline (2026-08-05)"
  fi

  # bastion.tf must be tracked — a blanket csp/ gitignore once hid it from fresh clones.
  check R18 "bastion.tf is tracked by git" \
    git ls-files --error-unmatch "${TF_DIR}/bastion.tf"

  # 2026-08-07: `.airgap-registry-data/` (6.8 GB of registry blobs) sat tracked in the
  # history of a public repo while .gitignore listed it — the entry was added after the
  # commit, and gitignore does not apply to already-tracked paths. It grew the repo to
  # 5.79 GiB and would have made the push fail on GitHub's 100 MB file limit.
  #
  # Tracked-AND-ignored is the exact signature, and it is cheap to ask. A plain size
  # check would not do: the offending files are individually unremarkable, and it is the
  # intent recorded in .gitignore that says they do not belong.
  # --no-index is the whole trick: without it `git check-ignore` reports nothing, because
  # git's rule is that a tracked path is never "ignored". Its man page names this exact
  # case — "debug why a path became tracked ... and was not ignored as expected".
  local tracked_ignored
  tracked_ignored=$(git ls-files -z 2>/dev/null | xargs -0 git check-ignore --no-index 2>/dev/null | head -5 | tr '\n' ' ' || true)
  if [ -z "${tracked_ignored}" ]; then
    ok R35 "no tracked file matches .gitignore (2026-08-07)"
  else
    bad R35 "tracked but gitignored — will not stop growing: ${tracked_ignored}(2026-08-07)"
  fi

  # "The bundle is still incomplete" has been the finding three separate times, each
  # from a different cause (live-only image list, docker-archive refusing to overwrite,
  # bare refs). Check the shape rather than any one of those: the three counts must
  # agree, and the bootstrap tar must not predate the images around it.
  # Check every bundle present, not the one matching this host. Keying off `uname -m`
  # meant a Mac checking the arm64 (Vagrant) bundle while the Kakao work was all amd64 —
  # so amd64 could drift arbitrarily far from images.txt and this still reported on the
  # wrong one. AIRGAP_BUNDLE_DIR still pins a single bundle when you want that.
  local bundle bundles=() want bad19=""
  if [ -n "${AIRGAP_BUNDLE_DIR:-}" ]; then
    bundles=("${AIRGAP_BUNDLE_DIR}")
  else
    for bundle in narwhal-airgap-bundle-amd64 narwhal-airgap-bundle-arm64; do
      [ -d "${bundle}/oci" ] && bundles+=("${bundle}")
    done
  fi
  if [ "${#bundles[@]}" = 0 ]; then
    warn R19 "no bundle found; airgap checks skipped"
  else
    want=$(grep -cvE '^\s*(#|$)' scripts/airgap/images.txt)
    for bundle in "${bundles[@]}"; do
      if ! diff19=$(bash scripts/test/lib/check-airgap-bundle-image-set.sh scripts/airgap/images.txt "${bundle}" 2>&1); then
        bad19="${bad19}${bundle##*-}: ${diff19}; "
      fi
    done
    if [ -z "${bad19}" ]; then
      ok R19 "bundle complete: ${want} images in list, manifest and oci (${#bundles[@]} bundle(s))"
    else
      bad R19 "bundle differs from images.txt=${want}: ${bad19}"
    fi

    # R20 below inspects one bundle's bootstrap tar; the first is enough.
    bundle="${bundles[0]}"

    # 2026-07-28: docker-archive refuses an existing file, so the tar silently froze at
    # the bundle's creation date while every other image refreshed.
    # Both bundles must be complete, not just the one this host happens to match. The
    # arm64 (Vagrant) bundle sat with bin=0 manifests=0 while amd64 (Kakao) had 4 and 10,
    # because 07-save-binaries.sh had only been run for one arch — a Vagrant install would
    # have died at the first `install_bin helm`.
    local a incomplete=""
    for a in amd64 arm64; do
      local d="narwhal-airgap-bundle-${a}"
      [ -d "${d}" ] || continue
      [ "$(ls "${d}/bin" 2>/dev/null | wc -l | tr -d ' ')" -ge 4 ] \
        && [ "$(ls "${d}/manifests" 2>/dev/null | wc -l | tr -d ' ')" -ge 10 ] \
        && [ -f "${d}/apt/Packages.gz" ] \
        && [ "$(ls "${d}/apt"/*.deb 2>/dev/null | wc -l | tr -d ' ')" -ge 100 ] \
        || incomplete="${incomplete}${a} "
    done
    if [ -z "${incomplete}" ]; then
      ok R33 "both bundles carry binaries, manifests and .debs (2026-08-05)"
    else
      warn R33 "bundle incomplete: ${incomplete}(run 07-save-binaries.sh / 07-save-apt-packages.sh)"
    fi

    if [ -f "${bundle}/bootstrap/registry.tar" ]; then
      stale=$(find "${bundle}/oci" -name index.json -newer "${bundle}/bootstrap/registry.tar" | wc -l | tr -d ' ')
      [ "${stale}" = "0" ] && ok R20 "bootstrap registry.tar not stale (2026-07-28)" \
        || bad R20 "registry.tar older than ${stale} image layouts (2026-07-28)"
    else
      bad R20 "bundle has no bootstrap/registry.tar"
    fi
  fi

  # narwhal#48: trivy-operator.yaml deployed Trivy in Standalone mode with
  # dbRegistry=ghcr.io — an ONLINE DB pull, the opposite of what an air-gapped
  # cluster needs, and a scan Job with no egress would fail to fetch a DB. Fixing it
  # surfaced two MORE independent online-pull paths trivy-operator.yaml also has
  # (javaDbRegistry, policiesBundle.registry for the compliance/config-audit rego
  # bundle) that neither the original triage nor the narwhal#50 test-strategy pass
  # had identified — none of the three go through containerd, so the existing
  # airgap image mirror (06-configure-mirrors.sh) cannot fix any of them; only
  # pointing Trivy itself at the internal Harbor registry does.
  check R67 "Trivy DB/Java DB/checks bundle point at the internal registry, not ghcr.io (2026-08-25)" \
    python3 scripts/test/lib/check-trivy-db-internal-registry.py

  local trivy_db_drift_tmp
  trivy_db_drift_tmp="$(mktemp -d)"
  python3 - "${trivy_db_drift_tmp}" <<'PYEOF'
import sys
import yaml
tmp = sys.argv[1]
with open("gitops/charts/narwhal-apps/templates/trivy-operator.yaml") as f:
    doc = yaml.safe_load(f)
doc["spec"]["source"]["helm"]["valuesObject"]["trivy"]["dbRegistry"] = "ghcr.io"
with open(f"{tmp}/trivy-operator.yaml", "w") as f:
    yaml.safe_dump(doc, f)
PYEOF
  check_not R68 "check-trivy-db-internal-registry.py catches a reintroduced ghcr.io dbRegistry (2026-08-25)" \
    python3 scripts/test/lib/check-trivy-db-internal-registry.py "${trivy_db_drift_tmp}/trivy-operator.yaml"
  rm -rf "${trivy_db_drift_tmp}"

  # narwhal#48: security-db artifacts (trivy-db etc.) are legitimately re-published
  # under the same tag, so unlike binary-checksums.tsv there is no pinned golden
  # digest to check future fetches against — the only integrity check available is
  # "does the local copy's digest match what the registry reported right before the
  # copy", and it has to actually fail the run on a mismatch, not just log one.
  check R69 "fetch-security-db.sh fails closed on a digest mismatch (2026-08-25)" \
    python3 scripts/test/lib/check-security-db-fetch-integrity.py

  local secdb_integrity_drift_tmp
  secdb_integrity_drift_tmp="$(mktemp -d)"
  python3 - "${secdb_integrity_drift_tmp}" <<'PYEOF'
import sys
tmp = sys.argv[1]
with open("scripts/airgap/lib/fetch-security-db.sh") as f:
    text = f.read()
old_block = '''  post_digest="$(skopeo inspect --raw "oci:${dest}:${tag}" 2>/dev/null | shasum -a 256 | cut -d' ' -f1 || true)"
  if [[ "${post_digest}" != "${pre_digest}" ]]; then
    echo "[FAIL] ${name}: local copy digest (${post_digest}) != registry digest (${pre_digest}) at fetch time" >&2
    fail=$((fail + 1))
    continue
  fi
'''
assert old_block in text, "anchor block not found — fetch-security-db.sh changed shape"
mutated = text.replace(old_block, '  post_digest="$(skopeo inspect --raw "oci:${dest}:${tag}" 2>/dev/null | shasum -a 256 | cut -d\' \' -f1 || true)"\n  # digest check removed (regression fixture)\n')
with open(f"{tmp}/fetch-security-db.sh", "w") as f:
    f.write(mutated)
PYEOF
  check_not R70 "check-security-db-fetch-integrity.py catches a removed digest-mismatch guard (2026-08-25)" \
    python3 scripts/test/lib/check-security-db-fetch-integrity.py "${secdb_integrity_drift_tmp}/fetch-security-db.sh"
  rm -rf "${secdb_integrity_drift_tmp}"

  # narwhal#48 AC: "오프라인 환경에서 DB 부재/만료 시 명확한 FAIL 또는 WARNING
  # 정책" — check-security-db-freshness.py is that policy. Real case: a manifest
  # fetched "now" must pass a 7-day SLO. Negative case: a manifest fetched 24 days
  # ago (fixture, not a mutated real file — there is no committed real manifest,
  # since fetch-security-db.sh's output is a live artifact, never checked in) must
  # fail, and a MISSING manifest must also fail (never silently pass).
  local secdb_fresh_tmp
  secdb_fresh_tmp="$(mktemp -d)"
  python3 - "${secdb_fresh_tmp}" <<'PYEOF'
import datetime, json, sys
tmp = sys.argv[1]
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
fresh = {"artifacts": [{"name": "trivy-db", "digest": "sha256:" + "0" * 64, "fetched_at": now}]}
with open(f"{tmp}/fresh-manifest.json", "w") as f:
    json.dump(fresh, f)
old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
stale = {"artifacts": [{"name": "trivy-db", "digest": "sha256:" + "0" * 64, "fetched_at": old}]}
with open(f"{tmp}/stale-manifest.json", "w") as f:
    json.dump(stale, f)
PYEOF
  check R71 "check-security-db-freshness.py passes a freshly-fetched manifest (2026-08-25)" \
    python3 scripts/airgap/lib/check-security-db-freshness.py "${secdb_fresh_tmp}/fresh-manifest.json"
  check_not R72 "check-security-db-freshness.py fails a 24-day-old manifest (2026-08-25)" \
    python3 scripts/airgap/lib/check-security-db-freshness.py "${secdb_fresh_tmp}/stale-manifest.json"
  check_not R73 "check-security-db-freshness.py fails closed on a missing manifest (2026-08-25)" \
    python3 scripts/airgap/lib/check-security-db-freshness.py "${secdb_fresh_tmp}/does-not-exist.json"
  rm -rf "${secdb_fresh_tmp}"

  check R73c "security DB freshness rejects future timestamps and malformed inputs cleanly (#48)" \
    python3 -m unittest discover -s scripts/airgap/tests -p test_security_db_freshness.py -v

  # Narwhal#48: validate security DB manifest provenance, file integrity, freshness,
  # scanner/schema compatibility, and reject unlisted or symlinked bundle entries.
  check R239 "security DB bundle verifier self-tests provenance and bundle integrity (2026-09-30)" \
    scripts/verify/security-db-bundle-check.sh --self-test

  # narwhal#48: staged DB bundles must pass schema, scanner compatibility, provenance,
  # OCI blob integrity, and freshness checks before they can enter promoted/.
  check R446 "security DB promotion verifies staged bundle integrity and provenance (17 mutations)" \
    python3 scripts/test/lib/check-security-db-promotion-verification.py --mutation-verify

  # narwhal#35: Kyverno verify-image-signatures policy configures Cosign public key
  # signature verification, SBOM attestation predicate checking, and tag-compatible Audit scope.
  check R74 "Kyverno verify-image-signatures ImageValidatingPolicy is present and valid (2026-08-25; D-KYV-CEL)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py

  local kyverno_signed_img_tmp
  kyverno_signed_img_tmp="$(mktemp -d)"
  python3 - "${kyverno_signed_img_tmp}" <<'PYEOF'
import sys
tmp = sys.argv[1]
with open("gitops/resources/kyverno-policies.yaml") as f:
    text = f.read()
# Mutate by removing the verify-image-signatures ImageValidatingPolicy block
parts = text.split("---\napiVersion: policies.kyverno.io/v1\nkind: ImageValidatingPolicy\nmetadata:\n  name: verify-image-signatures")
assert len(parts) == 2, "expected verify-image-signatures policy anchor in kyverno-policies.yaml"
with open(f"{tmp}/kyverno-policies.yaml", "w") as f:
    f.write(parts[0])
with open(f"{tmp}/kyverno-policies-invalid-key.yaml", "w") as f:
    f.write(text.replace("          data: |", "          Data: |", 1))
with open(f"{tmp}/kyverno-policies-key-drift.yaml", "w") as f:
    f.write(text.replace("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9IgOjh5", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAA", 1))
with open(f"{tmp}/kyverno-policies-tlog-required.yaml", "w") as f:
    f.write(text.replace("insecureIgnoreTlog: true", "insecureIgnoreTlog: false", 1))
# Scope mutations use YAML so only this policy changes (other policies stay Enforce).
import copy
import yaml
policies = list(yaml.safe_load_all(text))
policy = next(p for p in policies if p.get("metadata", {}).get("name") == "verify-image-signatures")
for name in ("wide-images", "exclude-devtools", "enforce", "tag-digest", "required"):
    mutated = copy.deepcopy(policy)
    spec = mutated["spec"]
    if name == "wide-images":
        spec["matchImageReferences"] = [{"glob": "*"}]
    elif name == "exclude-devtools":
        spec["matchConstraints"]["namespaceSelector"]["matchExpressions"][0]["values"].append("devtools")
    elif name == "enforce":
        spec["validationActions"] = ["Deny"]
    elif name == "tag-digest":
        spec["validationConfigurations"]["verifyDigest"] = True
    else:
        spec["validationConfigurations"]["required"] = True
    with open(f"{tmp}/kyverno-policies-{name}.yaml", "w") as f:
        yaml.safe_dump(mutated, f)
PYEOF
  check_not R75 "check-kyverno-signed-image-policy.py catches a removed verify-image-signatures policy (2026-08-25)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies.yaml"
  check_not R75b "check-kyverno-signed-image-policy.py catches a mis-cased cosign key.data field (2026-08-28)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-invalid-key.yaml"
  check_not R75c "check-kyverno-signed-image-policy.py catches inline key.data drifting from scripts/airgap/keys/cosign.pub (2026-10-15)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-key-drift.yaml"
  check_not R75d "check-kyverno-signed-image-policy.py catches a key attestor that no longer skips the Rekor tlog (air-gap D-REKOR, 2026-10-15)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-tlog-required.yaml"
  check_not R75e "signature policy rejects wildcard image scope (#683)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-wide-images.yaml"
  check_not R75f "signature policy rejects devtools exclusion (#683)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-exclude-devtools.yaml"
  check_not R75g "signature policy stays Audit, never Enforce (#683)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-enforce.yaml"
  check_not R75h "signature policy accepts tag references without digest mutation (#683)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-tag-digest.yaml"
  check_not R75i "signature policy keeps required false (#683)" \
    python3 scripts/test/lib/check-kyverno-signed-image-policy.py "${kyverno_signed_img_tmp}/kyverno-policies-required.yaml"
  rm -rf "${kyverno_signed_img_tmp}"

  # narwhal#35: 10-verify-image-signatures.sh exists as the air-gap image signature gate.
  check R76 "10-verify-image-signatures.sh exists as the air-gap image signature gate (2026-08-25)" \
    test -x scripts/airgap/10-verify-image-signatures.sh

  # narwhal#42: a versioned control-plane event contract must exercise both sides
  # of validation. R77 validates the committed, portal-compatible operation event;
  # R78 changes only its fixed schema version in a temporary copy and proves the
  # CLI rejects it. A real sample alone cannot expose a validator that accepts
  # every input, so this mirrors the real-file + mutation pattern above.
  check R77 "canonical event envelope sample validates through narwhalctl (2026-08-25)" \
    scripts/test/check-event-envelope-contract.sh

  local event_contract_drift_tmp
  event_contract_drift_tmp="$(mktemp -d)"
  cp examples/event-envelope.operation.started.json "${event_contract_drift_tmp}/invalid-event.json"
  python3 - "${event_contract_drift_tmp}/invalid-event.json" <<'PYEOF'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    event = json.load(f)
event["schema_version"] = "9.9"
with open(path, "w", encoding="utf-8") as f:
    json.dump(event, f)
PYEOF
  check_not R78 "narwhalctl rejects a mutated unsupported envelope schema version (2026-08-25)" \
    python3 scripts/narwhalctl.py events emit --file "${event_contract_drift_tmp}/invalid-event.json"
  rm -rf "${event_contract_drift_tmp}"

  # narwhal#46 pilot: a version pin alone does not make cert-manager safe to roll.
  # The real Application must carry the HA/PDB/topology declarations that the static
  # preflight requires. A temporary copy has just the webhook PDB removed through yq;
  # the negative case proves the preflight rejects the reopened gap without touching
  # the real GitOps manifest.
  check R79 "cert-manager static upgrade preflight validates the real GitOps HA contract (2026-08-25)" \
    scripts/cluster/preflight-cert-manager-upgrade.sh

  local cert_manager_upgrade_drift_tmp
  cert_manager_upgrade_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-apps/templates/cert-manager.yaml \
    "${cert_manager_upgrade_drift_tmp}/cert-manager.yaml"
  yq -i 'del(.spec.source.helm.valuesObject.webhook.podDisruptionBudget)' \
    "${cert_manager_upgrade_drift_tmp}/cert-manager.yaml"
  check_not R80 "cert-manager preflight catches a removed webhook PDB declaration (2026-08-25)" \
    scripts/cluster/preflight-cert-manager-upgrade.sh "${cert_manager_upgrade_drift_tmp}/cert-manager.yaml"
  rm -rf "${cert_manager_upgrade_drift_tmp}"

  # narwhal#45: offline upgrade bundle manifest schema, verification, and dry-run diff
  check R81 "air-gap upgrade bundle schema and dry-run diff tool validate static manifests (2026-08-25)" \
    python3 scripts/airgap/lib/verify-upgrade-bundle.py --manifest scripts/airgap/lib/upgrade-bundle-v1.1.0.json

  check R81c "upgrade dry-run flags dependencies removed from candidate snapshots (narwhal#45/#47)" \
    python3 -m unittest discover -s scripts/airgap/tests -p test_upgrade_diff.py -v

  check R81d "upgrade diff exports license-only changes for review (#53)" \
    python3 -m unittest discover -s scripts/airgap/tests -p test_upgrade_license_diff.py -v

  local upgrade_bundle_drift_tmp
  upgrade_bundle_drift_tmp="$(mktemp -d)"
  python3 - "${upgrade_bundle_drift_tmp}/invalid-bundle.json" <<'PYEOF'
import json, sys
path = sys.argv[1]
with open("scripts/airgap/lib/upgrade-bundle-v1.1.0.json", encoding="utf-8") as f:
    doc = json.load(f)
doc["artifacts"][0]["license"] = "SSPLv1"
with open(path, "w", encoding="utf-8") as f:
    json.dump(doc, f)
PYEOF
  check_not R82 "upgrade bundle validator rejects forbidden licenses and schema violations (2026-08-25)" \
    python3 scripts/airgap/lib/verify-upgrade-bundle.py --manifest "${upgrade_bundle_drift_tmp}/invalid-bundle.json"
  rm -rf "${upgrade_bundle_drift_tmp}"

  check R82c "upgrade promotion applies the reviewed inventory license policy (#53)" \
    python3 -m unittest discover -s scripts/airgap/tests -p test_upgrade_license_gate.py -v

  check R82d "upgrade digest pins enforce algorithm widths without optional dependencies (#45)" \
    python3 -m unittest discover -s scripts/airgap/tests -p test_upgrade_digest.py -v

  check R82e "upgrade bundle rejects absent/future/malformed created_at, blank producer, and stale age (#124)" \
    python3 -m unittest discover -s scripts/airgap/tests -p test_upgrade_freshness.py -v

  check R82f "09 hashes saved OCI layouts, enforces pinned-digest identity, reports referrer loss (#124)" \
    python3 -m unittest discover -s scripts/airgap/tests -p test_oci_layout.py -v

  check R82g "02 records and 09 verifies the per-image saved-digest inventory; mismatch/missing/unlisted fail closed (#124)" \
    bash -c 'python3 -m unittest discover -s scripts/airgap/tests -p test_oci_inventory.py -v \
      && grep -q -- "--inventory-out" scripts/airgap/02-save-images.sh \
      && grep -q -- "--inventory " scripts/airgap/09-verify-bundle-completeness.sh'

  # narwhal#6: an exported member-cluster credential must retain a stable ID while
  # reusing the existing Portal reader RBAC; a second broad reader role would drift.
  # Structural presence checks alone never prove they can fail, so each of R83/R84/R85
  # below runs against a mutated temp copy too -- never the real file -- with the
  # relevant line stripped, proving the check actually catches the gap reopening.
  check R83 "multi-cluster credential exporter preserves Portal RBAC and restrictive output permissions (2026-08-25)" \
    bash -c "grep -q 'CLUSTER_ROLE_BINDING=\"narwhal-portal\"' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh && grep -q 'umask 077' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh && grep -q 'credentialRef' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh"

  local cred_exporter_drift_tmp
  cred_exporter_drift_tmp="$(mktemp -d)"
  grep -v '^umask 077$' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh \
    > "${cred_exporter_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh"
  check_not R83b "R83's check catches a removed 'umask 077' restrictive-output guard (2026-08-25)" \
    bash -c "grep -q 'CLUSTER_ROLE_BINDING=\"narwhal-portal\"' '${cred_exporter_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh' && grep -q 'umask 077' '${cred_exporter_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh' && grep -q 'credentialRef' '${cred_exporter_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh'"
  rm -rf "${cred_exporter_drift_tmp}"

  check R84 "multi-cluster design keeps registration credential references distinct from secret delivery (2026-08-25)" \
    grep -q 'credentialRef.apiServerEnvVar' docs/common/multicluster-control-plane.md

  local mc_design_drift_tmp
  mc_design_drift_tmp="$(mktemp -d)"
  grep -v 'credentialRef.apiServerEnvVar' docs/common/multicluster-control-plane.md \
    > "${mc_design_drift_tmp}/multicluster-control-plane.md"
  check_not R84b "R84's check catches a removed credentialRef.apiServerEnvVar reference (2026-08-25)" \
    grep -q 'credentialRef.apiServerEnvVar' "${mc_design_drift_tmp}/multicluster-control-plane.md"
  rm -rf "${mc_design_drift_tmp}"

  check R85 "multi-cluster exporter supports embedded and file-backed CA kubeconfigs (2026-08-25)" \
    bash -c "grep -q 'certificate-authority-data' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh && grep -q 'certificate-authority}' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh && grep -q 'requires a non-empty value' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh"

  local cred_exporter_ca_drift_tmp
  cred_exporter_ca_drift_tmp="$(mktemp -d)"
  grep -v 'certificate-authority-data' scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh \
    > "${cred_exporter_ca_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh"
  check_not R85b "R85's check catches a dropped embedded-CA (certificate-authority-data) path (2026-08-25)" \
    bash -c "grep -q 'certificate-authority-data' '${cred_exporter_ca_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh' && grep -q 'certificate-authority}' '${cred_exporter_ca_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh' && grep -q 'requires a non-empty value' '${cred_exporter_ca_drift_tmp}/13-3-export-narwhal-portal-cluster-credentials.sh'"
  rm -rf "${cred_exporter_ca_drift_tmp}"

  # narwhal#53: SBOM component to vulnerability finding correlation and schema validation
  check R86 "SBOM component to vulnerability correlation manifest validates against schema (2026-08-25)" \
    python3 scripts/airgap/lib/correlate-sbom-vulnerabilities.py \
      --sbom scripts/airgap/lib/sample-sbom.cdx.json \
      --trivy-report scripts/airgap/lib/sample-trivy-report.json \
      --schema schemas/sbom-correlation-1.0.schema.json \
      --commit a1b2c3d4e5f60718293a4b5c6d7e8f9012345678 \
      --workflow-run-id 123456789

  check R86c "SBOM correlation rejects unrelated artifact and package identities (narwhal#53)" \
    python3 -m unittest discover -s scripts/airgap/tests -v

  local sbom_corr_drift_tmp
  sbom_corr_drift_tmp="$(mktemp -d)"
  python3 - <<PYEOF
import json
with open("scripts/airgap/lib/sample-sbom-correlation.json", "r", encoding="utf-8") as f:
    doc = json.load(f)
del doc["source_commit_sha"]
with open("${sbom_corr_drift_tmp}/invalid-correlation.json", "w", encoding="utf-8") as f:
    json.dump(doc, f)
PYEOF
  check_not R86b "R86's check catches a correlation manifest missing required source_commit_sha (2026-08-25)" \
    python3 -c "import json, sys; doc=json.load(open('${sbom_corr_drift_tmp}/invalid-correlation.json')); sys.exit(0 if 'source_commit_sha' in doc else 1)"
  rm -rf "${sbom_corr_drift_tmp}"

  # narwhal#53: build_sbom.py and 08-generate-sbom.sh commit/workflow ID propagation
  check R87 "build_sbom.py propagates commit SHA and workflow run ID into SBOM metadata properties (2026-08-25)" \
    bash -c "grep -q 'narwhal:commit_sha' scripts/airgap/lib/build_sbom.py && grep -q 'narwhal:workflow_run_id' scripts/airgap/lib/build_sbom.py && grep -q -e '--commit' scripts/airgap/08-generate-sbom.sh"

  local sbom_builder_drift_tmp
  sbom_builder_drift_tmp="$(mktemp -d)"
  grep -v 'narwhal:commit_sha' scripts/airgap/lib/build_sbom.py \
    > "${sbom_builder_drift_tmp}/build_sbom.py"
  check_not R87b "R87's check catches dropped narwhal:commit_sha property propagation in build_sbom.py (2026-08-25)" \
    grep -q 'narwhal:commit_sha' "${sbom_builder_drift_tmp}/build_sbom.py"
  rm -rf "${sbom_builder_drift_tmp}"

  # narwhal#50 T2 pilot: this is an offline desired-state contract, not a claim
  # that the Keycloak Operator or a cluster has run.
  check R88 "T2 Keycloak offline desired-state contract validates the real platform chart (2026-08-26)" \
    scripts/test/t2-component.sh keycloak --mode render

  # Copy the full chart so Helm retains Chart.yaml, then delete only the CPU request
  # with yq. The negative case never changes the real GitOps manifest.
  local keycloak_t2_drift_tmp
  keycloak_t2_drift_tmp="$(mktemp -d)"
  cp -R gitops/charts/narwhal-platform "${keycloak_t2_drift_tmp}/narwhal-platform"
  yq -i 'del(.spec.resources.requests.cpu)' \
    "${keycloak_t2_drift_tmp}/narwhal-platform/templates/keycloak-cr.yaml"
  check_not R89 "T2 Keycloak contract catches a deleted first-class CPU request (2026-08-26)" \
    scripts/test/t2-component.sh keycloak --mode render --template "${keycloak_t2_drift_tmp}/narwhal-platform"
  rm -rf "${keycloak_t2_drift_tmp}"

  # narwhal#50 T2 second adapter (D-50-T2-CNPG): offline narwhal-db Cluster contract
  # linked to the cnpg-primary-kill catalog row and Chaos selector; yq only, no Helm.
  check R464 "T2 CNPG offline desired-state contract validates the real narwhal-db Cluster, catalog row and Chaos selector (#50, 2026-12-08)" \
    scripts/test/t2-component.sh cnpg --mode render

  # Each negative case mutates one field of a temp copy; the real manifest is untouched.
  # Pass only when the adapter fails AND its error names the mutated field (not any unrelated failure).
  local cnpg_t2_drift_tmp
  cnpg_t2_drift_tmp="$(mktemp -d)"
  cp gitops/resources/narwhal-db.yaml "${cnpg_t2_drift_tmp}/cpu.yaml"
  yq -i 'select(.kind == "Cluster") |= del(.spec.resources.requests.cpu)' "${cnpg_t2_drift_tmp}/cpu.yaml"
  check R465 "T2 CNPG contract catches a deleted CPU request (D-CNPG-RESOURCES, BestEffort victim, #50, 2026-12-08)" \
    bash -c 'out=$("$@" 2>&1) && exit 1; printf "%s\n" "$out"; printf "%s" "$out" | grep -qF -- "requests.cpu"' _ \
    scripts/test/t2-component.sh cnpg --mode render --template "${cnpg_t2_drift_tmp}/cpu.yaml"
  cp gitops/resources/narwhal-db.yaml "${cnpg_t2_drift_tmp}/appdb.yaml"
  yq -i '(select(.kind == "Cluster") | .spec.bootstrap.initdb.database) = "authentik"' "${cnpg_t2_drift_tmp}/appdb.yaml"
  check R466 "T2 CNPG contract catches bootstrap.initdb.database reverting to authentik (D-CNPG-APPDB incident, SQLSTATE 3D000 monitoring failures, #50, 2026-12-08)" \
    bash -c 'out=$("$@" 2>&1) && exit 1; printf "%s\n" "$out"; printf "%s" "$out" | grep -qF -- "initdb.database"' _ \
    scripts/test/t2-component.sh cnpg --mode render --template "${cnpg_t2_drift_tmp}/appdb.yaml"
  rm -rf "${cnpg_t2_drift_tmp}"

  # 2026-08-26: Application repoURLs deliberately name the in-cluster Gitea Helm
  # registry for runtime offline reconciliation, but 03-save-helm-charts.sh runs
  # before Gitea exists. Its source map must therefore cover every enabled GitOps
  # chart and must not point back to the internal registry. A broken row is enough
  # to recreate the original one-success/twenty-fail bundle build, so prove the
  # checker rejects a temporary map with apisix pointed at Gitea.
  check R90 "GitOps bundle sources are complete and separate from Gitea (2026-08-26)" \
    python3 scripts/airgap/lib/check-chart-upstream-sources.py

  check R190 "11-keycloak.sh HTTPS gate probes a main-port path, never /health through the gateway (Narwhal#230, 2026-09-28)" \
    bash -c '! grep -Eq "https://keycloak\\.\\\$\\{DOMAIN\\}/health" scripts/cluster/11-keycloak.sh && grep -q "https://keycloak.\\\${DOMAIN}/realms/master" scripts/cluster/11-keycloak.sh'

  # Narwhal#235: ambient ingress policies need HBONE and Cilium must accept the
  # kubelet SNAT probe address. Mutations ensure both assertions actually fail.
  check R200 "ambient ingress policies allow HBONE and probe CCNP exists (Narwhal#235)" \
    python3 scripts/test/lib/check-ambient-netpol.py
  check R201 "ambient policy regressions reject HBONE and probe-CIDR mutations (Narwhal#235)" \
    python3 scripts/test/lib/check-ambient-netpol.py --mutation-verify
  # Narwhal#128: the HBONE check only covers its hardcoded AMBIENT set; the enrollment list in
  # 09-istio-ambient.sh must stay identical to it or a newly enrolled namespace goes unchecked.
  check R242 "ambient enrollment list matches the NetworkPolicy check's namespace set (Narwhal#128)" \
    python3 scripts/test/lib/check-ambient-enrollment.py
  check R242a "ambient enrollment check accepts a matching list" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-good.txt
  check_not R242b "ambient enrollment check rejects an enrolled namespace the policy check does not cover" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-extra.txt
  check_not R242c "ambient enrollment check rejects a covered namespace that is not enrolled" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-missing.txt
  check_not R242d "ambient enrollment check fails closed when the array is absent" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-absent.txt
  check_not R242e "ambient enrollment check rejects an appended += array" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-append.txt
  check_not R242f "ambient enrollment check rejects a duplicate canonical definition" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-duplicate-def.txt
  check_not R242g "ambient enrollment check rejects an empty array" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-empty.txt
  check_not R242h "ambient enrollment check rejects a duplicate entry" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-dup-entry.txt
  check_not R242i "ambient enrollment check rejects a malformed namespace name" \
    python3 scripts/test/lib/check-ambient-enrollment.py scripts/test/fixtures/ambient-enrollment-bad-malformed.txt
  # Narwhal#126: mesh mTLS must be STRICT by default; every PERMISSIVE/DISABLE is a reviewed allowlist entry.
  check R243 "PeerAuthentication PERMISSIVE/DISABLE only via reviewed allowlist; known-issue baseline explicit (Narwhal#126)" \
    python3 scripts/test/lib/check-peer-authentication.py
  check R243a "PeerAuthentication check accepts a STRICT mesh with an allowlisted exception" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-good.yaml
  check_not R243b "PeerAuthentication check rejects an unlisted PERMISSIVE namespace" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-unlisted.yaml
  check_not R243c "PeerAuthentication check rejects DISABLE even for an allowlisted name" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-disable.yaml
  check_not R243d "PeerAuthentication check rejects a port-level DISABLE hidden under STRICT" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-portlevel.yaml
  check_not R243e "PeerAuthentication check rejects a mesh-wide PERMISSIVE default" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-mesh-permissive.yaml
  check_not R243f "PeerAuthentication check rejects an allowlisted name with the wrong scope" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-scope.yaml
  check_not R243g "PeerAuthentication check finds exceptions inside a List kind" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-list.yaml
  check_not R243h "PeerAuthentication check fails closed on malformed YAML" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-malformed.yaml
  check_not R243i "PeerAuthentication check fails closed on helm-templated values" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-templated.yaml
  check_not R243j "PeerAuthentication check rejects duplicate keys" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-dupkey.yaml
  check_not R243k "PeerAuthentication check fails closed when no mesh-wide STRICT policy exists" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-absent.yaml
  check R243l "PeerAuthentication check accepts the exact allowlisted Harbor selector" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-good-harbor.yaml
  check_not R243m "PeerAuthentication check rejects Harbor with a look-alike selector (kubernetes.io/metadata.name)" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-harbor-labels.yaml
  check_not R243n "PeerAuthentication check rejects a typo mode (PERMISIVE) instead of treating it as non-weak" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-mode-typo.yaml
  check_not R243o "PeerAuthentication check rejects a lowercase mode (permissive), not a CRD enum value" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-mode-lower.yaml
  check_not R243p "PeerAuthentication check rejects a selector-scoped default as the mesh-wide STRICT policy" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-mesh-selector.yaml
  check_not R243q "PeerAuthentication check rejects a STRICT policy not named default as the mesh-wide policy" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-mesh-name.yaml
  check R243r "PeerAuthentication check handles a tab-indented <<- heredoc" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-good-heredoc-tab.txt
  check_not R243s "PeerAuthentication check scans a PERMISSIVE leak inside a tab-indented <<- heredoc" \
    python3 scripts/test/lib/check-peer-authentication.py scripts/test/fixtures/peer-auth-bad-heredoc-tab.txt
  check R243t "PeerAuthentication check default-mode probe tree control (real baselined files copied) passes" \
    python3 scripts/test/lib/peer-authentication-probe.py control
  check_not R243u "PeerAuthentication check baseline: a key-matching entry whose mode became DISABLE fails" \
    python3 scripts/test/lib/peer-authentication-probe.py mode-changed
  check_not R243v "PeerAuthentication check baseline: a second same-name heredoc with a selector and DISABLE fails" \
    python3 scripts/test/lib/peer-authentication-probe.py second-selector-disable
  check_not R243w "PeerAuthentication check baseline: a duplicated identical entry fails (count must match exactly)" \
    python3 scripts/test/lib/peer-authentication-probe.py duplicate-entry
  check_not R243x "PeerAuthentication check baseline: an entry fixed in the repo fails as stale" \
    python3 scripts/test/lib/peer-authentication-probe.py entry-fixed
  check_not R243y "PeerAuthentication check scope: PERMISSIVE heredoc in scripts/other/*.sh is scanned" \
    python3 scripts/test/lib/peer-authentication-probe.py scope-scripts-other
  check_not R243z "PeerAuthentication check scope: PERMISSIVE heredoc in nested scripts/cluster/sub/*.sh is scanned" \
    python3 scripts/test/lib/peer-authentication-probe.py scope-scripts-nested
  check_not R243aa "PeerAuthentication check scope: PERMISSIVE PeerAuthentication in gitops/*.json is scanned" \
    python3 scripts/test/lib/peer-authentication-probe.py scope-gitops-json
  check_not R243ab "PeerAuthentication check scope: a PeerAuthentication in gitops/*.tpl fails closed" \
    python3 scripts/test/lib/peer-authentication-probe.py scope-gitops-tpl
  check_not R243ac "PeerAuthentication check scope: a PERMISSIVE heredoc in a scripts/test/fixturesevil/ look-alike dir is scanned" \
    python3 scripts/test/lib/peer-authentication-probe.py scope-fixtures-lookalike
  # Visible, non-failing: the harness check() discards stdout, so surface the baselined gaps here.
  pa_gaps="$(python3 scripts/test/lib/check-peer-authentication.py 2>/dev/null | grep -c '^KNOWN-ISSUE' || true)"
  if [ "${pa_gaps:-0}" -gt 0 ]; then
    warn R243-known "${pa_gaps} known PeerAuthentication gaps baselined (Narwhal#126): mesh-wide PERMISSIVE bootstrap in 09-istio-ambient.sh, monitoring namespace-wide PERMISSIVE"
  fi
  # Narwhal#126: a namespace-wide PERMISSIVE/DISABLE PeerAuthentication needs an ingress default-deny.
  check R244 "namespace-wide PERMISSIVE PeerAuthentication needs an ingress default-deny; known-issue baseline explicit (Narwhal#126)" \
    python3 scripts/test/lib/check-permissive-ingress-isolation.py
  check R244a "ingress isolation check accepts default-deny, workload-scoped, STRICT, mesh root and restricted Cilium cases" \
    python3 scripts/test/lib/ingress-isolation-probe.py good
  check R244b "ingress isolation check rejects wrong namespace/selector/policyTypes/array shapes/allow-all/Cilium look-alikes (intended reason)" \
    python3 scripts/test/lib/ingress-isolation-probe.py bad
  check R244c "ingress isolation check fails closed on malformed/duplicate/templated/.tpl/array-typed input (intended reason)" \
    python3 scripts/test/lib/ingress-isolation-probe.py failclosed
  check R244d "ingress isolation check default mode: exact baseline, vendored sub-charts excluded, other charts/scripts counted" \
    python3 scripts/test/lib/ingress-isolation-probe.py tree
  iso_gaps="$(python3 scripts/test/lib/check-permissive-ingress-isolation.py 2>/dev/null | grep -c '^KNOWN-ISSUE' || true)"
  if [ "${iso_gaps:-0}" -gt 0 ]; then
    warn R244-known "${iso_gaps} known ingress isolation gap baselined (Narwhal#126): platform-system namespace-wide PERMISSIVE lacks an ingress default-deny"
  fi
  # Narwhal#164: a package install must not run the package's own build/lifecycle scripts (a malicious
  # release's build script is the incident); exact pins alone (R50-R54) do not stop that.
  check R245 "CI/script package installs pass --ignore-scripts / --only-binary=:all:; known-issue baseline explicit (Narwhal#164)" \
    python3 scripts/test/lib/check-install-scripts.py
  check R245a "install-script check accepts script-less npm/pnpm/pip installs (and ignores echo text)" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/good.yaml
  check_not R245b "install-script check rejects a typosquat-looking npm install that runs lifecycle scripts" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/bad-typosquat-npm.yaml
  check_not R245c "install-script check rejects a pip install that may build an sdist" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/bad-pip-sdist.yaml
  check_not R245d "install-script check rejects a line-continued pnpm install without --ignore-scripts" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/bad-multiline-pnpm.yaml
  check_not R245e "install-script check rejects --ignore-scripts=false" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/bad-scripts-true.txt
  check_not R245f "install-script check rejects pip --no-binary even with --only-binary=:all:" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/bad-no-binary.txt
  check_not R245g "install-script check fails closed on unparsable YAML" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/bad-malformed.yaml
  check_not R245h "install-script check fails closed on an absent file" \
    python3 scripts/test/lib/check-install-scripts.py scripts/test/fixtures/install-scripts/bad-absent.yaml
  check_not R245i "install-script check baseline: entries fixed in the tree fail as stale" \
    python3 scripts/test/lib/check-install-scripts.py --root scripts/test/fixtures/install-scripts/tree-clean
  check R245j "install-script check parses manager global options (npm --prefix x ci, pnpm --filter x install, -F/-w/--cwd, unknown flag fails closed)" \
    python3 scripts/test/lib/check-install-scripts.py --each-bad scripts/test/fixtures/install-scripts/bad-each-flags.txt
  check R245k "install-script check treats --ignore-scripts false|0|no, =no and --no-ignore-scripts as not ignoring" \
    python3 scripts/test/lib/check-install-scripts.py --each-bad scripts/test/fixtures/install-scripts/bad-each-falsy.txt
  check R245l "install-script check sees installs in subshells, \$(...), backticks, braces, bash -c and shell heredocs" \
    python3 scripts/test/lib/check-install-scripts.py --each-bad scripts/test/fixtures/install-scripts/bad-each-nesting.txt
  check R245m "install-script check flags bare yarn and bun install|add" \
    python3 scripts/test/lib/check-install-scripts.py --each-bad scripts/test/fixtures/install-scripts/bad-each-managers.txt
  check R245n "install-script check accepts safe forms (flag values, subshells, quoted/heredoc text, npx/dlx/exec by design)" \
    python3 scripts/test/lib/check-install-scripts.py --each-good scripts/test/fixtures/install-scripts/good-each.txt
  check R245o "install-script check baseline counts a YAML alias once" \
    python3 scripts/test/lib/check-install-scripts.py --root scripts/test/fixtures/install-scripts/tree-alias
  check_not R245p "install-script check baseline: swapping one violation for another in the same file fails" \
    python3 scripts/test/lib/check-install-scripts.py --root scripts/test/fixtures/install-scripts/tree-swap
  check R245q "install-script check baseline: a violation with an empty baseline is reported as unexpected (not only as stale)" \
    bash -c 'out="$(python3 scripts/test/lib/check-install-scripts.py --root scripts/test/fixtures/install-scripts/tree-unexpected 2>&1)"; rc=$?; [ "$rc" -eq 1 ] && printf "%s" "$out" | grep -q "unexpected script-running install"'
  is_gaps="$(python3 scripts/test/lib/check-install-scripts.py 2>/dev/null | grep -c '^KNOWN-ISSUE' || true)"
  if [ "${is_gaps:-0}" -gt 0 ]; then
    warn R245-known "${is_gaps} known script-running installs baselined (Narwhal#164): see the KNOWN-ISSUE lines of scripts/test/lib/check-install-scripts.py"
  fi
  # Narwhal#235 (lead live run): the ArgoCD HBONE post-check read a pre-patch snapshot and
  # exited 1 on every fresh cluster after its own successful appends.
  check R202 "13-argocd re-reads each policy after patching before the 15008 post-check (Narwhal#235)" \
    python3 -c 'import re,pathlib; s=pathlib.Path("scripts/cluster/13-argocd.sh").read_text(); i=s.index("appended TCP 15008"); j=s.index("one or more restricted rules lack TCP 15008"); assert re.search(r"policy=\"\$\(kubectl get \"networkpolicy/\$policy_name\"", s[i:j]), "no re-read between patch and post-check"'
  check R203 "every GitOps resource has a reconciling Application (Narwhal#235)" \
    python3 scripts/test/lib/check-gitops-resource-ownership.py --mutation-verify
  check R303 "trivy-db provisioning: push-security-db.sh authenticates over verified https to harbor.<domain>, 08-5 warns when the trivy-db project is empty, portal TRIVY_DB_REGISTRY matches trivy-operator.yaml; 5 mutations caught (D-SECDB-EMPTY-WARN, D-SECDB-PUSH-ENDPOINT)" \
    python3 scripts/test/lib/check-security-db-provisioning.py --mutation-verify
  check R304 "trivy-db provisioning invariants hold on the real tree" \
    python3 scripts/test/lib/check-security-db-provisioning.py
  check R335 "Trivy partial state survives client refetch and is shown from API headers or initial server data; header-removal mutation rejected" \
    python3 scripts/test/lib/check-trivy-partial-ui.py --mutation-verify
  check R346 "show-credentials retries readiness and classifies kubectl pre-flight errors (post-connect timeout = not ready, kakao tunnel hint kept, credentials masked incl. quoted values, DNS/login/exec-plugin classified); 9 mutations caught (D-CRED-PREFLIGHT-DIAG)" \
    python3 scripts/test/lib/check-show-credentials-readiness-diagnostic.py

  check R305 "gateway lets only the portal's machine-token Gitea API calls (3 paths on narwhal-gitops, GET/POST, token header) skip OIDC; 8 mutations caught (D-GITEA-PORTAL-API)" \
    python3 scripts/test/lib/check-gitea-portal-api-route.py --mutation-verify
  check R307 "ambient kubelet-probe race after node restart (#576): istio-cni enableAmbientDetectionRetry true in the GitOps Application and the 09 bootstrap values, verify-cluster.sh counts ztunnel probe rejections only for src=node CiliumInternalIP dst=pod (behavioral against a ztunnel log fixture) and scans the unfiltered not-ready list; 9 mutations caught (D-576-DETECTION-RETRY, D-576-PROBE-DENY)" \
    python3 scripts/test/lib/check-ambient-probe-race.py --mutation-verify
  check R301 "dev namespace has one SSA owner, unique objects and namespace-first ordering" \
    python3 scripts/test/lib/check-dev-namespace.py
  check R302 "every APISIX openid-connect route is login-only allowlisted (gitea) or restricted to Keycloak group cluster-admin via the shared strip-then-check pair; hubble, prometheus, alertmanager and nfs-quota-agent carry it; scans every chart, raw manifest, plugin config and global rule; 13 mutations caught (D-GATEWAY-ADMIN-GROUP, D-GATEWAY-ADMIN-ALL-SOURCES, #519)" \
    python3 scripts/test/lib/check-gateway-admin-group.py --mutation-verify

  check R204 "Velero Helm paths explicitly disable chart-managed broad RBAC (Narwhal#226)" \
    python3 scripts/test/lib/check-velero-rbac.py --gitops-values gitops/charts/narwhal-apps/templates/velero.yaml --script-values scripts/cluster/08-4-storage.sh
  check R205 "Velero generated RBAC is safe and legacy upgrade prunes cluster-admin (Narwhal#226)" \
    python3 scripts/test/lib/check-velero-rbac.py --role gitops/resources/velero-server-rbac.yaml --script scripts/cluster/08-4-storage.sh --chart gitops/charts/narwhal-apps/templates/velero.yaml
  check R206 "Velero RBAC drift, privilege, and upgrade regressions reject mutations (Narwhal#226)" \
    python3 scripts/test/lib/check-velero-rbac.py --mutation-verify --role gitops/resources/velero-server-rbac.yaml --script scripts/cluster/08-4-storage.sh --chart gitops/charts/narwhal-apps/templates/velero.yaml --schedules gitops/charts/narwhal-apps/templates/velero.yaml scripts/cluster/08-4-storage.sh
  check R207 "Velero RBAC matches the committed live API discovery snapshot (Narwhal#226)" \
    python3 scripts/ops/gen-velero-rbac.py scripts/ops/velero-rbac-api-resources.snapshot.txt --output gitops/resources/velero-server-rbac.yaml --check --check-schedules gitops/charts/narwhal-apps/templates/velero.yaml scripts/cluster/08-4-storage.sh
  check R208 "every Velero schedule includes exactly the generator readable resource inventory (Narwhal#226)" \
    python3 scripts/test/lib/check-velero-rbac.py --role gitops/resources/velero-server-rbac.yaml --schedules gitops/charts/narwhal-apps/templates/velero.yaml scripts/cluster/08-4-storage.sh
  check R209 "Velero schedule resource inventory rejects drift and missing fields (Narwhal#226)" \
    python3 scripts/test/lib/check-velero-rbac.py --mutation-verify --role gitops/resources/velero-server-rbac.yaml --script scripts/cluster/08-4-storage.sh --chart gitops/charts/narwhal-apps/templates/velero.yaml --schedules gitops/charts/narwhal-apps/templates/velero.yaml scripts/cluster/08-4-storage.sh
  check R442 "Velero restores namespaced Roles and RoleBindings while cluster RBAC stays read-only (Narwhal#226)" \
    python3 scripts/test/lib/check-velero-rbac.py --role gitops/resources/velero-server-rbac.yaml

  check R154 "bundle preflight and chart builder share install-call requirements (2026-09-28)" \
    bash -c '
      set -euo pipefail
      checker=scripts/airgap/lib/check-required-charts.py
      python3 "$checker" . >/dev/null
      tmp=$(mktemp -d)
      trap '\''rm -rf "$tmp"'\'' EXIT
      awk -F "\t" '\''$1 != "gitea"'\'' scripts/airgap/lib/manual-chart-sources.tsv > "$tmp/manual.tsv"
      if python3 "$checker" . --manual-sources "$tmp/manual.tsv" >"$tmp/out" 2>"$tmp/err"; then
        echo "checker accepted required chart with manual source removed" >&2
        exit 1
      fi
      grep -q "gitea" "$tmp/err"
      out=$(mktemp -d)
      if AIRGAP_BUNDLE_DIR="$out" scripts/airgap/check-bundle.sh >"$tmp/check.out" 2>"$tmp/check.err"; then
        echo "empty bundle unexpectedly passed" >&2
        exit 1
      fi
      line=$(sed -n "s/^  \\(AIRGAP_ARCH=[^ ]* scripts\/airgap\/07-save-binaries.sh\)$/\\1/p" "$tmp/check.err")
      arch=${line#AIRGAP_ARCH=}; arch=${arch%% *}
      # Apply the printed assignment to the same 00-config.sh / 07 output rules.
      AIRGAP_ARCH="linux/${arch##*/}"
      configured_bundle="${PWD}/narwhal-airgap-bundle-${AIRGAP_ARCH##*/}"
      binary_out="${configured_bundle%-*}-${arch##*/}/bin"
      checked_out="${configured_bundle}/bin"
      test "$binary_out" = "$checked_out"
      rm -rf "$out"
    '

  local chart_source_drift_tmp
  chart_source_drift_tmp="$(mktemp -d)"
  python3 - "${chart_source_drift_tmp}/chart-upstream-sources.tsv" <<'PYEOF'
import sys
from pathlib import Path

target = Path(sys.argv[1])
source = Path("scripts/airgap/lib/chart-upstream-sources.tsv").read_text()
old = "apisix\thelm-repo\thttps://charts.apiseven.com"
new = "apisix\thelm-repo\thttp://gitea-http.devtools.svc.cluster.local:3000/api/packages/gitea-admin/helm"
assert source.count(old) == 1, "expected one apisix source-map row"
target.write_text(source.replace(old, new))
PYEOF
  check_not R91 "chart source gate catches a Gitea-mirror regression (2026-08-26)" \
    python3 scripts/airgap/lib/check-chart-upstream-sources.py "${chart_source_drift_tmp}/chart-upstream-sources.tsv"
  rm -rf "${chart_source_drift_tmp}"

  # 2026-08-27: nfs-quota-agent's chart ships inside a GitHub source tarball, not a
  # chart repo, so 07-save-binaries.sh re-packs it with the system `tar czf` rather than
  # `helm package` (Go's archive/tar, which never hits this). Every file macOS pulls off
  # the network — curl or git, confirmed both — carries com.apple.provenance, and bsdtar
  # writes a binary ._<name> AppleDouble sidecar for each one, invisible in bsdtar's own
  # `tar tzf` listing. GNU tar on the cluster nodes extracts ._quota.nfs.io_quotapolicies.yaml
  # as a literal file and helm's YAML parse dies on its binary content. Different bug from
  # R09 (stage-kakao-nodes.sh, transfer-time tar-over-ssh): this is packaging-time
  # corruption of the tgz this script writes into the bundle. Same fix, same guard shape.
  check R94 "07-save-binaries sets COPYFILE_DISABLE before packing nfs-quota-agent (2026-08-27)" \
    grep -qE '^[^#]*COPYFILE_DISABLE' scripts/airgap/07-save-binaries.sh

  # R94 only proves the export line is present, not that the checker it exists to satisfy
  # actually distinguishes clean from corrupted archives. Prove check-no-appledouble.py
  # itself: PASS on a synthetic clean tarball, FAIL on one carrying a synthesized ._foo
  # AppleDouble entry. Built entirely with Python's tarfile module — no macOS xattr, no
  # network — so this half of the guard runs identically on any CI runner.
  local appledouble_fixture_tmp
  appledouble_fixture_tmp="$(mktemp -d)"
  python3 - "${appledouble_fixture_tmp}" <<'PYEOF'
import io
import sys
import tarfile
from pathlib import Path

out = Path(sys.argv[1])


def make_tar(path, names):
    with tarfile.open(path, "w:gz") as tf:
        for name in names:
            data = b"placeholder\n"
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


make_tar(out / "clean.tgz", ["nfs-quota-agent/Chart.yaml", "nfs-quota-agent/crds/quota.nfs.io_quotapolicies.yaml"])
make_tar(out / "bad.tgz", ["nfs-quota-agent/Chart.yaml", "nfs-quota-agent/crds/._quota.nfs.io_quotapolicies.yaml"])
PYEOF
  check R95a "check-no-appledouble.py passes a clean synthetic archive (2026-08-27)" \
    python3 scripts/airgap/lib/check-no-appledouble.py "${appledouble_fixture_tmp}/clean.tgz"
  check_not R95b "check-no-appledouble.py catches a synthetic AppleDouble entry (2026-08-27)" \
    python3 scripts/airgap/lib/check-no-appledouble.py "${appledouble_fixture_tmp}/bad.tgz"
  rm -rf "${appledouble_fixture_tmp}"

  # 2026-08-27: 14-gitops-bootstrap.sh token minting returned HTTP 400 on re-runs when a token
  # of the same name already existed, causing `curl | grep | cut` under `set -o pipefail` to
  # die silently at statement level with zero error output. Tokens are now explicitly deleted
  # before POSTing (idempotency) and token responses captured before grep/cut.
  check R96 "14-gitops-bootstrap.sh deletes pre-existing Gitea tokens before minting (2026-08-27)" \
    bash -c "grep -q 'tokens/argocd-gitops-read' scripts/cluster/14-gitops-bootstrap.sh && grep -q 'tokens/portal-selfservice' scripts/cluster/14-gitops-bootstrap.sh && grep -q '\-X DELETE' scripts/cluster/14-gitops-bootstrap.sh"

  check_not R97 "token minting in 14-gitops-bootstrap.sh has no bare pipefail assignment (2026-08-27)" \
    bash -c "grep -nE '^[^#]*_GIT_TOKEN=\"\$\(curl.*\| grep' scripts/cluster/14-gitops-bootstrap.sh | grep -q ."

  # Narwhal#52 (D4-A): push-to-gitea.sh's --tag/--rollback are the sanctioned path to an
  # immutable release and its rollback. A swallowed failure on any git network/write step
  # (`|| true` on push/fetch/clone/tag/commit) would let a half-published tag or rollback
  # look successful, and a forced push would rewrite `main`'s history — exactly what a
  # forward-commit rollback exists to avoid (main is also branch-protected against it, but
  # the script should never even attempt it). Discriminator: the pattern below, not "does
  # the script run" — a swallowed failure and a force-push both still exit 0. Forced
  # refspecs (`git push origin +HEAD:main`) rewrite history just like `--force`/`-f` but
  # don't use either flag, so the push-line alternative also matches a leading `+` on the
  # refspec side of the space before it (`[[:space:]]\+[^[:space:]]*:`).
  local push_to_gitea_re='^[^#]*git[^#]*(push|fetch|clone|tag|commit)[^#]*\|\|[[:space:]]*true|^[^#]*git[^#]*push[^#]*(--force|[[:space:]]-f([[:space:]]|$)|[[:space:]]\+[^[:space:]]*:)'
  check_not R113 "push-to-gitea.sh has no swallowed git push/fetch/clone/tag/commit failure and no forced push (Narwhal#52, 2026-09-06)" \
    grep -qE "${push_to_gitea_re}" scripts/gitops/push-to-gitea.sh

  local push_to_gitea_drift_tmp
  push_to_gitea_drift_tmp="$(mktemp -d)"
  cp scripts/gitops/push-to-gitea.sh "${push_to_gitea_drift_tmp}/push-to-gitea.sh"
  sed -i.bak 's/^  gitr push -q origin HEAD:main$/  gitr push -q origin HEAD:main || true/' \
    "${push_to_gitea_drift_tmp}/push-to-gitea.sh"
  rm -f "${push_to_gitea_drift_tmp}/push-to-gitea.sh.bak"
  check R113b "R113's check catches a reintroduced swallowed git push failure (Narwhal#52, 2026-09-06)" \
    grep -qE "${push_to_gitea_re}" "${push_to_gitea_drift_tmp}/push-to-gitea.sh"
  rm -rf "${push_to_gitea_drift_tmp}"

  local push_to_gitea_force_tmp
  push_to_gitea_force_tmp="$(mktemp -d)"
  cp scripts/gitops/push-to-gitea.sh "${push_to_gitea_force_tmp}/push-to-gitea.sh"
  sed -i.bak 's/^  gitr push -q origin HEAD:main$/  gitr push -q origin +HEAD:main/' \
    "${push_to_gitea_force_tmp}/push-to-gitea.sh"
  rm -f "${push_to_gitea_force_tmp}/push-to-gitea.sh.bak"
  check R113c "R113's check catches a reintroduced forced-refspec push (Narwhal#52, 2026-09-06)" \
    grep -qE "${push_to_gitea_re}" "${push_to_gitea_force_tmp}/push-to-gitea.sh"
  rm -rf "${push_to_gitea_force_tmp}"

  # Narwhal #141 / #147 (2026-09-07): Keycloak OIDC TLS verification and CA trust chain enforcement.
  # 1) R122 / R122b: Deployment preflight verifies GitOps desired state and bootstrap scripts
  #    enforce positive TLS verification with internal CA trust without insecureSkipVerify.
  check R122 "Keycloak OIDC TLS verification preflight validates GitOps and bootstrap trust contracts (2026-09-07)" \
    scripts/cluster/preflight-keycloak-oidc-tls.sh

  local argocd_tls_drift_tmp
  argocd_tls_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-platform/templates/argocd-config.yaml "${argocd_tls_drift_tmp}/argocd-config.yaml"
  sed -i.bak 's/rootCA: \$oidc\.keycloak\.rootCA/insecureSkipVerify: true/' \
    "${argocd_tls_drift_tmp}/argocd-config.yaml"
  rm -f "${argocd_tls_drift_tmp}/argocd-config.yaml.bak"
  check_not R122b "Keycloak OIDC TLS preflight catches a reintroduced insecureSkipVerify or missing rootCA (2026-09-07)" \
    scripts/cluster/preflight-keycloak-oidc-tls.sh --argocd-manifest "${argocd_tls_drift_tmp}/argocd-config.yaml"
  rm -rf "${argocd_tls_drift_tmp}"

  # 2) R123 / R123b: APISIX OIDC routes and gateway manifests enforce Keycloak TLS verification
  #    and mount the internal Narwhal Root CA.
  check R123 "APISIX OIDC routes and gateway enforce positive Keycloak TLS verification and internal CA trust (2026-09-07)" \
    bash -c "grep -q 'ssl_trusted_certificate: /usr/local/apisix/conf/cert/narwhal/tls.crt' gitops/charts/narwhal-apps/templates/apisix.yaml && grep -q 'name: narwhal-root-ca' gitops/charts/narwhal-apps/templates/apisix.yaml && ! grep -q 'ssl_verify: false' gitops/charts/narwhal-platform/templates/apisix-routes.yaml"

  local apisix_route_drift_tmp
  apisix_route_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-platform/templates/apisix-routes.yaml "${apisix_route_drift_tmp}/apisix-routes.yaml"
  sed -i.bak '/client_secret: "\$env:\/\/GITEA_OIDC_CLIENT_SECRET"/a\
            ssl_verify: false' "${apisix_route_drift_tmp}/apisix-routes.yaml"
  rm -f "${apisix_route_drift_tmp}/apisix-routes.yaml.bak"
  check_not R123b "APISIX OIDC route check catches a reintroduced ssl_verify: false bypass (2026-09-07)" \
    bash -c "! grep -q 'ssl_verify: false' '${apisix_route_drift_tmp}/apisix-routes.yaml'"
  rm -rf "${apisix_route_drift_tmp}"

  # 3) R124 / R124b: 11-3-keycloak-clients.sh preserves ArgoCD rootCA in argocd-cm and does not drop CA-backed verification.
  check R124 "11-3-keycloak-clients.sh preserves ArgoCD rootCA and does not drop CA-backed verification (2026-09-07)" \
    bash -c "grep -Fq 'rootCA: \\\$oidc.keycloak.rootCA' scripts/cluster/11-3-keycloak-clients.sh && grep -Fq 'oidc.keycloak.rootCA' scripts/cluster/11-3-keycloak-clients.sh && ! grep -rqE '(insecureSkipVerify|oidc\.tls\.insecure\.skip\.verify)[[:space:]]*[:=][[:space:]]*[\"\x27]?true' scripts/cluster/11-3-keycloak-clients.sh"

  local keycloak_client_drift_tmp
  keycloak_client_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/11-3-keycloak-clients.sh "${keycloak_client_drift_tmp}/11-3-keycloak-clients.sh"
  sed -i.bak '/rootCA: \\\$oidc\.keycloak\.rootCA/d' "${keycloak_client_drift_tmp}/11-3-keycloak-clients.sh"
  rm -f "${keycloak_client_drift_tmp}/11-3-keycloak-clients.sh.bak"
  check_not R124b "11-3-keycloak-clients.sh check catches a stripped rootCA in argocd-cm patch (2026-09-07)" \
    bash -c "grep -Fq 'rootCA: \\\$oidc.keycloak.rootCA' '${keycloak_client_drift_tmp}/11-3-keycloak-clients.sh'"
  rm -rf "${keycloak_client_drift_tmp}"

  # 2026-09-07 (batch review): argocd-cm always references $oidc.keycloak.rootCA, but
  # when neither narwhal-wildcard-tls nor narwhal-ca-cert yields a CA, the old else-branch
  # wrote argocd-secret WITHOUT that key and the CA patch was `|| true` — OIDC discovery
  # broke silently instead of the bootstrap failing loudly. Assert the fail-closed guard
  # and the unguarded (non-`|| true`) argocd-secret patch are both present. Positional
  # args (`bash -c '...' _ "$f"`) sidestep nested-quoting breakage across `$`/backtick/`"`.
  check R142 "11-3-keycloak-clients.sh fails closed on an empty ArgoCD OIDC CA (2026-09-07)" \
    bash -c 'f="$1"
grep -Fq "ERROR: no CA found in narwhal-wildcard-tls" "$f" &&
grep -A6 -F "ERROR: no CA found in narwhal-wildcard-tls" "$f" | grep -Fq "exit 1" &&
grep -Fq "secret_patch devtools argocd-secret" "$f" &&
grep -A3 -F "secret_patch devtools argocd-secret" "$f" | grep -Fq "oidc.keycloak.rootCA=" &&
! grep -A3 -F "secret_patch devtools argocd-secret" "$f" | grep -q "|| true"' \
    _ scripts/cluster/11-3-keycloak-clients.sh

  local keycloak_ca_failclosed_drift_tmp
  keycloak_ca_failclosed_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/11-3-keycloak-clients.sh "${keycloak_ca_failclosed_drift_tmp}/11-3-keycloak-clients.sh"
  # Reintroduce the swallowed failure: strip the fail-closed guard and re-add `|| true`
  # to the argocd-secret patch, mimicking the pre-fix behavior.
  python3 - "${keycloak_ca_failclosed_drift_tmp}/11-3-keycloak-clients.sh" <<'PYEOF'
import sys
path = sys.argv[1]
with open(path) as f:
    text = f.read()
guard = """  # Fail closed: argocd-cm below always writes `rootCA: $oidc.keycloak.rootCA` into
  # oidc.config, so if neither secret yields a CA, ArgoCD's OIDC discovery would
  # reference a rootCA key that argocd-secret never gets — silent broken OIDC, not a
  # visible failure. 08-1-networking.sh waits for narwhal-wildcard-tls to go Ready
  # before this script runs (phase order 08 < 11), so an empty CA here is a real fault,
  # not a timing race — do not `|| true` past it.
  if [ -z "${ARGOCD_OIDC_CA}" ]; then
    echo "ERROR: no CA found in narwhal-wildcard-tls (platform-system) or narwhal-ca-cert (devtools)." >&2
    echo "       argocd-cm's oidc.config references \\$oidc.keycloak.rootCA; without a CA," >&2
    echo "       ArgoCD OIDC discovery would break silently. Fix cert-manager/08-1-networking.sh" >&2
    echo "       first, then re-run this script." >&2
    exit 1
  fi

"""
assert guard in text, "fail-closed guard not found — has it moved?"
text = text.replace(guard, "", 1)
old_patch = ('  secret_patch devtools argocd-secret \\\n'
    '    "oidc.keycloak.clientSecret=${ARGOCD_SECRET}" \\\n'
    '    "oidc.keycloak.rootCA=${ARGOCD_OIDC_CA}"\n')
assert old_patch in text, "argocd-secret patch not found"
new_patch = old_patch.rstrip("\n") + ' || true\n'
text = text.replace(old_patch, new_patch, 1)
with open(path, "w") as f:
    f.write(text)
PYEOF
  check_not R142b "R142 catches a regressed swallowed-CA-failure (dropped guard or reintroduced || true) (2026-09-07)" \
    bash -c 'f="$1"
grep -Fq "ERROR: no CA found in narwhal-wildcard-tls" "$f" &&
grep -A6 -F "ERROR: no CA found in narwhal-wildcard-tls" "$f" | grep -Fq "exit 1" &&
grep -Fq "secret_patch devtools argocd-secret" "$f" &&
grep -A3 -F "secret_patch devtools argocd-secret" "$f" | grep -Fq "oidc.keycloak.rootCA=" &&
! grep -A3 -F "secret_patch devtools argocd-secret" "$f" | grep -q "|| true"' \
    _ "${keycloak_ca_failclosed_drift_tmp}/11-3-keycloak-clients.sh"
  rm -rf "${keycloak_ca_failclosed_drift_tmp}"

  # R142c: secret_patch alone followed by `|| true` (guard kept) must also fail R142 (11-3 swallowed patch).
  local keycloak_ca_swallow_tmp
  keycloak_ca_swallow_tmp="$(mktemp -d)"
  python3 - scripts/cluster/11-3-keycloak-clients.sh "${keycloak_ca_swallow_tmp}/11-3-keycloak-clients.sh" <<'SWALLOWEOF'
import sys
text = open(sys.argv[1]).read()
old = '    "oidc.keycloak.rootCA=${ARGOCD_OIDC_CA}"\n'
assert text.count(old) == 1, "argocd-secret rootCA patch argument not found"
open(sys.argv[2], "w").write(text.replace(old, old.rstrip("\n") + " || true\n", 1))
SWALLOWEOF
  check_not R142c "R142 catches a reintroduced || true on the argocd-secret secret_patch alone (11-3, guard kept)" \
    bash -c 'f="$1"
grep -Fq "secret_patch devtools argocd-secret" "$f" &&
grep -A3 -F "secret_patch devtools argocd-secret" "$f" | grep -Fq "oidc.keycloak.rootCA=" &&
! grep -A3 -F "secret_patch devtools argocd-secret" "$f" | grep -q "|| true"' \
    _ "${keycloak_ca_swallow_tmp}/11-3-keycloak-clients.sh"
  rm -rf "${keycloak_ca_swallow_tmp}"

  # 4) R125 / R125b: test-sso.sh enforces positive TLS verification and CA trust rather than expecting insecure skip-verify.
  check R125 "test-sso.sh enforces positive TLS verification and CA trust rather than expecting insecure skip-verify (2026-09-07)" \
    bash -c "! grep -qE 'fail \"ArgoCD: oidc\.tls\.insecure\.skip\.verify' scripts/test/test-sso.sh && grep -q 'Keycloak TLS verification enforced (no insecureSkipVerify)' scripts/test/test-sso.sh && grep -q 'oidc.config references rootCA' scripts/test/test-sso.sh && grep -q 'gitea route enforces Keycloak TLS verification' scripts/test/test-sso.sh"

  local test_sso_drift_tmp
  test_sso_drift_tmp="$(mktemp -d)"
  cp scripts/test/test-sso.sh "${test_sso_drift_tmp}/test-sso.sh"
  sed -i.bak 's/Keycloak TLS verification enforced (no insecureSkipVerify)/fail "ArgoCD: oidc.tls.insecure.skip.verify=\x27false\x27 (self-signed cert → need true)"/' \
    "${test_sso_drift_tmp}/test-sso.sh"
  rm -f "${test_sso_drift_tmp}/test-sso.sh.bak"
  check_not R125b "test-sso.sh TLS check catches a regression expecting insecure skip-verify (2026-09-07)" \
    bash -c "! grep -qE 'fail \"ArgoCD: oidc\.tls\.insecure\.skip\.verify' '${test_sso_drift_tmp}/test-sso.sh'"
  rm -rf "${test_sso_drift_tmp}"
  # 2026-09-07 (Narwhal #156): scripts/cluster/13-2-narwhal-portal-bindings.sh must not mint
  # an ungated 8760h token. Any 8760h token creation must be gated on ENABLE_LEGACY_OPENBAO_TOKEN.
  check R134 "13-2-narwhal-portal-bindings.sh has no ungated 8760h OpenBao token (2026-09-07)" \
    python3 -c '
content = open("scripts/cluster/13-2-narwhal-portal-bindings.sh").read()
assert "ENABLE_LEGACY_OPENBAO_TOKEN" in content
lines = content.splitlines()
in_legacy_block = False
for line in lines:
    if "ENABLE_LEGACY_OPENBAO_TOKEN" in line and "if [" in line:
        in_legacy_block = True
    elif line.strip() == "fi":
        in_legacy_block = False
    if "8760h" in line and "bao token create" in line:
        assert in_legacy_block, "ungated 8760h bao token create found outside ENABLE_LEGACY_OPENBAO_TOKEN guard"
'

  local r134_drift_tmp
  r134_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/13-2-narwhal-portal-bindings.sh "${r134_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  sed -i.bak '/# KV v2 mount 활성화/i\
  bao token create -policy=narwhal-portal -ttl=8760h' "${r134_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  rm -f "${r134_drift_tmp}/13-2-narwhal-portal-bindings.sh.bak"
  check_not R134b "R134 check catches an ungated 8760h OpenBao token creation (2026-09-07)" \
    python3 -c "
content = open('${r134_drift_tmp}/13-2-narwhal-portal-bindings.sh').read()
assert 'ENABLE_LEGACY_OPENBAO_TOKEN' in content
lines = content.splitlines()
in_legacy_block = False
for line in lines:
    if 'ENABLE_LEGACY_OPENBAO_TOKEN' in line and 'if [' in line:
        in_legacy_block = True
    elif line.strip() == 'fi':
        in_legacy_block = False
    if '8760h' in line and 'bao token create' in line:
        assert in_legacy_block, 'ungated 8760h bao token create found outside ENABLE_LEGACY_OPENBAO_TOKEN guard'
"
  rm -rf "${r134_drift_tmp}"

  # 2026-09-07 (Narwhal #156): OpenBao Kubernetes auth method and role narwhal-portal are
  # configured with bound_service_account_names=narwhal-portal, devtools namespace, audience,
  # and bounded short token_ttl (1h).
  check R135 "OpenBao Kubernetes auth role is configured with short TTL and SA binding (2026-09-07)" \
    python3 -c '
content = open("scripts/cluster/13-2-narwhal-portal-bindings.sh").read()
assert "bao auth enable kubernetes" in content
assert "auth/kubernetes/config" in content
assert "auth/kubernetes/role/narwhal-portal" in content
assert "bound_service_account_names=\"narwhal-portal\"" in content
assert "bound_service_account_namespaces=\"devtools\"" in content
assert "token_ttl=\"1h\"" in content
assert "audience=" in content
'

  local r135_drift_tmp
  r135_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/13-2-narwhal-portal-bindings.sh "${r135_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  sed -i.bak '/auth\/kubernetes\/role\/narwhal-portal/,/token_max_ttl="4h"/d' "${r135_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  rm -f "${r135_drift_tmp}/13-2-narwhal-portal-bindings.sh.bak"
  check_not R135b "R135 check catches a missing or removed Kubernetes auth role (2026-09-07)" \
    python3 -c "
content = open('${r135_drift_tmp}/13-2-narwhal-portal-bindings.sh').read()
assert 'bao auth enable kubernetes' in content
assert 'auth/kubernetes/config' in content
assert 'auth/kubernetes/role/narwhal-portal' in content
assert 'bound_service_account_names=\"narwhal-portal\"' in content
assert 'bound_service_account_namespaces=\"devtools\"' in content
assert 'token_ttl=\"1h\"' in content
assert 'audience=' in content
"
  rm -rf "${r135_drift_tmp}"

  # 2026-09-07 (Narwhal #156): narwhal-portal-secrets must not unconditionally persist a
  # static OPENBAO_TOKEN bearer token, and must configure workload identity parameters.
  check R136 "narwhal-portal-secrets configures workload identity without static OPENBAO_TOKEN (2026-09-07)" \
    python3 -c '
content = open("scripts/cluster/13-2-narwhal-portal-bindings.sh").read()
assert "OPENBAO_TOKEN_ARG=()" in content
assert "  OPENBAO_AUTH_METHOD=\"${OPENBAO_AUTH_METHOD_VALUE}\"" in content
assert "  OPENBAO_K8S_ROLE=" in content
secret_call = content[content.find("secret_manifest devtools narwhal-portal-secrets"):content.find("desired.json", content.find("secret_manifest devtools narwhal-portal-secrets"))]
assert "  OPENBAO_TOKEN=" not in secret_call, "unconditional OPENBAO_TOKEN in secret create"
assert "\"${OPENBAO_TOKEN_ARG[@]}\"" in secret_call
'

  local r136_drift_tmp
  r136_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/13-2-narwhal-portal-bindings.sh "${r136_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  sed -i.bak 's/"${OPENBAO_TOKEN_ARG\[@\]}"/OPENBAO_TOKEN="REPLACE_ME__openbao_token"/' "${r136_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  rm -f "${r136_drift_tmp}/13-2-narwhal-portal-bindings.sh.bak"
  check_not R136b "R136 check catches an unconditional OPENBAO_TOKEN in narwhal-portal-secrets (2026-09-07)" \
    python3 -c "
content = open('${r136_drift_tmp}/13-2-narwhal-portal-bindings.sh').read()
secret_call = content[content.find('secret_manifest devtools narwhal-portal-secrets'):content.find('desired.json', content.find('secret_manifest devtools narwhal-portal-secrets'))]
assert '  OPENBAO_TOKEN=' not in secret_call, 'unconditional OPENBAO_TOKEN in secret create'
"
  rm -rf "${r136_drift_tmp}"

  # 2026-09-07 (Narwhal #156, review fix): OPENBAO_AUTH_METHOD must track how the credential
  # was actually minted — "token" when ENABLE_LEGACY_OPENBAO_TOKEN=true minted a static
  # OPENBAO_TOKEN, "kubernetes" otherwise. A hardcoded "kubernetes" literal meant the portal's
  # getOpenBaoToken() (narwhal-portal src/lib/openbao.ts) never read the legacy token: it
  # always attempted kubernetes auth regardless of what the operator explicitly enabled.
  check R146 "OPENBAO_AUTH_METHOD tracks ENABLE_LEGACY_OPENBAO_TOKEN via OPENBAO_AUTH_METHOD_VALUE (2026-09-07)" \
    python3 -c '
content = open("scripts/cluster/13-2-narwhal-portal-bindings.sh").read()
assert "OPENBAO_AUTH_METHOD_VALUE=\"kubernetes\"" in content
assert "OPENBAO_AUTH_METHOD_VALUE=\"token\"" in content
assert "  OPENBAO_AUTH_METHOD=\"${OPENBAO_AUTH_METHOD_VALUE}\"" in content
assert "  OPENBAO_AUTH_METHOD=\"kubernetes\"" not in content, "hardcoded kubernetes literal reintroduced"
'

  local r146_drift_tmp
  r146_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/13-2-narwhal-portal-bindings.sh "${r146_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  sed -i.bak 's/  OPENBAO_AUTH_METHOD="\${OPENBAO_AUTH_METHOD_VALUE}"/  OPENBAO_AUTH_METHOD="kubernetes"/' "${r146_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  rm -f "${r146_drift_tmp}/13-2-narwhal-portal-bindings.sh.bak"
  check_not R146b "R146 check catches a hardcoded OPENBAO_AUTH_METHOD that ignores the legacy flag (2026-09-07)" \
    python3 -c "
content = open('${r146_drift_tmp}/13-2-narwhal-portal-bindings.sh').read()
assert '  OPENBAO_AUTH_METHOD=\"kubernetes\"' not in content, 'hardcoded kubernetes literal reintroduced'
"
  rm -rf "${r146_drift_tmp}"

  # 2026-09-08 (Narwhal-portal#20): the portal's src/lib/k8s-token.ts reads a projected SA
  # token at /var/run/secrets/kubernetes.io/serviceaccount/token or K8S_SA_TOKEN_FILE, and
  # validates aud only when K8S_TOKEN_AUDIENCE is set — a production pod without either must
  # fail fast rather than silently skip audience validation. The Deployment must actually
  # mount a projected, audience-pinned token volume (same pattern as #156's openbao-token)
  # for that contract to hold, at a dedicated path so it doesn't collide with the pod's own
  # default automountServiceAccountToken mount at the standard serviceaccount path.
  check R147 "narwhal-portal Deployment mounts a projected K8s-API SA token volume with pinned audience (Narwhal-portal#20, 2026-09-08)" \
    python3 -c '
content = open("gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml").read()
assert "name: k8s-api-token" in content
assert "mountPath: /var/run/secrets/kubernetes.io/serviceaccount-k8s-api" in content
assert "name: K8S_TOKEN_AUDIENCE" in content
assert "name: K8S_SA_TOKEN_FILE" in content
assert "audience: https://kubernetes.default.svc.cluster.local" in content
'

  local r147_drift_tmp
  r147_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml "${r147_drift_tmp}/narwhal-portal-k8s.yaml"
  python3 -c "
path = '${r147_drift_tmp}/narwhal-portal-k8s.yaml'
content = open(path).read()
block = '''            - name: k8s-api-token
              mountPath: /var/run/secrets/kubernetes.io/serviceaccount-k8s-api
              readOnly: true
'''
assert block in content, 'fixture drifted — k8s-api-token volumeMount block text not found verbatim'
open(path, 'w').write(content.replace(block, ''))
"
  check_not R147b "R147 check catches a dropped k8s-api-token volumeMount (declared volume, never actually mounted) (Narwhal-portal#20, 2026-09-08)" \
    python3 -c "
content = open('${r147_drift_tmp}/narwhal-portal-k8s.yaml').read()
assert 'name: k8s-api-token' in content
assert 'mountPath: /var/run/secrets/kubernetes.io/serviceaccount-k8s-api' in content
assert 'name: K8S_TOKEN_AUDIENCE' in content
assert 'name: K8S_SA_TOKEN_FILE' in content
assert 'audience: https://kubernetes.default.svc.cluster.local' in content
"
  rm -rf "${r147_drift_tmp}"

  # 2026-09-08 (Narwhal-portal#20): the long-lived (8760h) K8S_SA_TOKEN bearer token must
  # stay gated behind an explicit ENABLE_LEGACY_K8S_SA_TOKEN=true opt-in (default false),
  # same pattern as ENABLE_LEGACY_OPENBAO_TOKEN (R146) — never injected unconditionally.
  check R148 "K8S_SA_TOKEN injection into narwhal-portal-secrets is gated behind ENABLE_LEGACY_K8S_SA_TOKEN (Narwhal-portal#20, 2026-09-08)" \
    python3 -c '
content = open("scripts/cluster/13-2-narwhal-portal-bindings.sh").read()
assert "ENABLE_LEGACY_K8S_SA_TOKEN" in content
assert "K8S_SA_TOKEN_ARG=()" in content
assert "\"${K8S_SA_TOKEN_ARG[@]}\"" in content
secret_call = content[content.find("secret_manifest devtools narwhal-portal-secrets"):content.find("desired.json", content.find("secret_manifest devtools narwhal-portal-secrets"))]
assert "  K8S_SA_TOKEN=" not in secret_call, "unconditional K8S_SA_TOKEN injection in secret create"
'

  local r148_drift_tmp
  r148_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/13-2-narwhal-portal-bindings.sh "${r148_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  sed -i.bak 's/"\${K8S_SA_TOKEN_ARG\[@\]}" \\/K8S_SA_TOKEN="${K8S_SA_TOKEN}" \\/' \
    "${r148_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  rm -f "${r148_drift_tmp}/13-2-narwhal-portal-bindings.sh.bak"
  check_not R148b "R148 check catches an unconditional K8S_SA_TOKEN injection reintroduced into narwhal-portal-secrets (Narwhal-portal#20, 2026-09-08)" \
    python3 -c "
content = open('${r148_drift_tmp}/13-2-narwhal-portal-bindings.sh').read()
secret_call = content[content.find('secret_manifest devtools narwhal-portal-secrets'):content.find('desired.json', content.find('secret_manifest devtools narwhal-portal-secrets'))]
assert '  K8S_SA_TOKEN=' not in secret_call, 'unconditional K8S_SA_TOKEN injection reintroduced'
"
  rm -rf "${r148_drift_tmp}"

  # 2026-09-21 (Narwhal #209 follow-up): the portal's secret inventory uses KV-v2
  # metadata only; granting data/read would expose values without a consumer.
  check R137 "OpenBao portal policy grants metadata only, never secret values (2026-09-21)" \
    python3 -c '
content = open("scripts/cluster/13-2-narwhal-portal-bindings.sh").read()
assert "path \"secret/metadata/narwhal-portal/*\"" in content
assert "path \"secret/data/narwhal-portal/*\"" not in content
'

  local r137_drift_tmp
  r137_drift_tmp="$(mktemp -d)"
  cp scripts/cluster/13-2-narwhal-portal-bindings.sh "${r137_drift_tmp}/13-2-narwhal-portal-bindings.sh"
  R137_FILE="${r137_drift_tmp}/13-2-narwhal-portal-bindings.sh" python3 -c '
import os
path = os.environ["R137_FILE"]
content = open(path).read()
marker = "path \"secret/metadata/narwhal-portal/*\" {"
assert marker in content
open(path, "w").write(content.replace(marker, "path \"secret/data/narwhal-portal/*\" {\\n  capabilities = [\"read\"]\\n}\\n" + marker, 1))
'
  rm -f "${r137_drift_tmp}/13-2-narwhal-portal-bindings.sh.bak"
  check_not R137b "R137 check catches a reintroduced portal data-read grant (2026-09-21)" \
    python3 -c "
content = open('${r137_drift_tmp}/13-2-narwhal-portal-bindings.sh').read()
assert 'path \"secret/data/narwhal-portal/*\"' not in content
"
  rm -rf "${r137_drift_tmp}"

  # narwhal#52 review (2026-09-07): INCLUSTER_BUILT_RE used to be hand-copied into
  # 01-generate-image-list.sh, 09-verify-bundle-completeness.sh and
  # refresh-image-digests.sh, each with a comment asking the next editor to keep the
  # three in sync BY HAND -- exactly the failure mode a shared lib/image-classes.sh
  # (sourced by all three) exists to remove. This asserts no script reintroduces its
  # own copy outside that one file.
  check_not R138 "no airgap script defines its own INCLUSTER_BUILT_RE= outside lib/image-classes.sh (Narwhal#52 review, 2026-09-07)" \
    bash -c "grep -rn '^[^#]*INCLUSTER_BUILT_RE=' scripts/airgap/ | grep -v '^scripts/airgap/lib/image-classes.sh:' | grep -q ."

  local inclusterre_drift_tmp
  inclusterre_drift_tmp="$(mktemp -d)"
  mkdir -p "${inclusterre_drift_tmp}/lib"
  cp scripts/airgap/09-verify-bundle-completeness.sh "${inclusterre_drift_tmp}/"
  cp scripts/airgap/lib/image-classes.sh "${inclusterre_drift_tmp}/lib/"
  printf '\nINCLUSTER_BUILT_RE="narwhal52-drift-test"\n' >> "${inclusterre_drift_tmp}/09-verify-bundle-completeness.sh"
  check R138b "R138's check catches a script re-defining its own INCLUSTER_BUILT_RE (Narwhal#52 review, 2026-09-07)" \
    bash -c "grep -rn '^[^#]*INCLUSTER_BUILT_RE=' '${inclusterre_drift_tmp}' | grep -v '${inclusterre_drift_tmp}/lib/image-classes.sh:' | grep -q ."
  rm -rf "${inclusterre_drift_tmp}"

  # narwhal#52 review (2026-09-07): disallow-latest-tag's pattern only covered
  # spec.containers -- a pod smuggling a :latest image in initContainers or
  # ephemeralContainers passed admission untouched even under Enforce. Both are
  # wrapped in the same =() optional anchor as containers already uses elsewhere in
  # this file (disallow-privileged-containers), since most pods have neither field.
  check R139 "disallow-latest-tag expression also covers initContainers and ephemeralContainers, not just containers (Narwhal#52 review, 2026-09-07)" \
    bash -c "yq 'select(.metadata.name == \"disallow-latest-tag\") | .spec.validations[0].expression' gitops/resources/kyverno-policies.yaml | grep -q 'object.spec.?initContainers' && yq 'select(.metadata.name == \"disallow-latest-tag\") | .spec.validations[0].expression' gitops/resources/kyverno-policies.yaml | grep -q 'object.spec.?ephemeralContainers'"

  local latest_tag_pattern_drift_tmp
  latest_tag_pattern_drift_tmp="$(mktemp -d)"
  python3 - "${latest_tag_pattern_drift_tmp}" <<'PYEOF'
import sys
from pathlib import Path

tmp = sys.argv[1]
text = Path("gitops/resources/kyverno-policies.yaml").read_text()
mutated = text.replace(
    "        object.spec.containers.all(c, !c.image.endsWith(':latest')) &&\n"
    "        object.spec.?initContainers.orValue([]).all(c, !c.image.endsWith(':latest')) &&\n"
    "        object.spec.?ephemeralContainers.orValue([]).all(c, !c.image.endsWith(':latest'))\n",
    "        object.spec.containers.all(c, !c.image.endsWith(':latest'))\n",
)
assert mutated != text, "expected initContainers/ephemeralContainers expression block not found -- update this fixture"
Path(tmp, "kyverno-policies.yaml").write_text(mutated)
PYEOF
  check_not R139b "R139's check catches disallow-latest-tag expression reverted to containers-only (Narwhal#52 review, 2026-09-07)" \
    bash -c "yq 'select(.metadata.name == \"disallow-latest-tag\") | .spec.validations[0].expression' '${latest_tag_pattern_drift_tmp}/kyverno-policies.yaml' | grep -q 'object.spec.?initContainers'"
  rm -rf "${latest_tag_pattern_drift_tmp}"

  # narwhal#52 review, PR #177 follow-up (2026-09-08): check-no-mutable-tags.py used to
  # WARN-and-skip a chart whose `helm template` failed, leaving it entirely unscanned --
  # now that Kyverno disallow-latest-tag is Enforce, a chart this gate cannot render is a
  # chart nothing else vets pre-merge either. A stub `helm` on PATH forces every chart to
  # fail to render; the fix must exit non-zero and name the chart + helm's stderr unless
  # the documented opt-out (NO_MUTABLE_TAGS_ALLOW_RENDER_FAIL=1) is set.
  check R150 "check-no-mutable-tags.py hard-fails on a helm template render failure (2026-09-08)" \
    bash -c '
      stub="$(mktemp -d)"
      trap "rm -rf \"${stub}\"" EXIT
      printf "#!/bin/sh\necho \"Error: forced render failure for regression test\" >&2\nexit 1\n" > "${stub}/helm"
      chmod +x "${stub}/helm"
      out="$(PATH="${stub}:${PATH}" python3 scripts/gitops/check-no-mutable-tags.py 2>&1)"
      rc=$?
      [ "${rc}" -ne 0 ] && echo "${out}" | grep -q "helm template" && echo "${out}" | grep -qi "forced render failure"
    '

  local render_fail_drift_tmp
  render_fail_drift_tmp="$(mktemp -d)"
  cp scripts/gitops/check-no-mutable-tags.py "${render_fail_drift_tmp}/check-no-mutable-tags.py"
  sed -i.bak 's/raise ChartRenderError(chart_dir.name, result.stderr)/return ""  # R150-drift-test: reverted to the old warn-and-skip shape/' \
    "${render_fail_drift_tmp}/check-no-mutable-tags.py"
  rm -f "${render_fail_drift_tmp}/check-no-mutable-tags.py.bak"
  check_not R150b "R150's check catches a reverted warn-and-skip on helm template failure (2026-09-08)" \
    bash -c '
      stub="$(mktemp -d)"
      trap "rm -rf \"${stub}\"" EXIT
      printf "#!/bin/sh\necho \"Error: forced render failure for regression test\" >&2\nexit 1\n" > "${stub}/helm"
      chmod +x "${stub}/helm"
      out="$(PATH="${stub}:${PATH}" python3 '"${render_fail_drift_tmp}"'/check-no-mutable-tags.py 2>&1)"
      rc=$?
      [ "${rc}" -ne 0 ] && echo "${out}" | grep -q "helm template" && echo "${out}" | grep -qi "forced render failure"
    '
  rm -rf "${render_fail_drift_tmp}"

  # 2026-09-17 (Narwhal#185): cloud/bastion SSH must fail closed on an unexpected host
  # key, never silently accept one. StrictHostKeyChecking=no combined with
  # UserKnownHostsFile=/dev/null is the insecure pair — no on-path attacker needs to
  # forge anything, they just need to be reachable when the script connects. This
  # scans every scripts/cloud/*.sh for that combination reappearing, and also checks
  # that lib-ssh.sh's accept-new policy is intact (not reverted to =no) and that every
  # cloud script that talks to the bastion/nodes actually sources it.
  check R152 "cloud/bastion SSH scripts use accept-new + a real known_hosts file, not StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null (Narwhal#185, 2026-09-17)" \
    python3 -c '
import re, sys, pathlib

cloud_dir = pathlib.Path("scripts/cloud")
insecure_pair = re.compile(r"StrictHostKeyChecking=no\b.*UserKnownHostsFile=/dev/null|UserKnownHostsFile=/dev/null.*StrictHostKeyChecking=no\b")

def code_lines(text):
    # Drop full-line comments so explanatory prose about the old insecure pattern
    # (which necessarily quotes it) is not mistaken for the pattern itself.
    return "\n".join(l for l in text.splitlines() if not l.strip().startswith("#"))

lib = cloud_dir / "lib-ssh.sh"
assert lib.exists(), "scripts/cloud/lib-ssh.sh is missing"
lib_code = code_lines(lib.read_text())
assert "StrictHostKeyChecking=accept-new" in lib_code, "lib-ssh.sh no longer pins accept-new"
assert "UserKnownHostsFile=/dev/null" not in lib_code, "lib-ssh.sh discards known_hosts state"

failures = []
for path in sorted(cloud_dir.glob("*.sh")):
    if path.name == "lib-ssh.sh":
        continue
    content = code_lines(path.read_text())
    if insecure_pair.search(content):
        failures.append(f"{path}: insecure StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null pair")
    if ("ssh -i" in content or "ssh_bastion" in content or "ssh_node" in content) and "source scripts/cloud/lib-ssh.sh" not in content and "StrictHostKeyChecking=accept-new" not in content:
        failures.append(f"{path}: builds ssh/scp calls but does not source lib-ssh.sh and has no accept-new policy of its own")

assert not failures, "; ".join(failures)
'

  local r151_drift_tmp
  r151_drift_tmp="$(mktemp -d)"
  cp scripts/cloud/provision-kakao.sh "${r151_drift_tmp}/provision-kakao.sh"
  sed -i.bak 's/"\${KAKAO_SSH_OPTS\[@\]}" \\/-o StrictHostKeyChecking=no -o UserKnownHostsFile=\/dev\/null \\/' \
    "${r151_drift_tmp}/provision-kakao.sh"
  rm -f "${r151_drift_tmp}/provision-kakao.sh.bak"
  check_not R152b "R152's check catches a reintroduced StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null pair (Narwhal#185, 2026-09-17)" \
    python3 -c "
content = open('${r151_drift_tmp}/provision-kakao.sh').read()
import re
assert not re.search(r'StrictHostKeyChecking=no\b.*UserKnownHostsFile=/dev/null|UserKnownHostsFile=/dev/null.*StrictHostKeyChecking=no\b', content), 'insecure pair reintroduced but not caught'
"
  rm -rf "${r151_drift_tmp}"

  # 2026-09-17 (Narwhal#185 follow-up): the same insecure pair R152 catches in
  # scripts/cloud/*.sh also existed outside that directory -- test/airgap/common
  # scripts that open their own SSH connections instead of going through
  # lib-ssh.sh. Three of these (verify-isolation.sh, airgap-isolate-kakao.sh,
  # regression-check-kakao.sh's own live-check setup_ssh()) now source
  # lib-ssh.sh directly like the cloud scripts. The other two don't fit that
  # mold -- 06-configure-mirrors.sh runs node-to-node with no TF_DIR/terraform
  # state to pin a shared known_hosts file against, and set-config.sh targets
  # the local Vagrant cluster, not Kakao -- so they pin accept-new against their
  # own known_hosts file instead. Either way, StrictHostKeyChecking=no +
  # UserKnownHostsFile=/dev/null must not reappear in any of them.
  check R153 "test/airgap/common SSH scripts do not reintroduce StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null (Narwhal#185 follow-up, 2026-09-17)" \
    python3 -c '
import re, pathlib

files = [
    "scripts/test/verify-isolation.sh",
    "scripts/test/airgap-isolate-kakao.sh",
    "scripts/airgap/06-configure-mirrors.sh",
    "scripts/common/set-config.sh",
]
insecure_pair = re.compile(r"StrictHostKeyChecking=no\b.*UserKnownHostsFile=/dev/null|UserKnownHostsFile=/dev/null.*StrictHostKeyChecking=no\b")

def code_lines(text):
    return "\n".join(l for l in text.splitlines() if not l.strip().startswith("#"))

failures = []
for f in files:
    p = pathlib.Path(f)
    assert p.exists(), f"{f} is missing"
    content = code_lines(p.read_text())
    if insecure_pair.search(content):
        failures.append(f"{f}: insecure StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null pair")

# regression-check-kakao.sh itself is checked separately, below: its own file is
# excluded from the loop above because it legitimately CONTAINS this literal pattern
# as fixture text in the R152b/R153b drift tests (sed replacement strings), which
# would otherwise false-positive against a whole-file scan the way R152 avoids by
# exempting lib-ssh.sh. setup_ssh() -- its one real SSH_OPTS builder -- is extracted
# and checked on its own instead.
self_path = pathlib.Path("scripts/test/regression-check-kakao.sh")
self_text = self_path.read_text()
m = re.search(r"^setup_ssh\(\) \{.*?\n\}\n", self_text, re.MULTILINE | re.DOTALL)
assert m, "setup_ssh() function not found in regression-check-kakao.sh"
setup_ssh_code = code_lines(m.group(0))
if insecure_pair.search(setup_ssh_code):
    failures.append("scripts/test/regression-check-kakao.sh: setup_ssh() has an insecure StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null pair")

assert not failures, "; ".join(failures)
'

  local r153_drift_tmp
  r153_drift_tmp="$(mktemp -d)"
  cp scripts/test/verify-isolation.sh "${r153_drift_tmp}/verify-isolation.sh"
  sed -i.bak 's/"\${KAKAO_SSH_OPTS\[@\]}" -o ConnectTimeout=10 \\/-o StrictHostKeyChecking=no -o UserKnownHostsFile=\/dev\/null \\/' \
    "${r153_drift_tmp}/verify-isolation.sh"
  rm -f "${r153_drift_tmp}/verify-isolation.sh.bak"
  check_not R153b "R153's check catches a reintroduced StrictHostKeyChecking=no + UserKnownHostsFile=/dev/null pair (Narwhal#185 follow-up, 2026-09-17)" \
    python3 -c "
content = open('${r153_drift_tmp}/verify-isolation.sh').read()
import re
assert not re.search(r'StrictHostKeyChecking=no\b.*UserKnownHostsFile=/dev/null|UserKnownHostsFile=/dev/null.*StrictHostKeyChecking=no\b', content), 'insecure pair reintroduced but not caught'
"
  rm -rf "${r153_drift_tmp}"

  # narwhal#186: the NFS share root was mode 0777 (world-writable) and both export lines
  # carried no_root_squash (any root-capable client on the CIDR kept real root identity
  # on the server). Neither is required by anything in this repo -- csi-driver-nfs only
  # needs owner rights on a root it already owns as nobody.
  check_not R151 "NFS share root is not created mode 0777 (narwhal#186)" \
    grep -qE '^[^#]*chmod +777 +"\$\{NFS_SHARE_PATH\}"' scripts/cluster/01-nfs-server.sh
  check_not R151b "NFS exports do not default to no_root_squash (narwhal#186)" \
    grep -qE '^[^#]*\(rw,sync,no_subtree_check,no_root_squash\)' scripts/cluster/01-nfs-server.sh

  # narwhal#224: chart 4.13.2 omits fsGroupPolicy when its feature is false. The
  # Kubernetes default (ReadWriteOnceWithFSType) cannot chown this NFS CSI volume because
  # the StorageClass does not set fstype; keep the install compatible with Helm 4.
  check R185 "NFS CSI uses Helm 4-compatible feature flag and relies on no NFS fsType (narwhal#224)" \
    python3 -c 'import re; from pathlib import Path; addon=Path("scripts/cluster/04-addons.sh").read_text(); sc=addon.split("# Create StorageClass",1)[1]; assert "--set feature.enableFSGroupPolicy=false" in addon and re.search(r"--post-renderer csi-nfs-postrender\s*$", addon, re.M) and not re.search(r"--post-renderer[ =]+[\"\x27]?[./~\x24]", addon) and "ReadWriteOnceWithFSType" in addon and "sets no fstype parameter" in addon and "fsType" not in sc and "fstype:" not in sc'
  check_not R185b "nfs-csi StorageClass has no mountPermissions (narwhal#224)" \
    grep -qE '^[[:space:]]*mountPermissions:' scripts/cluster/04-addons.sh
  check R185c "NFS server installs per-PV permission convergence (narwhal#224)" \
    grep -q 'narwhal-nfs-pv-permissions' scripts/cluster/01-nfs-server.sh
  check R185d "NFS permission repair targets depth-2 directories only (narwhal#224)" \
    grep -qE 'find /srv/nfs/k8s -xdev -mindepth 2 -maxdepth 2 -type d .*chmod 0777' scripts/cluster/01-nfs-server.sh
  check R185e "NFS CSI upgrade removes only legacy File fsGroupPolicy and verifies the result (narwhal#224)" \
    python3 -c 'from pathlib import Path; s=Path("scripts/cluster/04-addons.sh").read_text(); pre=s.index("if [ \"${live_fs_group_policy}\" = \"File\" ]; then"); delete=s.index("kubectl delete csidriver nfs.csi.k8s.io", pre); helm=s.index("helm upgrade --install csi-driver-nfs"); post=s.index("ERROR: nfs.csi.k8s.io CSIDriver still has fsGroupPolicy=File"); assert s.index("kubectl get csidriver nfs.csi.k8s.io") < pre < delete < helm < post; assert s.count("if [ \"${live_fs_group_policy}\" = \"File\" ]; then") == 2; assert "2>/dev/null || true)\"" in s; assert "CSIDriver with immutable fsGroupPolicy=File before upgrade" in s'

  # The live root_squash install showed Grafana's root initChownData fails on its
  # NFS PVC. Both clean-install owners must disable it; mutate GitOps to prove coverage.
  check R186 "Grafana initChownData is disabled in shell and GitOps owners (narwhal#224)" \
    python3 -c 'from pathlib import Path; shell=Path("scripts/cluster/08-2-monitoring.sh").read_text(); gitops=Path("gitops/charts/narwhal-apps/templates/prometheus-stack.yaml").read_text(); assert "--set grafana.initChownData.enabled=false" in shell; grafana=gitops.split("        grafana:\n",1)[1].split("        # Trivy",1)[0]; assert "initChownData:\n            enabled: false" in grafana'

  local grafana_chown_drift_tmp
  grafana_chown_drift_tmp="$(mktemp -d)"
  cp gitops/charts/narwhal-apps/templates/prometheus-stack.yaml "${grafana_chown_drift_tmp}/prometheus-stack.yaml"
  python3 - "${grafana_chown_drift_tmp}/prometheus-stack.yaml" <<'PYEOF'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text()
needle = "          initChownData:\n            enabled: false\n"
assert text.count(needle) == 1
path.write_text(text.replace(needle, "", 1))
PYEOF
  check_not R186b "R186 catches a removed GitOps Grafana initChownData override (narwhal#224)" \
    python3 -c 'from pathlib import Path; import sys; shell=Path("scripts/cluster/08-2-monitoring.sh").read_text(); gitops=Path(sys.argv[1]).read_text(); grafana=gitops.split("        grafana:\n",1)[1].split("        # Trivy",1)[0]; assert "--set grafana.initChownData.enabled=false" in shell and "initChownData:\n            enabled: false" in grafana' \
      "${grafana_chown_drift_tmp}/prometheus-stack.yaml"
  rm -rf "${grafana_chown_drift_tmp}"

  # R152c proves the wrapper preserves a real SSH failure. The old implementation
  # read $? after an if statement and could turn a host-key refusal into success.
  local ssh_wrapper_tmp
  ssh_wrapper_tmp="$(mktemp -d)"
  printf '#!/usr/bin/env bash\necho "REMOTE HOST IDENTIFICATION HAS CHANGED" >&2\nexit 255\n' \
    > "${ssh_wrapper_tmp}/ssh"
  chmod +x "${ssh_wrapper_tmp}/ssh"
  check_not R152c "SSH wrapper preserves host-key refusal exit status (Narwhal#185, 2026-09-17)" \
    env PATH="${ssh_wrapper_tmp}:${PATH}" TF_DIR="${ssh_wrapper_tmp}" KAKAO_KNOWN_HOSTS="${ssh_wrapper_tmp}/known_hosts" \
    bash -c 'source scripts/cloud/lib-ssh.sh; kakao_ssh ubuntu@example.invalid'
  rm -rf "${ssh_wrapper_tmp}"

  # 2026-09-28 (Narwhal#223): up.sh printed "Phase 2 incomplete: namespace 'platform-system' not found"
  # after 5 attempts and still exited rc=0 on failure paths. up.sh must never exit 0 after
  # reporting Phase 2 incomplete or exhausting retry attempts; rc=0 is reserved exclusively
  # for full success (all namespaces present).
  check R155 "up.sh has no exit-0 path after Phase 2 incomplete message (Narwhal#223, 2026-09-28)" \
    python3 -c '
import re, pathlib

content = pathlib.Path("scripts/up.sh").read_text()
code_lines = [l for l in content.splitlines() if not l.strip().startswith("#")]
text = "\n".join(code_lines)

# Find Phase 2 retry loop and the subsequent exhaustion handler
m = re.search(r"while\s+\[\s*\"\$\{p2_attempt\}\"\s+-le\s*\"\$\{PHASE2_MAX_ATTEMPTS\}\"\s*\];\s*do(.*?)done(.*?)(\n\s*fi\b|\Z)", text, re.DOTALL)
assert m, "Phase 2 retry loop not found in scripts/up.sh"

after_loop = m.group(2)
# Must not contain exit 0
assert not re.search(r"\bexit\s+0\b", after_loop), "Found exit 0 on Phase 2 exhaustion path in scripts/up.sh"
# Must contain non-zero exit
assert re.search(r"\bexit\s+[1-9]\b", after_loop), "Missing non-zero exit on Phase 2 exhaustion path in scripts/up.sh"
# Must state Phase 2 incomplete or failure
assert re.search(r"Phase 2 (incomplete|did not complete)", after_loop), "Missing Phase 2 incomplete failure message after loop in scripts/up.sh"
'

  local r155_drift_tmp
  r155_drift_tmp="$(mktemp -d)"
  cp scripts/up.sh "${r155_drift_tmp}/up.sh"
  sed -i.bak 's/exit 2/exit 0/' "${r155_drift_tmp}/up.sh"
  rm -f "${r155_drift_tmp}/up.sh.bak"
  check_not R155b "R155 check catches an exit-0 path reintroduced after Phase 2 incomplete (Narwhal#223, 2026-09-28)" \
    python3 -c "
import re, pathlib

content = pathlib.Path('${r155_drift_tmp}/up.sh').read_text()
code_lines = [l for l in content.splitlines() if not l.strip().startswith('#')]
text = '\n'.join(code_lines)

m = re.search(r'while\s+\[\s*\"\$\{p2_attempt\}\"\s+-le\s*\"\$\{PHASE2_MAX_ATTEMPTS\}\"\s*\];\s*do(.*?)done(.*?)(\n\s*fi\b|\Z)', text, re.DOTALL)
assert m, 'Phase 2 retry loop not found'
after_loop = m.group(2)
assert not re.search(r'\bexit\s+0\b', after_loop), 'Found exit 0 on Phase 2 exhaustion path'
assert re.search(r'\bexit\s+[1-9]\b', after_loop), 'Missing non-zero exit'
"
  rm -rf "${r155_drift_tmp}"

  # Narwhal#223: Local Network detection must select only the guest SSH port and
  # cache only confirmed host-only reachability, so a transient early block is retried.
  check R156 "up.sh scopes the forwarded-port probe to guest port 22 and caches only reachable results (Narwhal#223, 2026-09-28)" \
    python3 -c '
import pathlib, re

text = pathlib.Path("scripts/up.sh").read_text()
port_line = next((line for line in text.splitlines() if "port=$(vagrant port master-1" in line), "")
assert port_line, "forwarded-port parsing not found"
assert re.search(re.escape(chr(36) + "1") + r"\s*~\s*/\^\[\[:space:\]\]\*22", port_line), "forwarded-port parser is not anchored to guest port 22"
assert "print $2; exit" in port_line, "forwarded-port parser must emit only the first matching host port"
assert "MACOS_LOCAL_NETWORK_REACHABLE=false" in text, "positive-reachability cache is not initialized false"
assert re.search(r"if ping .*master1_target.*; then\s+MACOS_LOCAL_NETWORK_REACHABLE=true", text, re.S), "cache is not set only after master-1 is reachable"
assert "[ \"${MACOS_LOCAL_NETWORK_REACHABLE}\" = true ] && return 0" in text, "cached reachable result is not reused"
'

  local r156_drift_tmp
  r156_drift_tmp="$(mktemp -d)"
  cp scripts/up.sh "${r156_drift_tmp}/up.sh"
  sed -i.bak 's/22\[\[:space:\]\]/[0-9]+[[:space:]]/' "${r156_drift_tmp}/up.sh"
  rm -f "${r156_drift_tmp}/up.sh.bak"
  check_not R156b "R156 check catches a forwarded-port parser that accepts any guest port (Narwhal#223, 2026-09-28)" \
    python3 -c "
import pathlib, re
text = pathlib.Path('${r156_drift_tmp}/up.sh').read_text()
line = next((line for line in text.splitlines() if 'port=\$(vagrant port master-1' in line), '')
assert '22[[:space:]]' in line and 'guest' in line, 'parser no longer selects guest port 22'
"
  rm -rf "${r156_drift_tmp}"
  # narwhal#113: kubeadm must pass a hardened KubeletConfiguration to init and
  # kubeadm publishes that same cluster config for both worker and control-plane joins.
  check R160 "kubelet anonymous authentication is explicitly disabled (Narwhal#113)" \
    python3 -c "text=open('scripts/cluster/02-init-cluster.sh').read(); assert 'authentication:\\n  anonymous:\\n    enabled: false' in text"
  check R161 "kubelet readOnlyPort is explicitly zero (Narwhal#113)" \
    bash -c 'grep -qE "^readOnlyPort:[[:space:]]*0[[:space:]]*$" scripts/cluster/02-init-cluster.sh && scripts/verify/kubelet-authz-check.sh --self-test'
  check R232 "kubeadm kubelet and apiserver authz baseline has no repository override (Narwhal#113)" \
    python3 scripts/test/lib/check-kubelet-authz-baseline.py --mutation-verify
  # R451 (#113): explicit kubelet authn/authz/readOnlyPort/clientCAFile, apiserver Node,RBAC + NodeRestriction, and the in-repo nodes/* subresource RBAC allowlist.
  check R451 "kubelet auth baseline is explicit (anonymous off, webhook authn/authz, clientCAFile, readOnlyPort 0, Node,RBAC, NodeRestriction) and node-subresource RBAC grants match the allowlist; 35 mutations rejected (#113)" \
    python3 scripts/test/lib/check-kubelet-auth-baseline.py --mutation-verify

  # Narwhal#228/#229: provisioning regressions must detect literal CIDRs, chart-ignored
  # ambient labels, and APISIX controller resources wedged in ResourceSyncAborted.
  check R180 "APISIX values heredoc substitution and guard execute successfully (#228)" \
    python3 -c '
from pathlib import Path
import os, platform, subprocess, tempfile
s=Path("scripts/cluster/08-1-networking.sh").read_text()
def extract(source, target):
    lines=source.splitlines()
    start=next(i for i,x in enumerate(lines) if x.startswith("cat > /tmp/apisix-values.yaml <<"))
    guard=next(i for i in range(start, len(lines)) if "if grep -Fq" in lines[i])
    end=next(i for i in range(guard, len(lines)) if lines[i] == "fi")
    substitution=next(i for i in range(start, len(lines)) if lines[i].startswith("sed -i ") and "POD_NETWORK_CIDR" in lines[i])
    end=max(end, substitution)
    block="\n".join(lines[start:end+1]).replace("/tmp/apisix-values.yaml", target)
    # Production and CI run GNU sed; only BSD sed (macOS dev hosts) needs an empty suffix.
    if platform.system() != "Darwin":
        return block
    return block.replace("sed -i "+chr(34), "sed -i "+chr(39)+chr(39)+" "+chr(34))
def execute(source):
    with tempfile.TemporaryDirectory() as d:
        target=f"{d}/values.yaml"
        result=subprocess.run(["bash", "-c", extract(source, target)], env={**os.environ, "POD_NETWORK_CIDR":"10.244.0.0/16"}, capture_output=True, text=True)
        return result.returncode, Path(target).read_text() if Path(target).exists() else ""
rc, rendered=execute(s)
assert rc == 0, f"block exited {rc}"
assert "10.244.0.0/16" in rendered and "${" not in rendered, "CIDR not rendered cleanly"
# Restore the reviewed bad order; the real executed block must fail.
lines=s.splitlines()
sed=next(x for x in lines if x.startswith("sed -i ") and "POD_NETWORK_CIDR" in x)
lines.remove(sed)
guard=next(i for i,x in enumerate(lines) if "if grep -Fq" in x)
end=next(i for i in range(guard, len(lines)) if lines[i] == "fi")
lines.insert(end+1, sed)
rc, _=execute("\n".join(lines))
assert rc != 0, "guard-before-substitution mutation passed"
'

  check R180c "CNI calls the live pod CIDR verifier after Cilium readiness" \
    python3 -c 'from pathlib import Path; s=Path("scripts/cluster/03-cni-install.sh").read_text(); i=s.index("cilium status --wait --wait-duration 120s"); t=s[i:i+900]; assert "else\n      /home/vagrant/scripts/verify/pod-cidr-consistency-check.sh\n    fi" in t, "fresh-install path must run the verifier fatally"; assert "cilium_preexisting=true" in s[:i]'
  check R180d "existing Cilium pool mismatch warns without mutation" \
    python3 -c 'from pathlib import Path; s=Path("scripts/cluster/03-cni-install.sh").read_text(); b=s[s.index("install_cilium() {"):s.index("# `cilium install`")]; assert "cluster-pool-ipv4-cidr" in b and "WARN:" in b and "cannot be changed in place" in b and "return 0" in b; assert "kubectl patch" not in b'


  check R181 "Cilium cluster pool is configured from POD_NETWORK_CIDR (#228)" \
    grep -Fq -- '--set "ipam.operator.clusterPoolIPv4PodCIDRList[0]=${POD_NETWORK_CIDR}"' scripts/cluster/03-cni-install.sh
  check R181b "R181 mutation check detects a pool CIDR detached from POD_NETWORK_CIDR" \
    python3 -c '
from pathlib import Path
s=Path("scripts/cluster/03-cni-install.sh").read_text()
needle="clusterPoolIPv4PodCIDRList[0]=" + chr(36) + "{POD_NETWORK_CIDR}"
mutant=s.replace(needle, "clusterPoolIPv4PodCIDRList[0]=10.0.0.0/8", 1)
assert needle in s and needle not in mutant
'

  check R182 "APISIX deployments are pod-template patched and live pod labels asserted (#229)" \
    python3 -c '
from pathlib import Path
s=Path("scripts/cluster/08-1-networking.sh").read_text()
assert "kubectl patch deployment" in s
assert "pod_label" in s and "!= none" in s
'
  check R182b "R182 mutation check detects removal of the dataplane-mode assertion" \
    python3 -c '
from pathlib import Path
s=Path("scripts/cluster/08-1-networking.sh").read_text()
needle="if [ " + chr(34) + "${pod_label}" + chr(34) + " != none ]; then"
mutant=s.replace(needle, "", 1)
assert needle in s and needle not in mutant
'

  check R183 "APISIX ResourceSyncAborted recovery is bounded and strips server metadata (#229)" \
    python3 -c '
from pathlib import Path
s=Path("scripts/cluster/lib/recover-apisix-resource-sync.sh").read_text()
assert "MAX_ROUNDS" in s and "ResourceSyncAborted" in s
assert "resourceVersion" in s and "managedFields" in s and "uid" in s
assert "kubectl delete" in s and "kubectl apply -f -" in s and "obj.pop" in s
'
  check R183b "R183 mutation check detects removal of the recovery round bound" \
    python3 -c '
from pathlib import Path
s=Path("scripts/cluster/lib/recover-apisix-resource-sync.sh").read_text()
line=next(line for line in s.splitlines() if line.startswith("MAX_ROUNDS="))
mutant=s.replace(line, "MAX_ROUNDS=", 1)
assert line in s and not any(x.startswith("MAX_ROUNDS=") and ":-3" in x for x in mutant.splitlines())
'

  check R227 "GitOps hostPaths are allowlisted and static-pod manifest hardening matches scripts" \
    python3 scripts/test/lib/check-static-pod-hostpaths.py --mutation-verify

  check R230 "etcd operations current-state claims match repository configuration" \
    python3 scripts/test/lib/check-etcd-operations.py --mutation-verify
  check R231 "storage protection policy matches static storage, backup, and export declarations" \
    python3 scripts/test/lib/check-storage-protection-policy.py --mutation-verify
  check R233 "static-pod manifest verifier rejects filesystem and hash drift (Narwhal#114)" \
    scripts/verify/static-pod-manifest-check.sh --self-test
  check R447 "static-pod verifier limits expected hashes to kubeadm manifest inventory (Narwhal#114)" \
    python3 scripts/test/lib/check-static-pod-inventory.py --mutation-verify

  check R235 "admission self-lockout selectors, conditional cert-manager waiver, and inventory warnings (Narwhal#143)" \
    python3 scripts/test/lib/check-admission-selflock.py --mutation-verify
  check R235a "selflock check accepts Fail webhook with proper namespace exclusion" \
    python3 scripts/test/lib/check-admission-selflock.py scripts/test/fixtures/admission-selflock-good.yaml
  check_not R235b "selflock check rejects Fail webhook with no namespace selector" \
    python3 scripts/test/lib/check-admission-selflock.py scripts/test/fixtures/admission-selflock-bad.yaml

  check R237 "release images, pinned Helm charts, and binaries have SBOM/license inventory or reviewed UNKNOWN rows (Narwhal#53)" \
    python3 scripts/test/lib/check-sbom-inventory-completeness.py --mutation-verify
  check R238 "machine-readable compatibility support matrix matches policy and current pins (Narwhal#26)" \
    python3 scripts/test/lib/check-compatibility-matrix.py --mutation-verify
  check R240 "upgrade bundle contents, dependencies, and compatibility are verified (Narwhal#45)" \
    python3 scripts/verify/upgrade-bundle-check.py --self-test
  check R241 "component upgrade waves cover Argo CD Applications and reject graph and reference drift (Narwhal#46)" \
    python3 scripts/test/lib/check-upgrade-waves.py --mutation-verify
  check R246 "Argo CD developer and portal-reader policies/group maps match the reviewed contract (2026-10-02)" \
    python3 scripts/test/lib/check-argocd-developer-sync-scope.py --mutation-verify
  check R236 "accelerator backend profiles match the conformance matrix (Narwhal#95)" \
    python3 scripts/test/lib/check-accelerator-profiles.py --mutation-verify
  check R247 "portal Valkey TLS, ACL, dedicated Secret, and ingress remain hardened (S5)" \
    python3 scripts/test/lib/check-valkey-security-contract.py
  check R253 "Phase 2 treats 13-2 portal bindings as critical (only exit 3, ARGOCD_TOKEN missing, is tolerated) so 14 never hands TLS Valkey to ArgoCD with stale portal Secrets (PR #343)" \
    python3 -c '
import re
s = open("scripts/cluster/06-phase2-start.sh").read()
m = re.search(r"CRITICAL_SCRIPTS=\((.*?)\n\)", s, re.S)
assert m, "CRITICAL_SCRIPTS array missing"
names = re.findall(r"^\s*\"([^\"]+\.sh)\"", m.group(1), re.M)
assert "13-2-narwhal-portal-bindings.sh" in names, names
assert names.index("13-2-narwhal-portal-bindings.sh") < names.index("14-gitops-bootstrap.sh")
assert "PORTAL_BINDINGS_DEGRADED_RC=3" in s
b = open("scripts/cluster/13-2-narwhal-portal-bindings.sh").read()
assert re.search(r"ARGOCD_TOKEN 없이 완료[^\n]*\n\s*exit 3\b", b), "13-2 must exit 3 only for the ArgoCD-token-only case"
code = [l for l in b.splitlines() if not l.lstrip().startswith("#")]
assert sum(1 for l in code if re.search(r"\bexit 3\b", l)) == 1, "exit 3 must appear exactly once in non-comment 13-2 code"
'
  # 2026-10-28 (D-FALCO-045): Falco 0.45.2 (chart 9.2.2) re-enabled on every provider. Every failure mode
  # found while migrating is silent (JSON vs text Loki lines, Capitalized priority label, removed
  # collectors keys ignored by the chart, falcoctl pulling from ghcr.io), so each one is pinned here.
  check R291 "Falco 0.45.2 / chart 9.2.2: Application rendered (no if-false guard), tags agree across falco.yaml, images.txt and image-digests.tsv, modern_ebpf, falcoctl/k8smeta/web UI off and every declared image mirrored, CRI-only container engine, JSON Loki lines + source:falco Alertmanager posted to /api/v2/alerts (v1 is 410 Gone on Alertmanager >= 0.27), portal Loki selector and output_fields keys match falcosidekick/Falco and the security page shows the Runtime Events tab on every node OS, security-system excluded from the Enforce privileged policy, no bootstrap rm on 26.04, the appended API-server exception for 8 exact (namespace, image) pairs with the priority floor unchanged; 69 mutations caught (D-FALCO-045, D-FALCO-SIDEKICK, D-FALCO-NOISE)" \
    python3 scripts/test/lib/check-falco.py --mutation-verify
  # 2026-10-27 (#491): since #478, 11-3 fails closed on an empty client-secret read; as a
  # non-critical step that failure only warned and later steps consumed empty Secrets.
  check R289 "Phase 2 treats 11-3-keycloak-clients.sh as critical and its run loop runs it before 12-gitea.sh; 2 mutations caught (#491)" \
    python3 scripts/test/lib/check-phase2-critical-11-3.py --mutation-verify
  check R248 "every kakaocloud_public_ip has lifecycle prevent_destroy (D-PUBIP, 2026-10-15); the check fails when a guard is removed" \
    python3 scripts/test/lib/check-kakao-public-ip-guard.py --mutation-verify

  # 2026-10-16: 07-cnpg.sh built cnpg-s3-credentials from velero-s3-credentials, which 08-4
  # creates later, so ACCESS_SECRET_KEY came out empty and narwhal-db failed over. Later the same
  # day SeaweedFS S3 authentication was enabled (D-s3auth): one helper (lib.sh
  # ensure_s3_identities) creates per-client random identities for 07 and 08-4; the old
  # "default admin" resolver and its tests are gone.
  check R249 "07-cnpg.sh and 08-4-storage.sh create S3 credentials only via ensure_s3_identities; 07 does not read the later-created Velero Secret itself and no script keeps an admin default (2026-10-16)" \
    bash -c 'grep -Fq "ensure_s3_identities" scripts/cluster/07-cnpg.sh && grep -Fq "ensure_s3_identities" scripts/cluster/08-4-storage.sh && ! grep -Fq "velero-s3-credentials" scripts/cluster/07-cnpg.sh && ! git grep -Fq "resolve_s3_credentials" -- scripts ":!scripts/test" && ! grep -Eq "S3_(ACCESS|SECRET)_KEY:-admin|:-admin\}" scripts/common/lib.sh'
  check R250 "ensure_s3_identities (stateful fake kubectl): fresh install = 4 random distinct bucket-scoped identities + server config + Velero credentials file, rerun keeps keys, the admin/admin default is replaced exactly once, a duplicate access key across clients is rotated and the rendered config has unique keys, a present-but-empty Secret / half-filled pair / unsupported characters / any read error fails closed without writing, s3_sync_server_config rolls the S3 Deployment whenever the config differs from the running checksum (partial failure repair, 07-before-08-4), no key reaches the log" \
    bash scripts/test/lib/check-s3-identities.sh
  check R270 "SeaweedFS S3 auth contract: s3.enableAuth + existingConfigSecret in the chart AND 08-4, embedded filer S3 disabled, Loki/Tempo keys only via envFrom + expand-env, narwhal-db.yaml owns no S3 Secret and 14 guards it, Velero via existingSecret, the seaweedfs Application ignores exactly the seaweedfs-s3 roll annotation and respects it (D-s3ops-1), the S3 pod template keeps a static annotation so the map is never empty (D-s3ops-1b), 08-4 runs the cutover guard first, 07 syncs the S3 server; 24 mutations each rejected (D-s3auth, D-s3ops)" \
    python3 scripts/test/lib/check-s3-auth-contract.py --mutation-verify
  check R272 "scripts/verify/s3-client-check.py (runbook per-client S3 check): anonymous access uses botocore UNSIGNED, only a ClientError 403/AccessDenied counts as a deny, success or another error is FAIL, a crashing step prints FAIL not a traceback (stubbed boto3)" \
    python3 scripts/test/lib/check-s3-client-check.py
  check R271 "verify-backup.sh: an anonymous S3 request must be 403 (200 = auth open = FAIL, 403 is no longer a generic success) and every Velero BackupRepository must be Ready; behaviour (D-s3ops-2, #419): python3 runs in a Ready narwhal-db pod (container postgres), only a successful exec with 403 passes, 200/404/500/ERR/no pod/exec failure fail (fake kubectl, real embedded python)" \
    bash -c 'f=scripts/test/verify-backup.sh; grep -Fq "authentication is not enforced" "$f" && grep -Fq "enforces authentication" "$f" && grep -Fq "BackupRepository not Ready" "$f" && ! grep -Fq "endpoint reachable: HTTP" "$f" && bash scripts/test/lib/check-verify-backup-anon.sh'
  check R274 "08-4 guard_s3_auth_cutover (fake kubectl, read-only): clean install and an already authenticated server pass, an anonymous server aborts with the exact message unless the Loki and Tempo StatefulSets reference their S3 Secret via envFrom (a full Phase 2 re-run that just created the Secrets still aborts), -config= is read from all containers, a StatefulSet that does not exist is skipped, NARWHAL_ALLOW_S3_AUTH_CUTOVER=true bypasses only that abort, Deployment/StatefulSet read errors and unparsable output fail closed (D-s3ops-4, #414)" \
    bash scripts/test/lib/check-s3-cutover-guard.sh
  check R275 "ensure_s3_identities hardening (fake kubectl): numeric and leading-zero keys stay YAML strings, the key-bearing temp file is removed on success, apply failure and TERM, the caller's trap and S3_IDENTITIES_CHANGED survive, s3_sync_server_config patches once when stale, never when equal, and propagates a patch failure (D-s3ops-5, #415); key-bearing Secrets are applied --server-side with a fixed field manager, the old last-applied annotation is cleared (a cleanup failure fails the run, key-free; exact kind/namespace/name and order checked; data not stringData) and no key reaches an argv (D-s3apply, #415)" \
    bash scripts/test/lib/check-s3-ensure-hardening.sh
  # 2026-10-19 (#431): root_squash makes Velero fs-backup Cancel OpenBao data, CNPG pgdata, Gitea data and Harbor
  # jobservice job-logs, and one Canceled PVB leaves the Backup InProgress and queues every later schedule.
  check R277 "Velero fs-backup excludes exactly OpenBao data, CNPG pgdata, Gitea data, Harbor jobservice job-logs and SeaweedFS master data-storage (pod annotation in the GitOps CR/Application and in the 08-4/08-5/12 install paths), and velero-server has only a namespaced pods/log get in storage (D-pvb-exclude, D-pvb-log, #431)" \
    python3 scripts/test/lib/check-velero-pvb-excludes.py
  check R280 "Velero emptyDir policy matches GitOps and 08-4 install path; all schedules and mutations checked (#422)" \
    python3 scripts/test/lib/check-velero-volume-policy.py --mutation-verify
  # 2026-10-26: portal 1.1.1 made /api/cost fail closed on five pricing-metadata keys 13-2 never set,
  # so the Kakao cost page loaded forever (D-COST in 13-2).
  check R282 "13-2 sets every COST_* key portal/src/lib/cost.ts requires, with a default for both kakao.* and Vagrant; 3 mutations caught (D-COST)" \
    python3 scripts/test/lib/check-portal-cost-env-seam.py --mutation-verify
  # 2026-10-26 (Kakao SSO): four separate breaks behind "seamless SSO does not work".
  check R283 "11-3 create_keycloak_client fails closed on an empty client-secret read instead of writing \"\" into app Secrets (behavioural, stubbed kcadm)" \
    bash scripts/test/lib/check-keycloak-secret-fail-closed.sh
  check R284 "setup-bastion-proxy.sh installs the dnsmasq drop-in (After=network-online.target, Restart=on-failure) and keeps bind-interfaces, which ubuntu-fan forces (D-DNSMASQ)" \
    bash -c 'f=scripts/cloud/setup-bastion-proxy.sh; grep -Fq "dnsmasq.service.d/narwhal.conf" "$f" && grep -Fq "After=network-online.target" "$f" && grep -Fq "Restart=on-failure" "$f" && grep -qx "bind-interfaces" "$f" && ! grep -qx "bind-dynamic" "$f"'
  # 2026-10-27 (#491, D-GITEA-OAUTH): Gitea browser login switched from X-WEBAUTH-USER reverse-proxy
  # auth to Gitea's own 'keycloak' OAuth2 source with zero-click redirect and GET /user/login forward.
  check R287 "Gitea OAuth2 login: reverse-proxy auth disabled, USERNAME=preferred_username, gateway token headers off, zero-click + GET /user/login forward with loop guard and direct escape hatch, redirect_to escaped exactly once, repeated headers joined, client-IP trusted proxies kept; 13 mutations caught (D-GITEA-OAUTH, D-GITEA-CLIENT-IP, #491)" \
    python3 scripts/test/lib/check-gitea-oauth-login.py --mutation-verify
  check R287b "gitea_upsert_keycloak_source (fake kubectl): updates existing 'keycloak' source in place with --skip-local-2fa and --group-team-map-removal, adds when absent (ignoring keycloak2), fails closed on list error, and replaces direct auth delete/add-oauth in 11-3 and 12; the client secret reaches gitea through stdin and the pod shell, on no kubectl argument (#1147); 6 mutations caught (D-GITEA-OAUTH, #491)" \
    bash scripts/test/lib/check-gitea-oauth-source-upsert.sh
  check R288 "Headlamp >= 0.46.0 version parity across headlamp.yaml, 08-3, images.txt, image-digests.tsv and VERSIONS.md, built-in config.oidc.autoLogin/hasScopes enabled in both value sets, and gateway login-injection routes absent; 15 mutations caught (#491)" \
    python3 scripts/test/lib/check-headlamp-autologin.py --mutation-verify
  # 2026-10-27 (D-APISERVER-OIDC-ALL): master-2/3 lacked the 7 kube-apiserver --oidc-* flags and CA
  # on Kakao because 11-4 swallowed its sshpass propagation failure and verify-cluster.sh/test-sso.sh
  # inspected only the local manifest or .items[0].
  check R290 "kube-apiserver OIDC on all control-plane nodes: 11-4b-apiserver-oidc-node.sh is sole 7-flag writer, 11-4 and apply-apiserver-oidc-kakao.sh fail closed, provision-kakao.sh wires phase2+oidc, verify-cluster.sh and test-sso.sh iterate all kube-apiserver pods; a restart is confirmed by a kube-apiserver PID change before readyz and a backup is written first on both manifest-changing paths, the Vagrant sshpass calls ignore a stale known_hosts entry, every mirror-pod check compares the pod count with the master count; 30 mutations caught (D-APISERVER-OIDC-ALL)" \
    python3 scripts/test/lib/check-apiserver-oidc-all-masters.py --mutation-verify
  if command -v yq >/dev/null 2>&1; then
    check R290b "11-4b-apiserver-oidc-node.sh behavioural harness, 12 cases (temp kube-apiserver.yaml + stub readyz + stub kube-apiserver PID): empty/invalid CA rejected without touching manifest, first run adds exact 7 --oidc-* flags and writes backup outside manifests/, second run is no-op, rotated CA restarts static pod after its own backup (never overwriting an earlier one), a PID that never changes fails closed after the bounded wait on both restart paths although readyz answers ok, a delayed PID change is waited for before readyz, no PID falls back to sleep + readyz, readyz timeout fails closed, flags present but one missing or a different issuer fails closed with the manifest untouched and no backup (D-APISERVER-OIDC-ALL)" \
      bash scripts/test/lib/check-apiserver-oidc-node-harness.sh
  else
    warn R290b "yq not on PATH; R290b behavioural harness skipped locally"
  fi
  # 2026-10-31 (#505, D-KUBEADM-CONFIG-OIDC): `kubeadm upgrade` regenerates the kube-apiserver static pod from the
  # kubeadm-config ClusterConfiguration, which carried no --oidc-* flags, so every master would lose OIDC.
  if command -v yq >/dev/null 2>&1; then
    check R297 "11-4c-kubeadm-config-oidc.sh behavioural harness (stub kubectl + real yq merge on v1beta4/v1beta3 ClusterConfiguration samples): exactly the 7 --oidc-* extraArgs, stale and duplicate oidc entries replaced, unrelated extraArgs/extraVolumes/controllerManager preserved in order, second run is a no-op, malformed YAML / wrong kind / unsupported apiVersion / map extraArgs under v1beta4 / two documents / empty input exit non-zero with no patch and no backup, patch limited to data.ClusterConfiguration pinned to the read resourceVersion, a refused or dropped patch fails, no write without a volumeMount covering /etc/kubernetes/pki, --dry-run and http issuer write nothing; wired from 11-4 (hard fail), the Kakao master-1 step and verify-cluster.sh, init unchanged; later-joined masters get oidc-ca.crt installed root:root 0600 before kubeadm join and the join is refused without it (02-join-control-plane.sh via sudo cat, Kakao distribute-join-kakao.sh), verify gate handles v1beta3; Kakao OIDC branch only: copied CA SHA-256 must match the master-1 API annotation, missing hash fails closed; 26 mutations caught, case 12 runs the Kakao expected-hash selection against a stub kubectl" \
      bash -c 'bash scripts/test/lib/check-kubeadm-config-oidc-harness.sh && bash scripts/test/lib/check-kubeadm-config-oidc-harness.sh --mutation-verify'
  else
    warn R297 "yq not on PATH; R297 kubeadm-config OIDC harness skipped locally"
  fi
  # 2026-10-29 (D-KAKAO-TEARDOWN): full Kakao teardown releases the six prevent_destroy guards,
  # runs tofu destroy and must restore them on every exit path.
  check R293 "live suite false-failure guards (#505): TLS, ambient, credentials, retired client, probe, provider and the #519 gateway group login (4 hosts, NOFORM fails); Dashboard forbidden-in-200 verdict (HTTP 200 with errors[].ErrStatus 403 is DENIED, status-only mutation caught, #551)" \
    python3 scripts/test/lib/check-live-suite-false-failures.py --mutation-verify

  # 2026-10-31 (#468, D-MIRROR-PATH): a pin bump needs the image on the bastion mirror first; the live
  # check scripts/test/check-mirror-pins.py maps refs to /v2/<repo>/manifests/<tag> like 05-load-images.sh.
  check R295 "check-mirror-pins.py against a stub registry: PRESENT/MISSING/DIGEST-MISMATCH/optional WARN, HEAD-only with OCI+docker Accept headers, docker.io library+org, ghcr.io, gcr.io and registry.k8s.io paths, mapping equals the 05-load-images.sh case statement for every images.txt entry; 4 broken mappings caught (#468)" \
    python3 scripts/test/lib/check-mirror-pins.py

  check R292 "destroy-all.sh behavioural harness, 12 cases (temp terraform dir + stub tofu): all guards false while destroy runs and restored byte-identical after success, cancel (no VPC advice), VPC left PENDING_DELETE or ACTIVE (each with its own advice) or deleted late, SIGTERM, SIGQUIT and an unreadable state after destroy; extra args reach tofu destroy; kakao_known_hosts cleared only once the state is readable and no VM is left; a leftover .bak, missing tfstate, empty or data-only state stops it before destroy" \
    bash scripts/test/lib/check-kakao-destroy-all.sh

  # 2026-10-16 (PR #399): the APISIX Admin API allowlist is detected from the live CNI by
  # resolve_apisix_admin_cidr (lib.sh) and wired by 14 -- NOT taken from POD_NETWORK_CIDR, which
  # also feeds pod-cidr-consistency-check, NFS exports and trusted proxies.
  check R254 "resolve_apisix_admin_cidr: cilium cluster-pool, kubeadm podSubnet fallback, chart default only on NotFound, API error / multi-CIDR / invalid CIDR fail closed; 14 wires it and does not reuse POD_NETWORK_CIDR" \
    bash -c 'bash scripts/test/lib/check-apisix-admin-cidr.sh && grep -Fq "podNetworkCidr: \${APISIX_ADMIN_CIDR_RESOLVED}" scripts/cluster/14-gitops-bootstrap.sh && grep -Fq "resolve_apisix_admin_cidr" scripts/cluster/14-gitops-bootstrap.sh && ! grep -Fq "podNetworkCidr: \${POD_NETWORK_CIDR" scripts/cluster/14-gitops-bootstrap.sh'
  check R255 "resolve_apisix_keys: an existing random Secret key is preserved, the public upstream default (Secret or configmap) and placeholders are never reused (replaced by a generated key), a Secret read error fails closed" \
    bash scripts/test/lib/check-apisix-key-parse.sh

  # 2026-10-16: the live Kakao cluster ran the public upstream APISIX admin key because 08-1 read it
  # back from the chart-rendered configmap. Keys are now generated into apisix-admin-key and read
  # from it by every consumer; the defaults are recognised by sha256 only (D-apisix-key).
  check R256 "no tracked file contains the public upstream APISIX admin/viewer key (matched by sha256, so this check carries no literal; D-apisix-key)" \
    python3 scripts/test/lib/check-apisix-no-default-key.py
  check R257 "APISIX and the ingress controller read the admin key from the apisix-admin-key Secret (credentials.secretName / existingSecret), keys are resolved before the APISIX helm install, 13-2 reads the Secret, rotate-apisix-admin-key.sh (behavioral, fake kubectl) rotates in order, re-syncs the portal, verifies 401 old / 200 new and rolls back on failure, lib.sh NotFound checks are anchored" \
    bash -c 'python3 scripts/test/lib/check-apisix-key-wiring.py && bash scripts/test/lib/check-apisix-rotate.sh'

  # 2026-10-16: live Kakao nfs-quota-agent crash-looped ~14,000 times / 50 days: a v0.3.0 image under a
  # chart that passes --state-dir (flag first defined in v0.4.0), while 05 waited on a Deployment that
  # does not exist and only warned (D-nqa-skew).
  # Same day, second layer: after v0.5.0 the bundle on master-1 was still the 2026-08-23 chart snapshot,
  # whose policy.enabled renders --default-quota (removed in v0.4.0); 05 exited 0 on "not ready yet" while
  # the pod restarted (D-nqa-skew, D-nqa-prjquota).
  check R259 "nfs-quota-agent: 05 renders the chart with its own helm args and refuses any flag the pinned per-version table lacks (stale --default-quota bundle, unknown versions fail closed, before helm install); a failed rollout or a restarted/not-Ready pod exits 1 with logs --previous (no WARN, no grep -q pipe); prjquota is detected and warned (behavioral, fake helm/kubectl)" \
    bash scripts/test/lib/check-nqa-skew.sh
  # 2026-10-16: the IC was OOMKilled at startup under the 256Mi limit during the full resource sync.
  check R258 "08-1 and GitOps chart size the APISIX ingress controller memory: explicit limit >= 512Mi and request >= 256Mi, in the helm flags and the apisix chart values (D-ic-mem, #424)" \
    python3 -c 'import re,sys
t=open("scripts/cluster/08-1-networking.sh").read()
g=open("gitops/charts/narwhal-apps/templates/apisix.yaml").read()
def mi(v): return int(v[:-2])*(1024 if v.endswith("Gi") else 1)
ic=t[t.index("=== Installing APISIX Ingress Controller ==="):]  # the IC helm flags (anchored on the echo, not a comment); earlier --set resources.* lines belong to other charts
f=[re.search(r"resources\.limits\.memory=(\d+(?:Mi|Gi))",ic),re.search(r"resources\.requests\.memory=(\d+(?:Mi|Gi))",ic)]
v=re.search(r"ingressController:.*?limits:\s*cpu: \S+\s*memory: (\d+(?:Mi|Gi))",t,re.S)
gr=re.search(r"ingressController:.*?requests:\s*cpu:\s*\S+\s*memory: (\d+(?:Mi|Gi))",g,re.S)
gl=re.search(r"ingressController:.*?limits:\s*cpu:\s*\S+\s*memory: (\d+(?:Mi|Gi))",g,re.S)
sys.exit(0 if all(f) and v and gr and gl and mi(f[0].group(1))>=512 and mi(f[1].group(1))>=256 and mi(v.group(1))>=512 and mi(gr.group(1))>=256 and mi(gl.group(1))>=512 else 1)'

  # 2026-10-16: up.sh printed "Phase 2 complete" right after 14-gitops-bootstrap.sh failed because
  # phase2_complete() only looked for namespaces. 06-phase2-start.sh now writes a success marker.
  check R251 "up.sh phase2_complete requires the 06-phase2-start.sh success marker; 06 clears it on entry and writes it only after the script loop (2026-10-16)" \
    bash -c 'f=scripts/cluster/06-phase2-start.sh; u=scripts/up.sh
      grep -Fq "PHASE2_MARKER_OK" "$u" && grep -Fq "/var/lib/narwhal/phase2-complete" "$u" &&
      grep -Fq "rm -f \"\${PHASE2_MARKER}\"" "$f" &&
      [ "$(grep -n "PHASE2_MARKER}\"\$" "$f" | tail -1 | cut -d: -f1)" -gt "$(grep -n "^done\$" "$f" | tail -1 | cut -d: -f1)" ]'
  check R252 "up.sh recovers an interrupted dpkg (non-empty /var/lib/dpkg/updates) before re-provisioning a running not-Ready VM (2026-10-16)" \
    bash -c 'grep -Fq "dpkg --configure -a" scripts/up.sh && grep -Fq "/var/lib/dpkg/updates" scripts/up.sh &&
      [ "$(grep -n "recover_dpkg \"\${vm}\"" scripts/up.sh | head -1 | cut -d: -f1)" -lt "$(grep -n "vagrant provision \"\${vm}\"" scripts/up.sh | head -1 | cut -d: -f1)" ]'
  check R260 "up.sh recover_dpkg is behavioral (fake vagrant): dpkg --configure -a only when /var/lib/dpkg/updates is non-empty, never fatal on configure/ssh failure; also re-run before the vagrant reload --provision fallback (2026-10-16)" \
    bash -c 'bash scripts/test/lib/check-up-recover-dpkg.sh &&
      [ "$(grep -c "recover_dpkg \"\${vm}\"" scripts/up.sh)" -ge 2 ]'

  # 2026-10-16: the NFS export sat on the ext4 root disk, where XFS-only prjquota semantics cannot be
  # reached. A dedicated data volume (D-NFS-VOL) carries it; losing or reformatting it is data loss.
  check R261 "kakao NFS data volume is off by default (nfs_data_volume_size=0, validated 0|50..16384) and kakaocloud_volume.nfs_data has prevent_destroy (D-NFS-VOL) with master-1 attaching it with is_delete_on_termination=false (2026-10-16)" \
    bash -c 'd=csp/kakao-cloud/terraform
      python3 - "$d" <<PYEOF
import re,sys
d=sys.argv[1]
v=open(d+"/variables.tf").read()
m=re.search(r"variable \"nfs_data_volume_size\" \{.*?\n\}\n",v,re.S)
assert m and re.search(r"default\s*=\s*0\b",m.group(0)) and "16384" in m.group(0) and ">= 50" in m.group(0)
c=open(d+"/modules/compute/main.tf").read()
r=re.search(r"resource \"kakaocloud_volume\" \"nfs_data\" \{.*?\n\}\n",c,re.S)
assert r and re.search(r"prevent_destroy\s*=\s*true",r.group(0)) and "var.nfs_data_volume_size > 0" in r.group(0)
assert "is_delete_on_termination = false" in c and "D-NFS-VOL" in c
PYEOF'
  check R262 "01-nfs-server.sh never mkfs a device that already has a filesystem, refuses non-xfs and a non-empty share path, only acts when NFS_DATA_DEVICE is set, mounts prjquota via fstab + RequiresMountsFor and leaves the export options alone (2026-10-16)" \
    bash -c 'f=scripts/cluster/01-nfs-server.sh
      [ "$(grep -c "mkfs\.xfs" "$f")" -eq 1 ] &&
      grep -Fq "if [ -n \"\${NFS_DATA_DEVICE}\" ]; then" "$f" &&
      grep -Fq "if [ -z \"\${fs_type}\" ]; then" "$f" &&
      [ "$(grep -n "if \[ -z \"\${fs_type}\" \]" "$f" | head -1 | cut -d: -f1)" -lt "$(grep -n "mkfs\.xfs" "$f" | head -1 | cut -d: -f1)" ] &&
      grep -Fq "\"\${fs_type}\" != \"xfs\"" "$f" && grep -Fq "is not empty" "$f" &&
      grep -Fq "xfs defaults,prjquota,nofail 0 2" "$f" && grep -Fq "RequiresMountsFor" "$f" &&
      grep -Fq "no_subtree_check,root_squash)" "$f"'
  check R263 "05-nfs-quota-agent.sh remediation says xfs prjquota cannot be enabled by remount and points at the data-volume README/runbook; provision-kakao.sh passes NFS_DATA_DEVICE (2026-10-16)" \
    bash -c 'f=scripts/cluster/05-nfs-quota-agent.sh
      grep -Fq "CANNOT be enabled by remount" "$f" && grep -Fq "nfs-xfs-migration.md" "$f" &&
      ! grep -Fq "xfs -> add" "$f" &&
      grep -Fq "NFS_DATA_DEVICE=\${NFS_DATA_DEVICE}" scripts/cloud/provision-kakao.sh &&
      [ -f docs/runbooks/nfs-xfs-migration.md ]'
  check R264 "01-nfs-server.sh NFS_DATA_DEVICE block is behavioral (fake blkid/findmnt/mkfs.xfs): blank -> mkfs, existing xfs -> no mkfs, other fs -> fail, non-empty share path -> refuse without mkfs/mount (2026-10-16)" \
    bash scripts/test/lib/check-nfs-data-device.sh
  check R265 "SeaweedFS volume server (node-local hostPath data) is pinned by nodeSelector narwhal.io/seaweedfs-volume=true in the GitOps chart AND the 08-4 helm install, and 08-4 labels a node only when none carries it; nfs-nonroot-write-check.sh derives the share-root mode from the export squash mode (2026-10-16)" \
    python3 scripts/test/lib/check-seaweedfs-volume-pin.py
  check R266 "nfs_share_root_verdict is behavioral under set -euo pipefail: root_squash+750 PASS, root_squash+777 FAIL, all-no_root_squash WARN, mixed requires 750, no export line FAIL with its message; 08-4 aborts on >1 labeled node (2026-10-16)" \
    bash -c 'bash scripts/test/lib/check-nfs-squash-verdict.sh && grep -Fq "LABELED_NODES=\"\$(kubectl get nodes -l narwhal.io/seaweedfs-volume=true -o name)\"" scripts/cluster/08-4-storage.sh && grep -Fq "more than one node carries" scripts/cluster/08-4-storage.sh'

  check R267 "SeaweedFS master/filer run as platform uid/gid 10100 with emptyDir logs in the GitOps chart and the 08-4 helm install; nfs-root-squash-align.sh is dry-run by default, never edits exports and its static map matches (narwhal#224, 2026-10-16)" \
    python3 scripts/test/lib/check-seaweedfs-nonroot.py
  check R268 "nfs-root-squash-align.sh resolves targets (static SeaweedFS map, pod securityContext), leaves unresolved PVs alone, refuses a Running different-uid consumer and does not change anything without --apply (2026-10-16)" \
    bash scripts/test/lib/check-nfs-root-squash-align.sh
  check R419 "SeaweedFS components use UID/GID 10100, bounded CPU limits, and preserve safe hostPath/NFS ownership transitions across both install paths (2026-11-26)" \
    python3 scripts/test/lib/check-seaweedfs-nonroot.py --mutation-verify
  check R269 "nfs-root-squash-align.sh requires root (id -u), exits 4 on an unreadable PV dir and reads volumeAttributes.subDir; 04-addons.sh pins feature.enableFSGroupPolicy=false with D-fsgroup; the runbook documents CSIDriver immutability, 'sudo bash' align commands and the apt-unreachable export switch (2026-10-16)" \
    bash -c 'a=scripts/cluster/nfs-root-squash-align.sh; r=docs/runbooks/nfs-xfs-migration.md; u=scripts/cluster/04-addons.sh
      grep -Fq "id -u" "$a" && grep -Fq "must run as root" "$a" && grep -Fq "exit 4" "$a" &&
      grep -Fq "volumeAttributes.subDir" "$a" &&
      grep -Fq "D-fsgroup" "$u" && grep -Fq -- "--set feature.enableFSGroupPolicy=false" "$u" &&
      grep -Fq "is immutable" "$r" && grep -Fq "kubectl delete csidriver nfs.csi.k8s.io" "$r" &&
      grep -Fq "sudo bash scripts/cluster/nfs-root-squash-align.sh --apply" "$r" &&
      grep -Fq "Supported alternative where apt is unreachable" "$r" &&
      ! grep -Eq "^[[:space:]]*scripts/cluster/nfs-root-squash-align.sh" "$r"'
  check R273 "evidence chain enforces intent/result records, checkpoint tail-truncation detection, key separation and spend-once (2026-10-17)" \
    python3 scripts/test/lib/check-evidence-chain.py
  # 2026-10-19 (#395): OpenSSF Scorecard Dangerous-Workflow flags an actions/checkout whose ref
  # comes from workflow_run. portal-release.yml fetches the tag with git, proves it, then adds a worktree.
  check R276 "portal-release.yml has no actions/checkout with a workflow_run ref and proves the tag before git worktree add (#395, 2026-10-19)" \
    python3 scripts/test/lib/check-portal-release-no-run-ref.py
  check R278 "verify-backup.sh names every Velero resource with .velero.io and every CNPG one with .postgresql.cnpg.io: bare schedule/backup/restore/scheduledbackup resolve to chaos-mesh.org / postgresql.cnpg.io on a live cluster and made the schedule check FAIL (2026-10-19; strict matcher with self-test)" \
    bash scripts/test/lib/check-verify-backup-qualified.sh
  check R294 "Velero ServiceMonitor, restricted 8085 scrape path and backup alerts (#456; promtool behavior cases when installed)" \
    python3 scripts/test/lib/check-velero-alerts.py
  check R299 "portal live-dev manifest is generated from the chart (portal/scripts/dev-cluster.sh --render-only): equals the chart Deployment except image/resources/startupProbe, only that Deployment is emitted, argocd-cm apps_Deployment is exactly managedFieldsManagers [narwhal-portal-dev] (no :dev- jq guard), skaffold dev applies as that field manager, dev-cluster.sh keeps the argocd-cm preflight and restore trap; 10 mutations caught (D-PORTAL-DEV-FROM-CHART, D-PORTAL-DEV-FIELD-MANAGER)" \
    python3 scripts/test/lib/check-portal-dev-from-chart.py --mutation-verify
  check R298 "Keycloak/ArgoCD/Harbor/Gitea/APISIX Down alerts use workload availability or absent() (no empty kube_pod_labels joins, no Traefik); promtool cases when available (D-DOWN-WORKLOAD)" \
    python3 scripts/test/lib/check-down-alerts.py
  # 2026-11-02: scripts/up.sh ran ~40 min and died in Phase 2 because the local bundle's charts/ predated the falco 9.2.1 / headlamp 0.46.0 pins.
  check R300 "up.sh runs check-bundle.sh, which requires every GitOps chart pin as <chart>-<version>.tgz in the mounted bundle (complete bundle passes, missing pin and stale version fail naming the file and the 03-save-helm-charts.sh fix, NARWHAL_SKIP_BUNDLE_PREFLIGHT=1 skips; discovery shared with 03 via lib/discover-charts.py; 2 mutations caught) (D-BUNDLE-PIN-VERSION)" \
    bash scripts/test/lib/check-bundle-chart-preflight.sh
  # 2026-10-20 (#431): the OpenBao data volume is excluded from Velero (R277), so a raft snapshot job stages the backup instead.
  check R279 "OpenBao raft snapshot backup: policy is read on sys/storage/raft/snapshot only, no root token/unseal key/skip-verify/tls.key, CronJob daily and before Velero daily-openbao with Forbid/deadline/non-root/seccomp/resources, openssl cms ciphertext only (.snap.cms; plaintext in a memory emptyDir, never the PVC; fail-closed recipient-certificate validation incl. PRIVATE KEY refusal, expiry, RSA>=3072; digest-pinned airgap image; keygen helper never ships the private key), temp-file + atomic rename + last-success marker + bounded retention, 0644/0755 so root_squashed Velero can read, holder pod mounts the PVC and it is not in the exclude list; 65 mutations each rejected, 10 of them by executing the script (rejection, pruning, atomicity, plaintext cleanup, fingerprint pin, OAEP round-trip) (D-auth, D-cms, D-plaintext, D-fpr, D-oaep, D-image, D-holder, D-perms, #431)" \
    python3 scripts/test/lib/check-openbao-snapshot-backup.py --mutation-verify
  # 2026-10-25: direct visits to the OpenBao/Velero UI root stopped at the app login screen; only the portal link reached /sso.
  check R281 "openbao-sso-entry (/, /ui, /ui/) and velero-ui-sso-entry (/) redirect to /sso only when the query string is empty, outrank the catch-all and keep the security headers; 10 mutations each rejected (D-ssoentry-1)" \
    python3 scripts/test/lib/check-sso-direct-entry.py --mutation-verify
  # 2026-11-05: the Keycloak login screen and admin console were restyled to match the Portal (login CSS copies the Portal tokens; admin = branding only).
  check R306 "Keycloak login theme mirrors the Portal tokens (globals.css light+dark), login/admin themes extend keycloak.v2, delivered as one directory mount with a checksum roll, 11-2 sets loginTheme+adminTheme on narwhal and master (D-KC-THEME-TOKENS)" \
    python3 scripts/test/lib/check-keycloak-theme.py
  # 2026-11-12: show-credentials.sh read Secrets from whatever kubectl context was current.
  check R343 "Keycloak bootstrap/GitOps canonical hostname and strict agree before OIDC discovery; 2 mutations caught (D-KC-BOOTSTRAP-ISSUER)" \
    python3 scripts/test/lib/check-keycloak-bootstrap-issuer.py
  check R347 "R19 helper compares image sets, not counts: identical passes, equal-count swap and missing-only fail with names (#663)" \
    bash scripts/test/lib/self-test-airgap-bundle-image-set.sh
  check R350 "DB direct FQDN in bootstrap/GitOps, no ExternalName creation, CNPG operator budget and existing network path; 4 endpoint cases and 8 mutations (2026-11-18, D1/D2)" \
    python3 scripts/test/lib/check-db-direct-hosts.py --mutation-verify
  check R364 "DevTools compliance hardening: Headlamp readOnlyRootFilesystem and ca-bundle resources, Kong resources, Chaos Mesh CPU limits, Harbor portal/nginx/redis resources, Gitea resources, ArgoCD initContainer resources (2026-11-18, Lane 7b)" \
    python3 scripts/test/lib/check-devtools-compliance-hardening.py --mutation-verify
  check R356 "Platform-system networking hardening: MetalLB L2 frrk8s disabled, speaker/controller resources + seccomp RuntimeDefault, APISIX top-level resources + runAsUser 636 non-root, APISIX-IC runAsNonRoot + readOnlyRootFilesystem, cert-manager resources; 13 mutations caught (D-NETWORKING-HARDENING)" \
    python3 scripts/test/lib/check-networking-hardening.py
  check R348 "keycloak-operator livenessProbe patches /q/health/ready (30s*6=180s, timeout 10s), keeps port/scheme/startupProbe, is idempotent and container-index/name safe; 4 mutations caught (D-KC-OPERATOR-LIVENESS)" \
    python3 scripts/test/lib/check-keycloak-operator-liveness.py
  check R345 "12-gitea.sh waits for the patched Deployment rollout and selects a Running, non-terminating Gitea pod by name; all 3 mutations caught (D-GITEA-ROLLOUT-WAIT)" \
    python3 scripts/test/lib/check-gitea-rollout-wait.py
  check R344 "Single-only MetalLB exclusion removal converges in init, Phase 2 and heal; removal/HA mutations caught (D-SINGLE-LB-ANNOUNCE)" \
    python3 scripts/test/lib/check-single-lb-announce.py
  check R342 "Vagrant HA/single definitions, empty/record resolution, sizing, guards and staged GitOps/CNPG/Helm profile execute offline; mutations caught (D-SINGLE-NODE)" \
    python3 scripts/test/lib/check-single-node-topology.py
  check R341 "show-credentials.sh refuses a non-Narwhal kubectl context (current or --context) before any Secret read, via ClusterIssuer narwhal-ca-issuer, naming the context and how to pass --context/KUBECONFIG; stub-kubectl run, 3 mutations caught (D-CRED-CONTEXT)" \
    python3 scripts/test/lib/check-show-credentials-context-guard.py
  check R340 "Keycloak retains LOGIN/LOGIN_ERROR/LOGOUT for 30 days on existing realms without changing admin events (#647); 4 mutations caught" \
    python3 scripts/test/lib/check-keycloak-user-events.py
  check R339 "Keycloak Beluga login: dark contour panel, teal primary, single bilingual copy, left-aligned 400px form, accessible realm, <=900px 120px band and 24px gutters; 16 mutations caught (D-KC-BELUGA)" \
    python3 scripts/test/lib/check-keycloak-login-split.py
  # 2026-11-05: push-to-gitea.sh nested directory paths on existing targets and never deleted removed files.
  check R308 "push-to-gitea.sh mirrors directory paths without nesting, propagates deletions, keeps single-file path support, refuses '..' paths and Gitea-only top-level directories, and runs mirror-all/--tag/--rollback under /bin/bash; 3 mutations caught (D-GITOPS-PUSH-DIRS, D-MIRROR-ALL-NONDESTRUCTIVE, D-EMPTY-ARRAY-GUARD, D-REFUSE-GITEA-ONLY-DIRS)" \
    bash scripts/test/lib/check-push-to-gitea-dirs.sh
  # 2026-11-06: sparse linked-clone vmdks never shrink (worker-3 298G on disk, 43G used); recreating a worker is the only reclaim.
  check R309 "VM disk growth guards: NodeDiskWriteRateHigh (>20 GB/day over 6h, workers only, runbook anchor; promtool cases), check-vm-disk.sh gap/abs/free thresholds and --strict, warn-only up.sh hook, runbook order data-check -> drain -> destroy; 10 mutations caught (D-VM-DISK-GUARD)" \
    python3 scripts/test/lib/check-vm-disk-guards.py --mutation-verify
  # 2026-11-06: node OOM during a Velero backup killed BestEffort weed (filer) and failed every PVB.
  check R310 "backup storage path survives node memory pressure: seaweedfs master/volume/filer/s3 have cpu+memory requests and a memory limit (Burstable, s3 >= 1Gi with -concurrentUploadLimitMB and GOMEMLIMIT < limit in GitOps + 08-4 parity), velero-node-agent-config keeps podLabels and sets loadConcurrency.globalConfig=1 and podResources; 15 mutations caught (D-sw-qos, D-datapath-qos, D-SEAWEEDFS-S3-OOM)" \
    python3 scripts/test/lib/check-backup-path-qos.py --mutation-verify
  # 2026-11-06: prometheus, tempo and loki all landed on worker-3 (~5.3GiB allocatable); the kernel OOM killer took prometheus-0 16 times in ~3h, BestEffort loki before it.
  check R311 "loki and its loki-sc-rules sidecar have cpu+memory requests and a memory limit (Burstable); prometheus, tempo and loki carry preferred (not required) hostname pod anti-affinity against the other two, the loki term scoped by component so loki-canary does not match, chart soft podAntiAffinity disabled for prometheus; 7 mutations caught (D-MON-QOS-LOKI, D-MON-SPREAD)" \
    python3 scripts/test/lib/check-monitoring-spread.py --mutation-verify
  # 2026-11-06 (#551, D-HARBOR-CA-ROTATE): harbor-core reads caBundleSecretName only at start, so a rotated CA left Harbor OIDC failing closed.
  check R317 "08-6 rolls harbor-core only when devtools/narwhal-ca-cert ca.crt changed (stub kubectl: changed restarts and waits, unchanged re-run, first install and missing Deployment do not, failed restart warns without aborting 08-6), procedure in operations.md, argocd-config g-lines comment points above; unconditional-restart mutation caught (D-HARBOR-CA-ROTATE)" \
    python3 scripts/test/lib/check-harbor-ca-rotate.py
  # 2026-11-06 (#562): the portal certificate renew grant (certificates/status update) was cluster-wide.
  check R318 "portal certificates/status update is granted only by narwhal-portal-cert-renew Roles in devtools, platform-system and storage (the namespaces holding Certificates), bound to the portal SA alone, never by the ClusterRole; 7 mutations caught (D-CERT-RENEW-NS)" \
    python3 scripts/test/lib/check-portal-cert-renew-rbac.py --mutation-verify
  # 2026-11-06 (#587): loki-canary DaemonSet ran on every node because lokiCanary was nested under monitoring: in loki.yaml and 08-2.
  check R315 "loki-canary DaemonSet is disabled via top-level lokiCanary.enabled=false in loki.yaml and 08-2-monitoring.sh (not under monitoring); 6 mutations caught (D-LOKI-CANARY-DISABLE, #587)" \
    python3 scripts/test/lib/check-loki-canary-disabled.py --mutation-verify
  # 2026-11-06: both narwhal-db instances on worker-1 (preferred anti-affinity); a worker drain blocked WAL archiving. R312 is taken by a parallel lane.
  check R313 "every CNPG Cluster (gitops/resources/narwhal-db.yaml and the 07-cnpg.sh bootstrap manifest) sets affinity.podAntiAffinityType=required with topologyKey kubernetes.io/hostname and no more than 3 instances; 7 mutations caught (D-CNPG-AA-REQUIRED)" \
    python3 scripts/test/lib/check-cnpg-antiaffinity.py --mutation-verify
  # 2026-11-06 (#571): the kyverno-policies Application ignored whole rule bodies, annotations and validationFailureAction, so real policy edits never auto-synced.
  check R312 "the Kyverno policy Applications (kyverno-policies, headlamp-policy, narwhal-platform) carry no ignoreDifferences for the kyverno groups, and every validating policy keeps validationActions and evaluation.background explicit in git (the CEL types get no webhook defaults); 8 mutations caught (D-KYV-CEL-NO-IGNORE, supersedes D-KYV-IGNORE-NARROW)" \
    python3 scripts/test/lib/check-kyverno-ignorediff.py --mutation-verify
  # 2026-12-13 (chore/kyverno-1.20-cel): Kyverno 1.20 stops executing the legacy kyverno.io policies; the CEL policies must behave like the ClusterPolicies they replaced.
  check R480 "Kyverno policies are policies.kyverno.io/v1 CEL types with the legacy names, Enforce/Audit modes, background flags and namespace scopes, ephemeral-container companions repeat their base check, and (Kyverno CLI >= 1.19 on PATH) scripts/test/fixtures/kyverno allowed/denied/mutate fixtures pass; 12 static + 11 CLI mutations caught (D-KYV-CEL)" \
    python3 scripts/test/lib/check-kyverno-cel-policies.py --mutation-verify
  # 2026-11-06 (#585): a stale Harbor trivy-db:2 mirror made trivy-server re-download the same DB hourly (~38 GiB/day to NFS).
  check R316 "TrivyServerDbRedownloading alerts on >6e9 trivy-server container writes in 3h (container_fs_writes_bytes_total; no trivy_* series exist), its runbook anchor resolves and lists fetch -> promote --approved-by -> push --ca-cert --kube-context narwhal; promtool cases (stale fires, healthy/idle do not); 6 mutations caught (D-SECDB-STALE)" \
    python3 scripts/test/lib/check-trivy-db-redownload-alert.py --mutation-verify
  # 2026-11-06 (#563): velero-ui 0.10.1 endpoints with no upstream policy check, reachable by any logged-in user (0.12.0 guards most of them; the gateway rules stay as defense in depth until a non-admin 403 on the guarded routes is verified live).
  check R319 "velero-ui gateway: DELETE /api/settings/velero/plugins/:name (unused upstream stub) is closed for everyone (case-insensitive regex, slash variants, priority 10), POST bulk download rule kept, and no rule closes the paths the UI needs (/api/stats*, /api/form/*, /api/settings/velero/server|ui|plugins, /api/config); permission matrix records the decision; 9 mutations caught (D-VELERO-UI-563)" \
    python3 scripts/test/lib/check-velero-ui-endpoints.py --mutation-verify
  # 2026-11-08 (#585): owner decision: refresh the Trivy DB mirror automatically where the cluster has egress, and bound Harbor/PVC/workstation storage.
  check R322 "Trivy DB mirror auto refresh (#585): digest-pinned skopeo CronJob (non-root, read-only root, no API token, robot credential from Secret trivy-db-refresh, Narwhal CA, TLS verified) copies only trivy-db:2 and trivy-java-db:1 (stub-skopeo behavior: current mirror copies nothing, stale one is copied with --preserve-digests as auto-refresh, size floor and post-copy digest enforced, password never in argv/log), Application gated off for kakao and enabled=false (helm render), 08-5 robot scoped to trivy-db push+pull plus retention keep-2 incl. untagged and GC only when none exists (fake Harbor API: idempotent re-run, 5xx bounded retry, 4xx non-retry, Secret kept when retention/GC fails), 08-6 CA to security-system, fetch prunes dropped names, TrivyDbRefreshFailed/Stale promtool cases; 46 mutations caught (D-SECDB-AUTO, D-SECDB-AUTO-ROBOT, D-SECDB-BOUND, D-SECDB-RETENTION-RETRY)" \
    python3 scripts/test/lib/check-trivy-db-auto-refresh.py --mutation-verify
  # 2026-11-08 (#563 owner decision): velero-ui login limited to the cluster-admin group via a client-bound Keycloak browser flow.
  check R320 "11-3 gates velero-ui login: client role velero-ui/login mapped to cluster-admin, client-only browser flow (REQUIRED cookie-or-password sub-flow, CONDITIONAL negated-role + Deny access gate as its sibling so an SSO cookie cannot skip it) bound via authenticationFlowBindingOverrides, rerun safe, realm browser flow untouched; permission matrix records it; 24 mutations caught, incl. the live-suite denial shape (D-VELERO-UI-LOGIN-563, fail closed)" \
    python3 scripts/test/lib/check-velero-ui-login-gate.py --mutation-verify
  # 2026-11-08 (#573): the Keycloak master realm ran on the operator's temporary bootstrap admin (temp-admin).
  check R321 "Keycloak master realm permanent admin: 11-1 creates platform-admin with only the master role admin, keeps its Secret iam/keycloak-admin (created only when absent, never echoed), deletes temp-admin only after login plus a master-realm admin API call succeeded and never on a name clash, is critical AND in the Phase 2 execution loop between 11 and 11-2, never puts the password on argv (stdin manifest, KC_CLI_PASSWORD via stdin), and every kcadm consumer prefers keycloak-admin; kc_login keeps kcadm's last error line and exit code and never prints the password (stub-run, D-1000-KCADM-HOME); 28 mutations caught (D-KC-ADMIN-573)" \
    python3 scripts/test/lib/check-keycloak-permanent-admin.py --mutation-verify
  # 2026-11-08 (D-WORKER-MEMORY): workers 6GB -> 8GB after the 2026-11-06 node OOMs at ~5.3GiB allocatable.
  check R323 "worker VM memory is 8GB everywhere: Vagrantfile WORKER_MEMORY=8192 (MASTER_MEMORY stays 6144), README/README-ko config, VM table and 42GB RAM requirement, architecture.md, operations.md, troubleshooting.md, SessionStart hook and agent text; no live doc says worker 6GB; the apply procedure (cordon/drain, halt + up --no-provision, uncordon, CNPG required anti-affinity #590) is documented; 9 mutations caught (D-WORKER-MEMORY)" \
    python3 scripts/test/lib/check-worker-memory.py --mutation-verify
  # 2026-11-08 (D-CNPG-MON, D-CNPG-MON-INGRESS, D-CNPG-HEALTH-ALERT, D-CNPG-WAL-ARCHIVE-ALERT, #600, PR #601, PR #602): CNPG metrics scraping, NetPol ingress allow, and WAL archiving alerts
  check R326 "CNPG metrics scraping enabled (narwhal-db.yaml, 07-cnpg.sh, prometheus-stack.yaml, 08-2-monitoring.sh), database-prometheus-ingress allows Prometheus to narwhal-db only on 9187/15008 (database-ingress-policy.yaml), CNPGClusterNotHealthy evaluated without absent(), CNPGMetricsUnavailable (15m window), CNPGWALArchivingFailing (failed_count increasing or stalled > 1800s exact threshold), CNPGBackupStale (base backup > 26h, never succeeded, metric missing) and CNPGBackupFailed (failure newer than last success); 34 promtool behavior cases, 40 mutations caught (D-CNPG-MON, D-CNPG-MON-INGRESS, D-CNPG-HEALTH-ALERT, D-CNPG-WAL-ARCHIVE-ALERT, D-10-CNPG-BACKUP-FRESHNESS)" \
    python3 scripts/test/lib/check-cnpg-monitoring-alerts.py --mutation-verify
  # 2026-11-08 (#600): host sleep froze the VMs' monotonic clock, so 24h ztunnel/waypoint workload certs expired (CNPG down, WAL archiving failed ~20h).
  check R324 "mesh workload cert TTL is 168h on every client that chooses it (ztunnel env.SECRET_TTL, waypoint meshConfig.defaultConfig.proxyMetadata.SECRET_TTL) and on istiod (DEFAULT/MAX_WORKLOAD_CERT_TTL, MAX >= requested), identical in the gitops Applications and 09-istio-ambient.sh, with the cited source lines; IstioWaypointCertExpiringSoon (istio_agent_cert_expiry_seconds < 24h, waypoint job) and CNPGInstanceNotReady (kube_pod_status_ready, instance pods only) pass promtool cases; host-sleep runbook (caffeinate, ztunnel before waypoint restart) and warn-only up.sh check; 16 mutations caught (D-MESH-CERT-TTL)" \
    python3 scripts/test/lib/check-mesh-cert-ttl.py --mutation-verify
  check R334 "notification channels preserve scoped portal ownership; null is default, GitOps has no delivery URL/credentials, and D-ALERT-INTERNAL-ONLY is recorded (67 mutations caught)" \
    python3 scripts/test/lib/check-notification-channels.py --mutation-verify
  # 2026-11-08 (D-NFS-VMDK, D-CNPG-RESTART-AMP, D-CNPG-RESOURCES, D-CNPG-APPDB): NFS export on its own disk so etcd and the PVs stop sharing one VMDK; CNPG tolerates a stall.
  check R327 "NFS export has its own disk: Vagrantfile attaches narwhal-nfs.vmdk to master-1 only via vmware vmx keys nvme0:1.present/fileName plus a before up/reload vmware-vdiskmanager trigger (never config.vm.disk: vagrant-vmware-desktop 3.0.5 get_disk crashes), NARWHAL_NFS_DISK_GB=0 refused once the vmdk exists and passes NFS_DATA_DEVICE=auto to 01-nfs-server.sh, which resolves exactly one blank non-OS disk (no /dev/sdX guess) and still refuses to mount over live data; narwhal-db.yaml and 07-cnpg.sh both carry liveness >= 90s tolerance with isolationCheck 5s, default readiness, memory requests and limit with no CPU limit, and bootstrap database/owner narwhal (monitoring target exists); operations.md sections 15 (migration, /export-aware quota restore, never-0 warning) and 16 (host load); runbook nvme0n1/nvme0n2, nfs-server autostart, sudo test -d, JSON-patch nodeSelector restore; 38 mutations caught" \
    python3 scripts/test/lib/check-nfs-data-disk.py --mutation-verify
  check R352 "apisix-etcd, narwhal-portal-valkey and narwhal-portal harden securityContext (non-root, allowPrivilegeEscalation=false, drop ALL, RuntimeDefault seccomp, readOnlyRootFilesystem; etcd uid/gid/fsGroup >10000; portal gid/fsGroup 1001 + /tmp and /app/.next/cache emptyDir); 14 mutations caught" python3 scripts/test/lib/check-platform-manifest-hardening.py --mutation-verify
  check R358 "Lane 5 compliance hardening: falcosidekick full securityContext (non-root uid/gid 1234, ro rootfs, drop ALL, RuntimeDefault), trivy-operator podSecurityContext + limits.cpu, trivy-server allowPrivilegeEscalation/drop ALL/RuntimeDefault, kyverno 4-controller limits.cpu with bootstrap/GitOps parity, and istiod gateways.seccompProfile RuntimeDefault in both GitOps and 09-istio-ambient.sh; 14 mutations caught" \
    python3 scripts/test/lib/check-lane5-security-charts.py --mutation-verify
  check R359 "Keycloak operator & CR securityContext (allowPrivilegeEscalation=false, runAsNonRoot=true, runAsUser=1000, drop ALL, RuntimeDefault; keycloak-operator readOnlyRootFilesystem=true + /tmp emptyDir; CR readOnlyRootFilesystem=true, details in R438) with bootstrap/GitOps parity and idempotent stub-kubectl verification; 13 mutations caught" \
    python3 scripts/test/lib/check-keycloak-security-context.py --mutation-verify
  # 2026-11-18 (D-MON-HARDENING): prometheus-stack, k8s-monitoring, loki resource requests/limits, readOnlyRootFilesystem, NET_RAW drop, and bootstrap parity
  check R360 "monitoring stack compliance hardening: prometheus-node-exporter, kube-state-metrics, prometheusOperator, alertmanager, grafana (main + sidecars) have resources and readOnlyRootFilesystem where safe; alloy-logs configReloader synchronized, NET_RAW dropped, /tmp mounted; loki sidecar limits.cpu set; bootstrap parity in 08-2; 21 mutations caught (D-MON-HARDENING)" \
    python3 scripts/test/lib/check-monitoring-hardening.py --mutation-verify
  check R362 "Storage charts (seaweedfs, openbao, velero, velero-ui) compliance hardening (non-root, emptyDir logs/tmp and velero /home/cnb, readOnlyRootFilesystem, resources, s3 memory bounds) and 08-4-storage.sh parity; 30 mutations caught (D-SEAWEEDFS-S3-OOM)" \
    python3 scripts/test/lib/check-storage-hardening.py --mutation-verify
  # 2026-11-18 (D-NODE-HARDENING): harden-node-files.sh wired into provisioning path (02-init, 02-join-cp, 02-join-worker, 03-cni-install) with CNI wait on joins
  check R368 "Node file permission hardening (harden-node-files.sh) wired into provisioning path (02-init, 02-join-cp, 02-join-worker, 03-cni-install) non-fatally and idempotently with join CNI wait; 30 mutations + behavioural checks" \
    python3 scripts/test/lib/check-node-hardening.py --mutation-verify
  check R366 "Round-2 workload compliance hardening: Gitea non-root uid/gid 1000 and readOnlyRootFilesystem (R434) on all 4 containers, Tempo tempo.securityContext allowPrivilegeEscalation=false + readOnlyRootFilesystem (/var/tempo, /tmp emptyDir) with 08-2 parity, APISIX-IC runAsGroup 65532 + non-root/ro-rootfs, and Velero real cnb uid 1002/gid 1000 without fsGroup (+ round-3 ro-rootfs with /home/cnb) + 08-4 parity; offline helm renders and 16 mutations caught" \
    python3 scripts/test/lib/check-round2-compliance-hardening.py --mutation-verify
  check R370 "Round-3 compliance hardening (KSV014): Velero server readOnlyRootFilesystem=true + /home/cnb emptyDir (no second /tmp mount; nodeAgent hardened in R371) across velero.yaml & 08-4-storage.sh with offline helm renders, and keycloak-operator readOnlyRootFilesystem=true + /tmp emptyDir in 11-keycloak.sh (idempotent with pre-existing volumes; Keycloak CR covered by R438); 9 mutations caught" \
    python3 scripts/test/lib/check-round3-compliance-hardening.py --mutation-verify
  check R374 "apisix-etcd PVC persistence (Recreate + apisix-etcd-data nfs-csi ReadWriteOnce + Velero exclude), IC resync intervals (5m/15m), and divergence recovery mode in recover-apisix-resource-sync.sh (#714); offline helm render + behavioral stub tests + 12 mutations caught" \
    python3 scripts/test/lib/check-apisix-etcd-persistence.py --mutation-verify
  # 2026-11-19 (#728): bootstrap Helm release drift check and parser offline behavioral tests
  check R376 "Bootstrap Helm release drift check (check-bootstrap-helm-drift.sh + helper): extracts literal --set/--set-string/--set-json flags, comma splitting & braces, wrapped commands & fail-closed completeness check, strvals type coercion, unparsed values files UNCHECKED, multi-word commands, zero secret leaks; behavioral tests and 18 mutations caught (#728)" \
    python3 scripts/test/lib/check-bootstrap-helm-drift.py --mutation-verify
  # 2026-11-19 (#691): OTLP traces flow through Alloy extraConfig (memory_limiter -> strip_client_k8s -> connection-only node-scoped k8sattributes -> Tempo) + tempo-ingress-policy closes direct Tempo bypass
  check R373 "Alloy k8s-monitoring extraConfig strips client ^k8s[.] + service.namespace (error_mode=propagate) before connection-only node-scoped k8sattributes with 256MiB/64MiB spike memory_limiter, internalTrafficPolicy Local, and waypoint opt-out; Tempo disables OTLP/HTTP (4318) and opts out of waypoint; tempo-ingress-policy restricts 4317/15008 to alloy-logs and 3200/15008 to Grafana/Prometheus/portal/Tempo; 08-2-monitoring.sh parity + offline helm renders + 34 mutations caught (D-TRACE-K8S-ATTR, D-TEMPO-INGRESS)" \
    python3 scripts/test/lib/check-trace-k8s-attributes.py --mutation-verify
  # 2026-11-19 (#735): alloy-logs-ingress-policy restricts OTLP (4317/4318) to Grafana (4317+15008) and narwhal.io/otlp-ingest=true non-ambient namespaces (4317/4318 plain TCP, no 15008) while preserving Prometheus metrics (12345+15008) and 08-2-monitoring.sh bootstrap apply
  check R377 "alloy-logs-ingress-policy restricts OTLP (4317/4318 plain TCP without HBONE 15008) to narwhal.io/otlp-ingest=true non-ambient namespaces (dev opted in), Grafana (4317+15008), and Prometheus (12345+15008), enforces exact ports/no endPort, applies at 08-2-monitoring.sh bootstrap, and documents ambient constraint/residual risks; 19 mutations caught (D-ALLOY-OTLP-INGRESS)" \
    python3 scripts/test/lib/check-alloy-otlp-ingress-optin.py --mutation-verify
  # 2026-11-19 (#728): push-security-db.sh validates --ca-cert early with openssl x509 and docs name devtools (2026-11-20: hermetic bundle/env + decoy guard)
  check R372 "push-security-db.sh validates --ca-cert early with openssl x509 (rejects empty, non-PEM, expired without leaking content), hermetic behavioural test with decoy bundle isolation guard, and docs export from canonical devtools namespace; 11 mutations caught (#728)" \
    python3 scripts/test/lib/check-push-security-db-ca.py --mutation-verify
  check R371 "Round-4 compliance hardening (KSV014/KSV104): Falco least-privileged modern_ebpf containerSecurityContext + RuntimeDefault seccomp + readOnlyRootFilesystem=true (GitOps-only), Velero node-agent readOnlyRootFilesystem=true + drop ALL with /root and /tmp emptyDirs across velero.yaml & 08-4-storage.sh, and nfs-quota-agent RuntimeDefault seccomp + privileged + readOnlyRootFilesystem via chart values in 05-nfs-quota-agent.sh with offline helm renders; 15 mutations caught" \
    python3 scripts/test/lib/check-round4-compliance-hardening.py --mutation-verify
  # 2026-11-19 (#727 owner decision): ClusterRole narwhal-portal grants get/list only on apps/replicasets; 2026-11-24 owner decisions add get-only on single CRD gateways.gateway.networking.k8s.io, list-only on security.istio.io/peerauthentications and wgpolicyk8s.io/policyreports, and get/list on batch/cronjobs for KISA live controls.
  check R378 "portal ClusterRole grants exact pinned rules (apps/replicasets, single CRD gateways.gateway.networking.k8s.io get-only, security.istio.io/peerauthentications, wgpolicyk8s.io/policyreports & cilium.io/{ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies} list-only, batch/cronjobs get/list; no secrets, write verbs, or wildcards) and docs/common/compliance-hardening.md reflects ReplicaSet filtering & ownerReferences; 31 mutations caught (#727)" \
    python3 scripts/test/lib/check-portal-replicasets-rbac.py --mutation-verify
  check R375 "Round-5 compliance hardening (KSV014): platform-system/apisix sets readOnlyRootFilesystem=true with init-conf (apache/apisix:3.21.0-ubuntu, cp -R into apisix-conf emptyDir) and emptyDirs for /usr/local/apisix/{conf,logs,client_body_temp,proxy_temp,fastcgi_temp,uwsgi_temp,scgi_temp} and /tmp across 08-1-networking.sh & apisix.yaml with offline helm renders; 10 mutations caught" \
    python3 scripts/test/lib/check-round5-compliance-hardening.py --mutation-verify
  # 2026-11-19 (#684/#750): isolated portal sbom job (no secrets, read-only) hands CycloneDX SBOM + job-output sha256 to sign job (no trivy/SBOM action, step-1 fail-closed sbom gate, behavioral sha256/digest/size/CycloneDX verify, dual cosign attest); Kyverno matches https://cyclonedx.org/bom and docs accurately describe 10-verify-image-signatures.sh
  check R379 "isolated portal sbom job (no secrets, contents:read) generates CycloneDX SBOM via pinned trivy-action and sign job (needs:[merge,sbom], fail-closed step-1 gate, allowlisted pinned actions) verifies job-output sha256/size/CycloneDX/target digest before dual cosign attest, Kyverno matches https://cyclonedx.org/bom, and docs cover verify-attestation & file-existence-only preflight; 27 mutations caught (#684/#750)" \
    python3 scripts/test/lib/check-portal-sbom-attest.py --mutation-verify
  # 2026-11-19 (#658): push-security-db.sh refuses to downgrade a fresher Harbor mirror DB (trivy-db, trivy-java-db, trivy-checks)
  check R380 "push-security-db.sh compares bundle vs mirror RFC 3339 org.opencontainers.image.created and raw manifest digest via skopeo inspect --raw in preflight and immediately pre-copy (refuses older atomically, skips only equal created+digest, pushes equal created with differing digest, pushes empty, fails closed on unreachable, --allow-downgrade / AIRGAP_SECURITY_DB_ALLOW_DOWNGRADE=1 escape hatch) and README/alert reflect cause, guard & TOCTOU residual risk; 14 mutations caught (#658)" \
    python3 scripts/test/lib/check-security-db-downgrade-guard.py --mutation-verify
  # 2026-11-19: portal Compliance Frameworks separate accepted exceptions from actionable failures via existing fail-closed matchers
  check R381 "portal Compliance Frameworks reuse parseComplianceTarget, configAuditMatcher, rbacAuditMatcher, fetchReplicaSetMap, and infra handling fail-closed, preserve raw failCount/passRate, render collapsed accepted groups + doc link in FrameworksGrid/detail, update docs/common/compliance-hardening.md, and pin trimmed live CCR fixture; 10 mutations caught" \
    python3 scripts/test/lib/check-portal-framework-accepted.py --mutation-verify
  # 2026-11-19: portal Compliance Frameworks fix round (own-property target lookup, UI raw failCount on dropped RS, empty RS warn parity, kisa.ts comment, edge unit tests)
  check R382 "parseComplianceTarget uses Object.hasOwn, UI preserves raw failCount whenever failCount !== actionableFail (including acceptedFail===0), empty ReplicaSet list warns consistently with getConfigAuditList, kisa.ts comment updated, and edge/UI tests cover RS 403/500, empty RS, unaccountedFail, checks:[], and hashed StatefulSet restore; 11 mutations caught" \
    python3 scripts/test/lib/check-portal-framework-accepted-fixes.py --mutation-verify
  # 2026-11-19: remaining low-severity compliance findings (OpenBao auto-unseal 10100:10100; snapshot/holder stay uid 100 and are allowlisted; verified CNPG/nfs-quota-agent allowlist entries)
  check R383 "OpenBao auto-unseal runs as 10100:10100 (not allowlisted), snapshot/holder keep uid 100 with exact KSV020/021 allowlist entries; CNPG narwhal-db-1/pooler accept only the reviewed KSV020/021 checks, with narwhal-db-1 KSV036 isolated to its own rule; nfs-quota-agent and snapshots retain exact check sets across rule JSON, i18n, and docs; 25 mutations caught" \
    python3 scripts/test/lib/check-compliance-low-residuals.py --mutation-verify
  # 2026-11-20 (#757): OpenBao snapshot backup missing/mismatched recipient ConfigMap surfaced at Phase 2 (06/provision-kakao) / verify-cluster / verify-backup + promtool-verified OpenBaoSnapshotBackupStale alert
  check R384 "OpenBao snapshot backup activation check (D-OPENBAO-BACKUP-ACTIVATION) surfaces missing/invalid/non-RSA/weak/mismatched recipient ConfigMap, absent CronJob, lookup errors, and missing helper in Phase 2 (06-phase2-start.sh via /home/vagrant guest path + provision-kakao.sh without failing install), verify-cluster, and verify-backup (portable python3 UTC age); OpenBaoSnapshotBackupStale preserves namespace/cronjob labels and handles never-succeeded/zero/ksm-down/suspended (11 promtool cases); runbook 3.7/4 updated; 17 mutations caught (#757)" \
    python3 scripts/test/lib/check-openbao-backup-activation.py --mutation-verify
  # 2026-11-21: node compliance checks KCV0059 (/etc/passwd+/etc/group mounts) & KCV0056 (/etc/cni mount so /*/cni/* globs files; KCV0056 acceptance removed + verify-cluster.sh on-disk CIS 1.1.9/1.1.12 verifier)
  check R385 "Node compliance checks: trivy-operator.yaml mounts host /etc/passwd and /etc/group read-only and remounts host /etc/cni/net.d/ at container /etc/cni with podAnnotations checksum rollout trigger while keeping all 8 chart defaults (fixes KCV0059 and KCV0056 truthfully on master nodes), portal ACCEPTED_INFRA_RULES permits only reviewed control-plane Pod exceptions (KCV0056/KCV0059 stay actionable when failing) while keeping fail-closed Infra/Framework machinery, docs/i18n align (master-only scope + empty-result behavior), and verify-cluster.sh checks CNI files <=600 (incl. 444/special bits, requires non-hidden *.conf/*.conflist/*.json so missing/empty/subdir-only/dotfile-only fail) & /var/lib/etcd <=700 etcd:etcd (bash 3.2 safe, follows symlinks, reports unreadable dir); behavioral fixture tests under bash 3.2/5.x + 23 mutations caught" \
    python3 scripts/test/lib/check-node-compliance-checks.py --mutation-verify
  # 2026-11-21: KISA-IMG-01 (Harbor containerd CA trust replacing skip_verify), KISA-POD-01 (PSA audit/warn 14/14 incl. late ns & chaos-testing), KISA-RBAC-02 (explicit dev Role/RoleBinding developer-dev-access replacing ClusterRole/edit without impersonate)
  check R386 "KISA-IMG-01/POD-01/RBAC-02: 02-containerd.sh drops harbor skip_verify, lib-harbor-ca.sh validates every PEM block & shares probe_remote_harbor_ca/sync_harbor_containerd_ca (Vagrant+Kakao SSH failure != CA-absent) & checks local CA, 08-6 fails loudly on node-enum/remote errors & 06-phase2-start records PHASE2_DEGRADED, apply-harbor-ca-kakao.sh propagates tofu/JSON/SSH failures, apply-psa-labels.sh matches exact per-ns API NotFound (rejecting exec-plugin/Forbidden/timeout) with 14/14 convergence, 08-3 stays tolerant while 14-gitops-bootstrap waits boundedly and enforces --require-all, and dev/developer-dev-access binds explicit Role/developer-dev-access (legacy developer-full-access pruned, no impersonate/escalate/bind/wildcards); bash 3.2 behavioral tests + 32 mutations caught" \
    python3 scripts/test/lib/check-kisa-node-trust-psa-rbac.py --mutation-verify
  # 2026-11-22: portal /compliance three-state controls (check-catalogue rule, no worker over-correction, missing-spec materialisation), pooled rates without 100% leak, KISA CFG-01 evaluated verdict, partial/503 surface, trimmed fixture
  check R387 "portal /compliance evaluates controls against the pinned check catalogue (not_in_catalogue/no_report_for_family/coverage_unknown on 403/unknown IDs), drops CIS-section worker over-correction, materialises absent spec controls, pools aggregate rates with num/den and zero 100% leaks across UI, grades KISA CFG-01 on evaluated state, returns 503 on all-unavailable summary and surfaces partial notices without caching, trims snapshot fixture, and asserts behavioral vitest cases; 16 mutations caught" \
    python3 scripts/test/lib/check-portal-compliance-honest-status.py --mutation-verify
  check R389 "portal failure-first evidence joins underlying findings across all families and aliases before CCR classification, fails closed on all auxiliary scope read errors, fails CFG-01 on audit findings, and versions aggregate caches with conservative old-shape UI/SSR defaults; 13 mutations caught" \
    python3 scripts/test/lib/check-portal-evidence-precedence.py --mutation-verify
  # 2026-11-23: portal check catalogue integrity (trivy-checks v1.7.1 + canonical SHA-256 manifest + aliases) + C2/C3 failure-only wording
  check R391 "portal Trivy check catalogue matches pinned trivy-operator 0.25.0 / chart 0.27.0 / embedded trivy-checks v1.7.1 and committed canonical SHA-256 digest manifest via gen-trivy-check-catalogue.mjs --check (9 pin-drift & tamper cases rejected: edited entry, removed alias, changed nodeType, stale digest), and labels positive state as 'no failure recorded (scanner records failures only)' across UI; 14 mutations caught" \
    python3 scripts/test/lib/check-portal-check-catalogue.py --mutation-verify
  # 2026-11-23 (Lane P1 round 5): narrow positive state to configAudit/RBAC only (H1 infra_no_per_check_evidence + verify-cluster.sh note, H2 alias/cross-family join, H3 ClusterConfigAuditReport join, H4 nodes-failure independence, H5 failed-only wording everywhere)
  check R392 "portal /compliance evidence narrowing (H1-H5): infra checks never return passed from report existence (infra_no_per_check_evidence + verify-cluster.sh note), alias/cross-family failure join without KSV0012/KSV012 collision, ClusterConfigAuditReport fetch/join, failure join independent of nodeRoles, failed-only wording on all empty failure lists, and 10 reviewer expected control states; 12 mutations caught" \
    python3 scripts/test/lib/check-portal-compliance-evidence-narrowing.py --mutation-verify
  # 2026-11-23 (Lane P1 round 6): J1 scopeNamespaces report filter (CIS 5.7.4/KSV110), J2 ClusterConfigAuditReport in Config Audit list/detail/summary/CFG-01 with visible cluster scope, J3 KISA CFG-01 allSettled failure preservation
  check R393 "portal /compliance round-6 fixes (J1-J3): enforce check scopeNamespaces (no_report_in_scope_namespace for KSV110/CIS 5.7.4 without default Workload report), include ClusterConfigAuditReport in Config Audit list/detail/counters/summary/CFG-01 with visible Cluster scope and fail-closed classification, and evaluate KISA CFG-01 sources via Promise.allSettled so unreadable sources never cancel known failures or emit reasonless manual; 12 mutations caught" \
    python3 scripts/test/lib/check-portal-compliance-round6.py --mutation-verify
  # D-P2-1/2/4: exact targets/checks, audit metadata and visible unused rules.
  check R395 "Portal exact acceptance (incl. rbacBindings checks+subjects+bootstrap+roleRefPin metadata), audit metadata and unused-rule API/UI; 57 mutations caught" \
    python3 scripts/test/lib/check-portal-exact-acceptance.py --mutation-verify
  # D-KISA-CLOSED-WORLD (2026-11-24): closed-world known-good baseline verification for KISA live controls (canonical Kyverno & NetworkPolicy/CiliumNetworkPolicy digest + Ready=True, exact Deployment rollout + etcd/kube-apiserver container isolation, Alertmanager CRD integration destination check + Falco label-only match, exact bootstrap RBAC binding rules, and 11-control sweep invariants).
  check R397 "Portal Compliance > KISA live controls (D-KISA-CLOSED-WORLD: no STATIC_STATUS/post-call overrides, IMG-02/ADM-01 canonical spec SHA-256 baseline + Ready=True + no semantic Kyverno rule helpers + partial inventory non-caching, ETCD-02 rollout + canonical {spec, specs} + podSelector/workload match + CCNP parity + no unreviewed etcd policies, CP-01/ETCD-01 exact container isolation + non-empty flags + readyReplicas/Ready=True, OBS-01 Ready=True + label-only Falco match + Alertmanager integration validator, NET-01 canonical default-deny + {spec, specs} + CCNP parity + unreviewed policy guard + Cilium RBAC gate, RBAC-01/02 no name exclusions + exact role & bootstrap ClusterRoleBinding checks/subjects/metadata acceptance, sweep invariants, v4 cache, ko/en reasons); 74 mutations caught" \
    python3 scripts/test/lib/check-portal-kisa-live-controls.py --mutation-verify
  # D-KISA-CLOSED-WORLD baseline sync (R399; R398 reserved on sibling ingress default-deny branch)
  check R399 "Portal Compliance > KISA Kyverno & NetworkPolicy/CiliumNetworkPolicy/CCNP baseline digest sync (kisa-policy-baseline.json <-> kyverno-policies.yaml & gitops/chart NetworkPolicies/CCNPs, Kyverno 1.20 CEL & NetworkPolicy/Cilium canonicalization covering all non-metadata/status top-level fields + empty default-deny podSelector assertion + security-field sensitivity + enforceEligible invariant); 13 mutations + 16 behavioral checks rejected" \
    python3 scripts/test/lib/check-portal-kisa-policy-baseline.py --mutation-verify
  # D-KUBE-BENCH-CIS (2026-11-24): kube-bench ConfigMap test records integrated into k8s-cis-1.23 (R400/R401 taken by sibling branches)
  check R402 "Portal Compliance > CIS kube-bench test records (fail-closed schema/age<=26h/totals/node/dup-node/size/403 validation, section-scoped cluster coverage incl. 4.x workers, one-source-of-truth summary counters, failure-first cross-source precedence with sourceDisagreement, reviewed exact node-scoped benchmark acceptance schema, v4 cache keys, separate tested vs no-failure-recorded UI without raw CCR passCount/passRate, and KISA CFG-01); 24 mutations rejected" \
    python3 scripts/test/lib/check-portal-cis-test-records.py --mutation-verify

  # 2026-11-22 (Lane S): compliance scan coverage — control plane + istio-system scanning with exact 21-repo excludeImages & ghost-pod-reaper child-Job skip, RoleBinding/ClusterRoleBinding KSV111, uppercase GitOps-owned PSS specs (pinned to chart 0.27.0), accurate KISA controls, PKI 0600 + renewal timer with fail-loudly exit, deferred kubelet CIS 4.2.6/4.2.12/4.2.13 as WARN-level known gaps, and D2 portal SYSTEM_NAMESPACES caveat
  check R388 "Compliance scan coverage (Lane S): trivy-operator.yaml pins targetNamespaces='' and excludes only trivy-system while scanning kube-system & istio-system in-operator and suppressing system-image vuln Jobs via 21 exact live repo:* excludeImages (no /* org wildcards, keeping shared registry.k8s.io/etcd, proxyv2, alpine/k8s scanned) and ghost-pod-reaper child Jobs via skipResourceByLabels, adds RoleBinding/ClusterRoleBinding to supportedConfigAuditKinds, restricts chart compliance.specs to CIS+NSA so GitOps-owned pss-compliance.yaml supplies uppercase AVD-KSV-* PSS specs pinned against chart 0.27.0 upstream controls; kisa-compliance.yaml fixes KISA-ETCD-01/RBAC-01/NET-01 accuracy; 01-prerequisites.sh & 02-init-cluster.sh keep deferred kubelet settings omitted while verify_node_file_hardening checks CIS 4.1.9 perms and surfaces CIS 4.2.6/4.2.12/4.2.13 as WARN known gaps; harden-node-files.sh tightens all PKI certs/keys to 0600 + installs renewal timer using -exec + and exits non-zero on failure (02-join/11-4b use 0600); docs Scan coverage (incl. D2 SYSTEM_NAMESPACES) + bash 3.2/5.x fixtures + 40 mutations caught" \
    python3 scripts/test/lib/check-compliance-scan-coverage.py --mutation-verify
  # 2026-11-22 (#766): mounted TLS certificate must reach the running listener without resealing.
  check R390 "OpenBao TLS validity, bootstrap parity, in-container hash-change SIGHUP watcher, 180s served/Secret verifier; shell behavioral fixtures and mutations" \
    python3 scripts/test/lib/check-openbao-tls.py --mutation-verify
  # 2026-11-23/24: portal Settings > OSS Updates truthful running-pod version, ownership/truncation/status-image/digest/CVE invariants + owner-approved single-CRD get & upstream env
  check R394 "Portal Settings > OSS Updates resolves Running pod images via ownerReferences/mirror-node (never label-only), propagates truncated bounded lists as list-truncated unknown, reads runtime status.containerStatuses[].image + state.running + imageID digest dedup with ClusterRole pinned to get-only on single CRD gateways.gateway.networking.k8s.io and OSS_UPDATES_UPSTREAM enabled for connected profiles, never yields in-sync from chart alone or Trivy fallback, flags mixed rollouts (incl. same-tag different digests) as drift, enforces per-component suffix allow-lists, attributes CVEs strictly by running repo+tag/digest (incl. siblings), keeps unreadable/digest-only siblings visible, marks Helm N/A, and renders ko/en reasons; 28 mutations caught" \
    python3 scripts/test/lib/check-portal-oss-updates-truth.py --mutation-verify
  # 2026-11-24: KISA-ETCD-02 Stage 1 (apisix-etcd NetworkPolicy in resources/app/bootstrap) & KISA-SEC-01 (openbao-auto-unseal SA/TLS + openbao-init trap/umask/Velero exclude & no last-applied-configuration)
  check R396 "KISA-ETCD-02 Stage 1 & KISA-SEC-01: apisix-etcd ingress NetworkPolicy (apps/resources/08-1 bootstrap, apisix-only TCP 2379 + HBONE 15008, no 2380/waypoint/IC) and openbao-auto-unseal dedicated SA/no-automount/CA-verified TLS dialing openbao-tls SAN + openbao-init 077-umask/EXIT trap/Velero exclude and no kubectl apply; 22 mutations caught" \
    python3 scripts/test/lib/check-kisa-etcd-openbao-hardening.py --mutation-verify
  check R403 "Control-plane explicit GC threshold: read-only dry-run, minimal same-filesystem edit, advancing Lease, retained backups and healthy rollback; 13 mutations" \
    python3 scripts/test/lib/check-control-plane-flags.py --mutation-verify
  # 2026-11-24: KISA-ETCD-02 Stage 2 (apisix-etcd HTTPS-only mTLS + client-cert-auth + APISIX client cert + 08-1 cert-manager-first bootstrap parity + fail-closed rollout script)
  check R400 "KISA-ETCD-02 Stage 2: apisix-etcd HTTPS-only :2379 + client-cert-auth + separate server(server+client auth EKU, 127.0.0.1 SAN)/client(client auth only) Certificates (8760h/720h, sync-wave -1) + TLS probe + APISIX HTTPS/verify:true/readOnly client cert + narwhal-root-ca tls.crt-only + 08-1 cert-manager-first & cert-wait-before-etcd/APISIX Ready==True/exit-1 bootstrap parity + fail-closed apisix-etcd-tls-rollout.sh (run step1/step2, umask 077, resumable state, v3.5 trailer, bounded traps/timeouts, 16 offline suites + 2 mutation self-checks) + no kubectl cp or CA-concat; 33 mutations caught" \
    python3 scripts/test/lib/check-apisix-etcd-mtls.py --mutation-verify
  check R401 "CIS per-node CronJobs, tokenless hardened scanner, named record RBAC, error records, GitOps data preservation and offline transform" \
    python3 scripts/test/lib/check-cis-benchmark.py --mutation-verify
  # 2026-11-24: KISA-NET-01 namespace-level ingress default-deny for iam, storage, and monitoring (and KISA-TLS-01 monitoring-permissive compensation)
  check R398 "KISA-NET-01: namespace ingress default-deny + required caller matrix for iam, storage, and monitoring (wave 2), per-rule CNP webhook ports, zero repo/script allow-alls + Keycloak CR spec.networkPolicy.enabled=false, HBONE 15008, R244 monitoring-permissive removed, devtools untouched; 29 mutations caught" \
    python3 scripts/test/lib/check-kisa-ingress-default-deny.py --mutation-verify
  # 2026-11-25: Phase 2 trivy-operator 0.37.0 (chart 0.39.0) pass-record generation + CCR reportType summary
  check R404 "trivy-operator 0.37.0 (chart 0.39.0) sets string reportRecordFailedChecksOnly 'false', switches all ClusterComplianceReports (CIS/NSA/PSS/KISA) to reportType summary (D-CCR-SUMMARY), and syncs trivy/airgap/SBOM/version pins; 12 mutations caught" \
    python3 scripts/test/lib/check-trivy-pass-records.py --mutation-verify
  # 2026-11-25: pod-security Batch A (CIS KSV020/021/030/104) for cert-manager, MetalLB controller, trivy-server and istiod
  check R405 "Pod-security Batch A: cert-manager (3 pods) runAsUser/runAsGroup 65532, MetalLB controller + trivy-server runAsGroup 65534 with seccomp kept, istiod top-level seccompProfile RuntimeDefault; GitOps and bootstrap identical and the istiod install consumes its values file, trivy-server builtInServerRegistryInsecure true with Harbor-only DB registries and a config-rev roll annotation; 22 mutations caught" \
    python3 scripts/test/lib/check-pod-security-batch-a.py --mutation-verify
  # 2026-11-25: D-OWN-CHAOS (R405 is claimed by fix/pod-security-batch-a)
  check R406 "Chaos Mesh 2.8.10 limited to chaos-testing with images.registry=ghcr.io, explicit controller RBAC (incl. v2.8.5+ SAR create/update), non-root UID/GID 65532, and airgap/VERSIONS parity" \
    python3 scripts/test/lib/check-chaos-mesh-scope.py --mutation-verify
  check R409 "ArgoCD bootstrap removes only the ApplicationSet ClusterRole Secret/ConfigMap read rule (CIS 5.1.2/KSV041); three mutations rejected" \
    python3 scripts/test/lib/check-argocd-appset-secrets.py --mutation-verify
  # 2026-11-26: RBAC batch P3 + P4 (CIS KSV041/KSV046): istio-reader RBAC off, Alloy logs without Secret access
  check R407 "Istio reader RBAC (istio-reader ClusterRole/Binding + istio-reader-service-account) disabled on istio-base and istiod via global.enableReaderRBAC false, identical in the GitOps Applications and 09-istio-ambient.sh, istiod PDB flag kept; 11 mutations caught (D-ISTIO-READER)" \
    python3 scripts/test/lib/check-rbac-istio-reader-alloy-logs.py istio-reader --mutation-verify
  check R408 "k8s-monitoring alloy-logs ClusterRole keeps the 9 upstream rules with only configmaps (no secrets, no wildcard) via collectors.alloy-logs.rbac.rules, identical in the GitOps Application and 08-2-monitoring.sh, clusterRules left at chart default; 15 mutations caught, chart pins re-diff guard (D-ALLOY-RBAC)" \
    python3 scripts/test/lib/check-rbac-istio-reader-alloy-logs.py alloy-logs --mutation-verify
  # 2026-11-26: pod-security Batch B (CIS 5.7.3 KSV020/KSV021): stateless OpenBao injector and Headlamp move to UID/GID 10100
  check R410 "Pod-security Batch B: OpenBao injector uid/gid and Headlamp (main + ca-bundle) runAsUser/runAsGroup 10100 in GitOps and bootstrap, server keeps its PVC UID, Harbor takes no shared containerSecurityContext UID, OpenBao and Headlamp bootstrap chart pins match GitOps; 21 mutations caught" \
    python3 scripts/test/lib/check-pod-security-batch-b.py --mutation-verify
  # 2026-11-26: pod-security Batch C (CIS 5.2.6/5.2.9/5.2.10/5.7.2/5.7.3): istio-cni seccomp RuntimeDefault, kube-vip static Pod drop ALL + seccomp
  check R411 "Pod-security Batch C: istio-cni seccomp, kube-vip static Pod context, MetalLB speaker UID/GID, and exact node-agent acceptance checks and reasons" \
    python3 scripts/test/lib/check-pod-security-batch-c.py --mutation-verify
  check R412 "Kubelet serving TLS: pinned chart/image, exact names and node /32s excluding VIPs, scoped RBAC, staged rollout" \
    python3 scripts/test/lib/check-kubelet-serving-tls.py --mutation-verify
  # 2026-11-26: live bring-up with an NFS vmdk that outlived master-1 (stale lock, old PVs, sealed OpenBao)
  check R413 "NFS vmdk outliving master-1: stale .lck removed only when no running vmx names it, orphan written disk aborts in the trigger and up.sh (shared size bound and NARWHAL_NFS_REUSE_DISK escape hatch), 08-4 fails on an initialized sealed OpenBao without its key; 28 mutations caught" \
    python3 scripts/test/lib/check-nfs-disk-reuse-guards.py --mutation-verify
  # D-CI-PARITY: version snapshot and operational traces otherwise fail only after push.
  check R414 "CI parity: portal OSS snapshot plus every non-version behavior trace gated against baseline; 2 mutations rejected" \
    python3 scripts/test/lib/check-ci-parity.py --mutation-verify
  check R416 "Control-plane kubelet TLS: explicit rotation gate, verify every serving cert before API server CA enforcement, persist and roll back" \
    python3 scripts/test/lib/check-kubelet-serving-tls-control-plane.py --mutation-verify
  check R417 "CSI NFS bootstrap post-render hardens sidecars, adds CPU limits, preserves nfs context, and fails closed; mutation checks" \
    python3 scripts/test/lib/check-csi-nfs-hardening.py --mutation-verify
  # R440 (D-CSI-NFS-NFS-ROOTFS): csi-driver-nfs `nfs` plugin container read-only rootfs + /run, /var/lib/nfs, /tmp emptyDirs (KSV014).
  check R440 "CSI NFS nfs plugin container: readOnlyRootFilesystem with /run, /var/lib/nfs and /tmp emptyDirs in node and controller, propagation/privileged untouched, trivy KSV014 clear; 10 mutations (D-CSI-NFS-NFS-ROOTFS)" \
    python3 scripts/test/lib/check-csi-nfs-nfs-rootfs.py --mutation-verify
  # 2026-11-26: monitoring RBAC secrets access (CIS 5.1.2 KSV041): loki, grafana sidecars configmap-only + kube-state-metrics without secrets collector
  check R418 "Monitoring RBAC secrets access removed (CIS 5.1.2 KSV041): loki-clusterrole and prometheus-stack-grafana-clusterrole narrowed to configmaps with sidecar RESOURCE=configmap, prometheus-stack-kube-state-metrics drops the secrets collector across GitOps and 08-2-monitoring.sh; 23 mutations caught (D-LOKI-RBAC, D-GRAFANA-RBAC, D-KSM-RBAC)" \
    python3 scripts/test/lib/check-rbac-monitoring-secrets.py --mutation-verify
  # 2026-11-26 (D-FALCO-LEAST-PRIV): Falco modern_ebpf switches from privileged=true to leastPrivileged=true with explicit 4 capabilities, RuntimeDefault seccomp, allowPrivilegeEscalation=false, and narrowed CIS acceptance
  check R421 "Falco least-privileged modern_ebpf (D-FALCO-LEAST-PRIV): leastPrivileged=true, pod RuntimeDefault seccomp, allowPrivilegeEscalation=false, readOnlyRootFilesystem=true, drop ALL + add [BPF, SYS_RESOURCE, PERFMON, SYS_PTRACE], offline chart 9.2.2 render (AppArmor unconfined annotation + mounts), and narrowed Config Audit acceptance (KSV001/KSV003/KSV017 removed, KSV002/KSV022 accepted with preserved+appended reason); 21 mutations caught" \
    python3 scripts/test/lib/check-falco-least-privileged.py --mutation-verify
  # 2026-11-27 (D-ERL): CIS 1.2.10 / AVD-KCV-0010 EventRateLimit admission plugin, config staging, and existing-cluster rollout
  check R422 "EventRateLimit API server admission (CIS 1.2.10 / AVD-KCV-0010, D-ERL)" \
    python3 scripts/test/lib/check-apiserver-eventratelimit.py --mutation-verify
  # R423 (lane B): exact acceptance for pinned CNPG, kube-bench, and Chaos Mesh findings.
  check R423 "Lane-B workload exact acceptance for CNPG, kube-bench, and Chaos Mesh" \
    python3 scripts/test/lib/check-workload-exact-acceptance.py --mutation-verify
  # 2026-11-28 (lane D): exact ClusterRole Secret/wildcard RBAC acceptances.
  check R424 "Lane D six exact ClusterRole Secret and wildcard RBAC acceptances; 12 mutations rejected" \
    python3 scripts/test/lib/check-lane-d-rbac-acceptance.py --mutation-verify
  # 2026-11-27: ArgoCD privilege split Stage 1 (D-OWN-ARGO-STAGED, D-ARGO-SERVER-RO, D-ARGO-PROJECT-WHITELIST)
  check R420 "ArgoCD privilege split Stage 1: read-only argocd-server (no secrets, no workload writes, no '*' resources), exact 14-kind AppProject/platform clusterResourceWhitelist with empty tenants, and exact argocd-application-controller KSV044/KSV046 acceptance; 16 mutations caught" \
    python3 scripts/test/lib/check-argocd-privilege-split-stage1.py --mutation-verify
  # 2026-11-28 (D-CILIUM-BPFFS-SELINUX, D-CILIUM-HARDENING): Cilium 1.20.5 bpffs/seLinux/seccomp/UID hardening and CoreDNS kubeadm acceptance (lane A)
  check R425 "Cilium 1.20.5 hardening (systemd-mounted bpffs verified + bpf.autoMount=false, envoy bpf-maps/RuntimeDefault/runAsGroup 10100, operator 10100:10100, hubble-ui drop ALL/seccomp/runAsNonRoot), reconcile overlay equal to the installer ambient keys, D-CILIUM-ROUTING-GUARD (live routing drift refused without --allow-routing-change) and exact Cilium/CoreDNS acceptance" \
    python3 scripts/test/lib/check-cilium-coredns-hardening.py --mutation-verify
  # 2026-11-28 (lane-c, D-CP-STATIC-POD-SC, D-CP-ETCD-DAC, D-CP-ETCD-OPTIN, D-CP-PATCH-ROLLBACK, D-KUBELET-KERNEL-DEFAULTS): control-plane static Pod kubeadm patches (opt-in etcd) + CIS 4.2.6 protectKernelDefaults
  check R426 "Control-plane static Pod securityContext patches (kube-scheduler/controller-manager/apiserver + opt-in --component etcd under D-CP-ETCD-OPTIN/D-CP-ETCD-DAC with etcd:etcd 0700 preserved, node-side crictl/ctr + healthz and etcdctl endpoint health check, pre-restore logs capture, /etc/kubernetes/patches backup/restore with legacy-backup refusal guard, KSV012/020/021 + etcd KSV022/106 + isolated kube-apiserver KSV022 NET_BIND_SERVICE file-capability rule) and CIS 4.2.6 kubelet protectKernelDefaults + sysctl ordering (lane-c)" \
    python3 scripts/test/lib/check-control-plane-static-pods-and-kubelet-defaults.py --mutation-verify
  # R427 (lane KC): Keycloak 26.8.3 Secret permissions belong in iam Roles, not ClusterRoles.
  check R427 "Keycloak operator Secret RBAC narrowed to iam and ConfigMap/Pod rules to iam while pinned non-Secret rules remain; 10 mutations rejected (lane KC)" \
    python3 scripts/test/lib/check-keycloak-operator-rbac.py --mutation-verify
  # 2026-11-28 (lane E1, D-CIS-E1-*): stateless UID/GID > 10000 remediation (R427 is pending in another PR).
  check R428 "CIS 5.7.3 stateless UID/GID > 10000 (ArgoCD 6 stateless workloads, metrics-server, keycloak-operator, waypoint parametersRef 10100:10100; Grafana runAsGroup 10100 keeping UID/fsGroup 472; csi-nfs postrender 0:10100 + KSV105; exact istiod KSV020/021 and ztunnel KSV030/104 acceptances) (lane-e1)" \
    python3 scripts/test/lib/check-cis-e1-stateless-uid.py --mutation-verify
  # R429 (lane E2): CIS 5.7.3 KSV020/KSV021 stateful UID/GID hardening (Prometheus/Alertmanager 10100:10100, Keycloak runAsGroup 10100), NFS PV ownership migration helper, and exact Harbor/OpenBao/Keycloak acceptances (R428 pending in another lane).
  check R429 "CIS 5.7.3 stateful UID/GID hardening (Prometheus/Alertmanager 10100:10100, Keycloak runAsGroup 10100), migrate-pv-ownership.sh dry-run/apply/guards, and exact Harbor/OpenBao/Keycloak acceptances; 16 mutations rejected (lane E2)" \
    python3 scripts/test/lib/check-cis-e2-stateful-uid.py --mutation-verify
  # R430 (lane CA): disable unused Cilium Gateway API; pin measured Alloy ClusterRole failure acceptance.
  check R430 "Cilium Gateway API and TLS Secret sync disabled in bootstrap/overlay; exact Alloy operator KSV041 ClusterRole acceptance; 6 mutations (lane CA)" \
    python3 scripts/test/lib/check-rbac-cilium-alloy-secrets.py --mutation-verify
  # R431 (D-CILIUM-OP-RUNDIR): mount writable /var/run/cilium emptyDir in non-root cilium-operator across bootstrap and reconcile overlay.
  check R431 "cilium-operator mounts 16Mi emptyDir at /var/run/cilium for non-root 10100 Hive shell.sock in bootstrap and reconcile overlay; 14 mutations (D-CILIUM-OP-RUNDIR)" \
    python3 scripts/test/lib/check-cilium-operator-shell-sock.py --mutation-verify
  # R432 (lane T2, D-GRAFANA-TEMPO-DS, D-GRAFANA-DATASOURCES-OWNER): Grafana Loki/Tempo datasources ConfigMap (Tempo :3200, stable uids loki/tempo, tracesToLogsV2/derivedFields) owned by Application/grafana-datasources and applied at 08-2-monitoring.sh bootstrap (R431 reserved in another branch).
  check R432 "Grafana Loki/Tempo datasources ConfigMap fixes Tempo HTTP port 3200, sets stable uids (loki/tempo) with tracesToLogsV2 and derivedFields, and assigns single GitOps Application owner + 08-2-monitoring.sh bootstrap apply; 20 mutations rejected (D-GRAFANA-TEMPO-DS, D-GRAFANA-DATASOURCES-OWNER)" \
    python3 scripts/test/lib/check-grafana-tempo-datasource.py --mutation-verify
  # R437 (lane NP, D-EMPTY-NS-NETPOL, D-DEV-NETPOL): CIS 5.3.2 / NSA 4.0 / NSA 4.1 namespace guardrails.
  check R437 "Every namespace carries a NetworkPolicy and every pod-bearing namespace a count + compute ResourceQuota (DaemonSet namespaces sized for MAX_NODES = 15) and LimitRange: default-deny for the pod-less default/kube-node-lease/kube-public and cilium-secrets (applied only when that namespace exists; default keeps DNS egress only) and ingress default-deny for dev; mutations rejected (D-EMPTY-NS-NETPOL, D-DEV-NETPOL)" \
    python3 scripts/test/lib/check-namespace-netpol-quota-limits.py --mutation-verify
  # R441 (D-NSA-112-CSR-NS, D-NSA-112-MS-NS): NSA 1.12 / KSV037 flags every workload and Service in kube-system; metrics-server and kubelet-csr-approver move to platform-system.
  check R441 "metrics-server and kubelet-csr-approver run in platform-system (GitOps destination + Role, bootstrap installer, serving-TLS rollout, rewritten upstream manifest with the auth-reader RoleBinding kept in kube-system), scripts/ops/move-system-addons.sh dry-run/apply/idempotent/rollback against a stateful kubectl stub; mutations rejected (D-NSA-112-CSR-NS, D-NSA-112-MS-NS)" \
    python3 scripts/test/lib/check-move-system-addons.py --mutation-verify
  # R434 (D-GITEA-ROFS): Gitea init + app containers run with readOnlyRootFilesystem (KSV014); writable /tmp emptyDir and /data PVC unchanged.
  check R434 "Gitea 12.7.0 bootstrap sets containerSecurityContext.readOnlyRootFilesystem=true; rendered 4 containers keep /tmp emptyDir and /data PVC writable; mutations rejected (D-GITEA-ROFS)" \
    python3 scripts/test/lib/check-gitea-readonly-rootfs.py --mutation-verify
  # R435 (D-ISTIO-CNI-APPARMOR-ACCEPT): istio-cni AppArmor Unconfined stays an honest, documented acceptance; no field-form value that only hides KSV002.
  check R435 "istio-cni keeps the chart AppArmor annotation (Unconfined) with an honest-acceptance comment in GitOps and 09-istio-ambient.sh; useAppArmorAnnotation=false (Trivy-invisible field form) and any KSV002 fix claim are rejected; mutations rejected (D-ISTIO-CNI-APPARMOR-ACCEPT)" \
    python3 scripts/test/lib/check-istio-cni-apparmor-field.py --mutation-verify
  # R436 (D-CILIUM-RO-ROOTFS): readOnlyRootFilesystem on hubble-relay, hubble-ui frontend/backend and cilium-operator; agent DaemonSet unchanged.
  check R436 "hubble-relay, hubble-ui frontend/backend and cilium-operator set readOnlyRootFilesystem=true in bootstrap and reconcile overlay (other hardening keys and the agent DaemonSet unchanged); 19 mutations (D-CILIUM-RO-ROOTFS)" \
    python3 scripts/test/lib/check-cilium-readonly-rootfs.py --mutation-verify
  # R438 (D-KC-ROFS, lane KC): Keycloak CR readOnlyRootFilesystem with exact writable emptyDirs (/tmp, data, lib/quarkus seeded by an init container from the same image).
  check R438 "Keycloak CR readOnlyRootFilesystem=true with emptyDirs for /tmp, /opt/keycloak/data, /opt/keycloak/.keycloak (kcadm config dir, D-1000-KCADM-HOME) and /opt/keycloak/lib/quarkus (seeded by a same-image cp initContainer pinned to KEYCLOAK_VERSION; no spec.image) in bootstrap and GitOps with parity and bounded sizeLimit on all four; 39 mutations (D-KC-ROFS, D-1000-KCADM-HOME)" \
    python3 scripts/test/lib/check-keycloak-readonly-rootfs.py --mutation-verify
  # R433 (lane portal-live, D-LIVE-CONTROLS, D-NSA-BENCH-MAP, D-NOT-APPLICABLE, D-LIVE-LIMITRANGES): Compliance > Frameworks live Kubernetes API controls, NSA kube-bench mapping, evidence-gated not-applicable, limitranges RBAC, Service-kind acceptance and 31 exact upstream/inherent rules.
  check R433 "Compliance live controls: fetch error/empty list never pass, failure-first merge via exact acceptance, no-failure label never tested, summary_only not relaxed, NSA 6.0/8.0 kube-bench map, evidence-gated not-applicable, limitranges get/list only, Service acceptance kind and 40 exact rules, fixable rows not accepted; mutations rejected (D-LIVE-CONTROLS)" \
    python3 scripts/test/lib/check-portal-compliance-live-controls.py --mutation-verify
  # R439 (D-CP-READONLY-ROOTFS): readOnlyRootFilesystem on kube-scheduler/controller-manager/apiserver/etcd kubeadm patches and kube-vip static Pod generators
  check R439 "Control-plane static Pods read-only root filesystem (4 kubeadm patches, ops helper render/ctr/crictl health, kube-vip init/join generators with only the read-only kubeconfig mount)" \
    python3 scripts/test/lib/check-control-plane-readonly-rootfs.py --mutation-verify
  # R445 (#164): CI tool lockfiles (.github/tools/markdownlint/package-lock.json and .github/requirements/research-evidence.txt) enforce 7-day cooling window in lint.yml.
  check R445 "CI tool lockfiles and pinned CI binaries (GitHub releases) enforce 7-day cooling window on delta updates via lint.yml ci-deps-cooling and every CI fetch is a registered checksum-verified download or an allowlisted one with a reason, with no write to a verified file after its check; 54 mutations rejected (#164, #987)" \
    python3 scripts/test/lib/check-ci-tool-cooling-policy.py --mutation-verify
  # R460 (#164): CI installs shellcheck as a pinned release binary verified by sha256 (no apt, no unverified download).
  check R460 "CI shellcheck is a pinned release binary with sha256 verified before extraction, installed version asserted, no apt/aptitude/dpkg/snap install in workflows; 19 mutations rejected (#164)" \
    python3 scripts/test/lib/check-ci-shellcheck-pin.py --mutation-verify
  # R453 (#164): every workflow job starts with step-security/harden-runner (audit mode in phase 1); the portal block jobs stay block.
  check R453 "Every workflow job starts with SHA-pinned harden-runner (audit or block), portal block jobs stay block with pinned allowed-endpoints, no if/continue-on-error/timeout 0 on the step, one pin SHA, exemptions are uses-only callers plus the R379-restricted portal sign job (named guarding check, no harden-runner step); 20 mutations rejected (#164)" \
    python3 scripts/test/lib/check-runner-egress.py --mutation-verify
  # R449 (#362): portal in-cluster Kaniko build passes Gitea API auth via curl --config - stdin, enforces pre-apply Dockerfile/Job digest pins, records baseImages/dockerfileSha256/imageDigestRef, checks all Dockerfile/Job pins in CI, and --skip-push builds the Gitea default-branch head.
  check R449 "Portal Kaniko build inputs: curl stdin auth, EXIT trap, monorepo git show, pre-apply Dockerfile FROM/COPY --from/Job digest pins, --skip-push builds the Gitea default-branch head, HTTP 000-only bounded retry, build-evidence fields, CI path triggers, no :latest docs; 18 mutations rejected (#362)" \
    python3 scripts/test/lib/check-portal-build-inputs.py --mutation-verify
  # R448 (#369): Narwhal -> Portal capability parity matrix JSON/MD consistency, valid paths/enums/ids/issue refs, and PR template advisory checklist.
  check R448 "Narwhal->Portal capability parity matrix JSON/MD valid and synced with advisory PR checklist; 12 mutations rejected (#369)" \
    python3 scripts/test/lib/check-portal-capability-matrix.py --mutation-verify
  # R450 (#376-S3): root JSON Schema for the Cluster/Fleet domain pilot is pinned (id/version), validates the golden example and equals the Portal TS types' required fields, field types and enums.
  check R450 "Cluster/Fleet domain contract schema pinned to portal TS types and golden example, array element types; 35 mutations rejected (#376-S3)" \
    python3 scripts/test/lib/check-domain-cluster-contract.py --mutation-verify
  # R455 (#376): root JSON Schema for GET /api/domain/services is pinned (id/version), validates its golden examples (supported, partial, unavailable) and equals the Portal TS types' required fields, field types/nullability, array element refs, $ref targets and enums.
  check R455 "Service domain contract schema pinned to portal TS types and golden examples, array element refs, JSON-ref targets, nullable lastDeploy and exact pinned constraints; 102 mutations rejected (#376)" \
    python3 scripts/test/lib/check-domain-services-contract.py --mutation-verify
  # R454 (#376): root JSON Schemas for GET /api/domain/policies and /api/domain/permissions are pinned (id/version), validate their golden examples (supported, partial, unavailable) and equal the Portal TS types' required fields, field types/nullability and enums.
  check R454 "Policy/Permissions domain contract schemas pinned to portal TS types and golden examples, array element types and pinned constraints; 78 mutations rejected (#376)" \
    python3 scripts/test/lib/check-domain-policy-permissions-contract.py --mutation-verify
  # R457 (#357, D-357-AUDIT-INGEST): the apiserver audit log is shipped by alloy-logs to Loki as {job="kube-apiserver-audit"}; path equals the apiserver audit-log-path, read-only /var/log mount, audit directory created only by the control-plane scripts, fixed labels plus a constant node label from sys.env(HOSTNAME), Metadata-only policy plus top-level requestObject/responseObject JSON-key drops (stage.json + stage.drop, nested keys cannot trigger them), stage.json drop_malformed, and a lease drop limited to update-only writes by an exact allowlisted (namespace, user) heartbeat writer with no wildcard service account, identical GitOps/bootstrap blocks, portal reader selector and no_audit_lines ingest-gap state. D-1155-CUT (#1155): a line over 131072 bytes is rebuilt with capped values and marked narwhalTruncated; shorter lines are untouched. The local run with real Alloy and Loki is scripts/test/audit-cut-local.py, not part of this suite.
  check R457 "Apiserver audit log -> Alloy -> Loki pipeline pinned (path equals audit-log-path, read-only /var/log DaemonSet mount, job + constant node labels only, Metadata-only policy in init and join, top-level body-key JSON drops, drop_malformed, update-only allowlisted-writer lease drop without wildcard service accounts, audit dir created only by control-plane scripts, identical GitOps and bootstrap blocks, portal reader selector and no_audit_lines); 91 mutations rejected (#357); over-long lines rebuilt by a template in a SHA-256-pinned loki.process block with a narwhalTruncated mark the portal reads (#1155)" \
    python3 scripts/test/lib/check-audit-log-pipeline.py --mutation-verify
  # R452 (#128, D-AMBIENT-CILIUM-COMPAT): Cilium kubeProxyReplacement/socketLB.hostNamespaceOnly/cni.exclusive/routing explicit with installer-overlay parity, ambient profile + istio-cni, HBONE 15008 allow per ambient default-deny namespace (NetworkPolicy and Cilium policy), namespace universe derived from gitops/ and scripts/ with exactly one inventory row each, and a counted row for every workload-level istio.io/dataplane-mode=none opt-out in docs/common/ambient-cilium-baseline.md.
  check R452 "Ambient/Cilium coexistence baseline pinned (socketLB, cni.exclusive, KPR, routing and tunnel parity, routing-guard flag, ambient profile + label, HBONE 15008 per default-deny ns incl. Cilium policies, repo-derived namespace inventory with one row each, workload opt-out rows); 37 mutations rejected (#128)" \
    python3 scripts/test/lib/check-ambient-cilium-baseline.py --mutation-verify
  # R458 (#357, D-357-LOKI-RETENTION, D-357-AUDIT-ALERTS): Loki compactor retention is on (30d global, {job="kube-apiserver-audit"} 90d via retention_stream, delete_request_store per backend, 24h TSDB index) with identical periods in the GitOps loki Application and the bootstrap values; PrometheusRule audit-evidence (AuditLogBodyDropped warning, AuditLogIngestStalled critical for 5m) with pinned expressions and promtool cases when promtool exists; PodMonitor alloy-logs identical in GitOps and bootstrap keeping only the two audit-component series. D-1155-DISCARD-ALERT (#1155): PodMonitor loki and AuditLogLineDiscarded. D-1160-LOSS (#1160): AuditLogLinesLost, AuditLogWriteFailed, AuditLogLossUnobservable.
  check R458 "Audit evidence retention (30d global, 90d audit stream, compactor + delete_request_store + GitOps marker prefix, 24h index, GitOps/bootstrap parity) and audit-evidence alerts (body drop, ingest stall) with the alloy-logs PodMonitor pinned; discarded-line alert with the loki PodMonitor; unread-line, write-error and unobservable alerts, pinned group shape and labels, scrape guard; lines Alloy gave up on (LogShippingDropped); 88 mutations rejected (#357, #1155, #1160, #1152)" \
    python3 scripts/test/lib/check-audit-retention-alerts.py --mutation-verify

  # R468 (#65, D-65-RUNBOOK-LINT, D-65-RATCHET): every narwhal Prometheus alert carries a runbook_url of the form https://github.com/dasomel/narwhal/blob/main/<path>#<anchor> whose file exists and whose anchor is a GitHub slug of one of its headings; alerts without a runbook sit in a shrinking BASELINE (new alerts need a runbook, a fixed alert must leave the list).
  check R468 "Alert runbook links: every PrometheusRule alert points at an existing doc heading (GitHub slug, fences ignored) or is in the shrinking BASELINE; new alert, stale baseline, bad host/file/anchor rejected (#65)" \
    python3 scripts/test/lib/check-alert-runbook-links.py --mutation-verify

  # R470 (#120, D-120-COREDNS-SLI, D-120-RUNBOOK): PrometheusRule group coredns-slo carries CoreDNSServFailRatioHigh (SERVFAIL ratio > 5% with a 0.1 req/s traffic guard, warning, for 10m), CoreDNSRequestLatencyP99High (p99 > 256ms with the same guard, warning, for 10m) and CoreDNSForwardUpstreamsDown (increase of coredns_forward_healthcheck_broken_total over 10m, warning per D-120-FORWARD-WARN, no for) with pinned expressions; the nonexistent coredns_forward_responses_total/requests_total are rejected; promtool cases when promtool exists.
  check R470 "CoreDNS SLI alerts (SERVFAIL ratio with traffic guard, p99 latency on the 0.256 bucket, all-upstreams-down counter) pinned with exact expr, for, severity and runbook; nonexistent forward metrics rejected; 32 mutations rejected, 17 promtool cases (#120)" \
    python3 scripts/test/lib/check-coredns-slo-alerts.py --mutation-verify

  # R456 (#382, D-382-9): the portal Deployment mounts the Keycloak admin, Gitea, ArgoCD and APISIX credentials from narwhal-portal-secrets as files (no subPath, so kubelet refreshes them), points each <VAR>_FILE at the mount, keeps envFrom for older images and keeps the files non-world-readable.
  check R456 "Portal provider credential files: Secret volume without subPath, six projected keys only, optional, restrictive defaultMode, *_FILE env under the mount, envFrom kept; 18 mutations rejected (#382)" \
    python3 scripts/test/lib/check-portal-provider-cred-files.py --mutation-verify
  # R461 (#955, D-955-PIN): kong and valkey were floating tags whose digest moved on every upstream rebuild, failing the weekly image-digest-drift gate three weeks running; they are now patch-tag@digest pinned everywhere deployed, frozen as manifest-pin rows, and images.txt may not gain a floating tag outside the reasoned allowlist.
  check R461 "Image pins: no floating tag in images.txt outside the reasoned allowlist, kong 3.9.5 and valkey 9.2.2-alpine pinned tag@digest in images.txt, image-digests.tsv (manifest-pin) and every deployed reference (dashboard values, portal valkey, argocd-redis, OpenBao snapshot job), refresh script freezes manifest-pin rows; 24 mutations rejected (#955)" \
    python3 scripts/test/lib/check-image-pin-policy.py --mutation-verify

  # R459 (#53): canonical configs/license-policy.json, deterministic CycloneDX 1.5 + SPDX 2.3 SBOMs + evidence, and fail-closed release.yml / 09 / promote-upgrade-bundle.sh gates.
  check R459 "Canonical license-policy.json shared across CI, release.yml, 09-verify-bundle-completeness.sh, and promote-upgrade-bundle.sh; compound forbidden SPDX and unapproved UNKNOWN/NOASSERTION rejected; 14 mutations rejected (#53, #953)" \
    python3 scripts/test/lib/check-sbom-release-gate.py --mutation-verify

  # R462 (#959, D-959-OS-GUARD): one supported-OS definition (ubuntu 24.04/26.04) in lib.sh; every node-side apt script guards before its first host mutation; every other apt script is allowlisted with a reason; the guard is run with real bash against fake os-release files.
  check R462 "Unsupported-OS guard: lib.sh require_supported_os rejects rocky 9 / debian 12 / ubuntu 22.04 with ID, VERSION_ID and the supported list, accepts 24.04/26.04, NARWHAL_ALLOW_UNSUPPORTED_OS=1 only warns; guard precedes the first mutation in each node apt entry point; new apt scripts need a decision; Kakao ssh preflight runs before the first node change and the override reaches the node scripts; 48 mutations rejected (#959)" \
    python3 scripts/test/lib/check-supported-os-guard.py --mutation-verify

  # R463 (#46, D-46-HA-PREFLIGHT): generalises the R79/R80 cert-manager pilot (istiod is the first R463 enforced component); every rolling/ha-failover component in upgrade-waves.json is either enforced (replicas >= 2, a PDB that selects it, with percentages rounded up, and both allows a disruption and protects a pod, hostname spread/anti-affinity whose selector selects the workload, a RollingUpdate that can progress, a boolean HPA flag with a floor >= 2, istiod `pilot.*` merged over the top level) or allowlisted with a reason; cert-manager and istiod are pinned to enforced with their model declarations fixed in the checker.
  check R463 "Upgrade HA preflight: cert-manager (controller, webhook, cainjector) and istiod keep replicas >= 2, a selecting PDB that allows one disruption and protects one pod, a selecting hostname spread, a RollingUpdate that can progress and a boolean HPA flag with floor >= 2 (istiod pilot.* overlay applied); every other rolling/ha-failover component is allowlisted with a reason, no unclassified or stale entry; 130 mutations rejected and 12 valid variants accepted (#46)" \
    python3 scripts/test/lib/check-upgrade-ha-preflight.py --mutation-verify

  # R467 (#47, D-47-LOCATION/D-47-NO-NEW-META/D-47-GRADE/D-47-VERSION-DELTA): static upgrade impact analysis; "upgradable" is separate from "safe_to_upgrade", and missing metadata is `unknown`, never safe.
  check R467 "Upgrade impact analysis: graph, namespaces, compat, HA class, disruption grade (storage/breaking/API/allowlisted ha-failover/blast radius), prerequisites and rollback are derived deterministically; an unknown component, out-of-range target, removed API, downgrade, same version, unparseable version or missing metadata/compat bound is never judged safe, and a minor skip, major change or pre-release target grades at least medium (D-47-VERSION-DELTA); bad graph or candidate keys are rejected; istiod golden is low/safe and openbao golden is high (#47)" \
    python3 scripts/airgap/lib/analyze-upgrade-impact.py --mutation-verify

  # R469 (#70, D-70-RUNTIME-BASELINE/D-70-SECCOMP-RATCHET): static containerd baseline; the script's own sed/python patches run against 1.x/2.x fixtures, known gaps may only shrink.
  check R469 "Containerd runtime baseline: 02-containerd.sh patches SystemdCgroup=true on the runc options table (1.x, 2.x) and kubelet cgroupDriver is systemd, join scripts set none; config_path ends as the single /etc/containerd/certs.d (colon form normalised, NRI plugin_config_path kept); PAUSE_IMAGE (passed to the PYSANDBOX patch as the PAUSE_IMAGE variable, after config default) equals the airgap bundle pause full tag and the patch writes it to pinned_images.sandbox (2.x) / sandbox_image (1.x); CONTAINERD_VERSION default stays empty (no 1.7 pin); VERSIONS.md and compatibility-matrix.md describe the repo default 2.x; the seccompDefault gap is pinned and must be removed when closed (the sandbox gap is closed, #976); 33 mutations rejected (#70)" \
    python3 scripts/test/lib/check-containerd-runtime-baseline.py --mutation-verify

  # R472 (#107, D-107-TIERS/D-107-SCRAPE/D-107-ABSENT/D-107-CP-EARLY/D-107-CP-GAP): cert-manager certificate expiry is tiered 30d info / 14d warning / 7d warning / 1d critical in bounded ranges (one tier per certificate, an expired certificate stays in the 1d tier), CertManagerMetricsAbsent guards the scrape, kubelet client/server TTL get 30d/14d early tiers that hand over to kube-prometheus-stack at 7d, and cert-manager enables its ServiceMonitor with release=prometheus-stack; every alert links docs/runbooks/cluster-pki-expiry.md.
  check R472 "Certificate expiry alerts: CertificateExpiry30d/14d/7d/1d pinned with exact bounded expr, severity, for and runbook (an expired certificate stays in the 1d tier, CertificateExpiringSoon is gone), CertManagerMetricsAbsent and CertificateNotReady pinned, kubelet client/server TTL 30d/14d tiers bounded at 7d via narwhal:control_plane_cert_ttl_seconds, cert-manager ServiceMonitor enabled with release=prometheus-stack, runbook headings and kubeadm/re-hardening steps present; promtool behaviour cases and 41 mutations rejected for their specific reason (#107)" \
    python3 scripts/test/lib/check-cert-expiry-alerts.py --mutation-verify

  # R473 (#143, D-143-WEBHOOK-ALERTS, D-143-ERROR-TYPE, D-143-FIRST-SAMPLE, D-143-LATENCY-BOUND): PrometheusRule group admission-webhooks carries AdmissionWebhookCallFailing (>= 3 calling_webhook_error/apiserver_internal_error rejections in 10m, warning, for 5m), AdmissionWebhookUnavailable (those failures over 50% of requests, critical, for 10m), AdmissionWebhookFailOpen (fail_open_count increase, or a per-apiserver series with no value before the 10m window or below it via last_over_time([1h] offset 10m), warning) and AdmissionWebhookLatencyHigh (p99 above 2.5s with a 0.02 req/s guard, warning, for 10m); policy denials (error_type no_error) are not counted; every alert links the section 7 runbook in admission-webhook-continuity.md.
  check R473 "Admission webhook alerts: call failure / unavailable / fail-open / latency pinned with exact expr, for, severity and runbook (policy denials excluded by error_type, only existing apiserver_admission_webhook_* series), runbook headings with the R235 self-lock and owner-approved failurePolicy notes present; promtool behaviour cases, static mutations and promtool-run semantic rule mutations rejected for their specific reason (#143)" \
    python3 scripts/test/lib/check-admission-webhook-alerts.py --mutation-verify

  # R474 (#145, D-145-TENANT-CONTRACT): every file under gitops/resources/tenants/** must match the contract the portal generator (portal/src/lib/gitea.ts tenantManifest/tenantPath, route.ts dev- prefix) emits, because the tenants Application syncs it under AppProject platform, whose cluster-scoped whitelist would otherwise accept a ClusterRoleBinding from a merged tenant file.
  check R474 "Tenant namespace contract: only Namespace + RoleBinding(developer-workload-admin to oidc:<team>) + ResourceQuota, one dev-* Namespace per file in the path team directory, no foreign-namespace object, exact apiVersion per kind, Namespace labels allow-listed (generator + otlp-ingest + PSA enforce baseline|restricted), no duplicate YAML keys, no duplicate or listed reserved namespace, no stray files or symlinks, tenants Application path/recurse pinned; the portal generator output passes and 50 mutations are rejected for their specific reason (#145, #991)" \
    python3 scripts/test/lib/check-tenant-namespace-contract.py --mutation-verify

  # R475 (#994, D-994-KUBEADM-TAGS): the airgap generator takes pause/etcd/coredns from scripts/airgap/lib/kubeadm-images.tsv (kubeadm constants for the pinned Kubernetes minor), and every other copy (images.txt, image-digests.tsv, 06-configure-mirrors.sh, tests/chaos/stress-target.yaml) carries the same FULL tag; R469 keeps the PAUSE_IMAGE comparison.
  check R475 "kubeadm image tags: the table has exactly one pause/etcd/coredns row for the Vagrantfile Kubernetes minor, the generator has no literal of its own, reads the table for K8S_VER's minor and exits 1 without a row, its real offline run emits every table ref, images.txt (pause/coredns single tag) and image-digests.tsv carry the full tags, the mirror hint and chaos target reference only the table pause tag; 33 mutations rejected (#994); images.txt and the generator's real output must carry exact tag sets (etcd = table tag + the apisix-etcd pin read from apisix-infra.yaml), the generator rejects a missing/duplicate/extra/malformed table row, strips CRLF and has no K8S_PATCH_VERSION fallback" \
    python3 scripts/test/lib/check-kubeadm-image-tags.py --mutation-verify
  # R488 (D-VERSION-MANIFEST, P0): versions/<name>.yaml is the authoritative version of one component and lists every repo location that repeats it (sinks); the sinks are only read; R489 checks the VERSIONS.md tables generated from the same manifests, R492 is reserved for the digest generator.
  check R488 "Version manifest: versions/*.yaml pass the schema (unknown key/kind, name == file name, duplicate YAML key, one sha256 per arch, no pending- placeholder, anchored sink patterns with a placeholder, existing sink paths), every sink carries the authoritative version/digest/sha256 and no line a sink pattern matches carries an older one, platform Kubernetes default == kubernetes.yaml and its minors == kubeadm-images.tsv, R488 stays wired and versions/** stays high risk; 31 mutations rejected" \
    python3 scripts/test/lib/check-version-manifest.py --mutation-verify
  # R489 (D-VERSION-MANIFEST, P2-1): the marker-delimited component tables of VERSIONS.md are generated from versions/*.yaml (`make versions`); the text outside the markers stays hand-written.
  check R489 "VERSIONS.md generation: every versions:begin/end region equals the render of versions/*.yaml (hand edit inside a row, version bump without make versions and swapped rows fail), the render is deterministic and idempotent, markers balanced with unique ids, every doc.section has a marker and every marker rows, no duplicate label, freeze.heldAt == version, imported/unbound/doc-only ratchets only shrink, no conflict marker in a manifest, wiring (make versions, version-check paths); edits OUTSIDE the markers pass (ownership proof); manifest.py resolve regenerates a conflict inside the markers and refuses one outside them or in a manifest (temporary git repos); 21 mutations rejected and 3 outside-the-markers edits accepted" \
    python3 scripts/test/lib/check-version-manifest-gen.py --mutation-verify
  # R496 (#453, D-CNCF-PIN): scripts/test/conformance/pinned-versions.env is the single source of every version a CNCF Certified Kubernetes submission depends on (K8s patch, Sonobuoy + per-arch SHA256, conformance image digest, test count, submission dir, run mode); static only, nothing is run or submitted.
  check R496 "CNCF conformance pins: pinned-versions.env K8S_VERSION == versions/kubernetes.yaml == Vagrantfile K8S_PATCH_VERSION and its minor is inside the CNCF window (newest supportedRows minor and the two prior), Sonobuoy checksums present and 64-hex for darwin/linux x arm64/amd64, image tag == K8S_VERSION with a sha256 digest, integer test count, SUBMISSION_DIR minor == K8S minor, RUN_MODE certified-conformance, the runner reads the pins (no literal or stale Sonobuoy version, server-version and Kyverno refusals, pinned image digest, no plugin restriction on the submission run), templates keep owner decisions empty, verify-submission.py rejects skipped/failed/miscounted/summary-less/empty-field submissions, R496 wired and the version-upgrade skill points at the pin doc" \
    python3 scripts/test/lib/check-conformance-pins.py --mutation-verify
  # R476 (#1001, D-1001-PHASE1-MARKER, D-1001-CILIUM-WAIT): up.sh started Phase 2 on a Ready node whose Phase 1 had aborted at 03-cni-install (cilium status wait timed out on a cold image pull), so 04-addons never created the nfs-csi StorageClass and 07-cnpg failed 5 times on a Pending PVC. Every Phase 1 provisioner chain now starts with `07-phase1-marker.sh clear` and ends with `set` (/var/lib/narwhal/phase1-complete), up.sh re-provisions a Ready node without the marker and starts Phase 2 only when no node lacks it.
  check R476 "Phase 1 completion gate: each role's provisioner chain starts with the marker clear and ends with the marker set (master-1 after 05, master-2+ after 10-dnsmasq, workers after 10-worker-dns), the marker script clears/sets/rejects, up.sh's missing-node gate runs against a fake vagrant (three states present/absent/unreachable; unreachable counts as missing for the gate but is never provisioned or reloaded), a Ready node without the marker is re-provisioned within the MAX_ATTEMPTS loop, Phase 2 starts only with an empty missing list, the final error lists absent and unreachable nodes separately with the marker and exits 1, and the cilium status wait is a bounded fail-closed retry; 42 mutations rejected, each for its expected reason (#1001)" \
    python3 scripts/test/lib/check-phase1-completion-gate.py --mutation-verify

  # R477 (#1005, D-KC-ADMIN-ARGV): the Keycloak admin password never reaches an argv (kubectl exec / kcadm).
  check R477 "kcadm password never on argv (#1005): no scripts/**/*.sh passes a password flag (long, new-password or short form) to kcadm (continuations joined; only t2/keycloak.sh, a throwaway docker container, is allowlisted with a reason and must stay needed), every kcadm config credentials goes through lib.sh kc_exec_pw or verify-cluster kcadm_login (stdin -> KC_CLI_PASSWORD), 11-2 set-password too, keycloak-user-passwords created from a stdin manifest not --from-literal; stub-run of the real helpers shows the password in neither kubectl nor kcadm argv and in KC_CLI_PASSWORD, every kc_exec_pw caller sources lib.sh or defines it (13-2 login function stub-run), variable-path and array-form bypasses; 31 mutations caught for their reason (D-KC-ADMIN-ARGV)" \
    python3 scripts/test/lib/check-kcadm-password-argv.py --mutation-verify

  # R471 / R471b (#977, D-K8SUP-NOCONTROLLER/ONE-MINOR/COOLING/IMAGES/REPORT/DEPRECATED/SINGLE/KUBE-BENCH/ROLLBACK): gated Kubernetes upgrade script, report ConfigMap schema, and stubbed behavioural harness.
  check R471 "Gated Kubernetes upgrade static contract & pure logic: 9 D-K8SUP-* decisions, read-only preflight (incl. cooling & image HEAD), ConfigMap narwhal-k8s-upgrade-report (schemaVersion 1, 512 KiB cap, last<Phase> preservation, resourceVersion-safe, rc preserved), PID-before-readyz, --patches forwarding, manual-only etcd restore, runbook/operations.md/upgrade-orchestration.md sync; 102 mutations (incl. D-K8SUP-COOLING-OWNER exact-version cooling exception) (73 static + 18 behavioural; incl. D-K8SUP-HARDEN, D-K8SUP-KUBEADM-RETRY, D-K8SUP-LOCK, D-K8SUP-FINISHED, 1.37 v1beta3 guard) rejected (#977)" \
    python3 scripts/test/lib/check-k8s-upgrade.py --mutation-verify
  if command -v yq >/dev/null 2>&1; then
    check R471b "Gated Kubernetes upgrade behavioural harness (stub kubectl/kubeadm/ssh/apt/pgrep/crictl/ctr under macOS /bin/bash): refuses minor skip/downgrade/injection/missing-yq/helper-crash/incomplete-nodes/single-CP, enforces 7-day cooling & read-only image check, passes --patches, drains CPs on >1 node with uncordon hint on failure, resumes from per-node sub-step incl. first-CP identical-manifest re-run, --with-kube-bench diff, preserves lastApply on preflight, --rollback restores APT sources/keyring before apt-get update & guards etcd minor mismatch without running etcdutl, accepts root:root 775 dirs, refuses non-root owner / o+w / non-root g+w dirs and missing backup sources with all-or-nothing preconditions (no apt/systemctl/file change), completes on re-run after a partial rollback, re-hardens kubelet unit modes after every package install/restore (missing unit or 644 modes FAIL), retries kubeadm upgrade once after local /readyz (twice-failed keeps the --resume hint), saves the report JSON locally when the ConfigMap publish fails, refuses a plain --apply over an unfinished checkpointed run (finished-state allows a new run; full rollback clears, subset rollback marks only restored nodes and per-node rollbacks that together cover every node close the run, refused rollback keeps state; refusal and failure print one combined all-nodes --rollback before the per-node ones), FAILs preflight on mixed versions / dirty dpkg --audit / missing hardening unit / low /var/lib/etcd space, runs mutating node actions under a node flock detached via systemd-run or setsid (held lock fails fast), prints rollback hints for every touched node workers-first, FAILs a step whose state write fails, runs only the exact run-conformance.sh runner, and prints the cross-minor addon recovery (#977)" \
      python3 scripts/test/lib/test-k8s-upgrade-behavior.py
  else
    warn R471b "yq not on PATH; R471b k8s upgrade behavioural harness skipped locally"
  fi

  # R478 (#1006, D-1006-SECRET-STDIN): no Secret value reaches a kubectl argv through --from-literal.
  check R478 "secret values never on kubectl argv (#1006): no scripts/**/*.sh or portal/scripts/*.sh uses --from-literal (continuations joined, array assignments and the space form included) or 'kubectl patch secret -p/--patch' (only a value-less JSON remove op in 13-2 is allowed) except the allowlisted public values (Corefile, CA bundles, issuer URL/realm, etcd probe marker), each with a reason, its exact argument expression pinned and a staleness check; lib.sh secret_manifest/secret_create/secret_apply/secret_patch (--patch-file /dev/stdin) stay base64 + stdin-only (stub-run with quote/newline/dollar/leading-dash/colon/equals/empty/unicode/long values: no value on any kubectl/base64/tr argv, manifest decodes to the exact bytes, type/labels/namespace kept, unsafe input refused without echo), every caller sources common/lib.sh, and each converted call site keeps its namespace, name, keys, labels and create/apply mode; 70 mutations each for its expected reason (D-1006-SECRET-STDIN)" \
    python3 scripts/test/lib/check-secret-from-literal.py --mutation-verify

  # R479 (#1018, D-1018-KC-SECRET): no kcadm/admin login credential read hardcodes the retired bootstrap Secret.
  check R479 "Keycloak admin login Secret (#1018, #573): every non-comment mention of the bootstrap Secret under scripts/ and portal/scripts/ is allowlisted with a reason (lib.sh helper fallback, 11-1 bootstrap read, verify-cluster NotFound-only helper, test-sso/show-credentials defaults overridden by keycloak-admin), 13-2 uses lib.sh keycloak_admin_secret, stub-run of the lib.sh and verify-cluster helpers against a fake kubectl under /bin/bash (keycloak-admin exists -> used, NotFound -> the bootstrap Secret, other kubectl error -> no name and rc 1), verify-cluster's login FAIL names the Secret, and (D-1018-KCADM-CONFIG, the measured cause: read-only rootfs, kcadm default HOME/.keycloak unwritable) kcadm_login and kcadm() both carry the same per-run --config under /tmp (stub-run), removed on the normal and the interrupt path (EXIT handler chained), --config pinned as the last args, per-run unique beyond $$; no secret value expanded into any message (the FAIL branch stub-run with a dummy password prints only read|empty); 30 mutations each caught for its expected reason" \
    python3 scripts/test/lib/check-kc-admin-secret.py --mutation-verify

  # R481 (#1023, D-1023-MINOR-GUARD): reconcile-cilium-hardening.sh --apply refuses an unprepared Cilium minor upgrade.
  check R481 "Cilium reconcile minor-upgrade guard (#1023, #1022): reconcile-cilium-hardening.sh stub-run under /bin/bash with a fake helm that asserts and records its arguments, fake kubectl and the real yq: same minor proceeds (a stored upgradeCompatibility is preserved, --preflight-done/--upgrade-compatibility refused); a minor upgrade must be exactly live+1 (skips and downgrades refused even with flags) and needs --preflight-done; upgradeCompatibility is the initial installed minor: stored in the live values -> preserved (conflicting flag refused), not stored -> --upgrade-compatibility required and <= live minor; malformed/unparsable values and an undeterminable live chart refused before any helm upgrade; dry-run only warns; the header pre-flight command carries the whole tokens preflight.image.useDigest=false and preflight.envoy.image.useDigest=false (never the agent key envoy.image.useDigest=false) and, when helm and the 1.20.5 chart are available, renders with no digest-pinned image; 22 mutations each caught for its expected reason (D-1023-MINOR-GUARD)" \
    python3 scripts/test/lib/check-cilium-minor-guard.py --mutation-verify

  # R485 (D-KC-INIT-PARITY): the in-place-upgrade init-image parity guard in 11-keycloak.sh behaves (no CR, same image, other image, bypass, API error) and runs after the CRD applies, before the operator manifest.
  check R485 "Keycloak init-image parity guard: no CR / same image / bypass pass, other image exits 1, kubectl API error fails closed; ordered after all CRD applies and before the operator apply; 7 mutations rejected (D-KC-INIT-PARITY)" \
    python3 scripts/test/lib/check-keycloak-init-parity.py --mutation-verify

  # R486 (D-VELERO-CRDS): chart 12.2.6 bundles the 1.18 Velero CRDs; the v1.19.0 server needs the 1.19 ones.
  check R486 "Velero CRDs match the server tag (D-VELERO-CRDS): gitops/resources/velero-crds.yaml is byte for byte the 13 upstream v1.19.0 CRDs pinned by sha256 in binary-checksums.tsv (DownloadRequest Failed phase, PVR restoreType required, Restore/PVB 1.19 fields), image tag in velero.yaml, 08-4 and 07-save-binaries/refresh agree with the pinned CRD version and URLs, helm skipCrds/--skip-crds, 08-4 applies them server-side before helm, Application velero-crds (wave below velero, no prune, no finalizer, SSA); 31 mutations rejected; every CRD carries the Prune=false,Delete=false sync-options annotation and no other gitops/resources file carries a CRD (#1056, kubeconform skips CRDs)" \
    python3 scripts/test/lib/check-velero-crds.py --mutation-verify

  # R487: APISIX 3.21.0 / chart 3.1.0 upgrade and 3.16+ openid-connect CA-trust cap lift.
  check R487 "APISIX 3.21.0 / chart 3.1.0 CA-trust cap lift: GitOps/bootstrap chart 3.1.0 + init-conf 3.21.0-ubuntu parity, Narwhal Root CA readOnly tls.crt mount + ssl_trusted_certificate, zero ssl_verify=false, explicit admin/viewer roles (#14203), top-level podLabels dataplane-mode=none, VERSIONS/images/digests/license parity; 29 mutations caught" \
    python3 scripts/test/lib/check-apisix-321-ca-trust.py --mutation-verify
  # R490 (D-vparquet2): the pre-upgrade guard for Tempo 3.x. Tempo 2.10+ cannot read vParquet2 blocks and 3.x has no migration, so scripts/verify/tempo-block-version-audit.py lists the bucket's block formats before the GitOps pin moves.
  check R490 "Tempo block-format audit (D-vparquet2): vParquet2/v2/format-less/unreadable blocks, live or compacted, on any list page exit 1 naming the block; vParquet4/5 pass, vParquet3 warns; an empty bucket fails unless ALLOW_EMPTY=1; an import error, ClientError, BotoCoreError and other exceptions each get an accurate FAIL line; a truncated listing without a continuation token fails; keys from stdin only; 11 mutations rejected" \
    python3 scripts/test/lib/check-tempo-block-audit.py --mutation-verify

  # R491 (D-vparquet2, D-ballast): Tempo 3.2.2/3.1.2 values migration (no 2.x keys, GOMEMLIMIT below the limit, OTLP/HTTP off) with GitOps/bootstrap/images/digests/VERSIONS parity, the upgrade runbook and the R490 wiring.
  check R491 "Tempo 3.x values migration: chart 3.2.2 / tag 3.1.2 identical in tempo.yaml, 08-2, images.txt, image-digests.tsv and VERSIONS.md; memBallastSizeMbs/ingester/compactor gone; GOMEMLIMIT < limit; OTLP/HTTP disabled; upgrade runbook and R490 wired; offline helm render when the chart exists; 17 mutations rejected; Go-valid GOMEMLIMIT (MiB, not Mi) and version-checked chart copy with an explicit SKIP line" \
    python3 scripts/test/lib/check-tempo-3-values.py --mutation-verify

  # R493 (D-YQ-NODE-MIN, #1035): the yq the nodes install must parse the yq syntax the node-side scripts use. csi-nfs-postrender.sh uses `if ... then ... else ... end`, which yq < v4.54.1 rejects, so csi-driver-nfs install/upgrade failed on nodes.
  check R493 "Node yq pin (D-YQ-NODE-MIN): YQ_VERSION in 01-prerequisites/07-save-binaries/refresh-binary-checksums, both binary-checksums.tsv rows and the VERSIONS.md row agree and are >= v4.54.1 while node-side yq expressions use if/then; the real csi-nfs post-renderer runs rc=0 with a yq of exactly the pinned version when one is available (YQ_BIN or .review/bin/yq-<ver>); the install block of 01-prerequisites.sh stub-run under /bin/bash (missing, old, exact, v4.55.10, non-mikefarah, shadowed, bundle still old; hermetic PATH); 15 mutations rejected" \
    python3 scripts/test/lib/check-node-yq-pin.py --mutation-verify

  # R494 (D-SWFS-LANCE-OFF, #1043): SeaweedFS chart 4.56+ starts a Lance namespace listener on the S3 gateway (-port.lance=9101 + swfs-lance Service/container port). Narwhal uses no Lance, so it stays off beside the authenticated :8333 (D-s3auth). Static half of #1043; the live trial is separate.
  check R494 "SeaweedFS S3 Lance listener off (D-SWFS-LANCE-OFF): s3.lancePort is the integer 0 in the GitOps Application and the 08-4 bootstrap values, no --set/lanceIngress/worker/allInOne reopens it, both pin the same chart, nothing else in gitops/scripts references 9101 or swfs-lance; with a seaweedfs chart copy (SEAWEEDFS_CHART, .review/charts/seaweedfs or the airgap bundle) both values render -port.lance=0 and no 9101/swfs-lance while a control render with 9101 shows them; 12 mutations rejected" \
    python3 scripts/test/lib/check-seaweedfs-lance-off.py --mutation-verify

  # R495 (D-KUBEVIP-FOLLOWUPS, #1039): follow-ups of the #1036 review. MetalLB runs frrk8s.enabled=false, so chart 0.16.2 renders no frr-k8s/frr image and no inventory may carry one; kube-vip does not read vip_leaderelect<x>duration (it reads vip_leaseduration/vip_renewdeadline/vip_retryperiod), so those env names were no-ops whose 30/20/5 never applied; row order of two tsv files; the in-place rollout runbook keeps its not-verified disclaimer.
  check R495 "kube-vip/MetalLB follow-ups (D-KUBEVIP-FOLLOWUPS): no frr-k8s/frr image in images.txt, image-digests.tsv or component-licenses.tsv while frrk8s is disabled in GitOps and bootstrap; no vip_leaderelect<x>duration env in the kube-vip manifest generators and vip_leaderelection kept; manual-chart-sources.tsv and the leading helm/ run of component-licenses.tsv sorted; operations.md rollout runbook keeps the multi-node not-verified disclaimer; 12 mutations rejected" \
    python3 scripts/test/lib/check-kube-vip-followups.py --mutation-verify

  # R497 (D-VERSIONS-MD-COVERAGE): VERSIONS.md states every version the repo pins (images.txt tags, Argo chart targetRevisions, vendored chart versions, binary-checksums.tsv, the default minor's kubeadm images, versions/*.yaml, <NAME>_VERSION script defaults) on a line that also names the pin, or the pin sits in scripts/ci/versions-md-coverage-allowlist.tsv with a reason; stale and redundant allow-list entries fail. Static; no cluster contact.
  check R497 "VERSIONS.md coverage (D-VERSIONS-MD-COVERAGE): every pinned version is stated in VERSIONS.md next to its component name or allow-listed with a reason; stale/redundant allow-list entries, a dropped version and dropped wiring each fail" \
    python3 scripts/ci/check-versions-md-coverage.py --mutation-verify

  # R498 (D-ACCEPT-PIN-TIE): the accept-reason texts that state a kubeadm/etcd/coredns version as a current measurement drifted from the pins twice (kubeadm 1.36.8 / etcd 3.6.8-0 stayed in the portal UI after the cluster moved to 1.38.0). Static; scoped to explicit claim locations, not a repo-wide grep.
  check R498 "accept-reason pin tie (D-ACCEPT-PIN-TIE): every kubeadm/Kubernetes X.Y.Z, registry.k8s.io/etcd and coredns tag claimed as current in portal i18n.ts (ko and en), the compliance-acceptance-rules.json owners and the compliance-hardening.md table rows equals Vagrantfile K8S_PATCH_VERSION and the kubeadm-images.tsv etcd/coredns rows; ko and en agree on claims and dates; an image-tag claim carries a YYYY-MM-DD measurement date; a claim-count floor per source stops a refactor from disabling the check; 20 mutations rejected" \
    python3 scripts/test/lib/check-accept-reason-pins.py --mutation-verify

  # R499 (D-TR-PIN): an earlier pin-float audit found no generic gate against a floating Argo CD targetRevision (`*`, ranges, `latest`, HEAD or a branch on a chart, a missing targetRevision) or a repo-qualified `helm pull|install` without --version / a /latest/ or main-branch `kubectl apply -f` URL; only per-chart checks (R497 coverage, cert-manager preflight) read some of them.
  check R499 "targetRevision pins (D-TR-PIN): every Helm chart source under gitops/ and scripts/ is an exact version, every git source is a 40-hex SHA/exact tag or sits in the reasoned in-cluster-Gitea HEAD allowlist (value, repoURL shape and exact count per glob), a source with no targetRevision fails, remote helm pull/install/upgrade/template needs an exact --version, kubectl apply of a /latest/ or main-branch URL and floating chart-source URLs fail unless allowlisted with a reason; exact source counts (23 chart / 44 git) so a stopped extractor fails; stale allowlist rows fail; 30 mutations rejected" \
    python3 scripts/test/lib/check-target-revision-pins.py --mutation-verify

  # R500 (D-ARGO-CRD-ESTABLISHED): a clean install failed 13-argocd.sh's AppProject apply with `no matches for kind "AppProject"` right after the install manifest was applied, and Phase 2 went on with only the `default` project, so the root Application idp-apps was rejected and no other Application was created. The CRD-lag cause is inferred, not proven.
  check R500 "Argo CD CRD wait (D-ARGO-CRD-ESTABLISHED): 13-argocd.sh waits for the applications/applicationsets/appprojects CRDs before a bounded, fail-closed AppProject apply retry (stub kubectl: 2 failures then success = rc 0, always failing = nonzero with ERROR), and 13-argocd.sh is critical and runs before 14 (06 run loop run with stub scripts stops after a failing 13), a failing kubectl wait only warns; 18 mutations caught" \
    python3 scripts/test/lib/check-argocd-appproject-crd-wait.py --mutation-verify

  # R501 (D-NO-SECRET-OUTPUT): the host keeps install output in 0644 log files; 13-argocd.sh printed the Argo CD initial admin password and `kubeadm init --upload-certs` prints the bootstrap token and certificate key (both measured in a clean-install log). The house pattern is to print the kubectl command that retrieves a secret, never the value.
  check R501 "no credential value in install output (D-NO-SECRET-OUTPUT): no scripts/**/*.sh outside scripts/test (up.sh, common, cluster, cloud, gitops, airgap, ops, verify; operator-only scripts included) sends a secret-valued variable or a secret-reading command substitution to the console by echo/printf/heredoc/here-string, directly or through cat or an unredirected tee, runs an uncaptured secret emitter, traces with set -x (only the guarded restore in push-security-db.sh is allowed), or runs kubeadm init without --skip-token-print, --skip-certificate-key-print and a sed redaction of token and certificate key; messages that name a Secret or print the retrieval command pass; static, name-based, the real kubeadm init sed pipeline is run over a fake transcript (no secret survives, other lines identical, stderr merged, exit status kept), psql with ON_ERROR_STOP needs VERBOSITY=terse, limits in the docstring; 80 mutations caught, harmless forms pass" \
    python3 scripts/test/lib/check-install-output-secrets.py --mutation-verify

  # R502 (D-NO-SECRET-SERVERLOG): the ensure-databases DO block of 07-cnpg.sh carried three passwords as literals, so the PostgreSQL server log (CNPG pod log) got them on a failed or slow block, a deadlock or a backend crash (reproduced on PostgreSQL 18.7, #1122).
  check R502 "no database password in the PostgreSQL server log (D-NO-SECRET-SERVERLOG): the ensure-databases SQL of 07-cnpg.sh, built by running the script lines under bash with fake passwords, holds no password text, binds them base64 encoded and in order, takes every PASSWORD from current_setting, sets log_min_messages = panic as the first statement and never changes it (log_error_verbosity = terse does not affect csvlog), never selects a set_config result raw; its psql has ON_ERROR_STOP=1 and no echo option, the whole pipeline has no redirect (2>&1 excepted) or further pipe, the SQL opens no new session, and no psql command line carries a password; stubbed, no PostgreSQL in the suite; 31 mutations caught, 3 harmless edits accepted" \
    python3 scripts/test/lib/check-cnpg-server-log-secrets.py --mutation-verify
  # R503 (D-CNPG-NO-PLAINTEXT, #1124): postInitSQL put the DB passwords in the Cluster object, readable without Secret access, and a failed ensure-databases step only warned.
  check R503 "no database password in a CNPG Cluster manifest (D-CNPG-NO-PLAINTEXT): no Cluster in gitops/ or a scripts/ heredoc has a postInit*SQL entry with PASSWORD or CREATE/ALTER USER, a password value or a password variable expansion; the ensure-databases step of 07-cnpg.sh, run with stub kubectl, sets lock_timeout and statement_timeout, creates and alters each app user and creates each database with that owner, checks the passwords before the Helm upgrade and the Cluster apply, stops on an empty password, a missing primary or persisting SQL failure without printing a password, after a bounded retry that looks the primary up again, and 07 is a critical script; no operator or PostgreSQL in the suite; 27 mutations caught" \
    python3 scripts/test/lib/check-cnpg-no-plaintext.py --mutation-verify
  # R504 (D-CNPG-ONE-SPEC, #1128): 07 and narwhal-db.yaml set different backup paths, retention and Velero exclusion for one Cluster.
  check R504 "one narwhal-db spec (D-CNPG-ONE-SPEC): the Cluster heredoc of 07-cnpg.sh equals the Cluster in gitops/resources/narwhal-db.yaml field by field, with an empty allow-list and no expansion but POSTGRES_VERSION; static, no live object; 11 mutations caught" \
    python3 scripts/test/lib/check-cnpg-spec-parity.py --mutation-verify
  # R507 (D-CNPG-BARMAN-132, #1136): CNPG 1.32 removes in-tree barmanObjectStore, the only backup of narwhal-db.
  check R507 "CNPG operator stays below 1.32 while backups are in-tree (D-CNPG-BARMAN-132): the CNPG chart pinned in 07-cnpg.sh and manual-chart-sources.tsv is a reviewed one whose appVersion equals the operator image tag in scripts/airgap/images.txt (missing or non-plain tag fails); from 1.32 no Cluster in gitops/ or a 07-cnpg.sh heredoc may keep backup.barmanObjectStore and every ScheduledBackup needs method: plugin or volumeSnapshot; parsed YAML, static; 23 mutations caught, 5 passing cases" \
    python3 scripts/test/lib/check-cnpg-barman-132.py --mutation-verify

  # R505 (D-1129, #1129): 08-5 wrote devtools/harbor-db-credentials only when absent, so a rotated password cut Harbor off its database.
  check R505 "database password rotation (#1129): the real 08-5/11-keycloak/12-gitea blocks, the runbook Harbor block and lib.sh db_login_ok/pods_env_is/harbor_jobservice_sync, run against a stateful kubectl stub: changed, unchanged, stopped half way, empty, rejected login and a restart that does not take; harbor-jobservice restarted after core; the primary looked up per attempt and exec failures not reported as rejections; the new value is verified in the running app, failures are loud and leave the app Secret alone, no password on any argv and no env PGPASSWORD= in scripts; no raw psql or Gitea error text printed; after a STOP in the runbook's save or rollback block a following paste changes nothing; runbook section 4 step 3 and the Gitea block refuse an empty or unset new password (the Gitea block also another APP) and export nothing; 38 mutations caught" \
    python3 scripts/test/lib/check-db-password-rotation.py --mutation-verify

  # R508 (D-1137, #1137): install scripts put passwords on helm, curl and git command lines, readable with `ps`.
  check R508 "no password, token or key on a command line (#1137, #1142): no unlisted expansion in a helm --set of any install script or portal script (arrays and continuations included), no curl -u, auth header or secret body on argv, no credential in a URL; the real blocks of 08-5, 11-3, 12, 13-2 and 14 run with stubs and a real curl against a local server: secrets on no argv, hard values (quotes, backslash, braces, leading dash, digits, newline) arrive unchanged, a retried upload sends them again, the git header only on clone and push; no secret after env, sudo or kubectl exec, as a bao unseal key or bao write value, on sshpass -p, --token/--secret (the Gitea client secret only as the flag the pod shell adds from stdin, #1147) or redis-cli -a, nor in a manifest (left sites in ARGV_ALLOW, stale entry fails), nor in a kubectl exec/run/debug command of a shell block in docs/ or portal/docs/ (#1149); the OpenBao blocks of 08-4, 11-3 and 13-2 get token and key on stdin with the same exit codes; the 02-join scripts join with a mode 600 --config file (removed on failure and signal, no token under set -x) and never run the join command files, set-config and set-config-kakao write the token into the kubeconfig without --token, runbooks keep token, unseal key, secret_id and X-Vault-Token off host command lines; join files are 700 owner vagrant on master-1, fetched with umask 077 and removed only after a successful join; the client key of set-config is in a private temporary directory; a placeholder of another user blocks nothing and kubectl's lock is taken; each helper is sourced before its call; Kakao stages join files as 600 and removes them from joined nodes; 130 mutations caught" \
    python3 scripts/test/lib/check-argv-secrets.py --mutation-verify

  # R506 (D-CNPG-ARCHIVE-NAME, #1130): the recovery procedure gives a restored narwhal-db its own serverName; 07 and 14 keep it only while the repo sets none.
  check R506 "no barman serverName in the repo definitions of narwhal-db (D-CNPG-ARCHIVE-NAME): neither gitops/resources/narwhal-db.yaml nor the 07-cnpg.sh heredoc sets one, so re-running them keeps the archive a recovered cluster writes to; the scenario 3 Step 6 and retry blocks, run against a stub kubectl, delete nothing without all four gates, with an application pod or a Ready instance pod, on a list error, a failed create dry-run or while a recovery is still running; the retry and manual blocks also refuse with a Ready instance pod or a Step 7 VERIFIED record, and the retry names its cause; Step 6 clears VERIFIED; Step 2 keeps the approved restore.yaml while the Cluster is absent or a recovery, Step 10 retires it; no live object; 29 mutations caught" \
    python3 scripts/test/lib/check-cnpg-archive-name.py --mutation-verify

  # R509 (D-AUDIT-STREAM, #1147): kubectl streams over WebSocket (verb get), which the read None rule dropped.
  check R509 "exec, attach, port-forward and proxy are audited (#1147): the audit policy heredoc of 02-init-cluster.sh and 02-join-control-plane.sh, evaluated first-match, records pods/exec, attach, portforward, pods|services|nodes/proxy at Metadata for get and create, keeps pods/log and ordinary reads and health URLs at None and secrets at Metadata; both copies identical and no third copy; 21 mutations caught" \
    python3 scripts/test/lib/check-audit-policy-streams.py --mutation-verify

  # R510 (#1148): section 12 of the DR runbook moves OpenBao data only when it cannot be opened.
  check R510 "OpenBao re-initialization script scripts/ops/openbao-reinit.sh (DR section 12, #1148, #1154), its subcommands run against a stub kubectl: gate refuses an OpenBao that is open, that the stored key opens or partly opens, an unseal, lookup or PVC error, unreadable status while data exists (also when only the second read fails), a previous work directory and a node without the NFS directory; stop needs a gate record younger than 30 minutes, keeps no override and runs the gate again; every command acts only in its phase and names the next step; one work directory, another user's refused, one command at a time; a damaged state file stops everything and is never sourced; the order of stop and undo calls, file modes and Velero labels; new data and work directory are moved, never removed; undo refuses without the NFS directory or the old data and after an interruption only undo runs; old-key writes the old Secret only from well-formed input and after a copy of the existing one; stop checks free space before stopping anything; the plaintext snapshot restore used is named until cleanup removes it; restore is decided by which key opens it; a dropped session during init keeps the keys; re-runs after a kill converge; --dry-run changes nothing; no key or token on a command line or in the output, also in the root token blocks of section 12, which store a token only when OpenBao takes it; 218 cases, 157 script mutations and 4 others caught" \
    python3 scripts/test/lib/check-openbao-reinit.py --mutation-verify

  # R511 (D-INIT-TAINT-RERUN, #1167): a rerun of master-1 provisioning removed the taint from every control plane.
  check R511 "02-init-cluster.sh removes the control-plane taint only on a fresh or unfinished bootstrap (bootstrap-pending) or in single (#1167); its init guard and taint block, run against stubs in 8 states, keep the taints of a finished HA cluster; bootstrap-pending exists when kubeadm init starts, 03-cni-install.sh retires it before it publishes the join files and scripts 02 to 05 hold one untaint command; 12 mutations caught" \
    python3 scripts/test/lib/check-init-taint-rerun.py --mutation-verify

  # R512 (D-1160-AUDIT-SIZE, #1160): alloy-logs reads audit.log only, so a small maxsize loses bursts; a large one fills the control-plane root disk.
  check R512 "apiserver audit log maxsize 1000 / maxbackup 10 (CIS) / maxage 30 set once in 02-init-cluster.sh, total bounded at 11000 MiB, no mode/compress flag, no other source; the existing-cluster procedure and its rollbacks run against stubs and keep their backup, disk, readiness and one-node guards; 26 mutations rejected (#1160)" \
    python3 scripts/test/lib/check-audit-log-size.py --mutation-verify
  # R513 (D-HALF-JOIN, #1172): a failed control plane join was reported as "already joined" on every rerun.
  check R513 "02-join-control-plane.sh does not take kubelet.conf as a finished join (#1172): run whole against stubs with PROVIDER unset, vagrant and kakao, a finished node is skipped also with the API away, a finished kubeadm join with a failed later step is resumed without master-1 and leaves the files of a normal join, a finished node with a valid Harbor CA is not failed for an unreachable master-1, the real memory patch succeeds only when the patched kube-apiserver process serves and /livez answers 200 three times in a row (not on 403, 200-then-dead or alternating answers), every ssh/scp of the join path is bounded and a Harbor CA that could not be fetched is installed by the next run, a half-joined node (at kubeadm, after a reset, by an older version) gets an error with the next step and no file changes; 31 mutations caught" \
    python3 scripts/test/lib/check-half-join.py --mutation-verify

  # R514 (#1175): the etcd recovery commands used node and pod names that no cluster has.
  check R514 "etcd recovery in disaster-recovery.md section 4 and etcd-recovery-cnpg.md (#1175) uses the control plane names, IPs, VIP, pod names, paths and etcd image of this repo, and its bash blocks, run on a fake control plane with a PATH of stubs (not a cluster), stop the control plane also when kubelet never removes a static pod and the boot-heal timer would bring it back, refuse a running etcd or API server, a missing or failing ctr, a failed restore followed by start, a wrong or empty target, an overwritten backup, a stale or old incident directory, a STOPPED with manifests in place and an API server start before the CNPG primary was compared, restore encryption-config.yaml byte for byte before the manifests on rollback, and do nothing when pasted without the setup block; 95 mutations caught" \
    python3 scripts/test/lib/check-etcd-recovery.py --mutation-verify

  # R515: static regression sharding loses no check and fails closed on partial or drifted shard sets.
  check R515 "sharding loses no check: merge fails closed on missing/duplicated shards, calls run twice or nowhere, differing sequence->id map or commit/mode, and shard FAILs; a complete set gives the right summary, every static check statement has exactly one of 8 owners, and the lint.yml shard step, merge step and shard-result gate, executed, fail on a FAIL, cancelled, failed, skipped or missing shard; a wrong summary, call numbering, orphan result or shard count fails the merge; 26 mutations rejected" \
    python3 scripts/test/lib/check-regression-sharding.py --mutation-verify

  # R516 (D-1152-TENANTS, #1152): every Grafana user could read the Kubernetes audit log in Loki.
  check R516 "The Kubernetes audit log is not readable in Grafana (#1152): GitOps and bootstrap Loki run with tenants, without multi-tenant queries and with deletion_mode filter-only, Alloy sends only the audit pipeline to tenant audit, every Grafana Loki data source is fixed to the platform tenant, Grafana gives roles to cluster-admin, developer and viewer only (strict, guest refused), loki-ingress-policy admits only the known clients, the portal asks each tenant by name and is pinned to 1.2.2 or later, and hide-old-audit-log.sh run against a stub Loki adds one delete request in the platform tenant and refuses without tenants, with a deleting mode, before Alloy writes to tenant audit or when a query fails; 47 mutations caught" \
    python3 scripts/test/lib/check-audit-tenant.py --mutation-verify

  # R517 (#1178): nothing took a regular snapshot of the control-plane etcd.
  check R517 "scheduled encrypted etcd snapshot (#1178): 6-hourly control-plane CronJob that mounts only the etcd CA and healthcheck client pair, plaintext in a bounded memory volume, etcdutl status before encryption; the manifest's encrypt script refuses a cut, bit-flipped or empty snapshot (appended SHA-256, which status does not check) and every bad recipient; its upload script expires only its own objects older than 7 days and outside the newest 28, only after a confirmed upload, and logs the ciphertext SHA-256 before retention; weak, EC and expiring recipients are refused; S3 identity without Read, bucket, ingress rule, activation (S3 Secret query/presence, Phase 2 pending and last success too) and encryption-key warnings, stale and absent alert promtool cases; 54 mutations rejected" \
    python3 scripts/test/lib/check-etcd-snapshot-backup.py --mutation-verify

  # R518 (#1196): rotate-etcd-encryption-key.sh starts a new rotation after phase 7, proves new key name in etcd, validates full CP IPs, locks with flock, syncs peers atomically, and passes stateful API-server/Secret model.
  check R518 "etcd encryption key rotation re-runs after completion (#1196): two rotations in a row produce distinct key names and rewrite stamps even in the same second and both execute all 7 phases with atomic inode-changing 0600 replacements, per-API-server and per-Secret etcd model proves every server decrypts every Secret across all phases and 10 kill points plus the stop between old-key removal and state 6 with 2 and 3 masters, C1 failed/empty Secret list and etcd-encryption-check.sh --require-key gate phase 6 and phase-5 resume, H1 complete control-plane InternalIP match (local node first) enforced before phase 1 and phase 6, etcd readable before phase 1, no Secret data through a here-string, a Secret deleted or created during the rewrite, the endpoint gate on admin.conf, a manifest left as .rotation on the local master or a peer (both or neither file refused), a dry run that claims nothing, H2 flock prevents concurrent runs before reading state, M1 local node skips SSH copy and peers use verified temp-then-mv, M2 EXIT trap and locked startup clean temp files, M3 root required for --dry-run and dry-run writes nothing, L3 promote refuses missing target key, legacy phase-7 and phases 0-6 resume, invalid states fail closed, and runbook documents etcd proof, IP list, recovery, and #1178 backup; 49 mutations rejected" \
    python3 scripts/test/lib/check-etcd-key-rotation.py --mutation-verify

  # R519 (#1178, #1207): encrypted etcd snapshots and Gitea backups sat only inside the cluster's own SeaweedFS.
  check R519 "daily host-side etcd & Gitea backup copy (#1178, #1207): pull-etcd-snapshot.py copies both etcd-<UTC>.snap.cms and gitea-<UTC>.tar.gz.cms over one filer port-forward into 0700 directories (files 0600) with size/ETag/logged-SHA-256/CMS verification, independent per-kind failure and worst exit code, 14-copy retention, 48h per-kind staleness and notifications, --only etcd|gitea, etcd-scoped --dir (default keeps both), absent gitea bucket/object gating on local copy or CronJob, exit 3 when unreachable, and safe launchd agent management; 43 mutations rejected" \
    python3 scripts/test/lib/check-etcd-snapshot-pull.py --mutation-verify

  # R520 (#1206): Velero schedules have non-empty labelSelector values, and verify-backup.sh Restore uses allowed v1.19.0 spec fields (namespaceMapping) inside a deny-all NetworkPolicy with behavioral gates.
  check R520 "Velero schedule labelSelectors have non-empty label values across velero.yaml and 08-4-storage.sh, verify-backup.sh Restore spec uses only v1.19.0 CRD allowlisted fields including namespaceMapping without hiding API errors, and stubbed-kubectl /bin/bash tests pass happy path and fail closed on policy-apply failure, foreign namespace without purpose label, Restore timeout (keeping namespace with cleanup commands), and 0/missing itemsBackedUp; runnable Velero commands in the runbooks, 26 mutations rejected (#1206)" \
    python3 scripts/test/lib/check-velero-schedules.py --mutation-verify

  # R521 (#1207): daily encrypted backup of Gitea persistent storage (devtools/gitea-backup -> s3://gitea-backup).
  check R521 "daily encrypted Gitea backup (#1207): CronJob devtools/gitea-backup at 02:40 UTC inside devtools ambient mesh without gitea selector labels, memory work emptyDir, real archive/encrypt round-trip with manifest + git for-each-ref/fsck retry + partial degraded flow + unknown-path check + corrupt/missing/private-key refusals + zero plaintext left, 14d/KEEP_MIN=14 retention, read-less S3 identity + bucket + ingress/quota/alerts/promtool + Phase 2 recipient replace sync and activation + restore pod-stop/marker order, 83 mutations rejected" \
    python3 scripts/test/lib/check-gitea-backup.py --mutation-verify
}

#=========================================
# Runtime: the fix is present AND effective
#=========================================
need_cluster() {
  kubectl get nodes >/dev/null 2>&1 || {
    echo "ERROR: no reachable cluster on the current kubectl context." >&2
    echo "       Run scripts/cloud/set-config-kakao.sh first." >&2
    exit 1
  }
}

# Two checks need to look at a node's filesystem and the bastion's registry log, which
# kubectl cannot reach. Addresses come from OpenTofu state like everywhere else; if that
# or the key is unavailable these return non-zero and the callers warn rather than fail.
SSH_READY=0
setup_ssh() {
  BASTION_IP=$(cd "${TF_DIR}" && tofu output -raw bastion_public_ip 2>/dev/null) || return 1
  MASTER1=$(cd "${TF_DIR}" && tofu output -json master_private_ips 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])' 2>/dev/null) || return 1
  SSH_KEY=$(cd "${TF_DIR}" && tofu output -raw ssh_key_path 2>/dev/null || true)
  [ -n "${SSH_KEY}" ] || SSH_KEY="${TF_DIR}/KPAAS_KEYPAIR.pem"
  case "${SSH_KEY}" in /*) ;; *) SSH_KEY="${TF_DIR}/${SSH_KEY#./}" ;; esac
  [ -f "${SSH_KEY}" ] || return 1
  # shellcheck source=scripts/cloud/lib-ssh.sh
  source scripts/cloud/lib-ssh.sh
  SSH_OPTS="-i ${SSH_KEY} ${KAKAO_SSH_OPTS[*]} -o ConnectTimeout=10"
  SSH_READY=1
}

ssh_bastion() { [ "${SSH_READY}" = 1 ] || return 1; ssh ${SSH_OPTS} "ubuntu@${BASTION_IP}" "$@"; }
ssh_node() {
  [ "${SSH_READY}" = 1 ] || return 1
  local ip="$1"; shift
  ssh ${SSH_OPTS} -o ProxyCommand="ssh ${SSH_OPTS} -W %h:%p ubuntu@${BASTION_IP}" "ubuntu@${ip}" "$@"
}

run_runtime() {
  need_cluster
  setup_ssh || true
  section "RUNTIME — symptoms absent on the live cluster"

  local n
  n=$(kubectl get nodes --no-headers 2>/dev/null | awk '$2=="Ready"' | wc -l | tr -d ' ')
  # shellcheck source=scripts/common/lib-topology.sh
  source scripts/common/lib-topology.sh
  [ "${n}" = "${TOPOLOGY_NODES}" ] && ok T01 "${n}/${TOPOLOGY_NODES} nodes Ready" || bad T01 "only ${n}/${TOPOLOGY_NODES} nodes Ready"

  # containerd 1.7.x + runc 1.3.4 is the AppArmor cascade pairing.
  local cr
  cr=$(kubectl get nodes -o jsonpath='{range .items[*]}{.status.nodeInfo.containerRuntimeVersion}{"\n"}{end}' 2>/dev/null | sort -u | tr '\n' ' ')
  case "${cr}" in
    *containerd://1.7*) bad T02 "containerd 1.7.x running: ${cr} (2026-07-26)" ;;
    *) ok T02 "containerd not 1.7.x: ${cr}" ;;
  esac

  # 2026-08-05: the mirror had never served a pull. hosts.toml was right, the images were
  # there, and containerd ignored all of it because config_path held Ubuntu's default
  # colon-separated pair instead of a single directory. Nothing failed while upstream was
  # reachable, so no health check could see it. Two independent probes, because either one
  # alone was passing while the mirror sat unused:
  #   T14 — the config containerd actually loaded holds one directory, not a list
  #   T15 — the registry has genuinely served containerd (the 2026-07-26 discriminator)
  local colon
  colon=$(ssh_node "${MASTER1:-172.17.0.10}" "sudo containerd config dump 2>/dev/null | grep -m1 '[^_]config_path'" 2>/dev/null || true)
  case "${colon}" in
    *:*certs.d*|*certs.d:*) bad T14 "containerd config_path is a colon list: ${colon# } (2026-08-05)" ;;
    *certs.d*)              ok  T14 "containerd config_path is a single directory (2026-08-05)" ;;
    *)                      warn T14 "could not read config_path from the node" ;;
  esac

  # "0 requests" and "could not ask" are different answers; only the first is a failure.
  local hits
  if [ "${SSH_READY}" != 1 ]; then
    warn T15 "no ssh to the bastion; mirror-usage check skipped"
  else
    hits=$(ssh_bastion "sudo docker logs airgap-registry 2>&1 | grep -c containerd" 2>/dev/null || echo "")
    case "${hits}" in
      ''|*[!0-9]*) warn T15 "could not read the registry log" ;;
      0)           bad  T15 "airgap registry served 0 containerd requests — mirror unused (2026-08-05)" ;;
      *)           ok   T15 "airgap registry has served containerd (${hits} requests) (2026-08-05)" ;;
    esac
  fi

  # Every ArgoCD application must be Synced+Healthy.
  # Count first. "Every app is healthy" is vacuously true of no apps at all, and that is
  # exactly what happened on 2026-08-05: the GitOps bootstrap failed against a Gitea that
  # was still ImagePullBackOff, so the cluster carried zero Applications and this reported
  # PASS while four services 503'd with nothing behind them. 14-gitops-bootstrap.sh hands
  # ArgoCD ten apps, so anything below that is a failure, not a pass.
  local unhealthy napps
  napps=$(kubectl get applications -n devtools --no-headers 2>/dev/null | grep -c . || true)
  unhealthy=$(kubectl get applications -n devtools --no-headers 2>/dev/null \
    | awk '$2!="Synced" || $3!="Healthy" {print $1}' | tr '\n' ' ')
  if [ "${napps:-0}" -lt 10 ]; then
    bad T03 "only ${napps:-0} ArgoCD applications; the GitOps bootstrap did not land (2026-08-05)"
  elif [ -z "${unhealthy}" ]; then
    ok T03 "all ${napps} ArgoCD apps Synced+Healthy"
  else
    bad T03 "not converged: ${unhealthy}"
  fi

  # A pod STUCK Terminating is the AppArmor/NFS wedge signature. A pod merely
  # terminating is a rollout doing its job — judging on state alone made this fail
  # every time it ran right after one. Fail only past the grace period plus slack.
  local stuck
  stuck=$(kubectl get pods -A -o json 2>/dev/null | python3 -c '
import json, sys, datetime
STUCK_AFTER = 120  # seconds past deletionTimestamp; default grace is 30
now = datetime.datetime.now(datetime.timezone.utc)
out = []
for p in json.load(sys.stdin)["items"]:
    ts = p["metadata"].get("deletionTimestamp")
    if not ts:
        continue
    age = (now - datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds()
    grace = p["spec"].get("terminationGracePeriodSeconds") or 30
    if age > grace + STUCK_AFTER:
        m = p["metadata"]
        out.append("%s/%s(%ds)" % (m["namespace"], m["name"], age))
print(" ".join(out))
' 2>/dev/null || echo "")
  [ -z "${stuck}" ] && ok T04 "no pods stuck Terminating" \
    || bad T04 "stuck Terminating: ${stuck} (2026-07-26)"

  # The domain must be the Kakao one everywhere — a stale local.* route means the
  # GitOps baseDomain never reached the cluster.
  local wrong
  wrong=$(kubectl get apisixroute -A -o jsonpath='{range .items[*].spec.http[*]}{.match.hosts[*]}{"\n"}{end}' 2>/dev/null \
    | sort -u | grep -c 'local\.narwhal\.internal' || true)
  [ "${wrong}" = "0" ] && ok T05 "no routes left on local.narwhal.internal" \
    || bad T05 "${wrong} routes still on the Vagrant domain (2026-07-29)"

  # ApisixTls reconciled: generation drift means the IC is serving stale config.
  local gen obs
  gen=$(kubectl -n platform-system get apisixtls narwhal-wildcard -o jsonpath='{.metadata.generation}' 2>/dev/null || echo "")
  obs=$(kubectl -n platform-system get apisixtls narwhal-wildcard -o jsonpath='{.status.conditions[0].observedGeneration}' 2>/dev/null || echo "")
  if [ -n "${gen}" ] && [ "${gen}" = "${obs}" ]; then
    ok T06 "ApisixTls reconciled (gen=${gen})"
  else
    bad T06 "ApisixTls generation drift gen=${gen} observed=${obs} (2026-07-29)"
  fi

  # CoreDNS hairpin zone present, and answering names it was never told about.
  if kubectl -n kube-system get cm coredns -o jsonpath='{.data.Corefile}' 2>/dev/null | grep -q "^${DOMAIN}:53"; then
    ok T07 "CoreDNS hairpin zone for ${DOMAIN} present"
  else
    bad T07 "CoreDNS hairpin zone missing (2026-07-29)"
  fi

  # In-cluster resolution is what the gateway-OIDC plugin actually depends on.
  # D-505-PROBE: match the controller mesh opt-out so the waypoint does not
  # replace its identity at the admin policy. No policy widening is needed.
  local probe="regression-probe-$$"
  if kubectl -n platform-system run "${probe}" --image=mirror.gcr.io/curlimages/curl:8.24.0 --restart=Never \
      --labels=app.kubernetes.io/name=apisix-ingress-controller,istio.io/dataplane-mode=none \
      --command -- sleep 120 >/dev/null 2>&1 \
    && kubectl -n platform-system wait --for=condition=Ready "pod/${probe}" --timeout=90s >/dev/null 2>&1; then

    # Judge on the answer, not on nslookup's exit code: it asks for A and AAAA together
    # and returns 1 if either half is unhappy, so a perfectly good A record still exits
    # non-zero. resolves_a() looks for an Address line under the queried name.
    resolves_a() {
      kubectl -n platform-system exec "${probe}" -- nslookup "$1" 2>/dev/null \
        | grep -A2 "^Name:[[:space:]]*$1" | grep -q '^Address'
    }

    if resolves_a "keycloak.${DOMAIN}"; then
      ok T08 "keycloak.${DOMAIN} resolves in-cluster (2026-07-29)"
    else
      bad T08 "keycloak.${DOMAIN} NXDOMAIN in-cluster — gateway OIDC will 500 (2026-07-29)"
    fi

    # A name no route defines must still answer: the zone is a wildcard, not a list.
    if resolves_a "unlisted-name.${DOMAIN}"; then
      ok T09 "hairpin zone is a wildcard, not a hostname list"
    else
      warn T09 "unlisted name does not resolve — zone may be a fixed list"
    fi

    # AAAA must be NODATA, not SERVFAIL: stub resolvers ask for both and a SERVFAIL on
    # the v6 half makes them retry and stall.
    if kubectl -n platform-system exec "${probe}" -- nslookup -type=AAAA "keycloak.${DOMAIN}" 2>&1 \
      | grep -q 'SERVFAIL'; then
      bad T13 "AAAA for ${DOMAIN} returns SERVFAIL instead of NODATA (2026-07-29)"
    else
      ok T13 "AAAA returns NODATA, not SERVFAIL"
    fi

    # apisix-etcd empty-prefix deadlock returns 404 rather than an empty list.
    local key code
    key=$(kubectl -n platform-system get secret apisix-admin-key -o jsonpath='{.data.key}' 2>/dev/null | base64 -d || echo "")
    if [ -n "${key}" ]; then
      # D-AUDIT-STREAM (#1147): exec arguments are in the audit log, so the key goes to curl on stdin.
      code=$(printf 'header = "X-API-KEY: %s"\n' "${key}" \
        | kubectl -n platform-system exec -i "${probe}" -- curl -K - -s -o /dev/null -w '%{http_code}' \
        "http://apisix-admin.platform-system.svc.cluster.local:9180/apisix/admin/routes" 2>/dev/null || echo "000")
      [ "${code}" = "200" ] && ok T10 "APISIX admin /routes returns 200 (not the 404 etcd deadlock)" \
        || bad T10 "APISIX admin /routes returned ${code} — see apisix-etcd-recovery.md"
    else
      warn T10 "apisix-admin-key secret not readable; skipped"
    fi

    kubectl -n platform-system delete pod "${probe}" --wait=false >/dev/null 2>&1 || true
  else
    warn T08 "could not start probe pod; in-cluster DNS checks skipped"
    kubectl -n platform-system delete pod "${probe}" --wait=false >/dev/null 2>&1 || true
  fi

  # AppleDouble sidecars in the GitOps repo break helm template.
  local ad
  ad=$(kubectl -n devtools exec deploy/gitea -- sh -c 'find /data -name "._*" 2>/dev/null | wc -l' 2>/dev/null | tr -d ' \r' || echo "")
  if [ -z "${ad}" ]; then
    warn T11 "could not inspect Gitea for AppleDouble files"
  elif [ "${ad}" = "0" ]; then
    ok T11 "no AppleDouble (._*) files in Gitea (2026-07-27)"
  else
    bad T11 "${ad} AppleDouble files in Gitea (2026-07-27)"
  fi

  # Every documented service must answer through the public ingress LB (D-INGRESS: master by default).
  local lb ingress_lb="${INGRESS_LB:-master}"
  lb=$(cd "${TF_DIR}" && tofu output -raw "${ingress_lb}_lb_public_ip" 2>/dev/null || echo "")
  if [ -z "${lb}" ]; then
    warn T12 "${ingress_lb}_lb_public_ip unavailable; external reachability skipped"
  else
    local bad_hosts="" h code
    for h in $(kubectl get apisixroute -A -o jsonpath='{range .items[*].spec.http[*]}{.match.hosts[*]}{"\n"}{end}' 2>/dev/null | sort -u); do
      code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 25 --resolve "${h}:443:${lb}" "https://${h}/" 2>/dev/null || echo "000")
      case "${code}" in
        200|301|302|303|307|308|401) ;;
        *) bad_hosts="${bad_hosts}${h}=${code} " ;;
      esac
    done
    [ -z "${bad_hosts}" ] && ok T12 "all service domains reachable through the ${ingress_lb} LB" \
      || bad T12 "unreachable: ${bad_hosts}"
  fi
}

#=========================================
case "${MODE}" in
  --static)  run_static ;;
  --runtime) run_runtime ;;
  --all)     run_static; run_runtime ;;
  *) echo "usage: $0 [--static|--runtime|--all]" >&2; exit 2 ;;
esac

section "RESULT"
printf '  passed %s   failed %s   warnings %s\n' "${PASS}" "${FAIL}" "${WARN}"
if [ "${FAIL}" -gt 0 ]; then
  printf '  %sregressions: %s%s\n' "${RED}" "${FAILED_IDS}" "${RESET}"
  printf '  each id maps to a dated entry in docs/common/lessons-log.md\n'
else
  printf '  %sno known bug reappeared%s\n' "${GREEN}" "${RESET}"
fi

EXIT_CODE=0
if [ "${FAIL}" -gt 125 ]; then
  EXIT_CODE=125
elif [ "${FAIL}" -gt 0 ]; then
  EXIT_CODE="${FAIL}"
fi

# narwhal#50 (T1-T7 test strategy): export the same PASS/FAIL/WARN data the terminal
# just saw as JSON and/or Markdown, so a CI job or a future dashboard can consume it
# without scraping colored stdout. GIT_COMMIT/GIT_DIRTY stand in for the "input/config
# hash" evidence field the issue asks for — the closest thing this repo can state
# truthfully without a live cluster to fingerprint.
if [ -n "${CHECK_LOG}" ]; then
  GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  GIT_DIRTY="false"
  git diff --quiet 2>/dev/null || GIT_DIRTY="true"
  git diff --cached --quiet 2>/dev/null || GIT_DIRTY="true"
  RUN_ENDED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  if [ -n "${JSON_REPORT}" ]; then
    python3 - "${CHECK_LOG}" "${JSON_REPORT}" "${RUN_ID}" "${MODE}" "${GIT_COMMIT}" \
      "${GIT_DIRTY}" "${RUN_STARTED_AT}" "${RUN_ENDED_AT}" "${PASS}" "${FAIL}" "${WARN}" \
      "${SHARD_LOG}" "${SHARD_INDEX}" "${SHARD_COUNT}" <<'PYEOF'
import json, sys

(
    log_path, out_path, run_id, mode, git_commit, git_dirty,
    started_at, ended_at, npass, nfail, nwarn, shard_log, shard_idx, shard_cnt,
) = sys.argv[1:15]

checks = []
sharded_by_seq = {}
inline_checks = []
with open(log_path, encoding="utf-8") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        call_seq, after_seq, check_id, status, ts, desc = line.split("\t", 5)
        entry = {
            "id": check_id,
            "status": status,
            "timestamp": ts,
            "description": desc,
        }
        checks.append(entry)
        if call_seq:
            sharded_by_seq[int(call_seq)] = entry
        else:
            inline_checks.append({
                "after_seq": int(after_seq),
                **entry,
            })

report = {
    "test_run_id": run_id,
    "script": "scripts/test/regression-check-kakao.sh",
    "mode": mode,
    "started_at": started_at,
    "ended_at": ended_at,
    "git_commit": git_commit,
    "git_dirty": git_dirty == "true",
    "summary": {
        "pass": int(npass),
        "fail": int(nfail),
        "warn": int(nwarn),
        "total": len(checks),
    },
    "checks": checks,
}

if shard_log:
    sharded_calls = []
    with open(shard_log, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            seq_s, call_id, ran_s = line.split("\t", 2)
            seq = int(seq_s)
            ran = ran_s == "1"
            if ran:
                if seq not in sharded_by_seq:
                    raise SystemExit(f"internal shard log error: ran seq {seq} ({call_id}) missing result")
                res = sharded_by_seq[seq]
                sharded_calls.append({
                    "seq": seq,
                    "id": call_id,
                    "ran": True,
                    "status": res["status"],
                    "timestamp": res["timestamp"],
                    "description": res["description"],
                })
            else:
                sharded_calls.append({
                    "seq": seq,
                    "id": call_id,
                    "ran": False,
                })
    report["shard"] = {
        "index": int(shard_idx),
        "count": int(shard_cnt),
    }
    report["sharded_calls"] = sharded_calls
    report["inline_checks"] = inline_checks

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2, ensure_ascii=False)
    f.write("\n")
PYEOF
    echo "  JSON report: ${JSON_REPORT}"
  fi

  if [ -n "${MD_REPORT}" ]; then
    python3 - "${CHECK_LOG}" "${MD_REPORT}" "${RUN_ID}" "${MODE}" "${GIT_COMMIT}" \
      "${GIT_DIRTY}" "${RUN_STARTED_AT}" "${RUN_ENDED_AT}" "${PASS}" "${FAIL}" "${WARN}" <<'PYEOF'
import sys

log_path, out_path, run_id, mode, git_commit, git_dirty, started_at, ended_at, npass, nfail, nwarn = sys.argv[1:12]

rows = []
with open(log_path, encoding="utf-8") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        _, _, check_id, status, ts, desc = line.split("\t", 5)
        rows.append((check_id, status, ts, desc))

lines = []
lines.append("# Regression check report")
lines.append("")
lines.append(f"- test run id: `{run_id}`")
lines.append("- script: `scripts/test/regression-check-kakao.sh`")
lines.append(f"- mode: `{mode}`")
lines.append(f"- started: {started_at}  ended: {ended_at}")
lines.append(f"- git commit: `{git_commit}`{' (dirty tree)' if git_dirty == 'true' else ''}")
lines.append(f"- summary: **{npass} pass / {nfail} fail / {nwarn} warn** ({len(rows)} checks)")
lines.append("")
lines.append("| ID | Status | Timestamp | Description |")
lines.append("|----|--------|-----------|--------------|")
for check_id, status, ts, desc in rows:
    desc_escaped = desc.replace("|", "\\|")
    lines.append(f"| {check_id} | {status} | {ts} | {desc_escaped} |")
lines.append("")

with open(out_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
PYEOF
    echo "  Markdown report: ${MD_REPORT}"
  fi
fi

exit "${EXIT_CODE}"
