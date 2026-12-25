#!/usr/bin/env bash
# hide-old-audit-log.sh (D-1152-TENANTS, #1152): hide the audit lines that Loki stored in the platform
# tenant (`fake`) before the audit log got its own tenant. Grafana reads that tenant, so without this
# step they stay readable there until their 90d retention ends.
#
# It adds one Loki delete request for {job="kube-apiserver-audit"} in `fake`. Loki runs with deletion_mode
# filter-only (D-1152-HIDE), so it filters the lines out of every query and deletes nothing; the script
# refuses to run without that mode, because the default mode would destroy the evidence.
# Run once after the switch (docs/runbooks/audit-log-tenant.md). A second run finds nothing and adds nothing.
#
# Usage: scripts/ops/hide-old-audit-log.sh
#   LOKI_URL  use this Loki instead of a kubectl port-forward to monitoring/loki
# Undo: DELETE /loki/api/v1/delete?request_id=<id>&force=true with X-Scope-OrgID: fake.
set -euo pipefail

SELECTOR='{job="kube-apiserver-audit"}'
DAY=86400
RETENTION_DAYS=90
# Loki refuses a query over max_query_length (721h by default).
STEP_DAYS=30
# The queriers reload the delete requests every 5 minutes.
WAIT_SECONDS="${WAIT_SECONDS:-420}"

die() { echo "ERROR: $*" >&2; exit 1; }

PF_PID=""
PF_LOG="$(mktemp)"
cleanup() {
  [ -z "${PF_PID}" ] || kill "${PF_PID}" 2>/dev/null || true
  rm -f "${PF_LOG}"
}
trap cleanup EXIT

if [ -n "${LOKI_URL:-}" ]; then
  echo "Loki: ${LOKI_URL}"
else
  context="$(kubectl config current-context)" || die "kubectl has no current context"
  server="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" || die "cannot read the API server of context ${context}"
  echo "kubectl context: ${context}, API server: ${server}"
  kubectl -n monitoring port-forward svc/loki :3100 >"${PF_LOG}" 2>&1 &
  PF_PID=$!
  for _ in $(seq 1 30); do
    port="$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "${PF_LOG}")"
    [ -z "${port}" ] || break
    kill -0 "${PF_PID}" 2>/dev/null || die "port-forward to monitoring/loki failed: $(cat "${PF_LOG}")"
    sleep 1
  done
  [ -n "${port}" ] || die "port-forward to monitoring/loki did not start"
  LOKI_URL="http://127.0.0.1:${port}"
fi

# has_audit_lines <tenant> <start> <end>: prints yes or no. bash turns `set -e` off inside $(...), so every caller
# needs its own `|| exit 1`: without it a failed query reads as "no lines" (R516).
has_audit_lines() {
  local body
  body="$(curl -fsS -G --max-time 60 -H "X-Scope-OrgID: $1" "${LOKI_URL}/loki/api/v1/query_range" \
    --data-urlencode "query=${SELECTOR}" --data-urlencode "start=$2" --data-urlencode "end=$3" \
    --data-urlencode "limit=1")" || die "query in tenant $1 failed"
  printf '%s' "${body}" | python3 -c 'import json, sys
d = json.load(sys.stdin)
assert d["status"] == "success", d
print("yes" if any(s["values"] for s in d["data"]["result"]) else "no")' || die "unexpected answer from Loki"
}

old_lines_visible() {
  local end found days=0
  end="$(date +%s)"
  while [ "${days}" -le "${RETENTION_DAYS}" ]; do
    found="$(has_audit_lines fake $(( end - (days + STEP_DAYS) * DAY )) $(( end - days * DAY )))" || exit 1
    if [ "${found}" = yes ]; then echo yes; return; fi
    days=$(( days + STEP_DAYS ))
  done
  echo no
}

code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 "${LOKI_URL}/loki/api/v1/labels")" || die "cannot reach Loki at ${LOKI_URL}"
[ "${code}" = 401 ] || die "a request without a tenant got HTTP ${code}, not 401: Loki does not run with auth_enabled: true yet"
config="$(curl -fsS --max-time 30 "${LOKI_URL}/config")" || die "cannot read Loki's running configuration"
mode="$(printf '%s\n' "${config}" | sed -n 's/^  deletion_mode: //p')"
[ "${mode}" = filter-only ] || die "Loki runs with deletion_mode '${mode}', not filter-only: a delete request would destroy the evidence"
now="$(date +%s)"
recent="$(has_audit_lines audit $(( now - 900 )) "${now}")" || exit 1
[ "${recent}" = yes ] || die "tenant audit got no line in the last 15 minutes: Alloy does not write to it yet"

visible="$(old_lines_visible)" || exit 1
if [ "${visible}" = no ]; then
  echo "No audit line is readable in the platform tenant; nothing to do."
  exit 0
fi

curl -sS --fail-with-body --max-time 30 -X POST -G -H 'X-Scope-OrgID: fake' "${LOKI_URL}/loki/api/v1/delete" \
  --data-urlencode "query=${SELECTOR}" --data-urlencode "start=2000-01-01T00:00:00Z" --data-urlencode "end=${now}" \
  || die "Loki refused the delete request"
echo "Delete request added; waiting up to ${WAIT_SECONDS}s until the queriers use it..."
deadline=$(( $(date +%s) + WAIT_SECONDS ))
while :; do
  visible="$(old_lines_visible)" || exit 1
  if [ "${visible}" = no ]; then break; fi
  [ "$(date +%s)" -lt "${deadline}" ] || die "audit lines are still readable in the platform tenant after ${WAIT_SECONDS}s"
  sleep 10
done
echo "Done: no audit line is readable in the platform tenant; the lines stay stored until their retention ends."
