#!/usr/bin/env bash
set -euo pipefail

# D-50-T2-CNPG: second T2 adapter.  The CNPG Cluster is a raw manifest, so render
# needs yq only (no helm).  --template is a manifest FILE here, not a chart path.
MODE="all"
TEMPLATE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="${2:?--mode requires a value}"; shift 2 ;;
    --template) TEMPLATE="${2:?--template requires a manifest file path}"; shift 2 ;;
    *) echo "ERROR: unknown CNPG adapter argument: $1" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
DEFAULT_TEMPLATE="${REPO_ROOT}/gitops/resources/narwhal-db.yaml"
if [ -z "${TEMPLATE}" ]; then
  TEMPLATE="${DEFAULT_TEMPLATE}"
fi

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "ERROR: required command not found: $1" >&2
    exit 1
  }
}

assert_yq() {
  local expression="$1" expected="$2" actual
  actual="$(yq eval "${expression}" "$3")"
  if [ "${actual}" != "${expected}" ]; then
    printf 'ERROR: CNPG desired-state mismatch: %s expected %s, got %s\n' \
      "${expression}" "${expected}" "${actual}" >&2
    exit 1
  fi
}

# Script-level EXIT trap: assert_yq exits 1 directly, which a function-level RETURN trap would not cover.
CLUSTER_CR=""
trap 'rm -f "${CLUSTER_CR}"' EXIT

render_contract() {
  require_command yq
  [ -f "${TEMPLATE}" ] || {
    echo "ERROR: --template is not a manifest file: ${TEMPLATE}" >&2
    exit 1
  }
  local cluster_cr chaos_file chaos_docs catalog_file catalog_target catalog_namespace catalog_name cluster_count
  cluster_cr="$(mktemp)"
  CLUSTER_CR="${cluster_cr}"
  yq eval 'select(.apiVersion == "postgresql.cnpg.io/v1" and .kind == "Cluster")' "${TEMPLATE}" > "${cluster_cr}"
  [ -s "${cluster_cr}" ] || { echo "ERROR: manifest has no postgresql.cnpg.io/v1 Cluster" >&2; exit 1; }
  cluster_count="$(yq eval-all '[.] | length' "${cluster_cr}")"
  [ "${cluster_count}" = "1" ] || {
    echo "ERROR: manifest must contain exactly one CNPG Cluster (found ${cluster_count})" >&2
    exit 1
  }

  catalog_file="${REPO_ROOT}/docs/common/failure-injection-catalog.md"
  if ! catalog_target="$(awk -F '|' '
    $2 ~ /`cnpg-primary-kill`/ {
      scenario = $2
      target = $3
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", scenario)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", target)
      if (scenario == "`cnpg-primary-kill`") {
        scenarios++
        if (target ~ /^[a-z0-9-]+\/[a-z0-9-]+\(primary\)$/) {
          print target
          matches++
        }
      }
    }
    END { exit scenarios == 1 && matches == 1 ? 0 : 1 }
  ' "${catalog_file}")"; then
    echo "ERROR: failure-injection catalog has no single well-formed cnpg-primary-kill row" >&2
    exit 1
  fi
  catalog_namespace="${catalog_target%%/*}"
  catalog_name="${catalog_target#*/}"
  catalog_name="${catalog_name%(primary)}"

  assert_yq '.apiVersion' 'postgresql.cnpg.io/v1' "${cluster_cr}"
  assert_yq '.kind' 'Cluster' "${cluster_cr}"
  assert_yq '.metadata.namespace' 'database' "${cluster_cr}"
  assert_yq '.metadata.namespace' "${catalog_namespace}" "${cluster_cr}"
  assert_yq '.metadata.name' 'narwhal-db' "${cluster_cr}"
  assert_yq '.metadata.name' "${catalog_name}" "${cluster_cr}"
  assert_yq '.spec.instances' '2' "${cluster_cr}"
  assert_yq '.spec.instances | tag' '!!int' "${cluster_cr}"
  # D-CNPG-APPDB: monitoring queries connect to this database; it must be one that exists.
  assert_yq '.spec.bootstrap.initdb.database' 'narwhal' "${cluster_cr}"
  assert_yq '.spec.bootstrap.initdb.owner' 'narwhal' "${cluster_cr}"
  assert_yq '.spec.resources.requests.cpu' '250m' "${cluster_cr}"
  assert_yq '.spec.resources.requests.memory' '512Mi' "${cluster_cr}"
  assert_yq '.spec.resources.limits.memory' '1Gi' "${cluster_cr}"
  # D-CNPG-RESOURCES: deliberately no CPU limit (CFS throttling would delay liveness probes).
  assert_yq '.spec.resources.limits.cpu' 'null' "${cluster_cr}"
  assert_yq '.spec.monitoring.enablePodMonitor' 'true' "${cluster_cr}"
  assert_yq '.spec.monitoring.enablePodMonitor | tag' '!!bool' "${cluster_cr}"
  assert_yq '.spec.inheritedMetadata.annotations."backup.velero.io/backup-volumes-excludes"' 'pgdata' "${cluster_cr}"

  # cnpg.io/instanceRole is added by the operator at runtime, so it is checked on the Chaos side only.
  chaos_file="${REPO_ROOT}/tests/chaos/experiments/cnpg-primary-kill.yaml"
  chaos_docs="$(yq eval-all '[.] | length' "${chaos_file}")"
  [ "${chaos_docs}" = "1" ] || {
    echo "ERROR: chaos experiment must contain exactly one document (found ${chaos_docs})" >&2
    exit 1
  }
  assert_yq '.kind' 'PodChaos' "${chaos_file}"
  assert_yq '.spec.action' 'pod-kill' "${chaos_file}"
  assert_yq '.metadata.name' 'cnpg-primary-kill' "${chaos_file}"
  # mode: one = kill a single pod; the primary label already selects exactly one, so any other mode widens the blast radius.
  assert_yq '.spec.mode' 'one' "${chaos_file}"
  # Exact selector shape: no extra selector kinds (expressionSelectors, fieldSelectors, ...) may override the pin.
  assert_yq '.spec.selector | keys | sort | join(",")' 'labelSelectors,namespaces' "${chaos_file}"
  assert_yq '.spec.selector.namespaces | length' '1' "${chaos_file}"
  assert_yq '.spec.selector.namespaces[0]' "${catalog_namespace}" "${chaos_file}"
  # Whole-map comparison: any added label (e.g. cnpg.io/cluster: other-db) fails.
  assert_yq '.spec.selector.labelSelectors | to_json(0)' '{"cnpg.io/instanceRole":"primary"}' "${chaos_file}"
  echo "PASS T2 CNPG render: offline desired-state contract (narwhal-db Cluster manifest + catalog-linked Chaos selector)"
  echo "LIMITATION: this reads one manifest with yq; it does not apply CRDs, start the CNPG operator or PostgreSQL, or execute Chaos Mesh, and the operator-added cnpg.io/instanceRole label is checked only in the Chaos YAML; it is not a live-cluster integration result."
}

case "${MODE}" in
  render) render_contract ;;
  runtime|all)
    echo "ERROR: T2 CNPG --mode ${MODE} is not implemented; only --mode render exists" >&2
    exit 2
    ;;
  *) echo "ERROR: invalid mode: ${MODE}" >&2; exit 2 ;;
esac
