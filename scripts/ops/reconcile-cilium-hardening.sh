#!/bin/bash
# reconcile-cilium-hardening.sh
# Existing-cluster upgrade helper for Cilium 1.20.5 pod-security & bpffs hardening
# (D-CILIUM-BPFFS-SELINUX, D-CILIUM-HARDENING, D-CILIUM-RECONCILE-BASE).
#
# Run on master-1 with sudo. Supports --dry-run (default)
# and --apply. Reads live user-supplied Helm values and deep-merges only the hardening
# overlay via yq v4 without using helm --reuse-values. --allow-routing-change is the explicit
# opt-in for D-CILIUM-ROUTING-GUARD (a datapath-changing overlay value); it changes neither mode.
# D-CILIUM-1.20-UPGRADE (1.19 -> 1.20, upstream upgrade guide): upstream marks the pre-flight check as required.
# The pre-flight chart pre-pulls the new images so the agent restarts without an ErrImagePull gap; run
# `helm install cilium-preflight cilium/cilium --version 1.20.5 -n kube-system --set preflight.enabled=true
# --set agent=false --set operator.enabled=false --set preflight.image.useDigest=false
# --set preflight.envoy.image.useDigest=false --set k8sServiceHost=<API> --set k8sServicePort=6443`
# (kube-proxy replacement needs the API server address; useDigest=false because the airgap mirror serves tags
# and a by-digest pull 404s; the preflight DaemonSet pre-pulls envoy from `preflight.envoy.image`, not
# `envoy.image`, chart 1.20.5 templates/cilium-preflight/daemonset.yaml), wait until cilium-pre-flight-check
# is READY on every node, then `helm delete cilium-preflight -n kube-system`. Rollback stays
# `helm rollback cilium <rev>`.
# D-1023-MINOR-GUARD: --apply only runs the supported path, ONE minor at a time (target minor == live minor + 1;
# skips and downgrades are refused). On a minor upgrade it also needs `--preflight-done` (the pre-flight above
# ran and passed; not detectable because the release is deleted afterwards) and an `upgradeCompatibility`,
# which Cilium defines as the initial minor ever installed in this cluster: when the live release values already
# carry `upgradeCompatibility` it is preserved (an explicit --upgrade-compatibility must equal it); otherwise
# `--upgrade-compatibility <initial minor>` is required and must be <= the live minor. Same-minor runs (patch
# bumps) refuse both flags so they cannot silently change chart defaults.
set -euo pipefail

export PATH="${PATH}:/usr/local/bin"

MODE="dry-run"
ALLOW_ROUTING_CHANGE="false"
PREFLIGHT_DONE="false"
UPGRADE_COMPAT=""
FINDMNT="${FINDMNT:-findmnt}"
KUBECTL="${KUBECTL:-kubectl}"
HELM="${HELM:-helm}"
YQ="${YQ:-yq}"
CILIUM_CLI="${CILIUM_CLI:-cilium}"
CILIUM_VERSION="${CILIUM_VERSION:-1.20.5}"
CILIUM_CHART_TGZ="${CILIUM_CHART_TGZ:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) MODE="dry-run" ;;
    --apply) MODE="apply" ;;
    --allow-routing-change) ALLOW_ROUTING_CHANGE="true" ;;
    --preflight-done) PREFLIGHT_DONE="true" ;;
    --upgrade-compatibility)
      [ "$#" -ge 2 ] || { echo "ERROR: --upgrade-compatibility needs a <major.minor> value" >&2; exit 1; }
      UPGRADE_COMPAT="$2"
      shift
      ;;
    *)
      echo "Usage: $0 [--dry-run|--apply] [--allow-routing-change] [--preflight-done --upgrade-compatibility <initial minor>]" >&2
      exit 1
      ;;
  esac
  shift
done

if ! command -v "${YQ}" >/dev/null 2>&1 || ! "${YQ}" --version 2>&1 | grep -q 'mikefarah'; then
  echo "ERROR: mikefarah/yq v4 is required" >&2
  exit 1
fi

if [ -z "${CILIUM_CHART_TGZ}" ]; then
  # shellcheck source=/dev/null
  if [ -f /home/vagrant/scripts/common/lib-charts.sh ]; then
    source /home/vagrant/scripts/common/lib-charts.sh
    CILIUM_CHART_TGZ="$(chart cilium)"
  fi
fi
[ -f "${CILIUM_CHART_TGZ}" ] || {
  echo "ERROR: cilium chart archive not found (set CILIUM_CHART_TGZ)" >&2
  exit 1
}

# D-CILIUM-BPFFS-UNIT: no mount unit — systemd mounts /sys/fs/bpf as an API file system
# and refuses a sys-fs-bpf.mount for it (systemd 259, 2026-11-28). The check is never
# skippable on --apply (fail closed); tests override FINDMNT with a stub.
if ! "${FINDMNT}" -rn -t bpf -T /sys/fs/bpf >/dev/null 2>&1; then
  if [ "${MODE}" = "dry-run" ]; then
    echo "WARN: /sys/fs/bpf is not currently mounted as type bpf (systemd normally mounts it at boot)" >&2
  else
    echo "ERROR: /sys/fs/bpf is not mounted as type bpf; aborting before disabling bpf.autoMount" >&2
    exit 1
  fi
fi

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
tar xzf "${CILIUM_CHART_TGZ}" -C "${WORK}"

# D-CILIUM-RECONCILE-BASE: read live user-supplied values and deep-merge only the hardening
# overlay via yq v4 so existing settings the overlay does not name (e.g. IPAM, operator.replicas)
# survive without --reuse-values. The ambient baseline keys (kubeProxyReplacement, routingMode,
# tunnelProtocol, ...) are named by the overlay and therefore win over live values; see
# D-CILIUM-ROUTING-GUARD below. Cost: requires mikefarah/yq v4; escape: pass a hand-merged
# values file directly to `helm upgrade cilium ... -f <file>`.
"${HELM}" get values cilium -n kube-system -o yaml > "${WORK}/live-values.yaml"
if ! "${YQ}" '.' "${WORK}/live-values.yaml" >/dev/null 2>&1; then
  echo "ERROR: failed to parse live cilium values from helm get values" >&2
  exit 1
fi
if [ "$("${YQ}" 'tag' "${WORK}/live-values.yaml")" = "!!null" ]; then
  printf '{}\n' > "${WORK}/live-values.yaml"
fi

cat > "${WORK}/hardening-overlay.yaml" <<'EOF'
bpf:
  autoMount:
    enabled: false
podSecurityContext:
  seccompProfile:
    type: RuntimeDefault
securityContext:
  seLinuxOptions: null
envoy:
  podSecurityContext:
    seccompProfile:
      type: RuntimeDefault
    runAsUser: 0
    runAsGroup: 10100
  securityContext:
    seLinuxOptions: null
  extraHostPathMounts:
    - name: bpf-maps
      mountPath: /sys/fs/bpf
      hostPath: /sys/fs/bpf
      hostPathType: DirectoryOrCreate
      readOnly: false
      mountPropagation: HostToContainer
hubble:
  # D-CILIUM-RO-ROOTFS: match 03-cni-install.sh — read-only rootfs (KSV014) on relay, ui frontend/backend
  # and operator. Cost: an image writing outside /tmp or /var/run/cilium fails; escape hatch: remove the keys.
  relay:
    securityContext:
      readOnlyRootFilesystem: true
    # gops cell is fatal without a writable GOPS_CONFIG_DIR (/home/gops) under a read-only rootfs.
    extraVolumes:
      - name: gops
        emptyDir:
          sizeLimit: 16Mi
    extraVolumeMounts:
      - name: gops
        mountPath: /home/gops
  ui:
    securityContext:
      runAsNonRoot: true
      seccompProfile:
        type: RuntimeDefault
    frontend:
      securityContext:
        capabilities:
          drop:
            - ALL
        readOnlyRootFilesystem: true
    backend:
      securityContext:
        capabilities:
          drop:
            - ALL
        readOnlyRootFilesystem: true
operator:
  securityContext:
    readOnlyRootFilesystem: true
  podSecurityContext:
    seccompProfile:
      type: RuntimeDefault
    runAsNonRoot: true
    runAsUser: 10100
    runAsGroup: 10100
  # D-CILIUM-OP-RUNDIR: match 03-cni-install.sh — mount writable /var/run/cilium for non-root
  # 10100 operator Hive shell.sock (chart 1.20.5 omits it; scratch /var/run is 0:0 0755).
  # Cost: 16Mi-bounded pod-local emptyDir; escape hatch: remove extraVolumes/extraVolumeMounts.
  extraVolumes:
    - name: cilium-run
      emptyDir:
        sizeLimit: 16Mi
    - name: gops
      emptyDir:
        sizeLimit: 16Mi
  extraVolumeMounts:
    - name: cilium-run
      mountPath: /var/run/cilium
    - name: gops
      mountPath: /home/gops
# D-CA-CILIUM-GW-OFF: match fresh bootstrap — Cilium's Gateway API controller is unused and
# its operator Secret rule renders whenever it is enabled. Escape hatch: enabled: true.
gatewayAPI:
  enabled: false
tls:
  secretSync:
    enabled: false
# D-AMBIENT-CILIUM-COMPAT (#128, R452): match 03-cni-install.sh — the Istio ambient coexistence baseline.
# Cost: no change on a conforming cluster, but on a drifted one converging routingMode,
# tunnelProtocol or kubeProxyReplacement is a full datapath change (agent restart, dropped
# connections); D-CILIUM-ROUTING-GUARD below refuses it unless --allow-routing-change is given.
kubeProxyReplacement: true
cni:
  exclusive: false
socketLB:
  hostNamespaceOnly: true
routingMode: tunnel
tunnelProtocol: vxlan
EOF

# D-CILIUM-ROUTING-GUARD (#128): the overlay names routing-mode, tunnel-protocol and
# kube-proxy-replacement, so a drifted live cluster would be re-plumbed by an otherwise routine
# hardening run. Compare the live cilium-config with the overlay first and refuse (dry-run too,
# so the operator learns before --apply) unless --allow-routing-change is passed. An unreadable
# live value also refuses (fail closed). Cost: one extra kubectl read; escape hatch:
# --allow-routing-change after reviewing the dry-run diff.
for pair in routing-mode:routingMode tunnel-protocol:tunnelProtocol kube-proxy-replacement:kubeProxyReplacement; do
  cm_key="${pair%%:*}"
  values_key="${pair##*:}"
  want="$("${YQ}" -r ".${values_key}" "${WORK}/hardening-overlay.yaml")"
  live_cfg="$("${KUBECTL}" -n kube-system get cm cilium-config -o "jsonpath={.data.${cm_key}}" 2>/dev/null || true)"
  if [ "${live_cfg}" != "${want}" ] && [ "${ALLOW_ROUTING_CHANGE}" != "true" ]; then
    echo "ERROR: D-CILIUM-ROUTING-GUARD: live cilium-config ${cm_key}='${live_cfg}' differs from overlay ${values_key}='${want}'." >&2
    echo "Converging it is a full datapath change. Review the diff, then rerun with --allow-routing-change." >&2
    exit 1
  fi
done

"${YQ}" eval-all '. as $item ireduce ({}; . * $item)' "${WORK}/live-values.yaml" "${WORK}/hardening-overlay.yaml" > "${WORK}/merged-values.yaml"

# D-1023-MINOR-GUARD (#1023, #1022): the supported path is one minor at a time (1.19 -> 1.20) with the upstream
# pre-flight and --set upgradeCompatibility=<initial installed minor>; none of it is automatic here, so refuse
# --apply otherwise (dry-run only warns). The live minor comes from `helm list` and a stored
# upgradeCompatibility from the live values read above; a stored value is preserved so a later hop never
# overwrites it. Unreadable or unparsable input fails closed. Cost: an extra flag pair on a minor bump; escape
# hatch: run `helm upgrade` by hand as in the header.
minor_of() { printf '%s' "$1" | sed -n -E 's/^[^0-9]*([0-9]+\.[0-9]+)\..*$/\1/p'; }
minor_num() { printf '%s' "$1" | awk -F. '{ print $1 * 1000 + $2 }'; }
HELM_COMPAT_ARGS=()
INITIAL_COMPAT=""
LIVE_CHART="$("${HELM}" list -n kube-system -f '^cilium$' -o json 2>/dev/null | "${YQ}" -r '.[0].chart // ""' 2>/dev/null || true)"
LIVE_MINOR="$(minor_of "${LIVE_CHART#cilium-}")"
TARGET_MINOR="$(minor_of "${CILIUM_VERSION}")"
STORED_COMPAT="$("${YQ}" -r '.upgradeCompatibility // ""' "${WORK}/live-values.yaml")"
if [ -n "${UPGRADE_COMPAT}" ] && [[ ! "${UPGRADE_COMPAT}" =~ ^[0-9]+\.[0-9]+$ ]]; then
  echo "ERROR: --upgrade-compatibility must be <major>.<minor> (got '${UPGRADE_COMPAT}')" >&2
  exit 1
fi
guard_fail() {
  if [ "${MODE}" = "apply" ]; then
    echo "ERROR: D-1023-MINOR-GUARD: $1" >&2
    exit 1
  fi
  echo "WARN: D-1023-MINOR-GUARD: $1 (--apply would refuse)" >&2
}
if [ -z "${TARGET_MINOR}" ]; then
  guard_fail "cannot parse the target minor from CILIUM_VERSION='${CILIUM_VERSION}'"
elif [ -z "${LIVE_MINOR}" ]; then
  guard_fail "cannot determine the live cilium chart version from helm list (got '${LIVE_CHART}')"
elif [ -n "${STORED_COMPAT}" ] && [[ ! "${STORED_COMPAT}" =~ ^[0-9]+\.[0-9]+$ ]]; then
  guard_fail "live values carry an unparsable upgradeCompatibility '${STORED_COMPAT}'"
elif [ "$(minor_num "${TARGET_MINOR}")" -lt "$(minor_num "${LIVE_MINOR}")" ]; then
  guard_fail "target ${CILIUM_VERSION} is older than live chart ${LIVE_CHART}; downgrades are unsupported"
elif [ "${TARGET_MINOR}" = "${LIVE_MINOR}" ]; then
  if [ "${PREFLIGHT_DONE}" = "true" ] || [ -n "${UPGRADE_COMPAT}" ]; then
    guard_fail "live chart ${LIVE_CHART} is on the target minor ${TARGET_MINOR}; --preflight-done and --upgrade-compatibility only apply to a minor upgrade"
  else
    INITIAL_COMPAT="${STORED_COMPAT}"
  fi
elif [ "$(minor_num "${TARGET_MINOR}")" -ne "$(( $(minor_num "${LIVE_MINOR}") + 1 ))" ]; then
  guard_fail "live chart ${LIVE_CHART} -> target ${CILIUM_VERSION} skips a minor; upgrade one minor at a time"
elif [ "${PREFLIGHT_DONE}" != "true" ]; then
  guard_fail "live chart ${LIVE_CHART} -> target ${CILIUM_VERSION} is a minor upgrade; run the pre-flight (see header) and pass --preflight-done"
elif [ -n "${STORED_COMPAT}" ]; then
  if [ -n "${UPGRADE_COMPAT}" ] && [ "${UPGRADE_COMPAT}" != "${STORED_COMPAT}" ]; then
    guard_fail "--upgrade-compatibility ${UPGRADE_COMPAT} conflicts with the upgradeCompatibility ${STORED_COMPAT} stored in the live release values"
  else
    INITIAL_COMPAT="${STORED_COMPAT}"
  fi
elif [ -z "${UPGRADE_COMPAT}" ]; then
  guard_fail "the live release values carry no upgradeCompatibility; pass --upgrade-compatibility <initial installed minor>"
elif [ "$(minor_num "${UPGRADE_COMPAT}")" -gt "$(minor_num "${LIVE_MINOR}")" ]; then
  guard_fail "--upgrade-compatibility ${UPGRADE_COMPAT} is newer than the live minor ${LIVE_MINOR}; it names the initial installed minor"
else
  INITIAL_COMPAT="${UPGRADE_COMPAT}"
fi
if [ -n "${INITIAL_COMPAT}" ]; then
  HELM_COMPAT_ARGS=(--set-string "upgradeCompatibility=${INITIAL_COMPAT}")
fi

if [ "${MODE}" = "dry-run" ]; then
  echo "=== Values diff (live vs merged hardening overlay) ==="
  diff_rc=0
  diff -u "${WORK}/live-values.yaml" "${WORK}/merged-values.yaml" || diff_rc=$?
  if [ "${diff_rc}" -gt 1 ]; then
    echo "ERROR: diff failed with exit code ${diff_rc}" >&2
    exit "${diff_rc}"
  fi
  echo "=== Dry-run Cilium upgrade (server-side) ==="
  "${HELM}" upgrade cilium "${WORK}/cilium" -n kube-system --version "${CILIUM_VERSION}" -f "${WORK}/merged-values.yaml" ${HELM_COMPAT_ARGS[@]+"${HELM_COMPAT_ARGS[@]}"} --dry-run=server
  exit 0
fi

PREV_REV="$("${HELM}" list -n kube-system -f '^cilium$' -o json | "${YQ}" -r '.[0].revision // ""')"
if [[ ! "${PREV_REV}" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: could not determine current cilium Helm revision (got '${PREV_REV}')" >&2
  exit 1
fi

echo "=== Applying Cilium hardening upgrade (previous revision=${PREV_REV}) ==="
apply_failed=false
if ! "${HELM}" upgrade cilium "${WORK}/cilium" -n kube-system --version "${CILIUM_VERSION}" -f "${WORK}/merged-values.yaml" ${HELM_COMPAT_ARGS[@]+"${HELM_COMPAT_ARGS[@]}"}; then
  apply_failed=true
else
  for res in ds/cilium ds/cilium-envoy deploy/cilium-operator deploy/hubble-relay deploy/hubble-ui; do
    if ! "${KUBECTL}" -n kube-system rollout status "${res}" --timeout=180s; then
      apply_failed=true
      break
    fi
  done
  if [ "${apply_failed}" = "false" ] && command -v "${CILIUM_CLI}" >/dev/null 2>&1; then
    if ! "${CILIUM_CLI}" status --wait --wait-duration 120s; then
      apply_failed=true
    fi
  fi
fi

if [ "${apply_failed}" = "true" ]; then
  echo "ERROR: Cilium hardening upgrade/rollout failed; not auto-rolling back CNI." >&2
  echo "To roll back manually, run:" >&2
  echo "  helm rollback cilium ${PREV_REV} -n kube-system --wait" >&2
  exit 1
fi
