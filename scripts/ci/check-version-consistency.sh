#!/usr/bin/env bash
set -euo pipefail
FAIL=0

versions_md() {  # $1 = row name (exact), $2 = which version token (1-based, default 1)
  local row
  row=$(grep -E "^\| $1 \|" VERSIONS.md | head -1 | cut -d'|' -f3) || true
  echo "${row}" | grep -oE 'v?[0-9]+\.[0-9]+(\.[0-9]+)?' | sed -n "${2:-1}p" | sed 's/^v//'
}

script_pin() {  # $1 = file, $2 = variable name
  grep -E "^${2}=" "$1" | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1
}

compare() {  # $1 = label, $2 = reference value, $3 = source label, $4 = source value, $5 = reference label (default VERSIONS.md)
  echo "[$1]"
  echo "  ${5:-VERSIONS.md} : ${2:-not found}"
  echo "  $3 : ${4:-not found}"
  if [ -z "$2" ] || [ -z "$4" ]; then
    echo "  ERROR: version not found (the check must never silently skip)"
    FAIL=1
  elif [ "$2" != "$4" ]; then
    echo "  ERROR: mismatch"
    FAIL=1
  else
    echo "  OK"
  fi
  echo ""
}

echo "=== Version Sync Check ==="
echo ""
compare "Kubernetes" "$(versions_md Kubernetes)" "Vagrantfile K8S_PATCH_VERSION" \
  "$(grep -E '^K8S_PATCH_VERSION' Vagrantfile | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
# kubeadm/kubelet/kubectl are installed at K8S_PATCH_VERSION too (03-k8s-install.sh); their rows once
# drifted at 1.35.5 for weeks because only the "Kubernetes" row was compared.
for tool in kubeadm kubelet kubectl; do
  compare "${tool}" "$(versions_md "${tool}")" "Vagrantfile K8S_PATCH_VERSION" \
    "$(grep -E '^K8S_PATCH_VERSION' Vagrantfile | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
done
# Install-script fallbacks (used when a caller passes no K8S_PATCH_VERSION) must equal the Vagrantfile
# default; 03-k8s-install.sh runs on the VM and cannot read the Vagrantfile, so a literal stays there (#1056).
VAGRANT_K8S_PATCH="$(grep -E '^K8S_PATCH_VERSION' Vagrantfile | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
for f in scripts/common/03-k8s-install.sh scripts/cluster/02-init-cluster.sh; do
  compare "K8S_PATCH_VERSION fallback ${f##*/}" "${VAGRANT_K8S_PATCH}" "${f} fallback" \
    "$(grep -E '^K8S_PATCH_VERSION="\$\{K8S_PATCH_VERSION:-' "$f" | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')" "Vagrantfile K8S_PATCH_VERSION"
done
# The minor must follow the patch (derived), and the Vagrantfile minor must be the patch's minor.
compare "K8S_VERSION derivation" "yes" "03-k8s-install.sh derives K8S_VERSION from K8S_PATCH_VERSION" \
  "$(grep -qF 'K8S_VERSION="${K8S_VERSION:-${K8S_PATCH_VERSION%.*}}"' scripts/common/03-k8s-install.sh && echo yes)" "expected"
compare "Vagrantfile K8S_VERSION minor" "${VAGRANT_K8S_PATCH%.*}" "Vagrantfile K8S_VERSION" \
  "$(grep -E '^K8S_VERSION' Vagrantfile | grep -oE '[0-9]+\.[0-9]+' | head -1)" "minor of Vagrantfile K8S_PATCH_VERSION"
compare "Cilium" "$(versions_md Cilium)" "03-cni-install.sh CILIUM_VERSION" \
  "$(script_pin scripts/cluster/03-cni-install.sh CILIUM_VERSION)"
compare "Cilium CLI" "$(versions_md 'Cilium CLI')" "03-cni-install.sh CILIUM_CLI_VERSION" \
  "$(script_pin scripts/cluster/03-cni-install.sh CILIUM_CLI_VERSION)"
compare "ArgoCD" "$(versions_md ArgoCD)" "13-argocd.sh ARGOCD_VERSION" \
  "$(script_pin scripts/cluster/13-argocd.sh ARGOCD_VERSION)"
compare "Keycloak" "$(versions_md Keycloak)" "11-keycloak.sh KEYCLOAK_VERSION" \
  "$(script_pin scripts/cluster/11-keycloak.sh KEYCLOAK_VERSION)"
compare "APISIX chart" "$(versions_md APISIX 2)" "narwhal-apps apisix.yaml targetRevision" \
  "$(grep -E '^\s*targetRevision:' gitops/charts/narwhal-apps/templates/apisix.yaml | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
compare "kubelet-csr-approver chart" "$(versions_md kubelet-csr-approver 2)" "narwhal-apps kubelet-csr-approver.yaml targetRevision" \
  "$(awk '$1 == "targetRevision:" {print $2}' gitops/charts/narwhal-apps/templates/kubelet-csr-approver.yaml)"

echo "=== Summary ==="
if [ "${FAIL}" -eq 1 ]; then
  echo "One or more version mismatches detected."
  echo "Update VERSIONS.md (or the pin) so both sides agree."
  exit 1
fi
echo "All checked versions are consistent."
