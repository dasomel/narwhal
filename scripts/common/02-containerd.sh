#!/bin/bash
set -euo pipefail

# D-959-OS-GUARD: refuse an unsupported OS before this script changes the node.
# shellcheck source=scripts/common/lib.sh
source /home/vagrant/scripts/common/lib.sh
require_supported_os

# Repo default, NOT a 1.7.* pin. containerd 1.7.12 ships an AppArmor profile that
# predates runc 1.3, and on Ubuntu 24.04 (runc 1.3.4) the kernel then denies runc the
# right to signal its own container init:
#
#   apparmor="DENIED" operation="signal" profile="cri-containerd.apparmor.d"
#     comm="runc" requested_mask="receive" signal=kill peer="runc"
#
# Containers cannot be killed, so pods wedge in Terminating and a database that is
# asked to stop never does. On 2026-07-26 this took out the CNPG cluster mid-Liquibase
# and blocked Phase 2 at 11-2-keycloak-config. It never showed on Vagrant because the
# 26.04 box has no 1.7.x candidate and always landed on containerd 2.x.
#
# 24.04 offers 2.2.1 and 26.04 offers 2.x, so the default is right on both. Set
# CONTAINERD_VERSION explicitly only to reproduce an old environment.
CONTAINERD_VERSION="${CONTAINERD_VERSION:-}"

echo "=== containerd ${CONTAINERD_VERSION:-<repo default>} Installation ==="

sudo apt-get update
if [ -n "${CONTAINERD_VERSION}" ]; then
  if ! sudo apt-get install -y containerd="${CONTAINERD_VERSION}"; then
    echo "containerd=${CONTAINERD_VERSION} not available in repo; installing distro default containerd..."
    sudo apt-get install -y containerd
  fi
else
  sudo apt-get install -y containerd
fi

installed_ctr="$(dpkg-query -W -f='${Version}' containerd 2>/dev/null || echo unknown)"
echo "containerd installed: ${installed_ctr}"
case "${installed_ctr}" in
  1.7.*) echo "WARN: containerd 1.7.x + runc 1.3 denies signal delivery under AppArmor;" \
              "pods will wedge in Terminating. Upgrade to 2.x." >&2 ;;
esac

# Configure containerd
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml > /dev/null

# Enable SystemdCgroup (required for K8s)
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml

# D-976-PAUSE-SOURCE: the sandbox (pause) image is pinned from ONE variable. R469 requires it to equal
# the registry.k8s.io/pause pin in scripts/airgap/images.txt (= kubeadm PauseVersion, which also feeds
# the airgap bundle and the digest table), so a kubeadm bump that moves one place and not the other
# fails CI. Not read from images.txt at run time: Phase 1 must not depend on the airgap tree being
# present or well-formed on the node. Cost: bump this line together with images.txt. Escape: none.
# Airgap keeps the original registry.k8s.io ref; certs.d hosts.toml redirects it to the mirror.
PAUSE_IMAGE="registry.k8s.io/pause:3.10.1"

# D-976-SANDBOX-PATCH: containerd 2.x has no `sandbox_image`; the key is `sandbox` under
# [plugins.'io.containerd.cri.v1.images'.pinned_images] (1.x: `sandbox_image` under grpc.v1.cri).
# The old global sed on `sandbox_image` matched nothing on 2.x and passed silently, so the pin was
# never applied (#976). Patch each key only inside its own table, then re-parse the result and
# require the pin; exit 1 when neither table is found or the value does not stick.
sudo python3 - /etc/containerd/config.toml "${PAUSE_IMAGE}" <<'PYSANDBOX'
import re, sys
path, want = sys.argv[1], sys.argv[2]
IMAGES = "[plugins.'io.containerd.cri.v1.images'.pinned_images]"
CRI1X = "[plugins.'io.containerd.grpc.v1.cri']"
KEYS = {IMAGES: ("2x", "sandbox", "'"), CRI1X: ("1x", "sandbox_image", '"')}


def scan(lines, pin=None):
    """Walk the config; with pin, rewrite the key in its own table. Returns (lines, {shape: value})."""
    out, section, seen = [], "", {}
    for line in lines:
        head = line.strip()
        if head.startswith("["):
            section = head.replace('"', "'")
        elif section in KEYS:
            shape, key, q = KEYS[section]
            m = re.match(rf"(\s*){key}\s*=\s*(['\"])(.*?)\2\s*$", line)
            if m:
                if pin:
                    line = f"{m.group(1)}{key} = {q}{pin}{q}\n"
                    m = re.match(rf"(\s*){key}\s*=\s*(['\"])(.*?)\2\s*$", line)
                seen[shape] = m.group(3)
        out.append(line)
    return out, seen


lines = open(path).read().splitlines(keepends=True)
if not scan(lines)[1]:
    print("containerd: ERROR - no pinned_images.sandbox (2.x) or sandbox_image (1.x) key found", file=sys.stderr)
    sys.exit(1)
new_lines, _ = scan(lines, want)
bad = {k: v for k, v in scan(new_lines)[1].items() if v != want}
if bad:
    print(f"containerd: ERROR - sandbox pin is not {want}: {bad}", file=sys.stderr)
    sys.exit(1)
open(path, "w").write("".join(new_lines))
print(f"containerd: sandbox image pinned to {want}")
PYSANDBOX

# D3: Enable registry config_path so containerd reads per-registry certs.d entries.
# Required for harbor.${DOMAIN} (behind APISIX, private CA) without global insecure_registries.
# Root cause: containerd 2.x (Ubuntu 26.04) uses plugin key 'io.containerd.cri.v1.images'
# and emits config_path = '' (single-quoted), while 1.7 used "io.containerd.grpc.v1.cri"
# with double-quoted empty string. The old grep/sed matched neither. Fix: use a Python
# in-place rewrite that handles both quote styles and both plugin namespaces, and covers
# ALL config_path='' occurrences (line 54 under cri.v1.images.registry and line 245
# under grpc.v1.cri.registry in the 2.x default config).
#
# "Leave already-set paths alone" was wrong, and cost the whole airgap story: Ubuntu's
# containerd 2.2.1 ships config_path = '/etc/containerd/certs.d:/etc/docker/certs.d'
# already populated, so the empty-value rewrite below never fired. containerd takes a
# SINGLE directory there — the colon form is Docker's syntax — so it looked for a
# directory literally named "certs.d:/etc/docker/certs.d", found nothing, and ignored
# every hosts.toml. The mirror served zero requests while every pull went upstream, which
# passed for a year because the internet was always reachable. Measured 2026-08-05: with
# the colon form `kubeadm config images pull` fails with "network is unreachable"; with a
# single path the same command pulls all six images from the mirror.
#
# So: normalise any value, not just an empty one. The lookbehind keeps this off
# `plugin_config_path` (NRI), which is a different setting that must keep its own value.
sudo python3 - /etc/containerd/config.toml <<'PYEOF'
import re, sys
path = sys.argv[1]
text = open(path).read()
new_text = re.sub(
    r'(?<![\w])(config_path\s*=\s*)(["\'])[^"\']*\2',
    r'\1"/etc/containerd/certs.d"',
    text
)
if new_text == text:
    # config_path line absent entirely — insert under the registry sub-section header
    # (matches both 1.7 grpc.v1.cri and 2.x cri.v1.images registry headers)
    new_text = re.sub(
        r'(\[plugins\.[\'"]io\.containerd\.(grpc\.v1\.cri|cri\.v1\.images)[\'"]\.registry\])',
        r'\1\n    config_path = "/etc/containerd/certs.d"',
        new_text
    )
    if new_text == text:
        print("containerd: WARNING — could not locate registry section to set config_path", file=sys.stderr)
        sys.exit(1)
    print("containerd: inserted config_path under registry section")
else:
    print("containerd: config_path set to /etc/containerd/certs.d")
open(path, 'w').write(new_text)
PYEOF

# D-HARBOR-NODE-CA (KISA-IMG-01): Do NOT create /etc/containerd/certs.d/harbor.${DOMAIN}/hosts.toml
# with skip_verify = true here. Phase 1 runs before Kubernetes and cert-manager exist, and no
# workload pulls from harbor.${DOMAIN} until after 08-5-registry.sh + 08-6-tls-routes.sh +
# 10-dnsmasq.sh. 08-6-tls-routes.sh (via 08-6b-harbor-containerd-tls-node.sh) installs the
# Narwhal Root CA and a verified hosts.toml (ca = ..., no skip_verify) once narwhal-wildcard-tls
# is ready, and preserves existing certs.d entries if 02-containerd.sh is re-run on an existing node.
# Cost: nodes cannot pull from harbor.${DOMAIN} until 08-6-tls-routes.sh (or join sync) runs.
# Escape hatch: run 08-6b-harbor-containerd-tls-node.sh manually on the node.

# Configure service limits
sudo mkdir -p /etc/systemd/system/containerd.service.d
cat <<EOF | sudo tee /etc/systemd/system/containerd.service.d/limits.conf
[Service]
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
Restart=always
RestartSec=5
EOF

# Restart service
sudo systemctl daemon-reload
sudo systemctl restart containerd
sudo systemctl enable containerd

#=========================================
# AIRGAP: point containerd at the mirror registry.
#
# Here, and not later, because the first thing that pulls an image is `kubeadm init` in
# 02-init-cluster.sh — by then the mirror has to already exist or the pull goes upstream
# and an isolated node just fails. --local-only configures the node this runs on, which is
# what makes it work as a provisioner step: every node does itself as it comes up, with no
# node-to-node SSH and no ordering between them.
#
# 06 rewrites the config.toml path and drops a hosts.toml per upstream registry, so the
# image references in manifests and charts stay untouched — the redirect is at the
# containerd level, which is why no chart or tag had to be rewritten for airgap.
#=========================================
if [ "${AIRGAP:-0}" = "1" ]; then
  echo "=== AIRGAP: configuring containerd mirrors ==="
  AIRGAP_REGISTRY="${AIRGAP_REGISTRY:-192.168.56.1:5001}" \
    bash /home/vagrant/scripts/airgap/06-configure-mirrors.sh --local-only
fi

echo "=== containerd Done ==="
