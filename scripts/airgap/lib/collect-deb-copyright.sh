# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
# Sourced INSIDE the connected builder (container or node) by 07-save-apt-packages.sh, with
# the current directory set to the directory of collected .deb files. Not run on the
# air-gapped side; build_sbom.py later reads its output offline.
#
# For every <name>_<ver>_<arch>.deb writes copyright/<name>_<ver>_<arch>.copyright (the
# package's own /usr/share/doc/<pkg>/copyright, the only license declaration a .deb
# carries) -- or, when that doc dir is a symlink to another package's dir (Debian does
# this for sibling packages), copyright/<...>.copyright-link naming the target package so
# build_sbom.py can resolve it from the same bundle.
#
# D8 (narwhal#53): nothing is guessed here. A deb that yields neither a non-empty file nor a
# link makes the collection fail, so a bundle never ships a deb without license evidence.
# (awk reads to EOF on purpose: an early exit would SIGPIPE tar and, under the builder's
# `set -o pipefail`, abort the collection.)
# Needs only dpkg-deb, tar and awk, all present wherever 07 can run apt.
mkdir -p copyright
for deb in *.deb; do
  [ -e "${deb}" ] || continue
  base="${deb%.deb}"
  pkg="$(dpkg-deb -f "${deb}" Package)"
  [ -n "${pkg}" ] || { echo "ERROR: ${deb}: no Package field" >&2; exit 1; }
  doc="./usr/share/doc/${pkg}"
  link="$(dpkg-deb --fsys-tarfile "${deb}" | tar -tvf - 2>/dev/null \
          | awk -v d="${doc}" '{ for (i = 1; i < NF; i++) if ($i == d && $(i + 1) == "->") { print $(i + 2) } }')"
  if [ -n "${link}" ]; then
    printf '%s\n' "${link##*/}" > "copyright/${base}.copyright-link"
  else
    dpkg-deb --fsys-tarfile "${deb}" | tar -xOf - "${doc}/copyright" > "copyright/${base}.copyright" 2>/dev/null || true
    if [ ! -s "copyright/${base}.copyright" ]; then
      echo "ERROR: ${deb}: no ${doc}/copyright and no doc symlink; cannot record its license" >&2
      exit 1
    fi
  fi
done
