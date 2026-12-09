#!/bin/bash
set -euo pipefail

# D-1001-PHASE1-MARKER: Phase 1 completion marker, the Phase 1 twin of phase2-complete.
# Vagrantfile runs `clear` as the first Phase 1 provisioner and `set` as the last one of every
# node role, so the marker exists only when every Phase 1 provisioner in between succeeded:
# Vagrant stops at the first failing provisioner and never reaches `set`. scripts/up.sh reads it
# on every node before starting Phase 2 (a Ready node alone says nothing about 04-addons).
# Idempotent. Escape hatch: delete the file and re-run scripts/up.sh to force a re-provision.
PHASE1_MARKER="/var/lib/narwhal/phase1-complete"  # keep identical to PHASE1_MARKER in scripts/up.sh

case "${1:-}" in
  clear)
    rm -f "${PHASE1_MARKER}"
    ;;
  set)
    mkdir -p "$(dirname "${PHASE1_MARKER}")"
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "${PHASE1_MARKER}"
    echo "Phase 1 complete marker written: ${PHASE1_MARKER}"
    ;;
  *)
    echo "usage: $0 clear|set" >&2
    exit 2
    ;;
esac
