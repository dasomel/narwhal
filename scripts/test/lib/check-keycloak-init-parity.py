#!/usr/bin/env python3
"""R485 (D-KC-INIT-PARITY): the 11-keycloak.sh init-image parity guard behaves and sits in the right order.

Behaviour (real bash, stub kubectl): no CR -> pass, same image -> pass, other image -> exit 1,
KEYCLOAK_SKIP_INIT_PARITY=1 -> pass, kubectl API error -> fail closed.
Order: all CRD applies, then the guard, then the operator manifest apply (the 26.5.7 CRD serves only
v2alpha1, so the CRDs must land before a v2beta1 CR is read; the operator must not start before parity).
"""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/cluster/11-keycloak.sh"
PINNED = "quay.io/keycloak/keycloak:26.8.2"
CRD_APPLY = "kubectl apply -f \"$(manifest keycloak-keycloaksamlclients.k8s.keycloak.org-v1.yml)\""
OPERATOR_APPLY = 'kubectl apply -n iam -f "$(manifest keycloak-kubernetes.yml)"'
GUARD_RE = re.compile(r'^EXISTING_INIT_IMAGE=.*?^fi$', re.S | re.M)
STUB = """#!/bin/bash
[ "${STUB_FAIL:-0}" = "1" ] && { echo "Unable to connect to the server" >&2; exit 1; }
printf '%s' "${STUB_IMAGE:-}"
"""


def guard_block(text):
    m = GUARD_RE.search(text)
    return m.group(0) if m else None


def run_guard(block, image, env_extra=None, fail=False):
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp) / "kubectl"
        stub.write_text(STUB)
        stub.chmod(0o755)
        script = Path(tmp) / "guard.sh"
        script.write_text('set -euo pipefail\nKEYCLOAK_VERSION=26.8.2\n' + block + '\necho GUARD_PASSED\n')
        env = {"PATH": f"{tmp}:/usr/bin:/bin", "STUB_IMAGE": image, "STUB_FAIL": "1" if fail else "0"}
        env.update(env_extra or {})
        p = subprocess.run(["/bin/bash", str(script)], env=env, capture_output=True, text=True)
        return p.returncode, p.stdout


def check(text):
    errors = []
    block = guard_block(text)
    if block is None:
        return ["D-KC-INIT-PARITY guard block (EXISTING_INIT_IMAGE ... fi) missing"]
    if "--ignore-not-found" not in block or "|| true" in block or "2>/dev/null" in block:
        errors.append("guard must read the CR with --ignore-not-found and no error suppression (fail closed)")
    cases = [
        ("no CR passes", dict(image=""), 0),
        ("same image passes", dict(image=PINNED), 0),
        ("different image exits 1", dict(image="quay.io/keycloak/keycloak:26.5.7"), 1),
        ("bypass var passes", dict(image="quay.io/keycloak/keycloak:26.5.7", env_extra={"KEYCLOAK_SKIP_INIT_PARITY": "1"}), 0),
        ("kubectl API error fails closed", dict(image="", fail=True), None),
    ]
    for label, kw, want in cases:
        rc, out = run_guard(block, **kw)
        if want == 0 and not (rc == 0 and "GUARD_PASSED" in out):
            errors.append(f"{label}: rc={rc}")
        elif want == 1 and rc != 1:
            errors.append(f"{label}: rc={rc}")
        elif want is None and (rc == 0 or "GUARD_PASSED" in out):
            errors.append(f"{label}: guard passed on a kubectl error")
    crd = text.rfind(CRD_APPLY)
    first_crd = text.find('kubectl apply -f "$(manifest keycloak-keycloaks.k8s.keycloak.org-v1.yml)"')
    guard = text.find(block)
    operator = text.find(OPERATOR_APPLY)
    if min(crd, first_crd, operator) < 0:
        errors.append("CRD or operator apply line missing")
    elif not (crd < guard < operator):
        errors.append("guard must run after the last CRD apply and before the operator manifest apply")
    return errors


def main():
    text = SCRIPT.read_text()
    errors = check(text)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    block = guard_block(text)
    mutations = [
        ("guard moved before the CRD applies", text.replace(block, "").replace(
            'kubectl apply -f "$(manifest keycloak-keycloaks.k8s.keycloak.org-v1.yml)"',
            block + '\nkubectl apply -f "$(manifest keycloak-keycloaks.k8s.keycloak.org-v1.yml)"', 1)),
        ("guard moved after the operator apply", text.replace(block, "").replace(
            OPERATOR_APPLY, OPERATOR_APPLY + "\n" + block, 1)),
        ("--ignore-not-found dropped", text.replace("--ignore-not-found \\\n  -o jsonpath='{.spec.unsupported", "\\\n  -o jsonpath='{.spec.unsupported", 1)),
        ("errors swallowed with || true", text.replace(
            "initContainers[0].image}')\"", "initContainers[0].image}' || true)\"", 1)),
        ("bypass var ignored", text.replace('"${KEYCLOAK_SKIP_INIT_PARITY:-0}" != "1"', 'true', 1)),
        ("mismatch no longer exits", text.replace("  exit 1\nfi\n\n# 2.", "  true\nfi\n\n# 2.", 1)),
        ("version comparison dropped", text.replace('!= "quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}"', '!= "x"', 1)),
    ]
    if "--mutation-verify" in sys.argv:
        for label, changed in mutations:
            assert changed != text, f"mutation target missing: {label}"
            if not check(changed):
                print(f"FAIL: mutation not rejected: {label}", file=sys.stderr)
                return 1
        print(f"PASS: R485 Keycloak init-image parity guard behaves and is ordered after CRDs, before the operator ({len(mutations)} mutations rejected)")
    else:
        print("PASS: R485 Keycloak init-image parity guard behaves and is ordered after CRDs, before the operator")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
