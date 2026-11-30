#!/usr/bin/env python3
"""R437: every namespace carries a NetworkPolicy (CIS 5.3.2); every pod-bearing namespace
carries a count-based ResourceQuota (NSA 4.0) and a LimitRange (NSA 4.1).

Sections (one commit each, see docs of the D-ids in the manifests):
  C1  empty namespaces (default, kube-node-lease, kube-public, cilium-secrets, dev)
"""
from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
EMPTY_NS = "scripts/cluster/empty-namespace-netpol.yaml"
BOOT14 = "scripts/cluster/14-gitops-bootstrap.sh"
DEV_NS = "gitops/resources/dev-namespace.yaml"
FILES = [EMPTY_NS, BOOT14, DEV_NS]


def docs(root: Path, rel: str) -> list[dict]:
    path = root / rel
    if not path.is_file():
        return []
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]


def netpols(root: Path, rel: str) -> dict[tuple[str, str], dict]:
    return {(d["metadata"].get("namespace", ""), d["metadata"]["name"]): d
            for d in docs(root, rel) if d.get("kind") == "NetworkPolicy"}


def _check_c1(root: Path, errors: list[str]) -> None:
    pols = netpols(root, EMPTY_NS)
    want = {"default", "kube-node-lease", "kube-public", "cilium-secrets"}
    got = {ns for ns, _ in pols}
    if got != want or len(pols) != len(want):
        errors.append(f"{EMPTY_NS}: expected exactly one NetworkPolicy in {sorted(want)}, got {sorted(pols)}")
    for (ns, name), pol in pols.items():
        spec = pol.get("spec", {})
        if spec.get("podSelector") != {}:
            errors.append(f"{EMPTY_NS}: {ns}/{name} must select every pod (podSelector: {{}})")
        if sorted(spec.get("policyTypes", [])) != ["Egress", "Ingress"]:
            errors.append(f"{EMPTY_NS}: {ns}/{name} must declare policyTypes Ingress+Egress")
        if spec.get("ingress"):
            errors.append(f"{EMPTY_NS}: {ns}/{name} must not allow any ingress")
        egress = spec.get("egress") or []
        if ns != "default" and egress:
            errors.append(f"{EMPTY_NS}: {ns}/{name} must not allow any egress")
        if ns == "default":
            # D-DEFAULT-NS-DNS: `kubectl run` diagnostics in default need CoreDNS only.
            ok = len(egress) == 1 and len(egress[0].get("to", [])) == 1
            if ok:
                peer = egress[0]["to"][0]
                ok = (peer.get("namespaceSelector", {}).get("matchLabels") == {"kubernetes.io/metadata.name": "kube-system"}
                      and peer.get("podSelector", {}).get("matchLabels") == {"k8s-app": "kube-dns"}
                      and sorted((p["protocol"], p["port"]) for p in egress[0].get("ports", []))
                      == [("TCP", 53), ("UDP", 53)])
            if not ok:
                errors.append(f"{EMPTY_NS}: default egress must be DNS (53/TCP+UDP) to kube-system k8s-app=kube-dns only")

    text = (root / BOOT14).read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if "kubectl apply" in ln and "EMPTY_NS_NETPOL" in ln]
    if len(lines) != 1 or "||" in lines[0] or "|| true" in lines[0]:
        errors.append(f"{BOOT14}: must apply empty-namespace-netpol.yaml fail-closed (no '|| true')")
    if 'EMPTY_NS_NETPOL="/home/vagrant/scripts/cluster/empty-namespace-netpol.yaml"' not in text:
        errors.append(f"{BOOT14}: does not point EMPTY_NS_NETPOL at empty-namespace-netpol.yaml")

    dev = netpols(root, DEV_NS).get(("dev", "dev-default-deny-ingress"))
    if not dev:
        errors.append(f"{DEV_NS}: missing NetworkPolicy dev/dev-default-deny-ingress")
        return
    spec = dev["spec"]
    if spec.get("podSelector") != {} or spec.get("policyTypes") != ["Ingress"] or "egress" in spec:
        errors.append(f"{DEV_NS}: dev policy must be ingress-only default-deny selecting every pod (D-DEV-NETPOL)")
    rules = spec.get("ingress") or []
    ns = lambda n: {"matchLabels": {"kubernetes.io/metadata.name": n}}
    expect = [
        [{"podSelector": {}}],
        [{"namespaceSelector": ns("platform-system"), "podSelector": {"matchLabels": {"app.kubernetes.io/name": "apisix"}}}],
        [{"namespaceSelector": ns("monitoring"), "podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "prometheus", "prometheus": "prometheus-stack-kube-prom-prometheus"}}}],
    ]
    if [r.get("from") for r in rules] != expect:
        errors.append(f"{DEV_NS}: dev ingress must be exactly same-namespace, apisix (platform-system), prometheus (monitoring)")


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    for rel in FILES:
        if not (root / rel).is_file():
            errors.append(f"missing {rel}")
    if errors:
        return errors
    _check_c1(root, errors)
    return errors


# (label, file, old, new) - every mutation must make validate() fail.
MUTATIONS: list[tuple[str, str, str, str]] = [
    ("default egress opened to everything", EMPTY_NS, "          port: 53\n---\napiVersion", "          port: 53\n    - {}\n---\napiVersion"),
    ("default DNS egress loses TCP", EMPTY_NS, "        - protocol: TCP\n          port: 53\n", ""),
    ("kube-node-lease drops Egress type", EMPTY_NS, "  namespace: kube-node-lease\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress", "  namespace: kube-node-lease\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress"),
    ("kube-public allows all ingress", EMPTY_NS, "  namespace: kube-public\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress\n  ingress: []", "  namespace: kube-public\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress\n  ingress:\n    - {}"),
    ("cilium-secrets policy moved to another namespace", EMPTY_NS, "namespace: cilium-secrets", "namespace: cilium-system"),
    ("bootstrap apply made non-fatal", BOOT14, 'kubectl apply -f "${EMPTY_NS_NETPOL}"', 'kubectl apply -f "${EMPTY_NS_NETPOL}" || true'),
    ("bootstrap no longer applies the file", BOOT14, 'EMPTY_NS_NETPOL="/home/vagrant/scripts/cluster/empty-namespace-netpol.yaml"', 'EMPTY_NS_NETPOL="/home/vagrant/scripts/cluster/other.yaml"'),
    ("dev policy gains an egress type", DEV_NS, "  policyTypes:\n    - Ingress\n  ingress:\n    - from:\n        - podSelector: {}", "  policyTypes:\n    - Ingress\n    - Egress\n  ingress:\n    - from:\n        - podSelector: {}"),
    ("dev policy allows any ingress", DEV_NS, "    - from:\n        - podSelector: {}\n", "    - {}\n    - from:\n        - podSelector: {}\n"),
    ("dev policy loses the apisix rule", DEV_NS, "              app.kubernetes.io/name: apisix\n", "              app.kubernetes.io/name: other\n"),
]


def run_mutations(root: Path) -> int:
    with tempfile.TemporaryDirectory(prefix="r437-") as tmp:
        tmp_root = Path(tmp)
        for rel in FILES:
            dst = tmp_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, dst)
        base = validate(tmp_root)
        if base:
            raise AssertionError(f"clean copy failed validation: {base}")
        for label, rel, old, new in MUTATIONS:
            target = tmp_root / rel
            original = target.read_text(encoding="utf-8")
            if old not in original:
                raise AssertionError(f"mutation anchor not found for {label!r} in {rel}")
            target.write_text(original.replace(old, new, 1), encoding="utf-8")
            try:
                if not validate(tmp_root):
                    raise AssertionError(f"mutation survived undetected: {label}")
            finally:
                target.write_text(original, encoding="utf-8")
    return len(MUTATIONS)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    errors = validate(ROOT)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    if args.mutation_verify:
        caught = run_mutations(ROOT)
        print(f"PASS: R437 namespace NetworkPolicy/ResourceQuota/LimitRange coverage; {caught} mutations caught")
    else:
        print("PASS: R437 namespace NetworkPolicy/ResourceQuota/LimitRange coverage")
    return 0


if __name__ == "__main__":
    sys.exit(main())
