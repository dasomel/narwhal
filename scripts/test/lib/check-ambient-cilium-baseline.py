#!/usr/bin/env python3
"""R452 (#128, D-AMBIENT-CILIUM-COMPAT): pin the Istio ambient / Cilium coexistence baseline.

Static only. Pins (1) the Cilium settings ambient coexistence needs, explicit and equal in the
bootstrap installer and the reconcile overlay; (2) ambient profile + istio-cni in bootstrap and
GitOps; (3) an HBONE TCP 15008 allow in every ambient-enrolled namespace that has an ingress
default-deny; (4) every namespace the repo leaves out of ambient has a reason in
docs/common/ambient-cilium-baseline.md.
"""

from __future__ import annotations

import argparse
import importlib.util
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
CNI = "scripts/cluster/03-cni-install.sh"
OPS = "scripts/ops/reconcile-cilium-hardening.sh"
ISTIO = "scripts/cluster/09-istio-ambient.sh"
DOC = "docs/common/ambient-cilium-baseline.md"
GITOPS_ISTIO = ("istiod", "istio-cni")
# key -> required value, in both the installer and the reconcile overlay.
CILIUM_REQUIRED = {
    "kubeProxyReplacement": "true",
    "socketLB.hostNamespaceOnly": "true",
    "cni.exclusive": "false",
    "routingMode": "tunnel",
    "tunnelProtocol": "vxlan",
}
# Namespaces deliberately outside ambient. The doc must list each with a reason.
EXCLUDED = ("dev", "iam", "istio-system", "kube-system", "security-system", "chaos-testing", "nfs-quota-agent")

_spec = importlib.util.spec_from_file_location("netpol", ROOT / "scripts/test/lib/check-ambient-netpol.py")
netpol = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(netpol)  # type: ignore[union-attr]


def load() -> dict:
    inputs = {name: (ROOT / name).read_text() for name in (CNI, OPS, ISTIO, DOC)}
    for app in GITOPS_ISTIO:
        path = f"gitops/charts/narwhal-apps/templates/{app}.yaml"
        inputs[path] = (ROOT / path).read_text()
    inputs["docs"] = netpol.documents(ROOT)
    return inputs


def flatten(node: object, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(node, dict):
        for key, val in node.items():
            out.update(flatten(val, f"{prefix}.{key}" if prefix else str(key)))
    else:
        out[prefix] = str(node).lower() if isinstance(node, bool) else str(node)
    return out


def installer_sets(text: str) -> dict[str, str]:
    block = text.split("cilium install", 1)[-1].split("\n\n", 1)[0]
    return dict(re.findall(r"--set\s+([A-Za-z0-9_.]+)=(\S+)", block))


def overlay_sets(text: str) -> dict[str, str]:
    parts = text.split("cat > \"${WORK}/hardening-overlay.yaml\" <<'EOF'\n", 1)
    if len(parts) != 2:
        return {}
    return flatten(yaml.safe_load(parts[1].split("\nEOF\n", 1)[0]) or {})


def ambient_namespaces(text: str) -> list[str]:
    m = re.search(r"^AMBIENT_NAMESPACES=\(\n(.*?)\n\)", text, re.S | re.M)
    return m.group(1).split() if m else []


def validate(inputs: dict) -> list[str]:
    problems: list[str] = []
    boot, ops = installer_sets(inputs[CNI]), overlay_sets(inputs[OPS])
    for key, want in CILIUM_REQUIRED.items():
        if boot.get(key) != want:
            problems.append(f"{CNI}: Cilium {key} must be explicitly {want} (got {boot.get(key)!r})")
        if ops.get(key) != want:
            problems.append(f"{OPS}: parity - overlay {key} must be {want} like the installer (got {ops.get(key)!r})")
    if boot.get("bpf.masquerade", "false") != "false":
        problems.append(f"{CNI}: bpf.masquerade must stay unset/false (chart default; not part of the ambient baseline)")

    istio = inputs[ISTIO]
    if istio.count("profile: ambient") < 2:
        problems.append(f"{ISTIO}: istiod and istio-cni values must both set profile: ambient")
    if "cni:\n  ambient:\n    enabled: true" not in istio:
        problems.append(f"{ISTIO}: istio-cni values must set cni.ambient.enabled true")
    for app in GITOPS_ISTIO:
        text = inputs[f"gitops/charts/narwhal-apps/templates/{app}.yaml"]
        if not re.search(r"^\s+profile: ambient$", text, re.M):
            problems.append(f"gitops {app}.yaml: profile must be ambient")
    if not re.search(r"cni:\n\s+ambient:\n\s+enabled: true", inputs["gitops/charts/narwhal-apps/templates/istio-cni.yaml"]):
        problems.append("gitops istio-cni.yaml: cni.ambient.enabled must be true")

    enrolled = ambient_namespaces(istio)
    policies = [d for d in inputs["docs"] if d.get("kind") == "NetworkPolicy"]
    for ns in enrolled:
        mine = [p for p in policies if p["metadata"].get("namespace") == ns]
        if any(netpol.default_deny(p) or netpol.baseline_default_deny(p) for p in mine) and not any(
            netpol.tcp_hbone(rule)
            for p in mine for rule in (p.get("spec", {}).get("ingress") or [])
        ):
            problems.append(f"{ns}: ambient namespace has an ingress default-deny but no TCP 15008 allow")

    doc = inputs[DOC]
    for ns in EXCLUDED:
        row = re.search(rf"^\|\s*`{re.escape(ns)}`\s*\|\s*excluded\s*\|\s*(\S.*?)\s*\|\s*$", doc, re.M)
        if not row:
            problems.append(f"{DOC}: excluded namespace {ns} needs a '| `{ns}` | excluded | reason |' row")
        if ns in enrolled:
            problems.append(f"{ns}: listed as excluded but enrolled by {ISTIO}")
    for ns in enrolled:
        if not re.search(rf"^\|\s*`{re.escape(ns)}`\s*\|\s*enrolled\s*\|", doc, re.M):
            problems.append(f"{DOC}: enrolled namespace {ns} missing from the inventory")
    return problems


def mutate(inputs: dict, path: str, old: str, new: str) -> dict:
    assert old in inputs[path], f"mutation anchor missing in {path}: {old!r}"
    copy = dict(inputs)
    copy[path] = inputs[path].replace(old, new, 1)
    return copy


def strip_hbone(inputs: dict) -> dict:
    copy = dict(inputs)
    docs = []
    for d in inputs["docs"]:
        if d.get("kind") == "NetworkPolicy" and d["metadata"].get("namespace") == "database":
            d = yaml.safe_load(yaml.safe_dump(d))
            for rule in d.get("spec", {}).get("ingress") or []:
                rule["ports"] = [p for p in rule.get("ports", []) if str(p.get("port")) != "15008"]
        docs.append(d)
    copy["docs"] = docs
    return copy


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    inputs = load()
    problems = validate(inputs)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    if args.mutation_verify:
        gi = "gitops/charts/narwhal-apps/templates/istio-cni.yaml"
        cases = [
            (mutate(inputs, CNI, "--set socketLB.hostNamespaceOnly=true", "--set socketLB.hostNamespaceOnly=false"), "socketLB.hostNamespaceOnly must be explicitly true"),
            (mutate(inputs, CNI, "--set cni.exclusive=false", "--set cni.exclusive=true"), "cni.exclusive must be explicitly false"),
            (mutate(inputs, CNI, "--set kubeProxyReplacement=true", "--set kubeProxyReplacement=false"), "kubeProxyReplacement must be explicitly true"),
            (mutate(inputs, CNI, "--set routingMode=tunnel", "--set routingMode=native"), "routingMode must be explicitly tunnel"),
            (mutate(inputs, OPS, "socketLB:\n  hostNamespaceOnly: true", "socketLB:\n  hostNamespaceOnly: false"), "parity - overlay socketLB.hostNamespaceOnly"),
            (mutate(inputs, CNI, "--set tunnelProtocol=vxlan", "--set tunnelProtocol=vxlan --set bpf.masquerade=true"), "bpf.masquerade must stay unset/false"),
            (mutate(inputs, ISTIO, "profile: ambient\n# D-MESH", "profile: default\n# D-MESH"), "must both set profile: ambient"),
            (mutate(inputs, gi, "        profile: ambient", "        profile: default"), "istio-cni.yaml: profile must be ambient"),
            (strip_hbone(inputs), "database: ambient namespace has an ingress default-deny but no TCP 15008 allow"),
            (mutate(inputs, DOC, "| `iam` | excluded |", "| `iam` | enrolled |"), "excluded namespace iam needs"),
        ]
        for mutated, expected in cases:
            if not any(expected in issue for issue in validate(mutated)):
                raise AssertionError(f"mutation not detected: expected {expected!r}")
        print(f"PASS: {len(cases)} mutations rejected (Cilium settings, parity, ambient profile, HBONE allow, exclusion reasons)")
    else:
        print("PASS: ambient/Cilium baseline pinned (settings, parity, profile, HBONE allow, exclusion inventory)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
