#!/usr/bin/env python3
"""R452 (#128, D-AMBIENT-CILIUM-COMPAT): pin the Istio ambient / Cilium coexistence baseline.

Static only. Pins (1) the Cilium settings ambient coexistence needs, explicit and equal in the
bootstrap installer and the reconcile overlay, plus the D-CILIUM-ROUTING-GUARD opt-in flag;
(2) ambient profile + istio-cni in bootstrap and GitOps; (3) an HBONE TCP 15008 allow in every
ambient-enrolled namespace that has an ingress default-deny (Kubernetes NetworkPolicy or Cilium
policy); (4) a namespace universe derived from the repo, every member with exactly one inventory
row in docs/common/ambient-cilium-baseline.md (enrolled with the ambient label, or excluded with a
reason); (5) every workload-level istio.io/dataplane-mode=none opt-out has a counted doc row.
"""

from __future__ import annotations

import argparse
import collections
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
NS_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
# Pod-label opt-out in YAML/values (`: none`), label commands (`=none`), JSON patches and jq/yq assignments.
OPT_OUT = re.compile(r"istio\.io(?:/|~1)dataplane-mode[\"']?\]?\s*(?:[:=]|,\s*\"value\":)\s*[\"']?none\b")
CILIUM_KINDS = ("CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy")

_spec = importlib.util.spec_from_file_location("netpol", ROOT / "scripts/test/lib/check-ambient-netpol.py")
netpol = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(netpol)  # type: ignore[union-attr]


def repo_sources() -> dict[str, str]:
    """Every gitops/ and scripts/ text source except the test suite (it mentions every namespace)."""
    found: dict[str, str] = {}
    for base, suffixes in (("gitops", {".yaml", ".yml", ".tpl"}), ("scripts", {".sh", ".yaml", ".yml", ".py"})):
        for path in sorted((ROOT / base).rglob("*")):
            rel = path.relative_to(ROOT).as_posix()
            if path.is_file() and path.suffix in suffixes and not rel.startswith("scripts/test/"):
                found[rel] = path.read_text(errors="replace")
    return found


def load() -> dict:
    inputs = {name: (ROOT / name).read_text() for name in (CNI, OPS, ISTIO, DOC)}
    for app in GITOPS_ISTIO:
        path = f"gitops/charts/narwhal-apps/templates/{app}.yaml"
        inputs[path] = (ROOT / path).read_text()
    inputs["docs"] = netpol.documents(ROOT)
    inputs["sources"] = repo_sources()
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
    m = re.search(r"^AMBIENT_NAMESPACES=\(\n(.*?)\n\)", text, re.M | re.S)
    return m.group(1).split() if m else []


def code_only(text: str) -> str:
    return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))


def shell_values(token: str, text: str) -> list[str]:
    """A literal, or the literals a simple `VAR=x` assignment or `for VAR in a b c` loop gives a $VAR."""
    token = token.strip("\"'")
    m = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", token)
    if not m:
        return [token]
    var, values = m.group(1), []
    values += re.findall(rf"^\s*(?:local\s+)?{var}=[\"']?([a-z0-9-]+)[\"']?\s*$", text, re.M)
    for loop in re.findall(rf"\bfor\s+{var}\s+in\s+([^;\n]+);", text):
        values += [word for word in loop.split() if not word.startswith("$")]
    return values


def namespace_universe(sources: dict[str, str]) -> dict[str, set[str]]:
    """Every namespace the repo creates or deploys into, with the files that say so."""
    found: dict[str, set[str]] = collections.defaultdict(set)

    def add(name: str, path: str) -> None:
        if NS_NAME.match(name):
            found[name].add(path)

    for path, raw in sources.items():
        text = code_only(raw)
        for m in re.finditer(r"kind:[ \t]*Namespace[ \t]*\n[ \t]*metadata:[ \t]*\n((?:[ \t]+.*\n|[ \t]*\n)*)", text + "\n"):
            block = m.group(1)
            first = next((line for line in block.split("\n") if line.strip()), "")
            indent = re.match(r"[ \t]*", first).group(0)
            name = re.search(rf"^{indent}name:[ \t]*[\"']?([^\s\"']+)", block, re.M)
            if name:
                add(name.group(1), path)
        for m in re.finditer(r"destination:[ \t]*\n(?:[ \t]+.*\n){0,4}?[ \t]+namespace:[ \t]*[\"']?([^\s\"']+)", text + "\n"):
            add(m.group(1), path)
        for m in re.finditer(r"'destination':\s*\{[^}]*'namespace':\s*'([^']+)'", text):
            add(m.group(1), path)
        if not path.endswith(".sh"):
            continue
        for pattern in (r"\bcreate\s+(?:ns|namespace)\s+(\S+)", r"\bensure_namespace\s+(\S+)"):
            for m in re.finditer(pattern, text):
                for name in shell_values(m.group(1), text):
                    add(name, path)
        for line in re.sub(r"\\\n\s*", " ", text).split("\n"):
            if re.search(r"\bhelm\s", line):
                for m in re.finditer(r"(?:--namespace|-n)[ =]+(\S+)", line):
                    for name in shell_values(m.group(1), text):
                        add(name, path)
        for m in re.finditer(r"\)\s+echo\s+\"([a-z0-9-]+)\s+\S+-credentials\b", text):  # s3_identity_spec
            add(m.group(1), path)
    return found


def opt_out_counts(sources: dict[str, str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for path, text in sources.items():
        n = sum(
            1 for line in text.split("\n")
            if not line.lstrip().startswith(("#", "echo ")) and OPT_OUT.search(line)
        )
        if n:
            counts[path] = n
    return counts


def cilium_default_deny(doc: dict) -> bool:
    """A Cilium policy with ingress rules selects its endpoints into default-deny unless it opts out."""
    if doc.get("kind") not in CILIUM_KINDS:
        return False
    for spec in doc.get("specs") or [doc.get("spec") or {}]:
        deny = (spec.get("enableDefaultDeny") or {}).get("ingress")
        if deny is True or ((spec.get("ingress") or spec.get("ingressDeny")) and deny is not False):
            return True
    return False


def cilium_hbone(doc: dict) -> bool:
    return any(
        str(port.get("port")) == "15008" and port.get("protocol", "TCP") in ("TCP", "ANY")
        for spec in doc.get("specs") or [doc.get("spec") or {}]
        for rule in spec.get("ingress") or []
        for to_ports in rule.get("toPorts") or []
        for port in to_ports.get("ports") or []
    )


def validate_cilium(inputs: dict) -> list[str]:
    problems: list[str] = []
    boot, ops = installer_sets(inputs[CNI]), overlay_sets(inputs[OPS])
    for key, want in CILIUM_REQUIRED.items():
        if boot.get(key) != want:
            problems.append(f"{CNI}: Cilium {key} must be explicitly {want} (got {boot.get(key)!r})")
        if ops.get(key) != want:
            problems.append(f"{OPS}: parity - overlay {key} must be {want} like the installer (got {ops.get(key)!r})")
    if boot.get("bpf.masquerade", "false") != "false":
        problems.append(f"{CNI}: bpf.masquerade must stay unset/false (chart default; not part of the ambient baseline)")
    ops_text = inputs[OPS]
    if "D-CILIUM-ROUTING-GUARD" not in ops_text or not re.search(
        r'--allow-routing-change\)\s*ALLOW_ROUTING_CHANGE="true"', ops_text
    ) or 'ALLOW_ROUTING_CHANGE}" != "true"' not in ops_text:
        problems.append(f"{OPS}: D-CILIUM-ROUTING-GUARD must refuse a routing change unless --allow-routing-change is given")
    return problems


def validate_istio(inputs: dict) -> list[str]:
    problems: list[str] = []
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
    if 'kubectl label namespace "${ns}" istio.io/dataplane-mode=ambient' not in istio:
        problems.append(f"{ISTIO}: AMBIENT_NAMESPACES must be labelled istio.io/dataplane-mode=ambient")
    return problems


def validate_hbone(inputs: dict, enrolled: list[str]) -> list[str]:
    problems: list[str] = []
    docs = inputs["docs"]
    policies = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    cilium = [d for d in docs if d.get("kind") in CILIUM_KINDS]
    for ns in enrolled:
        mine = [p for p in policies if p["metadata"].get("namespace") == ns]
        mine_cilium = [
            d for d in cilium
            if d["metadata"].get("namespace") == ns or d.get("kind") == "CiliumClusterwideNetworkPolicy"
        ]
        k8s_hbone = any(
            netpol.tcp_hbone(rule) for p in mine for rule in (p.get("spec", {}).get("ingress") or [])
        )
        if any(netpol.default_deny(p) or netpol.baseline_default_deny(p) for p in mine) and not (
            k8s_hbone or any(cilium_hbone(d) for d in mine_cilium)
        ):
            problems.append(f"{ns}: ambient namespace has an ingress default-deny but no TCP 15008 allow")
        if any(cilium_default_deny(d) for d in mine_cilium) and not (
            k8s_hbone or any(cilium_hbone(d) for d in mine_cilium)
        ):
            problems.append(f"{ns}: ambient namespace has a Cilium default-deny but no TCP 15008 allow")
    return problems


def validate_inventory(inputs: dict, enrolled: list[str]) -> list[str]:
    problems: list[str] = []
    doc = inputs[DOC]
    rows: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
    for m in re.finditer(r"^\|\s*`([a-z0-9-]+)`\s*\|\s*(enrolled|excluded)\s*\|\s*(.*?)\s*\|\s*$", doc, re.M):
        rows[m.group(1)].append((m.group(2), m.group(3)))
    universe = namespace_universe(inputs["sources"])
    for ns in enrolled:
        universe.setdefault(ns, {ISTIO})
    for ns in sorted(universe):
        where = sorted(universe[ns])[0]
        have = rows.get(ns, [])
        if not have:
            problems.append(f"{DOC}: namespace {ns} (found in {where}) has no inventory row; add '| `{ns}` | enrolled|excluded | reason |'")
            continue
        if len(have) > 1:
            problems.append(f"{DOC}: namespace {ns} must have exactly one inventory row (found {len(have)})")
        state, reason = have[0]
        if state == "enrolled" and ns not in enrolled:
            problems.append(f"{DOC}: namespace {ns} is documented enrolled but is not in AMBIENT_NAMESPACES of {ISTIO}")
        if state == "excluded" and ns in enrolled:
            problems.append(f"{ns}: documented excluded but enrolled by {ISTIO}")
        if state == "excluded" and not reason:
            problems.append(f"{DOC}: excluded namespace {ns} needs a reason")
    for ns in sorted(set(rows) - set(universe)):
        problems.append(f"{DOC}: stale inventory row for namespace {ns}; no file in gitops/ or scripts/ creates it")
    return problems


def validate_opt_outs(inputs: dict) -> list[str]:
    problems: list[str] = []
    doc = inputs[DOC]
    counts = opt_out_counts(inputs["sources"])
    rows: dict[str, list[int]] = collections.defaultdict(list)
    for m in re.finditer(
        r"^\|\s*`([^`|]+)`\s*\|\s*(\d+)\s*\|\s*(\S[^|]*?)\s*\|\s*(\S[^|]*?)\s*\|\s*(\S[^|]*?)\s*\|\s*$", doc, re.M
    ):
        rows[m.group(1)].append(int(m.group(2)))
    for path, n in sorted(counts.items()):
        if path not in rows:
            problems.append(f"{DOC}: {path} has {n} istio.io/dataplane-mode=none opt-out(s) but no workload-opt-out row")
        elif len(rows[path]) > 1 or rows[path][0] != n:
            problems.append(f"{DOC}: {path} workload-opt-out row must be exactly one row with count {n} (got {rows[path]})")
    for path in sorted(set(rows) - set(counts)):
        problems.append(f"{DOC}: stale workload-opt-out row {path}; the file has no istio.io/dataplane-mode=none opt-out")
    return problems


def validate(inputs: dict) -> list[str]:
    enrolled = ambient_namespaces(inputs[ISTIO])
    return [
        *validate_cilium(inputs),
        *validate_istio(inputs),
        *validate_hbone(inputs, enrolled),
        *validate_inventory(inputs, enrolled),
        *validate_opt_outs(inputs),
    ]


def mutate(inputs: dict, path: str, old: str, new: str) -> dict:
    assert old in inputs[path], f"mutation anchor missing in {path}: {old!r}"
    copy = dict(inputs)
    copy[path] = inputs[path].replace(old, new, 1)
    return copy


def add_source(inputs: dict, path: str, text: str) -> dict:
    copy = dict(inputs)
    copy["sources"] = {**inputs["sources"], path: text}
    return copy


def mutate_source(inputs: dict, path: str, old: str, new: str) -> dict:
    assert old in inputs["sources"][path], f"mutation anchor missing in {path}: {old!r}"
    return add_source(inputs, path, inputs["sources"][path].replace(old, new, 1))


def drop_row(inputs: dict, key: str) -> dict:
    lines = inputs[DOC].split("\n")
    kept = [line for line in lines if not line.startswith(f"| `{key}` |")]
    assert len(kept) == len(lines) - 1, f"expected exactly one row for {key}"
    copy = dict(inputs)
    copy[DOC] = "\n".join(kept)
    return copy


def duplicate_row(inputs: dict, key: str) -> dict:
    line = next(line for line in inputs[DOC].split("\n") if line.startswith(f"| `{key}` |"))
    return mutate(inputs, DOC, line, f"{line}\n{line}")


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


def cilium_only_database(inputs: dict, hbone: bool) -> dict:
    """`database` with no Kubernetes policy at all and one Cilium ingress policy (default-deny unless opted out)."""
    to_ports = [{"ports": [{"port": "5432", "protocol": "TCP"}] + ([{"port": "15008", "protocol": "TCP"}] if hbone else [])}]
    policy = {
        "apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
        "metadata": {"name": "database-cilium-ingress", "namespace": "database"},
        "spec": {"endpointSelector": {}, "ingress": [{"fromEndpoints": [{}], "toPorts": to_ports}]},
    }
    copy = dict(inputs)
    copy["docs"] = [
        d for d in inputs["docs"]
        if not (d.get("kind") == "NetworkPolicy" and d["metadata"].get("namespace") == "database")
    ] + [policy]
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
        apisix = "gitops/charts/narwhal-apps/templates/apisix.yaml"
        new_ns = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: team-new\n"
        new_optout = "spec:\n  template:\n    metadata:\n      labels:\n        istio.io/dataplane-mode: none\n"
        cases = [
            # Cilium settings: installer, overlay, parity
            (mutate(inputs, CNI, "--set socketLB.hostNamespaceOnly=true", "--set socketLB.hostNamespaceOnly=false"), "socketLB.hostNamespaceOnly must be explicitly true"),
            (mutate(inputs, CNI, "--set cni.exclusive=false", "--set cni.exclusive=true"), "cni.exclusive must be explicitly false"),
            (mutate(inputs, CNI, "--set kubeProxyReplacement=true", "--set kubeProxyReplacement=false"), "kubeProxyReplacement must be explicitly true"),
            (mutate(inputs, CNI, "--set routingMode=tunnel", "--set routingMode=native"), "routingMode must be explicitly tunnel"),
            (mutate(inputs, CNI, "--set tunnelProtocol=vxlan", "--set tunnelProtocol=geneve"), "Cilium tunnelProtocol must be explicitly vxlan"),
            (mutate(inputs, OPS, "socketLB:\n  hostNamespaceOnly: true", "socketLB:\n  hostNamespaceOnly: false"), "parity - overlay socketLB.hostNamespaceOnly"),
            (mutate(inputs, OPS, "cni:\n  exclusive: false", "cni:\n  exclusive: true"), "parity - overlay cni.exclusive"),
            (mutate(inputs, OPS, "kubeProxyReplacement: true\ncni:", "kubeProxyReplacement: false\ncni:"), "parity - overlay kubeProxyReplacement"),
            (mutate(inputs, OPS, "routingMode: tunnel\n", "routingMode: native\n"), "parity - overlay routingMode"),
            (mutate(inputs, OPS, "tunnelProtocol: vxlan\nEOF", "tunnelProtocol: geneve\nEOF"), "parity - overlay tunnelProtocol"),
            (mutate(inputs, CNI, "--set tunnelProtocol=vxlan", "--set tunnelProtocol=vxlan --set bpf.masquerade=true"), "bpf.masquerade must stay unset/false"),
            (mutate(inputs, OPS, "    --allow-routing-change) ALLOW_ROUTING_CHANGE=\"true\" ;;\n", ""), "D-CILIUM-ROUTING-GUARD must refuse"),
            # Ambient profile and istio-cni
            (mutate(inputs, ISTIO, "profile: ambient\n# D-MESH", "profile: default\n# D-MESH"), "must both set profile: ambient"),
            (mutate(inputs, ISTIO, "cni:\n  ambient:\n    enabled: true", "cni:\n  ambient:\n    enabled: false"), "istio-cni values must set cni.ambient.enabled true"),
            (mutate(inputs, gi, "        profile: ambient", "        profile: default"), "istio-cni.yaml: profile must be ambient"),
            (mutate(inputs, gi, "          ambient:\n            enabled: true", "          ambient:\n            enabled: false"), "istio-cni.yaml: cni.ambient.enabled must be true"),
            (mutate(inputs, ISTIO, 'kubectl label namespace "${ns}" istio.io/dataplane-mode=ambient', 'kubectl label namespace "${ns}" istio.io/dataplane-mode=none'), "must be labelled istio.io/dataplane-mode=ambient"),
            # HBONE allow
            (strip_hbone(inputs), "database: ambient namespace has an ingress default-deny but no TCP 15008 allow"),
            (cilium_only_database(inputs, hbone=False), "database: ambient namespace has a Cilium default-deny but no TCP 15008 allow"),
            # Namespace universe and inventory rows
            (add_source(inputs, "gitops/resources/team-new-namespace.yaml", new_ns), "namespace team-new (found in gitops/resources/team-new-namespace.yaml) has no inventory row"),
            (add_source(inputs, "scripts/cluster/99-new.sh", "kubectl create namespace team-new --dry-run=client -o yaml | kubectl apply -f -\n"), "namespace team-new (found in scripts/cluster/99-new.sh) has no inventory row"),
            (add_source(inputs, "scripts/cluster/99-new.sh", "helm upgrade --install new chart --namespace team-new \\\n  --create-namespace\n"), "namespace team-new (found in scripts/cluster/99-new.sh) has no inventory row"),
            (add_source(inputs, "gitops/charts/narwhal-apps/templates/team-new.yaml", "spec:\n  destination:\n    server: https://kubernetes.default.svc\n    namespace: team-new\n"), "namespace team-new (found in gitops/charts/narwhal-apps/templates/team-new.yaml) has no inventory row"),
            (add_source(inputs, "scripts/cluster/99-new.sh", "for ns in devtools team-new; do\n  kubectl create namespace \"${ns}\"\ndone\n"), "namespace team-new (found in scripts/cluster/99-new.sh) has no inventory row"),
            (drop_row(inputs, "database"), "namespace database (found in"),
            (drop_row(inputs, "iam"), "namespace iam (found in"),
            (duplicate_row(inputs, "storage"), "namespace storage must have exactly one inventory row"),
            (mutate(inputs, DOC, "| `iam` | excluded |", "| `iam` | enrolled |"), "namespace iam is documented enrolled but is not in AMBIENT_NAMESPACES"),
            (mutate(inputs, DOC, "| `database` | enrolled |", "| `database` | excluded |"), "database: documented excluded but enrolled"),
            (mutate(inputs, DOC, "| `dev` | excluded | `dataplane-mode: none` owned by `dev-namespace.yaml`; SSO cookie handling and tenant workloads. |", "| `dev` | excluded |  |"), "excluded namespace dev needs a reason"),
            (mutate(inputs, DOC, "| `nfs-quota-agent` | excluded |", "| `ghost-ns` | excluded | gone |\n| `nfs-quota-agent` | excluded |"), "stale inventory row for namespace ghost-ns"),
            # Workload opt-outs
            (add_source(inputs, "gitops/charts/narwhal-apps/templates/new-app.yaml", new_optout), "new-app.yaml has 1 istio.io/dataplane-mode=none opt-out(s) but no workload-opt-out row"),
            (mutate_source(inputs, apisix, "istio.io/dataplane-mode: \"none\"", "istio.io/dataplane-mode: \"none\"\n                istio.io/dataplane-mode: \"none\""), "apisix.yaml workload-opt-out row must be exactly one row with count 3"),
            (add_source(inputs, "scripts/cluster/99-new.sh", "kubectl patch deployment x -n devtools --type=merge -p '{\"spec\":{\"template\":{\"metadata\":{\"labels\":{\"istio.io/dataplane-mode\":\"none\"}}}}}'\n"), "99-new.sh has 1 istio.io/dataplane-mode=none opt-out(s) but no workload-opt-out row"),
            (drop_row(inputs, "gitops/charts/narwhal-apps/templates/falco.yaml"), "falco.yaml has 2 istio.io/dataplane-mode=none opt-out(s) but no workload-opt-out row"),
            (mutate(inputs, DOC, "| `scripts/ops/render-cis-benchmark.py` | 1 |", "| `scripts/ops/render-cis-benchmark.py` | 2 |"), "render-cis-benchmark.py workload-opt-out row must be exactly one row with count 1"),
            (mutate(inputs, DOC, "| `gitops/resources/dev-namespace.yaml` |", "| `gitops/resources/never-had-one.yaml` |"), "stale workload-opt-out row gitops/resources/never-had-one.yaml"),
        ]
        for mutated, expected in cases:
            if not any(expected in issue for issue in validate(mutated)):
                raise AssertionError(f"mutation not detected: expected {expected!r}")
        # Positive control: the Cilium-only namespace passes once the policy carries the HBONE allow.
        if any("database: ambient namespace" in issue for issue in validate(cilium_only_database(inputs, hbone=True))):
            raise AssertionError("a Cilium default-deny with a 15008 allow must pass")
        print(f"PASS: {len(cases)} mutations rejected (Cilium settings and guard, ambient profile, HBONE allow, namespace universe and inventory, workload opt-outs)")
    else:
        print("PASS: ambient/Cilium baseline pinned (settings, parity, guard, profile, HBONE allow, derived namespace inventory, workload opt-outs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
