#!/usr/bin/env python3
"""R437: every namespace carries a NetworkPolicy (CIS 5.3.2); every pod-bearing namespace
carries a count-based ResourceQuota (NSA 4.0) and a LimitRange (NSA 4.1).

Sections (one commit each, see docs of the D-ids in the manifests):
  C1  empty namespaces (default, kube-node-lease, kube-public, cilium-secrets, dev)
  C2  count-based ResourceQuota + defaultRequest-only LimitRange in every pod-bearing namespace
  C3  chaos-testing and nfs-quota-agent ingress default-deny with measured allows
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
QUOTAS = "gitops/resources/namespace-quotas.yaml"
QUOTAS_APP = "gitops/charts/narwhal-apps/templates/namespace-quotas.yaml"
NQA_GUARD = "scripts/cluster/nfs-quota-agent-guardrails.yaml"
NQA_SH = "scripts/cluster/05-nfs-quota-agent.sh"
WAVES = "docs/common/upgrade-waves.json"
PROJECTS = "gitops/resources/argocd-projects.yaml"
CHAOS_NP = "gitops/resources/chaos-testing-network-policies.yaml"
CHAOS_APP = "gitops/charts/narwhal-apps/templates/chaos-testing-network-policies.yaml"
FILES = [CHAOS_NP, CHAOS_APP, EMPTY_NS, BOOT14, DEV_NS, QUOTAS, QUOTAS_APP, NQA_GUARD, NQA_SH, WAVES, PROJECTS]

# Object counts measured 2026-12-01 (pods, services, configmaps, secrets, pvc); every hard value
# must stay >= 2x these so a quota can never block today's workloads.
MEASURED = {
    "chaos-testing": (2, 2, 3, 4, 0), "database": (2, 4, 4, 6, 1), "devtools": (23, 25, 21, 34, 4),
    "iam": (2, 3, 5, 6, 0), "istio-system": (3, 1, 10, 5, 0), "kube-system": (19, 12, 12, 10, 0),
    "monitoring": (11, 15, 43, 21, 5), "platform-system": (15, 18, 11, 29, 1),
    "security-system": (8, 4, 11, 5, 1), "storage": (39, 11, 10, 12, 5), "nfs-quota-agent": (1, 1, 3, 1, 0),
}
COUNT_KEYS = ["pods", "services", "configmaps", "secrets", "persistentvolumeclaims"]
GITOPS_QUOTA_NS = sorted(set(MEASURED) - {"nfs-quota-agent"})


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


def _check_quota_docs(rel: str, root: Path, wanted: list[str], errors: list[str]) -> None:
    ds = docs(root, rel)
    quotas = [d for d in ds if d.get("kind") == "ResourceQuota"]
    limits = [d for d in ds if d.get("kind") == "LimitRange"]
    if sorted(q["metadata"].get("namespace", "") for q in quotas) != wanted:
        errors.append(f"{rel}: ResourceQuota namespaces must be exactly {wanted}")
    if sorted(l["metadata"].get("namespace", "") for l in limits) != wanted:
        errors.append(f"{rel}: LimitRange namespaces must be exactly {wanted}")
    for q in quotas:
        ns = q["metadata"].get("namespace", "")
        hard = q.get("spec", {}).get("hard", {})
        extra = set(hard) - set(COUNT_KEYS) - {"replicationcontrollers"}
        if extra:
            errors.append(f"{rel}: {ns} quota must be count-based only, found {sorted(extra)} (D-NS-COUNT-QUOTA)")
        for key, seen in zip(COUNT_KEYS, MEASURED.get(ns, (0,) * 5)):
            try:
                value = int(hard.get(key, ""))
            except ValueError:
                errors.append(f"{rel}: {ns} quota missing {key}")
                continue
            if value < 2 * seen:
                errors.append(f"{rel}: {ns} {key}={value} is below 2x the measured {seen}")
        if "replicationcontrollers" not in hard:
            errors.append(f"{rel}: {ns} quota missing replicationcontrollers")
    for l in limits:
        ns = l["metadata"].get("namespace", "")
        items = l.get("spec", {}).get("limits", [])
        if len(items) != 1 or items[0].get("type") != "Container" or set(items[0]) != {"type", "defaultRequest"}:
            errors.append(f"{rel}: {ns} LimitRange must be a single Container defaultRequest-only entry (D-NS-DEFAULT-REQUEST)")
            continue
        if set(items[0]["defaultRequest"]) != {"cpu", "memory"}:
            errors.append(f"{rel}: {ns} defaultRequest must set cpu and memory only")


def _check_c2(root: Path, errors: list[str]) -> None:
    _check_quota_docs(QUOTAS, root, GITOPS_QUOTA_NS, errors)
    _check_quota_docs(NQA_GUARD, root, ["nfs-quota-agent"], errors)

    text = (root / QUOTAS_APP).read_text(encoding="utf-8")
    body = text.replace("{{ .Values.repoURL }}", "http://repo")
    app = next((d for d in yaml.safe_load_all(body) if isinstance(d, dict)), {})
    spec = app.get("spec", {})
    if app.get("metadata", {}).get("name") != "namespace-quotas" or spec.get("project") != "platform":
        errors.append(f"{QUOTAS_APP}: must be Application/namespace-quotas in project platform")
    if spec.get("source", {}).get("directory", {}).get("include") != "namespace-quotas.yaml":
        errors.append(f"{QUOTAS_APP}: must include exactly namespace-quotas.yaml")
    sync = spec.get("syncPolicy", {})
    if "ServerSideApply=true" not in (sync.get("syncOptions") or []) or not sync.get("retry", {}).get("limit"):
        errors.append(f"{QUOTAS_APP}: needs ServerSideApply=true and a retry (chaos-testing is created by Application/chaos-mesh)")
    if not (sync.get("automated", {}).get("prune") and sync.get("automated", {}).get("selfHeal")):
        errors.append(f"{QUOTAS_APP}: needs automated prune+selfHeal")

    project = next((d for d in docs(root, PROJECTS) if d.get("metadata", {}).get("name") == "platform"), {})
    dests = {d.get("namespace") for d in project.get("spec", {}).get("destinations", [])}
    for ns in GITOPS_QUOTA_NS:
        if ns not in dests:
            errors.append(f"{PROJECTS}: AppProject/platform has no destination for {ns}")
    if "namespace-quotas" not in (root / WAVES).read_text(encoding="utf-8"):
        errors.append(f"{WAVES}: namespace-quotas is not registered")

    sh = (root / NQA_SH).read_text(encoding="utf-8")
    lines = [ln for ln in sh.splitlines() if "nfs-quota-agent-guardrails.yaml" in ln and "kubectl apply" in ln]
    if len(lines) != 1 or "||" in lines[0]:
        errors.append(f"{NQA_SH}: must kubectl apply nfs-quota-agent-guardrails.yaml fail-closed")


def _selector(component: str) -> dict:
    return {"matchLabels": {"app.kubernetes.io/name": "chaos-mesh", "app.kubernetes.io/instance": "chaos-mesh",
                            "app.kubernetes.io/component": component}}


def _app(root: Path, rel: str) -> dict:
    body = (root / rel).read_text(encoding="utf-8").replace("{{ .Values.repoURL }}", "http://repo")
    return next((d for d in yaml.safe_load_all(body) if isinstance(d, dict)), {})


def _ports(rule: dict) -> list[tuple[str, int]]:
    return sorted((p["protocol"], int(p["port"])) for p in rule.get("ports", []))


def _check_c3(root: Path, errors: list[str]) -> None:
    ds = docs(root, CHAOS_NP)
    pols = {d["metadata"]["name"]: d for d in ds if d.get("kind") == "NetworkPolicy"}
    cnps = {d["metadata"]["name"]: d for d in ds if d.get("kind") == "CiliumNetworkPolicy"}
    if any(d["metadata"].get("namespace") != "chaos-testing" for d in ds):
        errors.append(f"{CHAOS_NP}: every object must be in chaos-testing")
    deny = pols.get("chaos-testing-default-deny-ingress", {}).get("spec", {})
    if deny.get("podSelector") != {} or deny.get("policyTypes") != ["Ingress"] or deny.get("ingress"):
        errors.append(f"{CHAOS_NP}: chaos-testing-default-deny-ingress must select all pods and allow no ingress")
    daemon = pols.get("chaos-daemon-ingress-policy", {}).get("spec", {})
    rules = daemon.get("ingress") or []
    if (daemon.get("podSelector") != _selector("chaos-daemon") or len(rules) != 1
            or rules[0].get("from") != [{"podSelector": _selector("controller-manager")}] or _ports(rules[0]) != [("TCP", 31767)]):
        errors.append(f"{CHAOS_NP}: chaos-daemon must accept only controller-manager on TCP 31767 (gRPC)")
    mgr = pols.get("chaos-controller-manager-ingress-policy", {}).get("spec", {})
    rules = mgr.get("ingress") or []
    prom = [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
             "podSelector": {"matchLabels": {"app.kubernetes.io/name": "prometheus", "prometheus": "prometheus-stack-kube-prom-prometheus"}}}]
    if (mgr.get("podSelector") != _selector("controller-manager") or len(rules) != 1
            or rules[0].get("from") != prom or _ports(rules[0]) != [("TCP", 10080)]):
        errors.append(f"{CHAOS_NP}: controller-manager must accept only Prometheus on TCP 10080 via NetworkPolicy")
    hook = cnps.get("chaos-controller-manager-webhook-ingress", {}).get("spec", {})
    rules = hook.get("ingress") or []
    ok = (hook.get("endpointSelector") == _selector("controller-manager") and len(rules) == 1
          and sorted(rules[0].get("fromEntities", [])) == ["host", "kube-apiserver", "remote-node"]
          and rules[0].get("toPorts") == [{"ports": [{"port": "10250", "protocol": "TCP"}]}]
          and hook.get("enableDefaultDeny") == {"ingress": False, "egress": False})
    if not ok:
        errors.append(f"{CHAOS_NP}: webhook CiliumNetworkPolicy must admit kube-apiserver/host/remote-node on TCP 10250 only (fail-safe: no default deny)")

    app = _app(root, CHAOS_APP)
    spec = app.get("spec", {})
    sync = spec.get("syncPolicy", {})
    if (app.get("metadata", {}).get("name") != "chaos-testing-network-policies" or spec.get("project") != "platform"
            or spec.get("source", {}).get("directory", {}).get("include") != "chaos-testing-network-policies.yaml"
            or spec.get("destination", {}).get("namespace") != "chaos-testing"
            or "ServerSideApply=true" not in (sync.get("syncOptions") or []) or not sync.get("retry", {}).get("limit")):
        errors.append(f"{CHAOS_APP}: Application/chaos-testing-network-policies must own the file in project platform with retry and ServerSideApply")
    if "chaos-testing-network-policies" not in (root / WAVES).read_text(encoding="utf-8"):
        errors.append(f"{WAVES}: chaos-testing-network-policies is not registered")

    nqa = {d["metadata"]["name"]: d for d in docs(root, NQA_GUARD) if d.get("kind") == "NetworkPolicy"}
    deny = nqa.get("nfs-quota-agent-default-deny-ingress", {}).get("spec", {})
    if deny.get("podSelector") != {} or deny.get("policyTypes") != ["Ingress"] or deny.get("ingress"):
        errors.append(f"{NQA_GUARD}: nfs-quota-agent default-deny-ingress must select all pods and allow no ingress")
    allow = nqa.get("nfs-quota-agent-ingress-policy", {}).get("spec", {})
    rules = allow.get("ingress") or []
    apisix = [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "platform-system"}},
               "podSelector": {"matchLabels": {"app.kubernetes.io/name": "apisix"}}}]
    if (len(rules) != 2 or rules[0].get("from") != apisix or _ports(rules[0]) != [("TCP", 8080)]
            or rules[1].get("from") != prom or _ports(rules[1]) != [("TCP", 9090)]
            or allow.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/name") != "nfs-quota-agent"):
        errors.append(f"{NQA_GUARD}: nfs-quota-agent must accept only APISIX on 8080 and Prometheus on 9090")


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    for rel in FILES:
        if not (root / rel).is_file():
            errors.append(f"missing {rel}")
    if errors:
        return errors
    _check_c1(root, errors)
    _check_c2(root, errors)
    _check_c3(root, errors)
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
    ("quota gains a cpu limit", QUOTAS, '    pods: "20"\n    services: "20"', '    limits.cpu: "4"\n    pods: "20"\n    services: "20"'),
    ("kube-system pods quota below 2x measured", QUOTAS, '    pods: "80"\n    services: "36"', '    pods: "30"\n    services: "36"'),
    ("monitoring configmaps quota below 2x measured", QUOTAS, '    configmaps: "129"', '    configmaps: "80"'),
    ("istio-system quota moved to another namespace", QUOTAS, "  namespace: istio-system\n", "  namespace: istio-systemx\n"),
    ("LimitRange gains a default limit", QUOTAS, "      defaultRequest:\n        cpu: 100m\n        memory: 128Mi\n---\napiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: database-object-counts", "      default:\n        cpu: 500m\n      defaultRequest:\n        cpu: 100m\n        memory: 128Mi\n---\napiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: database-object-counts"),
    ("LimitRange gains a max", NQA_GUARD, "      defaultRequest:\n", "      max:\n        cpu: \"2\"\n      defaultRequest:\n"),
    ("nfs-quota-agent quota below 2x measured", NQA_GUARD, '    pods: "10"', '    pods: "1"'),
    ("Application include broken", QUOTAS_APP, 'include: "namespace-quotas.yaml"', 'include: "other.yaml"'),
    ("Application retry removed", QUOTAS_APP, "    retry:\n      limit: 10\n", "    xretry:\n      limit: 10\n"),
    ("Application ServerSideApply removed", QUOTAS_APP, "      - ServerSideApply=true\n", ""),
    ("upgrade-waves registration removed", WAVES, '    "namespace-quotas": "Namespace object-count quotas and default requests, not a separately upgraded component.",\n', ""),
    ("nfs bootstrap apply made non-fatal", NQA_SH, "kubectl apply -f /home/vagrant/scripts/cluster/nfs-quota-agent-guardrails.yaml", "kubectl apply -f /home/vagrant/scripts/cluster/nfs-quota-agent-guardrails.yaml || true"),
    ("platform project loses chaos-testing destination", PROJECTS, "      namespace: chaos-testing\n", "      namespace: chaos-testing-x\n"),
    ("chaos default-deny removed", CHAOS_NP, "  name: chaos-testing-default-deny-ingress\n", "  name: chaos-testing-default-deny-ingressx\n"),
    ("chaos default-deny allows all", CHAOS_NP, "  policyTypes:\n    - Ingress\n  ingress: []\n", "  policyTypes:\n    - Ingress\n  ingress:\n    - {}\n"),
    ("chaos-daemon gRPC opened to any pod", CHAOS_NP, "    - from:\n        - podSelector:\n            matchLabels:\n              app.kubernetes.io/name: chaos-mesh\n              app.kubernetes.io/instance: chaos-mesh\n              app.kubernetes.io/component: controller-manager\n      ports:\n        - protocol: TCP\n          port: 31767", "    - ports:\n        - protocol: TCP\n          port: 31767"),
    ("chaos-daemon http port exposed", CHAOS_NP, "          port: 31767\n", "          port: 31767\n        - protocol: TCP\n          port: 31766\n"),
    ("controller-manager metrics port changed", CHAOS_NP, "          port: 10080", "          port: 10081"),
    ("webhook CNP loses kube-apiserver entity", CHAOS_NP, "        - kube-apiserver\n", ""),
    ("webhook CNP turns on default deny (fail-unsafe)", CHAOS_NP, "    ingress: false\n    egress: false", "    ingress: true\n    egress: false"),
    ("webhook CNP port changed", CHAOS_NP, 'port: "10250"', 'port: "9443"'),
    ("chaos Application include broken", CHAOS_APP, 'include: "chaos-testing-network-policies.yaml"', 'include: "other.yaml"'),
    ("chaos Application retry removed", CHAOS_APP, "    retry:\n      limit: 10\n", "    xretry:\n      limit: 10\n"),
    ("chaos Application unregistered", WAVES, '    "chaos-testing-network-policies": "Network policy configuration, not a separately upgraded component.",\n', ""),
    ("nfs default-deny removed", NQA_GUARD, "  name: nfs-quota-agent-default-deny-ingress\n", "  name: nfs-quota-agent-default-deny-ingressx\n"),
    ("nfs web UI port opened to prometheus", NQA_GUARD, "          port: 8080", "          port: 9090"),
    ("nfs APISIX selector widened", NQA_GUARD, "              app.kubernetes.io/name: apisix\n", "              app.kubernetes.io/name: other\n"),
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
