#!/usr/bin/env python3
"""R437: every namespace carries a NetworkPolicy (CIS 5.3.2); every pod-bearing namespace
carries a count + compute ResourceQuota (NSA 4.0, DaemonSet namespaces sized for MAX_NODES) and a LimitRange (NSA 4.1).

Scope: the namespace lists below (ALL_NAMESPACES, MEASURED, COMPUTE_MEASURED) are HARDCODED snapshots of
the 2026-12-01 cluster; a new platform namespace must be added to them, the check does not discover it.

Sections (one commit each, see docs of the D-ids in the manifests):
  C1  empty namespaces (default, kube-node-lease, kube-public, cilium-secrets, dev)
  C2  count-based ResourceQuota + defaultRequest-only LimitRange in every pod-bearing namespace
  C5  trivy KSV040/KSV039: compute quota + full LimitRange everywhere except kube-system (count-only there)
  C3  chaos-testing and nfs-quota-agent ingress default-deny with measured allows
  C4  istio-system and security-system ingress default-deny with measured allows
  Cov every namespace except kube-system holds a NetworkPolicy (kube-system: portal exact acceptance, D-KUBE-SYSTEM-NO-NETPOL)
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
EMPTY_NS = "scripts/cluster/empty-namespace-netpol.yaml"
CILIUM_NS = "scripts/cluster/cilium-secrets-netpol.yaml"
BOOT14 = "scripts/cluster/14-gitops-bootstrap.sh"
DEV_NS = "gitops/resources/dev-namespace.yaml"
QUOTAS = "gitops/resources/namespace-quotas.yaml"
QUOTAS_APP = "gitops/charts/narwhal-apps/templates/namespace-quotas.yaml"
TF_VARS = "csp/kakao-cloud/terraform/variables.tf"
VAGRANT = "Vagrantfile"
NQA_GUARD = "scripts/cluster/nfs-quota-agent-guardrails.yaml"
NQA_SH = "scripts/cluster/05-nfs-quota-agent.sh"
WAVES = "docs/common/upgrade-waves.json"
PROJECTS = "gitops/resources/argocd-projects.yaml"
CHAOS_NP = "gitops/resources/chaos-testing-network-policies.yaml"
CHAOS_APP = "gitops/charts/narwhal-apps/templates/chaos-testing-network-policies.yaml"
ISTIO_NP = "gitops/resources/istio-system-ingress-policy.yaml"
SEC_NP = "gitops/resources/security-system-ingress-policy.yaml"
ISTIO_APP = "gitops/charts/narwhal-apps/templates/istio-system-ingress-policy.yaml"
SEC_APP = "gitops/charts/narwhal-apps/templates/security-system-ingress-policy.yaml"
FILES = [CILIUM_NS, ISTIO_NP, SEC_NP, ISTIO_APP, SEC_APP, CHAOS_NP, CHAOS_APP, EMPTY_NS, BOOT14, DEV_NS, QUOTAS, QUOTAS_APP, NQA_GUARD, NQA_SH, WAVES, PROJECTS, TF_VARS, VAGRANT]

# Object counts measured 2026-12-01 (pods, services, configmaps, secrets, pvc); every hard value
# must stay >= 2x these so a quota can never block today's workloads.
MEASURED = {
    "chaos-testing": (2, 2, 3, 4, 0), "database": (2, 4, 4, 6, 1), "devtools": (23, 25, 21, 34, 4),
    "iam": (2, 3, 5, 6, 0), "istio-system": (3, 1, 10, 5, 0), "kube-system": (19, 12, 12, 10, 0),
    "monitoring": (11, 15, 43, 21, 5), "platform-system": (15, 18, 11, 29, 1),
    "security-system": (8, 4, 11, 5, 1), "storage": (39, 11, 10, 12, 5), "nfs-quota-agent": (1, 1, 3, 1, 0),
}
# Per namespace: (resident, burst) as (req cpu m, req mem Mi, lim cpu m, lim mem Mi). Resident = effective
# pod usage 2026-12-01 with limit-less containers (init included) at the 4 CPU / 2048Mi default; burst =
# Job/CronJob pods created on top (see the namespace-quotas.yaml header). Hard must stay >= 2x resident + burst.
_JOB = (200, 256, 8000, 4096)
COMPUTE_MEASURED = {
    "chaos-testing": ((100, 256, 1000, 512), (0, 0, 0, 0)), "database": ((350, 640, 8000, 3072), _JOB),
    "devtools": ((2000, 3648, 39200, 16512), (250, 384, 8500, 4864)), "iam": ((900, 1474, 2700, 2498), _JOB),
    "istio-system": ((250, 420, 12000, 2816), (0, 0, 0, 0)), "monitoring": ((915, 2848, 16400, 8192), _JOB),
    "nfs-quota-agent": ((50, 64, 100, 128), (0, 0, 0, 0)), "platform-system": ((1025, 1664, 9600, 6016), _JOB),
    "security-system": ((350, 1160, 1700, 3200), (2470, 4288, 66700, 48128)),
    "storage": ((355, 1008, 17950, 4768), (580, 1152, 21000, 11200)),
}
# D-QUOTA-MAX-NODES: DaemonSet pods land on every node, so a quota sized on the 1-node measurement breaks
# the extra nodes. MAX_NODES = master_count <= 5 + worker_count <= 10 (csp/kakao-cloud/terraform/variables.tf:38,49);
# local `ha` is 3+3 and `single` 1 (Vagrantfile:71,74). Per namespace: DS1 = per-node DaemonSet container sums
# inside the resident figure (req cpu m, req mem Mi, lim cpu m, lim mem Mi; limit-less values at the 4 CPU / 2048Mi
# default), SURGE = extra pods of a rolling-update DaemonSet (ztunnel maxSurge 1), DS_PODS = (pods per node, surge pods).
MAX_NODES = 15
DS_PER_NODE = {
    "istio-system": (150, 164, 8000, 2304), "monitoring": (160, 224, 800, 704), "storage": (50, 128, 500, 512),
    "security-system": (100, 200, 500, 512), "chaos-testing": (50, 128, 500, 256), "platform-system": (50, 64, 200, 128),
}
DS_SURGE = {"istio-system": (50, 64, 4000, 256)}
DS_PODS = {"istio-system": (2, 1), "monitoring": (2, 0), "storage": (1, 0), "security-system": (1, 0),
           "chaos-testing": (1, 0), "platform-system": (1, 0), "kube-system": (3, 0)}
# D-KUBE-SYSTEM-POD-QUOTA: kube-system DaemonSets are cilium, cilium-envoy, csi-nfs-node (3 per node, maxSurge 0;
# metrics-server and kubelet-csr-approver are moving to platform-system and not counted). Every master also adds
# 5 static mirror pods (etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kube-vip) that count against
# the pod quota; they do not double on update. DS_STATIC = (static pods per master, MAX_MASTERS). Cost: a larger
# ceiling; a rejected cilium pod leaves its node NotReady, so the ceiling is the safe side.
DS_STATIC = {"kube-system": (5, 5)}
# Hard values must carry >= 25% headroom over the computed need (header of namespace-quotas.yaml).
PAD = 1.25
COMPUTE_KEYS = ["requests.cpu", "requests.memory", "limits.cpu", "limits.memory"]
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


def _check_max_nodes(root: Path, errors: list[str]) -> None:
    """MAX_NODES must cover the Kakao terraform bounds and the Vagrant ha fleet (read from their sources)."""
    tf = (root / TF_VARS).read_text(encoding="utf-8")
    bounds = {}
    for name in ("master_count", "worker_count"):
        m = re.search(rf'variable "{name}".*?condition\s*=\s*var\.{name}\s*>=\s*\d+\s*&&\s*var\.{name}\s*<=\s*(\d+)', tf, re.S)
        if not m:
            errors.append(f"{TF_VARS}: cannot parse the {name} upper bound")
            return
        bounds[name] = int(m.group(1))
    if MAX_NODES < sum(bounds.values()):
        errors.append(f"MAX_NODES={MAX_NODES} is below Kakao master_count + worker_count = {sum(bounds.values())}")
    if DS_STATIC["kube-system"][1] != bounds["master_count"]:
        errors.append(f"DS_STATIC masters {DS_STATIC['kube-system'][1]} != master_count bound {bounds['master_count']}")
    vg = (root / VAGRANT).read_text(encoding="utf-8")
    counts = [re.search(rf'^{n} = TOPOLOGY == "single" \? \d+ : (\d+)$', vg, re.M) for n in ("MASTER_COUNT", "WORKER_COUNT")]
    if not all(counts):
        errors.append(f"{VAGRANT}: cannot parse the ha MASTER_COUNT/WORKER_COUNT")
    elif MAX_NODES < sum(int(c.group(1)) for c in counts):
        errors.append(f"MAX_NODES={MAX_NODES} is below the Vagrantfile ha fleet")


def _check_c1(root: Path, errors: list[str]) -> None:
    pols = {**netpols(root, EMPTY_NS), **netpols(root, CILIUM_NS)}
    want = {"default", "kube-node-lease", "kube-public", "cilium-secrets"}
    got = {ns for ns, _ in pols}
    if got != want or len(pols) != len(want):
        errors.append(f"{EMPTY_NS}+{CILIUM_NS}: expected exactly one NetworkPolicy in {sorted(want)}, got {sorted(pols)}")
    if "cilium-secrets" in {ns for ns, _ in netpols(root, EMPTY_NS)}:
        errors.append(f"{EMPTY_NS}: must not carry cilium-secrets (feature-dependent namespace, applied conditionally)")
    if {ns for ns, _ in netpols(root, CILIUM_NS)} != {"cilium-secrets"}:
        errors.append(f"{CILIUM_NS}: must hold only the cilium-secrets policy (applied only when the namespace exists)")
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
    if not re.search(r'if kubectl get namespace cilium-secrets[^\n]*; then\n\s+kubectl apply -f "\$\{CILIUM_SECRETS_NETPOL\}"\n\s*fi', text):
        errors.append(f"{BOOT14}: cilium-secrets policy must be applied only if the namespace exists")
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
        compute = ns in COMPUTE_MEASURED  # kube-system stays count-only (D-KUBE-SYSTEM-LIMITRANGE)
        allowed = set(COUNT_KEYS) | {"replicationcontrollers"} | (set(COMPUTE_KEYS) if compute else set())
        extra = set(hard) - allowed
        if extra:
            errors.append(f"{rel}: {ns} quota has unexpected keys {sorted(extra)}")
        if compute:
            resident, burst = COMPUTE_MEASURED[ns]
            ds = DS_PER_NODE.get(ns, (0, 0, 0, 0))
            surge = DS_SURGE.get(ns, (0, 0, 0, 0))
            for key, res, bur, d, su in zip(COMPUTE_KEYS, resident, burst, ds, surge):
                seen = PAD * (2 * (res - d) + d * MAX_NODES + su + bur)
                if key not in hard:
                    errors.append(f"{rel}: {ns} quota missing {key} (KSV040)")
                    continue
                value = _qty(str(hard[key]), key.endswith("cpu"))
                if value < seen:
                    errors.append(f"{rel}: {ns} {key}={hard[key]} is below 2 x (resident - DS1) + DS1 x {MAX_NODES} nodes + surge + burst ({seen:g})")
        for key, seen in zip(COUNT_KEYS, MEASURED.get(ns, (0,) * 5)):
            try:
                value = int(hard.get(key, ""))
            except ValueError:
                errors.append(f"{rel}: {ns} quota missing {key}")
                continue
            if value < 2 * seen:
                errors.append(f"{rel}: {ns} {key}={value} is below 2x the measured {seen}")
            if key == "pods" and ns in DS_PODS:
                per_node, surge_pods = DS_PODS[ns]
                static, masters = DS_STATIC.get(ns, (0, 0))
                need = PAD * (2 * (seen - per_node - static) + per_node * MAX_NODES + surge_pods + static * masters)
                if value < need:
                    errors.append(f"{rel}: {ns} pods={value} is below the padded {MAX_NODES}-node DaemonSet need {need:g}")
        if "replicationcontrollers" not in hard:
            errors.append(f"{rel}: {ns} quota missing replicationcontrollers")
    for l in limits:
        ns = l["metadata"].get("namespace", "")
        if rel == QUOTAS and (l["metadata"].get("annotations") or {}).get("argocd.argoproj.io/sync-wave") != "-1":
            errors.append(f"{rel}: {ns} LimitRange needs sync-wave -1 so it lands before the quota (D-NS-QUOTA-ORDER)")
        items = l.get("spec", {}).get("limits", [])
        if len(items) != 1 or items[0].get("type") != "Container":
            errors.append(f"{rel}: {ns} LimitRange must be a single Container entry")
            continue
        item = items[0]
        if set(item.get("defaultRequest", {})) != {"cpu", "memory"}:
            errors.append(f"{rel}: {ns} defaultRequest must set cpu and memory")
        if ns not in COMPUTE_MEASURED:
            if set(item) != {"type", "defaultRequest"}:
                errors.append(f"{rel}: {ns} LimitRange must stay defaultRequest-only (D-KUBE-SYSTEM-LIMITRANGE)")
            continue
        if set(item) != {"type", "default", "defaultRequest", "min", "max"}:
            errors.append(f"{rel}: {ns} LimitRange needs exactly type/default/defaultRequest/min/max (KSV039)")
            continue
        v = {f: {r: _qty(str(item[f].get(r, "0")), r == "cpu") for r in ("cpu", "memory")} for f in ("default", "defaultRequest", "min", "max")}
        if not (v["min"]["cpu"] <= 1 and v["min"]["memory"] <= 1):
            errors.append(f"{rel}: {ns} min must be tiny (<= 1m / 1Mi)")
        if not (v["default"]["cpu"] >= 4000 and v["default"]["memory"] >= 2048):
            errors.append(f"{rel}: {ns} default limit must stay >= 4 CPU / 2Gi (no throttle/OOM of limit-less containers)")
        if not (v["max"]["cpu"] >= 8000 and v["max"]["memory"] >= 16384):
            errors.append(f"{rel}: {ns} max must stay >= 8 CPU / 16Gi (largest live limit is 2 CPU / 2Gi)")
        for r in ("cpu", "memory"):
            if not (v["min"][r] <= v["defaultRequest"][r] <= v["default"][r] <= v["max"][r]):
                errors.append(f"{rel}: {ns} {r} must satisfy min <= defaultRequest <= default <= max")


def _qty(text: str, cpu: bool) -> float:
    """cpu -> millicores, memory -> Mi."""
    if cpu:
        return float(text[:-1]) if text.endswith("m") else float(text) * 1000
    for suffix, mult in (("Ki", 1 / 1024), ("Mi", 1), ("Gi", 1024)):
        if text.endswith(suffix):
            return float(text[:-2]) * mult
    return float(text) / 1048576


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


PROM = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "prometheus", "prometheus": "prometheus-stack-kube-prom-prometheus"}}}


def _ns_policies(root: Path, rel: str, ns: str, errors: list[str]) -> dict[str, dict]:
    ds = docs(root, rel)
    if any(d["metadata"].get("namespace") != ns for d in ds):
        errors.append(f"{rel}: every object must be in {ns}")
    pols = {d["metadata"]["name"]: d.get("spec", {}) for d in ds if d.get("kind") == "NetworkPolicy"}
    deny = pols.get(f"{ns}-default-deny-ingress", {})
    if deny.get("podSelector") != {} or deny.get("policyTypes") != ["Ingress"] or deny.get("ingress"):
        errors.append(f"{rel}: {ns}-default-deny-ingress must select all pods and allow no ingress")
    return pols


def _rule_ok(spec: dict, selector: dict, expect: list[tuple[list[dict], list[tuple[str, int]]]]) -> bool:
    rules = spec.get("ingress") or []
    return (spec.get("podSelector") == {"matchLabels": selector} and spec.get("policyTypes") == ["Ingress"]
            and [(r.get("from"), _ports(r)) for r in rules] == [(f, p) for f, p in expect])


def _check_c4(root: Path, errors: list[str]) -> None:
    pols = _ns_policies(root, ISTIO_NP, "istio-system", errors)
    mesh = [{"podSelector": {"matchLabels": {"app": "ztunnel"}}},
            {"namespaceSelector": {}, "podSelector": {"matchLabels": {"gateway.istio.io/managed": "istio.io-mesh-controller"}}}]
    if not _rule_ok(pols.get("istiod-ingress-policy", {}), {"app": "istiod", "istio": "pilot"},
                    [(mesh, [("TCP", 15012)]), ([PROM], [("TCP", 15014)])]):
        errors.append(f"{ISTIO_NP}: istiod must accept only ztunnel/managed proxies on 15012 and Prometheus on 15014 (no plaintext xDS 15010)")
    if not _rule_ok(pols.get("ztunnel-ingress-policy", {}), {"app": "ztunnel"}, [([PROM], [("TCP", 15020)])]):
        errors.append(f"{ISTIO_NP}: ztunnel must accept only Prometheus on 15020")
    hook = next((d.get("spec", {}) for d in docs(root, ISTIO_NP) if d.get("kind") == "CiliumNetworkPolicy"
                 and d["metadata"]["name"] == "istiod-webhook-ingress"), {})
    rules = hook.get("ingress") or []
    if not (hook.get("endpointSelector") == {"matchLabels": {"app": "istiod", "istio": "pilot"}} and len(rules) == 1
            and sorted(rules[0].get("fromEntities", [])) == ["host", "kube-apiserver", "remote-node"]
            and rules[0].get("toPorts") == [{"ports": [{"port": "15017", "protocol": "TCP"}]}]
            and hook.get("enableDefaultDeny") == {"ingress": False, "egress": False}):
        errors.append(f"{ISTIO_NP}: istiod webhook CiliumNetworkPolicy must admit kube-apiserver/host/remote-node on TCP 15017 only, without default deny (fail-safe)")

    pols = _ns_policies(root, SEC_NP, "security-system", errors)
    inst = {"app.kubernetes.io/instance": "falco"}
    if not _rule_ok(pols.get("falco-ingress-policy", {}), {"app.kubernetes.io/name": "falco", **inst}, [([PROM], [("TCP", 8765)])]):
        errors.append(f"{SEC_NP}: falco must accept only Prometheus on 8765")
    falco_pod = {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "falco", **inst}}}
    if not _rule_ok(pols.get("falcosidekick-ingress-policy", {}), {"app.kubernetes.io/name": "falcosidekick", **inst},
                    [([falco_pod, PROM], [("TCP", 2801)])]):
        errors.append(f"{SEC_NP}: falcosidekick must accept only falco pods and Prometheus on 2801")
    if not _rule_ok(pols.get("trivy-operator-ingress-policy", {}),
                    {"app.kubernetes.io/name": "trivy-operator", "app.kubernetes.io/instance": "trivy-operator"}, [([PROM], [("TCP", 8080)])]):
        errors.append(f"{SEC_NP}: trivy-operator must accept only Prometheus on 8080")
    scanners = [{"podSelector": {"matchLabels": {"app.kubernetes.io/managed-by": "trivy-operator"}}},
                {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "trivy-operator", "app.kubernetes.io/instance": "trivy-operator"}}}]
    if not _rule_ok(pols.get("trivy-server-ingress-policy", {}),
                    {"app.kubernetes.io/name": "trivy-server", "app.kubernetes.io/instance": "trivy-server"}, [(scanners, [("TCP", 4954)])]):
        errors.append(f"{SEC_NP}: trivy-server must accept only trivy-operator and its scan Jobs (same namespace) on 4954")

    for app_rel, name, ns in ((ISTIO_APP, "istio-system-ingress-policy", "istio-system"),
                              (SEC_APP, "security-system-ingress-policy", "security-system")):
        app = _app(root, app_rel)
        spec = app.get("spec", {})
        sync = spec.get("syncPolicy", {})
        if (app.get("metadata", {}).get("name") != name or spec.get("project") != "platform"
                or spec.get("source", {}).get("directory", {}).get("include") != f"{name}.yaml"
                or spec.get("destination", {}).get("namespace") != ns
                or "ServerSideApply=true" not in (sync.get("syncOptions") or [])
                or not (sync.get("automated", {}).get("prune") and sync.get("automated", {}).get("selfHeal"))):
            errors.append(f"{app_rel}: Application/{name} must own {name}.yaml in project platform, destination {ns}, automated + ServerSideApply")
        if name not in (root / WAVES).read_text(encoding="utf-8"):
            errors.append(f"{WAVES}: {name} is not registered")


ALL_NAMESPACES = {"chaos-testing", "cilium-secrets", "database", "default", "dev", "devtools", "iam", "istio-system",
                  "kube-node-lease", "kube-public", "monitoring", "nfs-quota-agent", "platform-system", "security-system", "storage"}


def _check_coverage(root: Path, errors: list[str]) -> None:
    """Every namespace except kube-system holds a NetworkPolicy in some repo-owned source.

    kube-system is deliberately excluded: host-network control plane, CoreDNS and the CNI itself live
    there and the portal carries an exact acceptance with that reason (D-KUBE-SYSTEM-NO-NETPOL).
    """
    covered: set[str] = set()
    sources = sorted((root / "gitops/resources").glob("*.yaml")) + sorted((root / "scripts/cluster").glob("*.yaml"))
    for path in sources:
        for d in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(d, dict) and d.get("kind") == "NetworkPolicy":
                covered.add(d["metadata"].get("namespace", ""))
    missing = sorted(ALL_NAMESPACES - covered)
    if missing:
        errors.append(f"namespaces without a repo-owned NetworkPolicy: {missing}")
    if "kube-system" in covered:
        errors.append("kube-system must not get a NetworkPolicy here (D-KUBE-SYSTEM-NO-NETPOL: portal exact acceptance owns it)")


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    for rel in FILES:
        if not (root / rel).is_file():
            errors.append(f"missing {rel}")
    if errors:
        return errors
    _check_max_nodes(root, errors)
    _check_c1(root, errors)
    _check_c2(root, errors)
    _check_c3(root, errors)
    _check_c4(root, errors)
    _check_coverage(root, errors)
    return errors


# (label, file, old, new) - every mutation must make validate() fail.
MUTATIONS: list[tuple[str, str, str, str]] = [
    ("default egress opened to everything", EMPTY_NS, "          port: 53\n---\napiVersion", "          port: 53\n    - {}\n---\napiVersion"),
    ("default DNS egress loses TCP", EMPTY_NS, "        - protocol: TCP\n          port: 53\n", ""),
    ("kube-node-lease drops Egress type", EMPTY_NS, "  namespace: kube-node-lease\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress", "  namespace: kube-node-lease\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress"),
    ("kube-public allows all ingress", EMPTY_NS, "  namespace: kube-public\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress\n  ingress: []", "  namespace: kube-public\n  labels:\n    app.kubernetes.io/managed-by: narwhal-bootstrap\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress\n  ingress:\n    - {}"),
    ("cilium-secrets policy moved to another namespace", CILIUM_NS, "namespace: cilium-secrets", "namespace: cilium-system"),
    ("bootstrap apply made non-fatal", BOOT14, 'kubectl apply -f "${EMPTY_NS_NETPOL}"', 'kubectl apply -f "${EMPTY_NS_NETPOL}" || true'),
    ("bootstrap no longer applies the file", BOOT14, 'EMPTY_NS_NETPOL="/home/vagrant/scripts/cluster/empty-namespace-netpol.yaml"', 'EMPTY_NS_NETPOL="/home/vagrant/scripts/cluster/other.yaml"'),
    ("dev policy gains an egress type", DEV_NS, "  policyTypes:\n    - Ingress\n  ingress:\n    - from:\n        - podSelector: {}", "  policyTypes:\n    - Ingress\n    - Egress\n  ingress:\n    - from:\n        - podSelector: {}"),
    ("dev policy allows any ingress", DEV_NS, "    - from:\n        - podSelector: {}\n", "    - {}\n    - from:\n        - podSelector: {}\n"),
    ("dev policy loses the apisix rule", DEV_NS, "              app.kubernetes.io/name: apisix\n", "              app.kubernetes.io/name: other\n"),
    ("database quota loses limits.memory", QUOTAS, "    limits.memory: 13Gi\n", ""),
    ("devtools limits.cpu below 2x measured", QUOTAS, 'limits.cpu: "109"', 'limits.cpu: "30"'),
    ("devtools limits.memory ignores gitea-backup Job burst", QUOTAS, "limits.memory: 47Gi", "limits.memory: 46Gi"),
    ("security-system limits.memory ignores scan Job bursts", QUOTAS, "limits.memory: 75Gi", "limits.memory: 7Gi"),
    ("security-system limits.cpu ignores scan Job bursts", QUOTAS, 'limits.cpu: "96"', 'limits.cpu: "4"'),
    ("storage limits.cpu ignores maintenance Job bursts", QUOTAS, 'limits.cpu: "80"', 'limits.cpu: "36"'),
    ("storage limits.memory reverts below 15-node need after s3 1Gi", QUOTAS, "limits.memory: 34Gi", "limits.memory: 33Gi"),
    ("platform-system requests.cpu back to 2", QUOTAS, '    requests.cpu: "4"\n    requests.memory: 6Gi', '    requests.cpu: "2"\n    requests.memory: 6Gi'),
    ("istio-system limits.memory sized for one node (ha/Kakao DaemonSets rejected)", QUOTAS, "limits.memory: 44Gi", "limits.memory: 7Gi"),
    ("istio-system limits.cpu sized for one node", QUOTAS, 'limits.cpu: "165"', 'limits.cpu: "30"'),
    ("istio-system pods below the DaemonSet need at MAX_NODES", QUOTAS, '    pods: "45"', '    pods: "30"'),
    ("istio-system pods between the unpadded and the 1.25x padded need", QUOTAS, '    pods: "45"', '    pods: "40"'),
    ("chaos-testing limits.cpu too tight at ha", QUOTAS, 'limits.cpu: "11"', 'limits.cpu: "4"'),
    ("monitoring limits.memory sized for one node", QUOTAS, "limits.memory: 37Gi", "limits.memory: 25Gi"),
    ("LimitRange loses sync-wave", QUOTAS, '    argocd.argoproj.io/sync-wave: "-1"\n', "", ),
    ("cilium-secrets policy folded back into the unconditional file", EMPTY_NS, "  ingress: []\n  egress: []\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress-egress\n  namespace: kube-public", "  ingress: []\n  egress: []\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress-egress\n  namespace: cilium-secrets\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress-egress\n  namespace: kube-public"),
    ("cilium-secrets policy applied unconditionally", BOOT14, 'if kubectl get namespace cilium-secrets >/dev/null 2>&1; then', 'if true; then'),
    ("monitoring requests.memory below 2x measured", QUOTAS, "requests.memory: 11Gi", "requests.memory: 4Gi"),
    ("nfs LimitRange loses max (KSV039)", NQA_GUARD, '      max:\n        cpu: "8"\n        memory: 16Gi\n', ""),
    ("nfs LimitRange loses default limit", NQA_GUARD, '      default:\n        cpu: "4"\n        memory: 2Gi\n', ""),
    ("nfs LimitRange min raised", NQA_GUARD, "      min:\n        cpu: 1m\n        memory: 1Mi\n", "      min:\n        cpu: 500m\n        memory: 1Mi\n"),
    ("nfs LimitRange default limit shrunk below 2Gi", NQA_GUARD, "        cpu: \"4\"\n        memory: 2Gi\n      defaultRequest", "        cpu: \"4\"\n        memory: 512Mi\n      defaultRequest"),
    ("nfs LimitRange max lowered", NQA_GUARD, '        cpu: "8"\n        memory: 16Gi', '        cpu: "1"\n        memory: 16Gi'),
    ("kube-system gains a compute quota key", QUOTAS, '  name: kube-system-object-counts\n  namespace: kube-system\n  labels:\n    app.kubernetes.io/managed-by: narwhal-gitops\nspec:\n  # Measured 2026-12-01: pods 19, services 12, configmaps 12, secrets 10, pvc 0, rc 0.\n  # D-KUBE-SYSTEM-POD-QUOTA: pods = 1.25 x (2 x (19 - 3 DS - 5 static) + 3 DS x 15 nodes + 5 static x 5 masters)\n  # = 1.25 x 92 = 115, set to 120. DS = cilium, cilium-envoy, csi-nfs-node (maxSurge 0); static = etcd, apiserver,\n  # controller-manager, scheduler, kube-vip mirror pods. A rejected cilium pod leaves its node NotReady.\n  # Other counts scale with objects, not nodes: 3x measured stays ample. Checked by R437.\n  hard:\n', '  name: kube-system-object-counts\n  namespace: kube-system\n  labels:\n    app.kubernetes.io/managed-by: narwhal-gitops\nspec:\n  # Measured 2026-12-01: pods 19, services 12, configmaps 12, secrets 10, pvc 0, rc 0.\n  # D-KUBE-SYSTEM-POD-QUOTA: pods = 1.25 x (2 x (19 - 3 DS - 5 static) + 3 DS x 15 nodes + 5 static x 5 masters)\n  # = 1.25 x 92 = 115, set to 120. DS = cilium, cilium-envoy, csi-nfs-node (maxSurge 0); static = etcd, apiserver,\n  # controller-manager, scheduler, kube-vip mirror pods. A rejected cilium pod leaves its node NotReady.\n  # Other counts scale with objects, not nodes: 3x measured stays ample. Checked by R437.\n  hard:\n    limits.memory: 1Gi\n'),
    ("kube-system LimitRange gains a default limit", QUOTAS, "    - type: Container\n      defaultRequest:\n", "    - type: Container\n      default:\n        cpu: \"1\"\n      defaultRequest:\n"),
    ("kube-system pods shrunk back to 80 (15 nodes, 5 masters with static pods)", QUOTAS, '    pods: "120"\n    services: "36"', '    pods: "80"\n    services: "36"'),
    ("Kakao worker_count bound raised past MAX_NODES", TF_VARS, "var.worker_count <= 10", "var.worker_count <= 20"),
    ("Vagrantfile ha worker count raised past MAX_NODES", VAGRANT, 'WORKER_COUNT = TOPOLOGY == "single" ? 0 : 3', 'WORKER_COUNT = TOPOLOGY == "single" ? 0 : 30'),
    ("kube-system pods quota below 2x measured", QUOTAS, '    pods: "120"\n    services: "36"', '    pods: "30"\n    services: "36"'),
    ("monitoring configmaps quota below 2x measured", QUOTAS, '    configmaps: "129"', '    configmaps: "80"'),
    ("istio-system quota moved to another namespace", QUOTAS, "  namespace: istio-system\n", "  namespace: istio-systemx\n"),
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
    ("istiod plaintext xDS 15010 opened", ISTIO_NP, "          port: 15012\n", "          port: 15012\n        - protocol: TCP\n          port: 15010\n"),
    ("istiod xDS opened to every pod", ISTIO_NP, "    - from:\n        - podSelector:\n            matchLabels:\n              app: ztunnel\n        - namespaceSelector: {}\n          podSelector:\n            matchLabels:\n              gateway.istio.io/managed: istio.io-mesh-controller\n      ports:", "    - ports:"),
    ("istiod loses managed-proxy rule", ISTIO_NP, "              gateway.istio.io/managed: istio.io-mesh-controller\n", "              gateway.istio.io/managed: other\n"),
    ("istio-system default-deny removed", ISTIO_NP, "  name: istio-system-default-deny-ingress\n", "  name: istio-system-default-deny-ingressx\n"),
    ("istiod webhook CNP turns on default deny", ISTIO_NP, "    ingress: false\n    egress: false", "    ingress: true\n    egress: false"),
    ("istiod webhook CNP loses kube-apiserver", ISTIO_NP, "        - kube-apiserver\n", ""),
    ("istiod webhook CNP port changed", ISTIO_NP, 'port: "15017"', 'port: "15012"'),
    ("ztunnel metrics port changed", ISTIO_NP, "          port: 15020", "          port: 15021"),
    ("security-system default-deny allows all", SEC_NP, "  policyTypes:\n    - Ingress\n  ingress: []\n", "  policyTypes:\n    - Ingress\n  ingress:\n    - {}\n"),
    ("falcosidekick opened beyond falco and Prometheus", SEC_NP, "          port: 2801\n", "          port: 2801\n        - protocol: TCP\n          port: 2810\n"),
    ("trivy-server opened to Prometheus", SEC_NP, "        - podSelector:\n            matchLabels:\n              app.kubernetes.io/managed-by: trivy-operator\n", "        - podSelector:\n            matchLabels:\n              app.kubernetes.io/managed-by: trivy-operator\n        - podSelector: {}\n"),
    ("trivy-operator metrics port changed", SEC_NP, "          port: 8080", "          port: 9090"),
    ("falco metrics port changed", SEC_NP, "          port: 8765", "          port: 8766"),
    ("istio Application include broken", ISTIO_APP, 'include: "istio-system-ingress-policy.yaml"', 'include: "other.yaml"'),
    ("security Application destination wrong", SEC_APP, "    namespace: security-system\n", "    namespace: devtools\n"),
    ("dev policy moved out of the dev namespace", DEV_NS, "  name: dev-default-deny-ingress\n  namespace: dev\n", "  name: dev-default-deny-ingress\n  namespace: devx\n"),
    ("istio Application unregistered", WAVES, '    "istio-system-ingress-policy": "Network policy configuration, not a separately upgraded component.",\n', ""),
]


def run_mutations(root: Path) -> int:
    with tempfile.TemporaryDirectory(prefix="r437-") as tmp:
        tmp_root = Path(tmp)
        for rel in FILES:
            dst = tmp_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, dst)
        for src in sorted((root / "gitops/resources").glob("*.yaml")) + sorted((root / "scripts/cluster").glob("*.yaml")):
            dst = tmp_root / src.relative_to(root)
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.exists():
                shutil.copy2(src, dst)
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
