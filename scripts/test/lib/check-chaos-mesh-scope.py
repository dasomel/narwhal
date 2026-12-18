#!/usr/bin/env python3
"""R406: Pin the Chaos Mesh controller identity, namespace and explicit RBAC."""

from __future__ import annotations

import copy
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    "app": ROOT / "gitops/charts/narwhal-apps/templates/chaos-mesh.yaml",
    "rbac": ROOT / "gitops/resources/chaos-mesh-rbac.yaml",
    "images": ROOT / "scripts/airgap/images.txt",
    "digests": ROOT / "scripts/airgap/lib/image-digests.tsv",
    "versions": ROOT / "VERSIONS.md",
    "reg": ROOT / "scripts/test/regression-check-kakao.sh",
}
NAMESPACE = "chaos-testing"
EXPECTED_VERSION = "2.8.10"
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


SA = "chaos-controller-manager"
RBAC_API = "rbac.authorization.k8s.io"


def rule(group: str, resources: str, verbs: str, *, name: str = "") -> dict:
    result = {"apiGroups": [group], "resources": resources.split(), "verbs": verbs.split()}
    if name:
        result["resourceNames"] = [name]
    return result


# Independent allowlist for the 2.8.10 call sites documented in chaos-mesh-rbac.yaml.
ROLES = {
    ("Role", f"{SA}-experiments"): [
        rule("chaos-mesh.org",
             "awschaos azurechaos blockchaos dnschaos gcpchaos httpchaos iochaos jvmchaos "
             "kernelchaos networkchaos physicalmachinechaos podchaos stresschaos timechaos schedules workflows",
             "get list watch create update delete"),
        rule("chaos-mesh.org", "podhttpchaos podiochaos podnetworkchaos", "get list watch create update"),
        rule("chaos-mesh.org", "statuschecks workflownodes", "get list watch create delete"),
        rule("chaos-mesh.org",
             "podhttpchaos/status podiochaos/status podnetworkchaos/status statuschecks/status "
             "workflownodes/status workflows/status", "update"),
        rule("chaos-mesh.org", "schedules/finalizers workflownodes/finalizers workflows/finalizers", "update"),
        rule("chaos-mesh.org", "schedule workflow", "create update"),
        rule("chaos-mesh.org", "physicalmachines", "get list watch"),
        rule("", "persistentvolumeclaims", "get list watch"),
        rule("", "pods", "get list watch create delete patch"),
        rule("", "pods/log", "get"),
        rule("", "secrets", "get list watch"),
    ],
    ("Role", f"{SA}-control-plane"): [
        rule("coordination.k8s.io", "leases", "create"),
        rule("coordination.k8s.io", "leases", "get update", name="chaos-mesh"),
        rule("discovery.k8s.io", "endpointslices", "list watch"),
        rule("", "events", "create patch"),
    ],
    ("ClusterRole", f"{SA}-cluster"): [
        rule("", "nodes persistentvolumes", "get list watch"),
        rule("authorization.k8s.io", "subjectaccessreviews", "create"),
        rule("chaos-mesh.org", "remoteclusters", "get list watch update"),
        rule("chaos-mesh.org", "remoteclusters/status", "update"),
        rule("chaos-mesh.org", "physicalmachinechaos workflownodes", "use"),
    ],
}


def check_rbac(docs: list[dict]) -> list[str]:
    expected = {("ServiceAccount", SA): {
        "apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": SA, "namespace": NAMESPACE},
    }}
    for (kind, name), rules in ROLES.items():
        binding = kind + "Binding"
        metadata = {"name": name}
        if kind == "Role":
            metadata["namespace"] = NAMESPACE
        shared = {"apiVersion": f"{RBAC_API}/v1", "metadata": metadata}
        expected[kind, name] = dict(shared, kind=kind, rules=rules)
        expected[binding, name] = dict(
            shared,
            kind=binding,
            roleRef={"apiGroup": RBAC_API, "kind": kind, "name": name},
            subjects=[{"kind": "ServiceAccount", "name": SA, "namespace": NAMESPACE}],
        )

    errors = []
    for doc in docs:
        key = doc["kind"], doc["metadata"]["name"]
        if doc != expected.pop(key, None):
            errors.append(f"Unexpected RBAC object or rules: {key[0]}/{key[1]}")
    errors.extend(f"Missing RBAC object: {kind}/{name}" for kind, name in expected)
    return errors


def check(texts: dict[str, str]) -> list[str]:
    try:
        spec = yaml.safe_load(texts["app"])["spec"]
        chart, rbac = spec["sources"]
        helm = chart["helm"]
        vo = helm["valuesObject"]
        dest = spec["destination"]["namespace"]
        errors = check_rbac([doc for doc in yaml.safe_load_all(texts["rbac"]) if doc is not None])
    except (yaml.YAMLError, KeyError, TypeError, ValueError) as exc:
        return [f"Incomplete Chaos Mesh Application or RBAC manifests: {exc}"]

    if "source" in spec or chart.get("chart") != "chaos-mesh" or chart.get("path") is not None:
        errors.append("The Application must use the Chaos Mesh Helm chart and its Git RBAC source")
    rev = str(chart.get("targetRevision") or "")
    if rev != EXPECTED_VERSION:
        errors.append(f"chaos-mesh targetRevision must be {EXPECTED_VERSION}, got {rev!r}")
    if (vo.get("images") or {}).get("registry") != "ghcr.io":
        errors.append("valuesObject.images.registry must be 'ghcr.io' (chart 2.8.10 defaults to unmirrored cr.chaos-mesh.dev)")
    for comp_key in ("chaosDaemon", "controllerManager", "dashboard", "dnsServer"):
        comp_reg = ((vo.get(comp_key) or {}).get("image") or {}).get("registry")
        if comp_reg not in (None, "", "ghcr.io"):
            errors.append(f"{comp_key}.image.registry must not override ghcr.io, got {comp_reg!r}")
    if rbac != {
        "repoURL": "{{ .Values.repoURL }}",
        "targetRevision": "HEAD",
        "path": "resources",
        "directory": {"include": FILES["rbac"].name},
    }:
        errors.append("The Application must load only chaos-mesh-rbac.yaml from its Git source")
    if set(helm) != {"valuesObject"}:
        errors.append("The chart Helm source must use valuesObject without overrides")
    if (vo.get("rbac") or {}).get("create") is not False:
        errors.append("rbac.create must be boolean false")
    if (vo.get("chaosDaemon") or {}).get("podSecurityPolicy") not in (None, False) or vo.get("extraObjects"):
        errors.append("Daemon PSP and chart extraObjects must stay disabled")
    for component in ("dashboard", "dnsServer"):
        if (vo.get(component) or {}).get("create") is not False:
            errors.append(f"{component}.create must be boolean false")
    if dest != NAMESPACE:
        errors.append(f"destination.namespace must be {NAMESPACE}, got {dest!r}")
    if vo.get("clusterScoped") is not False:
        errors.append(f"clusterScoped must be boolean false, got {vo.get('clusterScoped')!r}")
    cm = vo.get("controllerManager") or {}
    if cm.get("serviceAccount") != SA or cm.get("serviceAccountCreate") is not True:
        errors.append(f"Controller Deployment must use the explicit {SA} ServiceAccount")
    if cm.get("targetNamespace") != NAMESPACE:
        errors.append(f"controllerManager.targetNamespace must be {NAMESPACE}, got {cm.get('targetNamespace')!r}")
    if cm.get("enableFilterNamespace") is not False:
        errors.append("controllerManager.enableFilterNamespace must be false in namespace-scoped mode")

    sc = cm.get("securityContext") or {}
    if sc.get("runAsNonRoot") is not True:
        errors.append("controllerManager.securityContext.runAsNonRoot must be true")
    for key in ("runAsUser", "runAsGroup"):
        v = sc.get(key)
        if type(v) is not int or v != 65532:
            errors.append(f"controllerManager.securityContext.{key} must be 65532, got {v!r}")
    if (sc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        errors.append("controllerManager.securityContext.seccompProfile.type must be RuntimeDefault")

    want_refs = {
        f"ghcr.io/chaos-mesh/chaos-daemon:v{EXPECTED_VERSION}",
        f"ghcr.io/chaos-mesh/chaos-mesh:v{EXPECTED_VERSION}",
    }
    img_refs = {
        line.strip()
        for line in texts["images"].splitlines()
        if line.strip() and not line.lstrip().startswith("#") and "chaos-mesh/" in line
    }
    if img_refs != want_refs:
        errors.append(f"images.txt chaos-mesh entries must be {sorted(want_refs)}, got {sorted(img_refs)}")

    digest_rows: dict[str, list[str]] = {}
    for line in texts["digests"].splitlines():
        if line.strip() and not line.startswith("#") and "chaos-mesh/" in line:
            cols = line.split("\t")
            digest_rows[cols[0]] = cols
    if set(digest_rows) != want_refs:
        errors.append(f"image-digests.tsv chaos-mesh keys must be {sorted(want_refs)}, got {sorted(digest_rows)}")
    for ref in sorted(want_refs & set(digest_rows)):
        cols = digest_rows[ref]
        if len(cols) != 4 or not SHA256_RE.match(cols[1]):
            errors.append(f"image-digests.tsv malformed row for {ref}: {cols!r}")

    if f"| Chaos Mesh | v{EXPECTED_VERSION} (chart {EXPECTED_VERSION}) |" not in texts["versions"]:
        errors.append(f"VERSIONS.md must declare '| Chaos Mesh | v{EXPECTED_VERSION} (chart {EXPECTED_VERSION}) |'")

    if "check R406 " not in texts["reg"] or "check-chaos-mesh-scope.py --mutation-verify" not in texts["reg"]:
        errors.append("scripts/test/regression-check-kakao.sh must wire R406 with --mutation-verify")
    return errors


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("targetRevision drift", "app", "targetRevision: 2.8.10", "targetRevision: 2.8.3"),
    ("images.registry removed (chart 2.8.10 cr.chaos-mesh.dev default)", "app", "            registry: ghcr.io\n", ""),
    ("images.registry cr.chaos-mesh.dev", "app", "registry: ghcr.io", "registry: cr.chaos-mesh.dev"),
    ("clusterScoped back to true", "app", "clusterScoped: false", "clusterScoped: true"),
    ("clusterScoped removed (chart default true)", "app", "          clusterScoped: false\n", ""),
    ("clusterScoped quoted string", "app", "clusterScoped: false", 'clusterScoped: "false"'),
    ("targetNamespace other namespace", "app", "targetNamespace: chaos-testing", "targetNamespace: default"),
    ("targetNamespace removed (chart default chaos-mesh)", "app", "            targetNamespace: chaos-testing\n", ""),
    ("destination namespace moved", "app", "    namespace: chaos-testing\n  # The controller", "    namespace: chaos-mesh\n  # The controller"),
    ("annotation filter re-enabled", "app", "enableFilterNamespace: false", "enableFilterNamespace: true"),
    ("runAsNonRoot false", "app", "runAsNonRoot: true", "runAsNonRoot: false"),
    ("runAsNonRoot removed", "app", "              runAsNonRoot: true\n", ""),
    ("runAsUser root", "app", "runAsUser: 65532", "runAsUser: 0"),
    ("runAsGroup removed", "app", "              runAsGroup: 65532\n", ""),
    ("seccomp Unconfined", "app", "type: RuntimeDefault", "type: Unconfined"),
    ("securityContext dropped", "app",
     "            securityContext:\n              runAsNonRoot: true\n              runAsUser: 65532\n"
     "              runAsGroup: 65532\n              seccompProfile:\n                type: RuntimeDefault\n", ""),
    ("runAsUser changed to 1", "app", "runAsUser: 65532", "runAsUser: 1"),
    ("chart RBAC enabled", "app", "rbac:\n            create: false", "rbac:\n            create: true"),
    ("Helm parameter restores cluster scope", "app", "      helm:\n",
     "      helm:\n        parameters: [{name: clusterScoped, value: 'true'}]\n"),
    ("Git RBAC source points elsewhere", "app", "include: chaos-mesh-rbac.yaml", "include: rbac-policies.yaml"),
    ("wildcard verb", "rbac", "verbs: [get, list, watch]", 'verbs: ["*"]'),
    ("wildcard resource", "rbac", "resources: [physicalmachines]", 'resources: ["*"]'),
    ("RemoteCluster rule dropped", "rbac",
     "  - apiGroups: [chaos-mesh.org]\n    resources: [remoteclusters]\n    verbs: [get, list, watch, update]\n", ""),
    ("RemoteCluster status update dropped", "rbac",
     "  - apiGroups: [chaos-mesh.org]\n    resources: [remoteclusters/status]\n    verbs: [update]\n", ""),
    ("validate-auth use verb dropped (v2.8.10 SAR on workflownodes)", "rbac",
     "    resources: [physicalmachinechaos, workflownodes]\n    verbs: [use]\n",
     "    resources: [physicalmachinechaos, workflownodes]\n    verbs: [get]\n"),
    ("RemoteCluster delete added", "rbac", "verbs: [get, list, watch, update]\n  - apiGroups: [chaos-mesh.org]\n    resources: [remoteclusters/status]",
     "verbs: [get, list, watch, update, delete]\n  - apiGroups: [chaos-mesh.org]\n    resources: [remoteclusters/status]"),
    ("Secret write added", "rbac", "resources: [secrets]\n    verbs: [get, list, watch]",
     "resources: [secrets]\n    verbs: [get, list, watch, patch]"),
    ("PVC reads moved to cluster scope", "rbac", "resources: [nodes, persistentvolumes]",
     "resources: [nodes, persistentvolumes, persistentvolumeclaims]"),
    ("schedule/workflow SAR update verb dropped", "rbac",
     "    resources: [schedule, workflow]\n    verbs: [create, update]",
     "    resources: [schedule, workflow]\n    verbs: [create]"),
    ("images.txt chaos-daemon tag drift", "images",
     "ghcr.io/chaos-mesh/chaos-daemon:v2.8.10", "ghcr.io/chaos-mesh/chaos-daemon:v2.8.3"),
    ("images.txt unused chaos-dashboard added while dashboard.create=false", "images",
     "ghcr.io/chaos-mesh/chaos-mesh:v2.8.10\n",
     "ghcr.io/chaos-mesh/chaos-mesh:v2.8.10\nghcr.io/chaos-mesh/chaos-dashboard:v2.8.10\n"),
    ("image-digests.tsv chaos-mesh row missing", "digests",
     "ghcr.io/chaos-mesh/chaos-mesh:v2.8.10\t", "ghcr.io/chaos-mesh/chaos-mesh:v2.8.3\t"),
    ("VERSIONS.md Chaos Mesh row drift", "versions",
     "| Chaos Mesh | v2.8.10 (chart 2.8.10) |", "| Chaos Mesh | v2.8.3 (chart 2.8.3) |"),
    ("drop R406 wiring", "reg", "check R406 ", "check R9999 "),
]


def main() -> int:
    texts = {k: p.read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1

    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if old not in mutated[key]:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            mutated[key] = mutated[key].replace(old, new, 1)
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
        print(f"PASS: R406 Chaos Mesh namespace scope, explicit RBAC and non-root identity ({len(MUTATIONS)} mutations rejected)")
        return 0

    print("PASS: R406 Chaos Mesh namespace scope, explicit RBAC and non-root identity")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
