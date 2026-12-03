#!/usr/bin/env python3
"""R451 (#113): pin the explicit kubelet authn/authz baseline and the node-subresource RBAC allowlist.

D-KUBELET-AUTH-BASELINE: the kubeadm config declares every kubelet auth value explicitly, and only
the roles in ALLOWLIST may reach nodes/proxy, nodes/log, nodes/metrics, nodes/stats or nodes/spec
(or a core-group wildcard that implies them) in the repository sources. Cost: a new in-repo grant
needs an allowlist row plus a docs/common/kubelet-api-baseline.md row. Escape: none, by design;
chart-rendered roles are covered live by scripts/verify/kubelet-authz-check.sh.
"""

import argparse
import copy
import importlib.util
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
INIT = "scripts/cluster/02-init-cluster.sh"
SCAN_DIRS = ("gitops", "scripts")
SCAN_SUFFIXES = {".yaml", ".yml", ".tpl", ".sh"}
SKIP_PARTS = ("scripts/test/", "scripts/verify/")
SUBRESOURCES = ("proxy", "log", "metrics", "stats", "spec")
CA = "/etc/kubernetes/pki/ca.crt"

# (path, role name, resource) -> reason. Wildcards and nodes/* subresources both land here.
ALLOWLIST = {
    ("gitops/charts/kubernetes-dashboard/charts/metrics-server/templates/clusterrole.yaml",
     "tpl-printf-system-s-include-metrics-server-fullname", "nodes/metrics"):
        "metrics-server scrapes kubelet /metrics/resource; read-only get",
}

_spec = importlib.util.spec_from_file_location(
    "kubelet_authz_baseline", Path(__file__).with_name("check-kubelet-authz-baseline.py"))
_base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_base)


def kubeadm_docs(init_text):
    kubelet, cluster = _base.parse_kubeadm_documents(init_text)
    if not isinstance(kubelet, dict) or not isinstance(cluster, dict):
        raise ValueError("kubeadm documents are not parseable YAML")
    return kubelet, cluster


def kubelet_errors(init_text):
    errors = []
    try:
        kubelet, cluster = kubeadm_docs(init_text)
        args = _base.apiserver_args(cluster)
    except ValueError as exc:
        return [f"kubeadm config unresolvable: {exc}"]
    authn = kubelet.get("authentication") or {}
    if (authn.get("anonymous") or {}).get("enabled") is not False:
        errors.append("kubelet authentication.anonymous.enabled must be explicitly false")
    if (authn.get("webhook") or {}).get("enabled") is not True:
        errors.append("kubelet authentication.webhook.enabled must be explicitly true")
    if ((authn.get("x509") or {}).get("clientCAFile")) != CA:
        errors.append(f"kubelet authentication.x509.clientCAFile must be explicitly {CA}")
    if (kubelet.get("authorization") or {}).get("mode") != "Webhook":
        errors.append("kubelet authorization.mode must be explicitly Webhook")
    if kubelet.get("readOnlyPort") != 0:
        errors.append("kubelet readOnlyPort must be explicitly 0")
    modes = args.get("authorization-mode", "").split(",")
    for needed in ("Node", "RBAC"):
        if needed not in modes:
            errors.append(f"apiserver authorization-mode must explicitly include {needed}")
    if "AlwaysAllow" in modes:
        errors.append("apiserver authorization-mode must not include AlwaysAllow")
    if "NodeRestriction" not in args.get("enable-admission-plugins", "").split(","):
        errors.append("apiserver enable-admission-plugins must explicitly include NodeRestriction")
    if "NodeRestriction" in args.get("disable-admission-plugins", "").split(","):
        errors.append("apiserver disable-admission-plugins must not disable NodeRestriction")
    return errors


def load_sources():
    files = {}
    for base in SCAN_DIRS:
        for path in sorted((ROOT / base).rglob("*")):
            rel = path.relative_to(ROOT).as_posix()
            if (not path.is_file() or path.suffix not in SCAN_SUFFIXES
                    or any(part in rel for part in SKIP_PARTS)):
                continue
            files[rel] = path.read_text(encoding="utf-8", errors="replace")
    return files


def sanitize(text):
    # Helm directive-only lines vanish; inline {{ ... }} becomes a stable placeholder.
    text = re.sub(r"(?m)^\s*\{\{.*\}\}\s*$", "", text)
    return re.sub(r"\{\{-?\s*(.*?)\s*-?\}\}", lambda m: "tpl-" + re.sub(r"\W+", "-", m.group(1)).strip("-"), text)


def role_docs(text):
    try:
        return [d for d in yaml.safe_load_all(sanitize(text)) if isinstance(d, dict)]
    except yaml.YAMLError:
        return None


def rbac_errors(files):
    errors = []
    found = set()
    for rel, text in files.items():
        if "rules:" not in text or "resources" not in text:
            continue
        docs = role_docs(text)
        if docs is None:
            # D-UNPARSED: fail closed only when an unparseable file mentions a node subresource.
            if re.search(r"nodes/(\*|" + "|".join(SUBRESOURCES) + r")\b", text):
                errors.append(f"{rel}: unparseable RBAC file mentions a nodes subresource")
            continue
        for doc in docs:
            if doc.get("kind") not in ("ClusterRole", "Role"):
                continue
            name = str((doc.get("metadata") or {}).get("name", "?"))
            for rule in doc.get("rules") or []:
                groups = rule.get("apiGroups") or []
                core = "" in groups or "*" in groups
                for res in rule.get("resources") or []:
                    sub = res.startswith("nodes/") and (res == "nodes/*" or res.split("/", 1)[1] in SUBRESOURCES)
                    wild = res == "*" and core
                    if (sub and core) or wild:
                        found.add((rel, name, res))
    for key in sorted(found - ALLOWLIST.keys()):
        errors.append(f"RBAC grant {key[2]} in role {key[1]} ({key[0]}) is not in the R451 allowlist")
    for key in sorted(ALLOWLIST.keys() - found):
        errors.append(f"R451 allowlist entry {key} no longer matches a grant; remove it")
    return errors


def evaluate(files):
    return kubelet_errors(files[INIT]) + rbac_errors(files)


def mutation_verify(files):
    init = files[INIT]
    cases = []

    def init_case(label, old, new, expect):
        assert old in init, f"mutation source missing: {label}"
        cases.append((label, {**files, INIT: init.replace(old, new, 1)}, expect))

    init_case("anonymous true", "anonymous:\n    enabled: false", "anonymous:\n    enabled: true",
              "anonymous.enabled must be explicitly false")
    init_case("webhook authn off", "webhook:\n    enabled: true", "webhook:\n    enabled: false",
              "webhook.enabled must be explicitly true")
    init_case("clientCAFile dropped", f"  x509:\n    clientCAFile: {CA}\n", "",
              "clientCAFile must be explicitly")
    init_case("authz AlwaysAllow", "mode: Webhook", "mode: AlwaysAllow", "authorization.mode must be explicitly Webhook")
    init_case("readOnlyPort open", "readOnlyPort: 0", "readOnlyPort: 10255", "readOnlyPort must be explicitly 0")
    init_case("Node authorizer dropped", 'value: "Node,RBAC"', 'value: "RBAC"', "must explicitly include Node")
    init_case("RBAC authorizer dropped", 'value: "Node,RBAC"', 'value: "Node"', "must explicitly include RBAC")
    init_case("NodeRestriction dropped", 'value: "NodeRestriction,EventRateLimit"', 'value: "EventRateLimit"',
              "must explicitly include NodeRestriction")

    grant = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: evil\nrules:\n"
             "  - apiGroups: [\"\"]\n    resources: [{res}]\n    verbs: [get]\n")
    for res, label in (('"nodes/proxy"', "new nodes/proxy grant"), ('"nodes/log"', "new nodes/log grant"),
                       ('"nodes/stats"', "new nodes/stats grant"), ('"nodes/spec"', "new nodes/spec grant"),
                       ('"nodes/*"', "nodes subresource wildcard"), ('"*"', "core wildcard resources")):
        cases.append((label, {**files, "gitops/resources/evil-rbac.yaml": grant.format(res=res)},
                      "is not in the R451 allowlist"))
    stale = {k: v for k, v in files.items()
             if not k.endswith("metrics-server/templates/clusterrole.yaml")}
    cases.append(("stale allowlist entry", stale, "no longer matches a grant"))

    for label, mutated, expect in cases:
        errors = evaluate(mutated)
        if not any(expect in e for e in errors):
            raise ValueError(f"mutation survived or wrong error: {label} (expected {expect!r}, got {errors})")
    print(f"PASS --mutation-verify rejected all {len(cases)} R451 mutations with the expected error")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    try:
        files = load_sources()
        errors = evaluate(files)
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        if errors:
            return 1
        print(f"PASS kubelet auth baseline explicit; {len(ALLOWLIST)} allowlisted node-subresource grant(s) "
              f"across {len(files)} scanned file(s)")
        if args.mutation_verify:
            mutation_verify(copy.copy(files))
    except (OSError, ValueError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
