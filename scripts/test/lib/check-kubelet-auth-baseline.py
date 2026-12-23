#!/usr/bin/env python3
"""R451 (#113): pin the explicit kubelet authn/authz baseline and the node-subresource RBAC allowlist.

D-KUBELET-AUTH-BASELINE: the kubeadm config declares every kubelet auth value explicitly, and only
the roles in ALLOWLIST may reach nodes/proxy, nodes/log, nodes/metrics, nodes/stats or nodes/spec
(or a core-group wildcard, `*/<sub>` form or `kubectl create clusterrole|role --resource=` that implies them) in the repository sources. Cost: a new in-repo grant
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
SCAN_DIRS = ("gitops", "scripts", "csp")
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


def role_items(docs):
    for doc in docs:
        if doc.get("kind") == "List":
            yield from (i for i in doc.get("items") or [] if isinstance(i, dict))
        else:
            yield doc


def grant_resource(res, core):
    # Returns the offending resource string, or None. "*/proxy" on the core group is nodes/proxy.
    if not isinstance(res, str) or not core:
        return None
    if res == "*":
        return res
    head, _, sub = res.partition("/")
    if head in ("nodes", "*") and (sub == "*" or sub in SUBRESOURCES):
        return res
    return None


def cli_grants(text):
    # kubectl create clusterrole|role NAME --resource=a,b (line continuations joined).
    joined = re.sub(r"\\\n", " ", text)
    for m in re.finditer(r"kubectl\s+create\s+(?:cluster)?role\s+(\S+)([^\n]*)", joined):
        for flag in re.finditer(r"--resources?[= ]['\"]?([^\s'\"]+)", m.group(2)):
            for res in flag.group(1).split(","):
                if "." not in res.split("/", 1)[0] and grant_resource(res, True):
                    yield m.group(1).strip("'\""), res


UNPARSED_WILDCARD = re.compile(
    r"resources:\s*\[[^\]]*[\"']\*[\"']|resources:\s*(?:\n\s*-[^\n]*)*?\n\s*-\s*[\"']?\*[\"']?\s*(?:\n|$)")


def strip_audit_policy(text):
    # D-AUDIT-STREAM (#1147): an audit Policy heredoc names nodes/proxy but grants nothing. Only a heredoc that
    # parses as exactly one audit.k8s.io Policy is removed; everything else stays in the fail-closed scan.
    def drop(match):
        try:
            doc = yaml.safe_load(match.group(2))
        except yaml.YAMLError:
            return match.group(0)
        audit = (isinstance(doc, dict) and str(doc.get("apiVersion", "")).startswith("audit.k8s.io/")
                 and doc.get("kind") == "Policy")
        return "" if audit else match.group(0)

    return re.sub(r"<<'(\w+)'[^\n]*\n(.*?)\n\1$", drop, text, flags=re.S | re.M)


def rbac_errors(files):
    errors = []
    found = set()
    for rel, text in files.items():
        for name, res in cli_grants(text):
            found.add((rel, name, res))
        if "rules:" not in text or "resources" not in text:
            continue
        docs = role_docs(text)
        if docs is None:
            text = strip_audit_policy(text)
            # D-UNPARSED: fail closed when an unparseable file mentions a node subresource or a
            # resources wildcard (apiGroups cannot be told apart there, so any wildcard counts).
            if (re.search(r"(?:nodes|\*)/(\*|" + "|".join(SUBRESOURCES) + r")\b", text)
                    or UNPARSED_WILDCARD.search(text)):
                errors.append(f"{rel}: unparseable RBAC file mentions a nodes subresource or resources wildcard")
            continue
        for doc in role_items(docs):
            if doc.get("kind") not in ("ClusterRole", "Role"):
                continue
            name = str((doc.get("metadata") or {}).get("name", "?"))
            for rule in doc.get("rules") or []:
                groups = rule.get("apiGroups") or []
                core = "" in groups or "*" in groups
                for res in rule.get("resources") or []:
                    hit = grant_resource(res, core)
                    if hit:
                        found.add((rel, name, hit))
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
    init_case("AlwaysAllow authorizer added", 'value: "Node,RBAC"', 'value: "Node,RBAC,AlwaysAllow"',
              "must not include AlwaysAllow")
    init_case("NodeRestriction disabled", 'value: "NodeRestriction,EventRateLimit"',
              'value: "NodeRestriction,EventRateLimit"\n    - name: disable-admission-plugins\n      value: "NodeRestriction"',
              "must not disable NodeRestriction")
    init_case("NodeRestriction dropped", 'value: "NodeRestriction,EventRateLimit"', 'value: "EventRateLimit"',
              "must explicitly include NodeRestriction")

    grant = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: evil\nrules:\n"
             "  - apiGroups: [\"\"]\n    resources: [{res}]\n    verbs: [get]\n")
    for res, label in (('"nodes/proxy"', "new nodes/proxy grant"), ('"nodes/log"', "new nodes/log grant"),
                       ('"nodes/stats"', "new nodes/stats grant"), ('"nodes/spec"', "new nodes/spec grant"),
                       ('"nodes/*"', "nodes subresource wildcard"), ('"*"', "core wildcard resources")):
        cases.append((label, {**files, "gitops/resources/evil-rbac.yaml": grant.format(res=res)},
                      "is not in the R451 allowlist"))
    allow = "is not in the R451 allowlist"
    for res, label in (('"*/proxy"', "core */proxy grant"), ('"*/log"', "core */log grant"),
                       ('"*/stats"', "core */stats grant"), ('"*/metrics"', "core */metrics grant"),
                       ('"*/spec"', "core */spec grant")):
        cases.append((label, {**files, "gitops/resources/evil-rbac.yaml": grant.format(res=res)}, allow))
    cases.append(("apiGroups wildcard on nodes/proxy", {**files, "gitops/resources/evil-rbac.yaml":
                  grant.format(res='"nodes/proxy"').replace('apiGroups: [""]', 'apiGroups: ["*"]')}, allow))
    cases.append(("Role (not ClusterRole) grant", {**files, "gitops/resources/evil-rbac.yaml":
                  grant.format(res='"nodes/proxy"').replace("kind: ClusterRole", "kind: Role")}, allow))
    listed = ("apiVersion: v1\nkind: List\nitems:\n  - apiVersion: rbac.authorization.k8s.io/v1\n"
              "    kind: ClusterRole\n    metadata:\n      name: evil\n    rules:\n"
              "      - apiGroups: [\"\"]\n        resources: [\"nodes/proxy\"]\n        verbs: [get]\n")
    cases.append(("ClusterRole inside kind: List", {**files, "gitops/resources/evil-list.yaml": listed}, allow))
    broken = "key: [unclosed\nrules:\n  - apiGroups: [\"\"]\n    resources: {res}\n"
    cases.append(("unparseable file with nodes/ subresource", {**files, "scripts/cluster/evil.sh":
                  broken.format(res='["nodes/proxy"]')}, "unparseable RBAC file"))
    cases.append(("unparseable file with core */proxy", {**files, "scripts/cluster/evil.sh":
                  broken.format(res='["*/proxy"]')}, "unparseable RBAC file"))
    cases.append(("unparseable file with flow wildcard", {**files, "scripts/cluster/evil.sh":
                  broken.format(res='["*"]')}, "unparseable RBAC file"))
    cases.append(("unparseable file with block wildcard", {**files, "scripts/cluster/evil.sh":
                  broken.replace("resources: {res}", "resources:\n      - pods\n      - '*'")}, "unparseable RBAC file"))
    policy = "cat <<'AUDEOF' >p\napiVersion: audit.k8s.io/v1\nkind: {kind}\nrules:\n  - resources: [\"nodes/proxy\"]\nAUDEOF\n"
    cases.append(("non-Policy heredoc with nodes/proxy", {**files, "scripts/cluster/evil.sh":
                  "key: [unclosed\n" + policy.format(kind="ClusterRole")}, "unparseable RBAC file"))
    cases.append(("grant outside an audit policy heredoc", {**files, "scripts/cluster/evil.sh":
                  policy.format(kind="Policy") + broken.format(res='["nodes/proxy"]')}, "unparseable RBAC file"))
    for cmd, label in (("kubectl create clusterrole evil --verb=get --resource=nodes/proxy", "kubectl create clusterrole nodes/proxy"),
                       ("kubectl create role evil --verb=get --resource=pods,nodes/log", "kubectl create role nodes/log"),
                       ("kubectl create clusterrole evil --verb=get --resource='*'", "kubectl create clusterrole *"),
                       ("kubectl create clusterrole evil --verb=get \\\n  --resource=nodes/stats", "kubectl create clusterrole continuation")):
        cases.append((label, {**files, "scripts/cluster/evil.sh": "#!/bin/bash\n" + cmd + "\n"}, allow))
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
