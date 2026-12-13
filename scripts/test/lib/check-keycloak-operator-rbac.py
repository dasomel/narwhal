#!/usr/bin/env python3
"""R427: keep Keycloak operator Secret permissions namespace-scoped (lane KC)."""
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "scripts/cluster/keycloak-operator-rbac.yaml"
BOOTSTRAP = ROOT / "scripts/cluster/11-keycloak.sh"
SECRET_ROLES = {"keycloakrealmimportcontroller-secret-access", "keycloakcontroller-secret-access"}
WORKLOAD_ROLE = "keycloakcontroller-workload-read"
NAMESPACED_ONLY = {"secrets", "configmaps", "pods", "pods/log"}


def parse(text):
    return [obj for obj in yaml.safe_load_all(text) if obj]


def check(text, bootstrap=None):
    errors = []
    docs = parse(text)
    roles = {obj["metadata"]["name"]: obj for obj in docs if obj.get("kind") == "ClusterRole"}
    expected = {
        "keycloakcontroller-cluster-role": 6,
        "keycloakrealmimportcontroller-cluster-role": 2,
    }
    if set(roles) != set(expected):
        errors.append("both pinned upstream ClusterRoles must be overridden")
    for name, rule_count in expected.items():
        role = roles.get(name)
        if role is None:
            continue
        rules = role.get("rules", [])
        if len(rules) != rule_count:
            errors.append(f"{name}: non-Secret upstream rule set changed")
        if any(NAMESPACED_ONLY & set(rule.get("resources", [])) for rule in rules):
            errors.append(f"{name}: cluster-wide Secret/ConfigMap/Pod rule remains")
    ns_roles = [o for o in docs if o.get("kind") == "Role" and o["metadata"].get("namespace") == "iam"]
    secret_roles = {
        r["metadata"]["name"] for r in ns_roles
        if any("secrets" in rule.get("resources", []) for rule in r.get("rules", []))
    }
    if secret_roles != SECRET_ROLES:
        errors.append("iam Secret Roles must be exactly the RealmImport and main-controller Roles")
    bindings = [o for o in docs if o.get("kind") == "RoleBinding" and o["metadata"].get("namespace") == "iam"]
    workload = next((r for r in ns_roles if r["metadata"]["name"] == WORKLOAD_ROLE), None)
    if workload is None:
        errors.append(f"{WORKLOAD_ROLE} iam Role (ConfigMaps/Pods) missing")
    elif {res for rule in workload.get("rules", []) for res in rule.get("resources", [])} != {"configmaps", "pods", "pods/log"}:
        errors.append(f"{WORKLOAD_ROLE} must grant exactly configmaps, pods and pods/log")
    for role_name in sorted(SECRET_ROLES | {WORKLOAD_ROLE}):
        if not any(
            b.get("roleRef", {}).get("kind") == "Role"
            and b.get("roleRef", {}).get("name") == role_name
            and {"kind": s.get("kind"), "name": s.get("name"), "namespace": s.get("namespace")} ==
                {"kind": "ServiceAccount", "name": "keycloak-operator", "namespace": "iam"}
            for b in bindings for s in b.get("subjects", [])
        ):
            errors.append(f"{role_name} RoleBinding must bind the iam operator ServiceAccount")
    if bootstrap is not None:
        up_line = 'kubectl apply -n iam -f "$(manifest keycloak-kubernetes.yml)"'
        narrow_line = 'kubectl apply -n iam -f /home/vagrant/scripts/cluster/keycloak-operator-rbac.yaml'
        if 'kubectl apply -n iam -f "$(manifest keycloak-kubernetes.yml)"' not in bootstrap:
            errors.append("pinned upstream manifest apply missing")
        if 'kubectl apply -n iam -f /home/vagrant/scripts/cluster/keycloak-operator-rbac.yaml' not in bootstrap:
            errors.append("narrowing manifest must apply after upstream manifest")
        if up_line in bootstrap and narrow_line in bootstrap and bootstrap.index('kubectl apply -n iam -f "$(manifest keycloak-kubernetes.yml)"') > bootstrap.index(
            'kubectl apply -n iam -f /home/vagrant/scripts/cluster/keycloak-operator-rbac.yaml'
        ):
            errors.append("narrowing manifest must apply after upstream RBAC")
        if "D-KC-RBAC-NARROW" not in bootstrap:
            errors.append("decision comment missing")
        apply_lines = [l.strip() for l in bootstrap.splitlines() if "kubectl apply" in l and "keycloak-operator-rbac.yaml" in l]
        if apply_lines != ["kubectl apply -n iam -f /home/vagrant/scripts/cluster/keycloak-operator-rbac.yaml"]:
            errors.append("narrowing manifest must be applied once via the absolute /home/vagrant path (Vagrant runs from /tmp/vagrant-shell)")
    return errors


def main():
    manifest = MANIFEST.read_text()
    bootstrap = BOOTSTRAP.read_text()
    errors = check(manifest, bootstrap)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    mutations = []
    for name in ("keycloakcontroller-cluster-role", "keycloakrealmimportcontroller-cluster-role"):
        docs = parse(manifest)
        role = next(o for o in docs if o.get("kind") == "ClusterRole" and o["metadata"]["name"] == name)
        role["rules"].append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"]})
        mutations.append((f"restore cluster-wide secrets on {name}", yaml.safe_dump_all(docs, sort_keys=False)))
    for res, verbs in (("configmaps", ["get", "list", "watch"]), ("pods", ["list"])):
        docs = parse(manifest)
        role = next(o for o in docs if o.get("kind") == "ClusterRole" and o["metadata"]["name"] == "keycloakcontroller-cluster-role")
        role["rules"].append({"apiGroups": [""], "resources": [res], "verbs": verbs})
        mutations.append((f"move {res} back to cluster-wide on the main controller", yaml.safe_dump_all(docs, sort_keys=False)))
    docs = parse(manifest)
    docs = [o for o in docs if o["metadata"].get("name") != WORKLOAD_ROLE]
    mutations.append(("drop the workload-read Role and binding", yaml.safe_dump_all(docs, sort_keys=False)))
    docs = parse(manifest)
    docs = [o for o in docs if not (o.get("kind") == "RoleBinding" and o["metadata"].get("namespace") == "iam")]
    mutations.append(("drop the iam RoleBinding", yaml.safe_dump_all(docs, sort_keys=False)))
    docs = parse(manifest)
    docs = [o for o in docs if o["metadata"].get("name") != "keycloakcontroller-secret-access"]
    mutations.append(("drop the main-controller Secret Role and binding", yaml.safe_dump_all(docs, sort_keys=False)))
    up = 'kubectl apply -n iam -f "$(manifest keycloak-kubernetes.yml)"'
    narrow = "kubectl apply -n iam -f /home/vagrant/scripts/cluster/keycloak-operator-rbac.yaml"
    boot_mutations = [
        ("narrowing apply removed", bootstrap.replace(narrow, "true")),
        ("narrowing applied before upstream", bootstrap.replace(narrow, "true").replace(up, narrow + "\n" + up)),
        ("relative BASH_SOURCE path", bootstrap.replace(narrow, 'kubectl apply -n iam -f "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/keycloak-operator-rbac.yaml"')),
    ]
    if "--mutation-verify" in sys.argv:
        for label, changed_boot in boot_mutations:
            assert changed_boot != bootstrap, f"mutation target missing: {label}"
            if not check(manifest, changed_boot):
                print(f"FAIL: mutation not rejected: {label}", file=sys.stderr)
                return 1
        for label, changed in mutations:
            if not check(changed):
                print(f"FAIL: mutation not rejected: {label}", file=sys.stderr)
                return 1
        print(f"PASS: R427 Keycloak operator Secret RBAC namespace-scoped ({len(mutations) + len(boot_mutations)} mutations rejected)")
    else:
        print("PASS: R427 Keycloak operator Secret RBAC namespace-scoped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
