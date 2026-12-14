#!/usr/bin/env python3
"""Fsbackup RBAC checks and mutation verification for Velero (issue #418, D-vrbac-4)."""

import copy
from pathlib import Path
from typing import Callable
import yaml

FORBIDDEN_EVENT_GROUPS = {"", "events.k8s.io"}


def check_fsbackup_role(path: Path, role: dict) -> list[str]:
    problems = []

    # (a) the union of verbs on ("", "nodes") across ClusterRole rules must equal exactly {"get", "list"}
    node_verbs = set()
    for rule in role.get("rules", []):
        groups = rule.get("apiGroups", [])
        resources = rule.get("resources", [])
        verbs = rule.get("verbs", [])
        if "" in groups and "nodes" in resources:
            node_verbs.update(verbs)
    if node_verbs != {"get", "list"}:
        problems.append(f"{path}: nodes verbs across ClusterRole rules must equal exactly {{'get', 'list'}}, got {node_verbs}")

    # (b) no ClusterRole rule may mention resource "events" in group "" or "events.k8s.io",
    # nor grant deletecollection cluster-wide (D-VELERO-RBAC-119 scopes deletecollection to storage)
    for rule in role.get("rules", []):
        groups = set(rule.get("apiGroups", []))
        resources = set(rule.get("resources", []))
        verbs = set(rule.get("verbs", []))
        if "events" in resources and (groups & FORBIDDEN_EVENT_GROUPS):
            problems.append(f"{path}: cluster-wide events rule is forbidden (groups: {sorted(groups)})")
        if ("deletecollection" in verbs or "*" in verbs) and groups != {"velero.io"}:
            problems.append(f"{path}: cluster-wide deletecollection is forbidden outside velero.io (groups: {sorted(groups)}, resources: {sorted(resources)})")

    # (c) Role and RoleBinding velero-node-agent-events and velero-dataupload-configmaps in namespace storage
    try:
        docs = list(yaml.safe_load_all(path.read_text()))
    except (yaml.YAMLError, OSError) as exc:
        return [f"{path}: failed to read documents for fsbackup check: {exc}"]

    # velero-pod-logs (pods/log get, D-pvb-log, #431) is checked by check-velero-pvb-excludes.py.
    other_roles = {"velero-pod-logs", "velero-dataupload-configmaps"}
    roles = [d for d in docs if isinstance(d, dict) and d.get("kind") == "Role" and d.get("metadata", {}).get("name") not in other_roles]
    matching_roles = [r for r in roles if r.get("metadata", {}).get("name") == "velero-node-agent-events"]
    if len(matching_roles) != 1 or len(roles) != 1:
        problems.append(f"{path}: expected exactly one Role named velero-node-agent-events, found {len(matching_roles)} matching out of {len(roles)} Roles")
    elif matching_roles:
        role_doc = matching_roles[0]
        if role_doc.get("metadata", {}).get("namespace") != "storage":
            problems.append(f"{path}: Role velero-node-agent-events namespace must be storage, got {role_doc.get('metadata', {}).get('namespace')}")
        rules = role_doc.get("rules", [])
        if len(rules) != 1:
            problems.append(f"{path}: Role velero-node-agent-events must have exactly 1 rule, got {len(rules)}")
        else:
            r0 = rules[0]
            if r0.get("apiGroups") != [""]:
                problems.append(f"{path}: Role velero-node-agent-events apiGroups must be [''], got {r0.get('apiGroups')}")
            if r0.get("resources") != ["events"]:
                problems.append(f"{path}: Role velero-node-agent-events resources must be ['events'], got {r0.get('resources')}")
            verbs = set(r0.get("verbs", []))
            if verbs != {"get", "list", "watch"} or len(r0.get("verbs", [])) != 3:
                problems.append(f"{path}: Role velero-node-agent-events verbs must be get, list, watch; got {r0.get('verbs')}")

    bindings = [d for d in docs if isinstance(d, dict) and d.get("kind") == "RoleBinding" and d.get("metadata", {}).get("name") not in other_roles]
    matching_bindings = [b for b in bindings if b.get("metadata", {}).get("name") == "velero-node-agent-events"]
    if len(matching_bindings) != 1 or len(bindings) != 1:
        problems.append(f"{path}: expected exactly one RoleBinding named velero-node-agent-events, found {len(matching_bindings)} matching out of {len(bindings)} RoleBindings")
    elif matching_bindings:
        binding_doc = matching_bindings[0]
        if binding_doc.get("metadata", {}).get("namespace") != "storage":
            problems.append(f"{path}: RoleBinding velero-node-agent-events namespace must be storage, got {binding_doc.get('metadata', {}).get('namespace')}")
        role_ref = binding_doc.get("roleRef", {})
        if (role_ref.get("apiGroup") != "rbac.authorization.k8s.io" or
                role_ref.get("kind") != "Role" or
                role_ref.get("name") != "velero-node-agent-events"):
            problems.append(f"{path}: RoleBinding roleRef must be Role velero-node-agent-events in rbac.authorization.k8s.io")
        subjects = binding_doc.get("subjects", [])
        expected_subject = {"kind": "ServiceAccount", "name": "velero-server", "namespace": "storage"}
        if len(subjects) != 1 or subjects[0] != expected_subject:
            problems.append(f"{path}: RoleBinding subjects must be exactly [{expected_subject}], got {subjects}")

    # (d) Role and RoleBinding velero-dataupload-configmaps in namespace storage (D-VELERO-RBAC-119, #1040)
    du_roles = [d for d in docs if isinstance(d, dict) and d.get("kind") == "Role" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps"]
    if len(du_roles) != 1:
        problems.append(f"{path}: expected exactly one Role named velero-dataupload-configmaps, found {len(du_roles)}")
    else:
        du_role = du_roles[0]
        if du_role.get("metadata", {}).get("namespace") != "storage":
            problems.append(f"{path}: Role velero-dataupload-configmaps namespace must be storage, got {du_role.get('metadata', {}).get('namespace')}")
        du_rules = du_role.get("rules", [])
        if du_rules != [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["deletecollection"]}]:
            problems.append(f"{path}: Role velero-dataupload-configmaps rules must be exactly configmaps deletecollection, got {du_rules}")

    du_bindings = [d for d in docs if isinstance(d, dict) and d.get("kind") == "RoleBinding" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps"]
    if len(du_bindings) != 1:
        problems.append(f"{path}: expected exactly one RoleBinding named velero-dataupload-configmaps, found {len(du_bindings)}")
    else:
        du_binding = du_bindings[0]
        if du_binding.get("metadata", {}).get("namespace") != "storage":
            problems.append(f"{path}: RoleBinding velero-dataupload-configmaps namespace must be storage, got {du_binding.get('metadata', {}).get('namespace')}")
        du_ref = du_binding.get("roleRef", {})
        if (du_ref.get("apiGroup") != "rbac.authorization.k8s.io" or
                du_ref.get("kind") != "Role" or
                du_ref.get("name") != "velero-dataupload-configmaps"):
            problems.append(f"{path}: RoleBinding velero-dataupload-configmaps roleRef must be Role velero-dataupload-configmaps")
        du_subjects = du_binding.get("subjects", [])
        expected_subject = {"kind": "ServiceAccount", "name": "velero-server", "namespace": "storage"}
        if du_subjects != [expected_subject]:
            problems.append(f"{path}: RoleBinding velero-dataupload-configmaps subjects must be exactly [{expected_subject}], got {du_subjects}")

    return problems


def _mut_remove_nodes_list(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "ClusterRole")
    for r in role["rules"]:
        if "" in r.get("apiGroups", []) and "nodes" in r.get("resources", []):
            r["verbs"] = ["get"]


def _mut_nodes_watch(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "ClusterRole")
    for r in role["rules"]:
        if "" in r.get("apiGroups", []) and "nodes" in r.get("resources", []):
            r["verbs"] = ["get", "list", "watch"]


def _mut_nodes_delete(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "ClusterRole")
    for r in role["rules"]:
        if "" in r.get("apiGroups", []) and "nodes" in r.get("resources", []):
            r["verbs"] = ["get", "list", "delete"]


def _mut_remove_nodes_get(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "ClusterRole")
    role["rules"] = [r for r in role["rules"] if not ("" in r.get("apiGroups", []) and "nodes" in r.get("resources", []))]


def _mut_cluster_wide_events(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "ClusterRole")
    role["rules"].append({"apiGroups": [""], "resources": ["events"], "verbs": ["get"]})


def _mut_role_missing(docs: list[dict]) -> None:
    docs[:] = [d for d in docs if d.get("kind") != "Role"]


def _mut_role_events_create(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "Role")
    for r in role["rules"]:
        if "events" in r.get("resources", []):
            r["verbs"] = ["get", "list", "watch", "create"]


def _mut_role_extra_secrets(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "Role")
    for r in role["rules"]:
        if "events" in r.get("resources", []):
            r["resources"].append("secrets")


def _mut_role_namespace_default(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "Role")
    role["metadata"]["namespace"] = "default"


def _mut_rb_another_subject(docs: list[dict]) -> None:
    rb = next(d for d in docs if d.get("kind") == "RoleBinding")
    rb["subjects"] = [{"kind": "ServiceAccount", "name": "another-sa", "namespace": "storage"}]


def _mut_rb_another_role(docs: list[dict]) -> None:
    rb = next(d for d in docs if d.get("kind") == "RoleBinding")
    rb["roleRef"]["name"] = "another-role"


def _mut_role_api_group(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "Role")
    role["rules"][0]["apiGroups"] = ["events.k8s.io"]


def _mut_rb_namespace_default(docs: list[dict]) -> None:
    rb = next(d for d in docs if d.get("kind") == "RoleBinding")
    rb["metadata"]["namespace"] = "default"


def _mut_cluster_wide_deletecollection(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "ClusterRole")
    role["rules"].append({"apiGroups": [""], "resources": ["configmaps"], "verbs": ["deletecollection"]})


def _mut_cluster_wide_wildcard_verb(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "ClusterRole")
    role["rules"].append({"apiGroups": [""], "resources": ["configmaps"], "verbs": ["*"]})


def _mut_du_role_missing(docs: list[dict]) -> None:
    docs[:] = [d for d in docs if not (d.get("kind") == "Role" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps")]


def _mut_du_role_extra_verb(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "Role" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps")
    role["rules"][0]["verbs"] = ["deletecollection", "delete"]


def _mut_du_role_extra_resource(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "Role" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps")
    role["rules"][0]["resources"] = ["configmaps", "secrets"]


def _mut_du_role_namespace_default(docs: list[dict]) -> None:
    role = next(d for d in docs if d.get("kind") == "Role" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps")
    role["metadata"]["namespace"] = "default"


def _mut_du_rb_another_subject(docs: list[dict]) -> None:
    rb = next(d for d in docs if d.get("kind") == "RoleBinding" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps")
    rb["subjects"] = [{"kind": "ServiceAccount", "name": "another-sa", "namespace": "storage"}]


def _mut_du_rb_another_role(docs: list[dict]) -> None:
    rb = next(d for d in docs if d.get("kind") == "RoleBinding" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps")
    rb["roleRef"]["name"] = "another-role"


def _mut_du_rb_namespace_default(docs: list[dict]) -> None:
    rb = next(d for d in docs if d.get("kind") == "RoleBinding" and d.get("metadata", {}).get("name") == "velero-dataupload-configmaps")
    rb["metadata"]["namespace"] = "default"


FSBACKUP_MUTATIONS = [
    ("remove nodes list", _mut_remove_nodes_list),
    ("nodes+watch", _mut_nodes_watch),
    ("nodes+delete", _mut_nodes_delete),
    ("remove nodes get", _mut_remove_nodes_get),
    ("cluster-wide events rule", _mut_cluster_wide_events),
    ("cluster-wide configmaps deletecollection", _mut_cluster_wide_deletecollection),
    ("cluster-wide configmaps wildcard verb", _mut_cluster_wide_wildcard_verb),
    ("Role missing", _mut_role_missing),
    ("Role events+create", _mut_role_events_create),
    ("Role with extra resource secrets", _mut_role_extra_secrets),
    ("Role in namespace default", _mut_role_namespace_default),
    ("RoleBinding to another subject", _mut_rb_another_subject),
    ("RoleBinding to another Role", _mut_rb_another_role),
    ("Role in another API group", _mut_role_api_group),
    ("RoleBinding in namespace default", _mut_rb_namespace_default),
    ("DataUpload Role missing", _mut_du_role_missing),
    ("DataUpload Role extra verb", _mut_du_role_extra_verb),
    ("DataUpload Role extra resource", _mut_du_role_extra_resource),
    ("DataUpload Role namespace default", _mut_du_role_namespace_default),
    ("DataUpload RoleBinding another subject", _mut_du_rb_another_subject),
    ("DataUpload RoleBinding another Role", _mut_du_rb_another_role),
    ("DataUpload RoleBinding namespace default", _mut_du_rb_namespace_default),
]


def mutation_verify_fsbackup(role_path: Path, temp_dir: Path, check_role_fn: Callable[[Path], list[str]]) -> list[str]:
    problems = []
    base_docs = list(yaml.safe_load_all(role_path.read_text()))
    for name, mutator in FSBACKUP_MUTATIONS:
        mutated_docs = copy.deepcopy(base_docs)
        mutator(mutated_docs)
        target = temp_dir / f"mutated-{name.replace(' ', '_').replace('+', '_')}.yaml"
        target.write_text(yaml.safe_dump_all(mutated_docs, sort_keys=False))
        if not check_role_fn(target):
            problems.append(f"safety mutation escaped: {name}")
    return problems
