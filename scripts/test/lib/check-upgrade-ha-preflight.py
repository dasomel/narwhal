#!/usr/bin/env python3
"""R463: static HA upgrade preflight for every modelled component (narwhal#46).

Generalises the cert-manager pilot (R79/R80). docs/common/upgrade-waves.json
`ha_preflight` classifies every component whose strategy is rolling or ha-failover as:
  enforced    the GitOps source must keep, per declared workload: replicaCount >= 2; a
              PodDisruptionBudget that selects the workload (pod_labels) and, with percentages
              rounded up as the disruption controller does, both allows >= 1 and protects >= 1 pod;
              a hostname topologySpreadConstraint (maxSkew >= 1) or pod anti-affinity whose
              labelSelector selects the workload; a rolling update (type RollingUpdate or unset,
              explicit maxSurge/maxUnavailable whose numeric parts are not both zero, key paths declared
              per workload); and, where an HPA key is declared, a boolean autoscale flag and, when
              on, a minimum >= 2; the istiod chart merges `pilot.*` over the top-level values
              (templates/zzy_descope_legacy.yaml), so that overlay is applied before judging;
  allowlisted a reasoned exception (single replica by design, bootstrap-installed, ...).
cert-manager (R79/R80 pilot) and istiod (first R463 enforced) can never be allowlisted, and their
workload declarations are pinned in code (PINNED): a model edit that drops a workload, an autoscale
or rolling declaration or the istiod `pilot` overlay fails instead of silently weakening the gate.
A new component, or a stale/unexplained exception, fails. pod_labels and the key paths are
declarations in the model, not read from the chart: a chart upgrade that renames labels or keys is
not noticed here. Limit: a chart PDB that is enabled with neither minAvailable nor maxUnavailable
renders minAvailable 1 in cert-manager; the gate requires one explicit field and rejects that.
The gate reads the repository HA source; scripts/gitops/apply-topology.sh lowers replicas only in
the published copy for NARWHAL_TOPOLOGY=single, so single-node is deliberately not modelled here.
It reads desired state only; Ready replicas, disruptionsAllowed and placement are live gates.
"""

from __future__ import annotations

import argparse
import copy
import json
import pathlib
import shutil
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
MODEL = "docs/common/upgrade-waves.json"
HOSTNAME = "kubernetes.io/hostname"
HA_STRATEGIES = {"rolling", "ha-failover"}
# Pinned workload declarations for components that must stay enforced (never allowlisted). The
# model entry must equal this exactly, so the model cannot be edited to skip a check. To pin a
# further component after promoting it to enforced, add its Application and workload list here.
CM_ROLLING = {"type": "strategy.type", "max_surge": "strategy.rollingUpdate.maxSurge",
              "max_unavailable": "strategy.rollingUpdate.maxUnavailable"}
PINNED = {
    "cert-manager": {
        "application": "gitops/charts/narwhal-apps/templates/cert-manager.yaml",
        "workloads": [
            {"name": name, "values": f"spec.source.helm.valuesObject{sub}", "pdb": {"inline": "podDisruptionBudget"},
             "pod_labels": {"app.kubernetes.io/instance": "cert-manager", "app.kubernetes.io/component": comp},
             "rolling": CM_ROLLING}
            for name, sub, comp in (("controller", "", "controller"), ("webhook", ".webhook", "webhook"),
                                    ("cainjector", ".cainjector", "cainjector"))
        ],
    },
    "istiod": {
        "application": "gitops/charts/narwhal-apps/templates/istiod.yaml",
        "workloads": [{
            "name": "istiod", "values": "spec.source.helm.valuesObject", "overlay": "pilot",
            "pdb": {"resource": "gitops/resources/istiod-pdb.yaml", "name": "istiod"},
            "pod_labels": {"app": "istiod"},
            "rolling": {"max_surge": "rollingMaxSurge", "max_unavailable": "rollingMaxUnavailable"},
            "autoscale": {"enabled": "autoscaleEnabled", "min": "autoscaleMin", "max": "autoscaleMax",
                          "default_enabled": True, "default_max": 5},
        }],
    },
}


def dig(doc, dotted: str):
    for part in dotted.split("."):
        if not isinstance(doc, dict) or part not in doc:
            return None
        doc = doc[part]
    return doc


def load_docs(path: pathlib.Path) -> list:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def merge_overlay(base: dict, overlay: dict) -> dict:
    """sprig mustMergeOverwrite: maps merge recursively, any other overlay value replaces the base,
    including False and 0 (checked with helm template: pilot.autoscaleEnabled false turns the HPA
    off, pilot.rollingMaxSurge 0 renders maxSurge 0). Overlays containing null never get here:
    null_paths() rejects them first (D-46-NULL-OVERLAY)."""
    out = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge_overlay(out[key], value)
        else:
            out[key] = value
    return out


def null_paths(node, prefix: str = "") -> list[str]:
    """D-46-NULL-OVERLAY: any null in the overlay subtree is rejected. Helm deletes a direct null
    key of the overlay (measured: pilot.replicaCount null drops replicas, pilot.affinity null drops
    the anti-affinity) but keeps a nested null, so the two cases differ. Rejecting every null is
    simpler and more conservative than modelling Helm's null-delete. Cost: a legitimate null
    override must be written as the real value. Escape hatch: none needed, omit the key."""
    if node is None:
        return [prefix]
    if isinstance(node, dict):
        return [p for k, v in node.items() for p in null_paths(v, f"{prefix}.{k}" if prefix else str(k))]
    return []


def percent(value):
    if isinstance(value, str) and value.endswith("%") and value[:-1].isdigit():
        return int(value[:-1])
    return None


def scaled(value, replicas: int):
    """intstr.GetScaledValueFromIntOrPercent(value, replicas, roundUp=true), which the
    disruption controller uses for both minAvailable and maxUnavailable. None if invalid."""
    if is_int(value) and value >= 0:
        return value
    pct = percent(value)
    if pct is not None:
        return -(-pct * replicas // 100)
    return None


def budget_problems(label: str, budget: dict, replicas: int) -> list[str]:
    min_available = budget.get("minAvailable")
    max_unavailable = budget.get("maxUnavailable")
    if (min_available is None) == (max_unavailable is None):
        return [f"{label}: PDB must set exactly one of minAvailable and maxUnavailable"]
    field = "minAvailable" if min_available is not None else "maxUnavailable"
    raw = min_available if min_available is not None else max_unavailable
    count = scaled(raw, replicas)
    if count is None:
        return [f"{label}: PDB {field} {raw!r} must be a non-negative int or a percentage"]
    # Both fields are rounded up; the controller then derives how many pods may be taken.
    protected = min(count, replicas) if field == "minAvailable" else replicas - min(count, replicas)
    allowed = replicas - protected
    if allowed < 1:
        return [f"{label}: PDB {field} {raw!r} blocks every disruption at {replicas} replicas (protects {protected}, allows {allowed})"]
    if protected < 1:
        return [f"{label}: PDB {field} {raw!r} protects no pod at {replicas} replicas"]
    return []


def selects(selector, labels: dict) -> bool:
    """True when a non-empty label selector matches a pod carrying exactly `labels`."""
    if not isinstance(selector, dict):
        return False
    match_labels = selector.get("matchLabels") or {}
    expressions = selector.get("matchExpressions") or []
    if not isinstance(match_labels, dict) or not isinstance(expressions, list) or not (match_labels or expressions):
        return False
    if any(labels.get(k) != v for k, v in match_labels.items()):
        return False
    for expr in expressions:
        if not isinstance(expr, dict):
            return False
        key, op, vals = expr.get("key"), expr.get("operator"), expr.get("values") or []
        if op == "In" and isinstance(vals, list) and key in labels and labels[key] in vals:
            continue
        if op == "Exists" and key in labels:
            continue
        return False
    return True


def spreads(values: dict, labels: dict) -> bool:
    constraints = values.get("topologySpreadConstraints") or []
    for item in constraints if isinstance(constraints, list) else []:
        if (isinstance(item, dict) and item.get("topologyKey") == HOSTNAME and is_int(item.get("maxSkew"))
                and item["maxSkew"] >= 1 and selects(item.get("labelSelector"), labels)):
            return True
    anti = dig(values, "affinity.podAntiAffinity")
    anti = anti if isinstance(anti, dict) else {}
    terms = list(anti.get("requiredDuringSchedulingIgnoredDuringExecution") or [])
    terms += [t.get("podAffinityTerm") or {} for t in anti.get("preferredDuringSchedulingIgnoredDuringExecution") or [] if isinstance(t, dict)]
    return any(isinstance(t, dict) and t.get("topologyKey") == HOSTNAME and selects(t.get("labelSelector"), labels) for t in terms)


def rolling_problems(label: str, values: dict, rolling) -> list[str]:
    """`rolling` maps the chart's own keys: type (optional), max_surge, max_unavailable.
    Absent values mean the chart/Kubernetes default (non-zero); only explicit values are judged.
    The apiserver rejects a Deployment whose maxSurge and maxUnavailable numeric parts are both
    zero (0, "0%"); a percentage that merely rounds to 0/0 is allowed, because the Deployment
    controller (ResolveFenceposts) rounds maxSurge up and raises a 0 maxUnavailable to 1."""
    if not isinstance(rolling, dict) or not all(isinstance(rolling.get(k), str) for k in ("max_surge", "max_unavailable")):
        return [f"{label}: workload must declare rolling.max_surge and rolling.max_unavailable key paths"]
    problems: list[str] = []
    if "type" in rolling:
        kind = dig(values, str(rolling["type"]))
        if kind not in (None, "RollingUpdate"):
            problems.append(f"{label}: {rolling['type']} is {kind!r}; only RollingUpdate (or unset) is a rolling upgrade")
    numbers = {}
    for key in ("max_surge", "max_unavailable"):
        value = dig(values, rolling[key])
        pct = percent(value)
        if value is not None and not is_int(value) and pct is None or is_int(value) and value < 0:
            problems.append(f"{label}: {rolling[key]} {value!r} must be a non-negative int or a percentage")
        numbers[key] = pct if pct is not None else value
    if all(v is not None for v in numbers.values()) and all(v == 0 for v in numbers.values()):
        problems.append(f"{label}: {rolling['max_surge']} and {rolling['max_unavailable']} are both zero, the apiserver rejects the strategy")
    return problems


def autoscale_problems(label: str, values: dict, autoscale) -> list[str]:
    if autoscale is None:
        return []
    if (not isinstance(autoscale, dict) or not all(isinstance(autoscale.get(k), str) for k in ("enabled", "min", "max"))
            or not isinstance(autoscale.get("default_enabled"), bool) or not is_int(autoscale.get("default_max"))):
        return [f"{label}: autoscale must declare enabled, min and max key paths, a boolean default_enabled and an integer default_max"]
    enabled = dig(values, autoscale["enabled"])
    enabled = autoscale["default_enabled"] if enabled is None else enabled
    if not isinstance(enabled, bool):
        return [f"{label}: {autoscale['enabled']} is {enabled!r}; Helm treats any non-empty string as true, so it must be a boolean"]
    if not enabled:
        return []
    floor = dig(values, autoscale["min"])
    if not is_int(floor) or floor < 2:
        return [f"{label}: {autoscale['enabled']} is on but {autoscale['min']} is {floor!r}; the HPA may scale below 2 replicas"]
    # Chart templates render the HPA only when enabled, min and max are all truthy (autoscale.yaml:4)
    # and drop replicas when enabled (deployment.yaml:26): a 0/null max leaves one pod, max < min is
    # rejected by the apiserver. A key present with null is rejected, not defaulted.
    parts = autoscale["max"].split(".")
    node = values
    for part in parts[:-1]:
        node = node.get(part) if isinstance(node, dict) else None
    present = isinstance(node, dict) and parts[-1] in node
    ceiling = node[parts[-1]] if present else autoscale.get("default_max")
    if not is_int(ceiling) or ceiling < floor or ceiling < 2:
        return [f"{label}: {autoscale['max']} is {ceiling!r}; with the HPA on it must be an integer >= {autoscale['min']} ({floor}) and >= 2"]
    return []


def check_workload(root: pathlib.Path, component: str, app: dict, workload) -> list[str]:
    if not isinstance(workload, dict):
        return [f"{component}: workload entry {workload!r} must be an object"]
    label = f"{component}/{workload.get('name')}"
    values = dig(app, str(workload.get("values", "")))
    if not isinstance(values, dict):
        return [f"{label}: values path {workload.get('values')!r} not found in the Application"]
    if "overlay" in workload:
        overlay = values.get(str(workload["overlay"]))
        if overlay is not None and not isinstance(overlay, dict):
            return [f"{label}: {workload['overlay']} overlay must be an object"]
        nulls = null_paths(overlay or {}, str(workload["overlay"]))
        if nulls:
            return [f"{label}: null overlay values are rejected (Helm deletes direct nulls): {', '.join(nulls)}"]
        values = merge_overlay(values, overlay or {})
    labels = workload.get("pod_labels")
    if not isinstance(labels, dict) or not labels or not all(isinstance(k, str) and isinstance(v, str) for k, v in labels.items()):
        return [f"{label}: pod_labels must be a non-empty object of string labels (declared in the model, not read from the chart)"]
    problems: list[str] = []
    replicas = values.get("replicaCount")
    if not is_int(replicas) or replicas < 2:
        problems.append(f"{label}: replicaCount {replicas!r} must be an integer >= 2")
        replicas = 2
    if not spreads(values, labels):
        problems.append(f"{label}: no hostname topologySpreadConstraints (maxSkew >= 1) or podAntiAffinity whose labelSelector selects pod_labels {labels!r}")
    problems += rolling_problems(label, values, workload.get("rolling"))
    problems += autoscale_problems(label, values, workload.get("autoscale"))
    pdb = workload.get("pdb")
    if not isinstance(pdb, dict):
        problems.append(f"{label}: workload declares no pdb source")
    elif "inline" in pdb:
        budget = dig(values, str(pdb["inline"]))
        if not isinstance(budget, dict) or budget.get("enabled") is not True:
            problems.append(f"{label}: inline PDB {pdb['inline']!r} missing or not enabled")
        else:
            problems += budget_problems(label, budget, replicas)
    elif "resource" in pdb:
        path = root / str(pdb["resource"])
        found = None
        if path.is_file():
            for doc in load_docs(path):
                if doc.get("kind") == "PodDisruptionBudget" and dig(doc, "metadata.name") == pdb.get("name"):
                    found = doc
        if found is None:
            problems.append(f"{label}: PodDisruptionBudget {pdb.get('name')!r} not found in {pdb['resource']}")
        else:
            selector = dig(found, "spec.selector")
            if not selects(selector, labels):
                problems.append(f"{label}: PDB selector {selector!r} does not select pod labels {labels!r}")
            problems += budget_problems(label, found.get("spec") or {}, replicas)
    else:
        problems.append(f"{label}: workload declares no pdb source")
    return problems


def validate(root: pathlib.Path) -> tuple[list[str], int, int]:
    try:
        model = json.loads((root / MODEL).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read valid wave model: {exc}") from exc
    components = model.get("components") or {}
    ha = model.get("ha_preflight") or {}
    enforced, allowlisted = ha.get("enforced"), ha.get("allowlisted")
    if not isinstance(enforced, dict) or not isinstance(allowlisted, dict):
        raise ValueError("ha_preflight.enforced and ha_preflight.allowlisted must be objects")
    problems: list[str] = []
    if not isinstance(components, dict):
        raise ValueError("components must be an object")
    ha_components = {n for n, c in components.items() if isinstance(c, dict) and c.get("strategy") in HA_STRATEGIES}
    for name in sorted(ha_components - set(enforced) - set(allowlisted)):
        problems.append(f"{name}: strategy {components[name]['strategy']} has no ha_preflight entry (enforce it or allowlist with a reason)")
    for name in sorted(set(enforced) & set(allowlisted)):
        problems.append(f"{name}: listed as both enforced and allowlisted")
    for name in sorted((set(enforced) | set(allowlisted)) - ha_components):
        problems.append(f"{name}: ha_preflight entry without a rolling/ha-failover component")
    for name in sorted(set(PINNED) - set(enforced)):
        problems.append(f"{name}: pinned component (cert-manager R79/R80 pilot, istiod first R463) must stay enforced, not allowlisted")
    for name, reason in allowlisted.items():
        if not isinstance(reason, str) or len(reason.strip()) < 30:
            problems.append(f"{name}: allowlist needs a reason of at least 30 characters")
    workloads = 0
    for name, spec in enforced.items():
        if not isinstance(spec, dict):
            problems.append(f"{name}: enforced entry must be an object")
            continue
        pinned = PINNED.get(name)
        if pinned is not None and (spec.get("application") != pinned["application"] or spec.get("workloads") != pinned["workloads"]):
            problems.append(f"{name}: model declaration differs from the workloads pinned in {pathlib.Path(__file__).name} (PINNED)")
            continue
        app_path = root / str(spec.get("application", ""))
        if not app_path.is_file():
            problems.append(f"{name}: application {spec.get('application')!r} not found")
            continue
        docs = load_docs(app_path)
        if not docs or docs[0].get("kind") != "Application":
            problems.append(f"{name}: {spec['application']} is not an Application")
            continue
        entries = spec.get("workloads")
        if not isinstance(entries, list) or not entries:
            problems.append(f"{name}: enforced entry must list its workloads as a non-empty array")
            continue
        for workload in entries:
            workloads += 1
            try:
                problems += check_workload(root, name, docs[0], workload)
            except (TypeError, AttributeError, KeyError, ValueError) as exc:
                problems.append(f"{name}: malformed workload declaration ({type(exc).__name__}: {exc})")
    return problems, len(enforced), workloads


def mutation_verify(root: pathlib.Path) -> tuple[int, int]:
    count = 0
    kept = 0
    with tempfile.TemporaryDirectory(prefix="upgrade-ha-") as temp:
        tmp = pathlib.Path(temp)
        model = json.loads((root / MODEL).read_text(encoding="utf-8"))
        sources = {MODEL, "gitops/resources/istiod-pdb.yaml"}
        sources |= {s["application"] for s in model["ha_preflight"]["enforced"].values()}
        for rel in sources:
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, tmp / rel)
        original = {rel: (tmp / rel).read_text(encoding="utf-8") for rel in sources}
        if validate(tmp)[0]:
            raise AssertionError(f"temporary copy is not clean: {validate(tmp)[0]}")

        def reject_state(rel: str, mutate) -> None:
            for key, text in original.items():
                (tmp / key).write_text(text, encoding="utf-8")
            if rel == MODEL:
                data = json.loads(original[MODEL])
                mutate(data)
                (tmp / rel).write_text(json.dumps(data), encoding="utf-8")
            else:
                data = yaml.safe_load(original[rel])
                mutate(data)
                (tmp / rel).write_text(yaml.safe_dump(data), encoding="utf-8")

        def reject(label: str, rel: str, mutate) -> None:
            nonlocal count
            reject_state(rel, mutate)
            try:
                accepted = not validate(tmp)[0]
            except ValueError:
                accepted = False
            if accepted:
                raise AssertionError(f"mutation was accepted: {label}")
            count += 1

        def accept(label: str, rel: str, mutate) -> None:
            nonlocal kept
            reject_state(rel, mutate)
            problems = validate(tmp)[0]
            if problems:
                raise AssertionError(f"valid variant was rejected: {label}: {problems}")
            kept += 1

        cm = "gitops/charts/narwhal-apps/templates/cert-manager.yaml"
        im = "gitops/charts/narwhal-apps/templates/istiod.yaml"
        pdb = "gitops/resources/istiod-pdb.yaml"

        def values(doc, sub=None):
            v = doc["spec"]["source"]["helm"]["valuesObject"]
            return v[sub] if sub else v

        for sub in (None, "webhook", "cainjector"):
            tag = sub or "controller"
            reject(f"cert-manager {tag} replicas 1", cm, lambda d, s=sub: values(d, s).update(replicaCount=1))
            reject(f"cert-manager {tag} replicaCount removed", cm, lambda d, s=sub: values(d, s).pop("replicaCount"))
            reject(f"cert-manager {tag} PDB disabled", cm, lambda d, s=sub: values(d, s)["podDisruptionBudget"].update(enabled=False))
            reject(f"cert-manager {tag} PDB removed", cm, lambda d, s=sub: values(d, s).pop("podDisruptionBudget"))
            reject(f"cert-manager {tag} PDB minAvailable equals replicas", cm, lambda d, s=sub: values(d, s)["podDisruptionBudget"].update(minAvailable=2))
            reject(f"cert-manager {tag} spread removed", cm, lambda d, s=sub: values(d, s).pop("topologySpreadConstraints"))
            reject(f"cert-manager {tag} spread on zone only", cm, lambda d, s=sub: values(d, s)["topologySpreadConstraints"][0].update(topologyKey="topology.kubernetes.io/zone"))
        reject("cert-manager rolling update cannot progress", cm,
               lambda d: values(d)["strategy"]["rollingUpdate"].update(maxSurge=0, maxUnavailable=0))
        reject("istiod replicas 1", im, lambda d: values(d).update(replicaCount=1))
        reject("istiod anti-affinity removed", im, lambda d: values(d)["affinity"].pop("podAntiAffinity"))
        reject("istiod anti-affinity on zone only", im,
               lambda d: values(d)["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"][0]["podAffinityTerm"].update(topologyKey="topology.kubernetes.io/zone"))
        reject("istiod PDB minAvailable equals replicas", pdb, lambda d: d["spec"].update(minAvailable=2))
        reject("istiod PDB maxUnavailable 0", pdb, lambda d: (d["spec"].pop("minAvailable"), d["spec"].update(maxUnavailable=0)))
        reject("istiod PDB sets both budgets", pdb, lambda d: d["spec"].update(maxUnavailable=1))
        reject("istiod PDB selector does not select istiod", pdb, lambda d: d["spec"]["selector"]["matchLabels"].update(app="other"))
        reject("istiod PDB renamed", pdb, lambda d: d["metadata"].update(name="other"))
        reject("istiod PDB kind changed", pdb, lambda d: d.update(kind="ConfigMap"))
        reject("new component without ha_preflight entry", MODEL,
               lambda d: d["components"].update(newcomp={"wave": 12, "depends_on": [], "strategy": "rolling", "health_gate": "x", "rollback_ref": "x"}))
        reject("enforced component moved out without allowlist", MODEL, lambda d: d["ha_preflight"]["enforced"].pop("istiod"))
        reject("component both enforced and allowlisted", MODEL,
               lambda d: d["ha_preflight"]["allowlisted"].update(istiod="a long enough reason that is still contradictory here"))
        reject("allowlist reason empty", MODEL, lambda d: d["ha_preflight"]["allowlisted"].update(harbor=""))
        reject("allowlist entry for unknown component", MODEL,
               lambda d: d["ha_preflight"]["allowlisted"].update(ghost="a long enough reason for a component that does not exist"))
        reject("enforced entry lists no workloads", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"].update(workloads=[]))
        reject("enforced workload has no pdb source", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"]["workloads"][0].pop("pdb"))
        reject("enforced values path wrong", MODEL,
               lambda d: d["ha_preflight"]["enforced"]["cert-manager"]["workloads"][1].update(values="spec.source.helm.valuesObject.missing"))
        reject("enforced application missing", MODEL,
               lambda d: d["ha_preflight"]["enforced"]["istiod"].update(application="gitops/charts/narwhal-apps/templates/missing.yaml"))
        reject("ha_preflight removed", MODEL, lambda d: d.pop("ha_preflight"))
        # PDB arithmetic follows intstr.GetScaledValueFromIntOrPercent(roundUp=true) for both fields.
        for tag, app, sub in (("cert-manager webhook", cm, "webhook"), ("cert-manager controller", cm, None)):
            reject(f"{tag} PDB minAvailable 99% rounds up to 2 of 2", app, lambda d, s=sub: values(d, s)["podDisruptionBudget"].update(minAvailable="99%"))
            reject(f"{tag} PDB minAvailable 0 protects nothing", app, lambda d, s=sub: values(d, s)["podDisruptionBudget"].update(minAvailable=0))
            reject(f"{tag} PDB maxUnavailable 100% protects nothing", app,
                   lambda d, s=sub: (values(d, s)["podDisruptionBudget"].pop("minAvailable"), values(d, s)["podDisruptionBudget"].update(maxUnavailable="100%")))
            reject(f"{tag} PDB minAvailable is a bool", app, lambda d, s=sub: values(d, s)["podDisruptionBudget"].update(minAvailable=True))
        accept("cert-manager webhook PDB minAvailable 50% (1 of 2)", cm, lambda d: values(d, "webhook")["podDisruptionBudget"].update(minAvailable="50%"))
        accept("cert-manager webhook PDB maxUnavailable 1% rounds up to 1", cm,
               lambda d: (values(d, "webhook")["podDisruptionBudget"].pop("minAvailable"), values(d, "webhook")["podDisruptionBudget"].update(maxUnavailable="1%")))
        reject("istiod PDB minAvailable 99%", pdb, lambda d: d["spec"].update(minAvailable="99%"))
        reject("istiod PDB minAvailable 0", pdb, lambda d: d["spec"].update(minAvailable=0))
        reject("istiod PDB maxUnavailable 100%", pdb, lambda d: (d["spec"].pop("minAvailable"), d["spec"].update(maxUnavailable="100%")))
        # strategy: only a rolling update is an upgrade path, and it must be able to progress.
        for tag, sub in (("controller", None), ("webhook", "webhook"), ("cainjector", "cainjector")):
            reject(f"cert-manager {tag} strategy Recreate", cm, lambda d, s=sub: values(d, s).update(strategy={"type": "Recreate"}))
            reject(f"cert-manager {tag} maxSurge 0 and maxUnavailable 0%", cm,
                   lambda d, s=sub: values(d, s)["strategy"]["rollingUpdate"].update(maxSurge=0, maxUnavailable="0%"))
            reject(f"cert-manager {tag} maxSurge 0% and maxUnavailable 0", cm,
                   lambda d, s=sub: values(d, s)["strategy"]["rollingUpdate"].update(maxSurge="0%", maxUnavailable=0))
            reject(f"cert-manager {tag} maxSurge is negative", cm, lambda d, s=sub: values(d, s)["strategy"]["rollingUpdate"].update(maxSurge=-1))
        accept("cert-manager controller strategy type omitted", cm, lambda d: values(d)["strategy"].pop("type"))
        # kubectl ResolveFenceposts: maxUnavailable 1% rounds down to 0 and is then raised to 1, so it rolls.
        accept("cert-manager controller maxSurge 0% with maxUnavailable 1%", cm,
               lambda d: values(d)["strategy"]["rollingUpdate"].update(maxSurge="0%", maxUnavailable="1%"))
        accept("cert-manager controller maxSurge 0 with maxUnavailable 1", cm, lambda d: values(d)["strategy"]["rollingUpdate"].update(maxSurge=0, maxUnavailable=1))
        reject("istiod rollingMaxSurge and rollingMaxUnavailable both 0", im, lambda d: values(d).update(rollingMaxSurge=0, rollingMaxUnavailable=0))
        reject("istiod rollingMaxSurge 0% and rollingMaxUnavailable 0%", im, lambda d: values(d).update(rollingMaxSurge="0%", rollingMaxUnavailable="0%"))
        accept("istiod rollingMaxSurge 100% and rollingMaxUnavailable 25%", im, lambda d: values(d).update(rollingMaxSurge="100%", rollingMaxUnavailable="25%"))
        reject("istiod rolling key paths not declared", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"]["workloads"][0].pop("rolling"))
        # autoscaling must not be able to go below two replicas.
        reject("istiod HPA on, autoscaleMin default 1", im, lambda d: values(d).update(autoscaleEnabled=True))
        reject("istiod HPA on, autoscaleMin 1", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=1))
        reject("istiod autoscaleEnabled removed (chart default is on)", im, lambda d: values(d).pop("autoscaleEnabled"))
        accept("istiod HPA on, autoscaleMin 2", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2))
        # Helm evaluates any non-empty string as true, so a string flag is rejected, not interpreted.
        reject('istiod autoscaleEnabled "false" (a non-empty string is true)', im, lambda d: values(d).update(autoscaleEnabled="false"))
        reject('istiod autoscaleEnabled "true"', im, lambda d: values(d).update(autoscaleEnabled="true", autoscaleMin=2))
        reject("istiod autoscaleEnabled 0", im, lambda d: values(d).update(autoscaleEnabled=0))
        # the istiod chart merges pilot.* over the top-level values (templates/zzy_descope_legacy.yaml).
        reject("istiod pilot.replicaCount 1", im, lambda d: values(d).update(pilot={"replicaCount": 1}))
        reject("istiod pilot rolling 0%/0%", im, lambda d: values(d).update(pilot={"rollingMaxSurge": "0%", "rollingMaxUnavailable": "0%"}))
        reject("istiod pilot autoscaleEnabled true with autoscaleMin 1", im, lambda d: values(d).update(pilot={"autoscaleEnabled": True, "autoscaleMin": 1}))
        reject("istiod pilot is a string", im, lambda d: values(d).update(pilot="x"))
        accept("istiod pilot autoscaleMin 2 with autoscale on", im, lambda d: values(d).update(pilot={"autoscaleEnabled": True, "autoscaleMin": 2}))
        reject("istiod pilot.replicaCount 0", im, lambda d: values(d).update(pilot={"replicaCount": 0}))
        reject("istiod pilot rolling 0/0", im, lambda d: values(d).update(pilot={"rollingMaxSurge": 0, "rollingMaxUnavailable": 0}))
        accept("istiod pilot.autoscaleEnabled false overrides a top-level HPA with minimum 1", im,
               lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=1, pilot={"autoscaleEnabled": False}))
        # the model cannot be edited to skip a check on a pinned component.
        em = lambda d: d["ha_preflight"]["enforced"]
        # autoscaleMax: chart default 5; max 0/null leaves one replica, max < min is rejected by the apiserver.
        reject("istiod pilot.replicaCount null (direct null)", im, lambda d: values(d).update(pilot={"replicaCount": None}))
        reject("istiod pilot.affinity null (direct null)", im, lambda d: values(d).update(pilot={"affinity": None}))
        reject("istiod pilot.affinity.podAntiAffinity null (nested null)", im, lambda d: values(d).update(pilot={"affinity": {"podAntiAffinity": None}}))
        reject("istiod autoscaleMax 0", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2, autoscaleMax=0))
        reject("istiod autoscaleMax 1", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2, autoscaleMax=1))
        reject("istiod autoscaleMax null", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2, autoscaleMax=None))
        reject("istiod pilot.autoscaleMax 0", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2, pilot={"autoscaleMax": 0}))
        reject("istiod autoscaleMax string", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2, autoscaleMax="5"))
        reject("istiod autoscaleMax true", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2, autoscaleMax=True))
        reject("istiod autoscaleMax below autoscaleMin", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=3, autoscaleMax=2))
        accept("istiod autoscaleMax 3 with autoscaleMin 2", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2, autoscaleMax=3))
        accept("istiod autoscaleMin 2 with the chart default autoscaleMax 5", im, lambda d: values(d).update(autoscaleEnabled=True, autoscaleMin=2))
        accept("istiod autoscaleMax 0 with HPA off", im, lambda d: values(d).update(autoscaleEnabled=False, autoscaleMax=0))
        reject("pinned istiod autoscale max declaration removed", MODEL, lambda d: em(d)["istiod"]["workloads"][0]["autoscale"].pop("max"))
        reject("pinned istiod autoscale default_max changed", MODEL, lambda d: em(d)["istiod"]["workloads"][0]["autoscale"].update(default_max=1))
        reject("pinned istiod autoscale declaration removed", MODEL, lambda d: em(d)["istiod"]["workloads"][0].pop("autoscale"))
        reject("pinned istiod autoscale default_enabled false", MODEL, lambda d: em(d)["istiod"]["workloads"][0]["autoscale"].update(default_enabled=False))
        reject("pinned istiod pilot overlay removed", MODEL, lambda d: em(d)["istiod"]["workloads"][0].pop("overlay"))
        reject("pinned istiod rolling key path moved to a missing key", MODEL,
               lambda d: em(d)["istiod"]["workloads"][0]["rolling"].update(max_surge="nope", max_unavailable="nope2"))
        reject("pinned cert-manager rolling.type declaration removed", MODEL,
               lambda d: em(d)["cert-manager"]["workloads"][0]["rolling"].pop("type"))
        reject("pinned cert-manager rolling key path moved to a missing key", MODEL,
               lambda d: em(d)["cert-manager"]["workloads"][1]["rolling"].update(max_surge="nope", max_unavailable="nope2"))
        reject("pinned cert-manager cainjector workload removed", MODEL, lambda d: em(d)["cert-manager"]["workloads"].pop())
        reject("pinned cert-manager autoscale declaration added with a missing key", MODEL,
               lambda d: em(d)["cert-manager"]["workloads"][1].update(autoscale={"enabled": "nope", "min": "nope", "max": "nope", "default_enabled": False, "default_max": 5}))
        reject("pinned cert-manager values path moved to an empty subtree", MODEL,
               lambda d: em(d)["cert-manager"]["workloads"][2].update(values="spec.source.helm.valuesObject.webhook"))
        reject("pinned istiod application repointed", MODEL, lambda d: em(d)["istiod"].update(application=cm))
        # the pilot scope is pinned, even with a long reason.
        for pilot in ("istiod", "cert-manager"):
            reject(f"{pilot} moved to the allowlist with a long reason", MODEL,
                   lambda d, n=pilot: (d["ha_preflight"]["enforced"].pop(n), d["ha_preflight"]["allowlisted"].update({n: "x" * 40})))
        # spread / anti-affinity must select this workload (selector subset of pod_labels).
        for tag, sub, comp in (("controller", None, "controller"), ("webhook", "webhook", "webhook"), ("cainjector", "cainjector", "cainjector")):
            reject(f"cert-manager {tag} spread labelSelector selects another workload", cm,
                   lambda d, s=sub: values(d, s)["topologySpreadConstraints"][0].update(labelSelector={"matchLabels": {"app.kubernetes.io/component": "nope"}}))
            reject(f"cert-manager {tag} spread labelSelector removed", cm, lambda d, s=sub: values(d, s)["topologySpreadConstraints"][0].pop("labelSelector"))
            reject(f"cert-manager {tag} spread labelSelector empty", cm, lambda d, s=sub: values(d, s)["topologySpreadConstraints"][0].update(labelSelector={}))
            reject(f"cert-manager {tag} spread maxSkew is a string", cm, lambda d, s=sub: values(d, s)["topologySpreadConstraints"][0].update(maxSkew="1"))
            reject(f"cert-manager {tag} spread maxSkew 0", cm, lambda d, s=sub: values(d, s)["topologySpreadConstraints"][0].update(maxSkew=0))
        reject("istiod anti-affinity selector selects another app", im,
               lambda d: values(d)["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"][0]["podAffinityTerm"]["labelSelector"]["matchExpressions"][0].update(values=["other"]))
        reject("istiod anti-affinity labelSelector removed", im,
               lambda d: values(d)["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"][0]["podAffinityTerm"].pop("labelSelector"))
        reject("istiod pod_labels edited away from the PDB selector", MODEL,
               lambda d: d["ha_preflight"]["enforced"]["istiod"]["workloads"][0]["pod_labels"].update(app="other"))
        reject("cert-manager pod_labels missing", MODEL, lambda d: d["ha_preflight"]["enforced"]["cert-manager"]["workloads"][0].pop("pod_labels"))
        # malformed model input fails cleanly instead of raising.
        reject("workloads is a string", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"].update(workloads="abc"))
        reject("workloads entry is a string", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"].update(workloads=["abc"]))
        reject("enforced entry is a string", MODEL, lambda d: d["ha_preflight"]["enforced"].update(istiod="x"))
        reject("pdb is a string", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"]["workloads"][0].update(pdb="x"))
        reject("pod_labels is a list", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"]["workloads"][0].update(pod_labels=["app"]))
        reject("rolling is a string", MODEL, lambda d: d["ha_preflight"]["enforced"]["istiod"]["workloads"][0].update(rolling="x"))
        reject("ha_preflight is a list", MODEL, lambda d: d.update(ha_preflight=[]))
        reject("replicaCount is a string", cm, lambda d: values(d).update(replicaCount="2"))
    return count, kept


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, default=ROOT)
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    try:
        problems, enforced, workloads = validate(args.root)
        if problems:
            print("upgrade HA preflight failed:", file=sys.stderr)
            print("\n".join(f"  - {p}" for p in problems), file=sys.stderr)
            return 1
        if not enforced or not workloads:
            print("upgrade HA preflight failed: evaluated zero enforced components", file=sys.stderr)
            return 1
        print(f"PASS: {enforced} enforced components, {workloads} workloads (replicas>=2, PDB selects/allows a disruption/protects a pod, selecting hostname spread, rollable strategy, HPA floor)")
        if args.mutation_verify:
            rejected, kept = mutation_verify(args.root)
            print(f"PASS: {rejected} mutations rejected, {kept} valid variants accepted through temporary repo roots")
        return 0
    except (OSError, ValueError, AssertionError, yaml.YAMLError) as exc:
        print(f"upgrade HA preflight failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
