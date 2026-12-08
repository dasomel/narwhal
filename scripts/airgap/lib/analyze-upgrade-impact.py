#!/usr/bin/env python3
"""Static upgrade impact analysis for one candidate (component, current -> target) (narwhal#47).

Reads only existing desired-state data (D-47-NO-NEW-META): docs/common/upgrade-waves.json (read only),
docs/common/compatibility-matrix.json, the Argo CD Application templates, and an operator-supplied
candidate JSON (schemas/upgrade-candidate-1.0.schema.json). stdlib only; input is JSON only.

"upgradable" (nothing known blocks it) is kept apart from "safe_to_upgrade" (every risk input was
supplied and clean). Missing metadata is never "safe": it is recorded in unknown_inputs and the
verdict stays "unknown" (D-47-GRADE below).

Decisions
- D-47-LOCATION: lives next to mini_jsonschema / diff-upgrade-bundle so the schema validator loads as a sibling.
- D-47-NO-NEW-META: no new metadata file; breaking/CRD/storage/rollback facts come from the candidate JSON.
- D-47-EVIDENCE: no timestamps unless --timestamp injects one; no default evidence directory (stdout
  unless --out-dir), so equal inputs give byte-equal output.
- D-47-GRADE (rules in grade_disruption): highest known risk wins; a "low" outcome (no known risk,
  or only low-severity facts) stays "low" only when every input is known, otherwise it is "unknown";
  a known medium/high grade is kept even when inputs are missing. Escape hatch for the thresholds:
  edit the constants below and the golden expectations in the mutation harness together.
- D-47-VERSION-DELTA (version_delta): current and target must fullmatch a strict
  v?MAJOR.MINOR[.PATCH][-pre] form, else they are unknown inputs. target < current (downgrade) and
  target == current (no-op) are not upgrades (upgradable=false). A major change, a minor skip, or a
  pre-release target raises the grade to at least medium; kubernetes forbids minor skips upstream, so
  a skip or major change there is upgradable=false.
- D-47-CONTRADICTION: self-contradictory candidate facts (rollback supported vs method none, storage
  required vs kind none or not reversible) are rejected with exit 2 instead of guessed: no verdict
  is better than a verdict built on an input the operator got wrong.
- The mutation harness lives in analyze-upgrade-impact-mutations.py (--mutation-verify delegates).

Out of scope: Helm values/schema diff, automatic CRD diff, bundle/image/chart linkage, consuming the
#45 bundle diff, live cluster state, VERSIONS.md parsing.
"""

from __future__ import annotations

import argparse
import heapq
import importlib.util
import json
import pathlib
import re
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[3]
MODEL = "docs/common/upgrade-waves.json"
MATRIX = "docs/common/compatibility-matrix.json"
TEMPLATES = "gitops/charts/narwhal-apps/templates"
SCHEMA = ROOT / "schemas" / "upgrade-candidate-1.0.schema.json"
OUTPUT_VERSION = "narwhal.upgrade-impact/1"



def _load_sibling(stem: str, filename: str) -> Any:
    spec = importlib.util.spec_from_file_location(stem, pathlib.Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_SCHEMA_MOD = _load_sibling("mini_jsonschema", "mini_jsonschema.py")

# Component names in upgrade-waves.json -> key in compatibility-matrix supportedRows[k8sMinor].
# The matrix has one "istio" row for the three Istio data/control-plane charts; istio-cni is not
# mapped (the matrix does not claim it), so it reports not-covered rather than a guessed range.
COMPAT_KEY = {"cilium": "cilium", "csi-driver-nfs": "csi-driver-nfs", "istio-base": "istio",
              "istiod": "istio", "ztunnel": "istio"}
# D-47-GRADE: a change below this many transitive dependents is "contained". Measured on the
# current graph (21 components): kubernetes 20, cilium 19, cert-manager 10, seaweedfs 9,
# istiod 4. 10 is about half the graph: the base layers and cert-manager (everything TLS) are
# high, a mid-tier storage component is not. Re-measure when components are added.
DOWNSTREAM_HIGH = 10
LEVEL = {"low": 0, "medium": 1, "high": 2}
APP_RE = re.compile(r"^kind:\s*Application\s*$", re.MULTILINE)
NAME_RE = re.compile(r"^  name:\s*([^\s#]+)", re.MULTILINE)
DEST_NS_RE = re.compile(r"^  destination:\n(?:    .*\n)*?    namespace:\s*([^\s#]+)", re.MULTILINE)
VERSION_RE = re.compile(r"v?([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(?:-([0-9A-Za-z.-]+))?")
LIMITS = [
    "Static desired-state analysis only: no Helm values/schema diff, no automatic CRD diff, no image or chart bundle linkage.",
    "No live cluster state was collected; Ready replicas, disruptionsAllowed and node placement are not measured.",
    "breaking_changes, api_changes, storage_migration and rollback are operator-supplied facts; the tool does not verify them.",
]


class ImpactError(ValueError):
    """Invalid input or an inconsistent model; the CLI exits 2."""


def read_json(path: pathlib.Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ImpactError(f"cannot read valid JSON {path}: {exc}") from exc


def load_graph(root: pathlib.Path) -> dict[str, Any]:
    data = read_json(root / MODEL)
    components = data.get("components") if isinstance(data, dict) else None
    ha = data.get("ha_preflight") if isinstance(data, dict) else None
    if not isinstance(components, dict) or not components:
        raise ImpactError("upgrade-waves.json: components must be a non-empty object")
    if not isinstance(ha, dict) or not isinstance(ha.get("enforced"), dict) or not isinstance(ha.get("allowlisted"), dict):
        raise ImpactError("upgrade-waves.json: ha_preflight.enforced and .allowlisted must be objects")
    for name, item in components.items():
        if not isinstance(item, dict) or not isinstance(item.get("wave"), int) or isinstance(item.get("wave"), bool) or item["wave"] < 0:
            raise ImpactError(f"{name}: wave must be a nonnegative integer")
        deps = item.get("depends_on")
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise ImpactError(f"{name}: depends_on must be a list of component names")
        for field in ("strategy", "health_gate", "rollback_ref"):
            if not isinstance(item.get(field), str) or not item[field]:
                raise ImpactError(f"{name}: {field} is required")
        for dep in deps:
            if dep not in components:
                raise ImpactError(f"{name}: unknown dependency {dep!r}")
            if not isinstance(components[dep].get("wave"), int) or item["wave"] <= components[dep]["wave"]:
                raise ImpactError(f"{name}: wave {item['wave']} must exceed dependency {dep} wave")
    # No separate cycle search: the wave rule above rejects every cycle (some edge in a cycle must have
    # a dependency wave >= its dependent's), so a DFS would be unreachable code.
    not_modelled = data.get("NOT_YET_MODELLED")
    return {"components": components, "enforced": ha["enforced"], "allowlisted": ha["allowlisted"],
            "not_modelled": not_modelled if isinstance(not_modelled, dict) else {}}


def application_namespaces(root: pathlib.Path) -> dict[str, str]:
    result: dict[str, str] = {}
    directory = root / TEMPLATES
    if not directory.is_dir():
        raise ImpactError(f"missing Application template directory: {directory}")
    for path in sorted(directory.glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        name, ns = NAME_RE.search(text), DEST_NS_RE.search(text)
        if APP_RE.search(text) and name and ns:
            result.setdefault(name.group(1), ns.group(1))
    return result


def closure(components: dict[str, Any], start: str, edges) -> list[str]:
    seen: set[str] = set()
    todo = [start]
    while todo:
        for nxt in edges(todo.pop()):
            if nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return sorted(seen, key=lambda n: (components[n]["wave"], n))


def topo_order(components: dict[str, Any], subset: set[str]) -> list[str]:
    """Kahn over `subset`, ties broken by (wave, name) so the output is deterministic."""
    indeg = {n: sum(1 for d in components[n]["depends_on"] if d in subset) for n in subset}
    ready = [(components[n]["wave"], n) for n, v in indeg.items() if v == 0]
    heapq.heapify(ready)
    order: list[str] = []
    while ready:
        _, name = heapq.heappop(ready)
        order.append(name)
        for other in subset:
            if name in components[other]["depends_on"]:
                indeg[other] -= 1
                if indeg[other] == 0:
                    heapq.heappush(ready, (components[other]["wave"], other))
    return order


def parse_version(version: str) -> tuple[int, int, int, str | None] | None:
    match = VERSION_RE.fullmatch(version)
    if not match:
        return None
    return int(match[1]), int(match[2]), int(match[3] or 0), match[4]


def version_delta(current: str, target: str, component: str, unknown: list[str]) -> tuple[list[tuple[str, str]], bool]:
    """D-47-VERSION-DELTA. Returns (levels, blocked): grade contributions and upgradable=false."""
    cur, tgt = parse_version(current), parse_version(target)
    for label, parsed in (("current", cur), ("target", tgt)):
        if parsed is None:
            unknown.append(f"{label} version (not v?MAJOR.MINOR[.PATCH][-pre])")
    if cur is None or tgt is None:
        return [], False
    levels: list[tuple[str, str]] = []
    blocked = False
    if cur[:3] == tgt[:3] and cur[3] != tgt[3] and cur[3] and tgt[3]:
        unknown.append("version order (two different pre-releases)")
        return [], False
    # a pre-release sorts below its release: 1.30.1-rc < 1.30.1
    order = lambda v: (v[:3], v[3] is None, v[3] or "")  # noqa: E731
    if order(tgt) < order(cur):
        levels.append(("high", f"target {target} is older than current {current} (downgrade, not an upgrade)"))
        blocked = True
    elif order(tgt) == order(cur):
        levels.append(("low", f"target {target} equals current {current} (no-op, not an upgrade)"))
        blocked = True
    elif tgt[0] != cur[0] or tgt[1] - cur[1] > 1:
        kind = "major version change" if tgt[0] != cur[0] else f"minor skip ({cur[1]} -> {tgt[1]})"
        levels.append(("medium", f"{kind} from {current} to {target}"))
        if component == "kubernetes":
            levels.append(("high", "kubernetes does not support skipping minors or a major change in one step"))
            blocked = True
    if tgt[3]:
        levels.append(("medium", f"target {target} is a pre-release"))
    return levels, blocked


def compat_status(root: pathlib.Path, component: str, target: str, k8s_minor: str | None, unknown: list[str]) -> dict[str, Any]:
    matrix = read_json(root / MATRIX)
    rows = matrix.get("supportedRows") if isinstance(matrix, dict) else None
    if not isinstance(rows, dict):
        raise ImpactError("compatibility-matrix.json: supportedRows must be an object")
    parsed = parse_version(target)  # an unparseable target is already an unknown input (version_delta)
    tver = parsed[:2] if parsed else None
    if component == "kubernetes":
        if tver is None:
            return {"status": "no-row", "row_ref": None}
        return {"status": "in-range" if f"{tver[0]}.{tver[1]}" in rows else "out-of-range", "row_ref": "supportedRows"}
    key = COMPAT_KEY.get(component)
    if key is None:
        unknown.append("compat evidence")
        return {"status": "not-covered", "row_ref": None}
    if k8s_minor is None:
        unknown.append("k8s_minor")
        return {"status": "no-row", "row_ref": None}
    row = rows.get(k8s_minor, {}).get(key) if isinstance(rows.get(k8s_minor), dict) else None
    lo = parse_version(str(row.get("min", ""))) if isinstance(row, dict) else None
    if lo is None:
        unknown.append(f"k8s_minor {k8s_minor} has no {key} row in the compatibility matrix")
        return {"status": "no-row", "row_ref": None}
    ref = f"supportedRows.{k8s_minor}.{key}"
    if tver is None:
        return {"status": "no-row", "row_ref": ref}
    if tver < lo[:2]:
        return {"status": "out-of-range", "row_ref": ref}
    if "max" not in row:
        unknown.append("compat upper bound")
        return {"status": "in-range-min-only", "row_ref": ref}
    hi = parse_version(str(row["max"]))
    if hi is None:
        unknown.append("compat upper bound")
        return {"status": "no-row", "row_ref": ref}
    return {"status": "in-range" if tver <= hi[:2] else "out-of-range", "row_ref": ref}


def validate_candidate(doc: Any) -> None:
    schema = read_json(SCHEMA)
    try:
        errors = _SCHEMA_MOD.validate(doc, schema)
    except _SCHEMA_MOD.SchemaError as exc:
        raise ImpactError(f"candidate schema is unusable: {exc}") from exc
    if errors:
        raise ImpactError("invalid candidate: " + "; ".join(errors))
    storage, rollback = doc.get("storage_migration"), doc.get("rollback")
    if storage and (storage["required"] != (storage["kind"] != "none") or (not storage["required"] and not storage["reversible"])):
        raise ImpactError("invalid candidate: storage_migration is self-contradictory (required, kind and reversible disagree)")
    if rollback and rollback["supported"] != (rollback["method"] != "none"):
        raise ImpactError("invalid candidate: rollback is self-contradictory (supported and method disagree)")


def grade_disruption(downstream: int, strategy: str | None, ha_class: str, compat: dict[str, Any],
                     doc: dict[str, Any], delta: tuple[list[tuple[str, str]], bool]) -> tuple[str | None, bool, list[str]]:
    """D-47-GRADE. Returns (known grade or None when nothing known raises it, upgradable, reasons).

    high:   storage migration required; high breaking change; API removed without conversion;
            compat out-of-range; ha-failover declared but allowlisted (declaration and desired
            state disagree); transitive downstream >= DOWNSTREAM_HIGH.
    medium: allowlisted (single replica etc.); API deprecated/version-bump or removed with a
            conversion webhook; medium breaking change.
    low:    enforced HA with nothing above and compat in-range. analyze() downgrades a low outcome to
            "unknown" when any input is missing (including compat evidence / upper bound).
    D-47-VERSION-DELTA contributes through `delta` (downgrade high, major/skip/pre-release medium).
    """
    levels: list[tuple[str, str]] = list(delta[0])
    upgradable = not delta[1]
    storage = doc.get("storage_migration")
    if storage and storage["required"]:
        levels.append(("high", f"storage migration required ({storage['kind']}, reversible={storage['reversible']})"))
    for change in doc.get("breaking_changes") or []:
        levels.append((change["severity"], f"breaking change {change['id']} ({change['severity']}): {change['summary']}"))
    for api in doc.get("api_changes") or []:
        text = f"{api['kind']} {api['group_kind']} {api['action']} (conversion {api['conversion']})"
        if api["action"] == "removed" and api["conversion"] == "none":
            levels.append(("high", text))
            upgradable = False
        elif api["action"] == "removed":
            levels.append(("medium", text))
        else:
            levels.append(("medium", text))
    if compat["status"] == "out-of-range":
        levels.append(("high", "target is outside the compatibility matrix range"))
        upgradable = False
    if ha_class == "allowlisted":
        if strategy == "ha-failover":
            levels.append(("high", "strategy is ha-failover but ha_preflight allowlists it (declaration and desired state disagree)"))
        else:
            levels.append(("medium", "ha_preflight allowlisted: no enforced HA guarantee"))
    if downstream >= DOWNSTREAM_HIGH:
        levels.append(("high", f"{downstream} transitive dependents (threshold {DOWNSTREAM_HIGH})"))
    top = max((LEVEL[lv] for lv, _ in levels), default=-1)
    grade = None if top < 0 else {v: k for k, v in LEVEL.items()}[top]
    return grade, upgradable, [text for _, text in levels]


def analyze(root: pathlib.Path, doc: dict[str, Any], timestamp: str | None = None) -> dict[str, Any]:
    validate_candidate(doc)
    graph_model = load_graph(root)
    components = graph_model["components"]
    cand = doc["candidate"]
    name = cand["component"]
    unknown: list[str] = []
    out: dict[str, Any] = {"schema_version": OUTPUT_VERSION}
    if timestamp:
        out["generated_at"] = timestamp
    out["candidate"] = dict(cand)
    k8s_minor = doc.get("k8s_minor")
    if name not in components:
        listed = graph_model["not_modelled"].get(name)
        not_modelled_reason = (f"listed as not yet modelled in {MODEL}: {listed}" if listed
                               else f"component is not in {MODEL}")
        out.update({
            "graph": {"upstream_deps": [], "downstream_dependents": [], "topo_order": []},
            "affected": {"components": [], "namespaces": [], "namespace_by_component": {}},
            "compat": {"status": "not-covered", "row_ref": None},
            "ha_preflight": {"class": "not-modelled", "reason": not_modelled_reason},
            "storage": {"flag": "unknown", "source": "candidate"},
            "disruption": {"grade": "unknown", "reasons": [not_modelled_reason]},
            "prerequisites": [],
            "rollback": {"supported": "unknown", "ref": None},
            "upgradable": False,
            "safe_to_upgrade": False,
            "unknown_inputs": ["component"],
            "limits": LIMITS,
        })
        return out
    item = components[name]
    upstream = closure(components, name, lambda n: components[n]["depends_on"])
    downstream = closure(components, name, lambda n: [c for c, v in components.items() if n in v["depends_on"]])
    order = topo_order(components, {name, *downstream})
    namespaces = application_namespaces(root)
    ns_by = {c: namespaces.get(c, "unknown") for c in order}
    for field in ("breaking_changes", "api_changes", "storage_migration", "rollback"):
        if field not in doc:
            unknown.append(field)
    delta = version_delta(cand["current"], cand["target"], name, unknown)
    compat = compat_status(root, name, cand["target"], k8s_minor, unknown)
    if name in graph_model["enforced"]:
        ha = {"class": "enforced", "reason": "R463 enforces replicas >= 2, a selecting PDB, hostname spread and a progressing RollingUpdate"}
    elif name in graph_model["allowlisted"]:
        ha = {"class": "allowlisted", "reason": str(graph_model["allowlisted"][name])}
    else:
        ha = {"class": "not-modelled", "reason": "component has no ha_preflight classification"}
        unknown.append("ha_preflight classification")
    storage = doc.get("storage_migration")
    storage_out = {"flag": "unknown" if storage is None else storage["required"], "source": "candidate.storage_migration"}
    rollback_in = doc.get("rollback")
    rollback_ok: Any = "unknown" if rollback_in is None else rollback_in["supported"]
    if storage and storage["required"] and not storage["reversible"]:
        rollback_ok = False  # an irreversible migration overrides a declared rollback path (fail closed)
    grade, upgradable, reasons = grade_disruption(len(downstream), item["strategy"], ha["class"], compat, doc, delta)
    if grade in (None, "low"):
        grade = "low" if not unknown else "unknown"
        if grade == "unknown":
            reasons.append("no known medium or high risk, but required inputs are missing")
    elif unknown:
        reasons.append("some inputs are unknown; the grade reflects known risks only")
    if rollback_in is not None and storage and storage["required"] and not storage["reversible"]:
        reasons.append("irreversible storage migration: rollback is not safe")
    prerequisites = [{"kind": "health-gate", "ref": f"{dep}: {components[dep]['health_gate']}",
                      "text": f"dependency {dep} is healthy per its health gate before and after the change"}
                     for dep in item["depends_on"]]
    if compat["row_ref"]:
        prerequisites.append({"kind": "compat", "ref": f"{MATRIX}#{compat['row_ref']}",
                              "text": f"target {cand['target']} stays inside the compatibility matrix row"})
    if ha["class"] == "enforced":
        prerequisites.append({"kind": "ha-preflight", "ref": "scripts/test/lib/check-upgrade-ha-preflight.py",
                              "text": "R463 (upgrade HA preflight) passes on the candidate desired state"})
    if storage and storage["required"]:
        prerequisites.append({"kind": "storage", "ref": storage["kind"],
                              "text": "take a verified backup or snapshot before the storage migration"})
    # grade "low" already implies unknown_inputs is empty (analyze demotes a low outcome to "unknown"
    # when any input is missing), and rollback_ok is "unknown" only when rollback is missing.
    if upgradable and grade == "low" and rollback_ok is True:
        safe: Any = True
    elif not upgradable or grade in ("high", "medium") or rollback_ok is False:
        safe = False
    else:
        safe = "unknown"
    out.update({
        "graph": {"upstream_deps": upstream, "downstream_dependents": downstream, "topo_order": order},
        "affected": {"components": order, "namespaces": sorted(set(ns_by.values())), "namespace_by_component": ns_by},
        "compat": compat,
        "ha_preflight": ha,
        "storage": storage_out,
        "disruption": {"grade": grade, "reasons": reasons},
        "prerequisites": prerequisites,
        "rollback": {"supported": rollback_ok, "ref": item["rollback_ref"]},
        "upgradable": upgradable,
        "safe_to_upgrade": safe,
        "unknown_inputs": sorted(set(unknown)),
        "limits": LIMITS,
    })
    return out


def cell(value: Any) -> str:
    text = json.dumps(value) if isinstance(value, bool) else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def render_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False) + "\n"


def render_md(result: dict[str, Any]) -> str:
    cand = result["candidate"]
    rows = [
        ("upgradable", result["upgradable"]),
        ("safe_to_upgrade", result["safe_to_upgrade"]),
        ("disruption", result["disruption"]["grade"]),
        ("compat", result["compat"]["status"] + (f" ({result['compat']['row_ref']})" if result["compat"]["row_ref"] else "")),
        ("ha_preflight", f"{result['ha_preflight']['class']}: {result['ha_preflight']['reason']}"),
        ("storage migration", result["storage"]["flag"]),
        ("rollback", f"{json.dumps(result['rollback']['supported'])} ({result['rollback']['ref']})"),
        ("upstream deps", ", ".join(result["graph"]["upstream_deps"]) or "none"),
        ("downstream dependents", ", ".join(result["graph"]["downstream_dependents"]) or "none"),
        ("topo order", " -> ".join(result["graph"]["topo_order"]) or "none"),
        ("namespaces", ", ".join(result["affected"]["namespaces"]) or "none"),
    ]
    lines = [f"# Upgrade impact: {cand['component']} {cand['current']} -> {cand['target']}", ""]
    if "generated_at" in result:
        lines += [f"Generated at: {result['generated_at']}", ""]
    lines += ["| Field | Value |", "| --- | --- |"] + [f"| {cell(k)} | {cell(v)} |" for k, v in rows]
    lines += ["", "## Affected components", "", "| Component | Namespace |", "| --- | --- |"]
    lines += [f"| {cell(c)} | {cell(n)} |" for c, n in result["affected"]["namespace_by_component"].items()]
    for title, items in (("Disruption reasons", result["disruption"]["reasons"]),
                         ("Unknown inputs", result["unknown_inputs"]), ("Limits", result["limits"])):
        lines += ["", f"## {title}", ""] + ([f"- {cell(i)}" for i in items] or ["- none"])
    lines += ["", "## Prerequisites", "", "| Kind | Ref | Condition |", "| --- | --- | --- |"]
    lines += [f"| {cell(p['kind'])} | {cell(p['ref'])} | {cell(p['text'])} |" for p in result["prerequisites"]]
    return "\n".join(lines) + "\n"


def build_candidate(args: argparse.Namespace) -> dict[str, Any]:
    if args.candidate:
        if args.component or args.current or args.target:
            raise ImpactError("--candidate cannot be combined with --component/--current/--target")
        doc = read_json(pathlib.Path(args.candidate))
        if not isinstance(doc, dict):
            raise ImpactError("candidate must be a JSON object")
    else:
        if not (args.component and args.current and args.target):
            raise ImpactError("give --candidate FILE or all of --component, --current and --target")
        doc = {"schema_version": "narwhal.upgrade-candidate/1",
               "candidate": {"component": args.component, "current": args.current, "target": args.target}}
    if args.k8s_minor:
        if doc.get("k8s_minor") not in (None, args.k8s_minor):
            raise ImpactError("--k8s-minor conflicts with the candidate file's k8s_minor")
        doc["k8s_minor"] = args.k8s_minor
    return doc


def run(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.root).resolve()
    if args.timestamp and not _SCHEMA_MOD._is_date_time(args.timestamp):
        raise ImpactError("--timestamp must be an RFC 3339 date-time with offset")
    result = analyze(root, build_candidate(args), args.timestamp)
    rendered = {"json": render_json(result), "md": render_md(result)}
    formats = ["json", "md"] if args.format == "both" else [args.format]
    if args.out_dir:
        out = pathlib.Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        cand = result["candidate"]
        stem = f"upgrade-impact-{cand['component']}-{cand['current']}-to-{cand['target']}"
        for fmt in formats:
            (out / f"{stem}.{fmt}").write_text(rendered[fmt], encoding="utf-8")
            print(f"wrote {out / f'{stem}.{fmt}'}")
    else:
        sys.stdout.write("\n---\n\n".join(rendered[f] for f in formats))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--candidate", help="candidate JSON (schemas/upgrade-candidate-1.0.schema.json)")
    parser.add_argument("--component")
    parser.add_argument("--current")
    parser.add_argument("--target")
    parser.add_argument("--k8s-minor", dest="k8s_minor", help="Kubernetes minor, e.g. 1.35, selects the compatibility row")
    parser.add_argument("--format", choices=("json", "md", "both"), default="json")
    parser.add_argument("--out-dir", dest="out_dir", help="write evidence files here; default is stdout")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--timestamp", help="RFC 3339 time to embed; omitted by default so output is deterministic")
    parser.add_argument("--mutation-verify", action="store_true", dest="mutation_verify")
    args = parser.parse_args(argv)
    try:
        if args.mutation_verify:
            harness = _load_sibling("analyze_upgrade_impact_mutations", "analyze-upgrade-impact-mutations.py")
            rejected, kept = harness.mutation_verify(pathlib.Path(args.root).resolve(), pathlib.Path(__file__).resolve(),
                                                     (MODEL, MATRIX, TEMPLATES))
            print(f"PASS: {rejected} mutations rejected, {kept} valid variants accepted")
            return 0
        return run(args)
    except ImpactError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
