#!/usr/bin/env python3
"""Validate the machine-readable compatibility support matrix."""

import argparse
import contextlib
import datetime
import io
import importlib.util
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
DOC = Path("docs/common/compatibility-matrix.md")
DATA = Path("docs/common/compatibility-matrix.json")
PIN_CHECK = Path("scripts/test/lib/check-compatibility-pins.py")
COMPONENTS = ("cilium", "csi-driver-nfs", "istio")
VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
SEMVER = re.compile(r"^v\d+\.\d+\.\d+$")
POLICY_COMPONENTS = ("kubernetes", *COMPONENTS)
STATUSES = ("supported", "maintenance", "deprecated", "unsupported", "unknown")
LIVE = ("supported", "maintenance", "deprecated")
RECOMMENDATION = re.compile(r"^(stay|no-upstream-policy|upgrade-to:\d+\.\d+)$")
EOL_MARKER = "| Component | minor | Status | EOL | Recommendation | Checked | Source |"
EOL_WARN_DAYS = 30
STALE_DAYS = 90


def load_pin_checker():
    spec = importlib.util.spec_from_file_location("compatibility_pins", ROOT / PIN_CHECK)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load {PIN_CHECK}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_markdown(text):
    marker = "| Kubernetes minor | Cilium | csi-driver-nfs | Istio |"
    if marker not in text:
        raise ValueError("support matrix table header missing")
    section = text.split(marker, 1)[1].split("\n\n", 1)[0]
    result = {}
    for line in section.splitlines():
        if not line.startswith("|") or set(line.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
            continue
        cells = [cell.strip().strip("`") for cell in line.strip().strip("|").split("|")]
        if len(cells) != 4 or cells[0] == "Kubernetes minor":
            continue
        match = re.fullmatch(r"v(\d+\.\d+)", cells[0])
        if not match or match.group(1) in result:
            raise ValueError(f"invalid or duplicate Kubernetes row: {cells[0]}")
        row = {}
        for component, cell in zip(COMPONENTS, cells[1:]):
            range_match = re.fullmatch(r"v?(\d+\.\d+)(?:\+|–v?(\d+\.\d+))", cell)
            if not range_match:
                raise ValueError(f"invalid {component} table cell: {cell}")
            row[component] = {"min": range_match.group(1)}
            if range_match.group(2):
                row[component]["max"] = range_match.group(2)
        result[match.group(1)] = row
    if not result:
        raise ValueError("zero support matrix rows evaluated")
    return result


def validate(data):
    required_keys = {"schemaVersion", "supportedRows", "pinned", "supportPolicy"}
    optional_keys = {"releaseDates", "coolingExceptions"}
    if not isinstance(data, dict) or not required_keys <= set(data) or set(data) - required_keys - optional_keys:
        raise ValueError("top-level keys must be schemaVersion, supportedRows, pinned, supportPolicy (+ optional releaseDates, coolingExceptions)")
    if data["schemaVersion"] != 2:
        raise ValueError("schemaVersion must be 2")
    rows = data["supportedRows"]
    if not isinstance(rows, dict) or not rows:
        raise ValueError("supportedRows must be a non-empty object")
    for kube, row in rows.items():
        if not VERSION.fullmatch(kube) or not isinstance(row, dict) or set(row) != set(COMPONENTS):
            raise ValueError(f"invalid row {kube!r}: expected Kubernetes minor and all components")
        for component, bounds in row.items():
            if not isinstance(bounds, dict) or set(bounds) not in ({"min"}, {"min", "max"}):
                raise ValueError(f"{kube}/{component}: bounds must contain min and optional max")
            if any(not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+", value) for value in bounds.values()):
                raise ValueError(f"{kube}/{component}: versions must be minor strings")
            if "max" in bounds and tuple(map(int, bounds["min"].split("."))) > tuple(map(int, bounds["max"].split("."))):
                raise ValueError(f"{kube}/{component}: min exceeds max")
    pinned = data["pinned"]
    required = {"kubernetes", *COMPONENTS}
    if not isinstance(pinned, dict) or set(pinned) != required:
        raise ValueError("pinned must contain Kubernetes and all three components")
    if any(not isinstance(value, str) or not VERSION.fullmatch(value) for value in pinned.values()):
        raise ValueError("pinned versions must be numeric version strings")
    validate_policy(data["supportPolicy"])
    validate_cooling(data)
    return len(rows)


def validate_cooling(data):
    """releaseDates / coolingExceptions feed scripts/ops/upgrade-k8s.sh (D-K8SUP-COOLING-OWNER): exact keys only."""
    dates = data.get("releaseDates", {})
    if not isinstance(dates, dict):
        raise ValueError("releaseDates must be an object")
    for key, value in dates.items():
        if not SEMVER.fullmatch(key):
            raise ValueError(f"releaseDates key {key!r} must be an exact vX.Y.Z")
        parse_date(value, f"releaseDates.{key}")
    exceptions = data.get("coolingExceptions", {})
    if not isinstance(exceptions, dict):
        raise ValueError("coolingExceptions must be an object")
    for key, entry in exceptions.items():
        if not SEMVER.fullmatch(key):
            raise ValueError(f"coolingExceptions key {key!r} must be an exact vX.Y.Z (no minor, range or wildcard)")
        if not isinstance(entry, dict) or set(entry) != {"decidedOn", "reason"}:
            raise ValueError(f"coolingExceptions.{key}: keys must be decidedOn, reason")
        parse_date(entry["decidedOn"], f"coolingExceptions.{key}.decidedOn")
        if not isinstance(entry["reason"], str) or not entry["reason"].strip():
            raise ValueError(f"coolingExceptions.{key}: reason must be a non-empty string")
        if key not in dates:
            raise ValueError(f"coolingExceptions.{key}: needs a releaseDates entry for the same exact version")


def parse_date(value, label):
    try:
        return datetime.date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label}: invalid ISO date {value!r}") from None


def validate_policy(policy):
    """Structure only; status/date contradictions are reported by policy_failures."""
    if not isinstance(policy, dict) or set(policy) != {"asOf", "components"}:
        raise ValueError("supportPolicy keys must be asOf, components")
    parse_date(policy["asOf"], "supportPolicy.asOf")
    components = policy["components"]
    if not isinstance(components, dict) or set(components) != set(POLICY_COMPONENTS):
        raise ValueError(f"supportPolicy.components must be exactly {', '.join(POLICY_COMPONENTS)}")
    for name, entry in components.items():
        if not isinstance(entry, dict) or set(entry) != {"source", "checkedAt", "policy", "releases"}:
            raise ValueError(f"supportPolicy/{name}: keys must be source, checkedAt, policy, releases")
        if not isinstance(entry["source"], str) or not entry["source"].startswith("https://"):
            raise ValueError(f"supportPolicy/{name}: source must be an https URL")
        parse_date(entry["checkedAt"], f"supportPolicy/{name}.checkedAt")
        if not isinstance(entry["policy"], str) or not entry["policy"].strip():
            raise ValueError(f"supportPolicy/{name}: policy text missing")
        releases = entry["releases"]
        if not isinstance(releases, dict) or not releases:
            raise ValueError(f"supportPolicy/{name}: releases must be a non-empty object")
        for minor, rel in releases.items():
            label = f"supportPolicy/{name}/{minor}"
            if not re.fullmatch(r"\d+\.\d+", minor) or not isinstance(rel, dict):
                raise ValueError(f"{label}: invalid release entry")
            if not {"status", "eol", "recommendation"} <= set(rel) or set(rel) - {"status", "eol", "recommendation", "reason", "maintenanceFrom"}:
                raise ValueError(f"{label}: keys must be status, eol, recommendation (+ optional reason, maintenanceFrom)")
            if rel["status"] not in STATUSES:
                raise ValueError(f"{label}: status must be one of {', '.join(STATUSES)}")
            if rel["eol"] is not None:
                parse_date(rel["eol"], f"{label}.eol")
            if rel.get("maintenanceFrom") is not None:
                parse_date(rel["maintenanceFrom"], f"{label}.maintenanceFrom")
            if not isinstance(rel["recommendation"], str) or not RECOMMENDATION.fullmatch(rel["recommendation"]):
                raise ValueError(f"{label}: recommendation must be stay, no-upstream-policy or upgrade-to:<minor>")
            if rel["recommendation"].startswith("upgrade-to:"):
                to_minor = rel["recommendation"].split(":", 1)[1]
                target = releases.get(to_minor)
                if not isinstance(target, dict) or target.get("status") not in ("supported", "maintenance"):
                    raise ValueError(f"{label}: upgrade target must be a supported release in the same component")
                if tuple(map(int, to_minor.split("."))) <= tuple(map(int, minor.split("."))):
                    raise ValueError(f"{label}: upgrade target must be a newer minor than {minor}")
            if "reason" in rel and (not isinstance(rel["reason"], str) or not rel["reason"].strip()):
                raise ValueError(f"{label}: reason must be non-empty text")


def policy_failures(data, pins, now):
    """Returns (failures, warnings). Status is declared; only contradictions with asOf fail (D-26-DECLARED-STATUS)."""
    failures, warnings = [], []
    policy = data["supportPolicy"]
    as_of = parse_date(policy["asOf"], "supportPolicy.asOf")
    now = parse_date(now, "--now") if now else as_of
    for name, entry in policy["components"].items():
        checked = parse_date(entry["checkedAt"], f"{name}.checkedAt")
        if (as_of - checked).days > STALE_DAYS:
            warnings.append(f"{name} checkedAt {entry['checkedAt']} is more than {STALE_DAYS} days before asOf {policy['asOf']}")
        for minor, rel in entry["releases"].items():
            eol = parse_date(rel["eol"], "eol") if rel["eol"] else None
            if eol is not None and eol <= as_of and rel["status"] in LIVE:
                failures.append(f"{name} {minor} is {rel['status']} but EOL {rel['eol']} is not after asOf {policy['asOf']}")
            if eol is not None and eol > as_of and rel["status"] == "unsupported" and not rel.get("reason"):
                failures.append(f"{name} {minor} is unsupported before its EOL {rel['eol']} without a reason")
            if eol is None and rel["status"] in LIVE:
                warnings.append(f"{name} {minor} is {rel['status']} but has no published EOL date (eol null)")
            if rel.get("maintenanceFrom") and now >= parse_date(rel["maintenanceFrom"], "maintenanceFrom") and rel["status"] == "supported":
                warnings.append(f"{name} {minor} reached maintenanceFrom {rel['maintenanceFrom']} as of {now} but status is still supported")
    for kube, row in data["supportedRows"].items():
        if kube not in policy["components"]["kubernetes"]["releases"]:
            failures.append(f"supportedRows Kubernetes {kube} has no supportPolicy entry")
    for name, minor in sorted({(name, value) for row in data["supportedRows"].values() for name in COMPONENTS for value in row[name].values()}):
        if minor not in policy["components"][name]["releases"]:
            failures.append(f"supportedRows {name} {minor} has no supportPolicy entry")
    pinned_row = data["supportedRows"].get(pins["kubernetes"].rsplit(".", 1)[0])
    for name in POLICY_COMPONENTS:
        minor = pins[name].rsplit(".", 1)[0]
        rel = policy["components"][name]["releases"].get(minor)
        if rel is None:
            failures.append(f"pinned {name} {pins[name]} has no supportPolicy entry for {minor}")
            continue
        if rel["status"] == "unsupported":
            failures.append(f"pinned {name} {pins[name]} is unsupported")
        else:
            if rel["status"] == "unknown":
                warnings.append(f"pinned {name} {pins[name]} has status unknown (no upstream support policy)")
            if rel["eol"]:
                days = (parse_date(rel["eol"], "eol") - now).days
                if days < 0:
                    warnings.append(f"pinned {name} {minor} passed EOL {rel['eol']} as of {now} (recommendation {rel['recommendation']})")
                elif days <= EOL_WARN_DAYS:
                    warnings.append(f"pinned {name} {minor} reaches EOL {rel['eol']} within {EOL_WARN_DAYS} days of {now} (recommendation {rel['recommendation']})")
            if rel["recommendation"].startswith("upgrade-to:") and pinned_row is not None and name in COMPONENTS:
                to_minor = rel["recommendation"].split(":", 1)[1]
                target = tuple(map(int, to_minor.split(".")))
                lower = tuple(map(int, pinned_row[name]["min"].split(".")))
                upper = tuple(map(int, pinned_row[name].get("max", "999.999").split(".")))
                if not lower <= target <= upper:
                    warnings.append(f"pinned {name} {minor} recommends {rel['recommendation']}, outside the supportedRows Kubernetes {pins['kubernetes'].rsplit('.', 1)[0]} range; update that row (with evidence) before acting")
    return failures, warnings


def parse_eol_table(text):
    if EOL_MARKER not in text:
        raise ValueError("EOL/EOS table header missing")
    section = text.split(EOL_MARKER, 1)[1].split("\n\n", 1)[0]
    result = {}
    for line in section.splitlines():
        cells = [cell.strip().strip("`") for cell in line.strip().strip("|").split("|")]
        if not line.startswith("|") or len(cells) != 7 or set("".join(cells)) <= {"-", ":"}:
            continue
        key = (cells[0], cells[1])
        if key in result:
            raise ValueError(f"duplicate EOL/EOS row: {key}")
        result[key] = {"status": cells[2], "eol": None if cells[3] == "unknown" else cells[3],
                       "recommendation": cells[4], "checkedAt": cells[5], "source": cells[6]}
    if not result:
        raise ValueError("zero EOL/EOS rows evaluated")
    return result


def policy_table(data):
    return {(name, minor): {"status": rel["status"], "eol": rel["eol"], "recommendation": rel["recommendation"],
                            "checkedAt": entry["checkedAt"], "source": entry["source"]}
            for name, entry in data["supportPolicy"]["components"].items()
            for minor, rel in entry["releases"].items()}


def resolve_pins(pin_checker):
    inventory = pin_checker.rows((ROOT / DOC).read_text())
    aliases = {"cilium": "CNI", "csi-driver-nfs": "CSI / storage", "istio": "Istio ambient", "kubernetes": "Kubernetes"}
    values = {}
    source_markers = {"cilium": "CILIUM_VERSION", "csi-driver-nfs": "CSI_DRIVER_NFS_VERSION", "istio": "targetRevision:"}
    version_re = pin_checker.VERSION_RE
    for component, label in aliases.items():
        inventory_row = next((row for row in inventory if row[0] == label), None)
        if inventory_row is None:
            raise ValueError(f"R229 inventory row missing: {label}")
        tokens = [value.lstrip("v") for value in version_re.findall(inventory_row[1])]
        sources = pin_checker.cited_paths(ROOT, inventory_row[2], [], label)
        matches = set()
        for path in sources:
            text = path.read_text(errors="replace")
            for token in tokens:
                scoped = "\n".join(line for line in text.splitlines()
                                     if component == "kubernetes" or source_markers[component] in line)
                if re.search(rf"(?<![\w.])v?{re.escape(token)}(?:\.\d+)?(?![\w.])", scoped):
                    matches.add(token)
        if not matches:
            raise ValueError(f"cannot resolve current {component} pin through R229 sources")
        values[component] = max(matches, key=lambda value: tuple(map(int, value.split("."))))
    return values


def check(data_text=None, markdown_text=None, pin_override=None, now=None):
    failures = []
    try:
        data = json.loads(data_text if data_text is not None else (ROOT / DATA).read_text())
        row_count = validate(data)
        markdown_source = markdown_text if markdown_text is not None else (ROOT / DOC).read_text()
        markdown = parse_markdown(markdown_source)
        eol_table = parse_eol_table(markdown_source)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"FAIL: matrix input: {error}")
        return 1
    if data["supportedRows"] != markdown:
        failures.append("JSON supportedRows differ from Markdown table")
    actual_pins = pin_override if pin_override is not None else resolve_pins(load_pin_checker())
    if data["pinned"] != actual_pins:
        failures.append(f"JSON pinned combination differs from resolved sources: {actual_pins}")
    policy_fail, policy_warn = policy_failures(data, actual_pins, now)
    failures.extend(policy_fail)
    if eol_table != policy_table(data):
        failures.append("JSON supportPolicy differs from Markdown EOL/EOS table")
    kube_minor = actual_pins["kubernetes"].rsplit(".", 1)[0]
    row = data["supportedRows"].get(kube_minor)
    if row is None:
        failures.append(f"pinned Kubernetes {kube_minor} has no supported row")
    else:
        for component in COMPONENTS:
            version = tuple(map(int, actual_pins[component].split(".")))
            bounds = row[component]
            lower = tuple(map(int, bounds["min"].split(".")))
            upper = tuple(map(int, bounds.get("max", "999.999").split(".")))
            if not lower <= version[:2] <= upper:
                failures.append(f"pinned {component} {actual_pins[component]} outside Kubernetes {kube_minor} support row")
    print(f"Evaluated: JSON rows={row_count}, Markdown rows={len(markdown)}, component cells={len(markdown) * len(COMPONENTS)}, pinned components={len(actual_pins) - 1}")
    for warning in policy_warn:
        print(f"WARN: {warning}")
    for failure in failures:
        print(f"FAIL: {failure}")
    if not failures:
        print("PASS: compatibility matrix is valid, synchronized, and covers current pins")
    return 1 if failures else 0


def copy_inputs(root):
    (root / DOC).parent.mkdir(parents=True, exist_ok=True)
    (root / DATA).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / DOC, root / DOC)
    shutil.copy2(ROOT / DATA, root / DATA)
    (root / PIN_CHECK).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / PIN_CHECK, root / PIN_CHECK)

    pin_checker = load_pin_checker()
    inventory = pin_checker.rows((ROOT / DOC).read_text())
    for row in inventory:
        for path in pin_checker.cited_paths(ROOT, row[2], [], row[0]):
            destination = root / path.relative_to(ROOT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, destination)


def run_main_in(root):
    global ROOT
    original_root = ROOT
    ROOT = root
    try:
        try:
            return main([])
        except (OSError, ValueError, StopIteration) as error:
            print(f"FAIL: compatibility matrix: {error}")
            return 1
    finally:
        ROOT = original_root


def mutation_verify():
    data_text = (ROOT / DATA).read_text()
    markdown = (ROOT / DOC).read_text()
    pins = resolve_pins(load_pin_checker())
    outside_pins = {**pins, "istio": "1.33.1"}
    outside_data = json.loads(data_text)
    outside_data["pinned"]["istio"] = "1.33.1"
    def cooling_mutation(change):
        changed = json.loads(data_text)
        change(changed)
        if changed == json.loads(data_text):
            raise ValueError("cooling mutation changed nothing")
        return json.dumps(changed), markdown, pins

    mutations = [
        ("coolingExceptions empty reason", *cooling_mutation(lambda d: d["coolingExceptions"]["v1.38.0"].update(reason="  "))),
        ("coolingExceptions minor key", *cooling_mutation(lambda d: d["coolingExceptions"].update({"v1.38": d["coolingExceptions"].pop("v1.38.0")}))),
        ("coolingExceptions wildcard key", *cooling_mutation(lambda d: d["coolingExceptions"].update({"v1.38.*": d["coolingExceptions"].pop("v1.38.0")}))),
        ("coolingExceptions without releaseDates", *cooling_mutation(lambda d: d["releaseDates"].pop("v1.38.0"))),
        ("coolingExceptions bad decidedOn", *cooling_mutation(lambda d: d["coolingExceptions"]["v1.38.0"].update(decidedOn="soon"))),
        ("coolingExceptions extra key", *cooling_mutation(lambda d: d["coolingExceptions"]["v1.38.0"].update(until="2027-01-01"))),
        ("unknown top-level key", *cooling_mutation(lambda d: d.update(cooling={}))),
        ("JSON cell", data_text.replace('"min": "1.19"', '"min": "1.18"', 1), markdown, pins),
        ("Markdown cell", data_text, markdown.replace("`v1.19+`", "`v1.18+`", 1), pins),
        ("pin outside row", json.dumps(outside_data), markdown, outside_pins),
    ]

    def policy_mutation(change):
        """Mutated JSON plus a Markdown table regenerated from it, so only the policy rule under test can reject it."""
        changed = json.loads(data_text)
        change(changed["supportPolicy"])
        if changed == json.loads(data_text):
            raise ValueError("policy mutation changed nothing")
        try:
            table = policy_table(changed)
        except (KeyError, TypeError):
            return json.dumps(changed), markdown, pins  # structurally broken: rejected before the table is compared
        head, rest = markdown.split(EOL_MARKER, 1)
        _, tail = rest.split("\n\n", 1)
        lines = [EOL_MARKER, "|---|---|---|---|---|---|---|"]
        for (name, minor), row in table.items():
            lines.append(f"| `{name}` | `{minor}` | `{row['status']}` | {row['eol'] or 'unknown'} | `{row['recommendation']}` | {row['checkedAt']} | `{row['source']}` |")
        return json.dumps(changed), head + "\n".join(lines) + "\n\n" + tail, pins

    def drop(policy, *path):
        node = policy
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]

    def set_value(policy, path, value):
        node = policy
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value

    def repoint_istio(policy):
        """Retarget every Istio upgrade recommendation away from 1.32 so mutating 1.32 is rejected for its own rule."""
        for minor, rec in (("1.27", "upgrade-to:1.31"), ("1.28", "upgrade-to:1.31"), ("1.29", "upgrade-to:1.31"), ("1.30", "upgrade-to:1.31"), ("1.31", "stay")):
            set_value(policy, ("components", "istio", "releases", minor, "recommendation"), rec)

    kube = ("components", "kubernetes")
    mutations += [
        ("pin status unsupported", *policy_mutation(lambda p: (repoint_istio(p), set_value(p, ("components", "istio", "releases", "1.32", "status"), "unsupported")))),
        ("source removed", *policy_mutation(lambda p: drop(p, *kube, "source"))),
        ("checkedAt removed", *policy_mutation(lambda p: drop(p, "components", "istio", "checkedAt"))),
        ("past EOL kept supported", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.35", "eol"), "2026-01-01"))),
        ("early unsupported without reason", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.36", "status"), "unsupported"))),
        ("supportedRows minor absent from policy", *policy_mutation(lambda p: drop(p, *kube, "releases", "1.33"))),
        ("pinned minor absent from policy", *policy_mutation(lambda p: (repoint_istio(p), drop(p, "components", "istio", "releases", "1.32")))),
        ("invalid recommendation", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.35", "recommendation"), "maybe"))),
        ("status outside enum", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.36", "status"), "ok"))),
        ("EOL equals asOf kept supported", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.35", "eol"), p["asOf"]))),
        ("upgrade target absent", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.33", "recommendation"), "upgrade-to:1.99"))),
        ("upgrade target unsupported", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.34", "recommendation"), "upgrade-to:1.33"))),
        ("upgrade target not newer", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.36", "recommendation"), "upgrade-to:1.35"))),
        ("upgrade target same minor", *policy_mutation(lambda p: set_value(p, ("components", "istio", "releases", "1.32", "recommendation"), "upgrade-to:1.32"))),
        ("upgrade target is not an object", *policy_mutation(lambda p: set_value(p, (*kube, "releases", "1.33", "recommendation"), "upgrade-to:1.35") or set_value(p, (*kube, "releases", "1.35"), "x"))),
        ("http source", *policy_mutation(lambda p: set_value(p, (*kube, "source"), "http://kubernetes.io/releases/patch-releases/"))),
        ("supportedRows Istio minor absent from policy", *policy_mutation(lambda p: drop(p, "components", "istio", "releases", "1.28"))),
        ("supportedRows Istio max minor absent from policy", *policy_mutation(lambda p: (repoint_istio(p), drop(p, "components", "istio", "releases", "1.32")))),
        ("supportedRows Cilium minor absent from policy", *policy_mutation(lambda p: drop(p, "components", "cilium", "releases", "1.17"))),
        ("supportedRows csi minor absent from policy", *policy_mutation(lambda p: drop(p, "components", "csi-driver-nfs", "releases", "4.11"))),
        ("EOL/EOS table status", data_text, markdown.replace("| `supported` | 2027-02-28 |", "| `maintenance` | 2027-02-28 |", 1), pins),
        ("EOL/EOS table date", data_text, markdown.replace("| 2026-12-16 | `upgrade-to:1.32` |", "| 2026-12-17 | `upgrade-to:1.32` |", 1), pins),
    ]
    whole = json.loads(data_text)
    del whole["supportPolicy"]
    mutations.append(("supportPolicy removed", json.dumps(whole), markdown, pins))
    expected_reason = {
        "pin status unsupported": "pinned istio 1.32.1 is unsupported",
        "past EOL kept supported": "is supported but EOL 2026-01-01",
        "early unsupported without reason": "unsupported before its EOL",
        "supportedRows minor absent from policy": "supportedRows Kubernetes 1.33 has no supportPolicy entry",
        "pinned minor absent from policy": "pinned istio 1.32.1 has no supportPolicy entry",
        "source removed": "keys must be source",
        "checkedAt removed": "keys must be source",
        "invalid recommendation": "recommendation must be",
        "status outside enum": "status must be one of",
        "EOL equals asOf kept supported": "is supported but EOL 2026-12-08",
        "upgrade target absent": "upgrade target must be a supported release",
        "upgrade target unsupported": "upgrade target must be a supported release",
        "upgrade target not newer": "upgrade target must be a newer minor",
        "upgrade target same minor": "upgrade target must be a newer minor",
        "supportedRows Istio max minor absent from policy": "supportedRows istio 1.32 has no supportPolicy entry",
        "upgrade target is not an object": "upgrade target must be a supported release",
        "http source": "source must be an https URL",
        "supportedRows Istio minor absent from policy": "supportedRows istio 1.28 has no supportPolicy entry",
        "supportedRows Cilium minor absent from policy": "supportedRows cilium 1.17 has no supportPolicy entry",
        "supportedRows csi minor absent from policy": "supportedRows csi-driver-nfs 4.11 has no supportPolicy entry",
        "supportPolicy removed": "top-level keys",
        "coolingExceptions empty reason": "reason must be a non-empty string",
        "coolingExceptions minor key": "must be an exact vX.Y.Z",
        "coolingExceptions wildcard key": "must be an exact vX.Y.Z",
        "coolingExceptions without releaseDates": "needs a releaseDates entry",
        "coolingExceptions bad decidedOn": "invalid ISO date",
        "coolingExceptions extra key": "keys must be decidedOn, reason",
        "unknown top-level key": "top-level keys",
        "EOL/EOS table status": "differs from Markdown EOL/EOS table",
        "EOL/EOS table date": "differs from Markdown EOL/EOS table",
    }
    for label, changed_json, changed_markdown, changed_pins in mutations:
        if changed_markdown == markdown and changed_json == data_text:
            raise ValueError(f"{label} mutation changed nothing")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            accepted = check(changed_json, changed_markdown, changed_pins) == 0
        if accepted:
            raise ValueError(f"{label} mutation was accepted")
        if label in expected_reason and expected_reason[label] not in buffer.getvalue():
            raise ValueError(f"{label} mutation rejected for the wrong reason: {buffer.getvalue()!r}")
        print(f"PASS: {label} mutation rejected in memory")

    # WARN path (D-26-WARN-ONLY): proximity and staleness warn but never fail; only asOf contradictions fail.
    as_of = json.loads(data_text)["supportPolicy"]["asOf"]
    stale = json.loads(data_text)
    stale["supportPolicy"]["components"]["istio"]["checkedAt"] = "2026-01-01"
    stale_markdown = markdown.replace("| 2026-12-08 | `https://istio.io", "| 2026-01-01 | `https://istio.io")
    if stale_markdown == markdown or json.dumps(stale) == data_text:
        raise ValueError("stale checkedAt mutation changed nothing")
    # The Istio EOL warnings need a pinned minor that still has an EOL date: replay the pre-upgrade 1.30.1 pin
    # (the real pin 1.32 has eol null) so the proximity windows below keep a live subject. The replay also pins
    # Kubernetes 1.36.8: the 1.37/1.38 rows (default since 2026-12-17) start Istio at 1.32, so a 1.30 pin would fail
    # its row instead of reaching the warning under test.
    legacy_pins = {**pins, "kubernetes": "1.36.8", "istio": "1.30.1"}
    legacy = json.loads(data_text)
    legacy["pinned"]["kubernetes"] = "1.36.8"
    legacy["pinned"]["istio"] = "1.30.1"
    legacy_text = json.dumps(legacy)
    # Row max 1.31 with a 1.30 pin recommending upgrade-to:1.32: outside the row range.
    narrow = json.loads(json.dumps(legacy))
    narrow["supportedRows"]["1.36"]["istio"]["max"] = "1.31"
    narrow_text = json.dumps(narrow)
    narrow_markdown = markdown.replace("`v1.30–v1.32`", "`v1.30–v1.31`", 1)
    if narrow_markdown == markdown:
        raise ValueError("row max narrow mutation changed nothing")
    for label, now, changed, changed_markdown, expected, used_pins in (
        ("EOL approaching (default asOf)", None, legacy_text, markdown, "WARN: pinned istio 1.30 reaches EOL", legacy_pins),
        ("one day before Istio EOL", "2026-12-15", legacy_text, markdown, "WARN: pinned istio 1.30 reaches EOL", legacy_pins),
        ("exactly 30 days before Istio EOL", "2026-11-16", legacy_text, markdown, "WARN: pinned istio 1.30 reaches EOL", legacy_pins),
        ("on Istio EOL day", "2026-12-16", legacy_text, markdown, "WARN: pinned istio 1.30 reaches EOL 2026-12-16", legacy_pins),
        ("after Istio EOL", "2026-12-17", legacy_text, markdown, "WARN: pinned istio 1.30 passed EOL 2026-12-16", legacy_pins),
        ("supported release without EOL date", None, data_text, markdown, "WARN: istio 1.31 is supported but has no published EOL date", pins),
        ("pinned status unknown", None, data_text, markdown, "WARN: pinned csi-driver-nfs 4.13.6 has status unknown", pins),
        ("recommendation outside supportedRows range", None, narrow_text, narrow_markdown, "WARN: pinned istio 1.30 recommends upgrade-to:1.32, outside the supportedRows Kubernetes 1.36 range", legacy_pins),
        ("maintenanceFrom reached while supported", "2027-04-28", data_text, markdown, "WARN: kubernetes 1.36 reached maintenanceFrom 2027-04-28", pins),
        ("stale checkedAt", None, json.dumps(stale), stale_markdown, "WARN: istio checkedAt 2026-01-01", pins),
    ):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = check(changed, changed_markdown, used_pins, now)
        if result != 0 or expected not in buffer.getvalue():
            raise ValueError(f"{label}: expected rc 0 with {expected!r}, got rc {result}")
        print(f"PASS: {label} warns with rc 0")
    for now, absent in (("2026-10-01", "pinned istio 1.30 reaches EOL"), ("2026-11-15", "pinned istio 1.30 reaches EOL"),
                        ("2026-12-27", "reached maintenanceFrom"),
                        ("2026-12-16", "pinned istio 1.30 passed EOL")):
        quiet = io.StringIO()
        with contextlib.redirect_stdout(quiet):
            check(legacy_text, markdown, legacy_pins, now)
        if absent in quiet.getvalue():
            raise ValueError(f"{absent!r} fired at --now {now}, outside its window")
        print(f"PASS: no {absent!r} warning at --now {now}")

    # Recommendation target equal to the row max is inside the range: no WARN (boundary is inclusive).
    # (the shipped row max is 1.32, so the legacy 1.30 pin recommending upgrade-to:1.32 sits exactly on it.)
    quiet = io.StringIO()
    with contextlib.redirect_stdout(quiet):
        result = check(legacy_text, markdown, legacy_pins)
    if result != 0 or "outside the supportedRows" in quiet.getvalue():
        raise ValueError(f"recommendation at row max must pass without a range WARN: rc {result}, {quiet.getvalue()!r}")
    print("PASS: no range warning when the recommendation equals the supportedRows max")

    source_script = Path("scripts/cluster/03-cni-install.sh")
    source_text = (ROOT / source_script).read_text()
    source_mutation = source_text.replace(
        'CILIUM_VERSION="${CILIUM_VERSION:-1.20.5}"',
        'CILIUM_VERSION="${CILIUM_VERSION:-1.18.4}"',
        1,
    )
    if source_mutation == source_text:
        raise ValueError("pin source mutation target not found")

    main_mutations = [
        ("main JSON cell", lambda path: (path / DATA).write_text(data_text.replace('"min": "1.19"', '"min": "1.18"', 1)), "JSON supportedRows differ from Markdown table"),
        ("main Markdown row", lambda path: (path / DOC).write_text(markdown.replace("`v1.19+`", "`v1.18+`", 1)), "JSON supportedRows differ from Markdown table"),
        ("main supportPolicy status", lambda path: (path / DATA).write_text(data_text.replace('"status": "supported"', '"status": "unsupported"', 1)), "upgrade target must be a supported release"),
        ("main EOL/EOS table", lambda path: (path / DOC).write_text(markdown.replace("2027-02-28", "2027-03-01", 1)), "differs from Markdown EOL/EOS table"),
        ("main R229 pin source", lambda path: (path / source_script).write_text(source_mutation), "cannot resolve current cilium pin"),
    ]
    for label, mutate, expected in main_mutations:
        with tempfile.TemporaryDirectory(prefix="compatibility-matrix-") as temporary:
            temp_root = Path(temporary)
            copy_inputs(temp_root)
            with contextlib.redirect_stdout(io.StringIO()):
                clean = run_main_in(temp_root)
            if clean != 0:
                raise ValueError(f"{label}: unmutated temp copy is not clean")
            before = {path: path.read_bytes() for path in temp_root.rglob("*") if path.is_file()}
            mutate(temp_root)
            if before == {path: path.read_bytes() for path in temp_root.rglob("*") if path.is_file()}:
                raise ValueError(f"{label} mutation changed nothing")
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                accepted = run_main_in(temp_root) == 0
            if accepted:
                raise ValueError(f"{label} mutation was accepted by main")
            if expected not in buffer.getvalue():
                raise ValueError(f"{label} mutation rejected for the wrong reason: {buffer.getvalue()!r}")
        print(f"PASS: {label} mutation rejected through main inputs")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    parser.add_argument("--now", help="YYYY-MM-DD used for EOL proximity warnings (default: supportPolicy.asOf)")
    args = parser.parse_args(argv)
    result = check(now=args.now)
    if result:
        return result
    if args.mutation_verify:
        mutation_verify()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, StopIteration) as error:
        print(f"FAIL: compatibility matrix: {error}")
        sys.exit(1)
