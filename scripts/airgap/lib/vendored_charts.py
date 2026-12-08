#!/usr/bin/env python3
"""Third-party Helm charts vendored under gitops/ (stdlib only, offline).

D14 (narwhal#53): the SBOM and the inventory-completeness gate used to see only the charts
ArgoCD pulls from a helm repo. Charts vendored into the repository (kubernetes-dashboard and
its kong/postgresql/common subcharts) are shipped through Gitea and were invisible, and the
dependency regex in the completeness check missed the 0-column `- name:` list style that
`helm dependency update` writes, so a live subchart looked "stale". One parser, used by both
the SBOM builder and the gate, so they cannot disagree.
Cost: a Chart.yaml shape this parser does not understand fails the build (fail-closed);
escape hatch: extend `parse_chart_yaml` with a test, never an exception entry.

D20 (narwhal#53 round 4): first-party is an explicit list, not a metadata heuristic. The old
"no home/sources/dependencies means ours" rule silently dropped an upstream chart that omits
those keys, or one declaring dependencies in requirements.yaml, flow style or as an unlisted
charts/*.tgz, from the SBOM. Every other root chart is third-party and must carry a license
row (the completeness gate fails without one). Cost: adding a first-party chart means one
edit to FIRST_PARTY_CHARTS; escape hatch: that edit, in the PR that adds the chart.
"""
from __future__ import annotations

import pathlib
import re

FIRST_PARTY_CHARTS = frozenset({"narwhal-apps", "narwhal-platform"})  # gitops/charts/, authored here

_TOP_KEY = re.compile(r"^[^\s#-]")
_ITEM_START = re.compile(r"^(?P<dash>\s*)-\s+(?P<key>[A-Za-z_][\w-]*):\s*(?P<val>.*)$")
_ITEM_KEY = re.compile(r"^(?P<indent>\s+)(?P<key>[A-Za-z_][\w-]*):\s*(?P<val>.*)$")


def _scalar(raw: str) -> str:
    value = raw.split(" #", 1)[0].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value


def parse_chart_yaml(text: str) -> dict:
    """Return {name, version, upstream, dependencies:[{name, version}]}.

    `dependencies:` lists are accepted at indentation 0 (helm's own output) and indented.
    """
    info: dict = {"name": "", "version": "", "dependencies": []}
    in_deps = False
    item: dict | None = None
    dash_indent: str | None = None
    key_indent: str | None = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _TOP_KEY.match(line):
            in_deps = False
            key, _, val = line.partition(":")
            if key == "dependencies":
                if _scalar(val) not in ("", "[]"):
                    raise ValueError("flow-style `dependencies:` is not supported (use a block list)")
                in_deps = True
                dash_indent = key_indent = None
                item = None
            elif key in ("name", "version"):
                info[key] = _scalar(val)
            continue
        if not in_deps:
            continue
        start = _ITEM_START.match(line)
        if start and (dash_indent is None or start["dash"] == dash_indent):
            dash_indent = start["dash"]
            key_indent = " " * (len(dash_indent) + 2)
            item = {}
            info["dependencies"].append(item)
            item[start["key"]] = _scalar(start["val"])
            continue
        entry = _ITEM_KEY.match(line)
        if entry and item is not None and entry["indent"] == key_indent:
            item[entry["key"]] = _scalar(entry["val"])
    return info


def vendored_charts(repo_root: pathlib.Path) -> list[tuple[str, str]]:
    """Sorted (name, version) of every third-party chart vendored under gitops/.

    Only gitops/charts/<name> with name in FIRST_PARTY_CHARTS is left out of the result (D22);
    every chart, first-party included, is checked. Every nested subchart and every other chart
    is third-party. Raises ValueError when a chart is unreadable, declares a dependency that
    is not vendored, ships a requirements.yaml (apiVersion v1 dependencies are not parsed) or
    holds any charts/*.tgz (vendored dependencies are directories).
    """
    found: set[tuple[str, str]] = set()
    for path in sorted((repo_root / "gitops").rglob("Chart.yaml")):
        try:
            info = parse_chart_yaml(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        if not info["name"] or not info["version"]:
            raise ValueError(f"{path}: Chart.yaml without name/version")
        # D22: first-party is decided by location (gitops/charts/<name>, directory name == chart
        # name), not by the Chart.yaml name, and still passes every check below; only its own
        # (name, version) stays out of the result.
        first_party = path.parent == repo_root / "gitops" / "charts" / info["name"] and info["name"] in FIRST_PARTY_CHARTS
        if (path.parent / "requirements.yaml").exists():
            raise ValueError(f"{path.parent}: requirements.yaml dependencies are not supported (use Chart.yaml v2)")
        for dep in info["dependencies"]:
            if not dep.get("name") or not (path.parent / "charts" / dep["name"] / "Chart.yaml").is_file():
                raise ValueError(f"{path}: dependency {dep.get('name')!r} is not vendored under charts/")
        for tgz in sorted((path.parent / "charts").glob("*.tgz")):
            raise ValueError(f"{tgz}: packaged subchart is not allowed (vendor dependencies as directories under charts/)")
        if not first_party:
            found.add((info["name"], info["version"]))
    return sorted(found)
