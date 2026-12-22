#!/usr/bin/env python3
"""R507 (D-CNPG-BARMAN-132, #1136): the CNPG operator does not reach 1.32 while the database is backed up in-tree.

CNPG 1.32 removes `spec.backup.barmanObjectStore`, the only backup of narwhal-db. From 1.32 a ScheduledBackup needs
`method: plugin` or `volumeSnapshot`: the default is still barmanObjectStore, which 1.32 rejects. Source (main,
unreleased, checked 2026-12-23): cloudnative-pg/cloudnative-pg@f3cdc453 api/v1/backup_types.go (BackupMethod) and
docs/src/installation_upgrade.md "Upgrading to 1.32.0".

07-cnpg.sh installs the chart and sets no operator image, so the chart's appVersion is what runs, and images.txt is
what gets mirrored. CHARTS lists the reviewed chart versions with their appVersion; the chart pinned in 07-cnpg.sh and
in manual-chart-sources.tsv must be listed and agree with the operator image tag of scripts/airgap/images.txt.

Limits (honest): static. CHARTS is written by hand from the chart, nothing here reads the chart. Not seen: a
CNPG_CHART_VERSION set in the environment, an image override set on the helm command, a live object,
`externalClusters[].barmanObjectStore`, the operator installed through an Argo CD Application, a Cluster left without
any backup configuration, or whether a plugin or volume snapshot configuration works.

Usage: check-cnpg-barman-132.py [--mutation-verify]
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
IMAGES = "scripts/airgap/images.txt"
STEP = "scripts/cluster/07-cnpg.sh"
DB = "gitops/resources/narwhal-db.yaml"
TSV = "scripts/airgap/lib/manual-chart-sources.tsv"
# Chart version -> appVersion, from the chart's Chart.yaml. 0.30.0: cloudnative-pg-0.30.0.tgz of the
# cloudnative-pg/charts release (sha256 993da831..., the digest in https://cloudnative-pg.github.io/charts/index.yaml);
# templates/deployment.yaml uses .Chart.AppVersion when image.tag is empty (checked 2026-12-23).
CHARTS = {"0.30.0": "1.31.0"}
OPERATOR = "ghcr.io/cloudnative-pg/cloudnative-pg"
REMOVED = (1, 32)
WHY = "CNPG 1.32 removes in-tree barmanObjectStore, so the only database backup would stop working"
FIX = "Stay below 1.32 or migrate to the plugin (#1136)"


def documents(path: str, text: str) -> list:
    """CNPG Cluster and ScheduledBackup objects of a YAML file, or of the heredocs of a shell script.

    Parsed document by document: one that cannot be parsed (a Helm template) is skipped unless it declares a CNPG
    apiVersion.
    """
    if path.endswith(".sh"):
        chunks = [m[2] for m in re.finditer(r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)\n\s*\1\n", text, re.S)]
    else:
        chunks = [text]
    found = []
    for doc in (d for c in chunks for d in re.split(r"^---(?=\s|$)", c, flags=re.M)):
        if "postgresql.cnpg.io/" not in doc:
            continue
        try:
            d = yaml.safe_load(doc)
        except yaml.YAMLError as e:
            if re.search(r"^[ \t]*(?:- )?apiVersion:[ \t]*[\"']?postgresql\.cnpg\.io/", doc, re.M):
                raise ValueError(f"{path}: a CNPG manifest does not parse: {e}") from e
            continue
        if (isinstance(d, dict) and str(d.get("apiVersion")).startswith("postgresql.cnpg.io/")
                and d.get("kind") in ("Cluster", "ScheduledBackup")):
            found.append(d)
    return found


def problems(files: dict[str, str], charts: dict[str, str] = CHARTS) -> list[str]:
    tags = re.findall(rf"^{re.escape(OPERATOR)}(?![\w./-])(.*)$", files[IMAGES], re.M)
    version = re.fullmatch(r":(\d+)\.(\d+)\.\d+(?:@sha256:[0-9a-f]{64})?", tags[0].strip()) if len(tags) == 1 else None
    if not version:
        return [f"{IMAGES}: need exactly one {OPERATOR} line, holding only the image reference with a plain X.Y.Z "
                f"tag (no trailing comment), found {tags}"]

    operator = tags[0].strip()[1:].split("@")[0]
    bad = []
    for path, pattern in ((STEP, r'^CNPG_CHART_VERSION="\$\{CNPG_CHART_VERSION:-([^}"]*)\}"'),
                          (TSV, r"^cloudnative-pg\t[^\t\n]+\t([^\t\n]+)$")):
        pins = re.findall(pattern, files[path], re.M)
        if len(pins) != 1:
            bad.append(f"{path}: need exactly one CNPG chart version pin, found {pins}")
        elif pins[0] not in charts:
            bad.append(f"{path}: chart {pins[0]} installs operator unknown (not reviewed), {IMAGES} pins {operator}: "
                       f"look up the new chart's appVersion in its Chart.yaml and add it to CHARTS in "
                       f"scripts/test/lib/check-cnpg-barman-132.py. Why: {WHY} (#1136)")
        elif charts[pins[0]] != operator:
            bad.append(f"{path}: chart {pins[0]} installs operator {charts[pins[0]]}, {IMAGES} pins {operator}: bump "
                       f"the chart pins ({STEP}, {TSV}) together with the operator image. Why: {WHY} (#1136)")
    if bad:
        return bad

    try:
        found = [(path, d) for path, text in files.items() if path not in (IMAGES, TSV) for d in documents(path, text)]
    except ValueError as e:
        return [str(e)]
    seen = {(path, d["kind"]) for path, d in found}
    lost = [f"{p}: no {k} found, the check would pass without looking" for p, k in
            ((DB, "Cluster"), (STEP, "Cluster"), (STEP, "ScheduledBackup")) if (p, k) not in seen]
    if lost or (int(version[1]), int(version[2])) < REMOVED:
        return lost

    out = []
    for path, d in found:
        spec = d.get("spec") or {}
        if d["kind"] == "Cluster" and "barmanObjectStore" in (spec.get("backup") or {}):
            out.append(f"{path}: Cluster still has backup.barmanObjectStore with operator {tags[0][1:]}: {WHY}. {FIX}")
        if d["kind"] == "ScheduledBackup" and spec.get("method") not in ("plugin", "volumeSnapshot"):
            out.append(f"{path}: ScheduledBackup has no method: plugin or volumeSnapshot with operator "
                       f"{tags[0][1:]}: {WHY}. {FIX}")
    return out


def mutants(files: dict[str, str]) -> list[tuple[str, dict[str, str], dict[str, str], list[str]]]:
    """(name, mutated files, chart table, one expected substring per problem); no substring means it must pass."""
    def tx(base: dict[str, str], path: str, old: str, new: str) -> dict[str, str]:
        assert old in base[path], f"mutation anchor drifted: {old[:50]!r}"
        return {**base, path: base[path].replace(old, new, 1)}

    image = re.search(rf"^{re.escape(OPERATOR)}:.*$", files[IMAGES], re.M)[0]
    pin07 = "CNPG_CHART_VERSION:-0.30.0}"
    row = "charts\t0.30.0\n"

    def operator(base, ref):
        return tx(base, IMAGES, image, ref)

    def bumped(base, version):
        """Chart 0.31.0 in both pins and the operator image at `version`, with that pair reviewed."""
        out = tx(tx(operator(base, f"{OPERATOR}:{version}"), STEP, pin07, "CNPG_CHART_VERSION:-0.31.0}"),
                 TSV, f"cloudnative-pg.github.io/{row}", "cloudnative-pg.github.io/charts\t0.31.0\n")
        return out, {**CHARTS, "0.31.0": version}

    method = "  backupOwnerReference: self\n"
    migrated = tx(files, DB, "    barmanObjectStore:\n", "    removedByMigration:\n")
    migrated = tx(migrated, STEP, "    barmanObjectStore:\n", "    removedByMigration:\n")
    migrated = tx(migrated, STEP, method, method + "  method: plugin\n")
    new, table = bumped(migrated, "1.32.0")
    db_tree = f"{DB}: Cluster still has backup.barmanObjectStore"
    step_tree = f"{STEP}: Cluster still has backup.barmanObjectStore"
    no_plugin = f"{STEP}: ScheduledBackup has no method: plugin or volumeSnapshot"
    bad_tag = ["plain X.Y.Z tag"]
    everything = [db_tree, step_tree, no_plugin]
    unknown = "chart 0.31.0 installs operator unknown (not reviewed)"
    differs = "chart 0.30.0 installs operator 1.31.0"
    template = "gitops/charts/x/templates/x.yaml"
    policy = ("{{- if .Values.enabled }}\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nspec:\n"
              "  podSelector:\n    matchLabels:\n      postgresql.cnpg.io/cluster: db\n{{- end }}\n")
    cluster = ("{{- if .Values.enabled }}\napiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nmetadata:\n"
               "  name: x\n{{- end }}\n")
    return [
        ("templated NetworkPolicy passes", {**files, template: policy}, CHARTS, []),
        ("templated Cluster", {**files, template: cluster}, CHARTS, [f"{template}: a CNPG manifest does not parse"]),
        ("templated Cluster after a templated policy", {**files, template: f"{policy}---\n{cluster}"}, CHARTS,
         [f"{template}: a CNPG manifest does not parse"]),
        ("1.32.0 volumeSnapshot passes", tx(new, STEP, "  method: plugin\n", "  method: volumeSnapshot\n"), table, []),
        ("chart and image at 1.32.0, in-tree", *bumped(files, "1.32.0"), everything),
        ("chart and image at 1.32.3, in-tree", *bumped(files, "1.32.3"), everything),
        ("chart and image at 2.0.0, in-tree", *bumped(files, "2.0.0"), everything),
        ("chart bumped alone in 07", tx(files, STEP, pin07, "CNPG_CHART_VERSION:-0.31.0}"), CHARTS,
         [f"{STEP}: {unknown}"]),
        ("chart bumped alone in the tsv", tx(files, TSV, f"cloudnative-pg.github.io/{row}",
                                             "cloudnative-pg.github.io/charts\t0.31.0\n"), CHARTS,
         [f"{TSV}: {unknown}"]),
        ("image moved alone to 1.32.0", operator(files, f"{OPERATOR}:1.32.0"), CHARTS,
         [f"{STEP}: {differs}", f"{TSV}: {differs}"]),
        ("reviewed 1.32 chart, old image", bumped(files, "1.31.0")[0], {**CHARTS, "0.31.0": "1.32.0"},
         [f"{STEP}: chart 0.31.0 installs operator 1.32.0", f"{TSV}: chart 0.31.0 installs operator 1.32.0"]),
        ("07 chart pin gone", tx(files, STEP, "CNPG_CHART_VERSION=", "CNPG_CHART="), CHARTS,
         [f"{STEP}: need exactly one CNPG chart version pin"]),
        ("tsv chart row gone", tx(files, TSV, "cloudnative-pg\t", "other\t"), CHARTS,
         [f"{TSV}: need exactly one CNPG chart version pin"]),
        ("only narwhal-db.yaml in-tree", {**new, DB: files[DB]}, table, [db_tree]),
        ("only 07 Cluster in-tree", tx(new, STEP, "    removedByMigration:\n", "    barmanObjectStore:\n"), table,
         [step_tree]),
        ("ScheduledBackup without method", tx(new, STEP, "  method: plugin\n", ""), table, [no_plugin]),
        ("ScheduledBackup in-tree method", tx(new, STEP, "  method: plugin\n", "  method: barmanObjectStore\n"),
         table, [no_plugin]),
        ("method: plugin commented out", tx(new, STEP, "  method: plugin\n", "  # method: plugin\n"), table,
         [no_plugin]),
        ("operator image missing", operator(files, ""), CHARTS, bad_tag),
        ("operator image commented out", operator(files, f"# {image}"), CHARTS, bad_tag),
        ("operator tag latest", operator(files, f"{OPERATOR}:latest"), CHARTS, bad_tag),
        ("operator tag rc", operator(files, f"{OPERATOR}:1.32.0-rc1"), CHARTS, bad_tag),
        ("operator without tag", operator(files, OPERATOR), CHARTS, bad_tag),
        ("two operator images", operator(files, f"{image}\n{OPERATOR}:1.32.0"), CHARTS, bad_tag),
        ("ScheduledBackup gone", tx(files, STEP, "kind: ScheduledBackup\n", "kind: Other\n"), CHARTS,
         [f"{STEP}: no ScheduledBackup found"]),
        ("1.32.0 after migration passes", new, table, []),
        ("commented barmanObjectStore passes", tx(new, DB, "    removedByMigration:\n",
                                                  "    # barmanObjectStore:\n    removedByMigration:\n"), table, []),
        ("1.31.9 in-tree passes", *bumped(files, "1.31.9"), []),
    ]


def main(argv: list[str]) -> int:
    paths = [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "gitops").rglob("*.y*ml"))]
    files = {p: (ROOT / p).read_text() for p in [IMAGES, TSV, STEP, *paths]}
    found = problems(files)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK the CNPG operator pin is below 1.32, or no CNPG manifest uses the in-tree backup")
    if "--mutation-verify" in argv:
        for name, mutated, charts, expected in mutants(files):
            got = problems(mutated, charts)
            if len(got) != len(expected) or not all(any(e in g for g in got) for e in expected):
                print(f"FAIL mutation '{name}': expected {expected}, got {got}")
                return 1
            print(f"OK mutation: {name}: {got[0] if got else 'passes'}" + (f" (+{len(got) - 1})" if len(got) > 1 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
