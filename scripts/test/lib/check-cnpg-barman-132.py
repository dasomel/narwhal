#!/usr/bin/env python3
"""R507 (D-CNPG-BARMAN-132, #1136): the CNPG operator does not reach 1.32 while the database is backed up in-tree.

CNPG 1.32 removes `spec.backup.barmanObjectStore`, the only backup of narwhal-db. A ScheduledBackup without
`method: plugin` uses the in-tree method too (the default is barmanObjectStore).

The operator version is the tag of the operator image in scripts/airgap/images.txt. The chart version
(07-cnpg.sh, manual-chart-sources.tsv) is not read: it does not say which operator it installs.

Limits (honest): static. A chart bump that leaves images.txt behind is not seen, nor is an image override set on the
helm command, a live object, `externalClusters[].barmanObjectStore`, or whether a plugin configuration works.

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
OPERATOR = "ghcr.io/cloudnative-pg/cloudnative-pg"
REMOVED = (1, 32)
WHY = "CNPG 1.32 removes in-tree barmanObjectStore, so the only database backup would stop working; see #1136"


def documents(path: str, text: str) -> list:
    """CNPG Cluster and ScheduledBackup objects of a YAML file, or of the heredocs of a shell script."""
    if path.endswith(".sh"):
        chunks = [m[2] for m in re.finditer(r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)\n\s*\1\n", text, re.S)]
    else:
        chunks = [text]
    return [d for c in chunks if "postgresql.cnpg.io/" in c for d in yaml.safe_load_all(c)
            if isinstance(d, dict) and str(d.get("apiVersion")).startswith("postgresql.cnpg.io/")
            and d.get("kind") in ("Cluster", "ScheduledBackup")]


def problems(files: dict[str, str]) -> list[str]:
    tags = re.findall(rf"^{re.escape(OPERATOR)}(?![\w./-])(.*)$", files[IMAGES], re.M)
    version = re.fullmatch(r":(\d+)\.(\d+)\.\d+(?:@sha256:[0-9a-f]{64})?", tags[0].strip()) if len(tags) == 1 else None
    if not version:
        return [f"{IMAGES}: need exactly one {OPERATOR} line with a plain X.Y.Z tag, found {tags}"]

    try:
        found = [(path, d) for path, text in files.items() if path != IMAGES for d in documents(path, text)]
    except yaml.YAMLError as e:
        return [f"a CNPG manifest does not parse: {e}"]
    seen = {(path, d["kind"]) for path, d in found}
    lost = [f"{p}: no {k} found, the check would pass without looking" for p, k in
            ((DB, "Cluster"), (STEP, "Cluster"), (STEP, "ScheduledBackup")) if (p, k) not in seen]
    if lost or (int(version[1]), int(version[2])) < REMOVED:
        return lost

    out = []
    for path, d in found:
        spec = d.get("spec") or {}
        if d["kind"] == "Cluster" and "barmanObjectStore" in (spec.get("backup") or {}):
            out.append(f"{path}: Cluster still has backup.barmanObjectStore with operator {tags[0][1:]}: {WHY}")
        if d["kind"] == "ScheduledBackup" and spec.get("method") != "plugin":
            out.append(f"{path}: ScheduledBackup has no method: plugin with operator {tags[0][1:]}: {WHY}")
    return out


def mutants(files: dict[str, str]) -> list[tuple[str, dict[str, str], list[str]]]:
    """(name, mutated files, one expected substring per problem); no expected substring means it must pass."""
    def tx(base: dict[str, str], path: str, old: str, new: str) -> dict[str, str]:
        assert old in base[path], f"mutation anchor drifted: {old[:50]!r}"
        return {**base, path: base[path].replace(old, new, 1)}

    image = re.search(rf"^{re.escape(OPERATOR)}:.*$", files[IMAGES], re.M)[0]

    def operator(base, ref):
        return tx(base, IMAGES, image, ref)

    method = "  backupOwnerReference: self\n"
    migrated = tx(files, DB, "    barmanObjectStore:\n", "    removedByMigration:\n")
    migrated = tx(migrated, STEP, "    barmanObjectStore:\n", "    removedByMigration:\n")
    migrated = tx(migrated, STEP, method, method + "  method: plugin\n")
    new = operator(migrated, f"{OPERATOR}:1.32.0")
    db_tree = f"{DB}: Cluster still has backup.barmanObjectStore"
    step_tree = f"{STEP}: Cluster still has backup.barmanObjectStore"
    no_plugin = f"{STEP}: ScheduledBackup has no method: plugin"
    bad_tag = ["plain X.Y.Z tag"]
    everything = [db_tree, step_tree, no_plugin]
    return [
        ("operator 1.32.0", operator(files, f"{OPERATOR}:1.32.0"), everything),
        ("operator 2.0.0", operator(files, f"{OPERATOR}:2.0.0"), everything),
        ("only narwhal-db.yaml in-tree", {**new, DB: files[DB]}, [db_tree]),
        ("only 07 Cluster in-tree", tx(new, STEP, "    removedByMigration:\n", "    barmanObjectStore:\n"), [step_tree]),
        ("ScheduledBackup without method", tx(new, STEP, "  method: plugin\n", ""), [no_plugin]),
        ("ScheduledBackup in-tree method", tx(new, STEP, "  method: plugin\n", "  method: barmanObjectStore\n"), [no_plugin]),
        ("method: plugin commented out", tx(new, STEP, "  method: plugin\n", "  # method: plugin\n"), [no_plugin]),
        ("operator image missing", operator(files, ""), bad_tag),
        ("operator image commented out", operator(files, f"# {image}"), bad_tag),
        ("operator tag latest", operator(files, f"{OPERATOR}:latest"), bad_tag),
        ("operator tag rc", operator(files, f"{OPERATOR}:1.32.0-rc1"), bad_tag),
        ("operator without tag", operator(files, OPERATOR), bad_tag),
        ("two operator images", operator(files, f"{image}\n{OPERATOR}:1.32.0"), bad_tag),
        ("ScheduledBackup gone", tx(files, STEP, "kind: ScheduledBackup\n", "kind: Other\n"),
         [f"{STEP}: no ScheduledBackup found"]),
        ("1.32.0 after migration passes", new, []),
        ("commented barmanObjectStore passes", tx(new, DB, "    removedByMigration:\n",
                                                  "    # barmanObjectStore:\n    removedByMigration:\n"), []),
        ("1.31.9 in-tree passes", operator(files, f"{OPERATOR}:1.31.9"), []),
    ]


def main(argv: list[str]) -> int:
    paths = [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "gitops").rglob("*.y*ml"))]
    files = {p: (ROOT / p).read_text() for p in [IMAGES, STEP, *paths]}
    found = problems(files)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK the CNPG operator pin is below 1.32, or no CNPG manifest uses the in-tree backup")
    if "--mutation-verify" in argv:
        for name, mutated, expected in mutants(files):
            got = problems(mutated)
            if len(got) != len(expected) or not all(any(e in g for g in got) for e in expected):
                print(f"FAIL mutation '{name}': expected {expected}, got {got}")
                return 1
            print(f"OK mutation: {name}: {got[0] if got else 'passes'}" + (f" (+{len(got) - 1})" if len(got) > 1 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
