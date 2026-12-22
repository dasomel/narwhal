#!/usr/bin/env python3
"""R504 (D-CNPG-ONE-SPEC, #1128): the narwhal-db Cluster that 07-cnpg.sh applies equals the one in
gitops/resources/narwhal-db.yaml.

14-gitops-bootstrap.sh applies the file over the object 07 created, so a field that differs flips on every re-run of
07: a different destinationPath splits base backups and WAL across two prefixes, a missing Velero exclusion hangs
backups (#431), and an extra parameter can restart instances.

The two documents are compared whole, with ${POSTGRES_VERSION} replaced by the script's default. Any other `$` in the
heredoc fails. ALLOWED holds the differences that are intended, each with its reason; it is empty.

Limits (honest): static. It does not see a POSTGRES_VERSION set in the environment, the single-topology rewrite
(apply-topology.sh, applied to both) or a live object.

Usage: check-cnpg-spec-parity.py [--mutation-verify]
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
DB = "gitops/resources/narwhal-db.yaml"
STEP = "scripts/cluster/07-cnpg.sh"
ALLOWED: dict[str, str] = {}  # dotted path -> why the two may differ


def differences(a, b, path: str = "") -> list[str]:
    if isinstance(a, dict) and isinstance(b, dict):
        return [d for k in sorted(set(a) | set(b)) for d in
                ([f"{path}{k}"] if k not in a or k not in b else differences(a[k], b[k], f"{path}{k}."))]
    return [] if type(a) is type(b) and a == b else [path.rstrip(".")]


def problems(files: dict[str, str]) -> list[str]:
    script = files[STEP]
    heredoc = re.search(r'^cat > "\$\{CLUSTER_MANIFEST\}" <<EOF\n(.*?)\nEOF\n', script, re.M | re.S)
    version = re.search(r'^POSTGRES_VERSION="\$\{POSTGRES_VERSION:-([^}"]+)\}"', script, re.M)
    if not heredoc or not version:
        return [f"{STEP}: Cluster heredoc or POSTGRES_VERSION default not found"]
    body = heredoc.group(1).replace("${POSTGRES_VERSION}", version.group(1))
    if "$" in body or "`" in body:
        return [f"{STEP}: the Cluster heredoc has an expansion other than POSTGRES_VERSION"]
    ours = yaml.safe_load(body)
    theirs = [d for d in yaml.safe_load_all(files[DB]) if isinstance(d, dict) and d.get("kind") == "Cluster"]
    if len(theirs) != 1:
        return [f"{DB}: expected exactly one Cluster"]
    return [f"the two narwhal-db Clusters differ at {d}" for d in differences(ours, theirs[0]) if d not in ALLOWED]


def mutants(files: dict[str, str]) -> dict[str, dict[str, str]]:
    def tx(path: str, old: str, new: str) -> dict[str, str]:
        assert old in files[path], f"mutation anchor drifted: {old[:50]!r}"
        return {**files, path: files[path].replace(old, new, 1)}

    annotation = "      backup.velero.io/backup-volumes-excludes: pgdata\n"
    return {
        "07 old backup path": tx(STEP, "s3://cnpg-backup/narwhal-db", "s3://cnpg-backup/"),
        "07 retention 30d": tx(STEP, 'retentionPolicy: "7d"', 'retentionPolicy: "30d"'),
        "07 without the Velero exclusion": tx(STEP, annotation, ""),
        "07 extra parameter": tx(STEP, '      max_wal_size: "1GB"\n', '      max_wal_size: "1GB"\n      log_checkpoints: "on"\n'),
        "07 immediateCheckpoint": tx(STEP, "      data:\n        compression: gzip\n",
                                     "      data:\n        compression: gzip\n        immediateCheckpoint: false\n"),
        "yaml extra parameter": tx(DB, '      max_wal_size: "1GB"\n', '      max_wal_size: "1GB"\n      work_mem2: "1"\n'),
        "yaml parameter changed": tx(DB, 'shared_buffers: "256MB"', 'shared_buffers: "512MB"'),
        "07 instances": tx(STEP, "  instances: 2\n", "  instances: 3\n"),
        "07 other image default": tx(STEP, 'POSTGRES_VERSION:-18.7', 'POSTGRES_VERSION:-18.6'),
        "07 extra expansion": tx(STEP, "  instances: 2\n", "  instances: ${INSTANCES}\n"),
        "07 extra metadata": tx(STEP, "  namespace: database\nspec:\n", "  namespace: database\n  labels: {a: b}\nspec:\n"),
    }


def main(argv: list[str]) -> int:
    files = {p: (ROOT / p).read_text() for p in (DB, STEP)}
    found = problems(files)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK the 07-cnpg.sh Cluster equals the narwhal-db.yaml Cluster")
    if "--mutation-verify" in argv:
        for name, mutated in mutants(files).items():
            if not problems(mutated):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
