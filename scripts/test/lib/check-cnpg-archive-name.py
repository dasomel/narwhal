#!/usr/bin/env python3
"""R506 (D-CNPG-ARCHIVE-NAME, #1130): no repo definition of the narwhal-db Cluster sets a barman serverName.

A recovered narwhal-db writes to its own serverName so it does not collide with the archive it was restored from
(docs/vagrant/disaster-recovery.md, scenario 3). 07-cnpg.sh and 14-gitops-bootstrap.sh apply these two definitions
over the live object; because neither names a serverName, the apply leaves the recovered one in place. A serverName
added here would move a recovered cluster back to another archive on the next run.

Limits (honest): static; it does not see a live object. Escape hatch: change the recovery procedure together with
this check.

Usage: check-cnpg-archive-name.py [--mutation-verify]
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
DB = "gitops/resources/narwhal-db.yaml"
STEP = "scripts/cluster/07-cnpg.sh"


def problems(files: dict[str, str]) -> list[str]:
    heredoc = re.search(r'^cat > "\$\{CLUSTER_MANIFEST\}" <<EOF\n(.*?)\nEOF\n', files[STEP], re.M | re.S)
    if not heredoc:
        return [f"{STEP}: Cluster heredoc not found"]
    found = []
    for path, text in ((DB, files[DB]), (STEP, heredoc.group(1))):
        clusters = [d for d in yaml.safe_load_all(text) if isinstance(d, dict) and d.get("kind") == "Cluster"]
        if len(clusters) != 1:
            found.append(f"{path}: expected exactly one Cluster")
            continue
        store = ((clusters[0].get("spec") or {}).get("backup") or {}).get("barmanObjectStore")
        if not store:
            found.append(f"{path}: the Cluster has no spec.backup.barmanObjectStore, so it has no WAL archive or backups; "
                         "if backups moved to a plugin, change this check and disaster-recovery.md scenario 3 together")
        elif "serverName" in store:
            found.append(f"{path}: the Cluster sets backup.barmanObjectStore.serverName; the next 07 or 14 run would point "
                         "a recovered cluster back at the archive it was restored from, where WAL archiving is refused "
                         "or mixes two clusters (disaster-recovery.md scenario 3)")
    return found


def mutants(files: dict[str, str]) -> dict[str, dict[str, str]]:
    out = {}
    for name, path in (("yaml serverName", DB), ("07 serverName", STEP)):
        anchor = "      destinationPath: s3://cnpg-backup/narwhal-db\n"
        assert anchor in files[path], "mutation anchor drifted"
        out[name] = {**files, path: files[path].replace(anchor, anchor + "      serverName: narwhal-db\n", 1)}
    for name, path in (("yaml without barmanObjectStore", DB), ("07 without barmanObjectStore", STEP)):
        anchor = "    barmanObjectStore:\n"
        assert files[path].count(anchor) == 1, "mutation anchor drifted"
        out[name] = {**files, path: files[path].replace(anchor, "    otherStore:\n", 1)}
    return out


def main(argv: list[str]) -> int:
    files = {p: (ROOT / p).read_text() for p in (DB, STEP)}
    found = problems(files)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK no repo definition of narwhal-db sets a barman serverName")
    if "--mutation-verify" in argv:
        for name, mutated in mutants(files).items():
            if not problems(mutated):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
