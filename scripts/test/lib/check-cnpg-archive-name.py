#!/usr/bin/env python3
"""R506 (D-CNPG-ARCHIVE-NAME, #1130): narwhal-db recovery keeps its archive name and deletes only behind its gates.

Part 1: no repo definition of the narwhal-db Cluster sets a barman serverName.
Part 2: the Step 1 and Step 6 blocks of disaster-recovery.md scenario 3 run in bash against a stub kubectl. Step 6
must delete nothing while a gate is not yes, an application or instance pod is up, the pod list cannot be read or
restore.yaml is empty.

A recovered narwhal-db writes to its own serverName so it does not collide with the archive it was restored from
(docs/vagrant/disaster-recovery.md, scenario 3). 07-cnpg.sh and 14-gitops-bootstrap.sh apply these two definitions
over the live object; because neither names a serverName, the apply leaves the recovered one in place. A serverName
added here would move a recovered cluster back to another archive on the next run.

Limits (honest): no cluster and no live object; the stub answers only what these two blocks ask. Steps 2 to 5,
the abort and retry blocks are not run. Escape hatch: change the recovery procedure together with
this check.

Usage: check-cnpg-archive-name.py [--mutation-verify]
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
DB = "gitops/resources/narwhal-db.yaml"
STEP = "scripts/cluster/07-cnpg.sh"
DOC = "docs/vagrant/disaster-recovery.md"
GATES = ("APPS_OK", "WAL_OK", "RESTORE_OK", "COPY_OK")
KUBECTL = """#!/bin/bash
echo "$*" >> "$STUB_LOG"
case "$*" in
  "get pods -A"*) [ -z "$STUB_API_FAIL" ] || exit 1; printf '%s\\n' "$STUB_APPS" ;;
  "get pods -n database"*) printf '%s' "$STUB_INSTANCES" ;;
  "get cluster narwhal-db"*) printf 's3://cnpg-backup/narwhal-db/narwhal-db' ;;
  "get backups"*) echo "narwhal-db s3://cnpg-backup/narwhal-db/narwhal-db" ;;
esac
"""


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


def block(doc: str, step: int) -> str:
    scenario = doc.partition("\n### 시나리오 3: 전체 클러스터 장애\n")[2]
    found = re.search(rf"^#### Step {step}:.*?^```bash\n(.*?)^```$", scenario, re.M | re.S)
    return found.group(1) if found else ""


def gate_problems(doc: str) -> list[str]:
    first, delete = block(doc, 1), block(doc, 6)
    if "app_pods()" not in first or "delete cluster narwhal-db" not in delete:
        return [f"{DOC}: the Step 1 or Step 6 block of scenario 3 was not found"]
    cases = [("all gates yes", {}, True)]
    cases += [(f"missing gate {g}", {g: "no"}, False) for g in GATES]
    cases += [(f"app pod {name}", {"STUB_APPS": f"{ns}   {name}   1/1   Running"}, False) for ns, name in (
        ("devtools", "argocd-application-controller-0"), ("devtools", "gitea-7d9"),
        ("devtools", "harbor-core-5f4"), ("iam", "keycloak-0"))]
    cases += [("instance pod", {"STUB_INSTANCES": "pod/narwhal-db-1"}, False),
              ("pod list error", {"STUB_API_FAIL": "1"}, False),
              ("empty restore.yaml", {"YAML": ""}, False)]
    found = []
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp, "kubectl")
        stub.write_text(KUBECTL)
        stub.chmod(0o755)
        for index, (name, change, deletes) in enumerate(cases):
            log = Path(tmp, f"log{index}")
            env = {"PATH": f"{tmp}:{os.environ['PATH']}", "HOME": tmp, "STUB_LOG": str(log), "STUB_APPS": "",
                   "STUB_INSTANCES": "", "STUB_API_FAIL": "", "YAML": "kind: Cluster"}
            env.update({g: "yes" for g in GATES})
            env.update(change)
            gates = " ".join(f"{g}={env[g]}" for g in GATES)
            script = f'{first}\n{gates}\nprintf %s "$YAML" > "$WORK/restore.yaml"\n{delete}'
            subprocess.run(["bash", "-c", script], env=env, capture_output=True, timeout=30, check=False)
            calls = log.read_text() if log.exists() else ""
            deleted = "delete cluster narwhal-db " in calls
            if deleted != deletes or (deletes and "create -f" not in calls):
                found.append(f"{DOC} Step 6, {name}: expected {'delete and create' if deletes else 'no delete'}")
    return found


def gate_mutants(doc: str) -> dict[str, tuple[str, str]]:
    out = {}
    for name, old, new, reason in (
        ("gate test removed", '!= "yes yes yes yes"', '= "never"', "missing gate WAL_OK"),
        ("Argo CD controller not counted", "|argocd-application-controller)", ")", "app pod argocd"),
        ("app pods ignored", '[ -n "$APPS$PODS" ]', '[ -n "$PODS" ]', "app pod keycloak-0"),
        ("instance pods ignored", '[ -n "$APPS$PODS" ]', '[ -n "$APPS" ]', "instance pod"),
        ("pod list error ignored", "! APPS=$(app_pods) ||", "! { APPS=$(app_pods) || true; } ||", "pod list error"),
        ("empty restore.yaml accepted", '[ ! -s "$WORK/restore.yaml" ]', "false", "empty restore.yaml"),
    ):
        assert doc.count(old) == 1, f"mutation anchor drifted: {name}"
        out[name] = (doc.replace(old, new), reason)
    return out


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
    doc = (ROOT / DOC).read_text()
    found = problems(files) + gate_problems(doc)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK no repo definition of narwhal-db sets a barman serverName; Step 6 deletes only behind its gates")
    if "--mutation-verify" in argv:
        for name, mutated in mutants(files).items():
            if not problems(mutated):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
        for name, (mutated_doc, reason) in gate_mutants(doc).items():
            if not any(reason in p for p in gate_problems(mutated_doc)):
                print(f"FAIL mutation '{name}' was not caught for the reason '{reason}'")
                return 1
            print(f"OK mutation caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
