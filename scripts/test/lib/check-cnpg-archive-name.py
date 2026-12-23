#!/usr/bin/env python3
"""R506 (D-CNPG-ARCHIVE-NAME, #1130): narwhal-db recovery keeps its archive name and deletes only behind its gates.

Part 1: no repo definition of the narwhal-db Cluster sets a barman serverName.
Part 2: blocks of disaster-recovery.md scenario 3 run in bash against a stub kubectl (after the Step 1 block).
- Step 6 deletes nothing while a gate is not yes, an application pod exists, an instance pod is Ready, a pod list
  cannot be read, restore.yaml is empty or the server dry-run of the create fails. A not-Ready instance pod does not
  stop it: CNPG recreates the pods of a damaged database.
- The retry block acts only when the Cluster is absent or an unrecoverable recovery.
- Steps 2 and 10 retire the approved restore.yaml of an earlier recovery.

A recovered narwhal-db writes to its own serverName so it does not collide with the archive it was restored from
(docs/vagrant/disaster-recovery.md, scenario 3). 07-cnpg.sh and 14-gitops-bootstrap.sh apply these two definitions
over the live object; because neither names a serverName, the apply leaves the recovered one in place. A serverName
added here would move a recovered cluster back to another archive on the next run.

Limits (honest): no cluster and no live object; the stub answers only what these blocks ask (yq is real). Steps 3 to 5
and the abort block are not run. Escape hatch: change the recovery procedure together with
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
[ -z "$STUB_API_FAIL" ] || [[ "$*" != "get $STUB_API_FAIL"* ]] || exit 1
case "$*" in
  "get pods -A"*) printf '%s\\n' "$STUB_APPS" ;;
  "get pods -n database"*) printf '%s\\n' "$STUB_DB" ;;
  "get cluster narwhal-db"*"recovery.source}|"*) printf %s "$STUB_CUR" ;;
  "get cluster narwhal-db"*) printf 's3://cnpg-backup/narwhal-db/narwhal-db' ;;
  "get backups"*) echo "narwhal-db s3://cnpg-backup/narwhal-db/narwhal-db" ;;
  "create --dry-run=server"*) cat > /dev/null; [ -z "$STUB_DRYRUN_FAIL" ] || exit 1 ;;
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


def blocks(doc: str, start: str, marker: str) -> str:
    scenario = doc.partition("\n### 시나리오 3: 전체 클러스터 장애\n")[2]
    section = scenario.partition(f"\n{start}")[2]
    for found in re.finditer(r"^```bash\n(.*?)^```$", section, re.M | re.S):
        if marker in found.group(1):
            return found.group(1)
    return ""


def gate_problems(doc: str, only: str = "") -> list[str]:
    first = blocks(doc, "#### Step 1:", "app_pods()")
    stop = blocks(doc, "#### Step 2:", "SUSPENDED=no")
    delete = blocks(doc, "#### Step 6:", "delete cluster narwhal-db")
    retry = blocks(doc, "#### Step 6:", "export NEW=")
    finish = blocks(doc, "#### Step 10:", "--replicas=1")
    if not all((first, stop, delete, retry, finish)):
        return [f"{DOC}: a Step 1, 2, 6 (delete, retry) or 10 block of scenario 3 was not found"]
    ready = "narwhal-db-1 True"
    pods = [("devtools", "argocd-application-controller-0"), ("devtools", "gitea-7d9"),
            ("devtools", "harbor-core-5f4"), ("iam", "keycloak-0")]
    # (name, block, environment changes, delete expected, create expected)
    cases = [("all gates yes", delete, {}, True, True),
             ("not Ready instance pod", delete, {"STUB_DB": "narwhal-db-1 False"}, True, True)]
    cases += [(f"missing gate {g}", delete, {g: "no"}, False, False) for g in GATES]
    cases += [(f"app pod {name}", delete, {"STUB_APPS": f"{ns}   {name}   1/1   Running"}, False, False)
              for ns, name in pods]
    cases += [("Ready instance pod", delete, {"STUB_DB": ready}, False, False),
              ("pod list error", delete, {"STUB_API_FAIL": "pods -A"}, False, False),
              ("instance list error", delete, {"STUB_API_FAIL": "pods -n database"}, False, False),
              ("create dry-run fails", delete, {"STUB_DRYRUN_FAIL": "1"}, False, False),
              ("empty restore.yaml", delete, {"YAML": ""}, False, False),
              ("retry, cluster absent", retry, {}, True, True),
              ("retry, unrecoverable", retry, {"STUB_CUR": "old-archive|Cluster is unrecoverable"}, True, True),
              ("retry, Setting up primary", retry, {"STUB_CUR": "old-archive|Setting up primary"}, False, False),
              ("retry, waiting for instances", retry,
               {"STUB_CUR": "old-archive|Waiting for the instances to become active"}, False, False),
              ("retry, healthy", retry, {"STUB_CUR": "old-archive|Cluster in healthy state"}, False, False),
              ("retry, not a recovery", retry, {"STUB_CUR": "|Cluster is unrecoverable"}, False, False),
              ("retry, app pod", retry, {"STUB_APPS": "iam   keycloak-0   1/1   Running"}, False, False),
              ("retry, no approved file", retry, {"YAML": ""}, False, False),
              ("retry, create dry-run fails", retry, {"STUB_DRYRUN_FAIL": "1"}, False, False),
              ("stale approved file, Step 2", stop, {}, False, False),
              ("stale approved file, Step 10", finish, {}, False, False)]
    found = []
    with tempfile.TemporaryDirectory() as tmp:
        for tool, text in (("kubectl", KUBECTL), ("sleep", "#!/bin/bash\n")):
            stub = Path(tmp, tool)
            stub.write_text(text)
            stub.chmod(0o755)
        for index, (name, run, change, deletes, creates) in enumerate(c for c in cases if only in c[0]):
            home = Path(tmp, f"case{index}")
            home.mkdir()
            approved = home / "narwhal-dr-approved"
            env = {"PATH": f"{tmp}:{os.environ['PATH']}", "HOME": str(home), "STUB_LOG": str(home / "log"),
                   "STUB_APPS": "", "STUB_DB": "", "STUB_API_FAIL": "", "STUB_DRYRUN_FAIL": "", "STUB_CUR": "",
                   "YAML": "kind: Cluster"}
            env.update({g: "yes" for g in GATES})
            env.update(change)
            setup = " ".join(f"{g}={env[g]}" for g in GATES)
            if run is delete:
                setup += '\nRESTORED=rows; printf %s "$YAML" > "$WORK/restore.yaml"'
            else:
                setup += '\nmkdir -p "$APPROVED"; printf %s "$YAML" > "$APPROVED/restore.yaml"'
            subprocess.run(["bash", "-c", f"{first}\n{setup}\n{run}"], env=env, capture_output=True,
                           timeout=30, check=False)
            calls = (home / "log").read_text() if (home / "log").exists() else ""
            if run is stop or run is finish:
                if approved.exists():
                    found.append(f"{DOC} {name}: the approved restore.yaml of an earlier recovery is still there")
                continue
            deleted = "delete cluster narwhal-db " in calls
            created = "create -f" in calls.replace("create --dry-run=server -f", "")
            if (deleted, created) != (deletes, creates):
                found.append(f"{DOC}, {name}: expected delete={deletes} create={creates}, "
                             f"got delete={deleted} create={created}")
            elif run is delete and deletes and not (approved / "restore.yaml").is_file():
                found.append(f"{DOC}, {name}: Step 6 did not save the approved restore.yaml")
    return found


def gate_mutants(doc: str) -> dict[str, tuple[str, str]]:
    retire = "[ -d ~/narwhal-dr-approved ] && mv"
    out = {}
    for name, old, new, reason, count in (
        ("gate test removed", '!= "yes yes yes yes"', '= "never"', "missing gate WAL_OK", 1),
        ("Argo CD controller not counted", "|argocd-application-controller)", ")", "app pod argocd", 1),
        ("app pods ignored", '[ -n "$APPS$PODS" ]', '[ -n "$PODS" ]', "app pod keycloak-0", 1),
        ("Ready pods ignored", '[ -n "$APPS$PODS" ]', '[ -n "$APPS" ]', ", Ready instance pod", 1),
        ("any pod blocks", "grep ' True$' <<<", "grep . <<<", "not Ready instance pod", 1),
        ("pod list error ignored", "! APPS=$(app_pods) ||", "! { APPS=$(app_pods) || true; } ||",
         ", pod list error", 1),
        ("instance list error ignored", "|| return 1\n  grep ' True$'", "|| true\n  grep ' True$'",
         "instance list error", 1),
        ("no dry-run before the delete", '! can_create "$WORK/restore.yaml"', "false", ", create dry-run fails", 1),
        ("empty restore.yaml accepted", '[ ! -s "$WORK/restore.yaml" ]', "false", ", empty restore.yaml", 1),
        ("retry any unhealthy phase", '"$CUR" == *unrecoverable*', '"$CUR" != *healthy*',
         "retry, Setting up primary", 1),
        ("retry without recovery source", '"$CUR" == "old-archive|"* && ', "", "retry, not a recovery", 1),
        ("retry ignores app pods", 'APPS=$(app_pods) && [ -z "$APPS" ] &&', "APPS=$(app_pods) &&",
         "retry, app pod", 1),
        ("approved file kept by Step 2 and 10", retire, "true || mv", "Step 2", 2),
    ):
        assert doc.count(old) == count, f"mutation anchor drifted: {name}"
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
    print("OK no repo definition of narwhal-db sets a barman serverName; Step 6 and the retry block delete only behind their gates")
    if "--mutation-verify" in argv:
        for name, mutated in mutants(files).items():
            if not problems(mutated):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
        for name, (mutated_doc, reason) in gate_mutants(doc).items():
            if not any(reason in p for p in gate_problems(mutated_doc, reason.lstrip(", "))):
                print(f"FAIL mutation '{name}' was not caught for the reason '{reason}'")
                return 1
            print(f"OK mutation caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
