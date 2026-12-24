#!/usr/bin/env python3
"""R506 (D-CNPG-ARCHIVE-NAME, #1130): narwhal-db recovery keeps its archive name and deletes only behind its gates.

Part 1: no repo definition of the narwhal-db Cluster sets a barman serverName.
Part 2: blocks of disaster-recovery.md scenario 3 run in bash against a stub kubectl (after the Step 1 block).
- Step 6 deletes nothing while a gate is not yes, an application pod exists, an instance pod is Ready, a pod list
  cannot be read, restore.yaml is empty or the server dry-run of the create fails. A not-Ready instance pod does not
  stop it: CNPG recreates the pods of a damaged database.
- The retry block acts only when the Cluster is absent or an unrecoverable recovery, no instance pod is Ready and
  Step 7 has not recorded VERIFIED; each refusal names its cause. The manual stuck-restore block has the same two
  guards (#1146).
- Step 7 records VERIFIED only when the data matches; Step 6 removes it with a new approval.
- Step 2 keeps the approved folder while the Cluster is absent or a recovery (an API error is neither); Step 10
  always retires it.

A recovered narwhal-db writes to its own serverName so it does not collide with the archive it was restored from
(docs/vagrant/disaster-recovery.md, scenario 3). 07-cnpg.sh and 14-gitops-bootstrap.sh apply these two definitions
over the live object; because neither names a serverName, the apply leaves the recovered one in place. A serverName
added here would move a recovered cluster back to another archive on the next run.

Limits (honest): no cluster and no live object; the stub answers only what these blocks ask (yq is real). Steps 3 to 5,
8, 9 and the abort block are not run; the cleanup command of cnpg-archive-cleanup.md is not run. Escape hatch: change the recovery procedure together with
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

from hang_timeout import HANG_TIMEOUT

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
  "get cluster narwhal-db"*"metadata.name}|"*) printf %s "$STUB_CLUSTER" ;;
  "get cluster narwhal-db"*"recovery.source}|"*) printf %s "$STUB_CUR" ;;
  "exec -n database"*) echo "$STUB_ROW" ;;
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
    manual = blocks(doc, "#### Step 6:", "STUCK=")
    verify = blocks(doc, "#### Step 7:", "restored.txt")
    if not all((first, stop, delete, retry, finish, manual, verify)):
        return [f"{DOC}: a Step 1, 2, 6 (delete, retry, manual), 7 or 10 block of scenario 3 was not found"]
    ready = "narwhal-db-1 True"
    pods = [("devtools", "argocd-application-controller-0"), ("devtools", "gitea-7d9"),
            ("devtools", "harbor-core-5f4"), ("iam", "keycloak-0")]
    stuck = {"STUB_CUR": "old-archive|Cluster is unrecoverable"}
    rows = "".join(f"{key:<10}row\n" for key in ("marker", "harbor", "gitea", "keycloak"))
    recovery, original = {"STUB_CLUSTER": "narwhal-db|old-archive"}, {"STUB_CLUSTER": "narwhal-db|"}
    # (name, block, environment changes, delete expected, create expected)
    cases = [("all gates yes", delete, {}, True, True),
             ("stale VERIFIED, Step 6 removes it", delete, {"VERIFIED": "1"}, True, True),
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
              ("retry, unrecoverable", retry, {**stuck, "STUB_DB": "narwhal-db-1 False"}, True, True),
              ("retry, Ready pod", retry, {**stuck, "STUB_DB": ready}, False, False),
              ("retry, verified", retry, {**stuck, "VERIFIED": "1"}, False, False),
              ("retry, instance list error", retry, {**stuck, "STUB_API_FAIL": "pods -n database"}, False, False),
              ("retry, app list error", retry, {"STUB_API_FAIL": "pods -A"}, False, False),
              ("retry, cluster query error", retry, {"STUB_API_FAIL": "cluster"}, False, False),
              ("retry, Setting up primary", retry, {"STUB_CUR": "old-archive|Setting up primary"}, False, False),
              ("retry, waiting for instances", retry,
               {"STUB_CUR": "old-archive|Waiting for the instances to become active"}, False, False),
              ("retry, healthy", retry, {"STUB_CUR": "old-archive|Cluster in healthy state"}, False, False),
              ("retry, not a recovery", retry, {"STUB_CUR": "|Cluster is unrecoverable"}, False, False),
              ("retry, app pod", retry, {"STUB_APPS": "iam   keycloak-0   1/1   Running"}, False, False),
              ("retry, no approved file", retry, {"YAML": ""}, False, False),
              ("retry, create dry-run fails", retry, {"STUB_DRYRUN_FAIL": "1"}, False, False),
              ("rerun of Step 2 after the delete, then retry", f"{stop}\n{retry}", {}, True, True),
              ("Step 2 on a recovery cluster, then retry", f"{stop}\n{retry}", {**recovery, **stuck}, True, True),
              ("finished procedure, Step 2 then retry", f"{stop}\n{retry}", original, False, False),
              ("Step 2, API error", stop, {"STUB_API_FAIL": "cluster"}, False, False),
              ("stale approved file, Step 10", finish, {}, False, False),
              ("manual, stuck restore", manual, stuck, True, False),
              ("manual, Ready pod", manual, {**stuck, "STUB_DB": ready}, False, False),
              ("manual, verified", manual, {**stuck, "VERIFIED": "1"}, False, False),
              ("Step 7, match", verify, {"STUB_ROW": "row"}, False, False),
              ("Step 7, mismatch", verify, {"STUB_ROW": "older"}, False, False)]
    # The cause each refusal of the retry block must print.
    causes = {"retry, Ready pod": "Ready인 DB 파드", "retry, verified": "확인 완료",
              "retry, instance list error": "조회 실패", "retry, app list error": "조회 실패",
              "retry, cluster query error": "조회 실패", "retry, Setting up primary": "복구 진행 중",
              "retry, waiting for instances": "복구 진행 중", "retry, healthy": "복구 진행 중",
              "retry, not a recovery": "복구본 아님", "retry, app pod": "앱 실행 중",
              "retry, no approved file": "승인 파일 없음", "retry, create dry-run fails": "webhook 거부"}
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
                   "STUB_CLUSTER": "", "STUB_ROW": "", "VERIFIED": "", "YAML": "kind: Cluster", "ROWS": rows}
            env.update({g: "yes" for g in GATES})
            env.update(change)
            setup = " ".join(f"{g}={env[g]}" for g in GATES)
            if run is delete:
                setup += '\nRESTORED=rows; printf %s "$YAML" > "$WORK/restore.yaml"; mkdir -p "$APPROVED"'
            else:
                setup += ('\nmkdir -p "$APPROVED"; printf %s "$YAML" > "$APPROVED/restore.yaml"'
                          '\nprintf %s "$ROWS" > "$APPROVED/restored.txt"')
            setup += '\n[ -z "$VERIFIED" ] || touch "$APPROVED/VERIFIED"'
            out = subprocess.run(["bash", "-c", f"{first}\n{setup}\n{run}"], env=env, capture_output=True,
                                 text=True, timeout=HANG_TIMEOUT, check=False).stdout
            calls = (home / "log").read_text() if (home / "log").exists() else ""
            if run is stop or run is finish:
                if approved.exists():
                    found.append(f"{DOC} {name}: the approved restore.yaml of an earlier recovery is still there")
                continue
            verified = (approved / "VERIFIED").exists()
            deleted = "delete cluster narwhal-db " in calls
            created = "create -f" in calls.replace("create --dry-run=server -f", "")
            if (deleted, created) != (deletes, creates):
                found.append(f"{DOC}, {name}: expected delete={deletes} create={creates}, "
                             f"got delete={deleted} create={created}")
            elif run is delete and deletes and not (approved / "restore.yaml").is_file():
                found.append(f"{DOC}, {name}: Step 6 did not save the approved restore.yaml")
            elif run is delete and deletes and verified:
                found.append(f"{DOC}, {name}: VERIFIED of an earlier recovery survived the new approval")
            elif run is verify and verified != (env["STUB_ROW"] == "row"):
                found.append(f"{DOC}, {name}: VERIFIED recorded={verified}")
            elif name in causes and causes[name] not in out:
                found.append(f"{DOC}, {name}: the refusal does not name its cause '{causes[name]}'")
    return found


def gate_mutants(doc: str) -> dict[str, tuple[str, str]]:
    out = {}
    for name, old, new, reason in (
        ("gate test removed", '!= "yes yes yes yes"', '= "never"', "missing gate WAL_OK"),
        ("Argo CD controller not counted", "|argocd-application-controller)", ")", "app pod argocd"),
        ("app pods ignored", '[ -n "$APPS$PODS" ]', '[ -n "$PODS" ]', "app pod keycloak-0"),
        ("Ready pods ignored", '[ -n "$APPS$PODS" ]', '[ -n "$APPS" ]', ", Ready instance pod"),
        ("any pod blocks", "grep ' True$' <<<", "grep . <<<", "not Ready instance pod"),
        ("pod list error ignored", "! APPS=$(app_pods) || !", "! { APPS=$(app_pods) || true; } || !",
         ", pod list error"),
        ("instance list error ignored", "|| return 1\n  grep ' True$'", "|| true\n  grep ' True$'",
         "instance list error"),
        ("no dry-run before the delete", '! can_create "$WORK/restore.yaml"', "false", ", create dry-run fails"),
        ("empty restore.yaml accepted", '[ ! -s "$WORK/restore.yaml" ]', "false", ", empty restore.yaml"),
        ("retry any unhealthy phase", '"$CUR" != *unrecoverable*', '"$CUR" == *healthy*',
         "retry, Setting up primary"),
        ("retry without recovery source", '"$CUR" != "old-archive|"* ]]', '"$CUR" == "never" ]]',
         "retry, not a recovery"),
        ("retry ignores app pods", 'elif [ -n "$APPS" ]; then', "elif false; then", "retry, app pod"),
        ("retry ignores a Ready pod", 'elif [ -n "$PODS" ]; then', "elif false; then", "retry, Ready pod"),
        ("retry ignores a failed Ready query", "elif ! PODS=$(ready_pods); then",
         "elif ! { PODS=$(ready_pods) || true; }; then", "retry, instance list error"),
        ("retry ignores VERIFIED", 'if [ -e "$APPROVED/VERIFIED" ]; then', "if false; then", "retry, verified"),
        ("Step 6 keeps a stale VERIFIED", 'rm -f "$APPROVED/VERIFIED" && ', "", "stale VERIFIED"),
        ("Step 7 records without a match", '[ "$NOW" = "$(cat "$APPROVED/restored.txt")" ]', "true",
         "Step 7, mismatch"),
        ("Step 7 records nothing", 'touch "$APPROVED/VERIFIED" &&', "true &&", "Step 7, match"),
        ("Step 2 always retires the approval", '[[ -z "$CUR" || "$CUR" == *\'|\'?* ]]', "false",
         "rerun of Step 2"),
        ("Step 2 retires a recovery's approval", ' || "$CUR" == *\'|\'?*', "", "Step 2 on a recovery"),
        ("Step 2 counts an API error as absent", "! { CUR=$(kubectl get cluster narwhal-db",
         "! { CUR=$(true || kubectl get cluster narwhal-db", "Step 2, API error"),
        ("Step 2 never retires", "if [ -d ~/narwhal-dr-approved ] &&", "if false &&", "finished procedure"),
        ("Step 10 keeps the approval", "[ -d ~/narwhal-dr-approved ] && mv", "true || mv", "Step 10"),
        ("manual block ignores a Ready pod", '|| [ -n "$PODS" ]; then', "; then", "manual, Ready pod"),
        ("manual block ignores VERIFIED", 'if [ -e "$APPROVED/VERIFIED" ] ||', "if false ||", "manual, verified"),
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
