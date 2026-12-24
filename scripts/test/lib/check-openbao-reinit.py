#!/usr/bin/env python3
"""R510 (#1148): the OpenBao re-initialization of disaster-recovery.md section 12 refuses what would destroy data.

The common block and the step, undo, restore and cleanup blocks run in bash against a stub kubectl, sudo and
sleep and a temporary NFS directory. Independent cases run in at most four threads.
"""
import base64
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
DOC = "docs/vagrant/disaster-recovery.md"
# The stub keeps one OpenBao in files: state, goodkey/goodtok (what it accepts) and the Secrets <name>.key/.tok.
KUBECTL = r"""#!/bin/bash
cd "$STUB_DIR" || exit 1
b64() { [ ! -f "$1" ] || base64 < "$1" | tr -d '\n'; }
set_bao() { echo "$1" > state; }
case "$*" in
  "get pvc"*) printf pv-bao ;;
  "get pv "*subDir*) printf %s "$STUB_SUB" ;;
  "get pv "*share*) printf %s "$STUB_SHARE" ;;
  "get secret "*)
    [ -z "$STUB_API_FAIL" ] || exit 1
    n=$3
    [ -f "$n.tok" ] || { [[ "$*" == *--ignore-not-found* ]]; exit; }
    case "$*" in
      *unseal_keys_b64*) b64 "$n.key" ;;
      *root_token*) b64 "$n.tok" ;;
      *"-o name") echo "secret/$n" ;;
      *) printf '{"type":"Opaque","data":{"unseal_keys_b64":"%s","root_token":"%s"}}' "$(b64 "$n.key")" "$(b64 "$n.tok")" ;;
    esac ;;
  "create secret generic"*)
    for a; do case "$a" in --from-file=unseal_keys_b64=*) k=${a##*=} ;; --from-file=root_token=*) t=${a##*=} ;; esac; done
    printf '{"metadata":{"name":"%s"},"data":{"unseal_keys_b64":"%s","root_token":"%s"}}' "$4" "$(b64 "$k")" "$(b64 "$t")" ;;
  "create -f -"|"replace -f -") python3 -c '
import base64, json, os, sys
d = json.load(sys.stdin)
for field, ext in (("unseal_keys_b64", "key"), ("root_token", "tok")):
    if os.environ["STUB_DROP"] != ext:
        open(d["metadata"]["name"] + "." + ext, "wb").write(base64.b64decode(d["data"][field]))
' ;;
  "exec openbao-0"*"bao status"*)
    echo x >> reads
    [ -z "$STUB_FAIL_STATUS" ] || [ "$(wc -l < reads)" -lt "$STUB_FAIL_STATUS" ] || exit 1
    [ -s state ] && printf '{"initialized": %s, "sealed": %s}' $(tr 'TF' 'tf' < state) ;;
  "exec openbao-0"*"operator init"*)
    echo init >> calls; printf newkey > goodkey; printf newtok > goodtok; set_bao "True True"
    echo '{"unseal_keys_b64":["newkey"],"root_token":"newtok"}' ;;
  "exec -i"*sys/unseal*)
    k=$(cat)
    [ -z "$STUB_UNSEAL_ERR" ] || { echo "$STUB_UNSEAL_ERR" >&2; exit 2; }
    [ "$k" = "$(cat goodkey)" ] || { echo "invalid key" >&2; exit 2; }
    [ -n "$STUB_THRESHOLD" ] || set_bao "True False" ;;
  "exec -i"*"snapshot restore"*)
    cat >/dev/null; echo restore >> calls
    [ -n "$STUB_RESTORE_FAIL" ] || { printf oldkey > goodkey; printf oldtok > goodtok; } ;;
  "exec -i"*"token lookup"*) t=$(cat); [ "$(cat state)" = "True False" ] && [ "$t" = "$(cat goodtok)" ] ;;
  "delete pod openbao-0"*) if [ -n "$STUB_JOB_FIRST" ]; then set_bao "True False"; else set_bao "True True"; fi ;;
  "get cronjob openbao-auto-unseal"*suspend*) cat au ;;
  "get cronjob openbao-snapshot"*suspend*) cat snap ;;
  "patch cronjob openbao-auto-unseal"*) [ -z "$STUB_PATCH_FAIL" ] || [[ "$*" == *true* ]] || exit 1
    if [[ "$*" == *true* ]]; then echo true > au; else echo false > au; fi ;;
  "patch cronjob openbao-snapshot"*) if [[ "$*" == *true* ]]; then echo true > snap; else echo false > snap; fi ;;
  "get statefulset argocd"*) cat argo ;;
  "get pod openbao-0"*) printf %s "$STUB_POD" ;;
  "get cronjob"*) echo cronjob.batch/openbao-snapshot ;;
  *"openbao -n storage --replicas=1") echo resume >> calls ;;
esac
"""
BLOCKS = {"common": ("공통 정의", 0), "gate": ("Step 1:", 0), "move": ("Step 3:", 0), "init": ("Step 4:", 0),
          "save": ("Step 5:", 0), "cleanup": ("Step 7:", 1), "undo": ("중단하고", 0), "restore": ("스냅샷", 0),
          "finish": ("스냅샷", 1), "six": ("Step 6:", 0), "seven": ("Step 7:", 0)}


def blocks(doc: str) -> dict[str, str]:
    section = doc.partition("\n### OpenBao 재초기화 (키·데이터 손실)\n")[2].partition("\n### Velero에서")[0]
    found = {}
    for name, (heading, index) in BLOCKS.items():
        body = section.partition(f"\n#### {heading}")[2].partition("\n#### ")[0]
        fenced = re.findall(r"^```bash\n(.*?)^```$", body, re.M | re.S)
        found[name] = fenced[index] if len(fenced) > index else ""
    return found


def run_case(code: dict[str, str], case: dict) -> str:
    """Return "" when the block did what the case expects, else what differs."""
    with tempfile.TemporaryDirectory() as tmp:
        top = Path(tmp)
        store = top / "nfs" / "storage"
        data, old = store / "data-openbao-0", store / "data-openbao-0.old-1"
        work = top / "narwhal-bao-reinit"
        phase = case.get("phase")
        moved = phase in ("save", "done", "restoring", "restored")
        store.mkdir(parents=True)
        if not case.get("nodata"):
            data.mkdir()
            (data / "vault.db").write_text("new" if moved else "old")
        if moved:
            old.mkdir()
            (old / "vault.db").write_text("old")
            (top / "openbao-init-old-1.key").write_text("oldkey")
            (top / "openbao-init-old-1.tok").write_text("oldtok")
        current = "new" if phase in ("done", "restoring", "restored") else "old"
        (top / "openbao-init.key").write_text(case.get("secret_key", f"{current}key"))
        (top / "openbao-init.tok").write_text(f"{current}tok")
        (top / "goodkey").write_text("newkey" if moved else "oldkey")
        (top / "goodtok").write_text(case.get("goodtok", "newtok" if moved else "oldtok"))
        (top / "state").write_text(case.get("state", "True False" if moved else "True True"))
        (top / "calls").touch()
        (top / "au").write_text(case.get("au", "false"))
        (top / "snap").write_text(case.get("snap", "false"))
        (top / "argo").write_text(case.get("argo", "1"))
        (top / "x.snap").write_text("snapshot")
        if phase or case.get("work"):
            work.mkdir()
        if phase:
            (work / "state").write_text(f"TS=1\nDIR={data}\nSNAPWAS={case.get('was', 'false')}\nPHASE={phase}\n")
            if moved or "init_json" in case:
                (work / "init.json").write_text(case.get("init_json", '{"unseal_keys_b64":["newkey"],"root_token":"newtok"}'))
            if current == "new":
                (work / "key").write_text("newkey")
                (work / "token").write_text("newtok")
        (top / "kubectl").write_text(KUBECTL)
        (top / "sudo").write_text('#!/bin/bash\n[ "$1" != install ] || { mkdir -p "${@: -1}"; exit; }\n"$@"\n')
        (top / "sleep").write_text("#!/bin/bash\n:\n")
        for stub in ("kubectl", "sudo", "sleep"):
            (top / stub).chmod(0o755)
        env = {"PATH": f"{tmp}:/usr/bin:/bin:{Path(sys.executable).parent}", "HOME": tmp, "STUB_DIR": tmp,
               "STUB_SHARE": str(top / "nfs"), "STUB_SUB": "storage/data-openbao-0", "STUB_API_FAIL": "",
               "STUB_POD": "", "STUB_FAIL_STATUS": "", "STUB_UNSEAL_ERR": "", "STUB_THRESHOLD": "",
               "STUB_DROP": "", "STUB_RESTORE_FAIL": "", "STUB_JOB_FIRST": "", "STUB_PATCH_FAIL": "",
               **case.get("env", {})}
        script = f'{code["common"]}\n{case.get("pre", "")}\n{code[case["block"]]}\necho "GATE=$BAO_GATE CORRUPT=$BAO_CORRUPT DISCARD=$BAO_DISCARD."'
        out = subprocess.run(["bash", "-c", script], cwd=tmp, env=env, capture_output=True, text=True,
                             timeout=HANG_TIMEOUT).stdout

        def read(path: Path) -> str:
            return path.read_text().strip() if path.exists() else "-"

        state = read(work / "state")
        got = {"gate": "GATE=yes" in out,
               "phase": state.split("PHASE=")[1] if "PHASE=" in state else "-",
               "secret": read(top / "openbao-init.key"),
               "data": read(data / "vault.db"),
               "old": old.exists(),
               "kept": (top / "openbao-init-old-1.key").exists(),
               "calls": read(top / "calls").split() if read(top / "calls") else [],
               "keys": (work / "init.json").exists(),
               "au": read(top / "au"),
               "snap": read(top / "snap"),
               "cleared": "CORRUPT= DISCARD=." in out,
               "resume_failed": "재개하지 못한" in out,
               "token_warned": "root 토큰이 동작하지" in out,
               "bad_snapshot": "잘못된 스냅샷" in out,
               "more_shares": "키 조각이 더 필요" in out}
        wrong = {key: got[key] for key, value in case["expect"].items() if got[key] != value}
        return f"{case['block']}, {case['name']}: got {wrong}: {out.strip()[-300:]}" if wrong else ""


def case(block: str, name: str, expect: dict, **setup) -> dict:
    return {"block": block, "name": name, "expect": expect, **setup}


NO, YES = {"gate": False}, {"gate": True}
WRONG = {"secret_key": "wrongkey"}
CASES = [
    case("gate", "open OpenBao", NO, state="True False"),
    case("gate", "only sealed, the stored key opens it", NO),
    case("gate", "unseal fails for another reason", NO, env={"STUB_UNSEAL_ERR": "connection refused"}),
    case("gate", "secret lookup error", NO, env={"STUB_API_FAIL": "1"}),
    case("gate", "status unreadable while data exists", NO, state=""),
    case("gate", "second status read fails", NO, env={"STUB_FAIL_STATUS": "2"}, **WRONG),
    case("gate", "key accepted but still sealed (threshold)", {"gate": False, "more_shares": True},
         env={"STUB_THRESHOLD": "1"},
         pre="BAO_CORRUPT=yes"),
    case("gate", "the stored key in the list form opens it", NO, secret_key='["oldkey"]'),
    case("gate", "previous work directory", NO, work=True, **WRONG),
    case("gate", "NFS directory not on this node", NO, state="False True", env={"STUB_SHARE": "/nonexistent"}),
    case("gate", "stored key is wrong", YES, **WRONG),
    case("gate", "stored key is malformed", YES,
         env={"STUB_UNSEAL_ERR": "'key' must be a valid hex or base64 string"}),
    case("gate", "empty key", YES, secret_key=""),
    case("gate", 'key [""]', YES, secret_key='[""]'),
    case("gate", "empty storage", YES, state="False True"),
    case("gate", "data directory gone", YES, state="", nodata=True),
    case("gate", "operator says the data is corrupt", {"gate": True, "cleared": True}, state="",
         pre="BAO_CORRUPT=yes"),
    case("gate", "override and an arbitrary unseal error", NO, env={"STUB_UNSEAL_ERR": "connection refused"},
         pre="BAO_CORRUPT=yes"),
    case("gate", "override and only the second read fails", NO, env={"STUB_FAIL_STATUS": "2"},
         pre="BAO_CORRUPT=yes", **WRONG),
    case("move", "stopped", {"data": "-", "old": True, "kept": True, "phase": "init"}, phase="stopped"),
    case("move", "data gone", {"old": True, "phase": "init"}, phase="stopped", nodata=True),
    case("move", "not stopped", {"data": "old", "old": False, "phase": "stopping"}, phase="stopping"),
    case("move", "pod still there", {"data": "old", "old": False}, phase="stopped",
         env={"STUB_POD": "pod/openbao-0"}),
    case("init", "empty storage", {"calls": ["resume", "init"], "phase": "save", "keys": True},
         phase="init", state="False True"),
    case("init", "init.json already there", {"calls": [], "phase": "init"},
         phase="init", state="False True", init_json="{}"),
    case("init", "empty init.json left by a lost shell", {"calls": ["resume", "init"], "phase": "save"},
         phase="init", state="False True", init_json=""),
    case("init", "not moved yet", {"calls": [], "phase": "stopped"}, phase="stopped", state="False True"),
    case("save", "after init, sealed", {"secret": "newkey", "phase": "done"}, phase="save", state="True True"),
    case("save", "during a restore", {"secret": "newkey", "calls": [], "phase": "restoring"},
         phase="restoring", secret_key="newkey"),
    case("save", "token of another OpenBao", {"secret": "oldkey", "phase": "save"}, phase="save", goodtok="other"),
    case("save", "key not stored", {"calls": [], "phase": "save"}, phase="save", env={"STUB_DROP": "key"}),
    case("save", "token not stored", {"calls": [], "phase": "save"}, phase="save", env={"STUB_DROP": "tok"}),
    case("undo", "after step 5, not confirmed", {"data": "new", "old": True, "secret": "newkey"}, phase="done"),
    case("undo", "after step 5, confirmed", {"data": "old", "old": False, "secret": "oldkey", "phase": "-"},
         phase="done", pre="BAO_DISCARD=yes"),
    case("undo", "after step 4", {"data": "old", "old": False, "secret": "oldkey", "phase": "-"}, phase="save"),
    case("restore", "before step 5", {"calls": [], "phase": "init"}, phase="init", state="True False"),
    case("restore", "already restored", {"calls": [], "phase": "restored"}, phase="restored"),
    case("restore", "after step 5", {"calls": ["restore"], "phase": "restoring"}, phase="done"),
    case("finish", "restore worked", {"secret": "oldkey", "phase": "restored"}, phase="restoring",
         pre="printf oldkey > goodkey; printf oldtok > goodtok"),
    case("finish", "restore did not happen", {"secret": "newkey", "phase": "done"}, phase="restoring"),
    case("finish", "restore worked, old root token revoked",
         {"secret": "oldkey", "phase": "restored", "token_warned": True, "au": "false"}, phase="restoring",
         pre="printf oldkey > goodkey; printf other > goodtok"),
    case("finish", "wrong snapshot", {"secret": "newkey", "phase": "restoring", "bad_snapshot": True, "au": "false"},
         phase="restoring", pre="printf otherkey > goodkey"),
    case("finish", "unseal Job first, restore did not happen", {"secret": "newkey", "phase": "done"},
         phase="restoring", env={"STUB_JOB_FIRST": "1"}),
    case("finish", "unseal Job first with the old Secret", {"secret": "oldkey", "phase": "restored"},
         phase="restoring", secret_key="oldkey", env={"STUB_JOB_FIRST": "1"}),
    case("finish", "no restore running", {"secret": "newkey", "phase": "done"}, phase="done",
         pre="printf oldkey > goodkey; printf oldtok > goodtok"),
    case("cleanup", "keys not saved yet", {"keys": True, "phase": "save"}, phase="save"),
    case("cleanup", "done", {"keys": False, "phase": "-"}, phase="done"),
    case("cleanup", "auto-unseal still suspended", {"keys": True}, phase="done", au="true"),
    case("cleanup", "snapshot CronJob not as it was", {"keys": True}, phase="done", snap="true"),
    case("cleanup", "snapshot CronJob was suspended before", {"keys": False}, phase="done", snap="true", was="true"),
    case("cleanup", "Argo CD controller not ready", {"keys": True}, phase="done", argo=""),
    case("six", "shell lost before the resume", {"au": "false"}, phase="done", au="true"),
    case("six", "resume fails", {"au": "true", "resume_failed": True}, phase="done", au="true",
         env={"STUB_PATCH_FAIL": "1"}),
    case("seven", "shell lost before the resume", {"au": "false", "snap": "false"}, phase="done", au="true",
         snap="true"),
    case("seven", "snapshot CronJob was suspended before", {"snap": "true"}, phase="done", snap="true", was="true"),
    case("seven", "refused phase leaves the CronJobs", {"au": "true", "snap": "true"}, phase="save", au="true",
         snap="true"),
    case("undo", "resumes both CronJobs", {"au": "false", "snap": "false", "cleared": True}, phase="done",
         au="true", snap="true", pre="BAO_DISCARD=yes"),
]
# (block, text in the runbook, replacement)
MUTATIONS = [
    ("gate", '"True False") echo', '"True False") BAO_GATE=yes; echo'),
    ("gate", "RC=$?; STATE=$(bao_state); }", "RC=$?; }"),
    ("gate", 'elif grep -qE \'invalid key|message authentication failed|valid hex or base64\' <<< "$ERR"',
     "elif true"),
    ("gate", 'elif ! B64=$(kubectl', 'elif false && B64=$(kubectl'),
    ("gate", '&& sudo test ! -e "$DIR/vault.db"; then', "; then"),
    ("gate", 'elif [ "$RC" = 0 ]; then', "elif false; then"),
    ("gate", "tr -d '[]\" ' | cut -d, -f1", "cat"),
    ("gate", 'if [ -e "$W" ]; then', "if false; then"),
    ("move", 'if [ "$PHASE" != stopped ] ||', "if false ||"),
    ("move", '|| [ -n "$POD" ]; then', "; then"),
    ("init", ' || [ -s "$W/init.json" ]; then', "; then"),
    ("init", '[ -s "$W/init.json" ]; then', '[ -e "$W/init.json" ]; then'),
    ("gate", '<<< "$ERR"; then', '<<< "$ERR" || [ "$BAO_CORRUPT" = yes ]; then'),
    ("gate", ' && [ -z "$FIRST" ]; then', "; then"),
    ("gate", "BAO_CORRUPT=\necho", "echo"),
    ("six", "&& resume_bao &&", "&&"),
    ("seven", "&& resume_bao; then", "; then"),
    ("seven", "  resume_snapshot\n", "  true\n"),
    ("six", '-p \'{"spec":{"suspend":false}}\' || rc=1', '-p \'{"spec":{"suspend":false}}\' || true'),
    ("cleanup", "-o jsonpath='{.spec.suspend}')\" = false ] &&", "-o jsonpath='{.spec.suspend}')\" != x ] &&"),
    ("cleanup", '= "$SNAPWAS" ] &&', '!= x ] &&'),
    ("cleanup", "'{.status.readyReplicas}')\" = 1 ]; then", "'{.status.readyReplicas}')\" != x ]; then"),
    ("undo", "resume_snapshot && mv", "mv"),
    ("undo", "BAO_DISCARD=\n", "\n"),
    ("finish", "then WHICH=neither; fi", "then WHICH=; fi"),
    ("finish", "then WHICH=new\n", "then WHICH=old\n"),
    ("finish", 'WHICH=old || WHICH=new', 'WHICH=old || WHICH=old'),
    ("finish", '[ -z "$OLDTOKEN" ] || echo', "true || echo"),
    ("init", 'if [ "$PHASE" != init ] ||', "if false ||"),
    ("save", 'if [ "$PHASE" != save ]; then', "if false; then"),
    ("save", ' && token_ok "$W/token" &&', " &&"),
    ("save", 'base64 -d | cmp -s - "$W/key" &&', "base64 -d >/dev/null &&"),
    ("save", 'base64 -d | cmp -s - "$W/token" &&', "base64 -d >/dev/null &&"),
    ("undo", '[ "$BAO_DISCARD" != yes ]; then', "false; then"),
    ("undo", 'sudo mv "$DIR.old-$TS" "$DIR"; }; } &&', "true; }; } &&"),
    ("undo", '{ [ -z "$OLD" ] || copy_secret "openbao-init-old-$TS" openbao-init; } &&', "true &&"),
    ("restore", 'if [ "$PHASE" = done ] && [ -s x.snap ]', "if [ -s x.snap ]"),
    ("restore", " && set_phase restoring; then", "; then"),
    ("finish", 'copy_secret "openbao-init-old-$TS" openbao-init && set_phase restored',
     "true && set_phase restored"),
    ("finish", 'if [ "$PHASE" != restoring ]; then', "if false; then"),
    ("cleanup", 'if { [ "$PHASE" = done ] || [ "$PHASE" = restored ]; } &&', "if true &&"),
]


def main() -> int:
    doc = (ROOT / DOC).read_text()
    code = blocks(doc)
    missing = [name for name, text in code.items() if not text]
    if missing:
        print(f"R510: {DOC}: OpenBao re-initialization blocks not found: {missing}", file=sys.stderr)
        return 1
    with ThreadPoolExecutor(max_workers=4) as pool:
        found = [line for line in pool.map(lambda c: run_case(code, c), CASES) if line]
        for line in found:
            print(f"R510: {line}", file=sys.stderr)
        if found:
            return 1
        if "--mutation-verify" not in sys.argv:
            return 0
        absent = [old for block, old, _ in MUTATIONS if old not in code[block] and old not in code["common"]]
        if absent:
            print(f"R510: mutation source not found: {absent}", file=sys.stderr)
            return 1

        def survives(mutation: tuple[str, str, str]) -> bool:
            block, old, new = mutation
            where = block if old in code[block] else "common"
            changed = {**code, where: code[where].replace(old, new, 1)}
            return not any(run_case(changed, c) for c in CASES if c["block"] == block)

        alive = [m for m, survived in zip(MUTATIONS, pool.map(survives, MUTATIONS)) if survived]
    for block, old, new in alive:
        print(f"R510: mutation not caught ({block}): {old!r} -> {new!r}", file=sys.stderr)
    return 1 if alive else 0


if __name__ == "__main__":
    sys.exit(main())
