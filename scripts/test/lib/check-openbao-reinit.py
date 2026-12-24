#!/usr/bin/env python3
"""R510 (#1148, #1154): scripts/ops/openbao-reinit.sh (DR runbook section 12) refuses what would destroy data.

Its subcommands run in bash against a stub kubectl, sudo and sleep and a temporary NFS directory. A kill is
`kill -9 0` from a stub, in the script's own process group. Independent cases run in at most four threads.
"""
import base64
import fcntl
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = "scripts/ops/openbao-reinit.sh"
DOC = "docs/vagrant/disaster-recovery.md"
# The stub keeps one OpenBao in files: state, goodkey/goodtok (what it accepts) and the Secrets <name>.key/.tok.
KUBECTL = r"""#!/bin/bash
cd "$STUB_DIR" || exit 1
printf 'kubectl %s\n' "$*" >> argv
echo "${KUBECONFIG:-}" >> kubeconfigs
if [ -n "$STUB_KILL" ] && [ ! -e killed ] && [[ "$*" == $STUB_KILL ]]; then
  touch killed
  [ "$STUB_KILL_WHEN" = after ] || kill -9 0
  STUB_KILL= "$0" "$@"; kill -9 0
fi
b64() { [ ! -f "$1" ] || base64 < "$1" | tr -d '\n'; }
set_bao() { echo "$1" > state; }
case "$*" in
  "get pvc"*) [ -z "$STUB_PVC_FAIL" ] || exit 1; printf pv-bao ;;
  "get secret -n storage -o name") for f in *.tok; do echo "secret/${f%.tok}"; done ;;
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
      *) if [ -n "$STUB_NODATA" ]; then echo '{"type":"Opaque"}'; else
           printf '{"type":"Opaque","data":{"unseal_keys_b64":"%s","root_token":"%s"}}' "$(b64 "$n.key")" "$(b64 "$n.tok")"; fi ;;
    esac ;;
  "create secret generic"*)
    for a; do case "$a" in --from-file=unseal_keys_b64=*) k=${a##*=} ;; --from-file=root_token=*) t=${a##*=} ;; esac; done
    printf '{"metadata":{"name":"%s"},"data":{"unseal_keys_b64":"%s","root_token":"%s"}}' "$4" "$(b64 "$k")" "$(b64 "$t")" ;;
  "create -f -"|"replace -f -") python3 -c '
import base64, json, os, sys
d = json.load(sys.stdin)
if d["metadata"].get("labels", {}).get("velero.io/exclude-from-backup") == "true":
    open(d["metadata"]["name"] + ".label", "w").close()
for field, ext in (("unseal_keys_b64", "key"), ("root_token", "tok")):
    if os.environ["STUB_DROP"] != ext and field in d["data"]:
        open(d["metadata"]["name"] + "." + ext, "wb").write(base64.b64decode(d["data"][field]))
' ;;
  "exec openbao-0"*"bao status"*)
    echo x >> reads
    [ -z "$STUB_FAIL_STATUS" ] || [ "$(wc -l < reads)" -lt "$STUB_FAIL_STATUS" ] || exit 1
    [ -s state ] && printf '{"initialized": %s, "sealed": %s}' $(tr 'TF' 'tf' < state) ;;
  "label secret "*velero.io/exclude-from-backup=true*) touch "$3.label" ;;
  "wait --for=delete pod/openbao-0"*) [ -z "$STUB_WAIT_FAIL" ] || exit 1 ;;
  "wait --for=condition=complete"*) [ -z "$STUB_JOB_FAIL" ] || exit 1 ;;
  "exec openbao-0"*"operator init"*)
    [ -z "$STUB_INIT_FAIL" ] || exit 1
    [ -z "$STUB_HUP" ] || kill -HUP 0
    [ -z "$STUB_INIT_SLOW" ] || { touch writing; /bin/sleep 1; }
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
  "create job bao-verify"*) set_bao "True False" ;;
  "get keycloak"*) printf https://keycloak.example.test ;;
  "get configmap kubeadm-config"*) echo 'controlPlaneEndpoint: "192.0.2.10:6443"' ;;
  *"openbao -n storage --replicas=1") echo resume >> calls ;;
esac
"""
SUDO = """#!/bin/bash
printf 'sudo %s\\n' "$*" >> "$STUB_DIR/argv"
hit=
[ -z "$STUB_KILL" ] || [ -e "$STUB_DIR/killed" ] || [[ "sudo $*" != $STUB_KILL ]] || hit=1
[ -z "$hit" ] || { touch "$STUB_DIR/killed"; [ "$STUB_KILL_WHEN" = after ] || kill -9 0; }
[ -z "$STUB_SUDO_FAIL" ] || [[ "$*" != $STUB_SUDO_FAIL ]] || exit 1
if [ -n "$STUB_SUDO_LATER" ] && [[ "$*" == $STUB_SUDO_LATER ]]; then   # works once, then fails
  [ ! -e "$STUB_DIR/sudo-once" ] || exit 1
  touch "$STUB_DIR/sudo-once"
fi
if [ "$1" = install ]; then mkdir -p "${@: -1}"; else "$@"; fi
rc=$?
[ -z "$hit" ] || kill -9 0
exit $rc
"""
FLOCK = f"""#!{sys.executable}
import fcntl, sys
try:
    fcntl.flock(int(sys.argv[-1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    sys.exit(1)
"""
GOODKEY, GOODTOK, OTHERKEY = "A" * 43 + "=", "s." + "a" * 24, "B" * 43 + "="
SECRETS = ("oldkey", "oldtok", "newkey", "newtok", "wrongkey")


class Box:
    """One temporary node: NFS directory, work directory, stub OpenBao and Secrets."""

    def __init__(self, tmp: str, script: str, setup: dict):
        self.top = top = Path(tmp)
        store = top / "nfs" / "storage"
        self.data, self.old = store / "data-openbao-0", store / "data-openbao-0.old-1"
        self.store, self.work = store, top / "narwhal-bao-reinit"
        phase = setup.get("phase")
        moved = phase in ("save", "done", "restoring", "restored")
        store.mkdir(parents=True)
        self.locked = setup.get("locked", False)
        if not setup.get("nodata"):
            self.data.mkdir()
            (self.data / "vault.db").write_text("new" if moved else "old")
        if moved and not setup.get("noold"):
            if not setup.get("noolddir"):
                self.old.mkdir()
            if self.old.exists():
                (self.old / "vault.db").write_text("old")
            (top / "openbao-init-old-1.key").write_text("oldkey")
            (top / "openbao-init-old-1.tok").write_text("oldtok")
        if setup.get("snapshots"):
            (store / "openbao-snapshots" / "raft").mkdir(parents=True)
            (store / "openbao-snapshots" / "raft" / "a.snap.cms").write_text("snapshot")
        self.state_new_dir = setup.get("state_new_dir", False)
        current = "new" if phase in ("done", "restoring", "restored") else "old"
        if not setup.get("nosecret"):
            (top / "openbao-init.key").write_text(setup.get("secret_key", f"{current}key"))
            (top / "openbao-init.tok").write_text(f"{current}tok")
        (top / "goodkey").write_text(setup.get("goodkey", "newkey" if moved else "oldkey"))
        (top / "goodtok").write_text(setup.get("goodtok", "newtok" if moved else "oldtok"))
        (top / "state").write_text(setup.get("state", "True False" if moved else "True True"))
        (top / "calls").touch()
        (top / "argv").touch()
        (top / "au").write_text(setup.get("au", "false"))
        (top / "snap").write_text(setup.get("snap", "false"))
        (top / "argo").write_text(setup.get("argo", "1"))
        (top / "x.snap").write_text("snapshot")
        if phase or setup.get("work"):
            self.work.mkdir()
        if phase:
            (self.work / "state").write_text(
                f"TS=1\nDIR={self.data}\nSNAPWAS={setup.get('was', 'false')}\nPHASE={phase}\n")
            if "state_text" in setup:
                (self.work / "state").write_text(setup["state_text"].replace("$DIR", str(self.data)).replace("$TOP", tmp))
            if moved or "init_json" in setup:
                (self.work / "init.json").write_text(
                    setup.get("init_json", '{"unseal_keys_b64":["newkey"],"root_token":"newtok"}'))
            if current == "new":
                (self.work / "key").write_text("newkey")
                (self.work / "token").write_text("newtok")
        if setup.get("state_unwritable"):   # like a full disk, but `rm -f` of it still works
            (self.work / "state.new").symlink_to(top / "no-such-dir" / "x")
        if self.state_new_dir:   # writing the new state file fails, like a full disk
            (self.work / "state.new").mkdir()
        if "record" in setup:
            age = {"fresh": 0, "old": 3600, "future": -3600}.get(setup["record"])
            (top / "narwhal-bao-reinit.gate").write_text("" if age is None else f"{int(time.time()) - age}\n")
        if "foreign_record" in setup:   # a link to a file of root, long unmodified
            (top / "narwhal-bao-reinit.gate").symlink_to("/bin/ls")
            if setup["foreign_record"] != "expired":   # root cannot be impersonated, so `stat` names the time
                at = int(time.time()) + {"fresh": 0, "future": 3600}[setup["foreign_record"]]
                (top / "stat").write_text(f'#!/bin/bash\ncase "$*" in *%Y*) echo {at} ;; *%m*) echo {at} ;; '
                                          '*) exec /usr/bin/stat "$@" ;; esac\n')
                (top / "stat").chmod(0o755)
                (top / "find").write_text('#!/bin/bash\n[[ "$*" != *-mmin* ]] || { echo "$2"; exit; }\n'
                                          'exec /usr/bin/find "$@"\n')   # -mmin also matches a time in the future
                (top / "find").chmod(0o755)
        if setup.get("link_snap"):   # x.snap is a link to the real plaintext file
            (top / "x.snap").unlink()
            (top / "real.snap").write_text("snapshot")
            (top / "x.snap").symlink_to(top / "real.snap")
        if setup.get("bigdata"):
            (self.data / "raft.db").write_bytes(b"x" * 400_000)
        self.cwd = self.work if setup.get("cwd") == "work" else top / setup.get("cwd", ".")
        if "cwd" in setup:
            self.cwd.mkdir(exist_ok=True)
            (self.cwd / "x.snap").write_text("snapshot")
        if "df" in setup:   # available KB of the work directory and of the NFS directory
            (top / "df").write_text('#!/bin/bash\necho Filesystem\ncase "${@: -1}" in */nfs/*) n=%d ;; *) n=%d ;; esac\n'
                                    'echo "fs 1 1 $n 1%% /"\n' % (setup["df"][1], setup["df"][0]))
            (top / "df").chmod(0o755)
        if setup.get("rm_kill"):   # the shell dies when the plaintext snapshot is about to be removed
            (top / "rm").write_text('#!/bin/bash\n[[ "$*" != *x.snap* ]] || [ -e "$STUB_DIR/rm-killed" ] || {{ '
                                    ': > "$STUB_DIR/rm-killed"; [ {0} != after ] || /bin/rm "$@"; kill -9 0; }}\n'
                                    'exec /bin/rm "$@"\n'.format(setup["rm_kill"]))
            (top / "rm").chmod(0o755)
        for name, values in setup.get("secrets", {}).items():
            (top / f"{name}.key").write_text(values[0])
            (top / f"{name}.tok").write_text(values[1])
        for name in setup.get("files", []):
            (self.work / name).write_text("x")
        (top / "kubeconfig").write_text("stub")
        if setup.get("nfs_gone"):
            (top / "nfs").rename(top / "nfs.away")
        if not shutil.which("flock"):   # macOS: the same flock(2) on the inherited descriptor
            (top / "flock").write_text(FLOCK)
            (top / "flock").chmod(0o755)
        cluster = top / "scripts" / "cluster"
        cluster.mkdir(parents=True)
        for name, short in (("11-3-keycloak-clients.sh", "11-3"), ("13-2-narwhal-portal-bindings.sh", "13-2")):
            (cluster / name).write_text(f'echo "{short} $DOMAIN $VIP_ADDRESS" >> "$STUB_DIR/ran"\n')
        (top / "openbao-reinit.sh").write_text(script)
        (top / "kubectl").write_text(KUBECTL)
        (top / "sudo").write_text(SUDO)
        (top / "sleep").write_text("#!/bin/bash\n:\n")
        for stub in ("kubectl", "sudo", "sleep"):
            (top / stub).chmod(0o755)
        self.env = {"PATH": f"{tmp}:/usr/bin:/bin:{Path(sys.executable).parent}", "HOME": tmp, "STUB_DIR": tmp,
                    "NARWHAL_SCRIPTS_DIR": str(top / "scripts"),
                    "NARWHAL_BAO_WORKDIR": str(self.work), "NARWHAL_KUBECONFIG": str(top / "kubeconfig"),
                    "STUB_PVC_FAIL": "", "STUB_WAIT_FAIL": "", "STUB_INIT_FAIL": "", "STUB_JOB_FAIL": "", "STUB_NODATA": "",
                    "STUB_HUP": "", "STUB_INIT_SLOW": "", "STUB_SUDO_FAIL": "", "STUB_SUDO_LATER": "",
                    "STUB_SHARE": str(top / "nfs"), "STUB_SUB": "storage/data-openbao-0", "STUB_API_FAIL": "",
                    "STUB_POD": "", "STUB_FAIL_STATUS": "", "STUB_UNSEAL_ERR": "", "STUB_THRESHOLD": "",
                    "STUB_DROP": "", "STUB_RESTORE_FAIL": "", "STUB_JOB_FIRST": "", "STUB_PATCH_FAIL": "",
                    "STUB_KILL": "", "STUB_KILL_WHEN": "before", **setup.get("env", {})}

    def run(self, args: str, env: dict | None = None, flags: tuple = (), typed: str | None = None,
            cwd: Path | None = None) -> tuple[int, str]:
        done = subprocess.run(["bash", *flags, str(self.top / "openbao-reinit.sh"), *args.split()], cwd=cwd or self.top,
                              env={**self.env, **(env or {})}, capture_output=True, text=True, input=typed or "",
                              timeout=HANG_TIMEOUT, start_new_session=True, umask=0o022)
        return done.returncode, done.stdout + done.stderr

    def read(self, path: Path) -> str:
        return path.read_text().strip() if path.exists() else "-"

    def phase(self) -> str:
        state = self.read(self.work / "state")
        return state.split("PHASE=")[1].split("\n")[0] if "PHASE=" in state else "-"

    def mode(self, path: Path) -> str:
        return oct(path.stat().st_mode & 0o777)[2:] if path.exists() else "-"

    def got(self, code: int, out: str) -> dict:
        top = self.top
        last = lambda name: self.read(top / name).split("\n")[-1]
        return {"code": code,
                "workmode": self.mode(self.work),
                "recordmode": self.mode(top / "narwhal-bao-reinit.gate"),
                "modes": {n: self.mode(self.work / n) for n in ("init.json", "key", "token")},
                "failed": self.read(self.store / "data-openbao-0.failed-1" / "vault.db"),
                "aborted": (top / "narwhal-bao-reinit.aborted-1" / "init.json").exists(),
                "labels": sorted(re.sub(r"-\d+$", "", p.stem) for p in top.glob("*.label")),
                "kubeconfig": last("kubeconfigs") == str(top / "kubeconfig"),
                "old_secret": [self.read(top / f"openbao-init-old-1.{e}") for e in ("key", "tok")],
                "prev_secrets": sorted(f"{p.stem}={p.read_text()}" for p in top.glob("openbao-init-old-1-prev*.key")),
                "leaked": any(v in out or v in self.read(top / "argv") for v in (GOODKEY, GOODTOK, OTHERKEY)),
                "unverified": "확인되지 않음" in out,
                "plain": (top / "x.snap").exists(),
                "real": (top / "real.snap").exists(),
                "snapfile": next((line[9:].rsplit("/", 1)[-1] for line in self.read(self.work / "state").split("\n")
                                  if line.startswith("SNAPFILE=")), "-"),
                "claims_removed": "평문 스냅샷을 지웠습니다" in out,
                "names_next": "다음:" in out,
                "restore_warned": "복원하면 NFS에" in out,
                "size_unread": "크기를 읽지 못했습니다" in out,
                "not_found": "그 경로에 없습니다" in out,
                "init_key": "newkey" in self.read(self.work / "init.json"),
                "pwned": (top / "pwned").exists(),
                "no_next": "다음(30분 안에)" not in out and "다음: stop" not in out,
                "traceback": "Traceback" in out,
                "not_recorded": "기록하지 못했습니다" in out,
                "new_token_way": "새 root 토큰" in out,
                "moved_nothing": "옮긴 것이 없" in out,
                "gate": (top / "narwhal-bao-reinit.gate").exists(),
                "phase": self.phase(),
                "secret": self.read(top / "openbao-init.key"),
                "data": self.read(self.data / "vault.db"),
                "old": self.old.exists(),
                "kept": (top / "openbao-init-old-1.key").exists(),
                "calls": self.read(top / "calls").split(),
                "keys": (self.work / "init.json").exists(),
                "claims_init": "초기화됐는데 키 출력이 없습니다" in out,
                "au": self.read(top / "au"),
                "snap": self.read(top / "snap"),
                "ran": self.read(top / "ran").split("\n"),
                "copies": sorted(p.name.rsplit("-", 1)[0] for p in self.store.glob("openbao-snapshots.old-*")),
                "resume_failed": "재개하지 못한" in out,
                "token_warned": "root 토큰이 동작하지" in out,
                "sso_way": "SSO로 cluster-admin 로그인한 토큰과 unseal 키로 generate-root" in out,
                "no_step6": "configure가 필요 없습니다" in out,
                "bad_snapshot": "잘못된 스냅샷" in out,
                "more_shares": "키 조각이 더 필요" in out,
                "pre_value": "재초기화 전 값이 있습니다" in out,
                "discarded_value": "버린 새 데이터의 것" in out,
                "size": "스냅샷 사본: " in out,
                "copied": [self.read(p / "raft" / "a.snap.cms") for p in self.store.glob("openbao-snapshots.old-*")]}

    def snapshot(self) -> dict:
        """Everything the script could change (not the stubs' own logs)."""
        return {str(p.relative_to(self.top)): p.read_bytes() if p.is_file() else None
                for p in sorted(self.top.rglob("*"))
                if p.name not in ("argv", "reads", "kubeconfigs") and p.relative_to(self.top).parts[0] != "Library"}  # macOS python cache


def run_case(script: str, case: dict) -> str:
    """Return "" when the subcommand did what the case expects, else what differs."""
    with tempfile.TemporaryDirectory() as tmp:
        box = Box(tmp, script, case)
        for args, env in case.get("before", []):
            box.run(args, env, typed=f"{GOODKEY}\n{GOODTOK}\n" if env.get("STUB_TYPED") else None)
        (box.top / "argv").write_text("")
        holder = os.open(box.top, os.O_RDONLY)
        try:
            if box.locked:
                fcntl.flock(holder, fcntl.LOCK_EX)
            code, out = box.run(case["args"], typed=case.get("typed"), cwd=box.cwd)
        finally:
            os.close(holder)
        got = box.got(code, out)
        wrong = {key: got[key] for key, value in case["expect"].items() if got[key] != value}
        for text in case.get("says", []):
            if text not in out:
                wrong[f"says {text!r}"] = False
        seen = iter(box.read(box.top / "argv").split("\n"))
        for step in case.get("order", []):
            if not any(step in line for line in seen):
                wrong[f"call {step!r} missing or out of order"] = False
                break
        return f"{case['args']}, {case['name']}: got {wrong}: {out.strip()[-300:]}" if wrong else ""


def case(args: str, name: str, expect: dict, **setup) -> dict:
    return {"args": args, "name": name, "expect": expect, **setup}


def killed(pattern: str, when: str = "before") -> dict:
    return {"STUB_KILL": pattern, "STUB_KILL_WHEN": when}


NO, YES = {"gate": False, "code": 1}, {"gate": True, "code": 0}
WRONG = {"secret_key": "wrongkey"}
CORRUPT = "gate --data-is-corrupt"
DISCARD = "undo --discard-new-data"
STOPPED = {"phase": "stopped", "code": 0, "au": "true", "snap": "true"}
STOP_CORRUPT = "stop --data-is-corrupt"
ARGO0, ARGOWAIT = "scale statefulset argocd-application-controller -n devtools --replicas=0", \
    "wait --for=delete pod/argocd-application-controller-0"
BAO0, BAOWAIT = "scale statefulset openbao -n storage --replicas=0", "wait --for=delete pod/openbao-0"
BACK = "sudo mv *.old-1 *"   # the data directory coming back in `undo`
DONE = "TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=done\n"
DAMAGED = ["올바른 PHASE가 없습니다", "openbao-init-old-1", "data-openbao-0.old-1"]
CASES = [
    case("gate", "open OpenBao", NO, state="True False"),
    case("gate", "only sealed, the stored key opens it", NO),
    case("gate", "unseal fails for another reason", NO, env={"STUB_UNSEAL_ERR": "connection refused"}),
    case("gate", "secret lookup error", NO, env={"STUB_API_FAIL": "1"}),
    case("gate", "status unreadable while data exists", NO, state=""),
    case("gate", "second status read fails", NO, env={"STUB_FAIL_STATUS": "2"}, **WRONG),
    case(CORRUPT, "key accepted but still sealed (threshold)", {**NO, "more_shares": True},
         env={"STUB_THRESHOLD": "1"}),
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
    case(CORRUPT, "operator says the data is corrupt", YES, state=""),
    case("gate", "the corrupt flag of an earlier gate is not kept", NO, state="", before=[(CORRUPT, {})]),
    case("gate", "the old override variable is ignored", NO, state="", env={"BAO_CORRUPT": "yes"}),
    case(CORRUPT, "override and an arbitrary unseal error", NO, env={"STUB_UNSEAL_ERR": "connection refused"}),
    case(CORRUPT, "override and only the second read fails", NO, env={"STUB_FAIL_STATUS": "2"}, **WRONG),
    case("gate", "a refused gate removes the earlier record", NO, state="True False", record="fresh"),

    case("set-aside --data-is-corrupt", "a gate flag on another command", {"code": 2, "phase": "stopped"},
         phase="stopped"),
    case("gate --discard-new-data", "an undo flag on another command", {"code": 2, "gate": False}, **WRONG),
    case("gate --yes", "an unknown argument", {"code": 2, "gate": False}, **WRONG),

    case("stop", "no gate", {"phase": "-", "code": 1, "au": "false"}, says=["다음: gate"], **WRONG),
    case("stop", "after the gate", {**STOPPED, "gate": False, "data": "old"}, record="fresh", **WRONG),
    case("stop", "OpenBao opens since the gate", {"phase": "-", "gate": False, "code": 1, "au": "false"},
         record="fresh", state="True False"),
    case(STOP_CORRUPT, "after gate --data-is-corrupt", STOPPED, state="", before=[(CORRUPT, {})]),
    case("stop", "already stopping", {"phase": "stopping", "code": 1}, record="fresh", phase="stopping",
         says=["다음: undo"]),

    case("stop", "the order: controller, CronJobs, OpenBao, each waited for", {"workmode": "700", "phase": "stopped"},
         record="fresh", order=[ARGO0, ARGOWAIT, "patch cronjob openbao-auto-unseal", "patch cronjob openbao-snapshot",
                                BAO0, BAOWAIT], **WRONG),
    # H1: the record expires and carries no override
    case("stop", "the gate record is an hour old", {"phase": "-", "gate": False, "code": 1, "au": "false"},
         record="old", **WRONG),
    case("status", "an old record names no stop", {"code": 0}, record="old", says=["다음: gate"]),
    case("status", "a fresh record names stop", {"code": 0}, record="fresh", says=["다음: stop"]),
    case("stop", "the override of gate is cleared after its use",
         {"phase": "-", "code": 1, "gate": False, "au": "false"}, state="", before=[(CORRUPT, {})]),
    case("stop", "no override is assumed", {"phase": "-", "code": 1, "au": "false"}, state="", record="fresh"),
    case(CORRUPT, "names the flag for stop", YES, state="", says=["stop --data-is-corrupt"]),
    case("stop", "empty gate record", {"code": 1, "gate": False, "phase": "-"}, record="", says=["만료"]),
    case("stop", "the gate inside stop names no next step", {"no_next": True, "phase": "stopped"}, record="fresh",
         state="False True"),
    case("gate", "the record is private", {"recordmode": "600"}, **WRONG),
    # H2: one work directory for every user
    case("status", "through sudo", {"code": 0}, env={"SUDO_USER": "someone"}),
    case("status", "another HOME sees the same procedure", {"code": 0}, phase="stopped",
         env={"HOME": "/nonexistent"}, says=["다음: set-aside"]),
    case("status", "the kubeconfig of the install scripts", {"code": 0, "kubeconfig": True}),
    case("status", "kubeconfig that cannot be read", {"code": 1}, env={"NARWHAL_KUBECONFIG": "/nonexistent"},
         says=["읽을 수 없습니다"]),
    *([] if os.geteuid() == 0 else [
        case("gate", "the work directory of another user", NO, env={"NARWHAL_BAO_WORKDIR": "/usr"},
             says=["root의 것"]),
        case("status", "a fresh gate record of another user", {"code": 1}, foreign_record="fresh", says=["의 것"]),
        case("status", "a gate record of another user from before the clock was set back", {"code": 0},
             foreign_record="future"),
        case("gate", "an expired gate record of another user", YES, foreign_record="expired", **WRONG)]),
    # M5: a work directory without a valid phase
    *[case(cmd, f"damaged state ({label})", {"code": 1, "moved_nothing": False, "pwned": False, "calls": []},
           phase="done", state_text=text, says=DAMAGED)
      for cmd in ("status", "gate", "undo")
      for label, text in (("empty", ""), ("garbage", "\0\0\0"))],
    case("status", "unknown phase", {"code": 1}, phase="done",
         state_text="TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=bogus\n", says=DAMAGED),
    case("status", "the state file is not run", {"code": 1, "pwned": False}, phase="done",
         state_text="TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=done\ntouch pwned\n", says=DAMAGED),
    case("undo", "state file gone, key files left", {"code": 1, "moved_nothing": False}, work=True,
         files=["init.json"], says=["올바른 PHASE가 없습니다"]),
    case("status", "a folder without a record", {"code": 0}, work=True, says=["rmdir"]),
    case("gate", "PVC lookup fails", NO, env={"STUB_PVC_FAIL": "1"}, says=["PVC data-openbao-0"], **WRONG),

    case("stop", "the OpenBao pod stays", {"phase": "stopping", "code": 1}, record="fresh",
         env={"STUB_WAIT_FAIL": "1"}, **WRONG),
    case("undo", "the OpenBao pod stays", {"code": 1, "data": "new", "old": True, "phase": "undoing"}, phase="save",
         env={"STUB_WAIT_FAIL": "1"}),
    case("undo", "the NFS directory is not there, nothing moved yet", {"code": 1, "phase": "stopped", "calls": []},
         phase="stopped", nfs_gone=True),

    case("gate", "a data path the state file cannot hold", NO, env={"STUB_SUB": "storage/data openbao 0"},
         says=["기록할 수 없는 문자"], **WRONG),

    # M-A: without .old-<TS> the only data is the new store
    case(DISCARD, "the old data is gone, the new store is there", {"code": 1, "data": "new", "secret": "oldkey",
                                                                 "phase": "save", "calls": []},
         phase="save", noolddir=True),
    case(DISCARD, "the old data is gone after save", {"code": 1, "data": "new", "secret": "newkey", "phase": "done",
                                                      "calls": []}, phase="done", noolddir=True),
    case("undo", "sudo test of the old data fails", {"code": 1, "data": "new", "phase": "save", "calls": []},
         phase="save", env={"STUB_SUDO_FAIL": "test *.old-1"}),
    case("undo", "sudo test of the old data fails on a repeated undo", {"code": 1, "phase": "undoing", "calls": []},
         phase="save", before=[("undo", {**killed("wait --for=delete pod/openbao-0*"), "STUB_SUDO_FAIL": ""})],
         env={"STUB_SUDO_FAIL": "test *.old-1"}),
    case("undo", "sudo test of the old data fails after the check", {"code": 0, "data": "old", "old": False},
         phase="save", env={"STUB_SUDO_LATER": "test -d *.old-1"}),
    # M-B: openbao-init-old-<TS> is never replaced by a typo, and never without a copy
    case("old-key", "empty input", {"code": 1, "old_secret": ["oldkey", "oldtok"], "prev_secrets": []},
         phase="done", typed="\n\n"),
    case("old-key", "an empty root token", {"code": 0, "old_secret": [GOODKEY, ""]}, phase="done",
         typed=f"{GOODKEY}\n\n", says=["root 토큰 없이 저장"]),
    case("old-key", "a truncated key", {"code": 1, "old_secret": ["oldkey", "oldtok"]}, phase="done",
         typed=f"{GOODKEY[:20]}\n{GOODTOK}\n"),
    case("old-key", "a key in place of the token", {"code": 1, "old_secret": ["oldkey", "oldtok"]}, phase="done",
         typed=f"{GOODKEY}\n{GOODKEY}\n"),
    case("old-key", "the existing Secret is set aside first",
         {"code": 0, "old_secret": [GOODKEY, GOODTOK], "prev_secrets": ["openbao-init-old-1-prev1=oldkey"],
          "labels": ["openbao-init-old", "openbao-init-old-1-prev1"], "leaked": False, "unverified": True},
         phase="done", typed=f"{GOODKEY}\n{GOODTOK}\n"),
    case("old-key", "an earlier copy is kept too",
         {"code": 0, "prev_secrets": ["openbao-init-old-1-prev1=first", "openbao-init-old-1-prev2=oldkey"]},
         phase="done", secrets={"openbao-init-old-1-prev1": ["first", "first"]},
         typed=f"{GOODKEY}\n{GOODTOK}\n"),
    case("old-key", "the copy fails", {"code": 1, "old_secret": ["oldkey", "oldtok"]}, phase="done",
         env={"STUB_DROP": "key"}, typed=f"{GOODKEY}\n{GOODTOK}\n"),
    case("old-key", "the lookup fails", {"code": 1, "old_secret": ["oldkey", "oldtok"]}, phase="done",
         env={"STUB_API_FAIL": "1"}, typed=f"{GOODKEY}\n{GOODTOK}\n"),
    case("old-key", "no Secret yet", {"code": 0, "old_secret": [GOODKEY, GOODTOK], "prev_secrets": []},
         phase="done", noold=True, typed=f"{GOODKEY}\n{GOODTOK}\n"),
    case("old-key", "before set-aside, which would replace it", {"code": 1}, phase="stopped",
         typed=f"{GOODKEY}\n{GOODTOK}\n"),
    case("old-key", "verified by a sealed OpenBao after a restore", {"code": 0, "unverified": False},
         phase="restoring", state="True True", goodkey=GOODKEY, goodtok=GOODTOK,
         typed=f"{GOODKEY}\n{GOODTOK}\n", says=["이 unseal 키로 열렸습니다", "root 토큰도 동작"]),
    case("old-key", "a key that OpenBao does not take", {"code": 0, "unverified": True}, phase="restoring",
         state="True True", goodkey=GOODKEY, goodtok=GOODTOK, typed=f"{OTHERKEY}\n{GOODTOK}\n"),
    # LOW
    case("status", "a repeated key in the state file", {"code": 1}, phase="done",
         state_text="TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=init\nPHASE=done\n", says=DAMAGED),
    case("status", "a TS that is no number", {"code": 1}, phase="done",
         state_text="TS=x\nDIR=$DIR\nSNAPWAS=false\nPHASE=done\n", says=["올바른 PHASE가 없습니다"]),
    case("status", "undoing without UNDOFROM", {"code": 1}, phase="done",
         state_text="TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=undoing\n", says=["올바른 PHASE가 없습니다"]),
    case("status", "an unknown UNDOFROM", {"code": 1}, phase="done",
         state_text="TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=undoing\nUNDOFROM=x\n", says=["올바른 PHASE가 없습니다"]),
    case("finish-restore", "killed before the old Secret is written", {"phase": "restoring", "secret": "newkey"},
         phase="restoring", goodkey="oldkey", goodtok="oldtok", env=killed("replace -f -")),
    case("stop", "a gate record from the future", {"code": 1, "phase": "-", "gate": False, "au": "false"},
         record="future", **WRONG),
    case("undo", "removes the gate record", {"gate": False, "code": 0}, record="fresh"),
    case("init", "says that Ctrl-C has no effect", {"phase": "save"}, phase="init", state="False True",
         says=["Ctrl-C는 효과가 없습니다"]),
    case("init", "names the holder of the lock", {"code": 1}, phase="init", state="False True", locked=True,
         says=["sudo fuser -v"]),

    # trial of 3275972e
    case("status", "names the plaintext snapshot left by a killed finish-restore", {"plain": True}, phase="done",
         rm_kill="before", before=[("restore", {}), ("finish-restore", {})], says=["평문 스냅샷이 남아"]),
    case("verify", "names the plaintext snapshot left by a killed finish-restore", {"plain": True, "code": 0},
         phase="done", rm_kill="before", before=[("restore", {}), ("finish-restore", {})], says=["평문 스냅샷이 남아"]),
    case("cleanup", "removes the plaintext snapshot left by a killed finish-restore",
         {"plain": False, "code": 0, "phase": "-"}, phase="done", rm_kill="before",
         before=[("restore", {}), ("finish-restore", {}), ("verify", {})]),
    case("cleanup", "removes the snapshot of a restore that was killed before it started",
         {"plain": False, "code": 0}, phase="done", before=[("restore", killed("cp x.snap *"))]),
    case("cleanup", "leaves a file it was never given", {"plain": True, "code": 0}, phase="done"),
    case(DISCARD, "after old-key names where the earlier value is", {"code": 0, "pre_value": False}, phase="done",
         before=[("old-key", {"STUB_TYPED": "1"})], says=["old-key로 입력한 값", "openbao-init-old-1-prev1"]),
    case(DISCARD, "after a second old-key still names the first copy", {"code": 0, "pre_value": False},
         phase="done", before=[("old-key", {"STUB_TYPED": "1"}), ("old-key", {"STUB_TYPED": "1"})],
         says=["openbao-init-old-1-prev1 에"]),
    case("status", "save with no key output after init ran", {"code": 0}, phase="save", init_json="",
         state="True True", says=["다음: undo"]),
    case("status", "save with no key output, init never ran", {"code": 0}, phase="save", init_json="",
         state="False True", says=["다음: save"]),
    case("status", "save with no key output, state unreadable", {"code": 0}, phase="save", init_json="", state="",
         says=["openbao-0을 확인"]),
    case("save", "an unreadable pod is not an initialized one", {"code": 1, "claims_init": False}, phase="save",
         init_json="", state="", says=["알 수 없습니다"]),
    case("gate", "accepted key, still sealed: the pod may have restarted", {**NO, "more_shares": True},
         env={"STUB_THRESHOLD": "1"}, says=["gate를 다시"]),
    case("stop", "no space for the work directory", {"code": 1, "phase": "-", "au": "false", "calls": []},
         record="fresh", df=(10, 10**8), says=["공간이 부족"], **WRONG),
    case("stop", "no space for the snapshot copy", {"code": 1, "phase": "-", "au": "false"}, record="fresh",
         df=(10**8, 51200), snapshots=True, says=["공간이 부족"], **WRONG),
    case("stop", "enough space", {"code": 0, "phase": "stopped"}, record="fresh", df=(10**8, 10**8),
         snapshots=True, **WRONG),
    case("finish-restore", "a key that was typed may be the wrong part", {"code": 1, "bad_snapshot": True},
         phase="restoring", goodkey="otherkey", says=["old-key로 손으로 넣었다면"]),
    case("old-key", "the list form of init.json", {"code": 1}, phase="done",
         typed=f'["{GOODKEY}"]\n{GOODTOK}\n', says=["괄호와 따옴표를 빼고"]),

    case("cleanup", "a state file naming another file to remove", {"code": 1, "phase": "done"}, phase="done",
         state_text="TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=done\nSNAPFILE=/etc/hosts\n",
         says=["올바른 PHASE가 없습니다"]),
    case("status", "an unknown KEPT", {"code": 1}, phase="done",
         state_text="TS=1\nDIR=$DIR\nSNAPWAS=false\nPHASE=done\nKEPT=$(id)\n", says=["올바른 PHASE가 없습니다"]),

    # fourth review of #1171 (b3847859)
    case("restore", "a second restore elsewhere would forget the first x.snap", {"code": 1, "calls": [], "plain": True},
         phase="done", cwd="other", state_text=DONE + "SNAPFILE=$TOP/x.snap\n", says=["다른 곳에 남아"]),
    case("restore", "again in the same directory", {"code": 0, "phase": "restoring", "snapfile": "x.snap"},
         phase="done", state_text=DONE + "SNAPFILE=$TOP/x.snap\n"),
    case("restore", "elsewhere after the first file is gone", {"code": 0, "phase": "restoring"}, phase="done",
         cwd="other", state_text=DONE + "SNAPFILE=$TOP/nfs/x.snap\n"),
    case("restore", "x.snap is a symlink", {"code": 1, "calls": [], "real": True, "phase": "done"}, phase="done",
         link_snap=True, says=["symlink"]),
    case("cleanup", "the recorded file became a symlink",
         {"code": 1, "real": True, "claims_removed": False, "keys": True, "phase": "done"}, phase="done",
         link_snap=True, state_text=DONE + "SNAPFILE=$TOP/x.snap\n", says=["symlink"]),
    case("finish-restore", "the recorded file became a symlink",
         {"code": 1, "real": True, "phase": "restored", "snapfile": "x.snap", "au": "false"}, phase="restoring",
         goodkey="oldkey", goodtok="oldtok", link_snap=True,
         state_text=DONE.replace("=done", "=restoring") + "SNAPFILE=$TOP/x.snap\n", says=["symlink"]),
    case("finish-restore", "forgets the path of the file it removed",
         {"code": 0, "plain": False, "snapfile": "-", "not_found": False},
         phase="done", before=[("restore", {})]),
    case("verify", "forgets the path of a file that is gone", {"code": 0, "snapfile": "-"}, phase="done",
         state_text=DONE + "SNAPFILE=$TOP/nfs/x.snap\n"),
    case("verify", "after a kill between the removal and the record", {"code": 0, "snapfile": "-", "plain": False},
         phase="done", rm_kill="after", before=[("restore", {}), ("finish-restore", {})]),
    case("cleanup", "after a kill between the removal and the record", {"code": 0, "phase": "-", "plain": False},
         phase="done", rm_kill="after", before=[("restore", {}), ("finish-restore", {}), ("verify", {})]),
    # fifth review of #1171: only the margin and the snapshot copy refuse; the store's size warns
    case("stop", "no room for a restored store is a warning", {"code": 0, "phase": "stopped", "restore_warned": True},
         record="fresh", df=(10**8, 51300), bigdata=True, **WRONG),
    case("stop", "a data directory that du cannot read is a warning", {"code": 0, "phase": "stopped",
                                                                      "size_unread": True},
         record="fresh", env={"STUB_SUDO_FAIL": "du -sk *data-openbao-0"}, **WRONG),
    case("stop", "enough space, no warning", {"code": 0, "restore_warned": False, "size_unread": False},
         record="fresh", df=(10**8, 10**8), bigdata=True, **WRONG),
    case("stop", "du of the snapshots fails", {"code": 1, "phase": "-", "au": "false"}, record="fresh",
         snapshots=True, env={"STUB_SUDO_FAIL": "du -sk *openbao-snapshots"}, **WRONG),
    case("stop", "df fails", {"code": 1, "phase": "-", "au": "false"}, record="fresh",
         env={"STUB_SUDO_FAIL": "df -Pk *"}, says=["남은 공간을 확인하지 못했습니다"], **WRONG),
    case("stop", "the refusal lists the sum", {"code": 1, "phase": "-"}, record="fresh", df=(10**8, 100),
         snapshots=True, says=["여유분 51200", "스냅샷 사본"], **WRONG),
    # a record of a file that is not there
    case("verify", "says which path it forgets", {"code": 0, "snapfile": "-", "not_found": True}, phase="done",
         state_text=DONE + "SNAPFILE=$TOP/nfs/x.snap\n", says=["nfs/x.snap"]),
    *[case(name, "a stale record that cannot be dropped only warns", {"code": 0, "snapfile": "x.snap", **expect},
           phase="done", state_unwritable=True, state_text=DONE + "SNAPFILE=$TOP/nfs/x.snap\n",
           says=["기록을 지우지 못했습니다"])
      for name, expect in (("verify", {}), ("configure", {"ran": ["11-3 example.test 192.0.2.10",
                                                                  "13-2 example.test 192.0.2.10"]}))],
    case("cleanup", "a stale record that cannot be dropped only warns", {"code": 0, "phase": "-"}, phase="done",
         state_unwritable=True, state_text=DONE + "SNAPFILE=$TOP/nfs/x.snap\n", says=["기록을 지우지 못했습니다"]),
    case("finish-restore", "never removes a file it did not record",
         {"code": 0, "phase": "restored", "plain": True, "not_found": True}, phase="restoring", goodkey="oldkey",
         goodtok="oldtok", state_text=DONE.replace("=done", "=restoring") + "SNAPFILE=$TOP/nfs/x.snap\n",
         says=["nfs/x.snap"]),
    case("old-key", "input that ends after the key", {"code": 1, "old_secret": ["oldkey", "oldtok"],
                                                     "prev_secrets": []}, phase="done", typed=f"{GOODKEY}\n",
         says=["입력이 키 뒤에서 끝났습니다"]),
    case("old-key", "a token without a final newline", {"code": 0, "old_secret": [GOODKEY, GOODTOK]}, phase="done",
         typed=f"{GOODKEY}\n{GOODTOK}"),
    case("restore", "inside the work directory", {"code": 1, "calls": [], "phase": "done"}, phase="done", cwd="work",
         says=["작업 폴더 안에서는"]),
    case("status", "while another command runs", {"code": 0, "names_next": False}, phase="save", init_json="",
         state="True True", locked=True, says=["다른 명령이 실행 중"]),

    case("set-aside", "stopped", {"data": "-", "old": True, "kept": True, "phase": "init"}, phase="stopped"),
    case("set-aside", "the copy is excluded from Velero", {"labels": ["openbao-init-old"], "phase": "init"},
         phase="stopped"),
    case("set-aside", "a Secret without data", {"traceback": False, "phase": "init", "code": 0}, phase="stopped",
         env={"STUB_NODATA": "1"}),
    case("set-aside", "data gone", {"old": True, "phase": "init"}, phase="stopped", nodata=True),
    case("set-aside", "not stopped", {"data": "old", "old": False, "phase": "stopping", "code": 1},
         phase="stopping"),
    case("set-aside", "pod still there", {"data": "old", "old": False, "code": 1}, phase="stopped",
         env={"STUB_POD": "pod/openbao-0"}),
    case("set-aside", "one snapshot copy, size printed",
         {"copies": ["openbao-snapshots.old"], "size": True, "phase": "init"}, phase="stopped", snapshots=True),
    case("set-aside", "re-run after a kill during the snapshot copy",
         {"copies": ["openbao-snapshots.old"], "copied": ["snapshot"], "phase": "init", "data": "-", "old": True}, phase="stopped",
         snapshots=True, before=[("set-aside", killed("sudo cp -a *"))]),
    case("set-aside", "re-run after a kill right after the copy",
         {"copies": ["openbao-snapshots.old"], "phase": "init"}, phase="stopped", snapshots=True,
         before=[("set-aside", killed("sudo mv *openbao-snapshots*", "after"))]),
    case("set-aside", "re-run after a kill right after the data move", {"phase": "init", "data": "-", "old": True},
         phase="stopped", before=[("set-aside", killed("sudo mv *data-openbao-0 *", "after"))]),

    case("init", "empty storage", {"calls": ["resume", "init"], "phase": "save", "keys": True},
         phase="init", state="False True"),
    case("init", "init.json already there", {"calls": [], "phase": "init", "code": 1},
         phase="init", state="False True", init_json="{}"),
    case("init", "empty init.json left by a lost shell", {"calls": ["resume", "init"], "phase": "save"},
         phase="init", state="False True", init_json=""),
    case("init", "not moved yet", {"calls": [], "phase": "stopped", "code": 1}, phase="stopped",
         state="False True"),

    case("init", "the store is not empty", {"calls": ["resume"], "phase": "init", "code": 1}, phase="init",
         state="True True"),
    case("init", "bao operator init fails", {"phase": "save", "keys": False, "code": 1}, phase="init",
         state="False True", env={"STUB_INIT_FAIL": "1"}, says=["init이 실패"]),
    case("init", "the key file is private", {"modes": {"init.json": "600", "key": "-", "token": "-"}},
         phase="init", state="False True"),
    case("init", "the session drops while bao writes the keys", {"init_key": True, "phase": "save"}, phase="init",
         state="False True", env={"STUB_HUP": "1"}),
    case("init", "another command is running", {"code": 1, "calls": [], "phase": "init"}, phase="init",
         state="False True", locked=True, says=["실행 중"]),
    case("save", "leaves the empty init.json of a running init", {"keys": True, "code": 1}, phase="init",
         init_json=""),
    case("init", "the phase cannot be recorded", {"calls": ["resume"], "phase": "init", "code": 1,
                                                  "not_recorded": True},
         phase="init", state="False True", state_new_dir=True),

    case("save", "keys private, Secret excluded from Velero",
         {"modes": {"init.json": "644", "key": "600", "token": "600"}, "labels": ["openbao-init"]},
         phase="save", state="True True"),
    case("save", "after init, sealed", {"secret": "newkey", "phase": "done", "code": 0}, phase="save",
         state="True True"),
    case("save", "during a restore", {"secret": "newkey", "calls": [], "phase": "restoring", "code": 1},
         phase="restoring", secret_key="newkey"),
    case("save", "token of another OpenBao", {"secret": "oldkey", "phase": "save", "code": 1}, phase="save",
         goodtok="other"),
    case("save", "key not stored", {"calls": [], "phase": "save", "code": 1}, phase="save",
         env={"STUB_DROP": "key"}),
    case("save", "token not stored", {"calls": [], "phase": "save", "code": 1}, phase="save",
         env={"STUB_DROP": "tok"}),
    case("save", "killed before init ran", {"phase": "init", "code": 1}, phase="init", state="False True",
         before=[("init", killed("exec openbao-0*operator init*"))], says=["init을 다시 실행"]),
    case("init", "again after init never ran", {"phase": "save", "keys": True}, phase="init", state="False True",
         before=[("init", killed("exec openbao-0*operator init*")), ("save", {})]),
    case("save", "killed right after init", {"secret": "newkey", "phase": "done", "code": 0}, phase="init",
         state="False True", before=[("init", killed("exec openbao-0*operator init*", "after"))]),

    case("undo", "after step 5, not confirmed",
         {"data": "new", "old": True, "secret": "newkey", "code": 1}, phase="done"),
    case("undo", "the old override variable is ignored", {"data": "new", "secret": "newkey", "code": 1},
         phase="done", env={"BAO_DISCARD": "yes"}),
    case(DISCARD, "after step 5, confirmed",
         {"data": "old", "old": False, "secret": "oldkey", "phase": "-", "code": 0, "pre_value": True,
          "discarded_value": False, "failed": "new", "aborted": True}, phase="done",
         order=[ARGO0, ARGOWAIT, BAO0, BAOWAIT, "sudo mv", "--replicas=1"]),
    # M1
    case(DISCARD, "the NFS directory is not there", {"code": 1, "phase": "done", "secret": "newkey", "calls": []},
         phase="done", nfs_gone=True),
    case("undo", "sudo test fails", {"code": 1, "phase": "save", "data": "new"}, phase="save",
         env={"STUB_SUDO_FAIL": "test *"}),
    case("undo", "neither data directory is there", {"code": 1, "phase": "save", "calls": []}, phase="save",
         nodata=True, noold=True),
    # M2: only undo after an interrupted undo
    case("status", "after a killed undo", {"code": 0, "phase": "undoing"}, phase="save",
         before=[("undo", killed(BACK, "after"))], says=["다음: undo"]),
    case("save", "refused after a killed undo", {"code": 1, "phase": "undoing", "secret": "oldkey"}, phase="save",
         before=[("undo", killed(BACK, "after"))]),
    case("configure", "refused after a killed undo", {"code": 1, "phase": "undoing", "ran": ["-"]}, phase="done",
         before=[(DISCARD, killed(BACK))], says=["다음: undo --discard-new-data"]),
    case("undo", "the discard flag of a killed undo is cleared", {"code": 1, "phase": "undoing"}, phase="done",
         before=[(DISCARD, killed(BACK))]),
    case(DISCARD, "finishes a killed undo", {"code": 0, "phase": "-", "data": "old"}, phase="done",
         before=[(DISCARD, killed(BACK))]),
    case("undo", "finishes a killed undo of a stop", {"code": 0, "phase": "-"}, phase="stopping",
         before=[("undo", killed("wait --for=delete pod/openbao-0*"))], says=["openbao-init은 바꾸지 않았습니다"]),
    case("undo", "after step 4", {"data": "old", "old": False, "secret": "oldkey", "phase": "-"}, phase="save"),
    case(DISCARD, "resumes both CronJobs", {"au": "false", "snap": "false"}, phase="done", au="true", snap="true"),
    case(DISCARD, "there was no openbao-init before",
         {"pre_value": False, "discarded_value": True, "phase": "-"}, phase="stopped", nosecret=True,
         state="False True", before=[("set-aside", {}), ("init", {}), ("save", {})]),
    case("undo", "while stopping, without a copy", {"pre_value": False, "discarded_value": False, "phase": "-"},
         phase="stopping", says=["openbao-init은 바꾸지 않았습니다"]),
    case("undo", "nothing moved", {"phase": "-", "au": "false", "code": 0}, au="true"),
    case("undo", "re-run after a kill right after the data came back",
         {"data": "old", "old": False, "secret": "oldkey", "phase": "-", "code": 0}, phase="save",
         before=[("undo", killed("sudo mv *.old-1 *", "after"))]),
    case("undo", "re-run after a kill between the two moves",
         {"data": "old", "old": False, "phase": "-", "code": 0}, phase="save",
         before=[("undo", killed("sudo mv *.old-1 *"))]),
    case("undo", "after a kill during stop", {"data": "old", "phase": "-", "au": "false", "code": 0},
         record="fresh", before=[("stop", killed("scale statefulset openbao *replicas=0"))], **WRONG),

    case("restore", "before step 5", {"calls": [], "phase": "init", "code": 1}, phase="init", state="True False"),
    case("restore", "already restored", {"calls": [], "phase": "restored", "code": 1}, phase="restored"),
    case("restore", "after step 5", {"calls": ["restore"], "phase": "restoring", "code": 0}, phase="done"),
    case("restore", "the old Secret is gone", {"calls": [], "phase": "done", "code": 1}, phase="done", noold=True),
    case("finish-restore", "auto-unseal is suspended first", {"phase": "done"}, phase="restoring",
         order=['{"spec":{"suspend":true}}', "delete pod openbao-0", '{"spec":{"suspend":false}}']),
    case("finish-restore", "the phase cannot be recorded", {"au": "false", "code": 1, "not_recorded": True,
                                                            "phase": "restoring"},
         phase="restoring", state_new_dir=True),
    case("finish-restore", "not restored and the phase cannot be recorded",
         {"au": "false", "code": 1, "not_recorded": True}, phase="restoring", state_new_dir=True, au="true"),
    case("finish-restore", "after a kill during restore", {"phase": "done", "secret": "newkey"}, phase="done",
         before=[("restore", killed("exec -i*snapshot restore*"))]),

    case("finish-restore", "restore worked",
         {"secret": "oldkey", "phase": "restored", "code": 0, "no_step6": True, "token_warned": False, "plain": False},
         phase="restoring", goodkey="oldkey", goodtok="oldtok",
         state_text=DONE.replace("=done", "=restoring") + "SNAPFILE=$TOP/x.snap\n"),
    case("finish-restore", "restore did not happen", {"secret": "newkey", "phase": "done", "code": 1},
         phase="restoring"),
    case("finish-restore", "restore worked, old root token revoked",
         {"secret": "oldkey", "phase": "restored", "token_warned": True, "sso_way": True, "au": "false"},
         phase="restoring", goodkey="oldkey", goodtok="other"),
    case("finish-restore", "wrong snapshot",
         {"secret": "newkey", "phase": "restoring", "bad_snapshot": True, "au": "false", "code": 1},
         phase="restoring", goodkey="otherkey"),
    case("finish-restore", "unseal Job first, restore did not happen", {"secret": "newkey", "phase": "done"},
         phase="restoring", env={"STUB_JOB_FIRST": "1"}),
    case("finish-restore", "unseal Job first with the old Secret", {"secret": "oldkey", "phase": "restored"},
         phase="restoring", secret_key="oldkey", env={"STUB_JOB_FIRST": "1"}),
    case("finish-restore", "no restore running", {"secret": "newkey", "phase": "done", "code": 1}, phase="done",
         goodkey="oldkey", goodtok="oldtok"),
    case("finish-restore", "re-run after a kill after the pod delete",
         {"secret": "oldkey", "phase": "restored", "au": "false"}, phase="restoring", goodkey="oldkey",
         goodtok="oldtok", before=[("finish-restore", killed("delete pod openbao-0*", "after"))]),
    case("finish-restore", "re-run after a kill before the phase is recorded",
         {"secret": "oldkey", "phase": "restored"}, phase="restoring", goodkey="oldkey", goodtok="oldtok",
         before=[("finish-restore", killed("replace -f -", "after"))]),

    case("cleanup", "keys not saved yet", {"keys": True, "phase": "save", "code": 1}, phase="save"),
    case("cleanup", "done", {"keys": False, "phase": "-", "code": 0}, phase="done"),
    case("cleanup", "a file of the operator", {"keys": True, "phase": "done", "code": 1}, phase="done",
         files=["notes.txt"]),
    case("cleanup", "auto-unseal still suspended", {"keys": True, "code": 1}, phase="done", au="true"),
    case("cleanup", "snapshot CronJob not as it was", {"keys": True, "code": 1}, phase="done", snap="true"),
    case("cleanup", "snapshot CronJob was suspended before", {"keys": False}, phase="done", snap="true",
         was="true"),
    case("cleanup", "Argo CD controller not ready", {"keys": True, "code": 1}, phase="done", argo=""),

    case("configure", "shell lost before the resume",
         {"au": "false", "code": 0, "ran": ["11-3 example.test 192.0.2.10", "13-2 example.test 192.0.2.10"]},
         phase="done", au="true"),
    case("configure", "resume fails", {"au": "true", "resume_failed": True, "code": 1, "ran": ["-"]},
         phase="done", au="true", env={"STUB_PATCH_FAIL": "1"}),
    case("configure", "before save", {"code": 1, "ran": ["-"]}, phase="save"),
    case("configure", "after a kill of save before the resume", {"au": "false", "code": 0}, phase="save", au="true",
         before=[("save", killed("scale statefulset openbao *replicas=1"))]),
    case("verify", "shell lost before the resume", {"au": "false", "snap": "false", "code": 0}, phase="done",
         au="true", snap="true"),
    case("verify", "snapshot CronJob was suspended before", {"snap": "true"}, phase="done", snap="true",
         was="true"),
    case("verify", "refused phase leaves the CronJobs", {"au": "true", "snap": "true", "code": 1}, phase="save",
         au="true", snap="true"),
    # M4
    case("verify", "revoked root token after a restore", {"code": 0, "new_token_way": True}, phase="restored",
         secret_key="oldkey", goodkey="oldkey", goodtok="other", says=["폐기된 토큰"]),
    case("verify", "the root token fails before a restore", {"code": 1}, phase="done", goodtok="other"),
    case("verify", "a Job fails", {"code": 1}, phase="done", env={"STUB_JOB_FAIL": "1"}),
    case("status", "names the phase and the next step", {"phase": "stopped", "code": 0}, phase="stopped",
         says=["PHASE=stopped", "다음: set-aside"]),
]
# (subcommand whose cases must catch it, text in the script (exactly once), replacement)
MUTATIONS = [
    ("gate", '"True False") echo', '"True False") return 0; echo'),
    ("gate", "      state=$(bao_state)\n    fi", "    fi"),
    ("gate", 'elif grep -qE "$BAD_KEY|valid hex or base64" <<< "$err"; then', "elif true; then"),
    ("gate", "elif ! b64=$(kubectl", "elif false && b64=$(kubectl"),
    ("gate", '&& sudo test ! -e "$DIR/vault.db"; then', "; then"),
    ("gate", 'elif [ "$rc" = 0 ]; then', "elif false; then"),
    ("gate", "tr -d '[]\" ' | cut -d, -f1", "cat"),
    ("gate", 'if [ -e "$W" ]; then', "if false; then"),
    ("set-aside", "need_phase stopped\n", "true\n"),
    ("set-aside", '|| [ -n "$pod" ]; then', "; then"),
    ("init", '[ "$PHASE" != init ] || [ ! -s "$W/init.json" ] || refuse', "true || refuse"),
    ("init", '[ "$PHASE" != init ] || [ ! -s "$W/init.json" ]', '[ "$PHASE" != init ] || [ ! -e "$W/init.json" ]'),
    ("gate", '<<< "$err"; then', '<<< "$err" || [ "$corrupt" = yes ]; then'),
    ("gate", ' && [ -z "$first" ]; then', "; then"),
    ("gate", "DRY=no CORRUPT=no", "DRY=no CORRUPT=${BAO_CORRUPT:-no}"),
    ("configure", 'if resume_bao && [ "$sso"', 'if [ "$sso"'),
    ("verify", 'resume_bao || refuse', "true || refuse"),
    ("verify", "  resume_snapshot || rc=1\n", "  true\n"),
    ("configure", "-p '{\"spec\":{\"suspend\":false}}' || rc=1", "-p '{\"spec\":{\"suspend\":false}}' || true"),
    ("cleanup", "-o jsonpath='{.spec.suspend}')\" = false ] &&", "-o jsonpath='{.spec.suspend}')\" != x ] &&"),
    ("cleanup", '= "$SNAPWAS" ] &&', '!= x ] &&'),
    ("cleanup", "'{.status.readyReplicas}')\" = 1 ]; then", "'{.status.readyReplicas}')\" != x ]; then"),
    ("undo", 'resume_bao && resume_snapshot && mv', "resume_bao && mv"),
    ("undo", "DISCARD=no VIA_CORRUPT=no", "DISCARD=${BAO_DISCARD:-no} VIA_CORRUPT=no"),
    ("finish-restore", "then which=neither; fi", "then which=; fi"),
    ("finish-restore", "then which=new\n", "then which=old\n"),
    ("finish-restore", "which=old || which=new", "which=old || which=old"),
    ("finish-restore", '[ "$token" = ok ] || echo', "true || echo"),
    ("init", "  need_phase init\n", "  true\n"),
    ("save", "  need_phase save\n", "  true\n"),
    ("save", ' && token_ok "$W/token" &&', " &&"),
    ("save", 'base64 -d | cmp -s - "$W/key" &&', "base64 -d >/dev/null &&"),
    ("save", 'base64 -d | cmp -s - "$W/token" &&', "base64 -d >/dev/null &&"),
    ("undo", '[ "$DISCARD" = yes ] || refuse', "true || refuse"),
    ("undo", 'sudo mv "$DIR.old-$TS" "$DIR"; }; } &&', "true; }; } &&"),
    ("undo", '{ [ -z "$old" ] || copy_secret "openbao-init-old-$TS" openbao-init; } &&', "true &&"),
    ("restore", "  need_phase 'done'\n  [ -s x.snap ]", "  [ -s x.snap ]"),
    ("restore", " && set_phase restoring; then", "; then"),
    ("finish-restore", 'if copy_secret "openbao-init-old-$TS" openbao-init && set_phase restored',
     "if set_phase restored"),
    ("finish-restore", "need_phase restoring\n", "true\n"),
    ("cleanup", "  local extra\n  need_phase 'done' restored\n", "  local extra\n"),
    # new with the script
    ("stop", '[ -f "$GATE_RECORD" ] || refuse "gate 통과 기록이 없습니다."\n  if ! record_valid; then', "if false; then"),
    ("set-aside", '[ "$CORRUPT" = no ] || [ "$cmd" = gate ] ||', "true ||"),
    ("gate", '[ "$DISCARD" = no ] || [ "$cmd" = undo ] ||', "true ||"),
    ("gate", '[ "$DRY" = yes ] || rm -f "$GATE_RECORD"\n  [ -z "$PHASE" ] || refuse "이미', '[ -z "$PHASE" ] || refuse "이미'),
    ("set-aside", 'sudo mkdir -p "$copy.partial" && sudo cp -a "$snap/." "$copy.partial/" && sudo mv "$copy.partial" "$copy"',
     'sudo mkdir -p "$copy" && sudo cp -a "$snap/." "$copy/"'),
    ("set-aside", "  copy=$snap.old-$TS\n", "  copy=$snap.old-$TS$RANDOM\n"),
    # after the trial of 3275972e
    ("status", 'save) if [ -s "$W/init.json" ]; then echo "save"', 'save) if true; then echo "save"'),
    ("status", '"True "*) echo "undo (', '"True "*) echo "save ('),
    ("status", '*) echo "openbao-0을 확인한', '*) echo "save'),
    ("save", 'elif [[ "$(bao_state)" == "True "* ]]; then', "elif true; then"),
    ("gate", "잠시 뒤 gate를 다시 실행합니다.", ""),
    ("stop", "  check_space\n", ""),
    ("stop", '[ "$work" -ge "$MIN_FREE_KB" ] &&', "true &&"),
    ("stop", '[ "$nfs" -ge "$need" ] ||', "true ||"),
    ("stop", "need=$((MIN_FREE_KB + copy))", "need=$MIN_FREE_KB"),
    ("stop", '|| die "$snap 의 크기를 확인하지 못했습니다.', '|| true "$snap 의 크기를 확인하지 못했습니다.'),
    ("stop", '여유분 ${MIN_FREE_KB} + 스냅샷 사본 ${copy}', ''),
    ("stop", '[ "$nfs" -ge $((need + store)) ] ||', "true ||"),
    ("stop", '    echo "주의: $DIR 의 크기를', '    die "주의: $DIR 의 크기를'),
    ("stop", '      echo "주의: 스냅샷을 복원하면', '      die "주의: 스냅샷을 복원하면'),
    # after the fourth review
    ("restore", '[ ! -L x.snap ] || refuse', 'true || refuse'),
    ("restore", 'case "$(pwd -P)/" in "$(cd "$W" && pwd -P)"/*) refuse', 'case x in y) refuse'),
    ("restore", '|| [ "$SNAPFILE" -ef x.snap ]; } ||', '|| true; } ||'),
    ("restore", '|| [ "$SNAPFILE" -ef x.snap ]; } ||', '|| false; } ||'),
    ("cleanup", '  if [ -L "$SNAPFILE" ]; then\n', "  if false; then\n"),
    ("cleanup", "    remove_snapshot || exit 1\n", "    remove_snapshot || true\n"),
    ("finish-restore", '    drop_snapshot_record\n  else', "  else"),
    ("finish-restore", '          rc=0\n', '          rc=0\n          rm -f x.snap\n'),
    ("verify", '"$cmd" = status ] || forget_gone_snapshot\n', '"$cmd" = status ] || true\n'),
    ("verify", 'echo "기록한 평문 스냅샷이 그 경로에 없습니다:', 'true "기록한 평문 스냅샷이 그 경로에 없습니다:'),
    ("verify", 'set_phase "$PHASE" >/dev/null || echo', 'set_phase "$PHASE" >/dev/null || exit 1; true'),
    ("cleanup", 'set_phase "$PHASE" >/dev/null || echo', 'set_phase "$PHASE" >/dev/null || exit 1; true'),
    ("old-key", '[ "$read_line" = yes ] ||', "true ||"),
    ("status", '"$(dirname "$W")" && ! flock -n 9; then', '"$(dirname "$W")" && false; then'),
    ("cleanup", 'rm -f "$SNAPFILE" || { echo', 'true || { echo'),
    ("cleanup", "SNAPFILE=$PWD/x.snap && set_phase 'done' &&", "SNAPFILE=$PWD/x.snap &&"),
    ("status", 'snapshot_note "restore에 필요 없으면', 'true "restore에 필요 없으면'),
    ("verify", '  snapshot_note "cleanup이 지웁니다"', "  true"),
    ("finish-restore", '        [ "$PHASE" != restored ] || remove_snapshot || rc=1\n', ""),
    ("undo", 'if [ -n "$KEPT" ] && [ -n "$old" ]; then', "if false; then"),
    ("undo", 'if [ -z "$KEPT" ]; then   # only', "if true; then   # only"),
    ("finish-restore", "원본 키를 old-key로 손으로 넣었다면", ""),
    ("old-key", '  if [ -z "$token" ]; then\n    # an empty', '  if false; then\n    # an empty'),
    ("old-key", '[[ "$key" != \\[* ]] || echo', "true || echo"),
    ("status", '|| return 0\n  age=$(($(date +%s) - at))\n  [ "$age" -ge 0 ] && ', "|| return 0\n  age=$(($(date +%s) - at))\n  "),
    ("cleanup", '[[ "$SNAPFILE" == */x.snap ]]; }', "true; }"),
    ("status", '[[ "$KEPT" =~ ^openbao-init-old-[0-9]+-prev[0-9]+$ ]] || bad=yes', "true"),
    # expiry and override of the gate record
    ("stop", '|| return 1\n  age=$(($(date +%s) - at))\n  [ "$age" -ge 0 ] && [ "$age" -lt "$GATE_TTL" ]', "|| return 1\n  true"),
    ("status", '|| return 1\n  age=$(($(date +%s) - at))\n  [ "$age" -ge 0 ] && [ "$age" -lt "$GATE_TTL" ]', "|| return 1\n  true"),
    ("stop", '  gate_check "$CORRUPT" || { rm -f "$GATE_RECORD"; exit 1; }', '  gate_check yes || { rm -f "$GATE_RECORD"; exit 1; }'),
    ("stop", 'gate_check "$CORRUPT" || { rm -f "$GATE_RECORD"; exit 1; }', 'gate_check "$CORRUPT" || exit 1'),
    ("gate", "( umask 077; date +%s", "( date +%s"),
    # user, kubeconfig, lock
    ("gate", '[ ! -e "$path" ] || [ -O "$path" ] ||', "true ||"),
    ("status", "export KUBECONFIG=$NODE_KUBECONFIG", "true"),
    ("status", '[ -r "$NODE_KUBECONFIG" ] ||', "true ||"),
    ("init", 'flock -n 9 || die', "true || die"),
    # state file
    ("status", "  read_state || {", "  read_state || true || {"),
    ("status", 'known_phase "$PHASE" || bad=yes', "true"),
    ("undo", '    [ -z "$(find "$W" -mindepth 1 ! -name state.new)" ] && return 0', "    return 0"),
    ("status", "while IFS= read -r line", '. "$W/state"; while IFS= read -r line'),
    ("finish-restore", '      mv "$W/state.new" "$W/state"; } 2>/dev/null; then', '      mv "$W/state.new" "$W/state" || true; } 2>/dev/null; then'),
    ("finish-restore", "      new) if set_phase 'done'; then", "      new) set_phase 'done'; if true; then"),
    # order of calls, waits, what is kept
    ("stop", '    kubectl scale statefulset argocd-application-controller -n devtools --replicas=0 &&\n    kubectl wait --for=delete pod/argocd-application-controller-0 -n devtools --timeout=120s &&\n    kubectl patch cronjob openbao-auto-unseal', "    kubectl patch cronjob openbao-auto-unseal"),
    ("stop", "    kubectl scale statefulset openbao -n storage --replicas=0 &&\n    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s && set_phase stopped", "    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s && set_phase stopped"),
    ("stop", "--timeout=180s && set_phase stopped", "--timeout=180s; set_phase stopped"),
    ("stop", 'mkdir -m 700 "$W"', 'mkdir "$W"'),
    ("undo", "    kubectl scale statefulset openbao -n storage --replicas=0 &&\n    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s &&\n    { [ ", "    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s &&\n    { [ "),
    ("undo", "    kubectl wait --for=delete pod/openbao-0 -n storage --timeout=180s &&\n    { [ ", "    { [ "),
    ("undo", 'sudo mv "$DIR" "$DIR.failed-$TS"', 'sudo rm -rf "$DIR"'),
    ("undo", 'resume_bao && resume_snapshot && mv "$W" "$W.aborted-$TS"', 'resume_bao && resume_snapshot && rm -rf "$W"'),
    ("undo", 'sudo test -d "${DIR%/*}" || refuse', "true || refuse"),
    ("undo", '[ "$old_there" = yes ] || { [ "$PHASE" = undoing ]', '[ "$old_there" = yes ] || { true'),
    ("undo", '        refuse "옛 데이터 $DIR.old-$TS 가 없습니다.', '        true "옛 데이터 $DIR.old-$TS 가 없습니다.'),
    ("undo", 'elif sudo test ! -e "$DIR.old-$TS"; then old_there=no', 'elif true; then old_there=no'),
    ("undo", '{ [ "$old_there" = no ] ||', '{ ! sudo test -d "$DIR.old-$TS" ||'),
    ("undo", '[ "$DRY" = yes ] || rm -f "$GATE_RECORD"\n  if [ -z "$PHASE" ]', 'if [ -z "$PHASE" ]'),
    # old-key
    ("old-key", "need_phase init save 'done' restoring", "true"),
    ("old-key", '[[ "$key" =~ $KEY_FORM ]] ||', "true ||"),
    ("old-key", '[[ "$token" =~ $TOKEN_FORM ]] ||', "true ||"),
    ("old-key", 'die "$name 을 조회하지 못했습니다.', 'true "$name 을 조회하지 못했습니다.'),
    ("old-key", '  if [ -n "$have" ]; then\n    while :; do', '  if false; then\n    while :; do'),
    ("old-key", '      [ -n "$have" ] || break\n', "      break\n"),
    ("old-key", '    copy_secret "$name" "$aside" && [ "$(secret_data "$name")" = "$(secret_data "$aside")" ] ||\n      die', '    copy_secret "$name" "$aside" || true ||\n      die'),
    ("old-key", '    echo "확인되지 않음: 지금 OpenBao로는', '    echo "지금 OpenBao로는'),
    ("old-key", 'if [ "$PHASE" = restoring ] && [ "$(bao_state)" = "True True" ]; then', "if false; then"),
    ("old-key", '    if [ "$(bao_state)" = "True False" ]; then\n      echo "확인:', '    if true; then\n      echo "확인:'),
    # state file, gate record
    ("status", '    [[ "$seen" != *" $key "* ]] || bad=yes\n', ""),
    ("status", '[[ "$TS" =~ ^[0-9]+$ ]] && ', ""),
    ("status", '[ "$PHASE" != undoing ] || known_phase "$UNDOFROM" || bad=yes', "true"),
    ("finish-restore", 'if copy_secret "openbao-init-old-$TS" openbao-init && set_phase restored;', 'if set_phase restored && copy_secret "openbao-init-old-$TS" openbao-init;'),
    ("stop", '|| return 1\n  age=$(($(date +%s) - at))\n  [ "$age" -ge 0 ] && ', "|| return 1\n  age=$(($(date +%s) - at))\n  "),
    ("status", 'for path in "$W" "$GATE_RECORD"; do', 'for path in "$W"; do'),
    ("gate", '{ [ "$path" = "$GATE_RECORD" ] && ! recently_written "$path"; } ||', "false ||"),
    ("init", '  echo "init을 실행합니다.', '  true "init을 실행합니다.'),
    ("init", "  잡고 있는 프로세스: sudo fuser -v", "  "),
    ("configure", "  set_phase undoing || exit 1", "  true"),
    ("undo", '  [ "$from" != undoing ] || from=$UNDOFROM\n  case', "  case"),
    # secrets
    ("init", "trap '' HUP INT TERM; umask 077;", "umask 077;"),
    ("init", "trap '' HUP INT TERM; umask 077;", "trap '' HUP INT TERM;"),
    ("save", "( umask 077; python3", "( python3"),
    ("save", '    kubectl label secret openbao-init -n storage velero.io/exclude-from-backup=true --overwrite &&\n', ""),
    ("set-aside", '"labels":{"velero.io/exclude-from-backup":"true"}},"data":s.get', '"labels":{}},"data":s.get'),
    ("old-key", '"labels":{"velero.io/exclude-from-backup":"true"}},"data":{"unseal', '"labels":{}},"data":{"unseal'),
    ("set-aside", '"data":s.get("data",{})}', '"data":s["data"]}'),
    # checks before and after
    ("init", ' && [ "$(bao_state)" = "False True" ]; }; then', "; }; then"),
    ("init", 'if [ "$rc" != 0 ] || [ ! -s "$W/init.json" ]; then', "if false; then"),
    ("restore", '    kubectl get secret "openbao-init-old-$TS" -n storage -o name >/dev/null &&\n', ""),
    ("finish-restore", """  if kubectl patch cronjob openbao-auto-unseal -n storage -p '{"spec":{"suspend":true}}' &&\n""", "  if true &&\n"),
    ("verify", 'echo "root 토큰 확인 실패"; rc=1', 'echo "root 토큰 확인 실패"'),
    ("verify", 'elif [ "$PHASE" = restored ]; then', "elif false; then"),
    ("verify", 'kubectl wait --for=condition=complete "job/$job" -n storage --timeout="$3" || rc=1', 'kubectl wait --for=condition=complete "job/$job" -n storage --timeout="$3" || true'),
    ("cleanup", '[ -z "$extra" ] || refuse', "true || refuse"),
    ("gate", 'if [[ ! "$DIR" =~ $DIR_FORM ]]; then', "if false; then"),
    ("gate", "data_dir || { echo", "data_dir || true || { echo"),
    ("undo", 'elif [ -n "$old" ]; then', "elif true; then"),
    ("undo", 'elif [ "$from" = stopping ] || [ "$from" = stopped ]; then', "elif false; then"),
]


def dry_runs(script: str) -> list[str]:
    """A dry run changes nothing, names what a real run would change, and refuses what a real run refuses."""
    found = []
    setups = {"gate": WRONG, "stop": {"record": "fresh", **WRONG}, "set-aside": {"phase": "stopped", "snapshots": True},
              "init": {"phase": "init", "state": "False True"}, "save": {"phase": "save", "state": "True True"},
              "restore": {"phase": "done"}, "finish-restore": {"phase": "restoring", "goodkey": "oldkey"},
              "configure": {"phase": "done", "au": "true"}, "verify": {"phase": "done", "au": "true"},
              "cleanup": {"phase": "done"}, "undo": {"phase": "save"}, "status": {"phase": "init"}}
    for name, setup in setups.items():
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            box = Box(tmp, script, setup)
            before = box.snapshot()
            code, out = box.run(f"{name} --dry-run")
            after = box.snapshot()
            changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
            if code or changed or (name != "status" and "DRY-RUN: " not in out):
                found.append(f"{name} --dry-run: code {code}, changed {changed}: {out[-300:]}")
            real = Box(other, script, setup)
            real.run(name)
            plan = "\n".join(line for line in out.splitlines() if line.startswith("DRY-RUN: "))
            for line in real.read(real.top / "argv").split("\n"):
                words = line.split()
                if words[:1] != ["kubectl"] or words[1] not in ("scale", "patch", "delete", "label", "cp"):
                    continue
                wanted = " ".join(words[:3 if words[1] == "cp" else 4])
                if wanted not in plan:
                    found.append(f"{name} --dry-run does not show: {wanted}")
    with tempfile.TemporaryDirectory() as tmp:
        box = Box(tmp, script, {"phase": "stopping"})
        before = box.snapshot()
        code, out = box.run("set-aside --dry-run")
        if not code or before != box.snapshot() or "다음: undo" not in out:
            found.append(f"dry run out of order: code {code}: {out[-300:]}")
    return found


def whole_run(script: str, flags: tuple = ()) -> list[str]:
    """Every step in order, with a restore: no key or token on a command line or in the output, also under -x."""
    with tempfile.TemporaryDirectory() as tmp:
        box = Box(tmp, script, {"secret_key": "wrongkey", "snapshots": True})
        seen = ""
        for step in ("gate", "stop", "set-aside", "init", "save", "restore", "finish-restore", "configure", "verify",
                     "status", "cleanup"):
            if step == "init":   # the new data directory is empty
                (box.top / "state").write_text("False True")
            if step == "restore":   # the Secret set aside holds the original values of the snapshot
                for copy in box.top.glob("openbao-init-old-*"):
                    copy.write_text("oldkey" if copy.suffix == ".key" else "oldtok")
            code, out = box.run(step, flags=flags)
            seen += out
            if code:
                return [f"whole run {flags}: {step} failed: {out[-400:]}"]
        if box.phase() != "-" or box.work.exists():
            return [f"whole run {flags}: the work directory is left"]
        argv = box.read(box.top / "argv")
        hidden = [*SECRETS, *(base64.b64encode(s.encode()).decode() for s in SECRETS)]
        return [f"whole run {flags}: {s} on a command line" for s in hidden if s in argv] + \
               [f"whole run {flags}: {s} in the output" for s in hidden if s in seen]


def signalled(script: str) -> list[str]:
    """SIGTERM to the script alone while bao still writes: the key file is not removed."""
    with tempfile.TemporaryDirectory() as tmp:
        box = Box(tmp, script, {"phase": "init", "state": "False True"})
        proc = subprocess.Popen(["bash", str(box.top / "openbao-reinit.sh"), "init"], cwd=box.top,
                                env={**box.env, "STUB_INIT_SLOW": "1"}, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
        end = time.monotonic() + HANG_TIMEOUT
        while not (box.top / "writing").exists() and proc.poll() is None and time.monotonic() < end:
            time.sleep(0.05)
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=HANG_TIMEOUT)   # the pipes close when the child that writes is done
        return [] if "newkey" in box.read(box.work / "init.json") else ["SIGTERM during init lost the keys"]


def doc_blocks(section: str) -> list[str]:
    """The new-root-token block of section 12: no value on a command line, stored only when OpenBao takes it."""
    found = []
    blocks = re.findall(r"^```bash\n(.*?)^```$", section, re.M | re.S)
    with_read = {word: next((blocks[i - 1] + b for i, b in enumerate(blocks) if word in b), "")
                 for word in ("NEW_TOKEN", "bao delete -tls-skip-verify sys/generate-root-token")}
    token, cancel = with_read.values()
    with tempfile.TemporaryDirectory() as tmp:
        box = Box(tmp, "", {})
        done = subprocess.run(["bash", "-c", cancel], cwd=box.top, env=box.env, input="oldtok\n",
                              capture_output=True, text=True, timeout=HANG_TIMEOUT)
        argv = box.read(box.top / "argv")
        if "generate-root-token/attempt" not in argv or "oldtok" in argv + done.stdout + done.stderr:
            found.append(f"cancel a root token attempt: no such call, or a value on a command line: {done.stderr[-200:]}")
    if "kubectl create secret generic" in section:
        found.append("section 12 writes a Secret by hand again: use old-key")
    for name, made, works in (("accepted", GOODTOK, True), ("refused by OpenBao", GOODTOK, False),
                              ("not a token", "warning: x", False), ("none", "", True)):
        with tempfile.TemporaryDirectory() as tmp:
            box = Box(tmp, "", {"state": "True False", "goodtok": made if works else "s.other"})
            stub = KUBECTL.replace('case "$*" in', '''case "$*" in
  "patch secret openbao-init "*) cat > patched; exit ;;
  "exec -i"*"sys/decode-token"*) cat >/dev/null; printf %s "$STUB_NEW"; exit ;;''', 1)
            (box.top / "kubectl").write_text(stub)
            done = subprocess.run(["bash", "-c", token], cwd=box.top, env={**box.env, "STUB_NEW": made},
                                  input="oldtok\n", capture_output=True, text=True, timeout=HANG_TIMEOUT)
            argv = box.read(box.top / "argv")
            hidden = [v for v in (*SECRETS, GOODTOK) if v]
            hidden += [base64.b64encode(v.encode()).decode() for v in hidden]
            if any(v in argv or v in done.stdout + done.stderr for v in hidden):
                found.append(f"new root token, {name}: a value on a command line or in the output")
            patched = base64.b64encode(made.encode()).decode() in box.read(box.top / "patched") and bool(made)
            if patched != (name == "accepted") or (name != "accepted" and (box.top / "patched").exists()):
                found.append(f"new root token, {name}: patched={patched}: {done.stdout[-200:]}{done.stderr[-200:]}")
    return found


def main() -> int:
    script = (ROOT / SCRIPT).read_text()
    doc = (ROOT / DOC).read_text()
    section = doc.partition("\n### OpenBao 재초기화 (키·데이터 손실)\n")[2].partition("\n### Velero에서")[0]
    if "openbao-reinit.sh" not in section or "operator init" in section:
        print(f"R510: {DOC}: section 12 must call {SCRIPT} and keep no copy of its steps", file=sys.stderr)
        return 1
    with ThreadPoolExecutor(max_workers=4) as pool:
        found = [line for line in pool.map(lambda c: run_case(script, c), CASES) if line]
        found += dry_runs(script) + whole_run(script) + whole_run(script, ("-x",)) + signalled(script) + doc_blocks(section)
        for line in found:
            print(f"R510: {line}", file=sys.stderr)
        if found:
            return 1
        if "--mutation-verify" not in sys.argv:
            return 0
        absent = [old for _, old, _ in MUTATIONS if script.count(old) != 1]
        if absent:
            print(f"R510: mutation source not found exactly once: {absent}", file=sys.stderr)
            return 1

        def survives(mutation: tuple[str, str, str]) -> bool:
            name, old, new = mutation
            changed = script.replace(old, new, 1)
            return not any(run_case(changed, c) for c in CASES if c["args"].split()[0] == name)

        alive = [m for m, survived in zip(MUTATIONS, pool.map(survives, MUTATIONS)) if survived]
    for name, old, new, checker in (
            ("dry run", '[ "$DRY" = yes ] || return 0', "return 0", dry_runs),
            ("xtrace", "set +ax\n", "", lambda s: whole_run(s, ("-x",))),
            ("key on argv", 'err=$(bao_unseal_stdin < <(printf %s "$key")) || rc=$?',
             'err=$(kubectl exec -i -n storage openbao-0 -- bao write sys/unseal key="$key" <<< "$key" 2>&1) || rc=$?',
             whole_run),
            ("trap", 'tmp_cleanup() { rm -f "$W/state.new" 2>/dev/null || true; }',
             'tmp_cleanup() { rm -f "$W/state.new" 2>/dev/null || true; [ -s "$W/init.json" ] || rm -f "$W/init.json"; }',
             signalled)):
        if script.count(old) != 1 or not checker(script.replace(old, new, 1)):
            alive.append((name, old, new))
    for name, old, new in alive:
        print(f"R510: mutation not caught ({name}): {old!r} -> {new!r}", file=sys.stderr)
    return 1 if alive else 0


if __name__ == "__main__":
    sys.exit(main())
