#!/usr/bin/env python3
"""R510 (#1148): the OpenBao re-initialization gate of disaster-recovery.md section 12 refuses a usable OpenBao.

The common block, Step 1 and Step 3 run in bash against stub kubectl and sudo and a temporary NFS directory.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DOC = "docs/vagrant/disaster-recovery.md"
KUBECTL = """#!/bin/bash
case "$*" in
  "get pvc"*) printf pv-bao ;;
  "get pv "*subDir*) printf %s "$STUB_SUB" ;;
  "get pv "*share*) printf %s "$STUB_SHARE" ;;
  "get secret"*"-o name"*) [ -z "$STUB_API_FAIL" ] || exit 1; [ -z "$STUB_KEY" ] || echo secret/openbao-init ;;
  "get secret"*unseal_keys_b64*) printf %s "$STUB_KEY" | base64 ;;
  "exec openbao-0"*"bao status"*) s=$STUB_STATE; [ ! -e "$STUB_DIR/opened" ] || s="True False"
    [ -z "$s" ] || printf '{"initialized": %s, "sealed": %s}' $(tr 'TF' 'tf' <<< "$s") ;;
  "exec -i"*sys/unseal*) cat >/dev/null
    [ -z "$STUB_UNSEAL_ERR" ] || { echo "$STUB_UNSEAL_ERR" >&2; exit 2; }
    : > "$STUB_DIR/opened" ;;
  "get pod openbao-0"*) printf %s "$STUB_POD" ;;
  "get secret"*) printf '{"type":"Opaque","data":{}}' ;;
  "create -f -"|"replace -f -") cat >/dev/null ;;
esac
"""


def block(doc: str, heading: str) -> str:
    section = doc.partition("\n### OpenBao 재초기화 (키·데이터 손실)\n")[2]
    after = section.partition(f"\n#### {heading}")[2]
    return after.partition("\n```bash\n")[2].partition("\n```\n")[0]


def problems(doc: str) -> list[str]:
    common, gate, move = block(doc, "공통 정의"), block(doc, "Step 1:"), block(doc, "Step 3:")
    if not all((common, gate, move)):
        return [f"{DOC}: the common, Step 1 or Step 3 block of the OpenBao re-initialization was not found"]
    wrong_key = "Error writing data: invalid key"
    healthy = {"STUB_STATE": "True False"}
    sealed = {"STUB_STATE": "True True"}
    # (name, environment changes, gate passes)
    gates = [("open OpenBao", healthy, False),
             ("only sealed, the stored key opens it", sealed, False),
             ("unseal fails for another reason", {**sealed, "STUB_UNSEAL_ERR": "connection refused"}, False),
             ("secret lookup error", {**sealed, "STUB_API_FAIL": "1"}, False),
             ("status unreadable while data exists", {"STUB_STATE": ""}, False),
             ("previous work directory", {**sealed, "STUB_UNSEAL_ERR": wrong_key, "OLDWORK": "1"}, False),
             ("NFS directory not on this node", {"STUB_STATE": "False True", "STUB_SHARE": "/nonexistent"}, False),
             ("stored key is wrong", {**sealed, "STUB_UNSEAL_ERR": wrong_key}, True),
             ("sealed and no key", {**sealed, "STUB_KEY": ""}, True),
             ("empty storage", {"STUB_STATE": "False True"}, True),
             ("data directory gone", {"STUB_STATE": "", "NODATA": "1"}, True)]
    # Step 3 must move nothing unless OpenBao was stopped and its pod is gone.
    moves = [("stopped", {"BAO_STOPPED": "yes"}, True),
             ("not stopped", {"BAO_STOPPED": "no"}, False),
             ("pod still there", {"BAO_STOPPED": "yes", "STUB_POD": "pod/openbao-0"}, False),
             ("already moved", {"BAO_STOPPED": "yes", "MOVED": "1"}, False)]
    found = []
    for name, env, passes in [*gates, *moves]:
        is_move = "BAO_STOPPED" in env
        with tempfile.TemporaryDirectory() as tmp:
            top = Path(tmp)
            data = top / "nfs" / "storage" / "data-openbao-0"
            data.mkdir(parents=True)
            if not env.get("NODATA"):
                (data / "vault.db").write_text("x")
            work = top / "narwhal-bao-reinit"
            if env.get("OLDWORK") or is_move:
                work.mkdir()
            if env.get("MOVED"):
                (work / "moved").touch()
            (top / "kubectl").write_text(KUBECTL)
            (top / "sudo").write_text('#!/bin/bash\n[ "$1" != install ] || { mkdir -p "${@: -1}"; exit; }\n"$@"\n')
            (top / "sleep").write_text("#!/bin/bash\n:\n")
            for stub in ("kubectl", "sudo", "sleep"):
                (top / stub).chmod(0o755)
            run = {"PATH": f"{tmp}:/usr/bin:/bin:{Path(sys.executable).parent}", "HOME": tmp, "STUB_DIR": tmp,
                   "STUB_KEY": "k", "STUB_SHARE": str(top / "nfs"), "STUB_SUB": "storage/data-openbao-0",
                   "STUB_STATE": "False True", "STUB_UNSEAL_ERR": "", "STUB_API_FAIL": "", "STUB_POD": "", **env}
            script = (f"{common}\nBAO_STOPPED={env['BAO_STOPPED']} TS=1 DIR={data}\n{move}" if is_move
                      else f'{common}\n{gate}\necho "RESULT=$BAO_GATE"')
            out = subprocess.run(["bash", "-c", script], env=run, capture_output=True, text=True, timeout=30).stdout
            if is_move:
                moved = (data.parent / "data-openbao-0.old-1" / "vault.db").exists()
                if moved != passes or (not passes and not (data / "vault.db").exists()):
                    found.append(f"Step 3, {name}: data moved={moved}, expected {passes}: {out.strip()}")
            elif ("RESULT=yes" in out) != passes:
                found.append(f"Step 1, {name}: gate passed={'RESULT=yes' in out}, expected {passes}: {out.strip()}")
    return found


MUTATIONS = [
    ('"True False") echo', '"True False") BAO_GATE=yes; echo'),
    ('    STATE=$(bao_state)\n  fi\n  case', '  fi\n  case'),
    ('! grep -qE \'invalid key|message authentication failed\' <<< "$ERR"', 'false'),
    ('elif ! HAVE=$(kubectl get secret openbao-init -n storage --ignore-not-found -o name); then', 'elif false; then'),
    ('elif [ -z "$STATE" ] && sudo test -e "$DIR/vault.db"; then', 'elif false; then'),
    ('if [ -e "$W" ]; then', 'if false; then'),
    ('if [ "$BAO_STOPPED" != yes ] || [ -e "$W/moved" ] ||', 'if [ -e "$W/moved" ] ||'),
    ('if [ "$BAO_STOPPED" != yes ] || [ -e "$W/moved" ] ||', 'if [ "$BAO_STOPPED" != yes ] ||'),
    ('|| [ -n "$POD" ]; then', '; then'),
]


def main() -> int:
    doc = (ROOT / DOC).read_text()
    found = problems(doc)
    for line in found:
        print(f"R510: {line}", file=sys.stderr)
    if found:
        return 1
    if "--mutation-verify" in sys.argv:
        for old, new in MUTATIONS:
            if old not in doc:
                print(f"R510: mutation source not found: {old}", file=sys.stderr)
                return 1
            if not problems(doc.replace(old, new, 1)):
                print(f"R510: mutation not caught: {old!r} -> {new!r}", file=sys.stderr)
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
