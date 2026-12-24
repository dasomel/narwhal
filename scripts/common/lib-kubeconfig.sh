#!/bin/bash
# D-1142-KUBECONFIG-HOST (#1142): put a service account token into the operator's kubeconfig without it on any
# command line. Sourced by scripts/common/set-config.sh and scripts/cloud/set-config-kakao.sh (bash 3.2 too).
#
# kubeconfig_set_token <user> <token>
# `kubectl config set-credentials` takes a token only as a flag, so it writes a placeholder made for this
# call and the token replaces that whole line in whichever file of $KUBECONFIG (default ~/.kube/config) got
# it. The file is rewritten under kubectl's lock (<file>.lock) and replaced by a rename, with its mode.
# Cost: python3 is needed and is checked before anything changes. If the replacement fails after kubectl
# wrote (file locked, not writable, killed), this user's entry holds the placeholder instead of its old
# token; a rerun writes a new one, and a placeholder left behind blocks nothing. A SIGKILL during the rewrite
# leaves the lock file, which also blocks `kubectl config`: remove it by hand.
kubeconfig_set_token() {
  local user="$1" token="${2//$'\r'/}" allowed='^[A-Za-z0-9._~+/=-]+$' placeholder
  if ! [[ "${token}" =~ ${allowed} ]]; then
    echo "ERROR: the service account token has unexpected characters; kubeconfig not changed" >&2
    return 1
  fi
  if ! python3 -c '' >/dev/null 2>&1; then
    echo "ERROR: python3 is needed to write the token; kubeconfig not changed" >&2
    return 1
  fi
  placeholder="NARWHAL_TOKEN_PLACEHOLDER_$$_${RANDOM}${RANDOM}"
  kubectl config set-credentials "${user}" --token="${placeholder}"
  TOKEN="${token}" PLACEHOLDER="${placeholder}" python3 - <<'PYEOF'
import os
import re
import signal
import stat
import sys
import tempfile

mark = re.compile(r"^([ \t]*token: )" + re.escape(os.environ["PLACEHOLDER"]) + r"$", re.M)
for name in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(name, lambda number, frame: sys.exit(128 + number))
paths = [p for p in os.environ.get("KUBECONFIG", "").split(os.pathsep) if p] or [os.path.expanduser("~/.kube/config")]


def read(path):
    with open(path, encoding="utf-8") as source:
        return source.read()


found = {os.path.realpath(p): p for p in paths if os.path.isfile(p) and mark.search(read(p))}
if len(found) != 1:
    sys.exit("ERROR: token placeholder not found in exactly one kubeconfig file")
path, given = found.popitem()
# client-go locks the path as given, not the target of a symlink.
lock, temporary = given + ".lock", None
try:
    os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
except FileExistsError:
    sys.exit(f"ERROR: {lock} exists (another kubectl config is writing?); run again")
try:
    text = mark.sub(lambda m: m.group(1) + os.environ["TOKEN"], read(path))
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(handle, "w", encoding="utf-8") as output:
        output.write(text)
    os.chmod(temporary, stat.S_IMODE(os.stat(path).st_mode))
    os.replace(temporary, path)
finally:
    if temporary and os.path.exists(temporary):
        os.unlink(temporary)
    os.unlink(lock)
PYEOF
}
