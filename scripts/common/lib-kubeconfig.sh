#!/bin/bash
# D-1142-KUBECONFIG-HOST (#1142): put a service account token into the operator's kubeconfig without it on any
# command line. Sourced by scripts/common/set-config.sh and scripts/cloud/set-config-kakao.sh (bash 3.2 too).
#
# kubeconfig_set_token <user> <token>
# `kubectl config set-credentials` takes a token only as a flag, so it writes a placeholder and the token
# replaces it in whichever file of $KUBECONFIG (default ~/.kube/config) got it. That file is replaced by a
# rename, with its mode, so an interrupted write cannot leave half a kubeconfig.
# Cost: relies on kubectl writing the placeholder literally; anything else stops with the placeholder in place
# of the old token, and a rerun writes the entry again.
kubeconfig_set_token() {
  local user="$1" token="${2//$'\r'/}" allowed='^[A-Za-z0-9._~+/=-]+$'
  if ! [[ "${token}" =~ ${allowed} ]]; then
    echo "ERROR: the service account token has unexpected characters; kubeconfig not changed" >&2
    return 1
  fi
  kubectl config set-credentials "${user}" --token=NARWHAL_TOKEN_PLACEHOLDER
  TOKEN="${token}" python3 - <<'PYEOF'
import os
import signal
import stat
import sys
import tempfile

MARK = "token: NARWHAL_TOKEN_PLACEHOLDER"
for name in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(name, lambda number, frame: sys.exit(128 + number))
paths = [p for p in os.environ.get("KUBECONFIG", "").split(os.pathsep) if p] or [os.path.expanduser("~/.kube/config")]
found = []
for path in sorted({os.path.realpath(p) for p in paths if os.path.isfile(p)}):
    with open(path, encoding="utf-8") as source:
        text = source.read()
    found += [(path, text)] * text.count(MARK)
if len(found) != 1:
    sys.exit("ERROR: token placeholder not found exactly once in the kubeconfig")
path, text = found[0]
handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path))
try:
    with os.fdopen(handle, "w", encoding="utf-8") as output:
        output.write(text.replace(MARK, "token: " + os.environ["TOKEN"]))
    os.chmod(temporary, stat.S_IMODE(os.stat(path).st_mode))
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PYEOF
}
