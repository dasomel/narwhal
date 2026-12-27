#!/usr/bin/env python3
"""R518 (#1196): etcd encryption key rotation behavioral & mutation suite.

Models per-API-server active key lists (updated only on apiserver restart) and
per-Secret etcd ciphertext key names; verifies that every server can decrypt every
Secret after every phase and kill point, plus C1/H1/H2/M1/M2/M3/L3 guards.

Usage: check-etcd-key-rotation.py [--mutation-verify]
"""
from __future__ import annotations

import copy
import fcntl
import functools
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from hang_timeout import HANG_TIMEOUT  # noqa: E402
from mutation_runner import Failed, run_cases, write_exe  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]
ROTATE = ROOT / "scripts/ops/rotate-etcd-encryption-key.sh"
VERIFY = ROOT / "scripts/verify/etcd-encryption-check.sh"
REG = ROOT / "scripts/test/regression-check-kakao.sh"
HEAVY = ROOT / "scripts/test/lib/regression-heavy-checks.tsv"
DOC = ROOT / "docs/common/compliance-hardening.md"

REAL_YQ = shutil.which("yq") or "yq"

SECRET_1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
SECRET_2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
SECRET_MID = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="

SUDO_STUB = """#!/bin/sh
if [ "${KILL_AT:-}" = "before_clear_state" ] && [ "${1:-}" = "rm" ] && [ "${3:-}" = "${STATE:-}" ]; then
  kill -9 0
fi
exec "$@"
"""

# Linux util-linux `ip -o -4 addr show`: one line per address; used only when `hostname -I` fails.
IP_STUB = """#!/bin/sh
n=0
for a in ${STUB_IP_ADDRS:-}; do n=$((n + 1)); printf '%s: eth%s    inet %s scope global\\n' "$n" "$n" "$a"; done
"""

# The waits of the scripts take no time here. FAIL_SLEEP=1: the first wait of a restart fails.
SLEEP_STUB = """#!/bin/sh
[ "${FAIL_SLEEP:-}" != "1" ]
"""

TEE_STUB = """#!/bin/sh
if [ "${KILL_AT:-}" = "before_save_6" ]; then
  exec python3 -c '
import os, signal, sys
data = sys.stdin.buffer.read()
if data.startswith(b"6 "):
    os.killpg(os.getpgrp(), signal.SIGKILL)
for t in [a for a in sys.argv[1:] if a != "-a"]:
    with open(t, "wb") as f:
        f.write(data)
sys.stdout.buffer.write(data)
' "$@"
fi
if [ "${KILL_AT:-}" = "before_save_1" ]; then
  exec python3 -c '
import os, signal, sys
data = sys.stdin.buffer.read()
if data.startswith(b"1 "):
    os.killpg(os.getpgrp(), signal.SIGKILL)
append = "-a" in sys.argv[1:]
for t in [a for a in sys.argv[1:] if a != "-a"]:
    with open(t, "ab" if append else "wb") as f:
        f.write(data)
sys.stdout.buffer.write(data)
' "$@"
fi
exec /usr/bin/tee "$@"
"""

INSTALL_STUB = """#!/bin/sh
is_dir=0
mode=""
while [ $# -gt 0 ]; do
  case "$1" in
    -d) is_dir=1; shift ;;
    -m) mode="$2"; shift 2 ;;
    -o|-g) shift 2 ;;
    *) break ;;
  esac
done
if [ "$is_dir" -eq 1 ]; then
  for d in "$@"; do
    mkdir -p "$d"
    [ -z "$mode" ] || chmod "$mode" "$d"
  done
else
  src="$1"; dst="$2"
  if [ "${KILL_AT:-}" = "after_config_mv" ] && [ "$dst" = "${STAGE_CONFIG:-}" ] && grep -q '^5 ' "${STATE:-/dev/null}"; then
    kill -9 0
  fi
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
  [ -z "$mode" ] || chmod "$mode" "$dst"
fi
"""

FLOCK_STUB = """#!/usr/bin/env python3
import fcntl, sys
nb = "-n" in sys.argv[1:]
fd = int(sys.argv[-1])
try:
    fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nb else 0))
except OSError:
    sys.exit(1)
"""

HOSTNAME_STUB = """#!/bin/sh
if [ "${1:-}" = "-I" ]; then
  [ -z "${NO_HOSTNAME_I:-}" ] || exit 1
  printf '%s\\n' "${STUB_LOCAL_IP:-127.0.0.1}"
else
  echo "${STUB_HOSTNAME:-master-1}"
fi
"""

STAT_STUB = """#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if len(args) >= 3 and args[0] == "-c":
    fmt = args[1]
    path = args[2]
    st = os.stat(path)
    mode = f"{st.st_mode & 0o777:o}"
    if fmt == "%a %U:%G":
        print(f"{mode} root:root")
    else:
        print(mode)
else:
    os.execvp("/usr/bin/stat", ["stat"] + args)
"""

SHA256SUM_STUB = """#!/usr/bin/env python3
import hashlib, sys
for p in sys.argv[1:]:
    with open(p, "rb") as f:
        print(f"{hashlib.sha256(f.read()).hexdigest()}  {p}")
"""

PGREP_STUB = """#!/bin/sh
printf '1234 kube-apiserver --encryption-provider-config=%s\\n' "$CONFIG"
"""

# In sh: the scripts call yq some forty times per rotation.
YQ_WRAPPER_TMPL = """#!/bin/sh
if [ "${{KILL_AT:-}}" = "at_phase_5" ] && grep -q '^5 ' "$STATE" 2>/dev/null; then kill -9 0; fi
if [ "${{FAIL_YQ_I:-}}" = "1" ]; then case " $* " in *" -i "*) exit 1 ;; esac; fi
for a in "$@"; do
  case "${{a##*/}}" in
    .encryption-config.*|.encryption-key.*|encryption-config.yaml|encryption-key)
      if [ -f "$a" ] && [ -n "$(find "$a" -maxdepth 0 ! -perm 600)" ]; then echo "$a is not mode 600" >>"$MODE_VIOLATION_LOG"; fi ;;
  esac
done
exec {real_yq} "$@"
"""

DATE_STUB = """#!/bin/sh
if [ "${STUB_DATE_MODE:-}" = "fixed" ]; then
  if [ "${1:-}" = "-u" ]; then
    echo "2026-12-25T00:00:00Z"
  else
    echo "1700000000"
  fi
  exit 0
fi
if [ "${1:-}" = "-u" ]; then
  tick_file="${CLUSTER_DIR}/date_tick"
  tick=0
  [ -f "$tick_file" ] && tick=$(cat "$tick_file")
  tick=$((tick + 1))
  echo "$tick" > "$tick_file"
  printf '2026-12-25T00:00:%02dZ\\n' "$tick"
else
  echo "1700000000"
fi
"""

CRICTL_STUB = """#!/usr/bin/env python3
import fcntl, json, os, pathlib, sys, yaml

cdir = pathlib.Path(os.environ["CLUSTER_DIR"])
ip = os.environ.get("NODE_IP", os.environ.get("STUB_LOCAL_IP", "127.0.0.1"))
manifest = cdir / "nodes" / ip / "kube-apiserver.yaml"
cfg_path = cdir / "nodes" / ip / "encryption-config.yaml"
cfile = cdir / "cluster.json"
lfile = cdir / "cluster.json.lock"

args = sys.argv[1:]
quiet = "-q" in args
if os.environ.get("FAIL_CRICTL"):
    sys.exit(1)

with open(lfile, "a+") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    state = json.loads(cfile.read_text(encoding="utf-8"))
    srv = state["apiservers"][ip]
    # The kubelet runs every non-dot file of the manifest directory. It notices a rename late (the first answer still
    # shows the old container), stops it (no container) and only then starts one that reads the config.
    name = next((n for n in (manifest.name, manifest.name + ".rotation") if (manifest.parent / n).exists()), None)
    running = not srv.get("stopped")
    if running and name != srv.get("file", manifest.name):
        if not srv.get("seen"):
            srv["seen"] = True
        else:
            srv["seen"], srv["stopped"], running = False, True, False
        cfile.write_text(json.dumps(state), encoding="utf-8")
    elif not running and name:
        doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        keys = []
        for res in doc["resources"]:
            if "secrets" in res["resources"]:
                for prov in res["providers"]:
                    if "aescbc" in prov:
                        keys = [k["name"] for k in prov["aescbc"]["keys"]]
        srv["keys"] = keys
        srv["cid"] += 1
        srv["stopped"], running = False, True
        srv["file"] = name
        cfile.write_text(json.dumps(state), encoding="utf-8")
    if not running:
        sys.exit(0)
    cid = f"apiserver-{ip}-{srv['cid']}"
    if quiet:
        print(cid)
    else:
        print(f"{cid} kube-apiserver Running")
"""

CURL_STUB = """#!/usr/bin/env python3
import fcntl, json, os, pathlib, signal, sys

cdir = pathlib.Path(os.environ["CLUSTER_DIR"])
ip = os.environ.get("NODE_IP", os.environ.get("STUB_LOCAL_IP", "127.0.0.1"))
cfile = cdir / "cluster.json"
lfile = cdir / "cluster.json.lock"
with open(lfile, "a+") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    state = json.loads(cfile.read_text(encoding="utf-8"))
    srv = state["apiservers"][ip]
    if srv.get("stopped") or not srv.get("keys"):
        sys.exit(1)
    srv["ready_count"] = srv.get("ready_count", 0) + 1
    rc = srv["ready_count"]
    cfile.write_text(json.dumps(state), encoding="utf-8")

kill_at = os.environ.get("KILL_AT", "")
if kill_at == "mid_phase_2" and ip == state["masters"][0] and rc == 1:
    os.killpg(os.getpgrp(), signal.SIGKILL)
if kill_at == "mid_phase_4" and ip == state["masters"][0] and rc == 2:
    os.killpg(os.getpgrp(), signal.SIGKILL)
if kill_at == "mid_phase_7" and ip == state["masters"][0] and rc == 3:
    os.killpg(os.getpgrp(), signal.SIGKILL)
print("ok")
"""

SSHPASS_STUB = """#!/usr/bin/env python3
import os, pathlib, signal, subprocess, sys

log_path = os.environ["STUB_LOG"]
args = sys.argv[1:]
with open(log_path, "a", encoding="utf-8") as f:
    f.write("sshpass " + " ".join(args) + "\\n")

target = next((a for a in args if "@" in a), "")
ip = target.split("@", 1)[1] if "@" in target else ""
cmd = args[-1]

kill_at = os.environ.get("KILL_AT", "")
state_path = pathlib.Path(os.environ["STATE"])
if state_path.exists():
    st = state_path.read_text(encoding="utf-8").strip().split()
    ph = int(st[0]) if st and st[0].isdigit() else -1
    if kill_at == f"at_phase_{ph}":
        os.killpg(os.getpgrp(), signal.SIGKILL)

if os.environ.get("FAIL_SSH_HASH_FOR") == ip and "sha256sum" in cmd:
    sys.exit(255)

local_ip = os.environ.get("STUB_LOCAL_IP", "127.0.0.1")
cdir = pathlib.Path(os.environ["CLUSTER_DIR"])
local_prefix = str(cdir / "nodes" / local_ip) + "/"
remote_prefix = str(cdir / "nodes" / ip) + "/"
mapped_cmd = cmd.replace(local_prefix, remote_prefix)

stdin_bytes = sys.stdin.buffer.read()
if os.environ.get("DROP_SSH_FOR") == ip and "encryption-config" in cmd and "tee" in cmd:
    mode = os.environ.get("DROP_SSH_MODE", "empty")
    bad = b"" if mode == "empty" else b"apiVersion: v1\\nkind: EncryptionConfiguration\\n"
    env = os.environ.copy()
    env["NODE_IP"] = ip
    subprocess.run(["bash", "-c", mapped_cmd], input=bad, env=env, capture_output=True)
    sys.exit(255)

env = os.environ.copy()
env["NODE_IP"] = ip
res = subprocess.run(["bash", "-c", mapped_cmd], input=stdin_bytes, env=env)
sys.exit(res.returncode)
"""

KUBECTL_STUB = """#!/usr/bin/env python3
import base64, fcntl, json, os, pathlib, signal, sys

args = sys.argv[1:]
endpoint_kc = None
if args[:1] == ["--kubeconfig"]:
    endpoint_kc, args = args[1], args[2:]
# KUBECONFIG_IS_LOCAL=1: the caller's KUBECONFIG points at the local API server, so only a call that names the
# endpoint kubeconfig goes through the VIP.
via_vip = endpoint_kc == os.environ["ENDPOINT_KUBECONFIG"] or os.environ.get("KUBECONFIG_IS_LOCAL") != "1"
canary = os.environ.get("SECRET_CANARY", "")
cdir = pathlib.Path(os.environ["CLUSTER_DIR"])
cfile = cdir / "cluster.json"
lfile = cdir / "cluster.json.lock"
log_path = os.environ["STUB_LOG"]

def load_state():
    return json.loads(cfile.read_text(encoding="utf-8"))

def save_state(state):
    cfile.write_text(json.dumps(state), encoding="utf-8")

def gone(state, key, verb):
    state["etcd_secrets"].pop(key, None)
    save_state(state)
    print(f'Error from server (NotFound): {verb}secrets "{key.split("/", 1)[1]}" not found', file=sys.stderr)
    sys.exit(1)

if args == ["replace", "-f", "-"]:
    if os.environ.get("FAIL_REPLACE") == "1":
        print("simulated replace error", file=sys.stderr)
        sys.exit(1)
    raw_stdin = sys.stdin.read()
    if not raw_stdin:
        print("error: no objects passed to replace", file=sys.stderr)
        sys.exit(1)
    stdin_doc = json.loads(raw_stdin)
else:
    stdin_doc = None

with open(lfile, "a+") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    state = load_state()

    # ENDPOINT_DOWN=N: after each API server restart the cluster endpoint (VIP) fails N times, answers twice, then fails
    # once more (kube-vip in back-off) before it stays up. "always": it never comes back.
    down = os.environ.get("ENDPOINT_DOWN", "0") if via_vip else "0"
    cids = sum(s["cid"] for s in state["apiservers"].values())
    if state.get("vip_cids") != cids:
        state["vip_cids"], state["vip_calls"] = cids, 0 if "vip_cids" in state else 99
    if args == ["--request-timeout=5s", "get", "--raw", "/readyz"] or down != "0":
        n = state["vip_calls"]
        state["vip_calls"] = n + 1
        save_state(state)
        if down != "0" and n < 99 and (down == "always" or n < int(down) or n == int(down) + 2):
            print("simulated: no route to the VIP", file=sys.stderr)
            sys.exit(1)
        if args[-1] == "/readyz":
            print("ok")
            sys.exit(0)

    if args == ["get", "nodes", "-l", "node-role.kubernetes.io/control-plane", "-o", "json"]:
        if os.environ.get("FAIL_NODES") == "1":
            print("simulated apiserver node list error", file=sys.stderr)
            sys.exit(1)
        state["node_lists"] = state.get("node_lists", 0) + 1
        save_state(state)
        cps = list(state["masters"])
        if os.environ.get("CP_JOINS") == "1" and state["node_lists"] > 1:
            cps.append("127.0.0.77")
        items = [
            {
                "metadata": {"name": f"master-{i+1}"},
                "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
            }
            for i, ip in enumerate(cps)
        ]
        print(json.dumps({"items": items}))
        sys.exit(0)

    if args == ["get", "secrets", "--all-namespaces", "-o", "json"]:
        if os.environ.get("FAIL_LIST") == "1":
            print("simulated secret list error", file=sys.stderr)
            sys.exit(1)
        if os.environ.get("EMPTY_LIST") == "1":
            print(json.dumps({"items": []}))
            sys.exit(0)
        items = []
        for full in sorted(state["etcd_secrets"]):
            ns, name = full.split("/", 1)
            items.append({"metadata": {"namespace": ns, "name": name}, "data": {"v": canary}})
        print(json.dumps({"items": items}))
        sys.exit(0)

    if len(args) >= 5 and args[0] == "-n" and args[2] == "get" and args[3] == "secret":
        ns, name = args[1], args[4]
        key = f"{ns}/{name}"
        sec = state["etcd_secrets"].get(key)
        if not sec or os.environ.get("DELETE_ON_GET") == key:
            gone(state, key, "")
        forced = os.environ.get("READ_SERVER")
        if forced:
            srv_ip = forced
        else:
            srv_ip = state["masters"][state["rr"] % len(state["masters"])]
            state["rr"] += 1
            save_state(state)
        srv_keys = state["apiservers"][srv_ip]["keys"]
        if sec["key_name"] not in srv_keys:
            print(f"Error from server: apiserver {srv_ip} cannot decrypt secret {key} (encrypted with {sec['key_name']}, server has {srv_keys})", file=sys.stderr)
            sys.exit(1)
        print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"namespace": ns, "name": name}}))
        sys.exit(0)

    if args == ["replace", "-f", "-"]:
        doc = stdin_doc
        ns = doc["metadata"]["namespace"]
        name = doc["metadata"]["name"]
        key = f"{ns}/{name}"
        if key not in state["etcd_secrets"] or os.environ.get("DELETE_ON_REPLACE") == key:
            gone(state, key, 'error when replacing "STDIN": ')
        fail_after = os.environ.get("FAIL_REPLACE_COUNT", "")
        if fail_after and state.get("replace_calls", 0) >= int(fail_after):
            print(f"simulated replace failure on {key}", file=sys.stderr)
            sys.exit(1)
        srv_ip = state["masters"][state["rr"] % len(state["masters"])]
        state["rr"] += 1
        sec = state["etcd_secrets"][key]
        srv_keys = state["apiservers"][srv_ip]["keys"]
        if sec["key_name"] not in srv_keys:
            print(f"Error from server: apiserver {srv_ip} cannot decrypt {key} before rewrite", file=sys.stderr)
            sys.exit(1)
        sec["key_name"] = srv_keys[0]
        stamp = doc.get("metadata", {}).get("annotations", {}).get("narwhal.io/encryption-rotation", "")
        sec["stamp"] = stamp
        state["replace_calls"] = state.get("replace_calls", 0) + 1
        if os.environ.get("CREATE_ON_REPLACE") == "1" and state["replace_calls"] == 1:
            state["etcd_secrets"]["default/created-meanwhile"] = {"key_name": srv_keys[0], "stamp": stamp}
        save_state(state)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"kubectl-replace {key} {stamp} key={sec['key_name']} via={srv_ip}\\n")
        if os.environ.get("KILL_AT") == "mid_phase_5" and state["replace_calls"] == 1:
            os.killpg(os.getpgrp(), signal.SIGKILL)
        sys.exit(0)

    if len(args) >= 3 and args[0] == "create" and args[1] == "namespace":
        sys.exit(0)

    if len(args) >= 6 and args[0] == "-n" and args[2] == "create" and args[3] == "secret":
        ns, name = args[1], args[5]
        srv_ip = state["masters"][0]
        primary = state["apiservers"][srv_ip]["keys"][0]
        state["etcd_secrets"][f"{ns}/{name}"] = {"key_name": primary, "stamp": "", "probe": True}
        save_state(state)
        sys.exit(0)

    if len(args) >= 3 and args[0] == "delete" and args[1] == "namespace":
        ns = args[2]
        for k in [k for k in state["etcd_secrets"] if k.startswith(ns + "/")]:
            del state["etcd_secrets"][k]
        save_state(state)
        sys.exit(0)

    if "-n" in args and "exec" in args and "etcdctl" in args:
        if args[args.index("exec") + 1] != "etcd-master-1":
            print('Error from server (NotFound): pods not found', file=sys.stderr)
            sys.exit(1)
        idx = args.index("etcdctl")
        ecmd = args[idx + 1:]
        pos = [a for a in ecmd if not a.startswith("-") and a != "json"]
        if pos[:1] == ["get"] and len(pos) >= 2:
            target = pos[1]
            is_prefix = "--prefix" in ecmd
            if is_prefix:
                if os.environ.get("FAIL_ETCD_SCAN") == "1":
                    print("simulated etcdctl error", file=sys.stderr)
                    sys.exit(1)
                if os.environ.get("EMPTY_ETCD_SCAN") == "1":
                    print(json.dumps({"kvs": []}))
                    sys.exit(0)
                items = sorted((k, v) for k, v in state["etcd_secrets"].items() if f"/registry/secrets/{k}".startswith(target))
                if os.environ.get("DROP_ONE_ETCD_SECRET") == "1" and items:
                    items = items[:-1]
                kvs = []
                for k, v in items:
                    k_b64 = base64.b64encode(f"/registry/secrets/{k}".encode()).decode()
                    raw = f"k8s:enc:aescbc:v1:{v['key_name']}:opaque-cipher-{k}".encode()
                    v_b64 = base64.b64encode(raw).decode()
                    kvs.append({"key": k_b64, "value": v_b64})
                print(json.dumps({"kvs": kvs, "values": canary}))
                sys.exit(0)
            else:
                skey = target.removeprefix("/registry/secrets/")
                v = state["etcd_secrets"].get(skey)
                if not v:
                    sys.exit(1)
                k_b64 = base64.b64encode(target.encode()).decode()
                raw = f"k8s:enc:aescbc:v1:{v['key_name']}:opaque-cipher-{skey}".encode()
                v_b64 = base64.b64encode(raw).decode()
                print(json.dumps({"kvs": [{"key": k_b64, "value": v_b64}]}))
                sys.exit(0)

    print(f"unexpected kubectl args: {args}", file=sys.stderr)
    sys.exit(1)
"""


@functools.cache
def _stub_dir() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(prefix="r518-bin-")


_STUB_LOCK = threading.Lock()


def _fakebin() -> pathlib.Path:
    """The stubs take everything from the environment, so all cases share one copy: macOS checks every new executable
    on its first run."""
    with _STUB_LOCK:
        fakebin = pathlib.Path(_stub_dir().name)
        if not (fakebin / "kubectl").exists():
            write_exe(fakebin / "sudo", SUDO_STUB)
            write_exe(fakebin / "ip", IP_STUB)
            write_exe(fakebin / "sleep", SLEEP_STUB)
            write_exe(fakebin / "tee", TEE_STUB)
            write_exe(fakebin / "chown", "#!/bin/sh\nexit 0\n")
            write_exe(fakebin / "install", INSTALL_STUB)
            write_exe(fakebin / "flock", FLOCK_STUB)
            write_exe(fakebin / "hostname", HOSTNAME_STUB)
            write_exe(fakebin / "stat", STAT_STUB)
            write_exe(fakebin / "sha256sum", SHA256SUM_STUB)
            write_exe(fakebin / "pgrep", PGREP_STUB)
            write_exe(fakebin / "yq", YQ_WRAPPER_TMPL.format(real_yq=REAL_YQ))
            write_exe(fakebin / "date", DATE_STUB)
            write_exe(fakebin / "crictl", CRICTL_STUB)
            write_exe(fakebin / "curl", CURL_STUB)
            write_exe(fakebin / "sshpass", SSHPASS_STUB)
            write_exe(fakebin / "kubectl", KUBECTL_STUB)
    return fakebin


def _setup_cluster(
    tmp: pathlib.Path,
    texts: dict[str, str],
    masters: list[str] | None = None,
    init_keys: list[dict[str, str]] | None = None,
    etcd_secrets: dict[str, dict] | None = None,
    server_keys: dict[str, list[str]] | None = None,
) -> tuple[pathlib.Path, pathlib.Path, dict[str, str], pathlib.Path]:
    masters = masters or ["127.0.0.1", "127.0.0.2"]
    init_keys = init_keys or [{"name": "key1", "secret": SECRET_1}]
    local_ip = masters[0]

    fakebin = _fakebin()

    cdir = tmp / "cluster"
    cdir.mkdir(parents=True, exist_ok=True)
    cfg_doc = {
        "apiVersion": "apiserver.config.k8s.io/v1",
        "kind": "EncryptionConfiguration",
        "resources": [
            {
                "resources": ["secrets"],
                "providers": [
                    {"aescbc": {"keys": init_keys}},
                    {"identity": {}},
                ],
            }
        ],
    }
    cfg_text = yaml.safe_dump(cfg_doc, sort_keys=False)

    apiservers = {}
    for ip in masters:
        ndir = cdir / "nodes" / ip
        ndir.mkdir(parents=True, exist_ok=True)
        ncfg = ndir / "encryption-config.yaml"
        ncfg.write_text(cfg_text, encoding="utf-8")
        ncfg.chmod(0o600)
        nkey = ndir / "encryption-key"
        nkey.write_text(init_keys[0]["secret"] + "\n", encoding="utf-8")
        nkey.chmod(0o600)
        nman = ndir / "kube-apiserver.yaml"
        nman.write_text(f"--encryption-provider-config={ncfg}\n", encoding="utf-8")
        apiservers[ip] = {
            "keys": list(server_keys[ip]) if server_keys and ip in server_keys else [k["name"] for k in init_keys],
            "cid": 1,
            "stopped": False,
        }

    if etcd_secrets is None:
        etcd_secrets = {
            "default/app-secret": {"key_name": init_keys[0]["name"], "stamp": ""},
            "kube-system/db-secret": {"key_name": init_keys[0]["name"], "stamp": ""},
        }
    (cdir / "cluster.json").write_text(
        json.dumps({"masters": masters, "apiservers": apiservers, "etcd_secrets": etcd_secrets, "rr": 0}),
        encoding="utf-8",
    )

    verify_path = tmp / "etcd-encryption-check.sh"
    verify_path.write_text(texts["verify"], encoding="utf-8")
    verify_path.chmod(0o755)

    script_real = tmp / "rotate-real.sh"
    script_real.write_text(texts["rotate"], encoding="utf-8")
    script_real.chmod(0o755)

    patched_rotate = texts["rotate"]
    if "if (( EUID != 0 )); then" in patched_rotate:
        patched_rotate = patched_rotate.replace("if (( EUID != 0 )); then", "if (( 0 )); then", 1)
    else:
        patched_rotate = patched_rotate.replace("if (( EUID != 0 && DRY_RUN == 0 )); then", "if (( 0 )); then", 1)
    script_test = tmp / "rotate-test.sh"
    script_test.write_text(patched_rotate, encoding="utf-8")
    script_test.chmod(0o755)

    local_dir = cdir / "nodes" / local_ip
    env = os.environ.copy()
    env.update({
        "PATH": f"{fakebin}:{env['PATH']}",
        "CLUSTER_DIR": str(cdir),
        "STUB_LOCAL_IP": local_ip,
        "CONFIG": str(local_dir / "encryption-config.yaml"),
        "KEY_FILE": str(local_dir / "encryption-key"),
        "STAGE_CONFIG": str(tmp / "staged-encryption-config.yaml"),
        "MANIFEST": str(local_dir / "kube-apiserver.yaml"),
        "STATE": str(tmp / "state_dir" / "rotation.state"),
        "LOCK_FILE": str(tmp / "state_dir" / "rotation.lock"),
        "VERIFY": str(verify_path),
        "STUB_LOG": str(tmp / "stub.log"),
        "MODE_VIOLATION_LOG": str(tmp / "mode_violations.log"),
        "NODE_SSH_USER": "vagrant",
        "API_STABLE_PAUSE": "0",
        "API_STABLE_COUNT": "1",
        "API_STABLE_TRIES": "20",
        "ENDPOINT_KUBECONFIG": str(tmp / "admin.conf"),
    })
    (tmp / "state_dir").mkdir(parents=True, exist_ok=True)
    return script_test, script_real, env, cdir


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        env=env,
        stdin=subprocess.DEVNULL,
        text=True,
        capture_output=True,
        timeout=HANG_TIMEOUT,
        start_new_session=True,
    )


def _parse_keys(config_path: pathlib.Path) -> list[dict[str, str]]:
    doc = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    for res in doc["resources"]:
        if "secrets" in res["resources"]:
            for prov in res["providers"]:
                if "aescbc" in prov:
                    return list(prov["aescbc"]["keys"])
    raise AssertionError(f"missing aescbc keys in {config_path}")


def _extract_after_key(output: str) -> str:
    for line in output.splitlines():
        if "after key=" in line:
            return line.split("after key=", 1)[1].split()[0].rstrip(".,)")
    raise AssertionError(f"missing 'after key=' in output:\n{output}")


def _assert_all_servers_can_read_all_secrets(cdir: pathlib.Path, context: str) -> None:
    state = json.loads((cdir / "cluster.json").read_text(encoding="utf-8"))
    for ip, srv in state["apiservers"].items():
        skeys = set(srv["keys"])
        for sname, sdoc in state["etcd_secrets"].items():
            if sdoc.get("probe"):
                continue
            assert sdoc["key_name"] in skeys, (
                f"{context}: API server {ip} (keys={srv['keys']}) cannot read secret {sname} (key={sdoc['key_name']})"
            )


def _assert_no_secrets(res: subprocess.CompletedProcess[str], secrets: list[str]) -> None:
    combined = res.stdout + res.stderr
    for s in secrets:
        assert s not in combined, f"secret material leaked in output: {s}"


def _assert_modes_and_clean_temps(tmp: pathlib.Path, cdir: pathlib.Path, masters: list[str]) -> None:
    vlog = tmp / "mode_violations.log"
    if vlog.exists() and vlog.read_text(encoding="utf-8").strip():
        raise AssertionError(f"insecure temp/config file mode observed:\n{vlog.read_text(encoding='utf-8')}")
    for ip in masters:
        ndir = cdir / "nodes" / ip
        for fname in ("encryption-config.yaml", "encryption-key"):
            p = ndir / fname
            assert (p.stat().st_mode & 0o777) == 0o600, f"{p} mode is {p.stat().st_mode & 0o777:o}, expected 600"
        leftovers = [x.name for x in ndir.iterdir() if x.name.startswith(".encryption-config.") or x.name.startswith(".encryption-key.")]
        assert not leftovers, f"stale temp files left on {ip}: {leftovers}"


def case_two_rotations(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-two-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts)
        cfg = pathlib.Path(env["CONFIG"])
        kfile = pathlib.Path(env["KEY_FILE"])
        staged = pathlib.Path(env["STAGE_CONFIG"])
        log = pathlib.Path(env["STUB_LOG"])

        cfg_link = tmp / "orig_cfg_link"
        key_link = tmp / "orig_key_link"
        os.link(cfg, cfg_link)
        os.link(kfile, key_link)
        orig_cfg_text = cfg.read_text(encoding="utf-8")
        orig_key_text = kfile.read_text(encoding="utf-8")
        orig_cfg_ino = cfg.stat().st_ino
        orig_key_ino = kfile.stat().st_ino

        r1 = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert r1.returncode == 0, f"rotation 1 failed:\n{r1.stdout}\n{r1.stderr}"
        assert "Starting new rotation" in r1.stdout
        assert "before key=key1" in r1.stdout
        k2 = _extract_after_key(r1.stdout)
        assert k2 and k2 != "key1"
        for n in range(1, 8):
            assert f"STEP {n}:" in r1.stdout
        assert cfg.stat().st_ino != orig_cfg_ino and cfg_link.read_text(encoding="utf-8") == orig_cfg_text, (
            "config was overwritten in place instead of atomically renamed"
        )
        assert kfile.stat().st_ino != orig_key_ino and key_link.read_text(encoding="utf-8") == orig_key_text, (
            "key file was overwritten in place instead of atomically renamed"
        )

        keys1 = _parse_keys(cfg)
        assert [k["name"] for k in keys1] == [k2]
        sec2 = keys1[0]["secret"]
        assert sec2 != SECRET_1
        assert kfile.read_text(encoding="utf-8").strip() == sec2
        assert _parse_keys(staged) == keys1
        assert not pathlib.Path(env["STATE"]).exists()
        _assert_all_servers_can_read_all_secrets(cdir, "after rotation 1")
        _assert_modes_and_clean_temps(tmp, cdir, ["127.0.0.1", "127.0.0.2"])
        _assert_no_secrets(r1, [SECRET_1, sec2])

        cstate1 = json.loads((cdir / "cluster.json").read_text(encoding="utf-8"))
        for ip in ("127.0.0.1", "127.0.0.2"):
            assert cstate1["apiservers"][ip]["keys"] == [k2], f"{ip} running wrong keys after r1: {cstate1['apiservers'][ip]}"
        stamps1 = {s["stamp"] for s in cstate1["etcd_secrets"].values()}
        assert len(stamps1) == 1 and "" not in stamps1, f"missing rewrite stamp in r1: {stamps1}"
        assert all(s["key_name"] == k2 for s in cstate1["etcd_secrets"].values()), cstate1["etcd_secrets"]

        ssh_lines1 = [ln for ln in log.read_text(encoding="utf-8").splitlines() if ln.startswith("sshpass ")]
        assert not any("@127.0.0.1 " in ln and ("encryption-config" in ln or "tee" in ln) for ln in ssh_lines1), (
            f"sync_config wrote local node over ssh: {ssh_lines1}"
        )

        r2 = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert r2.returncode == 0, f"rotation 2 failed:\n{r2.stdout}\n{r2.stderr}"
        assert "Starting new rotation" in r2.stdout
        assert f"before key={k2}" in r2.stdout
        k3 = _extract_after_key(r2.stdout)
        assert k3 and k3 != k2 and k3 != "key1"
        keys2 = _parse_keys(cfg)
        assert [k["name"] for k in keys2] == [k3]
        sec3 = keys2[0]["secret"]
        assert sec3 != sec2 and sec3 != SECRET_1
        assert not pathlib.Path(env["STATE"]).exists()
        _assert_all_servers_can_read_all_secrets(cdir, "after rotation 2")
        _assert_modes_and_clean_temps(tmp, cdir, ["127.0.0.1", "127.0.0.2"])
        _assert_no_secrets(r2, [SECRET_1, sec2, sec3])

        cstate2 = json.loads((cdir / "cluster.json").read_text(encoding="utf-8"))
        stamps2 = {s["stamp"] for s in cstate2["etcd_secrets"].values()}
        assert len(stamps2) == 1 and "" not in stamps2
        assert stamps2 != stamps1, f"constant rewrite stamp between rotations: {stamps1} vs {stamps2}"
        assert all(s["key_name"] == k3 for s in cstate2["etcd_secrets"].values()), cstate2["etcd_secrets"]


def case_collision_and_p7(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-coll-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        env["STUB_DATE_MODE"] = "fixed"
        c1 = _run(["bash", str(script), "127.0.0.1"], env)
        assert c1.returncode == 0, c1.stderr
        k1 = _extract_after_key(c1.stdout)
        c2 = _run(["bash", str(script), "127.0.0.1"], env)
        assert c2.returncode == 0, c2.stderr
        k2 = _extract_after_key(c2.stdout)
        assert k1 != k2, f"same-second rotations collided on key name: {k1!r}"
        _assert_all_servers_can_read_all_secrets(cdir, "after same-second collision test")

    with tempfile.TemporaryDirectory(prefix="r518-p7-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(
            tmp, texts, masters=["127.0.0.1"], init_keys=[{"name": "key-legacy", "secret": SECRET_1}]
        )
        pathlib.Path(env["STATE"]).write_text("7 key-legacy\n", encoding="utf-8")
        rp7 = _run(["bash", str(script), "127.0.0.1"], env)
        assert rp7.returncode == 0, rp7.stderr
        assert "Starting new rotation" in rp7.stdout and "before key=key-legacy" in rp7.stdout
        k_new = _extract_after_key(rp7.stdout)
        assert k_new != "key-legacy"
        for n in range(1, 8):
            assert f"STEP {n}:" in rp7.stdout
        assert [k["name"] for k in _parse_keys(pathlib.Path(env["CONFIG"]))] == [k_new]
        _assert_all_servers_can_read_all_secrets(cdir, "after legacy p7")


KILL_POINTS = [
    "before_save_1",
    "at_phase_1",
    "mid_phase_2",
    "at_phase_3",
    "mid_phase_4",
    "mid_phase_5",
    "at_phase_5",
    "at_phase_6",
    "mid_phase_7",
    "before_clear_state",
]


def run_kill_point(kp: str, texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix=f"r518-kp-{kp}-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts)
        kill_env = env.copy()
        kill_env["KILL_AT"] = kp
        rk = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], kill_env)
        assert rk.returncode != 0, f"kill point {kp} did not trigger"
        _assert_all_servers_can_read_all_secrets(cdir, f"at kill point {kp}")

        saved_name = ""
        if kp == "before_save_1":
            st_path = pathlib.Path(env["STATE"])
            assert st_path.exists(), "key name not saved before add (state file missing at before_save_1)"
            st = st_path.read_text(encoding="utf-8").strip().split()
            assert st[0] == "0" and len(st) == 2, f"key name not saved before add at {kp}: {st}"
            saved_name = st[1]
            cfg_names = [k["name"] for k in _parse_keys(pathlib.Path(env["CONFIG"]))]
            assert saved_name in cfg_names, f"saved key {saved_name} not in config {cfg_names}"

        rr = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert rr.returncode == 0, f"resume after {kp} failed:\n{rr.stdout}\n{rr.stderr}"
        _assert_all_servers_can_read_all_secrets(cdir, f"after resume from {kp}")
        _assert_modes_and_clean_temps(tmp, cdir, ["127.0.0.1", "127.0.0.2"])
        assert not pathlib.Path(env["STATE"]).exists(), f"state left after resume from {kp}"
        cstate = json.loads((cdir / "cluster.json").read_text(encoding="utf-8"))
        final_keys = [k["name"] for k in _parse_keys(pathlib.Path(env["CONFIG"]))]
        assert len(final_keys) == 1 and final_keys[0] != "key1"
        for ip in ("127.0.0.1", "127.0.0.2"):
            assert cstate["apiservers"][ip]["keys"] == final_keys
        assert all(s["key_name"] == final_keys[0] for s in cstate["etcd_secrets"].values())
        if kp == "before_save_1":
            assert final_keys[0] == saved_name, f"resumed run created different key {final_keys[0]} != {saved_name}"


def case_kill_before_save_1(texts: dict[str, str]) -> None:
    run_kill_point("before_save_1", texts)


def case_resume_phases(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-p0a-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        pathlib.Path(env["STATE"]).write_text("0 key-aborted\n", encoding="utf-8")
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode == 0, r.stderr
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 1
        _assert_all_servers_can_read_all_secrets(cdir, "p0a")

    with tempfile.TemporaryDirectory(prefix="r518-p0b-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(
            tmp,
            texts,
            masters=["127.0.0.1"],
            init_keys=[{"name": "key1", "secret": SECRET_1}, {"name": "key-mid", "secret": SECRET_MID}],
        )
        pathlib.Path(env["STATE"]).write_text("0 key-mid\n", encoding="utf-8")
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode == 0, r.stderr
        assert "Resuming interrupted rotation at phase 0" in r.stdout
        assert "before key=key1" in r.stdout and "after key=key-mid" in r.stdout
        assert _parse_keys(pathlib.Path(env["CONFIG"])) == [{"name": "key-mid", "secret": SECRET_MID}]
        _assert_all_servers_can_read_all_secrets(cdir, "p0b")

    for phase in range(1, 7):
        with tempfile.TemporaryDirectory(prefix=f"r518-p{phase}-") as td:
            tmp = pathlib.Path(td)
            if phase <= 2:
                keys = [{"name": "key1", "secret": SECRET_1}, {"name": "key-mid", "secret": SECRET_MID}]
                sec_key = "key1"
            elif phase <= 5:
                keys = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]
                sec_key = "key-mid" if phase == 5 else "key1"
            else:
                keys = [{"name": "key-mid", "secret": SECRET_MID}]
                sec_key = "key-mid"
            etcd = {
                "default/app-secret": {"key_name": sec_key, "stamp": ""},
                "kube-system/db-secret": {"key_name": sec_key, "stamp": ""},
            }
            script, _, env, cdir = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=keys, etcd_secrets=etcd)
            pathlib.Path(env["STATE"]).write_text(f"{phase} key-mid\n", encoding="utf-8")
            rp = _run(["bash", str(script), "127.0.0.1"], env)
            assert rp.returncode == 0, f"resume phase {phase} failed:\n{rp.stdout}\n{rp.stderr}"
            assert f"Resuming interrupted rotation at phase {phase}" in rp.stdout
            assert "after key=key-mid" in rp.stdout
            for done_step in range(1, phase + 1):
                assert f"STEP {done_step}:" not in rp.stdout, f"phase {phase} re-ran STEP {done_step}"
            for todo_step in range(phase + 1, 8):
                assert f"STEP {todo_step}:" in rp.stdout, f"phase {phase} skipped STEP {todo_step}"
            assert _parse_keys(pathlib.Path(env["CONFIG"])) == [{"name": "key-mid", "secret": SECRET_MID}]
            assert pathlib.Path(env["KEY_FILE"]).read_text(encoding="utf-8").strip() == SECRET_MID
            _assert_all_servers_can_read_all_secrets(cdir, f"resume phase {phase}")
            _assert_no_secrets(rp, [SECRET_1, SECRET_MID])


def case_c1_fail_and_empty_list(texts: dict[str, str]) -> None:
    dual = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]
    with tempfile.TemporaryDirectory(prefix="r518-c1-fail-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=dual)
        pathlib.Path(env["STATE"]).write_text("4 key-mid\n", encoding="utf-8")
        env["FAIL_LIST"] = "1"
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "C1: failed secret list must abort rotation"
        assert "Failed to list Secrets" in r.stderr, f"C1: failed secret list did not fail at list step:\n{r.stderr}"
        assert "STEP 6:" not in r.stdout
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 2, "C1: old key removed after failed list"

    with tempfile.TemporaryDirectory(prefix="r518-c1-empty-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=dual)
        pathlib.Path(env["STATE"]).write_text("4 key-mid\n", encoding="utf-8")
        env["EMPTY_LIST"] = "1"
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "C1: empty secret list must abort rotation"
        assert "Secret list is empty" in r.stderr, f"C1: empty secret list did not fail at list step:\n{r.stderr}"
        assert "STEP 6:" not in r.stdout
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 2, "C1: old key removed after empty list"


def case_c1_etcd_old_key_p4(texts: dict[str, str]) -> None:
    dual = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]
    with tempfile.TemporaryDirectory(prefix="r518-c1-oldetcd-p4-") as td:
        tmp = pathlib.Path(td)
        etcd = {
            "default/app-secret": {"key_name": "key-mid", "stamp": ""},
            "kube-system/db-secret": {"key_name": "key1", "stamp": ""},
        }
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=dual, etcd_secrets=etcd)
        pathlib.Path(env["STATE"]).write_text("4 key-mid\n", encoding="utf-8")
        cfile = pathlib.Path(env["CLUSTER_DIR"]) / "cluster.json"
        st = json.loads(cfile.read_text(encoding="utf-8"))
        st["apiservers"]["127.0.0.1"]["keys"] = ["key1", "key-mid"]
        cfile.write_text(json.dumps(st), encoding="utf-8")
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "C1: etcd secret under old key at phase 4 must fail verifier"
        assert "STEP 6:" not in r.stdout
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 2, "C1: old key removed at phase 4"


def case_c1_etcd_old_key_p5(texts: dict[str, str]) -> None:
    dual = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]
    with tempfile.TemporaryDirectory(prefix="r518-c1-oldetcd-p5-") as td:
        tmp = pathlib.Path(td)
        etcd = {
            "default/app-secret": {"key_name": "key-mid", "stamp": ""},
            "kube-system/db-secret": {"key_name": "key1", "stamp": ""},
        }
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=dual, etcd_secrets=etcd)
        pathlib.Path(env["STATE"]).write_text("5 key-mid\n", encoding="utf-8")
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "C1: etcd secret under old key at phase 5 must fail verifier"
        assert "STEP 6:" not in r.stdout
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 2, "C1: old key removed at phase 5"


def case_c1_list_and_etcd(texts: dict[str, str]) -> None:
    case_c1_fail_and_empty_list(texts)
    dual = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]
    with tempfile.TemporaryDirectory(prefix="r518-c1-partial-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=dual)
        pathlib.Path(env["STATE"]).write_text("4 key-mid\n", encoding="utf-8")
        env["FAIL_REPLACE_COUNT"] = "1"
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "C1: partial rewrite must abort rotation"
        assert "STEP 6:" not in r.stdout
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 2

    case_c1_etcd_old_key_p4(texts)
    case_c1_etcd_old_key_p5(texts)

    for env_flag in ("FAIL_ETCD_SCAN", "EMPTY_ETCD_SCAN", "DROP_ONE_ETCD_SECRET"):
        with tempfile.TemporaryDirectory(prefix="r518-c1-scan-") as td:
            tmp = pathlib.Path(td)
            etcd = {
                "default/app-secret": {"key_name": "key-mid", "stamp": ""},
                "kube-system/db-secret": {"key_name": "key-mid", "stamp": ""},
            }
            script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=dual, etcd_secrets=etcd)
            pathlib.Path(env["STATE"]).write_text("5 key-mid\n", encoding="utf-8")
            env[env_flag] = "1"
            r = _run(["bash", str(script), "127.0.0.1"], env)
            assert r.returncode != 0, f"C1: {env_flag} did not fail phase 5 resume gate"
            assert "STEP 6:" not in r.stdout
            assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 2

    with tempfile.TemporaryDirectory(prefix="r518-c1-compat-") as td:
        tmp = pathlib.Path(td)
        _, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=dual)
        vr = _run(["bash", env["VERIFY"], "--strict", "127.0.0.1"], env)
        assert vr.returncode == 0, f"verifier compat failed:\n{vr.stdout}\n{vr.stderr}"


def case_endpoint(texts: dict[str, str]) -> None:
    """The cluster endpoint goes away after a restart although the API server of the node is ready."""
    masters = ["127.0.0.1", "10.0.0.2", "10.0.0.3"]
    for down, ok in (("3", True), ("always", False)):
        with tempfile.TemporaryDirectory(prefix="r518-vip-") as td:
            script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=masters)
            env.update({"ENDPOINT_DOWN": down, "API_STABLE_COUNT": "4"})
            r = _run(["bash", str(script), *masters], env)
            assert (r.returncode == 0) is ok, f"endpoint down={down}: rc={r.returncode}\n{r.stderr[-600:]}"
            assert ok or ("did not stay ready" in r.stderr and "STEP 3:" not in r.stdout), "endpoint gone, but the rotation went on"
            _assert_all_servers_can_read_all_secrets(cdir, f"endpoint down={down}")


def case_h1_short_only(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-h1-short-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1", "127.0.0.2"])
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "H1: shorter IP list before phase 1 must be refused"
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 1


def case_h1_nodes(texts: dict[str, str]) -> None:
    case_h1_short_only(texts)

    with tempfile.TemporaryDirectory(prefix="r518-h1-p5-") as td:
        tmp = pathlib.Path(td)
        dual = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]
        etcd = {"default/app-secret": {"key_name": "key-mid", "stamp": ""}}
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1", "127.0.0.2"], init_keys=dual, etcd_secrets=etcd)
        pathlib.Path(env["STATE"]).write_text("5 key-mid\n", encoding="utf-8")
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "H1: shorter IP list before phase 6 must be refused"
        assert len(_parse_keys(pathlib.Path(env["CONFIG"]))) == 2

    with tempfile.TemporaryDirectory(prefix="r518-h1-order-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1", "127.0.0.2"])
        r = _run(["bash", str(script), "127.0.0.2", "127.0.0.1"], env)
        assert r.returncode != 0, "H1: local node not first must be refused"

    with tempfile.TemporaryDirectory(prefix="r518-h1-notlocal-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1", "127.0.0.2"])
        env["STUB_LOCAL_IP"] = "127.0.0.9"
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert r.returncode != 0, "H1: local node absent from list must be refused"

    with tempfile.TemporaryDirectory(prefix="r518-h1-extra-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1", "127.0.0.2"])
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2", "127.0.0.3"], env)
        assert r.returncode != 0, "H1: extra IP in list must be refused"

    with tempfile.TemporaryDirectory(prefix="r518-h1-dup-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.1"], env)
        assert r.returncode != 0, "H1: duplicate IP must be refused"

    with tempfile.TemporaryDirectory(prefix="r518-h1-fail-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        env["FAIL_NODES"] = "1"
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0, "H1: unreadable control-plane node list must be refused"


def case_h2_flock(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-h2-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        pathlib.Path(env["STATE"]).write_text("bad-state\n", encoding="utf-8")
        lock_path = pathlib.Path(env["LOCK_FILE"])
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "w", encoding="utf-8") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                r = _run(["bash", str(script), "127.0.0.1"], env)
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)
        assert r.returncode != 0, "H2: concurrent run succeeded while lock was held"
        assert "already running" in (r.stdout + r.stderr).lower() or "lock" in (r.stdout + r.stderr).lower(), (
            f"H2: expected clear lock message before reading state, got:\n{r.stdout}\n{r.stderr}"
        )


def case_m1_empty_drop(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-m1-empty-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts, masters=["127.0.0.1", "127.0.0.2"])
        remote_cfg = cdir / "nodes" / "127.0.0.2" / "encryption-config.yaml"
        remote_key = cdir / "nodes" / "127.0.0.2" / "encryption-key"
        before_cfg = remote_cfg.read_text(encoding="utf-8")
        before_key = remote_key.read_text(encoding="utf-8")
        env["DROP_SSH_FOR"] = "127.0.0.2"
        env["DROP_SSH_MODE"] = "empty"
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert r.returncode != 0, "M1: dropped ssh (empty) did not fail"
        assert remote_cfg.read_text(encoding="utf-8") == before_cfg, "M1: remote config corrupted on ssh drop"
        assert remote_key.read_text(encoding="utf-8") == before_key, "M1: remote key corrupted on ssh drop"
        leftovers = [x.name for x in (cdir / "nodes" / "127.0.0.2").iterdir() if x.name.startswith(".")]
        assert not leftovers, f"M1: remote temp files leaked: {leftovers}"


def case_m2_stale_only(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-m2-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        ndir = cdir / "nodes" / "127.0.0.1"
        stale_cfg = ndir / ".encryption-config.stale1"
        stale_key = ndir / ".encryption-key.stale2"
        stale_cfg.write_text("stale\n", encoding="utf-8")
        stale_key.write_text("stale\n", encoding="utf-8")
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode == 0, r.stderr
        assert not stale_cfg.exists() and not stale_key.exists(), "M2: stale temp files were not cleaned up"


def case_m1_m2_temps(texts: dict[str, str]) -> None:
    case_m1_empty_drop(texts)
    with tempfile.TemporaryDirectory(prefix="r518-m1-partial-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts, masters=["127.0.0.1", "127.0.0.2"])
        remote_cfg = cdir / "nodes" / "127.0.0.2" / "encryption-config.yaml"
        remote_key = cdir / "nodes" / "127.0.0.2" / "encryption-key"
        before_cfg = remote_cfg.read_text(encoding="utf-8")
        before_key = remote_key.read_text(encoding="utf-8")
        env["DROP_SSH_FOR"] = "127.0.0.2"
        env["DROP_SSH_MODE"] = "partial"
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert r.returncode != 0, "M1: dropped ssh (partial) did not fail"
        assert remote_cfg.read_text(encoding="utf-8") == before_cfg, "M1: remote config corrupted on ssh drop"
        assert remote_key.read_text(encoding="utf-8") == before_key, "M1: remote key corrupted on ssh drop"
        leftovers = [x.name for x in (cdir / "nodes" / "127.0.0.2").iterdir() if x.name.startswith(".")]
        assert not leftovers, f"M1: remote temp files leaked: {leftovers}"
    case_m2_stale_only(texts)


def case_m3_nonroot_only(texts: dict[str, str]) -> None:
    if os.geteuid() != 0:
        with tempfile.TemporaryDirectory(prefix="r518-m3-readable-") as td:
            tmp = pathlib.Path(td)
            _, real_script, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
            rd = _run(["bash", str(real_script), "--dry-run", "127.0.0.1"], env)
            assert rd.returncode != 0 and "sudo" in rd.stderr, (
                f"M3: non-root --dry-run must require sudo:\n{rd.stdout}\n{rd.stderr}"
            )
            assert "Starting new rotation" not in rd.stdout


def case_m3_and_dry_run(texts: dict[str, str]) -> None:
    case_m3_nonroot_only(texts)
    if os.geteuid() != 0:
        with tempfile.TemporaryDirectory(prefix="r518-m3-nonroot-") as td:
            tmp = pathlib.Path(td)
            _, real_script, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
            sdir = pathlib.Path(env["STATE"]).parent
            pathlib.Path(env["STATE"]).write_text("4 key-mid\n", encoding="utf-8")
            sdir.chmod(0o000)
            try:
                rd = _run(["bash", str(real_script), "--dry-run", "127.0.0.1"], env)
            finally:
                sdir.chmod(0o700)
            assert rd.returncode != 0, f"M3: non-root --dry-run succeeded despite unreadable state:\n{rd.stdout}"
            assert "Starting new rotation" not in rd.stdout, "M3: non-root --dry-run falsely announced new rotation"

    for label, init_state, init_keys, expect_text, expect_before, expect_after, expect_step_start in (
        ("fresh", None, [{"name": "key1", "secret": SECRET_1}], "Starting new rotation", "key1", None, 1),
        ("finished-p7", "7 key1\n", [{"name": "key1", "secret": SECRET_1}], "Starting new rotation", "key1", None, 1),
        (
            "resumed-p3",
            "3 key-mid\n",
            [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}],
            "Resuming interrupted rotation at phase 3",
            "key1",
            "key-mid",
            4,
        ),
    ):
        with tempfile.TemporaryDirectory(prefix=f"r518-dry-{label}-") as td:
            tmp = pathlib.Path(td)
            script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=init_keys)
            cfg = pathlib.Path(env["CONFIG"])
            state = pathlib.Path(env["STATE"])
            kfile = pathlib.Path(env["KEY_FILE"])
            staged = pathlib.Path(env["STAGE_CONFIG"])
            before_cfg = cfg.read_text(encoding="utf-8")
            before_key = kfile.read_text(encoding="utf-8")
            if init_state is not None:
                state.write_text(init_state, encoding="utf-8")
            rd = _run(["bash", str(script), "--dry-run", "127.0.0.1"], env)
            assert rd.returncode == 0, f"dry-run {label} failed: {rd.stderr}"
            assert expect_text in rd.stdout, f"dry-run {label} missing {expect_text!r}:\n{rd.stdout}"
            assert f"before key={expect_before}" in rd.stdout
            after_k = _extract_after_key(rd.stdout)
            if expect_after is not None:
                assert after_k == expect_after
            else:
                assert after_k and after_k != expect_before
            for s in range(expect_step_start, 8):
                assert f"STEP {s}:" in rd.stdout
            last = rd.stdout.strip().splitlines()[-1]
            assert "complete" not in last and after_k not in last and "nothing was changed" in last, f"D3: {last}"
            assert cfg.read_text(encoding="utf-8") == before_cfg
            assert kfile.read_text(encoding="utf-8") == before_key
            if init_state is None:
                assert not state.exists(), "dry-run created state file"
            else:
                assert state.read_text(encoding="utf-8") == init_state
            assert not staged.exists()
            _assert_no_secrets(rd, [SECRET_1, SECRET_MID])


def case_invalid_states_and_l3(texts: dict[str, str]) -> None:
    for bad_state in ("", "   \n", "8 key1\n", "abc key1\n", "3\n", "7\n", "3 key1 extra\n"):
        with tempfile.TemporaryDirectory(prefix="r518-bad-") as td:
            tmp = pathlib.Path(td)
            script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
            cfg = pathlib.Path(env["CONFIG"])
            state = pathlib.Path(env["STATE"])
            orig = cfg.read_text(encoding="utf-8")
            state.write_text(bad_state, encoding="utf-8")
            rb = _run(["bash", str(script), "127.0.0.1"], env)
            assert rb.returncode != 0, f"invalid state {bad_state!r} did not fail"
            assert cfg.read_text(encoding="utf-8") == orig
            assert state.read_text(encoding="utf-8") == bad_state

    with tempfile.TemporaryDirectory(prefix="r518-miss-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        cfg = pathlib.Path(env["CONFIG"])
        orig = cfg.read_text(encoding="utf-8")
        pathlib.Path(env["STATE"]).write_text("3 key-missing\n", encoding="utf-8")
        rm = _run(["bash", str(script), "127.0.0.1"], env)
        assert rm.returncode != 0
        assert cfg.read_text(encoding="utf-8") == orig

    with tempfile.TemporaryDirectory(prefix="r518-l3-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts, masters=["127.0.0.1"])
        cfg = pathlib.Path(env["CONFIG"])
        orig = cfg.read_text(encoding="utf-8")
        src = script.read_text(encoding="utf-8")
        fn_start = src.index("\nstep()")
        fn_end = src.index("\nif (( DRY_RUN == 0 )); then", fn_start)
        fn_lib = tmp / "fns.sh"
        # Strip validate_control_planes call if any; here only function definitions sit between step() and DRY_RUN check.
        fn_lib.write_text("umask 077\n" + src[fn_start:fn_end], encoding="utf-8")
        for mode, expect_msg in (
            ("promote", "refusing to promote: target key"),
            ("remove-old", "refusing to remove old keys: target key"),
        ):
            cmd = (
                f'set -euo pipefail; CONFIG={env["CONFIG"]!r}; KEY_FILE={env["KEY_FILE"]!r}; '
                f'STAGE_CONFIG={env["STAGE_CONFIG"]!r}; DRY_RUN=0; NEW_KEY_NAME=key-missing; '
                f'source {str(fn_lib)!r}; mutate_config {mode} {SECRET_MID!r}'
            )
            res = _run(["bash", "-c", cmd], env)
            assert res.returncode != 0, f"mutate_config {mode} succeeded when target key missing"
            assert expect_msg in res.stderr, f"mutate_config {mode} did not report missing key guard: {res.stderr}"
            assert cfg.read_text(encoding="utf-8") == orig
            leftovers = [x.name for x in (cdir / "nodes" / "127.0.0.1").iterdir() if x.name.startswith(".")]
            assert not leftovers, f"M2: temp files left after failed mutate_config {mode}: {leftovers}"


def case_single_rotation_checks(texts: dict[str, str]) -> None:
    """Fast 1-rotation 2-master check for promote, atomic rename, 0600 mode, and local SSH skip."""
    with tempfile.TemporaryDirectory(prefix="r518-one-") as td:
        tmp = pathlib.Path(td)
        script, _, env, cdir = _setup_cluster(tmp, texts)
        cfg = pathlib.Path(env["CONFIG"])
        kfile = pathlib.Path(env["KEY_FILE"])
        log = pathlib.Path(env["STUB_LOG"])
        cfg_link = tmp / "orig_cfg_link"
        os.link(cfg, cfg_link)
        orig_cfg_text = cfg.read_text(encoding="utf-8")
        orig_cfg_ino = cfg.stat().st_ino
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert r.returncode == 0, f"rotation failed:\n{r.stdout}\n{r.stderr}"
        assert cfg.stat().st_ino != orig_cfg_ino and cfg_link.read_text(encoding="utf-8") == orig_cfg_text, (
            "config was overwritten in place instead of atomically renamed"
        )
        _assert_all_servers_can_read_all_secrets(cdir, "after single rotation")
        _assert_modes_and_clean_temps(tmp, cdir, ["127.0.0.1", "127.0.0.2"])
        ssh_lines = [ln for ln in log.read_text(encoding="utf-8").splitlines() if ln.startswith("sshpass ")]
        assert not any("@127.0.0.1 " in ln and ("encryption-config" in ln or "tee" in ln) for ln in ssh_lines)
        assert not pathlib.Path(env["STATE"]).exists(), "state file left behind"
        assert "before key=key1" in r.stdout and _extract_after_key(r.stdout) != "key1"


def case_resume_p3_only(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-p3only-") as td:
        tmp = pathlib.Path(td)
        keys = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=keys)
        pathlib.Path(env["STATE"]).write_text("3 key-mid\n", encoding="utf-8")
        rp = _run(["bash", str(script), "127.0.0.1"], env)
        assert rp.returncode == 0, rp.stderr
        assert "Resuming interrupted rotation at phase 3" in rp.stdout


DUAL = [{"name": "key-mid", "secret": SECRET_MID}, {"name": "key1", "secret": SECRET_1}]


def _key_names(cdir: pathlib.Path, ip: str) -> list[str]:
    return [k["name"] for k in _parse_keys(cdir / "nodes" / ip / "encryption-config.yaml")]


def _n1_stop(texts: dict[str, str], masters: list[str], kp: str, bad_flags: tuple[str, ...]) -> None:
    """A stop between the rename of remove-old and save_phase 6 leaves master-1 with one key, the peers with two."""
    with tempfile.TemporaryDirectory(prefix="r518-n1-") as td:
        script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=masters)
        label = f"{kp} with {len(masters)} masters"
        rk = _run(["bash", str(script), *masters], {**env, "KILL_AT": kp})
        assert rk.returncode != 0, f"kill point {label} did not trigger"
        assert pathlib.Path(env["STATE"]).read_text(encoding="utf-8").startswith("5 "), label
        assert len(_key_names(cdir, masters[0])) == 1, label
        assert all(len(_key_names(cdir, ip)) == 2 for ip in masters[1:]), label
        _assert_all_servers_can_read_all_secrets(cdir, f"at {label}")

        for flag in bad_flags:
            bad = _run(["bash", str(script), *masters], {**env, flag: "1"})
            assert bad.returncode != 0, f"{label}: resume with {flag} succeeded"
            assert "old key remains available" not in bad.stderr, f"{label}: false message:\n{bad.stderr}"
            assert "no longer in the encryption config of this node" in bad.stderr, bad.stderr
            assert all(len(_key_names(cdir, ip)) == 2 for ip in masters[1:]), label

        rr = _run(["bash", str(script), *masters], env)
        assert rr.returncode == 0, f"resume after {label} failed:\n{rr.stdout}\n{rr.stderr}"
        final = _key_names(cdir, masters[0])
        assert len(final) == 1 and all(_key_names(cdir, ip) == final for ip in masters), label
        _assert_all_servers_can_read_all_secrets(cdir, f"after resume from {label}")


def case_n1_two_masters(texts: dict[str, str]) -> None:
    _n1_stop(texts, ["127.0.0.1", "127.0.0.2"], "after_config_mv", ("FAIL_ETCD_SCAN", "FAIL_LIST"))


def case_n1_three_masters(texts: dict[str, str]) -> None:
    _n1_stop(texts, ["127.0.0.1", "127.0.0.2", "127.0.0.3"], "before_save_6", ())


def case_n2_no_secret_tempfile(texts: dict[str, str]) -> None:
    """bash writes a large here-string to a temporary file: no consumer may get Secret content on a regular file."""
    with tempfile.TemporaryDirectory(prefix="r518-n2-") as td:
        tmp = pathlib.Path(td)
        script, _, env, _ = _setup_cluster(tmp, texts, masters=["127.0.0.1"], init_keys=DUAL,
                                           etcd_secrets={"default/app-secret": {"key_name": "key-mid", "stamp": ""}})
        hits = tmp / "plaintext-on-disk"
        (tmp / "bin").mkdir()
        env["PATH"] = f"{tmp / 'bin'}:{env['PATH']}"
        write_exe(tmp / "bin" / "python3", f"""#!{sys.executable}
import os, stat, sys
if stat.S_ISREG(os.fstat(0).st_mode):
    with open(0, "rb", closefd=False) as f:
        if b"CANARY" in f.read():
            open({str(hits)!r}, "a").write(" ".join(sys.argv[1:])[:120] + "\\n")
    os.lseek(0, 0, os.SEEK_SET)
os.execv({sys.executable!r}, [{sys.executable!r}] + sys.argv[1:])
""")
        # Above 64 KiB, so that bash 5 also uses a file and not a pipe; bash 3.2 always uses a file.
        env["SECRET_CANARY"] = "CANARY" * 20000
        for state in ("4 key-mid\n", "5 key-mid\n"):
            pathlib.Path(env["STATE"]).write_text(state, encoding="utf-8")
            pathlib.Path(env["CONFIG"]).write_text(yaml.safe_dump({"resources": [{"resources": ["secrets"], "providers": [
                {"aescbc": {"keys": DUAL}}, {"identity": {}}]}]}), encoding="utf-8")
            r = _run(["bash", str(script), "127.0.0.1"], env)
            assert r.returncode == 0, f"resume {state!r} failed:\n{r.stderr[-800:]}"
            assert not hits.exists(), f"N2: Secret content reached a file from bash:\n{hits.read_text()}"


def case_n3_deleted_and_created(texts: dict[str, str]) -> None:
    etcd = {f"default/s{i}": {"key_name": "key1", "stamp": ""} for i in range(3)}
    for flag, created in (("DELETE_ON_GET", "0"), ("DELETE_ON_REPLACE", "1")):
        with tempfile.TemporaryDirectory(prefix="r518-n3-") as td:
            script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"], init_keys=DUAL,
                                                  etcd_secrets=copy.deepcopy(etcd),
                                                  server_keys={"127.0.0.1": ["key-mid", "key1"]})
            pathlib.Path(env["STATE"]).write_text("4 key-mid\n", encoding="utf-8")
            r = _run(["bash", str(script), "127.0.0.1"], {**env, flag: "default/s1", "CREATE_ON_REPLACE": created})
            assert r.returncode == 0, f"N3 {flag}: rc={r.returncode}\n{r.stdout}\n{r.stderr[-800:]}"
            assert "Traceback" not in r.stderr, r.stderr
            assert "2 Secrets rewritten, 1 deleted meanwhile" in r.stdout, r.stdout
            assert _key_names(cdir, "127.0.0.1") == ["key-mid"]
            _assert_all_servers_can_read_all_secrets(cdir, f"N3 {flag}")


def case_n4_endpoint_kubeconfig(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-n4-") as td:
        script, _, env, _ = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"])
        env.update({"KUBECONFIG": str(pathlib.Path(td) / "local.conf"), "KUBECONFIG_IS_LOCAL": "1", "ENDPOINT_DOWN": "always"})
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode != 0 and "did not stay ready" in r.stderr, (
            f"N4: a local KUBECONFIG answered for the dead cluster endpoint: rc={r.returncode}\n{r.stderr[-600:]}"
        )
        assert "STEP 3:" not in r.stdout


def case_n5_new_control_plane(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-n5-cp-") as td:
        script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1", "127.0.0.2"])
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], {**env, "CP_JOINS": "1"})
        assert r.returncode != 0 and "STEP 6:" not in r.stdout, f"N5: a control plane joined, old key removed:\n{r.stdout}"
        assert len(_key_names(cdir, "127.0.0.1")) == 2


def case_n5_exit_trap(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-n5-trap-") as td:
        script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"])
        r = _run(["bash", str(script), "127.0.0.1"], {**env, "FAIL_YQ_I": "1"})
        assert r.returncode != 0
        leftovers = [x.name for x in (cdir / "nodes" / "127.0.0.1").iterdir() if x.name.startswith(".")]
        assert not leftovers, f"N5: temp files with key material left after a failed run: {leftovers}"


def case_n5_strict(texts: dict[str, str]) -> None:
    for phase in ("4", "5"):
        with tempfile.TemporaryDirectory(prefix="r518-n5-strict-") as td:
            script, _, env, cdir = _setup_cluster(
                pathlib.Path(td), texts, masters=["127.0.0.1", "127.0.0.2"], init_keys=DUAL,
                etcd_secrets={"default/app-secret": {"key_name": "key-mid", "stamp": ""}})
            pathlib.Path(env["STATE"]).write_text(f"{phase} key-mid\n", encoding="utf-8")
            r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], {**env, "FAIL_SSH_HASH_FOR": "127.0.0.2"})
            assert r.returncode != 0 and "STEP 6:" not in r.stdout, f"N5: unchecked peer at phase {phase}:\n{r.stdout}"
            assert len(_key_names(cdir, "127.0.0.1")) == 2


def case_n6_peer_stale(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-n6-") as td:
        script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1", "127.0.0.2"])
        stale = [cdir / "nodes" / "127.0.0.2" / n for n in (".encryption-config.stale1", ".encryption-key.stale2")]
        for p in stale:
            p.write_text("stale\n", encoding="utf-8")
        r = _run(["bash", str(script), "127.0.0.1", "127.0.0.2"], env)
        assert r.returncode == 0, r.stderr
        assert not any(p.exists() for p in stale), "N6: stale key material left on a peer"


def case_n7_ip_fallback(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-n7-") as td:
        script, _, env, _ = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"])
        env.update({"NO_HOSTNAME_I": "1", "STUB_IP_ADDRS": "10.9.9.9/24 127.0.0.1/8 10.8.8.8/24"})
        r = _run(["bash", str(script), "--dry-run", "127.0.0.1"], env)
        assert r.returncode == 0, f"N7: local address from `ip` not recognised:\n{r.stderr}"


def case_preflight(texts: dict[str, str]) -> None:
    """A wrong hostname or an unreadable etcd stops the run before anything changed."""
    for flags in ({"STUB_HOSTNAME": "other-name"}, {"FAIL_ETCD_SCAN": "1"}, {"EMPTY_ETCD_SCAN": "1"}):
        with tempfile.TemporaryDirectory(prefix="r518-pre-") as td:
            script, _, env, _ = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"])
            cfg = pathlib.Path(env["CONFIG"])
            before = cfg.read_text(encoding="utf-8")
            r = _run(["bash", str(script), "127.0.0.1"], {**env, **flags})
            assert r.returncode != 0, f"preflight {flags}: rc=0"
            assert "STEP 1:" not in r.stdout, f"preflight {flags}: the run started:\n{r.stdout}"
            assert cfg.read_text(encoding="utf-8") == before and not pathlib.Path(env["STATE"]).exists(), flags


def _leave_rotation_file(cdir: pathlib.Path, ip: str) -> pathlib.Path:
    """The state after a node lost power between the two renames of restart_one: the kubelet runs `.rotation`."""
    manifest = cdir / "nodes" / ip / "kube-apiserver.yaml"
    manifest.rename(manifest.parent / "kube-apiserver.yaml.rotation")
    cfile = cdir / "cluster.json"
    state = json.loads(cfile.read_text(encoding="utf-8"))
    state["apiservers"][ip]["file"] = "kube-apiserver.yaml.rotation"
    cfile.write_text(json.dumps(state), encoding="utf-8")
    return manifest


def _d1_leftover(texts: dict[str, str], broken: str) -> None:
    masters = ["127.0.0.1", "127.0.0.2"]
    with tempfile.TemporaryDirectory(prefix="r518-d1-") as td:
        script, _, env, cdir = _setup_cluster(
            pathlib.Path(td), texts, masters=masters, init_keys=DUAL[::-1],
            server_keys={ip: ["key1"] for ip in masters})
        pathlib.Path(env["STATE"]).write_text("1 key-mid\n", encoding="utf-8")
        manifest = _leave_rotation_file(cdir, broken)
        # Stop at the first restart after the rollout of phase 2: the leftover server must run the new config by then.
        rk = _run(["bash", str(script), *masters], {**env, "KILL_AT": "at_phase_3"})
        state_file = pathlib.Path(env["STATE"])
        assert state_file.exists() and state_file.read_text(encoding="utf-8").startswith("3 "), (
            f"D1 {broken}: the rollout did not finish:\n{rk.stdout}\n{rk.stderr[-600:]}"
        )
        state = json.loads((cdir / "cluster.json").read_text(encoding="utf-8"))
        for ip in masters:
            assert sorted(state["apiservers"][ip]["keys"]) == ["key-mid", "key1"], (
                f"D1 {broken}: {ip} still runs the container from before the restart: {state['apiservers'][ip]}"
            )
        assert "left by an interrupted restart" in rk.stdout, rk.stdout
        assert manifest.exists() and not (manifest.parent / "kube-apiserver.yaml.rotation").exists()
        rr = _run(["bash", str(script), *masters], env)
        assert rr.returncode == 0, f"D1 {broken}: resume failed:\n{rr.stderr[-600:]}"
        _assert_all_servers_can_read_all_secrets(cdir, f"D1 {broken}")


def case_d1_leftover_local(texts: dict[str, str]) -> None:
    _d1_leftover(texts, "127.0.0.1")


def case_d1_leftover_peer(texts: dict[str, str]) -> None:
    _d1_leftover(texts, "127.0.0.2")


def case_d1_both_neither_trap(texts: dict[str, str]) -> None:
    for label, expect in (("both", "exist and the kubelet runs both"), ("neither", ".rotation exists")):
        with tempfile.TemporaryDirectory(prefix="r518-d1-") as td:
            script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"])
            manifest = pathlib.Path(env["MANIFEST"])
            other = manifest.parent / "kube-apiserver.yaml.rotation"
            if label == "both":
                other.write_text("stale\n", encoding="utf-8")
            else:
                manifest.unlink()
            before = {p.name: p.read_text(encoding="utf-8") for p in (manifest, other) if p.exists()}
            r = _run(["bash", str(script), "127.0.0.1"], env)
            assert r.returncode != 0 and expect in r.stderr, f"D1 {label}: rc={r.returncode}\n{r.stderr[-600:]}"
            assert {p.name: p.read_text(encoding="utf-8") for p in (manifest, other) if p.exists()} == before, label
    # Without the id of the running container an API server with the old config would pass as the new one.
    with tempfile.TemporaryDirectory(prefix="r518-d1-crictl-") as td:
        script, _, env, _ = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"])
        manifest = pathlib.Path(env["MANIFEST"])
        left = manifest.rename(manifest.parent / "kube-apiserver.yaml.rotation")
        r = _run(["bash", str(script), "127.0.0.1"], {**env, "FAIL_CRICTL": "1"})
        assert r.returncode != 0 and "crictl cannot list" in r.stderr, f"D1 crictl: rc={r.returncode} {r.stderr[-400:]}"
        assert left.exists() and not manifest.exists(), "D1: a restart without a container id changed the manifest"
    with tempfile.TemporaryDirectory(prefix="r518-d1-trap-") as td:
        script, _, env, cdir = _setup_cluster(pathlib.Path(td), texts, masters=["127.0.0.1"])
        manifest = pathlib.Path(env["MANIFEST"])
        r = _run(["bash", str(script), "127.0.0.1"], {**env, "FAIL_SLEEP": "1"})
        assert r.returncode != 0
        assert manifest.exists() and not (manifest.parent / "kube-apiserver.yaml.rotation").exists(), (
            "D1: a restart that failed after the first rename left the manifest renamed"
        )


def case_d1_verify_at_phase_5(texts: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="r518-d1-p5-") as td:
        script, _, env, cdir = _setup_cluster(
            pathlib.Path(td), texts, masters=["127.0.0.1"], init_keys=DUAL,
            etcd_secrets={"default/app-secret": {"key_name": "key-mid", "stamp": ""}})
        pathlib.Path(env["STATE"]).write_text("5 key-mid\n", encoding="utf-8")
        manifest = _leave_rotation_file(cdir, "127.0.0.1")
        r = _run(["bash", str(script), "127.0.0.1"], env)
        assert r.returncode == 0, f"D1: resume at phase 5 with a leftover manifest:\n{r.stdout[-900:]}\n{r.stderr[-400:]}"
        assert manifest.exists()


def case_reg_and_doc(texts: dict[str, str]) -> None:
    reg_active = "\n".join(line for line in texts["reg"].splitlines() if not line.lstrip().startswith("#"))
    assert re.search(r"^\s*check R518\s", reg_active, re.M) and "check-etcd-key-rotation.py --mutation-verify" in reg_active, (
        f"{REG} must register R518 with check-etcd-key-rotation.py --mutation-verify"
    )
    assert re.search(r"^R518\t", texts["heavy"], re.M), f"{HEAVY} must list R518"
    doc = texts["doc"]
    for needle, desc in (
        ("encryption-config.yaml", "key name / config check in runbook"),
        ("sha256sum", "config/key SHA-256 comparison in runbook"),
        ("etcd-encryption-check.sh", "verifier reference in runbook"),
        ("--require-key", "verifier --require-key proof in runbook"),
        ("InternalIP", "complete control-plane IP list rule in runbook"),
        ("#1178", "separate key backup reminder (#1178) in runbook"),
    ):
        assert needle in doc, f"{DOC} missing {desc} ({needle!r})"


BASE_CASES = [
    ("two-rotations", case_two_rotations),
    ("collision-and-p7", case_collision_and_p7),
    *[(f"kp-{kp}", lambda t, kp=kp: run_kill_point(kp, t)) for kp in KILL_POINTS],
    ("resume-phases", case_resume_phases),
    ("c1-list-and-etcd", case_c1_list_and_etcd),
    ("h1-nodes", case_h1_nodes),
    ("endpoint", case_endpoint),
    ("h2-flock", case_h2_flock),
    ("m1-m2-temps", case_m1_m2_temps),
    ("m3-and-dry-run", case_m3_and_dry_run),
    ("invalid-states-and-l3", case_invalid_states_and_l3),
    ("reg-and-doc", case_reg_and_doc),
    ("n1-two-masters", case_n1_two_masters),
    ("n1-three-masters", case_n1_three_masters),
    ("n2-no-secret-tempfile", case_n2_no_secret_tempfile),
    ("n3-deleted-and-created", case_n3_deleted_and_created),
    ("n4-endpoint-kubeconfig", case_n4_endpoint_kubeconfig),
    ("n5-new-control-plane", case_n5_new_control_plane),
    ("n5-exit-trap", case_n5_exit_trap),
    ("n5-strict", case_n5_strict),
    ("n6-peer-stale", case_n6_peer_stale),
    ("n7-ip-fallback", case_n7_ip_fallback),
    ("preflight", case_preflight),
    ("d1-leftover-local", case_d1_leftover_local),
    ("d1-leftover-peer", case_d1_leftover_peer),
    ("d1-both-neither-trap", case_d1_both_neither_trap),
    ("d1-verify-at-phase-5", case_d1_verify_at_phase_5),
]


MUTATIONS = [
    ("endpoint not awaited", "rotate", 'restart_one "$ip"; wait_endpoint; done', 'restart_one "$ip"; done', case_endpoint),
    ("one answer of the endpoint is enough", "rotate", "(( ok >= want )) && return 0", "(( ok >= 1 )) && return 0", case_endpoint),
    (
        "restore old behaviour (keep phase 7 and never clear state)",
        "rotate",
        "  if (( PHASE == 7 )); then\n",
        "  if (( 0 )); then\n",
        case_two_rotations,
    ),
    (
        "only clear state at end without handling existing phase 7 state",
        "rotate",
        "  if (( PHASE == 7 )); then\n",
        "  if (( 0 )); then\n",
        case_collision_and_p7,
    ),
    (
        "key name collision (fixed name on same-second run)",
        "rotate",
        '    suffix="$(python3 -c \'import secrets; print(secrets.token_hex(4))\')"',
        '    printf "key-%s\\n" "$(date +%s)"; return 0; suffix="unused"',
        case_collision_and_p7,
    ),
    (
        "state file left behind after clean rotation",
        "rotate",
        '  sudo rm -f "$STATE"\n',
        "  true\n",
        case_single_rotation_checks,
    ),
    (
        "no before/after key names in output",
        "rotate",
        'echo "Starting new rotation: before key=$BEFORE_KEY_NAME, after key=$NEW_KEY_NAME"',
        'echo "Starting new rotation"',
        case_single_rotation_checks,
    ),
    (
        "no resume message in output",
        "rotate",
        'echo "Resuming interrupted rotation at phase $PHASE: before key=$BEFORE_KEY_NAME, after key=$NEW_KEY_NAME"',
        'echo "Continuing"',
        case_resume_p3_only,
    ),
    (
        "dry-run writes state file",
        "rotate",
        "  (( DRY_RUN )) && return 0",
        "  :",
        case_m3_and_dry_run,
    ),
    (
        "empty state file ignored instead of failing",
        "rotate",
        '[[ "$PHASE" =~ ^[0-7]$ && -z "$extra" ]] || { echo "invalid rotation state file: $STATE" >&2; exit 1; }',
        '[[ "$PHASE" =~ ^[0-7]$ && -z "$extra" ]] || PHASE=0',
        case_invalid_states_and_l3,
    ),
    (
        "promote does nothing",
        "rotate",
        "NEW_KEY_NAME=\"$new_name\" yq -i '(.resources[] | select(.resources | contains([\"secrets\"])) | .providers[] | select(has(\"aescbc\")) | .aescbc.keys) |= (map(select(.name == strenv(NEW_KEY_NAME))) + map(select(.name != strenv(NEW_KEY_NAME))))' \"$tmp_cfg\"",
        "true",
        case_single_rotation_checks,
    ),
    (
        "missing-key guard of remove-old dropped",
        "rotate",
        '    if ! NEW_KEY_NAME="$new_name" yq -e \'.resources[] | select(.resources | contains(["secrets"])) | .providers[] | select(has("aescbc")) | .aescbc.keys[] | select(.name == strenv(NEW_KEY_NAME))\' "$tmp_cfg" >/dev/null 2>&1; then\n      rm -f "$tmp_cfg"\n      TMP_CFG=""\n      echo "refusing to remove old keys: target key $new_name not found in $CONFIG" >&2\n      return 1\n    fi',
        "    if false; then\n      return 1\n    fi",
        case_invalid_states_and_l3,
    ),
    (
        "promote succeeds when new key is missing (L3)",
        "rotate",
        'echo "refusing to promote: target key $new_name not found in $CONFIG" >&2\n      return 1',
        "true",
        case_invalid_states_and_l3,
    ),
    (
        "constant rewrite stamp",
        "rotate",
        'rotation_stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
        'rotation_stamp="2026-01-01T00:00:00Z"',
        case_two_rotations,
    ),
    (
        "key name not saved before add",
        "rotate",
        "      save_key_name\n",
        "      true\n",
        case_kill_before_save_1,
    ),
    (
        "config overwritten in place instead of renamed",
        "rotate",
        '  mv -f "$tmp_cfg" "$CONFIG"\n',
        '  cat "$tmp_cfg" > "$CONFIG"; rm -f "$tmp_cfg"\n',
        case_single_rotation_checks,
    ),
    (
        "temporary config mode 0644",
        "rotate",
        '  chmod 600 "$tmp_cfg"\n',
        '  chmod 644 "$tmp_cfg"\n',
        case_single_rotation_checks,
    ),
    (
        "C1: failed or empty secret list ignored",
        "rotate",
        '  [[ -n "$lines" ]] || {',
        "  true || {",
        case_c1_fail_and_empty_list,
    ),
    (
        "C1: verifier ignores --require-key and only checks k8s:enc:",
        "verify",
        "if not v.startswith(req):",
        "if False:",
        case_c1_etcd_old_key_p4,
    ),
    (
        "C1: phase 5 resume skips etcd verification before phase 6",
        "rotate",
        "elif (( PHASE == 5 )) && (( DRY_RUN == 0 )); then",
        "elif (( 0 )); then",
        case_c1_etcd_old_key_p5,
    ),
    (
        "H1: shorter IP list accepted",
        "rotate",
        'validate_control_planes "before phase 1"\n',
        "true\n",
        case_h1_short_only,
    ),
    (
        "H2: flock lock skipped",
        "rotate",
        "  if ! flock -n 9; then\n",
        "  if false; then\n",
        case_h2_flock,
    ),
    (
        "M1: local node written over ssh",
        "rotate",
        '  if is_local_ip "$ip"; then\n',
        "  if false; then\n",
        case_single_rotation_checks,
    ),
    (
        "M1: remote sync writes canonical config in place without temp file",
        "rotate",
        'sudo tee \\"\\$tmp_cfg\\"',
        "sudo tee '$CONFIG'",
        case_m1_empty_drop,
    ),
    (
        "M2: stale temp files not cleaned on startup",
        "rotate",
        "'.encryption-config.*'",
        "'.never-match.*'",
        case_m2_stale_only,
    ),
    (
        "M3: non-root --dry-run allowed",
        "rotate",
        "if (( EUID != 0 )); then",
        "if (( EUID != 0 && DRY_RUN == 0 )); then",
        case_m3_nonroot_only,
    ),
    (
        "N1: resume after a half-done removal wants equal config files",
        "rotate",
        '    verify_rotation "${MASTERS[0]}"\n',
        '    verify_rotation "${MASTERS[@]}"\n',
        case_n1_two_masters,
    ),
    (
        "N1: old key reported as available after it left this node",
        "rotate",
        '    OLD_KEY_NOTE="the old key is no longer',
        '    UNUSED_NOTE="the old key is no longer',
        case_n1_two_masters,
    ),
    (
        "N2: Secret list through a here-string",
        "rotate",
        """  kubectl get secrets --all-namespaces -o json | python3 -c \'import json,sys; items=json.load(sys.stdin).get("items"); assert isinstance(items, list); [print(x["metadata"]["namespace"]+"\\t"+x["metadata"]["name"]) for x in items]\'\n""",
        """  python3 -c \'import json,sys; items=json.load(sys.stdin).get("items"); assert isinstance(items, list); [print(x["metadata"]["namespace"]+"\\t"+x["metadata"]["name"]) for x in items]\' <<< "$(kubectl get secrets --all-namespaces -o json)"\n""",
        case_n2_no_secret_tempfile,
    ),
    (
        "N2: verifier feeds the etcd scan through a here-string",
        "verify",
        """    if scan_summary="$(etcdctl_json""",
        """    python3 -c 'pass' <<< "$(etcdctl_json get /registry/secrets/ --prefix -w json)"\n    if scan_summary="$(etcdctl_json""",
        case_n2_no_secret_tempfile,
    ),
    (
        "N3: a Secret deleted during the rewrite is a failure",
        "rotate",
        "grep -qF 'Error from server (NotFound)'",
        "grep -qF 'never matches'",
        case_n3_deleted_and_created,
    ),
    (
        "N3: minimum count taken from the list before the rewrite",
        "rotate",
        """count="$(printf '%s\\n' "$lines" | wc -l | tr -d ' ')\"""",
        'count="${listed_count:-1}"',
        case_n3_deleted_and_created,
    ),
    (
        "N4: endpoint gate asks the caller's KUBECONFIG",
        "rotate",
        'kubectl --kubeconfig "$kubeconfig" --request-timeout=5s',
        "kubectl --request-timeout=5s",
        case_n4_endpoint_kubeconfig,
    ),
    (
        "N5: no control-plane check before phase 6",
        "rotate",
        'validate_control_planes "before phase 6"\n',
        "true\n",
        case_n5_new_control_plane,
    ),
    ("N5: no EXIT trap", "rotate", "trap cleanup_temps EXIT\n", "true\n", case_n5_exit_trap),
    ("N5: verifier without --strict", "rotate", '"$VERIFY" --strict --require-key', '"$VERIFY" --require-key', case_n5_strict),
    (
        "N6: stale temp files left on a peer",
        "rotate",
        "-name '.encryption-key.*' -exec rm -f {} +; tmp_cfg",
        "-name '.never-match.*' -exec rm -f {} +; tmp_cfg",
        case_n6_peer_stale,
    ),
    ("N7: one address per line", "rotate", """ || true; } | tr '\\n' ' '""", " || true; }", case_n7_ip_fallback),
    ("no verifier preflight", "rotate", '"$VERIFY" --preflight >/dev/null ||', "true ||", case_preflight),
    (
        "D1: a leftover .rotation manifest is a failure",
        "rotate",
        'elif sudo test -e \\"\\$manifest.rotation\\"; then',
        "elif false; then",
        case_d1_leftover_local,
    ),
    (
        "D1: the container running from .rotation counts as restarted",
        "rotate",
        '[ \\"\\$after\\" != \\"\\$before\\" ] && ',
        "",
        case_d1_leftover_peer,
    ),
    (
        "D1: both manifests overwritten",
        "rotate",
        "remove the stale one, then run again\\\" >&2; exit 1; fi",
        "remove the stale one, then run again\\\" >&2; fi",
        case_d1_both_neither_trap,
    ),
    (
        "D1: neither manifest not reported",
        "rotate",
        'nor \\$manifest.rotation exists\\" >&2; exit 1',
        '\\" >&2; :',
        case_d1_both_neither_trap,
    ),
    ("D1: failed container listing ignored", "rotate", "run again' >&2; exit 1; }; before=", "run again' >&2; }; before=", case_d1_both_neither_trap),
    ("D1: no restore trap", "rotate", 'test -n \\"\\$before\\"; trap restore_manifest EXIT;', 'test -n \\"\\$before\\";', case_d1_both_neither_trap),
    (
        "D1: verifier ignores the .rotation manifest",
        "verify",
        '|| MANIFEST="$MANIFEST.rotation"',
        "|| true",
        case_d1_verify_at_phase_5,
    ),
    (
        "D3: dry run claims completion",
        "rotate",
        'echo "DRY-RUN end: nothing was changed."; exit 0;',
        ":;",
        case_m3_and_dry_run,
    ),
    (
        "R518 registration removed",
        "reg",
        "check R518 ",
        "# check R518 ",
        case_reg_and_doc,
    ),
    (
        "runbook missing #1178 separate key copy reminder",
        "doc",
        "#1178",
        "#0000",
        case_reg_and_doc,
    ),
]


def _run_case(name: str, fn, texts: dict[str, str]) -> None:
    try:
        fn(texts)
    except AssertionError as exc:
        raise Failed(f"FAIL [{name}]: {exc}") from exc


def main() -> int:
    texts = {
        "rotate": ROTATE.read_text(encoding="utf-8"),
        "verify": VERIFY.read_text(encoding="utf-8"),
        "reg": REG.read_text(encoding="utf-8"),
        "heavy": HEAVY.read_text(encoding="utf-8"),
        "doc": DOC.read_text(encoding="utf-8"),
    }

    cases = [(f"base:{name}", lambda fn=fn, n=name: _run_case(n, fn, texts)) for name, fn in BASE_CASES]

    if "--mutation-verify" in sys.argv:
        def _make_mut_thunk(m_name: str, key: str, old: str, new: str, fn):
            def _thunk() -> None:
                mutated = copy.copy(texts)
                if old not in mutated[key]:
                    raise Failed(f"FAIL: mutation anchor not found for {m_name}")
                if m_name.startswith("restore old behaviour"):
                    mutated[key] = mutated[key].replace(old, new, 1).replace("  clear_state\n", "  true\n", 1)
                else:
                    mutated[key] = mutated[key].replace(old, new, 1)
                try:
                    fn(mutated)
                except AssertionError:
                    return
                raise Failed(f"FAIL: mutation survived: {m_name}")
            return _thunk

        for m_name, key, old, new, fn in MUTATIONS:
            cases.append((f"mut:{m_name}", _make_mut_thunk(m_name, key, old, new, fn)))

    try:
        run_cases(cases)
    except Failed as exc:
        print(exc, file=sys.stderr)
        return 1

    if "--mutation-verify" in sys.argv:
        print(f"PASS: R518 etcd encryption key rotation behavioral checks ({len(MUTATIONS)} mutations rejected)")
    else:
        print("PASS: R518 etcd encryption key rotation behavioral checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
