#!/usr/bin/env python3
"""R505 (D-1129, #1129): a changed database password in narwhal-db-credentials reaches Harbor, Gitea and Keycloak.

Runs the real blocks of 08-5-registry.sh, 11-keycloak.sh and 12-gitea.sh with the real lib.sh, against a stateful
kubectl stub. The stub runs the scripts' own in-container `sh -c` programs (psql login, env compare),
so a broken program fails here too. Cases per app: changed, unchanged, stopped half way, empty value, rejected
login, restart that does not take. No password may appear on any argv. --mutation-verify breaks the sources and
expects the check to fail. No cluster needed.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LIB = "scripts/common/lib.sh"
HARBOR = "scripts/cluster/08-5-registry.sh"
KEYCLOAK = "scripts/cluster/11-keycloak.sh"
GITEA = "scripts/cluster/12-gitea.sh"
OLD, NEW = "OldPw0aaaaaaaaaaaaaaaaaa", "NewPw1bbbbbbbbbbbbbbbbbb"

# (file, start marker, end marker): the end marker is not included.
BLOCKS = {
    "harbor": [(HARBOR, "# Harbor DB password — provided by", "# D-HARBOR-OIDC-TRUST"),
               (HARBOR, "# D-1129-HARBOR (#1129): harbor-core is", 'echo "Harbor installed"')],
    "keycloak": [(KEYCLOAK, 'KEYCLOAK_DB_PASS="$(kubectl', "# Install Keycloak Operator CRD"),
                 (KEYCLOAK, "kc_db_current=false", "# Verify HTTPS endpoint")],
    "gitea": [(GITEA, "# DB password — provided by", "# Install Gitea with Keycloak OIDC"),
              (GITEA, "# A terminating pod still reports", 'if [ -n "${GITEA_POD}" ]; then\n  # Create narwhal')],
}

STUB = r'''#!/usr/bin/env python3
import base64, json, os, subprocess, sys
d = os.environ["STUB_DIR"]
argv = sys.argv[1:]
with open(d + "/argv.log", "a") as f:
    f.write("kubectl " + " ".join(argv) + "\n")
st = json.load(open(d + "/state.json"))
def save():
    json.dump(st, open(d + "/state.json", "w"))
def opt(n):
    return argv[argv.index(n) + 1] if n in argv else ""
def enc(v):
    return base64.b64encode(v.encode()).decode()
def dec(v):
    return base64.b64decode(v).decode()
def restart(app):
    st["restarts"].append(app)
    if not st.get("restart_broken"):
        secret, key = st["source"][app]
        st["pods"][app] = st["secrets"][secret][key]
    save()
if argv[:2] == ["get", "secret"]:
    name = argv[2]
    if name not in st["secrets"]:
        sys.stderr.write("Error from server (NotFound): secrets\n"); sys.exit(1)
    path = opt("-o")
    if path.startswith("jsonpath={.data."):
        v = st["secrets"][name].get(path[len("jsonpath={.data."):-1])
        sys.stdout.write(enc(v) if v is not None else "")
elif argv[0] == "create" and "-f" in argv:
    m = json.load(sys.stdin)
    st["secrets"][m["metadata"]["name"]] = {k: dec(v) for k, v in m["data"].items()}; save()
elif argv[:2] == ["patch", "secret"]:
    body = json.load(sys.stdin)
    data = st["secrets"][argv[2]]
    if isinstance(body, list):
        for o in body:
            data[o["path"].split("/")[-1]] = dec(o["value"])
    else:
        data.update({k: dec(v) for k, v in body["data"].items()})
    save()
    # the Keycloak operator hashes watched Secrets into the pod template and rolls the pod
    if argv[2] == "keycloak-db-secret" and st.get("operator"):
        restart("keycloak")
elif argv[:2] == ["get", "pod"]:
    if "role=primary" in opt("-l"):
        sys.stdout.write("narwhal-db-1")
    else:
        app = "keycloak" if "keycloak" in opt("-l") else ("gitea" if "gitea" in opt("-l") else "harbor")
        if app in st["pods"]:
            print(app + "-pod ")
elif argv[0] == "exec":
    pod = argv[argv.index("database") + 1] if "database" in argv else argv[argv.index("-n") + 2]
    cmd = argv[argv.index("--") + 1:]
    env = dict(os.environ)
    if pod == "narwhal-db-1":
        pass
    elif pod == "gitea-pod":
        # `gitea admin auth list` logs in with the password the pod's app.ini holds
        if cmd != ["/app/gitea/gitea", "admin", "auth", "list"]:
            sys.stderr.write("stub: unexpected gitea command\n"); sys.exit(9)
        sys.exit(0 if st["pods"]["gitea"] == st["roles"]["gitea"] else 1)
    else:
        app = pod[:-4]
        env[{"harbor": "POSTGRESQL_PASSWORD", "keycloak": "KC_DB_PASSWORD"}[app]] = st["pods"][app]
    sys.exit(subprocess.run(cmd, env=env).returncode)
elif argv[:2] == ["rollout", "restart"]:
    restart("harbor")
elif argv[:2] == ["delete", "pod"]:
    restart("keycloak")
elif argv[0] in ("rollout", "wait"):
    pass
else:
    sys.stderr.write("stub: unexpected kubectl " + " ".join(argv) + "\n"); sys.exit(9)
'''

PSQL = r'''#!/usr/bin/env python3
import json, os, sys
d = os.environ["STUB_DIR"]
with open(d + "/argv.log", "a") as f:
    f.write("psql " + " ".join(sys.argv[1:]) + "\n")
role = sys.argv[sys.argv.index("-U") + 1]
ok = "-w" in sys.argv and "-h" in sys.argv and os.environ.get("PGPASSWORD") == json.load(open(d + "/state.json"))["roles"][role]
sys.exit(0 if ok else 2)
'''

# The scripts poll up to 60 times and every stub call starts Python: cap the polls, or a case takes minutes under load.
SEQ = """#!/bin/sh
last=$2; [ "$last" -le 3 ] || last=3
i=$1; while [ "$i" -le "$last" ]; do echo "$i"; i=$((i + 1)); done
"""

APPS = {
    "harbor": {"secret": "harbor-db-credentials", "key": "password", "src": "harbor-password"},
    "keycloak": {"secret": "keycloak-db-secret", "key": "password", "src": "keycloak-password"},
    "gitea": {"secret": None, "key": None, "src": "gitea-password"},
}


def block(src, path, start, end):
    text = src[path]
    a = text.find(start)
    b = text.find(end, a + 1)
    if a < 0 or b < 0:
        raise ValueError(f"{path}: block '{start[:40]}' .. '{end[:30]}' not found")
    return text[a:b]


def run(src, app, state, prelude=""):
    spec = APPS[app]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for name, body in (("kubectl", STUB), ("psql", PSQL), ("sleep", "#!/bin/sh\nexit 0\n"), ("seq", SEQ)):
            (d / name).write_text(body)
            (d / name).chmod(0o755)
        (d / "state.json").write_text(json.dumps(state))
        (d / "argv.log").write_text("")
        (d / "lib.sh").write_text(src[LIB])
        code = "\n".join(block(src, *b) for b in BLOCKS[app])
        script = f'set -euo pipefail\nsource "{d}/lib.sh"\n{prelude}\n{code}\necho BLOCK-DONE\n'
        env = dict(os.environ, STUB_DIR=str(d), PATH=f"{d}:{os.environ['PATH']}", DB_LOGIN_ATTEMPTS="2")
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=120)
        after = json.loads((d / "state.json").read_text())
        return res, after, (d / "argv.log").read_text(), spec


def state_for(app, role_pw, wanted, copy, running, **extra):
    spec = APPS[app]
    secrets = {"narwhal-db-credentials": {spec["src"]: wanted}}
    if spec["secret"] and copy is not None:
        secrets[spec["secret"]] = {spec["key"]: copy}
    st = {"roles": {app: role_pw}, "secrets": secrets, "pods": {app: running}, "restarts": [],
          "source": {app: [spec["secret"], spec["key"]]} if spec["secret"] else {}}
    st.update(extra)
    return st

# the error each refusal must name: it has to stop at the gate, before anything is written
REFUSALS = {
    "harbor": {"empty value": "harbor-password is empty", "login rejected": "harbor-db-credentials left unchanged"},
    "keycloak": {"empty value": "keycloak-password is empty", "login rejected": "keycloak-db-secret left unchanged"},
    "gitea": {"empty value": "Gitea left unchanged", "login rejected": "Gitea left unchanged"},
}


def cases(app):
    """(label, state, ok, expected Secret copy, expected restarts)."""
    out = [
        ("unchanged", state_for(app, OLD, OLD, OLD, OLD), True, OLD, 0),
        ("empty value", state_for(app, OLD, "", OLD, OLD), False, OLD, 0),
        ("login rejected", state_for(app, OLD, NEW, OLD, OLD), False, OLD, 0),
    ]
    if app == "harbor":
        out += [
            ("changed", state_for(app, NEW, NEW, OLD, OLD), True, NEW, 1),
            ("Secret synced, pod stale (stopped half way)", state_for(app, NEW, NEW, NEW, OLD), True, NEW, 1),
            ("helm already rolled the pod", state_for(app, NEW, NEW, OLD, NEW), True, NEW, 0),
            ("first install", state_for(app, NEW, NEW, None, NEW), True, NEW, 0),
            ("restart does not take", state_for(app, NEW, NEW, OLD, OLD, restart_broken=True), False, NEW, 1),
        ]
    elif app == "keycloak":
        out += [
            ("changed, operator rolls the pod", state_for(app, NEW, NEW, OLD, OLD, operator=True), True, NEW, 1),
            ("changed, no operator restart", state_for(app, NEW, NEW, OLD, OLD), True, NEW, 1),
            ("Secret synced, pod stale (stopped half way)", state_for(app, NEW, NEW, NEW, OLD), True, NEW, 1),
            ("restart does not take", state_for(app, NEW, NEW, OLD, OLD, restart_broken=True), False, NEW, 1),
        ]
    if app != "gitea":
        no_pod = state_for(app, NEW, NEW, OLD, OLD, restart_broken=True)
        no_pod["pods"] = {}
        out.append(("no running pod at all", no_pod, False, NEW, 1))
    else:
        out += [
            ("upgrade merged the new value", state_for(app, NEW, NEW, None, NEW), True, None, 0),
            ("upgrade failed, Gitea still on the old password", state_for(app, NEW, NEW, None, OLD), False, None, 0),
        ]
    return out


def check(src):
    errs = []
    for app, spec in APPS.items():
        for label, state, ok, copy, restarts in cases(app):
            tag = f"{app} {label}"
            try:
                res, after, argv, _ = run(src, app, state)
            except (ValueError, subprocess.TimeoutExpired) as e:
                return errs + [f"{tag}: {e}"]
            done = res.returncode == 0 and "BLOCK-DONE" in res.stdout
            if done != ok:
                errs.append(f"{tag}: expected {'success' if ok else 'failure'}, rc={res.returncode}: {res.stderr.strip()[-160:]}")
            want = REFUSALS[app].get(label, "ERROR:")
            if not ok and want not in res.stderr:
                errs.append(f"{tag}: failed without the message '{want}'")
            if spec["secret"]:
                got = after["secrets"].get(spec["secret"], {}).get(spec["key"])
                if got != copy:
                    errs.append(f"{tag}: {spec['secret']} holds the wrong value")
            if len(after["restarts"]) != restarts:
                errs.append(f"{tag}: {len(after['restarts'])} restarts, expected {restarts}")
            for pw in (OLD, NEW):
                if any(t in argv for t in (pw, base64.b64encode(pw.encode()).decode())):
                    errs.append(f"{tag}: a password reached a kubectl or psql argv")
                if pw in res.stdout + res.stderr:
                    errs.append(f"{tag}: a password was printed")
    for path, text in src.items():
        if any("env PGPASSWORD=" in line and not line.lstrip().startswith("#") for line in text.splitlines()):
            errs.append(f"{path}: PGPASSWORD on a command line")
    return errs


def mutations():
    return [
        ("harbor Secret created only when absent", HARBOR, 'secret_patch devtools harbor-db-credentials "password=${HARBOR_DB_PASS}"', ":"),
        ("harbor empty value accepted", HARBOR, 'if [ -z "${HARBOR_DB_PASS}" ]; then', "if false; then"),
        ("harbor login gate removed", HARBOR, 'if ! db_login_ok harbor harbor "${HARBOR_DB_PASS}"; then', "if false; then"),
        ("harbor never restarted", HARBOR, "kubectl rollout restart deployment/harbor-core -n devtools", ":"),
        ("harbor always restarted", HARBOR, 'if ! pods_env_is devtools app=harbor,component=core core POSTGRESQL_PASSWORD "${HARBOR_DB_PASS}"; then\n  echo', "if true; then\n  echo"),
        ("harbor failed restart accepted", HARBOR, '    exit 1\n  fi\nfi\necho "Harbor DB password verified', '    :\n  fi\nfi\necho "Harbor DB password verified'),
        ("keycloak gate removed", KEYCLOAK, 'if ! db_login_ok keycloak keycloak "${KEYCLOAK_DB_PASS}"; then', "if false; then"),
        ("keycloak pod not deleted", KEYCLOAK, "kubectl delete pod -n iam -l app=keycloak --wait=true", ":"),
        ("keycloak stale pod accepted", KEYCLOAK, '  echo "  Check: kubectl get pods -n iam; kubectl logs -n iam -l app=keycloak --tail=50" >&2\n  exit 1', "  :"),
        ("keycloak password back on argv", KEYCLOAK, 'echo "DB auth verified OK"', 'echo "DB auth verified OK"\nkubectl exec -n database narwhal-db-1 -- env PGPASSWORD="${KEYCLOAK_DB_PASS}" true || true'),
        ("gitea gate removed", GITEA, 'if ! db_login_ok gitea gitea "${GITEA_DB_PASS}"; then', "if false; then"),
        ("gitea stale password accepted", GITEA, '  exit 1\nfi\necho "Gitea DB password verified', '  :\nfi\necho "Gitea DB password verified'),
        ("gitea database login not checked", GITEA, "/app/gitea/gitea admin auth list >/dev/null 2>&1", "true"),
        ("lib login over the trusted local socket", LIB, "psql -w -h narwhal-db-rw.database.svc.cluster.local", "psql -w"),
        ("lib empty password reaches psql", LIB, 'echo "db_login_ok: empty password for role ${role}" >&2\n    return 1', "return 0"),
        ("lib stale pod counted as current", LIB, '[ "${have}" = "${want}" ]\' sh "${var}"', "true' sh \"${var}\""),
        ("lib password on argv", LIB, 'sh "${role}" "${db}"', 'sh "${role}" "${db}" "${pw}"'),
        ("lib no live pod counted as current", LIB, '[ -n "${pods}" ] || return 1', ":"),
    ]


def load():
    return {str(p): p.read_text(encoding="utf-8") for p in sorted(Path("scripts").rglob("*.sh"))
            if not str(p).startswith("scripts/test/")}


def main():
    src = load()
    errs = check(src)
    for e in errs:
        print(f"FAIL: {e}")
    if errs:
        return 1
    if "--mutation-verify" in sys.argv:
        def survives(mutation):
            label, path, old, new = mutation
            if src[path].count(old) < 1:
                return f"FAIL: mutation '{label}' no longer applies"
            found = check({**src, path: src[path].replace(old, new, 1)})
            return None if found else f"FAIL: mutation '{label}' was not caught"

        with ThreadPoolExecutor(max_workers=4) as pool:
            survived = [line for line in pool.map(survives, mutations()) if line]
        if survived:
            print("\n".join(survived))
            return 1
        print(f"mutations caught: {len(mutations())}")
    print("OK: database password rotation reaches Harbor, Gitea and Keycloak and fails closed (#1129)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
