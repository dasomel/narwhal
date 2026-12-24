#!/usr/bin/env python3
"""R505 (D-1129, #1129): a changed database password in narwhal-db-credentials reaches Harbor, Gitea and Keycloak.

Runs the real blocks of 08-5-registry.sh, 11-keycloak.sh and 12-gitea.sh, and the Harbor block of the runbook, with
the real lib.sh, against a stateful kubectl stub. The stub runs the scripts' own in-container `sh -c` programs (psql
login, env compare), so a broken program fails here too.
The runbook's save, resume and rollback blocks are pasted into a nested shell, followed by the password change: after
a STOP that paste must change nothing. Section 4 step 3 and section 5's Gitea block must refuse an empty or unset `new`, the latter also another `APP`. Cases per app: changed, unchanged, stopped half way, empty
value, rejected login, restart that does not take. harbor-jobservice is modelled as a consumer that copies the value
harbor-core holds when it (re)starts. db_login_ok also gets: no primary yet, a switchover, a pod that cannot be
exec'd into. No password may appear on any argv. --mutation-verify breaks the sources and expects the check to fail.
No cluster needed.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

LIB = "scripts/common/lib.sh"
HARBOR = "scripts/cluster/08-5-registry.sh"
KEYCLOAK = "scripts/cluster/11-keycloak.sh"
GITEA = "scripts/cluster/12-gitea.sh"
RUNBOOK = "docs/runbooks/database-password-rotation.md"
OLD, NEW = "OldPw0aaaaaaaaaaaaaaaaaa", "NewPw1bbbbbbbbbbbbbbbbbb"

# (file, start marker, end marker): the end marker is not included.
BLOCKS = {
    "harbor": [(HARBOR, "# Harbor DB password — provided by", "# D-HARBOR-OIDC-TRUST"),
               (HARBOR, "# D-1129-HARBOR (#1129): in this chart", 'echo "Harbor installed"')],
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
def restart_jobservice():
    st["restarts"].append("jobservice")
    # it asks harbor-core for the database config when it starts
    if not st.get("jobservice_broken"):
        st["pods"]["jobservice"] = st["pods"].get("harbor")
    save()
def changed(name):
    st["versions"][name] = st["versions"].get(name, 1) + 1
if argv[:2] == ["get", "secret"]:
    name = argv[2]
    if name not in st["secrets"]:
        sys.stderr.write("Error from server (NotFound): secrets\n"); sys.exit(1)
    path = opt("-o")
    if path == "jsonpath={.metadata.resourceVersion}":
        sys.stdout.write(str(st["versions"].get(name, 1)))
    elif path.startswith("jsonpath={.data."):
        v = st["secrets"][name].get(path[len("jsonpath={.data."):-1])
        sys.stdout.write(enc(v) if v is not None else "")
elif argv[0] == "create" and "-f" in argv:
    m = json.load(sys.stdin)
    st["secrets"][m["metadata"]["name"]] = {k: dec(v) for k, v in m["data"].items()}
    changed(m["metadata"]["name"]); save()
elif argv[:2] == ["patch", "secret"]:
    body = json.load(sys.stdin)
    data = st["secrets"][argv[2]]
    before = dict(data)
    if isinstance(body, list):
        for o in body:
            data[o["path"].split("/")[-1]] = dec(o["value"])
    else:
        data.update({k: dec(v) for k, v in body["data"].items()})
    if data != before:
        changed(argv[2])
    save()
    # the Keycloak operator hashes watched Secrets into the pod template and rolls the pod
    if argv[2] == "keycloak-db-secret" and st.get("operator"):
        restart("keycloak")
elif argv[:3] == ["patch", "deployment", "harbor-jobservice"]:
    stamp = json.loads(opt("-p"))["spec"]["template"]["metadata"]["annotations"]["narwhal.io/db-secret-version"]
    if stamp != st.get("stamp"):
        st["stamp"] = stamp
        restart_jobservice()
elif argv[:2] == ["get", "pod"]:
    if "role=primary" in opt("-l"):
        name = st["primaries"].pop(0) if st.get("primaries") else st.get("primary", "narwhal-db-1")
        save()
        if not name:
            sys.stderr.write("error: array index out of bounds\n"); sys.exit(1)
        sys.stdout.write(name)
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
    elif pod.startswith("narwhal-db-"):
        # error text may carry a password: nothing may repeat it
        sys.stderr.write("error: unable to upgrade connection: container not found %s\n" % st["roles"]); sys.exit(1)
    elif pod == "gitea-pod":
        # `gitea admin auth list` logs in with the password the pod's app.ini holds; any other command just runs
        if cmd == ["/app/gitea/gitea", "admin", "auth", "list"]:
            if st["pods"]["gitea"] == st["roles"]["gitea"]:
                sys.exit(0)
            # the real command prints the cause on stdout; stderr only has kubectl's line. Both carry the passwords
            # here: neither may reach the output.
            pws = st["pods"]["gitea"] + " " + st["roles"]["gitea"]
            print('Command error: pq: password authentication failed for user "gitea" (28P01) ' + pws)
            sys.stderr.write("command terminated with exit code 1 " + pws + "\n"); sys.exit(1)
    else:
        app = pod[:-4]
        value = st["pods"][app]
        if st.get("lag") and app in st["restarts"]:
            st["lag"] -= 1; save()
            value = "not-ready-yet"
        env[{"harbor": "POSTGRESQL_PASSWORD", "keycloak": "KC_DB_PASSWORD"}[app]] = value
    sys.exit(subprocess.run(cmd, env=env).returncode)
elif argv[:2] == ["rollout", "restart"]:
    if "deployment/harbor-jobservice" in argv:
        restart_jobservice()
    else:
        restart("harbor")
elif argv[:2] == ["delete", "pod"]:
    restart("keycloak")
elif argv[:3] == ["rollout", "status", "deployment/harbor-jobservice"]:
    if st.get("jobservice_broken"):
        sys.stderr.write("error: timed out waiting for the condition\n"); sys.exit(1)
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
if sys.argv[-1].startswith("\\password "):
    st = json.load(open(d + "/state.json"))
    st["roles"][sys.argv[-1].split()[1]] = sys.stdin.readline().rstrip("\n")
    json.dump(st, open(d + "/state.json", "w"))
    sys.exit(0)
ok = "-w" in sys.argv and "-h" in sys.argv and os.environ.get("PGPASSWORD") == json.load(open(d + "/state.json"))["roles"][role]
if not ok:
    # the password on both streams: db_login_ok may classify this text, never repeat it
    print(os.environ.get("PGPASSWORD"))
    sys.stderr.write('psql: error: FATAL:  password authentication failed for user "%s" %s\n'
                     % (role, os.environ.get("PGPASSWORD")))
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


def runbook_harbor(src):
    """The first bash block under '### Harbor': the commands an operator pastes."""
    section = block(src, RUNBOOK, "### Harbor", "### Keycloak")
    return section.split("```bash\n", 1)[1].split("```", 1)[0]


def sandbox(d, src, state):
    """Stubs, state and lib.sh in d; returns the environment to run a block in."""
    for name, body in (("kubectl", STUB), ("psql", PSQL), ("sleep", "#!/bin/sh\nexit 0\n"), ("seq", SEQ)):
        (d / name).write_text(body.replace("#!/usr/bin/env python3", f"#!{sys.executable} -IS", 1))
        (d / name).chmod(0o755)
    (d / "state.json").write_text(json.dumps(state))
    (d / "argv.log").write_text("")
    (d / "lib.sh").write_text(src[LIB])
    return dict(os.environ, STUB_DIR=str(d), PATH=f"{d}:{os.environ['PATH']}", DB_LOGIN_ATTEMPTS="2")


def run(src, app, state, code=None, prelude=""):
    spec = APPS[app]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        env = sandbox(d, src, state)
        if code is None:
            code = "\n".join(block(src, *b) for b in BLOCKS[app])
        script = f'set -euo pipefail\nsource "{d}/lib.sh"\n{prelude}\n{code}\necho BLOCK-DONE\n'
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=HANG_TIMEOUT)
        after = json.loads((d / "state.json").read_text())
        return res, after, (d / "argv.log").read_text(), spec


def state_for(app, role_pw, wanted, copy, running, **extra):
    spec = APPS[app]
    secrets = {"narwhal-db-credentials": {spec["src"]: wanted}}
    if spec["secret"] and copy is not None:
        secrets[spec["secret"]] = {spec["key"]: copy}
    st = {"roles": {app: role_pw}, "secrets": secrets, "pods": {app: running}, "restarts": [], "versions": {},
          "source": {app: [spec["secret"], spec["key"]]} if spec["secret"] else {}}
    if app == "harbor":
        # by default jobservice started after core with the value core runs, and carries the current stamp
        st["pods"]["jobservice"] = running
        st["stamp"] = "1"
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
            ("new pod not readable at once", state_for(app, NEW, NEW, OLD, OLD, lag=1), True, NEW, 1),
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


def harbor_extras(src, caught):
    """jobservice, the runbook's Harbor block and db_login_ok's primary lookup."""
    errs = []
    # (label, state, ok, jobservice restarts)
    script = [
        ("jobservice after a rotation", state_for("harbor", NEW, NEW, OLD, OLD), True, 1),
        ("jobservice read the old core", state_for("harbor", NEW, NEW, OLD, NEW, pods={"harbor": NEW, "jobservice": OLD}), True, 1),
        ("jobservice unchanged re-run", state_for("harbor", OLD, OLD, OLD, OLD), True, 0),
        ("jobservice never stamped", state_for("harbor", OLD, OLD, OLD, OLD, stamp=None), True, 1),
        ("jobservice restart does not take", state_for("harbor", NEW, NEW, OLD, OLD, jobservice_broken=True), False, 1),
    ]
    for label, state, ok, restarts in script:
        if caught(errs):
            return errs
        res, after, _, _ = run(src, "harbor", state)
        if (res.returncode == 0) != ok:
            errs.append(f"harbor {label}: rc={res.returncode}: {res.stderr.strip()[-160:]}")
        if ok and after["pods"].get("jobservice") != state["roles"]["harbor"]:
            errs.append(f"harbor {label}: jobservice does not hold the current password")
        if not ok and "harbor-jobservice did not restart" not in res.stderr:
            errs.append(f"harbor {label}: failed without naming jobservice")
        if after["restarts"].count("jobservice") != restarts:
            errs.append(f"harbor {label}: jobservice restarted {after['restarts'].count('jobservice')} times, expected {restarts}")

    if caught(errs):
        return errs
    # the runbook's block: the Secret holds the old value, both pods run it, `new` is already on the role
    res, after, argv, _ = run(src, "harbor", state_for("harbor", NEW, NEW, OLD, OLD), code=runbook_harbor(src),
                              prelude=f"new={NEW}")
    if res.returncode != 0 or after["pods"] != {"harbor": NEW, "jobservice": NEW}:
        errs.append(f"runbook Harbor block: core or jobservice left without the new password (rc={res.returncode})")
    if NEW in argv or NEW in res.stdout + res.stderr:
        errs.append("runbook Harbor block: the password reached an argv or the output")
    res, after, _, _ = run(src, "harbor", state_for("harbor", NEW, NEW, OLD, OLD, restart_broken=True),
                           code=runbook_harbor(src), prelude=f"new={NEW}")
    if "jobservice" in after["restarts"] or "STOP:" not in res.stdout:
        errs.append("runbook Harbor block: jobservice restarted although core does not have the new password")

    if caught(errs):
        return errs
    login = [
        ("no primary at first", {"primaries": [""]}, True, "no primary pod"),
        ("switchover", {"primaries": ["narwhal-db-0"]}, True, "cannot exec in primary pod narwhal-db-0"),
        ("never a primary", {"primary": ""}, False, "no primary pod"),
        ("primary cannot be exec'd", {"primary": "narwhal-db-0"}, False, "cannot exec in primary pod"),
        ("rejected", {"roles": {"harbor": OLD}}, False, "login rejected"),
    ]
    for label, extra, ok, message in login:
        state = state_for("harbor", NEW, NEW, OLD, OLD, **extra)
        res, _, _, _ = run(src, "harbor", state, code=f"db_login_ok harbor harbor {NEW}")
        if (res.returncode == 0) != ok or message not in res.stderr:
            errs.append(f"login {label}: rc={res.returncode}, expected '{message}': {res.stderr.strip()[-160:]}")
        if message != "login rejected" and "login rejected" in res.stderr:
            errs.append(f"login {label}: reported as a rejected login")
    return errs


def runbook_block(src, start, end, marker):
    """The bash block of the runbook section start..end that contains marker."""
    for part in block(src, RUNBOOK, start, end).split("```bash\n")[1:]:
        code = part.split("```", 1)[0]
        if marker in code:
            return code
    raise ValueError(f"{RUNBOOK}: no bash block with '{marker}' under '{start}'")


def paste(src, blocks, role_pw, wanted, oldfile=None, folder=""):
    """An operator's paste on stdin: `bash` (the nested shell), then the blocks. What is left when the nested shell
    closes is read by the outer one, as in a terminal. `folder` that does not exist makes the save fail, also as root."""
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        state = state_for("harbor", role_pw, wanted, OLD, OLD)
        env = sandbox(d, src, state)
        saved = d / "db-rotate-harbor.old"
        if oldfile is not None:
            saved.write_text(oldfile)
        text = "bash\n" + "".join(blocks) + "echo PASTE-DONE\n"
        for old, new in (("/home/vagrant/scripts/common/lib.sh", f"{d}/lib.sh"),
                         ("/home/vagrant/db-rotate", f"{d}/{folder}db-rotate"), ("/home/vagrant", str(d))):
            text = text.replace(old, new)
        res = subprocess.run(["bash"], input=text, capture_output=True, text=True, env=env, timeout=HANG_TIMEOUT)
        after = json.loads((d / "state.json").read_text())
        changed = after["secrets"] != state["secrets"] or after["roles"] != state["roles"]
        kept = (saved.read_text(), saved.stat().st_mode & 0o777) if saved.exists() else (None, None)
        return res, after, changed, kept, (d / "argv.log").read_text()


def runbook_guards(src, caught):
    """Section 4 step 3 and section 5's Gitea block, pasted where `new` is empty or unset: nothing may change."""
    errs = []
    step3 = runbook_block(src, "## 4.", "## 5.", "\\password")
    if "generate_password" in step3 or "secret_patch" in step3:
        errs.append("section 4: step 3 does not have a block of its own")
    res, _, changed, _, argv = paste(src, [runbook_block(src, "## 3. Prepare", "## 4.", "old=$(cat"), 'new=""\n', step3],
                                     NEW, NEW)
    if changed or "\\password" in argv or "STOP: new is empty" not in res.stdout:
        errs.append("section 4 step 3: ran psql or did not stop with an empty new password")
    if caught(errs):
        return errs
    gitea = runbook_block(src, "### Gitea", "## 6.", "script=/home/vagrant")
    # the live-cluster reads are replaced by values that agree with the checkout, so only the guard decides
    ready = gitea[gitea.index("script=/home/vagrant"):]
    agree = ('cidr=10.0.0.0/8 domain=d.test sso_url=https://keycloak.d.test root_url=x version=v1 chart_version=1\n'
             'grep() { return 0; }\nbash() { echo "GITEA-SCRIPT-RAN ${DOMAIN} ${POD_NETWORK_CIDR} ${GITEA_VERSION} '
             '${GITEA_CHART_VERSION}"; }\n')
    for label, prelude, runs in (("new unset", "APP=gitea; unset new\n", False), ("new empty", 'APP=gitea new=""\n', False),
                                 ("another application", "APP=harbor new=x\n", False), ("new set", "APP=gitea new=x\n", True)):
        res = subprocess.run(["bash", "-c", "set -u\n" + agree + prelude + ready], capture_output=True, text=True, timeout=HANG_TIMEOUT)
        if ("GITEA-SCRIPT-RAN" in res.stdout) != runs:
            errs.append(f"section 5 Gitea block, {label}: 12-gitea.sh {'did not run' if runs else 'ran'}")
        if runs and "GITEA-SCRIPT-RAN d.test 10.0.0.0/8 v1 1" not in res.stdout:
            errs.append("section 5 Gitea block: 12-gitea.sh did not get the live values")
    if any(line.lstrip().startswith("export ") or "; export " in line for line in gitea.splitlines()):
        errs.append("section 5 Gitea block: leaves exported values behind after a STOP")
    return errs


def runbook_pastes(src, caught):
    """The runbook's save, resume and rollback blocks: saved, the three STOPs, and no rollback copy."""
    save = runbook_block(src, "## 3. Prepare", "## 4.", "set -C")
    resume = runbook_block(src, "## 3. Prepare", "## 4.", "old=$(cat")
    change = (runbook_block(src, "## 4.", "## 5.", "generate_password)")
              + runbook_block(src, "## 4.", "## 5.", "\\password"))
    rollback = runbook_block(src, "## 6.", "## 7.", "new=$(cat")
    from_step_2 = change[change.index("# 2."):]
    probe = "type db_login_ok >/dev/null && echo NESTED-OPEN\n"
    errs = []

    res, after, changed, kept, argv = paste(src, [save, change], OLD, OLD)
    if kept != (OLD + "\n", 0o600):
        errs.append(f"save block, saved: the file does not hold the old password with mode 600 (mode {kept[1]})")
    # positive control: without a STOP the same paste does change the Secret and the role
    if not changed or after["roles"]["harbor"] != after["secrets"]["narwhal-db-credentials"]["harbor-password"]:
        errs.append(f"save block, saved: section 4 did not change the password: {res.stderr.strip()[-160:]}")
    if OLD in argv or OLD in res.stdout + res.stderr:
        errs.append("save block, saved: the password reached an argv or the output")

    # (label, role password, existing file, folder, message, file content afterwards)
    stops = [
        ("file exists", OLD, "keep me\n", "", "exists (unfinished rotation)", "keep me\n"),
        ("login failed", NEW, None, "", "could not confirm the current password", None),
        ("cannot write", OLD, None, "missing/", "could not save the old password", None),
    ]
    for label, role_pw, oldfile, folder, message, content in stops:
        if caught(errs):
            return errs
        res, _, changed, kept, _ = paste(src, [save, change], role_pw, OLD, oldfile, folder)
        if changed:
            errs.append(f"save block, {label}: a following section 4 paste changed the Secret or the role")
        if "STOP: " not in res.stdout or message not in res.stdout or "PASTE-DONE" not in res.stdout:
            errs.append(f"save block, {label}: no STOP naming the cause: {res.stdout.strip()[-160:]}")
        if kept[0] != content:
            errs.append(f"save block, {label}: the old-password file was changed or left behind")

    for label, oldfile in (("missing file", None), ("empty file", "")):
        if caught(errs):
            return errs
        res, _, changed, _, _ = paste(src, [resume, probe, rollback, from_step_2], NEW, NEW, oldfile)
        if "NESTED-OPEN" not in res.stdout:
            errs.append(f"resume, {label}: the nested shell closed, nothing to roll forward with")
        if res.stdout.count("do not use section 6") != 1:
            errs.append(f"resume, {label}: not exactly one 'no rollback copy' warning")
        if changed:
            errs.append(f"section 6, {label}: the rollback changed the Secret or the role without a copy")

    if caught(errs):
        return errs
    res, after, _, _, _ = paste(src, [resume, rollback, from_step_2], NEW, NEW, OLD + "\n")
    if (after["roles"]["harbor"], after["secrets"]["narwhal-db-credentials"]["harbor-password"]) != (OLD, OLD):
        errs.append(f"section 6, saved file: the old password was not put back: {res.stderr.strip()[-160:]}")
    return errs


def check(src, apps=tuple(APPS), until=None):
    """All findings; with `until`, stop at the first finding that contains it (a mutation needs only that one)."""
    def caught(errs):
        return until is not None and any(until in e for e in errs)

    errs = []
    for app, spec in ((a, APPS[a]) for a in apps if a in APPS):
        for label, state, ok, copy, restarts in cases(app):
            if caught(errs):
                return errs
            tag = f"{app} {label}"
            try:
                res, after, argv, _ = run(src, app, state)
            except (ValueError, subprocess.TimeoutExpired) as e:
                return errs + [f"{tag}: {e}"]
            done = res.returncode == 0 and "BLOCK-DONE" in res.stdout
            if done != ok:
                errs.append(f"{tag}: expected {'success' if ok else 'failure'}, rc={res.returncode}: {res.stderr.strip()[-160:]}")
            if label == "upgrade failed, Gitea still on the old password" and "Last error: password authentication failed" not in res.stderr:
                errs.append(f"{tag}: the cause is not named")
            want = REFUSALS[app].get(label, "ERROR:")
            if not ok and want not in res.stderr:
                errs.append(f"{tag}: failed without the message '{want}'")
            if spec["secret"]:
                got = after["secrets"].get(spec["secret"], {}).get(spec["key"])
                if got != copy:
                    errs.append(f"{tag}: {spec['secret']} holds the wrong value")
            got = len([r for r in after["restarts"] if r != "jobservice"])
            if got != restarts:
                errs.append(f"{tag}: {got} restarts, expected {restarts}")
            for pw in (OLD, NEW):
                if any(t in argv for t in (pw, base64.b64encode(pw.encode()).decode())):
                    errs.append(f"{tag}: a password reached a kubectl or psql argv")
                if pw in res.stdout + res.stderr:
                    errs.append(f"{tag}: a password was printed")
    if caught(errs):
        return errs
    try:
        errs += harbor_extras(src, caught) if "harbor" in apps else []
    except (ValueError, IndexError, subprocess.TimeoutExpired) as e:
        errs.append(f"harbor extras: {e}")
    if caught(errs):
        return errs
    try:
        errs += runbook_pastes(src, caught) if {"harbor", "runbook"} & set(apps) else []
        errs += runbook_guards(src, caught) if {"harbor", "runbook"} & set(apps) and not caught(errs) else []
    except (ValueError, subprocess.TimeoutExpired) as e:
        errs.append(f"runbook blocks: {e}")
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
        ("gitea database login not checked", GITEA, "-- /app/gitea/gitea admin auth list 2>&1", "-- true 2>&1",
         "gitea upgrade failed, Gitea still on the old password: expected failure"),
        ("gitea cause read from stderr only", GITEA, "admin auth list 2>&1); then", "admin auth list 2>&1 >/dev/null); then",
         "the cause is not named"),
        ("gitea raw error text printed", GITEA, '  echo "  Check: helm status gitea',
         '  echo "${gitea_db_error}" >&2\n  echo "  Check: helm status gitea', "a password was printed"),
        ("lib raw psql error printed", LIB, '    echo "  DB login as ${role}: ${why}',
         '    echo "${err:-}" >&2\n    echo "  DB login as ${role}: ${why}', "a password was printed"),
        ("harbor jobservice never restarted", HARBOR, "if ! harbor_jobservice_sync; then", "if false; then",
         "jobservice does not hold the current password"),
        ("runbook jobservice never restarted", RUNBOOK, "  harbor_jobservice_sync && echo", "  echo",
         "runbook Harbor block: core or jobservice left"),
        ("runbook jobservice restarted before core is verified", RUNBOOK,
         "if pods_env_is devtools app=harbor,component=core core POSTGRESQL_PASSWORD \"${new}\"; then", "if true; then",
         "although core does not have"),
        ("runbook goes on after the file exists", RUNBOOK, 'closing this shell (section 7)."\n  exit 1\nelif',
         'closing this shell (section 7)."\n  :\nelif', "save block, file exists: a following section 4 paste changed"),
        ("runbook goes on after a failed save", RUNBOOK, 'rm -f "${oldfile}"\n    exit 1', 'rm -f "${oldfile}"\n    :',
         "save block, cannot write: a following section 4 paste changed"),
        ("runbook goes on after a failed login", RUNBOOK, 'closing this shell (section 7)."\n  exit 1\nfi',
         'closing this shell (section 7)."\n  :\nfi', "save block, login failed: a following section 4 paste changed"),
        ("runbook rolls back without a copy", RUNBOOK, 'closing this shell."\n  exit 1\nfi', 'closing this shell."\n  :\nfi',
         "section 6, missing file: the rollback changed"),
        ("runbook resume closes the shell without a file", RUNBOOK, 'old=$(cat "${oldfile}" 2>/dev/null) || old=""',
         'old=$(cat "${oldfile}")', "resume, missing file: the nested shell closed"),
        ("runbook step 3 runs with an empty password", RUNBOOK, 'if [ -n "${new}" ]; then', "if true; then",
         "section 4 step 3: ran psql"),
        ("runbook Gitea block runs without new", RUNBOOK, 'if [ -z "${new:-}" ] || ', "if ",
         "section 5 Gitea block, new unset"),
        ("runbook Gitea block runs for another application", RUNBOOK, ' || [ "${APP:-}" != gitea ]; then', "; then",
         "section 5 Gitea block, another application"),
        ("lib jobservice restarted on every run", LIB, '\\"${version}\\"', '\\"${version}-$RANDOM\\"',
         "jobservice unchanged re-run: jobservice restarted 1"),
        ("lib jobservice rollout not awaited", LIB, "kubectl rollout status deployment/harbor-jobservice -n devtools --timeout=600s", ":",
         "jobservice restart does not take: rc=0"),
        ("lib primary looked up once", LIB, "    primary=$(kubectl get pod -n database",
         "    [ \"${attempt}\" -gt 1 ] || primary=$(kubectl get pod -n database", "login switchover"),
        ("lib gives up without a primary", LIB, 'why="no primary pod for narwhal-db"', 'echo "no primary pod" >&2; return 1',
         "login no primary at first"),
        ("lib exec failure reported as rejected", LIB, '*) why="cannot exec in primary pod ${primary}" ;;',
         '*) why="login rejected" ;;', "reported as a rejected login"),
        ("harbor second check is a single attempt", HARBOR, "for attempt in $(seq 1 10); do\n      if pods_env_is",
         "for attempt in 1; do\n      if pods_env_is", "harbor new pod not readable at once"),
        ("lib login over the trusted local socket", LIB, "psql -w -h narwhal-db-rw.database.svc.cluster.local", "psql -w"),
        ("lib empty password reaches psql", LIB, 'echo "db_login_ok: empty password for role ${role}" >&2\n    return 1', "return 0"),
        ("lib stale pod counted as current", LIB, '[ "${have}" = "${want}" ]\' sh "${var}"', "true' sh \"${var}\""),
        ("lib password on argv", LIB, 'sh "${role}" "${db}"', 'sh "${role}" "${db}" "${pw}"'),
        ("lib no live pod counted as current", LIB, '[ -n "${pods}" ] || return 1', ":"),
    ]


def load():
    src = {str(p): p.read_text(encoding="utf-8") for p in sorted(Path("scripts").rglob("*.sh"))
           if not str(p).startswith("scripts/test/")}
    src[RUNBOOK] = Path(RUNBOOK).read_text(encoding="utf-8")
    return src


def main():
    src = load()
    errs = check(src)
    for e in errs:
        print(f"FAIL: {e}")
    if errs:
        return 1
    if "--mutation-verify" in sys.argv:
        def survives(mutation):
            label, path, old, new, *expect = mutation
            if src[path].count(old) < 1:
                return f"FAIL: mutation '{label}' no longer applies"
            # a change in one app's file can only break that app's cases; lib.sh is shared
            apps = {HARBOR: ("harbor",), RUNBOOK: ("harbor",), KEYCLOAK: ("keycloak",), GITEA: ("gitea",)}
            # the runbook's paste cases need only themselves
            lanes = apps.get(path, tuple(APPS))
            if expect and expect[0].startswith(("save block", "section 4", "section 5", "section 6", "resume")):
                lanes = ("runbook",)
            found = check({**src, path: src[path].replace(old, new, 1)}, lanes,
                          expect[0] if expect else "")
            if expect and not any(expect[0] in e for e in found):
                return f"FAIL: mutation '{label}' was not caught for its reason ({expect[0]}): {found[:3]}"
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
