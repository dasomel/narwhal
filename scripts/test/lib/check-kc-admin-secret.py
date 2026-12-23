#!/usr/bin/env python3
"""R479 (D-1018-KC-SECRET, D-1018-KCADM-CONFIG, #1018, #573): Keycloak admin login Secret, kcadm session file, no secret in messages.

Since #573 the master-realm admin is iam/keycloak-admin; iam/keycloak-initial-admin (operator temp-admin) returns
invalid_grant once the migration ran. Pinned here:
  - every non-comment mention of keycloak-initial-admin under scripts/ and portal/scripts/ is allowlisted with a
    reason: the lib.sh helper fallback, 11-1's own bootstrap read, and the workstation scripts whose default is
    overridden by keycloak-admin on the very next line; anything else is a hardcoded login credential read;
  - 13-2 takes the Secret from $(keycloak_admin_secret) (it sources lib.sh);
  - stub-run of the real lib.sh keycloak_admin_secret and verify-cluster kc_admin_secret against a fake kubectl
    (bash 3.2 compatible): keycloak-admin exists -> it is used; NotFound -> keycloak-initial-admin; any other kubectl
    error -> no Secret name and rc 1 (fail closed, never a silent fall back to the retired credential);
  - verify-cluster's FAIL message names the Secret that was used;
  - D-1018-KCADM-CONFIG (the measured cause of #1018): the pod root filesystem is read-only, so kcadm's default
    HOME/.keycloak session file cannot be created ("Failed to create config file"). verify-cluster's kcadm_login
    and kcadm() both pass --config <per-run path directly under /tmp> as the LAST arguments (after the subcommand
    args, the only position with live evidence); a stub-run shows the same path on both calls, KC_CFG carries
    ${RANDOM} beyond $$, and the file is removed on the normal path AND on an interrupt (EXIT handler chained onto
    any existing one; stub-run with SIGINT and with a pre-existing EXIT handler);
  - D-1018-NO-SECRET-IN-MSG: no echo/printf/fail/pass/warn in verify-cluster or the admin-credential scripts expands a
    password/token variable (a ${VAR:-x} or ${VAR:+x} form prints the value itself: `${P:+read}${P:-empty}` -> `readx`;
    the one allowed printf is the stdin pipe into kubectl exec -i), and the FAIL branch stub-run with a dummy password
    prints only `read` or `empty`.
--mutation-verify re-runs the check on broken copies; each mutation must fail for its expected reason.
"""
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

LIB = "scripts/common/lib.sh"
VERIFY = "scripts/test/verify-cluster.sh"
P13 = "scripts/cluster/13-2-narwhal-portal-bindings.sh"
P112 = "scripts/cluster/11-2-keycloak-config.sh"
BOOT = "scripts/cluster/11-1-keycloak-admin.sh"
SSO = "scripts/test/test-sso.sh"
CRED = "scripts/test/show-credentials.sh"
# file -> (regex of the one allowed code line, reason)
ALLOW = {
    LIB: (r"^\s*1\) echo keycloak-initial-admin ;;$", "helper fallback before 11-1 ran"),
    VERIFY: (r"^\s*\*\"Error from server \(NotFound\)\"\*\) echo keycloak-initial-admin ;;$", "workstation helper, NotFound only"),
    BOOT: (r'^BOOT_SECRET="keycloak-initial-admin"$', "11-1 creates the permanent admin from the bootstrap one"),
    SSO: (r"^\s*local user pass secret=keycloak-initial-admin$", "default, overridden by keycloak-admin on the next line"),
    CRED: (r"^KC_ADMIN_SECRET=keycloak-initial-admin$", "default, overridden by keycloak-admin on the next line"),
}
OVERRIDE = re.compile(r"get secret keycloak-admin -n iam >/dev/null 2>&1 && (KC_ADMIN_SECRET|secret)=keycloak-admin")
KUBECTL = {
    "exists": "echo secret/keycloak-admin; exit 0",
    "notfound": 'echo "Error from server (NotFound): secrets \\"keycloak-admin\\" not found" >&2; exit 1',
    "other": 'echo "Unable to connect to the server: dial tcp: timeout" >&2; exit 1',
}
WANT = {"exists": ("keycloak-admin", 0), "notfound": ("keycloak-initial-admin", 0), "other": ("", 1)}
# Files that read Keycloak admin credentials (show-credentials prints them on purpose through `row`, which is not scanned).
PWFILES = [VERIFY, P13, BOOT, P112, "scripts/cluster/11-3-keycloak-clients.sh", SSO]
MSG_CMD = re.compile(r"^\s*(?:echo|printf|fail|pass|warn)\b")
SECRET_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z_0-9]*)(:[-+=?]|\})?")
# Variables that hold a credential VALUE: *PASS*/*PASSWORD*, *_PW, and bearer/access/admin tokens. Names of Secrets
# (KC_ADMIN_SECRET, PERM_SECRET), counters (PASS_COUNT) and token claims (TOKEN_ISS) are not values.
SECRET_VALUE = re.compile(r"(PASS(?!_COUNT)|_PW$|^PW$|(^|_)(ACCESS|ADMIN|BEARER)_?TOKEN$|^TOKEN$)")
FAIL_LINE = re.compile(r'^\s*fail "OIDC groups claim: Keycloak admin CLI login failed.*$', re.M)


def code_lines(text):
    return [(i, l) for i, l in enumerate(text.splitlines(), 1) if not l.lstrip().startswith("#")]


def code_text(text):
    return "\n".join(l for _, l in code_lines(text))


def func(text, name):
    m = re.search(rf"^( *){name}\(\) \{{\n.*?^\1\}}\n", text, re.M | re.S)
    return m.group(0) if m else None


def run_select(body, call, kubectl_body):
    """Run a function body under /bin/bash with a fake kubectl; return (stdout, rc)."""
    with tempfile.TemporaryDirectory() as d:
        k = Path(d, "kubectl")
        k.write_text("#!/bin/bash\n" + kubectl_body + "\n")
        k.chmod(0o755)
        prog = f'PATH="{d}:$PATH"\n{body}\nout=$({call}); rc=$?\necho "OUT=${{out}} RC=${{rc}}"'
        r = subprocess.run(["/bin/bash", "-c", prog], capture_output=True, text=True, timeout=HANG_TIMEOUT)
        m = re.search(r"OUT=(.*) RC=(\d+)", r.stdout)
        return (m.group(1), int(m.group(2))) if m else (r.stdout + r.stderr, -1)


def config_run(src):
    """Stub-run the real kcadm_login/kcadm bodies in two separate shells; return the argv tails of each call per run."""
    login = func(src[VERIFY], "kcadm_login")
    pm = re.search(r"^ *kcadm\(\) \{.*\}$", src[VERIFY], re.M)  # one-line function
    plain = pm.group(0) if pm else None
    m = re.search(r'^ *KC_CFG="[^"]*"$', code_text(src[VERIFY]), re.M)
    if not (login and plain and m):
        return None
    runs = []
    for _ in range(2):
        with tempfile.TemporaryDirectory() as d:
            k = Path(d, "kubectl")
            k.write_text("#!/bin/bash\nprintf 'CALL\\n' >> \"$LOG\"\nprintf '%s\\n' \"$@\" >> \"$LOG\"\n")
            k.chmod(0o755)
            log = Path(d, "calls.log")
            prog = (f'PATH="{d}:$PATH"\nexport LOG="{log}"\nKC_ADMIN_PASS=pw\n{m.group(0)}\n{login}\n{plain}\n'
                    "kcadm_login config credentials --user u </dev/null\nkcadm get clients -r narwhal </dev/null")
            subprocess.run(["/bin/bash", "-c", prog], capture_output=True, text=True, timeout=HANG_TIMEOUT)
            runs.append([[x for x in c.split("\n") if x] for c in log.read_text().split("CALL\n") if c] if log.exists() else [])
    return runs


def cleanup_run(src, with_prev):
    """Stub-run the real cleanup/EXIT-handler lines, interrupt the shell, return the kubectl log + stdout."""
    t = code_text(src[VERIFY])
    m = re.search(r"^ *kc_cfg_cleanup\(\) \{.*?(?=^ *first_id\(\))", t, re.M | re.S)
    cfg = re.search(r'^ *KC_CFG="[^"]*"$', t, re.M)
    if not (m and cfg):
        return None
    with tempfile.TemporaryDirectory() as d:
        k = Path(d, "kubectl")
        k.write_text("#!/bin/bash\nprintf '%s\\n' \"$*\" >> \"$LOG\"\n")
        k.chmod(0o755)
        log = Path(d, "calls.log")
        prev = "trap 'echo PREV_HANDLER_RAN' EXIT\n" if with_prev else ""
        prog = f'PATH="{d}:$PATH"\nexport LOG="{log}"\n{prev}{cfg.group(0)}\n{m.group(0)}\nkill -INT $$\nsleep 5\n'
        r = subprocess.run(["/bin/bash", "-c", prog], capture_output=True, text=True, timeout=HANG_TIMEOUT)
        return (log.read_text() if log.exists() else "") + "|" + r.stdout


def fail_run(src, pw, secret):
    """Stub-run the FAIL-branch state lines + the real fail line with a dummy password; return what fail would print."""
    t = code_text(src[VERIFY])
    st = re.findall(r"^ *KC_PW_STATE=.*$|^ *\[ -[nz] \"\$\{KC_ADMIN_PASS\}\" \] \|\| KC_PW_STATE=.*$", t, re.M)
    fl = FAIL_LINE.search(t)
    if not fl:
        return None
    prog = f'fail() {{ echo "FAILMSG $*"; }}\nKC_ADMIN_PASS={pw}\nKC_ADMIN_SECRET={secret}\n' + "\n".join(st) + "\n" + fl.group(0) + "\n"
    r = subprocess.run(["/bin/bash", "-c", prog], capture_output=True, text=True, timeout=HANG_TIMEOUT)
    return r.stdout + r.stderr


def leaks(src):
    errs = []
    for f in PWFILES:
        for i, line in code_lines(src[f]):
            for m in SECRET_VAR.finditer(line):
                name, mod = m.group(1), m.group(2)
                if not SECRET_VALUE.search(name):
                    continue
                if mod and mod != "}":
                    errs.append(f"{f}:{i} expands secret variable {name} through '{mod}' (prints the value): {line.strip()[:90]}")
                elif MSG_CMD.match(line) and "| kubectl exec -i" not in line:
                    errs.append(f"{f}:{i} message expands secret variable {name}: {line.strip()[:90]}")
    return errs


def check(src):
    errs = []
    for f, text in src.items():
        for i, line in code_lines(text):
            if "keycloak-initial-admin" not in line:
                continue
            ok = ALLOW.get(f)
            if not (ok and re.search(ok[0], line)):
                errs.append(f"{f}:{i} reads keycloak-initial-admin outside the allowlist: {line.strip()}")
    for f in (SSO, CRED):
        if not OVERRIDE.search(code_text(src[f])):
            errs.append(f"{f} no longer prefers iam/keycloak-admin after its keycloak-initial-admin default")
    if "$(keycloak_admin_secret)" not in src[P13] or "source /home/vagrant/scripts/common/lib.sh" not in src[P13]:
        errs.append("13-2 must pick the Secret via $(keycloak_admin_secret) and source lib.sh")
    secret_exists = func(src[LIB], "secret_exists")
    lib_fn = func(src[LIB], "keycloak_admin_secret")
    ver_fn = func(src[VERIFY], "kc_admin_secret")
    if not (secret_exists and lib_fn):
        errs.append("lib.sh secret_exists/keycloak_admin_secret not found")
    if not ver_fn:
        errs.append("verify-cluster kc_admin_secret not found")
    for label, body, call in (("lib.sh", (secret_exists or "") + (lib_fn or ""), "keycloak_admin_secret"),
                              ("verify-cluster", ver_fn or "", "kc_admin_secret")):
        if not body.strip():
            continue
        for case, exp in WANT.items():
            got = run_select(body, call, KUBECTL[case])
            if got != exp:
                errs.append(f"{label} selection, kubectl {case}: got {got}, want {exp}")
    v = code_text(src[VERIFY])
    if "kcadm_login config credentials" not in v or '[ -n "${KC_ADMIN_SECRET}" ]' not in v:
        errs.append("verify-cluster login must be gated on a determined KC_ADMIN_SECRET")
    if "(admin secret iam/${KC_ADMIN_SECRET:-" not in v:
        errs.append("verify-cluster login FAIL message must name the admin Secret used")
    # --config: present, last, same path, under /tmp, unique beyond $$
    runs = config_run(src)
    if runs is None:
        errs.append("verify-cluster KC_CFG / kcadm_login / kcadm not found")
    else:
        a, b = runs
        if len(a) != 2 or any("--config" not in c for c in a):
            errs.append(f"verify-cluster kcadm_login and kcadm() must both pass --config (got {a})")
        else:
            if any(c[-2] != "--config" for c in a):
                errs.append(f"--config must be the last argument pair after the subcommand args on both calls (got {a})")
            paths = [c[c.index("--config") + 1] for c in a]
            if paths[0] != paths[1]:
                errs.append(f"login and follow-up kcadm() use different config paths: {paths}")
            elif not re.match(r"^/tmp/[^/]+$", paths[0]):
                errs.append(f"kcadm config path must be a file directly under /tmp (writable emptyDir), got {paths[0]}")
            elif len(b) == 2 and "--config" in b[0] and b[0][b[0].index("--config") + 1] == paths[0]:
                errs.append("kcadm config path is not unique per run")
    cfg = re.search(r'^ *KC_CFG="([^"]*)"$', v, re.M)
    if cfg and "${RANDOM}" not in cfg.group(1):
        errs.append("KC_CFG needs a per-run unique component (${RANDOM}) beyond $$")
    # cleanup: statements on non-comment lines, normal path + interrupt path
    if not re.search(r"^\s*kc_cfg_cleanup\(\) \{ kubectl exec .* rm -f \"\$\{KC_CFG\}\"", v, re.M):
        errs.append("kc_cfg_cleanup must remove ${KC_CFG} in the pod (non-comment code)")
    if not re.search(r"^\s*kc_cfg_cleanup\s*$", v, re.M):
        errs.append("kc_cfg_cleanup must also be called on the normal path (PASS and FAIL), after the if/else")
    for with_prev in (False, True):
        out = cleanup_run(src, with_prev)
        if out is None:
            errs.append("verify-cluster EXIT-handler cleanup lines not found")
        else:
            if "rm -f /tmp/kcadm-verify-" not in out:
                errs.append(f"interrupt (SIGINT) does not remove the kcadm config file (existing EXIT handler: {with_prev})")
            if with_prev and "PREV_HANDLER_RAN" not in out:
                errs.append("the EXIT handler must be chained onto the existing one, not replace it")
    # no secret in messages
    errs.extend(leaks(src))
    for pw, secret, want in (("DUMMY-pw-4711", "keycloak-admin", "password read"), ("", "keycloak-admin", "password empty")):
        out = fail_run(src, pw, secret)
        if out is None:
            errs.append("verify-cluster login FAIL line not found")
        elif (pw and pw in out) or want not in out:
            errs.append(f"FAIL branch must print only '{want}' and never the password (got: {out.strip()[:120]})")
    return errs


def mutations():
    """name -> (mutator, substring that must appear in at least one reported error)."""
    def rep(f, a, b):
        def fn(src):
            assert a in src[f], (f, a)
            src[f] = src[f].replace(a, b, 1)
        return fn

    pick = "if err=$(kubectl get secret keycloak-admin -n iam -o name 2>&1 >/dev/null); then"
    cfg = '--config "${KC_CFG}" 2>/dev/null'
    login_tail = 'sh "$@" ' + cfg
    plain_tail = 'kcadm.sh "$@" ' + cfg + "; }"
    leak = 'password ${KC_PW_STATE})"'
    return {
        "login drops --config": (rep(VERIFY, login_tail, 'sh "$@" 2>/dev/null'), "must both pass --config"),
        "follow-up kcadm() drops --config": (rep(VERIFY, plain_tail, 'kcadm.sh "$@" 2>/dev/null; }'), "must both pass --config"),
        "login puts --config before the subcommand args": (rep(VERIFY, login_tail, 'sh --config "${KC_CFG}" "$@" 2>/dev/null'), "last argument pair"),
        "kcadm() puts --config before the subcommand args": (rep(VERIFY, plain_tail, 'kcadm.sh --config "${KC_CFG}" "$@" 2>/dev/null; }'), "last argument pair"),
        "config path under /opt/keycloak": (rep(VERIFY, 'KC_CFG="/tmp/', 'KC_CFG="/opt/keycloak/.keycloak/'), "directly under /tmp"),
        "config path fixed, shared between runs": (rep(VERIFY, 'KC_CFG="/tmp/kcadm-verify-$$-${RANDOM}.config"', 'KC_CFG="/tmp/kcadm-verify.config"'), "per-run unique"),
        "config path only $$ (no RANDOM)": (rep(VERIFY, 'KC_CFG="/tmp/kcadm-verify-$$-${RANDOM}.config"', 'KC_CFG="/tmp/kcadm-verify-$$.config"'), "beyond $$"),
        "login and follow-up use different paths": (rep(VERIFY, plain_tail, 'kcadm.sh "$@" --config "${KC_CFG}.x" 2>/dev/null; }'), "different config paths"),
        "cleanup function no longer removes the file": (rep(VERIFY, 'rm -f "${KC_CFG}" >/dev/null 2>&1 || true; }', 'true; }'), "must remove ${KC_CFG}"),
        "cleanup only mentioned in a comment": (rep(VERIFY, 'kc_cfg_cleanup() { kubectl exec -n iam keycloak-0 -c keycloak -- rm -f "${KC_CFG}" >/dev/null 2>&1 || true; }',
                                                   '# rm -f "${KC_CFG}"\n    kc_cfg_cleanup() { true; }'), "must remove ${KC_CFG}"),
        "normal-path cleanup call dropped": (rep(VERIFY, "    kc_cfg_cleanup\n", "    :\n"), "normal path"),
        "EXIT handler not installed": (rep(VERIFY, 'trap "kc_cfg_cleanup; ${KC_PREV_EXIT_CMD}" EXIT', 'trap "" EXIT'), "interrupt (SIGINT)"),
        "EXIT handler replaces an existing one": (rep(VERIFY, 'trap "kc_cfg_cleanup; ${KC_PREV_EXIT_CMD}" EXIT', 'trap "kc_cfg_cleanup" EXIT'), "chained onto the existing"),
        "line-1129 bug: FAIL expands the password through :+/:-": (rep(VERIFY, leak, 'password ${KC_ADMIN_PASS:+read}${KC_ADMIN_PASS:-empty})"'), "through ':+'"),
        "FAIL prints the bare password variable": (rep(VERIFY, leak, 'password ${KC_ADMIN_PASS})"'), "message expands secret variable KC_ADMIN_PASS"),
        "FAIL default form on the password": (rep(VERIFY, leak, 'password ${KC_ADMIN_PASS:-empty})"'), "through ':-'"),
        "state variable assigned from the password": (rep(VERIFY, 'KC_PW_STATE="read"', 'KC_PW_STATE="read ${KC_ADMIN_PASS}"'), "FAIL branch must print only"),
        "echo of the admin password in 13-2": (rep(P13, 'for attempt in $(seq 1 24); do', 'for attempt in $(seq 1 24); do\n    echo "login with ${KC_ADMIN_PASS}"'), "message expands secret variable KC_ADMIN_PASS"),
        "verify-cluster back on the hardcoded bootstrap secret": (rep(VERIFY, 'KC_ADMIN_SECRET=$(kc_admin_secret) || KC_ADMIN_SECRET=""', "KC_ADMIN_SECRET=keycloak-initial-admin"), "outside the allowlist"),
        "verify-cluster fallback reordered (initial first)": (rep(VERIFY, pick + "\n        echo keycloak-admin", pick + "\n        echo keycloak-initial-admin"), "kubectl exists"),
        "verify-cluster drops the existence check": (rep(VERIFY, pick, "if err=$(true); then"), "kubectl notfound"),
        "verify-cluster falls back on any error (fail open)": (rep(VERIFY, "          *) return 1 ;;", "          *) echo keycloak-initial-admin ;;"), "kubectl other"),
        "verify-cluster login not gated on the secret": (rep(VERIFY, '[ -n "${KC_ADMIN_SECRET}" ] && [ -n "${KC_ADMIN_PASS}" ]', '[ -n "${KC_ADMIN_PASS}" ]'), "gated on a determined"),
        "verify-cluster FAIL stops naming the secret": (rep(VERIFY, "(admin secret iam/${KC_ADMIN_SECRET:-", "(admin secret iam/${KC_ADMIN_X:-"), "name the admin Secret"),
        "lib helper fails open": (rep(LIB, "    *) return 1 ;;\n  esac\n}\n\n# kc_exec_pw", "    *) echo keycloak-initial-admin ;;\n  esac\n}\n\n# kc_exec_pw"), "lib.sh selection, kubectl other"),
        "lib helper reordered": (rep(LIB, "0) echo keycloak-admin ;;", "0) echo keycloak-initial-admin ;;"), "lib.sh selection, kubectl exists"),
        "13-2 back on the inline bootstrap default": (rep(P13, "KC_ADMIN_SECRET=$(keycloak_admin_secret)", "KC_ADMIN_SECRET=keycloak-initial-admin"), "13-2 must pick"),
        "new hardcoded login read in 11-2": (rep(P112, "KC_ADMIN_SECRET=$(keycloak_admin_secret)", "KC_ADMIN_SECRET=keycloak-initial-admin"), "outside the allowlist"),
        "test-sso drops the keycloak-admin preference": (rep(SSO, "get secret keycloak-admin -n iam >/dev/null 2>&1 && secret=keycloak-admin", ":"), "no longer prefers"),
        "show-credentials drops the keycloak-admin preference": (rep(CRED, "get secret keycloak-admin -n iam >/dev/null 2>&1 && KC_ADMIN_SECRET=keycloak-admin", ":"), "no longer prefers"),
    }


def load():
    paths = sorted(Path("scripts").rglob("*.sh")) + sorted(Path("portal/scripts").glob("*.sh"))
    return {str(p): p.read_text(encoding="utf-8") for p in paths}


def main():
    base = load()
    errs = check(base)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        muts = mutations()
        bad = 0
        for name, (fn, reason) in muts.items():
            src = dict(base)
            fn(src)
            got = check(src)
            if not got:
                print(f"MUTATION SURVIVED: {name}", file=sys.stderr)
                bad += 1
            elif not any(reason in e for e in got):
                print(f"MUTATION CAUGHT FOR THE WRONG REASON: {name} (want '{reason}', got {got[:2]})", file=sys.stderr)
                bad += 1
        if bad:
            return 1
        print(f"{len(muts)} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
