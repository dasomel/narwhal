#!/usr/bin/env python3
"""R479 (D-1018-KC-SECRET, #1018, #573): no kcadm/admin login reads the retired bootstrap Secret.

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
    and kcadm() both pass --config <per-run path directly under /tmp>; a stub-run shows the same path on the login
    and on the follow-up call, the path differs between runs, and the config file is removed afterwards.
--mutation-verify re-runs the check on broken copies and requires each to fail.
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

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


def code_lines(text):
    return [(i, l) for i, l in enumerate(text.splitlines(), 1) if not l.lstrip().startswith("#")]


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
        r = subprocess.run(["/bin/bash", "-c", prog], capture_output=True, text=True, timeout=30)
        m = re.search(r"OUT=(.*) RC=(\d+)", r.stdout)
        return (m.group(1), int(m.group(2))) if m else (r.stdout + r.stderr, -1)


def config_run(src):
    """Stub-run the real kcadm_login/kcadm bodies in two separate shells; return the --config path of each call per run."""
    login = func(src[VERIFY], "kcadm_login")
    pm = re.search(r"^ *kcadm\(\) \{.*\}$", src[VERIFY], re.M)  # one-line function
    plain = pm.group(0) if pm else None
    m = re.search(r'^ *KC_CFG="[^"]*"$', src[VERIFY], re.M)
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
            subprocess.run(["/bin/bash", "-c", prog], capture_output=True, text=True, timeout=30)
            calls = [c.split("\n") for c in log.read_text().split("CALL\n") if c] if log.exists() else []
            runs.append([c[c.index("--config") + 1] if "--config" in c and c.index("--config") + 1 < len(c) else None for c in calls])
    return runs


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
        if not OVERRIDE.search("\n".join(l for _, l in code_lines(src[f]))):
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
    v = src[VERIFY]
    if "kcadm_login config credentials" not in v or '[ -n "${KC_ADMIN_SECRET}" ]' not in v:
        errs.append("verify-cluster login must be gated on a determined KC_ADMIN_SECRET")
    if "(admin secret iam/${KC_ADMIN_SECRET:-" not in v:
        errs.append("verify-cluster login FAIL message must name the admin Secret used")
    runs = config_run(src)
    if runs is None:
        errs.append("verify-cluster KC_CFG / kcadm_login / kcadm not found")
    else:
        a, b = runs
        if len(a) != 2 or None in a:
            errs.append(f"verify-cluster kcadm_login and kcadm() must both pass --config (got {a})")
        elif a[0] != a[1]:
            errs.append(f"login and follow-up kcadm() use different config paths: {a}")
        elif not re.match(r"^/tmp/[^/]+$", a[0]):
            errs.append(f"kcadm config path must be a file directly under /tmp (writable emptyDir), got {a[0]}")
        elif b and b[0] == a[0]:
            errs.append("kcadm config path is not unique per run")
    if 'rm -f "${KC_CFG}"' not in v:
        errs.append("verify-cluster must remove its kcadm config file afterwards")
    return errs


def mutations():
    def rep(f, a, b):
        def fn(src):
            assert a in src[f], (f, a)
            src[f] = src[f].replace(a, b, 1)
        return fn

    pick = "if err=$(kubectl get secret keycloak-admin -n iam -o name 2>&1 >/dev/null); then"
    cfg = '--config "${KC_CFG}" 2>/dev/null'
    return {
        "login drops --config": rep(VERIFY, 'sh "$@" ' + cfg, 'sh "$@" 2>/dev/null'),
        "follow-up kcadm() drops --config": rep(VERIFY, 'kcadm.sh "$@" ' + cfg + "; }", 'kcadm.sh "$@" 2>/dev/null; }'),
        "config path under /opt/keycloak": rep(VERIFY, 'KC_CFG="/tmp/', 'KC_CFG="/opt/keycloak/.keycloak/'),
        "config path fixed, shared between runs": rep(VERIFY, 'KC_CFG="/tmp/kcadm-verify-$$-${RANDOM}.config"', 'KC_CFG="/tmp/kcadm-verify.config"'),
        "login and follow-up use different paths": rep(VERIFY, 'kcadm.sh "$@" ' + cfg + "; }", 'kcadm.sh "$@" --config "${KC_CFG}.x" 2>/dev/null; }'),
        "config file never removed": rep(VERIFY, 'rm -f "${KC_CFG}"', "true"),
        "verify-cluster back on the hardcoded bootstrap secret": rep(VERIFY, 'KC_ADMIN_SECRET=$(kc_admin_secret) || KC_ADMIN_SECRET=""', "KC_ADMIN_SECRET=keycloak-initial-admin"),
        "verify-cluster fallback reordered (initial first)": rep(VERIFY, pick + "\n        echo keycloak-admin", pick + "\n        echo keycloak-initial-admin"),
        "verify-cluster drops the existence check": rep(VERIFY, pick, "if err=$(true); then"),
        "verify-cluster falls back on any error (fail open)": rep(VERIFY, "          *) return 1 ;;", "          *) echo keycloak-initial-admin ;;"),
        "verify-cluster login not gated on the secret": rep(VERIFY, '[ -n "${KC_ADMIN_SECRET}" ] && [ -n "${KC_ADMIN_PASS}" ]', '[ -n "${KC_ADMIN_PASS}" ]'),
        "verify-cluster FAIL stops naming the secret": rep(VERIFY, "(admin secret iam/${KC_ADMIN_SECRET:-", "(admin secret iam/${KC_ADMIN_X:-"),
        "lib helper fails open": rep(LIB, "    *) return 1 ;;\n  esac\n}\n\n# kc_exec_pw", "    *) echo keycloak-initial-admin ;;\n  esac\n}\n\n# kc_exec_pw"),
        "lib helper reordered": rep(LIB, "0) echo keycloak-admin ;;", "0) echo keycloak-initial-admin ;;"),
        "13-2 back on the inline bootstrap default": rep(P13, "KC_ADMIN_SECRET=$(keycloak_admin_secret)", "KC_ADMIN_SECRET=keycloak-initial-admin"),
        "new hardcoded login read in 11-2": rep(P112, "KC_ADMIN_SECRET=$(keycloak_admin_secret)", "KC_ADMIN_SECRET=keycloak-initial-admin"),
        "test-sso drops the keycloak-admin preference": rep(SSO, "get secret keycloak-admin -n iam >/dev/null 2>&1 && secret=keycloak-admin", ":"),
        "show-credentials drops the keycloak-admin preference": rep(CRED, "get secret keycloak-admin -n iam >/dev/null 2>&1 && KC_ADMIN_SECRET=keycloak-admin", ":"),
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
        for name, fn in muts.items():
            src = dict(base)
            fn(src)
            if not check(src):
                print(f"MUTATION SURVIVED: {name}", file=sys.stderr)
                bad += 1
        if bad:
            return 1
        print(f"{len(muts)} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
