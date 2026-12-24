#!/usr/bin/env python3
"""R477 (D-KC-ADMIN-ARGV, #1005): no script puts the Keycloak admin password on an argv.

`kcadm.sh config credentials --password <pw>` run through `kubectl exec` leaves the password in `ps` on the
host and in /proc/<pid>/cmdline in the container. The only accepted form is the one 11-1 introduced (#573):
the password goes over `kubectl exec -i` stdin, the container shell reads it into KC_CLI_PASSWORD and exec's
kcadm, which logs in with it when --password is omitted. This check pins:
  - no scripts/**/*.sh passes --password / --new-password / -p to kcadm (logical lines, `\\` continuations
    joined, comments ignored), except the allowlisted throwaway-container script, each entry with a reason;
  - 11-2 creates keycloak-user-passwords from a stdin manifest (stringData), never --from-literal;
  - every kcadm `config credentials` call goes through kc_exec_pw (lib.sh) or kcadm_login (verify-cluster.sh), and a
    script that calls kc_exec_pw sources common/lib.sh (or defines it) -- 13-2 did not, and every login failed silently;
  - kc_exec_pw and kcadm_login keep the stdin -> KC_CLI_PASSWORD wiring, and a stub-run (real function bodies, stub
    kubectl and kcadm) shows the password in neither argv and in KC_CLI_PASSWORD of kcadm, with the args intact.
--mutation-verify re-runs the check on broken copies and requires each to fail for its expected reason.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

LIB = "scripts/common/lib.sh"
VERIFY = "scripts/test/verify-cluster.sh"
LOGINS = {
    "scripts/cluster/11-1-keycloak-admin.sh": "kc_exec_pw",
    "scripts/cluster/11-2-keycloak-config.sh": "kc_exec_pw",
    "scripts/cluster/11-3-keycloak-clients.sh": "kc_exec_pw",
    "scripts/cluster/13-2-narwhal-portal-bindings.sh": "kc_exec_pw",
    VERIFY: "kcadm_login",
}
# path -> reason. A reason is mandatory and the entry must still need it (stale entries fail).
ALLOWLIST = {
    "scripts/test/t2/keycloak.sh": "throwaway docker container with a generated test password, not the platform Keycloak; "
                                   "docker exec argv is visible only on the disposable test host",
}
PW_FLAG = r"--(?:new-)?password(?![-\w])"
LOGINS_13_2 = "scripts/cluster/13-2-narwhal-portal-bindings.sh"
SECRET = "s3cr3t-PW-value"
STDIN_PIPE_RE = re.compile(r"printf '%s\\n' \"\$\{[A-Za-z_]+\}\" \| kubectl exec -i\b")


def logical_lines(text):
    """(first line number, statement) with backslash continuations joined and comment lines dropped."""
    out, buf, start = [], "", 0
    for i, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = i
        if line.lstrip().startswith("#"):
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((start, buf + line))
        buf = ""
    return out


CALL = r"(?:^\s*|[;&|(]\s*|\$\(\s*|&&\s*|(?:\b(?:do|then|else|while|until|if)\s+|!\s*)+)"


def calls(stmt, name):
    return re.search(CALL + name + r"\s", stmt) is not None


def defines(text, name):
    return re.search(rf"^[ \t]*{name}\(\) \{{", text, re.M) is not None


def func_body(text, name):
    m = re.search(rf"^[ \t]*{name}\(\) \{{\n.*?^[ \t]*\}}\n", text, re.M | re.S)
    return m.group(0) if m else None


KUBECTL_STUB = (
    "#!/bin/bash\n"
    'printf \'%s\\n\' "$@" > "$LOG/kubectl.argv"\n'
    'if [ "$1" = get ] && [ "$2" = secret ]; then\n'
    '  for a in "$@"; do case "$a" in\n'
    '    *.data.password*) printf %s "${PW64}"; exit 0;;\n'
    '    *.data.username*) printf %s dQ==; exit 0;;\n'
    '  esac; done\n'
    '  exit 0\nfi\n'
    "args=(\"$@\"); i=0; stdin=/dev/null\n"
    'while [ "${args[$i]}" != "--" ]; do [ "${args[$i]}" = "-i" ] && stdin=/dev/stdin; i=$((i+1)); done\n'
    'rest=("${args[@]:$((i+1))}")\n'
    'rest[2]="${rest[2]//\\/opt\\/keycloak\\/bin\\/kcadm.sh/$STUB_KCADM}"\n'
    'exec "${rest[@]}" < "$stdin"\n')


def stub_run(script, errs, label, expect_args=("config", "credentials"), user="u"):
    """Run `script` with a stub kubectl/kcadm first on PATH; the password must reach kcadm only via KC_CLI_PASSWORD."""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "kcadm.sh").write_text('#!/bin/bash\nprintf \'%s\\n\' "$@" > "$LOG/kcadm.argv"\nprintf \'%s\' "${KC_CLI_PASSWORD-}" > "$LOG/kcadm.pw"\n')
        (d / "kubectl").write_text(KUBECTL_STUB)
        for n in ("kcadm.sh", "kubectl"):
            (d / n).chmod(0o755)
        pw64 = subprocess.run(["base64"], input=SECRET, capture_output=True, text=True).stdout.strip()
        env = dict(os.environ, LOG=str(d), STUB_KCADM=str(d / "kcadm.sh"), PW64=pw64, PATH=f"{d}:{os.environ['PATH']}")
        res = subprocess.run(["bash", "-c", f"set -euo pipefail\nKC_ADMIN_PASS={SECRET}\n{script}"],
                             capture_output=True, text=True, timeout=HANG_TIMEOUT, env=env)
        if res.returncode != 0:
            errs.append(f"{label}: stub run failed rc={res.returncode} ({res.stderr.strip().splitlines()[-1][:80] if res.stderr.strip() else 'no stderr'})")
            return
        got = lambda n: (d / n).read_text() if (d / n).exists() else ""
        if SECRET in got("kubectl.argv"):
            errs.append(f"{label}: password reaches the kubectl argv")
        if SECRET in got("kcadm.argv"):
            errs.append(f"{label}: password reaches the kcadm argv")
        if got("kcadm.pw") != SECRET:
            errs.append(f"{label}: kcadm does not receive the password in KC_CLI_PASSWORD")
        if tuple(got("kcadm.argv").split()[:2]) != expect_args or ("--user" not in got("kcadm.argv").split()):
            errs.append(f"{label}: kcadm arguments changed")


def empty_password_run(lib_fn, errs):
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "kubectl").write_text('#!/bin/bash\ntouch "$LOG/kubectl.ran"\n')
        (d / "kubectl").chmod(0o755)
        env = dict(os.environ, LOG=str(d), PATH=f"{d}:{os.environ['PATH']}")
        res = subprocess.run(["bash", "-c", f"set -uo pipefail\n{lib_fn}\nkc_exec_pw '' config credentials; echo rc=$?"],
                             capture_output=True, text=True, timeout=HANG_TIMEOUT, env=env)
        if "rc=1" not in res.stdout or (d / "kubectl.ran").exists():
            errs.append("kc_exec_pw must return 1 for an empty password before running kubectl/kcadm")


def login_function_run(text, errs):
    """Run 13-2's real wait_for_keycloak (and kc_exec) exactly as the script defines them, with the script's own
    lib.sh source line pointed at this checkout. An undefined kc_exec_pw fails here instead of being hidden by the
    2>/dev/null inside the `if`."""
    wk, kx = func_body(text, "wait_for_keycloak"), func_body(text, "kc_exec")
    if not wk or not kx:
        errs.append("13-2 wait_for_keycloak/kc_exec not found")
        return
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    m = re.search(r"^\s*(?:source|\.)\s+\S*common/lib\.sh\s*$", code, re.M)
    src_line = f"source {Path('scripts/common/lib.sh').resolve()}\n" if m else ""
    stub_run(f"{src_line}sleep() {{ :; }}\n{kx}\n{wk}\nwait_for_keycloak >/dev/null", errs, "13-2 wait_for_keycloak")


def check(src):
    errs = []
    for f, reason in ALLOWLIST.items():
        if not reason.strip():
            errs.append(f"allowlist entry {f} has no reason")
        if f not in src or not re.search(r"--(new-)?password\b", src[f]):
            errs.append(f"allowlist entry {f} is stale (no password flag left)")
    for f, text in sorted(src.items()):
        stmts = logical_lines(text)
        for n, stmt in stmts:
            cfg = re.search(r"config credentials|set-password", stmt)
            kc = re.search(r"kcadm|kc_exec|kc_login", stmt)
            array_flag = re.search(r"^\s*(?:(?:local|declare|export|readonly)(?:\s+-\w+)*\s+)?\w+\+?=\(.*" + PW_FLAG, stmt)
            if f not in ALLOWLIST and ((re.search(PW_FLAG, stmt) and (kc or cfg)) or array_flag or (cfg and re.search(r"\s-p\b", stmt))):
                errs.append(f"{f}:{n} passes a password flag to kcadm (argv leak)")
            if "config credentials" in stmt and f not in ALLOWLIST and f != LIB:
                if not re.search(r"\b(kc_exec_pw|kcadm_login)\b", stmt):
                    errs.append(f"{f}:{n} kcadm config credentials without the stdin helper (kc_exec_pw/kcadm_login)")
        if f != LIB and any(calls(st, "kc_exec_pw") for _, st in stmts) and not defines(text, "kc_exec_pw"):
            if not re.search(r"^\s*(?:source|\.)\s+\S*common/lib\.sh\b", "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#")), re.M):
                errs.append(f"{f} calls kc_exec_pw but neither sources common/lib.sh nor defines it (the login would fail with command not found)")
        if f != VERIFY and any(calls(st, "kcadm_login") for _, st in stmts) and not defines(text, "kcadm_login"):
            errs.append(f"{f} calls kcadm_login without defining it")
    # keycloak-user-passwords: created from a stdin manifest, never --from-literal (values land on kubectl argv).
    f = "scripts/cluster/11-2-keycloak-config.sh"
    if f in src:
        for n, stmt in logical_lines(src[f]):
            if "keycloak-user-passwords" in stmt and "--from-literal" in stmt:
                errs.append(f"{f}:{n} builds keycloak-user-passwords with --from-literal (user passwords on kubectl argv)")
        if not re.search(r"kubectl create -f - <<MANIFEST\napiVersion: v1\nkind: Secret\nmetadata:\n  name: keycloak-user-passwords\n(?:.*\n)*?stringData:\n(?:  .*\n)*?MANIFEST", src[f]):
            errs.append(f"{f} must create keycloak-user-passwords from a stdin manifest (stringData)")
    for f, helper in LOGINS.items():
        if f not in src:
            errs.append(f"{f} missing")
            continue
        if not any("config credentials" in s and re.search(rf"\b{helper}\b", s) for _, s in logical_lines(src[f])):
            errs.append(f"{f} must log in with {helper} config credentials")
    lib = func_body(src[LIB], "kc_exec_pw")
    ver = func_body(src[VERIFY], "kcadm_login")
    for name, body in (("lib.sh kc_exec_pw", lib), (f"{VERIFY} kcadm_login", ver)):
        if body is None:
            errs.append(f"{name} not found")
            continue
        code = "\n".join(l for l in body.splitlines() if not l.lstrip().startswith("#"))
        if not STDIN_PIPE_RE.search(code):
            errs.append(f"{name} must pipe the password into kubectl exec -i")
        if "IFS= read -r KC_CLI_PASSWORD && export KC_CLI_PASSWORD && exec /opt/keycloak/bin/kcadm.sh" not in code:
            errs.append(f"{name} must read KC_CLI_PASSWORD from stdin, export it and exec kcadm")
        if re.search(r"--password|--new-password", code):
            errs.append(f"{name} passes a password flag")
    if lib and not errs:
        stub_run(lib + "\nkc_exec_pw \"${KC_ADMIN_PASS}\" config credentials --user u", errs, "kc_exec_pw")
        empty_password_run(lib, errs)
    if ver and not errs:
        stub_run("KC_CFG=/tmp/kcadm-stub.config\n" + ver + "\nkcadm_login config credentials --user u", errs, "verify-cluster kcadm_login")
    if LOGINS_13_2 in src:
        login_function_run(src[LOGINS_13_2], errs)
    return errs


def load():
    return {str(p): p.read_text(encoding="utf-8") for p in sorted(Path("scripts").rglob("*.sh"))}


def mutations():
    def rep(f, a, b):
        def fn(src):
            assert a in src[f], (f, a)
            src[f] = src[f].replace(a, b, 1)
        return fn

    def add_file(src):
        src["scripts/cluster/99-new.sh"] = 'kubectl exec -n iam keycloak-0 -- /opt/keycloak/bin/kcadm.sh config credentials \\\n  --user u \\\n  --password "${P}"\n'

    def add_var_file(src):
        src["scripts/cluster/99-var.sh"] = 'KC=/opt/keycloak/bin/kcadm.sh\n"$KC" config credentials \\\n  --user u --password "$P"\n'

    def add_while_file(src):
        src["scripts/cluster/99-while.sh"] = 'while ! kc_exec_pw "${P}" config credentials --user u; do sleep 1; done\n'

    def add_array_file(src):
        src["scripts/cluster/99-array.sh"] = 'f() {\n  local -a A=(--user u)\n  A+=(--password "$P")\n  readonly -a B=(--new-password "$P")\n}\n'

    out = []
    for f, helper in LOGINS.items():
        if f == VERIFY:
            out.append((f"{f} login back on --password argv", rep(f, "kcadm_login config credentials --server http://localhost:8080 \\\n         --realm master --user \"${KC_ADMIN_USER}\" >/dev/null",
                                                                "kcadm_login config credentials --server http://localhost:8080 \\\n         --realm master --user \"${KC_ADMIN_USER}\" --password \"${KC_ADMIN_PASS}\" >/dev/null"), "passes a password flag to kcadm"))
            out.append((f"{f} login drops the stdin helper", rep(f, "kcadm_login config credentials --server", "kcadm config credentials --server"), "without the stdin helper"))
        elif f.endswith("11-1-keycloak-admin.sh"):
            out.append((f"{f} login back on --password argv", rep(f, '--user "$1" 2>&1 >/dev/null)', '--user "$1" --password "$2" 2>&1 >/dev/null)'), "passes a password flag to kcadm"))
            out.append((f"{f} login drops the stdin helper", rep(f, 'err=$(kc_exec_pw "$2" config credentials', 'err=$(kc_exec config credentials'), "without the stdin helper"))
        else:
            out.append((f"{f} login back on --password argv", rep(f, '--user "${KC_ADMIN_USER}"', '--user "${KC_ADMIN_USER}" \\\n    --password "${KC_ADMIN_PASS}"'), "passes a password flag to kcadm"))
            out.append((f"{f} login drops the stdin helper", rep(f, 'kc_exec_pw "${KC_ADMIN_PASS}" config credentials', 'kc_exec config credentials'), "without the stdin helper"))
    out += [
        ("new script passes --password over continuation lines", add_file, "99-new.sh"),
        ("lib kc_exec_pw drops the stdin pipe", rep(LIB, "printf '%s\\n' \"${pw}\" | kubectl exec -i", "kubectl exec -i"), "must pipe the password"),
        ("lib kc_exec_pw drops kubectl -i", rep(LIB, "\"${pw}\" | kubectl exec -i", "\"${pw}\" | kubectl exec"), "must pipe the password"),
        ("lib kc_exec_pw stops exporting KC_CLI_PASSWORD", rep(LIB, "&& export KC_CLI_PASSWORD &&", "&&"), "must read KC_CLI_PASSWORD"),
        ("lib kc_exec_pw passes the password as an argument", rep(LIB, 'kcadm.sh "$@"\' sh "$@"', 'kcadm.sh "$@" --password "${pw}"\' sh "$@"'), "passes a password flag"),
        ("verify kcadm_login drops the stdin pipe", rep(VERIFY, "printf '%s\\n' \"${KC_ADMIN_PASS}\" | kubectl exec -i", "kubectl exec -i"), "must pipe the password"),
        ("verify kcadm_login stops exporting KC_CLI_PASSWORD", rep(VERIFY, "&& export KC_CLI_PASSWORD &&", "&&"), "must read KC_CLI_PASSWORD"),
        ("kcadm -p short form on config credentials", rep("scripts/cluster/11-2-keycloak-config.sh", '--user "${KC_ADMIN_USER}" 2>/dev/null; then', '--user "${KC_ADMIN_USER}" -p "${KC_ADMIN_PASS}" 2>/dev/null; then'), "passes a password flag to kcadm"),
        ("11-2 set-password back on --new-password argv", rep("scripts/cluster/11-2-keycloak-config.sh", '--username "${username}" 2>/dev/null || true', '--username "${username}" --new-password "${password}" 2>/dev/null || true'), "passes a password flag to kcadm"),
        ("keycloak-user-passwords back on --from-literal", rep("scripts/cluster/11-2-keycloak-config.sh", "kubectl create -f - <<MANIFEST\napiVersion: v1\nkind: Secret\nmetadata:\n  name: keycloak-user-passwords", "kubectl create secret generic keycloak-user-passwords -n iam --from-literal=admin=\"${ADMIN_PASS}\" <<MANIFEST\napiVersion: v1\nkind: Secret\nmetadata:\n  name: keycloak-user-passwords"), "--from-literal"),
        ("keycloak-user-passwords continuation --from-literal", rep("scripts/cluster/11-2-keycloak-config.sh", "kubectl create -f - <<MANIFEST\napiVersion: v1\nkind: Secret\nmetadata:\n  name: keycloak-user-passwords", "kubectl create secret generic keycloak-user-passwords -n iam \\\n    --from-literal=guest=\"${GUEST_PASS}\"\nkubectl create -f - <<MANIFEST\napiVersion: v1\nkind: Secret\nmetadata:\n  name: keycloak-user-passwords"), "--from-literal"),
        ("keycloak-user-passwords manifest loses stringData", rep("scripts/cluster/11-2-keycloak-config.sh", "stringData:\n  admin:", "data:\n  admin:"), "stdin manifest"),
        ("13-2 source line deleted", rep(LOGINS_13_2, "source /home/vagrant/scripts/common/lib.sh\n", ""), "neither sources common/lib.sh nor defines it"),
        ("13-2 sources the wrong file", rep(LOGINS_13_2, "source /home/vagrant/scripts/common/lib.sh\n", "source /home/vagrant/scripts/common/other.sh\n"), "neither sources common/lib.sh nor defines it"),
        ("kcadm path in a variable carries --password", add_var_file, "99-var.sh"),
        ("array form carries --new-password", rep("scripts/cluster/11-2-keycloak-config.sh", '  kc_exec_pw "${password}" set-password -r "${REALM}" \\\n    --username "${username}" 2>/dev/null || true', '  NP=(--new-password "${password}")\n  kc_exec set-password -r "${REALM}" --username "${username}" "${NP[@]}" 2>/dev/null || true'), "passes a password flag"),
        ("kc_exec_pw loses the empty-password guard", rep(LIB, 'if [ -z "${pw}" ]; then', 'if false; then'), "empty password"),
        ("verify kcadm_login called without being defined", rep(VERIFY, "kcadm_login() {", "kcadm_login_x() {"), "kcadm_login"),
        ("while ! kc_exec_pw caller without a lib.sh source", add_while_file, "neither sources common/lib.sh nor defines it"),
        ("local/readonly array assignments carry a password flag", add_array_file, "99-array.sh"),
        ("allowlist entry goes stale", lambda s: s.__setitem__("scripts/test/t2/keycloak.sh", re.sub(r"--(new-)?password", "--pw", s["scripts/test/t2/keycloak.sh"])), "is stale"),
    ]
    return out


def main():
    base = load()
    errs = check(base)
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        bad = 0
        muts = mutations()
        for name, fn, expect in muts:
            src = dict(base)
            fn(src)
            got = check(src)
            if not got:
                print(f"mutation NOT caught: {name}", file=sys.stderr)
                bad += 1
            elif not any(expect in e for e in got):
                print(f"mutation caught for the wrong reason: {name}: {got[:2]}", file=sys.stderr)
                bad += 1
        if bad:
            return 1
        print(f"kcadm password argv ok; {len(muts)} mutations caught")
        return 0
    print("kcadm password argv ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
