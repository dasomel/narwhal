#!/usr/bin/env python3
"""R502 (D-NO-SECRET-SERVERLOG): the ensure-databases step of 07-cnpg.sh must not put a password in the server log.

The PostgreSQL server log is the CNPG pod log. With the passwords as literals in the DO block it received them on a
failed or cancelled block, a block slower than log_min_duration_statement, a deadlock and a killed backend. Two
protections are needed:
  - bind parameters, because the deadlock report (written by the OTHER session) and the crash report (written by
    the postmaster) print the statement and no setting of this session reaches them;
  - `SET log_min_messages = panic` first, so this session logs nothing: CONTEXT of the nested CREATE/ALTER USER
    holds the password, and statement/duration/error logging records the bind values.
Why csvlog matters: CNPG forces log_destination=csvlog, and csvlog writes DETAIL and CONTEXT whatever
log_error_verbosity says. `SET log_error_verbosity = terse` only trims the stderr format; a first version of this
fix used it, was measured on stderr, and still leaked in csvlog. terse is therefore rejected here.
The cost is that this session's errors exist only in the psql output, so ON_ERROR_STOP must stay (it also stops
before the passwords if the SET fails) and psql must not echo statements.

This suite has no database. The check is stubbed: it runs the real lines that build the SQL under bash with fake
passwords (quote, backslash, `$`) and inspects the resulting text and the psql command line; it does not run psql or
PostgreSQL. The server behaviour was measured by hand on PostgreSQL 18.7 with csvlog (docs/common/lessons-log.md,
#1122).
Fails when: a password is in the SQL text; a bind value is missing, reordered or not the base64 of its password; the
first statement is not `SET log_min_messages = panic;`, or the setting is changed or reset later; a PASSWORD clause
takes anything but current_setting of its own user; a set_config result is selected raw (it would print the
password); the psql that receives the SQL lacks `-v ON_ERROR_STOP=1`, echoes (-a, -b, -e, -E, --echo-*, ECHO=) or
redirects its output anywhere in the pipeline (2>&1 excepted) or filters it with a further pipe; the SQL opens a new
session (\\c, \\connect), which would not be quiet; or a psql command line carries a password.

Limits (honest): only the ensure-databases block and psql lines of 07-cnpg.sh are read, and a redirect of an
enclosing block or `exec` is not seen. The Cluster manifests and the step's failure handling are R503's job.

Usage: check-cnpg-server-log-secrets.py [--mutation-verify]
"""
import base64
import re
import shlex
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "cluster" / "07-cnpg.sh"
APPS = ("harbor", "gitea", "keycloak")
FAKE = {"harbor": "FAKE'q\\b $x\"", "gitea": "FAKE\\ngitea", "keycloak": "FAKEk" * 30}  # 150 chars: base64 wraps
QUIET = "SET log_min_messages = panic;"


def build_sql(text: str) -> str:
    """Run the script's own lines from the first *_PW_B64 assignment (or ENSURE_SQL) to the end of the heredoc."""
    m = re.search(r"^ *(?:[A-Z]+_PW_B64=|ENSURE_SQL=).*?^ENDSQL\n\)$", text, re.M | re.S)
    if not m:
        raise ValueError("ENSURE_SQL block not found")
    prelude = "".join(f'{a.upper()}_DB_PASS="$FAKE_{a.upper()}"\n' for a in APPS)
    out = subprocess.run(
        ["bash", "-c", f"set -euo pipefail\n{prelude}{m.group(0)}\nprintf '%s' \"$ENSURE_SQL\""],
        env={"PATH": "/usr/bin:/bin", **{f"FAKE_{a.upper()}": v for a, v in FAKE.items()}},
        capture_output=True, text=True, check=False)
    if out.returncode:
        raise ValueError(f"SQL block does not run: {out.stderr.strip()[:200]}")
    return out.stdout


def strip_comments(line: str) -> str:
    """Drop a `--` SQL comment, but not a `--` inside quotes."""
    return re.sub(r"""('[^']*'|"[^"]*")|--.*""", lambda m: m.group(1) or "", line).strip()


def problems(text: str) -> list[str]:
    try:
        sql = build_sql(text)
    except ValueError as e:
        return [str(e)]
    found = []
    b64 = {a: base64.b64encode(v.encode()).decode() for a, v in FAKE.items()}
    lines = [s for s in map(strip_comments, sql.splitlines()) if s]
    code = "\n".join(lines)
    for a in APPS:
        if FAKE[a] in sql or "FAKE" in sql:
            found.append(f"{a}: a password is in the SQL text")
    bind = "\\bind " + " ".join(f"'{b64[a]}'" for a in APPS) + " \\g"
    if bind not in lines:
        found.append("the passwords are not bound, base64 encoded and in order, by a `\\bind ... \\g` line")
    for i, a in enumerate(APPS, 1):
        if f"set_config('narwhal.{a}_pw', convert_from(decode(${i}, 'base64'), 'UTF8'), false) IS NOT NULL" not in code:
            found.append(f"{a}: set_config of parameter ${i} missing, or its result (the password) is printed")
        for verb in ("CREATE", "ALTER"):
            if f"format('{verb} USER {a} WITH PASSWORD %L', current_setting('narwhal.{a}_pw'))" not in code:
                found.append(f"{a}: {verb} USER does not take its password from current_setting")
    if len(re.findall(r"\bPASSWORD\b", code)) != 2 * len(APPS):
        found.append("an unexpected PASSWORD clause is in the SQL")
    if not lines or lines[0] != QUIET:
        found.append(f"`{QUIET}` is not the first statement, before the first password")
    if len(re.findall(r"log_min_messages", code, re.I)) != 1 or re.search(r"\b(RESET|DISCARD)\s+ALL\b", code, re.I):
        found.append("log_min_messages is changed or reset after the first statement")
    if re.search(r"^\\(un)?set\s+(ON_ERROR_STOP|ECHO)", code, re.M):
        found.append("the SQL changes ON_ERROR_STOP or ECHO")
    if re.search(r"\\c(onnect)?(?![A-Za-z])", code):
        found.append("the SQL opens a new session (\\c), which starts without the quiet setting")
    joined = re.sub(r"\\\n\s*", " ", text)
    # The whole pipeline, from the SQL to the end of the command: `2>/dev/null` on kubectl hides the errors too.
    pipes = re.findall(r'[^\n;]*"\$\{ENSURE_SQL\}"\s*\|[^\n;]*', joined)
    pipes = [re.split(r"&&|\|\|", p.replace("2>&1", ""))[0] for p in pipes]
    feeds = [m.group(1) for p in pipes if (m := re.search(r"\bpsql\b(.*)", p))]
    if len(feeds) != 1:
        found.append("the SQL is not piped to exactly one psql")
    else:
        if ">" in pipes[0]:
            found.append("the pipeline output is redirected: it is the only place this session's errors appear")
        if pipes[0].count("|") != 1:
            found.append("the pipeline has a further pipe, which can hide psql errors")
        found += psql_problems(feeds[0])
    for ln in joined.splitlines():
        if re.match(r"(?!\s*#).*\bpsql\b", ln) and re.search(r"_PASS\b|_PASS\}|_PW_B64", ln.split("psql", 1)[1]):
            found.append("a psql command line carries a password")
    return found


def psql_problems(args: str) -> list[str]:
    """Options of the psql that receives the SQL: errors must stop it and nothing may echo a statement."""
    found, tokens = [], shlex.split(args)
    joined = " ".join(tokens)
    if not re.search(r"(?:-[a-zA-Z]*v ?|--(?:set|variable)[= ])ON_ERROR_STOP=1(?![\w])", joined) \
            or joined.count("ON_ERROR_STOP") != 1:
        found.append("psql runs without -v ON_ERROR_STOP=1")
    skip = False
    for tok in tokens:
        if skip:
            skip = False
        elif tok.startswith("--"):
            if tok.startswith("--ec"):
                found.append(f"psql echoes statements ({tok})")
        elif tok.startswith("-"):
            for i, ch in enumerate(tok[1:], 1):
                if ch in "abeE":
                    found.append(f"psql echoes statements (-{ch})")
                if ch in "cdfhopvFLPRTU":  # option with an argument: the rest of the token, or the next one
                    skip = i == len(tok) - 1
                    break
    if any("ECHO=" in t or t == "ECHO" for t in tokens):
        found.append("psql echoes statements (ECHO variable)")
    return found


def mutants(text: str) -> dict[str, str]:
    def tx(old: str, new: str, count: int = 1) -> str:
        assert old in text, f"mutation anchor drifted: {old[:50]!r}"
        return text.replace(old, new, count)

    lit = "'${HARBOR_DB_PASS}'"
    cur = "current_setting('narwhal.harbor_pw')"
    run = "psql -U postgres -v ON_ERROR_STOP=1"
    return {
        "quiet SET removed": tx(QUIET + "\n", ""),
        "terse alone instead of log_min_messages": tx(QUIET, "SET log_error_verbosity = terse;"),
        "log_min_messages = fatal (still logs a terminated session)": tx(QUIET, "SET log_min_messages = fatal;"),
        "quiet SET moved after the passwords": tx(QUIET + "\n", "").replace("DO \\$\\$", QUIET + "\nDO \\$\\$", 1),
        "log_min_messages reset later": tx("DO \\$\\$", "RESET log_min_messages;\nDO \\$\\$"),
        "RESET ALL later": tx("DO \\$\\$", "RESET ALL;\nDO \\$\\$"),
        "ON_ERROR_STOP missing": tx(" -v ON_ERROR_STOP=1", ""),
        "ON_ERROR_STOP off": tx("-v ON_ERROR_STOP=1", "-v ON_ERROR_STOP=0"),
        **{f"psql {flag}": tx(run, f"{run} {flag}") for flag in
           ("-a", "-e", "-b", "-E", "-qa", "--echo-all", "--echo-errors", "--echo-queries", "-v ECHO=all")},
        "psql errors discarded": tx("-v VERBOSITY=terse; then", "-v VERBOSITY=terse 2>/dev/null; then"),
        "kubectl exec errors discarded before psql": tx('"${PRIMARY_POD}" -- \\\n        psql', '"${PRIMARY_POD}" 2>/dev/null -- \\\n        psql'),
        "stderr of the SQL producer discarded": tx('"${ENSURE_SQL}" | kubectl', '"${ENSURE_SQL}" 2>/dev/null | kubectl'),
        "psql output filtered by a further pipe": tx("-v VERBOSITY=terse; then", "-v VERBOSITY=terse 2>&1 | grep -v ERROR; then"),
        "new session with \\c": tx("DO \\$\\$", "\\c harbor\nDO \\$\\$"),
        "new session with \\connect": tx("DO \\$\\$", "\\connect harbor\nDO \\$\\$"),
        "literal password back in CREATE USER": tx(cur, lit),
        "literal password back in ALTER USER": tx(f"ALTER USER harbor WITH PASSWORD %L', {cur}", f"ALTER USER harbor WITH PASSWORD %L', {lit}"),
        "password in an SQL statement outside the block": tx("\\$\\$;\n", "\\$\\$;\nALTER USER harbor WITH PASSWORD '${HARBOR_DB_PASS}';\n"),
        "password sent without base64": tx("\\bind '${HARBOR_PW_B64}'", "\\bind " + lit),
        "base64 line wrapping kept (GNU wraps at 76)": tx("base64 | tr -d '\\n')", "base64 | fold -w 76)", 3),
        "bind values swapped": tx("'${HARBOR_PW_B64}' '${GITEA_PW_B64}'", "'${GITEA_PW_B64}' '${HARBOR_PW_B64}'"),
        "set_config result printed": tx("false) IS NOT NULL AS harbor", "false) AS harbor"),
        "password on the psql command line": tx(run, 'psql -U postgres -v pw="${HARBOR_DB_PASS}" -v ON_ERROR_STOP=1'),
    }


def harmless(text: str) -> dict[str, str]:
    """Edits that change nothing the server or the operator sees; each must still pass."""
    def tx(old: str, new: str) -> str:
        assert old in text, f"harmless anchor drifted: {old[:50]!r}"
        return text.replace(old, new, 1)

    return {
        "--set=ON_ERROR_STOP=1": tx("-v ON_ERROR_STOP=1", "--set=ON_ERROR_STOP=1"),
        "2>&1 on psql": tx("-v VERBOSITY=terse; then", "-v VERBOSITY=terse 2>&1; then"),
        "trailing SQL comment naming log_min_messages": tx(QUIET, QUIET + " -- log_min_messages stays panic"),
    }


def main(argv: list[str]) -> int:
    text = SCRIPT.read_text()
    found = problems(text)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK the ensure-databases SQL carries no password text and silences its session first")
    if "--mutation-verify" in argv:
        for name, mutated in mutants(text).items():
            if not problems(mutated):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
        for name, edited in harmless(text).items():
            if problems(edited):
                print(f"FAIL harmless edit '{name}' was rejected: {problems(edited)}")
                return 1
            print(f"OK harmless edit accepted: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
