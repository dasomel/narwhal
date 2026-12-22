#!/usr/bin/env python3
"""R502 (D-NO-SECRET-SERVERLOG): the ensure-databases step of 07-cnpg.sh must not put a password in the server log.

The PostgreSQL server log is the CNPG pod log. With the passwords as literals in the DO block it received them on a
failed block (STATEMENT and CONTEXT), a block slower than log_min_duration_statement, a deadlock (DETAIL, written by
the OTHER session) and a backend killed by a signal (DETAIL, written by the postmaster). The last two cannot be
controlled by a session setting, so the passwords are bind parameters, and `SET log_error_verbosity = terse` drops
the CONTEXT of the nested CREATE/ALTER USER and the DETAIL that carries bind values.

This suite has no database. The check is stubbed: it runs the real lines that build the SQL under bash with fake
passwords (quote, backslash, `$`) and inspects the resulting text; it does not run psql or PostgreSQL. That the text
keeps passwords out of a real server log was measured once on PostgreSQL 18.7 (docs/common/lessons-log.md, #1122).
Fails when: a password is in the SQL text; a bind value is missing, reordered or not the base64 of its password; the
terse SET is missing, after the first password, or overridden; a PASSWORD clause takes anything but
current_setting of its own user; a set_config result is selected raw (it would print the password); or a psql command
line carries a password.

Limits (honest): only the ensure-databases block and psql lines of 07-cnpg.sh are read. postInitSQL in the Cluster
manifest and gitops/resources/narwhal-db.yaml are NOT covered.

Usage: check-cnpg-server-log-secrets.py [--mutation-verify]
"""
import base64
import re
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "cluster" / "07-cnpg.sh"
APPS = ("harbor", "gitea", "keycloak")
FAKE = {"harbor": "FAKE'q\\b $x\"", "gitea": "FAKE\\ngitea", "keycloak": "FAKEk" * 30}  # 150 chars: base64 wraps
TERSE = "SET log_error_verbosity = terse;"


def build_sql(text: str) -> str:
    """Run the script's own lines from the first *_PW_B64 assignment (or ENSURE_SQL) to the end of the heredoc."""
    m = re.search(r"^  (?:[A-Z]+_PW_B64=|ENSURE_SQL=).*?^ENDSQL\n\)$", text, re.M | re.S)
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


def problems(text: str) -> list[str]:
    try:
        sql = build_sql(text)
    except ValueError as e:
        return [str(e)]
    found = []
    b64 = {a: base64.b64encode(v.encode()).decode() for a, v in FAKE.items()}
    lines = [ln.strip() for ln in sql.splitlines() if ln.strip() and not ln.strip().startswith("--")]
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
    if not lines or lines[0] != TERSE:
        found.append(f"`{TERSE}` is not the first statement, before the first password")
    if len(re.findall(r"log_error_verbosity", code, re.I)) != 1:
        found.append("log_error_verbosity is set more than once")
    joined = re.sub(r"\\\n\s*", " ", text)
    for ln in joined.splitlines():
        if re.match(r"(?!\s*#).*\bpsql\b", ln) and re.search(r"_PASS\b|_PASS\}|_PW_B64", ln.split("psql", 1)[1]):
            found.append("a psql command line carries a password")
    return found


def mutants(text: str) -> dict[str, str]:
    def tx(old: str, new: str, count: int = 1) -> str:
        assert old in text, f"mutation anchor drifted: {old[:50]!r}"
        return text.replace(old, new, count)

    lit = "'${HARBOR_DB_PASS}'"
    cur = "current_setting('narwhal.harbor_pw')"
    return {
        "terse SET removed": tx(TERSE + "\n", ""),
        "terse SET weakened to default": tx(TERSE, "SET log_error_verbosity = default;"),
        "terse SET moved after the passwords": tx(TERSE + "\n", "").replace("DO \\$\\$", TERSE + "\nDO \\$\\$", 1),
        "terse overridden later": tx("DO \\$\\$", "RESET log_error_verbosity;\nDO \\$\\$"),
        "literal password back in CREATE USER": tx(cur, lit),
        "literal password back in ALTER USER": tx(f"ALTER USER harbor WITH PASSWORD %L', {cur}", f"ALTER USER harbor WITH PASSWORD %L', {lit}"),
        "password in an SQL statement outside the block": tx("\\$\\$;\n", "\\$\\$;\nALTER USER harbor WITH PASSWORD '${HARBOR_DB_PASS}';\n"),
        "password sent without base64": tx("\\bind '${HARBOR_PW_B64}'", "\\bind " + lit),
        "base64 line wrapping kept (GNU wraps at 76)": tx("base64 | tr -d '\\n')", "base64 | fold -w 76)", 3),
        "bind values swapped": tx("'${HARBOR_PW_B64}' '${GITEA_PW_B64}'", "'${GITEA_PW_B64}' '${HARBOR_PW_B64}'"),
        "set_config result printed": tx("false) IS NOT NULL AS harbor", "false) AS harbor"),
        "password on the psql command line": tx("psql -U postgres -v ON_ERROR_STOP=1", 'psql -U postgres -v pw="${HARBOR_DB_PASS}" -v ON_ERROR_STOP=1'),
    }


def main(argv: list[str]) -> int:
    text = SCRIPT.read_text()
    found = problems(text)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK the ensure-databases SQL carries no password text and sets terse first")
    if "--mutation-verify" in argv:
        for name, mutated in mutants(text).items():
            if not problems(mutated):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
