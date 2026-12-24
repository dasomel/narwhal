#!/usr/bin/env python3
"""R503 (D-CNPG-NO-PLAINTEXT, #1124): no database password in a CNPG Cluster manifest, and the step that sets them
fails closed.

A Cluster object is readable with `get clusters.postgresql.cnpg.io`, without Secret access, and
`bootstrap.initdb.postInitSQL` used to carry `CREATE USER ... WITH PASSWORD '<value>'` there.

Manifests: every postgresql.cnpg.io Cluster in gitops/ (YAML) and in a heredoc of scripts/**/*.sh. Fails when a
postInit*SQL entry holds PASSWORD or CREATE/ALTER USER|ROLE, a `password`-named field holds a string, or a Cluster
heredoc expands a *_PASS, *_PASSWORD or *_PW_B64 variable anywhere (annotations included).

Ensure step: the real lines of 07-cnpg.sh (the password check, then the block from its banner to the pooler
section) run under bash with stub `kubectl` and `sleep`. It must exit non-zero, without reaching the next section or
printing a password, when any of the three passwords is empty (before any SQL is sent), when no primary pod is found,
or when the SQL keeps failing; it must give up after a bounded number of lookups; and it must succeed when the primary
appears late or changes after a failed attempt. The password check must come before the Helm upgrade and the Cluster
apply. The SQL it sends must set lock_timeout and statement_timeout right after the first statement, and for each app
CREATE USER when the role is absent, ALTER USER otherwise, and CREATE DATABASE with that app as owner. 07-cnpg.sh
must be in CRITICAL_SCRIPTS of 06-phase2-start.sh.

Limits (honest): stubbed, no operator or PostgreSQL here (that was measured by hand, docs/common/lessons-log.md
#1124). postInit*SQLRefs (SQL in a ConfigMap or Secret), Clusters built without a heredoc (kubectl patch, Helm
templates that are not plain YAML) and objects already stored in a cluster are not covered.

Usage: check-cnpg-no-plaintext.py [--mutation-verify]
"""
import re
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import yaml

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
STEP = "scripts/cluster/07-cnpg.sh"
PHASE2 = "scripts/cluster/06-phase2-start.sh"
APPS = ("harbor", "gitea", "keycloak")
FAKE = {a: f"FAKE-{a}-pw" for a in APPS}
SQL_RE = re.compile(r"\bPASSWORD\b|\b(CREATE|ALTER)\s+(USER|ROLE)\b", re.I)
API_RE = re.compile(r"""^\s*apiVersion:\s*["']?postgresql\.cnpg\.io/""", re.M)
KIND_RE = re.compile(r"""^\s*kind:\s*["']?Cluster["']?\s*(#.*)?$""", re.M)
HEREDOC_RE = re.compile(r"(?<!<)<<(?!<)-?[ \t]*[\"'\\]?(\w+)[\"']?[^\n]*\n(.*?)\n[ \t]*\1[ \t]*$", re.M | re.S)
SECRET_VAR_RE = re.compile(r"\$\{?[#!]?[A-Za-z0-9_]*_(?:PASS|PASSWORD|PW_B64)(?![A-Za-z0-9_])")

# $1.. of the stub: what each lookup and each exec returns, one word per call, the last word repeating.
STUB = r'''set -euo pipefail
nth() { local n=0; [ -f "$1" ] && n=$(cat "$1"); echo $((n + 1)) > "$1"; local -a w; read -r -a w <<< "$2"
  [ "$n" -lt "${#w[@]}" ] || n=$((${#w[@]} - 1)); printf '%s' "${w[$n]}"; }
kubectl() {
  if [ "$1" = get ]; then local pod; pod=$(nth "$STATE/get" "$PODS"); [ "$pod" != none ] || return 1; printf '%s' "$pod"
  elif [ "$2" = -i ]; then cat > "$STATE/sql"; echo "$5" >> "$STATE/exec"; return "$(nth "$STATE/rc" "$RCS")"
  fi
}
# A retry loop without a bound ends here, not at the subprocess timeout (slow, and the killed run leaves children writing).
SLEEPS=0
sleep() { SLEEPS=$((SLEEPS + 1)); [ "$SLEEPS" -le 20 ] || { echo RUNAWAY-RETRY; exit 99; }; }
'''


def manifests(files: dict[str, str]) -> tuple[list[tuple[str, dict]], list[str]]:
    found, errors = [], []
    for path, text in files.items():
        if path.endswith(".sh"):
            bodies = [textwrap.dedent(m.group(2)) for m in HEREDOC_RE.finditer(text)
                      if API_RE.search(m.group(2)) and KIND_RE.search(m.group(2))]
            if any(SECRET_VAR_RE.search(b) for b in bodies):
                errors.append(f"{path}: a Cluster heredoc expands a password variable")
        else:
            bodies = [text] if "postgresql.cnpg.io" in text else []
        for body in bodies:
            try:
                docs = list(yaml.safe_load_all(body))
            except yaml.YAMLError:
                errors.append(f"{path}: CNPG manifest does not parse, so it cannot be checked")
                continue
            found += [(path, d) for d in docs if isinstance(d, dict) and d.get("kind") == "Cluster"
                      and str(d.get("apiVersion", "")).startswith("postgresql.cnpg.io/")]
    return found, errors


def manifest_problems(files: dict[str, str]) -> list[str]:
    found, errors = manifests(files)
    for want in ("gitops/resources/narwhal-db.yaml", STEP):
        if want not in [p for p, _ in found]:
            errors.append(f"{want}: no CNPG Cluster manifest found")

    def walk(path: str, node, key: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(path, v, str(k))
        elif isinstance(node, list):
            for v in node:
                walk(path, v, key)
        elif isinstance(node, str):
            if re.fullmatch(r"postInit\w*SQL", key) and SQL_RE.search(node):
                errors.append(f"{path}: {key} creates or alters a user or carries a password")
            if re.fullmatch(r"\w*password", key, re.I):
                errors.append(f"{path}: field {key} holds a password value")

    for path, doc in found:
        walk(path, doc, "")
    return errors


def blocks(text: str):
    """The password check and the ensure step of 07-cnpg.sh."""
    check = re.search(r"^for app in harbor gitea keycloak; do\n.*?^unset app app_pass\n", text, re.M | re.S)
    step = re.search(r'^ *echo "=== Ensuring required databases exist.*?(?=^#=+\n# Create PgBouncer)', text, re.M | re.S)
    return check, step


def run_step(text: str, pods: str, rcs: str, empty: str = ""):
    check, step = blocks(text)
    if not check or not step:
        return None
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as state:
        env = {"PATH": "/usr/bin:/bin", "STATE": state, "PODS": pods, "RCS": rcs,
               **{f"{a.upper()}_DB_PASS": "" if a == empty else FAKE[a] for a in APPS}}
        try:
            script = STUB + check.group(0) + step.group(0) + "\necho NEXT-STEP"
            out = subprocess.run(["bash", "-c", script], env=env,
                                 capture_output=True, text=True, timeout=HANG_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            return None
        log = Path(state, "exec")
        gets = Path(state, "get")
        sql = Path(state, "sql")
        return (out.returncode, out.stdout + out.stderr, log.read_text().split() if log.exists() else [],
                int(gets.read_text()) if gets.exists() else 0, sql.read_text() if sql.exists() else "")


def order_problems(text: str) -> list[str]:
    check, _ = blocks(text)
    helm = re.search(r"^retry helm upgrade --install cnpg ", text, re.M)
    apply = text.find('kubectl apply -f "${CLUSTER_MANIFEST}"')
    if not check or not helm or apply < 0 or check.start() > min(helm.start(), apply):
        return ["the password check does not come before the Helm upgrade and the Cluster apply"]
    return []


def sql_problems(sql: str) -> list[str]:
    lines = [s for s in (re.sub(r"""('[^']*'|"[^"]*")|--.*""", lambda m: m.group(1) or "", ln).strip()
                         for ln in sql.splitlines()) if s and not s.startswith("RAISE NOTICE ")]
    errors = []
    for name, line in zip(("lock_timeout", "statement_timeout"), lines[1:3] + ["", ""]):
        if not re.fullmatch(rf"SET {name} = '[1-9]\d*s';", line) or len(re.findall(name, sql)) != 1:
            errors.append(f"ensure SQL: {name} is not set once, right after the first statement")
    body = lines[lines.index("DO $$"):lines.index("$$;")] if "DO $$" in lines and "$$;" in lines else []
    for a in APPS:
        verb = {v: f"EXECUTE format('{v} USER {a} WITH PASSWORD %L', current_setting('narwhal.{a}_pw'));"
                for v in ("CREATE", "ALTER")}
        want = [f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{a}') THEN", verb["CREATE"], "ELSE",
                verb["ALTER"], "END IF;"]
        if not any(body[i:i + 5] == want for i in range(len(body))):
            errors.append(f"ensure SQL: {a} is not created when absent and altered otherwise")
        database = (f"SELECT format('CREATE DATABASE %I OWNER %I', '{a}', '{a}') "
                    f"WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '{a}')\\gexec")
        if database not in lines:
            errors.append(f"ensure SQL: database {a} is not created with owner {a}")
    return errors


def step_problems(text: str) -> list[str]:
    errors = []
    cases = [("all succeed", "db-1", "0", "", True),
             *[(f"empty {a} password", "db-1", "0", a, False) for a in APPS],
             ("no primary pod", "none", "0", "", False),
             ("SQL always fails", "db-1", "3", "", False),
             ("primary appears late", "none none db-1", "0", "", True),
             ("primary changes after a failed attempt", "db-1 db-2", "3 0", "", True)]
    for name, pods, rcs, empty, ok in cases:
        res = run_step(text, pods, rcs, empty)
        if res is None:
            errors.append(f"ensure step, {name}: block not found or does not finish")
            continue
        rc, out, execs, gets, sql = res
        if name == "all succeed":
            errors += sql_problems(sql)
        if (rc == 0) != ok or ("NEXT-STEP" in out) != ok:
            errors.append(f"ensure step, {name}: exit {rc}, expected {'success' if ok else 'a stop'}")
        if any(v in out for v in FAKE.values()):
            errors.append(f"ensure step, {name}: a password is printed")
        if not ok and "ERROR" not in out:
            errors.append(f"ensure step, {name}: stops without an error message")
        if empty and (execs or f"{empty}-password" not in out):
            errors.append(f"ensure step, {name}: SQL is sent, or the Secret key is not named")
        if gets > 10 or len(execs) > 10:
            errors.append(f"ensure step, {name}: retry is not small ({gets} lookups, {len(execs)} attempts)")
        if ok and execs[-1:] != [pods.split()[-1]]:
            errors.append(f"ensure step, {name}: SQL did not go to the current primary ({execs})")
    return errors


def problems(files: dict[str, str]) -> list[str]:
    errors = manifest_problems(files) + step_problems(files[STEP]) + order_problems(files[STEP])
    crit = re.search(r"^CRITICAL_SCRIPTS=\((.*?)^\)", files[PHASE2], re.M | re.S)
    if not crit or not re.search(r'^\s*"07-cnpg\.sh"', crit.group(1), re.M):
        errors.append("07-cnpg.sh is not a critical script, so its failure does not stop Phase 2")
    return errors


def load() -> dict[str, str]:
    paths = sorted([*ROOT.glob("gitops/**/*.yaml"), *ROOT.glob("scripts/**/*.sh")])
    return {str(p.relative_to(ROOT)): p.read_text() for p in paths}


def mutants(files: dict[str, str]) -> dict[str, dict[str, str]]:
    def tx(path: str, old: str, new: str) -> dict[str, str]:
        assert old in files[path], f"mutation anchor drifted: {old[:50]!r}"
        return {**files, path: files[path].replace(old, new, 1)}

    db = "gitops/resources/narwhal-db.yaml"
    owner = "      owner: narwhal\n"

    def init(path: str, field: str, sql: str) -> dict[str, str]:
        return tx(path, owner, f"{owner}      {field}:\n        - {sql}\n")

    check = 'if [ -z "${app_pass}" ]; then'
    gitea_db = ("SELECT format('CREATE DATABASE %I OWNER %I', 'gitea', 'gitea') WHERE NOT EXISTS "
                "(SELECT 1 FROM pg_database WHERE datname = 'gitea')\\gexec\n")
    harbor_alter = "EXECUTE format('ALTER USER harbor WITH PASSWORD %L', current_setting('narwhal.harbor_pw'));"
    heredoc = 'kubectl apply -f - <<-EOF\n\tapiVersion: "postgresql.cnpg.io/v1"\n\tkind: Cluster\n\tmetadata:\n' \
              '\t  annotations:\n\t    note: {}\n\tEOF\n'
    check_block = blocks(files[STEP])[0].group(0)
    return {
        "gitea database not created": tx(STEP, gitea_db, ""),
        "gitea database with the wrong owner": tx(STEP, "'gitea', 'gitea') WHERE", "'gitea', 'harbor') WHERE"),
        "harbor ALTER USER replaced": tx(STEP, harbor_alter, "NULL;"),
        "harbor ALTER USER for another role": tx(STEP, harbor_alter, harbor_alter.replace("USER harbor", "USER gitea")),
        "keycloak role guard checks another role": tx(STEP, "rolname = 'keycloak'", "rolname = 'harbor'"),
        "no lock_timeout": tx(STEP, "SET lock_timeout = '10s';\n", ""),
        "statement_timeout disabled": tx(STEP, "SET statement_timeout = '60s';", "SET statement_timeout = 0;"),
        "password check after the Helm upgrade": {**files, STEP: files[STEP].replace(check_block, "").replace(
            "# Wait for operator pod to be ready", check_block + "# Wait for operator pod to be ready")},
        "password in an indented heredoc annotation": {**files, "scripts/x.sh": heredoc.format("${GITEA_DB_PASS}")},
        "password variable in the 07 heredoc": tx(STEP, "  instances: 2\n", "  instances: 2\n  # ${KEYCLOAK_PW_B64}\n"),
        "*_PASSWORD in a quoted-apiVersion heredoc": {**files, "scripts/x.sh": heredoc.format("$ADMIN_PASSWORD")},
        "07 postInitSQL with a password": init(STEP, "postInitSQL", "CREATE USER harbor WITH PASSWORD '${HARBOR_DB_PASS}'"),
        "yaml postInitSQL with a password": init(db, "postInitSQL", "CREATE USER harbor WITH PASSWORD 'x'"),
        "yaml postInitApplicationSQL ALTER ROLE": init(db, "postInitApplicationSQL", "alter role gitea password 'x'"),
        "yaml postInitTemplateSQL CREATE USER": init(db, "postInitTemplateSQL", "CREATE USER gitea"),
        "yaml password field": tx(db, owner, owner + "      password: x\n"),
        "second Cluster manifest under gitops/": {**files, "gitops/resources/extra.yaml":
            "apiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nspec:\n  bootstrap:\n    initdb:\n"
            "      postInitSQL: [\"ALTER USER a PASSWORD 'x'\"]\n"},
        "empty password check removed": tx(STEP, check, "if false; then"),
        "keycloak password not checked": tx(STEP, "for app in harbor gitea keycloak; do", "for app in harbor gitea; do"),
        "empty password only warns": tx(STEP, "then re-run 07-cnpg.sh.\" >&2\n    exit 1", "then re-run 07-cnpg.sh.\" >&2\n    :"),
        "failure only warns": tx(STEP, "then re-run 07-cnpg.sh.\" >&2\n  exit 1", "then re-run 07-cnpg.sh.\" >&2"),
        "SQL failure ignored": tx(STEP, "-v VERBOSITY=terse; then", "-v VERBOSITY=terse || true; then"),
        "no retry": tx(STEP, "for attempt in 1 2 3 4 5 6; do", "for attempt in 6; do"),
        "unbounded retry": tx(STEP, "for attempt in 1 2 3 4 5 6; do", "attempt=0; while true; do"),
        "primary not looked up again": tx(STEP, "  PRIMARY_POD=$(kubectl get pod",
                                          '  [ -n "${PRIMARY_POD}" ] || PRIMARY_POD=$(kubectl get pod'),
        "password printed on failure": tx(STEP, "  echo \"ERROR: ensure-databases step failed;",
                                          "  echo \"${GITEA_DB_PASS}\"\n  echo \"ERROR: ensure-databases step failed;"),
        "07 not critical": tx(PHASE2, '  "07-cnpg.sh"\n', ""),
    }


def main(argv: list[str]) -> int:
    files = load()
    found = problems(files)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK no password in any CNPG Cluster manifest; the ensure-databases step fails closed")
    if "--mutation-verify" in argv:
        for name, mutated in mutants(files).items():
            if not problems(mutated):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
