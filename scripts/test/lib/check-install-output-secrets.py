#!/usr/bin/env python3
"""R501 (D-NO-SECRET-OUTPUT): install scripts must not print a credential VALUE to stdout/stderr.

The host keeps install output in log files (mode 0644). Two real leaks were measured: 13-argocd.sh printed
`Password: ${ARGOCD_PASSWORD}` (the argocd-initial-admin-secret value), and `kubeadm init --upload-certs` prints the
bootstrap token, the upload-certs key and a ready-made join command. The house pattern is to print the kubectl command
that retrieves a secret, never the value.

Scanned: scripts/up.sh, scripts/common/*.sh, scripts/cluster/**/*.sh, scripts/cloud/*.sh. A quote- and $( )-aware scan
finds command-position statements and fails on:
  1. echo/printf that reaches the console (not in $( ), no pipe, no file redirect; >&2 counts as console) and names a
     secret-valued variable, or contains a command substitution that reads/generates a secret;
  2. `cat <<EOF` heredocs to the console whose body names a secret-valued variable;
  3. a bare secret emitter (kubectl get secret ... | base64 -d, openssl rand, kubeadm token create, kubeadm init phase
     upload-certs, bao operator init) whose pipeline is not captured, redirected or consumed by a non-printing tool;
  4. `kubeadm init` whose real pipeline fails a behavioural test: the statement is extracted from 02-init-cluster.sh and
     run under bash with a fake kubeadm (stdout and stderr both carry fake secrets in the shape of a real
     `kubeadm init --upload-certs` log: `Using token:`, the key on the line AFTER `Using certificate key:`, an inline
     key, `kubeadm join --token X \` blocks, `--certificate-key KEY`, a `sha256:` CA hash). No fake secret may survive,
     the line count and every non-secret line (including the sha256 hash) must be unchanged, and kubeadm's exit status
     must propagate. The statement must also pass --skip-token-print and --skip-certificate-key-print, so kubeadm
     itself withholds the values and the sed is only a second layer. It runs the platform sed (BSD on macOS, GNU in CI) and fails, never skips, if sed rejects it;
  5. shell tracing as a command (set -x, set -o xtrace, bash -x), BASH_XTRACEFD, curl -v/--verbose, helm --debug;
  6. a psql that is fed SQL (-v ON_ERROR_STOP) without `-v VERBOSITY=terse`: a failed CREATE/ALTER USER prints the
     statement, with the password, in CONTEXT.
Secret-valued variable = assigned from a command substitution that reads a Secret (get secret ... base64/jsonpath .data,
except the `2>&1 >file` stderr-capture idiom), runs openssl rand / generate_password / reads /dev/urandom / bao operator init / kubeadm token|upload-certs / a
Gitea /tokens POST, calls read_secret_field for a pass/secret/token/key field or create_keycloak_client, or copies one
such variable without a command substitution (B=${A}-x, fixpoint); or whose name ends in a strict credential suffix and
is assigned a non-literal. Taint is scoped to the file and function; strict-suffix names are global. A function whose
every call sits inside $( ) returns a value, so its echo/printf is not console output. A command substitution containing the literal `<redacted>`
(a sed redaction) is removed before the check. Messages that merely name a Secret or print a retrieval command pass:
those variables hold names and the retrieval command is quoted text, not a substitution.

Limits (honest): name-based across files, not scope-aware; a value written to a file and `cat`ed, printed through
`tee`, a custom function or an `eval`, a multi-line $( ) holding a `case` pattern, backticks, `printf -v`, and output of
third-party tools (helm NOTES, chart hooks, psql without -v ON_ERROR_STOP) are NOT seen. Known blind spots, not
caught: `kubectl create token` captured into a variable that is then printed (only the bare/echoed forms are seen),
`kubectl get secret -o json | jq` printed through a function, `echo "$X" | tee`, a secret passed to a helper that
prints it. Caught on purpose: `cat >&2 <<EOF`, `cat <<<"$X"`, `echo "$X" | cat`. The old false positive on a message
that merely contains the text `set -x` is fixed (tracing is matched at command position only). A variable renamed through printf -v or read is not
followed. Static only: it proves no known shape is present, not that no credential reaches the log. Every exemption is
in ALLOW with a reason.

Usage: check-install-output-secrets.py [--mutation-verify]
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GLOBS = ["scripts/up.sh", "scripts/common/*.sh", "scripts/cluster/*.sh", "scripts/cluster/lib/*.sh", "scripts/cloud/*.sh"]
STRICT_NAME = re.compile(r"(PASSWORD|PASSWD|_PASS|_TOKEN|API_KEY|ADMIN_KEY|VIEWER_KEY|UNSEAL_KEY|CERT_KEY|CLIENT_SECRET)$")
NOT_VALUE_NAME = re.compile(r"(_FILE|_PATH|_DIR|_NAME|_USER|_LEN|_ARG|_REGEX)$")
SECRET_SRC = re.compile(
    r"(get secrets? [^)]*(base64|jsonpath=.?\{\.data)|base64 -d|openssl rand|generate_password\b|/dev/urandom|bao operator init|kubeadm token create"
    r"|upload-certs|create token|/tokens[\"']?\s|read_secret_field\s+\S+\s+\S+\s+\S*(?:pass|secret|token|key)|create_keycloak_client\b)")
EMITTER = re.compile(r"^(sudo\s+)?(kubectl\s+[^|;&]*get secrets?\b|openssl rand|kubeadm token create|kubeadm init phase upload-certs|bao operator init|base64 -d|kubectl\s+[^|;&]*create token)")
WORD_KEEPS_CMD_POS = {"then", "do", "else", "elif", "if", "while", "until", "!", "sudo", "exec", "time", "command"}
TRACE = re.compile(r"\bset\s+-[a-zA-Z]*x|\bset\s+-o\s+xtrace|\b(?:ba)?sh\s+-[a-z]*x\b|BASH_XTRACEFD|\bcurl\s[^|;\n]*\s(-v|--verbose)\b|\bhelm\s[^|;\n]*--debug\b")
# (relative path, rule, variable-or-text) -> reason. Empty on purpose: add only with a measured reason.
ALLOW: dict[tuple[str, str, str], str] = {}


def stmt_end(t: str, i: int) -> tuple[int, bool, str, str]:
    """From statement start i: (end, piped, redirect 'none'|'file'|'console', text). Quote/paren aware."""
    q, par, piped, red, j = None, 0, False, "none", i
    while j < len(t):
        c = t[j]
        if c == "\\" and q != "'":
            j += 2
            continue
        if q:
            if c == q:
                q = None
            elif q == '"' and t.startswith("$(", j):
                par += 1
                j += 1
            j += 1
            continue
        if c in "'\"":
            q = c
        elif t.startswith("$(", j):
            par += 1
            j += 1
        elif c == "(":
            par += 1
        elif c == ")":
            if par == 0:
                break
            par -= 1
        elif par == 0:
            if c == "\n" or c == ";" or t.startswith("&&", j) or t.startswith("||", j):
                break
            if c == "|":
                piped = True
            elif c == ">" and not (j > i and t[j - 1].isdigit() and t[j - 1] != "1"):
                rest = t[j + 1:j + 12]
                if rest.startswith("&2") or rest.startswith("/dev/stderr"):
                    red = "console" if red == "none" else red
                elif not rest.startswith("&1"):
                    red = "file"
        j += 1
    return j, piped, red, t[i:j]


def commands(t: str):
    """Yield (pos, depth, word, end, piped, redirect, text) for each command-position statement."""
    q, frames, cmd, i, n = None, [], True, 0, len(t)
    while i < n:
        c = t[i]
        if q:
            if c == "\\" and q == '"':
                i += 2
                continue
            if c == q:
                q = None
            elif q == '"' and t.startswith("$(", i):
                frames.append([0, '"'])
                q, cmd, i = None, True, i + 2
                continue
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c == "#" and (i == 0 or t[i - 1] in " \t\n"):
            while i < n and t[i] != "\n":
                i += 1
            continue
        if c in "'\"":
            q = c
        elif t.startswith("$(", i):
            frames.append([0, None])
            cmd, i = True, i + 2
            continue
        elif c == "(" and frames:
            frames[-1][0] += 1
        elif c == ")" and frames:
            if frames[-1][0]:
                frames[-1][0] -= 1
            else:
                q = frames.pop()[1]
        elif c in "\n;|&{(":
            cmd = True
        elif c in " \t":
            pass
        elif cmd:
            m = re.match(r"[A-Za-z_][\w./-]*=?|!", t[i:])
            w = m.group(0) if m else ""
            if w.endswith("=") or not w:
                cmd = False
            elif w in WORD_KEEPS_CMD_POS:
                i += len(w)
                continue
            else:
                end, piped, red, text = stmt_end(t, i)
                yield i, len(frames), w, end, piped, red, text
                cmd = False
        i += 1


FUNC = re.compile(r"^(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\)\s*\{", re.M)


def functions(t: str) -> list[tuple[str, int, int]]:
    """(name, start, end) character spans of top-level shell functions (opened at column 0, closed by a column-0 `}`)."""
    out = []
    for m in FUNC.finditer(t):
        e = re.search(r"^\}", t[m.end():], re.M)
        out.append((m.group(1), m.start(), m.end() + (e.end() if e else len(t))))
    return out


def scope_of(fns: list[tuple[str, int, int]], pos: int) -> str | None:
    return next((n for n, a, b in fns if a <= pos < b), None)


def assignments(t: str, fns):
    """(scope, name, rhs) for each assignment on a logical line; scope is a function name or None for top level."""
    pos = 0
    for line in t.split("\n"):
        if not line.lstrip().startswith("#"):
            for m in re.finditer(r"(?:^|[\s;(])(?:local\s+|export\s+|declare\s+)?([A-Za-z_]\w*)=(.*)", line):
                yield scope_of(fns, pos), m.group(1), m.group(2)
        pos += len(line) + 1


def is_value(name: str, rhs: str) -> bool:
    if "2>&1 >" in rhs:
        return False
    return bool("$(" in rhs and SECRET_SRC.search(rhs)) or bool(STRICT_NAME.search(name) and not NOT_VALUE_NAME.search(name) and "$" in rhs)


def taint_map(texts: dict[str, str]) -> dict[tuple[str, str | None], set[str]]:
    """Secret-valued names per (file, function-or-None). Function-local taint stays in its function; strict credential
    names assigned anywhere are global. Propagation (B=...${A}...) runs to a fixpoint inside one scope."""
    scoped: dict[tuple[str, str | None], list[tuple[str, str]]] = {}
    for rel, t in texts.items():
        for sc, name, rhs in assignments(t, functions(t)):
            scoped.setdefault((rel, sc), []).append((name, rhs))
    taint: dict[tuple[str, str | None], set[str]] = {}
    for key, items in scoped.items():
        cur = {n for n, r in items if is_value(n, r)}
        changed = True
        while changed:
            changed = False
            for n, r in items:
                if n not in cur and "$(" not in r and "REDACTED" not in r.upper() and not NOT_VALUE_NAME.search(n) and any(re.search(r"\$\{?" + v + r"\b", r) for v in cur):
                    cur.add(n)
                    changed = True
        taint[key] = cur
    return taint


def taint_for(taint, rel: str, fn: str | None) -> set[str]:
    glob = {n for s in taint.values() for n in s if STRICT_NAME.search(n)}
    return glob | taint.get((rel, None), set()) | (taint.get((rel, fn), set()) if fn else set())


def value_functions(texts: dict[str, str]) -> set[str]:
    """Functions whose every call site sits inside $( ): their stdout is a captured return value, not console output."""
    calls: dict[str, list[bool]] = {}
    names = {n for t in texts.values() for n, _, _ in functions(t)}
    for t in texts.values():
        for _, depth, w, _e, _p, _r, text in commands(t):
            if w in names and not re.match(r"[\w-]+\s*\(\)", text):
                calls.setdefault(w, []).append(depth > 0)
    return {n for n, c in calls.items() if all(c)}


def strip_redacted(text: str) -> str:
    """Drop each balanced $( ... ) that contains <redacted>: a sed redaction is the sanctioned way to print a response."""
    while True:
        for m in re.finditer(r"\$\(", text):
            d, j = 1, m.end()
            while j < len(text) and d:
                d += (text[j] == "(") - (text[j] == ")")
                j += 1
            if "<redacted>" in text[m.start():j]:
                text = text[:m.start()] + text[j:]
                break
        else:
            return text


def refs(text: str, taint: set[str]) -> list[str]:
    text = strip_redacted(text)
    return sorted(v for v in taint if re.search(r"\$\{?" + v + r"\b", text))


SECRETS = {"tok": "abcdef.0123456789abcdef", "key": "0123456789abcdef" * 4, "err": "zzzzzz.stderrsecret00001", "ikey": "fedcba9876543210" * 4}
HASH = "sha256:" + "9f" * 32
R = "<redacted>"
# (raw line, expected line after redaction); the shape follows a real `kubeadm init --upload-certs` log.
TRANSCRIPT_OUT = [
    ("[init] Using Kubernetes version: v1.38.0",) * 2,
    ('[upload-certs] Storing the certificates in Secret "kubeadm-certs" in the "kube-system" Namespace',) * 2,
    ("[upload-certs] Using certificate key:",) * 2,
    (SECRETS["key"], R),
    ("[mark-control-plane] Marking the node narwhal-master-1 as control-plane",) * 2,
    ("[bootstrap-token] Using token: " + SECRETS["tok"], "[bootstrap-token] Using token: " + R),
    ("Your Kubernetes control-plane has initialized successfully!",) * 2,
    ("  kubeadm join 192.168.56.100:6443 --token " + SECRETS["tok"] + " \\", "  kubeadm join 192.168.56.100:6443 --token " + R + " \\"),
    ("\t--discovery-token-ca-cert-hash " + HASH + " \\",) * 2,
    ("\t--control-plane --certificate-key " + SECRETS["key"], "\t--control-plane --certificate-key " + R),
    ("kubeadm join 192.168.56.100:6443 --token " + SECRETS["tok"] + " \\", "kubeadm join 192.168.56.100:6443 --token " + R + " \\"),
    ("\t--discovery-token-ca-cert-hash " + HASH,) * 2,
]
TRANSCRIPT_ERR = [
    ("[upload-certs] Using certificate key: " + SECRETS["ikey"], "[upload-certs] Using certificate key: " + R),
    ("W: [bootstrap-token] Using token: " + SECRETS["err"], "W: [bootstrap-token] Using token: " + R),
]


def kubeadm_problems(stmt: str) -> list[str]:
    """Run the real kubeadm-init pipeline under bash with a fake kubeadm; sed is the platform one (BSD or GNU)."""
    import subprocess, tempfile
    fake = (
        "set -euo pipefail\nsudo() { \"$@\"; }\nkubeadm() {\n  cat \"$T_OUT\"\n  cat \"$T_ERR\" >&2\n  return 3\n}\n"
        "rc=0\n" + stmt.strip() + " || rc=$?\nexit \"$rc\"\n")
    with tempfile.TemporaryDirectory() as d:
        Path(d, "out").write_text("\n".join(r for r, _ in TRANSCRIPT_OUT) + "\n")
        Path(d, "err").write_text("\n".join(r for r, _ in TRANSCRIPT_ERR) + "\n")
        p = subprocess.run(["bash", "-c", fake], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "T_OUT": f"{d}/out", "T_ERR": f"{d}/err"})
    got = (p.stdout + p.stderr).split("\n")[:-1]
    out = []
    if p.returncode != 3:
        out.append(f"exit status of kubeadm must propagate (want 3, got {p.returncode}; sed rejected the program? {p.stderr[:80]!r})")
    leaked = [k for k, v in SECRETS.items() if v in p.stdout + p.stderr]
    if leaked:
        out.append(f"fake secrets survive the redaction: {leaked}")
    if p.stderr:
        out.append("kubeadm's stderr is not merged into the redacted pipe (2>&1)")
    want = [e for _, e in TRANSCRIPT_OUT + TRANSCRIPT_ERR]
    if not p.stderr and got != want:
        out.append(f"output differs from the expected redaction: {len(got)} lines vs {len(want)}; first difference "
                   f"{next(((g, w) for g, w in zip(got, want) if g != w), ('(count only)', ''))[0][:60]!r}")
    return out


def file_problems(rel: str, t: str, taint, valuefns: set[str]) -> list[str]:
    out = []
    fns = functions(t)

    def add(rule: str, key: str, msg: str) -> None:
        if (rel, rule, key) not in ALLOW:
            out.append(f"{rel}: {msg}")

    if "BASH_XTRACEFD" in re.sub(r"(^|\s)#.*", "", t):
        add("trace", "BASH_XTRACEFD", "BASH_XTRACEFD can print credentials")
    for pos, depth, w, end, piped, red, text in commands(t):
        line = t.count("\n", 0, pos) + 1
        fn = scope_of(fns, pos)
        tn = taint_for(taint, rel, fn)
        returned = fn in valuefns and red != "console"
        m = TRACE.search(text) if w in ("set", "bash", "sh", "curl", "helm") else None
        if m:
            add("trace", m.group(0), f"line {line}: shell tracing/verbose flag can print credentials: {m.group(0)!r}")
        if w != "echo" and re.search(r"\bpsql\s", text) and "ON_ERROR_STOP" in text and "VERBOSITY=terse" not in text:
            add("psql", "terse", f"line {line}: psql fed SQL without -v VERBOSITY=terse (CONTEXT prints the failing statement)")
        to_cat = bool(re.search(r"\|\s*cat\s*$", text))
        if w in ("echo", "printf") and depth == 0 and (not piped or to_cat) and red != "file" and not returned and not text.startswith("printf -v"):
            bad = refs(text, tn)
            if bad:
                add("print", bad[0], f"line {line}: {w} prints secret-valued variable(s) {bad}")
            elif re.search(r"\$\([^)]*" + SECRET_SRC.pattern, text):
                add("print", "subst", f"line {line}: {w} prints the output of a command substitution that reads a secret")
        if w == "cat" and depth == 0 and "<<<" in text and not piped and red != "file" and not returned:
            bad = refs(text, tn)
            if bad:
                add("herestring", bad[0], f"line {line}: console here-string names secret-valued variable(s) {bad}")
        if w == "cat" and depth == 0 and "<<" in text and "<<<" not in text and not piped and red != "file" and not returned:
            body = re.search(r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)^\s*\1$", t[pos:], re.S | re.M)
            bad = refs(body.group(2), tn) if body else []
            if bad:
                add("heredoc", bad[0], f"line {line}: console heredoc names secret-valued variable(s) {bad}")
        if EMITTER.match(text) and depth == 0 and red == "none" and not returned:
            tail = re.split(r"\|", text)[-1].strip().split()
            if not piped or (tail and tail[0] in ("base64", "tr", "cut", "awk", "sed", "head", "cat", "xargs", "jq")):
                add("emit", text[:30], f"line {line}: secret emitter reaches the console uncaptured: {text.strip()[:60]!r}")
        if re.match(r"(sudo\s+)?kubeadm init\b(?!\s+phase)", text):
            for flag in ("--skip-token-print", "--skip-certificate-key-print"):
                if flag not in text.split():
                    add("kubeadm", flag, f"line {line}: kubeadm init without {flag}: kubeadm prints the value itself")
            for msg in kubeadm_problems(text):
                add("kubeadm", msg, f"line {line}: kubeadm init pipeline: {msg}")
    return out


def load() -> dict[str, str]:
    return {str(p.relative_to(ROOT)): p.read_text() for g in GLOBS for p in sorted(ROOT.glob(g))}


def problems(texts: dict[str, str]) -> list[str]:
    taint, vf = taint_map(texts), value_functions(texts)
    return [p for rel, t in texts.items() for p in file_problems(rel, t, taint, vf)]


def mutants(texts: dict[str, str]) -> dict[str, dict[str, str]]:
    a, k, g = "scripts/cluster/13-argocd.sh", "scripts/cluster/02-init-cluster.sh", "scripts/cluster/14-gitops-bootstrap.sh"
    orig = 'echo "  Password: kubectl -n devtools get secret argocd-initial-admin-secret -o jsonpath=\'{.data.password}\' | base64 -d"'
    get = 'ARGOCD_PASSWORD=$(kubectl -n devtools get secret argocd-initial-admin-secret -o jsonpath="{.data.password}" | base64 -d 2>/dev/null || echo "unknown")\n'
    sed_red = "sed -E 's/(\"(sha1|token)\"[[:space:]]*:[[:space:]]*\")[^\"]*/\\1<redacted>/g'"

    def tx(path: str, old: str, new: str) -> dict[str, str]:
        assert old in texts[path], f"mutation anchor drifted in {path}: {old[:40]!r}"
        return {path: texts[path].replace(old, new, 1)}

    def ap(path: str, extra: str) -> dict[str, str]:
        return {path: texts[path] + "\n" + extra + "\n"}

    return {
        "reintroduce the original Password: ${ARGOCD_PASSWORD} line": tx(a, orig, get + 'echo "  Password: ${ARGOCD_PASSWORD}"'),
        "printf variant": tx(a, orig, get + "printf 'Password: %s\\n' \"${ARGOCD_PASSWORD}\""),
        "stderr variant (>&2)": tx(a, orig, get + 'echo "Password: ${ARGOCD_PASSWORD}" >&2'),
        "renamed variable assigned from a Secret": tx(a, orig, get.replace("ARGOCD_PASSWORD", "ADMIN_THING") + 'echo "  Password: ${ADMIN_THING}"'),
        "variable copied from a secret variable": tx(a, orig, get + 'COPY_OF_IT="${ARGOCD_PASSWORD}-x"\necho "Password: ${COPY_OF_IT}"'),
        "heredoc to the console": tx(a, orig, get + "cat <<EOF\n  Password: ${ARGOCD_PASSWORD}\nEOF"),
        "echo of an inline command substitution": tx(a, orig, 'echo "Password: $(kubectl -n devtools get secret x -o jsonpath=\'{.data.password}\' | base64 -d)"'),
        "bare emitter on its own line": tx(a, orig, "kubectl -n devtools get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d"),
        "set -x added": ap(a, "set -x"),
        "bash -x added": ap(a, "bash -x /tmp/foo.sh"),
        "kubeadm init unredacted": tx(k, " 2>&1 \\\n    | sed -u -E", " 2>&1 \\\n    | cat # sed -u -E"),
        "kubeadm init redaction without the certificate-key rule": tx(k, "(--token|--certificate-key)", "(--token)"),
        "kubeadm init plain": ap(k, "sudo kubeadm init --config=/tmp/x.yaml"),
        "kubeadm: drop the `n` that redacts the key line": tx(k, " -e n -e 's/^.*$/<redacted>/'", " -e 's/^.*$/<redacted>/'"),
        "kubeadm: break the `Using token:` rule": tx(k, "(Using token:)", "(Using tokens:)"),
        "kubeadm: drop the inline certificate-key rule": tx(k, "-e '}' \\\n      -e 's/(Using certificate key:)[[:space:]]*[^[:space:]]+/\\1 <redacted>/'", "-e '}'"),
        "kubeadm: drop 2>&1": tx(k, "--upload-certs 2>&1 \\\n", "--upload-certs \\\n"),
        "kubeadm: drop --skip-token-print": tx(k, " --skip-token-print", ""),
        "kubeadm: drop --skip-certificate-key-print": tx(k, " --skip-certificate-key-print", ""),
        "generate_password value echoed": tx(a, orig, 'NEWPW=$(generate_password)\necho "$NEWPW"'),
        "/dev/urandom value echoed": tx(a, orig, 'ENCV=$(head -c 32 /dev/urandom | base64)\necho "$ENCV"'),
        "psql without VERBOSITY=terse": tx("scripts/cluster/07-cnpg.sh", " -v VERBOSITY=terse", ""),
        "heredoc to stderr (cat >&2)": tx(a, orig, get + "cat >&2 <<EOF\nPassword: ${ARGOCD_PASSWORD}\nEOF"),
        "here-string to the console": tx(a, orig, get + 'cat <<<"${ARGOCD_PASSWORD}"'),
        "echo piped into cat": tx(a, orig, get + 'echo "${ARGOCD_PASSWORD}" | cat'),
        "kubectl create token on its own line": tx(a, orig, "kubectl -n devtools create token argocd-server"),
        "token response echoed raw": tx(g, "$(printf '%s' \"${argocd_token_resp}\" | " + sed_red + ")", "${argocd_token_resp}"),
    }


def main(argv: list[str]) -> int:
    texts = load()
    found = problems(texts)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print(f"OK no install script prints a secret value ({len(texts)} files scanned, {sum(len(v) for v in taint_map(texts).values())} secret-valued names tracked)")
    if "--mutation-verify" in argv:
        for name, change in mutants(texts).items():
            if not problems({**texts, **change}):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
        if problems({**texts, "scripts/cluster/13-argocd.sh": texts["scripts/cluster/13-argocd.sh"] + '\necho "never run this with set -x or curl -v"\n'}):
            print("FAIL a message that merely contains the text `set -x` is flagged (false positive)")
            return 1
        print("OK a message containing the text `set -x` is not flagged")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
