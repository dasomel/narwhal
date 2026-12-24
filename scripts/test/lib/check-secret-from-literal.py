#!/usr/bin/env python3
"""R478 (D-1006-SECRET-STDIN, #1006): no script puts a secret value on a kubectl argv via --from-literal.

`kubectl create secret generic ... --from-literal=KEY=VALUE` leaves VALUE in the host kubectl argv (`ps`).
The accepted form is lib.sh `secret_create` / `secret_apply` / `secret_manifest`, which base64-encode every value into
a `data:` manifest and hand it to kubectl on stdin. This check pins:
  - no scripts/**/*.sh (and portal/scripts/*.sh) contains --from-literal (continuations joined, comments ignored, array
    assignments and `--from-literal KEY=` included), except the (file, key) pairs in ALLOWLIST, each with a reason and a
    staleness check; test fixtures that only quote the string (scripts/test/lib/check-*, the two contract tests) are skipped;
  - no `kubectl patch secret` carries its patch on argv (-p / --patch): secret_patch feeds a base64 patch over
    `--patch-file /dev/stdin` instead; the only allowed -p patch is a value-less JSON `remove` op (13-2);
  - each allowlisted --from-literal also pins its exact argument text (`Corefile="${COREFILE_NEW}"`, ...), so a secret
    put under an allowlisted key, or a different source expression, fails;
  - the helper bodies: secret_manifest is base64-only (printf '%s' | base64 | tr -d '\\n'), has no kubectl, no stringData, no
    xtrace and never echoes a value; secret_create/secret_apply only pipe the manifest into `kubectl create|apply -f -`;
  - every script that calls a helper sources common/lib.sh (or defines it), in command position;
  - each helper call site keeps its namespace, name, keys, labels and create/apply mode (EXPECTED table = the semantics of
    the --from-literal call it replaced);
  - a stub-run of the real helper bodies with tricky values (quotes, newline, $, leading -, colon+space, #, =, empty,
    non-ASCII, long) and a stub kubectl: no value on any argv (kubectl, base64, tr), the stdin manifest decodes to the
    exact bytes, type/labels/namespace survive, unsafe names/keys and non KEY=VALUE input are refused without leaking.
--mutation-verify re-runs the check on broken copies and requires each to fail for its expected reason.
"""
import base64
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

LIB = "scripts/common/lib.sh"
KANIKO = "portal/scripts/harbor-kaniko-setup.sh"
HELPERS = ("secret_manifest", "secret_create", "secret_apply", "secret_patch")
# (file, key) -> reason. A reason is mandatory and the entry must still match a --from-literal (stale entries fail).
ALLOWLIST = {
    ("scripts/cluster/10-dnsmasq.sh", "Corefile"): (
        "CoreDNS config ConfigMap (zones, forwarders), not a credential",
        ['Corefile="${COREFILE_NEW}"', 'Corefile="${NEW_COREFILE}"', 'Corefile="${COREFILE_UPDATED}"']),
    ("scripts/cluster/08-6-tls-routes.sh", "ca.crt"): (
        "public CA bundle (narwhal CA + k8s CA), not a private key",
        ['ca.crt="$(printf \'%s\\n%s\\n\' "$(echo "${CA_CERT}" | base64 -d)" "${K8S_CA}")"']),
    ("scripts/cluster/08-5-registry.sh", "ca.crt"): (
        "public CA bundle (narwhal-ca-cert), not a private key", ['ca.crt="${HARBOR_CA}"']),
    ("scripts/cluster/13-argocd.sh", "gitea.${DOMAIN}"): (
        "ConfigMap argocd-tls-certs-cm entry holding a public CA", ['"gitea.${DOMAIN}=${ARGOCD_OIDC_CA}"']),
    ("scripts/cluster/13-argocd.sh", "gitea-http.devtools.svc.cluster.local"): (
        "ConfigMap argocd-tls-certs-cm entry holding a public CA", ['"gitea-http.devtools.svc.cluster.local=${ARGOCD_OIDC_CA}"']),
    ("scripts/cluster/11-2-keycloak-config.sh", "issuer_url"): (
        "OIDC issuer URL, public discovery value", ['issuer_url="${ISSUER_URL}"']),
    ("scripts/cluster/11-2-keycloak-config.sh", "realm"): ("realm name, public", ['realm="${REALM}"']),
    ("scripts/verify/etcd-encryption-check.sh", "marker"): (
        "throwaway random probe written to prove encryption at rest, not a credential", ['marker="enc-check-${RANDOM}-$(date +%s)"']),
}
# file -> reason: a `kubectl patch secret -p` that may stay because the patch carries no value (JSON `remove` op only).
PATCH_ALLOWLIST = {
    "scripts/cluster/13-2-narwhal-portal-bindings.sh": "removes a stale key (op remove); the patch holds a key path, no secret material",
}
# Test fixtures that quote the string to pin or mutate other scripts; they create nothing.
FIXTURE_RE = re.compile(r"^scripts/test/(?:lib/check-[^/]+|regression-check-kakao\.sh|check-oidc-rbac-portal-contract\.sh)$")
LITERAL_RE = re.compile(r"--from-literal(?:=|\s+)")
# `kubectl patch [flags] secret NAME` (flags may come before the resource) and its inline patch: -p X, -p=X, -pX, -p"$x", --patch X
PATCH_RE = re.compile(r"\bpatch\b[^|;&]*?(?<![\w-])secrets?(?![\w-])")
PATCH_ARG_RE = re.compile(r"(?<![-\w])(?:-p|--patch)(?:=|\s|$|[\"'$])")
DOCKER_RE = re.compile(r"--docker-password(?![\w-])")
BODY_LEAKS = re.compile(r"\$\{?(?:val|kv|enc|data)\b|\"?\$[@*]\"?|\"?\$\{[@*]\}\"?")
SECRET_VALUES = [
    ("quote", "p\"q'r"),
    ("newline", "line1\nline2\n"),
    ("dollar", "$HOME $(id -u) `id` ${PATH}"),
    ("leading-dash", "-q --force"),
    ("colon-space", "key: value # not a comment"),
    ("equals", "a=b=c"),
    ("yaml-json", "{[&*!|>%@]}\"\\"),
    ("empty", ""),
    ("unicode", "비밀번호-é-☃"),
    ("long", "L" * 300 + "-end"),
]


def shell_word(s, i):
    """The shell word starting at s[i] (quotes and $(...) nested), as written."""
    stack, start = [], i
    while i < len(s):
        c, top = s[i], (stack[-1] if stack else None)
        if top == "sq":
            if c == "'":
                stack.pop()
        elif c == "\\":
            i += 1
        elif c == "'" and top in (None, "cs"):
            stack.append("sq")
        elif c == '"':
            if top == "dq":
                stack.pop()
            else:
                stack.append("dq")
        elif c == "$" and s[i + 1:i + 2] == "(" and top in (None, "dq", "cs"):
            stack.append("cs")
            i += 1
        elif c == ")" and top == "cs":
            stack.pop()
        elif top is None and c in " \t;|&<>":
            break
        i += 1
    return s[start:i]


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
    m = re.search(rf"^[ \t]*{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
    return m.group(0) if m else None


def code_of(body):
    return "\n".join(l for l in body.splitlines() if not l.lstrip().startswith("#"))


def sources_lib(text):
    return re.search(r"^\s*(?:source|\.)\s+\S*common/lib\.sh\b", code_of(text), re.M) is not None


def scanned(f):
    return not FIXTURE_RE.match(f)


# file -> list of (mode, namespace, name, sorted keys, sorted labels). Keys of the 13-2 conditional arrays appear as the
# expanded "${..._ARG[@]}" words. This is the semantics of the --from-literal call each entry replaced.
EXPECTED = {
    "scripts/cluster/07-cnpg.sh": [("secret_create", "database", "narwhal-db-credentials",
                                    ["gitea-password", "harbor-password", "keycloak-password", "password", "username"], []),
                                   ("secret_patch|json|add", "database", "narwhal-db-credentials", ["keycloak-password"], [])],
    "scripts/cluster/08-2-monitoring.sh": [("secret_create", "monitoring", "grafana-secrets", ["admin-password", "admin-user"], [])],
    "scripts/cluster/08-5-registry.sh": [
        ("secret_create", "devtools", "harbor-secrets", ["HARBOR_ADMIN_PASSWORD"], []),
        ("secret_create", "devtools", "harbor-shared-secrets", ["JOBSERVICE_SECRET", "secret", "secretKey"], []),
        ("secret_create", "devtools", "harbor-db-credentials", ["password"], []),
        ("secret_patch|merge|add", "devtools", "harbor-db-credentials", ["password"], []),
    ],
    "scripts/cluster/11-keycloak.sh": [("secret_create", "iam", "keycloak-db-secret", ["password", "username"], []),
                                       ("secret_patch|json|replace", "iam", "keycloak-db-secret", ["password"], []),
                                       ("secret_patch|json|add", "iam", "keycloak-db-secret", ["password"], [])],
    "scripts/cluster/13-argocd.sh": [
        ("secret_patch|merge|add", "devtools", "argocd-secret", ["oidc.keycloak.clientSecret", "oidc.keycloak.rootCA"], []),
        ("secret_patch|merge|add", "devtools", "argocd-secret", ["oidc.keycloak.clientSecret"], []),
    ],
    LIB: [("secret_patch|json|add", "${ns}", "${secret}", ["${key}=${value}"], [])],
    "scripts/cluster/12-gitea.sh": [("secret_create", "devtools", "gitea-admin", ["admin-password"], [])],
    "scripts/cluster/14-gitops-bootstrap.sh": [("secret_apply", "devtools", "narwhal-gitops-repo",
                                                ["name", "password", "type", "url", "username"],
                                                ["argocd.argoproj.io/secret-type=repository"]),
                                               ("secret_patch|merge|add", "devtools", "narwhal-portal-secrets",
                                                ["GITEA_BASE_BRANCH", "GITEA_OWNER", "GITEA_REPO", "GITEA_TOKEN", "GITEA_URL"], [])],
    "scripts/cluster/11-3-keycloak-clients.sh": [
        ("secret_apply", "devtools", "argocd-oidc-secret", ["client-id", "client-secret"], []),
        ("secret_apply", "monitoring", "grafana-oidc-secret", ["client_id", "client_secret"], []),
        ("secret_apply", "devtools", "gitea-oidc-secret", ["client-id", "client-secret"], []),
        ("secret_apply", "devtools", "harbor-oidc-secret", ["client-id", "client-secret"], []),
        ("secret_apply", "devtools", "headlamp-oidc-secret", ["OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_ISSUER_URL", "OIDC_SCOPES"], []),
        ("secret_apply", "storage", "openbao-oidc-secret", ["client-id", "client-secret"], []),
        ("secret_apply", "platform-system", "${secret_name}", ["client_id", "client_secret", "session_secret"], []),
        ("secret_apply", "platform-system", "gitea-oidc-secret", ["client_id", "client_secret", "session_secret"], []),
        ("secret_patch|merge|add", "devtools", "argocd-secret", ["oidc.keycloak.clientSecret", "oidc.keycloak.rootCA"], []),
    ],
    "scripts/cluster/13-2-narwhal-portal-bindings.sh": [("secret_manifest", "devtools", "narwhal-portal-secrets", [
        "${ARGOCD_TOKEN_ARG[@]}", "${OPENBAO_TOKEN_ARG[@]}", "AUTH_SECRET", "AUTH_URL", "AUTH_TRUST_HOST", "AUTH_MOCK",
        "NEXT_PUBLIC_AUTH_MOCK", "KEYCLOAK_ISSUER", "KEYCLOAK_CLIENT_ID", "KEYCLOAK_CLIENT_SECRET", "KEYCLOAK_URL",
        "KEYCLOAK_REALM", "KEYCLOAK_ADMIN_REALM", "KEYCLOAK_ADMIN_CLIENT_ID", "KEYCLOAK_ADMIN_CLIENT_SECRET",
        "KEYCLOAK_INTERNAL_URL", "SLO_CHAIN_START", "K8S_API_SERVER", "${K8S_SA_TOKEN_ARG[@]}", "CLUSTER_NAME",
        "CLUSTER_BASE_DOMAIN", "ARGOCD_URL", "ARGOCD_DEVELOPER_PROJECTS", "APISIX_ADMIN_URL", "APISIX_API_KEY",
        "APISIX_API_KEY_READONLY", "PROMETHEUS_URL", "ALERTMANAGER_URL", "ALERT_SILENCE_MAX_HOURS", "LOKI_URL",
        "TEMPO_URL", "HUBBLE_RELAY_ADDR", "VALKEY_URL", "VALKEY_TLS", "OPENBAO_ADDR", "OPENBAO_AUTH_METHOD",
        "OPENBAO_K8S_ROLE", "OPENBAO_K8S_AUTH_MOUNT", "OPENBAO_K8S_TOKEN_PATH", "OPENBAO_K8S_AUTH_AUDIENCE",
        "TUNING_JOB_IMAGE", "TUNING_JOB_NAMESPACE", "TUNING_JOB_SERVICE_ACCOUNT", "TRIVY_DB_REGISTRY",
        "LIVE_INGEST_SECRET", "LIVE_INGEST_LINK_HOSTS", "LIVE_STREAM_DEGRADED", "OTEL_ENABLED", "OTEL_SERVICE_NAME",
        "NODE_EXTRA_CA_CERTS", "SCORECARD_CONFIGMAP_NAME", "SCORECARD_CONFIGMAP_NAMESPACE", "SERVICE_GRAPH_SOURCE",
        "COST_CPU_HOURLY", "COST_MEM_GB_HOURLY", "COST_STORAGE_GB_HOURLY", "COST_CURRENCY", "COST_PRICING_VERSION",
        "COST_PRICING_EFFECTIVE_DATE", "COST_PRICING_SOURCE", "COST_PRICING_SCOPE"], [])],
}


def parse_calls(stmt):
    """[(mode, namespace, name, sorted keys, sorted labels)] for every helper call in a statement. secret_patch's
    mode carries its --type/--op (secret_patch|json|replace; default merge|add)."""
    out = []
    for m in re.finditer(CALL + r"(secret_manifest|secret_create|secret_apply|secret_patch)\s", stmt):
        try:
            words = shlex.split(stmt[m.end(1):], comments=False, posix=True)
        except ValueError:
            continue
        for k, w in enumerate(words):
            if w in ("|", "||", "&&", ";"):
                words = words[:k]
                break
        labels, rest, i, ptype, op = [], [], 0, "merge", "add"
        while i < len(words):
            if words[i] == "--label" and i + 1 < len(words):
                labels.append(words[i + 1])
                i += 2
            elif words[i] in ("--type", "--op") and i + 1 < len(words):
                if words[i] == "--type":
                    ptype = words[i + 1]
                else:
                    op = words[i + 1]
                i += 2
            else:
                rest.append(words[i])
                i += 1
        if len(rest) < 2:
            continue
        keys = []
        for w in rest[2:]:
            if w in ("|", "||", "&&", ";") or w.startswith((">", "2>", "&>")):
                break
            keys.append(w.split("=", 1)[0] if re.match(r"^[A-Za-z][A-Za-z0-9._-]*=", w) else w)
        mode = m.group(1) + (f"|{ptype}|{op}" if m.group(1) == "secret_patch" else "")
        out.append((mode, rest[0], rest[1], sorted(keys), sorted(labels)))
    return out


def helper_stub_run(lib, errs):
    """Run the real helper bodies against a stub kubectl and logging base64/tr shims."""
    bodies = [func_body(lib, n) for n in ("_secret_safe",) + HELPERS]
    if any(b is None for b in bodies):
        errs.append("lib.sh must define _secret_safe, secret_manifest, secret_create and secret_apply")
        return
    code = "\n".join(bodies)
    real = {t: subprocess.run(["bash", "-c", f"command -v {t}"], capture_output=True, text=True).stdout.strip() for t in ("base64", "tr")}
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "kubectl").write_text('#!/bin/bash\nprintf \'%s\\n\' "$@" >> "$LOG/all.argv"\nprintf \'%s\\n\' "$@" > "$LOG/kubectl.argv"\ncat > "$LOG/kubectl.stdin"\n')
        for t, path in real.items():
            (d / t).write_text(f'#!/bin/bash\nprintf \'%s\\n\' "$@" >> "$LOG/all.argv"\nexec {path} "$@"\n')
        for n in ("kubectl", "base64", "tr"):
            (d / n).chmod(0o755)
        env = dict(os.environ, LOG=str(d), PATH=f"{d}:{os.environ['PATH']}")

        def run(script):
            for n in ("all.argv", "kubectl.argv", "kubectl.stdin"):
                (d / n).unlink(missing_ok=True)
            res = subprocess.run(["bash", "-c", f"set -euo pipefail\n{code}\n{script}"], capture_output=True, text=True, timeout=HANG_TIMEOUT, env=env)
            got = lambda n: (d / n).read_text() if (d / n).exists() else ""
            return res, got

        pairs = [(f"K{i}", v) for i, (_, v) in enumerate(SECRET_VALUES)]
        args = " ".join(f'{k}="${{V{i}}}"' for i, (k, _) in enumerate(pairs))
        sets = "\n".join(f"V{i}={shlex.quote(v)}" for i, (_, v) in enumerate(pairs))
        for mode, kubectl_argv in (("secret_apply", ["apply", "-f", "-"]), ("secret_create", ["create", "-f", "-"])):
            res, got = run(f"{sets}\n{mode} --type kubernetes.io/basic-auth --label app.kubernetes.io/part-of=x --label a.b/c=d9 ns-1 my.secret_2 {args}")
            if res.returncode != 0:
                errs.append(f"{mode} stub run failed rc={res.returncode}: {res.stderr.strip().splitlines()[-1][:100] if res.stderr.strip() else 'no stderr'}")
                continue
            if got("kubectl.argv").split("\n")[:-1] != kubectl_argv:
                errs.append(f"{mode}: kubectl argv is not exactly {' '.join(kubectl_argv)}")
            argv_all = got("all.argv")
            for k, v in pairs:
                tokens = [v, base64.b64encode(v.encode()).decode()] if len(v) > 3 else []
                if any(t and t in argv_all for t in tokens + [v.strip("\n")] * (len(v.strip()) > 3)):
                    errs.append(f"{mode}: the value of {k} reaches an argv (kubectl, base64 or tr)")
            try:
                man = json.loads(got("kubectl.stdin"))
            except ValueError:
                errs.append(f"{mode}: the stdin manifest is not valid JSON/YAML for kubectl")
                continue
            if (man.get("kind"), man.get("apiVersion"), man.get("type")) != ("Secret", "v1", "kubernetes.io/basic-auth"):
                errs.append(f"{mode}: manifest kind/apiVersion/type not preserved")
            meta = man.get("metadata", {})
            if meta.get("namespace") != "ns-1" or meta.get("name") != "my.secret_2":
                errs.append(f"{mode}: namespace/name not preserved")
            if meta.get("labels") != {"app.kubernetes.io/part-of": "x", "a.b/c": "d9"}:
                errs.append(f"{mode}: labels not preserved")
            data = man.get("data", {})
            if sorted(data) != sorted(k for k, _ in pairs):
                errs.append(f"{mode}: manifest keys differ from the input keys")
            for k, v in pairs:
                try:
                    ok = base64.b64decode(data.get(k, "!"), validate=True) == v.encode()
                except ValueError:
                    ok = False
                if not ok:
                    errs.append(f"{mode}: manifest value of {k} does not decode to the exact input bytes")
        # default type/labels, no data keys
        res, got = run("secret_apply ns n >/dev/null")
        man = json.loads(got("kubectl.stdin") or "{}") if res.returncode == 0 else {}
        if man.get("type") != "Opaque" or man.get("data") != {}:
            errs.append("secret_apply with no keys must emit an Opaque Secret with empty data")
        if "labels" in man.get("metadata", {}):
            errs.append("secret_apply without --label must not emit a labels field")
        # secret_patch: merge and json, replace and add, tricky values, exact argv and decoded patch
        for ptype, op in (("merge", "add"), ("json", "add"), ("json", "replace")):
            res, got = run(f"{sets}\nsecret_patch --type {ptype} --op {op} ns-1 my.secret_2 {args} oidc.keycloak.clientSecret=x")
            lab = f"secret_patch {ptype}/{op}"
            if res.returncode != 0:
                errs.append(f"{lab} stub run failed rc={res.returncode}")
                continue
            if got("kubectl.argv").split("\n")[:-1] != ["patch", "secret", "my.secret_2", "-n", "ns-1", "--type", ptype, "--patch-file", "/dev/stdin"]:
                errs.append(f"{lab}: kubectl argv is not exactly patch secret NAME -n NS --type T --patch-file /dev/stdin")
            argv_all = got("all.argv")
            for k, v in pairs:
                if len(v.strip()) > 3 and (v in argv_all or v.strip("\n") in argv_all or base64.b64encode(v.encode()).decode() in argv_all):
                    errs.append(f"{lab}: the value of {k} reaches an argv (kubectl, base64 or tr)")
            try:
                patch = json.loads(got("kubectl.stdin"))
            except ValueError:
                errs.append(f"{lab}: the stdin patch is not valid JSON")
                continue
            if ptype == "merge":
                data = patch.get("data", {}) if isinstance(patch, dict) else {}
            else:
                ops = patch if isinstance(patch, list) else []
                if any(o.get("op") != op for o in ops):
                    errs.append(f"{lab}: json patch op not preserved")
                data = {o.get("path", "")[len("/data/"):]: o.get("value") for o in ops if str(o.get("path", "")).startswith("/data/")}
            want = dict(pairs + [("oidc.keycloak.clientSecret", "x")])
            if sorted(data) != sorted(want):
                errs.append(f"{lab}: patch keys differ from the input keys")
            for k, v in want.items():
                try:
                    ok = base64.b64decode(data.get(k, "!"), validate=True) == v.encode()
                except ValueError:
                    ok = False
                if not ok:
                    errs.append(f"{lab}: patch value of {k} does not decode to the exact input bytes")
        patch_refusals = [
            ("patch unsafe namespace", 'secret_patch "n s" n K=VALUE-LEAK-11'),
            ("patch key with slash", 'secret_patch --type json ns n "a/b=VALUE-LEAK-12"'),
            ("patch no equals", 'secret_patch ns n VALUE-LEAK-13'),
            ("patch bad type", 'secret_patch --type strategic ns n K=VALUE-LEAK-14'),
            ("patch merge replace", 'secret_patch --type merge --op replace ns n K=VALUE-LEAK-15'),
            ("patch no keys", "secret_patch ns n"),
        ]
        for label, call in patch_refusals:
            res, got = run(call)
            if res.returncode == 0 or got("kubectl.argv") or got("kubectl.stdin"):
                errs.append(f"refusal '{label}': helper must fail before running kubectl")
            if "VALUE-LEAK" in res.stderr + res.stdout:
                errs.append(f"refusal '{label}': helper printed the value")
        # refusals must not run kubectl and must not echo the value
        refusals = [
            ("unsafe namespace", 'secret_apply "n s" n K=VALUE-LEAK-1'),
            ("unsafe name", 'secret_apply ns "n\\"x" K=VALUE-LEAK-2'),
            ("unsafe key", 'secret_apply ns n "K K=VALUE-LEAK-3"'),
            ("empty key", 'secret_apply ns n "=VALUE-LEAK-4"'),
            ("no equals", 'secret_apply ns n VALUE-LEAK-5'),
            ("unsafe label", 'secret_apply --label "a b=c" ns n K=VALUE-LEAK-6'),
            ("label without value", 'secret_apply --label abc ns n K=VALUE-LEAK-7'),
            ("unsafe type", 'secret_create --type "x y" ns n K=VALUE-LEAK-8'),
            ("missing name", "secret_create ns"),
        ]
        for label, call in refusals:
            res, got = run(call)
            if res.returncode == 0 or got("kubectl.argv") or got("kubectl.stdin"):
                errs.append(f"refusal '{label}': helper must fail before running kubectl")
            if "VALUE-LEAK" in res.stderr + res.stdout:
                errs.append(f"refusal '{label}': helper printed the value")


def helper_bodies(src, errs):
    lib = src.get(LIB, "")
    sm, sc, sa, sp = (func_body(lib, n) for n in HELPERS)
    if not (sm and sc and sa and sp):
        errs.append("lib.sh must define secret_manifest, secret_create, secret_apply and secret_patch")
        return
    pc = code_of(sp)
    if "enc=\"$(printf '%s' \"${kv#*=}\" | base64 | tr -d '\\n')\" || return 1" not in pc:
        errs.append("secret_patch must base64-encode each value (printf '%s' \"${kv#*=}\" | base64 | tr -d '\\n')")
    kube = [l.strip() for l in pc.splitlines() if "kubectl" in l]
    if kube != ['printf \'%s\\n\' "${body}" | kubectl patch secret "${name}" -n "${ns}" --type "${ptype}" --patch-file /dev/stdin']:
        errs.append("secret_patch must only pipe the patch into `kubectl patch secret ... --patch-file /dev/stdin` (stdin, no -p/--patch value on argv)")
    for bad in ("set -x", "xtrace", "BASH_XTRACEFD", "stringData", "mktemp"):
        if bad in pc:
            errs.append(f"secret_patch must not use {bad}")
    for stmt in pc.splitlines():
        if re.search(r"\b(echo|printf)\b", stmt) and re.search(r"\$\{?(?:kv|enc|body)\b|\"?\$[@*]\"?", stmt):
            if stmt.strip() not in ('enc="$(printf \'%s\' "${kv#*=}" | base64 | tr -d \'\\n\')" || return 1',
                                    'printf \'%s\\n\' "${body}" | kubectl patch secret "${name}" -n "${ns}" --type "${ptype}" --patch-file /dev/stdin'):
                errs.append(f"secret_patch echoes or prints a value: {stmt.strip()[:60]}")
    if '"${enc}\\"' not in pc.replace('\\"', '\\"') or "${kv#*=}" not in pc:
        errs.append("secret_patch must put only the base64 value into the patch")
    for needle in ('\\"value\\":\\"${enc}\\"', '\\"${key}\\":\\"${enc}\\"'):
        if needle not in pc:
            errs.append("secret_patch must emit only ${enc} as the patch value")
            break
    code = code_of(sm)
    if "printf '%s' \"${val}\" | base64 | tr -d '\\n'" not in code:
        errs.append("secret_manifest must base64-encode each value (printf '%s' \"${val}\" | base64 | tr -d '\\n')")
    if 'data="${data}${sep}\\"${key}\\":\\"${enc}\\""' not in code:
        errs.append("secret_manifest must put only the base64 value (${enc}) into data, never the raw value")
    for bad, why in (("kubectl", "calls kubectl"), ("stringData", "uses raw stringData interpolation"), ("--from-literal", "uses --from-literal"),
                     ("set -x", "enables xtrace"), ("xtrace", "enables xtrace"), ("BASH_XTRACEFD", "touches xtrace")):
        if bad in code:
            errs.append(f"secret_manifest {why}")
    for stmt in code.splitlines():
        if re.search(r"\b(echo|printf)\b", stmt) and BODY_LEAKS.search(stmt):
            sanctioned = stmt.strip() in ('enc="$(printf \'%s\' "${val}" | base64 | tr -d \'\\n\')" || return 1',
                                          'data="${data}${sep}\\"${key}\\":\\"${enc}\\""')
            if not sanctioned:
                errs.append(f"secret_manifest echoes or prints a value: {stmt.strip()[:60]}")
    if not re.search(r"^\s*printf '\{\"apiVersion\":\"v1\",\"kind\":\"Secret\".*\"data\":\{%s\}\}\\n' \\$", code, re.M) or '"data":{%s}' not in code:
        errs.append("secret_manifest must emit its manifest with base64 data: and a final printf")
    for name, body, verb in (("secret_create", sc, "create"), ("secret_apply", sa, "apply")):
        c = code_of(body)
        kube = [l.strip() for l in c.splitlines() if "kubectl" in l]
        if kube != [f"printf '%s\\n' \"${{m}}\" | kubectl {verb} -f -"]:
            errs.append(f"{name} must only pipe the manifest into `kubectl {verb} -f -` (stdin, no value on argv)")
        if 'm="$(secret_manifest "$@")" || return 1' not in c:
            errs.append(f"{name} must build the manifest with secret_manifest and fail when it fails")
    if "_secret_safe" not in code or not re.search(r"\[!A-Za-z0-9\._/-\]", code_of(func_body(lib, "_secret_safe") or "")):
        errs.append("secret_manifest must validate names/keys/labels/type with _secret_safe ([A-Za-z0-9._/-])")


def check(src):
    errs = []
    hits = set()
    used_words = set()
    patch_hits = set()
    for f, text in sorted(src.items()):
        if not scanned(f):
            continue
        for n, stmt in logical_lines(text):
            for m in LITERAL_RE.finditer(stmt):
                word = shell_word(stmt, m.end())
                km = re.match(r"[\"']?([^=\s\"']+)", word)
                key = km.group(1) if km else word
                entry = ALLOWLIST.get((f, key))
                if entry and word in entry[1]:
                    hits.add((f, key))
                    used_words.add((f, key, word))
                elif entry:
                    errs.append(f"{f}:{n} --from-literal under allowlisted key {key} has an unexpected value expression (allowed: {entry[1]})")
                else:
                    errs.append(f"{f}:{n} --from-literal (key {key}) puts the value on the kubectl argv; use lib.sh secret_create/secret_apply (D-1006-SECRET-STDIN)")
            if DOCKER_RE.search(stmt):
                errs.append(f"{f}:{n} --docker-password puts the registry password on the kubectl argv; use a base64 .dockerconfigjson manifest over stdin")
            if PATCH_RE.search(stmt) and PATCH_ARG_RE.search(stmt):
                if f in PATCH_ALLOWLIST and '\\"op\\":\\"remove\\"' in stmt and not re.search(r"value|stringData|\"data\"|\\\"data", stmt):
                    patch_hits.add(f)
                else:
                    errs.append(f"{f}:{n} kubectl patch secret with -p/--patch carries the patch on argv; use lib.sh secret_patch (--patch-file /dev/stdin)")
    for (f, key), (reason, words) in ALLOWLIST.items():
        if not reason.strip():
            errs.append(f"allowlist entry {f} {key} has no reason")
        if (f, key) not in hits:
            errs.append(f"allowlist entry {f} {key} is stale (no --from-literal with that key left)")
        for w in words:
            if (f, key, w) not in used_words:
                errs.append(f"allowlist entry {f} {key} is stale (expression {w} no longer used)")
    for f, reason in PATCH_ALLOWLIST.items():
        if not reason.strip():
            errs.append(f"patch allowlist entry {f} has no reason")
        if f not in patch_hits:
            errs.append(f"patch allowlist entry {f} is stale (no value-less remove patch left)")
    # every helper caller sources lib.sh (command position) or defines the helper
    for f, text in sorted(src.items()):
        if f == LIB or not f.startswith("scripts/") or FIXTURE_RE.match(f):
            continue
        used = {h for h in HELPERS for _, st in logical_lines(text) if calls(st, h)}
        for h in sorted(used):
            if not defines(text, h) and not sources_lib(text):
                errs.append(f"{f} calls {h} but neither sources common/lib.sh nor defines it (the Secret would not be created: command not found)")
    # call-site semantics
    for f, want in EXPECTED.items():
        if f not in src:
            errs.append(f"{f} missing")
            continue
        got = []
        for _, st in logical_lines(src[f]):
            got.extend(parse_calls(st))
        for w in want:
            w = (w[0], w[1], w[2], sorted(w[3]), sorted(w[4]))
            if w not in got:
                errs.append(f"{f}: expected helper call {w[0]} {w[1]} {w[2]} with keys {w[3]} labels {w[4]} not found (call site semantics changed)")
        if f != LIB and len(got) != len(want):
            errs.append(f"{f}: has {len(got)} helper calls, expected {len(want)}")
    # the workstation script that cannot source the guest lib.sh applies a stdin manifest itself
    if KANIKO in src:
        stmts = [st for _, st in logical_lines(src[KANIKO]) if '"config.json":"%s"' in st]
        if len(stmts) != 1 or not re.search(r'printf \'\{"apiVersion":"v1","kind":"Secret".*"data":\{"config\.json":"%s"\}\}\\n\'', stmts[0]) or not stmts[0].rstrip().endswith("| kubectl apply -f -"):
            errs.append(f"{KANIKO} must apply its Secret as a base64 data manifest over kubectl stdin")
        kc = code_of(src[KANIKO])
        for var in ("KANIKO_DOCKER_SECRET", "BUILD_NAMESPACE"):
            if not re.search(r'\[\[ "\$' + var + r'" =~ \^\[a-z0-9\]', kc):
                errs.append(f"{KANIKO} must validate {var} against the DNS-1123 charset before embedding it in the manifest")
    else:
        errs.append(f"{KANIKO} missing")
    if LIB in src:
        helper_bodies(src, errs)
        if not errs:
            helper_stub_run(src[LIB], errs)
    else:
        errs.append(f"{LIB} missing")
    return errs


def load():
    out = {str(p): p.read_text(encoding="utf-8") for p in sorted(Path("scripts").rglob("*.sh"))}
    out.update({str(p): p.read_text(encoding="utf-8") for p in sorted(Path("portal/scripts").rglob("*.sh"))})
    return out


def mutations():
    def rep(f, a, b):
        def fn(src):
            assert a in src[f], (f, a)
            src[f] = src[f].replace(a, b, 1)
        return fn

    def first_call_to_literal(f):
        def fn(src):
            m = re.search(r"^([ \t]*)(secret_create|secret_apply) (\S+) (\S+)", src[f], re.M)
            assert m, f
            src[f] = src[f][:m.start()] + f'{m.group(1)}kubectl create secret generic {m.group(4)} -n {m.group(3)} --from-literal=password="${{P}}" \\\n  ' + src[f][m.end():].lstrip(" ")
        return fn

    def first_patch_to_argv(f):
        def fn(src):
            m = re.search(r"^([ \t]*)(?:[^\n#]*?)secret_patch ", src[f], re.M)
            assert m, f
            at = src[f].index("secret_patch ", m.start())
            src[f] = src[f][:at] + 'kubectl patch secret x -n y --type merge -p "{\\"data\\":{\\"k\\":\\"${V}\\"}}"\n' + m.group(1) + src[f][at:]
        return fn

    def add_patch_forms(src):
        src["scripts/cluster/99-patch.sh"] = ('kubectl patch secret x -n y --patch="$P"\n'
                                              'kubectl -n y patch secrets x --type=json -p="${P}"\n'
                                              'kubectl patch secret x \\\n  -n y \\\n  --patch "$P"\n')

    def add_docker(src):
        src["scripts/cluster/99-docker.sh"] = 'kubectl create secret docker-registry reg \\\n  --docker-server=h --docker-username=u \\\n  --docker-password="${P}"\n'

    def add_patch_nospace(src):
        src["scripts/cluster/99-nospace.sh"] = 'kubectl patch secret x -n y -p"${P}"\n'

    def add_patch_flags_first(src):
        src["scripts/cluster/99-flags.sh"] = 'kubectl patch -n y --type merge secret x -p "${P}"\nkubectl -n y patch --type=json secrets/x --patch "${P}"\n'

    def add_file(src):
        src["scripts/cluster/99-new.sh"] = 'source /home/vagrant/scripts/common/lib.sh\nkubectl create secret generic x \\\n  -n y \\\n  --from-literal=token="${T}"\n'

    def add_space_form(src):
        src["scripts/cluster/99-space.sh"] = 'kubectl create secret generic x --from-literal "token=${T}"\n'

    def add_array(src):
        src["scripts/cluster/99-array.sh"] = 'ARGS=(--from-literal=TOKEN="${T}")\n'

    def add_no_source(src):
        src["scripts/cluster/99-nosrc.sh"] = 'if ! secret_exists x y; then secret_create ns n K=v; fi\n'

    def add_pipe_caller(src):
        src["scripts/cluster/99-pipe.sh"] = 'true && secret_apply ns n K=v\n'

    out = []
    for f in ("07-cnpg", "08-2-monitoring", "08-5-registry", "11-keycloak", "11-3-keycloak-clients", "12-gitea", "14-gitops-bootstrap"):
        p = f"scripts/cluster/{f}.sh"
        out.append((f"{p} reintroduces --from-literal in a helper site", first_call_to_literal(p), "--from-literal"))
    out += [
        ("12-gitea create becomes apply", rep("scripts/cluster/12-gitea.sh", "secret_create devtools gitea-admin", "secret_apply devtools gitea-admin"), "call site semantics changed"),
        ("07-cnpg drops a key", rep("scripts/cluster/07-cnpg.sh", '    keycloak-password="${KEYCLOAK_DB_PASS}"', '    keycloak-x="${KEYCLOAK_DB_PASS}"'), "call site semantics changed"),
        ("14 drops the argocd label", rep("scripts/cluster/14-gitops-bootstrap.sh", "secret_apply --label argocd.argoproj.io/secret-type=repository devtools", "secret_apply devtools"), "call site semantics changed"),
        ("13-2 token array back on --from-literal", rep("scripts/cluster/13-2-narwhal-portal-bindings.sh", 'ARGOCD_TOKEN_ARG=(ARGOCD_TOKEN="${ARGOCD_TOKEN}")', 'ARGOCD_TOKEN_ARG=(--from-literal=ARGOCD_TOKEN="${ARGOCD_TOKEN}")'), "--from-literal"),
        ("13-2 portal secret key back on a continuation --from-literal", rep("scripts/cluster/13-2-narwhal-portal-bindings.sh", '  AUTH_SECRET="${AUTH_SECRET}" \\\n', '  --from-literal=AUTH_SECRET="${AUTH_SECRET}" \\\n'), "--from-literal"),
        ("13-2 portal secret drops a key", rep("scripts/cluster/13-2-narwhal-portal-bindings.sh", '  LIVE_INGEST_SECRET="${LIVE_INGEST_SECRET}" \\\n', ""), "call site semantics changed"),
        ("13-2 source line deleted", rep("scripts/cluster/13-2-narwhal-portal-bindings.sh", "source /home/vagrant/scripts/common/lib.sh\n", ""), "neither sources common/lib.sh nor defines it"),
        ("07-cnpg source line deleted", rep("scripts/cluster/07-cnpg.sh", "source /home/vagrant/scripts/common/lib.sh\n", ""), "neither sources common/lib.sh nor defines it"),
        ("11-3 sources the wrong file", rep("scripts/cluster/11-3-keycloak-clients.sh", "source /home/vagrant/scripts/common/lib.sh\n", "source /home/vagrant/scripts/common/other.sh\n"), "neither sources common/lib.sh nor defines it"),
        ("new script with a continuation --from-literal", add_file, "99-new.sh"),
        ("--from-literal KEY=VALUE space form", add_space_form, "99-space.sh"),
        ("--from-literal inside an array assignment", add_array, "99-array.sh"),
        ("new caller without a lib.sh source", add_no_source, "neither sources common/lib.sh nor defines it"),
        ("helper called after && without a source", add_pipe_caller, "neither sources common/lib.sh nor defines it"),
        ("allowlisted Corefile key renamed", (lambda s: s.__setitem__("scripts/cluster/10-dnsmasq.sh", s["scripts/cluster/10-dnsmasq.sh"].replace("--from-literal=Corefile=", "--from-literal=Token="))), "--from-literal (key Token)"),
        ("allowlist entry goes stale", lambda s: s.__setitem__("scripts/cluster/08-6-tls-routes.sh", s["scripts/cluster/08-6-tls-routes.sh"].replace("--from-literal=ca.crt=", "--from-file=ca.crt=")), "is stale"),
        ("allowlisted key in the wrong file", rep("scripts/cluster/08-6-tls-routes.sh", "--from-literal=ca.crt=", "--from-literal=realm="), "--from-literal (key realm)"),
        ("kaniko setup back on --from-literal", rep(KANIKO, "printf '{\"apiVersion\"", "kubectl create secret generic x --from-literal=config.json=\"$CONFIG_JSON\"\nprintf '{\"apiVersion\""), "--from-literal"),
        ("kaniko setup stops validating the namespace", rep(KANIKO, '[[ "$BUILD_NAMESPACE" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]]', 'true'), "must validate BUILD_NAMESPACE"),
        ("kaniko setup stops validating the secret name", rep(KANIKO, '[[ "$KANIKO_DOCKER_SECRET" =~ ^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$ ]]', 'true'), "must validate KANIKO_DOCKER_SECRET"),
        ("kaniko setup drops the stdin apply", rep(KANIKO, "tr -d '\\n')\" \\\n  | kubectl apply -f -", "tr -d '\\n')\" \\\n  | cat"), "over kubectl stdin"),
        ("07-cnpg patch back on -p argv", first_patch_to_argv("scripts/cluster/07-cnpg.sh"), "carries the patch on argv"),
        ("11-keycloak patch back on -p argv", first_patch_to_argv("scripts/cluster/11-keycloak.sh"), "carries the patch on argv"),
        ("11-3 argocd-secret patch back on -p argv", first_patch_to_argv("scripts/cluster/11-3-keycloak-clients.sh"), "carries the patch on argv"),
        ("13-argocd patch back on -p argv", first_patch_to_argv("scripts/cluster/13-argocd.sh"), "carries the patch on argv"),
        ("14 portal patch back on -p argv", first_patch_to_argv("scripts/cluster/14-gitops-bootstrap.sh"), "carries the patch on argv"),
        ("lib ensure_secret_key patch back on -p argv", rep(LIB, '    secret_patch --type json --op add "${ns}" "${secret}" "${key}=${value}"', '    kubectl patch secret "${secret}" -n "${ns}" --type json -p "[{\\"op\\":\\"add\\",\\"path\\":\\"/data/${key}\\",\\"value\\":\\"${value}\\"}]"'), "carries the patch on argv"),
        ("kubectl patch secret -p\"$x\" without a space", add_patch_nospace, "99-nospace.sh"),
        ("kubectl patch with flags before the secret resource", add_patch_flags_first, "99-flags.sh"),
        ("kubectl create secret docker-registry --docker-password", add_docker, "99-docker.sh"),
        ("--patch= / -p= / --patch continuation forms", add_patch_forms, "99-patch.sh"),
        ("13-argocd source line deleted", rep("scripts/cluster/13-argocd.sh", "source /home/vagrant/scripts/common/lib.sh\n", ""), "neither sources common/lib.sh nor defines it"),
        ("07-cnpg patch changes json add to replace", rep("scripts/cluster/07-cnpg.sh", "secret_patch --type json --op add database", "secret_patch --type json --op replace database"), "call site semantics changed"),
        ("14 portal patch drops the token key", rep("scripts/cluster/14-gitops-bootstrap.sh", '    GITEA_TOKEN="${PORTAL_GIT_TOKEN}" \\\n', ""), "call site semantics changed"),
        ("13-2 remove patch gains a value", rep("scripts/cluster/13-2-narwhal-portal-bindings.sh", '\\"path\\":\\"/data/${stale_key}\\"}]"', '\\"path\\":\\"/data/${stale_key}\\",\\"value\\":\\"${X}\\"}]"'), "carries the patch on argv"),
        ("13-2 remove patch moves to --patch-file", rep("scripts/cluster/13-2-narwhal-portal-bindings.sh", '--type=json \\\n    -p "[{', '--type=json \\\n    --patch-file "[{'), "patch allowlist entry"),
        ("Corefile allowlist hides another variable", rep("scripts/cluster/10-dnsmasq.sh", 'Corefile="${COREFILE_NEW}"', 'Corefile="${DB_PASS}"'), "unexpected value expression"),
        ("allowlisted CA key carries another variable", rep("scripts/cluster/13-argocd.sh", 'gitea.${DOMAIN}=${ARGOCD_OIDC_CA}', 'gitea.${DOMAIN}=${ARGOCD_CLIENT_SECRET}'), "unexpected value expression"),
        ("allowlisted realm key carries a password", rep("scripts/cluster/11-2-keycloak-config.sh", 'realm="${REALM}"', 'realm="${KC_ADMIN_PASS}"'), "unexpected value expression"),
        ("etcd probe marker carries a secret", rep("scripts/verify/etcd-encryption-check.sh", 'marker="enc-check-${RANDOM}-$(date +%s)"', 'marker="${TOKEN}"'), "unexpected value expression"),
        ("CA bundle expression changes", rep("scripts/cluster/08-5-registry.sh", 'ca.crt="${HARBOR_CA}"', 'ca.crt="${HARBOR_ADMIN_PASS}"'), "unexpected value expression"),
        ("patch helper stops base64-encoding", rep(LIB, "enc=\"$(printf '%s' \"${kv#*=}\" | base64 | tr -d '\\n')\" || return 1", 'enc="${kv#*=}"'), "secret_patch must base64-encode"),
        ("patch helper passes -p on argv", rep(LIB, 'printf \'%s\\n\' "${body}" | kubectl patch secret "${name}" -n "${ns}" --type "${ptype}" --patch-file /dev/stdin', 'kubectl patch secret "${name}" -n "${ns}" --type "${ptype}" -p "${body}"'), "secret_patch must only pipe the patch"),
        ("patch helper uses a temp file", rep(LIB, '--type "${ptype}" --patch-file /dev/stdin', '--type "${ptype}" --patch-file "$(mktemp)"'), "secret_patch must only pipe the patch"),
        ("patch helper echoes a value", rep(LIB, '    key="${kv%%=*}"\n    _secret_safe "${key}" || return 1\n    case "${key}" in */*)', '    echo "${kv}" >&2\n    key="${kv%%=*}"\n    _secret_safe "${key}" || return 1\n    case "${key}" in */*)'), "secret_patch echoes or prints a value"),
        ("patch helper ignores --op", rep(LIB, '{\\"op\\":\\"${op}\\"', '{\\"op\\":\\"add\\"'), "json patch op not preserved"),
        ("patch helper accepts a key with a slash", rep(LIB, '    case "${key}" in */*) echo "secret_patch: key must not contain /" >&2; return 1 ;; esac\n', ""), "patch key with slash"),
        ("patch helper accepts any type", rep(LIB, "merge:add|json:add|json:replace) ;;", "*) ;;"), "patch bad type"),
        ("patch helper drops tr newline strip", rep(LIB, "\"${kv#*=}\" | base64 | tr -d '\\n')\" || return 1", "\"${kv#*=}\" | base64)\" || return 1"), "secret_patch must base64-encode"),
        ("helper stops base64-encoding", rep(LIB, "printf '%s' \"${val}\" | base64 | tr -d '\\n'", "printf '%s' \"${val}\""), "must base64-encode"),
        ("helper keeps base64 but drops the newline strip", rep(LIB, "base64 | tr -d '\\n')", "base64)"), "must base64-encode"),
        ("helper interpolates a raw stringData value", rep(LIB, 'data="${data}${sep}\\"${key}\\":\\"${enc}\\""', 'data="${data}${sep}\\"${key}\\":\\"${val}\\""'), "never the raw value"),
        ("helper echoes a value", rep(LIB, '    enc="$(printf', '    echo "${val}" >&2\n    enc="$(printf'), "echoes or prints a value"),
        ("helper traces with set -x", rep(LIB, '  ns="$1"; name="$2"; shift 2\n', '  set -x\n  ns="$1"; name="$2"; shift 2\n'), "enables xtrace"),
        ("helper calls kubectl itself", rep(LIB, '  _secret_safe "${type}" && _secret_safe "${ns}"', '  kubectl create secret generic "${name}" --from-literal="${1-}" -n "${ns}"\n  _secret_safe "${type}" && _secret_safe "${ns}"'), "calls kubectl"),
        ("helper emits stringData", rep(LIB, '"data":{%s}}', '"stringData":{%s}}'), "base64 data:"),
        ("helper drops the label output", rep(LIB, '"${name}" "${ns}" "${labels:+,\\"labels\\":{${labels}\\}}" "${type}"', '"${name}" "${ns}" "" "${type}"'), "labels not preserved"),
        ("helper ignores --type", rep(LIB, '}" "${type}" "${data}"', '}" Opaque "${data}"'), "type not preserved"),
        ("helper stops validating names", rep(LIB, '  _secret_safe "${type}" && _secret_safe "${ns}" && _secret_safe "${name}" || return 1\n', ""), "refusal"),
        ("helper splits on the last =", rep(LIB, 'val="${kv#*=}"', 'val="${kv##*=}"'), "does not decode"),
        ("secret_apply puts the manifest on argv", rep(LIB, "printf '%s\\n' \"${m}\" | kubectl apply -f -", "kubectl apply -f - --from-literal=m=\"${m}\""), "must only pipe the manifest"),
        ("secret_create uses a file instead of stdin", rep(LIB, "printf '%s\\n' \"${m}\" | kubectl create -f -", "kubectl create -f \"${m}\""), "must only pipe the manifest"),
        ("secret_apply ignores a manifest failure", rep(LIB, '  m="$(secret_manifest "$@")" || return 1\n  printf \'%s\\n\' "${m}" | kubectl apply', '  m="$(secret_manifest "$@")"\n  printf \'%s\\n\' "${m}" | kubectl apply'), "fail when it fails"),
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
        print(f"secret --from-literal argv ok; {len(muts)} mutations caught")
        return 0
    print("secret --from-literal argv ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
