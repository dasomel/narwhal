#!/usr/bin/env python3
"""R508 (D-1137, #1137; extended for #1142): no script puts a password or token on the command line of helm, curl,
git, bao, sshpass, redis-cli and the other forms below.

Its own check rather than part of R478, which is about kubectl argv and is already long.

Static, over scripts/**/*.sh (not scripts/test/) and portal/scripts/*.sh, on a small shell lexer (continuations,
multi-line quotes, `$( )`, arrays, `sh -c` strings; comments and heredoc bodies skipped):
  - helm: a `--set*` word holding `$` or a backtick must be in SET_ALLOW, whatever its key or variable is called;
    also inside an array or a string variable that holds `--set`;
  - curl (wrappers named *_curl, gitea_http, harbor_api, and `$CURL`-like command words): no -u/--user at all; no
    --oauth2-bearer or auth/key/token header with an expansion; no header, and no body unless in DATA_ALLOW, that is only
    a variable or a command substitution; no body with a password/secret/token field and an expansion. Flags held in
    an array or a string variable that the curl command expands are read as its own words;
  - git: no http.extraHeader with an expansion on its argv (also from an array);
  - after `env`, `sudo` or `kubectl ... --`: no NAME=value with an expansion whose name or value says it is a secret;
  - bao/vault: no expansion as the key of `operator unseal`, the argument of `login` or `token lookup`, or a
    secret-looking `name=value` of `write` or `kv put/patch`;
  - no join-command.sh / join-control-plane.sh run by sh, bash, source, eval, a `<` of these or as the command
    itself; in the two 02-join scripts they may only be an argument of scp, rm, echo, a -f/-r/-s/-e test or
    kubeadm_join_from_command. 02-init-cluster.sh does not chmod them after writing; set-config* writes nothing to
    /tmp/narwhal-*; each helper is called after the `source` of its library;
  - no `sshpass -p` with an expansion, no `--token`/`--secret`/`--password`/`--certificate-key` with one, no
    redis-cli/valkey-cli `-a` or `--pass` with one, no `sh -c "$(cat file)"`, and no secret-looking `NAME=$value`
    written into a double-quoted `sh -c` or ssh string (the host expands it). Sites left on purpose are in ARGV_ALLOW with their issue; a stale entry fails;
  - gitops/**/*.yaml (text match, continuation lines joined): the `bao operator unseal` key, a secret-looking
    `bao write name=$value`, `env NAME=$value`, `--token=` and redis-cli `-a`;
  - any command: no URL with an expansion in its user-info part or in a token/password query parameter;
  - a quoted command handed to `sh -c` or to ssh and its wrappers is read as a command of its own;
  - no xtrace in a script that feeds a secret over stdin;
  - docs/**/*.md and portal/docs/**/*.md (not archive/), fenced bash/sh/zsh/unlabelled blocks: the rules above for
    `kubectl exec`, `run` and `debug` commands (also as `k` or `$K`) and `*_curl` helpers only: `exec`
    arguments reach the Kubernetes audit log, `run` arguments the Pod spec and etcd (#1149); also a secret-looking `--env NAME=$value` of these. Of
    host commands only these are judged (#1142): `kubectl --token=$x`, `vault|bao write` of a secret field,
    `operator unseal <key>` and an X-Vault-Token header with an expansion. A single-quoted `sh -c` string is
    expanded in the pod only and is skipped, unless a later word of the command holds an expansion.
Behaviour: the join blocks of the two 02-join scripts and the token blocks of the two set-config scripts run with
stubs for sudo, kubeadm and kubectl (argv recorded, the --config file and its mode read, the kubeconfig
checked; kubeadm failing, a TERM during the join and `set -x` included). The real blocks of the #1137 scripts run with stubs for helm, kubectl, git and openssl, and a curl
stub that records argv and then runs the real curl against a server on 127.0.0.1. So curl itself parses the config
on stdin, and the server shows what arrived. The OpenBao blocks of 08-4, 11-3 and 13-2 run the same way with a bao
stub behind a kubectl stub that runs the real `env`/`sh` (and dash when installed), recording token and stdin. --mutation-verify breaks the sources and expects each one to be caught
for its stated reason. No cluster needed; needs curl and jq.

Limits, not seen by the static part: `docker login -p`, `docker run -e NAME=$value` and other container tools; a
secret in a file that a command line runs (other than the two join files; for those also not: a name built by
concatenation or a glob, a variable set outside the join scripts, and another script that pipes or redirects the
file into a shell); a command built in a variable and run by `eval`; a secret in a header or field
whose name says nothing (`X-Foo: $P`, `?k=$P`, a body field `pin`); `--cookie`, `--pass`, `--proxy-*` values; curl
under another name (`$HTTP_CLIENT`); wrappers not named above; in docs, commands inside `ssh`, `bash -c` or
`vagrant ssh -c "kubectl exec ..."` strings, `--new-password`, SQL `PASSWORD '$PW'`, `console` blocks, quoted
(`> `) blocks, other aliases of kubectl, and a secret written literally or held in a variable whose use shows
nothing (`echo $T`); in a runbook a secret spliced into a single-quoted string (`-a '"$P"'`), also after
`sh -ec`, and `$'...'` strings; other clients (wget, python, skopeo); flags built by
a function or read from a file; other scripts inside YAML and anything outside the directory trees scanned.
"""
import base64
import functools
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

LIB = "scripts/common/lib.sh"
APISIX_DOC = "docs/common/apisix-admin-api.md"
RECOVERY_DOC = "docs/common/apisix-etcd-recovery.md"
VALKEY_DOC = "portal/docs/security-clean-install.md"
STORAGE = "scripts/cluster/08-4-storage.sh"
UNSEAL_POD = "gitops/resources/openbao-unseal.yaml"
HARBOR = "scripts/cluster/08-5-registry.sh"
CLIENTS = "scripts/cluster/11-3-keycloak-clients.sh"
GITEA = "scripts/cluster/12-gitea.sh"
PORTAL = "scripts/cluster/13-2-narwhal-portal-bindings.sh"
JOIN_CP = "scripts/cluster/02-join-control-plane.sh"
JOIN_W = "scripts/cluster/02-join-worker.sh"
JOIN_LIB = "scripts/common/lib-kubeadm-join.sh"
KUBECONFIG_LIB = "scripts/common/lib-kubeconfig.sh"
SET_CONFIG = "scripts/common/set-config.sh"
SET_CONFIG_KAKAO = "scripts/cloud/set-config-kakao.sh"
INIT = "scripts/cluster/02-init-cluster.sh"
DISTRIBUTE = "scripts/cloud/distribute-join-kakao.sh"
PROVISION = "scripts/cloud/provision-kakao.sh"
ONBOARDING_DOC = "docs/common/developer-onboarding.md"
ARCH_DOC = "docs/common/architecture.md"
BOOT = "scripts/cluster/14-gitops-bootstrap.sh"

# file -> the `--set` words with an expansion that are there today; none is a credential. A stale entry fails.
SET_ALLOW = {
    "scripts/cluster/03-cni-install.sh": {"k8sServiceHost=${K8S_API_SERVER}",
                                          "ipam.operator.clusterPoolIPv4PodCIDRList[0]=${POD_NETWORK_CIDR}"},
    "scripts/cluster/05-nfs-quota-agent.sh": {"image.tag=${NFS_QUOTA_AGENT_VERSION}", "config.nfsServerPath=${NFS_SHARE_PATH}",
                                              "nfsExport.hostPath=${NFS_SHARE_PATH}"},
    "scripts/cluster/08-1-networking.sh": {"baseDomain=${DOMAIN}"},
    "scripts/cluster/08-6-tls-routes.sh": {"baseDomain=${DOMAIN}"},
    GITEA: {"image.tag=${GITEA_VERSION#v}", "gitea.config.server.ROOT_URL=https://gitea.${DOMAIN}",
            "gitea.config.security.REVERSE_PROXY_TRUSTED_PROXIES=${POD_NETWORK_CIDR}"},
    "scripts/cluster/install-kubelet-csr-approver.sh": {
        "provider=${PROVIDER:-vagrant},kubeletCsrTopology=${NARWHAL_TOPOLOGY:-ha}",
        "kubeletCsrNodes=${KUBELET_CSR_NODES:?missing provisioned node inventory}"},
    "scripts/ops/reconcile-cilium-hardening.sh": {"upgradeCompatibility=${INITIAL_COMPAT}"},
}
# file -> curl bodies that are only a variable, with what they hold.
KANIKO = "portal/scripts/kaniko-build.sh"
DATA_ALLOW = {
    GITEA: {"${team_data}"},  # the two team definitions written out in the loop above the call
    KANIKO: {"${CREATE_REPO_PAYLOAD}"},  # repository name and description (jq -n)
}
# file -> assignment words whose URL user-info is a user name only; git gets the password from GIT_ASKPASS.
URL_ALLOW = {KANIKO: ("PUSH_URL=",)}

# (file, form) -> why it is still there. Each must still match, or the entry fails.
ARGV_ALLOW = {
    ("scripts/common/lib-kubeconfig.sh", "--token placeholder"): "#1142: kubectl gets a marker made for this call, "
    "never the token",
    ("scripts/common/lib.sh", "--secret in the pod"): "#1142/#1147: `gitea admin auth` reads the client secret only from "
    "a flag; the pod shell gets it on stdin, so it is on no node argv or request URI, only on the Gitea pod's process list",
}
# Matched at the end of a variable name, so TOKEN_FILE, SECRET_NAME and KUBE_TOKEN_TTL are not secrets. The listed
# suffixes still mean a value (ADMIN_PASSWORD_B64, DB_PASSWORD2, GITEA_SECRETS).
SECRET_WORD = (r"(?:TOKEN|PASSWORD|PASSWD|PASSW|PASS|PW|SECRET|CREDENTIALS?|API_?KEY|_KEY|AUTH|GIT_CONFIG_VALUE_\d+)"
               r"(?:S|\d+|_(?:B64|BASE64|VALUE|JSON|OLD|NEW))?")
SECRET_NAME = re.compile(SECRET_WORD + "$", re.I)
# NAME=$x with an unescaped `$` inside a string that the host shell expands before `sh -c`/ssh gets it.
STRING_ASSIGN = re.compile(r"(?<![\w\\$-])\w*" + SECRET_WORD + r"=[\"']?\$(?=[\w{(])", re.I)
BAO_FIELD = re.compile(r"secret|passw|private_key|^key$|^jwt$|^token$|client_token", re.I)
SECRET_FLAG = re.compile(r"^(--token|--secret|--password|--client-secret|--certificate-key|--discovery-token|"
                         r"--tls-bootstrap-token)(?:=(.*))?$", re.S)
# The files 02-init-cluster.sh writes: running one puts the token and certificate key on the argv of kubeadm.
JOIN_FILE = re.compile(r"(?<![\w-])join-(?:command|control-plane)\.sh")
REDIS_AUTH = re.compile(r"(?:redis-cli|valkey-cli|\$\{?CLI\}?)[^\n|;&]*?\s(?:-a|--pass)[ \t=]*\\?[\"']?\$")
YAML_ARGV = re.compile(r"bao operator unseal[^\n|;&>]*\$|--token[= ]|"
                       r"\bbao (?:write|kv put|kv patch)\b[^\n|;&>]*\s(?:[\w.-]*(?:secret|passw)[\w.-]*|key|jwt|token)=[\"']?\$|"
                       r"\benv\s[^\n|;&]*?(?<![\w-])\w*" + SECRET_WORD + r"=[\"']?\$")

CURL_NAME = re.compile(r"^(?:\S*/)?(?:curl|\w+_curl|gitea_http|harbor_api)$")
CURL_VAR = re.compile(r"^\$\{?\w*curl\w*(?:\[[@*]\])?(?::?-[^}]*)?\}?$", re.I)
SSH_NAME = re.compile(r"^(?:ssh|ssh_\w+|\w+_ssh|master_exec|remote)$")
# A fenced block of a runbook at any indentation: (fence, language, body). Only shell languages are read.
FENCE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*([\w-]*)[^\n]*\n(.*?)^[ \t]*\1[ \t]*$\n?", re.M | re.S)
KEYWORDS = {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "time", "sudo", "env", "exec", "command"}
ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*(?:\[[^]]*\])?\+?=")
BEARER_FLAG = re.compile(r"^--oauth2-bearer(?:=|$)")
QUERY_SECRET = re.compile(r"[?&][\w.-]*(?:token|passw|passwd|secret|api_?key|auth(?!or))[\w.-]*=[^&\s\"']*[$`]", re.I)
GIT_HEADER = re.compile(r"extraheader(?:=|$)", re.I)
ONLY_SUB = re.compile(r"^(?:\$\(.*\)|`.*`)$", re.S)
USER_FLAG = re.compile(r"^(?:--user|--proxy-user)(?:=|$)|^-[sSfkLvIigqNO#]*[uU]")
HEADER_FLAG = re.compile(r"^(?:--header(?:=|$)|--proxy-header(?:=|$)|-[sSfkLvIigqNO#]*H)")
DATA_FLAG = re.compile(r"^(?:--(?:data(?:-raw|-binary|-urlencode|-ascii)?|json|form(?:-string)?)(?:=|$)|-[sSfkLvIigqNO#]*[dF])")
AUTH_HEADER = re.compile(r"^\s*(?!idempotency-key\s*:)[\w-]*(?:auth|token|key|secret|passw|cookie)[\w-]*\s*:", re.I)
SECRET_FIELD = re.compile(r"(?:passw(?:or)?d|passwd|secret|token|credential|api_?key)[\w]*[\\\"']*\s*[:=]", re.I)
URL_USERINFO = re.compile(r"://[^/\s\"']*\$[^/\s\"']*@")
ONLY_VAR = re.compile(r"^\$(?:\{[A-Za-z_]\w*(?:\[[@*0-9]+\])?\}|[A-Za-z_]\w*)$")


def lex(text):
    """[(words)] for every simple command, nested `$( )` included. A word is as written, quotes and all."""
    out = []
    n = len(text)

    def sub(i, closing):
        words, word, heredocs, cases = [], "", [], 0

        def end_word():
            nonlocal word, cases
            if word:
                words.append(word)
                cases += {"case": 1, "esac": -1}.get(word, 0)
            word = ""

        def end_command():
            nonlocal words
            end_word()
            if words:
                out.append(words)
            words = []

        while i < n:
            c = text[i]
            if c == "\\":
                if text[i + 1:i + 2] != "\n":
                    word += text[i:i + 2]
                i += 2
            elif c == "`":
                j = i + 1
                while j < n and text[j] != "`":
                    j += 2 if text[j] == "\\" else 1
                out.extend(lex(text[i + 1:j]))
                word += text[i:j + 1]
                i = j + 1
            elif c == "'":
                j = text.find("'", i + 1)
                j = n if j < 0 else j
                word += text[i:j + 1]
                i = j + 1
            elif c == '"':
                chunk, i = quoted(i)
                word += chunk
            elif text.startswith("$(", i):
                j = sub(i + 2, True)
                word += text[i:j]
                i = j
            elif text.startswith("${", i):
                depth, j = 1, i + 2
                while j < n and depth:
                    depth += {"{": 1, "}": -1}.get(text[j], 0)
                    j += 1
                word += text[i:j]
                i = j
            elif c == "#" and not word:
                while i < n and text[i] != "\n":
                    i += 1
            elif text.startswith("<<", i) and not text.startswith("<<<", i):
                m = re.compile(r"<<-?\s*\\?['\"]?(\w+)['\"]?").match(text, i)
                if m:
                    heredocs.append(m.group(1))
                    i = m.end()
                else:
                    word += c
                    i += 1
            elif c == "(" and word.endswith("="):
                depth, j, quote = 1, i + 1, ""
                while j < n and depth:
                    ch = text[j]
                    if quote:
                        quote = "" if ch == quote else quote
                    elif ch in "\"'":
                        quote = ch
                    elif ch == "#" and text[j - 1] in " \t\n":
                        while j < n - 1 and text[j] != "\n":
                            j += 1
                    else:
                        depth += {"(": 1, ")": -1}.get(ch, 0)
                    j += 1
                word += text[i:j]
                i = j
            elif c == ")" and closing and cases <= 0:
                end_command()
                return i + 1
            elif c in " \t":
                end_word()
                i += 1
            elif c in ";|&()" and not (c == "&" and (word.endswith((">", "<")) or text[i + 1:i + 2] == ">")):
                end_command()
                i += 1
            elif c == "\n":
                end_command()
                i += 1
                for tag in heredocs:
                    m = re.compile(rf"^\t*{tag}$", re.M).search(text, i)
                    i = m.end() if m else n
                heredocs = []
            else:
                word += c
                i += 1
        end_command()
        return n

    def quoted(i):
        j = i + 1
        while j < n:
            if text[j] == "\\":
                j += 2
            elif text.startswith("$(", j):
                j = sub(j + 2, True)
            elif text[j] == '"':
                return text[i:j + 1], j + 1
            else:
                j += 1
        return text[i:], n

    sub(0, False)
    return out


def unquote(word):
    return re.sub(r"(?<!\\)[\"']", "", word)


def inner(word):
    """The word without the one pair of quotes around it: the string the shell would read again (`sh -c`)."""
    return word[1:-1] if len(word) > 1 and word[0] == word[-1] and word[0] in "\"'" else word


def assignments(commands):
    """name -> words held by an array or a flag string assigned to it anywhere in the file."""
    held = {}
    for words in commands:
        for w in words:
            m = re.match(r"^([A-Za-z_]\w*)\+?=(.*)$", w, re.S)
            if not m:
                continue
            name, value = m.groups()
            body = value[1:-1] if value.startswith("(") else inner(value)
            if value.startswith("(") or body.lstrip().startswith("-"):
                held.setdefault(name, []).extend(x for cmd in lex(body) for x in cmd)
    return held


def expand(words, held):
    """The words with every `"${ARRAY[@]}"` or flag-string variable replaced by what it holds."""
    args = []
    for w in words:
        ref = re.match(r"^\"?\$\{?([A-Za-z_]\w*)(?:\[[@*]\])?\}?\"?$", w)
        args += held.get(ref.group(1), [w]) if ref else [w]
    return args


def kubectl_at(plain):
    """Where kubectl is in a command, under its own name or as `k` or `$K`; None when it is not there."""
    return next((k for k, w in enumerate(plain) if w.rsplit("/", 1)[-1] in ("kubectl", "k", "$K", "${K}")), None)


REDIRECT = re.compile(r"^(?:\d*(?:<<<|<<-?|<>|>>|>\||>&|<&|<|>)|&>>?)")
# Flags of bao/vault whose value is the next word.
BAO_VALUE_FLAG = re.compile(r"^--?(?:address|ca-cert|ca-path|client-cert|client-key|namespace|tls-server-name|format|"
                            r"field|path|method)$")


def no_redirects(words):
    """The words without redirections and their targets: those are not arguments."""
    out, skip = [], False
    for w in words:
        m = None if re.fullmatch(r"<[^<>]+>", w) else REDIRECT.match(w)  # `<key1>` is a placeholder of a runbook
        if skip:
            skip = False
        elif m:
            skip = m.group(0) == w
        else:
            out.append(w)
    return out


def operands(words):
    """Positional arguments of a bao/vault subcommand."""
    words = no_redirects(words)
    return [w for k, w in enumerate(words)
            if not w.startswith("-") and not (k and BAO_VALUE_FLAG.match(words[k - 1]))]


def command_head(plain):
    return next((w for w in plain if not (ASSIGNMENT.match(w) or w in KEYWORDS or w.startswith("-"))), "")


# What a join script may do with the two join files: fetch, test for, remove, mention, or hand to the helper.
JOIN_USE = {"scp", "rm", "echo", "kubeadm_join_from_command"}
JOIN_SCRIPTS = ("scripts/cluster/02-join-control-plane.sh", "scripts/cluster/02-join-worker.sh")


def join_uses(path, commands):
    """In the join scripts, every other command that names a join file (running, reading, piping, a variable)."""
    errs = []
    for words in commands:
        plain = [unquote(w) for w in words]
        for k, w in enumerate(plain):
            # A word with a nested `$( )` is judged by the commands inside it, which the lexer lists too.
            if not JOIN_FILE.search(w) or "$(" in w:
                continue
            # `timeout 60 sshpass ... scp` is the bounded fetch (D-SSH-BOUNDS).
            fetch = command_head(plain) == "sshpass" or (command_head(plain) == "timeout" and "sshpass" in plain[:k])
            if command_head(plain) in JOIN_USE or (fetch and "scp" in plain[:k]):
                continue
            if k and plain[k - 1] in ("-f", "-r", "-s", "-e") and {"[", "[[", "test"} & set(plain[:k]):
                continue
            errs.append(f"{path}: a join script does something else with a join command file: {' '.join(words)[:90]}")
    return errs


# helper -> the library that defines it
HELPERS = {"kubeadm_join_from_command": "lib-kubeadm-join.sh", "kubeconfig_set_token": "lib-kubeconfig.sh"}


def unsourced(path, commands):
    """A helper called before (or without) the `source` of its library."""
    errs, sourced, held = [], set(), {}
    for words in commands:
        plain = [unquote(w) for w in words]
        for w in plain:
            m = re.match(r"^([A-Za-z_]\w*)=(.*)$", w, re.S)
            if m:
                held[m.group(1)] = held.get(m.group(1), "") + " " + m.group(2)
        if len(plain) > 1 and plain[0] in ("source", "."):
            target = plain[1] + " " + held.get(plain[1].strip("${}"), "")
            sourced |= {lib for lib in HELPERS.values() if lib in target}
        head = command_head(plain)
        if head in HELPERS and HELPERS[head] not in sourced and not path.endswith(HELPERS[head]):
            errs.append(f"{path}: {head} is called without its library being sourced first")
    return errs


def argv_forms(words):
    """[(form, finding)] for one command: the ways other than curl and helm to put a secret on argv (#1142)."""
    out = []
    plain = [unquote(w) for w in words]
    expands = re.compile(r"[$`]")
    wrapper = next((k for k, w in enumerate(plain) if w in ("env", "sudo")
                    or (w == "--" and "kubectl" in plain[:k])), None)
    for k, w in enumerate(plain):
        following = plain[k + 1] if k + 1 < len(plain) else ""
        if wrapper is not None and k > wrapper and ASSIGNMENT.match(w):
            name, _, value = w.partition("=")
            if expands.search(value) and (SECRET_NAME.search(name) or re.search(r"authorization\s*:", value, re.I)):
                out.append(("env NAME=", f"{name}=$... after env/sudo/kubectl exec is on argv"))
        if w.startswith("--env") and kubectl_at(plain[:k]) is not None:
            name, _, value = (w[6:] if w.startswith("--env=") else following).partition("=")
            if expands.search(value) and SECRET_NAME.search(name):
                out.append(("--env", f"--env {name}=$... of kubectl run is in the Pod spec and on argv"))
        flag = SECRET_FLAG.match(w)
        if flag and expands.search(flag.group(2) if flag.group(2) is not None else following):
            # The one value read from stdin by the pod's shell (lib.sh) is its own form, so ARGV_ALLOW cannot cover
            # the same flag written on the node's command line.
            value = flag.group(2) if flag.group(2) is not None else following
            form = flag.group(1) + (" in the pod" if following == "$POD_OIDC_SECRET" else
                                    " placeholder" if re.fullmatch(r"\$\{?placeholder\}?", value) else "")
            out.append((form, f"{flag.group(1)} holds an expansion"))
        if w == "sshpass":
            for j, a in enumerate(plain[k + 1:], k + 1):
                if a.startswith("-p") and expands.search(a[2:] or (plain[j + 1] if j + 1 < len(plain) else "")):
                    out.append(("sshpass -p", "sshpass -p holds an expansion (use sshpass -e)"))
        if w.rsplit("/", 1)[-1] in ("sh", "bash", "dash", "ash", "ksh", "zsh", "source",
                                    ".", "eval") or (w == command_head(plain)
                                                                             and JOIN_FILE.search(w)):
            rest = [a for a in no_redirects(plain[k + 1:]) if not a.startswith("-") and a != "pipefail"]
            script = w if JOIN_FILE.search(w) else next(iter(rest), "")
            if JOIN_FILE.search(script) or any(a == "<" and JOIN_FILE.search(b)
                                               for a, b in zip(plain[k + 1:], plain[k + 2:])):
                out.append(("join file run", "a join command file is run, so its token is on the argv of kubeadm "
                                             "(use kubeadm_join_from_command)"))
        if w == "-c" and k and plain[k - 1].rsplit("/", 1)[-1] in ("sh", "bash") and re.match(r"\$\(\s*cat\s", following):
            out.append(("sh -c $(cat)", "a file's content is put on argv by sh -c"))
    if kubectl_at(plain) is not None and "config" in plain and "set" in plain:
        for name, value in zip(plain, plain[1:]):
            if re.match(r"^users\..+\.(?:token|password)$", name) and expands.search(value):
                out.append(("config set", f"kubectl config set {name.rsplit('.', 1)[1]} holds an expansion"))
    bao = next((k for k, w in enumerate(plain) if w in ("bao", "vault")), None)
    if bao is None:
        return out
    rest = plain[bao + 1:]
    if rest[:2] == ["operator", "unseal"] and any(expands.search(w) for w in operands(rest[2:])):
        out.append(("unseal", "the unseal key is an argument of bao operator unseal"))
    given = rest[1:] if rest[:1] == ["login"] else rest[2:] if rest[:2] == ["token", "lookup"] else []
    if any(expands.search(w) for w in operands(given) if "=" not in w) or any(
            BAO_FIELD.search(name) and expands.search(value)
            for name, eq, value in (w.partition("=") for w in operands(given)) if eq):
        out.append(("bao login", "a token is an argument of bao login or token lookup"))
    if rest[:1] == ["write"] or rest[:2] in (["kv", "put"], ["kv", "patch"]):
        for w in rest[1:]:
            name, eq, value = w.partition("=")
            if eq and not name.startswith("-") and BAO_FIELD.search(name) and expands.search(value):
                out.append(("bao write", f"bao write {name}= holds an expansion (use {name}=- on stdin)"))
    return out


def scan_commands(path, commands, held, seen_set, seen_argv):
    errs = []
    for words in commands:
        shown = " ".join(words)[:90].replace("\n", " ")
        head = next((k for k, w in enumerate(words) if not (ASSIGNMENT.match(w) or unquote(w) in KEYWORDS)), None)
        command = unquote(words[head]) if head is not None else ""
        for form, finding in argv_forms(expand(words, held)):
            if (path, form) in ARGV_ALLOW:
                seen_argv.add((path, form))
            else:
                errs.append(f"{path}: {finding}: {shown}")
        for k, w in enumerate(words):
            plain = unquote(w)
            following = unquote(words[k + 1]) if k + 1 < len(words) else ""
            if URL_USERINFO.search(plain) and not plain.startswith(URL_ALLOW.get(path, ())):
                errs.append(f"{path}: URL carries a credential: {shown}")
            if QUERY_SECRET.search(plain):
                errs.append(f"{path}: credential in a URL query: {shown}")
            m = re.match(r"^--set(?:-string|-json|-literal)?(?:=(.*))?$", plain, re.S)
            if m:
                arg = m.group(1) if m.group(1) is not None else following
                if "$" in arg or "`" in arg:
                    if arg in SET_ALLOW.get(path, ()):
                        seen_set.add((path, arg))
                    else:
                        errs.append(f"{path}: helm --set holds an expansion that is not allowlisted: {arg.split('=')[0]}")
            assigned = ASSIGNMENT.match(w)
            if w.startswith("(") or (assigned and w[assigned.end():].startswith("(")):
                errs += scan_commands(path, lex(w[w.index("(") + 1:-1]), held, seen_set, seen_argv)
            elif assigned and "--set" in w:
                errs += scan_commands(path, lex(inner(w[assigned.end():])), held, seen_set, seen_argv)
            if " " in w and k and (unquote(words[k - 1]) == "-c" or any(SSH_NAME.match(unquote(x)) for x in words[:k])):
                errs += scan_commands(path, lex(inner(w)), held, seen_set, seen_argv)
                if w.startswith('"') and STRING_ASSIGN.search(w):
                    errs.append(f"{path}: a secret is expanded into a sh -c or ssh string: {shown}")
        if command.rsplit("_", 1)[-1] == "git":
            args = [unquote(a) for a in expand(words[head + 1:], held) if not ASSIGNMENT.match(a)]
            for k, a in enumerate(args):
                m = GIT_HEADER.search(a)
                if m and re.search(r"[$`]", a[m.end():] or (args[k + 1] if k + 1 < len(args) else "")):
                    errs.append(f"{path}: git is given the auth header on argv: {shown}")
        start = next((k for k, w in enumerate(words) if CURL_NAME.match(unquote(w))
                      or (k == head and CURL_VAR.match(unquote(w)))), None)
        if start is None:
            continue
        args = expand(words[start + 1:], held)
        for k, w in enumerate(args):
            plain = unquote(w)
            following = args[k + 1] if k + 1 < len(args) else ""
            if USER_FLAG.match(plain):
                errs.append(f"{path}: curl -u/--user puts the credential on argv: {shown}")
                continue
            if BEARER_FLAG.match(plain) and re.search(r"[$`]", plain.partition("=")[2] or following):
                errs.append(f"{path}: curl --oauth2-bearer holds an expansion: {shown}")
            for flag, kind in ((HEADER_FLAG, "header"), (DATA_FLAG, "data")):
                m = flag.match(plain)
                if not m:
                    continue
                attached = plain[m.end():]
                value = attached if attached else unquote(following)
                indirect = ONLY_VAR.match(value) or ONLY_SUB.match(value)
                if kind == "header" and AUTH_HEADER.match(value) and re.search(r"[$`]", value):
                    errs.append(f"{path}: curl auth header holds an expansion: {shown}")
                if kind == "header" and indirect:
                    errs.append(f"{path}: curl header is a variable or a substitution: {value}")
                if kind == "data" and re.search(r"[$`]", value) and SECRET_FIELD.search(value):
                    errs.append(f"{path}: curl body with a secret-looking field on argv (send the body with "
                                f"`curl_config data-raw`, also when the field is harmless): {shown}")
                if kind == "data" and indirect and value not in DATA_ALLOW.get(path, ()):
                    errs.append(f"{path}: curl body is a variable that is not allowlisted: {value}")
    return errs


def audited(words):
    """A command of a runbook whose arguments are kept in the cluster (audit log, Pod spec): kubectl exec/run/debug, or a `*_curl` helper."""
    plain = [unquote(w) for w in words]
    kubectl = kubectl_at(plain)
    if kubectl is not None and {"exec", "run", "debug"} & set(plain[kubectl + 1:]):
        return True
    return bool(plain) and plain[0].endswith("_curl")


def doc_host_forms(words):
    """Host commands of a runbook that are judged too (#1142)."""
    plain = [unquote(w) for w in words]
    forms = argv_forms(words)
    out = [f for form, f in forms if form in ("join file run", "bao login", "config set")]
    if kubectl_at(plain) is not None or "kubeadm" in plain:
        out += [f for form, f in forms if form in ("--token", "--certificate-key", "--discovery-token",
                                                   "--tls-bootstrap-token")]
    bao = next((k for k, w in enumerate(plain) if w in ("bao", "vault")), None)
    if bao is not None:
        out += [f for form, f in forms if form == "bao write"]
        if plain[bao + 1:bao + 3] == ["operator", "unseal"] and operands(plain[bao + 3:]):
            out.append("the unseal key is an argument of bao operator unseal (run it without one; it asks)")
    if any(re.match(r"^(?:-H|--header=)?\s*x-vault-token\s*:.*[$`]", w, re.I) for w in plain):
        out.append("the X-Vault-Token header holds an expansion (pass it to curl with -K - on stdin)")
    if any(CURL_NAME.match(w) for w in plain) and any(re.search(r"jwt[\\\"']*\s*:.*[$`]", w, re.I) for w in plain):
        out.append("the service account JWT is in a curl argument (send the body on stdin with -d @-)")
    return out


def scan_doc(path, text):
    errs = []
    for _, language, body in FENCE.findall(text):
        if language not in ("", "bash", "sh", "shell", "zsh"):
            continue
        commands = lex(body)
        held = assignments(commands)
        for words in commands:
            errs += [f"{path}: {e}: {' '.join(words)[:90]}" for e in doc_host_forms(expand(words, held))]
        for words in filter(audited, commands):
            # A single-quoted `sh -c` string is expanded in the pod: its variables never reach the request URI.
            # Not when a later word holds an expansion: the host expands it and the string can put it in a header.
            words = ["''" if k and words[k - 1] == "-c" and re.fullmatch("'[^']*'", w)
                     and not any(re.search(r"[$`]", x) for x in no_redirects(words[k + 1:])) else w
                     for k, w in enumerate(words)]
            if REDIS_AUTH.search(" ".join(words)):
                errs.append(f"{path}: redis-cli -a holds an expansion (use REDISCLI_AUTH): {' '.join(words)[:90]}")
            errs += scan_commands(path, [words], held, set(), set())
    return errs


@functools.lru_cache(maxsize=None)
def scan_file(path, text):
    """(findings, allowlisted --set seen, allowlisted argv forms seen) for one file; cached by content."""
    errs, seen_set, seen_argv = [], set(), set()
    if path.endswith(".md"):
        return scan_doc(path, text), seen_set, seen_argv
    if path.endswith(".yaml"):
        joined = re.sub(r"\\\n\s*", "", text)
        for line in joined.splitlines():
            code = line.split(" #")[0]
            if not line.lstrip().startswith("#") and (YAML_ARGV.search(code) or REDIS_AUTH.search(code)):
                errs.append(f"{path}: secret on argv in a manifest: {line.strip()[:90]}")
        return errs, seen_set, seen_argv
    if any(REDIS_AUTH.search(line) for line in text.splitlines() if not line.lstrip().startswith("#")):
        errs.append(f"{path}: redis-cli -a holds an expansion (use REDISCLI_AUTH)")
    commands = lex(text)
    errs += scan_commands(path, commands, assignments(commands), seen_set, seen_argv)
    errs += unsourced(path, commands)
    if path in JOIN_SCRIPTS:
        errs += join_uses(path, commands)
    if path in (SET_CONFIG, SET_CONFIG_KAKAO) and any(re.search(r"/tmp/narwhal-(?:ca|client)\.", w)
                                                  for words in commands for w in words):
        errs.append(f"{path}: a certificate or key goes to a fixed path in /tmp")
    if path == INIT:
        for words in commands:
            plain = [unquote(w) for w in words]
            if not any(JOIN_FILE.search(w) for w in plain):
                continue
            head = command_head(plain)
            if head == "chmod":
                errs.append(f"{path}: a join file gets its mode after it was written")
            if head == "install" and ("-m" not in plain[:-1] or plain[plain.index("-m") + 1] != "700"):
                errs.append(f"{path}: a join file is installed with another mode than 700")
    if re.search(r"curl_config|kubectl[^\n]*exec -i|-f - ", text):
        for words in commands:
            if words[0] == "set" and any(re.match(r"^-[a-wyz]*x", w) or w == "xtrace" for w in words[1:]):
                errs.append(f"{path}: xtrace in a script that handles secrets")
    return errs, seen_set, seen_argv


def static(src):
    errs, seen_set, seen_argv = [], set(), set()
    for path, text in src.items():
        found, sets, forms = scan_file(path, text)
        errs += found
        seen_set |= sets
        seen_argv |= forms
    for path, allowed in SET_ALLOW.items():
        for arg in allowed:
            if (path, arg) not in seen_set:
                errs.append(f"{path}: stale SET_ALLOW entry {arg.split('=')[0]}")
    errs += [f"{path}: stale ARGV_ALLOW entry {form}" for path, form in ARGV_ALLOW if (path, form) not in seen_argv]
    return errs


# --- behaviour ------------------------------------------------------------

STUB = r'''#!/usr/bin/env python3
import base64, json, os, re, stat, subprocess, sys
d, argv, tool = os.environ["STUB_DIR"], sys.argv[1:], os.path.basename(sys.argv[0])
with open(d + "/argv.log", "a") as f:
    f.write(tool + "\0" + "\0".join(argv) + "\n")
def from_stdin():
    return sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
if tool == "python3":
    if os.environ.get("PY_BROKEN"):
        sys.exit(127)
    os.execv(sys.executable, [sys.executable] + argv)
if tool == "sshpass":
    os.execvp(argv[2], argv[2:])
if tool == "scp":
    # Like scp: a new file gets the source mode less the umask; an existing one keeps its mode.
    source, target = argv[-2].rsplit("/", 1)[1], argv[-1]
    old = os.umask(0)
    os.umask(old)
    if os.path.exists(d + "/remote-" + source):
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755 & ~old)
        os.write(fd, open(d + "/remote-" + source, "rb").read())
        os.close(fd)
        sys.exit(0)
    sys.exit(1)
if tool == "install":
    mode = int(argv[argv.index("-m") + 1], 8)
    target = argv[-1]
    if os.path.exists(target):
        os.unlink(target)
    os.close(os.open(target, os.O_WRONLY | os.O_CREAT, 0o600))
    os.chmod(target, mode)
    with open(d + "/install.log", "a") as f:
        f.write(json.dumps(argv) + "\n")
    sys.exit(0)
if tool == "sudo":
    os.execvp(argv[0], argv)
if tool == "kubeadm" and ("token" in argv or "upload-certs" in argv):
    with open(d + "/kubeadm-out.log", "a") as f:
        f.write(json.dumps({"mode": os.fstat(1).st_mode & 0o777 if stat.S_ISREG(os.fstat(1).st_mode) else None, "upload": "upload-certs" in argv}) + "\n")
    print(os.environ["CERT_KEY"] if "upload-certs" in argv else os.environ["JOIN_LINE"])
    sys.exit(0)
if tool == "kubeadm":
    for name in ("join-command.sh", "join-control-plane.sh"):
        if os.path.exists(d + "/" + name):
            with open(d + "/join.mode", "w") as f:
                f.write(str(os.stat(d + "/" + name).st_mode & 0o777))
    cfg = argv[argv.index("--config") + 1] if "--config" in argv else None
    with open(d + "/kubeadm.log", "a") as f:
        f.write(json.dumps({"argv": argv, "path": cfg, "mode": os.stat(cfg).st_mode & 0o777 if cfg else None,
                            "config": open(cfg).read() if cfg else None}) + "\n")
    if os.environ.get("KUBEADM_SIGNAL"):
        os.kill(os.getppid(), int(os.environ["KUBEADM_SIGNAL"]))
    sys.exit(int(os.environ.get("KUBEADM_RC", "0")))
if tool in ("bao", "vault"):
    words = " ".join(argv)
    takes = any(a == "-" or a.endswith("=-") for a in argv)
    with open(d + "/bao.log", "a") as f:
        f.write(json.dumps({"argv": argv, "token": os.environ.get("BAO_TOKEN"), "addr": os.environ.get("BAO_ADDR"),
                            "stdin": from_stdin() if takes else None}) + "\n")
    if os.environ.get("BAO_FAIL") and os.environ["BAO_FAIL"] in words:
        sys.exit(2)
    if argv[:2] == ["policy", "write"]:
        open(d + "/" + argv[2], "w").write(open(argv[3]).read())
    elif argv[:2] == ["policy", "read"]:
        print(open(d + "/" + argv[2]).read(), end="")
    elif argv[:2] == ["operator", "init"]:
        print(json.dumps({"unseal_keys_b64": [os.environ["HARD"]], "root_token": os.environ["HARD"] + "-root"}))
    elif argv[:2] == ["token", "create"]:
        print("token              minted-token")
    elif argv[:2] == ["auth", "list"]:
        print('"accessor": "auth_oidc_1",')
    elif argv[0] == "read" and argv[1].startswith("-field="):
        print({"audience": "vault", "bound_service_account_namespaces": "[storage]"}.get(argv[1][7:], "[openbao-backup]"))
    elif argv[0] == "read":
        print('"token_no_default_policy": true, "id": "g1",')
    sys.exit(0)
if tool == "helm":
    if any(argv[i:i + 2] == ["-f", "-"] for i in range(len(argv))):
        open(d + "/helm.stdin", "wb").write(sys.stdin.buffer.read())
elif tool == "kubectl":
    key = next((a.partition("=")[2] for a in argv if a.startswith("--client-key=")), None)
    if key:
        with open(d + "/key.log", "a") as f:
            f.write(json.dumps({"path": key, "mode": os.stat(key).st_mode & 0o777,
                                "dir": os.stat(os.path.dirname(key)).st_mode & 0o777,
                                "private": os.path.realpath(os.path.dirname(key)) != os.path.realpath(d)}) + "\n")
    elif argv[:2] == ["config", "set-credentials"]:
        token = next(a.partition("=")[2] for a in argv if a.startswith("--token="))
        path = os.environ["KUBECONFIG"].split(":")[-1]
        with open(path, "a") as f:
            f.write(f"users:\n- name: {argv[2]}\n  user:\n    token: {token}\n")
    elif argv[0] == "get" and "unseal_keys_b64" in " ".join(argv):
        print(base64.b64encode(os.environ["HARD"].encode()).decode(), end="")
    elif argv[0] == "exec":
        cmd = argv[argv.index("--") + 1:]
        sys.exit(subprocess.run(cmd, stdin=None if "-i" in argv else subprocess.DEVNULL).returncode)
elif tool == "git":
    keys = ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0")
    with open(d + "/git.env", "a") as f:
        f.write(json.dumps([argv[0]] + [os.environ.get(k) for k in keys]) + "\n")
    if argv[0] == "clone":
        os.makedirs(argv[-1].rsplit("/", 1)[1][:-4])
elif tool == "openssl":
    sys.stdout.write(os.environ["HARD"])
elif tool == "curl":
    args = [re.sub(r"^https?://[^/]+", os.environ["SERVER"], a) for a in argv]
    stdin = None if any(argv[i:i + 2] == ["-K", "-"] for i in range(len(argv))) else subprocess.DEVNULL
    sys.exit(subprocess.run([os.environ["REAL_CURL"], "-q", "--noproxy", "*"] + args, stdin=stdin).returncode)
'''

HARD = "p\"w\\d,{}#'e é $(id) `x` \\n tail"
VALUES = {"hard": HARD, "leading dash": "-rf,x", "digits only": "0012345", "newline": "line1\nline2\ttab"}
DB_SUFFIX = "-db"


class Server(BaseHTTPRequestHandler):
    log = []
    fail_uploads = [0]
    token = ""

    def log_message(self, *a):
        pass

    def serve(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        auth = self.headers.get("Authorization", "")
        path = self.path
        self.log.append((self.command, path, auth, body.decode("utf-8", "surrogateescape")))
        code, out = 200, {}
        if path.endswith("/helm/api/charts"):
            code = 201
            if self.fail_uploads[0]:
                self.fail_uploads[0] -= 1
                code = 500
        elif path.endswith("/user/repos"):
            code = 409
        elif path.endswith("/members"):
            code = 201
        elif path.endswith("/tokens") or path.endswith("/api/v1/session") or path.endswith("/token"):
            out = {"sha1": "minted", "token": self.token}
        elif path.endswith("/configurations") and self.command == "GET":
            out = {"auth_mode": {"value": "oidc_auth"}}
        elif path.endswith("/branches/main"):
            out = {"id": "a" * 40}
        elif path.endswith("/narwhal-gitops"):
            out = {"default_branch": "main"}
        raw = json.dumps(out, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = serve


def block(src, path, start, end):
    text = src[path]
    a = text.find(start)
    b = text.find(end, a + 1)
    if a < 0 or b < 0:
        raise ValueError(f"{path}: block '{start[:40]}' .. '{end[:30]}' not found")
    return text[a:b]


def run_block(src, code, hard, handler, server_url, extra_env=None, files=None):
    """(result, argv log, {helm stdin, git env}, requests) for one block run with the real lib.sh."""
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        stub = STUB.replace("#!/usr/bin/env python3", f"#!{sys.executable} -IS", 1)
        for name in ("curl", "helm", "kubectl", "git", "openssl", "bao", "sudo", "kubeadm", "python3", "sshpass", "scp", "install"):
            (d / name).write_text(stub)
            (d / name).chmod(0o755)
        (d / "sleep").write_text("#!/bin/sh\nexit 0\n")
        (d / "sleep").chmod(0o755)
        (d / "lib.sh").write_text(src[LIB])
        for name, path in (("lib-kubeadm-join.sh", JOIN_LIB), ("lib-kubeconfig.sh", KUBECONFIG_LIB)):
            (d / name).write_text(src.get(path, ""))
        for name, content in (files or {}).items():
            (d / name).write_text(content)
        (d / "kube").mkdir()
        (d / "kube" / "config").write_text("apiVersion: v1\nkind: Config\n")
        (d / "kube" / "config").chmod(0o640)
        (d / "charts").mkdir()
        (d / "charts" / "x-1.0.0.tgz").write_bytes(b"chart")
        del handler.log[:]
        real = subprocess.run(["bash", "-c", "command -v curl"], capture_output=True, text=True).stdout.strip()
        env = dict(os.environ, STUB_DIR=str(d), PATH=f"{d}:{os.environ['PATH']}", SERVER=server_url, REAL_CURL=real,
                   HARD=hard, CHART_DIR=str(d / "charts"), HOME=str(d), KUBECONFIG=str(d / "kube" / "config"),
                   **(extra_env or {}))
        if env.get("POD_SH"):
            (d / "sh").symlink_to(env["POD_SH"])
        code = code.replace("/tmp/", str(d) + "/")
        for real in ("/etc/kubernetes/manifests/kube-vip.yaml", "/etc/kubernetes/pki/narwhal-kubeadm-join-done",
                     "/home/vagrant/.kube/config"):  # D-HALF-JOIN: the join block removes and writes these
            code = code.replace(real, "./" + real.rsplit("/", 1)[1])
        script = f'set -euo pipefail\nsource "{d}/lib.sh"\ncd "{d}"\n{code}\necho BLOCK-DONE\n'
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=HANG_TIMEOUT)
        read = lambda n: (d / n).read_text(encoding="utf-8", errors="surrogateescape") if (d / n).exists() else ""
        bao = [json.loads(line) for line in read("bao.log").splitlines()]
        kubeadm = [json.loads(line) for line in read("kubeadm.log").splitlines()]
        for call in kubeadm:
            call["left"] = bool(call["path"]) and os.path.exists(call["path"])
        kube = d / "kube"
        keys = [json.loads(line) for line in read("key.log").splitlines()]
        for k in keys:
            k["left"] = os.path.exists(k["path"])
        modes = {n: (d / n).stat().st_mode & 0o777 for n in os.listdir(d) if n.startswith(("join-", "home-join"))}
        extra = {"helm": read("helm.stdin"), "git": read("git.env"), "bao": bao, "kubeadm": kubeadm,
                 "kubeconfig": read("kube/config"), "kubeconfig_mode": (kube / "config").stat().st_mode & 0o777,
                 "kube_files": sorted(os.listdir(kube)), "keys": keys, "files": modes,
                 "join_mode": read("join.mode"),
                 "installs": [json.loads(x) for x in read("install.log").splitlines()], "out": [json.loads(x) for x in read("kubeadm-out.log").splitlines()]}
        return res, read("argv.log"), extra, list(handler.log)


def basic(user, pw):
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def behaviour(src, handler, server_url, until=None):
    errs = []

    def check(label, code, pw, secrets, expect, rc=0, extra_env=None, files=None):
        """Run one block; `secrets` must be on no argv and in no output; `expect(extra, requests)` returns findings."""
        if until and any(until in e for e in errs):
            return
        try:
            res, argv, extra, requests = run_block(src, code(), pw, handler, server_url, extra_env, files)
        except (ValueError, subprocess.TimeoutExpired) as e:
            errs.append(f"{label}: {e}")
            return
        if res.returncode != rc or ("BLOCK-DONE" in res.stdout) != (rc == 0):
            errs.append(f"{label}: block failed rc={res.returncode}: {res.stderr.strip()[-160:]}")
        for s in secrets:
            forms = [s, s.split("\n")[0], base64.b64encode(s.encode()).decode(), basic("admin", s)[6:],
                     basic("gitea-admin", s)[6:]]
            if any(f in argv for f in forms if len(f) > 3):
                errs.append(f"{label}: a secret reached an argv")
            if any(f in res.stdout + res.stderr for f in forms if len(f) > 3):
                errs.append(f"{label}: a secret was printed")
        try:
            errs.extend(f"{label}: {e}" for e in expect(extra, requests))
        except (ValueError, KeyError, TypeError) as e:
            errs.append(f"{label}: unreadable result ({type(e).__name__})")

    def auths(requests, want, count):
        out = []
        if len(requests) != count:
            out.append(f"{len(requests)} requests, expected {count}")
        if any(r[2] != want for r in requests):
            out.append("the server did not receive the right Authorization header")
        return out

    argv1142(src, check)

    # The blocks a mutation is expected to break run first, so it stops early; every block still runs otherwise.
    bao_first = until in OPENBAO_REASONS
    if bao_first:
        openbao(src, check)

    def helm_block():
        return ('chart() { echo "./$1"; }\nGITEA_VERSION=v1.2.3 DOMAIN=d.test POD_NETWORK_CIDR=10.0.0.0/8\n'
                'GITEA_ADMIN_PASS="${HARD}" GITEA_DB_PASS="${HARD}-db"\n'
                + block(src, GITEA, 'GITEA_CHART_VERSION="${GITEA_CHART_VERSION', "# Opt Gitea out of Istio"))

    def gitea_api():
        return ('GITEA_ADMIN_PASS="${HARD}" GITEA_POD=gitea-0\n'
                + block(src, GITEA, 'if [ -n "${GITEA_POD}" ]; then\n  # Create narwhal', "  # D-authmig / D-GITEA-OAUTH")
                + "\nfi")

    def upload():
        return ('GITEA_ADMIN_PASS="${HARD}" DOMAIN=d.test CHART_UPLOAD_RETRIES=3 CHART_UPLOAD_RETRY_DELAY=0\n'
                + block(src, GITEA, "  chart_ok=0; chart_fail=0", '  echo "  charts published'))

    for name, pw in VALUES.items():
        def helm_ok(extra, requests, pw=pw):
            got = json.loads(extra["helm"])["gitea"]
            if (got["admin"]["password"], got["config"]["database"]["PASSWD"]) != (pw, pw + DB_SUFFIX):
                return ["helm did not receive the two passwords unchanged on stdin"]
            return []
        check(f"helm values ({name})", helm_block, pw, [pw], helm_ok)
        check(f"Gitea org and teams ({name})", gitea_api, pw, [pw],
              lambda extra, requests, pw=pw: auths(requests, basic("gitea-admin", pw), 3))

    def upload_twice():
        handler.fail_uploads[0] = 1
        return upload()
    check("chart upload with one HTTP 500", upload_twice, HARD, [HARD],
          lambda e, r: auths(r, basic("gitea-admin", HARD), 2))

    boot = ('DOMAIN=d.test REPO_NAME=narwhal-gitops GITEA_ADMIN_USER=gitea-admin GITEA_ADMIN_PASSWORD="${HARD}"\n'
            'GITOPS_COMMIT=' + "a" * 40 + "\n")
    admin = basic("gitea-admin", HARD)

    check("bootstrap repository", lambda: boot + block(src, BOOT, "create_code=$(", "# Kill port-forward"), HARD, [HARD],
          lambda e, r: auths(r, admin, 2))

    def git_ok(extra, requests):
        calls = [json.loads(line) for line in extra["git"].splitlines()]
        want = ["1", "http.http://localhost:3000/.extraHeader", "Authorization: " + admin]
        out = []
        for verb in ("clone", "push"):
            if [c[1:] for c in calls if c[0] == verb] != [want]:
                out.append(f"git {verb} did not get the host-limited Authorization header in its environment")
        if len(calls) < 4 or any(c[3] is not None for c in calls if c[0] not in ("clone", "push")):
            out.append("another git command got the Authorization header")
        return out
    check("bootstrap clone and push",
          lambda: boot + block(src, BOOT, "# D-1137-GIT-HEADER", 'cd "${REPO_NAME}"\n')
          + block(src, BOOT, 'git config user.email "admin@local"', "GITOPS_COMMIT="), HARD, [HARD], git_ok)

    def accounts():
        return (boot + 'ARGOCD_GIT_USER=argocd ARGOCD_GIT_PASSWORD="${HARD}"\n'
                + block(src, BOOT, "# 201 = created, 422", "# Protect main"))

    def accounts_ok(extra, requests):
        out = []
        for user in ("argocd", "portal-gitops"):
            own = [r for r in requests if f"/users/{user}/tokens" in r[1]]
            if len(own) != 2 or any(r[2] != basic(user, HARD) for r in own):
                out.append(f"{user}: token requests without its own Authorization header")
        api = [r for r in requests if "/tokens" not in r[1]]
        if len(api) != 6 or any(r[2] != admin for r in api):
            out.append("admin requests without the right Authorization header")
        bodies = [r[3] for r in requests if "/admin/users" in r[1]]
        if len(bodies) != 4 or any(f'"password":"{HARD}","must_change_password":false}}' not in b for b in bodies):
            out.append("a user request body does not hold the password as before")
        return out
    check("bootstrap accounts", accounts, HARD, [HARD], accounts_ok)
    check("bootstrap protect and validate",
          lambda: boot + block(src, BOOT, 'echo "Protecting the', "GITOPS_SOURCE_VALIDATED=1"), HARD, [HARD],
          lambda e, r: auths(r, admin, 6))

    harbor_vars = 'HARBOR_ADMIN_PASS="${HARD}" HARBOR_API=http://harbor.test/api/v2.0\n'
    check("Harbor project (08-5)",
          lambda: harbor_vars + block(src, HARBOR, "  # trivy-db project (narwhal#48)", '  echo "Harbor: trivy-db project'),
          HARD, [HARD], lambda e, r: auths(r, basic("admin", HARD), 1))
    check("Harbor repository count (08-5)",
          lambda: harbor_vars + block(src, HARBOR, "  SECDB_REPOS=$(", '  if [ "${SECDB_REPOS:--1}"'),
          HARD, [HARD], lambda e, r: auths(r, basic("admin", HARD), 1))

    client_secret = HARD + "-client"

    def oidc_ok(extra, requests):
        out = auths(requests, basic("admin", HARD), 5)
        put = [r[3] for r in requests if r[0] == "PUT"]
        if len(put) != 1 or f'"oidc_client_secret": "{client_secret}",' not in put[0] or '"primary_auth_mode": true' not in put[0]:
            out.append("the OIDC configuration body did not arrive as before")
        return out
    check("Harbor OIDC (11-3)",
          lambda: harbor_vars + 'HARBOR_SECRET="${HARD}-client" ISSUER_URL=https://kc.test/realms/n\n'
          + block(src, CLIENTS, "      # D-HARBOR-OIDC-TRUST", '    else\n      echo "ERROR: Harbor API not available'),
          HARD, [HARD, client_secret], oidc_ok)

    def argocd():
        handler.token = "jwt\"\\," + "0123456789"
        return ('DOMAIN=d.test ARGOCD_ADMIN_PASS="${HARD}" ARGOCD_TOKEN=""\n'
                + block(src, PORTAL, "  for attempt in $(seq 1 30); do\n    ARGOCD_JWT", '    echo "  ArgoCD 토큰')
                + "    break\n  done")

    def argocd_ok(extra, requests):
        out = []
        if [r[0] for r in requests] != ["POST", "DELETE", "POST", "GET"]:
            return [f"unexpected requests {[r[0] for r in requests]}"]
        if f'"password":"{HARD}"}}' not in requests[0][3]:
            out.append("the session body does not hold the password as before")
        if any(r[2] != "Bearer " + handler.token for r in requests[1:]):
            out.append("the server did not receive the Bearer token")
        return out
    check("ArgoCD token (13-2)", argocd, HARD, [HARD, "jwt\"\\,0123456789"], argocd_ok)
    if not bao_first:
        openbao(src, check)
    return errs


TOKEN_VALUE = "abcdef.0123456789abcdef"
CA_HASHES = ["sha256:" + "1f" * 32, "sha256:" + "2e" * 32]
CERT_KEY = "c3" * 32
WORKER_JOIN = (f"kubeadm join 192.168.56.100:6443 --token {TOKEN_VALUE} \\\n\t--discovery-token-ca-cert-hash "
               f"{CA_HASHES[0]} \n")
# The line 02-init-cluster.sh writes: print-join-command output, then the control-plane flags.
CP_JOIN = (f"kubeadm join 192.168.56.100:6443 --token {TOKEN_VALUE} --discovery-token-ca-cert-hash {CA_HASHES[0]} "
           f"--discovery-token-ca-cert-hash={CA_HASHES[1]}  --control-plane --certificate-key {CERT_KEY} "
           "--ignore-preflight-errors=all\n")


def review1142(src, check, variables_for_token, token_ok, sa_token):
    """File modes and cleanup of the join files and the client key, a stale placeholder, the lock (#1142)."""
    def fetch_and_join(path, fetch_start, fetch_end, join_start, join_end, prelude):
        return lambda: (prelude + 'umask 022\nMAX_RETRIES=1 RETRY_INTERVAL=0 MASTER1_IP=h MASTER_IP=h\n'
                        'source "./lib-kubeadm-join.sh"\n' + block(src, path, fetch_start, fetch_end)
                        + block(src, path, join_start, join_end))

    scripts = {
        "control plane": (JOIN_CP, 'if [ "${PROVIDER:-vagrant}" = "kakao" ]; then\n  echo "PROVIDER=kakao: expecting '
                          'pre-staged /tmp/join-', "# CIS 1.2.30", 'echo "Executing control plane join..."',
                          "# Same heap bound", "LOCAL_IP=192.168.56.11\n", "join-control-plane.sh", CP_JOIN),
        "worker": (JOIN_W, "# Fetch join command from master.", "# Determine correct node name",
                   "ensure_kubelet_kernel_defaults\n\n", "# Harden node file permissions after join",
                   "NODE_NAME=w\nensure_kubelet_kernel_defaults() { :; }\n", "join-command.sh", WORKER_JOIN)}
    for label, (path, a, b, c, e, prelude, name, line) in scripts.items():
        code = fetch_and_join(path, a, b, c, e, prelude)

        def removed(extra, requests, name=name):
            out = [] if extra["join_mode"] and not int(extra["join_mode"]) & 0o077 else \
                ["the fetched join file is readable by others"]
            return out + (["the join file was left after the join"] if name in extra["files"] else [])

        def kept(extra, requests, name=name):
            if name not in extra["files"]:
                return ["the join file was removed although the join failed"]
            return ["the fetched join file is readable by others"] if extra["files"][name] & 0o077 else []
        remote = {"remote-" + name: line}
        old = {**remote, name: "old\n"}  # a world-readable copy of an earlier run
        check(f"{label}: fetched join file", code, HARD, [TOKEN_VALUE], removed, files=remote)
        check(f"{label}: old join file replaced", code, HARD, [TOKEN_VALUE], removed, files=old)
        check(f"{label}: join file kept after a failure", code, HARD, [TOKEN_VALUE], kept, rc=7,
              extra_env={"KUBEADM_RC": "7"}, files=remote)
        check(f"{label}: pre-staged file on kakao", code, HARD, [TOKEN_VALUE],
              lambda extra, requests, name=name: ["the pre-staged file was left"] if name in extra["files"] else [],
              extra_env={"PROVIDER": "kakao"}, files={name: line})

        def joined_before(path=path, name=name):
            text = block(src, path, "if [[ -f /etc/kubernetes/kubelet.conf ]]", "MAX_RETRIES=")
            return ("harden_joined_node() { :; }\nsync_harbor_containerd_ca() { :; }\ntouch kubelet.conf\n"
                    "MASTER1_IP=h MASTER_IP=h\n" + text.replace("/etc/kubernetes/kubelet.conf", "kubelet.conf")
                    .replace("exit 0", "echo BLOCK-DONE; exit 0"))
        check(f"{label}: rerun on a joined node", joined_before, HARD, [],
              lambda extra, requests, name=name: ["a join file of an earlier run was left"]
              if name in extra["files"] else [], files={name: line})

    def init():
        return ('umask 022\nLOCAL_KUBECONFIG=./kube/config serving_state=./serving\n'
                + block(src, INIT, 'JOIN_SUFFIX=""', "# Harden node file permissions")
                .replace("/home/vagrant/", "./home-"))

    def init_ok(extra, requests):
        out = []
        if extra["files"] != {"home-join-command.sh": 0o700, "home-join-control-plane.sh": 0o700}:
            out.append(f"join files are not mode 700: {extra['files']}")
        written = [call["mode"] for call in extra["out"] if call["mode"] is not None and not call["upload"]]
        if not written or any(mode & 0o077 for mode in written):
            out.append("a join file was readable by others while it was written")
        return out
    check("join files of master-1", init, HARD, [CERT_KEY], init_ok,
          extra_env={"CERT_KEY": CERT_KEY, "JOIN_LINE": WORKER_JOIN.replace("\\\n\t", "")})

    def init_owner(extra, requests):
        owned = [a for a in extra["installs"] if a[:4] == ["-o", "vagrant", "-g", "vagrant"]]
        return [] if len(owned) == 2 else ["the join files do not get the owner vagrant, so scp cannot read them"]
    check("owner of the join files of master-1", init, HARD, [], init_owner,
          extra_env={"CERT_KEY": CERT_KEY, "JOIN_LINE": "x"})

    def cert():
        return ('CLUSTER_NAME=narwhal API_SERVER=https://127.0.0.1:6443\n'
                'master_exec() { printf "certificate-authority-data: Y2E=\\nclient-certificate-data: Y3J0\\n'
                'client-key-data: a2V5\\n"; }\n' + block(src, SET_CONFIG, "# D-1142-CERT-TMP", "\n\n")
                + "\n" + block(src, SET_CONFIG, "    # Get kubeconfig from master node",
                                '    echo "Certificate-based authentication configured."'))

    def cert_ok(extra, requests):
        keys = extra["keys"]
        if len(keys) != 1:
            return ["the client key was not handed to kubectl"]
        out = [] if keys[0]["private"] and keys[0]["dir"] == 0o700 else ["the client key is not in a private directory"]
        return out + (["the client key was left behind"] if keys[0]["left"] else [])
    check("set-config client key", cert, HARD, [], cert_ok)

    stale = ("users:\n- name: someone-else\n  user:\n    token: NARWHAL_TOKEN_PLACEHOLDER\n"
             "- name: third\n  user:\n    token: NARWHAL_TOKEN_PLACEHOLDER_1_2\n")
    helper = lambda: variables_for_token + 'kubeconfig_set_token narwhal-token "' + sa_token + '"'

    def beside_stale(extra, requests):
        out = token_ok("narwhal-token")(extra, requests)
        if extra["kubeconfig"].count("token: NARWHAL_TOKEN_PLACEHOLDER") != 2:
            out.append("another user's placeholder was touched")
        return out
    check("placeholder of another user left over", lambda: f"printf '{stale}' >> kube/config\n" + helper(), HARD,
          [sa_token], beside_stale)

    def untouched(extra, requests):
        return [] if extra["kubeconfig"] == "apiVersion: v1\nkind: Config\n" else ["the kubeconfig was changed"]
    check("no python3", helper, HARD, [sa_token], untouched, rc=1, extra_env={"PY_BROKEN": "1"})

    def locked(extra, requests):
        return ["the token was written while another kubectl held the lock"] if sa_token in extra["kubeconfig"] \
            else [] if "config.lock" in extra["kube_files"] else ["the other process's lock was removed"]
    check("kubeconfig locked", lambda: "touch kube/config.lock\n" + helper(), HARD, [sa_token], locked, rc=1)


def kakao1142(src, check):
    """distribute-join-kakao.sh and provision-kakao.sh: who can read a staged join file, and what stays (#1142)."""
    def place():
        # The remote shell has no chmod here: the file must never have been readable by others.
        return ('umask 022; tmp=.; printf secret > ./join-source; '
                'ssh_node() { bash -c "umask 022; chmod() { :; }; $2"; }\n'
                + block(src, DISTRIBUTE, "place() {", 'for ip in "${MASTERS[@]:1}"; do')
                + 'place node join-source /tmp/join-command.sh\n')

    def private(extra, requests):
        return [] if extra["files"].get("join-command.sh") == 0o600 else ["the staged join file is readable by others"]
    check("kakao: staging a join file", place, HARD, [], private)
    check("kakao: staging over an old join file", place, HARD, [], private, files={"join-command.sh": "old\n"})

    def rerun():
        text = block(src, PROVISION, '  for ip in "${MASTERS[@]:1}"; do', "# containerd only, without")
        return ('MASTERS=(m1 m2) WORKERS=(w1)\nstage_done() { return 0; }\nnote() { :; }\n'
                'ssh_node() { bash -c "$2"; }\nstage_join() {\n' + text + "stage_join\n")

    def nothing_left(extra, requests):
        return [f"a join file stays on a node that already joined: {n}" for n in extra["files"]
                if n.endswith(".sh")]
    check("kakao: join rerun on joined nodes", rerun, HARD, [], nothing_left,
          files={"join-command.sh": "x\n", "join-control-plane.sh": "x\n"})


def argv1142(src, check):
    """The join blocks of 02-join-* and the token blocks of set-config* (#1142)."""
    secrets = [TOKEN_VALUE, CERT_KEY]

    def join(path, start, end, variables):
        return lambda: variables + 'source "./lib-kubeadm-join.sh"\n' + block(src, path, start, end)

    cp = join(JOIN_CP, 'echo "Executing control plane join..."', "# Same heap bound", "LOCAL_IP=192.168.56.11\n")
    worker = join(JOIN_W, "ensure_kubelet_kernel_defaults\n\n", "# Harden node file permissions after join",
                  "NODE_NAME=narwhal-worker-1\nensure_kubelet_kernel_defaults() { :; }\n")

    def joined(lines, absent=()):
        def expect(extra, requests):
            calls = extra["kubeadm"]
            if len(calls) != 1 or calls[0]["argv"] != ["join", "--config", calls[0]["path"]]:
                return ["kubeadm was not run as `join --config <file>`"]
            out = []
            if calls[0]["mode"] != 0o600:
                out.append("the join configuration is not mode 600")
            if calls[0]["left"]:
                out.append("the join configuration was left behind")
            got = [line.strip() for line in calls[0]["config"].splitlines()]
            out += [f"join configuration lacks {line.split(':')[0]}" for line in lines if line not in got]
            out += [f"join configuration has {word}" for word in absent if word in calls[0]["config"]]
            return out
        return expect

    common = ["apiVersion: kubeadm.k8s.io/v1beta4", "kind: JoinConfiguration",
              'apiServerEndpoint: "192.168.56.100:6443"', f'token: "{TOKEN_VALUE}"', f'- "{CA_HASHES[0]}"']
    cp_lines = common + [f'- "{CA_HASHES[1]}"', 'advertiseAddress: "192.168.56.11"', f'certificateKey: "{CERT_KEY}"',
                         'directory: "/etc/kubernetes/patches"', 'ignorePreflightErrors:', '- "all"']
    cp_files = {"join-control-plane.sh": CP_JOIN}
    w_files = {"join-command.sh": WORKER_JOIN}
    check("control-plane join", cp, HARD, secrets, joined(cp_lines, ["name:"]), files=cp_files)
    check("control-plane join with set -x", lambda: "set -x\n" + cp(), HARD, secrets, joined(cp_lines), files=cp_files)
    check("worker join", worker, HARD, secrets,
          joined(common + ['name: "narwhal-worker-1"'], ["controlPlane", "patches"]), files=w_files)
    check("kubeadm join fails", cp, HARD, secrets, joined(cp_lines), rc=7, extra_env={"KUBEADM_RC": "7"},
          files=cp_files)
    check("TERM during the join", cp, HARD, secrets, joined(cp_lines), rc=143, extra_env={"KUBEADM_SIGNAL": "15"},
          files=cp_files)

    def refused(extra, requests):
        return ["kubeadm ran on a join command that must be refused"] if extra["kubeadm"] else []
    for label, text in (("unknown flag", CP_JOIN.replace("--control-plane", f"--discovery-file {TOKEN_VALUE}")),
                        ("second command", CP_JOIN + f"echo {TOKEN_VALUE}\n"),
                        ("worker command on a control plane", WORKER_JOIN),
                        ("quote in the token", CP_JOIN.replace(TOKEN_VALUE, TOKEN_VALUE + '"'))):
        check(f"join command with a {label}", cp, HARD, secrets, refused, rc=1,
              files={"join-control-plane.sh": text})
    check("control-plane command on a worker", worker, HARD, secrets, refused, rc=1,
          files={"join-command.sh": CP_JOIN})

    sa_token = "eyJh.bGci-Oi_J9." + "s1gnature" * 4
    variables = ('CLUSTER_NAME=narwhal API_SERVER=https://127.0.0.1:6443 CA_FILE=./ca SA_NAME=admin-user '
                 'SA_NAMESPACE=kube-system\nsource "./lib-kubeconfig.sh"\n'
                 f'master_exec() {{ printf "%s\\r\\n" "{sa_token}"; }}\nssh_master() {{ master_exec; }}\n')

    def token_ok(user):
        def expect(extra, requests):
            out = []
            if f"- name: {user}\n  user:\n    token: {sa_token}\n" not in extra["kubeconfig"]:
                out.append("the token did not reach the kubeconfig entry")
            if extra["kubeconfig_mode"] != 0o640 or extra["kube_files"] != ["config"]:
                out.append("the kubeconfig mode changed or a temporary file was left")
            return out
        return expect
    check("set-config token",
          lambda: variables + block(src, SET_CONFIG, "    # Create service account and get token", "    # Set cluster")
          + block(src, SET_CONFIG, "    # Set credentials (token-based)", "    # Set context"),
          HARD, [sa_token], token_ok("narwhal-token"))
    check("set-config-kakao token",
          lambda: variables + block(src, SET_CONFIG_KAKAO, "    TOKEN=$(ssh_master",
                                    '    echo "Token-based authentication configured'),
          HARD, [sa_token], token_ok("narwhal-token"))
    review1142(src, check, variables, token_ok, sa_token)
    kakao1142(src, check)


OPENBAO_REASONS = ("unseal key unchanged", "0 bao calls", "OIDC client secret", "a secret reached an argv")


def openbao(src, check):
    """The OpenBao blocks of 08-4, 11-3 and 13-2: token and key delivered, exit codes as before (#1142)."""
    def storage(state, sealed="true"):
        return (f'OPENBAO_INITIALIZED={state} BAO_STATUS_JSON=\'{{"sealed": {sealed}}}\'\n'
                + block(src, STORAGE, 'if [ "${OPENBAO_INITIALIZED}" = "True" ]; then', "# KISA-SEC-01: idempotent"))

    def unsealed_with(key):
        def expect(extra, requests):
            calls = [c for c in extra["bao"] if c["argv"][:2] != ["operator", "init"]]
            if [c["argv"] for c in calls] != [["write", "-tls-skip-verify", "sys/unseal", "key=-"]]:
                return [f"unexpected unseal calls {[c['argv'] for c in calls]}"]
            return [] if calls[0]["stdin"] == key else ["bao did not receive the unseal key unchanged on stdin"]
        return expect

    def portal():
        return ('OPENBAO_POD=openbao-0 OPENBAO_ROOT_TOKEN="${HARD}" OPENBAO_K8S_AUTH_AUDIENCE=vault\n'
                'ENABLE_LEGACY_OPENBAO_TOKEN=true\n'
                + block(src, PORTAL, "  # KV v2 mount", "  # 머신 판독 가능")
                + 'echo "portal-token=${OPENBAO_PORTAL_TOKEN}"')

    def tokens(want, count):
        def expect(extra, requests):
            out = [] if len(extra["bao"]) == count else [f"{len(extra['bao'])} bao calls, expected {count}"]
            if any(c["token"] != want or c["addr"] != "https://127.0.0.1:8200" for c in extra["bao"]):
                out.append("bao did not receive the token and address")
            return out
        return expect

    def oidc():
        return ('OPENBAO_POD=openbao-0 OPENBAO_ROOT_TOKEN="${HARD}" OPENBAO_SECRET="${HARD}-client"\n'
                'DOMAIN=d.test ISSUER_URL=https://kc.test/realms/n\n'
                + block(src, CLIENTS, "    OPENBAO_OIDC_OK=false", '    echo "OpenBao OIDC configured"'))

    def oidc_ok(secret):
        def expect(extra, requests):
            out = tokens(secret, len(extra["bao"]))(extra, requests)
            got = [c["stdin"] for c in extra["bao"] if c["argv"][:2] == ["write", "auth/oidc/config"]]
            if got != [secret + "-client"]:
                out.append("bao did not receive the OIDC client secret unchanged on stdin")
            return out
        return expect

    one_line = {k: v for k, v in VALUES.items() if k != "newline"}
    for name, value in one_line.items():
        check(f"unseal an initialized OpenBao ({name})", lambda: storage("True"), value, [value], unsealed_with(value))
        check(f"init and unseal (08-4) ({name})", lambda: storage("False"), value, [value], unsealed_with(value))
    # One hard value is enough for the token: every call goes through the same bao_exec.
    check("OpenBao roles (13-2)", portal, HARD, [HARD], tokens(HARD, 15))
    check("OpenBao OIDC (11-3)", oidc, HARD, [HARD], oidc_ok(HARD))
    if Path("/bin/dash").exists():  # the pod's sh is busybox ash, which like dash reads a pipe byte by byte
        check("OpenBao OIDC (11-3) (dash)", oidc, HARD, [HARD], oidc_ok(HARD), extra_env={"POD_SH": "/bin/dash"})
    check("unseal refused", lambda: storage("True"), HARD, [HARD], unsealed_with(HARD),
          extra_env={"BAO_FAIL": "sys/unseal"})
    check("roles already enabled", portal, HARD, [HARD], tokens(HARD, 15), extra_env={"BAO_FAIL": "auth enable"})
    check("role not persisted", portal, HARD, [HARD], tokens(HARD, 6), rc=1,
          extra_env={"BAO_FAIL": "read auth/kubernetes/role/narwhal-portal"})
    check("OIDC config refused six times", oidc, HARD, [HARD], tokens(HARD, 18), rc=1,
          extra_env={"BAO_FAIL": "write auth/oidc/config"})


def check(src, handler=None, url=None, until=None):
    errs = static(src)
    if until and any(until in e for e in errs):
        return errs
    return errs + behaviour(src, handler, url, until)


UPLOAD_CRED = 'curl_config user "gitea-admin:${GITEA_ADMIN_PASS}" | '
UPLOAD_LOOP = ('for attempt in $(seq 1 "${CHART_UPLOAD_RETRIES}"); do\n      code=$(' + UPLOAD_CRED
               + "curl -sk -o /dev/null -w '%{http_code}' --max-time 120")


def mutations():
    """(label, file, old, new, the finding that must appear). old="" appends new to the file."""
    helm = "helm --set holds an expansion"
    cu = "curl -u/--user"
    return [
        ("admin password back on --set", GITEA, "  --set gitea.admin.email=admin@local \\\n",
         '  --set gitea.admin.email=admin@local \\\n  --set gitea.admin.password="${GITEA_ADMIN_PASS}" \\\n', helm),
        ("--set from a variable not called PASS", GITEA, "  --set gitea.admin.email=admin@local \\\n",
         '  --set gitea.admin.email=admin@local \\\n  --set gitea.config.mailer.VALUE="${SMTP_VALUE}" \\\n', helm),
        ("--set in a helm array", GITEA, "", '\nARGS=(\n  --set "gitea.config.database.PASSWD=${V}"\n)\n', helm),
        ("--set= form", GITEA, "", '\nhelm upgrade x y --set-string="a.b=${V}"\n', helm),
        ("curl -u on a continuation line", BOOT, "", '\ncurl -s \\\n  -u "admin:${V}" \\\n  http://x\n', cu),
        ("curl -su combined", HARBOR, "", '\ncurl -su "admin:${V}" http://x\n', cu),
        ("curl --user= in a command substitution", CLIENTS, "", '\nX="$(curl -s --user="a:${V}" http://x)"\n', cu),
        ("curl credential in an array", PORTAL, "", '\nAUTH=(-u "a:${V}")\ncurl -s "${AUTH[@]}" http://x\n', cu),
        ("curl credential in a flag string", PORTAL, "", '\nOPTS="-u a:${V}"\ncurl -s ${OPTS} http://x\n', cu),
        ("curl -u inside the pod", GITEA, 'curl -sf -K - -X POST "http://localhost:3000/api/v1/orgs" \\\n',
         'curl -sf -K - -X POST "http://localhost:3000/api/v1/orgs" \\\n      -u "gitea-admin:${GITEA_ADMIN_PASS}" \\\n', cu),
        ("Bearer header back", PORTAL, "", '\ncurl -s \\\n  -H "Authorization: Bearer ${V}" http://x\n', "auth header"),
        ("password body back", BOOT, "", '\ncurl -s -d "{\\"password\\":\\"${V}\\"}" http://x\n', "secret-looking field"),
        ("body from a variable", BOOT, "", '\ncurl -s --data-raw "${BODY}" http://x\n', "body is a variable"),
        ("password in the git URL", BOOT, 'git clone "http://localhost:3000/',
         'git clone "http://${U}:${V}@localhost:3000/', "URL carries a credential"),
        ("xtrace on", GITEA, "", "\nset -x\n", "xtrace"),
        ("helper keeps a quote bare", LIB, 'v=${v//\\"/\\\\\\"}', ":", "right Authorization header"),
        ("helper keeps a backslash bare", LIB, "v=${v//\\\\/\\\\\\\\}", ":", "right Authorization header"),
        ("helper keeps a newline bare", LIB, "v=${v//$'\\n'/\\\\n}", ":", "(newline)"),
        ("helm values not read", GITEA, "  -f - \\\n", "", "helm values (hard): unreadable result"),
        ("helm values interpolated raw", GITEA, "GITEA_DB_PASS_JSON=$(printf '%s' \"${GITEA_DB_PASS}\" | jq -Rs .)",
         'GITEA_DB_PASS_JSON="\\"${GITEA_DB_PASS}\\""', "helm values (hard)"),
        ("upload retry without its credential", GITEA, UPLOAD_LOOP,
         'exec < <(curl_config user "gitea-admin:${GITEA_ADMIN_PASS}")\n    ' + UPLOAD_LOOP.replace(UPLOAD_CRED, ""),
         "chart upload"),
        ("git header dropped", BOOT, 'GIT_CONFIG_VALUE_0="${GITEA_GIT_HEADER}" ', "", "git clone did not get"),
        ("push without the header", BOOT, "if ! gitea_git push", "if ! git push", "git push did not get"),
        ("header for every host", BOOT, '"http.http://localhost:3000/.extraHeader"', "http.extraHeader", "host-limited"),
        ("git -c header", BOOT, "", '\ngit -c http.extraHeader="Authorization: Basic ${B}" push\n', "git is given"),
        ("header from a variable", BOOT, "", '\ncurl -s -H "${HDR}" http://x\n', "header is a variable"),
        ("apikey header", PORTAL, "", '\ncurl -s -H "apikey: ${V}" http://x\n', "auth header"),
        ("oauth2 bearer", PORTAL, "", '\ncurl -s --oauth2-bearer "${V}" http://x\n', "--oauth2-bearer"),
        ("token in a URL query", PORTAL, "", '\ncurl -s "http://x/a?access_token=${V}"\n', "URL query"),
        ("--set in a string variable", GITEA, "", '\nS="--set a.b=${V}"\nhelm upgrade x y $S\n', helm),
        ("--set from backticks", GITEA, "", "\nhelm upgrade x y --set a.b=`cat f`\n", helm),
        ("body from a substitution", BOOT, "", '\ncurl -s -d "$(mk_body)" http://x\n', "body is a variable"),
        ("curl -u over ssh", HARBOR, "", '\nssh_node h "curl -s -u a:${V} http://x"\n', cu),
        ("curl behind a variable", HARBOR, "", '\n${CURL} -u "a:${V}" http://x\n', cu),
        ("client secret body lost", CLIENTS, '{ curl_config user "admin:${HARBOR_ADMIN_PASS}"; curl_config data-raw ',
         '{ curl_config user "admin:${HARBOR_ADMIN_PASS}"; : ', "OIDC configuration body"),
        ("Gitea client secret back on the node argv", LIB, "    --key gitea\n",
         '    --key gitea\n    --secret "${secret}"\n', "--secret holds an expansion"),
        ("unseal key back on argv", STORAGE, 'bao_unseal "${UNSEAL_KEY}" || true',
         'kubectl exec openbao-0 -n storage -- \\\n      bao operator unseal -tls-skip-verify "${UNSEAL_KEY}" || true',
         "argument of bao operator unseal"),
        ("root token back after env", PORTAL, "",
         '\nkubectl exec -n storage p -- \\\n  env BAO_TOKEN="${V}" bao status\n', "BAO_TOKEN=$... after env"),
        ("token after sudo", PORTAL, "", '\nsudo API_TOKEN="${V}" true\n', "API_TOKEN=$... after env"),
        ("secret name with a suffix after sudo", PORTAL, "", '\nsudo ADMIN_PASSWORD_B64="${V}" true\n',
         "ADMIN_PASSWORD_B64=$... after env"),
        ("git header through env", BOOT, "", '\nenv GIT_CONFIG_VALUE_0="Authorization: Basic ${B}" git push\n',
         "GIT_CONFIG_VALUE_0=$... after env"),
        ("git header from an array", BOOT, "", '\nA=(-c "http.extraHeader=Authorization: ${B}")\ngit "${A[@]}" push\n',
         "git is given"),
        ("client secret back in bao write", CLIENTS, "oidc_client_secret=- ", "oidc_client_secret='${OPENBAO_SECRET}' ",
         "bao write oidc_client_secret="),
        ("sshpass -p with a variable", "scripts/verify/etcd-encryption-check.sh", "",
         '\nsshpass -p "${P}" ssh h true\n', "sshpass -p"),
        ("kubeconfig token on argv", "scripts/cluster/13-3-export-narwhal-portal-cluster-credentials.sh",
         "--token=NARWHAL_TOKEN_PLACEHOLDER", '--token="${token}"', "--token holds an expansion"),
        ("redis password back on -a", "scripts/cluster/13-argocd.sh", 'REDISCLI_AUTH=\\"$REDIS_PASSWORD\\" $CLI',
         '$CLI -a \\"$REDIS_PASSWORD\\"', "redis-cli -a"),
        ("join script inlined elsewhere", BOOT, "", '\nsudo bash -c "$(cat /tmp/x.sh)"\n', "put on argv by sh -c"),
        ("stale ARGV_ALLOW", LIB, '--secret "$POD_OIDC_SECRET"', "--secret=x", "stale ARGV_ALLOW"),
        ("unseal pod key back", UNSEAL_POD, "printf '%s' \"${KEY}\" | bao write sys/unseal key=-",
         'bao operator unseal "${KEY}"', "secret on argv in a manifest"),
        ("manifest: bao write key", UNSEAL_POD, "", '\nbao write sys/unseal key="$K"\n', "secret on argv in a manifest"),
        ("manifest: unseal key on a continuation line", UNSEAL_POD, "", '\nbao operator unseal \\\n    "$K"\n',
         "secret on argv in a manifest"),
        ("manifest: token after env", UNSEAL_POD, "", "\nenv BAO_TOKEN=$T bao status\n", "secret on argv in a manifest"),
        ("manifest: redis-cli -a", UNSEAL_POD, "", '\nredis-cli -a "$P" ping\n', "secret on argv in a manifest"),
        ("token expanded into sh -c", PORTAL, "", '\nkubectl exec p -- sh -c "export BAO_TOKEN=${T}; bao status"\n',
         "expanded into a sh -c"),
        ("valkey --pass", PORTAL, "", '\nvalkey-cli --pass "$P" ping\n', "redis-cli -a"),
        ("bao login with a token", PORTAL, "", '\nbao login "$T"\n', "bao login or token lookup"),
        ("bao kv put", PORTAL, "", '\nbao kv put secret/a password="$P"\n', "bao write password="),
        ("certificate key on argv", PORTAL, "", '\nkubeadm join --certificate-key "$K"\n', "--certificate-key holds"),
        ("token appended to the pod command", LIB, """sh "$@"\n}\n\n# curl_config""",
         """sh "$@" "${token}"\n}\n\n# curl_config""", "a secret reached an argv"),
        ("unseal key with a newline", LIB, """printf '%s' "$1" | kubectl""", """echo "$1" | kubectl""",
         "unseal key unchanged"),
        ("unseal without -i", LIB, "kubectl exec -i openbao-0", "kubectl exec openbao-0", "unseal key unchanged"),
        ("token stdin without -i", LIB, 'kubectl exec -i -n storage "${pod}"', 'kubectl exec -n storage "${pod}"',
         "0 bao calls"),
        ("second secret not forwarded", LIB, '"${token}" "${rest}"', '"${token}" ""', "OIDC client secret"),
        ("pod shell swallows the rest", LIB, "IFS= read -r BAO_TOKEN && export",
         "IFS= read -r BAO_TOKEN && cat >/dev/null && export", "OIDC client secret"),
        ("doc: key header back on kubectl exec", APISIX_DOC, "exec -i apisix-admin-debug -- \\\n    curl -s -K - ",
         'exec apisix-admin-debug -- \\\n    curl -s -H "X-API-KEY: ${ADMIN_KEY}" ', "auth header"),
        ("doc: key header on an admin_curl helper", RECOVERY_DOC, "", '\n```bash\nadmin_curl p -H "X-API-KEY: ${K}" u\n```\n',
         "auth header"),
        ("doc: key header on kubectl run", RECOVERY_DOC, "",
         '\n```bash\nfor r in a b; do\n  kubectl -n n run p --rm -i --command -- \\\n    curl -H "X-API-KEY: ${K}" u/$r\ndone\n```\n',
         "auth header"),
        ("doc: password back on valkey-cli -a", VALKEY_DOC, "--user portal ping'",
         "--user portal ping'\nkubectl exec p -- valkey-cli -a \"$VALKEY_PASSWORD\" ping", "redis-cli -a"),
        ("doc: secret in kubectl run --env", APISIX_DOC, "", '\n  ```sh\n  kubectl run p --image=i --env="PGPASSWORD=$P"\n  ```\n',
         "--env PGPASSWORD"),
        ("doc: curl -u in an unlabelled block", APISIX_DOC, "", '\n```\nX=$(kubectl exec p -- curl -u "a:$P" u)\n```\n',
         "curl -u/--user"),
        ("doc: kubectl as k", APISIX_DOC, "", '\n```bash\nk -n n exec p -- curl -H "X-API-KEY: ${K}" u\n```\n', "auth header"),
        ("doc: kubectl as $K", APISIX_DOC, "", '\n```bash\n$K -n n exec p -- curl -u "a:$P" u\n```\n', "curl -u/--user"),
        ("doc: key header on kubectl debug", APISIX_DOC, "",
         '\n```bash\nkubectl debug p -it --image=i -- curl -H "X-API-KEY: ${K}" u\n```\n', "auth header"),
        ("doc: secret after a single-quoted sh -c", APISIX_DOC, "",
         '\n```bash\nkubectl exec p -- sh -c \'curl -H "X-API-KEY: $1" u\' sh "$ADMIN_KEY"\n```\n', "auth header"),
        ("doc: onboarding token back on kubectl", ONBOARDING_DOC, 'kubectl --kubeconfig="$CFG" get pods',
         'kubectl --token="${TOKEN}" get pods', "--token holds an expansion"),
        ("doc: architecture token back on kubectl", ARCH_DOC, 'kubectl --kubeconfig="$CFG" get nodes',
         "kubectl --token=$TOKEN get nodes", "--token holds an expansion"),
        ("doc: unseal key back on the command line", VALKEY_DOC, "vault operator unseal; ",
         "vault operator unseal <key1>; ", "argument of bao operator unseal"),
        ("doc: secret_id back on argv", VALKEY_DOC, "secret_id=-)", "secret_id=$SECRET_ID)", "bao write secret_id="),
        ("doc: vault token header back", VALKEY_DOC, "curl -sk -K - ",
         'curl -sk -H "X-Vault-Token: $OPENBAO_TOKEN" ', "X-Vault-Token header"),
        ("control-plane join file run by sh -c again", JOIN_CP, 'kubeadm_join_from_command /tmp/join-control-plane.sh ""',
         'sudo bash -c "$(cat /tmp/join-control-plane.sh) --apiserver-advertise-address=x"', "join command file is run"),
        ("worker join file run again", JOIN_W, 'kubeadm_join_from_command /tmp/join-command.sh "${NODE_NAME}"',
         'sudo bash /tmp/join-command.sh --node-name "${NODE_NAME}"', "join command file is run"),
        ("join file through eval", JOIN_W, "", '\neval "$(cat /tmp/join-command.sh)"\n', "join command file is run"),
        ("kubeadm token flag", JOIN_W, "", '\nsudo kubeadm join h:6443 --token "$T"\n', "--token holds an expansion"),
        ("kubeadm discovery token flag", JOIN_W, "", '\nsudo kubeadm join h:6443 --discovery-token "$T"\n',
         "--discovery-token holds"),
        ("join configuration world readable", JOIN_LIB, 'chmod 600 "${config}"', 'chmod 644 "${config}"',
         "not mode 600"),
        ("join configuration not removed", JOIN_LIB, """trap 'rm -f "${config}"' EXIT""", ":", "left behind"),
        ("join traced under set -x", JOIN_LIB, "  set +x\n", "", "a secret was printed"),
        ("join refusal prints the line", JOIN_LIB, '*) refuse "has a flag', '*) refuse "${text} has a flag',
         "a secret was printed"),
        ("token also on the kubeadm argv", JOIN_LIB, 'sudo kubeadm join --config "${config}"',
         'sudo kubeadm join --config "${config}" "${token}"', "a secret reached an argv"),
        ("set-config token back on argv", SET_CONFIG, 'kubeconfig_set_token "${CLUSTER_NAME}-token" "${TOKEN}"',
         'kubectl config set-credentials "${CLUSTER_NAME}-token" --token="${TOKEN}"', "--token holds an expansion"),
        ("set-config-kakao token back on argv", SET_CONFIG_KAKAO,
         'kubeconfig_set_token "${CLUSTER_NAME}-token" "${TOKEN}"',
         'kubectl config set-credentials "${CLUSTER_NAME}-token" --token="${TOKEN}"', "--token holds an expansion"),
        ("kubeconfig helper passes the token on argv", KUBECONFIG_LIB, "python3 - <<", 'python3 - "${token}" <<',
         "a secret reached an argv"),
        ("kubeconfig mode not kept", KUBECONFIG_LIB, "    os.chmod(temporary, stat.S_IMODE(os.stat(path).st_mode))\n",
         "", "mode changed"),
        ("worker join script loses its source", JOIN_W, 'source "${KUBEADM_JOIN_LIB}"', ":", "without its library"),
        ("control plane join script loses its source", JOIN_CP, 'source "${KUBEADM_JOIN_LIB}"', ":",
         "without its library"),
        ("set-config loses its source", SET_CONFIG, 'source "${REPO_ROOT}/scripts/common/lib-kubeconfig.sh"', ":",
         "without its library"),
        ("set-config-kakao loses its source", SET_CONFIG_KAKAO, "source scripts/common/lib-kubeconfig.sh", ":",
         "without its library"),
        ("join file run as a command", JOIN_W, "", "\nsudo /tmp/join-command.sh\n", "join command file is run"),
        ("join file piped to a shell", JOIN_W, "", "\ncat /tmp/join-command.sh | sudo bash\n", "something else with"),
        ("join file redirected into a shell", JOIN_W, "", "\nsudo bash < /tmp/join-command.sh\n",
         "join command file is run"),
        ("join file held in a variable", JOIN_CP, "", '\nF=/tmp/join-control-plane.sh\nsudo bash "$F"\n',
         "something else with"),
        ("join file read into a command", JOIN_W, "", "\nsudo $(cat /tmp/join-command.sh)\n", "something else with"),
        ("join file after bash options", JOIN_W, "", "\nsudo bash -o pipefail /tmp/join-command.sh\n",
         "join command file is run"),
        ("kubectl config set of a token", PORTAL, "", '\nkubectl config set users.x.token "$T"\n',
         "config set token"),
        ("doc: join file run", RECOVERY_DOC, "", "\n```bash\nsudo bash /tmp/join-command.sh\n```\n",
         "join command file is run"),
        ("doc: kubeadm token", RECOVERY_DOC, "", "\n```bash\nsudo kubeadm join h:6443 --token $T\n```\n",
         "--token holds an expansion"),
        ("doc: vault login with a token", VALKEY_DOC, "", "\n```bash\nvault login $T\n```\n",
         "bao login or token lookup"),
        ("doc: JWT back in curl -d", VALKEY_DOC, "curl -sk -X POST -d @-",
         'curl -sk -X POST -d "{\\"jwt\\":\\"$JWT\\"}"', "JWT is in a curl argument"),
        ("worker fetch keeps the source mode", JOIN_W, "(umask 077; timeout 60 sshpass", "(timeout 60 sshpass",
         "readable by others"),
        ("old join file not removed before the fetch", JOIN_CP, "rm -f /tmp/join-control-plane.sh\n  for", "for",
         "readable by others"),
        ("join file kept after the join", JOIN_W,
         'kubeadm_join_from_command /tmp/join-command.sh "${NODE_NAME}"\nsudo rm -f /tmp/join-command.sh',
         'kubeadm_join_from_command /tmp/join-command.sh "${NODE_NAME}"', "left after the join"),
        ("join file left on a joined node", JOIN_CP, "  sudo rm -f /tmp/join-control-plane.sh\n  harden", "  harden",
         "of an earlier run was left"),
        ("master-1 worker join file default mode", INIT,
         'sudo install -o vagrant -g vagrant -m 700 /dev/null "/home/vagrant/join-command.sh${JOIN_SUFFIX}"\n', "",
         "not mode 700"),
        ("master-1 control plane join file default mode", INIT,
         'sudo install -o vagrant -g vagrant -m 700 /dev/null "/home/vagrant/join-control-plane.sh${JOIN_SUFFIX}"\n',
         "", "not mode 700"),
        ("master-1 join file without owner", INIT,
         'sudo install -o vagrant -g vagrant -m 700 /dev/null "/home/vagrant/join-command.sh',
         'sudo install -m 700 /dev/null "/home/vagrant/join-command.sh', "owner vagrant"),
        ("join file chmod after writing", INIT, "", '\nchmod +x "/home/vagrant/join-command.sh"\n',
         "mode after it was written"),
        ("client key back in a fixed path", SET_CONFIG, '> "${CERT_TMP}/client.key"', "> /tmp/narwhal-client.key",
         "fixed path in /tmp"),
        ("client key directory left", SET_CONFIG, """trap 'rm -rf "${CERT_TMP}"' EXIT""", ":", "left behind"),
        ("placeholder is not unique", KUBECONFIG_LIB, 'placeholder="NARWHAL_TOKEN_PLACEHOLDER_$$_${RANDOM}${RANDOM}"',
         'placeholder="NARWHAL_TOKEN_PLACEHOLDER"', "placeholder of another user"),
        ("python3 not checked first", KUBECONFIG_LIB, "python3 -c ''", "true", "kubeconfig was changed"),
        ("kubeconfig lock not taken", KUBECONFIG_LIB, "os.O_EXCL | ", "", "held the lock"),
        ("join file run by dash", PORTAL, "", "\nsudo dash /tmp/join-command.sh\n", "join command file is run"),
        ("join file chmod with sudo", INIT, "", '\nsudo chmod 755 "/home/vagrant/join-command.sh"\n',
         "mode after it was written"),
        ("join file installed with another mode", INIT, "",
         '\nsudo install -m 755 x "/home/vagrant/join-control-plane.sh"\n', "another mode than 700"),
        ("doc: bao login token=", VALKEY_DOC, "", '\n```bash\nvault login -method=token token="$T"\n```\n',
         "bao login or token lookup"),
        ("kakao staging keeps an old mode", DISTRIBUTE, "rm -f '${dest}'; ", "", "readable by others"),
        ("kakao staging with the default umask", DISTRIBUTE, "umask 077; rm", "rm", "readable by others"),
        ("kakao join file left on a joined master", PROVISION, '"sudo rm -f /tmp/join-control-plane.sh"', '"true"',
         "stays on a node"),
        ("kakao join file left on a joined worker", PROVISION, '"sudo rm -f /tmp/join-command.sh"', '"true"',
         "stays on a node"),
        ("etcd rotation password back on sshpass -p", "scripts/ops/rotate-etcd-encryption-key.sh",
         """else SSHPASS="${NODE_SSH_PASSWORD:-vagrant}" sshpass -e ssh""",
         """else sshpass -p "${NODE_SSH_PASSWORD:-vagrant}" ssh""", "sshpass -p"),
    ]


# Lines that must not be findings (the two false positives noted on #1142, and names that only mention a secret).
CLEAN = ['sudo env TOKEN_FILE="$F" SECRET_NAME="$N" KUBE_TOKEN_TTL="$T" true',
         'sh -c "TOKEN_FILE=${F} BAO_TOKEN=\\$T true"',
         'curl -s "http://x/a?author=$A"', 'curl -s -H "Idempotency-Key: $ID" http://x',
         'bash "${D}/cluster/02-join-worker.sh"', 'sudo cat /tmp/join-command.sh',
         'bao operator unseal -address "$A" -tls-skip-verify > "$LOG"', 'bao operator unseal -tls-skip-verify < "$F"']


def load():
    paths = [p for p in sorted(Path("scripts").rglob("*.sh")) if not str(p).startswith("scripts/test/")]
    paths += sorted(Path("portal/scripts").glob("*.sh"))
    paths += sorted(Path("gitops").rglob("*.yaml"))
    paths += [p for d in ("docs", "portal/docs") for p in sorted(Path(d).rglob("*.md")) if "archive" not in p.parts]
    return {str(p): p.read_text(encoding="utf-8") for p in paths}


def main():
    src = load()

    def serve():
        handler = type("H", (Server,), {"log": [], "fail_uploads": [0], "token": ""})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, handler, f"http://127.0.0.1:{server.server_address[1]}"

    server, handler, url = serve()
    errs = check(src, handler, url)
    server.shutdown()
    errs += [f"false positive on {line}: {e}" for line in CLEAN
             for e in static({**src, BOOT: src[BOOT] + "\n" + line + "\n"})[:1]]
    # In a runbook only audited commands are judged: a host curl stays readable there.
    for line in ('curl -H "X-API-KEY: ${K}" u', """kubectl exec p -- sh -c 'curl -H "X-API-KEY: $KEY" u'""",
                 """kubectl exec p -- sh -c 'curl -H "X-API-KEY: $KEY" u' > "$OUT" 2> $E""",
                 "bao operator unseal -tls-skip-verify > /dev/null", "vault operator unseal -tls-skip-verify < key",
                 "bao operator unseal -address https://127.0.0.1:8200", "vault login -method=oidc",
                 "vault login -method=userpass username=$U"):
        errs += [f"false positive in a doc: {e}" for e in
                 static({**src, APISIX_DOC: src[APISIX_DOC] + f"\n```bash\n{line}\n```\n"})[:1]]
    for e in errs:
        print(f"FAIL: {e}")
    if errs:
        return 1
    if "--mutation-verify" in sys.argv:
        def survives(mutation):
            label, path, old, new, expect = mutation
            if old and src[path].count(old) < 1:
                return f"FAIL: mutation '{label}' no longer applies"
            count = -1 if label.startswith("stale") else 1  # a stale entry needs every occurrence gone
            broken = {**src, path: src[path].replace(old, new, count) if old else src[path] + new}
            server, handler, url = serve()
            try:
                found = check(broken, handler, url, until=expect)
            finally:
                server.shutdown()
            if any(expect in e for e in found):
                return None
            return f"FAIL: mutation '{label}' was not caught for its reason ({expect}): {found[:3]}"

        with ThreadPoolExecutor(max_workers=3) as pool:
            survived = [line for line in pool.map(survives, mutations()) if line]
        if survived:
            print("\n".join(survived))
            return 1
        print(f"mutations caught: {len(mutations())}")
    print("OK: no password, token or key on a command line (#1137, #1142)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
