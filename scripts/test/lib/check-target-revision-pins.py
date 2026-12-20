#!/usr/bin/env python3
"""R499: no floating Argo CD targetRevision and no floating install-time chart/manifest source.

Why: image tags (R461), VERSIONS.md rows (R497) and accept-reason texts (R498) are gated, but nothing stopped an
Argo CD Application from moving to `targetRevision: "*"`, `>=1.0`, `latest`, a branch name or a missing
targetRevision (Argo CD then tracks HEAD), nor an install script from running `helm pull repo/chart` without
`--version` or applying a `/latest/` manifest URL. A floating chart revision changes what the cluster runs without
any commit in this repo, and the airgap bundle, R497 and the portal catalogue all assume an exact version.

D-TR-SCOPE: scanned = every `targetRevision` in gitops/ (*.yaml, *.yml, *.tpl) and scripts/ (*.sh, *.py, *.yaml,
  *.yml) except scripts/test/ and scripts/ci/tests/ (fixtures that deliberately hold bad values). docs/ examples are
  not scanned. Cost: a new directory shipping Application manifests needs a SCAN_ROOTS row (the zero/count floor
  below fails first). Escape: none.
D-TR-KIND: a source is a Helm chart source when a sibling key is `chart`, a git source when it has `path` or `ref`.
  A source with neither cannot be classified and fails. Helm chart sources must be an exact version
  (`1.2.3`, `v1.2.3`, `1.2.3-rc.1`, `1.2.3+build`); git sources must be a 40-hex SHA or an exact-version tag,
  or sit in GIT_ALLOW. `*`, empty, `HEAD`, `latest`, ranges (`>= ^ ~ x`) and branch names never pass as charts.
D-TR-NOREV: an Application document with a repoURL that has no targetRevision key fails: Argo CD defaults it to
  HEAD, i.e. floating by omission.
D-TR-GITEA-HEAD: the in-cluster Gitea `narwhal-gitops` repo is the push-model source of truth (gitops-push.md):
  every apply is a push to `main` that Argo CD must follow, so its git sources track HEAD on purpose. GIT_ALLOW
  pins value AND repoURL shape AND an exact count per file glob, so an external repo on HEAD, a branch name, or one
  more floating source all fail. Cost: adding a source under an allowed glob needs a one-number bump.
D-TR-EXACT: SOURCE_COUNTS is the EXACT number of chart and git sources found when the check was written (not a
  floor), like R498: a refactor that stops the extractor matching drops the count and fails. Cost: adding or
  removing an Application needs a one-number bump here (the message says so).
D-TR-SCRIPTS: `helm pull|install|upgrade|template|show` against a remote chart (oci://, http(s)://, `--repo`, or
  `<alias>/<chart>` in a file that runs `helm repo add`) needs `--version <exact>` (a `$var` is accepted: it cannot
  be resolved statically; `--devel` and ranges fail). Local paths, tarballs and `"$(chart <name>)"` bundle lookups
  are not remote. `kubectl apply|create|replace -f https://...` and manual-chart-sources.tsv URLs may not contain a
  `/latest/`, `/main/`, `/master/`, `/HEAD/` or `refs/heads/` segment unless listed in SCRIPT_ALLOW with a reason.
  Out of scope here (other gates or findings): unpinned apt/apk/pip/npx installs, `:latest` images in scripts,
  `ubuntu-latest` runners.

Known limit: Helm-templated revisions (`{{ ... }}`) cannot be resolved; they fail unless allowlisted (none exist).
"""

import argparse
import fnmatch
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

SCAN_ROOTS = (("gitops", (".yaml", ".yml", ".tpl")), ("scripts", (".sh", ".py", ".yaml", ".yml")))
SKIP_PREFIXES = ("scripts/test/", "scripts/ci/tests/")
MANUAL_TSV = "scripts/airgap/lib/manual-chart-sources.tsv"

# D-TR-EXACT: exact numbers found when the check was written.
SOURCE_COUNTS = {"chart": 23, "git": 44}
APPLICATION_DOCS_MIN = 1  # sanity floor; the exact tie is SOURCE_COUNTS

EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
SHA40 = re.compile(r"^[0-9a-f]{40}$")

# D-TR-GITEA-HEAD: (file glob, value, repoURL regex, exact count, reason)
GITEA_REPO = r"^(\{\{ ?\.Values\.repoURL ?\}\}|http://gitea-http\.devtools\.svc\.cluster\.local:3000/.+\.git|http://gitea-http\.devtools\.svc\.cluster\.local:3000/[^/]+/\$\{REPO_NAME\}\.git|http://gitea-http\.devtools\.svc\.cluster\.local:3000/\$\{GITEA_ADMIN_USER\}/\$\{REPO_NAME\}\.git|<GITEA_REPO_URL>|<[A-Z_]+>.*)$"
GIT_ALLOW = (
    ("gitops/charts/narwhal-apps/templates/*.yaml", "HEAD", GITEA_REPO, 40,
     "narwhal-apps path sources read the in-cluster Gitea narwhal-gitops repo that push-to-gitea updates (D-TR-GITEA-HEAD)"),
    ("gitops/apps/app-of-apps.yaml", "HEAD", GITEA_REPO, 1,
     "app-of-apps root Application follows Gitea main (D-TR-GITEA-HEAD)"),
    ("gitops/templates/git-app-template.yaml", "HEAD", GITEA_REPO, 1,
     "developer template for Gitea-hosted app repos (D-TR-GITEA-HEAD)"),
    ("scripts/cluster/14-gitops-bootstrap.sh", "HEAD", GITEA_REPO, 1,
     "bootstrap writes the app-of-apps Application for the Gitea repo (D-TR-GITEA-HEAD)"),
    ("scripts/ops/render-cis-benchmark.py", "HEAD", GITEA_REPO, 1,
     "generator of the cis-benchmark Application, a narwhal-apps path source (D-TR-GITEA-HEAD)"),
)
# Non-version placeholders that live only in copy-me templates (an exact count, one reason).
PLACEHOLDER_ALLOW = (
    ("gitops/templates/app-template.yaml", '<CHART_VERSION>', 1,
     "copy-me template: the developer replaces the placeholder with the chart version (D-TR-TEMPLATE)"),
)
# D-TR-SCRIPTS: (file, substring that identifies the finding line, exact count, reason)
SCRIPT_ALLOW = (
    (MANUAL_TSV, "kubernetes-csi/csi-driver-nfs/master/charts", 1,
     "upstream publishes the csi-driver-nfs chart repo index on its master branch; the chart version is the pinned third column (4.13.6) and 03-save-helm-charts pulls it with --version, then the bundle tarball is frozen (D-TR-CSI-INDEX)"),
)

TARGET_YAML = re.compile(r"^(?P<lead>\s*)(?P<dash>-\s+)?targetRevision:\s*(?P<val>.*?)\s*$")
TARGET_PY = re.compile(r"""['"]targetRevision['"]\s*:\s*['"]([^'"]*)['"]""")
KEY = re.compile(r"^(?P<lead>\s*)(?P<dash>-\s+)?(?P<key>[A-Za-z_][\w.-]*):\s*(?P<val>.*?)\s*$")
BAD_URL_SEG = re.compile(r"/(?:latest|main|master|HEAD)(?:/|$)|refs/heads/|releases/latest")


def clean(value):
    value = value.strip()
    if value and value[0] in "\"'":
        end = value.find(value[0], 1)
        return value[1:end] if end > 0 else value[1:]
    return re.sub(r"\s+#.*$", "", value).strip()


def siblings(lines, i, indent, is_dash):
    """Keys of the YAML mapping holding line i, found by walking sibling lines at the same key indent."""
    found = {}

    def walk(rng, up):
        for j in rng:
            raw = lines[j]
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            m = KEY.match(raw)
            if not m:
                continue
            kind = len(m.group("lead")) + (len(m.group("dash")) if m.group("dash") else 0)
            if kind < indent:
                return
            if kind == indent:
                if m.group("dash"):
                    if up:
                        found.setdefault(m.group("key"), m.group("val"))
                    return
                found.setdefault(m.group("key"), m.group("val"))

    if not is_dash:
        walk(range(i - 1, -1, -1), True)
    walk(range(i + 1, len(lines)), False)
    return found


def extract_sources(path, text):
    """[(line, value, kind, repoURL)] kind in chart|git|unknown."""
    lines = text.splitlines()
    out = []
    for i, raw in enumerate(lines):
        if raw.lstrip().startswith("#"):
            continue
        m = TARGET_YAML.match(raw)
        if m:
            indent = len(m.group("lead")) + (len(m.group("dash")) if m.group("dash") else 0)
            keys = siblings(lines, i, indent, bool(m.group("dash")))
            kind = "chart" if "chart" in keys else "git" if ("path" in keys or "ref" in keys) else "unknown"
            out.append((i + 1, clean(m.group("val")), kind, clean(keys.get("repoURL", ""))))
            continue
        m = TARGET_PY.search(raw)
        if m:
            window = "\n".join(lines[max(0, i - 1): i + 3])
            kind = "chart" if re.search(r"['\"]chart['\"]\s*:", window) else "git" if re.search(r"['\"](path|ref)['\"]\s*:", window) else "unknown"
            repo = re.search(r"""['"]repoURL['"]\s*:\s*['"]([^'"]*)['"]""", window)
            out.append((i + 1, m.group(1), kind, repo.group(1) if repo else ""))
    return out


def application_docs_without_revision(path, text):
    """Sources (a repoURL next to chart/path/ref) of an Application that carry no targetRevision (D-TR-NOREV)."""
    problems = []
    for n, doc in enumerate(re.split(r"(?m)^---\s*$", text)):
        if not re.search(r"(?m)^kind:\s*Application(?:Set)?\s*$", doc):
            continue
        lines = doc.splitlines()
        for i, raw in enumerate(lines):
            m = KEY.match(raw)
            if raw.lstrip().startswith("#") or not m or m.group("key") != "repoURL":
                continue
            indent = len(m.group("lead")) + (len(m.group("dash")) if m.group("dash") else 0)
            keys = siblings(lines, i, indent, bool(m.group("dash")))
            if m.group("dash"):
                keys.setdefault("repoURL", m.group("val"))
            if {"chart", "path", "ref"} & set(keys) and "targetRevision" not in keys:
                problems.append(f"{path}: an Application source (document #{n + 1}, repoURL {clean(m.group('val'))!r}) has no targetRevision; Argo CD defaults a missing targetRevision to HEAD")
    return problems


def load_files(root):
    files = {}
    for sub, suffixes in SCAN_ROOTS:
        for p in sorted((root / sub).rglob("*")):
            rel = p.relative_to(root).as_posix()
            if p.is_file() and p.suffix in suffixes and not rel.startswith(SKIP_PREFIXES) and "node_modules" not in rel:
                files[rel] = p.read_text(errors="replace")
    files[MANUAL_TSV] = (root / MANUAL_TSV).read_text()
    return files


def check_revisions(files, errors):
    counts = {"chart": 0, "git": 0}
    git_hits = {}  # allow index -> count
    placeholder_hits = {}
    apps = 0
    for path, text in sorted(files.items()):
        if path == MANUAL_TSV or path.endswith(".sh") and "targetRevision" not in text:
            continue
        if path.endswith((".yaml", ".yml", ".tpl")):
            errors += application_docs_without_revision(path, text)
            apps += len(re.findall(r"(?m)^kind:\s*Application(?:Set)?\s*$", text))
        for line, value, kind, repo in extract_sources(path, text):
            where = f"{path}:{line}"
            if kind == "unknown":
                errors.append(f"{where}: targetRevision {value!r} sits in a source with neither `chart` nor `path`/`ref`; cannot classify it")
                continue
            counts[kind] += 1
            placeholder = next((i for i, (g, v, _n, _r) in enumerate(PLACEHOLDER_ALLOW) if fnmatch.fnmatch(path, g) and value == v), None)
            if placeholder is not None:
                placeholder_hits[placeholder] = placeholder_hits.get(placeholder, 0) + 1
                continue
            if "{{" in value:
                errors.append(f"{where}: targetRevision {value!r} is Helm-templated, cannot be proven exact")
                continue
            if kind == "chart":
                if not EXACT.match(value):
                    errors.append(f"{where}: Helm chart source targetRevision {value!r} is not an exact version (floating, range, branch or empty)")
                continue
            if SHA40.match(value) or EXACT.match(value):
                continue
            allow = next((i for i, (g, v, rr, _n, _r) in enumerate(GIT_ALLOW) if fnmatch.fnmatch(path, g) and value == v and re.match(rr, repo)), None)
            if allow is None:
                errors.append(f"{where}: git source targetRevision {value!r} (repoURL {repo!r}) is floating and not in GIT_ALLOW; pin a 40-hex SHA or an exact tag")
            else:
                git_hits[allow] = git_hits.get(allow, 0) + 1
    for i, (glob, value, _rr, n, reason) in enumerate(GIT_ALLOW):
        got = git_hits.get(i, 0)
        if got != n:
            errors.append(f"GIT_ALLOW {glob} {value}: stale or changed, matched {got} source(s), expected exactly {n} ({reason}); fix the allowlist row or the source")
    for i, (glob, value, n, reason) in enumerate(PLACEHOLDER_ALLOW):
        got = placeholder_hits.get(i, 0)
        if got != n:
            errors.append(f"PLACEHOLDER_ALLOW {glob} {value}: matched {got}, expected exactly {n} ({reason})")
    if apps < APPLICATION_DOCS_MIN or not (counts["chart"] + counts["git"]):
        errors.append("zero Argo CD Applications/sources found: the scan roots or extractor no longer match anything (fail closed)")
    for kind, want in SOURCE_COUNTS.items():
        if counts[kind] != want:
            errors.append(f"found {counts[kind]} {kind} sources, expected exactly {want}; an Application was added/removed or stopped matching: fix it, or bump SOURCE_COUNTS[{kind!r}] in scripts/test/lib/check-target-revision-pins.py")
    return counts, apps


CMD = re.compile(r"""(?<![\w./$-])helm\s+(?:(?:--?[\w-]+(?:=\S+)?|\S+=\S+)\s+)*?(?P<sub>upgrade|install|pull|fetch|template|show\s+\w+)\b(?P<rest>.*)""")


def logical_lines(text):
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        if not buf:
            start = n
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        yield start, buf + raw
        buf = ""
    if buf:
        yield start, buf


def check_scripts(files, errors):
    finds = []  # (file, line-text, message)
    for path, text in sorted(files.items()):
        if path.endswith(".sh"):
            has_repo_add = bool(re.search(r"(?m)^[^#\n]*\bhelm\s+repo\s+add\b", text))
            for n, line in logical_lines(text):
                m = CMD.search(line)
                if m and "plugin" not in line[: m.start()]:
                    rest = re.sub(r"\s+#.*$", "", m.group("rest"))
                    try:
                        toks = re.findall(r"""(?:[^\s"']|"[^"]*"|'[^']*')+""", rest)
                    except re.error:
                        toks = rest.split()
                    pos, version, remote, i = [], None, False, 0
                    while i < len(toks):
                        t = toks[i]
                        if t in ("--version",):
                            version = toks[i + 1] if i + 1 < len(toks) else ""
                            i += 2
                            continue
                        if t.startswith("--version="):
                            version = t.split("=", 1)[1]
                        elif t == "--devel":
                            finds.append((path, line.strip(), f"{path}:{n}: helm --devel pulls pre-release charts and floats"))
                        elif t == "--repo" or t.startswith("--repo="):
                            remote = True
                            i += 2 if t == "--repo" else 1
                            continue
                        elif t in ("-n", "--namespace", "-f", "--values", "--set", "--set-string", "--set-file", "--timeout", "--destination", "-d", "--kube-context", "--kubeconfig", "--create-namespace", "-o"):
                            i += 2 if not t.startswith("--create") else 1
                            continue
                        elif not t.startswith("-"):
                            pos.append(t.strip("\"'"))
                        i += 1
                    sub = m.group("sub")
                    ref_index = 0 if sub.startswith(("pull", "fetch", "show")) else 1
                    ref = pos[ref_index] if len(pos) > ref_index else ""
                    if ref.startswith(("oci://", "http://", "https://")):
                        remote = True
                    elif has_repo_add and re.match(r"^[\w${}.-]+/[\w${}.-]+$", ref) and not ref.startswith("."):
                        remote = True
                    if remote:
                        if version is None:
                            finds.append((path, line.strip(), f"{path}:{n}: remote `helm {sub}` of {ref or '<chart>'} has no --version (floats to the repo's newest)"))
                        else:
                            v = version.strip("\"'")
                            if not (v.startswith("$") or EXACT.match(v)):
                                finds.append((path, line.strip(), f"{path}:{n}: remote `helm {sub}` --version {v!r} is not an exact version"))
                k = re.search(r"\bkubectl\b[^|;&]*?\b(?:apply|create|replace)\b[^|;&]*?-f\s+(https?://\S+)", line)
                if k and BAD_URL_SEG.search(k.group(1)):
                    finds.append((path, line.strip(), f"{path}:{n}: kubectl applies a floating URL {k.group(1)}"))
    for n, line in enumerate(files[MANUAL_TSV].splitlines(), 1):
        cols = line.split("\t")
        if line.strip() and not line.startswith("#") and len(cols) >= 3 and BAD_URL_SEG.search(cols[1] + "/"):
            finds.append((MANUAL_TSV, line, f"{MANUAL_TSV}:{n}: chart source URL has a floating branch/latest segment: {cols[1]}"))
    used = {}
    for path, line, message in finds:
        idx = next((i for i, (f, sub, _n, _r) in enumerate(SCRIPT_ALLOW) if f == path and sub in line), None)
        if idx is None:
            errors.append(message)
        else:
            used[idx] = used.get(idx, 0) + 1
    for i, (f, sub, n, reason) in enumerate(SCRIPT_ALLOW):
        if used.get(i, 0) != n:
            errors.append(f"SCRIPT_ALLOW {f} [{sub}]: matched {used.get(i, 0)} finding(s), expected exactly {n} (stale allowlist row or a changed line; {reason})")
    return finds


def evaluate(files):
    errors = []
    counts, apps = check_revisions(files, errors)
    finds = check_scripts(files, errors)
    return errors, counts, apps, len(finds)


def mutation_verify(files):
    errors, *_ = evaluate(files)
    if errors:
        raise ValueError(f"real tree must be clean before mutation: {errors}")
    cases = []

    def case(label, edits, expect, drop=()):
        mutated = dict(files)
        for path, old, new in edits:
            have = mutated[path].count(old)
            if have == 0:
                raise ValueError(f"mutation anchor missing: {label}")
            mutated[path] = mutated[path].replace(old, new, 1)
        for path in drop:
            del mutated[path]
        cases.append((label, mutated, expect))

    TEMPO = "gitops/charts/narwhal-apps/templates/tempo.yaml"
    CERT = "gitops/charts/narwhal-apps/templates/cert-manager.yaml"
    DEVNS = "gitops/charts/narwhal-apps/templates/dev-namespace.yaml"
    SAVE = "scripts/airgap/03-save-helm-charts.sh"
    PUB = "scripts/gitops/publish-chart-to-gitea.sh"
    BOOT = "scripts/cluster/14-gitops-bootstrap.sh"
    tempo = "targetRevision: 3.2.2"
    for label, new, expect in (
        ("a) chart revision `*`", "targetRevision: '*'", "is not an exact version"),
        ("b) chart revision range >=", 'targetRevision: ">=1.0.0"', "is not an exact version"),
        ("c) chart revision HEAD", "targetRevision: HEAD", "is not an exact version"),
        ("d) chart revision latest", "targetRevision: latest", "is not an exact version"),
        ("e) chart revision branch name", "targetRevision: main", "is not an exact version"),
        ("f) chart revision caret range", "targetRevision: ^3.2.0", "is not an exact version"),
        ("f2) chart revision tilde / partial", "targetRevision: 3.2", "is not an exact version"),
        ("f3) chart revision wildcard 3.x", "targetRevision: 3.x", "is not an exact version"),
        ("g) chart revision empty", "targetRevision:", "is not an exact version"),
        ("g2) chart revision templated", "targetRevision: '{{ .Values.tempoVersion }}'", "Helm-templated"),
    ):
        case(label, [(TEMPO, tempo, new)], expect)
    case("h) chart source loses targetRevision", [(TEMPO, "    " + tempo + "\n", "")], "has no targetRevision")
    case("i) git source HEAD -> branch main (not allowlisted)", [(DEVNS, "targetRevision: HEAD", "targetRevision: main")], "is floating and not in GIT_ALLOW")
    case("i2) git source HEAD -> release branch", [(DEVNS, "targetRevision: HEAD", "targetRevision: release/1.x")], "is floating and not in GIT_ALLOW")
    case("j) git source on an external repo with HEAD", [(DEVNS, "repoURL: {{ .Values.repoURL }}", "repoURL: https://github.com/example/stuff.git")], "is floating and not in GIT_ALLOW")
    case("k) stale allowlist: the app-of-apps source is pinned to a SHA", [("gitops/apps/app-of-apps.yaml", "targetRevision: HEAD", "targetRevision: " + "a" * 40)], "GIT_ALLOW gitops/apps/app-of-apps.yaml HEAD: stale or changed")
    case("k2) stale allowlist: the glob row matches a changed number of sources", [(DEVNS, "targetRevision: HEAD", "targetRevision: " + "b" * 40)], "GIT_ALLOW gitops/charts/narwhal-apps/templates/*.yaml HEAD: stale or changed")
    case("l) count drop: one chart Application file disappears", [], "found 22 chart sources, expected exactly 23", drop=(CERT,))
    case("l2) count drop: the extractor stops matching one chart source", [(CERT, "targetRevision: v1.21.3", "targetRevision : v1.21.3")], "found 22 chart sources, expected exactly 23")
    case("m) git source without path or chart", [(DEVNS, "    path: resources\n", "")], "neither `chart` nor `path`")
    case("n) all scan inputs vanish (fail closed)", [], "zero Argo CD Applications", drop=tuple(p for p in files if p != MANUAL_TSV))
    case("o) bootstrap heredoc floats to a branch", [(BOOT, "targetRevision: HEAD", "targetRevision: master")], "is floating and not in GIT_ALLOW")
    case("p) helm pull loses --version", [(SAVE, ' --version "${version}"', "")], "has no --version")
    case("p2) helm pull --version is a wildcard", [(PUB, '--version "${CHART_VERSION}"', "--version '*'")], "is not an exact version")
    case("p3) helm pull --devel", [(PUB, '--version "${CHART_VERSION}"', '--version "${CHART_VERSION}" --devel')], "--devel")
    case("q) new repo-qualified helm install without --version", [(SAVE, 'echo "[chart] ${chart}-${version} from ${source}"\n', 'echo "[chart] ${chart}-${version} from ${source}"\n      helm upgrade --install x "${alias}/${chart}" -n y\n')], "has no --version")
    case("q2) oci helm install without --version", [(SAVE, 'echo "[chart] ${chart}-${version} from ${source}"\n', 'echo "[chart] ${chart}-${version} from ${source}"\n      helm install x oci://ghcr.io/o/chart \\\n        -n y\n')], "has no --version")
    case("r) kubectl applies a /latest/ manifest", [(SAVE, 'echo "[chart] ${chart}-${version} from ${source}"\n', 'echo "[chart] ${chart}-${version} from ${source}"\n      kubectl apply -f https://github.com/o/r/releases/latest/download/m.yaml\n')], "floating URL")
    case("r2) kubectl applies a main-branch manifest", [(SAVE, 'echo "[chart] ${chart}-${version} from ${source}"\n', 'echo "[chart] ${chart}-${version} from ${source}"\n      kubectl create -f https://raw.githubusercontent.com/o/r/main/m.yaml\n')], "floating URL")
    case("s) stale script allowlist: the csi-driver-nfs URL is pinned", [(MANUAL_TSV, "csi-driver-nfs/master/charts", "csi-driver-nfs/v4.13.6/charts")], "SCRIPT_ALLOW")
    case("s2) a second chart source URL floats on a branch", [(MANUAL_TSV, "https://charts.apiseven.com", "https://raw.githubusercontent.com/apiseven/helm-chart/master/charts")], "floating branch/latest segment")

    # positive controls: exact forms must keep passing
    for label, edits in (
        ("exact v-prefixed prerelease chart", [(TEMPO, tempo, "targetRevision: v3.2.2-rc.1+build.5")]),
        ("git source on a 40-hex SHA", [(DEVNS, "targetRevision: HEAD", "targetRevision: " + "c" * 40), ("gitops/apps/app-of-apps.yaml", "targetRevision: HEAD", "targetRevision: HEAD")]),
    ):
        mutated = dict(files)
        for path, old, new in edits:
            mutated[path] = mutated[path].replace(old, new, 1)
        found, *_ = evaluate(mutated)
        unexpected = [e for e in found if "GIT_ALLOW gitops/charts/narwhal-apps/templates/*.yaml" not in e]
        if unexpected:
            raise AssertionError(f"positive control rejected: {label}: {unexpected}")

    for label, mutated, expect in cases:
        found, *_ = evaluate(mutated)
        if not any(expect in e for e in found):
            raise AssertionError(f"mutation survived or wrong reason: {label} (expected {expect!r}, got {found})")
    print(f"PASS --mutation-verify rejected all {len(cases)} R499 mutations with the expected reason (2 positive controls kept passing)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args()
    try:
        files = load_files(Path(args.root))
        errors, counts, apps, findings = evaluate(files)
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        if errors:
            print(f"FAIL {len(errors)} floating-revision problem(s): pin an exact chart version / 40-hex SHA, or add a reasoned allowlist row (D-TR-*)", file=sys.stderr)
            return 1
        print(f"PASS every Argo CD targetRevision is pinned or reasoned-allowlisted ({counts['chart']} chart sources exact, {counts['git']} git sources, {apps} Application documents; {findings} allowlisted script finding(s))")
        if args.mutation_verify:
            mutation_verify(files)
    except (AssertionError, OSError, ValueError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
