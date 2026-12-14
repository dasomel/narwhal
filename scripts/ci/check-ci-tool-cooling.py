#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate CI tool dependency lockfile updates with a minimum release-age window (#164).

Compares .github/tools/markdownlint/package-lock.json (npm),
.github/requirements/research-evidence.txt (pip) and the manually pinned CI
binaries (*_VERSION/*_SHA256 env in .github/workflows, GitHub releases) against
a base git ref and rejects newly introduced package versions younger than DEFAULT_COOLING_DAYS (7),
matching portal/scripts/check-lockfile-cooling.mjs and docs/common/supply-chain-policy.md.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import urllib.parse
import urllib.request

DEFAULT_COOLING_DAYS = 7
NPM_LOCKFILE = ".github/tools/markdownlint/package-lock.json"
PIP_REQUIREMENTS = ".github/requirements/research-evidence.txt"

# D1: Delta-only cooling exceptions keyed by (ecosystem, package_name, version).
# Cost: bypasses cooling for that single version; escape: delete entry once matured.
COOLING_EXCEPTIONS: dict[tuple[str, str, str], str] = {
  ("github-release", "helm/helm", "v4.3.3"): (
    "owner decision 2026-12-13: no cooling window applies to OSS upgrades; "
    "v4.3.3 is a security release fixing 7 GHSAs"
  ),
  ("github-release", "mikefarah/yq", "v4.55.1"): (
    "owner decision 2026-12-13/15: no cooling window applies to OSS upgrades; "
    "v4.55.1 released 2026-12-13, matures 2026-12-20T04:23:40Z"
  ),
}

# D-BINARY-TABLE (#164): the only place a pinned CI binary is mapped to its upstream
# GitHub repo. Release tag == the *_VERSION value, which must fullmatch tag_re (no
# guessing a "v" prefix). Cost: a new pinned binary must be added here or the gate
# fails (unregistered *_SHA256 pin); escape: add the row in the same PR.
# D-BINARY-URL-BIND: the workflow download URL must start with url_prefix, which
# contains ${<version_var>} and the table's host/repo (default: the GitHub release
# download URL of "repo"), so the aged (repo, tag) is what is downloaded. A
# "no_digest" tool (helm: get.helm.sh, the GitHub release lists no tarball assets)
# is cooled only; every other tool's *_SHA256 must equal the GitHub asset digest
# (D-ASSET-DIGEST). Limit: helm's sha256 is not cross-checked against upstream.
CI_BINARIES: dict[str, dict[str, str]] = {
  "shellcheck": {"workflow": ".github/workflows/lint.yml", "version_var": "SHELLCHECK_VERSION", "sha_var": "SHELLCHECK_SHA256", "repo": "koalaman/shellcheck", "tag_re": r"v\d+\.\d+\.\d+"},
  "helm": {"workflow": ".github/workflows/lint.yml", "version_var": "HELM_VERSION", "sha_var": "HELM_SHA256", "repo": "helm/helm", "tag_re": r"v\d+\.\d+\.\d+", "url_prefix": "https://get.helm.sh/helm-${HELM_VERSION}-", "no_digest": "1"},
  "yq": {"workflow": ".github/workflows/lint.yml", "version_var": "YQ_VERSION", "sha_var": "YQ_SHA256", "repo": "mikefarah/yq", "tag_re": r"v\d+\.\d+\.\d+"},
  "kubeconform": {"workflow": ".github/workflows/lint.yml", "version_var": "KUBECONFORM_VERSION", "sha_var": "KUBECONFORM_SHA256", "repo": "yannh/kubeconform", "tag_re": r"v\d+\.\d+\.\d+"},
  "crane": {"workflow": ".github/workflows/image-digest-drift.yml", "version_var": "CRANE_VERSION", "sha_var": "CRANE_SHA256", "repo": "google/go-containerregistry", "tag_re": r"v\d+\.\d+\.\d+"},
}

# D-DOWNLOAD-ALLOWLIST (#987): every external fetch (curl, wget, Invoke-WebRequest, gh api,
# gh release download, or anything piped into a shell) in .github/workflows/** and
# .github/actions/** must be a registered CI_BINARIES download (-o <file verified by the
# following sha256sum -c>) or match exactly one entry here. An entry is (workflow, regex that
# must fullmatch the whole command segment, reason); an empty reason fails the scan even when
# the entry is unused. Cost: a new fetch needs a row with a reason in the same PR; the line
# numbers in the reasons are as of #987 and drift, so match by step name. Limit: only these
# command words are recognised (see _scan_downloads).
CI_FETCH_ALLOWLIST: list[tuple[str, str, str]] = [
  (
    ".github/workflows/portal-build-check.yml",
    r"curl -s -o /dev/null -w '%\{http_code\}' http://localhost:3000/api/health/(?:live|ready)(?: \|\| true)?\)",
    "Smoke test of the locally built container (portal-build-check.yml:178,181): http://localhost:3000 health probe, status code only, nothing is saved or executed.",
  ),
  (
    ".github/workflows/portal-docker-publish.yml",
    r"curl -s -o /dev/null -w '%\{http_code\}' http://localhost:3000/api/health/(?:live|ready)(?: \|\| true)?\)",
    "Smoke test of the pushed image (portal-docker-publish.yml:209,212): http://localhost:3000 health probe, status code only, nothing is saved or executed.",
  ),
  (
    ".github/workflows/release.yml",
    r"gh api --paginate \"repos/\$\{GITHUB_REPOSITORY\}/releases\?per_page=100\" --jq '\.\[\]\.tag_name'\)\"",
    "Release tag list for the duplicate-release guard (release.yml:89): authenticated api.github.com metadata of this repository, read through --jq into a shell variable; no file or executable is fetched.",
  ),
]
WORKFLOW_DIR = ".github/workflows"
ACTIONS_DIR = ".github/actions"
ENV_LINE_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]*):\s*(.*?)\s*$")

PIP_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?==([^\s;\\]+)")
SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


def normalize_pip_name(name: str) -> str:
  return re.sub(r"[-_.]+", "-", name).lower()


def _validate_npm_resolved(entry_id: str, name: str, version: str, meta: dict) -> None:
  if "resolved" not in meta:
    return
  resolved = meta.get("resolved")
  basename = name.rsplit("/", 1)[-1]
  expected = f"https://registry.npmjs.org/{name}/-/{basename}-{version}.tgz"
  if not isinstance(resolved, str) or resolved != expected:
    raise ValueError(f"npm lockfile entry {entry_id!r} resolved {resolved!r} does not match {expected!r}")


def parse_npm_lockfile(content: str) -> set[tuple[str, str, str]]:
  packages: set[tuple[str, str, str]] = set()
  if not content.strip():
    return packages
  data = json.loads(content)
  if not isinstance(data, dict):
    raise ValueError("package-lock.json root must be a JSON object")
  pkg_map = data.get("packages")
  if isinstance(pkg_map, dict):
    for key, meta in pkg_map.items():
      if not key or not isinstance(meta, dict):
        continue
      if meta.get("link") is True:
        continue
      if "node_modules/" not in key:
        continue
      if "name" in meta:
        raw_name = meta["name"]
        if not isinstance(raw_name, str) or not raw_name:
          raise ValueError(f"npm lockfile entry {key!r} has non-string or empty name: {raw_name!r}")
        name = raw_name
      else:
        name = key.rsplit("node_modules/", 1)[1]
      version = meta.get("version")
      if not isinstance(version, str) or not version:
        raise ValueError(f"npm lockfile entry {key!r} has missing or invalid version: {version!r}")
      _validate_npm_resolved(key, name, version, meta)
      packages.add(("npm", name, version))
    return packages
  deps = data.get("dependencies")
  if isinstance(deps, dict):
    def walk(node: dict) -> None:
      for name, meta in node.items():
        if not isinstance(meta, dict):
          continue
        version = meta.get("version")
        if isinstance(version, str) and version:
          _validate_npm_resolved(name, name, version, meta)
          packages.add(("npm", name, version))
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
          walk(nested)
    walk(deps)
  return packages


def extract_pip_hashes(line: str) -> tuple[str, ...]:
  cleaned = re.sub(r"(?:^|\s)#.*$", "", line).strip()
  tokens = shlex.split(cleaned, comments=False)
  parsed: list[str] = []
  idx = 1
  while idx < len(tokens):
    tok = tokens[idx]
    if tok == "--hash":
      if idx + 1 >= len(tokens):
        raise ValueError(f"pip requirement --hash missing value: {line}")
      hash_spec = tokens[idx + 1]
      idx += 2
    elif tok.startswith("--hash="):
      hash_spec = tok[len("--hash="):]
      idx += 1
    elif tok.startswith("-"):
      raise ValueError(f"unsupported pip option {tok!r} in requirement: {line}")
    else:
      idx += 1
      continue

    if ":" not in hash_spec:
      raise ValueError(f"invalid pip hash specification {hash_spec!r}: {line}")
    algo, digest = hash_spec.split(":", 1)
    if algo.lower() != "sha256":
      raise ValueError(f"unsupported pip hash algorithm {algo!r} (only sha256 is allowed): {line}")
    digest_lower = digest.lower()
    if not SHA256_HEX_RE.fullmatch(digest_lower):
      raise ValueError(f"invalid sha256 digest in pip requirement: {line}")
    parsed.append(digest_lower)
  return tuple(sorted(set(parsed)))


def parse_pip_requirements(content: str) -> set[tuple[str, str, str, tuple[str, ...]]]:
  packages: set[tuple[str, str, str, tuple[str, ...]]] = set()
  if not content.strip():
    return packages
  joined_lines: list[str] = []
  buf = ""
  for raw in content.splitlines():
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
      if buf:
        joined_lines.append(buf.strip())
        buf = ""
      continue
    if stripped.endswith("\\"):
      buf += " " + stripped[:-1].strip()
      continue
    line = (buf + " " + stripped).strip() if buf else stripped
    buf = ""
    joined_lines.append(line)
  if buf:
    joined_lines.append(buf.strip())

  for line in joined_lines:
    if line.startswith("-"):
      raise ValueError(f"pip requirement options and includes are not allowed: {line}")
    if line.startswith("#"):
      continue
    m = PIP_PIN_RE.match(line)
    if not m:
      raise ValueError(f"unpinned or unparsable pip requirement line: {line}")
    hashes = extract_pip_hashes(line)
    if not hashes:
      raise ValueError(f"pip requirement has no sha256 hash: {line}")
    packages.add(("pip", normalize_pip_name(m.group(1)), m.group(2), hashes))
  return packages


def parse_iso_utc(raw: str) -> datetime:
  text = raw.strip()
  if text.endswith("Z"):
    text = text[:-1] + "+00:00"
  dt = datetime.fromisoformat(text)
  if dt.tzinfo is None:
    dt = dt.replace(tzinfo=timezone.utc)
  return dt.astimezone(timezone.utc)


def resolve_base_ref(repo_root: Path, cli_base: str | None) -> str | None:
  candidate = cli_base or ""
  if not candidate or set(candidate) == {"0"}:
    candidate = "HEAD~1"
  cp = subprocess.run(
    ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{candidate}^{{commit}}"],
    capture_output=True,
    text=True,
    check=False,
  )
  if cp.returncode == 0:
    return cp.stdout.strip()
  if cli_base:
    raise ValueError(f"base ref not found: {cli_base}")
  return None


def read_git_blob(repo_root: Path, ref: str, relpath: str) -> str:
  cp = subprocess.run(
    ["git", "-C", str(repo_root), "show", f"{ref}:{relpath}"],
    capture_output=True,
    text=True,
    check=False,
  )
  if cp.returncode != 0:
    return ""
  return cp.stdout


def _env_values(text: str, key: str) -> list[str]:
  values: list[str] = []
  for line in text.splitlines():
    m = ENV_LINE_RE.match(line)
    if m and m.group(1) == key:
      values.append(re.sub(r"\s+#.*$", "", m.group(2)).strip().strip("\"'"))
  return values


HEX64_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
SHA_CHECK_RE = re.compile(r"(?:sha256sum|shasum\s+-a\s+256)\s+(?:-c\b|--check\b)")
SHA_REF_RE = re.compile(r"\$\{?([A-Z][A-Z0-9_]*_SHA256)\}?")
CURL_OUT_RE = re.compile(r"\bcurl\b[^\n]*?\s-o\s+(\S+)\s*(?:\\\s*)?[\"']?(https?://[^\s\"'\\]+)")


def _verified_target(tool: str, spec: dict[str, str], text: str) -> tuple[str, str]:
  """(verified file, download URL) of a registered tool (D-BINARY-URL-BIND).

  The URL is found through the file the *_SHA256 check verifies, so a second,
  unverified download cannot stand in for the pinned one.
  """
  sha_ref = re.escape("${" + spec["sha_var"] + "}")
  files = re.findall(sha_ref + r"\s+([^\s\"'|]+)[\"']?\s*\|\s*sha256sum\s+-c\b", text)
  if len(files) != 1:
    raise ValueError(f"{tool}: expected exactly one 'echo \"${{{spec['sha_var']}}}  <file>\" | sha256sum -c' in {spec['workflow']}, found {len(files)}")
  urls = [u for f, u in CURL_OUT_RE.findall(text) if f == files[0]]
  if len(urls) != 1:
    raise ValueError(f"{tool}: expected exactly one curl -o {files[0]} download URL in {spec['workflow']}, found {len(urls)}")
  return (files[0], urls[0])


def _binary_download(tool: str, spec: dict[str, str], text: str, version: str) -> str:
  """Release asset name of the tool's download URL, bound to the table (D-BINARY-URL-BIND)."""
  url = _verified_target(tool, spec, text)[1]
  prefix = spec.get("url_prefix") or f"https://github.com/{spec['repo']}/releases/download/${{{spec['version_var']}}}/"
  if not url.startswith(prefix):
    raise ValueError(f"{tool}: download URL {url!r} must start with {prefix!r} (literal version or other repo/host is not cooled)")
  asset = url[len(prefix):].replace("${" + spec["version_var"] + "}", version)
  if not asset or re.search(r"[$/?#{}]", asset):
    raise ValueError(f"{tool}: download URL asset {asset!r} must be a plain file name using only ${{{spec['version_var']}}}")
  return "" if spec.get("no_digest") else asset


STEP_START_RE = re.compile(r"^\s*-\s+[A-Za-z_-]+\s*:")
YAML_META_RE = re.compile(r"^\s*(?:-\s+)?(?:name|uses|description|id|if)\s*:")
URL_RE = re.compile(r"https?://[^\s\"'\\]+")
FETCH_RE = re.compile(
  r"(?<![\w./:$-])(?:[\w./-]*/)?(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|gh\s+release\s+download|gh\s+api)(?:\.exe)?(?![\w.-])",
  re.IGNORECASE,
)
SHELL_PIPE_RE = re.compile(r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()|\bsource\s+<\(")
OUT_FLAG_RE = re.compile(r"(?<!\S)(?:-[A-Za-z]*o|--output)(?=\s|=)")
VERIFIED_FILE_RE = re.compile(r"\$\{?[A-Z][A-Z0-9_]*_SHA256\}?\s+([^\s\"'|]+)[\"']?\s*\|\s*sha256sum\s+-c\b")


def _steps(text: str) -> list[list[tuple[int, str]]]:
  """Logical (line number, command line) lists per workflow/action step.

  Comment-only lines are dropped and backslash continuations are joined, so a
  download split over two lines is one command (as the shell sees it).
  """
  steps: list[list[tuple[int, str]]] = [[]]
  pending: tuple[int, str] | None = None
  for no, raw in enumerate(text.splitlines(), 1):
    if pending is None and STEP_START_RE.match(raw):
      steps.append([])
    if raw.lstrip().startswith("#"):
      continue
    piece = raw.rstrip()
    cont = piece.endswith("\\")
    if cont:
      piece = piece[:-1].rstrip()
    if pending is not None:
      piece = pending[1] + " " + piece.strip()
      no = pending[0]
    if cont:
      pending = (no, piece)
      continue
    pending = None
    steps[-1].append((no, piece))
  if pending is not None:
    steps[-1].append(pending)
  return steps


def _fetch_segments(line: str) -> list[str]:
  """Command segments starting at each external-fetch command word of one logical line."""
  masked = URL_RE.sub(lambda m: "\0" * len(m.group(0)), line)
  starts = [m.start() for m in FETCH_RE.finditer(masked)]
  return [line[a:b] for a, b in zip(starts, starts[1:] + [len(line)])]


def _writes_to(line: str, f: str) -> bool:
  """True if the line overwrites file f (redirect, tee, cp/mv/install/ln destination, -o/-O, dd of=, sed -i)."""
  fq = re.escape(f)
  q = r"[\"']?"
  if re.search(r">{1,2}\s*" + q + fq + q + r"(?![\w./-])", line):
    return True
  if re.search(r"(?<![\w-])(?:tee|truncate|dd)\b[^;&|\n]*" + q + fq + q + r"(?![\w./-])", line):
    return True
  if re.search(r"(?<!\S)(?:-[A-Za-z]*[oO]|--output(?:-document)?|of)(?:\s+|=)" + q + fq + q + r"(?![\w./-])", line):
    return True
  if re.search(r"\bsed\s+(?:-\S*i\S*|--in-place)\b[^;&|\n]*" + q + fq + q + r"(?![\w./-])", line):
    return True
  for m in re.finditer(r"(?<![\w-])(?:cp|mv|install|ln|rsync)\b([^;&|\n)]*)", line):
    args = [a.strip("\"'") for a in m.group(1).split() if not a.startswith("-")]
    if args and args[-1] == f:
      return True
  return False


def _scan_downloads(path: str, text: str) -> None:
  """D-DOWNLOAD-ALLOWLIST (#987): every fetch is registered or allowlisted; verified files stay verified."""
  specs = {tool: spec for tool, spec in CI_BINARIES.items() if spec["workflow"] == path}
  registered = {_verified_target(tool, spec, text): tool for tool, spec in specs.items()}
  allow = [(rx, reason) for wf, rx, reason in CI_FETCH_ALLOWLIST if wf == path]
  steps = _steps(text)
  downloaded: dict[str, tuple[int, int]] = {}
  checked: dict[str, tuple[int, int]] = {}
  for si, step in enumerate(steps):
    for li, (no, line) in enumerate(step):
      if YAML_META_RE.match(line):
        continue
      for seg in _fetch_segments(line):
        urls = URL_RE.findall(seg)
        m = CURL_OUT_RE.search(seg)
        if m and (m.group(1), m.group(2)) in registered and len(urls) == 1 and len(OUT_FLAG_RE.findall(seg)) == 1:
          downloaded[registered[(m.group(1), m.group(2))]] = (si, li)
          continue
        if any(re.fullmatch(rx, seg.strip()) for rx, _ in allow):
          continue
        kind = "piped into a shell" if SHELL_PIPE_RE.search(line) else "not a registered CI_BINARIES download of its verified file"
        raise ValueError(
          f"external fetch in {path}:{no} is {kind} and not in CI_FETCH_ALLOWLIST: {seg.strip()[:80]!r}; "
          "download with 'curl -o <file>' + 'sha256sum -c' of a registered pin, or add an allowlist entry with a reason"
        )
      for ref in VERIFIED_FILE_RE.finditer(line):
        for tool, spec in specs.items():
          if "${" + spec["sha_var"] + "}" in ref.group(0) or "$" + spec["sha_var"] in ref.group(0):
            checked[tool] = (si, li)
  for tool, spec in specs.items():
    d, c = downloaded.get(tool), checked.get(tool)
    if d is None or c is None or d[0] != c[0] or d[1] >= c[1]:
      raise ValueError(f"{tool}: the registered download must precede its '{spec['sha_var']}' sha256sum -c in the same step of {path}")
  for tool, spec in specs.items():
    f = _verified_target(tool, spec, text)[0]
    si, ci = checked[tool]
    for no, line in steps[si][ci + 1:]:
      if _writes_to(line, f):
        raise ValueError(f"{tool}: {f} is overwritten after its sha256sum -c in {path}:{no}: {line.strip()[:80]!r}")


def _scan_workflow_text(texts: dict[str, str]) -> None:
  """Strict-only: no pin or checksum literal/check may exist outside the registered table.

  Also every external fetch must be a registered download of its verified file or an
  allowlisted one with a reason, and a verified file must not be written after its check
  (D-DOWNLOAD-ALLOWLIST, #987). Limit: fetches by other tools (git clone, python, node,
  gh via a variable) and writes through shell variables or other interpreters are not seen.
  """
  for wf, rx, reason in CI_FETCH_ALLOWLIST:
    if not isinstance(reason, str) or not reason.strip():
      raise ValueError(f"CI_FETCH_ALLOWLIST entry for {wf} has an empty or invalid reason: {rx!r}")
  registered = {(spec["workflow"], spec["sha_var"]) for spec in CI_BINARIES.values()}
  for path, text in texts.items():
    for line in text.splitlines():
      m = ENV_LINE_RE.match(line)
      key = m.group(1) if m else ""
      if m and key.endswith("_SHA256"):
        value = re.sub(r"\s+#.*$", "", m.group(2)).strip().strip("\"'").lower()
        if SHA256_HEX_RE.fullmatch(value) and (path, key) not in registered:
          raise ValueError(f"unregistered pinned binary {key} in {path}: add it to CI_BINARIES")
      if HEX64_RE.search(line) and not ((path, key) in registered and key.endswith("_SHA256")):
        raise ValueError(f"unregistered 64-hex checksum literal in {path}: {line.strip()[:80]!r}; pin it as a registered *_SHA256 env var")
      if SHA_CHECK_RE.search(line) and not any((path, ref) in registered for ref in SHA_REF_RE.findall(line)):
        raise ValueError(f"checksum check in {path} does not reference a registered ${{X_SHA256}} pin: {line.strip()[:80]!r}")
      if re.search(r"https?://[^\s\"']*releases/latest", line):
        raise ValueError(f"unpinned releases/latest download in {path}: {line.strip()[:80]!r}")
    _scan_downloads(path, text)


def parse_ci_binaries(
  texts: dict[str, str],
  strict: bool = True,
) -> set[tuple[str, str, str, tuple[str, ...], str]]:
  """Pinned CI binaries as ("github-release", repo, tag, (sha256,), asset).

  strict (current tree): a missing/duplicated/malformed pin, a download URL not
  bound to the table (D-BINARY-URL-BIND) or an unregistered pin/checksum/latest
  download raises ValueError, so moving a version to another variable name or
  editing only the URL cannot hide it. Not strict (base tree): unparsable tools
  are skipped, so a PR that repairs a broken pin is not blocked by the old state
  (D-BINARY-BASE). asset is "" for tools without a GitHub asset digest.
  """
  entries: set[tuple[str, str, str, tuple[str, ...], str]] = set()
  for tool, spec in CI_BINARIES.items():
    try:
      text = texts.get(spec["workflow"])
      if text is None:
        raise ValueError(f"missing workflow for pinned CI binary {tool}: {spec['workflow']}")
      versions = _env_values(text, spec["version_var"])
      shas = _env_values(text, spec["sha_var"])
      if len(versions) != 1 or len(shas) != 1:
        raise ValueError(
          f"{tool}: expected exactly one {spec['version_var']} and one {spec['sha_var']} in {spec['workflow']}, "
          f"found {len(versions)} and {len(shas)}"
        )
      if not re.fullmatch(spec["tag_re"], versions[0]):
        raise ValueError(f"{tool}: {spec['version_var']} {versions[0]!r} does not match release tag format {spec['tag_re']!r}")
      if not SHA256_HEX_RE.fullmatch(shas[0].lower()):
        raise ValueError(f"{tool}: {spec['sha_var']} is not a literal sha256")
      asset = _binary_download(tool, spec, text, versions[0])
      entries.add(("github-release", spec["repo"], versions[0], (shas[0].lower(),), asset))
    except ValueError:
      if strict:
        raise
  if strict:
    _scan_workflow_text(texts)
  return entries


def fetch_json(url: str, headers: dict[str, str] | None = None) -> dict:
  req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "narwhal-ci-cooling/1", **(headers or {})})
  with urllib.request.urlopen(req, timeout=15) as resp:
    data = json.loads(resp.read().decode("utf-8"))
  if not isinstance(data, dict):
    raise ValueError(f"unexpected non-object JSON from {url}")
  return data


def fetch_github_release(name: str, version: str, cache: dict[tuple[str, str], dict]) -> dict:
  key = ("github-release", f"{name}@{version}")
  if key not in cache:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN", "")
    if token:
      headers["Authorization"] = f"Bearer {token}"
    cache[key] = fetch_json(f"https://api.github.com/repos/{name}/releases/tags/{urllib.parse.quote(version, safe='')}", headers)
  return cache[key]


def verify_asset_digest(
  name: str,
  version: str,
  asset: str,
  sha256: str,
  metadata: dict | None,
  cache: dict[tuple[str, str], dict],
) -> None:
  """D-ASSET-DIGEST: the pinned *_SHA256 must equal the GitHub release asset digest.

  A missing asset or digest fails closed. Metadata injection (tests):
  metadata["github-release-digests"][repo][tag][asset] = "sha256:<hex>".
  """
  if metadata is not None:
    raw = metadata.get("github-release-digests", {}).get(name, {}).get(version, {}).get(asset)
  else:
    assets = fetch_github_release(name, version, cache).get("assets")
    matches = [a for a in assets if isinstance(a, dict) and a.get("name") == asset] if isinstance(assets, list) else []
    if len(matches) != 1:
      raise KeyError(f"asset {asset!r} not found on GitHub release {name}@{version}")
    raw = matches[0].get("digest")
  if not isinstance(raw, str) or not raw.startswith("sha256:") or not SHA256_HEX_RE.fullmatch(raw[len("sha256:"):].lower()):
    raise KeyError(f"no sha256 digest published for asset {asset!r} of {name}@{version}")
  if raw[len("sha256:"):].lower() != sha256:
    raise KeyError(f"pinned sha256 {sha256} != GitHub asset digest {raw[len('sha256:'):].lower()} for {asset!r} of {name}@{version}")


def lookup_release_time(
  ecosystem: str,
  name: str,
  version: str,
  metadata: dict | None,
  cache: dict[tuple[str, str], dict],
  hashes: tuple[str, ...] = (),
) -> datetime:
  if metadata is not None:
    eco_map = metadata.get(ecosystem, {})
    pkg_map = eco_map.get(name, {})
    raw = pkg_map.get(version)
    if not isinstance(raw, str) or not raw.strip():
      raise KeyError(f"release time missing in metadata for {ecosystem}:{name}@{version}")
    return parse_iso_utc(raw)

  if ecosystem == "github-release":
    # D-GH-FAILCLOSED: any HTTP error (404, 403/429 rate limit), timeout or missing
    # published_at is a violation like R445's npm/pip lookups; no retry, no skip.
    rel = fetch_github_release(name, version, cache)
    if rel.get("tag_name") != version or rel.get("draft") is True or rel.get("prerelease") is True:
      raise KeyError(f"GitHub release {name}@{version} not found, is a draft or a prerelease")
    raw = rel.get("published_at")
    if not isinstance(raw, str) or not raw.strip():
      raise KeyError(f"published_at missing for GitHub release {name}@{version}")
    return parse_iso_utc(raw)

  key = (ecosystem, name)
  if key not in cache:
    if ecosystem == "npm":
      url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='')}"
    elif ecosystem == "pip":
      url = f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/json"
    else:
      raise ValueError(f"unsupported ecosystem: {ecosystem}")
    cache[key] = fetch_json(url)
  data = cache[key]

  if ecosystem == "npm":
    times = data.get("time") or {}
    raw = times.get(version)
    if not isinstance(raw, str) or not raw.strip():
      raise KeyError(f"release time not found in npm registry for {name}@{version}")
    return parse_iso_utc(raw)

  releases = data.get("releases") or {}
  files = releases.get(version)
  if not isinstance(files, list):
    raise KeyError(f"release files not found on PyPI for {name}=={version}")
  expected_hashes = {h.lower() for h in hashes}
  matched_files: list[dict] = []
  matched_hashes: set[str] = set()
  for entry in files:
    if not isinstance(entry, dict):
      continue
    digests = entry.get("digests")
    sha256 = digests.get("sha256") if isinstance(digests, dict) else None
    if isinstance(sha256, str) and sha256.lower() in expected_hashes:
      matched_files.append(entry)
      matched_hashes.add(sha256.lower())
  if not matched_files or not expected_hashes.issubset(matched_hashes):
    raise KeyError(f"pinned release file not found on PyPI for {name}=={version}")
  timestamps: list[datetime] = []
  for entry in matched_files:
    raw_ts = entry.get("upload_time_iso_8601")
    if not isinstance(raw_ts, str) or not raw_ts.strip():
      raise ValueError(f"missing upload_time_iso_8601 on pinned PyPI file for {name}=={version}")
    timestamps.append(parse_iso_utc(raw_ts))
  return max(timestamps)


def evaluate_delta(
  base_entries: set[tuple],
  current_entries: set[tuple],
  cooling_days: int = DEFAULT_COOLING_DAYS,
  metadata: dict | None = None,
  now: datetime | None = None,
  exceptions: dict[tuple[str, str, str], str] | None = None,
) -> tuple[list[str], int]:
  if cooling_days < 1:
    raise ValueError(f"cooling_days must be >= 1, got {cooling_days}")
  delta = sorted(current_entries - base_entries)
  if not delta:
    return ([], 0)

  now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
  window = timedelta(days=cooling_days)
  exempt_map = COOLING_EXCEPTIONS if exceptions is None else exceptions
  cache: dict[tuple[str, str], dict] = {}
  violations: list[str] = []

  for item in delta:
    eco, name, version = item[:3]
    hashes = item[3] if len(item) > 3 else ()
    pkg_key = (eco, name, version)
    label = f"{eco}:{name}@{version}"
    if eco == "github-release" and len(item) > 4 and item[4]:
      try:
        verify_asset_digest(name, version, item[4], hashes[0], metadata, cache)
      except (KeyError, ValueError, OSError, http.client.HTTPException) as exc:
        violations.append(f"{label}: release asset digest check failed: {exc}")

    if pkg_key in exempt_map:
      # An exception waives only the age requirement; the digest check above still ran.
      reason = exempt_map[pkg_key]
      if not isinstance(reason, str) or not reason.strip():
        violations.append(f"{label}: COOLING_EXCEPTIONS entry has an empty or invalid reason")
      else:
        print(f"  ~ {label} exempt: {reason}", file=sys.stderr)
      continue

    try:
      pub_dt = lookup_release_time(eco, name, version, metadata, cache, hashes)
    except (KeyError, ValueError, OSError, http.client.HTTPException) as exc:
      violations.append(f"{label}: failed to verify release age: {exc}")
      continue

    age = now_utc - pub_dt
    if age < window:
      days_ago = int(age.total_seconds() // 86400)
      violations.append(f"{label}: published {days_ago} day(s) ago ({pub_dt.isoformat()}), below {cooling_days}-day cooling window")

  return (violations, len(delta))


def collect_entries(repo_root: Path, base_ref: str) -> tuple[set[tuple[str, str, str]], set[tuple[str, str, str]]]:
  npm_path = repo_root / NPM_LOCKFILE
  pip_path = repo_root / PIP_REQUIREMENTS
  if not npm_path.is_file():
    raise FileNotFoundError(f"missing CI lockfile: {NPM_LOCKFILE}")
  if not pip_path.is_file():
    raise FileNotFoundError(f"missing CI requirements file: {PIP_REQUIREMENTS}")

  workflows_dir = repo_root / WORKFLOW_DIR
  # D-BINARY-SCAN: workflows and composite actions, recursively, are all scanned.
  current_texts = {
    p.relative_to(repo_root).as_posix(): p.read_text(encoding="utf-8")
    for d in (workflows_dir, repo_root / ACTIONS_DIR)
    for p in sorted(d.rglob("*.y*ml"))
  }
  base_paths = {spec["workflow"] for spec in CI_BINARIES.values()}
  base_texts = {p: read_git_blob(repo_root, base_ref, p) for p in base_paths}
  base_texts = {p: t for p, t in base_texts.items() if t}

  base_entries = (
    parse_npm_lockfile(read_git_blob(repo_root, base_ref, NPM_LOCKFILE))
    | parse_pip_requirements(read_git_blob(repo_root, base_ref, PIP_REQUIREMENTS))
    | parse_ci_binaries(base_texts, strict=False)
  )
  current_entries = (
    parse_npm_lockfile(npm_path.read_text(encoding="utf-8"))
    | parse_pip_requirements(pip_path.read_text(encoding="utf-8"))
    | parse_ci_binaries(current_texts, strict=True)
  )
  return (base_entries, current_entries)


def main() -> int:
  ap = argparse.ArgumentParser(description="Enforce 7-day cooling window on CI tool lockfile updates")
  ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]), help="Repository root")
  ap.add_argument("--base", help="Base git commit/ref to diff lockfiles against")
  ap.add_argument("--days", type=int, default=DEFAULT_COOLING_DAYS, help="Minimum release age in days")
  ap.add_argument("--metadata-json", help="TEST-ONLY offline release timestamp map JSON")
  ap.add_argument("--now", help="TEST-ONLY ISO-8601 UTC timestamp override")
  args = ap.parse_args()

  repo_root = Path(args.root).resolve()
  try:
    base_ref = resolve_base_ref(repo_root, args.base)
  except ValueError as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    return 1

  if base_ref is None:
    print("ci tool cooling: no base commit to compare, skipping check", file=sys.stderr)
    return 0

  metadata = None
  if args.metadata_json:
    metadata = json.loads(Path(args.metadata_json).read_text(encoding="utf-8"))
  now_dt = parse_iso_utc(args.now) if args.now else None

  try:
    base_entries, current_entries = collect_entries(repo_root, base_ref)
    violations, checked = evaluate_delta(
      base_entries,
      current_entries,
      cooling_days=args.days,
      metadata=metadata,
      now=now_dt,
    )
  except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    return 1

  if checked == 0:
    print("ci tool cooling: no CI tool lockfile change")
    return 0

  if violations:
    print("CI tool cooling violations:", file=sys.stderr)
    for v in violations:
      print(f"  - {v}", file=sys.stderr)
    return 1

  print(f"ci tool cooling: {checked} new CI package version(s), all at least {args.days} days old")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
