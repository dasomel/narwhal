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
COOLING_EXCEPTIONS: dict[tuple[str, str, str], str] = {}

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


def _binary_download(tool: str, spec: dict[str, str], text: str, version: str) -> str:
  """Release asset name of the tool's download URL, bound to the table (D-BINARY-URL-BIND).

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
  prefix = spec.get("url_prefix") or f"https://github.com/{spec['repo']}/releases/download/${{{spec['version_var']}}}/"
  if not urls[0].startswith(prefix):
    raise ValueError(f"{tool}: download URL {urls[0]!r} must start with {prefix!r} (literal version or other repo/host is not cooled)")
  asset = urls[0][len(prefix):].replace("${" + spec["version_var"] + "}", version)
  if not asset or re.search(r"[$/?#{}]", asset):
    raise ValueError(f"{tool}: download URL asset {asset!r} must be a plain file name using only ${{{spec['version_var']}}}")
  return "" if spec.get("no_digest") else asset


def _scan_workflow_text(texts: dict[str, str]) -> None:
  """Strict-only: no pin or checksum literal/check may exist outside the registered table.

  Limit: downloads without a checksum (`curl -o`/`wget -O`, `curl | sh`) and a verified file
  overwritten after the check are NOT detected; cooling + digest cover registered pins only.
  """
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
