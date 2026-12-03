#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate CI tool dependency lockfile updates with a minimum release-age window (#164).

Compares .github/tools/markdownlint/package-lock.json (npm) and
.github/requirements/research-evidence.txt (pip) against a base git ref and
rejects newly introduced package versions younger than DEFAULT_COOLING_DAYS (7),
matching portal/scripts/check-lockfile-cooling.mjs and docs/common/supply-chain-policy.md.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_COOLING_DAYS = 7
NPM_LOCKFILE = ".github/tools/markdownlint/package-lock.json"
PIP_REQUIREMENTS = ".github/requirements/research-evidence.txt"

# D1: Delta-only cooling exceptions keyed by (ecosystem, package_name, version).
# Cost: bypasses cooling for that single version; escape: delete entry once matured.
COOLING_EXCEPTIONS: dict[tuple[str, str, str], str] = {}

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


def fetch_json(url: str) -> dict:
  req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "narwhal-ci-cooling/1"})
  with urllib.request.urlopen(req, timeout=15) as resp:
    return json.loads(resp.read().decode("utf-8"))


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
    if pkg_key in exempt_map:
      reason = exempt_map[pkg_key]
      if not isinstance(reason, str) or not reason.strip():
        violations.append(f"{label}: COOLING_EXCEPTIONS entry has an empty or invalid reason")
      else:
        print(f"  ~ {label} exempt: {reason}", file=sys.stderr)
      continue

    try:
      pub_dt = lookup_release_time(eco, name, version, metadata, cache, hashes)
    except (KeyError, ValueError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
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

  base_entries = parse_npm_lockfile(read_git_blob(repo_root, base_ref, NPM_LOCKFILE)) | parse_pip_requirements(
    read_git_blob(repo_root, base_ref, PIP_REQUIREMENTS)
  )
  current_entries = parse_npm_lockfile(npm_path.read_text(encoding="utf-8")) | parse_pip_requirements(
    pip_path.read_text(encoding="utf-8")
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
