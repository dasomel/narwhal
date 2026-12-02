#!/usr/bin/env python3
"""R445: CI tool lockfiles (.github/tools/markdownlint & .github/requirements) enforce 7-day cooling (#164).

Verifies static policy + CI wiring + behavioral boundary enforcement, and under
--mutation-verify proves every invariant rejects a targeted mutation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import re
import sys
import yaml

COOLING_SCRIPT = Path("scripts/ci/check-ci-tool-cooling.py")
LINT_WORKFLOW = Path(".github/workflows/lint.yml")
DEPENDABOT = Path(".github/dependabot.yml")


def load_module_from_source(source: str):
  spec = importlib.util.spec_from_loader("ci_tool_cooling_mut", loader=None)
  mod = importlib.util.module_from_spec(spec)
  exec(compile(source, str(COOLING_SCRIPT), "exec"), mod.__dict__)
  return mod


def check(cooling_src: str, lint_src: str, dependabot_src: str) -> None:
  m_days = re.search(r"^DEFAULT_COOLING_DAYS\s*=\s*(\d+)\s*$", cooling_src, re.M)
  assert m_days and int(m_days.group(1)) >= 7, "DEFAULT_COOLING_DAYS must be >= 7"
  assert 'NPM_LOCKFILE = ".github/tools/markdownlint/package-lock.json"' in cooling_src, \
    "NPM_LOCKFILE constant missing or drifted"
  assert 'PIP_REQUIREMENTS = ".github/requirements/research-evidence.txt"' in cooling_src, \
    "PIP_REQUIREMENTS constant missing or drifted"

  mod = load_module_from_source(cooling_src)
  assert mod.DEFAULT_COOLING_DAYS >= 7, "loaded DEFAULT_COOLING_DAYS < 7"

  pip_old = mod.parse_pip_requirements("jsonschema==4.25.1 --hash=sha256:" + "a" * 64)
  pip_new = mod.parse_pip_requirements("jsonschema==4.25.1 --hash=sha256:" + "b" * 64)
  v_hash, checked_hash = mod.evaluate_delta(
    pip_old, pip_new, metadata={"pip": {"jsonschema": {"4.25.1": "2026-11-28T00:00:00Z"}}},
    now=datetime(2026, 12, 2, 0, 0, 0, tzinfo=timezone.utc),
  )
  assert checked_hash == 1 and len(v_hash) == 1, "same-version pip hash change must be cooled"
  alias = mod.parse_npm_lockfile('{"packages":{"node_modules/alias":{"name":"real-package","version":"1.0.0"}}}')
  assert alias == {("npm", "real-package", "1.0.0")}, "npm alias must resolve the package's real name"
  try:
    mod.parse_pip_requirements("-r included.txt")
  except ValueError as exc:
    assert "options and includes are not allowed" in str(exc), "pip include rejection must be explicit"
  else:
    raise AssertionError("pip requirement includes/options must be rejected")
  pip_cache = {("pip", "jsonschema"): {"releases": {"4.25.1": [
    {"digests": {"sha256": "a" * 64}, "upload_time_iso_8601": "2026-11-01T00:00:00Z"},
    {"digests": {"sha256": "b" * 64}, "upload_time_iso_8601": "2026-12-01T00:00:00Z"},
    {"digests": {"sha256": "c" * 64}, "upload_time_iso_8601": "2026-12-02T00:00:00Z"},
  ]}}}
  latest = mod.lookup_release_time("pip", "jsonschema", "4.25.1", None, pip_cache, ("a" * 64, "b" * 64))
  assert latest == datetime(2026, 12, 1, tzinfo=timezone.utc), "pip age must ignore newer unpinned files and use latest pinned-file upload"

  try:
    mod.lookup_release_time("pip", "jsonschema", "4.25.1", None, pip_cache, ("a" * 64, "f" * 64))
  except KeyError:
    pass
  else:
    raise AssertionError("pip pinned hash matching no PyPI file must fail")

  try:
    space_pip = mod.parse_pip_requirements(
      "jsonschema==4.25.1 --hash=sha256:" + "a" * 64 + " --hash sha256:" + "B" * 64
    )
    space_only = mod.parse_pip_requirements("jsonschema==4.25.1 --hash sha256:" + "A" * 64)
  except ValueError as exc:
    raise AssertionError(f"space-form --hash must be parsed, not rejected: {exc}") from exc
  assert space_pip == {("pip", "jsonschema", "4.25.1", ("a" * 64, "b" * 64))}, \
    "space-form --hash must not be ignored alongside --hash="
  assert space_only == {("pip", "jsonschema", "4.25.1", ("a" * 64,))}, \
    "space-form --hash must parse and lowercase digest"

  for bad_algo_line in (
    "jsonschema==4.25.1 --hash=sha256:" + "a" * 64 + " --hash=sha512:" + "b" * 128,
    "jsonschema==4.25.1 --hash=sha256:" + "a" * 64 + " --hash=sha512:" + "b" * 64,
  ):
    try:
      mod.parse_pip_requirements(bad_algo_line)
    except ValueError:
      pass
    else:
      raise AssertionError("non-sha256 pip hash algorithm must be rejected")

  missing_ts_cache = {("pip", "jsonschema"): {"releases": {"4.25.1": [
    {"digests": {"sha256": "a" * 64}, "upload_time_iso_8601": "2026-11-01T00:00:00Z"},
    {"digests": {"sha256": "b" * 64}},
  ]}}}
  try:
    mod.lookup_release_time("pip", "jsonschema", "4.25.1", None, missing_ts_cache, ("a" * 64, "b" * 64))
  except ValueError:
    pass
  else:
    raise AssertionError("pinned PyPI file missing upload_time_iso_8601 must fail closed")

  try:
    mod.parse_npm_lockfile('{"packages":{"node_modules/alias":{"name":123,"version":"1.0.0"}}}')
  except ValueError:
    pass
  else:
    raise AssertionError("non-string npm name must fail closed")

  scoped_ok = mod.parse_npm_lockfile(
    '{"packages":{"node_modules/alias":{"name":"@scope/real","version":"1.0.0","resolved":"https://registry.npmjs.org/@scope/real/-/real-1.0.0.tgz"}}}'
  )
  assert scoped_ok == {("npm", "@scope/real", "1.0.0")}, "scoped npm alias with matching resolved URL must pass"
  try:
    mod.parse_npm_lockfile(
      '{"packages":{"node_modules/alias":{"name":"@scope/real","version":"1.0.0","resolved":"https://evil.example/real-1.0.0.tgz"}}}'
    )
  except ValueError:
    pass
  else:
    raise AssertionError("npm resolved URL mismatch must fail closed")

  now = datetime(2026, 12, 2, 0, 0, 0, tzinfo=timezone.utc)
  meta = {
    "npm": {"markdownlint-cli": {"0.50.0": "2026-11-28T00:00:00Z", "0.49.9": "2026-11-24T00:00:00Z"}},
    "pip": {"jsonschema": {"4.25.2": "2026-11-28T00:00:00Z", "4.25.1": "2026-11-24T00:00:00Z"}},
  }
  base = {("npm", "markdownlint-cli", "0.49.0"), ("pip", "jsonschema", "4.25.0")}

  v_young, _ = mod.evaluate_delta(
    base, {("npm", "markdownlint-cli", "0.50.0"), ("pip", "jsonschema", "4.25.2")}, metadata=meta, now=now,
  )
  assert len(v_young) == 2, f"expected 2 young violations, got {v_young}"

  v_old, _ = mod.evaluate_delta(
    base, {("npm", "markdownlint-cli", "0.49.9"), ("pip", "jsonschema", "4.25.1")}, metadata=meta, now=now,
  )
  assert v_old == [], f"expected mature versions to pass, got {v_old}"

  v_missing, _ = mod.evaluate_delta(
    base, {("pip", "jsonschema", "9.9.9")}, metadata=meta, now=now,
  )
  assert len(v_missing) == 1, f"missing timestamp must fail closed, got {v_missing}"

  v_empty_exc, _ = mod.evaluate_delta(
    base, {("npm", "markdownlint-cli", "0.50.0")}, metadata=meta, now=now,
    exceptions={("npm", "markdownlint-cli", "0.50.0"): "  "},
  )
  assert len(v_empty_exc) == 1, f"empty exception reason must fail, got {v_empty_exc}"

  wf = yaml.safe_load(lint_src)
  jobs = wf.get("jobs", {}) if isinstance(wf, dict) else {}
  job = jobs.get("ci-deps-cooling")
  assert isinstance(job, dict), "lint.yml missing jobs.ci-deps-cooling"
  steps = job.get("steps", [])
  has_full_checkout = any(
    isinstance(s, dict)
    and str(s.get("uses", "")).startswith("actions/checkout@")
    and isinstance(s.get("with"), dict)
    and s["with"].get("fetch-depth") == 0
    for s in steps
  )
  assert has_full_checkout, "ci-deps-cooling must checkout with fetch-depth: 0"
  has_cooling_run = any(
    isinstance(s, dict) and "scripts/ci/check-ci-tool-cooling.py" in str(s.get("run", ""))
    for s in steps
  )
  assert has_cooling_run, "ci-deps-cooling must run scripts/ci/check-ci-tool-cooling.py"

  dep = yaml.safe_load(dependabot_src)
  updates = dep.get("updates", []) if isinstance(dep, dict) else []
  dirs = {(u.get("package-ecosystem"), u.get("directory")) for u in updates if isinstance(u, dict)}
  assert ("npm", "/.github/tools/markdownlint") in dirs, "dependabot missing npm /.github/tools/markdownlint"
  assert ("pip", "/.github/requirements") in dirs, "dependabot missing pip /.github/requirements"
  assert not any(isinstance(u, dict) and "cooldown" in u for u in updates), \
    "dependabot.yml must not set cooldown (breaks transitive updates)"


MUTATIONS = {
  "cooling window lowered below 7 days": lambda c, l, d: (
    c.replace("DEFAULT_COOLING_DAYS = 7", "DEFAULT_COOLING_DAYS = 2", 1), l, d,
  ),
  "npm lockfile path dropped": lambda c, l, d: (
    c.replace('NPM_LOCKFILE = ".github/tools/markdownlint/package-lock.json"', 'NPM_LOCKFILE = "none.json"', 1), l, d,
  ),
  "pip requirements path dropped": lambda c, l, d: (
    c.replace('PIP_REQUIREMENTS = ".github/requirements/research-evidence.txt"', 'PIP_REQUIREMENTS = "none.txt"', 1), l, d,
  ),
  "missing timestamp silently skipped": lambda c, l, d: (
    c.replace('violations.append(f"{label}: failed to verify release age: {exc}")', "pass", 1), l, d,
  ),
  "empty exception reason allowed": lambda c, l, d: (
    c.replace("if not isinstance(reason, str) or not reason.strip():", "if False:", 1), l, d,
  ),
  "pip pinned hash change omitted from delta": lambda c, l, d: (
    c.replace("hashes = extract_pip_hashes(line)", 'hashes = ("mutated",)', 1), l, d,
  ),
  "pip include options silently skipped": lambda c, l, d: (
    c.replace('raise ValueError(f"pip requirement options and includes are not allowed: {line}")', 'continue', 1), l, d,
  ),
  "npm alias uses alias key": lambda c, l, d: (
    c.replace('if "name" in meta:', 'if False:', 1), l, d,
  ),
  "pip age uses oldest release upload": lambda c, l, d: (
    c.replace('return max(timestamps)', 'return min(timestamps)', 1), l, d,
  ),
  "pip hash filter includes unpinned files": lambda c, l, d: (
    c.replace('if isinstance(sha256, str) and sha256.lower() in expected_hashes:', 'if isinstance(sha256, str):', 1), l, d,
  ),
  "pip pinned hash matching no PyPI file accepted": lambda c, l, d: (
    c.replace('if not matched_files or not expected_hashes.issubset(matched_hashes):', 'if not matched_files:', 1), l, d,
  ),
  "pip space-form --hash ignored": lambda c, l, d: (
    c.replace(
      '    if tok == "--hash":\n'
      '      if idx + 1 >= len(tokens):\n'
      '        raise ValueError(f"pip requirement --hash missing value: {line}")\n'
      '      hash_spec = tokens[idx + 1]\n'
      '      idx += 2\n',
      '    if tok == "--hash":\n'
      '      idx += 2\n'
      '      continue\n',
      1,
    ), l, d,
  ),
  "pip non-sha256 algorithm accepted": lambda c, l, d: (
    c.replace('if algo.lower() != "sha256":', 'if False:', 1), l, d,
  ),
  "pip missing upload_time_iso_8601 silently skipped": lambda c, l, d: (
    c.replace('raise ValueError(f"missing upload_time_iso_8601 on pinned PyPI file for {name}=={version}")', 'continue', 1), l, d,
  ),
  "npm non-string name silently dropped": lambda c, l, d: (
    c.replace('raise ValueError(f"npm lockfile entry {key!r} has non-string or empty name: {raw_name!r}")', 'continue', 1), l, d,
  ),
  "npm resolved URL mismatch allowed": lambda c, l, d: (
    c.replace('if not isinstance(resolved, str) or resolved != expected:', 'if False:', 1), l, d,
  ),
  "lint.yml ci-deps-cooling job removed": lambda c, l, d: (
    c, l.split("  ci-deps-cooling:")[0], d,
  ),
  "lint.yml fetch-depth: 0 removed": lambda c, l, d: (
    c, l.replace("          fetch-depth: 0\n", "          fetch-depth: 1\n", 1), d,
  ),
  "lint.yml cooling script invocation removed": lambda c, l, d: (
    c, l.replace('python3 scripts/ci/check-ci-tool-cooling.py --base "$base"', "true", 1), d,
  ),
  "dependabot pip monitor removed": lambda c, l, d: (
    c, l, d.replace("    directory: /.github/requirements\n", "    directory: /unused\n", 1),
  ),
  "dependabot cooldown reintroduced": lambda c, l, d: (
    c, l, d.replace("    directory: /.github/tools/markdownlint\n", "    directory: /.github/tools/markdownlint\n    cooldown:\n      default-days: 7\n", 1),
  ),
}


def main() -> int:
  root = Path(__file__).resolve().parents[3]
  cooling_src = (root / COOLING_SCRIPT).read_text(encoding="utf-8")
  lint_src = (root / LINT_WORKFLOW).read_text(encoding="utf-8")
  dependabot_src = (root / DEPENDABOT).read_text(encoding="utf-8")

  try:
    check(cooling_src, lint_src, dependabot_src)
  except AssertionError as exc:
    print(f"FAIL: {exc}", file=sys.stderr)
    return 1

  if "--mutation-verify" in sys.argv:
    for label, fn in MUTATIONS.items():
      mc, ml, md = fn(cooling_src, lint_src, dependabot_src)
      assert (mc, ml, md) != (cooling_src, lint_src, dependabot_src), f"mutation {label!r} was a no-op"
      try:
        check(mc, ml, md)
      except AssertionError:
        continue
      print(f"FAIL: mutation not rejected: {label}", file=sys.stderr)
      return 1
    print(f"PASS: R445 CI tool cooling policy + {len(MUTATIONS)} mutations rejected")
    return 0

  print("PASS: R445 CI tool cooling policy")
  return 0


if __name__ == "__main__":
  sys.exit(main())
