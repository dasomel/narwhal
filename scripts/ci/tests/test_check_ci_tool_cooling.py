from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent.parent / "check-ci-tool-cooling.py"
spec = importlib.util.spec_from_file_location("ci_tool_cooling", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class CiToolCoolingTests(unittest.TestCase):
  def test_parses_npm_lockfile_including_nested_and_scoped(self):
    lock = json.dumps({
      "lockfileVersion": 3,
      "packages": {
        "": {"name": "root", "version": "1.0.0"},
        "node_modules/markdownlint-cli": {"version": "0.50.0"},
        "node_modules/a/node_modules/@scope/pkg": {"version": "2.1.0"},
        "node_modules/local-link": {"version": "0.0.1", "link": True},
      },
    })
    self.assertEqual(
      module.parse_npm_lockfile(lock),
      {("npm", "markdownlint-cli", "0.50.0"), ("npm", "@scope/pkg", "2.1.0")},
    )

  def test_npm_alias_uses_real_package_name(self):
    lock = json.dumps({"packages": {"node_modules/alias": {"name": "real-package", "version": "1.2.3"}}})
    self.assertEqual(module.parse_npm_lockfile(lock), {("npm", "real-package", "1.2.3")})

  def test_parses_pip_requirements_with_continuations_and_rejects_unpinned(self):
    req = "\n".join([
      "# comment",
      "attrs==26.1.0 --hash=sha256:" + "a" * 64,
      "JSON_Schema[format]==4.25.1 \\",
      "    --hash=sha256:" + "b" * 64 + " \\",
      "    --hash=sha256:" + "c" * 64,
    ])
    self.assertEqual(
      module.parse_pip_requirements(req),
      {("pip", "attrs", "26.1.0", ("a" * 64,)), ("pip", "json-schema", "4.25.1", ("b" * 64, "c" * 64))},
    )
    with self.assertRaises(ValueError):
      module.parse_pip_requirements("jsonschema>=4.25.1\n")

  def test_rejects_pip_include_and_index_options(self):
    for line in ("-r other.txt", "-c constraints.txt", "--index-url https://example.test/simple", "--extra-index-url https://example.test/simple"):
      with self.subTest(line=line), self.assertRaisesRegex(ValueError, "options and includes are not allowed"):
        module.parse_pip_requirements(line + "\n")

  def test_pip_hash_change_for_same_version_is_a_delta(self):
    old = module.parse_pip_requirements("jsonschema==4.25.1 --hash=sha256:" + "a" * 64 + "\n")
    new = module.parse_pip_requirements("jsonschema==4.25.1 --hash=sha256:" + "b" * 64 + "\n")
    violations, checked = module.evaluate_delta(old, new, metadata={"pip": {"jsonschema": {"4.25.1": "2026-11-20T00:00:00Z"}}}, now=datetime(2026, 12, 2, tzinfo=timezone.utc))
    self.assertEqual(checked, 1)
    self.assertEqual(violations, [])

  def test_pip_age_uses_latest_upload_matching_pinned_hash(self):
    pinned = "b" * 64
    files = [
      {"digests": {"sha256": "a" * 64}, "upload_time_iso_8601": "2026-11-01T00:00:00Z"},
      {"digests": {"sha256": pinned}, "upload_time_iso_8601": "2026-12-01T00:00:00Z"},
    ]
    # Verify the filter and latest timestamp through an isolated mocked registry response.
    cache = {("pip", "jsonschema"): {"releases": {"4.25.1": files}}}
    cache[("pip", "jsonschema")]["releases"]["4.25.1"].append(
      {"digests": {"sha256": "c" * 64}, "upload_time_iso_8601": "2026-11-15T00:00:00Z"},
    )
    observed = module.lookup_release_time("pip", "jsonschema", "4.25.1", None, cache, (pinned, "c" * 64))
    self.assertEqual(observed, datetime(2026, 12, 1, tzinfo=timezone.utc))

  def test_pip_hash_filter_ignores_newer_unpinned_file_with_normalized_hash(self):
    reqs = module.parse_pip_requirements("jsonschema==4.25.1 --hash=sha256:" + "B" * 64 + "\n")
    _, _, _, hashes = next(iter(reqs))
    self.assertEqual(hashes, ("b" * 64,))
    cache = {("pip", "jsonschema"): {"releases": {"4.25.1": [
      {"digests": {"sha256": "b" * 64}, "upload_time_iso_8601": "2026-11-10T00:00:00Z"},
      {"digests": {"sha256": "d" * 64}, "upload_time_iso_8601": "2026-12-01T00:00:00Z"},
    ]}}}
    observed = module.lookup_release_time("pip", "jsonschema", "4.25.1", None, cache, hashes)
    self.assertEqual(observed, datetime(2026, 11, 10, tzinfo=timezone.utc))

  def test_pip_pinned_hash_matching_no_pypi_file_fails(self):
    cache = {("pip", "jsonschema"): {"releases": {"4.25.1": [
      {"digests": {"sha256": "a" * 64}, "upload_time_iso_8601": "2026-11-10T00:00:00Z"},
    ]}}}
    with self.assertRaises(KeyError):
      module.lookup_release_time("pip", "jsonschema", "4.25.1", None, cache, ("a" * 64, "f" * 64))

  def test_pip_space_hash_parsed_and_lowercased(self):
    space_req = "attrs==26.1.0 --hash sha256:" + "A" * 64 + " --hash=sha256:" + "b" * 64 + "\n"
    self.assertEqual(
      module.parse_pip_requirements(space_req),
      {("pip", "attrs", "26.1.0", ("a" * 64, "b" * 64))},
    )

  def test_pip_non_sha256_hash_rejected(self):
    for bad in (
      "attrs==26.1.0 --hash=sha512:" + "a" * 128 + "\n",
      "attrs==26.1.0 --hash=sha512:" + "a" * 64 + "\n",
      "attrs==26.1.0 --hash sha512:" + "a" * 128 + "\n",
      "attrs==26.1.0 --hash=sha256:" + "a" * 64 + " --hash=sha512:" + "b" * 128 + "\n",
    ):
      with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "sha256"):
        module.parse_pip_requirements(bad)

  def test_pip_pinned_file_missing_upload_time_fails_closed(self):
    cache = {("pip", "jsonschema"): {"releases": {"4.25.1": [
      {"digests": {"sha256": "a" * 64}, "upload_time_iso_8601": "2026-11-01T00:00:00Z"},
      {"digests": {"sha256": "b" * 64}},
    ]}}}
    with self.assertRaisesRegex(ValueError, "upload_time_iso_8601"):
      module.lookup_release_time("pip", "jsonschema", "4.25.1", None, cache, ("a" * 64, "b" * 64))

  def test_npm_non_string_name_fails_closed(self):
    for bad_name in (123, ["pkg"], None, ""):
      lock = json.dumps({"packages": {"node_modules/alias": {"name": bad_name, "version": "1.2.3"}}})
      with self.subTest(bad_name=bad_name), self.assertRaises(ValueError):
        module.parse_npm_lockfile(lock)

  def test_npm_resolved_mismatch_fails_closed(self):
    valid_scoped = json.dumps({
      "packages": {
        "node_modules/alias": {
          "name": "@scope/real-pkg",
          "version": "1.2.3",
          "resolved": "https://registry.npmjs.org/@scope/real-pkg/-/real-pkg-1.2.3.tgz",
        },
      },
    })
    self.assertEqual(module.parse_npm_lockfile(valid_scoped), {("npm", "@scope/real-pkg", "1.2.3")})

    for bad_resolved in (
      "https://evil.example/real-pkg-1.2.3.tgz",
      "https://registry.npmjs.org/other/-/other-1.2.3.tgz",
      "https://registry.npmjs.org/@scope/real-pkg/-/wrong-1.2.3.tgz",
      "https://registry.npmjs.org/@scope/real-pkg/-/real-pkg-9.9.9.tgz",
      None,
      123,
    ):
      lock = json.dumps({
        "packages": {
          "node_modules/alias": {
            "name": "@scope/real-pkg",
            "version": "1.2.3",
            "resolved": bad_resolved,
          },
        },
      })
      with self.subTest(bad_resolved=bad_resolved), self.assertRaisesRegex(ValueError, "resolved"):
        module.parse_npm_lockfile(lock)

  def test_evaluates_cooling_boundary_and_fail_closed(self):
    now = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
    base = {("npm", "markdownlint-cli", "0.49.1"), ("pip", "jsonschema", "4.25.0")}
    meta = {
      "npm": {"markdownlint-cli": {"0.50.0": "2026-11-25T12:00:01Z", "0.49.9": "2026-11-25T12:00:00Z"}},
      "pip": {"jsonschema": {"4.25.1": "2026-11-28T00:00:00Z", "4.25.0": "2026-11-20T00:00:00Z"}},
    }
    # Boundary: 6d 23h59m59s fails; 7d 0h0m0s passes
    bad_cur = {("npm", "markdownlint-cli", "0.50.0"), ("pip", "jsonschema", "4.25.1")}
    violations, checked = module.evaluate_delta(base, bad_cur, metadata=meta, now=now)
    self.assertEqual(checked, 2)
    self.assertEqual(len(violations), 2)

    good_cur = {("npm", "markdownlint-cli", "0.49.9"), ("pip", "jsonschema", "4.25.0")}
    violations, checked = module.evaluate_delta(base, good_cur, metadata=meta, now=now)
    self.assertEqual(checked, 1)
    self.assertEqual(violations, [])

    # Missing timestamp fails closed
    missing_cur = {("npm", "markdownlint-cli", "0.99.0"), ("pip", "jsonschema", "4.25.0")}
    violations, _ = module.evaluate_delta(base, missing_cur, metadata=meta, now=now)
    self.assertEqual(len(violations), 1)
    self.assertIn("failed to verify release age", violations[0])

    # Exceptions require non-empty reason
    empty_exc = {("npm", "markdownlint-cli", "0.50.0"): "   "}
    violations, _ = module.evaluate_delta(base, {("npm", "markdownlint-cli", "0.50.0")}, metadata=meta, now=now, exceptions=empty_exc)
    self.assertEqual(len(violations), 1)
    self.assertIn("empty or invalid reason", violations[0])

    valid_exc = {("npm", "markdownlint-cli", "0.50.0"): "CVE-2026-9999 emergency fix"}
    violations, _ = module.evaluate_delta(base, {("npm", "markdownlint-cli", "0.50.0")}, metadata=meta, now=now, exceptions=valid_exc)
    self.assertEqual(violations, [])

  def test_cli_git_delta_end_to_end(self):
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      npm_file = root / module.NPM_LOCKFILE
      pip_file = root / module.PIP_REQUIREMENTS
      npm_file.parent.mkdir(parents=True, exist_ok=True)
      pip_file.parent.mkdir(parents=True, exist_ok=True)

      npm_file.write_text(json.dumps({"lockfileVersion": 3, "packages": {"node_modules/tool": {"version": "1.0.0"}}}), encoding="utf-8")
      pip_file.write_text("jsonschema==4.25.0 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8")

      subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
      subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
      subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
      subprocess.run(["git", "-C", str(root), "add", "."], check=True)
      subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "base"], check=True)

      # Unchanged lockfiles pass with zero metadata lookups
      cp = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), "--base", "HEAD"],
        capture_output=True, text=True, check=False,
      )
      self.assertEqual(cp.returncode, 0, cp.stderr)
      self.assertIn("no CI tool lockfile change", cp.stdout)

      # Bump pip package to young version -> must fail
      pip_file.write_text("jsonschema==4.25.1 --hash=sha256:" + "b" * 64 + "\n", encoding="utf-8")
      meta_path = root / "meta.json"
      meta_path.write_text(json.dumps({
        "npm": {"tool": {"1.0.1": "2026-11-20T00:00:00Z"}},
        "pip": {"jsonschema": {"4.25.1": "2026-11-30T00:00:00Z", "4.25.2": "2026-11-20T00:00:00Z"}},
      }), encoding="utf-8")
      cp = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), "--base", "HEAD", "--metadata-json", str(meta_path), "--now", "2026-12-02T00:00:00Z"],
        capture_output=True, text=True, check=False,
      )
      self.assertEqual(cp.returncode, 1)
      self.assertIn("pip:jsonschema@4.25.1", cp.stderr)

      # Bump both to mature versions -> must pass
      npm_file.write_text(json.dumps({"lockfileVersion": 3, "packages": {"node_modules/tool": {"version": "1.0.1"}}}), encoding="utf-8")
      pip_file.write_text("jsonschema==4.25.2 --hash=sha256:" + "c" * 64 + "\n", encoding="utf-8")
      cp = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), "--base", "HEAD", "--metadata-json", str(meta_path), "--now", "2026-12-02T00:00:00Z"],
        capture_output=True, text=True, check=False,
      )
      self.assertEqual(cp.returncode, 0, cp.stderr)
      self.assertIn("2 new CI package version(s)", cp.stdout)
