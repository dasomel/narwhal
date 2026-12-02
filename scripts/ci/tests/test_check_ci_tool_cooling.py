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

  def test_parses_pip_requirements_with_continuations_and_rejects_unpinned(self):
    req = "\n".join([
      "# comment",
      "attrs==26.1.0 --hash=sha256:aaa",
      "JSON_Schema[format]==4.25.1 \\",
      "    --hash=sha256:bbb \\",
      "    --hash=sha256:ccc",
    ])
    self.assertEqual(
      module.parse_pip_requirements(req),
      {("pip", "attrs", "26.1.0"), ("pip", "json-schema", "4.25.1")},
    )
    with self.assertRaises(ValueError):
      module.parse_pip_requirements("jsonschema>=4.25.1\n")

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
      pip_file.write_text("jsonschema==4.25.0 --hash=sha256:abc\n", encoding="utf-8")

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
      pip_file.write_text("jsonschema==4.25.1 --hash=sha256:def\n", encoding="utf-8")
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
      pip_file.write_text("jsonschema==4.25.2 --hash=sha256:ghi\n", encoding="utf-8")
      cp = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), "--base", "HEAD", "--metadata-json", str(meta_path), "--now", "2026-12-02T00:00:00Z"],
        capture_output=True, text=True, check=False,
      )
      self.assertEqual(cp.returncode, 0, cp.stderr)
      self.assertIn("2 new CI package version(s)", cp.stdout)
