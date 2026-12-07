"""narwhal#53 round 3 (D14): vendored third-party charts reach the SBOM; dependency parser regressions."""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

LIB = pathlib.Path(__file__).resolve().parents[1] / "lib"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
vc = SourceFileLoader("vendored_charts", str(LIB / "vendored_charts.py")).load_module()

ZERO_COLUMN = """apiVersion: v2
dependencies:
- alias: nginx
  condition: nginx.enabled
  name: ingress-nginx
  repository: https://kubernetes.github.io/ingress-nginx
  version: 4.13.3
- condition: kong.enabled
  name: kong
  repository: https://charts.konghq.com
  version: "2.52.0" # pinned
description: x
name: umbrella
sources:
- https://example.invalid/umbrella
version: 1.0.0
"""

INDENTED = """apiVersion: v2
name: umbrella
version: 1.0.0
dependencies:
  - name: common
    repository: https://charts.bitnami.com/bitnami
    tags:
      - bitnami-common
    version: 2.x.x
  - name: other
    version: '3.1.0'
home: https://example.invalid
"""


class ParserTests(unittest.TestCase):
    def test_zero_column_list_style(self):
        info = vc.parse_chart_yaml(ZERO_COLUMN)
        self.assertEqual((info["name"], info["version"]), ("umbrella", "1.0.0"))
        self.assertEqual([(d["name"], d["version"]) for d in info["dependencies"]],
                         [("ingress-nginx", "4.13.3"), ("kong", "2.52.0")])

    def test_indented_list_style_with_nested_tag_list(self):
        info = vc.parse_chart_yaml(INDENTED)
        self.assertEqual([(d["name"], d["version"]) for d in info["dependencies"]],
                         [("common", "2.x.x"), ("other", "3.1.0")])

    def test_chart_without_dependencies(self):
        info = vc.parse_chart_yaml("apiVersion: v2\nname: a\nversion: 0.1.0\n")
        self.assertEqual(info["dependencies"], [])


class VendoredDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)

    def write(self, rel, text):
        path = self.root / "gitops" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_subcharts_resolve_to_their_vendored_version_and_first_party_is_skipped(self):
        self.write("charts/umbrella/Chart.yaml", ZERO_COLUMN)
        self.write("charts/umbrella/charts/ingress-nginx/Chart.yaml", "name: ingress-nginx\nversion: 4.13.3\n")
        self.write("charts/umbrella/charts/kong/Chart.yaml", "name: kong\nversion: 2.52.0\n")
        self.write("charts/narwhal-apps/Chart.yaml", "apiVersion: v2\nname: narwhal-apps\nversion: 0.1.0\n")
        self.assertEqual(vc.vendored_charts(self.root),
                         [("ingress-nginx", "4.13.3"), ("kong", "2.52.0"), ("umbrella", "1.0.0")])

    def test_root_chart_without_upstream_metadata_is_still_third_party(self):
        # D20: no home/sources/dependencies must not read as first-party
        self.write("charts/bare-upstream/Chart.yaml", "apiVersion: v2\nname: bare-upstream\nversion: 3.0.0\n")
        self.write("charts/narwhal-apps/Chart.yaml", "apiVersion: v2\nname: narwhal-apps\nversion: 0.1.0\n")
        self.write("charts/narwhal-platform/Chart.yaml", "apiVersion: v2\nname: narwhal-platform\nversion: 0.1.0\n")
        self.assertEqual(vc.vendored_charts(self.root), [("bare-upstream", "3.0.0")])

    def test_flow_style_dependencies_fail_closed(self):
        self.write("charts/u/Chart.yaml", "name: u\nversion: 1.0.0\ndependencies: [{name: kong, version: 1}]\n")
        with self.assertRaisesRegex(ValueError, "flow-style"):
            vc.vendored_charts(self.root)

    def test_requirements_yaml_fails_closed(self):
        self.write("charts/u/Chart.yaml", "apiVersion: v1\nname: u\nversion: 1.0.0\n")
        self.write("charts/u/requirements.yaml", "dependencies:\n- name: kong\n  version: 1\n")
        with self.assertRaisesRegex(ValueError, "requirements.yaml"):
            vc.vendored_charts(self.root)

    def test_packaged_subchart_not_declared_fails_closed(self):
        self.write("charts/u/Chart.yaml", "apiVersion: v2\nname: u\nversion: 1.0.0\n")
        self.write("charts/u/charts/mystery-1.2.3.tgz", "x")
        with self.assertRaisesRegex(ValueError, "mystery-1.2.3.tgz"):
            vc.vendored_charts(self.root)

    def test_first_party_chart_is_validated_but_excluded_from_the_result(self):
        # D22 (#953 M1/M2): a remote dependency on a first-party chart must not vanish silently
        self.write("charts/narwhal-platform/Chart.yaml",
                   "apiVersion: v2\nname: narwhal-platform\nversion: 0.1.0\ndependencies:\n- name: redis\n  version: 20.1.0\n")
        with self.assertRaisesRegex(ValueError, "redis"):
            vc.vendored_charts(self.root)
        self.write("charts/narwhal-platform/Chart.yaml", "apiVersion: v1\nname: narwhal-platform\nversion: 0.1.0\n")
        self.write("charts/narwhal-platform/requirements.yaml", "dependencies: []\n")
        with self.assertRaisesRegex(ValueError, "requirements.yaml"):
            vc.vendored_charts(self.root)
        (self.root / "gitops/charts/narwhal-platform/requirements.yaml").unlink()
        self.write("charts/narwhal-platform/charts/redis-20.1.0.tgz", "x")
        with self.assertRaisesRegex(ValueError, "redis-20.1.0.tgz"):
            vc.vendored_charts(self.root)

    def test_first_party_is_decided_by_path_not_name(self):
        # D22 (#953 M3): an upstream chart that merely reuses a first-party name is inventoried
        self.write("vendor/x/Chart.yaml", "apiVersion: v2\nname: narwhal-platform\nversion: 9.9.9\n")
        self.assertEqual(vc.vendored_charts(self.root), [("narwhal-platform", "9.9.9")])
        # directory name must match too
        self.write("charts/other-dir/Chart.yaml", "apiVersion: v2\nname: narwhal-apps\nversion: 1.0.0\n")
        self.assertIn(("narwhal-apps", "1.0.0"), vc.vendored_charts(self.root))

    def test_tgz_with_declared_prefix_is_rejected(self):
        # D22 (#953 M4): `kong-extra-9.9.9.tgz` used to pass as a prefix match of declared `kong`
        self.write("charts/umbrella/Chart.yaml", "apiVersion: v2\nname: umbrella\nversion: 1.0.0\ndependencies:\n- name: kong\n  version: 2.52.0\n")
        self.write("charts/umbrella/charts/kong/Chart.yaml", "name: kong\nversion: 2.52.0\n")
        self.write("charts/umbrella/charts/kong-extra-9.9.9.tgz", "x")
        with self.assertRaisesRegex(ValueError, "kong-extra-9.9.9.tgz"):
            vc.vendored_charts(self.root)

    def test_declared_but_not_vendored_dependency_fails_closed(self):
        self.write("charts/umbrella/Chart.yaml", ZERO_COLUMN)
        self.write("charts/umbrella/charts/kong/Chart.yaml", "name: kong\nversion: 2.52.0\n")
        with self.assertRaisesRegex(ValueError, "ingress-nginx"):
            vc.vendored_charts(self.root)

    def test_repo_vendored_set_includes_the_whole_dashboard_chain(self):
        found = dict(vc.vendored_charts(REPO_ROOT))
        for name, version in (("kubernetes-dashboard", "7.14.0"), ("kong", "2.52.0"), ("postgresql", "11.9.13"),
                              ("common", "2.0.4")):
            self.assertEqual(found.get(name), version, name)

    def test_repo_sbom_carries_every_vendored_chart_with_a_license(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            res = subprocess.run([
                sys.executable, str(LIB / "build_sbom.py"), "--from-repo", str(REPO_ROOT), "--arch", "amd64",
                "--commit", "a" * 40, "--policy", str(REPO_ROOT / "configs" / "license-policy.json"),
                "--output", str(out / "c.json"), "--spdx-output", str(out / "s.json"),
                "--evidence-output", str(out / "e.json"), "--write-checksums",
            ], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            comps = {(c["name"], c["version"]): c for c in json.loads((out / "c.json").read_text())["components"]
                     if c["purl"].startswith("pkg:helm/")}
            for key in vc.vendored_charts(REPO_ROOT):
                self.assertIn(key, comps)
                self.assertEqual(comps[key]["licenses"], [{"license": {"id": "Apache-2.0"}}], key)


if __name__ == "__main__":
    unittest.main()
