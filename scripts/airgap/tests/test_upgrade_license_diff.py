import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / 'lib/diff-upgrade-bundle.py'
SPEC = importlib.util.spec_from_file_location('upgrade_license_diff', MODULE_PATH)
upgrade_diff = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(upgrade_diff)


def artifact(license_id):
    return {'name': 'app', 'version': '1.0', 'digest': 'sha256:' + 'a' * 64,
            'artifact_type': 'image', 'license': license_id, 'source_ref': 'app'}


class UpgradeLicenseCliTests(unittest.TestCase):
    def test_license_only_change_is_updated(self):
        diff = upgrade_diff.generate_diff({'artifacts': [artifact('Apache-2.0')]},
            {'artifacts': [artifact('SSPLv1')]})
        self.assertEqual(diff['counts']['updated'], 1)
        self.assertEqual(diff['counts']['unchanged'], 0)
        self.assertEqual(diff['updated'][0]['old_license'], 'Apache-2.0')
        self.assertEqual(diff['updated'][0]['new_license'], 'SSPLv1')
        self.assertEqual(diff['updated'][0]['license'], 'SSPLv1')

    def test_same_license_keeps_unchanged_semantics(self):
        diff = upgrade_diff.generate_diff({'artifacts': [artifact('Apache-2.0')]},
            {'artifacts': [artifact('Apache-2.0')]})
        self.assertEqual(diff['counts']['updated'], 0)
        self.assertEqual(diff['counts']['unchanged'], 1)

    def test_cli_json_and_text_export_license_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            current = directory / 'current.json'
            candidate = directory / 'candidate.json'
            current.write_text(json.dumps({'artifacts': [artifact('Apache-2.0')]}))
            candidate.write_text(json.dumps({'artifacts': [artifact('SSPLv1')]}))
            command = [sys.executable, str(MODULE_PATH), '--current', str(current), '--new', str(candidate)]
            result = subprocess.run(command + ['--json'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['updated'][0]['new_license'], 'SSPLv1')
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('license Apache-2.0 -> SSPLv1', result.stdout)
            strict = subprocess.run(command + ['--fail-on-forbidden'], capture_output=True, text=True)
            self.assertEqual(strict.returncode, 1, strict.stdout)
            self.assertIn('POLICY VIOLATION', strict.stdout)

    def test_diff_flags_new_copyleft_and_compound_forbidden_licenses(self):
        current = {'artifacts': [
            artifact('Apache-2.0'),
            {'name': 'existing-copyleft', 'version': '1.0', 'digest': 'sha256:' + 'b' * 64,
             'artifact_type': 'container_image', 'license': 'AGPL-3.0', 'source_ref': 'existing-copyleft'},
        ]}
        candidate = {'artifacts': [
            artifact('AGPL-3.0'),
            {'name': 'existing-copyleft', 'version': '1.0', 'digest': 'sha256:' + 'b' * 64,
             'artifact_type': 'container_image', 'license': 'AGPL-3.0', 'source_ref': 'existing-copyleft'},
            {'name': 'added-gpl', 'version': '1.0', 'digest': 'sha256:' + 'c' * 64,
             'artifact_type': 'container_image', 'license': 'GPL-2.0-only', 'source_ref': 'added-gpl'},
            {'name': 'added-compound-bad', 'version': '1.0', 'digest': 'sha256:' + 'd' * 64,
             'artifact_type': 'container_image', 'license': 'MIT OR SSPLv1', 'source_ref': 'added-compound-bad'},
        ]}
        diff = upgrade_diff.generate_diff(current, candidate)
        self.assertEqual(diff['counts']['new_forbidden_licenses'], 1)
        self.assertEqual(diff['counts']['new_copyleft_licenses'], 2)
        forbidden_names = [x['name'] for x in diff['license_impact']['new_forbidden_licenses']]
        copyleft_names = [x['name'] for x in diff['license_impact']['new_copyleft_licenses']]
        self.assertEqual(forbidden_names, ['added-compound-bad'])
        self.assertEqual(sorted(copyleft_names), ['added-gpl', 'app'])

    def test_diff_supports_cyclonedx_sboms(self):
        sbom_old = {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.5',
            'components': [{'type': 'container', 'name': 'app', 'version': '1.0',
                            'licenses': [{'license': {'id': 'MIT'}}]}],
        }
        sbom_new = {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.5',
            'components': [
                {'type': 'container', 'name': 'app', 'version': '1.1',
                 'licenses': [{'license': {'id': 'MPL-2.0'}}]},
                {'type': 'container', 'name': 'bad', 'version': '1.0',
                 'licenses': [{'expression': 'Apache-2.0 AND RSALv2'}]},
            ],
        }
        diff = upgrade_diff.generate_diff(sbom_old, sbom_new)
        self.assertEqual(diff['counts']['new_copyleft_licenses'], 1)
        self.assertEqual(diff['counts']['new_forbidden_licenses'], 1)

    def test_sbom_diff_keeps_kind_so_chart_and_binary_exceptions_match(self):
        # D13: kind comes from the purl; a library component is a chart only if it is pkg:helm.
        def bom(*components):
            return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'components': list(components)}
        chart = {'type': 'library', 'name': 'cert-manager', 'version': 'v1.20.2', 'purl': 'pkg:helm/cert-manager@v1.20.2'}
        binary = {'type': 'application', 'name': 'helm', 'version': 'v3', 'purl': 'pkg:generic/narwhal-airgap/helm@v3'}
        diff = upgrade_diff.generate_diff(bom(), bom(chart, binary))
        # Both carry approved NOASSERTION exceptions in configs/license-policy.json.
        self.assertEqual(diff['counts']['new_unreviewed_licenses'], 0, diff['license_impact'])
        deb = {'type': 'library', 'name': 'cert-manager', 'version': 'v1.20.2', 'purl': 'pkg:deb/ubuntu/cert-manager@v1.20.2'}
        diff = upgrade_diff.generate_diff(bom(), bom(deb))
        self.assertEqual(diff['counts']['new_unreviewed_licenses'], 1)

    def test_sbom_diff_does_not_collapse_two_versions_of_one_name(self):
        def bom(*versions):
            return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'components': [
                {'type': 'container', 'name': 'app', 'version': v, 'licenses': [{'license': {'id': lic}}]}
                for v, lic in versions]}
        # The old document has two tags of one image; the hidden one must still be diffed.
        diff = upgrade_diff.generate_diff(bom(('1.0', 'MIT'), ('2.0', 'MIT')), bom(('1.0', 'MIT'), ('2.0', 'SSPLv1')))
        self.assertEqual(diff['counts']['new_forbidden_licenses'], 1)
        self.assertEqual(diff['counts']['unchanged'], 1)
        self.assertEqual(diff['counts']['updated'], 1)


if __name__ == '__main__':
    unittest.main()
