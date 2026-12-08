import copy
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / 'lib/correlate-sbom-vulnerabilities.py'
SPEC = importlib.util.spec_from_file_location('correlation', MODULE_PATH)
correlation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(correlation)


class CorrelationIdentityTests(unittest.TestCase):
    def setUp(self):
        self.component = {
            'type': 'container', 'name': 'registry.test/team/app', 'version': '1.2',
            'hashes': [{'alg': 'SHA-256', 'content': 'a' * 64}],
        }
        self.finding = {
            'artifact_name': 'registry.test/team/app:1.2',
            'target': 'registry.test/team/app:1.2 (debian 12)',
            'pkg_name': 'curl', 'installed_version': '8.1',
        }

    def test_exact_image_identity(self):
        self.assertTrue(correlation.match_vuln_to_component(self.finding, self.component))

    def test_missing_artifact_name_does_not_match_every_target(self):
        self.finding.update(artifact_name='', target='registry.test/team/other:1.2 (debian 12)')
        self.assertFalse(correlation.match_vuln_to_component(self.finding, self.component))

    def test_image_prefix_collision(self):
        self.finding.update(artifact_name='registry.test/team/app-extra:1.2', target='app-extra')
        self.assertFalse(correlation.match_vuln_to_component(self.finding, self.component))

    def test_other_image_version(self):
        self.finding.update(artifact_name='registry.test/team/app:1.3', target='registry.test/team/app:1.3 (debian 12)')
        self.assertFalse(correlation.match_vuln_to_component(self.finding, self.component))

    def test_conflicting_digest_overrides_matching_name(self):
        self.finding['repo_digests'] = ['registry.test/team/app@sha256:' + 'b' * 64]
        self.assertFalse(correlation.match_vuln_to_component(self.finding, self.component))

    def test_exact_digest_supports_mirrored_image(self):
        self.finding.update(artifact_name='mirror.test/app:1.2', target='mirror.test/app:1.2')
        self.finding['repo_digests'] = ['mirror.test/app@sha256:' + 'a' * 64]
        self.assertTrue(correlation.match_vuln_to_component(self.finding, self.component))

    def test_digest_prefix_does_not_match(self):
        self.finding.update(artifact_name='other', target='other', image_id='sha256:' + 'a' * 65)
        self.assertFalse(correlation.match_vuln_to_component(self.finding, self.component))

    def test_image_configuration_id_is_not_manifest_digest(self):
        self.finding['image_id'] = 'sha256:' + 'b' * 64
        self.assertTrue(correlation.match_vuln_to_component(self.finding, self.component))

    def test_package_version_is_required(self):
        self.component = {'type': 'library', 'name': 'curl', 'version': '8.2'}
        self.assertFalse(correlation.match_vuln_to_component(self.finding, self.component))
        self.component['version'] = '8.1'
        self.assertTrue(correlation.match_vuln_to_component(self.finding, self.component))

    def test_empty_component_identity_never_matches(self):
        self.assertFalse(correlation.match_vuln_to_component(self.finding, {}))


class CorrelationCliTests(unittest.TestCase):
    def test_report_isolates_unrelated_components_and_strict_gate(self):
        lib = MODULE_PATH.parent
        sbom = json.loads((lib / 'sample-sbom.cdx.json').read_text())
        report = json.loads((lib / 'sample-trivy-report.json').read_text())
        unrelated = copy.deepcopy(sbom['components'][0])
        unrelated.update(name='docker.io/library/nginx-extra', version='1.25.3')
        unrelated['hashes'][0]['content'] = 'b' * 64
        unrelated['purl'] = 'pkg:oci/nginx-extra'
        sbom['components'].append(unrelated)
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            sbom_path = directory / 'sbom.json'
            report_path = directory / 'report.json'
            sbom_path.write_text(json.dumps(sbom))
            report_path.write_text(json.dumps(report))
            command = [sys.executable, str(MODULE_PATH), '--sbom', str(sbom_path),
                       '--trivy-report', str(report_path), '--json']
            run = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            components = json.loads(run.stdout)['components']
            self.assertEqual(len(components[0]['vulnerabilities']), 2)
            self.assertEqual(components[1]['vulnerabilities'], [])
            strict = subprocess.run(command + ['--strict'], capture_output=True, text=True)
            self.assertEqual(strict.returncode, 1, strict.stderr)
            # With only the unrelated component, false joins must not trip the gate.
            sbom['components'] = [unrelated]
            sbom_path.write_text(json.dumps(sbom))
            clean = subprocess.run(command + ['--strict'], capture_output=True, text=True)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertEqual(json.loads(clean.stdout)['components'][0]['vulnerabilities'], [])

    def test_orphan_findings_reported_and_fail_closed_with_flag(self):
        lib = MODULE_PATH.parent
        sbom = json.loads((lib / 'sample-sbom.cdx.json').read_text())
        report = json.loads((lib / 'sample-trivy-report.json').read_text())
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / 'sbom.json').write_text(json.dumps(sbom))
            (d / 'report.json').write_text(json.dumps(report))
            cmd = [sys.executable, str(MODULE_PATH), '--sbom', str(d / 'sbom.json'),
                   '--trivy-report', str(d / 'report.json'), '--json', '--fail-on-orphans']
            ok = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(ok.stdout)['orphan_findings'], [])
            # A scan of an artifact the SBOM does not inventory is an orphan, never silently dropped.
            report_orphan = copy.deepcopy(report)
            report_orphan['ArtifactName'] = 'docker.io/library/not-in-sbom:9.9'
            report_orphan['Metadata'] = {'RepoDigests': ['docker.io/library/not-in-sbom@sha256:' + 'c' * 64]}
            (d / 'report.json').write_text(json.dumps(report_orphan))
            bad = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1, bad.stderr)
            self.assertIn('match no SBOM component', bad.stderr)
            lenient = subprocess.run(cmd[:-1], capture_output=True, text=True)
            self.assertEqual(lenient.returncode, 0, lenient.stderr)
            self.assertTrue(json.loads(lenient.stdout)['orphan_findings'])
            # An unreadable report is a hard failure too.
            (d / 'report.json').write_text('{not json')
            broken = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(broken.returncode, 0)

    def test_spdx_correlation_and_sbom_sha256_recorded(self):
        lib = MODULE_PATH.parent
        report = json.loads((lib / 'sample-trivy-report.json').read_text())
        spdx = {
            'spdxVersion': 'SPDX-2.3',
            'name': 'narwhal-airgap-bundle-amd64',
            'documentNamespace': 'https://dasomel.github.io/narwhal/spdx/test-' + 'a' * 40,
            'packages': [{
                'SPDXID': 'SPDXRef-Pkg-1-nginx',
                'name': 'docker.io/library/nginx',
                'versionInfo': '1.25.3',
                'licenseConcluded': 'Apache-2.0',
                'licenseDeclared': 'Apache-2.0',
                'checksums': [{
                    'algorithm': 'SHA256',
                    'checksumValue': '7f8d6262ad0086c07a3c3e80004d8058223ec7b25bf35b7e28b8a531d0fa4476',
                }],
                'externalRefs': [{
                    'referenceCategory': 'PACKAGE-MANAGER',
                    'referenceType': 'purl',
                    'referenceLocator': 'pkg:oci/nginx?repository_url=docker.io/library/nginx&tag=1.25.3',
                }],
                'comment': 'commit_sha=' + 'a' * 40 + '; workflow_run_id=12345',
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            spdx_path = d / 'sbom.spdx.json'
            report_path = d / 'report.json'
            spdx_path.write_text(json.dumps(spdx))
            report_path.write_text(json.dumps(report))
            res = subprocess.run([
                sys.executable, str(MODULE_PATH),
                '--sbom', str(spdx_path),
                '--trivy-report', str(report_path),
                '--json',
            ], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            doc = json.loads(res.stdout)
            self.assertTrue(doc['sbom_sha256'].startswith('sha256:'))
            self.assertEqual(len(doc['components'][0]['vulnerabilities']), 2)

    def test_correlation_schema_is_enforced_without_jsonschema(self):
        """narwhal#953 (D26): the stdlib validator checks nested keys and formats; -S hides site-packages."""
        lib = MODULE_PATH.parent
        schema_path = lib.parents[2] / 'schemas' / 'sbom-correlation-1.0.schema.json'
        good = {
            'schema_version': '1.0', 'correlation_id': 'c', 'generated_at': '2026-12-08T00:00:00Z',
            'source_commit_sha': 'a' * 40,
            'components': [{'name': 'n', 'version': '1', 'purl': 'pkg:x/n', 'artifact_digest': None,
                            'vulnerabilities': [{'vulnerability_id': 'CVE-1', 'severity': 'HIGH', 'pkg_name': 'p'}]}],
        }
        mutations = {
            'generated_at': lambda d: d.update(generated_at='not-a-time'),
            'severity': lambda d: d['components'][0]['vulnerabilities'][0].update(severity='BAD'),
            'digest': lambda d: d['components'][0].update(artifact_digest='md5:abc'),
            'sbom_sha256': lambda d: d.update(sbom_sha256='sha256:xyz'),
            'components': lambda d: d.update(components=[]),
            'nested required': lambda d: d['components'][0].pop('purl'),
        }
        code = (
            "import sys, json, importlib.util as u\n"
            "s = u.spec_from_file_location('c', sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m)\n"
            "doc = json.load(open(sys.argv[2])); schema = json.load(open(sys.argv[3]))\n"
            "print(json.dumps(m.validate_correlation_schema(doc, schema)))\n"
        )
        def errors(doc, schema=schema_path):
            with tempfile.TemporaryDirectory() as tmp:
                doc_path = pathlib.Path(tmp) / 'doc.json'
                doc_path.write_text(json.dumps(doc))
                run = subprocess.run([sys.executable, '-S', '-c', code, str(MODULE_PATH), str(doc_path), str(schema)],
                                     capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            return json.loads(run.stdout)
        self.assertEqual(errors(good), [])
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                doc = copy.deepcopy(good)
                mutate(doc)
                self.assertTrue(errors(doc), name)
        with tempfile.TemporaryDirectory() as tmp:
            odd = json.loads(schema_path.read_text())
            odd['properties']['correlation_id']['maxLength'] = 3
            odd_path = pathlib.Path(tmp) / 'schema.json'
            odd_path.write_text(json.dumps(odd))
            self.assertTrue(any('Schema unusable' in e for e in errors(good, odd_path)))


if __name__ == '__main__':
    unittest.main()
