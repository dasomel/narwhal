import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

LIB = pathlib.Path(__file__).resolve().parents[1] / 'lib'


class UpgradeDigestCliTests(unittest.TestCase):
    def run_verifier(self, digest, without_site=False):
        manifest = json.loads((LIB / 'upgrade-bundle-v1.1.0.json').read_text())
        manifest['artifacts'][0]['digest'] = digest
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / 'manifest.json'
            path.write_text(json.dumps(manifest))
            command = [sys.executable]
            if without_site:
                command.append('-S')
            command += [str(LIB / 'verify-upgrade-bundle.py'), '--manifest', str(path)]
            return subprocess.run(command, capture_output=True, text=True)

    def test_correct_algorithm_widths_pass(self):
        for prefix, width in [('sha256:', 64), ('sha512:', 128)]:
            for without_site in [False, True]:
                with self.subTest(prefix=prefix, without_site=without_site):
                    result = self.run_verifier(prefix + 'a' * width, without_site)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrong_algorithm_widths_fail_with_or_without_jsonschema(self):
        for prefix, width in [('sha256:', 65), ('sha256:', 128), ('sha512:', 64), ('sha512:', 127)]:
            for without_site in [False, True]:
                with self.subTest(prefix=prefix, width=width, without_site=without_site):
                    result = self.run_verifier(prefix + 'a' * width, without_site)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertNotIn('Traceback', result.stderr)

    def test_schema_violations_are_rejected_without_jsonschema(self):
        """narwhal#953 (D26): the same stdlib validator runs with or without jsonschema (-S hides site-packages)."""
        mutations = {
            'schema_version': lambda m: m.update(schema_version='2.0'),
            'promotion_stage': lambda m: m.update(promotion_stage='bogus'),
            'created_at': lambda m: m.update(created_at='yesterday'),
            'bundle_id': lambda m: m.update(bundle_id=''),
            'artifact_type': lambda m: m['artifacts'][0].update(artifact_type='bogus'),
            'size_bytes': lambda m: m['artifacts'][0].update(size_bytes=-1),
            'checksums': lambda m: m['artifacts'][0].update(checksums={'a': 1}),
            'provenance': lambda m: m.update(provenance={}),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                manifest = json.loads((LIB / 'upgrade-bundle-v1.1.0.json').read_text())
                mutate(manifest)
                with tempfile.TemporaryDirectory() as tmp:
                    path = pathlib.Path(tmp) / 'manifest.json'
                    path.write_text(json.dumps(manifest))
                    result = subprocess.run(
                        [sys.executable, '-S', str(LIB / 'verify-upgrade-bundle.py'), '--manifest', str(path)],
                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('Schema violation at $', result.stderr)

    def test_unusable_schema_fails_closed(self):
        schema = json.loads((LIB.parents[2] / 'schemas' / 'upgrade-bundle-1.0.schema.json').read_text())
        schema['properties']['bundle_id']['maxLength'] = 3
        with tempfile.TemporaryDirectory() as tmp:
            odd = pathlib.Path(tmp) / 'schema.json'
            odd.write_text(json.dumps(schema))
            result = subprocess.run(
                [sys.executable, '-S', str(LIB / 'verify-upgrade-bundle.py'), '--schema', str(odd)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('Schema unusable', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def test_malformed_digests_fail_cleanly(self):
        for value in [None, [], 'md5:' + 'a' * 32, 'sha256:' + 'g' * 64, 'sha256:' + 'a' * 64 + '\n']:
            with self.subTest(value=value):
                result = self.run_verifier(value, True)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__':
    unittest.main()
