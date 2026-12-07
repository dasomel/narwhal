import datetime
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

LIB = pathlib.Path(__file__).resolve().parents[1] / 'lib'


class UpgradeLicenseGateCliTests(unittest.TestCase):
    @staticmethod
    def _manifest(age_days=0):
        manifest = json.loads((LIB / 'upgrade-bundle-v1.1.0.json').read_text())
        ts = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=age_days)
        manifest['created_at'] = ts.strftime('%Y-%m-%dT%H:%M:%SZ')
        return manifest

    def run_verifier(self, license_value):
        manifest = self._manifest()
        manifest['artifacts'][0]['license'] = license_value
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / 'manifest.json'
            path.write_text(json.dumps(manifest))
            return subprocess.run([sys.executable, str(LIB / 'verify-upgrade-bundle.py'), '--manifest', str(path)],
                                  capture_output=True, text=True)

    def test_approved_license_passes(self):
        for value in ['Apache-2.0', 'MIT', 'curl', 'AGPL-3.0']:
            with self.subTest(license=value):
                result = self.run_verifier(value)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_unreviewed_license_fails_closed(self):
        for value in ['UNKNOWN', 'NOASSERTION', 'LicenseRef-Custom', 'MIT OR Apache-2.0']:
            with self.subTest(license=value):
                result = self.run_verifier(value)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn('needs review', result.stderr)

    def test_forbidden_and_blank_licenses_remain_rejected(self):
        for value in ['SSPLv1', 'BUSL-1.1', 'MIT OR SSPLv1', '(Apache-2.0 AND RSALv2)', '', '   ']:
            with self.subTest(license=value):
                result = self.run_verifier(value)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn('Traceback', result.stderr)

    def test_malformed_licenses_fail_with_diagnostic(self):
        for value in [None, 123, [], {}]:
            with self.subTest(license=value):
                result = self.run_verifier(value)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn('Traceback', result.stderr)

    def test_real_promotion_rejects_unknown_before_changing_previous_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = pathlib.Path(tmp)
            root = bundle / 'upgrade-bundle'
            staged = root / 'staged'
            promoted = root / 'promoted'
            staged.mkdir(parents=True)
            promoted.mkdir()
            sentinel = promoted / 'existing-evidence.txt'
            sentinel.write_text('existing approved bundle')
            manifest = self._manifest()
            manifest['artifacts'][0]['license'] = 'UNKNOWN'
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            command = ['bash', str(LIB / 'promote-upgrade-bundle.sh'), '--bundle', str(bundle),
                       '--approved-by', 'local-regression-fixture', '--allow-missing-sbom']
            denied = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0, denied.stdout)
            self.assertIn('needs review', denied.stderr)
            self.assertEqual(sentinel.read_text(), 'existing approved bundle')
            self.assertFalse((root / 'promoted-previous').exists())
            self.assertFalse((root / 'promotion-log.jsonl').exists())
            # The same real promotion entrypoint retains its approved path.
            manifest['artifacts'][0]['license'] = 'Apache-2.0'
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            allowed = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(allowed.returncode, 0, allowed.stderr)
            evidence = json.loads((promoted / 'upgrade-bundle.json').read_text())
            self.assertEqual(evidence['promotion_stage'], 'production')
            self.assertEqual((root / 'promoted-previous/existing-evidence.txt').read_text(),
                             'existing approved bundle')
            log = json.loads((root / 'promotion-log.jsonl').read_text())
            self.assertEqual(log['action'], 'promote')
            self.assertEqual(log['approved_by'], 'local-regression-fixture')
            self.assertEqual(log['sbom_verification'], 'skipped')  # D6: the opt-out is on the record

    def test_promotion_without_staged_sbom_is_blocked_by_default(self):
        # D6: deleting the staged SBOM/evidence must not turn verification off.
        with tempfile.TemporaryDirectory() as tmp:
            bundle = pathlib.Path(tmp)
            root = bundle / 'upgrade-bundle'
            staged = root / 'staged'
            staged.mkdir(parents=True)
            (staged / 'upgrade-bundle.json').write_text(json.dumps(self._manifest()))
            command = ['bash', str(LIB / 'promote-upgrade-bundle.sh'), '--bundle', str(bundle),
                       '--approved-by', 'local-regression-fixture']
            denied = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0, denied.stdout)
            self.assertFalse((root / 'promoted').exists())
            self.assertFalse((root / 'promotion-log.jsonl').exists())
            # Staged SBOMs that lose one member (evidence deleted) still block.
            repo_root = LIB.parents[2]
            subprocess.run([
                sys.executable, str(LIB / 'build_sbom.py'), '--from-repo', str(repo_root),
                '--arch', 'amd64', '--commit', 'a' * 40,
                '--output', str(staged / 'sbom.cdx.json'), '--spdx-output', str(staged / 'sbom.spdx.json'),
                '--evidence-output', str(staged / 'sbom-evidence.json'), '--write-checksums',
            ], check=True, capture_output=True)
            manifest = self._manifest()
            manifest['artifacts'][-1]['checksums'] = {
                n: hashlib.sha256((staged / n).read_bytes()).hexdigest()
                for n in ('sbom.cdx.json', 'sbom.spdx.json')}
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            self.assertEqual(subprocess.run(command, capture_output=True, text=True).returncode, 0)
            shutil.rmtree(root / 'promoted')
            for victim in ('sbom-evidence.json', 'sbom.spdx.json', 'sbom.cdx.json'):
                (staged / victim).unlink()
                gone = subprocess.run(command, capture_output=True, text=True)
                self.assertNotEqual(gone.returncode, 0, f'{victim} deleted but promotion passed')
                self.assertFalse((root / 'promoted').exists())

    def test_real_promotion_rejects_stale_bundle_before_changing_previous_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = pathlib.Path(tmp)
            root = bundle / 'upgrade-bundle'
            staged = root / 'staged'
            promoted = root / 'promoted'
            staged.mkdir(parents=True)
            promoted.mkdir()
            sentinel = promoted / 'existing-evidence.txt'
            sentinel.write_text('existing approved bundle')
            manifest = self._manifest(age_days=91)
            manifest['artifacts'][0]['license'] = 'Apache-2.0'
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            command = ['bash', str(LIB / 'promote-upgrade-bundle.sh'), '--bundle', str(bundle),
                       '--approved-by', 'local-regression-fixture', '--allow-missing-sbom']
            stale = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(stale.returncode, 0, stale.stdout)
            self.assertIn('old (max 90d)', stale.stderr)
            self.assertEqual(sentinel.read_text(), 'existing approved bundle')
            self.assertFalse((root / 'promoted-previous').exists())
            self.assertFalse((root / 'promotion-log.jsonl').exists())

    def test_real_promotion_rejects_compound_forbidden_and_enforces_require_sbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = pathlib.Path(tmp)
            root = bundle / 'upgrade-bundle'
            staged = root / 'staged'
            staged.mkdir(parents=True)
            manifest = self._manifest()
            manifest['artifacts'][0]['license'] = 'MIT OR SSPLv1'
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            command = ['bash', str(LIB / 'promote-upgrade-bundle.sh'), '--bundle', str(bundle),
                       '--approved-by', 'local-regression-fixture', '--require-sbom']
            denied_lic = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(denied_lic.returncode, 0)
            self.assertIn('forbidden', denied_lic.stderr)

            manifest['artifacts'][0]['license'] = 'Apache-2.0'
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            denied_sbom = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(denied_sbom.returncode, 0)
            self.assertIn('sbom_attestation', denied_sbom.stderr)

            # Stage valid SBOMs + evidence matching repo inventory
            repo_root = LIB.parents[2]
            subprocess.run([
                sys.executable, str(LIB / 'build_sbom.py'),
                '--from-repo', str(repo_root),
                '--arch', 'amd64',
                '--commit', 'a' * 40,
                '--output', str(staged / 'sbom.cdx.json'),
                '--spdx-output', str(staged / 'sbom.spdx.json'),
                '--evidence-output', str(staged / 'sbom-evidence.json'),
                '--write-checksums',
            ], check=True, capture_output=True)
            # D5: the manifest must bind the staged SBOM bytes; a manifest without
            # matching checksums is rejected before anything is promoted.
            unbound = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(unbound.returncode, 0)
            self.assertIn('sbom_attestation.checksums lacks', unbound.stderr)
            sums = {n: hashlib.sha256((staged / n).read_bytes()).hexdigest()
                    for n in ('sbom.cdx.json', 'sbom.spdx.json')}
            manifest['artifacts'][-1]['checksums'] = dict(sums, **{'sbom.cdx.json': 'f' * 64})
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            tampered = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(tampered.returncode, 0)
            self.assertIn('does not match the sbom_attestation checksum', tampered.stderr)
            manifest['artifacts'][-1]['checksums'] = sums
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            allowed = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(allowed.returncode, 0, allowed.stderr)
            log = json.loads((root / 'promotion-log.jsonl').read_text().splitlines()[-1])
            self.assertTrue(log.get('policy_version'))
            self.assertTrue(str(log.get('policy_sha256', '')).startswith('sha256:'))
            self.assertIsNone(log.get('license_diff'))  # first promotion: no baseline

            # D4: a second promotion diffs against promoted/ and records the result;
            # a newly forbidden license in the candidate blocks it and leaves promoted/ intact.
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            again = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(again.returncode, 0, again.stderr)
            log = json.loads((root / 'promotion-log.jsonl').read_text().splitlines()[-1])
            self.assertEqual(log['license_diff']['new_forbidden_licenses'], 0)
            self.assertIn('new_copyleft_licenses', log['license_diff'])
            promoted_before = (root / 'promoted' / 'upgrade-bundle.json').read_bytes()
            manifest['artifacts'].append({
                'name': 'late-forbidden', 'version': '1.0.0', 'artifact_type': 'container_image',
                'digest': 'sha256:' + '9' * 64, 'source_ref': 'example.invalid/late:1.0.0',
                'license': 'SSPLv1'})
            (staged / 'upgrade-bundle.json').write_text(json.dumps(manifest))
            blocked = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertEqual((root / 'promoted' / 'upgrade-bundle.json').read_bytes(), promoted_before)


if __name__ == '__main__':
    unittest.main()
