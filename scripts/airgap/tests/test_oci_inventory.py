import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_oci_layout import AIRGAP, GATE, IMG, OCI_INDEX, VERIFIER, Layout

OTHER = 'docker.io/x/z:2'
SAVE = AIRGAP / '02-save-images.sh'
# Offline skopeo stand-in: `copy ... <src> oci:<dir>:latest` writes a tiny valid layout seeded by <src>.
SKOPEO_STUB = '''#!/usr/bin/env python3
import hashlib, json, os, sys
a = sys.argv[1:]
if a[0] == '--version':
    print('skopeo version 9.9'); sys.exit(0)
src, dest = a[-2], a[-1]
if dest.startswith('docker-archive:'):
    open(dest.split(':')[1], 'wb').write(b'tar'); sys.exit(0)
d = dest[len('oci:'):].rsplit(':', 1)[0]
os.makedirs(d + '/blobs/sha256', exist_ok=True)
open(d + '/oci-layout', 'w').write('{"imageLayoutVersion":"1.0.0"}')
def put(data, media):
    h = hashlib.sha256(data).hexdigest()
    open(d + '/blobs/sha256/' + h, 'wb').write(data)
    return {'mediaType': media, 'digest': 'sha256:' + h, 'size': len(data)}
cfg = put(json.dumps({'os': 'linux', 'src': src}).encode(), 'application/vnd.oci.image.config.v1+json')
lay = put(b'layer', 'application/vnd.oci.image.layer.v1.tar')
m = put(json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                    'config': cfg, 'layers': [lay]}).encode(), 'application/vnd.oci.image.manifest.v1+json')
m['annotations'] = {'org.opencontainers.image.ref.name': 'latest'}
open(d + '/index.json', 'w').write('{}' if 'broken' in src else json.dumps({'schemaVersion': 2, 'manifests': [m]}))
'''


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.b = pathlib.Path(self._tmp.name)
        self.inv = self.b / 'images.digests.json'

    def saved(self, images=(IMG,)):
        """Lay out + save-time inventory, the way 02 does it."""
        shutil.rmtree(self.b / 'oci', ignore_errors=True)
        for img in images:
            lay = Layout(self.b, img)
            lay.index(lay.image()[0])
        (self.b / 'manifest.txt').write_text('\n'.join(images) + '\n')
        r = self.run_py('--images', str(self.b / 'manifest.txt'), '--inventory-out', str(self.inv),
                        '--platform', 'linux/arm64', '--tool', 'skopeo version 9.9')
        self.assertEqual(r.returncode, 0, r.stderr)

    def run_py(self, *extra):
        return subprocess.run([sys.executable, '-I', str(VERIFIER), '--bundle', str(self.b), *extra],
                              capture_output=True, text=True)

    def verify(self, images=(IMG,)):
        (self.b / 'list.txt').write_text('\n'.join(images) + '\n')
        return self.run_py('--images', str(self.b / 'list.txt'), '--manifest', str(self.b / 'manifest.txt'),
                           '--inventory', str(self.inv))

    def rewrite(self, fn):
        doc = json.loads(self.inv.read_text())
        fn(doc)
        self.inv.write_text(json.dumps(doc))

    def assertRejected(self, needle, images=(IMG,)):
        r = self.verify(images)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(needle, r.stderr)
        self.assertNotIn('Traceback', r.stderr)

    def test_writer_is_deterministic_sorted_and_verifies(self):
        self.saved((OTHER, IMG))
        first = self.inv.read_bytes()
        doc = json.loads(first)
        self.assertEqual([e['image'] for e in doc['images']], [IMG, OTHER])
        e = doc['images'][0]
        self.assertEqual((e['layout'], e['platforms'], e['collapsed_to'], doc['tool']),
                         ('oci/docker.io_x_y_1', 'single-platform', 'linux/arm64', 'skopeo version 9.9'))
        self.saved((IMG, OTHER))
        self.assertEqual(self.inv.read_bytes(), first)
        r = self.verify((IMG, OTHER))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('saved-digest inventory', r.stderr)

    def test_absent_inventory_fails_closed_with_regeneration_hint(self):
        self.saved()
        self.inv.unlink()
        self.assertRejected('re-saved with 02-save-images.sh')

    def test_symlinked_inventory_is_rejected(self):
        self.saved()
        real = self.b / 'real.json'
        real.write_bytes(self.inv.read_bytes())
        self.inv.unlink()
        self.inv.symlink_to(real)
        self.assertRejected('inventory missing or not a regular file')

    def test_malformed_inventories_are_rejected(self):
        self.saved((IMG, OTHER))
        good = self.inv.read_text()

        def entry(**kw):
            return lambda d: d['images'][0].update(kw)
        cases = [
            ('{not json', 'not valid JSON'),
            ('[]', 'exactly schema, tool, images'),
            (None, 'unknown-field', lambda d: d.update(extra=1), 'exactly schema, tool, images'),
            (None, 'schema', lambda d: d.update(schema='v0'), 'is not narwhal-airgap-image-digests/v1'),
            (None, 'tool', lambda d: d.update(tool=' '), 'tool must be'),
            (None, 'images', lambda d: d.update(images={}), 'not a list'),
            (None, 'entry-field', entry(extra=1), 'exactly'),
            (None, 'digest', entry(digest='sha256:' + 'A' * 64), 'malformed digest'),
            (None, 'layout', entry(layout='oci/elsewhere'), 'is not oci/docker.io_x_y_1'),
            (None, 'platforms', entry(platforms='all'), 'unknown platforms'),
            (None, 'collapsed', entry(collapsed_to=None), 'is not <os>/<arch>'),
            (None, 'collapsed-bad', entry(collapsed_to='x'), 'is not <os>/<arch>'),
            (None, 'unsorted', lambda d: d['images'].reverse(), 'out of sorted order'),
            (None, 'duplicate', lambda d: d['images'].append(dict(d['images'][-1])), 'out of sorted order'),
        ]
        for case in cases:
            with self.subTest(case=case[1] if case[0] is None else case[0][:12]):
                if case[0] is None:
                    self.inv.write_text(good)
                    self.rewrite(case[2])
                    needle = case[3]
                else:
                    self.inv.write_text(case[0])
                    needle = case[1]
                self.assertRejected(needle, (IMG, OTHER))
        self.inv.write_text(good.replace('"digest"', '"digest": "x", "digest"', 1))
        self.assertRejected('not valid JSON', (IMG, OTHER))

    def test_collapsed_to_must_be_null_for_preserved_index(self):
        self.saved()
        self.rewrite(lambda d: d['images'][0].update(platforms='full-index-preserved'))
        self.assertRejected('collapsed_to must be null')

    def test_image_without_inventory_entry_is_rejected(self):
        self.saved()
        lay = Layout(self.b, OTHER)
        lay.index(lay.image()[0])
        (self.b / 'manifest.txt').write_text(IMG + '\n' + OTHER + '\n')
        self.assertRejected(f'{OTHER}: no entry in the digest inventory')
        # images.txt-only ref (not in manifest.txt) is rejected the same way
        (self.b / 'manifest.txt').write_text(IMG + '\n')
        self.assertRejected(f'{OTHER}: no entry in the digest inventory', (IMG, OTHER))

    def test_inventoried_image_outside_the_lists_is_still_verified(self):
        self.saved((IMG, OTHER))
        (self.b / 'manifest.txt').write_text(IMG + '\n')
        self.assertEqual(self.verify().returncode, 0)
        lay = Layout.__new__(Layout)
        lay.dir = self.b / 'oci' / 'docker.io_x_z_2'
        # D1: select a hashed descriptor; layers are size-only checked. One index
        # read avoids filesystem order dependence; use its config if this changes.
        top = json.loads((lay.dir / 'index.json').read_text())['manifests'][0]
        blob = lay.blob(top)
        blob.write_bytes(b'x' * blob.stat().st_size)
        self.assertRejected('hashes to sha256')

    def test_two_images_sharing_one_layout_directory_are_rejected(self):
        self.saved()
        twin = 'docker.io_x/y:1'  # same oci/ directory name as IMG after normalization
        self.rewrite(lambda d: d['images'].append(dict(d['images'][0], image=twin)))
        self.assertRejected('same layout directory')

    def test_unlisted_layout_and_stray_entries_are_rejected(self):
        self.saved()
        Layout(self.b, OTHER)
        self.assertRejected('oci/docker.io_x_z_2: layout not recorded')
        (self.b / 'oci' / 'docker.io_x_z_2').rename(self.b / 'elsewhere')
        (self.b / 'oci' / 'docker.io_x_z_2').symlink_to(self.b / 'elsewhere')
        self.assertRejected('not a real directory')
        (self.b / 'oci' / 'docker.io_x_z_2').unlink()
        (self.b / 'oci' / 'README').write_text('x')
        self.assertRejected('oci/README: not a real directory')

    def swap_in(self, build):
        """Replace the saved layout with another, internally consistent one."""
        with tempfile.TemporaryDirectory() as scratch:
            lay = Layout(pathlib.Path(scratch), IMG)
            top = build(lay)
            lay.index(top)
            shutil.rmtree(self.b / 'oci' / 'docker.io_x_y_1')
            shutil.copytree(lay.dir, self.b / 'oci' / 'docker.io_x_y_1')
        return top

    def test_digest_mismatch_with_self_consistent_swapped_layout_is_rejected(self):
        self.saved()

        def build(lay):
            config = lay.put(b'{"os":"linux","other":1}', 'application/vnd.oci.image.config.v1+json')
            layer = lay.put(b'other-layer', 'application/vnd.oci.image.layer.v1.tar')
            doc = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                   'config': config, 'layers': [layer]}
            return lay.put(json.dumps(doc).encode(), 'application/vnd.oci.image.manifest.v1+json')
        self.swap_in(build)
        self.assertEqual(self.run_py('--images', str(self.b / 'manifest.txt')).returncode, 0)  # self-consistent
        self.assertRejected('!= saved sha256:')

    def test_platform_mode_change_is_rejected(self):
        self.saved()

        def build(lay):
            child = lay.image()[0]
            doc = {'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': [child]}
            return lay.put(json.dumps(doc).encode(), OCI_INDEX)
        top = self.swap_in(build)
        self.rewrite(lambda d: d['images'][0].update(digest=top['digest']))  # digest matches; mode does not
        self.assertRejected('layout is full-index-preserved but saved as single-platform')

    def test_writer_refuses_bad_args_and_broken_layout(self):
        self.saved()
        self.assertEqual(self.run_py('--images', str(self.b / 'manifest.txt'),
                                     '--inventory-out', str(self.inv)).returncode, 2)
        self.assertEqual(self.run_py('--images', str(self.b / 'manifest.txt'), '--inventory', str(self.inv),
                                     '--inventory-out', str(self.inv), '--platform', 'linux/arm64').returncode, 2)
        self.inv.unlink()
        (self.b / 'oci' / 'docker.io_x_y_1' / 'index.json').write_text('{}')
        r = self.run_py('--images', str(self.b / 'manifest.txt'), '--inventory-out', str(self.inv),
                        '--platform', 'linux/arm64')
        self.assertEqual(r.returncode, 1)
        self.assertFalse(self.inv.exists())

    def _test_policy(self) -> pathlib.Path:
        policy = json.loads((AIRGAP.parents[1] / 'configs' / 'license-policy.json').read_text())
        policy['review_exceptions'].append({
            'kind': 'image',
            'artifact': 'docker.io/x/y',
            'license': 'NOASSERTION',
            'reason': 'synthetic OCI inventory test fixture',
            'reviewer': 'test',
            'status': 'approved',
        })
        p = self.b / 'policy.json'
        p.write_text(json.dumps(policy))
        return p

    def _generate_sbom(self, policy_path: pathlib.Path) -> None:
        subprocess.run([
            sys.executable, str(AIRGAP / 'lib' / 'build_sbom.py'),
            '--bundle', str(self.b),
            '--arch', 'arm64',
            '--output', str(self.b / 'sbom.cdx.json'),
            '--spdx-output', str(self.b / 'sbom.spdx.json'),
            '--evidence-output', str(self.b / 'sbom-evidence.json'),
            '--policy', str(policy_path),
            '--commit', 'a' * 40,
            '--write-checksums',
        ], check=True, capture_output=True)

    def test_gate_rejects_missing_inventory_and_accepts_saved_bundle(self):
        self.saved()
        policy_path = self._test_policy()
        self._generate_sbom(policy_path)
        (self.b / 'list.txt').write_text(IMG + '\n')
        (self.b / 'digests.tsv').write_text(f'{IMG}\tsha256:{"b" * 64}\t2026-10-15T00:00:00Z\tcrane\n')
        cmd = ['bash', str(GATE), '--list', str(self.b / 'list.txt'), '--bundle', str(self.b),
               '--digests', str(self.b / 'digests.tsv'), '--policy', str(policy_path)]
        ok = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.inv.unlink()
        bad = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn('INCOMPLETE', bad.stderr)
        self.assertIn('re-saved with 02-save-images.sh', bad.stderr)

    def test_unrecorded_layout_message_names_cause_and_remedy(self):
        self.saved()
        Layout(self.b, OTHER)
        self.assertRejected('left over from an earlier 02 run')
        self.assertRejected('fresh --out')

    def test_gate_fails_on_manifest_only_ghost_ref(self):
        self.saved()
        (self.b / 'list.txt').write_text(IMG + '\n')
        (self.b / 'digests.tsv').write_text(f'{IMG}\tsha256:{"b" * 64}\t2026-10-15T00:00:00Z\tcrane\n')
        (self.b / 'manifest.txt').write_text(IMG + '\nghcr.io/ghost/img:9\n')
        r = subprocess.run(['bash', str(GATE), '--list', str(self.b / 'list.txt'), '--bundle', str(self.b),
                            '--digests', str(self.b / 'digests.tsv')], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn('ghcr.io/ghost/img:9', r.stderr)

    def test_inventory_error_hint_depends_on_cause(self):
        self.saved()
        self.inv.write_text('{not json')
        self.assertRejected('invalid or untrusted')
        self.assertNotIn('re-saved', self.verify().stderr)
        self.inv.write_text('[' * 200000 + ']' * 200000)
        self.assertRejected('nested too deeply')
        self.inv.unlink()
        self.assertRejected('re-saved with 02-save-images.sh')

    def test_config_platform_matching_collapsed_to_passes(self):
        self.saved()
        r = self.verify()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_config_arch_mismatch_with_collapsed_to_fails(self):
        self.saved()

        def build(lay):
            return lay.image(arch='amd64')[0]
        top = self.swap_in(build)
        self.rewrite(lambda d: d['images'][0].update(digest=top['digest']))
        self.assertRejected('config platform linux/amd64 != recorded linux/arm64')

    def test_config_os_mismatch_with_collapsed_to_fails(self):
        self.saved()

        def build(lay):
            return lay.image(os='darwin', arch='arm64')[0]
        top = self.swap_in(build)
        self.rewrite(lambda d: d['images'][0].update(digest=top['digest']))
        self.assertRejected('config platform darwin/arm64 != recorded linux/arm64')

    def test_config_missing_architecture_fails(self):
        self.saved()

        def build(lay):
            return lay.image(arch=None)[0]
        top = self.swap_in(build)
        self.rewrite(lambda d: d['images'][0].update(digest=top['digest']))
        self.assertRejected('config platform linux/<missing> != recorded linux/arm64')

    def test_config_not_an_object_fails(self):
        self.saved()

        def build(lay):
            config = lay.put(b'[1, 2, 3]', 'application/vnd.oci.image.config.v1+json')
            layer = lay.put(b'layer', 'application/vnd.oci.image.layer.v1.tar')
            doc = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                   'config': config, 'layers': [layer]}
            return lay.put(json.dumps(doc).encode(), 'application/vnd.oci.image.manifest.v1+json')
        top = self.swap_in(build)
        self.rewrite(lambda d: d['images'][0].update(digest=top['digest']))
        self.assertRejected('config is not a JSON object')

    def test_unparseable_config_fails_without_traceback(self):
        self.saved()

        def build(lay):
            config = lay.put(b'not json', 'application/vnd.oci.image.config.v1+json')
            layer = lay.put(b'layer', 'application/vnd.oci.image.layer.v1.tar')
            doc = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                   'config': config, 'layers': [layer]}
            return lay.put(json.dumps(doc).encode(), 'application/vnd.oci.image.manifest.v1+json')
        top = self.swap_in(build)
        self.rewrite(lambda d: d['images'][0].update(digest=top['digest']))
        self.assertRejected('config unreadable')

    def test_unlocated_config_blob_is_a_problem_not_a_pass(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('verify_oci_layout', VERIFIER)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertIn('config blob not located', mod.config_platform_problem(None, 'linux/arm64'))

    def test_entry_without_collapsed_to_skips_platform_check(self):
        shutil.rmtree(self.b / 'oci', ignore_errors=True)
        lay = Layout(self.b, IMG)
        child = lay.image(arch='amd64')[0]
        top = lay.put(json.dumps({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': [child]}).encode(), OCI_INDEX)
        lay.index(top)
        (self.b / 'manifest.txt').write_text(IMG + '\n')
        r = self.run_py('--images', str(self.b / 'manifest.txt'), '--inventory-out', str(self.inv),
                        '--platform', 'linux/arm64', '--tool', 'skopeo version 9.9')
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(self.inv.read_text())
        self.assertIsNone(doc['images'][0]['collapsed_to'])
        self.assertEqual(doc['images'][0]['platforms'], 'full-index-preserved')
        self.assertEqual(self.verify().returncode, 0)

    def test_gate_rejects_platform_mismatch_end_to_end(self):
        self.saved()
        policy_path = self._test_policy()
        self._generate_sbom(policy_path)
        (self.b / 'list.txt').write_text(IMG + '\n')
        (self.b / 'digests.tsv').write_text(f'{IMG}\tsha256:{"b" * 64}\t2026-10-15T00:00:00Z\tcrane\n')

        def build(lay):
            return lay.image(arch='amd64')[0]
        top = self.swap_in(build)
        self.rewrite(lambda d: d['images'][0].update(digest=top['digest']))
        cmd = ['bash', str(GATE), '--list', str(self.b / 'list.txt'), '--bundle', str(self.b),
               '--digests', str(self.b / 'digests.tsv'), '--policy', str(policy_path)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn('INCOMPLETE', r.stderr)
        self.assertIn('config platform linux/amd64 != recorded linux/arm64', r.stderr)


class SaveTimeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = pathlib.Path(self._tmp.name)
        self.out = root / 'bundle'
        self.bin = root / 'bin'
        self.bin.mkdir()
        (self.bin / 'skopeo').write_text(SKOPEO_STUB)
        (self.bin / 'skopeo').chmod(0o755)
        self.root = root

    def save(self, *images):
        lst = self.root / 'images.txt'
        lst.write_text('\n'.join(images) + '\n')
        env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}')
        return subprocess.run(['bash', str(SAVE), '--list', str(lst), '--out', str(self.out)],
                              capture_output=True, text=True, env=env)

    def test_layout_name_collision_fails_before_any_copy(self):
        a, b = 'docker.io/a/b:c', 'docker.io/a_b:c'  # both -> oci/docker.io_a_b_c
        r = self.save(a, b)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(a, r.stderr)
        self.assertIn(b, r.stderr)
        self.assertIn('oci/docker.io_a_b_c', r.stderr)
        self.assertFalse((self.out / 'oci').exists())
        self.assertEqual(self.save(a, a).returncode, 0)  # a repeated identical ref is not a collision

    def test_shorter_list_with_stale_layout_fails_and_deletes_nothing(self):
        self.assertEqual(self.save(IMG, OTHER).returncode, 0)
        before = (self.out / 'images.digests.json').read_bytes()
        r = self.save(IMG)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn('docker.io_x_z_2', r.stderr)
        self.assertIn('fresh --out', r.stderr)
        self.assertTrue((self.out / 'oci' / 'docker.io_x_z_2').is_dir())
        self.assertEqual((self.out / 'images.digests.json').read_bytes(), before)

    def test_broken_layout_fails_the_save_and_leaves_no_stale_inventory(self):
        self.assertEqual(self.save(IMG).returncode, 0)
        self.assertTrue((self.out / 'images.digests.json').exists())
        r = self.save(IMG, 'docker.io/x/broken:1')
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertFalse((self.out / 'images.digests.json').exists())


if __name__ == '__main__':
    unittest.main()
