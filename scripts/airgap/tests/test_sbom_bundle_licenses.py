"""narwhal#53 round 2: OS-package license evidence, bundle digest recomputation, repo inventory completeness."""
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from importlib.machinery import SourceFileLoader

from test_oci_layout import Layout

AIRGAP = pathlib.Path(__file__).resolve().parents[1]
LIB = AIRGAP / "lib"
REPO_ROOT = AIRGAP.parents[1]
POLICY = REPO_ROOT / "configs" / "license-policy.json"
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "deb-copyright"
BUILD_SBOM = LIB / "build_sbom.py"
VERIFY_SBOM = LIB / "verify-sbom-evidence.py"
COLLECT = LIB / "collect-deb-copyright.sh"
IMG = "docker.io/library/busybox:1.36"

# Real Ubuntu 24.04 packages whose copyright files are the fixtures (same file names 07 stores).
DEBS = {
    "libacl1": "libacl1_2.3.2-1build1_amd64",
    "zlib1g": "zlib1g_1.3.dfsg-3.1ubuntu2_amd64",
    "libonig5": "libonig5_6.9.9-1build1_amd64",
    "quota": "quota_4.06-1build6_amd64",
    "chrony": "chrony_4.5-1ubuntu4_amd64",
}


def make_bundle(root: pathlib.Path, packages=("libacl1", "zlib1g", "libonig5"), with_copyright=True) -> pathlib.Path:
    bundle = root / "bundle-amd64"
    bundle.mkdir()
    lay = Layout(bundle, IMG)
    lay.index(lay.image(arch="amd64")[0])
    (bundle / "list.txt").write_text(IMG + "\n")
    (bundle / "manifest.txt").write_text(IMG + "\n")
    subprocess.run([
        sys.executable, "-I", str(LIB / "verify-oci-layout.py"), "--bundle", str(bundle),
        "--images", str(bundle / "list.txt"), "--inventory-out", str(bundle / "images.digests.json"),
        "--platform", "linux/amd64",
    ], check=True, capture_output=True)
    (bundle / "charts").mkdir()
    (bundle / "charts" / "cert-manager-v1.20.2.tgz").write_bytes(b"chart-bytes")
    (bundle / "bin").mkdir()
    (bundle / "bin" / "helm").write_bytes(b"binary-bytes")
    apt = bundle / "apt"
    apt.mkdir()
    for pkg in packages:
        (apt / (DEBS[pkg] + ".deb")).write_bytes(b"deb:" + pkg.encode())
        if with_copyright:
            (apt / "copyright").mkdir(exist_ok=True)
            shutil.copy(FIXTURES / f"{pkg}.copyright", apt / "copyright" / (DEBS[pkg] + ".copyright"))
    return bundle


def build(bundle: pathlib.Path, policy: pathlib.Path = POLICY, timeout=None):
    return subprocess.run([
        sys.executable, str(BUILD_SBOM), "--bundle", str(bundle), "--arch", "amd64", "--commit", "d" * 40,
        "--policy", str(policy), "--output", str(bundle / "sbom.cdx.json"),
        "--spdx-output", str(bundle / "sbom.spdx.json"), "--evidence-output", str(bundle / "sbom-evidence.json"),
        "--write-checksums",
    ], capture_output=True, text=True, timeout=timeout)


def verify(bundle: pathlib.Path, policy: pathlib.Path = POLICY, timeout=None):
    return subprocess.run([
        sys.executable, str(VERIFY_SBOM), "--bundle", str(bundle), "--policy", str(policy),
        "--sbom-cdx", str(bundle / "sbom.cdx.json"), "--sbom-spdx", str(bundle / "sbom.spdx.json"),
        "--evidence", str(bundle / "sbom-evidence.json"),
    ], capture_output=True, text=True, timeout=timeout)


def mutated_verifier(tmp: pathlib.Path, old: str, new: str) -> pathlib.Path:
    """Copy of verify-sbom-evidence.py (+ its siblings and default schema) with one check disabled."""
    lib = tmp / "scripts" / "airgap" / "lib"
    shutil.copytree(LIB, lib, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(REPO_ROOT / "schemas", tmp / "schemas")
    (tmp / "configs").mkdir()
    shutil.copy(POLICY, tmp / "configs" / "license-policy.json")
    target = lib / "verify-sbom-evidence.py"
    source = target.read_text()
    assert old in source, f"mutation anchor vanished: {old!r}"
    target.write_text(source.replace(old, new, 1))
    return target


class DebLicenseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)

    def test_dep5_debs_get_declared_licenses_and_pass_the_gate(self):
        bundle = make_bundle(self.root)
        self.assertEqual(build(bundle).returncode, 0)
        cdx = json.loads((bundle / "sbom.cdx.json").read_text())
        lic = {c["name"]: c.get("licenses") for c in cdx["components"] if c["purl"].startswith("pkg:deb/")}
        self.assertEqual(lic["libacl1"], [{"expression": "GPL-2.0-or-later AND LGPL-2.0-or-later"}])
        self.assertEqual(lic["zlib1g"], [{"license": {"id": "Zlib"}}])
        self.assertEqual(lic["libonig5"], [{"expression": "BSD-2-Clause AND GPL-2.0-or-later"}])
        res = verify(bundle)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_free_form_and_unmapped_package_licenses_fail_closed_until_reviewed(self):
        bundle = make_bundle(self.root, packages=("libacl1", "quota", "chrony"))
        self.assertEqual(build(bundle).returncode, 0)
        res = verify(bundle)
        self.assertEqual(res.returncode, 1)
        # quota: free-form copyright, no SPDX derivable -> NOASSERTION; chrony: RSA-MD has no SPDX mapping.
        self.assertIn("package:quota@4.06-1build6", res.stderr)
        self.assertIn("package:chrony@4.5-1ubuntu4", res.stderr)
        self.assertNotIn("libacl1", res.stderr)
        # A reviewed exception per package@version (exact license string) is the only way through.
        doc = json.loads(POLICY.read_text())
        cdx = json.loads((bundle / "sbom.cdx.json").read_text())
        chrony = next(c for c in cdx["components"] if c["name"] == "chrony")["licenses"][0]["expression"]
        doc["review_exceptions"] += [
            {"kind": "package", "artifact": "quota@4.06-1build6", "license": "NOASSERTION",
             "reason": "free-form copyright read by hand: GPL-2.0-or-later with BSD parts", "reviewer": "test", "status": "approved"},
            {"kind": "package", "artifact": "chrony@4.5-1ubuntu4", "license": chrony,
             "reason": "RSA-MD is the permissive md5 notice", "reviewer": "test", "status": "approved"},
        ]
        custom = self.root / "policy.json"
        custom.write_text(json.dumps(doc, indent=2) + "\n")
        self.assertEqual(build(bundle, custom).returncode, 0)
        res = verify(bundle, custom)
        self.assertEqual(res.returncode, 0, res.stderr)
        # ...and the exception does not carry over to a different version of the same package.
        doc["review_exceptions"][-2]["artifact"] = "quota@4.05-1"
        custom.write_text(json.dumps(doc, indent=2) + "\n")
        self.assertEqual(build(bundle, custom).returncode, 0)
        self.assertEqual(verify(bundle, custom).returncode, 1)

    def test_missing_license_evidence_fails_the_build(self):
        bundle = make_bundle(self.root, with_copyright=False)
        res = build(bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("re-run 07-save-apt-packages.sh", res.stderr)
        self.assertNotIn("Traceback", res.stderr)

        second = self.root / "second"
        second.mkdir()
        bundle2 = make_bundle(second)
        (bundle2 / "apt" / "copyright" / (DEBS["zlib1g"] + ".copyright")).unlink()
        res = build(bundle2)
        self.assertEqual(res.returncode, 1)
        self.assertIn("license evidence missing or empty", res.stderr)

        (bundle2 / "apt" / "copyright" / (DEBS["zlib1g"] + ".copyright")).write_text("")
        self.assertEqual(build(bundle2).returncode, 1)

    def test_symlinked_doc_dir_resolves_to_the_target_package_in_the_bundle(self):
        bundle = make_bundle(self.root)
        dev = "libacl1-dev_2.3.2-1build1_amd64"
        (bundle / "apt" / (dev + ".deb")).write_bytes(b"deb:dev")
        link = bundle / "apt" / "copyright" / (dev + ".copyright-link")
        link.write_text("libacl1\n")
        self.assertEqual(build(bundle).returncode, 0)
        cdx = json.loads((bundle / "sbom.cdx.json").read_text())
        dev_c = next(c for c in cdx["components"] if c["name"] == "libacl1-dev")
        self.assertEqual(dev_c["licenses"], [{"expression": "GPL-2.0-or-later AND LGPL-2.0-or-later"}])
        link.write_text("not-in-bundle\n")
        res = build(bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("not in the bundle", res.stderr)


class DebDependencyAndSpdxTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)

    def test_dep5_comma_groups_keep_their_precedence(self):
        # D15: "A or B, and C" is "(A or B) and C", never "A or (B and C)".
        deb = SourceFileLoader("deb_copyright", str(LIB / "deb_copyright.py")).load_module()
        text = ("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n"
                "Files: *\nLicense: GPL-2+ or MIT, and BSD-3-clause\n")
        self.assertEqual(deb.parse_copyright(text), "(GPL-2.0-or-later OR MIT) AND BSD-3-Clause")
        mixed = text.replace("and BSD-3-clause", "or ISC, and BSD-3-clause")
        with self.assertRaises(deb.NotMachineReadable):
            deb.parse_copyright(mixed)

    def test_spdx_defines_every_license_ref_it_uses_deterministically(self):
        bundle = make_bundle(self.root, packages=("libacl1", "chrony"))
        self.assertEqual(build(bundle).returncode, 0)
        first = (bundle / "sbom.spdx.json").read_bytes()
        spdx = json.loads(first)
        used = {ref for p in spdx["packages"] for ref in __import__("re").findall(r"LicenseRef-[A-Za-z0-9.-]+", p["licenseConcluded"])}
        self.assertTrue(used, "fixture must exercise an unmapped license name")
        defined = [e["licenseId"] for e in spdx["hasExtractedLicensingInfos"]]
        self.assertEqual(defined, sorted(used))
        self.assertEqual(build(bundle).returncode, 0)
        self.assertEqual((bundle / "sbom.spdx.json").read_bytes(), first)

    def test_copyright_link_resolves_to_the_linking_debs_version(self):
        bundle = make_bundle(self.root)
        for ver in ("2.3.1-1", "2.3.2-1build1"):  # the older one sorts first
            (bundle / "apt" / f"libacl1_{ver}_amd64.deb").write_bytes(b"deb:" + ver.encode())
        shutil.copy(FIXTURES / "libacl1.copyright", bundle / "apt" / "copyright" / "libacl1_2.3.1-1_amd64.copyright")
        shutil.copy(FIXTURES / "zlib1g.copyright", bundle / "apt" / "copyright" / "libacl1_2.3.2-1build1_amd64.copyright")
        dev = "libacl1-dev_2.3.2-1build1_amd64"
        (bundle / "apt" / (dev + ".deb")).write_bytes(b"deb:dev")
        (bundle / "apt" / "copyright" / (dev + ".copyright-link")).write_text("libacl1\n")
        self.assertEqual(build(bundle).returncode, 0)
        cdx = json.loads((bundle / "sbom.cdx.json").read_text())
        dev_c = next(c for c in cdx["components"] if c["name"] == "libacl1-dev")
        self.assertEqual(dev_c["licenses"], [{"license": {"id": "Zlib"}}])  # the same-version copyright, not the first
        (bundle / "apt" / (dev.replace("2.3.2", "9.9.9") + ".deb")).write_bytes(b"deb:other")
        (bundle / "apt" / "copyright" / (dev.replace("2.3.2", "9.9.9") + ".copyright-link")).write_text("libacl1\n")
        res = build(bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("several bundled versions", res.stderr)

    def test_unused_package_exception_is_a_recorded_warning_not_a_failure(self):
        # D19: one policy file serves several bundles, so an exception this bundle does not use is dead text
        bundle = make_bundle(self.root)
        doc = json.loads(POLICY.read_text())
        doc["review_exceptions"].append(
            {"kind": "package", "artifact": "ghost@1.0", "license": "NOASSERTION", "reason": "simulated",
             "reviewer": "test", "status": "approved"})
        custom = self.root / "policy.json"
        custom.write_text(json.dumps(doc, indent=2) + "\n")
        self.assertEqual(build(bundle, custom).returncode, 0)
        res = verify(bundle, custom)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("WARN: review exception not used by this bundle SBOM: package ghost@1.0", res.stderr)
        ev = json.loads((bundle / "sbom-evidence.json").read_text())
        self.assertEqual(ev["provenance"]["unused_package_exceptions"], ["ghost@1.0"])

    def test_recorded_unused_exceptions_must_match_the_recomputed_list(self):
        # D22 (#953 M5): the record is verified, not just written
        bundle = make_bundle(self.root)
        self.assertEqual(build(bundle).returncode, 0)
        ev_path = bundle / "sbom-evidence.json"
        ev = json.loads(ev_path.read_text())
        for tampered in (["ghost@1.0"], None):
            doc = json.loads(json.dumps(ev))
            if tampered is None:
                del doc["provenance"]["unused_package_exceptions"]
            else:
                doc["provenance"]["unused_package_exceptions"] = tampered
            ev_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
            res = verify(bundle)
            self.assertEqual(res.returncode, 1)
            self.assertIn("provenance.unused_package_exceptions", res.stderr)

    def test_two_bundles_sharing_one_policy_each_pass_with_the_other_ones_exception_unused(self):
        exceptions = {
            "quota": {"kind": "package", "artifact": "quota@4.06-1build6", "license": "NOASSERTION",
                      "reason": "free-form copyright read by hand", "reviewer": "test", "status": "approved"},
            "libacl1": {"kind": "package", "artifact": "libacl1@2.3.2-1build1", "license": "NOASSERTION",
                        "reason": "simulated older-bundle exception", "reviewer": "test", "status": "approved"},
        }
        doc = json.loads(POLICY.read_text())
        doc["review_exceptions"] += list(exceptions.values())
        custom = self.root / "policy.json"
        custom.write_text(json.dumps(doc, indent=2) + "\n")
        for sub, packages, unused in (("a", ("quota",), "libacl1@2.3.2-1build1"), ("b", ("zlib1g",), "quota@4.06-1build6")):
            with self.subTest(bundle=sub):
                root = self.root / sub
                root.mkdir()
                bundle = make_bundle(root, packages=packages)
                self.assertEqual(build(bundle, custom).returncode, 0)
                res = verify(bundle, custom)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(f"package {unused}", res.stderr)

    def test_exception_for_a_different_version_still_fails_the_bundle(self):
        # D19 lowers only staleness; an unmatched version stays needs_review
        bundle = make_bundle(self.root, packages=("zlib1g", "quota"))
        doc = json.loads(POLICY.read_text())
        doc["review_exceptions"].append(
            {"kind": "package", "artifact": "quota@4.05-1", "license": "NOASSERTION",
             "reason": "other version", "reviewer": "test", "status": "approved"})
        custom = self.root / "policy.json"
        custom.write_text(json.dumps(doc, indent=2) + "\n")
        self.assertEqual(build(bundle, custom).returncode, 0)
        res = verify(bundle, custom)
        self.assertEqual(res.returncode, 1)
        self.assertIn("package:quota@4.06-1build6", res.stderr)


class BundleDigestRecomputationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bundle = make_bundle(pathlib.Path(self._tmp.name))
        self.assertEqual(build(self.bundle).returncode, 0)
        self.assertEqual(verify(self.bundle).returncode, 0)

    def test_artifacts_changed_after_the_sbom_was_written_are_rejected(self):
        for rel, needle in (("charts/cert-manager-v1.20.2.tgz", "chart cert-manager-v1.20.2.tgz"),
                            ("bin/helm", "bin/helm"),
                            (f"apt/{DEBS['zlib1g']}.deb", "zlib1g")):
            with self.subTest(file=rel):
                path = self.bundle / rel
                original = path.read_bytes()
                path.write_bytes(original + b"tampered")
                res = verify(self.bundle)
                path.write_bytes(original)
                self.assertEqual(res.returncode, 1)
                self.assertIn("does not match the file on disk", res.stderr)
                self.assertIn(needle, res.stderr)

    def test_artifact_added_after_the_sbom_was_written_is_rejected(self):
        (self.bundle / "manifests").mkdir()
        (self.bundle / "manifests" / "late.yaml").write_text("kind: ConfigMap\n")
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("manifests/late.yaml missing from SBOM", res.stderr)

    def test_sbom_component_without_a_bundled_artifact_is_rejected(self):
        """D23 (narwhal#953): the SBOM -> disk direction; a listed chart/deb/binary that is gone fails."""
        for rel in ("charts/cert-manager-v1.20.2.tgz", "bin/helm", f"apt/{DEBS['zlib1g']}.deb"):
            with self.subTest(file=rel):
                path = self.bundle / rel
                original = path.read_bytes()
                path.unlink()
                res = verify(self.bundle)
                path.write_bytes(original)
                self.assertEqual(res.returncode, 1)
                self.assertIn("has no matching file in the bundle", res.stderr)
        self.assertEqual(verify(self.bundle).returncode, 0)

    def _with_extra_component(self, comp):
        path = self.bundle / "sbom.cdx.json"
        doc = json.loads(path.read_text())
        doc["components"].append(comp)
        path.write_text(json.dumps(doc))
        return verify(self.bundle)

    def test_sbom_manifest_file_deleted_from_the_bundle_is_rejected(self):
        """D23: the SBOM -> disk direction also covers manifests/ (a pkg:generic file component)."""
        # a manifests/ file the SBOM lists but the bundle no longer holds (no such file on disk)
        comp = {"type": "file", "name": "extra.yaml", "version": "unversioned", "purl": "pkg:generic/extra.yaml"}
        res = self._with_extra_component(comp)
        self.assertEqual(res.returncode, 1)
        self.assertIn("SBOM component extra.yaml@unversioned", res.stderr)
        self.assertIn("has no matching file in the bundle", res.stderr)

    def test_sbom_component_with_an_unknown_or_empty_purl_is_rejected(self):
        """D23: a purl family a bundle SBOM never emits, or no purl at all, fails instead of being skipped."""
        for purl in ("pkg:github/acme/ghost@1.0", None):
            with self.subTest(purl=purl):
                comp = {"type": "library", "name": "ghost", "version": "1.0"}
                if purl:
                    comp["purl"] = purl
                res = self._with_extra_component(comp)
                self.assertEqual(res.returncode, 1)
                self.assertIn("which a bundle SBOM never lists", res.stderr)

    def test_duplicate_sbom_component_key_is_rejected(self):
        """D23: a repeated (type, name, version) would leave the earlier digest unchecked."""
        path = self.bundle / "sbom.cdx.json"
        comp = next(c for c in json.loads(path.read_text())["components"] if c.get("name") == "helm")
        res = self._with_extra_component(dict(comp))
        self.assertEqual(res.returncode, 1)
        self.assertIn("more than once", res.stderr)

    def test_nested_evidence_schema_violations_are_rejected_without_jsonschema(self):
        """D25 (narwhal#953): the stdlib validator checks nested keys, not only top-level required ones."""
        ev_path = self.bundle / "sbom-evidence.json"
        original = ev_path.read_bytes()
        doc = json.loads(original)
        doc["artifacts"][0]["license_status"] = "bogus"
        raw = (json.dumps(doc, indent=2) + "\n").encode()
        ev_path.write_bytes(raw)
        (self.bundle / "sbom-evidence.json.sha256").write_text(hashlib.sha256(raw).hexdigest() + "  sbom-evidence.json\n")
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("Evidence schema violation at $.artifacts[0].license_status", res.stderr)

    def test_evidence_schema_with_an_unsupported_keyword_fails_closed(self):
        schema = json.loads((REPO_ROOT / "schemas" / "sbom-evidence-1.0.schema.json").read_text())
        schema["properties"]["bundle_name"]["maxLength"] = 3
        odd = self.bundle / "odd.schema.json"
        odd.write_text(json.dumps(schema))
        res = subprocess.run([
            sys.executable, str(VERIFY_SBOM), "--bundle", str(self.bundle), "--policy", str(POLICY), "--schema", str(odd),
            "--sbom-cdx", str(self.bundle / "sbom.cdx.json"), "--sbom-spdx", str(self.bundle / "sbom.spdx.json"),
            "--evidence", str(self.bundle / "sbom-evidence.json"),
        ], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("unsupported schema keyword 'maxLength'", res.stderr)

    def test_sbom_image_missing_from_the_bundle_manifest_is_rejected(self):
        manifest = self.bundle / "manifest.txt"
        original = manifest.read_text()
        manifest.write_text("")
        res = verify(self.bundle)
        manifest.write_text(original)
        self.assertEqual(res.returncode, 1)
        self.assertIn("busybox@1.36 is not in the bundle manifest.txt", res.stderr)

    def test_missing_or_incomplete_digest_inventory_fails_closed(self):
        inv = self.bundle / "images.digests.json"
        original = inv.read_text()
        inv.unlink()
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("images.digests.json missing", res.stderr)
        self.assertIn(f"{IMG} has no digest in images.digests.json", res.stderr)
        inv.write_text(json.dumps({"images": []}))
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("has no digest in images.digests.json", res.stderr)
        inv.write_text(original)
        self.assertEqual(verify(self.bundle).returncode, 0)


class ManifestsInventoryTests(unittest.TestCase):
    """narwhal#953: a bundle with a real manifests/ file is inventoried by build_sbom and gated by the verifier."""
    NAME = "metrics-server.yaml"
    BODY = b"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: real\n"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bundle = make_bundle(pathlib.Path(self._tmp.name))
        (self.bundle / "manifests").mkdir()
        self.path = self.bundle / "manifests" / self.NAME
        self.path.write_bytes(self.BODY)
        self.assertEqual(build(self.bundle).returncode, 0)

    def _cdx(self):
        return json.loads((self.bundle / "sbom.cdx.json").read_text())

    def test_real_manifest_file_becomes_a_hashed_file_component_and_passes_the_gate(self):
        digest = hashlib.sha256(self.BODY).hexdigest()
        comps = [c for c in self._cdx()["components"] if c.get("name") == self.NAME]
        self.assertEqual(len(comps), 1)
        comp = comps[0]
        self.assertEqual(comp["type"], "file")
        self.assertEqual(comp["version"], "unversioned")
        self.assertEqual(comp["purl"], f"pkg:generic/narwhal-airgap/{self.NAME}?subdir=manifests&sha256={digest}")
        self.assertEqual(comp["hashes"], [{"alg": "SHA-256", "content": digest}])
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_manifest_changed_after_the_sbom_was_written_is_rejected(self):
        self.path.write_bytes(self.BODY + b"# tampered\n")
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("does not match the file on disk", res.stderr)
        self.assertIn(f"manifests/{self.NAME}", res.stderr)

    def test_manifest_missing_from_the_sbom_is_rejected(self):
        doc = self._cdx()
        doc["components"] = [c for c in doc["components"] if c.get("name") != self.NAME]
        (self.bundle / "sbom.cdx.json").write_text(json.dumps(doc))
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn(f"manifests/{self.NAME} missing from SBOM", res.stderr)

    def test_manifest_deleted_after_the_sbom_was_written_is_rejected(self):
        self.path.unlink()
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 1)
        self.assertIn("has no matching file in the bundle", res.stderr)
        self.assertIn(self.NAME, res.stderr)


class FlatInventoryLayoutTests(unittest.TestCase):
    """narwhal#953 D-953-FLAT-INVENTORY: bin/ and manifests/ are flat; anything the walk cannot hash fails closed."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bundle = make_bundle(pathlib.Path(self._tmp.name))
        (self.bundle / "manifests").mkdir()
        (self.bundle / "manifests" / "metrics-server.yaml").write_bytes(b"kind: ConfigMap\n")

    def test_flat_bundle_still_builds_and_verifies(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 0, res.stderr)

    DIRS = ("bin", "manifests", "charts", "apt")

    def _link_dir(self, sub):
        real = self.bundle / (sub + "-real")
        (self.bundle / sub).rename(real)
        (self.bundle / sub).symlink_to(real)
        return real

    def _unlink_dir(self, sub, real):
        (self.bundle / sub).unlink()
        real.rename(self.bundle / sub)

    def test_builder_rejects_a_symlinked_bundle_directory(self):
        for sub in self.DIRS:
            with self.subTest(subdir=sub):
                real = self._link_dir(sub)
                res = build(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"{sub}/: is a symlink", res.stderr)
                self._unlink_dir(sub, real)

    def test_verifier_rejects_a_symlinked_bundle_directory(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        for sub in self.DIRS:
            with self.subTest(subdir=sub):
                real = self._link_dir(sub)
                res = verify(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"Bundle {sub}/ is a symlink", res.stderr)
                self._unlink_dir(sub, real)

    def test_builder_rejects_a_bundle_directory_that_is_a_regular_file(self):
        for sub in self.DIRS:
            with self.subTest(subdir=sub):
                real = self.bundle / (sub + "-real")
                (self.bundle / sub).rename(real)
                (self.bundle / sub).write_bytes(b"not a directory")
                res = build(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"{sub}: exists but is not a directory", res.stderr)
                (self.bundle / sub).unlink()
                real.rename(self.bundle / sub)

    def test_verifier_rejects_a_bundle_directory_that_is_a_regular_file(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        for sub in self.DIRS:
            with self.subTest(subdir=sub):
                real = self.bundle / (sub + "-real")
                (self.bundle / sub).rename(real)
                (self.bundle / sub).write_bytes(b"not a directory")
                res = verify(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"Bundle {sub} exists but is not a directory", res.stderr)
                (self.bundle / sub).unlink()
                real.rename(self.bundle / sub)

    def test_builder_rejects_a_symlinked_chart_or_deb(self):
        for sub in ("charts", "apt"):
            with self.subTest(subdir=sub):
                target = next(p for p in sorted((self.bundle / sub).glob("*.*")) if p.is_file() and p.suffix in (".tgz", ".deb"))
                outside = self.bundle / "elsewhere"
                outside.write_bytes(target.read_bytes())
                target.unlink()
                target.symlink_to(outside)
                res = build(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"{sub}/{target.name}: not a regular file", res.stderr)
                target.unlink()
                outside.rename(target)

    def test_verifier_rejects_a_symlinked_chart_or_deb(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        for sub in ("charts", "apt"):
            with self.subTest(subdir=sub):
                target = next(p for p in sorted((self.bundle / sub).glob("*.*")) if p.is_file() and p.suffix in (".tgz", ".deb"))
                outside = self.bundle / "elsewhere"
                outside.write_bytes(target.read_bytes())
                target.unlink()
                target.symlink_to(outside)
                res = verify(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"Bundle {sub}/{target.name} is not a regular file", res.stderr)
                target.unlink()
                outside.rename(target)

    def test_builder_rejects_a_subdirectory(self):
        for sub in ("bin", "manifests"):
            with self.subTest(subdir=sub):
                nested = self.bundle / sub / "nested"
                nested.mkdir()
                (nested / "x.yaml").write_bytes(b"x")
                res = build(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"{sub}/nested", res.stderr)
                self.assertIn("must be flat", res.stderr)
                shutil.rmtree(nested)
                self.assertEqual(build(self.bundle).returncode, 0)

    def test_builder_rejects_a_symlink(self):
        for sub, flat in (("bin", "helm"), ("manifests", "metrics-server.yaml")):
            with self.subTest(subdir=sub):
                link = self.bundle / sub / "alias"
                link.symlink_to(self.bundle / sub / flat)
                res = build(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"{sub}/alias", res.stderr)
                self.assertIn("must be flat", res.stderr)
                link.unlink()

    def test_builder_rejects_a_fifo(self):
        fifo = self.bundle / "bin" / "pipe"
        os.mkfifo(fifo)
        # an unguarded walk would block reading the fifo; the timeout turns that hang into a failure
        res = build(self.bundle, timeout=30)
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("bin/pipe", res.stderr)
        self.assertIn("must be flat", res.stderr)

    def test_verifier_rejects_a_subdirectory_added_after_the_sbom_was_written(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        for sub in ("bin", "manifests"):
            with self.subTest(subdir=sub):
                nested = self.bundle / sub / "nested"
                nested.mkdir()
                (nested / "x.yaml").write_bytes(b"x")
                res = verify(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"{sub}/nested", res.stderr)
                self.assertIn("must be flat", res.stderr)
                shutil.rmtree(nested)
                self.assertEqual(verify(self.bundle).returncode, 0)

    def test_verifier_rejects_a_file_replaced_by_a_symlink_to_identical_bytes(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        for sub, flat in (("bin", "helm"), ("manifests", "metrics-server.yaml")):
            with self.subTest(subdir=sub):
                path = self.bundle / sub / flat
                body = path.read_bytes()
                outside = self.bundle / "elsewhere"
                outside.write_bytes(body)
                path.unlink()
                path.symlink_to(outside)
                res = verify(self.bundle)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"{sub}/{flat}", res.stderr)
                self.assertIn("must be flat", res.stderr)
                path.unlink()
                outside.rename(path)

    def test_verifier_rejects_a_fifo_added_after_the_sbom_was_written(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        os.mkfifo(self.bundle / "manifests" / "pipe")
        res = verify(self.bundle, timeout=30)
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("manifests/pipe", res.stderr)
        self.assertIn("must be flat", res.stderr)


class CopyrightAndManifestLinkTests(unittest.TestCase):
    """narwhal#953 D-953-FLAT-INVENTORY: a linked apt/copyright dir or manifest.txt is read from outside the bundle."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.bundle = make_bundle(pathlib.Path(self._tmp.name))

    def test_builder_rejects_a_symlinked_copyright_dir(self):
        cr = self.bundle / "apt" / "copyright"
        real = self.bundle / "apt" / "copyright-real"
        cr.rename(real)
        cr.symlink_to(real)
        try:
            res = build(self.bundle)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("apt/copyright/: is a symlink", res.stderr)
        finally:
            cr.unlink()
            real.rename(cr)

    def test_builder_rejects_a_copyright_path_that_is_a_regular_file(self):
        cr = self.bundle / "apt" / "copyright"
        real = self.bundle / "apt" / "copyright-real"
        cr.rename(real)
        cr.write_bytes(b"not a directory")
        try:
            res = build(self.bundle)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("apt/copyright: exists but is not a directory", res.stderr)
        finally:
            cr.unlink()
            real.rename(cr)

    def test_copyright_link_text_files_still_pass(self):
        dev = "libacl1-dev_2.3.2-1build1_amd64"
        (self.bundle / "apt" / (dev + ".deb")).write_bytes(b"deb:dev")
        (self.bundle / "apt" / "copyright" / (dev + ".copyright-link")).write_text("libacl1\n")
        self.assertEqual(build(self.bundle).returncode, 0)
        res = verify(self.bundle)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_verifier_rejects_a_symlinked_copyright_dir(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        cr = self.bundle / "apt" / "copyright"
        real = self.bundle / "apt" / "copyright-real"
        cr.rename(real)
        cr.symlink_to(real)
        try:
            res = verify(self.bundle)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("Bundle apt/copyright/ is a symlink", res.stderr)
        finally:
            cr.unlink()
            real.rename(cr)

    def test_verifier_rejects_a_copyright_path_that_is_a_regular_file(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        cr = self.bundle / "apt" / "copyright"
        real = self.bundle / "apt" / "copyright-real"
        cr.rename(real)
        cr.write_bytes(b"not a directory")
        try:
            res = verify(self.bundle)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("Bundle apt/copyright exists but is not a directory", res.stderr)
        finally:
            cr.unlink()
            real.rename(cr)

    def test_verifier_rejects_a_symlinked_copyright_dir_in_a_bundle_without_debs(self):
        # the builder checks apt/copyright only when debs exist; the verifier always does
        root = pathlib.Path(self._tmp.name) / "nodebs"
        root.mkdir()
        bundle = make_bundle(root, packages=())
        (bundle / "apt" / "copyright").mkdir()
        self.assertEqual(build(bundle).returncode, 0)
        cr = bundle / "apt" / "copyright"
        real = bundle / "apt" / "copyright-real"
        cr.rename(real)
        cr.symlink_to(real)
        try:
            res = verify(bundle)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("Bundle apt/copyright/ is a symlink", res.stderr)
        finally:
            cr.unlink()
            real.rename(cr)

    def _link_manifest(self):
        path = self.bundle / "manifest.txt"
        outside = self.bundle.parent / "elsewhere-manifest.txt"  # outside the bundle, inside the test tmpdir
        outside.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(outside)
        return path, outside

    def test_builder_rejects_a_symlinked_manifest_txt(self):
        path, outside = self._link_manifest()
        try:
            res = build(self.bundle)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("manifest.txt: not a regular file", res.stderr)
        finally:
            path.unlink()
            outside.rename(path)

    def test_verifier_rejects_a_symlinked_manifest_txt(self):
        self.assertEqual(build(self.bundle).returncode, 0)
        path, outside = self._link_manifest()
        try:
            res = verify(self.bundle)
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertIn("manifest.txt missing or not a regular file", res.stderr)
        finally:
            path.unlink()
            outside.rename(path)


class VerifierMutationTests(unittest.TestCase):
    """Each fail-closed check is load-bearing: disabling just that line makes its error disappear."""

    def run_pair(self, old, new, bundle_args, needle):
        with tempfile.TemporaryDirectory() as t:
            mutant = mutated_verifier(pathlib.Path(t), old, new)
            args = [str(a) for a in bundle_args]
            real = subprocess.run([sys.executable, str(VERIFY_SBOM)] + args, capture_output=True, text=True)
            mut = subprocess.run([sys.executable, str(mutant)] + args, capture_output=True, text=True)
        self.assertIn(needle, real.stderr)
        self.assertNotIn(needle, mut.stderr, f"mutation did not disable the check producing {needle!r}")

    def bundle_case(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bundle = make_bundle(pathlib.Path(tmp.name))
        self.assertEqual(build(bundle).returncode, 0)
        return bundle, ["--bundle", bundle, "--policy", POLICY, "--sbom-cdx", bundle / "sbom.cdx.json",
                        "--sbom-spdx", bundle / "sbom.spdx.json", "--evidence", bundle / "sbom-evidence.json"]

    def test_bundle_digest_recomputation_is_load_bearing(self):
        bundle, args = self.bundle_case()
        (bundle / "charts" / "cert-manager-v1.20.2.tgz").write_bytes(b"tampered")
        self.run_pair("elif cdx_by_nv[key] != _sha256_file(path):", "elif False:", args, "does not match the file on disk")

    def test_sbom_to_disk_check_is_load_bearing(self):
        bundle, args = self.bundle_case()
        (bundle / "bin" / "helm").unlink()
        self.run_pair("if key not in on_disk[fam]:", "if False:", args, "has no matching file in the bundle")

    def test_unknown_purl_family_check_is_load_bearing(self):
        bundle, args = self.bundle_case()
        path = bundle / "sbom.cdx.json"
        doc = json.loads(path.read_text())
        doc["components"].append({"type": "library", "name": "ghost", "version": "1.0", "purl": "pkg:github/acme/ghost@1.0"})
        path.write_text(json.dumps(doc))
        self.run_pair('errors.append(f"SBOM component {ref} has purl {purl!r}, which a bundle SBOM never lists")', "pass", args, "which a bundle SBOM never lists")

    def test_duplicate_component_check_is_load_bearing(self):
        bundle, args = self.bundle_case()
        path = bundle / "sbom.cdx.json"
        doc = json.loads(path.read_text())
        doc["components"].append(dict(next(c for c in doc["components"] if c.get("name") == "helm")))
        path.write_text(json.dumps(doc))
        self.run_pair('errors.append(f"SBOM lists component {k[1]}@{k[2]} ({k[0]}) more than once")', "pass", args, "more than once")

    def test_sbom_image_to_manifest_check_is_load_bearing(self):
        bundle, args = self.bundle_case()
        (bundle / "manifest.txt").write_text("")
        self.run_pair("if key[1:] not in listed_images:", "if False:", args, "is not in the bundle manifest.txt")

    def test_missing_digest_inventory_check_is_load_bearing(self):
        bundle, args = self.bundle_case()
        (bundle / "images.digests.json").unlink()
        self.run_pair('errors.append(f"Bundle images.digests.json missing: {inv_path}")', "pass", args, "images.digests.json missing")

    def test_repo_completeness_checks_are_load_bearing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = pathlib.Path(tmp.name)
        subprocess.run([
            sys.executable, str(BUILD_SBOM), "--from-repo", str(REPO_ROOT), "--arch", "amd64", "--commit", "a" * 40,
            "--policy", str(POLICY), "--output", str(d / "c.json"), "--spdx-output", str(d / "s.json"),
            "--evidence-output", str(d / "e.json"), "--write-checksums",
        ], check=True, capture_output=True)
        doc = json.loads((d / "c.json").read_text())
        doc["components"] = [c for c in doc["components"] if c["name"] not in ("cert-manager",)]
        for c in doc["components"]:
            if c["name"] == "yq" and c["type"] == "application":
                c["hashes"][0]["content"] = "0" * 64
        (d / "m.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        args = ["--repo-root", REPO_ROOT, "--policy", POLICY, "--sbom-cdx", d / "m.json",
                "--sbom-spdx", d / "s.json", "--evidence", d / "e.json"]
        self.run_pair("if (cols[2], cols[3]) not in sbom_charts:", "if False:", args, "Repo chart cert-manager@")
        self.run_pair('elif got != f"sha256:{bsha}":', "elif False:", args, "binary-checksums.tsv")
        # D21: a release SBOM without the vendored dashboard chain must not pass completeness
        doc["components"] = [c for c in doc["components"] if c["name"] != "kubernetes-dashboard"]
        (d / "v.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        vargs = ["--repo-root", REPO_ROOT, "--policy", POLICY, "--sbom-cdx", d / "v.json",
                 "--sbom-spdx", d / "s.json", "--evidence", d / "e.json"]
        self.run_pair("if (vname, vver) not in sbom_charts:", "if False:", vargs, "Repo vendored chart kubernetes-dashboard@")

    def test_empty_chart_inventory_check_is_load_bearing(self):
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t) / "repo"
            shutil.copytree(LIB, root / "scripts/airgap/lib", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copy(AIRGAP / "images.txt", root / "scripts/airgap/images.txt")
            d = pathlib.Path(t)
            subprocess.run([
                sys.executable, str(BUILD_SBOM), "--from-repo", str(REPO_ROOT), "--arch", "amd64", "--commit", "a" * 40,
                "--policy", str(POLICY), "--output", str(d / "c.json"), "--spdx-output", str(d / "s.json"),
                "--evidence-output", str(d / "e.json"), "--write-checksums",
            ], check=True, capture_output=True)
            # no gitops/ in this tree: discovery yields nothing, which must not read as "complete"
            args = ["--repo-root", root, "--policy", POLICY, "--sbom-cdx", d / "c.json",
                    "--sbom-spdx", d / "s.json", "--evidence", d / "e.json"]
            self.run_pair("if discovered == 0:", "if False:", args, "refusing to treat an empty chart inventory")


class RepoInventoryCompletenessTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = pathlib.Path(self._tmp.name)
        subprocess.run([
            sys.executable, str(BUILD_SBOM), "--from-repo", str(REPO_ROOT), "--arch", "amd64", "--commit", "a" * 40,
            "--policy", str(POLICY), "--output", str(self.dir / "c.json"), "--spdx-output", str(self.dir / "s.json"),
            "--evidence-output", str(self.dir / "e.json"), "--write-checksums",
        ], check=True, capture_output=True)

    def verify(self, cdx=None):
        return subprocess.run([
            sys.executable, str(VERIFY_SBOM), "--repo-root", str(REPO_ROOT), "--policy", str(POLICY),
            "--sbom-cdx", str(cdx or self.dir / "c.json"), "--sbom-spdx", str(self.dir / "s.json"),
            "--evidence", str(self.dir / "e.json"),
        ], capture_output=True, text=True)

    def mutated(self, fn):
        doc = json.loads((self.dir / "c.json").read_text())
        fn(doc)
        out = self.dir / "mut.json"
        out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        return self.verify(out)

    def test_baseline_passes(self):
        res = self.verify()
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_dropping_a_chart_or_a_binary_is_detected(self):
        res = self.mutated(lambda d: d.update(components=[c for c in d["components"] if c["name"] != "cert-manager"]))
        self.assertEqual(res.returncode, 1)
        self.assertIn("Repo chart cert-manager@", res.stderr)
        res = self.mutated(lambda d: d.update(components=[c for c in d["components"] if c["name"] != "helm" or c["type"] != "application"]))
        self.assertEqual(res.returncode, 1)
        self.assertIn("Repo binary helm@", res.stderr)

    def test_a_charts_only_free_sbom_is_not_complete(self):
        res = self.mutated(lambda d: d.update(components=[c for c in d["components"] if not c["purl"].startswith("pkg:helm/")]))
        self.assertEqual(res.returncode, 1)
        self.assertIn("missing from release SBOM", res.stderr)

    def test_binary_and_image_digests_are_compared_with_the_inventories(self):
        def swap_binary(d):
            c = next(c for c in d["components"] if c["name"] == "helm" and c["type"] == "application")
            c["hashes"][0]["content"] = "0" * 64
        res = self.mutated(swap_binary)
        self.assertEqual(res.returncode, 1)
        self.assertIn("binary-checksums.tsv", res.stderr)

        def swap_image(d):
            c = next(c for c in d["components"] if c["type"] == "container" and c.get("hashes"))
            c["hashes"][0]["content"] = "1" * 64
        res = self.mutated(swap_image)
        self.assertEqual(res.returncode, 1)
        self.assertIn("!= inventory", res.stderr)

    def test_building_from_a_tree_without_the_canonical_inventories_fails(self):
        for missing in ("scripts/airgap/lib/discover-charts.py", "scripts/airgap/lib/chart-upstream-sources.tsv",
                        "scripts/airgap/lib/binary-checksums.tsv"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as t:
                root = pathlib.Path(t)
                for rel in ("scripts/airgap/images.txt", "scripts/airgap/lib/discover-charts.py",
                            "scripts/airgap/lib/chart-upstream-sources.tsv", "scripts/airgap/lib/binary-checksums.tsv",
                            "scripts/airgap/lib/component-licenses.tsv", "scripts/airgap/lib/image-digests.tsv"):
                    (root / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(REPO_ROOT / rel, root / rel)
                (root / missing).unlink()
                res = subprocess.run([
                    sys.executable, str(BUILD_SBOM), "--from-repo", str(root), "--arch", "amd64", "--commit", "a" * 40,
                    "--policy", str(POLICY), "--output", str(root / "c.json"),
                ], capture_output=True, text=True)
                self.assertEqual(res.returncode, 1)
                self.assertIn("canonical inventory missing", res.stderr)
                self.assertFalse((root / "c.json").exists())


class BundleCommitProvenanceTests(unittest.TestCase):
    def test_bundle_without_explicit_commit_records_unknown_not_the_tool_repo_head(self):
        with tempfile.TemporaryDirectory() as t:
            bundle = make_bundle(pathlib.Path(t))
            res = subprocess.run([
                sys.executable, str(BUILD_SBOM), "--bundle", str(bundle), "--arch", "amd64", "--policy", str(POLICY),
                "--output", str(bundle / "c.json"), "--evidence-output", str(bundle / "e.json"),
                "--spdx-output", str(bundle / "s.json"),
            ], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("source commit unknown", res.stderr)
            self.assertEqual(json.loads((bundle / "e.json").read_text())["source_commit_sha"], "unknown")


class CollectDebCopyrightTests(unittest.TestCase):
    """collect-deb-copyright.sh against a dpkg-deb stand-in (the real one only exists on the Linux builder)."""

    SHIM = """#!/bin/bash
case "$1" in
  -f) b="$(basename "$2")"; echo "${b%%_*}" ;;
  --fsys-tarfile) cat "$2" ;;
  *) exit 2 ;;
esac
"""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        (self.root / "bin").mkdir()
        shim = self.root / "bin" / "dpkg-deb"
        shim.write_text(self.SHIM)
        shim.chmod(0o755)
        self.work = self.root / "apt"
        self.work.mkdir()

    def fake_deb(self, name, members):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for path, payload, link in members:
                info = tarfile.TarInfo(path)
                if link:
                    info.type, info.linkname = tarfile.SYMTYPE, link
                    tf.addfile(info)
                else:
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
        (self.work / name).write_bytes(buf.getvalue())

    def collect(self):
        return subprocess.run(
            ["bash", "-c", f'set -euo pipefail; cd "{self.work}"; source "{COLLECT}"'],
            capture_output=True, text=True, env={"PATH": f"{self.root / 'bin'}:/usr/bin:/bin"},
        )

    def test_collects_copyright_and_symlinked_doc_dirs(self):
        real = (FIXTURES / "zlib1g.copyright").read_bytes()
        self.fake_deb("zlib1g_1.3_amd64.deb", [("./usr/share/doc/zlib1g/copyright", real, None)])
        self.fake_deb("zlib1g-dev_1.3_amd64.deb", [("./usr/share/doc/zlib1g-dev", b"", "zlib1g")])
        res = self.collect()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((self.work / "copyright" / "zlib1g_1.3_amd64.copyright").read_bytes(), real)
        self.assertEqual((self.work / "copyright" / "zlib1g-dev_1.3_amd64.copyright-link").read_text(), "zlib1g\n")

    def test_a_deb_without_license_evidence_aborts_the_collection(self):
        self.fake_deb("nolicense_1_amd64.deb", [("./usr/share/doc/nolicense/README", b"x", None)])
        res = self.collect()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("cannot record its license", res.stderr)


if __name__ == "__main__":
    unittest.main()
