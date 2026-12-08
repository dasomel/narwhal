import contextlib
import importlib.util
import io
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

LIB = pathlib.Path(__file__).resolve().parents[1] / "lib"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
POLICY_PATH = REPO_ROOT / "configs" / "license-policy.json"
SCHEMA_PATH = REPO_ROOT / "schemas" / "license-policy-1.0.schema.json"

SPEC = importlib.util.spec_from_file_location("check_license_policy", LIB / "check-license-policy.py")
policy_mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy_mod)


class LicensePolicyTests(unittest.TestCase):
    def test_canonical_policy_conforms_to_schema_if_jsonschema_installed(self):
        policy_doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        schema_doc = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        try:
            from jsonschema import Draft202012Validator
            Draft202012Validator(schema_doc).validate(policy_doc)
        except ImportError:
            self.assertEqual(policy_doc["schema_version"], "1.0")
        loaded = policy_mod.load_policy(POLICY_PATH)
        self.assertIn("SSPLv1", loaded["forbidden"])
        self.assertIn("Apache-2.0", loaded["allowed"])
        self.assertIn("AGPL-3.0", loaded["copyleft"])

    def test_compound_spdx_expressions_catch_forbidden_and_unreviewed(self):
        pol = policy_mod.load_policy(POLICY_PATH)
        for expr in ("MIT OR SSPLv1", "(Apache-2.0 AND RSALv2)", "Apache-2.0 AND BUSL-1.1", "SSPL-1.0 OR MIT", "MIT or SSPLv1"):
            with self.subTest(expr=expr):
                status, msg = policy_mod.evaluate_license(expr, policy=pol)
                self.assertEqual(status, "forbidden", msg)

        for expr in ("MIT OR Apache-2.0", "MIT OR", "(MIT", "(MIT AND ISC)", "MIT AND Unreviewed-1.0",
                     "MIT AND ISC OR Zlib", "MIT WITH Classpath-exception-2.0"):
            with self.subTest(expr=expr):
                status, msg = policy_mod.evaluate_license(expr, policy=pol)
                self.assertEqual(status, "needs_review", msg)

    def test_flat_and_of_allowed_licenses_is_allowed(self):
        # D7: a conjunction adds no choice; every conjunct is already approved.
        pol = policy_mod.load_policy(POLICY_PATH)
        for expr in ("Apache-2.0 AND BSD-3-Clause", "GPL-2.0-or-later AND LGPL-2.0-or-later AND MIT"):
            with self.subTest(expr=expr):
                self.assertEqual(policy_mod.evaluate_license(expr, policy=pol)[0], "allowed")

    def test_exception_must_match_license_not_only_artifact(self):
        # D9: an exception written for NOASSERTION must not approve a different license.
        pol = policy_mod.load_policy(POLICY_PATH)
        kind, name = "image", "docker.io/aquasec/kube-bench"
        self.assertEqual(policy_mod.evaluate_license("NOASSERTION", artifact_kind=kind, artifact_name=name, policy=pol)[0], "approved_exception")
        self.assertEqual(policy_mod.evaluate_license("", artifact_kind=kind, artifact_name=name, policy=pol)[0], "approved_exception")
        for lic in ("UNKNOWN", "LicenseRef-Custom", "MIT OR Apache-2.0"):
            with self.subTest(lic=lic):
                self.assertEqual(policy_mod.evaluate_license(lic, artifact_kind=kind, artifact_name=name, policy=pol)[0], "needs_review")
        # forbidden is never excepted, even for an artifact that has an exception
        self.assertEqual(policy_mod.evaluate_license("SSPLv1", artifact_kind=kind, artifact_name=name, policy=pol)[0], "forbidden")

    def test_exception_for_exact_compound_license_is_honoured_and_stale_ones_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "policy.json"
            doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
            doc["review_exceptions"] = [
                {"kind": "package", "artifact": "jq@1.7", "license": "MIT OR Zlib-ish", "reason": "r", "reviewer": "x", "status": "approved"},
                {"kind": "image", "artifact": "docker.io/never/used", "license": "NOASSERTION", "reason": "r", "reviewer": "x", "status": "approved"},
            ]
            p.write_text(json.dumps(doc), encoding="utf-8")
            pol = policy_mod.load_policy(p)
            self.assertEqual(policy_mod.evaluate_license("MIT OR Zlib-ish", artifact_kind="package", artifact_name="jq@1.7", policy=pol)[0], "approved_exception")
            # D14: a package exception is judged only by the bundle scope; the repo scope never sees it.
            self.assertEqual(policy_mod.unused_exceptions(pol, "repo"), [("image", "docker.io/never/used")])
            sbom = pathlib.Path(tmp) / "s.cdx.json"
            sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
                {"type": "library", "name": "jq", "version": "1.7", "purl": "pkg:deb/ubuntu/jq@1.7",
                 "licenses": [{"expression": "MIT OR Zlib-ish"}]}]}), encoding="utf-8")
            cmd = [sys.executable, str(LIB / "check-license-policy.py"), "--policy", str(p), "--sbom", str(sbom), "--scope", "repo"]
            warn = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(warn.returncode, 0, warn.stderr)
            self.assertIn("stale review exception", warn.stderr)
            strict = subprocess.run(cmd + ["--strict"], capture_output=True, text=True)
            self.assertEqual(strict.returncode, 1)
            self.assertIn("docker.io/never/used", strict.stderr)

    def test_importing_the_checker_does_not_load_the_policy(self):
        # D9: no import-time file read; a missing default policy must fail at use, not at import.
        self.assertFalse(hasattr(policy_mod, "REVIEW_EXCEPTIONS"))
        self.assertFalse(hasattr(policy_mod, "ALLOWED"))

    def test_unknown_and_noassertion_require_approved_exception_for_exact_artifact(self):
        pol = policy_mod.load_policy(POLICY_PATH)
        # kube-bench has an approved exception in configs/license-policy.json
        status, _ = policy_mod.evaluate_license(
            "NOASSERTION",
            artifact_kind="image",
            artifact_name="docker.io/aquasec/kube-bench",
            policy=pol,
        )
        self.assertEqual(status, "approved_exception")

        # Unapproved artifact must fail closed
        for lic in ("UNKNOWN", "NOASSERTION", ""):
            with self.subTest(lic=lic):
                status, _ = policy_mod.evaluate_license(
                    lic,
                    artifact_kind="image",
                    artifact_name="docker.io/example/unapproved",
                    policy=pol,
                )
                self.assertIn(status, ("needs_review", "malformed"))

    def test_pending_exception_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "policy.json"
            doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
            doc["review_exceptions"][0]["status"] = "pending"
            p.write_text(json.dumps(doc), encoding="utf-8")
            pol = policy_mod.load_policy(p)
            status, _ = policy_mod.evaluate_license(
                "NOASSERTION",
                artifact_kind="image",
                artifact_name=doc["review_exceptions"][0]["artifact"],
                policy=pol,
            )
            self.assertEqual(status, "needs_review")

    def test_package_exception_without_version_is_rejected(self):
        # D22 (#953 M6): a versionless package exception would approve any version of the deb
        doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        for bad in ("libc6", "libc6@", "@1.0", "a@b@c"):
            doc["review_exceptions"].append({"kind": "package", "artifact": bad, "license": "NOASSERTION",
                                            "reason": "r", "reviewer": "t", "status": "approved"})
            with tempfile.TemporaryDirectory() as tmp:
                path = pathlib.Path(tmp) / "p.json"
                path.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaisesRegex(Exception, "name@version"):
                    policy_mod.load_policy(path)
            doc["review_exceptions"].pop()

    def _write_policy(self, tmp, mutate):
        doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        mutate(doc)
        path = pathlib.Path(tmp) / "p.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_policy_is_validated_against_its_schema(self):
        """D25 (narwhal#953): schema violations the hand-written checks never looked at are rejected."""
        cases = {
            "exception kind outside the enum": (lambda d: d["review_exceptions"].append(
                {"kind": "bogus", "artifact": "a", "license": "MIT", "reason": "r", "reviewer": "t", "status": "approved"}), "kind"),
            "unknown top-level key": (lambda d: d.update(extra=1), "extra"),
            "unknown exception key": (lambda d: d["review_exceptions"].append(
                {"kind": "image", "artifact": "a", "license": "MIT", "reason": "r", "reviewer": "t", "status": "approved", "x": 1}), "x"),
            "empty forbidden list": (lambda d: d.update(forbidden=[]), "forbidden"),
            "exception status outside the enum": (lambda d: d["review_exceptions"].append(
                {"kind": "image", "artifact": "a", "license": "MIT", "reason": "r", "reviewer": "t", "status": "maybe"}), "status"),
        }
        for name, (mutate, needle) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(policy_mod.PolicyError, needle):
                    policy_mod.load_policy(self._write_policy(tmp, mutate))

    def test_license_on_both_allowed_and_forbidden_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_policy(tmp, lambda d: d["forbidden"].append(d["allowed"][0].swapcase()))
            with self.assertRaisesRegex(policy_mod.PolicyError, "both allowed and forbidden"):
                policy_mod.load_policy(path)

    def test_schema_with_an_unsupported_keyword_or_missing_schema_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
            schema["properties"]["policy_version"]["format"] = "date"
            odd = pathlib.Path(tmp) / "schema.json"
            odd.write_text(json.dumps(schema), encoding="utf-8")
            with self.assertRaisesRegex(policy_mod.PolicyError, "unsupported schema keyword"):
                policy_mod.load_policy(POLICY_PATH, odd)
            with self.assertRaisesRegex(policy_mod.PolicyError, "schema missing"):
                policy_mod.load_policy(POLICY_PATH, pathlib.Path(tmp) / "absent.json")

    def test_missing_or_malformed_policy_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "absent.json"
            res = subprocess.run(
                [sys.executable, str(LIB / "check-license-policy.py"), "--policy", str(missing)],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 1)
            self.assertNotIn("Traceback", res.stderr)

    def test_cli_sbom_check_rejects_forbidden_compound_and_unknown_in_cdx_and_spdx(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            cdx = d / "sbom.cdx.json"
            spdx = d / "sbom.spdx.json"
            cdx.write_text(json.dumps({
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{
                    "type": "container",
                    "name": "docker.io/test/app",
                    "version": "1.0.0",
                    "licenses": [{"expression": "MIT OR SSPLv1"}],
                }],
            }), encoding="utf-8")
            r_cdx = subprocess.run(
                [sys.executable, str(LIB / "check-license-policy.py"), "--policy", str(POLICY_PATH), "--sbom", str(cdx)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cdx.returncode, 1)
            self.assertIn("forbidden", r_cdx.stderr)

            spdx.write_text(json.dumps({
                "spdxVersion": "SPDX-2.3",
                "packages": [{
                    "SPDXID": "SPDXRef-1",
                    "name": "docker.io/test/unknown-app",
                    "versionInfo": "1.0.0",
                    "licenseConcluded": "UNKNOWN",
                    "licenseDeclared": "UNKNOWN",
                    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:oci/unknown-app"}],
                }],
            }), encoding="utf-8")
            r_spdx = subprocess.run(
                [sys.executable, str(LIB / "check-license-policy.py"), "--policy", str(POLICY_PATH), "--sbom", str(spdx)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_spdx.returncode, 1)
            self.assertIn("needs review", r_spdx.stderr)


class PackageExceptionScopeTests(unittest.TestCase):
    """D14: the one legitimate deb pass path (a package@version exception) must not read as stale."""

    PKG = "quota@4.06-1build6"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = pathlib.Path(self._tmp.name)
        doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        doc["review_exceptions"] = [
            {"kind": "package", "artifact": self.PKG, "license": "NOASSERTION", "reason": "simulated deb review",
             "reviewer": "test", "status": "approved"}]
        # A copy: the canonical policy never gets a made-up exception.
        self.policy = self.dir / "license-policy.json"
        self.policy.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    def sbom(self, with_package):
        comps = [{"type": "container", "name": "docker.io/library/busybox", "version": "1", "licenses": [{"license": {"id": "MIT"}}]}]
        if with_package:
            comps.append({"type": "library", "name": "quota", "version": "4.06-1build6", "purl": "pkg:deb/ubuntu/quota@4.06-1build6"})
        path = self.dir / "s.cdx.json"
        path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps}), encoding="utf-8")
        return path

    def run_cli(self, sbom, scope):
        return subprocess.run([sys.executable, str(LIB / "check-license-policy.py"), "--policy", str(self.policy),
                               "--sbom", str(sbom), "--scope", scope, "--strict"], capture_output=True, text=True)

    def test_repo_strict_ignores_package_exceptions(self):
        res = self.run_cli(self.sbom(with_package=False), "repo")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_bundle_scope_judges_package_exceptions(self):
        self.assertEqual(self.run_cli(self.sbom(with_package=True), "bundle").returncode, 0)
        stale = self.run_cli(self.sbom(with_package=False), "bundle")
        self.assertEqual(stale.returncode, 0, "a bundle without deb evidence did not evaluate the kind")
        doc = json.loads(self.policy.read_text(encoding="utf-8"))
        doc["review_exceptions"][-1]["artifact"] = "quota@0.0"
        self.policy.write_text(json.dumps(doc), encoding="utf-8")
        res = self.run_cli(self.sbom(with_package=True), "bundle")
        self.assertEqual(res.returncode, 1)
        self.assertIn("quota@0.0", res.stderr)

    def test_strict_requires_a_scope(self):
        res = subprocess.run([sys.executable, str(LIB / "check-license-policy.py"), "--policy", str(self.policy),
                              "--sbom", str(self.sbom(True)), "--strict"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)

    def test_completeness_gate_passes_with_a_package_exception_in_the_policy(self):
        gate_path = REPO_ROOT / "scripts" / "test" / "lib" / "check-sbom-inventory-completeness.py"
        spec = importlib.util.spec_from_file_location("completeness_gate", gate_path)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        root = self.dir / "tree"
        gate.copy_loader_inputs(REPO_ROOT, root)
        full = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        full["review_exceptions"] += json.loads(self.policy.read_text(encoding="utf-8"))["review_exceptions"]
        self.policy = self.dir / "full-policy.json"
        self.policy.write_text(json.dumps(full), encoding="utf-8")
        shutil.copy2(self.policy, root / "configs" / "license-policy.json")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(gate.main(root, None, []), 0, out.getvalue())
        # an exception of an unknown kind is still rejected (typo cannot hide)
        doc = json.loads(self.policy.read_text(encoding="utf-8"))
        doc["review_exceptions"][-1]["kind"] = "pakage"
        (root / "configs" / "license-policy.json").write_text(json.dumps(doc), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(gate.main(root, None, []), 1)


if __name__ == "__main__":
    unittest.main()
