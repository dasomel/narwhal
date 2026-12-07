import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from test_oci_layout import Layout

AIRGAP = pathlib.Path(__file__).resolve().parents[1]
LIB = AIRGAP / "lib"
REPO_ROOT = AIRGAP.parents[1]
POLICY = REPO_ROOT / "configs" / "license-policy.json"
BUILD_SBOM = LIB / "build_sbom.py"
VERIFY_SBOM = LIB / "verify-sbom-evidence.py"
GATE = AIRGAP / "09-verify-bundle-completeness.sh"


class SbomDeterminismAndEvidenceTests(unittest.TestCase):
    def _build_repo_sboms(self, out_dir: pathlib.Path, commit: str = "a" * 40, run_id: str = "777"):
        cdx = out_dir / "sbom.cdx.json"
        spdx = out_dir / "sbom.spdx.json"
        ev = out_dir / "release-evidence.json"
        r = subprocess.run([
            sys.executable, str(BUILD_SBOM),
            "--from-repo", str(REPO_ROOT),
            "--arch", "amd64",
            "--commit", commit,
            "--workflow-run-id", run_id,
            "--policy", str(POLICY),
            "--output", str(cdx),
            "--spdx-output", str(spdx),
            "--evidence-output", str(ev),
            "--write-checksums",
        ], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return cdx, spdx, ev

    def test_repo_sbom_and_evidence_are_byte_deterministic_and_timestamp_free(self):
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            d1, d2 = pathlib.Path(t1), pathlib.Path(t2)
            cdx1, spdx1, ev1 = self._build_repo_sboms(d1)
            cdx2, spdx2, ev2 = self._build_repo_sboms(d2)

            for p1, p2 in ((cdx1, cdx2), (spdx1, spdx2), (ev1, ev2)):
                self.assertEqual(p1.read_bytes(), p2.read_bytes(), f"{p1.name} was not byte-deterministic")

            cdx_doc = json.loads(cdx1.read_text(encoding="utf-8"))
            self.assertEqual(cdx_doc["bomFormat"], "CycloneDX")
            self.assertEqual(cdx_doc["specVersion"], "1.5")
            self.assertNotIn("timestamp", cdx_doc["metadata"])
            self.assertNotIn("serialNumber", cdx_doc)

            spdx_doc = json.loads(spdx1.read_text(encoding="utf-8"))
            self.assertEqual(spdx_doc["spdxVersion"], "SPDX-2.3")
            self.assertNotIn("created", spdx_doc["creationInfo"])

            ev_doc = json.loads(ev1.read_text(encoding="utf-8"))
            self.assertEqual(ev_doc["source_commit_sha"], "a" * 40)
            self.assertEqual(ev_doc["provenance"]["workflow_run_id"], "777")
            self.assertEqual(len(ev_doc["sboms"]), 2)

            v = subprocess.run([
                sys.executable, str(VERIFY_SBOM),
                "--repo-root", str(REPO_ROOT),
                "--sbom-cdx", str(cdx1),
                "--sbom-spdx", str(spdx1),
                "--evidence", str(ev1),
                "--policy", str(POLICY),
            ], capture_output=True, text=True)
            self.assertEqual(v.returncode, 0, v.stderr)

    def test_bundle_sbom_determinism_even_with_reordered_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            b1 = pathlib.Path(tmp) / "b1-arm64"
            b2 = pathlib.Path(tmp) / "b2-arm64"
            imgs = ("docker.io/library/busybox:1.36", "docker.io/valkey/valkey:8-alpine")
            for b, order in ((b1, imgs), (b2, tuple(reversed(imgs)))):
                b.mkdir()
                for img in order:
                    lay = Layout(b, img)
                    lay.index(lay.image()[0])
                (b / "manifest.txt").write_text("\n".join(order) + "\n")
                subprocess.run([
                    "bash", str(AIRGAP / "08-generate-sbom.sh"),
                    "--bundle", str(b),
                    "--commit", "b" * 40,
                    "--workflow-run-id", "888",
                ], check=True, capture_output=True, text=True)
            for fname in ("sbom.cdx.json", "sbom.spdx.json", "sbom-evidence.json"):
                self.assertEqual((b1 / fname).read_bytes(), (b2 / fname).read_bytes(), fname)

    def test_verify_sbom_evidence_mutations_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            cdx, spdx, ev = self._build_repo_sboms(d)

            def run_verify():
                return subprocess.run([
                    sys.executable, str(VERIFY_SBOM),
                    "--repo-root", str(REPO_ROOT),
                    "--sbom-cdx", str(cdx),
                    "--sbom-spdx", str(spdx),
                    "--evidence", str(ev),
                    "--policy", str(POLICY),
                ], capture_output=True, text=True)

            self.assertEqual(run_verify().returncode, 0)

            orig_cdx = cdx.read_bytes()
            orig_cdx_sha = (d / "sbom.cdx.json.sha256").read_bytes()
            orig_spdx = spdx.read_bytes()
            orig_spdx_sha = (d / "sbom.spdx.json.sha256").read_bytes()
            orig_ev = ev.read_bytes()

            def restore():
                cdx.write_bytes(orig_cdx)
                (d / "sbom.cdx.json.sha256").write_bytes(orig_cdx_sha)
                spdx.write_bytes(orig_spdx)
                (d / "sbom.spdx.json.sha256").write_bytes(orig_spdx_sha)
                ev.write_bytes(orig_ev)

            # 1. Tampered CycloneDX SBOM checksum mismatch
            doc = json.loads(orig_cdx.decode("utf-8"))
            doc["components"][0]["licenses"] = [{"expression": "MIT OR SSPLv1"}]
            new_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            cdx.write_bytes(new_bytes)
            r = run_verify()
            self.assertEqual(r.returncode, 1)
            self.assertIn("checksum mismatch", r.stderr)

            # 2. Even if sidecar and evidence checksums are re-signed, forbidden compound license fails
            new_hex = hashlib.sha256(new_bytes).hexdigest()
            (d / "sbom.cdx.json.sha256").write_text(f"{new_hex}  sbom.cdx.json\n")
            ev_doc = json.loads(orig_ev.decode("utf-8"))
            ev_doc["sboms"][0]["sha256"] = f"sha256:{new_hex}"
            ev.write_text(json.dumps(ev_doc, indent=2, sort_keys=True) + "\n")
            ev_hex = hashlib.sha256(ev.read_bytes()).hexdigest()
            (d / "release-evidence.json.sha256").write_text(f"{ev_hex}  release-evidence.json\n")
            r = run_verify()
            self.assertEqual(r.returncode, 1)
            self.assertIn("forbidden", r.stderr)
            restore()

            # 3. Missing inventory entry in SBOM fails
            doc = json.loads(orig_cdx.decode("utf-8"))
            doc["components"] = [c for c in doc["components"] if c["type"] != "container" or c["name"] != "busybox"]
            new_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            cdx.write_bytes(new_bytes)
            new_hex = hashlib.sha256(new_bytes).hexdigest()
            (d / "sbom.cdx.json.sha256").write_text(f"{new_hex}  sbom.cdx.json\n")
            r = run_verify()
            self.assertEqual(r.returncode, 1)
            self.assertIn("missing", r.stderr.lower())
            restore()

            # 4. Injected timestamp fails determinism check
            doc = json.loads(orig_cdx.decode("utf-8"))
            doc["metadata"]["timestamp"] = "2026-12-07T00:00:00Z"
            new_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            cdx.write_bytes(new_bytes)
            new_hex = hashlib.sha256(new_bytes).hexdigest()
            (d / "sbom.cdx.json.sha256").write_text(f"{new_hex}  sbom.cdx.json\n")
            r = run_verify()
            self.assertEqual(r.returncode, 1)
            self.assertIn("timestamp", r.stderr)
            restore()

            # 5. Missing SPDX SBOM fails
            spdx.unlink()
            r = run_verify()
            self.assertEqual(r.returncode, 1)
            self.assertIn("SPDX SBOM missing", r.stderr)
            restore()

    def test_completeness_gate_rejects_sbom_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = pathlib.Path(tmp) / "bundle-arm64"
            b.mkdir()
            img = "docker.io/library/busybox:1.36"
            lay = Layout(b, img)
            lay.index(lay.image()[0])
            (b / "list.txt").write_text(img + "\n")
            (b / "manifest.txt").write_text(img + "\n")
            (b / "digests.tsv").write_text(f"{img}\tsha256:{'b' * 64}\t2026-10-15T00:00:00Z\tcrane\n")
            subprocess.run([
                sys.executable, "-I", str(LIB / "verify-oci-layout.py"),
                "--bundle", str(b),
                "--images", str(b / "list.txt"),
                "--inventory-out", str(b / "images.digests.json"),
                "--platform", "linux/arm64",
            ], check=True, capture_output=True)
            subprocess.run([
                "bash", str(AIRGAP / "08-generate-sbom.sh"),
                "--bundle", str(b),
                "--commit", "c" * 40,
            ], check=True, capture_output=True)

            # Mutate the container digest inside sbom.cdx.json + re-hash sidecar/evidence
            cdx_path = b / "sbom.cdx.json"
            cdx_doc = json.loads(cdx_path.read_text())
            cdx_doc["components"][0]["hashes"][0]["content"] = "0" * 64
            cdx_bytes = (json.dumps(cdx_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            cdx_path.write_bytes(cdx_bytes)
            cdx_hex = hashlib.sha256(cdx_bytes).hexdigest()
            (b / "sbom.cdx.json.sha256").write_text(f"{cdx_hex}  sbom.cdx.json\n")
            ev_path = b / "sbom-evidence.json"
            ev_doc = json.loads(ev_path.read_text())
            ev_doc["sboms"][0]["sha256"] = f"sha256:{cdx_hex}"
            ev_bytes = (json.dumps(ev_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            ev_path.write_bytes(ev_bytes)
            ev_hex = hashlib.sha256(ev_bytes).hexdigest()
            (b / "sbom-evidence.json.sha256").write_text(f"{ev_hex}  sbom-evidence.json\n")

            res = subprocess.run([
                "bash", str(GATE),
                "--list", str(b / "list.txt"),
                "--bundle", str(b),
                "--digests", str(b / "digests.tsv"),
                "--policy", str(POLICY),
            ], capture_output=True, text=True)
            self.assertEqual(res.returncode, 1)
            self.assertIn("digest mismatch", res.stderr)


if __name__ == "__main__":
    unittest.main()
