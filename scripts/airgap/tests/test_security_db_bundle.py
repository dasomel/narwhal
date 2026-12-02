#!/usr/bin/env python3
"""Offline CLI tests for the security DB bundle verifier."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
VERIFIER = ROOT / "scripts/airgap/lib/verify-security-db-bundle.py"
NOW = "2026-12-02T00:00:00Z"


def blob(root: pathlib.Path, data: bytes) -> dict[str, object]:
    digest = hashlib.sha256(data).hexdigest()
    path = root / "blobs/sha256" / digest
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {"mediaType": "application/octet-stream", "digest": f"sha256:{digest}", "size": len(data)}


def make_bundle(root: pathlib.Path, fetched_at: str = NOW) -> pathlib.Path:
    bundle = root / "bundle"
    layout = bundle / "trivy-db"
    layout.mkdir(parents=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n')
    config = blob(layout, b"{}")
    layer = blob(layout, b"test database")
    created = "2026-12-01T23:00:00Z"
    oci_manifest = {
        "schemaVersion": 2,
        "config": config,
        "layers": [layer],
        "annotations": {"org.opencontainers.image.created": created},
    }
    manifest_bytes = json.dumps(oci_manifest, separators=(",", ":")).encode()
    descriptor = blob(layout, manifest_bytes)
    tag = "2"
    (layout / "index.json").write_text(json.dumps({
        "schemaVersion": 2,
        "manifests": [{**descriptor, "annotations": {"org.opencontainers.image.ref.name": tag}}],
    }) + "\n")
    size_bytes = sum(p.stat().st_size for p in layout.rglob("*") if p.is_file())
    (bundle / "manifest.json").write_text(json.dumps({
        "$schema": "https://dasomel.github.io/narwhal/schemas/security-db-manifest-1.0.schema.json",
        "schema_version": "1.0",
        "generated_at": NOW,
        "scanner": {"name": "trivy", "version": "0.76.1"},
        "artifacts": [{
            "name": "trivy-db",
            "source_ref": "ghcr.io/aquasecurity/trivy-db:2",
            "tag": tag,
            "schema_version": 2,
            "digest": descriptor["digest"],
            "created_at": created,
            "fetched_at": fetched_at,
            "size_bytes": size_bytes,
        }],
    }) + "\n")
    (root / "security-db.txt").write_text("trivy-db\tghcr.io/aquasecurity/trivy-db:2\n")
    (root / "images.txt").write_text("ghcr.io/aquasecurity/trivy:0.76.1\n")
    return bundle


class SecurityDbBundleTests(unittest.TestCase):
    def run_verifier(self, root: pathlib.Path, bundle: pathlib.Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run([
            sys.executable, str(VERIFIER), "--root", str(bundle),
            "--list", str(root / "security-db.txt"), "--images", str(root / "images.txt"),
            "--now", NOW, "--size-floor-mode", "fixture",
        ], capture_output=True, text=True, check=False)

    def test_valid_bundle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            result = self.run_verifier(root, make_bundle(root))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertIn("PASS: security DB bundle verified", result.stdout)

    def test_blob_tampering_fails_with_digest_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            bundle = make_bundle(root)
            layer_digest = hashlib.sha256(b"test database").hexdigest()
            blob_path = bundle / "trivy-db/blobs/sha256" / layer_digest
            blob_path.write_bytes(b"bad database!")
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SHA-256 mismatch", result.stderr)

    def test_stale_intake_fails_with_freshness_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            bundle = make_bundle(root, "2026-11-20T00:00:00Z")
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("stale fetched_at", result.stderr)

    def test_missing_artifact_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root)
            # list gains a second artifact the manifest lacks; trivy-db stays, manifest stays non-empty
            with (root / "security-db.txt").open("a") as fh:
                fh.write("trivy-checks\tghcr.io/aquasecurity/trivy-checks:1\n")
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing required artifact", result.stderr)

    def test_extra_artifact_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root); doc = json.loads((bundle / "manifest.json").read_text())
            doc["artifacts"].append({**doc["artifacts"][0], "name": "extra-db"}); (bundle / "manifest.json").write_text(json.dumps(doc))
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0); self.assertIn("unlisted artifact(s)", result.stderr)

    def test_size_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root); doc = json.loads((bundle / "manifest.json").read_text())
            doc["artifacts"][0]["size_bytes"] += 1; (bundle / "manifest.json").write_text(json.dumps(doc))
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0); self.assertIn("actual layout size", result.stderr)

    def test_future_timestamp_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root); doc = json.loads((bundle / "manifest.json").read_text())
            doc["artifacts"][0]["fetched_at"] = "2026-12-03T00:00:00Z"; (bundle / "manifest.json").write_text(json.dumps(doc))
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0); self.assertIn("fetched_at is in the future", result.stderr)

    def test_symlinked_blob_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root); digest = hashlib.sha256(b"test database").hexdigest()
            p = bundle / "trivy-db/blobs/sha256" / digest; p.unlink(); p.symlink_to("/dev/null")
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0); self.assertIn("symlink or non-regular file", result.stderr)

    def test_stray_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root); (bundle / "trivy-db/stray").write_text("x")
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0); self.assertIn("unreferenced or stray", result.stderr)

    def test_schema_version_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root); doc = json.loads((bundle / "manifest.json").read_text())
            doc["artifacts"][0]["schema_version"] = 1; (bundle / "manifest.json").write_text(json.dumps(doc))
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0); self.assertIn("incompatible schema_version", result.stderr)

    def test_index_digest_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp); bundle = make_bundle(root); p = bundle / "trivy-db/index.json"; idx = json.loads(p.read_text())
            idx["manifests"][0]["digest"] = "sha256:" + "0" * 64; p.write_text(json.dumps(idx))
            result = self.run_verifier(root, bundle)
            self.assertNotEqual(result.returncode, 0); self.assertIn("index.json digest", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
