import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from reviewed_package_assets import record_assets, verify_assets


class ReviewedPackageAssetsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.packages = self.root / "packages"
        self.packages.mkdir()
        # Deliberately inert bytes: no package code or source build hooks are executed.
        self.names = [
            "semantic_link_labs-0.18.1-py3-none-any.whl",
            "semantic_link_sempy-0.14.3-py3-none-any.whl",
            "pyspark-4.3.0.tar.gz",
        ]
        for name in self.names:
            (self.packages / name).write_bytes(name.encode())
        self.manifest = self.root / "reviewed-assets.json"

    def record(self, requested="0.18.1", resolved="0.18.1"):
        return record_assets(self.packages, self.manifest, "semantic-link-labs", requested, resolved, "123")

    def verify(self, name="semantic-link-labs", version="0.18.1", run_id="123"):
        return verify_assets(self.packages, self.manifest, name, version, run_id)

    def test_mixed_wheels_and_source_round_trip(self):
        recorded = self.record()
        self.assertEqual(self.verify(), recorded)
        self.assertEqual(len(recorded["files"]), 3)

    def test_latest_remains_the_exact_reviewed_version(self):
        self.record(requested="latest")
        self.assertEqual(self.verify(version="latest")["packageVersion"], "0.18.1")

    def test_normalized_name_is_accepted(self):
        self.record()
        self.assertEqual(self.verify(name="Semantic_Link.Labs")["packageVersion"], "0.18.1")

    def test_modified_bytes_rejected_even_with_same_size(self):
        self.record()
        path = self.packages / self.names[0]
        path.write_bytes(b"x" * path.stat().st_size)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.verify()

    def test_missing_and_extra_assets_rejected(self):
        self.record()
        path = self.packages / self.names[-1]
        original = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "file set changed"):
            self.verify()
        path.write_bytes(original)
        (self.packages / "unreviewed-1.0.tar.gz").write_bytes(b"new")
        with self.assertRaisesRegex(ValueError, "file set changed"):
            self.verify()

    def test_wrong_run_package_and_version_rejected(self):
        self.record()
        for kwargs in ({"run_id": "456"}, {"name": "another"}, {"version": "0.18.2"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.verify(**kwargs)

    def test_missing_inventory_requires_new_review(self):
        with self.assertRaisesRegex(ValueError, "new security review"):
            self.verify()

    def test_empty_or_partial_acquisition_cannot_be_recorded(self):
        self.record()
        for name in self.names:
            (self.packages / name).unlink()
        with self.assertRaisesRegex(ValueError, "No reviewed package"):
            self.record()
        self.assertFalse(self.manifest.exists())
        (self.packages / self.names[-1]).write_bytes(b"dependency only")
        with self.assertRaisesRegex(ValueError, "do not contain"):
            self.record()

    def test_requested_version_must_match_installed_version(self):
        with self.assertRaisesRegex(ValueError, "version does not match"):
            self.record(resolved="0.18.2")

    def test_duplicate_inventory_entry_rejected(self):
        data = self.record()
        data["files"].append(data["files"][0])
        self.manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "file set changed"):
            self.verify()

    def test_symlink_and_unexpected_file_rejected(self):
        (self.packages / "instructions.txt").write_text("not a distribution")
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            self.record()
        (self.packages / "instructions.txt").unlink()
        try:
            (self.packages / "linked-1.0.tar.gz").symlink_to(self.packages / self.names[-1])
        except OSError:
            self.skipTest("Symlinks not available on this platform")
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            self.record()

    def test_source_primary_package_supported(self):
        (self.packages / self.names[0]).unlink()
        (self.packages / "semantic_link_labs-0.18.1.tar.gz").write_bytes(b"source primary")
        self.record()
        self.assertTrue(self.verify()["mainFile"].endswith(".tar.gz"))

    def test_valid_prerelease_wheel_version(self):
        (self.packages / self.names[0]).unlink()
        (self.packages / "semantic_link_labs-0.19.0rc1-py3-none-any.whl").write_bytes(b"prerelease")
        self.record(requested="0.19.0rc1", resolved="0.19.0rc1")
        self.assertEqual(self.verify(version="0.19.0rc1")["packageVersion"], "0.19.0rc1")

    def test_invalid_or_incomplete_inventory_rejected(self):
        recorded = self.record()
        for field in ("files", "mainFile", "schemaVersion"):
            data = dict(recorded)
            del data[field]
            self.manifest.write_text(json.dumps(data))
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify()

    def test_corrupt_inventory_cli_returns_controlled_failure(self):
        for contents in ("not json", "[]"):
            self.manifest.write_text(contents)
            result = subprocess.run([
                sys.executable, str(Path(__file__).resolve().parents[1] / "scripts/reviewed_package_assets.py"),
                "verify", "--package-dir", str(self.packages), "--manifest", str(self.manifest),
                "--package-name", "semantic-link-labs", "--run-id", "123",
            ], capture_output=True, text=True, check=False)
            with self.subTest(contents=contents):
                self.assertEqual(result.returncode, 1)
                self.assertIn("Reviewed package assets:", result.stderr)
                self.assertNotIn("Traceback", result.stderr)


class WorkflowPublicationAssetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflow_path = Path(__file__).resolve().parents[1] / ".github/workflows/package-validation-windows.yml"
        cls.workflow = workflow_path.read_text(encoding="utf-8")
        cls.scan, cls.publish = cls.workflow.split("  publish-artifact:", 1)

    def test_publication_never_downloads_or_builds_packages(self):
        self.assertIsNone(re.search(r"^\s*(?:python -m )?pip (?:download|install)\b", self.publish, re.MULTILINE))
        self.assertNotIn("--only-binary", self.publish)
        self.assertNotIn("--no-binary", self.publish)

    def test_immutable_artifact_and_successful_scan_are_required(self):
        self.assertIn("package_artifact_id: ${{ steps.package-assets.outputs.artifact-id }}", self.scan)
        self.assertIn("reviewed-package-${{ github.run_id }}-attempt-${{ github.run_attempt }}", self.scan)
        self.assertIn("artifact-ids: ${{ needs.security-scan.outputs.package_artifact_id }}", self.publish)
        self.assertIn("merge-multiple: true", self.publish)
        self.assertIn("needs.security-scan.result == 'success'", self.publish)
        self.assertIn("needs.security-scan.outputs.package_artifact_id != ''", self.publish)
        self.assertIn("needs.manual-approval.result == 'success'", self.publish)

    def test_verification_and_version_pinning_precede_publication_credentials(self):
        verify_position = self.publish.index("- name: Verify reviewed package assets")
        credentials_position = self.publish.index("GH_TOKEN: ${{ secrets.REPO_WRITE_TOKEN }}")
        self.assertLess(verify_position, credentials_position)
        self.assertIn("PACKAGE_VERSION=$($reviewedAssets.packageVersion)", self.publish[verify_position:credentials_position])
        self.assertIn("partial files cannot be approved", self.scan)
        self.assertIn("Package installation failed", self.scan)


if __name__ == "__main__":
    unittest.main()