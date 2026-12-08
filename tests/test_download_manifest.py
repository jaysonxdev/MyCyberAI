"""Unit tests for the Phase L0 Batch 1 Download and Installation Manifest."""
import unittest

from mycyberai.download_manifest import (
    DOWNLOAD_MANIFEST,
    ToolDownloadSpec,
    get_download_spec,
    list_download_manifest,
)


class TestDownloadManifest(unittest.TestCase):
    def test_manifest_contains_all_batch1_projects(self):
        """Verifies that all 4 projects for Batch 1 are in the manifest."""
        specs = list_download_manifest()
        self.assertEqual(len(specs), 4)
        expected_ids = {"ghidra", "capa", "volatility3", "yara_x"}
        self.assertEqual(set(DOWNLOAD_MANIFEST.keys()), expected_ids)

    def test_spec_fields_completeness_and_validity(self):
        """Verifies that each download specification has complete metadata."""
        for tid, spec in DOWNLOAD_MANIFEST.items():
            self.assertEqual(tid, spec.tool_id)
            self.assertTrue(spec.official_repo_url.startswith("https://"))
            self.assertTrue(spec.release_page_url.startswith("https://"))
            self.assertGreater(len(spec.proposed_version), 0)
            self.assertGreater(len(spec.supported_platforms), 0)
            self.assertGreater(len(spec.runtime_dependencies), 0)
            self.assertGreater(spec.expected_download_size_mb, 0)
            self.assertGreater(spec.expected_installed_size_mb, 0)
            self.assertIn("SHA", spec.integrity_verification_method)
            self.assertGreater(len(spec.proposed_download_commands), 0)
            self.assertGreater(len(spec.proposed_install_commands), 0)

    def test_query_helpers(self):
        """Verifies lookup helper functions."""
        ghidra = get_download_spec("ghidra")
        self.assertIsNotNone(ghidra)
        self.assertEqual(ghidra.proposed_version, "11.2")

        capa = get_download_spec("capa")
        self.assertIsNotNone(capa)
        self.assertEqual(capa.proposed_version, "7.0.1")

        vol3 = get_download_spec("volatility3")
        self.assertIsNotNone(vol3)
        self.assertEqual(vol3.proposed_version, "2.8.0")

        yr = get_download_spec("yara_x")
        self.assertIsNotNone(yr)
        self.assertEqual(yr.proposed_version, "0.8.0")

        none_spec = get_download_spec("nonexistent_tool")
        self.assertIsNone(none_spec)


if __name__ == "__main__":
    unittest.main()
