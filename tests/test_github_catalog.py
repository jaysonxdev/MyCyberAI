"""Unit and schema validation tests for the GitHub Cybersecurity Integration Catalog."""
import unittest

from mycyberai.github_catalog import (
    CATALOG,
    GitHubProjectEntry,
    IntegrationPriority,
    KaliAvailability,
    RiskClassification,
    ToolCategory,
    ToolSuitability,
    get_tool,
    list_all_tools,
    list_tools_by_category,
    list_tools_by_priority,
    list_tools_by_risk,
    list_tools_by_suitability,
    validate_catalog,
)


class TestGitHubCatalog(unittest.TestCase):
    def test_catalog_completeness_and_count(self):
        """Verifies exactly 32 security projects are cataloged across all 11 domains."""
        all_tools = list_all_tools()
        self.assertEqual(len(all_tools), 32)
        self.assertEqual(len(CATALOG), 32)

        # Check required named tools
        required_names = {
            "ghidra", "cutter", "angr", "lief", "qiling", "frida", "capa", "floss",
            "yara_x", "volatility3", "velociraptor", "hayabusa", "chainsaw", "timesketch",
            "sigma", "opencti", "intelowl", "pentestgpt", "hexstrike_ai", "gods_eye_view",
            "aflplusplus", "pwndbg", "bloodhound_ce", "binwalk", "mobsf", "prowler",
            "scoutsuite", "falco", "nmap", "readelf", "strings", "file",
        }
        self.assertEqual(set(CATALOG.keys()), required_names)

    def test_all_eleven_categories_represented(self):
        """Verifies all 11 advanced categories have at least one tool."""
        categories_in_catalog = {tool.category for tool in CATALOG.values()}
        for cat in ToolCategory:
            self.assertIn(cat, categories_in_catalog, f"Category {cat} not represented")

    def test_schema_validation_clean(self):
        """Verifies that validate_catalog returns zero issues."""
        issues = validate_catalog()
        self.assertEqual(issues, [], f"Catalog validation reported issues: {issues}")

    def test_entry_attributes_validity(self):
        """Validates that all entries have strict attributes without fabricated placeholders."""
        for tid, entry in CATALOG.items():
            self.assertEqual(tid, entry.id)
            self.assertTrue(entry.official_repo_url.startswith("https://"))
            self.assertGreater(len(entry.purpose), 20)
            self.assertIsInstance(entry.category, ToolCategory)
            self.assertIsInstance(entry.risk_classification, RiskClassification)
            self.assertIsInstance(entry.suitability, ToolSuitability)
            self.assertIsInstance(entry.integration_priority, IntegrationPriority)
            self.assertIsInstance(entry.kali_availability, KaliAvailability)
            self.assertGreater(len(entry.dependencies), 0)

    def test_query_helpers(self):
        """Verifies filtering by category, priority, suitability, and risk."""
        # Query by ID
        ghidra = get_tool("ghidra")
        self.assertIsNotNone(ghidra)
        self.assertEqual(ghidra.name, "Ghidra")
        self.assertEqual(ghidra.integration_priority, IntegrationPriority.P1)

        # Query by Category
        rev_tools = list_tools_by_category(ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION)
        rev_ids = {t.id for t in rev_tools}
        self.assertIn("ghidra", rev_ids)
        self.assertIn("angr", rev_ids)
        self.assertIn("cutter", rev_ids)

        # Query by Priority
        p1_tools = list_tools_by_priority(IntegrationPriority.P1)
        p1_ids = {t.id for t in p1_tools}
        self.assertIn("ghidra", p1_ids)
        self.assertIn("nmap", p1_ids)
        self.assertIn("capa", p1_ids)
        self.assertIn("binwalk", p1_ids)
        self.assertIn("volatility3", p1_ids)

        # Query by Suitability
        offline_tools = list_tools_by_suitability(ToolSuitability.OFFLINE_ANALYSIS)
        self.assertGreater(len(offline_tools), 10)

        # Query by Risk
        readonly_tools = list_tools_by_risk(RiskClassification.SAFE_STATIC_READONLY)
        self.assertGreater(len(readonly_tools), 8)


if __name__ == "__main__":
    unittest.main()
