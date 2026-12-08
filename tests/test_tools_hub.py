"""Unit and integration test suite for MyCyberAI Phase 16: Tools Hub & 32 GitHub Repositories.

Verifies:
1. Exact 32-repository catalog coverage and integrity.
2. Verified download manifest schema, pinned revisions, and storage limits.
3. Kali /opt/mycyberai-tools non-destructive storage layout and UUID mounting plan.
4. 14-point pedagogical profiles and x.x / x.x.x simplification ladder.
5. Offline simulation demonstration engine and epistemic boundaries (no live execution).
6. FastAPI REST endpoints via TestClient.
7. Frontend static assets and navigation consistency.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mycyberai.github_catalog import CATALOG, ToolCategory
from mycyberai.tools_hub.models import (
    EpistemicStatus,
    InstallationStatus,
    ToolSource,
)
from mycyberai.tools_hub.manifest import (
    MANIFEST_DATA,
    build_download_manifest,
    validate_manifest,
)
from mycyberai.tools_hub.storage_plan import (
    DISK_UUID,
    MOUNT_POINT,
    generate_setup_script,
    get_storage_plan_record,
)
from mycyberai.tools_hub.demonstration import DemonstrationEngine
from mycyberai.tools_hub.service import ToolsHubService
from mycyberai.tools_hub.routes import router as tools_hub_router
from mycyberai.tools_hub.adapter import (
    attach_tools_hub_to_academy,
    attach_tools_hub_to_app,
    attach_tools_hub_to_labs,
    attach_tools_hub_to_research,
)


class TestRepositoryManifest(unittest.TestCase):
    """Test 32-repository catalog recovery and download manifest verification."""

    def test_catalog_and_manifest_match_exactly_32_projects(self):
        """Verifies exactly 32 tools exist in catalog and manifest with no substitutions."""
        self.assertEqual(len(CATALOG), 32)
        self.assertEqual(len(MANIFEST_DATA), 32)
        self.assertEqual(set(CATALOG.keys()), set(MANIFEST_DATA.keys()))

    def test_all_11_domains_represented(self):
        """Verifies all 11 cybersecurity categories are represented."""
        categories = {tool.category for tool in CATALOG.values()}
        for cat in ToolCategory:
            self.assertIn(cat, categories)

    def test_build_and_validate_manifest(self):
        """Verifies download manifest builds cleanly and satisfies validation."""
        manifest = build_download_manifest()
        self.assertEqual(manifest.repository_count, 32)
        self.assertEqual(len(manifest.repositories), 32)
        self.assertGreater(manifest.total_estimated_storage_gb, 15.0)
        self.assertLess(manifest.total_estimated_storage_gb, 50.0)
        self.assertLessEqual(manifest.total_estimated_storage_gb, manifest.available_space_gb)

        errors = validate_manifest(manifest)
        self.assertEqual(errors, [], f"Manifest validation failed: {errors}")

    def test_manifest_entries_have_required_fields(self):
        """Verifies all entries have pinned revisions, licenses, and rollback commands."""
        manifest = build_download_manifest()
        for r in manifest.repositories:
            self.assertTrue(r.pinned_revision, f"{r.repo_id} missing pinned revision")
            self.assertTrue(r.license, f"{r.repo_id} missing license")
            self.assertTrue(r.installation_method, f"{r.repo_id} missing install method")
            self.assertTrue(r.rollback_instructions, f"{r.repo_id} missing rollback instructions")
            self.assertTrue(r.target_disk_path.startswith("/opt/mycyberai-tools/repositories/"))
            self.assertGreater(r.estimated_total_mb, 0)


class TestKaliStoragePlan(unittest.TestCase):
    """Test non-destructive Kali tools storage layout and mounting plan."""

    def test_storage_plan_record_parameters(self):
        """Verifies storage plan matches the exact confirmed environment."""
        plan = get_storage_plan_record()
        self.assertEqual(plan.mount_point, "/opt/mycyberai-tools")
        self.assertEqual(plan.disk_uuid, "8cdcb2b8-5395-451f-aded-b384454b6484")
        self.assertEqual(plan.filesystem, "ext4")
        self.assertEqual(plan.label, "MYCYBERAI_TOOLS")
        self.assertEqual(plan.allocated_disk_gb, 70.0)
        self.assertEqual(plan.free_space_gb, 65.0)

        # Check required directories
        expected_dirs = {
            "/opt/mycyberai-tools/repositories",
            "/opt/mycyberai-tools/environments",
            "/opt/mycyberai-tools/documentation",
            "/opt/mycyberai-tools/lab-fixtures",
            "/opt/mycyberai-tools/manifests",
            "/opt/mycyberai-tools/logs",
        }
        self.assertEqual(set(plan.proposed_directories), expected_dirs)

    def test_persistent_fstab_entry_format(self):
        """Verifies non-destructive UUID-based mount string for fstab."""
        plan = get_storage_plan_record()
        expected = "UUID=8cdcb2b8-5395-451f-aded-b384454b6484  /opt/mycyberai-tools  ext4  defaults,noatime,nodev  0  2"
        self.assertEqual(plan.fstab_mount_entry, expected)

    def test_setup_script_generation_safety(self):
        """Verifies generated setup script includes safety checks and no destructive commands."""
        script = generate_setup_script()
        self.assertIn("#!/usr/bin/env bash", script)
        self.assertIn("UUID 8cdcb2b8-5395-451f-aded-b384454b6484", script)
        self.assertIn("blkid -U", script)
        self.assertIn("mkdir -p", script)
        # Verify destructive actions are NOT performed
        self.assertNotIn("mkfs.ext4 /dev/", script)
        self.assertNotIn("fdisk", script)
        self.assertNotIn("gdisk", script)
        self.assertNotIn("parted", script)
        self.assertIn("Automated modification of /etc/fstab is disabled for security", script)


class TestToolsHubService(unittest.TestCase):
    """Test unified tool profiles, search, filtering, and 14-point pedagogy."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.audit_file = os.path.join(self.temp_dir.name, "audit.jsonl")
        self.engine = DemonstrationEngine(audit_file=self.audit_file)
        self.service = ToolsHubService(demo_engine=self.engine)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_list_all_tools_aggregates_github_and_kali(self):
        """Verifies service aggregates 32 GitHub projects plus Kali native tools."""
        tools = self.service.list_all_tools()
        self.assertGreaterEqual(len(tools), 32)
        github_tools = [t for t in tools if t["source"] == "GITHUB_REPO"]
        kali_tools = [t for t in tools if t["source"] == "KALI_NATIVE"]
        self.assertEqual(len(github_tools), 32)
        self.assertGreaterEqual(len(kali_tools), 1)

    def test_search_and_category_filtering(self):
        """Verifies live filtering by query, category, and source."""
        # Query search
        ghidra_results = self.service.list_all_tools(query="ghidra")
        self.assertTrue(any(t["id"] == "ghidra" for t in ghidra_results))

        # Category search
        re_tools = self.service.list_all_tools(category="reverse_engineering_and_binary_exploitation")
        self.assertTrue(all(t["category"] == "reverse_engineering_and_binary_exploitation" for t in re_tools))
        self.assertGreaterEqual(len(re_tools), 5)

        # Source filter
        github_only = self.service.list_all_tools(source="GITHUB_REPO")
        self.assertEqual(len(github_only), 32)

    def test_14_point_tool_detail_profiles(self):
        """Verifies deep profiles contain complete pedagogical breakdown and simplification ladders."""
        # Check a key GitHub tool
        ghidra = self.service.get_tool_detail("ghidra")
        self.assertIsNotNone(ghidra)
        self.assertEqual(ghidra.name, "Ghidra")
        self.assertTrue(len(ghidra.beginner_explanation) > 10)
        self.assertTrue(len(ghidra.intermediate_explanation) > 10)
        self.assertTrue(len(ghidra.advanced_explanation) > 10)
        self.assertTrue(len(ghidra.internal_mechanics) > 10)
        self.assertIn("x.x", ghidra.xx_simplification)
        self.assertIn("x.x.x", ghidra.xxx_eli5)
        self.assertFalse(ghidra.is_live_verified)
        self.assertEqual(ghidra.epistemic_status, EpistemicStatus.SIMULATED_EXAMPLE)

        # Check a Kali native tool
        nmap = self.service.get_tool_detail("nmap")
        self.assertIsNotNone(nmap)
        self.assertEqual(nmap.tool_id, "nmap")
        self.assertGreater(len(nmap.options), 0)
        self.assertGreater(len(nmap.troubleshooting), 0)


class TestOfflineDemonstrationEngine(unittest.TestCase):
    """Test offline simulation demonstrations, simplification ladder, and epistemic boundaries."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.audit_file = os.path.join(self.temp_dir.name, "audit.jsonl")
        self.engine = DemonstrationEngine(audit_file=self.audit_file)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_standard_demonstration_execution(self):
        """Verifies standard simulated demonstration outputs with line-by-line notes."""
        result = self.engine.execute_demonstration("ghidra", "Ghidra", level="standard")
        self.assertEqual(result.tool_id, "ghidra")
        self.assertEqual(result.epistemic_status, EpistemicStatus.SIMULATED_EXAMPLE)
        self.assertIn("SIMULATED OUTPUT - not executed", result.simulated_output)
        self.assertGreaterEqual(len(result.line_by_line), 2)
        self.assertTrue(result.audit_id.startswith("aud-"))

        # Verify audit record written to disk
        history = self.engine.list_audit_history("ghidra")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0].audit_id, result.audit_id)
        self.assertEqual(history[0].epistemic_status, EpistemicStatus.SIMULATED_EXAMPLE)

    def test_xx_and_xxx_simplification_levels(self):
        """Verifies x.x topic reteach and x.x.x ELI5 simulation levels."""
        # x.x level
        xx_res = self.engine.execute_demonstration("capa", "capa", level="xx_simpler")
        self.assertIn("x.x", xx_res.explanation)
        self.assertIn("Simplified Concept", xx_res.explanation)

        # x.x.x level
        xxx_res = self.engine.execute_demonstration("capa", "capa", level="xxx_eli5")
        self.assertIn("x.x.x", xxx_res.explanation)
        self.assertIn("Explain Like I'm 5", xxx_res.explanation)


class TestToolsHubAPI(unittest.TestCase):
    """Test FastAPI REST endpoints for Tools Hub."""

    def setUp(self):
        self.app = FastAPI()
        self.app.include_router(tools_hub_router)
        self.client = TestClient(self.app)

    def test_overview_endpoint(self):
        """Test GET /api/tools-hub/overview."""
        res = self.client.get("/api/tools-hub/overview")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["github_tools_count"], 32)
        self.assertGreaterEqual(data["total_tools"], 32)
        self.assertFalse(data["live_execution_enabled"])
        self.assertEqual(data["execution_posture"], "SIMULATION_FIRST_OFFLINE_ONLY")

    def test_list_tools_endpoint(self):
        """Test GET /api/tools-hub/tools."""
        res = self.client.get("/api/tools-hub/tools")
        self.assertEqual(res.status_code, 200)
        tools = res.json()
        self.assertGreaterEqual(len(tools), 32)

        # Test query parameter
        q_res = self.client.get("/api/tools-hub/tools?q=ghidra")
        self.assertEqual(q_res.status_code, 200)
        q_tools = q_res.json()
        self.assertTrue(any(t["id"] == "ghidra" for t in q_tools))

    def test_get_tool_detail_endpoint(self):
        """Test GET /api/tools-hub/tools/{tool_id}."""
        res = self.client.get("/api/tools-hub/tools/ghidra")
        self.assertEqual(res.status_code, 200)
        detail = res.json()
        self.assertEqual(detail["tool_id"], "ghidra")
        self.assertEqual(detail["epistemic_status"], "SIMULATED_EXAMPLE")
        self.assertFalse(detail["is_live_verified"])

        # 404 test
        not_found = self.client.get("/api/tools-hub/tools/nonexistent_tool_xyz")
        self.assertEqual(not_found.status_code, 404)

    def test_run_demonstration_endpoint(self):
        """Test POST /api/tools-hub/demonstrations."""
        payload = {"tool_id": "volatility3", "level": "standard"}
        res = self.client.post("/api/tools-hub/demonstrations", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["tool_id"], "volatility3")
        self.assertEqual(data["epistemic_status"], "SIMULATED_EXAMPLE")
        self.assertIn("SIMULATED OUTPUT - not executed", data["simulated_output"])

    def test_manifest_and_storage_plan_endpoints(self):
        """Test GET /api/tools-hub/manifest and /storage-plan."""
        m_res = self.client.get("/api/tools-hub/manifest")
        self.assertEqual(m_res.status_code, 200)
        manifest = m_res.json()
        self.assertEqual(manifest["repository_count"], 32)

        s_res = self.client.get("/api/tools-hub/storage-plan")
        self.assertEqual(s_res.status_code, 200)
        plan = s_res.json()
        self.assertEqual(plan["mount_point"], "/opt/mycyberai-tools")
        self.assertEqual(plan["disk_uuid"], "8cdcb2b8-5395-451f-aded-b384454b6484")


class TestToolsHubAdaptersAndFrontend(unittest.TestCase):
    """Test subsystem adapters and frontend asset presence."""

    def test_adapters(self):
        """Verifies modular adapters return active standalone bridges."""
        app = FastAPI()
        attach_tools_hub_to_app(app)
        client = TestClient(app)
        res = client.get("/api/tools-hub/overview")
        self.assertEqual(res.status_code, 200)

        academy_bridge = attach_tools_hub_to_academy()
        self.assertEqual(academy_bridge["integrated_repositories"], 32)

        labs_bridge = attach_tools_hub_to_labs()
        self.assertFalse(labs_bridge["live_execution"])

        research_bridge = attach_tools_hub_to_research()
        self.assertEqual(research_bridge["bridge_status"], "ACTIVE_STANDALONE")

    def test_frontend_assets_exist(self):
        """Verifies tools_hub.html, tools_hub.js, and tools_hub.css exist with required navigation."""
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        html_path = os.path.join(base_dir, "static", "tools_hub.html")
        js_path = os.path.join(base_dir, "static", "tools_hub.js")
        css_path = os.path.join(base_dir, "static", "tools_hub.css")

        self.assertTrue(os.path.isfile(html_path), "tools_hub.html missing")
        self.assertTrue(os.path.isfile(js_path), "tools_hub.js missing")
        self.assertTrue(os.path.isfile(css_path), "tools_hub.css missing")

        with open(html_path, "r", encoding="utf-8") as f:
            html = f.read()

        # Check required navigation items from user prompt
        for nav in ["Dashboard", "AI Teacher", "Academy", "Tools Hub", "Labs", "Research", "Models", "Settings"]:
            self.assertIn(nav, html, f"Missing navigation item: {nav}")

        # Check sections for GitHub Projects (32) and Kali Tools
        self.assertIn("GitHub Projects (32)", html)
        self.assertIn("Kali Linux Tools", html)
        self.assertIn("SIMULATED OUTPUT — NOT EXECUTED", html)


if __name__ == "__main__":
    unittest.main()
