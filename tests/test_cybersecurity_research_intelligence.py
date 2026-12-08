"""Comprehensive Test Suite for Phase 6: Cybersecurity Research Intelligence.
Covers:
1. Tool Explorer (profiles, options, safe syntax, simulated outputs).
2. Security Knowledge Base (persistence, SQLite pre-seeding, sync with intel_claims).
3. Evidence Correlation (chain structure, trust levels, conflict detection).
4. Research Intelligence Engine (orchestration, multi-level explanations, hallucination prevention).
5. Research-to-Teaching Integration (multi-turn CVE-2024-4577 tutoring, x.x simplification, detection query, example, graduation, go-back).
6. FastAPI Endpoints (/api/research/*, /api/tools/{tool_id}/explorer, mode='research').
"""
import json
import os
import tempfile
import unittest
from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.storage import Store
from mycyberai.evidence_correlation import EvidenceCorrelator, SourceTrust
from mycyberai.research_intelligence import ResearchIntelligenceEngine
from mycyberai.security_kb import ConfidenceLevel, RecordType, SecurityKnowledgeBase, SecurityRecord, SourceType
from mycyberai.tool_explorer import ToolExplorer
from research_receipt_fixture import nvd_receipt


class TestSecurityToolExplorer(unittest.TestCase):
    """Test Tool Explorer and verified tool profiles."""

    def test_list_tools(self):
        tools = ToolExplorer.list_tools()
        self.assertGreaterEqual(len(tools), 7)
        tool_ids = [t["tool_id"] for t in tools]
        for expected in ("nmap", "wireshark", "ghidra", "binwalk", "volatility", "yara", "strings"):
            self.assertIn(expected, tool_ids)

    def test_nmap_profile_and_simulated_output(self):
        profile = ToolExplorer.get_full_profile("nmap")
        self.assertIsNotNone(profile)
        self.assertEqual(profile["name"], "Nmap (Network Mapper)")
        self.assertIn("Linux", profile["operating_systems"])
        self.assertIn("Windows", profile["operating_systems"])
        self.assertIn("# SIMULATED OUTPUT - not executed", profile["simulated_output"])
        self.assertIn("-sV", [o["flag"] for o in profile["options"]])
        self.assertTrue(any("root" in t["error"].lower() or "privilege" in t["cause"].lower() for t in profile["troubleshooting"]))

    def test_yara_profile_and_options(self):
        profile = ToolExplorer.get_full_profile("yara")
        self.assertIsNotNone(profile)
        self.assertEqual(profile["category"], "Malware analysis")
        self.assertIn("# SIMULATED OUTPUT - not executed", profile["simulated_output"])
        self.assertIn("-s", [o["flag"] for o in profile["options"]])


class TestSecurityKnowledgeBase(unittest.TestCase):
    """Test Security Knowledge Base storage, pre-seeding, and retrieval."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_sec_kb.sqlite3")
        self.kb = SecurityKnowledgeBase(db_path=self.db_path)
        nvd_receipt(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_preseeded_records_exist(self):
        # CVE-2024-4577
        rec = self.kb.get_by_identifier("CVE-2024-4577")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.record_type, RecordType.CVE)
        self.assertIn("PHP", rec.affected_technology)
        self.assertIn("Best-Fit", rec.preconditions)
        self.assertEqual(rec.confidence, ConfidenceLevel.VERIFIED)

        # Log4Shell
        log4j = self.kb.get_by_identifier("CVE-2021-44228")
        self.assertIsNotNone(log4j)
        self.assertIn("Log4j2", log4j.affected_technology)

        # MITRE ATT&CK
        t1190 = self.kb.get_by_identifier("T1190")
        self.assertIsNotNone(t1190)
        self.assertEqual(t1190.record_type, RecordType.MITRE_ATTACK)

        # CWE
        cwe78 = self.kb.get_by_identifier("CWE-78")
        self.assertIsNotNone(cwe78)
        self.assertEqual(cwe78.record_type, RecordType.CWE)

    def test_search_knowledge_base(self):
        results = self.kb.search("php cgi")
        self.assertGreaterEqual(len(results), 1)
        self.assertEqual(results[0].identifier, "CVE-2024-4577")

    def test_list_sources(self):
        sources = self.kb.list_sources()
        self.assertGreaterEqual(len(sources), 1)
        source_types = [s["source_type"] for s in sources]
        self.assertIn("vendor_confirmed", source_types)


class TestEvidenceCorrelation(unittest.TestCase):
    """Test Evidence Correlator, trust levels, and conflict tracking."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_corr.sqlite3")
        self.kb = SecurityKnowledgeBase(db_path=self.db_path)
        nvd_receipt(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_correlation_chain_structure(self):
        rec = self.kb.get_by_identifier("CVE-2024-4577")
        chain = EvidenceCorrelator.build_from_security_record(rec, db_path=self.db_path)

        self.assertEqual(chain.entity_id, "CVE-2024-4577")
        self.assertIn("PHP", chain.affected_technology)
        self.assertIn("Best-Fit", chain.preconditions)
        self.assertGreaterEqual(len(chain.detection_methods), 1)
        self.assertGreaterEqual(len(chain.mitigation_steps), 1)
        self.assertEqual(chain.confidence, ConfidenceLevel.VERIFIED)
        self.assertEqual(chain.sources[0].trust, SourceTrust.OFFICIAL_DATABASE)

    def test_conflict_detection_across_divergent_sources(self):
        rec1 = self.kb.get_by_identifier("CVE-2024-4577")
        # Create divergent record
        rec2 = SecurityRecord(
            record_id="cve-2024-4577-thirdparty",
            record_type=RecordType.CVE,
            identifier="CVE-2024-4577",
            title="Alternative Third-Party Report on PHP Attack",
            affected_technology="PHP 8.3 only running on Linux",  # Conflicting affected technology!
            preconditions="Linux kernel 6.x",
            impact="Remote Denial of Service",
            detection="Inspect /var/log/messages",
            mitigation="Install Linux kernel patch",
            source_type=SourceType.THIRD_PARTY_REPORT,
            citation="https://example.org/blog/php-analysis",
            published_at="2024-06-15",
            retrieved_at=1718400000.0,
            confidence=ConfidenceLevel.MEDIUM,
        )

        chain = EvidenceCorrelator.build_from_security_record(rec1, additional_records=[rec2])
        self.assertGreaterEqual(len(chain.conflicts), 1)
        conflict = chain.conflicts[0]
        self.assertEqual(conflict.field_name, "affected_technology")
        self.assertIn("PHP 8.3 only running on Linux", conflict.claim_b)

    def test_unverified_chain(self):
        chain = EvidenceCorrelator.build_unverified_chain("CVE-2026-99999")
        self.assertEqual(chain.confidence, ConfidenceLevel.UNVERIFIED)
        self.assertEqual(chain.sources[0].trust, SourceTrust.UNVERIFIED)
        self.assertTrue(any("absence of local evidence" in q.lower() for q in chain.unanswered_questions))


class TestResearchIntelligenceEngine(unittest.TestCase):
    """Test Research Intelligence Engine orchestration, levels, and hallucination defense."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_rie.sqlite3")
        self.engine = ResearchIntelligenceEngine(db_path=self.db_path)
        nvd_receipt(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_verified_cve_query_and_three_levels(self):
        res = self.engine.analyze_query("Tell me about CVE-2024-4577")
        self.assertEqual(res.evidence_category, "VERIFIED")
        self.assertIn("CVE-2024-4577", res.short_answer)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2024-4577", res.source_identifiers)
        self.assertGreaterEqual(len(res.defensive_implications["detection"]), 1)
        self.assertGreaterEqual(len(res.defensive_implications["mitigation"]), 1)

        # Check Beginner level (has analogy, minimal jargon)
        beg = res.explanation_by_level["beginner"]
        self.assertIn("door", beg.lower())
        self.assertIn("hyphen", beg.lower())

        # Check Advanced level (has WideCharToMultiByte, CGI argv details)
        adv = res.explanation_by_level["advanced"]
        self.assertIn("WideCharToMultiByte", adv)
        self.assertIn("Best-Fit", adv)

    def test_fabricated_cve_hallucination_prevention(self):
        res = self.engine.analyze_query("Tell me about CVE-2026-99999")
        self.assertEqual(res.evidence_category, "UNVERIFIED")
        self.assertIn("I cannot verify this vulnerability using current sources right now.", res.short_answer)
        self.assertIn("nvd.nist.gov", res.short_answer)
        self.assertIn("absence of local evidence does not prove that an incident never occurred", res.short_answer)
        self.assertEqual(res.supporting_evidence, [])

    def test_ambiguous_incident_query(self):
        res = self.engine.analyze_query("how did the php attack in 2026 happen")
        self.assertEqual(res.evidence_category, "UNVERIFIED")
        self.assertIn("I cannot verify this incident using current sources right now.", res.short_answer)
        self.assertIn("absence of local evidence does not prove", res.short_answer)

    def test_tool_query_orchestration(self):
        res = self.engine.analyze_query("How do I use nmap safely?")
        self.assertEqual(res.evidence_category, "GENERAL_KNOWLEDGE")
        self.assertIn("Nmap", res.short_answer)
        self.assertIn("# SIMULATED OUTPUT - not executed", res.explanation_by_level["intermediate"])
        self.assertIn("-sV", res.explanation_by_level["intermediate"])


class TestResearchToTeachingIntegration(unittest.TestCase):
    """Test multi-turn research-to-teaching conversational continuity in Adaptive Teaching Engine."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_research_teaching.sqlite3")
        store = Store(self.db_path)
        store.initialize()
        settings = Settings(database=self.db_path)
        self.app = create_app(settings)
        nvd_receipt(self.db_path)
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp_dir.cleanup()

    def test_cve_teaching_conversation_sequence(self):
        # 1. Create conversation in teacher mode
        conv_resp = self.client.post("/api/conversations", json={
            "mode": "teacher",
            "teaching_level": "beginner",
            "technical_depth": "advanced",
            "explanation_depth": "deep"
        })
        self.assertEqual(conv_resp.status_code, 201)
        cid = conv_resp.json()["id"]

        # Turn 1: "Explain CVE-2024-4577"
        t1 = self.client.post(f"/api/conversations/{cid}/messages", json={
            "message": "Explain CVE-2024-4577",
            "action": "ask",
            "images": []
        })
        self.assertEqual(t1.status_code, 200)
        text1 = "".join(json.loads(line)["content"] for line in t1.iter_lines() if line and json.loads(line).get("type") == "token")
        self.assertIn("CVE-2024-4577", text1)
        self.assertIn("Best-Fit", text1)
        self.assertIn("Everyday Analogy", text1)

        # Turn 2: "x.x" (confusion - simplify without losing CVE context)
        t2 = self.client.post(f"/api/conversations/{cid}/messages", json={
            "message": "x.x",
            "action": "ask",
            "images": []
        })
        self.assertEqual(t2.status_code, 200)
        # Verify adaptive state preserved root topic
        st2 = self.app.state.teaching.adaptive_engine.get_or_create_state(cid)
        self.assertIn("CVE-2024-4577", st2["root_topic"])
        self.assertEqual(st2["teaching_level"], "beginner")

        # Turn 3: "How would defenders detect it?" (sub-concept drill)
        t3 = self.client.post(f"/api/conversations/{cid}/messages", json={
            "message": "How would defenders detect it?",
            "action": "ask",
            "images": []
        })
        self.assertEqual(t3.status_code, 200)
        text3 = "".join(json.loads(line)["content"] for line in t3.iter_lines() if line and json.loads(line).get("type") == "token")
        self.assertIn("detection", text3.lower())
        self.assertIn("CVE-2024-4577", text3)
        self.assertTrue(any(w in text3.lower() for w in ("%ad", "0xad", "log", "waf")))

        # Turn 4: "Show me an example" (request simulated demonstration)
        t4 = self.client.post(f"/api/conversations/{cid}/messages", json={
            "message": "Show me an example",
            "action": "ask",
            "images": []
        })
        self.assertEqual(t4.status_code, 200)
        text4 = "".join(json.loads(line)["content"] for line in t4.iter_lines() if line and json.loads(line).get("type") == "token")
        self.assertIn("SIMULATED", text4)
        self.assertIn("NOT EXECUTED", text4)

        # Turn 5: User answers comprehension check correctly: "%ad"
        t5 = self.client.post(f"/api/conversations/{cid}/messages", json={
            "message": "Search for %ad in the query string",
            "action": "ask",
            "images": []
        })
        self.assertEqual(t5.status_code, 200)
        text5 = "".join(json.loads(line)["content"] for line in t5.iter_lines() if line and json.loads(line).get("type") == "token")
        self.assertIn("Exactly Correct", text5)
        self.assertNotIn("Graduating", text5)
        self.assertEqual(self.app.state.teaching.adaptive_engine.get_or_create_state(cid)["teaching_level"], "beginner")

        # Turn 6: "go back" (return to parent CVE lesson)
        t6 = self.client.post(f"/api/conversations/{cid}/messages", json={
            "message": "go back",
            "action": "ask",
            "images": []
        })
        self.assertEqual(t6.status_code, 200)
        text6 = "".join(json.loads(line)["content"] for line in t6.iter_lines() if line and json.loads(line).get("type") == "token")
        self.assertIn("Returning to Core Lesson", text6)
        self.assertIn("CVE-2024-4577", text6)


class TestFastAPIResearchEndpoints(unittest.TestCase):
    """Test research API routes (/api/research/*, /api/tools/*)."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_api_research.sqlite3")
        store = Store(self.db_path)
        store.initialize()
        settings = Settings(database=self.db_path)
        self.app = create_app(settings)
        nvd_receipt(self.db_path)
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp_dir.cleanup()

    def test_post_research_query_verified_cve(self):
        resp = self.client.post("/api/research/query", json={
            "query": "CVE-2024-4577",
            "level": "intermediate"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["evidence_category"], "VERIFIED")
        self.assertIn("PHP", data["short_answer"])
        self.assertGreaterEqual(len(data["source_identifiers"]), 1)

    def test_post_research_query_unverified_cve(self):
        resp = self.client.post("/api/research/query", json={
            "query": "Tell me about CVE-2026-99999",
            "level": "intermediate"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["evidence_category"], "UNVERIFIED")
        self.assertIn("I cannot verify this vulnerability using current sources right now.", data["short_answer"])

    def test_get_research_correlate(self):
        resp = self.client.get("/api/research/correlate/CVE-2024-4577")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["entity_id"], "CVE-2024-4577")
        self.assertEqual(data["confidence"], "VERIFIED")
        self.assertGreaterEqual(len(data["detection_methods"]), 1)
        self.assertGreaterEqual(len(data["mitigation_steps"]), 1)

    def test_get_research_sources(self):
        resp = self.client.get("/api/research/sources")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("sources", data)
        self.assertGreaterEqual(len(data["sources"]), 1)

    def test_get_tool_explorer_profile(self):
        resp = self.client.get("/api/tools/nmap/explorer")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["tool_id"], "nmap")
        self.assertIn("# SIMULATED OUTPUT - not executed", data["simulated_output"])

    def test_research_mode_conversation(self):
        # Create conversation in research mode
        c_resp = self.client.post("/api/conversations", json={
            "mode": "research",
            "teaching_level": "intermediate",
            "technical_depth": "advanced",
            "explanation_depth": "deep"
        })
        self.assertEqual(c_resp.status_code, 201)
        cid = c_resp.json()["id"]

        msg_resp = self.client.post(f"/api/conversations/{cid}/messages", json={
            "message": "CVE-2024-4577",
            "action": "ask",
            "images": []
        })
        self.assertEqual(msg_resp.status_code, 200)
        text = "".join(json.loads(line)["content"] for line in msg_resp.iter_lines() if line and json.loads(line).get("type") == "token")
        self.assertIn("Cybersecurity Research Intelligence Report", text)
        self.assertIn("CVE-2024-4577", text)
        self.assertIn("VERIFIED", text)


if __name__ == "__main__":
    unittest.main()
