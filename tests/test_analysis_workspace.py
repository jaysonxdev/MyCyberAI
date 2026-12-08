"""Comprehensive unit, integration, and security regression tests for the
Secure File Upload & Reverse Engineering Workspace.
"""
from __future__ import annotations

import base64
import hashlib
import io
import shutil
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.github_catalog import get_master_catalog, MASTER_CATALOG
from mycyberai.secure_workspace import (
    AnalysisDatabase,
    AnalysisPipeline,
    AnalysisState,
    ArchiveBombError,
    ArchiveSafetyReport,
    FileType,
    InvalidStateTransitionError,
    QuarantineStorage,
    SecureWorkspaceManager,
    SecurityViolationError,
    UploadManager,
    check_disk_space,
    detect_file_type,
    inspect_archive_safety,
    sanitize_filename,
    validate_local_source_path,
    validate_safe_path,
)


class TestSecureWorkspace(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_quarantine_"))
        self.manager = SecureWorkspaceManager(self.temp_dir)
        self.app = create_app()
        # Override workspace manager in app state to use our test temp dir
        from mycyberai.analysis_routes import analysis_router
        self.app.include_router(analysis_router(self.manager))
        self.client = TestClient(self.app)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ---------------------------------------------------------------------------------------------
    # 1. Content-Based File Type Detection
    # ---------------------------------------------------------------------------------------------

    def test_detect_pe_executable_and_dll(self):
        """Verifies accurate detection of Windows PE executables and DLLs via magic bytes."""
        # Create minimal synthetic PE32 (MZ + PE signature)
        dos_header = bytearray(64)
        dos_header[:2] = b"MZ"
        struct.pack_into("<I", dos_header, 0x3C, 64)  # e_lfanew = 64
        pe_header = bytearray(32)
        pe_header[:4] = b"PE\x00\x00"
        struct.pack_into("<H", pe_header, 4, 0x8664)  # Machine = x86_64
        struct.pack_into("<H", pe_header, 22, 0x0002) # Characteristics = Executable image

        exe_bytes = bytes(dos_header + pe_header)
        meta_exe = detect_file_type(exe_bytes, "test.exe")
        self.assertEqual(meta_exe.file_type, FileType.EXE)
        self.assertEqual(meta_exe.architecture, "x86_64")
        self.assertIn("Executable", meta_exe.magic_summary)

        # Make it a DLL (Characteristics | 0x2000)
        struct.pack_into("<H", pe_header, 22, 0x2002)
        dll_bytes = bytes(dos_header + pe_header)
        meta_dll = detect_file_type(dll_bytes, "library.dll")
        self.assertEqual(meta_dll.file_type, FileType.DLL)
        self.assertIn("Dynamic Link Library", meta_dll.magic_summary)

    def test_detect_elf_format(self):
        """Verifies detection of ELF32 and ELF64 binaries."""
        # ELF64 x86_64
        elf_header = bytearray(32)
        elf_header[:4] = b"\x7fELF"
        elf_header[4] = 2  # 64-bit
        elf_header[5] = 1  # LSB
        struct.pack_into("<H", elf_header, 18, 0x3E)  # x86_64
        meta_elf = detect_file_type(bytes(elf_header), "sample")
        self.assertEqual(meta_elf.file_type, FileType.ELF)
        self.assertEqual(meta_elf.architecture, "x86_64")
        self.assertIn("ELF 64-bit", meta_elf.magic_summary)

    def test_detect_zip_and_apk(self):
        """Verifies distinction between standard ZIP and Android APK."""
        # Standard zip
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("test.txt", "hello world")
        zip_bytes = zip_buf.getvalue()
        meta_zip = detect_file_type(zip_bytes, "archive.zip")
        self.assertEqual(meta_zip.file_type, FileType.ZIP)

        # APK containing AndroidManifest.xml
        apk_buf = io.BytesIO()
        with zipfile.ZipFile(apk_buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
        apk_bytes = apk_buf.getvalue()
        meta_apk = detect_file_type(apk_bytes, "app.apk")
        self.assertEqual(meta_apk.file_type, FileType.APK)
        self.assertEqual(meta_apk.architecture, "Dalvik/JVM")

    def test_detect_pcap_and_pcapng(self):
        """Verifies detection of standard pcap and pcapng captures."""
        pcap_data = b"\xd4\xc3\xb2\xa1" + b"\x00" * 28
        meta_pcap = detect_file_type(pcap_data, "traffic.pcap")
        self.assertEqual(meta_pcap.file_type, FileType.PCAP)

        pcapng_data = b"\x0a\x0d\x0d\x0a" + b"\x00" * 28
        meta_pcapng = detect_file_type(pcapng_data, "traffic.pcapng")
        self.assertEqual(meta_pcapng.file_type, FileType.PCAP)

    def test_detect_memory_dump_and_firmware(self):
        """Verifies detection of memory snapshots and firmware formats."""
        minidump_data = b"MDMP" + b"\x00" * 32
        meta_dmp = detect_file_type(minidump_data, "crash.dmp")
        self.assertEqual(meta_dmp.file_type, FileType.MEMORY_DUMP)

        uboot_fw = b"\x27\x05\x19\x56" + b"\x00" * 32
        meta_fw = detect_file_type(uboot_fw, "firmware.bin")
        self.assertEqual(meta_fw.file_type, FileType.FIRMWARE)

    def test_detect_source_code_and_pdf_images(self):
        """Verifies detection of source code, PDFs, and image formats."""
        c_code = b'#include <stdio.h>\nint main() { printf("ok"); return 0; }'
        meta_src = detect_file_type(c_code, "program.c")
        self.assertEqual(meta_src.file_type, FileType.SOURCE_CODE)
        self.assertTrue(meta_src.is_text)

        pdf_bytes = b"%PDF-1.7\n%raw content"
        meta_pdf = detect_file_type(pdf_bytes, "doc.pdf")
        self.assertEqual(meta_pdf.file_type, FileType.PDF)

        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
        meta_png = detect_file_type(png_bytes, "img.png")
        self.assertEqual(meta_png.file_type, FileType.IMAGE)

    # ---------------------------------------------------------------------------------------------
    # 2. Security & Sanitization Guardrails
    # ---------------------------------------------------------------------------------------------

    def test_sanitize_filename_prevents_traversal(self):
        """Verifies that untrusted filenames with traversal tricks are strictly sanitized."""
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename("..\\..\\windows\\system32\\cmd.exe"), "cmd.exe")
        self.assertEqual(sanitize_filename("C:\\malicious\\payload.exe"), "payload.exe")
        self.assertEqual(sanitize_filename("valid_sample-1.0.bin"), "valid_sample-1.0.bin")
        self.assertEqual(sanitize_filename(""), "sample.bin")
        self.assertEqual(sanitize_filename("..."), "sample.bin")

    def test_validate_safe_path_boundary_enforcement(self):
        """Verifies validate_safe_path blocks path traversal escapes."""
        base = self.temp_dir / "quarantine"
        base.mkdir()
        valid = base / "sample1"
        valid.mkdir()
        self.assertEqual(validate_safe_path(base, valid), valid.resolve())

        escape = base / "../outside"
        with self.assertRaises(SecurityViolationError):
            validate_safe_path(base, escape)

    def test_validate_local_source_path_blocks_sensitive_paths(self):
        """Verifies that protected host files or non-existent files are rejected."""
        with self.assertRaises(FileNotFoundError):
            validate_local_source_path("C:\\non_existent_file_xyz123.bin")

        with self.assertRaises(SecurityViolationError):
            validate_local_source_path("C:\\Windows\\System32\\config\\SAM")

    def test_inspect_archive_safety_rejects_bombs_and_traversal(self):
        """Verifies archive bomb inspection catches excessive files, ratios, and traversal."""
        # 1. Excessive file count bomb
        bomb_count = self.temp_dir / "bomb_count.zip"
        with zipfile.ZipFile(bomb_count, "w") as zf:
            for i in range(15):
                zf.writestr(f"file_{i}.txt", "test")
        report = inspect_archive_safety(bomb_count, max_files=10)
        self.assertFalse(report.is_safe)
        self.assertIn("exceeds limit", report.rejection_reason)

        # 2. Path traversal in zip member name
        traversal_zip = self.temp_dir / "traversal.zip"
        with zipfile.ZipFile(traversal_zip, "w") as zf:
            zf.writestr("../../escaped.sh", "echo bad")
        report_tr = inspect_archive_safety(traversal_zip)
        self.assertFalse(report_tr.is_safe)
        self.assertIn("Path traversal detected", report_tr.rejection_reason)

        # 3. Excessive uncompressed size
        big_zip = self.temp_dir / "big.zip"
        with zipfile.ZipFile(big_zip, "w") as zf:
            zf.writestr("big.bin", "A" * 50_000)
        report_big = inspect_archive_safety(big_zip, max_uncompressed_bytes=10_000)
        self.assertFalse(report_big.is_safe)
        self.assertIn("exceeds limit", report_big.rejection_reason)

        # 4. Safe zip passes
        safe_zip = self.temp_dir / "safe.zip"
        with zipfile.ZipFile(safe_zip, "w") as zf:
            zf.writestr("benign.txt", "harmless content")
        report_safe = inspect_archive_safety(safe_zip)
        self.assertTrue(report_safe.is_safe)
        self.assertEqual(report_safe.total_files, 1)

    # ---------------------------------------------------------------------------------------------
    # 3. Chunked Streaming Upload Lifecycle & Cancellation
    # ---------------------------------------------------------------------------------------------

    def test_chunked_upload_lifecycle(self):
        """Verifies complete chunked streaming upload, progress tracking, and hash verification."""
        test_payload = b"Hello MyCyberAI Secure Workspace! " * 500  # ~17 KB
        expected_sha = hashlib.sha256(test_payload).hexdigest()
        expected_md5 = hashlib.md5(test_payload).hexdigest()

        chunk_size = 4096
        chunks = [test_payload[i:i + chunk_size] for i in range(0, len(test_payload), chunk_size)]
        total_chunks = len(chunks)

        # 1. Init session
        session = self.manager.uploads.init_session(
            filename="firmware_dump.bin",
            total_size=len(test_payload),
            total_chunks=total_chunks,
            chunk_size=chunk_size,
        )
        self.assertEqual(session.status, "in_progress")
        self.assertEqual(session.progress_percent(), 0.0)

        # 2. Append chunks (in order)
        for idx, chunk_data in enumerate(chunks):
            s = self.manager.uploads.append_chunk(session.session_id, idx, chunk_data)
            self.assertIn(idx, s.received_chunks)

        self.assertEqual(session.progress_percent(), 100.0)

        # 3. Complete session
        payload_path, sha, md5, written = self.manager.uploads.complete_session(session.session_id)
        self.assertEqual(sha, expected_sha)
        self.assertEqual(md5, expected_md5)
        self.assertEqual(written, len(test_payload))
        self.assertTrue(payload_path.exists())
        self.assertEqual(payload_path.read_bytes(), test_payload)

    def test_chunked_upload_cancellation_cleans_up(self):
        """Verifies that canceling an upload session removes all temporary parts."""
        session = self.manager.uploads.init_session(
            filename="cancelled_file.bin",
            total_size=1000,
            total_chunks=2,
            chunk_size=500,
        )
        self.manager.uploads.append_chunk(session.session_id, 0, b"part1" * 100)
        self.assertTrue(session.temp_dir.exists())

        # Cancel
        self.manager.uploads.cancel_session(session.session_id)
        self.assertNotIn(session.session_id, self.manager.uploads.sessions)
        self.assertFalse(session.temp_dir.exists())

    # ---------------------------------------------------------------------------------------------
    # 4. State Machine & Pipeline Enforcement
    # ---------------------------------------------------------------------------------------------

    def test_state_machine_valid_and_invalid_transitions(self):
        """Verifies state machine enforces valid edges and rejects illegal transitions."""
        payload = b"test payload"
        sample = self.manager.pipeline.ingest_direct_upload("state_test.bin", payload)
        sample_id = sample["id"]

        # Directly uploaded and validated
        current = self.manager.db.get_sample(sample_id)
        self.assertEqual(current["status"], AnalysisState.VALIDATED.value)

        # VALIDATED -> QUEUED is valid
        self.manager.db.update_sample_status(sample_id, AnalysisState.QUEUED)
        self.assertEqual(self.manager.db.get_sample(sample_id)["status"], AnalysisState.QUEUED.value)

        # QUEUED -> COMPLETED directly is INVALID (must go through ANALYZING)
        with self.assertRaises(InvalidStateTransitionError):
            self.manager.db.update_sample_status(sample_id, AnalysisState.COMPLETED)

        # QUEUED -> ANALYZING is valid
        self.manager.db.update_sample_status(sample_id, AnalysisState.ANALYZING)
        # ANALYZING -> COMPLETED is valid
        self.manager.db.update_sample_status(sample_id, AnalysisState.COMPLETED)

        # COMPLETED is terminal; cannot transition back to QUEUED
        with self.assertRaises(InvalidStateTransitionError):
            self.manager.db.update_sample_status(sample_id, AnalysisState.QUEUED)

    # ---------------------------------------------------------------------------------------------
    # 5. Simulation-Only Tool Execution & Provenance
    # ---------------------------------------------------------------------------------------------

    def test_run_analysis_pipeline_simulation_only(self):
        """Verifies analysis runs Ghidra, capa, and YARA-X adapters in simulation-only mode."""
        # Create synthetic PE sample
        dos_header = bytearray(64)
        dos_header[:2] = b"MZ"
        struct.pack_into("<I", dos_header, 0x3C, 64)
        pe_header = bytearray(32)
        pe_header[:4] = b"PE\x00\x00"
        struct.pack_into("<H", pe_header, 4, 0x8664)
        struct.pack_into("<H", pe_header, 22, 0x0002)

        sample = self.manager.pipeline.ingest_direct_upload("synthetic_malware.exe", bytes(dos_header + pe_header))
        sample_id = sample["id"]
        self.assertEqual(sample["detected_type"], FileType.EXE.value)

        # Run analysis pipeline
        analyses = self.manager.pipeline.run_analysis(sample_id)
        self.assertEqual(len(analyses), 3)  # ghidra, capa, yara_x

        tools_run = [a["tool_key"] for a in analyses]
        self.assertIn("ghidra", tools_run)
        self.assertIn("capa", tools_run)
        self.assertIn("yara_x", tools_run)

        for a in analyses:
            self.assertEqual(a["is_simulated"], 1)
            self.assertEqual(a["status"], "completed")
            self.assertIn("SIMULATED OUTPUT - NOT EXECUTED", a["findings_detail"])
            self.assertIn("Ghidra" if a["tool_key"] == "ghidra" else ("capa" if a["tool_key"] == "capa" else "YARA-X"), a["beginner_explanation"])

        # Check sample status advanced to COMPLETED
        updated_sample = self.manager.db.get_sample(sample_id)
        self.assertEqual(updated_sample["status"], AnalysisState.COMPLETED.value)

    # ---------------------------------------------------------------------------------------------
    # 6. Master Catalog Reconciliation
    # ---------------------------------------------------------------------------------------------

    def test_master_catalog_reconciliation_completeness(self):
        """Verifies that get_master_catalog() reconciles 56 tools without dropping any."""
        master = get_master_catalog()
        self.assertGreaterEqual(len(master), 56)
        self.assertEqual(len(MASTER_CATALOG), len(master))

        # Check key legacy and newly reconciled projects are present
        required_keys = [
            "ghidra", "capa", "volatility3", "yara_x", "cutter", "angr", "binwalk",
            "wireshark", "volatility", "yara", "radare2", "metasploit", "nuclei",
            "sqlmap", "httpx_pd", "bloodhound", "mimikatz", "impacket", "scapy",
            "zeek", "suricata", "wazuh", "autopsy"
        ]
        for k in required_keys:
            self.assertIn(k, master, f"Expected {k} in master catalog")
            self.assertTrue(master[k]["official_repo_url"].startswith("https://"))

    # ---------------------------------------------------------------------------------------------
    # 7. FastAPI REST Integration Tests
    # ---------------------------------------------------------------------------------------------

    def test_api_direct_and_raw_upload_endpoints(self):
        """Verifies /api/analysis/upload/direct and /upload/raw endpoints."""
        content = b"Synthetic Payload for API Test"
        content_b64 = base64.b64encode(content).decode("ascii")

        # 1. Direct upload JSON base64
        res1 = self.client.post(
            "/api/analysis/upload/direct",
            json={"filename": "api_test.bin", "content_b64": content_b64, "notes": "test note"},
        )
        self.assertEqual(res1.status_code, 200)
        data1 = res1.json()
        self.assertIn("sample", data1)
        sample1_id = data1["sample"]["id"]

        # 2. Raw binary upload
        res2 = self.client.post(
            "/api/analysis/upload/raw?filename=raw_sample.bin",
            content=b"Raw Binary Data Stream",
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(res2.status_code, 200)
        data2 = res2.json()
        sample2_id = data2["sample"]["id"]

        # 3. List samples
        res_list = self.client.get("/api/analysis/samples")
        self.assertEqual(res_list.status_code, 200)
        all_samples = res_list.json()["samples"]
        ids = [s["id"] for s in all_samples]
        self.assertIn(sample1_id, ids)
        self.assertIn(sample2_id, ids)

        # 4. Trigger analysis
        res_analyze = self.client.post(f"/api/analysis/samples/{sample1_id}/analyze")
        self.assertEqual(res_analyze.status_code, 200)
        self.assertTrue(res_analyze.json()["is_simulated"])

        # 5. Fetch analyses & explain
        res_analyses = self.client.get(f"/api/analysis/samples/{sample1_id}/analyses")
        self.assertEqual(res_analyses.status_code, 200)
        analyses = res_analyses.json()["analyses"]
        self.assertGreaterEqual(len(analyses), 1)

        first_analysis_id = analyses[0]["id"]
        res_explain = self.client.get(
            f"/api/analysis/samples/{sample1_id}/analyses/{first_analysis_id}/explain?simplify=true"
        )
        self.assertEqual(res_explain.status_code, 200)
        self.assertTrue(res_explain.json()["simplified"])
        self.assertIn("Progressive Simplification", res_explain.json()["explanation"])

        # 6. Delete sample
        res_del = self.client.delete(f"/api/analysis/samples/{sample1_id}")
        self.assertEqual(res_del.status_code, 200)

        # Confirm deleted
        res_get_deleted = self.client.get(f"/api/analysis/samples/{sample1_id}")
        self.assertEqual(res_get_deleted.status_code, 404)

    def test_api_master_catalog_endpoint(self):
        """Verifies /api/analysis/catalog/master returns all reconciled tools."""
        res = self.client.get("/api/analysis/catalog/master")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertGreaterEqual(data["total_tools"], 56)
        self.assertIn("wireshark", data["tools"])
        self.assertIn("ghidra", data["tools"])


if __name__ == "__main__":
    unittest.main()
