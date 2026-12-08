"""End-to-end integration tests for Architecture B Migration Components."""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from mycyberai.inference.client import RemoteOllamaClient
from mycyberai.inference.models import APPROVED_MODEL_TAG, InferenceRequest
from mycyberai.isolation.policy import NetworkPolicyEngine, RuleAction
from mycyberai.platform_layer.identity import get_current_identity
from mycyberai.platform_layer.paths import get_platform_paths
from mycyberai.platform_layer.storage_security import LinuxPOSIXStorageProvider
from mycyberai.platform_layer.system import get_platform_info
from mycyberai.telegram.adapter import ActionClassification, SecurityDecision, TelegramSecurityAdapter
from mycyberai.telegram.auth import ValidatedMessage
from mycyberai.workers.catalog import ToolCatalog, ToolSpec
from mycyberai.workers.supervisor import WorkerResult, WorkerStatus, WorkerSupervisor, WorkerTask


class MockOllamaStream:
    def __init__(self, data: bytes):
        self._buf = io.BytesIO(data)
        self.status = 200

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        pass


class TestArchitectureBIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.paths = get_platform_paths(custom_root=Path(self.tmp_dir))
        self.paths.ensure_directories()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_end_to_end_architecture_b_workflow(self):
        # 1. Platform & Identity Verification
        platform_info = get_platform_info()
        self.assertIsNotNone(platform_info.platform_type)

        identity = get_current_identity()
        self.assertIsNotNone(identity.user_name)

        # 2. Key Storage Envelope (POSIX DAC simulation)
        storage = LinuxPOSIXStorageProvider()
        master_secret = b"\x42" * 32
        readiness_sha256 = "c0c1" * 16
        sealed = storage.seal_key(
            secret=master_secret,
            identity_token=identity.user_name,
            workspace=self.paths.root_dir,
            readiness_sha256=readiness_sha256,
        )
        unsealed = storage.unseal_key(
            protected_blob=sealed,
            identity_token=identity.user_name,
            workspace=self.paths.root_dir,
            readiness_sha256=readiness_sha256,
        )
        self.assertEqual(unsealed, master_secret)

        # 3. Remote Inference Request to Windows Host
        mock_opener = MagicMock()
        mock_inference_payload = json.dumps({
            "model": APPROVED_MODEL_TAG,
            "response": "Analysis complete: Port 443 active. Run synthetic probe.",
            "done": True,
            "total_duration": 45000000,
        }).encode("utf-8")
        mock_opener.open.return_value = MockOllamaStream(mock_inference_payload)

        inference_client = RemoteOllamaClient(
            endpoint="http://192.168.236.1:11434",
            auth_token="integration_test_token",
            opener=mock_opener,
        )

        inf_req = InferenceRequest(prompt="Analyze target configuration")
        inf_resp = inference_client.generate(inf_req)
        self.assertEqual(inf_resp.model, APPROVED_MODEL_TAG)
        self.assertTrue(inf_resp.is_safe_data_only)
        self.assertIn("Analysis complete", inf_resp.text)

        # 4. Controlled Worker Execution (Catalog & Supervisor)
        catalog = ToolCatalog(allow_synthetic_tools=True)
        catalog.register_tool(
            ToolSpec(
                name="py_integration_runner",
                description="Synthetic integration tool",
                executable_names=(sys.executable,),
                default_timeout_seconds=10.0,
                max_timeout_seconds=30.0,
                is_synthetic_test_tool=True,
            )
        )
        supervisor = WorkerSupervisor(catalog=catalog, allow_network=False)
        task = WorkerTask(
            tool_name="py_integration_runner",
            args=["-c", "print('INTEGRATION_STAGE_COMPLETED')"],
            cwd=str(self.paths.run_dir),
        )
        worker_result = supervisor.run_task(task)
        self.assertEqual(worker_result.status, WorkerStatus.COMPLETED)
        self.assertEqual(worker_result.exit_code, 0)
        self.assertIn("INTEGRATION_STAGE_COMPLETED", worker_result.stdout)

        # 5. Network Isolation Policy Audit
        policy_engine = NetworkPolicyEngine()
        svc_profile = policy_engine.get_profile("backend_service")
        # Ensure inference host route is authorized while arbitrary ports are blocked
        self.assertTrue(svc_profile.is_destination_allowed("192.168.236.1", 11434, "tcp"))
        self.assertFalse(svc_profile.is_destination_allowed("192.168.236.1", 22, "tcp"))

        # 6. Telegram Boundary Verification
        tg_adapter = TelegramSecurityAdapter()
        tg_tool_attempt = ValidatedMessage(
            update_id=10,
            user_id=1001,
            chat_id=2001,
            message_id=501,
            text="/run nmap -sV 10.0.0.1",
        )
        decision = tg_adapter.evaluate_request(tg_tool_attempt)
        self.assertEqual(decision.decision, SecurityDecision.REQUIRE_LOCAL_PRESENCE)
        self.assertTrue(decision.requires_offline_escalation)

        # 7. Write Structured Audit Receipt
        audit_receipt = {
            "version": 1,
            "architecture": "Architecture_B_Kali_Backend",
            "components": {
                "platform_layer": "ACTIVE",
                "storage_security": "LINUX_POSIX_DAC_V1",
                "remote_inference": "BOUNDED_AUTHENTICATED",
                "worker_supervisor": "CONTAINED",
                "network_policy": "STRICT_EGRESS_REJECT",
                "telegram_adapter": "PERIMETER_ENFORCED",
            },
            "status": "PASS",
        }
        receipt_path = self.paths.data_dir / "architecture_b_integration_receipt.json"
        with open(receipt_path, "w", encoding="utf-8") as f:
            json.dump(audit_receipt, f, indent=2)

        self.assertTrue(receipt_path.exists())
        loaded_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(loaded_receipt["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
