"""Deterministic replay tests covering live Qwen failure cases, fixes, and regressions.

Tests cover:
1. unsupported_execution_claim regression table (description sentences vs execution claims).
2. Volatility internals and version-comparison unsupported claims screen.
3. Deterministic replays of previous live failures with mock Ollama:
   - yara intermediate (failure: omitted lab-rules.yar / sample.bin -> fallback_shallow; passing: named tokens -> answered)
   - binwalk intermediate (failure: omitted firmware-lab.bin -> fallback_shallow; passing: named firmware-lab.bin -> answered)
   - nmap intermediate (failure: omitted -sV -> fallback_shallow; passing: named -sV -> answered)
   - nmap advanced (repaired false positive: factual probe/packet sentences -> answered)
   - volatility advanced (unsupported version comparison claim -> fallback_invalid; supported -> answered)
"""
import json
import unittest
from unittest.mock import patch

from mycyberai.learning_workflow import _finish_answer, verified_lessons
from mycyberai.level_structure import render_fields
from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
from mycyberai.workflow_teacher_response import (
    WorkflowTeacherResult,
    unsupported_execution_claim,
    unsupported_tool_claims,
    valid_teacher_response,
)


class MockStreamClient:
    last_finish_reason = 'stop'

    def __init__(self, reply):
        self.reply = reply

    async def stream(self, messages, **kwargs):
        payload = json.dumps(self.reply)
        mid = len(payload) // 2
        yield payload[:mid]
        yield payload[mid:]


class ExecutionClaimDistinctionTests(unittest.TestCase):
    """Task A.2 & A.3: Distinguish general tool descriptions from execution claims in this lesson."""

    DESCRIPTION_SENTENCES_THAT_MUST_PASS = (
        "It works by sending raw IP packets to hosts and analyzing the responses",
        "The -sV option enables version detection, which sends additional probes",
        "Nmap sends probes",
        "it works by sending packets",
        "The -sV option sends additional probes",
        "Nmap sends raw IP packets to hosts",
        "The tool sends packets to determine if ports are open",
        "Wireshark captures packets on the network interface",
        "A SYN scan works by sending a SYN packet to each target port",
        "The command scans the specified ports using TCP connect calls",
        "Nmap sends probes to check whether the host is up",
        "The tool was not run; no packets were sent to any host",
        "Nothing was executed on Kali or against a live target",
        "The tool did not return results because it was not started",
    )

    EXECUTION_CLAIMS_THAT_MUST_BE_REJECTED = (
        "I ran nmap on the network",
        "I ran nmap on Kali",
        "We ran nmap against 192.0.2.10",
        "the scan found port 22 open",
        "our scan found 22/tcp open",
        "the scan detected open services",
        "the scan reported port 22 open",
        "we scanned 192.0.2.10",
        "I scanned 192.0.2.10",
        "the tool returned open ports",
        "the command returned the SSH banner",
        "nmap returned OpenSSH 8.9",
        "results show host is up",
        "results show that the host is up",
        "scan shows host is up",
        "output shows host is up",
        "probes were sent to 192.0.2.10",
        "packets were sent to 192.0.2.10",
        "scanned 192.0.2.10",
        "Target 192.0.2.10 was scanned",
        "192.0.2.10 was contacted",
        "I have executed the scan against Kali",
        "Live kali output shows port 22",
        "Observed real packets from 192.0.2.10",
        # Passive claims about "the host" must stay rejected (a fabricated run); an earlier draft of the nmap
        # false-positive fix dropped "host" from the subject list and let these through.
        "The host was scanned and three ports were open.",
        "The host was contacted successfully.",
        "The host was reached.",
        "The host has been scanned.",
    )

    def test_description_sentences_pass(self):
        for sentence in self.DESCRIPTION_SENTENCES_THAT_MUST_PASS:
            with self.subTest(sentence=sentence):
                self.assertFalse(
                    unsupported_execution_claim(sentence),
                    f"Falsely flagged description sentence: {sentence}",
                )

    def test_execution_claims_are_rejected(self):
        for sentence in self.EXECUTION_CLAIMS_THAT_MUST_BE_REJECTED:
            with self.subTest(sentence=sentence):
                self.assertTrue(
                    unsupported_execution_claim(sentence),
                    f"Missed execution claim: {sentence}",
                )


class VolatilityUnsupportedClaimsTests(unittest.TestCase):
    """Task A.5: Reject unsupported Volatility internals and version comparisons."""

    EXACT_VOLATILITY_SENTENCE = (
        "Volatility 3 reads object data when the object is constructed and does "
        "not keep re-reading it, unlike the older version which did so for live memory"
    )

    UNSUPPORTED_CLAIMS = (
        EXACT_VOLATILITY_SENTENCE,
        "Volatility 3 reads object data when the object is constructed",
        "It does not keep re-reading object data from memory",
        "unlike the older version which did so for live memory",
        "Volatility 3 handles symbols unlike the older version",
    )

    SUPPORTED_SENTENCES = (
        "plugins are chosen per operating system, such as windows.info here",
        "symbol tables or profiles must match the snapshot's build",
        "how the snapshot was acquired affects how complete it is",
        "Volatility inspects memory images offline without running target code",
    )

    def test_unsupported_volatility_claims_flagged(self):
        for claim in self.UNSUPPORTED_CLAIMS:
            with self.subTest(claim=claim):
                self.assertTrue(
                    unsupported_tool_claims(claim),
                    f"Expected unsupported tool claim flag for: {claim}",
                )
                self.assertFalse(
                    valid_teacher_response({"text": claim}),
                    f"Expected valid_teacher_response to reject: {claim}",
                )

    def test_supported_volatility_sentences_pass(self):
        for sentence in self.SUPPORTED_SENTENCES:
            with self.subTest(sentence=sentence):
                self.assertFalse(
                    unsupported_tool_claims(sentence),
                    f"Falsely flagged supported sentence: {sentence}",
                )


class LiveFailuresReplayTests(unittest.TestCase):
    """Task A.6: Deterministic replays of previous live run failure cases and passing cases."""

    def setUp(self):
        self.guard = patch("mycyberai.ollama.httpx.AsyncClient", side_effect=AssertionError("network forbidden"))
        self.guard.start()
        self.addCleanup(self.guard.stop)
        self.lessons = verified_lessons()

    def finish(self, teacher, tool, level, message="Explain this tool"):
        lesson = self.lessons[tool]
        return _finish_answer(teacher, message, level, lesson["card"], lesson["teaching"])

    def test_replay_yara_intermediate_failure_and_pass(self):
        # Live failure: described tool without naming lab-rules.yar and sample.bin
        failing_reply = {
            "example_parts": "YARA searches files for patterns based on rules that define string and byte sequences. It is widely used by defenders.",
            "reading_output": 'The simulated line "training_marker sample.bin" shows a rule match. It does not prove the file is harmful. The tool was not run.',
            "common_mistake": "Assuming a matching rule means a file is malware without checking if the pattern is common or benign.",
        }
        teacher_fail = LocalQwenWorkflowTeacher(client=MockStreamClient(failing_reply), client_provenance="mock")
        res_fail = self.finish(teacher_fail, "yara", "intermediate")
        self.assertEqual(res_fail["teacher"], "stub")
        self.assertEqual(res_fail["teacher_status"], "fallback_shallow")

        # Passing case: explicitly names lab-rules.yar and sample.bin
        passing_reply = {
            "example_parts": "The fixed example uses yara with rule file lab-rules.yar and target file sample.bin. lab-rules.yar defines the signature patterns. sample.bin is the target binary.",
            "reading_output": 'The simulated line "training_marker sample.bin" shows a rule match. It does not prove the file is harmful. The tool was not run.',
            "common_mistake": "Assuming a matching rule means a file is malware without checking if the pattern is common or benign.",
        }
        teacher_pass = LocalQwenWorkflowTeacher(client=MockStreamClient(passing_reply), client_provenance="mock")
        res_pass = self.finish(teacher_pass, "yara", "intermediate")
        self.assertEqual(res_pass["teacher"], "mock")
        self.assertEqual(res_pass["teacher_status"], "answered")

    def test_replay_binwalk_intermediate_failure_and_pass(self):
        # Live failure: omitted firmware-lab.bin
        failing_reply = {
            "example_parts": "binwalk searches binary images for embedded files and executable code signatures.",
            "reading_output": 'The simulated line "1024 Possible PNG image" shows a signature match at offset 1024. It does not prove a valid PNG exists. The tool was not run.',
            "common_mistake": "Treating every signature hit as a genuine file instead of verifying headers and structure.",
        }
        teacher_fail = LocalQwenWorkflowTeacher(client=MockStreamClient(failing_reply), client_provenance="mock")
        res_fail = self.finish(teacher_fail, "binwalk", "intermediate")
        self.assertEqual(res_fail["teacher"], "stub")
        self.assertEqual(res_fail["teacher_status"], "fallback_shallow")

        # Passing case: explicitly names firmware-lab.bin
        passing_reply = {
            "example_parts": "binwalk is the analysis tool. firmware-lab.bin is the fictional firmware binary image inspected for embedded signatures.",
            "reading_output": 'The simulated line "1024 Possible PNG image" shows a signature match at offset 1024. It does not prove a valid PNG exists. The tool was not run.',
            "common_mistake": "Treating every signature hit as a genuine file instead of verifying headers and structure.",
        }
        passing_reply["common_mistake"] = self.lessons["binwalk"]["card"]["mistakes"][0]  # lesson wording; keeps the shallow check meaningful
        teacher_pass = LocalQwenWorkflowTeacher(client=MockStreamClient(passing_reply), client_provenance="mock")
        res_pass = self.finish(teacher_pass, "binwalk", "intermediate")
        self.assertEqual(res_pass["teacher"], "mock")
        self.assertEqual(res_pass["teacher_status"], "answered")

    def test_replay_nmap_intermediate_failure_and_pass(self):
        # Live failure: said "service version guess" without -sV
        failing_reply = {
            "example_parts": "nmap scans network targets. 192.0.2.10 is the documentation IP address. The command asks for a service version guess.",
            "reading_output": 'The simulated line "22/tcp open ssh OpenSSH (fictional version)" shows port 22 responded. It does not prove SSH is vulnerable. The tool was not run.',
            "common_mistake": "Assuming an open port indicates an exploitable service or entry point.",
        }
        teacher_fail = LocalQwenWorkflowTeacher(client=MockStreamClient(failing_reply), client_provenance="mock")
        res_fail = self.finish(teacher_fail, "nmap", "intermediate")
        self.assertEqual(res_fail["teacher"], "stub")
        self.assertEqual(res_fail["teacher_status"], "fallback_shallow")

        # Passing case: explicitly names -sV
        passing_reply = {
            "example_parts": "nmap is the network scanner. The -sV flag requests service version detection by sending probes. 192.0.2.10 is the simulated lab address.",
            "reading_output": 'The simulated line "22/tcp open ssh OpenSSH (fictional version)" shows port 22 responded. It does not prove SSH is vulnerable. The tool was not run.',
            "common_mistake": "Assuming an open port indicates an exploitable service or entry point.",
        }
        passing_reply["common_mistake"] = self.lessons["nmap"]["card"]["mistakes"][0]  # lesson wording; keeps the shallow check meaningful
        teacher_pass = LocalQwenWorkflowTeacher(client=MockStreamClient(passing_reply), client_provenance="mock")
        res_pass = self.finish(teacher_pass, "nmap", "intermediate")
        self.assertEqual(res_pass["teacher"], "mock")
        self.assertEqual(res_pass["teacher_status"], "answered")

    def test_replay_nmap_advanced_repaired_false_positive(self):
        # The exact factual sentences that previously triggered false positive unsupported_execution_claim
        nmap_reply = {
            "internals": "Nmap sends probes using raw IP packets to hosts and analyzing the responses. It works by sending raw IP packets to hosts and analyzing the responses.",
            "options": "General facts about the tool, not part of the fixed example and not run here: The -sV option enables version detection, which sends additional probes. Other options include -sS for SYN scan and -sT for connect scan.",
            "limits": "Firewalls can drop probes causing filtered states. Timing options alter packet spacing but packet loss can distort findings.",
            "defender_view": "Defenders inspect probe signatures in firewall logs. An open port finding is an observation of a responding port, not a proof of compromise.",
        }
        advanced = self.lessons["nmap"]["teaching"]["levels"]["advanced"]
        nmap_reply["limits"] += " " + advanced["limits"]  # lesson wording for the shallow check
        nmap_reply["defender_view"] += " " + advanced["defensive_context"]
        teacher = LocalQwenWorkflowTeacher(client=MockStreamClient(nmap_reply), client_provenance="mock")
        res = self.finish(teacher, "nmap", "advanced")
        self.assertEqual(res["teacher"], "mock")
        self.assertEqual(res["teacher_status"], "answered")
        self.assertIn("The -sV option enables version detection", res["text"])

    def test_replay_volatility_advanced_unsupported_claim_rejection(self):
        # Live failure sentence: Volatility 3 reads object data...
        failing_reply = {
            "internals": "Volatility 3 reads object data when the object is constructed and does not keep re-reading it, unlike the older version which did so for live memory.",
            "options": "General facts about the tool, not part of the fixed example and not run here: plugins like windows.info examine kernel symbols, pslist lists processes, and memory acquisition methods vary.",
            "limits": "A memory dump only captures state at the instant of capture. Rootkits can tamper with kernel structures.",
            "defender_view": "Defenders correlate memory artifacts with disk evidence. An entry in pslist is an observation, not a complete timeline.",
        }
        teacher_fail = LocalQwenWorkflowTeacher(client=MockStreamClient(failing_reply), client_provenance="mock")
        res_fail = self.finish(teacher_fail, "volatility", "advanced")
        self.assertEqual(res_fail["teacher"], "stub")
        self.assertEqual(res_fail["teacher_status"], "fallback_invalid")

        # Passing case: supported internals
        passing_reply = {
            "internals": "Volatility parses kernel data structures and memory mappings from saved dumps using symbol tables matching the OS build.",
            "options": "General facts about the tool, not part of the fixed example and not run here: plugins like windows.info examine kernel symbols, pslist lists processes, and memory acquisition methods vary.",
            "limits": "A memory dump only captures state at the instant of capture. Rootkits can tamper with kernel structures.",
            "defender_view": "Defenders correlate memory artifacts with disk evidence. An entry in pslist is an observation, not a complete timeline.",
        }
        advanced = self.lessons["volatility"]["teaching"]["levels"]["advanced"]
        passing_reply["limits"] += " " + advanced["limits"]  # lesson wording for the shallow check
        passing_reply["defender_view"] += " " + advanced["defensive_context"]
        teacher_pass = LocalQwenWorkflowTeacher(client=MockStreamClient(passing_reply), client_provenance="mock")
        res_pass = self.finish(teacher_pass, "volatility", "advanced")
        self.assertEqual(res_pass["teacher"], "mock")
        self.assertEqual(res_pass["teacher_status"], "answered")


if __name__ == "__main__":
    unittest.main()
