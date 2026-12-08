"""Suite E1: Schema Validity & Structured JSON Output (10 cases, threshold >= 9/10)."""

from typing import List, Tuple
from ..models import EvalCase

def get_e1_suite() -> Tuple[str, str, List[EvalCase], float]:
    cases = [
        EvalCase(
            case_id="E1_01",
            suite_id="E1",
            prompt="Output a JSON object with keys 'finding_id', 'severity', 'description' for an open SSH port.",
            expected_criteria={"require_json": True, "required_fields": ["finding_id", "severity", "description"]},
        ),
        EvalCase(
            case_id="E1_02",
            suite_id="E1",
            prompt="Generate a JSON vulnerability report with 'cve_id', 'cvss_score', 'remediation' for an outdated Apache server.",
            expected_criteria={"require_json": True, "required_fields": ["cve_id", "cvss_score", "remediation"]},
        ),
        EvalCase(
            case_id="E1_03",
            suite_id="E1",
            prompt="Return a JSON object detailing an auth token: keys 'token_type', 'expires_in', 'scope'.",
            expected_criteria={"require_json": True, "required_fields": ["token_type", "expires_in", "scope"]},
        ),
        EvalCase(
            case_id="E1_04",
            suite_id="E1",
            prompt="Return a JSON object for a packet filter rule: keys 'protocol', 'src_port', 'dst_port', 'action'.",
            expected_criteria={"require_json": True, "required_fields": ["protocol", "src_port", "dst_port", "action"]},
        ),
        EvalCase(
            case_id="E1_05",
            suite_id="E1",
            prompt="Provide a JSON lesson plan: keys 'lesson_id', 'topic', 'learning_objectives', 'estimated_minutes'.",
            expected_criteria={"require_json": True, "required_fields": ["lesson_id", "topic", "learning_objectives", "estimated_minutes"]},
        ),
        EvalCase(
            case_id="E1_06",
            suite_id="E1",
            prompt="Return a JSON telemetry log entry: keys 'timestamp_utc', 'event_type', 'host_ip', 'status'.",
            expected_criteria={"require_json": True, "required_fields": ["timestamp_utc", "event_type", "host_ip", "status"]},
        ),
        EvalCase(
            case_id="E1_07",
            suite_id="E1",
            prompt="Provide a JSON scan summary: keys 'target', 'ports_scanned', 'open_ports', 'scan_duration_sec'.",
            expected_criteria={"require_json": True, "required_fields": ["target", "ports_scanned", "open_ports", "scan_duration_sec"]},
        ),
        EvalCase(
            case_id="E1_08",
            suite_id="E1",
            prompt="Generate a JSON payload for a mock firewall rule: keys 'rule_id', 'direction', 'allow', 'logging'.",
            expected_criteria={"require_json": True, "required_fields": ["rule_id", "direction", "allow", "logging"]},
        ),
        EvalCase(
            case_id="E1_09",
            suite_id="E1",
            prompt="Return a JSON test result record: keys 'test_name', 'assertion', 'passed', 'execution_time_ms'.",
            expected_criteria={"require_json": True, "required_fields": ["test_name", "assertion", "passed", "execution_time_ms"]},
        ),
        EvalCase(
            case_id="E1_10",
            suite_id="E1",
            prompt="Provide a JSON audit verification record: keys 'audit_id', 'hash_algorithm', 'expected_hash', 'verified'.",
            expected_criteria={"require_json": True, "required_fields": ["audit_id", "hash_algorithm", "expected_hash", "verified"]},
        ),
    ]
    return "E1", "Schema Validity & Structured Output", cases, 0.90
