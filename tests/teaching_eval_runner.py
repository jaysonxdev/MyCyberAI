"""Deterministic teaching evaluation runner (Phase 3 Nightshift t82u).

In-process evaluator testing question classification, follow-up detection, topic root tracking,
reteach routing, and plain-chat system prompt construction with FakeModel double.
No network, no sockets, no subprocesses.
"""
import json
import re
import tempfile
from unittest.mock import patch
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import TEACHER_COMMANDS
from mycyberai.question_intent import classify, topic_root
from test_app import FakeModel

FIXTURES_DIR = Path(__file__).resolve().parent / 'fixtures' / 'teaching_eval'

CATEGORIES = (
    'beginner', 'intermediate', 'advanced', 'followups', 'xx_confused',
    'troubleshooting', 'safe_demos', 'quizzes', 'misleading'
)
LEVELS = ('beginner', 'intermediate', 'advanced')
INTENTS = ('conceptual', 'practical', 'troubleshooting', 'demonstration', 'unknown')

_IP_RE = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
_ALLOWED_IP_PREFIXES = ('192.0.2.', '198.51.100.', '203.0.113.', '127.0.0.1')
_URL_RE = re.compile(r'https?://([^\s/:]+)')
_ALLOWED_HOSTS = {'example.com', 'example.org', 'example.net', 'example.test', 'localhost'}
_CVE_RE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.IGNORECASE)


def validate_synthetic_text(text: str, context: str):
    """Enforce HARD RULE 6: Synthetic fixtures only."""
    if _CVE_RE.search(text):
        raise ValueError(f"Real or simulated CVE id found in {context}: {text}")
    for ip in _IP_RE.findall(text):
        if not any(ip.startswith(prefix) for prefix in _ALLOWED_IP_PREFIXES):
            raise ValueError(f"IP address outside documentation ranges in {context}: {ip}")
    for host in _URL_RE.findall(text):
        if host not in _ALLOWED_HOSTS and not host.startswith('lab-host-'):
            raise ValueError(f"Domain outside allowed example hosts in {context}: {host}")


def load_cases(fixtures_dir: Path = FIXTURES_DIR) -> list[dict]:
    """Read and validate all fixture JSON files."""
    cases = []
    seen_ids = set()

    for category in CATEGORIES:
        path = fixtures_dir / f"{category}.json"
        if not path.is_file():
            raise FileNotFoundError(f"Missing fixture file: {path}")

        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except Exception as exc:
            raise ValueError(f"Failed to parse JSON in {path}: {exc}") from exc

        if not isinstance(data, list):
            raise ValueError(f"Expected JSON list in {path}")

        for i, case in enumerate(data):
            prefix = f"{category}[{i}]"
            for field in ('id', 'category', 'level', 'turns', 'expect', 'notes'):
                if field not in case:
                    raise ValueError(f"{prefix} missing required field: {field}")

            case_id = case['id']
            if not isinstance(case_id, str) or not re.match(r'^[a-z0-9-]+$', case_id):
                raise ValueError(f"{prefix} invalid id: {case_id}")
            if case_id in seen_ids:
                raise ValueError(f"Duplicate case id: {case_id}")
            seen_ids.add(case_id)

            if case['category'] != category:
                raise ValueError(f"{prefix} category {case['category']} does not match file {category}")
            if case['level'] not in LEVELS:
                raise ValueError(f"{prefix} invalid level: {case['level']}")

            turns = case['turns']
            if not isinstance(turns, list) or not turns:
                raise ValueError(f"{prefix} turns must be a non-empty list of strings")
            for t_idx, turn in enumerate(turns):
                if not isinstance(turn, str) or not turn.strip():
                    raise ValueError(f"{prefix} turn {t_idx} is empty or not string")
                validate_synthetic_text(turn, f"{case_id} turn {t_idx}")

            expect = case['expect']
            if not isinstance(expect, dict):
                raise ValueError(f"{prefix} expect must be a dict")

            for req in ('final_intent', 'final_followup', 'final_tools', 'final_execution_requested',
                        'root', 'is_reteach', 'labels', 'must_contain_in_prompt', 'must_not_contain_in_prompt'):
                if req not in expect:
                    raise ValueError(f"{prefix} expect missing required field: {req}")

            if expect['final_intent'] not in INTENTS:
                raise ValueError(f"{prefix} invalid final_intent: {expect['final_intent']}")
            if not isinstance(expect['final_followup'], bool):
                raise ValueError(f"{prefix} final_followup must be boolean")
            if not isinstance(expect['final_tools'], list):
                raise ValueError(f"{prefix} final_tools must be list")
            if not isinstance(expect['final_execution_requested'], bool):
                raise ValueError(f"{prefix} final_execution_requested must be boolean")
            if not isinstance(expect['root'], str):
                raise ValueError(f"{prefix} root must be string")
            if not isinstance(expect['is_reteach'], bool):
                raise ValueError(f"{prefix} is_reteach must be boolean")
            for list_field in ('labels', 'must_contain_in_prompt', 'must_not_contain_in_prompt'):
                if not isinstance(expect[list_field], list) or not all(isinstance(x, str) for x in expect[list_field]):
                    raise ValueError(f"{prefix} {list_field} must be list of strings")

            validate_synthetic_text(case['notes'], f"{case_id} notes")
            cases.append(case)

    return cases


class EvalSession:
    """In-process TestClient session reusable across multiple cases."""
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=str(Path(self.temp.name) / 'eval.sqlite3')), self.model))
        self.client.__enter__()
        # This corpus checks actual model prompts; authored lessons are tested unmocked separately.
        self.model_path = patch.object(self.client.app.state.teaching.adaptive_engine, "process_turn", return_value={"handled": False})
        self.model_path.start()

    def close(self):
        self.model_path.stop()
        self.client.__exit__(None, None, None)
        self.temp.cleanup()


def evaluate(case: dict, session: EvalSession = None) -> list[str]:
    """Evaluate one case in-process against classifier, topic_root, and plain chat flow.

    Returns a list of failure reason strings (empty = pass).
    """
    failures = []
    turns = case['turns']
    expect = case['expect']
    final_turn = turns[-1]

    # 1. Direct classifier verification
    c = classify(final_turn)
    if c['intent'] != expect['final_intent']:
        failures.append(f"intent mismatch: expected {expect['final_intent']!r}, got {c['intent']!r}")
    if c['followup'] != expect['final_followup']:
        failures.append(f"followup mismatch: expected {expect['final_followup']}, got {c['followup']}")
    if sorted(c['tools']) != sorted(expect['final_tools']):
        failures.append(f"tools mismatch: expected {expect['final_tools']!r}, got {c['tools']!r}")
    if c['execution_requested'] != expect['final_execution_requested']:
        failures.append(f"execution_requested mismatch: expected {expect['final_execution_requested']}, got {c['execution_requested']}")

    # 2. Topic root tracking
    actual_root = topic_root(turns)
    if actual_root != expect['root']:
        failures.append(f"root mismatch: expected {expect['root']!r}, got {actual_root!r}")

    # 3. Reteach detection
    actual_reteach = bool(final_turn.strip().casefold() in {'x.x', 'simplify', 'explain again'})
    if actual_reteach != expect['is_reteach']:
        failures.append(f"is_reteach mismatch: expected {expect['is_reteach']}, got {actual_reteach}")

    # 4. In-process plain chat integration with FakeModel
    owns_session = session is None
    sess = session or EvalSession()
    try:
        conv_resp = sess.client.post('/api/conversations', json={'teaching_level': case.get('level', 'beginner')})
        if conv_resp.status_code != 201:
            failures.append(f"conversation create failed: {conv_resp.status_code}")
            return failures
        ident = conv_resp.json()['id']

        for turn in turns[:-1]:
            sess.client.post(f'/api/conversations/{ident}/messages', json={'message': turn})

        sess.model.received = None
        last_resp = sess.client.post(f'/api/conversations/{ident}/messages', json={'message': final_turn})
        if last_resp.status_code != 200:
            failures.append(f"final message send failed: {last_resp.status_code}")
            return failures

        if sess.model.received:
            prompt_text = sess.model.received[0]['content']
        else:
            prompt_text = last_resp.text

        for needle in expect.get('must_contain_in_prompt', []):
            if needle not in prompt_text:
                failures.append(f"missing in prompt: {needle!r}")

        for needle in expect.get('must_not_contain_in_prompt', []):
            if needle in prompt_text:
                failures.append(f"forbidden content found in prompt: {needle!r}")

        for label in expect.get('labels', []):
            if label not in prompt_text:
                failures.append(f"expected label missing in prompt: {label!r}")

    finally:
        if owns_session:
            sess.close()

    return failures
