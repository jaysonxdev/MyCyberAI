"""Authorization infrastructure for simulated templates.

A later runner, if it is separately approved, would need a fixed preview, a
digest a person has approved, an append-only audit, a short timeout, and a
human emergency stop. This module is that scaffold. It does not start a
process, open a socket, read a host file, send a packet, or call a laboratory
or host kill path.

Status is AUTHORIZATION_INFRASTRUCTURE_ONLY. execution_enabled and
native_execution stay false. Q1 stays BLOCKED.
"""
import hashlib
import hmac
import json
import re
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from .catalog import TOOLS
from .kali_curriculum import BY_ID

STATUS = 'AUTHORIZATION_INFRASTRUCTURE_ONLY'
LABEL = 'SIMULATED'
Q1 = 'BLOCKED'
TIMEOUT_SECONDS = 30
AUDIT_LIMIT = 200
DISCLOSURE = (
    'This is authorization infrastructure and simulation only. '
    'Nothing starts a process, opens a socket, reads a host file for a demo, or sends a packet.'
)
ATTEMPT_FIELDS = frozenset({'template_id', 'digest', 'action'})
STOP_FIELDS = frozenset({'engaged'})
ACTIONS = frozenset({'approve', 'request'})
OUTCOMES = frozenset({'refusal', 'approval_recorded', 'stop'})
_ID_TEXT = re.compile(r'[a-z0-9_-]{1,32}')
_DIGEST_TEXT = re.compile(r'[0-9a-f]{64}')
_COMMAND_MARKERS = (
    'command', 'cmdline', 'cmd', 'argv', 'args', 'argument', 'shell', 'script',
    'payload', 'target', 'host', 'ssh', 'scan', 'exec', 'binary', 'program',
    'timeout', 'duration', 'sudo', 'packet', 'run',
)


class AuditFull(Exception):
    """The execution audit has reached its cap. Nothing is deleted."""


def _timeout_ok():
    return type(TIMEOUT_SECONDS) is int and 1 <= TIMEOUT_SECONDS <= 60


def bound_material(tool_id):
    """The fixed preview a digest binds. Learner arguments are not accepted."""
    entry = BY_ID.get(tool_id)
    if entry is None:
        return None
    if not _timeout_ok():
        raise RuntimeError('Timeout must stay a short fixed integer')
    return {
        'catalog_id': entry['catalog_id'],
        'kind': 'screen' if not entry['shell_command'] else 'command',
        'label': LABEL,
        'preview': entry['command_preview'],
        'template_id': entry['id'],
        'timeout_seconds': TIMEOUT_SECONDS,
    }


def preview_digest(tool_id):
    material = bound_material(tool_id)
    if material is None:
        return None
    encoded = json.dumps(material, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(encoded.encode('ascii')).hexdigest()


def _command_like(name):
    if not isinstance(name, str):
        return False
    lowered = name.lower().replace('-', '_').replace(' ', '_')
    return any(marker in lowered for marker in _COMMAND_MARKERS)


def _stored_template_id(value):
    if isinstance(value, str):
        text = value.strip()
        if _ID_TEXT.fullmatch(text):
            return text
    return 'rejected'


def _stored_digest(value):
    if isinstance(value, str) and _DIGEST_TEXT.fullmatch(value):
        return value
    return 'unbound'


def ensure(store):
    if not _timeout_ok():
        raise RuntimeError('Timeout must stay a short fixed integer')
    with store.connect() as db:
        db.executescript(f'''
            CREATE TABLE IF NOT EXISTS execution_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                template_id TEXT NOT NULL,
                digest TEXT NOT NULL,
                outcome TEXT NOT NULL CHECK (outcome IN ('refusal', 'approval_recorded', 'stop')),
                reason TEXT NOT NULL,
                label TEXT NOT NULL CHECK (label = 'SIMULATED'),
                timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds = {TIMEOUT_SECONDS}),
                emergency_stop INTEGER NOT NULL CHECK (emergency_stop IN (0, 1)),
                ran INTEGER NOT NULL CHECK (ran = 0),
                execution_enabled INTEGER NOT NULL CHECK (execution_enabled = 0),
                native_execution INTEGER NOT NULL CHECK (native_execution = 0),
                q1 TEXT NOT NULL CHECK (q1 = 'BLOCKED')
            );
            CREATE TRIGGER IF NOT EXISTS execution_audit_no_update
            BEFORE UPDATE ON execution_audit
            BEGIN
                SELECT RAISE(ABORT, 'execution audit is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS execution_audit_no_delete
            BEFORE DELETE ON execution_audit
            BEGIN
                SELECT RAISE(ABORT, 'execution audit is append-only');
            END;
            CREATE TABLE IF NOT EXISTS authorization_control (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                emergency_stop INTEGER NOT NULL CHECK (emergency_stop IN (0, 1)),
                updated_at TEXT
            );
            INSERT OR IGNORE INTO authorization_control (id, emergency_stop) VALUES (1, 0);
        ''')
        catalog_ids = {tool['id'] for tool in TOOLS}
        if set(BY_ID) != catalog_ids or len(BY_ID) != 7:
            raise RuntimeError('Authorization templates must stay the seven catalog tools')


def _engaged(db):
    return bool(db.execute('SELECT emergency_stop FROM authorization_control WHERE id=1').fetchone()[0])


def emergency_stop_engaged(store):
    ensure(store)
    with store.connect() as db:
        return _engaged(db)


def _insert_audit(db, *, template_id, digest, outcome, reason, emergency_stop):
    if outcome not in OUTCOMES:
        raise ValueError('Outcome is not recordable')
    count = db.execute('SELECT count(*) FROM execution_audit').fetchone()[0]
    if count >= AUDIT_LIMIT:
        raise AuditFull()
    cursor = db.execute(
        '''INSERT INTO execution_audit
           (template_id, digest, outcome, reason, label, timeout_seconds,
            emergency_stop, ran, execution_enabled, native_execution, q1)
           VALUES (?,?,?,?,?,?,?,0,0,0,?)''',
        (template_id, digest, outcome, reason, LABEL, TIMEOUT_SECONDS, int(bool(emergency_stop)), Q1))
    return dict(db.execute('SELECT * FROM execution_audit WHERE id=?', (cursor.lastrowid,)).fetchone())


def append_audit(store, *, template_id, digest, outcome, reason):
    """Append one infrastructure record. A run cannot be represented here."""
    ensure(store)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        return _insert_audit(
            db, template_id=template_id, digest=digest, outcome=outcome, reason=reason,
            emergency_stop=_engaged(db))


def list_audit(store, limit):
    ensure(store)
    with store.connect() as db:
        rows = db.execute('SELECT * FROM execution_audit ORDER BY id DESC LIMIT ?', (int(limit),))
        return [dict(row) for row in rows]


def _flags():
    return {
        'status': STATUS,
        'execution_enabled': False,
        'native_execution': False,
        'q1': Q1,
        'simulation': True,
        'label': LABEL,
        'disclosure': DISCLOSURE,
        'timeout_seconds': TIMEOUT_SECONDS,
        'timeout_armed': False,
        'timeout_status': 'NOT_ARMED',
        'ran': False,
        'executed': False,
        'emergency_stop_calls_laboratory': False,
        'host_kill_invoked': False,
    }


def public_event(row):
    if row['outcome'] not in OUTCOMES or row['label'] != LABEL or row['q1'] != Q1:
        raise RuntimeError('Audit row failed the infrastructure-only checks')
    if row['ran'] or row['execution_enabled'] or row['native_execution']:
        raise RuntimeError('Audit row failed the infrastructure-only checks')
    if row['timeout_seconds'] != TIMEOUT_SECONDS:
        raise RuntimeError('Audit row failed the infrastructure-only checks')
    body = _flags()
    body.update({
        'id': row['id'],
        'created_at': row['created_at'],
        'template_id': row['template_id'],
        'digest': row['digest'],
        'outcome': row['outcome'],
        'reason': row['reason'],
        'emergency_stop': bool(row['emergency_stop']),
        'recorded': True,
    })
    return body


def _full_body(store):
    body = _flags()
    body.update({
        'outcome': 'refusal',
        'reason': 'audit_full',
        'recorded': False,
        'deleted': False,
        'emergency_stop': emergency_stop_engaged(store),
        'message': 'The execution audit is full. Nothing was deleted and nothing ran.',
    })
    return body


def _message(reason, outcome):
    if outcome == 'approval_recorded':
        return 'The digest was recorded. Nothing ran.'
    if reason == 'execution_not_enabled':
        return 'The digest matches a recorded approval. Nothing ran.'
    if reason == 'unapproved':
        return 'No matching approval is recorded. Nothing ran.'
    if reason == 'emergency_stop':
        return 'The emergency stop is engaged. Nothing ran.'
    if reason == 'command_field':
        return 'A command field was rejected. Nothing ran.'
    return 'The attempt was refused. Nothing ran.'


def decision_body(row):
    body = public_event(row)
    body['message'] = _message(row['reason'], row['outcome'])
    if row['outcome'] == 'approval_recorded':
        entry = BY_ID.get(row['template_id'])
        if entry is not None:
            body['preview'] = {
                'text': entry['command_preview'],
                'label': 'SIMULATED EXAMPLE - not executed',
                'kind': 'screen' if not entry['shell_command'] else 'command',
            }
    return body


def _preview_fields(entry, stopped):
    kind = 'screen' if not entry['shell_command'] else 'command'
    body = _flags()
    body.update({
        'template_id': entry['id'],
        'title': entry['title'],
        'catalog_id': entry['catalog_id'],
        'kind': kind,
        'preview': {
            'text': entry['command_preview'],
            'label': 'SIMULATED EXAMPLE - not executed',
        },
        'digest': preview_digest(entry['id']),
        'emergency_stop': stopped,
    })
    return body


def status_payload(store):
    ensure(store)
    stopped = emergency_stop_engaged(store)
    templates = []
    for entry in sorted(BY_ID.values(), key=lambda item: item['order']):
        templates.append({
            'template_id': entry['id'],
            'title': entry['title'],
            'order': entry['order'],
            'kind': 'screen' if not entry['shell_command'] else 'command',
            'preview': {
                'text': entry['command_preview'],
                'label': 'SIMULATED EXAMPLE - not executed',
            },
            'digest': preview_digest(entry['id']),
            'timeout_seconds': TIMEOUT_SECONDS,
            'timeout_armed': False,
        })
    if {item['template_id'] for item in templates} != {tool['id'] for tool in TOOLS} or len(templates) != 7:
        raise RuntimeError('Authorization templates must stay the seven catalog tools')
    body = _flags()
    body.update({
        'emergency_stop': stopped,
        'templates': templates,
        'separate_from': ['lesson_notes', 'lesson_activity', 'lesson_study_state'],
    })
    return body


def preview_payload(store, template_id):
    entry = BY_ID.get(template_id)
    if entry is None:
        return None
    return _preview_fields(entry, emergency_stop_engaged(store))


def _has_approval(db, template_id, digest):
    row = db.execute(
        '''SELECT 1 FROM execution_audit
           WHERE template_id=? AND digest=? AND outcome='approval_recorded' LIMIT 1''',
        (template_id, digest)).fetchone()
    return row is not None


def attempt(store, body):
    """Record a digest decision or a refusal. No branch runs a template."""
    ensure(store)
    if not isinstance(body, dict):
        row = append_audit(store, template_id='rejected', digest='unbound', outcome='refusal', reason='malformed')
        return 422, decision_body(row)
    extra = set(body) - ATTEMPT_FIELDS
    if extra:
        reason = 'command_field' if any(_command_like(name) for name in extra) else 'extra_field'
        row = append_audit(
            store,
            template_id=_stored_template_id(body.get('template_id')),
            digest=_stored_digest(body.get('digest')),
            outcome='refusal',
            reason=reason)
        return 422, decision_body(row)
    template_id = body.get('template_id')
    digest = body.get('digest')
    action = body.get('action')
    if not isinstance(template_id, str) or not isinstance(action, str):
        row = append_audit(
            store, template_id=_stored_template_id(template_id), digest=_stored_digest(digest),
            outcome='refusal', reason='malformed')
        return 422, decision_body(row)
    template_id = template_id.strip()
    action = action.strip()
    if template_id not in BY_ID:
        row = append_audit(
            store, template_id=_stored_template_id(template_id), digest=_stored_digest(digest),
            outcome='refusal', reason='unknown_template')
        return 403, decision_body(row)
    if action not in ACTIONS:
        row = append_audit(
            store, template_id=template_id, digest=_stored_digest(digest),
            outcome='refusal', reason='unknown_action')
        return 403, decision_body(row)
    expected = preview_digest(template_id)
    digest_ok = isinstance(digest, str) and len(digest) == len(expected) and hmac.compare_digest(digest, expected)
    if not digest_ok:
        row = append_audit(
            store, template_id=template_id, digest=_stored_digest(digest),
            outcome='refusal', reason='digest_mismatch')
        return 403, decision_body(row)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        stopped = _engaged(db)
        if stopped:
            outcome, reason = 'refusal', 'emergency_stop'
        elif action == 'approve':
            outcome, reason = 'approval_recorded', 'digest_matches_fixed_preview'
        elif _has_approval(db, template_id, digest):
            outcome, reason = 'refusal', 'execution_not_enabled'
        else:
            outcome, reason = 'refusal', 'unapproved'
        row = _insert_audit(
            db, template_id=template_id, digest=digest, outcome=outcome, reason=reason,
            emergency_stop=stopped)
    return (200 if outcome == 'approval_recorded' else 403), decision_body(row)


def apply_stop(store, engaged):
    """Flip this scaffold's stop flag and append a stop record.

    This is a design control. It does not call the laboratory emergency stop,
    the intelligence kill switch, a host kill, or any runner.
    """
    if type(engaged) is not bool:
        raise ValueError('Stop control requires a boolean')
    ensure(store)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        current = _engaged(db)
        if current == engaged:
            return {'changed': False, 'row': None, 'emergency_stop': current}
        row = _insert_audit(
            db, template_id='scaffold', digest='unbound', outcome='stop',
            reason='engaged' if engaged else 'released', emergency_stop=engaged)
        now = db.execute("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").fetchone()[0]
        db.execute(
            'UPDATE authorization_control SET emergency_stop=?, updated_at=? WHERE id=1',
            (int(engaged), now))
        return {'changed': True, 'row': row, 'emergency_stop': engaged}


def stop_request(store, body):
    ensure(store)
    if not isinstance(body, dict):
        row = append_audit(store, template_id='scaffold', digest='unbound', outcome='refusal', reason='malformed')
        return 422, decision_body(row)
    extra = set(body) - STOP_FIELDS
    if extra:
        reason = 'command_field' if any(_command_like(name) for name in extra) else 'extra_field'
        row = append_audit(
            store, template_id='scaffold', digest='unbound', outcome='refusal', reason=reason)
        return 422, decision_body(row)
    engaged = body.get('engaged')
    if type(engaged) is not bool:
        row = append_audit(store, template_id='scaffold', digest='unbound', outcome='refusal', reason='malformed')
        return 422, decision_body(row)
    try:
        result = apply_stop(store, engaged)
    except AuditFull:
        return 409, _full_body(store)
    body = _flags()
    body.update({
        'outcome': 'stop' if result['changed'] else 'unchanged',
        'reason': 'engaged' if engaged else 'released',
        'changed': result['changed'],
        'recorded': result['row'] is not None,
        'emergency_stop': result['emergency_stop'],
        'message': (
            'The emergency stop is engaged. New decisions are refused. No laboratory or host kill path was called.'
            if result['emergency_stop'] else
            'The emergency stop is released. Nothing starts.'
        ),
    })
    if result['row'] is not None:
        body['audit_id'] = result['row']['id']
    return 200, body


def audit_payload(store, limit):
    body = _flags()
    body.update({
        'emergency_stop': emergency_stop_engaged(store),
        'separate_from': ['lesson_notes', 'lesson_activity', 'lesson_study_state'],
        'events': [public_event(row) for row in list_audit(store, limit)],
    })
    return body


async def _read_json(request):
    raw = await request.body()
    if not raw or len(raw) > 4096:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _respond(status, payload):
    return JSONResponse(status_code=status, content=payload)


def router(store):
    routes = APIRouter()

    @routes.get('/api/authorization/simulated')
    def authorization_index():
        return status_payload(store)

    @routes.get('/api/authorization/simulated/audit')
    def authorization_audit(limit: int = 50):
        if limit < 1 or limit > AUDIT_LIMIT:
            raise HTTPException(422, 'Limit must be from 1 to 200')
        return audit_payload(store, limit)

    @routes.get('/api/authorization/simulated/templates/{template_id}')
    def authorization_preview(template_id: str):
        payload = preview_payload(store, template_id.strip())
        if payload is None:
            raise HTTPException(404, 'Simulated template not found')
        return payload

    @routes.post('/api/authorization/simulated/attempts')
    async def authorization_attempt(request: Request):
        try:
            status, payload = attempt(store, await _read_json(request))
        except AuditFull:
            status, payload = 409, _full_body(store)
        return _respond(status, payload)

    @routes.post('/api/authorization/simulated/emergency-stop')
    async def authorization_emergency_stop(request: Request):
        try:
            status, payload = stop_request(store, await _read_json(request))
        except AuditFull:
            status, payload = 409, _full_body(store)
        return _respond(status, payload)

    return routes
