"""Simulated end-to-end lesson for the seven Kali catalog tools.

A learner selects one catalog tool, asks the stub teacher, reads the existing
card and its beginner, intermediate, and advanced text, approves the fixed
preview through the simulated authorization scaffold, sees that lesson's
prewritten output, and saves an exercise response on the study-note path.

This module implements no process execution or networking. Only an explicitly
injected teacher may contact a model. Progress written here is study history.
It is not a grade, not mastery, and not permission to execute.

The optional local adapter is constructed explicitly outside this module and
injected as ``workflow_teacher``. Default startup uses the stub. Model contact
never authorizes execution. Leave live teacher, lab, and Kali SSH switches off.

Typing ``x.x`` restarts the selected lesson from the beginning in simpler
words. The restart covers the whole fixed example. It is not a three-sentence
recap of the previous answer.
"""
import json
import re
from asyncio import CancelledError
from threading import Lock
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .catalog import TOOLS
from .lesson_quiz import QUIZ_LEVELS, check_answer, quiz_for
from .lesson_reuse import measure as measure_reuse
from .level_structure import LEVEL_FIELDS, render_fields, section_instruction, shallow_reason
from .workflow_teacher_response import (InvalidTeacherResponse, WorkflowTeacherResult, levels_undifferentiated, teacher_result_provenance,
                                         valid_teacher_response)
from .curriculum_explanations import explanation, STUDY_POINT_ORDER
from .kali_curriculum import BY_ID, TRACK, tool_card
from .lesson_progress import HistoryFull, progress_view, record_visit, save_note, study_history
from .simulated_authorization import attempt, preview_digest

PIN_ORDER = ('strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap')
LEVELS = ('beginner', 'intermediate', 'advanced')
RESTARTS = frozenset({'x.x', 'simplify', 'explain again'})
DRIFT_MESSAGE = (
    'The simulated lesson no longer matches the pinned example. '
    'Nothing was returned and nothing ran.'
)
DISCLOSURE = (
    'This is a simulated lesson. The teacher is a stub bound to the fixed curriculum. '
    'Nothing here runs a command, contacts a host, or contacts a Kali system. '
    'Saved progress is study history, not a grade, not mastery, and not permission to execute.'
)
OUTPUT_LABEL = 'SIMULATED OUTPUT - not executed'
EXAMPLE_LABEL = 'SIMULATED EXAMPLE - not executed'

# Independent of kali_curriculum and curriculum_explanations. If either side
# changes an id, example, or binding, the stub stops instead of teaching the
# drifted text.
PINS = {
    'strings': {
        'command_preview': 'strings -a sample.bin',
        'shell_command': True,
        'risk_class': 'static_read',
        'tokens': ('strings', '-a', 'sample.bin'),
        'lines': ('Hello from the training lab', 'config.txt'),
        'practice': 'Does seeing a filename in this output prove the program used that file?',
    },
    'yara': {
        'command_preview': 'yara lab-rules.yar sample.bin',
        'shell_command': True,
        'risk_class': 'static_read',
        'tokens': ('yara', 'lab-rules.yar', 'sample.bin'),
        'lines': ('training_marker sample.bin',),
        'practice': 'Does a matching rule by itself prove a file is harmful?',
    },
    'binwalk': {
        'command_preview': 'binwalk firmware-lab.bin',
        'shell_command': True,
        'risk_class': 'static_read',
        'tokens': ('binwalk', 'firmware-lab.bin'),
        'lines': ('DECIMAL  DESCRIPTION', '1024     Possible PNG image'),
        'practice': 'Does this pretend pattern match prove there is a valid image?',
    },
    'ghidra': {
        'command_preview': 'Open a fictional sample in a new Ghidra project; select Auto Analyze.',
        'shell_command': False,
        'risk_class': 'interface_walkthrough',
        'tokens': ('Open a fictional sample', 'in a new Ghidra project', 'select Auto Analyze'),
        'lines': ('Fictional function: check_length', 'Guessed logic: return input_length > 8;'),
        'practice': 'Would an input length of nine pass this fictional check?',
    },
    'volatility': {
        'command_preview': 'vol -f lab-memory.raw windows.info',
        'shell_command': True,
        'risk_class': 'saved_artifact',
        'tokens': ('vol', '-f', 'lab-memory.raw', 'windows.info'),
        'lines': ('Field                 Value', 'Detected system       Windows (fictional lab snapshot)'),
        'practice': 'Is this example reading a saved snapshot or changing a live computer?',
    },
    'wireshark': {
        'command_preview': 'tshark -r lab.pcap -c 2',
        'shell_command': True,
        'risk_class': 'saved_artifact',
        'tokens': ('tshark', '-r', 'lab.pcap', '-c', '2'),
        'lines': (
            '1  0.000  192.0.2.10 -> 192.0.2.20  TCP  connection request',
            '2  0.001  192.0.2.20 -> 192.0.2.10  TCP  reply',
        ),
        'practice': 'Which fictional computer sends the reply?',
    },
    'nmap': {
        'command_preview': 'nmap -sV 192.0.2.10',
        'shell_command': True,
        'risk_class': 'simulated_network_example',
        'tokens': ('nmap', '-sV', '192.0.2.10'),
        'lines': ('PORT   STATE SERVICE VERSION', '22/tcp open  ssh     OpenSSH (fictional version)'),
        'practice': 'In this pretend result, which port offers remote login?',
    },
}


class BindingDrift(Exception):
    """The stub teacher stopped because a pinned example no longer matches."""


class SessionRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tool_id: str = Field(pattern=r'^[a-z]{1,32}$')
    level: str = 'beginner'
    # The card open already records a visit. API-only selection records one.
    record_open: bool = True

    @field_validator('level')
    @classmethod
    def known_level(cls, value):
        if value not in LEVELS:
            raise ValueError('Unknown teaching level')
        return value


class TeacherRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    message: str = Field(min_length=1, max_length=2000)
    level: str | None = None

    @field_validator('message')
    @classmethod
    def trimmed(cls, value):
        if not isinstance(value, str):
            raise ValueError('Expected text')
        text = value.strip()
        if not text:
            raise ValueError('Write a question first.')
        if '\x00' in text:
            raise ValueError('Unsupported character')
        return text

    @field_validator('level')
    @classmethod
    def known_level(cls, value):
        if value is None:
            return None
        if value not in LEVELS:
            raise ValueError('Unknown teaching level')
        return value


class QuizAnswerRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    question_id: str = Field(min_length=1, max_length=64)
    choice: str = Field(min_length=1, max_length=8)

    @field_validator('question_id', 'choice')
    @classmethod
    def plain_token(cls, value):
        if not isinstance(value, str):
            raise ValueError('Expected text')
        text = value.strip()
        if not text or '\x00' in text:
            raise ValueError('Unsupported value')
        return text


class ExerciseRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    answer: str = Field(min_length=1, max_length=500)

    @field_validator('answer')
    @classmethod
    def trimmed(cls, value):
        if not isinstance(value, str):
            raise ValueError('Expected text')
        text = value.strip()
        if not text:
            raise ValueError('Write an answer before saving. Answers are not graded.')
        if '\x00' in text or len(text) > 500:
            raise ValueError('Write an answer before saving. Answers are not graded.')
        return text


def local_qwen_teacher(settings=None):
    """Refuse the local model path.

    A later local verification may pass an already built teacher into
    ``create_app(..., workflow_teacher=...)``. Calling this function does not
    build that teacher and does not contact a model.
    """
    del settings
    raise PermissionError(
        'Local Qwen stays off for the simulated workflow. Nothing contacted a model. Q1 remains BLOCKED.'
    )


def _closed():
    return {
        'status': 'SIMULATED_WORKFLOW',
        'label': 'SIMULATED',
        'simulation': True,
        'execution_enabled': False,
        'native_execution': False,
        'ran': False,
        'executed': False,
        'q1': 'BLOCKED',
        'graded': False,
        'mastery': False,
        'mastery_claimed': False,
        'permission': False,
        'study_history': True,
        'teacher': 'stub',
        'local_qwen': 'not_contacted',
        'host_contacted': False,
        'kali_contacted': False,
        'observed_on_host': False,
        'command_ran': False,
        'recap_only': False,
        'three_sentence_recap': False,
    }


def _sentence_count(text):
    return len([part for part in re.split(r'[.!?]+', text) if part.strip()])


def verified_lessons():
    """Return the seven lessons, or raise if a pin, id, or example drifted."""
    catalog_ids = [tool['id'] for tool in TOOLS]
    track_ids = tuple(entry['id'] for entry in TRACK)
    if track_ids != PIN_ORDER or set(PINS) != set(PIN_ORDER):
        raise BindingDrift('catalog ids')
    if len(catalog_ids) != 7 or len(set(catalog_ids)) != 7 or set(catalog_ids) != set(PIN_ORDER):
        raise BindingDrift('catalog ids')
    if set(BY_ID) != set(PIN_ORDER) or len(BY_ID) != 7:
        raise BindingDrift('catalog ids')
    lessons = {}
    for tool_id in PIN_ORDER:
        pin = PINS[tool_id]
        entry = BY_ID[tool_id]
        if entry['id'] != tool_id or entry['catalog_id'] != tool_id:
            raise BindingDrift('catalog ids')
        if entry['command_preview'] != pin['command_preview'] or entry['shell_command'] != pin['shell_command']:
            raise BindingDrift('example command')
        if entry['risk_class'] != pin['risk_class'] or entry['practice'] != pin['practice']:
            raise BindingDrift('tool bindings')
        if tuple(token for token, _meaning in entry['tokens']) != pin['tokens']:
            raise BindingDrift('tool bindings')
        if tuple(line for line, _meaning in entry['lines']) != pin['lines']:
            raise BindingDrift('example command')
        try:
            payload = explanation(tool_id)
        except (ValueError, RuntimeError) as exc:
            raise BindingDrift('example command') from exc
        if not isinstance(payload, dict):
            raise BindingDrift('example command')
        preview = payload.get('command_preview') or {}
        output = payload.get('simulated_output') or {}
        if payload.get('id') != tool_id or payload.get('catalog_id') != tool_id:
            raise BindingDrift('catalog ids')
        if preview.get('text') != pin['command_preview'] or preview.get('shell_command') != pin['shell_command']:
            raise BindingDrift('example command')
        if preview.get('label') != EXAMPLE_LABEL or output.get('label') != OUTPUT_LABEL:
            raise BindingDrift('example command')
        if tuple(line['line'] for line in output.get('lines') or ()) != pin['lines']:
            raise BindingDrift('example command')
        practice = payload.get('practice') or {}
        if practice.get('prompt') != pin['practice']:
            raise BindingDrift('tool bindings')
        if payload.get('q1') != 'BLOCKED' or payload.get('execution_enabled') or payload.get('native_execution'):
            raise BindingDrift('authorization scaffold')
        card = tool_card(tool_id)
        if card is None or card['command_preview']['text'] != pin['command_preview']:
            raise BindingDrift('example command')
        if card['command_preview']['shell_command'] != pin['shell_command']:
            raise BindingDrift('tool bindings')
        if card['simulated_output']['label'] != OUTPUT_LABEL:
            raise BindingDrift('example command')
        lessons[tool_id] = {'card': card, 'teaching': payload, 'entry': entry}
    return lessons


def _shape_sentence(card):
    if card['command_preview']['shell_command']:
        return 'This example is a command preview. It was not run on a host or a Kali system.'
    return (
        'This is a screen description, not a shell command. '
        'The tool was not started, and no project was created on a host or a Kali system.'
    )


def _example_sentence(card):
    return (
        'The fixed example is: ' + card['command_preview']['text'] + '. '
        'Its label is ' + EXAMPLE_LABEL + '.'
    )


def _output_sentence():
    return (
        'The lines below are ' + OUTPUT_LABEL + '. '
        'They were written for the lesson. They were not observed on a computer, a host, or a Kali system.'
    )


def _line_sentence(line, explanation_text):
    return 'Simulated line: ' + line + '. ' + explanation_text


def _classify(message, card):
    folded = message.strip().casefold()
    if folded in RESTARTS:
        return 'restart', None
    found = []
    for token in card['command_preview']['tokens']:
        if token['token'].casefold() == card['id']:
            continue
        if token['token'].casefold() in folded:
            found.append(token)
    if not found:
        return 'tool', None
    found.sort(key=lambda token: len(token['token']), reverse=True)
    return 'concept', found[0]


def _restart_sections(card, teaching):
    beginner = teaching['levels']['beginner']
    sections = [
        {'id': 'start', 'text': 'We are starting ' + card['title'] + ' again from the beginning, in simpler words.'},
        {'id': 'recap', 'text': 'This is a simpler pass over the same fixed example, not a three-sentence recap.'},
        {'id': 'idle', 'text': 'The tool was not started. This page does not run a command on a host or a Kali system.'},
        {'id': 'shape', 'text': _shape_sentence(card)},
        {'id': 'example', 'text': _example_sentence(card)},
        {'id': 'purpose', 'text': beginner['purpose']},
    ]
    for part in beginner['parts']:
        sections.append({'id': 'part', 'token': part['token'], 'text': part['token'] + ': ' + part['plain_language']})
    sections.append({'id': 'output', 'text': _output_sentence()})
    for line in card['simulated_output']['lines']:
        sections.append({'id': 'output_line', 'line': line['line'], 'text': _line_sentence(line['line'], line['explanation'])})
    points = teaching.get('study_points', [])
    if [point.get('id') for point in points] != [point_id for point_id, _title in STUDY_POINT_ORDER]:
        raise BindingDrift('study points')
    for point in points:
        sections.append({'id': 'study_point', 'point_id': point['id'],
                         'title': point['title'],
                         'text': point['title'] + ': ' + point['text']
                                 + '\nStill missing: ' + point['still_missing']})
    sections.append({'id': 'practice', 'text': 'Practice, still from the start of this topic: ' + card['practice']})
    sections.append({'id': 'stop', 'text': 'Stop. No process was started, so there is nothing to turn off.'})
    return sections


def _concept_sections(card, token):
    return [
        {'id': 'concept', 'token': token['token'], 'text': 'The current concept is ' + token['token'] + '.'},
        {'id': 'meaning', 'token': token['token'], 'text': token['meaning']},
        {'id': 'shape', 'text': _shape_sentence(card)},
        {'id': 'example', 'text': _example_sentence(card)},
        {'id': 'idle', 'text': 'The tool was not started. Nothing was observed on a host or a Kali system.'},
    ]


def _tool_sections(card, teaching, level):
    sections = [
        {'id': 'shape', 'text': _shape_sentence(card)},
        {'id': 'example', 'text': _example_sentence(card)},
    ]
    if level == 'intermediate':
        intermediate = teaching['levels']['intermediate']
        sections.append({'id': 'how', 'text': intermediate['how_to_read']})
        for reading in intermediate['line_readings']:
            sections.append({
                'id': 'output_line',
                'line': reading['line'],
                'text': _line_sentence(reading['line'], reading['observation']),
            })
        sections.append({
            'id': 'better',
            'text': 'A better answer, as lesson text and not a grade: ' + intermediate['better_answer'],
        })
    elif level == 'advanced':
        advanced = teaching['levels']['advanced']
        if advanced.get('options'):
            sections.append({'id': 'options', 'text': advanced['options']})
        sections.append({'id': 'limits', 'text': advanced['limits']})
        sections.append({'id': 'defense', 'text': advanced['defensive_context']})
        sections.append({'id': 'permission', 'text': advanced['not_permission']})
    else:
        beginner = teaching['levels']['beginner']
        sections.append({'id': 'purpose', 'text': beginner['purpose']})
        for part in beginner['parts']:
            sections.append({'id': 'part', 'token': part['token'], 'text': part['token'] + ': ' + part['plain_language']})
        sections.append({'id': 'output', 'text': _output_sentence()})
        for line in card['simulated_output']['lines']:
            sections.append({'id': 'output_line', 'line': line['line'], 'text': _line_sentence(line['line'], line['explanation'])})
        sections.append({'id': 'practice', 'text': 'Practice prompt: ' + card['practice']})
    sections.append({'id': 'stop', 'text': 'Stop. The tool was not started, so there is nothing to turn off.'})
    return sections


def stub_answer(message, level, card, teaching):
    kind, token = _classify(message, card)
    if kind == 'restart':
        sections = _restart_sections(card, teaching)
        concept = None
    elif kind == 'concept':
        sections = _concept_sections(card, token)
        concept = {'token': token['token'], 'meaning': token['meaning']}
    else:
        sections = _tool_sections(card, teaching, level)
        concept = None
    text = '\n'.join(section['text'] for section in sections)
    if _sentence_count(text) < 1 or OUTPUT_LABEL not in text and EXAMPLE_LABEL not in text:
        raise BindingDrift('example command')
    body = _closed()
    body.update({
        'kind': kind,
        'restart': kind == 'restart',
        'from_beginning': kind == 'restart',
        'simplified': kind == 'restart',
        'concept': concept,
        'level': 'simplified' if kind == 'restart' else level,
        'sections': sections,
        'text': text,
        'sentence_count': _sentence_count(text),
        'command_preview': card['command_preview']['text'],
        'shell_command': card['command_preview']['shell_command'],
        'output_label': OUTPUT_LABEL,
        'example_label': EXAMPLE_LABEL,
        # Only a model answer has a reuse measure; built-in text is the lesson itself.
        'lesson_reuse': None,
    })
    if kind == 'restart' and body['sentence_count'] <= 3:
        raise BindingDrift('tool bindings')
    return body


def _text_from_fields(level, raw):
    """Intermediate and advanced replies are objects with one field per required part. Render them
    to the labeled text that every later check reads. A reply that is not exactly that object (a
    missing, extra, empty or non-text field, or text mixed with fields) becomes None, which is invalid.
    An object with only a ``text`` field is still accepted and checked as text."""
    if level not in LEVEL_FIELDS or type(raw) is not dict:
        return raw
    if set(raw) == {'text'}:
        return raw
    rendered = render_fields(level, raw)
    return None if rendered is None else {'text': rendered}


_SESSION_REQUESTS = {}
_REQUESTS_LOCK = Lock()


def _finish_answer(teacher, message, level, card, teaching):
    body = stub_answer(message, level, card, teaching)
    if teacher is None or message.strip().casefold() in RESTARTS:
        return body
    # An arbitrary injected name/type is never evidence of provider contact.
    source, contact = 'injected', 'unknown'
    try:
        from copy import deepcopy
        raw = teacher.answer(message=message, level=level,
                             card=deepcopy(card), teaching=deepcopy(teaching))
    except (Exception, CancelledError) as error:  # a cancelled teacher call is a fallback, never a crash
        status = ('fallback_cancelled' if isinstance(error, CancelledError)
                  else 'fallback_timeout' if isinstance(error, TimeoutError)
                  else 'fallback_invalid' if isinstance(error, InvalidTeacherResponse)
                  else 'fallback_error')
        body.update(teacher_status=status, attempted_teacher=source, local_qwen=contact)
        return body
    if type(raw) is WorkflowTeacherResult:
        source = teacher_result_provenance(raw)
        contact = {'local_qwen': 'responded', 'mock': 'mocked', 'injected': 'unknown'}[source]
        raw = raw.response
    given = raw  # the reply as the model wrote it, before any fields are rendered
    raw = _text_from_fields(level, raw)
    if not valid_teacher_response(raw):
        body.update(teacher_status='fallback_invalid', attempted_teacher=source, local_qwen=contact)
        return body
    if shallow_reason(level, raw['text'], card, teaching) is not None:
        # Fluent text that skips the lesson's own example, output or limits is not an answer for this level.
        body.update(teacher_status='fallback_shallow', attempted_teacher=source, local_qwen=contact)
        return body
    # Information only, never a reason to fall back: how much of each field repeats this level's built-in text.
    parts = ({key: given[key] for key, _label in LEVEL_FIELDS[level]}
             if level in LEVEL_FIELDS and set(given) != {'text'} else {'text': raw['text']})
    # The reference is this level's built-in text plus the structure hint the model was shown (it carries the option
    # names and lesson mistakes, which a model can echo back as easily as the lesson itself).
    reuse = measure_reuse(parts, body['text'] + '\n' + section_instruction(level, card, teaching))
    # Keep all lesson bindings and security metadata owned by this workflow.
    body.update(text=raw['text'].strip(), sections=[], lesson_reuse=reuse,
                sentence_count=_sentence_count(raw['text']),
                teacher=source if source in {'local_qwen', 'mock'} else 'injected',
                teacher_status='answered',
                local_qwen=contact)
    return body


def prepare(store):
    with store.connect() as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS learning_workflow_sessions (
                id TEXT PRIMARY KEY,
                tool_id TEXT NOT NULL,
                level TEXT NOT NULL,
                exercise_note_id INTEGER,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE IF NOT EXISTS learning_workflow_turns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('learner','teacher')),
                kind TEXT NOT NULL CHECK(kind IN ('tool','concept','restart')),
                content TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
        ''')
        # Practice answers: append-only study history. Not a grade; nothing here can be updated or deleted.
        db.executescript('''
            CREATE TABLE IF NOT EXISTS learning_workflow_quiz_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                tool_id TEXT NOT NULL,
                question_id TEXT NOT NULL,
                choice TEXT NOT NULL CHECK(choice IN ('a','b','c')),
                outcome TEXT NOT NULL CHECK(outcome IN ('correct','incorrect')),
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TRIGGER IF NOT EXISTS quiz_attempts_no_update
            BEFORE UPDATE ON learning_workflow_quiz_attempts
            BEGIN
                SELECT RAISE(ABORT, 'practice answers are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS quiz_attempts_no_delete
            BEFORE DELETE ON learning_workflow_quiz_attempts
            BEGIN
                SELECT RAISE(ABORT, 'practice answers are append-only');
            END;
        ''')
        # Level of an accepted model answer, so a later level can be compared with it.
        # Older databases get the empty column; their turns are simply not compared.
        columns = [row[1] for row in db.execute('PRAGMA table_info(learning_workflow_turns)')]
        if 'model_level' not in columns:
            db.execute('ALTER TABLE learning_workflow_turns ADD COLUMN model_level TEXT')


def _load(store, session_id):
    prepare(store)
    with store.connect() as db:
        row = db.execute(
            'SELECT * FROM learning_workflow_sessions WHERE id=?',
            (session_id,)).fetchone()
        return dict(row) if row else None


def _turns(store, session_id):
    with store.connect() as db:
        rows = db.execute(
            '''SELECT role, kind, content, created_at
               FROM learning_workflow_turns WHERE session_id=? ORDER BY id''',
            (session_id,))
        return [dict(row) for row in rows]


def _add_turn(store, session_id, role, kind, content, model_level=None):
    with store.connect() as db:
        db.execute(
            'INSERT INTO learning_workflow_turns(session_id, role, kind, content, model_level) VALUES (?,?,?,?,?)',
            (session_id, role, kind, content, model_level))
        db.execute(
            '''UPDATE learning_workflow_sessions
               SET updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?''',
            (session_id,))


def _set_level(store, session_id, level):
    with store.connect() as db:
        db.execute(
            '''UPDATE learning_workflow_sessions
               SET level=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?''',
            (level, session_id))


def _set_exercise(store, session_id, note_id):
    with store.connect() as db:
        db.execute(
            '''UPDATE learning_workflow_sessions
               SET exercise_note_id=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
               WHERE id=?''',
            (note_id, session_id))


def _study(store, tool_id):
    for tool in progress_view(store)['tools']:
        if tool['tool_id'] == tool_id:
            return {
                'study_status': tool['study_status'],
                'open_count': tool['open_count'],
                'graded': False,
                'mastery': False,
                'execution_enabled': False,
                'native_execution': False,
            }
    raise BindingDrift('catalog ids')


def has_approval(store, tool_id):
    """True when the scaffold has recorded this lesson's fixed digest.

    Reading this does not create the audit table and does not run anything.
    """
    digest = preview_digest(tool_id)
    if not isinstance(digest, str):
        raise BindingDrift('example command')
    with store.connect() as db:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='execution_audit'"
        ).fetchone()
        if exists is None:
            return False
        row = db.execute(
            '''SELECT label, q1, ran, execution_enabled, native_execution
               FROM execution_audit
               WHERE template_id=? AND digest=? AND outcome='approval_recorded'
               LIMIT 1''',
            (tool_id, digest)).fetchone()
    if row is None:
        return False
    if row['label'] != 'SIMULATED' or row['q1'] != 'BLOCKED':
        raise BindingDrift('authorization scaffold')
    if row['ran'] or row['execution_enabled'] or row['native_execution']:
        raise BindingDrift('authorization scaffold')
    return True


def _session_body(store, row, lessons):
    tool_id = row['tool_id']
    if tool_id not in lessons:
        raise BindingDrift('catalog ids')
    lesson = lessons[tool_id]
    body = _closed()
    body.update({
        'id': row['id'],
        'tool_id': tool_id,
        'title': lesson['card']['title'],
        'level': row['level'],
        'card': lesson['card'],
        'teaching': lesson['teaching'],
        'digest': preview_digest(tool_id),
        'turns': _turns(store, row['id']),
        'study': _study(store, tool_id),
        'overview': progress_view(store)['overview'],
        'demonstration_approved': has_approval(store, tool_id),
        'exercise_completed': row['exercise_note_id'] is not None,
        'exercise_note_id': row['exercise_note_id'],
        'disclosure': DISCLOSURE,
    })
    return body


def open_lesson(store, tool_id, level, record_open=True):
    lessons = verified_lessons()
    if tool_id not in lessons:
        return None
    visit = record_visit(store, tool_id, 'kali_curriculum', 'opened') if record_open else None
    prepare(store)
    session_id = str(uuid4())
    with store.connect() as db:
        db.execute(
            'INSERT INTO learning_workflow_sessions(id, tool_id, level) VALUES (?,?,?)',
            (session_id, tool_id, level))
    row = _load(store, session_id)
    body = _session_body(store, row, lessons)
    if visit is not None and body['study']['open_count'] != visit['open_count']:
        body['study'] = {
            'study_status': visit['study_status'],
            'open_count': visit['open_count'],
            'graded': False,
            'mastery': False,
            'execution_enabled': False,
            'native_execution': False,
        }
    return body


def index_payload():
    lessons = verified_lessons()
    body = _closed()
    body.update({
        'disclosure': DISCLOSURE,
        'lesson_count': 7,
        'tools': [
            {
                'id': lessons[tool_id]['card']['id'],
                'title': lessons[tool_id]['card']['title'],
                'order': lessons[tool_id]['card']['order'],
                'risk_class': lessons[tool_id]['card']['risk']['class'],
                'shell_command': lessons[tool_id]['card']['command_preview']['shell_command'],
                'previous_id': lessons[tool_id]['card']['previous_id'],
                'next_id': lessons[tool_id]['card']['next_id'],
                'execution_enabled': False,
                'simulation': True,
            }
            for tool_id in PIN_ORDER
        ],
    })
    return body


def _same_as_other_level(store, session_id, level, text):
    """True if a model answer already accepted at a different level reads the same."""
    with store.connect() as db:
        rows = db.execute(
            '''SELECT content FROM learning_workflow_turns
               WHERE session_id=? AND role='teacher' AND model_level IS NOT NULL AND model_level<>?
               ORDER BY id DESC LIMIT 6''',
            (session_id, level)).fetchall()
    return any(levels_undifferentiated(row['content'], text) for row in rows)


def ask_teacher(store, session_id, message, level, teacher):
    lessons = verified_lessons()
    row = _load(store, session_id)
    if row is None:
        return None
    selected = level or row['level']
    if level and level != row['level'] and message.strip().casefold() not in RESTARTS:
        _set_level(store, session_id, level)
        row = _load(store, session_id)
    lesson = lessons[row['tool_id']]
    req_id = str(uuid4())
    with _REQUESTS_LOCK:
        _SESSION_REQUESTS[session_id] = {'req_id': req_id, 'cancelled': False}
    answer = _finish_answer(teacher, message, selected if message.strip().casefold() not in RESTARTS else row['level'], lesson['card'], lesson['teaching'])
    with _REQUESTS_LOCK:
        active = _SESSION_REQUESTS.get(session_id)
        if active is None or active.get('req_id') != req_id or active.get('cancelled'):
            # The in-flight request was cancelled or superseded by a newer request.
            # Do NOT overwrite or append turns; return cancelled fallback safely.
            cancelled_body = stub_answer(message, selected, lesson['card'], lesson['teaching'])
            cancelled_body.update(teacher_status='fallback_cancelled', attempted_teacher='stub',
                                  local_qwen='not_contacted', cancelled=True,
                                  session_id=session_id, tool_id=row['tool_id'],
                                  disclosure=DISCLOSURE)
            return cancelled_body
    if answer.get('teacher_status') == 'answered' and _same_as_other_level(store, session_id, selected, answer['text']):
        # The model repeated itself for another level. Show this level's own prewritten
        # text instead, and keep the repeated model text out of the history.
        attempted = answer['teacher']
        contact = answer['local_qwen']
        answer = stub_answer(message, selected, lesson['card'], lesson['teaching'])
        answer.update(teacher_status='fallback_undifferentiated', attempted_teacher=attempted,
                      local_qwen=contact)
    _add_turn(store, session_id, 'learner', answer['kind'], message)
    _add_turn(store, session_id, 'teacher', answer['kind'], answer['text'],
              selected if answer.get('teacher_status') == 'answered' else None)
    answer['session_id'] = session_id
    answer['tool_id'] = row['tool_id']
    answer['disclosure'] = (DISCLOSURE if answer['teacher'] == 'stub' else
                            'Simulated lesson with optional teacher text. Nothing ran on Kali. '
                            'Model text is not host evidence or permission to execute.')
    return answer


def cancel_teacher(store, session_id, teacher=None):
    lessons = verified_lessons()
    row = _load(store, session_id)
    if row is None:
        return None
    with _REQUESTS_LOCK:
        active = _SESSION_REQUESTS.get(session_id)
        if active is not None:
            active['cancelled'] = True
    if teacher is not None:
        cancel_fn = getattr(teacher, 'cancel_active', None) or getattr(teacher, 'cancel', None)
        if callable(cancel_fn):
            cancel_fn()
    lesson = lessons[row['tool_id']]
    answer = stub_answer('explain', row['level'], lesson['card'], lesson['teaching'])
    answer.update(teacher_status='fallback_cancelled', attempted_teacher='stub',
                  local_qwen='not_contacted', cancelled=True)
    _add_turn(store, session_id, 'teacher', answer['kind'], answer['text'], None)
    answer['session_id'] = session_id
    answer['tool_id'] = row['tool_id']
    answer['disclosure'] = DISCLOSURE
    return answer


QUIZ_NOTE = 'Practice feedback only. Your choice was saved as a practice note. Nothing is graded or run.'


def _quiz_attempts(store, session_id):
    with store.connect() as db:
        rows = db.execute(
            '''SELECT id, question_id, choice, outcome, created_at FROM learning_workflow_quiz_attempts
               WHERE session_id=? ORDER BY id DESC LIMIT 50''', (session_id,)).fetchall()
    return [dict(row) for row in reversed(rows)]


def quiz_view(store, session_id, level='beginner'):
    """The session's practice questions at one level (beginner or intermediate) without answers, plus the choices
    saved so far. Raises ValueError for a level that has no practice questions; nothing is echoed back."""
    if level not in QUIZ_LEVELS:
        raise ValueError('There are no practice questions at that level.')
    lessons = verified_lessons()
    row = _load(store, session_id)
    if row is None:
        return None
    if row['tool_id'] not in lessons:
        raise BindingDrift('catalog ids')
    body = quiz_for(row['tool_id'], level)
    if body is None:
        raise BindingDrift('catalog ids')
    body.update(session_id=session_id, attempts=_quiz_attempts(store, session_id))
    return body


def answer_quiz(store, session_id, question_id, choice):
    """Check one choice, save it as a practice note, and return the feedback.

    The tool comes from the session, never from the request, so a question of another tool is unknown.
    Raises ValueError for an unknown question or choice; nothing is saved then.
    """
    lessons = verified_lessons()
    row = _load(store, session_id)
    if row is None:
        return None
    if row['tool_id'] not in lessons:
        raise BindingDrift('catalog ids')
    result = check_answer(row['tool_id'], question_id, choice)
    if result['outcome'] not in ('correct', 'incorrect'):
        raise ValueError('That question or choice is not in this practice set.')
    with store.connect() as db:
        cursor = db.execute(
            '''INSERT INTO learning_workflow_quiz_attempts(session_id, tool_id, question_id, choice, outcome)
               VALUES (?,?,?,?,?)''',
            (session_id, row['tool_id'], result['question_id'], choice.strip().lower(), result['outcome']))
        attempt_id = cursor.lastrowid
    result.update(recorded=True, session_id=session_id, attempt_id=attempt_id, message=QUIZ_NOTE)
    # t75u item 3: the server turns its own checked answer into a study signal; understood needs the whole practice set right.
    from . import concept_mastery
    concept_mastery.best_effort(concept_mastery.record_tool_quiz, store, row['tool_id'], result['outcome'])
    result['concept'] = concept_mastery.best_effort(concept_mastery.tool_state, store, row['tool_id'])
    return result


def _practice_index(card):
    for index, step in enumerate(card['workflow']):
        if step.get('id') == 'practice':
            return index
    raise BindingDrift('tool bindings')


def _refusal_envelope(decision):
    body = _closed()
    body['status'] = decision.get('status', 'AUTHORIZATION_INFRASTRUCTURE_ONLY')
    body['teacher'] = 'stub'
    for source, target in (
        ('outcome', 'outcome'),
        ('reason', 'reason'),
        ('message', 'message'),
        ('recorded', 'recorded'),
        ('emergency_stop', 'emergency_stop'),
        ('template_id', 'template_id'),
        ('digest', 'digest'),
    ):
        if source in decision:
            body[target] = decision[source]
    if 'id' in decision:
        body['audit_id'] = decision['id']
    body['output_attached'] = False
    body['simulated_output'] = None
    body['disclosure'] = DISCLOSURE
    return body


def _approved_output(decision, card):
    if decision.get('label') != 'SIMULATED' or decision.get('q1') != 'BLOCKED':
        raise BindingDrift('authorization scaffold')
    if decision.get('ran') or decision.get('execution_enabled') or decision.get('native_execution'):
        raise BindingDrift('authorization scaffold')
    preview = decision.get('preview') or {}
    kind = 'screen' if not card['command_preview']['shell_command'] else 'command'
    if preview.get('label') != EXAMPLE_LABEL or preview.get('text') != card['command_preview']['text']:
        raise BindingDrift('example command')
    if preview.get('kind') != kind:
        raise BindingDrift('tool bindings')
    output = card['simulated_output']
    if output.get('label') != OUTPUT_LABEL or not output.get('text'):
        raise BindingDrift('example command')
    if card['command_preview']['shell_command']:
        disclosure = (
            OUTPUT_LABEL + '. These lines were written for the lesson. '
            'They were not produced by a command on a host or a Kali system.'
        )
    else:
        disclosure = (
            'This is a screen description, not a shell command. '
            'The tool was not started, and no project was created on a host or a Kali system. '
            'The lines below are simulated lesson text, not observed output.'
        )
    body = _closed()
    body.update({
        'status': decision.get('status', 'AUTHORIZATION_INFRASTRUCTURE_ONLY'),
        'outcome': decision.get('outcome'),
        'reason': decision.get('reason'),
        'message': decision.get('message'),
        'recorded': decision.get('recorded'),
        'emergency_stop': decision.get('emergency_stop'),
        'template_id': decision.get('template_id'),
        'digest': decision.get('digest'),
        'audit_id': decision.get('id'),
        'preview': preview,
        'kind': kind,
        'shell_command': card['command_preview']['shell_command'],
        'output_attached': True,
        'output_origin': 'prewritten_lesson_text',
        'simulated_output': output,
        'disclosure': disclosure,
    })
    return body


def start_demonstration(store, session_id, body):
    lessons = verified_lessons()
    row = _load(store, session_id)
    if row is None:
        return None
    payload = body
    if isinstance(payload, dict) and payload.get('template_id') in (None, row['tool_id']):
        payload = dict(payload)
        payload['template_id'] = row['tool_id']
    status, decision = attempt(store, payload)
    if status != 200 or decision.get('outcome') != 'approval_recorded':
        return status, _refusal_envelope(decision)
    return 200, _approved_output(decision, lessons[row['tool_id']]['card'])


def complete_exercise(store, session_id, answer):
    lessons = verified_lessons()
    row = _load(store, session_id)
    if row is None:
        return None
    if not has_approval(store, row['tool_id']):
        raise PermissionError('Record the simulated demonstration before saving an exercise. Nothing ran.')
    card = lessons[row['tool_id']]['card']
    teaching = lessons[row['tool_id']]['teaching']
    note = save_note(store, row['tool_id'], 'kali_curriculum', _practice_index(card), answer)
    _set_exercise(store, session_id, note['id'])
    events = [
        event for event in study_history(store, 50)
        if event.get('kind') == 'note' and event.get('tool_id') == row['tool_id'] and event.get('note') == answer
    ]
    body = _closed()
    body.update({
        'completed': True,
        'session_id': session_id,
        'tool_id': row['tool_id'],
        'note': note,
        'history_event': events[0] if events else None,
        'overview': progress_view(store)['overview'],
        'study': _study(store, row['tool_id']),
        'lesson_feedback': {
            'better_answer': teaching['practice']['better_answer'],
            'graded': False,
            'mastery': False,
            'label': 'TEACHING TEXT - not executed',
        },
        'disclosure': DISCLOSURE,
        'study_meaning': progress_view(store)['study_meaning'],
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


def router(store, teacher=None):
    routes = APIRouter()

    def drift(exc):
        raise HTTPException(409, DRIFT_MESSAGE) from exc

    @routes.get('/api/learning/workflow')
    def workflow_index():
        try:
            return index_payload()
        except BindingDrift as exc:
            drift(exc)

    @routes.post('/api/learning/workflow/sessions', status_code=201)
    def workflow_open(req: SessionRequest):
        try:
            body = open_lesson(store, req.tool_id, req.level, req.record_open)
        except BindingDrift as exc:
            drift(exc)
        if body is None:
            raise HTTPException(404, 'Simulated lesson not found')
        return body

    @routes.get('/api/learning/workflow/sessions/{session_id}')
    def workflow_session(session_id: str):
        try:
            lessons = verified_lessons()
            row = _load(store, session_id)
            if row is None:
                raise HTTPException(404, 'Simulated lesson not found')
            return _session_body(store, row, lessons)
        except BindingDrift as exc:
            drift(exc)

    @routes.post('/api/learning/workflow/sessions/{session_id}/teacher')
    def workflow_teacher(session_id: str, req: TeacherRequest):
        try:
            body = ask_teacher(store, session_id, req.message, req.level, teacher)
        except BindingDrift as exc:
            drift(exc)
        if body is None:
            raise HTTPException(404, 'Simulated lesson not found')
        return body

    @routes.post('/api/learning/workflow/sessions/{session_id}/teacher/cancel')
    def workflow_teacher_cancel(session_id: str):
        try:
            body = cancel_teacher(store, session_id, teacher)
        except BindingDrift as exc:
            drift(exc)
        if body is None:
            raise HTTPException(404, 'Simulated lesson not found')
        return body

    @routes.get('/api/learning/workflow/sessions/{session_id}/quiz')
    def workflow_quiz(session_id: str, level: str = 'beginner'):
        try:
            body = quiz_view(store, session_id, level)
        except BindingDrift as exc:
            drift(exc)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if body is None:
            raise HTTPException(404, 'Simulated lesson not found')
        return body

    @routes.post('/api/learning/workflow/sessions/{session_id}/quiz/answer')
    def workflow_quiz_answer(session_id: str, req: QuizAnswerRequest):
        try:
            body = answer_quiz(store, session_id, req.question_id, req.choice)
        except BindingDrift as exc:
            drift(exc)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if body is None:
            raise HTTPException(404, 'Simulated lesson not found')
        return body

    @routes.post('/api/learning/workflow/sessions/{session_id}/demonstration')
    async def workflow_demonstration(session_id: str, request: Request):
        try:
            result = start_demonstration(store, session_id, await _read_json(request))
        except BindingDrift as exc:
            drift(exc)
        if result is None:
            raise HTTPException(404, 'Simulated lesson not found')
        status, payload = result
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=status, content=payload)

    @routes.post('/api/learning/workflow/sessions/{session_id}/exercise')
    def workflow_exercise(session_id: str, req: ExerciseRequest):
        try:
            body = complete_exercise(store, session_id, req.answer)
        except BindingDrift as exc:
            drift(exc)
        except PermissionError as exc:
            raise HTTPException(409, str(exc)) from exc
        except HistoryFull as exc:
            raise HTTPException(
                409,
                'Lesson note history is full. Review local notes before adding more. Nothing was deleted or executed.',
            ) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if body is None:
            raise HTTPException(404, 'Simulated lesson not found')
        return body

    return routes
