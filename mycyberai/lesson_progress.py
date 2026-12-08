"""Local study notes, a reading log, a study overview, and teaching text.

Notes, opens, and walkthrough marks are not grades, not mastery, and not
permission to run a tool. The overview reads that history and recommends the
next simulated lesson. Reading the overview does not record an open.
Fetching a teaching explanation does not record an open, mark a walkthrough,
grant permission, or write an execution audit.
"""
import re

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .kali_curriculum import BY_ID, tool_card
from .lessons import tool_lesson

HISTORY_LIMIT = 200
ACTIVITY_LIMIT = 200
SOURCES = {'catalog_lesson', 'kali_curriculum'}
VISIT_KINDS = {'opened', 'reviewed'}
_EXPLANATION_ID = re.compile(r'^[a-z]{1,32}$')
STUDY_MEANING = (
    'Opens and walkthrough marks are a local reading log. '
    'They are not a grade, a score, or proof of skill.'
)
OVERVIEW_MEANING = (
    'This is study history for the simulated track. '
    'It is not a grade, not mastery, and not permission to run a tool.'
)


class HistoryFull(Exception):
    """The local note table has reached its reviewed cap. Nothing is deleted."""


class NoteRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tool_id: str = Field(min_length=1, max_length=32)
    source: str = Field(min_length=1, max_length=32)
    section_index: int = Field(ge=0, le=20)
    note: str = Field(min_length=1, max_length=500)

    @field_validator('tool_id', 'source', 'note')
    @classmethod
    def trimmed(cls, value):
        if not isinstance(value, str):
            raise ValueError('Expected text')
        return value.strip()


class VisitRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tool_id: str = Field(min_length=1, max_length=32)
    source: str = Field(min_length=1, max_length=32)
    kind: str = Field(min_length=1, max_length=32)

    @field_validator('tool_id', 'source', 'kind')
    @classmethod
    def trimmed(cls, value):
        if not isinstance(value, str):
            raise ValueError('Expected text')
        return value.strip()


def _section_title(tool_id, source, section_index):
    if source == 'catalog_lesson':
        lesson = tool_lesson(tool_id)
        if lesson is None or section_index >= len(lesson['sections']):
            raise ValueError('Unknown catalog lesson section')
        return lesson['sections'][section_index]['title']
    card = tool_card(tool_id)
    if card is None or section_index >= len(card['workflow']):
        raise ValueError('Unknown curriculum step')
    return card['workflow'][section_index]['title']


def save_note(store, tool_id, source, section_index, note):
    if tool_id not in BY_ID:
        raise ValueError('Unknown tool')
    if source not in SOURCES:
        raise ValueError('Unknown note source')
    text = note.strip() if isinstance(note, str) else ''
    if not text or len(text) > 500:
        raise ValueError('Write a note before saving. Notes are not graded.')
    if '\x00' in text:
        raise ValueError('Note contains an unsupported character')
    title = _section_title(tool_id, source, section_index)
    try:
        row = store.append_lesson_note(tool_id, source, section_index, text)
    except HistoryFull:
        raise
    row['section_title'] = title
    row['graded'] = False
    row['execution_enabled'] = False
    return row


def history(store, tool_id=None, limit=50):
    if tool_id is not None and tool_id not in BY_ID:
        raise ValueError('Unknown tool')
    rows = []
    for row in store.lesson_notes(tool_id, limit):
        row['section_title'] = _section_title(row['tool_id'], row['source'], row['section_index'])
        row['graded'] = False
        row['execution_enabled'] = False
        rows.append(row)
    return rows


def _study_status(state):
    if not state or not state.get('opened_at'):
        return 'not_opened'
    if state.get('reviewed_at'):
        return 'walkthrough_marked'
    return 'opened'


def record_visit(store, tool_id, source, kind):
    if tool_id not in BY_ID:
        raise ValueError('Unknown tool')
    if source != 'kali_curriculum':
        raise ValueError('Only the simulated curriculum keeps a reading log')
    if kind not in VISIT_KINDS:
        raise ValueError('Unknown reading-log event')
    state, logged = store.record_lesson_visit(tool_id, source, kind)
    # t75u item 3: a real open/review of the lesson is a view (in_progress), never evidence of understanding.
    from . import concept_mastery
    concept_mastery.best_effort(concept_mastery.record, store, concept_mastery.TOOL_PREFIX + tool_id, 'lesson_viewed')
    return {
        'tool_id': state['tool_id'],
        'source': state['source'],
        'kind': kind,
        'study_status': _study_status(state),
        'opened_at': state['opened_at'],
        'last_opened_at': state['last_opened_at'],
        'open_count': state['open_count'],
        'reviewed_at': state['reviewed_at'],
        'activity_logged': logged,
        'history_full': not logged,
        'graded': False,
        'mastery': False,
        'execution_enabled': False,
        'native_execution': False,
    }


def study_history(store, limit):
    events = []
    for row in store.lesson_activity(limit=limit):
        entry = BY_ID.get(row['tool_id'])
        events.append({
            'kind': row['kind'],
            'tool_id': row['tool_id'],
            'title': entry['title'] if entry else row['tool_id'],
            'source': row['source'],
            'created_at': row['created_at'],
            'graded': False,
            'mastery': False,
            'execution_enabled': False,
        })
    for row in history(store, None, limit):
        entry = BY_ID.get(row['tool_id'])
        events.append({
            'kind': 'note',
            'tool_id': row['tool_id'],
            'title': entry['title'] if entry else row['tool_id'],
            'source': row['source'],
            'created_at': row['created_at'],
            'section_index': row['section_index'],
            'section_title': row['section_title'],
            'note': row['note'],
            'graded': False,
            'mastery': False,
            'execution_enabled': False,
        })
    events.sort(key=lambda item: item.get('created_at') or '', reverse=True)
    return events[:limit]


def build_study_overview(tools):
    """Recommend the next lesson from current reading-log status.

    The first lesson that has not been opened wins. If every lesson has been
    opened, the first lesson whose walkthrough is not marked wins. A full set
    of walkthrough marks has no next lesson. Nothing here is a grade or a score.
    """
    counts = {'not_opened': 0, 'opened': 0, 'walkthrough_marked': 0}
    note_counts = []
    note_count = 0
    for tool in tools:
        status = tool['study_status']
        if status not in counts:
            raise ValueError('Unknown study status')
        counts[status] += 1
        notes = int(tool['notes'])
        note_count += notes
        note_counts.append({
            'tool_id': tool['tool_id'],
            'title': tool['title'],
            'order': tool['order'],
            'study_status': status,
            'notes': notes,
            'graded': False,
            'mastery': False,
        })
    unopened = [tool for tool in tools if tool['study_status'] == 'not_opened']
    opened = [tool for tool in tools if tool['study_status'] == 'opened']
    if unopened:
        chosen = unopened[0]
        recommendation = 'not_opened'
    elif opened:
        chosen = opened[0]
        recommendation = 'opened'
    else:
        chosen = None
        recommendation = 'walkthroughs_marked'
    next_lesson = None
    if chosen is not None:
        next_lesson = {
            'tool_id': chosen['tool_id'],
            'title': chosen['title'],
            'order': chosen['order'],
            'study_status': chosen['study_status'],
            'graded': False,
            'mastery': False,
        }
    return {
        'graded': False,
        'mastery': False,
        'mastery_claimed': False,
        'execution_enabled': False,
        'native_execution': False,
        'q1': 'BLOCKED',
        'study_history': True,
        'permission': False,
        'study_meaning': OVERVIEW_MEANING,
        'lesson_count': len(tools),
        'status_counts': counts,
        'note_count': note_count,
        'note_counts': note_counts,
        'recommendation': recommendation,
        'track_walkthroughs_marked': chosen is None,
        'next_lesson': next_lesson,
    }


def progress_view(store):
    notes = store.lesson_notes(limit=HISTORY_LIMIT)
    grouped = {entry['id']: {'notes': 0, 'sections': set(), 'latest': None} for entry in BY_ID.values()}
    for row in notes:
        bucket = grouped.get(row['tool_id'])
        if bucket is None:
            continue
        bucket['notes'] += 1
        bucket['sections'].add((row['source'], row['section_index']))
        if bucket['latest'] is None:
            bucket['latest'] = row['created_at']
    states = {
        row['tool_id']: row
        for row in store.lesson_study_state()
        if row['source'] == 'kali_curriculum'
    }
    tools = []
    for entry in sorted(BY_ID.values(), key=lambda item: item['order']):
        bucket = grouped[entry['id']]
        state = states.get(entry['id'])
        tools.append({
            'tool_id': entry['id'],
            'title': entry['title'],
            'order': entry['order'],
            'risk_class': entry['risk_class'],
            'risk_placeholder': True,
            'notes': bucket['notes'],
            'sections_with_notes': [
                {'source': source, 'section_index': index}
                for source, index in sorted(bucket['sections'])
            ],
            'latest_at': bucket['latest'],
            'study_status': _study_status(state),
            'open_count': int(state['open_count']) if state else 0,
            'opened_at': state['opened_at'] if state else None,
            'last_opened_at': state['last_opened_at'] if state else None,
            'reviewed_at': state['reviewed_at'] if state else None,
            'graded': False,
            'mastery': False,
        })
    return {
        'graded': False,
        'mastery_claimed': False,
        'execution_enabled': False,
        'native_execution': False,
        'study_meaning': STUDY_MEANING,
        'note_count': sum(item['notes'] for item in tools),
        'opened_count': sum(1 for item in tools if item['study_status'] != 'not_opened'),
        'walkthrough_marked_count': sum(1 for item in tools if item['study_status'] == 'walkthrough_marked'),
        'history_limit': HISTORY_LIMIT,
        'activity_limit': ACTIVITY_LIMIT,
        'tools': tools,
        'overview': build_study_overview(tools),
    }


def router(store):
    routes = APIRouter()

    @routes.get('/api/kali/curriculum')
    def curriculum_index():
        from .kali_curriculum import index_payload
        return index_payload()

    @routes.get('/api/kali/curriculum/safety')
    def curriculum_safety():
        from .kali_curriculum import safety_design
        return safety_design()

    @routes.get('/api/kali/curriculum/{tool_id}')
    def curriculum_tool(tool_id: str):
        card = tool_card(tool_id)
        if card is None:
            raise HTTPException(404, 'Curriculum tool not found')
        return card

    @routes.get('/api/kali/curriculum/{tool_id}/explanation')
    def curriculum_explanation(tool_id: str, request: Request):
        # The only accepted id is one catalog tool. A command, a target, or
        # any other parameter is refused before the teaching text is built.
        if request.url.query:
            raise HTTPException(422, 'A teaching explanation does not accept a command, a target, or other parameters.')
        if not isinstance(tool_id, str) or _EXPLANATION_ID.fullmatch(tool_id) is None:
            raise HTTPException(404, 'Teaching explanation not found')
        from .curriculum_explanations import explanation
        try:
            payload = explanation(tool_id)
        except ValueError as exc:
            raise HTTPException(409, 'Teaching text does not match the fixed curriculum example. Nothing was returned.') from exc
        if payload is None:
            raise HTTPException(404, 'Teaching explanation not found')
        return payload

    @routes.get('/api/learning/progress')
    def learning_progress():
        return progress_view(store)

    @routes.get('/api/learning/overview')
    def learning_overview():
        return progress_view(store)['overview']

    @routes.get('/api/learning/history')
    def learning_history(limit: int = 30):
        if limit < 1 or limit > HISTORY_LIMIT:
            raise HTTPException(422, 'Limit must be from 1 to 200')
        try:
            events = study_history(store, limit)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {
            'execution_enabled': False,
            'native_execution': False,
            'graded': False,
            'mastery_claimed': False,
            'study_meaning': STUDY_MEANING,
            'events': events,
        }

    @routes.post('/api/learning/visits')
    def create_visit(req: VisitRequest):
        try:
            return record_visit(store, req.tool_id, req.source, req.kind)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @routes.get('/api/learning/notes')
    def learning_notes(tool_id: str | None = None, limit: int = 50):
        if limit < 1 or limit > HISTORY_LIMIT:
            raise HTTPException(422, 'Limit must be from 1 to 200')
        try:
            rows = history(store, tool_id, limit)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {'execution_enabled': False, 'graded': False, 'notes': rows}

    @routes.post('/api/learning/notes', status_code=201)
    def create_note(req: NoteRequest):
        try:
            return save_note(store, req.tool_id, req.source, req.section_index, req.note)
        except HistoryFull:
            raise HTTPException(409, 'Lesson note history is full. Review local notes before adding more. Nothing was deleted or executed.')
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    return routes
