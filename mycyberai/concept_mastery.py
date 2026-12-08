"""Per-concept study signals: append-only events, derived state, and a "study next" recommendation.

Design (Milestone B): the learner (or the UI on the learner's behalf) records an explicit event for a curriculum topic.
State is DERIVED from the event log, never stored, so the log stays append-only (SQLite triggers abort UPDATE and DELETE).
States are study signals, not a grade and not a mastery certification (Milestone A wording): graded=False, mastery_claimed=False.
Rows hold only (topic, event, timestamp); there is no personal data and no free text.
"""
import logging
from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

EVENTS = ('lesson_viewed', 'quiz_correct', 'quiz_incorrect', 'reteach_requested')
STATES = ('not_started', 'in_progress', 'confused', 'understood')
MAX_EVENTS = 5000
MAX_VIEW_EVENTS = 4000  # views and x.x requests (which the browser may post) stop here, so they can never crowd out server-recorded quiz evidence
TOOL_PREFIX = 'tool:'  # concept ids of the seven simulated tool lessons ('tool:nmap'); distinct from the Studio roadmap ids
CLIENT_EVENTS = ('lesson_viewed', 'reteach_requested')  # the only events a browser may post
UNDERSTOOD_RULE = ('A concept is marked understood only after the server records a passed practice quiz: every practice question answered correctly '
                   '(latest answer for each). Opening or reading a lesson, seeing an answer, or a quiz result posted by the browser never counts.')
log = logging.getLogger('mycyberai')
MEANING = ('Study signals from events you recorded: lesson viewed, quiz answers and x.x (reteach) requests. '
           'They are not a grade, not a mastery certification and not permission to execute anything.')


class ConceptEvent(BaseModel):
    topic: str
    event: Literal['lesson_viewed', 'quiz_correct', 'quiz_incorrect', 'reteach_requested']


class EventsFull(Exception):
    pass


def curriculum():
    """(id, title) pairs in curriculum order, from the existing Studio roadmap data."""
    from kali_desktop.curriculum import roadmap
    return [(r['id'], r['title']) for r in roadmap()]


def tool_concepts():
    """(concept id, title) for the seven simulated tool lessons, in teaching order."""
    from .kali_curriculum import TRACK
    return [(TOOL_PREFIX + t['id'], t['title']) for t in TRACK]


def tool_for_text(text):
    """Concept id of the first tool lesson named in `text` (tshark belongs to the Wireshark lesson), or None."""
    from .question_intent import tools_in
    known = dict(tool_concepts())
    for name in tools_in(text or ''):
        topic = TOOL_PREFIX + {'tshark': 'wireshark'}.get(name, name)
        if topic in known:
            return topic
    return None


def ensure(store):
    with store.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS concept_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            topic TEXT NOT NULL,
            event TEXT NOT NULL CHECK(event IN ('lesson_viewed','quiz_correct','quiz_incorrect','reteach_requested')),
            created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')))''')
        db.execute('''CREATE TRIGGER IF NOT EXISTS concept_events_no_update BEFORE UPDATE ON concept_events
            BEGIN SELECT RAISE(ABORT, 'concept_events is append-only'); END''')
        db.execute('''CREATE TRIGGER IF NOT EXISTS concept_events_no_delete BEFORE DELETE ON concept_events
            BEGIN SELECT RAISE(ABORT, 'concept_events is append-only'); END''')


def record(store, topic, event):
    if event not in EVENTS:
        raise ValueError('Unknown event')
    if topic not in dict(curriculum()) and topic not in dict(tool_concepts()):
        raise ValueError('Unknown topic')
    ensure(store)
    with store.connect() as db:
        if db.execute('SELECT COUNT(*) FROM concept_events').fetchone()[0] >= MAX_EVENTS:
            raise EventsFull()
        if event in CLIENT_EVENTS and db.execute("SELECT COUNT(*) FROM concept_events WHERE event IN ('lesson_viewed','reteach_requested')").fetchone()[0] >= MAX_VIEW_EVENTS:
            raise EventsFull()
        cur = db.execute('INSERT INTO concept_events(topic,event) VALUES (?,?)', (topic, event))
        row = db.execute('SELECT id, topic, event, created_at FROM concept_events WHERE id=?', (cur.lastrowid,)).fetchone()
    return dict(row)


def state_of(events):
    """not_started (no events), in_progress (only views), confused (latest signal is a wrong answer or x.x), understood (latest is a correct answer)."""
    if not events:
        return 'not_started'
    signals = [e for e in events if e != 'lesson_viewed']
    if not signals:
        return 'in_progress'
    return 'understood' if signals[-1] == 'quiz_correct' else 'confused'


def _closed(payload):
    payload.update(graded=False, mastery_claimed=False, execution_enabled=False, meaning=MEANING, understood_rule=UNDERSTOOD_RULE)
    return payload


def _row(topic, title, order, events):
    return {'topic': topic, 'title': title, 'order': order, 'state': state_of(events),
            'views': events.count('lesson_viewed'), 'correct': events.count('quiz_correct'),
            'incorrect': events.count('quiz_incorrect'), 'reteach_requests': events.count('reteach_requested')}


def _practice(store, tool_id):
    """(correct, required) practice questions for a tool lesson from the server's saved answers: the latest answer for each question of
    the beginner level and of every other level the learner has attempted. Evidence only; this never records anything."""
    from .lesson_quiz import QUESTIONS
    with store.connect() as db:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='learning_workflow_quiz_attempts'").fetchone()
        rows = db.execute('SELECT question_id, outcome FROM learning_workflow_quiz_attempts WHERE tool_id=? ORDER BY id', (tool_id,)).fetchall() if exists else []
    latest = {r['question_id']: r['outcome'] for r in rows}
    questions = QUESTIONS.get(tool_id, ())
    levels = {q['level'] for q in questions if q['id'] in latest} | {'beginner'}
    required = [q['id'] for q in questions if q['level'] in levels]
    return sum(1 for i in required if latest.get(i) == 'correct'), len(required)


def progress(store):
    ensure(store)
    with store.connect() as db:
        rows = db.execute('SELECT topic, event FROM concept_events ORDER BY id').fetchall()
    by_topic = {}
    for row in rows:
        by_topic.setdefault(row['topic'], []).append(row['event'])
    topics = [_row(topic, title, order, by_topic.get(topic, [])) for order, (topic, title) in enumerate(curriculum(), 1)]
    tools = []
    for order, (topic, title) in enumerate(tool_concepts(), 1):
        row = _row(topic, title, order, by_topic.get(topic, []))
        correct, required = _practice(store, topic[len(TOOL_PREFIX):])
        row.update(kind='tool_lesson', questions_correct=correct, questions_required=required)
        tools.append(row)
    summary = {s: sum(1 for t in topics if t['state'] == s) for s in STATES}
    tools_summary = {s: sum(1 for t in tools if t['state'] == s) for s in STATES}
    return _closed({'topics': topics, 'summary': summary, 'tools': tools, 'tools_summary': tools_summary})


def tool_state(store, tool_id):
    """The study-signal row of one tool lesson, or None for an unknown tool."""
    return next((t for t in progress(store)['tools'] if t['topic'] == TOOL_PREFIX + tool_id), None)


def _last_signal(store, topic):
    ensure(store)
    with store.connect() as db:
        row = db.execute("SELECT event FROM concept_events WHERE topic=? AND event<>'lesson_viewed' ORDER BY id DESC LIMIT 1", (topic,)).fetchone()
    return row['event'] if row else None


def record_tool_quiz(store, tool_id, outcome):
    """Server-side evidence from one checked practice answer. A wrong answer records quiz_incorrect. A right answer records quiz_correct
    only when it completes the pass (every required question now answered correctly) and the last signal was not already a pass."""
    topic = TOOL_PREFIX + tool_id
    if outcome == 'incorrect':
        return record(store, topic, 'quiz_incorrect')
    if outcome == 'correct':
        correct, required = _practice(store, tool_id)
        if required and correct == required and _last_signal(store, topic) != 'quiz_correct':
            return record(store, topic, 'quiz_correct')
    return None


def best_effort(function, *args):
    """Progress signals must never break the lesson or the chat that produced them."""
    try:
        return function(*args)
    except Exception as exc:  # EventsFull, a locked database ... the learner's answer or reply still stands
        log.warning('concept_signal_skipped type=' + type(exc).__name__)
        return None


def recommend_next(store, scope='topics'):
    """Review a confused topic first, then finish one in progress, then start the next unstarted topic in curriculum order."""
    topics = progress(store)['tools' if scope == 'tools' else 'topics']
    for state, reason, action in (('confused', 'REVIEW_CONFUSED', 'review'), ('in_progress', 'CONTINUE_IN_PROGRESS', 'continue'),
                                  ('not_started', 'START_NEXT', 'start')):
        for t in topics:
            if t['state'] == state:
                return _closed({'topic': t['topic'], 'title': t['title'], 'state': state, 'reason': reason, 'action': action})
    return _closed({'topic': None, 'title': None, 'state': 'understood', 'reason': 'ALL_UNDERSTOOD', 'action': 'none'})


def router(store):
    routes = APIRouter()

    @routes.get('/api/concepts/progress')
    def concept_progress():
        return progress(store)

    @routes.get('/api/concepts/next')
    def concept_next(scope: Literal['topics', 'tools'] = 'topics'):
        return recommend_next(store, scope)

    @routes.post('/api/concepts/events', status_code=201)
    def concept_event(req: ConceptEvent):
        if req.event not in CLIENT_EVENTS:
            raise HTTPException(403, 'Quiz results are recorded by the server from checked practice answers; the browser cannot post them.')
        try:
            return _closed(record(store, req.topic, req.event))
        except EventsFull:
            raise HTTPException(409, 'Concept event history is full. Nothing was deleted.')
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    return routes