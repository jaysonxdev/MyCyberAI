"""Learning and Research Dashboard routes (Phase 3, stage 4), mounted in the existing app under /api/phase3.

The app's local_boundary middleware (loopback host, Origin / Referer / Fetch-Metadata checks) wraps every route here exactly as it wraps the others;
there is no separate bearer token in this app. Reads never create or change anything. The only writes are the two research actions (ingest an
approved sample by id, check claims), which touch only the Phase 3 research database. Nothing here starts a process, a model or a connection.
"""
import re
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from . import adaptive, experiments
from .common import HEURISTIC, LABEL_MEANING, OBSERVED, SAFE_ID, SIMULATED, closed
from .research_db import ResearchFull, SchemaTooNew
from .research_ingest import IngestRefused
from .research_service import ResearchService

_UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
NOTICES = (
    'SIMULATED results come from seeded synthetic data and toy rules. OBSERVED items were recorded locally and are not verified. HEURISTIC items come from keyword or overlap rules and can be wrong.',
    'Nothing on this dashboard runs a tool, scans a target, calls a model or proves mastery.',
)


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    doc_id: StrictStr = Field(min_length=1, max_length=64)


class ClaimsRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    claims: list[StrictStr] = Field(min_length=1, max_length=20)


class PlanRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    template: StrictStr = Field(min_length=1, max_length=48)
    seed: StrictInt = 0
    records: StrictInt = experiments.DEFAULT_RECORDS
    values: list[StrictInt] | None = Field(default=None, max_length=experiments.MAX_VALUES)
    target: StrictStr = experiments.DEFAULT_TARGET
    notes: StrictStr | None = Field(default=None, max_length=experiments.MAX_NOTES)


RESEARCH_DB_NAME = 'phase3_research.sqlite3'


def research_db_path(app_database):
    """The Phase 3 research database lives beside the application database (its own file, so Phase 3 never touches the chat or lesson tables)."""
    return Path(app_database).with_name(RESEARCH_DB_NAME)


def router(store, samples_dir, app_database):
    research = ResearchService(samples_dir, research_db_path(app_database))
    routes = APIRouter(prefix='/api/phase3')

    def bad(exc, status=422):
        raise HTTPException(status, str(exc)) from exc

    @routes.get('/dashboard')
    def dashboard():
        try:
            overview = research.overview()
        except IngestRefused as exc:
            overview = closed({'approved': [], 'documents': [], 'topics': [], 'recent_history': [], 'recent_summaries': [], 'error': exc.message}, OBSERVED)
        return closed({
            'legend': LABEL_MEANING, 'notices': list(NOTICES), 'research': overview, 'learning': adaptive.learner_overview(store),
            'experiments': experiments.list_templates(), 'levels': list(adaptive.LEVELS),
        })

    # ---- research ----
    @routes.get('/research/documents/{doc_id}')
    def document(doc_id: str):
        view = research.document_view(doc_id) if SAFE_ID.match(doc_id) else None
        if view is None:
            raise HTTPException(404, 'Document not found')
        return view

    @routes.get('/research/summaries/{summary_id}')
    def summary(summary_id: int):
        body = research.db.summary(summary_id) if 0 < summary_id < 2 ** 31 else None
        if body is None:
            raise HTTPException(404, 'Summary not found')
        return body

    @routes.post('/research/ingest', status_code=201)
    def ingest(req: IngestRequest):
        try:
            return research.ingest(req.doc_id)
        except IngestRefused as exc:
            raise HTTPException(422, {'code': exc.code, 'message': exc.message}) from exc
        except (ResearchFull, SchemaTooNew) as exc:
            bad(exc, 409)

    @routes.post('/research/check-claims', status_code=201)
    def check_claims(req: ClaimsRequest):
        try:
            return research.check_claims(req.claims)
        except ValueError as exc:
            bad(exc)
        except (ResearchFull, SchemaTooNew) as exc:
            bad(exc, 409)

    # ---- learning ----
    @routes.get('/learning/path')
    def path(level: str = 'beginner', tool_id: str | None = Query(default=None, max_length=32)):
        try:
            return adaptive.learning_path(level, tool_id)
        except ValueError as exc:
            bad(exc)

    @routes.get('/learning/exercises')
    def exercises(level: str = 'beginner', tool_id: str | None = Query(default=None, max_length=32), limit: int = 6):
        try:
            return adaptive.generate_exercises(store, tool_id, level, limit)
        except ValueError as exc:
            bad(exc)

    @routes.get('/learning/weak')
    def weak():
        return adaptive.weak_concepts(store)

    @routes.get('/learning/recommended')
    def recommended(limit: int = 3):
        return adaptive.recommended_next(store, limit)

    @routes.get('/learning/reteach')
    def reteach(conversation_id: str = Query(min_length=36, max_length=36)):
        plan = adaptive.reteach_for_conversation(store, conversation_id) if _UUID.match(conversation_id) else None
        if plan is None:
            raise HTTPException(404, 'Conversation not found')
        return plan

    # ---- experiments ----
    @routes.get('/experiments/templates')
    def templates():
        return experiments.list_templates()

    @routes.post('/experiments/plan')
    def plan(req: PlanRequest):
        try:
            return experiments.build_report(req.template, req.seed, req.records, req.values, req.target, req.notes)
        except ValueError as exc:
            bad(exc)

    return routes