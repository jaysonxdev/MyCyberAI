"""Central Unified Agent Orchestrator and Controller.

Coordinates Agent Modes (Assistant, Pentester, Researcher), enforces per-mode
permissions, manages persistent job queues, checks resource budgets for RTX 3060 (12GB),
maintains tamper-evident SHA-256 audit hash chains, enforces fail-closed authorization,
and provides an emergency kill switch.
"""
from __future__ import annotations

import datetime
import json
import logging
import os
import sqlite3
import threading
import uuid
from contextlib import closing, contextmanager
from pathlib import Path
from .audit_integrity import AuthenticatedAudit, AuditIntegrityError, AuditEventDenied
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    AgentMode,
    AssessmentScope,
    AuditReceipt,
    JobRecord,
    JobStatus,
    PermissionLevel,
    ResourceBudget,
    ResourceUsage,
)

logger = logging.getLogger("mycyberai.unified_agents")

DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data",
    "unified_agents.db"
)

# Permitted tools by mode (Fail-closed allowlist)
PERMITTED_TOOLS_BY_MODE: Dict[AgentMode, List[str]] = {
    AgentMode.ASSISTANT: [
        # Educational / Read-only explanations only
        "strings", "file", "readelf", "man_pages", "cve_lookup"
    ],
    AgentMode.PENTESTER: [
        # Bounded read-only assessment & triage tools
        "nmap", "wireshark", "capa", "floss", "yara_x", "sigma", "readelf", "strings", "file", "binwalk"
    ],
    AgentMode.RESEARCHER: [
        # Isolated lab research & reverse engineering tools (simulation only)
        "ghidra", "cutter", "angr", "lief", "qiling", "capa", "volatility3", "binwalk", "yara_x"
    ],
}

# Model routing policy per mode
MODEL_ROUTING_BY_MODE: Dict[AgentMode, Dict[str, str]] = {
    AgentMode.ASSISTANT: {
        "primary": "qwen2.5:7b",
        "fallback": "qwen2.5:7b",
        "role": "Conversational Cybersecurity Tutor",
    },
    AgentMode.PENTESTER: {
        "primary": "Qwen/Qwen2.5-Coder-7B-Instruct",
        "fallback": "qwen2.5:7b",
        "role": "Security Assessment & Finding Validator",
    },
    AgentMode.RESEARCHER: {
        "primary": "qwen2.5:7b",
        "fallback": "qwen2.5:7b",
        "role": "Autonomous Lab Experimenter",
    },
}


class UnifiedAgentController:
    """Master controller for MyCyberAI Three-Agent Architecture."""

    def __init__(
        self,
        db_path: str = DEFAULT_DB_PATH,
        budget: Optional[ResourceBudget] = None,
    ):
        self.db_path = db_path
        self._control_lock = threading.RLock()
        self.__audit_writer = object()
        self.budget = budget or ResourceBudget()
        self._current_mode: AgentMode = AgentMode.ASSISTANT
        self._emergency_latched = False
        self._latched_reason = None
        self._latest_audit_hash: str = "GENESIS_ROOT_00000000000000000000000000000000"

        self.startup_status = {'status':'READY','reason':None}
        self.provisioning_status = {'status':'NOT_REQUIRED','reason':None}
        self._audit = AuthenticatedAudit(self.db_path)
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.db_path)),exist_ok=True)
            fresh=not Path(self.db_path).exists()
            if not fresh:
                with closing(sqlite3.connect(Path(self.db_path).absolute().as_uri()+'?mode=ro',uri=True,timeout=0.1,check_same_thread=False)) as check:
                    if check.execute('PRAGMA quick_check').fetchone()[0]!='ok':raise sqlite3.DatabaseError('Invalid agent database')
            if fresh and not self._audit.root.exists():
                fd=os.open(self.db_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
                self._init_database()
                try:
                    self._audit.provision();self.provisioning_status={'status':'PROVISIONED','reason':None}
                except Exception as error:
                    reason='AUDIT_AUTHORITY_PROTECTION_UNAVAILABLE' if isinstance(error,PermissionError) else 'AUDIT_AUTHORITY_PROVISIONING_UNAVAILABLE'
                    self.provisioning_status={'status':'UNAVAILABLE','reason':reason}
                    logger.error('Audit authority provisioning denied: %s',reason)
            elif self._audit.verify()[0]:self._init_database()
            self._recover_audit_chain_state()
        except (sqlite3.Error,OSError,ValueError):
            self.startup_status={'status':'UNAVAILABLE','reason':'DATABASE_STARTUP_UNAVAILABLE'}
            self._emergency_latched=True;self._latched_reason='Database startup unavailable; fail closed'
            logger.error('Agent database startup unavailable; controller remains fail closed')

    @contextmanager
    def _connection(self):
        # Each operation owns its connection; no shared handle or GC-based teardown.
        with closing(sqlite3.connect(Path(self.db_path).absolute().as_uri()+'?mode=rw', uri=True, timeout=10, check_same_thread=False)) as conn, conn:
            yield conn

    def _safety(self):
        if self.startup_status['status']!='READY':return (1,'Database startup unavailable; fail closed',-1)
        valid, _, reason = self.verify_audit_chain()
        if not valid:
            return (1, 'Audit integrity unavailable; fail closed: '+str(reason), -1)
        anchored_stop = bool(self._audit.last_state and self._audit.last_state['stop_engaged'])
        try:
            with self._connection() as conn:
                row = conn.execute('SELECT engaged, reason, generation FROM controller_safety WHERE id=1').fetchone()
            if not row or type(row[0]) is not int or row[0] not in (0,1) or type(row[2]) is not int or row[2]<0:
                raise ValueError('Invalid safety state')
            if anchored_stop:
                return (1, 'Authenticated emergency stop requires separately authorized local recovery', row[2])
            return row
        except (sqlite3.Error, OSError, ValueError):
            return (1, 'Safety state unavailable or invalid; fail closed', -1)

    @property
    def _emergency_kill_engaged(self):
        return self._emergency_latched or self._audit.stop_latched() or bool(self._safety()[0])

    @property
    def _emergency_reason(self):
        return self._latched_reason if self._emergency_latched else self._safety()[1]

    def _init_database(self) -> None:
        """Initialize SQLite persistence for jobs, scopes, and audit receipts."""
        with self._connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    agent_mode TEXT NOT NULL,
                    title TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    scope_json TEXT,
                    findings_json TEXT,
                    hypotheses_json TEXT,
                    experiments_json TEXT,
                    journal_json TEXT,
                    final_report TEXT,
                    progress_percent INTEGER DEFAULT 0,
                    error_message TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    agent_mode TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT,
                    operator TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL
                )
            """)
            conn.execute("""CREATE TABLE IF NOT EXISTS controller_safety (
                id INTEGER PRIMARY KEY CHECK(id=1),
                engaged INTEGER NOT NULL CHECK(engaged IN (0,1)),
                reason TEXT,
                generation INTEGER NOT NULL CHECK(generation>=0)
            )""")
            # A legacy public-string reset cannot clear evidence of an earlier stop.
            legacy_stop = conn.execute("SELECT 1 FROM audit_receipts WHERE action='EMERGENCY_KILL_SWITCH_ACTIVATED' LIMIT 1").fetchone()
            conn.execute('INSERT OR IGNORE INTO controller_safety VALUES (1, ?, ?, ?)',
                         (int(bool(legacy_stop)), 'Legacy emergency stop requires authenticated local recovery' if legacy_stop else None, int(bool(legacy_stop))))
            conn.commit()

    def _recover_audit_chain_state(self) -> None:
        """Recover a head only from an authenticated complete local ledger."""
        if self.verify_audit_chain()[0]:
            self._latest_audit_hash = self._audit.last_state['head']


    # --------------------------------------------------------------------------
    # Audit Logging with Cryptographic Hash Chaining
    # --------------------------------------------------------------------------
    def _internal_audit_event(self, action, status, target=None, operator='system', details=None):
        return self.log_audit_event(action,status,target,operator,details,_writer=self.__audit_writer)

    def log_audit_event(self, action: str, status: str, target=None, operator='system', details=None, *, _writer=None):
        """Public observations are unverified labels; trusted security events are internal only."""
        if _writer is not None and _writer is not self.__audit_writer:
            raise AuditEventDenied('Audit writer authority is invalid')
        if (not isinstance(action,str) or not 1<=len(action)<=128
                or not isinstance(status,str) or not 1<=len(status)<=128
                or not isinstance(operator,str) or len(operator)>128
                or target is not None and (not isinstance(target,str) or len(target)>2048)
                or details is not None and not isinstance(details,dict)):
            raise ValueError('Invalid audit observation')
        details = {} if details is None else details
        # Freeze serialization before any transaction or quarantine-sensitive operation.
        encoded = json.dumps(details,allow_nan=False)
        if len(encoded.encode('utf-8'))>65536:
            raise ValueError('Audit observation exceeds local limit')
        details = json.loads(encoded)
        if _writer is None:
            reserved = ('MODE_','JOB_','AUTHORIZATION_','KILL_','EMERGENCY_','RESEARCH_','ASSESSMENT_','TOOL_','ENGINE_','SCOPE_','AUDIT_')
            protected = {'actor','actor_authenticated','operator','execution_authorized','authorization','principal','role','verified_operator','trusted_operator','issuer','human_identity_authenticated','experimental_verification','verified','verification','epistemic_status','permission_level','authenticated','authorization_approved'}
            def contains_claim(value):
                if isinstance(value,dict):return any(str(k).lower() in protected or contains_claim(v) for k,v in value.items())
                if isinstance(value,list):return any(contains_claim(v) for v in value)
                return False
            if status not in {'UNVERIFIED_CLAIM','OBSERVED_UNVERIFIED'} or action.upper().startswith(reserved) or contains_claim(details):
                raise AuditEventDenied('Public callers cannot create trusted security audit events')
            details.update(event_origin='PUBLIC_UNVERIFIED_OBSERVATION',actor='UNAUTHENTICATED',trusted_operator='UNAUTHENTICATED',actor_authenticated=False,
                           execution_authorized=False,operator_is_identity=False,claimed_operator=operator)
        with self._audit.transaction() as conn:
            receipt = self._audit_in_transaction(conn,action,status,target,operator,details)
        self._latest_audit_hash = receipt.receipt_hash
        return receipt

    def _audit_in_transaction(self, conn, action, status, target=None, operator='system', details=None):
        head = conn.execute('SELECT receipt_hash FROM audit_receipts ORDER BY rowid DESC LIMIT 1').fetchone()
        receipt = AuditReceipt(receipt_id=f"rcpt-{uuid.uuid4().hex[:12]}",
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(), agent_mode=self._current_mode,
            action=action, target=target, operator=operator, status=status, details=details or {},
            previous_hash=head[0] if head else 'GENESIS_ROOT_00000000000000000000000000000000')
        receipt.receipt_hash=receipt.compute_hash()
        cursor = conn.execute("""INSERT INTO audit_receipts
            (receipt_id,timestamp,agent_mode,action,target,operator,status,details_json,previous_hash,receipt_hash)
            VALUES (?,?,?,?,?,?,?,?,?,?)""", (receipt.receipt_id,receipt.timestamp,receipt.agent_mode.value,
            receipt.action,receipt.target,receipt.operator,receipt.status,json.dumps(receipt.details),receipt.previous_hash,receipt.receipt_hash))
        self._audit.record(conn, cursor.lastrowid, receipt)
        return receipt

    def verify_audit_chain(self) -> Tuple[bool, int, Optional[str]]:
        """Authenticate completeness against the private external checkpoint."""
        return self._audit.verify()

    def audit_integrity_status(self) -> Dict[str, Any]:
        valid, count, reason = self.verify_audit_chain()
        return {'state': 'AUTHENTICATED_LOCAL_LEDGER' if valid else
                ('LEGACY_UNVERIFIED' if reason == 'LEGACY_UNVERIFIED_NO_ANCHOR' else 'INTEGRITY_UNAVAILABLE_OR_INVALID'),
                'authenticated': valid, 'record_count': count, 'reason': reason,
                'mechanism': 'HMAC-SHA256-v1+private-external-checkpoint',
                'human_identity_authenticated': False, 'experimental_verification': False}


    # --------------------------------------------------------------------------
    # Mode Transitions & Permissions
    # --------------------------------------------------------------------------
    @property
    def current_mode(self) -> AgentMode:
        return self._current_mode

    @property
    def permission_level(self) -> PermissionLevel:
        # A selected persona is not an execution authorization.
        return PermissionLevel.EDUCATIONAL_READONLY

    def require_authorization(self, action: str, *, telegram_guard=None,
                              telegram_message=None, new_mode=None):
        """No privileged authority is configured. Only issued persona selection is allowed."""
        actions = {'mode.select', 'job.create', 'job.start', 'job.pause', 'job.resume',
                   'job.cancel', 'job.update', 'tool.invoke', 'research.start',
                   'assessment.start', 'emergency_stop.engage', 'emergency_stop.release',
                   'status.read', 'job.read', 'audit.read', 'report.read', 'assistant.query'}
        action = action if action in actions else 'unknown'
        if action == 'mode.select' and telegram_guard is not None:
            try:
                from ..telegram.auth import TelegramAuthGuard, ValidatedMessage
                from ..telegram.bot import TelegramBot
                owner = getattr(telegram_guard.callback_context, '__self__', None)
                if (type(telegram_guard) is TelegramAuthGuard and type(owner) is TelegramBot
                        and owner.controller is self and owner.auth_guard is telegram_guard
                        and type(telegram_message) is ValidatedMessage
                        and isinstance(new_mode, AgentMode)
                        and telegram_message.is_callback
                        and telegram_message.data == 'mode:' + new_mode.value.lower()
                        and telegram_guard.consume_dispatch(telegram_message)):
                    return {'actor': 'TELEGRAM_TRANSPORT_ALLOWLIST',
                            'user_id': telegram_guard.authorized_user_id,
                            'chat_id': telegram_guard.authorized_chat_id}
            except Exception:
                # An unavailable verifier never falls back to caller-supplied identity.
                pass
        try:
            self._internal_audit_event('AUTHORIZATION_REJECTED', 'DENIED', operator='UNAUTHENTICATED',
                details={'action': action, 'reason': 'NO_VERIFIED_ACTION_AUTHORITY',
                         'actor_authenticated': False, 'execution_authority_configured': False})
        except Exception:
            logger.error('Privileged action denied; audit storage unavailable')
        logger.warning('Privileged agent action rejected: %s', action)
        raise PermissionError('Agent operation disabled: no verified action authority is configured.')

    def switch_mode(self, new_mode: AgentMode, operator: str = "operator", *,
                    telegram_guard=None, telegram_message=None) -> Dict[str, Any]:
        """Select an educational persona through an existing one-use Telegram dispatch."""
        with self._control_lock:
            principal = self.require_authorization('mode.select', telegram_guard=telegram_guard,
                telegram_message=telegram_message, new_mode=new_mode)
            self._check_kill_switch()
            old_mode = self._current_mode
            routing = MODEL_ROUTING_BY_MODE[new_mode]
            receipt = self._internal_audit_event('MODE_SWITCH', 'EDUCATIONAL_ONLY', operator=principal['actor'],
                details={'previous_mode': old_mode.value, 'new_mode': new_mode.value,
                         'permission_level': PermissionLevel.EDUCATIONAL_READONLY.value,
                         'execution_authorized': False, 'human_identity_authenticated': False,
                         'identity_source': 'provisioned_trusted_telegram_transport',
                         'user_id': principal['user_id'], 'chat_id': principal['chat_id']})
            self._current_mode = new_mode
            return {'status': 'MODE_SWITCHED', 'previous_mode': old_mode.value,
                    'active_mode': new_mode.value, 'permission_level': self.permission_level.value,
                    'execution_authorized': False, 'model_routing': routing,
                    'audit_receipt_id': receipt.receipt_id}

    # --------------------------------------------------------------------------
    # Fail-Closed Authorization Controller for Tool Invocations
    # --------------------------------------------------------------------------
    def authorize_tool_call(self, tool_id, target=None, scope=None, operator='agent'):
        """No trusted scope issuer is enrolled; a model/persona never authorizes execution."""
        self.require_authorization('tool.invoke')

    def revoke_scope(self, scope_id):
        """Local restrictive denial only; this cannot issue a scope or grant execution."""
        if not isinstance(scope_id,str) or not 1<=len(scope_id)<=128 or not scope_id.isprintable():
            raise ValueError('Invalid scope identifier')
        return self._internal_audit_event('SCOPE_REVOKED','LOCAL_DENY_ONLY',operator='UNAUTHENTICATED',
            details={'scope_id':scope_id,'actor_authenticated':False,'execution_authorized':False})

    def scope_revoked(self, scope_id):
        if not self.verify_audit_chain()[0]:return True
        with self._connection() as conn:
            with closing(conn.execute("SELECT details_json FROM audit_receipts WHERE action='SCOPE_REVOKED'")) as rows:
                return any(json.loads(row[0]).get('scope_id')==scope_id for row in rows)

    def authorize_engine_call(self, mode, action, *, scope=None, target=None, authorization=None):
        """Return a denial until a separately verified scope issuer is enrolled."""
        mode = mode.value if isinstance(mode,AgentMode) else 'UNKNOWN'
        permitted_actions={'validate_scope','create_assessment_plan','execute_assessment_phase','generate_assessment_report',
            'run_research_cycle','formulate_initial_hypothesis','plan_experiment','run_simulated_experiment','revise_hypothesis','run_full_research_cycle'}
        action=action if action in permitted_actions else 'UNKNOWN'
        if self._emergency_kill_engaged:reason='EMERGENCY_STOP_OR_INTEGRITY_UNAVAILABLE'
        elif not isinstance(scope,AssessmentScope):reason='MISSING_VERIFIED_SCOPE'
        elif scope.revoked or self.scope_revoked(scope.scope_id):reason='REVOKED_SCOPE'
        else:
            try:
                expires=datetime.datetime.fromisoformat(scope.valid_until.replace('Z','+00:00'))
                if expires.tzinfo is None or expires<=datetime.datetime.now(datetime.timezone.utc):reason='EXPIRED_OR_INVALID_SCOPE'
                elif target is not None and not scope.is_target_allowed(target):reason='TARGET_OUT_OF_EXPLICIT_SCOPE'
                else:reason='NO_TRUSTED_SCOPE_ISSUER'
            except (ValueError,TypeError):reason='EXPIRED_OR_INVALID_SCOPE'
        try:
            self._internal_audit_event('ENGINE_ACTION_REJECTED','DENIED',operator='UNAUTHENTICATED',
                details={'engine_mode':mode,'action':action,'reason':reason,'actor_authenticated':False,'execution_authorized':False})
        except Exception:logger.error('Engine action denied; audit unavailable')
        return {'status':'DENIED','reason':reason,'execution_authorized':False,'simulation_executed':False}

    # --------------------------------------------------------------------------
    # Emergency Kill Switch
    # --------------------------------------------------------------------------
    def trigger_emergency_kill_switch(self, reason: str, operator: str = "operator") -> Dict[str, Any]:
        """One-way stop stays latched even when authenticated auditing is unavailable."""
        already=self._emergency_latched
        self._emergency_latched = True
        self._latched_reason = 'Emergency stop engaged; separately trusted local recovery required'
        try:already = not self._audit.engage_stop_latch() or already
        except Exception:logger.error('Emergency stop latch unavailable; restrictive state remains engaged')
        if already:
            return {'status':'EMERGENCY_KILL_ENGAGED','reason':self._latched_reason,'operator':'UNAUTHENTICATED_LABEL',
                    'audit_receipt_id':None,'audit_recorded':False,'already_engaged':True}
        receipt = None
        def stop(conn):
            conn.execute("UPDATE controller_safety SET engaged=1, reason=?, generation=generation+1 WHERE id=1", (self._latched_reason,))
            if conn.execute('SELECT changes()').fetchone()[0] != 1:
                raise PermissionError('Safety state unavailable; stop remains locally latched')
            conn.execute("UPDATE jobs SET status='CANCELLED', error_message='Emergency stop engaged' WHERE status IN ('QUEUED','RUNNING','PAUSED')")
        try:
            with self._audit.transaction() as conn:
                stop(conn)
                receipt = self._audit_in_transaction(conn,'EMERGENCY_KILL_SWITCH_ACTIVATED','LOCKED_DOWN',operator='UNAUTHENTICATED_LABEL',
                    details={'actor_authenticated':False,'outcome':'STOP_ENGAGED','caller_labels_are_not_identity':True})
            self._latest_audit_hash = receipt.receipt_hash
        except AuditIntegrityError:
            # Preserve compromised audit rows. Restrictive safety state may still be saved.
            logger.error('Emergency stop engaged without a valid audit receipt; integrity recovery required')
            try:
                with self._connection() as conn:
                    conn.execute('BEGIN IMMEDIATE');stop(conn)
            except (sqlite3.Error, OSError, PermissionError):
                logger.error('Emergency stop remains latched; safety storage unavailable')
        logger.critical('EMERGENCY KILL SWITCH ACTIVATED')
        return {'status':'EMERGENCY_KILL_ENGAGED','reason':self._latched_reason,
                'operator':'UNAUTHENTICATED_LABEL','audit_receipt_id':receipt.receipt_id if receipt else None,
                'audit_recorded':receipt is not None}


    def reset_kill_switch(self, admin_passphrase: Optional[str] = None, operator: str = 'admin') -> bool:
        """Remote release is disabled: no authenticated reset authority is configured."""
        # Explicit denial of retired public credentials; never an authorization mechanism.
        if admin_passphrase in ('MYCYBERAI_AUTHORIZED_ADMIN_RELEASE', 'MYCYBERAI_UNIFIED_RESET'):
            denial='RETIRED_PUBLIC_CREDENTIAL'
        else:
            denial='REMOTE_RESET_DISABLED_NO_AUTHORITY'
        try:
            self._internal_audit_event('KILL_SWITCH_RESET_REJECTED',denial,operator='UNAUTHENTICATED',
                details={'action':'emergency_stop.release','outcome':'DENIED','actor_authenticated':False,
                         'authority_configured':False})
        except (sqlite3.Error, OSError):
            logger.error('Emergency-stop release denied; audit storage unavailable')
        return False

    def _check_kill_switch(self) -> None:
        """Raise error if kill switch is currently active."""
        if self._emergency_kill_engaged:
            raise PermissionError(f"Emergency Kill Switch is ACTIVE: {self._emergency_reason}")

    # --------------------------------------------------------------------------
    # Resource Budget Admission
    # --------------------------------------------------------------------------
    def get_resource_usage(self) -> ResourceUsage:
        """Inspect current resource consumption."""
        with self._connection() as conn:
            conn.row_factory = sqlite3.Row
            active_count = conn.execute(
                "SELECT COUNT(*) as cnt FROM jobs WHERE status = 'RUNNING'"
            ).fetchone()["cnt"]

        # Nominal modeled consumption for RTX 3060 (12GB) / 16GB RAM
        vram = 5.2 if active_count > 0 else 0.0
        ram = 4.5 if active_count > 0 else 1.2

        return ResourceUsage(
            current_vram_gb=vram,
            current_ram_gb=ram,
            active_jobs_count=active_count,
            gpu_allocated=active_count > 0,
            cpu_percent=12.5 if active_count > 0 else 1.0,
            status_summary="OK" if not self._emergency_kill_engaged else "EMERGENCY_STOP",
        )

    def check_resource_admission(self) -> Tuple[bool, str]:
        """Check whether current system resources allow admitting a new active job."""
        self._check_kill_switch()
        usage = self.get_resource_usage()

        if usage.active_jobs_count >= self.budget.max_concurrent_jobs:
            return False, f"Maximum concurrent jobs reached ({self.budget.max_concurrent_jobs}). Workload queued."

        if usage.current_vram_gb + 4.5 > self.budget.max_vram_gb:
            return False, f"VRAM budget would exceed {self.budget.max_vram_gb} GB limit."

        return True, "Resource admission approved."

    # --------------------------------------------------------------------------
    # Persistent Job Queue Management
    # --------------------------------------------------------------------------
    def submit_job(
        self,
        agent_mode: AgentMode,
        title: str,
        objective: str,
        scope: Optional[AssessmentScope] = None,
        operator: str = "operator",
    ) -> JobRecord:
        """Privileged job control remains disabled pending verified scoped authority."""
        self.require_authorization('job.create')
        raise PermissionError('No trusted scoped worker authority is configured')

    def get_job(self, job_id: str) -> Optional[JobRecord]:
        """Retrieve job by ID from SQLite."""
        with self._connection() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if not row:
                return None
            return self._row_to_job(row)

    def list_jobs(self, status: Optional[JobStatus] = None, mode: Optional[AgentMode] = None) -> List[JobRecord]:
        """List jobs with optional status/mode filters."""
        query = "SELECT * FROM jobs WHERE 1=1"
        params: List[Any] = []
        if status:
            query += " AND status = ?"
            params.append(status.value)
        if mode:
            query += " AND agent_mode = ?"
            params.append(mode.value)
        query += " ORDER BY created_at DESC"

        with self._connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()

        return [self._row_to_job(r) for r in rows]

    def pause_job(self, job_id: str, operator: str = "operator") -> bool:
        """Privileged job control remains disabled pending verified scoped authority."""
        self.require_authorization('job.pause')
        raise PermissionError('No trusted scoped worker authority is configured')

    def resume_job(self, job_id: str, operator: str = "operator") -> bool:
        """Privileged job control remains disabled pending verified scoped authority."""
        self.require_authorization('job.resume')
        raise PermissionError('No trusted scoped worker authority is configured')

    def cancel_job(self, job_id: str, operator: str = "operator") -> bool:
        """Privileged job control remains disabled pending verified scoped authority."""
        self.require_authorization('job.cancel')
        raise PermissionError('No trusted scoped worker authority is configured')

    def update_job_progress(self, job: JobRecord) -> None:
        """Privileged job control remains disabled pending verified scoped authority."""
        self.require_authorization('job.update')
        raise PermissionError('No trusted scoped worker authority is configured')

    def _row_to_job(self, row: sqlite3.Row) -> JobRecord:
        """Convert a SQLite row into a JobRecord model."""
        scope_data = json.loads(row["scope_json"]) if row["scope_json"] else None
        findings_data = json.loads(row["findings_json"]) if row["findings_json"] else []
        hypotheses_data = json.loads(row["hypotheses_json"]) if row["hypotheses_json"] else []
        experiments_data = json.loads(row["experiments_json"]) if row["experiments_json"] else []
        journal_data = json.loads(row["journal_json"]) if row["journal_json"] else []

        return JobRecord(
            job_id=row["job_id"],
            agent_mode=AgentMode(row["agent_mode"]),
            title=row["title"],
            objective=row["objective"],
            status=JobStatus(row["status"]),
            created_at=row["created_at"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            scope=AssessmentScope(**scope_data) if scope_data else None,
            findings=findings_data,
            hypotheses=hypotheses_data,
            experiments=experiments_data,
            research_journal=journal_data,
            final_report=row["final_report"],
            progress_percent=row["progress_percent"] or 0,
            error_message=row["error_message"],
        )

    def get_system_overview(self) -> Dict[str, Any]:
        """Return unified status overview across modes, queue, hardware, and audit."""
        usage = self.get_resource_usage()
        jobs = self.list_jobs()
        active = [j for j in jobs if j.status == JobStatus.RUNNING]
        paused = [j for j in jobs if j.status == JobStatus.PAUSED]
        is_valid, count, err = self.verify_audit_chain()

        return {
            "current_mode": self.current_mode.value,
            "permission_level": self.permission_level.value,
            "kill_switch_active": self._emergency_kill_engaged,
            "kill_switch_reason": self._emergency_reason,
            "active_jobs_count": len(active),
            "paused_jobs_count": len(paused),
            "total_jobs_count": len(jobs),
            "resource_usage": usage.model_dump(),
            "resource_budget": self.budget.model_dump(),
            "audit_chain_valid": is_valid,
            "audit_integrity": self.audit_integrity_status(),
            "startup_status": dict(self.startup_status),
            "provisioning_status": dict(self.provisioning_status),
            "audit_chain_count": count,
            "recent_audit_receipts": [r.model_dump() for r in self.get_recent_audit_receipts(limit=10)],
        }

    def get_latest_report(self) -> Optional[Dict[str, Any]]:
        """Return the latest completed report across pentester and researcher jobs."""
        with self._connection() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("""
                SELECT job_id, title, agent_mode, final_report, completed_at
                FROM jobs
                WHERE final_report IS NOT NULL AND status = 'COMPLETED'
                ORDER BY rowid DESC
                LIMIT 1
            """).fetchone()
            if row:
                return {
                    "job_id": row["job_id"],
                    "title": row["title"],
                    "agent_mode": row["agent_mode"],
                    "report": row["final_report"],
                    "completed_at": row["completed_at"],
                }
        return None

    def get_recent_audit_receipts(self, limit: int = 10) -> List[AuditReceipt]:
        """Retrieve the most recent audit receipts."""
        with self._connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM audit_receipts ORDER BY rowid DESC LIMIT ?",
                (limit,)
            ).fetchall()
            receipts = []
            for r in rows:
                receipts.append(AuditReceipt(
                    receipt_id=r["receipt_id"],
                    timestamp=r["timestamp"],
                    agent_mode=AgentMode(r["agent_mode"]),
                    action=r["action"],
                    target=r["target"],
                    operator=r["operator"],
                    status=r["status"],
                    receipt_hash=r["receipt_hash"],
                    previous_hash=r["previous_hash"],
                    details=json.loads(r["details_json"]) if r["details_json"] else {},
                ))
            return receipts



_default_controller: Optional[UnifiedAgentController] = None


def get_unified_controller(db_path: str = DEFAULT_DB_PATH) -> UnifiedAgentController:
    """Retrieve or initialize the singleton UnifiedAgentController."""
    global _default_controller
    if _default_controller is None or _default_controller.db_path != db_path:
        _default_controller = UnifiedAgentController(db_path=db_path)
    return _default_controller

