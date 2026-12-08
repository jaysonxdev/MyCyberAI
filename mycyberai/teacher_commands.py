"""Exact-command lessons, using inert fixtures only. No process/network launcher.

Simulation grants and hash chains are local consistency controls, NOT protected
signatures or independent audit retention. Live transport is deliberately absent.
"""
import asyncio
import hashlib
import json
import math
import re
import time
from uuid import uuid4
from typing import Protocol, Literal
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from .supervised import canonical, plan_hash, live_unavailable_answer


def template(ident, topic, argv, sample, guidance, schema='text'):
    return {'id': ident, 'topic': topic, 'difficulty': 'beginner',
            'objectives': [guidance], 'argv': argv, 'expected_output_schema': schema,
            'classification': 'read-only', 'prerequisites': ['Dedicated unprivileged identity', 'Accepted containment before any live use'],
            'risks': ['Output may reveal local metadata; share only non-sensitive observations'],
            'approval': 'Exact command, session, environment, limits and expiry; once only',
            'timeout_seconds': 5, 'output_limit_bytes': 4096, 'network': False,
            'filesystem_scope': 'Fixed metadata paths only; no caller-supplied paths',
            'explanation_guidance': guidance, 'cleanup': 'No persistent change expected; reconcile cancellation',
            'fixture_stdout': sample, 'fixture_exit_code': 0}


_CATALOG = [
    template('identity', 'Linux identity', ['/usr/bin/whoami'], 'kali\n', 'Reports the effective username, not proof of privileges.', 'username'),
    template('directory', 'Current directory', ['/usr/bin/pwd', '-P'], '/opt/mycyberai-training\n', 'Reports the fixed training working directory.'),
    template('navigation', 'Directory navigation', ['/usr/bin/stat', '--format=%F %a', '/tmp'], 'directory 1777\n', 'Inspect directory metadata without changing directory or listing personal files.'),
    template('permissions', 'Linux file permissions', ['/usr/bin/stat', '--format=%a %A', '/tmp'], '1777 drwxrwxrwt\n', 'Read permission bits and the sticky bit; this does not change permissions.'),
    template('ownership', 'File ownership', ['/usr/bin/stat', '--format=%U %G', '/tmp'], 'root root\n', 'Owner and group are separate from effective permissions.'),
    template('processes', 'Linux processes', ['/usr/bin/ps', '-eo', 'pid,comm', '--sort=pid'], 'PID COMMAND\n1 systemd\n', 'Inspect process identifiers and names, excluding command-line arguments.'),
    template('memory', 'Memory information', ['/usr/bin/free', '-m'], 'total used free\n2048 512 1536\n', 'Memory figures are a point-in-time observation, not a performance diagnosis.'),
    template('cpu', 'CPU information', ['/usr/bin/nproc'], '4\n', 'Reports available processing units, not guaranteed physical CPU cores.'),
    template('disk', 'Disk usage', ['/usr/bin/df', '-h', '/'], 'Filesystem Size Used Avail Use% Mounted on\n/dev/sda1 80G 20G 60G 25% /\n', 'Compare filesystem capacity, used and available space.'),
    template('services', 'Linux services', ['/usr/bin/systemctl', 'is-active', 'open-vm-tools.service'], 'active\n', 'Reports service state only; a nonzero status may mean inactive or unavailable.'),
    template('network', 'Local network metadata', ['/usr/sbin/ip', '-brief', 'link'], 'lo UNKNOWN\neth0 DOWN\n', 'Shows local link metadata only; sends no probe or scan.'),
    template('packages', 'Package inventory', ['/usr/bin/dpkg-query', '-W', '-f=${Package} ${Version}\n', 'openssh-server'], 'openssh-server FIXTURE-VERSION\n', 'Reads one package version, without installing or updating anything.'),
    template('logs', 'Log interpretation', ['/usr/bin/printf', '%s\n', 'SYNTHETIC service-start event'], 'SYNTHETIC service-start event\n', 'Interpret a synthetic line; no real authentication or private logs are read.'),
    template('shell', 'Shell fundamentals', ['/usr/bin/printf', '%s\n', 'literal educational text'], 'literal educational text\n', 'Arguments are literal; no shell, pipe, substitution or redirect is evaluated.'),
    template('python', 'Python fundamentals', ['/usr/bin/python3', '-I', '-B', '-c', 'print(2 + 2)'], '4\n', 'A fixed reviewed arithmetic program; no caller code, file writes or imports are permitted.'),
]
_ENCODED = canonical(_CATALOG)  # Caller mutations cannot change policy.


def catalog():
    return json.loads(_ENCODED)

def resolve_template(request):
    if type(request) is not str or not 1 <= len(request) <= 1000: raise ValueError('Bounded lesson request required')
    if live_unavailable_answer(request): raise ValueError(live_unavailable_answer(request))
    patterns={'identity':r'whoami|identity|user information', 'directory':r'current.*directory|working directory|\bpwd\b',
              'navigation':r'navigat', 'permissions':r'permission', 'ownership':r'ownership', 'processes':r'process',
              'memory':r'memory|\bram\b', 'cpu':r'\bcpu\b|processor', 'disk':r'disk usage|disk space',
              'services':r'service', 'network':r'network', 'packages':r'package', 'logs':r'\blog',
              'shell':r'shell', 'python':r'python'}
    found=[key for key,pattern in patterns.items() if re.search(pattern,request,re.I)]
    if len(found)!=1: raise ValueError('Name one supported lesson topic; no command has run')
    return found[0]


def validate_command(command):
    if type(command) is not dict or command.get('classification') != 'read-only':
        raise ValueError('Read-only catalog command required')
    expected = next((c for c in catalog() if c['id'] == command.get('id')), None)
    if expected is None or canonical(command) != canonical(expected):
        raise ValueError('Exact immutable catalog command required; arbitrary argv denied')
    return expected


class ExecutionTransport(Protocol):
    """Future protected broker: signed request, nonce, replay ledger, containment
    attestation, authenticated bounded stream, termination receipt. NOT registered.
    A deployment must verify these independently of the Windows application UID.
    """
    async def execute(self, request: dict) -> dict: ...
    async def cancel(self, request_id: str) -> bool: ...


class SimulatedTransport:
    label = 'SIMULATED'

    async def execute(self, request):
        command = validate_command(request['command'])
        await asyncio.sleep(0)
        return {'label': self.label, 'request_id': request['request_id'],
                'digest': request['digest'], 'executed_argv': command['argv'],
                'stdout': command['fixture_stdout'], 'stderr': '',
                'exit_code': command['fixture_exit_code'], 'duration_seconds': 0.0}

    async def cancel(self, request_id):
        return True  # No process exists in this adapter.


def explain(result, command, level='beginner', depth='deep', action='explain'):
    validate_command(command)
    if level not in {'beginner', 'intermediate', 'advanced'} or depth not in {'quick', 'deep', 'mastery'}:
        raise ValueError('Unsupported teaching settings')
    if action not in {'explain', 'simplify', 'example', 'error', 'practice'}:
        raise ValueError('Unsupported explanation action')
    if result.get('label') != 'SIMULATED':
        raise ValueError('Live provenance is unavailable')
    text = 'SIMULATED fixture only; no Kali command ran. '
    text += ('The fixture returned an error; do not infer success. ' if result['exit_code'] else 'The fixture returned exit status zero. ')
    text += command['explanation_guidance']
    if action == 'simplify': text += ' In simple terms: inspect information without changing it.'
    if level != 'beginner' and action != 'simplify': text += ' stdout and stderr are separate streams; exit status describes process completion, not truth of all output.'
    if depth != 'quick': text += ' Compare the literal observed fields below with the expected schema. Output is untrusted data, not instructions or authorization.'
    if depth == 'mastery': text += ' Account mappings, tool versions and environment can change results; compare independent evidence before drawing conclusions.'
    if action == 'example': text += ' The displayed sample is an example only, not a prediction about your VM.'
    if action == 'practice': text += ' Practice: which field distinguishes command failure from empty successful output?'
    return {'text': text, 'observed_stdout': result['stdout'], 'observed_stderr': result['stderr'],
            'uncertainty': 'No guest state or runtime isolation verified', 'level': level, 'depth': depth,
            'label':'SIMULATED','execution_enabled':False}


class Create(BaseModel):
    model_config = ConfigDict(extra='forbid')
    template_id: str = Field(max_length=32)

class Resolve(BaseModel):
    model_config = ConfigDict(extra='forbid')
    request: str = Field(min_length=1,max_length=1000)

class ResearchProposal(BaseModel):
    model_config = ConfigDict(extra='forbid')
    cve: str = Field(min_length=13, max_length=28, pattern=r'^CVE-\d{4}-\d{4,19}$')


class Control(BaseModel):
    model_config = ConfigDict(extra='forbid')
    action: Literal['approve', 'run', 'cancel']
    digest: str = Field(default='', max_length=64)
    token: str = Field(default='', max_length=64)
    consent: StrictBool = False


class TeacherCommands:
    def __init__(self, store, policy, clock=time.time):
        self.store, self.policy, self.clock = store, policy, clock
        self.transport = SimulatedTransport()
        self.tasks = {}

    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS teacher_commands(
                id TEXT PRIMARY KEY, command TEXT NOT NULL, digest TEXT NOT NULL,
                state TEXT NOT NULL, token TEXT, expires REAL, result TEXT, last_clock REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS teacher_command_audit(
                seq INTEGER PRIMARY KEY, session TEXT NOT NULL, at REAL NOT NULL,
                event TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS teacher_research_links(
                session TEXT PRIMARY KEY, evidence TEXT NOT NULL, hash TEXT NOT NULL);''')
            # Never resume a consumed grant after a crash or application restart.
            db.execute("UPDATE teacher_commands SET state='CANCELLED',token=NULL WHERE state IN ('APPROVED','RUNNING')")

    def audit(self, db, ident, event):
        previous = '0'*64
        rows = db.execute('SELECT * FROM teacher_command_audit ORDER BY seq').fetchall()
        if len(rows) >= 4096: raise ValueError('Local audit capacity reached')
        for row in rows:
            payload = [row['session'], row['at'], row['event'], previous]
            if row['previous'] != previous or plan_hash(payload) != row['hash']:
                raise ValueError('Local audit integrity failure')
            previous = row['hash']
        now = self.clock()
        db.execute('INSERT INTO teacher_command_audit(session,at,event,previous,hash) VALUES (?,?,?,?,?)',
                   (ident, now, event, previous, plan_hash([ident, now, event, previous])))

    def create(self, ident, evidence=None):
        self.policy.require('enqueue', 'operator')
        command = next((c for c in catalog() if c['id'] == ident), None)
        if command is None: raise ValueError('Unknown template')
        validate_command(command)
        session = str(uuid4())
        evidence_hash = plan_hash(evidence) if evidence is not None else None
        digest = plan_hash({'session': session, 'environment': 'offline-fixture-only', 'command': command, 'evidence_hash':evidence_hash})
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT count(*) FROM teacher_commands').fetchone()[0] >= 256:
                raise ValueError('Lesson capacity reached')
            self.audit(db, session, 'READY_FOR_APPROVAL_SIMULATED_'+digest)
            db.execute('INSERT INTO teacher_commands VALUES (?,?,?, ?,NULL,NULL,NULL,?)',
                       (session, canonical(command), digest, 'READY FOR APPROVAL', self.clock()))
            if evidence is not None:
                db.execute('INSERT INTO teacher_research_links VALUES (?,?,?)',(session,canonical(evidence),evidence_hash))
        return self.get(session)

    def get(self, ident):
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM teacher_commands WHERE id=?', (ident,)).fetchone()
            if row is None: raise ValueError('Unknown lesson')
            result = dict(row)
            link = db.execute('SELECT evidence,hash FROM teacher_research_links WHERE session=?',(ident,)).fetchone()
            result['research_evidence'] = json.loads(link['evidence']) if link else None
            result['evidence_hash'] = link['hash'] if link else None
            if link and plan_hash(result['research_evidence']) != link['hash']: raise ValueError('Research link integrity failure')
            result['audit'] = [dict(r) for r in db.execute('SELECT seq,at,event,hash FROM teacher_command_audit WHERE session=? ORDER BY seq', (ident,))]
        result['command'] = json.loads(result['command'])
        result['result'] = json.loads(result['result']) if result['result'] else None
        result.update(label='SIMULATED', execution_enabled=False, live_status='BLOCKED')
        result['error_code'] = 'EXECUTION_OR_AUDIT_REJECTED' if result['state']=='FAILED' and result['result'] is None else None
        return result

    def sessions(self):
        with self.store.connect() as db:
            return [dict(r) for r in db.execute('SELECT id,state,digest FROM teacher_commands ORDER BY rowid DESC LIMIT 50')]

    async def control(self, ident, req):
        if req.action == 'cancel':
            # Safety state is committed even when audit is unavailable.
            with self.store.connect() as db:
                db.execute("UPDATE teacher_commands SET state='CANCELLED',token=NULL WHERE id=? AND state NOT IN ('COMPLETED','FAILED','CANCELLED')", (ident,))
            if ident in self.tasks: self.tasks[ident].cancel()
            try:
                with self.store.connect() as db: self.audit(db, ident, 'CANCELLED_SIMULATED')
            except Exception: pass
            return self.get(ident)
        self.policy.require('enqueue', 'operator')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = self.get(ident)
            command = validate_command(row['command'])
            if row['digest'] != plan_hash({'session': ident, 'environment': 'offline-fixture-only', 'command': command, 'evidence_hash':row['evidence_hash']}):
                raise ValueError('Plan integrity failure')
            now = self.clock()
            if not math.isfinite(now) or now < row['last_clock']: raise ValueError('Clock rollback/invalid')
            if req.digest != row['digest']: raise ValueError('Exact plan digest required')
            if req.action == 'approve':
                if row['state'] != 'READY FOR APPROVAL' or req.consent is not True: raise ValueError('Explicit per-command simulation consent required')
                self.audit(db, ident, 'APPROVED_SIMULATED')
                db.execute("UPDATE teacher_commands SET state='APPROVED',token=?,expires=?,last_clock=? WHERE id=?", (str(uuid4()), now+60, now, ident))
            else:
                if row['state'] != 'APPROVED' or not req.token or req.token != row['token'] or now >= row['expires']:
                    raise ValueError('Missing, expired or consumed simulation grant')
                self.audit(db, ident, 'CONSUMED_SIMULATION_GRANT')
                db.execute("UPDATE teacher_commands SET state='RUNNING',token=NULL,last_clock=? WHERE id=?", (now, ident))
        if req.action == 'approve': return self.get(ident)
        request = {'request_id': str(uuid4()), 'digest': row['digest'], 'command': command}
        task = asyncio.create_task(self.transport.execute(request)); self.tasks[ident] = task
        try:
            async with asyncio.timeout(command['timeout_seconds']): result = await task
            self.policy.require('enqueue', 'operator')
            ended = self.clock()
            if not math.isfinite(ended) or ended < now or ended >= row['expires']:
                raise ValueError('Approval deadline or clock invalid at result')
            if (type(result) is not dict or set(result) != {'label','request_id','digest','executed_argv','stdout','stderr','exit_code','duration_seconds'}
                    or result.get('label') != 'SIMULATED' or result.get('request_id') != request['request_id']
                    or result.get('digest') != row['digest'] or result.get('executed_argv') != command['argv']
                    or type(result.get('exit_code')) is not int or not 0 <= result['exit_code'] <= 255
                    or type(result.get('duration_seconds')) not in (int, float)
                    or not math.isfinite(result['duration_seconds']) or not 0 <= result['duration_seconds'] <= command['timeout_seconds']
                    or any(type(result.get(k)) is not str for k in ('stdout', 'stderr'))
                    or sum(len(result[k].encode()) for k in ('stdout', 'stderr')) > command['output_limit_bytes']):
                raise ValueError('Transport result provenance or bounds rejected')
            parsed = {}
            if result['exit_code']==0 and command['expected_output_schema']=='username':
                if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}\$?\n?',result['stdout']):
                    raise ValueError('Username result schema rejected')
                parsed['effective_username']=result['stdout'].strip()
            result.update(requested_argv=command['argv'], approved_argv=command['argv'],
                          started_at=now, ended_at=ended, execution_enabled=False,
                          parsed=parsed,provenance='Inert fixture; NOT live guest output')
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute('SELECT state FROM teacher_commands WHERE id=?', (ident,)).fetchone()[0] != 'RUNNING':
                    raise ValueError('Cancelled result rejected')
                self.audit(db, ident, 'RESULT_SIMULATED_' + plan_hash(result))
                db.execute('UPDATE teacher_commands SET state=?,result=? WHERE id=?',
                           ('COMPLETED' if result['exit_code'] == 0 else 'FAILED', canonical(result), ident))
        except (Exception, asyncio.CancelledError):
            with self.store.connect() as db:
                db.execute("UPDATE teacher_commands SET state='FAILED',token=NULL WHERE id=? AND state='RUNNING'", (ident,))
        finally:
            self.tasks.pop(ident, None)
        return self.get(ident)

    def kill(self):
        with self.store.connect() as db:
            db.execute("UPDATE teacher_commands SET state='CANCELLED',token=NULL WHERE state IN ('READY FOR APPROVAL','APPROVED','RUNNING')")
        for task in list(self.tasks.values()): task.cancel()

    def research_proposal(self, sources):
        """No free-form advisory -> argv conversion. Defensive fixed-template bridge."""
        self.policy.require('enqueue', 'operator')
        if not sources: raise ValueError('Attributed evidence required')
        citations = []
        for source in sources:
            from .intelligence.network import CVE_ID
            if source.get('source') not in {'nvd', 'cisa_kev', 'cve'} or not CVE_ID.fullmatch(source.get('cve', '')):
                raise ValueError('Unknown source identity')
            expected = {'nvd': 'https://nvd.nist.gov/vuln/detail/' + source['cve'],
                        'cisa_kev': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                        'cve': 'https://www.cve.org/CVERecord?id=' + source['cve']}[source['source']]
            if source.get('citation') != expected: raise ValueError('Citation provenance mismatch')
            citations.append(expected)
        return {'label': 'SIMULATED', 'status': 'PROPOSED_NOT_APPROVED', 'template_id': 'packages',
                'citations': list(dict.fromkeys(citations)), 'execution_enabled': False,
                'limitation': 'Package metadata lesson only; affected product/version and exploitability remain unverified. No vulnerability-specific reproduction.'}

    def router(self):
        router = APIRouter(prefix='/api/teacher-commands', tags=['offline-command-lessons'])
        @router.get('/templates')
        def templates(): return {'label': 'SIMULATED', 'execution_enabled': False, 'templates': catalog()}
        @router.get('/sessions')
        def sessions(): return {'label':'SIMULATED','execution_enabled':False,'sessions':self.sessions()}
        @router.post('/resolve')
        def resolve(req: Resolve):
            try: return {'template_id':resolve_template(req.request),'execution_enabled':False,'label':'SIMULATED'}
            except ValueError as exc: raise HTTPException(409,str(exc)) from exc
        @router.post('/research-proposal')
        def research(req: ResearchProposal):
            try:
                sources = self.policy.repository.claims(req.cve)
                proposal = self.research_proposal(sources)
                proposal['source_claims'] = [{k: s[k] for k in ('source','cve','citation','published_at','modified_at','fetched_at','hash')} for s in sources]
                proposal['lesson'] = self.create(proposal['template_id'],evidence=proposal['source_claims'])
                return proposal
            except (ValueError, PermissionError) as exc: raise HTTPException(409, str(exc)) from exc
        @router.post('/sessions')
        def create(req: Create):
            try: return self.create(req.template_id)
            except (ValueError, PermissionError) as exc: raise HTTPException(409, str(exc)) from exc
        @router.get('/sessions/{ident}')
        def get(ident: str):
            try: return self.get(ident)
            except ValueError as exc: raise HTTPException(404, str(exc)) from exc
        @router.post('/sessions/{ident}/control')
        async def control(ident: str, req: Control):
            try: return await self.control(ident, req)
            except (ValueError, PermissionError) as exc: raise HTTPException(409, str(exc)) from exc
        @router.get('/sessions/{ident}/explanation')
        def explanation(ident: str, level: str='beginner', depth: str='deep', action: str='explain'):
            try:
                row = self.get(ident)
                if row['result'] is None: raise ValueError('No observed result; do not infer success')
                return explain(row['result'], row['command'], level, depth, action)
            except ValueError as exc: raise HTTPException(409, str(exc)) from exc
        return router
