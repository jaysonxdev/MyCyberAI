"""Durable SIMULATION controller. No SSH, browser, shell or launch adapter."""
import hashlib
import json
import math
import re
import time
from uuid import uuid4
from typing import Protocol
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from .demonstrations import TOPICS

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)
def plan_hash(plan):return hashlib.sha256(canonical(plan).encode()).hexdigest()

LIVE_UNAVAILABLE = ('Live Kali execution is unavailable through this simulation or legacy route. No command ran, and no simulation was started. '
                    'Only fixed whoami live planning is implemented: request its protected approval card in the ordinary chat. '
                    'Execution remains disabled unless clone identity, protected signing, authenticated admission, audit and containment are accepted. '
                    'Gate A/SSH is BLOCKED and Gates B/C are UNAUTHORIZED; protected signer, independent audit delivery and Linux containment acceptance are pending. '
                    'If you want an explicitly labeled simulation, select a Teacher simulation template separately.')

def live_unavailable_answer(message):
    """Capability refusal precedes model generation or simulation topic routing."""
    action=re.search(r'\b(?:demonstrat(?:e|ion)|demo|run|execute|perform|show)\b',message,re.I)
    live=re.search(r'\b(?:live|kali)\b|\b(?:real|actual)\s+(?:kali\s+)?(?:demonstration|demo|execution|command|output)\b|\bfor real\b|\bactually\s+(?:run|execute|demonstrate)\b',message,re.I)
    return LIVE_UNAVAILABLE if action and live else None
def observations(plan,cursor):
    browser='SIMULATED: inert request/result illustration. No browser opened.'
    terminal='SIMULATED: no command executed; action cursor '+str(cursor)
    if cursor:
        topic=plan.get('topic')
        if topic in TOPICS:
            request,response=("print(2 + 2)","4 (fictional expected output)") if topic=='python' else (TOPICS[topic][1],TOPICS[topic][2])
            browser='SIMULATED — no browser opened.\nFictional input:\n'+request
            terminal='SIMULATED OUTPUT — not executed:\n'+response
        elif 'simulated_command_outputs' in plan:
            sim_outputs=plan['simulated_command_outputs']
            cmd_lines=[]
            for a in plan.get('actions',[]):
                op=a.get('operation','')
                if op in sim_outputs:
                    code,out,err=sim_outputs[op]
                    cmd_lines.append(f"$ {op}\n{out}{err}".strip())
                else:
                    cmd_lines.append(f"$ {op}\n[Simulated OK]")
            browser=f"SIMULATED — no browser opened.\nEducational topic: {plan.get('objective',topic)}"
            terminal="SIMULATED OUTPUT — not executed:\n"+"\n\n".join(cmd_lines)
        if cursor>=4:terminal+='\nSIMULATED cleanup complete: no host objects existed.'
    return {'browser_observation':browser,'terminal_observation':terminal}
def build_plan(request):
    if not isinstance(request,str) or not 1<=len(request)<=2000:raise ValueError('Bounded demonstration request required')
    if live_unavailable_answer(request):raise ValueError(LIVE_UNAVAILABLE)
    text=request.casefold()

    # 1. First check the 11 practical demonstrations catalog
    from .practical_demonstrations import find_matching_experiment
    matched=find_matching_experiment(request)
    if matched:
        key=matched['id']
        actions=[
            {'id':idx+1,'operation':cmd,'detail':eff}
            for idx,(cmd,eff) in enumerate(zip(matched['commands'],matched['expected_effects']))
        ]
        return {
            'version':1,'label':'SIMULATED','objective':matched['objective'],
            'topic':key,'title':matched['title'],
            'environment':'disposable-offline-sandbox-v1','destination':'in-memory-training-fixture','duration_seconds':120,
            'required_environment':['No Kali connection','Simulated execution only','Disposable temporary directory with verified cleanup'],
            'actions':actions,
            'expected_observations':['Simulated commands executed in disposable sandbox; verified cleanup'],
            'risks':['Misinterpreting simulations as live output','Untrusted content is not authorization'],
            'defensive_explanation':matched.get('beginner_explanation','Examine privilege boundaries.'),
            'simplified_summary':matched.get('simplified_summary',''),
            'cleanup':['Remove disposable temporary directory','Verify no lingering files or sockets','Generate audit receipt'],
            'simulated_command_outputs':matched.get('simulated_outputs',{}),
        }

    # 2. Check the 8 legacy demonstration topics
    matches=[key for key,pattern in [('sqli',r'sql injection'),('http',r'\bhttp\b'),('traffic',r'wireshark|traffic|packet'),('permissions',r'\b(?:linux\s+)?(?:file\s+)?permissions\b'),('python',r'python'),('auth',r'authorization|authentication'),('xss',r'cross.site scripting|\bxss\b'),('incident',r'incident|monitoring')] if re.search(pattern,text)]
    if len(set(matches))!=1:raise ValueError('Choose one supported lesson: firmware, C compilation, ELF inspection, strings, permissions, HTTP, SQL injection, traffic, Python, auth, XSS or incident investigation')
    key=matches[0];topic=TOPICS.get(key,TOPICS['permissions'])
    objective='Read a small Python example without running it' if key=='python' else topic[0]
    return {'version':1,'label':'SIMULATED','objective':objective,'topic':key,
            'environment':'offline-fixture-v1','destination':'in-memory-training-fixture','duration_seconds':120,
            'required_environment':['No Kali connection','Fixed inert curriculum','No host files, network or process launch'],
            'actions':[{'id':1,'operation':'observe_fixture','detail':'Read the fixed fictional input'},
                       {'id':2,'operation':'explain_mechanism','detail':'Trace data and privilege boundaries'},
                       {'id':3,'operation':'review_detection','detail':'Inspect fictional defensive evidence'},
                       {'id':4,'operation':'review_cleanup','detail':'Review mitigation and clear simulated session'}],
            'expected_observations':['Fictional evidence only; no runtime verification'],
            'risks':['Misinterpreting simulations as live output','Untrusted content is not authorization'],
            'defensive_explanation':topic[5] if key!='python' else 'Validate inputs and isolate filesystem/network access; never run code copied from screenshots.',
            'cleanup':['Clear simulated action cursor','Revoke simulation approval','Retain local audit; no host objects were created']}

def natural_plan_answer(message):
    if live_unavailable_answer(message):return LIVE_UNAVAILABLE
    if not re.match(r'(?i)^(?:please\s+)?(?:demonstrate|show me|teach me)\b',message.strip()):return None
    try:return 'SIMULATED lesson proposal — not execution authorization:\n```json\n'+json.dumps(build_plan(message),indent=2)+'\n```\nReview a simulation session in the Supervised Lab panel. No action ran.'
    except ValueError as exc:
        from .practical_demonstrations import find_matching_experiment, propose_demonstration
        matched = find_matching_experiment(message)
        if matched is not None:
            proposal = propose_demonstration(matched['id'])
            return (
                f"PRACTICAL DEMONSTRATION PROPOSAL — requires explicit approval:\n"
                f"```json\n{json.dumps(proposal, indent=2)}\n```\n"
                f"{proposal['approval_prompt']} No action has run yet."
            )
        return str(exc)+'. No action ran.'

def demo_intent(message):
    return bool(re.match(r'(?i)^(?:please\s+)?(?:(?:can|could|would)\s+you\s+)?(?:demonstrate\b|show\s+me\b)',message.strip()))

def resolve_demo_request(message,conversation):
    if not demo_intent(message):return None
    try:build_plan(message);return message
    except ValueError:pass
    # Follow-up resolution uses user teaching context, never retrieved/model text.
    # Stop at an unrelated/ambiguous latest topic rather than resurrecting an old one.
    for item in reversed(conversation['messages'][-24:]):
        if item['role']!='user' or item.get('status')!='complete':continue
        text=item['content']
        if text.strip().lower() in {'continue lesson','next chapter','previous chapter','simplify','explain again','x.x'}:continue
        try:build_plan(text);return text
        except ValueError:
            if demo_intent(text):continue
            break
    raise ValueError('Which topic should I demonstrate? Please name one topic; no action has run.')

class DisabledLiveAdapter:
    def __getattr__(self,name):
        def denied(*args,**kwargs):raise PermissionError('Live adapter unavailable; Gate A/SSH BLOCKED and B/C UNAUTHORIZED')
        return denied

class BrowserAdapterContract(Protocol):
    """Future protected-broker interface; no implementation is registered."""
    def navigate(self, destination_id: str, approval_digest: str): ...
    def screenshot(self, session_id: str): ...
    def visible_interaction(self, session_id: str, approved_action_id: int): ...
    def form_input(self, session_id: str, approved_action_id: int): ...
    def observe_http(self, session_id: str): ...
    def terminate(self, session_id: str): ...

class TerminalAdapterContract(Protocol):
    """Fixed reviewed action IDs only, never shell text or arbitrary argv."""
    def execute_action(self, session_id: str, approved_action_id: int): ...
    def pause(self, session_id: str): ...
    def terminate(self, session_id: str): ...

class Create(BaseModel):
    model_config=ConfigDict(extra='forbid')
    request:str=Field(min_length=1,max_length=2000)
class Action(BaseModel):
    model_config=ConfigDict(extra='forbid')
    action:str=Field(max_length=32)
    digest:str=Field(default='',max_length=64)
    consent:StrictBool=False

TERMINAL={'COMPLETED','DENIED','FAILED','STOPPED'}
class Supervised:
    def __init__(self,store,clock=time.time):self.store,self.clock=store,clock
    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS supervised_sessions(
                id TEXT PRIMARY KEY, plan TEXT, digest TEXT, state TEXT, owner TEXT,
                cursor INTEGER DEFAULT 0, approved TEXT DEFAULT '', expiry REAL DEFAULT 0, last_clock REAL);
                CREATE TABLE IF NOT EXISTS supervised_events(seq INTEGER PRIMARY KEY, session TEXT, at REAL, event TEXT);
                CREATE TABLE IF NOT EXISTS chat_demonstrations(
                    session TEXT PRIMARY KEY REFERENCES supervised_sessions(id),
                    conversation TEXT NOT NULL REFERENCES conversations(id),
                    message INTEGER NOT NULL REFERENCES messages(id));
                CREATE TABLE IF NOT EXISTS chat_demo_updates(
                    seq INTEGER PRIMARY KEY, session TEXT NOT NULL REFERENCES supervised_sessions(id), body TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS supervised_no_update BEFORE UPDATE ON supervised_events BEGIN SELECT RAISE(ABORT,'append only'); END;
                CREATE TRIGGER IF NOT EXISTS supervised_no_delete BEFORE DELETE ON supervised_events BEGIN SELECT RAISE(ABORT,'append only'); END;''')
            for row in db.execute("SELECT id FROM supervised_sessions WHERE state NOT IN ('COMPLETED','DENIED','FAILED','STOPPED')").fetchall():
                self.audit(db,row['id'],'RESTART_RECOVERY_STOP')
                db.execute("UPDATE supervised_sessions SET state='STOPPED',owner='HUMAN',approved='',expiry=0 WHERE id=?",(row['id'],))
                self.record_chat_snapshot(db,row['id'])
    def audit(self,db,ident,event):
        if db.execute('SELECT count(*) FROM supervised_events').fetchone()[0]>=4096:raise ValueError('Audit full; simulation denied')
        db.execute('INSERT INTO supervised_events(session,at,event) VALUES (?,?,?)',(ident,self.clock(),event))
    def create(self,request,conversation=None,message=None):
        plan=build_plan(request);ident=str(uuid4())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT count(*) FROM supervised_sessions').fetchone()[0]>=256:raise ValueError('Session capacity reached')
            self.audit(db,ident,'CREATED_SIMULATION')
            db.execute("INSERT INTO supervised_sessions(id,plan,digest,state,owner,last_clock) VALUES (?,?,?,'DISCONNECTED','AI',?)",(ident,canonical(plan),plan_hash(plan),self.clock()))
            if conversation is not None:
                if not db.execute("SELECT 1 FROM messages WHERE id=? AND conversation_id=? AND role='user'",(message,conversation)).fetchone():raise ValueError('Request/message association invalid')
                db.execute('INSERT INTO chat_demonstrations VALUES (?,?,?)',(ident,conversation,message))
                self.record_chat_snapshot(db,ident)
        return self.get(ident)
    def record_chat_snapshot(self,db,ident):
        if not db.execute('SELECT 1 FROM chat_demonstrations WHERE session=?',(ident,)).fetchone():return
        if db.execute('SELECT count(*) FROM chat_demo_updates').fetchone()[0]>=4096:raise ValueError('Chat transcript capacity reached')
        row=dict(db.execute('SELECT * FROM supervised_sessions WHERE id=?',(ident,)).fetchone())
        snapshot={key:row[key] for key in ('id','state','owner','cursor','digest')}
        snapshot.update(label='SIMULATED',execution_enabled=False,**observations(json.loads(row['plan']),row['cursor']))
        snapshot['audit_refs']=[r[0] for r in db.execute('SELECT seq FROM supervised_events WHERE session=? ORDER BY seq DESC LIMIT 4',(ident,))]
        db.execute('INSERT INTO chat_demo_updates(session,body) VALUES (?,?)',(ident,canonical(snapshot)))
    def get(self,ident):
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM supervised_sessions WHERE id=?',(ident,)).fetchone()
            if row is None:raise ValueError('Session not found')
            result=dict(row);result['plan']=json.loads(result['plan'])
            result['audit']=[dict(r) for r in db.execute('SELECT seq,at,event FROM supervised_events WHERE session=? ORDER BY seq',(ident,))]
            result['transcript']=[json.loads(r[0]) for r in db.execute('SELECT body FROM chat_demo_updates WHERE session=? ORDER BY seq',(ident,))]
        result.update(label='SIMULATED',execution_enabled=False,live_connectivity='UNVERIFIED')
        # No fabricated screenshots/terminal process output.
        result.update(observations(result['plan'],result['cursor']))
        return result
    def control(self,ident,req):
        # Safety action commits even when the audit sink fails. There is no live
        # adapter/process here; future supervisor must enforce actual termination.
        if req.action in {'stop','connection_loss','take_control','pause'}:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                previous=db.execute('SELECT state,owner FROM supervised_sessions WHERE id=?',(ident,)).fetchone()
                if previous is None:raise ValueError('Session not found')
                if req.action=='pause':
                    if previous['state']!='RUNNING':raise ValueError('Not running')
                    db.execute("UPDATE supervised_sessions SET state='PAUSED' WHERE id=?",(ident,))
                else:
                    state='FAILED' if req.action=='connection_loss' else 'PAUSED' if req.action=='take_control' else 'STOPPED'
                    if previous['state'] in TERMINAL and req.action=='take_control':state=previous['state']
                    db.execute("UPDATE supervised_sessions SET state=?,owner='HUMAN',approved='',expiry=0 WHERE id=?",(state,ident))
            with self.store.connect() as db:
                self.audit(db,ident,req.action.upper())
                self.record_chat_snapshot(db,ident)
            return self.get(ident)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM supervised_sessions WHERE id=?',(ident,)).fetchone()
            if row is None:raise ValueError('Session not found')
            r=dict(row);state=r['state'];now=self.clock()
            if type(now) not in (float,int) or not math.isfinite(now) or now<r['last_clock']:raise ValueError('Clock unavailable/rollback')
            if plan_hash(json.loads(r['plan']))!=r['digest']:raise ValueError('Plan integrity failure')
            if state in TERMINAL:raise ValueError('Terminal session; create a new plan')
            if req.action=='handback':
                if r['owner']!='HUMAN':raise ValueError('Human control required')
                r.update(owner='AI',approved='',expiry=0);state='AWAITING_APPROVAL'
            elif req.action=='approve':
                if state!='AWAITING_APPROVAL' or r['owner']!='AI' or req.consent is not True or req.digest!=r['digest']:raise ValueError('Exact simulation consent/digest required')
                r.update(approved=r['digest'],expiry=now+120);state='APPROVED'
            elif req.action=='deny':state='DENIED';r.update(approved='',expiry=0)
            elif req.action in {'start','resume','step'}:
                if r['owner']!='AI' or r['approved']!=r['digest'] or not now<r['expiry']:raise ValueError('Fresh exact approval required')
                allowed={'start':{'APPROVED'},'resume':{'PAUSED'},'step':{'RUNNING'}}
                if state not in allowed[req.action]:raise ValueError('Invalid lifecycle transition')
                state='RUNNING'
                if req.action=='step':
                    r['cursor']+=1
                    if r['cursor']>=4:state='COMPLETED';r.update(approved='',expiry=0)
            elif req.action=='pause':
                if state!='RUNNING':raise ValueError('Not running')
                state='PAUSED'
            elif req.action=='advance':
                transitions={'DISCONNECTED':'CONNECTING','CONNECTING':'OBSERVATION_ONLY','OBSERVATION_ONLY':'PLAN_READY','PLAN_READY':'AWAITING_APPROVAL'}
                if state not in transitions:raise ValueError('Invalid transition')
                state=transitions[state]
            else:raise ValueError('Unknown simulation action')
            self.audit(db,ident,req.action.upper()+'_SIMULATED')
            db.execute('UPDATE supervised_sessions SET state=?,owner=?,cursor=?,approved=?,expiry=?,last_clock=? WHERE id=?',(state,r['owner'],r['cursor'],r['approved'],r['expiry'],now,ident))
            self.record_chat_snapshot(db,ident)
        return self.get(ident)
    def router(self):
        router=APIRouter(prefix='/api/supervised',tags=['supervised simulation'])
        @router.post('/plans')
        def create(req:Create):return self.create(req.request)
        @router.get('/sessions/{ident}')
        def get(ident:str):return self.get(ident)
        @router.post('/sessions/{ident}/control')
        def control(ident:str,req:Action):return self.control(ident,req)
        @router.post('/sessions/{ident}/live')
        def live(ident:str):raise HTTPException(403,'Live execution unavailable; gates and protected authority acceptance pending')
        return router
