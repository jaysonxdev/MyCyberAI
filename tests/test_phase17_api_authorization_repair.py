"""Offline boundary tests: no HTTP authority, no client identities, no execution."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import copy
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from mycyberai.unified_agents.adapter import attach_agents_to_app
from mycyberai.unified_agents import routes
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode, JobRecord, JobStatus, PermissionLevel
from mycyberai.telegram.auth import ValidatedMessage
from test_phase15_repair import private_fixture
from test_phase17_replay_preflight_v2 import provision, open_fixture, issued_researcher_callback

# Explicit synthetic database state is not created through an unauthorized application operation.
def seed_job(ctrl, name='fixture-job', status='QUEUED'):
    with closing(sqlite3.connect(ctrl.db_path)) as db, db:
        db.execute("INSERT INTO jobs(job_id,agent_mode,title,objective,status,created_at) VALUES(?,?,?,?,?,?)",
                   (name, 'ASSISTANT', 'synthetic fixture', 'No execution', status, '2026-01-01T00:00:00Z'))
    return ctrl.get_job(name)

def domain(ctrl):
    return (ctrl.current_mode, ctrl.permission_level, ctrl._safety(),
            [job.model_dump(mode='json') for job in ctrl.list_jobs()])

ENDPOINTS = [
    ('GET','/overview','get_overview',None),
    ('POST','/mode','switch_mode',{'mode':'RESEARCHER','operator':'SYNTHETIC_SECRET'}),
    ('GET','/jobs','list_jobs',None),
    ('POST','/jobs','submit_job',{'agent_mode':'RESEARCHER','title':'fixture','objective':'fixture'}),
    ('GET','/jobs/fixture-job','get_job',None),
    ('POST','/jobs/fixture-job/start','start_job',None),
    ('POST','/jobs/fixture-job/pause','pause_job',None),
    ('POST','/jobs/fixture-job/resume','resume_job',None),
    ('POST','/jobs/fixture-job/cancel','cancel_job',None),
    ('POST','/kill-switch','trigger_kill_switch',{'reason':'SYNTHETIC_SECRET','operator':'Max'}),
    ('POST','/kill-switch/reset','reset_kill_switch',{'admin_passphrase':'MYCYBERAI_UNIFIED_RESET'}),
    ('GET','/audit/verify','verify_audit_chain',None),
    ('POST','/assistant/query','query_assistant',{'prompt':'fixture'}),
    ('GET','/reports/latest','get_latest_report',None),
    ('POST','/jobs/start-assessment','start_assessment',{}),
    ('POST','/jobs/start-research','start_research',{}),
    ('GET','/report/latest','get_latest_report_alias',None),
]

class APIAuthorization(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=private_fixture(self.temp.name);self.time=1000000000.;self.clock=lambda:self.time
        provision(self.root,self.clock);self.ctrl,self.bot=open_fixture(self.root,self.clock)
        seed_job(self.ctrl)
        old=routes._controller;routes._controller=self.ctrl
        self.addCleanup(setattr,routes,'_controller',old)
        self.app=FastAPI();attach_agents_to_app(self.app)
        self.client=TestClient(self.app);self.addCleanup(self.client.close)
    def reject(self, method='POST', path='/mode', payload=None, headers=None):
        before=domain(self.ctrl)
        response=self.client.request(method,'/api/agents'+path,json=payload,headers=headers)
        self.assertEqual(response.status_code,403)
        self.assertEqual(domain(self.ctrl),before)
        return response
    def test_every_agent_route_is_covered_and_action_scoped(self):
        actual={(m,r.name) for r in routes.router.routes for m in r.methods}
        mounted={(m.upper(),path) for path,methods in self.app.openapi()['paths'].items() for m in methods if m in ('get','post')}
        self.assertEqual(mounted,{(m,'/api/agents'+p.replace('fixture-job','{job_id}')) for m,p,n,b in ENDPOINTS})
        self.assertEqual(actual,{(m,n) for m,p,n,b in ENDPOINTS})
        self.assertEqual(set(routes.API_ACTIONS),{n for m,p,n,b in ENDPOINTS})
        for method,path,name,payload in ENDPOINTS:
            with self.subTest(route=name):
                self.reject(method,path,payload)
                last=self.ctrl.get_recent_audit_receipts(1)[0]
                if name=='reset_kill_switch':self.assertEqual(last.action,'KILL_SWITCH_RESET_REJECTED')
                else:self.assertEqual(last.details['action'],routes.API_ACTIONS[name])
                self.assertEqual(last.operator,'UNAUTHENTICATED')
    def test_missing_authentication(self):self.reject(payload={'mode':'RESEARCHER'})
    def test_invalid_authentication(self):self.reject(payload={'mode':'RESEARCHER'},headers={'Authorization':'Bearer SYNTHETIC_SECRET'})
    def test_expired_credentials(self):self.reject(payload={'mode':'RESEARCHER','expires_at':0},headers={'Authorization':'Bearer expired-fixture'})
    def test_revoked_credentials(self):self.reject(payload={'mode':'RESEARCHER','revoked':False},headers={'Authorization':'Bearer revoked-fixture'})
    def test_forged_roles(self):self.reject(payload={'mode':'RESEARCHER','role':'admin'},headers={'X-Role':'admin','X-Authenticated':'true'})
    def test_spoofed_identity(self):self.reject(payload={'mode':'RESEARCHER','operator':'Max','user_id':11111},headers={'X-User-ID':'11111'})
    def test_cross_session(self):self.reject(payload={'mode':'RESEARCHER','session_id':'other-fixture'},headers={'Cookie':'session=other-fixture'})
    def test_unrelated_action_approval(self):self.reject(payload={'mode':'RESEARCHER','approved_action':'emergency_stop.release','approval':'fixture'})
    def test_repeated_approval_replay(self):
        for _ in range(3):self.reject(payload={'mode':'RESEARCHER','nonce':'same-fixture','approval':'fixture'})
    def test_malformed_body_cannot_bypass_auth(self):
        response=self.client.post('/api/agents/mode',content='not-json',headers={'Content-Type':'application/json'})
        self.assertIn(response.status_code,(403,422));self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_alternate_slashes_and_method_overrides(self):
        for path in ['/mode/','//mode','/jobs/start-research/','/jobs/fixture-job/start/']:
            response=self.client.post('/api/agents'+path,json={'mode':'RESEARCHER'},headers={'X-HTTP-Method-Override':'GET'})
            self.assertIn(response.status_code,(403,404,405));self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
        self.assertEqual(self.ctrl.get_job('fixture-job').status,JobStatus.QUEUED)
    def test_no_engine_runs_on_rejection(self):
        with patch.object(routes,'get_pentester',side_effect=AssertionError('engine must not initialize')),patch.object(routes,'get_researcher',side_effect=AssertionError('engine must not initialize')),patch.object(routes,'get_assistant',side_effect=AssertionError('engine must not initialize')):
            for method,path,name,body in ENDPOINTS:self.reject(method,path,body)
    def test_controller_service_unavailable(self):
        with patch.object(self.ctrl,'require_authorization',side_effect=RuntimeError('SYNTHETIC_SECRET')):
            response=self.reject(payload={'mode':'RESEARCHER'})
        self.assertNotIn('SYNTHETIC_SECRET',response.text)
    def test_uninitialized_service_does_not_create_authority(self):
        routes._controller=None
        with patch.object(routes,'get_controller',side_effect=AssertionError('must not bootstrap on rejection')):
            response=self.client.post('/api/agents/mode',json={'mode':'RESEARCHER'})
        self.assertEqual(response.status_code,403);self.assertIsNone(routes._controller)
    def test_audit_failure_still_denies(self):
        with patch.object(self.ctrl,'log_audit_event',side_effect=sqlite3.OperationalError('SYNTHETIC_SECRET')):
            self.reject(payload={'mode':'RESEARCHER'})
    def test_log_redaction_and_untrusted_actor(self):
        with self.assertLogs('mycyberai.unified_agents',level='WARNING') as logs:
            response=self.reject(payload={'mode':'RESEARCHER','operator':'SYNTHETIC_SECRET'},headers={'Authorization':'Bearer SYNTHETIC_SECRET'})
        self.assertNotIn('SYNTHETIC_SECRET',' '.join(logs.output)+response.text)
        self.assertNotIn(b'SYNTHETIC_SECRET',Path(self.ctrl.db_path).read_bytes())
        event=self.ctrl.get_recent_audit_receipts(1)[0]
        self.assertFalse(event.details['actor_authenticated']);self.assertEqual(event.operator,'UNAUTHENTICATED')
    def test_concurrent_requests_never_mutate_or_fork_audit(self):
        before=domain(self.ctrl)
        def request(_):
            with TestClient(self.app) as c:return c.post('/api/agents/mode',json={'mode':'RESEARCHER'}).status_code
        with ThreadPoolExecutor(4) as pool:self.assertEqual(list(pool.map(request,range(12))),[403]*12)
        self.assertEqual(domain(self.ctrl),before);self.assertTrue(self.ctrl.verify_audit_chain()[0])
    def test_direct_controller_mutators_are_not_a_bypass(self):
        job=self.ctrl.get_job('fixture-job');job.status=JobStatus.COMPLETED
        calls=[lambda:self.ctrl.switch_mode(AgentMode.RESEARCHER,operator='admin'),
               lambda:self.ctrl.submit_job(AgentMode.RESEARCHER,'fixture','fixture',operator='admin'),
               lambda:self.ctrl.pause_job(job.job_id),lambda:self.ctrl.resume_job(job.job_id),
               lambda:self.ctrl.cancel_job(job.job_id),lambda:self.ctrl.update_job_progress(job),
               lambda:self.ctrl.authorize_tool_call('strings',operator='admin')]
        before=domain(self.ctrl)
        for call in calls:
            with self.assertRaises(PermissionError):call()
            self.assertEqual(domain(self.ctrl),before)
    def test_direct_controller_forged_context(self):
        for guard,msg in [(object(),object()),(None,ValidatedMessage(1,11111,22222,99,'',True,'fake','mode:researcher'))]:
            with self.assertRaises(PermissionError):self.ctrl.switch_mode(AgentMode.RESEARCHER,telegram_guard=guard,telegram_message=msg)
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_direct_route_calls_cannot_bypass_controller_policy(self):
        requests=[routes.switch_mode(routes.ModeSwitchRequest(mode=AgentMode.RESEARCHER)),
                  routes.submit_job(routes.JobSubmitRequest(agent_mode=AgentMode.RESEARCHER,title='fixture',objective='fixture')),
                  routes.start_assessment(routes.StartAssessmentRequest()),routes.start_research(routes.StartResearchRequest())]
        for request in requests:
            try:asyncio.run(request)
            except (PermissionError,HTTPException):pass
            else:self.fail('Direct route bypass')
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
        self.assertEqual(len(self.ctrl.list_jobs()),1)
    def test_all_modes_have_no_execution_authority(self):
        raw=issued_researcher_callback(self.bot)
        self.assertTrue(asyncio.run(self.bot.process_update(raw))[0]);self.assertEqual(self.ctrl.current_mode,AgentMode.RESEARCHER)
        self.assertEqual(self.ctrl.permission_level,PermissionLevel.EDUCATIONAL_READONLY)
        for call in [lambda:self.ctrl.authorize_tool_call('ghidra'),lambda:self.ctrl.submit_job(AgentMode.RESEARCHER,'fixture','fixture')]:
            with self.assertRaises(PermissionError):call()
        event=next(r for r in self.ctrl.get_recent_audit_receipts() if r.action=='MODE_SWITCH')
        self.assertFalse(event.details['execution_authorized']);self.assertFalse(event.details['human_identity_authenticated'])
    def test_guard_failure_before_controller_dispatch_fails_closed(self):
        raw=issued_researcher_callback(self.bot);allowed,_,msg=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        with patch.object(self.bot.auth_guard,'consume_dispatch',side_effect=RuntimeError('SYNTHETIC_SECRET')):
            with self.assertRaises(PermissionError):self.ctrl.switch_mode(AgentMode.RESEARCHER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_issued_callback_cannot_authorize_a_different_action(self):
        raw=issued_researcher_callback(self.bot);allowed,_,msg=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        with self.assertRaises(PermissionError):self.ctrl.switch_mode(AgentMode.PENTESTER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        with self.assertRaises(PermissionError):self.ctrl.require_authorization('job.create',telegram_guard=self.bot.auth_guard,telegram_message=msg)
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_callback_controller_and_session_binding(self):
        raw=issued_researcher_callback(self.bot);allowed,_,msg=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        other=UnifiedAgentController(str(self.root/'other.sqlite3'))
        with self.assertRaises(PermissionError):other.switch_mode(AgentMode.RESEARCHER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        self.assertEqual(other.current_mode,AgentMode.ASSISTANT)
    def test_replay_survives_bot_and_controller_recreation(self):
        raw=issued_researcher_callback(self.bot);self.assertTrue(asyncio.run(self.bot.process_update(raw))[0])
        self.assertFalse(asyncio.run(self.bot.process_update(copy.deepcopy(raw)))[0])
        ctrl,bot=open_fixture(self.root,self.clock);before=domain(ctrl)
        self.assertFalse(asyncio.run(bot.process_update(copy.deepcopy(raw)))[0]);self.assertEqual(domain(ctrl),before)
    def test_telegram_commands_cannot_grant_execution(self):
        for i,text in enumerate(['/mode researcher','/research fixture','/pause','/resume','/stop'],1):
            raw={'update_id':i,'message':{'message_id':i,'from':{'id':11111},'chat':{'id':22222},'date':self.time,'text':text}}
            before=domain(self.ctrl);result=asyncio.run(self.bot.process_update(raw))
            self.assertEqual(result,(True,'AUTHORIZATION_DENIED'));self.assertEqual(domain(self.ctrl),before)
    def test_issued_job_callbacks_remain_denied(self):
        for i,action in enumerate(['job_pause:fixture-job','job_stop:fixture-job'],1):
            token=self.bot.issue_callback(action,message_id=99)
            raw={'update_id':i,'callback_query':{'id':'fixture-'+str(i),'from':{'id':11111},'message':{'message_id':99,'chat':{'id':22222}},'data':token}}
            before=domain(self.ctrl);result=asyncio.run(self.bot.process_update(raw))
            self.assertEqual(result,(True,'AUTHORIZATION_DENIED'));self.assertEqual(domain(self.ctrl),before)
    def test_mode_audit_failure_does_not_commit_mode_change(self):
        raw=issued_researcher_callback(self.bot);allowed,_,msg=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        with patch.object(self.ctrl,'log_audit_event',side_effect=sqlite3.OperationalError('fixture fault')):
            with self.assertRaises(sqlite3.OperationalError):self.ctrl.switch_mode(AgentMode.RESEARCHER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_emergency_stop_remains_one_way_and_restart_persistent(self):
        token=self.bot.issue_callback('mode:researcher',message_id=99)
        self.ctrl.trigger_emergency_kill_switch('fixture',operator='Max')
        fresh=UnifiedAgentController(self.ctrl.db_path);self.assertTrue(fresh._emergency_kill_engaged)
        self.assertEqual(fresh.get_job('fixture-job').status,JobStatus.CANCELLED)
        self.assertFalse(fresh.reset_kill_switch('MYCYBERAI_UNIFIED_RESET'))
        with self.assertRaises(PermissionError):fresh.switch_mode(AgentMode.RESEARCHER)
        self.reject(path='/kill-switch/reset',payload={'operator':'Max'})
    def test_issued_dispatch_is_one_use_at_controller_boundary(self):
        raw=issued_researcher_callback(self.bot);allowed,_,msg=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        self.ctrl.switch_mode(AgentMode.RESEARCHER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        before=domain(self.ctrl)
        with self.assertRaises(PermissionError):self.ctrl.switch_mode(AgentMode.RESEARCHER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        self.assertEqual(domain(self.ctrl),before)
    def test_changed_mode_after_consumption_cannot_rebind_dispatch(self):
        raw=issued_researcher_callback(self.bot);allowed,_,old=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        token=self.bot.issue_callback('mode:pentester',message_id=99)
        fresh={'update_id':31416,'callback_query':{'id':'fresh-change','from':{'id':11111},'message':{'message_id':99,'chat':{'id':22222}},'data':token}}
        self.assertTrue(asyncio.run(self.bot.process_update(fresh))[0]);self.assertEqual(self.ctrl.current_mode,AgentMode.PENTESTER)
        self.assertEqual(asyncio.run(self.bot.handle_callback_query(old)),'UNAUTHORIZED_CALLBACK_DISPATCH')
        self.assertEqual(self.ctrl.current_mode,AgentMode.PENTESTER)
    def test_expired_dispatch_is_rejected_at_controller_boundary(self):
        raw=issued_researcher_callback(self.bot);allowed,_,msg=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        self.time+=31
        with self.assertRaises(PermissionError):self.ctrl.switch_mode(AgentMode.RESEARCHER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_revoked_store_is_rejected_at_controller_boundary(self):
        raw=issued_researcher_callback(self.bot);allowed,_,msg=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
        (self.root/'telegram.sqlite3').unlink()
        with self.assertRaises(PermissionError):self.ctrl.switch_mode(AgentMode.RESEARCHER,telegram_guard=self.bot.auth_guard,telegram_message=msg)
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)

    def test_process_local_sqlite_handles_are_released(self):
        self.reject(payload={'mode':'RESEARCHER'});path=Path(self.ctrl.db_path)
        released=path.with_suffix('.released');path.rename(released);released.rename(path)

if __name__=='__main__':unittest.main()
