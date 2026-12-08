import asyncio
import base64
import hashlib
import hmac
import json
from pathlib import Path
import signal
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch,Mock
from fastapi.testclient import TestClient
from pydantic import ValidationError
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.storage import Store
from mycyberai.intelligence.repository import IntelligenceStore
from mycyberai.laboratory.models import TargetCreate,Proposal,CaptureRequest
from mycyberai.laboratory.policy import LabDenied
from mycyberai.laboratory.service import Laboratory
from mycyberai.laboratory.transport import Credentials,LabUnavailable
from mycyberai.laboratory.evidence import summarize_nmap
from mycyberai.laboratory.packets import summarize_pcap,capture_plan
from lab_runner.protocol import canonical,digest,nmap_argv,spec,runner_identity
from lab_runner.process import execute_process,kill_tree
from lab_runner import agent

XML='<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><status state="up"/><address addr="10.77.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="open"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
def target():return {'id':'owned-lab','ip':'10.77.0.2','network':'10.77.0.0/24','declaration':'I own this isolated test service and authorize these probes.','allowed_kinds':['tcp_ports','host_discovery'],'allowed_ports':[8080],'expires_at':time.time()+3600}
class FixtureBackend:
    evidence_kind='test_fixture'
    hang=False;confirm=True;timeout=False
    def __init__(self):self.cancelled=[];self.executions=[]
    def ready(self):pass
    async def execute(self,plan,approval):
        self.executions.append(plan['run_id'])
        yield {'type':'started','argv':plan['argv'],'evidence_kind':self.evidence_kind}
        if self.timeout:raise TimeoutError()
        if self.hang:
            await asyncio.Event().wait()
        yield {'type':'output','stream':'stdout','content':XML}
        yield {'type':'result','status':'completed','exit_code':0,'evidence_kind':self.evidence_kind}
    async def cancel(self,ident):self.cancelled.append(ident);return self.confirm
class Fixture:
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.store=Store(str(Path(self.temp.name)/'lab.sqlite3'));self.store.initialize()
        self.intel=IntelligenceStore(self.store);self.intel.initialize()
        self.backend=FixtureBackend();self.lab=Laboratory(self.store,Mock(repository=self.intel),Settings(database=self.store.path),self.backend);self.lab.repo.initialize()
    def tearDown(self):self.temp.cleanup()
    def register(self):
        self.lab.register(target());self.lab.authorize_target('owned-lab')
    def proposal(self):return self.lab.propose(Proposal(target_id='owned-lab',kind='tcp_ports',ports=[8080]))
    def approved(self):
        self.register();row=self.proposal();return self.lab.approve(row['id'],row['plan_hash'])

class LabExecutionTests(Fixture,unittest.IsolatedAsyncioTestCase):
    async def test_unregistered_pending_expired_and_out_of_scope_targets(self):
        with self.assertRaises(ValueError):self.proposal()
        self.lab.register(target())
        with self.assertRaises(ValueError):self.proposal()
        self.lab.authorize_target('owned-lab')
        with self.assertRaises(ValueError):self.lab.propose(Proposal(target_id='owned-lab',kind='tcp_ports',ports=[22]))
        with self.store.connect() as db:
            value=self.lab.repo.target('owned-lab');value['expires_at']=time.time()-1;db.execute('UPDATE lab_targets SET payload=?',(json.dumps(value),))
        with self.assertRaises(ValueError):self.proposal()
    async def test_exact_approval_single_use_real_evidence_label_and_audit(self):
        self.register();row=self.proposal()
        with self.assertRaises(ValueError):await self.lab.execute(row['id'])
        with self.assertRaises(ValueError):self.lab.approve(row['id'],'0'*64)
        self.lab.approve(row['id'],row['plan_hash']);await self.lab.execute(row['id']);await self.lab.tasks[row['id']]
        result=self.lab.repo.run(row['id'])
        self.assertEqual(result['status'],'completed');self.assertEqual(result['evidence_kind'],'test_fixture')
        self.assertEqual(result['summary']['hosts'][0]['ports'][0]['port'],8080)
        self.assertTrue(self.lab.repo.integrity()['ok'])
        self.assertTrue(any(e['event']=='output' for e in self.lab.repo.events(row['id'])))
        with self.assertRaises(ValueError):await self.lab.execute(row['id'])
    async def test_model_can_only_propose_not_authorize_execute_or_change_registry(self):
        self.register()
        content='```lab-request\n'+json.dumps({'target_id':'owned-lab','kind':'tcp_ports','ports':[8080],'duration_seconds':10})+'\n```'
        row=self.lab.ingest_model(content);self.assertEqual(row['actor'],'model');self.assertEqual(row['status'],'proposed')
        for actor in ('model','source'):
            for action in ('registry','approve','execute','cancel'):
                with self.assertRaises(LabDenied):self.lab.require(action,actor)
        with self.assertRaises(LabDenied):self.lab.register(target(),'model')
        self.assertIsNone(self.lab.ingest_model('```lab-request\n{"target_id":"home-router","kind":"shell","command":"id"}\n```'))
        self.assertEqual(self.lab.repo.run(row['id'])['status'],'proposed')
    async def test_expired_approval_and_revocation_invalidate_plan(self):
        row=self.approved()
        with self.store.connect() as db:db.execute('UPDATE lab_runs SET approval_expires=? WHERE id=?',(time.time()-1,row['id']))
        with self.assertRaises(ValueError):await self.lab.execute(row['id'])
        await self.lab.revoke('owned-lab')
        self.assertEqual(self.lab.repo.run(row['id'])['status'],'cancelled')
        with self.assertRaises(ValueError):self.proposal()
    async def test_timeout_and_remote_stop_confirmation(self):
        row=self.approved();self.backend.timeout=True
        await self.lab.execute(row['id']);await self.lab.tasks[row['id']]
        result=self.lab.repo.run(row['id']);self.assertEqual(result['status'],'timed_out');self.assertEqual(result['remote_stop'],'confirmed')
    async def test_cancellation_and_kill_do_not_claim_unconfirmed_stop(self):
        row=self.approved();self.backend.hang=True;self.backend.confirm=False
        await self.lab.execute(row['id']);await asyncio.sleep(.01)
        self.intel.kill(True);self.lab.emergency();await self.lab.tasks[row['id']]
        result=self.lab.repo.run(row['id']);self.assertEqual(result['status'],'cancelled');self.assertEqual(result['remote_stop'],'unconfirmed')
        with self.assertRaises(LabDenied):self.proposal()
        self.intel.kill(False);next_row=self.proposal();self.lab.approve(next_row['id'],next_row['plan_hash'])
        with self.assertRaises(ValueError):await self.lab.execute(next_row['id'])
        self.backend.confirm=True;await self.lab.cancel(row['id'])
        self.assertEqual(self.lab.repo.run(row['id'])['remote_stop'],'confirmed')
    async def test_immediate_cancel_before_dispatch_and_restart_never_reexecutes(self):
        row=self.approved();await self.lab.execute(row['id']);await self.lab.cancel(row['id'])
        await asyncio.gather(self.lab.tasks[row['id']],return_exceptions=True)
        self.assertEqual(self.lab.repo.run(row['id'])['status'],'cancelled');self.assertFalse(self.backend.cancelled)
        with self.store.connect() as db:db.execute("UPDATE lab_runs SET status='running' WHERE id=?",(row['id'],))
        self.lab.repo.initialize();result=self.lab.repo.run(row['id'])
        self.assertEqual(result['status'],'interrupted');self.assertEqual(result['remote_stop'],'unconfirmed')
    async def test_audit_tampering_and_truncation_are_detected(self):
        self.register();self.assertTrue(self.lab.repo.integrity()['ok'])
        with self.store.connect() as db:db.execute("UPDATE lab_events SET payload='{}' WHERE id=1")
        self.assertFalse(self.lab.repo.integrity()['ok'])
        with self.assertRaises(LabDenied):self.proposal()
    async def test_audit_tail_deletion_detected(self):
        self.register()
        with self.store.connect() as db:db.execute('DELETE FROM lab_events WHERE id=(SELECT max(id) FROM lab_events)')
        self.assertFalse(self.lab.repo.integrity()['ok'])

class ProfileTests(unittest.TestCase):
    def test_runner_rejects_root_readonly_and_privileged_identities(self):
        runner_identity('mycyberai_lab',1002,1002,['mycyberai_lab'],0)
        for args in [('root',0,0,[],0),('mycyberai_ro',1001,1001,[],0),('mycyberai_lab',1002,0,[],0),('mycyberai_lab',1002,1002,['docker'],0),('mycyberai_lab',1002,1002,[],1)]:
            with self.assertRaises(ValueError):runner_identity(*args)
    def test_reject_shell_flags_addresses_ranges_and_public_scope(self):
        for values in ({'target_id':'owned-lab','kind':'shell','ports':[80]}, {'target_id':'owned-lab','kind':'tcp_ports','ports':['80;id']},
                       {'target_id':'owned-lab','kind':'tcp_ports','ports':[80],'flags':'-sV -A'}, {'target_id':'owned-lab','kind':'tcp_ports','ports':list(range(1,18))}):
            with self.assertRaises((ValueError,ValidationError)):Proposal(**values)
        for ip,network in (('8.8.8.8','8.8.8.0/24'),('10.77.0.2;id','10.77.0.0/24'),('10.77.0.2','10.0.0.0/8'),('10.77.0.255','10.77.0.0/24'),('10.78.0.2','10.77.0.0/24')):
            with self.assertRaises((ValueError,ValidationError)):TargetCreate(**{**target(),'ip':ip,'network':network})
    def test_nmap_fixed_unprivileged_single_host_profiles(self):
        for kind in ('host_discovery','tcp_ports'):
            argv=nmap_argv(target(),{'kind':kind,'ports':[8080],'duration_seconds':10})
            self.assertEqual(argv[0],'/usr/bin/nmap');self.assertEqual(argv[-1],'10.77.0.2');self.assertIn('--unprivileged',argv);self.assertIn('-n',argv)
            self.assertFalse(set(argv)&{'-sS','-sV','-A','--script','-O','-e','-D','-f'})
            if kind=='tcp_ports':self.assertIn('-sT',argv);self.assertIn('-Pn',argv)
            else:self.assertIn('-sn',argv);self.assertIn('-PS8080',argv)
    def test_xml_scope_entities_and_incomplete_results(self):
        self.assertEqual(summarize_nmap(XML,'10.77.0.2')['hosts'][0]['state'],'up')
        for payload in (XML.replace('10.77.0.2','10.77.0.3'),XML.replace('exit="success"','exit="error"'),'<!DOCTYPE x [<!ENTITY a "x">]><nmaprun/>'):
            with self.assertRaises(ValueError):summarize_nmap(payload,'10.77.0.2')
    def test_real_fixture_process_output_timeout_and_limit(self):
        events=[]
        result=execute_process([sys.executable,'-c','print("fixture output")'],time.time()+4,events.append,fixture=True)
        self.assertEqual(result['status'],'completed');self.assertIn('fixture output',result['stdout']);self.assertEqual(result['evidence_kind'],'test_fixture')
        result=execute_process([sys.executable,'-c','import time;time.sleep(3)'],time.time()+.04,lambda e:None,fixture=True)
        self.assertEqual(result['status'],'timed_out')
        result=execute_process([sys.executable,'-c','print("x"*1048577)'],time.time()+4,lambda e:None,fixture=True)
        self.assertEqual(result['status'],'output_limit')
    def test_process_group_termination_signals_are_not_just_parent_kill(self):
        proc=Mock(pid=424242,returncode=None)
        def reap(**kwargs):proc.returncode=0;return 0
        proc.wait.side_effect=reap
        with patch('lab_runner.process.observe_child',return_value=None),patch('lab_runner.process.group_exists',return_value=False),patch('lab_runner.process.os.name','posix'),patch('lab_runner.process.os.killpg',create=True) as group,patch('lab_runner.process.signal.SIGKILL',9,create=True),patch('lab_runner.process.time.sleep'):
            kill_tree(proc)
            self.assertEqual([call.args for call in group.call_args_list],[(424242,signal.SIGTERM),(424242,9)])
    def test_linux_resource_limits_and_no_new_privileges_contract(self):
        from lab_runner.process import limits
        fake=Mock(RLIMIT_CPU=0,RLIMIT_AS=1,RLIMIT_FSIZE=2,RLIMIT_NOFILE=3,RLIMIT_NPROC=4)
        libc=Mock();libc.prctl.return_value=0
        with patch.dict(sys.modules,{'resource':fake}),patch('ctypes.CDLL',return_value=libc),patch('lab_runner.process.os.umask'):
            limits(60)
        libc.prctl.assert_called_once_with(38,1,0,0,0)
        self.assertEqual(fake.setrlimit.call_count,5)
        fake.setrlimit.assert_any_call(0,(15,16));fake.setrlimit.assert_any_call(1,(1024**3,1024**3))
    def test_credentials_are_separate_and_disabled_without_reading_ro_files(self):
        with self.assertRaises(LabUnavailable):Credentials(Settings()).validate()
        with tempfile.TemporaryDirectory() as folder:
            from dataclasses import replace
            root=Path(folder);key=root/'mycyberai_kali_ro';key.write_text('fixture not a key')
            known=root/'mycyberai_lab_known_hosts';known.write_text('fixture')
            secret=root/'mycyberai_lab_approval.key';secret.write_bytes(b'x'*32)
            settings=Settings(lab_enabled=True,lab_user='mycyberai_ro',lab_key_file=str(key),lab_known_hosts=str(known),lab_approval_key_file=str(secret))
            with self.assertRaises(LabUnavailable):Credentials(settings).validate()
            with self.assertRaises(LabUnavailable):Credentials(replace(settings,lab_user='mycyberai_lab')).validate()
    def test_runner_hmac_and_unknown_operation_do_not_run_processes(self):
        payload={'operation':'cancel','run_id':'fixture','expires_at':time.time()+1};secret=b'x'*32
        signature=hmac.new(secret,canonical(payload),hashlib.sha256).hexdigest()
        with patch.object(agent,'protected',return_value=secret):
            self.assertEqual(agent.verify({'payload':payload,'signature':signature}),payload)
            with self.assertRaises(ValueError):agent.verify({'payload':{**payload,'operation':'execute'},'signature':signature})
        with patch.object(agent,'execute_process',side_effect=AssertionError('must not run')):
            with self.assertRaises(ValueError):agent.dispatch({'operation':'shell','command':'id'})
    def test_capture_requires_explicit_interface_and_summarizes_only_headers(self):
        with self.assertRaises(ValidationError):CaptureRequest(interface='any',target_id='owned-lab')
        req=CaptureRequest(interface='lab0',target_id='owned-lab');plan=capture_plan(req,target())
        self.assertFalse(plan['execution_enabled']);self.assertIn('-p',plan['argv'])
        packet=bytearray(54);packet[12:14]=b'\x08\x00';packet[14]=0x45;packet[23]=6
        pcap=b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,65535,1)+struct.pack('<IIII',1,0,len(packet),len(packet))+packet
        result=summarize_pcap(pcap);self.assertEqual(result['protocol_counts']['tcp'],1);self.assertFalse(result['payload_stored'])
        with self.assertRaises(ValueError):summarize_pcap(pcap[:-1])

class LabAPITests(unittest.TestCase):
    def test_chat_model_proposal_requires_operator_before_fixture_execution(self):
        class Model:
            async def stream(self,messages):
                yield '```lab-request\n'+json.dumps({'target_id':'owned-lab','kind':'tcp_ports','ports':[8080],'duration_seconds':10})+'\n```'
            async def status(self):return True
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(Settings(database=str(Path(folder)/'model.sqlite3'),kali_ssh_enabled=False,research_online=False),Model())
            backend=FixtureBackend();app.state.laboratory.backend=backend
            with TestClient(app) as client:
                client.post('/api/lab/targets',json=target());client.post('/api/lab/targets/owned-lab/authorize',json={'confirmation':'AUTHORIZE TARGET'})
                conversation=client.post('/api/conversations',json={'mode':'research'}).json()['id']
                response=client.post('/api/conversations/'+conversation+'/messages',json={'message':'Please request a lab experiment'})
                self.assertIn('pending explicit operator approval',response.text)
                row=client.get('/api/lab/dashboard').json()['runs'][0]
                self.assertEqual(row['actor'],'model');self.assertEqual(row['status'],'proposed');self.assertFalse(backend.executions)
                self.assertEqual(client.post('/api/lab/runs/'+row['id']+'/execute').status_code,422)
                client.post('/api/lab/runs/'+row['id']+'/approve',json={'confirmation':'APPROVE','plan_hash':row['plan_hash']})
                self.assertEqual(client.post('/api/lab/runs/'+row['id']+'/execute').status_code,202)
                for _ in range(30):
                    result=client.get('/api/lab/runs/'+row['id']).json()
                    if result['status']=='completed':break
                    time.sleep(.01)
                self.assertEqual(result['status'],'completed');self.assertEqual(result['evidence_kind'],'test_fixture')
                teaching=client.get('/api/lab/runs/'+row['id']+'/teaching').json()
                self.assertEqual(teaching['summary']['hosts'][0]['ports'][0]['port'],8080)
    def test_operator_controls_disabled_runner_and_existing_feature_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(Settings(database=str(Path(folder)/'api.sqlite3'),kali_ssh_enabled=False,research_online=False))
            with TestClient(app) as client:
                self.assertEqual(client.post('/api/lab/targets',json={**target(),'actor':'model'}).status_code,422)
                self.assertEqual(client.post('/api/lab/targets',json=target()).status_code,201)
                self.assertEqual(client.post('/api/lab/targets/owned-lab/authorize',json={'confirmation':'AUTHORIZE TARGET'}).status_code,200)
                row=client.post('/api/lab/proposals',json={'target_id':'owned-lab','kind':'tcp_ports','ports':[8080]}).json()
                self.assertEqual(row['status'],'proposed')
                self.assertEqual(client.post(f"/api/lab/runs/{row['id']}/approve",json={'confirmation':'APPROVE','plan_hash':row['plan_hash']}).status_code,200)
                self.assertEqual(client.post(f"/api/lab/runs/{row['id']}/execute").status_code,503)
                self.assertEqual(client.post('/api/lab/emergency-stop').status_code,200)
                self.assertTrue(client.get('/api/lab/dashboard').json()['kill_switch'])
                self.assertFalse(client.get('/api/knowledge/status').json()['ssh']['connected'])
                self.assertEqual(client.post('/api/lab/proposals',json={'target_id':'owned-lab','kind':'tcp_ports','ports':[8080]}).status_code,403)
                self.assertEqual(client.post('/api/lab/execute-shell',json={'command':'id'}).status_code,404)
                self.assertEqual(client.get('/').status_code,200)
