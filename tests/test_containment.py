import copy
import json
import stat
import struct
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch
from uuid import uuid4
from lab_runner import containment as guard,containment_service as service,agent
from lab_runner.protocol import digest,nmap_argv
from lab_runner.process import execute_process

BOOT='12345678-1234-1234-1234-123456789abc'
UID=2345;GID=3456
def policy():return {'isolated_lab':True,'targets':{},'containment':{'profile':'loopback-v1','uid':UID,'gid':GID,'boot_id':BOOT}}
def request(value=None):return {'operation':'check','nonce':'a'*64,'policy_hash':digest(value or policy())}

class ContainmentTests(unittest.TestCase):
    def test_legacy_protocol_is_rejected_before_dispatch(self):
        import sys
        from lab_runner.protocol import PROTOCOL
        self.assertEqual(PROTOCOL,'mycyberai-lab-v2')
        pwd=Mock();pwd.getpwuid.return_value=SimpleNamespace(pw_name='mycyberai_lab')
        with patch.dict(sys.modules,{'pwd':pwd,'grp':Mock()}),patch.dict(agent.os.environ,{'SSH_ORIGINAL_COMMAND':'mycyberai-lab-v1'}),patch.object(agent.os,'getuid',return_value=UID,create=True),patch.object(agent.os,'geteuid',return_value=UID,create=True),patch.object(agent.os,'getgroups',return_value=[],create=True),patch.object(agent.os,'umask'),patch.object(agent.Path,'read_text',return_value='CapEff:\t0000000000000000\n'),patch.object(agent,'dispatch') as dispatch:
            self.assertEqual(agent.main(),1)
            dispatch.assert_not_called()

    def test_exact_active_profile_and_volatile_counters(self):
        rules=guard.profile(UID)
        rules['nftables'].insert(0,{'metainfo':{'version':'fixture'}})
        rules['nftables'][1]['table']['handle']=1
        rules['nftables'][3]['rule']['expr'][-2]={'counter':{'packets':100,'bytes':9999}}
        self.assertEqual(guard.verify_state(policy(),rules,UID,GID,BOOT),digest(guard.profile(UID)))

    def test_missing_table_rules_or_query_state_rejects(self):
        for rules in ({'nftables':[]},{'nftables':guard.profile(UID)['nftables'][:-1]},{}):
            with self.subTest(rules=rules),self.assertRaises(guard.ContainmentError):guard.verify_state(policy(),rules,UID,GID,BOOT)

    def test_reboot_old_boot_even_with_rules_restored_rejects(self):
        with self.assertRaises(guard.ContainmentError):guard.verify_state(policy(),guard.profile(UID),UID,GID,str(uuid4()))
        with self.assertRaises(guard.ContainmentError):guard.verify_state(policy(),{'nftables':[]},UID,GID,str(uuid4()))

    def test_dynamic_uid_gid_changes_and_incorrect_rule_uid_reject(self):
        for uid,gid in ((UID+1,GID),(UID,GID+1)):
            with self.assertRaises(guard.ContainmentError):guard.verify_state(policy(),guard.profile(UID),uid,gid,BOOT)
        with self.assertRaises(guard.ContainmentError):guard.verify_state(policy(),guard.profile(UID+1),UID,GID,BOOT)

    def test_altered_priority_rule_order_accept_port_and_extra_chain_reject(self):
        for alteration in ('priority','order','drop','port','extra','flags'):
            rules=guard.profile(UID)
            if alteration=='priority':rules['nftables'][1]['chain']['prio']=-1
            if alteration=='order':rules['nftables'][2],rules['nftables'][4]=rules['nftables'][4],rules['nftables'][2]
            if alteration=='drop':rules['nftables'][4]['rule']['expr'][-1]={'accept':None}
            if alteration=='port':rules['nftables'][2]['rule']['expr'][5]['match']['right']=22
            if alteration=='extra':rules['nftables'].append({'chain':{'name':'bypass'}})
            if alteration=='flags':rules['nftables'][0]['table']['flags']=['dormant']
            with self.subTest(alteration=alteration),self.assertRaises(guard.ContainmentError):guard.verify_state(policy(),rules,UID,GID,BOOT)

    def test_missing_profile_and_modified_policy_fail(self):
        for value in ({'isolated_lab':True,'targets':{}},{**policy(),'containment':{**policy()['containment'],'profile':'unrestricted'}}):
            with self.assertRaises(guard.ContainmentError):guard.verify_state(value,guard.profile(UID),UID,GID,BOOT)

    def test_root_service_rejects_wrong_peer_or_changed_policy_and_unknown_operations(self):
        with patch.object(service,'identity',return_value=(UID,GID)),patch.object(service,'load_policy',return_value=policy()),patch.object(service,'read_nft') as nft:
            for payload,uid,gid in ((request(),UID+1,GID),(request(),UID,GID+1),({**request(),'policy_hash':'bad'},UID,GID),({'operation':'shell','command':'id'},UID,GID)):
                with self.assertRaises(ValueError):service.answer(payload,uid,gid)
            nft.assert_not_called()

    def test_root_service_queries_fresh_each_time_and_fails_on_lost_state(self):
        with patch.object(service,'identity',return_value=(UID,GID)),patch.object(service,'load_policy',return_value=policy()),patch.object(service.Path,'read_text',return_value=BOOT),patch.object(service,'read_nft',side_effect=[guard.profile(UID),{'nftables':[]}]) as nft:
            self.assertTrue(service.answer(request(),UID,GID)['ok'])
            with self.assertRaises(guard.ContainmentError):service.answer(request(),UID,GID)
            self.assertEqual(nft.call_count,2)

    def test_unavailable_nft_permission_timeout_and_invalid_json_fail_closed(self):
        for error in (PermissionError(),TimeoutError(),ValueError('invalid JSON')):
            with patch.object(service,'identity',return_value=(UID,GID)),patch.object(service,'load_policy',return_value=policy()),patch.object(service.Path,'read_text',return_value=BOOT),patch.object(service,'read_nft',side_effect=error):
                with self.assertRaises(type(error)):service.answer(request(),UID,GID)

    def test_dynamic_account_lookup_does_not_assume_uid_equals_gid(self):
        import sys
        pwd=Mock();pwd.getpwnam.return_value=SimpleNamespace(pw_uid=UID,pw_gid=GID)
        grp=Mock();grp.getgrnam.return_value=SimpleNamespace(gr_gid=GID)
        with patch.dict(sys.modules,{'pwd':pwd,'grp':grp}):self.assertEqual(guard.identity(),(UID,GID))
        pwd.getpwnam.assert_called_once_with('mycyberai_lab')
        grp.getgrnam.assert_called_once_with('mycyberai_lab')

    def test_client_rejects_unavailable_socket_before_any_tool(self):
        with patch.object(guard,'identity',return_value=(UID,GID)),patch.object(guard.Path,'read_text',return_value=BOOT),patch.object(guard.os,'getuid',return_value=UID,create=True),patch.object(guard.os,'geteuid',return_value=UID,create=True),patch.object(guard.os,'getgid',return_value=GID,create=True),patch.object(guard.os,'getegid',return_value=GID,create=True),patch.object(guard.Path,'lstat',side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):guard.check(policy())

    def test_execute_request_without_verified_containment_never_calls_process(self):
        target={'id':'owned','ip':'127.0.0.1','network':'127.0.0.1/32','declaration':'Owned isolated loopback fixture only','allowed_ports':[8765],'allowed_kinds':['tcp_ports'],'expires_at':time.time()+600,'status':'approved'}
        experiment={'kind':'tcp_ports','ports':[8765],'duration_seconds':10}
        plan={'run_id':str(uuid4()),'target':target,'experiment':experiment,'argv':nmap_argv(target,experiment)}
        payload={'operation':'execute','plan':plan,'approval':{'deadline':time.time()+10,'expires_at':time.time()+60,'plan_hash':digest(plan)}}
        value={**policy(),'targets':{'owned':target}}
        with patch.object(agent,'load_policy',return_value=value),patch.object(agent,'check_containment',side_effect=guard.ContainmentError('absent')),patch.object(agent,'execute_process') as execute,patch.object(agent,'write_record') as ledger:
            with self.assertRaises(guard.ContainmentError):agent.dispatch(payload)
            execute.assert_not_called();ledger.assert_not_called()

    def test_second_preexec_check_failure_prevents_fixture_tool_spawn(self):
        with patch('lab_runner.process.os.name','nt'),patch('lab_runner.process.subprocess.Popen') as spawn:
            result=execute_process(['fixture'],time.time()+3,lambda e:None,fixture=True,before_spawn=Mock(side_effect=guard.ContainmentError('lost')))
            # Windows fixture path executes the hook before Popen. Linux hook runs inside the child.
            spawn.assert_not_called();self.assertEqual(result['status'],'failed')

    def test_linux_preexec_hook_checks_after_limits_and_before_exec(self):
        calls=[]
        def spawn(*args,**kwargs):return kwargs['preexec_fn']()
        def refused():calls.append('check');raise guard.ContainmentError('lost before exec')
        with patch('lab_runner.process.process_controls'),patch('lab_runner.process.os.name','posix'),patch('lab_runner.process.limits',side_effect=lambda _:calls.append('limits')),patch('lab_runner.process.subprocess.Popen',side_effect=spawn):
            result=execute_process(['fixture'],time.time()+3,lambda e:None,before_spawn=refused)
        self.assertEqual(calls,['limits','check']);self.assertEqual(result['status'],'failed')

    def test_socket_protocol_requires_root_peer_fresh_nonce_and_exact_response(self):
        answer={'ok':True,'nonce':'a'*64,'policy_hash':digest(policy()),'uid':UID,'gid':GID,'boot_id':BOOT,'rules_hash':digest(guard.profile(UID))}
        directory=SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0)
        node=SimpleNamespace(st_mode=stat.S_IFSOCK|0o660,st_uid=0,st_gid=GID)
        for variant in ('valid','nonce','policy','boot','peer','rules'):
            reply=copy.deepcopy(answer)
            if variant in {'nonce','policy','boot','rules'}:reply[{'nonce':'nonce','policy':'policy_hash','boot':'boot_id','rules':'rules_hash'}[variant]]='incorrect'
            with self.subTest(variant=variant),patch.object(guard,'identity',return_value=(UID,GID)),patch.object(guard.Path,'read_text',return_value=BOOT),patch.object(guard.Path,'lstat',side_effect=[directory,node]),patch.object(guard.os,'getuid',return_value=UID,create=True),patch.object(guard.os,'geteuid',return_value=UID,create=True),patch.object(guard.os,'getgid',return_value=GID,create=True),patch.object(guard.os,'getegid',return_value=GID,create=True),patch.object(guard.secrets,'token_hex',return_value='a'*64),patch.object(guard.socket,'AF_UNIX',1,create=True),patch.object(guard.socket,'SO_PEERCRED',42,create=True),patch.object(guard.socket,'socket') as factory:
                connection=factory.return_value.__enter__.return_value
                connection.getsockopt.return_value=struct.pack('3i',12,UID if variant=='peer' else 0,GID)
                connection.recv.side_effect=[json.dumps(reply).encode(),b'']
                if variant=='valid':self.assertTrue(guard.check(policy())['ok'])
                else:
                    with self.assertRaises(guard.ContainmentError):guard.check(policy())

    def test_renderer_uses_dynamic_identity_and_restricts_target(self):
        from lab_runner.render_containment import render
        with patch('lab_runner.render_containment.identity',return_value=(UID,GID)),patch('lab_runner.render_containment.Path.read_text',return_value=BOOT):
            self.assertEqual(render('policy')['containment'],policy()['containment'])
            self.assertEqual(render('rules')['nftables'][0]['add']['table']['name'],guard.TABLE)
