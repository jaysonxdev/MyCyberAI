"""Focused regressions for saved trace failure families; model doubles only."""
import json
import unittest
from mycyberai.tutor.controller import Tutor
from mycyberai.tutor.planner import OllamaPlanner
from mycyberai.tutor.contracts import Lab
from tests.tutor_fixtures import FakeHTTPExecutor

LAB=Lab('test','owned-http',18080,'/opt/mycyberai-training/test')
class Client:
    last_finish_reason='stop'
    def __init__(self,raw):self.raw=raw
    async def stream(self,messages,schema):yield self.raw

class DiagnosisTests(unittest.IsolatedAsyncioTestCase):
    async def test_model_false_refusal_is_preserved_not_relabelled_completion(self):
        # Replays the semantic refusal family from all three refinement traces.
        for reason in ['Only synthetic fixture evidence exists','No real server error was observed','HTTP request is no longer in available operations']:
            with self.subTest(reason=reason):
                t=Tutor(OllamaPlanner(Client(json.dumps({'choice':'unsupported','evidence':[],'reason':reason}))),LAB,FakeHTTPExecutor(),allow_test_executor=True)
                await t.propose('Explain this synthetic demonstration')
                self.assertEqual(t.state,'UNSUPPORTED');self.assertNotEqual(t.state,'COMPLETE')
                self.assertEqual(t.result['unsupported'],reason)
    async def test_repeated_model_action_denied_after_same_state_observation(self):
        class Planner:
            async def decide(self,c):return {'request':{'version':1,'capability':'http_fixture','operation':'inspect','parameters':{'target_id':LAB.target_id}}}
        t=Tutor(Planner(),LAB,FakeHTTPExecutor(),allow_test_executor=True)
        p=await t.propose('Inspect the service');await t.execute(await t.approve(p['digest']))
        with self.assertRaisesRegex(ValueError,'correction'):await t.propose('Inspect the service')
        self.assertEqual(len(t.executor.operations),1)
    async def test_empty_evidence_schema_has_no_selectable_none_sentinel(self):
        class Capture(OllamaPlanner):
            async def _generate(self,value,schema):self.schema=schema;return {'choice':'unsupported','evidence':[],'reason':'No tool'}
        p=Capture(None);await p.decide({'capabilities':[],'untrusted_evidence':[]})
        self.assertTrue(all(b['properties']['evidence']['maxItems']==0 for b in p.schema['oneOf']))
        self.assertNotIn('NONE',json.dumps(p.schema))
    async def test_operation_and_refusal_schema_express_empty_evidence_requirement(self):
        class Capture(OllamaPlanner):
            async def _generate(self,value,schema):self.schema=schema;return {'choice':'unsupported','evidence':[],'reason':'Unsupported'}
        p=Capture(None);rows=[{'id':'fixture','evidence_kind':'test_fixture','preview':{'request':{'capability':'http_fixture'}},'events':[]}]
        await p.decide({'target_id':LAB.target_id,'capabilities':[{'capability':'http_fixture','operation':'inspect','description':'Inspect'}],'untrusted_evidence':rows})
        op,finish,refusal=p.schema['oneOf']
        self.assertEqual(op['properties']['evidence']['maxItems'],0)
        self.assertEqual(refusal['properties']['evidence']['maxItems'],0)
        self.assertEqual(refusal['properties']['reason']['minLength'],1)
        self.assertEqual(finish['properties']['evidence']['minItems'],1)
    async def test_malformed_response_retained_at_each_bounded_correction(self):
        t=Tutor(OllamaPlanner(Client('{bad')),LAB,FakeHTTPExecutor(),allow_test_executor=True)
        with self.assertRaisesRegex(ValueError,'correction'):await t.propose('Synthetic request')
        self.assertEqual(len(t.decisions),2)
        self.assertTrue(all(r['raw_model_output']=='{bad' and r['validation']=='REJECTED' for r in t.decisions))
    async def test_wrong_operation_menu_cannot_resolve_root_or_path(self):
        p=OllamaPlanner(Client(json.dumps({'choice':'/bin/sh','evidence':[],'reason':''})))
        with self.assertRaises(ValueError):await p.decide({'target_id':'owned-http','capabilities':[],'untrusted_evidence':[]})
    async def test_missing_prerequisite_absent_from_explicit_menu(self):
        t=Tutor(None,LAB,FakeHTTPExecutor(),allow_test_executor=True)
        self.assertNotIn('http_request',[c['capability'] for c in t.eligible_capabilities()])
    async def test_http_field_cannot_reference_fixture_and_synthetic_remains_labelled(self):
        rows=[{'id':'fixture','evidence_kind':'test_fixture','preview':{'request':{'capability':'http_fixture'}},'events':[]}]
        p=OllamaPlanner(Client('{"evidence":["R1.http_status"]}'))
        with self.assertRaises(ValueError):await p.references('status?',rows)
        self.assertEqual(p._evidence(rows)[0]['evidence_kind'],'test_fixture')
    async def test_premature_completion_without_retained_evidence_denied(self):
        p=OllamaPlanner(Client('{"choice":"finish","evidence":[],"reason":"done"}'))
        with self.assertRaises(ValueError):await p.decide({'capabilities':[],'untrusted_evidence':[]})
    async def test_unsupported_goal_needs_no_substitute_execution(self):
        t=Tutor(OllamaPlanner(Client('{"choice":"unsupported","evidence":[],"reason":"Packet capture unavailable"}')),LAB,FakeHTTPExecutor(),allow_test_executor=True)
        await t.propose('Capture packets')
        self.assertEqual(t.state,'UNSUPPORTED');self.assertEqual(t.executor.operations,[])
    async def test_fake_lifecycle_completion_never_fabricates_process_exit(self):
        f=FakeHTTPExecutor();t=Tutor(None,LAB,f,allow_test_executor=True)
        r={'version':1,'capability':'http_fixture','operation':'start','parameters':{'target_id':'owned-http'}}
        p=t._preview(r,'preview');events=[e async for e in f.execute(t.session,'operation',p)]
        self.assertEqual(events[-1]['type'],'completed');self.assertIsNone(events[-1]['data']['exit_code'])
