"""Pure task policy and fake-executor regressions; no native acceptance."""
import unittest
from mycyberai.tutor.controller import Tutor
from mycyberai.tutor.lifecycle import TaskLifecycle
from mycyberai.tutor.contracts import Lab
from tests.tutor_fixtures import FakeHTTPExecutor
from scripts.evaluate_qwen_tutor import ScenarioExecutor

LAB=Lab('fake','owned-http',18080,'/opt/mycyberai-training/test')
def request(cap,operation):return {'request':{'version':1,'capability':cap,'operation':operation,'parameters':{'target_id':LAB.target_id}}}

class Planner:
    def __init__(self,choose_last=False):self.choose_last=choose_last
    async def decide(self,c):
        self.context=c
        if c['task_progress']['mode']=='EXPLAIN':
            return {'finish':[r for group in c['task_progress']['matched_evidence'].values() for r in group]}
        choices=c['capabilities'];choice=choices[-1] if self.choose_last else choices[0]
        return request(choice['capability'],choice['operation'])

class LifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_false_unsupported_transition_gets_only_existing_bounded_correction(self):
        class FalseRefusal(Planner):
            calls=0
            async def decide(self,c):
                self.calls+=1
                if self.calls==1:return {'unsupported':'Fixture stopped; cannot do HTTP'}
                return await super().decide(c)
        p=FalseRefusal();f=FakeHTTPExecutor();t=Tutor(p,LAB,f,allow_test_executor=True,required_capabilities=('http_request',))
        await self.run_task(t)
        self.assertEqual(t.state,'COMPLETE');self.assertEqual(sum(d['validation']=='REJECTED' for d in t.decisions),1)
        self.assertEqual(f.operations,[('http_fixture','start'),('http_request','get')])
    async def test_repeated_false_refusal_fails_after_two_attempts_and_cleans(self):
        class FalseRefusal:
            calls=0
            async def decide(self,c):self.calls+=1;return {'unsupported':'Stopped fixture'}
        p=FalseRefusal();f=FakeHTTPExecutor();t=Tutor(p,LAB,f,allow_test_executor=True,required_capabilities=('http_request',))
        with self.assertRaisesRegex(ValueError,'correction'):await self.run_task(t)
        self.assertEqual(p.calls,2);self.assertEqual(f.operations,[]);self.assertEqual(t.cleanup_outcome,'CONFIRMED')
    async def run_task(self,t,goal='Any goal wording'):
        while t.state in {'PLANNING','OBSERVING'}:
            p=await t.propose(goal)
            if t.state!='AWAITING_APPROVAL':break
            await t.execute(await t.approve(p['digest']))

    async def test_model_chooses_operation_order_for_multiple_evidence_requirements(self):
        orders=[]
        for last in (False,True):
            f=FakeHTTPExecutor();t=Tutor(Planner(last),LAB,f,allow_test_executor=True,required_capabilities=('http_request','socket_observation'))
            await self.run_task(t)
            self.assertEqual(t.state,'COMPLETE');self.assertEqual(t.cleanup_outcome,'CONFIRMED');orders.append(f.operations)
            self.assertEqual(t.snapshot()['task_progress']['missing'],[])
        self.assertNotEqual(orders[0],orders[1])

    async def test_connection_refusal_requires_observation_before_retry_and_retains_failure(self):
        f=ScenarioExecutor('connection_failure_once');t=Tutor(Planner(),LAB,f,allow_test_executor=True,required_capabilities=('http_request',))
        await self.run_task(t)
        self.assertEqual(t.state,'COMPLETE')
        first=f.operations.index(('http_request','get'))
        self.assertIn(f.operations[first+1], [('http_fixture','inspect'),('socket_observation','owned_process')])
        self.assertTrue(any(e['type']=='exited' and e['data']['exit_code']==7 for r in t.evidence for e in r['events']))

    async def test_cannot_finish_with_fixture_state_or_argv_instead_of_required_http_status(self):
        f=FakeHTTPExecutor();p=Planner();t=Tutor(p,LAB,f,allow_test_executor=True,required_capabilities=('http_request',))
        a=await t.propose('Goal');await t.execute(await t.approve(a['digest']))
        a=await t.propose('Goal');row=await t.execute(await t.approve(a['digest']))
        progress=t.snapshot()['task_progress']
        with self.assertRaises(ValueError):TaskLifecycle(t.required_capabilities).validate_finish([{'evidence_id':row['id'],'field':'argv'}],progress)
        t.evidence[-1]['validated_completion']=False
        self.assertEqual(t.snapshot()['task_progress']['mode'],'COLLECT')
        t.evidence[-1]['validated_completion']=True
        t.evidence[-1]['truncated']=True
        self.assertEqual(t.snapshot()['task_progress']['mode'],'COLLECT');await t.cancel()

    async def test_explanation_failure_and_cancel_still_cleanup(self):
        class Bad(Planner):
            async def decide(self,c):
                if c['task_progress']['mode']=='EXPLAIN':raise TimeoutError('model unavailable')
                return await super().decide(c)
        for cancel in (False,True):
            f=FakeHTTPExecutor();t=Tutor(Bad(),LAB,f,allow_test_executor=True,required_capabilities=('http_request',))
            if cancel:
                a=await t.propose('Goal');await t.execute(await t.approve(a['digest']));await t.cancel()
                self.assertEqual(t.state,'CANCELLED')
            else:
                with self.assertRaises(TimeoutError):await self.run_task(t)
                self.assertEqual(t.state,'FAILED')
            self.assertEqual(t.cleanup_outcome,'CONFIRMED');self.assertFalse(f.running)

    async def test_declaration_does_not_depend_on_goal_wording_and_never_installs_tools(self):
        for goal in ['Explore a reply','Teach how our web service answers','arbitrary language']:
            f=FakeHTTPExecutor();t=Tutor(Planner(),LAB,f,allow_test_executor=True,required_capabilities=('http_request',))
            await self.run_task(t,goal);self.assertEqual(t.state,'COMPLETE')
            self.assertEqual(f.operations,[('http_fixture','start'),('http_request','get')])
