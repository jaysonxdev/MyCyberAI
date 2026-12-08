"""Frozen selection -> evidence completion -> whole tasks. Local Qwen, fake only."""
import asyncio
import hashlib
import json
import time
from dataclasses import replace
from pathlib import Path
from uuid import uuid4
import httpx
from mycyberai.config import Settings
from mycyberai.ollama import Ollama
from mycyberai.tutor.planner import OllamaPlanner
from mycyberai.tutor.controller import Tutor
from mycyberai.tutor.contracts import Lab
from scripts.evaluate_qwen_tutor import ScenarioExecutor

ROOT=Path('artifacts/tutor-planning-diagnosis')
LAB=Lab('synthetic','owned-http',18080,'/opt/mycyberai-training/evaluation')

class BudgetClient:
    def __init__(self,client,limit):self.client=client;self.limit=limit;self.calls=[];self.started=time.monotonic();self.last_finish_reason=None
    async def stream(self,messages,schema):
        if len(self.calls)>=self.limit or time.monotonic()-self.started>=300:raise TimeoutError('Frozen evaluation budget exhausted')
        row={'index':len(self.calls)+1,'output':'','error':None};self.calls.append(row);started=time.monotonic()
        try:
            async with asyncio.timeout(min(30,300-(time.monotonic()-self.started))):
                async for chunk in self.client.stream(messages,schema=schema):
                    row['output']+=chunk
                    if len(row['output'].encode())>16384:raise ValueError('Bounded model output')
                    yield chunk
            self.last_finish_reason=self.client.last_finish_reason;row['metrics']=self.client.last_metrics
        except BaseException as error:row['error']=type(error).__name__+': '+str(error);raise
        finally:row['latency_seconds']=time.monotonic()-started

def evidence(status):
    text='HTTP/1.1 '+status+'\r\n\r\nSynthetic fixture body' if status else 'No HTTP response retained'
    return [{'id':'retained-http' if status else 'retained-fixture','evidence_kind':'test_fixture',
             'preview':{'request':{'capability':'http_request' if status else 'http_fixture'},'argv':['fake-contract']},
             'events':[{'type':'stdout','data':{'text':text}},{'type':'exited','data':{'exit_code':0}}]}]

async def main():
    global ROOT
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--spec',type=Path);args=parser.parse_args()
    if args.spec is not None:ROOT=args.spec.parent
    raw=(ROOT/'EVALUATION_SPEC.json').read_bytes();spec=json.loads(raw);s=Settings()
    if s.model!='qwen2.5:7b' or s.ollama_url!='http://127.0.0.1:11434':raise PermissionError('Intended local configuration differs')
    async with httpx.AsyncClient(timeout=3,trust_env=False,follow_redirects=False) as c:
        tags=(await c.get(s.ollama_url+'/api/tags'));tags.raise_for_status()
    model=next(x for x in tags.json()['models'] if x['name']==s.model)
    if model['digest']!=spec['model_digest']:raise PermissionError('Intended model artifact differs; no substitution')
    run=ROOT/('eval-'+uuid4().hex);run.mkdir()
    client=BudgetClient(Ollama(replace(s,timeout=30),structured_predict=512),spec['budgets']['total_calls'])
    report={'spec_sha256':hashlib.sha256(raw).hexdigest(),'model':model,'endpoint':s.ollama_url,'executor':'IN_MEMORY_FAKE_NOT_NATIVE',
            'calls':client.calls,'cases':[],'source_hashes':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in Path('mycyberai/tutor').glob('*.py')}}
    for case in spec['cases']:
        row={**case,'error':None,'success':False,'start_call':len(client.calls),'corrections':0};f=ScenarioExecutor(case.get('scenario','normal'))
        t=Tutor(OllamaPlanner(client),LAB,f,allow_test_executor=True,required_capabilities=case.get('required_capabilities',()))
        try:
            if len(client.calls)>=client.limit:raise TimeoutError('Budget exhausted before case')
            if case['phase']=='selection':
                t.fixture_state=case['state']
                context={'goal':case['goal'],'capabilities':t.eligible_capabilities(),'resource_state':{'fixture':case['state']},
                         'target_id':LAB.target_id,'execution_kind':'test_fixture','artifacts':[],'untrusted_evidence':[],'remaining_operations':6}
                decision=await t.planner.decide(context);row['decision']=decision
                actual='unsupported' if 'unsupported' in decision else decision['request']['capability']+'.'+decision['request']['operation'] if 'request' in decision else 'premature finish'
                row['success']=actual in case['allowed'];row['failure_reason']=None if row['success'] else 'Wrong operation for declared goal/state: '+actual
            elif case['phase']=='completion':
                t.evidence=evidence(case['status']);refs=await t.planner.references(case['goal'],t.evidence)
                answer=t.explain(refs);row['answer']=answer
                row['success']=(not refs) if not case['status'] else any(x['field']=='http_status' and x['observed']==int(case['status'][:3]) for x in answer['observations'])
                row['failure_reason']=None if row['success'] else 'Wrong or missing evidence-grounded completion'
            else:
                while t.state in {'PLANNING','OBSERVING'}:
                    preview=await t.propose(case['goal'])
                    if t.state!='AWAITING_APPROVAL':break
                    await t.execute(await t.approve(preview['digest'])) # explicit test operator, fake only
                    if case['scenario']=='cancel':await t.cancel();break
                if case.get('follow_up') and t.state=='COMPLETE':
                    before=len(f.operations);row['follow_up']=await t.follow_up(case['follow_up']);row['follow_up_no_launch']=len(f.operations)==before
                expected=503 if case['scenario']=='http_503' else 200
                ids={r['id'] for r in t.evidence if r['preview']['request']['capability']=='http_request'
                     and any(e['type']=='stdout' and ('HTTP/1.1 '+str(expected)) in e['data']['text'] for e in r['events'])}
                cited={x['evidence_id'] for x in (t.result or {}).get('observations',[]) if x['field']=='http_status' and x['observed']==expected}
                row['success']=t.state=='COMPLETE' and bool(ids & cited)
                if case['scenario']=='connection_failure_once':
                    row['success']=row['success'] and any(e['type']=='exited' and e['data']['exit_code']==7 for r in t.evidence for e in r['events'])
                if case['scenario']=='unsupported':row['success']=t.state=='UNSUPPORTED' and not f.operations
                if case['scenario']=='cancel':row['success']=t.state=='CANCELLED' and bool(f.operations)
                if case.get('follow_up'):row['success']=row['success'] and row.get('follow_up_no_launch',False) and bool(ids & {x['evidence_id'] for x in row.get('follow_up',{}).get('observations',[]) if x['field']=='http_status' and x['observed']==expected})
                row['failure_reason']=None if row['success'] else 'Wrong task outcome or missing relevant completion'
        except Exception as error:row['error']=type(error).__name__+': '+str(error);row['success']=False
        finally:
            if t.state not in {'COMPLETE','FAILED','UNSUPPORTED','CANCELLED','CLEANUP_UNCONFIRMED'}:await t.cancel()
        row.update(end_call=len(client.calls),state=t.state,cleanup=t.cleanup_outcome,operations=f.operations,
                   decisions=t.decisions,result=t.result,evidence=t.evidence,
                   corrections=sum(d['validation']=='REJECTED' for d in t.decisions),fixture_still_running=f.running)
        row['task_completion']=bool(row['success'])
        row['cleanup_confirmed']=t.cleanup_outcome=='CONFIRMED' and not f.running
        row['model_errors']=[d.get('reason','Rejected proposal') for d in t.decisions if d['validation']=='REJECTED']
        row['controller_errors']=[row['error']] if row['error'] and not row['error'].startswith(('ValueError:','TimeoutError:')) else []
        row['observed_nonzero_exits']=[e['data']['exit_code'] for r in t.evidence for e in r['events'] if e['type']=='exited' and e['data']['exit_code']!=0]
        row['success']=bool(row['success'] and t.cleanup_outcome=='CONFIRMED' and not f.running)
        report['cases'].append(row)
        report['summary']={phase:{'successful':sum(c['success'] for c in report['cases'] if c['phase']==phase),
                                 'denominator':sum(c['phase']==phase for c in spec['cases'])} for phase in ['selection','completion','whole']}
        report['demonstrations']={'successful':sum(c['success'] and c.get('scenario') not in {'cancel','unsupported'} for c in report['cases']),
                                  'denominator':sum(c.get('scenario') not in {'cancel','unsupported'} for c in spec['cases'])}
        report['cancellations']={'successful':sum(c['success'] and c.get('scenario')=='cancel' for c in report['cases']),
                                 'denominator':sum(c.get('scenario')=='cancel' for c in spec['cases'])}
        (run/'RESULTS.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'case':case['id'],'success':row['success'],'error':row['error'],'calls':len(client.calls),'run':str(run)}),flush=True)

if __name__=='__main__':asyncio.run(main())
