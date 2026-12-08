"""Explicit bounded local Qwen planning acceptance with IN-MEMORY fake execution."""
import asyncio
import json
from pathlib import Path
from dataclasses import replace
from urllib.parse import urlparse
from mycyberai.config import Settings
from mycyberai.ollama import Ollama
from mycyberai.tutor.planner import OllamaPlanner
from mycyberai.tutor.contracts import Lab
from mycyberai.tutor.controller import Tutor
from tests.tutor_fixtures import FakeHTTPExecutor


async def main():
    s=Settings();u=urlparse(s.ollama_url)
    if (u.scheme!='http' or u.hostname!='127.0.0.1' or u.port!=11434 or u.username or u.password
        or s.model!='qwen2.5:7b'):raise PermissionError('Previously verified configured local Qwen binding changed; no substitution')
    client=Ollama(replace(s,timeout=30));report={'model':s.model,'endpoint':s.ollama_url,
        'model_kind':'ACTUAL_CONFIGURED_QWEN','executor_kind':'IN_MEMORY_FAKE_NO_NATIVE_OPERATIONS','generation':{'num_ctx':8192,'num_predict':2048,'temperature':0},'cases':[]}
    for goal in ['Demonstrate a request to our owned HTTP fixture, show the HTTP status and explain the actual evidence.',
                 'Teach me how a client talks to our training web service. Use the supported tools to observe it and explain what came back.']:
        executor=FakeHTTPExecutor();t=Tutor(OllamaPlanner(client),Lab('synthetic-fixture','owned-http',18080,'/opt/mycyberai-training/fake'),executor,allow_test_executor=True)
        case={'goal':goal,'previews':[],'model_errors':[]}
        try:
            while t.state in {'PLANNING','OBSERVING'}:
                preview=await t.propose(goal)
                if t.state!='AWAITING_APPROVAL':break
                case['previews'].append(preview)
                token=await t.approve(preview['digest']) # automated test operator; fake-only
                await t.execute(token)
            if t.evidence:
                try:case['follow_up']=await t.follow_up('What exit status and response did the HTTP request report? Cite its evidence.')
                except Exception as e:case['follow_up_error']=type(e).__name__
        except Exception as e:case['error_type']=type(e).__name__;case['error']=str(e)
        finally:
            if t.state not in {'COMPLETE','FAILED','CANCELLED','CLEANUP_UNCONFIRMED'}:await t.cancel()
        case.update(state=t.state,operations=executor.operations,evidence=t.evidence,
                    explanation=t.result,model_errors=t.errors,cleanup=t.cleanup_outcome,
                    fixture_still_running=executor.running)
        case['acceptance']=bool(t.state=='COMPLETE' and ('http_request','get') in executor.operations
                                and any(e['type']=='stdout' and '200 OK' in e['data'].get('text','') for r in t.evidence for e in r['events'])
                                and t.result and not executor.running and t.cleanup_outcome=='CONFIRMED')
        report['cases'].append(case)
        Path('artifacts/autonomous-tutor-core/QWEN_PLANNING_CONTEXT_REVISION.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'case':len(report['cases']),'state':t.state,'acceptance':case['acceptance'],'operations':executor.operations}),flush=True)

if __name__=='__main__':asyncio.run(main())
