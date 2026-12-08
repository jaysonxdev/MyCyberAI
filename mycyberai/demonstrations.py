"""Fixed educational simulations only: no tool, SQL, browser or network execution."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

TOPICS = {
 'http': ('HTTP analysis', 'GET /training HTTP/1.1\nHost: training.invalid\nAccept: application/json', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"lesson":"http"}',
          'A client serializes a method, path, headers and optional body; a server routes the request and serializes a status, headers and body.',
          'Correlate method, path, status and request ID in access logs. A200 response alone does not prove authorization.',
          'Validate input and authorization at the server; set explicit content types and avoid logging secrets.'),
 'sqli': ('SQL injection', "GET /training/items?q=' OR 1=1 -- HTTP/1.1", 'SIMULATED query predicate changed; example returns all3 fictional items.',
          "Concatenating input into SQL can turn data into grammar. This example is a fixed string illustration; no database runs.",
          'Look for unusual query errors and abnormal result counts; pattern alerts alone have false positives.',
          'Use parameterized queries, such as SELECT name FROM items WHERE name = ? with a separately bound value; restrict DB privileges.'),
 'auth': ('Authentication and authorization', 'GET /training/orders/102 HTTP/1.1\nCookie: session=FICTIONAL', 'SIMULATED vulnerable result: another fictional user\'s order.',
          'Authentication establishes identity. Authorization must check ownership of every requested object; a logged-in session is insufficient.',
          'Correlate principal, object and decision; alert on repeated cross-owner access without exposing session tokens.',
          'Enforce server-side object ownership and deny by default. Return403 or404 according to the reviewed disclosure policy.'),
 'xss': ('Cross-site scripting', 'GET /training/search?q=<img src=x onerror=alert(1)> HTTP/1.1', 'SIMULATED unsafe sink would interpret markup; this panel shows inert text only.',
          'The browser parses HTML into nodes and event handlers. Untrusted input reaching an HTML sink can execute in the site origin.',
          'Inspect unsafe sinks, CSP reports and unexpected script execution. Input patterns alone cannot establish exploitation.',
          'Use textContent or contextual output encoding; avoid unsafe HTML sinks. Add a restrictive CSP as defense in depth.'),
 'traffic': ('Network traffic analysis', 'FICTIONAL trace: client:51000 -> server:8765 SYN\nserver:8765 -> client:51000 SYN,ACK\nclient -> server ACK', 'SIMULATED TCP handshake complete; no packet captured or transmitted.',
          'TCP establishes state with sequence/acknowledgement numbers before application data. A handshake proves reachability, not service security.',
          'Correlate flows, flags and timing; encrypted payload contents are not visible from headers alone.',
          'Limit exposure and egress, review anomalous connection patterns and capture only approved traffic with privacy controls.'),
 'permissions': ('Linux privilege boundaries', 'FICTIONAL: -rw-r----- root training /training/policy', 'SIMULATED owner may read/write; training group may read; others denied.',
          'The kernel evaluates credentials and permission checks. Mode bits are only part of the story: ACLs, capabilities, mounts and LSM policy can change access.',
          'Review ownership changes and denied access; distinguish a permission error from a complete isolation guarantee.',
          'Use least privilege, protected parents and explicit ACL/capability review; never use chmod777 as a repair shortcut.'),
 'incident': ('Defensive investigation', 'FICTIONAL log: request_id=demo-1 route=/training/order decision=deny\nFICTIONAL log: alert=ownership_violation count=3', 'SIMULATED hypothesis: repeated unauthorized object requests; attribution unresolved.',
          'Preserve evidence and timestamps, correlate independent sources, then test hypotheses. A single alert is not proof of compromise.',
          'Correlate request IDs, authorization decisions and alert provenance. Separate observations from inference.',
          'Contain through approved incident procedures, correct the authorization defect, verify denial and retain independent evidence.')
}

class Preview(BaseModel):
    model_config=ConfigDict(extra='forbid')
    topic: str=Field(max_length=32)
    step: int=Field(default=0,ge=0,le=3)
    level: Literal['beginner','intermediate','advanced']='beginner'
    depth: Literal['quick','deep','mastery']='deep'
    source: Literal['SIMULATED','RECORDED','LIVE']='SIMULATED'

def preview(req):
    if req.source!='SIMULATED':raise HTTPException(403,'LIVE is disabled; no authenticated recording is installed. No action performed.')
    if req.topic not in TOPICS:raise HTTPException(404,'Unknown demonstration')
    title,request,response,inside,detect,fix=TOPICS[req.topic]
    headings=['Observe the exchange','Inspect the mechanism','Detect the behavior','Apply and verify the defense']
    explanations=[inside,inside,detect,fix]
    detail=explanations[req.step]
    if req.level=='beginner':detail='In plain terms: '+detail
    elif req.level=='advanced':detail+=' Review trust boundaries, failure modes and independent evidence; this fixture does not establish runtime enforcement.'
    if req.depth!='quick':detail+=' Expected observation: compare the fictional request/result with the stated mechanism. No host or service was contacted.'
    if req.depth=='mastery':detail+=' Practice: describe a negative test and its expected denial, then consider false positives, incomplete evidence and alternative mitigations.'
    return {'topic':req.topic,'title':title,'step':req.step,'steps':4,'heading':headings[req.step],
            'source':'SIMULATED','execution_enabled':False,'explanation':detail,'request':request,'response':response,
            'terminal':'SIMULATED OUTPUT — not executed\n'+response,'detection':detect,'defense':fix}

def router():
    from .practical_demonstrations import (
        EXPERIMENTS,
        find_matching_experiment,
        propose_demonstration,
        execute_approved_demonstration,
        simplify_demonstration,
        _DEFAULT_EXECUTOR,
    )
    r=APIRouter(prefix='/api/demonstrations',tags=['demonstrations'])
    @r.get('')
    def catalog():return {'execution_enabled':False,'topics':[{'id':k,'title':v[0]} for k,v in TOPICS.items()]}
    @r.post('/preview')
    def show(req:Preview):return preview(req)

    @r.get('/practical/catalog')
    def practical_catalog():
        return {
            'execution_enabled': False,
            'experiments': [
                {
                    'id': exp['id'],
                    'title': exp['title'],
                    'category': exp['category'],
                    'objective': exp['objective'],
                }
                for exp in EXPERIMENTS.values()
            ]
        }

    @r.post('/practical/propose')
    def practical_propose(req: dict):
        exp_id = req.get('experiment_id')
        if not exp_id and req.get('query'):
            matched = find_matching_experiment(req['query'])
            if matched:
                exp_id = matched['id']
        if not exp_id or exp_id not in EXPERIMENTS:
            raise HTTPException(404, f'Unknown or unspecified experiment: {exp_id}')
        return propose_demonstration(exp_id)

    @r.post('/practical/execute')
    def practical_execute(req: dict):
        exp_id = req.get('experiment_id')
        token = req.get('approval_token')
        if not exp_id or exp_id not in EXPERIMENTS:
            raise HTTPException(404, f'Unknown experiment: {exp_id}')
        if not token:
            raise HTTPException(400, 'Explicit approval_token required')
        try:
            return execute_approved_demonstration(exp_id, token)
        except PermissionError as exc:
            raise HTTPException(403, str(exc))

    @r.post('/practical/simplify')
    def practical_simplify(req: dict):
        exp_id = req.get('experiment_id')
        if not exp_id or exp_id not in EXPERIMENTS:
            raise HTTPException(404, f'Unknown experiment: {exp_id}')
        return {'experiment_id': exp_id, 'simplified_summary': simplify_demonstration(exp_id)}

    @r.post('/practical/emergency_stop')
    def practical_emergency_stop(req: dict):
        engage = bool(req.get('engage', True))
        if engage:
            return _DEFAULT_EXECUTOR.engage_stop()
        else:
            return _DEFAULT_EXECUTOR.release_stop()

    return r
