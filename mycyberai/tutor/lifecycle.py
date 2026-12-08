"""Pure capability/evidence lifecycle. No lesson names, command sequences or I/O."""
import re

# Capability contracts declare evidence and resource prerequisites. New tools
# extend this metadata; learning-goal wording never chooses a command.
EVIDENCE_REQUIREMENTS={
    'system_identity':{'operation':'whoami','field':'stdout','resource':None},
    'http_request':{'operation':'get','field':'http_status','resource':('fixture','ready')},
    'socket_observation':{'operation':'listeners','field':'stdout','resource':('fixture','ready')},
}
RESOURCE_OPERATIONS={
    ('http_fixture','start'):{'requires':('fixture','stopped'),'provides':('fixture','ready')},
    ('http_fixture','inspect'):{'observes':'fixture'},
    ('socket_observation','owned_process'):{'observes':'fixture'},
}

class TaskLifecycle:
    def __init__(self,requirements):
        if not isinstance(requirements,(list,tuple)) or len(requirements)>3 or any(type(x) is not str for x in requirements):
            raise ValueError('Bounded declared task requirements required')
        self.requirements=tuple(sorted(set(requirements)))

    def describe(self,evidence,fixture_state):
        matched={};attempts={}
        for row in evidence:
            r=row['preview']['request'];cap=r['capability'];attempts[cap]=attempts.get(cap,0)+1
            rule=EVIDENCE_REQUIREMENTS.get(cap)
            if not rule or r.get('operation')!=rule['operation'] or row.get('truncated') or row.get('validated_completion') is not True:continue
            events=row['events']
            if not events or events[-1]['type']!='exited' or events[-1]['data'].get('exit_code')!=0:continue
            text=''.join(e['data']['text'] for e in events if e['type']=='stdout')
            if any(e['data'].get('truncated') for e in events):continue
            if rule['field']=='http_status' and not re.match(r'HTTP/(?:1\.[01]|2|3) [1-5][0-9]{2}(?:[ \r\n]|$)',text):continue
            if rule['field']=='stdout' and not text.strip():continue
            matched.setdefault(cap,[]).append({'evidence_id':row['id'],'field':rule['field']})
        missing=[c for c in self.requirements if c not in matched]
        unsupported=[c for c in self.requirements if c not in EVIDENCE_REQUIREMENTS]
        mode='UNSCOPED' if not self.requirements else 'UNSUPPORTED' if unsupported else 'COLLECT' if missing else 'EXPLAIN'
        return {'version':1,'mode':mode,'requirements':list(self.requirements),'missing':missing,'unsupported':unsupported,
                'resources':{'fixture':fixture_state},'matched_evidence':matched,'attempts':attempts,
                'evidence_count':len(evidence),'cleanup':'Unconditional; independent of task or model success'}

    def available(self,registry,progress):
        if progress['mode']!='COLLECT':return []
        resources=progress['resources'];keys=set()
        for cap in progress['missing']:
            goal=EVIDENCE_REQUIREMENTS[cap]
            if goal['resource'] is None:
                keys.add((cap,goal['operation']));continue
            resource,wanted=goal['resource'];actual=resources[resource]
            if actual==wanted:keys.add((cap,goal['operation']));continue
            for key,rule in RESOURCE_OPERATIONS.items():
                if actual=='unknown' and rule.get('observes')==resource:keys.add(key)
                if rule.get('provides')==(resource,wanted) and rule.get('requires')==(resource,actual):keys.add(key)
        return [c for c in registry if (c['capability'],c['operation']) in keys]

    def validate_finish(self,references,progress):
        if progress['mode']=='UNSCOPED':return
        if progress['mode']!='EXPLAIN':raise ValueError('Declared task evidence is incomplete')
        for cap in self.requirements:
            if not any(r in references for r in progress['matched_evidence'][cap]):
                raise ValueError('Completion must cite qualifying evidence for every declared requirement')
