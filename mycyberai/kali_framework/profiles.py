"""Reviewed profile declarations. Inventory or model text never registers execution."""
from dataclasses import dataclass
import re
from ..tutor.contracts import canonical,digest


@dataclass(frozen=True)
class Profile:
    id: str
    package: str
    kind: str
    argv: tuple
    explanation: str
    risk: str
    chunks: tuple = ()
    deadline_seconds: float = 3.0
    output_bytes: int = 4096

    @property
    def sha256(self):
        return digest({'id':self.id,'package':self.package,'kind':self.kind,'argv':list(self.argv),
                       'explanation':self.explanation,'risk':self.risk,'chunks':list(self.chunks),
                       'deadline_seconds':self.deadline_seconds,'output_bytes':self.output_bytes})


class Registry:
    def __init__(self,profiles=None):
        rows=tuple(profiles) if profiles is not None else (
          Profile('simulation.identity.v1','coreutils','synthetic',('<simulation:identity>',),
                  'Compare a sample worker identity with the intended lab identity. No OS command runs.',
                  'SIMULATION_ONLY',('SIMULATED worker identity: sample-lab-user\n','No actual UID or host was queried.\n')),
          Profile('simulation.output.v1','coreutils','synthetic',('<simulation:bounded-output>',),
                  'Observe bounded output, progress and cancellation without a child process.',
                  'SIMULATION_ONLY',tuple('SIMULATED output line '+str(i)+'\n' for i in range(12))),
          Profile('native.whoami.v1','coreutils','native',('/usr/bin/whoami',),
                  'Future local identity demonstration; native authority, executable identity and containment are unqualified.',
                  'NATIVE_BLOCKED'))
        self._profiles={}
        for profile in rows:
            if type(profile) is not Profile or not re.fullmatch('[a-z0-9_.-]{1,100}',profile.id):raise ValueError('Invalid reviewed profile')
            if profile.id in self._profiles or profile.kind not in {'native','synthetic'}:raise ValueError('Duplicate/invalid profile')
            if type(profile.deadline_seconds) not in (int,float) or not 0.1<=profile.deadline_seconds<=30 or type(profile.output_bytes) is not int or not 128<=profile.output_bytes<=65536:
                raise ValueError('Invalid profile budgets')
            if len(profile.chunks)>100 or any(type(c) is not str for c in profile.chunks):raise ValueError('Invalid simulation data')
            self._profiles[profile.id]=profile

    def get(self,ident):
        if type(ident) is not str or ident not in self._profiles:raise PermissionError('No reviewed execution profile')
        return self._profiles[ident]

    def list(self,package):
        return [{'id':p.id,'kind':p.kind,'argv':list(p.argv),'risk':p.risk,'sha256':p.sha256,
                 'execution_enabled':False,'description':p.explanation} for p in self._profiles.values() if p.package==package]

    def plan(self,ident,scope):
        profile=self.get(ident)
        if type(scope) is not dict or set(scope)!={'kind','id'} or type(scope['id']) is not str or not re.fullmatch('[a-zA-Z0-9_.-]{1,80}',scope['id']):
            raise ValueError('Exact demonstration scope required')
        wanted='synthetic_fixture' if profile.kind=='synthetic' else 'local_lab_unverified'
        if scope['kind']!=wanted:raise PermissionError('Target scope is not supported by this profile')
        return {'profile':profile.id,'profile_sha256':profile.sha256,'package':profile.package,
                'kind':profile.kind,'argv':list(profile.argv),'scope':scope,
                'deadline_seconds':profile.deadline_seconds,'output_bytes':profile.output_bytes,
                'risk':profile.risk,'expected_behavior':profile.explanation,
                'native_execution_enabled':False}
