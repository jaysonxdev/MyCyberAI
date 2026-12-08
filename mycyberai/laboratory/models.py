from typing import Literal
from pydantic import BaseModel,ConfigDict,Field,FiniteFloat,StrictInt,model_validator
from lab_runner.protocol import address,ports,spec,KINDS
class Strict(BaseModel):model_config=ConfigDict(extra='forbid')
class TargetCreate(Strict):
    id:str=Field(pattern=r'^[a-z][a-z0-9_-]{2,39}$')
    ip:str
    network:str
    declaration:str=Field(min_length=20,max_length=1000)
    allowed_kinds:list[Literal['host_discovery','tcp_ports']]=Field(min_length=1,max_length=2)
    allowed_ports:list[StrictInt]=Field(min_length=1,max_length=16)
    expires_at:FiniteFloat
    @model_validator(mode='after')
    def validate_scope(self):
        self.ip,self.network=address(self.ip,self.network);self.allowed_ports=ports(self.allowed_ports)
        if len(set(self.allowed_kinds))!=len(self.allowed_kinds):raise ValueError('Duplicate experiment types')
        return self
class Experiment(Strict):
    kind:Literal['host_discovery','tcp_ports']
    ports:list[StrictInt]=Field(default_factory=lambda:[80,443])
    duration_seconds:StrictInt=Field(default=20,ge=1,le=60)
    @model_validator(mode='after')
    def validate_options(self):
        self.ports=spec(self.model_dump())['ports'];return self
class Proposal(Experiment):
    target_id:str=Field(pattern=r'^[a-z][a-z0-9_-]{2,39}$')
    @model_validator(mode='after')
    def validate_options(self):
        self.ports=spec({'kind':self.kind,'ports':self.ports,'duration_seconds':self.duration_seconds})['ports'];return self
    def experiment(self):return {'kind':self.kind,'ports':self.ports,'duration_seconds':self.duration_seconds}
class Approval(Strict):
    plan_hash:str=Field(pattern=r'^[a-f0-9]{64}$')
    confirmation:Literal['APPROVE']
class TargetApproval(Strict):confirmation:Literal['AUTHORIZE TARGET']
class CaptureRequest(Strict):
    interface:str=Field(pattern=r'^[A-Za-z0-9_.-]{1,15}$')
    target_id:str=Field(pattern=r'^[a-z][a-z0-9_-]{2,39}$')
    duration_seconds:int=Field(default=10,ge=1,le=30)
    max_packets:int=Field(default=100,ge=1,le=500)
    max_bytes:int=Field(default=1048576,ge=65536,le=2097152)
    @model_validator(mode='after')
    def no_any(self):
        if self.interface=='any':raise ValueError('An explicit isolated interface is required')
        return self
