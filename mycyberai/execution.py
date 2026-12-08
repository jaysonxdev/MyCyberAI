"""Future separate VM service contract. No commands or processes run here.
Require authenticated transport, explicit approval, typed allowlisted operations,
target scope checks, unprivileged VM identity, time/output limits, audit records,
and VM/network isolation. Never accept arbitrary shell strings. The web app must
not hold root credentials. This interface is deliberately not exposed as a route.
"""
from typing import Protocol
from pydantic import BaseModel, Field
class LabRequest(BaseModel):
    tool_id: str
    operation: str
    lab_id: str
    parameters: dict[str, str] = Field(default_factory=dict)
class LabExecutor(Protocol):
    async def execute(self, request: LabRequest) -> dict: ...
class DisabledExecutor:
    async def execute(self, request: LabRequest) -> dict:
        raise NotImplementedError('VM execution is disabled in v0.2')
