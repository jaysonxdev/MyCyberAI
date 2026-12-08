"""Shared structured protocol; no raw command operation exists."""
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator
PACKAGE=re.compile(r'[a-z0-9][a-z0-9+.-]{0,119}(?::[a-z0-9][a-z0-9-]{0,19})?\Z')
SLUG=re.compile(r'[a-z0-9][a-z0-9+.-]{0,119}\Z')
class ReadRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    operation: Literal['diagnostics','inventory','package','document']
    package: str | None=None
    document_id: str | None=Field(default=None,pattern=r'^[a-f0-9]{64}$')
    offset: int=Field(default=0,ge=0,le=100000)
    @field_validator('package')
    @classmethod
    def valid_package(cls,value):
        if value is not None and not PACKAGE.fullmatch(value):raise ValueError('Invalid package name')
        return value
    def wire(self):
        if self.operation in {'package','document'} and not self.package:raise ValueError('Package is required')
        if self.operation=='document' and not self.document_id:raise ValueError('Document ID is required')
        if self.operation not in {'inventory'} and self.offset:raise ValueError('Offset is only valid for inventory')
        if self.operation not in {'package','document'} and self.package:raise ValueError('Unexpected package')
        if self.operation!='document' and self.document_id:raise ValueError('Unexpected document ID')
        return self.model_dump(exclude_none=True)
