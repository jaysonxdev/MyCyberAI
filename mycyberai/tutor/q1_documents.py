"""Strict bounded local Q1 JSON documents, not wire messages.
No native calls, admission, file I/O or mutation. Wire limits stay unchanged.
"""
import json
import math

MAX_DOCUMENT_BYTES=2*1024*1024

def decode_document(raw,limit=MAX_DOCUMENT_BYTES):
    if type(limit) is not int or not 0<limit<=MAX_DOCUMENT_BYTES:
        raise ValueError('Local document limit')
    if type(raw) is not bytes or not 0<len(raw)<=limit:
        raise ValueError('Local document bound')
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('Duplicate JSON key')
            result[key]=value
        return result
    def nonfinite(_):raise ValueError('Nonfinite JSON')
    def finite_float(value):
        parsed=float(value)
        if not math.isfinite(parsed):raise ValueError('Nonfinite JSON')
        return parsed
    return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=nonfinite,parse_float=finite_float)
