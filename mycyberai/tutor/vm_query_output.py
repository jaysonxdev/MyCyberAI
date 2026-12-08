"""Offline output classifier for a future reviewed collector revision.

Not wired into the pinned collector. No native queries or encoding fallback.
"""
import hashlib
import json


def parse_command_line_output(stdout, stderr, returncode):
    facts={'stdout_bytes':len(stdout),'stderr_bytes':len(stderr),
           'stdout_sha256':hashlib.sha256(stdout).hexdigest(),
           'stderr_sha256':hashlib.sha256(stderr).hexdigest(),
           'returncode':returncode}
    if returncode!=0 or stderr:return None,{**facts,'status':'QUERY_FAILED_OR_UNCERTAIN'}
    if not stdout.strip():return None,{**facts,'status':'EMPTY_OUTPUT'}
    if len(stdout)>131072:return None,{**facts,'status':'OUTPUT_BOUND'}
    try:
        value=json.loads(stdout.decode('utf-8-sig'))
    except (UnicodeDecodeError,json.JSONDecodeError):
        return None,{**facts,'status':'INVALID_UTF8_JSON'}
    if type(value) is not str or not value or len(value)>32768 or '\x00' in value:
        return None,{**facts,'status':'COMMAND_LINE_MISSING_OR_INVALID'}
    return value,{**facts,'status':'PARSED_NOT_IDENTITY_ACCEPTANCE'}
