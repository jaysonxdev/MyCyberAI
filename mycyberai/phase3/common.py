"""Shared labels, caps and helpers for Phase 3. Pure functions; no I/O."""
import hashlib
import json
import re
import unicodedata

SIMULATED = 'SIMULATED'
OBSERVED = 'OBSERVED'
HEURISTIC = 'HEURISTIC'
LABEL_MEANING = {
    SIMULATED: 'Produced by a seeded synthetic generator and a toy rule. It says nothing about a real system.',
    OBSERVED: 'Recorded locally from something that happened in this app (a local file ingested, a quiz answer the server checked, a lesson view). '
              'Observed is not verified and not mastery.',
    HEURISTIC: 'Computed by a keyword or overlap rule. It can be wrong and is never proof.',
}
SAFE_ID = re.compile(r'^[a-z0-9][a-z0-9_-]{0,47}$')
_WORD = re.compile(r'[a-z0-9]+')


def sha256_hex(data):
    return hashlib.sha256(data.encode('utf-8') if isinstance(data, str) else data).hexdigest()


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def canonical_hash(obj):
    return sha256_hex(canonical_json(obj))


def normalize_text(text):
    """Lower-case, NFKC, alphanumeric words joined by single spaces (used for exact and near duplicate detection)."""
    return ' '.join(_WORD.findall(unicodedata.normalize('NFKC', text or '').casefold()))


def clip(text, limit):
    text = ' '.join((text or '').split())
    return text if len(text) <= limit else text[:limit - 3] + '...'


def closed(payload, label=None):
    """Every Phase 3 payload states what it is not."""
    payload.update(graded=False, mastery_claimed=False, execution_enabled=False, native_execution=False, q1='BLOCKED', phase='phase3')
    if label:
        payload['label'] = label
    return payload