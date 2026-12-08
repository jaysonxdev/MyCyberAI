"""Offline document ingestion for the Research Intelligence Engine (Phase 3, stage 1).

Only files listed in the samples folder's manifest.json (id, file name, SHA-256 of the line-ending-normalised text) can be read.
A caller names a document by its id or its manifest file name; it never supplies a path. Everything that could escape the folder
(separators, '..', absolute or drive paths, symlinks, anything that resolves elsewhere, hash mismatch, huge or binary files) is refused.

Chunks keep source references (document id, section, line span, hashes). Duplicates are found by exact hash and by word-shingle Jaccard.
Topic classification is a keyword taxonomy: a HEURISTIC, documented as such. No network, no process, no model.
"""
import json
import re
import stat
from pathlib import Path

from .common import SAFE_ID, normalize_text, sha256_hex

MANIFEST_NAME = 'manifest.json'
MANIFEST_SCHEMA = 1
MAX_MANIFEST_BYTES = 65536
MAX_MANIFEST_DOCS = 50
MAX_DOC_BYTES = 65536
MAX_LINES = 2000
MAX_LINE_CHARS = 2000
MAX_CHUNK_CHARS = 1200
SHINGLE_WORDS = 5
NEAR_DUPLICATE_THRESHOLD = 0.8
FILE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(?:md|txt)$')
_HEX64 = re.compile(r'^[0-9a-f]{64}$')
_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')


class IngestRefused(Exception):
    """A document or manifest was refused. `code` is a stable identifier; nothing was read past the refusal."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def refuse(code, message):
    raise IngestRefused(code, message)


def content_hash(text):
    """SHA-256 of the UTF-8 text with line endings normalised to LF (so a CRLF checkout hashes the same)."""
    return sha256_hex(text.replace('\r\n', '\n').replace('\r', '\n'))


def _root(samples_dir):
    try:
        root = Path(samples_dir).resolve(strict=True)
    except (FileNotFoundError, OSError):
        refuse('samples_missing', 'The approved samples folder does not exist.')
    if not root.is_dir():
        refuse('samples_missing', 'The approved samples folder does not exist.')
    return root


def load_manifest(samples_dir):
    """Validated manifest: {doc_id: {doc_id, file, sha256, title}} in manifest order."""
    root = _root(samples_dir)
    path = root / MANIFEST_NAME
    if path.is_symlink():
        refuse('symlink', 'The manifest may not be a symbolic link.')
    try:
        info = path.stat()
    except OSError:
        refuse('manifest_missing', 'The manifest is missing.')
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
        refuse('manifest_invalid', 'The manifest is not a regular file or is too large.')
    with open(path, 'rb') as handle:
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        refuse('manifest_invalid', 'The manifest is too large.')
    try:
        data = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        refuse('manifest_invalid', 'The manifest is not valid UTF-8 JSON.')
    if not isinstance(data, dict) or data.get('schema') != MANIFEST_SCHEMA or not isinstance(data.get('documents'), list):
        refuse('manifest_invalid', 'The manifest has the wrong shape.')
    if len(data['documents']) > MAX_MANIFEST_DOCS:
        refuse('manifest_invalid', 'The manifest lists too many documents.')
    out, files = {}, set()
    for entry in data['documents']:
        if not isinstance(entry, dict) or set(entry) != {'doc_id', 'file', 'sha256', 'title'}:
            refuse('manifest_invalid', 'A manifest entry has the wrong fields.')
        doc_id, name, digest, title = (entry[k] for k in ('doc_id', 'file', 'sha256', 'title'))
        if not all(isinstance(v, str) for v in (doc_id, name, digest, title)):
            refuse('manifest_invalid', 'A manifest entry has a non-text field.')
        if not SAFE_ID.match(doc_id) or not FILE_RE.match(name) or not _HEX64.match(digest) or not 1 <= len(title) <= 120 or _CONTROL.search(title):
            refuse('manifest_invalid', 'A manifest entry has an invalid value.')
        if doc_id in out or name in files:
            refuse('manifest_invalid', 'A manifest id or file name is listed twice.')
        out[doc_id] = {'doc_id': doc_id, 'file': name, 'sha256': digest, 'title': title}
        files.add(name)
    return out


def entry_for(manifest, ident):
    """The manifest entry for a document id or a manifest file name. Anything shaped like a path is refused outright."""
    if not isinstance(ident, str) or not ident or len(ident) > 128:
        refuse('bad_identifier', 'Name an approved document by its id.')
    if any(c in ident for c in '/\\:\x00') or '..' in ident or ident.startswith('.') or ident != ident.strip():
        refuse('path_not_allowed', 'Paths are not accepted. Name an approved document by its id.')
    if ident in manifest:
        return manifest[ident]
    for entry in manifest.values():
        if entry['file'] == ident:
            return entry
    refuse('not_approved', 'That document is not in the approved manifest.')


def read_approved(samples_dir, entry):
    """Read one approved file safely and return its normalised text. Refuses symlinks, outside paths, size, binary content, hash mismatch."""
    root = _root(samples_dir)
    if not FILE_RE.match(entry['file']):
        refuse('path_not_allowed', 'The manifest file name is not allowed.')
    path = root / entry['file']
    if path.is_symlink():
        refuse('symlink', 'Symbolic links are not ingested.')
    try:
        resolved = path.resolve(strict=True)
    except (FileNotFoundError, OSError):
        refuse('missing', 'The approved file is missing.')
    if resolved.parent != root:
        refuse('outside_samples', 'The file resolves outside the approved samples folder.')
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode):
        refuse('not_regular', 'Only regular files are ingested.')
    if info.st_size > MAX_DOC_BYTES:
        refuse('too_large', 'The file is larger than the size cap.')
    with open(resolved, 'rb') as handle:
        raw = handle.read(MAX_DOC_BYTES + 1)
    if len(raw) > MAX_DOC_BYTES:
        refuse('too_large', 'The file is larger than the size cap.')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        refuse('bad_text', 'The file is not valid UTF-8 text.')
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    if _CONTROL.search(text):
        refuse('bad_text', 'The file contains control characters.')
    if sha256_hex(text) != entry['sha256']:
        refuse('hash_mismatch', 'The file does not match the approved hash.')
    lines = text.split('\n')
    if len(lines) > MAX_LINES or any(len(line) > MAX_LINE_CHARS for line in lines):
        refuse('too_long', 'The file has too many lines or a line that is too long.')
    return text


def build_manifest_documents(samples_dir):
    """Developer helper: manifest entries for every .md/.txt file in the folder (reads only). Review the result before approving it."""
    root = _root(samples_dir)
    out = []
    for path in sorted(root.iterdir()):
        if path.is_file() and not path.is_symlink() and FILE_RE.match(path.name):
            text = path.read_bytes().decode('utf-8').replace('\r\n', '\n')
            title = next((ln.lstrip('# ').strip() for ln in text.split('\n') if ln.startswith('#')), path.stem)
            out.append({'doc_id': path.stem.lower().replace('.', '-')[:48], 'file': path.name, 'sha256': sha256_hex(text), 'title': title[:120]})
    return out


# ---- chunking with source references ----------------------------------------------------------------------------------------------
def chunk_document(doc_id, text):
    """Paragraph chunks: [{chunk_id, ord, section, line_start, line_end, text, chunk_sha256, norm_sha256}] (1-based inclusive line spans)."""
    lines = text.split('\n')
    chunks, section, buffer = [], '', []

    def emit(parts):
        body = '\n'.join(part for _, part in parts)
        if not body.strip():
            return
        n = len(chunks)
        chunks.append({'chunk_id': '%s:%03d' % (doc_id, n), 'ord': n, 'section': section, 'line_start': parts[0][0], 'line_end': parts[-1][0],
                       'text': body, 'chunk_sha256': sha256_hex(body), 'norm_sha256': sha256_hex(normalize_text(body))})

    def flush():
        nonlocal buffer
        group, size = [], 0
        for item in buffer:
            if group and size + len(item[1]) + 1 > MAX_CHUNK_CHARS:
                emit(group)
                group, size = [], 0
            group.append(item)
            size += len(item[1]) + 1
        if group:
            emit(group)
        buffer = []

    for number, line in enumerate(lines, 1):
        if line.startswith('#'):
            flush()
            section = line.lstrip('#').strip()[:120]
        elif not line.strip():
            flush()
        elif len(line) > MAX_CHUNK_CHARS:
            flush()
            for start in range(0, len(line), MAX_CHUNK_CHARS):  # a single very long line keeps its own line number
                emit([(number, line[start:start + MAX_CHUNK_CHARS])])
        else:
            buffer.append((number, line))
    flush()
    return chunks


# ---- duplicates --------------------------------------------------------------------------------------------------------------------
def shingles(text, size=SHINGLE_WORDS):
    words = normalize_text(text).split()
    if len(words) <= size:
        return {' '.join(words)} if words else set()
    return {' '.join(words[i:i + size]) for i in range(len(words) - size + 1)}


def jaccard(a, b):
    if not a and not b:
        return 1.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


# ---- topic taxonomy (HEURISTIC) ---------------------------------------------------------------------------------------------------
# topic id -> (title, keywords, tool-lesson ids from kali_curriculum.TRACK that study it)
TAXONOMY = {
    'network_scanning': ('Network scanning and ports', ('port', 'ports', 'scan', 'scanner', 'syn', 'half-open', 'service', 'listening', 'nmap', 'probe', 'open port'), ('nmap',)),
    'packet_analysis': ('Packets and protocols', ('packet', 'packets', 'handshake', 'tcp', 'ack', 'syn-ack', 'protocol', 'capture', 'wireshark', 'tshark', 'three-way'), ('wireshark',)),
    'detection_engineering': ('Detection rules and alerting', ('alert', 'threshold', 'false positive', 'precision', 'recall', 'detection', 'rule', 'false positive rate', 'tune'), ()),
    'malware_pattern_matching': ('Pattern matching rules', ('yara', 'pattern', 'patterns', 'match', 'condition', 'specificity', 'signature', 'false matches'), ('yara',)),
    'binary_analysis': ('Binary and string analysis', ('binary', 'strings', 'printable', 'bytes', 'section', 'firmware', 'binwalk', 'file name'), ('strings', 'binwalk')),
    'reverse_engineering': ('Reverse engineering', ('disassembler', 'decompiler', 'ghidra', 'function', 'assembly', 'reverse'), ('ghidra',)),
    'memory_forensics': ('Memory forensics', ('memory', 'dump', 'volatility', 'process list', 'forensics', 'artifact'), ('volatility',)),
    'hashing_integrity': ('Hashing and integrity', ('hash', 'digest', 'sha-256', 'sha256', 'md5', 'integrity', 'collision', 'checksum', 'fingerprint'), ()),
    'safety_ethics': ('Safety, authorization and ethics', ('authorization', 'authorized', 'ethics', 'consent', 'permission', 'legal'), ()),
}
TOPIC_METHOD = ('HEURISTIC keyword taxonomy: counts how many distinct taxonomy keywords appear. It ignores meaning, can mislabel a document and is never a '
                'judgement of quality or truth.')
MIN_TOPIC_HITS = 2


def classify_topic(text):
    """{topic, title, score, matched, confidence, runners_up, method, label}. 'unclassified' under MIN_TOPIC_HITS distinct keyword hits."""
    padded = ' ' + normalize_text(text).replace('-', ' ') + ' '
    scored = []
    for topic, (title, keywords, _tools) in TAXONOMY.items():
        hits = sorted({k for k in keywords if ' ' + k.replace('-', ' ') + ' ' in padded})
        scored.append((len(hits), topic, title, hits))
    scored.sort(key=lambda row: (-row[0], list(TAXONOMY).index(row[1])))
    best = scored[0]
    if best[0] < MIN_TOPIC_HITS:
        return {'topic': 'unclassified', 'title': 'Unclassified', 'score': best[0], 'matched': best[3], 'confidence': 'none', 'runners_up': [],
                'method': TOPIC_METHOD, 'label': 'HEURISTIC'}
    margin = best[0] - scored[1][0]
    confidence = 'high' if best[0] >= 7 and margin >= 2 else 'medium' if best[0] >= 4 and margin >= 1 else 'low'
    return {'topic': best[1], 'title': best[2], 'score': best[0], 'matched': best[3], 'confidence': confidence,
            'runners_up': [{'topic': r[1], 'score': r[0]} for r in scored[1:3] if r[0] >= MIN_TOPIC_HITS], 'method': TOPIC_METHOD, 'label': 'HEURISTIC'}


def topic_lessons(topic):
    """Tool-lesson ids that study a topic (empty for topics without a Kali lesson)."""
    return list(TAXONOMY[topic][2]) if topic in TAXONOMY else []