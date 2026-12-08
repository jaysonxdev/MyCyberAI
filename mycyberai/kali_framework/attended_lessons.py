"""Teaching lessons for the four attended read-only Kali tools.

Covers ``strings``, ``file``, ``sha256sum``, and ``exiftool`` at beginner,
intermediate, advanced, and simpler ``x.x`` levels, following the structure of
``mycyberai.curriculum_explanations`` and ``mycyberai.lesson_quiz``.

This module is teaching text and evidence formatting only. It does not start
a process, open a socket, sign an approval, or enable native execution. Demo
output is marked as coming from a real attended run ONLY when a valid completed
evidence record is present; otherwise it is explicitly labeled SIMULATED.
Pass summaries from a trusted evidence source. Summary validation does not
authenticate the source or verify ledger custody.
"""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

from .attended_payload import FIXTURES, PROFILES

STATUS = 'TEACHING_TEXT_ONLY'
TOOLS = ('strings', 'file', 'sha256sum', 'exiftool')
LEVELS = ('beginner', 'intermediate', 'advanced')
ALL_LEVELS = ('beginner', 'intermediate', 'advanced', 'x.x')
RESTARTS = frozenset({'x.x', 'simplify', 'explain again'})
EVIDENCE_FIELDS = ('status', 'exit_code', 'stdout_bytes', 'stdout_sha256')
MAX_STDOUT_BYTES = 4096
DEFAULT_EVIDENCE_DIR = (
    Path(__file__).resolve().parents[2]
    / 'docs'
    / 'arch-b-attended-readonly'
    / 'evidence'
)

_SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
_CHOICE_KEYS = ('a', 'b', 'c')

_EVIDENCE_FIELD_GUIDE = {
    'status': (
        'Terminal state of the attended run recorded in evidence.jsonl. '
        '"COMPLETED" means the systemd unit finished and descendant cleanup was '
        'verified; "CANCELLED", "REFUSED_OR_FAILED", or "CLEANUP_UNVERIFIED" '
        'mean the run did not complete cleanly.'
    ),
    'exit_code': (
        'Numeric return code captured from the systemd-run process. '
        '0 indicates normal completion; any non-zero code or None indicates an '
        'error, signal stop, or aborted launch.'
    ),
    'stdout_bytes': (
        'Number of tool stdout bytes accepted by ReadonlyDriver. '
        'Output exceeding the 4096-byte limit fails the run.'
    ),
    'stdout_sha256': (
        '64-character lowercase hex SHA-256 digest of the captured stdout '
        'bytes. The append-only ledger records this hash instead of raw host '
        'output so results can be verified without leaking host transcripts.'
    ),
}

_NOTICES = (
    'Reading a lesson or viewing evidence never runs a command or approves a tool.',
    'One owner approval (APPROVE <code>) covers at most one single-use command.',
    'Demo output is labeled REAL_ATTENDED_RUN only when valid completed evidence exists; otherwise it is SIMULATED.',
    'Q1 remains BLOCKED. Nothing here is graded or claims mastery.',
)

_SPECS = {
    'strings': {
        'order': 1,
        'title': 'GNU strings (attended read-only)',
        'profile_id': 'attended.readonly.strings.v1',
        'fixture': FIXTURES + 'harmless.txt',
        'repo_fixture': 'mycyberai/kali_framework/fixtures/harmless.txt',
        'profile_argv': ('/usr/bin/x86_64-linux-gnu-strings', '-a', FIXTURES + 'harmless.txt'),
        'runtime_argv': ('/usr/bin/x86_64-linux-gnu-strings', '-a', FIXTURES + 'harmless.txt'),
        'command': '/usr/bin/x86_64-linux-gnu-strings -a ' + FIXTURES + 'harmless.txt',
        'security_purpose': (
            'Extract printable ASCII character sequences from a file without '
            'executing it, enabling safe initial triage of binaries, artifacts, '
            'and embedded indicators such as URLs, filenames, or markers.'
        ),
        'tokens': (
            ('/usr/bin/x86_64-linux-gnu-strings', 'Pinned GNU strings binary verified by SHA-256 before execution.'),
            ('-a', 'Scan the entire file rather than limiting the search to initialized data sections.'),
            (FIXTURES + 'harmless.txt', 'Read-only, root-owned lab fixture inside the reviewed fixtures directory.'),
        ),
        'simulated_output': (
            'Harmless read-only inspection sample for MyCyberAI Architecture B attended tools.\n'
            'Author: MyCyberAI\n'
            'MYCYBERAI_READONLY_FIXTURE_OK'
        ),
        'simulated_lines': (
            ('Harmless read-only inspection sample for MyCyberAI Architecture B attended tools.', 'Simulated line matching the text header in harmless.txt.'),
            ('Author: MyCyberAI', 'Simulated attribution line; readable text alone does not verify authorship.'),
            ('MYCYBERAI_READONLY_FIXTURE_OK', 'Simulated marker string confirming the whole-file scan reached the end of the fixture.'),
        ),
        'beginner': {
            'analogy': 'Like reading labels printed on the outside of a sealed parcel without opening or running what is inside.',
            'do_not_conclude': (
                'Do not treat a readable string as proof of program behavior.',
                'Do not treat simulated preview lines as output from a live Kali VM run.',
            ),
        },
        'intermediate': {
            'how_to_read': (
                'Compare the exact attended command against the evidence record. '
                'Check status=="COMPLETED" and exit_code==0 first, then verify '
                'stdout_bytes is within the 4096-byte cap and compare stdout_sha256 '
                'against an expected digest.'
            ),
            'mistakes': (
                'Ignoring stdout_sha256 when evidence.jsonl omits raw stdout text.',
                'Assuming strings ran when status is SIMULATED_NOT_RUN or CANCELLED.',
            ),
        },
        'advanced': {
            'internals': (
                'attended_payload.py opens /usr/bin/x86_64-linux-gnu-strings with '
                'O_NOFOLLOW, checks root ownership and exact SHA-256 pin, verifies '
                'cgroup membership, NoNewPrivs, zero effective capabilities and '
                'socket denial, then calls execve on the '
                'verified file descriptor. ReadonlyDriver hashes stdout on the fly '
                'and aborts if stdout_bytes exceeds 4096.'
            ),
            'limits': (
                'Default strings scans only 7-bit printable sequences of length >= 4; '
                'UTF-16 wide strings (-e l/b), compressed payloads, or obfuscated '
                'bytes are missed, and stdout_sha256 proves byte identity rather than '
                'file safety.'
            ),
            'defender_context': (
                'Use strings as a non-executing static triage step, never as a verdict. '
                'In attended mode, a non-zero exit_code or CLEANUP_UNVERIFIED status '
                'invalidates reliance on the run.'
            ),
        },
        'xx_analogy': (
            'Think of strings like shining a flashlight on a sealed box to read '
            'any printed words without opening or turning anything on.'
        ),
    },
    'file': {
        'order': 2,
        'title': 'file (attended read-only)',
        'profile_id': 'attended.readonly.file.v1',
        'fixture': FIXTURES + 'harmless.txt',
        'repo_fixture': 'mycyberai/kali_framework/fixtures/harmless.txt',
        'profile_argv': ('/usr/bin/file', '-b', FIXTURES + 'harmless.txt'),
        'runtime_argv': ('/usr/bin/file', '-b', FIXTURES + 'harmless.txt'),
        'command': '/usr/bin/file -b ' + FIXTURES + 'harmless.txt',
        'security_purpose': (
            'Identify a file format from magic bytes and byte patterns rather than '
            'trusting its filename extension, helping analysts detect disguised '
            'executables, scripts, or archives before choosing deeper tools.'
        ),
        'tokens': (
            ('/usr/bin/file', 'Pinned file(1) binary verified by SHA-256 before execution.'),
            ('-b', 'Brief mode: omit the filename prefix from output so only the detected type is printed.'),
            (FIXTURES + 'harmless.txt', 'Read-only, root-owned text fixture inside the reviewed fixtures directory.'),
        ),
        'simulated_output': 'ASCII text',
        'simulated_lines': (
            ('ASCII text', 'Simulated brief output indicating plain 7-bit ASCII text without an ELF or PE header.'),
        ),
        'beginner': {
            'analogy': 'Like checking the contents of a bottle by reading its ingredients rather than trusting a sticker on the cap.',
            'do_not_conclude': (
                'Do not assume a file named .txt or .jpg actually matches that format without checking magic bytes.',
                'Do not mistake simulated output for a real attended run when no evidence file exists.',
            ),
        },
        'intermediate': {
            'how_to_read': (
                'With -b, file emits a short classification line. In the evidence '
                'record, confirm status=="COMPLETED" and exit_code==0, confirm '
                'stdout_bytes is small and non-zero, and use stdout_sha256 to verify '
                'the classification output matches a known expected digest.'
            ),
            'mistakes': (
                'Forgetting that -b omits the path from stdout (changing stdout_bytes and stdout_sha256).',
                'Treating "ASCII text" as proof that a script contains no harmful commands.',
            ),
        },
        'advanced': {
            'internals': (
                'The pinned /usr/bin/file ELF binary runs inside a network-isolated '
                'systemd unit under the dedicated nonlogin mycyberai-readonly-worker '
                'UID, with ReadonlyDriver streaming stdout through an in-memory '
                'SHA-256 hasher capped at 4096 bytes.'
            ),
            'limits': (
                'file relies on libmagic signatures and heuristics; polyglot files '
                'or crafted headers can mislead magic matching, and stdout_sha256 '
                'only attests to what /usr/bin/file printed on that run.'
            ),
            'defender_context': (
                'Defenders run file early to catch extension spoofing (for example, '
                'an ELF binary renamed to .txt) before selecting safe static parsers.'
            ),
        },
        'xx_analogy': (
            'Think of file like checking what a package really is instead of '
            'trusting the label written on the outside.'
        ),
    },
    'sha256sum': {
        'order': 3,
        'title': 'sha256sum (attended read-only)',
        'profile_id': 'attended.readonly.sha256sum.v1',
        'fixture': FIXTURES + 'harmless.txt',
        'repo_fixture': 'mycyberai/kali_framework/fixtures/harmless.txt',
        'profile_argv': ('/usr/bin/sha256sum', FIXTURES + 'harmless.txt'),
        'runtime_argv': ('/usr/bin/sha256sum', FIXTURES + 'harmless.txt'),
        'command': '/usr/bin/sha256sum ' + FIXTURES + 'harmless.txt',
        'security_purpose': (
            'Compute a cryptographic SHA-256 fingerprint of a file so analysts can '
            'verify artifact integrity, detect tampering, and correlate samples '
            'against known-good manifests or threat-intelligence hashes.'
        ),
        'tokens': (
            ('/usr/bin/sha256sum', 'Pinned GNU coreutils sha256sum binary verified by SHA-256 before execution.'),
            (FIXTURES + 'harmless.txt', 'Read-only, root-owned fixture whose bytes are hashed without modifying it.'),
        ),
        'simulated_output': (
            '0000000000000000000000000000000000000000000000000000000000000000  '
            + FIXTURES
            + 'harmless.txt  [SIMULATED_PLACEHOLDER]'
        ),
        'simulated_lines': (
            (
                '0000000000000000000000000000000000000000000000000000000000000000  '
                + FIXTURES
                + 'harmless.txt  [SIMULATED_PLACEHOLDER]',
                'Simulated placeholder output; real SHA-256 digests are only claimed when real attended evidence exists.',
            ),
        ),
        'beginner': {
            'analogy': 'Like taking a fingerprint of a document. Even a small edit is very likely to change the fingerprint.',
            'do_not_conclude': (
                'Do not confuse the file digest printed by sha256sum with stdout_sha256 in the evidence record (which hashes the whole output line).',
                'Do not assume a matching hash proves a file is trustworthy; it only proves the bytes match.',
            ),
        },
        'intermediate': {
            'how_to_read': (
                'sha256sum outputs "<64-hex-digest>  <path>\\n". In evidence.jsonl, '
                'status=="COMPLETED" and exit_code==0 confirm hashing completed; '
                'stdout_bytes counts the 64 hex digits, two spaces, the path bytes, '
                'and the newline. stdout_sha256 hashes that entire output line.'
            ),
            'mistakes': (
                'Expecting stdout_sha256 in evidence.jsonl to equal the file hash itself (stdout_sha256 hashes stdout, including the path and newline).',
                'Using a simulated placeholder digest for integrity verification.',
            ),
        },
        'advanced': {
            'internals': (
                'The pinned /usr/bin/sha256sum ELF binary reads harmless.txt '
                'read-only inside the isolated systemd unit. The policy pins '
                'the executable. Evidence records the request and approval '
                'digests and a separate SHA-256 of captured stdout.'
            ),
            'limits': (
                'SHA-256 verifies byte-for-byte integrity relative to a reference, '
                'not provenance or benign intent. A malicious file also has a valid '
                'SHA-256 digest.'
            ),
            'defender_context': (
                'Defenders hash evidence before and after handling to maintain chain '
                'of custody and verify pinned binaries in readonly-kali-pins.json.'
            ),
        },
        'xx_analogy': (
            'Think of sha256sum like a one-way digital fingerprint that shows '
            'whether even one character in a file changed.'
        ),
    },
    'exiftool': {
        'order': 4,
        'title': 'ExifTool (attended read-only)',
        'profile_id': 'attended.readonly.exiftool.v1',
        'fixture': FIXTURES + 'harmless.jpg',
        'repo_fixture': 'mycyberai/kali_framework/fixtures/harmless.jpg',
        'profile_argv': ('/usr/bin/exiftool', FIXTURES + 'harmless.jpg'),
        'runtime_argv': ('/usr/bin/perl', '/usr/bin/exiftool', FIXTURES + 'harmless.jpg'),
        'command': '/usr/bin/perl /usr/bin/exiftool ' + FIXTURES + 'harmless.jpg',
        'security_purpose': (
            'Inspect embedded file metadata (EXIF, XMP, ICC, software tags, '
            'timestamps, and dimensions) in images and documents for forensic '
            'investigation and privacy/leakage review without editing the file.'
        ),
        'tokens': (
            ('/usr/bin/perl', 'Pinned Perl interpreter required by attended_readonly.py because /usr/bin/exiftool is a Perl script.'),
            ('/usr/bin/exiftool', 'Lesson preview names the pinned script. The payload passes its verified open descriptor via /proc/self/fd/<n> after checking the shebang.'),
            (FIXTURES + 'harmless.jpg', 'Read-only, root-owned JPEG fixture inside the reviewed fixtures directory.'),
        ),
        'simulated_output': (
            'File Name                       : harmless.jpg\n'
            'File Type                       : JPEG\n'
            'MIME Type                       : image/jpeg\n'
            'Comment                         : [SIMULATED metadata preview]'
        ),
        'simulated_lines': (
            ('File Name                       : harmless.jpg', 'Simulated metadata row showing the fixture filename.'),
            ('File Type                       : JPEG', 'Simulated container type detected from image headers.'),
            ('MIME Type                       : image/jpeg', 'Simulated MIME classification.'),
            ('Comment                         : [SIMULATED metadata preview]', 'Simulated placeholder; real tags are only known from an attended run.'),
        ),
        'beginner': {
            'analogy': 'Like reading the camera settings and date stamp written on the back of a printed photo.',
            'do_not_conclude': (
                'Do not trust EXIF timestamps or author tags as unforgeable facts; metadata can be edited or stripped.',
                'Do not run exiftool on untrusted files outside an isolated sandbox.',
            ),
        },
        'intermediate': {
            'how_to_read': (
                'The payload verifies both the Perl interpreter and ExifTool script '
                'against their SHA-256 pins and gives Perl the open script descriptor '
                'via /proc/self/fd/. Check status=="COMPLETED", exit_code==0, '
                'stdout_bytes <= 4096 (verbose images can exceed 4096 and abort), '
                'and stdout_sha256.'
            ),
            'mistakes': (
                'Forgetting that /usr/bin/exiftool is a Perl script requiring both /usr/bin/perl and /usr/bin/exiftool SHA-256 pins.',
                'Assuming ExifTool output will never hit the 4096-byte stdout_bytes limit on large metadata blocks.',
            ),
        },
        'advanced': {
            'internals': (
                'attended_payload.pinned_command verifies /usr/bin/perl is an ELF '
                'binary, validates /usr/bin/exiftool has only #!/usr/bin/perl or '
                '#!/usr/bin/perl -w on its shebang (blocking -e/-M switches), marks '
                'the verified script FD inheritable, and passes /proc/self/fd/<fd> '
                'to execve.'
            ),
            'limits': (
                'Metadata parsers have historically suffered parser bugs on malformed '
                'images, and any embedded tag can be spoofed. Output exceeding '
                '4096 bytes triggers Readonly stdout overflow and fails closed.'
            ),
            'defender_context': (
                'Defenders use ExifTool in isolated environments to audit accidental '
                'GPS/PII leaks before publishing files and to inspect forensic timestamps '
                'while corroborating them against filesystem and network evidence.'
            ),
        },
        'xx_analogy': (
            'Think of exiftool like reading the hidden note card inside a photo '
            'file that lists file type and camera details.'
        ),
    },
}

_QUESTIONS = {
    'strings': (
        {
            'id': 'strings-command-fixture',
            'prompt': (
                'In the attended strings lesson, which exact fixture and flag '
                'are passed to /usr/bin/x86_64-linux-gnu-strings?'
            ),
            'choices': {
                'a': '-a with /opt/mycyberai-readonly/mycyberai/kali_framework/fixtures/harmless.txt',
                'b': '-n 1 with any path typed by the learner at runtime',
                'c': '-e l with /etc/passwd',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'The attended readonly profile rejects arbitrary flags and learner-supplied paths.',
                'c': 'Only the fixed harmless.txt fixture under /opt/mycyberai-readonly/mycyberai/kali_framework/fixtures/ is allowed.',
            },
            'why_right': 'attended.readonly.strings.v1 pins -a and the harmless.txt fixture.',
        },
        {
            'id': 'strings-evidence-fields',
            'prompt': (
                'When reading the evidence record for an attended strings run, '
                'what do status=="COMPLETED" and stdout_sha256 tell you?'
            ),
            'choices': {
                'a': 'The run finished with verified cleanup and stdout_sha256 is the SHA-256 hash of the captured stdout bytes.',
                'b': 'The file harmless.txt was executed as a program.',
                'c': 'No real run happened even when a valid completed evidence record is present.',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'strings only reads bytes; it never executes the inspected file.',
                'c': 'A valid completed evidence record documents a real attended run; simulated labels apply when evidence is absent.',
            },
            'why_right': 'status=="COMPLETED" confirms unit completion and cleanup, and stdout_sha256 hashes the bounded stdout bytes.',
        },
    ),
    'file': (
        {
            'id': 'file-security-purpose',
            'prompt': (
                'Why do security analysts run "file -b" on an unknown sample '
                'before trusting its filename extension?'
            ),
            'choices': {
                'a': 'It inspects magic bytes and content patterns to reveal disguised file types without executing the file.',
                'b': 'It repairs corrupted files automatically.',
                'c': 'It executes the file in a browser to observe behavior.',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'file is read-only and never modifies files.',
                'c': 'file never executes samples; it checks file signatures and byte structure.',
            },
            'why_right': 'file checks header magic bytes and structure so disguised executables or archives are spotted safely.',
        },
        {
            'id': 'file-evidence-exit',
            'prompt': (
                'If an attended file evidence record shows exit_code=0, '
                'stdout_bytes=11, and status="COMPLETED", how should you read it?'
            ),
            'choices': {
                'a': 'The tool returned cleanly with 11 bounded bytes of stdout, hashed by stdout_sha256.',
                'b': '11 separate files were scanned across the network.',
                'c': 'stdout_bytes=11 means 11 errors occurred.',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'The sandbox denies socket creation and the fixed profile allows only harmless.txt.',
                'c': 'stdout_bytes is the byte length of stdout, not an error count; exit_code=0 means normal exit.',
            },
            'why_right': 'exit_code=0 and status="COMPLETED" indicate clean completion with 11 bytes of captured stdout.',
        },
    ),
    'sha256sum': (
        {
            'id': 'sha256sum-integrity',
            'prompt': (
                'What security task does "/usr/bin/sha256sum '
                '/opt/mycyberai-readonly/mycyberai/kali_framework/fixtures/harmless.txt" perform?'
            ),
            'choices': {
                'a': 'It computes a cryptographic SHA-256 fingerprint to check byte integrity and detect tampering.',
                'b': 'It proves the file was written by a trusted author even without comparing against a reference hash.',
                'c': 'It decrypts the file contents.',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'A hash only proves byte identity against a reference digest; it cannot prove trust on its own.',
                'c': 'SHA-256 is a one-way cryptographic hash, not encryption.',
            },
            'why_right': 'sha256sum produces a deterministic SHA-256 digest used to verify integrity and detect modifications.',
        },
        {
            'id': 'sha256sum-stdout-sha',
            'prompt': (
                'In the sha256sum evidence record, how does stdout_sha256 differ '
                'from the digest printed by sha256sum?'
            ),
            'choices': {
                'a': 'stdout_sha256 hashes the entire stdout output line (digest, spaces, path, newline), not just harmless.txt.',
                'b': 'stdout_sha256 is always identical to the file hash.',
                'c': 'stdout_sha256 is an MD5 hash of the command line.',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'sha256sum prints "<hex>  <path>\\n", so hashing stdout produces a different SHA-256 than hashing harmless.txt directly.',
                'c': 'stdout_sha256 is always a 64-hex SHA-256 digest of stdout bytes.',
            },
            'why_right': 'ReadonlyDriver hashes the exact stdout bytes emitted by sha256sum, including the path and trailing newline.',
        },
    ),
    'exiftool': (
        {
            'id': 'exiftool-perl-pin',
            'prompt': (
                'Why does the attended ExifTool profile launch /usr/bin/perl '
                '/usr/bin/exiftool on harmless.jpg?'
            ),
            'choices': {
                'a': 'exiftool is a Perl script, so both the Perl ELF interpreter and the exiftool script are SHA-256 pinned.',
                'b': 'perl downloads a fresh copy of exiftool from the internet.',
                'c': 'exiftool edits harmless.jpg in place before printing metadata.',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'Network access is disabled and all artifacts are pre-pinned locally.',
                'c': 'attended.readonly.exiftool.v1 passes only the fixture path to read metadata without modifying it.',
            },
            'why_right': 'The payload checks both SHA-256 pins and passes the open ExifTool script via /proc/self/fd/.',
        },
        {
            'id': 'exiftool-overflow-limit',
            'prompt': (
                'What happens if ExifTool stdout exceeds the 4096-byte '
                'stdout_bytes limit during an attended run?'
            ),
            'choices': {
                'a': 'ReadonlyDriver aborts with an overflow refusal and the evidence record does not report COMPLETED.',
                'b': 'The limit automatically expands to unlimited.',
                'c': 'The remaining output is emailed to the operator.',
            },
            'correct': 'a',
            'why_wrong': {
                'b': 'The 4096-byte cap is fixed and cannot be raised by a run.',
                'c': 'The sandbox denies networking and the ledger stores only the stdout length and hash.',
            },
            'why_right': 'Exceeding 4096 bytes triggers Readonly stdout overflow, failing closed and recording a non-COMPLETED status.',
        },
    ),
}


def _check_bindings():
    if tuple(_SPECS) != TOOLS or tuple(_QUESTIONS) != TOOLS:
        raise RuntimeError('Attended lesson tools mismatch')
    for tool_id in TOOLS:
        spec = _SPECS[tool_id]
        expected_argv = PROFILES.get(spec['profile_id'])
        if expected_argv != spec['profile_argv']:
            raise RuntimeError(f'Attended profile drift for {tool_id}')
        questions = _QUESTIONS[tool_id]
        if len(questions) != 2:
            raise RuntimeError(f'Expected 2 practice questions for {tool_id}')
        seen_ids = set()
        for q in questions:
            if not q['id'].startswith(tool_id + '-') or q['id'] in seen_ids:
                raise RuntimeError(f'Invalid question id for {tool_id}')
            seen_ids.add(q['id'])
            if tuple(q['choices']) != _CHOICE_KEYS or q['correct'] not in _CHOICE_KEYS:
                raise RuntimeError(f'Invalid choices for {q["id"]}')
            wrong = set(_CHOICE_KEYS) - {q['correct']}
            if set(q['why_wrong']) != wrong or not q['why_right'].strip():
                raise RuntimeError(f'Invalid feedback for {q["id"]}')


def _flags(*, simulation=True):
    return {
        'status': STATUS,
        'execution_enabled': False,
        'native_execution': False,
        'simulation': bool(simulation),
        'q1': 'BLOCKED',
        'graded': False,
        'mastery': False,
    }


def _validate_evidence_record(tool_id, record):
    if type(record) is not dict:
        raise ValueError('Evidence record must be a JSON object')
    missing = [field for field in EVIDENCE_FIELDS if field not in record]
    if missing:
        raise ValueError('Missing evidence fields: ' + ', '.join(missing))
    spec = _SPECS[tool_id]
    if 'tool_id' in record and record['tool_id'] != tool_id:
        raise ValueError('Evidence tool_id does not match ' + tool_id)
    if 'profile' in record and record['profile'] != spec['profile_id']:
        raise ValueError('Evidence profile does not match ' + spec['profile_id'])
    status = record['status']
    exit_code = record['exit_code']
    stdout_bytes = record['stdout_bytes']
    stdout_sha256 = record['stdout_sha256']
    if type(status) is not str or not status.strip():
        raise ValueError('Evidence status must be a non-empty string')
    if exit_code is not None and type(exit_code) is not int:
        raise ValueError('Evidence exit_code must be an integer or None')
    if type(stdout_bytes) is not int or not 0 <= stdout_bytes <= MAX_STDOUT_BYTES:
        raise ValueError('Evidence stdout_bytes must be an integer within 0..4096')
    if type(stdout_sha256) is not str or not _SHA256_RE.fullmatch(stdout_sha256):
        raise ValueError('Evidence stdout_sha256 must be a 64-hex lowercase SHA-256 digest')
    stdout = record.get('stdout')
    if stdout is not None:
        if type(stdout) is not str or len(stdout) > MAX_STDOUT_BYTES:
            raise ValueError('Evidence stdout must be bounded UTF-8 text')
        raw = stdout.encode('utf-8')
        if len(raw) != stdout_bytes or hashlib.sha256(raw).hexdigest() != stdout_sha256:
            raise ValueError('Evidence stdout does not match its byte count and SHA-256')
    if stdout_bytes == 0 and stdout_sha256 != hashlib.sha256(b'').hexdigest() and status == 'COMPLETED':
        raise ValueError('Evidence digest does not match empty stdout')
    is_real_completed = status == 'COMPLETED' and exit_code == 0
    return is_real_completed, {
        'status': status,
        'exit_code': exit_code,
        'stdout_bytes': stdout_bytes,
        'stdout_sha256': stdout_sha256,
        'stdout': stdout,
    }


def _load_disk_evidence(tool_id, evidence_dir):
    if evidence_dir is None:
        return None
    path = Path(evidence_dir) / f'{tool_id}.json'
    if not path.is_file():
        return None
    raw = json.loads(path.read_text(encoding='utf-8'))
    return _validate_evidence_record(tool_id, raw)


def _demo_output_block(tool_id, spec, evidence_record, evidence_dir):
    resolved = None
    if evidence_record is not None:
        resolved = _validate_evidence_record(tool_id, evidence_record)
    else:
        resolved = _load_disk_evidence(tool_id, evidence_dir)

    if resolved is not None and resolved[0]:
        _, rec = resolved
        if rec['stdout'] is not None:
            text = rec['stdout']
        else:
            text = (
                f"Attended evidence summary (status={rec['status']}, "
                f"exit_code={rec['exit_code']}, stdout_bytes={rec['stdout_bytes']}, "
                f"stdout_sha256={rec['stdout_sha256']}). Raw stdout is not stored in "
                "the append-only ledger; verify output locally by matching stdout_sha256."
            )
        return {
            'origin': 'REAL_ATTENDED_RUN',
            'real_attended_run': True,
            'simulation': False,
            'label': 'REAL ATTENDED RUN OUTPUT - from recorded evidence',
            'text': text,
            'evidence_record': {
                'origin': 'REAL_ATTENDED_RUN',
                'label': 'REAL ATTENDED RUN EVIDENCE',
                'status': rec['status'],
                'exit_code': rec['exit_code'],
                'stdout_bytes': rec['stdout_bytes'],
                'stdout_sha256': rec['stdout_sha256'],
            },
        }

    reason = (
        'evidence does not show successful completion'
        if resolved is not None
        else 'no real attended evidence exists'
    )
    return {
        'origin': 'SIMULATED',
        'real_attended_run': False,
        'simulation': True,
        'label': f'SIMULATED OUTPUT - not executed ({reason})',
        'text': spec['simulated_output'],
        'lines': [
            {'line': line, 'explanation': meaning}
            for line, meaning in spec['simulated_lines']
        ],
        'evidence_record': {
            'origin': 'SIMULATED',
            'label': 'SIMULATED EVIDENCE PREVIEW - not from a real attended run',
            'status': resolved[1]['status'] if resolved is not None else 'SIMULATED_NOT_RUN',
            'exit_code': resolved[1]['exit_code'] if resolved is not None else None,
            'stdout_bytes': resolved[1]['stdout_bytes'] if resolved is not None else None,
            'stdout_sha256': resolved[1]['stdout_sha256'] if resolved is not None else None,
        },
    }


def _public_questions(tool_id):
    return [
        {
            'id': q['id'],
            'prompt': q['prompt'],
            'choices': dict(q['choices']),
        }
        for q in _QUESTIONS[tool_id]
    ]


def _build_levels(tool_id, spec, demo_output, sim_flag):
    evidence_summary = (
        f"Demo output status: {demo_output['label']}. "
        f"Evidence origin: {demo_output['origin']}."
    )
    beginner = _flags(simulation=sim_flag)
    beginner.update({
        'continue_at': 'intermediate',
        'security_purpose': spec['security_purpose'],
        'analogy': spec['beginner']['analogy'],
        'command': spec['command'],
        'fixture': spec['fixture'],
        'parts': [
            {'token': token, 'meaning': meaning}
            for token, meaning in spec['tokens']
        ],
        'evidence_guide': dict(_EVIDENCE_FIELD_GUIDE),
        'demo_output_status': evidence_summary,
        'do_not_conclude': list(spec['beginner']['do_not_conclude']),
        'practice_questions': _public_questions(tool_id),
    })

    intermediate = _flags(simulation=sim_flag)
    intermediate.update({
        'continue_at': 'advanced',
        'security_purpose': spec['security_purpose'],
        'command': spec['command'],
        'fixture': spec['fixture'],
        'how_to_read_evidence': spec['intermediate']['how_to_read'],
        'evidence_guide': dict(_EVIDENCE_FIELD_GUIDE),
        'demo_output': deepcopy(demo_output),
        'mistakes': list(spec['intermediate']['mistakes']),
        'practice_questions': _public_questions(tool_id),
    })

    advanced = _flags(simulation=sim_flag)
    advanced.update({
        'continue_at': None,
        'security_purpose': spec['security_purpose'],
        'command': spec['command'],
        'fixture': spec['fixture'],
        'internals': spec['advanced']['internals'],
        'evidence_guide': dict(_EVIDENCE_FIELD_GUIDE),
        'limits': spec['advanced']['limits'],
        'defender_context': spec['advanced']['defender_context'],
        'not_permission': (
            'Reading this lesson or reviewing evidence is not permission to run '
            + tool_id
            + '. One owner approval covers one command only. Q1 remains BLOCKED.'
        ),
        'practice_questions': _public_questions(tool_id),
    })

    xx = _flags(simulation=sim_flag)
    xx.update({
        'restart_alias': 'x.x',
        'continue_at': 'beginner',
        'plain_summary': (
            f"{spec['xx_analogy']} "
            "Look for COMPLETED under status and 0 under exit_code. "
            "stdout_bytes tells you how much it printed. "
            "stdout_sha256 is a fingerprint of what it printed."
        ),
        'steps': [
            spec['xx_analogy'],
            "Find the sample file in the command below.",
            f"Check the output label ({demo_output['origin']}).",
            "Look for COMPLETED and an exit code of 0 in the run record.",
            "Find the size and fingerprint of the output.",
            "Try the two practice questions.",
        ],
        'command': spec['command'],
        'fixture': spec['fixture'],
        'evidence_guide': dict(_EVIDENCE_FIELD_GUIDE),
        'demo_output_status': evidence_summary,
        'practice_questions': _public_questions(tool_id),
    })

    return {
        'beginner': beginner,
        'intermediate': intermediate,
        'advanced': advanced,
        'x.x': xx,
    }


def normalize_level(level):
    if type(level) is not str:
        raise ValueError('Teaching level must be a string')
    folded = level.strip().casefold()
    if folded in RESTARTS:
        return 'x.x'
    if folded in LEVELS:
        return folded
    raise ValueError('Unknown teaching level: ' + level)


def explanation(tool_id, level=None, *, evidence_record=None, evidence_dir=DEFAULT_EVIDENCE_DIR):
    """Return teaching lesson payload for one attended readonly tool, or None."""
    if type(tool_id) is not str or tool_id not in _SPECS:
        return None
    _check_bindings()
    spec = _SPECS[tool_id]
    demo_output = _demo_output_block(tool_id, spec, evidence_record, evidence_dir)
    sim_flag = demo_output['simulation']
    questions = _public_questions(tool_id)
    levels = _build_levels(tool_id, spec, demo_output, sim_flag)
    payload = _flags(simulation=sim_flag)
    payload.update({
        'id': tool_id,
        'title': spec['title'],
        'order': spec['order'],
        'profile_id': spec['profile_id'],
        'security_purpose': spec['security_purpose'],
        'fixture': spec['fixture'],
        'repo_fixture': spec['repo_fixture'],
        'command_preview': {
            'text': spec['command'],
            'argv': list(spec['runtime_argv']),
            'profile_argv': list(spec['profile_argv']),
            'label': 'ATTENDED READONLY PROFILE - not executed by lesson',
            'tokens': [
                {'token': token, 'meaning': meaning}
                for token, meaning in spec['tokens']
            ],
        },
        'demo_output': demo_output,
        'real_evidence_present': demo_output['real_attended_run'],
        'evidence_guide': dict(_EVIDENCE_FIELD_GUIDE),
        'practice_questions': questions,
        'levels': levels,
        'notices': list(_NOTICES),
    })
    if level is not None:
        normalized = normalize_level(level)
        payload['selected_level'] = normalized
        payload['selected_content'] = deepcopy(levels[normalized])
    return payload


lesson = explanation


def index_payload(*, evidence_dir=DEFAULT_EVIDENCE_DIR):
    """List the four attended readonly tool lessons and safety flags."""
    _check_bindings()
    tools = []
    any_real = False
    for tool_id in TOOLS:
        item = explanation(tool_id, evidence_dir=evidence_dir)
        any_real = any_real or item['real_evidence_present']
        tools.append({
            'id': item['id'],
            'title': item['title'],
            'order': item['order'],
            'profile_id': item['profile_id'],
            'levels': list(ALL_LEVELS),
            'command': item['command_preview']['text'],
            'fixture': item['fixture'],
            'real_evidence_present': item['real_evidence_present'],
            'demo_output_origin': item['demo_output']['origin'],
            'execution_enabled': False,
        })
    payload = _flags(simulation=not any_real)
    payload['tools'] = tools
    return payload


def all_explanations(*, evidence_records=None, evidence_dir=DEFAULT_EVIDENCE_DIR):
    """Return all four attended readonly tool lessons in order."""
    records = evidence_records or {}
    return [
        explanation(
            tool_id,
            evidence_record=records.get(tool_id),
            evidence_dir=evidence_dir,
        )
        for tool_id in TOOLS
    ]


all_lessons = all_explanations


def quiz_for(tool_id):
    """Return the 2 practice questions for one tool without answers, or None."""
    if type(tool_id) is not str or tool_id not in _QUESTIONS:
        return None
    _check_bindings()
    payload = _flags(simulation=True)
    payload.update({
        'tool_id': tool_id,
        'questions': _public_questions(tool_id),
    })
    return payload


def check_answer(tool_id, question_id, choice):
    """Check one multiple-choice practice answer without grading or executing."""
    _check_bindings()
    base = {
        'status': 'QUIZ_PRACTICE_ONLY',
        'label': 'SIMULATED',
        'simulation': True,
        'execution_enabled': False,
        'native_execution': False,
        'ran': False,
        'executed': False,
        'q1': 'BLOCKED',
        'graded': False,
        'mastery': False,
    }
    if type(tool_id) is not str or tool_id not in _QUESTIONS:
        return dict(base, outcome='unknown', explanation='Unknown tool or question.')
    question = next(
        (q for q in _QUESTIONS[tool_id] if q['id'] == question_id),
        None,
    )
    if question is None or type(choice) is not str:
        return dict(base, tool_id=tool_id, outcome='unknown', explanation='Unknown question or choice.')
    normalized = choice.strip().lower()
    if normalized not in _CHOICE_KEYS:
        return dict(base, tool_id=tool_id, question_id=question_id, outcome='unknown', explanation='Choose a, b, or c.')
    if normalized == question['correct']:
        return dict(
            base,
            tool_id=tool_id,
            question_id=question_id,
            outcome='correct',
            explanation=question['why_right'],
        )
    return dict(
        base,
        tool_id=tool_id,
        question_id=question_id,
        outcome='incorrect',
        explanation=question['why_wrong'][normalized],
    )


_check_bindings()
