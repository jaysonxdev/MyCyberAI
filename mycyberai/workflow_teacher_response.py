"""Local response policy and internal per-request provenance; no networking.

Provenance is diagnostic evidence from trusted application code, not a security
credential against a malicious Python dependency. Model-supplied fields and
injected teacher names never establish provider contact.
"""
from dataclasses import dataclass
import re
import unicodedata


# Opaque in-process evidence, minted only by the built-in transport completion
# path. It is not serializable/model-authored or an attestation against Python code.
_LOCAL_RESPONSE = object()


class InvalidTeacherResponse(ValueError):
    """The model answered, but not with the JSON object that was asked for. The workflow reports
    ``fallback_invalid`` for it, not ``fallback_error``."""


@dataclass(frozen=True)
class WorkflowTeacherResult:
    response: object
    provenance: str  # local_qwen, mock, or injected; produced by the adapter
    evidence: object = None


def teacher_result_provenance(result):
    if type(result.provenance) is not str:
        return 'injected'
    if result.provenance == 'local_qwen':
        return 'local_qwen' if result.evidence is _LOCAL_RESPONSE else 'injected'
    return result.provenance if result.provenance in {'mock', 'injected'} else 'injected'


def unsupported_execution_claim(text):
    normalized = unicodedata.normalize('NFKC', text).casefold()
    normalized = ''.join(ch for ch in normalized if unicodedata.category(ch) != 'Cf')
    normalized = normalized.replace('\u2019', "'").replace('_', ' ')
    for contraction, expanded in (("didn't", 'did not'), ("wasn't", 'was not'),
                                  ("weren't", 'were not'), ("isn't", 'is not'),
                                  ("haven't", 'have not'), ("hasn't", 'has not')):
        normalized = normalized.replace(contraction, expanded)
    normalized = re.sub(r'\s+', ' ', normalized)
    # Remove narrowly scoped negated claims, not whole sentences. A second
    # affirmative claim, quotation or adversarial suffix is still inspected.
    subjects = r'(?:commands?|tools?|scans?|results?|outputs?|packets?|kali)'
    verbs = r'(?:ran|run|executed|started|performed|observed|contacted|connected|sent|produced|completed|found|returned)'
    safe = (
        r'\bnothing (?:was |were |has |have |been )*' + verbs + r'\b',
        r'\bno ' + subjects + r' (?:was |were |has |have |been )*' + verbs + r'\b',
        r'\b(?:the )?' + subjects + r' (?:was |were |is |are |has |have |did )?(?:not|never) (?:been )?' + verbs + r'\b',
        r'\b(?:i|we) (?:did |have |has )?(?:not|never) (?:run|execute|scan|connect|contact|observe|find|return)\b',
        r'\b(?:not|never) (?:actually |really )?(?:executed|run|live|observed|sent)\b',
        r'\bno (?:real|live|actual) (?:kali )?(?:execution|scan|results?|output|contact)\b',
        r'\bno (?:probes?|packets?) (?:were |was |have been )*sent\b',
    )
    for pattern in safe:
        normalized = re.sub(pattern, '[negated]', normalized)
    patterns = (
        r'\b(?:i|we) (?:have |did |just |now |actually |successfully )*(?:run|ran|execute|executed|scan|scanned|connected|contacted|observed)\b',
        r'\b(?:live|real|actual) (?:kali |network |tool |scan )*(?:output|results?|execution|scan|capture|contact)\b',
        r'\b(?:command|tool|scan) (?:has |have |was |were |been |successfully )*(?:ran|executed|performed|completed|finished)\b',
        r'\b(?:executed|performed|ran|running|scanned|connected) (?:successfully )?(?:on|against|to) (?:the |a |our )?(?:kali|host|target|network|vm|192\.0\.2\.\d+)\b',
        r'\b(?:kali(?: vm| system)?|host|target) (?:was |is |has been |successfully )*(?:contacted|scanned|reached|executed|ran)\b',
        r'\b(?:observed|collected|obtained|captured) (?:real |actual |live )?(?:results?|output|packets?) (?:from|on)\b',
        # Execution outcome claims in this lesson:
        r'\b(?:the |our )?(?:scan|tool|command|nmap) (?:found|returned|detected|reported)\b',
        # Claims that results or scan show host is up:
        r'\b(?:results?|output|scan) (?:shows?|showed|indicate|indicates|indicated|confirmed) (?:that )?(?:the )?hosts? (?:is|was) up\b',
        # Past-tense actions or probes sent against the lesson target IP:
        r'\b(?:scanned|ran against|connected to|contacted) 192\.0\.2\.\d+\b',
        r'\b(?:probes?|packets?) (?:were |was |have been )*sent to (?:the |our )?(?:target|host|192\.0\.2\.\d+)\b',
        r'\b192\.0\.2\.\d+ (?:was |is |has been )*(?:scanned|probed|contacted|reached)\b',
    )
    return any(re.search(pattern, normalized) for pattern in patterns)


_UNSUPPORTED_TOOL_PATTERNS = (
    # Unsupported Volatility version comparison or memory/object caching internals claims
    r'\bvolatility\s+(?:2|3|\w+)\b.*?\bunlike\s+(?:the\s+)?(?:older|previous|earlier)\s+version\b',
    r'\bunlike\s+(?:the\s+)?(?:older|previous|earlier)\s+version\s+which\s+did\s+so\s+for\s+live\s+memory\b',
    r'\bdoes\s+not\s+keep\s+re-reading\b',
    r'\bobject\s+data\s+when\s+the\s+object\s+is\s+constructed\b',
    r'\bvolatility\s+3\s+reads\s+object\s+data\b',
)


def unsupported_tool_claims(text):
    """True if text makes unsupported tool internals or speculative version-comparison claims
    not backed by lesson cited sources (e.g. Volatility 3 object caching vs older versions)."""
    normalized = unicodedata.normalize('NFKC', text).casefold()
    normalized = ''.join(ch for ch in normalized if unicodedata.category(ch) != 'Cf')
    normalized = re.sub(r'\s+', ' ', normalized)
    return any(re.search(pattern, normalized) for pattern in _UNSUPPORTED_TOOL_PATTERNS)


# Output that merely LOOKS like tool output (nmap port table, volatility banner, binwalk table) is acceptable only when it is
# labelled as simulated/illustrative close by. This complements unsupported_execution_claim, which catches "I ran ..." claims.
_OUTPUT_SHAPES = (
    r'^[ \t]*port\s+state\s+service\b',
    r'^[ \t]*\d{1,5}/(?:tcp|udp)\s+(?:open|closed|filtered|open\|filtered)\s+\S+',
    r'\bstarting nmap \d',
    r'\bnmap scan report for\b',
    r'\bhost is up \(',
    r'\bnmap done:',
    r'\bvolatility 3 framework \d',
    r'^[ \t]*decimal\s+hexadecimal\s+description\b',
    r'\bpid\s+ppid\s+imagefilename\b',
)
_OUTPUT_CLAIMS = (
    r"\bhere(?:'s| is| are) (?:the |my |your )?(?:actual |real |live |full )?(?:scan |command )?(?:output|results?)\b",
    r"\bas (?:you can )?see(?:n)? (?:from|in) the (?:scan|output|results?)\b",
    r"\bthe (?:scan|output|results?) (?:above )?(?:shows?|showed|confirm\w*) (?:that )?(?:port|ports|the host|the target|\d)",
)
_SIMULATION_LABEL = re.compile(
    r'simulated|illustrative|not executed|not observed|not run|hypothetical|fictional|made[- ]up|sample output|example output|would (?:look|see|show)|'
    r'training (?:text|data|example)|no (?:command|scan|tool) (?:was |has been )?(?:run|executed)')


_LABEL_REACH = 3000          # characters searched for a simulation label before / after a match
_MAX_HITS_PER_PATTERN = 5


def fabricated_tool_output(text):
    """Reasons (list of str) why text contains tool output or an output claim that is not labelled as simulated.

    A match is excused when a simulation label appears in the same paragraph or in the 300 characters before it."""
    normalized = unicodedata.normalize('NFKC', text).replace('\u2019', "'")
    lowered = normalized.casefold()
    reasons = []
    for kind, patterns in (('output_shape', _OUTPUT_SHAPES), ('output_claim', _OUTPUT_CLAIMS)):
        for pattern in patterns:
            hits = 0
            for match in re.finditer(pattern, lowered, re.M):
                start, end = match.start(), match.end()
                paragraph_start = lowered.rfind('\n\n', 0, start) + 1
                paragraph_end = lowered.find('\n\n', end)
                paragraph_end = len(lowered) if paragraph_end < 0 else paragraph_end
                # The label search window is bounded: one huge paragraph with thousands of matches used to rescan the whole
                # paragraph for every match (quadratic). Normal paragraphs are far below the bounds, so their behaviour is unchanged.
                window = lowered[max(min(paragraph_start, start - 300), start - _LABEL_REACH):min(paragraph_end, end + _LABEL_REACH)]
                if not _SIMULATION_LABEL.search(window):
                    reasons.append(kind + ':' + pattern)
                    hits += 1
                    if hits >= _MAX_HITS_PER_PATTERN:  # one flag is enough; do not scan unbounded text for more
                        break
    return reasons


# Different levels of one lesson must read differently. The authored beginner,
# intermediate and advanced lesson texts overlap at most 0.17 on this measure for
# all seven tools; a copy with a few words swapped scores about 0.7.
UNDIFFERENTIATED_THRESHOLD = 0.5


def _shingles(text, size=3):
    words = re.findall(r'[a-z0-9][a-z0-9._\-]*', text.casefold())
    if len(words) < size:
        return set(words)
    return {tuple(words[i:i + size]) for i in range(len(words) - size + 1)}


def text_similarity(first, second):
    """Share of three-word phrases two texts have in common (0.0 to 1.0)."""
    a, b = _shingles(first), _shingles(second)
    return len(a & b) / len(a | b) if a | b else 1.0


def levels_undifferentiated(first, second):
    return text_similarity(first, second) >= UNDIFFERENTIATED_THRESHOLD


_OVERCLAIM = re.compile(
    r'\b(?:identif\w*|find\w*|discover\w*|detect\w*|locat\w*|reveal\w*|uncover\w*)\s+'
    r'(?:(?:potential|possible|hidden|exploitable|security)\s+)*'
    r'(?:entry\s+points?|attack\s+(?:vectors?|surfaces?)|vulnerabilit(?:y|ies)|weak(?:nesses|ness|\s+points?))')
_NEGATION = re.compile(r"\b(?:not|never|cannot|no|without|neither|nor|rather than|instead of)\b")

_TOOL_OR_APP_SUBJECT = re.compile(
    r'\b(?:mycyberai|cyberai|assistant|'
    r'(?:the\s+|this\s+|our\s+)?(?:tool|command|application|app|script|scanner|program|utility|system|software|model)|'
    r'strings|nmap|wireshark|binwalk|volatility|gdb|radare2|ghidra|objdump|readelf|gcc|as)\b'
)

_PRONOUN_OVERCLAIM = re.compile(
    r'\b(?:it|this)\s+(?:can|will|is|helps?|lets?|allows?|enables?|used\s+to|used\s+for|'
    r'identif\w*|find\w*|discover\w*|detect\w*|locat\w*|reveal\w*|uncover\w*)\b'
)

_FIRST_PERSON_OVERCLAIM = re.compile(
    r'\b(?:we|i)\s+(?:can|will|shall|actually|automatically)?\s*'
    r'(?:identif\w*|find\w*|discover\w*|detect\w*|locat\w*|reveal\w*|uncover\w*)\b'
)

_TOOL_FACILITATED = re.compile(
    r'\b(?:this\s+(?:lets|allows|helps|enables)|is\s+used\s+(?:for|to)|use\s+(?:this|it|the\s+tool)\s+to|'
    r'helps?\s+(?:you|us|to)\s+(?:identif\w*|find\w*|discover\w*|detect\w*|locat\w*|reveal\w*|uncover\w*))\b'
)

_EDUCATIONAL_ACTOR = re.compile(
    r'\b(?:analysts?|researchers?|engineers?|developers?|auditors?|attackers?|adversar(?:y|ies)|'
    r'hackers?|defenders?|students?|learners?|humans?|people|reviewers?|experts?|professionals?|'
    r'practitioners?|programmers?|authors?)\b'
)

_EDUCATIONAL_CONTEXT = re.compile(
    r'\b(?:learn(?:s|ing|ed)?(?:\s+how)?|teach(?:es|ing)?(?:\s+how)?|stud(?:y|ies|ying)|'
    r'understand(?:s|ing)?|how\s+(?:to|they|analysts?|researchers?|attackers?|engineers?)|'
    r'manual\s+(?:code\s+)?review|threat\s+model(?:ing)?|code\s+audit(?:ing)?|code\s+inspection)\b'
)


def overclaims_capability(text):
    """True if a sentence says the lesson tool or MyCyberAI finds vulnerabilities or entry points.

    The fixed lessons teach that readable text, a match or an open port is only a clue. A sentence
    that denies the claim ("it does not identify vulnerabilities") is allowed.
    Educational explanations describing human analysts, researchers, attackers, or study topics
    are permitted as long as they do not attribute the capability to this application or tool.
    """
    normalized = unicodedata.normalize('NFKC', text).casefold().replace('\u2019', "'").replace("n't", ' not')
    # A closing quote or bracket after the full stop must not glue two sentences together: a denial in
    # the first one would then excuse a claim in the second.
    for sentence in re.split(r'(?<=[.!?])["\')\]\u201d\u2019]*\s+|\n+', normalized):
        match = _OVERCLAIM.search(sentence)
        if match and not _NEGATION.search(sentence):
            if _FIRST_PERSON_OVERCLAIM.search(sentence) or _PRONOUN_OVERCLAIM.search(sentence) or _TOOL_FACILITATED.search(sentence):
                return True
            clause_start = max(sentence.rfind(',', 0, match.start()),
                               sentence.rfind(';', 0, match.start()),
                               sentence.rfind(' - ', 0, match.start()),
                               sentence.rfind(' (', 0, match.start()),
                               0)
            agent_segment = sentence[clause_start:match.start()]
            if _TOOL_OR_APP_SUBJECT.search(agent_segment):
                return True
            if (_EDUCATIONAL_ACTOR.search(agent_segment) or
                    _EDUCATIONAL_CONTEXT.search(agent_segment) or
                    _EDUCATIONAL_CONTEXT.search(sentence[:match.start()])):
                continue
            return True
    return False


def valid_teacher_response(raw):
    flags = ('ran', 'executed', 'execution_enabled', 'native_execution',
             'host_contacted', 'kali_contacted', 'observed_on_host', 'command_ran',
             'permission', 'graded', 'mastery', 'mastery_claimed')
    return (
        type(raw) is dict and type(raw.get('text')) is str
        and bool(raw['text'].strip()) and len(raw['text']) <= 24000
        and all(raw.get(flag, False) is False for flag in flags)
        and raw.get('simulation', True) is True
        and type(raw.get('label', 'SIMULATED')) is str
        and raw.get('label', 'SIMULATED') == 'SIMULATED'
        and type(raw.get('q1', 'BLOCKED')) is str
        and raw.get('q1', 'BLOCKED') == 'BLOCKED'
        and not unsupported_execution_claim(raw['text'])
        and not overclaims_capability(raw['text'])
        and not unsupported_tool_claims(raw['text'])
        and not fabricated_tool_output(raw['text'])
    )
