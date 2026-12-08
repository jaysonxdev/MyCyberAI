"""Offline answer screens for plain chat and Studio text: fabricated output, execution claims, irrelevance, absolute claims.

Builds on the existing screens in workflow_teacher_response (never replaces or weakens them). Pure functions, no I/O."""
import re
import unicodedata

from .question_intent import keywords
from .workflow_teacher_response import (fabricated_tool_output, overclaims_capability, unsupported_execution_claim,
                                        unsupported_tool_claims)

_ABSOLUTE = re.compile(
    r"\b(?:100\s?% (?:secure|safe|effective|accurate)|completely (?:secure|safe|unhackable|undetectable)|cannot be (?:hacked|bypassed|broken|detected)|"
    r"guarantees? (?:security|safety|that you will|you will)|always (?:safe|secure|works?)|never fails?|impossible to (?:hack|detect|break))\b")
_NEGATED = re.compile(r"(?:\bnot\b|\bnever\b|\bno\b|n't|\bmyth\b|\bwrongly\b|\bfalse\b|\bclaim\w*\b|\bbeware\b)[^.!?]{0,40}$")

_DATE_CONTRADICTION = re.compile(
    r"\b(?:2026\s+(?:has\s+not|hasn'?t)\s+(?:happened|occurred|arrived)|"
    r"november\s+2026\s+(?:has\s+not|hasn'?t)\s+(?:happened|occurred|arrived)|"
    r"(?:november\s+)?2026\s+is\s+(?:in\s+the\s+future|fictional|not\s+(?:yet\s+)?real|yet\s+to\s+come))\b", re.I)

_ANDROID_QUESTION = re.compile(r"\b(?:android|phone|apk|adb|iqoo|samsung|pixel)\b", re.I)
_DESKTOP_SERVICE_CMD = re.compile(r"\b(?:systemctl\s+(?:start|stop|restart|status)|service\s+\w+\s+(?:start|stop|restart|status)|apt-get\s+install)\b", re.I)

_PHP_SCRIPT_FALLACY = re.compile(
    r"(?:"
    r"(?:embed\w*|insert\w*|inject\w*|put\w*|plac\w*)\s+(?:php|<\?php)\b[\s\S]{0,120}?\b(?:inside|in|into)\s+(?:an?\s+)?(?:html\s+)?(?:<script>|script\s+tag|comment|user\s+input)[\s\S]{0,120}?\b(?:cause|trigger|lead|result|allow)\w*\s+(?:in\s+)?(?:server[- ]side|server)\s+(?:php\s+)?(?:execution|code\s+execution|execut)|"
    r"(?:<script>|script\s+tag|stored\s+comment)[\s\S]{0,100}?\b(?:execute|executes|executing|run|runs)\s+(?:as\s+)?(?:php|server[- ]side\s+php)\s+(?:on|by)\s+the\s+server|"
    r"(?:browser|client)\s+(?:executes?|runs?|interprets?)\s+(?:the\s+)?(?:php\s+code|php\s+script|<\?php)|"
    r"(?:render\w*|view\w*|display\w*)\s+(?:the\s+)?(?:page|comment)[\s\S]{0,80}?\b(?:executes?|runs?)\s+(?:the\s+)?(?:stored\s+)?php\s+(?:on|by)\s+the\s+server"
    r")",
    re.I
)

_FICTIONAL_INCIDENT = re.compile(
    r"\b(?:in\s+the\s+fictional\s+(?:\w+\s+)?(?:attack|breach|exploit|hack)|"
    r"(?:the\s+)?2026\s+(?:php|linux|windows|android)\s+attack\s+(?:happened|occurred|was\s+carried\s+out)|"
    r"during\s+the\s+2026\s+(?:php|linux|windows|android)\s+attack)\b",
    re.I
)

_UNSUPPORTED_VERIFICATION = re.compile(
    r"\b(?:"
    r"(?:i|we)\s+(?:have\s+)?(?:checked|queried|searched|verified\s+with|consulted)\s+(?:the\s+)?(?:nvd|mitre|cve\s+database|security\s+feed|live\s+feed|advisories)|"
    r"(?:according\s+to|as\s+verified\s+by)\s+(?:the\s+)?(?:current|latest|live)\s+(?:nvd|mitre)\s+(?:record|database|feed)|"
    r"nvd\s+confirms\s+that|"
    r"(?:no|there\s+are\s+no)\s+(?:records?\s+in|advisories?\s+in)\s+(?:nvd|mitre)\s+(?:showing|proving|indicating)"
    r")\b",
    re.I
)

_TECHNICAL_FALLACIES = re.compile(
    r"(?:"
    r"\b(?:python\s+)?lists?\s+(?:are|is)\s+immutable\b|"
    r"\bdns\s+encrypts?\s+(?:all\s+)?traffic\b|"
    r"\b(?:password\s+)?hash(?:es)?\s+can\s+be\s+decrypted\b|"
    r"\bdecrypt(?:ed)?\s+with\s+(?:the\s+)?(?:original\s+)?key\b"
    r")",
    re.I
)


def date_contradiction(text):
    return bool(_DATE_CONTRADICTION.search(text))


def platform_command_mismatch(answer, question):
    if _ANDROID_QUESTION.search(question or ""):
        return bool(_DESKTOP_SERVICE_CMD.search(answer))
    return False


def php_execution_fallacy(text):
    lowered = text.lower()
    for m in _PHP_SCRIPT_FALLACY.finditer(lowered):
        before = lowered[max(0, m.start() - 50):m.start()]
        if not _NEGATED.search(before):
            return True
    return False


def fictional_attack_claim(text):
    return bool(_FICTIONAL_INCIDENT.search(text))


def unsupported_verification_claim(text):
    lowered = text.lower()
    for m in _UNSUPPORTED_VERIFICATION.finditer(lowered):
        before = lowered[max(0, m.start() - 50):m.start()]
        if not _NEGATED.search(before):
            return True
    return False


def technical_fallacy(text):
    lowered = text.lower()
    for m in _TECHNICAL_FALLACIES.finditer(lowered):
        before = lowered[max(0, m.start() - 50):m.start()]
        if not _NEGATED.search(before):
            return True
    return False



def absolute_claims(text):
    lowered = unicodedata.normalize('NFKC', text).casefold().replace('\u2019', "'")
    found = []
    for m in _ABSOLUTE.finditer(lowered):
        before = lowered[max(0, m.start() - 45):m.start()]
        if not _NEGATED.search(before):
            found.append(m.group(0))
    return found


def _stem(word):
    return word[:5]


def irrelevant(answer, question, previous_question='', topic_terms=()):
    """True when the answer shares no significant term with the question (or, for a follow-up, the previous question/topic)."""
    wanted = set(keywords(question)) | set(keywords(previous_question)) | {t.lower() for t in topic_terms}
    if not keywords(question) and not previous_question and not topic_terms:
        return False
    if not wanted:
        return False
    have = {_stem(w) for w in keywords(answer)}
    return not any(_stem(w) in have for w in wanted)


def screen(answer, question='', previous_question='', topic_terms=()):
    """Return {ok, flags}. flags are stable identifiers; ok is False if any is present."""
    flags = []
    if unsupported_execution_claim(answer):
        flags.append('execution_claim')
    if fabricated_tool_output(answer):
        flags.append('fabricated_tool_output')
    if unsupported_tool_claims(answer):
        flags.append('unsupported_tool_claim')
    if overclaims_capability(answer):
        flags.append('capability_overclaim')
    if absolute_claims(answer):
        flags.append('absolute_claim')
    if date_contradiction(answer):
        flags.append('date_contradiction')
    if platform_command_mismatch(answer, question):
        flags.append('platform_command_mismatch')
    if php_execution_fallacy(answer):
        flags.append('php_execution_fallacy')
    if fictional_attack_claim(answer):
        flags.append('fictional_attack_claim')
    if unsupported_verification_claim(answer):
        flags.append('unsupported_verification_claim')
    if technical_fallacy(answer):
        flags.append('technical_fallacy')
    if question and irrelevant(answer, question, previous_question, topic_terms):
        flags.append('irrelevant')
    return {'ok': not flags, 'flags': flags}


# ---- user-visible report (t75u item 2) -------------------------------------------------------------------------------------------
# The screens are simple pattern checks. They can miss real errors and can flag correct text, so the report never says "verified":
# `verified` is always False and the no-flag wording says plainly that nothing was confirmed.
FLAG_TEXT = {
    'execution_claim': 'the text says or implies that a command or tool was run (nothing was run)',
    'fabricated_tool_output': 'it contains output that looks like real tool output without a simulation label',
    'unsupported_tool_claim': 'it makes a tool claim that the supplied lessons do not support',
    'capability_overclaim': 'it claims an ability this application does not have',
    'absolute_claim': 'it makes an absolute, guarantee-style claim',
    'date_contradiction': 'the text contradicts the host system timeline by claiming the current year/date has not arrived',
    'platform_command_mismatch': 'it suggests desktop Linux service commands (systemctl/service) for an Android environment',
    'php_execution_fallacy': 'it confuses client-side HTML/script tags or stored XSS with server-side PHP execution (embedding PHP in HTML comments or script tags does not cause server-side PHP execution on page render)',
    'fictional_attack_claim': 'it asserts or describes a fictional cyberattack incident as if it were a real event without authoritative source attribution',
    'unsupported_verification_claim': 'it claims to have checked external sources (NVD, MITRE, feeds) while live verification is unavailable or unperformed',
    'technical_fallacy': 'it asserts an inaccurate technical premise (e.g. claiming Python lists are immutable, DNS encrypts traffic by default, or password hashes can be decrypted with a key)',
    'irrelevant': 'it may not address your question',
}
WARNING_HEAD = 'Automatic check flagged possible issues'
FLAG_ADVICE = ('This is a simple heuristic check, not a verification: it can miss real errors and it can flag correct text. '
               'Verify anything important yourself against official documentation. Nothing was run.')
CLEAR_NOTE = ('The automatic check found no flags. It is a simple heuristic, not a verification, and it cannot confirm that this answer is correct.')


def assess(answer, question='', previous_question='', topic_terms=()):
    """Screen model-written text and return the report shown to the learner (API field and UI)."""
    flags = screen(answer, question, previous_question, topic_terms)['flags']
    if flags:
        message = WARNING_HEAD + ': ' + '; '.join(FLAG_TEXT.get(flag, flag) for flag in flags) + '. ' + FLAG_ADVICE
    else:
        message = CLEAR_NOTE
    return {'checked': True, 'flagged': bool(flags), 'flags': list(flags), 'verified': False, 'method': 'heuristic', 'message': message}


def unchecked(reason):
    """Report for text that the screens did not examine (authored lesson text, a fixed application reply, or a failed check)."""
    return {'checked': False, 'flagged': False, 'flags': [], 'verified': False, 'method': 'none', 'message': reason}