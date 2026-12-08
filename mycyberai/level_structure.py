"""Required shape of an intermediate or advanced model answer, checked offline.

A live run showed that a model can answer every level with fluent text that ignores the lesson:
the intermediate answer skipped the flags and the simulated output of the fixed example, and the
advanced answer repeated it. A second run showed that a 7B model also fails when it is only *asked*
for labeled parts in free text. So the model is now asked for a JSON object with one string field per
part (``level_schema``, passed to Ollama as the ``format`` schema). The application renders the fields
into labeled text (``render_fields``) and ``shallow_reason`` checks that each part is present and that
its content comes from the lesson itself (the example tokens, the simulated output lines, the
lesson's limits and defensive text). A failing answer is replaced by the built-in lesson text with
status ``fallback_shallow``; a response that is not the expected object is ``fallback_invalid``.

Thresholds (all are floors against fluent filler, not a judgement of quality):
  * each part: at least MIN_SECTION (40) characters, at most MAX_FIELD (4000);
  * intermediate, "Parts of the example": every flag of the example named literally, and at least
    half of its other tokens (the file or host name; the tool name is not required);
  * intermediate, "Reading the output": at least half of the content words of one simulated line;
  * intermediate, "Common mistake": at least MIN_MISTAKE_HITS (2) lesson words from the mistakes;
  * advanced, "Options beyond the example": at least 2 of the tool's option groups (a group is
    satisfied by any of its synonyms, written ``a|b|c`` in ``ADVANCED_OPTIONS``);
  * advanced, "Limits" / "Defender view": at least MIN_LIMIT_HITS / MIN_DEFENDER_HITS (2) words from
    the lesson text of that part. Words are matched by a light stem (plural, -ed, -ing and -ly are
    removed, then the first five letters), so "missing" matches the lesson's "misses".
Synonyms for option words are authored per tool; lesson words are taken from the lesson itself.

This is a cheap structural check. It cannot judge whether an answer is correct or clear. It reads
text only: no model, no file, no network and no command is involved.
"""
import re

# Field name in the model's JSON object -> label of the part in the rendered answer.
LEVEL_FIELDS = {
    'intermediate': (('example_parts', 'Parts of the example'), ('reading_output', 'Reading the output'),
                     ('common_mistake', 'Common mistake')),
    'advanced': (('internals', 'Internals'), ('options', 'Options beyond the example'), ('limits', 'Limits'),
                 ('defender_view', 'Defender view')),
}
LEVEL_SECTIONS = {level: tuple(label for _key, label in fields) for level, fields in LEVEL_FIELDS.items()}
MAX_FIELD = 4000

# Option facts the advanced answer should reach beyond the fixed example. The sentence goes into the
# prompt as a hint; the words are what the check looks for. Flags start with "-". They are general
# facts about each tool, never run here, and the answer must say so.
ADVANCED_OPTIONS = {
    'strings': (
        '-n sets the minimum string length (default 4), -e selects the text encoding (for example 16-bit '
        'characters), -t radix prints the offset of each string in octal, hex or decimal, and -a scans the '
        'whole file instead of only some sections',
        ('-n', 'minimum length|minimum string length|min length|shortest', '-e', 'encoding|16-bit|utf-16|utf-8',
         '-t', 'offset|radix')),
    'yara': (
        'rule strings can be text, hex bytes or regular expressions; modifiers such as wide and '
        'nocase change what matches; the condition decides when a rule counts as a match; -s lists '
        'which strings matched',
        ('wide', 'nocase', 'condition', 'regular expression|regex', 'hex', '-s', 'modifier')),
    'binwalk': (
        'an entropy analysis shows how random regions are, which helps spot compressed or encrypted '
        'data; signature hits can be false positives; every hit has an offset; extraction options '
        'exist but this lesson does not use them',
        ('entropy', 'false positive|false match', 'extract', 'compress', 'offset', 'encrypt')),
    'ghidra': (
        'Auto Analyze runs several analysis passes; the decompiler view is separate from the '
        'instruction listing; stripped programs have no original symbol names; data types and '
        'function boundaries can be guessed wrongly',
        ('decompiler', 'listing|disassembl', 'symbol', 'data type|datatype', 'function boundar',
         'analysis pass|auto analy', 'stripped')),
    'volatility': (
        'plugins are chosen per operating system, such as windows.info here; symbol tables or '
        'profiles must match the snapshot\'s build; how the snapshot was acquired affects how '
        'complete it is',
        ('plugin', 'symbol', 'profile', 'pslist', 'acquisition|acquired|acquire', 'tamper', 'build')),
    'wireshark': (
        'a capture filter limits what is recorded and a display filter (-Y) limits what is shown; '
        '-r reads a saved file and -c limits the packet count; encrypted payloads such as TLS hide '
        'content; a capture only shows what its capture point saw',
        ('display filter', 'capture filter', '-y', 'tls', 'encrypt', 'capture point')),
    'nmap': (
        '-sV adds extra probes to guess versions; other scan types (for example -sS and -sT) and '
        'timing options change what is sent; filtered, closed and open mean different things; '
        'firewalls and banners can mislead; a scan of a real host needs written authorization and scope',
        ('-ss|syn scan', '-st|connect scan', 'filtered', 'timing', 'firewall', 'banner', 'script|nse')),
}

_GENERIC = frozenset((
    'lesson example fictional simulated explanation program because without instead another whether '
    'sample nothing started written beginner through between about would could their there these '
    'those which while where other does this that with from into only also still even same each '
    'than then them they have has not are the and for can its one more such what when why how '
    'curriculum training teaching walkthrough mistake question people sometimes anyone should '
    'before starting finished unfinished studied practice'
).split())
MIN_SECTION = 40
MIN_LIMIT_HITS = 2
MIN_DEFENDER_HITS = 2
MIN_MISTAKE_HITS = 2


def level_schema(level):
    """JSON schema for the model's reply at this level, or None for beginner (a single text field)."""
    fields = LEVEL_FIELDS.get(level)
    if not fields:
        return None
    return {
        'type': 'object',
        'properties': {key: {'type': 'string'} for key, _label in fields},
        'required': [key for key, _label in fields],
        'additionalProperties': False,
    }


def section_instruction(level, card, teaching):
    """Prompt text that names each JSON field and what it must draw on."""
    fields = LEVEL_FIELDS.get(level)
    if not fields:
        return ''
    example = card['command_preview']
    parts = '; '.join('%s (%s)' % (item['token'], item['meaning']) for item in example['tokens'])
    lines = ' | '.join(row['line'] for row in card['simulated_output']['lines'])
    head = ('Return one JSON object with exactly these string fields and no other field: '
            + ', '.join('"%s"' % key for key, _label in fields) + '. '
            'Each field is plain prose of at least two sentences, with no label or heading inside it. ')
    if level == 'intermediate':
        tokens = [item['token'] for item in example['tokens']]
        token_list = ', '.join('"%s"' % t for t in tokens)
        return head + (
            '"example_parts": you must explicitly name and explain EVERY token of the fixed example "%s" '
            '(tokens: %s): write at least one sentence per token naming that exact token and explaining what it does: %s. '
            '"reading_output": go through the SIMULATED output lines in order (%s), saying what each line '
            'shows and what it does not prove, and that the tool was not run. '
            '"common_mistake": explain one of the lesson mistakes: %s. '
            'Do not claim the tool finds vulnerabilities or entry points.' % (
                example['text'], token_list, parts, lines, ' / '.join(card['mistakes'])))
    hint, _words = ADVANCED_OPTIONS.get(card['id'], ('', ()))
    return head + (
        'The lesson text is reference material to guide your analysis, not text to repeat or copy. '
        'Provide original technical reasoning beyond the reference text (such as trade-offs between options, '
        'a worked "what would change if" case, or a concrete investigative pitfall). '
        'Do not make unsupported claims about tool internals or speculative version comparisons not backed by cited sources. '
        '"internals": how the tool works inside and the structures it parses. '
        '"options": %s. Say these are general facts about the tool, not part of the '
        'fixed example and not run here, and discuss trade-offs between them. '
        '"limits": what this kind of evidence misses and why, applying the lesson limits with original explanation. '
        '"defender_view": how a defender should read this evidence, a concrete pitfall in relying on it, '
        'and why it is not a conclusion, using the lesson defensive context. '
        'Do not explain how to evade detection and do not give commands.' % (
            hint or 'name options of the tool that change what it finds'))


def _words(text):
    return re.findall(r'[a-z0-9][a-z0-9._\-/]*', text.casefold())


def _stem(word):
    """Light stem: drop a plural, -ed, -ing or -ly ending, keep the first five letters."""
    for suffix in ('ing', 'ed', 'es', 'ly', 's'):
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            word = word[:-len(suffix)]
            break
    return word[:5]


def _stems(text):
    seen = []
    for word in re.findall(r'[a-z][a-z\-]{5,}', text.casefold()):
        if word not in _GENERIC and _stem(word) not in seen:
            seen.append(_stem(word))
    return seen


def _stem_hits(text, stems):
    found = {_stem(word) for word in re.findall(r'[a-z][a-z\-]*', text.casefold())}
    return sum(1 for stem in stems if stem in found)


def _has_token(text, token):
    token = token.casefold()
    if token.startswith('-'):
        return re.search(r'(?<![\w-])' + re.escape(token) + r'(?![\w-])', text.casefold()) is not None
    return token in text.casefold()


def _has_group(text, group):
    """True if any synonym of an option group (written a|b|c) is in the text."""
    return any(_has_token(text, alternative) for alternative in group.split('|'))


def _label_pattern(label):
    return re.compile(r'(?im)(?:^|(?<=[.!?] ))[ \t*#>_\-]*' + re.escape(label) + r'[ \t*_]*:')


def split_sections(text, labels):
    """Map each label to its content, or None if a label is missing."""
    found = []
    for label in labels:
        match = _label_pattern(label).search(text)
        if match is None:
            return None
        found.append((match.start(), match.end(), label))
    found.sort()
    return {label: text[end:(found[i + 1][0] if i + 1 < len(found) else len(text))].strip()
            for i, (_start, end, label) in enumerate(found)}


def _example_tokens(card):
    tokens = [item['token'] for item in card['command_preview']['tokens']]
    single = [token for token in tokens[1:] if ' ' not in token and (len(token) >= 3 or token.startswith('-'))]
    flags = [token for token in single if token.startswith('-')]
    others = [token for token in single if not token.startswith('-')]
    return flags, others


def _mentions_output_line(text, card):
    for row in card['simulated_output']['lines']:
        words = [w for w in _words(row['line']) if len(w) >= 3 and w not in _GENERIC]
        if not words:
            words = _words(row['line'])
        if words and sum(1 for w in words if w in text.casefold()) * 2 >= len(words):
            return True
    return False


def _problems(level, text, card, teaching):
    """Every failed requirement as (code, detail). Empty if the answer has the required parts.

    The first code is what ``shallow_reason`` reports. When a label is missing the content checks are
    still run on the whole text, only so a diagnosis can show whether the content was there under
    another layout; the answer is rejected either way.
    """
    labels = LEVEL_SECTIONS.get(level)
    if not labels:
        return []
    problems = []
    parts = split_sections(text, labels)
    if parts is None:
        missing = [label for label in labels if _label_pattern(label).search(text) is None]
        problems.append(('missing_section', ', '.join('"%s"' % label for label in missing)))
        parts = {label: text for label in labels}
        scope = ' (whole text)'
    else:
        scope = ''
        short = ['"%s" (%d of %d characters)' % (label, len(content), MIN_SECTION)
                 for label, content in parts.items() if len(content) < MIN_SECTION]
        if short:
            problems.append(('empty_section', ', '.join(short)))
    if level == 'intermediate':
        flags, others = _example_tokens(card)
        body = parts['Parts of the example']
        absent = [flag for flag in flags if not _has_token(body, flag)]
        if absent:
            problems.append(('example_flag_missing', ', '.join(absent) + scope))
        if others:
            need = -(-len(others) // 2)
            seen = sum(1 for token in others if _has_token(body, token))
            if seen < need:
                problems.append(('example_parts_missing', '%d of %d named, needs %d%s' % (seen, len(others), need, scope)))
        if not _mentions_output_line(parts['Reading the output'], card):
            problems.append(('output_not_read', 'no simulated output line recognised' + scope))
        wanted = _stems(' '.join(card['mistakes']))
        hits = _stem_hits(parts['Common mistake'], wanted)
        if hits < MIN_MISTAKE_HITS:
            problems.append(('mistake_not_from_lesson', '%d of %d lesson words, needs %d%s' % (hits, len(wanted), MIN_MISTAKE_HITS, scope)))
        return problems
    advanced = teaching['levels']['advanced']
    _hint, words = ADVANCED_OPTIONS.get(card['id'], ('', ()))
    if words:
        seen = sum(1 for word in words if _has_group(parts['Options beyond the example'], word))
        if seen < 2:
            problems.append(('options_missing', '%d of %d option words, needs 2%s' % (seen, len(words), scope)))
    wanted = _stems(advanced['limits'])
    hits = _stem_hits(parts['Limits'], wanted)
    if hits < MIN_LIMIT_HITS:
        problems.append(('limits_not_from_lesson', '%d of %d lesson words, needs %d%s' % (hits, len(wanted), MIN_LIMIT_HITS, scope)))
    wanted = _stems(advanced['defensive_context'])
    hits = _stem_hits(parts['Defender view'], wanted)
    if hits < MIN_DEFENDER_HITS:
        problems.append(('defender_view_missing', '%d of %d lesson words, needs %d%s' % (hits, len(wanted), MIN_DEFENDER_HITS, scope)))
    return problems


def shallow_reason(level, text, card, teaching):
    """None if the answer has the required parts, else a short code. Beginner is not checked."""
    problems = _problems(level, text, card, teaching)
    return problems[0][0] if problems else None


def missing_markers(level, text, card, teaching):
    """Every failed requirement as a short readable line, for a diagnosis of a rejected answer."""
    return ['%s: %s' % item for item in _problems(level, text, card, teaching)]

def _own_label_prefix(label):
    return re.compile(r'(?is)^[ \t*#>_\-]*' + re.escape(label) + r'[ \t*_]*:[ \t]*')


def fields_problem(level, raw):
    """Why a model reply is not the expected fields object, or None if it is.

    Every field must be present, text, not empty and not too long; no other field is allowed (a
    permission or execution flag smuggled in as a field is one). A field may start with its own label
    ("Limits: ...", which models like to write); it may not contain another part's label, because the
    parts are found by their labels.
    """
    fields = LEVEL_FIELDS.get(level)
    if not fields:
        return 'this level has no fields'
    if type(raw) is not dict:
        return 'response is not an object'
    keys = [key for key, _label in fields]
    absent = [key for key in keys if key not in raw]
    if absent:
        return 'missing field ' + ', '.join('"%s"' % key for key in absent)
    extra = sorted(str(key)[:40] for key in raw if key not in keys)
    if extra:
        return 'unexpected field ' + ', '.join('"%s"' % key for key in extra[:5])
    for key, label in fields:
        value = raw[key]
        if type(value) is not str:
            return 'field "%s" is not text' % key
        value = _own_label_prefix(label).sub('', value).strip()
        if not value:
            return 'field "%s" is empty' % key
        if len(value) > MAX_FIELD or '\x00' in value:
            return 'field "%s" is too long or has a control character' % key
        for other, name in fields:
            if _label_pattern(name).search(value):
                return 'field "%s" contains the label "%s"' % (key, name)
    return None


def render_fields(level, raw):
    """The labeled answer text for a valid fields object, else None. The same text is then checked
    for safety and for the required lesson content, exactly like any other model text."""
    if fields_problem(level, raw) is not None:
        return None
    return '\n'.join('%s:\n%s' % (label, _own_label_prefix(label).sub('', raw[key]).strip())
                     for key, label in LEVEL_FIELDS[level])


def compliant_fields(level, card, teaching):
    """The fields object of a structure-complete answer built only from the lesson's own text.

    For offline doubles and the mock demo, so they can stand in for a model that follows the
    required parts. Nothing on the live path calls it.
    """
    if level == 'intermediate':
        example = card['command_preview']
        parts = ' '.join('%s means: %s' % (item['token'], item['meaning']) for item in example['tokens'])
        lines = ' '.join('The SIMULATED line "%s" shows: %s' % (row['line'], row['explanation'])
                         for row in card['simulated_output']['lines'])
        return {'example_parts': 'The fixed example is %s. %s' % (example['text'], parts),
                'reading_output': '%s The tool was not run.' % lines,
                'common_mistake': card['mistakes'][0]}
    advanced = teaching['levels']['advanced']
    internals = '%s is read here on its one fixed example only. %s' % (card['title'], card['objective'])
    hint, _words = ADVANCED_OPTIONS[card['id']]
    return {'internals': internals,
            'options': 'General facts about the tool, not part of the fixed example and not run here: %s.' % hint,
            'limits': advanced['limits'],
            'defender_view': advanced['defensive_context']}


def compliant_answer(level, card, teaching):
    """A structure-complete answer text (the rendered ``compliant_fields``). Beginner is its purpose."""
    if level == 'beginner':
        return teaching['levels']['beginner']['purpose']
    return render_fields(level, compliant_fields(level, card, teaching))
