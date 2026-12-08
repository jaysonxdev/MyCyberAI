"""How much of a model answer repeats the built-in lesson text for the same level.

The reference is the built-in text for that level plus the structure hint the model was shown for it (the hint
carries the option names and the lesson mistakes, which a model can echo as easily as the lesson itself).

This is information for the learner, never a gate: an answer that repeats the lesson is still safe and
still shown. The measure is the share of a field's four-word runs that also occur, in the same order, in
the reference. Four words is long enough that a shared noun phrase does not count and
short enough that a lightly edited sentence still does. It is a text-overlap measure only. It does not
say whether an answer is correct or whether it teaches anything the lesson does not.

Design choice: heavy reuse (>=0.9 in a field) is deliberately kept informational and non-blocking.
Making heavy reuse blocking would cause frequent fallbacks to the built-in stub whenever a model
closely references or quotes the authored limits and defender context (as observed on 4 of 7 tools
during live runs). Prompt constraints are used instead to request original reasoning.

Thresholds (documented here, pinned by tests):
- SHINGLE = 4 words per run, compared after lowercasing and keeping only letters and digits.
- MIN_RUNS = 6: a field with fewer runs is too short to judge and is reported as None.
- NOTICE_RATIO = 0.5: a field with at least half of its runs found in the reference "repeats the lesson",
  and so does an answer whose runs overall reach that share.
"""
import re

SHINGLE = 4
MIN_RUNS = 6
NOTICE_RATIO = 0.5
BASIS = ('Share of 4-word runs in the model text that also appear, in order, in the built-in text for this level or in '
         'the hint the model was given. '
         'Information only: it does not change the answer and does not say whether the answer is correct.')


def _runs(text):
    words = re.findall(r'[a-z0-9]+', str(text).casefold())
    return [tuple(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)]


def _counts(text, built_in_runs):
    runs = _runs(text)
    return sum(1 for run in runs if run in built_in_runs), len(runs)


def _ratio(shared, total):
    return None if total < MIN_RUNS else round(shared / total, 2)


def measure(parts, built_in_text):
    """``parts`` maps a field name to its text (one entry, ``text``, for an answer without fields).

    Returns the closed report: overall ``ratio`` (None when there is too little text to judge), the per-field
    ``fields`` ratios, the fields that repeat the lesson, ``repeats_lesson`` and the ``basis`` sentence.
    """
    known = set(_runs(built_in_text))
    per_field, shared_all, total_all = {}, 0, 0
    for name, text in parts.items():
        shared, total = _counts(text, known)
        per_field[name] = _ratio(shared, total)
        shared_all += shared
        total_all += total
    overall = _ratio(shared_all, total_all)
    repeated = [name for name, value in per_field.items() if value is not None and value >= NOTICE_RATIO]
    return {
        'ratio': overall,
        'fields': per_field,
        'repeating_fields': repeated,
        'repeats_lesson': bool(repeated) or (overall is not None and overall >= NOTICE_RATIO),
        'basis': BASIS,
    }