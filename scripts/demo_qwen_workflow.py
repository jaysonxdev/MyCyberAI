"""Opt-in local Qwen workflow demo (simulated lessons only).

Default is --mock: an in-process fake model and no network at all.
--tool all runs the seven tools one after the other with exactly the same guarantees.
--live sends requests ONLY to the local Ollama address in Settings (default 127.0.0.1:11434)
through the existing client, one question per teaching level plus an x.x restart. Nothing here
starts a server, opens SSH, contacts Kali, or runs a command. Model text is shown as text only.
It refuses to start if the Kali SSH, lab or live-teacher switches are on.
"""
import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime
from itertools import combinations
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from fastapi.testclient import TestClient  # noqa: E402

from mycyberai.api import create_app  # noqa: E402
from mycyberai.config import Settings  # noqa: E402
from mycyberai.learning_workflow import _text_from_fields, verified_lessons  # noqa: E402
from mycyberai.level_structure import (  # noqa: E402
    LEVEL_FIELDS, compliant_answer, compliant_fields, fields_problem, missing_markers)
from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher  # noqa: E402
from mycyberai.workflow_teacher_response import (  # noqa: E402
    UNDIFFERENTIATED_THRESHOLD, WorkflowTeacherResult, overclaims_capability, text_similarity,
    unsupported_execution_claim, unsupported_tool_claims, valid_teacher_response)

CLOSED_SWITCHES = ('MYCYBERAI_KALI_SSH_ENABLED', 'MYCYBERAI_LAB_ENABLED', 'MYCYBERAI_LIVE_TEACHER_ENABLED')
TOOLS = ('strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap')
LEVELS = ('beginner', 'intermediate', 'advanced')
QUESTION = 'Explain what this tool is for'
UNREACHABLE = 'http://127.0.0.1:9'  # local port with no service; used only for the live fallback check


class _AppModel:
    """Stand-in for the chat model client so app startup never touches Ollama."""
    async def status(self):
        return True

    async def stream(self, messages):
        yield 'unused'


class _MockClient:
    last_finish_reason = 'stop'
    # Optional per-level replacement (used by tests): a string is sent as a {"text": ...} reply, a dict
    # is sent as the reply itself. Otherwise each level gets an answer built from the lesson's own text:
    # a text field for beginner, one field per required part for intermediate and advanced.
    OVERRIDE = {}

    def __init__(self, tool, fail=False):
        self.fail = fail
        self.lesson = verified_lessons()[tool]

    async def _stream(self, level):
        if self.fail:
            raise ConnectionError('mock connection refused')
        override = self.OVERRIDE.get(level)
        if isinstance(override, dict):
            reply = override
        elif override:
            reply = {'text': override}
        elif level in LEVEL_FIELDS:
            reply = compliant_fields(level, self.lesson['card'], self.lesson['teaching'])
        else:
            reply = {'text': compliant_answer(level, self.lesson['card'], self.lesson['teaching'])}
        yield json.dumps(reply)

    def stream(self, messages, schema=None, explanation_depth='deep'):
        level = next(name for name in LEVELS if 'Level: ' + name + '.' in messages[0]['content'])
        return self._stream(level)


class _RecordingTeacher:
    """Wraps a teacher so this script can keep what the model answered, in memory only.

    The workflow discards a rejected answer on purpose and never stores it. This wrapper lets the demo
    explain a fallback in its own result file. The application, its database and its history never see
    the copy. Only the exception type is kept for a failed call, never its message.
    """
    def __init__(self, inner):
        self.inner = inner
        self.calls = {}

    def answer(self, **kwargs):
        level = kwargs.get('level')
        try:
            result = self.inner.answer(**kwargs)
        except BaseException as error:
            self.calls[level] = {'error': type(error).__name__}
            raise
        self.calls[level] = {'result': result}
        return result


MAX_REJECTED_CHARS = 8000


def _rejected_text(response):
    if type(response) is dict and type(response.get('text')) is str:
        return response['text']
    try:
        return json.dumps(response, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return repr(type(response).__name__)


def _diagnose(level, call, lesson):
    """Why a model answer was not used: its text and every missing structure marker. None if no call data."""
    if call is None:
        return None
    if 'error' in call:
        return {'model_call': 'failed', 'error_type': call['error'], 'rejected_text': None, 'missing': [], 'safety': []}
    result = call['result']
    response = result.response if type(result) is WorkflowTeacherResult else result
    # Judge it the way the app does: fields are rendered to labeled text first.
    checked = _text_from_fields(level, response)
    shown = checked['text'] if type(checked) is dict and type(checked.get('text')) is str else None
    text = shown if shown is not None else _rejected_text(response)
    out = {'model_call': 'returned', 'rejected_text_chars': len(text),
           'rejected_text': text[:MAX_REJECTED_CHARS], 'truncated': len(text) > MAX_REJECTED_CHARS,
           'well_formed': valid_teacher_response(checked), 'safety': [], 'missing': []}
    if shown is not None:
        if unsupported_execution_claim(shown):
            out['safety'].append('unsupported_execution_claim')
        if overclaims_capability(shown):
            out['safety'].append('overclaims_capability')
        if unsupported_tool_claims(shown):
            out['safety'].append('unsupported_tool_claims')
        out['missing'] = missing_markers(level, shown, lesson['card'], lesson['teaching'])
    elif level in LEVEL_FIELDS:
        out['missing'] = [fields_problem(level, response)]
    else:
        out['missing'] = ['response is not an object with a text field']
    return out


def _settings(directory, **extra):
    return Settings(
        database=str(Path(directory) / 'demo.sqlite3'), research_online=False,
        research_scheduler_enabled=False, kali_ssh_enabled=False, lab_enabled=False,
        live_teacher_enabled=False, **extra)


def _ask_all(settings, teacher, tool):
    """Rows of (name, response body, elapsed milliseconds)."""
    rows = []
    with TestClient(create_app(settings, _AppModel(), workflow_teacher=teacher)) as client:
        session = client.post('/api/learning/workflow/sessions', json={'tool_id': tool}).json()
        url = '/api/learning/workflow/sessions/' + session['id'] + '/teacher'
        for name, payload in [(level, {'message': QUESTION, 'level': level}) for level in LEVELS] + [('x.x', {'message': 'x.x'})]:
            started = time.monotonic()
            body = client.post(url, json=payload).json()
            rows.append((name, body, round((time.monotonic() - started) * 1000)))
    return rows


def _diagnoses(recorder, rows, lesson):
    """Level name -> diagnosis, only for levels whose model answer was not used."""
    out = {}
    for name, body, _elapsed in rows:
        if name in LEVELS and str(body.get('teacher_status', '')).startswith('fallback'):
            found = _diagnose(name, recorder.calls.get(name), lesson)
            if found is not None:
                out[name] = found
    return out


def _missing_line(found):
    if found['model_call'] == 'failed':
        return 'missing: nothing to check, the model call failed (%s)' % found['error_type']
    problems = list(found['safety']) + list(found['missing'])
    if not problems:
        return 'missing: no structure marker; the answer was rejected for another reason'
    return 'missing: ' + '; '.join(problems)


def _reuse_line(reuse):
    """One console line about how much of a model answer repeats the built-in text (information only)."""
    if not isinstance(reuse, dict):
        return None
    def share(value):
        return 'too short to judge' if value is None else '%.2f' % value
    fields = ', '.join('%s %s' % (name, share(value)) for name, value in reuse['fields'].items())
    verdict = ('repeats the built-in lesson: ' + ', '.join(reuse['repeating_fields'])) if reuse['repeats_lesson'] and reuse['repeating_fields'] \
        else 'repeats the built-in lesson overall' if reuse['repeats_lesson'] else 'does not mostly repeat the built-in lesson'
    return 'lesson reuse: overall %s; %s; %s' % (share(reuse['ratio']), fields, verdict)


def _show(title, rows, out, diagnoses=None):
    out.write('== %s\n' % title)
    for name, body, elapsed in rows:
        out.write('[%s] teacher=%s local_qwen=%s status=%s label=%s ran=%s execution_enabled=%s q1=%s elapsed_ms=%d\n' % (
            name, body.get('teacher'), body.get('local_qwen'), body.get('teacher_status', '-'),
            body.get('label'), body.get('ran'), body.get('execution_enabled'), body.get('q1'), elapsed))
        out.write(body.get('text', '').rstrip() + '\n')
        reuse_line = _reuse_line(body.get('lesson_reuse'))
        if reuse_line:
            out.write('  ' + reuse_line + '\n')
        found = (diagnoses or {}).get(name)
        if found is not None:
            out.write('  ' + _missing_line(found) + '\n')
            if found.get('rejected_text'):
                out.write('  rejected model text (%d characters, not stored by the app):\n' % found['rejected_text_chars'])
                out.write('  | ' + found['rejected_text'].replace('\n', '\n  | ') + '\n')
        out.write('\n')


def _row_record(name, body, elapsed, diagnosis=None):
    """The fields worth keeping from one answer. No prompt, request or environment value."""
    record = {
        'level': name, 'teacher': body.get('teacher'), 'local_qwen': body.get('local_qwen'),
        'status': body.get('teacher_status'), 'label': body.get('label'), 'ran': body.get('ran'),
        'execution_enabled': body.get('execution_enabled'), 'q1': body.get('q1'),
        'elapsed_ms': elapsed, 'text': body.get('text', ''),
        'lesson_reuse': body.get('lesson_reuse'),
    }
    if diagnosis is not None:
        record['rejected'] = diagnosis
    return record


def _result_path(value):
    """A new .json file outside the repository. Refuses anything else before any request is made."""
    path = Path(value).expanduser().resolve()
    if path.suffix.lower() != '.json':
        raise ValueError('--json-out must name a .json file')
    if path == REPO or REPO in path.parents:
        raise ValueError('--json-out must be outside the repository')
    if path.exists():
        raise ValueError('--json-out file already exists; it is never overwritten')
    return path


def _write_result(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'x', encoding='utf-8') as handle:
        json.dump(record, handle, indent=2, ensure_ascii=False)
        handle.write('\n')


def _make_teacher(args, settings, tool):
    if args.live:
        return LocalQwenWorkflowTeacher(settings, deadline=args.deadline)
    return LocalQwenWorkflowTeacher(client=_MockClient(tool), client_provenance='mock', deadline=args.deadline)


def _run_tool(args, settings, tool, out):
    """Ask one tool at the three levels plus x.x, print it, and return what was found."""
    recorder = _RecordingTeacher(_make_teacher(args, settings, tool))
    rows = _ask_all(settings, recorder, tool)
    diagnoses = _diagnoses(recorder, rows, verified_lessons()[tool])
    _show('%s (%s)' % (tool, 'live' if args.live else 'mock'), rows, out, diagnoses)
    answered_by_model = all(
        body.get('teacher') == 'local_qwen' and body.get('teacher_status') == 'answered'
        for name, body, _elapsed in rows if name in LEVELS)
    restart_ok = rows[-1][1].get('restart') is True and rows[-1][1].get('teacher') == 'stub'
    texts = {name: body.get('text', '') for name, body, _elapsed in rows if name in LEVELS}
    overlaps = {'%s/%s' % (a, b): round(text_similarity(texts[a], texts[b]), 2) for a, b in combinations(LEVELS, 2)}
    out.write('level overlap (0 = different, 1 = identical; levels above %.2f are replaced by built-in text): %s\n' % (
        UNDIFFERENTIATED_THRESHOLD, ', '.join('%s %.2f' % item for item in overlaps.items())))
    out.write('total model time: %d ms (%s)\n' % (
        sum(elapsed for name, _body, elapsed in rows if name in LEVELS),
        ', '.join('%s %d ms' % (name, elapsed) for name, _body, elapsed in rows if name in LEVELS)))
    return {'tool': tool, 'rows': rows, 'diagnoses': diagnoses, 'overlaps': overlaps,
            'answered': answered_by_model, 'restart_ok': restart_ok}


def _fallback_check(args, settings, directory, tool, out):
    """One request that cannot succeed (a dead loopback port in live mode) must show the built-in lesson."""
    if args.live:
        broken = LocalQwenWorkflowTeacher(_settings(directory, ollama_url=UNREACHABLE), deadline=min(args.deadline, 20.0))
        fallback_settings = _settings(directory, ollama_url=UNREACHABLE)
    else:
        broken = LocalQwenWorkflowTeacher(client=_MockClient(tool, fail=True), client_provenance='mock')
        fallback_settings = settings
    fallback = _ask_all(fallback_settings, broken, tool)
    _show('fallback check (model unavailable)', fallback[:1], out)
    fallback_ok = fallback[0][1].get('teacher') == 'stub' and str(fallback[0][1].get('teacher_status', '')).startswith('fallback')
    out.write('fallback shown as built-in lesson: %s\n' % fallback_ok)
    return dict(_row_record(*fallback[0]), shown_as_built_in=fallback_ok)


def _tool_record(found):
    rows = found['rows']
    return {
        'tool': found['tool'],
        'levels': [_row_record(*row, found['diagnoses'].get(row[0])) for row in rows if row[0] in LEVELS],
        'restart': _row_record(*rows[-1]), 'level_overlap': found['overlaps'],
        'live_result': found['answered'] and found['restart_ok'],
    }


def _not_answered(found):
    """Level -> status for each level of one tool that was not answered by the model."""
    return {name: (body.get('teacher_status') if body.get('teacher_status') != 'answered' else 'answered by ' + str(body.get('teacher')))
            for name, body, _elapsed in found['rows'] if name in LEVELS
            and not (body.get('teacher') == 'local_qwen' and body.get('teacher_status') == 'answered')}


def main(argv=None, out=None):
    out = out or sys.stdout
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--live', action='store_true', help='contact the local Ollama service (default is --mock)')
    parser.add_argument('--tool', choices=TOOLS + ('all',), default='strings',
                        help='one tool, or "all" to run the seven in catalog order (one local request per level per tool, same loopback-only guarantees)')
    parser.add_argument('--deadline', type=float, default=120.0, help='seconds per model answer (1-180)')
    parser.add_argument('--skip-fallback-check', action='store_true')
    parser.add_argument('--json-out', metavar='PATH', help='also write texts, status and timings to a new .json file outside the repository')
    args = parser.parse_args(argv)
    if not 1 <= args.deadline <= 180:
        parser.error('--deadline must be between 1 and 180')
    result_path = None
    if args.json_out:
        try:
            result_path = _result_path(args.json_out)
        except ValueError as error:
            parser.error(str(error))
    open_switches = [name for name in CLOSED_SWITCHES if os.environ.get(name) == '1']
    if open_switches:
        out.write('Refusing to run: %s must not be set to 1 for this demo.\n' % ', '.join(open_switches))
        return 2
    everything = args.tool == 'all'
    tools = TOOLS if everything else (args.tool,)
    with tempfile.TemporaryDirectory() as directory:
        settings = _settings(directory)
        if args.live:
            out.write('LIVE: requests go only to %s (model %s). Nothing else is contacted.\n' % (settings.ollama_url, settings.model))
            if everything:
                out.write('All seven tools: %d model requests (one per level per tool), one after the other, up to %g seconds each.\n' % (
                    len(tools) * len(LEVELS), args.deadline))
        else:
            out.write('MOCK: in-process fake model, no network. This does not validate the live model.\n')
        results = []
        for tool in tools:
            if everything:
                out.write('\n##### tool %d of %d: %s\n' % (len(results) + 1, len(tools), tool))
            found = _run_tool(args, settings, tool, out)
            results.append(found)
            if args.live:
                out.write('LIVE RESULT%s: all three level answers by local Qwen = %s; x.x restart from stub = %s\n' % (
                    ' (%s)' % tool if everything else '', found['answered'], found['restart_ok']))
        fallback_record = None
        if not args.skip_fallback_check:
            # One refused request is enough for the whole run: it tests the fallback path, not a tool.
            fallback_record = _fallback_check(args, settings, directory, tools[0], out)
        passed = [found['tool'] for found in results if found['answered'] and found['restart_ok']]
        if everything and args.live:
            out.write('\nALL TOOLS LIVE RESULT: %d of %d tools answered by local Qwen at all three levels: %s\n' % (
                len(passed), len(tools), ', '.join(passed) or 'none'))
            for found in results:
                missed = _not_answered(found)
                if missed:
                    out.write('  not validated: %s (%s)\n' % (found['tool'], ', '.join('%s %s' % item for item in missed.items())))
            out.write('Texts were not judged here. Read each answer; overlap and reuse numbers are not a quality score.\n')
        elif everything:
            out.write('\nMOCK RESULT only, for all seven tools. Live model validation: NOT DONE.\n')
        elif not args.live:
            out.write('MOCK RESULT only. Live model validation: NOT DONE.\n')
        if result_path is not None:
            base = {
                'written_at': datetime.now().astimezone().isoformat(timespec='seconds'),
                'mode': 'live' if args.live else 'mock', 'tool': args.tool,
                'model': settings.model if args.live else None, 'deadline_seconds': args.deadline,
            }
            if everything:
                base.update({
                    'tools': [_tool_record(found) for found in results],
                    'fallback_check': fallback_record,
                    'tools_answered_by_model': passed if args.live else None,
                    'live_result': (len(passed) == len(tools)) if args.live else None,
                })
            else:
                found = results[0]
                base.update({
                    'levels': [_row_record(*row, found['diagnoses'].get(row[0])) for row in found['rows'] if row[0] in LEVELS],
                    'restart': _row_record(*found['rows'][-1]), 'level_overlap': found['overlaps'],
                    'fallback_check': fallback_record,
                    'live_result': (found['answered'] and found['restart_ok']) if args.live else None,
                })
            _write_result(result_path, base)
            out.write('results written to %s\n' % result_path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
