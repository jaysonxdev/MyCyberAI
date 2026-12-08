"""Operator-authorized teaching-only smoke; loopback API, no tool approvals."""
import json
import time
from pathlib import Path
import httpx

OUT = Path(__file__).resolve().parents[1] / 'artifacts/teaching-smoke-20261106'
BASE = 'http://127.0.0.1:8891'


def main():
    result = {'scope': 'TEACHING_ONLY_REAL_LOCAL_QWEN', 'attempts': []}
    with httpx.Client(base_url=BASE, trust_env=False, timeout=150) as client:
        result['status_before'] = client.get('/api/status').json()
        assert result['status_before']['execution_enabled'] is False
        assert result['status_before']['model'] == 'qwen2.5:7b'
        assert result['status_before']['status'] == 'ready'
        page = client.get('/')
        page.raise_for_status()
        result['ui_http_status'] = page.status_code
        c = client.post('/api/conversations', json={'mode': 'teacher',
            'teaching_level': 'beginner', 'explanation_depth': 'quick'})
        c.raise_for_status()
        ident = c.json()['id']
        result['conversation_id'] = ident
        for prompt, cancel in [
            ('Explain what a firewall does to a complete beginner in about 120 words. Use one everyday analogy. Do not run anything.', False),
            ('In that analogy, why would it let some traffic through and block other traffic? Keep it under 100 words.', False),
            ('Teach me networking from first principles in a detailed multi-part lesson, beginning with packets and addresses. Explanation only.', True),
        ]:
            attempt = {'prompt': prompt, 'cancel_requested': cancel, 'events': []}
            result['attempts'].append(attempt)
            started = time.monotonic()
            with client.stream('POST', f'/api/conversations/{ident}/messages', json={'message': prompt}) as response:
                response.raise_for_status()
                for line in response.iter_lines():
                    if not line:
                        continue
                    event = json.loads(line)
                    attempt['events'].append(event)
                    if cancel and event['type'] == 'token':
                        break  # Same transport cancellation as browser AbortController.
            attempt['elapsed_seconds'] = round(time.monotonic() - started, 3)
            attempt['text'] = ''.join(e.get('content', '') for e in attempt['events'] if e['type'] == 'token')
            OUT.joinpath('RESULT.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
            for _ in range(50):
                state = client.get('/api/status').json()
                if not state['busy']:
                    break
                time.sleep(.1)
            attempt['busy_released'] = not state['busy']
            attempt['saved_history'] = client.get(f'/api/conversations/{ident}').json()
        result['session_list_contains_conversation'] = any(c['id'] == ident for c in client.get('/api/conversations').json())
        result['status_after'] = client.get('/api/status').json()
    OUT.joinpath('RESULT.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps({'conversation_id': ident, 'attempts': len(result['attempts']),
        'history_messages': len(result['attempts'][-1]['saved_history']['messages']),
        'status_after': result['status_after']}))


if __name__ == '__main__':
    main()
