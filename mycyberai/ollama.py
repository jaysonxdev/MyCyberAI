import json
import httpx
from .model_policy import require_runtime_model
from .current import host_clock, clock_context
from .workflow_teacher_response import _LOCAL_RESPONSE
class Ollama:
    def __init__(self, settings, *, structured_predict=2048):
        self.settings = settings
        self._active_model = require_runtime_model(getattr(settings, 'model', 'qwen2.5:7b'))
        if type(structured_predict) is not int or not 1<=structured_predict<=2048:raise ValueError('Structured generation budget')
        self.structured_predict=structured_predict

    @property
    def active_model(self):
        return require_runtime_model(self._active_model)

    @active_model.setter
    def active_model(self, name):
        self._active_model = require_runtime_model(name)

    async def status(self, model_name=None):
        target = require_runtime_model(self._active_model if model_name is None else model_name)
        async with httpx.AsyncClient(timeout=3, trust_env=False, follow_redirects=False) as client:
            response = await client.get(self.settings.ollama_url + '/api/tags')
            response.raise_for_status()
            return target in [m['name'] for m in response.json().get('models', [])]

    async def stream(self, messages, schema=None, explanation_depth='deep', *, receipt=None, model=None):
        target_model = require_runtime_model(self._active_model if model is None else model)
        self.last_finish_reason = 'stop'
        if receipt is not None:
            receipt.clear()
        messages = [{'role':'system','content':clock_context(host_clock())}] + list(messages)
        async with httpx.AsyncClient(timeout=self.settings.timeout, trust_env=False, follow_redirects=False) as client:
            async with client.stream('POST', self.settings.ollama_url + '/api/chat', json={
                'model': target_model, 'messages': messages, 'stream': True,
                **({'format': schema} if schema is not None else {}),
                'options': {'num_ctx': 16384 if schema is None else 8192,
                            'num_predict': self.structured_predict if schema is not None else {'quick':1024,'deep':4096,'mastery':6144}[explanation_depth],
                            **({'temperature': 0} if schema is not None else {})},
            }) as response:
                response.raise_for_status()
                if receipt is not None:
                    receipt.update(network_response=response.extensions.get('network_stream') is not None)
                async for line in response.aiter_lines():
                    if not line:
                        continue
                    packet = json.loads(line)
                    if packet.get('error'):
                        raise ValueError('Ollama generation failed')
                    content = packet.get('message', {}).get('content', '')
                    if content:
                        yield content
                    if packet.get('done'):
                        self.last_metrics={k:packet.get(k) for k in ('eval_count','prompt_eval_count','total_duration','eval_duration')}
                        self.last_finish_reason = packet.get('done_reason', 'stop')
                        if receipt is not None:
                            receipt.update(completed=True, finish_reason=packet.get('done_reason', 'stop'))
                            if receipt.get('network_response') and receipt['finish_reason'] == 'stop':
                                receipt['evidence'] = _LOCAL_RESPONSE
                        return
                raise ValueError('Ollama stream ended before completion')
