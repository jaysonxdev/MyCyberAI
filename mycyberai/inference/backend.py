"""Opt-in Ollama-compatible adapter for the authenticated inference gateway."""
import asyncio
from .connection import GatewayClient, GatewayConnection, GatewayError
from ..model_policy import require_runtime_model
from ..model_manager import LocalModelManager, OllamaUnreachableError
from ..current import host_clock, clock_context


class GatewayOllama:
    gateway_provider = True

    def __init__(self, settings, connection, *, allowed):
        self.settings = settings
        self.client = GatewayClient(connection)
        self._active_model = require_runtime_model(settings.model)
        self.allowed = allowed
        self._pending = set()
        self._stopped = False

    @property
    def active_model(self):
        return require_runtime_model(self._active_model)

    @active_model.setter
    def active_model(self, value):
        self._active_model = require_runtime_model(value)

    def cancel_all(self):
        self._stopped = True
        for task in tuple(self._pending):
            task.cancel()

    async def close(self):
        pending = tuple(self._pending)
        self.cancel_all()
        await asyncio.gather(*pending,return_exceptions=True)

    def _check_stop(self):
        if self._stopped or self.allowed() is not True:
            raise GatewayError('Inference stopped by application policy')

    async def _request(self, path, payload=None):
        self._check_stop()
        task = asyncio.create_task(self.client.request(path,payload))
        self._pending.add(task)
        try:
            result = await task
            self._check_stop()
            return result
        finally:
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)
            self._pending.discard(task)

    async def list_installed_models(self):
        return (await self._request('/v1/models'))['models']

    async def status(self, model_name=None):
        target = require_runtime_model(self.active_model if model_name is None else model_name)
        return any(entry['name']==target for entry in await self.list_installed_models())

    async def stream(self, messages, schema=None, explanation_depth='deep', *, receipt=None, model=None):
        target = require_runtime_model(self.active_model if model is None else model)
        if explanation_depth not in {'quick','deep','mastery'}:
            raise ValueError('Invalid explanation depth')
        payload={'model':target,'messages':[{'role':'system','content':clock_context(host_clock())}]+list(messages),
                 'stream':False,'options':{'num_ctx':8192 if schema is not None else 16384,
                 'num_predict':2048 if schema is not None else {'quick':1024,'deep':4096,'mastery':6144}[explanation_depth],
                 'temperature':0}}
        if schema is not None:
            payload['format']=schema
        result = await self._request('/v1/chat',payload)
        self.last_finish_reason = result['done_reason']
        # A gateway response is neither a tool-execution receipt nor C1 verification.
        if receipt is not None:
            receipt.clear()
            receipt.update(completed=True,finish_reason=self.last_finish_reason,
                           provider='authenticated_gateway',evidence_kind=result['evidence_kind'])
        self._check_stop()
        yield result['message']['content']


class GatewayModelManager(LocalModelManager):
    async def list_installed_models(self):
        try:
            return await self.model_client.list_installed_models()
        except GatewayError:
            raise OllamaUnreachableError('Authenticated inference gateway unavailable') from None
