"""Public, fixed-message component probe. Never a command/executor protocol."""
import asyncio
import json
from uuid import UUID

MESSAGE='MYCYBERAI_SERIAL_LINK_TEST_V1'

def frame(run_id,reply=False):
    if str(UUID(run_id))!=run_id:raise ValueError('Canonical run ID required')
    return (json.dumps({'version':1,'run_id':run_id,'message':MESSAGE,'kind':'reply' if reply else 'request'},sort_keys=True,separators=(',',':'))+'\n').encode()

def ready_frame(run_id):
    value=json.loads(frame(run_id));value['kind']='ready'
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()

async def receive(endpoint):
    raw=bytearray()
    while len(raw)<512:
        part=await endpoint.read(1)
        if not part:raise EOFError('Serial disconnected')
        if not isinstance(part,bytes) or len(part)!=1:raise ValueError('Serial read count')
        raw.extend(part)
        if part==b'\n':return bytes(raw)
    raise ValueError('Serial fixed probe frame bound')

async def send(endpoint,raw):
    while raw:
        n=await endpoint.write(raw)
        if type(n) is not int or not 0<n<=len(raw):raise ValueError('Serial write count')
        raw=raw[n:]

async def exchange(endpoint,run_id,*,guest=False,ready_handshake=False,progress=None):
    clock=asyncio.get_running_loop().time;started=clock()
    def note(phase):
        if progress is not None:progress(phase)
    try:
        async with asyncio.timeout(30):
            if guest:
                if ready_handshake:
                    await send(endpoint,ready_frame(run_id));note('GUEST_READY_SENT')
                if await receive(endpoint)!=frame(run_id):raise PermissionError('Unexpected public probe request')
                note('REQUEST_RECEIVED')
                await send(endpoint,frame(run_id,True))
                if hasattr(endpoint,'drain') and await endpoint.drain() is not True:raise PermissionError('UART output drain unconfirmed')
                note('REPLY_SENT')
            else:
                if ready_handshake:
                    note('WAITING_FOR_GUEST_READY')
                    if await receive(endpoint)!=ready_frame(run_id):raise PermissionError('Unexpected public probe ready')
                    note('GUEST_READY_RECEIVED')
                await send(endpoint,frame(run_id));note('REQUEST_SENT')
                if await receive(endpoint)!=frame(run_id,True):raise PermissionError('Unexpected public probe reply')
                note('REPLY_RECEIVED')
        elapsed=clock()-started
        if elapsed>30:raise TimeoutError('Late communication result rejected')
        return {'scope':'PUBLIC_SERIAL_LINK_ONLY','run_id':run_id,'received_fixed_message':True,'replied':guest,'communication_seconds':elapsed,'guest_execution_accepted':False}
    finally:
        # Cleanup has a separate explicit bound; it never restarts the 30s
        # communication window. A late/failed close cannot count as acceptance.
        async with asyncio.timeout(1):
            if await endpoint.close() is not True:raise PermissionError('Probe endpoint cleanup unconfirmed')
