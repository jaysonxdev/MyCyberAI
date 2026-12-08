"""Owned overlapped Windows pipe bytes; no pipe creation, discovery or enrollment."""
import asyncio
import ctypes as C
from ctypes import wintypes as W
import os
import time


class Overlapped(C.Structure):
    _fields_=[('internal',C.c_size_t),('high',C.c_size_t),('offset',W.DWORD),('offset_high',W.DWORD),('event',W.HANDLE)]


class OwnedWindowsPipe:
    def __init__(self,handle,guard,*,enabled=False):
        if not enabled or os.name!='nt' or guard is None or guard() is not True:
            raise PermissionError('Owned Windows byte pipe disabled')
        self.handle,self.guard,self.closed,self.close_confirmed=handle,guard,False,False
        self.pending=[]
        self.active={}
        self.byte_counts={'read':0,'write':0}
        self.event_counts={'created':0,'closed':0}
        self.k=C.WinDLL('kernel32',use_last_error=True)
        declarations=[('CreateEventW',[C.c_void_p,W.BOOL,W.BOOL,W.LPCWSTR],W.HANDLE),
          ('CloseHandle',[W.HANDLE],W.BOOL),('CancelIoEx',[W.HANDLE,C.POINTER(Overlapped)],W.BOOL),
          ('GetOverlappedResult',[W.HANDLE,C.POINTER(Overlapped),C.POINTER(W.DWORD),W.BOOL],W.BOOL),
          ('ReadFile',[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.POINTER(Overlapped)],W.BOOL),
          ('WriteFile',[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.POINTER(Overlapped)],W.BOOL),
          ('ConnectNamedPipe',[W.HANDLE,C.POINTER(Overlapped)],W.BOOL)]
        for name,args,result in declarations:
            fn=getattr(self.k,name);fn.argtypes=args;fn.restype=result

    async def _operation(self,kind,value=None):
        if self.closed or self.guard() is not True:raise PermissionError('Pipe ownership lost')
        event=self.k.CreateEventW(None,True,False,None)
        if not event:raise C.WinError(C.get_last_error())
        self.event_counts['created']+=1
        ov=Overlapped();ov.event=event;n=W.DWORD()
        buf=C.create_string_buffer(value if kind=='write' else value or 1)
        pending=False;settled=False
        self.active[id(ov)]=(ov,buf,event)
        try:
            if kind=='connect':ok=self.k.ConnectNamedPipe(self.handle,C.byref(ov))
            else:ok=getattr(self.k,'WriteFile' if kind=='write' else 'ReadFile')(self.handle,buf,len(value) if kind=='write' else value,C.byref(n),C.byref(ov))
            if not ok:
                code=C.get_last_error()
                if kind=='connect' and code==535:return 0
                if code!=997:raise C.WinError(code)
            # Even immediate overlapped completion must obtain the authoritative
            # byte count via GetOverlappedResult (lpNumberOfBytes is not enough).
            pending=True
            while pending:
                if self.k.GetOverlappedResult(self.handle,C.byref(ov),C.byref(n),False):break
                code=C.get_last_error()
                if code!=996:raise C.WinError(code)
                await asyncio.sleep(.002)
            settled=True
            if kind in self.byte_counts:self.byte_counts[kind]+=n.value
            return buf.raw[:n.value] if kind=='read' else n.value
        finally:
            if pending and not settled:
                self.k.CancelIoEx(self.handle,C.byref(ov));end=time.monotonic()+.1
                while time.monotonic()<end:
                    if self.k.GetOverlappedResult(self.handle,C.byref(ov),C.byref(n),False) or C.get_last_error()!=996:
                        settled=True;break
                    await asyncio.sleep(.002)
                if not settled:
                    # Retain native storage until process teardown; never free an
                    # OVERLAPPED/buffer still referenced by the kernel.
                    self.pending.append((ov,buf,event));event=None
            if event and self.k.CloseHandle(event):self.event_counts['closed']+=1
            self.active.pop(id(ov),None)

    async def connect(self):return await self._operation('connect')
    async def read(self,size):return await self._operation('read',size)
    async def write(self,data):return await self._operation('write',data)
    async def close(self):
        if not self.closed:
            self.closed=True
            for ov,_,_ in list(self.active.values()):self.k.CancelIoEx(self.handle,C.byref(ov))
            end=time.monotonic()+.1
            while self.active and time.monotonic()<end:await asyncio.sleep(.002)
            self.close_confirmed=(bool(self.k.CloseHandle(self.handle)) and not self.pending and not self.active
                                  and self.event_counts['created']==self.event_counts['closed'])
        return self.close_confirmed
