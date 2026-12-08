"""Allowlisted trusted-transport updates plus durable one-use callback intents."""
from dataclasses import dataclass,field
import secrets
import sqlite3
import threading
import time
from .replay import ReplayStore,ReplayUnavailable,CallbackDenied

@dataclass
class ValidatedMessage:
    update_id:int
    user_id:int
    chat_id:int
    message_id:int
    text:str
    is_callback:bool=False
    callback_query_id:str|None=None
    data:str|None=None
    dispatch_token:str|None=field(default=None,repr=False)

class TelegramAuthGuard:
    def __init__(self,authorized_user_id,authorized_chat_id,rate_limit_per_sec=1.0,burst_capacity=5,db_path=None,clock=time.time,session=None,callback_context=None):
        self.authorized_user_id=authorized_user_id;self.authorized_chat_id=authorized_chat_id;self.db_path=db_path;self.clock=clock
        self.rate_limit_per_sec=rate_limit_per_sec;self.burst_capacity=burst_capacity
        self._tokens=float(burst_capacity);self._last_token_refresh=clock();self._lock=threading.RLock();self._dispatch={}
        self.callback_context=callback_context or (lambda action:'DEFAULT')
        try:self.store=ReplayStore(db_path,authorized_user_id,authorized_chat_id,clock,session)
        except (ReplayUnavailable,sqlite3.Error,OSError,ValueError):self.store=None
    @property
    def ready(self):return self.store is not None
    @staticmethod
    def provision(path,user,chat,clock=time.time):return ReplayStore.provision(path,user,chat,clock)
    def issue_callback(self,action,message_id=None,ttl=300):
        if not self.ready:raise ReplayUnavailable('Replay storage unavailable; explicit local provisioning required')
        return self.store.issue(action,self.callback_context(action),message_id,ttl)
    def _rate(self):
        now=self.clock();elapsed=now-self._last_token_refresh
        if elapsed<0:return False
        self._tokens=min(float(self.burst_capacity),self._tokens+elapsed*self.rate_limit_per_sec);self._last_token_refresh=now
        if self._tokens<1:return False
        self._tokens-=1;return True
    @staticmethod
    def _binding(msg):return (msg.update_id,msg.user_id,msg.chat_id,msg.message_id,msg.text,msg.is_callback,msg.callback_query_id,msg.data)
    def consume_dispatch(self,msg):
        if not isinstance(msg,ValidatedMessage) or not isinstance(msg.dispatch_token,str):return False
        with self._lock:
            item=self._dispatch.pop(msg.dispatch_token,None)
            if not (item and item[0]>=self.clock() and item[1]==self._binding(msg)):return False
            try:
                with self.store.connection() as db:
                    self.store.now(db)
                    if self.store.metadata(db)['high_water']<msg.update_id:return False
                if msg.is_callback and self.callback_context(msg.data)!=item[2]:return False
            except (ReplayUnavailable,sqlite3.Error,OSError,ValueError,CallbackDenied):return False
            return True
    def _denied(self,reason):
        if self.store:
            try:self.store.denied(reason)
            except (ReplayUnavailable,sqlite3.Error,OSError,ValueError):return False,'REPLAY_STORAGE_UNAVAILABLE',None
        return False,reason,None
    def validate_update(self,update):
        with self._lock:
            if not self.ready:return False,'REPLAY_STORAGE_UNAVAILABLE',None
            try:
                if not isinstance(update,dict) or type(update.get('update_id')) is not int or update['update_id']<0:return self._denied('MALFORMED_UPDATE')
                callback='callback_query' in update
                if callback==('message' in update):return self._denied('AMBIGUOUS_OR_MALFORMED_UPDATE')
                body=update['callback_query'] if callback else update['message']
                if not isinstance(body,dict):return self._denied('MALFORMED_UPDATE')
                user=body.get('from',{});message=body.get('message',{}) if callback else body
                if not isinstance(user,dict) or not isinstance(message,dict) or not isinstance(message.get('chat'),dict):return self._denied('MALFORMED_UPDATE')
                uid=user.get('id');cid=message['chat'].get('id');mid=message.get('message_id')
                if type(uid) is not int or uid!=self.authorized_user_id:return self._denied('UNAUTHORIZED_USER')
                if type(cid) is not int or cid!=self.authorized_chat_id:return self._denied('UNAUTHORIZED_CHAT')
                if type(mid) is not int or mid<=0:return self._denied('MALFORMED_MESSAGE')
                cbid=body.get('id') if callback else None;data=body.get('data') if callback else None
                text='' if callback else body.get('text','')
                if callback and (not isinstance(cbid,str) or not 1<=len(cbid)<=128 or not cbid.isprintable() or cbid.strip()!=cbid or not isinstance(data,str) or len(data)>64):return self._denied('MALFORMED_CALLBACK')
                if not isinstance(text,str) or len(text)>4096:return self._denied('MALFORMED_MESSAGE')
                if not callback:
                    date=message.get('date');now=self.clock()
                    if type(date) not in (int,float) or not now-300<=date<=now+30:return self._denied('EXPIRED_OR_UNDATED_MESSAGE')
                if not self._rate():return self._denied('RATE_LIMITED')
                allowed,reason,action=self.store.consume(update['update_id'],cbid,data,mid,self.callback_context)
                if not allowed:return self._denied(reason)
                action,context_binding=action if callback else (None,None)
                msg=ValidatedMessage(update['update_id'],uid,cid,mid,text,callback,cbid,action)
                now=self.clock();self._dispatch={k:v for k,v in self._dispatch.items() if v[0]>=now}
                if len(self._dispatch)>=1000:return self._denied('DISPATCH_CAPACITY')
                msg.dispatch_token=secrets.token_urlsafe(32);self._dispatch[msg.dispatch_token]=(now+30,self._binding(msg),context_binding)
                return True,'AUTHORIZED',msg
            except PermissionError:return False,'REPLAY_PERMISSION_DENIED',None
            except (ReplayUnavailable,sqlite3.Error,OSError,ValueError,CallbackDenied,TypeError):return False,'REPLAY_STORAGE_UNAVAILABLE',None
