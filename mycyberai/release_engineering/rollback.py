"""Explicit, single-use rollback rehearsals in new private temporary fixture scopes.
No production mutation or model promotion. HTTP exposes plans only.
"""
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from pathlib import Path
from .models import RollbackRecord


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",", ":"),allow_nan=False).encode()


def digest(value):return hashlib.sha256(value).hexdigest()


class RollbackManager:
    def __init__(self, *, fixture_root=None):
        self.rollback_history=[];self._lock=threading.RLock();self._key=secrets.token_bytes(32);self._plans={};self._events=[]
        self.root=None;self._root_identity=None
        if fixture_root is not None:
            root=Path(fixture_root)
            if not root.is_absolute() or root==Path(tempfile.gettempdir()).resolve() or not root.is_relative_to(Path(tempfile.gettempdir()).resolve()):
                raise PermissionError('Only a new, private temporary fixture directory may be claimed')
            self._no_links(root)
            if not root.is_dir() or any(root.iterdir()):raise PermissionError('Fixture scope must be empty; existing data is never adopted')
            self._owner(root)
            self.root=root;self._root_identity=self._identity(root)
            with self._pins():
                self._put(root/'.scope-owner',secrets.token_bytes(32))
                (root/'.evidence').mkdir(mode=0o700)

    @staticmethod
    def _identity(path):
        s=path.lstat();return (s.st_dev,s.st_ino)

    @staticmethod
    def _no_links(path):
        for p in [path,*path.parents]:
            s=p.lstat()
            if stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400:
                raise PermissionError('Symlink/reparse paths are forbidden')

    @staticmethod
    def _owner(path):
        if os.name=='nt':
            from deployment.teacher_candidate.windows_integrity import WindowsIntegrity,TRUSTED
            guard=WindowsIntegrity();guard.acl(path,TRUSTED|{guard.identity()['sid']})
        elif os.name=='posix':
            s=path.stat()
            if s.st_uid!=os.geteuid() or s.st_mode&0o077:raise PermissionError('Private owned fixture root required')
        else:raise PermissionError('Safe fixture ownership validation unavailable')

    @contextmanager
    def _pins(self):
        if self.root is None:raise PermissionError('No explicitly owned fixture scope')
        handles=[]
        if self._root_identity is not None and self._identity(self.root)!=self._root_identity:raise PermissionError('Fixture root identity changed')
        evidence=self.root/'.evidence'
        if evidence.exists():self._no_links(evidence)
        try:
            if os.name=='nt':
                from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
                import ctypes
                guard=WindowsIntegrity()
                for directory in reversed([self.root,*self.root.parents]):
                    self._no_links(directory)
                    handle=guard.create_file(str(directory),0x80,3,None,3,0x02200000,None)
                    if handle in (None,ctypes.c_void_p(-1).value):raise PermissionError('Cannot pin fixture directory ancestry')
                    handles.append(handle)
                if evidence.exists():
                    handle=guard.create_file(str(evidence),0x80,3,None,3,0x02200000,None)
                    if handle in (None,ctypes.c_void_p(-1).value):raise PermissionError('Cannot pin evidence directory')
                    handles.append(handle)
                self._owner(self.root)
                yield None
            elif os.name=='posix':
                fd=os.open(self.root.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);handles.append(fd)
                for part in self.root.parts[1:]:
                    fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);handles.append(fd)
                self._owner(self.root);yield fd
            else:raise PermissionError('Safe fixture operations unavailable')
        finally:
            for handle in reversed(handles):
                if os.name=='nt':guard.close(handle)
                else:os.close(handle)

    def _destination(self,path):
        if self.root is None:raise PermissionError('Mutating rollback is disabled without fixture authorization')
        path=Path(path)
        if '..' in path.parts or not path.is_absolute() or path.parent!=self.root or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}',path.name):
            raise PermissionError('Only a direct fixture file is eligible; traversal/nested paths rejected')
        if self._identity(self.root)!=self._root_identity:raise PermissionError('Fixture ownership changed')
        self._no_links(path);s=path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise PermissionError('A regular, unlinked fixture file is required')
        if s.st_size>8_000_000:raise ValueError('Fixture size limit exceeded')
        return path

    @staticmethod
    def _read_file(path):
        if os.name=='nt':
            from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
            import ctypes
            import msvcrt
            guard=WindowsIntegrity();handle=guard.lock_file(path)
            try:
                RollbackManager._no_links(path)
                descriptor=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY);handle=None
                with os.fdopen(descriptor,'rb') as source:
                    if os.fstat(source.fileno()).st_nlink!=1:raise PermissionError('Hardlinked fixture refused')
                    data=source.read(8_000_001)
            finally:
                if handle is not None:guard.close(handle)
        else:
            descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(descriptor,'rb') as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode) or os.fstat(source.fileno()).st_nlink!=1:raise PermissionError('Invalid fixture file')
                data=source.read(8_000_001)
        if len(data)>8_000_000:raise ValueError('Fixture exceeds size bound')
        return data

    @staticmethod
    def _put(path,data):
        with open(path,'xb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())

    def _event(self,action,plan_id,**data):
        if self.root is None:raise PermissionError('No persistent fixture audit scope')
        value=dict(action=action,plan_id=plan_id,previous=digest(canonical(self._events[-1])) if self._events else '0'*64,
                   scope='DISPOSABLE_FIXTURE_ONLY',actor_authenticated=False,**data)
        encoded=canonical(value);name=f'{len(self._events):06d}-{secrets.token_hex(8)}.json'
        self._put(self.root/'.evidence'/name,encoded);self._events.append(value)
        return str(self.root/'.evidence'/name)

    def authorize_file(self,path,payload,subsystem,target_version='v1'):
        with self._lock,self._pins():
            path=self._destination(path)
            if subsystem=='config':
                if not isinstance(payload,str) or len(payload.encode())>1_000_000:raise ValueError('Bounded JSON configuration required')
                value=json.loads(payload)
                if not isinstance(value,dict) or not isinstance(value.get('version'),str) or not value['version'].strip():raise ValueError('Configuration version required')
            elif subsystem=='db_schema':
                self._sql(payload)
            else:raise PermissionError('Unsupported rollback subsystem; model promotion is never delegated')
            return self._authorize(str(path),digest(self._read_file(path)),payload,subsystem,target_version)

    def authorize_progress(self,current,backup,target_version='v1'):
        with self._lock,self._pins():
            self._progress(current);self._progress(backup)
            if current['profile_id']!=backup['profile_id']:raise ValueError('Profile identity mismatch')
            plan=self._authorize('memory:'+str(id(current)),digest(canonical(current)),backup,'learning_progress',target_version)
            self._plans[plan['plan_id']]['object']=current
            return plan

    @staticmethod
    def _progress(value):
        if type(value) is not dict or not isinstance(value.get('profile_id'),str) or not value['profile_id'] or type(value.get('progress_map')) is not dict:
            raise ValueError('Valid profile identity/progress mapping required')
        try:encoded=canonical(value)
        except (TypeError,ValueError) as error:raise ValueError('Profile must contain finite JSON data') from error
        if len(encoded)>1_000_000:raise ValueError('Profile size limit exceeded')

    @staticmethod
    def _sql(statements):
        if not isinstance(statements,list) or not 0<len(statements)<=16 or any(not isinstance(s,str) or not re.fullmatch(r'DROP TABLE fixture_[A-Za-z0-9_]+;?',s) for s in statements):
            raise PermissionError('Only explicit DROP TABLE fixture_* rehearsal migrations are supported')

    def _authorize(self,destination,current_hash,payload,subsystem,version):
        if len(self._plans)>=100:raise ValueError('Fixture plan budget exceeded')
        if not isinstance(version,str) or not version or len(version)>128:raise ValueError('Target version required')
        frozen=json.loads(canonical(payload));value=dict(plan_id=secrets.token_hex(32),destination=destination,current_hash=current_hash,
            payload_hash=digest(canonical(frozen)),subsystem=subsystem,target_version=version,expires=time.monotonic()+300)
        value['seal']=hmac.new(self._key,canonical(value),hashlib.sha256).hexdigest()
        self._plans[value['plan_id']]=dict(manifest=copy.deepcopy(value),payload=frozen,used=False)
        return copy.deepcopy(value)

    def _consume(self,manifest,destination,payload,subsystem,version):
        if type(manifest) is not dict:raise PermissionError('Exact fixture authorization manifest required')
        entry=self._plans.get(manifest.get('plan_id'))
        if entry is None or entry['used'] or manifest!=entry['manifest'] or manifest['expires']<=time.monotonic():raise PermissionError('Unknown, changed, expired or consumed rollback plan')
        unsigned={k:v for k,v in manifest.items() if k!='seal'}
        if not hmac.compare_digest(manifest['seal'],hmac.new(self._key,canonical(unsigned),hashlib.sha256).hexdigest()):raise PermissionError('Manifest integrity failure')
        if (manifest['destination'],manifest['subsystem'],manifest['target_version'],manifest['payload_hash'])!=(destination,subsystem,version,digest(canonical(payload))):raise PermissionError('Rollback request does not match its eligible plan')
        entry['used']=True
        return entry

    def record_rollback(self,subsystem,target_version,backup_ref,steps,data_to_hash):
        rec=RollbackRecord(subsystem=subsystem,target_version=target_version,backup_reference=backup_ref,
            procedure_steps=steps,verification_hash=digest(str(data_to_hash).encode()),execution_mode='SIMULATED_PLAN_NOT_EXECUTED',outcome='PLAN_ONLY')
        self.rollback_history.append(rec);return rec

    def rollback_application_config(self,config_path,backup_config_content,target_version='v1',*,manifest=None):
        # Reject/validate ALL request data before touching the destination.
        if not isinstance(backup_config_content,str):raise ValueError('Configuration snapshot must be JSON text')
        json.loads(backup_config_content)
        with self._lock,self._pins() as directory_fd:
            path=self._destination(config_path);entry=self._consume(manifest,str(path),backup_config_content,'config',target_version)
            before=self._read_file(path)
            if digest(before)!=manifest['current_hash']:raise PermissionError('Destination changed after authorization')
            op=manifest['plan_id'];backup=self.root/'.evidence'/f'{op}.before';self._put(backup,before)
            event=self._event('PREPARED',op,destination=path.name,before_hash=digest(before),after_hash=digest(backup_config_content.encode()),backup=str(backup))
            staged=self.root/(op+'.staged');self._put(staged,backup_config_content.encode())
            try:
                self._destination(path)
                if digest(self._read_file(path))!=manifest['current_hash']:raise PermissionError('Stale destination')
                if directory_fd is None:os.replace(staged,path)
                else:os.replace(staged.name,path.name,src_dir_fd=directory_fd,dst_dir_fd=directory_fd)
                committed=self._event('COMMITTED',op,after_hash=digest(self._read_file(path)))
            except BaseException as error:
                try:self._event('FAILED_OR_UNCERTAIN',op,error_type=type(error).__name__,backup=str(backup))
                except OSError as audit_error:error.add_note('Failure audit unavailable; preserved intent/before-image: '+str(backup))
                raise
            rec=self.record_rollback('config',target_version,str(backup),['Validated bound fixture plan','Preserved before-image','Published staged JSON'],backup_config_content)
            rec.execution_mode='OBSERVED_FIXTURE_IO';rec.outcome='COMMITTED';rec.evidence=[event,committed,str(backup)];return rec

    def rollback_learning_progress(self,profile_store,backup_snapshot,*,manifest=None):
        self._progress(profile_store);self._progress(backup_snapshot)
        candidate=json.loads(canonical(backup_snapshot));before=json.loads(canonical(profile_store))
        with self._lock,self._pins():
            entry=self._consume(manifest,'memory:'+str(id(profile_store)),candidate,'learning_progress',manifest.get('target_version') if isinstance(manifest,dict) else None)
            if entry.get('object') is not profile_store or digest(canonical(profile_store))!=manifest['current_hash']:raise PermissionError('Progress ownership/state changed')
            op=manifest['plan_id'];backup=self.root/'.evidence'/f'{op}.before';self._put(backup,canonical(before))
            event=self._event('PREPARED',op,before_hash=digest(canonical(before)),backup=str(backup))
            try:
                profile_store.clear();profile_store.update(candidate)
                committed=self._event('COMMITTED',op,after_hash=digest(canonical(profile_store)))
            except BaseException:
                profile_store.clear();profile_store.update(before);raise
            rec=self.record_rollback('learning_progress',manifest['target_version'],str(backup),['Validated JSON/identity and bound fixture object','Preserved before-image','Replaced fixture mapping'],canonical(candidate).decode())
            rec.execution_mode='OBSERVED_FIXTURE_IO';rec.outcome='COMMITTED';rec.evidence=[event,committed,str(backup)];return rec

    def rollback_database_schema(self,db_path,rollback_sql_statements,target_version='v1',*,manifest=None):
        self._sql(rollback_sql_statements)
        with self._lock,self._pins():
            path=self._destination(db_path);self._consume(manifest,str(path),rollback_sql_statements,'db_schema',target_version)
            if digest(self._read_file(path))!=manifest['current_hash']:raise PermissionError('Stale database')
            if any(Path(str(path)+suffix).exists() for suffix in ['-wal','-shm','-journal']):raise PermissionError('Active SQLite sidecars are not eligible')
            op=manifest['plan_id'];backup=self.root/'.evidence'/f'{op}.before';self._put(backup,self._read_file(path))
            event=self._event('PREPARED',op,before_hash=manifest['current_hash'],backup=str(backup))
            staged=self.root/(op+'.staged');self._put(staged,self._read_file(path))
            try:
                with closing(sqlite3.connect(staged,timeout=1)) as connection,connection,closing(connection.cursor()) as cursor:
                    cursor.execute('BEGIN IMMEDIATE')
                    for sql in rollback_sql_statements:cursor.execute(sql)
                    check=cursor.execute('PRAGMA integrity_check').fetchone()
                    if check!=('ok',):raise ValueError('SQLite integrity failed')
                self._destination(path)
                if digest(self._read_file(path))!=manifest['current_hash']:raise PermissionError('Database changed during rehearsal')
                os.replace(staged,path)
                committed=self._event('COMMITTED',op,after_hash=digest(self._read_file(path)))
            except BaseException as error:
                try:self._event('FAILED_OR_UNCERTAIN',op,error_type=type(error).__name__,backup=str(backup))
                except OSError:error.add_note('Failure audit unavailable; preserved intent/before-image: '+str(backup))
                raise
            rec=self.record_rollback('db_schema',target_version,str(backup),['Validated fixture-only SQL plan','Preserved before-image','Transactional migration and integrity check'],str(rollback_sql_statements))
            rec.execution_mode='OBSERVED_FIXTURE_IO';rec.outcome='COMMITTED';rec.evidence=[event,committed,str(backup)];return rec

    def rollback_model_registry(self,*args,**kwargs):
        raise PermissionError('Model rollback must use Phase13 verified reference-only governance; raw status promotion is forbidden')

    def rollback_mobile_profile_import(self,*args,**kwargs):
        raise PermissionError('Generic profile-service mutation is not delegated; use an explicitly authorized fixture snapshot')
