"""Durable synthetic OS-job orchestration. No native tool or remote approval route."""
import asyncio
from .authority import UnavailableAuthority
from .native_authority import NativeSyntheticAuthority
from .native_payload import JOBS
from .native_systemd import SystemdDriver,NativeRefused
from .profiles import Profile,Registry
from .service import ToolLearning


class NativeSyntheticService(ToolLearning):
    def __init__(self,database,driver,*,authority=None,clock=None):
        if authority is not None and type(authority) is not NativeSyntheticAuthority:raise ValueError('Purpose-specific qualification authority required')
        # Driver is server-owned injection, never obtained from model text or HTTP input.
        self.driver=driver
        profiles=[Profile('systemd.synthetic.'+job+'.v1','python3','synthetic',(job,driver.config.sha256),
            'Fixed harmless Python '+job+' qualification job. No Kali tool or target.',
            'NATIVE_SYNTHETIC_UNQUALIFIED',deadline_seconds=5.0,output_bytes=4096) for job in sorted(JOBS)]
        super().__init__(database,registry=Registry(profiles),clock=clock)
        self.authority=authority or UnavailableAuthority()
        self.locked=False

    def initialize(self):
        self.driver.lock(self.database);self.locked=True
        try:super().initialize()
        except BaseException:self.driver.release();self.locked=False;raise

    def propose(self,job):
        if job not in JOBS:raise NativeRefused('No fixed synthetic execution profile')
        return super().propose('systemd.synthetic.'+job+'.v1',{'kind':'synthetic_fixture','id':'uid-'+str(self.driver.config.uid)})

    async def start(self):
        if self.runner is not None:raise RuntimeError('Coordinator already started')
        if not self.locked:raise NativeRefused('Coordinator lease unavailable')
        # Reconcile recorded intents even if the controller died during subprocess creation.
        with self.tasks.transaction() as db:
            ids=[row[0] for row in db.execute('SELECT id FROM kf_tasks WHERE attempt IS NOT NULL')]
        try:
            for ident in ids:
                item=self.tasks.get(ident)
                if item['plan']['argv'][1]!=self.driver.config.sha256:raise NativeRefused('Recorded host/artifacts changed; reconcile with original configuration')
                async with asyncio.timeout(8):
                    if await self.driver.cleanup(item) is not True:raise NativeRefused('Recovery cleanup unverified')
                with self.tasks.transaction() as db:self.tasks._event(db,ident,'NATIVE_RECONCILED_EMPTY',self.tasks._now(db))
        except BaseException:
            self.faulted=True
            try:self.tasks.engage_stop()
            finally:self.driver.release();self.locked=False
            raise
        await super().start()

    def recheck(self,item):
        current=self.tasks.get(item['id'])
        if self.faulted or self.tasks.stopped() or current['status']!='RUNNING' or current['attempt']!=item['attempt']:
            raise NativeRefused('Job stopped or stale')
        self._validate(current,current['ticket'],self.tasks.clock())
        if current['plan_sha256']!=item['plan_sha256']:raise NativeRefused('Plan changed')

    async def _loop(self):
        try:
            while not self.faulted:
                item=self.tasks.claim(self._validate)
                if item is None:await asyncio.sleep(0.02);continue
                await self._simulate(item)
        except asyncio.CancelledError:raise
        except Exception:
            self.faulted=True
            try:self.tasks.engage_stop()
            except Exception:pass # Preserve database failure, never resume work.

    def _record(self,item,status,cleanup):
        with self.tasks.transaction() as db:
            row=db.execute('SELECT * FROM kf_tasks WHERE id=?',(item['id'],)).fetchone();now=self.tasks._now(db)
            if row is None or row['attempt']!=item['attempt'] or row['status'] not in {'RUNNING','CANCEL_REQUESTED'}:
                raise NativeRefused('Final state no longer owned')
            if not cleanup:
                status='FAILED';error='CLEANUP_UNVERIFIED: attended reconciliation required'
                db.execute("UPDATE kf_meta SET value='1' WHERE key='stop'")
            else:
                error=''
                if self.tasks._stopped(db) or row['status']=='CANCEL_REQUESTED':status='CANCELLED'
                elif now>=min(row['deadline'],row['approval_expires']):status='EXPIRED'
            db.execute('UPDATE kf_tasks SET status=?,error=? WHERE id=?',(status,error,item['id']))
            self.tasks._event(db,item['id'],'NATIVE_'+status,now,'cleanup_verified='+str(cleanup))

    async def _simulate(self,item):
        self.active+=1;status='FAILED';cancelled=False;clean=False;operation=None
        try:
            budget=min(item['plan']['deadline_seconds'],item['approval_expires']-self.tasks.clock(),item['deadline']-self.tasks.clock())
            async with asyncio.timeout(max(0,budget)):
                operation=asyncio.create_task(self.driver.execute(item,lambda:self.recheck(item),lambda text:self.tasks.append(item,text)))
                while not operation.done():
                    await asyncio.wait({operation},timeout=0.02)
                    self.recheck(item)
                await operation
            status='COMPLETED'
        except asyncio.CancelledError:status='CANCELLED';cancelled=True
        except TimeoutError:status='EXPIRED'
        except (NativeRefused,PermissionError):status='FAILED'
        except Exception:status='FAILED'
        finally:
            # One cancellation is consumed above; do not cancel this cleanup a second time.
            if operation is not None:
                operation.cancel()
                await asyncio.gather(operation,return_exceptions=True)
            async def bounded_cleanup():
                async with asyncio.timeout(8):return await self.driver.cleanup(item) is True
            cleanup_task=asyncio.create_task(bounded_cleanup())
            while True:
                try:clean=await asyncio.shield(cleanup_task);break
                except asyncio.CancelledError:
                    cancelled=True;status='CANCELLED'
                    if cleanup_task.done():clean=False;break
                except Exception:clean=False;break
            self.active-=1
            if not clean:self.faulted=True
            self._record(item,status,clean)
        if cancelled:raise asyncio.CancelledError

    def engage_stop(self):
        self.faulted=True
        if self.runner is not None and not self.runner.cancelling():self.runner.cancel()
        self.tasks.engage_stop()

    async def close(self):
        try:
            if self.runner is not None:
                if not self.runner.done() and not self.runner.cancelling():self.runner.cancel()
                while not self.runner.done():
                    try:await asyncio.shield(self.runner)
                    except asyncio.CancelledError:continue
                self.runner=None
        finally:
            if self.locked:self.driver.release();self.locked=False

    def result(self,ident):
        result=super().result(ident)
        result.update(execution_backend='SYSTEMD_FIXED_SYNTHETIC',native_tools_enabled=False,
                      scheduler_faulted=self.faulted,trace_trust='UNVERIFIED_LOCAL_SYNTHETIC_TRACE')
        result['explanation']='Fixed synthetic qualification job: '+result['status']+'. No Kali tool ran; local trace is not authenticated execution evidence.'
        return result
