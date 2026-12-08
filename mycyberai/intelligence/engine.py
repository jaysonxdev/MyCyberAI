"""One bounded worker; every effect has an application-owned policy check."""
import asyncio
import json
import logging
from .policy import PolicyDenied

log=logging.getLogger('mycyberai')

class ResearchEngine:
    def __init__(self, repository, policy, feeds, updates, digest, settings, step_hook=None):
        self.repository,self.policy,self.feeds,self.updates,self.digest,self.settings=repository,policy,feeds,updates,digest,settings
        self.step_hook=step_hook
        self.active=None;self.active_id=None;self.stopping=False
        self.worker_task=None;self.scheduler_task=None

    async def start(self):
        self.repository.recover()
        self.stopping=False
        self.worker_task=asyncio.create_task(self.worker())
        self.scheduler_task=asyncio.create_task(self.scheduler())

    async def stop(self):
        self.stopping=True
        for task in (self.worker_task,self.scheduler_task,self.active):
            if task: task.cancel()
        await asyncio.gather(*(t for t in (self.worker_task,self.scheduler_task,self.active) if t),return_exceptions=True)
        if self.active_id:
            self.repository.finish(self.active_id,'queued','Paused for application shutdown; resume within original deadline')

    def cancel(self, ident):
        self.policy.require('cancel','operator')
        self.repository.cancel(ident)
        if ident==self.active_id and self.active: self.active.cancel()

    def kill(self, enabled):
        self.policy.require('kill_switch','operator')
        self.repository.kill(enabled)
        if enabled and self.active: self.active.cancel()
        if enabled and getattr(self, 'on_kill', None): self.on_kill()

    async def worker(self):
        while True:
            if self.repository.queue_paused():
                await asyncio.sleep(.25);continue
            job=self.repository.claim(online=self.settings.research_online)
            if not job:
                await asyncio.sleep(.25);continue
            self.active_id=job['id']
            self.active=asyncio.create_task(self.run(job))
            try: await self.active
            except asyncio.CancelledError:
                if self.stopping: raise
            except Exception as exc:
                log.error('research_worker_failed type='+type(exc).__name__)
                self.repository.finish(job['id'],'failed','Local research worker failed')
            finally:
                if self.stopping:
                    self.repository.finish(job['id'],'queued','Application shutdown; checkpoint retained')
                self.active=None;self.active_id=None

    def guard(self, ident):
        self.policy.require('review','worker')
        job=self.repository.job(ident)
        if job['cancel_requested'] or job['status']=='cancelled': raise PolicyDenied('Job cancelled')
        if self.repository.clock()>=job['deadline']: raise TimeoutError('Session deadline reached')
        return job

    async def run(self, job):
        ident=job['id']
        try:
            remaining=min(7200,job['deadline']-self.repository.clock())
            if remaining<=0: raise TimeoutError()
            async with asyncio.timeout(remaining):
                failures=0
                for target in json.loads(job['targets']):
                    current=self.guard(ident)
                    if current['experiments']>=min(10,current['max_experiments']): break
                    with self.repository.store.connect() as db:
                        if db.execute('SELECT 1 FROM intel_experiments WHERE job_id=? AND target=?',(ident,target)).fetchone(): continue
                    await asyncio.sleep(0)
                    if self.step_hook: await self.step_hook(job,target)
                    memories=[]
                    if job['kind']=='review':
                        claims=self.repository.claims(target)
                        citations=list(dict.fromkeys(c['citation'] for c in claims))
                        sources=sorted({c['source'] for c in claims})
                        observation=f'Local cache contains {len(claims)} attributed records for {target} from: {", ".join(sources)}. This verifies cached record presence only; not the vulnerability or exploitation.'
                        hypothesis=f'{target} may be useful for a lesson about evaluating vulnerability reports. This is an untested teaching hypothesis, not a finding about any device.'
                        memories=[('verified_observation',target,observation,citations),('hypothesis',target,hypothesis,citations)]
                        result=observation
                    else:
                        if not self.settings.research_online: raise ValueError('Online metadata reads are disabled by configuration')
                        try:
                            result=await (self.feeds.sync(target) if job['kind']=='feed_sync' else self.updates.check())
                        except (PolicyDenied,PermissionError): raise
                        except Exception as exc:
                            failures+=1;result='Read failed: '+type(exc).__name__
                    self.guard(ident)
                    self.repository.checkpoint(ident,target,result,memories)
                self.guard(ident)
                self.repository.finish(ident,'failed' if failures else 'completed',
                    f'{failures} source steps failed; inspect feed status' if failures else ('Bounded evidence review completed' if job['targets']!='[]' else 'No matching cached claims. Ingest feeds first.'))
                self.digest.generate()
        except TimeoutError:
            self.repository.finish(ident,'timed_out','Session maximum duration reached')
        except asyncio.CancelledError:
            if not self.stopping: self.repository.finish(ident,'cancelled','Research cancelled')
            raise
        except (PolicyDenied,PermissionError):
            self.repository.finish(ident,'cancelled','Policy stopped research')
        except Exception as exc:
            log.warning('research_job_failed type='+type(exc).__name__)
            self.repository.finish(ident,'failed','Research failed: '+type(exc).__name__)

    async def scheduler(self):
        # Persisted feed times/digests survive restart. Offline mode still builds digests.
        while True:
            try:
                if self.settings.research_scheduler_enabled and not self.repository.queue_paused() and not self.repository.killed():
                    self.digest.generate()
                    if self.settings.research_online:
                        now=self.repository.clock()
                        if any(self.repository.feed(s)['next_due']<=now for s in ('nvd','cisa_kev','cve')):
                            self.repository.enqueue('feed_sync')
                        updates=self.repository.updates()
                        if not updates or min(u['checked_at'] for u in updates)<now-86400:
                            self.repository.enqueue('update_check')
                    # One cached evidence-review session daily, independent of network availability.
                    # A recent manual review also satisfies this schedule; never chain child jobs.
                    with self.repository.store.connect() as db:
                        last=db.execute("SELECT max(created_at) FROM intel_jobs WHERE kind='review'").fetchone()[0]
                        has_claims=db.execute('SELECT 1 FROM intel_claims LIMIT 1').fetchone()
                    if has_claims and (last is None or last < self.repository.clock()-86400):
                        self.repository.enqueue('review')
            except Exception as exc:
                log.warning('research_scheduler_failed type='+type(exc).__name__)
            await asyncio.sleep(60)

    def status(self):
        running=lambda task: bool(task and not task.done())
        return {'scheduler_enabled':self.settings.research_scheduler_enabled,
                'scheduler_task_running':running(self.scheduler_task),
                'worker_task_running':running(self.worker_task),
                'queue_paused':self.repository.queue_paused(),
                'active_job_id':self.active_id,'online_enabled':self.settings.research_online,
                'allowed_sources':list(self.settings.research_sources),
                'stored_source_success_present':any(self.repository.feed(s)['last_success'] is not None for s in ('nvd','cisa_kev','cve')),
                'collection_liveness':'ACTIVE_JOB' if running(self.active) else 'NO_ACTIVE_JOB',
                'collection_truth':'Stored success timestamps are not proof of source truth, freshness or current network activity'}
