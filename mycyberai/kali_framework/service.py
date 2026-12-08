"""Simulation-only orchestration. Native worker registration deliberately does not exist."""
import asyncio
from pathlib import Path
from .authority import SimulationAuthority,UnavailableAuthority
from .inventory import lesson
from .profiles import Registry
from .store import TaskStore
from ..knowledge.repository import KnowledgeStore
from ..storage import Store


class ToolLearning:
    def __init__(self,database,*,authority=None,registry=None,clock=None,step_delay=0.01):
        if authority is not None and type(authority) is not SimulationAuthority:
            raise ValueError('Only explicit simulation authority is supported')
        if not isinstance(step_delay,(int,float)) or not 0<=step_delay<=1:raise ValueError('Invalid simulation pacing')
        self.database=str(Path(database).resolve())
        self.store=Store(self.database);self.knowledge=KnowledgeStore(self.store)
        self.tasks=TaskStore(self.database,**({'clock':clock} if clock else {}))
        self.registry=registry if registry is not None else Registry()
        if type(self.registry) is not Registry:raise ValueError('Reviewed registry required')
        self.authority=authority or UnavailableAuthority()
        self.delay=step_delay;self.runner=None;self.faulted=False;self.active=0

    def initialize(self):
        self.store.initialize();self.knowledge.initialize();self.tasks.initialize()

    def propose(self,profile_id,scope):
        if self.faulted:raise PermissionError('Scheduler fault; inspection required')
        plan=self.registry.plan(profile_id,scope)
        entry=self.knowledge.entry(plan['package'])
        if entry is None:raise ValueError('Import package metadata before proposing a demonstration')
        return self.tasks.create(plan)

    def _validate(self,item,ticket,now):
        plan=item['plan']
        if plan['kind']!='synthetic':raise PermissionError('Native workers are unqualified and disabled')
        if plan!=self.registry.plan(plan['profile'],plan['scope']):raise PermissionError('Reviewed profile changed')
        return self.authority.verify(ticket,item,now)

    def submit(self,ident,ticket):
        if self.faulted:raise PermissionError('Scheduler fault; inspection required')
        from ..tutor.contracts import canonical
        if len(canonical(ticket).encode())>4096:raise ValueError('Ticket size bound')
        self.tasks.enqueue(ident,ticket,self._validate)
        return self.tasks.public(ident)

    def engage_stop(self):
        self.faulted=True
        if self.runner is not None:self.runner.cancel()
        self.tasks.engage_stop()

    async def start(self):
        if self.runner is not None:raise RuntimeError('Scheduler already started')
        self.runner=asyncio.create_task(self._loop())

    async def close(self):
        if self.runner is not None:
            self.runner.cancel()
            try:await self.runner
            except asyncio.CancelledError:pass
            self.runner=None

    async def _loop(self):
        try:
            while True:
                item=self.tasks.claim(self._validate)
                if item is None:await asyncio.sleep(0.02);continue
                await self._simulate(item)
        except asyncio.CancelledError:raise
        except Exception:
            # Leave persisted work nonterminal for explicit restart reconciliation.
            self.faulted=True

    async def _simulate(self,item):
        self.active+=1
        try:
            profile=self.registry.get(item['plan']['profile'])
            async with asyncio.timeout(profile.deadline_seconds):
                for chunk in profile.chunks:
                    await asyncio.sleep(self.delay)
                    self.tasks.append(item,chunk)
            self.tasks.finish(item,'COMPLETED')
        except asyncio.CancelledError:
            self.tasks.finish(item,'CANCELLED','Application stopped; new approval required');raise
        except TimeoutError:self.tasks.finish(item,'EXPIRED','Simulation execution budget expired')
        except PermissionError:self.tasks.finish(item,'CANCELLED','Cancelled, stopped or authorization expired')
        except ValueError:self.tasks.finish(item,'FAILED','Bounded output limit exceeded')
        finally:self.active-=1

    def result(self,ident):
        item=self.tasks.public(ident)
        item['explanation']=('The simulation completed. Its sample output is not evidence that a command ran.'
            if item['status']=='COMPLETED' else 'This demonstration is '+item['status']+'. Partial output does not establish success.')
        item['events']=self.tasks.events(ident)
        return item

    def teach(self,package,level='beginner',confusion=0):
        return lesson(self.knowledge,package,level,confusion)
