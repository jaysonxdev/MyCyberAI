"""Offline-only lease lifecycle. No Windows APIs, subprocesses or token creation."""
from dataclasses import dataclass, field


@dataclass
class Lifecycle:
    owner_start: int
    boot: str
    state: str = 'NEW'
    lease: bool = False
    token: bool = False
    worker_exit: bool = False
    job_empty: bool = False
    outcome: str = 'UNVERIFIED'
    blocked: bool = False
    events: list = field(default_factory=list)

    def event(self, kind, **proof):
        if self.state in ('CLOSED','OWNER_LOST','RESTARTED'):
            raise PermissionError('Terminal attempt; never reconstruct a lease')
        if kind == 'load_intent' and self.state == 'NEW':
            if not all(proof.get(k) is True for k in ('exact_fixture','fresh_profile','owner_ready','observer_ready','journal_saved')):
                raise PermissionError('Admission incomplete')
            self.token=True;self.state='LOAD_INTENT'
        elif kind == 'load_returned' and self.state == 'LOAD_INTENT':
            if proof.get('owner_start')!=self.owner_start or proof.get('boot')!=self.boot or proof.get('genuine_return') is not True:
                raise PermissionError('Wrong lease owner')
            self.lease=True;self.state='LOADED'
        elif kind == 'worker_started' and self.state == 'LOADED' and not self.blocked:
            if proof.get('lease_inherited') is not False or proof.get('job_assigned_before_resume') is not True:
                raise PermissionError('Worker authority/enrollment unsafe')
            self.state='WORKING'
        elif kind == 'worker_gone' and self.state in ('LOADED','WORKING','DRAINING'):
            self.worker_exit=proof.get('exit_verified') is True
            self.job_empty=proof.get('job_empty') is True
            self.state='DRAINING'
        elif kind == 'unload_returned' and self.lease and self.state in ('LOADED','WORKING','DRAINING'):
            if not self.worker_exit or not self.job_empty or proof.get('owner_start')!=self.owner_start or proof.get('boot')!=self.boot:
                raise PermissionError('Cannot unload before owner/exit proof')
            if proof.get('success') is True:
                self.lease=False;self.state='UNLOAD_RETURNED'
            else:
                self.state='QUARANTINED';self.blocked=True
        elif kind == 'verify_release' and self.state == 'UNLOAD_RETURNED':
            if all(proof.get(k) is True for k in ('hive_absent','profile_not_loaded','owned_registry_closed','observer_saved')):
                self.outcome='VERIFIED_RELEASE';self.state='VERIFIED'
            else:self.state='QUARANTINED';self.blocked=True
        elif kind == 'close_token' and self.state == 'VERIFIED':
            if proof.get('success') is not True:self.blocked=True;self.outcome='UNVERIFIED';self.state='QUARANTINED'
            else:self.token=False;self.state='CLOSED'
        elif kind in ('owner_crash','handle_loss','restart','observer_crash','deadline'):
            self.blocked=True;self.outcome='UNVERIFIED'
            if kind in ('owner_crash','handle_loss'):
                # Capabilities lost; this says nothing about hive/profile state.
                self.lease=False;self.token=False;self.state='OWNER_LOST'
            elif kind=='restart':self.lease=False;self.token=False;self.state='RESTARTED'
            else:self.state='QUARANTINED'
        else:raise PermissionError('Invalid lifecycle transition')
        self.events.append(kind)
        return self

    @property
    def accepted(self):
        return self.state=='CLOSED' and self.outcome=='VERIFIED_RELEASE' and not self.blocked
