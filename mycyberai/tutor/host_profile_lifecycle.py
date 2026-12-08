"""Disabled profile lifecycle policy; no credential or native profile APIs.

The approved elevated supervisor owns native load/unload, never custody's
minimal token. A held profile lease is required before private handlers load.
"""
from .host_custody_enrollment import ACCOUNT_SID

class ProfileLease:
    def __init__(self,native,*,enabled=False):
        if not enabled:raise PermissionError('Profile qualification disabled')
        self.native=native;self.held=None;self.state='UNLOADED'

    def acquire(self,approval):
        if self.state!='UNLOADED':raise PermissionError('Profile lease already consumed')
        if approval!={'stage':'H-SERIAL-CUSTODY-Q1','sid':ACCOUNT_SID,'profile_changes_approved':True,'disposable_only':True}:
            raise PermissionError('Explicit profile delta approval required')
        self.state='LOADING'
        try:
            # Native capability owns exact token, canonical profile boundary,
            # query-only metadata and LoadUserProfile handle; not RPC claims.
            self.held=self.native.load_owned(ACCOUNT_SID)
            if self.held is None or self.native.verify_owned(self.held,ACCOUNT_SID) is not True:
                raise PermissionError('Profile lease identity/boundary unavailable')
            self.state='READY';return self
        except BaseException:
            self.close();raise

    def require_ready(self):
        if self.state!='READY' or self.native.verify_owned(self.held,ACCOUNT_SID) is not True:
            raise PermissionError('Profile readiness lost')
        return True

    def close(self):
        # No consent-expiry check: release only the exact owned load handle.
        if self.state=='CLOSED':return
        self.state='CLEANUP_UNCONFIRMED'
        if self.held is not None:
            if self.native.unload_owned(self.held) is not True:raise PermissionError('Profile unload unconfirmed')
            self.held=None
        elif hasattr(self.native,'reconcile_owned'):
            if self.native.reconcile_owned() is not True:raise PermissionError('Failed profile load cleanup unconfirmed')
        self.state='CLOSED'
