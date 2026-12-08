"""Concrete disabled composition of native custody and profile byte endpoints.
Held handles/providers enter only from reviewed protected bootstrap, never JSON.
"""
from .host_custody_entry import make_native_enrolled_startup
from .host_custody_composition import HostComposition
from .host_custody_enrollment import validate_enrollment
from .host_service_evidence import WindowsServiceEvidence
from .host_owned_launches import HostNativeCapabilities
from .host_profile_readiness import CustodyProfileView,ProfileReadinessServer
from .host_profile_pipe import WindowsProfilePipe
from .host_readiness_endpoint import ReadinessEndpoint
from .host_integrated_handlers import CustodyHandlers
from .host_roles import verify_service_token
from .host_custody_enrollment import CODE_ROOT

def profile_server(supervisor,lease,custody_peer,bootstrap_guard,boot_id,*,enabled=False):
    if not enabled:raise PermissionError('Supervisor readiness registration disabled')
    server=ProfileReadinessServer(supervisor,lease,lambda:True,boot_id,enabled=True)
    # Native peer verification occurs on the connected/read endpoint BEFORE
    # status() can inspect the profile. The server is not exposed separately.
    return ReadinessEndpoint(WindowsProfilePipe(bootstrap_guard,server=True,enabled=True),custody_peer,server,enabled=True)

def native_custody(profile,closure,job,launches,supervisor_peer,supervisor_guard,authentication_id,
                   profile_path,handler_provider,owned_cleanup,*,enabled=False):
    if not enabled:raise PermissionError('Native custody assembly disabled')
    validate_enrollment(profile)
    endpoint=ReadinessEndpoint(WindowsProfilePipe(supervisor_guard,enabled=True),supervisor_peer,enabled=True)
    view=CustodyProfileView(endpoint.exchange,supervisor_guard,authentication_id,profile_path,profile['boot_id'],enabled=True)
    evidence=WindowsServiceEvidence(closure,profile['runtime_digest'],job,enabled=True)
    if type(handler_provider) is not CustodyHandlers:raise PermissionError('Exact typed handler provider required')
    def final_guard():
        return verify_service_token(evidence(),profile['account_sid'],profile['service_name'],
                                    CODE_ROOT+r'\authority\python.exe',profile['runtime_digest']) and view.require_ready()
    handler_provider.guard=final_guard
    # HostComposition establishes real token/job/closure + profile readiness
    # before asking for typed handlers. Each dispatch then binds its native peer.
    return HostNativeCapabilities(evidence,launches,handler_provider.build,owned_cleanup,view)

def registered_startup(enrollment_digest,native_factory,preliminary_guard,*,enabled=False):
    if not enabled:raise PermissionError('Protected startup registration disabled')
    return make_native_enrolled_startup(enrollment_digest,native_factory,preliminary_guard,enabled=True)
