"""Fixed serial custody entry seam. No console activation or provisioning.

An enrolled protected build must bind factory/token/closure readers. The source
checkout deliberately cannot enable a service through CLI flags or environment.
"""
from .host_custody_scm import dispatch_service
from .host_custody_enrollment import load_enrollment
from .host_custody_composition import HostComposition

# Filled only by a reviewed protected native build after enrollment. Never read
# from environment, CLI, RPC, the model or writable profile callbacks.
ENROLLED_STARTUP=None


def make_native_enrolled_startup(approved_digest,native_factory,preliminary_guard,*,enabled=False):
    """Protected-build assembly using the actual locked native file reader.
    Does not register the returned capability or activate source entrypoints.
    """
    if not enabled:raise PermissionError('Native enrolled startup disabled')
    from .host_native_enrollment import WindowsEnrollmentReader
    def startup():
        reader=WindowsEnrollmentReader(approved_digest,enabled=True)
        try:return make_enrolled_startup(reader,approved_digest,native_factory,preliminary_guard,enabled=True)()
        finally:reader.close()
    return startup


def run_enrolled(factory,service_guard,*,enabled=False):
    return dispatch_service(factory,service_guard,enabled=enabled)


def make_enrolled_startup(read_locked_metadata,approved_digest,native_factory,preliminary_guard,*,enabled=False):
    """Compile a private startup capability; never resolve callbacks from JSON.
    The preliminary guard verifies current account/image/locked bootstrap code;
    final composition additionally requires running SCM PID, job, full closure
    and privileges before private handlers/secrets/role pipes become available.
    """
    if not enabled or any(x is None for x in (read_locked_metadata,native_factory,preliminary_guard)):
        raise PermissionError('Native startup composition disabled')
    def startup():
        if preliminary_guard() is not True:raise PermissionError('Preliminary custody identity unavailable')
        profile=load_enrollment(read_locked_metadata,approved_digest,enabled=True)
        def factory():
            native=native_factory(profile)  # non-secret OS capabilities only
            try:return HostComposition(profile,native,enabled=True)
            except BaseException:
                import asyncio
                async def close_failed_startup():
                    async with asyncio.timeout(5):await native.cleanup_owned()
                asyncio.run(close_failed_startup())
                raise
        return dispatch_service(factory,preliminary_guard,enabled=True)
    return startup


def main():
    import sys
    if len(sys.argv)!=1:
        raise PermissionError('Native custody activation disabled; no console fallback')
    if ENROLLED_STARTUP is None:
        from pathlib import Path
        from .q1_io import LIVE
        if not Path(LIVE).is_file():raise PermissionError('Native custody activation disabled; no protected Q1 authorization')
        from .q1_service import qualification_startup
        return qualification_startup()
    # Startup capability owns the preliminary token/closure and independent job
    # bootstrap, then invokes the final enrollment/composition guards before keys.
    return ENROLLED_STARTUP()


if __name__=='__main__':
    try:main()
    except BaseException:raise SystemExit(2) from None
