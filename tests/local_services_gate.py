"""Approval gate for tests and scripts that start local services (t76u).

Anything that starts Chrome, opens a debug port, runs an HTTP server (uvicorn, http.server), or binds/listens on a socket
must call `require(...)` (scripts) or use `skip_unless_approved(...)` (unittest cases) from this module.
It refuses by default. Approval is two environment variables, both required, set only after the owner approved that run:

    MYCYBERAI_ALLOW_LOCAL_SERVICES=1
    MYCYBERAI_LOCAL_SERVICES_APPROVAL=<the owner's approval message id or a short reference>

The strict offline runner (tools/offline_guard/run_offline_strict.py) clears every MYCYBERAI_* variable, so gated Python
tests are skipped under it no matter what the shell has set. See docs/TESTING.md.
"""
import os
import sys
import unittest

FLAG = 'MYCYBERAI_ALLOW_LOCAL_SERVICES'
APPROVAL = 'MYCYBERAI_LOCAL_SERVICES_APPROVAL'
REFUSED_EXIT = 3


def approved(env=None):
    env = os.environ if env is None else env
    return env.get(FLAG) == '1' and bool(str(env.get(APPROVAL, '')).strip())


def refusal(what):
    return ('REFUSED (exit %d): %s starts a local service (Chrome, a debug port, an HTTP server or a listening socket). '
            'That needs the owner\'s explicit approval for this run, so nothing was started. '
            'With approval, set %s=1 and %s=<approval reference>. See docs/TESTING.md.'
            % (REFUSED_EXIT, what, FLAG, APPROVAL))


def require(what, env=None):
    """Script gate: exit with status 3 before anything starts unless approved."""
    if not approved(env):
        print(refusal(what), file=sys.stderr)
        raise SystemExit(REFUSED_EXIT)
    print('LOCAL SERVICES APPROVED for %s (approval: %s)'
          % (what, (os.environ if env is None else env).get(APPROVAL, '').strip()), file=sys.stderr)


def skip_unless_approved(what):
    """unittest gate for a test method or class; the marker lets tests prove every service-starting test is gated."""
    def decorate(obj):
        obj.__local_services_gated__ = True
        return unittest.skipUnless(approved(), refusal(what))(obj)
    return decorate
