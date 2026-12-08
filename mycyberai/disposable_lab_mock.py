"""In-process mock of a disposable lab. Not a runner and not a lab.

Nothing in this module starts a process, opens a socket, talks to Kali,
imports a laboratory runner, or calls Q1. It does not authorize a real
command. Records stay closed: the label is MOCK, ran is 0,
execution_enabled is false, native_execution is false, and q1 is BLOCKED.
The live timeout is not armed.

The ledger is memory on the mock instance. It is not the execution_audit
table. That table cannot store a live outcome, and this module does not
write to it.
"""

STATUS = 'DISPOSABLE_LAB_MOCK'
LABEL = 'MOCK'
Q1 = 'BLOCKED'
TIMEOUT_SECONDS = 30
TEMPLATE_ID = 'strings'
PROGRAM = 'strings'
FLAGS = ('-a',)
POSITIONAL = ('sample.bin',)
PREVIEW = 'strings -a sample.bin'
ISOLATION_CHECKS = (
    'network_isolated',
    'no_route_to_owner_lan',
    'no_access_to_original_project',
    'process_user_isolated',
    'filesystem_bounded',
)
_ALLOWED = frozenset({'template_id', 'program', 'flags', 'positionals'})
_SHELL = frozenset({'command', 'shell', 'cmdline', 'cmd', 'script'})
_TARGET = frozenset({'target', 'host', 'destination'})


def _closed():
    return {
        'status': STATUS,
        'label': LABEL,
        'ran': 0,
        'execution_enabled': False,
        'native_execution': False,
        'q1': Q1,
        'timeout_seconds': TIMEOUT_SECONDS,
        'timeout_armed': False,
        'timeout_status': 'NOT_ARMED',
        'contacted_host': False,
        'host_contact_attempted': False,
        'sockets_opened': 0,
        'subprocesses_started': 0,
        'laboratory_emergency_called': False,
        'host_kill_invoked': False,
        'authorizes_command': False,
        'submitted_text_stored': False,
        'live_timeout_written': False,
    }


class MockLab:
    """Fake disposable environment. Callers supply isolation booleans.

    A passing report is not a measurement of this host. A matching template
    is not permission to run it.
    """

    def __init__(self):
        self._emergency_stop = False
        self._ledger = []
        self._environments = {}
        self._seq = 0
        self.sockets_opened = 0
        self.subprocesses_started = 0
        self.laboratory_emergency_called = False
        self.host_kill_invoked = False

    @property
    def emergency_stop(self):
        return self._emergency_stop

    @property
    def ledger(self):
        return [dict(row) for row in self._ledger]

    @property
    def environments(self):
        return dict(self._environments)

    def engage_stop(self):
        """Refuse later work. Does not call a laboratory or host kill."""
        self._emergency_stop = True
        return self._record(
            outcome='stop',
            reason='engaged',
            cleanup='not_needed',
            environment_state='absent',
            mock_status='stopped',
        )

    def release_stop(self):
        """Clear the flag. Nothing starts."""
        self._emergency_stop = False
        return self._record(
            outcome='stop',
            reason='released',
            cleanup='not_needed',
            environment_state='absent',
            mock_status='released',
        )

    def submit(self, request, isolation=None):
        """Apply policy and isolation. Never starts a command."""
        if self._emergency_stop:
            return self._record(
                outcome='refusal',
                reason='emergency_stop',
                template_id='rejected',
                cleanup='not_needed',
                environment_state='absent',
                mock_status='refused',
            )
        reason, template_id = _policy(request)
        if reason is not None:
            return self._record(
                outcome='refusal',
                reason=reason,
                template_id=template_id,
                cleanup='not_needed',
                environment_state='absent',
                mock_status='refused',
            )
        failed = _failed_checks(isolation)
        if failed:
            env_id = self._reserve()
            self._destroy(env_id)
            return self._record(
                outcome='refusal',
                reason='isolation_failure',
                template_id=TEMPLATE_ID,
                cleanup='destroyed',
                environment_state='destroyed',
                environment_id=env_id,
                failed_checks=tuple(failed),
                mock_status='refused',
            )
        env_id = self._reserve()
        self._destroy(env_id)
        return self._record(
            outcome='refusal',
            reason='execution_not_enabled',
            template_id=TEMPLATE_ID,
            cleanup='destroyed',
            environment_state='destroyed',
            environment_id=env_id,
            mock_status='not_run',
            preview=PREVIEW,
        )

    def simulate_overrun(self, elapsed_seconds):
        """Clock drill. The integer is compared with 30. Nothing is contacted.

        An elapsed value above 30 marks the in-memory environment failed and
        destroyed. The live timeout stays NOT_ARMED. This is not a command.
        """
        if self._emergency_stop:
            return self._record(
                outcome='refusal',
                reason='emergency_stop',
                template_id='rejected',
                cleanup='not_needed',
                environment_state='absent',
                mock_status='refused',
            )
        if type(elapsed_seconds) is not int or elapsed_seconds < 0:
            return self._record(
                outcome='refusal',
                reason='malformed_clock',
                template_id='rejected',
                cleanup='not_needed',
                environment_state='absent',
                mock_status='refused',
            )
        env_id = self._reserve()
        self._destroy(env_id)
        if elapsed_seconds > TIMEOUT_SECONDS:
            return self._record(
                outcome='mock_timeout',
                reason='overrun',
                template_id=TEMPLATE_ID,
                cleanup='destroyed',
                environment_state='destroyed',
                environment_id=env_id,
                elapsed_seconds=elapsed_seconds,
                mock_status='failed',
            )
        return self._record(
            outcome='refusal',
            reason='execution_not_enabled',
            template_id=TEMPLATE_ID,
            cleanup='destroyed',
            environment_state='destroyed',
            environment_id=env_id,
            elapsed_seconds=elapsed_seconds,
            mock_status='not_run',
        )

    def _reserve(self):
        self._seq += 1
        ident = 'mock-env-%d' % self._seq
        self._environments[ident] = 'reserved'
        return ident

    def _destroy(self, ident):
        self._environments[ident] = 'destroyed'

    def _record(self, **fields):
        row = {
            'outcome': fields['outcome'],
            'reason': fields['reason'],
            'template_id': fields.get('template_id', 'rejected'),
            'cleanup': fields['cleanup'],
            'environment_state': fields['environment_state'],
            'mock_status': fields['mock_status'],
        }
        if 'environment_id' in fields:
            row['environment_id'] = fields['environment_id']
        if 'failed_checks' in fields:
            row['failed_checks'] = fields['failed_checks']
        if 'elapsed_seconds' in fields:
            row['elapsed_seconds'] = fields['elapsed_seconds']
        if 'preview' in fields:
            row['preview'] = fields['preview']
        if self.laboratory_emergency_called or self.host_kill_invoked:
            raise RuntimeError('Mock must not call a laboratory or host kill')
        if self.sockets_opened or self.subprocesses_started:
            raise RuntimeError('Mock must not open a socket or start a process')
        row.update(_closed())
        row['id'] = len(self._ledger) + 1
        stored = dict(row)
        self._ledger.append(stored)
        return dict(stored)


def _policy(request):
    if not isinstance(request, dict):
        return 'malformed', 'rejected'
    names = {_key_name(key) for key in request}
    if names & _SHELL:
        return 'raw_shell', 'rejected'
    if names & _TARGET:
        return 'extra_target', 'rejected'
    if not names <= _ALLOWED:
        return 'extra_field', 'rejected'
    template_id = request.get('template_id')
    program = request.get('program')
    stored = TEMPLATE_ID if template_id == TEMPLATE_ID else 'rejected'
    if template_id != TEMPLATE_ID or program != PROGRAM:
        return 'unknown_command', stored
    if request.get('flags') != FLAGS:
        return 'extra_flag', TEMPLATE_ID
    if request.get('positionals') != POSITIONAL:
        return 'extra_target', TEMPLATE_ID
    return None, TEMPLATE_ID


def _key_name(key):
    if not isinstance(key, str):
        return ''
    return key.lower().replace('-', '_').replace(' ', '_')


def _failed_checks(isolation):
    if not isinstance(isolation, dict):
        return list(ISOLATION_CHECKS)
    failed = []
    if set(isolation) != set(ISOLATION_CHECKS):
        failed.append('report_shape')
    for name in ISOLATION_CHECKS:
        if isolation.get(name) is not True:
            failed.append(name)
    return failed
