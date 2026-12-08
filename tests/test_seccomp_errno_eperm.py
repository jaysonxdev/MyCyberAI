"""Offline regression checks for the shared seccomp denial behavior."""
from pathlib import Path
from types import SimpleNamespace
import unittest

from mycyberai.kali_framework import attended_readonly, native_systemd
from tests import test_attended_readonly
from tests.test_native_synthetic_worker import CONFIG, IDENT


def expected_properties(item):
    return [
        f"--property=Description=MyCyberAI synthetic {item['id']} {item['plan_sha256']}",
        '--property=MemoryMax=134217728',
        '--property=MemorySwapMax=0',
        '--property=TasksMax=16',
        '--property=CPUQuota=25%',
        '--property=CPUQuotaPeriodSec=100ms',
        '--property=RuntimeMaxSec=5.0s',
        '--property=TimeoutStartSec=3s',
        '--property=TimeoutStopSec=2s',
        '--property=KillMode=control-group',
        '--property=SendSIGKILL=yes',
        '--property=ExitType=cgroup',
        '--property=NoNewPrivileges=yes',
        '--property=CapabilityBoundingSet=',
        '--property=AmbientCapabilities=',
        '--property=PrivateNetwork=yes',
        '--property=RestrictAddressFamilies=AF_UNIX',
        '--property=SystemCallFilter=~@network-io',
        '--property=SystemCallErrorNumber=EPERM',
        '--property=ProtectSystem=strict',
        '--property=ProtectHome=yes',
        '--property=PrivateTmp=yes',
        '--property=PrivateDevices=yes',
        '--property=ProtectControlGroups=yes',
        '--property=RestrictNamespaces=yes',
        '--property=InaccessiblePaths=/run/user',
        '--property=LimitCORE=0',
        '--property=UMask=0077',
    ]


class SeccompErrnoTests(unittest.TestCase):
    def assert_sandbox(self, argv, expected):
        errno = '--property=SystemCallErrorNumber=EPERM'
        network_filter = '--property=SystemCallFilter=~@network-io'
        self.assertEqual(argv.count(errno), 1)
        self.assertEqual(argv.count(network_filter), 1)
        self.assertLess(argv.index(network_filter), argv.index(errno))
        self.assertLess(argv.index(errno), argv.index('--'))
        properties = [arg for arg in argv if arg.startswith('--property=')]
        for arg in properties:
            name, value = arg.removeprefix('--property=').split('=', 1)
            self.assertNotEqual(value.lower(), 'kill')
            self.assertFalse(value.startswith('SystemCallErrorNumber='))
            if name == 'SystemCallErrorNumber':
                self.assertEqual(value, 'EPERM')
        self.assertEqual(properties, expected)

    def test_native_ordered_sandbox_properties(self):
        item = {
            'id': IDENT,
            'plan_sha256': 'c' * 64,
            'plan': {'argv': ['echo', CONFIG.sha256], 'deadline_seconds': 5.0, 'output_bytes': 4096},
        }
        self.assert_sandbox(native_systemd.launch_argv(CONFIG, item), expected_properties(item))

    def test_attended_ordered_sandbox_properties_and_identity(self):
        fixture = test_attended_readonly.Profiles()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        item = fixture.item()
        driver = attended_readonly.ReadonlyDriver(fixture.policy, SimpleNamespace())
        argv = driver._launch_argv(item)
        self.assertIn('--system', argv)
        self.assertNotIn('--user', argv)
        self.assert_sandbox(argv, [
            *expected_properties(item),
            f'--property=User={fixture.policy.config.uid}',
            f'--property=Group={fixture.policy.config.uid}',
            '--property=SupplementaryGroups=',
        ])

    def test_payloads_accept_eperm_as_network_denial(self):
        directory = Path(native_systemd.__file__).parent
        for name in ('attended_payload.py', 'native_payload.py'):
            with self.subTest(payload=name):
                source = (directory / name).read_text(encoding='utf-8')
                self.assertIn('exc.errno not in (1,13,97)', source)
