"""Source-only process/native doubles; never launches a watchdog or service."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock
from mycyberai.tutor.q1_active import WindowsPlatform


class WatchdogAdmissionTests(unittest.TestCase):
    def platform(self):
        return SimpleNamespace(started_tick=0,ctx={'expires_tick':60000,'boot':{},'watchdog':{'pid':42}},
            n=SimpleNamespace(tick=lambda:1,same_boot=lambda _:True,
                alive=Mock(return_value=True),observe=Mock(return_value={'pid':42})),
            event=SimpleNamespace(revoked=lambda:False),watchdog=SimpleNamespace(_handle=object(),poll=Mock(return_value=2)),
            live=SimpleNamespace(rows={},verify=Mock()))

    def test_exit_is_separate_and_does_not_query_dead_identity(self):
        p=self.platform();p.n.alive.return_value=False
        with self.assertRaisesRegex(PermissionError,'not alive; exit_code=2'):
            WindowsPlatform.check_admission(p)
        p.n.observe.assert_not_called()

    def test_missing_exit_status_remains_unknown(self):
        p=self.platform();p.n.alive.return_value=False;p.watchdog.poll.return_value=None
        with self.assertRaisesRegex(PermissionError,'exit_code=UNKNOWN'):
            WindowsPlatform.check_admission(p)

    def test_live_identity_drift_is_not_reported_as_exit(self):
        p=self.platform();p.n.observe.return_value={'pid':99}
        with self.assertRaisesRegex(PermissionError,'identity drift'):
            WindowsPlatform.check_admission(p)
        p.watchdog.poll.assert_not_called()

    def test_live_matching_identity_still_admitted(self):
        self.assertTrue(WindowsPlatform.check_admission(self.platform()))

    def test_native_observation_failure_propagates_without_admission(self):
        p=self.platform();p.n.observe.side_effect=OSError('public native double')
        with self.assertRaises(OSError):WindowsPlatform.check_admission(p)
