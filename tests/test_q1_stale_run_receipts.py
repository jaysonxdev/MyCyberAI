"""Exercise actual receipt admission without Windows activation or sleeps."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from mycyberai.tutor.q1_active import WindowsPlatform


class Tests(unittest.TestCase):
    def platform(self):
        p=object.__new__(WindowsPlatform)
        p.run_id='fresh-run';p.ctx={'expires_tick':100}
        self.tick=0
        p.n=SimpleNamespace(tick=lambda:self.tick)
        p.check_admission=lambda:True
        return p

    def advance(self,_):self.tick+=20

    def test_older_watchdog_record_never_satisfies_current_run(self):
        p=self.platform()
        with patch('mycyberai.tutor.q1_active.read_public',return_value={'run_id':'06f673d0-c260-4f34-a322-b96ee974cfd4','handles_closed':True}),patch('mycyberai.tutor.q1_active.time.sleep',side_effect=self.advance):
            with self.assertRaises(TimeoutError):p._wait_record('q1-watchdog-armed.json',60)

    def test_stale_then_current_returns_only_current(self):
        p=self.platform();fresh={'run_id':'fresh-run','deadline_tick':100}
        with patch('mycyberai.tutor.q1_active.read_public',side_effect=[{'run_id':'older-run'},fresh]),patch('mycyberai.tutor.q1_active.time.sleep',side_effect=self.advance):
            self.assertIs(p._wait_record('q1-watchdog-ready.json',60),fresh)

    def test_read_access_denial_is_not_missing_or_stale(self):
        p=self.platform()
        with patch('mycyberai.tutor.q1_active.read_public',side_effect=PermissionError('public fixture')):
            with self.assertRaises(PermissionError):p._wait_record('q1-watchdog-result.json',60)
