import unittest
from unittest.mock import patch
from mycyberai.tutor.host_pipe_identity import identify_then_verify

class Tests(unittest.TestCase):
    def test_revert_precedes_any_image_or_private_check(self):
        events=[]
        def capture():events.append('identification');return {'pid':123}
        def revert():events.append('revert');return True
        def verify(x):events.append('native-image-job');return x
        self.assertEqual(identify_then_verify(capture,revert,verify),{'pid':123})
        self.assertEqual(events,['identification','revert','native-image-job'])
    def test_failed_reversion_exits_without_verification(self):
        events=[]
        with patch('mycyberai.tutor.host_pipe_identity.os._exit',side_effect=SystemExit(2)) as exit_call:
            with self.assertRaises(SystemExit):identify_then_verify(lambda:{},lambda:False,lambda x:events.append('private'))
        exit_call.assert_called_once_with(2);self.assertFalse(events)
    def test_failed_identification_still_reverts(self):
        events=[]
        def fail():raise PermissionError('SID failed')
        with self.assertRaises(PermissionError):identify_then_verify(fail,lambda:events.append('revert') or True,lambda x:events.append('private'))
        self.assertEqual(events,['revert'])

if __name__=='__main__':unittest.main()
