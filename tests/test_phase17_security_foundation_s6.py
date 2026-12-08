"""S6 blocked-authority acceptance: no file mutation or remote recovery."""
import contextlib,io,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from mycyberai.unified_agents.audit_recovery import request_recovery,main
from mycyberai.unified_agents.routes import router
class RecoveryAuthorityGate(unittest.TestCase):
 def test_unauthorized_recovery_changes_nothing(self):
  with tempfile.TemporaryDirectory() as folder:
   path=Path(folder)/'evidence';path.write_bytes(b'quarantined synthetic evidence')
   before={p.name:p.read_bytes() for p in Path(folder).iterdir()}
   for authorization in [None,'Max',{'role':'administrator'},b'audit-key-is-insufficient']:
    result=request_recovery(str(path),authorization);self.assertEqual(result['status'],'DENIED');self.assertFalse(result['changed'])
   self.assertEqual({p.name:p.read_bytes() for p in Path(folder).iterdir()},before)
 def test_cli_does_not_read_windows_credentials_or_keys(self):
  with patch.object(Path,'read_bytes',side_effect=AssertionError('must not read authority')),contextlib.redirect_stdout(io.StringIO()) as output:
   self.assertEqual(main(['--database','fixture','--authorization','fixture-key']),3)
  self.assertFalse(json.loads(output.getvalue())['recovery_enabled'])
 def test_no_http_recovery_route(self):self.assertFalse(any('recover' in r.path for r in router.routes))
