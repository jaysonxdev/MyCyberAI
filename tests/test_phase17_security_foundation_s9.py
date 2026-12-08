"""S9 version mapping and immutable historical fixture coverage."""
import hashlib,unittest
from pathlib import Path
from test_phase17_legacy_v3 import REPLACEMENTS,FIXTURE_VERSION
class VersionedContracts(unittest.TestCase):
 def test_all_six_original_cases_are_mapped(self):self.assertEqual(len(REPLACEMENTS),6);self.assertEqual(len(set(REPLACEMENTS.values())),6);self.assertEqual(FIXTURE_VERSION,3)
 def test_original_replay_source_still_preserved(self):
  root=Path.cwd();self.assertEqual((root/'tests/test_phase17_remaining_preflight.py').read_bytes(),(root/'docs/phase17-reset-repair/original-replay-test.py').read_bytes())
