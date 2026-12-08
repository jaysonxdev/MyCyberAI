"""Native fixture under unchanged Windows policy; never executes blocked PowerShell."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
CSC=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'

@unittest.skipUnless(os.name=='nt' and CSC.is_file(),'Native ACL fixture requires Windows and an already installed .NET Framework compiler')
class WindowsAclRuntime(unittest.TestCase):
    def test_exact_private_dacl_and_effective_operator_access(self):
        parent=(ROOT/'data').resolve();parent.mkdir(exist_ok=True)
        folder=Path(tempfile.mkdtemp(prefix='acl-native-',dir=parent)).resolve()
        self.assertEqual(folder.parent,parent)
        self.assertTrue(folder.name.startswith('acl-native-'))
        try:
            executable=folder/'WindowsAclRehearsal.exe'
            result=subprocess.run([str(CSC),'/nologo','/out:'+str(executable),str(ROOT/'tests/WindowsAclRehearsal.cs')],
                                  capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stdout.decode(errors='replace'))
            fixture=folder/'new-nonsecret-fixture'
            result=subprocess.run([str(executable),str(fixture)],capture_output=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
            self.assertFalse(fixture.exists(),'Native fixture must clean up its own nonsecret file/directory')
            self.assertIn(b'direct write denied',result.stdout)
            # Refusing an existing directory must never delete or alter it.
            fixture.mkdir();marker=fixture/'keep.txt';marker.write_text('preserve existing data')
            result=subprocess.run([str(executable),str(fixture)],capture_output=True,timeout=15)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(marker.read_text(),'preserve existing data')
        finally:
            # Exact fresh fixture root checked before recursive cleanup; no shell deletion.
            self.assertEqual(folder.parent,parent)
            self.assertTrue(folder.name.startswith('acl-native-'))
            shutil.rmtree(folder)
