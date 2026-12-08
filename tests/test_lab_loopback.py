"""Optional REAL Nmap test: one owned loopback listener, never a VM/home target."""
import os
from pathlib import Path
import socket
import time
import unittest
from lab_runner.protocol import nmap_argv
from lab_runner.process import execute_process
from mycyberai.laboratory.evidence import summarize_nmap

try:
    from local_services_gate import skip_unless_approved
except ImportError:
    from tests.local_services_gate import skip_unless_approved
@skip_unless_approved('test_lab_loopback (listening loopback socket)')
@unittest.skipUnless(os.getenv('MYCYBERAI_LAB_LOOPBACK_TEST')=='1' and os.name=='posix' and Path('/usr/bin/nmap').is_file(),
                     'Optional real Nmap requires explicit opt-in, Linux, and existing /usr/bin/nmap; no installation is performed')
class IsolatedNmapTests(unittest.TestCase):
    def test_one_owned_loopback_tcp_listener(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen(4);port=listener.getsockname()[1]
            target={'ip':'127.0.0.1','network':'127.0.0.1/32'}
            request={'kind':'tcp_ports','ports':[port],'duration_seconds':10}
            result=execute_process(nmap_argv(target,request),time.time()+10,lambda event:None)
            self.assertEqual(result['status'],'completed')
            summary=summarize_nmap(result['stdout'],'127.0.0.1')
            self.assertEqual(summary['hosts'][0]['ports'],[{'port':port,'state':'open'}])
