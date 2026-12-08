"""Passive monitoring fixtures only; no browser or process is launched."""
import subprocess
import json
from pathlib import Path
import unittest
from tools.qwen_eval import monitor


class DesktopMonitoring(unittest.TestCase):
    def snapshot(self,rows,procs='"python.exe","10"\n"ollama.exe","20"\n"ollama app.exe","30"\n'):
        def run(args,**kwargs):return subprocess.CompletedProcess(args,0,rows if args[0]=='netstat' else procs,'')
        return monitor.snapshot(10,run=run,platform='nt')
    def test_ui58093_loopback_is_labeled_but_not_isolation(self):
        r=self.snapshot(' TCP 127.0.0.1:58093 0.0.0.0:0 LISTENING 30\n')
        self.assertEqual(r['ui_port_58093']['pids'],[30]);self.assertFalse(r['network_isolation_verified'])
        self.assertFalse(r['stop_observations']);self.assertTrue(r['observed_processes'][2]['connections'][0]['local_ui_port_58093'])
    def test_ui_owner_extra_process_background_connection_is_not_missed(self):
        r=self.snapshot(' TCP 127.0.0.1:58093 0.0.0.0:0 LISTENING 40\n TCP 192.0.2.1:50000 198.51.100.1:443 SYN_SENT 40\n',json.loads((Path(__file__).resolve().parents[1]/'docs/c1-post-merge/fixtures/desktop_processes.json').read_text())['webview_processes'])
        ui=next(x for x in r['observed_processes'] if x['pid']==40)
        self.assertEqual(len(ui['connections']),2);self.assertTrue(r['stop_observations'])
        self.assertEqual(ui['connections'][1]['classification'],'EXTERNAL_OR_UNKNOWN_CONNECTION')
    def test_desktop_external_connection_without_ui_row_is_stop(self):
        r=self.snapshot(' TCP 192.0.2.1:50000 198.51.100.1:443 ESTABLISHED 30\n')
        self.assertTrue(r['stop_observations']);self.assertEqual(r['ui_port_58093']['status'],'NOT_OBSERVED_IN_THIS_SNAPSHOT')
    def test_ui_unknown_pid_or_wildcard_is_stop(self):
        for row in [' TCP 0.0.0.0:58093 0.0.0.0:0 LISTENING 30\n',' TCP 127.0.0.1:58093 0.0.0.0:0 LISTENING 99\n',' UDP 0.0.0.0:58093 *:* 30\n']:
            self.assertTrue(self.snapshot(row)['stop_observations'])
