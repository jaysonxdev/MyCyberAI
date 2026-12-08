"""Synthetic offline controls only; mocked transport is never real-model evidence."""
import contextlib
import copy
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from tools.qwen_eval.approval_authority import ApprovalAuthority, ApprovalRecord
from tools.qwen_eval.client import OllamaClient, RecordedClient, request_sha256
from tools.qwen_eval.harness import EvalHarness
from tools.qwen_eval.models import (APPROVED_MODEL_TAG, SETTINGS_CANONICAL_SHA256,
    LABEL_NO_LIVE_EVIDENCE, LABEL_INCOMPLETE_LIVE, LABEL_LIVE_EVIDENCE,
    LABEL_SYNTHETIC_FIXTURE, EvalCase, GradeStatus)
from tools.qwen_eval.provisioning import load_authority, load_records
from tools.qwen_eval import runner, monitor

ROOT = Path(__file__).resolve().parents[1]


class Response:
    def __init__(self, body=None):
        self.body = body or {"response": "Synthetic response for offline transport testing", "model": APPROVED_MODEL_TAG, "done": True}
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self): return json.dumps(self.body).encode()


class C0Controls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="c0-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.key = bytes(range(32))  # Synthetic deterministic test key, never an operator key.
        self.db = self.folder / "nonces.sqlite3"
        self.auth = ApprovalAuthority.provision(self.db, self.key, {"fixture-owner"})
        self.case = EvalCase("C0", "C0", "Synthetic offline question", {})
        self.record = self.make_record()

    def make_record(self, prompt=None, **changes):
        now = dt.datetime.now(dt.timezone.utc)
        body = ApprovalRecord("synthetic-approval", "fixture-owner", "mycyberai:gate_c:pilot",
            APPROVED_MODEL_TAG, now.isoformat(), (now + dt.timedelta(hours=1)).isoformat(),
            "synthetic-nonce", "", protocol_version=2,
            request_sha256=request_sha256(OllamaClient.DEFAULT_ENDPOINT, prompt or self.case.prompt),
            store_id=self.auth.live_store_id()).to_dict()
        body.update(changes)
        body["signature"] = self.auth.compute_signature(body)
        return body

    def client(self, auth=None, **kwargs):
        client = OllamaClient(allow_live_inference=True, authority=auth or self.auth, **kwargs)
        return client

    def verify(self, record=None, authority=None):
        return (authority or self.auth).verify_approval(record or self.record,
            require_durable=True, expected_request_sha256=request_sha256(OllamaClient.DEFAULT_ENDPOINT, self.case.prompt))

    def test_valid_approval_once_and_restart_replay(self):
        self.assertTrue(self.verify()[0])
        new = ApprovalAuthority(self.key, {"fixture-owner"}, self.db, require_existing_store=True)
        self.assertFalse(self.verify(authority=new)[0])

    def test_separate_process_restart_rejects_consumed_approval(self):
        self.assertTrue(self.verify()[0])
        record_file = self.folder / "record.json"
        record_file.write_text(json.dumps(self.record))
        code = """import sys,json,socket
def deny(*a,**k):raise AssertionError('network forbidden')
socket.socket.connect=deny;socket.create_connection=deny;socket.getaddrinfo=deny
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from tools.qwen_eval.approval_authority import ApprovalAuthority
from tools.qwen_eval.client import request_sha256,OllamaClient
a=ApprovalAuthority(bytes.fromhex(sys.argv[2]),{'fixture-owner'},Path(sys.argv[3]),require_existing_store=True)
r=json.loads(Path(sys.argv[4]).read_text())
ok,reason=a.verify_approval(r,require_durable=True,expected_request_sha256=request_sha256(OllamaClient.DEFAULT_ENDPOINT,'Synthetic offline question'))
assert not ok and 'Replay' in reason, reason
print('SEPARATE_PROCESS_REPLAY_DENIED')
"""
        r = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(ROOT), self.key.hex(), str(self.db), str(record_file)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("SEPARATE_PROCESS_REPLAY_DENIED", r.stdout)

    def test_concurrent_consumption_has_exactly_one_winner(self):
        def attempt(_):
            auth = ApprovalAuthority(self.key, {"fixture-owner"}, self.db, require_existing_store=True)
            return self.verify(authority=auth)[0]
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(8))), 1)

    def test_scope_model_endpoint_settings_request_and_store_are_bound(self):
        for changes in ({"subject_scope":"other"}, {"model_tag":"qwen3.5:9b"},
                        {"endpoint_url":"http://localhost:11434"}, {"settings_hash":"0"*64},
                        {"request_sha256":"0"*64}, {"store_id":"0"*64}):
            with self.subTest(changes=changes):
                self.assertFalse(self.verify(self.make_record(**changes))[0])
        self.assertTrue(self.verify()[0], "Invalid requests must not consume the legitimate nonce")

    def test_tamper_issuer_signature_and_fields_fail_closed(self):
        for field in ("issuer", "signature", "endpoint_url", "nonce", "request_sha256", "store_id"):
            record = dict(self.record); record[field] = "forged"
            self.assertFalse(self.verify(record)[0], field)
        for signature in (None, [], "", "z"*64, "\u00e9"*64):
            record = dict(self.record);record["signature"] = signature
            self.assertFalse(self.verify(record)[0])

    def test_expired_future_naive_and_overlong_approvals_rejected(self):
        now = dt.datetime.now(dt.timezone.utc)
        for changes in (
            {"issued_at_iso":(now-dt.timedelta(hours=2)).isoformat(),"expires_at_iso":(now-dt.timedelta(hours=1)).isoformat()},
            {"issued_at_iso":(now+dt.timedelta(minutes=1)).isoformat()},
            {"issued_at_iso":now.replace(tzinfo=None).isoformat()},
            {"expires_at_iso":(now+dt.timedelta(hours=25)).isoformat()}):
            self.assertFalse(self.verify(self.make_record(**changes))[0])

    def test_missing_corrupted_and_reset_store_fail_without_creation(self):
        self.db.unlink()
        self.assertFalse(self.verify()[0]); self.assertFalse(self.db.exists())
        self.db.write_bytes(b"not sqlite")
        self.assertFalse(self.verify()[0]); self.assertEqual(self.db.read_bytes(), b"not sqlite")
        self.db.unlink()
        ApprovalAuthority.provision(self.db, self.key, {"fixture-owner"})
        self.assertFalse(self.verify()[0], "Newly provisioned store must reject old approvals")

    def test_missing_or_short_key_and_memory_only_authority_rejected(self):
        for auth in (ApprovalAuthority(), ApprovalAuthority(b"short", {"fixture-owner"}),
                     ApprovalAuthority(self.key, {"fixture-owner"})):
            self.assertFalse(self.verify(authority=auth)[0])

    def test_bad_authority_type_never_reaches_transport(self):
        client = OllamaClient(allow_live_inference=True, authority=object())
        with patch.object(client.opener, "open") as transport:
            with self.assertRaises(RuntimeError): client.generate(self.case.prompt, approval_record=self.record)
            transport.assert_not_called()

    def test_wrong_prompt_endpoint_or_approval_cannot_reach_transport(self):
        client = self.client()
        with patch.object(client.opener, "open") as transport:
            with self.assertRaises(RuntimeError): client.generate("different question", approval_record=self.record)
            transport.assert_not_called()
        with self.assertRaises(ValueError): self.client(endpoint="http://127.0.0.1:11434/evil")
        with patch("socket.gethostbyname", return_value="192.0.2.1"):
            with self.assertRaises(ValueError): self.client(endpoint="http://localhost:11434")

    def test_successful_mock_transport_is_request_bound_and_not_reusable(self):
        client = self.client()
        with patch.object(client.opener, "open", return_value=Response()) as transport:
            result = client.generate(self.case.prompt, approval_record=self.record)
            self.assertEqual(result["settings"]["model"], APPROVED_MODEL_TAG)
            self.assertTrue(result["metadata"]["approval_verified"])
            self.assertNotEqual(result["metadata"]["approval_provenance"]["signature"], self.record["signature"])
            self.assertEqual(json.loads(transport.call_args.args[0].data)["prompt"], self.case.prompt)
            with self.assertRaises(RuntimeError): client.generate(self.case.prompt, approval_record=self.record)
            self.assertEqual(transport.call_count, 1)

    def test_http_success_is_not_enough_for_live_classification(self):
        for body in ({"response":"text","model":APPROVED_MODEL_TAG,"done":False},
                     {"response":"text","model":"wrong","done":True},
                     {"response":"","model":APPROVED_MODEL_TAG,"done":True}):
            record = self.make_record(nonce=str(body))
            client = self.client()
            with patch.object(client.opener,"open",return_value=Response(body)):
                with self.assertRaises(RuntimeError):client.generate(self.case.prompt,approval_record=record)
            self.assertEqual(client.evidence_classification, LABEL_NO_LIVE_EVIDENCE)

    def test_refused_run_never_claims_live_or_verified_approval_label(self):
        client = OllamaClient(allow_live_inference=True)
        harness = EvalHarness(client, self.folder / "refused")
        with patch.object(client.opener,"open") as transport:
            manifest = harness.run_all_suites([("C0","offline",[self.case],1.0)],approval_id="Max")
            transport.assert_not_called()
        self.assertEqual(manifest.evidence_classification,LABEL_NO_LIVE_EVIDENCE)
        self.assertIsNone(manifest.approval_provenance)
        self.assertEqual(manifest.suite_reports["C0"].results[0].evidence_type,LABEL_NO_LIVE_EVIDENCE)

    def test_mixed_run_is_incomplete_and_stops_on_refusal(self):
        client = self.client(approval_records={"C0":self.record})
        cases = [self.case, EvalCase("C1","C0","unsigned",{}),EvalCase("C2","C0","never sent",{})]
        with patch.object(client.opener,"open",return_value=Response()) as transport:
            manifest = EvalHarness(client,self.folder/"partial").run_all_suites([("C0","offline",cases,1.0)])
        self.assertEqual(manifest.evidence_classification,LABEL_INCOMPLETE_LIVE)
        self.assertEqual(len(manifest.suite_reports["C0"].results),2)
        self.assertEqual(transport.call_count,1)

    def test_grader_error_preserves_completed_response_as_incomplete_evidence(self):
        def broken(_): raise RuntimeError("Synthetic grader failure")
        self.case.expected_criteria={"dynamic_eval":broken}
        client=self.client(approval_records={"C0":self.record})
        with patch.object(client.opener,"open",return_value=Response()):
            manifest=EvalHarness(client,self.folder/"grader-error").run_all_suites([("C0","synthetic",[self.case],1.0)])
        self.assertEqual(manifest.evidence_classification,LABEL_INCOMPLETE_LIVE)
        result=manifest.suite_reports["C0"].results[0]
        self.assertEqual(result.status,GradeStatus.ERROR)
        self.assertIn("Synthetic response",result.raw_response)
        self.assertTrue(result.metadata["approval_verified"])

    def test_malformed_prompt_cannot_authorize_a_different_wire_request(self):
        client=self.client()
        with patch.object(client.opener,"open") as transport:
            for bad in (42,{},True,[{}],[{"role":"user","content":1}]):
                with self.assertRaises((ValueError,TypeError)):
                    client.generate(bad,approval_record=self.record)
            transport.assert_not_called()

    def test_recorded_run_stays_synthetic_regardless_of_target_tag(self):
        client = RecordedClient({"C0":"Synthetic fixture response"})
        manifest = EvalHarness(client,self.folder/"recorded").run_all_suites([("C0","offline",[self.case],1.0)],approval_id="forged")
        self.assertEqual(manifest.evidence_classification,LABEL_SYNTHETIC_FIXTURE)
        self.assertIsNone(manifest.approval_provenance)

    def test_run_paths_do_not_overwrite_evidence_or_escape(self):
        harness = EvalHarness(RecordedClient({"C0":"fixture"}),self.folder/"paths")
        suites = [("C0","offline",[self.case],1.0)]
        with self.assertRaises(ValueError): harness.run_all_suites(suites,run_id="../escape")
        harness.run_all_suites(suites,run_id="fixed")
        before = {p.name:p.read_bytes() for p in harness.output_dir.iterdir()}
        with self.assertRaises(FileExistsError):harness.run_all_suites(suites,run_id="fixed")
        self.assertEqual(before,{p.name:p.read_bytes() for p in harness.output_dir.iterdir()})
        with self.assertRaises(ValueError):EvalHarness(RecordedClient({}),ROOT/"forbidden-output")
        self.assertFalse((ROOT/"forbidden-output").exists())

    def test_existing_manifest_alone_blocks_requests_and_new_case_file(self):
        client=self.client(approval_records={"C0":self.record})
        harness=EvalHarness(client,self.folder/"old-manifest")
        existing=harness.output_dir/"fixed_manifest.json";existing.write_text("preserved original")
        with patch.object(client.opener,"open") as transport:
            with self.assertRaises(FileExistsError):
                harness.run_all_suites([("C0","synthetic",[self.case],1.0)],run_id="fixed")
            transport.assert_not_called()
        self.assertEqual(existing.read_text(),"preserved original")
        self.assertFalse((harness.output_dir/"fixed_cases.jsonl").exists())
        self.assertTrue(self.verify()[0],"Refused output reuse must not consume approval")

    def test_live_cli_requires_explicit_external_output(self):
        config=self.provision_files();bundle=self.folder/"explicit-output.json"
        bundle.write_text(json.dumps({"protocol_version":2,"records":{"C0":self.record}}))
        args=["runner","--client","ollama","--allow-live-inference","--authority-config",str(config),"--approval-file",str(bundle)]
        with patch.object(sys,"argv",args),patch("urllib.request.build_opener") as factory:
            with self.assertRaises(SystemExit) as exc:runner.main()
        self.assertEqual(exc.exception.code,1);factory.assert_not_called()

    def provision_files(self):
        key = self.folder/"key.bin";key.write_bytes(self.key)
        config = self.folder/"authority.json"
        config.write_text(json.dumps({"version":2,"key_file":str(key),"state_file":str(self.db),"trusted_issuers":["fixture-owner"]}))
        return config

    def test_loader_uses_existing_owner_store_and_never_provisions_missing_one(self):
        config = self.provision_files()
        self.assertEqual(load_authority(config).live_store_id(),self.auth.live_store_id())
        self.db.unlink()
        with self.assertRaises((OSError,RuntimeError)):load_authority(config)
        self.assertFalse(self.db.exists())

    def test_loader_rejects_duplicate_json_and_untrusted_empty_metadata(self):
        file = self.folder/"bad.json";file.write_text('{"protocol_version":2,"records":{},"records":{}}')
        with self.assertRaises(ValueError):load_records(file)
        for data in ({}, {"version":2,"trusted_issuers":[]}, {"protocol_version":2,"records":[]}):
            file.write_text(json.dumps(data))
            with self.assertRaises((ValueError,KeyError)):load_authority(file)

    def test_cli_missing_authority_does_not_create_output(self):
        out = self.folder/"no-output"
        with patch.object(sys,"argv",["runner","--client","ollama","--allow-live-inference","--approval-id","Max","--output-dir",str(out)]):
            with self.assertRaises(SystemExit) as exc:runner.main()
        self.assertEqual(exc.exception.code,1);self.assertFalse(out.exists())

    def test_cli_wires_authority_and_record_for_every_selected_case_offline(self):
        config = self.provision_files();bundle=self.folder/"approvals.json"
        bundle.write_text(json.dumps({"protocol_version":2,"records":{"C0":self.record}}))
        args=["runner","--client","ollama","--allow-live-inference","--authority-config",str(config),"--approval-file",str(bundle),"--output-dir",str(self.folder/"cli")]
        with patch.object(sys,"argv",args),patch.object(runner,"get_all_suites",return_value=[("C0","synthetic transport",[self.case],1.0)]),patch("urllib.request.build_opener") as factory,contextlib.redirect_stdout(io.StringIO()):
            factory.return_value.open.return_value=Response()
            runner.main()
        factory.return_value.open.assert_called_once()

    def test_stdlib_only_imports_and_mock_runner_without_site_packages(self):
        code="""import sys,runpy,socket
sys.path.insert(0,sys.argv[1])
def deny(*a,**k):raise AssertionError('network forbidden')
socket.socket.connect=deny;socket.create_connection=deny
sys.argv=['runner','--client','mock','--suite','E1','--output-dir',sys.argv[2]]
try:runpy.run_module('tools.qwen_eval.runner',run_name='__main__')
except SystemExit as exc:assert exc.code==2,exc.code
assert not any('site-packages' in p for p in sys.path)
print('STDLIB_ONLY_MOCK_PASS')
"""
        result=subprocess.run([sys.executable,"-I","-S","-B","-c",code,str(ROOT),str(self.folder/"stdlib")],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertIn("STDLIB_ONLY_MOCK_PASS",result.stdout)

    def test_stdlib_only_approved_cli_with_synthetic_transport(self):
        config=self.provision_files();bundle=self.folder/"stdlib-bundle.json"
        bundle.write_text(json.dumps({"protocol_version":2,"records":{"C0":self.record}}))
        code="""import sys,json,socket,contextlib,io
from unittest.mock import patch
sys.path.insert(0,sys.argv[1])
def deny(*a,**k):raise AssertionError('network forbidden')
socket.socket.connect=deny;socket.create_connection=deny;socket.getaddrinfo=deny
from tools.qwen_eval import runner
from tools.qwen_eval.models import EvalCase
class Reply:
 def __enter__(self):return self
 def __exit__(self,*a):pass
 def read(self):return json.dumps({'response':'Synthetic offline response','model':'qwen2.5:7b','done':True}).encode()
a,b,out=sys.argv[2:5]
sys.argv=['runner','--client','ollama','--allow-live-inference','--authority-config',a,'--approval-file',b,'--output-dir',out]
with patch.object(runner,'get_all_suites',return_value=[('C0','synthetic',[EvalCase('C0','C0','Synthetic offline question',{})],1.0)]),patch('urllib.request.build_opener') as factory,contextlib.redirect_stdout(io.StringIO()):
 factory.return_value.open.return_value=Reply()
 runner.main()
 factory.return_value.open.assert_called_once()
assert not any('site-packages' in p for p in sys.path)
print('STDLIB_APPROVAL_PATH_WITH_MOCK_TRANSPORT')
"""
        result=subprocess.run([sys.executable,"-I","-S","-B","-c",code,str(ROOT),str(config),str(bundle),str(self.folder/"stdlib-cli")],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("STDLIB_APPROVAL_PATH_WITH_MOCK_TRANSPORT",result.stdout)

    def test_document_and_frozen_case_bindings(self):
        plan=json.loads((ROOT/'docs/gate-c-c0/C1_CASE_MANIFEST.json').read_text())
        from tools.qwen_eval.suites import get_all_suites
        cases=[c for _,_,cs,_ in get_all_suites() for c in cs]
        self.assertEqual([c.case_id for c in cases],[c['case_id'] for c in plan['cases']])
        self.assertEqual(len({c.case_id for c in cases}),len(cases))
        for entry,case in zip(plan['cases'],cases):
            self.assertEqual(entry['request_sha256'],request_sha256(OllamaClient.DEFAULT_ENDPOINT,case.prompt))
        for name,digest in plan['instrument_sha256'].items():
            self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(),digest,name)
        self.assertEqual(plan['private_held_out_accessed'],False)
        correction=json.loads((ROOT/'docs/gate-c-c0/HISTORICAL_EVIDENCE_CORRECTION.json').read_text())
        self.assertEqual(hashlib.sha256((ROOT/correction['original_path']).read_bytes()).hexdigest(),correction['original_sha256'])
        self.assertEqual(correction['classification'],LABEL_SYNTHETIC_FIXTURE)
        self.assertEqual(correction['live_model_cases'],0)

    def test_monitor_is_read_only_and_uses_only_local_inventory_commands(self):
        calls=[]
        def run(command,**kwargs):
            calls.append(command)
            stdout='  TCP 127.0.0.1:50000 127.0.0.1:11434 ESTABLISHED 123\n' if command[0]=='netstat' else '"python.exe","123","Console","1","123 K"\n'
            return subprocess.CompletedProcess(command,0,stdout,'')
        result=monitor.snapshot(123,run=run,platform='nt')
        self.assertEqual(result['stop_observations'],[])
        self.assertEqual([x[0] for x in calls],['netstat','tasklist'])
        self.assertIn('NOT_NETWORK_ISOLATION_PROOF',result['claim'])

    def test_monitor_flags_nonloopback_or_absent_pid_without_stopping_processes(self):
        def run(command,**kwargs):return subprocess.CompletedProcess(command,0,' TCP 127.0.0.1:50000 192.0.2.1:443 ESTABLISHED 123\n' if command[0]=='netstat' else '', '')
        result=monitor.snapshot(123,run=run,platform='nt')
        self.assertEqual(len(result['stop_observations']),2)
        with self.assertRaises(RuntimeError):monitor.snapshot(123,platform='posix')
        with self.assertRaises(ValueError):monitor.snapshot(True,platform='nt')


if __name__ == '__main__':unittest.main()
