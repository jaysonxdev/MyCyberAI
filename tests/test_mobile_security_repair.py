"""Offline synthetic controls only: no devices, transport, or actual key exchange."""
import base64
import concurrent.futures
import hashlib
import hmac
import json
import unittest
from unittest.mock import patch
from mycyberai.mobile_companion.sync import DesktopSyncManager
from mycyberai.mobile_companion.models import SyncState

SECRET = "TEST-ONLY-SYNTHETIC-SECRET-NOT-A-REAL-DEVICE"

class MobileSecurityRepair(unittest.TestCase):
    def paired(self, source="mobile", target="desktop"):
        m = DesktopSyncManager(); m.sync_enabled = True
        code = m.request_pairing(source, target)
        self.assertTrue(m.complete_pairing(source, target, code, SECRET))
        return m

    def test_peer_substitution(self):
        m = DesktopSyncManager(); m.sync_enabled=True
        code=m.request_pairing("mobile", "desktop")
        self.assertFalse(m.complete_pairing("mobile", "attacker", code, SECRET))
        self.assertTrue(m.complete_pairing("mobile", "desktop", code, SECRET))

    def test_old_pairing_session_code(self):
        m=DesktopSyncManager();m.sync_enabled=True
        with patch("mycyberai.mobile_companion.sync.secrets.randbelow", side_effect=[1,2]):
            old=m.request_pairing("mobile", "desktop");m.request_pairing("mobile", "desktop")
        self.assertFalse(m.complete_pairing("mobile", "desktop", old, SECRET))

    def test_code_consumed_concurrently(self):
        m=DesktopSyncManager();m.sync_enabled=True;code=m.request_pairing("mobile", "desktop")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda _:m.complete_pairing("mobile", "desktop", code, SECRET),range(20)))
        self.assertEqual(sum(result),1)

    def test_pairing_expiration_and_attempt_limit(self):
        for expired in [False, True]:
            m=DesktopSyncManager();m.sync_enabled=True
            with patch("mycyberai.mobile_companion.sync.time.monotonic",return_value=0): code=m.request_pairing("mobile")
            with patch("mycyberai.mobile_companion.sync.time.monotonic",return_value=301 if expired else 1):
                for _ in range(3):self.assertFalse(m.complete_pairing("wrong", "desktop", code, SECRET))
                self.assertFalse(m.complete_pairing("mobile", "desktop", code, SECRET))

    def test_every_envelope_field_authenticated(self):
        m=self.paired();p=m.enqueue_offline_change("pkt",{"score":1})
        changes=dict(packet_id="other",source_device_id="other",target_device_id="other",session_id="0"*64,
                     message_type="other",sequence=2,protocol_version="1.0.0",timestamp="other",
                     payload_hash="0"*64,payload_data={"score":2},signature="invalid")
        for field,value in changes.items():
            with self.subTest(field=field):self.assertFalse(m.process_mock_sync(p.model_copy(update={field:value})))
        self.assertTrue(m.process_mock_sync(p))

    def test_standard_jws_signing_input(self):
        m=self.paired();p=m.enqueue_offline_change("pkt",{"x":"unicode \u2603"})
        head,body,sig=p.signature.split(".")
        decode=lambda x:base64.urlsafe_b64decode(x+"="*(-len(x)%4))
        self.assertEqual(json.loads(decode(head)),{"alg":"HS256","typ":"JWT"})
        self.assertEqual(json.loads(decode(body)),p.model_dump(exclude={"signature"}))
        salt=bytes.fromhex(p.session_id)
        prk=hmac.digest(salt,SECRET.encode(),"sha256")
        info=json.dumps(["MyCyberAI/mock-sync","3.0.0",p.source_device_id,p.target_device_id],separators=(",", ":")).encode()
        key=hmac.digest(prk,info+b"\x01","sha256")
        self.assertEqual(decode(sig),hmac.digest(key,(head+"."+body).encode(),"sha256"))

    def test_concurrent_packet_replay(self):
        m=self.paired();p=m.enqueue_offline_change("pkt",{})
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda _:m.process_mock_sync(p),range(32)))
        self.assertEqual(sum(result),1)

    def test_ordered_sequence_and_duplicate_packet_id(self):
        m=self.paired();a=m.enqueue_offline_change("a",{});b=m.enqueue_offline_change("b",{})
        self.assertFalse(m.process_mock_sync(b));self.assertTrue(m.process_mock_sync(a));self.assertTrue(m.process_mock_sync(b))
        self.assertFalse(m.process_mock_sync(a))
        duplicate=m.enqueue_offline_change("b",{});self.assertFalse(m.process_mock_sync(duplicate))

    def test_cross_device_and_session_replay(self):
        m=self.paired();old=m.enqueue_offline_change("pkt",{})
        self.assertFalse(self.paired("other").process_mock_sync(old))
        self.assertFalse(self.paired().process_mock_sync(old))
        code=m.request_pairing("mobile","desktop");self.assertTrue(m.complete_pairing("mobile","desktop",code,SECRET))
        self.assertFalse(m.process_mock_sync(old))

    def test_restart_requires_fresh_pairing(self):
        m=self.paired();p=m.enqueue_offline_change("pkt",{});self.assertTrue(m.process_mock_sync(p))
        restarted=DesktopSyncManager();restarted.sync_enabled=True
        self.assertFalse(restarted.process_mock_sync(p));self.assertIsNone(restarted.active_pairing)
        self.assertFalse(self.paired().process_mock_sync(p))

    def test_expired_session_and_corrupted_state(self):
        with patch("mycyberai.mobile_companion.sync.time.monotonic",return_value=0):
            m=self.paired();p=m.enqueue_offline_change("pkt",{})
        with patch("mycyberai.mobile_companion.sync.time.monotonic",return_value=301):self.assertFalse(m.process_mock_sync(p))
        for field,value in [("received",0),("id","altered"),("packet_ids",set()),("sent",-1)]:
            m=self.paired();p=m.enqueue_offline_change("pkt",{});self.assertTrue(m.process_mock_sync(p))
            m._session[field]=value
            self.assertFalse(m.process_mock_sync(p));self.assertEqual(m.state,SyncState.ERROR)

    def test_no_default_secret_or_credentials_in_logs(self):
        m=DesktopSyncManager();m.sync_enabled=True;code=m.request_pairing("mobile","desktop")
        self.assertTrue(m.complete_pairing("mobile","desktop",code,SECRET))
        self.assertFalse(m.complete_pairing("mobile","desktop",code,SECRET))
        self.assertNotIn(code,str(m.audit_log));self.assertNotIn(SECRET,str(m.audit_log))
        self.assertNotIn(SECRET,repr(m.active_pairing));self.assertNotIn("shared_secret_token",m.active_pairing.model_dump())
        m.disconnect_and_purge();p=m.enqueue_offline_change("draft",{});self.assertEqual(p.signature,"")
        self.assertFalse(m.process_mock_sync(p))

    def test_malformed_packet_and_nonfinite_json(self):
        m=self.paired();p=m.enqueue_offline_change("pkt",{})
        for packet in [None,{},p.model_copy(update={"sequence":True}),p.model_copy(update={"signature":"\u2603"}),p.model_copy(update={"payload_data":{"bad":float("nan")}})]:
            self.assertFalse(m.process_mock_sync(packet))
        self.assertTrue(m.process_mock_sync(p))

    def test_queued_payload_detached_and_disconnected(self):
        m=self.paired();payload={"x":[1]};p=m.enqueue_offline_change("pkt",payload);payload["x"].append(2)
        self.assertTrue(m.process_mock_sync(p));self.assertEqual(p.payload_data,{"x":[1]})
        m.disconnect_and_purge();self.assertFalse(m.process_mock_sync(p));self.assertFalse(m.sync_enabled)
