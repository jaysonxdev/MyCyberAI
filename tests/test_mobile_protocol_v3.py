import datetime
import hashlib
import json
import unittest
from pathlib import Path
from mycyberai.mobile_companion.protocol import canonical,derive_key,sign,verify,generate_master_secret
from mycyberai.mobile_companion.sync import DesktopSyncManager

class ProtocolV3(unittest.TestCase):
    def test_shared_cross_language_vectors(self):
        fixture=json.loads((Path(__file__).parent/'fixtures/sync-v3.json').read_text())
        for v in fixture['vectors']:
            with self.subTest(vector=v['id']):
                e=v['envelope'];key=derive_key(bytes.fromhex(v['master_hex']),e['session_id'],e['source_device_id'],e['target_device_id'])
                self.assertEqual(verify(e,v['signature'],key),v['cryptographically_valid'])
                if v['cryptographically_valid']:
                    self.assertEqual(canonical(e).decode(),v['canonical_ascii'])
                    self.assertEqual(key.hex(),v['derived_key_hex'])
                    self.assertEqual(sign(e,key),v['signature'])

    def test_restricted_json_rejects_ambiguous_or_malformed_values(self):
        for value in [1.0,float('nan'),9007199254740992,{chr(0x2603):1},chr(0xd800),{1:2}]:
            with self.subTest(value=repr(value)),self.assertRaises((ValueError,UnicodeError)):canonical(value)

    def test_csprng_and_kdf_context_binding(self):
        a,b=generate_master_secret(),generate_master_secret()
        self.assertEqual(len(a),64);self.assertNotEqual(a,b)
        base=derive_key(bytes.fromhex(a),'0'*64,'mobile','desktop')
        for sid,src,dst in [('1'*64,'mobile','desktop'),('0'*64,'other','desktop'),('0'*64,'mobile','other')]:
            self.assertNotEqual(base,derive_key(bytes.fromhex(a),sid,src,dst))

    def test_authenticated_stale_and_future_packets_rejected(self):
        m=DesktopSyncManager();m.sync_enabled=True
        code=m.request_pairing('mobile','desktop');secret='TEST-ONLY-32-BYTE-KEY-NOT-SECRET!!'
        self.assertTrue(m.complete_pairing('mobile','desktop',code,secret))
        original=m.enqueue_offline_change('packet',{})
        key=derive_key(secret.encode(),original.session_id,'mobile','desktop')
        for delta in [-301,301]:
            stamp=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=delta)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
            packet=original.model_copy(update={'timestamp':stamp})
            packet.signature=sign(packet.model_dump(exclude={'signature'}),key)
            self.assertFalse(m.process_mock_sync(packet))
        self.assertTrue(m.process_mock_sync(original))

    def test_legacy_version_and_unsigned_device_field_rejected(self):
        m=DesktopSyncManager();m.sync_enabled=True;code=m.request_pairing('mobile','desktop')
        self.assertTrue(m.complete_pairing('mobile','desktop',code,'TEST-ONLY-32-BYTE-KEY-NOT-SECRET!!'))
        p=m.enqueue_offline_change('packet',{})
        self.assertFalse(m.process_mock_sync(p.model_copy(update={'device_id':'other'})))
        self.assertFalse(m.process_mock_sync(p.model_copy(update={'protocol_version':'2.0.0'})))
        self.assertTrue(m.process_mock_sync(p))

    def test_noncanonical_timestamp_rejected_even_with_valid_mac(self):
        m=DesktopSyncManager();m.sync_enabled=True;code=m.request_pairing('mobile','desktop');secret='TEST-ONLY-32-BYTE-KEY-NOT-SECRET!!'
        self.assertTrue(m.complete_pairing('mobile','desktop',code,secret));packet=m.enqueue_offline_change('packet',{})
        packet.timestamp=packet.timestamp[:-7]+'1Z'
        key=derive_key(secret.encode(),packet.session_id,'mobile','desktop')
        packet.signature=sign(packet.model_dump(exclude={'signature'}),key)
        self.assertFalse(m.process_mock_sync(packet))
