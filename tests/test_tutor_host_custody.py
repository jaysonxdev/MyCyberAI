"""Offline DPAPI-boundary double tests; NOT actual service DPAPI acceptance."""
import hashlib
import unittest
from mycyberai.tutor.host_key_custody import SecretEnvelope,UserDPAPI


class DPAPIDouble:
    def transform(self,data,entropy,*,decrypt=False):
        # Deliberately a test double, not encryption or Windows evidence.
        tag=hashlib.sha256(entropy).digest()
        if decrypt:
            if not data.startswith(tag):raise PermissionError('Purpose entropy mismatch')
            return data[32:]
        return tag+data


class CustodyTests(unittest.TestCase):
    def setUp(self):self.store=SecretEnvelope('test-account',DPAPIDouble(),enabled=True)
    def test_exact_purpose_roundtrip_and_no_alias_to_old_domains(self):
        for purpose in ('window_operation_ed25519','host_frame_ed25519','serial_aead'):
            envelope=self.store.protect(b'x'*32,purpose,'a'*64)
            self.assertEqual(self.store.unprotect(envelope,purpose,'a'*64),b'x'*32)
        with self.assertRaises(PermissionError):self.store.protect(b'x'*32,'old_whoami','a'*64)
    def test_metadata_and_ciphertext_substitution_rejected(self):
        e=self.store.protect(b'x'*32,'serial_aead','a'*64)
        for field,bad in [('account_sid','other'),('purpose','host_frame_ed25519'),('key_id','b'*64),('version',True)]:
            with self.assertRaises(PermissionError):self.store.unprotect({**e,field:bad},'serial_aead','a'*64)
        forged={**e,'purpose':'host_frame_ed25519'}
        with self.assertRaises(PermissionError):self.store.unprotect(forged,'host_frame_ed25519','a'*64)
    def test_disabled_dpapi_never_calls_windows(self):
        with self.assertRaises(PermissionError):UserDPAPI(lambda:True).transform(b'x'*32,b'public')
        with self.assertRaises(PermissionError):UserDPAPI(lambda:False,enabled=True).transform(b'x'*32,b'public')
        with self.assertRaises(PermissionError):SecretEnvelope('test-account',DPAPIDouble()).protect(b'x'*32,'serial_aead','a'*64)
