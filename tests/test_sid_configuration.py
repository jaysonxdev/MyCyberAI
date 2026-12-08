"""Offline SID configuration validation; no real identity or native APIs."""
import os
import unittest
from unittest.mock import patch
from mycyberai.tutor.sid_configuration import configured_account_sid
from mycyberai.tutor import host_custody_enrollment as enrollment
from mycyberai.tutor import operator_serial
from mycyberai.tutor.q1_native import Native


class SidConfigurationTests(unittest.TestCase):
    def test_defaults_and_trusted_overrides_preserve_exact_value(self):
        for helper in (configured_account_sid, enrollment._configured_sid,
                       operator_serial._configured_sid):
            with patch.dict(os.environ, {}, clear=True):
                self.assertEqual(helper('MYCYBERAI_OPERATOR_SID', operator_serial.OPERATOR_SID),
                                 operator_serial.OPERATOR_SID)
            for value in ('S-1-5-21-1-2-3-1004',
                          'S-1-5-21-4294967295-0-3-4294967295'):
                with patch.dict(os.environ, {'MYCYBERAI_OPERATOR_SID': value}, clear=True):
                    self.assertEqual(helper('MYCYBERAI_OPERATOR_SID', None), value)

    def test_malformed_and_out_of_range_configuration_fails_closed(self):
        invalid = ('', 'S-1-5-21-1-2-3', 'S-1-5-21-1-2-3-4-5',
                   'S-1-5-21-a-2-3-1001', 'S-1-5-21-1--3-1001',
                   'S-1-5-21-1-2-3-+1001', 'S-1-5-21-1-2-3--1',
                   'S-2-5-21-1-2-3-1001', 'S-1-6-21-1-2-3-1001',
                   'S-1-5-32-1-2-3-1001', 's-1-5-21-1-2-3-1001',
                   ' S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1001\n',
                   'S-1-5-21-1-2-3-1001suffix', 'S-1-5-21-1-2-3-0x1001',
                   'S-1-5-21-4294967296-2-3-1001', 'S-1-5-21-1-2-3-4294967296',
                   'S-1-5-21-00000000001-2-3-1001', 'S-1-5-21-1-2-3-١٠٠١')
        for name in ('MYCYBERAI_OPERATOR_SID', 'MYCYBERAI_TEACHER_SID'):
            for value in invalid:
                with self.subTest(name=name, value=value), patch.dict(os.environ, {name: value}, clear=True):
                    with self.assertRaises(PermissionError):
                        configured_account_sid(name, enrollment.ACCOUNT_SID)
        for value in (None, 123, b'S-1-5-21-1-2-3-1001'):
            with patch.dict(os.environ, {}, clear=True), self.assertRaises(PermissionError):
                configured_account_sid('MYCYBERAI_OPERATOR_SID', value)

    def test_well_formed_untrusted_sid_is_not_enrollment_authorization(self):
        from test_host_enrollment_composition import profile
        sandbox = 'S-1-5-21-1-2-3-1004'
        for field in ('operator_sid', 'account_sid'):
            p = profile(); p[field] = sandbox
            with self.subTest(field=field), self.assertRaises(PermissionError):
                enrollment.validate_enrollment(p)
        p = profile(); p['roles']['app']['sid'] = sandbox
        with self.assertRaises(PermissionError):
            enrollment.validate_enrollment(p)

    def test_native_operator_requires_exact_sid_and_elevated_admin(self):
        from types import SimpleNamespace
        # Bypass construction only in this double; no DLL or live token calls.
        native = object.__new__(Native)
        for sid, elevated, admin in (
                ('S-1-5-21-1-2-3-1004', True, True),
                (enrollment.OPERATOR_SID, False, True),
                (enrollment.OPERATOR_SID, True, False),
                (enrollment.OPERATOR_SID, 1, True),
                (enrollment.OPERATOR_SID, True, 1)):
            facts = dict(sid=sid, elevated=elevated, admin_enabled=admin)
            native.sec = SimpleNamespace(identity=lambda: facts)
            with self.subTest(facts=facts), self.assertRaises(PermissionError):
                native.operator()
        facts = dict(sid=enrollment.OPERATOR_SID, elevated=True, admin_enabled=True)
        native.sec = SimpleNamespace(identity=lambda: facts)
        self.assertEqual(native.operator(), facts)
