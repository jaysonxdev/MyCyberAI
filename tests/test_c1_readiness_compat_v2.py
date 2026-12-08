"""Versioned native-boundary fixtures; original tests/assertions remain unchanged.
Raw unmocked runs are reported separately. These are NOT native security acceptance.
"""
from contextlib import ExitStack
import test_c0_final_readiness as original
import test_c0_f6_transport as f6
from c1_native_doubles import native_doubles


class IssuanceWithNativeDoubles(original.IssuanceControls):
    def setUp(self):
        self.native=ExitStack();self.addCleanup(self.native.close)
        self.native.enter_context(native_doubles(legacy_cli=True,child_doubles=True))
        super().setUp()


class TransportWithNativeDoubles(f6.FrozenTransport):
    def setUp(self):
        self.native=ExitStack();self.addCleanup(self.native.close)
        self.native.enter_context(native_doubles(legacy_cli=True,child_doubles=True))
        super().setUp()
