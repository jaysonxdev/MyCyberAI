"""Offline mock only. RFC 7515 JWS HS256 envelopes; no transport or key exchange.

Sessions and secrets are intentionally never serialized. Restart requires fresh
local pairing, so an old packet cannot become valid after replay state is lost.
Device labels identify mock peers, not authenticated humans or hardware.
"""
import base64
import datetime
import hashlib
import hmac
import json
import secrets
import re
import threading
import time
from .models import SyncState, PairingCredentials, SyncPacket
from .protocol import canonical, derive_key, sign, VERSION


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


# Pin the algorithm; never negotiate it from an untrusted packet.
_HEADER = _b64(_json({"alg": "HS256", "typ": "JWT"}))


class DesktopSyncManager:
    def __init__(self, ttl_seconds=300, max_attempts=3):
        if not 0 < ttl_seconds <= 300 or not 0 < max_attempts <= 3:
            raise ValueError("Invalid pairing limits")
        self.ttl_seconds, self.max_attempts = ttl_seconds, max_attempts
        self._lock = threading.RLock()
        self.sync_enabled = False
        self.state = SyncState.DISABLED
        self.active_pairing = None
        self.active_pairing_session = None
        self.pending_offline_queue = []
        self.audit_log = []
        self._session = None

    @staticmethod
    def _identity(value):
        return isinstance(value, str) and 0 < len(value) <= 128 and value.strip() == value and all(32 <= ord(c) <= 126 for c in value)

    def request_pairing(self, mobile_device_id, desktop_device_id=None):
        """Trusted local request. Optional intended peer must match completion.

        Legacy local callers select the peer in complete_pairing, which is also
        a local confirmation operation, never a remote authentication endpoint.
        """
        with self._lock:
            if not self.sync_enabled:
                raise PermissionError("Synchronization disabled by policy")
            if not self._identity(mobile_device_id) or (desktop_device_id is not None and not self._identity(desktop_device_id)):
                raise ValueError("Invalid device identity")
            self._session = self.active_pairing = None
            self.pending_offline_queue.clear()
            code = str(secrets.randbelow(900000) + 100000)
            self.active_pairing_session = dict(mobile_device_id=mobile_device_id, desktop_device_id=desktop_device_id,
                pairing_code=code, session_id=secrets.token_hex(32), deadline=time.monotonic()+self.ttl_seconds,
                failed_attempts=0, user_confirmed=True)
            self.state = SyncState.PAIRING_PENDING
            self.audit_log.append("Local mock pairing requested; credentials omitted")
            return code

    def confirm_user_authorization(self, mobile_device_id):
        with self._lock:
            s = self.active_pairing_session
            if not s or s["mobile_device_id"] != mobile_device_id or time.monotonic() >= s["deadline"]:
                return False
            s["user_confirmed"] = True
            return True

    def complete_pairing(self, mobile_device_id, desktop_device_id, verification_code, shared_secret_token):
        with self._lock:
            s = self.active_pairing_session
            if not self.sync_enabled or not s:
                return False
            try:
                valid = (time.monotonic() < s["deadline"] and s["user_confirmed"] is True
                    and s["failed_attempts"] < self.max_attempts
                    and mobile_device_id == s["mobile_device_id"] and self._identity(desktop_device_id)
                    and desktop_device_id != mobile_device_id
                    and s["desktop_device_id"] in (None, desktop_device_id)
                    and isinstance(verification_code, str) and verification_code.isascii()
                    and secrets.compare_digest(verification_code, s["pairing_code"])
                    and isinstance(shared_secret_token, str) and 32 <= len(shared_secret_token.encode("utf-8")) <= 1024)
                if not valid:
                    s["failed_attempts"] += 1
                    if s["failed_attempts"] >= self.max_attempts or time.monotonic() >= s["deadline"]:
                        self.active_pairing_session = None
                    self.audit_log.append("Local mock pairing rejected; credentials omitted")
                    return False
                self._session = dict(id=s["session_id"], source=mobile_device_id, target=desktop_device_id,
                    key=derive_key(shared_secret_token.encode("utf-8"), s["session_id"], mobile_device_id, desktop_device_id), deadline=time.monotonic()+self.ttl_seconds,
                    sent=0, received=0, packet_ids=set())
                self._session["seal"] = self._state_seal(self._session)
                self.active_pairing = PairingCredentials(device_id=desktop_device_id, pairing_code="",
                    shared_secret_token="")
                self.active_pairing_session = None
                self.state = SyncState.PAIRED_READY
                self.audit_log.append("Local mock pairing completed; no transport activated")
                return True
            except (KeyError, TypeError, ValueError, UnicodeError):
                self._invalidate()
                return False

    def _invalidate(self):
        self._session = self.active_pairing = self.active_pairing_session = None
        self.pending_offline_queue.clear()
        self.state = SyncState.ERROR

    @staticmethod
    def _state_seal(s):
        body = {k: sorted(v) if isinstance(v, set) else v for k, v in s.items() if k not in {"key", "seal"}}
        return hmac.digest(s["key"], b"mock-session-state\0" + _json(body), "sha256")

    def _live(self):
        s = self._session
        try:
            valid = (self.sync_enabled and self.active_pairing is not None and self.state == SyncState.PAIRED_READY
                and s and time.monotonic() < s["deadline"] and isinstance(s["key"], bytes) and len(s["key"]) >= 32
                and self._identity(s["source"]) and self._identity(s["target"])
                and isinstance(s["id"], str) and len(s["id"]) == 64
                and type(s["sent"]) is int and type(s["received"]) is int
                and 0 <= s["received"] <= s["sent"] <= 10000 and isinstance(s["packet_ids"], set)
                and len(s["packet_ids"]) == s["received"]
                and hmac.compare_digest(s["seal"], self._state_seal(s)))
            if valid:
                return s
        except (KeyError, TypeError, ValueError):
            pass
        self._invalidate()
        return None

    @staticmethod
    def _signed(packet, key):
        return sign(packet.model_dump(exclude={"signature"}), key)

    def enqueue_offline_change(self, packet_id, change_data):
        with self._lock:
            s = self._live()
            # Unpaired drafts can be queued but are deliberately unsigned and unprocessable.
            if not s:
                packet = SyncPacket(packet_id=packet_id, source_device_id="", target_device_id="",
                    payload_hash="", signature="", payload_data=change_data)
                self.pending_offline_queue.append(packet)
                return packet
            if not self._identity(packet_id) or s["sent"] >= 10000:
                raise ValueError("Invalid packet or session budget exhausted")
            payload = canonical(change_data)
            if len(payload) > 1_000_000:
                raise ValueError("Payload exceeds mock limit")
            packet = SyncPacket(packet_id=packet_id, source_device_id=s["source"], target_device_id=s["target"],
                device_id=s["source"], session_id=s["id"], sequence=s["sent"]+1, payload_hash=hashlib.sha256(payload).hexdigest(),
                signature="", payload_data=json.loads(payload))
            packet.signature = self._signed(packet, s["key"])
            s["sent"] += 1
            s["seal"] = self._state_seal(s)
            self.pending_offline_queue.append(packet.model_copy(deep=True))
            return packet

    def process_mock_sync(self, incoming_packet):
        with self._lock:
            s = self._live()
            if not s:
                return False
            try:
                # Revalidate model_copy/update bypasses and reject unknown fields.
                packet = SyncPacket.model_validate(incoming_packet.model_dump())
                if (packet.protocol_version != VERSION or packet.device_id != s["source"] or packet.message_type != "profile_change"
                    or packet.session_id != s["id"] or packet.source_device_id != s["source"]
                    or packet.target_device_id != s["target"] or packet.sequence != s["received"]+1
                    or packet.sequence > s["sent"] or packet.packet_id in s["packet_ids"]
                    or not self._identity(packet.packet_id)):
                    return False
                payload = canonical(packet.payload_data)
                if len(payload) > 1_000_000 or packet.payload_hash != hashlib.sha256(payload).hexdigest():
                    return False
                if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", packet.timestamp):
                    return False
                timestamp = datetime.datetime.strptime(packet.timestamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc)
                age = (datetime.datetime.now(datetime.timezone.utc)-timestamp).total_seconds()
                if not 0 <= age <= self.ttl_seconds:
                    return False
                expected = self._signed(packet, s["key"])
                if not hmac.compare_digest(packet.signature, expected):
                    return False
                # Atomic under lock: no callback/data write occurs before replay consumption.
                s["received"] = packet.sequence
                s["packet_ids"].add(packet.packet_id)
                s["seal"] = self._state_seal(s)
                self.audit_log.append("Authenticated mock envelope consumed; no external execution")
                return True
            except (AttributeError, TypeError, ValueError, UnicodeError, RecursionError):
                return False

    def disconnect_and_purge(self):
        with self._lock:
            self._invalidate()
            self.sync_enabled = False
            self.state = SyncState.UNPAIRED
            self.audit_log.append("Local disconnect; volatile session and queue purged")
