import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';
import '../models/sync.dart';
import 'sync_protocol.dart';

/// Synchronous isolate-local mock only. No await between replay check/consumption.
/// Credentials/replay state are never restored: every restart requires fresh pairing.
class DesktopSyncService {
  bool syncEnabled = false;
  SyncConnectionState state = SyncConnectionState.disabled;
  PairingCredentials? activePairing;
  final List<SyncPacket> pendingOfflineQueue = [];
  final List<String> syncAuditLogs = [];
  final int ttlSeconds, maxAttempts;
  Map<String, dynamic>? activePairingSession;
  final Stopwatch _clock = Stopwatch()..start();
  List<int>? _key;
  String? _source, _target, _sessionId;
  int _deadline = 0, _sent = 0, _received = 0;
  final Set<String> _packetIds = {};

  DesktopSyncService({this.ttlSeconds = 300, this.maxAttempts = 3}) {
    if (ttlSeconds <= 0 || ttlSeconds > 300 || maxAttempts <= 0 || maxAttempts > 3) {
      throw ArgumentError('Invalid pairing limits');
    }
  }

  bool _identity(String value) => value.isNotEmpty && value.length <= 128 && value.trim() == value &&
      value.codeUnits.every((c) => c >= 32 && c <= 126);

  String requestPairing(String mobileDeviceId, {String? desktopDeviceId}) {
    if (!syncEnabled) throw StateError('Synchronization disabled by policy');
    if (!_identity(mobileDeviceId) || (desktopDeviceId != null && !_identity(desktopDeviceId))) {
      throw ArgumentError('Invalid device identity');
    }
    _purge();
    final code = (Random.secure().nextInt(900000) + 100000).toString();
    activePairingSession = {'mobile_device_id': mobileDeviceId, 'desktop_device_id': desktopDeviceId,
      'pairing_code': code, 'session_id': SyncProtocol.generateMasterSecret(),
      'deadline': _clock.elapsedMilliseconds + ttlSeconds * 1000, 'failed_attempts': 0, 'user_confirmed': true};
    state = SyncConnectionState.pairingRequested;
    syncAuditLogs.add('Local mock pairing requested; credentials omitted');
    return code;
  }

  bool completePairing({required String mobileDeviceId, required String desktopDeviceId,
    required String verificationCode, required String sharedSecretToken}) {
    final pending = activePairingSession;
    if (!syncEnabled || pending == null) return false;
    try {
      final valid = _clock.elapsedMilliseconds < (pending['deadline'] as int) && pending['user_confirmed'] == true &&
          (pending['failed_attempts'] as int) < maxAttempts && mobileDeviceId == pending['mobile_device_id'] &&
          _identity(desktopDeviceId) && desktopDeviceId != mobileDeviceId &&
          (pending['desktop_device_id'] == null || pending['desktop_device_id'] == desktopDeviceId) &&
          verificationCode == pending['pairing_code'] && utf8.encode(sharedSecretToken).length >= 32 &&
          utf8.encode(sharedSecretToken).length <= 1024;
      if (!valid) {
        pending['failed_attempts'] = (pending['failed_attempts'] as int) + 1;
        if (pending['failed_attempts'] >= maxAttempts || _clock.elapsedMilliseconds >= pending['deadline']) {
          activePairingSession = null;
        }
        syncAuditLogs.add('Local mock pairing rejected; credentials omitted');
        return false;
      }
      _source = mobileDeviceId; _target = desktopDeviceId; _sessionId = pending['session_id'] as String;
      _key = SyncProtocol.deriveKey(utf8.encode(sharedSecretToken), _sessionId!, _source!, _target!);
      _deadline = _clock.elapsedMilliseconds + ttlSeconds * 1000;
      activePairing = PairingCredentials(deviceId: desktopDeviceId, pairingCode: '', sharedSecretToken: '', pairedAt: DateTime.now().toUtc());
      activePairingSession = null;
      state = SyncConnectionState.pairedReady;
      syncAuditLogs.add('Local mock pairing completed; no transport activated');
      return true;
    } on Object {
      _purge(); state = SyncConnectionState.error; return false;
    }
  }

  bool get _live => syncEnabled && activePairing != null && _key != null &&
      state == SyncConnectionState.pairedReady && _clock.elapsedMilliseconds < _deadline &&
      _received >= 0 && _received <= _sent && _sent <= 10000 && _packetIds.length == _received;

  void enqueueLocalChange(String packetId, Map<String, dynamic> changeData) {
    if (!_live) {
      _purge();
      pendingOfflineQueue.add(SyncPacket(packetId: packetId, sourceDeviceId: '', targetDeviceId: '',
        payloadHash: '', signature: '', timestamp: DateTime.now().toUtc(), payloadData: changeData));
      return;
    }
    if (!_identity(packetId) || _sent >= 10000) throw ArgumentError('Invalid packet or budget exhausted');
    final payload = SyncProtocol.canonical(changeData);
    if (payload.length > 1000000) throw ArgumentError('Payload too large');
    final fields = SyncPacket(packetId: packetId, sourceDeviceId: _source!, targetDeviceId: _target!,
      deviceId: _source!, sessionId: _sessionId!, sequence: _sent + 1, payloadHash: sha256.convert(payload).toString(),
      signature: '', timestamp: DateTime.now().toUtc(), payloadData: jsonDecode(ascii.decode(payload)) as Map<String,dynamic>).toJson();
    final envelope = Map<String,dynamic>.from(fields)..remove('signature');
    fields['signature'] = SyncProtocol.sign(envelope, _key!);
    pendingOfflineQueue.add(SyncPacket.fromJson(fields));
    _sent++;
  }

  bool processMockSync(SyncPacket incomingPacket) {
    if (!_live) { _purge(); return false; }
    try {
      final p = SyncPacket.fromJson(incomingPacket.toJson());
      final age = DateTime.now().toUtc().difference(p.timestamp).inMicroseconds;
      if (p.protocolVersion != SyncProtocol.version || p.deviceId != _source || p.sourceDeviceId != _source ||
          p.targetDeviceId != _target || p.sessionId != _sessionId || p.messageType != 'profile_change' ||
          p.sequence != _received + 1 || p.sequence > _sent || _packetIds.contains(p.packetId) || !_identity(p.packetId) ||
          age < 0 || age > ttlSeconds * 1000000) return false;
      final payload = SyncProtocol.canonical(p.payloadData);
      if (payload.length > 1000000 || sha256.convert(payload).toString() != p.payloadHash) return false;
      final envelope = p.toJson()..remove('signature');
      if (!SyncProtocol.verify(envelope, p.signature, _key!)) return false;
      _received = p.sequence; _packetIds.add(p.packetId);
      syncAuditLogs.add('Authenticated mock envelope consumed; no external execution');
      return true;
    } on Object { return false; }
  }

  void _purge() {
    _key?.fillRange(0, _key!.length, 0); _key = null;
    _source = _target = _sessionId = null;
    _deadline = _sent = _received = 0; _packetIds.clear();
    activePairing = null; activePairingSession = null; pendingOfflineQueue.clear();
  }

  void disconnectAndPurge() {
    _purge(); syncEnabled = false; state = SyncConnectionState.unpaired;
    syncAuditLogs.add('Local disconnect; volatile session and queue purged');
  }
}
