/// Models for future desktop synchronization.
/// Disabled by default, enforces cryptographic pairing tokens, conflict detection, and mock transports.

enum SyncConnectionState {
  disabled,
  unpaired,
  pairingRequested,
  pairedReady,
  synchronizing,
  error,
}

enum ConflictResolutionStrategy {
  lastWriteWins,
  preferLocal,
  preferRemote,
}

class PairingCredentials {
  final String deviceId;
  final String pairingCode; // 6-digit numeric verification code
  final String sharedSecretToken; // Pre-shared auth token
  final DateTime pairedAt;

  const PairingCredentials({
    required this.deviceId,
    required this.pairingCode,
    required this.sharedSecretToken,
    required this.pairedAt,
  });

  // Credentials are volatile; never export or restore secrets/session approvals.
  Map<String, dynamic> toJson() => {'device_id': deviceId, 'paired_at': pairedAt.toIso8601String()};
  factory PairingCredentials.fromJson(Map<String, dynamic> json) => throw const FormatException('Fresh pairing required');

}

class SyncPacket {
  final String packetId, sourceDeviceId, targetDeviceId, protocolVersion;
  final String deviceId, sessionId, messageType, payloadHash, signature;
  final int sequence;
  final DateTime timestamp;
  final Map<String, dynamic> payloadData;

  const SyncPacket({required this.packetId, required this.sourceDeviceId,
    required this.targetDeviceId, this.protocolVersion = '3.0.0', this.deviceId = '',
    this.sessionId = '', this.messageType = 'profile_change', this.sequence = 0,
    required this.payloadHash, required this.signature, required this.timestamp, required this.payloadData});

  Map<String, dynamic> toJson() {
    final utc = timestamp.toUtc();
    final fraction = (utc.millisecond * 1000 + utc.microsecond).toString().padLeft(6, '0');
    final prefix = utc.toIso8601String().split('.')[0];
    return {'packet_id': packetId, 'source_device_id': sourceDeviceId, 'target_device_id': targetDeviceId,
      'protocol_version': protocolVersion, 'device_id': deviceId, 'session_id': sessionId,
      'message_type': messageType, 'sequence': sequence, 'payload_hash': payloadHash, 'signature': signature,
      'timestamp': '$prefix.${fraction}Z', 'payload_data': payloadData};
  }

  factory SyncPacket.fromJson(Map<String, dynamic> json) {
    const fields = {'packet_id','source_device_id','target_device_id','protocol_version','device_id',
      'session_id','message_type','sequence','payload_hash','signature','timestamp','payload_data'};
    if (json.length != fields.length || !fields.every(json.containsKey) || json['sequence'] is! int ||
        !RegExp(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$').hasMatch(json['timestamp'] as String)) {
      throw const FormatException('Malformed envelope');
    }
    final time = DateTime.parse(json['timestamp'] as String);
    final packet = SyncPacket(packetId: json['packet_id'] as String, sourceDeviceId: json['source_device_id'] as String,
      targetDeviceId: json['target_device_id'] as String, protocolVersion: json['protocol_version'] as String,
      deviceId: json['device_id'] as String, sessionId: json['session_id'] as String,
      messageType: json['message_type'] as String, sequence: json['sequence'] as int,
      payloadHash: json['payload_hash'] as String, signature: json['signature'] as String,
      timestamp: time, payloadData: Map<String,dynamic>.from(json['payload_data'] as Map));
    if (packet.toJson()['timestamp'] != json['timestamp']) throw const FormatException('Invalid date');
    return packet;
  }
}
