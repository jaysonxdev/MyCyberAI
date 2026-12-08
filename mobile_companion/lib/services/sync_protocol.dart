import 'dart:collection';
import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';

/// Versioned OFFLINE mock envelope. No transport or key exchange.
class SyncProtocol {
  static const version = '3.0.0';
  static const header = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';

  static String generateMasterSecret() {
    final random = Random.secure();
    return List.generate(32, (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
  }

  static List<int> canonical(Object? value) {
    Object? normalize(Object? v) {
      if (v == null || v is bool) return v;
      if (v is int && v.abs() <= 9007199254740991) return v;
      if (v is String) {
        // Reject unpaired UTF-16 surrogates; preserve valid Unicode without normalization.
        for (var i = 0; i < v.length; i++) {
          final unit = v.codeUnitAt(i);
          if (unit >= 0xd800 && unit <= 0xdbff) {
            if (++i >= v.length || v.codeUnitAt(i) < 0xdc00 || v.codeUnitAt(i) > 0xdfff) {
              throw const FormatException('Unpaired surrogate');
            }
          } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            throw const FormatException('Unpaired surrogate');
          }
        }
        return v;
      }
      if (v is List) return v.map(normalize).toList();
      if (v is Map) {
        final result = SplayTreeMap<String, Object?>();
        for (final entry in v.entries) {
          if (entry.key is! String || (entry.key as String).codeUnits.any((c) => c > 127)) {
            throw const FormatException('Object keys must be ASCII strings');
          }
          result[entry.key as String] = normalize(entry.value);
        }
        return result;
      }
      throw const FormatException('Unsupported canonical JSON value');
    }
    final raw = jsonEncode(normalize(value));
    final result = StringBuffer();
    for (final unit in raw.codeUnits) {
      result.write(unit >= 127 ? '\\u${unit.toRadixString(16).padLeft(4, '0')}' : String.fromCharCode(unit));
    }
    return ascii.encode(result.toString());
  }

  static List<int> deriveKey(List<int> master, String sessionId, String source, String target) {
    if (master.length < 32 || !RegExp(r'^[0-9a-f]{64}$').hasMatch(sessionId)) {
      throw const FormatException('Invalid key or session');
    }
    final salt = List.generate(32, (i) => int.parse(sessionId.substring(i * 2, i * 2 + 2), radix: 16));
    // RFC 5869 extract + one-block expand, SHA-256, output length 32.
    final prk = Hmac(sha256, salt).convert(master).bytes;
    final info = canonical(['MyCyberAI/mock-sync', version, source, target]);
    return Hmac(sha256, prk).convert([...info, 1]).bytes;
  }

  static String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

  static String sign(Map<String, dynamic> envelope, List<int> key) {
    if (envelope['protocol_version'] != version) throw const FormatException('Unsupported protocol version');
    final data = '$header.${_b64(canonical(envelope))}';
    return '$data.${_b64(Hmac(sha256, key).convert(ascii.encode(data)).bytes)}';
  }

  static bool verify(Map<String, dynamic> envelope, String signature, List<int> key) {
    try {
      final expected = sign(envelope, key).split('.');
      final supplied = signature.split('.');
      if (supplied.length != 3 || supplied[0] != header || supplied[1] != expected[1] ||
          !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(supplied[2])) return false;
      final tag = base64Url.decode(base64Url.normalize(supplied[2]));
      // crypto 3.0.8 Digest equality deliberately compares all equal-length bytes.
      return _b64(tag) == supplied[2] && Digest(tag) == Digest(base64Url.decode(base64Url.normalize(expected[2])));
    } on FormatException {
      return false;
    } on ArgumentError {
      return false;
    }
  }
}
