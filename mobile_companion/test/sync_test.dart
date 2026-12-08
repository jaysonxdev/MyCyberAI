import 'package:test/test.dart';
import '../lib/services/sync_service.dart';
import '../lib/models/sync.dart';

void main() {
  group('DesktopSyncService Security & Mock Transports', () {
    late DesktopSyncService syncService;

    setUp(() {
      syncService = DesktopSyncService();
    });

    test('is disabled by default adhering to zero-network policy', () {
      expect(syncService.syncEnabled, isFalse);
      expect(syncService.state, equals(SyncConnectionState.disabled));
      expect(syncService.activePairing, isNull);
    });

    test('refuses pairing requests when disabled', () {
      expect(
        () => syncService.requestPairing('mobile-test-01'),
        throwsA(isA<StateError>()),
      );
    });

    test('completes pairing with dynamic CSPRNG code and valid credentials', () {
      syncService.syncEnabled = true;
      final dynamicCode = syncService.requestPairing('mobile-test-01');
      expect(dynamicCode.length, equals(6));
      expect(int.tryParse(dynamicCode), isNotNull);
      expect(syncService.state, equals(SyncConnectionState.pairingRequested));

      final success = syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: dynamicCode,
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      );

      expect(success, isTrue);
      expect(syncService.state, equals(SyncConnectionState.pairedReady));
      expect(syncService.activePairing, isNotNull);
    });

    test('enforces replay attack protection (consumed code cannot be reused)', () {
      syncService.syncEnabled = true;
      final dynamicCode = syncService.requestPairing('mobile-test-01');

      final firstAttempt = syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: dynamicCode,
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      );
      expect(firstAttempt, isTrue);

      // Replay attempt with same code
      syncService.activePairing = null;
      syncService.syncEnabled = true;
      final replayAttempt = syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: dynamicCode,
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      );
      expect(replayAttempt, isFalse);
    });

    test('locks out after exceeding maximum failed attempts', () {
      syncService.syncEnabled = true;
      final dynamicCode = syncService.requestPairing('mobile-test-01');

      // Attempt 1 with wrong code
      expect(syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: '000000',
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      ), isFalse);

      // Attempt 2
      expect(syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: '000001',
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      ), isFalse);

      // Attempt 3
      expect(syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: '000002',
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      ), isFalse);

      // Even if right code is now entered, session is locked out
      expect(syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: dynamicCode,
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      ), isFalse);
    });

    test('enqueues local offline changes in pending queue', () {
      syncService.enqueueLocalChange('pkt-001', {
        'lesson_completed': 'kali-001',
        'quiz_score': 95,
      });

      expect(syncService.pendingOfflineQueue.length, equals(1));
      final pkt = syncService.pendingOfflineQueue.first;
      expect(pkt.packetId, equals('pkt-001'));
      expect(pkt.payloadData['lesson_completed'], equals('kali-001'));
    });

    test('disconnect and purge clears all keys, sessions, and offline queue', () {
      syncService.syncEnabled = true;
      final code = syncService.requestPairing('mobile-test-01');
      syncService.completePairing(
        mobileDeviceId: 'mobile-test-01',
        desktopDeviceId: 'desktop-host-01',
        verificationCode: code,
        sharedSecretToken: 'super_secret_shared_token_1234567890',
      );
      syncService.enqueueLocalChange('pkt-001', {'data': 'test'});

      syncService.disconnectAndPurge();

      expect(syncService.syncEnabled, isFalse);
      expect(syncService.activePairing, isNull);
      expect(syncService.pendingOfflineQueue.isEmpty, isTrue);
      expect(syncService.state, equals(SyncConnectionState.unpaired));
    });
  });
}
