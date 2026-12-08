import 'package:test/test.dart';
import '../lib/services/storage_service.dart';
import '../lib/models/progress.dart';

void main() {
  group('OfflineStorageService Persistence & Integrity', () {
    late OfflineStorageService storage;

    setUp(() {
      storage = OfflineStorageService();
    });

    test('initializes with default clean profile', () {
      expect(storage.currentProfile.profileId, equals('local_companion_user'));
      expect(storage.currentProfile.progressMap.isEmpty, isTrue);
    });

    test('tracks lesson progress and completion', () {
      storage.markLessonStarted('kali-001');
      expect(storage.currentProfile.lastActiveLessonId, equals('kali-001'));
      expect(storage.getResumeLessonId(), equals('kali-001'));

      var prog = storage.getOrCreateProgress('kali-001');
      expect(prog.status, equals(LessonStatus.inProgress));

      storage.markLessonCompleted('kali-001');
      prog = storage.getOrCreateProgress('kali-001');
      expect(prog.status, equals(LessonStatus.completed));
    });

    test('records quiz score and marks completed if passing score', () {
      storage.recordQuizScore('android-001', 85);
      final prog = storage.getOrCreateProgress('android-001');
      expect(prog.quizScorePercent, equals(85));
      expect(prog.status, equals(LessonStatus.completed));
    });

    test('toggles bookmarks accurately', () {
      storage.toggleBookmark('kali-001');
      expect(storage.getBookmarkedLessonIds(), contains('kali-001'));

      storage.toggleBookmark('kali-001');
      expect(storage.getBookmarkedLessonIds(), isNot(contains('kali-001')));
    });

    test('exports and imports profile bundle with cryptographic integrity', () {
      storage.markLessonCompleted('kali-001');
      storage.recordQuizScore('kali-001', 100);
      storage.toggleBookmark('kali-001');
      storage.recordExerciseCompleted('sim-inv-001');

      final exportedBundle = storage.exportProfileBundle();
      expect(exportedBundle, contains('checksum'));
      expect(exportedBundle, contains('payload'));

      // Import into fresh storage
      final newStorage = OfflineStorageService();
      final success = newStorage.importProfileBundle(exportedBundle);
      expect(success, isTrue);
      expect(newStorage.getOrCreateProgress('kali-001').status, equals(LessonStatus.completed));
      expect(newStorage.getOrCreateProgress('kali-001').quizScorePercent, equals(100));
      expect(newStorage.getBookmarkedLessonIds(), contains('kali-001'));
      expect(newStorage.currentProfile.completedExerciseIds, contains('sim-inv-001'));
    });

    test('rejects tampered or corrupted bundles', () {
      final validBundle = storage.exportProfileBundle();
      // Tamper with payload
      final tampered = validBundle.replaceAll('local_companion_user', 'hacked_admin');
      final success = storage.importProfileBundle(tampered);
      expect(success, isFalse);

      // Invalid JSON
      final invalidJson = '{corrupted_data_not_json}';
      expect(storage.importProfileBundle(invalidJson), isFalse);
    });
  });
}
