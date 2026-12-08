import 'package:test/test.dart';
import '../lib/services/curriculum_service.dart';
import '../lib/models/lesson.dart';

void main() {
  group('CurriculumService Offline Verification', () {
    late CurriculumService service;

    setUp(() {
      service = CurriculumService();
    });

    test('loads bundled lessons without network connectivity', () {
      final lessons = service.getAllLessons();
      expect(lessons.isNotEmpty, isTrue);
      expect(lessons.length, greaterThanOrEqualTo(4));
    });

    test('verifies both Kali and Android tracks exist', () {
      final kaliLessons = service.getLessonsByTrack('kali');
      final androidLessons = service.getLessonsByTrack('android');

      expect(kaliLessons.isNotEmpty, isTrue);
      expect(androidLessons.isNotEmpty, isTrue);
    });

    test('validates simplification ladder (standard, xx, xxx)', () {
      final lesson = service.getLessonById('kali-001')!;

      final standard = lesson.getContentForLevel(SimplificationLevel.standard);
      final xx = lesson.getContentForLevel(SimplificationLevel.xx);
      final xxx = lesson.getContentForLevel(SimplificationLevel.xxx);

      expect(standard, isNotEmpty);
      expect(xx, isNotEmpty);
      expect(xxx, isNotEmpty);

      // Verify that all 3 levels have distinct text
      expect(standard, isNot(equals(xx)));
      expect(xx, isNot(equals(xxx)));
      expect(standard, isNot(equals(xxx)));
    });

    test('ensures quizzes have valid questions and correct options', () {
      final lesson = service.getLessonById('kali-001')!;
      expect(lesson.quiz, isNotNull);
      final quiz = lesson.quiz!;

      for (var q in quiz.questions) {
        expect(q.options.isNotEmpty, isTrue);
        expect(q.correctIndex, isNot(equals(-1)), reason: 'Question ${q.questionId} missing correct option');
      }
    });
  });
}
