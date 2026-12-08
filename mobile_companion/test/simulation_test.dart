import 'package:test/test.dart';
import '../lib/services/simulation_service.dart';
import '../lib/models/exercise.dart';

void main() {
  group('SimulationService Offline Rehearsal & Boundaries', () {
    late SimulationService service;

    setUp(() {
      service = SimulationService();
    });

    test('loads all 3 offline simulated exercises', () {
      final exercises = service.getAllExercises();
      expect(exercises.length, equals(3));

      final kinds = exercises.map((e) => e.kind).toSet();
      expect(kinds, contains(ExerciseKind.investigation));
      expect(kinds, contains(ExerciseKind.supervisedLab));
      expect(kinds, contains(ExerciseKind.androidSecurity));
    });

    test('strictly enforces isSimulationOnly flag on all exercises', () {
      final exercises = service.getAllExercises();
      for (var ex in exercises) {
        expect(ex.isSimulationOnly, isTrue);
        expect(ex.scenarioContext, contains('SIMULATION ONLY'));
      }
    });

    test('validates exercise step structure and correct options', () {
      final invEx = service.getExerciseById('sim-inv-001')!;
      expect(invEx.steps.length, equals(2));

      for (var step in invEx.steps) {
        expect(step.simulatedTerminalOutput, isNotEmpty);
        expect(step.options.isNotEmpty, isTrue);
        expect(step.options.any((o) => o.isCorrect), isTrue);
      }
    });
  });
}
