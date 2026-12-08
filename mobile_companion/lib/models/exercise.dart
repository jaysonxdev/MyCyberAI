/// Models for offline deterministic simulated exercises.
/// Inspired by Phase 9 (Investigation), Phase 10 (Supervised Lab), and Phase 11 (Android Academy).

enum ExerciseKind {
  investigation,
  supervisedLab,
  androidSecurity,
}

class ExerciseOption {
  final String text;
  final bool isCorrect;
  final String feedback;

  const ExerciseOption({
    required this.text,
    required this.isCorrect,
    required this.feedback,
  });

  Map<String, dynamic> toJson() => {
    'text': text,
    'is_correct': isCorrect,
    'feedback': feedback,
  };

  factory ExerciseOption.fromJson(Map<String, dynamic> json) => ExerciseOption(
    text: json['text'] as String,
    isCorrect: json['is_correct'] as bool? ?? false,
    feedback: json['feedback'] as String? ?? '',
  );
}

class ExerciseStep {
  final int stepIndex;
  final String title;
  final String instruction;
  final String simulatedTerminalOutput;
  final String promptQuestion;
  final List<ExerciseOption> options;

  const ExerciseStep({
    required this.stepIndex,
    required this.title,
    required this.instruction,
    required this.simulatedTerminalOutput,
    required this.promptQuestion,
    required this.options,
  });

  Map<String, dynamic> toJson() => {
    'step_index': stepIndex,
    'title': title,
    'instruction': instruction,
    'simulated_terminal_output': simulatedTerminalOutput,
    'prompt_question': promptQuestion,
    'options': options.map((o) => o.toJson()).toList(),
  };

  factory ExerciseStep.fromJson(Map<String, dynamic> json) => ExerciseStep(
    stepIndex: json['step_index'] as int,
    title: json['title'] as String,
    instruction: json['instruction'] as String,
    simulatedTerminalOutput: json['simulated_terminal_output'] as String,
    promptQuestion: json['prompt_question'] as String,
    options: (json['options'] as List<dynamic>)
        .map((e) => ExerciseOption.fromJson(e as Map<String, dynamic>))
        .toList(),
  );
}

class SimulatedExercise {
  final String exerciseId;
  final ExerciseKind kind;
  final String title;
  final String description;
  final String scenarioContext;
  final List<ExerciseStep> steps;
  final bool isSimulationOnly;

  const SimulatedExercise({
    required this.exerciseId,
    required this.kind,
    required this.title,
    required this.description,
    required this.scenarioContext,
    required this.steps,
    this.isSimulationOnly = true,
  });

  Map<String, dynamic> toJson() => {
    'exercise_id': exerciseId,
    'kind': kind.name,
    'title': title,
    'description': description,
    'scenario_context': scenarioContext,
    'steps': steps.map((s) => s.toJson()).toList(),
    'is_simulation_only': isSimulationOnly,
  };

  factory SimulatedExercise.fromJson(Map<String, dynamic> json) => SimulatedExercise(
    exerciseId: json['exercise_id'] as String,
    kind: ExerciseKind.values.firstWhere(
      (k) => k.name == json['kind'],
      orElse: () => ExerciseKind.investigation,
    ),
    title: json['title'] as String,
    description: json['description'] as String,
    scenarioContext: json['scenario_context'] as String,
    steps: (json['steps'] as List<dynamic>)
        .map((e) => ExerciseStep.fromJson(e as Map<String, dynamic>))
        .toList(),
    isSimulationOnly: json['is_simulation_only'] as bool? ?? true,
  );
}
