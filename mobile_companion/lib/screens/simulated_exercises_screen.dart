import 'package:flutter/material.dart';
import '../services/simulation_service.dart';
import '../services/storage_service.dart';
import '../models/exercise.dart';

class SimulatedExercisesScreen extends StatelessWidget {
  final SimulationService simulationService;
  final OfflineStorageService storageService;

  const SimulatedExercisesScreen({
    Key? key,
    required this.simulationService,
    required this.storageService,
  }) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final exercises = simulationService.getAllExercises();
    final completedIds = storageService.currentProfile.completedExerciseIds;

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: exercises.length + 1,
      separatorBuilder: (_, __) => const SizedBox(height: 12),
      itemBuilder: (context, index) {
        if (index == 0) {
          return Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: const Color(0xFF1E293B),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: const Color(0xFF334155)),
            ),
            child: Row(
              children: const [
                Icon(Icons.shield_outlined, color: Color(0xFF10B981), size: 18),
                SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'SIMULATION ONLY · NO LIVE HOST / ADB / KALI EXECUTION',
                    style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold, color: Color(0xFF10B981), letterSpacing: 0.8),
                  ),
                ),
              ],
            ),
          );
        }

        final ex = exercises[index - 1];
        final isCompleted = completedIds.contains(ex.exerciseId);

        return Card(
          color: const Color(0xFF151D2A),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(12),
            side: BorderSide(
              color: isCompleted ? const Color(0xFF10B981).withOpacity(0.4) : const Color(0xFF1E293B),
            ),
          ),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                      decoration: BoxDecoration(
                        color: const Color(0xFF334155),
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: Text(
                        ex.kind.name.toUpperCase(),
                        style: const TextStyle(fontSize: 10, color: Color(0xFF00E5FF), fontWeight: FontWeight.bold),
                      ),
                    ),
                    if (isCompleted)
                      Row(
                        children: const [
                          Icon(Icons.check_circle, size: 14, color: Color(0xFF10B981)),
                          SizedBox(width: 4),
                          Text('Completed', style: TextStyle(fontSize: 11, color: Color(0xFF10B981))),
                        ],
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                Text(ex.title, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 6),
                Text(ex.description, style: const TextStyle(fontSize: 13, color: Color(0xFF94A3B8))),
                const SizedBox(height: 14),
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: const Color(0xFF00E5FF),
                      side: const BorderSide(color: Color(0xFF00E5FF)),
                    ),
                    onPressed: () {
                      Navigator.push(
                        context,
                        MaterialPageRoute(
                          builder: (_) => ExerciseRunnerScreen(
                            exercise: ex,
                            storageService: storageService,
                          ),
                        ),
                      );
                    },
                    child: Text(isCompleted ? 'Replay Simulation' : 'Launch Simulation'),
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class ExerciseRunnerScreen extends StatefulWidget {
  final SimulatedExercise exercise;
  final OfflineStorageService storageService;

  const ExerciseRunnerScreen({
    Key? key,
    required this.exercise,
    required this.storageService,
  }) : super(key: key);

  @override
  State<ExerciseRunnerScreen> createState() => _ExerciseRunnerScreenState();
}

class _ExerciseRunnerScreenState extends State<ExerciseRunnerScreen> {
  int _currentStepIndex = 0;
  int? _selectedOption;
  bool _evaluated = false;

  @override
  Widget build(BuildContext context) {
    final step = widget.exercise.steps[_currentStepIndex];
    final isLastStep = _currentStepIndex == widget.exercise.steps.length - 1;

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.exercise.title, style: const TextStyle(fontSize: 15)),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Scenario context banner
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: const Color(0xFF1E293B),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: const Color(0xFF334155)),
              ),
              child: Text(
                widget.exercise.scenarioContext,
                style: const TextStyle(fontSize: 12, color: Color(0xFFCBD5E1)),
              ),
            ),
            const SizedBox(height: 16),

            // Step Header
            Text(
              'Step ${_currentStepIndex + 1} of ${widget.exercise.steps.length}: ${step.title}',
              style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: Color(0xFF00E5FF)),
            ),
            const SizedBox(height: 8),
            Text(step.instruction, style: const TextStyle(fontSize: 14)),
            const SizedBox(height: 14),

            // Monospace Simulated Terminal Box
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Colors.black,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: const Color(0xFF334155)),
              ),
              child: SelectableText(
                step.simulatedTerminalOutput,
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 12,
                  color: Color(0xFF4ADE80),
                  height: 1.4,
                ),
              ),
            ),
            const SizedBox(height: 20),

            // Decision Prompt
            Text(step.promptQuestion, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.bold)),
            const SizedBox(height: 10),
            ...List.generate(step.options.length, (optIdx) {
              final opt = step.options[optIdx];
              final isSelected = _selectedOption == optIdx;

              Color? tileBg;
              if (_evaluated) {
                tileBg = opt.isCorrect
                    ? const Color(0xFF10B981).withOpacity(0.2)
                    : (isSelected ? const Color(0xFFEF4444).withOpacity(0.2) : null);
              }

              return Container(
                margin: const EdgeInsets.only(bottom: 8),
                decoration: BoxDecoration(
                  color: tileBg ?? (isSelected ? const Color(0xFF1E293B) : Colors.transparent),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color: isSelected ? const Color(0xFF00E5FF) : const Color(0xFF334155),
                  ),
                ),
                child: ListTile(
                  title: Text(opt.text, style: const TextStyle(fontSize: 13)),
                  subtitle: _evaluated && (isSelected || opt.isCorrect)
                      ? Padding(
                          padding: const EdgeInsets.only(top: 4),
                          child: Text(
                            opt.feedback,
                            style: TextStyle(
                              fontSize: 11,
                              color: opt.isCorrect ? const Color(0xFF10B981) : const Color(0xFFEF4444),
                            ),
                          ),
                        )
                      : null,
                  onTap: _evaluated
                      ? null
                      : () {
                          setState(() {
                            _selectedOption = optIdx;
                          });
                        },
                ),
              );
            }),

            const SizedBox(height: 16),
            SizedBox(
              width: double.infinity,
              child: ElevatedButton(
                style: ElevatedButton.styleFrom(
                  backgroundColor: const Color(0xFF00E5FF),
                  foregroundColor: Colors.black,
                  padding: const EdgeInsets.symmetric(vertical: 14),
                ),
                onPressed: _selectedOption == null
                    ? null
                    : () {
                        if (!_evaluated) {
                          setState(() {
                            _evaluated = true;
                          });
                        } else {
                          if (isLastStep) {
                            widget.storageService.recordExerciseCompleted(widget.exercise.exerciseId);
                            Navigator.pop(context);
                          } else {
                            setState(() {
                              _currentStepIndex++;
                              _selectedOption = null;
                              _evaluated = false;
                            });
                          }
                        }
                      },
                child: Text(
                  !_evaluated
                      ? 'Submit Decision'
                      : (isLastStep ? 'Complete Simulation' : 'Next Step →'),
                  style: const TextStyle(fontWeight: FontWeight.bold),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
