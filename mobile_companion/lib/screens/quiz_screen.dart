import 'package:flutter/material.dart';
import '../services/storage_service.dart';
import '../models/lesson.dart';

class QuizScreen extends StatefulWidget {
  final Lesson lesson;
  final Quiz quiz;
  final OfflineStorageService storageService;

  const QuizScreen({
    Key? key,
    required this.lesson,
    required this.quiz,
    required this.storageService,
  }) : super(key: key);

  @override
  State<QuizScreen> createState() => _QuizScreenState();
}

class _QuizScreenState extends State<QuizScreen> {
  final Map<int, int> _selectedAnswers = {};
  bool _submitted = false;

  @override
  Widget build(BuildContext context) {
    final questions = widget.quiz.questions;
    int correctCount = 0;
    if (_submitted) {
      for (int i = 0; i < questions.length; i++) {
        final chosen = _selectedAnswers[i];
        if (chosen != null && questions[i].options[chosen].isCorrect) {
          correctCount++;
        }
      }
    }
    final scorePercent = questions.isNotEmpty ? ((correctCount / questions.length) * 100).round() : 100;

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.quiz.title, style: const TextStyle(fontSize: 16)),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Score Banner if submitted
            if (_submitted) ...[
              Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: scorePercent >= 70
                      ? const Color(0xFF10B981).withOpacity(0.15)
                      : const Color(0xFFEF4444).withOpacity(0.15),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(
                    color: scorePercent >= 70 ? const Color(0xFF10B981) : const Color(0xFFEF4444),
                  ),
                ),
                child: Row(
                  children: [
                    Icon(
                      scorePercent >= 70 ? Icons.check_circle : Icons.warning,
                      color: scorePercent >= 70 ? const Color(0xFF10B981) : const Color(0xFFEF4444),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            scorePercent >= 70 ? 'Quiz Passed! ($scorePercent%)' : 'Needs Practice ($scorePercent%)',
                            style: TextStyle(
                              fontWeight: FontWeight.bold,
                              fontSize: 16,
                              color: scorePercent >= 70 ? const Color(0xFF10B981) : const Color(0xFFEF4444),
                            ),
                          ),
                          Text(
                            scorePercent >= 70
                                ? 'Great job! Lesson marked as completed.'
                                : 'Review the explanations below and try again.',
                            style: const TextStyle(fontSize: 12, color: Color(0xFF94A3B8)),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 20),
            ],

            // Questions List
            ...List.generate(questions.length, (qIndex) {
              final q = questions[qIndex];
              return Card(
                color: const Color(0xFF151D2A),
                margin: const EdgeInsets.only(bottom: 16),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(12),
                  side: const BorderSide(color: Color(0xFF1E293B)),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Question ${qIndex + 1} of ${questions.length}',
                        style: const TextStyle(fontSize: 11, color: Color(0xFF00E5FF), fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 8),
                      Text(q.questionText, style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600)),
                      const SizedBox(height: 12),
                      ...List.generate(q.options.length, (oIndex) {
                        final option = q.options[oIndex];
                        final isSelected = _selectedAnswers[qIndex] == oIndex;

                        Color? tileColor;
                        if (_submitted) {
                          if (option.isCorrect) {
                            tileColor = const Color(0xFF10B981).withOpacity(0.2);
                          } else if (isSelected && !option.isCorrect) {
                            tileColor = const Color(0xFFEF4444).withOpacity(0.2);
                          }
                        }

                        return Container(
                          margin: const EdgeInsets.only(bottom: 6),
                          decoration: BoxDecoration(
                            color: tileColor ?? (isSelected ? const Color(0xFF1E293B) : Colors.transparent),
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(
                              color: isSelected ? const Color(0xFF00E5FF) : const Color(0xFF334155),
                            ),
                          ),
                          child: RadioListTile<int>(
                            value: oIndex,
                            groupValue: _selectedAnswers[qIndex],
                            activeColor: const Color(0xFF00E5FF),
                            title: Text(option.text, style: const TextStyle(fontSize: 13)),
                            subtitle: _submitted && (isSelected || option.isCorrect)
                                ? Text(
                                    option.explanation,
                                    style: TextStyle(
                                      fontSize: 11,
                                      color: option.isCorrect ? const Color(0xFF10B981) : const Color(0xFFEF4444),
                                    ),
                                  )
                                : null,
                            onChanged: _submitted
                                ? null
                                : (val) {
                                    setState(() {
                                      _selectedAnswers[qIndex] = val!;
                                    });
                                  },
                          ),
                        );
                      }),
                    ],
                  ),
                ),
              );
            }),

            const SizedBox(height: 16),
            SizedBox(
              width: double.infinity,
              child: ElevatedButton(
                style: ElevatedButton.styleFrom(
                  backgroundColor: _submitted ? const Color(0xFF334155) : const Color(0xFF00E5FF),
                  foregroundColor: _submitted ? Colors.white : Colors.black,
                  padding: const EdgeInsets.symmetric(vertical: 14),
                ),
                onPressed: () {
                  if (!_submitted) {
                    setState(() {
                      _submitted = true;
                    });
                    widget.storageService.recordQuizScore(widget.lesson.lessonId, scorePercent);
                  } else {
                    Navigator.pop(context);
                  }
                },
                child: Text(
                  _submitted ? 'Return to Lesson' : 'Submit Answers',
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
