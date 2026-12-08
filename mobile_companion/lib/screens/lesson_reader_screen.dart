import 'package:flutter/material.dart';
import '../services/curriculum_service.dart';
import '../services/storage_service.dart';
import '../models/lesson.dart';
import 'quiz_screen.dart';

class LessonReaderScreen extends StatefulWidget {
  final Lesson lesson;
  final CurriculumService curriculumService;
  final OfflineStorageService storageService;

  const LessonReaderScreen({
    Key? key,
    required this.lesson,
    required this.curriculumService,
    required this.storageService,
  }) : super(key: key);

  @override
  State<LessonReaderScreen> createState() => _LessonReaderScreenState();
}

class _LessonReaderScreenState extends State<LessonReaderScreen> {
  SimplificationLevel _currentLevel = SimplificationLevel.standard;

  @override
  Widget build(BuildContext context) {
    final progress = widget.storageService.getOrCreateProgress(widget.lesson.lessonId);
    final content = widget.lesson.getContentForLevel(_currentLevel);

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.lesson.title, style: const TextStyle(fontSize: 16)),
        actions: [
          IconButton(
            icon: Icon(
              progress.isBookmarked ? Icons.bookmark : Icons.bookmark_border,
              color: progress.isBookmarked ? const Color(0xFFA855F7) : null,
            ),
            onPressed: () {
              setState(() {
                widget.storageService.toggleBookmark(widget.lesson.lessonId);
              });
            },
          ),
        ],
      ),
      body: Column(
        children: [
          // Simplification Control Bar
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
            color: const Color(0xFF151D2A),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceEvenly,
              children: [
                _buildLevelButton(
                  title: 'Standard',
                  level: SimplificationLevel.standard,
                  activeColor: const Color(0xFF00E5FF),
                ),
                _buildLevelButton(
                  title: 'x.x Simpler',
                  level: SimplificationLevel.xx,
                  activeColor: const Color(0xFF10B981),
                ),
                _buildLevelButton(
                  title: 'x.x.x ELI5',
                  level: SimplificationLevel.xxx,
                  activeColor: const Color(0xFFF59E0B),
                ),
              ],
            ),
          ),

          // Content Reader
          Expanded(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  // Topic pill
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                    decoration: BoxDecoration(
                      color: const Color(0xFF1E293B),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Text(
                      widget.lesson.category.toUpperCase(),
                      style: const TextStyle(fontSize: 10, letterSpacing: 1.1, color: Color(0xFF94A3B8)),
                    ),
                  ),
                  const SizedBox(height: 16),

                  // Main Text Content
                  Text(
                    content,
                    style: TextStyle(
                      fontSize: 15,
                      height: 1.6,
                      color: _currentLevel == SimplificationLevel.xxx
                          ? const Color(0xFFFEF3C7)
                          : const Color(0xFFE2E8F0),
                    ),
                  ),
                  const SizedBox(height: 30),

                  // Launch Quiz Button
                  if (widget.lesson.quiz != null) ...[
                    const Divider(color: Color(0xFF334155)),
                    const SizedBox(height: 16),
                    SizedBox(
                      width: double.infinity,
                      child: ElevatedButton.icon(
                        style: ElevatedButton.styleFrom(
                          backgroundColor: const Color(0xFF10B981),
                          foregroundColor: Colors.black,
                          padding: const EdgeInsets.symmetric(vertical: 14),
                        ),
                        icon: const Icon(Icons.quiz),
                        label: Text(
                          progress.quizScorePercent != null
                              ? 'Retake Quiz (Score: ${progress.quizScorePercent}%)'
                              : 'Take Practice Quiz',
                          style: const TextStyle(fontWeight: FontWeight.bold),
                        ),
                        onPressed: () {
                          Navigator.push(
                            context,
                            MaterialPageRoute(
                              builder: (_) => QuizScreen(
                                lesson: widget.lesson,
                                quiz: widget.lesson.quiz!,
                                storageService: widget.storageService,
                              ),
                            ),
                          ).then((_) => setState(() {}));
                        },
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLevelButton({
    required String title,
    required SimplificationLevel level,
    required Color activeColor,
  }) {
    final isActive = _currentLevel == level;
    return ChoiceChip(
      label: Text(title),
      selected: isActive,
      selectedColor: activeColor.withOpacity(0.2),
      labelStyle: TextStyle(
        color: isActive ? activeColor : const Color(0xFF94A3B8),
        fontWeight: isActive ? FontWeight.bold : FontWeight.normal,
        fontSize: 12,
      ),
      side: BorderSide(
        color: isActive ? activeColor : const Color(0xFF334155),
      ),
      backgroundColor: const Color(0xFF0B1019),
      onSelected: (_) => setState(() => _currentLevel = level),
    );
  }
}
