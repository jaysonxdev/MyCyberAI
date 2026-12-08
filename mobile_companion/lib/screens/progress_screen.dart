import 'package:flutter/material.dart';
import '../services/curriculum_service.dart';
import '../services/storage_service.dart';
import '../models/progress.dart';

class ProgressScreen extends StatelessWidget {
  final CurriculumService curriculumService;
  final OfflineStorageService storageService;

  const ProgressScreen({
    Key? key,
    required this.curriculumService,
    required this.storageService,
  }) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final profile = storageService.currentProfile;
    final allLessons = curriculumService.getAllLessons();
    final completedCount = profile.progressMap.values.where((p) => p.status == LessonStatus.completed).length;
    final progressPercent = allLessons.isNotEmpty ? (completedCount / allLessons.length) : 0.0;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text('Learning Progress', style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
          const SizedBox(height: 16),

          // Main Progress Card
          Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: const Color(0xFF151D2A),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: const Color(0xFF1E293B)),
            ),
            child: Column(
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Text('Overall Curriculum Completion', style: TextStyle(fontSize: 14, color: Color(0xFF94A3B8))),
                    Text('${(progressPercent * 100).round()}%', style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold, color: Color(0xFF00E5FF))),
                  ],
                ),
                const SizedBox(height: 12),
                LinearProgressIndicator(
                  value: progressPercent,
                  backgroundColor: const Color(0xFF1E293B),
                  color: const Color(0xFF00E5FF),
                  minHeight: 8,
                  borderRadius: BorderRadius.circular(4),
                ),
                const SizedBox(height: 16),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceAround,
                  children: [
                    _buildMetric('Lessons', '$completedCount / ${allLessons.length}'),
                    _buildMetric('Sim Labs', '${profile.completedExerciseIds.length} / 3'),
                    _buildMetric('Bookmarks', '${storageService.getBookmarkedLessonIds().length}'),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),

          // Export & Backup Section
          const Text('Profile Backup & Portability', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
          const SizedBox(height: 8),
          const Text(
            'Export your offline learning records, quiz scores, and bookmarks as a portable encrypted JSON bundle.',
            style: TextStyle(fontSize: 12, color: Color(0xFF94A3B8)),
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              style: OutlinedButton.styleFrom(
                foregroundColor: const Color(0xFF10B981),
                side: const BorderSide(color: Color(0xFF10B981)),
                padding: const EdgeInsets.symmetric(vertical: 12),
              ),
              icon: const Icon(Icons.download),
              label: const Text('Export Local Profile Bundle'),
              onPressed: () {
                final bundle = storageService.exportProfileBundle();
                showDialog(
                  context: context,
                  builder: (ctx) => AlertDialog(
                    backgroundColor: const Color(0xFF151D2A),
                    title: const Text('Profile Exported', style: TextStyle(color: Color(0xFF10B981))),
                    content: SingleChildScrollView(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Text('Bundle JSON (Integrity verified):', style: TextStyle(fontSize: 12)),
                          const SizedBox(height: 8),
                          SelectableText(
                            bundle,
                            style: const TextStyle(fontFamily: 'monospace', fontSize: 10, color: Color(0xFF94A3B8)),
                          ),
                        ],
                      ),
                    ),
                    actions: [
                      TextButton(
                        onPressed: () => Navigator.pop(ctx),
                        child: const Text('Close'),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMetric(String label, String value) {
    return Column(
      children: [
        Text(value, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
        const SizedBox(height: 2),
        Text(label, style: const TextStyle(fontSize: 11, color: Color(0xFF94A3B8))),
      ],
    );
  }
}
