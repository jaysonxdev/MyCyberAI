import 'package:flutter/material.dart';
import '../services/curriculum_service.dart';
import '../services/storage_service.dart';
import '../models/lesson.dart';
import '../models/progress.dart';
import 'lesson_reader_screen.dart';

class HomeScreen extends StatelessWidget {
  final CurriculumService curriculumService;
  final OfflineStorageService storageService;
  final VoidCallback onNavigateToTracks;
  final VoidCallback onNavigateToSims;

  const HomeScreen({
    Key? key,
    required this.curriculumService,
    required this.storageService,
    required this.onNavigateToTracks,
    required this.onNavigateToSims,
  }) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final profile = storageService.currentProfile;
    final resumeLessonId = storageService.getResumeLessonId();
    final resumeLesson = resumeLessonId != null ? curriculumService.getLessonById(resumeLessonId) : null;
    final totalLessons = curriculumService.getAllLessons().length;
    final completedLessons = profile.progressMap.values.where((p) => p.status == LessonStatus.completed).length;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16.0),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Header
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: const [
                  Text(
                    'MyCyberAI',
                    style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: Color(0xFF00E5FF)),
                  ),
                  Text(
                    'OFFLINE MOBILE COMPANION',
                    style: TextStyle(fontSize: 10, letterSpacing: 1.2, color: Color(0xFF94A3B8)),
                  ),
                ],
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                decoration: BoxDecoration(
                  color: const Color(0xFF1E293B),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: const Color(0xFF334155)),
                ),
                child: Row(
                  children: const [
                    Icon(Icons.wifi_off, size: 14, color: Color(0xFF10B981)),
                    SizedBox(width: 4),
                    Text('100% Offline', style: TextStyle(fontSize: 11, color: Color(0xFF10B981))),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 20),

          // Resume Card
          if (resumeLesson != null)
            Card(
              color: const Color(0xFF1E293B),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: const BorderSide(color: Color(0xFF00E5FF), width: 1),
              ),
              child: Padding(
                padding: const EdgeInsets.all(16.0),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: const [
                        Icon(Icons.play_circle_fill, color: Color(0xFF00E5FF), size: 18),
                        SizedBox(width: 6),
                        Text('RESUME LAST LESSON', style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold, color: Color(0xFF00E5FF))),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Text(resumeLesson.title, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 4),
                    Text('${resumeLesson.category} · ${resumeLesson.estimatedMinutes} min', style: const TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
                    const SizedBox(height: 12),
                    ElevatedButton(
                      style: ElevatedButton.styleFrom(
                        backgroundColor: const Color(0xFF00E5FF),
                        foregroundColor: Colors.black,
                      ),
                      onPressed: () {
                        Navigator.push(
                          context,
                          MaterialPageRoute(
                            builder: (_) => LessonReaderScreen(
                              lesson: resumeLesson,
                              curriculumService: curriculumService,
                              storageService: storageService,
                            ),
                          ),
                        );
                      },
                      child: const Text('Continue Learning'),
                    ),
                  ],
                ),
              ),
            ),
          const SizedBox(height: 16),

          // Quick Stats
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: const Color(0xFF151D2A),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: const Color(0xFF1E293B)),
            ),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceAround,
              children: [
                _buildStatItem('Completed', '$completedLessons / $totalLessons', const Color(0xFF10B981)),
                _buildStatItem('Sim Labs', '${profile.completedExerciseIds.length}', const Color(0xFFF59E0B)),
                _buildStatItem('Bookmarks', '${storageService.getBookmarkedLessonIds().length}', const Color(0xFFA855F7)),
              ],
            ),
          ),
          const SizedBox(height: 24),

          // Learning Tracks Section
          const Text('Learning Tracks', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
          const SizedBox(height: 12),
          _buildTrackCard(
            title: '🎓 Kali Learning Academy',
            subtitle: 'Master Linux administration, security auditing, and recon',
            color: const Color(0xFF00E5FF),
            onTap: onNavigateToTracks,
          ),
          const SizedBox(height: 10),
          _buildTrackCard(
            title: '🤖 Android Security Academy',
            subtitle: 'Inspect APK architecture, manifests, and secure mobile storage',
            color: const Color(0xFFA855F7),
            onTap: onNavigateToTracks,
          ),
          const SizedBox(height: 24),

          // Simulated Labs Card
          const Text('Hands-on Simulations', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
          const SizedBox(height: 12),
          _buildTrackCard(
            title: '⚡ Deterministic Simulated Labs',
            subtitle: 'Phase 9 Investigation, Phase 10 Supervised Lab, Phase 11 Android Security',
            color: const Color(0xFF10B981),
            onTap: onNavigateToSims,
          ),
        ],
      ),
    );
  }

  Widget _buildStatItem(String label, String value, Color color) {
    return Column(
      children: [
        Text(value, style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold, color: color)),
        const SizedBox(height: 4),
        Text(label, style: const TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
      ],
    );
  }

  Widget _buildTrackCard({
    required String title,
    required String subtitle,
    required Color color,
    required VoidCallback onTap,
  }) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(12),
      child: Container(
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: const Color(0xFF151D2A),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: color.withOpacity(0.3)),
        ),
        child: Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold, color: color)),
                  const SizedBox(height: 4),
                  Text(subtitle, style: const TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
                ],
              ),
            ),
            Icon(Icons.arrow_forward_ios, size: 14, color: color),
          ],
        ),
      ),
    );
  }
}
