import 'package:flutter/material.dart';
import '../services/curriculum_service.dart';
import '../services/storage_service.dart';
import '../models/lesson.dart';
import '../models/progress.dart';
import 'lesson_reader_screen.dart';

class LearningPathsScreen extends StatefulWidget {
  final CurriculumService curriculumService;
  final OfflineStorageService storageService;

  const LearningPathsScreen({
    Key? key,
    required this.curriculumService,
    required this.storageService,
  }) : super(key: key);

  @override
  State<LearningPathsScreen> createState() => _LearningPathsScreenState();
}

class _LearningPathsScreenState extends State<LearningPathsScreen> with SingleTickerProviderStateMixin {
  late TabController _tabController;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 2, vsync: this);
  }

  @override
  void dispose() {
    _tabController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      children: [
        Container(
          color: const Color(0xFF151D2A),
          child: TabBar(
            controller: _tabController,
            indicatorColor: const Color(0xFF00E5FF),
            labelColor: const Color(0xFF00E5FF),
            unselectedLabelColor: const Color(0xFF94A3B8),
            tabs: const [
              Tab(text: '🎓 Kali Academy'),
              Tab(text: '🤖 Android Academy'),
            ],
          ),
        ),
        Expanded(
          child: TabBarView(
            controller: _tabController,
            children: [
              _buildTrackList('kali'),
              _buildTrackList('android'),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildTrackList(String trackId) {
    final lessons = widget.curriculumService.getLessonsByTrack(trackId);

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: lessons.length,
      separatorBuilder: (_, __) => const SizedBox(height: 12),
      itemBuilder: (context, index) {
        final lesson = lessons[index];
        final progress = widget.storageService.getOrCreateProgress(lesson.lessonId);

        return Card(
          color: const Color(0xFF151D2A),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(12),
            side: BorderSide(
              color: progress.status == LessonStatus.completed
                  ? const Color(0xFF10B981).withOpacity(0.5)
                  : const Color(0xFF1E293B),
            ),
          ),
          child: ListTile(
            contentPadding: const EdgeInsets.all(16),
            title: Text(lesson.title, style: const TextStyle(fontWeight: FontWeight.bold)),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const SizedBox(height: 4),
                Text(lesson.category, style: const TextStyle(fontSize: 12, color: Color(0xFF94A3B8))),
                const SizedBox(height: 8),
                Row(
                  children: [
                    _buildStatusChip(progress.status),
                    const SizedBox(width: 8),
                    if (progress.quizScorePercent != null)
                      Text(
                        'Score: ${progress.quizScorePercent}%',
                        style: const TextStyle(fontSize: 11, color: Color(0xFF00E5FF)),
                      ),
                  ],
                ),
              ],
            ),
            trailing: IconButton(
              icon: Icon(
                progress.isBookmarked ? Icons.bookmark : Icons.bookmark_border,
                color: progress.isBookmarked ? const Color(0xFFA855F7) : const Color(0xFF64748B),
              ),
              onPressed: () {
                setState(() {
                  widget.storageService.toggleBookmark(lesson.lessonId);
                });
              },
            ),
            onTap: () {
              widget.storageService.markLessonStarted(lesson.lessonId);
              Navigator.push(
                context,
                MaterialPageRoute(
                  builder: (_) => LessonReaderScreen(
                    lesson: lesson,
                    curriculumService: widget.curriculumService,
                    storageService: widget.storageService,
                  ),
                ),
              ).then((_) => setState(() {}));
            },
          ),
        );
      },
    );
  }

  Widget _buildStatusChip(LessonStatus status) {
    Color color;
    String label;
    switch (status) {
      case LessonStatus.completed:
        color = const Color(0xFF10B981);
        label = 'Completed';
        break;
      case LessonStatus.inProgress:
        color = const Color(0xFFF59E0B);
        label = 'In Progress';
        break;
      case LessonStatus.notStarted:
        color = const Color(0xFF64748B);
        label = 'Not Started';
        break;
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(
        color: color.withOpacity(0.15),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Text(label, style: TextStyle(fontSize: 10, color: color, fontWeight: FontWeight.bold)),
    );
  }
}
