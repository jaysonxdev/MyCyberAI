/// Models for local user learning progress, bookmarks, quiz scores, and preferences.

enum LessonStatus {
  notStarted,
  inProgress,
  completed,
}

class LessonProgress {
  final String lessonId;
  LessonStatus status;
  DateTime lastAccessed;
  int? quizScorePercent;
  bool isBookmarked;

  LessonProgress({
    required this.lessonId,
    this.status = LessonStatus.notStarted,
    DateTime? lastAccessed,
    this.quizScorePercent,
    this.isBookmarked = false,
  }) : lastAccessed = lastAccessed ?? DateTime.now();

  Map<String, dynamic> toJson() => {
    'lesson_id': lessonId,
    'status': status.name,
    'last_accessed': lastAccessed.toIso8601String(),
    'quiz_score_percent': quizScorePercent,
    'is_bookmarked': isBookmarked,
  };

  factory LessonProgress.fromJson(Map<String, dynamic> json) => LessonProgress(
    lessonId: json['lesson_id'] as String,
    status: LessonStatus.values.firstWhere(
      (s) => s.name == json['status'],
      orElse: () => LessonStatus.notStarted,
    ),
    lastAccessed: DateTime.tryParse(json['last_accessed'] as String? ?? '') ?? DateTime.now(),
    quizScorePercent: json['quiz_score_percent'] as int?,
    isBookmarked: json['is_bookmarked'] as bool? ?? false,
  );
}

class UserPreferences {
  bool darkMode;
  double fontScale;
  bool lowMemoryMode;
  bool hapticFeedback;
  bool offlineCacheOnly;

  UserPreferences({
    this.darkMode = true,
    this.fontScale = 1.0,
    this.lowMemoryMode = false,
    this.hapticFeedback = true,
    this.offlineCacheOnly = true,
  });

  Map<String, dynamic> toJson() => {
    'dark_mode': darkMode,
    'font_scale': fontScale,
    'low_memory_mode': lowMemoryMode,
    'haptic_feedback': hapticFeedback,
    'offline_cache_only': offlineCacheOnly,
  };

  factory UserPreferences.fromJson(Map<String, dynamic> json) => UserPreferences(
    darkMode: json['dark_mode'] as bool? ?? true,
    fontScale: (json['font_scale'] as num?)?.toDouble() ?? 1.0,
    lowMemoryMode: json['low_memory_mode'] as bool? ?? false,
    hapticFeedback: json['haptic_feedback'] as bool? ?? true,
    offlineCacheOnly: json['offline_cache_only'] as bool? ?? true,
  );
}

class UserProfile {
  final String profileId;
  String? lastActiveLessonId;
  Map<String, LessonProgress> progressMap;
  List<String> completedExerciseIds;
  UserPreferences preferences;
  DateTime createdAt;
  DateTime updatedAt;

  UserProfile({
    required this.profileId,
    this.lastActiveLessonId,
    Map<String, LessonProgress>? progressMap,
    List<String>? completedExerciseIds,
    UserPreferences? preferences,
    DateTime? createdAt,
    DateTime? updatedAt,
  })  : progressMap = progressMap ?? {},
        completedExerciseIds = completedExerciseIds ?? [],
        preferences = preferences ?? UserPreferences(),
        createdAt = createdAt ?? DateTime.now(),
        updatedAt = updatedAt ?? DateTime.now();

  Map<String, dynamic> toJson() => {
    'profile_id': profileId,
    'last_active_lesson_id': lastActiveLessonId,
    'progress_map': progressMap.map((k, v) => MapEntry(k, v.toJson())),
    'completed_exercise_ids': completedExerciseIds,
    'preferences': preferences.toJson(),
    'created_at': createdAt.toIso8601String(),
    'updated_at': updatedAt.toIso8601String(),
  };

  factory UserProfile.fromJson(Map<String, dynamic> json) {
    final rawMap = json['progress_map'] as Map<String, dynamic>? ?? {};
    final progressMap = <String, LessonProgress>{};
    rawMap.forEach((k, v) {
      if (v is Map<String, dynamic>) {
        progressMap[k] = LessonProgress.fromJson(v);
      }
    });

    return UserProfile(
      profileId: json['profile_id'] as String? ?? 'default_user',
      lastActiveLessonId: json['last_active_lesson_id'] as String?,
      progressMap: progressMap,
      completedExerciseIds: (json['completed_exercise_ids'] as List<dynamic>?)
              ?.map((e) => e.toString())
              .toList() ??
          [],
      preferences: json['preferences'] != null
          ? UserPreferences.fromJson(json['preferences'] as Map<String, dynamic>)
          : UserPreferences(),
      createdAt: DateTime.tryParse(json['created_at'] as String? ?? '') ?? DateTime.now(),
      updatedAt: DateTime.tryParse(json['updated_at'] as String? ?? '') ?? DateTime.now(),
    );
  }
}
