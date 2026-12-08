/// Data models for offline cybersecurity curriculum lessons, simplifications, and quizzes.

enum SimplificationLevel {
  standard,
  xx,    // Practical simplified explanation
  xxx   // ELI5 (Explain Like I'm 5) kid-friendly analogy
}

class QuizOption {
  final String text;
  final bool isCorrect;
  final String explanation;

  const QuizOption({
    required this.text,
    required this.isCorrect,
    required this.explanation,
  });

  Map<String, dynamic> toJson() => {
    'text': text,
    'is_correct': isCorrect,
    'explanation': explanation,
  };

  factory QuizOption.fromJson(Map<String, dynamic> json) => QuizOption(
    text: json['text'] as String,
    isCorrect: json['is_correct'] as bool? ?? false,
    explanation: json['explanation'] as String? ?? '',
  );
}

class QuizQuestion {
  final String questionId;
  final String questionText;
  final List<QuizOption> options;

  const QuizQuestion({
    required this.questionId,
    required this.questionText,
    required this.options,
  });

  int get correctIndex => options.indexWhere((o) => o.isCorrect);

  Map<String, dynamic> toJson() => {
    'question_id': questionId,
    'question_text': questionText,
    'options': options.map((o) => o.toJson()).toList(),
  };

  factory QuizQuestion.fromJson(Map<String, dynamic> json) => QuizQuestion(
    questionId: json['question_id'] as String,
    questionText: json['question_text'] as String,
    options: (json['options'] as List<dynamic>)
        .map((e) => QuizOption.fromJson(e as Map<String, dynamic>))
        .toList(),
  );
}

class Quiz {
  final String quizId;
  final String title;
  final List<QuizQuestion> questions;

  const Quiz({
    required this.quizId,
    required this.title,
    required this.questions,
  });

  Map<String, dynamic> toJson() => {
    'quiz_id': quizId,
    'title': title,
    'questions': questions.map((q) => q.toJson()).toList(),
  };

  factory Quiz.fromJson(Map<String, dynamic> json) => Quiz(
    quizId: json['quiz_id'] as String,
    title: json['title'] as String,
    questions: (json['questions'] as List<dynamic>)
        .map((e) => QuizQuestion.fromJson(e as Map<String, dynamic>))
        .toList(),
  );
}

class Lesson {
  final String lessonId;
  final String trackId; // 'kali' or 'android'
  final String title;
  final String category;
  final String standardContent;
  final String xxContent;
  final String xxxContent;
  final Quiz? quiz;
  final int estimatedMinutes;

  const Lesson({
    required this.lessonId,
    required this.trackId,
    required this.title,
    required this.category,
    required this.standardContent,
    required this.xxContent,
    required this.xxxContent,
    this.quiz,
    this.estimatedMinutes = 10,
  });

  String getContentForLevel(SimplificationLevel level) {
    switch (level) {
      case SimplificationLevel.standard:
        return standardContent;
      case SimplificationLevel.xx:
        return xxContent;
      case SimplificationLevel.xxx:
        return xxxContent;
    }
  }

  Map<String, dynamic> toJson() => {
    'lesson_id': lessonId,
    'track_id': trackId,
    'title': title,
    'category': category,
    'standard_content': standardContent,
    'xx_content': xxContent,
    'xxx_content': xxxContent,
    'quiz': quiz?.toJson(),
    'estimated_minutes': estimatedMinutes,
  };

  factory Lesson.fromJson(Map<String, dynamic> json) => Lesson(
    lessonId: json['lesson_id'] as String,
    trackId: json['track_id'] as String,
    title: json['title'] as String,
    category: json['category'] as String,
    standardContent: json['standard_content'] as String,
    xxContent: json['xx_content'] as String,
    xxxContent: json['xxx_content'] as String,
    quiz: json['quiz'] != null ? Quiz.fromJson(json['quiz'] as Map<String, dynamic>) : null,
    estimatedMinutes: json['estimated_minutes'] as int? ?? 10,
  );
}
