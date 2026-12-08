import '../models/lesson.dart';

/// Service delivering bundled, offline-first cybersecurity curriculum.
/// Contains Kali Learning Academy and Android Security Academy tracks.
class CurriculumService {
  static final List<Lesson> _bundledLessons = [
    // ----------------------------------------------------
    // KALI LEARNING ACADEMY TRACK
    // ----------------------------------------------------
    Lesson(
      lessonId: 'kali-001',
      trackId: 'kali',
      title: 'Linux File Permissions & DAC',
      category: 'Operating System Security',
      standardContent:
          'Linux permissions use Discretionary Access Control (DAC) dividing access into User, Group, and Others. '
          'Each entity has Read (4), Write (2), and Execute (1) bits. The octal value 755 translates to rwxr-xr-x. '
          'Special bits include SUID (4000), SGID (2000), and Sticky Bit (1000). Inspect permissions with `ls -la` and modify with `chmod`.',
      xxContent:
          'Think of file permissions like house keys: Owner gets full master key (Read/Write/Run), Roommates get keys to enter and look around, '
          'and Guests can only walk through. If you chmod 777, you leave the front door unlocked for everyone on the internet.',
      xxxContent:
          'Imagine a secret toy box! You can play, add toys, or throw toys away. Your best friend can only look at the toys. '
          'Strangers cannot touch the toy box at all. That keeps your toys safe!',
      estimatedMinutes: 8,
      quiz: Quiz(
        quizId: 'quiz-kali-001',
        title: 'Linux Permissions Mastery',
        questions: [
          QuizQuestion(
            questionId: 'q-kali-1',
            questionText: 'What does the octal permission 750 mean?',
            options: [
              QuizOption(
                text: 'Owner: rwx, Group: r-x, Others: ---',
                isCorrect: true,
                explanation: '7 = 4+2+1 (rwx), 5 = 4+0+1 (r-x), 0 = no permissions (---).',
              ),
              QuizOption(
                text: 'Owner: rw-, Group: rw-, Others: rw-',
                isCorrect: false,
                explanation: '7 requires read, write, and execute bits set.',
              ),
              QuizOption(
                text: 'Everyone has full administrative access',
                isCorrect: false,
                explanation: 'Full access for everyone is 777.',
              ),
            ],
          ),
          QuizQuestion(
            questionId: 'q-kali-2',
            questionText: 'What is the security implication of setting SUID on a binary owned by root?',
            options: [
              QuizOption(
                text: 'The binary executes with the privileges of root regardless of who runs it',
                isCorrect: true,
                explanation: 'SUID causes the program to inherit the file owner\'s effective UID during execution.',
              ),
              QuizOption(
                text: 'The binary can only be read by root',
                isCorrect: false,
                explanation: 'SUID affects execution privileges, not file read access.',
              ),
              QuizOption(
                text: 'The binary is automatically encrypted on disk',
                isCorrect: false,
                explanation: 'SUID has no relation to filesystem encryption.',
              ),
            ],
          ),
        ],
      ),
    ),
    Lesson(
      lessonId: 'kali-002',
      trackId: 'kali',
      title: 'Network Port Scanning with Nmap',
      category: 'Network Reconnaissance',
      standardContent:
          'Nmap performs active network mapping. The `-sS` flag performs a TCP SYN half-open stealth scan: '
          'it sends a SYN packet, waits for SYN-ACK to confirm the port is open, and immediately responds with RST '
          'to avoid completing the 3-way handshake. The `-sV` probe detects running service versions.',
      xxContent:
          'Scanning ports is like knocking on every door in an apartment hallway to see which doors have someone answering. '
          'A SYN scan knocks, hears someone turning the deadbolt, and quickly walks away before opening the door completely.',
      xxxContent:
          'Imagine ringing a doorbell and saying "Hello, is anyone home?" If they answer, you write down their name and say thank you! '
          'You only do this on houses where the owner gave you written permission to play.',
      estimatedMinutes: 12,
      quiz: Quiz(
        quizId: 'quiz-kali-002',
        title: 'Nmap Scanning Principles',
        questions: [
          QuizQuestion(
            questionId: 'q-kali-3',
            questionText: 'Why is a TCP SYN scan (-sS) referred to as a "half-open" scan?',
            options: [
              QuizOption(
                text: 'It sends a RST packet instead of ACK, never completing the full TCP handshake',
                isCorrect: true,
                explanation: 'By tearing down the connection with RST before ACK, the application layer never opens a connection socket.',
              ),
              QuizOption(
                text: 'It only scans half of the 65,535 available ports',
                isCorrect: false,
                explanation: 'Half-open refers to the TCP handshake state, not port count.',
              ),
            ],
          ),
        ],
      ),
    ),

    // ----------------------------------------------------
    // ANDROID SECURITY ACADEMY TRACK
    // ----------------------------------------------------
    Lesson(
      lessonId: 'android-001',
      trackId: 'android',
      title: 'APK Structure & AndroidManifest.xml',
      category: 'Android Reverse Engineering',
      standardContent:
          'An APK is a signed ZIP archive containing classes.dex (Dalvik bytecode), res/ (compiled resources), '
          'lib/ (native .so libraries), and AndroidManifest.xml. The manifest declares application components: '
          'Activities, Services, Broadcast Receivers, and Content Providers. Attributes like `android:exported="true"` '
          'expose components to inter-process communication (IPC) from any external app.',
      xxContent:
          'An APK is like a zipped package of building blocks. The Manifest is the front label and blueprint. '
          'If a component has `exported="true"` without permission checks, it\'s like leaving your window wide open '
          'with a ladder outside for any passing stranger to climb in.',
      xxxContent:
          'An APK is a special box with a secret recipe! The manifest is the ingredients list on the back. '
          'If the list says "Open to everyone", anyone can come in and taste the cake.',
      estimatedMinutes: 10,
      quiz: Quiz(
        quizId: 'quiz-android-001',
        title: 'APK Manifest Inspection',
        questions: [
          QuizQuestion(
            questionId: 'q-android-1',
            questionText: 'What is the risk of setting android:exported="true" on an unauthenticated ContentProvider?',
            options: [
              QuizOption(
                text: 'Any third-party app installed on the device can query, read, or modify its database records',
                isCorrect: true,
                explanation: 'Exported Content Providers without read/write permissions allow unauthorized IPC data access.',
              ),
              QuizOption(
                text: 'The app will fail to compile on Android Studio',
                isCorrect: false,
                explanation: 'Exported components compile normally; the flaw is purely architectural and security-related.',
              ),
            ],
          ),
        ],
      ),
    ),
    Lesson(
      lessonId: 'android-002',
      trackId: 'android',
      title: 'Insecure Data Storage & Shared Preferences',
      category: 'Mobile Application Security',
      standardContent:
          'Android apps store preferences in `/data/data/<package>/shared_prefs/*.xml`. Storing API keys, session tokens, '
          'or passwords in plaintext SharedPreferences exposes them to rooted devices, backup extraction (`adb backup`), '
          'and malware with root capabilities. Secure storage requires the Android Keystore system and EncryptedSharedPreferences.',
      xxContent:
          'Never put passwords in plain text files on your phone. Even if normal apps cannot read them, if someone plugs your phone '
          'into a computer or roots it, they can read the text file immediately. Always use the hardware-backed Android Keystore vault.',
      xxxContent:
          'Don\'t write your secret diary password on a sticky note and stick it to your refrigerator! Put it in a locked safe with a code.',
      estimatedMinutes: 9,
      quiz: Quiz(
        quizId: 'quiz-android-002',
        title: 'Secure Mobile Storage',
        questions: [
          QuizQuestion(
            questionId: 'q-android-2',
            questionText: 'Which Android platform component provides hardware-backed cryptographic key isolation?',
            options: [
              QuizOption(
                text: 'Android Keystore System (TEE / StrongBox)',
                isCorrect: true,
                explanation: 'The Android Keystore protects key material in a Trusted Execution Environment (TEE) or Secure Element.',
              ),
              QuizOption(
                text: 'Standard SharedPreferences with Base64 encoding',
                isCorrect: false,
                explanation: 'Base64 is simple encoding, not encryption, and offers zero security.',
              ),
            ],
          ),
        ],
      ),
    ),
  ];

  List<Lesson> getAllLessons() => List.unmodifiable(_bundledLessons);

  List<Lesson> getLessonsByTrack(String trackId) =>
      _bundledLessons.where((l) => l.trackId == trackId).toList();

  Lesson? getLessonById(String lessonId) {
    try {
      return _bundledLessons.firstWhere((l) => l.lessonId == lessonId);
    } catch (_) {
      return null;
    }
  }

  List<String> getTracks() => ['kali', 'android'];
}
