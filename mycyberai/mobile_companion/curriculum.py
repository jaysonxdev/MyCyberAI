"""Offline Curated Cybersecurity Curriculum Repository for Mobile Companion."""

from typing import List, Optional, Dict, Any
from .models import MobileLesson, Quiz, QuizQuestion, QuizOption, SimplificationTier


BUNDLED_LESSONS: List[MobileLesson] = [
    # ----------------------------------------------------
    # KALI LEARNING ACADEMY TRACK
    # ----------------------------------------------------
    MobileLesson(
        lesson_id="kali-001",
        track_id="kali",
        title="Linux File Permissions & DAC",
        category="Operating System Security",
        standard_content=(
            "Linux permissions use Discretionary Access Control (DAC) dividing access into User, Group, and Others. "
            "Each entity has Read (4), Write (2), and Execute (1) bits. The octal value 755 translates to rwxr-xr-x. "
            "Special bits include SUID (4000), SGID (2000), and Sticky Bit (1000). Inspect permissions with ls -la and chmod."
        ),
        xx_content=(
            "Think of file permissions like house keys: Owner gets full master key (Read/Write/Run), Roommates get keys to enter, "
            "and Guests can only walk through. If you chmod 777, you leave the front door unlocked for everyone on the internet."
        ),
        xxx_content=(
            "Imagine a secret toy box! You can play, add toys, or throw toys away. Your best friend can only look at the toys. "
            "Strangers cannot touch the toy box at all. That keeps your toys safe!"
        ),
        estimated_minutes=8,
        quiz=Quiz(
            quiz_id="quiz-kali-001",
            title="Linux Permissions Mastery",
            questions=[
                QuizQuestion(
                    question_id="q-kali-1",
                    question_text="What does the octal permission 750 mean?",
                    options=[
                        QuizOption(
                            text="Owner: rwx, Group: r-x, Others: ---",
                            is_correct=True,
                            explanation="7 = 4+2+1 (rwx), 5 = 4+0+1 (r-x), 0 = no permissions (---)."
                        ),
                        QuizOption(
                            text="Owner: rw-, Group: rw-, Others: rw-",
                            is_correct=False,
                            explanation="7 requires read, write, and execute bits set."
                        ),
                        QuizOption(
                            text="Everyone has full administrative access",
                            is_correct=False,
                            explanation="Full access for everyone is 777."
                        )
                    ]
                ),
                QuizQuestion(
                    question_id="q-kali-2",
                    question_text="What is the security implication of setting SUID on a binary owned by root?",
                    options=[
                        QuizOption(
                            text="The binary executes with the privileges of root regardless of who runs it",
                            is_correct=True,
                            explanation="SUID causes the program to inherit the file owner's effective UID during execution."
                        ),
                        QuizOption(
                            text="The binary can only be read by root",
                            is_correct=False,
                            explanation="SUID affects execution privileges, not file read access."
                        )
                    ]
                )
            ]
        )
    ),
    MobileLesson(
        lesson_id="kali-002",
        track_id="kali",
        title="Network Port Scanning with Nmap",
        category="Network Reconnaissance",
        standard_content=(
            "Nmap performs active network mapping. The -sS flag performs a TCP SYN half-open stealth scan: "
            "it sends a SYN packet, waits for SYN-ACK to confirm the port is open, and immediately responds with RST "
            "to avoid completing the 3-way handshake. The -sV probe detects running service versions."
        ),
        xx_content=(
            "Scanning ports is like knocking on every door in an apartment hallway to see which doors have someone answering. "
            "A SYN scan knocks, hears someone turning the deadbolt, and quickly walks away before opening the door completely."
        ),
        xxx_content=(
            "Imagine ringing a doorbell and saying 'Hello, is anyone home?' If they answer, you write down their name and say thank you! "
            "You only do this on houses where the owner gave you written permission to play."
        ),
        estimated_minutes=12,
        quiz=Quiz(
            quiz_id="quiz-kali-002",
            title="Nmap Scanning Principles",
            questions=[
                QuizQuestion(
                    question_id="q-kali-3",
                    question_text="Why is a TCP SYN scan (-sS) referred to as a 'half-open' scan?",
                    options=[
                        QuizOption(
                            text="It sends a RST packet instead of ACK, never completing the full TCP handshake",
                            is_correct=True,
                            explanation="By tearing down the connection with RST before ACK, the application layer never opens a connection socket."
                        ),
                        QuizOption(
                            text="It only scans half of the 65,535 available ports",
                            is_correct=False,
                            explanation="Half-open refers to the TCP handshake state, not port count."
                        )
                    ]
                )
            ]
        )
    ),

    # ----------------------------------------------------
    # ANDROID SECURITY ACADEMY TRACK
    # ----------------------------------------------------
    MobileLesson(
        lesson_id="android-001",
        track_id="android",
        title="APK Structure & AndroidManifest.xml",
        category="Android Reverse Engineering",
        standard_content=(
            "An APK is a signed ZIP archive containing classes.dex (Dalvik bytecode), res/ (compiled resources), "
            "lib/ (native .so libraries), and AndroidManifest.xml. The manifest declares application components: "
            "Activities, Services, Broadcast Receivers, and Content Providers. Attributes like android:exported='true' "
            "expose components to inter-process communication (IPC) from any external app."
        ),
        xx_content=(
            "An APK is like a zipped package of building blocks. The Manifest is the front label and blueprint. "
            "If a component has exported='true' without permission checks, it is like leaving your window wide open "
            "with a ladder outside for any passing stranger to climb in."
        ),
        xxx_content=(
            "An APK is a special box with a secret recipe! The manifest is the ingredients list on the back. "
            "If the list says 'Open to everyone', anyone can come in and taste the cake."
        ),
        estimated_minutes=10,
        quiz=Quiz(
            quiz_id="quiz-android-001",
            title="APK Manifest Inspection",
            questions=[
                QuizQuestion(
                    question_id="q-android-1",
                    question_text="What is the risk of setting android:exported='true' on an unauthenticated ContentProvider?",
                    options=[
                        QuizOption(
                            text="Any third-party app installed on the device can query, read, or modify its database records",
                            is_correct=True,
                            explanation="Exported Content Providers without read/write permissions allow unauthorized IPC data access."
                        ),
                        QuizOption(
                            text="The app will fail to compile on Android Studio",
                            is_correct=False,
                            explanation="Exported components compile normally; the flaw is purely architectural and security-related."
                        )
                    ]
                )
            ]
        )
    ),
    MobileLesson(
        lesson_id="android-002",
        track_id="android",
        title="Insecure Data Storage & Shared Preferences",
        category="Mobile Application Security",
        standard_content=(
            "Android apps store preferences in /data/data/<package>/shared_prefs/*.xml. Storing API keys, session tokens, "
            "or passwords in plaintext SharedPreferences exposes them to rooted devices, backup extraction (adb backup), "
            "and malware with root capabilities. Secure storage requires the Android Keystore system and EncryptedSharedPreferences."
        ),
        xx_content=(
            "Never put passwords in plain text files on your phone. Even if normal apps cannot read them, if someone plugs your phone "
            "into a computer or roots it, they can read the text file immediately. Always use the hardware-backed Android Keystore vault."
        ),
        xxx_content=(
            "Don't write your secret diary password on a sticky note and stick it to your refrigerator! Put it in a locked safe with a code."
        ),
        estimated_minutes=9,
        quiz=Quiz(
            quiz_id="quiz-android-002",
            title="Secure Mobile Storage",
            questions=[
                QuizQuestion(
                    question_id="q-android-2",
                    question_text="Which Android platform component provides hardware-backed cryptographic key isolation?",
                    options=[
                        QuizOption(
                            text="Android Keystore System (TEE / StrongBox)",
                            is_correct=True,
                            explanation="The Android Keystore protects key material in a Trusted Execution Environment (TEE) or Secure Element."
                        ),
                        QuizOption(
                            text="Standard SharedPreferences with Base64 encoding",
                            is_correct=False,
                            explanation="Base64 is simple encoding, not encryption, and offers zero security."
                        )
                    ]
                )
            ]
        )
    )
]


class MobileCurriculumRepository:
    """Manages bundled offline curriculum queries."""

    def __init__(self):
        self.lessons = BUNDLED_LESSONS

    def list_all_lessons(self) -> List[MobileLesson]:
        return list(self.lessons)

    def get_lessons_by_track(self, track_id: str) -> List[MobileLesson]:
        return [l for l in self.lessons if l.track_id == track_id]

    def get_lesson_by_id(self, lesson_id: str) -> Optional[MobileLesson]:
        for l in self.lessons:
            if l.lesson_id == lesson_id:
                return l
        return None

    def get_content_by_tier(self, lesson_id: str, tier: SimplificationTier) -> Optional[str]:
        lesson = self.get_lesson_by_id(lesson_id)
        if not lesson:
            return None
        if tier == SimplificationTier.XX:
            return lesson.xx_content
        elif tier == SimplificationTier.XXX:
            return lesson.xxx_content
        return lesson.standard_content
