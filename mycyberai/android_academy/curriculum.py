"""Android Security & Reverse Engineering Academy Curriculum.

Contains 12 comprehensive, offline-first lesson modules across beginner,
intermediate, and advanced tiers, complete with x.x simplification ladders,
worked examples, common mistakes, and comprehension quizzes.
"""

from typing import Dict, List, Optional
from .models import Lesson, LessonTier, QuizQuestion


LESSON_REGISTRY: Dict[str, Lesson] = {}


def _register(lesson: Lesson):
    LESSON_REGISTRY[lesson.lesson_id] = lesson


# 1. Android Sandboxing & Linux Kernel Security
_register(Lesson(
    lesson_id="android_sandboxing",
    title="Android Sandboxing & Linux Kernel Security",
    category="Core Platform Security",
    short_description="How Android leverages Linux kernel UID isolation and SELinux to enforce app boundaries.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="The Android Application Sandbox",
            content=(
                "Unlike traditional desktop operating systems where every app runs with the current user's privileges, "
                "Android treats every installed app as a separate Linux user. Android assigns a unique Linux User ID (UID) "
                "such as u0_a145 to each app upon installation. This creates a sandboxed perimeter where App A cannot read "
                "App B's private filesystem directory (/data/data/<package_name>/) without explicit inter-process permission."
            ),
            standard_summary="Android isolates each app by giving it a unique Linux UID and a dedicated private directory.",
            simplified_summary="Think of each app as living in its own locked room with its own personal key.",
            eli5_summary="Each app is a kid with their own toy box that other kids cannot open without asking.",
            worked_example=(
                "When you install an app com.example.notes, Android assigns it UID 10145. Its files in "
                "/data/data/com.example.notes are owned by u0_a145:u0_a145 with permissions rwx------ (0700). "
                "If another app com.evil.spy tries to open /data/data/com.example.notes/databases/notes.db, "
                "the Linux kernel denies access with EACCES (Permission Denied)."
            ),
            common_mistakes=[
                "Assuming root-level permissions are needed for basic app data access.",
                "Believing file permissions can be bypassed by standard apps without kernel exploits or shared UIDs."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="SELinux Policies and Shared User IDs",
            content=(
                "Beyond standard Linux Discretionary Access Control (DAC), Android enforces Mandatory Access Control (MAC) "
                "via Security-Enhanced Linux (SELinux) in enforcing mode. Each app runs under the untrusted_app SELinux domain, "
                "restricting syscalls, binder calls, and socket operations regardless of UID permissions. Apps signed by the "
                "same developer key can share a UID using android:sharedUserId, merging their sandboxes."
            ),
            standard_summary="SELinux acts as MAC enforcement restricting untrusted_app domains even if DAC is breached.",
            simplified_summary="DAC is the front door lock; SELinux is a security guard monitoring every movement inside.",
            eli5_summary="Even if you have the key to a room, the guard only lets you touch certain toys.",
            worked_example=(
                "In AndroidManifest.xml, declaring android:sharedUserId='com.example.suite' in both App 1 and App 2 allows "
                "them to run in the same Linux process and access each other's /data/data folders directly, provided both APKs "
                "are signed by the exact same release keystore."
            ),
            common_mistakes=[
                "Using android:sharedUserId casually, which breaks isolation and expands the attack surface.",
                "Confusing SELinux permissive mode in test builds with production enforcing mode."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Kernel Namespace Isolation and seccomp-bpf Filters",
            content=(
                "Modern Android enhances the sandbox using Linux namespaces (mount, network, IPC) and seccomp-bpf filters. "
                "Zygote forks application processes and installs a strict seccomp Berkeley Packet Filter that halts or kills "
                "any process attempting disallowed kernel system calls (e.g., ptrace, sys_mount, reboot). This restricts "
                "sandbox escape attempts even if memory corruption vulnerabilities exist in the native runtime."
            ),
            standard_summary="seccomp-bpf filters syscalls to minimize kernel attack surface during sandbox breakout attempts.",
            simplified_summary="seccomp disables dangerous kernel phone calls before the app can dial them.",
            eli5_summary="The app is given a walkie-talkie that can only say five safe words to the principal.",
            worked_example=(
                "When Zygote forks an app process, it applies /system/etc/seccomp_policy/app.policy. If native C++ code "
                "in a loaded .so library invokes syscall(__NR_sys_chroot), seccomp immediately sends SIGSYS, crashing "
                "the process before the kernel boundary can be manipulated."
            ),
            common_mistakes=[
                "Assuming native code (.so) has more system privileges than Java/Kotlin code; both share the same sandbox limits.",
                "Overlooking that seccomp prevents raw ioctl and socket operations even within native libraries."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="sb_01",
            prompt="How does the Android platform isolate applications at the kernel level?",
            options=[
                "By running each app in a separate virtual machine with its own Linux kernel.",
                "By assigning each application a distinct Linux User ID (UID) and enforcing DAC/SELinux boundaries.",
                "By encrypting the APK code with a hardware-backed key at boot.",
                "By checking user passwords whenever an application requests memory."
            ],
            correct_index=1,
            explanation="Android assigns a unique Linux UID (e.g. u0_a145) to each installed app, using Linux DAC and SELinux for isolation."
        ),
        QuizQuestion(
            question_id="sb_02",
            prompt="What is the primary role of SELinux in the Android security model?",
            options=[
                "To optimize CPU battery consumption during gaming.",
                "To compile Java bytecode into ahead-of-time machine instructions.",
                "To provide Mandatory Access Control (MAC) that restricts app domain capabilities regardless of DAC permissions.",
                "To automatically sign APK certificates during download."
            ],
            correct_index=2,
            explanation="SELinux provides Mandatory Access Control (MAC), confining processes like untrusted_app so they cannot exceed designated capabilities."
        )
    ]
))


# 2. APK Package Structure & File Format
_register(Lesson(
    lesson_id="apk_structure",
    title="APK Package Structure & File Format",
    category="Package Engineering & Internals",
    short_description="Anatomy of an Android APK: ZIP archive format, Dalvik Executable (DEX), resources, and binary XML.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="Inside the APK Archive",
            content=(
                "An APK (Android Package) is simply a standard ZIP archive containing everything an app needs to execute. "
                "Key components include: classes.dex (compiled Dalvik/ART bytecode), AndroidManifest.xml (binary-compiled "
                "metadata describing permissions and components), resources.arsc (compiled resource table), res/ (compiled "
                "images and layouts), assets/ (raw uncompiled application files), and META-INF/ (cryptographic signatures)."
            ),
            standard_summary="An APK is a ZIP archive containing DEX bytecode, binary manifest, resources, and cryptographic signatures.",
            simplified_summary="An APK is like a zip box containing a recipe book (manifest), engines (DEX), and decorations (resources).",
            eli5_summary="It's a packed suitcase containing clothes, toys, and a nametag that proves who packed it.",
            worked_example=(
                "Renaming app.apk to app.zip and unzipping it reveals:\n"
                "  ├── AndroidManifest.xml  (Binary AXML format)\n"
                "  ├── classes.dex          (DEX bytecode format)\n"
                "  ├── resources.arsc       (Binary resource index)\n"
                "  ├── res/                 (Compiled layouts/drawables)\n"
                "  └── META-INF/            (CERT.RSA, CERT.SF, MANIFEST.MF)\n"
            ),
            common_mistakes=[
                "Trying to open AndroidManifest.xml from a raw APK in a text editor and expecting readable XML instead of binary AXML.",
                "Assuming files inside assets/ are encrypted or protected by default."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="Multi-DEX, Native ABIs, and AXML Compilation",
            content=(
                "Modern applications often exceed the 65,536 method limit per DEX file, producing classes.dex, classes2.dex, etc. "
                "Native libraries are stored under lib/<abi>/ (e.g., arm64-v8a, armeabi-v7a, x86_64). AndroidManifest.xml is "
                "converted during the build process from text XML into tokenized Binary XML (AXML) with integer resource IDs "
                "referencing the resources.arsc string and resource map pools."
            ),
            standard_summary="Multi-DEX splits code across multiple .dex files; lib/ holds ABI-specific shared objects; AXML tokenizes XML strings.",
            simplified_summary="When code gets too big, it is split into multiple DEX chapters; native C++ code goes into ABI folders.",
            eli5_summary="If one notebook is full of instructions, the app brings a second notebook labeled classes2.",
            worked_example=(
                "Examining lib/ reveals lib/arm64-v8a/libnative-crypto.so. If this library contains JNI bindings, "
                "Java classes declare 'external' or 'native' methods that call directly into compiled machine instructions."
            ),
            common_mistakes=[
                "Analyzing only classes.dex while missing critical logic located in classes2.dex or classes3.dex.",
                "Assuming assets/ directory contents undergo obfuscation by ProGuard/R8; assets remain byte-for-byte identical."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="DEX Format Internals: Header, String Pool, and Bytecode Verification",
            content=(
                "A DEX file starts with an 8-byte magic header (e.g. 'dex\\n039\\0'), checksum, SHA-1 signature, string_ids offset, "
                "type_ids offset, proto_ids offset, and class_defs. When an APK is installed, ART (Android Runtime) verifies the "
                "bytecode structure (dex2oat or oatdump) and compiles DEX into native machine code in an OAT/ELF container "
                "with Profile-Guided Optimization (PGO)."
            ),
            standard_summary="DEX headers organize string, type, and method indices for ART ahead-of-time / just-in-time compilation.",
            simplified_summary="DEX has a strict index of words and actions so the runtime can translate it into lightning-fast machine code.",
            eli5_summary="It is a dictionary with page numbers so the computer finds words instantly.",
            worked_example=(
                "Inspecting byte offsets 0..7 of classes.dex yields 64 65 78 0a 30 33 39 00. "
                "ART reads this header, checks adler32 checksum at offset 0x08, and rejects the file if corrupted before executing."
            ),
            common_mistakes=[
                "Modifying bytecode without updating the DEX Adler-32 checksum and SHA-1 signature in the DEX header.",
                "Confusing Dalvik virtual register architecture (registers v0-vN) with JVM stack-based architecture (push/pop)."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="apk_01",
            prompt="What is the purpose of the classes.dex file inside an APK?",
            options=[
                "It stores compiled graphical user interface layouts.",
                "It contains the Dalvik/ART bytecode executed by the Android runtime.",
                "It holds the developer's public X.509 certificate.",
                "It acts as the database for shared preferences."
            ],
            correct_index=1,
            explanation="classes.dex contains compiled bytecode targeted for the Dalvik virtual machine and Android Runtime (ART)."
        ),
        QuizQuestion(
            question_id="apk_02",
            prompt="Why can't you view AndroidManifest.xml from a raw APK directly in standard notepad?",
            options=[
                "It is encrypted with AES-256 using the device lockscreen PIN.",
                "It has been compiled into tokenized Android Binary XML (AXML) format during the build process.",
                "It is a compressed SQLite database file.",
                "It is stored inside the kernel's RAM memory."
            ],
            correct_index=1,
            explanation="AAPT/AAPT2 compiles plaintext XML into tokenized Binary XML (AXML) with string pools and resource IDs."
        )
    ]
))


# 3. Android Permission Model & Protection Levels
_register(Lesson(
    lesson_id="android_permissions",
    title="Android Permission Model & Protection Levels",
    category="Access Control & Permissions",
    short_description="Normal, dangerous, signature, and privileged protection levels, and runtime permission flows.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="Permission Categories and Runtime Approvals",
            content=(
                "Android permissions protect device hardware, sensitive user data, and system services. "
                "Since Android 6.0 (API 23), permissions are divided into two main user-facing tiers: "
                "1. Normal permissions (e.g., INTERNET, ACCESS_NETWORK_STATE) are granted automatically upon installation. "
                "2. Dangerous permissions (e.g., CAMERA, READ_CONTACTS, ACCESS_FINE_LOCATION) require explicit user consent "
                "via interactive runtime dialogs. Merely requesting dangerous permissions does NOT make an application malicious."
            ),
            standard_summary="Normal permissions are auto-granted; dangerous permissions require runtime user consent.",
            simplified_summary="Normal permissions are like turning on a light switch; dangerous permissions require showing your ID.",
            eli5_summary="Taking a photo needs your permission each time, but looking at the weather clock happens automatically.",
            worked_example=(
                "An app declares <uses-permission android:name='android.permission.CAMERA'/> in AndroidManifest.xml. "
                "Before launching camera capture code, it calls ContextCompat.checkSelfPermission(). If DENIED, it invokes "
                "ActivityCompat.requestPermissions() to display the system confirmation dialog."
            ),
            common_mistakes=[
                "Labeling an application as malicious solely because it requests dangerous permissions like CAMERA or LOCATION.",
                "Assuming declaring a dangerous permission in AndroidManifest.xml is sufficient without requesting it at runtime on API 23+."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="Protection Levels: Signature, System, and Custom Permissions",
            content=(
                "Developers can define custom permissions using <permission android:name='...'>. The protectionLevel "
                "attribute controls granting rules: 'normal', 'dangerous', 'signature', or 'signatureOrSystem'. "
                "A 'signature' permission is only granted to apps signed with the exact same certificate as the declaring app. "
                "This allows secure, frictionless IPC between apps from the same vendor without user prompts."
            ),
            standard_summary="Signature protectionLevel restricts IPC strictly to apps signed with the declaring app's keystore.",
            simplified_summary="Signature permissions are a secret handshake between apps made by the same creator.",
            eli5_summary="Two sibling apps share a secret password stamped on their shirts so only they can play together.",
            worked_example=(
                "<permission android:name='com.example.permission.SYNC_DATA' android:protectionLevel='signature'/>\n"
                "If another APK signed with a different key requests com.example.permission.SYNC_DATA, Android silently "
                "denies the permission at package install time."
            ),
            common_mistakes=[
                "Setting custom permission protectionLevel to 'normal' for sensitive IPC endpoints, allowing any third-party app to obtain it.",
                "Assuming 'dangerous' permissions can be granted without the user's interactive awareness."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Permission Encodings in PackageManagerService & AppOpsManager",
            content=(
                "Permission state is maintained internally by PackageManagerService (stored in /data/system/packages.xml) "
                "and AppOpsManager. AppOps provides fine-grained runtime control (e.g. 'allow only while app is in foreground', "
                "one-time permission tokens). Android 11+ enforces auto-reset of unused permissions, revoking runtime privileges "
                "if the user has not opened the app for several months."
            ),
            standard_summary="PackageManager manages static permission grants; AppOps enforces runtime state and auto-reset revocation.",
            simplified_summary="PackageManager gives you the badge; AppOps decides when the badge turns off if you don't use it.",
            eli5_summary="If you don't play with a toy for a month, mommy puts it back in the closet until you ask again.",
            worked_example=(
                "Inspecting /data/system/packages.xml shows:\n"
                "<package name='com.example.app' ...>\n"
                "  <perms><item name='android.permission.ACCESS_FINE_LOCATION' granted='true' flags='0'/></perms>\n"
                "</package>\n"
                "AppOps maintains a secondary runtime mask verifying whether foreground conditions are met."
            ),
            common_mistakes=[
                "Overlooking AppOps restrictions when analyzing foreground vs background location access.",
                "Failing to handle SecurityException when runtime permissions are revoked in app settings while the app is paused."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="perm_01",
            prompt="Which protection level should be used to restrict access strictly to apps signed with your own certificate?",
            options=[
                "android:protectionLevel='normal'",
                "android:protectionLevel='signature'",
                "android:protectionLevel='dangerous'",
                "android:protectionLevel='internal'"
            ],
            correct_index=1,
            explanation="'signature' ensures the Android package manager grants the permission only if the requesting APK matches the declaring APK's signing certificate."
        ),
        QuizQuestion(
            question_id="perm_02",
            prompt="Is an APK that requests android.permission.CAMERA automatically considered malware?",
            options=[
                "Yes, any app asking for camera access is confirmed spyware.",
                "No, camera is a standard dangerous permission legitimate apps request for photo capture or scanning.",
                "Yes, because Android 14 has outlawed the camera permission.",
                "No, because camera permissions are granted without user knowledge."
            ],
            correct_index=1,
            explanation="Permissions indicate application capabilities, not malice. Legitimate camera, banking, and utility apps routinely require camera access."
        )
    ]
))


# 4. The 4 Android App Components
_register(Lesson(
    lesson_id="android_components",
    title="The 4 Android App Components",
    category="Application Architecture",
    short_description="Activities, Services, Broadcast Receivers, and Content Providers: security and exported boundaries.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="The Four Core Components",
            content=(
                "Android apps are built from four fundamental building blocks:\n"
                "1. Activities: Interactive UI screens.\n"
                "2. Services: Background workers without UI.\n"
                "3. Broadcast Receivers: Message listeners responding to system or app event broadcasts.\n"
                "4. Content Providers: Data stores exposing structured data via URIs (e.g. content://).\n"
                "Crucially, any component declared with android:exported='true' can be invoked by other apps on the device."
            ),
            standard_summary="The 4 components are Activities, Services, Receivers, and Providers; exported='true' opens them to external IPC.",
            simplified_summary="Activities are screens, Services are workers, Receivers are radios, and Providers are file cabinets.",
            eli5_summary="A screen you see, a worker you don't see, an ear listening for news, and a drawer holding pictures.",
            worked_example=(
                "<receiver android:name='.OrderBroadcastReceiver' android:exported='true'/>\n"
                "Because exported='true' and no permission is declared, any other app on the phone can construct an Intent "
                "and trigger OrderBroadcastReceiver.onReceive(), potentially spoofing orders."
            ),
            common_mistakes=[
                "Leaving android:exported='true' on internal components that only your own app should use.",
                "Forgetting that prior to Android 12, adding an <intent-filter> automatically defaulted exported to true!"
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="Exported Component Vulnerabilities and Intent Sniffing",
            content=(
                "When a component is unintentionally exported, attackers can perform Intent spoofing, bypass authentication gates, "
                "or leak sensitive data. For example, an exported Service can be bound via bindService() to extract internal state. "
                "Furthermore, implicit broadcasts (where no target package is set) broadcast sensitive intent extras to all registered "
                "receivers across the OS."
            ),
            standard_summary="Unprotected exported components allow arbitrary third-party IPC invocation and intent data interception.",
            simplified_summary="Leaving a component exported is like leaving your back door unlocked with a welcome sign.",
            eli5_summary="If you yell a secret out loud instead of whispering to your friend, everyone on the playground hears it.",
            worked_example=(
                "An app starts an internal activity with: Intent intent = new Intent('com.example.ACTION_TOKEN'); "
                "intent.putExtra('token', userToken); context.sendBroadcast(intent);\n"
                "Because sendBroadcast is implicit, a rogue app listening for 'com.example.ACTION_TOKEN' receives userToken."
            ),
            common_mistakes=[
                "Sending sensitive credentials via implicit broadcasts instead of explicit broadcasts or LocalBroadcastManager.",
                "Neglecting android:exported requirement on Android 12+ (API 31+), causing installation failures if omitted."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Content Provider SQL Injection and Path Traversal",
            content=(
                "Content Providers implement query(), insert(), update(), delete(), and openFile(). "
                "If query() concatenates user-supplied selection strings directly into SQLite without using '?' parameters, "
                "it is vulnerable to Content Provider SQL Injection. If openFile(Uri uri, String mode) fails to validate "
                "uri.getLastPathSegment(), path traversal (e.g. content://app/files/..%2F..%2Fprivate.db) can leak arbitrary files."
            ),
            standard_summary="Content Providers must parameterize SQL queries and sanitize URI file paths against path traversal.",
            simplified_summary="Content Providers need sanitized SQL queries and path checks so attackers can't steal database rows.",
            eli5_summary="Make sure people ask the librarian for books by title number, not by letting them wander into the vault.",
            worked_example=(
                "// Vulnerable ContentProvider implementation:\n"
                "public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sort) {\n"
                "  return db.rawQuery('SELECT * FROM users WHERE ' + selection, null); // SQLi vulnerability!\n"
                "}"
            ),
            common_mistakes=[
                "Assuming Content Providers are safe because they are internal, while forgetting they are exported by default on older API targets.",
                "Using rawQuery with string concatenation inside query() or update() handlers."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="comp_01",
            prompt="What is the security consequence of declaring android:exported='true' on a BroadcastReceiver without permissions?",
            options=[
                "The application will crash on boot.",
                "Any third-party app on the device can send broadcast intents to trigger its logic.",
                "The receiver is encrypted and cannot receive system broadcasts.",
                "Android prevents the application from accessing the internet."
            ],
            correct_index=1,
            explanation="An exported component without permissions can be targeted by any application on the device via inter-process Intents."
        ),
        QuizQuestion(
            question_id="comp_02",
            prompt="On Android 12 (API 31) and higher, what happens if a component declares an intent-filter but omits android:exported?",
            options=[
                "The APK will fail to install (INSTALL_PARSE_FAILED_MANIFEST_MALFORMED).",
                "It defaults to exported='false' silently.",
                "The component is converted into a Content Provider.",
                "It receives root permissions automatically."
            ],
            correct_index=0,
            explanation="Android 12 strictly requires explicit declaration of android:exported for all components declaring intent-filters."
        )
    ]
))


# 5. Application Signing & Integrity Verification
_register(Lesson(
    lesson_id="app_signing",
    title="Application Signing & Integrity Verification",
    category="Cryptographic Integrity",
    short_description="APK Signature Schemes v1, v2, v3, and v4: how Android guarantees developer origin and resists tampering.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="Why APKs Must Be Signed",
            content=(
                "Every Android APK must be digitally signed with a cryptographic certificate before it can be installed. "
                "The signature serves two critical purposes: 1. It verifies the identity of the app's author, and 2. It ensures "
                "the APK has not been altered or tampered with. Android uses the signing certificate to verify that updates "
                "to an existing app come from the exact same author."
            ),
            standard_summary="APK signing proves author identity, prevents unauthorized updates, and detects archive tampering.",
            simplified_summary="A digital wax seal on the APK box that breaks if anyone touches the code inside.",
            eli5_summary="A golden stamp on your homework so the teacher knows you did it and nobody erased your answers.",
            worked_example=(
                "If you install com.example.bank signed with Keystore A, and an attacker attempts to install an update "
                "signed with Keystore B, the Android Package Manager aborts installation with INSTALL_FAILED_UPDATE_INCOMPATIBLE."
            ),
            common_mistakes=[
                "Releasing an APK signed with the default Android debug certificate (debug.keystore, CN=Android Debug).",
                "Losing the release keystore, which permanently prevents pushing updates to Google Play users."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="Signature Schemes: v1 (JAR) vs v2/v3 (Whole-APK Signing)",
            content=(
                "APK Signature Scheme v1 signs each ZIP entry individually, storing hashes in META-INF/MANIFEST.MF and signatures "
                "in CERT.RSA. However, v1 does not protect uncompressed ZIP metadata or comments, leaving room for ZIP tampering. "
                "APK Signature Scheme v2 treats the entire file as a binary sequence, injecting a signing block immediately before "
                "the ZIP Central Directory. Scheme v3 introduces key rotation capabilities."
            ),
            standard_summary="v1 signs individual files; v2 signs the whole archive binary; v3 supports cryptographic key rotation.",
            simplified_summary="v1 stamps each page in the book; v2 seals the entire book inside an unbreakable tamper-evident box.",
            eli5_summary="Instead of signing every page with a pen, v2 wraps the whole book in invisible magic tape.",
            worked_example=(
                "Running `apksigner verify --verbose app.apk`:\n"
                "  Verifies\n"
                "  Verified using v1 scheme (JAR signing): true\n"
                "  Verified using v2 scheme (APK Signature Scheme v2): true\n"
                "  Verified using v3 scheme (APK Signature Scheme v3): true\n"
                "  Signer #1 certificate DN: CN=MyCompany, O=Security Inc, C=US\n"
            ),
            common_mistakes=[
                "Relying solely on v1 signing for modern Android targets, making the APK vulnerable to Janus-style header prepend attacks.",
                "Assuming self-signed certificates on Android require a trusted Certificate Authority; Android uses self-signed TOFU."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="The Janus Vulnerability and APK Signature Block Layout",
            content=(
                "In 2017, the Janus vulnerability (CVE-2017-13156) demonstrated that when an APK only used v1 signing, an attacker "
                "could prepend a malicious DEX file to the APK. ART executed the prepended DEX while the ZIP parser read from the end, "
                "leaving the v1 signature intact. APK Signature Scheme v2 and v3 completely mitigate this because any alteration "
                "outside the APK Signing Block invalidates the cryptographic checksum of the entire file."
            ),
            standard_summary="Janus exploited differences between DEX and ZIP headers; v2 whole-file hashing prevents prepending attacks.",
            simplified_summary="Attackers glued bad code to the front of v1 APKs; v2 checks every byte of the file from front to back.",
            eli5_summary="Attackers hid a note in the jacket pocket, but v2 weighs the whole jacket so even one extra thread gets caught.",
            worked_example=(
                "The APK Signing Block is located at offset (Central Directory Offset - Block Size). It contains pairs of "
                "ID-value tuples: ID 0x7109871a for v2 scheme, ID 0xf05368c0 for v3 scheme. apksigner checks that the ZIP "
                "Central Directory starts immediately after this block."
            ),
            common_mistakes=[
                "Disabling v2/v3 signing during CI/CD build scripts to speed up compilation.",
                "Failing to verify certificate fingerprints when assessing third-party SDK dependencies."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="sign_01",
            prompt="Why is signing a production release APK with the default 'debug.keystore' dangerous?",
            options=[
                "Debug keys consume 50% more battery during execution.",
                "Anyone can download the public debug key, forge updates, and spoof the application identity.",
                "The Android operating system will refuse to boot if a debug app is installed.",
                "Debug APKs cannot connect to Wi-Fi networks."
            ],
            correct_index=1,
            explanation="The debug key is identical across all Android SDK installations worldwide; signing release builds with it invalidates identity verification."
        ),
        QuizQuestion(
            question_id="sign_02",
            prompt="How does APK Signature Scheme v2 differ from Scheme v1 (JAR signing)?",
            options=[
                "v2 encrypts all assets with AES-GCM.",
                "v2 hashes and signs the entire APK binary file instead of verifying individual ZIP entries.",
                "v2 requires biometric fingerprint authentication on launch.",
                "v2 only runs on rooted Android devices."
            ],
            correct_index=1,
            explanation="v2 hashes the entire binary content of the APK and inserts a signing block, preventing any modification to ZIP headers or contents."
        )
    ]
))


# 6. Local Data Storage & Cryptography
_register(Lesson(
    lesson_id="data_storage_crypto",
    title="Local Data Storage & Cryptography",
    category="Data Protection & Storage",
    short_description="Internal vs external storage, EncryptedSharedPreferences, Android Keystore system, and SQLCipher.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="Internal vs External Storage Safety",
            content=(
                "Android provides two main storage areas:\n"
                "1. Internal Storage (/data/data/<package_name>/): Sandboxed and accessible only by your app. "
                "2. External Storage (/sdcard/ or /storage/emulated/0/): Shared across apps and accessible via storage permissions. "
                "Sensitive information such as authentication tokens, passwords, and private user data must NEVER be stored "
                "on external storage in plain text."
            ),
            standard_summary="Internal storage is sandboxed to your app; external storage is shared and publicly readable.",
            simplified_summary="Internal storage is your private bedroom; external storage is the front lawn where anyone walking by can look.",
            eli5_summary="Keep your diary in your backpack, not on the classroom whiteboard.",
            worked_example=(
                "// INSECURE: Writing credentials to shared storage\n"
                "File file = new File(Environment.getExternalStorageDirectory(), 'creds.txt');\n"
                "// SECURE: Writing to sandboxed internal storage\n"
                "File file = new File(context.getFilesDir(), 'creds.txt');\n"
            ),
            common_mistakes=[
                "Saving auth tokens or sensitive PDF downloads into Environment.getExternalStorageDirectory().",
                "Assuming files in /data/data/ cannot be extracted via 'adb backup' when android:allowBackup='true'."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="EncryptedSharedPreferences and Android Keystore",
            content=(
                "Standard SharedPreferences stores key-value pairs in unencrypted XML files under /data/data/<pkg>/shared_prefs/. "
                "To secure sensitive preferences, developers use Jetpack Security's EncryptedSharedPreferences, which encrypts keys "
                "with deterministic AES-SIV and values with AES-GCM. Master keys are securely generated and stored in the hardware-backed "
                "Android Keystore (TEE or StrongBox), ensuring raw private keys never enter process memory."
            ),
            standard_summary="EncryptedSharedPreferences uses AES-GCM and hardware-backed keys managed by Android Keystore.",
            simplified_summary="EncryptedSharedPreferences scrambles your settings using a key locked inside a hardware vault.",
            eli5_summary="A safe with an iron lock where the key is cemented into the castle wall so nobody can steal it.",
            worked_example=(
                "MasterKey masterKey = new MasterKey.Builder(context)\n"
                "    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)\n"
                "    .build();\n"
                "SharedPreferences sharedPreferences = EncryptedSharedPreferences.create(\n"
                "    context, 'secret_prefs', masterKey,\n"
                "    PrefKeyEncryptionScheme.AES256_SIV,\n"
                "    PrefValueEncryptionScheme.AES256_GCM);\n"
            ),
            common_mistakes=[
                "Hardcoding static AES keys in Java/Kotlin strings or C++ native headers.",
                "Using ECB mode (e.g. Cipher.getInstance('AES')) instead of authenticated modes like AES/GCM/NoPadding."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Hardware-Backed TEE, StrongBox, and Key Attestation",
            content=(
                "Android Keystore delegates cryptographic operations to a Trusted Execution Environment (TEE) or dedicated "
                "Secure Element hardware chip (StrongBox Keymaster). Keys generated with setUserAuthenticationRequired(true) "
                "require biometric prompt verification (Fingerprint/Face) before the Keystore unlocks the private key for signing. "
                "Key Attestation produces an X.509 certificate chain rooted in Google's Attestation Root CA, proving to a backend "
                "server that the key was generated inside genuine secure hardware."
            ),
            standard_summary="TEE and StrongBox hardware isolate keys from kernel compromise; Key Attestation cryptographically verifies hardware origin.",
            simplified_summary="TEE is a separate mini-computer inside your phone chip that does math without letting the phone OS see the keys.",
            eli5_summary="A bodyguard inside a glass box who signs papers for you without ever letting anyone touch his special pen.",
            worked_example=(
                "KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder('MyAuthKey', KeyProperties.PURPOSE_SIGN)\n"
                "    .setDigests(KeyProperties.DIGEST_SHA256)\n"
                "    .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)\n"
                "    .setUserAuthenticationRequired(true)\n"
                "    .setUserAuthenticationParameters(30, KeyProperties.AUTH_BIOMETRIC_STRONG)\n"
                "    .setIsStrongBoxBacked(true)\n"
                "    .build();\n"
            ),
            common_mistakes=[
                "Assuming software-backed Keystore provides the same guarantees as StrongBox or hardware TEE.",
                "Failing to verify the attestation certificate revocation status against Google's CRL endpoint."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="store_01",
            prompt="Where should sensitive user authentication tokens be stored on an Android device?",
            options=[
                "In a text file on Environment.getExternalStorageDirectory().",
                "In standard world-readable SharedPreferences.",
                "In EncryptedSharedPreferences backed by the Android Keystore system.",
                "In a public SQLite database without encryption."
            ],
            correct_index=2,
            explanation="EncryptedSharedPreferences encrypts both keys and values using AES-256 and manages the master key via Android Keystore."
        ),
        QuizQuestion(
            question_id="store_02",
            prompt="Why is hardcoding an AES encryption key in Java source code insecure?",
            options=[
                "Java does not support AES encryption.",
                "Anyone can decompile the APK using tools like jadx or apktool and extract the plaintext key in seconds.",
                "Android blocks the installation of any app containing the letters 'A', 'E', and 'S'.",
                "The key will change every time the phone restarts."
            ],
            correct_index=1,
            explanation="APK files are easily decompiled into readable Java/Smali code, exposing any hardcoded strings, API secrets, or static keys."
        )
    ]
))


# 7. Network Security Configuration & Cleartext Traffic
_register(Lesson(
    lesson_id="network_security",
    title="Network Security Configuration & Cleartext Traffic",
    category="Network & Transport Security",
    short_description="Enforcing HTTPS, disabling cleartext traffic, pinning certificates, and configuring network_security_config.xml.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="The Danger of Cleartext (HTTP) Traffic",
            content=(
                "Network traffic sent over unencrypted HTTP travels in plain text across Wi-Fi networks, routers, and internet providers. "
                "Attackers on the same network (e.g. coffee shop Wi-Fi) can view passwords, steal session cookies, or inject malicious code "
                "(Adversary-in-the-Middle / AitM). Since Android 9.0 (API 28), cleartext HTTP traffic is disabled by default, but apps can "
                "accidentally re-enable it by declaring android:usesCleartextTraffic='true'."
            ),
            standard_summary="Cleartext HTTP allows network eavesdropping; Android disables it by default unless usesCleartextTraffic='true' is set.",
            simplified_summary="Sending HTTP is like mailing a postcard where any postal worker can read what you wrote.",
            eli5_summary="Talking over HTTP is shouting your secret across the lunchroom; HTTPS is whispering in code.",
            worked_example=(
                "If an app sets android:usesCleartextTraffic='true' in AndroidManifest.xml and makes calls to "
                "http://api.bank.com/transfer, an attacker running Wireshark or mitmproxy intercepts the transaction payload in plaintext."
            ),
            common_mistakes=[
                "Setting android:usesCleartextTraffic='true' globally in production manifests just to test a local HTTP server.",
                "Assuming cellular data connections cannot be intercepted; rogue IMSI catchers and malicious gateways exist."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="Custom Network Security Configuration",
            content=(
                "Android permits granular network policies via res/xml/network_security_config.xml linked in the manifest. "
                "This XML config allows developers to: 1. Whitelist cleartext traffic only for specific internal domains (e.g., localhost), "
                "2. Trust user-installed CA certificates only in debug builds, and 3. Enforce Certificate Pinning using base64 SHA-256 hashes."
            ),
            standard_summary="network_security_config.xml defines domain-specific TLS rules, certificate pinning, and debug CA overrides.",
            simplified_summary="network_security_config is a rulebook telling your app which security guards (certificates) to trust.",
            eli5_summary="A list of approved friends your phone is allowed to talk to when it connects to the internet.",
            worked_example=(
                "<!-- res/xml/network_security_config.xml -->\n"
                "<network-security-config>\n"
                "  <base-config cleartextTrafficPermitted='false'>\n"
                "    <trust-anchors><certificates src='system'/></trust-anchors>\n"
                "  </base-config>\n"
                "  <domain-config>\n"
                "    <domain includeSubdomains='true'>api.example.com</domain>\n"
                "    <pin-set expiration='2027-01-01'>\n"
                "      <pin digest='SHA-256'>7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>\n"
                "    </pin-set>\n"
                "  </domain-config>\n"
                "</network-security-config>\n"
            ),
            common_mistakes=[
                "Leaving <certificates src='user'/> enabled in production, allowing users or malware to intercept traffic by installing a root CA.",
                "Failing to provide a backup pin in <pin-set>, causing total app lockout when backend certificates rotate."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Certificate Pinning Bypass Analysis and TrustManager Overrides",
            content=(
                "In penetration testing and reverse engineering, testers bypass TLS pinning using dynamic hooking (Frida, Xposed) "
                "by intercepting SSL_CTX_set_custom_verify, TrustManagerImpl.checkTrustedRecursive, or OkHttp's CertificatePinner.check(). "
                "Insecure production apps sometimes implement custom X509TrustManager with empty checkServerTrusted() methods, "
                "completely disabling TLS verification and trusting any fraudulent certificate."
            ),
            standard_summary="Empty TrustManager implementations disable certificate validation; dynamic instrumentation hooks bypass pinning.",
            simplified_summary="An empty TrustManager is a guard who lets everyone inside without checking their tickets.",
            eli5_summary="A guard who closes his eyes and stamps every pass with a green checkmark.",
            worked_example=(
                "// INSECURE TRUSTMANAGER ANTI-PATTERN:\n"
                "TrustManager[] trustAll = new TrustManager[] {\n"
                "  new X509TrustManager() {\n"
                "    public void checkClientTrusted(X509Certificate[] c, String a) {}\n"
                "    public void checkServerTrusted(X509Certificate[] c, String a) {} // VULNERABILITY! Trusts all certs!\n"
                "    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }\n"
                "  }\n"
                "};\n"
            ),
            common_mistakes=[
                "Deploying 'trust-all' TrustManager boilerplate from StackOverflow to bypass SSL errors during development.",
                "Relying on certificate pinning as the sole line of defense against reverse engineers."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="net_01",
            prompt="What is the default behavior for cleartext (HTTP) traffic on modern Android (API 28+)?",
            options=[
                "HTTP is permitted for all domains without restrictions.",
                "Cleartext traffic is disabled by default; apps must use HTTPS.",
                "HTTP is converted to SMS text messages.",
                "HTTP traffic is routed through the Tor network automatically."
            ],
            correct_index=1,
            explanation="Starting with Android 9.0 (API 28), cleartext network traffic is disabled by default to enforce TLS/HTTPS."
        ),
        QuizQuestion(
            question_id="net_02",
            prompt="What happens if an app implements an X509TrustManager with an empty checkServerTrusted() method?",
            options=[
                "The app enforces strict military-grade encryption.",
                "The app completely disables TLS verification and accepts any invalid, expired, or spoofed certificate.",
                "The app crashes with CertificateException.",
                "Android isolates the app into a separate sandbox."
            ],
            correct_index=1,
            explanation="An empty checkServerTrusted method suppresses all validation errors, allowing attackers on the network to intercept and decrypt traffic."
        )
    ]
))


# 8. WebView Security & Cross-Boundary Risks
_register(Lesson(
    lesson_id="webview_security",
    title="WebView Security & Cross-Boundary Risks",
    category="UI & Web Boundaries",
    short_description="WebView misconfigurations: addJavascriptInterface, setAllowFileAccess, mixed content, and URL validation.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="What is a WebView?",
            content=(
                "A WebView is an embedded Chromium browser component that renders web pages inside an Android application. "
                "While convenient for displaying web content, WebViews bridge two very different security realms: the web realm "
                "(HTML/JavaScript) and the native Android OS realm (Java/Kotlin). Misconfigurations can permit malicious websites "
                "to interact with native device capabilities or steal private sandboxed files."
            ),
            standard_summary="WebViews embed web browsers inside apps; misconfigurations bridge web vulnerabilities to native system access.",
            simplified_summary="A WebView is like a browser window built inside your app.",
            eli5_summary="A television screen in your living room that can show internet videos.",
            worked_example=(
                "WebView webView = findViewById(R.id.webview);\n"
                "WebSettings settings = webView.getSettings();\n"
                "settings.setJavaScriptEnabled(true); // Enables JS execution inside WebView\n"
                "webView.loadUrl('https://example.com');\n"
            ),
            common_mistakes=[
                "Enabling JavaScript (setJavaScriptEnabled(true)) when loading untrusted user-submitted URLs.",
                "Assuming WebViews are isolated from local app storage by default."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="addJavascriptInterface and File Access Vulnerabilities",
            content=(
                "The addJavascriptInterface() API binds a native Java object into the JavaScript context of the WebView. "
                "On Android < 4.2 (API 17), JavaScript could use reflection to invoke Runtime.getRuntime().exec() and execute "
                "arbitrary shell commands. On modern Android, only methods annotated with @JavascriptInterface are exposed, but "
                "untrusted websites can still call those exposed methods. Additionally, setAllowFileAccessFromFileURLs(true) "
                "allows malicious web pages to read local sandboxed files."
            ),
            standard_summary="addJavascriptInterface exposes native methods to JS; file access settings can leak local sandboxed files.",
            simplified_summary="addJavascriptInterface gives web pages a walkie-talkie to order your phone to do things.",
            eli5_summary="Giving the person on TV a button that opens your actual front door.",
            worked_example=(
                "class Bridge {\n"
                "  @JavascriptInterface\n"
                "  public String getAuthToken() { return token; } // VULNERABILITY! Any loaded webpage can steal this!\n"
                "}\n"
                "webView.addJavascriptInterface(new Bridge(), 'AndroidNative');\n"
                "// Malicious page executes: let token = window.AndroidNative.getAuthToken();\n"
            ),
            common_mistakes=[
                "Exposing sensitive native methods via @JavascriptInterface and then loading arbitrary remote HTTP/HTTPS URLs.",
                "Enabling setAllowFileAccessFromFileURLs(true) or setAllowUniversalAccessFromFileURLs(true)."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Deep Linking, URL Validation Flaws, and Intent Scheme Execution",
            content=(
                "WebViews often override shouldOverrideUrlLoading() to handle custom deep links or 'intent://' schemes. "
                "If the URL parser fails to strictly validate the scheme and host, attackers can trigger intent schemes: "
                "intent:#Intent;component=com.victim/.ExportedActivity;S.token=fake;end. Strict origin validation must check "
                "uri.getHost().equals('trusted.com') rather than loose checks like uri.toString().contains('trusted.com')."
            ),
            standard_summary="Strict URL origin parsing prevents intent scheme injection and SSRF/open redirects in WebViews.",
            simplified_summary="Always verify the web address is your exact website, not just containing your website name.",
            eli5_summary="Check the mail is addressed to your exact house number, not just anyone on your street.",
            worked_example=(
                "// INSECURE: substring matching\n"
                "if (url.contains('bank.com')) { webView.loadUrl(url); } // Attacker loads: https://attacker.com/bank.com\n"
                "// SECURE: Strict Uri parsing\n"
                "Uri uri = Uri.parse(url);\n"
                "if ('https'.equals(uri.getScheme()) && 'api.bank.com'.equals(uri.getHost())) { ... }\n"
            ),
            common_mistakes=[
                "Using string.startsWith() or string.contains() for URL domain verification.",
                "Failing to handle Intent.parseUri with Intent.URI_INTENT_SCHEME safely."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="wv_01",
            prompt="What is the security risk of calling addJavascriptInterface() when loading untrusted remote URLs?",
            options=[
                "The phone will run out of battery immediately.",
                "JavaScript running on the loaded website can invoke exposed native Java methods.",
                "The app will be converted into an iOS application.",
                "The screen brightness will lock at 100%."
            ],
            correct_index=1,
            explanation="addJavascriptInterface injects Java objects directly into the JavaScript DOM, allowing web scripts to execute native application code."
        ),
        QuizQuestion(
            question_id="wv_02",
            prompt="Why is verifying a URL with url.contains('mycompany.com') dangerous in a WebView client?",
            options=[
                "It is too slow for the CPU.",
                "An attacker can bypass it with https://evil.com?target=mycompany.com or https://mycompany.com.attacker.com.",
                "It only works on Monday and Friday.",
                "The compiler will delete the app."
            ],
            correct_index=1,
            explanation="Substring checks allow attackers to register subdomains or pass parameters containing the target string to bypass filtering."
        )
    ]
))


# 9. Common Vulnerabilities: Insecure Logging, Exported Components, Hardcoded Secrets
_register(Lesson(
    lesson_id="common_vulns",
    title="Common Vulnerabilities in Android Apps",
    category="Vulnerability Analysis",
    short_description="Insecure logging (Logcat), exported components, hardcoded credentials, and insecure IPC.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="Logcat Leaks and Plaintext Secrets",
            content=(
                "Android provides the Log class (Log.d, Log.i, Log.e) for outputting debug messages to the system log buffer (Logcat). "
                "In production apps, logging sensitive information like passwords, credit card numbers, or session tokens creates "
                "a severe vulnerability: anyone with USB debugging access or apps on older Android versions can read Logcat buffers. "
                "Similarly, embedding API keys or private tokens directly in strings is trivially discovered upon decompilation."
            ),
            standard_summary="Logcat messages and hardcoded strings are easily read by anyone with physical/ADB access or decompilers.",
            simplified_summary="Writing secrets in logs is like leaving sticky notes on your monitor.",
            eli5_summary="Don't write your secret diary entries on the blackboard in the hallway.",
            worked_example=(
                "// INSECURE LOGCAT LEAK:\n"
                "Log.d('AUTH_DEBUG', 'User logged in: ' + username + ' with password: ' + password);\n"
                "// Running `adb logcat` immediately prints the plain password on any connected computer.\n"
            ),
            common_mistakes=[
                "Leaving verbose debug logging active in production release builds.",
                "Committing API secrets or private keys directly to GitHub or source code files."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="ProGuard/R8 Rules and BuildConfig Obfuscation",
            content=(
                "Release builds should strip debug logging using ProGuard/R8 rules (e.g. -assumenosideeffects class android.util.Log { *; }). "
                "However, developers frequently misunderstand obfuscation: ProGuard renames classes and methods (e.g. a.b.c), but it DOES NOT "
                "encrypt strings! Hardcoded API keys, URLs, and secrets remain 100% visible in decompiled Smali and Java code unless "
                "explicitly encrypted or injected at runtime."
            ),
            standard_summary="R8 strips logs and obfuscates identifiers, but leaves plaintext string literals completely readable.",
            simplified_summary="Obfuscation scrambles road signs, but all your luggage is still made of clear glass.",
            eli5_summary="Scrambling the name on your lunchbox doesn't hide the sandwich inside.",
            worked_example=(
                "// Even after ProGuard/R8 obfuscation:\n"
                "public class a {\n"
                "  public static String b = 'AIzaSyA8_example_secret_token_123'; // Still completely visible in jadx!\n"
                "}\n"
            ),
            common_mistakes=[
                "Believing ProGuard or R8 encrypts hardcoded strings or API keys.",
                "Placing sensitive API master keys in BuildConfig or strings.xml."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Insecure PendingIntents and Mutation Flags",
            content=(
                "A PendingIntent grants another app the authority to execute an Intent on behalf of the creator app with its permissions. "
                "Prior to Android 12, PendingIntents were mutable by default. A malicious recipient could mutate the underlying Intent "
                "(e.g. changing action, data, or target component) before launching it, achieving privilege escalation. Android 12 enforces "
                "explicit declaration of PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_MUTABLE."
            ),
            standard_summary="Mutable PendingIntents permit intent interception and modification; Android 12 mandates FLAG_IMMUTABLE.",
            simplified_summary="A mutable PendingIntent is like giving someone a blank signed check they can fill in themselves.",
            eli5_summary="Giving someone a permission slip signed by your parents where they can write in their own destination.",
            worked_example=(
                "// SECURE: Enforcing immutability on Android 12+\n"
                "PendingIntent pi = PendingIntent.getActivity(\n"
                "    context, 0, intent,\n"
                "    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);\n"
            ),
            common_mistakes=[
                "Using PendingIntent.FLAG_MUTABLE when the recipient application does not require intent parameter modification.",
                "Passing sensitive internal Intents inside mutable PendingIntent wrappers."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="vuln_01",
            prompt="Does ProGuard / R8 code shrinking encrypt hardcoded string constants in your code?",
            options=[
                "Yes, it encrypts all strings with AES-256.",
                "No, ProGuard only renames class and method names; strings remain readable in plaintext.",
                "Yes, but only if the device is running Android 10.",
                "No, ProGuard deletes all strings from the app."
            ],
            correct_index=1,
            explanation="ProGuard/R8 obfuscates class, field, and method identifiers, but preserves plaintext string constants unmodified."
        ),
        QuizQuestion(
            question_id="vuln_02",
            prompt="Why is logging authentication credentials to Logcat in release builds dangerous?",
            options=[
                "It causes the phone's battery to discharge within 10 minutes.",
                "Logcat output is accessible via USB debugging (adb) and can be captured by debugging tools or shared logs.",
                "It causes Google Play Store to delete the developer account immediately.",
                "It prevents the user from typing on the keyboard."
            ],
            correct_index=1,
            explanation="Logcat is a shared diagnostic buffer visible to connected computers via ADB and diagnostic monitors."
        )
    ]
))


# 10. OWASP Mobile Application Security (MASVS & MASTG)
_register(Lesson(
    lesson_id="owasp_masvs",
    title="OWASP Mobile Application Security (MASVS & MASTG)",
    category="Industry Standards & Verification",
    short_description="OWASP MASVS categories: Storage, Crypto, Auth, Network, Platform, Code, and Resilience.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="The OWASP MASVS Framework",
            content=(
                "The Open Worldwide Application Security Project (OWASP) Mobile Application Security Verification Standard (MASVS) "
                "is the internationally recognized standard for mobile app security. It establishes baseline requirements across "
                "critical security categories: Storage, Cryptography, Authentication, Network, Platform Interaction, Code Quality, "
                "and Resilience. MASTG (Mobile Application Security Testing Guide) provides the corresponding testing procedures."
            ),
            standard_summary="MASVS provides mobile security requirements across 7 core domains; MASTG provides technical testing steps.",
            simplified_summary="MASVS is the building code for secure mobile apps; MASTG is the inspector's checklist.",
            eli5_summary="A master rulebook that shows builders how to make a playground safe from top to bottom.",
            worked_example=(
                "MASVS Categories:\n"
                "  MASVS-STORAGE: Secure data storage and sensitive data leakage\n"
                "  MASVS-CRYPTO: Strong cryptographic algorithms and key management\n"
                "  MASVS-NETWORK: TLS enforcement and certificate validation\n"
                "  MASVS-PLATFORM: Safe component interaction and IPC boundaries\n"
                "  MASVS-CODE: Secure coding standards and compiler security features\n"
                "  MASVS-RESILIENCE: Defense against reverse engineering and tampering\n"
            ),
            common_mistakes=[
                "Treating mobile security as identical to web security; mobile apps execute untrusted code in an attacker-controlled client environment.",
                "Focusing solely on obfuscation while neglecting basic storage and network protections."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="MASVS-L1 vs MASVS-L2 Verification Levels",
            content=(
                "MASVS defines two core security levels plus an optional resilience set:\n"
                "1. MASVS-L1 (Standard Mobile Security): Baseline security appropriate for all mobile apps. Covers secure storage, "
                "networking, and platform permissions.\n"
                "2. MASVS-L2 (Defense-in-Depth): Recommended for sensitive apps (banking, healthcare) requiring advanced controls "
                "like strict certificate pinning and biometrics.\n"
                "3. MASVS-R (Resilience Against Reverse Engineering): Root detection, anti-hooking, and integrity verification."
            ),
            standard_summary="MASVS-L1 is baseline security; MASVS-L2 is defense-in-depth for high-risk data; MASVS-R is anti-tampering.",
            simplified_summary="L1 is a solid deadbolt; L2 is an alarm system and safe; R is anti-tamper lasers and motion detectors.",
            eli5_summary="L1 is wearing a helmet on a bicycle; L2 is a full motorcycle suit; R is a radar that detects bullies.",
            worked_example=(
                "A shopping catalog app targets MASVS-L1. A banking app handling financial transactions targets MASVS-L2 + MASVS-R, "
                "requiring hardware-backed Keystore keys, certificate pinning, and root detection."
            ),
            common_mistakes=[
                "Demanding MASVS-R (heavy anti-tamper controls) on simple utility apps where it adds complexity without threat model justification.",
                "Claiming MASVS-L2 compliance while storing authentication tokens in plaintext SharedPreferences."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Threat Modeling and Client-Side Trust Boundaries",
            content=(
                "A foundational tenet of MASVS is: NEVER TRUST THE CLIENT. The mobile client executes on hardware owned and controlled "
                "by the user (or attacker). Any client-side check—including root detection, jailbreak checks, biometric prompts, and license "
                "verification—can be bypassed with dynamic binary instrumentation or memory manipulation. All critical business logic, "
                "authorization, and transaction validation must be enforced on the secure backend server."
            ),
            standard_summary="Client-side security controls can be bypassed on rooted devices; backend servers must enforce all authorization.",
            simplified_summary="Never trust the phone to be honest; the server must always double-check every transaction.",
            eli5_summary="Don't let the customer grade their own math test; the teacher must always grade it.",
            worked_example=(
                "If a mobile app calculates payment totals on the device and sends `{ 'total': 0.01 }` to the backend, "
                "an attacker hooking the method can purchase $1,000 items for 1 cent. The backend must calculate totals authoritatively."
            ),
            common_mistakes=[
                "Relying on client-side root detection to secure unauthenticated server API endpoints.",
                "Authorizing financial transactions based solely on client-generated boolean flags."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="owasp_01",
            prompt="What is the difference between OWASP MASVS and OWASP MASTG?",
            options=[
                "MASVS is for Android, while MASTG is exclusively for Windows.",
                "MASVS defines the security requirements; MASTG provides the technical testing guide to verify them.",
                "MASVS is a commercial antivirus program; MASTG is an Android game.",
                "There is no difference; they are identical documents."
            ],
            correct_index=1,
            explanation="MASVS establishes the baseline security verification requirements; MASTG provides concrete technical testing procedures."
        ),
        QuizQuestion(
            question_id="owasp_02",
            prompt="Why can't mobile client-side checks (like root detection) be solely relied upon for high-security applications?",
            options=[
                "Because phones cannot connect to the internet while checking root.",
                "Because an attacker with physical control of the device can hook and bypass client-side code using tools like Frida.",
                "Because Google bans all applications that check for root.",
                "Because root detection destroys the smartphone battery."
            ],
            correct_index=1,
            explanation="Attackers with root access can modify memory and hook execution paths, so client-side checks cannot replace authoritative backend validation."
        )
    ]
))


# 11. Static vs Dynamic Analysis & Reverse Engineering Basics
_register(Lesson(
    lesson_id="static_vs_dynamic",
    title="Static vs Dynamic Analysis & Reverse Engineering Basics",
    category="Analysis Methodologies",
    short_description="Static APK inspection vs dynamic instrumentation: tools, decompilers, and Frida hooking basics.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="Static vs Dynamic: Two Sides of Security Testing",
            content=(
                "Security analysts evaluate mobile applications using two complementary approaches:\n"
                "1. Static Analysis: Inspecting the application without executing it (reading AndroidManifest.xml, decompiling DEX into Java, "
                "scanning for secrets, analyzing permissions).\n"
                "2. Dynamic Analysis: Observing the application while it runs (monitoring network traffic with an intercepting proxy, "
                "inspecting runtime memory, checking IPC intent handling)."
            ),
            standard_summary="Static analysis inspects code at rest; dynamic analysis monitors application behavior while executing.",
            simplified_summary="Static is reading the car engine blueprint; dynamic is taking the car for a test drive.",
            eli5_summary="Looking at a toy inside its box versus turning it on and seeing how it moves.",
            worked_example=(
                "Static analysis: Running jadx to view MainActivity.java source code.\n"
                "Dynamic analysis: Configuring Android proxy settings to observe HTTP requests in mitmproxy while clicking buttons.\n"
            ),
            common_mistakes=[
                "Assuming static analysis alone catches all runtime flaws like server-side race conditions or dynamic code loading.",
                "Executing untrusted APKs in live environments without first performing static reconnaissance."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="Decompilation Tools: Apktool, JADX, and Smali Bytecode",
            content=(
                "Apktool decodes resources, images, and converts DEX bytecode into human-readable Smali assembly. "
                "JADX decompiles Dalvik bytecode directly into readable Java source code. When analyzing obfuscated code, "
                "analysts look at class relationships, string cross-references, and network endpoints rather than relying "
                "on stripped method names."
            ),
            standard_summary="Apktool rebuilds resources and produces Smali; JADX decompiles DEX directly into Java source code.",
            simplified_summary="Apktool takes the engine apart piece by piece; JADX gives you a readable English translation of the engine.",
            eli5_summary="Taking a puzzle apart into pieces so you can see how each piece fits together.",
            worked_example=(
                "Smali instruction snippet:\n"
                "  iget-object v0, p0, Lcom/example/User;->password:Ljava/lang/String;\n"
                "  invoke-virtual {p0, v0}, Lcom/example/User;->verify(Ljava/lang/String;)Z\n"
                "  move-result v1\n"
                "  if-eqz v1, :cond_login_failed\n"
            ),
            common_mistakes=[
                "Attempting to modify Java code and recompile without understanding Smali bytecode patching.",
                "Expecting decompiled Java from JADX to always be 100% syntactically perfect without decompilation artifacts."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Dynamic Instrumentation with Frida and Memory Analysis",
            content=(
                "Frida is a dynamic instrumentation toolkit that injects a Google V8 JavaScript engine into the target process. "
                "Analysts write small JavaScript scripts to hook native C functions or Java methods, modify arguments, alter return "
                "values, and trace execution in real time. Modern security defenses implement anti-Frida checks (scanning /proc/self/maps "
                "for frida-agent.so or checking default TCP port 27042)."
            ),
            standard_summary="Frida injects JavaScript into running processes to hook methods, read memory, and bypass client checks.",
            simplified_summary="Frida lets you tap into the app's brain while it's thinking and whisper new instructions to it.",
            eli5_summary="Putting an invisible invisible listening bug on a robot to change what it says when it speaks.",
            worked_example=(
                "// Frida script to bypass an isDeviceRooted check:\n"
                "Java.perform(function () {\n"
                "  let RootCheck = Java.use('com.example.security.RootChecker');\n"
                "  RootCheck.isRooted.implementation = function () {\n"
                "    console.log('[*] Bypassing root detection!');\n"
                "    return false; // Force return value to false\n"
                "  };\n"
                "});\n"
            ),
            common_mistakes=[
                "Assuming Frida scripts can modify code before the zygote process has loaded the target classes without using Java.perform.",
                "Relying on basic port checks to detect Frida, which are easily bypassed by changing the server port."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="stat_01",
            prompt="What is the primary difference between JADX and Apktool?",
            options=[
                "JADX is for iOS, while Apktool is for Android.",
                "Apktool decodes resources to Smali and enables rebuilding; JADX decompiles Dalvik bytecode directly into Java source for inspection.",
                "JADX is a hardware debugger; Apktool is an emulator.",
                "There is no difference."
            ],
            correct_index=1,
            explanation="Apktool is optimal for resource decoding, Smali patching, and rebuilding APKs; JADX is an interactive Java decompiler."
        ),
        QuizQuestion(
            question_id="stat_02",
            prompt="How does dynamic instrumentation (such as Frida) operate during mobile security analysis?",
            options=[
                "By modifying the source code on GitHub and submitting a pull request.",
                "By injecting an in-process engine to hook functions and alter return values during live execution.",
                "By physically replacing the CPU of the phone.",
                "By downloading an updated APK from Google Play."
            ],
            correct_index=1,
            explanation="Dynamic instrumentation injects into the runtime memory of the target process to monitor and manipulate method execution."
        )
    ]
))


# 12. Ethical & Authorized Android Penetration Testing
_register(Lesson(
    lesson_id="ethical_testing",
    title="Ethical & Authorized Android Penetration Testing",
    category="Ethics & Professional Practice",
    short_description="Rules of engagement, scopes of work, safe handling of findings, and responsible disclosure.",
    tiers={
        "beginner": LessonTier(
            tier_id="beginner",
            title="The Legal and Ethical Boundary",
            content=(
                "Security research must always be conducted with explicit, written authorization from the system or application owner. "
                "Decompiling, analyzing, or testing an application without permission violates computer crime laws (such as the CFAA "
                "in the United States or equivalent international legislation) and terms of service. Ethical penetration testers "
                "adhere to defined Rules of Engagement (RoE) and always respect testing scopes."
            ),
            standard_summary="Always secure explicit written permission; unauthorized security testing violates computer crime laws.",
            simplified_summary="Only test apps you own or have explicit written permission to test.",
            eli5_summary="Never test the lock on someone else's house without them asking you to help them check it.",
            worked_example=(
                "A legitimate mobile penetration test begins with a signed Statement of Work (SOW) defining:\n"
                "  - Permitted APK package names and build versions\n"
                "  - Whitelisted staging server endpoints (never production without authorization)\n"
                "  - Out-of-scope third-party services (e.g. payment gateways, analytics)\n"
                "  - Authorized testing timeframe and designated emergency contacts\n"
            ),
            common_mistakes=[
                "Testing production third-party apps found in the app store without authorization under the guise of 'curiosity'.",
                "Attacking third-party analytics or advertising SDK backends that are out of scope."
            ]
        ),
        "intermediate": LessonTier(
            tier_id="intermediate",
            title="Scoping, Test Accounts, and Data Handling",
            content=(
                "Professional mobile assessments must isolate test traffic from real production user data. "
                "Clients should provide dedicated test accounts with simulated data. If a vulnerability exposes real user PII "
                "(Personally Identifiable Information) or credentials during testing, the tester must pause testing immediately, "
                "document the minimum necessary evidence without exfiltrating or spreading the data, and report the issue to the client."
            ),
            standard_summary="Use isolated test accounts; stop immediately and report if production user data or PII is discovered.",
            simplified_summary="Always use test accounts, and never keep or copy private user information.",
            eli5_summary="If you find a lost wallet while helping clean the room, give it straight to the teacher without opening it.",
            worked_example=(
                "While testing an exported Content Provider, the tester discovers it returns cleartext credit card numbers of real users. "
                "Correct action: Immediately redact the card numbers, document the query URI, stop further exfiltration, and notify "
                "the project security liaison within 1 hour."
            ),
            common_mistakes=[
                "Downloading bulk databases of real users to 'prove' a vulnerability exists.",
                "Using personal social media accounts or production credentials during invasive mobile testing."
            ]
        ),
        "advanced": LessonTier(
            tier_id="advanced",
            title="Coordinated Vulnerability Disclosure (CVD) and Reporting",
            content=(
                "When discovering zero-day vulnerabilities in public applications or SDKs, ethical researchers follow Coordinated "
                "Vulnerability Disclosure (CVD). This involves privately contacting the vendor's security team (e.g., via security.txt "
                "or security@company.com), providing a reproducible technical report with remediation guidance, and agreeing on a "
                "reasonable disclosure timeline (typically 90 days) before any public publication."
            ),
            standard_summary="Follow Coordinated Vulnerability Disclosure (CVD) with clear reproduction steps and reasonable remediation windows.",
            simplified_summary="Report bugs privately to the creator so they can fix them before bad actors find them.",
            eli5_summary="Tell the chef their soup is missing salt before the customers taste it.",
            worked_example=(
                "A CVD timeline:\n"
                "  Day 0: Secure report sent with SHA-256 of APK, affected version, and reproduction steps.\n"
                "  Day 7: Vendor confirms receipt and validates finding.\n"
                "  Day 45: Vendor releases patched build 2.1.0 to app stores.\n"
                "  Day 90: Coordinated public advisory or blog post published.\n"
            ),
            common_mistakes=[
                "Publishing zero-day vulnerabilities on social media before notifying the vendor.",
                "Demanding financial bounties under threat of public disclosure (extortion, not ethical research)."
            ]
        )
    },
    quizzes=[
        QuizQuestion(
            question_id="eth_01",
            prompt="What is the most critical prerequisite before conducting a mobile penetration test on an application?",
            options=[
                "Purchasing the newest flagship smartphone.",
                "Obtaining explicit, written authorization and a signed scope of work from the application owner.",
                "Installing 50 different Kali Linux tools.",
                "Decompiling the app and posting it on Reddit."
            ],
            correct_index=1,
            explanation="Explicit written authorization from the owner defining scope and boundaries is strictly required for legal and ethical testing."
        ),
        QuizQuestion(
            question_id="eth_02",
            prompt="What should a penetration tester do if an Android vulnerability inadvertently exposes real customer PII during testing?",
            options=[
                "Download the entire database to a public USB drive.",
                "Post the customer data on an internet forum as proof.",
                "Immediately stop exfiltration, capture minimal redacted evidence, and notify the client security team.",
                "Ignore it and continue scanning other systems."
            ],
            correct_index=2,
            explanation="Ethical testers minimize exposure, halt unnecessary data access, redact sensitive data, and report the critical finding immediately."
        )
    ]
))


def get_all_lessons() -> List[Lesson]:
    """Retrieve all 12 registered lessons."""
    return list(LESSON_REGISTRY.values())


def get_lesson(lesson_id: str) -> Optional[Lesson]:
    """Retrieve a specific lesson by its identifier."""
    return LESSON_REGISTRY.get(lesson_id)
