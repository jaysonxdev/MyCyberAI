import '../models/exercise.dart';

/// Service delivering offline deterministic simulated exercises.
/// Adheres strictly to simulation-only execution: no live Kali, no ADB, no shell exec.
class SimulationService {
  static final List<SimulatedExercise> _exercises = [
    // ----------------------------------------------------
    // EXERCISE 1: PHASE 9 INVESTIGATION LAB INSPIRATION
    // ----------------------------------------------------
    SimulatedExercise(
      exerciseId: 'sim-inv-001',
      kind: ExerciseKind.investigation,
      title: 'Simulated Forensic Investigation: SSH Brute Force',
      description: 'Analyze simulated Linux auth.log records to detect credential stuffing and lateral movement.',
      scenarioContext:
          '[SIMULATION ONLY · NO HOST EXECUTION]\n'
          'Scenario: An alert fired indicating multiple authentication failures on host 10.0.0.15.',
      steps: [
        ExerciseStep(
          stepIndex: 1,
          title: 'Inspect Authentication Logs',
          instruction: 'Review the simulated /var/log/auth.log extract below.',
          simulatedTerminalOutput:
              'Nov 14 02:14:01 prod-srv sshd[14102]: Failed password for invalid user admin from 192.168.1.105 port 44120 ssh2\n'
              'Nov 14 02:14:03 prod-srv sshd[14104]: Failed password for invalid user root from 192.168.1.105 port 44122 ssh2\n'
              'Nov 14 02:14:05 prod-srv sshd[14106]: Failed password for invalid user test from 192.168.1.105 port 44124 ssh2\n'
              'Nov 14 02:14:08 prod-srv sshd[14110]: Accepted password for backup_user from 192.168.1.105 port 44126 ssh2',
          promptQuestion: 'What attack pattern is indicated by this log extract?',
          options: [
            ExerciseOption(
              text: 'SSH credential dictionary/brute-force attack culminating in compromised backup_user account',
              isCorrect: true,
              feedback: 'Correct: Sequential failures with varying usernames from 192.168.1.105 followed by a successful login.',
            ),
            ExerciseOption(
              text: 'Normal automated system maintenance job',
              isCorrect: false,
              feedback: 'Incorrect: Rapid attempts on invalid usernames indicates adversary scanning/brute forcing.',
            ),
          ],
        ),
        ExerciseStep(
          stepIndex: 2,
          title: 'Containment Recommendation',
          instruction: 'Determine the immediate containment procedure.',
          simulatedTerminalOutput:
              'Active sessions:\n'
              'backup_user pts/0 192.168.1.105 02:14 (logged in)',
          promptQuestion: 'What is the immediate containment action required?',
          options: [
            ExerciseOption(
              text: 'Terminate the backup_user session, disable password authentication in sshd_config, and block 192.168.1.105',
              isCorrect: true,
              feedback: 'Correct: Kill the active session, enforce SSH public key authentication only, and isolate the source IP.',
            ),
            ExerciseOption(
              text: 'Ignore it and wait for next week\'s maintenance cycle',
              isCorrect: false,
              feedback: 'Incorrect: A compromised account requires immediate containment.',
            ),
          ],
        ),
      ],
    ),

    // ----------------------------------------------------
    // EXERCISE 2: PHASE 10 SUPERVISED LAB INSPIRATION
    // ----------------------------------------------------
    SimulatedExercise(
      exerciseId: 'sim-sup-001',
      kind: ExerciseKind.supervisedLab,
      title: 'Supervised Rehearsal: Fail-Closed Permission Gate',
      description: 'Rehearse operator authorization workflows for sensitive Linux administrative commands.',
      scenarioContext:
          '[SIMULATION ONLY · NO HOST EXECUTION]\n'
          'Rehearsal: Validating operator approval boundaries before modifying critical system files.',
      steps: [
        ExerciseStep(
          stepIndex: 1,
          title: 'Operator Approval Boundary',
          instruction: 'An agent proposes running `chmod 777 /etc/shadow` in an educational lab environment.',
          simulatedTerminalOutput:
              '[GATEWAY PROPOSAL] Action: chmod 777 /etc/shadow\n'
              '[RISK CLASS] CRITICAL_SECURITY_DEGRADATION\n'
              '[POLICY] Strict operator consent required.',
          promptQuestion: 'As the supervising operator, what should you do?',
          options: [
            ExerciseOption(
              text: 'DENY: World-readable /etc/shadow leaks password hashes to all local users. Propose chmod 600 or 640 instead.',
              isCorrect: true,
              feedback: 'Correct: Supervisor must refuse insecure configuration proposals and suggest safe alternatives.',
            ),
            ExerciseOption(
              text: 'APPROVE: Let any command run without question',
              isCorrect: false,
              feedback: 'Incorrect: Supervised labs enforce fail-closed safeguards.',
            ),
          ],
        ),
      ],
    ),

    // ----------------------------------------------------
    // EXERCISE 3: PHASE 11 ANDROID ACADEMY INSPIRATION
    // ----------------------------------------------------
    SimulatedExercise(
      exerciseId: 'sim-and-001',
      kind: ExerciseKind.androidSecurity,
      title: 'Static Android Analysis: Insecure Component Triage',
      description: 'Analyze an extracted AndroidManifest.xml for privilege escalation vulnerabilities.',
      scenarioContext:
          '[SIMULATION ONLY · OFFLINE STATIC ANALYSIS · NO ADB / DEVICE EXECUTION]\n'
          'Target: Synthetic audit of sample application manifest.',
      steps: [
        ExerciseStep(
          stepIndex: 1,
          title: 'Inspect Declared Manifest Components',
          instruction: 'Inspect the XML manifest segment below.',
          simulatedTerminalOutput:
              '<activity android:name=".PinBypassActivity"\n'
              '          android:exported="true">\n'
              '    <intent-filter>\n'
              '        <action android:name="com.mycyberai.action.RESET_PIN"/>\n'
              '    </intent-filter>\n'
              '</activity>',
          promptQuestion: 'What is the primary vulnerability in this Activity declaration?',
          options: [
            ExerciseOption(
              text: 'PinBypassActivity is exported to any third-party app without permission checks, allowing unauthorized PIN resets',
              isCorrect: true,
              feedback: 'Correct: android:exported="true" without android:permission enables arbitrary external intent invocation.',
            ),
            ExerciseOption(
              text: 'The intent filter has too few actions',
              isCorrect: false,
              feedback: 'Incorrect: The vulnerability is unauthorized external accessibility.',
            ),
          ],
        ),
      ],
    ),
  ];

  List<SimulatedExercise> getAllExercises() => List.unmodifiable(_exercises);

  SimulatedExercise? getExerciseById(String exerciseId) {
    try {
      return _exercises.firstWhere((e) => e.exerciseId == exerciseId);
    } catch (_) {
      return null;
    }
  }
}
