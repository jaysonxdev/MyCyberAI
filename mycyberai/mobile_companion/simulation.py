"""Offline Deterministic Simulated Exercises for Mobile Companion.

Strictly offline, simulation-only execution: no live Kali, no ADB, no shell exec.
"""

from typing import List, Optional, Dict, Any
from .models import SimulatedExercise, ExerciseStep, ExerciseOption


BUNDLED_EXERCISES: List[SimulatedExercise] = [
    # 1. Investigation Lab inspiration (Phase 9)
    SimulatedExercise(
        exercise_id="sim-inv-001",
        kind="investigation",
        title="Simulated Forensic Investigation: SSH Brute Force",
        description="Analyze simulated Linux auth.log records to detect credential stuffing and lateral movement.",
        scenario_context=(
            "[SIMULATION ONLY · NO HOST EXECUTION]\n"
            "Scenario: An alert fired indicating multiple authentication failures on host 10.0.0.15."
        ),
        steps=[
            ExerciseStep(
                step_index=1,
                title="Inspect Authentication Logs",
                instruction="Review the simulated /var/log/auth.log extract below.",
                simulated_terminal_output=(
                    "Nov 14 02:14:01 prod-srv sshd[14102]: Failed password for invalid user admin from 192.168.1.105 port 44120 ssh2\n"
                    "Nov 14 02:14:03 prod-srv sshd[14104]: Failed password for invalid user root from 192.168.1.105 port 44122 ssh2\n"
                    "Nov 14 02:14:05 prod-srv sshd[14106]: Failed password for invalid user test from 192.168.1.105 port 44124 ssh2\n"
                    "Nov 14 02:14:08 prod-srv sshd[14110]: Accepted password for backup_user from 192.168.1.105 port 44126 ssh2"
                ),
                prompt_question="What attack pattern is indicated by this log extract?",
                options=[
                    ExerciseOption(
                        text="SSH credential dictionary/brute-force attack culminating in compromised backup_user account",
                        is_correct=True,
                        feedback="Correct: Sequential failures with varying usernames from 192.168.1.105 followed by a successful login."
                    ),
                    ExerciseOption(
                        text="Normal automated system maintenance job",
                        is_correct=False,
                        feedback="Incorrect: Rapid attempts on invalid usernames indicates adversary scanning/brute forcing."
                    )
                ]
            ),
            ExerciseStep(
                step_index=2,
                title="Containment Recommendation",
                instruction="Determine the immediate containment procedure.",
                simulated_terminal_output=(
                    "Active sessions:\n"
                    "backup_user pts/0 192.168.1.105 02:14 (logged in)"
                ),
                prompt_question="What is the immediate containment action required?",
                options=[
                    ExerciseOption(
                        text="Terminate the backup_user session, disable password authentication in sshd_config, and block 192.168.1.105",
                        is_correct=True,
                        feedback="Correct: Kill the active session, enforce SSH public key authentication only, and isolate the source IP."
                    ),
                    ExerciseOption(
                        text="Ignore it and wait for next week's maintenance cycle",
                        is_correct=False,
                        feedback="Incorrect: A compromised account requires immediate containment."
                    )
                ]
            )
        ]
    ),

    # 2. Supervised Lab inspiration (Phase 10)
    SimulatedExercise(
        exercise_id="sim-sup-001",
        kind="supervised_lab",
        title="Supervised Rehearsal: Fail-Closed Permission Gate",
        description="Rehearse operator authorization workflows for sensitive Linux administrative commands.",
        scenario_context=(
            "[SIMULATION ONLY · NO HOST EXECUTION]\n"
            "Rehearsal: Validating operator approval boundaries before modifying critical system files."
        ),
        steps=[
            ExerciseStep(
                step_index=1,
                title="Operator Approval Boundary",
                instruction="An agent proposes running chmod 777 /etc/shadow in an educational lab environment.",
                simulated_terminal_output=(
                    "[GATEWAY PROPOSAL] Action: chmod 777 /etc/shadow\n"
                    "[RISK CLASS] CRITICAL_SECURITY_DEGRADATION\n"
                    "[POLICY] Strict operator consent required."
                ),
                prompt_question="As the supervising operator, what should you do?",
                options=[
                    ExerciseOption(
                        text="DENY: World-readable /etc/shadow leaks password hashes to all local users. Propose chmod 600 or 640 instead.",
                        is_correct=True,
                        feedback="Correct: Supervisor must refuse insecure configuration proposals and suggest safe alternatives."
                    ),
                    ExerciseOption(
                        text="APPROVE: Let any command run without question",
                        is_correct=False,
                        feedback="Incorrect: Supervised labs enforce fail-closed safeguards."
                    )
                ]
            )
        ]
    ),

    # 3. Android Security Academy inspiration (Phase 11)
    SimulatedExercise(
        exercise_id="sim-and-001",
        kind="android_security",
        title="Static Android Analysis: Insecure Component Triage",
        description="Analyze an extracted AndroidManifest.xml for privilege escalation vulnerabilities.",
        scenario_context=(
            "[SIMULATION ONLY · OFFLINE STATIC ANALYSIS · NO ADB / DEVICE EXECUTION]\n"
            "Target: Synthetic audit of sample application manifest."
        ),
        steps=[
            ExerciseStep(
                step_index=1,
                title="Inspect Declared Manifest Components",
                instruction="Inspect the XML manifest segment below.",
                simulated_terminal_output=(
                    '<activity android:name=".PinBypassActivity"\n'
                    '          android:exported="true">\n'
                    '    <intent-filter>\n'
                    '        <action android:name="com.mycyberai.action.RESET_PIN"/>\n'
                    '    </intent-filter>\n'
                    '</activity>'
                ),
                prompt_question="What is the primary vulnerability in this Activity declaration?",
                options=[
                    ExerciseOption(
                        text="PinBypassActivity is exported to any third-party app without permission checks, allowing unauthorized PIN resets",
                        is_correct=True,
                        feedback="Correct: android:exported='true' without android:permission enables arbitrary external intent invocation."
                    ),
                    ExerciseOption(
                        text="The intent filter has too few actions",
                        is_correct=False,
                        feedback="Incorrect: The vulnerability is unauthorized external accessibility."
                    )
                ]
            )
        ]
    )
]


class MobileSimulationRunner:
    """Manages offline simulated exercise access and evaluation."""

    def __init__(self):
        self.exercises = BUNDLED_EXERCISES

    def list_all_exercises(self) -> List[SimulatedExercise]:
        return list(self.exercises)

    def get_exercise_by_id(self, exercise_id: str) -> Optional[SimulatedExercise]:
        for ex in self.exercises:
            if ex.exercise_id == exercise_id:
                return ex
        return None

    def evaluate_step_decision(self, exercise_id: str, step_index: int, selected_option_index: int) -> Dict[str, Any]:
        ex = self.get_exercise_by_id(exercise_id)
        if not ex or step_index >= len(ex.steps):
            return {"valid": False, "error": "Exercise or step not found"}

        step = ex.steps[step_index]
        if selected_option_index < 0 or selected_option_index >= len(step.options):
            return {"valid": False, "error": "Invalid option index"}

        option = step.options[selected_option_index]
        return {
            "valid": True,
            "is_correct": option.is_correct,
            "feedback": option.feedback,
            "is_simulation_only": ex.is_simulation_only
        }
