"""Release Manifest Generator and Governance Gate.

Compiles comprehensive release readiness manifests tracking:
- Phase integration statuses (Phases 8-15) and progression states.
- Exact test run receipts and skipped test inventories.
- Security findings and audit outcomes.
- Runtime dependency snapshots.
- Rollback references and recovery procedures.
- Formal sign-off and approval governance.
"""

import os
import subprocess
import datetime
from typing import Dict, List, Optional, Any

from .models import (
    ReleaseManifest, PhaseIntegrationRecord, ReleaseState,
    SecurityAuditFinding, TestRunResult, RollbackRecord
)
from .audit import SecurityAuditor
from .orchestrator import TestOrchestrator
from .rollback import RollbackManager


KNOWN_PHASE_COMMITS: Dict[int, Dict[str, Any]] = {
    8: {
        "name": "Kali Learning Academy",
        "branch": "feature/kali-learning-academy",
        "commit": "c3f6b6c",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-kali-learning-academy",
        "tests": 18,
        "state": ReleaseState.INTEGRATED
    },
    9: {
        "name": "Cybersecurity Investigation Lab",
        "branch": "feature/cybersecurity-investigation-lab",
        "commit": "8d4647f",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-investigation-lab",
        "tests": 24,
        "state": ReleaseState.INTEGRATED
    },
    10: {
        "name": "Supervised Cybersecurity Lab",
        "branch": "feature/supervised-cybersecurity-lab",
        "commit": "bf2eb32",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-supervised-lab",
        "tests": 28,
        "state": ReleaseState.TESTED
    },
    11: {
        "name": "Android Security & Reverse Engineering Academy",
        "branch": "feature/android-security-academy",
        "commit": "f324e4a",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-android-academy",
        "tests": 22,
        "state": ReleaseState.TESTED
    },
    12: {
        "name": "Autonomous Cybersecurity Research & Reporting",
        "branch": "feature/autonomous-research-reporting",
        "commit": "aab6686",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-research-orchestrator",
        "tests": 28,
        "state": ReleaseState.TESTED
    },
    13: {
        "name": "Local AI Model Training & Evaluation",
        "branch": "feature/local-model-training-eval",
        "commit": "ca6226e",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-model-eval-training",
        "tests": 27,
        "state": ReleaseState.TESTED
    },
    14: {
        "name": "Offline Android Mobile Companion",
        "branch": "feature/offline-android-companion",
        "commit": "37a071e",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-mobile-companion",
        "tests": 42,
        "state": ReleaseState.FEATURE_BUILT
    },
    15: {
        "name": "Release Engineering & Final Audit Framework",
        "branch": "feature/release-engineering-final-audit",
        "commit": "HEAD",
        "worktree": "C:/Users/Jayson/Desktop/MyCyberAI-release-engineering",
        "tests": 30,
        "state": ReleaseState.FEATURE_BUILT
    }
}


class ReleaseManifestBuilder:
    """Constructs verifiable release manifests with strict approval gates."""

    def __init__(self, repo_root: Optional[str] = None):
        self.repo_root = repo_root or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.auditor = SecurityAuditor(repo_root=self.repo_root)
        self.orchestrator = TestOrchestrator(repo_root=self.repo_root)
        self.rollback_mgr = RollbackManager()

    def build_phase_records(self) -> Dict[str, PhaseIntegrationRecord]:
        """Construct PhaseIntegrationRecord objects for Phases 8-15."""
        records = {}
        for num, info in KNOWN_PHASE_COMMITS.items():
            key = f"phase_{num}"
            records[key] = PhaseIntegrationRecord(
                phase_number=num, phase_name=info["name"], feature_branch=info["branch"],
                source_commit=info["commit"], worktree_path=info["worktree"],
                current_state=ReleaseState.FEATURE_BUILT, test_count=0, pass_count=0,
                fail_count=0, skip_count=0, human_review_status="NOT_AUTHENTICATED_PENDING_REVIEW",
                real_model_validation="NOT_RUN", browser_validation="NOT_RUN", android_validation="NOT_RUN",
                release_blockers=["Current revision has no trusted validation evidence in this collector."])

        return records

    def build_dependency_snapshot(self) -> Dict[str, str]:
        """Record critical runtime dependency versions."""
        import importlib.metadata
        import platform
        import sqlite3
        versions = {"python":platform.python_version(), "sqlite3":sqlite3.sqlite_version,
                    "flutter":"NOT_MEASURED", "dart":"NOT_MEASURED", "android_sdk":"NOT_MEASURED"}
        for name in ["fastapi","pydantic","starlette","uvicorn"]:
            try:versions[name]=importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:versions[name]="UNAVAILABLE"
        return versions

    def build_build_artifacts(self) -> List[Dict[str, Any]]:
        """List certified build and deployment artifacts."""
        return [
            {
                "artifact_id": "art-desktop-pwa",
                "name": "MyCyberAI Desktop Web Application",
                "type": "Web / Static Assets",
                "location": "static/",
                "verified": False, "verification_status": "NOT_EVALUATED"
            },
            {
                "artifact_id": "art-mobile-dart-pkg",
                "name": "MyCyberAI Mobile Companion Dart Package",
                "type": "Flutter / Dart Source",
                "location": "mobile_companion/",
                "verified": False, "verification_status": "NOT_EVALUATED"
            },
            {
                "artifact_id": "art-mobile-web-pwa",
                "name": "MyCyberAI Mobile Web Companion",
                "type": "Mobile Web / PWA Assets",
                "location": "static/mobile/",
                "verified": False, "verification_status": "NOT_EVALUATED"
            },
            {
                "artifact_id": "art-sqlite-dbs",
                "name": "Local Model Registry & Knowledge Database Schemas",
                "type": "SQLite Databases",
                "location": "data/",
                "verified": False, "verification_status": "NOT_EVALUATED"
            }
        ]

    def build_manifest(self) -> ReleaseManifest:
        """Compile and validate full release manifest."""
        current_commit = self.orchestrator.get_current_commit_hash()
        phase_records = self.build_phase_records()
        security_findings = self.auditor.run_full_security_audit()
        deps = self.build_dependency_snapshot()
        artifacts = self.build_build_artifacts()

        # Fail-closed readiness decision rule:
        # Cannot be RELEASE_APPROVED if:
        # 1. Any phase is in FEATURE_BUILT rather than INTEGRATED/AUDITED.
        # 2. Critical or High security findings exist unmitigated.
        # 3. Independent audit by Max and sequential integration by Codex is pending.
        has_critical_findings = any(
            f.severity in ["CRITICAL", "HIGH"] and f.status == "CONFIRMED"
            for f in security_findings
        )
        has_unintegrated_phases = any(
            p.current_state in [ReleaseState.FEATURE_BUILT]
            for p in phase_records.values()
        )

        if has_critical_findings:
            decision = "BLOCKED: Unresolved critical or high security audit findings exist."
            is_approved = False
        elif has_unintegrated_phases:
            decision = (
                "HOLD: Sequential integration by Codex and independent audit by Max required. "
                "Feature phases 14-15 are FEATURE_BUILT and awaiting pipeline integration."
            )
            is_approved = False
        else:
            decision = "CANDIDATE_READY_FOR_FINAL_HUMAN_SIGN_OFF"
            is_approved = False  # Still requires explicit separate operator approval

        return ReleaseManifest(
            base_commit="37a071e",
            active_commit=current_commit,
            phase_records=phase_records,
            test_runs=self.orchestrator.run_history,
            security_findings=security_findings,
            dependency_versions=deps,
            build_artifacts=artifacts,
            rollback_inventory=self.rollback_mgr.rollback_history,
            readiness_decision=decision,
            is_release_approved=is_approved
        )
