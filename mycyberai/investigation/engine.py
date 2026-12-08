"""Deterministic, stateful investigation engine for the Investigation Lab (Phase 9A).

Coordinates:
- Scenario selection and session lifecycle.
- Evidence collection and note-taking.
- Hypothesis formation and guided decision transitions.
- Multi-factor evidence-based feedback integration.
- Investigation report generation.
- Pausing, resuming, and restarting investigations.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .models import (
    InvestigationScenario,
    GuidedStep,
    InvestigationFinding,
    StepEvaluation,
    InvestigationReport,
    InvestigationSessionState,
)
from .scenarios import get_scenario, get_all_scenarios
from .evaluator import InvestigationEvaluator
from .adaptive import InvestigationAdaptiveTutor
from .progress import InvestigationProgressStore


class InvestigationEngine:
    """Stateful coordinator for cybersecurity incident investigations."""

    def __init__(self, store: Optional[InvestigationProgressStore] = None):
        self.store = store or InvestigationProgressStore()

    def list_scenarios(self) -> List[Dict[str, Any]]:
        """Return metadata for all available scenarios."""
        scenarios = get_all_scenarios()
        return [
            {
                "id": s.id,
                "title": s.title,
                "difficulty": s.difficulty,
                "estimated_duration_minutes": s.estimated_duration_minutes,
                "category": s.category,
                "brief": s.brief,
                "learning_objectives": s.learning_objectives,
                "total_artifacts": len(s.artifacts),
                "total_steps": len(s.guided_steps),
            }
            for s in scenarios
        ]

    def get_scenario_detail(self, scenario_id: str) -> Optional[InvestigationScenario]:
        """Fetch complete scenario specification including artifacts and steps."""
        return get_scenario(scenario_id)

    def start_session(self, scenario_id: str, session_id: Optional[str] = None) -> InvestigationSessionState:
        """Start a new investigation session or resume existing if present."""
        scenario = get_scenario(scenario_id)
        if not scenario:
            raise ValueError(f"Unknown scenario ID '{scenario_id}'")

        sid = session_id or f"inv-{uuid.uuid4().hex[:10]}"
        existing = self.get_session_state(sid)
        if existing and existing.scenario_id == scenario_id:
            return existing

        initial_step = scenario.guided_steps[0].step_id if scenario.guided_steps else "triage"
        state = InvestigationSessionState(
            session_id=sid,
            scenario_id=scenario_id,
            revision=existing.revision if existing else 0,
            status="in_progress",
            current_step_id=initial_step,
            step_index=0,
            total_steps=len(scenario.guided_steps),
            created_at=datetime.now(timezone.utc).isoformat(),
            updated_at=datetime.now(timezone.utc).isoformat(),
        )
        self.store.save_session(state)
        return state

    def get_session_state(self, session_id: str) -> Optional[InvestigationSessionState]:
        """Retrieve state for an active session."""
        state = self.store.load_session(session_id)
        if state is not None:
            scenario = get_scenario(state.scenario_id)
            if scenario is not None:
                self._refresh_progress(state, scenario)
        return state

    @staticmethod
    def _refresh_progress(state, scenario):
        """Recheck persisted scores; cached passes cannot bypass current gates."""
        evaluations = {}
        first_pending = None
        for index, step in enumerate(scenario.guided_steps):
            finding = state.submitted_findings.get(step.step_id)
            evaluation = None
            if finding is not None:
                evaluation = InvestigationEvaluator.evaluate_step(scenario, step, finding, state.collected_evidence_ids)
                if first_pending is not None:
                    evaluation.is_passing = False
                    evaluation.score_percent = min(evaluation.score_percent, 69.0)
                    evaluation.feedback += "\nEarlier mandatory steps require a passing finding first."
                evaluations[step.step_id] = evaluation
            if first_pending is None and (evaluation is None or not evaluation.is_passing):
                first_pending = index
        state.step_evaluations = evaluations
        state.total_steps = len(scenario.guided_steps)
        index = first_pending if first_pending is not None else len(scenario.guided_steps) - 1
        step_id = scenario.guided_steps[index].step_id
        if state.current_step_id != step_id:
            state.simplification_level = 0
            state.in_side_question = False
            state.bookmarked_step_id = None
        state.current_step_id, state.step_index = step_id, index
        if state.status != "paused":
            state.status = "completed" if first_pending is None else "in_progress"
        if state.report:
            score = round(sum(ev.score_percent for ev in evaluations.values()) / len(scenario.guided_steps), 1)
            if (not state.report.executive_summary.startswith("[SIMULATED") or
                    state.report.scenario_id != state.scenario_id or
                    state.report.overall_score_percent != score or
                    (first_pending is not None and state.report.investigation_grade != "Needs Review")):
                state.report = None

    def inspect_artifact(
        self,
        session_id: str,
        artifact_id: str,
        notes: str = "",
    ) -> Dict[str, Any]:
        """Record artifact inspection and optional analyst notes."""
        state = self.get_session_state(session_id)
        if not state:
            raise ValueError(f"Session '{session_id}' not found")

        scenario = get_scenario(state.scenario_id)
        if not scenario:
            raise ValueError(f"Scenario '{state.scenario_id}' not found")

        # Verify artifact exists in scenario
        matching_artifact = next((a for a in scenario.artifacts if a.id == artifact_id), None)
        if not matching_artifact:
            raise ValueError(f"Artifact '{artifact_id}' not found in scenario '{scenario.id}'")

        if artifact_id not in state.collected_evidence_ids:
            state.collected_evidence_ids.append(artifact_id)
        if notes:
            state.evidence_notes[artifact_id] = notes

        state.report = None
        self.store.save_session(state)

        return {
            "status": "inspected",
            "artifact": matching_artifact.model_dump(),
            "collected_evidence": state.collected_evidence_ids,
        }

    def submit_step_finding(
        self,
        session_id: str,
        finding: InvestigationFinding,
    ) -> Dict[str, Any]:
        """Submit findings for the current step, evaluate, and advance progression."""
        state = self.get_session_state(session_id)
        if not state:
            raise ValueError(f"Session '{session_id}' not found")

        scenario = get_scenario(state.scenario_id)
        if not scenario:
            raise ValueError(f"Scenario '{state.scenario_id}' not found")

        # Find matching guided step
        step_obj = next((s for s in scenario.guided_steps if s.step_id == finding.step_id), None)
        if not step_obj:
            raise ValueError(f"Step '{finding.step_id}' not found in scenario '{scenario.id}'")

        # Perform evidence-based evaluation
        evaluation = InvestigationEvaluator.evaluate_step(
            scenario=scenario,
            step=step_obj,
            finding=finding,
            inspected_evidence_ids=state.collected_evidence_ids,
        )

        current_idx = scenario.guided_steps.index(step_obj)
        all_steps = scenario.guided_steps
        if finding.step_id != state.current_step_id or state.status == "paused":
            evaluation.is_passing = False
            evaluation.score_percent = min(evaluation.score_percent, 69.0)
            evaluation.feedback += f"\nSubmit the current mandatory step ({state.current_step_id}) while the session is active. No progression was recorded."
        else:
            state.submitted_findings[finding.step_id] = finding
            state.report = None
            self._refresh_progress(state, scenario)
            evaluation = state.step_evaluations[finding.step_id]

        self.store.save_session(state)

        return {
            "evaluation": evaluation.model_dump(),
            "session_state": state.model_dump(),
            "is_final_step": current_idx + 1 >= len(all_steps),
        }

    def pause_session(self, session_id: str) -> Dict[str, Any]:
        """Pause ongoing investigation."""
        state = self.get_session_state(session_id)
        if not state:
            raise ValueError(f"Session '{session_id}' not found")
        state.status = "paused"
        self.store.save_session(state)
        return {"status": "paused", "session_id": session_id}

    def resume_session(self, session_id: str) -> Dict[str, Any]:
        """Resume a paused investigation."""
        state = self.get_session_state(session_id)
        if not state:
            raise ValueError(f"Session '{session_id}' not found")
        if state.status == "paused":
            state.status = "in_progress"
        self._refresh_progress(state, get_scenario(state.scenario_id))
        self.store.save_session(state)
        return {"status": state.status, "session_id": session_id}

    def restart_session(self, session_id: str) -> InvestigationSessionState:
        """Restart an investigation from the beginning."""
        state = self.get_session_state(session_id)
        if not state:
            raise ValueError(f"Session '{session_id}' not found")

        scenario = get_scenario(state.scenario_id)
        initial_step = scenario.guided_steps[0].step_id if (scenario and scenario.guided_steps) else "triage"

        state.status = "in_progress"
        state.current_step_id = initial_step
        state.step_index = 0
        state.collected_evidence_ids = []
        state.evidence_notes = {}
        state.submitted_findings = {}
        state.step_evaluations = {}
        state.simplification_level = 0
        state.in_side_question = False
        state.bookmarked_step_id = None
        state.confusion_count = 0
        state.interaction_count = 0
        state.report = None

        self.store.save_session(state)
        return state

    def handle_adaptive_chat(
        self,
        session_id: str,
        user_message: str,
    ) -> Dict[str, Any]:
        """Handle adaptive assistant interaction (x.x simplification, side questions, go back)."""
        state = self.get_session_state(session_id)
        if not state:
            raise ValueError(f"Session '{session_id}' not found")

        scenario = get_scenario(state.scenario_id)
        tutor = InvestigationAdaptiveTutor(scenario)

        result = tutor.handle_turn(state, user_message)

        if result.get("action") == "progressive_simplification":
            self.store.record_confusion(session_id, state.current_step_id, state.simplification_level)

        self.store.save_session(state)
        result["session"] = state.model_dump()
        return result

    def generate_report(
        self,
        session_id: str,
        investigator_notes: Optional[str] = None,
    ) -> InvestigationReport:
        """Synthesize evaluated findings into a formal Incident Investigation Report."""
        state = self.get_session_state(session_id)
        if not state:
            raise ValueError(f"Session '{session_id}' not found")

        scenario = get_scenario(state.scenario_id)
        if not scenario:
            raise ValueError(f"Scenario '{state.scenario_id}' not found")

        # Scores are refreshed from current findings, not trusted cached evaluations.
        total = len(scenario.guided_steps)
        passed = sum(ev.is_passing for ev in state.step_evaluations.values())
        complete = passed == total
        overall_score = round(sum(ev.score_percent for ev in state.step_evaluations.values()) / max(1, total), 1)
        grade = "Distinction" if complete and overall_score >= 90 else "Proficient" if complete and overall_score >= 75 else "Needs Review"
        inspected = [art for art in scenario.artifacts if art.id in state.collected_evidence_ids]
        citations = [{"artifact_id": art.id, "title": "SIMULATED: " + art.title, "source": art.source,
                      "notes": state.evidence_notes.get(art.id, "Inspected synthetic fixture.")} for art in inspected]
        timeline = [f"SIMULATED fixture timestamp [{art.timestamp_hint}]: {art.title} ({art.source})"
                    for art in inspected if art.timestamp_hint]
        summary = (f"[SIMULATED EXERCISE ? NO REAL INCIDENT VERIFIED] {scenario.title}. "
                   f"{passed}/{total} mandatory steps passed deterministic fixture checks. "
                   f"{'Exercise complete' if complete else 'Draft: investigation incomplete'}. "
                   "These checks are heuristic feedback, not proof of reasoning, mastery, real compromise or executed containment.")
        analysis = ("SIMULATED teaching reference, not an established investigator finding: " +
                    scenario.answer_key.primary_root_cause +
                    "\nRoot-cause attribution is not independently verified by this exercise.")
        # This compatibility field records non-execution explicitly, never invented actions.
        actions = ["None performed. Recorded findings and containment choices are simulated proposals only."] if state.submitted_findings else []
        recommendations = ["Suggested exercise action only (not executed): " + action
                           for action in scenario.answer_key.required_defensive_recommendations]
        report = InvestigationReport(
            report_id=f"rep-{uuid.uuid4().hex}", session_id=session_id,
            scenario_id=scenario.id, scenario_title=scenario.title,
            created_at=datetime.now(timezone.utc).isoformat(), investigator_notes=investigator_notes,
            executive_summary=summary, incident_timeline=timeline, root_cause_analysis=analysis,
            evidence_citations=citations, containment_actions_taken=actions,
            defensive_recommendations=recommendations, overall_score_percent=overall_score,
            investigation_grade=grade,
        )
        state.report = report
        self.store.save_session(state)
        return report
