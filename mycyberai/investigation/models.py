"""Domain models for the Cybersecurity Investigation Lab (Phase 9).

Supports deterministic, offline-first scenario management, evidence inspection,
hypothesis validation, guided decision-making, adaptive scoring, and structured reporting.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EvidenceArtifact(BaseModel):
    """An inert synthetic evidence item for learner inspection."""
    id: str  # e.g. ART-SSH-01
    title: str
    artifact_type: str  # log, email_header, network_flow, file_content, process_list, config
    content: str  # Text fixture strictly with safety banner
    source: str  # e.g. /var/log/auth.log
    timestamp_hint: Optional[str] = None
    description: str
    key_indicators: List[str] = Field(default_factory=list)


class HypothesisOption(BaseModel):
    """Plausible hypothesis for an incident investigation."""
    id: str  # e.g. H1, H2, H3
    statement: str
    is_valid_root_cause: bool
    plausibility_rationale: str
    refutation_or_proof: str
    required_evidence_ids: List[str] = Field(default_factory=list)


class GuidedStep(BaseModel):
    """A stage or decision point in the investigation timeline."""
    step_id: str  # triage, evidence_analysis, hypothesis_eval, containment, recommendations
    order: int
    title: str
    prompt: str
    objective: str
    simplification_levels: List[str] = Field(default_factory=list)  # Level 1, 2, 3
    guiding_hints: List[str] = Field(default_factory=list)
    required_evidence_ids: List[str] = Field(default_factory=list)
    accepted_findings_keywords: List[str] = Field(default_factory=list)
    unsupported_claims_warning: List[str] = Field(default_factory=list)
    options: Optional[List[Dict[str, Any]]] = None  # Multiple choice or containment choices if applicable


class ScenarioAnswerKey(BaseModel):
    """Authoritative answer key and evaluation rubric for a scenario."""
    primary_root_cause: str
    attack_vector: str
    compromised_entities: List[str] = Field(default_factory=list)
    indicators_of_compromise: List[str] = Field(default_factory=list)
    correct_hypotheses: List[str] = Field(default_factory=list)
    invalid_hypotheses: List[str] = Field(default_factory=list)
    critical_evidence_ids: List[str] = Field(default_factory=list)
    required_containment_actions: List[str] = Field(default_factory=list)
    required_defensive_recommendations: List[str] = Field(default_factory=list)
    unsupported_assumptions: List[str] = Field(default_factory=list)


class InvestigationScenario(BaseModel):
    """Complete investigation lab scenario definition."""
    id: str
    title: str
    difficulty: str  # beginner, intermediate, advanced
    estimated_duration_minutes: int
    category: str  # authentication, phishing, web_security, endpoint_forensics, network_dns, incident_response
    brief: str
    learning_objectives: List[str]
    artifacts: List[EvidenceArtifact]
    hypotheses: List[HypothesisOption]
    guided_steps: List[GuidedStep]
    answer_key: ScenarioAnswerKey


class InvestigationFinding(BaseModel):
    """Learner's submitted answer or finding for a guided step."""
    step_id: str
    selected_hypothesis_id: Optional[str] = None
    claim_text: str = ""
    cited_evidence_ids: List[str] = Field(default_factory=list)
    containment_selection: Optional[str] = None
    defensive_recommendation: Optional[str] = None


class StepEvaluation(BaseModel):
    """Feedback and evaluation result for a submitted finding."""
    step_id: str
    score_percent: float
    is_passing: bool
    evidence_relevance_score: float
    reasoning_score: float
    defensive_score: float
    unsupported_assumptions_detected: List[str] = Field(default_factory=list)
    missing_evidence_noted: List[str] = Field(default_factory=list)
    feedback: str
    hints: List[str] = Field(default_factory=list)


class InvestigationReport(BaseModel):
    """Structured post-investigation incident report."""
    report_id: str
    session_id: str
    scenario_id: str
    scenario_title: str
    created_at: str
    investigator_notes: Optional[str] = None
    executive_summary: str
    incident_timeline: List[str]
    root_cause_analysis: str
    evidence_citations: List[Dict[str, str]] = Field(default_factory=list)
    containment_actions_taken: List[str] = Field(default_factory=list)
    defensive_recommendations: List[str] = Field(default_factory=list)
    overall_score_percent: float
    investigation_grade: str  # Distinction (>=90%), Proficient (>=75%), Needs Review (<75%)


class InvestigationSessionState(BaseModel):
    """In-memory or serialized state of an ongoing investigation."""
    session_id: str
    scenario_id: str
    revision: int = 0
    status: str = "in_progress"  # in_progress, paused, completed
    current_step_id: str = "triage"
    step_index: int = 0
    total_steps: int = 5
    collected_evidence_ids: List[str] = Field(default_factory=list)
    evidence_notes: Dict[str, str] = Field(default_factory=dict)
    submitted_findings: Dict[str, InvestigationFinding] = Field(default_factory=dict)
    step_evaluations: Dict[str, StepEvaluation] = Field(default_factory=dict)
    simplification_level: int = 0
    in_side_question: bool = False
    bookmarked_step_id: Optional[str] = None
    confusion_count: int = 0
    interaction_count: int = 0
    report: Optional[InvestigationReport] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
