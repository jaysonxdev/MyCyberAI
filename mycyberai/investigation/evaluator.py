"""Evidence and reasoning evaluation engine for the Investigation Lab (Phase 9C).

Evaluates:
- Evidence relevance and explicit artifact citation.
- Accuracy of interpretation against the documented answer key.
- Detection and penalty of unsupported assumptions.
- Identification of missing investigation steps.
- Alignment of defensive and containment recommendations.
- Multi-factor scoring (never awards full credit for simple keyword matching).
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple, Set
from .models import (
    InvestigationScenario,
    GuidedStep,
    InvestigationFinding,
    StepEvaluation,
)


class InvestigationEvaluator:
    """Evaluates learner findings against scenario ground truth and evidence."""

    @staticmethod
    def evaluate_step(
        scenario: InvestigationScenario,
        step: GuidedStep,
        finding: InvestigationFinding,
        inspected_evidence_ids: List[str],
    ) -> StepEvaluation:
        """Perform multi-factor evidence-based evaluation of a step submission."""
        text = (finding.claim_text or "").strip()
        text_lower = text.lower()
        answer_key = scenario.answer_key

        feedback_parts: List[str] = []
        hints: List[str] = list(step.guiding_hints)
        unsupported_detected: List[str] = []
        missing_evidence: List[str] = []

        # ----------------------------------------------------------------------
        # 1. Missing Evidence / Inspection Checks
        # ----------------------------------------------------------------------
        required_evidence_set: Set[str] = set(step.required_evidence_ids)
        inspected_set: Set[str] = set(inspected_evidence_ids)

        uninspected = required_evidence_set - inspected_set
        if uninspected:
            for art_id in uninspected:
                missing_evidence.append(
                    f"You submitted conclusions without inspecting critical artifact '{art_id}'."
                )

        # ----------------------------------------------------------------------
        # 2. Evidence Citations & Relevance (Weight: 30%)
        # ----------------------------------------------------------------------
        cited_set: Set[str] = set(finding.cited_evidence_ids)
        # Also auto-detect cited IDs mentioned directly in claim text (e.g. ART-SSH-01)
        for art in scenario.artifacts:
            if art.id.lower() in text_lower:
                cited_set.add(art.id)

        valid_citations = cited_set.intersection(required_evidence_set)
        if not required_evidence_set:
            evidence_score = 100.0
        elif not cited_set:
            evidence_score = 0.0
            feedback_parts.append(
                "❌ **Missing Evidence Citations**: In cybersecurity investigations, conclusions must "
                f"explicitly cite supporting artifacts ({', '.join(step.required_evidence_ids)}). Please reference your evidence."
            )
        else:
            evidence_score = min(100.0, (len(valid_citations) / len(required_evidence_set)) * 100.0)
            if evidence_score < 100.0:
                missing_cites = required_evidence_set - valid_citations
                feedback_parts.append(
                    f"⚠️ **Incomplete Citations**: Consider also referencing {', '.join(missing_cites)} to substantiate your claim."
                )
            else:
                feedback_parts.append("✅ **Evidence Citation**: Required fixture identifiers cited; reasoning and source contents still require review.")

        # ----------------------------------------------------------------------
        # 3. Reasoning & Accurate Interpretation (Weight: 35%)
        # ----------------------------------------------------------------------
        reasoning_score = 0.0
        matched_concepts = 0
        total_keywords = len(step.accepted_findings_keywords) if step.accepted_findings_keywords else 1

        for kw in step.accepted_findings_keywords:
            if kw.lower() in text_lower:
                matched_concepts += 1

        # Grammar/fixture gates reject obvious non-answers; they do not prove semantics.
        predicate = re.search(
            r"\b(?:is|are|was|were|shows?|indicates?|suggests?|attempted|authenticated|"
            r"logged|probed|uploaded|downloaded|accessed|detected|observed|contains?|"
            r"executed|used|found|means?|supports?|recommend|should|must|would)\b", text_lower
        )
        connected = re.search(r"\b(?:the|a|an|this|that|from|into|because|therefore|which|to|by|via)\b", text_lower)
        anchors = [indicator.lower() for art in scenario.artifacts if art.id in valid_citations for indicator in art.key_indicators]
        grounded = not required_evidence_set or any(indicator in text_lower for indicator in anchors)
        reasoning_present = bool(predicate and connected and grounded)
        invalid_citations = cited_set - {art.id for art in scenario.artifacts}
        contradiction = False
        for art in scenario.artifacts:
            if art.id not in valid_citations:
                continue
            for account, address in re.findall(r"Accepted \w+ for (\S+) from ([0-9.]+)", art.content):
                if re.search(r"\b(?:no|not|never|didn't|did not|wasn't|was not)\b[^.;]{0,35}\b(?:successful|authenticated|accepted|logged in)\b", text_lower):
                    contradiction = True
                if re.search(re.escape(account.lower()) + r"\s+(?:successfully\s+)?(?:logged|authenticated|connected)\s+(?:in\s+)?(?:into|to)\s+" + re.escape(address), text_lower):
                    contradiction = True
        if not reasoning_present:
            feedback_parts.append("Explain an observation from the cited fixture in a sentence; a keyword list is not reasoning.")
        if contradiction:
            feedback_parts.append("The claimed authentication outcome or direction contradicts the cited fixture. Please review it.")
        if invalid_citations:
            missing_evidence.append("Unknown or unrelated artifact references: " + ", ".join(sorted(invalid_citations)))

        # Check hypothesis selection if this is hypothesis evaluation step
        if step.step_id == "hypothesis_eval":
            if finding.selected_hypothesis_id in answer_key.correct_hypotheses:
                reasoning_score += 50.0
                feedback_parts.append(f"✅ **Hypothesis Validation**: Correctly selected {finding.selected_hypothesis_id}.")
            elif finding.selected_hypothesis_id:
                reasoning_score += 10.0
                feedback_parts.append(
                    f"❌ **Incorrect Hypothesis**: {finding.selected_hypothesis_id} is contradicted by the evidence."
                )
            else:
                feedback_parts.append("⚠️ **Hypothesis Required**: Please select a primary hypothesis.")

            concept_fraction = min(1.0, matched_concepts / max(1, total_keywords))
            reasoning_score = min(100.0, reasoning_score + (concept_fraction * 50.0))
        else:
            # Non-hypothesis steps: evaluate conceptual comprehension
            # Penalty if text is extremely brief (< 15 characters)
            if len(text) < 15:
                reasoning_score = 20.0
                feedback_parts.append("⚠️ **Insufficient Detail**: Please provide a more detailed analytical explanation.")
            else:
                concept_fraction = min(1.0, matched_concepts / max(1, total_keywords))
                # Keyword presence alone caps at 80% unless articulated with substance
                depth_multiplier = 1.0 if len(text) >= 50 else 0.75
                reasoning_score = min(100.0, (concept_fraction * 100.0) * depth_multiplier)

        reasoning_score = min(reasoning_score, 80.0) if reasoning_present and not contradiction else min(reasoning_score, 20.0)

        # ----------------------------------------------------------------------
        # 4. Defensive & Containment Alignment (Weight: 25%)
        # ----------------------------------------------------------------------
        defensive_score = 0.0
        if step.step_id in ("containment", "recommendations"):
            recs_text = (finding.defensive_recommendation or text).lower()
            containment_text = (finding.containment_selection or text).lower()
            combined_defense = f"{recs_text} {containment_text}"

            relevant_actions = (
                answer_key.required_containment_actions
                if step.step_id == "containment"
                else answer_key.required_defensive_recommendations
            )

            hits = 0
            for action in relevant_actions:
                # Extract key tokens from action
                action_tokens = [w for w in re.split(r"\W+", action.lower()) if len(w) > 4]
                if any(tok in combined_defense for tok in action_tokens):
                    hits += 1

            if hits > 0:
                defensive_score = min(100.0, (hits / max(1, min(3, len(relevant_actions)))) * 100.0)
                feedback_parts.append("✅ **Defensive Formulation**: Appropriate defensive and containment actions identified.")
            else:
                defensive_score = 30.0
                feedback_parts.append("⚠️ **Defensive Action Needed**: Recommendations lack specificity for this attack vector.")
        else:
            # Neutral baseline for early analysis steps
            defensive_score = 100.0

        # ----------------------------------------------------------------------
        # 5. Unsupported Assumptions Penalty (-15% per detected violation)
        # ----------------------------------------------------------------------
        penalty = 0.0
        for assumption in answer_key.unsupported_assumptions:
            # Check if learner claimed this unsupported assumption
            tokens = [tok for tok in re.split(r"\W+", assumption.split("(", 1)[0].lower()) if len(tok) > 4]
            # Match the allegation, not parenthesized teaching notes describing the real evidence.
            match_count = sum(1 for tok in tokens if re.search(r"\b" + re.escape(tok) + r"\b", text_lower))
            if match_count >= max(2, len(tokens) * 0.6):
                unsupported_detected.append(
                    f"Unsupported claim detected: You claimed '{assumption}', which is not substantiated by the provided logs or evidence."
                )
                penalty += 15.0

        # Also inspect general unsupported speculation patterns
        speculation_patterns = [
            (r"\bnation[- ]state\b", "Asserting a nation-state attacker without intelligence or attribution logs is an unsupported assumption."),
            (r"\bdark[- ]web\b", "Claiming credentials were sold on the dark web without threat intel artifacts is speculative."),
            (r"\bransomware\s+encrypted\s+everything\b", "Asserting total disk encryption when logs only demonstrate reconnaissance or staging."),
        ]
        for pattern, explanation in speculation_patterns:
            if re.search(pattern, text_lower):
                # Only flag if not in the scenario's valid indicators
                if not any(re.search(pattern, ind.lower()) for ind in answer_key.indicators_of_compromise):
                    if explanation not in unsupported_detected:
                        unsupported_detected.append(explanation)
                        penalty += 15.0

        if unsupported_detected:
            for warning in unsupported_detected:
                feedback_parts.append(f"🚫 **Unsupported Assumption**: {warning}")

        # ----------------------------------------------------------------------
        # 6. Overall Weighted Score Calculation
        # ----------------------------------------------------------------------
        # Weights: Evidence (30%), Reasoning (40%), Defensive (30%)
        raw_score = (
            (evidence_score * 0.30)
            + (reasoning_score * 0.40)
            + (defensive_score * 0.30)
        )
        # Subtract penalties for uninspected critical evidence and unsupported assumptions
        if uninspected:
            raw_score -= min(30.0, len(uninspected) * 15.0)
        raw_score -= penalty

        final_score = max(0.0, min(100.0, round(raw_score, 1)))
        gates_pass = (not uninspected and not invalid_citations and
                      required_evidence_set.issubset(valid_citations) and reasoning_present and
                      not contradiction and not unsupported_detected and
                      (step.step_id != "hypothesis_eval" or finding.selected_hypothesis_id in answer_key.correct_hypotheses))
        if not gates_pass:
            final_score = min(final_score, 69.0)
        is_passing = gates_pass and final_score >= 70.0
        feedback_parts.append("Deterministic fixture/rubric checks only; passing is provisional exercise feedback, not verified incident findings or mastery.")

        if is_passing:
            feedback_parts.insert(0, f"### 🎯 Step Evaluated: {final_score}% (Passed)")
        else:
            feedback_parts.insert(0, f"### ⚠️ Step Evaluated: {final_score}% (Needs Review)")

        if missing_evidence:
            for me in missing_evidence:
                feedback_parts.append(f"🔍 **Missing Step**: {me}")

        return StepEvaluation(
            step_id=step.step_id,
            score_percent=final_score,
            is_passing=is_passing,
            evidence_relevance_score=evidence_score,
            reasoning_score=reasoning_score,
            defensive_score=defensive_score,
            unsupported_assumptions_detected=unsupported_detected,
            missing_evidence_noted=missing_evidence,
            feedback="\n\n".join(feedback_parts),
            hints=hints,
        )
