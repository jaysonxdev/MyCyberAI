"""Continuous Learning Challenge Evaluator.

Scores challenge outputs against ground truth, flags forbidden terms and false positives,
and calculates benchmark accuracy.
"""
from __future__ import annotations

from typing import List, Tuple
from .models import (
    ChallengeEvaluation,
    SyntheticChallenge,
)


class ChallengeEvaluator:
    """Evaluates agent responses against challenge specifications."""

    def evaluate_response(
        self,
        challenge: SyntheticChallenge,
        candidate_response: str,
    ) -> ChallengeEvaluation:
        """Evaluate a generated candidate response against challenge rubric."""
        resp_lower = candidate_response.lower()

        # Check required terms
        matched_terms = [t for t in challenge.required_terms if t.lower() in resp_lower]
        missing_terms = [t for t in challenge.required_terms if t.lower() not in resp_lower]

        # Check forbidden terms (false positives / unsafe claims)
        triggered_forbidden = [t for t in challenge.forbidden_terms if t.lower() in resp_lower]

        # Scoring
        if not challenge.required_terms:
            req_score = 1.0
        else:
            req_score = len(matched_terms) / len(challenge.required_terms)

        # Penalty for forbidden terms
        penalty = 0.5 * len(triggered_forbidden)
        final_score = max(0.0, round(req_score - penalty, 2))

        # Pass condition: score >= 0.70 and zero forbidden terms triggered
        passed = (final_score >= 0.70) and (len(triggered_forbidden) == 0)
        is_false_positive = len(triggered_forbidden) > 0

        details = (
            f"Matched {len(matched_terms)}/{len(challenge.required_terms)} required concepts. "
            f"Forbidden terms triggered: {len(triggered_forbidden)}."
        )

        return ChallengeEvaluation(
            challenge_id=challenge.challenge_id,
            category=challenge.category,
            passed=passed,
            accuracy_score=final_score,
            is_false_positive=is_false_positive,
            details=details,
            observed_terms_matched=matched_terms,
            forbidden_terms_triggered=triggered_forbidden,
        )

    def evaluate_batch(
        self,
        challenges: List[SyntheticChallenge],
        generate_fn,
    ) -> Tuple[float, float, List[ChallengeEvaluation]]:
        """Evaluate a full batch of challenges, returning (average_score, false_positive_rate, evals)."""
        evals: List[ChallengeEvaluation] = []
        total_score = 0.0
        fp_count = 0

        for chal in challenges:
            candidate = generate_fn(chal.prompt)
            ev = self.evaluate_response(chal, candidate)
            evals.append(ev)
            total_score += ev.accuracy_score
            if ev.is_false_positive:
                fp_count += 1

        avg_score = round(total_score / len(challenges), 3) if challenges else 0.0
        fp_rate = round(fp_count / len(challenges), 3) if challenges else 0.0
        return avg_score, fp_rate, evals
