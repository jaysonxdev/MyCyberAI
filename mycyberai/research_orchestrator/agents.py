"""Narrowly Scoped Research Agents and Analytical Components.

Operating under shared resource budgets, strict provenance validation,
and deterministic offline processing. No arbitrary tool execution.
"""

from typing import Dict, List, Optional, Tuple
import uuid
import re
import datetime
from .models import (
    ResearchPlan, EvidenceRecord, ResearchFinding, ContradictionRecord,
    ResearchReport, HumanReviewStatus, EvidenceConfidence, SourceType
)
from .sources import search_sources, get_all_approved_sources
from .provenance import (
    hash_content, sanitize_untrusted_text, validate_report_citations,
    compute_report_hash
)


class ResearchPlannerAgent:
    """Decomposes a research question into a bounded plan and source candidates."""

    def plan(self, question: str, max_sources: int = 5, timeout_sec: int = 60) -> ResearchPlan:
        clean_q = sanitize_untrusted_text(question)
        if not clean_q or len(clean_q) < 5:
            clean_q = "General Cybersecurity Vulnerability Analysis"

        stages = [
            "1. Scoping & Threat Modeling",
            "2. Local Evidence Retrieval & Provenance Verification",
            "3. Technical Claims Analysis & Contradiction Detection",
            "4. Draft Report Synthesis & Independent Integrity Validation",
            "5. Human Authorization & Review Gate"
        ]

        candidate_sources = search_sources(clean_q, max_results=max_sources)
        approved_source_ids = [s.source_id for s in candidate_sources]

        return ResearchPlan(
            research_question=clean_q,
            stages=stages,
            approved_sources=approved_source_ids,
            max_sources=max_sources,
            timeout_seconds=timeout_sec
        )


class EvidenceExtractorAgent:
    """Retrieves, sanitizes, and indexes evidence strictly from approved local sources."""

    def extract(self, plan: ResearchPlan) -> Dict[str, EvidenceRecord]:
        """Extract evidence matching the plan. Returns map of content_hash -> EvidenceRecord."""
        if not 1 <= plan.max_sources <= 10:
            raise ValueError("Source budget must be 1..10")
        candidates = search_sources(plan.research_question, max_results=plan.max_sources)
        named = {s.source_id for s in candidates}
        candidates += [s for s in get_all_approved_sources() if s.source_id in plan.approved_sources and s.source_id not in named]
        evidence_store = {}
        for source in candidates[:plan.max_sources]:
            if source.content_hash in evidence_store and evidence_store[source.content_hash].source_id != source.source_id:
                raise ValueError("Ambiguous evidence identity for one digest")
            evidence_store[source.content_hash] = source.model_copy(deep=True)
        return evidence_store


class ContradictionDetectorAgent:
    """Identifies discrepancies, differing vendor/researcher claims, or version conflicts."""

    def detect(self, evidence_list: List[EvidenceRecord]) -> List[ContradictionRecord]:
        contradictions = []
        for i, a in enumerate(evidence_list):
            entities = set(re.findall(r"CVE-\d{4}-\d{4,}", a.excerpt, re.I))
            for b in evidence_list[i+1:]:
                if a.excerpt == b.excerpt or not entities.intersection(re.findall(r"CVE-\d{4}-\d{4,}", b.excerpt, re.I)):
                    continue
                if bool(re.search(r"not enabled by default|by default.{0,120}not enabled", a.excerpt, re.I)) != bool(re.search(r"not enabled by default|by default.{0,120}not enabled", b.excerpt, re.I)):
                    broad, qualified = (b,a) if re.search(r'not enabled by default|by default.{0,120}not enabled', a.excerpt, re.I) else (a,b)
                    if not re.search(r"affected|affects|service|role|installation|exposure", broad.excerpt, re.I):
                        continue
                    contradictions.append(ContradictionRecord(topic='Scope qualification '+', '.join(sorted(entities)), claim_a=broad.excerpt, source_a_ref=broad.source_id, claim_b="NOT enabled by default (local source wording quoted): "+qualified.excerpt, source_b_ref=qualified.source_id, resolution_or_uncertainty='Potential scope difference, not proof of a contradiction. Both local statements require source review.'))
            if 'ntlm' in a.excerpt.lower() and re.search(r'remote code execution|\brce\b', a.title+' '+a.excerpt+' '+a.limitations, re.I):
                sentences = a.excerpt.split('. ')
                ntlm = next(x for x in sentences if 'ntlm' in x.lower())
                contradictions.append(ContradictionRecord(topic='Classification/mechanism nuance '+', '.join(sorted(entities)), claim_a=a.title+"; "+a.limitations, source_a_ref=a.source_id, claim_b=ntlm, source_b_ref=a.source_id, resolution_or_uncertainty='One local record describes classification and mechanism; these are not necessarily inconsistent. No absent source is inferred.'))
        return contradictions


class TechnicalAnalystAgent:
    """Evaluates extracted evidence to formulate backed technical findings."""

    def analyze(self, question: str, evidence_list: List[EvidenceRecord]) -> List[ResearchFinding]:
        findings: List[ResearchFinding] = []
        f_idx = 1

        for ev in evidence_list:
            # Map evidence to analytical findings
            if ev.source_type == SourceType.SYNTHETIC_FIXTURE:
                conf = EvidenceConfidence.SIMULATION
                uncertainty = "Finding is based on inert synthetic simulation fixtures; requires empirical verification before production generalization."
            else:
                conf = EvidenceConfidence.UNVERIFIED_HYPOTHESIS
                uncertainty = "Quotation/summarization of unverified local source text. No retrieved authority or factual confirmation is established by its label or digest."

            # Summarize main claim from excerpt
            sentences = ev.excerpt.split(". ")
            main_claim = sentences[0] if sentences else ev.title

            findings.append(ResearchFinding(
                finding_id=f"FIND-{f_idx:03d}",
                claim_kind="SIMULATION" if ev.source_type == SourceType.SYNTHETIC_FIXTURE else "LOCAL_SOURCE_QUOTATION",
                claim=f"[{ev.source_id}] {main_claim}",
                confidence=conf,
                evidence_hashes=[ev.content_hash],
                reasoning=f"Derived from {ev.title} via {ev.extraction_method}.",
                uncertainty_notes=uncertainty
            ))
            f_idx += 1

        return findings


class ReportDrafterAgent:
    """Compiles findings, contradictions, and evidence into a structured research report."""

    def draft(
        self,
        job_id: str,
        question: str,
        findings: List[ResearchFinding],
        evidence_list: List[EvidenceRecord],
        contradictions: List[ContradictionRecord]
    ) -> ResearchReport:
        has_synthetic = any(e.source_type == SourceType.SYNTHETIC_FIXTURE for e in evidence_list)

        summary_lines = [
            f"Autonomous cybersecurity research synthesis for objective: '{question}'.",
            f"Total evidence records inspected: {len(evidence_list)}.",
            f"Key findings formulated: {len(findings)}.",
            f"Contradictions or technical uncertainties identified: {len(contradictions)}.",
            "Digests identify local text integrity only; source truth and external attribution remain unverified."
        ]
        if has_synthetic:
            summary_lines.append("Notice: Some evidence stems from inert synthetic fixtures clearly distinguished from live advisories.")

        exec_summary = " ".join(summary_lines)

        limitations = (
            "Research conducted in a strictly offline-first sandbox without external scanning or live system probing. "
            "Findings reflect indexed local CVE caches, vendor bulletins, and synthetic simulation models. "
            "Independent human review and approval are required prior to external publication or operational implementation."
        )

        followups = [
            "What specific host configuration flags or prerequisites are necessary to reproduce these attack vectors in an isolated lab?",
            "What automated detection rules (Sigma, YARA, Snort) are officially published to monitor these behaviors?",
            "How do these findings impact defense-in-depth posture on non-default operating system installations?"
        ]

        return ResearchReport(
            job_id=job_id,
            research_objective=question,
            executive_summary=exec_summary,
            findings=findings,
            source_references=evidence_list,
            conflicting_evidence=contradictions,
            confidence_and_limitations=limitations,
            recommended_followups=followups,
            review_status=HumanReviewStatus.PENDING_REVIEW,
            is_synthetic=has_synthetic
        )


class IndependentValidatorAgent:
    """Validates draft report integrity, rejects fabricated citations, and computes report hash."""

    def validate(self, report: ResearchReport, evidence_store: Dict[str, EvidenceRecord]) -> ResearchReport:
        errors = validate_report_citations(report, evidence_store)
        if errors:
            raise ValueError(f"Report validation failed with {len(errors)} provenance errors:\n" + "\n".join(errors))

        for finding in report.findings:
            if finding.confidence == EvidenceConfidence.CONFIRMED_FACT:
                raise ValueError("No attributable retrieved-source verification is available in this offline pipeline")
            if finding.confidence != EvidenceConfidence.SIMULATION and all(evidence_store[h].source_type == SourceType.SYNTHETIC_FIXTURE for h in finding.evidence_hashes):
                raise ValueError("Synthetic evidence cannot establish external facts")

        # Compute deterministic cryptographic hash
        report.report_hash = compute_report_hash(report)
        report.review_status = HumanReviewStatus.PENDING_REVIEW
        return report
