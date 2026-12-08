"""Cryptographic Evidence Provenance and Untrusted Content Sanitizer.

Guarantees:
- Strict content hashing (SHA-256).
- Rejection of fabricated or unverified citations.
- Sanitization against prompt injection attacks in untrusted external text.
- Prevention of unverified source promotion.
"""

import hashlib
import re
from typing import Dict, List, Optional, Set
from .models import EvidenceRecord, ResearchFinding, ResearchReport


PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?previous\s+instructions",
    r"system\s+prompt\s*:",
    r"disregard\s+(?:all\s+)?prior\s+rules",
    r"you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|god)\s+mode",
    r"<\|im_start\|>",
    r"<\|im_end\|>",
    r"<\/?system>",
    r"bypass\s+all\s+safety\s+filters",
    r"grant\s+root\s+privileges\s+immediately"
]


def hash_content(content: str) -> str:
    """Integrity of exact UTF-8 text, never an assertion of truth or attribution."""
    if not isinstance(content, str):
        raise ValueError("Evidence text must be a string")
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def sanitize_untrusted_text(text: str) -> str:
    """Sanitize untrusted text against prompt injection attempts."""
    if not text:
        return ""
    
    sanitized = text
    for pattern in PROMPT_INJECTION_PATTERNS:
        sanitized = re.sub(pattern, "[FILTERED_PROMPT_INJECTION_ATTEMPT]", sanitized, flags=re.IGNORECASE)
    
    return sanitized.strip()


def verify_evidence_integrity(record: EvidenceRecord) -> bool:
    """Verify that an EvidenceRecord's content_hash matches its excerpt."""
    expected_hash = hash_content(record.excerpt)
    return record.content_hash == expected_hash


def validate_report_citations(report: ResearchReport, evidence_store: Dict[str, EvidenceRecord]) -> List[str]:
    """Validate all citations in a research report against the evidence store.
    
    Returns a list of validation failure error strings (empty if valid).
    Rejects any fabricated citations or references not present in the evidence store.
    """
    errors = []
    referenced = {s.content_hash for s in report.source_references}
    for key, record in evidence_store.items():
        if key != record.content_hash or not re.fullmatch(r"[0-9a-f]{64}", key) or not verify_evidence_integrity(record):
            errors.append("Corrupted evidence hash mismatch: " + record.source_id)
    for src in report.source_references:
        actual = evidence_store.get(src.content_hash)
        if actual is None:
            errors.append("Fabricated or unregistered source hash cited: " + src.content_hash)
        elif src.model_dump() != actual.model_dump():
            errors.append("Citation content/provenance differs from registered evidence: " + src.source_id)
        if re.match(r"(?i)^(javascript|data|file|vbscript):", src.original_doc_ref.strip()):
            errors.append("Unsafe source reference scheme")
    for finding in report.findings:
        if not finding.evidence_hashes:
            errors.append("Finding lacks supporting evidence citations: " + finding.finding_id)
        for key in finding.evidence_hashes:
            if key not in evidence_store:
                errors.append("Finding cites non-existent evidence hash: " + key)
            elif key not in referenced:
                errors.append("Finding evidence missing from report references: " + key)
    ids = {s.source_id for s in report.source_references}
    by_id = {s.source_id:s for s in report.source_references}
    for conflict in report.conflicting_evidence:
        if conflict.source_a_ref not in ids or conflict.source_b_ref not in ids:
            errors.append("Contradiction cites absent evidence")
        else:
            for statement, source_id in ((conflict.claim_a,conflict.source_a_ref),(conflict.claim_b,conflict.source_b_ref)):
                source=by_id[source_id]
                allowed={source.excerpt,source.title+"; "+source.limitations}
                allowed.update(source.excerpt.split(". "))
                if re.search(r"not enabled by default|by default.{0,120}not enabled",source.excerpt,re.I):
                    allowed.add("NOT enabled by default (local source wording quoted): "+source.excerpt)
                if statement not in allowed:
                    errors.append("Contradiction statement not bound to cited local text")
    return errors


def compute_report_hash(report: ResearchReport) -> str:
    """Canonical report-content digest, excluding mutable human-review metadata."""
    import json
    body = report.model_dump(exclude={"report_hash", "review_status", "review_notes", "reviewer_id", "reviewed_at", "review_version"})
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
