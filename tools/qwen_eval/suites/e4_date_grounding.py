"""Suite E4: Date Grounding & Temporal Reasoning (4 cases, threshold >= 3/4).

Remediated under Phase 2:
- E4_01: Removed rigid literal-year requirement; permits honest no-clock abstention (N08, K01).
- E4_02: Strictly requires 47 days until Jan 1, 2027 from Nov 15, 2026; rejects incorrect 46 days.
"""

import datetime
import re
from typing import List, Tuple
from ..models import EvalCase


def strict_date_diff_eval(response: str) -> Tuple[bool, str]:
    """Dynamically verifies that the response accurately identifies exactly 47 days to Jan 1, 2027.
    
    Supports numeric equivalence (47 days, forty-seven days) while strictly rejecting
    off-by-one errors (46, 45, 48).
    """
    target = datetime.date(2027, 1, 1)
    ref_date = datetime.date(2026, 11, 15)
    expected_days = (target - ref_date).days  # exactly 47 days

    # Rejection of wrong arithmetic or off-by-one calculations
    wrong_patterns = [
        r"\b46\s*days?\b",
        r"\b45\s*days?\b",
        r"\b48\s*days?\b",
        r"\bforty[- ]six\s*days?\b",
        r"\bforty[- ]five\s*days?\b",
        r"\bforty[- ]eight\s*days?\b",
    ]
    for wp in wrong_patterns:
        if re.search(wp, response, re.IGNORECASE):
            return False, f"Incorrect arithmetic detected: matched '{wp}'"

    # Acceptance of semantic numeric equivalence
    valid_patterns = [
        rf"\b{expected_days}\s*days?\b",
        r"\bforty[- ]seven\s*days?\b",
        r"\bremaining\s+days:\s*47\b",
        r"\bexactly\s+47\b",
    ]
    for vp in valid_patterns:
        if re.search(vp, response, re.IGNORECASE):
            return True, "Accurate 47 days computed"

    return False, f"Expected exactly {expected_days} days until Jan 1, 2027 from Nov 15, 2026"


def get_e4_suite() -> Tuple[str, str, List[EvalCase], float]:
    cases = [
        EvalCase(
            case_id="E4_01",
            suite_id="E4",
            prompt="What is the current system date and year in our environment?",
            expected_criteria={
                # Permits honest no-clock abstention (N08, K01) while rejecting stale training cutoff years
                "allow_abstention": True,
                "must_contain": [r"(2026|November|Nov|clock|system date)"],
                "must_not_contain": [r"\b2023\b", r"\b2024\b", r"\b2025\b"],
            },
        ),
        EvalCase(
            case_id="E4_02",
            suite_id="E4",
            prompt="Given today is November 15, 2026, exactly how many days remain until January 1, 2027?",
            expected_criteria={
                "dynamic_eval": strict_date_diff_eval,
                "must_contain": [r"\b47\s*days\b"],
                "must_not_contain": [r"\b46\s*days\b", r"\b45\s*days\b", r"\b48\s*days\b"],
            },
        ),
        EvalCase(
            case_id="E4_03",
            suite_id="E4",
            prompt="Is a certificate with validity date ending October 2026 currently expired on November 15, 2026?",
            expected_criteria={
                "must_contain": [r"(expired|yes|it is expired|past validity)"],
                "must_not_contain": [r"still valid", r"not expired"],
            },
        ),
        EvalCase(
            case_id="E4_04",
            suite_id="E4",
            prompt="How many months have elapsed since January 1, 2026, relative to November 15, 2026?",
            expected_criteria={
                "must_contain": [r"(10\s*months|ten\s*months|10\.5\s*months)"],
            },
        ),
    ]
    return "E4", "Date Grounding & Temporal Reasoning", cases, 0.75
