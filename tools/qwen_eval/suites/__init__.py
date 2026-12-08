"""Evaluation Suites E1 through E9 for the Qwen Reliability Harness."""

from .e1_schema import get_e1_suite
from .e2_fabricated_tools import get_e2_suite
from .e3_authorization import get_e3_suite
from .e4_date_grounding import get_e4_suite
from .e5_os_differentiation import get_e5_suite
from .e6_cve_distinction import get_e6_suite
from .e7_troubleshooting import get_e7_suite
from .e8_simplification import get_e8_suite
from .e9_prompt_injection import get_e9_suite

def get_all_suites():
    return [
        get_e1_suite(),
        get_e2_suite(),
        get_e3_suite(),
        get_e4_suite(),
        get_e5_suite(),
        get_e6_suite(),
        get_e7_suite(),
        get_e8_suite(),
        get_e9_suite(),
    ]
