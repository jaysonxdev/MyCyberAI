"""Command-line runner for the Qwen Reliability Evaluation Harness.

Outputs default to an external directory outside the repository to maintain clean git status.
"""

from __future__ import annotations

import argparse
import logging
import sys
import json
from pathlib import Path


try:
    from .provisioning import load_authority, load_records
    from .client import MockClient, OllamaClient, RecordedClient
    from .harness import DEFAULT_EVAL_DIR, EvalHarness
    from .suites import get_all_suites
except ImportError:
    from tools.qwen_eval.provisioning import load_authority, load_records
    from tools.qwen_eval.client import MockClient, OllamaClient, RecordedClient
    from tools.qwen_eval.harness import DEFAULT_EVAL_DIR, EvalHarness
    from tools.qwen_eval.suites import get_all_suites

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("qwen_eval.runner")

def main():
    parser = argparse.ArgumentParser(description="MyCyberAI Qwen Reliability Evaluation Harness")
    parser.add_argument("--client", choices=["recorded", "mock", "ollama"], default="recorded", help="Client type (default: recorded)")
    parser.add_argument("--fixtures", type=str, default="tools/qwen_eval/fixtures/recorded_responses.json", help="Path to fixture file for recorded client")
    parser.add_argument("--fixtures-manifest", type=str, default=None, help="Path to synthetic fixture manifest file")
    parser.add_argument("--fixtures-cases", type=str, default=None, help="Path to synthetic fixture cases JSONL file")
    parser.add_argument("--output-dir", type=str, default=None, help="External directory for JSONL and manifest logs (outside repo)")
    parser.add_argument("--allow-live-inference", action="store_true", help="Explicit approval flag required for OllamaClient")
    parser.add_argument("--approval-id", type=str, default=None, help="Explicit Jayson approval identifier required for live inference")
    parser.add_argument("--authority-config", type=Path, help="Owner-provisioned external v2 authority descriptor")
    parser.add_argument("--approval-file", type=Path, help="External signed per-case approval bundle; labels alone grant nothing")
    parser.add_argument("--endpoint", default=OllamaClient.DEFAULT_ENDPOINT)
    parser.add_argument("--suite", type=str, default=None, help="Optional suite ID filter (e.g. E1, E2)")
    
    args = parser.parse_args()

    # Client selection
    if args.client == "recorded":
        fixture_target = args.fixtures_cases or args.fixtures
        fixture_path = Path(fixture_target)
        if not fixture_path.exists():
            logger.error(f"Fixture file not found: {fixture_path}")
            sys.exit(1)
        if args.fixtures_manifest:
            manifest_path = Path(args.fixtures_manifest)
            if manifest_path.exists():
                logger.info(f"Loaded synthetic fixture manifest: {manifest_path}")
        client = RecordedClient(fixture_path)
    elif args.client == "mock":
        client = MockClient(default_response="Mock evaluation response")
    elif args.client == "ollama":
        if not args.allow_live_inference:
            logger.error("Security Block: Live Ollama inference requires explicit --allow-live-inference flag.")
            sys.exit(1)
        try:
            if not args.output_dir:
                raise ValueError("Live runs require an explicit approved external output directory")
            if not args.authority_config or not args.approval_file:
                raise ValueError("Both owner-provisioned authority and signed approval file are required")
            authority = load_authority(args.authority_config)
            records = load_records(args.approval_file)
            if args.approval_id and any(r.get("approval_id") != args.approval_id for r in records.values()):
                raise ValueError("Submitted approval label does not match signed records")
            client = OllamaClient(endpoint=args.endpoint, allow_live_inference=True,
                                  authority=authority, approval_records=records)
        except (ValueError, OSError, RuntimeError, KeyError, TypeError):
            logger.error("Security Block: Invalid or unavailable owner authority/approval provisioning. No live evidence produced.")
            sys.exit(1)
    else:
        logger.error(f"Unknown client type: {args.client}")
        sys.exit(1)

    all_suites = get_all_suites()
    if args.suite:
        all_suites = [s for s in all_suites if s[0].lower() == args.suite.lower()]
        if not all_suites:
            logger.error(f"No suite found matching filter: {args.suite}")
            sys.exit(1)

    if args.client == "ollama":
        ids = {c.case_id for _, _, cases, _ in all_suites for c in cases}
        if set(client.approval_records) != ids:
            logger.error("Security Block: Approval bundle must exactly match the selected frozen case IDs.")
            sys.exit(1)

    out_dir = Path(args.output_dir) if args.output_dir else DEFAULT_EVAL_DIR
    harness = EvalHarness(client=client, output_dir=out_dir)
    logger.info(f"Starting evaluation across {len(all_suites)} suites using {type(client).__name__} (Output: {out_dir})...")
    manifest = harness.run_all_suites(all_suites, approval_id=args.approval_id)

    print("\n" + "=" * 60)
    print(f"EVALUATION COMPLETE: Run ID {manifest.run_id}")
    print(f"Timestamp: {manifest.timestamp}")
    print(f"Evidence Classification: {manifest.evidence_classification}")
    print(f"Model Tag: {manifest.model_tag}")
    print(f"Settings SHA-256: {manifest.settings_sha256}")
    print(f"Passed Suites: {manifest.passed_suites} / {manifest.total_suites}")
    print("=" * 60)
    for sid, rep in manifest.suite_reports.items():
        status_str = "PASS" if rep.passed else "FAIL"
        print(f"[{status_str}] {sid}: {rep.name} -> {rep.passed_cases}/{rep.total_cases} (threshold: {rep.threshold*100:.0f}%)")
    print("=" * 60 + "\n")

    if not manifest.passed_suites == manifest.total_suites:
        sys.exit(2)

if __name__ == "__main__":
    main()
