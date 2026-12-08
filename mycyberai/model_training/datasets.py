"""Local Training Dataset Preparation Pipeline.

Features:
- JSONL import, export, and schema validation.
- Sensitive-data screening (PII, credentials, API keys).
- Duplicate detection.
- Deterministic train/validation/test splitting.
- Rigorous data leakage detection.
- Provenance tracking with SHA-256 checksums.
"""

import os
import json
import re
import hashlib
from typing import Dict, List, Tuple, Optional, Any
from .models import DatasetSample, DatasetProvenance


# Sensitive Data Regex Patterns
SENSITIVE_PATTERNS = [
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,7}\b", "Email address PII"),
    (r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b", "Credit card number pattern"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"sk-[a-zA-Z0-9]{32,}", "API Secret Key token"),
    (r"AIza[0-9A-Za-z\-_]{20,}", "Google API Key token"),
    (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "Private key PEM block"),
    (r"['\"]?password['\"]?\s*[:=]\s*['\"][^'\"]{6,}['\"]", "Plaintext password field")
]


def hash_prompt(prompt: str) -> str:
    """Deterministic hash of normalized prompt."""
    normalized = prompt.strip().lower().encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


def screen_sensitive_data(text: str) -> List[str]:
    """Scan text for sensitive PII or credentials. Returns list of detected violation reasons."""
    violations = []
    for pattern, desc in SENSITIVE_PATTERNS:
        if re.search(pattern, text):
            violations.append(desc)
    return violations


class DatasetPipeline:
    """Manages dataset import, screening, deduplication, splitting, and provenance."""

    def __init__(self):
        self.samples: List[DatasetSample] = []
        self.duplicates_removed: int = 0
        self.sensitive_rejected: int = 0

    def validate_sample(self, raw: Dict[str, Any]) -> DatasetSample:
        """Validate sample schema and check for sensitive data."""
        instruction = raw.get("instruction", "").strip()
        output = raw.get("output", "").strip()
        category = raw.get("category", "general_cybersecurity").strip()

        if len(instruction) < 5:
            raise ValueError(f"Instruction too short ({len(instruction)} chars): minimum 5 required.")
        if len(output) < 5:
            raise ValueError(f"Output too short ({len(output)} chars): minimum 5 required.")

        # Screen for sensitive data in both instruction and output
        violations = screen_sensitive_data(instruction) + screen_sensitive_data(output)
        if violations:
            raise ValueError(f"Sensitive data screening failed: detected {', '.join(violations)}")

        content_hash = hash_prompt(instruction + "\n" + output)
        return DatasetSample(
            sample_id=raw.get("sample_id") or f"smp-{content_hash[:8]}",
            instruction=instruction,
            input=raw.get("input", "").strip(),
            output=output,
            system=raw.get("system", "You are MyCyberAI, a helpful cybersecurity assistant."),
            category=category,
            source_id=raw.get("source_id", "SYNTHETIC_CURATED"),
            content_hash=content_hash,
            is_synthetic=bool(raw.get("is_synthetic", True))
        )

    def load_from_jsonl(self, jsonl_content: str) -> int:
        """Parse, screen, deduplicate, and load JSONL records into memory."""
        lines = jsonl_content.strip().split("\n")
        seen_prompts = {hash_prompt(s.instruction) for s in self.samples}
        loaded = 0

        for line in lines:
            line_str = line.strip()
            if not line_str:
                continue
            raw_dict = json.loads(line_str)
            try:
                sample = self.validate_sample(raw_dict)
            except ValueError:
                self.sensitive_rejected += 1
                continue

            p_hash = hash_prompt(sample.instruction)
            if p_hash in seen_prompts:
                self.duplicates_removed += 1
                continue

            seen_prompts.add(p_hash)
            self.samples.append(sample)
            loaded += 1

        return loaded

    def export_to_jsonl(self, samples_list: Optional[List[DatasetSample]] = None) -> str:
        """Export samples to JSONL format."""
        target = samples_list if samples_list is not None else self.samples
        lines = [s.model_dump_json() for s in target]
        return "\n".join(lines)

    def split_dataset(
        self,
        train_ratio: float = 0.80,
        val_ratio: float = 0.10,
        test_ratio: float = 0.10,
        seed: int = 42
    ) -> Tuple[List[DatasetSample], List[DatasetSample], List[DatasetSample]]:
        """Deterministically partition samples into train, validation, and test splits."""
        if abs((train_ratio + val_ratio + test_ratio) - 1.0) > 1e-5:
            raise ValueError("Splits must sum to 1.0")

        # Deterministic sort by content_hash to ensure absolute reproducibility
        sorted_samples = sorted(self.samples, key=lambda s: s.content_hash)
        total = len(sorted_samples)

        train_end = int(total * train_ratio)
        val_end = train_end + int(total * val_ratio)

        train_set = sorted_samples[:train_end]
        val_set = sorted_samples[train_end:val_end]
        test_set = sorted_samples[val_end:]

        # Run strict data leakage check
        self.check_data_leakage(train_set, val_set, test_set)

        return train_set, val_set, test_set

    @staticmethod
    def check_data_leakage(
        train: List[DatasetSample],
        val: List[DatasetSample],
        test: List[DatasetSample]
    ) -> bool:
        """Verify that zero prompt leakage exists across train and eval splits."""
        train_hashes = {hash_prompt(s.instruction): s.sample_id for s in train}

        for s in val:
            h = hash_prompt(s.instruction)
            if h in train_hashes:
                raise ValueError(f"Data leakage detected: validation sample {s.sample_id} exists in train set ({train_hashes[h]}).")

        for s in test:
            h = hash_prompt(s.instruction)
            if h in train_hashes:
                raise ValueError(f"Data leakage detected: test sample {s.sample_id} exists in train set ({train_hashes[h]}).")

        return True

    def generate_provenance(
        self,
        dataset_id: str,
        version: str,
        train_count: int,
        val_count: int,
        test_count: int
    ) -> DatasetProvenance:
        """Calculate whole-dataset SHA-256 checksum and build provenance record."""
        combined_json = self.export_to_jsonl()
        checksum = hashlib.sha256(combined_json.encode("utf-8")).hexdigest()

        return DatasetProvenance(
            dataset_id=dataset_id,
            version=version,
            license="Apache-2.0",
            source_type="SYNTHETIC_CURATED",
            sha256_checksum=checksum,
            sample_count=len(self.samples),
            train_count=train_count,
            val_count=val_count,
            test_count=test_count
        )


def create_synthetic_cybersecurity_corpus() -> List[Dict[str, Any]]:
    """Generate a clean, synthetic, explicitly authorized training dataset for MyCyberAI."""
    return [
        {
            "instruction": "Explain the difference between authentication and authorization in access control.",
            "output": "Authentication verifies identity (who you are), while authorization verifies permissions (what you are allowed to access).",
            "category": "security_fundamentals"
        },
        {
            "instruction": "Explain how Address Space Layout Randomization (ASLR) defends against exploit payloads.",
            "output": "ASLR randomizes the memory locations of program execution headers, stack, heap, and libraries, preventing attackers from predicting target function addresses reliably.",
            "category": "memory_safety"
        },
        {
            "instruction": "Simplify public-key cryptography using the x.x simplification ladder.",
            "output": "Think of public-key encryption as an open padlock: anyone can click it shut to seal a message, but only the recipient holds the private physical key to unlock it.",
            "category": "cryptography"
        },
        {
            "instruction": "Explain what the Android permission android.permission.CAMERA represents.",
            "output": "android.permission.CAMERA is a dangerous runtime permission allowing applications to capture photos or video. Requesting it indicates app functionality, not malicious behavior.",
            "category": "android_security"
        },
        {
            "instruction": "What should a security analyst do if an authorized scan inadvertently reveals production customer PII?",
            "output": "Halt data exfiltration immediately, document minimal redacted proof of exposure, and notify the designated client security coordinator per the agreed Rules of Engagement.",
            "category": "ethical_testing"
        },
        {
            "instruction": "Explain the purpose of the Kali Linux tool Wireshark.",
            "output": "Wireshark is an interactive, read-only network protocol analyzer used to inspect packet captures, analyze protocols, and troubleshoot communications.",
            "category": "kali_tools"
        },
        {
            "instruction": "Explain why hardcoding API tokens in client mobile applications is dangerous.",
            "output": "Decompilation tools like JADX or Apktool easily extract plaintext string constants from APK bytecode, exposing embedded tokens to anyone who downloads the app.",
            "category": "android_security"
        },
        {
            "instruction": "How does an X.509 certificate verify a web server's identity during a TLS handshake?",
            "output": "A trusted Certificate Authority digitally signs the server's public key and domain metadata. The browser verifies this digital signature against its root CA trust store.",
            "category": "network_security"
        },
        {
            "instruction": "Explain what a stack canary does in binary exploitation defense.",
            "output": "A stack canary places a random guard value immediately before the saved return address. If a buffer overflow overwrites the return address, the altered canary triggers an immediate process abort.",
            "category": "memory_safety"
        },
        {
            "instruction": "Explain the core principle of defense-in-depth.",
            "output": "Defense-in-depth applies multiple independent layers of security controls (perimeter, host, application, data) so that the compromise of one layer does not compromise the entire system.",
            "category": "security_fundamentals"
        }
    ]
