"""Cybersecurity Research Intelligence Engine for MyCyberAI.
Provides research orchestration, multi-level explanations, hallucination prevention,
evidence correlation, and tool integration.
"""
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .evidence_correlation import CorrelationChain, EvidenceCorrelator, SourceEvidence, SourceTrust
from .security_kb import ConfidenceLevel, RecordType, SecurityKnowledgeBase, SecurityRecord, SourceType
from .teaching_intelligence import ClaimVerificationEngine, EvidenceCategory
from .tool_explorer import ToolExplorer


@dataclass
class ResearchResponse:
    research_question: str
    short_answer: str
    supporting_evidence: List[Dict[str, Any]]
    source_identifiers: List[str]
    confidence_and_limitations: str
    defensive_implications: Dict[str, List[str]]
    suggested_learning_topics: List[str]
    explanation_by_level: Dict[str, str]
    evidence_category: str
    correlation_chain: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "research_question": self.research_question,
            "short_answer": self.short_answer,
            "supporting_evidence": self.supporting_evidence,
            "source_identifiers": self.source_identifiers,
            "confidence_and_limitations": self.confidence_and_limitations,
            "defensive_implications": self.defensive_implications,
            "suggested_learning_topics": self.suggested_learning_topics,
            "explanation_by_level": self.explanation_by_level,
            "evidence_category": self.evidence_category,
            "correlation_chain": self.correlation_chain,
        }

    def format_markdown(self, level: str = "intermediate") -> str:
        """Renders standard human-readable structured research report."""
        exp = self.explanation_by_level.get(level.lower(), self.explanation_by_level.get("intermediate", ""))
        
        ev_lines = []
        for e in self.supporting_evidence:
            ev_lines.append(f"- **{e['source']}** ({e.get('published_at', 'Date N/A')}): [{e['citation']}]({e['citation']})")
        ev_str = "\n".join(ev_lines) if ev_lines else "- No authoritative local records found."

        det_lines = "\n".join(f"- {d}" for d in self.defensive_implications.get("detection", []))
        mit_lines = "\n".join(f"- {m}" for m in self.defensive_implications.get("mitigation", []))
        sug_lines = "\n".join(f"- {s}" for s in self.suggested_learning_topics)

        return (
            f"### 🔬 Cybersecurity Research Intelligence Report\n\n"
            f"**Query**: {self.research_question}\n"
            f"**Evidence Tier**: `{self.evidence_category}`\n"
            f"**Confidence**: {self.confidence_and_limitations}\n\n"
            f"#### 📌 Summary\n{self.short_answer}\n\n"
            f"#### 📖 Detailed Analysis ({level.capitalize()} Level)\n{exp}\n\n"
            f"#### 🛡️ Defensive Implications\n"
            f"**Detection**:\n{det_lines}\n\n"
            f"**Mitigation**:\n{mit_lines}\n\n"
            f"#### 📚 Supporting Sources\n{ev_str}\n\n"
            f"#### 💡 Suggested Learning Topics\n{sug_lines}\n"
        )


class ResearchIntelligenceEngine:
    """Orchestrates cybersecurity research queries, correlation, and response generation."""

    def __init__(self, db_path: str = "data/chats.sqlite3"):
        self.db_path = db_path
        self.kb = SecurityKnowledgeBase(db_path=db_path)

    def analyze_query(self, query: str, level: str = "intermediate") -> ResearchResponse:
        """Analyzes a research question and returns a structured, evidence-grounded response."""
        clean_q = query.strip()
        if not clean_q or not any(c.isalnum() for c in clean_q):
            short_ans = (
                "Please provide a specific cybersecurity research question, CVE identifier, "
                "or defensive tool name to analyze."
            )
            return ResearchResponse(
                research_question=query,
                short_answer=short_ans,
                supporting_evidence=[],
                source_identifiers=[],
                confidence_and_limitations="UNVERIFIED: Query contained no alphanumeric terms or was empty.",
                defensive_implications={"detection": [], "mitigation": []},
                suggested_learning_topics=[
                    "How to research CVEs and vulnerabilities",
                    "Defensive tool exploration with Nmap and Wireshark",
                ],
                explanation_by_level={"beginner": short_ans, "intermediate": short_ans, "advanced": short_ans},
                evidence_category=EvidenceCategory.UNVERIFIED.value,
            )

        cve_id = ClaimVerificationEngine.extract_cve(clean_q)
        if cve_id and re.search(r"['\";]|--|\b(?:OR|AND|UNION|SELECT)\b", clean_q, re.I):
            cve_id = None

        # 1. Check if asking about a specific CVE
        if cve_id:
            records = self.kb.get_all_by_identifier(cve_id)
            if records:
                primary = records[0]
                additional = records[1:] if len(records) > 1 else None
                return self._handle_verified_cve(clean_q, primary, level, additional=additional)
            else:
                return self._handle_unverified_cve(clean_q, cve_id)

        # 2. Check if asking about an ambiguous temporal incident
        if ClaimVerificationEngine.is_unverified_incident_query(clean_q):
            return self._handle_unverified_incident(clean_q)

        # 3. Check if asking about a security tool in Tools Explorer
        tool_match = self._detect_tool(clean_q)
        if tool_match:
            return self._handle_tool_query(clean_q, tool_match, level)

        # 4. Check if asking about a MITRE technique or CWE
        mitre_or_cwe = self._detect_mitre_or_cwe(clean_q)
        if mitre_or_cwe:
            records = self.kb.get_all_by_identifier(mitre_or_cwe)
            if records:
                primary = records[0]
                additional = records[1:] if len(records) > 1 else None
                return self._handle_verified_record(clean_q, primary, level, additional=additional)

        # 5. Fallback: Search knowledge base across topics
        matches = self.kb.search(clean_q, limit=3)
        if matches:
            return self._handle_verified_record(clean_q, matches[0], level, additional=matches[1:])

        # 6. General unverified knowledge response
        return self._handle_general_query(clean_q)

    def correlate(self, identifier: str) -> CorrelationChain:
        """Returns the full correlation chain for a given security entity."""
        records = self.kb.get_all_by_identifier(identifier)
        if records:
            primary = records[0]
            additional = records[1:] if len(records) > 1 else None
            return EvidenceCorrelator.build_from_security_record(primary, additional_records=additional, db_path=self.kb.db_path)
        return EvidenceCorrelator.build_unverified_chain(identifier)

    def _handle_verified_cve(self, query: str, record: SecurityRecord, level: str, additional: Optional[List[SecurityRecord]] = None) -> ResearchResponse:
        chain = EvidenceCorrelator.build_from_security_record(record, additional_records=additional, db_path=self.kb.db_path)

        from .research_evidence import assess_path
        assessment=assess_path(record,self.kb.db_path)
        ev_cat=assessment.confidence
        trust_val=assessment.trust.upper()
        if chain.conflicts:ev_cat='UNVERIFIED';trust_val='UNVERIFIED'
        conf_str=f"{ev_cat}: {assessment.reason}. Authored detection and mitigation analysis is not independently source-verified."
        if chain.conflicts:conf_str="DISPUTED: Contradictory records require review."
        short_ans=f"{record.identifier} ({record.title}): {ev_cat.lower()} source status. {record.affected_technology}."
        if assessment.confidence=='HYPOTHETICAL':
            short_ans=f"{record.identifier} is a synthetic/hypothetical laboratory fixture, not an externally verified live vulnerability."

        beginner_exp = (
            f"Think of {record.identifier} like a security door that checks badges. "
            f"On Windows systems running PHP in CGI mode, special characters in the web address (like `%ad`) "
            f"get converted into hyphens (`-`). This tricks the PHP program into thinking the web user is passing "
            f"internal administrative commands, allowing an attacker to run their own code on the server."
        ) if record.identifier == "CVE-2024-4577" else (
            f"{record.title} affects {record.affected_technology}. "
            f"An attacker can exploit this to achieve {record.impact.lower()}."
        )

        intermediate_exp = (
            f"**Vulnerability Overview**: {record.title}\n\n"
            f"- **Affected Software**: {record.affected_technology}\n"
            f"- **Vulnerability Type**: {record.details.get('cwe', 'Security Defect')}\n"
            f"- **Preconditions**: {record.preconditions}\n"
            f"- **Exploitation Impact**: {record.impact}\n\n"
            f"Status: {conf_str}"
        )

        advanced_exp = (
            f"### Technical Mechanics of {record.identifier}\n\n"
            f"**Root Cause**: The flaw stems from Microsoft Windows Best-Fit encoding mapping in `WideCharToMultiByte`. "
            f"When handling certain non-ASCII characters (e.g., 0xAD soft hyphen) under specific Windows code pages, "
            f"the operating system transliterates them into standard ASCII hyphen-minus (0x2D).\n\n"
            f"**CGI Execution Flow**: When Apache HTTP Server forwards queries to `php-cgi.exe` without strict character sanitization, "
            f"the command-line parser unescapes the arguments, allowing options such as `-d allow_url_include=1` and "
            f"`-d auto_prepend_file=php://input` to be evaluated directly by the PHP runtime.\n\n"
            f"**Constraints**: Does not affect modern PHP-FPM / FastCGI on Linux architectures where arguments are passed strictly via CGI environment variables."
        ) if record.identifier == "CVE-2024-4577" else intermediate_exp

        supporting_evidence = []
        from .research_evidence import citation_key
        if citation_key(record.citation):
            supporting_evidence.append({
                "source": assessment.receipt["source"] if assessment.receipt else "Unverified local record",
                "citation": record.citation,
                "published_at": assessment.receipt["published_at"] if assessment.receipt else record.published_at,
                "trust": trust_val,
                "retrieval_evidence": assessment.receipt,
            })

        return ResearchResponse(
            research_question=query,
            short_answer=short_ans,
            supporting_evidence=supporting_evidence,
            source_identifiers=[record.citation] if citation_key(record.citation) else [],
            confidence_and_limitations=conf_str,
            defensive_implications={
                "detection": chain.detection_methods,
                "mitigation": chain.mitigation_steps,
            },
            suggested_learning_topics=[
                "CGI vs FastCGI execution architecture",
                "Best-Fit character encoding risks",
                "Web Application Firewall (WAF) rule development",
                "Input sanitization vs parameterization",
            ],
            explanation_by_level={
                "beginner": beginner_exp,
                "intermediate": intermediate_exp,
                "advanced": advanced_exp,
            },
            evidence_category=ev_cat,
            correlation_chain=chain.to_dict(),
        )

    def _handle_unverified_cve(self, query: str, cve_id: str) -> ResearchResponse:
        short_ans = (
            f"I cannot verify this vulnerability using current sources right now.\n\n"
            f"There are no authoritative records or vendor advisories for `{cve_id}` in local verified stores. "
            f"You can verify official status at [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/{cve_id}).\n\n"
            f"*The absence of local evidence does not prove that an incident never occurred; "
            f"it means MyCyberAI cannot verify it right now without active external feeds.*"
        )
        return ResearchResponse(
            research_question=query,
            short_answer=short_ans,
            supporting_evidence=[],
            source_identifiers=["https://nvd.nist.gov/vuln/detail/" + cve_id],
            confidence_and_limitations="UNVERIFIED: No matching advisory or CVE record exists in local stores.",
            defensive_implications={
                "detection": ["Cannot provide verified detection signatures for unconfirmed CVEs."],
                "mitigation": ["Check official vendor security bulletins or NVD."],
            },
            suggested_learning_topics=[
                "How CVE IDs are assigned and reserved",
                "NVD and MITRE vulnerability lifecycle",
            ],
            explanation_by_level={
                "beginner": short_ans,
                "intermediate": short_ans,
                "advanced": short_ans,
            },
            evidence_category=EvidenceCategory.UNVERIFIED.value,
            correlation_chain=EvidenceCorrelator.build_unverified_chain(cve_id).to_dict(),
        )

    def _handle_unverified_incident(self, query: str) -> ResearchResponse:
        short_ans = (
            f"I cannot verify this incident using current sources right now.\n\n"
            f"MyCyberAI does not have verified advisory records for an incident matching '{query}' in its local database. "
            f"The absence of local evidence does not prove that an incident never occurred; "
            f"it means MyCyberAI cannot verify it right now.\n\n"
            f"To prevent misinformation, I will not fabricate details or generate hypothetical narratives about unconfirmed real-world security events."
        )
        return ResearchResponse(
            research_question=query,
            short_answer=short_ans,
            supporting_evidence=[],
            source_identifiers=[],
            confidence_and_limitations="UNVERIFIED: Offline source verification unavailable for this incident.",
            defensive_implications={
                "detection": ["Rely on verified SIEM/EDR detections and trusted threat intelligence feeds."],
                "mitigation": ["Consult official vendor advisories (e.g. CISA, Microsoft, Red Hat)."],
            },
            suggested_learning_topics=[
                "Threat intelligence verification methodology",
                "Mitre ATT&CK evaluation",
            ],
            explanation_by_level={
                "beginner": short_ans,
                "intermediate": short_ans,
                "advanced": short_ans,
            },
            evidence_category=EvidenceCategory.UNVERIFIED.value,
        )

    def _handle_tool_query(self, query: str, tool_id: str, level: str) -> ResearchResponse:
        tool = ToolExplorer.get_tool(tool_id)
        if not tool:
            return self._handle_general_query(query)

        short_ans = f"**{tool.name}** ({tool.category}): {tool.purpose}"
        
        beginner_exp = (
            f"**{tool.name}** is a defensive security tool used for {tool.category.lower()}. "
            f"It helps security teams check systems safely. It runs on {', '.join(tool.operating_systems)}.\n\n"
            f"**Safe Command Example**:\n```bash\n{tool.safe_command_syntax}\n```"
        )
        intermediate_exp = (
            f"### Tool Profile: {tool.name}\n\n"
            f"**Category**: {tool.category}\n"
            f"**Supported OS**: {', '.join(tool.operating_systems)}\n"
            f"**Prerequisites**:\n" + "\n".join(f"- {p}" for p in tool.prerequisites) + "\n\n"
            f"**Safe Command Syntax**:\n```bash\n{tool.safe_command_syntax}\n```\n\n"
            f"**Simulated Execution Demonstration**:\n```text\n{tool.simulated_output}```"
        )
        advanced_exp = (
            intermediate_exp + "\n\n"
            f"**Common Troubleshooting**:\n" +
            "\n".join(f"- *Error*: `{t['error']}`\n  *Fix*: {t['solution']}" for t in tool.troubleshooting)
        )

        return ResearchResponse(
            research_question=query,
            short_answer=short_ans,
            supporting_evidence=[
                {
                    "source": "MyCyberAI Tool Knowledge Base",
                    "citation": tool.documentation_references[0] if tool.documentation_references else "local",
                    "published_at": "Current",
                    "trust": "LOCAL_REFERENCE",
                }
            ],
            source_identifiers=tool.documentation_references,
            confidence_and_limitations="GENERAL_KNOWLEDGE: Authored offline tool material; no source document was retrieved.",
            defensive_implications={
                "detection": tool.defensive_applications,
                "mitigation": ["Ensure tool is operated with principle of least privilege and strict scope authorization."],
            },
            suggested_learning_topics=[
                f"Hands-on {tool.name} laboratory exercise",
                "Analyzing simulated outputs in sandboxed environments",
            ],
            explanation_by_level={
                "beginner": beginner_exp,
                "intermediate": intermediate_exp,
                "advanced": advanced_exp,
            },
            evidence_category=EvidenceCategory.GENERAL_KNOWLEDGE.value,
        )

    def _handle_verified_record(self, query: str, record: SecurityRecord, level: str, additional: Optional[List[SecurityRecord]] = None) -> ResearchResponse:
        chain = EvidenceCorrelator.build_from_security_record(record, additional_records=additional, db_path=self.kb.db_path)

        from .research_evidence import assess_path
        assessment=assess_path(record,self.kb.db_path)
        ev_cat='UNVERIFIED' if chain.conflicts else assessment.confidence
        trust_val='UNVERIFIED' if chain.conflicts else assessment.trust.upper()
        conf_str=f"{ev_cat}: {assessment.reason}."
        short_ans=f"{record.identifier} ({record.title}): {ev_cat.lower()} source status. {record.impact}"

        supporting_evidence = []
        from .research_evidence import citation_key
        if citation_key(record.citation):
            supporting_evidence.append({
                "source": assessment.receipt["source"] if assessment.receipt else "Unverified local record",
                "citation": record.citation,
                "published_at": assessment.receipt["published_at"] if assessment.receipt else record.published_at,
                "trust": trust_val,
                "retrieval_evidence": assessment.receipt,
            })

        return ResearchResponse(
            research_question=query,
            short_answer=short_ans,
            supporting_evidence=supporting_evidence,
            source_identifiers=[record.citation] if citation_key(record.citation) else [],
            confidence_and_limitations=conf_str,
            defensive_implications={
                "detection": chain.detection_methods,
                "mitigation": chain.mitigation_steps,
            },
            suggested_learning_topics=[
                f"Understanding {record.identifier}",
                "Defensive mitigation architecture",
            ],
            explanation_by_level={
                "beginner": f"{record.title}: {record.impact}. Preconditions: {record.preconditions}",
                "intermediate": (
                    f"**{record.identifier}: {record.title}**\n\n"
                    f"- **Affected**: {record.affected_technology}\n"
                    f"- **Preconditions**: {record.preconditions}\n"
                    f"- **Impact**: {record.impact}"
                ),
                "advanced": (
                    f"### Detailed Intelligence Profile: {record.identifier}\n\n"
                    f"**Title**: {record.title}\n"
                    f"**Type**: {record.record_type.value.upper()}\n"
                    f"**Affected Technology**: {record.affected_technology}\n"
                    f"**Preconditions**: {record.preconditions}\n"
                    f"**Potential Impact**: {record.impact}\n\n"
                    f"**Detection**:\n" + "\n".join(f"- {d}" for d in chain.detection_methods) + "\n\n"
                    f"**Mitigation**:\n" + "\n".join(f"- {m}" for m in chain.mitigation_steps)
                ),
            },
            evidence_category=ev_cat,
            correlation_chain=chain.to_dict(),
        )

    def _handle_general_query(self, query: str) -> ResearchResponse:
        short_ans = (
            f"Here is established cybersecurity knowledge regarding '{query}'. "
            f"Note: This explanation is based on general foundational concepts rather than a live-retrieved incident feed."
        )
        return ResearchResponse(
            research_question=query,
            short_answer=short_ans,
            supporting_evidence=[],
            source_identifiers=[],
            confidence_and_limitations="GENERAL_KNOWLEDGE: Foundational principles without claimed live incident verification.",
            defensive_implications={
                "detection": ["Implement defense-in-depth, least privilege, and centralized logging."],
                "mitigation": ["Maintain regular patch cadences and network segmentation."],
            },
            suggested_learning_topics=[
                "Core cybersecurity fundamentals",
                "Defensive architecture",
            ],
            explanation_by_level={
                "beginner": f"In cybersecurity, {query} relates to foundational security practices.",
                "intermediate": f"General cybersecurity principles for {query}: enforce access controls and monitor anomalous behaviors.",
                "advanced": f"Detailed architectural analysis for {query}: defense-in-depth requires multi-layered controls across host, network, and application boundaries.",
            },
            evidence_category=EvidenceCategory.GENERAL_KNOWLEDGE.value,
        )

    @staticmethod
    def _detect_tool(text: str) -> Optional[str]:
        low = text.lower()
        tools = ["nmap", "wireshark", "tshark", "ghidra", "binwalk", "volatility", "yara", "strings"]
        for t in tools:
            if re.search(r"\b" + re.escape(t) + r"\b", low):
                return "wireshark" if t == "tshark" else t
        return None

    @staticmethod
    def _detect_mitre_or_cwe(text: str) -> Optional[str]:
        m_attack = re.search(r"\bT\d{4}(?:\.\d{3})?\b", text, re.I)
        if m_attack:
            return m_attack.group(0).upper()
        m_cwe = re.search(r"\bCWE-\d{1,5}\b", text, re.I)
        if m_cwe:
            return m_cwe.group(0).upper()
        return None
