# Serious Mode — Offensive Security Lab

Select Serious Mode for advanced cybersecurity instruction, then choose Advanced (default), Expert or Research-grade. Depth is stored per conversation and may be changed after creation. It does not change teaching levels in existing Teacher conversations or any execution permission.

The instructor prompt covers prerequisites, attacker assumptions, protocol/code mechanics, attack chains, failure modes, realistic impact, Kali tools, isolated exercises, evidence, detection, mitigation and forensic investigation. Specializations include network/MITM/Wi-Fi, Android/APK, web, Linux/Windows, vulnerability research, exploit internals, malware analysis, phishing awareness, privilege escalation and incident response. `x.x` and simplification requests revisit the current mechanism clearly.

Assistant Markdown headings named **Attack mechanics**, **Laboratory procedure**, **Evidence**, **Detection and defense**, and **Technical references** become keyboard-accessible expandable sections. Code fences remain code, and raw HTML is text. Sections work for streaming and saved history; expanded state survives token updates. These are prompt-guided headings, not a guarantee of model accuracy or a forced five-section answer to every question.

Serious Mode retrieves the same untrusted Kali catalog/documentation references as Teacher Mode. It distinguishes source claims, AI interpretation, hypotheses and verified observations. The existing Laboratory proposal parser, target registry, exact-plan approval, structured argument validation, process restrictions and global kill switch are reused unchanged. The Laboratory offers **Analyze in Serious Mode** alongside its existing Teacher handoff; it prepares a draft with untrusted evidence and does not execute an experiment or automatically submit chat.

Real execution remains disabled pending operator-approved dedicated runner deployment and live acceptance. No new execution credentials, permissions, SSH configuration or target grants are created by this feature. Potentially disruptive practical exercises require explicitly authorized, isolated deliberately vulnerable targets. Hypothetical examples cannot be presented as measurements. Model text and technical depth cannot authorize activity.

## API and migration

- `POST /api/conversations`: `{"mode":"serious","technical_depth":"expert"}`. Allowed depths: `advanced`, `expert`, `research-grade`.
- `PATCH /api/conversations/{id}/depth`: `{"technical_depth":"research-grade"}`. Only Serious conversations; invalid values return 422, non-Serious conversations return 409, busy model returns 409.
- Conversations return `technical_depth`; the additive SQLite migration defaults existing rows to `advanced` without changing their modes, levels or messages. Repeated initialization is safe.
- `/api/status` advertises `serious_mode: true`. The selector hides this option when shared static files are served by an older backend. Existing production must be restarted only with approval before it gains this feature.

## Verification

Actual results on 2026-10-30: **89 tests ran, 88 passed, 1 skipped**, in 52.791 seconds with existing local Ollama and official-source live regression flags enabled. The skipped test requires Linux and existing Nmap for explicitly approved loopback acceptance; no real scan was performed. Python compilation, JavaScript syntax and isolated desktop/mobile browser checks passed. A separate live Serious Mode Expert response streamed 578 chunks (2,594 characters), produced the five technical headings, persisted its response/depth, and left zero Laboratory runs. This is integration verification, not proof of factual accuracy. Production continued returning v0.3 on port 8000 without restart. A separate review instance is available at `http://127.0.0.1:8890/`, with its own database and both lab execution and Kali SSH disabled.

`tests/test_serious.py` verifies additive migration/history preservation, depth persistence across restart, validation, Serious prompt dispatch, uncertainty/permission rules, knowledge retrieval, unchanged Research retrieval behavior and absence of automatic lab runs. Existing lab tests continue to verify model proposal-only authority and execution gates.

`tests/browser_serious.cjs` uses installed Node/Chrome and a separate disabled-runner localhost instance on port 8890, with no package installation. It checks selector/depth, five expandable sections, code/HTML safety, expanded-state retention, desktop/mobile layout and clean console. It performs no model call or scan.

To start a separate review instance, if port 8890 is free:

```powershell
Set-Location C:\Users\Example\Desktop\cybersecurity_AI
$env:MYCYBERAI_DATABASE = 'data/serious-review.sqlite3'
$env:MYCYBERAI_LAB_ENABLED = '0'
$env:MYCYBERAI_KALI_SSH_ENABLED = '0'
$env:MYCYBERAI_RESEARCH_ONLINE = '0'
.\.venv\Scripts\python.exe scripts/run_local.py --port 8890
```

The existing production server and databases are not part of this review setup. Do not start another copy on a listening port. Run automated tests with `.\.venv\Scripts\python.exe -m unittest discover -s tests -v`; opt-in live regressions use the existing flags described in README.md. Language-model rigor, citations and factual accuracy still require human review; a system prompt cannot guarantee correctness.
