# Kali tool coverage

**Inventory only. This file does not authorize live execution, and it does not mark any tool live-eligible.**

It is the start of the Phase H matrix described in `MASTER_ROADMAP.md`. Phase H is a planning name. Creating this file does not approve Phase H, a laboratory, or a runner. The engineering gap is `LIVE_EXECUTION_READINESS.md`. If this note and the modules disagree, the modules and their tests win.

Checked against `mycyberai/catalog.py`, `mycyberai/kali_curriculum.py`, `mycyberai/curriculum_explanations.py`, `mycyberai/lessons.py`, `mycyberai/lesson_progress.py`, and `mycyberai/simulated_authorization.py`. The previous inventory was checked at `8af040375bd459d76c852b6a06db9ce86de066b0`. This revision starts from `6f7590ddc418ff75efebc3f5e0f6bb69d4d04359` and records study points added on that tree. It does not move a live column.

## How to read a row

| Column | Meaning in this file |
| --- | --- |
| Documentation | In-repo teaching text and the documentation link stored on the catalog row. A link is not ingested source text. |
| Beginner / intermediate / advanced | The three levels in `mycyberai/curriculum_explanations.py`. Status `TEACHING_TEXT_ONLY`. |
| Simulation | A fixed card in `mycyberai/kali_curriculum.py`, labeled as not executed. |
| Live-execution eligibility | Whether a review has found the tool eligible to run. **None of the current tools are eligible.** `live_assessment` is false. |
| Live-demonstration verification | Whether a real laboratory run was reviewed and recorded. **None are verified.** |
| Hardware or dependency requirements | Lab requirements recorded for a demonstration. **None are recorded.** Teaching notes about fictional files are not requirements. |
| Safety restrictions | The curriculum risk class, as a teaching classification. It is not permission to run. |
| Test coverage | Fixture tests that lock the simulated card and the closed flags. Not a live test. |
| Later marks | `unsupported`, `restricted`, `hardware-dependent`, `higher-risk`, `license-limited`, `specialized-target`, `elevated-permission`. All seven tools are `unmarked`. Unmarked means the mark has not been applied. It does not mean the tool is cleared for use. |

Risk classes come from `RISK_CLASSES` in `mycyberai/kali_curriculum.py`. The module docstring says they are teaching placeholders, not scores, and not permission to run a tool.

| Class | What the code says the example is |
| --- | --- |
| `static_read` | The example names a fictional file. The lesson reads no file and does not execute a sample. |
| `saved_artifact` | The example names a fictional capture or snapshot. Nothing is opened on this computer. |
| `interface_walkthrough` | The example describes a screen. No project is created and no sample is loaded. |
| `simulated_network_example` | The example uses a documentation address. No packet is sent. |

Network examples in the lessons use TEST-NET-1. Nmap uses `192.0.2.10`. Wireshark uses `192.0.2.10` and `192.0.2.20`. The application does not contact those addresses.

## What this repository catalogs

`TOOLS` in `mycyberai/catalog.py` has exactly seven entries, in this catalog order: `nmap`, `wireshark`, `ghidra`, `binwalk`, `volatility`, `yara`, `strings`. Categories present are Networking, Reverse engineering, Firmware, Forensics, Malware analysis, and Static analysis.

The simulated track order is different: `strings`, `yara`, `binwalk`, `ghidra`, `volatility`, `wireshark`, `nmap`. `ensure()` in `mycyberai/simulated_authorization.py` raises if those curriculum ids diverge from the catalog ids or if the count is not seven.

Kali ships many more official packages and categories than this repository catalogs. Wireless, web application testing, password auditing, exploitation frameworks, and the rest of the distribution are not rows here. This repository does not contain a complete Kali package inventory, and this file does not invent one. `mycyberai/knowledge/` can store inventory pages when the read-only SSH path is on. That flag defaults off, the protocol has no raw command, and no package list is checked in as the catalog. Seeded knowledge rows are the same seven catalog descriptions.

An eighth simulated module is not added until the tool already exists in `mycyberai/catalog.py`. A coverage row is not added for a tool that is not in that file.

## Matrix

Curriculum order. Every live column is closed on purpose.

| Order | Id | Documentation in repo | Three lesson levels | Simulation | Live-execution eligibility | Live demonstration verified | Hardware or dependency requirements | Safety class (teaching) | Later marks | Tests |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `strings` | Catalog row, catalog lesson, simulated card, three explanation levels, fourteen study points, documentation link | Yes | Yes, fixed card | None | No | None recorded | `static_read` | unmarked | Track fixture tests below |
| 2 | `yara` | Same shape as `strings` | Yes | Yes, fixed card | None | No | None recorded | `static_read` | unmarked | Track fixture tests below |
| 3 | `binwalk` | Same shape as `strings` | Yes | Yes, fixed card | None | No | None recorded | `static_read` | unmarked | Track fixture tests below |
| 4 | `ghidra` | Same shape; the example is a screen description | Yes | Yes, fixed card | None | No | None recorded | `interface_walkthrough` | unmarked | Track fixture tests below |
| 5 | `volatility` | Same shape as `strings` | Yes | Yes, fixed card | None | No | None recorded | `saved_artifact` | unmarked | Track fixture tests below |
| 6 | `wireshark` | Same shape as `strings` | Yes | Yes, fixed card | None | No | None recorded | `saved_artifact` | unmarked | Track fixture tests below |
| 7 | `nmap` | Same shape as `strings` | Yes | Yes, fixed card | None | No | None recorded | `simulated_network_example` | unmarked | Track fixture tests below |

Shared flags on every row, from the curriculum card, the explanation payload, and the authorization template: `execution_enabled` false, `native_execution` false, `simulation` true, `q1` `BLOCKED`, `graded` false, `mastery` false. `tool_card` sets `risk.live_assessment` false and `risk.placeholder` true. Roadmap entries set `risk_placeholder` true. Explanation status is `TEACHING_TEXT_ONLY`. Curriculum safety status is `DESIGN_ONLY`. Authorization status is `AUTHORIZATION_INFRASTRUCTURE_ONLY`.

Every explanation payload also carries `study_points`: fourteen objects, in the order in the next table, for `strings`, `yara`, `binwalk`, `ghidra`, `volatility`, `wireshark`, and `nmap`. "Same shape as `strings`" in the documentation column includes those fourteen points. Each point has study text pinned to that tool's fixed curriculum example and a `still_missing` line. The still-missing line is the same sentence for every tool. A study point does not make the tool live-eligible, and it does not verify a live demonstration.

## Per-tool records

### 1. `strings` — GNU strings

- **Catalog.** Category Static analysis. Description: extract printable strings from binary files. Documentation link: `https://sourceware.org/binutils/docs/binutils/strings.html`. Catalog example text: `strings -a sample.bin`. The link is not stored as a document.
- **Catalog lesson.** `mycyberai/lessons.py` has the five sections What it does, Why we use it, Command explained, Example output, and Practice exercise. `execution_enabled` is false. `simulation` is true.
- **Simulated card.** Objective: what readable text can tell you, and what it cannot prove. Fixed preview: `strings -a sample.bin`. Tokens: `strings`, `-a`, `sample.bin`. `sample.bin` is an invented name. Simulated lines: `Hello from the training lab`, `config.txt`. Two mistakes: treating a readable string as proof of behavior, and running an unknown sample because its text looked familiar. Practice: whether a filename in the output proves the program used that file. `shell_command` is true. Nothing is executed.
- **Levels.** Beginner: purpose, plain language for each token, and what not to conclude. Intermediate: how to read the two simulated lines, observation versus guess, and a better answer. Advanced: limits of a readable-text search, a short defensive-context paragraph, and why the example is not permission.
- **Live.** Not eligible. Not verified. No hardware or dependency requirement is recorded. Risk class `static_read` is a teaching classification.
- **Study points.** Fourteen, on the explanation payload, pinned to `strings -a sample.bin`. Checked page: `https://sourceware.org/binutils/docs/binutils/strings.html` (fetched 2026-11-09). The manual describes printable sequences, a default minimum length of 4, and `-a` as a whole-file scan. The page was not stored. The simulated lines were not produced from that manual.

### 2. `yara` — YARA

- **Catalog.** Category Malware analysis. Description: match static patterns against offline samples without executing them. Documentation link: `https://yara.readthedocs.io/`. Catalog example text: `yara lab-rules.yar sample.bin`.
- **Catalog lesson.** Same five sections. The lesson states that a match alone does not prove malware.
- **Simulated card.** Objective: a YARA match means a written pattern was found, not that a file is malware. Fixed preview: `yara lab-rules.yar sample.bin`. Simulated line: `training_marker sample.bin`. Mistakes: calling a file malware because one rule matched, and editing the rule during the lesson expecting the app to run it. Practice: whether a matching rule by itself proves a file is harmful. `shell_command` is true.
- **Levels.** Same three-level shape, pinned to that preview and that one simulated line. The advanced text covers limits of a single pattern match and defensive context. It does not authorize a scan of a real sample.
- **Live.** Not eligible. Not verified. No hardware or dependency requirement is recorded. Risk class `static_read`.
- **Study points.** Fourteen, pinned to `yara lab-rules.yar sample.bin`. Checked pages: `https://yara.readthedocs.io/`, `https://yara.readthedocs.io/en/stable/`, and `https://yara.readthedocs.io/en/stable/commandline.html` (fetched 2026-11-09). The welcome page describes a rule as strings plus a condition. The command-line page describes rules file then target, and warns that compiled rules from an untrusted source can run code on the computer that loads them. The sample rule on the welcome page was not copied. The pages were not stored.

### 3. `binwalk` — Binwalk

- **Catalog.** Category Firmware. Description: identify embedded signatures in firmware images. Documentation link: `https://github.com/ReFirmLabs/binwalk`. That URL is a catalog link, not a GitHub integration and not ingested documentation. Catalog example text: `binwalk firmware-lab.bin`.
- **Catalog lesson.** Same five sections. The lesson describes inspection and says the example is not running the firmware.
- **Simulated card.** Objective: a signature hit is a clue, not proof of a valid embedded file. Fixed preview: `binwalk firmware-lab.bin`. Simulated lines include `1024     Possible PNG image`. Mistakes: extracting or running firmware from a pattern match, and treating "possible" as "confirmed". Practice: whether the pretend pattern proves a valid image. `shell_command` is true. The lesson does not extract or install firmware.
- **Levels.** Same three-level shape, pinned to that preview. Advanced text explains limits of a signature hit. It is not permission to carve or execute firmware.
- **Live.** Not eligible. Not verified. No hardware or dependency requirement is recorded. Risk class `static_read`.
- **Study points.** Fourteen, pinned to `binwalk firmware-lab.bin`. Checked pages: `https://github.com/ReFirmLabs/binwalk` and `https://raw.githubusercontent.com/ReFirmLabs/binwalk/master/README.md` (fetched 2026-11-09). The repository HTML page did not include the README body. The README describes Binwalk v3 as identifying and optionally extracting embedded files. The pictured README example was not read as text and was not copied. The simulated lines are lesson text. No install route from that README was followed.

### 4. `ghidra` — Ghidra

- **Catalog.** Category Reverse engineering. Description: analyze disassembly and decompiled code from offline lab binaries. Documentation link: `https://ghidra-sre.org/`. Catalog example text: `Open an offline sample in a new Ghidra project; run Auto Analyze.`
- **Catalog lesson.** The command section is a description of interface steps, not a shell command.
- **Simulated card.** Objective: a decompiler guess is a hypothesis, not a complete explanation. Preview: `Open a fictional sample in a new Ghidra project; select Auto Analyze.` `shell_command` is false. Tokens describe opening a fictional sample, a project that is not created, and a menu step that does not start Ghidra. Simulated lines: `Fictional function: check_length` and `Guessed logic: return input_length > 8;`. Mistakes: trusting decompiler text without checking it, and running the sample to see if the guess was right. Practice: whether an input length of nine would pass the fictional check.
- **Levels.** Same three-level shape. The beginner parts explain the screen description. The card does not become a shell command at the advanced level.
- **Live.** Not eligible. Not verified. No hardware or dependency requirement is recorded. A later review that wanted a live walkthrough would have to record a display and an isolation boundary first. This file does not record that requirement as present, and it does not start that review. Risk class `interface_walkthrough`.
- **Study points.** Fourteen, pinned to the screen description `Open a fictional sample in a new Ghidra project; select Auto Analyze.` `shell_command` stays false. Checked pages: `https://ghidra-sre.org/` redirected, on 2026-11-09, to `https://github.com/NationalSecurityAgency/ghidra`. That README describes a software reverse engineering framework, names disassembly and decompilation, names JDK 25 64-bit in the install notes, and warns that some versions have known vulnerabilities. `https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md` returned no document body, so Auto Analyze is not attributed to that file. No JDK and no Ghidra release were installed. The pages were not stored.

### 5. `volatility` — Volatility 3

- **Catalog.** Category Forensics. Description: inspect memory snapshots for forensic artifacts. Documentation link: `https://volatility3.readthedocs.io/`. Catalog example text: `vol -f lab-memory.raw windows.info`.
- **Catalog lesson.** Same five sections. The lesson says the pretend output does not inspect the computer the learner is using. It notes that real launcher names depend on installation.
- **Simulated card.** Objective: the difference between reading a saved memory snapshot and changing a live computer. Fixed preview: `vol -f lab-memory.raw windows.info`. The `vol` token says installations can use a different launcher name. `lab-memory.raw` is fictional and is not opened. Simulated lines are column labels and `Detected system       Windows (fictional lab snapshot)`. Mistakes: assuming a memory tool always changes the live system, and treating one info field as a full investigation. Practice: whether the example reads a saved snapshot or changes a live computer. `shell_command` is true. The computer's memory is not read.
- **Levels.** Same three-level shape, pinned to that preview. Advanced text is about the limits of one info field on a fictional snapshot.
- **Live.** Not eligible. Not verified. No hardware or dependency requirement is recorded. The launcher-name sentence is a teaching note, not a recorded lab dependency. Risk class `saved_artifact`.
- **Study points.** Fourteen, pinned to `vol -f lab-memory.raw windows.info`. Checked pages: `https://volatility3.readthedocs.io/` and `https://volatility3.readthedocs.io/en/latest/basics.html` (fetched 2026-11-09). The index calls Volatility 3 an open-source memory forensics framework. The basics page describes layers, plugins that return a TreeGrid, and automagic for a raw memory image. The API index lists `volatility3.plugins.windows.info`. A column layout for that plugin was not retrieved, so the simulated lines are not claimed to match a documented table. `https://volatility3.readthedocs.io/en/latest/getting-started.html` returned 404, so no command-line chapter was taken from it. The fetched pages did not document the `vol` launcher spelling. The pages were not stored.

### 6. `wireshark` — Wireshark / TShark

- **Catalog.** Category Networking. Description: inspect packet captures and diagnose network protocols. Documentation link: `https://www.wireshark.org/docs/`. Catalog example text: `tshark -r lab.pcap -c 10`.
- **Catalog lesson.** The lesson uses `tshark -r lab.pcap -c 2` and the same two fictional packets as the simulated card. The catalog row's example text says `-c 10`. The simulated card and the teaching text are pinned to `-c 2`. Both are unexecuted examples. Neither is a live capture.
- **Simulated card.** Objective: read a tiny saved-packet example and name who sends the reply in the fiction. Fixed preview: `tshark -r lab.pcap -c 2`. `lab.pcap` is fictional. No interface is selected and no packets are collected. Simulated lines use `192.0.2.10` and `192.0.2.20`. Mistakes: capturing traffic on a network you do not administer, and treating a handshake as proof that a service is safe. Practice: which fictional computer sends the reply. `shell_command` is true.
- **Levels.** Same three-level shape, pinned to the two-packet preview. Advanced text explains why the example is not permission to capture.
- **Live.** Not eligible. Not verified. No hardware or dependency requirement is recorded. Risk class `saved_artifact`.
- **Study points.** Fourteen, pinned to `tshark -r lab.pcap -c 2`. The catalog example remains `tshark -r lab.pcap -c 10`. Both are unexecuted. Checked pages: `https://www.wireshark.org/docs/man-pages/tshark.html` and `https://www.rfc-editor.org/rfc/rfc5737` (fetched 2026-11-09). The catalog link `https://www.wireshark.org/docs/` was not fetched as its own document. The tshark manual says that with no options TShark captures from the first available interface, that `-r` reads a saved capture, and that `-c` sets a maximum packet count. RFC 5737 reserves `192.0.2.0/24` as TEST-NET-1 for documentation. No interface was selected and `lab.pcap` was not opened. The pages were not stored.

### 7. `nmap` — Nmap

- **Catalog.** Category Networking. Description: discover hosts and services in authorized lab networks. Documentation link: `https://nmap.org/book/man.html`. Catalog example text: `nmap --help`.
- **Catalog lesson.** The lesson uses `nmap -sV 192.0.2.10`, matching the simulated card, not the catalog row's `nmap --help` string. Both strings are unexecuted lesson text.
- **Simulated card.** Objective: what an open port in a pretend result suggests, and why the example is not permission to scan. Fixed preview: `nmap -sV 192.0.2.10`. The address is TEST-NET-1. The card does not contact it. The risk note says a real lab would need separate scope, approval, a timeout, and an emergency stop. Simulated line: `22/tcp open  ssh     OpenSSH (fictional version)`. Mistakes: scanning an address because it appeared in a lesson, and treating an open port as a confirmed vulnerability. Practice: which port offers remote login in the pretend result. `shell_command` is true. No probe is sent.
- **Levels.** Same three-level shape, pinned to that preview and to `192.0.2.10`. The advanced text says no probe is sent.
- **Live.** Not eligible. Not verified. No hardware or dependency requirement is recorded. Risk class `simulated_network_example`. A later review may consider a higher-risk mark because a real Nmap run sends probes. This inventory does not apply that mark.
- **Study points.** Fourteen, pinned to `nmap -sV 192.0.2.10`. The catalog example remains `nmap --help`. Both are unexecuted. Checked pages: `https://nmap.org/book/man.html`, `https://nmap.org/book/man-version-detection.html`, `https://nmap.org/book/man-legal.html`, and `https://www.rfc-editor.org/rfc/rfc5737` (fetched 2026-11-09). The reference guide describes Nmap as a network exploration and security auditing tool. The version-detection section says `-sV` sends probes after ports are found and compares replies with a probe database. The legal notices say it is often advisable to request permission before even a light scan, and that Nmap has occasionally crashed systems. A representative scan printed on the reference guide uses a different command and a different address. That scan was not copied and was not run. No probe is sent. The pages were not stored.

The existing laboratory plane is not this card. `lab_runner/protocol.py` allowlists `host_discovery` and `tcp_ports` only, and `MYCYBERAI_LAB_ENABLED` defaults off. That plane is not a verification of the simulated Nmap lesson.

## Fourteen teaching points

The mission list is in `MASTER_ROADMAP.md`. Each of the seven tools now has a dedicated study paragraph for every point, on `study_points` in the explanation payload. The paragraph is pinned to the fixed curriculum example. The still-missing line is `STUDY_GAPS` in `mycyberai/curriculum_explanations.py`. The same sentence applies to every tool. A paragraph does not close the gap named beside it.

| Order | Id | Teaching point | Study text | Still missing |
| --- | --- | --- | --- | --- |
| 1 | `what_and_why` | What it is and why it exists | Yes, pinned to the fixed example | The paragraph is authored study text. The public page named in the sources point was read for this note and was not stored as a reviewed document. |
| 2 | `problems_solved` | The problems it solves | Yes, pinned to the fixed example | The paragraph describes the problem this fixed example is about. It is not a case study and not a result from a run. |
| 3 | `when_to_use` | When to use it, and when not to | Yes, pinned to the fixed example | This is study guidance for the fixed example. It is not an operational field manual, and it does not choose a target. |
| 4 | `beginner_through_advanced` | A path from beginner through advanced | Yes, the three existing levels | The workflow can restart all fourteen authored study points and the fixed walkthrough. This is not adaptive teaching or a verified learning outcome. |
| 5 | `install_and_dependencies` | Installation and dependencies | Yes, and it says this page does not install the tool | This page does not install the tool. No Kali package version, dependency list, or image was verified. |
| 6 | `syntax_and_flags` | Syntax and flags | Yes, for the tokens of the one fixed example | Only the tokens of the fixed example are explained. There is no flag reference, and a different example is refused. |
| 7 | `safe_examples` | Safe examples | Yes, the one simulated example | There is one simulated example on this card. Further worked examples are not in this lesson. |
| 8 | `internals` | How the tool works internally | Yes, a short reading of the checked page | The paragraph is a short reading of the checked public page. It is not a trace, a source listing, or a description of a run. |
| 9 | `output_and_errors` | How to interpret output and errors | Yes, for the prewritten lines | The lines are prewritten lesson text. There is no catalog of real error messages because the tool was not started. |
| 10 | `mistakes_and_troubleshooting` | Common mistakes and troubleshooting | Yes, the two curriculum mistakes plus an in-lesson check | The two curriculum mistakes have an in-lesson check. There is no procedure for troubleshooting a tool on a host. |
| 11 | `authorized_defensive_use` | Authorized defensive use | Yes, study text | The paragraph is study text. It is not an authorization to use the tool. |
| 12 | `legal_and_ethical` | Legal and ethical considerations | Yes, study text, and it says it is not legal advice | The paragraph is not legal advice and not a legal review. |
| 13 | `exercises` | Exercises, quizzes, and laboratory assignments | Yes, the existing practice prompt plus one ungraded follow-up | The practice prompt and the follow-up are ungraded. There is no quiz score and no laboratory assignment. |
| 14 | `sources` | Verified documentation and sources | Yes, the pages named on the tool row above | The pages named here were fetched while writing this note. Their text is not stored in this repository, and a link is not ingested source. |

Teacher Mode's `x.x` behavior remains a chat prompt, documented in the roadmap. It is not these cards. `graded` and `mastery` stay false. Ghidra's example remains a screen description. Knowledge document rows, when any exist, use trust `untrusted_source`. This inventory does not claim those rows are populated. Fetching a public page for this note is not a reviewed document in the repository.

None of the seven tools is live-eligible. None has a verified live demonstration.

## How the matrix grows

A later tool moves through this order. Skipping a step is a different review, not the default.

1. Add a row to `mycyberai/catalog.py` first. Until that row exists, there is no simulated module and no coverage row.
2. Add a simulated curriculum card that uses one of the existing risk classes, or a new class introduced in its own review. `execution_enabled` stays false.
3. Add explanation text pinned to that card, with beginner, intermediate, and advanced levels. If the card claims a teaching point, include the study text and the still-missing line. A drifted example fails closed.
4. Keep the simulation labeled. The card is the simulation. It is not a live demonstration.
5. Live review is separate. It is not implied by the catalog row, the card, the explanations, or a line in this file. Eligibility stays "none" until that review says otherwise, in a change that is allowed to say it.

`LIVE_EXECUTION_READINESS.md` already says a tool that is not in the catalog does not get a simulated card, and a tool without a simulated card does not get a live template. This file uses that rule.

Tools that are unsupported, restricted, hardware-dependent, or higher-risk get a row only after they are in the catalog, and the later-mark columns record why a live demonstration is withheld. A withheld tool can still have documentation and a simulation. The matrix must say which of those it has. It must not list the tool as available to run.

This file does not add that eighth row.

## Tests that lock the current rows

These are fixture tests. They are not live verification, and this inventory does not treat a past journal count as a new test run.

- `tests/test_kali_curriculum.py` — the seven cards, study notes, the reading log, the study overview, and the non-Windows Q1 refusal.
- `tests/test_curriculum_explanations.py` — seven tools, three levels, fourteen study points, closed execution and grade flags, previews pinned to the curriculum, still-missing lines matched to this file, documentation URLs matched to this file, TEST-NET-1 addresses, refusal of a learner command or target, no runner import, Q1 refusal. The module is not on the 206-test cloud allowlist.
- `tests/test_curriculum_explanation_api.py` — `GET /api/kali/curriculum/{tool_id}/explanation` for the seven ids; refusal of a command string, a target, an unknown id, or a query parameter; 409 without the drifted text when a pinned example drifts; no open, walkthrough mark, permission, or execution-audit row from fetching an explanation.
- `tests/test_simulated_authorization.py` — fixed preview and digest, refusal audit, approval that does not execute, command-field rejection, unarmed timeout, emergency-stop flag that does not call the laboratory, append-only cap, Q1 blocked.
- `tests/kali_curriculum_ui.cjs` — a Node DOM double for the explorer list, the study overview, and the teaching levels on the lesson card.

`CLOUD_TEST_POLICY.md` does not put `test_kali_curriculum` or `test_simulated_authorization` on the cloud allowlist. It does not name the two explanation modules either. They stay extra fixture coverage. A passing fixture test does not move a live column.

## What this file does not do

This inventory records documentation, simulated lessons, and closed live columns for seven tools. It does not grant live-execution eligibility. It does not verify a live demonstration. It does not set `execution_enabled` or `native_execution` to true. It does not restart, bypass, or replace Q1. It does not add a catalog tool. It does not publish or mirror the repository. No later phase in `MASTER_ROADMAP.md` is approved by a row in this matrix.
