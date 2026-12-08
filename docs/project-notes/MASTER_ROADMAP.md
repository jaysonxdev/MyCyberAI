# Master roadmap

**Planning only. This document does not authorize live execution, publication, installation, or deployment.**

It records the owner's development mission for MyCyberAI and the state of the tree at `8af040375bd459d76c852b6a06db9ce86de066b0` (main, after pull request 8). Writing a phase down does not approve that phase. A later change still needs its own review. If this note and the modules disagree, the modules and their tests win.

Companion files:

- `KALI_TOOL_COVERAGE.md` — coverage inventory for the seven catalog tools, and the start of the Phase H matrix
- `LIVE_EXECUTION_READINESS.md` — planning note for the gap between the simulated track and a real isolated demonstration
- `docs/SIMULATED_KALI_CURRICULUM.md`, `docs/KALI_TOOL_EXPLANATIONS.md`, `docs/SIMULATED_AUTHORIZATION.md` — what the current teaching track and authorization scaffold actually do

`LIVE_EXECUTION_READINESS.md` names commit `ae31849c5e811d2d4722a2caa3e7aa3b8c77810a` in its opening and says its revision only records teaching text already in that tree. The file on this commit is that revision. This roadmap was checked against `8af0403`, which is that revision on main. This roadmap does not edit the readiness note.

Nothing in this file starts a process, opens a socket, contacts a host, changes a flag, or selects an isolation design.

## 1. Ultimate goal

MyCyberAI becomes a comprehensive, local-first, AI-powered cybersecurity learning, research, and practical laboratory platform.

Simulated demonstrations are an intermediate development and validation stage. They are how the product teaches and how later designs get checked before any live laboratory work. They are not the final product. A simulation stays labeled as a simulation. The product must not present invented output as a run on the learner's computer or on a Kali virtual machine.

The final product is still local-first: the teacher runs where feasible on the learner's own machine, laboratory work stays inside an isolated lab the learner has authorized, and this private Origin repository is not published or mirrored as a side effect of building the product.

## 2. What the final product combines

These are end-state capabilities. Section 10 records which pieces exist today.

1. A knowledgeable cybersecurity AI teacher.
2. A comprehensive Kali Linux tool learning library covering the installed Kali catalog and its supported official packages.
3. A reviewed GitHub and open-source cybersecurity tool knowledge base.
4. An interactive isolated laboratory.
5. Authorized live tool demonstrations.
6. Detailed command and output explanations, including line-by-line explanation of authentic laboratory output after a real demonstration.
7. Personalized learning progress and preferences.
8. Practical exercises and assessments.
9. Research and documentation updates grounded in reviewed sources.

## 3. Teaching mission

### Every Kali tool the learner is meant to study

The teaching target is every tool in the installed Kali catalog and the official packages that catalog supports. This repository does not yet contain that catalog. `mycyberai/catalog.py` holds seven tools. Kali ships many more official packages and categories than those seven. `KALI_TOOL_COVERAGE.md` states how a tool enters the matrix. An eighth simulated module waits until the tool already exists in `catalog.py`.

For each tool that is in scope, the learning library teaches these fourteen points:

1. What the tool is and why it exists.
2. The problems it solves.
3. When to use it, and when not to.
4. A path from beginner through advanced.
5. Installation and dependencies.
6. Syntax and flags.
7. Safe examples.
8. How the tool works internally.
9. How to interpret output and errors.
10. Common mistakes and troubleshooting.
11. Authorized defensive use.
12. Legal and ethical considerations.
13. Exercises, quizzes, and laboratory assignments.
14. Verified documentation and sources.

The seven tools have a catalog row, a five-section catalog lesson, a simulated card, and beginner, intermediate, and advanced teaching text pinned to one fixed example. Each explanation payload also has a study paragraph and a still-missing line for every point in the list above. The paragraphs are pinned to that same example. The still-missing lines are the gaps: no ingested source chapter, no `x.x` restart, no install, no flag reference, no second worked example, no trace of a run, no real error catalog, no host troubleshooting procedure, no authorization, no legal review, no quiz score, and no laboratory assignment. `KALI_TOOL_COVERAGE.md` is the inventory. Filling a remaining gap is a writing and review task. It does not make the tool executable.

### Foundations

The same teacher also covers cybersecurity foundations, not only Kali command lines. The foundations list is networking, operating systems, programming, cryptography, web security, forensics, reverse engineering, incident response, vulnerability assessment, and related topics.

What the tree has for foundations is prompt guidance plus a small set of fixed simulations. Teacher, Research, and Serious prompts in `mycyberai/modes.py` name these subject areas and tell the model to separate evidence from inference. `mycyberai/demonstrations.py` has seven fixed topics (`http`, `sqli`, `auth`, `xss`, `traffic`, `permissions`, `incident`). A preview that is not `SIMULATED` is refused with `LIVE is disabled`. Those topics are not a foundations syllabus, and they are not Kali tool coverage.

### The `x.x` signal

Product requirement: when the learner types `x.x`, the teacher simplifies the explanation and teaches the current topic again from the beginning.

That requirement is not implemented. Teacher Mode already recognizes `x.x` and `simplify` as a request for help. `mycyberai/modes.py` tells the model to stay on the last concept, use easier words and a different analogy, not to advance, and not to repeat the previous explanation verbatim. The same turn is capped at three short sentences. The README describes the same command as staying on the current concept. The simulated Kali cards have no `x.x` handler. Restarting a tool lesson from the beginning, in simpler language, is still work to design. Recording the requirement here does not change the prompt.

## 4. Live demonstrations

Live demonstrations are a core long-term objective. The intended learner flow is:

1. Select a tool.
2. Review the proposed exercise.
3. Authorize it when the exercise requires authorization.
4. Observe a real demonstration in a controlled laboratory.
5. Read an explanation of the authentic output, line by line.

Tools do not all run under the same conditions. The coverage matrix has to be able to mark, before any live review, that a tool needs special hardware, a license, a specialized target, elevated permission, or a higher-risk procedure. Those marks are planning labels. Applying one later is not permission to run the tool, and leaving one blank is not a clearance.

Some tools cannot safely or practically be demonstrated live. For those, the product provides a realistic simulation, a documented workflow, and an explanation. The simulation carries a simulation label. It is never described as live execution.

`LIVE_EXECUTION_READINESS.md` section 6 names GNU strings as a possible first read-only candidate and lists prerequisites that are not met. That section says it is not permission to run the tool. This roadmap does not adopt that candidate and does not reject it. Phase E below is the point at which a later review would have to approve one demonstration explicitly.

## 5. GitHub and open-source tool knowledge

Open-source tool integration is on the roadmap. The intended work, each piece under its own review, is:

- discovery of tools and projects
- metadata and release tracking
- documentation ingestion
- license and dependency review
- version-compatibility notes
- security and maintenance assessments
- searchable knowledge
- AI lessons grounded in sources that have been reviewed
- update notifications

Documentation ingestion stays separate from executable installation. The product does not automatically trust, install, or execute arbitrary GitHub code. A third-party install or an executable integration needs a separate approval. A documentation row is not that approval.

This private Origin repository is not published and is not mirrored by this roadmap. Mirroring it, or publishing it, needs explicit approval of its own. GitHub integration in the product is about reviewed external tool knowledge. It is not a decision to push this repository to GitHub.

What exists today is narrower. `mycyberai/catalog.py` stores one documentation URL per tool. Binwalk's URL points at a GitHub repository. That is a link. The page is not ingested. `mycyberai/knowledge/` can store package inventory and document rows, and document rows default to trust `untrusted_source`. The read path in `mycyberai/knowledge/protocol.py` allows only `diagnostics`, `inventory`, `package`, and `document`. The protocol comment says no raw command operation exists. `MYCYBERAI_KALI_SSH_ENABLED` defaults off. `mycyberai/intelligence/updates.py` can read Ollama release metadata and records that no assets are downloaded. None of these pieces is a reviewed GitHub cybersecurity tool knowledge base.

## 6. Local teacher

The teacher is a local Qwen model reached through Ollama. The long-term behavior is:

- teach interactively at the learner's skill level
- remember progress and preferences
- explain commands line by line
- retrieve from verified documentation
- set exercises and evaluate answers
- explain genuine laboratory results
- identify uncertainty instead of inventing outputs
- run locally where feasible
- accept a later model change without a tight coupling to one model build

Hardware limits stay in view. The application is a single-user local service. README states one model generation at a time and one worker. `OLLAMA_URL` must be a loopback HTTP endpoint (`mycyberai/config.py`). The default model setting is `qwen2.5:7b`, and the default vision model setting is `qwen2.5vl:7b`. A future isolated lab would be a separate Kali virtual machine, not a process inside the chat request. This roadmap records no machine identifiers and no capacity measurements. Model size, context, and any later laboratory work have to fit the Windows host and that virtual machine. Those limits are a design constraint, not a specification of a particular computer.

| Teacher requirement | What the tree already has | What remains |
| --- | --- | --- |
| Interactive teaching at a skill level | Teacher Mode levels `beginner`, `intermediate`, `advanced`, stored per conversation. Serious Mode has a separate technical depth. Explanation depth is `quick`, `deep`, or `mastery`. | Level changes are prompt instructions. README states that teaching style is model-guided and that Qwen can be verbose or wrong. There is no deterministic lesson engine. |
| Remember progress and preferences | Conversation level, depth, and mode. For the seven simulated lessons: opens, walkthrough marks, and local notes. `GET /api/learning/overview` recommends the next unread lesson in curriculum order. | `graded`, `mastery`, and `permission` stay false. README states that no learner scores or inferred ability profiles are stored. Notes and the reading log are not tied to an account. The app has no accounts. |
| Explain commands line by line | Catalog lessons and simulated cards explain each part of one fixed example. Teaching payloads add plain language, and each simulated line has an observation and a guess. | The explanation is pinned to that one example. Authentic output from a laboratory run has no explainer, because no catalog tool runs. |
| Retrieve verified documentation | Catalog rows carry an official documentation URL. Knowledge document rows, when a sync has stored them, are marked `untrusted_source`. The teacher prompt says to cite supplied sources and not invent URLs. | The seven lessons do not include ingested, reviewed source text. A URL in the catalog is not a retrieved document. |
| Exercises and evaluation | Each of the seven tools has one practice question. The intermediate explanation includes a better answer. Teacher Mode can be asked for one text-only practice item. | Nothing is graded. A better answer is study text. Walkthrough marks mean the learner finished reading. |
| Explain genuine laboratory results | Prompts forbid claiming that a tool ran. Demonstrations and the Kali cards label output as simulated. | Genuine laboratory results do not exist on this path. Explaining them waits on a live demonstration that is not approved. |
| Identify uncertainty | Prompts tell the model to distinguish evidence from inference and not to invent citations, versions, or outputs. Curriculum text separates an observation in the fiction from a guess. | This is instruction text. It is not a checker that can reject an invented answer. |
| Work locally | Ollama is loopback-only. Research online and the research scheduler default off. The app does not pull models. | Local inference still depends on a model the operator obtained separately. Cloud tests do not load that model. |
| Later model changes | `MYCYBERAI_MODEL` is a setting. The Ollama client posts to the configured local model name. | Teaching behavior is the prompt text in `mycyberai/modes.py`, and the default model name is a specific Qwen tag. There is no separate lesson runtime that stays stable across model changes. Loose coupling is still a requirement. |

## 7. Live-execution engineering program

The program below is the planning sequence for a later laboratory. Each phase needs its own explicit approval. Merging this document does not start the next phase, and it does not make live execution imminent.

`LIVE_EXECUTION_READINESS.md` already contains a narrower phase list (phase 0 for the current simulated product, then phases 1 through 5) and six unapproved design proposals in its section 4. Those proposals stay unapproved. This roadmap does not choose among them, does not replace them, and does not treat either phase list as a selected design.

| Phase | Planning intent | Standing of this document |
| --- | --- | --- |
| A | Complete the teaching platform and a verified tool knowledge base. | This is the learning work that can proceed inside today's permissions: lessons, explanations, sources that are reviewed as documents, and the coverage matrix. A document is not an install and not a run. |
| B | Expand simulated demonstrations, command previews, tool-specific policies, audit logs, and safety testing. | Not approved. The current authorization scaffold is `AUTHORIZATION_INFRASTRUCTURE_ONLY`. The curriculum safety payload is `DESIGN_ONLY`. |
| C | Produce a reviewed isolated-lab architecture and threat model. | Not approved. No isolation design is selected. Section 11 lists the gap. Section 4 of the readiness note lists proposals and says a later review would have to pick, reject, or replace them in writing. |
| D | Validate isolation, authorization, target allowlists, command restrictions, resource limits, output handling, emergency stop, and failure recovery. | Not approved. Validation of a design cannot start until a review has selected a design. |
| E | Obtain explicit approval for a first low-risk, read-only live demonstration against an authorized lab target. | Not approved. The GNU strings write-up in the readiness note is a proposal in that file. It is not the approval this phase requires. |
| F | Validate authentic results, security controls, and recovery procedures before expanding. | Not approved. A failed or unconfirmed stop stops expansion. The readiness note already says that for its own phase 1. |
| G | Gradually add further reviewed, tool-specific laboratory demonstrations. Higher-risk capabilities need additional approvals. | Not approved. Order and eligibility stay in the coverage matrix. A new live template requires a simulated card first, and a simulated card requires a catalog row first. |
| H | Maintain a comprehensive tool-coverage matrix showing which tools are documented, simulated, verified for live use, restricted, or unsupported. | `KALI_TOOL_COVERAGE.md` starts the matrix for the seven catalog tools. None of them are verified for live use. Growing the matrix to the rest of Kali is later work and is not approved by creating the file. |

Across every phase: `execution_enabled` and `native_execution` in the simulated modules stay false until a reviewed change on a new path says otherwise. Cloud tests keep the lab, Kali SSH, and the live teacher off. Q1 stays blocked, as section 8 requires.

## 8. The Q1 communication experiment

The existing Q1 communication experiment remains blocked.

Q1 is the Windows-only native custody path under `mycyberai/tutor/`, centered on `Native` in `mycyberai/tutor/q1_native.py`. On a non-Windows host `Native()` raises `PermissionError('Windows Q1 unavailable')`. `CLOUD_TEST_POLICY.md` opens with "Q1 remains BLOCKED" and says offline passes do not authorize activation. The curriculum index, the safety payload, the study overview, the explanation payloads, and every `execution_audit` row publish or constrain `q1` to `BLOCKED`.

This roadmap does not restart Q1, bypass Q1, or activate an alternative live connection. A different connection would need a separately reviewed design and explicit approval. No such design is selected here. The proposals in section 4 of `LIVE_EXECUTION_READINESS.md` are not that approval. No live Kali execution is authorized by this document or by `KALI_TOOL_COVERAGE.md`.

## 9. Experience goals

These are product surfaces to build toward. The current-state column is what this commit actually contains.

| Surface | Goal | Closest piece in this tree |
| --- | --- | --- |
| AI teacher chat | Interactive teaching at the learner's level, including `x.x` as a full restart in simpler language | Teacher, Research, and Serious chat exist. `x.x` simplifies the last concept in at most three sentences. |
| Kali tools explorer | Browse the learning library | The explorer reads `/api/kali/curriculum` and shows the seven simulated cards (`static/kali-curriculum.js`). |
| Searchable lessons | Find a lesson by tool, topic, or level | The catalog is seven tools. There is no lesson search index. |
| Beginner, intermediate, and advanced paths | Structured paths, not only a prompt knob | The seven tools have three explanation levels. Foundations do not. |
| Demonstration workspace | Watch a demonstration with its status visible | Simulated cards and `/api/demonstrations` previews. No live workspace. |
| Command preview and authorization | See the exact action and confirm it before anything runs | Routes under `/api/authorization/simulated` show a fixed preview and record a digest. The static explorer does not call those routes. An approval does not run the preview. |
| Authentic output viewer | Line-by-line explanation of a real run | Simulated lines are explained. There is no authentic output. |
| Notes and history | Learner notes and a reading log | Local notes, opens, and walkthrough marks, capped at 200 rows each. |
| Progress dashboard | Progress that is honest about what it measures | `GET /api/learning/overview` counts not-opened, opened, and walkthrough-marked for seven lessons. It is study history. `permission` is false. |
| Exercises and quizzes | Practice that can be assessed | One ungraded practice question per simulated tool. Quizzes in Teacher Mode are prompt-guided and unscored. |
| Research dashboard | Research updates from reviewed sources | A research workspace exists and defaults to offline. It is not the GitHub tool knowledge base in section 5. |
| Simulation versus live status | The learner can always tell which is which | Cards use `SIMULATED EXAMPLE` and `SIMULATED OUTPUT - not executed`. Explanation status is `TEACHING_TEXT_ONLY`. No control in this track can show a live run, because nothing in this track runs. |

## 10. Current state

Checked in the tree at `8af040375bd459d76c852b6a06db9ce86de066b0`. The study-point sentence in the explanation bullet below was added in a later teaching revision. That sentence is checked against `mycyberai/curriculum_explanations.py`. It does not rewrite the rest of this snapshot.

- The read-only catalog in `mycyberai/catalog.py` has exactly seven tools: Nmap, Wireshark / TShark, Ghidra, Binwalk, Volatility 3, YARA, and GNU strings.
- `mycyberai/kali_curriculum.py` has a simulated card for each of those ids. Curriculum order is `strings`, `yara`, `binwalk`, `ghidra`, `volatility`, `wireshark`, `nmap`. `SAFETY_DESIGN['status']` is `DESIGN_ONLY`. `execution_enabled` and `native_execution` are false. `q1` is `BLOCKED`. Each roadmap entry sets `risk_placeholder` true. `tool_card` sets `risk.placeholder` true and `risk.live_assessment` false.
- `mycyberai/curriculum_explanations.py` holds beginner, intermediate, and advanced text for the same seven examples, plus fourteen study points with still-missing lines. Status is `TEACHING_TEXT_ONLY`. `simulation` is true. `explanation` returns `None` for any other id. The text is pinned to the curriculum example and fails closed if the example drifts. The study points do not close the live columns. `KALI_TOOL_COVERAGE.md` records the gaps.
- `GET /api/kali/curriculum/{tool_id}/explanation` is on the lesson-progress router in `mycyberai/lesson_progress.py`. It returns that payload for one of the seven catalog ids. A command string, a target, an unknown id, or a query parameter is refused. A drifted example returns 409 and does not send the drifted text. Fetching an explanation does not record an open, mark a walkthrough, grant permission, or write an execution-audit row.
- Study overview and the reading log are on the same router. `GET /api/learning/overview` and `GET /api/learning/progress` summarize opens, walkthrough marks, and notes. `graded`, `mastery`, and `permission` stay false. `q1` stays `BLOCKED`. The overview recommends the next lesson from reading history. The recommendation is not a grade and not permission.
- `mycyberai/simulated_authorization.py` is an authorization scaffold. Status is `AUTHORIZATION_INFRASTRUCTURE_ONLY`. `ensure()` raises if the curriculum ids diverge from `TOOLS` or if the count is not seven. Routes under `/api/authorization/simulated` show a fixed preview and digest, append a refusal or an `approval_recorded` row, and expose an emergency-stop flag. `request` after a matching approval still records `execution_not_enabled`. The scaffold does not execute the preview.
- `LIVE_EXECUTION_READINESS.md` is planning only. Its own header says it is not an authorization to execute.
- Q1 remains `BLOCKED`, as section 8 describes.
- `execution_enabled` and `native_execution` are false on the curriculum, the explanations, the study overview, the catalog lessons, the demonstrations, and the authorization scaffold. The `execution_audit` table checks `execution_enabled = 0`, `native_execution = 0`, `ran = 0`, `label = 'SIMULATED'`, and `q1 = 'BLOCKED'`.

Adjacent planes exist and are not a runner for these seven templates. `DisabledExecutor.execute` in `mycyberai/execution.py` raises `NotImplementedError('VM execution is disabled in v0.2')`. `ProtectedBrokerClient` in `mycyberai/integration_boundary.py` is not registered in FastAPI, and its comment says live transport is absent. `MYCYBERAI_LAB_ENABLED`, `MYCYBERAI_KALI_SSH_ENABLED`, and `MYCYBERAI_LIVE_TEACHER_ENABLED` default off in `mycyberai/config.py`. `lab_runner/protocol.py` allowlists only `host_discovery` and `tcp_ports`. `mycyberai/kali_workspace.py` reports `gate_a` `BLOCKED`, `gate_b` and `gate_c` `UNAUTHORIZED`, and `execution_enabled` false. This roadmap does not turn any of those planes on.

## 11. Blockers before a first verified live demonstration

This section is the gap between the simulation-only system above and the first verified live laboratory demonstration. It follows `LIVE_EXECUTION_READINESS.md` and the modules named there. It does not select a Q1 alternative, an isolation design, or a later phase. The proposals in section 4 of the readiness note, and phases 1 through 5 of that note, remain unapproved proposals in that file.

1. **No curriculum runner.** No module accepts the seven previews as an allowlist for a process. `docs/SIMULATED_AUTHORIZATION.md` states there is no proposal queue. An `approval_recorded` row is not a job.
2. **No isolation boundary for these templates.** The laboratory code is an Nmap scope check for `host_discovery` and `tcp_ports`, and `MYCYBERAI_LAB_ENABLED` defaults off. A static file read, a saved artifact, a GUI walkthrough, and a network example need boundaries this tree does not contain. No isolation design is selected.
3. **Authorization does not mean "run".** `approve` appends a simulated decision. `request` after a matching digest still appends `refusal` with reason `execution_not_enabled`.
4. **No live command contract.** The digest covers the lesson preview, the template id, the kind (`command` or `screen`), the label `SIMULATED`, and the timeout. Learner arguments are not accepted, so they are not in the digest. A live argument vector would be a new contract.
5. **The audit cannot record a real outcome.** `execution_audit` checks `label = 'SIMULATED'`, `ran = 0`, `execution_enabled = 0`, `native_execution = 0`, and `q1 = 'BLOCKED'`. Update and delete abort.
6. **The timeout is not armed.** Responses carry `timeout_seconds: 30`, `timeout_armed: false`, and `timeout_status: NOT_ARMED`. The scaffold never writes `TIMED_OUT`.
7. **The authorization stop does not stop a laboratory.** The flag refuses new simulated decisions. Its message says no laboratory or host kill path was called. It does not join `emergency_stop` in `mycyberai/api.py`.
8. **No operator identity on the audit.** The app has no accounts. Rows are not tied to a conversation.
9. **No lab-owned fixture.** Names in the lessons (`sample.bin`, `lab-rules.yar`, `firmware-lab.bin`, `lab-memory.raw`, `lab.pcap`) are fictional. The Ghidra card is a screen description. `shell_command` is false for that card.
10. **No written laboratory authorization in this repository.** `CLOUD_TEST_POLICY.md` states that offline passes do not authorize activation, deployment, VMware or network changes, unrestricted Kali execution, or collection of host evidence.
11. **The VM executor is disabled.** `DisabledExecutor.execute` raises `NotImplementedError`. The module comment says the interface is not exposed as a route, accepts no arbitrary shell string, and must not hold root credentials.
12. **The broker is unregistered.** `ProtectedBrokerClient.check` fails closed unless an external authority, transport, and audit are all present. A lease object is not a signature. Its operation names are a protected-browser vocabulary, not the seven Kali templates.
13. **Laboratory, SSH, and live-teacher flags default off.** `MYCYBERAI_LAB_ENABLED`, `MYCYBERAI_KALI_SSH_ENABLED`, `MYCYBERAI_LIVE_TEACHER_ENABLED`, `MYCYBERAI_RESEARCH_ONLINE`, and `MYCYBERAI_RESEARCH_SCHEDULER` default off. The knowledge SSH client has no raw command operation. Kali workspace gate A is `BLOCKED`.
14. **Q1 is blocked, and no substitute is approved.** The simulated modules do not call `Native`. Restarting Q1, bypassing it, or standing up a different live connection is outside this document. Section 8 is the standing decision.

Until a later review closes the items it actually selects, the demonstration this track can give is the simulated card.

## 12. What to work on next

Learning value comes first, inside the permissions the tree already has.

- Deepen the seven tools toward the fourteen teaching points in section 3, still as text, still with `execution_enabled` false, and still pinned so a drifted example fails closed.
- Add a foundations path only as study material. The seven demonstration topics are not that path.
- Design the `x.x` restart as a product change of its own. The current three-sentence simplification is not that design.
- Keep every simulation labeled, and keep the coverage matrix honest when a catalog row is added.
- Prepare execution architecture as writing for a separate review: a threat model, a chosen isolation boundary, and the refusal tests the readiness note already lists. Preparing that writing is Phase C work only when a review opens Phase C. This file does not open it.

Execution work waits. Phases B through H are not tasks to start because they appear in this file.

## 13. Boundaries

- Do not modify the original Windows project without a separate approval.
- Keep this Cursor Origin repository private. Do not publish it or mirror it without explicit approval.
- Do not expose secrets, credentials, machine identifiers, or Q1 evidence.
- Do not weaken security controls to make tests pass.
- Do not incur costs or share private repository data with additional services without approval.
- Absence of a control, a catalog row, a test, or a written approval does not authorize the action that is missing.
- Do not set `execution_enabled` or `native_execution` to true in the simulated modules.
- Do not add a catalog tool, write a runner, change Q1, or connect to Kali from a documentation change.

## 14. What this document does

This document defines the end goal and the planning priorities. It does not expand current execution, publication, installation, or deployment permissions. No later phase is approved by writing it down. No live Kali execution is authorized.
