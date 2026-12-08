# Live execution readiness

**Planning only. This document is not an authorization to execute.**

It records what the tree at `ae31849c5e811d2d4722a2caa3e7aa3b8c77810a` already contains, and what would still have to be designed, reviewed, and explicitly approved before MyCyberAI could demonstrate a real Kali Linux tool in an isolated lab. Reading it does not approve a lab, arm a runner, change a flag, or make Q1 available.

Nothing in this file starts a process, opens a socket, contacts a host, or changes a security boundary. `execution_enabled` and `native_execution` stay false in the modules cited below. Q1 stays `BLOCKED`. Network addresses that appear in the simulated lessons stay on TEST-NET-1 (`192.0.2.0/24`). This report does not repeat private host addresses, account identifiers, or machine names from the configuration.

## 1. Current architecture and missing components

The product today is a local teaching application with several adjacent control planes. The seven-tool Kali track is a study aid. It is not a runner.

### What exists for the seven-tool track

| Piece | Where | Status in code |
| --- | --- | --- |
| Read-only catalog of seven tools | `mycyberai/catalog.py` | Reference data: id, category, description, documentation link, example text. Opening a documentation link is a browser action outside this app. The catalog does not install or run a tool. |
| Simulated curriculum | `mycyberai/kali_curriculum.py`, `docs/SIMULATED_KALI_CURRICULUM.md` | `SAFETY_DESIGN['status']` is `DESIGN_ONLY`. `execution_enabled` and `native_execution` are false. `q1` is `BLOCKED`. Each card is a fixed preview plus invented output. |
| Study notes, reading log, study overview | `mycyberai/lesson_progress.py`, mounted from `mycyberai/api.py` | `GET /api/learning/overview` and `GET /api/learning/progress` summarize opens, walkthrough marks, and notes. `graded`, `mastery`, and `permission` stay false. `q1` stays `BLOCKED`. The overview recommends the next lesson from reading history. It is not a grade and not permission. |
| Teaching explanations | `mycyberai/curriculum_explanations.py`, `docs/KALI_TOOL_EXPLANATIONS.md`, route in `mycyberai/lesson_progress.py`, card in `static/kali-curriculum.js` | Status `TEACHING_TEXT_ONLY`. Three levels (beginner, intermediate, advanced) explain the same seven fixed examples. `explanation` returns `None` for any other id. `GET /api/kali/curriculum/{tool_id}/explanation` returns that payload for one of the seven catalog ids. The handler is on the existing lesson-progress router. `mycyberai/api.py` was not changed for that route; it already mounts the router and does not import the teaching module. The simulated lesson card shows the three levels. Continue from the study overview still opens the recommended card, and that card includes the teaching text. Opening that card still records an open through the existing visit route. Fetching an explanation does not record an open, mark a walkthrough, grant permission, or write an execution-audit row. Opening a catalog lesson still does not record an open. Switching levels only changes the on-page text and does not execute anything. A command string, a target, an unknown id, or a query parameter is refused. If a curriculum example drifts, the route returns 409 and does not send the drifted text. |
| Authorization scaffold | `mycyberai/simulated_authorization.py`, `docs/SIMULATED_AUTHORIZATION.md` | Status `AUTHORIZATION_INFRASTRUCTURE_ONLY`. Routes under `/api/authorization/simulated` show a fixed preview and digest, append a refusal or an `approval_recorded` row, and expose an emergency-stop flag. An approval does not run the preview. |

The curriculum order in `TRACK` is `strings`, `yara`, `binwalk`, `ghidra`, `volatility`, `wireshark`, `nmap`. `ensure()` in the authorization module raises if those ids ever diverge from `TOOLS` or if the count is not seven. Catalog hooks are a learning cross-reference. `docs/SIMULATED_KALI_CURRICULUM.md` states that they do not mark a tool installed and do not enable the knowledge SSH inventory.

### Adjacent planes that are not this runner

These modules exist in the tree. None of them is bound to the seven simulated templates, and none of them is turned on by this document.

- `mycyberai/execution.py` defines `LabExecutor` and `DisabledExecutor`. `execute` raises `NotImplementedError` with the message `VM execution is disabled in v0.2`. The module comment says the interface is not exposed as a route, accepts no arbitrary shell string, and must not hold root credentials.
- `mycyberai/integration_boundary.py` defines `ProtectedBrokerClient`. The class comment says no instance is registered in FastAPI and live transport is absent. `check` fails closed unless an external authority, transport, and audit are all present. A lease object is not a signature.
- `mycyberai/laboratory/` plus `lab_runner/` is a disabled-by-default laboratory for two experiment kinds only: `host_discovery` and `tcp_ports` (`lab_runner/protocol.py`, `KINDS`). `MYCYBERAI_LAB_ENABLED` defaults to off in `mycyberai/config.py`. The dashboard in `mycyberai/laboratory/routes.py` reports `capture_enabled` false and `mitm_enabled` false. `mycyberai/laboratory/packets.py` returns `blocked_topology_verification_required` and `execution_enabled` false for a capture plan. The runner builds a fixed Nmap argument vector (`nmap_argv`) and rejects a plan whose `argv` does not match. That plane cannot represent GNU strings, YARA, Binwalk, Ghidra, Volatility, or a saved-capture read.
- `mycyberai/knowledge/ssh.py` and `mycyberai/knowledge/protocol.py` are a read-only SSH inventory path. `ReadRequest.operation` is only `diagnostics`, `inventory`, `package`, or `document`. The protocol comment says no raw command operation exists. `MYCYBERAI_KALI_SSH_ENABLED` defaults to off. The client rejects any endpoint other than the one pinned in settings (`unapproved_endpoint`). This report does not repeat that address.
- `mycyberai/kali_workspace.py` reports `gate_a` `BLOCKED`, `gate_b` and `gate_c` `UNAUTHORIZED`, and `execution_enabled` false. Browser states beyond disconnected are described as offline fixtures. The runtime adapter is absent.
- `mycyberai/live_teacher.py` is constructed with `enabled=settings.live_teacher_enabled`. That flag defaults to off. Cloud policy keeps `MYCYBERAI_LIVE_TEACHER_ENABLED=0`.
- The intelligence kill switch (`mycyberai/intelligence/repository.py`, `killed` / `kill`) is wired from `emergency_stop` in `mycyberai/api.py` to the knowledge SSH disconnect, `laboratory.emergency()`, the research workspace, teacher-command cancellation, the live teacher, and tutor close. `LabPolicy` denies a non-cancel action while that switch is active.
- Q1 is a separate Windows host-custody path. See section 4. The curriculum, the explanations, and the authorization scaffold all publish `q1: BLOCKED` and do not call it.

### What is still missing before a real isolated demonstration

A person who can read a simulated card, mark a walkthrough, or record a digest still cannot run a Kali tool. The missing parts are structural:

1. **No curriculum runner.** `docs/SIMULATED_AUTHORIZATION.md` states there is no proposal queue. An `approval_recorded` row is not a job a later bug could pick up and run. No module accepts the seven previews as an allowlist for a process.
2. **No isolation boundary for those templates.** The laboratory boundary is an Nmap scope check on a narrow private or loopback network, and it is off unless separately provisioned. A static file inspection needs a different boundary: a lab-owned fixture, no shell, and no network. That boundary is not in the tree.
3. **No authorization that means "run".** `approve` appends a simulated decision. `request` after a matching digest still appends `refusal` / `execution_not_enabled`.
4. **No live command contract.** The digest covers the lesson preview, the template id, the kind (`command` or `screen`), the label `SIMULATED`, and the timeout (`bound_material` in `mycyberai/simulated_authorization.py`). Learner arguments are not part of the digest because they are not accepted. A live argv would be a new contract.
5. **No audit that can record a real outcome.** The `execution_audit` table checks `label = 'SIMULATED'`, `ran = 0`, `execution_enabled = 0`, `native_execution = 0`, and `q1 = 'BLOCKED'`.
6. **No armed timeout.** Responses carry `timeout_seconds: 30`, `timeout_armed: false`, and `timeout_status: NOT_ARMED`. The scaffold never writes `TIMED_OUT`.
7. **No emergency stop that stops a lab.** The authorization flag refuses new simulated decisions. Its own message says no laboratory or host kill path was called. It does not join `emergency_stop` in `mycyberai/api.py`.
8. **No operator identity on the audit.** The app has no accounts. Rows are not tied to a conversation (`docs/SIMULATED_AUTHORIZATION.md`).
9. **No lab-owned fixture.** File names in the lessons (`sample.bin`, `lab-rules.yar`, `firmware-lab.bin`, `lab-memory.raw`, `lab.pcap`) are fictional. The Ghidra card is a screen description, not a shell command.
10. **No written lab authorization recorded in this repository.** `CLOUD_TEST_POLICY.md` states that offline passes do not authorize activation, deployment, VMware or network changes, unrestricted Kali execution, or collection of host evidence.

Until those gaps are closed by later, separately approved changes, the safe demonstration of this track is the simulated card itself.

## 2. Tool risk classification and realistic coverage of the Kali catalog

`RISK_CLASSES` in `mycyberai/kali_curriculum.py` defines four teaching labels. The module docstring says they are teaching placeholders, not scores, and not permission to run a tool. `risk_placeholder` is true on the roadmap, and each card sets `live_assessment` to false. The classes below are the labels the code already uses. They are not a new scoring system.

| Order | Catalog id | Title | Risk class in `TRACK` | What the fixed example is |
| --- | --- | --- | --- | --- |
| 1 | `strings` | GNU strings | `static_read` | `strings -a sample.bin`. `sample.bin` is an invented name. The lesson reads no file and does not execute a sample. |
| 2 | `yara` | YARA | `static_read` | `yara lab-rules.yar sample.bin`. A match in the fiction is not a malware verdict. The file is not executed. |
| 3 | `binwalk` | Binwalk | `static_read` | `binwalk firmware-lab.bin`. A signature hit is a clue. The lesson does not extract or install firmware. |
| 4 | `ghidra` | Ghidra | `interface_walkthrough` | A screen description: open a fictional sample in a new project and select Auto Analyze. `shell_command` is false. No project is created. |
| 5 | `volatility` | Volatility 3 | `saved_artifact` | `vol -f lab-memory.raw windows.info`. The snapshot name is fictional. The computer's memory is not read. |
| 6 | `wireshark` | Wireshark / TShark | `saved_artifact` | `tshark -r lab.pcap -c 2`. Addresses in the invented lines are `192.0.2.10` and `192.0.2.20`. No capture is opened and no packet is collected. |
| 7 | `nmap` | Nmap | `simulated_network_example` | `nmap -sV 192.0.2.10`. The address is TEST-NET-1 documentation space. The card does not contact it. The risk note says a real lab would need separate scope, approval, a timeout, and an emergency stop. |

`static_read` is the earliest class in the teaching order: the example names a fictional file, and the lesson neither reads a file nor runs a sample. `saved_artifact` names a fictional capture or snapshot and opens nothing. `interface_walkthrough` describes a screen and starts no project. `simulated_network_example` uses a documentation address and sends no packet. Within `static_read`, the curriculum places GNU strings first because the lesson is limited to readable text. YARA adds a written pattern and an explicit warning against a malware verdict. Binwalk's listed mistakes include extracting or running firmware from a pattern match. Those differences are teaching notes. They are not a measurement of a live system.

### Coverage is a teaching subset

`TOOLS` contains exactly those seven entries, in catalog order Nmap, Wireshark / TShark, Ghidra, Binwalk, Volatility 3, YARA, GNU strings. Categories present are Networking, Reverse engineering, Firmware, Forensics, Malware analysis, and Static analysis. Kali as a distribution ships a large package set across many more categories (wireless, web application testing, password auditing, exploitation frameworks, and others). This repository does not catalog those packages, does not claim they are installed, and does not have simulated cards for them.

`DEVELOPMENT_JOURNAL.md` records the standing rule for the teaching track: add a further simulated tool only when it already exists in `mycyberai/catalog.py`. The journal also records that the catalog has no eighth tool, so no eighth simulated module exists. `curriculum_explanations.py` pins the seven previews and fails closed if a card drifts. The explanation route returns 409 in that case and does not send the drifted text. That pin is a teaching safeguard. It is not a live allowlist.

### How coverage could expand later

This is a proposal for later reviews. It does not add a tool, and it does not make any tool executable.

1. A new teaching tool starts as a row in `mycyberai/catalog.py`, then a simulated card with one of the existing risk classes (or a new class added in its own review), then explanation text pinned to that card. `execution_enabled` stays false through those slices.
2. The authorization scaffold stays limited to templates that already have a simulated card. `ensure()` already refuses a catalog/curriculum mismatch. A later live allowlist, if one is ever approved, should stay a subset of that simulated catalog rather than a side list of free-form commands.
3. Order of any future live consideration follows the teaching order: `static_read` before `saved_artifact`, then `interface_walkthrough`, then `simulated_network_example`. Network documentation stays on TEST-NET-1. A real address would belong only to a separately authorized isolated lab, and only inside a scope check comparable to `validate_scope` in `lab_runner/protocol.py`.
4. Tools whose ordinary use is extraction, execution of a sample, live capture, or probing a host are out of the first demonstration even if a simulated card is added later. Adding the card would still be a documentation change until its own execution review.
5. Matching the full Kali package set is not a goal of the next slices. Breadth without an isolation boundary, a fixed template, and an audit that can record the outcome would widen the teaching text while leaving the runner gap unchanged.

## 3. Isolation, authorization, audit, and emergency-stop requirements

The scaffold already records a simulated decision. A real lab would need controls that can constrain a process. The two must not be confused.

### What the scaffold already records

From `mycyberai/simulated_authorization.py` and `docs/SIMULATED_AUTHORIZATION.md`:

- **Fixed preview.** `GET /api/authorization/simulated` and `GET /api/authorization/simulated/templates/{template_id}` show the curriculum preview. Ghidra's preview is the screen description. The digest is SHA-256 over canonical JSON of catalog id, kind, label `SIMULATED`, preview text, template id, and `timeout_seconds` 30.
- **Human decision that does not execute.** `POST /api/authorization/simulated/attempts` accepts only `template_id`, `digest`, and `action`. `approve` with the matching digest appends `approval_recorded`. `request` with no matching approval appends `refusal` / `unapproved`. `request` after a match appends `refusal` / `execution_not_enabled`. Any other action, a mismatched digest, or an unknown template is a refusal.
- **Command-shaped fields rejected.** Extra fields are rejected. Names that look like a command, target, timeout, or run are refused as `command_field`. The submitted text is not stored and is not echoed.
- **Append-only simulated audit.** `execution_audit` is a different table from `lesson_notes`, `lesson_activity`, and `lesson_study_state`. Triggers abort `UPDATE` and `DELETE`. The table stops at 200 rows and then refuses the next insert. Nothing is deleted. Recorded outcomes are only `refusal`, `approval_recorded`, and `stop`. A row cannot say the template ran.
- **Unarmed timeout.** Every preview and audit response carries `timeout_armed: false` and `timeout_status: NOT_ARMED`. A request cannot set the timeout. `_timeout_ok` requires the constant to stay an integer from 1 to 60. The value is 30.
- **Local emergency-stop flag.** `POST /api/authorization/simulated/emergency-stop` accepts only `engaged: true` or `engaged: false`. While engaged, approve and request are refusals with reason `emergency_stop`. Releasing the flag does not start work and does not replay an approval. The response states that no laboratory or host kill path was called. `emergency_stop_calls_laboratory` and `host_kill_invoked` are false in `_flags`.

The curriculum safety text in `SAFETY_DESIGN` points at this scaffold and still says the curriculum itself has no approve or run endpoint. Study notes and the reading log remain learning history. They are not this audit.

### What a real lab would still need

Each item below is a requirement statement for a future review. This slice does not implement it.

- **An isolation boundary that exists before the process.** For a file-inspection demo, the boundary is a lab-owned directory and a lab-owned fixture, a fixed argument vector, an unprivileged identity, and no route to a network. For any later network demo, the boundary is an explicitly authorized lab network, a scope check, and a single pinned host. The current laboratory code already refuses privileged groups and a root uid for its own runner (`runner_identity` in `lab_runner/protocol.py`) and refuses personal SSH identities for the lab key (`Credentials.validate` in `mycyberai/laboratory/transport.py`). Those checks apply to the Nmap plane. They are not attached to `strings` or the other six cards, and this document does not turn that plane on.
- **Explicit authorization of one template.** A fresh human confirmation, bound to a digest of the exact template that would run, distinct from the simulated digest. Today's digest includes the label `SIMULATED`. Reusing an `approval_recorded` row as a live grant would cross the check that keeps `ran` at 0. A live grant needs its own schema and its own approval, and it must reject custom arguments and targets, as `SAFETY_DESIGN['approvals']` already requires of any future runner.
- **A command preview that is the argv, shown before a start.** The person sees the template id, the fixed arguments, the fixture identity, the timeout, and the label `LIVE` or `SIMULATED` before confirming. The web app still must not accept an arbitrary shell string (`mycyberai/execution.py`).
- **An append-only audit that can record a real outcome only after approval.** Today the table cannot store `LIVE` or `ran = 1`. Adding that capability is a separate schema change. It would still have to forbid update and delete, cap growth without silent deletion, and omit credentials, host identifiers, and raw live output, which is the rule already written in `SAFETY_DESIGN['audit_logs']`. A real outcome row would exist only after the matching approval and would record proposal, approval, the label, the stop or the terminal status, and a bounded digest of output rather than a transcript of a live system.
- **An armed timeout.** The future runner would enforce the short wall-clock bound, cap output, and record `TIMED_OUT` when the bound is hit. `SAFETY_DESIGN['timeouts']` already states that requirement. The current API does not accept a timeout and does not enforce one, because nothing is waiting.
- **An emergency stop that stops the lab.** A person must be able to cancel proposed and running work and to refuse new work until a person releases the stop. The stop has to reach the process that is actually running. The authorization flag, the intelligence kill switch, and `laboratory.emergency()` are three different controls today. A later design has to say which control the operator presses, and it has to prove that control cancels the lab process. Unconfirmed remote stop is already a hard failure on the Nmap plane (`remote_stop='unconfirmed'` blocks the next execute). A file-inspection demo would need the same honesty: an unconfirmed kill is not a success.
- **Fail-closed defaults preserved.** `MYCYBERAI_LAB_ENABLED`, `MYCYBERAI_KALI_SSH_ENABLED`, `MYCYBERAI_LIVE_TEACHER_ENABLED`, `MYCYBERAI_RESEARCH_ONLINE`, and `MYCYBERAI_RESEARCH_SCHEDULER` default off. A lab demonstration would turn a specific flag on only inside a separately approved lab, and cloud tests would keep them off. `execution_enabled` and `native_execution` in the simulated modules stay false until a change is reviewed on its own. This document does not set them.

`Native()` is not a kill switch and not a lab boundary. The authorization stop must not be implemented by weakening or calling through Q1. See section 4.

## 4. The existing Q1 blocker and alternative designs for separate review

### What the blocker is

Q1 is the Windows-only native custody path under `mycyberai/tutor/`, centered on `Native` in `mycyberai/tutor/q1_native.py`. `Native.__init__` raises `PermissionError('Windows Q1 unavailable')` when `os.name != 'nt'`. The same file's comment says the last-error stand-in used on non-Windows does not open a job object, and `Native()` still refuses every non-Windows host. `DEVELOPMENT_JOURNAL.md` records that the stand-in is not Windows job qualification and not a Q1 start.

On a Windows host the class is built to observe processes, job membership, and elevated operator identity for tutor roles. That is a host-custody design for the tutor. It is not a Kali tool runner, and it is not wired to `kali_curriculum.py` or `simulated_authorization.py`.

Project status is stronger than the non-Windows exception. `CLOUD_TEST_POLICY.md` opens with "Q1 remains BLOCKED" and says offline passes do not authorize activation. The curriculum index, the safety payload, the study overview, the explanation payloads, and every `execution_audit` row publish or constrain `q1` to `BLOCKED`. The journal's repeated decision is that slices did not restart, bypass, or replace Q1. This report does not change that decision.

Tests that lock the refusal on a non-Windows host include `tests/test_kali_curriculum.py` (`test_native_q1_stays_refused_on_this_host`), `tests/test_simulated_authorization.py` (`test_q1_stays_blocked_and_the_scaffold_cannot_execute`), and `tests/test_curriculum_explanations.py` (`test_native_q1_stays_refused_on_this_host`). `tests/test_q1_native_shims.py` is on the cloud allowlist. `CLOUD_TEST_POLICY.md` says the last-error case there is not Windows acceptance and not a Q1 start. Windows-only checks such as `test_q1_startup_handle_list` stay local-only.

### Alternative designs

The designs below are **proposals only**. They are **not approved**. They are **not to be implemented in this slice**. This report does not choose among them. A later review would have to pick, reject, or replace them in writing before any code moved.

**Proposal A — leave Q1 untouched and keep the Kali lab off it.** A future lab module would not import `Native`, would not catch `PermissionError` in order to continue, and would not change the `q1` check on `execution_audit`. The simulated track would keep publishing `BLOCKED`. Any live audit would be a new table, reviewed on its own, so the simulated checks do not have to be weakened to tell the truth about a lab run.

**Proposal B — extend the existing laboratory plane.** `Laboratory`, `SSHRunner`, and `lab_runner` already have a forced-command transport, a signed envelope, a fixed argument vector, an unprivileged identity, a deadline, and a kill path. Those properties are real in the Nmap code path and are off by default. Extending `KINDS` past `host_discovery` and `tcp_ports` so a file-inspection template could ride the same transport would be a new review. The current kinds are network probes. They are the highest class in the teaching order. Using that plane for the first demo would start at the wrong end of the catalog. The private host pin and the dedicated `mycyberai_lab` identity would also have to be re-approved for whatever new operation was added. This report does not enable `MYCYBERAI_LAB_ENABLED`.

**Proposal C — implement the disabled VM executor as a separate service.** `DisabledExecutor` in `mycyberai/execution.py` is the stated contract: authenticated transport, explicit approval, typed allowlisted operations, target scope checks, an unprivileged VM identity, time and output limits, audit records, and VM or network isolation. The web app would still hold no root credentials, and the interface would stay off the public route until that service existed. Building it would be new work. It would not be a patch to Q1.

**Proposal D — attach a broker only after an external authority exists.** `ProtectedBrokerClient` fails closed without transport, audit, and a verified lease, and it is not registered. Its operation names (`session_probe`, `navigate`, `terminal_action`, and the others in `act`) are a protected-browser vocabulary. They are not the seven Kali templates. Adopting this class for a lab would require the missing authority and a new allowlist. It is not a shortcut around Q1.

**Proposal E — keep knowledge SSH as inventory.** `RestrictedSSH` can request diagnostics, inventory, package metadata, or a document when `MYCYBERAI_KALI_SSH_ENABLED` is on and the dedicated read-only files are present. `kali_workspace.status` still reports gate A blocked and execution disabled. Using this path to run `strings` or any other catalog tool would contradict the protocol, which has no raw command. A later review could leave this path as inventory and build the tool demonstration elsewhere.

**Proposal F — change nothing on the execution path.** The simulated curriculum, the study overview, the teaching explanations shown on the lesson card, and the authorization scaffold remain the product. A lab demonstration waits until a written authorization, an isolation boundary, and the tests in section 5 exist. This is the current state of the tree. It is listed so a later review can choose it deliberately.

No proposal above restarts Q1, replaces `Native`, or sets `execution_enabled` or `native_execution` to true.

## 5. Tests required before any real execution

This planning slice does not add tests and does not run the suite. Historical counts in `DEVELOPMENT_JOURNAL.md` are records of earlier slices. They are not a new pass, and they are not permission to arm a runner.

### Cloud-safe tests that must keep failing closed

`CLOUD_TEST_POLICY.md` is the cloud gate. The original snapshot core is 205 tests. The same 17 modules now run 206 because `test_q1_native_shims` includes `test_last_error_roundtrip_and_non_windows_refusal`. The policy says to set `PYTHONDONTWRITEBYTECODE=1`, put the repo root and `tests` on `PYTHONPATH`, leave `MYCYBERAI_OPERATOR_SID` and `MYCYBERAI_TEACHER_SID` unset, and keep research scheduler and online mode, Kali SSH, the lab, and the live teacher off. No `.env`, SSH key, or local chat database is loaded.

The allowlist modules are:

`test_host_enrollment_composition`, `test_protected_directory_stage`, `test_q1_reproducer_interpreter`, `test_operator_serial`, `test_profile_acceptance_boundary`, `test_tutor_host_roles`, `test_tutor_host_custody`, `test_q1_native_shims`, `test_q1_offline_review_regressions`, `test_app`, `test_teaching_v05`, `test_kali_browser`, `test_kali_desktop`, `test_learning_studio`, `test_tutor_core`, `test_containment`, `test_laboratory`.

Fixture-only modules kept outside the 206-test allowlist. The policy names `test_kali_curriculum` and `test_simulated_authorization` and says to run each separately. It does not name the two explanation modules below, and neither was added to the allowlist. A later edit of the policy would be its own review.

- `test_kali_curriculum` — simulated cards, study notes, the reading log, the study overview, and the non-Windows Q1 refusal.
- `test_simulated_authorization` — fixed preview and digest, refusal audit, approval that does not execute, command-field rejection, unarmed timeout, emergency-stop flag that does not call the laboratory, append-only cap, Q1 blocked.
- `test_curriculum_explanations` — seven tools, three levels, closed execution and grade flags, previews pinned to the curriculum, TEST-NET-1 addresses, refusal of a learner command or target, no runner import, Q1 refusal.
- `test_curriculum_explanation_api` — the lesson-progress route returns `explanation(tool_id)` for the seven catalog ids; refuses a command string, a target, an unknown id, or a query parameter; returns 409 without the drifted text when a pinned example drifts; and does not record an open, mark a walkthrough, grant permission, or write an execution-audit row. Opening a catalog lesson still does not record an open.
- Reviewed extras named in the policy: `test_sid_configuration`, `test_operator_window_completion`, `test_wfp_overlap_scope`, `test_wfp_layered`. The policy says a Linux result is not Windows acceptance.

`tests/kali_curriculum_ui.cjs` is a Node DOM double for the explorer panel, the study overview, and the teaching levels on the lesson card. Switching levels in that double does not issue a request. It does not open a browser service or a network.

### Fail-closed checks that must stay

These are current assertions and schema constraints. A future execution change that needs different behavior has to land as an explicit, reviewed change. It must not weaken these in place.

- `execution_audit` checks: outcome in `refusal`, `approval_recorded`, `stop`; `label = 'SIMULATED'`; `timeout_seconds` equal to the fixed constant; `ran = 0`; `execution_enabled = 0`; `native_execution = 0`; `q1 = 'BLOCKED'`. Update and delete triggers abort.
- `request` after `approval_recorded` is still `execution_not_enabled` (`tests/test_simulated_authorization.py`).
- Command-like extra fields are refused and their text is not stored.
- `timeout_armed` is false and `timeout_status` is `NOT_ARMED`. The scaffold does not write `TIMED_OUT`.
- The authorization emergency stop does not call the laboratory kill switch (`test_timeout_and_emergency_stop_do_not_run_or_call_laboratory`).
- Curriculum safety status stays `DESIGN_ONLY`. Explanation status stays `TEACHING_TEXT_ONLY`. Overview `permission` stays false.
- `Native()` on a non-Windows host raises `PermissionError('Windows Q1 unavailable')`.
- `ensure()` refuses an authorization catalog that is not the seven curriculum ids.
- Explanation payloads fail closed when the pinned preview, tokens, or lines drift from `kali_curriculum.py`. The explanation route returns 409 and does not send the drifted text.
- `DisabledExecutor.execute` raises `NotImplementedError`.
- `ProtectedBrokerClient` stays unregistered and fails closed without authority, transport, and audit.
- `MYCYBERAI_LAB_ENABLED` and `MYCYBERAI_KALI_SSH_ENABLED` default off. `Credentials.validate` refuses the lab when the flag is off. `RestrictedSSH.configuration` raises `ssh_disabled` when its flag is off.
- `LabPolicy` denies actions the actor does not hold, and denies non-cancel actions while the intelligence kill switch is active. The model actor's grant is `propose` only.
- Cloud policy: do not remove a fail-closed `UNKNOWN`, do not skip assertions, and do not relabel a fixture result as native Windows acceptance or as a Q1 start.

### Local-only tests

These are not cloud passes. The policy says to report them as not run when they are excluded. Running one of them is still not a decision to arm the curriculum runner.

- `test_lab_loopback` — optional real Nmap, gated on `MYCYBERAI_LAB_LOOPBACK_TEST=1`, POSIX, and an existing `/usr/bin/nmap`. The module comment says one owned loopback listener, never a VM or home target. It is the laboratory plane, not a GNU strings test.
- `test_live_feeds`, `test_live_kali_docs` — explicit external-network verification.
- `test_integration`, `test_vision_inference`, `test_workspace_live` — local service opt-ins.
- `test_native_pipe_tutor`, `test_windows_acl_runtime`, `test_q1_startup_handle_list` — host-only or Windows-only.
- `test_tutor_real_ed25519`, `test_tutor_serial` — real cryptographic-provider qualification.
- The artifact-backed modules listed in the policy's exclusion table.
- Program Files tutor install, protected ACL or native WFP mutation, machine identity binding, live Kali or VM access, real enrollment, and Q1 execution. The policy says these stay local-only and separately approved even when a fixture name looks similar.

### New tests required before any arming

A later slice that wants to arm a runner would add these tests first, still with the runner disarmed in cloud, and would keep the checks above green. This document does not add the tests. None of them should start a tool in the cloud gate.

- The simulated audit still rejects `LIVE` and `ran = 1` until a separately reviewed schema exists. After that schema exists, a migration test shows the old simulated rows unchanged and the new table unable to record a run without a matching live approval.
- A proposed live entry point refuses to spawn when its own enable flag is off, including when a simulated `approval_recorded` row is present.
- The only accepted file-inspection invocation is the fixed argument vector for the one approved template. Extra arguments, a shell string, a different binary path, and a fixture path outside the lab directory are rejected and audited as refusals.
- The static-read demonstration opens no socket. A test double that records socket or SSH calls fails the test if any call happens.
- The armed timeout stops the child, records `TIMED_OUT`, and leaves no process behind. The emergency stop does the same and then refuses a new start until release. An unconfirmed stop stays unconfirmed.
- The live module's import graph does not include `mycyberai.tutor.q1_native`. Calling the live refusal path does not construct `Native`.
- Cloud invocation of the allowlist, with the five live flags off, does not spawn the new runner. The new tests that would spawn a process stay behind an explicit local-only opt-in, on the same pattern as `test_lab_loopback`, and they are reported as not run in cloud.

## 6. A proposed first low-risk, read-only demonstration

**Proposal only. This section is not permission to run the tool.**

The candidate is GNU strings, catalog id `strings`, curriculum order 1, risk class `static_read`.

The fixed lesson preview is `strings -a sample.bin`. `kali_curriculum.py` describes `strings` as the tool that searches for readable text, `-a` as inspecting the whole fictional file, and `sample.bin` as a fictional file name. The catalog description is "Extract printable strings from binary files." The explanation purpose says a compiled file can hold readable text and other bytes, and that the lesson does not run the file. The paired mistakes warn against treating a readable string as proof of behavior and against running an unknown sample because its text looked familiar.

Why this candidate, and not another card in the same tree:

- The teaching order starts at static reading and ends at the network example. GNU strings is the first card.
- Its risk class is `static_read`: the lesson reads no file and does not execute a sample. A later lab demo of this card would still be a read of a fixture the lab owns. It would not execute that fixture.
- It does not send a probe (`nmap`), open a capture (`wireshark`), read memory (`volatility`), or start a GUI (`ghidra`).
- Inside `static_read`, YARA's lesson is about a pattern match that must not be treated as a malware verdict, and Binwalk's lesson warns against extraction. Those cards are worse first demos even though they share the class label.
- The study overview already recommends GNU strings when nothing has been opened (`mycyberai/lesson_progress.py` walks the curriculum order). That recommendation is a reading aid. It is not approval to run the binary.

Prerequisites that would have to be true before a later slice could ask for permission. None of them is true because this file exists:

1. A written authorization, outside this document, for one isolated lab and one template: GNU strings, fixed arguments equivalent to the lesson's `-a` and a single fixture, no other flags.
2. The fixture is created inside the lab and identified in the approval digest. The fictional name `sample.bin` is not a host path and is not reused as one.
3. The process identity is unprivileged. The argument vector is fixed. There is no shell. The lab network is unused for this demo. Documentation examples remain on TEST-NET-1 and are not contacted.
4. The person sees the preview and confirms a digest that is explicitly a live grant. A simulated `approval_recorded` row does not count.
5. The timeout is armed. The emergency stop cancels that process and blocks the next start until a person releases it.
6. The audit can record the outcome only after that grant, is append-only, and stores no credentials and no raw host inventory.
7. Q1 is still `BLOCKED`. The demonstration does not construct `Native`.
8. The cloud suite in section 5 passes with live flags off, and the new refusal tests pass. The local opt-in, if any, runs only in the authorized lab and is reported separately.
9. `execution_enabled` and `native_execution` on the simulated curriculum, the explanations, and the current authorization scaffold are unchanged by the demonstration's existence. A live flag, if a review ever adds one, lives on the new path and defaults off.

Until those prerequisites are met in a later approved change, the GNU strings demonstration MyCyberAI can give is the simulated card: the preview, the invented lines, and the teaching text on that card, including that a filename in text is a clue, not proof. Switching levels on that card only changes the text. It does not execute the tool.

## 7. A phased roadmap toward broader tool support

Each phase needs its own explicit approval. Finishing a document, merging a planning pull request, or passing the cloud allowlist does not start the next phase. No calendar is attached. Live execution is not enabled and is not imminent.

**Phase 0 — simulated teaching. This is the current phase.**

The seven-tool catalog, the `DESIGN_ONLY` curriculum, the study overview, the `TEACHING_TEXT_ONLY` explanations on the simulated lesson card, and the `AUTHORIZATION_INFRASTRUCTURE_ONLY` scaffold are the product. Learners can open a card, read the beginner, intermediate, and advanced teaching text, save a note, mark a walkthrough, and record a digest. Nothing runs. Q1 stays `BLOCKED`. This document stays inside phase 0.

Exit from phase 0 would require a separate written decision that a lab exists, that the isolation design has been chosen from a review of section 4 (or a design that review writes down instead), and that the refusal tests in section 5 are in the tree and passing with the runner still off. This file does not make that decision.

**Phase 1 — one authorized read-only lab demonstration.**

Scope is GNU strings only, under the prerequisites in section 6. One fixture, one fixed argument vector, armed timeout, an emergency stop that stops that process, and an audit schema that can record the outcome without weakening the simulated table. No SSH inventory, no scan, no second tool. Network examples in the UI stay on TEST-NET-1 and are not used as targets. The phase ends with a written result: what ran, what the stop did, and whether the audit row matches the approval. A failed or unconfirmed stop ends the phase. It does not expand the catalog.

**Phase 2 — other `static_read` cards, one at a time.**

YARA, then Binwalk, each with its own approval, its own fixture, and its own refusal tests. YARA remains a static match against a lab-owned file and a lab-owned rule. It does not run a sample and does not accept a rule the learner types into chat. Binwalk remains a signature listing. Extraction, carving, and writing firmware are out of scope unless a still later review says otherwise. That later review is not implied here.

**Phase 3 — `saved_artifact` cards.**

Volatility and Wireshark / TShark, only against lab-owned snapshot and capture files. No live memory, no interface selection, no packet collection. The fictional names `lab-memory.raw` and `lab.pcap` stay lesson text. Addresses inside teaching output stay on TEST-NET-1.

**Phase 4 — `interface_walkthrough`.**

Ghidra only after a review of the GUI isolation boundary. The current card is a screen description with `shell_command` false. A live demonstration would have to define which menu actions are in the template. Auto-analyze of an arbitrary sample is not that template.

**Phase 5 — `simulated_network_example`, only inside an authorized lab.**

Nmap is last because it is the only card whose real behavior sends probes. The existing laboratory plane is the closest code, and it is still disabled and limited to `host_discovery` and `tcp_ports`. Using it, or replacing it, is a phase 5 review. Targets would be the isolated lab's own hosts under `validate_scope`, with a fresh approval, a deadline, and a confirmed stop. Lesson text would continue to show `192.0.2.10` and would not be copied into a scan. `test_lab_loopback` remains a local-only opt-in. It is not this phase and not a cloud pass.

**Across every phase**

- Q1 is not the implementation path. Proposals in section 4 stay unapproved until a review picks one in a later document.
- A tool that is not in `mycyberai/catalog.py` does not get a simulated card. A tool without a simulated card does not get a live template.
- `execution_enabled` and `native_execution` in the current simulated modules stay false.
- Cloud tests keep the lab, Kali SSH, and live teacher off.
- An emergency stop that cannot show it stopped the process blocks the next phase.

## What this change does

This revision updates `LIVE_EXECUTION_READINESS.md` so the teaching-explanation description matches the tree at `ae31849c5e811d2d4722a2caa3e7aa3b8c77810a`. The explanation route and the lesson-card text were already in that tree. This file only records them. It does not edit `DEVELOPMENT_JOURNAL.md`, application modules, tests, UI files, API routes, or `CLOUD_TEST_POLICY.md`. It does not set `execution_enabled` or `native_execution` to true, does not arm a timeout, does not connect to Kali, and does not restart, bypass, or replace Q1. Nothing in this revision authorizes live execution.
