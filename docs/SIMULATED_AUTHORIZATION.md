# Simulated authorization infrastructure

This scaffold is the control framework a later, separately approved runner would need. It is not that runner. Status is `AUTHORIZATION_INFRASTRUCTURE_ONLY`.

Nothing in this slice starts a process, opens a socket, reads a host file for a demo, or sends a packet. `execution_enabled` and `native_execution` stay false. Q1 stays `BLOCKED`. The simulated curriculum safety payload stays `DESIGN_ONLY`.

The seven catalog tools are unchanged: strings, yara, binwalk, ghidra, volatility, wireshark, and nmap. Authorization metadata is attached to those existing simulated templates only.

## What a person can do

`GET /api/authorization/simulated` lists the seven fixed previews. `GET /api/authorization/simulated/templates/{template_id}` shows one preview, its digest, the timeout field, and the emergency-stop flag.

The preview text is the curriculum's fixed command or, for Ghidra, the fixed screen description. The digest is SHA-256 over a canonical JSON document of that preview, the template id, the kind (`command` or `screen`), the `SIMULATED` label, and the timeout. The learner does not supply arguments, and those arguments are not part of the digest.

`POST /api/authorization/simulated/attempts` accepts only `template_id`, `digest`, and `action`.

- `action: "approve"` with the matching digest appends `approval_recorded`. That record is the human confirmation a later runner would have to require. It does not run the preview.
- `action: "request"` with no matching approval appends `refusal` / `unapproved`.
- `action: "request"` after a matching approval still appends `refusal` / `execution_not_enabled`. An approved-looking request does not execute.
- Any other action, a mismatched digest, or an unknown template is a refusal.
- Any extra field is rejected. Fields whose names look like a command, a target, a timeout, or a run are refused as `command_field`. The submitted text is not stored and is not echoed.

`POST /api/authorization/simulated/emergency-stop` accepts only `engaged: true` or `engaged: false`.

## Audit

`execution_audit` is a different SQLite table from `lesson_notes`, `lesson_activity`, and `lesson_study_state`. Study notes and the reading log are not execution history. This audit is not a grade.

Rows are append-only. Database triggers abort `UPDATE` and `DELETE`. The table stops at 200 rows and then refuses the next record. Nothing is deleted.

Recorded outcomes are only:

- `refusal` for an unapproved, rejected, or otherwise blocked attempt
- `approval_recorded` for a matching digest decision
- `stop` for a change of the emergency-stop flag

A row cannot say the template ran. `ran`, `execution_enabled`, and `native_execution` are constrained to false, and `q1` is constrained to `BLOCKED`. The only label this table accepts is `SIMULATED`.

`GET /api/authorization/simulated/audit` reads that table. It does not read the study log.

## Timeout and emergency stop

Every preview and audit response carries `timeout_seconds: 30`, `timeout_armed: false`, and `timeout_status: NOT_ARMED`. The value is fixed. A request cannot set it. Nothing is waiting on that clock, so this slice never writes `TIMED_OUT`.

The emergency stop is a flag on `authorization_control` plus a `stop` audit row. While it is engaged, approve and request are refusals with reason `emergency_stop`. Releasing it does not start work and does not replay an approval. The flag does not call the laboratory emergency stop, the intelligence kill switch, a host kill, or Q1. There is no running task to cancel.

## What was left out

Real execution still needs a separate approval. This slice does not add it.

- No runner, shell, SSH client, scanner, packet path, or host-file read was added.
- No request field accepts a command string to execute.
- No proposal queue exists. An approval record is not a job a later bug could pick up and run.
- The audit cannot store a `LIVE` label. Adding that label would be a separate change, and it would still not be permission to run.
- The timeout is not armed. A future runner would have to enforce the 30 second bound and record `TIMED_OUT` itself. This API will not do that until execution is separately approved.
- The stop flag does not cancel laboratory runs, research jobs, or a host process. Those kill paths stay where they are.
- Q1 was not restarted, bypassed, or replaced. `Native()` still raises `PermissionError('Windows Q1 unavailable')` when `os.name != 'nt'`.
- The catalog was not extended. There is no eighth tool.
- The explorer UI was not rewritten. The curriculum safety text points at this scaffold; the study overview remains a separate slice.
- The audit is local. The app has no accounts, and the rows are not tied to a conversation.
- Network examples remain the curriculum's TEST-NET-1 addresses. This scaffold does not contact them.

## Tests

`tests/test_simulated_authorization.py` is fixture-only. Run it with the cloud-test environment from `CLOUD_TEST_POLICY.md`, live flags off, and report the count separately from the allowlist.
