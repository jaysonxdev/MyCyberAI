# Disposable Kali lab

**Planning and offline mock only. This document does not authorize a real command.**

Checked against the tree at `1e3b0704d335457c7c10278a3793c8b239c2d846` (main, after pull request 9). If this note and the modules disagree, the modules and their tests win.

This slice adds a written design and an in-process mock. It does not connect to a Kali system, change host networking or firewall rules, install a lab image or an external tool, execute a command, or change Q1. `execution_enabled` and `native_execution` stay false. `MYCYBERAI_LAB_ENABLED`, `MYCYBERAI_KALI_SSH_ENABLED`, and `MYCYBERAI_LIVE_TEACHER_ENABLED` stay off. `timeout_armed` stays false and `timeout_status` stays `NOT_ARMED`. Q1 stays `BLOCKED`.

The mock is `mycyberai/disposable_lab_mock.py`. The tests are `tests/test_disposable_kali_lab.py`. They are not part of the 206-test allowlist in `CLOUD_TEST_POLICY.md`. That policy file was not edited. `LIVE_EXECUTION_READINESS.md`, `MASTER_ROADMAP.md`, and `KALI_TOOL_COVERAGE.md` were not edited. This note cross-links them.

This document does not authorize a real command.

## 1. Why the lab has to be a separate disposable environment

The owner's existing Kali VM and the Windows host are the wrong places for a later demonstration.

The existing Kali VM is a persistent machine the owner already uses. The read-only knowledge path (`mycyberai/knowledge/ssh.py`) and the laboratory transport (`mycyberai/laboratory/transport.py`) are built to talk to a configured guest. `MYCYBERAI_KALI_SSH_ENABLED` and `MYCYBERAI_LAB_ENABLED` default off in `mycyberai/config.py`. Turning either one on, or reusing that guest for a teaching command, would mix a demonstration with the owner's system, its files, and whatever network that guest already has. A failed command would remain on that VM until someone cleaned it by hand. This design does not name that guest, does not copy its address, and does not connect to it.

The Windows host is where the web app, the original project, and the Q1 custody path live. Q1 is `Native` in `mycyberai/tutor/q1_native.py`. On a non-Windows host `Native()` raises `PermissionError('Windows Q1 unavailable')`. `CLOUD_TEST_POLICY.md` opens with "Q1 remains BLOCKED". A Kali tool does not belong on that host, next to the repository, the chat database, and the Q1 path. `DisabledExecutor.execute` in `mycyberai/execution.py` still raises `NotImplementedError('VM execution is disabled in v0.2')`. This design does not implement that class.

A later lab, if a review approves one, has to be a third environment: created for one run, used for that run, and destroyed after the run or after a failure. Destroying it must not be a change to the owner's Kali VM and must not be a change to the Windows host. The in-process mock in this slice is not that environment. It holds names in a Python object and drops them. It does not create a virtual machine, a container, an image, or a network namespace.

This document does not authorize a real command.

## 2. Isolation verification before any real command

A later runner would have to record every check below as true before it started a process. A false check or an unknown check means the command is not started. This mock does not read routes, mounts, users, or sockets. A test supplies five booleans. If any boolean is missing or is not exactly true, `submit` records `isolation_failure`, destroys the in-memory id it reserved, and does not start work.

1. **Network isolation.** The disposable environment has no default route. For the GNU strings candidate, no lab network is required, so any interface that is not an unbridged loopback fails the check. The check is about the disposable environment. It is not a change to the Windows host's adapters and it is not a firewall edit. The mock's boolean is `network_isolated`.

2. **No route to the owner's LAN.** The disposable environment's routing table has no destination on the network the owner uses for the existing Kali VM or the rest of that LAN. This document does not name those networks and does not invent a private address. A route that is only "private" is not a pass. A later authorization would have to name the permitted lab network itself, in a separate yes. The mock's boolean is `no_route_to_owner_lan`.

3. **No access to the original project.** The disposable environment cannot read or write this repository, the original Windows project, chat databases, SSH keys, approval secrets, or Q1 evidence. The allowlist is one new directory created for that run. A path that resolves into the repository fails the check. The mock's boolean is `no_access_to_original_project`.

4. **Process and user isolation.** The identity is unprivileged, is not the interactive owner, is not root, and is not in `sudo`, `wheel`, `docker`, `disk`, `adm`, `lxd`, `libvirt`, or `wireshark`. That group list is the one `runner_identity` in `lab_runner/protocol.py` already refuses for the Nmap plane. Citing the function does not enable that plane, does not set `MYCYBERAI_LAB_ENABLED`, and does not select a Q1 alternative. The process would be its own session, with no file descriptors inherited from the web app. The mock starts no process. Its boolean is `process_user_isolated`. Its counters `sockets_opened` and `subprocesses_started` stay 0.

5. **Filesystem boundaries.** Writes stay inside the one run directory. The fixture is created by the lab inside that directory. The lesson name `sample.bin` is not accepted as a host path. A path that contains `..`, an absolute path outside the directory, or a symlink that leaves the directory fails the check. Cleanup removes the directory. The mock creates no directory. Its boolean is `filesystem_bounded`.

`lab_runner/protocol.py` `validate_scope` is a different check. It allowlists only `host_discovery` and `tcp_ports` and only a narrow private or loopback network. This design does not call it. The mock does not import `lab_runner`.

## 3. Approved target boundaries

What a later review could allow, and only in a separate written authorization:

- For a `static_read` demonstration: one fixture the lab created inside the run directory, named in that authorization's digest. No network target.
- Documentation addresses stay examples. `kali_curriculum.py` uses TEST-NET-1, `192.0.2.0/24`. The Nmap card's preview contains `192.0.2.10`. The Wireshark card's invented lines use `192.0.2.10` and `192.0.2.20`. `LIVE_EXECUTION_READINESS.md` section 1 says those addresses stay on TEST-NET-1 and that the report does not repeat private host addresses. This note does the same. It does not contact `192.0.2.10` or `192.0.2.20`. Copying either address into a scan would be a different act, and this note does not allow it.

A later lab target has to be explicit and authorized. This file does not invent a private host address, does not read one out of `mycyberai/config.py` or `mycyberai/laboratory/transport.py`, and does not treat a lesson string as a target. The mock refuses a `target`, `host`, or `destination` field as `extra_target`.

## 4. Restricted command execution

The learner does not supply a shell string. `mycyberai/execution.py` already says the future executor must not accept an arbitrary shell string. The mock accepts a dict and never joins it into a command line.

The only template the mock knows is the GNU strings card. `tool_card('strings')` in `mycyberai/kali_curriculum.py` has preview text `strings -a sample.bin`, risk class `static_read`, and `shell_command` true on that preview. The tokens are `strings`, `-a`, and `sample.bin`. The mock binds those tokens as four fields:

| Field | Bound value |
| --- | --- |
| `template_id` | `strings` |
| `program` | `strings` |
| `flags` | the tuple `('-a',)` |
| `positionals` | the tuple `('sample.bin',)` |

Equality is exact. The mock does not strip, quote, or shell-join the fields. A list that contains the same characters is not the tuple, so it is refused.

Refusal reasons, in the order the mock checks them when the stop flag is off:

| Request | Reason |
| --- | --- |
| Not a dict | `malformed` |
| A key named `command`, `shell`, `cmdline`, `cmd`, or `script` | `raw_shell` |
| A key named `target`, `host`, or `destination` | `extra_target` |
| Any other key outside the four fields | `extra_field` |
| `template_id` or `program` is not `strings` | `unknown_command` |
| `flags` is not exactly `('-a',)` | `extra_flag` |
| `positionals` is not exactly `('sample.bin',)` | `extra_target` |

The submitted text of a `raw_shell` field is not stored and is not echoed. An unknown program is stored as template id `rejected`, not as the submitted string.

A request that matches the four fields is still refused. The reason is `execution_not_enabled`. The mock does not read `execution_audit` and does not treat an `approval_recorded` row as a grant. `LIVE_EXECUTION_READINESS.md` section 3 says today's digest includes the label `SIMULATED`, and that reusing an `approval_recorded` row as a live grant would cross the check that keeps `ran` at 0. The mock never sets `ran` to 1.

A policy refusal does not reserve an environment. There is no process to stop.

This document does not authorize a real command.

## 5. Logs

An authentic later run would have to record all of the following in a new append-only table. That table does not exist. Adding it would be a separate schema change. It would still forbid update and delete, cap growth without silent deletion, and omit credentials, host identifiers, and raw output, which is the rule already written in `SAFETY_DESIGN['audit_logs']` in `mycyberai/kali_curriculum.py`.

- a proposal id
- the template id
- a digest of the bound fields (template, program, flags, fixture id), not a shell string
- the isolation report as pass or fail for each check in section 2, without host names, addresses, or directory listings
- a human live-grant digest that is not an `approval_recorded` row and does not use the label `SIMULATED`
- whether the 30 second timeout was armed and whether it fired
- a terminal status: completed, `TIMED_OUT`, failed, or stopped
- cleanup: `destroyed` or `unconfirmed`
- a bounded digest of output, not a transcript

The current `execution_audit` table cannot store a real run. `ensure()` in `mycyberai/simulated_authorization.py` creates it with these checks:

- `outcome` in `refusal`, `approval_recorded`, `stop`
- `label = 'SIMULATED'`
- `timeout_seconds` equal to 30
- `ran = 0`
- `execution_enabled = 0`
- `native_execution = 0`
- `q1 = 'BLOCKED'`

`BEFORE UPDATE` and `BEFORE DELETE` triggers abort. The table stops at 200 rows. Nothing is deleted. `docs/SIMULATED_AUTHORIZATION.md` states the same limits. A row labeled `LIVE`, a row with `ran = 1`, or a row with `execution_enabled` or `native_execution` set cannot be inserted. This slice does not edit that `CREATE TABLE` statement.

The mock keeps its own list in memory. The label on every mock row is `MOCK`. The mock does not insert into `execution_audit`. A mock refusal can stay closed without pretending the simulated table accepted a live outcome. The tests still open a temporary database, call `ensure()`, and show that inserting `LIVE`, `ran = 1`, `execution_enabled = 1`, `native_execution = 1`, or a `q1` other than `BLOCKED` raises `IntegrityError`. The row count stays 0 after those failed inserts. The mock's activity does not add a row.

## 6. Timeouts

A later live timeout would be armed only after a live grant, and only for the process that grant started.

- The duration is `TIMEOUT_SECONDS` in `mycyberai/simulated_authorization.py`, which is 30. `_timeout_ok` requires that constant to be an integer from 1 to 60.
- A request cannot set it. The mock rejects a clock that is not a non-negative integer, including a boolean.
- The runner would start a wall clock when the process starts, stop the process when the clock fires, record `TIMED_OUT` in the new table from section 5, and run cleanup.
- An unconfirmed kill stays unconfirmed. It is not a success.

Today that timer is not armed. `_flags()` in `mycyberai/simulated_authorization.py` sets `timeout_armed` false and `timeout_status` to `NOT_ARMED`. The scaffold never writes `TIMED_OUT`. Every mock row copies those two fields. The mock does not sleep and does not arm a timer.

`simulate_overrun(elapsed_seconds)` compares the caller's integer with 30. If the integer is greater than 30, the row's `mock_status` is `failed`, `outcome` is `mock_timeout`, `reason` is `overrun`, and the in-memory environment is `destroyed`. `contacted_host` and `host_contact_attempted` stay false. `timeout_status` stays `NOT_ARMED`. The word `TIMED_OUT` is not written. An integer of 30 or less does not count as a success. The row is `execution_not_enabled`, `mock_status` `not_run`, `ran` 0, and the environment is still destroyed. This is a clock drill of failure recovery. It is not a command.

## 7. Cleanup

The mock reserves an id of the form `mock-env-N` only when it has passed the command policy, or when it is running the clock drill. It then sets that id to `destroyed` before the call returns. A policy refusal or an emergency stop does not reserve an id. After a call, no environment is left `reserved` or `running`. The mock creates no directory, no disk, and no network namespace.

A later real cleanup, which this document does not perform, would:

- destroy the disposable environment, its disk, its fixture, and any network namespace a later review had attached
- record `destroyed` only after that destroy is confirmed
- record `unconfirmed` when the destroy cannot be shown, and refuse the next start until a person reconciles it

`mycyberai/laboratory/service.py` already refuses the next Nmap execute while a row has `remote_stop='unconfirmed'`. A file-inspection demo would need the same rule. This design does not call `execute` or `emergency` on that class. The object destroyed by a later cleanup is the disposable environment. It is not the owner's Kali VM and it is not the Windows host.

## 8. Emergency stop

The mock flag is separate from the authorization scaffold and from the application kill switch.

`engage_stop` sets the flag and appends a closed row with `outcome` `stop` and `reason` `engaged`. While the flag is set, `submit` and `simulate_overrun` return `refusal` / `emergency_stop`, do not reserve an environment, and do not start a clock drill. `release_stop` clears the flag and appends `reason` `released`. The next matching request is still `execution_not_enabled`. Releasing the flag does not start work.

The mock does not call `Laboratory.emergency` in `mycyberai/laboratory/service.py`. It does not call `emergency_stop` in `mycyberai/api.py`. It does not call a host kill. It does not construct `Native`. `laboratory_emergency_called` and `host_kill_invoked` stay false. The module does not import `mycyberai.laboratory`, `lab_runner`, `subprocess`, `socket`, `paramiko`, or `mycyberai.tutor.q1_native`. If either call counter were ever set, the mock raises before it records a row.

Today the authorization stop is the same kind of gap. `apply_stop` in `mycyberai/simulated_authorization.py` updates `authorization_control` and appends a `stop` row. Its docstring says it does not call the laboratory emergency stop, the intelligence kill switch, a host kill, or any runner. The HTTP message is "No laboratory or host kill path was called." `_flags()` sets `emergency_stop_calls_laboratory` false and `host_kill_invoked` false. `mycyberai/api.py` mounts that router as `authorization_router(store)`. It does not pass the laboratory object. A different function in the same file, `emergency_stop`, calls `knowledge.killed()`, `laboratory.emergency()`, the research workspace kill, teacher-command cancellation, live-teacher stop, and tutor close. The authorization flag does not join that function. This plan does not wire them together.

A later stop that is allowed to halt a lab path would have to cancel the disposable environment's process, destroy that environment, refuse new work until a person releases the stop, and record the stop in the new audit from section 5. An unconfirmed cancel stays unconfirmed. That later stop is not this flag. This document does not authorize it, and it does not authorize a real command.

## 9. How this relates to the readiness note and phases C–E

`LIVE_EXECUTION_READINESS.md` is planning only. Its header says it is not an authorization to execute. This note does not edit it.

Section 4 of that note lists proposals A through F and says they are not approved and not to be implemented in that slice. This note does not choose one. It does not leave a Kali path on Q1 (proposal A is a proposal, not a selection). It does not extend `KINDS` past `host_discovery` and `tcp_ports` (proposal B). It does not implement `DisabledExecutor` (proposal C). It does not register `ProtectedBrokerClient` (proposal D). It does not turn knowledge SSH into a command path (proposal E). Proposal F, keeping the simulated track as the product, remains the state of the tree. The mock is a test double beside that state. It is not a runner.

Section 6 of that note is the source of the package in section 10 below. That section says it is not permission to run the tool. The candidate it names is GNU strings, catalog id `strings`, risk class `static_read`, preview `strings -a sample.bin`, fictional `sample.bin`.

`MASTER_ROADMAP.md` section 7 gives each phase a standing. This note does not edit that file. The phases this design has to stay behind are:

| Phase | What the roadmap says | Standing recorded there |
| --- | --- | --- |
| C | Produce a reviewed isolated-lab architecture and threat model. | Not approved. No isolation design is selected. |
| D | Validate isolation, authorization, target allowlists, command restrictions, resource limits, output handling, emergency stop, and failure recovery. | Not approved. Validation cannot start until a review has selected a design. |
| E | Obtain explicit approval for a first low-risk, read-only live demonstration against an authorized lab target. | Not approved. The GNU strings write-up is not that approval. |

The roadmap also says preparing execution-architecture writing is Phase C work only when a review opens Phase C, and that the roadmap file does not open it. This file does not open Phase C, Phase D, or Phase E. The owner asked for this design and for offline tests in this slice. That request is not a review selecting a design, and it is not the explicit approval Phase E requires. The mock checks command refusal, isolation refusal, a stop flag, and a fake overrun. Those checks are not Phase D validation of a live lab. A later review may accept, reject, or replace this design in writing. Until that review writes the selection down, no design in section 4 of the readiness note, and no phase in the roadmap, is approved.

Q1 stays `BLOCKED`. This note does not restart Q1, bypass Q1, or activate an alternative live connection. `MASTER_ROADMAP.md` section 8 says a different connection would need a separately reviewed design and explicit approval, and that no such design is selected there. None is selected here.

This document does not authorize a real command.

## 10. First demonstration package, prepared and not approved

This section prepares the package the owner asked to see when a disposable environment is actually ready. It follows `LIVE_EXECUTION_READINESS.md` section 6. It does not approve that package.

The candidate is GNU strings. Catalog id `strings`. Curriculum order 1. Risk class `static_read`. The fixed lesson preview is `strings -a sample.bin`. `kali_curriculum.py` describes `strings` as the tool that searches for readable text, `-a` as inspecting the whole fictional file, and `sample.bin` as a fictional file name. The risk-class text says the example names a fictional file, the lesson reads no file, and the lesson does not execute a sample. The catalog description is "Extract printable strings from binary files." The card's mistakes warn against treating a readable string as proof of behavior and against running an unknown sample because its text looked familiar.

| Item | What a later review would be shown |
| --- | --- |
| Proposed first command | Program `strings`, flag `-a`, one fixture slot. The lesson preview is `strings -a sample.bin`. No other flag. No shell string. |
| Target | A fixture the disposable lab would create inside its own directory and name in a live-grant digest. The fictional name `sample.bin` is not a host path and is not reused as one. There is no network target. TEST-NET-1 addresses in other lessons stay examples and are not contacted. |
| Execution method | Inside the disposable environment, after every check in section 2 is true, as an unprivileged process with that bound argv and no shell. Not on the owner's existing Kali VM. Not on the Windows host. Not through Q1, SSH, the Nmap runner, or `DisabledExecutor`. |
| Expected effects | A read of the lab-owned fixture that prints readable text. The fixture is not executed. No socket is opened. The product may show that text as a live result only after the new audit in section 5 can store it. Until then the product shows the simulated card. |
| Rollback | Destroy the disposable environment and the fixture. Leave the owner's Kali VM, the Windows host, this repository, and Q1 unchanged. An unconfirmed destroy fails the demonstration. |
| Verification evidence | An isolation report, the bound-argv digest, a live-grant digest that is not a simulated `approval_recorded` row, an armed-timeout record, a confirmed cleanup record, and a bounded output digest. This slice produces none of that evidence. |

Safety checks that would have to be true before the owner is asked to approve the package. They are not made true by this file:

1. The disposable environment exists, and each check in section 2 is true for that environment.
2. The command is exactly the bound argv in the table.
3. The timeout can be armed, and the emergency stop can halt that environment.
4. A new audit can record the outcome without weakening `execution_audit`.
5. The cloud allowlist still passes with the live flags off, and the refusal tests pass.
6. Q1 is still `BLOCKED`. The demonstration does not construct `Native`.

This package is not approved. No command may run until the owner approves that exact package after the safety checks pass.

This document does not authorize a real command.

## 11. Remaining blockers that still need a separate yes

Each of these is still refused. This file is not that yes.

- Connecting to any Kali system, including the owner's existing VM.
- Changing host networking or firewall rules.
- Installing lab images or external tools.
- Executing a real command, including the package in section 10.
- Any Q1 change: restart, bypass, replacement, or a different live connection.

Also still closed, and not flipped by this file:

- `execution_enabled` and `native_execution` stay false on the curriculum, the explanations, the authorization scaffold, and the mock.
- `MYCYBERAI_LAB_ENABLED`, `MYCYBERAI_KALI_SSH_ENABLED`, and `MYCYBERAI_LIVE_TEACHER_ENABLED` stay off. `MYCYBERAI_RESEARCH_ONLINE` and `MYCYBERAI_RESEARCH_SCHEDULER` stay off with them under the cloud policy.
- `timeout_armed` is false and `timeout_status` is `NOT_ARMED`.
- The catalog stays the seven tools in `mycyberai/catalog.py`. No eighth tool was added.
- `CLOUD_TEST_POLICY.md` still says offline passes do not authorize activation, deployment, VMware or network changes, unrestricted Kali execution, or collection of host evidence.

## 12. What the offline mock does

`MockLab` in `mycyberai/disposable_lab_mock.py` is the disposable environment as a Python object. `mycyberai/api.py` does not import it. There is no route.

- `submit` refuses an unknown command, an extra flag, an extra target, a raw shell field, a failed isolation report, and a matching template (`execution_not_enabled`).
- `engage_stop` refuses later `submit` and `simulate_overrun` calls. The method does not call `Laboratory.emergency`.
- `simulate_overrun` above 30 seconds marks `mock_status` `failed` and `cleanup` `destroyed`, with `contacted_host` false.
- Every row has `label` `MOCK`, `ran` 0, `execution_enabled` false, `native_execution` false, `q1` `BLOCKED`, `timeout_armed` false, and `timeout_status` `NOT_ARMED`.

`tests/test_disposable_kali_lab.py` is fixture-only. Run it with the environment in `CLOUD_TEST_POLICY.md` and report the count separately. It was not added to the 206-test allowlist.

## 13. What this document does

It records the disposable-lab design and the limits of the mock that tests that design. It does not expand execution, publication, installation, or deployment permissions. No later phase is approved by writing it down.

This document does not authorize a real command.
