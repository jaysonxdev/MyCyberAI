# Runtime tripwire for the offline test runner: DESIGN ONLY (proposal P-1, t83u decision 3)

**Status: design only. Nothing in this document is implemented or active.** Jayson's t83u decision 3 was "NOT YET: first provide the design, enforcement
points, fail-closed behavior, possible false positives and rollback procedure." This changes a safety control, so implementation needs his separate approval of
this design. Until then the only runtime protections are the existing strict network guard (`run_offline_strict.py`: outbound connects, port 11434), the static
scan (`tools/offline_guard/service_scan.py`), the approval gate, and the per-test tripwires in `tests/test_local_services_gate.py`.

## 1. Goal and non-goals

Goal: make it impossible for an offline test run to (a) start a listening socket or server, (b) start a child process that could be a browser, a server, Kali/SSH
tooling or an unreviewed script, or (c) start Chrome, even by honest mistake, copy-paste or a test-library change. Today only static text analysis stops those (NS-07), and its
documented residual limits (runtime-built strings, imported helpers outside `tests/` and `tools/`, native helpers) are not covered.

Non-goals: this is not a security boundary against a malicious test author (anything running in the same Python process can undo Python-level hooks); it does not
replace review; it does not touch the product code or the Kali package; it adds no network access and no dependency.

## 2. Layers (defence in depth; each layer works without the others)

| Layer | Where | What it stops | What it cannot stop |
|---|---|---|---|
| L0 static scan (exists) | `service_scan.py`, runner refusals | obvious launchers by text | built-at-runtime strings, native helpers |
| L1 Python audit hook | `tools/offline_guard/tripwire.py`, installed by `run_offline_strict.py` before any test import | listen, bind to non-ephemeral or non-loopback, process creation, `os.startfile`, `os.exec*`/`spawn*`, `ctypes` library loads and foreign calls | code that already ran before install; a hook cannot see a thread started by native code |
| L2 OS limit | the runner process is created inside a Windows Job Object (`ActiveProcessLimit`, `KILL_ON_JOB_CLOSE`) by a tiny launcher (prototype: `tools/offline_guard/job_sandbox.py`, proven in `docs/BROWSER_GATE_EVIDENCE.md`) | **every** child process, including native and reflective launches, without Python cooperation | sockets (a job has no network rule); needs a per-run exemption count for tests that legitimately spawn |
| L3 Node preload | `node --require tools/offline_guard/tripwire.cjs <test>` | `child_process.*`, `net.Server.listen`, `dgram.bind`, `http(s).createServer`, `worker_threads` spawn of a process, `process.binding('spawn_sync')` | native addons |
| L4 post-run detectors | the PowerShell suite runner | any listener or Chrome/Edge/uvicorn process that appeared (before/after `Get-NetTCPConnection -State Listen` and `Get-Process`), a changed Ollama `/api/chat` count (already there) | short-lived processes that exited before the snapshot (that is what L1-L3 are for) |

Recommended order of adoption: L1 (recording-only), L3, L1 enforcing, L4, L2 last (it is the most invasive).

## 3. Enforcement points

### Python (L1: `sys.addaudithook`, PEP 578)
Audit hooks are called by the interpreter itself for the events below, cannot be removed once added, and see calls made through C code that a monkey-patch of
`socket.socket.bind` would miss (e.g. `asyncio` Proactor internals calling `_overlapped`). Events and policy:

| Event | Policy |
|---|---|
| `socket.bind` | allow only loopback (`127.0.0.1`, `::1`) with port `0` AND only while the **socketpair window** is open (see 5.1); otherwise deny |
| `listen` (CPython has no audit event for it, so it is guarded by also wrapping `socket.socket.listen`) | same socketpair-window rule |
| `socket.connect`, `socket.getaddrinfo` | unchanged: existing strict-guard rules stay in `run_offline_strict.py` (not duplicated) |
| `subprocess.Popen`, `os.system`, `os.posix_spawn`, `os.spawn*`, `os.exec*`, `os.startfile`, `os.fork*`, `os.forkpty` | deny unless the (argv[0] basename, first argument) pair is in the reviewed allowlist (see 6); always deny names `node`, `chrome`, `msedge`, `uvicorn`, `pwsh`, `powershell` with `-File`/`-Command`, `cmd.exe /c start`, `ssh`, `scp`, `adb`, `nmap`, and any argument containing `browser_`, `--remote-debugging`, `-m uvicorn`, `http.server` |
| `ctypes.dlopen`, `ctypes.call_function`, `ctypes.cdll`/`windll` use | deny outside an explicit allowlist (reviewed tests that load Windows DLLs for read-only checks) so a native launcher cannot be reached through ctypes |
| `webbrowser.open`, `ftplib.*`, `smtplib.*`, `urllib.Request`, `http.client.connect`, `imaplib/poplib` | deny (offline suite never needs them; fixtures use in-process clients) |
| `import` of `uvicorn`, `playwright`, `selenium`, `pyppeteer` | audit event `import` for those names: deny |
| `sys.addaudithook` called again | allowed (cannot weaken ours); but `sys.settrace`/`sys.setprofile` replacement of frames is not relied on |
| `os.putenv`/`os.environ` set of `MYCYBERAI_ALLOW_LOCAL_SERVICES` or `MYCYBERAI_LOCAL_SERVICES_APPROVAL` inside the runner | deny and record (an agent must not self-approve; the runner already clears them at start) |

### Node (L3: preload module, same policy table)
`tripwire.cjs` replaces, before any test code loads: `child_process.{spawn,spawnSync,exec,execSync,execFile,execFileSync,fork}`, `net.Server.prototype.listen`,
`dgram.Socket.prototype.bind`, `http.Server`/`https.Server` listen paths (inherited from `net.Server`), `http2.createServer`, `worker_threads.Worker` with
`execArgv`/`argv` that name a launcher, and `process.binding('spawn_sync')` / `process._linkedBinding`. It exits with code 99 and `TRIPWIRE <name>` on stderr. The Node DOM-double
tests need none of these (they run a fake DOM), so the Node allowlist is expected to be empty. Because `--require` must be on the command line, it is added in
`run_milestone_suites.ps1` (`node --require tools\offline_guard\tripwire.cjs tests\<name>.cjs`) and the runner refuses to run a Node test without it.

### Process level (L2)
The runner launcher creates the Python process suspended, assigns it to a Job Object with `ActiveProcessLimit = N+1` (N = reviewed spawns per run, measured in the recording
phase) and `KILL_ON_JOB_CLOSE`, then resumes it (`NtResumeProcess`). A denied CreateProcess fails with an OS error in the test, which is visible and safe. Lessons from the t83u
prototype: the process must use `DETACHED_PROCESS` or `conhost.exe` is counted as a member; use the base interpreter, not a venv `python.exe` redirector (it spawns the real
interpreter, which would count as a second process); `TotalProcesses` from `QueryInformationJobObject` gives exact post-run evidence. Nested jobs work on Windows 10+ (an agent
harness that already uses a job does not break assignment); if assignment fails the process is never resumed (fail closed).

## 4. Fail-closed behavior

1. **Decision default is deny.** Unknown event, unparsable argv, missing allowlist file, hash mismatch, or any exception inside the hook = deny. The hook never returns "allow"
   from an `except` path.
2. **Hook failure aborts the run.** The hook raises `RuntimeError('TRIPWIRE ...')` (a normal test error with a clear message); it also appends the event to a per-run log in `%TEMP%`
   and increments a counter printed in the runner's `SUMMARY` line (`tripwire_denied=N`). Any `tripwire_denied > 0` makes the runner exit non-zero even if the test swallowed the exception.
3. **Self-check before any test is imported.** The runner tries one denied operation of each kind in a try block (bind to a non-loopback address, `subprocess.Popen(['node'])` which is
   denied before it runs, `os.startfile` of a non-existent name, `ctypes.CDLL` of a dummy name) and aborts with exit 4 if any is NOT denied or the hook is not installed. A missing
   `tripwire.py`, as for the existing refusal logic, also refuses to run (exit 3), unlike the current `ImportError` branch that falls back to a name check only.
4. **No switch.** No environment variable, argument or file turns the tripwire off. The existing `MYCYBERAI_*` clearing stays. The only way to change policy is to edit the allowlist file
   under review (below).
5. **Allowlist integrity.** The allowlist file `tools/offline_guard/tripwire_allow.json` is read-only for the run, its SHA-256 is printed in the `SUMMARY` header and compared with the value
   pinned in the repo (`tripwire_allow.sha256`, changed only in the same commit). Mismatch = exit 4.
6. **Kill on escape.** With L2, anything that does get created is killed when the job closes.

## 5. Likely false positives and how each is handled

5.1 **asyncio self-pipe / `socket.socketpair` (the big one).** On Windows, `socket.socketpair()` is emulated in `socket.py`: it creates a listener, `bind(("127.0.0.1", 0))`, `listen`,
connects and accepts. asyncio's loop (`ProactorEventLoop`, `SelectorEventLoop`), `anyio` (used by Starlette `TestClient`), and `concurrent.futures` helpers call it, so a naive `listen`
tripwire would fail **every** asyncio test. Handling: wrap `socket.socketpair` (and `asyncio.base_events.BaseEventLoop._make_self_pipe` call path) to open a thread-local "socketpair window",
inside which exactly one bind to `127.0.0.1:0` and one `listen(1)` are allowed and the listener must be closed before the window ends (checked; a listener that survives is a violation).
Outside the window, the audit event is checked with the calling frame (`sys._getframe`) being `socket.socketpair` in the stdlib's `socket.py` (path-verified), as a second condition.

5.2 **Guard self-test loopback listener (NS-06).** `tools/offline_guard/test_strict_guard.py` starts one ephemeral `127.0.0.1` listener (`asyncio.start_server`, port 0) to prove loopback
is still allowed. Handling: an allowlist rule keyed on the test id (`test_strict_guard.<TestCase>.<method>`) and `('socket.bind', '127.0.0.1', 0)`, limited to loopback and one listener; any other bind
from that test is denied. Alternative to avoid the exemption entirely: rewrite the self-test to connect to a `socketpair`-style in-process transport; recommended for the implementation step.

5.3 **`unittest`/`pytest` helpers.** `unittest.mock`, `tempfile`, `shutil` and `pathlib` make no socket or process calls. The reviewed set runs under plain `unittest` through the strict runner, not pytest; if pytest is ever used its
own helpers must be re-recorded in phase 0. `multiprocessing` start methods spawn the interpreter: deny (not believed to be used by any reviewed test; the recording phase confirms or finds the exceptions).

5.4 **Reviewed tests that legitimately spawn short-lived children over pipes.** Known families (from the P-1 draft and the gate tests): the Q1 fixture tests, `git`, `bash -n` of the release scripts, `csc` helper builds, and `node -e` in
`test_local_services_gate` NodeParity. The recording phase establishes the real, complete list; this one is not assumed to be exhaustive. Handling: record first (section 7, phase 0), then pin each as `(test id, argv[0] basename, first
arg pattern)` in the allowlist. `node` is the only family that is also on the always-deny list (for server/browser use); the allowlist entry must match `node -e <inline>` or `node <tests/*_ui.cjs>` exactly,
never `browser_*`.

5.5 **The browser safety-gate test itself.** `test_local_services_gate` deliberately runs `browser_*` scripts expecting exit 3. Under L1 their argv matches the always-deny rule `browser_`; handle with
a test-id-scoped allow entry that additionally requires the child to be started through `job_sandbox.run_no_spawn` (L2 limit of one process) so that even the exempted spawn cannot create a grandchild.

5.6 **`httpx`/`TestClient` in-process transports.** ASGI transports make no socket call. The existing strict guard already allows loopback connects; the tripwire adds nothing for them.

5.7 **Windows-only libraries** (`wmi`, `win32*`, `ctypes` use in Q1 shims): those tests are on the reviewed list only when they pass offline on the dev PC, where they `ctypes.windll`-load system DLLs.
Handling: allow `ctypes.dlopen` for a short fixed list of system DLL names (`kernel32`, `advapi32`, `ntdll`, `user32`, `bcrypt`, `crypt32`), deny any path outside `%SystemRoot%\System32`.

5.8 **Debuggers, coverage, IDE runners** (VS Code test discovery, Kilo, Grok Build, Codex) may attach with their own processes. They sit outside the runner's process and are not affected; the tripwire
only watches the runner process tree. The existing workflow is unchanged.

5.9 **Python 3.14 (Kali) differences.** The hook set uses only documented audit events from Python 3.8; 3.14 is untested and the doc must be re-verified there (the self-check in 4.3 will catch a changed event).

## 6. Allowlisting rules

- One file, `tools/offline_guard/tripwire_allow.json`, reviewed like code. Each entry: `rule`, `test_id` (exact, no wildcards), `match` (exact argv0 basename and exact first argument or an anchored regex),
  `max_count`, `reason`, `approved_by` (an approval message id or a reviewer), `added_in` (commit). Entries expire only by deletion in review; no entry may use `*`.
- Entries are scoped to a test id, never to a module or to "all tests", and never loosen the always-deny list except the single node-DOM and gate-test cases above.
- Runtime counters: every allowed event consumes `max_count`; one more is a violation (so an allowlisted test cannot quietly spawn more).
- The runner prints `tripwire_allowed=N tripwire_denied=M allowlist_sha256=...` so a diff in a PR or a report shows when policy moved.

## 7. Rollout plan (each step needs its own go from Jayson; nothing starts without it)

0. **Recording-only, no enforcement.** Hook installed, events are written to `%TEMP%\mycyberai_tripwire_<run>.jsonl`, nothing is denied. Run the existing runner (allowlist + reviewed set + self-test +
   Node tests) once. Review the log: expected content is the socketpair binds and the handful of reviewed child processes. This phase *does* use `addaudithook` only; no behaviour changes.
1. **Fixtures.** Add `tests/test_runtime_tripwire.py` (in-process, no real service): the hook's decision function is a pure function over event tuples; tests feed it denied and allowed events (listen on 0.0.0.0, bind port 8765, `Popen(['node'])`, `browser_x.cjs`
   in an argument, `os.startfile`, socketpair window open/closed, allowlist hash mismatch, malformed argv, an exception in the allowlist parser = deny). Nothing in those tests performs the denied operation.
2. **Enforce for Python (L1)** on the reviewed set, with the allowlist from phase 0. Acceptance: reviewed-set count unchanged, `tripwire_denied=0`, guard self-test passes, Ollama count unchanged.
3. **Node preload (L3)** for the DOM-double tests. Acceptance: 16 of 16 Node tests pass, a test-only negative control (a temp `.cjs` that calls `child_process.spawnSync`) exits 99 under the preload and is never allowed to spawn.
4. **L4 snapshots** in `run_milestone_suites.ps1`.
5. **L2 Job Object** launcher; acceptance: exact process count per run recorded; the negative control (a spawn inside the job) fails.

Each phase ends with a full run of the authorized offline regression suite and a short report. A phase is abandoned, not worked around, if it cannot be made to pass without widening the allowlist.

## 8. Rollback procedure

- All code lives in new files (`tripwire.py`, `tripwire.cjs`, `tripwire_allow.json`, `tripwire_allow.sha256`, `test_runtime_tripwire.py`) plus one small hook-install block in `run_offline_strict.py` and one `--require`
  addition per Node line in `run_milestone_suites.ps1`. Each phase is one commit on its own branch.
- **Rollback = `git revert <phase commit>`** (or checkout the previous runner from the tag created before the phase). No data, schema or user file is touched, so nothing needs repairing.
- Before phase 2 a rollback tag `pre-tripwire` is created on the branch tip (never moved or deleted). The three existing release zips and the Kali transfer package are not touched by any phase.
- Because no environment switch disables the tripwire (4.4), a false positive in daily use is handled by (a) a reviewed allowlist entry, or (b) the revert above. Neither can be done silently by an agent: both need a commit and the
  owner's approval of that commit.
- Rollback criteria (any one): the reviewed-set pass count drops without a real defect, a hook change makes a previously passing test error for a reason unrelated to services, run time grows by more than 20 percent,
  or Jayson asks.

## 9. Open questions for Jayson

1. Is the Job Object layer (L2) wanted, or are L1 + L3 + L4 enough?
2. Should the guard self-test be rewritten to avoid its loopback listener (5.2) as part of the work?
3. Is recording-only phase 0 approved as a separate first step (it adds a hook and a `%TEMP%` log but denies nothing)?