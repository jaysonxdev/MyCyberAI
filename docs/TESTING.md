> P3 current policy: run QA from disposable external source archives, with fresh external receipts and isolated state. Use `docs/gb17-r1/run_checks.py` or the current Gate B/GB-17 compatibility entrypoints; see `docs/gb17-p3/GIT_REQUIREMENTS.md`. Older named module/Node/tool examples below are historical inventories, not authorization to run inside a project worktree. Historical one-off scripts must be independently reviewed/isolated before use. No service/model/browser opt-in is granted.

# Testing MyCyberAI

All development tests are offline and use simulated Ollama responses. Real model requests, Kali access, SSH and live execution each need
the owner's separate explicit approval (see `CLOUD_TEST_POLICY.md`).

## 1. Run Python tests only under the strict offline guard

From the repository root, with the provisioned test environment:

    python tools\offline_guard\run_offline_strict.py test_workspace test_chat_routing

`tools/offline_guard/run_offline_strict.py` blocks outbound connections (including the asyncio/httpx path on Windows), clears every
`MYCYBERAI_*` variable and forces the SSH, lab, live-teacher and research flags to `0`. It prints `SUMMARY ... blocked_network_attempts=N`.
Its own regression test is `test_strict_guard` (see `tools/offline_guard/README.md`). Never use the older `run_offline.py` guard.

`tools/offline_guard/run_milestone_suites.ps1 -Python <venv python>` runs the allowlist, the reviewed set, the guard self-test and the DOM-double Node UI tests in one go (never `browser_*.cjs`) and prints that count.

Before and after any run, the number of `/api/chat` lines in the Ollama `server.log` must not change. A change means a model was called.

## 2. Tests that start local services need the owner's explicit approval

These start (or can start) Chrome, a debug port, an HTTP server or a listening socket. **They refuse to run unless Jayson has explicitly
approved that run.** Agents and scripts must not run them, and must not set the approval variables on their own.

| File | What it starts |
|---|---|
| `tests/browser_smoke.cjs`, `browser_kali_live.cjs`, `browser_laboratory.cjs`, `browser_research.cjs`, `browser_serious.cjs` | headless Chrome with a loopback debug port (and they expect the app on 127.0.0.1:8765) |
| `tests/browser_sidebar_layout.py`, `tests/browser_v05_offline.py` | headless Chrome on a `file://` fixture |
| `tests/test_integration.py` (`RealOllamaTests`) | a uvicorn server on a loopback socket, and a real Ollama |
| `tests/test_lab_loopback.py` (`IsolatedNmapTests`) | a listening loopback socket and a real Nmap |
| `tests/test_kali_publication.py::test_busy_port_never_starts_application` | a real listening loopback socket (a socket-free twin runs in every offline run) |

The gate lives in `tests/local_services_gate.py` and `tests/local_services_gate.cjs`. It refuses (script exit status **3**, unittest case
**skipped**) unless both variables are set:

    MYCYBERAI_ALLOW_LOCAL_SERVICES=1
    MYCYBERAI_LOCAL_SERVICES_APPROVAL=<the owner's approval message id or a short reference>

Without them a script prints `REFUSED (exit 3): <script> starts a local service ... nothing was started` and exits before it spawns,
listens or writes anything. The approval reference is printed when an approved run starts, so it is recorded in the output.
The strict runner clears all `MYCYBERAI_*` variables, so gated Python tests are skipped under it whatever the shell has set.

`tests/test_local_services_gate.py` proves the gate: it runs each gated script with a tripwire in front of `spawn`, `Popen`, `listen` and
`bind` (a missing gate would exit 99 instead of launching anything) and asserts the refusal, and it scans `tests/` so a new file that
looks like it starts a service but does not use the gate fails the suite.

t83u: the proof that the gate blocks before anything launches is in `docs/BROWSER_GATE_EVIDENCE.md`. In addition to the tripwires,
`GateOrderingStaticTests` checks statically that the gate is each script's first action, and `OsEnforcedNoProcessTests` (Windows) runs each script suspended inside a
Windows Job Object that allows exactly one process (`tools/offline_guard/job_sandbox.py`), so even a broken gate could not start Chrome.

Rules for adding a test that starts a service: call `require(...)` / `requireLocalServices(__filename)` first thing (scripts) or decorate with
`skip_unless_approved(...)` (unittest), add it to the table above, and keep a socket-free offline variant where the behaviour matters.

### What the gate does not cover

- `fastapi.testclient.TestClient` tests run the app in-process: no socket, no server, no gate needed.
- Product launchers (`Start-MyCyberAI.ps1`, `scripts/run_local.py`, `kali_desktop`, `kali_browser`) are the product, started by the owner on purpose.
  They are outside the test gate; an agent must still not start them without approval.
- Q1 fixture tests that spawn short-lived child processes over pipes (no listening socket) are unchanged and remain on the reviewed allowlist.
- The gate is a safety interlock against accidents, not a security boundary: anyone who can set environment variables can set it.

## 3. Node UI tests (DOM doubles)

`tests/*_ui.cjs`, `accuracy_ui.cjs`, `chat_scroll.cjs`, `conversation_menu.cjs`, `markdown_v05.cjs` and similar run against a fake DOM in Node. No
browser, server or socket. Run them by name, never with a `tests/*.cjs` wildcard (the wildcard also matches the gated `browser_*.cjs`):

    node tests\accuracy_ui.cjs

## 4. Investigating a flaky test

Repeat the test in one strict-guard process (pass the test name many times) and add load with in-process threads, not services. One
busy-loop thread already holds the GIL long enough to expose a fixed real-time budget; four or more starve a 50-test run for many minutes.
See `DEVELOPMENT_JOURNAL.md` (t76u) for the deadline-test investigation.

## 5. Service-launch safeguards (t82u)

These are tripwires for honest mistakes and copy-paste. They are **not a sandbox** and cannot stop a deliberately hidden launcher.

- `tools/offline_guard/service_scan.py` statically scans every file under `tests/` and `tools/` (py, cjs, js, mjs, ps1, sh, cmd, bat; comments
  ignored) for `uvicorn.run/Server/Config`, `http.server`/`HTTPServer`/`socketserver`, `asyncio.start_server`/`create_server`, `.bind`/`.listen`
  (also split across lines or stored without a call, in Python), `createServer`, Chrome/Edge/headless/Playwright/Puppeteer/Selenium,
  `Start-Process` in scripts, `__import__`/`import_module` of a server or launcher module, `getattr(x, 'bind')`-style lookups, and (from the Python
  AST, real calls only) `os.startfile/system/popen/exec*/spawn*`, `asyncio.create_subprocess_*`, and subprocess calls that name node, powershell,
  pwsh, cmd.exe or Start-Process. String literals joined with `+` or by adjacency are joined before matching. A line that names or globs a `browser_*`
  script is reported whatever else the file does.
- A file with a finding is excused only if it genuinely imports/requires `local_services_gate` (a comment or string mention does not count) or is on
  the short reasoned `ALLOWLIST`; browser-script and browser-file findings are never excused by the gate. `tests/test_service_launch_safeguards.py`
  runs the scan on the real tree and proves each pattern with fixtures.
- **Residual limits (not caught):** strings assembled at run time (`''.join`, `chr`, base64, environment variables, file contents that are executed),
  launchers in files outside `tests/` and `tools/` that a test imports, scripts that call other scripts, binaries started by their own names, and
  suffixes not listed. Review new test files; the strict runner has no runtime bind/listen/spawn tripwire (proposal P-1 in
  `docs/NIGHTSHIFT_RELEASE_CHECKLIST.md`, needs the owner's approval).
- `run_offline_strict.py` and `run_milestone_suites.ps1` refuse `browser_*` names, wildcards and `.cjs/.js` files (exit 3 / throw) before
  loading or running anything. Name reviewed modules explicitly.


## Final integration verification

`tools/final_strict.py --output docs/final-integration/NEW.json test_final_teaching test_final_integration`
creates a disposable source copy and invokes the existing strict offline runner with explicit module names.
It never reuses a real application database. Existing assertions remain unchanged. The initial
`tools/final_unit.py` entry now delegates to this strict runner; initial historical evidence
used the QA laboratory guard and is retained with that limitation.

`tools/final_validate.py --output docs/final-integration/NEW` replays immutable independent QA commit
15895a0 in temporary repositories. It preserves nonzero paired-coordinator results as failures,
including original application assertions that stop that coordinator. Review saved logs;
a normal wrapper exit does not make failed checks pass.

`tests/browser_final_integration.cjs` and `tools/final_browser_server.py` are optional gated local-service
scripts using ports 9227 (Chrome) and 8767 (offline Studio), disposable profiles/databases, and owned-process cleanup.
The historical run was owner-approved at call_761519c3a86e4692adac3f00b6431607. This is not permission for reruns.
No browser check of the main Model Manager UI or actual Qwen inference is implied by its screenshots.

Architecture B: tests/test_archb_tls_e2e.py starts only temporary loopback TLS fixtures and an offline OpenSSL certificate generator. It requires the existing local-services approval gate; its upstream is always synthetic. Run in an external disposable source copy. No real Ollama, VM or gateway deployment is authorized by the test.
