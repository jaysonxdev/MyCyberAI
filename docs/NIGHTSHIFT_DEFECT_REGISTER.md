# Nightshift defect register (t82u, Max track)

Branch `nightshift/max-audit` (worktree `MyCyberAI-nightshift-max`), based on `feature/phase3-research-adaptive` @ `8482fa5`. Every entry below was
reproduced with a failing run or a failing test before the fix. "Severity" is for the project as it stands today (an offline study tool; no live execution).

## Reproduced and fixed

| ID | Severity | Component | Repro | Status | Commit |
|---|---|---|---|---|---|
| NS-01 | Low (test reliability; hides real regressions behind flakes) | tests: `test_kali_desktop.DemoTests` (3 tests), `test_autonomous_tutor_integration` deadline watchdog, `test_learning_workflow_cancel` real-request cancel, `test_intelligence` kill, plus 5 short event waits | `repeat` of 10 suspect tests x3 in ONE strict-guard process with ONE busy-loop thread: 30 runs, 11 failures + 3 errors (baseline). Causes: fixed real-time margins (40 ms sleeps, a 30 ms session deadline, a 2.05 s sleep against a 2 s deadline, a model that replied 1.0 s after a cancel that a starved GIL delayed) | Fixed: tests wait on the task/event, an injected clock jump replaces a 30 ms deadline, the model reply is released by the test, `DemoController.deadline` (default still 2 s) is an attribute. After: 13 tests x3 = 39 runs, 0 failures under the same load; plain x10 of 24 suspects: 240 runs, 0 failures | `751eb69` |
| NS-02 | Medium (safety-control coverage) | `tests/test_local_services_gate.py` static scan | The old scan excused ANY file whose text contained "local_services_gate" (a comment sufficed), looked only at `tests/*.py` and `tests/*.cjs` (no subfolders, no `tools/`, no ps1/sh/js) and knew a short pattern list. Fixture `# local_services_gate would guard this` + `uvicorn.run(app)` was accepted (`test_mentioning_the_gate_is_not_using_it`) | Fixed: `tools/offline_guard/service_scan.py` + `tests/test_service_launch_safeguards.py` (real import/require only, tests/ and tools/ recursively, many more patterns, short reasoned allowlist) | `5ae9109`, hardened in `568bed4` |
| NS-03 | Medium (safety-control gap) | `run_offline_strict.py`, `run_milestone_suites.ps1` | Before the fix, `run_offline_strict.py test_app browser_kali_live` loaded and ran `test_app` and only then failed to import the browser name (exit 1 with a normal SUMMARY); wildcards and `.cjs` names were passed straight to the loader | Fixed: both runners refuse `browser_*`, wildcards and JS names before loading anything (exit 3 / throw, message `REFUSED by the offline runner`) | `5ae9109` |
| NS-04 | Low | `service_scan.py` evasions found by the Antigravity cross-review | `__import__('uvicorn').run`, `getattr(sock,'bind')`, `.bind` split over lines, `subprocess ... Start-Process`, `'brow'+'ser_x.cjs'`, `os.startfile`, `subprocess node x.js`, PowerShell block comments | Fixed where static analysis can; the rest is a documented residual limit (below) | `568bed4` |

## Open items that need the owner

| ID | Severity | Component | Description | Status |
|---|---|---|---|---|
| NS-05 | Info (policy) | `tests/test_local_services_gate.py` | It runs the five `browser_*.cjs` and two `browser_*.py` files under a tripwire (node/python child; each must exit 3 at the gate before anything is spawned). That is the regression test for the gate, and it ran in every baseline/regression run (including t76u-t80u and this one) with 0 blocked attempts and nothing started. A strict reading of "never run browser_*.cjs" is not met by it. Options: keep (current), or replace the execution with a static check of the first statement (weaker). | Closed (t83u decision 1): kept after proof; see `docs/BROWSER_GATE_EVIDENCE.md`. Added static gate-ordering tests and an OS-enforced one-process Job Object test |
| NS-06 | Info | `tools/offline_guard/test_strict_guard.py` | The guard self-test opens one ephemeral 127.0.0.1 listener (asyncio.start_server on port 0) to prove loopback still works. Loopback only, closed immediately. Allowlisted in `service_scan.ALLOWLIST`. | Accepted; listed for transparency |
| NS-07 | Medium (residual) | no runtime bind/listen/spawn tripwire | The strict guard blocks outbound connects only. A test that listens or spawns is stopped only by the static scan and by review. See proposal P-1 in `docs/NIGHTSHIFT_RELEASE_CHECKLIST.md` (changes a safety control: owner approval required; NOT implemented). | Open: design written (`docs/RUNTIME_TRIPWIRE_DESIGN.md`, t83u decision 3), awaiting approval; nothing implemented |

## Residual limits of the static scan (honest list)

Not caught: strings built at run time (`''.join`, `chr`, base64, environment variables, file contents that are executed), launchers in files outside
`tests/` and `tools/` that a test imports, scripts that call other scripts, binaries started by their own names, suffixes not scanned. It is a tripwire for
mistakes and copy-paste, not a sandbox.

## Audit coverage with no product defect reproduced

In-process `TestClient` flows with a simulated Ollama (offline, strict guard) over: chat routing and NDJSON streaming; conversation persistence, rename,
delete during an active stream, and restart reload; cancellation and deadline paths (teacher cancel, adapter deadline, busy lock release); teaching levels
and the x.x original-root rule (including follow-ups and "new topic"); quizzes and concept progress (a client can post only `lesson_viewed` and
`reteach_requested`; a finished tool quiz needs every required question correct; the append-only event log); Phase 3 research ingest/evidence/history,
adaptive paths/exercises/recommendations, seeded experiment reports and target validation; the `/api/phase3` routes behind `local_boundary` (host, Origin,
Referer, Fetch-Metadata); GET-route robustness on empty and hostile ids; the offline guard and the local-services gate. The exploratory probes were kept
outside the repository (`%TEMP%\nightshift-max\explore_tests`) and are not committed because they found nothing to pin down. "No defect found" is not
"no defect": these are bounded offline probes, not a proof.

## Integration findings (not defects of this branch)

See the Integration section of `docs/RELEASE_CANDIDATE_PLAN.md`: Phase 3 is not in the release builder and has no Studio route or panel (I-1/I-2), the
`$reviewed` list conflict with the Antigravity branch (I-6), and the Antigravity `question_intent.is_followup` / `check_claim` changes (I-7).
