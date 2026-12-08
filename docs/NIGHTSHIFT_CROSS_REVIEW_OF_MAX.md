# Cross-review of nightshift/max-audit (t82u, written by the agy track)

Scope: read-only review of the commits on `nightshift/max-audit` after `8482fa5`, taken at 2026-11-12 00:34 IST. At that time the branch had ONE commit
(`5ae9109`, "static service-launch scan and runner refusals for browser_*") and a clean worktree. Later commits are NOT covered; if the branch grew, they need a
new review. Method: `git show/diff` only, then the commit was exported with `git archive` to an ignored scratch folder and its tests were run there under the
strict offline guard (nothing was run inside Max's worktree). Ollama `/api/chat` count stayed 34 before and after.

## Verdict
No blocking problems. The commit strengthens the approval gate and does not weaken any control. Findings below are hardening suggestions, not defects in what it claims.

## What was checked
- `tests/test_service_launch_safeguards.py`, `test_local_services_gate`, `test_phase3_security` run from the exported tree: 35 tests, 0 failures, 0 errors, 0 skipped, 0 blocked network attempts.
- Compatibility with this branch (`nightshift/agy-teaching-research`): `service_scan.scan_tree` over this branch's `tests/` and `tools/` reports no offenders, and
  `refused_suite_names` accepts the three new module names (`test_nightshift_teaching_eval`, `test_nightshift_research_eval`, `test_nightshift_regressions`).
- The runner refusal (`run_offline_strict.py`, exit 3 before anything is imported) and the PowerShell `Assert-NoBrowserSuites` run before any suite, and do not touch
  `MYCYBERAI_ALLOW_LOCAL_SERVICES` or the approval variable. The gate itself (`local_services_gate`) is unchanged.

## Findings
1. **Merge conflict (certain, trivial).** Both branches edit the same final lines of the `$reviewed` array in `tools/offline_guard/run_milestone_suites.ps1`
   (Max appends `test_service_launch_safeguards`, this branch appends three `test_nightshift_*` names). Resolve by keeping both lists; no logic conflict.
2. **The scan is static and evadable (Medium, by design).** Measured with `offenders_for` on one-line fixtures, these are NOT flagged:
   `__import__('uvicorn').run(app)`; `importlib.import_module('uvicorn').run(app)`; `getattr(sock, 'bind')(...)` / `getattr(sock, 'listen')()`; a `.bind` call split
   across lines; `subprocess.run(['powershell','-c','Start-Process notepad'])` (the `Start-Process` rule only applies to script files); `os.startfile(...)`;
   `subprocess.run(['node', 'some_server.js'])`; and a string built as `'brow' + 'ser_smoke.cjs'`. The scan catches honest mistakes and copy-paste, not a deliberately
   hidden launcher. It should be described that way in `docs/TESTING.md` (the wording "a file passes only if..." reads stronger than the guarantee).
3. **No runtime listen/bind tripwire (Medium).** The strict guard blocks outbound connects only; a test that opens a loopback listening socket or spawns a process is
   stopped only by the static scan and by review. Suggested hardening (not done here, it changes the guard): in `run_offline_strict.py` patch `socket.socket.bind/listen`
   and `subprocess.Popen` to raise unless the gate variables are set, with a narrow exception for `tools/offline_guard/test_strict_guard.py`'s own loopback probe.
4. **Test spawns the runner as a subprocess (Low).** `test_strict_runner_refuses_browser_globs_and_js_before_loading_anything` runs `python run_offline_strict.py browser_*`
   as a child. It is safe while the refusal works (exit 3 before loading), and the child is itself the guarded runner, but a regression in the refusal would load a
   named module in the child. Passing only names that cannot resolve to a real script, as the test does, limits this to a refusal check.
5. **`sys.path.insert(0, ...)` in the runner (Low).** The refusal helper puts `tools/offline_guard` first on `sys.path` for the whole run. It is harmless today (it
   also makes `test_strict_guard` importable without `PYTHONPATH`) but could shadow a same-named module later; inserting it only for the import would be tighter.
6. **PowerShell block comments (Low, false positive direction).** `strip_comments` for `.ps1` removes only whole-line `#` comments, so a mention inside `<# ... #>`
   is scanned and can trip a rule. That errs on the safe side but may confuse authors; the allowlist reason text should say so.

## Not reviewed
Anything committed after `5ae9109`; the planned codebase audit, defect fixes, release-candidate plan and timing-test work from the Max track.
