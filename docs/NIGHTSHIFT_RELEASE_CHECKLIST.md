# Nightshift release checklist (t82u, Max track)

Nothing here has been executed beyond offline tests on the Windows PC. Every step that needs the owner is marked **[APPROVAL]**. No step is automatic.

## A. Already true (verified in this run, offline)

- [x] All Python runs went through `tools/offline_guard/run_offline_strict.py`; `MYCYBERAI_ALLOW_LOCAL_SERVICES` never set; no server, Chrome or socket started by this track.
- [x] Ollama `server.log` `/api/chat` count 34 before and after.
- [x] The three Kali transfer zips re-hashed against their `.sha256` files (values in `docs/RELEASE_CANDIDATE_PLAN.md`); no phase2a file modified.
- [x] Static compile check of 162 shipped-code files (`mycyberai`, `kali_desktop`, `kali_browser`) with warnings as errors on CPython 3.12.10 and 3.13.5: 0 issues, no deprecated or removed-in-3.13/3.14 API patterns found by scan. CPython 3.14 itself is NOT on the PC: not run.

## B. Before merging `nightshift/max-audit` **[APPROVAL: merge]**

- [x] NS-05 decided (t83u decision 1): kept, because it provably blocks before anything launches (`docs/BROWSER_GATE_EVIDENCE.md`: static gate ordering, OS Job Object one-process limit, listener/Chrome snapshots).
- [ ] Resolve the single expected conflict with `nightshift/agy-teaching-research` in `tools/offline_guard/run_milestone_suites.ps1`: keep BOTH appended module lists (`test_service_launch_safeguards` and the three `test_nightshift_*` names). `git merge-tree` reports only this file.
- [ ] After merging both branches re-run: `test_question_intent test_plain_chat_xx test_topic_root test_milestone_b_chat test_phase3_adaptive test_phase3_research` (the Antigravity change to `question_intent.is_followup` and to `check_claim` feeds the x.x reteach plan and the claim labels).
- [ ] Full strict-guard regression: `powershell -File tools\offline_guard\run_milestone_suites.ps1 -Python <venv python>` (allowlist, reviewed set, guard self-test, Node DOM-double UI tests; Ollama count equal before/after).

## C. Before building a release candidate with Phase 3 **[APPROVAL: build]**

- [ ] The Studio Phase 3 hosting work (I-2) exists, is reviewed, and has tests (see the RC plan, section 3). Without it, building "A+B+Phase 3" would ship Phase 3 code that nothing can reach.
- [ ] Builder generalised (branch name, milestone metadata, required test list) and its own tests pass offline.
- [ ] `docs/RELEASE_CANDIDATE_PLAN.md` steps reviewed; output folder is a NEW timestamped folder; the existing three packages are not overwritten.

## D. Kali side (each one a separate approval) **[APPROVAL: transfer] [APPROVAL: install] [APPROVAL: first launch]**

See RC plan section 7 for the exact validation steps and the stop conditions. Nothing on Kali has been touched by this track.

## E. Not done by this track (listed so nothing is assumed)

Real browser check of any panel; Kali Python 3.14 import check; real Ollama/Qwen; the five `browser_*.cjs`; any package build; merge/push/PR.

## Proposal P-1 (NOT implemented; changes a safety control, needs the owner's approval)

Full design (t83u decision 3, design only): `docs/RUNTIME_TRIPWIRE_DESIGN.md`. The draft below is superseded by it.


Runtime tripwire in `run_offline_strict.py`, to complement the static scan. Draft:

1. Patch `socket.socket.bind` and `listen` to record and raise unless the gate variables are set. Windows asyncio creates its self-pipe with
   `socket.socketpair`, which is emulated with a loopback `bind(("127.0.0.1", 0))` + `listen` inside `socket.py`; the tripwire must allow exactly that
   (inspect the calling frame for `socket.socketpair`) or every asyncio test breaks.
2. Patch `subprocess.Popen` to raise for argv[0] basenames `node`, `chrome`, `msedge`, `uvicorn`, and any argument containing `browser_`, `--remote-debugging`
   or `-m uvicorn`; allow `git`, `bash`, the venv python (`-I`/`-B`/`-c`), `csc` and the other children existing reviewed tests spawn (a list to be derived by
   running the reviewed set with a recording-only mode first).
3. Narrow exceptions: `tools/offline_guard/test_strict_guard.py` loopback probe; `test_local_services_gate` children (they run their own tripwire).
4. Roll out recording-only first, review the recorded calls across the 99-module reviewed set, then enforce. Add self-tests like the existing guard self-test.
Risks: a false positive blocks a legitimate test (visible, safe failure); a bug in the exception for `socketpair` would break many asyncio tests (visible).
