# Milestone B: independent review package

**Branch** `feature/milestone-b-teaching` (local worktree `MyCyberAI-milestone-b`). **Not merged, not pushed, not deployed.** Written for t76u; reviews use COMMENT only,
and a merge needs the owner's explicit yes. Q1 stays BLOCKED. Nothing on this branch runs a command, contacts Kali or calls a live model.

Status words, used strictly: **development complete** for the t75u/t76u scope; **locally validated** (offline suites below, simulated Ollama only);
**ready for independent review**; **not integrated**, **not deployed**, **not tried on real Qwen output**.

## 1. What changed, in one screen

| Area | Change |
|---|---|
| x.x | Re-teaches the *original* concept (topic root) in plain chat and Studio, even after several follow-ups; an explicit "new topic" starts a new root. |
| Accuracy | Heuristic screens run on model replies in plain chat (stream `done` event, saved with the message) and Studio; a flag shows a visible warning; the wording never says "verified". |
| Progress | Study signals from real lesson opens, x.x requests and server-checked quiz answers. "Understood" needs a passed practice set; the browser cannot post quiz results. |
| Studio intent | The shared question-intent classifier decorates Studio turns (API field, prompt hint, "nothing was run" note). Routing is unchanged. |
| t76u | Flaky deadline test investigated and stabilised; approval gate for anything that starts local services; heuristic limitations documented; this review pass and its two fixes. |

Details: `docs/MILESTONE_B_PLAN.md` (plan), `docs/MILESTONE_B_LIMITATIONS.md` (what the heuristics cannot do), `docs/TESTING.md` (how to test, the approval gate).

## 2. Base and commits

`feature/milestone-b-teaching` starts at `22c8844` (the tip of `feature/windows-xx-reteach`). `integration/milestone-a` (`7e668b0`) is an ancestor of this branch, so merging
it later is a fast-forward with no conflicts (`git merge-tree --write-tree integration/milestone-a HEAD` exits 0, re-checked at the final commit; the merge base is the integration tip).
**Reviewer note:** the three `windows-xx-reteach` commits below `22c8844` (`c36a2dd`, `2e974d3`, `22c8844`: plain-chat x.x reteach) are in this branch but not in
`integration/milestone-a`, so a later merge brings them in too. They are outside the t75u/t76u range reviewed here, so a reviewer should look at them separately if they have not already.

Commits since `22c8844`, oldest first (this review document is committed after the list was generated and is not in it):

- `f03d389` docs: Milestone B gap analysis and plan
- `acfe52b` Add shared deterministic question-intent classifier, follow-up detection and offline clarification (+tests)
- `e29df78` Add beginner glossary reusing curriculum wording
- `3c15369` Teaching accuracy: fabricated tool-output screen (wired into valid_teacher_response), irrelevance and absolute-claim screens, glossary tests
- `5d6e30d` Add append-only per-concept study signals, study-next recommendation and /api/concepts routes (+tests)
- `bc85612` Plain chat: intent, follow-up and beginner-glossary turn guidance; concept routes wired; cross-cutting tests
- `3447928` x.x returns to the original teaching concept: topic root in plain chat and Studio, explicit new-topic marker (+tests)
- `f90857b` Integrate answer accuracy screens into plain-chat streams and Studio replies with an honest heuristic warning (UI + API field) (+tests)
- `9255866` Milestone B t75u item 3: study signals from real lesson interactions and server-checked quiz results
- `4d6c462` Restore LF line endings on two files the accuracy commit had converted to CRLF (no content change)
- `f69cfe8` Milestone B t75u item 4: question-intent classification in Studio (API field, prompt hint, nothing-ran note) without changing routing (+tests)
- `e438a24` docs: Milestone B plan and journal for t75u (x.x root, accuracy in chat, progress signals, Studio intent)
- `d87b7e7` Stabilise the real-clock deadline test (test instability, not a product race): adaptive window plus a deterministic pre-start-deadline test
- `c35545c` Approval gate for tests that start local services (Chrome, debug ports, uvicorn, listening sockets): refuses by default, exit 3 / skip; gate regression tests with spawn/listen tripwires; docs/TESTING.md
- `d7918eb` Review fixes: bound the fabricated-output screen (quadratic on blank-line runs: 48k newlines took ~18 s on the event loop) and reserve study-event capacity for server-recorded quiz evidence (+regression tests, Studio token boundary test)
- `a0a74a6` Document the Milestone B heuristic limitations with documented-behaviour tests for each known false positive/negative

## 3. Files changed since `22c8844`

### Product code (Windows app `mycyberai/`)

- `mycyberai/answer_screen.py` (new)
- `mycyberai/api.py` (modified)
- `mycyberai/concept_mastery.py` (new)
- `mycyberai/glossary.py` (new)
- `mycyberai/learning_workflow.py` (modified)
- `mycyberai/lesson_progress.py` (modified)
- `mycyberai/modes.py` (modified)
- `mycyberai/question_intent.py` (new)
- `mycyberai/workflow_teacher_response.py` (modified)

### Studio (`kali_desktop/`)

- `kali_desktop/api.py` (modified)
- `kali_desktop/cpu_inference.py` (modified)
- `kali_desktop/studio_teaching.py` (modified)
- `kali_desktop/ui/app.js` (modified)
- `kali_desktop/ui/studio_helpers.js` (modified)

### Browser UI (`static/`)

- `static/accuracy.js` (new)
- `static/app.js` (modified)
- `static/index.html` (modified)
- `static/kali-curriculum.js` (modified)
- `static/style.css` (modified)

### Tests

- `tests/accuracy_ui.cjs` (new)
- `tests/browser_kali_live.cjs` (modified)
- `tests/browser_laboratory.cjs` (modified)
- `tests/browser_research.cjs` (modified)
- `tests/browser_serious.cjs` (modified)
- `tests/browser_sidebar_layout.py` (modified)
- `tests/browser_smoke.cjs` (modified)
- `tests/browser_v05_offline.py` (modified)
- `tests/kali_curriculum_ui.cjs` (modified)
- `tests/learning_studio_ui.cjs` (modified)
- `tests/local_services_gate.cjs` (new)
- `tests/local_services_gate.py` (new)
- `tests/test_accuracy_integration.py` (new)
- `tests/test_concept_mastery.py` (new)
- `tests/test_concept_progress.py` (new)
- `tests/test_glossary_accuracy.py` (new)
- `tests/test_integration.py` (modified)
- `tests/test_kali_publication.py` (modified)
- `tests/test_lab_loopback.py` (modified)
- `tests/test_local_services_gate.py` (new)
- `tests/test_milestone_b_chat.py` (new)
- `tests/test_milestone_b_limits.py` (new)
- `tests/test_milestone_b_review.py` (new)
- `tests/test_question_intent.py` (new)
- `tests/test_studio_intent.py` (new)
- `tests/test_topic_root.py` (new)
- `tests/test_workspace.py` (modified)

### Documentation and journal

- `DEVELOPMENT_JOURNAL.md` (modified)
- `docs/MILESTONE_B_LIMITATIONS.md` (new)
- `docs/MILESTONE_B_PLAN.md` (new)
- `docs/TESTING.md` (new)

## 4. How to run the checks offline

Every Python run goes through the strict offline guard (`tools/offline_guard/run_offline_strict.py`). With the provisioned venv:

    powershell -File tools\offline_guard\run_milestone_suites.ps1 -Python <venv>\Scripts\python.exe

It runs the 17-module allowlist (expect 206 tests), the 81-module reviewed set (expect 1045), the guard self-test (12, with 15 deliberate blocked probes) and the 15 DOM-double Node UI tests,
and prints the Ollama `server.log` `/api/chat` count before and after (it must not change). Single module: `python tools\offline_guard\run_offline_strict.py test_topic_root`.

**Do not run** `tests/browser_*.cjs`, `tests/browser_*.py`, `test_integration`, `test_lab_loopback` or `uvicorn`/`run_local.py`: they start Chrome, a debug port, an HTTP server or a listening socket
and now refuse unless the owner approved that run (`docs/TESTING.md` section 2). Do not use a `tests/*.cjs` wildcard.

## 5. Risk areas to look at first

1. **Chat stream path** (`mycyberai/api.py`): the accuracy report is computed after the model text is complete and rides on the `done` event; the saved report table `message_accuracy`
   is created lazily. Check that a failure of the screen can never lose or alter the answer (it falls back to an "unchecked" report).
2. **Regex cost**: the screens run on the event loop over up to 48,000 characters. One quadratic pattern was found and fixed in this review (section 7); check for others in `question_intent.py` and `answer_screen.py`.
3. **Quiz evidence**: `mycyberai/concept_mastery.py`. Only the server writes `quiz_*`; the browser may post `lesson_viewed` and `reteach_requested`. Check `record_tool_quiz` and the 403 path.
4. **Prompt text**: learner words reach the system prompt only as JSON-quoted, length-capped "conversation data" (`turn_guidance`, Studio `prepare_messages`); glossary and intent hints are fixed strings.
5. **Topic root rules** (`topic_root`, `next_root`): heuristic by design; see the limitation list for the known wrong cases.
6. **UI**: new notes use `textContent` only (`static/accuracy.js`, `StudioUI`, `conceptSignalText`); there is no `innerHTML` anywhere in `static/` or `kali_desktop/ui/`.
7. **Windows-xx base commits** that are not in the integration branch (section 2).

## 6. Review checklist (COMMENT only)

- [ ] `git diff 22c8844..HEAD` contains no `subprocess`, `os.system`, socket, `httpx`/`requests`/`urllib`, `eval`/`exec`, file writes outside the app database, or new dependency.
- [ ] No route can set `quiz_correct` / `quiz_incorrect` from the browser (`tests/test_concept_progress.py`, `tests/test_milestone_b_review.py`).
- [ ] The Studio study routes sit behind the desktop-token middleware (`tests/test_milestone_b_review.py`).
- [ ] Every warning or label in the UI is inserted with `textContent`; hostile text renders literally (`tests/accuracy_ui.cjs`).
- [ ] No "verified", "guaranteed" or "correct answer" wording for a clear check; `verified` is always `false`.
- [ ] Opening a lesson or showing an answer cannot mark a concept understood.
- [ ] Existing Studio routing, lessons, quizzes and demos behave as before (`tests/test_studio_intent.py`).
- [ ] x.x after several follow-ups returns to the original concept; "new topic" resets it (`tests/test_topic_root.py`).
- [ ] The approval gate refuses by default for every Chrome/server/socket test (`tests/test_local_services_gate.py`).
- [ ] Each limitation in `docs/MILESTONE_B_LIMITATIONS.md` is true and is pinned by `tests/test_milestone_b_limits.py`.
- [ ] Offline suites pass under the strict guard and the Ollama chat count is unchanged.
- [ ] Nothing under the Kali transfer package, `.agy-session/`, `.agy-review/` or `artifacts/` is committed.

## 7. Findings from the author's own review pass (t76u)

Reviewed `22c8844..HEAD` by reading the whole product-code diff, the UI diff and the new test modules, plus targeted probes. Two real defects, both fixed with regression tests; everything else was checked and left as is.

| # | Finding | Severity | Resolution |
|---|---|---|---|
| F1 | `fabricated_tool_output` used `^\s*` (which also matches newlines) and rescanned a whole paragraph for every match. 48,000 newlines took about 18 s, and 3,000 output-like lines about 1.9 s, on the server's event loop (plain chat allows 48,000 characters). | Medium (availability; model text, not an attacker, but a runaway model can produce it) | Patterns use `^[ \t]*`; the label search is bounded to 3,000 characters either side; at most 5 hits per pattern. Worst probe now about 0.07 s. Tests: `ScreenCostIsBoundedTests`. |
| F2 | Browser-postable events (views, x.x) shared the 5,000-event cap with server-recorded quiz evidence, so a flood of `lesson_viewed` posts could stop quiz evidence from being recorded (progress could never reach "understood"). | Low (local, same-origin only; self-inflicted) | Views and x.x stop at 4,000; quiz events can still use the rest. Tests: `StudyEventCapTests`. |

Checked, no defect: no execution or network path in the added code; quiz-event forgery (browser `quiz_*` posts return 403, quiz results come only from server-side answer checks); XSS (text-only rendering, stored messages shown via `textContent`);
the Studio concept routes are covered by the desktop-token middleware (new test); `message_accuracy` rows are keyed by AUTOINCREMENT message ids and removed with the conversation; the hosted/grok Studio providers refuse before producing text, so the
"authored lesson" label cannot mislabel model output.

Noted, not changed: `needs_clarification` and `unexplained_terms` are not wired into any route (kept for later); the Studio knowledge check is a single question per topic; `topic_root` is recomputed from the whole conversation on each plain-chat request (cheap: about 6 ms for 300 messages);
several existing files have mixed line endings and were left alone.

## 8. The flaky test (t76u verdict)

`tests/test_workspace.py::test_real_async_deadline_cancels_generation_and_releases_worker`. The earlier Milestone A failure (`'cancelled' != 'timed_out'`) was a real product race and is already fixed in `mycyberai/workspace.py`.
The failure seen again under full-suite load is a different one and is **test instability, not a product race**: the test gave the worker a fixed 80 ms of real time to reach generation. When the process stalls longer than that,
`expire()` correctly marks the session `timed_out` before generation ever runs, so the test's `assertTrue(cancelled)` fails although the product behaved correctly. Evidence: 50 of 50 alone pass; with one busy-loop thread in the same process
the old test failed 3 of 3 with `[] is not true` (status was `timed_out`); the new test passed 50 of 50 alone and 4 of 4 under the same load; a new deterministic test covers the deadline-already-passed path.
