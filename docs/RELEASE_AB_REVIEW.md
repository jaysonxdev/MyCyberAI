# Unified release A+B: independent review (t77u)

Reviewer: Max, acting as an **independent reviewer** of work he did not write (Milestone B and the three Windows x.x commits). Reviews use COMMENT only.
**Not merged, not pushed, not deployed.** Q1 stays BLOCKED. `integration/milestone-a` stays at `7e668b0`; rollback tag `rollback/pre-release-ab` also points at `7e668b0`.

## 1. What was reviewed

Range `7e668b0..4dcf96c` on `feature/milestone-b-teaching`: the three `windows-xx-reteach` commits (`c36a2dd`, `2e974d3`, `22c8844`: plain-chat x.x reteach, test updates)
and the sixteen Milestone B commits (55 files, +3,734 / -41). Method: read every changed product file and every modified existing test; grep the diff for
execution, network, eval and HTML-injection paths; probe the new matchers with adversarial 10,000-character inputs; run the new behaviour end to end in-process;
check the packaging implications (what Kali actually imports); run everything only under the strict offline guard (Ollama `/api/chat` count 34 before and after).

## 2. Findings

| ID | Severity | Area | Finding | Status |
|---|---|---|---|---|
| R-3 | **High (packaging)** | Kali bundle | Studio (`kali_desktop/api.py`, `store.py`, `studio_teaching.py`) now imports `mycyberai/{answer_screen,concept_mastery,question_intent,modes,workflow_teacher_response,storage,lesson_progress,...}` (13 modules, lazy imports included). The earlier test package left `mycyberai/*` at the v1 base files on purpose, so a Studio built that way would fail at start-up with `ImportError` on Kali. | **Fixed in the package**: the builder always ships the import closure at the candidate version; `tests/test_release_ab_studio.py` runs from the extracted package tree and a fresh-interpreter check proves Studio does not import the Windows server (`mycyberai.api`, not shipped). |
| R-1 | Medium | x.x root (`question_intent.topic_root`) | After "what is nmap?", the ordinary drill-down "what does -sV do?" (tool name omitted) became the new root, so x.x reteached the flag, not nmap. The docstring and tests only covered the case that names the tool. | **Fixed** (`06ac1af`): when the root names a tool, a question that names no tool but contains a command-line flag stays inside the lesson. Regression tests in `tests/test_release_ab_review.py` fail without the fix (checked). |
| R-4 | Medium | Test coverage | `run_milestone_suites.ps1` did not include `test_kali_cpu_inference`, although Milestone B changed `kali_desktop/cpu_inference.py` (and 6 other fixture-only modules that pass offline). | **Fixed**: added to the runner (now 92 modules) and to the extracted-tree required set. They pass. |
| R-2 | Low | Plain chat delete | The `message_accuracy` clean-up ran after `store.delete_conversation` had already committed; a failure there returned a 500 for a delete that had succeeded. | **Fixed** (`06ac1af`): the clean-up is best effort (logged). Stale rows can never attach to another message (`AUTOINCREMENT` ids are never reused). Regression test uses a blocking trigger. |
| R-5 | Low | `concept_mastery` capacity | 5,000 events in total, 4,000 for views / x.x. At the cap new events are refused (nothing deleted) and `best_effort` swallows it, so progress silently stops moving. Not reachable by normal use on a local app; a flood would need thousands of requests. | Not fixed (design note). A later change could compact repeated consecutive views. |
| R-6 | Low | Studio | `GET /api/lessons/{topic}` records a study event (a state change on a GET). Harmless to "understood" (a view is only `in_progress`), but a prefetch or reload inflates the view count. | Not fixed (design note). |
| R-7 | Low | Study signals | "Understood" can be reached by retry-until-right (a wrong answer shows the explanation) and in Studio by one multiple-choice question. The code and `docs/MILESTONE_B_LIMITATIONS.md` say so honestly; the wording never claims a grade. | Not fixed (documented design limit). |
| R-8 | Info | x.x root | A genuine side question that does not name a tool ("how does DNS work?") replaces the root; a short follow-up not worded like one ("udp?") also does. Documented and pinned by tests. | Not fixed (heuristic limit). |
| R-9 | Info | Studio `resolve` | When the current topic was lost but a root still stands, an unrelated-looking concept question ("what is a firewall?") is routed as a follow-up to the root topic. Same as the existing behaviour when the topic is still set. | Not changed. |
| R-10 | Info | Backup script | The self-checksum bug is a **start-up-order race**: `find` and the `> MANIFEST.sha256` redirect run in the same pipeline, so whether `find` sees the half-written manifest depends on process start order (it did on Kali; in my one run of the old script here it did not). | **Fixed** (see section 4). |
| R-11 | Info | Hygiene | Product `.py` files are committed with CRLF (the BOM on `api.py`/`modes.py` was dropped, harmless). All shell scripts in the release are LF and a test enforces it. | None needed. |
| R-12 | Info | Windows x.x commits | x.x/simplify/explain again now mean "reteach from the beginning" (the owner's t72u definition) instead of three short sentences. Two old assertions were rewritten to `assertIn('Reteach from the beginning')` + `assertNotIn('at most three')`: a real replacement, not a weakening. | Intended behaviour change, noted for Kali (Studio already did this). |

**No Critical findings. No execution path, network path, token bypass, quiz forgery, XSS or path traversal was found.**
Checks behind that statement: no `subprocess`/`socket`/`urllib`/`httpx`/`eval`/`exec` in the added product code; no `innerHTML`, `insertAdjacentHTML` or `outerHTML` anywhere in `static/` or `kali_desktop/ui/` (all new notices use `textContent`);
the Studio token middleware covers `/api/concepts/*` (403 without the token, tested); the browser may post only `lesson_viewed` / `reteach_requested` (a posted quiz result is a 403 and the server derives quiz signals from its own checked answers);
topics are validated against fixed sets and every SQL statement is parameterised; adversarial 10,000-character inputs to `topic_root`, `classify` and `assess` take under 0.2 s and 5,000 messages through `topic_root` take 0.12 s.

**Test quality.** The 12 new/changed Milestone B modules were scanned for tests without assertions: one hit (`test_x` inside the gate test) is a helper class whose result is asserted by its caller, so no empty test.
Over-mocking: the UI tests use DOM/API doubles by design and the server side of the same features is covered by in-process `TestClient` tests, so no feature is tested only against its own mock.
The Milestone B self-review (`docs/MILESTONE_B_REVIEW.md`) was read as a claim, not as evidence.

**Milestone A regressions: none found.** Every Milestone A suite passes (allowlist 206, the old reviewed set, Node UI tests). Behaviour that A users will notice: x.x text (R-12), the accuracy note under model answers, the intent hint.

## 3. Candidate branch `release/ab-candidate` (starts at `7e668b0`, fast-forwarded to `4dcf96c`, then review commits)

See the commit list in `DEVELOPMENT_JOURNAL.md` (t77u section). The integration branch and every other worktree were not touched.

## 4. Backup script self-checksum bug

Old `backup_v1.sh`: `find . -type f -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256` run inside the backup folder, so the manifest could list itself (1,943 real files plus one self line on Kali) and any later `sha256sum --check` could fail on that line.
New `backup_v1.sh`: the file list and the manifest are built **outside** the backup folder (`~/MyCyberAI-backups/.manifest-*.PID`, removed on exit), checked (line count equals file count, no `./MANIFEST.sha256` line) and moved in last; the finished manifest is verified before the script succeeds.
New `verify_backup.sh` (read-only) checks both directions (every listed file matches, no backed-up file is unlisted) and also accepts an **old** manifest that lists itself by ignoring that one line, so the existing Kali backup still verifies. `rollback.sh` and the installer use it.
Eleven offline tests (`tests/test_release_ab_backup.py`, Git Bash in a throw-away HOME) cover: manifest lists every file and never itself (spaces in names, empty file, data, launcher), no scratch files left, v1 and data byte-identical, tamper / missing / extra detection, legacy manifest, refusals without approval, with SQLite sidecars, and rollback check mode.
The old package copy is untouched (zip SHA-256 re-verified before and after).

## 5. Results at the final candidate code (strict guard, simulated Ollama only)

See the t77u journal entry for the exact final numbers and commits; the package `READINESS.md` has the extracted-tree results.
Allowlist 206/206; reviewed set 1,127 (92 modules, 7 env-gated skips, 0 failures); guard self-test 12/12; 15/15 Node DOM-double UI tests; `node --check` on all 42 tracked JS files;
Ollama `/api/chat` count 34 before and after. Not run (needs separate approval): the five `browser_*.cjs`, the Chrome `.py` scripts, `test_integration`, `test_lab_loopback`, the real-listener publication test (local-services gate).
Modules that need excluded local artifacts (`artifacts/`, `release/`, `data/`) error in a clean worktree and are not in the runner: `test_kali_publication` (2), `test_q1_documents` (2), `test_studio_candidate_preparation` (5); this is the same on `7e668b0`.
Tracked files contain three synthetic Windows SID strings (all-zero and 1234... fixtures in Q1/serial tests and tools, none is this PC's SID); none of those files is in the Kali package.

## 6. Remaining risks

1. Nothing has run on Kali or in a real browser; the shell scripts ran only under Git Bash in temp directories. The package install path (venv build, `.desktop` entry) is the same as the earlier test package's but is unverified on Kali.
2. The heuristics (accuracy screen, intent, topic root, study signals) are keyword checks never tried on real Qwen answers; expect both misses and false warnings.
3. Shipping the 13 `mycyberai` modules changes shared code under Studio (`mycyberai/storage.py` etc.). The extracted-tree Studio suites pass (see the package `READINESS.md`), but Kali's Python/glibc are unknown.
4. If an earlier Studio test install left `MyCyberAI-Studio.desktop` on Kali, the installer refuses (by design); moving it aside needs a separate approval.
5. The Windows server and its plain-chat Milestone B features are not part of the Kali package.