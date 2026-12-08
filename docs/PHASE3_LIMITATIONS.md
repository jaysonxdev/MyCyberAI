# Phase 3 limitations (t80u)

Phase 3 is an offline, local study and planning aid. What it does not do matters as much as what it does.

## Research Intelligence
- The corpus is 7 small synthetic sample documents written for testing (two are deliberate duplicates). It says nothing about real research.
- Claim checking is word overlap on sentences. It cannot understand meaning, paraphrase, synonyms, units, or reasoning. A "Fact" means only that a cited span overlaps
  the claim and shows no hedging, negation mismatch or missing number. It is not verified and not proof. "Unsupported" means no overlapping span, not false.
- Hedging, negation, number and absolute-word checks are keyword rules and can miss or over-flag.
- Topic labels are keyword guesses (nine topics, two distinct hits needed) and will misclassify unusual text.
- Near-duplicate detection (5-word shingles, Jaccard 0.8) is computed on demand; cost grows with document count (bounded by the caps: 200 documents of 64 KiB).
- Only manifest-listed, hash-pinned local files can be ingested. There is no web research, upload, crawling, citation lookup, or user-added documents. Adding a document means editing the manifest and its hash.
- The history is a local log; it is tamper-evident only through the append-only trigger, not signed. Anyone with file access can replace the database file.

## Adaptive Teaching
- Weak study points come only from the server-checked quiz answers; a single wrong answer is enough to flag one. Few answers mean weak signals. Nothing measures understanding, and no wording claims mastery (a test enforces it).
- Suggested levels and recommendations are rules over a few counters (views, correct, incorrect, x.x requests), not a learner model.
- Exercises are deterministic quotes and prompts built from approved lesson text; they are not graded and not adaptive beyond the level and the flagged points.
- The model enhancement hook is a disabled constant. No live Qwen was used or tested, so any future model-written text would need its own review.
- x.x: the reteach plan uses the conversation's saved messages and the existing `topic_root` rule (up to 1000 messages, each clipped to 2000 characters). `topic_root` resets the root on a tool-less conceptual question (for example "what are its limits?"); this is existing behaviour I reused and did not change.
- Only the Kali tool lessons already in the curriculum are covered.

## Experiment Planning
- Three toy templates (`scan_alert_threshold`, `lockout_limit`, `marker_rule_specificity`). Data is seeded synthetic data and outcomes come from simple rules. Results show how a rule behaves on made-up data, not how any real system or defence behaves, and are always labelled SIMULATED. There are no OBSERVED experiment results.
- Plans are for reading and reproducing. There is no execution path, no real target, no tool launch, and none is planned without a separate owner decision.
- Hash checks prove a plan is unchanged from what was generated; they do not prove it is sensible.

## Dashboard
- The routes are tested only with the in-process test client, and the panel only with a Node DOM double. The panel has never been loaded in a real browser, and its CSS has never been looked at. Layout bugs are likely possible.
- There is no bearer token (the app does not have one); protection is the existing local boundary middleware.
- Two writes exist (ingest by id, record a claim check); both touch only `phase3_research.sqlite3`. There is no delete or reset from the UI.
- The panel is one long accordion section; it has no pagination and no accessibility audit beyond labelled controls.

## Process
- Reviewed by me only; no independent review. Nothing was merged, pushed, packaged or deployed, and nothing was tried on Kali.
- Phase 3 is not in any release package. Packaging would need the Phase 3 modules and `research_samples/` added to the builder's import closure and file list, and a new package hash.

## Studio hosting (t83u decision 5, branch `feature/phase3-studio`)

- Learning Studio (`kali_desktop/api.py`) now mounts the same `/api/phase3` router behind its own desktop-token, loopback and same-origin middleware, serves `static/phase3-dashboard.js` at `/phase3-dashboard.js`, and shows the panel as a "Research & adaptive (Phase 3)" view. The research database is a separate file, `phase3_research.sqlite3`, beside the Studio database.
- Studio data store: Studio has no `learning_workflow_quiz_attempts` table (that is the Windows server's practice-question log). Phase 3 reads it only if it exists and never creates it. Studio's own knowledge-check answers are now logged per answer in a new additive table `desktop_quiz_log` (created with `CREATE TABLE IF NOT EXISTS` on start-up; existing rows and tables are untouched; older code ignores it). Weak points from Studio appear as `studio:<topic>` items labelled HEURISTIC with OBSERVED evidence.
- Answers given before this version are only in the aggregated `desktop_progress` counts, which have no per-answer order, so they do not produce weak points (no back-fill is attempted).
- Studio knowledge checks are one question per topic, so a Studio weak point means "the latest answer for this topic was wrong", not a study point inside a tool lesson.
- Start Studio with a fresh data directory (`XDG_DATA_HOME`) for this release candidate, as for A+B; never point it at v1's data directory.
- Verified only offline on Windows with Python 3.12 and in-process clients. CPython 3.14 (Kali) is untested, and the panel has not been checked in a real browser.
